// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright 2025, Donatas Abraitis <donatas@opensourcerouting.org>
 */

#include "bgp_nhc.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_updgrp.h"

void bgp_nhc_tlv_add(struct bgp_nhc *nhc, struct bgp_nhc_tlv *tlv)
{
	struct bgp_nhc_tlv *last;

	if (!tlv)
		return;

	for (last = nhc->tlvs; last && last->next; last = last->next)
		;

	if (last)
		last->next = tlv;
	else
		nhc->tlvs = tlv;

	nhc->tlvs_length += tlv->length + BGP_NHC_TLV_MIN_LEN;
}

struct bgp_nhc_tlv *bgp_nhc_tlv_new(uint16_t code, uint16_t length, const void *value)
{
	struct bgp_nhc_tlv *tlv;

	tlv = XCALLOC(MTYPE_BGP_NHC_TLV, sizeof(struct bgp_nhc_tlv));
	tlv->code = code;
	tlv->length = length;
	tlv->value = XCALLOC(MTYPE_BGP_NHC_TLV_VAL, length);

	if (length)
		memcpy(tlv->value, value, length);

	return tlv;
}

struct bgp_nhc_tlv *bgp_nhc_tlv_find(const struct bgp_nhc *nhc, uint16_t code)
{
	struct bgp_nhc_tlv *tlv = NULL;

	if (!nhc)
		return tlv;

	for (tlv = nhc->tlvs; tlv; tlv = tlv->next) {
		if (tlv->code == code)
			return tlv;
	}

	return NULL;
}

void bgp_nhc_tlv_free(struct bgp_nhc_tlv *tlv)
{
	if (!tlv)
		return;

	if (tlv->value)
		XFREE(MTYPE_BGP_NHC_TLV_VAL, tlv->value);

	XFREE(MTYPE_BGP_NHC_TLV, tlv);
}

void bgp_nhc_tlvs_free(struct bgp_nhc_tlv *tlv)
{
	struct bgp_nhc_tlv *next;

	while (tlv) {
		next = tlv->next;
		bgp_nhc_tlv_free(tlv);
		tlv = next;
	}
}

void bgp_nhc_free(struct bgp_nhc *nhc)
{
	if (!nhc)
		return;

	bgp_nhc_tlvs_free(nhc->tlvs);
	XFREE(MTYPE_BGP_NHC, nhc);
}

uint64_t bgp_nhc_nnhn_count(struct bgp_nhc *nhc)
{
	uint64_t count = 0;
	struct bgp_nhc_tlv *tlv;

	for (tlv = nhc->tlvs; tlv; tlv = tlv->next) {
		if (tlv->code == BGP_ATTR_NHC_TLV_NNHN) {
			/* BGP Identifier is always 4-bytes (yet...) */
			count = tlv->length / IPV4_MAX_BYTELEN;
			if (count <= 1)
				return 0;

			/* -1 is to exclude the next-hop BGP ID.
			 * We care only about Next-next hops here.
			 */
			return count - 1;
		}
	}

	return 0;
}

static int bgp_nhc_id_cmp(const void *id1, const void *id2)
{
	return memcmp(id1, id2, sizeof(struct in_addr));
}

/* Sort the next-next hops and remove duplicates */
void bgp_nhc_nnhn_sort(struct bgp_nhc_tlv *tlv)
{
	struct in_addr *ids = (struct in_addr *)tlv->value;
	uint16_t count = tlv->length / sizeof(*ids);
	uint16_t i, num;

	/* The first BGP Identifier is the one of the next hop */
	qsort(&ids[1], count - 1, sizeof(*ids), bgp_nhc_id_cmp);

	for (i = num = 2; i < count; i++)
		if (!IPV4_ADDR_SAME(&ids[i], &ids[num - 1]))
			ids[num++] = ids[i];

	tlv->length = num * sizeof(*ids);
}

/* Copy an NHC, with only this characteristic or without it */
struct bgp_nhc *bgp_nhc_dup(const struct bgp_nhc *nhc, uint16_t code, bool only)
{
	struct bgp_nhc *dup;
	struct bgp_nhc_tlv *tlv;

	dup = XCALLOC(MTYPE_BGP_NHC, sizeof(struct bgp_nhc));
	dup->afi = nhc->afi;
	dup->safi = nhc->safi;
	dup->nh_length = nhc->nh_length;
	dup->nh_ipv4 = nhc->nh_ipv4;
	dup->nh_ipv6 = nhc->nh_ipv6;

	for (tlv = nhc->tlvs; tlv; tlv = tlv->next)
		if ((tlv->code == code) == only)
			bgp_nhc_tlv_add(dup, bgp_nhc_tlv_new(tlv->code, tlv->length, tlv->value));

	if (!dup->tlvs) {
		bgp_nhc_free(dup);
		return NULL;
	}

	return dup;
}

bool bgp_nhc_elcv3_present(const struct attr *attr)
{
	return bgp_nhc_tlv_find(bgp_attr_get_nhc(attr), BGP_ATTR_NHC_TLV_ELCV3) != NULL;
}

/* Labeled address families (RFC 9012, section 3.5) */
bool bgp_nhc_safi_labeled(safi_t safi)
{
	return safi == SAFI_LABELED_UNICAST || safi == SAFI_MPLS_VPN || safi == SAFI_EVPN;
}

bool bgp_nhc_nexthop_unset(const struct bgp_nhc *nhc)
{
	return nhc->nh_ipv4.s_addr == INADDR_ANY && IN6_IS_ADDR_UNSPECIFIED(&nhc->nh_ipv6);
}

/* Compare the next hop of the NHC with MP_REACH_NLRI or NEXT_HOP */
bool bgp_nhc_nexthop_match(struct peer *peer, const struct bgp_nhc *nhc, const struct attr *attr,
			   bool mp_reach)
{
	afi_t nh_afi = BGP_NEXTHOP_AFI_FROM_NHLEN(nhc->nh_length);
	struct bgp_nhc_tlv *bgpid;
	uint8_t value[BGP_NHC_TLV_BGPID_LEN];

	if (!mp_reach)
		return nh_afi == AFI_IP && IPV4_ADDR_SAME(&nhc->nh_ipv4, &attr->nexthop);

	if (nh_afi != BGP_NEXTHOP_AFI_FROM_NHLEN(attr->mp_nexthop_len))
		return false;

	if (nh_afi == AFI_IP)
		return IPV4_ADDR_SAME(&nhc->nh_ipv4, &attr->mp_nexthop_global_in);

	if (!IPV6_ADDR_SAME(&nhc->nh_ipv6, &attr->mp_nexthop_global))
		return false;

	if (!IN6_IS_ADDR_LINKLOCAL(&nhc->nh_ipv6))
		return true;

	/* RFC 10093, section 3.3 */
	bgpid = bgp_nhc_tlv_find(nhc, BGP_ATTR_NHC_TLV_BGPID);
	if (!bgpid)
		return false;

	bgp_nhc_bgpid_encode(value, &peer->remote_id, peer->as);
	return !memcmp(bgpid->value, value, sizeof(value));
}

/* Same choice as in bgp_packet_mpattr_start() */
afi_t bgp_nhc_nexthop_afi(struct peer *peer, afi_t afi, safi_t safi, const struct attr *attr)
{
	if (afi == AFI_IP && (safi == SAFI_UNICAST || safi == SAFI_LABELED_UNICAST ||
			      safi == SAFI_MPLS_VPN || safi == SAFI_MULTICAST))
		return peer_cap_enhe(peer, afi, safi) ? AFI_IP6 : AFI_IP;

	if (safi == SAFI_BGP_LS)
		return CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_BGP_LS_IPV6) ? AFI_IP6
										    : AFI_IP;

	return BGP_NEXTHOP_AFI_FROM_NHLEN(attr->mp_nexthop_len);
}

enum bgp_nhc_nexthop {
	BGP_NHC_NEXTHOP_UNCHANGED,
	BGP_NHC_NEXTHOP_SELF,
	/* Another router, or not the same for all peers */
	BGP_NHC_NEXTHOP_OTHER,
};

/* Whether the subnet of the peer decides if the next hop is kept */
static bool bgp_nhc_nexthop_third_party(struct peer *peer, afi_t afi, safi_t safi,
					const struct attr *attr, const struct ipaddr *nexthop)
{
	return peer->sort == BGP_PEER_EBGP && !ipaddr_is_zero(nexthop) &&
	       !CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_NEXTHOP_UNCHANGED) &&
	       !peer_af_flag_check(peer, afi, safi, PEER_FLAG_NEXTHOP_UNCHANGED);
}

/* Whether bpacket_reformat_for_peer() sets our address as next hop */
static bool bgp_nhc_nexthop_replaced(struct peer *peer, afi_t afi, safi_t safi,
				     const struct attr *attr, const struct ipaddr *nexthop)
{
	uint16_t policy = BATTR_RMAP_IPV4_NHOP_CHANGED | BATTR_RMAP_VPNV4_NHOP_CHANGED;

	if (IS_IPADDR_V6(nexthop)) {
		if (IS_MAPPED_IPV6(&peer->nexthop.v6_global))
			return true;
		policy = BATTR_RMAP_IPV6_GLOBAL_NHOP_CHANGED | BATTR_RMAP_VPNV6_GLOBAL_NHOP_CHANGED;
	}

	if (peer->sort != BGP_PEER_EBGP || ROUTE_MAP_OUT(&peer->filter[afi][safi])) {
		if (CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_NEXTHOP_PEER_ADDRESS))
			return true;
		if (CHECK_FLAG(attr->rmap_change_flags, policy))
			return false;
	}

	if (ipaddr_is_zero(nexthop))
		return true;

	if (!bgp_nhc_nexthop_third_party(peer, afi, safi, attr, nexthop))
		return false;

	return IS_IPADDR_V4(nexthop) ? !bgp_multiaccess_check_v4(nexthop->ipaddr_v4, peer)
				     : !bgp_multiaccess_check_v6(nexthop->ipaddr_v6, peer);
}

/* link_local is set if a peer only gets our link-local address */
static enum bgp_nhc_nexthop bgp_nhc_announce_nexthop(struct bgp_dest *dest,
						     struct update_subgroup *subgrp,
						     struct attr *attr, bool *link_local)
{
	struct peer *peer = SUBGRP_PEER(subgrp);
	const struct bgp_nhc *nhc = bgp_attr_get_nhc(attr);
	afi_t afi = SUBGRP_AFI(subgrp);
	safi_t safi = SUBGRP_SAFI(subgrp);
	struct ipaddr nexthop = {};
	struct peer_af *paf;
	bool ll_only = false, kept = false, replaced = false;
	bool third_party;

	if (bgp_nhc_nexthop_afi(peer, afi, safi, attr) == AFI_IP6) {
		ipaddr_set_v6(&nexthop, &attr->mp_nexthop_global);
		ll_only = PEER_HAS_LINK_LOCAL_CAPABILITY(peer) && safi != SAFI_MPLS_VPN &&
			  attr->mp_nexthop_len != BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
		replaced = (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
			    attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) &&
			   (IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_local) ||
			    CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_LL_NHOP_CHANGED));
	} else if (afi == AFI_IP && safi != SAFI_MPLS_VPN && safi != SAFI_ENCAP) {
		ipaddr_set_v4(&nexthop, attr->nexthop);
	} else {
		ipaddr_set_v4(&nexthop, attr->mp_nexthop_global_in);
	}

	third_party = bgp_nhc_nexthop_third_party(peer, afi, safi, attr, &nexthop);

	SUBGRP_FOREACH_PEER (subgrp, paf) {
		if (ll_only || bgp_nhc_nexthop_replaced(PAF_PEER(paf), afi, safi, attr, &nexthop)) {
			replaced = true;
			if (IS_IPADDR_V6(&nexthop) &&
			    (ll_only || IN6_IS_ADDR_LINKLOCAL(&PAF_PEER(paf)->nexthop.v6_global)))
				*link_local = true;
		} else {
			kept = true;
		}

		/* The other peers can not change the result */
		if ((!third_party || (kept && replaced)) &&
		    (IS_IPADDR_V4(&nexthop) || *link_local))
			break;
	}

	if (!kept ||
	    bgp_nexthop_self(peer->bgp, afi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, attr, dest)) {
		/* RFC 10093, section 2.2.3 */
		if (bgp_attr_exists(attr, BGP_ATTR_ENCAP))
			return BGP_NHC_NEXTHOP_OTHER;
		return BGP_NHC_NEXTHOP_SELF;
	}

	if (!replaced && nhc && !bgp_nhc_nexthop_unset(nhc) &&
	    (IS_IPADDR_V4(&nexthop) ? IPV4_ADDR_SAME(&nhc->nh_ipv4, &nexthop.ipaddr_v4)
				    : IPV6_ADDR_SAME(&nhc->nh_ipv6, &nexthop.ipaddr_v6)))
		return BGP_NHC_NEXTHOP_UNCHANGED;

	return BGP_NHC_NEXTHOP_OTHER;
}

/* Whether the egress of the LSP to a path can process an entropy label */
static bool bgp_nhc_path_elcv3(struct bgp_path_info *pi)
{
	struct bgp_path_info *source = bgp_get_imported_bpi_ultimate(pi);

	/* The LSP ends here */
	if (!BGP_PATH_INFO_NUM_LABELS(source))
		return source->sub_type != BGP_ROUTE_AGGREGATE;

	/* Transit LSR, or a static VPN route with the label of any LSP */
	return bgp_nhc_elcv3_present(source->attr);
}

/* draft-ietf-idr-elc, section 2.2 */
static bool bgp_nhc_announce_elcv3(struct bgp_dest *dest, struct bgp_path_info *pi,
				   struct bgp *bgp, safi_t safi, const struct attr *attr)
{
	struct bgp_path_info *mpath;

	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_ENTROPY_LABEL_CAPABLE))
		return false;

	/* No MPLS label in EVPN and SRv6 routes of this router */
	if (!bgp_nhc_safi_labeled(safi) || safi == SAFI_EVPN ||
	    bgp_attr_get_srv6_l3service(attr) || bgp_attr_get_srv6_vpn(attr))
		return false;

	for (mpath = bgp_dest_get_bgp_path_info(dest); mpath; mpath = mpath->next)
		if (CHECK_FLAG(mpath->flags, BGP_PATH_SELECTED | BGP_PATH_MULTIPATH) &&
		    !bgp_nhc_path_elcv3(mpath))
			return false;

	return bgp_nhc_path_elcv3(pi);
}

/*
 * draft-ietf-idr-next-next-hop-nodes, section 2.2
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |    Characteristic Code = 2    |Characteristic Length(variable)|
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                    Next-hop BGP ID                            |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |               Next-next-hop BGP IDs (variable)                |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
static struct bgp_nhc_tlv *bgp_nhc_nnhn_tlv_new(struct bgp_dest *dest, struct bgp *bgp)
{
	struct bgp_path_info *mpath;
	struct bgp_nhc_tlv *tlv = NULL;
	struct in_addr *ids;
	uint32_t count = 1;

	for (mpath = bgp_dest_get_bgp_path_info(dest); mpath; mpath = mpath->next)
		count++;

	ids = XCALLOC(MTYPE_TMP, count * sizeof(*ids));
	ids[0] = bgp->router_id;
	count = 1;

	for (mpath = bgp_dest_get_bgp_path_info(dest); mpath; mpath = mpath->next) {
		struct peer *from = bgp_get_imported_bpi_ultimate(mpath)->peer;

		if (CHECK_FLAG(mpath->flags, BGP_PATH_SELECTED | BGP_PATH_MULTIPATH) &&
		    from->remote_id.s_addr != INADDR_ANY)
			ids[count++] = from->remote_id;
	}

	if (count > 1) {
		tlv = bgp_nhc_tlv_new(BGP_ATTR_NHC_TLV_NNHN, count * sizeof(*ids), ids);
		bgp_nhc_nnhn_sort(tlv);
	}

	XFREE(MTYPE_TMP, ids);
	return tlv;
}

/* RFC 10093, section 2.2: propagate the NHC or build a new one */
void bgp_nhc_announce(struct bgp_dest *dest, struct bgp_path_info *pi,
		      struct update_subgroup *subgrp, struct attr *attr)
{
	struct peer *peer = SUBGRP_PEER(subgrp);
	safi_t safi = SUBGRP_SAFI(subgrp);
	struct bgp_nhc *old = bgp_attr_get_nhc(attr);
	struct bgp_nhc *nhc;
	enum bgp_nhc_nexthop nexthop;
	bool link_local = false;
	uint8_t bgpid[BGP_NHC_TLV_BGPID_LEN];

	nexthop = bgp_nhc_announce_nexthop(dest, subgrp, attr, &link_local);

	if (nexthop == BGP_NHC_NEXTHOP_UNCHANGED) {
		/* A labeled route can also be sent without its label */
		if (bgp_nhc_safi_labeled(safi) || !bgp_nhc_elcv3_present(attr))
			return;

		nhc = bgp_nhc_dup(old, BGP_ATTR_NHC_TLV_ELCV3, false);
	} else {
		nhc = XCALLOC(MTYPE_BGP_NHC, sizeof(struct bgp_nhc));
		nhc->afi = SUBGRP_AFI(subgrp);
		nhc->safi = safi;

		if (nexthop == BGP_NHC_NEXTHOP_SELF) {
			if (bgp_nhc_announce_elcv3(dest, pi, peer->bgp, safi, attr))
				bgp_nhc_tlv_add(nhc,
						bgp_nhc_tlv_new(BGP_ATTR_NHC_TLV_ELCV3, 0, NULL));
			if (bgp_path_info_mpath_count(dest) > 1)
				bgp_nhc_tlv_add(nhc, bgp_nhc_nnhn_tlv_new(dest, peer->bgp));
		}

		/* RFC 10093, section 2.2.1 */
		if (link_local || (nexthop == BGP_NHC_NEXTHOP_SELF &&
				   bgp_nhc_tlv_find(old, BGP_ATTR_NHC_TLV_BGPID))) {
			bgp_nhc_bgpid_encode(bgpid, &peer->bgp->router_id,
					     peer->change_local_as ? peer->change_local_as
								   : peer->local_as);
			bgp_nhc_tlv_add(nhc, bgp_nhc_tlv_new(BGP_ATTR_NHC_TLV_BGPID, sizeof(bgpid),
							     bgpid));
		}

		/* It is only kept with the received NHC (RFC 4271, section 5) */
		bgp_attr_partial_unset(attr, BGP_ATTR_NHC);

		if (!nhc->tlvs) {
			bgp_nhc_free(nhc);
			nhc = NULL;
		}
	}

	bgp_attr_set_nhc(attr, nhc);
	if (old && !old->refcnt)
		bgp_nhc_free(old);
}

void bgp_nhc_bgpid_encode(uint8_t *value, const struct in_addr *router_id, as_t as)
{
	uint32_t as_net = htonl(as);

	memcpy(value, router_id, IPV4_MAX_BYTELEN);
	memcpy(value + IPV4_MAX_BYTELEN, &as_net, sizeof(as_net));
}

void bgp_nhc_add_bgpid_tlv(struct bgp *bgp, struct attr *attr, afi_t afi, safi_t safi,
			   uint8_t nh_length)
{
	struct bgp_nhc *nhc;
	struct bgp_nhc_tlv *tlv;
	uint8_t value[BGP_NHC_TLV_BGPID_LEN];

	nhc = XCALLOC(MTYPE_BGP_NHC, sizeof(struct bgp_nhc));
	nhc->afi = afi;
	nhc->safi = safi;
	nhc->nh_length = nh_length;

	/* The AS Number is set per peer when the attribute is sent. */
	bgp_nhc_bgpid_encode(value, &bgp->router_id, bgp->as);
	tlv = bgp_nhc_tlv_new(BGP_ATTR_NHC_TLV_BGPID, BGP_NHC_TLV_BGPID_LEN, value);
	bgp_nhc_tlv_add(nhc, tlv);
	bgp_attr_set_nhc(attr, nhc);
}
