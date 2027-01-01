// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP Nexthop tracking
 * Copyright (C) 2013 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "prefix.h"
#include "zclient.h"
#include "stream.h"
#include "network.h"
#include "log.h"
#include "memory.h"
#include "nexthop.h"
#include "vrf.h"
#include "filter.h"
#include "nexthop_group.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_flowspec_util.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_ecommunity.h"

extern struct zclient *bgp_zclient;

static void register_zebra_rnh(struct bgp_nexthop_cache *bnc);
static void unregister_zebra_rnh(struct bgp_nexthop_cache *bnc);
static bool make_prefix(int afi, struct bgp_path_info *pi, struct prefix *p,
			struct bgp *bgp_nexthop, struct bgp_path_info *pi_source);
static void bgp_nht_ifp_initial(struct event *event);

DEFINE_HOOK(bgp_nht_path_update, (struct bgp *bgp, struct bgp_path_info *pi, bool valid),
	    (bgp, pi, valid));

static int bgp_isvalid_nexthop(struct bgp_nexthop_cache *bnc)
{
	return (bgp_zebra_num_connects() == 0
		|| (bnc && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID)
		    && bnc->nexthop_num > 0));
}

static int bgp_isvalid_nexthop_for_ebgp(struct bgp_nexthop_cache *bnc,
					struct bgp_path_info *path)
{
	struct interface *ifp = NULL;
	struct nexthop *nexthop;
	struct bgp_interface *iifp;
	struct peer *peer;

	if (!path->extra || !path->extra->vrfleak ||
	    !path->extra->vrfleak->peer_orig)
		return false;

	peer = path->extra->vrfleak->peer_orig;

	/* only connected ebgp peers are valid */
	if (peer->sort != BGP_PEER_EBGP || peer->ttl != BGP_DEFAULT_TTL ||
	    CHECK_FLAG(peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK) ||
	    CHECK_FLAG(peer->bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK))
		return false;

	for (nexthop = bnc->nexthop; nexthop; nexthop = nexthop->next) {
		if (nexthop->type == NEXTHOP_TYPE_IFINDEX ||
		    nexthop->type == NEXTHOP_TYPE_IPV4_IFINDEX ||
		    nexthop->type == NEXTHOP_TYPE_IPV6_IFINDEX) {
			ifp = if_lookup_by_index(bnc->ifindex_ipv6_ll
							 ? bnc->ifindex_ipv6_ll
							 : nexthop->ifindex,
						 bnc->bgp->vrf_id);
		}
		if (!ifp)
			continue;
		iifp = ifp->info;
		if (CHECK_FLAG(iifp->flags, BGP_INTERFACE_MPLS_BGP_FORWARDING))
			return true;
	}
	return false;
}

static int bgp_isvalid_nexthop_for_mplsovergre(struct bgp_nexthop_cache *bnc,
					       struct bgp_path_info *path)
{
	struct interface *ifp = NULL;
	struct nexthop *nexthop;

	for (nexthop = bnc->nexthop; nexthop; nexthop = nexthop->next) {
		if (nexthop->type != NEXTHOP_TYPE_BLACKHOLE) {
			ifp = if_lookup_by_index(bnc->ifindex_ipv6_ll
							 ? bnc->ifindex_ipv6_ll
							 : nexthop->ifindex,
						 bnc->bgp->vrf_id);
			if (!ifp)
				continue;
			if ((ifp->zif_type == ZEBRA_IF_GRE || ifp->zif_type == ZEBRA_IF_IP6GRE) &&
			    CHECK_FLAG(path->attr->rmap_change_flags, BATTR_RMAP_L3VPN_ACCEPT_GRE))
				return true;
			if ((ifp->zif_type == ZEBRA_IF_GRETAP ||
			     ifp->zif_type == ZEBRA_IF_IP6GRETAP) &&
			    CHECK_FLAG(path->attr->rmap_change_flags,
				       BATTR_RMAP_L3VPN_ACCEPT_GRETAP))
				return true;
		}
	}
	return false;
}

static int bgp_isvalid_nexthop_for_mpls(struct bgp_nexthop_cache *bnc,
					struct bgp_path_info *path)
{
	return (bnc && (bnc->nexthop_num > 0 &&
			(CHECK_FLAG(path->flags, BGP_PATH_ACCEPT_OWN) ||
			 CHECK_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID) ||
			 bgp_isvalid_nexthop_for_ebgp(bnc, path) ||
			 bgp_isvalid_nexthop_for_mplsovergre(bnc, path))));
}

static bool bgp_isvalid_nexthop_for_l3vpn(struct bgp_nexthop_cache *bnc,
					  struct bgp_path_info *path)
{
	struct bgp_table *table;
	bool nh_valid;

	if (bgp_zebra_num_connects() == 0)
		return 1;

	if (bgp_attr_get_srv6_l3service(path->attr) || bgp_attr_get_srv6_vpn(path->attr)) {
		/* In the case of SRv6-VPN, we need to track the reachability to the
		 * SID (in other words, IPv6 address). We check that the SID is
		 * available in the BGP update; then if it is available, we check
		 * for the nexthop reachability.
		 */
		if (bnc && (bnc->nexthop_num > 0 && bgp_isvalid_nexthop(bnc)))
			return 1;
		return 0;
	}

	/*
	 * In the case of MPLS-VPN, the label is learned from LDP or other
	 * protocols, and nexthop tracking is enabled for the label.
	 * The value is recorded as BGP_NEXTHOP_LABELED_VALID.
	 * - Otherwise check for mpls-gre acceptance
	 */
	nh_valid = bgp_isvalid_nexthop_for_mpls(bnc, path);

	table = path->net ? bgp_dest_table(path->net) : NULL;
	if (nh_valid && table && bnc->bgp->srv6_only &&
	    ((bgp_srv6_locator_is_configured(bnc->bgp) ||
	      (table->bgp && bgp_srv6_locator_is_configured(table->bgp)))))
		/* Control if srv6/mpls coexistence is autorised */
		nh_valid = false;

	return nh_valid;
}

/* How one resolved leg of a nexthop tunnels traffic, if at all. Kept as a
 * bitmask so a multi-leg verdict can name a single kind or "mixed".
 */
enum bgp_nh_tunnel_kind {
	BGP_NH_TUNNEL_NONE = 0,
	BGP_NH_TUNNEL_MPLS = 1 << 0,
	BGP_NH_TUNNEL_SRV6 = 1 << 1,
	BGP_NH_TUNNEL_IFACE = 1 << 2,
	BGP_NH_TUNNEL_SRTE = 1 << 3,
};

static enum bgp_nh_tunnel_kind bgp_nh_leg_tunnel_kind(struct bgp_nexthop_cache *bnc,
						      const struct nexthop *nexthop)
{
	struct interface *ifp;

	if (nexthop->nh_label && nexthop->nh_label->num_labels) {
		uint8_t i;

		/* Null labels do not tunnel: implicit-null is skipped when
		 * zebra builds the installed stack (PHP), and explicit-null
		 * is popped by the directly connected next hop, which then
		 * forwards by IP lookup - the loop case tunnel-only exists
		 * to exclude. Same rule as the path-level label check. (Raw
		 * comparisons: legs carry plain label values, not LSEs.)
		 */
		for (i = 0; i < nexthop->nh_label->num_labels; i++)
			if (!MPLS_LABEL_IS_NULL(nexthop->nh_label->label[i]))
				return BGP_NH_TUNNEL_MPLS;
	}

	if (nexthop->nh_srv6 && nexthop->nh_srv6->seg6_segs &&
	    nexthop->nh_srv6->seg6_segs->num_segs)
		return BGP_NH_TUNNEL_SRV6;

	/* An SR-TE-steered leg may carry neither labels nor segs inline:
	 * zebra reports the policy indirection and applies the encap at
	 * install time, so steering alone means the leg encapsulates.
	 */
	if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_SRTE))
		return BGP_NH_TUNNEL_SRTE;

	if (nexthop->type == NEXTHOP_TYPE_BLACKHOLE)
		return BGP_NH_TUNNEL_NONE;

	ifp = if_lookup_by_index(bnc->ifindex_ipv6_ll ? bnc->ifindex_ipv6_ll : nexthop->ifindex,
				 bnc->bgp->vrf_id);
	if (ifp && (ifp->zif_type == ZEBRA_IF_GRE || ifp->zif_type == ZEBRA_IF_IP6GRE ||
		    ifp->zif_type == ZEBRA_IF_GRETAP || ifp->zif_type == ZEBRA_IF_IP6GRETAP ||
		    ifp->zif_type == ZEBRA_IF_VXLAN))
		return BGP_NH_TUNNEL_IFACE;

	return BGP_NH_TUNNEL_NONE;
}

/*
 * Whether a bnc's resolution tunnels traffic: true iff the bnc is valid and
 * EVERY resolved leg carries an encapsulation (MPLS label stack, SRv6 SID
 * list, SR-TE policy steering) or egresses a tunnel-type interface.
 * All-legs on purpose, unlike
 * BGP_NEXTHOP_LABELED_VALID's any-leg semantics: with one plain leg in an
 * ECMP resolution, part of the traffic would go out unencapsulated.
 *
 * When kind is non-NULL it is set to a short name of the tunnel flavor
 * ("mpls", "srv6", "tunnel-if", or "mixed"), or "none".
 */
bool bgp_nht_bnc_is_tunnel_resolved(struct bgp_nexthop_cache *bnc, const char **kind)
{
	unsigned int kinds = 0;
	struct nexthop *nexthop;

	if (kind)
		*kind = "none";

	if (!bnc || !CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID) || !bnc->nexthop_num ||
	    !bnc->nexthop)
		return false;

	for (nexthop = bnc->nexthop; nexthop; nexthop = nexthop->next) {
		enum bgp_nh_tunnel_kind k = bgp_nh_leg_tunnel_kind(bnc, nexthop);

		if (k == BGP_NH_TUNNEL_NONE)
			return false;
		kinds |= k;
	}

	if (kind) {
		switch (kinds) {
		case BGP_NH_TUNNEL_MPLS:
			*kind = "mpls";
			break;
		case BGP_NH_TUNNEL_SRV6:
			*kind = "srv6";
			break;
		case BGP_NH_TUNNEL_IFACE:
			*kind = "tunnel-if";
			break;
		case BGP_NH_TUNNEL_SRTE:
			*kind = "srte";
			break;
		default:
			*kind = "mixed";
			break;
		}
	}

	return true;
}

/*
 * Whether a path is usable as a tunnel-resolved backup ("install
 * backup-path ... tunnel-only"). A path that carries its own encapsulation
 * — an SRv6 service SID from the BGP Prefix-SID attribute (RFC 9252), a
 * valid VPN/LU label stack, or an EVPN-imported route (VNI + router MAC) —
 * is a tunnel by construction, so plain nexthop reachability suffices. Any
 * other path qualifies only if every resolved leg of its nexthop tunnels
 * (see bgp_nht_bnc_is_tunnel_resolved()).
 */
bool bgp_path_backup_is_tunnel_resolved(struct bgp_path_info *pi)
{
	struct bgp_attr_srv6_service *srv6_l3service = bgp_attr_get_srv6_l3service(pi->attr);
	struct bgp_attr_srv6_vpn *srv6_vpn = bgp_attr_get_srv6_vpn(pi->attr);

	/* Tunnel by SID only when bgp_zebra_announce_build_nexthop() programs
	 * the SID: not on an EVPN nexthop, and not when the transposed label is
	 * below the unreserved range, as the nexthop is skipped then. The SID
	 * needs no label, e.g. for SRv6 unicast.
	 */
	if (((srv6_l3service && !sid_zero_ipv6(&srv6_l3service->sid)) ||
	     (srv6_vpn && !sid_zero_ipv6(&srv6_vpn->sid))) &&
	    !IS_PATH_IMPORTED_FROM_EVPN_TABLE(pi) &&
	    !(srv6_l3service && srv6_l3service->transposition_len != 0 &&
	      BGP_PATH_INFO_NUM_LABELS(pi) &&
	      bgp_is_valid_label(&pi->extra->labels->label[0]) &&
	      decode_label(&pi->extra->labels->label[0]) < MPLS_LABEL_UNRESERVED_MIN))
		return pi->nexthop && bgp_isvalid_nexthop(pi->nexthop);

	if (BGP_PATH_INFO_NUM_LABELS(pi) && bgp_is_valid_label(&pi->extra->labels->label[0])) {
		uint32_t label = decode_label(&pi->extra->labels->label[0]);

		/* A null label encodes to no label push (PHP, or a pop at
		 * the receiver): the path forwards as plain IP and is not a
		 * tunnel by construction. It can still qualify through its
		 * resolved legs below.
		 */
		if (!MPLS_LABEL_IS_NULL(label))
			return pi->nexthop && bgp_isvalid_nexthop(pi->nexthop);
	}

	if (IS_PATH_IMPORTED_FROM_EVPN_TABLE(pi))
		return pi->nexthop && bgp_isvalid_nexthop(pi->nexthop);

	return bgp_nht_bnc_is_tunnel_resolved(pi->nexthop, NULL);
}

static void bgp_unlink_nexthop_check(struct bgp_nexthop_cache *bnc)
{
	if (LIST_EMPTY(&(bnc->paths)) && !bnc->nht_info) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("%s: freeing bnc %pFX(%d)(%u)(%s)", __func__,
				   &bnc->prefix, bnc->ifindex_ipv6_ll,
				   bnc->srte_color, bnc->bgp->name_pretty);
		/* only unregister if this is the last nh for this prefix*/
		if (!bnc_existing_for_prefix(bnc))
			unregister_zebra_rnh(bnc);
		bnc_free(bnc);
	}
}

void bgp_unlink_nexthop(struct bgp_path_info *path)
{
	struct bgp_nexthop_cache *bnc = path->nexthop;

	bgp_mplsvpn_path_nh_label_unlink(path);
	bgp_mplsvpn_path_nh_label_bind_unlink(path);

	if (!bnc)
		return;

	path_nh_map(path, NULL, false);

	bgp_unlink_nexthop_check(bnc);
}

void bgp_replace_nexthop_by_peer(struct peer_connection *from, struct peer_connection *to)
{
	struct peer *from_peer = from->peer;
	struct peer *to_peer = to->peer;
	struct prefix pp;
	struct prefix pt;
	struct bgp_nexthop_cache *bncp, *bnct;
	afi_t afi;
	ifindex_t ifindex = 0;

	if (!sockunion2hostprefix(&from->su, &pp))
		return;

	/*
	 * Gather the ifindex for if up/down events to be
	 * tagged into this fun
	 */
	if (from_peer->conf_if && IN6_IS_ADDR_LINKLOCAL(&from->su.sin6.sin6_addr))
		ifindex = from->su.sin6.sin6_scope_id;

	afi = family2afi(pp.family);
	bncp = bnc_find(&from_peer->bgp->nexthop_cache_table[afi], &pp, 0, ifindex);

	if (!sockunion2hostprefix(&to->su, &pt))
		return;

	/*
	 * Gather the ifindex for if up/down events to be
	 * tagged into this fun
	 */
	ifindex = 0;
	if (to_peer->conf_if && IN6_IS_ADDR_LINKLOCAL(&to->su.sin6.sin6_addr))
		ifindex = to->su.sin6.sin6_scope_id;
	bnct = bnc_find(&to_peer->bgp->nexthop_cache_table[afi], &pt, 0, ifindex);

	if (bnct != bncp)
		return;

	if (bnct)
		bnct->nht_info = to_peer;
}

/*
 * Returns the bnc whose bnc->nht_info matches the LL peer by
 * looping through the IPv6 nexthop table
 */
static struct bgp_nexthop_cache *
bgp_find_ipv6_nexthop_matching_peer(struct peer *peer)
{
	struct bgp_nexthop_cache *bnc;

	frr_each (bgp_nexthop_cache, &peer->bgp->nexthop_cache_table[AFI_IP6],
		  bnc) {
		if (bnc->nht_info == peer) {
			if (BGP_DEBUG(nht, NHT)) {
				zlog_debug(
					"Found bnc: %pFX(%u)(%u)(%p) for peer: %s(%s) %p",
					&bnc->prefix, bnc->ifindex_ipv6_ll,
					bnc->srte_color, bnc, peer->host,
					peer->bgp->name_pretty, peer);
			}
			return bnc;
		}
	}

	if (BGP_DEBUG(nht, NHT))
		zlog_debug(
			"Could not find bnc for peer %s(%s) %p in v6 nexthop table",
			peer->host, peer->bgp->name_pretty, peer);

	return NULL;
}

void bgp_unlink_nexthop_by_peer(struct peer *peer)
{
	struct prefix p;
	struct bgp_nexthop_cache *bnc;
	afi_t afi = family2afi(peer->connection->su.sa.sa_family);
	ifindex_t ifindex = 0;

	if (!sockunion2hostprefix(&peer->connection->su, &p)) {
		/*
		 * In scenarios where unnumbered BGP session is brought
		 * down by shutting down the interface before unconfiguring
		 * the BGP neighbor, neighbor information in peer->su.sa
		 * will be cleared when the interface is shutdown. So
		 * during the deletion of unnumbered bgp peer, above check
		 * will return true. Therefore, in this case,BGP needs to
		 * find the bnc whose bnc->nht_info matches the
		 * peer being deleted and free it.
		 */
		bnc = bgp_find_ipv6_nexthop_matching_peer(peer);
	} else {
		/*
		 * Gather the ifindex for if up/down events to be
		 * tagged into this fun
		 */
		if (afi == AFI_IP6 && peer->conf_if &&
		    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
			ifindex = peer->connection->su.sin6.sin6_scope_id;
		bnc = bnc_find(&peer->bgp->nexthop_cache_table[afi], &p, 0,
			       ifindex);
	}

	if (!bnc)
		return;

	/* cleanup the peer reference */
	bnc->nht_info = NULL;

	bgp_unlink_nexthop_check(bnc);
}

/*
 * A route and its nexthop might belong to different VRFs. Therefore,
 * we need both the bgp_route and bgp_nexthop pointers.
 */
int bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t afi, safi_t safi,
			    struct bgp_path_info *pi, struct peer *peer, int connected,
			    const struct prefix *orig_prefix, struct bgp_path_info *source_pi)
{
	struct bgp_nexthop_cache_head *tree = NULL;
	struct bgp_nexthop_cache *bnc;
	struct bgp_path_info *bpi_ultimate;
	struct prefix p;
	uint32_t srte_color = 0;
	int is_bgp_static_route = 0;
	ifindex_t ifindex = 0;

	if (pi) {
		is_bgp_static_route = ((pi->type == ZEBRA_ROUTE_BGP)
				       && (pi->sub_type == BGP_ROUTE_STATIC))
					      ? 1
					      : 0;

		/* Since Extended Next-hop Encoding (RFC5549) support, we want
		   to derive
		   address-family from the next-hop. */
		if (!is_bgp_static_route)
			afi = BGP_ATTR_MP_NEXTHOP_LEN_IP6(pi->attr) ? AFI_IP6
								    : AFI_IP;

		/* Validation for the ipv4 mapped ipv6 nexthop. */
		if (IS_MAPPED_IPV6(&pi->attr->mp_nexthop_global)) {
			afi = AFI_IP;
		}

		/* This will return true if the global IPv6 NH is a link local
		 * addr */
		if (!make_prefix(afi, pi, &p, bgp_nexthop, source_pi))
			return 1;

		/*
		 * If it's a V6 nexthop, path is learnt from a v6 LL peer,
		 * and if the NH prefix matches peer's LL address then
		 * set the ifindex to peer's interface index so that
		 * correct nexthop can be found in nexthop tree.
		 *
		 * NH could be set to different v6 LL address (compared to
		 * peer's LL) using route-map. In such a scenario, do not set
		 * the ifindex.
		 *
		 * Only do this for dynamic LL peers (conf_if set) where
		 * scope_id is populated early from ifp->ifindex.  For
		 * explicit LL peers (conf_if NULL, e.g. "neighbor fe80::X
		 * interface swpN") the scope_id arrives only after the TCP
		 * handshake; using it here would create a BNC keyed with the
		 * real ifindex while peer-tracking already created one with
		 * ifindex 0, causing a stale NHT entry after session flaps.
		 */
		if (afi == AFI_IP6 && pi->peer->conf_if &&
		    IN6_IS_ADDR_LINKLOCAL(
			    &pi->peer->connection->su.sin6.sin6_addr) &&
		    IPV6_ADDR_SAME(&pi->peer->connection->su.sin6.sin6_addr,
				   &p.u.prefix6))
			ifindex = pi->peer->connection->su.sin6.sin6_scope_id;

		/*
		 * A route may carry a link-local nexthop that differs from
		 * the peer address (e.g. set by route-map, or from a
		 * global-address peer advertising an LL nexthop).  Without
		 * an ifindex the BNC is registered with zebra NHT, which
		 * resolves the ambiguous fe80::/64 against an arbitrary
		 * interface.  If that interface goes down, zebra marks the
		 * nexthop unreachable and BGP withdraws routes even though
		 * the real peer interface is still up.
		 *
		 * Derive ifindex from the peer's connected interface so
		 * the BNC is tracked locally via interface events instead.
		 * Skip when the nexthop equals the peer address to avoid
		 * conflicting with the peer-tracking BNC (ifindex 0) that
		 * is created before the TCP handshake for explicit LL
		 * peers.
		 */
		if (afi == AFI_IP6 && !ifindex && IN6_IS_ADDR_LINKLOCAL(&p.u.prefix6) &&
		    pi->peer->connection->su.sa.sa_family == AF_INET6 &&
		    !IPV6_ADDR_SAME(&pi->peer->connection->su.sin6.sin6_addr, &p.u.prefix6) &&
		    pi->peer->nexthop.ifp)
			ifindex = pi->peer->nexthop.ifp->ifindex;

		if (!is_bgp_static_route && orig_prefix && prefix_same(&p, orig_prefix) &&
		    CHECK_FLAG(bgp_route->flags, BGP_FLAG_IMPORT_CHECK)) {
			if (BGP_DEBUG(nht, NHT)) {
				zlog_debug("%s(%pFX): prefix loops through itself (import-check enabled)",
					   __func__, &p);
			}
			return 0;
		}

		srte_color = bgp_path_info_get_srte_color(pi);

	} else if (peer) {
		/*
		 * Gather the ifindex for if up/down events to be
		 * tagged into this fun
		 */
		if (afi == AFI_IP6 && peer->conf_if &&
		    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr)) {
			ifindex = peer->connection->su.sin6.sin6_scope_id;
			if (ifindex == 0) {
				if (BGP_DEBUG(nht, NHT)) {
					zlog_debug(
						"%s: Unable to locate ifindex, waiting till we have one",
						peer->conf_if);
				}
				return 0;
			}
		}

		if (!sockunion2hostprefix(&peer->connection->su, &p)) {
			if (BGP_DEBUG(nht, NHT)) {
				zlog_debug(
					"%s: Attempting to register with unknown AFI %d (not %d or %d)",
					__func__, afi, AFI_IP, AFI_IP6);
			}
			return 0;
		}
	} else
		return 0;

	if (is_bgp_static_route)
		tree = &bgp_nexthop->import_check_table[afi];
	else
		tree = &bgp_nexthop->nexthop_cache_table[afi];

	bnc = bnc_find(tree, &p, srte_color, ifindex);
	if (!bnc) {
		bnc = bnc_new(tree, &p, srte_color, ifindex);
		bnc->afi = afi;
		bnc->bgp = bgp_nexthop;
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("Allocated bnc %pFX(%d)(%u)(%s) peer %p",
				   &bnc->prefix, bnc->ifindex_ipv6_ll,
				   bnc->srte_color, bnc->bgp->name_pretty,
				   peer);
	} else {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("Found existing bnc %pFX(%d)(%s) flags 0x%x ifindex %d #paths %d peer %p, resolved prefix %pFX",
				   &bnc->prefix, bnc->ifindex_ipv6_ll,
				   bnc->bgp->name_pretty, bnc->flags,
				   bnc->ifindex_ipv6_ll, bnc->path_count,
				   bnc->nht_info, &bnc->resolved_prefix);
	}

	if (pi && is_route_parent_evpn(pi))
		bnc->is_evpn_gwip_nexthop = true;

	if (is_bgp_static_route && !CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE)) {
		SET_FLAG(bnc->flags, BGP_STATIC_ROUTE);

		/* If we're toggling the type, re-register */
		if ((CHECK_FLAG(bgp_route->flags, BGP_FLAG_IMPORT_CHECK))
		    && !CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE_EXACT_MATCH)) {
			SET_FLAG(bnc->flags, BGP_STATIC_ROUTE_EXACT_MATCH);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		} else if ((!CHECK_FLAG(bgp_route->flags,
					BGP_FLAG_IMPORT_CHECK))
			   && CHECK_FLAG(bnc->flags,
					 BGP_STATIC_ROUTE_EXACT_MATCH)) {
			UNSET_FLAG(bnc->flags, BGP_STATIC_ROUTE_EXACT_MATCH);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		}
	}
	/* When nexthop is already known, but now requires 'connected'
	 * resolution,
	 * re-register it. The reverse scenario where the nexthop currently
	 * requires
	 * 'connected' resolution does not need a re-register (i.e., we treat
	 * 'connected-required' as an override) except in the scenario where
	 * this
	 * is actually a case of tracking a peer for connectivity (e.g., after
	 * disable connected-check).
	 * NOTE: We don't track the number of paths separately for 'connected-
	 * required' vs 'connected-not-required' as this change is not a common
	 * scenario.
	 */
	else if (connected && !CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED)) {
		SET_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
	} else if (peer && !connected
		   && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED)) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
	}
	if (peer && (bnc->ifindex_ipv6_ll != ifindex)) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		bnc->ifindex_ipv6_ll = ifindex;
	}
	if (bgp_route->inst_type == BGP_INSTANCE_TYPE_VIEW) {
		SET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
		SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
	} else if (!CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED)
		   && !is_default_host_route(&bnc->prefix))
		register_zebra_rnh(bnc);

	if (pi && pi->nexthop != bnc) {
		/* Unlink from existing nexthop cache, if any. This will also
		 * free
		 * the nexthop cache entry, if appropriate.
		 */
		bgp_unlink_nexthop(pi);

		/* updates NHT pi list reference */
		path_nh_map(pi, bnc, true);

		bpi_ultimate = bgp_get_imported_bpi_ultimate(pi);
		if (bpi_ultimate != pi && safi == SAFI_UNICAST &&
		    (CHECK_FLAG(bgp_route->af_flags[afi][SAFI_UNICAST],
				BGP_CONFIG_VRF_TO_VRF_IMPORT) ||
		     CHECK_FLAG(bgp_route->af_flags[afi][SAFI_UNICAST],
				BGP_CONFIG_VRF_TO_VRF_EXPORT)))
			/* import does not require any valid MPLS label */
			SET_FLAG(bnc->flags, BGP_NEXTHOP_ULTIMATE);

		if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID) && bnc->metric)
			(bgp_path_info_extra_get(bpi_ultimate))->igpmetric =
				bnc->metric;
		else if (bpi_ultimate->extra)
			bpi_ultimate->extra->igpmetric = 0;
	} else if (peer) {
		/*
		 * Let's not accidentally save the peer data for a peer
		 * we are going to throw away in a second or so.
		 * When we come back around we'll fix up this
		 * data properly in replace_nexthop_by_peer
		 */
		if (peer_is_config_node(peer))
			bnc->nht_info = (void *)peer; /* NHT peer reference */
	}

	/*
	 * We are cheating here.  Views have no associated underlying
	 * ability to detect nexthops.  So when we have a view
	 * just tell everyone the nexthop is valid
	 */
	if (bgp_route->inst_type == BGP_INSTANCE_TYPE_VIEW)
		return 1;
	else if (safi == SAFI_UNICAST && pi &&
		 pi->sub_type == BGP_ROUTE_IMPORTED &&
		 CHECK_FLAG(bnc->flags, BGP_NEXTHOP_ULTIMATE))
		return bgp_isvalid_nexthop(bnc);
	else if (safi == SAFI_UNICAST && pi &&
		 pi->sub_type == BGP_ROUTE_IMPORTED &&
		 BGP_PATH_INFO_NUM_LABELS(pi) && !bnc->is_evpn_gwip_nexthop)
		return bgp_isvalid_nexthop_for_l3vpn(bnc, pi);
	else if (safi == SAFI_MPLS_VPN && pi &&
		 pi->sub_type != BGP_ROUTE_IMPORTED)
		/* avoid not redistributing mpls vpn routes */
		return 1;
	else
		/* mpls-vpn routes with BGP_ROUTE_IMPORTED subtype */
		return (bgp_isvalid_nexthop(bnc));
}

void bgp_delete_connected_nexthop(afi_t afi, struct peer *peer)
{
	struct bgp_nexthop_cache *bnc;
	struct prefix p;
	ifindex_t ifindex = 0;

	if (!peer)
		return;

	if (!sockunion2hostprefix(&peer->connection->su, &p)) {
		/*
		 * If peer->connection->su is cleared before peer deletion,
		 * find the bnc whose nht_info matches the peer and free it.
		 */
		bnc = bgp_find_ipv6_nexthop_matching_peer(peer);
	} else {
		/*
		 * Gather the ifindex for if up/down events to be
		 * tagged into this fun
		 */
		if (afi == AFI_IP6 && peer->conf_if &&
		    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
			ifindex = peer->connection->su.sin6.sin6_scope_id;
		bnc = bnc_find(&peer->bgp->nexthop_cache_table[family2afi(p.family)], &p, 0,
			       ifindex);
	}

	if (!bnc) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug(
				"Cannot find connected NHT node for peer %s(%s)",
				peer->host, peer->bgp->name_pretty);
		return;
	}

	if (bnc->nht_info != peer) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug(
				"Connected NHT %p node for peer %s(%s) points to %p",
				bnc, peer->host, bnc->bgp->name_pretty,
				bnc->nht_info);
		return;
	}

	bnc->nht_info = NULL;

	if (LIST_EMPTY(&(bnc->paths))) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug(
				"Freeing connected NHT node %p for peer %s(%s)",
				bnc, peer->host, bnc->bgp->name_pretty);
		unregister_zebra_rnh(bnc);
		bnc_free(bnc);
	}
}

static void bgp_bnc_mark_nht_important(struct bgp_nexthop_cache *bnc, struct zapi_route *nhr)
{
	struct bgp *bgp = bnc->bgp;
	afi_t afi = family2afi(nhr->prefix.family);
	struct bgp_table *table = bgp->rib[afi][nhr->safi];
	struct bgp_dest *dest;

	if (nhr->type != ZEBRA_ROUTE_BGP)
		return;

	if (!table)
		return;

	/*
	 * If the old resolved prefix is the same as the new resolved prefix
	 * nothing to mark here, move along
	 */
	if (prefix_same(&bnc->resolved_prefix, &nhr->prefix))
		return;

	dest = bgp_afi_node_get(table, afi, nhr->safi, &bnc->resolved_prefix, NULL);
	if (dest) {
		UNSET_FLAG(dest->flags, BGP_NODE_NHT_RESOLVED_NODE);
		bgp_dest_unlock_node(dest);
	}

	dest = bgp_afi_node_get(table, afi, nhr->safi, &nhr->prefix, NULL);
	if (!dest)
		return;

	SET_FLAG(dest->flags, BGP_NODE_NHT_RESOLVED_NODE);
	bgp_dest_unlock_node(dest);
}

static bool bgp_aigp_nexthop_cache_changed(struct bgp_nexthop_cache *bnc);

static void bgp_process_nexthop_update(struct bgp_nexthop_cache *bnc,
				       struct zapi_route *nhr,
				       bool import_check)
{
	struct nexthop *nexthop;
	struct nexthop *oldnh;
	struct nexthop *nhlist_head = NULL;
	struct nexthop *nhlist_tail = NULL;
	int i;
	bool evpn_resolved = false;

	bnc->last_update = monotime(NULL);
	bnc->change_flags = 0;

	/* debug print the input */
	if (BGP_DEBUG(nht, NHT)) {
		char bnc_buf[BNC_FLAG_DUMP_SIZE];

		zlog_debug("%s(%u): Rcvd NH update %pFX(%u)(%u) - metric %d/%d #nhops %d/%d flags %s redistributing protocol %s",
			   bnc->bgp->name_pretty, bnc->bgp->vrf_id, &nhr->prefix,
			   bnc->ifindex_ipv6_ll, bnc->srte_color, nhr->metric, bnc->metric,
			   nhr->nexthop_num, bnc->nexthop_num,
			   bgp_nexthop_dump_bnc_flags(bnc, bnc_buf, sizeof(bnc_buf)),
			   zebra_route_string(nhr->type));
	}

	bgp_bnc_mark_nht_important(bnc, nhr);

	if (nhr->metric != bnc->metric)
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED);

	if (nhr->nexthop_num != bnc->nexthop_num)
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);

	if (import_check && (nhr->type == ZEBRA_ROUTE_BGP ||
			     !prefix_same(&bnc->prefix, &nhr->prefix))) {
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);

		bnc_nexthop_free(bnc);
		bnc->nexthop = NULL;

		if (BGP_DEBUG(nht, NHT))
			zlog_debug(
				"%s: Import Check does not resolve to the same prefix for %pFX received %pFX or matching route is BGP",
				__func__, &bnc->prefix, &nhr->prefix);
	} else if (nhr->nexthop_num) {
		struct peer *peer = bnc->nht_info;

		if ((bnc->resolved_type == ZEBRA_ROUTE_BGP || nhr->type == ZEBRA_ROUTE_BGP) &&
		    (bnc->resolved_type != nhr->type ||
		     !prefix_same(&bnc->resolved_prefix, &nhr->prefix)))
			SET_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED);

		bnc_set_resolved(bnc, nhr->type, &nhr->prefix);

		/* notify bgp fsm if nbr ip goes from invalid->valid */
		if (!bnc->nexthop_num)
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);

		if (!bnc->is_evpn_gwip_nexthop)
			SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		bnc->metric = nhr->metric;
		bnc->nexthop_num = nhr->nexthop_num;

		UNSET_FLAG(bnc->flags,
			   BGP_NEXTHOP_LABELED_VALID); /* check below */

		for (i = 0; i < nhr->nexthop_num; i++) {
			int num_labels = 0;

			nexthop = nexthop_from_zapi_nexthop(&nhr->nexthops[i]);

			/*
			 * Turn on RA for the v6 nexthops
			 * we receive from bgp.  This is to allow us
			 * to work with v4 routing over v6 nexthops
			 */
			if (peer && !peer->ifp &&
			    CHECK_FLAG(peer->flags, PEER_FLAG_CAPABILITY_ENHE) &&
			    !CHECK_FLAG(bnc->bgp->flags,
					BGP_FLAG_IPV6_NO_AUTO_RA) &&
			    nhr->prefix.family == AF_INET6 &&
			    nexthop->type != NEXTHOP_TYPE_BLACKHOLE) {
				struct interface *ifp;

				ifp = if_lookup_by_index(nexthop->ifindex,
							 nexthop->vrf_id);
				if (ifp)
					zclient_send_interface_radv_req(
						bgp_zclient, nexthop->vrf_id, ifp,
						true,
						BGP_UNNUM_DEFAULT_RA_INTERVAL);
			}
			/* There is at least one label-switched path */
			if (nexthop->nh_label &&
				nexthop->nh_label->num_labels) {
				SET_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID);
				num_labels = nexthop->nh_label->num_labels;
			}

			if (BGP_DEBUG(nht, NHT)) {
				char buf[NEXTHOP_STRLEN];
				zlog_debug(
					"    nhop via %s (%d labels)",
					nexthop2str(nexthop, buf, sizeof(buf)),
					num_labels);
			}

			if (nhlist_tail) {
				nhlist_tail->next = nexthop;
				nhlist_tail = nexthop;
			} else {
				nhlist_tail = nexthop;
				nhlist_head = nexthop;
			}

			/* No need to evaluate the nexthop if we have already
			 * determined
			 * that there has been a change.
			 */
			if (CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED))
				continue;

			for (oldnh = bnc->nexthop; oldnh; oldnh = oldnh->next)
				if (nexthop_same(oldnh, nexthop))
					break;

			if (!oldnh)
				SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
		}
		bnc_nexthop_free(bnc);
		bnc->nexthop = nhlist_head;

		/*
		 * Gateway IP nexthop is L3 reachable. Mark it as
		 * BGP_NEXTHOP_VALID only if it is recursively resolved with a
		 * remote EVPN RT-2.
		 * Else, mark it as BGP_NEXTHOP_EVPN_INCOMPLETE.
		 * When its mapping with EVPN RT-2 is established, unset
		 * BGP_NEXTHOP_EVPN_INCOMPLETE and set BGP_NEXTHOP_VALID.
		 */
		if (bnc->is_evpn_gwip_nexthop) {
			evpn_resolved = bgp_evpn_is_gateway_ip_resolved(bnc);

			if (BGP_DEBUG(nht, NHT))
				zlog_debug(
					"EVPN gateway IP %pFX recursive MAC/IP lookup %s",
					&bnc->prefix,
					(evpn_resolved ? "successful"
						       : "failed"));

			if (evpn_resolved) {
				SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
				UNSET_FLAG(bnc->flags,
					   BGP_NEXTHOP_EVPN_INCOMPLETE);
				SET_FLAG(bnc->change_flags,
					 BGP_NEXTHOP_MACIP_CHANGED);
			} else {
				SET_FLAG(bnc->flags,
					 BGP_NEXTHOP_EVPN_INCOMPLETE);
				UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
			}
		}
	} else {
		bnc_set_resolved(bnc, ZEBRA_ROUTE_SYSTEM, NULL);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_LABELED_VALID);
		bnc->nexthop_num = nhr->nexthop_num;

		/* notify bgp fsm if nbr ip goes from valid->invalid */
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);

		bnc_nexthop_free(bnc);
		bnc->nexthop = NULL;
	}

	if (bgp_aigp_nexthop_cache_changed(bnc))
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED);

	evaluate_paths(bnc);
}

static void bgp_nht_ifp_table_handle(struct bgp *bgp,
				     struct bgp_nexthop_cache_head *table,
				     struct interface *ifp, bool up)
{
	struct bgp_nexthop_cache *bnc;

	if (ifp->ifindex == IFINDEX_INTERNAL) {
		zlog_warn("%s: The interface %s ignored", __func__, ifp->name);
		return;
	}

	frr_each (bgp_nexthop_cache, table, bnc) {
		if (!(bnc->nexthop_num == 1 && bnc->nexthop &&
		      bnc->nexthop->ifindex == ifp->ifindex) &&
		    (bnc->ifindex_ipv6_ll != ifp->ifindex))
			continue;

		bnc->last_update = monotime(NULL);
		bnc->change_flags = 0;

		/*
		 * For interface based routes ( ala the v6 LL routes
		 * that this was written for ) the metric received
		 * for the connected route is 0 not 1.
		 */
		bnc->metric = 0;
		if (up) {
			struct nexthop *nh;

			/* Clear PEER_NOTIFIED so evaluate_paths() always
			 * re-notifies the FSM on an UP transition.
			 */
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);
			SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
			SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);

			bnc_nexthop_free(bnc);
			nh = nexthop_new();
			nh->type = NEXTHOP_TYPE_IFINDEX;
			nh->ifindex = ifp->ifindex;
			nh->vrf_id = ifp->vrf->vrf_id;
			bnc->nexthop = nh;
			bnc->nexthop_num = 1;
		} else {
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
			SET_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED);
			bnc_nexthop_free(bnc);
			bnc->nexthop = NULL;
			bnc->nexthop_num = 0;
		}

		evaluate_paths(bnc);
	}
}
static void bgp_nht_ifp_handle(struct interface *ifp, bool up)
{
	struct bgp *bgp;

	bgp = ifp->vrf->info;
	if (!bgp)
		return;

	if (!up)
		bgp_clearing_batch_begin(bgp);

	bgp_nht_ifp_table_handle(bgp, &bgp->nexthop_cache_table[AFI_IP], ifp,
				 up);
	bgp_nht_ifp_table_handle(bgp, &bgp->import_check_table[AFI_IP], ifp,
				 up);
	bgp_nht_ifp_table_handle(bgp, &bgp->nexthop_cache_table[AFI_IP6], ifp,
				 up);
	bgp_nht_ifp_table_handle(bgp, &bgp->import_check_table[AFI_IP6], ifp,
				 up);

	if (!up)
		bgp_clearing_batch_end_event_start(bgp);
}

void bgp_nht_ifp_up(struct interface *ifp)
{
	bgp_nht_ifp_handle(ifp, true);
}

void bgp_nht_ifp_down(struct interface *ifp)
{
	bgp_nht_ifp_handle(ifp, false);
}

static void bgp_nht_ifp_initial(struct event *event)
{
	ifindex_t ifindex = EVENT_VAL(event);
	struct bgp *bgp = EVENT_ARG(event);
	struct interface *ifp = if_lookup_by_index(ifindex, bgp->vrf_id);

	if (!ifp)
		return;

	if (BGP_DEBUG(nht, NHT))
		zlog_debug(
			"Handle NHT initial update for Intf %s(%d) status %s",
			ifp->name, ifp->ifindex, if_is_up(ifp) ? "up" : "down");

	if (if_is_up(ifp))
		bgp_nht_ifp_up(ifp);
	else
		bgp_nht_ifp_down(ifp);
}

/*
 * So the bnc code has the ability to handle interface up/down
 * events to properly handle v6 LL peering.
 * What is happening here:
 * The event system for peering expects the nht code to
 * report on the tracking events after we move to active
 * So let's give the system a chance to report on that event
 * in a manner that is expected.
 */
void bgp_nht_interface_events(struct peer *peer)
{
	struct bgp *bgp = peer->bgp;
	struct bgp_nexthop_cache_head *table;
	struct bgp_nexthop_cache *bnc;
	struct prefix p;
	ifindex_t ifindex = 0;

	if (!IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
		return;

	if (!sockunion2hostprefix(&peer->connection->su, &p))
		return;
	/*
	 * Gather the ifindex for if up/down events to be
	 * tagged into this fun
	 */
	if (peer->conf_if &&
	    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
		ifindex = peer->connection->su.sin6.sin6_scope_id;

	table = &bgp->nexthop_cache_table[AFI_IP6];
	bnc = bnc_find(table, &p, 0, ifindex);
	if (!bnc)
		return;

	if (bnc->ifindex_ipv6_ll)
		event_add_event(bm->master, bgp_nht_ifp_initial, bnc->bgp,
				bnc->ifindex_ipv6_ll, NULL);
}

void bgp_nexthop_update(struct vrf *vrf, struct prefix *match,
			struct zapi_route *nhr)
{
	struct bgp_nexthop_cache_head *tree = NULL;
	struct bgp_nexthop_cache *bnc_nhc, *bnc_import;
	struct bgp *bgp, *bgp_default;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	safi_t safi;
	afi_t afi;

	if (!vrf->info) {
		flog_err(EC_BGP_NH_UPD,
			 "parse nexthop update: instance not found for vrf_id %u",
			 vrf->vrf_id);
		return;
	}

	bgp = (struct bgp *)vrf->info;
	afi = family2afi(match->family);
	tree = &bgp->nexthop_cache_table[afi];

	bnc_nhc = bnc_find(tree, match, nhr->srte_color, 0);
	if (bnc_nhc)
		bgp_process_nexthop_update(bnc_nhc, nhr, false);
	else if (BGP_DEBUG(nht, NHT))
		zlog_debug("parse nexthop update %pFX(%u)(%s): bnc info not found for nexthop cache",
			   &nhr->prefix, nhr->srte_color,
			   bgp->name_pretty);

	tree = &bgp->import_check_table[afi];

	bnc_import = bnc_find(tree, match, nhr->srte_color, 0);
	if (bnc_import) {
		bgp_process_nexthop_update(bnc_import, nhr, true);

		bgp_default = bgp_get_default();
		safi = nhr->safi;
		if (bgp != bgp_default && bgp->rib[afi][safi]) {
			dest = bgp_afi_node_get(bgp->rib[afi][safi], afi, safi,
						match, NULL);

			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next)
				if (pi->peer == bgp->peer_self &&
				    pi->type == ZEBRA_ROUTE_BGP &&
				    pi->sub_type == BGP_ROUTE_STATIC)
					vpn_leak_from_vrf_update(bgp_default,
								 bgp, pi);
			bgp_dest_unlock_node(dest);
		}
	} else if (BGP_DEBUG(nht, NHT))
		zlog_debug("parse nexthop update %pFX(%u)(%s): bnc info not found for import check",
			   &nhr->prefix, nhr->srte_color,
			   bgp->name_pretty);

	/*
	 * HACK: if any BGP route is dependant on an SR-policy that doesn't
	 * exist, zebra will never send NH updates relative to that policy. In
	 * that case, whenever we receive an update about a colorless NH, update
	 * the corresponding colorful NHs that share the same endpoint but that
	 * are inactive. This ugly hack should work around the problem at the
	 * cost of a performance pernalty. Long term, what should be done is to
	 * make zebra's RNH subsystem aware of SR-TE colors (like bgpd is),
	 * which should provide a better infrastructure to solve this issue in
	 * a more efficient and elegant way.
	 *
	 * The walk below is only useful when colored entries exist. The
	 * cache tree is keyed by (srte_color, ifindex, prefix), so colored
	 * entries always sort at the end of the tree: if the last entry is
	 * colorless, there is no colored entry at all and the walk can be
	 * skipped. Without this check, every colorless NH update walks the
	 * whole table for nothing, which makes convergence O(N^2) in the
	 * number of tracked nexthops for deployments not using SR-TE.
	 */
	if (nhr->srte_color == 0) {
		struct bgp_nexthop_cache *bnc_iter;

		bnc_iter = bgp_nexthop_cache_last(&bgp->nexthop_cache_table[afi]);
		if (!bnc_iter || bnc_iter->srte_color == 0)
			return;

		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi],
			  bnc_iter) {
			if (!prefix_same(match, &bnc_iter->prefix) ||
			    bnc_iter->srte_color == 0)
				continue;

			bgp_process_nexthop_update(bnc_iter, nhr, false);
		}
	}
}

/*
 * Cleanup nexthop registration and status information for BGP nexthops
 * pertaining to this VRF. This is invoked upon VRF deletion.
 */
void bgp_cleanup_nexthops(struct bgp *bgp)
{
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++) {
		struct bgp_nexthop_cache *bnc;

		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi],
			  bnc) {
			/* Clear relevant flags. */
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);
			UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
		}
	}
}

/**
 * make_prefix - make a prefix structure from the path (essentially
 * path's node.
 */
/* Whether an SRv6 SID belongs to a local SRv6 locator */
static bool bgp_nht_srv6_sid_is_local(struct bgp *bgp, int afi, const struct in6_addr *sid)
{
	struct prefix_ipv6 sid_prefix = {
		.family = AF_INET6,
		.prefixlen = IPV6_MAX_BITLEN,
		.prefix = *sid,
	};

	if (bgp->vpn_policy[afi].tovpn_sid_locator && bgp->vpn_policy[afi].tovpn_sid)
		return prefix_match(&bgp->vpn_policy[afi].tovpn_sid_locator->prefix, &sid_prefix);
	if (bgp->tovpn_sid_locator && bgp->tovpn_sid)
		return prefix_match(&bgp->tovpn_sid_locator->prefix, &sid_prefix);
	if (bgp->srv6_unicast[afi].sid_locator && bgp->srv6_unicast[afi].sid)
		return prefix_match(&bgp->srv6_unicast[afi].sid_locator->prefix, &sid_prefix);

	return false;
}

static bool make_prefix(int afi, struct bgp_path_info *pi, struct prefix *p,
			struct bgp *bgp_nexthop, struct bgp_path_info *source_pi)
{

	int is_bgp_static = ((pi->type == ZEBRA_ROUTE_BGP)
			     && (pi->sub_type == BGP_ROUTE_STATIC))
				    ? 1
				    : 0;
	struct bgp_dest *net = pi->net;
	const struct prefix *p_orig = bgp_dest_get_prefix(net);
	struct in_addr ipv4;
	struct peer *peer;
	struct attr *attr;

	if (source_pi) {
		attr = source_pi->attr;
		peer = source_pi->peer;
	} else {
		peer = pi->peer;
		attr = pi->attr;
	}

	if (p_orig->family == AF_FLOWSPEC) {
		if (!peer)
			return false;
		return bgp_flowspec_get_first_nh(peer->bgp, pi, p, afi);
	}
	memset(p, 0, sizeof(struct prefix));
	switch (afi) {
	case AFI_IP:
		p->family = AF_INET;
		if (is_bgp_static) {
			p->u.prefix4 = p_orig->u.prefix4;
			p->prefixlen = p_orig->prefixlen;
		} else {
			if (IS_MAPPED_IPV6(&attr->mp_nexthop_global)) {
				ipv4_mapped_ipv6_to_ipv4(&attr->mp_nexthop_global, &ipv4);
				p->u.prefix4 = ipv4;
				p->prefixlen = IPV4_MAX_BITLEN;
			} else {
				if (p_orig->family == AF_EVPN)
					p->u.prefix4 = attr->mp_nexthop_global_in;
				else
					p->u.prefix4 = attr->nexthop;
				p->prefixlen = IPV4_MAX_BITLEN;
			}
		}
		break;
	case AFI_IP6: {
		struct bgp_attr_srv6_service *srv6_l2service =
			p_orig->family == AF_EVPN ? bgp_attr_get_srv6_l2service(pi->attr) : NULL;
		struct bgp_attr_srv6_service *srv6_l3service =
			bgp_attr_get_srv6_l3service(pi->attr);

		if (srv6_l2service &&
		    bgp_nht_srv6_sid_is_local(bgp_nexthop, afi, &srv6_l2service->sid))
			srv6_l2service = NULL;
		if (srv6_l3service &&
		    bgp_nht_srv6_sid_is_local(bgp_nexthop, afi, &srv6_l3service->sid))
			srv6_l3service = NULL;

		p->family = AF_INET6;
		if (srv6_l2service) {
			p->prefixlen = IPV6_MAX_BITLEN;
			bgp_path_info_srv6_sid_transposed(p_orig, pi, srv6_l2service,
							  BGP_PREFIX_SID_SRV6_L2_SERVICE,
							  SAFI_EVPN, &p->u.prefix6);
		} else if (srv6_l3service) {
			p->prefixlen = IPV6_MAX_BITLEN;
			if (srv6_l3service->transposition_len != 0 && BGP_PATH_INFO_NUM_LABELS(pi)) {
				IPV6_ADDR_COPY(&p->u.prefix6, &srv6_l3service->sid);
				transpose_sid(&p->u.prefix6,
					      decode_label(&pi->extra->labels->label[0]),
					      srv6_l3service->transposition_offset,
					      srv6_l3service->transposition_len,
					      BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL);
			} else
				IPV6_ADDR_COPY(&(p->u.prefix6), &(srv6_l3service->sid));
		} else if (is_bgp_static) {
			p->u.prefix6 = p_orig->u.prefix6;
			p->prefixlen = p_orig->prefixlen;
		} else if (attr) {
			/* If we receive MP_REACH nexthop with ::(LL)
			 * or LL(LL), use LL address as nexthop cache.
			 */
			if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL &&
			    (IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_global) ||
			     IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global)))
				p->u.prefix6 = attr->mp_nexthop_local;
			/* If we receive MR_REACH with (GA)::(LL)
			 * then check for route-map to choose GA or LL
			 */
			else if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) {
				if (CHECK_FLAG(attr->nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL))
					p->u.prefix6 = attr->mp_nexthop_global;
				else
					p->u.prefix6 = attr->mp_nexthop_local;
			} else if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL &&
				   IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global)) {
				/* If we receive MP_REACH with GUA as LL, we should
				 * check if we have Link-Local Next Hop capability also.
				 */
				if (!PEER_HAS_LINK_LOCAL_CAPABILITY(peer)) {
					zlog_warn("%s: received IPv6 global next-hop as Link-Local, but no capability exchanged",
						  __func__);
					p->u.prefix6 = attr->mp_nexthop_global;
				} else {
					p->u.prefix6 = attr->mp_nexthop_global;
					p->prefixlen = IPV6_MAX_BITLEN;
					return false;
				}
			} else
				p->u.prefix6 = attr->mp_nexthop_global;
			p->prefixlen = IPV6_MAX_BITLEN;
		}
		break;
	}
	default:
		if (BGP_DEBUG(nht, NHT)) {
			zlog_debug(
				"%s: Attempting to make prefix with unknown AFI %d (not %d or %d)",
				__func__, afi, AFI_IP, AFI_IP6);
		}
		break;
	}
	return true;
}

/**
 * sendmsg_zebra_rnh -- Format and send a nexthop register/Unregister
 *   command to Zebra.
 * ARGUMENTS:
 *   struct bgp_nexthop_cache *bnc -- the nexthop structure.
 *   int command -- command to send to zebra
 * RETURNS:
 *   void.
 */
static void sendmsg_zebra_rnh(struct bgp_nexthop_cache *bnc, int command)
{
	bool match_p = false;
	bool resolve_via_default = false;
	int ret;

	if (!bgp_zclient)
		return;

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bnc->bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: No zebra instance to talk to, not installing NHT entry",
				__func__);
		return;
	}

	if (!bgp_zebra_num_connects()) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: We have not connected yet, cannot send nexthops",
				__func__);
	}
	if (command == ZEBRA_NEXTHOP_REGISTER) {
		if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_CONNECTED))
			match_p = true;
		if (CHECK_FLAG(bnc->flags, BGP_STATIC_ROUTE_EXACT_MATCH))
			resolve_via_default = true;
	}

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: sending cmd %s for %pFX (vrf %s)", __func__,
			   zserv_command_string(command), &bnc->prefix,
			   bnc->bgp->name_pretty);

	ret = zclient_send_rnh(bgp_zclient, command, &bnc->prefix, SAFI_UNICAST,
			       match_p, resolve_via_default,
			       bnc->bgp->vrf_id);
	if (ret == ZCLIENT_SEND_FAILURE) {
		flog_warn(EC_BGP_ZEBRA_SEND,
			  "sendmsg_nexthop: zclient_send_message() failed");
		return;
	}

	if (command == ZEBRA_NEXTHOP_REGISTER)
		SET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
	else if (command == ZEBRA_NEXTHOP_UNREGISTER)
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
	return;
}

/**
 * register_zebra_rnh - register a NH/route with Zebra for notification
 *    when the route or the route to the nexthop changes.
 * ARGUMENTS:
 *   struct bgp_nexthop_cache *bnc
 * RETURNS:
 *   void.
 */
static void register_zebra_rnh(struct bgp_nexthop_cache *bnc)
{
	/* Check if we have already registered */
	if (CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED))
		return;

	if (bnc->ifindex_ipv6_ll) {
		SET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
		/*
		 * Explicit LL peers (conf_if set) already get validated
		 * via bgp_nht_interface_events(), so this is a no-op
		 * for them.  Global-address peers with LL nexthops do
		 * not go through that path, so they need this.
		 */
		event_add_event(bm->master, bgp_nht_ifp_initial, bnc->bgp, bnc->ifindex_ipv6_ll,
				NULL);
		return;
	}

	sendmsg_zebra_rnh(bnc, ZEBRA_NEXTHOP_REGISTER);
}

/**
 * unregister_zebra_rnh -- Unregister the route/nexthop from Zebra.
 * ARGUMENTS:
 *   struct bgp_nexthop_cache *bnc
 * RETURNS:
 *   void.
 */
static void unregister_zebra_rnh(struct bgp_nexthop_cache *bnc)
{
	struct bgp_nexthop_cache *import;
	struct bgp_nexthop_cache *nexthop;

	struct bgp *bgp = bnc->bgp;

	/* Check if we have already registered */
	if (!CHECK_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED))
		return;

	if (bnc->ifindex_ipv6_ll) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_REGISTERED);
		return;
	}

	import = bnc_find(&bgp->import_check_table[bnc->afi], &bnc->prefix, 0,
			  0);
	nexthop = bnc_find(&bgp->nexthop_cache_table[bnc->afi], &bnc->prefix, 0,
			   0);

	/*
	 * If this entry has both a import and a nexthop entry
	 * then let's not send the unregister quite as of yet
	 * wait until we only have 1 left
	 */
	if (import && nexthop)
		return;

	sendmsg_zebra_rnh(bnc, ZEBRA_NEXTHOP_UNREGISTER);
}

/*
 * Handle a GR-helper-context stale path whose tracked nexthop has just
 * become unreachable.
 *
 * RFC 4724 §4.2 allows the receiving speaker to delete stale routes from
 * a restarting peer once it determines the peer's forwarding state is no
 * longer viable.  A nexthop going unreachable is such a determination:
 * the link went down, so the peer's forwarding state was not preserved.
 *
 * BGP_PATH_STALE is also set during RFC 7313 Enhanced Route Refresh, so
 * we additionally gate on the GR-specific markers
 * (PEER_STATUS_NSF_WAIT, peer->nsf[afi][safi]) to apply this only in the
 * GR helper context.
 *
 * SAFI_UNREACH has no forwarding state.  Per
 * draft-tantsura-idr-unreachability-safi GR semantics, stale routes
 * MUST NOT be withdrawn here; they are retained until EoR is received
 * or the peer's Restart Time expires.
 *
 * Returns true if the path was handled (retained or deleted) and the
 * caller should advance to the next path; false if the path is not in
 * GR helper context and the caller should continue with normal
 * NH-unreachable handling.
 */
static bool bgp_nht_handle_gr_stale_nh_unreach(struct bgp_path_info *path,
					       struct bgp_nexthop_cache *bnc,
					       struct bgp_dest *dest,
					       const struct prefix *p,
					       struct bgp *bgp_path, afi_t afi,
					       safi_t safi)
{
	if (!CHECK_FLAG(path->flags, BGP_PATH_STALE))
		return false;
	if (!CHECK_FLAG(path->peer->sflags, PEER_STATUS_NSF_WAIT))
		return false;
	if (!path->peer->nsf[afi][safi])
		return false;

	if (safi == SAFI_UNREACH) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%pBP NH %pFX unreachable.  Retaining stale path for %pFX in %s",
				   path->peer, &bnc->prefix, p,
				   get_afi_safi_str(afi, safi, false));
		return true;
	}

	if (bgp_debug_neighbor_events(path->peer))
		zlog_debug("%pBP NH %pFX unreachable and path stale (GR helper), deleting %pFX",
			   path->peer, &bnc->prefix, p);
	if (safi == SAFI_EVPN &&
	    bgp_evpn_is_prefix_nht_supported(bgp_dest_get_prefix(dest)))
		bgp_evpn_unimport_route(bgp_path, afi, safi,
					bgp_dest_get_prefix(dest), path);
	if (safi == SAFI_UNICAST &&
	    bgp_path->inst_type != BGP_INSTANCE_TYPE_VIEW)
		vpn_leak_from_vrf_withdraw(bgp_get_default(), bgp_path, path);
	bgp_rib_remove(dest, path, path->peer, afi, safi);
	return true;
}

#define BGP_AIGP_RECURSION_DEPTH_MAX 8

/* Distance to the nexthop of a path, RFC 7311 section 3.4.3 steps 4 to 8 */
static enum bgp_aigp_nexthop bgp_aigp_nexthop_distance(struct bgp_path_info *bpi,
						       uint64_t *distance, unsigned int depth)
{
	struct bgp_nexthop_cache *bnc = bpi->nexthop;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *resolving;
	struct bgp_table *table;
	enum bgp_aigp_nexthop ret;
	uint64_t next;

	if (!bnc || bnc->resolved_type != ZEBRA_ROUTE_BGP) {
		*distance = bpi->extra ? bpi->extra->igpmetric : 0;
		return BGP_AIGP_NEXTHOP_DISTANCE;
	}

	if (depth >= BGP_AIGP_RECURSION_DEPTH_MAX) {
		if (BGP_DEBUG(nht, NHT))
			zlog_debug("%s: nexthop %pFX resolved by more than %u BGP routes, AIGP not passed on",
				   __func__, &bnc->prefix, BGP_AIGP_RECURSION_DEPTH_MAX);
		return BGP_AIGP_NEXTHOP_NOT_PASSED_ON;
	}

	table = bnc->bgp->rib[family2afi(bnc->resolved_prefix.family)][SAFI_UNICAST];
	if (!table)
		return BGP_AIGP_NEXTHOP_UNKNOWN;

	dest = bgp_node_lookup(table, &bnc->resolved_prefix);
	if (!dest)
		return BGP_AIGP_NEXTHOP_UNKNOWN;

	for (resolving = bgp_dest_get_bgp_path_info(dest); resolving; resolving = resolving->next)
		if (CHECK_FLAG(resolving->flags, BGP_PATH_SELECTED))
			break;

	if (!resolving)
		return BGP_AIGP_NEXTHOP_UNKNOWN;

	if (!bgp_attr_exists(resolving->attr, BGP_ATTR_AIGP))
		return BGP_AIGP_NEXTHOP_NOT_PASSED_ON;

	ret = bgp_aigp_nexthop_distance(resolving, &next, depth + 1);
	if (ret != BGP_AIGP_NEXTHOP_DISTANCE)
		return ret;

	*distance = bgp_aigp_metric_add(bgp_attr_get_aigp_metric(resolving->attr), next);
	return BGP_AIGP_NEXTHOP_DISTANCE;
}

/*
 * Returns false if the nexthop is resolved by a BGP route without AIGP
 * attribute, or by more than BGP_AIGP_RECURSION_DEPTH_MAX BGP routes: the
 * received AIGP attribute must not be advertised. A path received without
 * AIGP attribute gets it from the outbound route-map: this AIGP attribute is
 * originated (RFC 7311 section 3.4.1), and is kept. While a BGP route
 * resolving the nexthop has no selected path, the IGP metric of the nexthop
 * is added, and the AIGP attribute is kept rather than withdrawn.
 */
bool bgp_aigp_metric_total(struct bgp_path_info *bpi, const struct attr *attr, uint64_t *aigp)
{
	struct bgp_path_info *ultimate = bgp_get_imported_bpi_ultimate(bpi);
	uint64_t distance;

	*aigp = bgp_attr_get_aigp_metric(attr);

	/* Don't increment if it's locally sourced */
	if (ultimate->peer == ultimate->peer->bgp->peer_self)
		return true;

	switch (bgp_aigp_nexthop_distance(ultimate, &distance, 0)) {
	case BGP_AIGP_NEXTHOP_DISTANCE:
		break;
	case BGP_AIGP_NEXTHOP_UNKNOWN:
		distance = ultimate->extra ? ultimate->extra->igpmetric : 0;
		break;
	case BGP_AIGP_NEXTHOP_NOT_PASSED_ON:
		distance = ultimate->extra ? ultimate->extra->igpmetric : 0;
		*aigp = bgp_aigp_metric_add(*aigp, distance);
		return !bgp_attr_exists(bpi->attr, BGP_ATTR_AIGP);
	}

	*aigp = bgp_aigp_metric_add(*aigp, distance);
	return true;
}

/*
 * Returns true if the AIGP distance to the nexthop changed since the last
 * call. The paths using this nexthop must then be advertised again.
 */
static bool bgp_aigp_nexthop_cache_changed(struct bgp_nexthop_cache *bnc)
{
	struct bgp_path_info *path = LIST_FIRST(&bnc->paths);
	enum bgp_aigp_nexthop state = BGP_AIGP_NEXTHOP_UNKNOWN;
	uint64_t distance = 0;

	if (path && bnc->resolved_type == ZEBRA_ROUTE_BGP)
		state = bgp_aigp_nexthop_distance(path, &distance, 0);
	if (state != BGP_AIGP_NEXTHOP_DISTANCE)
		distance = 0;

	if (state == bnc->aigp_state && distance == bnc->aigp_distance)
		return false;

	bnc->aigp_state = state;
	bnc->aigp_distance = distance;
	return true;
}

/* The AIGP metric of the paths resolved by this route depends on its AIGP */
void bgp_aigp_nexthop_route_update(struct bgp *bgp, struct bgp_dest *dest)
{
	struct bgp_nexthop_cache ref = {};
	struct bgp_nexthop_cache *bnc;
	struct bgp_path_info *path;
	struct bgp_table *table;

	prefix_copy(&ref.resolved_prefix, bgp_dest_get_prefix(dest));

	for (bnc = bgp_nexthop_resolved_find_gteq(&bgp->nexthop_cache_resolved, &ref);
	     bnc && !prefix_cmp(&bnc->resolved_prefix, &ref.resolved_prefix);
	     bnc = bgp_nexthop_resolved_next(&bgp->nexthop_cache_resolved, bnc)) {
		if (!bgp_aigp_nexthop_cache_changed(bnc))
			continue;

		LIST_FOREACH (path, &bnc->paths, nh_thread) {
			if (CHECK_FLAG(path->flags, BGP_PATH_REMOVED) ||
			    CHECK_FLAG(path->flags, BGP_PATH_HISTORY))
				continue;

			table = bgp_dest_table(path->net);
			SET_FLAG(path->flags, BGP_PATH_IGP_CHANGED);
			bgp_process(table->bgp, path->net, path, table->afi, table->safi);
		}
	}
}

/**
 * evaluate_paths - Evaluate the paths/nets associated with a nexthop.
 * ARGUMENTS:
 *   struct bgp_nexthop_cache *bnc -- the nexthop structure.
 * RETURNS:
 *   void.
 */
void evaluate_paths(struct bgp_nexthop_cache *bnc)
{
	struct bgp_dest *dest;
	struct bgp_path_info *path;
	struct bgp_path_info *bpi_ultimate;
	int afi;
	struct peer *peer = (struct peer *)bnc->nht_info;
	struct bgp_table *table;
	safi_t safi;
	struct bgp *bgp_path;
	const struct prefix *p;

	if (BGP_DEBUG(nht, NHT)) {
		char bnc_buf[BNC_FLAG_DUMP_SIZE];
		char chg_buf[BNC_FLAG_DUMP_SIZE];

		zlog_debug(
			"NH update for %pFX(%d)(%u)(%s) - flags %s chgflags %s- evaluate paths",
			&bnc->prefix, bnc->ifindex_ipv6_ll, bnc->srte_color,
			bnc->bgp->name_pretty,
			bgp_nexthop_dump_bnc_flags(bnc, bnc_buf,
						   sizeof(bnc_buf)),
			bgp_nexthop_dump_bnc_change_flags(bnc, chg_buf,
							  sizeof(bnc_buf)));
	}

	LIST_FOREACH (path, &(bnc->paths), nh_thread) {
		dest = path->net;
		assert(dest && bgp_dest_table(dest));
		p = bgp_dest_get_prefix(dest);
		afi = family2afi(p->family);
		table = bgp_dest_table(dest);
		safi = table->safi;

		/*
		 * Currently when a peer goes down, bgp immediately sees this
		 * via the interface events (if it is directly connected).
		 * The peer-down queue processes the associated path infos in
		 * the future.  Meanwhile zebra sends a nexthop removal event
		 * to BGP too, triggering an evaluate_paths() walk that would
		 * redo work already scheduled on the peer-down queue.  Skip
		 * such paths here.
		 *
		 * Exception: GR-helper paths in a GR-covered (afi, safi) are
		 * intentionally retained and are not removed by the peer-down
		 * queue in bgp_clear_route_node().  Do not skip those paths
		 * here so that an NH-unreachable event can drop them per RFC
		 * 4724 §4.2 via bgp_nht_handle_gr_stale_nh_unreach().
		 */
		if (peer && path->peer == peer && !peer_established(peer->connection) &&
		    !(CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT) && peer->nsf[afi][safi]))
			continue;

		if (path->type == ZEBRA_ROUTE_BGP &&
		    (path->sub_type == BGP_ROUTE_NORMAL ||
		     path->sub_type == BGP_ROUTE_STATIC ||
		     path->sub_type == BGP_ROUTE_IMPORTED))
			/* evaluate the path */
			;
		else if (path->sub_type == BGP_ROUTE_REDISTRIBUTE) {
			/* evaluate the path for redistributed routes
			 * except those from VNC
			 */
			if ((path->type == ZEBRA_ROUTE_VNC) ||
			    (path->type == ZEBRA_ROUTE_VNC_DIRECT))
				continue;
		} else
			/* don't evaluate the path */
			continue;

		/*
		 * handle routes from other VRFs (they can have a
		 * nexthop in THIS VRF). bgp_path is the bgp instance
		 * that owns the route referencing this nexthop.
		 */
		bgp_path = table->bgp;

		/*
		 * Path becomes valid/invalid depending on whether the nexthop
		 * reachable/unreachable.
		 *
		 * In case of unicast routes that were imported from vpn
		 * and that have labels, they are valid only if there are
		 * nexthops with labels
		 *
		 * If the nexthop is EVPN gateway-IP,
		 * do not check for a valid label.
		 */

		bool bnc_is_valid_nexthop = false;
		bool old_path_valid = false;
		struct bgp_route_evpn *bre =
			bgp_attr_get_evpn_overlay(path->attr);

		if (safi == SAFI_UNICAST &&
		    path->sub_type == BGP_ROUTE_IMPORTED &&
		    BGP_PATH_INFO_NUM_LABELS(path) &&
		    !(bre && bre->type == OVERLAY_INDEX_GATEWAY_IP)) {
			bnc_is_valid_nexthop =
				bgp_isvalid_nexthop_for_l3vpn(bnc, path)
					? true
					: false;
		} else if (safi == SAFI_MPLS_VPN &&
			   path->sub_type != BGP_ROUTE_IMPORTED) {
			/* avoid not redistributing mpls vpn routes */
			bnc_is_valid_nexthop = true;
		} else {
			/* mpls-vpn routes with BGP_ROUTE_IMPORTED subtype */
			if (bgp_update_martian_nexthop(
				    bnc->bgp, afi, safi, path->type,
				    path->sub_type, path->attr, dest)) {
				if (BGP_DEBUG(nht, NHT)) {
					struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

					zlog_debug(
						"%s: prefix (%s:%u:%u)%pBD (vrf %s), ignoring path due to martian or self-next-hop",
						__func__, dv.name, dv.id, dv.table_id, dest,
						bgp_path->name);
				}
			} else
				bnc_is_valid_nexthop =
					bgp_isvalid_nexthop(bnc) ? true : false;
		}

		if (BGP_DEBUG(nht, NHT)) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

			if (dest->pdest) {
				char rd_buf[RD_ADDRSTRLEN];

				prefix_rd2str(
					(struct prefix_rd *)bgp_dest_get_prefix(
						dest->pdest),
					rd_buf, sizeof(rd_buf),
					bgp_get_asnotation(bnc->bgp));
				zlog_debug(
					"... eval path %d/%d (%s:%u:%u)%pBD RD %s %s flags 0x%x",
					afi, safi, dv.name, dv.id, dv.table_id, dest, rd_buf,
					bgp_path->name_pretty, path->flags);
			} else
				zlog_debug(
					"... eval path %d/%d (%s:%u:%u)%pBD %s flags 0x%x",
					afi, safi, dv.name, dv.id, dv.table_id, dest,
					bgp_path->name_pretty, path->flags);
		}

		/* Skip paths marked for removal or as history. */
		if (CHECK_FLAG(path->flags, BGP_PATH_REMOVED)
		    || CHECK_FLAG(path->flags, BGP_PATH_HISTORY))
			continue;

		/* Copy the metric to the path. Will be used for bestpath
		 * computation */
		bpi_ultimate = bgp_get_imported_bpi_ultimate(path);
		if (bgp_isvalid_nexthop(bnc) && bnc->metric)
			(bgp_path_info_extra_get(bpi_ultimate))->igpmetric =
				bnc->metric;
		else if (bpi_ultimate->extra)
			bpi_ultimate->extra->igpmetric = 0;

		if (CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED) ||
		    CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED) ||
		    bgp_path_info_get_srte_color(path))
			SET_FLAG(path->flags, BGP_PATH_IGP_CHANGED);

		old_path_valid = CHECK_FLAG(path->flags, BGP_PATH_VALID);
		if (path->type == ZEBRA_ROUTE_BGP &&
		    path->sub_type == BGP_ROUTE_STATIC &&
		    !CHECK_FLAG(bgp_path->flags, BGP_FLAG_IMPORT_CHECK))
			/* static routes with 'no bgp network import-check' are
			 * always valid. if nht is called with static routes,
			 * the vpn exportation needs to be triggered
			 */
			vpn_leak_from_vrf_update(bgp_get_default(), bgp_path,
						 path);
		else if (path->sub_type == BGP_ROUTE_REDISTRIBUTE &&
			 safi == SAFI_UNICAST &&
			 (bgp_path->inst_type == BGP_INSTANCE_TYPE_VRF ||
			  bgp_path->inst_type == BGP_INSTANCE_TYPE_DEFAULT))
			/* redistribute routes are always valid
			 * if nht is called with redistribute routes, the vpn
			 * exportation needs to be triggered
			 */
			vpn_leak_from_vrf_update(bgp_get_default(), bgp_path,
						 path);
		else if (old_path_valid != bnc_is_valid_nexthop) {
			if (old_path_valid) {
				if (bgp_nht_handle_gr_stale_nh_unreach(path, bnc, dest, p,
								       bgp_path, afi, safi))
					continue;

				/* No longer valid, clear flag; also for EVPN
				 * routes, unimport from VRFs if needed.
				 */
				bgp_aggregate_decrement(bgp_path, p, path, afi,
							safi);
				bgp_path_info_unset_flag(dest, path,
							 BGP_PATH_VALID);
				if (safi == SAFI_EVPN &&
				    bgp_evpn_is_prefix_nht_supported(bgp_dest_get_prefix(dest)))
					bgp_evpn_unimport_route(bgp_path,
						afi, safi, bgp_dest_get_prefix(dest), path);
				if (safi == SAFI_UNICAST &&
				    (bgp_path->inst_type !=
				     BGP_INSTANCE_TYPE_VIEW))
					vpn_leak_from_vrf_withdraw(
						bgp_get_default(), bgp_path,
						path);
			} else {
				/* Path becomes valid, set flag; also for EVPN
				 * routes, import from VRFs if needed.
				 */
				bgp_path_info_set_flag(dest, path,
						       BGP_PATH_VALID);
				bgp_aggregate_increment(bgp_path, p, path, afi,
							safi);
				if (safi == SAFI_EVPN &&
				    bgp_evpn_is_prefix_nht_supported(bgp_dest_get_prefix(dest)))
					bgp_evpn_import_route(bgp_path,
						afi, safi, bgp_dest_get_prefix(dest), path);
				if (safi == SAFI_UNICAST &&
				    (bgp_path->inst_type !=
				     BGP_INSTANCE_TYPE_VIEW))
					vpn_leak_from_vrf_update(
						bgp_get_default(), bgp_path,
						path);
			}
		}

		if (old_path_valid != bnc_is_valid_nexthop)
			hook_call(bgp_nht_path_update, bgp_path, path, bnc_is_valid_nexthop);

		if (old_path_valid != bnc_is_valid_nexthop ||
		    CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_METRIC_CHANGED) ||
		    CHECK_FLAG(bnc->change_flags, BGP_NEXTHOP_CHANGED))
			bgp_process(bgp_path, dest, path, afi, safi);
	}

	if (peer) {
		int valid_nexthops = bgp_isvalid_nexthop(bnc);

		if (valid_nexthops) {
			/*
			 * Peering cannot occur across a blackhole nexthop
			 */
			if (bnc->nexthop_num == 1 && bnc->nexthop &&
			    bnc->nexthop->type == NEXTHOP_TYPE_BLACKHOLE)
				valid_nexthops = 0;
		}

		if (!CHECK_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED)) {
			if (BGP_DEBUG(nht, NHT))
				zlog_debug(
					"%s: Updating peer (%s(%s)) status with NHT nexthops %d",
					__func__, peer->host,
					peer->bgp->name_pretty,
					!!valid_nexthops);
			bgp_fsm_nht_update(peer->connection, peer,
					   !!valid_nexthops);
			SET_FLAG(bnc->flags, BGP_NEXTHOP_PEER_NOTIFIED);
		}
	}

	RESET_FLAG(bnc->change_flags);
}

/**
 * path_nh_map - make or break path-to-nexthop association.
 * ARGUMENTS:
 *   path - pointer to the path structure
 *   bnc - pointer to the nexthop structure
 *   make - if set, make the association. if unset, just break the existing
 *          association.
 */
void path_nh_map(struct bgp_path_info *path, struct bgp_nexthop_cache *bnc,
		 bool make)
{
	if (path->nexthop) {
		LIST_REMOVE(path, nh_thread);
		path->nexthop->path_count--;
		path->nexthop = NULL;
	}
	if (make) {
		LIST_INSERT_HEAD(&(bnc->paths), path, nh_thread);
		path->nexthop = bnc;
		path->nexthop->path_count++;
	}
}

/*
 * This function is called to register nexthops to zebra
 * as that we may have tried to install the nexthops
 * before we actually have a zebra connection.  The same
 * goes for the import check entries of 'network' statements.
 */
void bgp_nht_register_nexthops(struct bgp *bgp)
{
	for (afi_t afi = AFI_IP; afi < AFI_MAX; afi++) {
		struct bgp_nexthop_cache *bnc;

		frr_each (bgp_nexthop_cache, &bgp->nexthop_cache_table[afi],
			  bnc) {
			register_zebra_rnh(bnc);
		}

		frr_each (bgp_nexthop_cache, &bgp->import_check_table[afi], bnc)
			register_zebra_rnh(bnc);
	}
}

void bgp_nht_reg_enhe_cap_intfs(struct peer *peer)
{
	struct bgp *bgp;
	struct bgp_nexthop_cache *bnc;
	struct nexthop *nhop;
	struct interface *ifp;
	struct prefix p;
	ifindex_t ifindex = 0;

	if (peer->ifp)
		return;

	bgp = peer->bgp;

	if (CHECK_FLAG(bgp->flags, BGP_FLAG_IPV6_NO_AUTO_RA))
		return;

	if (!sockunion2hostprefix(&peer->connection->su, &p)) {
		zlog_warn("%s: Unable to convert sockunion to prefix for %s",
			  __func__, peer->host);
		return;
	}

	if (p.family != AF_INET6)
		return;
	/*
	 * Gather the ifindex for if up/down events to be
	 * tagged into this fun
	 */
	if (peer->conf_if &&
	    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
		ifindex = peer->connection->su.sin6.sin6_scope_id;

	bnc = bnc_find(&bgp->nexthop_cache_table[AFI_IP6], &p, 0, ifindex);
	if (!bnc)
		return;

	if (peer != bnc->nht_info)
		return;

	for (nhop = bnc->nexthop; nhop; nhop = nhop->next) {
		ifp = if_lookup_by_index(nhop->ifindex, nhop->vrf_id);

		if (!ifp)
			continue;

		zclient_send_interface_radv_req(bgp_zclient,
						nhop->vrf_id,
						ifp, true,
						BGP_UNNUM_DEFAULT_RA_INTERVAL);
	}
}

void bgp_nht_dereg_enhe_cap_intfs(struct peer *peer)
{
	struct bgp *bgp;
	struct bgp_nexthop_cache *bnc;
	struct nexthop *nhop;
	struct interface *ifp;
	struct prefix p;
	ifindex_t ifindex = 0;

	if (peer->ifp)
		return;

	bgp = peer->bgp;

	if (!sockunion2hostprefix(&peer->connection->su, &p)) {
		zlog_warn("%s: Unable to convert sockunion to prefix for %s",
			  __func__, peer->host);
		return;
	}

	if (p.family != AF_INET6)
		return;
	/*
	 * Gather the ifindex for if up/down events to be
	 * tagged into this fun
	 */
	if (peer->conf_if &&
	    IN6_IS_ADDR_LINKLOCAL(&peer->connection->su.sin6.sin6_addr))
		ifindex = peer->connection->su.sin6.sin6_scope_id;

	bnc = bnc_find(&bgp->nexthop_cache_table[AFI_IP6], &p, 0, ifindex);
	if (!bnc)
		return;

	if (peer != bnc->nht_info)
		return;

	for (nhop = bnc->nexthop; nhop; nhop = nhop->next) {
		ifp = if_lookup_by_index(nhop->ifindex, nhop->vrf_id);

		if (!ifp)
			continue;

		zclient_send_interface_radv_req(bgp_zclient, nhop->vrf_id, ifp, 0,
						0);
	}
}
