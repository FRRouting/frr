// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP attributes management routines.
 * Copyright (C) 1996, 97, 98, 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "linklist.h"
#include "prefix.h"
#include "memory.h"
#include "vector.h"
#include "stream.h"
#include "log.h"
#include "hash.h"
#include "typesafe.h"
#include "jhash.h"
#include "queue.h"
#include "table.h"
#include "filter.h"
#include "command.h"
#include "srv6.h"
#include "frrstr.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_nhc.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_trace.h"
#ifdef ENABLE_BGP_VNC
#include "bgpd/rfapi/bgp_rfapi_cfg.h"
#include "bgp_encap_types.h"
#include "bgp_vnc_types.h"
#endif
#include "bgp_evpn.h"
#include "bgp_flowspec_private.h"
#include "bgp_mac.h"
#include "bgpd/bgp_ls_nlri.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_unreach.h"

/* Attribute strings for logging. */
static const struct message attr_str[] = {
	{BGP_ATTR_ORIGIN, "ORIGIN"},
	{BGP_ATTR_AS_PATH, "AS_PATH"},
	{BGP_ATTR_NEXT_HOP, "NEXT_HOP"},
	{BGP_ATTR_MULTI_EXIT_DISC, "MULTI_EXIT_DISC"},
	{BGP_ATTR_LOCAL_PREF, "LOCAL_PREF"},
	{BGP_ATTR_ATOMIC_AGGREGATE, "ATOMIC_AGGREGATE"},
	{BGP_ATTR_AGGREGATOR, "AGGREGATOR"},
	{BGP_ATTR_COMMUNITIES, "COMMUNITY"},
	{BGP_ATTR_ORIGINATOR_ID, "ORIGINATOR_ID"},
	{BGP_ATTR_CLUSTER_LIST, "CLUSTER_LIST"},
	{BGP_ATTR_MP_REACH_NLRI, "MP_REACH_NLRI"},
	{BGP_ATTR_MP_UNREACH_NLRI, "MP_UNREACH_NLRI"},
	{BGP_ATTR_EXT_COMMUNITIES, "EXT_COMMUNITIES"},
	{BGP_ATTR_AS4_PATH, "AS4_PATH"},
	{BGP_ATTR_AS4_AGGREGATOR, "AS4_AGGREGATOR"},
	{BGP_ATTR_PMSI_TUNNEL, "PMSI_TUNNEL_ATTRIBUTE"},
	{BGP_ATTR_ENCAP, "ENCAP"},
	{BGP_ATTR_OTC, "OTC"},
#ifdef ENABLE_BGP_VNC_ATTR
	{BGP_ATTR_VNC, "VNC"},
#endif
	{BGP_ATTR_LARGE_COMMUNITIES, "LARGE_COMMUNITY"},
	{BGP_ATTR_PREFIX_SID, "PREFIX_SID"},
	{BGP_ATTR_IPV6_EXT_COMMUNITIES, "IPV6_EXT_COMMUNITIES"},
	{BGP_ATTR_AIGP, "AIGP"},
	{BGP_ATTR_NHC, "Next Hop Dependent Characteristics"},
	{BGP_ATTR_LINK_STATE, "BGP-LS Attribute"},
	{0}};

static const struct message attr_flag_str[] = {
	{BGP_ATTR_FLAG_OPTIONAL, "Optional"},
	{BGP_ATTR_FLAG_TRANS, "Transitive"},
	{BGP_ATTR_FLAG_PARTIAL, "Partial"},
	/* bgp_attr_flags_diagnose() relies on this bit being last in
	   this list */
	{BGP_ATTR_FLAG_EXTLEN, "Extended Length"},
	{0}};

static struct hash *cluster_hash;

static void *cluster_hash_alloc(void *p)
{
	const struct cluster_list *val = (const struct cluster_list *)p;
	struct cluster_list *cluster;

	cluster = XMALLOC(MTYPE_CLUSTER, sizeof(struct cluster_list));
	cluster->length = val->length;

	if (cluster->length) {
		cluster->list = XMALLOC(MTYPE_CLUSTER_VAL, val->length);
		memcpy(cluster->list, val->list, val->length);
	} else
		cluster->list = NULL;

	cluster->refcnt = 0;

	return cluster;
}

/* Cluster list related functions. */
static struct cluster_list *cluster_parse(struct stream *s, int length)
{
	/*
	 * The cluster IDs on the wire are not aligned for struct in_addr, so
	 * copy them before the hash lookup.
	 */
	struct in_addr ids[BGP_CLUSTER_LIST_IDS_MAX];
	struct cluster_list tmp = {};
	struct cluster_list *cluster;

	tmp.length = length;
	if (length) {
		stream_get(ids, s, length);
		tmp.list = ids;
	}

	cluster = hash_get(cluster_hash, &tmp, cluster_hash_alloc);
	cluster->refcnt++;
	return cluster;
}

bool cluster_loop_check(struct cluster_list *cluster, struct in_addr originator)
{
	int i;

	for (i = 0; i < cluster->length / 4; i++)
		if (cluster->list[i].s_addr == originator.s_addr)
			return true;
	return false;
}

static unsigned int cluster_hash_key_make(const void *p)
{
	const struct cluster_list *cluster = p;

	return jhash(cluster->list, cluster->length, 0);
}

static bool cluster_hash_cmp(const void *p1, const void *p2)
{
	const struct cluster_list *cluster1 = p1;
	const struct cluster_list *cluster2 = p2;

	/* Check length first - must match for equality */
	if (cluster1->length != cluster2->length)
		return false;

	/* If same pointer and same length, they're equal */
	if (cluster1->list == cluster2->list)
		return true;

	/* Check for NULL pointers */
	if (!cluster1->list || !cluster2->list)
		return false;

	return (memcmp(cluster1->list, cluster2->list, cluster1->length) == 0);
}

static void cluster_free(struct cluster_list *cluster)
{
	XFREE(MTYPE_CLUSTER_VAL, cluster->list);
	XFREE(MTYPE_CLUSTER, cluster);
}

static struct cluster_list *cluster_intern(struct cluster_list *cluster)
{
	struct cluster_list *find;

	find = hash_get(cluster_hash, cluster, cluster_hash_alloc);
	if (find != cluster)
		cluster_free(cluster);
	find->refcnt++;

	return find;
}

static void cluster_unintern(struct cluster_list **cluster)
{
	if (!*cluster)
		return;

	if ((*cluster)->refcnt)
		(*cluster)->refcnt--;

	if ((*cluster)->refcnt == 0) {
		void *p = hash_release(cluster_hash, *cluster);
		assert(p == *cluster);
		cluster_free(*cluster);
		*cluster = NULL;
	}
}

/* Prepend cluster_id to cluster list for route reflection */
void bgp_attr_prepend_cluster_id(struct bgp *bgp, struct attr *attr)
{
	struct cluster_list *cluster = bgp_attr_get_cluster(attr);
	struct in_addr cluster_id;
	int new_length;
	struct cluster_list *new_cluster;

	/* Determine our cluster_id */
	if (CHECK_FLAG(bgp->config, BGP_CONFIG_CLUSTER_ID))
		cluster_id = bgp->cluster_id;
	else
		cluster_id = bgp->router_id;

	/* Calculate new length: existing length + 4 bytes for cluster_id */
	new_length = cluster ? cluster->length + 4 : 4;

	/* Allocate new cluster list structure */
	new_cluster = XCALLOC(MTYPE_CLUSTER, sizeof(struct cluster_list));
	new_cluster->length = new_length;
	new_cluster->list = XMALLOC(MTYPE_CLUSTER_VAL, new_length);

	/* Prepend our cluster_id */
	memcpy(new_cluster->list, &cluster_id, sizeof(struct in_addr));

	/* Append existing cluster list if present */
	if (cluster && cluster->length > 0)
		memcpy((uint8_t *)new_cluster->list + sizeof(struct in_addr), cluster->list,
		       cluster->length);

	/* Set the new cluster in attr (will be interned later by bgp_attr_intern) */
	bgp_attr_set_cluster(attr, new_cluster);
}

/* Clear route reflection attributes (originator-id and cluster-list) */
void bgp_attr_clear_reflection(struct attr *attr)
{
	if (bgp_attr_exists(attr, BGP_ATTR_ORIGINATOR_ID))
		bgp_attr_set_originator_id(attr, (struct in_addr){ INADDR_ANY });
	if (bgp_attr_get_cluster(attr))
		bgp_attr_set_cluster(attr, NULL);
}

void bgp_attr_strip_unsent_communities(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr)
{
	if (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_SEND_COMMUNITY)) {
		struct community *comm = bgp_attr_get_community(attr);

		if (comm && !comm->refcnt)
			community_free(&comm);
		bgp_attr_set_community(attr, NULL);
	}

	if (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_SEND_LARGE_COMMUNITY)) {
		struct lcommunity *lcomm = bgp_attr_get_lcommunity(attr);

		if (lcomm && !lcomm->refcnt)
			lcommunity_free(&lcomm);
		bgp_attr_set_lcommunity(attr, NULL);
	}

	if (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_SEND_EXT_COMMUNITY)) {
		struct ecommunity *ecomm = bgp_attr_get_ecommunity(attr);

		if (ecomm && !ecomm->refcnt)
			ecommunity_free(&ecomm);
		bgp_attr_set_ecommunity(attr, NULL);

		struct ecommunity *ipv6_ecomm = bgp_attr_get_ipv6_ecommunity(attr);

		if (ipv6_ecomm && !ipv6_ecomm->refcnt)
			ecommunity_free(&ipv6_ecomm);
		bgp_attr_set_ipv6_ecommunity(attr, NULL);
	}
}

static void cluster_init(void)
{
	cluster_hash = hash_create(cluster_hash_key_make, cluster_hash_cmp,
				   "BGP Cluster");
}

static void cluster_finish(void)
{
	hash_clean_and_free(&cluster_hash, (void (*)(void *))cluster_free);
}

static struct hash *encap_hash = NULL;
#ifdef ENABLE_BGP_VNC
static struct hash *vnc_hash = NULL;
#endif

DEFINE_MTYPE_STATIC(BGPD, BGP_SRV6_SERVICE_ENTRY, "BGP SRv6 service intern entry");

PREDECL_HASH(srv6_service);

struct srv6_service_entry {
	struct srv6_service_item item;
	struct bgp_attr_srv6_service *service;
};

static uint32_t srv6_service_entry_hash(const struct srv6_service_entry *entry);
static int srv6_service_entry_cmp(const struct srv6_service_entry *a,
				  const struct srv6_service_entry *b);
DECLARE_HASH(srv6_service, struct srv6_service_entry, item, srv6_service_entry_cmp,
	     srv6_service_entry_hash);

static struct srv6_service_head srv6_l2service_head[1];
static struct srv6_service_head srv6_l3service_head[1];
static struct hash *srv6_vpn_hash;
static struct hash *evpn_overlay_hash;
static struct hash *bgp_nhc_hash;

struct bgp_attr_encap_subtlv *encap_tlv_dup(struct bgp_attr_encap_subtlv *orig)
{
	struct bgp_attr_encap_subtlv *new;
	struct bgp_attr_encap_subtlv *tail;
	struct bgp_attr_encap_subtlv *p;

	for (p = orig, tail = new = NULL; p; p = p->next) {
		int size = sizeof(struct bgp_attr_encap_subtlv) + p->length;
		if (tail) {
			tail->next = XCALLOC(MTYPE_ENCAP_TLV, size);
			tail = tail->next;
		} else {
			tail = new = XCALLOC(MTYPE_ENCAP_TLV, size);
		}
		assert(tail);
		memcpy(tail, p, size);
		tail->next = NULL;
	}

	return new;
}

static void encap_free(struct bgp_attr_encap_subtlv *p)
{
	struct bgp_attr_encap_subtlv *next;
	while (p) {
		next = p->next;
		p->next = NULL;
		XFREE(MTYPE_ENCAP_TLV, p);
		p = next;
	}
}

void bgp_attr_flush_encap(struct attr *attr)
{
	if (!attr)
		return;

	if (attr->encap_subtlvs) {
		encap_free(attr->encap_subtlvs);
		attr->encap_subtlvs = NULL;
	}
#ifdef ENABLE_BGP_VNC
	struct bgp_attr_encap_subtlv *vnc_subtlvs =
		bgp_attr_get_vnc_subtlvs(attr);

	if (vnc_subtlvs) {
		encap_free(vnc_subtlvs);
		bgp_attr_set_vnc_subtlvs(attr, NULL);
	}
#endif
}

/*
 * Compare encap sub-tlv chains
 *
 *	1 = equivalent
 *	0 = not equivalent
 *
 * This algorithm could be made faster if needed
 */
static bool encap_same(const struct bgp_attr_encap_subtlv *h1,
		       const struct bgp_attr_encap_subtlv *h2)
{
	const struct bgp_attr_encap_subtlv *p;
	const struct bgp_attr_encap_subtlv *q;

	if (h1 == h2)
		return true;
	if (h1 == NULL || h2 == NULL)
		return false;

	for (p = h1; p; p = p->next) {
		for (q = h2; q; q = q->next) {
			if ((p->type == q->type) && (p->length == q->length)
			    && !memcmp(p->value, q->value, p->length)) {

				break;
			}
		}
		if (!q)
			return false;
	}

	for (p = h2; p; p = p->next) {
		for (q = h1; q; q = q->next) {
			if ((p->type == q->type) && (p->length == q->length)
			    && !memcmp(p->value, q->value, p->length)) {

				break;
			}
		}
		if (!q)
			return false;
	}

	return true;
}

static void *encap_hash_alloc(void *p)
{
	/* Encap structure is already allocated.  */
	return p;
}

typedef enum {
	ENCAP_SUBTLV_TYPE,
#ifdef ENABLE_BGP_VNC
	VNC_SUBTLV_TYPE
#endif
} encap_subtlv_type;

static struct bgp_attr_encap_subtlv *
encap_intern(struct bgp_attr_encap_subtlv *encap, encap_subtlv_type type)
{
	struct bgp_attr_encap_subtlv *find;
	struct hash *hash = encap_hash;
#ifdef ENABLE_BGP_VNC
	if (type == VNC_SUBTLV_TYPE)
		hash = vnc_hash;
#endif

	find = hash_get(hash, encap, encap_hash_alloc);
	if (find != encap)
		encap_free(encap);
	find->refcnt++;

	return find;
}

static void encap_unintern(struct bgp_attr_encap_subtlv **encapp,
			   encap_subtlv_type type)
{
	struct bgp_attr_encap_subtlv *encap = *encapp;

	if (!*encapp)
		return;

	if (encap->refcnt)
		encap->refcnt--;

	if (encap->refcnt == 0) {
		struct hash *hash = encap_hash;
#ifdef ENABLE_BGP_VNC
		if (type == VNC_SUBTLV_TYPE)
			hash = vnc_hash;
#endif
		hash_release(hash, encap);
		encap_free(encap);
		*encapp = NULL;
	}
}

static unsigned int encap_hash_key_make(const void *p)
{
	const struct bgp_attr_encap_subtlv *encap = p;

	return jhash(encap->value, encap->length, 0);
}

static bool encap_hash_cmp(const void *p1, const void *p2)
{
	return encap_same((const struct bgp_attr_encap_subtlv *)p1,
			  (const struct bgp_attr_encap_subtlv *)p2);
}

static void encap_init(void)
{
	encap_hash = hash_create(encap_hash_key_make, encap_hash_cmp,
				 "BGP Encap Hash");
#ifdef ENABLE_BGP_VNC
	vnc_hash = hash_create(encap_hash_key_make, encap_hash_cmp,
			       "BGP VNC Hash");
#endif
}

static void encap_finish(void)
{
	hash_clean_and_free(&encap_hash, (void (*)(void *))encap_free);
#ifdef ENABLE_BGP_VNC
	hash_clean_and_free(&vnc_hash, (void (*)(void *))encap_free);
#endif
}

static bool overlay_index_same(const struct attr *a1, const struct attr *a2)
{
	if (!a1 && a2)
		return false;
	if (!a2 && a1)
		return false;
	if (!a1 && !a2)
		return true;

	return bgp_route_evpn_same(bgp_attr_get_evpn_overlay(a1),
				   bgp_attr_get_evpn_overlay(a2));
}

/* Unknown transit attribute. */
static struct hash *transit_hash;

static void transit_free(struct transit *transit)
{
	XFREE(MTYPE_TRANSIT_VAL, transit->val);
	XFREE(MTYPE_TRANSIT, transit);
}

static void *transit_hash_alloc(void *p)
{
	/* Transit structure is already allocated.  */
	return p;
}

static struct transit *transit_intern(struct transit *transit)
{
	struct transit *find;

	find = hash_get(transit_hash, transit, transit_hash_alloc);
	if (find != transit)
		transit_free(transit);
	find->refcnt++;

	return find;
}

static void transit_unintern(struct transit **transit)
{
	if (!*transit)
		return;

	if ((*transit)->refcnt)
		(*transit)->refcnt--;

	if ((*transit)->refcnt == 0) {
		hash_release(transit_hash, *transit);
		transit_free(*transit);
		*transit = NULL;
	}
}

/* AIGP TLVs */
static uint32_t bgp_aigp_tlvs_hash_key(const struct bgp_aigp_tlvs *tlvs)
{
	return jhash(tlvs->metric, tlvs->count * sizeof(tlvs->metric[0]), 0);
}

static int bgp_aigp_tlvs_hash_cmp(const struct bgp_aigp_tlvs *tlvs1,
				  const struct bgp_aigp_tlvs *tlvs2)
{
	if (tlvs1->count != tlvs2->count)
		return tlvs1->count < tlvs2->count ? -1 : 1;

	return memcmp(tlvs1->metric, tlvs2->metric, tlvs1->count * sizeof(tlvs1->metric[0]));
}

DECLARE_HASH(bgp_aigp_tlvs_hash, struct bgp_aigp_tlvs, item, bgp_aigp_tlvs_hash_cmp,
	     bgp_aigp_tlvs_hash_key);

static struct bgp_aigp_tlvs_hash_head aigp_tlvs_hash;

static void aigp_tlvs_free(struct bgp_aigp_tlvs *tlvs)
{
	XFREE(MTYPE_BGP_AIGP_TLVS, tlvs);
}

static struct bgp_aigp_tlvs *aigp_tlvs_intern(struct bgp_aigp_tlvs *tlvs)
{
	struct bgp_aigp_tlvs *find;

	find = bgp_aigp_tlvs_hash_add(&aigp_tlvs_hash, tlvs);
	if (find)
		aigp_tlvs_free(tlvs);
	else
		find = tlvs;
	find->refcnt++;

	return find;
}

static void aigp_tlvs_unintern(struct bgp_aigp_tlvs **tlvs)
{
	if (!*tlvs)
		return;

	if ((*tlvs)->refcnt)
		(*tlvs)->refcnt--;

	if ((*tlvs)->refcnt == 0) {
		bgp_aigp_tlvs_hash_del(&aigp_tlvs_hash, *tlvs);
		aigp_tlvs_free(*tlvs);
		*tlvs = NULL;
	}
}

static void aigp_tlvs_init(void)
{
	bgp_aigp_tlvs_hash_init(&aigp_tlvs_hash);
}

static void aigp_tlvs_finish(void)
{
	struct bgp_aigp_tlvs *tlvs;

	while ((tlvs = bgp_aigp_tlvs_hash_pop(&aigp_tlvs_hash)))
		aigp_tlvs_free(tlvs);

	bgp_aigp_tlvs_hash_fini(&aigp_tlvs_hash);
}

static struct bgp_aigp_tlvs *bgp_attr_aigp_get_tlvs(uint8_t *pnt, int length)
{
	struct bgp_aigp_tlvs *tlvs = NULL;
	uint8_t *end = pnt + length;
	uint8_t *data;
	uint16_t tlv_length;

	for (data = pnt; data < end; data += tlv_length) {
		ptr_get_be16(data + 1, &tlv_length);
		if (*data != BGP_AIGP_TLV_METRIC)
			continue;

		if (!tlvs) {
			/* Upper bound of the AIGP TLVs left */
			size_t max = (end - data) / BGP_AIGP_TLV_METRIC_LEN;

			tlvs = XCALLOC(MTYPE_BGP_AIGP_TLVS,
				       sizeof(*tlvs) + max * sizeof(tlvs->metric[0]));
		}

		/* The value field of the AIGP TLV is always 8 octets
		 * long and its value is interpreted as an unsigned 64-bit
		 * integer.
		 */
		(void)ptr_get_be64(data + 3, &tlvs->metric[tlvs->count++]);
	}

	/* If an AIGP attribute is received and its first AIGP
	 * TLV contains the maximum value 0xffffffffffffffff,
	 * the attribute SHOULD be considered to be malformed
	 * and SHOULD be discarded as specified in this section.
	 */
	if (tlvs && tlvs->metric[0] == BGP_AIGP_TLV_METRIC_MAX) {
		flog_err(EC_BGP_ATTR_AIGP, "Bad AIGP TLV (%s) length: %llu",
			 BGP_AIGP_TLV_METRIC_DESC, BGP_AIGP_TLV_METRIC_MAX);
		aigp_tlvs_free(tlvs);
		return NULL;
	}

	return tlvs;
}

void bgp_attr_set_aigp_metric(struct attr *attr, uint64_t aigp)
{
	struct bgp_aigp_tlvs *old = bgp_attr_get_aigp_tlvs(attr);
	uint16_t count = old ? old->count : 1;
	struct bgp_aigp_tlvs *tlvs;

	/* Interned TLVs are shared, so change the first one in a copy */
	tlvs = XCALLOC(MTYPE_BGP_AIGP_TLVS, sizeof(*tlvs) + count * sizeof(tlvs->metric[0]));
	if (old)
		memcpy(tlvs->metric, old->metric, count * sizeof(tlvs->metric[0]));
	tlvs->count = count;
	tlvs->metric[0] = aigp;

	if (old && !old->refcnt)
		aigp_tlvs_free(old);

	bgp_attr_set_aigp_tlvs(attr, tlvs);
}

void bgp_attr_unset_aigp_metric(struct attr *attr)
{
	struct bgp_aigp_tlvs *old = bgp_attr_get_aigp_tlvs(attr);

	if (old && !old->refcnt)
		aigp_tlvs_free(old);

	bgp_attr_set_aigp_tlvs(attr, NULL);
}

/* These writers report exhausted encoding space without weakening stream invariants. */
static bool bgp_attr_put(struct stream *s, const void *data, size_t len)
{
	if (len > STREAM_WRITEABLE(s))
		return false;
	stream_put(s, data, len);
	return true;
}

static bool bgp_attr_putc(struct stream *s, uint8_t value)
{
	if (STREAM_WRITEABLE(s) < 1)
		return false;
	stream_putc(s, value);
	return true;
}

static bool bgp_attr_putw(struct stream *s, uint16_t value)
{
	if (STREAM_WRITEABLE(s) < 2)
		return false;
	stream_putw(s, value);
	return true;
}

static bool bgp_attr_putl(struct stream *s, uint32_t value)
{
	if (STREAM_WRITEABLE(s) < 4)
		return false;
	stream_putl(s, value);
	return true;
}

static bool bgp_attr_put_ipv4(struct stream *s, uint32_t value)
{
	if (STREAM_WRITEABLE(s) < 4)
		return false;
	stream_put_ipv4(s, value);
	return true;
}

static bool bgp_attr_put_in_addr(struct stream *s, const struct in_addr *addr)
{
	if (STREAM_WRITEABLE(s) < sizeof(*addr))
		return false;
	stream_put_in_addr(s, addr);
	return true;
}

static void stream_put_bgp_aigp_tlv_metric(struct stream *s, uint64_t aigp)
{
	stream_putc(s, BGP_AIGP_TLV_METRIC);
	stream_putw(s, BGP_AIGP_TLV_METRIC_LEN);
	stream_putq(s, aigp);
}

static bool bgp_packet_aigp_attribute(struct stream *s, uint8_t flags, const struct attr *attr)
{
	struct bgp_aigp_tlvs *tlvs = bgp_attr_get_aigp_tlvs(attr);
	size_t len;

	if (!tlvs || !tlvs->count)
		return true;

	len = BGP_AIGP_TLV_METRIC_LEN * tlvs->count;
	if (len > UINT16_MAX || len + (len > 255 ? 4 : 3) > STREAM_WRITEABLE(s))
		return false;

	if (len > 255)
		SET_FLAG(flags, BGP_ATTR_FLAG_EXTLEN);

	stream_putc(s, flags);
	stream_putc(s, BGP_ATTR_AIGP);
	if (CHECK_FLAG(flags, BGP_ATTR_FLAG_EXTLEN))
		stream_putw(s, len);
	else
		stream_putc(s, len);

	for (uint16_t i = 0; i < tlvs->count; i++)
		stream_put_bgp_aigp_tlv_metric(s, tlvs->metric[i]);
	return true;
}

/* Put NLRI with optional label and optional addpath*/
int bgp_attr_stream_put_labeled_prefix(struct stream *s, const struct prefix *p,
				       mpls_label_t *labels, uint8_t num_labels,
				       bool addpath_capable, uint32_t addpath_tx_id)
{
	size_t psize;
	uint8_t *label_pnt;

	/* 4 for addpath
	 * + 1 for length field
	 * + 32 is absolute maximum BGP-LU allows for prefix + labels
	 */
	uint8_t buffer[4 + 1 + 32];
	uint8_t *endp = buffer;
	uint8_t i;
	bool added_bos = false;
	mpls_label_t restore_label;

	if (!labels)
		num_labels = 0;

	if (num_labels && (p->prefixlen + BGP_LABEL_BYTES * 8 * num_labels >= 256)) {
		/* 255 because it is maximum, we can't write 256 */
		num_labels = (255 - p->prefixlen) / 8 / BGP_LABEL_BYTES;
		zlog_warn("%s: Ignoring extra labels, can fit only %d in BGP-LU message with prefixlen %d",
			  __func__, num_labels, p->prefixlen);
		added_bos = true;
		restore_label = labels[num_labels - 1];
		label_set_bos(&labels[num_labels - 1]);
	}

	psize = PSIZE(p->prefixlen);

	if (addpath_capable) {
		*endp++ = (uint8_t)(addpath_tx_id >> 24);
		*endp++ = (uint8_t)(addpath_tx_id >> 16);
		*endp++ = (uint8_t)(addpath_tx_id >> 8);
		*endp++ = (uint8_t)addpath_tx_id;
	}

	*endp++ = p->prefixlen + num_labels * BGP_LABEL_BYTES * 8;

	for (i = 0; i < num_labels; i++) {
		label_pnt = (uint8_t *)(&labels[i]);
		*endp++ = label_pnt[0];
		*endp++ = label_pnt[1];
		*endp++ = label_pnt[2];
	}
	if (added_bos)
		labels[num_labels - 1] = restore_label;

	memcpy(endp, &p->u.prefix, psize);
	endp += psize;

	return stream_write(s, buffer, endp - buffer);
}

static bool bgp_attr_aigp_valid(uint8_t *pnt, int length)
{
	uint8_t *data = pnt;
	uint8_t tlv_type;
	uint16_t tlv_length;
	uint8_t *end = data + length;

	if (length < BGP_AIGP_TLV_METRIC_LEN) {
		flog_err(EC_BGP_ATTR_AIGP, "Bad AIGP attribute length (MUST be minimum %u): %u",
			 BGP_AIGP_TLV_METRIC_LEN, length);
		return false;
	}

	while (length) {
		size_t data_len = end - data;

		tlv_type = *data;

		if (data_len - 1 < 2)
			return false;

		ptr_get_be16(data + 1, &tlv_length);
		(void)data;

		if (length < tlv_length) {
			flog_err(EC_BGP_ATTR_AIGP,
				 "Bad AIGP attribute length: %u, but TLV length: %u", length,
				 tlv_length);
			return false;
		}

		if (tlv_length < BGP_AIGP_TLV_MIN_LEN) {
			flog_err(EC_BGP_ATTR_AIGP, "Bad AIGP TLV length (MUST be minimum %u): %u",
				 BGP_AIGP_TLV_MIN_LEN, tlv_length);
			return false;
		}

		/* AIGP TLV, Length: 11 */
		if (tlv_type == BGP_AIGP_TLV_METRIC &&
		    tlv_length != BGP_AIGP_TLV_METRIC_LEN) {
			flog_err(EC_BGP_ATTR_AIGP, "Bad AIGP TLV (%s) length: %u",
				 BGP_AIGP_TLV_METRIC_DESC, tlv_length);
			return false;
		}

		data += tlv_length;
		length -= tlv_length;
	}

	return true;
}

static void *evpn_overlay_hash_alloc(void *p)
{
	return p;
}

void evpn_overlay_free(struct bgp_route_evpn *bre)
{
	XFREE(MTYPE_BGP_EVPN_OVERLAY, bre);
}

struct bgp_route_evpn *evpn_overlay_intern(struct bgp_route_evpn *bre)
{
	struct bgp_route_evpn *find;

	find = hash_get(evpn_overlay_hash, bre, evpn_overlay_hash_alloc);
	if (find != bre)
		evpn_overlay_free(bre);
	find->refcnt++;
	return find;
}

static void evpn_overlay_unintern(struct bgp_route_evpn **brep)
{
	struct bgp_route_evpn *bre = *brep;

	if (!*brep)
		return;

	if (bre->refcnt)
		bre->refcnt--;

	if (bre->refcnt == 0) {
		hash_release(evpn_overlay_hash, bre);
		evpn_overlay_free(bre);
		*brep = NULL;
	}
}

static uint32_t evpn_overlay_hash_key_make(const void *p)
{
	const struct bgp_route_evpn *bre = p;
	uint32_t key = 0;

	if (IS_IPADDR_V4(&bre->gw_ip))
		key = jhash_1word(bre->gw_ip.ipaddr_v4.s_addr, 0);
	else
		key = jhash2(bre->gw_ip.ipaddr_v6.s6_addr32,
			     array_size(bre->gw_ip.ipaddr_v6.s6_addr32), 0);

	key = jhash_1word(bre->type, key);
	key = jhash(bre->eth_s_id.val, sizeof(bre->eth_s_id.val), key);
	return key;
}

static bool evpn_overlay_hash_cmp(const void *p1, const void *p2)
{
	const struct bgp_route_evpn *bre1 = p1;
	const struct bgp_route_evpn *bre2 = p2;

	return bgp_route_evpn_same(bre1, bre2);
}

static void evpn_overlay_init(void)
{
	evpn_overlay_hash = hash_create(evpn_overlay_hash_key_make,
					evpn_overlay_hash_cmp,
					"BGP EVPN Overlay");
}

static void evpn_overlay_finish(void)
{
	hash_clean_and_free(&evpn_overlay_hash,
			    (void (*)(void *))evpn_overlay_free);
}

static bool bgp_nhc_same(const struct bgp_nhc *nhc1, const struct bgp_nhc *nhc2)
{
	const struct bgp_nhc_tlv *p;
	const struct bgp_nhc_tlv *q;

	if (nhc1 == nhc2)
		return true;

	if (!nhc1 || !nhc2)
		return false;

	if (nhc1->afi != nhc2->afi || nhc1->safi != nhc2->safi ||
	    nhc1->nh_length != nhc2->nh_length || nhc1->tlvs_length != nhc2->tlvs_length)
		return false;

	if (IPV4_ADDR_CMP(&nhc1->nh_ipv4, &nhc2->nh_ipv4))
		return false;
	if (IPV6_ADDR_CMP(&nhc1->nh_ipv6, &nhc2->nh_ipv6))
		return false;

	for (p = nhc1->tlvs; p; p = p->next) {
		for (q = nhc2->tlvs; q; q = q->next) {
			if ((p->code == q->code) && (p->length == q->length) &&
			    !memcmp(p->value, q->value, p->length))
				break;
		}
		if (!q)
			return false;
	}

	for (p = nhc2->tlvs; p; p = p->next) {
		for (q = nhc1->tlvs; q; q = q->next) {
			if ((p->code == q->code) && (p->length == q->length) &&
			    !memcmp(p->value, q->value, p->length))
				break;
		}
		if (!q)
			return false;
	}

	return true;
}

static void *bgp_nhc_hash_alloc(void *p)
{
	return p;
}

static struct bgp_nhc *bgp_nhc_intern(struct bgp_nhc *nhc)
{
	struct bgp_nhc *find;

	find = hash_get(bgp_nhc_hash, nhc, bgp_nhc_hash_alloc);
	if (find != nhc)
		bgp_nhc_free(nhc);
	find->refcnt++;

	return find;
}

static void bgp_nhc_unintern(struct bgp_nhc **nhcp)
{
	struct bgp_nhc *nhc = *nhcp;

	if (!*nhcp)
		return;

	if (nhc->refcnt)
		nhc->refcnt--;

	if (nhc->refcnt == 0) {
		hash_release(bgp_nhc_hash, nhc);
		bgp_nhc_free(nhc);
		*nhcp = NULL;
	}
}

static uint32_t bgp_nhc_hash_key_make(const void *p)
{
	const struct bgp_nhc *nhc = p;
	uint32_t key = 0;
	struct bgp_nhc_tlv *tlv;

	key = jhash_3words(nhc->afi, nhc->safi, nhc->nh_length, key);
	key = jhash_1word(nhc->tlvs_length, key);
	key = jhash(&nhc->nh_ipv4, IPV4_MAX_BYTELEN, key);
	key = jhash(&nhc->nh_ipv6, IPV6_MAX_BYTELEN, key);

	if (nhc->tlvs) {
		for (tlv = nhc->tlvs; tlv; tlv = tlv->next) {
			key = jhash_2words(tlv->code, tlv->length, key);
			key = jhash(tlv->value, tlv->length, key);
		}
	}

	return key;
}

static bool bgp_nhc_hash_cmp(const void *p1, const void *p2)
{
	const struct bgp_nhc *nhc1 = p1;
	const struct bgp_nhc *nhc2 = p2;

	return bgp_nhc_same(nhc1, nhc2);
}

static void nhc_init(void)
{
	bgp_nhc_hash = hash_create(bgp_nhc_hash_key_make, bgp_nhc_hash_cmp,
				   "BGP Next Hop Dependent Characteristics");
}

static void nhc_finish(void)
{
	hash_clean_and_free(&bgp_nhc_hash, (void (*)(void *))bgp_nhc_free);
}

void bgp_attr_srv6_service_free(struct bgp_attr_srv6_service *service)
{
	XFREE(MTYPE_BGP_SRV6_SERVICE, service);
}

static struct bgp_attr_srv6_service *srv6_service_intern(struct srv6_service_head *head,
							 struct bgp_attr_srv6_service *service)
{
	struct srv6_service_entry ref = { .service = service };
	struct srv6_service_entry *entry;

	entry = srv6_service_find(head, &ref);
	if (!entry) {
		entry = XCALLOC(MTYPE_BGP_SRV6_SERVICE_ENTRY, sizeof(*entry));
		entry->service = service;
		srv6_service_add(head, entry);
	} else if (entry->service != service) {
		bgp_attr_srv6_service_free(service);
	}

	entry->service->refcnt++;
	return entry->service;
}

static void srv6_service_release(struct srv6_service_head *head,
				 struct bgp_attr_srv6_service *service)
{
	struct srv6_service_entry ref = { .service = service };
	struct srv6_service_entry *entry;

	entry = srv6_service_find(head, &ref);
	if (entry) {
		srv6_service_del(head, entry);
		XFREE(MTYPE_BGP_SRV6_SERVICE_ENTRY, entry);
	}
}

struct bgp_attr_srv6_service *bgp_attr_srv6_l2service_intern(struct bgp_attr_srv6_service *l2service)
{
	return srv6_service_intern(srv6_l2service_head, l2service);
}

static void srv6_l2service_unintern(struct bgp_attr_srv6_service **l2servicep)
{
	struct bgp_attr_srv6_service *l2service = *l2servicep;

	if (!*l2servicep)
		return;

	if (l2service->refcnt)
		l2service->refcnt--;

	if (l2service->refcnt == 0) {
		srv6_service_release(srv6_l2service_head, l2service);
		bgp_attr_srv6_service_free(l2service);
		*l2servicep = NULL;
	}
}

struct bgp_attr_srv6_service *bgp_attr_srv6_l3service_intern(struct bgp_attr_srv6_service *l3service)
{
	return srv6_service_intern(srv6_l3service_head, l3service);
}

static void srv6_l3service_unintern(struct bgp_attr_srv6_service **l3servicep)
{
	struct bgp_attr_srv6_service *l3service = *l3servicep;

	if (!*l3servicep)
		return;

	if (l3service->refcnt)
		l3service->refcnt--;

	if (l3service->refcnt == 0) {
		srv6_service_release(srv6_l3service_head, l3service);
		bgp_attr_srv6_service_free(l3service);
		*l3servicep = NULL;
	}
}

static void *srv6_vpn_hash_alloc(void *p)
{
	return p;
}

static void srv6_vpn_free(struct bgp_attr_srv6_vpn *vpn)
{
	XFREE(MTYPE_BGP_SRV6_VPN, vpn);
}

static struct bgp_attr_srv6_vpn *srv6_vpn_intern(struct bgp_attr_srv6_vpn *vpn)
{
	struct bgp_attr_srv6_vpn *find;

	find = hash_get(srv6_vpn_hash, vpn, srv6_vpn_hash_alloc);
	if (find != vpn)
		srv6_vpn_free(vpn);
	find->refcnt++;
	return find;
}

static void srv6_vpn_unintern(struct bgp_attr_srv6_vpn **vpnp)
{
	struct bgp_attr_srv6_vpn *vpn = *vpnp;

	if (!*vpnp)
		return;

	if (vpn->refcnt)
		vpn->refcnt--;

	if (vpn->refcnt == 0) {
		hash_release(srv6_vpn_hash, vpn);
		srv6_vpn_free(vpn);
		*vpnp = NULL;
	}
}

static uint32_t srv6_service_hash_key_make(const void *p)
{
	const struct bgp_attr_srv6_service *service = p;
	uint32_t key = 0;

	key = jhash(&service->sid, 16, key);
	key = jhash_3words(service->sid_flags, service->endpoint_behavior, service->loc_block_len,
			   key);
	key = jhash_3words(service->loc_node_len, service->func_len, service->arg_len, key);
	key = jhash_2words(service->transposition_len, service->transposition_offset, key);
	return key;
}

static bool srv6_service_hash_cmp(const void *p1, const void *p2)
{
	const struct bgp_attr_srv6_service *service1 = p1;
	const struct bgp_attr_srv6_service *service2 = p2;

	return sid_same(&service1->sid, &service2->sid) &&
	       service1->sid_flags == service2->sid_flags &&
	       service1->endpoint_behavior == service2->endpoint_behavior &&
	       service1->loc_block_len == service2->loc_block_len &&
	       service1->loc_node_len == service2->loc_node_len &&
	       service1->func_len == service2->func_len &&
	       service1->arg_len == service2->arg_len &&
	       service1->transposition_len == service2->transposition_len &&
	       service1->transposition_offset == service2->transposition_offset;
}

static uint32_t srv6_service_entry_hash(const struct srv6_service_entry *entry)
{
	return srv6_service_hash_key_make(entry->service);
}

static int srv6_service_entry_cmp(const struct srv6_service_entry *a,
				  const struct srv6_service_entry *b)
{
	return srv6_service_hash_cmp(a->service, b->service) ? 0 : 1;
}

static bool srv6_service_same(const struct bgp_attr_srv6_service *h1,
			      const struct bgp_attr_srv6_service *h2)
{
	if (h1 == h2)
		return true;
	else if (h1 == NULL || h2 == NULL)
		return false;
	else
		return srv6_service_hash_cmp((const void *)h1, (const void *)h2);
}

static unsigned int srv6_vpn_hash_key_make(const void *p)
{
	const struct bgp_attr_srv6_vpn *vpn = p;
	uint32_t key = 0;

	key = jhash(&vpn->sid, 16, key);
	key = jhash_1word(vpn->sid_flags, key);
	return key;
}

static bool srv6_vpn_hash_cmp(const void *p1, const void *p2)
{
	const struct bgp_attr_srv6_vpn *vpn1 = p1;
	const struct bgp_attr_srv6_vpn *vpn2 = p2;

	return sid_same(&vpn1->sid, &vpn2->sid)
	       && vpn1->sid_flags == vpn2->sid_flags;
}

static bool srv6_vpn_same(const struct bgp_attr_srv6_vpn *h1,
			  const struct bgp_attr_srv6_vpn *h2)
{
	if (h1 == h2)
		return true;
	else if (h1 == NULL || h2 == NULL)
		return false;
	else
		return srv6_vpn_hash_cmp((const void *)h1, (const void *)h2);
}

static void srv6_init(void)
{
	srv6_service_init(srv6_l2service_head);
	srv6_service_init(srv6_l3service_head);
	srv6_vpn_hash = hash_create(srv6_vpn_hash_key_make, srv6_vpn_hash_cmp,
				    "BGP Prefix-SID SRv6-VPN-Service-TLV");
}

static void srv6_service_table_clear(struct srv6_service_head *head)
{
	struct srv6_service_entry *entry;

	while ((entry = srv6_service_pop(head))) {
		bgp_attr_srv6_service_free(entry->service);
		XFREE(MTYPE_BGP_SRV6_SERVICE_ENTRY, entry);
	}
	srv6_service_fini(head);
}

static void srv6_finish(void)
{
	srv6_service_table_clear(srv6_l2service_head);
	srv6_service_table_clear(srv6_l3service_head);
	hash_clean_and_free(&srv6_vpn_hash, (void (*)(void *))srv6_vpn_free);
}

static unsigned int transit_hash_key_make(const void *p)
{
	const struct transit *transit = p;

	return jhash(transit->val, transit->length, 0);
}

static bool transit_hash_cmp(const void *p1, const void *p2)
{
	const struct transit *transit1 = p1;
	const struct transit *transit2 = p2;

	return (transit1->length == transit2->length
		&& memcmp(transit1->val, transit2->val, transit1->length) == 0);
}

static void transit_init(void)
{
	transit_hash = hash_create(transit_hash_key_make, transit_hash_cmp,
				   "BGP Transit Hash");
}

static void transit_finish(void)
{
	hash_clean_and_free(&transit_hash, (void (*)(void *))transit_free);
}

struct attr_extra *bgp_attr_extra_get(struct attr *attr)
{
	if (!attr->extra)
		attr->extra = XCALLOC(MTYPE_ATTR_EXTRA, sizeof(struct attr_extra));

	attr->extra->refcnt++;

	return attr->extra;
}

void bgp_attr_extra_put(struct attr *attr)
{
	if (!attr->extra)
		return;

	assert(attr->extra->refcnt > 0);

	if (--attr->extra->refcnt == 0)
		XFREE(MTYPE_ATTR_EXTRA, attr->extra);
}

struct attr_extra *bgp_attr_extra_dup(const struct attr_extra *src)
{
	struct attr_extra *dup;

	if (!src)
		return NULL;

	dup = XCALLOC(MTYPE_ATTR_EXTRA, sizeof(struct attr_extra));
	*dup = *src;

	return dup;
}

static bool bgp_attr_owns_extra(const struct attr *attr)
{
	return attr->extra && !attr->refcnt && attr->attr_intern_reuse.parsed_attr != attr;
}

void bgp_attr_extra_discard(struct attr *attr)
{
	if (!attr || !attr->extra)
		return;

	XFREE(MTYPE_ATTR_EXTRA, attr->extra);
}

void bgp_attr_dup_into(struct attr *to, const struct attr *from)
{
	if (to == from)
		return;

	*to = *from;
	to->refcnt = 0;

	memset(&to->attr_intern_reuse, 0, sizeof(to->attr_intern_reuse));

	if (to->extra)
		to->extra = bgp_attr_extra_dup(to->extra);
}

/* Attribute hash routines. */
static struct hash *attrhash;

unsigned long int attr_count(void)
{
	return attrhash->count;
}

unsigned long int attr_unknown_count(void)
{
	return transit_hash->count;
}

static unsigned int bgp_attr_partial_attrs_hash_key(uint64_t partial_attrs)
{
	uint32_t key = 0;

	key = jhash_1word((uint32_t)(partial_attrs >> 32), key);
	key = jhash_1word((uint32_t)partial_attrs, key);

	return key;
}

unsigned int attrhash_key_make(const void *p)
{
	const struct attr *attr = (struct attr *)p;
	uint32_t key = 0;
#define MIX(val)	key = jhash_1word(val, key)
#define MIX3(a, b, c)	key = jhash_3words((a), (b), (c), key)

	MIX3(attr->origin, attr->nexthop.s_addr, attr->med);
	MIX3(attr->local_pref, attr->aggregator_as,
	     attr->aggregator_addr.s_addr);
	MIX3(attr->weight, attr->mp_nexthop_global_in.s_addr,
	     attr->originator_id.s_addr);
	MIX3(attr->tag, attr->label, attr->label_index);

	if (attr->aspath)
		MIX(aspath_key_make(attr->aspath));
	if (bgp_attr_get_community(attr))
		MIX(community_hash_make(bgp_attr_get_community(attr)));
	if (bgp_attr_get_lcommunity(attr))
		MIX(lcommunity_hash_make(bgp_attr_get_lcommunity(attr)));
	if (bgp_attr_get_ecommunity(attr))
		MIX(ecommunity_hash_make(bgp_attr_get_ecommunity(attr)));
	if (bgp_attr_get_ipv6_ecommunity(attr))
		MIX(ecommunity_hash_make(bgp_attr_get_ipv6_ecommunity(attr)));
	if (bgp_attr_get_cluster(attr))
		MIX(cluster_hash_key_make(bgp_attr_get_cluster(attr)));
	if (bgp_attr_get_transit(attr))
		MIX(transit_hash_key_make(bgp_attr_get_transit(attr)));
	if (bgp_attr_get_aigp_tlvs(attr))
		MIX(bgp_aigp_tlvs_hash_key(bgp_attr_get_aigp_tlvs(attr)));
	if (attr->encap_subtlvs)
		MIX(encap_hash_key_make(attr->encap_subtlvs));
	if (bgp_attr_get_srv6_l2service(attr))
		MIX(srv6_service_hash_key_make(bgp_attr_get_srv6_l2service(attr)));
	if (bgp_attr_get_srv6_l3service(attr))
		MIX(srv6_service_hash_key_make(bgp_attr_get_srv6_l3service(attr)));
	if (bgp_attr_get_evpn_overlay(attr))
		MIX(evpn_overlay_hash_key_make(bgp_attr_get_evpn_overlay(attr)));
	if (bgp_attr_get_srv6_vpn(attr))
		MIX(srv6_vpn_hash_key_make(bgp_attr_get_srv6_vpn(attr)));
#ifdef ENABLE_BGP_VNC
	struct bgp_attr_encap_subtlv *vnc_subtlvs =
		bgp_attr_get_vnc_subtlvs(attr);
	if (vnc_subtlvs)
		MIX(encap_hash_key_make(vnc_subtlvs));
#endif
	MIX3(attr->mp_nexthop_len, attr->rmap_table_id, attr->nh_type);
	key = jhash(attr->mp_nexthop_global.s6_addr, IPV6_MAX_BYTELEN, key);
	key = jhash(attr->mp_nexthop_local.s6_addr, IPV6_MAX_BYTELEN, key);
	MIX3(attr->nh_ifindex, attr->nh_lla_ifindex, attr->distance);
	MIX(attr->bh_type);
	MIX(bgp_attr_get_otc(attr));
	MIX3(bgp_attr_get_mm_seqnum(attr), bgp_attr_get_df_alg(attr), bgp_attr_get_df_pref(attr));
	MIX(attr->encap_tunneltype);
	MIX(bgp_attr_get_pmsi_tnl_type(attr));
	if (bgp_attr_get_pmsi_tnl_type(attr) == PMSI_TNLTYPE_INGR_REPL)
		key = jhash(bgp_attr_get_tunn_id(attr)->s6_addr, IPV6_MAX_BYTELEN, key);
	key = jhash(bgp_attr_get_rmac(attr), sizeof(struct ethaddr), key);
	if (bgp_attr_get_nhc(attr))
		MIX(bgp_nhc_hash_key_make(bgp_attr_get_nhc(attr)));
	if (bgp_attr_get_ls_attr(attr))
		MIX(bgp_ls_attr_hash_key(bgp_attr_get_ls_attr(attr)));
	if (bgp_attr_get_partial_attrs(attr))
		MIX(bgp_attr_partial_attrs_hash_key(bgp_attr_get_partial_attrs(attr)));

	return key;
}

bool attrhash_cmp(const void *p1, const void *p2)
{
	const struct attr *attr1 = p1;
	const struct attr *attr2 = p2;

	if (attr1->flag == attr2->flag && attr1->origin == attr2->origin &&
	    attr1->nexthop.s_addr == attr2->nexthop.s_addr &&
	    attr1->aspath == attr2->aspath &&
	    bgp_attr_get_community(attr1) == bgp_attr_get_community(attr2) &&
	    attr1->med == attr2->med && attr1->local_pref == attr2->local_pref &&
	    attr1->rmap_change_flags == attr2->rmap_change_flags) {
		if (attr1->aggregator_as == attr2->aggregator_as &&
		    attr1->aggregator_addr.s_addr == attr2->aggregator_addr.s_addr &&
		    attr1->weight == attr2->weight && attr1->tag == attr2->tag &&
		    attr1->label_index == attr2->label_index &&
		    attr1->mp_nexthop_len == attr2->mp_nexthop_len &&
		    bgp_attr_get_ecommunity(attr1) == bgp_attr_get_ecommunity(attr2) &&
		    bgp_attr_get_ipv6_ecommunity(attr1) == bgp_attr_get_ipv6_ecommunity(attr2) &&
		    bgp_attr_get_lcommunity(attr1) == bgp_attr_get_lcommunity(attr2) &&
		    bgp_attr_get_cluster(attr1) == bgp_attr_get_cluster(attr2) &&
		    bgp_attr_get_transit(attr1) == bgp_attr_get_transit(attr2) &&
		    bgp_attr_get_aigp_tlvs(attr1) == bgp_attr_get_aigp_tlvs(attr2) &&
		    attr1->rmap_table_id == attr2->rmap_table_id &&
		    (attr1->encap_tunneltype == attr2->encap_tunneltype) &&
		    encap_same(attr1->encap_subtlvs, attr2->encap_subtlvs)
#ifdef ENABLE_BGP_VNC
		    && encap_same(bgp_attr_get_vnc_subtlvs(attr1), bgp_attr_get_vnc_subtlvs(attr2))
#endif
		    && IPV6_ADDR_SAME(&attr1->mp_nexthop_global, &attr2->mp_nexthop_global) &&
		    IPV6_ADDR_SAME(&attr1->mp_nexthop_local, &attr2->mp_nexthop_local) &&
		    IPV4_ADDR_SAME(&attr1->mp_nexthop_global_in, &attr2->mp_nexthop_global_in) &&
		    IPV4_ADDR_SAME(&attr1->originator_id, &attr2->originator_id) &&
		    overlay_index_same(attr1, attr2) &&
		    !memcmp(bgp_attr_get_esi(attr1), bgp_attr_get_esi(attr2), sizeof(esi_t)) &&
		    bgp_attr_get_es_flags(attr1) == bgp_attr_get_es_flags(attr2) &&
		    bgp_attr_get_mm_seqnum(attr1) == bgp_attr_get_mm_seqnum(attr2) &&
		    bgp_attr_get_mm_sync_seqnum(attr1) == bgp_attr_get_mm_sync_seqnum(attr2) &&
		    bgp_attr_get_df_pref(attr1) == bgp_attr_get_df_pref(attr2) &&
		    bgp_attr_get_df_alg(attr1) == bgp_attr_get_df_alg(attr2) &&
		    attr1->nh_ifindex == attr2->nh_ifindex &&
		    attr1->nh_lla_ifindex == attr2->nh_lla_ifindex &&
		    attr1->nh_flags == attr2->nh_flags && attr1->distance == attr2->distance &&
		    srv6_service_same(bgp_attr_get_srv6_l2service(attr1),
				      bgp_attr_get_srv6_l2service(attr2)) &&
		    srv6_service_same(bgp_attr_get_srv6_l3service(attr1),
				      bgp_attr_get_srv6_l3service(attr2)) &&
		    srv6_vpn_same(bgp_attr_get_srv6_vpn(attr1), bgp_attr_get_srv6_vpn(attr2)) &&
		    attr1->nh_type == attr2->nh_type && attr1->bh_type == attr2->bh_type &&
		    bgp_attr_get_otc(attr1) == bgp_attr_get_otc(attr2) &&
		    bgp_attr_get_partial_attrs(attr1) == bgp_attr_get_partial_attrs(attr2) &&
		    !memcmp(bgp_attr_get_rmac(attr1), bgp_attr_get_rmac(attr2),
			    sizeof(struct ethaddr)) &&
		    bgp_nhc_same(bgp_attr_get_nhc(attr1), bgp_attr_get_nhc(attr2)) &&
		    bgp_ls_attr_same(bgp_attr_get_ls_attr(attr1), bgp_attr_get_ls_attr(attr2)) &&
		    (bgp_attr_get_pmsi_tnl_type(attr1) == bgp_attr_get_pmsi_tnl_type(attr2)) &&
		    IPV6_ADDR_SAME(bgp_attr_get_tunn_id(attr1), bgp_attr_get_tunn_id(attr2)))
			return true;
	}

	return false;
}

static void attrhash_init(void)
{
	attrhash =
		hash_create(attrhash_key_make, attrhash_cmp, "BGP Attributes");
}

/*
 * special for hash_clean below
 */
static void attr_vfree(void *a)
{
	struct attr *attr = a;

	XFREE(MTYPE_ATTR_EXTRA, attr->extra);
	XFREE(MTYPE_ATTR, attr);
}

static void attrhash_finish(void)
{
	hash_clean_and_free(&attrhash, attr_vfree);
}

static void attr_show_all_iterator(struct hash_bucket *bucket, void *args[])
{
	struct attr *attr = bucket->data;
	struct in6_addr *sid = NULL, *l2sid = NULL;
	struct bgp_nhc *nhc = bgp_attr_get_nhc(attr);
	struct bgp_nhc_tlv *tlv = NULL;
	struct vty *vty = args[0];
	uint32_t *counters = args[1];
	bool summary = *(bool *)args[2];
	unsigned int i;

	/* Only attribute types 1-64 have a bit in attr->flag */
	for (i = 1; i <= 64; i++) {
		if (bgp_attr_exists_type(attr, i))
			counters[i]++;
	}

	if (summary)
		return;

	if (bgp_attr_get_srv6_l2service(attr))
		l2sid = &bgp_attr_get_srv6_l2service(attr)->sid;

	if (bgp_attr_get_srv6_l3service(attr))
		sid = &bgp_attr_get_srv6_l3service(attr)->sid;
	else if (bgp_attr_get_srv6_vpn(attr))
		sid = &bgp_attr_get_srv6_vpn(attr)->sid;

	vty_out(vty, "attr[%ld] nexthop %pI4\n", attr->refcnt, &attr->nexthop);

	vty_out(vty,
		"\tflags: %" PRIu64
		" distance: %u med: %u local_pref: %u origin: %u weight: %u label: %u sid: %pI6 l2sid: %pI6 aigp_metric: %" PRIu64
		"\n",
		attr->flag, attr->distance, attr->med, attr->local_pref, attr->origin,
		attr->weight, attr->label, sid, l2sid, bgp_attr_get_aigp_metric(attr));
	vty_out(vty,
		"\tnh_ifindex: %u nh_flags: %u distance: %u nexthop_global: %pI6 nexthop_local: %pI6 nexthop_local_ifindex: %u\n",
		attr->nh_ifindex, attr->nh_flags, attr->distance, &attr->mp_nexthop_global,
		&attr->mp_nexthop_local, attr->nh_lla_ifindex);
	vty_out(vty, "\taspath: %s Community: %s Large Community: %s\n", aspath_print(attr->aspath),
		community_str(attr->community, false), lcommunity_str(attr->lcommunity, false));
	vty_out(vty, "\tExtended Community: %s Extended IPv6 Community: %s\n",
		ecommunity_str(attr->ecommunity),
		ecommunity_str(bgp_attr_get_ipv6_ecommunity(attr)));

	if (nhc) {
		vty_out(vty, "\tNHC: TLVs length %d\n", nhc->tlvs_length);
		for (tlv = nhc->tlvs; tlv; tlv = tlv->next)
			vty_out(vty, "\t  TLV: code %d, length %d, value %p\n", tlv->code,
				tlv->length, tlv->value);
	}
}

void attr_show_all(struct vty *vty, bool summary)
{
	unsigned int i;
	void *args[3];
	uint32_t counters[256] = { 0 };

	args[0] = vty;
	args[1] = &counters;
	args[2] = &summary;

	hash_iterate(attrhash, (void (*)(struct hash_bucket *, void *))attr_show_all_iterator,
		     args);

	if (summary) {
		const char *str;

		vty_out(vty, "Total attributes: %lu\n", attr_count());
		vty_out(vty, "Attributes:\n");
		for (i = 1; i <= BGP_ATTR_MAX; i++) {
			if (!counters[i])
				continue;

			str = lookup_msg(attr_str, i, "");
			if (!strlen(str))
				continue;

			vty_out(vty, " %s (%d): %u\n", str, i, counters[i]);
		}
	}
}

static void *bgp_attr_hash_alloc(void *p)
{
	struct attr *val = (struct attr *)p;
	struct attr *attr;

	attr = XMALLOC(MTYPE_ATTR, sizeof(struct attr));
	*attr = *val;
	memset(&attr->attr_intern_reuse, 0, sizeof(attr->attr_intern_reuse));
	if (val->extra) {
		if (bgp_attr_owns_extra(val))
			val->extra = NULL;
		else
			attr->extra = bgp_attr_extra_dup(val->extra);
	}
	if (val->encap_subtlvs) {
		val->encap_subtlvs = NULL;
	}
#ifdef ENABLE_BGP_VNC
	struct bgp_attr_encap_subtlv *vnc_subtlvs =
		bgp_attr_get_vnc_subtlvs(val);

	if (vnc_subtlvs)
		bgp_attr_set_vnc_subtlvs(val, NULL);
#endif

	attr->refcnt = 0;
	return attr;
}

/* Internet argument attribute. */
struct attr *bgp_attr_intern(struct attr *attr)
{
	struct attr *find;
	struct ecommunity *ecomm = NULL;
	struct ecommunity *ipv6_ecomm = NULL;
	struct lcommunity *lcomm = NULL;
	struct community *comm = NULL;
	struct bgp_route_evpn *bre = NULL;
	struct attr *reuse_anchor = attr->attr_intern_reuse.parsed_attr;

	/* Intern referenced structure. */
	if (attr->aspath) {
		if (!attr->aspath->refcnt)
			attr->aspath = aspath_intern(attr->aspath);
		else
			attr->aspath->refcnt++;
	}

	comm = bgp_attr_get_community(attr);
	if (comm) {
		if (!comm->refcnt)
			bgp_attr_set_community(attr, community_intern(comm));
		else
			comm->refcnt++;
	}

	ecomm = bgp_attr_get_ecommunity(attr);
	if (ecomm) {
		if (!ecomm->refcnt)
			bgp_attr_set_ecommunity(attr, ecommunity_intern(ecomm));
		else
			ecomm->refcnt++;
	}

	ipv6_ecomm = bgp_attr_get_ipv6_ecommunity(attr);
	if (ipv6_ecomm) {
		if (!ipv6_ecomm->refcnt)
			bgp_attr_set_ipv6_ecommunity(
				attr, ecommunity_intern(ipv6_ecomm));
		else
			ipv6_ecomm->refcnt++;
	}

	lcomm = bgp_attr_get_lcommunity(attr);
	if (lcomm) {
		if (!lcomm->refcnt)
			bgp_attr_set_lcommunity(attr, lcommunity_intern(lcomm));
		else
			lcomm->refcnt++;
	}

	struct cluster_list *cluster = bgp_attr_get_cluster(attr);

	if (cluster) {
		if (!cluster->refcnt)
			bgp_attr_set_cluster(attr, cluster_intern(cluster));
		else
			cluster->refcnt++;
	}

	struct transit *transit = bgp_attr_get_transit(attr);

	if (transit) {
		if (!transit->refcnt)
			bgp_attr_set_transit(attr, transit_intern(transit));
		else
			transit->refcnt++;
	}

	struct bgp_aigp_tlvs *aigp_tlvs = bgp_attr_get_aigp_tlvs(attr);

	if (aigp_tlvs) {
		if (!aigp_tlvs->refcnt)
			bgp_attr_set_aigp_tlvs(attr, aigp_tlvs_intern(aigp_tlvs));
		else
			aigp_tlvs->refcnt++;
	}

	if (attr->encap_subtlvs) {
		if (!attr->encap_subtlvs->refcnt)
			attr->encap_subtlvs = encap_intern(attr->encap_subtlvs,
							   ENCAP_SUBTLV_TYPE);
		else
			attr->encap_subtlvs->refcnt++;
	}

	bre = bgp_attr_get_evpn_overlay(attr);
	if (bre) {
		if (!bre->refcnt)
			bgp_attr_set_evpn_overlay(attr,
						  evpn_overlay_intern(bre));
		else
			bre->refcnt++;
	}

	{
		struct bgp_attr_srv6_service *srv6_l2service = bgp_attr_get_srv6_l2service(attr);

		if (srv6_l2service) {
			if (!srv6_l2service->refcnt)
				bgp_attr_set_srv6_l2service(attr, bgp_attr_srv6_l2service_intern(
									  srv6_l2service));
			else
				srv6_l2service->refcnt++;
		}
	}

	{
		struct bgp_attr_srv6_service *srv6_l3service = bgp_attr_get_srv6_l3service(attr);

		if (srv6_l3service) {
			if (!srv6_l3service->refcnt)
				bgp_attr_set_srv6_l3service(attr, bgp_attr_srv6_l3service_intern(
									  srv6_l3service));
			else
				srv6_l3service->refcnt++;
		}
	}
	{
		struct bgp_attr_srv6_vpn *vpn = bgp_attr_get_srv6_vpn(attr);

		if (vpn) {
			if (!vpn->refcnt)
				bgp_attr_set_srv6_vpn(attr, srv6_vpn_intern(vpn));
			else
				vpn->refcnt++;
		}
	}
#ifdef ENABLE_BGP_VNC
	struct bgp_attr_encap_subtlv *vnc_subtlvs =
		bgp_attr_get_vnc_subtlvs(attr);

	if (vnc_subtlvs) {
		if (!vnc_subtlvs->refcnt)
			bgp_attr_set_vnc_subtlvs(
				attr,
				encap_intern(vnc_subtlvs, VNC_SUBTLV_TYPE));
		else
			vnc_subtlvs->refcnt++;
	}
#endif

	struct bgp_nhc *nhc = bgp_attr_get_nhc(attr);

	if (nhc) {
		if (!nhc->refcnt)
			bgp_attr_set_nhc(attr, bgp_nhc_intern(nhc));
		else
			nhc->refcnt++;
	}

	if (bgp_attr_get_ls_attr(attr)) {
		if (!bgp_attr_get_ls_attr(attr)->refcnt)
			bgp_attr_set_ls_attr(attr, bgp_ls_attr_intern(bgp_attr_get_ls_attr(attr)));
		else
			bgp_attr_get_ls_attr(attr)->refcnt++;
	}

	/* At this point, attr only contains intern'd pointers.  that means
	 * if we find it in attrhash, it has all the same pointers and we
	 * correctly updated the refcounts on these.
	 * If we don't find it, we need to allocate a one because in all
	 * cases this returns a new reference to a hashed attr, but the input
	 * wasn't on hash.
	 * Also, we are trying to avoid duplicate attr interning by cache
	 * and reusing the already interned attr.
	 * It is upto the caller to set the parsed_attr to make use of this code.
	 * If the incoming attr equals the original parsed attr, reuse the
	 * cached attr. Otherwise, do new intern and populate the cache.
	 */
	if (reuse_anchor && reuse_anchor->attr_intern_reuse.valid &&
	    reuse_anchor->attr_intern_reuse.parsed_attr &&
	    reuse_anchor->attr_intern_reuse.parsed_attr ==
		    reuse_anchor && /* self-anchored by caller */
	    attrhash_cmp(attr, reuse_anchor->attr_intern_reuse.parsed_attr)) {
		find = reuse_anchor->attr_intern_reuse.interned;
		find->refcnt++;
	} else {
		find = (struct attr *)hash_get(attrhash, attr, bgp_attr_hash_alloc);
		find->refcnt++;
		/* Populate cache only for the unchanged-parsed-attr case */
		if (reuse_anchor && reuse_anchor->attr_intern_reuse.parsed_attr &&
		    attrhash_cmp(find, reuse_anchor->attr_intern_reuse.parsed_attr)) {
			reuse_anchor->attr_intern_reuse.valid = true;
			reuse_anchor->attr_intern_reuse.interned = find;
		}
	}

	if (bgp_attr_owns_extra(attr))
		bgp_attr_extra_discard(attr);

	return find;
}

/* Make network statement's attribute. */
struct attr *bgp_attr_default_set(struct attr *attr, struct bgp *bgp,
				  uint8_t origin)
{
	memset(attr, 0, sizeof(struct attr));

	attr->origin = origin;
	bgp_attr_set(attr, BGP_ATTR_ORIGIN);
	attr->aspath = aspath_empty(bgp->asnotation);
	bgp_attr_set(attr, BGP_ATTR_AS_PATH);
	attr->weight = BGP_ATTR_DEFAULT_WEIGHT;
	attr->tag = 0;
	attr->label_index = BGP_INVALID_LABEL_INDEX;
	attr->label = MPLS_INVALID_LABEL;
	attr->mp_nexthop_len = IPV6_MAX_BYTELEN;
	attr->local_pref = bgp->default_local_pref;

	return attr;
}

/* Create the attributes for an aggregate */
struct attr *bgp_attr_aggregate_intern(
	struct bgp *bgp, uint8_t origin, struct aspath *aspath,
	struct community *community, struct ecommunity *ecommunity,
	struct lcommunity *lcommunity, struct bgp_aggregate *aggregate,
	uint8_t atomic_aggregate, const struct prefix *p)
{
	struct attr attr;
	struct attr *new;
	route_map_result_t ret;

	memset(&attr, 0, sizeof(attr));

	/* Origin attribute. */
	attr.origin = origin;
	bgp_attr_set(&attr, BGP_ATTR_ORIGIN);

	/* MED */
	bgp_attr_set_med(&attr, 0);

	/* AS path attribute. */
	if (aspath)
		attr.aspath = aspath_intern(aspath);
	else
		attr.aspath = aspath_empty(bgp->asnotation);
	bgp_attr_set(&attr, BGP_ATTR_AS_PATH);

	if (community) {
		uint32_t gshut = COMMUNITY_GSHUT;

		/* If we are not shutting down ourselves and we are
		 * aggregating a route that contains the GSHUT community we
		 * need to remove that community when creating the aggregate */
		if (!bgp_in_graceful_shutdown(bgp)
		    && community_include(community, gshut)) {
			community_del_val(community, &gshut);
		}

		bgp_attr_set_community(&attr, community);
	}

	if (ecommunity)
		bgp_attr_set_ecommunity(&attr, ecommunity);

	if (lcommunity)
		bgp_attr_set_lcommunity(&attr, lcommunity);

	if (bgp_in_graceful_shutdown(bgp))
		bgp_attr_add_gshut_community(&attr);

	attr.label_index = BGP_INVALID_LABEL_INDEX;
	attr.label = MPLS_INVALID_LABEL;
	attr.weight = BGP_ATTR_DEFAULT_WEIGHT;
	attr.mp_nexthop_len = IPV6_MAX_BYTELEN;
	if (!aggregate->as_set || atomic_aggregate)
		bgp_attr_set(&attr, BGP_ATTR_ATOMIC_AGGREGATE);
	bgp_attr_set(&attr, BGP_ATTR_AGGREGATOR);
	if (CHECK_FLAG(bgp->config, BGP_CONFIG_CONFEDERATION))
		attr.aggregator_as = bgp->confed_id;
	else
		attr.aggregator_as = bgp->as;
	attr.aggregator_addr = bgp->router_id;

	/* Aggregate are done for IPv4/IPv6 so checking ipv4 family,
	 * This should only be set for IPv4 AFI type
	 * based on RFC-4760:
	 * "An UPDATE message that carries no NLRI,
	 * other than the one encoded in
	 * the MP_REACH_NLRI attribute,
	 * SHOULD NOT carry the NEXT_HOP
	 * attribute"
	 */
	if (p->family == AF_INET) {
		/* Next hop attribute.  */
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		attr.mp_nexthop_len = IPV4_MAX_BYTELEN;
	}

	/* Apply route-map */
	if (aggregate->rmap.name) {
		struct attr attr_tmp;
		struct bgp_path_info rmap_path;

		bgp_attr_dup_into(&attr_tmp, &attr);

		memset(&rmap_path, 0, sizeof(rmap_path));
		rmap_path.peer = bgp->peer_self;
		rmap_path.attr = &attr_tmp;

		SET_FLAG(bgp->peer_self->rmap_type, PEER_RMAP_TYPE_AGGREGATE);

		ret = route_map_apply(aggregate->rmap.map, p, &rmap_path);

		bgp->peer_self->rmap_type = 0;

		if (ret == RMAP_DENYMATCH) {
			/* Free uninterned attribute. */
			bgp_attr_flush(&attr_tmp);

			/* Unintern original. */
			aspath_unintern(&attr.aspath);
			return NULL;
		}

		if (bgp_in_graceful_shutdown(bgp))
			bgp_attr_add_gshut_community(&attr_tmp);

		new = bgp_attr_intern(&attr_tmp);
	} else {

		if (bgp_in_graceful_shutdown(bgp))
			bgp_attr_add_gshut_community(&attr);

		new = bgp_attr_intern(&attr);
	}

	/* Always release the 'intern()'ed AS Path. */
	aspath_unintern(&attr.aspath);

	return new;
}

/* Unintern just the sub-components of the attr, but not the attr */
void bgp_attr_unintern_sub(struct attr *attr)
{
	struct ecommunity *ecomm = NULL;
	struct ecommunity *ipv6_ecomm = NULL;
	struct cluster_list *cluster;
	struct lcommunity *lcomm = NULL;
	struct community *comm = NULL;
	struct transit *transit;
	struct bgp_route_evpn *bre;
	struct bgp_nhc *nhc;
	struct bgp_ls_attr *ls_attr;
	struct bgp_aigp_tlvs *aigp_tlvs;

	/* aspath refcount should be decrement. */
	aspath_unintern(&attr->aspath);
	bgp_attr_unset(attr, BGP_ATTR_AS_PATH);

	comm = bgp_attr_get_community(attr);
	community_unintern(&comm);
	bgp_attr_set_community(attr, NULL);

	ecomm = bgp_attr_get_ecommunity(attr);
	ecommunity_unintern(&ecomm);
	bgp_attr_set_ecommunity(attr, NULL);

	ipv6_ecomm = bgp_attr_get_ipv6_ecommunity(attr);
	ecommunity_unintern(&ipv6_ecomm);
	bgp_attr_set_ipv6_ecommunity(attr, NULL);

	lcomm = bgp_attr_get_lcommunity(attr);
	lcommunity_unintern(&lcomm);
	bgp_attr_set_lcommunity(attr, NULL);

	cluster = bgp_attr_get_cluster(attr);
	cluster_unintern(&cluster);
	bgp_attr_set_cluster(attr, NULL);

	transit = bgp_attr_get_transit(attr);
	transit_unintern(&transit);
	bgp_attr_set_transit(attr, NULL);

	nhc = bgp_attr_get_nhc(attr);
	bgp_nhc_unintern(&nhc);
	bgp_attr_set_nhc(attr, NULL);

	encap_unintern(&attr->encap_subtlvs, ENCAP_SUBTLV_TYPE);

#ifdef ENABLE_BGP_VNC
	struct bgp_attr_encap_subtlv *vnc_subtlvs =
		bgp_attr_get_vnc_subtlvs(attr);

	encap_unintern(&vnc_subtlvs, VNC_SUBTLV_TYPE);
	bgp_attr_set_vnc_subtlvs(attr, NULL);
#endif

	{
		struct bgp_attr_srv6_service *srv6_l2service = bgp_attr_get_srv6_l2service(attr);

		srv6_l2service_unintern(&srv6_l2service);
		bgp_attr_set_srv6_l2service(attr, srv6_l2service);
	}
	{
		struct bgp_attr_srv6_service *srv6_l3service = bgp_attr_get_srv6_l3service(attr);

		srv6_l3service_unintern(&srv6_l3service);
		bgp_attr_set_srv6_l3service(attr, srv6_l3service);
	}
	{
		struct bgp_attr_srv6_vpn *vpn = bgp_attr_get_srv6_vpn(attr);

		srv6_vpn_unintern(&vpn);
		bgp_attr_set_srv6_vpn(attr, vpn);
	}

	bre = bgp_attr_get_evpn_overlay(attr);
	evpn_overlay_unintern(&bre);
	bgp_attr_set_evpn_overlay(attr, NULL);

	ls_attr = bgp_attr_get_ls_attr(attr);
	bgp_ls_attr_unintern(&ls_attr);
	bgp_attr_set_ls_attr(attr, NULL);

	aigp_tlvs = bgp_attr_get_aigp_tlvs(attr);
	aigp_tlvs_unintern(&aigp_tlvs);
	bgp_attr_set_aigp_tlvs(attr, NULL);

	bgp_attr_set_pmsi_tnl_type(attr, PMSI_TNLTYPE_NO_INFO);

	XFREE(MTYPE_ATTR_EXTRA, attr->extra);
	attr->extra = NULL;
}

/* Clear cached intern_attr if it points to the attr that is being uninterned */
void bgp_attr_unintern_clear_reuse(struct attr *parsed_attr, struct attr **p)
{
	if (parsed_attr && parsed_attr->attr_intern_reuse.valid &&
	    parsed_attr->attr_intern_reuse.interned == *p) {
		parsed_attr->attr_intern_reuse.valid = false;
		parsed_attr->attr_intern_reuse.interned = NULL;
	}
	bgp_attr_unintern(p);
}

/* Free bgp attribute and aspath. */
void bgp_attr_unintern(struct attr **pattr)
{
	struct attr *attr = *pattr;
	struct attr *ret;
	struct attr tmp;

	/* Decrement attribute reference. */
	attr->refcnt--;

	if (attr->refcnt == 0) {
		ret = hash_release(attrhash, attr);
		assert(ret != NULL);
		bgp_attr_unintern_sub(attr);
		XFREE(MTYPE_ATTR, attr);
		*pattr = NULL;
	} else {
		bgp_attr_dup_into(&tmp, attr);
		bgp_attr_unintern_sub(&tmp);
	}
}

void bgp_attr_flush(struct attr *attr)
{
	struct ecommunity *ecomm;
	struct ecommunity *ipv6_ecomm;
	struct cluster_list *cluster;
	struct lcommunity *lcomm;
	struct community *comm;
	struct bgp_route_evpn *bre;
	struct bgp_nhc *nhc;

	if (attr->aspath && !attr->aspath->refcnt) {
		aspath_free(attr->aspath);
		attr->aspath = NULL;
	}
	comm = bgp_attr_get_community(attr);
	if (comm && !comm->refcnt)
		community_free(&comm);
	bgp_attr_set_community(attr, NULL);

	ecomm = bgp_attr_get_ecommunity(attr);
	if (ecomm && !ecomm->refcnt)
		ecommunity_free(&ecomm);
	bgp_attr_set_ecommunity(attr, NULL);

	ipv6_ecomm = bgp_attr_get_ipv6_ecommunity(attr);
	if (ipv6_ecomm && !ipv6_ecomm->refcnt)
		ecommunity_free(&ipv6_ecomm);
	bgp_attr_set_ipv6_ecommunity(attr, NULL);

	lcomm = bgp_attr_get_lcommunity(attr);
	if (lcomm && !lcomm->refcnt)
		lcommunity_free(&lcomm);
	bgp_attr_set_lcommunity(attr, NULL);

	cluster = bgp_attr_get_cluster(attr);
	if (cluster && !cluster->refcnt) {
		cluster_free(cluster);
		bgp_attr_set_cluster(attr, NULL);
	}

	struct transit *transit = bgp_attr_get_transit(attr);

	if (transit && !transit->refcnt) {
		transit_free(transit);
		bgp_attr_set_transit(attr, NULL);
	}
	if (attr->encap_subtlvs && !attr->encap_subtlvs->refcnt) {
		encap_free(attr->encap_subtlvs);
		attr->encap_subtlvs = NULL;
	}
	{
		struct bgp_attr_srv6_service *srv6_l2service = bgp_attr_get_srv6_l2service(attr);

		if (srv6_l2service && !srv6_l2service->refcnt) {
			bgp_attr_srv6_service_free(srv6_l2service);
			bgp_attr_set_srv6_l2service(attr, NULL);
		}
	}
	{
		struct bgp_attr_srv6_service *srv6_l3service = bgp_attr_get_srv6_l3service(attr);

		if (srv6_l3service && !srv6_l3service->refcnt) {
			bgp_attr_srv6_service_free(srv6_l3service);
			bgp_attr_set_srv6_l3service(attr, NULL);
		}
	}
	{
		struct bgp_attr_srv6_vpn *vpn = bgp_attr_get_srv6_vpn(attr);

		if (vpn && !vpn->refcnt) {
			srv6_vpn_free(vpn);
			bgp_attr_set_srv6_vpn(attr, NULL);
		}
	}
#ifdef ENABLE_BGP_VNC
	struct bgp_attr_encap_subtlv *vnc_subtlvs =
		bgp_attr_get_vnc_subtlvs(attr);

	if (vnc_subtlvs && !vnc_subtlvs->refcnt) {
		encap_free(vnc_subtlvs);
		bgp_attr_set_vnc_subtlvs(attr, NULL);
	}
#endif
	bre = bgp_attr_get_evpn_overlay(attr);
	if (bre && !bre->refcnt) {
		evpn_overlay_free(bre);
		bgp_attr_set_evpn_overlay(attr, NULL);
	}

	struct bgp_ls_attr *ls_attr = bgp_attr_get_ls_attr(attr);

	if (ls_attr && !ls_attr->refcnt) {
		bgp_ls_attr_free(ls_attr);
		bgp_attr_set_ls_attr(attr, NULL);
	}

	nhc = bgp_attr_get_nhc(attr);
	if (nhc && !nhc->refcnt) {
		bgp_nhc_free(nhc);
		bgp_attr_set_nhc(attr, NULL);
	}

	bgp_attr_unset_aigp_metric(attr);

	bgp_attr_set_pmsi_tnl_type(attr, PMSI_TNLTYPE_NO_INFO);

	XFREE(MTYPE_ATTR_EXTRA, attr->extra);
}

/* Implement draft-scudder-idr-optional-transitive behaviour and
 * avoid resetting sessions for malformed attributes which are
 * are partial/optional and hence where the error likely was not
 * introduced by the sending neighbour.
 */
static enum bgp_attr_parse_ret
bgp_attr_malformed(struct bgp_attr_parser_args *args, uint8_t subcode,
		   bgp_size_t length)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const uint8_t flags = args->flags;
	/* startp and length must be special-cased, as whether or not to
	 * send the attribute data with the NOTIFY depends on the error,
	 * the caller therefore signals this with the separate length argument
	 */
	uint8_t *notify_datap = (length > 0 ? args->startp : NULL);

	/* Only do expensive string formatting if debug or trace is enabled. */
	if (bgp_debug_update(peer, NULL, NULL, 1) ||
	    frrtrace_enabled(frr_bgp, upd_malformed_attr)) {
		char str[BUFSIZ] = { 0 };

		bgp_dump_attr(attr, str, sizeof(str));

		if (bgp_debug_update(peer, NULL, NULL, 1))
			zlog_debug("%s: attributes: %s", __func__, str);

		frrtrace(2, frr_bgp, upd_malformed_attr, peer->host, str);
	}

	/* If the Length of Next Hop Network Address field of the MP_REACH
	 * attribute is inconsistent with that which was expected, the attribute
	 * is considered malformed.  Since the next hop precedes the NLRI field
	 * in the attribute, in this case it will not be possible to reliably
	 * locate the NLRI; thus, the "session reset" or "AFI/SAFI disable"
	 * approach MUST be used.
	 */
	if (args->type == BGP_ATTR_MP_REACH_NLRI || args->type == BGP_ATTR_MP_UNREACH_NLRI) {
		bgp_notify_send_with_data(connection, BGP_NOTIFY_UPDATE_ERR, subcode, notify_datap,
					  length);
		return BGP_ATTR_PARSE_ERROR;
	}

	/* Adjust the stream getp to the end of the attribute, in case we can
	 * still proceed but the caller hasn't read all the attribute.
	 */
	stream_set_getp(BGP_INPUT(connection),
			(args->startp - STREAM_DATA(BGP_INPUT(connection))) + args->total);

	/* Partial optional attributes that are malformed should not cause
	 * the whole session to be reset. Instead treat it as a withdrawal
	 * of the routes, if possible.
	 */
	if (CHECK_FLAG(flags, BGP_ATTR_FLAG_TRANS) &&
	    CHECK_FLAG(flags, BGP_ATTR_FLAG_OPTIONAL) &&
	    CHECK_FLAG(flags, BGP_ATTR_FLAG_PARTIAL))
		return BGP_ATTR_PARSE_WITHDRAW;

	switch (args->type) {
	/* where an attribute is relatively inconsequential, e.g. it does not
	 * affect route selection, and can be safely ignored, then any such
	 * attributes which are malformed should just be ignored and the route
	 * processed as normal.
	 */
	case BGP_ATTR_AGGREGATOR:
	case BGP_ATTR_ATOMIC_AGGREGATE:
	case BGP_ATTR_PREFIX_SID:
	case BGP_ATTR_NHC:
	case BGP_ATTR_LINK_STATE:
	case BGP_ATTR_AIGP:
		return BGP_ATTR_PARSE_PROCEED;

	/* Core attributes, particularly ones which may influence route
	 * selection, should be treat-as-withdraw.
	 */
	case BGP_ATTR_ORIGIN:
	case BGP_ATTR_AS_PATH:
	case BGP_ATTR_NEXT_HOP:
	case BGP_ATTR_MULTI_EXIT_DISC:
	case BGP_ATTR_LOCAL_PREF:
	case BGP_ATTR_COMMUNITIES:
	case BGP_ATTR_EXT_COMMUNITIES:
	case BGP_ATTR_IPV6_EXT_COMMUNITIES:
	case BGP_ATTR_LARGE_COMMUNITIES:
	case BGP_ATTR_ORIGINATOR_ID:
	case BGP_ATTR_CLUSTER_LIST:
	case BGP_ATTR_PMSI_TUNNEL:
	case BGP_ATTR_ENCAP:
	case BGP_ATTR_OTC:
		return BGP_ATTR_PARSE_WITHDRAW;

	/* Reached on Attribute Flags errors (RFC 7606 section 3) and on
	 * AS_SET in AS4_PATH with `bgp reject-as-sets` (RFC 9774 section 3),
	 * both treat-as-withdraw. A malformed AS4_PATH or AS4_AGGREGATOR is
	 * discarded by its parser instead (RFC 6793 section 6).
	 */
	case BGP_ATTR_AS4_PATH:
	case BGP_ATTR_AS4_AGGREGATOR:
		return BGP_ATTR_PARSE_WITHDRAW;

	case BGP_ATTR_MP_REACH_NLRI:
	case BGP_ATTR_MP_UNREACH_NLRI:
		/* This will never hit, because it's checked already above */
		break;
	default:
		/* Unknown attributes, that are handled by this function
		 * should be treated as withdraw, to prevent one more CVE
		 * from being introduced.
		 * RFC 7606 says:
		 * The "treat-as-withdraw" approach is generally preferred
		 * and the "session reset" approach is discouraged.
		 */
		flog_err(EC_BGP_ATTR_FLAG,
			 "%s(%u) attribute received, while it is not known how to handle it, treating as withdraw",
			 lookup_msg(attr_str, args->type, NULL), args->type);
		break;
	}

	return BGP_ATTR_PARSE_WITHDRAW;
}

/* Find out what is wrong with the path attribute flag bits and log the error.
   "Flag bits" here stand for Optional, Transitive and Partial, but not for
   Extended Length. Checking O/T/P bits at once implies, that the attribute
   being diagnosed is defined by RFC as either a "well-known" or an "optional,
   non-transitive" attribute. */
static void
bgp_attr_flags_diagnose(struct bgp_attr_parser_args *args,
			uint8_t desired_flags /* how RFC says it must be */
)
{
	uint8_t seen = 0, i;
	uint8_t real_flags = args->flags;
	const uint8_t attr_code = args->type;

	UNSET_FLAG(desired_flags, BGP_ATTR_FLAG_EXTLEN);
	UNSET_FLAG(real_flags, BGP_ATTR_FLAG_EXTLEN);
	for (i = 0; i <= 2; i++) /* O,T,P, but not E */
		if (CHECK_FLAG(desired_flags, attr_flag_str[i].key)
		    != CHECK_FLAG(real_flags, attr_flag_str[i].key)) {
			flog_err(EC_BGP_ATTR_FLAG,
				 "%s attribute must%s be flagged as \"%s\"",
				 lookup_msg(attr_str, attr_code, NULL),
				 CHECK_FLAG(desired_flags, attr_flag_str[i].key)
					 ? ""
					 : " not",
				 attr_flag_str[i].str);
			seen = 1;
		}
	if (!seen) {
		zlog_debug(
			"Strange, %s called for attr %s, but no problem found with flags (real flags 0x%x, desired 0x%x)",
			__func__, lookup_msg(attr_str, attr_code, NULL),
			real_flags, desired_flags);
	}
}

/* Required flags for attributes. EXTLEN will be masked off when testing,
 * as will PARTIAL for optional+transitive attributes.
 */
const uint8_t attr_flags_values[] = {
	[BGP_ATTR_ORIGIN] = BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_AS_PATH] = BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_NEXT_HOP] = BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_MULTI_EXIT_DISC] = BGP_ATTR_FLAG_OPTIONAL,
	[BGP_ATTR_LOCAL_PREF] = BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_ATOMIC_AGGREGATE] = BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_AGGREGATOR] = BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_OPTIONAL,
	[BGP_ATTR_COMMUNITIES] = BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_OPTIONAL,
	[BGP_ATTR_ORIGINATOR_ID] = BGP_ATTR_FLAG_OPTIONAL,
	[BGP_ATTR_CLUSTER_LIST] = BGP_ATTR_FLAG_OPTIONAL,
	[BGP_ATTR_MP_REACH_NLRI] = BGP_ATTR_FLAG_OPTIONAL,
	[BGP_ATTR_MP_UNREACH_NLRI] = BGP_ATTR_FLAG_OPTIONAL,
	[BGP_ATTR_EXT_COMMUNITIES] =
		BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_AS4_PATH] = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_AS4_AGGREGATOR] =
		BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_PMSI_TUNNEL] = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_LARGE_COMMUNITIES] =
		BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_OTC] = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_PREFIX_SID] = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_IPV6_EXT_COMMUNITIES] =
		BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_AIGP] = BGP_ATTR_FLAG_OPTIONAL,
	[BGP_ATTR_NHC] = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_ENCAP] = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	[BGP_ATTR_LINK_STATE] = BGP_ATTR_FLAG_OPTIONAL,
};
static const size_t attr_flags_values_max = array_size(attr_flags_values) - 1;

static bool bgp_attr_flag_invalid(struct bgp_attr_parser_args *args)
{
	uint8_t mask = BGP_ATTR_FLAG_EXTLEN;
	const uint8_t flags = args->flags;
	const uint8_t attr_code = args->type;
	struct peer_connection *const connection = args->connection;
	struct peer *peer = connection->peer;

	/* there may be attributes we don't know about */
	if (attr_code > attr_flags_values_max)
		return false;
	if (attr_flags_values[attr_code] == 0)
		return false;

	/* If `neighbor X path-attribute <discard|treat-as-withdraw>` is
	 * configured, then ignore checking optional, trasitive flags.
	 * The attribute/route will be discarded/withdrawned later instead
	 * of dropping the session.
	 */
	if (peer->discard_attrs[attr_code] || peer->withdraw_attrs[attr_code])
		return false;

	/* RFC4271, "For well-known attributes, the Transitive bit MUST be set
	 * to
	 * 1."
	 */
	if (!CHECK_FLAG(BGP_ATTR_FLAG_OPTIONAL, flags)
	    && !CHECK_FLAG(BGP_ATTR_FLAG_TRANS, flags)) {
		flog_err(
			EC_BGP_ATTR_FLAG,
			"%s well-known attributes must have transitive flag set (%x)",
			lookup_msg(attr_str, attr_code, NULL), flags);
		return true;
	}

	/* "For well-known attributes and for optional non-transitive
	 * attributes,
	 *  the Partial bit MUST be set to 0."
	 */
	if (CHECK_FLAG(flags, BGP_ATTR_FLAG_PARTIAL)) {
		if (!CHECK_FLAG(flags, BGP_ATTR_FLAG_OPTIONAL)) {
			flog_err(EC_BGP_ATTR_FLAG,
				 "%s well-known attribute must NOT have the partial flag set (%x)",
				 lookup_msg(attr_str, attr_code, NULL), flags);
			return true;
		}
		if (CHECK_FLAG(flags, BGP_ATTR_FLAG_OPTIONAL)
		    && !CHECK_FLAG(flags, BGP_ATTR_FLAG_TRANS)) {
			flog_err(EC_BGP_ATTR_FLAG,
				 "%s optional + transitive attribute must NOT have the partial flag set (%x)",
				 lookup_msg(attr_str, attr_code, NULL), flags);
			return true;
		}
	}

	/* Optional transitive attributes may go through speakers that don't
	 * reocgnise them and set the Partial bit.
	 */
	if (CHECK_FLAG(flags, BGP_ATTR_FLAG_OPTIONAL)
	    && CHECK_FLAG(flags, BGP_ATTR_FLAG_TRANS))
		SET_FLAG(mask, BGP_ATTR_FLAG_PARTIAL);

	if (CHECK_FLAG(flags, ~mask) == attr_flags_values[attr_code])
		return false;

	bgp_attr_flags_diagnose(args, attr_flags_values[attr_code]);
	return true;
}

/* Get origin attribute of the update message. */
static enum bgp_attr_parse_ret
bgp_attr_origin(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	/* If any recognized attribute has Attribute Length that conflicts
	   with the expected length (based on the attribute type code), then
	   the Error Subcode is set to Attribute Length Error.  The Data
	   field contains the erroneous attribute (type, length and
	   value). */
	if (length != 1) {
		flog_err(EC_BGP_ATTR_LEN,
			 "Origin attribute length is not one %d", length);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}

	/* Fetch origin attribute. */
	attr->origin = stream_getc(BGP_INPUT(connection));

	/* If the ORIGIN attribute has an undefined value, then the Error
	   Subcode is set to Invalid Origin Attribute.  The Data field
	   contains the unrecognized attribute (type, length and value). */
	if ((attr->origin != BGP_ORIGIN_IGP) && (attr->origin != BGP_ORIGIN_EGP)
	    && (attr->origin != BGP_ORIGIN_INCOMPLETE)) {
		flog_err(EC_BGP_ATTR_ORIGIN,
			 "Origin attribute value is invalid %d", attr->origin);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_INVAL_ORIGIN,
					  args->total);
	}

	/* Set oring attribute flag. */
	bgp_attr_set(attr, BGP_ATTR_ORIGIN);

	return 0;
}

/* Parse AS path information.  This function is wrapper of
   aspath_parse. */
static int bgp_attr_aspath(struct bgp_attr_parser_args *args)
{
	struct attr *const attr = args->attr;
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	const bgp_size_t length = args->length;
	enum asnotation_mode asnotation;

	asnotation = bgp_get_asnotation(peer->bgp);
	/*
	 * peer with AS4 => will get 4Byte ASnums
	 * otherwise, will get 16 Bit
	 */
	attr->aspath = aspath_parse(connection->curr, length,
				    CHECK_FLAG(peer->cap, PEER_CAP_AS4_RCV) &&
					    CHECK_FLAG(peer->cap, PEER_CAP_AS4_ADV),
				    asnotation);

	/* In case of IBGP, length will be zero. */
	if (!attr->aspath) {
		flog_err(EC_BGP_ATTR_MAL_AS_PATH,
			 "Malformed AS path from %s, length is %d", peer->host,
			 length);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_MAL_AS_PATH,
					  0);
	}

	/* Conformant BGP speakers SHOULD NOT send BGP
	 * UPDATE messages containing AS_SET or AS_CONFED_SET.  Upon receipt of
	 * such messages, conformant BGP speakers SHOULD use the "Treat-as-
	 * withdraw" error handling behavior as per [RFC7606].
	 */
	if (peer->bgp && peer->bgp->reject_as_sets &&
	    aspath_check_as_sets(attr->aspath)) {
		flog_err(EC_BGP_ATTR_MAL_AS_PATH,
			 "AS_SET and AS_CONFED_SET are deprecated from %pBP",
			 peer);
		if (attr->aspath)
			zlog_warn("`bgp reject-as-sets` is enabled, and AS-path (%s) contains AS_SET/AS_CONFED_SET",
				  attr->aspath->str);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_MAL_AS_PATH,
					  0);
	}

	/* Set aspath attribute flag. */
	bgp_attr_set(attr, BGP_ATTR_AS_PATH);

	return BGP_ATTR_PARSE_PROCEED;
}

static enum bgp_attr_parse_ret bgp_attr_aspath_check(struct peer *const peer,
						     struct attr *const attr)
{
	/* These checks were part of bgp_attr_aspath, but with
	 * as4 we should to check aspath things when
	 * aspath synthesizing with as4_path has already taken place.
	 * Otherwise we check ASPATH and use the synthesized thing, and that is
	 * not right.
	 * So do the checks later, i.e. here
	 */
	struct aspath *aspath;

	/* Refresh peer's type. If we set e.g.: AS_EXTERNAL/AS_INTERNAL,
	 * then peer->sort remains BGP_PEER_EBGP/IBGP, hence we need to
	 * have an actual type before checking.
	 * This is especially a case for BGP confederation peers, to avoid
	 * receiving and treating AS_PATH as malformed.
	 */
	(void)peer_sort(peer);

	/* Confederation sanity check. */
	if ((peer->sort == BGP_PEER_CONFED
	     && !aspath_left_confed_check(attr->aspath))
	    || (peer->sort == BGP_PEER_EBGP
		&& aspath_confed_check(attr->aspath))) {
		flog_err(EC_BGP_ATTR_MAL_AS_PATH, "Malformed AS path from %s",
			 peer->host);
		return BGP_ATTR_PARSE_WITHDRAW;
	}

	/* First AS check for EBGP. */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_ENFORCE_FIRST_AS)) {
		if (peer->sort == BGP_PEER_EBGP
		    && !aspath_firstas_check(attr->aspath, peer->as)) {
			flog_err(EC_BGP_ATTR_FIRST_AS,
				 "%s incorrect first AS (must be %u)",
				 peer->host, peer->as);
			return BGP_ATTR_PARSE_WITHDRAW;
		}
	}

	/* Codification of AS 0 Processing */
	if (peer->sort == BGP_PEER_EBGP && aspath_check_as_zero(attr->aspath)) {
		flog_err(
			EC_BGP_ATTR_MAL_AS_PATH,
			"Malformed AS path, AS number is 0 in the path from %s",
			peer->host);
		return BGP_ATTR_PARSE_WITHDRAW;
	}

	/* local-as prepend */
	if (peer->change_local_as
	    && !CHECK_FLAG(peer->flags, PEER_FLAG_LOCAL_AS_NO_PREPEND)) {
		aspath = aspath_dup(attr->aspath);
		aspath = aspath_add_seq(aspath, peer->change_local_as);
		aspath_unintern(&attr->aspath);
		attr->aspath = aspath_intern(aspath);
	}

	return BGP_ATTR_PARSE_PROCEED;
}

/* RFC 6793 section 6: AS4_PATH and AS4_AGGREGATOR that are malformed, or
 * received from a NEW BGP speaker, MUST be discarded and the UPDATE
 * processed further. This SHOULD be logged.
 */
static enum bgp_attr_parse_ret bgp_attr_as4_discard(struct bgp_attr_parser_args *args,
						    const char *reason)
{
	struct peer_connection *const connection = args->connection;

	flog_warn(EC_BGP_ATTRIBUTE_PARSE_ERROR, "%pBP: %s %s, discarding attribute",
		  connection->peer, lookup_msg(attr_str, args->type, NULL), reason);

	stream_set_getp(BGP_INPUT(connection),
			(args->startp - STREAM_DATA(BGP_INPUT(connection))) + args->total);

	return BGP_ATTR_PARSE_PROCEED;
}

/* Parse AS4 path information.  This function is another wrapper of
   aspath_parse. */
static int bgp_attr_as4_path(struct bgp_attr_parser_args *args,
			     struct aspath **as4_path)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;
	enum asnotation_mode asnotation;

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type]) {
		stream_forward_getp(connection->curr, length);
		return bgp_attr_ignore(peer, args->type);
	}

	if (CHECK_FLAG(peer->cap, PEER_CAP_AS4_RCV) && CHECK_FLAG(peer->cap, PEER_CAP_AS4_ADV))
		return bgp_attr_as4_discard(args, "received from AS4 capable peer");

	/* Too small to carry at least one AS number */
	if (length < 6)
		return bgp_attr_as4_discard(args, "is malformed");

	asnotation = bgp_get_asnotation(peer->bgp);

	*as4_path = aspath_parse(connection->curr, length, 1, asnotation);
	if (!*as4_path)
		return bgp_attr_as4_discard(args, "is malformed");

	/* Conformant BGP speakers SHOULD NOT send BGP
	 * UPDATE messages containing AS_SET or AS_CONFED_SET.  Upon receipt of
	 * such messages, conformant BGP speakers SHOULD use the "Treat-as-
	 * withdraw" error handling behavior as per [RFC7606].
	 */
	if (peer->bgp->reject_as_sets && aspath_check_as_sets(*as4_path)) {
		flog_err(EC_BGP_ATTR_MAL_AS_PATH,
			 "AS_SET and AS_CONFED_SET are deprecated from %pBP",
			 peer);
		zlog_warn("`bgp reject-as-sets` is enabled, and AS-path (%s) contains AS_SET/AS_CONFED_SET",
			  (*as4_path)->str);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_MAL_AS_PATH,
					  0);
	}

	/* Set aspath attribute flag. */
	bgp_attr_set(attr, BGP_ATTR_AS4_PATH);

	return BGP_ATTR_PARSE_PROCEED;
}

/*
 * Check that the nexthop attribute is valid.
 */
enum bgp_attr_parse_ret bgp_attr_nexthop_valid(struct peer *peer,
					       struct attr *attr)
{
	struct bgp *bgp = peer->bgp;

	if (ipv4_martian(&attr->nexthop) && !bgp->allow_martian) {
		flog_err(EC_BGP_ATTR_MARTIAN_NH, "Martian nexthop %pI4",
			 &attr->nexthop);

		return BGP_ATTR_PARSE_WITHDRAW;
	}

	return BGP_ATTR_PARSE_PROCEED;
}

/* Nexthop attribute. */
static enum bgp_attr_parse_ret
bgp_attr_nexthop(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	/* Check nexthop attribute length. */
	if (length != 4) {
		flog_err(EC_BGP_ATTR_LEN,
			 "Nexthop attribute length isn't four [%d]", length);

		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}

	attr->nexthop.s_addr = stream_get_ipv4(connection->curr);
	bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);

	return BGP_ATTR_PARSE_PROCEED;
}

/* MED attribute. */
static enum bgp_attr_parse_ret bgp_attr_med(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	/* Length check. */
	if (length != 4) {
		flog_err(EC_BGP_ATTR_LEN,
			 "MED attribute length isn't four [%d]", length);

		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}

	bgp_attr_set_med(attr, stream_getl(connection->curr));

	return BGP_ATTR_PARSE_PROCEED;
}

/* Local preference attribute. */
static enum bgp_attr_parse_ret
bgp_attr_local_pref(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	/* if received from an internal neighbor, it SHALL be considered
	 * malformed if its length is not equal to 4. If malformed, the
	 * UPDATE message SHALL be handled using the approach of "treat-as-
	 * withdraw".
	 */
	if ((peer->sort == BGP_PEER_IBGP ||
	     peer->sub_sort == BGP_PEER_EBGP_OAD) &&
	    length != 4) {
		flog_err(EC_BGP_ATTR_LEN,
			 "LOCAL_PREF attribute length isn't 4 [%u]", length);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}

	/* If it is contained in an UPDATE message that is received from an
	   external peer, then this attribute MUST be ignored by the
	   receiving speaker. */
	if (peer->sort == BGP_PEER_EBGP && peer->sub_sort != BGP_PEER_EBGP_OAD) {
		STREAM_FORWARD_GETP(connection->curr, length);
		return BGP_ATTR_PARSE_PROCEED;
	}

	STREAM_GETL(connection->curr, attr->local_pref);

	/* Set the local-pref flag. */
	bgp_attr_set(attr, BGP_ATTR_LOCAL_PREF);

	return BGP_ATTR_PARSE_PROCEED;

stream_failure:
	return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
				  args->total);
}

/* Atomic aggregate. */
static int bgp_attr_atomic(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	/* Length check. */
	if (length != 0) {
		flog_err(EC_BGP_ATTR_LEN,
			 "ATOMIC_AGGREGATE attribute length isn't 0 [%u]",
			 length);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto atomic_ignore;

	/* Set atomic aggregate flag. */
	bgp_attr_set(attr, BGP_ATTR_ATOMIC_AGGREGATE);

	return BGP_ATTR_PARSE_PROCEED;

atomic_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

/* Aggregator attribute */
static int bgp_attr_aggregator(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;
	as_t aggregator_as;

	int wantedlen = 6;

	/* peer with AS4 will send 4 Byte AS, peer without will send 2 Byte */
	if (CHECK_FLAG(peer->cap, PEER_CAP_AS4_RCV)
	    && CHECK_FLAG(peer->cap, PEER_CAP_AS4_ADV))
		wantedlen = 8;

	if (length != wantedlen) {
		flog_err(EC_BGP_ATTR_LEN,
			 "AGGREGATOR attribute length isn't %u [%u]", wantedlen,
			 length);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto aggregator_ignore;

	if (CHECK_FLAG(peer->cap, PEER_CAP_AS4_RCV) &&
	    CHECK_FLAG(peer->cap, PEER_CAP_AS4_ADV))
		aggregator_as = stream_getl(connection->curr);
	else
		aggregator_as = stream_getw(connection->curr);

	attr->aggregator_as = aggregator_as;
	attr->aggregator_addr.s_addr = stream_get_ipv4(connection->curr);

	/* Codification of AS 0 Processing */
	if (aggregator_as == BGP_AS_ZERO) {
		flog_err(EC_BGP_ATTR_LEN,
			 "%s: AGGREGATOR AS number is 0 for aspath: %s",
			 peer->host, aspath_print(attr->aspath));

		if (bgp_debug_update(peer, NULL, NULL, 1)) {
			char str[BUFSIZ] = { 0 };

			bgp_dump_attr(attr, str, sizeof(str));

			zlog_debug("%s: attributes: %s", __func__, str);
		}
	} else {
		bgp_attr_set(attr, BGP_ATTR_AGGREGATOR);
	}

	return BGP_ATTR_PARSE_PROCEED;

aggregator_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

/* New Aggregator attribute */
static enum bgp_attr_parse_ret
bgp_attr_as4_aggregator(struct bgp_attr_parser_args *args,
			as_t *as4_aggregator_as,
			struct in_addr *as4_aggregator_addr)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;
	as_t aggregator_as;

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto as4_aggregator_ignore;

	if (length != 8)
		return bgp_attr_as4_discard(args, "is malformed");

	if (CHECK_FLAG(peer->cap, PEER_CAP_AS4_RCV) && CHECK_FLAG(peer->cap, PEER_CAP_AS4_ADV))
		return bgp_attr_as4_discard(args, "received from AS4 capable peer");

	aggregator_as = stream_getl(connection->curr);

	*as4_aggregator_as = aggregator_as;
	as4_aggregator_addr->s_addr = stream_get_ipv4(connection->curr);

	/* Codification of AS 0 Processing */
	if (aggregator_as == BGP_AS_ZERO) {
		flog_err(EC_BGP_ATTR_LEN,
			 "%s: AS4_AGGREGATOR AS number is 0 for aspath: %s",
			 peer->host, aspath_print(attr->aspath));

		if (bgp_debug_update(peer, NULL, NULL, 1)) {
			char str[BUFSIZ] = { 0 };

			bgp_dump_attr(attr, str, sizeof(str));

			zlog_debug("%s: attributes: %s", __func__, str);
		}
	} else {
		bgp_attr_set(attr, BGP_ATTR_AS4_AGGREGATOR);
	}

	return BGP_ATTR_PARSE_PROCEED;

as4_aggregator_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

/* Munge Aggregator and New-Aggregator, AS_PATH and NEW_AS_PATH.
 */
static enum bgp_attr_parse_ret
bgp_attr_munge_as4_attrs(struct peer *const peer, struct attr *const attr,
			 struct aspath *as4_path, as_t as4_aggregator,
			 struct in_addr *as4_aggregator_addr)
{
	int ignore_as4_path = 0;
	struct aspath *newpath;

	if (!attr->aspath) {
		/* NULL aspath shouldn't be possible as bgp_attr_parse should
		 * have
		 * checked that all well-known, mandatory attributes were
		 * present.
		 *
		 * Can only be a problem with peer itself - hard error
		 */
		return BGP_ATTR_PARSE_ERROR;
	}

	/* AS4_PATH and AS4_AGGREGATOR from an AS4 capable peer are
	 * already discarded while parsing.
	 */
	if (CHECK_FLAG(peer->cap, PEER_CAP_AS4_RCV) && CHECK_FLAG(peer->cap, PEER_CAP_AS4_ADV))
		return BGP_ATTR_PARSE_PROCEED;

	/* We have a asn16 peer.  First, look for AS4_AGGREGATOR
	 * because that may override AS4_PATH
	 */
	if (bgp_attr_exists(attr, BGP_ATTR_AS4_AGGREGATOR)) {
		if (bgp_attr_exists(attr, BGP_ATTR_AGGREGATOR)) {
			/* received both.
			 * if the as_number in aggregator is not AS_TRANS,
			 *  then AS4_AGGREGATOR and AS4_PATH shall be ignored
			 *        and the Aggregator shall be taken as
			 *        info on the aggregating node, and the AS_PATH
			 *        shall be taken as the AS_PATH
			 *  otherwise
			 *        the Aggregator shall be ignored and the
			 *        AS4_AGGREGATOR shall be taken as the
			 *        Aggregating node and the AS_PATH is to be
			 *        constructed "as in all other cases"
			 */
			if (attr->aggregator_as != BGP_AS_TRANS) {
				/* ignore */
				if (BGP_DEBUG(as4, AS4))
					zlog_debug(
						"[AS4] %s BGP not AS4 capable peer send AGGREGATOR != AS_TRANS and AS4_AGGREGATOR, so ignore AS4_AGGREGATOR and AS4_PATH",
						peer->host);
				ignore_as4_path = 1;
			} else {
				/* "New_aggregator shall be taken as aggregator"
				 */
				attr->aggregator_as = as4_aggregator;
				attr->aggregator_addr.s_addr =
					as4_aggregator_addr->s_addr;
			}
		} else {
			/* We received a AS4_AGGREGATOR but no AGGREGATOR.
			 * That is bogus - but reading the conditions
			 * we have to handle AS4_AGGREGATOR as if it were
			 * AGGREGATOR in that case
			 */
			if (BGP_DEBUG(as4, AS4))
				zlog_debug(
					"[AS4] %s BGP not AS4 capable peer send AS4_AGGREGATOR but no AGGREGATOR, will take it as if AGGREGATOR with AS_TRANS had been there",
					peer->host);
			attr->aggregator_as = as4_aggregator;
			/* sweep it under the carpet and simulate a "good"
			 * AGGREGATOR */
			bgp_attr_set(attr, BGP_ATTR_AGGREGATOR);
		}

		/* AGGREGATOR now carries the AS4_AGGREGATOR information, so
		 * it must carry its Partial bit too (RFC 4271 section 5).
		 */
		if (!ignore_as4_path && bgp_attr_partial(attr, BGP_ATTR_AS4_AGGREGATOR))
			bgp_attr_partial_set(attr, BGP_ATTR_AGGREGATOR);
	}

	/* need to reconcile NEW_AS_PATH and AS_PATH */
	if (!ignore_as4_path && bgp_attr_exists(attr, BGP_ATTR_AS4_PATH)) {
		newpath = aspath_reconcile_as4(attr->aspath, as4_path);
		if (!newpath)
			return BGP_ATTR_PARSE_ERROR;

		aspath_unintern(&attr->aspath);
		attr->aspath = aspath_intern(newpath);
	}
	return BGP_ATTR_PARSE_PROCEED;
}

/* Community attribute. */
static enum bgp_attr_parse_ret
bgp_attr_community(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	if (length == 0) {
		bgp_attr_set_community(attr, NULL);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);
	}

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto community_ignore;

	bgp_attr_set_community(attr,
			       community_parse((uint32_t *)stream_pnt(connection->curr), length));

	/* XXX: fix community_parse to use stream API and remove this */
	stream_forward_getp(connection->curr, length);

	/* The Community attribute SHALL be considered malformed if its
	 * length is not a non-zero multiple of 4.
	 */
	if (!bgp_attr_get_community(attr))
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);

	return BGP_ATTR_PARSE_PROCEED;

community_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

/* Originator ID attribute. */
static enum bgp_attr_parse_ret
bgp_attr_originator_id(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	/* if the ORIGINATOR_ID attribute is received from an external
	 * neighbor, it SHALL be discarded using the approach of "attribute
	 * discard".
	 */
	if (peer->sort == BGP_PEER_EBGP) {
		stream_forward_getp(connection->curr, length);
		return BGP_ATTR_PARSE_PROCEED;
	}

	/* if received from an internal neighbor, it SHALL be considered
	 * malformed if its length is not equal to 4. If malformed, the
	 * UPDATE message SHALL be handled using the approach of "treat-as-
	 * withdraw".
	 */
	if (length != 4) {
		flog_err(EC_BGP_ATTR_LEN, "Bad originator ID length %d",
			 length);

		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto originator_id_ignore;

	attr->originator_id.s_addr = stream_get_ipv4(connection->curr);

	bgp_attr_set(attr, BGP_ATTR_ORIGINATOR_ID);

	return BGP_ATTR_PARSE_PROCEED;

originator_id_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

/* Cluster list attribute. */
static enum bgp_attr_parse_ret
bgp_attr_cluster_list(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	/* if the CLUSTER_LIST attribute is received from an external
	 * neighbor, it SHALL be discarded using the approach of "attribute
	 * discard".
	 */
	if (peer->sort == BGP_PEER_EBGP) {
		stream_forward_getp(connection->curr, length);
		return BGP_ATTR_PARSE_PROCEED;
	}

	/* if received from an internal neighbor, it SHALL be considered
	 * malformed if its length is not a non-zero multiple of 4.  If
	 * malformed, the UPDATE message SHALL be handled using the approach
	 * of "treat-as-withdraw".
	 */
	if (length == 0 || length % 4) {
		flog_err(EC_BGP_ATTR_LEN, "Bad cluster list length %d", length);

		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto cluster_list_ignore;

	/* RFC 4456 defines no maximum; this is a local limit. */
	if (length > BGP_CLUSTER_LIST_IDS_MAX * IPV4_MAX_BYTELEN) {
		flog_err(EC_BGP_ATTR_LEN,
			 "%pBP: CLUSTER_LIST of %d cluster IDs exceeds the limit of %d", peer,
			 length / IPV4_MAX_BYTELEN, BGP_CLUSTER_LIST_IDS_MAX);

		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR, args->total);
	}

	bgp_attr_set_cluster(attr, cluster_parse(connection->curr, length));

	return BGP_ATTR_PARSE_PROCEED;

cluster_list_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

/* Multiprotocol reachability information parse. */
int bgp_mp_reach_parse(struct bgp_attr_parser_args *args,
		       struct bgp_nlri *mp_update)
{
	iana_afi_t pkt_afi;
	afi_t afi;
	iana_safi_t pkt_safi;
	safi_t safi;
	bgp_size_t nlri_len;
	size_t start;
	struct stream *s;
	struct peer_connection *connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;
	/* A next hop that cannot be used makes this treat-as-withdraw, but
	 * the NLRI still have to be located, so they get withdrawn.
	 */
	enum bgp_attr_parse_ret nh_ret = BGP_ATTR_PARSE_PROCEED;

	/* Set end of packet. */
	s = BGP_INPUT(connection);
	start = stream_get_getp(s);

/* safe to read statically sized header? */
#define BGP_MP_REACH_MIN_SIZE 5
#define LEN_LEFT	(length - (stream_get_getp(s) - start))
	if ((length > STREAM_READABLE(s)) || (length < BGP_MP_REACH_MIN_SIZE)) {
		flog_err(EC_BGP_ATTR_LEN, "%s: %s sent invalid length, %lu, of MP_REACH_NLRI",
			 __func__, peer->host, (unsigned long)length);
		return BGP_ATTR_PARSE_ERROR_NOTIFYPLS;
	}

	/* Load AFI, SAFI. */
	pkt_afi = stream_getw(s);
	pkt_safi = stream_getc(s);

	/* Convert AFI, SAFI to internal values, check. */
	if (bgp_map_afi_safi_iana2int(pkt_afi, pkt_safi, &afi, &safi)) {
		/* Log if AFI or SAFI is unrecognized. This is not an error
		 * unless
		 * the attribute is otherwise malformed.
		 */
		if (bgp_debug_update(peer, NULL, NULL, 0))
			zlog_debug(
				"%s sent unrecognizable AFI, %s or, SAFI, %s, of MP_REACH_NLRI",
				peer->host, iana_afi2str(pkt_afi),
				iana_safi2str(pkt_safi));

		frrtrace(4, frr_bgp, upd_mp_unrecognized_afi_safi, peer->host,
			 iana_afi2str(pkt_afi), iana_safi2str(pkt_safi), 1);
		return BGP_ATTR_PARSE_ERROR;
	}

	/* Get nexthop length. */
	attr->mp_nexthop_len = stream_getc(s);

	if (LEN_LEFT < attr->mp_nexthop_len) {
		flog_err(EC_BGP_ATTR_LEN,
			 "%s: %s sent next-hop length, %u, in MP_REACH_NLRI which goes past the end of attribute",
			 __func__, peer->host, attr->mp_nexthop_len);
		return BGP_ATTR_PARSE_ERROR_NOTIFYPLS;
	}

	/* Nexthop length check. */
	switch (attr->mp_nexthop_len) {
	case 0:
		if (safi != SAFI_FLOWSPEC && safi != SAFI_UNREACH) {
			flog_err(EC_BGP_ATTR_LEN,
				 "%s: %s sent wrong next-hop length, %d, in MP_REACH_NLRI",
				 __func__, peer->host, attr->mp_nexthop_len);
			return BGP_ATTR_PARSE_ERROR_NOTIFYPLS;
		}
		break;
	case BGP_ATTR_NHLEN_VPNV4:
		stream_getl(s); /* RD high */
		stream_getl(s); /* RD low */
				/*
				 * NOTE: intentional fall through
				 * - for consistency in rx processing
				 */
		fallthrough;
	case BGP_ATTR_NHLEN_IPV4:
		stream_get(&attr->mp_nexthop_global_in, s, IPV4_MAX_BYTELEN);

		/* We do already the same validation for NEXT_HOP attribute,
		 * so let's do it here as well for consistency and to avoid potential
		 * security issues with martian addresses in MP_REACH_NLRI.
		 */
		if (ipv4_martian(&attr->mp_nexthop_global_in) && !peer->bgp->allow_martian) {
			zlog_warn("%s sent martian nexthop %pI4 in MP_REACH_NLRI", peer->host,
				  &attr->mp_nexthop_global_in);
			nh_ret = BGP_ATTR_PARSE_WITHDRAW;
		}

		/* Probably needed for RFC 2283 */
		if (attr->nexthop.s_addr == INADDR_ANY)
			memcpy(&attr->nexthop.s_addr,
			       &attr->mp_nexthop_global_in, IPV4_MAX_BYTELEN);
		break;
	case BGP_ATTR_NHLEN_IPV6_GLOBAL:
	case BGP_ATTR_NHLEN_VPNV6_GLOBAL:
		if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL) {
			stream_getl(s); /* RD high */
			stream_getl(s); /* RD low */
		}
		stream_get(&attr->mp_nexthop_global, s, IPV6_MAX_BYTELEN);
		if (IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global)) {
			if (!peer->nexthop.ifp) {
				zlog_warn("%s sent a v6 global attribute but address is a V6 LL and there's no peer interface information. Hence, withdrawing",
					  peer->host);
				nh_ret = BGP_ATTR_PARSE_WITHDRAW;
				break;
			}
			attr->nh_ifindex = peer->nexthop.ifp->ifindex;
			if (if_is_operative(peer->nexthop.ifp))
				SET_FLAG(attr->nh_flags,
					 BGP_ATTR_NH_IF_OPERSTATE);
			else
				UNSET_FLAG(attr->nh_flags,
					   BGP_ATTR_NH_IF_OPERSTATE);
		}
		break;
	case BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL:
	case BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL:
		if (attr->mp_nexthop_len
		    == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) {
			stream_getl(s); /* RD high */
			stream_getl(s); /* RD low */
		}
		stream_get(&attr->mp_nexthop_global, s, IPV6_MAX_BYTELEN);
		if (IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_global)) {
			if (!peer->nexthop.ifp) {
				/*
				 * BGP views do not currently get proper data
				 * from zebra (when attached) to be able to
				 * properly resolve nexthops, so give this
				 * instance type a pass.
				 */
				if (peer->bgp->inst_type != BGP_INSTANCE_TYPE_VIEW) {
					zlog_warn("%s sent a v6 global and LL attribute but global address is a V6 LL and there's no peer interface information. Hence, withdrawing",
						  peer->host);
					nh_ret = BGP_ATTR_PARSE_WITHDRAW;
				}
				/* For views, set nh_ifindex to 0 since we don't have interface info */
				attr->nh_ifindex = 0;
			} else {
				attr->nh_ifindex = peer->nexthop.ifp->ifindex;
				if (if_is_operative(peer->nexthop.ifp))
					SET_FLAG(attr->nh_flags, BGP_ATTR_NH_IF_OPERSTATE);
				else
					UNSET_FLAG(attr->nh_flags, BGP_ATTR_NH_IF_OPERSTATE);
			}
		}
		if (attr->mp_nexthop_len
		    == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) {
			stream_getl(s); /* RD high */
			stream_getl(s); /* RD low */
		}
		stream_get(&attr->mp_nexthop_local, s, IPV6_MAX_BYTELEN);
		if (!IN6_IS_ADDR_LINKLOCAL(&attr->mp_nexthop_local)) {
			if (bgp_debug_update(peer, NULL, NULL, 1))
				zlog_debug(
					"%s sent next-hops %pI6 and %pI6. Ignoring non-LL value",
					peer->host, &attr->mp_nexthop_global,
					&attr->mp_nexthop_local);

			if (frrtrace_enabled(frr_bgp, upd_ignoring_non_ll_nexthop)) {
				char addrgbl[BUFSIZ] __attribute__((unused));
				char addrlocal[BUFSIZ] __attribute__((unused));

				frrtrace(3, frr_bgp, upd_ignoring_non_ll_nexthop, peer->host,
					 inet_ntop(AF_INET6, &attr->mp_nexthop_global, addrgbl,
						   BUFSIZ),
					 inet_ntop(AF_INET6, &attr->mp_nexthop_local, addrlocal,
						   BUFSIZ));
			}

			attr->mp_nexthop_len = IPV6_MAX_BYTELEN;
		}
		if (!peer->nexthop.ifp) {
			/*
			 * BGP views do not currently get proper data
			 * from zebra (when attached) to be able to
			 * properly resolve nexthops, so give this
			 * instance type a pass.
			 */
			if (peer->bgp->inst_type != BGP_INSTANCE_TYPE_VIEW) {
				zlog_warn("%s sent a v6 LL next-hop and there's no peer interface information. Hence, withdrawing",
					  peer->host);
				nh_ret = BGP_ATTR_PARSE_WITHDRAW;
			}
			/* For views, set nh_lla_ifindex to 0 since we don't have interface info */
			attr->nh_lla_ifindex = 0;
		} else {
			attr->nh_lla_ifindex = peer->nexthop.ifp->ifindex;
		}
		break;
	default:
		flog_err(EC_BGP_ATTR_LEN, "%s: %s sent wrong next-hop length, %d, in MP_REACH_NLRI",
			 __func__, peer->host, attr->mp_nexthop_len);
		return BGP_ATTR_PARSE_ERROR_NOTIFYPLS;
	}

	if (!LEN_LEFT) {
		flog_err(EC_BGP_ATTR_LEN, "%s: %s sent SNPA which couldn't be read", __func__,
			 peer->host);
		return BGP_ATTR_PARSE_ERROR_NOTIFYPLS;
	}

	{
		uint8_t val;
		if ((val = stream_getc(s)))
			flog_warn(
				EC_BGP_DEFUNCT_SNPA_LEN,
				"%s sent non-zero value, %u, for defunct SNPA-length field",
				peer->host, val);
	}

	/* must have nrli_len, what is left of the attribute */
	nlri_len = LEN_LEFT;
	if (nlri_len > STREAM_READABLE(s)) {
		flog_err(EC_BGP_ATTR_LEN, "%s: %s sent MP_REACH_NLRI which couldn't be read",
			 __func__, peer->host);
		return BGP_ATTR_PARSE_ERROR_NOTIFYPLS;
	}

	if (!nlri_len) {
		flog_err(EC_BGP_ATTR_LEN, "%s: %s sent a zero-length MP_REACH_NLRI", __func__,
			 peer->host);

		mp_update->afi = afi;
		mp_update->safi = safi;
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_MAL_ATTR, 0);
	}

	mp_update->afi = afi;
	mp_update->safi = safi;
	mp_update->nlri = stream_pnt(s);
	mp_update->length = nlri_len;

	stream_forward_getp(s, nlri_len);

	bgp_attr_set(attr, BGP_ATTR_MP_REACH_NLRI);

	return nh_ret;
#undef LEN_LEFT
}

/* Multiprotocol unreachable parse */
int bgp_mp_unreach_parse(struct bgp_attr_parser_args *args,
			 struct bgp_nlri *mp_withdraw)
{
	struct stream *s;
	iana_afi_t pkt_afi;
	afi_t afi;
	iana_safi_t pkt_safi;
	safi_t safi;
	uint16_t withdraw_len;
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	s = connection->curr;

#define BGP_MP_UNREACH_MIN_SIZE 3
	if ((length > STREAM_READABLE(s)) || (length < BGP_MP_UNREACH_MIN_SIZE))
		return BGP_ATTR_PARSE_ERROR_NOTIFYPLS;

	pkt_afi = stream_getw(s);
	pkt_safi = stream_getc(s);

	/* Convert AFI, SAFI to internal values, check. */
	if (bgp_map_afi_safi_iana2int(pkt_afi, pkt_safi, &afi, &safi)) {
		/* Log if AFI or SAFI is unrecognized. This is not an error
		 * unless
		 * the attribute is otherwise malformed.
		 */
		if (bgp_debug_update(peer, NULL, NULL, 0))
			zlog_debug(
				"%s: MP_UNREACH received AFI %s or SAFI %s is unrecognized",
				peer->host, iana_afi2str(pkt_afi),
				iana_safi2str(pkt_safi));

		frrtrace(4, frr_bgp, upd_mp_unrecognized_afi_safi, peer->host,
			 iana_afi2str(pkt_afi), iana_safi2str(pkt_safi), 2);
		return BGP_ATTR_PARSE_ERROR;
	}

	withdraw_len = length - BGP_MP_UNREACH_MIN_SIZE;

	mp_withdraw->afi = afi;
	mp_withdraw->safi = safi;
	mp_withdraw->nlri = stream_pnt(s);
	mp_withdraw->length = withdraw_len;

	stream_forward_getp(s, withdraw_len);

	bgp_attr_set(attr, BGP_ATTR_MP_UNREACH_NLRI);

	return BGP_ATTR_PARSE_PROCEED;
}

/* Large Community attribute. */
static enum bgp_attr_parse_ret
bgp_attr_large_community(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	/*
	 * Large community follows new attribute format.
	 */
	if (length == 0) {
		bgp_attr_set_lcommunity(attr, NULL);
		/* Empty extcomm doesn't seem to be invalid per se */
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);
	}

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto large_community_ignore;

	bgp_attr_set_lcommunity(attr, lcommunity_parse(stream_pnt(connection->curr), length));
	/* XXX: fix ecommunity_parse to use stream API */
	stream_forward_getp(connection->curr, length);

	if (!bgp_attr_get_lcommunity(attr))
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);

	return BGP_ATTR_PARSE_PROCEED;

large_community_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

/* Extended Community attribute. */
static enum bgp_attr_parse_ret
bgp_attr_ext_communities(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;
	bool proxy = false;
	struct ecommunity *ecomm;
	bgp_encap_types tun_type = BGP_ENCAP_TYPE_VXLAN;/*Default tunnel type*/
	uint8_t df_alg;
	uint8_t evpn_flags;
	struct ethaddr rmac;

	if (length == 0) {
		bgp_attr_set_ecommunity(attr, NULL);
		/* Empty extcomm doesn't seem to be invalid per se */
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);
	}

	ecomm = ecommunity_parse(stream_pnt(connection->curr), length,
				 CHECK_FLAG(peer->flags, PEER_FLAG_DISABLE_LINK_BW_ENCODING_IEEE));
	bgp_attr_set_ecommunity(attr, ecomm);
	/* XXX: fix ecommunity_parse to use stream API */
	stream_forward_getp(connection->curr, length);

	/* The Extended Community attribute SHALL be considered malformed if
	 * its length is not a non-zero multiple of 8.
	 */
	if (!bgp_attr_get_ecommunity(attr))
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);

	/* Extract DF election preference and  mobility sequence number */
	bgp_attr_set_df_pref(attr, bgp_attr_df_pref_from_ec(attr, &df_alg));
	bgp_attr_set_df_alg(attr, df_alg);

	/* Extract MAC mobility sequence number, if any. */
	bgp_attr_set_mm_seqnum(attr, bgp_attr_mac_mobility_seqnum(attr));

	/* Check if this is a Gateway MAC-IP advertisement */
	bgp_attr_default_gw(attr);

	/* Handle scenario where router flag ecommunity is not
	 * set but default gw ext community is present.
	 * Use default gateway, set and propagate R-bit.
	 */
	evpn_flags = bgp_attr_get_evpn_flags(attr);
	if (CHECK_FLAG(evpn_flags, ATTR_EVPN_FLAG_DEFAULT_GW)) {
		SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_ROUTER);
		bgp_attr_set_evpn_flags(attr, evpn_flags);
	}

	/* Check EVPN Neighbor advertisement flags, R-bit */
	bgp_attr_evpn_na_flag(attr, &proxy);
	if (proxy)
		bgp_attr_set_es_flags(attr, bgp_attr_get_es_flags(attr) | ATTR_ES_PROXY_ADVERT);

	/* Extract the Rmac, if any */
	if (bgp_attr_rmac(attr, &rmac)) {
		bgp_attr_set_rmac(attr, &rmac);
		if (bgp_debug_update(peer, NULL, NULL, 1) && bgp_mac_exist(bgp_attr_get_rmac(attr)))
			zlog_debug("%s: router mac %pEA is self mac", __func__,
				   bgp_attr_get_rmac(attr));

		frrtrace(1, frr_bgp, upd_rmac_is_self_mac, bgp_attr_get_rmac(attr));
	}

	/* Get the tunnel type from encap extended community */
	bgp_attr_extcom_tunnel_type(attr, &tun_type);
	attr->encap_tunneltype = tun_type;

	return BGP_ATTR_PARSE_PROCEED;
}

/* IPv6 Extended Community attribute. */
static enum bgp_attr_parse_ret
bgp_attr_ipv6_ext_communities(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;
	struct ecommunity *ipv6_ecomm = NULL;

	if (length == 0) {
		bgp_attr_set_ipv6_ecommunity(attr, ipv6_ecomm);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);
	}

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto ipv6_ext_community_ignore;

	ipv6_ecomm = ecommunity_parse_ipv6(stream_pnt(connection->curr), length);
	bgp_attr_set_ipv6_ecommunity(attr, ipv6_ecomm);

	/* XXX: fix ecommunity_parse to use stream API */
	stream_forward_getp(connection->curr, length);

	if (!ipv6_ecomm)
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);

	return BGP_ATTR_PARSE_PROCEED;

ipv6_ext_community_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

/* Parse Tunnel Encap attribute in an UPDATE */
static int bgp_attr_encap(struct bgp_attr_parser_args *args)
{
	uint16_t tunneltype = 0;
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	bgp_size_t length = args->length;
	uint8_t type = args->type;
	uint8_t flag = args->flags;

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto encap_ignore;

	if (!CHECK_FLAG(flag, BGP_ATTR_FLAG_TRANS)
	    || !CHECK_FLAG(flag, BGP_ATTR_FLAG_OPTIONAL)) {
		flog_err(EC_BGP_ATTR_FLAG,
			 "Tunnel Encap attribute flag isn't optional and transitive %d", flag);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);
	}

	if (BGP_ATTR_ENCAP == type) {
		/* read outer TLV type and length */
		uint16_t tlv_length;

		if (length < 4) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Tunnel Encap attribute not long enough to contain outer T,L");
			return bgp_attr_malformed(args,
						  BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
						  args->total);
		}
		tunneltype = stream_getw(BGP_INPUT(connection));
		tlv_length = stream_getw(BGP_INPUT(connection));
		length -= 4;

		if (tlv_length != length) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Tunnel Encap attribute length %d does not match remaining attribute length %d",
				 tlv_length, length);
			return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
						  args->total);
		}
	}

	uint16_t subtlv_count = 0;

	while (length > 0 && STREAM_READABLE(BGP_INPUT(connection)) >= 4) {
		uint16_t subtype = 0;
		uint16_t sublength = 0;
		struct bgp_attr_encap_subtlv *tlv;

		if (subtlv_count++ >= BGP_ENCAP_SUBTLV_MAX) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Tunnel Encap attribute sub-TLV count exceeds limit (%u)",
				 BGP_ENCAP_SUBTLV_MAX);
			return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
						  args->total);
		}

		if (BGP_ATTR_ENCAP == type) {
			if (length < 1) {
				flog_err(EC_BGP_ATTR_LEN,
					 "Tunnel Encap attribute length %d too short for sub-TLV",
					 length);
				return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
							  args->total);
			}
			subtype = stream_getc(BGP_INPUT(connection));
			if (subtype < 128) {
				if (length < 2) {
					flog_err(EC_BGP_ATTR_LEN,
						 "Tunnel Encap attribute length %d too short for sub-TLV",
						 length);
					return bgp_attr_malformed(args,
								  BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
								  args->total);
				}
				sublength = stream_getc(BGP_INPUT(connection));
				length -= 2;
			} else {
				if (length < 3) {
					flog_err(EC_BGP_ATTR_LEN,
						 "Tunnel Encap attribute length %d too short for sub-TLV",
						 length);
					return bgp_attr_malformed(args,
								  BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
								  args->total);
				}
				sublength = stream_getw(BGP_INPUT(connection));
				length -= 3;
			}
#ifdef ENABLE_BGP_VNC
		} else {
			if (length < 4) {
				flog_err(EC_BGP_ATTR_LEN,
					 "Tunnel Encap attribute length %d too short for sub-TLV",
					 length);
				return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
							  args->total);
			}
			subtype = stream_getw(BGP_INPUT(connection));
			sublength = stream_getw(BGP_INPUT(connection));
			length -= 4;
#endif
		}

		if (sublength > length) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Tunnel Encap attribute sub-tlv length %d exceeds remaining length %d",
				 sublength, length);
			return bgp_attr_malformed(args,
						  BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
						  args->total);
		}

		if (STREAM_READABLE(BGP_INPUT(connection)) < sublength) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Tunnel Encap attribute sub-tlv length %d exceeds remaining stream length %zu",
				 sublength, STREAM_READABLE(BGP_INPUT(connection)));
			return bgp_attr_malformed(args,
						  BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
						  args->total);
		}

		/* alloc and copy sub-tlv */
		/* TBD make sure these are freed when attributes are released */
		tlv = XCALLOC(MTYPE_ENCAP_TLV,
			      sizeof(struct bgp_attr_encap_subtlv) + sublength);
		tlv->type = subtype;
		tlv->length = sublength;
		stream_get(tlv->value, connection->curr, sublength);
		length -= sublength;

		/* attach tlv to encap chain */
		if (BGP_ATTR_ENCAP == type) {
			struct bgp_attr_encap_subtlv *stlv_last;
			for (stlv_last = attr->encap_subtlvs;
			     stlv_last && stlv_last->next;
			     stlv_last = stlv_last->next)
				;
			if (stlv_last) {
				stlv_last->next = tlv;
			} else {
				attr->encap_subtlvs = tlv;
			}
#ifdef ENABLE_BGP_VNC
		} else {
			struct bgp_attr_encap_subtlv *stlv_last;
			struct bgp_attr_encap_subtlv *vnc_subtlvs =
				bgp_attr_get_vnc_subtlvs(attr);

			for (stlv_last = vnc_subtlvs;
			     stlv_last && stlv_last->next;
			     stlv_last = stlv_last->next)
				;
			if (stlv_last)
				stlv_last->next = tlv;
			else
				bgp_attr_set_vnc_subtlvs(attr, tlv);
#endif
		}
	}

	if (BGP_ATTR_ENCAP == type) {
		attr->encap_tunneltype = tunneltype;
	}

	if (length) {
		/* spurious leftover data */
		flog_err(EC_BGP_ATTR_LEN,
			 "Tunnel Encap attribute length is bad: %d leftover octets", length);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);
	}

	bgp_attr_set(attr, BGP_ATTR_ENCAP);

	return BGP_ATTR_PARSE_PROCEED;

encap_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, type);
}


/* SRv6 Service Data Sub-Sub-TLV attribute
 * RFC 9252
 */
static enum bgp_attr_parse_ret bgp_attr_srv6_service_data(struct bgp_attr_parser_args *args,
							  size_t remaining, uint8_t psid_type)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	uint8_t type, loc_block_len, loc_node_len, func_len, arg_len,
		transposition_len, transposition_offset;
	uint16_t length;
	size_t headersz = sizeof(type) + sizeof(length);
	struct bgp_attr_srv6_service *srv6_service = NULL;

	if (remaining < headersz || STREAM_READABLE(connection->curr) < headersz) {
		flog_err(EC_BGP_ATTR_LEN,
			 "Malformed SRv6 Service Data Sub-Sub-TLV attribute - insufficient data (need %zu for attribute header, have %zu in parent TLV, %zu remaining in UPDATE)",
			 headersz, remaining, STREAM_READABLE(connection->curr));
		return BGP_ATTR_PARSE_WITHDRAW;
	}

	type = stream_getc(connection->curr);
	length = stream_getw(connection->curr);
	remaining -= headersz;

	if (length > remaining || STREAM_READABLE(connection->curr) < length) {
		flog_err(EC_BGP_ATTR_LEN,
			 "Malformed SRv6 Service Data Sub-Sub-TLV attribute - insufficient data (need %hu for attribute data, have %zu in parent TLV, %zu remaining in UPDATE)",
			 length, remaining, STREAM_READABLE(connection->curr));
		return BGP_ATTR_PARSE_WITHDRAW;
	}

	if (type == BGP_PREFIX_SID_SRV6_SERVICE_SID_STRUCTURE) {
		if (length != BGP_PREFIX_SID_SRV6_SERVICE_SID_STRUCTURE_LENGTH) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Malformed SRv6 Service Data Sub-Sub-TLV attribute - invalid length %hu (expected %u)",
				 length, BGP_PREFIX_SID_SRV6_SERVICE_SID_STRUCTURE_LENGTH);
			return BGP_ATTR_PARSE_WITHDRAW;
		}

		loc_block_len = stream_getc(connection->curr);
		loc_node_len = stream_getc(connection->curr);
		func_len = stream_getc(connection->curr);
		arg_len = stream_getc(connection->curr);
		transposition_len = stream_getc(connection->curr);
		transposition_offset = stream_getc(connection->curr);

		/* Validate transposition values */
		if (transposition_len > BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL ||
		    transposition_offset >= IPV6_MAX_BITLEN ||
		    transposition_len + transposition_offset > IPV6_MAX_BITLEN) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Malformed SRv6 Service Data Sub-Sub-TLV attribute - invalid transposition data (len=%u, offset=%u)",
				 transposition_len, transposition_offset);
			return BGP_ATTR_PARSE_WITHDRAW;
		}

		/* Log SRv6 Service Data Sub-Sub-TLV */
		if (BGP_DEBUG(vpn, VPN_LEAK_LABEL)) {
			zlog_debug("%s: srv6-l%s-srv-data loc-block-len=%u, loc-node-len=%u func-len=%u, arg-len=%u, transposition-len=%u, transposition-offset=%u",
				   __func__,
				   psid_type == BGP_PREFIX_SID_SRV6_L2_SERVICE ? "2" : "3",
				   loc_block_len, loc_node_len, func_len, arg_len,
				   transposition_len, transposition_offset);
		}

		if (psid_type == BGP_PREFIX_SID_SRV6_L2_SERVICE)
			srv6_service = bgp_attr_get_srv6_l2service(attr);
		else
			srv6_service = bgp_attr_get_srv6_l3service(attr);

		assert(srv6_service);

		srv6_service->loc_block_len = loc_block_len;
		srv6_service->loc_node_len = loc_node_len;
		srv6_service->func_len = func_len;
		srv6_service->arg_len = arg_len;
		srv6_service->transposition_len = transposition_len;
		srv6_service->transposition_offset = transposition_offset;
	}

	else {
		if (bgp_debug_update(peer, NULL, NULL, 1))
			zlog_debug(
				"%s attr SRv6 Service Data Sub-Sub-TLV sub-sub-type=%u is not supported, skipped",
				peer->host, type);

		frrtrace(3, frr_bgp, upd_attr_type_unsupported, 1, peer->host, type);

		stream_forward_getp(connection->curr, length);
	}

	return BGP_ATTR_PARSE_PROCEED;
}

/* SRv6 Service Sub-TLV attribute
 * RFC 9252
 */
static enum bgp_attr_parse_ret bgp_attr_srv6_service(struct bgp_attr_parser_args *args,
						     size_t remaining, uint8_t psid_type)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	struct in6_addr ipv6_sid;
	uint8_t type, sid_flags;
	uint16_t length, endpoint_behavior;
	size_t headersz = sizeof(type) + sizeof(length);
	enum bgp_attr_parse_ret err;
	struct bgp_attr_srv6_service *srv6_service;

	assert(psid_type == BGP_PREFIX_SID_SRV6_L2_SERVICE ||
	       psid_type == BGP_PREFIX_SID_SRV6_L3_SERVICE);

	if (remaining < headersz || STREAM_READABLE(connection->curr) < headersz) {
		flog_err(EC_BGP_ATTR_LEN,
			 "Malformed SRv6 Service Sub-TLV attribute - insufficient data (need %zu for attribute header, have %zu in parent TLV, %zu remaining in UPDATE)",
			 headersz, remaining, STREAM_READABLE(connection->curr));
		return BGP_ATTR_PARSE_WITHDRAW;
	}

	type = stream_getc(connection->curr);
	length = stream_getw(connection->curr);
	remaining -= headersz;

	if (length > remaining || STREAM_READABLE(connection->curr) < length) {
		flog_err(EC_BGP_ATTR_LEN,
			 "Malformed SRv6 Service Sub-TLV attribute - insufficient data (need %hu for attribute data, have %zu in parent TLV, %zu remaining in UPDATE)",
			 length, remaining, STREAM_READABLE(connection->curr));
		return BGP_ATTR_PARSE_WITHDRAW;
	}

	if (type == BGP_PREFIX_SID_SRV6_SERVICE_SID_INFO) {
		size_t start;
		size_t consumed;

		if (length < BGP_PREFIX_SID_SRV6_SERVICE_SID_INFO_LENGTH) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Malformed SRv6 Service Sub-TLV attribute - declared length %u is less than minimum %d",
				 length, BGP_PREFIX_SID_SRV6_SERVICE_SID_INFO_LENGTH);
			return BGP_ATTR_PARSE_WITHDRAW;
		}

		start = stream_get_getp(connection->curr);
		stream_getc(connection->curr);
		stream_get(&ipv6_sid, connection->curr, sizeof(ipv6_sid));
		sid_flags = stream_getc(connection->curr);
		/* RFC 9252: Ignore unknown SID flags. */
		sid_flags &= BGP_PREFIX_SID_SRV6_SERVICE_SID_FLAGS_KNOWN_MASK;
		endpoint_behavior = stream_getw(connection->curr);
		stream_getc(connection->curr);

		/* Log SRv6 Service Sub-TLV */
		if (BGP_DEBUG(vpn, VPN_LEAK_LABEL))
			zlog_debug("%s: srv6-l%s-srv sid %pI6, sid-flags 0x%02x, end-behaviour 0x%04x",
				   __func__,
				   psid_type == BGP_PREFIX_SID_SRV6_L2_SERVICE ? "2" : "3",
				   &ipv6_sid, sid_flags, endpoint_behavior);

		/* Configure from Info */
		srv6_service = XCALLOC(MTYPE_BGP_SRV6_SERVICE,
				       sizeof(struct bgp_attr_srv6_service));

		sid_copy(&srv6_service->sid, &ipv6_sid);
		srv6_service->sid_flags = sid_flags;
		srv6_service->endpoint_behavior = endpoint_behavior;
		srv6_service->loc_block_len = 0;
		srv6_service->loc_node_len = 0;
		srv6_service->func_len = 0;
		srv6_service->arg_len = 0;
		srv6_service->transposition_len = 0;
		srv6_service->transposition_offset = 0;
		if (psid_type == BGP_PREFIX_SID_SRV6_L2_SERVICE)
			bgp_attr_set_srv6_l2service(attr, srv6_service);
		else
			bgp_attr_set_srv6_l3service(attr, srv6_service);

		// Sub-Sub-TLV found
		if (length > BGP_PREFIX_SID_SRV6_SERVICE_SID_INFO_LENGTH) {
			err = bgp_attr_srv6_service_data(args,
							 (size_t)length -
								 BGP_PREFIX_SID_SRV6_SERVICE_SID_INFO_LENGTH,
							 psid_type);

			/* l3service object hasn't been interned yet - must free it */
			if (err != BGP_ATTR_PARSE_PROCEED) {
				srv6_service = psid_type == BGP_PREFIX_SID_SRV6_L2_SERVICE
						       ? bgp_attr_get_srv6_l2service(attr)
						       : bgp_attr_get_srv6_l3service(attr);
				bgp_attr_srv6_service_free(srv6_service);
				if (psid_type == BGP_PREFIX_SID_SRV6_L2_SERVICE)
					bgp_attr_set_srv6_l2service(attr, NULL);
				else
					bgp_attr_set_srv6_l3service(attr, NULL);
				return err;
			}
		}

		if (psid_type == BGP_PREFIX_SID_SRV6_L2_SERVICE)
			bgp_attr_set_srv6_l2service(attr,
						    bgp_attr_srv6_l2service_intern(
							    bgp_attr_get_srv6_l2service(attr)));
		else
			bgp_attr_set_srv6_l3service(attr,
						    bgp_attr_srv6_l3service_intern(
							    bgp_attr_get_srv6_l3service(attr)));
		consumed = stream_get_getp(connection->curr) - start;
		if (consumed < length)
			stream_forward_getp(connection->curr, length - consumed);
	}

	/* Placeholder code for unsupported type */
	else {
		if (bgp_debug_update(peer, NULL, NULL, 1))
			zlog_debug(
				"%s attr SRv6 Service Sub-TLV sub-type=%u is not supported, skipped",
				peer->host, type);

		frrtrace(3, frr_bgp, upd_attr_type_unsupported, 2, peer->host, type);

		stream_forward_getp(connection->curr, length);
	}

	return BGP_ATTR_PARSE_PROCEED;
}

/*
 * Read an individual SID value returning how much data we have read
 * Returns 0 if there was an error that needs to be passed up the stack
 */
static enum bgp_attr_parse_ret
bgp_attr_psid_sub(uint8_t type, uint16_t length,
		  struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	uint32_t label_index;
	struct in6_addr ipv6_sid;
	uint32_t srgb_base;
	uint32_t srgb_range;
	int srgb_count;
	uint8_t sid_type, sid_flags;

	/*
	 * Check that we actually have at least as much data as
	 * specified by the length field
	 */
	if (STREAM_READABLE(connection->curr) < length) {
		flog_err(EC_BGP_ATTR_LEN,
			 "Prefix SID specifies length %hu, but only %zu bytes remain", length,
			 STREAM_READABLE(connection->curr));

		/* RFC 9252 requires malformed SRv6 Service TLVs, Sub-TLVs,
		 * and Sub-Sub-TLVs to be handled as treat-as-withdraw.
		 */
		if (type == BGP_PREFIX_SID_SRV6_L2_SERVICE ||
		    type == BGP_PREFIX_SID_SRV6_L3_SERVICE)
			return BGP_ATTR_PARSE_WITHDRAW;

		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}

	if (type == BGP_PREFIX_SID_LABEL_INDEX) {
		if (length != BGP_PREFIX_SID_LABEL_INDEX_LENGTH) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Prefix SID label index length is %hu instead of %u",
				 length, BGP_PREFIX_SID_LABEL_INDEX_LENGTH);
			return bgp_attr_malformed(args,
						  BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
						  args->total);
		}

		/* Ignore flags and reserved */
		stream_getc(connection->curr);
		stream_getw(connection->curr);

		/* Fetch the label index and see if it is valid. */
		label_index = stream_getl(connection->curr);
		if (label_index == BGP_INVALID_LABEL_INDEX)
			return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
						  args->total);

		/* Store label index; subsequently, we'll check on
		 * address-family */
		attr->label_index = label_index;
	} else if (type == BGP_PREFIX_SID_IPV6) {
		if (length != BGP_PREFIX_SID_IPV6_LENGTH) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Prefix SID IPv6 length is %hu instead of %u",
				 length, BGP_PREFIX_SID_IPV6_LENGTH);
			return bgp_attr_malformed(args,
						  BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
						  args->total);
		}

		/* Ignore reserved */
		stream_getc(connection->curr);
		stream_getw(connection->curr);

		stream_get(&ipv6_sid, connection->curr, 16);
	} else if (type == BGP_PREFIX_SID_ORIGINATOR_SRGB) {
		/*
		 * ietf-idr-bgp-prefix-sid-05:
		 *     Length is the total length of the value portion of the
		 *     TLV: 2 + multiple of 6.
		 *
		 * connection->curr stream readp should be at the beginning of the 16
		 * bit flag field at this point in the code.
		 */

		/*
		 * Check that the TLV length field is sane: at least 2 bytes of
		 * flag, and at least 1 SRGB (these are 6 bytes each)
		 */
		if (length < (2 + BGP_PREFIX_SID_ORIGINATOR_SRGB_LENGTH)) {
			flog_err(
				EC_BGP_ATTR_LEN,
				"Prefix SID Originator SRGB length field claims length of %hu bytes, but the minimum for this TLV type is %u",
				length,
				2 + BGP_PREFIX_SID_ORIGINATOR_SRGB_LENGTH);
			return bgp_attr_malformed(
				args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
				args->total);
		}

		/*
		 * Check that the portion of the TLV containing the sequence of
		 * SRGBs corresponds to a multiple of the SRGB size; to get
		 * that length, we skip the 16 bit flags field
		 */
		stream_getw(connection->curr);
		length -= 2;
		if (length % BGP_PREFIX_SID_ORIGINATOR_SRGB_LENGTH) {
			flog_err(
				EC_BGP_ATTR_LEN,
				"Prefix SID Originator SRGB length field claims attribute SRGB sequence section is %hubytes, but it must be a multiple of %u",
				length, BGP_PREFIX_SID_ORIGINATOR_SRGB_LENGTH);
			return bgp_attr_malformed(
				args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
				args->total);
		}

		srgb_count = length / BGP_PREFIX_SID_ORIGINATOR_SRGB_LENGTH;

		for (int i = 0; i < srgb_count; i++) {
			srgb_base = stream_get3(connection->curr);
			srgb_range = stream_get3(connection->curr);
			(void)srgb_base;
			(void)srgb_range;
		}
	} else if (type == BGP_PREFIX_SID_VPN_SID) {
		if (length != BGP_PREFIX_SID_VPN_SID_LENGTH) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Prefix SID VPN SID length is %hu instead of %u",
				 length, BGP_PREFIX_SID_VPN_SID_LENGTH);
			return bgp_attr_malformed(args,
						  BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
						  args->total);
		}

		/* Parse VPN-SID Sub-TLV */
		stream_getc(connection->curr);				   /* reserved  */
		sid_type = stream_getc(connection->curr);		   /* sid_type  */
		sid_flags = stream_getc(connection->curr);		   /* sid_flags */
		stream_get(&ipv6_sid, connection->curr, sizeof(ipv6_sid)); /* sid_value */

		/* Log VPN-SID Sub-TLV */
		if (BGP_DEBUG(vpn, VPN_LEAK_LABEL))
			zlog_debug(
				"%s: vpn-sid: sid %pI6, sid-type 0x%02x sid-flags 0x%02x",
				__func__, &ipv6_sid, sid_type, sid_flags);

		/* Configure from Info */
		if (bgp_attr_get_srv6_vpn(attr)) {
			flog_err(EC_BGP_ATTRIBUTE_REPEATED,
				 "Prefix SID SRv6 VPN field repeated");
			return bgp_attr_malformed(
				args, BGP_NOTIFY_UPDATE_MAL_ATTR, args->total);
		}
		{
			struct bgp_attr_srv6_vpn *vpn = XCALLOC(MTYPE_BGP_SRV6_VPN,
								sizeof(struct bgp_attr_srv6_vpn));

			vpn->sid_flags = sid_flags;
			sid_copy(&vpn->sid, &ipv6_sid);
			bgp_attr_set_srv6_vpn(attr, srv6_vpn_intern(vpn));
		}
	} else if (type == BGP_PREFIX_SID_SRV6_L2_SERVICE ||
		   type == BGP_PREFIX_SID_SRV6_L3_SERVICE) {
		size_t start;
		size_t consumed;
		enum bgp_attr_parse_ret err;

		if (length < 1 || STREAM_READABLE(connection->curr) < 1) {
			flog_err(
				EC_BGP_ATTR_LEN,
				"Prefix SID SRV6 L3 Service not enough data left, it must be at least 1 byte");
			return BGP_ATTR_PARSE_WITHDRAW;
		}

		start = stream_get_getp(connection->curr);
		/* ignore reserved */
		stream_getc(connection->curr);

		err = bgp_attr_srv6_service(args, (size_t)length - 1, type);
		if (err != BGP_ATTR_PARSE_PROCEED)
			return err;

		consumed = stream_get_getp(connection->curr) - start;
		if (consumed < length)
			stream_forward_getp(connection->curr, length - consumed);

		return BGP_ATTR_PARSE_PROCEED;
	}
	/* Placeholder code for Unsupported TLV */
	else {
		if (bgp_debug_update(peer, NULL, NULL, 1))
			zlog_debug(
				"%s attr Prefix-SID sub-type=%u is not supported, skipped",
				peer->host, type);

		frrtrace(3, frr_bgp, upd_attr_type_unsupported, 3, peer->host, type);

		stream_forward_getp(connection->curr, length);
	}

	return BGP_ATTR_PARSE_PROCEED;
}

/* Prefix SID attribute
 * RFC 8669
 */
enum bgp_attr_parse_ret bgp_attr_prefix_sid(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	enum bgp_attr_parse_ret ret;

	uint8_t type;
	uint16_t length;
	size_t headersz = sizeof(type) + sizeof(length);
	size_t tlv_total_len;
	size_t psid_parsed_length = 0;
	bool srv6_l3_service_tlv_seen = false;
	bool srv6_l2_service_tlv_seen = false;
	bool *tlv_seen = NULL;

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto prefix_sid_ignore;

	while (STREAM_READABLE(connection->curr) > 0 && psid_parsed_length < args->length) {
		if (STREAM_READABLE(connection->curr) < headersz) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Malformed Prefix SID attribute - insufficient data (need %zu for attribute header, have %zu remaining in UPDATE)",
				 headersz, STREAM_READABLE(connection->curr));
			return bgp_attr_malformed(
				args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
				args->total);
		}

		type = stream_getc(connection->curr);
		length = stream_getw(connection->curr);
		tlv_total_len = headersz + length;

		if ((tlv_total_len + psid_parsed_length > (size_t)args->length) ||
		    STREAM_READABLE(connection->curr) < length) {
			flog_err(EC_BGP_ATTR_LEN,
				 "Malformed Prefix SID attribute - insufficient data (need %hu for attribute body, have %zu remaining in UPDATE)",
				 length, STREAM_READABLE(connection->curr));

			/* RFC 9252 requires malformed SRv6 Service TLVs,
			 * Sub-TLVs, and Sub-Sub-TLVs to be handled as
			 * treat-as-withdraw.
			 */
			if (type == BGP_PREFIX_SID_SRV6_L2_SERVICE ||
			    type == BGP_PREFIX_SID_SRV6_L3_SERVICE)
				return BGP_ATTR_PARSE_WITHDRAW;

			return bgp_attr_malformed(args,
						  BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
						  args->total);
		}

		psid_parsed_length += tlv_total_len;

		if (type == BGP_PREFIX_SID_SRV6_L2_SERVICE)
			tlv_seen = &srv6_l2_service_tlv_seen;
		else if (type == BGP_PREFIX_SID_SRV6_L3_SERVICE)
			tlv_seen = &srv6_l3_service_tlv_seen;
		else
			tlv_seen = NULL;

		if (tlv_seen) {
			/* type is BGP_PREFIX_SID_SRV6_L2_SERVICE or BGP_PREFIX_SID_SRV6_L3_SERVICE */
			if (*tlv_seen) {
				/*
				 * RFC 9252 Section 7: ignore all but the first
				 * SRv6 Service TLV instance.
				 */
				stream_forward_getp(connection->curr, length);
				continue;
			}

			*tlv_seen = true;
		}

		ret = bgp_attr_psid_sub(type, length, args);

		if (ret != BGP_ATTR_PARSE_PROCEED)
			return ret;
	}

	bgp_attr_set(attr, BGP_ATTR_PREFIX_SID);

	return BGP_ATTR_PARSE_PROCEED;

prefix_sid_ignore:
	stream_forward_getp(connection->curr, args->length);

	return bgp_attr_ignore(peer, args->type);
}

/* PMSI tunnel attribute (RFC 6514)
 * Basic validation checks done here.
 */
static enum bgp_attr_parse_ret
bgp_attr_pmsi_tunnel(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;
	uint8_t tnl_type;
	int attr_parse_len = 2 + BGP_LABEL_BYTES;
	struct in_addr tunn_id;

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto pmsi_tunnel_ignore;

	/* Verify that the receiver is expecting "ingress replication" as we
	 * can only support that.
	 */
	if (length < attr_parse_len) {
		flog_err(EC_BGP_ATTR_LEN, "Bad PMSI tunnel attribute length %d",
			 length);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}
	stream_getc(connection->curr); /* Flags */
	tnl_type = stream_getc(connection->curr);
	if (tnl_type > PMSI_TNLTYPE_MAX) {
		flog_err(EC_BGP_ATTR_PMSI_TYPE,
			 "Invalid PMSI tunnel attribute type %d", tnl_type);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
					  args->total);
	}
	if (tnl_type == PMSI_TNLTYPE_INGR_REPL) {
		/* The length should be one of these values:
		 *  1 (Flags) + 1 (Tunnel Type) + 3 (Label) + 4 (IPv4 address) = 9 octets
		 *  1 (Flags) + 1 (Tunnel Type) + 3 (Label) + 16 (IPv6 address) = 21 octets
		 */
		if (length != BGP_ATTR_PMSI_TUNNEL_V4_LENGTH &&
		    length != BGP_ATTR_PMSI_TUNNEL_V6_LENGTH) {
			flog_err(EC_BGP_ATTR_PMSI_LEN,
				 "Bad PMSI tunnel attribute length %d for Ingress Replication",
				 length);
			return bgp_attr_malformed(
				args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
				args->total);
		}
	}

	bgp_attr_set(attr, BGP_ATTR_PMSI_TUNNEL);
	bgp_attr_set_pmsi_tnl_type(attr, tnl_type);
	stream_get(&attr->label, connection->curr, BGP_LABEL_BYTES);

	/* Decode ingress-replication tunnel id */
	if (tnl_type == PMSI_TNLTYPE_INGR_REPL) {
		struct in6_addr tnl_tunn_id = {};

		if (length == BGP_ATTR_PMSI_TUNNEL_V4_LENGTH) {
			tunn_id.s_addr = stream_get_ipv4(connection->curr);
			ipv4_to_ipv4_mapped_ipv6(&tnl_tunn_id, tunn_id);
			attr_parse_len += IPV4_MAX_BYTELEN;
		} else {
			stream_get(&tnl_tunn_id, connection->curr, IPV6_MAX_BYTELEN);
			attr_parse_len += IPV6_MAX_BYTELEN;
		}
		bgp_attr_set_tunn_id(attr, &tnl_tunn_id);
	}

	/* Forward read pointer of input stream to skip anything we didn't parse */
	stream_forward_getp(connection->curr, length - attr_parse_len);

	return BGP_ATTR_PARSE_PROCEED;

pmsi_tunnel_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

/* AIGP attribute (rfc7311) */
static enum bgp_attr_parse_ret bgp_attr_aigp(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;
	uint8_t *s = stream_pnt(connection->curr);
	struct bgp_aigp_tlvs *tlvs;

	/* If an AIGP attribute is received on a BGP session for which
	 * AIGP_SESSION is disabled, the attribute MUST be treated exactly
	 * as if it were an unrecognized non-transitive attribute.
	 * That is, it "MUST be quietly ignored and not passed along to
	 * other BGP peers".
	 * For Internal BGP (IBGP) sessions, and for External BGP (EBGP)
	 * sessions between members of the same BGP Confederation,
	 * the default value of AIGP_SESSION SHOULD be "enabled".
	 */
	if (!AIGP_TRANSMIT_ALLOWED(peer)) {
		zlog_warn(
			"%pBP received AIGP attribute, but eBGP peer do not support it",
			peer);
		goto aigp_ignore;
	}

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto aigp_ignore;

	if (!bgp_attr_aigp_valid(s, length))
		goto aigp_ignore;

	/* Extract AIGP TLVs */
	tlvs = bgp_attr_aigp_get_tlvs(s, length);
	if (tlvs)
		bgp_attr_set_aigp_tlvs(attr, tlvs);

aigp_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

static int bgp_attr_nhc(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	bgp_size_t length = args->length;
	uint8_t type = args->type;
	iana_afi_t pkt_afi;
	afi_t afi;
	iana_safi_t pkt_safi;
	safi_t safi;
	struct stream *s = BGP_INPUT(connection);
	struct bgp_nhc *nhc = bgp_attr_get_nhc(attr);
	uint16_t tlv_code;
	uint16_t tlv_length;
	struct bgp_nhc_tlv *tlv;
	uint8_t nh_length;

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto nhc_ignore;

	if (length < BGP_NHC_MIN_LEN) {
		zlog_err("%pBP rcvd BGP NHC attribute length is too short: %d, expected minimum %d",
			 peer, length, BGP_NHC_MIN_LEN);
		bgp_nhc_free(nhc);
		bgp_attr_set_nhc(attr, NULL);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR, args->total);
	}

	pkt_afi = stream_getw(s);
	pkt_safi = stream_getc(s);

	if (bgp_map_afi_safi_iana2int(pkt_afi, pkt_safi, &afi, &safi)) {
		if (bgp_debug_update(peer, NULL, NULL, 0))
			zlog_debug("%pBP rcvd unrecognizable AFI, %s or, SAFI, %s, of NHC", peer,
				   iana_afi2str(pkt_afi), iana_safi2str(pkt_safi));
		bgp_nhc_free(nhc);
		bgp_attr_set_nhc(attr, NULL);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR, args->total);
	}

	if (bgp_debug_update(peer, NULL, NULL, 0))
		zlog_debug("%pBP rcvd BGP NHC attribute with length %d for afi %s, safi %s", peer,
			   length, iana_afi2str(pkt_afi), iana_safi2str(pkt_safi));

	nh_length = stream_getc(s);

	/* If Next-hop is IPv6, we should check if we are not out of bound too */
	if (nh_length == BGP_ATTR_NHLEN_IPV6_GLOBAL) {
		if (length < BGP_NHC_MIN_IPV6_LEN) {
			zlog_err("%pBP rcvd BGP NHC attribute length is too short: %d, expected minimum %d",
				 peer, length, BGP_NHC_MIN_IPV6_LEN);
			bgp_nhc_free(nhc);
			bgp_attr_set_nhc(attr, NULL);
			return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR, args->total);
		}
	}

	/* Next-hop length should be either 4 or 16 */
	if (nh_length != BGP_ATTR_NHLEN_IPV4 && nh_length != BGP_ATTR_NHLEN_IPV6_GLOBAL) {
		zlog_err("%pBP rcvd wrong next-hop length, %d, in NHC", peer, nh_length);
		bgp_nhc_free(nhc);
		bgp_attr_set_nhc(attr, NULL);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR, args->total);
	}

	if (!nhc)
		nhc = XCALLOC(MTYPE_BGP_NHC, sizeof(struct bgp_nhc));

	nhc->afi = afi;
	nhc->safi = safi;
	nhc->nh_length = nh_length;

	length -= 4; /* AFI(2) + SAFI(1) + Next-hop length(1) */

	if (nh_length == BGP_ATTR_NHLEN_IPV4) {
		stream_get(&nhc->nh_ipv4, s, IPV4_MAX_BYTELEN);
		length -= IPV4_MAX_BYTELEN;
	} else if (nh_length == BGP_ATTR_NHLEN_IPV6_GLOBAL) {
		stream_get(&nhc->nh_ipv6, s, IPV6_MAX_BYTELEN);
		length -= IPV6_MAX_BYTELEN;
	} else {
		zlog_err("%pBP sent wrong next-hop length, %d, in NHC", peer, attr->mp_nexthop_len);
		bgp_nhc_free(nhc);
		bgp_attr_set_nhc(attr, NULL);
		return BGP_ATTR_PARSE_ERROR_NOTIFYPLS;
	}

	/*
	 * draft-ietf-idr-entropy-label-17
	 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	 * |      Characteristic Code      |      Characteristic Length    |
	 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	 * ~                Characteristic Value (variable)                ~
	 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	 */
	while (length >= BGP_NHC_TLV_MIN_LEN) {
		struct bgp_nhc_tlv *found;

		tlv_code = stream_getw(s);
		tlv_length = stream_getw(s);

		if (length < tlv_length + BGP_NHC_TLV_MIN_LEN) {
			zlog_err("%pBP rcvd BGP NHC TLV length %d exceeds remaining length %d",
				 peer, tlv_length, length);
			bgp_nhc_free(nhc);
			bgp_attr_set_nhc(attr, NULL);
			return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR, args->total);
		}

		if (STREAM_READABLE(s) < tlv_length) {
			zlog_err("%pBP rcvd BGP NHC TLV length %d exceeds remaining stream length %zu",
				 peer, tlv_length, STREAM_READABLE(s));
			bgp_nhc_free(nhc);
			bgp_attr_set_nhc(attr, NULL);
			return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR, args->total);
		}

		tlv = XCALLOC(MTYPE_BGP_NHC_TLV, sizeof(struct bgp_nhc_tlv));
		tlv->code = tlv_code;
		tlv->length = tlv_length;
		tlv->value = XCALLOC(MTYPE_BGP_NHC_TLV_VAL, tlv_length);
		stream_get(tlv->value, s, tlv_length);

		if (bgp_debug_update(peer, NULL, NULL, 1))
			zlog_debug("%pBP rcvd BGP NHC TLV code %d, length %d, value %p", peer,
				   tlv->code, tlv->length, tlv->value);

		/* draft-ietf-idr-next-next-hop-nodes-00 */
		if (tlv->code == BGP_ATTR_NHC_TLV_NNHN) {
			if (tlv->length % IPV4_MAX_BYTELEN != 0) {
				zlog_err("%pBP rcvd BGP NHC (NNHN TLV) length %d not a multiple of %d",
					 peer, tlv->length, IPV4_MAX_BYTELEN);
				bgp_nhc_tlv_free(tlv);
				bgp_nhc_free(nhc);
				bgp_attr_set_nhc(attr, NULL);
				return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
							  args->total);
			}
		} else if (tlv->code == BGP_ATTR_NHC_TLV_BGPID) {
			struct in_addr bgpid = {};

			if (tlv->length != IPV4_MAX_BYTELEN) {
				zlog_err("%pBP rcvd BGP NHC (BGPID TLV) length %d, expected %d",
					 peer, tlv->length, IPV4_MAX_BYTELEN);
				bgp_nhc_tlv_free(tlv);
				bgp_nhc_free(nhc);
				return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
							  args->total);
			}

			memcpy(&bgpid, tlv->value, IPV4_MAX_BYTELEN);
			if (bgpid.s_addr == INADDR_ANY) {
				zlog_err("%pBP rcvd BGP NHC (BGPID TLV) with zero BGP Identifier",
					 peer);
				bgp_nhc_tlv_free(tlv);
				bgp_nhc_free(nhc);
				return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR,
							  args->total);
			}
		}

		found = bgp_nhc_tlv_find(nhc, tlv_code);
		if (!found)
			bgp_nhc_tlv_add(nhc, tlv);
		else
			bgp_nhc_tlv_free(tlv);

		length -= tlv_length + BGP_NHC_TLV_MIN_LEN;
	}

	/* post-TLVs processing sanity check to avoid session reset */
	if (length != 0) {
		zlog_err("%pBP rcvd BGP NHC with %d trailing byte(s), smaller than a TLV header",
			 peer, length);
		bgp_nhc_free(nhc);
		bgp_attr_set_nhc(attr, NULL);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR, args->total);
	}

	/*
	 * draft-ietf-idr-nhc: if the next hop has no global part (i.e. it
	 * is a link-local address), the sender MUST include a BGPID TLV to
	 * avoid a false-positive "semantic match".
	 */
	if (nhc->nh_length == BGP_ATTR_NHLEN_IPV6_GLOBAL && IN6_IS_ADDR_LINKLOCAL(&nhc->nh_ipv6) &&
	    !bgp_nhc_tlv_find(nhc, BGP_ATTR_NHC_TLV_BGPID)) {
		zlog_warn("%pBP sent link-local next-hop in NHC without required BGPID TLV", peer);
		bgp_nhc_free(nhc);
		bgp_attr_set_nhc(attr, NULL);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_OPT_ATTR_ERR, args->total);
	}

	bgp_attr_set_nhc(attr, bgp_nhc_intern(nhc));

	return BGP_ATTR_PARSE_PROCEED;

nhc_ignore:
	stream_forward_getp(s, length);

	return bgp_attr_ignore(peer, type);
}

/* OTC attribute. */
static enum bgp_attr_parse_ret bgp_attr_otc(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const bgp_size_t length = args->length;

	/* Length check. */
	if (length != 4) {
		flog_err(EC_BGP_ATTR_LEN, "OTC attribute length isn't 4 [%u]",
			 length);
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
					  args->total);
	}

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto otc_ignore;

	uint32_t otc = stream_getl(connection->curr);

	if (!otc) {
		flog_err(EC_BGP_ATTR_MAL_AS_PATH, "OTC attribute value is 0");
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_MAL_AS_PATH,
					  args->total);
	}

	bgp_attr_set_otc(attr, otc);

	return BGP_ATTR_PARSE_PROCEED;

otc_ignore:
	stream_forward_getp(connection->curr, length);

	return bgp_attr_ignore(peer, args->type);
}

/* BGP-LS attribute (rfc9552) */
static enum bgp_attr_parse_ret bgp_attr_ls(struct bgp_attr_parser_args *args)
{
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	const size_t attr_startp = stream_get_getp(connection->curr);
	int ret;
	struct bgp_ls_attr *ls_attr;

	if (peer->discard_attrs[args->type] || peer->withdraw_attrs[args->type])
		goto ls_attr_ignore;

	ls_attr = bgp_ls_attr_alloc();

	ret = bgp_ls_parse_attr(connection->curr, args->length, ls_attr);
	if (ret != 0) {
		bgp_ls_attr_free(ls_attr);
		flog_warn(EC_BGP_LS_PACKET, "%s: malformed BGP-LS Attribute, discarding attribute",
			  peer->host);
		stream_set_getp(connection->curr, attr_startp + args->length);
		return BGP_ATTR_PARSE_PROCEED;
	}

	bgp_attr_set_ls_attr(attr, bgp_ls_attr_intern(ls_attr));

	bgp_ls_attr_free(ls_attr);

	return BGP_ATTR_PARSE_PROCEED;

ls_attr_ignore:
	stream_forward_getp(connection->curr, args->length);

	return bgp_attr_ignore(peer, args->type);
}

/* BGP unknown attribute treatment. */
static enum bgp_attr_parse_ret
bgp_attr_unknown(struct bgp_attr_parser_args *args)
{
	bgp_size_t total = args->total;
	struct transit *transit;
	struct peer_connection *const connection = args->connection;
	struct peer *const peer = connection->peer;
	struct attr *const attr = args->attr;
	uint8_t *const startp = args->startp;
	const uint8_t type = args->type;
	const uint8_t flag = args->flags;
	const bgp_size_t length = args->length;

	if (bgp_debug_update(peer, NULL, NULL, 1))
		zlog_debug(
			"%s Unknown attribute is received (type %d, length %d)",
			peer->host, type, length);

	frrtrace(3, frr_bgp, upd_unknown_attr_rcvd, peer->host, type, length);

	/* Forward read pointer of input stream. */
	stream_forward_getp(connection->curr, length);

	if (peer->discard_attrs[type] || peer->withdraw_attrs[type])
		return bgp_attr_ignore(peer, type);

	/* If any of the mandatory well-known attributes are not recognized,
	   then the Error Subcode is set to Unrecognized Well-known
	   Attribute.  The Data field contains the unrecognized attribute
	   (type, length and value). */
	if (!CHECK_FLAG(flag, BGP_ATTR_FLAG_OPTIONAL)) {
		return bgp_attr_malformed(args, BGP_NOTIFY_UPDATE_UNREC_ATTR,
					  args->total);
	}

	/* Unrecognized non-transitive optional attributes must be quietly
	   ignored and not passed along to other BGP peers. */
	if (!CHECK_FLAG(flag, BGP_ATTR_FLAG_TRANS))
		return BGP_ATTR_PARSE_PROCEED;

	/* If a path with recognized transitive optional attribute is
	   accepted and passed along to other BGP peers and the Partial bit
	   in the Attribute Flags octet is set to 1 by some previous AS, it
	   is not set back to 0 by the current AS. */
	SET_FLAG(*startp, BGP_ATTR_FLAG_PARTIAL);
	/* RFC 4271 defines:
	 * The lower-order four bits of the Attribute Flags octet are
	 * unused. They MUST be zero when sent and MUST be ignored when
	 * received.
	 */
	UNSET_FLAG(*startp, 0x0F);

	/* Store transitive attribute to the end of attr->transit. */
	transit = bgp_attr_get_transit(attr);
	if (!transit)
		transit = XCALLOC(MTYPE_TRANSIT, sizeof(struct transit));

	transit->val = XREALLOC(MTYPE_TRANSIT_VAL, transit->val,
				transit->length + total);

	memcpy(transit->val + transit->length, startp, total);
	transit->length += total;
	bgp_attr_set_transit(attr, transit);

	return BGP_ATTR_PARSE_PROCEED;
}

/* Well-known attribute check. */
static int bgp_attr_check(struct peer *peer, struct attr *attr, bgp_size_t length, bool has_nlri)
{
	uint8_t missing_attr = 0;

	/* BGP Graceful-Restart End-of-RIB for IPv4 unicast is signaled as an
	 * empty UPDATE. Treat-as-withdraw, otherwise if we just ignore it,
	 * we will pass it to be processed as a normal UPDATE without mandatory
	 * attributes, that could lead to harmful behavior.
	 */
	if (CHECK_FLAG(peer->cap, PEER_CAP_RESTART_RCV) && !attr->flag &&
	    !length)
		return BGP_ATTR_PARSE_WITHDRAW;

	if (!bgp_attr_exists(attr, BGP_ATTR_ORIGIN))
		missing_attr = BGP_ATTR_ORIGIN;

	if (!bgp_attr_exists(attr, BGP_ATTR_AS_PATH))
		missing_attr = BGP_ATTR_AS_PATH;

	/* NEXT_HOP is a well-known mandatory attribute for IPv4 unicast
	 * carried in the NLRI field of the UPDATE message.
	 * RFC 4760 relaxes this when the message carries no NLRI other than
	 * the one encoded in MP_REACH_NLRI. A message that additionally
	 * carries IPv4 unicast NLRI in the NLRI field still requires NEXT_HOP
	 * for those prefixes, regardless of MP_REACH_NLRI being present.
	 */
	if (!bgp_attr_exists(attr, BGP_ATTR_NEXT_HOP) &&
	    (has_nlri || !bgp_attr_exists(attr, BGP_ATTR_MP_REACH_NLRI)))
		missing_attr = BGP_ATTR_NEXT_HOP;

	if (peer->sort == BGP_PEER_IBGP && !bgp_attr_exists(attr, BGP_ATTR_LOCAL_PREF))
		missing_attr = BGP_ATTR_LOCAL_PREF;

	/* An UPDATE message that contains the MP_UNREACH_NLRI is not required
	 * to carry any other path attributes. Though if MP_REACH_NLRI or NLRI
	 * are present, it should. Check for any other attribute being present
	 * instead.
	 */
	if (!bgp_attr_exists(attr, BGP_ATTR_MP_REACH_NLRI) &&
	    bgp_attr_exists(attr, BGP_ATTR_MP_UNREACH_NLRI))
		return missing_attr ? BGP_ATTR_PARSE_MISSING_MANDATORY : BGP_ATTR_PARSE_PROCEED;

	/* If any of the well-known mandatory attributes are not present
	 * in an UPDATE message, then "treat-as-withdraw" MUST be used
	 * (RFC 7606).
	 */
	if (missing_attr) {
		flog_warn(EC_BGP_MISSING_ATTRIBUTE, "%s Missing well-known attribute %s.",
			  peer->host, lookup_msg(attr_str, missing_attr, NULL));
		return BGP_ATTR_PARSE_WITHDRAW;
	}
	return BGP_ATTR_PARSE_PROCEED;
}

/* Read attribute of update packet.  This function is called from
   bgp_update_receive() in bgp_packet.c.  */
enum bgp_attr_parse_ret bgp_attr_parse(struct peer_connection *connection, struct attr *attr,
				       bgp_size_t size, struct bgp_nlri *mp_update,
				       struct bgp_nlri *mp_withdraw, bool has_nlri)
{
	struct peer *peer = connection->peer;
	enum bgp_attr_parse_ret ret;
	bool withdraw = false;
	/* treat-as-withdraw caused by a malformed attribute, not by
	 * `neighbor X path-attribute treat-as-withdraw`
	 */
	bool attr_error = false;
	uint8_t flag = 0;
	uint8_t type = 0;
	bgp_size_t length = 0;
	uint8_t *startp, *endp;
	uint8_t *attr_endp;
	uint8_t seen[BGP_ATTR_BITMAP_SIZE];
	/* we need the as4_path only until we have synthesized the as_path with
	 * it */
	/* same goes for as4_aggregator */
	struct aspath *as4_path = NULL;
	as_t as4_aggregator = 0;
	struct in_addr as4_aggregator_addr = {.s_addr = 0};
	struct transit *transit;
	struct bgp_aigp_tlvs *aigp_tlvs;

	/* Initialize bitmap. */
	memset(seen, 0, BGP_ATTR_BITMAP_SIZE);

	/* End pointer of BGP attribute. */
	endp = BGP_INPUT_PNT(connection) + size;

	/* Get attributes to the end of attribute length. */
	while (BGP_INPUT_PNT(connection) < endp) {
		startp = BGP_INPUT_PNT(connection);

		/* Fewer than three octets remain (or fewer than four
		 * octets, if the Attribute Flags field has the Extended
		 * Length bit set) when beginning to parse the attribute.
		 * That is, this case exists if there remains unconsumed
		 * data in the path attributes but yet insufficient data
		 * to encode a single minimum-sized path attribute.
		 *
		 * An error condition exists and the "treat-as-withdraw"
		 * approach MUST be used, and the Total Attribute Length
		 * MUST be relied upon to enable the beginning of the
		 * NLRI field to be located.
		 */

		/* Check remaining length check.*/
		if ((endp - startp) < BGP_ATTR_MIN_LEN) {
			/* XXX warning: long int format, int arg (arg 5) */
			flog_warn(EC_BGP_ATTRIBUTE_TOO_SMALL,
				  "%s: error BGP attribute length %lu is smaller than min len",
				  peer->host,
				  (unsigned long)(endp - stream_pnt(BGP_INPUT(connection))));
			withdraw = attr_error = true;
			break;
		}

		/* Fetch attribute flag and type.
		 * The lower-order four bits of the Attribute Flags octet are
		 * unused. They MUST be zero when sent and MUST be ignored when
		 * received.
		 */
		flag = CHECK_FLAG(0xF0, stream_getc(BGP_INPUT(connection)));
		type = stream_getc(BGP_INPUT(connection));

		/* Check whether Extended-Length applies and is in bounds */
		if (CHECK_FLAG(flag, BGP_ATTR_FLAG_EXTLEN)
		    && ((endp - startp) < (BGP_ATTR_MIN_LEN + 1))) {
			flog_warn(EC_BGP_EXT_ATTRIBUTE_TOO_SMALL,
				  "%s: Extended length set, but just %lu bytes of attr header",
				  peer->host,
				  (unsigned long)(endp - stream_pnt(BGP_INPUT(connection))));
			withdraw = attr_error = true;
			break;
		}

		/* Check extended attribute length bit. */
		if (CHECK_FLAG(flag, BGP_ATTR_FLAG_EXTLEN))
			length = stream_getw(BGP_INPUT(connection));
		else
			length = stream_getc(BGP_INPUT(connection));

		/* Overflow check. */
		attr_endp = BGP_INPUT_PNT(connection) + length;

		if (attr_endp > endp) {
			flog_warn(
				EC_BGP_ATTRIBUTE_TOO_LARGE,
				"%s: BGP type %d length %d is too large, attribute total length is %d.  attr_endp is %p.  endp is %p",
				peer->host, type, length, size, attr_endp,
				endp);

			/* Handling as per RFC7606 section 4, treat-as-withdraw approach
			 * must be followed when the total attribute length is in conflict
			 * with the enclosed path attribute length.
			 */
			flog_warn(EC_BGP_ATTRIBUTE_PARSE_WITHDRAW,
				  "%s: Attribute %s, parse error - treating as withdrawal",
				  peer->host, lookup_msg(attr_str, type, NULL));
			withdraw = attr_error = true;
			break;
		}

		/* If attribute appears more than once in the UPDATE message,
		 * for MP_REACH_NLRI & MP_UNREACH_NLRI attributes
		 * the Error Subcode is set to Malformed Attribute List.
		 * For all other attributes, all the occurrences of the attribute
		 * other than the first occurrence is discarded. (RFC7606 3g)
		 */

		if (CHECK_BITMAP(seen, type)) {
			if (type == BGP_ATTR_MP_REACH_NLRI || type == BGP_ATTR_MP_UNREACH_NLRI) {
				flog_warn(
					EC_BGP_ATTRIBUTE_REPEATED,
					"%s: error BGP attribute type %d appears twice in a message",
					peer->host, type);

				bgp_notify_send(connection, BGP_NOTIFY_UPDATE_ERR,
						BGP_NOTIFY_UPDATE_MAL_ATTR);
				ret = BGP_ATTR_PARSE_ERROR;
				goto done;
			} else {
				flog_warn(
					EC_BGP_ATTRIBUTE_REPEATED,
					"%s: error BGP attribute type %d appears twice in a message - discard attribute",
					peer->host, type);
				/* Adjust the stream getp to the end of the attribute, in case we
				 * haven't read all the attributes.
				 */
				stream_set_getp(BGP_INPUT(connection),
						(startp - STREAM_DATA(BGP_INPUT(connection))) +
							(attr_endp - startp));
				continue;
			}
		}

		/* Set type to bitmap to check duplicate attribute.  `type' is
		   unsigned char so it never overflow bitmap range. */

		SET_BITMAP(seen, type);

		struct bgp_attr_parser_args attr_args = {
			.connection = connection,
			.length = length,
			.attr = attr,
			.type = type,
			.flags = flag,
			.startp = startp,
			.total = attr_endp - startp,
		};

		/* RFC 7606 3(h), 3(j), 5.2: after treat-as-withdraw, only
		 * MP_REACH_NLRI/MP_UNREACH_NLRI still decide between
		 * treat-as-withdraw and session reset, skip the rest.
		 */
		if (withdraw && type != BGP_ATTR_MP_REACH_NLRI && type != BGP_ATTR_MP_UNREACH_NLRI) {
			stream_set_getp(BGP_INPUT(connection),
					attr_endp - STREAM_DATA(BGP_INPUT(connection)));
			continue;
		}

		/* If any recognized attribute has Attribute Flags that conflict
		   with the Attribute Type Code, then the Error Subcode is set
		   to
		   Attribute Flags Error.  The Data field contains the erroneous
		   attribute (type, length and value). */
		if (bgp_attr_flag_invalid(&attr_args)) {
			ret = bgp_attr_malformed(
				&attr_args, BGP_NOTIFY_UPDATE_ATTR_FLAG_ERR,
				attr_args.total);
			if (ret == BGP_ATTR_PARSE_PROCEED)
				continue;
			if (ret == BGP_ATTR_PARSE_WITHDRAW) {
				withdraw = attr_error = true;
				continue;
			}
			stream_forward_getp(BGP_INPUT(connection),
					    endp - BGP_INPUT_PNT(connection));
			goto done;
		}

		/* OK check attribute and store it's value. */
		switch (type) {
		case BGP_ATTR_ORIGIN:
			ret = bgp_attr_origin(&attr_args);
			break;
		case BGP_ATTR_AS_PATH:
			ret = bgp_attr_aspath(&attr_args);
			break;
		case BGP_ATTR_AS4_PATH:
			ret = bgp_attr_as4_path(&attr_args, &as4_path);
			break;
		case BGP_ATTR_NEXT_HOP:
			ret = bgp_attr_nexthop(&attr_args);
			break;
		case BGP_ATTR_MULTI_EXIT_DISC:
			ret = bgp_attr_med(&attr_args);
			break;
		case BGP_ATTR_LOCAL_PREF:
			ret = bgp_attr_local_pref(&attr_args);
			break;
		case BGP_ATTR_ATOMIC_AGGREGATE:
			ret = bgp_attr_atomic(&attr_args);
			break;
		case BGP_ATTR_AGGREGATOR:
			ret = bgp_attr_aggregator(&attr_args);
			break;
		case BGP_ATTR_AS4_AGGREGATOR:
			ret = bgp_attr_as4_aggregator(&attr_args,
						      &as4_aggregator,
						      &as4_aggregator_addr);
			break;
		case BGP_ATTR_COMMUNITIES:
			ret = bgp_attr_community(&attr_args);
			break;
		case BGP_ATTR_LARGE_COMMUNITIES:
			ret = bgp_attr_large_community(&attr_args);
			break;
		case BGP_ATTR_ORIGINATOR_ID:
			ret = bgp_attr_originator_id(&attr_args);
			break;
		case BGP_ATTR_CLUSTER_LIST:
			ret = bgp_attr_cluster_list(&attr_args);
			break;
		case BGP_ATTR_MP_REACH_NLRI:
			ret = bgp_mp_reach_parse(&attr_args, mp_update);
			break;
		case BGP_ATTR_MP_UNREACH_NLRI:
			ret = bgp_mp_unreach_parse(&attr_args, mp_withdraw);
			break;
		case BGP_ATTR_EXT_COMMUNITIES:
			ret = bgp_attr_ext_communities(&attr_args);
			break;
#ifdef ENABLE_BGP_VNC_ATTR
		case BGP_ATTR_VNC:
#endif
		case BGP_ATTR_ENCAP:
			ret = bgp_attr_encap(&attr_args);
			break;
		case BGP_ATTR_PREFIX_SID:
			ret = bgp_attr_prefix_sid(&attr_args);
			break;
		case BGP_ATTR_PMSI_TUNNEL:
			ret = bgp_attr_pmsi_tunnel(&attr_args);
			break;
		case BGP_ATTR_IPV6_EXT_COMMUNITIES:
			ret = bgp_attr_ipv6_ext_communities(&attr_args);
			break;
		case BGP_ATTR_OTC:
			ret = bgp_attr_otc(&attr_args);
			break;
		case BGP_ATTR_AIGP:
			ret = bgp_attr_aigp(&attr_args);
			break;
		case BGP_ATTR_NHC:
			ret = bgp_attr_nhc(&attr_args);
			break;
		case BGP_ATTR_LINK_STATE:
			ret = bgp_attr_ls(&attr_args);
			break;
		default:
			ret = bgp_attr_unknown(&attr_args);
			break;
		}

		if (ret == BGP_ATTR_PARSE_ERROR_NOTIFYPLS) {
			bgp_notify_send(connection, BGP_NOTIFY_UPDATE_ERR,
					BGP_NOTIFY_UPDATE_MAL_ATTR);
			ret = BGP_ATTR_PARSE_ERROR;
			goto done;
		}

		if (ret == BGP_ATTR_PARSE_ERROR) {
			flog_warn(EC_BGP_ATTRIBUTE_PARSE_ERROR,
				  "%s: Attribute %s, parse error", peer->host,
				  lookup_msg(attr_str, type, NULL));
			goto done;
		}
		if (ret == BGP_ATTR_PARSE_WITHDRAW) {
			/* Not an error if configured with path-attribute treat-as-withdraw */
			if (!peer->withdraw_attrs[type]) {
				flog_warn(EC_BGP_ATTRIBUTE_PARSE_WITHDRAW,
					  "%s: Attribute %s, parse error - treating as withdrawal",
					  peer->host, lookup_msg(attr_str, type, NULL));
				attr_error = true;
			}
			withdraw = true;
			stream_set_getp(BGP_INPUT(connection),
					attr_endp - STREAM_DATA(BGP_INPUT(connection)));
			continue;
		}

		/* Check the fetched length.
		 *
		 * A recognized attribute whose declared length disagrees with
		 * the content the handler consumed is the Attribute Length
		 * Error of RFC 4271 section 6.3. RFC 7606 section 7 replaces
		 * its session-reset default on a per-attribute basis, so route
		 * this through bgp_attr_malformed(), which already encodes
		 * that mapping - including keeping the NOTIFICATION for
		 * MP_REACH_NLRI and MP_UNREACH_NLRI, as section 7.11 requires.
		 */
		if (BGP_INPUT_PNT(connection) != attr_endp) {
			flog_warn(EC_BGP_ATTRIBUTE_FETCH_ERROR,
				  "%s: BGP attribute %s, fetch error",
				  peer->host, lookup_msg(attr_str, type, NULL));
			ret = bgp_attr_malformed(&attr_args, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR,
						 attr_args.total);
			if (ret == BGP_ATTR_PARSE_PROCEED)
				continue;
			if (ret == BGP_ATTR_PARSE_WITHDRAW) {
				withdraw = attr_error = true;
				continue;
			}
			stream_forward_getp(BGP_INPUT(connection),
					    endp - BGP_INPUT_PNT(connection));
			goto done;
		}

		/* RFC 4271 section 5: If a path with a recognized, transitive
		 * optional attribute is accepted and passed along to other BGP
		 * peers and the Partial bit in the Attribute Flags octet is set
		 * to 1 by some previous AS, it MUST NOT be set back to 0 by the
		 * current AS.
		 */
		if (CHECK_FLAG(flag, BGP_ATTR_FLAG_PARTIAL) && bgp_attr_exists_type(attr, type))
			bgp_attr_partial_set(attr, type);
	}

	if (withdraw) {
		/* RFC 7606 5.2: without reachable NLRI, an attribute error
		 * cannot be treat-as-withdraw, session reset MUST be used.
		 */
		if (attr_error && !has_nlri && !mp_update->length) {
			flog_warn(EC_BGP_ATTRIBUTE_PARSE_ERROR,
				  "%s: attribute error in an UPDATE without reachable NLRI, resetting session",
				  peer->host);
			bgp_notify_send(connection, BGP_NOTIFY_UPDATE_ERR,
					BGP_NOTIFY_UPDATE_MAL_ATTR);
			ret = BGP_ATTR_PARSE_ERROR;
		} else {
			ret = BGP_ATTR_PARSE_WITHDRAW;
		}
		goto done;
	}

	/*
	 * draft-ietf-idr-bgp-prefix-sid-27#section-3:
	 * About Prefix-SID path attribute,
	 * Label-Index TLV(type1) and The Originator SRGB TLV(type-3)
	 * may only appear in a BGP Prefix-SID attribute attached to
	 * IPv4/IPv6 Labeled Unicast prefixes ([RFC8277]).
	 * It MUST be ignored when received for other BGP AFI/SAFI combinations.
	 */
	if (!attr->mp_nexthop_len || mp_update->safi != SAFI_LABELED_UNICAST)
		attr->label_index = BGP_INVALID_LABEL_INDEX;

	/* Check final read pointer is same as end pointer. */
	if (BGP_INPUT_PNT(connection) != endp) {
		flog_warn(EC_BGP_ATTRIBUTES_MISMATCH,
			  "%s: BGP attribute %s, length mismatch", peer->host,
			  lookup_msg(attr_str, type, NULL));
		bgp_notify_send(connection, BGP_NOTIFY_UPDATE_ERR, BGP_NOTIFY_UPDATE_ATTR_LENG_ERR);

		ret = BGP_ATTR_PARSE_ERROR;
		goto done;
	}

	/*
	 * RFC4271: If the NEXT_HOP attribute field is syntactically incorrect,
	 * then the Error Subcode MUST be set to Invalid NEXT_HOP Attribute.
	 * This is implemented below and will result in a NOTIFICATION. If the
	 * NEXT_HOP attribute is semantically incorrect, the error SHOULD be
	 * logged, and the route SHOULD be ignored. In this case, a NOTIFICATION
	 * message SHOULD NOT be sent. This is implemented elsewhere.
	 *
	 * RFC4760: An UPDATE message that carries no NLRI, other than the one
	 * encoded in the MP_REACH_NLRI attribute, SHOULD NOT carry the NEXT_HOP
	 * attribute. If such a message contains the NEXT_HOP attribute, the BGP
	 * speaker that receives the message SHOULD ignore this attribute.
	 */
	if (bgp_attr_exists(attr, BGP_ATTR_NEXT_HOP) &&
	    !bgp_attr_exists(attr, BGP_ATTR_MP_REACH_NLRI)) {
		if (bgp_attr_nexthop_valid(peer, attr) < 0) {
			ret = BGP_ATTR_PARSE_WITHDRAW;
			goto done;
		}
	}

	/* Check all mandatory well-known attributes are present */
	ret = bgp_attr_check(peer, attr, length, has_nlri);
	if (ret < 0)
		goto done;

	/*
	 * At this place we can see whether we got AS4_PATH and/or
	 * AS4_AGGREGATOR from a 16Bit peer and act accordingly.
	 * We can not do this before we've read all attributes because
	 * the as4 handling does not say whether AS4_PATH has to be sent
	 * after AS_PATH or not - and when AS4_AGGREGATOR will be send
	 * in relationship to AGGREGATOR.
	 * So, to be defensive, we are not relying on any order and read
	 * all attributes first, including these 32bit ones, and now,
	 * afterwards, we look what and if something is to be done for as4.
	 *
	 * It is possible to not have AS_PATH, e.g. GR EoR and sole
	 * MP_UNREACH_NLRI.
	 */
	/* actually... this doesn't ever return failure currently, but
	 * better safe than sorry */
	if (bgp_attr_exists(attr, BGP_ATTR_AS_PATH) &&
	    bgp_attr_munge_as4_attrs(peer, attr, as4_path, as4_aggregator, &as4_aggregator_addr)) {
		bgp_notify_send(connection, BGP_NOTIFY_UPDATE_ERR, BGP_NOTIFY_UPDATE_MAL_ATTR);
		ret = BGP_ATTR_PARSE_ERROR;
		goto done;
	}

	/*
	 * Finally do the checks on the aspath we did not do yet
	 * because we waited for a potentially synthesized aspath.
	 */
	if (bgp_attr_exists(attr, BGP_ATTR_AS_PATH)) {
		ret = bgp_attr_aspath_check(peer, attr);
		if (ret != BGP_ATTR_PARSE_PROCEED)
			goto done;
	}

	ret = BGP_ATTR_PARSE_PROCEED;
done:
	/* On WITHDRAW the parser may have stopped early without
	 * consuming all attribute bytes.  RFC 7606 s.5.1 requires using
	 * Total Attribute Length to locate the NLRI field, so reset the
	 * stream to the known-good post-attribute position here rather
	 * than relying on the caller to do it.
	 */
	if (ret == BGP_ATTR_PARSE_WITHDRAW)
		stream_forward_getp(BGP_INPUT(connection), endp - BGP_INPUT_PNT(connection));

	/*
	 * At this stage, we have done all fiddling with as4, and the
	 * resulting info is in attr->aggregator resp. attr->aspath so
	 * we can chuck as4_aggregator and as4_path altogether in order
	 * to save memory
	 */
	/*
	 * unintern - it is in the hash
	 * The flag that we got this is still there, but that
	 * does not do any trouble
	 */
	aspath_unintern(&as4_path);

	transit = bgp_attr_get_transit(attr);
	aigp_tlvs = bgp_attr_get_aigp_tlvs(attr);
	/* If we received an UPDATE with mandatory attributes, then
	 * the unrecognized transitive optional attribute of that
	 * path MUST be passed. Otherwise, it's an error, and from
	 * security perspective it might be very harmful if we continue
	 * here with the unrecognized attributes.
	 */
	if (ret == BGP_ATTR_PARSE_PROCEED) {
		/* Finally intern unknown attribute. */
		if (transit)
			bgp_attr_set_transit(attr, transit_intern(transit));
		if (aigp_tlvs)
			bgp_attr_set_aigp_tlvs(attr, aigp_tlvs_intern(aigp_tlvs));
		if (attr->encap_subtlvs)
			attr->encap_subtlvs = encap_intern(attr->encap_subtlvs,
							   ENCAP_SUBTLV_TYPE);
#ifdef ENABLE_BGP_VNC
		struct bgp_attr_encap_subtlv *vnc_subtlvs =
			bgp_attr_get_vnc_subtlvs(attr);

		if (vnc_subtlvs)
			bgp_attr_set_vnc_subtlvs(
				attr,
				encap_intern(vnc_subtlvs, VNC_SUBTLV_TYPE));
#endif
	} else {
		if (transit) {
			transit_free(transit);
			bgp_attr_set_transit(attr, NULL);
		}

		if (aigp_tlvs) {
			aigp_tlvs_free(aigp_tlvs);
			bgp_attr_set_aigp_tlvs(attr, NULL);
		}

		bgp_attr_flush_encap(attr);
	};

	/* Sanity checks */
	transit = bgp_attr_get_transit(attr);
	if (transit)
		assert(transit->refcnt > 0);
	if (attr->encap_subtlvs)
		assert(attr->encap_subtlvs->refcnt > 0);
#ifdef ENABLE_BGP_VNC
	struct bgp_attr_encap_subtlv *vnc_subtlvs =
		bgp_attr_get_vnc_subtlvs(attr);

	if (vnc_subtlvs)
		assert(vnc_subtlvs->refcnt > 0);
#endif

	return ret;
}

/*
 * Extract the tunnel type from extended community
 */
void bgp_attr_extcom_tunnel_type(struct attr *attr,
				 bgp_encap_types *tunnel_type)
{
	struct ecommunity *ecom;
	uint32_t i;

	if (!attr)
		return;

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size)
		return;

	for (i = 0; i < ecom->size; i++) {
		if (ecommunity_tunnel_type(ecom, i, tunnel_type))
			return;
	}

	return;
}

/* MP_REACH header, including the selected next hop and the SNPA byte. */
size_t bgp_packet_mpattr_header_size(const struct peer *peer, afi_t afi, safi_t safi,
				     const struct attr *attr)
{
	afi_t nh_afi;
	size_t nh_len = 0;

	if (afi == AFI_IP && (safi == SAFI_UNICAST || safi == SAFI_LABELED_UNICAST ||
			      safi == SAFI_MPLS_VPN || safi == SAFI_MULTICAST))
		nh_afi = peer_cap_enhe(peer, afi, safi) ? AFI_IP6 : AFI_IP;
	else if (safi == SAFI_FLOWSPEC || safi == SAFI_UNREACH)
		nh_afi = afi;
	else if (safi == SAFI_BGP_LS)
		nh_afi = CHECK_FLAG(peer->af_flags[AFI_BGP_LS][SAFI_BGP_LS], PEER_FLAG_BGP_LS_IPV6)
				 ? AFI_IP6
				 : AFI_IP;
	else
		nh_afi = BGP_NEXTHOP_AFI_FROM_NHLEN(attr->mp_nexthop_len);

	if (nh_afi == AFI_IP) {
		if (safi == SAFI_MPLS_VPN)
			nh_len = 12;
		else if (safi != SAFI_UNREACH && (safi != SAFI_FLOWSPEC || attr->mp_nexthop_len))
			nh_len = 4;
	} else if (nh_afi == AFI_IP6) {
		if (safi == SAFI_MPLS_VPN)
			nh_len = attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL ? 48
											    : 24;
		else if (safi == SAFI_UNICAST || safi == SAFI_MULTICAST ||
			 safi == SAFI_LABELED_UNICAST || safi == SAFI_EVPN || safi == SAFI_BGP_LS)
			nh_len = attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ? 32
											   : 16;
		else if (safi == SAFI_ENCAP)
			nh_len = 16;
	}

	return 9 + nh_len;
}

size_t bgp_packet_mpattr_start(struct stream *s, struct peer *peer, afi_t afi,
			       safi_t safi, struct bpacket_attr_vec_arr *vecarr,
			       struct attr *attr)
{
	size_t sizep;
	iana_afi_t pkt_afi = IANA_AFI_IPV4;
	iana_safi_t pkt_safi = IANA_SAFI_UNICAST;
	afi_t nh_afi;

	/* Set extended bit always to encode the attribute length as 2 bytes */
	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTLEN);
	stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
	sizep = stream_get_endp(s);
	stream_putw(s, 0); /* Marker: Attribute length. */


	/* Convert AFI, SAFI to values for packet. */
	bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);

	stream_putw(s, pkt_afi);  /* AFI */
	stream_putc(s, pkt_safi); /* SAFI */

	/* Nexthop AFI */
	if (afi == AFI_IP
	    && (safi == SAFI_UNICAST || safi == SAFI_LABELED_UNICAST
		|| safi == SAFI_MPLS_VPN || safi == SAFI_MULTICAST))
		nh_afi = peer_cap_enhe(peer, afi, safi) ? AFI_IP6 : AFI_IP;
	else if (safi == SAFI_FLOWSPEC || safi == SAFI_UNREACH)
		nh_afi = afi;
	else if (safi == SAFI_BGP_LS)
		nh_afi = CHECK_FLAG(peer->af_flags[AFI_BGP_LS][SAFI_BGP_LS], PEER_FLAG_BGP_LS_IPV6)
				 ? AFI_IP6
				 : AFI_IP;
	else
		nh_afi = BGP_NEXTHOP_AFI_FROM_NHLEN(attr->mp_nexthop_len);

	/* Nexthop */
	bpacket_attr_vec_arr_set_vec(vecarr, BGP_ATTR_VEC_NH, s, attr);
	switch (nh_afi) {
	case AFI_IP:
		switch (safi) {
		case SAFI_UNICAST:
		case SAFI_MULTICAST:
		case SAFI_LABELED_UNICAST:
			stream_putc(s, 4);
			stream_put_ipv4(s, attr->nexthop.s_addr);
			break;
		case SAFI_MPLS_VPN:
			stream_putc(s, 12);
			stream_putl(s, 0); /* RD = 0, per RFC */
			stream_putl(s, 0);
			stream_put(s, &attr->mp_nexthop_global_in, 4);
			break;
		case SAFI_ENCAP:
		case SAFI_EVPN:
			stream_putc(s, 4);
			stream_put(s, &attr->mp_nexthop_global_in, 4);
			break;
		case SAFI_FLOWSPEC:
			if (attr->mp_nexthop_len == 0)
				stream_putc(s, 0); /* no nexthop for flowspec */
			else {
				/*
				 * We only ever emit a 4-byte IPv4 next-hop here,
				 * so the length field MUST be 4 regardless of the
				 * value received on the wire. Echoing a peer's
				 * mp_nexthop_len (which bgp_mp_reach_parse()
				 * accepts as 12/16/24/32/48 without checking the
				 * SAFI) would advertise an MP_REACH whose declared
				 * next-hop length does not match its body, leading
				 * downstream peers to misparse the following NLRI.
				 */
				stream_putc(s, BGP_ATTR_NHLEN_IPV4);
				stream_put_ipv4(s, attr->nexthop.s_addr);
			}
			break;
		case SAFI_BGP_LS:
			stream_putc(s, IPV4_MAX_BYTELEN);
			stream_put_ipv4(s, attr->mp_nexthop_global_in.s_addr);
			break;
		case SAFI_UNREACH:
			stream_putc(s, 0); /* no nexthop for unreachability */
			break;
		case SAFI_UNSPEC:
		case SAFI_MAX:
			assert(!"SAFI's UNSPEC or MAX being specified are a DEV ESCAPE");
			break;
		}
		break;
	case AFI_IP6:
		switch (safi) {
		case SAFI_UNICAST:
		case SAFI_MULTICAST:
		case SAFI_LABELED_UNICAST:
		case SAFI_EVPN: {
			if (attr->mp_nexthop_len ==
			    BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) {
				stream_putc(s,
					    BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL);
				stream_put(s, &attr->mp_nexthop_global,
					   IPV6_MAX_BYTELEN);
				stream_put(s, &attr->mp_nexthop_local,
					   IPV6_MAX_BYTELEN);
			} else {
				stream_putc(s, IPV6_MAX_BYTELEN);
				if (PEER_HAS_LINK_LOCAL_CAPABILITY(peer))
					stream_put(s, &attr->mp_nexthop_local, IPV6_MAX_BYTELEN);
				else
					stream_put(s, &attr->mp_nexthop_global, IPV6_MAX_BYTELEN);
			}
		} break;
		case SAFI_MPLS_VPN: {
			if (attr->mp_nexthop_len ==
			    BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL)
				stream_putc(s, attr->mp_nexthop_len);
			else
				stream_putc(s, BGP_ATTR_NHLEN_VPNV6_GLOBAL);
			stream_putl(s, 0); /* RD = 0, per RFC */
			stream_putl(s, 0);
			stream_put(s, &attr->mp_nexthop_global,
				   IPV6_MAX_BYTELEN);
			if (attr->mp_nexthop_len ==
			    BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) {
				stream_putl(s, 0); /* RD = 0, per RFC */
				stream_putl(s, 0);
				stream_put(s, &attr->mp_nexthop_local,
					   IPV6_MAX_BYTELEN);
			}
		} break;
		case SAFI_ENCAP:
			stream_putc(s, IPV6_MAX_BYTELEN);
			stream_put(s, &attr->mp_nexthop_global,
				   IPV6_MAX_BYTELEN);
			break;
		case SAFI_FLOWSPEC:
			stream_putc(s, 0); /* no nexthop for flowspec */
			break;
		case SAFI_BGP_LS:
			stream_putc(s, attr->mp_nexthop_len);
			stream_put(s, &attr->mp_nexthop_global, IPV6_MAX_BYTELEN);
			if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL)
				stream_put(s, &attr->mp_nexthop_local, IPV6_MAX_BYTELEN);
			break;
		case SAFI_UNREACH:
			stream_putc(s, 0); /* no nexthop for unreachability */
			break;
		case SAFI_UNSPEC:
		case SAFI_MAX:
			assert(!"SAFI's UNSPEC or MAX being specified are a DEV ESCAPE");
			break;
		}
		break;
	case AFI_L2VPN:
		if (safi != SAFI_FLOWSPEC)
			flog_err(
				EC_BGP_ATTR_NH_SEND_LEN,
				"Bad nexthop when sending to %s, AFI %u SAFI %u nhlen %d",
				peer->host, afi, safi, attr->mp_nexthop_len);
		break;
	case AFI_BGP_LS:
	case AFI_UNSPEC:
	case AFI_MAX:
		assert(!"DEV ESCAPE: AFI_BGP_LS, AFI_UNSPEC or AFI_MAX should not be used here");
		break;
	}

	/* SNPA */
	stream_putc(s, 0);
	return sizep;
}

static bool bgp_packet_nhc(struct stream *s, struct peer *peer, afi_t afi, safi_t safi,
			   struct attr *attr, struct bgp_path_info *bpi)
{
	size_t sizep;
	iana_afi_t pkt_afi = IANA_AFI_IPV4;
	iana_safi_t pkt_safi = IANA_SAFI_UNICAST;
	afi_t nh_afi;
	struct bgp_path_info *exists;
	uint16_t total;
	struct bgp_nhc *nhc = bgp_attr_get_nhc(attr);
	const struct prefix *prefix = NULL;

	if (!bpi)
		return true;

	if (bgp_path_info_mpath_count(bpi->net) < 2 && !nhc)
		return true;

	prefix = bgp_dest_get_prefix(bpi->net);

	total = bgp_path_info_mpath_count(bpi->net) * IPV4_MAX_BYTELEN;
	total += IPV4_MAX_BYTELEN; /* Next-hop BGP ID */

	if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_EXTLEN |
				      bgp_attr_partial(attr, BGP_ATTR_NHC)))
		goto overflow;
	if (!bgp_attr_putc(s, BGP_ATTR_NHC))
		goto overflow;
	sizep = stream_get_endp(s);
	if (!bgp_attr_putw(s, 0))
		goto overflow;

	/* Convert AFI, SAFI to values for packet. */
	bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);

	if (!bgp_attr_putw(s, pkt_afi))
		goto overflow;
	if (!bgp_attr_putc(s, pkt_safi))
		goto overflow;

	if (afi == AFI_IP && (safi == SAFI_UNICAST || safi == SAFI_LABELED_UNICAST ||
			      safi == SAFI_MPLS_VPN || safi == SAFI_MULTICAST))
		nh_afi = peer_cap_enhe(peer, afi, safi) ? AFI_IP6 : AFI_IP;
	else if (safi == SAFI_FLOWSPEC)
		nh_afi = afi;
	else
		nh_afi = BGP_NEXTHOP_AFI_FROM_NHLEN(attr->mp_nexthop_len);

	if (nh_afi == AFI_IP) {
		if (!bgp_attr_putc(s, IPV4_MAX_BYTELEN))
			goto overflow;
		if (!bgp_attr_put_ipv4(s, attr->nexthop.s_addr))
			goto overflow;
	} else {
		if (!bgp_attr_putc(s, IPV6_MAX_BYTELEN))
			goto overflow;
		if (!bgp_attr_put(s, &attr->mp_nexthop_global, IPV6_MAX_BYTELEN))
			goto overflow;
	}

	/* Put TLVs */

	/* Begin NNHN TLV */
	/*
	 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	 * |    Characteristic Code = 2    |Characteristic Length(variable)|
	 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	 * |                    Next-hop BGP ID                            |
	 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	 * |               Next-next-hop BGP IDs (variable)                |
	 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	 */
	if (bgp_path_info_mpath_count(bpi->net) > 1) {
		if (bgp_debug_update(peer, NULL, NULL, 1))
			zlog_debug("%pBP: Sending NHC TLV (%d) for %pFX", peer,
				   BGP_ATTR_NHC_TLV_NNHN, prefix);
		if (!bgp_attr_putw(s, BGP_ATTR_NHC_TLV_NNHN))
			goto overflow;
		if (!bgp_attr_putw(s, total))
			goto overflow;
		if (!bgp_attr_put_ipv4(s, bpi->peer->local_id.s_addr))
			goto overflow;
		if (!bgp_attr_put_ipv4(s, bpi->peer->remote_id.s_addr))
			goto overflow;

		for (exists = bgp_path_info_mpath_first(bpi); exists;
		     exists = bgp_path_info_mpath_next(exists)) {
			if (!bgp_attr_put_ipv4(s, exists->peer->remote_id.s_addr))
				goto overflow;
		}
	}
	/* End NNHN TLV */

	/* Other TLVs */
	if (nhc) {
		struct bgp_nhc_tlv *tlv = NULL;

		for (tlv = nhc->tlvs; tlv; tlv = tlv->next) {
			if (bgp_debug_update(peer, NULL, NULL, 1))
				zlog_debug("%pBP: Sending NHC TLV (%u) for %pFX", peer, tlv->code,
					   prefix);
			if (!bgp_attr_putw(s, tlv->code))
				goto overflow;
			if (!bgp_attr_putw(s, tlv->length))
				goto overflow;
			if (!bgp_attr_put(s, tlv->value, tlv->length))
				goto overflow;
		}
	}
	/* Other TLVs */

	if (stream_get_endp(s) - sizep - 2 > UINT16_MAX)
		goto overflow;

	stream_putw_at(s, sizep, (stream_get_endp(s) - sizep) - 2);
	return true;

overflow:
	return false;
}

static bool bgp_packet_ls_attribute(struct stream *s, struct bgp *bgp, struct attr *attr,
				    struct bgp_path_info *bpi)
{
	struct bgp_ls_attr *ls_attr = bgp_attr_get_ls_attr(attr);
	size_t attr_start, len_pos, attr_len;
	int ret = -1;

	if (!ls_attr)
		return true;

	/* Write BGP-LS attribute header (RFC 9552 Section 4) */
	attr_start = stream_get_endp(s);
	if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTLEN))
		goto overflow;
	if (!bgp_attr_putc(s, BGP_ATTR_LINK_STATE))
		goto overflow;
	len_pos = stream_get_endp(s);
	if (!bgp_attr_putw(s, 0))
		goto overflow; /* Placeholder for extended length */

	ret = bgp_ls_encode_attr(s, ls_attr);

	if (ret < 0) {
		/* No attributes or encoding failed - rollback the stream */
		stream_set_endp(s, attr_start);
		return false;
	}

	/* Update the length field */
	attr_len = stream_get_endp(s) - len_pos - 2;
	if (attr_len > UINT16_MAX) {
		stream_set_endp(s, attr_start);
		return false;
	}

	stream_putw_at(s, len_pos, attr_len);
	return true;

overflow:
	return false;
}

void bgp_packet_mpattr_prefix(struct stream *s, afi_t afi, safi_t safi, const struct prefix *p,
			      const struct prefix_rd *prd, mpls_label_t *label, uint8_t num_labels,
			      bool addpath_capable, uint32_t addpath_tx_id, struct attr *attr,
			      struct bgp_ls_nlri *ls_nlri, struct bgp_path_info *path)
{
	switch (safi) {
	case SAFI_UNSPEC:
	case SAFI_MAX:
		assert(!"Dev escape usage of SAFI_UNSPEC or MAX");
		break;
	case SAFI_MPLS_VPN:
		if (addpath_capable)
			stream_putl(s, addpath_tx_id);
		/* Label, RD, Prefix write. */
		stream_putc(s, p->prefixlen + 88);
		stream_put(s, label, BGP_LABEL_BYTES);
		stream_put(s, prd->val, 8);
		stream_put(s, &p->u.prefix, PSIZE(p->prefixlen));
		break;
	case SAFI_EVPN:
		if (afi == AFI_L2VPN)
			/* EVPN prefix - contents depend on type */
			bgp_evpn_encode_prefix(s, p, prd, label, num_labels,
					       attr, addpath_capable,
					       addpath_tx_id);
		else
			assert(!"Add encoding bits here for other AFI's");
		break;
	case SAFI_BGP_LS:
		bgp_ls_encode_nlri(s, ls_nlri);
		break;
	case SAFI_LABELED_UNICAST:
		/* Prefix write with label. */
		bgp_attr_stream_put_labeled_prefix(s, p, label, num_labels, addpath_capable,
						   addpath_tx_id);
		break;
	case SAFI_FLOWSPEC: {
		uint16_t flen = p->u.prefix_flowspec.prefixlen;

		if (flen >= FLOWSPEC_NLRI_SIZELIMIT)
			stream_putw(s, 0xf000 | flen);
		else
			stream_putc(s, flen);
		stream_put(s, (const void *)p->u.prefix_flowspec.ptr, flen);
		break;
	}
	case SAFI_UNREACH: {
		size_t unreach_nlri_len_pos;
		size_t unreach_nlri_body_start;
		size_t unreach_nlri_len;

		/* Unreachability NLRI encoding with TLVs from path->extra */
		if (addpath_capable)
			stream_putl(s, addpath_tx_id);

		/*
		 * Length-prefixed NLRI envelope (draft -06): reserve a
		 * 2-octet NLRI Length, then backfill it once the prefix and
		 * Reporter TLV(s) have been written. It counts every octet
		 * after itself but not the AddPath Path Identifier above.
		 */
		unreach_nlri_len_pos = stream_get_endp(s);
		stream_putw(s, 0);
		unreach_nlri_body_start = stream_get_endp(s);

		stream_putc(s, p->prefixlen);
		if (PSIZE(p->prefixlen) > 0)
			stream_put(s, &p->u.prefix, PSIZE(p->prefixlen));

		/* Encode TLVs from path->extra->unreach (NLRI data, not attributes) */
		if (path && path->extra && path->extra->unreach) {
			struct bgp_unreach_nlri nlri;
			struct bgp_path_info_extra_unreach *unreach = path->extra->unreach;

			/* Build NLRI structure from path extra data */
			memset(&nlri, 0, sizeof(nlri));
			nlri.timestamp = unreach->timestamp;
			nlri.has_timestamp = unreach->has_timestamp;
			nlri.reason_code = unreach->reason_code;
			nlri.has_reason_code = unreach->has_reason_code;
			nlri.reporter = unreach->reporter;
			nlri.has_reporter = unreach->has_reporter;
			nlri.reporter_as = unreach->reporter_as;
			nlri.has_reporter_as = unreach->has_reporter_as;

			/* Encode TLVs as part of NLRI (not as BGP attributes).
			 * The size was reserved by bgp_packet_mpattr_prefix_size()
			 * so this should not fail; log if it ever does rather than
			 * silently emitting a prefix with no Reporter TLV.
			 */
			if (bgp_unreach_tlv_encode(s, &nlri) < 0)
				zlog_warn("[UNREACH] UNREACH ENCODE: insufficient stream space for Reporter TLV, prefix=%pFX",
					  p);
		} else if (path == NULL) {
			/* path=NULL indicates this is a withdrawal - TLVs are not
			 * included in withdrawals per protocol spec, this is expected.
			 */
			if (BGP_DEBUG(update, UPDATE_OUT))
				zlog_debug("[UNREACH] UNREACH ENCODE: withdrawal for prefix=%pFX (no TLVs)",
					   p);
		} else if (!path->extra) {
			/* path exists but no extra data - this is unexpected for updates */
			zlog_warn("[UNREACH] UNREACH ENCODE: path->extra=NULL for prefix=%pFX",
				  p);
		} else if (!path->extra->unreach) {
			/* path exists but no unreach data - this is unexpected for updates */
			zlog_warn("[UNREACH] UNREACH ENCODE: path->extra->unreach=NULL for prefix=%pFX",
				  p);
		}

		/* Backfill the NLRI Length over prefix + Reporter TLV(s). */
		unreach_nlri_len = stream_get_endp(s) - unreach_nlri_body_start;
		stream_putw_at(s, unreach_nlri_len_pos, (uint16_t)unreach_nlri_len);
		break;
	}
	case SAFI_UNICAST:
	case SAFI_MULTICAST:
		bgp_attr_stream_put_prefix_addpath(s, p, addpath_capable, addpath_tx_id);
		break;
	case SAFI_ENCAP:
		assert(!"Please add proper encoding of SAFI_ENCAP");
		break;
	}
}

size_t bgp_packet_mpattr_prefix_size(afi_t afi, safi_t safi,
				     const struct prefix *p)
{
	int size = PSIZE(p->prefixlen);

	switch (safi) {
	case SAFI_UNSPEC:
	case SAFI_MAX:
		assert(!"Attempting to figure size for a SAFI_UNSPEC/SAFI_MAX this is a DEV ESCAPE");
		break;
	case SAFI_UNICAST:
	case SAFI_MULTICAST:
		break;
	case SAFI_MPLS_VPN:
		/* The label and RD occupy 88 bits on the wire. */
		size += BGP_LABEL_BYTES + 8;
		break;
	case SAFI_ENCAP:
		/* This has to be wrong, but I don't know what to put here */
		assert(!"Do we try to use this?");
		break;
	case SAFI_LABELED_UNICAST:
		/* 32 is absolute maximum BGP-LU allows for prefix + labels */
		size = 32;
		break;
	case SAFI_EVPN:
		/*
		 * TODO: Maximum possible for type-2, type-3 and type-5
		 */
		if (afi == AFI_L2VPN)
			size += 232;
		else
			assert(!"Attempting to figure size for SAFI_EVPN and !AFI_L2VPN and FRR will not have the proper values");
		break;
	case SAFI_FLOWSPEC:
		size = ((struct prefix_fs *)p)->prefix.prefixlen;
		/*
		 * Account for the extended length octet used when the NLRI
		 * length is encoded as 2 bytes (see bgp_packet_mpattr_prefix).
		 * The caller adds BGP_NLRI_LENGTH for the first length octet.
		 */
		if (size >= FLOWSPEC_NLRI_SIZELIMIT)
			size += 1;
		break;
	case SAFI_BGP_LS:
		/*
		 * Only the prefix is passed in here, not the bgp_ls_nlri, so
		 * the exact encoded length - which depends on the optional
		 * TLVs present - cannot be computed. Reserve an upper bound
		 * for the largest NLRI type instead.
		 */
		size = BGP_LS_NLRI_MAX_SIZE;
		break;
	case SAFI_UNREACH:
		/*
		 * SAFI_UNREACH packet space upper bound per
		 * draft-tantsura-idr-unreachability-safi (Sections 3.4-3.5):
		 *
		 *   Reporter TLV (Type 1, MANDATORY)
		 *     header (Type 1B + Length 2B)             :  3 bytes
		 *     Reporter Identifier                       :  4 bytes
		 *     Reporter AS Number                        :  4 bytes
		 *     ---------------------------------------------
		 *     mandatory subtotal                        : 11 bytes
		 *   Sub-TLV Type 1 - Reason Code (optional)
		 *     header (3) + value (2)                    :  5 bytes
		 *   Sub-TLV Type 2 - Timestamp (optional)
		 *     header (3) + value (8)                    : 11 bytes
		 *   ---------------------------------------------------
		 *   Maximum Reporter TLV footprint              : 27 bytes
		 *
		 * Earlier revisions used 23 bytes here, which omitted the
		 * 4-byte Reporter AS Number and could under-estimate the
		 * stream space needed by bgp_unreach_tlv_encode().
		 *
		 * BGP_UNREACH_NLRI_LEN_SIZE accounts for the 2-octet
		 * length-prefixed NLRI envelope (draft -06) written before
		 * the prefix.
		 */
		size += BGP_UNREACH_NLRI_LEN_SIZE + 27;
		break;
	}

	return size;
}

/*
 * Encodes the tunnel encapsulation attribute,
 * and with ENABLE_BGP_VNC the VNC attribute which uses
 * almost the same TLV format
 */
static bool bgp_packet_mpattr_tea(struct bgp *bgp, struct peer *peer, struct stream *s,
				  struct attr *attr, uint8_t attrtype)
{
	size_t attrlenfield = 0;
	unsigned int attrhdrlen = 0;
	struct bgp_attr_encap_subtlv *subtlvs;
	struct bgp_attr_encap_subtlv *st;
	const char *attrname;

	if (!attr || (attrtype == BGP_ATTR_ENCAP
		      && (!attr->encap_tunneltype
			  || attr->encap_tunneltype == BGP_ENCAP_TYPE_MPLS)))
		return true;

	switch (attrtype) {
	case BGP_ATTR_ENCAP:
		attrname = "Tunnel Encap";
		subtlvs = attr->encap_subtlvs;
		if (subtlvs == NULL) /* nothing to do */
			return true;
		/*
		 * The tunnel encap attr has an "outer" tlv.
		 * T = tunneltype,
		 * L = total length of subtlvs,
		 * V = concatenated subtlvs.
		 */
		attrlenfield = 2 + 2; /* T + L */
		attrhdrlen = 1 + 1;   /* subTLV T + L */
		break;

#ifdef ENABLE_BGP_VNC_ATTR
	case BGP_ATTR_VNC:
		attrname = "VNC";
		subtlvs = bgp_attr_get_vnc_subtlvs(attr);
		if (subtlvs == NULL) /* nothing to do */
			return true;
		attrlenfield = 0;   /* no outer T + L */
		attrhdrlen = 2 + 2; /* subTLV T + L */
		break;
#endif

	default:
		assert(0);
	}

	/* compute attr length */
	for (st = subtlvs; st; st = st->next) {
		attrlenfield += (attrhdrlen + st->length);
	}

	if (attrlenfield > 0xffff) {
		zlog_info("%s attribute is too long (length=%zu), can't send it", attrname,
			  attrlenfield);
		return false;
	}

	if (attrlenfield > 0xff) {
		/* 2-octet length field */
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_OPTIONAL |
					      BGP_ATTR_FLAG_EXTLEN |
					      bgp_attr_partial(attr, attrtype)))
			goto overflow;
		if (!bgp_attr_putc(s, attrtype))
			goto overflow;
		if (!bgp_attr_putw(s, CHECK_FLAG(attrlenfield, 0xffff)))
			goto overflow;
	} else {
		/* 1-octet length field */
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_OPTIONAL |
					      bgp_attr_partial(attr, attrtype)))
			goto overflow;
		if (!bgp_attr_putc(s, attrtype))
			goto overflow;
		if (!bgp_attr_putc(s, CHECK_FLAG(attrlenfield, 0xff)))
			goto overflow;
	}

	if (attrtype == BGP_ATTR_ENCAP) {
		/* write outer T+L */
		if (!bgp_attr_putw(s, attr->encap_tunneltype))
			goto overflow;
		if (!bgp_attr_putw(s, attrlenfield - 4))
			goto overflow;
	}

	/* write each sub-tlv */
	for (st = subtlvs; st; st = st->next) {
		if (attrtype == BGP_ATTR_ENCAP) {
			if (!bgp_attr_putc(s, st->type))
				goto overflow;
			if (!bgp_attr_putc(s, st->length))
				goto overflow;
#ifdef ENABLE_BGP_VNC
		} else {
			if (!bgp_attr_putw(s, st->type))
				goto overflow;
			if (!bgp_attr_putw(s, st->length))
				goto overflow;
#endif
		}
		if (!bgp_attr_put(s, st->value, st->length))
			goto overflow;
	}
	return true;

overflow:
	return false;
}

void bgp_packet_mpattr_end(struct stream *s, size_t sizep)
{
	/* Set MP attribute length. Don't count the (2) bytes used to encode
	   the attr length */
	stream_putw_at(s, sizep, (stream_get_endp(s) - sizep) - 2);
}

static bool bgp_append_local_as(struct peer *peer, afi_t afi, safi_t safi)
{
	if (!BGP_AS_IS_PRIVATE(peer->local_as)
	    || (BGP_AS_IS_PRIVATE(peer->local_as)
		&& !CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_REMOVE_PRIVATE_AS)
		&& !CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_REMOVE_PRIVATE_AS_ALL)
		&& !CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_REMOVE_PRIVATE_AS_REPLACE)
		&& !CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_REMOVE_PRIVATE_AS_ALL_REPLACE)))
		return true;
	return false;
}

/*
 * Prepend the local-as, if appropriate, to the outbound as-path in
 * the adj_out attribute.
 */
void bgp_peer_prepend_local_as(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr)
{
	struct aspath *aspath;
	struct bgp *bgp = peer->bgp;

	/* If remote-peer is EBGP */
	if (peer->sort == BGP_PEER_EBGP &&
	    (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_AS_PATH_UNCHANGED) ||
	     attr->aspath->segments == NULL) &&
	    (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_RSERVER_CLIENT))) {
		aspath = aspath_dup(attr->aspath);

		/* Even though we may not be configured for confederations we may
		 * have RXed an AS_PATH with AS_CONFED_SEQUENCE or AS_CONFED_SET.
		 */
		aspath = aspath_delete_confed_seq(aspath);

		if (CHECK_FLAG(bgp->config, BGP_CONFIG_CONFEDERATION)) {
			/* A confed member, so we need to do the
			 * AS_CONFED_SEQUENCE thing if it's outside a common
			 * administration.
			 * Configured confederation peers MUST be validated
			 * under BGP_PEER_CONFED, but if we have configured
			 * remote-as as AS_EXTERNAL, we need to check again
			 * if the peer belongs to us.
			 */
			if (bgp_confederation_peers_check(bgp, peer->as)) {
				aspath = aspath_add_confed_seq(aspath, peer->local_as);
			} else {
				/* Stuff our path CONFED_ID on the front */
				aspath = aspath_add_seq(aspath, bgp->confed_id);
			}
		} else {
			if (peer->change_local_as) {
				/* If replace-as is specified, we only use the
				 * change_local_as when advertising routes.
				 */
				if (!CHECK_FLAG(peer->flags, PEER_FLAG_LOCAL_AS_REPLACE_AS))
					if (bgp_append_local_as(peer, afi, safi))
						aspath = aspath_add_seq(aspath, peer->local_as);
				aspath = aspath_add_seq(aspath, peer->change_local_as);
			} else {
				aspath = aspath_add_seq(aspath, peer->local_as);
			}
		}
	} else if (peer->sort == BGP_PEER_CONFED) {
		/* A confed member, so we need to do the AS_CONFED_SEQUENCE */
		aspath = aspath_dup(attr->aspath);
		aspath = aspath_add_confed_seq(aspath, peer->local_as);
	} else
		aspath = attr->aspath;

	if (aspath != attr->aspath) {
		/* Free old aspath if not interned (refcnt==0) */
		if (attr->aspath && attr->aspath->refcnt == 0)
			aspath_free(attr->aspath);
		attr->aspath = aspath;
	}
}

static bool bgp_packet_ecommunity_attribute(struct stream *s, struct peer *peer, struct attr *attr,
					    struct ecommunity *ecomm, int attribute)
{
	uint8_t partial = bgp_attr_partial(attr, attribute);

	if (!ecomm || !ecomm->size)
		return true;

	if (ecomm->unit_size && (size_t)ecomm->size > UINT16_MAX / ecomm->unit_size)
		return false;

	if (ecomm->size * ecomm->unit_size > 255) {
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
					      BGP_ATTR_FLAG_EXTLEN | partial))
			goto overflow;
		if (!bgp_attr_putc(s, attribute))
			goto overflow;
		if (!bgp_attr_putw(s, ecomm->size * ecomm->unit_size))
			goto overflow;
	} else {
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS | partial))
			goto overflow;
		if (!bgp_attr_putc(s, attribute))
			goto overflow;
		if (!bgp_attr_putc(s, ecomm->size * ecomm->unit_size))
			goto overflow;
	}

	if (!bgp_attr_put(s, ecomm->val, ecomm->size * ecomm->unit_size))
		goto overflow;
	return true;

overflow:
	return false;
}

static bool bgp_packet_srv6_service_attribute(struct stream *s,
					      struct bgp_attr_srv6_service *srv6_service,
					      uint8_t type, uint8_t tlv_len, uint8_t subtlv_len)
{
	if (!bgp_attr_putc(s, type))
		goto overflow;
	if (!bgp_attr_putw(s, tlv_len))
		goto overflow;
	if (!bgp_attr_putc(s, 0))
		goto overflow; /* reserved */
	if (!bgp_attr_putc(s, BGP_PREFIX_SID_SRV6_SERVICE_SID_INFO))
		goto overflow;
	if (!bgp_attr_putw(s, subtlv_len))
		goto overflow;
	if (!bgp_attr_putc(s, 0))
		goto overflow; /* reserved */
	if (!bgp_attr_put(s, &srv6_service->sid, sizeof(srv6_service->sid)))
		goto overflow; /* sid */
	if (!bgp_attr_putc(s, 0))
		goto overflow; /* sid_flags */
	if (!bgp_attr_putw(s, srv6_service->endpoint_behavior))
		goto overflow; /* endpoint */
	if (!bgp_attr_putc(s, 0))
		goto overflow; /* reserved */
	if (!bgp_attr_putc(s, BGP_PREFIX_SID_SRV6_SERVICE_SID_STRUCTURE))
		goto overflow;
	if (!bgp_attr_putw(s, BGP_PREFIX_SID_SRV6_SERVICE_SID_STRUCTURE_LENGTH))
		goto overflow;
	if (!bgp_attr_putc(s, srv6_service->loc_block_len))
		goto overflow;
	if (!bgp_attr_putc(s, srv6_service->loc_node_len))
		goto overflow;
	if (!bgp_attr_putc(s, srv6_service->func_len))
		goto overflow;
	if (!bgp_attr_putc(s, srv6_service->arg_len))
		goto overflow;
	if (!bgp_attr_putc(s, srv6_service->transposition_len))
		goto overflow;
	if (!bgp_attr_putc(s, srv6_service->transposition_offset))
		goto overflow;
	return true;

overflow:
	return false;
}

/* Make attribute packet. */
bool bgp_packet_attribute(struct bgp *bgp, struct peer *peer, struct stream *s, struct attr *attr,
			  struct bpacket_attr_vec_arr *vecarr, const struct prefix *p, afi_t afi,
			  safi_t safi, struct peer *from, struct prefix_rd *prd,
			  mpls_label_t *label, uint8_t num_labels,
			  struct bgp_attr_srv6_service *srv6_unicast, bool addpath_capable,
			  uint32_t addpath_tx_id, struct bgp_path_info *bpi,
			  struct bgp_ls_nlri *ls_nlri, bool for_bmp, size_t *encoded_len)
{
	size_t cp;
	size_t aspath_sizep;
	struct aspath *aspath = NULL;
	int send_as4_path = 0;
	int send_as4_aggregator = 0;
	/*
	 * For BMP Route Monitoring always encode ASNs as 32-bit. BMP is an
	 * observability channel, not a BGP session; the peer's AS4 capability
	 * state is irrelevant and may be stale across peer/VRF flaps, which
	 * would produce 16-bit AS_PATH segments that modern BMP collectors
	 * (always 32-bit) can't parse. As a side effect this also suppresses
	 * the AS4_PATH backward-compat attribute (send_as4_path is only set
	 * when use32bit is false), which BMP collectors don't need anyway.
	 */
	bool use32bit = for_bmp || (CHECK_FLAG(peer->cap, PEER_CAP_AS4_RCV) &&
				    CHECK_FLAG(peer->cap, PEER_CAP_AS4_ADV));

	if (!bgp)
		bgp = peer->bgp;

	/* Remember current pointer. */
	cp = stream_get_endp(s);
	*encoded_len = 0;

	if (p
	    && !((afi == AFI_IP && safi == SAFI_UNICAST)
		 && !peer_cap_enhe(peer, afi, safi))) {
		size_t mpattrlen_pos = 0;

		if (STREAM_WRITEABLE(s) < bgp_packet_mpattr_header_size(peer, afi, safi, attr) +
						  BGP_NLRI_LENGTH +
						  (addpath_capable ? BGP_ADDPATH_ID_LEN : 0) +
						  bgp_packet_mpattr_prefix_size(afi, safi, p))
			goto overflow;

		mpattrlen_pos = bgp_packet_mpattr_start(s, peer, afi, safi,
							vecarr, attr);
		bgp_packet_mpattr_prefix(s, afi, safi, p, prd, label, num_labels, addpath_capable,
					 addpath_tx_id, attr, ls_nlri, bpi);
		bgp_packet_mpattr_end(s, mpattrlen_pos);
	}

	(void)peer_sort(peer);

	/* Origin attribute. */
	if (!bgp_attr_putc(s, BGP_ATTR_FLAG_TRANS))
		goto overflow;
	if (!bgp_attr_putc(s, BGP_ATTR_ORIGIN))
		goto overflow;
	if (!bgp_attr_putc(s, 1))
		goto overflow;
	if (!bgp_attr_putc(s, attr->origin))
		goto overflow;

	/*
	 * AS path attribute.
	 *
	 * Callers must supply the final outbound AS_PATH in attr->aspath.
	 * The peer-specific transformations (local-AS prepend for eBGP,
	 * confed-seq, change-local-as) are applied earlier by the caller
	 * via bgp_peer_prepend_local_as() before invoking this function.
	 *
	 * For BMP, bmp_update() feeds receive-side attributes (adjin->attr
	 * or bpi->attr) which have not been through outbound transformations,
	 * and that is correct for Adj-RIB-In and Loc-RIB monitoring.
	 *
	 * If RFC 8671 Adj-RIB-Out monitoring is added, post-policy
	 * Adj-RIB-Out MUST be encoded "as actually transmitted to the peer"
	 * (RFC 8671 S5.1) - that caller must prepare the path beforehand.
	 */
	aspath = attr->aspath;

	/* If peer is not AS4 capable, then:
	 * - send the created AS_PATH out as AS4_PATH (optional, transitive),
	 *   but ensure that no AS_CONFED_SEQUENCE and AS_CONFED_SET path
	 * segment
	 *   types are in it (i.e. exclude them if they are there)
	 *   AND do this only if there is at least one asnum > 65535 in the
	 * path!
	 * - send an AS_PATH out, but put 16Bit ASnums in it, not 32bit, and
	 * change
	 *   all ASnums > 65535 to BGP_AS_TRANS
	 */

	if (!bgp_attr_putc(s, BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_EXTLEN))
		goto overflow;
	if (!bgp_attr_putc(s, BGP_ATTR_AS_PATH))
		goto overflow;
	aspath_sizep = stream_get_endp(s);
	if (!bgp_attr_putw(s, 0))
		goto overflow;
	if (aspath_put_size(aspath, use32bit) > UINT16_MAX ||
	    aspath_put_size(aspath, use32bit) > STREAM_WRITEABLE(s))
		goto overflow;
	stream_putw_at(s, aspath_sizep, aspath_put(s, aspath, use32bit));

	/* OLD session may need NEW_AS_PATH sent, if there are 4-byte ASNs
	 * in the path
	 */
	if (!use32bit && aspath_has_as4(aspath))
		send_as4_path =
			1; /* we'll do this later, at the correct place */

	/* Nexthop attribute. */
	if (afi == AFI_IP && safi == SAFI_UNICAST
	    && !peer_cap_enhe(peer, afi, safi)) {
		afi_t nh_afi = BGP_NEXTHOP_AFI_FROM_NHLEN(attr->mp_nexthop_len);

		if (bgp_attr_exists(attr, BGP_ATTR_NEXT_HOP)) {
			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_TRANS))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_NEXT_HOP))
				goto overflow;
			bpacket_attr_vec_arr_set_vec(vecarr, BGP_ATTR_VEC_NH, s,
						     attr);
			if (!bgp_attr_putc(s, 4))
				goto overflow;
			if (!bgp_attr_put_ipv4(s, attr->nexthop.s_addr))
				goto overflow;
		} else if (peer_cap_enhe(from, afi, safi) || (nh_afi == AFI_IP6)) {
			/*
			 * Likely this is the case when an IPv4 prefix was
			 * received with Extended Next-hop capability in this
			 * or another vrf and is now being advertised to
			 * non-ENHE peers. Since peer_cap_enhe only checks
			 * peers in this vrf, also check the nh_afi to catch
			 * the case where the originator was in another vrf.
			 * Setting the mandatory (ipv4) next-hop attribute here
			 * to enable implicit next-hop self with correct A-F
			 * (ipv4 address family).
			 */
			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_TRANS))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_NEXT_HOP))
				goto overflow;
			bpacket_attr_vec_arr_set_vec(vecarr, BGP_ATTR_VEC_NH, s,
						     NULL);
			if (!bgp_attr_putc(s, 4))
				goto overflow;
			if (!bgp_attr_put_ipv4(s, 0))
				goto overflow;
		} else if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4) {
			/*
			 * The path carries a valid IPv4 next hop that arrived
			 * in an MP_REACH_NLRI rather than the legacy NEXT_HOP
			 * attribute, for example a route reflected from an
			 * ipv4 labeled-unicast peer to an ipv4 unicast-only
			 * client. NEXT_HOP is mandatory for a unicast NLRI, so
			 * emit it from the stored next hop instead of dropping
			 * the attribute and producing a malformed UPDATE.
			 */
			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_TRANS))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_NEXT_HOP))
				goto overflow;
			bpacket_attr_vec_arr_set_vec(vecarr, BGP_ATTR_VEC_NH, s,
						     attr);
			if (!bgp_attr_putc(s, 4))
				goto overflow;
			if (!bgp_attr_put_ipv4(s, attr->mp_nexthop_global_in.s_addr))
				goto overflow;
		}
	}

	/* MED attribute. */
	if (bgp_attr_exists(attr, BGP_ATTR_MULTI_EXIT_DISC)) {
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL))
			goto overflow;
		if (!bgp_attr_putc(s, BGP_ATTR_MULTI_EXIT_DISC))
			goto overflow;
		if (!bgp_attr_putc(s, 4))
			goto overflow;
		if (!bgp_attr_putl(s, attr->med))
			goto overflow;
	}

	/* Local preference. */
	if (peer->sort == BGP_PEER_IBGP || peer->sort == BGP_PEER_CONFED ||
	    peer->sub_sort == BGP_PEER_EBGP_OAD) {
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_TRANS))
			goto overflow;
		if (!bgp_attr_putc(s, BGP_ATTR_LOCAL_PREF))
			goto overflow;
		if (!bgp_attr_putc(s, 4))
			goto overflow;
		if (!bgp_attr_putl(s, attr->local_pref))
			goto overflow;
	}

	/* Atomic aggregate. */
	if (bgp_attr_exists(attr, BGP_ATTR_ATOMIC_AGGREGATE)) {
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_TRANS))
			goto overflow;
		if (!bgp_attr_putc(s, BGP_ATTR_ATOMIC_AGGREGATE))
			goto overflow;
		if (!bgp_attr_putc(s, 0))
			goto overflow;
	}

	/* Aggregator. */
	if (bgp_attr_exists(attr, BGP_ATTR_AGGREGATOR)) {
		/* Common to BGP_ATTR_AGGREGATOR, regardless of ASN size */
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
					      bgp_attr_partial(attr, BGP_ATTR_AGGREGATOR)))
			goto overflow;
		if (!bgp_attr_putc(s, BGP_ATTR_AGGREGATOR))
			goto overflow;

		if (use32bit) {
			/* AS4 capable peer */
			if (!bgp_attr_putc(s, 8))
				goto overflow;
			if (!bgp_attr_putl(s, attr->aggregator_as))
				goto overflow;
		} else {
			/* 2-byte AS peer */
			if (!bgp_attr_putc(s, 6))
				goto overflow;

			/* Is ASN representable in 2-bytes? Or must AS_TRANS be
			 * used? */
			if (attr->aggregator_as > UINT16_MAX) {
				if (!bgp_attr_putw(s, BGP_AS_TRANS))
					goto overflow;

				/* we have to send AS4_AGGREGATOR, too.
				 * we'll do that later in order to send
				 * attributes in ascending
				 * order.
				 */
				send_as4_aggregator = 1;
			} else {
				if (!bgp_attr_putw(s, (uint16_t)attr->aggregator_as))
					goto overflow;
			}
		}
		if (!bgp_attr_put_ipv4(s, attr->aggregator_addr.s_addr))
			goto overflow;
	}

	/* Community attribute. */
	if (bgp_attr_exists(attr, BGP_ATTR_COMMUNITIES)) {
		struct community *comm = NULL;

		comm = bgp_attr_get_community(attr);
		if ((size_t)comm->size > UINT16_MAX / 4)
			goto overflow;
		if (comm->size * 4 > 255) {
			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
						      BGP_ATTR_FLAG_EXTLEN |
						      bgp_attr_partial(attr, BGP_ATTR_COMMUNITIES)))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_COMMUNITIES))
				goto overflow;
			if (!bgp_attr_putw(s, comm->size * 4))
				goto overflow;
		} else {
			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
						      bgp_attr_partial(attr, BGP_ATTR_COMMUNITIES)))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_COMMUNITIES))
				goto overflow;
			if (!bgp_attr_putc(s, comm->size * 4))
				goto overflow;
		}
		if (!bgp_attr_put(s, comm->val, comm->size * 4))
			goto overflow;
	}

	/*
	 * Large Community attribute.
	 */
	if (bgp_attr_exists(attr, BGP_ATTR_LARGE_COMMUNITIES)) {
		if (lcom_length(bgp_attr_get_lcommunity(attr)) > UINT16_MAX)
			goto overflow;
		if (lcom_length(bgp_attr_get_lcommunity(attr)) > 255) {
			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
						      BGP_ATTR_FLAG_EXTLEN |
						      bgp_attr_partial(attr,
								       BGP_ATTR_LARGE_COMMUNITIES)))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_LARGE_COMMUNITIES))
				goto overflow;
			if (!bgp_attr_putw(s, lcom_length(bgp_attr_get_lcommunity(attr))))
				goto overflow;
		} else {
			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
						      bgp_attr_partial(attr,
								       BGP_ATTR_LARGE_COMMUNITIES)))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_LARGE_COMMUNITIES))
				goto overflow;
			if (!bgp_attr_putc(s, lcom_length(bgp_attr_get_lcommunity(attr))))
				goto overflow;
		}
		if (!bgp_attr_put(s, bgp_attr_get_lcommunity(attr)->val,
				  lcom_length(bgp_attr_get_lcommunity(attr))))
			goto overflow;
	}

	/* Originator ID. */
	if (bgp_attr_exists(attr, BGP_ATTR_ORIGINATOR_ID)) {
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL))
			goto overflow;
		if (!bgp_attr_putc(s, BGP_ATTR_ORIGINATOR_ID))
			goto overflow;
		if (!bgp_attr_putc(s, 4))
			goto overflow;
		if (!bgp_attr_put_in_addr(s, &attr->originator_id))
			goto overflow;
	}

	/* Cluster list. */
	if (bgp_attr_exists(attr, BGP_ATTR_CLUSTER_LIST)) {
		struct cluster_list *cluster = bgp_attr_get_cluster(attr);

		if (cluster->length > 255) {
			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTLEN))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_CLUSTER_LIST))
				goto overflow;
			if (!bgp_attr_putw(s, cluster->length))
				goto overflow;
		} else {
			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_CLUSTER_LIST))
				goto overflow;
			if (!bgp_attr_putc(s, cluster->length))
				goto overflow;
		}
		if (!bgp_attr_put(s, cluster->list, cluster->length))
			goto overflow;
	}

	/* Extended IPv6/Communities attributes. */
	if (bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES)) {
		struct ecommunity *ecomm = bgp_attr_get_ecommunity(attr);

		if (!bgp_packet_ecommunity_attribute(s, peer, attr, ecomm,
						     BGP_ATTR_EXT_COMMUNITIES))
			goto overflow;
	}

	if (bgp_attr_exists(attr, BGP_ATTR_IPV6_EXT_COMMUNITIES)) {
		struct ecommunity *ecomm = bgp_attr_get_ipv6_ecommunity(attr);

		if (!bgp_packet_ecommunity_attribute(s, peer, attr, ecomm,
						     BGP_ATTR_IPV6_EXT_COMMUNITIES))
			goto overflow;
	}

	/* Label index attribute. */
	if (safi == SAFI_LABELED_UNICAST) {
		if (bgp_attr_exists(attr, BGP_ATTR_PREFIX_SID)) {
			uint32_t label_index;

			label_index = attr->label_index;

			if (label_index != BGP_INVALID_LABEL_INDEX) {
				if (!bgp_attr_putc(s,
						   BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
							   bgp_attr_partial(attr,
									    BGP_ATTR_PREFIX_SID)))
					goto overflow;
				if (!bgp_attr_putc(s, BGP_ATTR_PREFIX_SID))
					goto overflow;
				if (!bgp_attr_putc(s, 10))
					goto overflow;
				if (!bgp_attr_putc(s, BGP_PREFIX_SID_LABEL_INDEX))
					goto overflow;
				if (!bgp_attr_putw(s, BGP_PREFIX_SID_LABEL_INDEX_LENGTH))
					goto overflow;
				if (!bgp_attr_putc(s, 0))
					goto overflow; // reserved
				if (!bgp_attr_putw(s, 0))
					goto overflow; // flags
				if (!bgp_attr_putl(s, label_index))
					goto overflow;
			}
		}
	}

	/* SRv6 Service Information Attribute. */
	if ((afi == AFI_IP || afi == AFI_IP6 || afi == AFI_L2VPN)) {
		struct bgp_attr_srv6_service *srv6_l3service = NULL;
		struct bgp_attr_srv6_service *srv6_l2service = NULL;

		if ((safi == SAFI_MPLS_VPN || safi == SAFI_EVPN) &&
		    bgp_attr_get_srv6_l3service(attr))
			srv6_l3service = bgp_attr_get_srv6_l3service(attr);
		else if (peer_af_flag_check(peer, afi, safi,
					    PEER_FLAG_CONFIG_ENCAPSULATION_SRV6_RELAX) ||
			 peer_af_flag_check(peer, afi, safi, PEER_FLAG_CONFIG_ENCAPSULATION_SRV6)) {
			if (bgp_attr_get_srv6_l3service(attr))
				srv6_l3service = bgp_attr_get_srv6_l3service(attr);
			else
				srv6_l3service = srv6_unicast;
		}

		if (safi == SAFI_EVPN ||
		    peer_af_flag_check(peer, afi, safi, PEER_FLAG_CONFIG_ENCAPSULATION_SRV6_RELAX) ||
		    peer_af_flag_check(peer, afi, safi, PEER_FLAG_CONFIG_ENCAPSULATION_SRV6))
			srv6_l2service = bgp_attr_get_srv6_l2service(attr);

		if (srv6_l2service || srv6_l3service) {
			uint8_t subtlv_len = BGP_PREFIX_SID_SRV6_SERVICE_SID_STRUCTURE_LENGTH +
					     BGP_ATTR_MIN_LEN +
					     BGP_PREFIX_SID_SRV6_SERVICE_SID_INFO_LENGTH;
			uint8_t tlv_len = subtlv_len + BGP_ATTR_MIN_LEN + 1;
			uint8_t nb_srv6_service = !!srv6_l2service + !!srv6_l3service;
			uint8_t attr_len = (tlv_len + BGP_ATTR_MIN_LEN) * nb_srv6_service;
			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
						      bgp_attr_partial(attr, BGP_ATTR_PREFIX_SID)))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_PREFIX_SID))
				goto overflow;
			if (!bgp_attr_putc(s, attr_len))
				goto overflow;

			if (srv6_l2service &&
			    !bgp_packet_srv6_service_attribute(s, srv6_l2service,
							       BGP_PREFIX_SID_SRV6_L2_SERVICE,
							       tlv_len, subtlv_len))
				goto overflow;
			if (srv6_l3service &&
			    !bgp_packet_srv6_service_attribute(s, srv6_l3service,
							       BGP_PREFIX_SID_SRV6_L3_SERVICE,
							       tlv_len, subtlv_len))
				goto overflow;
		} else if (bgp_attr_get_srv6_vpn(attr)) {
			struct bgp_attr_srv6_vpn *vpn = bgp_attr_get_srv6_vpn(attr);

			if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
						      bgp_attr_partial(attr, BGP_ATTR_PREFIX_SID)))
				goto overflow;
			if (!bgp_attr_putc(s, BGP_ATTR_PREFIX_SID))
				goto overflow;
			if (!bgp_attr_putc(s, 22))
				goto overflow; /* tlv len */
			if (!bgp_attr_putc(s, BGP_PREFIX_SID_VPN_SID))
				goto overflow;
			if (!bgp_attr_putw(s, 0x13))
				goto overflow; /* tlv len */
			if (!bgp_attr_putc(s, 0x00))
				goto overflow; /* reserved */
			if (!bgp_attr_putc(s, 0x01))
				goto overflow; /* sid_type */
			if (!bgp_attr_putc(s, 0x00))
				goto overflow; /* sif_flags */
			if (!bgp_attr_put(s, &vpn->sid, sizeof(vpn->sid)))
				goto overflow; /* sid */
		}
	}

	if (send_as4_path) {
		/* If the peer is NOT As4 capable, AND */
		/* there are ASnums > 65535 in path  THEN
		 * give out AS4_PATH */

		/* Get rid of all AS_CONFED_SEQUENCE and AS_CONFED_SET
		 * path segments!
		 * Hm, I wonder...  confederation things *should* only be at
		 * the beginning of an aspath, right?  Then we should use
		 * aspath_delete_confed_seq for this, because it is already
		 * there! (JK)
		 * Folks, talk to me: what is reasonable here!?
		 */

		/* Make sure dup aspath before the modification */
		if (aspath == attr->aspath)
			aspath = aspath_dup(attr->aspath);
		aspath = aspath_delete_confed_seq(aspath);

		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_OPTIONAL |
					      BGP_ATTR_FLAG_EXTLEN |
					      bgp_attr_partial(attr, BGP_ATTR_AS4_PATH)))
			goto overflow;
		if (!bgp_attr_putc(s, BGP_ATTR_AS4_PATH))
			goto overflow;
		aspath_sizep = stream_get_endp(s);
		if (!bgp_attr_putw(s, 0))
			goto overflow;
		if (aspath_put_size(aspath, 1) > UINT16_MAX ||
		    aspath_put_size(aspath, 1) > STREAM_WRITEABLE(s))
			goto overflow;
		stream_putw_at(s, aspath_sizep, aspath_put(s, aspath, 1));
	}

	if (aspath != attr->aspath)
		aspath_free(aspath);
	aspath = NULL;

	if (send_as4_aggregator) {
		/* send AS4_AGGREGATOR, at this place */
		/* this section of code moved here in order to ensure the
		 * correct
		 * *ascending* order of attributes
		 */
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
					      bgp_attr_partial(attr, BGP_ATTR_AS4_AGGREGATOR)))
			goto overflow;
		if (!bgp_attr_putc(s, BGP_ATTR_AS4_AGGREGATOR))
			goto overflow;
		if (!bgp_attr_putc(s, 8))
			goto overflow;
		if (!bgp_attr_putl(s, attr->aggregator_as))
			goto overflow;
		if (!bgp_attr_put_ipv4(s, attr->aggregator_addr.s_addr))
			goto overflow;
	}

	if (((afi == AFI_IP || afi == AFI_IP6)
	     && (safi == SAFI_ENCAP || safi == SAFI_MPLS_VPN))
	    || (afi == AFI_L2VPN && safi == SAFI_EVPN)) {
		/* Tunnel Encap attribute */
		if (!bgp_packet_mpattr_tea(bgp, peer, s, attr, BGP_ATTR_ENCAP))
			goto overflow;

#ifdef ENABLE_BGP_VNC_ATTR
		/* VNC attribute */
		if (!bgp_packet_mpattr_tea(bgp, peer, s, attr, BGP_ATTR_VNC))
			goto overflow;
#endif
	}

	/* PMSI Tunnel */
	if (bgp_attr_exists(attr, BGP_ATTR_PMSI_TUNNEL)) {
		uint8_t tunn_id_len = 0;
		uint8_t *nh;
		struct in_addr tunn_id;

		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
					      bgp_attr_partial(attr, BGP_ATTR_PMSI_TUNNEL)))
			goto overflow;
		if (!bgp_attr_putc(s, BGP_ATTR_PMSI_TUNNEL))
			goto overflow;

		/* Encode tunnel id for known tunnel type */
		if (bgp_attr_get_pmsi_tnl_type(attr) == PMSI_TNLTYPE_INGR_REPL) {
			const struct in6_addr *attr_tunn_id = bgp_attr_get_tunn_id(attr);

			if (IS_MAPPED_IPV6(attr_tunn_id)) {
				if (!bgp_attr_putc(s, BGP_ATTR_PMSI_TUNNEL_V4_LENGTH))
					goto overflow;
				tunn_id_len = IPV4_MAX_BYTELEN;
				ipv4_mapped_ipv6_to_ipv4(attr_tunn_id, &tunn_id);
				nh = (uint8_t *)&tunn_id;
			} else {
				if (!bgp_attr_putc(s, BGP_ATTR_PMSI_TUNNEL_V6_LENGTH))
					goto overflow;
				tunn_id_len = IPV6_MAX_BYTELEN;
				nh = (uint8_t *)attr_tunn_id;
			}
		} else {
			/* Encode label part only */
			if (!bgp_attr_putc(s, BGP_ATTR_PMSI_TUNNEL_LBL_ONLY_LEN))
				goto overflow;
		}

		if (!bgp_attr_putc(s, 0))
			goto overflow; /* Flags */
		if (!bgp_attr_putc(s, bgp_attr_get_pmsi_tnl_type(attr)))
			goto overflow;
		if (!bgp_attr_put(s, &(attr->label), BGP_LABEL_BYTES))
			goto overflow; /* MPLS Label/VXLAN VNI */

		/* Unicast tunnel endpoint IP address */
		if (tunn_id_len > 0) {
			if (!bgp_attr_put(s, nh, tunn_id_len))
				goto overflow;
		}
	}

	/* OTC */
	if (bgp_attr_exists(attr, BGP_ATTR_OTC)) {
		if (!bgp_attr_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS |
					      bgp_attr_partial(attr, BGP_ATTR_OTC)))
			goto overflow;
		if (!bgp_attr_putc(s, BGP_ATTR_OTC))
			goto overflow;
		if (!bgp_attr_putc(s, 4))
			goto overflow;
		if (!bgp_attr_putl(s, bgp_attr_get_otc(attr)))
			goto overflow;
	}

	/* AIGP */
	if (bgp_attr_exists(attr, BGP_ATTR_AIGP) && AIGP_TRANSMIT_ALLOWED(peer)) {
		if (!bgp_packet_aigp_attribute(s, BGP_ATTR_FLAG_OPTIONAL, attr))
			goto overflow;
	}

	/* BGP-LS Attribute (Type 29) - RFC 9552 Section 4 */
	if (afi == AFI_BGP_LS && safi == SAFI_BGP_LS && bgp_attr_get_ls_attr(attr)) {
		if (!bgp_packet_ls_attribute(s, bgp, attr, bpi))
			goto overflow;
	}

	/* draft-ietf-idr-entropy-label */
	if (peergroup_flag_check(peer, PEER_FLAG_SEND_NHC_ATTRIBUTE)) {
		if (!bgp_packet_nhc(s, peer, afi, safi, attr, bpi))
			goto overflow;
	}

	/* Unknown transit attribute. */
	struct transit *transit = bgp_attr_get_transit(attr);

	if (transit) {
		if (!bgp_attr_put(s, transit->val, transit->length))
			goto overflow;
	}

	/* Return total size of attribute. */
	if (stream_get_endp(s) - cp > UINT16_MAX)
		goto overflow;
	*encoded_len = stream_get_endp(s) - cp;
	return true;

overflow:
	if (aspath && aspath != attr->aspath)
		aspath_free(aspath);
	stream_set_endp(s, cp);
	if (vecarr)
		bpacket_attr_vec_arr_reset(vecarr);
	return false;
}

size_t bgp_packet_mpunreach_start(struct stream *s, afi_t afi, safi_t safi)
{
	unsigned long attrlen_pnt;
	iana_afi_t pkt_afi = IANA_AFI_IPV4;
	iana_safi_t pkt_safi = IANA_SAFI_UNICAST;

	/* Set extended bit always to encode the attribute length as 2 bytes */
	stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_EXTLEN);
	stream_putc(s, BGP_ATTR_MP_UNREACH_NLRI);

	attrlen_pnt = stream_get_endp(s);
	stream_putw(s, 0); /* Length of this attribute. */

	/* Convert AFI, SAFI to values for packet. */
	bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);

	stream_putw(s, pkt_afi);
	stream_putc(s, pkt_safi);

	return attrlen_pnt;
}

void bgp_packet_mpunreach_prefix(struct stream *s, const struct prefix *p, afi_t afi, safi_t safi,
				 const struct prefix_rd *prd, mpls_label_t *label,
				 uint8_t num_labels, bool addpath_capable, uint32_t addpath_tx_id,
				 struct attr *attr, struct bgp_ls_nlri *ls_nlri)
{
	uint8_t wlabel[4] = {0x80, 0x00, 0x00};

	/* [RFC3107] also made it possible to withdraw a binding without
	 * specifying the label explicitly, by setting the Compatibility field
	 * to 0x800000. However, some implementations set it to 0x000000. In
	 * order to ensure backwards compatibility, it is RECOMMENDED by this
	 * document that the Compatibility field be set to 0x800000.
	 */
	if (safi == SAFI_LABELED_UNICAST || safi == SAFI_MPLS_VPN) {
		label = (mpls_label_t *)wlabel;
		num_labels = 1;
	}

	bgp_packet_mpattr_prefix(s, afi, safi, p, prd, label, num_labels, addpath_capable,
				 addpath_tx_id, attr, ls_nlri, NULL);
}

void bgp_packet_mpunreach_end(struct stream *s, size_t attrlen_pnt)
{
	bgp_packet_mpattr_end(s, attrlen_pnt);
}

/* Initialization of attribute. */
void bgp_attr_init(void)
{
	if (attrhash)
		return;
	aspath_init();
	attrhash_init();
	community_init();
	ecommunity_init();
	lcommunity_init();
	cluster_init();
	transit_init();
	aigp_tlvs_init();
	encap_init();
	srv6_init();
	evpn_overlay_init();
	nhc_init();
}

void bgp_attr_finish(void)
{
	aspath_finish();
	attrhash_finish();
	community_finish();
	ecommunity_finish();
	lcommunity_finish();
	cluster_finish();
	transit_finish();
	aigp_tlvs_finish();
	encap_finish();
	srv6_finish();
	evpn_overlay_finish();
	nhc_finish();
}

/* Make attribute packet. */
void bgp_dump_routes_attr(struct stream *s, struct bgp_path_info *bpi,
			  const struct prefix *prefix)
{
	unsigned long cp;
	unsigned long len;
	size_t aspath_lenp;
	struct aspath *aspath;
	bool addpath_capable = false;
	uint32_t addpath_tx_id = 0;
	struct attr *attr = bpi->attr;

	/* Remember current pointer. */
	cp = stream_get_endp(s);

	/* Place holder of length. */
	stream_putw(s, 0);

	/* Origin attribute. */
	stream_putc(s, BGP_ATTR_FLAG_TRANS);
	stream_putc(s, BGP_ATTR_ORIGIN);
	stream_putc(s, 1);
	stream_putc(s, attr->origin);

	aspath = attr->aspath;

	stream_putc(s, BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_EXTLEN);
	stream_putc(s, BGP_ATTR_AS_PATH);
	aspath_lenp = stream_get_endp(s);
	stream_putw(s, 0);

	stream_putw_at(s, aspath_lenp, aspath_put(s, aspath, 1));

	/* Nexthop attribute. */
	/* If it's an IPv6 prefix, don't dump the IPv4 nexthop to save space */
	if (prefix != NULL && prefix->family != AF_INET6) {
		stream_putc(s, BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_NEXT_HOP);
		stream_putc(s, 4);
		stream_put_ipv4(s, attr->nexthop.s_addr);
	}

	/* MED attribute. */
	if (bgp_attr_exists(attr, BGP_ATTR_MULTI_EXIT_DISC)) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
		stream_putc(s, BGP_ATTR_MULTI_EXIT_DISC);
		stream_putc(s, 4);
		stream_putl(s, attr->med);
	}

	/* Local preference. */
	if (bgp_attr_exists(attr, BGP_ATTR_LOCAL_PREF)) {
		stream_putc(s, BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_LOCAL_PREF);
		stream_putc(s, 4);
		stream_putl(s, attr->local_pref);
	}

	/* Atomic aggregate. */
	if (bgp_attr_exists(attr, BGP_ATTR_ATOMIC_AGGREGATE)) {
		stream_putc(s, BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_ATOMIC_AGGREGATE);
		stream_putc(s, 0);
	}

	/* Aggregator. */
	if (bgp_attr_exists(attr, BGP_ATTR_AGGREGATOR)) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_AGGREGATOR);
		stream_putc(s, 8);
		stream_putl(s, attr->aggregator_as);
		stream_put_ipv4(s, attr->aggregator_addr.s_addr);
	}

	/* Community attribute. */
	if (bgp_attr_exists(attr, BGP_ATTR_COMMUNITIES)) {
		struct community *comm = NULL;

		comm = bgp_attr_get_community(attr);
		if (comm->size * 4 > 255) {
			stream_putc(s,
				    BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS
					    | BGP_ATTR_FLAG_EXTLEN);
			stream_putc(s, BGP_ATTR_COMMUNITIES);
			stream_putw(s, comm->size * 4);
		} else {
			stream_putc(s, BGP_ATTR_FLAG_OPTIONAL |
					       BGP_ATTR_FLAG_TRANS);
			stream_putc(s, BGP_ATTR_COMMUNITIES);
			stream_putc(s, comm->size * 4);
		}
		stream_put(s, comm->val, comm->size * 4);
	}

	/* Large Community attribute. */
	if (bgp_attr_exists(attr, BGP_ATTR_LARGE_COMMUNITIES)) {
		if (lcom_length(bgp_attr_get_lcommunity(attr)) > 255) {
			stream_putc(s,
				    BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS
					    | BGP_ATTR_FLAG_EXTLEN);
			stream_putc(s, BGP_ATTR_LARGE_COMMUNITIES);
			stream_putw(s,
				    lcom_length(bgp_attr_get_lcommunity(attr)));
		} else {
			stream_putc(s, BGP_ATTR_FLAG_OPTIONAL |
					       BGP_ATTR_FLAG_TRANS);
			stream_putc(s, BGP_ATTR_LARGE_COMMUNITIES);
			stream_putc(s,
				    lcom_length(bgp_attr_get_lcommunity(attr)));
		}

		stream_put(s, bgp_attr_get_lcommunity(attr)->val,
			   lcom_length(bgp_attr_get_lcommunity(attr)));
	}

	/* Add a MP_NLRI attribute to dump the IPv6 next hop */
	if (prefix != NULL && prefix->family == AF_INET6
	    && (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL
		|| attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL)) {
		int sizep;

		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
		stream_putc(s, BGP_ATTR_MP_REACH_NLRI);
		sizep = stream_get_endp(s);

		/* MP header */
		stream_putc(s, 0);	    /* Marker: Attribute length. */
		stream_putw(s, AFI_IP6);      /* AFI */
		stream_putc(s, SAFI_UNICAST); /* SAFI */

		/* Next hop */
		stream_putc(s, attr->mp_nexthop_len);
		stream_put(s, &attr->mp_nexthop_global, IPV6_MAX_BYTELEN);
		if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL)
			stream_put(s, &attr->mp_nexthop_local,
				   IPV6_MAX_BYTELEN);

		/* SNPA */
		stream_putc(s, 0);

		/* Prefix */
		bgp_attr_stream_put_prefix_addpath(s, prefix, addpath_capable, addpath_tx_id);

		/* Set MP attribute length. */
		stream_putc_at(s, sizep, (stream_get_endp(s) - sizep) - 1);
	}

	/* Prefix SID */
	if (bgp_attr_exists(attr, BGP_ATTR_PREFIX_SID)) {
		if (attr->label_index != BGP_INVALID_LABEL_INDEX) {
			stream_putc(s, BGP_ATTR_FLAG_OPTIONAL |
					       BGP_ATTR_FLAG_TRANS);
			stream_putc(s, BGP_ATTR_PREFIX_SID);
			stream_putc(s, 10);
			stream_putc(s, BGP_PREFIX_SID_LABEL_INDEX);
			stream_putc(s, BGP_PREFIX_SID_LABEL_INDEX_LENGTH);
			stream_putc(s, 0); // reserved
			stream_putw(s, 0); // flags
			stream_putl(s, attr->label_index);
		}
	}

	/* OTC */
	if (bgp_attr_exists(attr, BGP_ATTR_OTC)) {
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS);
		stream_putc(s, BGP_ATTR_OTC);
		stream_putc(s, 4);
		stream_putl(s, bgp_attr_get_otc(attr));
	}

	/* AIGP */
	if (bgp_attr_exists(attr, BGP_ATTR_AIGP))
		bgp_packet_aigp_attribute(s, BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS, attr);

	/* Return total size of attribute. */
	len = stream_get_endp(s) - cp - 2;
	stream_putw_at(s, cp, len);
}

void bgp_path_attribute_discard_vty(struct vty *vty, struct peer *peer,
				    const char *discard_attrs, bool set)
{
	int i, num_attributes;
	char **attributes;
	afi_t afi;
	safi_t safi;


	/* If `no` command specified without arbitrary attributes,
	 * then flush all.
	 */
	if (!discard_attrs) {
		for (i = 1; i <= BGP_ATTR_MAX; i++)
			peer->discard_attrs[i] = false;
		goto discard_soft_clear;
	}

	if (discard_attrs) {
		frrstr_split(discard_attrs, " ", &attributes, &num_attributes);

		if (set)
			for (i = 1; i <= BGP_ATTR_MAX; i++)
				peer->discard_attrs[i] = false;

		for (i = 0; i < num_attributes; i++) {
			uint8_t attr_num = strtoul(attributes[i], NULL, 10);

			XFREE(MTYPE_TMP, attributes[i]);

			/* Some of the attributes, just can't be ignored.
			 *
			 * OTC is in this list because RFC 9234 forbids the
			 * operator from altering the route leak prevention
			 * procedures. Discarding it on ingress would let a
			 * Provider or an RS accept a leaked route.
			 */
			if (attr_num == BGP_ATTR_ORIGIN || attr_num == BGP_ATTR_AS_PATH ||
			    attr_num == BGP_ATTR_NEXT_HOP || attr_num == BGP_ATTR_MULTI_EXIT_DISC ||
			    attr_num == BGP_ATTR_MP_REACH_NLRI ||
			    attr_num == BGP_ATTR_MP_UNREACH_NLRI ||
			    attr_num == BGP_ATTR_EXT_COMMUNITIES || attr_num == BGP_ATTR_OTC) {
				vty_out(vty,
					"%% Can't discard path-attribute %s, ignoring.\n",
					lookup_msg(attr_str, attr_num, NULL));
				continue;
			}

			/* Ignore local-pref, originator-id, cluster-list only
			 * for eBGP.
			 */
			if (peer->sort != BGP_PEER_EBGP &&
			    (attr_num == BGP_ATTR_LOCAL_PREF ||
			     attr_num == BGP_ATTR_ORIGINATOR_ID ||
			     attr_num == BGP_ATTR_CLUSTER_LIST)) {
				vty_out(vty,
					"%% Can discard path-attribute %s only for eBGP, ignoring.\n",
					lookup_msg(attr_str, attr_num, NULL));
				continue;
			}

			peer->discard_attrs[attr_num] = set;
		}
		XFREE(MTYPE_TMP, attributes);
	discard_soft_clear:
		/* Configuring path attributes to be discarded will trigger
		 * an inbound Route Refresh to ensure that the routing table
		 * is up to date.
		 */
		FOREACH_AFI_SAFI (afi, safi)
			peer_clear_soft(peer, afi, safi, BGP_CLEAR_SOFT_IN);
	}
}

void bgp_path_attribute_withdraw_vty(struct vty *vty, struct peer *peer,
				     const char *withdraw_attrs, bool set)
{
	int i, num_attributes;
	char **attributes;
	afi_t afi;
	safi_t safi;

	/* If `no` command specified without arbitrary attributes,
	 * then flush all.
	 */
	if (!withdraw_attrs) {
		for (i = 1; i <= BGP_ATTR_MAX; i++)
			peer->withdraw_attrs[i] = false;
		goto withdraw_soft_clear;
	}

	if (withdraw_attrs) {
		frrstr_split(withdraw_attrs, " ", &attributes, &num_attributes);

		if (set)
			for (i = 1; i <= BGP_ATTR_MAX; i++)
				peer->withdraw_attrs[i] = false;

		for (i = 0; i < num_attributes; i++) {
			uint8_t attr_num = strtoul(attributes[i], NULL, 10);

			XFREE(MTYPE_TMP, attributes[i]);

			/* Some of the attributes, just can't be ignored.
			 *
			 * OTC is in this list because RFC 9234 forbids the
			 * operator from altering the route leak prevention
			 * procedures.
			 */
			if (attr_num == BGP_ATTR_ORIGIN || attr_num == BGP_ATTR_AS_PATH ||
			    attr_num == BGP_ATTR_NEXT_HOP || attr_num == BGP_ATTR_MULTI_EXIT_DISC ||
			    attr_num == BGP_ATTR_MP_REACH_NLRI ||
			    attr_num == BGP_ATTR_MP_UNREACH_NLRI ||
			    attr_num == BGP_ATTR_EXT_COMMUNITIES || attr_num == BGP_ATTR_OTC) {
				vty_out(vty,
					"%% Can't treat-as-withdraw path-attribute %s, ignoring.\n",
					lookup_msg(attr_str, attr_num, NULL));
				continue;
			}

			/* Ignore local-pref, originator-id, cluster-list only
			 * for eBGP.
			 */
			if (peer->sort != BGP_PEER_EBGP &&
			    (attr_num == BGP_ATTR_LOCAL_PREF ||
			     attr_num == BGP_ATTR_ORIGINATOR_ID ||
			     attr_num == BGP_ATTR_CLUSTER_LIST)) {
				vty_out(vty,
					"%% Can treat-as-withdraw path-attribute %s only for eBGP, ignoring.\n",
					lookup_msg(attr_str, attr_num, NULL));
				continue;
			}

			peer->withdraw_attrs[attr_num] = set;
		}
		XFREE(MTYPE_TMP, attributes);
	withdraw_soft_clear:
		/* Configuring path attributes to be treated as withdraw will
		 * trigger
		 * an inbound Route Refresh to ensure that the routing table
		 * is up to date.
		 */
		FOREACH_AFI_SAFI (afi, safi)
			peer_clear_soft(peer, afi, safi, BGP_CLEAR_SOFT_IN);
	}
}

enum bgp_attr_parse_ret bgp_attr_ignore(struct peer *peer, uint8_t type)
{
	bool discard = peer->discard_attrs[type];
	bool withdraw = peer->withdraw_attrs[type];

	if (bgp_debug_update(peer, NULL, NULL, 1) && (discard || withdraw))
		zlog_debug("%pBP: Ignoring attribute %s (%s)", peer,
			   lookup_msg(attr_str, type, NULL),
			   withdraw ? "treat-as-withdraw" : "discard");

	/* We don't increment stat_pfx_withdraw here, because it's done in
	 * bgp_update_receive().
	 */
	if (withdraw)
		return BGP_ATTR_PARSE_WITHDRAW;

	peer->stat_pfx_discard++;
	return BGP_ATTR_PARSE_PROCEED;
}

bool route_matches_soo(struct bgp_path_info *pi, struct ecommunity *soo)
{
	struct attr *attr = pi->attr;
	struct ecommunity *ecom;

	if (!bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES))
		return false;

	ecom = attr->ecommunity;
	if (!ecom || !ecom->size)
		return false;

	return soo_in_ecom(ecom, soo);
}
