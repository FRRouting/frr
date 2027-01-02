// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN for VxLAN code
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include "hash.h"
#include "if.h"
#include "jhash.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "prefix.h"
#include "stream.h"
#include "table.h"
#include "vlan.h"
#include "vxlan.h"
#ifdef GNU_LINUX
#include <linux/neighbour.h>
#endif
#include "lib/printfrr.h"

#include "zebra/zebra_router.h"
#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/rt_netlink.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_trace.h"

DEFINE_MTYPE_STATIC(ZEBRA, HOST_PREFIX, "host prefix");
DEFINE_MTYPE_STATIC(ZEBRA, ZL3VNI, "L3 VNI hash");
DEFINE_MTYPE_STATIC(ZEBRA, L3VNI_MAC, "EVPN L3VNI MAC");
DEFINE_MTYPE_STATIC(ZEBRA, L3NEIGH, "EVPN Neighbor");
DEFINE_MTYPE_STATIC(ZEBRA, ZVXLAN_SG, "zebra VxLAN multicast group");
DEFINE_MTYPE_STATIC(ZEBRA, EVPN_VTEP, "zebra VxLAN VTEP IP");

DEFINE_HOOK(zebra_rmac_update,
	    (struct zebra_mac * rmac, struct zebra_l3vni *zl3vni, bool delete,
	     const char *reason),
	    (rmac, zl3vni, delete, reason));

/* config knobs */
static bool accept_bgp_seq = true;

/* Single VXlan Device Global Neigh Table */
struct zebra_neigh_db_head svd_nh_table[1];

/* static function declarations */
static void zevpn_print_neigh_hash_all_evpn(struct hash_bucket *bucket,
					    void **args);
static void zl3vni_print_nh(struct zebra_neigh *n, struct vty *vty,
			    json_object *json);
static void zl3vni_print_rmac(struct zebra_mac *zrmac, struct vty *vty,
			      json_object *json);
static void zevpn_print_mac_hash_all_evpn(struct hash_bucket *bucket, void *ctxt);

/* l3-vni next-hop neigh related APIs */
static struct zebra_neigh *zl3vni_nh_lookup(struct zebra_l3vni *zl3vni, const struct ipaddr *ip);
static struct zebra_neigh *zl3vni_nh_add(struct zebra_l3vni *zl3vni,
					 const struct ipaddr *vtep_ip,
					 const struct ethaddr *rmac);
static int zl3vni_nh_del(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);
static int zl3vni_nh_install(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);
static int zl3vni_nh_uninstall(struct zebra_l3vni *zl3vni,
			       struct zebra_neigh *n);
static struct zebra_neigh *svd_nh_add(const struct ipaddr *vtep_ip,
				      const struct ethaddr *rmac);
static void svd_nh_del(struct zebra_neigh *n);
static int svd_nh_install(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);
static int svd_nh_uninstall(struct zebra_l3vni *zl3vni, struct zebra_neigh *n);

/* l3-vni rmac related APIs */
static void zl3vni_print_rmac_hash(struct hash_bucket *, void *);
static struct zebra_mac *zl3vni_rmac_lookup(struct zebra_l3vni *zl3vni,
					    const struct ethaddr *rmac);
static void *zl3vni_rmac_alloc(void *p);
static struct zebra_mac *zl3vni_rmac_add(struct zebra_l3vni *zl3vni,
					 const struct ethaddr *rmac);
static int zl3vni_rmac_del(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac);
static int zl3vni_rmac_install(struct zebra_l3vni *zl3vni,
			       struct zebra_mac *zrmac);
static int zl3vni_rmac_uninstall(struct zebra_l3vni *zl3vni,
				 struct zebra_mac *zrmac);
static int zl3vni_rmac_remove(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac, bool skip_fpm);

/* l3-vni related APIs*/
static void *zl3vni_alloc(void *p);
static struct zebra_l3vni *zl3vni_add(vni_t vni, vrf_id_t vrf_id, const struct zebra_evpn_dp *dp);
static int zl3vni_del(struct zebra_l3vni *zl3vni);

static void zevpn_build_hash_table(void);
static unsigned int zebra_vxlan_sg_hash_key_make(const void *p);
static bool zebra_vxlan_sg_hash_eq(const void *p1, const void *p2);
static void zebra_vxlan_sg_do_deref(struct zebra_vrf *zvrf,
				    const struct ipaddr *sip,
				    const struct in_addr mcast_grp);
static struct zebra_vxlan_sg *
zebra_vxlan_sg_do_ref(struct zebra_vrf *vrf, const struct ipaddr *sip,
		      const struct in_addr mcast_grp);
static void zebra_vxlan_cleanup_sg_table(struct zebra_vrf *zvrf);
static void zl3vni_stale_remote_nh_read_add(struct zebra_l3vni *zl3vni, struct interface *ifp,
					    struct ipaddr *ip, struct ethaddr *macaddr);

bool zebra_evpn_do_dup_addr_detect(struct zebra_vrf *zvrf)
{
	return zvrf->dup_addr_detect && zebra_evpn_mh_do_dup_addr_detect();
}

/* Private functions */
static int host_rb_entry_compare(const struct host_rb_entry *hle1,
				 const struct host_rb_entry *hle2)
{
	if (hle1->p.family < hle2->p.family)
		return -1;

	if (hle1->p.family > hle2->p.family)
		return 1;

	if (hle1->p.prefixlen < hle2->p.prefixlen)
		return -1;

	if (hle1->p.prefixlen > hle2->p.prefixlen)
		return 1;

	if (hle1->p.family == AF_INET) {
		if (hle1->p.u.prefix4.s_addr < hle2->p.u.prefix4.s_addr)
			return -1;

		if (hle1->p.u.prefix4.s_addr > hle2->p.u.prefix4.s_addr)
			return 1;

		return 0;
	} else if (hle1->p.family == AF_INET6) {
		return IPV6_ADDR_CMP(&hle1->p.u.prefix6, &hle2->p.u.prefix6);
	} else if (hle1->p.family == AF_EVPN) {
		uint8_t family1;
		uint8_t family2;

		/* two (v4/v6) dummy prefixes of route_type BGP_EVPN_AD_ROUTE
		 * are used for all nexthops associated with a non-zero ESI
		 */
		family1 = is_evpn_prefix_ipaddr_v4(
				  (const struct prefix_evpn *)&hle1->p)
				  ? AF_INET
				  : AF_INET6;
		family2 = is_evpn_prefix_ipaddr_v4(
				  (const struct prefix_evpn *)&hle2->p)
				  ? AF_INET
				  : AF_INET6;


		if (family1 < family2)
			return -1;

		if (family1 > family2)
			return 1;

		return 0;
	} else {
		assert(!"Received unexpected family type, dev escape");
		return 0;
	}
}
RB_GENERATE(host_rb_tree_entry, host_rb_entry, hl_entry, host_rb_entry_compare);

static uint32_t rb_host_count(struct host_rb_tree_entry *hrbe)
{
	struct host_rb_entry *hle;
	uint32_t count = 0;

	RB_FOREACH (hle, host_rb_tree_entry, hrbe)
		count++;

	return count;
}

static int l3vni_rmac_nh_list_cmp(void *p1, void *p2)
{
	const struct ipaddr *vtep_ip1 = p1;
	const struct ipaddr *vtep_ip2 = p2;

	return ipaddr_cmp(vtep_ip1, vtep_ip2);
}

static void l3vni_rmac_nh_free(struct ipaddr *vtep_ip)
{
	XFREE(MTYPE_EVPN_VTEP, vtep_ip);
}

static void l3vni_rmac_nh_list_nh_delete(struct zebra_l3vni *zl3vni,
					 struct zebra_mac *zrmac,
					 struct ipaddr *vtep_ip)
{
	struct listnode *node = NULL, *nnode = NULL;
	struct ipaddr *vtep = NULL;

	for (ALL_LIST_ELEMENTS(zrmac->nh_list, node, nnode, vtep)) {
		if (ipaddr_cmp(vtep, vtep_ip) == 0)
			break;
	}

	if (node) {
		l3vni_rmac_nh_free(vtep);
		list_delete_node(zrmac->nh_list, node);
	}
}

/*
 * Print neighbors for all EVPN.
 */
static void zevpn_print_neigh_hash_all_evpn(struct hash_bucket *bucket,
					  void **args)
{
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	struct zebra_evpn *zevpn;
	uint32_t num_neigh;
	struct neigh_walk_ctx wctx;
	struct zebra_neigh *n;
	char vni_str[VNI_STR_LEN];
	uint32_t print_dup;

	vty = (struct vty *)args[0];
	json = (json_object *)args[1];
	print_dup = (uint32_t)(uintptr_t)args[2];

	zevpn = (struct zebra_evpn *)bucket->data;

	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);

	if (print_dup)
		num_neigh = num_dup_detected_neighs(zevpn);

	if (json == NULL) {
		vty_out(vty, "\nVNI %u #ARP (IPv4 and IPv6, local and remote) %u\n\n", zevpn->evi,
			num_neigh);
	} else {
		json_evpn = json_object_new_object();
		json_object_int_add(json_evpn, "numArpNd", num_neigh);
		snprintfrr(vni_str, VNI_STR_LEN, "%u", zevpn->evi);
	}

	if (!num_neigh) {
		if (json)
			json_object_object_add(json, vni_str, json_evpn);
		return;
	}

	/* Since we have IPv6 addresses to deal with which can vary widely in
	 * size, we try to be a bit more elegant in display by first computing
	 * the maximum width.
	 */
	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json_evpn;

	int addr_width = 15;
	int r_vtep_width = INET6_GUA_ADDRSTRLEN;

	zebra_evpn_find_neigh_addr_width(zevpn->neigh_table, &addr_width, &r_vtep_width);

	if (json == NULL)
		zebra_evpn_print_neigh_hdr(vty, addr_width, r_vtep_width);

	if (print_dup)
		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_print_dad_neigh_hash(&wctx, n, addr_width, r_vtep_width);
	else
		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_print_neigh_hash(&wctx, n, addr_width, r_vtep_width);

	if (json)
		json_object_object_add(json, vni_str, json_evpn);
}

/*
 * Print neighbors for all EVPNs in detail.
 */
static void zevpn_print_neigh_hash_all_evpn_detail(struct hash_bucket *bucket,
						 void **args)
{
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	struct zebra_evpn *zevpn;
	uint32_t num_neigh;
	struct zebra_neigh *n;
	struct neigh_walk_ctx wctx;
	char vni_str[VNI_STR_LEN];
	uint32_t print_dup;

	vty = (struct vty *)args[0];
	json = (json_object *)args[1];
	print_dup = (uint32_t)(uintptr_t)args[2];

	zevpn = (struct zebra_evpn *)bucket->data;
	if (!zevpn) {
		if (json)
			vty_json_empty(vty, json);
		return;
	}
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);

	if (print_dup && num_dup_detected_neighs(zevpn) == 0)
		return;

	if (json == NULL) {
		vty_out(vty, "\nVNI %u #ARP (IPv4 and IPv6, local and remote) %u\n\n", zevpn->evi,
			num_neigh);
	} else {
		json_evpn = json_object_new_object();
		json_object_int_add(json_evpn, "numArpNd", num_neigh);
		snprintfrr(vni_str, VNI_STR_LEN, "%u", zevpn->evi);
	}
	if (!num_neigh) {
		if (json)
			json_object_object_add(json, vni_str, json_evpn);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json_evpn;

	if (print_dup)
		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_print_dad_neigh_hash_detail(&wctx, n);
	else
		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_print_neigh_hash_detail(&wctx, n);

	if (json)
		json_object_object_add(json, vni_str, json_evpn);
}

/* print a specific next hop for an l3vni */
static void zl3vni_print_nh(struct zebra_neigh *n, struct vty *vty,
			    json_object *json)
{
	char buf1[ETHER_ADDR_STRLEN];
	char buf2[INET6_ADDRSTRLEN];
	json_object *json_hosts = NULL;
	json_object *json_prefix = NULL;
	struct host_rb_entry *hle;

	if (!json) {
		vty_out(vty, "Ip: %s\n",
			ipaddr2str(&n->ip, buf2, sizeof(buf2)));
		vty_out(vty, "  RMAC: %s\n",
			prefix_mac2str(&n->emac, buf1, sizeof(buf1)));
		if (n->refcnt)
			/* SVD neigh */
			vty_out(vty, "  Refcount: %u\n", n->refcnt);
		else {
			vty_out(vty, "  Refcount: %d\n",
				rb_host_count(&n->host_rb));
			vty_out(vty, "  Prefixes:\n");
			RB_FOREACH (hle, host_rb_tree_entry, &n->host_rb)
				vty_out(vty, "    %pFX (paths: %d)\n", &hle->p, hle->pathcnt);
		}
	} else {
		json_object_string_add(
			json, "ip", ipaddr2str(&(n->ip), buf2, sizeof(buf2)));
		json_object_string_add(
			json, "routerMac",
			prefix_mac2str(&n->emac, buf2, sizeof(buf2)));
		if (n->refcnt)
			/* SVD neigh */
			json_object_int_add(json, "refCount", n->refcnt);
		else {
			json_hosts = json_object_new_array();
			json_object_int_add(json, "refCount",
					    rb_host_count(&n->host_rb));
			RB_FOREACH (hle, host_rb_tree_entry, &n->host_rb) {
				json_prefix = json_object_new_object();
				json_object_string_add(json_prefix, "prefix",
						       prefix2str(&hle->p, buf2, sizeof(buf2)));
				json_object_int_add(json_prefix, "pathCount", hle->pathcnt);
				json_object_array_add(json_hosts, json_prefix);
			}
			json_object_object_add(json, "prefixList", json_hosts);
		}
	}
}

/* Print a specific RMAC entry */
static void zl3vni_print_rmac(struct zebra_mac *zrmac, struct vty *vty,
			      json_object *json)
{
	struct listnode *node = NULL;
	struct ipaddr *vtep = NULL;
	json_object *json_nhs = NULL;

	if (!json) {
		vty_out(vty, "MAC: %pEA\n", &zrmac->macaddr);
		vty_out(vty, " Remote VTEP: %pIA\n", &zrmac->fwd_info.r_vtep_ip);
	} else {
		json_nhs = json_object_new_array();
		json_object_string_addf(json, "routerMac", "%pEA",
					&zrmac->macaddr);
		json_object_string_addf(json, "vtepIp", "%pIA", &zrmac->fwd_info.r_vtep_ip);
		for (ALL_LIST_ELEMENTS_RO(zrmac->nh_list, node, vtep)) {
			json_object_array_add(json_nhs, json_object_new_stringf(
								"%pIA", vtep));
		}
		json_object_object_add(json, "nexthops", json_nhs);
	}
}

/*
 * Print MACs for all EVPNs.
 */
static void zevpn_print_mac_hash_all_evpn(struct hash_bucket *bucket, void *ctxt)
{
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	json_object *json_mac = NULL;
	struct zebra_evpn *zevpn;
	uint32_t num_macs;
	struct mac_walk_ctx *wctx = ctxt;
	char vni_str[VNI_STR_LEN];

	vty = wctx->vty;
	json = wctx->json;

	zevpn = (struct zebra_evpn *)bucket->data;
	wctx->zevpn = zevpn;

	/*We are iterating over a new VNI, set the count to 0*/
	wctx->count = 0;

	num_macs = num_valid_macs(zevpn);
	if (!num_macs)
		return;

	if (wctx->print_dup)
		num_macs = num_dup_detected_macs(zevpn);

	if (json) {
		json_evpn = json_object_new_object();
		json_mac = json_object_new_object();
		snprintfrr(vni_str, VNI_STR_LEN, "%u", zevpn->evi);

		/* Hold the containers open while we iterate through macs */
		frr_json_set_open(json_evpn);
		frr_json_set_open(json_mac);

		/* Add numMacs before the open "macs" container: an incremental
		 * flush during the MAC walk would otherwise print it inside "macs".
		 */
		if (!CHECK_FLAG(wctx->flags, SHOW_REMOTE_MAC_FROM_VTEP))
			json_object_int_add(json_evpn, "numMacs", num_macs);
		json_object_object_add(json_evpn, "macs", json_mac);
		json_object_object_add(json, vni_str, json_evpn);
	}

	if (json == NULL && !CHECK_FLAG(wctx->flags, SHOW_REMOTE_MAC_FROM_VTEP)) {
		vty_out(vty, "\nVNI %u #MACs (local and remote) %u\n\n", zevpn->evi, num_macs);
		vty_out(vty,
			"Flags: N=sync-neighs, I=local-inactive, P=peer-active, X=peer-proxy\n");
		vty_out(vty, "%-17s %-6s %-5s %-39s %-5s %s\n", "MAC", "Type", "Flags",
			"Intf/Remote ES/VTEP", "VLAN", "Seq #'s");
	}

	if (!num_macs) {
		if (json) {
			json_object_int_add(json_evpn, "numMacs", num_macs);

			/* Finish and flush the containers */
			frr_json_set_complete(json_mac);
			frr_json_set_complete(json_evpn);

			frr_json_vty_out(vty, json);
		}
		return;
	}

	/* assign per-evpn to wctx->json object to fill macs
	 * under the evpn. Re-assign primary json object to fill
	 * next evpn information.
	 */
	wctx->json = json_mac;
	if (wctx->print_dup)
		hash_iterate(zevpn->mac_table, zebra_evpn_print_dad_mac_hash,
			     wctx);
	else
		hash_iterate(zevpn->mac_table, zebra_evpn_print_mac_hash, wctx);
	wctx->json = json;

	if (json) {
		/* We're done with these containers now */
		frr_json_set_complete(json_mac);
		frr_json_set_complete(json_evpn);

		frr_json_vty_out(vty, json);
	}
}

/*
 * Print MACs in detail for all EVPNs.
 */
static void zevpn_print_mac_hash_all_evpn_detail(struct hash_bucket *bucket,
						 void *ctxt)
{
	struct vty *vty;
	json_object *json = NULL, *json_evpn = NULL;
	json_object *json_mac = NULL;
	struct zebra_evpn *zevpn;
	uint32_t num_macs;
	struct mac_walk_ctx *wctx = ctxt;
	char vni_str[VNI_STR_LEN];

	vty = wctx->vty;
	json = wctx->json;

	zevpn = (struct zebra_evpn *)bucket->data;
	if (!zevpn) {
		if (json)
			vty_json_empty(vty, json);
		return;
	}
	wctx->zevpn = zevpn;

	/*We are iterating over a new EVPN, set the count to 0*/
	wctx->count = 0;

	num_macs = num_valid_macs(zevpn);
	if (!num_macs)
		return;

	if (wctx->print_dup && (num_dup_detected_macs(zevpn) == 0))
		return;

	if (json) {
		json_evpn = json_object_new_object();
		json_mac = json_object_new_object();
		snprintfrr(vni_str, VNI_STR_LEN, "%u", zevpn->evi);

		/* Hold the json containers open while we iterate through macs */
		frr_json_set_open(json_evpn);
		frr_json_set_open(json_mac);

		/* Add numMacs before the open "macs" container: an incremental
		 * flush during the MAC walk would otherwise print it inside "macs".
		 */
		if (!CHECK_FLAG(wctx->flags, SHOW_REMOTE_MAC_FROM_VTEP))
			json_object_int_add(json_evpn, "numMacs", num_macs);
		json_object_object_add(json_evpn, "macs", json_mac);
		json_object_object_add(json, vni_str, json_evpn);
	}

	if (json == NULL && !CHECK_FLAG(wctx->flags, SHOW_REMOTE_MAC_FROM_VTEP))
		vty_out(vty, "\nVNI %u #MACs (local and remote) %u\n\n", zevpn->evi, num_macs);
	/* assign per-evpn to wctx->json object to fill macs
	 * under the evpn. Re-assign primary json object to fill
	 * next evpn information.
	 */
	wctx->json = json_mac;
	if (wctx->print_dup)
		hash_iterate(zevpn->mac_table,
			     zebra_evpn_print_dad_mac_hash_detail, wctx);
	else
		hash_iterate(zevpn->mac_table, zebra_evpn_print_mac_hash_detail,
			     wctx);
	wctx->json = json;

	if (json) {
		/* We're done with these json containers now */
		frr_json_set_complete(json_mac);
		frr_json_set_complete(json_evpn);

		frr_json_vty_out(vty, json);
	}
}

static void zl3vni_print_nh_hash(struct nh_walk_ctx *wctx, struct zebra_neigh *n)
{
	struct vty *vty = NULL;
	struct json_object *json_evpn = NULL;
	struct json_object *json_nh = NULL;
	char buf1[ETHER_ADDR_STRLEN];
	char buf2[INET6_ADDRSTRLEN];

	vty = wctx->vty;
	json_evpn = wctx->json;
	if (json_evpn)
		json_nh = json_object_new_object();

	if (!json_evpn) {
		vty_out(vty, "%-39s %-17s\n", ipaddr2str(&(n->ip), buf2, sizeof(buf2)),
			prefix_mac2str(&n->emac, buf1, sizeof(buf1)));
	} else {
		json_object_string_add(json_nh, "nexthopIp",
				       ipaddr2str(&n->ip, buf2, sizeof(buf2)));
		json_object_string_add(
			json_nh, "routerMac",
			prefix_mac2str(&n->emac, buf1, sizeof(buf1)));
		json_object_object_add(json_evpn,
				       ipaddr2str(&(n->ip), buf2, sizeof(buf2)),
				       json_nh);
	}
}

static void zl3vni_print_nh_all_table(struct zebra_neigh_db_head *nh_table, vni_t vni,
				      struct vty *vty, json_object *json)
{
	uint32_t num_nh = 0;
	struct nh_walk_ctx wctx;
	struct zebra_neigh *n;
	char vni_str[VNI_STR_LEN];
	json_object *json_evpn = NULL;
	bool is_svd = false;
	const char *svd_str = "Global SVD Table";

	if (vni == 0)
		is_svd = true;

	num_nh = zebra_neigh_db_count(nh_table);

	if (!num_nh)
		return;

	if (json) {
		json_evpn = json_object_new_object();

		snprintf(vni_str, VNI_STR_LEN, "%u", vni);
	}

	if (json == NULL) {
		if (is_svd)
			vty_out(vty, "\n%s #Next-Hops %u\n\n", svd_str, num_nh);
		else
			vty_out(vty, "\nVNI %u #Next-Hops %u\n\n", vni, num_nh);

		vty_out(vty, "%-39s %-17s\n", "IP", "RMAC");
	} else
		json_object_int_add(json_evpn, "numNextHops", num_nh);

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json_evpn;

	frr_each (zebra_neigh_db, nh_table, n)
		zl3vni_print_nh_hash(&wctx, n);

	if (json)
		json_object_object_add(json, vni_str, json_evpn);
}

static void zl3vni_print_nh_hash_all_vni(struct hash_bucket *bucket,
					 void **args)
{
	struct vty *vty = NULL;
	json_object *json = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	vty = (struct vty *)args[0];
	json = (struct json_object *)args[1];

	zl3vni = (struct zebra_l3vni *)bucket->data;

	zl3vni_print_nh_all_table(zl3vni->nh_table, zl3vni->vni, vty, json);
}

static void zl3vni_print_rmac_hash_all_vni(struct hash_bucket *bucket,
					   void **args)
{
	struct vty *vty = NULL;
	json_object *json = NULL;
	json_object *json_evpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;
	uint32_t num_rmacs;
	struct rmac_walk_ctx wctx;
	char vni_str[VNI_STR_LEN];

	vty = (struct vty *)args[0];
	json = (struct json_object *)args[1];

	zl3vni = (struct zebra_l3vni *)bucket->data;

	num_rmacs = hashcount(zl3vni->rmac_table);
	if (!num_rmacs)
		return;

	if (json) {
		json_evpn = json_object_new_object();
		snprintf(vni_str, VNI_STR_LEN, "%u", zl3vni->vni);
	}

	if (json == NULL) {
		vty_out(vty, "\nVNI %u #RMACs %u\n\n", zl3vni->vni, num_rmacs);
		vty_out(vty, "%-17s %-39s\n", "RMAC", "Remote VTEP");
	} else
		json_object_int_add(json_evpn, "numRmacs", num_rmacs);

	/* assign per-vni to wctx->json object to fill macs
	 * under the vni. Re-assign primary json object to fill
	 * next vni information.
	 */
	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json_evpn;
	hash_iterate(zl3vni->rmac_table, zl3vni_print_rmac_hash, &wctx);
	if (json)
		json_object_object_add(json, vni_str, json_evpn);
}

static void zl3vni_print_rmac_hash(struct hash_bucket *bucket, void *ctx)
{
	struct zebra_mac *zrmac = NULL;
	struct rmac_walk_ctx *wctx = NULL;
	struct vty *vty = NULL;
	struct json_object *json = NULL;
	struct json_object *json_rmac = NULL;
	char buf[PREFIX_STRLEN];

	wctx = (struct rmac_walk_ctx *)ctx;
	vty = wctx->vty;
	json = wctx->json;
	if (json)
		json_rmac = json_object_new_object();
	zrmac = (struct zebra_mac *)bucket->data;

	if (!json) {
		vty_out(vty, "%-17s %-39pIA\n", prefix_mac2str(&zrmac->macaddr, buf, sizeof(buf)),
			&zrmac->fwd_info.r_vtep_ip);
	} else {
		json_object_string_add(
			json_rmac, "routerMac",
			prefix_mac2str(&zrmac->macaddr, buf, sizeof(buf)));
		json_object_string_addf(json_rmac, "vtepIp", "%pIA", &zrmac->fwd_info.r_vtep_ip);
		json_object_object_add(
			json, prefix_mac2str(&zrmac->macaddr, buf, sizeof(buf)),
			json_rmac);
	}
}

/* print a specific L3 VNI entry */
static void zl3vni_print(struct zebra_l3vni *zl3vni, void **ctx)
{
	char buf[PREFIX_STRLEN];
	struct vty *vty = NULL;
	json_object *json = NULL;
	struct zebra_evpn *zevpn = NULL;
	json_object *json_evpn_list = NULL;
	struct listnode *node = NULL, *nnode = NULL;

	vty = ctx[0];
	json = ctx[1];

	if (!json) {
		vty_out(vty, "VNI: %u\n", zl3vni->vni);
		vty_out(vty, "  Type: %s\n", "L3");
		vty_out(vty, "  Tenant VRF: %s\n", zl3vni_vrf_name(zl3vni));
		vty_out(vty, "  Vlan: %u\n", zl3vni->vid);
		vty_out(vty, "  Bridge: %s\n",
			zl3vni->bridge_if ? zl3vni->bridge_if->name : "-");
		vty_out(vty, "  Local Vtep Ip: %pIA\n", &zl3vni->originator_ip);
		vty_out(vty, "  Vxlan-Intf: %s\n", zl3vni_overlay_if_name(zl3vni));
		vty_out(vty, "  SVI-If: %s\n", zl3vni_svi_if_name(zl3vni));
		vty_out(vty, "  State: %s\n", zl3vni_state2str(zl3vni));
		vty_out(vty, "  VNI Filter: %s\n",
			CHECK_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY)
				? "prefix-routes-only"
				: "none");
		vty_out(vty, "  System MAC: %s\n",
			zl3vni_sysmac2str(zl3vni, buf, sizeof(buf)));
		vty_out(vty, "  Router MAC: %s\n",
			zl3vni_rmac2str(zl3vni, buf, sizeof(buf)));
		vty_out(vty,
			"  Number of MACs (local and remote) known for this VNI: %lu\n",
			hashcount(zl3vni->rmac_table));
		vty_out(vty,
			"  Number of ARPs (IPv4 and IPv6, local and remote) known for this VNI: %zu\n",
			zebra_neigh_db_count(zl3vni->nh_table));
		vty_out(vty, "  L2 VNIs: ");
		for (ALL_LIST_ELEMENTS(zl3vni->l2vnis, node, nnode, zevpn))
			vty_out(vty, "%u ", zevpn->evi);
		vty_out(vty, "\n");
	} else {
		json_evpn_list = json_object_new_array();
		json_object_int_add(json, "vni", zl3vni->vni);
		json_object_string_add(json, "type", "L3");
		json_object_string_add(json, "tenantVrf",
				       zl3vni_vrf_name(zl3vni));
		json_object_int_add(json, "vlan", zl3vni->vid);
		json_object_string_add(json, "bridge",
				       zl3vni->bridge_if ? zl3vni->bridge_if->name : "-");
		json_object_string_addf(json, "localVtepIp", "%pIA", &zl3vni->originator_ip);
		json_object_string_add(json, "vxlanIntf", zl3vni_overlay_if_name(zl3vni));
		json_object_string_add(json, "sviIntf",
				       zl3vni_svi_if_name(zl3vni));
		json_object_string_add(json, "state", zl3vni_state2str(zl3vni));
		json_object_string_add(
			json, "sysMac",
			zl3vni_sysmac2str(zl3vni, buf, sizeof(buf)));
		json_object_string_add(
			json, "routerMac",
			zl3vni_rmac2str(zl3vni, buf, sizeof(buf)));
		json_object_string_add(
			json, "vniFilter",
			CHECK_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY)
				? "prefix-routes-only"
				: "none");
		for (ALL_LIST_ELEMENTS(zl3vni->l2vnis, node, nnode, zevpn))
			json_object_array_add(json_evpn_list, json_object_new_int(zevpn->evi));
		json_object_int_add(json, "numMacs",
				    hashcount(zl3vni->rmac_table));
		json_object_int_add(json, "numArpNd", zebra_neigh_db_count(zl3vni->nh_table));
		json_object_object_add(json, "l2Vnis", json_evpn_list);
	}
}

/* print a L3 VNI hash entry */
static void zl3vni_print_hash(struct hash_bucket *bucket, void *ctx[])
{
	struct vty *vty = NULL;
	json_object *json = NULL;
	json_object *json_evpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	vty = (struct vty *)ctx[0];
	json = (json_object *)ctx[1];

	zl3vni = (struct zebra_l3vni *)bucket->data;

	if (!json) {
		/* clang-format off */
		vty_out(vty,
			"%-10u %-4s %-21s %-8lu %-8zu %-15s %-15s %-10u %-37s\n",
			zl3vni->vni, "L3",
			zl3vni_overlay_if_name(zl3vni),
			hashcount(zl3vni->rmac_table),
			zebra_neigh_db_count(zl3vni->nh_table), "n/a",
			zl3vni_vrf_name(zl3vni), zl3vni->vid,
			zl3vni->bridge_if ? zl3vni->bridge_if->name : "-");
		/* clang-format on */
	} else {
		char vni_str[VNI_STR_LEN];

		snprintf(vni_str, VNI_STR_LEN, "%u", zl3vni->vni);
		json_evpn = json_object_new_object();
		json_object_int_add(json_evpn, "vni", zl3vni->vni);
		json_object_string_add(json_evpn, "vxlanIf", zl3vni_overlay_if_name(zl3vni));
		json_object_int_add(json_evpn, "vlan", zl3vni->vid);
		json_object_string_add(json_evpn, "bridge",
				       (zl3vni->bridge_if ? zl3vni->bridge_if->name : "-"));
		json_object_int_add(json_evpn, "numMacs",
				    hashcount(zl3vni->rmac_table));
		json_object_int_add(json_evpn, "numArpNd", zebra_neigh_db_count(zl3vni->nh_table));
		json_object_string_add(json_evpn, "numRemoteVteps", "n/a");
		json_object_string_add(json_evpn, "type", "L3");
		json_object_string_add(json_evpn, "tenantVrf",
				       zl3vni_vrf_name(zl3vni));
		json_object_object_add(json, vni_str, json_evpn);
	}
}

/* print a L3 VNI hash entry in detail*/
static void zl3vni_print_hash_detail(struct hash_bucket *bucket, void *data)
{
	struct vty *vty = NULL;
	struct zebra_l3vni *zl3vni = NULL;
	json_object *json_array = NULL;
	bool use_json = false;
	struct zebra_evpn_show *zes = data;

	vty = zes->vty;
	json_array = zes->json;
	use_json = zes->use_json;

	zl3vni = (struct zebra_l3vni *)bucket->data;

	zebra_vxlan_print_vni(vty, zes->zvrf, zl3vni->vni,
		use_json, json_array);

	if (!use_json)
		vty_out(vty, "\n");
}

int zebra_evpn_vxlan_del(struct zebra_evpn *zevpn)
{
	zevpn->vid = 0;
	zevpn_overlay_if_set(zevpn, zevpn->overlay_if, false /* set */);
	zevpn_bridge_if_set(zevpn, zevpn->bridge_if, false /* set */);

	/* Remove references to the BUM mcast grp */
	zebra_vxlan_sg_deref(&zevpn->originator_ip, zevpn->dp_data.vxlan.mcast_grp);

	return zebra_evpn_del(zevpn);
}

static int zevpn_build_vni_hash_table(struct zebra_if *zif,
				      struct zebra_vxlan_vni *vnip, void *arg)
{
	vni_t vni;
	struct zebra_evpn *zevpn;
	struct zebra_l3vni *zl3vni;
	struct interface *ifp;
	struct zebra_l2info_vxlan *vxl;
	struct interface *br_if;

	ifp = zif->ifp;
	vxl = &zif->l2info.vxl;
	vni = vnip->vni;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Build vni table for vni %u for Intf %s", vni,
			   ifp->name);

	/* L3-VNI and L2-VNI are handled separately */
	zl3vni = zl3vni_lookup(vni);
	if (zl3vni) {

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"create L3-VNI hash for Intf %s(%u) L3-VNI %u",
				ifp->name, ifp->ifindex, vni);

		frrtrace(4, frr_zebra, zevpn_build_vni_hash, vni, ifp->name, ifp->ifindex, 1);

		/* associate with vxlan_if */
		zl3vni->originator_ip = vxl->vtep_ip;
		zl3vni->overlay_if = ifp;

		/*
		 * we need to associate with SVI.
		 * we can associate with svi-if only after association
		 * with vxlan-intf is complete
		 */
		zl3vni->svi_if = zl3vni_map_to_svi_if(zl3vni);

		/* Associate l3vni to mac-vlan and extract VRR MAC */
		zl3vni->mac_vlan_if = zl3vni_map_to_mac_vlan_if(zl3vni);

		zl3vni->vid = vnip->access_vlan;
		br_if = zif->brslave_info.br_if;
		zl3vni_bridge_if_set(zl3vni, br_if, true /* set */);

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"create l3vni %u svi_if %s mac_vlan_if %s", vni,
				zl3vni->svi_if ? zl3vni->svi_if->name : "NIL",
				zl3vni->mac_vlan_if ? zl3vni->mac_vlan_if->name
						    : "NIL");

		frrtrace(3, frr_zebra, zevpn_build_l3vni_hash, vni,
			 zl3vni->svi_if ? zl3vni->svi_if->name : "NIL",
			 zl3vni->mac_vlan_if ? zl3vni->mac_vlan_if->name : "NIL");

		if (is_l3vni_oper_up(zl3vni))
			zebra_vxlan_process_l3vni_oper_up(zl3vni);

	} else {
		struct interface *vlan_if = NULL;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Create L2-VNI hash for intf %s(%u) L2-VNI %u local IP %pIA",
				ifp->name, ifp->ifindex, vni, &vxl->vtep_ip);

		frrtrace(4, frr_zebra, zevpn_build_l2vni_hash, vni, ifp->name, ifp->ifindex,
			 &vxl->vtep_ip);

		/*
		 * EVPN hash entry is expected to exist, if the BGP process is
		 * killed
		 */
		zevpn = zebra_evpn_lookup(vni);
		if (zevpn) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("EVPN hash already present for IF %s(%u) L2-VNI %u",
					   ifp->name, ifp->ifindex, vni);

			frrtrace(4, frr_zebra, zevpn_build_vni_hash, vni, ifp->name, ifp->ifindex,
				 2);

			/*
			 * Inform BGP if intf is up and mapped to
			 * bridge.
			 */
			if (if_is_operative(ifp) && zif->brslave_info.br_if)
				zebra_evpn_send_add_to_client(zevpn);

			/* Send Local MAC-entries to client */
			zebra_evpn_send_mac_list_to_client(zevpn);

			/* Send Loval Neighbor entries to client */
			zebra_evpn_send_neigh_to_client(zevpn);
		} else {
			zevpn = zebra_evpn_add(vni, &zebra_evpn_vxlan_dp);
			if (!zevpn) {
				if (IS_ZEBRA_DEBUG_VXLAN)
					zlog_debug("Failed to add EVPN hash, IF %s(%u) L2-VNI %u",
						   ifp->name, ifp->ifindex, vni);

				frrtrace(4, frr_zebra, zevpn_build_vni_hash, vni, ifp->name,
					 ifp->ifindex, 3);

				return 0;
			}

			if (!ipaddr_is_same(&zevpn->originator_ip, &vxl->vtep_ip) ||
			    !IPV4_ADDR_SAME(&zevpn->dp_data.vxlan.mcast_grp, &vnip->mcast_grp)) {
				zebra_vxlan_sg_deref(&zevpn->originator_ip,
						     zevpn->dp_data.vxlan.mcast_grp);
				zebra_vxlan_sg_ref(&vxl->vtep_ip, vnip->mcast_grp);
				zevpn->originator_ip = vxl->vtep_ip;
				zevpn->dp_data.vxlan.mcast_grp = vnip->mcast_grp;
				/* on local vtep-ip check if ES
				 * orig-ip needs to be updated
				 */
				zebra_evpn_es_set_base_evpn(zevpn);
			}
			zevpn_overlay_if_set(zevpn, ifp, true /* set */);
			br_if = zif->brslave_info.br_if;
			zevpn_bridge_if_set(zevpn, br_if, true /* set */);
			vlan_if = zvid_map_to_svi(vnip->access_vlan, br_if);
			if (vlan_if) {
				zevpn->vid = vnip->access_vlan;
				zevpn->svi_if = vlan_if;
				zevpn->vrf_id = vlan_if->vrf->vrf_id;
				zl3vni = zl3vni_from_vrf(vlan_if->vrf->vrf_id);
				if (zl3vni)
					listnode_add_sort(zl3vni->l2vnis,
							  zevpn);
			}

			/*
			 * Inform BGP if intf is up and mapped to
			 * bridge.
			 */
			if (if_is_operative(ifp) && zif->brslave_info.br_if)
				zebra_evpn_send_add_to_client(zevpn);
		}
	}

	return 0;
}

static int zevpn_build_hash_table_zns(struct interface *ifp, void *arg)
{
	struct zebra_vrf *zvrf = arg;
	struct zebra_if *zif;
	struct zebra_l2info_vxlan *vxl;

	zif = ifp->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;

	vxl = &zif->l2info.vxl;
	/* link of VXLAN interface should be in zebra_evpn_vrf */
	if (zvrf->zns->ns_id != vxl->link_nsid) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Intf %s(%u) link not in same namespace as BGP EVPN core instance",
				   ifp->name, ifp->ifindex);
		frrtrace(2, frr_zebra, intf_in_different_ns, ifp->name, ifp->ifindex);
		goto done;
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Building vni table for %s-if %s",
			   IS_ZEBRA_VXLAN_IF_VNI(zif) ? "vni" : "svd", ifp->name);

	frrtrace(2, frr_zebra, building_vni_table, IS_ZEBRA_VXLAN_IF_VNI(zif) ? "vni" : "svd",
		 ifp->name);

	zebra_vxlan_if_vni_iterate(zif, zevpn_build_vni_hash_table, NULL);

done:
	return NS_WALK_CONTINUE;
}

/*
 * Build the VNI hash table by going over the VxLAN interfaces. This
 * is called when EVPN (advertise-all-vni) is enabled.
 */

static void zevpn_build_hash_table(void)
{
	struct zebra_vrf *zvrf;

	zvrf = zebra_vrf_get_evpn();
	if (zvrf == NULL)
		return;

	zebra_ns_ifp_walk_all(zevpn_build_hash_table_zns, zvrf);
}

/*
 * Cleanup EVPN/VTEP and update kernel
 */
static void zebra_evpn_vxlan_cleanup_all(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	zevpn = (struct zebra_evpn *)bucket->data;

	/* remove l2vni from l2vni's tenant-vrf l3-vni list */
	zl3vni = zl3vni_from_vrf(zevpn->vrf_id);
	if (zl3vni)
		listnode_delete(zl3vni->l2vnis, zevpn);

	zebra_evpn_cleanup_all(bucket, arg);
}

/* cleanup L3VNI */
static void zl3vni_cleanup_all(struct hash_bucket *bucket, void *args)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = (struct zebra_l3vni *)bucket->data;

	zebra_vxlan_process_l3vni_oper_down(zl3vni);
}

static void rb_find_or_add_host(struct host_rb_tree_entry *hrbe,
				const struct prefix *host)
{
	struct host_rb_entry lookup;
	struct host_rb_entry *hle;

	memset(&lookup, 0, sizeof(lookup));
	memcpy(&lookup.p, host, sizeof(*host));

	hle = RB_FIND(host_rb_tree_entry, hrbe, &lookup);
	if (hle) {
		/* never pathcount evpn A-D / MH routes because zebra is not aware
		 * of specific paths. ADD operations are considered to be upsert
		 * leading to path count increasing without ever decreasing. A single
		 * DEL operation should fully remove the prefix from the next-hop.
		 */
		if (host->family == AF_EVPN &&
		    ((const struct prefix_evpn *)host)->prefix.route_type == BGP_EVPN_AD_ROUTE)
			return;

		hle->pathcnt++;
		return;
	}

	hle = XCALLOC(MTYPE_HOST_PREFIX, sizeof(struct host_rb_entry));
	memcpy(hle, &lookup, sizeof(lookup));
	hle->pathcnt = 1;

	RB_INSERT(host_rb_tree_entry, hrbe, hle);
}

static void rb_delete_host(struct host_rb_tree_entry *hrbe, struct prefix *host)
{
	struct host_rb_entry lookup;
	struct host_rb_entry *hle;

	memset(&lookup, 0, sizeof(lookup));
	memcpy(&lookup.p, host, sizeof(*host));

	hle = RB_FIND(host_rb_tree_entry, hrbe, &lookup);
	if (hle) {
		hle->pathcnt--;
		if (hle->pathcnt == 0) {
			RB_REMOVE(host_rb_tree_entry, hrbe, hle);
			XFREE(MTYPE_HOST_PREFIX, hle);
		}
	}

	return;
}

/*
 * Look up MAC hash entry.
 */
static struct zebra_mac *zl3vni_rmac_lookup(struct zebra_l3vni *zl3vni,
					    const struct ethaddr *rmac)
{
	struct zebra_mac tmp;
	struct zebra_mac *pmac;

	memset(&tmp, 0, sizeof(tmp));
	memcpy(&tmp.macaddr, rmac, ETH_ALEN);
	pmac = hash_lookup(zl3vni->rmac_table, &tmp);

	return pmac;
}

/*
 * Callback to allocate RMAC hash entry.
 */
static void *zl3vni_rmac_alloc(void *p)
{
	const struct zebra_mac *tmp_rmac = p;
	struct zebra_mac *zrmac;

	zrmac = XCALLOC(MTYPE_L3VNI_MAC, sizeof(struct zebra_mac));
	*zrmac = *tmp_rmac;

	return ((void *)zrmac);
}

/*
 * Add RMAC entry to l3-vni
 */
static struct zebra_mac *zl3vni_rmac_add(struct zebra_l3vni *zl3vni,
					 const struct ethaddr *rmac)
{
	struct zebra_mac tmp_rmac;
	struct zebra_mac *zrmac = NULL;

	memset(&tmp_rmac, 0, sizeof(tmp_rmac));
	memcpy(&tmp_rmac.macaddr, rmac, ETH_ALEN);
	zrmac = hash_get(zl3vni->rmac_table, &tmp_rmac, zl3vni_rmac_alloc);
	zrmac->nh_list = list_new();
	zrmac->nh_list->cmp = (int (*)(void *, void *))l3vni_rmac_nh_list_cmp;
	zrmac->nh_list->del = (void (*)(void *))l3vni_rmac_nh_free;

	SET_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE);
	SET_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE_RMAC);

	zrmac->gr_refresh_time = monotime(NULL);

	return zrmac;
}

/*
 * Delete MAC entry.
 */
static int zl3vni_rmac_del(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac)
{
	struct zebra_mac *tmp_rmac;

	/* free the list of nh list*/
	list_delete(&zrmac->nh_list);

	tmp_rmac = hash_release(zl3vni->rmac_table, zrmac);
	XFREE(MTYPE_L3VNI_MAC, tmp_rmac);

	return 0;
}

/*
 * Access VLAN to install the router MACs of the L3VNI with: only
 * meaningful when its vxlan interface is enslaved to a VLAN-aware bridge,
 * and 0 otherwise.
 */
static vlanid_t zl3vni_access_vid(const struct zebra_l3vni *zl3vni)
{
	const struct zebra_vxlan_vni *vni;
	const struct zebra_if *zif, *br_zif;

	if (!zl3vni->overlay_if)
		return 0;

	zif = zl3vni->overlay_if->info;
	if (!zif || !zif->brslave_info.br_if)
		return 0;

	br_zif = zif->brslave_info.br_if->info;
	if (!br_zif || !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif))
		return 0;

	vni = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
	if (!vni)
		return 0;

	return vni->access_vlan;
}

/*
 * Install remote RMAC into the forwarding plane.
 */
static int zl3vni_rmac_install(struct zebra_l3vni *zl3vni,
			       struct zebra_mac *zrmac)
{
	if (!(CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE))
	    || !(CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE_RMAC)))
		return 0;

	return zl3vni->dp->l3_rmac_install(zl3vni, zrmac);
}

/*
 * Remove a remote RMAC from the forwarding plane, from the kernel alone
 * with `skip_fpm`.
 */
static int zl3vni_rmac_remove(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac, bool skip_fpm)
{
	if (!(CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE))
	    || !(CHECK_FLAG(zrmac->flags, ZEBRA_MAC_REMOTE_RMAC)))
		return 0;

	return zl3vni->dp->l3_rmac_uninstall(zl3vni, zrmac, skip_fpm);
}

/*
 * Uninstall remote RMAC from the forwarding plane.
 */
static int zl3vni_rmac_uninstall(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac)
{
	return zl3vni_rmac_remove(zl3vni, zrmac, false /*skip_fpm*/);
}

struct zl3vni_rmac_vid_walk {
	struct zebra_l3vni *zl3vni;
	vlanid_t vid;
	bool install;
};

static void zl3vni_rmac_vid_update_hash(struct hash_bucket *bucket, void *arg)
{
	struct zl3vni_rmac_vid_walk *wctx = arg;
	struct zebra_mac *zrmac = bucket->data;

	/* `zl3vni_rmac_install()` moves it to the current VLAN. */
	if (CHECK_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_INSTALLED)) {
		if (zrmac->rmac_vid != wctx->vid)
			zl3vni_rmac_install(wctx->zl3vni, zrmac);
	} else if (wctx->install)
		zl3vni_rmac_install(wctx->zl3vni, zrmac);
}

/*
 * Move the installed router MACs to the current access VLAN of the L3VNI,
 * after an access VLAN change or a VLAN filtering change of the bridge.
 * They stay installed while the L3VNI is down, so whatever its state.
 * With `install`, also install the ones not installed (flushed by the
 * kernel, see `zl3vni_rmac_flushed()`), while the vxlan interface is up.
 */
static void zl3vni_rmac_vid_update(struct zebra_l3vni *zl3vni, bool install)
{
	struct zl3vni_rmac_vid_walk wctx = {
		.zl3vni = zl3vni,
		.vid = zl3vni_access_vid(zl3vni),
	};

	/* Installed on the vxlan interface (moved by `zl3vni_rmac_install()`). */
	if (!zl3vni->overlay_if)
		return;

	wctx.install = install && if_is_operative(zl3vni->overlay_if);
	hash_iterate(zl3vni->rmac_table, zl3vni_rmac_vid_update_hash, &wctx);
}

static void zl3vni_rmac_flushed_hash(struct hash_bucket *bucket, void *arg)
{
	struct zebra_l3vni *zl3vni = arg;
	struct zebra_mac *zrmac = bucket->data;
	const struct zebra_if *zif = zl3vni->overlay_if->info;
	const struct zebra_vxlan_vni *vni;

	if (!CHECK_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_INSTALLED))
		return;

	UNSET_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_INSTALLED);

	vni = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
	if (!vni)
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("L3VNI %u RMAC %pEA flushed by the kernel, removing it from the FPM",
			   zl3vni->vni, &zrmac->macaddr);

	dplane_rem_mac_net_del(zl3vni->overlay_if, zif->brslave_info.br_if, zrmac->rmac_vid,
			       &zrmac->macaddr, vni->vni, &zrmac->fwd_info.r_vtep_ip, 0 /*nhg_id*/,
			       true /*skip_kernel*/);
}

/*
 * The vxlan interface of the L3VNI went down: the kernel flushed the router
 * MACs from it (they are not sticky), keeping the bridge's entries, so
 * their removal, when BGP withdraws them, fails and would never reach the
 * FPM. Send the FPM their removal on its own, and mark them not installed:
 * installed again when the L3VNI comes back up.
 */
static void zl3vni_rmac_flushed(struct zebra_l3vni *zl3vni)
{
	const struct zebra_if *zif;

	if (!zl3vni->overlay_if || if_is_operative(zl3vni->overlay_if))
		return;

	zif = zl3vni->overlay_if->info;
	if (!zif || !zif->brslave_info.br_if)
		return;

	hash_iterate(zl3vni->rmac_table, zl3vni_rmac_flushed_hash, zl3vni);
}

struct zl3vni_bridge_walk {
	const struct interface *br_if;
};

static void zl3vni_bridge_vlan_aware_walk(struct hash_bucket *bucket, void *arg)
{
	struct zl3vni_bridge_walk *wctx = arg;
	struct zebra_l3vni *zl3vni = bucket->data;
	const struct zebra_if *zif;
	struct interface *svi_if;

	if (!zl3vni->overlay_if)
		return;

	zif = zl3vni->overlay_if->info;
	if (!zif || zif->brslave_info.br_if != wctx->br_if)
		return;

	zl3vni_rmac_vid_update(zl3vni, false /*install*/);

	/*
	 * The SVI changes too (the VLAN device of the access VLAN, or the
	 * bridge itself): move the L3VNI to it like an access VLAN change
	 * does, its next hops removed from the old one first.
	 */
	svi_if = zl3vni_map_to_svi_if(zl3vni);
	if (svi_if == zl3vni->svi_if)
		return;

	zebra_vxlan_l3vni_svi_change(zl3vni);
	if (is_l3vni_oper_up(zl3vni))
		zebra_vxlan_process_l3vni_oper_down(zl3vni);
	zl3vni->svi_if = svi_if;
	zl3vni->mac_vlan_if = zl3vni_map_to_mac_vlan_if(zl3vni);
	if (is_l3vni_oper_up(zl3vni))
		zebra_vxlan_process_l3vni_oper_up(zl3vni);
}

/*
 * The VLAN filtering of the bridge `br_if` changes, and with it the access
 * VLAN the remote MACs, router MACs and flood entries of its VNIs are
 * installed with, and the SVI of the remote neighbors of its L2VNIs and of
 * its L3VNIs. Called twice, around the bridge update:
 *
 * - `install` false, before the update: remove the remote MACs with the
 *   VLAN they were installed with, and the remote neighbors from the old
 *   SVI;
 * - `install` true, after the update: install them again, and move the
 *   flood entries and the router MACs, with the new VLAN, and the remote
 *   neighbors on the new SVI, and move the L3VNIs to their new SVI.
 *
 * The router MACs record the VLAN they were installed with, like the flood
 * entries: they are only moved after the update, whatever the state of
 * their L3VNI (they stay installed while it is down). The L3VNIs record
 * their SVI (`svi_if`): they are moved after the update too. The frozen
 * duplicate MACs are not installed again.
 */
void zebra_vxlan_bridge_vlan_aware_change(const struct interface *br_if, bool install)
{
	struct zl3vni_bridge_walk wctx = { .br_if = br_if };

	zebra_evpn_bridge_vlan_aware_change(br_if, install);

	/* The router MACs are removed with the VLAN they were installed with. */
	if (install)
		hash_iterate(zrouter.l3vni_table, zl3vni_bridge_vlan_aware_walk, &wctx);
}

/*
 * Build the VTEP address stored on the RMAC forwarding entry.
 * Callers use this when the L3VNI local VTEP is IPv4.
 *
 * ::ffff:0:0/96 is rewritten to IPv4. A native IPv6 address is
 * copied unchanged; copying its last 32 bits would turn
 * 2001:db8::10 into 0.0.0.16. An IPv4 address is copied as IPv4.
 */
static void vtep_to_v4(const struct ipaddr *vtep_ip, struct ipaddr *ipv4_vtep)
{
	memset(ipv4_vtep, 0, sizeof(*ipv4_vtep));

	if (IS_IPADDR_V6(vtep_ip)) {
		if (IS_MAPPED_IPV6(&vtep_ip->ipaddr_v6)) {
			ipv4_vtep->ipa_type = IPADDR_V4;
			ipv4_mapped_ipv6_to_ipv4(&vtep_ip->ipaddr_v6, &ipv4_vtep->ipaddr_v4);
		} else {
			*ipv4_vtep = *vtep_ip;
		}

		return;
	}

	ipv4_vtep->ipa_type = IPADDR_V4;
	ipv4_vtep->ipaddr_v4 = vtep_ip->ipaddr_v4;
}

/*
 * Get the remote VTEP IP the RMAC is programmed against.
 *
 * If the L3VNI local VTEP-IP is IPv4, map the remote VTEP to IPv4. If the
 * local VTEP-IP is implicit (the kernel defaults to IPv4), map the remote VTEP
 * to IPv4 only if it is an IPv4-mapped IPv6 address. Otherwise, use it as is.
 */
static void zl3vni_rmac_vtep_ip_get(const struct zebra_l3vni *zl3vni, const struct ipaddr *vtep_ip,
				    struct ipaddr *rmac_vtep_ip)
{
	if (IS_IPADDR_V4(&zl3vni->originator_ip) ||
	    (IS_IPADDR_NONE(&zl3vni->originator_ip) && IS_IPADDR_V6(vtep_ip) &&
	     IS_MAPPED_IPV6(&vtep_ip->ipaddr_v6)))
		vtep_to_v4(vtep_ip, rmac_vtep_ip);
	else
		*rmac_vtep_ip = *vtep_ip;
}

/* handle rmac add */
static int zl3vni_remote_rmac_add(struct zebra_l3vni *zl3vni,
				  const struct ethaddr *rmac,
				  const struct ipaddr *vtep_ip)
{
	struct zebra_mac *zrmac = NULL;
	struct ipaddr *vtep = NULL;
	struct ipaddr ip_vtep;

	/*
	 * Local VTEP is IPv4: rewrite only an IPv4-mapped remote.
	 * A native IPv6 remote is kept. Any remote is kept when the
	 * local VTEP is not IPv4.
	 */
	zl3vni_rmac_vtep_ip_get(zl3vni, vtep_ip, &ip_vtep);

	zrmac = zl3vni_rmac_lookup(zl3vni, rmac);
	if (!zrmac) {
		 /* Create the RMAC entry, or update its vtep, if necessary. */
		zrmac = zl3vni_rmac_add(zl3vni, rmac);
		if (!zrmac) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("Failed to add RMAC %pEA L3VNI %u Remote VTEP %pIA",
					   rmac, zl3vni->vni, vtep_ip);
			return -1;
		}

		frrtrace(4, frr_zebra, l3vni_remote_rmac, 1, zl3vni->vni, vtep_ip, rmac);

		memset(&zrmac->fwd_info, 0, sizeof(zrmac->fwd_info));
		zrmac->fwd_info.r_vtep_ip = ip_vtep;

		vtep = XCALLOC(MTYPE_EVPN_VTEP, sizeof(struct ipaddr));
		memcpy(vtep, vtep_ip, sizeof(struct ipaddr));
		if (!listnode_add_sort_nodup(zrmac->nh_list, (void *)vtep))
			XFREE(MTYPE_EVPN_VTEP, vtep);

		/* Send RMAC for FPM processing */
		hook_call(zebra_rmac_update, zrmac, zl3vni, false,
			  "new RMAC added");

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s RMAC %pEA L3VNI %u Remote VTEP %pIA add", __func__, rmac,
				   zl3vni->vni, &ip_vtep);

		/* install rmac in kernel */
		zl3vni_rmac_install(zl3vni, zrmac);
	} else {
		zrmac->gr_refresh_time = monotime(NULL);

		if (!ipaddr_is_same(&zrmac->fwd_info.r_vtep_ip, &ip_vtep)) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("L3VNI %u Remote VTEP change(%pIA -> %pIA) for RMAC %pEA",
					   zl3vni->vni, &zrmac->fwd_info.r_vtep_ip, vtep_ip, rmac);

			frrtrace(4, frr_zebra, l3vni_remote_rmac_update, zl3vni->vni,
				 &zrmac->fwd_info.r_vtep_ip, (struct ipaddr *)vtep_ip, rmac);

			zrmac->fwd_info.r_vtep_ip = ip_vtep;

			/* Send RMAC for FPM processing */
			hook_call(zebra_rmac_update, zrmac, zl3vni, false, "RMAC changed");

			/* install rmac in kernel */
			zl3vni_rmac_install(zl3vni, zrmac);
		}

		vtep = XCALLOC(MTYPE_EVPN_VTEP, sizeof(struct ipaddr));
		memcpy(vtep, vtep_ip, sizeof(struct ipaddr));
		if (!listnode_add_sort_nodup(zrmac->nh_list, (void *)vtep))
			XFREE(MTYPE_EVPN_VTEP, vtep);
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s L3VNI %u VTEP %pIA nh_list count %u", __func__, zl3vni->vni,
				   vtep_ip, listcount(zrmac->nh_list));
	}

	return 0;
}


/* handle rmac delete */
static void zl3vni_remote_rmac_del(struct zebra_l3vni *zl3vni,
				   struct zebra_mac *zrmac,
				   struct ipaddr *vtep_ip)
{
	struct ipaddr ip_vtep;
	struct ipaddr found_ip_vtep;

	if (!zl3vni_nh_lookup(zl3vni, vtep_ip)) {
		zl3vni_rmac_vtep_ip_get(zl3vni, vtep_ip, &ip_vtep);

		/*
		 * remove nh from rmac's list
		 *
		 * use ipv6 still here if mapped
		 */
		l3vni_rmac_nh_list_nh_delete(zl3vni, zrmac, vtep_ip);
		/* If there are remaining entries, use IP from one */
		if (ipaddr_is_same(&zrmac->fwd_info.r_vtep_ip, &ip_vtep) &&
		    listcount(zrmac->nh_list)) {
			struct ipaddr *vtep;

			vtep = listgetdata(listhead(zrmac->nh_list));

			/* Check if mapped */
			zl3vni_rmac_vtep_ip_get(zl3vni, vtep, &found_ip_vtep);

			/* If still same, do nothing */
			if (ipaddr_is_same(&zrmac->fwd_info.r_vtep_ip, &found_ip_vtep))
				return;

			zrmac->fwd_info.r_vtep_ip = found_ip_vtep;
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("L3VNI %u Remote VTEP nh change(%pIA -> %pIA) for RMAC %pEA",
					   zl3vni->vni, vtep_ip, &zrmac->fwd_info.r_vtep_ip,
					   &zrmac->macaddr);

			frrtrace(4, frr_zebra, l3vni_remote_vtep_nh_upd, zl3vni->vni, vtep_ip,
				 &zrmac->fwd_info.r_vtep_ip, zrmac->macaddr);

			/* Send RMAC for FPM processing */
			hook_call(zebra_rmac_update, zrmac, zl3vni, false, "RMAC changed");

			/* install rmac in kernel */
			zl3vni_rmac_install(zl3vni, zrmac);
		}

		if (!listcount(zrmac->nh_list)) {
			/* uninstall from kernel */
			zl3vni_rmac_uninstall(zl3vni, zrmac);

			/* Send RMAC for FPM processing */
			hook_call(zebra_rmac_update, zrmac, zl3vni, true,
				  "RMAC deleted");

			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug(
					"L3VNI %u RMAC %pEA vtep_ip %pIA delete",
					zl3vni->vni, &zrmac->macaddr, vtep_ip);

			frrtrace(4, frr_zebra, l3vni_remote_rmac, 2, zl3vni->vni, &ip_vtep,
				 &zrmac->macaddr);

			/* del the rmac entry */
			zl3vni_rmac_del(zl3vni, zrmac);
		}
	}
}

/*
 * Common code for look up of nh hash entry.
 */
static struct zebra_neigh *_nh_lookup(struct zebra_l3vni *zl3vni,
				      const struct ipaddr *ip)
{
	struct zebra_neigh tmp;
	struct zebra_neigh *n;

	memset(&tmp, 0, sizeof(tmp));
	memcpy(&tmp.ip, ip, sizeof(struct ipaddr));

	if (zl3vni)
		n = zebra_neigh_db_find(zl3vni->nh_table, &tmp);
	else
		n = zebra_neigh_db_find(svd_nh_table, &tmp);

	return n;
}

/*
 * Look up nh hash entry on a l3-vni.
 */
static struct zebra_neigh *zl3vni_nh_lookup(struct zebra_l3vni *zl3vni,
					    const struct ipaddr *ip)
{
	return _nh_lookup(zl3vni, ip);
}

/*
 * Look up nh hash entry on a SVD.
 */
static struct zebra_neigh *svd_nh_lookup(const struct ipaddr *ip)
{
	return _nh_lookup(NULL, ip);
}

/*
 * Common code for neigh add.
 */
static struct zebra_neigh *_nh_add(struct zebra_l3vni *zl3vni,
				   const struct ipaddr *ip,
				   const struct ethaddr *mac)
{
	struct zebra_neigh *n = NULL;

	n = _nh_lookup(zl3vni, ip);
	if (!n) {
		n = XCALLOC(MTYPE_L3NEIGH, sizeof(struct zebra_neigh));
		n->ip = *ip;

		if (zl3vni)
			zebra_neigh_db_add(zl3vni->nh_table, n);
		else
			zebra_neigh_db_add(svd_nh_table, n);
	}

	assert(n);

	RB_INIT(host_rb_tree_entry, &n->host_rb);

	memcpy(&n->emac, mac, ETH_ALEN);
	SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
	SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE_NH);

	n->gr_refresh_time = monotime(NULL);

	return n;
}

/*
 * Add neighbor entry.
 */
static struct zebra_neigh *zl3vni_nh_add(struct zebra_l3vni *zl3vni,
					 const struct ipaddr *ip,
					 const struct ethaddr *mac)
{
	return _nh_add(zl3vni, ip, mac);
}

/*
 * Delete neighbor entry.
 */
static int zl3vni_nh_del(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	struct host_rb_entry *hle;

	/* Release dataplane-specific next hop state */
	if (zl3vni->dp->l3_remote_nh_del)
		zl3vni->dp->l3_remote_nh_del(zl3vni, n);

	while (!RB_EMPTY(host_rb_tree_entry, &n->host_rb)) {
		hle = RB_ROOT(host_rb_tree_entry, &n->host_rb);

		RB_REMOVE(host_rb_tree_entry, &n->host_rb, hle);
		XFREE(MTYPE_HOST_PREFIX, hle);
	}

	zebra_neigh_db_del(zl3vni->nh_table, n);
	XFREE(MTYPE_L3NEIGH, n);

	return 0;
}

/*
 * Add Single VXlan Device neighbor entry.
 */
static struct zebra_neigh *svd_nh_add(const struct ipaddr *ip,
				      const struct ethaddr *mac)
{
	return _nh_add(NULL, ip, mac);
}

/*
 * Del Single VXlan Device neighbor entry.
 */
static void svd_nh_del(struct zebra_neigh *n)
{
	if (n->refcnt > 0)
		return;

	zebra_neigh_db_del(svd_nh_table, n);
	XFREE(MTYPE_L3NEIGH, n);
}

static void svd_nh_del_terminate(struct zebra_neigh *n)
{
	n->refcnt = 0;
	XFREE(MTYPE_L3NEIGH, n);
}


/*
 * Record that a remote nh is installed on `ifp`, which may be in the
 * namespace of a VRF.
 */
static void _nh_set_installed(struct zebra_neigh *n, const struct interface *ifp)
{
	ZEBRA_NEIGH_SET_ACTIVE(n);
	n->ifindex = ifp->ifindex;
	n->ns_id = zebra_ns_lookup(ifp->vrf->vrf_id)->ns_id;
}

/*
 * If a remote nh is installed on `ifp`: the interface indexes of the
 * namespaces overlap.
 */
static bool _nh_installed_on(const struct zebra_neigh *n, const struct interface *ifp)
{
	return IS_ZEBRA_NEIGH_ACTIVE(n) && n->ifindex == ifp->ifindex &&
	       n->ns_id == zebra_ns_lookup(ifp->vrf->vrf_id)->ns_id;
}

/*
 * Common code to install remote nh as neigh into the kernel.
 *
 * An installed nh is marked active, with the interface it is installed on
 * (`ifindex`): it is removed from there, and only once, and a new FPM
 * connection gets it on that interface while it is up.
 */
static int _nh_install(struct zebra_l3vni *zl3vni, struct interface *ifp,
		       struct zebra_neigh *n)
{
	uint8_t flags;
	int ret = 0;

	if (zl3vni && !is_l3vni_oper_up(zl3vni))
		return -1;

	if (!(n->flags & ZEBRA_NEIGH_REMOTE)
	    || !(n->flags & ZEBRA_NEIGH_REMOTE_NH))
		return 0;

	flags = DPLANE_NTF_EXT_LEARNED;
	if (n->flags & ZEBRA_NEIGH_ROUTER_FLAG)
		flags |= DPLANE_NTF_ROUTER;

	frrtrace(4, frr_zebra, evpn_dplane_remote_nh_add, &n->emac, &n->ip, zl3vni->vrf_id, ifp);
	if (dplane_rem_neigh_add(ifp, &n->ip, &n->emac, flags, false /*was_static*/) ==
	    ZEBRA_DPLANE_REQUEST_FAILURE)
		return -1;

	_nh_set_installed(n, ifp);

	return ret;
}

/*
 * Common code to uninstall remote nh from the kernel, from `ifp`, the
 * interface it is installed on (NULL when it is not installed). From the
 * other dataplanes (FPM) only when the interface is down: the kernel
 * removed it then.
 */
static int _nh_uninstall(struct interface *ifp, struct zebra_neigh *n)
{
	bool installed;

	if (!(n->flags & ZEBRA_NEIGH_REMOTE)
	    || !(n->flags & ZEBRA_NEIGH_REMOTE_NH))
		return 0;

	installed = IS_ZEBRA_NEIGH_ACTIVE(n);
	ZEBRA_NEIGH_SET_INACTIVE(n);
	n->ifindex = IFINDEX_INTERNAL;

	if (!ifp || !installed)
		return 0;

	frrtrace(3, frr_zebra, evpn_dplane_remote_nh_del, &n->emac, &n->ip, ifp);
	dplane_rem_neigh_delete(ifp, &n->ip, !if_is_operative(ifp) /*skip_kernel*/);

	return 0;
}

/*
 * The interface a remote nh is installed on (`hint` if it is that one),
 * or NULL when it is not installed or the interface is gone.
 */
static struct interface *_nh_ifp(const struct zebra_neigh *n, struct interface *hint)
{
	struct zebra_ns *zns;

	if (!IS_ZEBRA_NEIGH_ACTIVE(n) || n->ifindex == IFINDEX_INTERNAL)
		return NULL;

	if (hint && _nh_installed_on(n, hint))
		return hint;

	/* Not another namespace's interface if its namespace is gone. */
	zns = zebra_ns_lookup(n->ns_id);
	if (!zns || zns->ns_id != n->ns_id)
		return NULL;

	return if_lookup_by_index_per_ns(zns, n->ifindex);
}

/*
 * Remove a remote nh installed on `ifp`, from the kernel too unless
 * `skip_kernel` (the kernel already removed it). Nothing to do if it is not
 * installed there (any more).
 */
static void _nh_remove(struct interface *ifp, struct zebra_neigh *n, bool skip_kernel)
{
	if (!_nh_installed_on(n, ifp))
		return;

	ZEBRA_NEIGH_SET_INACTIVE(n);
	n->ifindex = IFINDEX_INTERNAL;

	frrtrace(3, frr_zebra, evpn_dplane_remote_nh_del, &n->emac, &n->ip, ifp);
	dplane_rem_neigh_delete(ifp, &n->ip, skip_kernel);
}

/*
 * Install a remote nh on `ifp` again, unless it is installed there already
 * (the kernel keeps it while the interface stays up). Still installed on
 * another one (the SVI changed while the vxlan interface was down): remove
 * it from there first.
 */
static void _nh_reinstall(struct zebra_l3vni *zl3vni, struct interface *ifp, struct zebra_neigh *n)
{
	struct interface *old_ifp;

	/* Not installed until a valid router MAC is known. */
	if (is_zero_mac(&n->emac))
		return;

	if (IS_ZEBRA_NEIGH_ACTIVE(n)) {
		if (_nh_installed_on(n, ifp))
			return;

		old_ifp = _nh_ifp(n, NULL);
		if (old_ifp) {
			_nh_remove(old_ifp, n, !if_is_operative(old_ifp));
		} else {
			ZEBRA_NEIGH_SET_INACTIVE(n);
			n->ifindex = IFINDEX_INTERNAL;
		}
	}

	_nh_install(zl3vni, ifp, n);
}

/*
 * Remove the next hops installed for the L3VNI, installed again when it
 * comes back up (`zebra_vxlan_process_l3vni_oper_up()`): from the kernel
 * too while the SVI is up, only from the other dataplanes (FPM) once it is
 * down, as the kernel removed them then, and a removal would never reach
 * the FPM afterwards. With `flushed_only`, only the ones the kernel removed
 * (nothing while the SVI is up).
 *
 * The SVD next hops are shared with the other L3VNIs on the same vxlan
 * interface: left alone while it is up, only removed from the FPM once it
 * is down.
 *
 * Only the ones installed on the interface, and each one once
 * (`_nh_remove()`): the L3VNI goes down with the first of the SVI and the
 * vxlan interface going down, and is still down when the other one goes
 * down, whose next hops the kernel removes then; the other SVD backed L3VNIs
 * on the vxlan interface go down with it too.
 */
static void zl3vni_nh_uninstall_all(struct zebra_l3vni *zl3vni, bool flushed_only)
{
	struct interface *ifp;
	struct zebra_neigh *n;
	bool skip_kernel;

	ifp = zl3vni->svi_if;
	if (ifp) {
		skip_kernel = !if_is_operative(ifp);
		if (skip_kernel || !flushed_only)
			frr_each (zebra_neigh_db, zl3vni->nh_table, n)
				_nh_remove(ifp, n, skip_kernel);
	}

	if (IS_ZL3VNI_SVD_BACKED(zl3vni) && !if_is_operative(zl3vni->overlay_if))
		frr_each (zebra_neigh_db, svd_nh_table, n)
			_nh_remove(zl3vni->overlay_if, n, true /*skip_kernel*/);
}

/*
 * Install remote nh as neigh into the kernel.
 */
static int zl3vni_nh_install(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	return _nh_install(zl3vni, zl3vni->svi_if, n);
}

/*
 * Uninstall remote nh from the kernel, from the interface it was installed
 * on, if installed.
 */
static int zl3vni_nh_uninstall(struct zebra_l3vni *zl3vni,
			       struct zebra_neigh *n)
{
	return _nh_uninstall(_nh_ifp(n, zl3vni->svi_if), n);
}

/*
 * Install SVD remote nh as neigh into the kernel.
 *
 * The SVD table is shared by all the SVD backed L3VNIs, which may not all
 * use the same vxlan interface: `_nh_install()` remembers the one the entry
 * is installed on (`ifindex`), to remove it from there and to send it to a
 * new FPM connection on the same one.
 */
static int svd_nh_install(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	return _nh_install(zl3vni, zl3vni->overlay_if, n);
}

/*
 * Uninstall SVD remote nh from the kernel, from the vxlan interface it was
 * installed on, if installed.
 */
static int svd_nh_uninstall(struct zebra_l3vni *zl3vni, struct zebra_neigh *n)
{
	return _nh_uninstall(_nh_ifp(n, zl3vni->overlay_if), n);
}

static void zl3vni_rmac_install_hash(struct hash_bucket *bucket, void *ctx)
{
	zl3vni_rmac_install(ctx, bucket->data);
}

static void zl3vni_rmac_uninstall_hash(struct hash_bucket *bucket, void *ctx)
{
	zl3vni_rmac_uninstall(ctx, bucket->data);
}

/*
 * Re-map the L3VNI to its current SVI. On an access VLAN change, move
 * the remote RMACs and nh neighs off the old VLAN and SVI.
 */
void zl3vni_access_vlan_update(struct zebra_l3vni *zl3vni, struct zebra_vxlan_vni *vnip,
			       vlanid_t old_vlan)
{
	vlanid_t new_vlan = vnip->access_vlan;
	bool changed = old_vlan != new_vlan;
	struct zebra_neigh *n;

	if (changed) {
		/* RMAC uninstall takes the VLAN from vnip */
		vnip->access_vlan = old_vlan;
		hash_iterate(zl3vni->rmac_table, zl3vni_rmac_uninstall_hash, zl3vni);
		vnip->access_vlan = new_vlan;

		frr_each (zebra_neigh_db, zl3vni->nh_table, n)
			zl3vni_nh_uninstall(zl3vni, n);
	}

	zl3vni->svi_if = zl3vni_map_to_svi_if(zl3vni);

	if (!changed)
		return;

	hash_iterate(zl3vni->rmac_table, zl3vni_rmac_install_hash, zl3vni);

	frr_each (zebra_neigh_db, zl3vni->nh_table, n)
		if (!is_zero_mac(&n->emac))
			zl3vni_nh_install(zl3vni, n);
}

/* Check for stale RMAC and delete if exists */
static void zl3vni_check_del_rmac(struct zebra_l3vni *zl3vni, const struct ethaddr old_rmac,
				  const struct ipaddr *vtep_ip)
{
	struct zebra_mac *zrmac = NULL;
	struct ipaddr ip_vtep;

	zrmac = zl3vni_rmac_lookup(zl3vni, &old_rmac);
	if (!zrmac) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L3VNI %u RMAC %pEA is deleted from cache", zl3vni->vni,
				   &old_rmac);
		return;
	}

	/* nh_list stores each VTEP in the form it was received, so one VTEP can
	 * appear under both its IPv4 and v4-mapped IPv6 address. fwd_info is
	 * always held converted, because the dplane consumes it as-is, so every
	 * comparison below has to be made on converted values.
	 */
	zl3vni_rmac_vtep_ip_get(zl3vni, vtep_ip, &ip_vtep);

	if (listcount(zrmac->nh_list)) {
		struct ipaddr *curr_vtep = NULL;
		struct listnode *node = NULL, *nnode = NULL;

		for (ALL_LIST_ELEMENTS(zrmac->nh_list, node, nnode, curr_vtep)) {
			if (ipaddr_cmp(curr_vtep, vtep_ip) == 0)
				break;
		}
		if (node) {
			bool was_programmed;

			/* Only the VTEP we are actually forwarding to needs
			 * re-pointing. Moving off any other one would change
			 * forwarding for no reason.
			 */
			was_programmed = ipaddr_is_same(&zrmac->fwd_info.r_vtep_ip, &ip_vtep);

			l3vni_rmac_nh_free(curr_vtep);
			list_delete_node(zrmac->nh_list, node);
			/* Get the first node in the list */
			node = listhead(zrmac->nh_list);
			/* Update the forward reference vtep IP to first node in list */
			if (node && was_programmed) {
				struct ipaddr new_vtep;

				curr_vtep = listgetdata(node);

				zl3vni_rmac_vtep_ip_get(zl3vni, curr_vtep, &new_vtep);


				/* If the survivor is the same VTEP under its
				 * other address form, the dplane already has it
				 * and there is nothing to program.
				 */
				if (!ipaddr_is_same(&zrmac->fwd_info.r_vtep_ip, &new_vtep)) {
					if (IS_ZEBRA_DEBUG_VXLAN)
						zlog_debug("Updating VTEP IP %pIA", &new_vtep);

					zrmac->fwd_info.r_vtep_ip = new_vtep;

					frrtrace(4, frr_zebra, l3vni_remote_vtep_nh_upd,
						 zl3vni->vni, vtep_ip, &zrmac->fwd_info.r_vtep_ip,
						 zrmac->macaddr);

					/* Send RMAC for FPM processing */
					hook_call(zebra_rmac_update, zrmac, zl3vni, false,
						  "RMAC changed");

					/* install rmac in kernel */
					zl3vni_rmac_install(zl3vni, zrmac);
				}
			}
		}
		if (IS_ZEBRA_DEBUG_VXLAN) {
			zlog_debug("Zrmac cache nexthop list");
			for (ALL_LIST_ELEMENTS(zrmac->nh_list, node, nnode, curr_vtep))
				zlog_debug("%pIA", curr_vtep);
		}
	}

	if (!listcount(zrmac->nh_list)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L3VNI %u uninstalling old RMAC %pEA for nexthop %pIA",
				   zl3vni->vni, &old_rmac, vtep_ip);
		/* Uninstall from kernel and rmac table */
		zl3vni_rmac_uninstall(zl3vni, zrmac);

		/* Send RMAC for FPM processing */
		hook_call(zebra_rmac_update, zrmac, zl3vni, true, "RMAC deleted");

		frrtrace(4, frr_zebra, l3vni_remote_rmac, 2, zl3vni->vni, &ip_vtep,
			 &zrmac->macaddr);

		zl3vni_rmac_del(zl3vni, zrmac);
	}
}

/* Add remote vtep as a neigh entry */
static int zl3vni_remote_nh_add(struct zebra_l3vni *zl3vni,
				const struct ipaddr *vtep_ip,
				const struct ethaddr *rmac,
				const struct prefix *host_prefix)
{
	struct zebra_neigh *nh = NULL;

	/* Create the next hop entry, or update its mac, if necessary. */
	nh = zl3vni_nh_lookup(zl3vni, vtep_ip);
	if (!nh) {
		nh = zl3vni_nh_add(zl3vni, vtep_ip, rmac);
		if (!nh) {
			if (IS_ZEBRA_DEBUG_VXLAN) {
				struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);

				zlog_debug("Failed to add NH %pIA as Neigh (RMAC %pEA L3-VNI %u (%s:%u:%u)%pFX)",
					   vtep_ip, rmac, zl3vni->vni, zvrf_name(zvrf),
					   zl3vni->vrf_id, zvrf ? zvrf->table_id : 0, host_prefix);
			}
			return -1;
		}

		/* install the nh neigh in kernel */
		if (!is_zero_mac(rmac))
			zl3vni_nh_install(zl3vni, nh);
	} else if (memcmp(&nh->emac, rmac, ETH_ALEN) != 0) {
		nh->gr_refresh_time = monotime(NULL);

		/*
		 * Don't let a zero RMAC (e.g. from type-2 MAC/IP imports)
		 * overwrite a valid RMAC previously installed by a type-5
		 * prefix route.
		 */
		if (is_zero_mac(rmac)) {
			rb_find_or_add_host(&nh->host_rb, host_prefix);
			return 0;
		}

		/*
		 * The VTEP-IP is advertising a different RMAC.  If this VTEP
		 * serves multiple L3VNIs/VRFs, the per-VTEP kernel neighbor
		 * entry can only hold one RMAC, so this update may overwrite
		 * the RMAC installed by another VRF, blackholing its traffic.
		 * Warn so the operator can investigate; a single shared system
		 * MAC per VTEP avoids this entirely.
		 */
		flog_warn(EC_ZEBRA_EVPN_RMAC_CONFLICT,
			  "L3VNI %u: VTEP %pIA changed RMAC (old %pEA, new %pEA) for prefix %pFX; if this VTEP serves multiple L3VNIs/VRFs, the per-VTEP kernel neighbor entry can only hold one RMAC and traffic for other VRF(s) may be blackholed. Use a single shared system MAC per VTEP.",
			  zl3vni->vni, vtep_ip, &nh->emac, rmac, host_prefix);

		if (IS_ZEBRA_DEBUG_VXLAN) {
			struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);

			zlog_debug("L3VNI %u RMAC change(%pEA --> %pEA) for nexthop %pIA, (%s:%u:%u)%pFX",
				   zl3vni->vni, &nh->emac, rmac, vtep_ip, zvrf_name(zvrf),
				   zl3vni->vrf_id, zvrf ? zvrf->table_id : 0, host_prefix);
		}

		frrtrace(5, frr_zebra, remote_nh_add_rmac_change, zl3vni->vni, &nh->emac, rmac,
			 vtep_ip, nh->refcnt);

		zl3vni_check_del_rmac(zl3vni, nh->emac, vtep_ip);
		memcpy(&nh->emac, rmac, ETH_ALEN);
		/* install (update) the nh neigh in kernel */
		zl3vni_nh_install(zl3vni, nh);
	} else {
		nh->gr_refresh_time = monotime(NULL);
	}

	rb_find_or_add_host(&nh->host_rb, host_prefix);

	return 0;
}

/* Del remote vtep as a neigh entry */
static void zl3vni_remote_nh_del(struct zebra_l3vni *zl3vni,
				 struct zebra_neigh *nh,
				 struct prefix *host_prefix)
{
	rb_delete_host(&nh->host_rb, host_prefix);

	if (RB_EMPTY(host_rb_tree_entry, &nh->host_rb)) {
		/* uninstall from kernel */
		zl3vni_nh_uninstall(zl3vni, nh);

		/* delete the nh entry */
		zl3vni_nh_del(zl3vni, nh);
	}
}

/* Add remote vtep as a SVD neigh entry */
static int svd_remote_nh_add(struct zebra_l3vni *zl3vni,
			     const struct ipaddr *vtep_ip,
			     const struct ethaddr *rmac,
			     const struct prefix *host_prefix)
{
	struct zebra_neigh *nh = NULL;
	struct zebra_neigh *l3nh;
	struct interface *ifp;
	bool new_ref = false;

	/* SVD backed VNI check */
	if (!IS_ZL3VNI_SVD_BACKED(zl3vni))
		return 0;

	l3nh = zl3vni_nh_lookup(zl3vni, vtep_ip);
	if (!l3nh)
		return -1;

	/* Create the SVD next hop entry, or update its mac, if necessary. */
	nh = svd_nh_lookup(vtep_ip);
	if (!nh) {
		nh = svd_nh_add(vtep_ip, rmac);
		if (!nh) {
			if (IS_ZEBRA_DEBUG_VXLAN) {
				struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);

				zlog_debug("Failed to add NH %pIA as SVD Neigh (RMAC %pEA (%s:%u:%u)%pFX)",
					   vtep_ip, rmac, zvrf_name(zvrf), zl3vni->vrf_id,
					   zvrf ? zvrf->table_id : 0, host_prefix);
			}
			return -1;
		}
	}

	/* Count each L3VNI next hop once, including zero-RMAC imports. */
	if (!CHECK_FLAG(l3nh->flags, ZEBRA_NEIGH_SVD_NH_REF)) {
		nh->refcnt++;
		new_ref = true;
		SET_FLAG(l3nh->flags, ZEBRA_NEIGH_SVD_NH_REF);
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("SVD NH ADD refcnt (%u) for nexthop %pIA", nh->refcnt, vtep_ip);

	if (memcmp(&nh->emac, rmac, ETH_ALEN) != 0) {
		if (is_zero_mac(rmac))
			return 0;

		/*
		 * The same VTEP-IP is advertising a different RMAC for a
		 * different L3VNI/VRF.  The SVD neighbor table is also keyed
		 * by VTEP-IP and can only hold a single RMAC per VTEP-IP.
		 * Warn so the operator knows to use a single shared system
		 * MAC per VTEP.
		 */
		flog_warn(EC_ZEBRA_EVPN_RMAC_CONFLICT,
			  "SVD L3VNI %u: VTEP %pIA advertised conflicting RMAC (old %pEA, new %pEA) for prefix %pFX; per-VTEP neighbor table can only store one RMAC, cross-VRF routed traffic may be blackholed. Use a single shared system MAC per VTEP.",
			  zl3vni->vni, vtep_ip, &nh->emac, rmac, host_prefix);

		if (IS_ZEBRA_DEBUG_VXLAN) {
			struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);

			zlog_debug("SVD RMAC change(%pEA --> %pEA) for nexthop %pIA, (%s:%u:%u)%pFX refcnt %u",
				   &nh->emac, rmac, vtep_ip, zvrf_name(zvrf), zl3vni->vrf_id,
				   zvrf ? zvrf->table_id : 0, host_prefix, nh->refcnt);
		}

		frrtrace(5, frr_zebra, remote_nh_add_rmac_change, zl3vni->vni, &nh->emac, rmac,
			 vtep_ip, nh->refcnt);

		memcpy(&nh->emac, rmac, ETH_ALEN);

		/*
		 * Update (install) the nh neigh in kernel where it is
		 * installed: the entry is shared by the SVD backed L3VNIs, and
		 * may be installed on the vxlan interface of another one, which
		 * would lose it if it moved to this one.
		 */
		ifp = _nh_ifp(nh, zl3vni->overlay_if);
		_nh_install(zl3vni, ifp ? ifp : zl3vni->overlay_if, nh);

		return 0;
	}

	/* Install the shared nh on the first reference with a valid RMAC. */
	if (new_ref && nh->refcnt == 1 && !is_zero_mac(rmac))
		svd_nh_install(zl3vni, nh);

	return 0;
}

/* Del remote vtep as a SVD neigh entry */
static int svd_remote_nh_del(struct zebra_l3vni *zl3vni,
			     const struct ipaddr *vtep_ip)
{
	struct zebra_neigh *nh;

	/* The L3VNI may no longer have a VXLAN device when its reference is released. */
	nh = svd_nh_lookup(vtep_ip);
	if (!nh) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Failed to del NH %pIA as SVD Neigh", vtep_ip);

		return -1;
	}

	nh->refcnt--;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("SVD NH Del refcnt (%u) for nexthop %pIA",
			   nh->refcnt, vtep_ip);

	/* Last refcnt on NH, remove it completely. */
	if (nh->refcnt == 0) {
		svd_nh_uninstall(zl3vni, nh);
		svd_nh_del(nh);
	}

	return 0;
}

/* handle neigh update from kernel - the only thing of interest is to
 * readd stale entries.
 */
static int zl3vni_local_nh_add_update(struct zebra_l3vni *zl3vni,
				      struct ipaddr *ip, uint16_t state)
{
#ifdef GNU_LINUX
	struct zebra_neigh *n = NULL;

	n = zl3vni_nh_lookup(zl3vni, ip);
	if (!n)
		return 0;

	/* all next hop neigh are remote and installed by frr.
	 * If the kernel has aged this entry, re-install.
	 */
	if (state & NUD_STALE)
		zl3vni_nh_install(zl3vni, n);
#endif
	return 0;
}

/* handle neigh delete from kernel */
static int zl3vni_local_nh_del(struct zebra_l3vni *zl3vni, struct ipaddr *ip)
{
	struct zebra_neigh *n = NULL;

	n = zl3vni_nh_lookup(zl3vni, ip);
	if (!n)
		return 0;

	/* all next hop neigh are remote and installed by frr.
	 * If we get an age out notification for these neigh entries, we have to
	 * install it back
	 */
	zl3vni_nh_install(zl3vni, n);

	return 0;
}

/*
 * Hash function for L3 VNI.
 */
static unsigned int l3vni_hash_keymake(const void *p)
{
	const struct zebra_l3vni *zl3vni = p;

	return jhash_1word(zl3vni->vni, 0);
}

/*
 * Compare 2 L3 VNI hash entries.
 */
static bool l3vni_hash_cmp(const void *p1, const void *p2)
{
	const struct zebra_l3vni *zl3vni1 = p1;
	const struct zebra_l3vni *zl3vni2 = p2;

	return (zl3vni1->vni == zl3vni2->vni);
}

/*
 * Callback to allocate L3 VNI hash entry.
 */
static void *zl3vni_alloc(void *p)
{
	struct zebra_l3vni *zl3vni = NULL;
	const struct zebra_l3vni *tmp_l3vni = p;

	zl3vni = XCALLOC(MTYPE_ZL3VNI, sizeof(struct zebra_l3vni));
	zl3vni->vni = tmp_l3vni->vni;
	return ((void *)zl3vni);
}

/*
 * Look up L3 VNI hash entry.
 */
struct zebra_l3vni *zl3vni_lookup(vni_t vni)
{
	struct zebra_l3vni tmp_l3vni;
	struct zebra_l3vni *zl3vni = NULL;

	memset(&tmp_l3vni, 0, sizeof(tmp_l3vni));
	tmp_l3vni.vni = vni;
	zl3vni = hash_lookup(zrouter.l3vni_table, &tmp_l3vni);

	return zl3vni;
}

/*
 * Add L3 VNI hash entry.
 */
static struct zebra_l3vni *zl3vni_add(vni_t vni, vrf_id_t vrf_id, const struct zebra_evpn_dp *dp)
{
	struct zebra_l3vni tmp_zl3vni;
	struct zebra_l3vni *zl3vni = NULL;

	memset(&tmp_zl3vni, 0, sizeof(tmp_zl3vni));
	tmp_zl3vni.vni = vni;

	zl3vni = hash_get(zrouter.l3vni_table, &tmp_zl3vni, zl3vni_alloc);

	zl3vni->vrf_id = vrf_id;
	zl3vni->dp = dp;
	zl3vni->svi_if = NULL;
	zl3vni->overlay_if = NULL;
	zl3vni->l2vnis = list_new();
	zl3vni->l2vnis->cmp = zebra_evpn_list_cmp;

	/* Create hash table for remote RMAC */
	zl3vni->rmac_table = zebra_mac_db_create("Zebra L3-VNI RMAC-Table");

	/* Create hash table for neighbors */
	zebra_neigh_db_init(zl3vni->nh_table);

	return zl3vni;
}

/*
 * Delete L3 VNI hash entry.
 */
static int zl3vni_del(struct zebra_l3vni *zl3vni)
{
	struct zebra_l3vni *tmp_zl3vni;

	/* free the list of l2vnis */
	list_delete(&zl3vni->l2vnis);
	zl3vni->l2vnis = NULL;

	/* Free the rmac table */
	hash_clean_and_free(&zl3vni->rmac_table, NULL);

	/* Free the nh table */
	zebra_neigh_db_fini(zl3vni->nh_table);

	/* Free the VNI hash entry and allocated memory. */
	tmp_zl3vni = hash_release(zrouter.l3vni_table, zl3vni);
	XFREE(MTYPE_ZL3VNI, tmp_zl3vni);

	return 0;
}

/* Context arg for zl3vni map iteration */
struct zl3vni_map_arg {
	struct zebra_vrf *zvrf;
	struct zebra_l3vni *zl3vni;
	struct interface *ret_ifp;
};

static int zl3vni_map_to_vxlan_if_ns(struct interface *ifp, void *arg)
{
	struct zl3vni_map_arg *ctx = arg;
	struct zebra_l3vni *zl3vni = ctx->zl3vni;
	struct zebra_vrf *zvrf = ctx->zvrf;
	struct zebra_if *zif = NULL;
	struct zebra_l2info_vxlan *vxl;
	struct zebra_vxlan_vni *vni = NULL;

	/* look for vxlan-interface */

	zif = ifp->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;

	vxl = &zif->l2info.vxl;
	vni = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
	if (!vni || vni->vni != zl3vni->vni)
		goto done;

	/* link of VXLAN interface should be in zebra_evpn_vrf */
	if (zvrf->zns->ns_id != vxl->link_nsid) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Intf %s(%u) VNI %u, link not in same namespace as BGP EVPN core instance",
				   ifp->name, ifp->ifindex, vni->vni);
		goto done;
	}

	zl3vni->originator_ip = zif->l2info.vxl.vtep_ip;
	ctx->ret_ifp = ifp;

	return NS_WALK_STOP;

done:
	return NS_WALK_CONTINUE;
}

struct interface *zl3vni_map_to_vxlan_if(struct zebra_l3vni *zl3vni)
{
	struct zl3vni_map_arg arg = {};

	arg.zl3vni = zl3vni;
	arg.zvrf = zebra_vrf_get_evpn();

	if (arg.zvrf == NULL)
		return NULL;

	zebra_ns_ifp_walk_all(zl3vni_map_to_vxlan_if_ns, &arg);

	return arg.ret_ifp;
}

struct interface *zl3vni_map_to_svi_if(struct zebra_l3vni *zl3vni)
{
	struct zebra_if *zif = NULL;	   /* zebra_if for vxlan_if */
	struct zebra_vxlan_vni *vni = NULL; /* vni info in vxlan_if */

	if (!zl3vni)
		return NULL;

	if (!zl3vni->overlay_if)
		return NULL;

	zif = zl3vni->overlay_if->info;
	if (!zif)
		return NULL;

	vni = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
	if (!vni)
		return NULL;

	return zvid_map_to_svi(vni->access_vlan, zif->brslave_info.br_if);
}

struct interface *zl3vni_map_to_mac_vlan_if(struct zebra_l3vni *zl3vni)
{
	struct zebra_if *zif = NULL;	   /* zebra_if for vxlan_if */

	if (!zl3vni)
		return NULL;

	if (!zl3vni->overlay_if)
		return NULL;

	zif = zl3vni->overlay_if->info;
	if (!zif)
		return NULL;

	return zebra_evpn_map_to_macvlan(zif->brslave_info.br_if,
					 zl3vni->svi_if);
}


struct zebra_l3vni *zl3vni_from_vrf(vrf_id_t vrf_id)
{
	struct zebra_vrf *zvrf = NULL;

	zvrf = zebra_vrf_lookup_by_id(vrf_id);
	if (!zvrf)
		return NULL;

	return zl3vni_lookup(zvrf->l3vni);
}

/* loop through all vxlan-interface */
static int zl3vni_from_svi_ns(struct interface *tmp_if, void *_in_param)
{
	int found = 0;
	vni_t vni_id = 0;
	struct zebra_from_svi_param *in_param = _in_param;
	struct zebra_if *zif = NULL;

	assert(in_param);

	zif = tmp_if->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;
	if (!if_is_operative(tmp_if))
		goto done;

	if (zif->brslave_info.br_if != in_param->br_if)
		goto done;

	vni_id = zebra_vxlan_if_access_vlan_vni_find(zif, in_param->br_if);
	if (vni_id) {
		in_param->zl3vni = zl3vni_lookup(vni_id);
		found = 1;
	}

done:
	if (!found)
		return NS_WALK_CONTINUE;

	return NS_WALK_STOP;
}

/*
 * Map SVI and associated bridge to a VNI. This is invoked upon getting
 * neighbor notifications, to see if they are of interest.
 */
static struct zebra_l3vni *zl3vni_from_svi(struct interface *ifp,
					   struct interface *br_if)
{
	struct zebra_if *zif = NULL;
	vni_t vni_id = 0;
	struct zebra_if *br_zif = NULL;
	struct zebra_from_svi_param in_param = {};
	struct zebra_l2info_vlan *vl;

	if (!br_if)
		return NULL;

	/* Make sure the linked interface is a bridge. */
	if (!IS_ZEBRA_IF_BRIDGE(br_if))
		return NULL;

	in_param.br_if = br_if;

	/* Determine if bridge is VLAN-aware or not */
	br_zif = br_if->info;
	assert(br_zif);

	in_param.bridge_vlan_aware = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif);
	if (in_param.bridge_vlan_aware) {
		if (!IS_ZEBRA_IF_VLAN(ifp))
			return NULL;

		zif = ifp->info;
		assert(zif);
		vl = &zif->l2info.vl;
		in_param.vid = vl->vid;

		vni_id = zebra_l2_bridge_if_dp_id_find(br_zif, in_param.vid, &zebra_evpn_vxlan_dp);
		if (vni_id)
			return zl3vni_lookup(vni_id);

		/* Don't need to search in this case. The walk below resolves
		 * the VNI with zebra_vxlan_if_access_vlan_vni_find(), which
		 * takes no VLAN id and is only valid for vlan-unaware bridges.
		 */
		return NULL;
	}

	/* See if this interface (or interface plus VLAN Id) maps to a VxLAN */
	/* TODO: Optimize with a hash. */

	zebra_ns_ifp_walk_all(zl3vni_from_svi_ns, &in_param);

	return in_param.zl3vni;
}

vni_t vni_id_from_svi(struct interface *ifp, struct interface *br_if)
{
	vni_t vni = 0;
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	/* Check if an L3VNI belongs to this SVI interface.
	 * If not, check if an L2VNI belongs to this SVI interface.
	 */
	zl3vni = zl3vni_from_svi(ifp, br_if);
	if (zl3vni)
		vni = zl3vni->vni;
	else {
		zevpn = zebra_evpn_from_svi(ifp, br_if);
		/* Only an EVPN instance implemented with VXLAN has a VNI */
		if (zevpn && zevpn->dp == &zebra_evpn_vxlan_dp)
			vni = ZEBRA_EVPN_VXLAN_VNI(zevpn);
	}

	return vni;
}

static inline void zl3vni_get_vrr_rmac(struct zebra_l3vni *zl3vni,
				       struct ethaddr *rmac)
{
	if (!zl3vni)
		return;

	if (!is_l3vni_oper_up(zl3vni))
		return;

	if (zl3vni->mac_vlan_if && if_is_operative(zl3vni->mac_vlan_if))
		memcpy(rmac->octet, zl3vni->mac_vlan_if->hw_addr, ETH_ALEN);
}

/*
 * Inform BGP about l3-vni.
 */
static int zl3vni_send_add_to_client(struct zebra_l3vni *zl3vni)
{
	struct stream *s = NULL;
	struct zserv *client = NULL;
	struct ethaddr svi_rmac, vrr_rmac = {.octet = {0} };
	struct zebra_vrf *zvrf;
	bool is_anycast_mac = true;
	struct ipaddr local_vtep_ip;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	zvrf = zebra_vrf_lookup_by_id(zl3vni->vrf_id);
	assert(zvrf);

	/* get the svi and vrr rmac values */
	memset(&svi_rmac, 0, sizeof(svi_rmac));
	zl3vni_get_svi_rmac(zl3vni, &svi_rmac);
	zl3vni_get_vrr_rmac(zl3vni, &vrr_rmac);

	/* In absence of vrr mac use svi mac as anycast MAC value */
	if (is_zero_mac(&vrr_rmac)) {
		memcpy(&vrr_rmac, &svi_rmac, ETH_ALEN);
		is_anycast_mac = false;
	}

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	/* The message is used for both vni add and/or update like
	 * vrr mac is added for l3vni SVI.
	 */
	zclient_create_header(s, ZEBRA_L3VNI_ADD, zl3vni_vrf_id(zl3vni));
	stream_putl(s, zl3vni->vni);
	stream_put(s, &svi_rmac, sizeof(struct ethaddr));

	/* Without an explicit local address on the VXLAN interface, the kernel
	 * selects the source address and defaults to IPv4 (AF_INET). Send an
	 * unspecified IPv4 address to BGP in that case.
	 *
	 * IPv6 VTEPs with an implicit local address ("local ::") are not
	 * supported: the kernel does not report this address over netlink, so
	 * the VTEP is wrongly considered as IPv4.
	 */
	local_vtep_ip = zl3vni->originator_ip;
	if (IS_IPADDR_NONE(&local_vtep_ip)) {
		SET_IPADDR_V4(&local_vtep_ip);
		local_vtep_ip.ipaddr_v4.s_addr = INADDR_ANY;
	}
	stream_put_ipaddr(s, &local_vtep_ip);
	stream_put(s, &zl3vni->filter, sizeof(int));
	stream_putl(s, zl3vni->svi_if->ifindex);
	stream_put(s, &vrr_rmac, sizeof(struct ethaddr));
	stream_putl(s, is_anycast_mac);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send L3VNI ADD %u VRF %s RMAC %pEA VRR %pEA local-ip %pIA filter %s to %s",
			   zl3vni->vni, vrf_id_to_name(zl3vni_vrf_id(zl3vni)), &svi_rmac,
			   &vrr_rmac, &local_vtep_ip,
			   CHECK_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY) ? "prefix-routes-only"
									  : "none",
			   zebra_route_string(client->proto));

	client->l3vniadd_cnt++;
	return zserv_send_message(client, s);
}

/*
 * Inform BGP about local l3-VNI deletion.
 */
static int zl3vni_send_del_to_client(struct zebra_l3vni *zl3vni)
{
	struct stream *s = NULL;
	struct zserv *client = NULL;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, ZEBRA_L3VNI_DEL, zl3vni_vrf_id(zl3vni));
	stream_putl(s, zl3vni->vni);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send L3VNI DEL %u VRF %s to %s", zl3vni->vni,
			   vrf_id_to_name(zl3vni_vrf_id(zl3vni)),
			   zebra_route_string(client->proto));

	client->l3vnidel_cnt++;
	return zserv_send_message(client, s);
}

void zebra_vxlan_process_l3vni_oper_up(struct zebra_l3vni *zl3vni)
{
	struct zebra_neigh *n;

	if (!zl3vni)
		return;

	/*
	 * The router MACs stay installed while the L3VNI is down: move them if
	 * its access VLAN changed meanwhile (an access VLAN change takes the
	 * L3VNI down and up again), and install the ones the kernel flushed
	 * from the vxlan interface going down.
	 */
	zl3vni_rmac_vid_update(zl3vni, true /*install*/);

	/*
	 * The next hops are not installed while the L3VNI is down
	 * (`_nh_install()`), and the kernel removes them when the SVI goes
	 * down, but the entries stay until BGP withdraws them: install the
	 * ones not installed on the SVI, along with the SVD entries not
	 * installed on any vxlan interface (the ones of a vxlan interface
	 * going down are no longer installed), leaving the ones another
	 * L3VNI installed on its own vxlan interface. This is also called
	 * while the L3VNI stays up: the ones still installed are left alone.
	 */
	if (is_l3vni_oper_up(zl3vni)) {
		frr_each (zebra_neigh_db, zl3vni->nh_table, n)
			_nh_reinstall(zl3vni, zl3vni->svi_if, n);

		if (IS_ZL3VNI_SVD_BACKED(zl3vni))
			frr_each (zebra_neigh_db, svd_nh_table, n)
				if (!IS_ZEBRA_NEIGH_ACTIVE(n))
					_nh_reinstall(zl3vni, zl3vni->overlay_if, n);
	}

	/* send l3vni add to BGP */
	frrtrace(3, frr_zebra, send_l3vni_oper_to_client, zl3vni->vrf_id, zl3vni->vni, 0);
	zl3vni_send_add_to_client(zl3vni);
}

/*
 * The SVI of the L3VNI changes (an access VLAN change, or a VLAN filtering
 * change of the bridge): remove its next hops from the old one, in the
 * kernel too. They are installed on the new one when the L3VNI comes back
 * up.
 */
void zebra_vxlan_l3vni_svi_change(struct zebra_l3vni *zl3vni)
{
	zl3vni_nh_uninstall_all(zl3vni, false /*flushed_only*/);
}

void zebra_vxlan_process_l3vni_oper_down(struct zebra_l3vni *zl3vni)
{
	if (!zl3vni)
		return;

	/*
	 * Remove the next hops the kernel removed meanwhile (the SVI or vxlan
	 * interface is down) from the FPM, installed again when it comes back
	 * up, and leave the others: the L3VNI goes down and up again on
	 * changes keeping them (e.g. the bridge MAC). Also while it is already
	 * down: the other interface may go down later.
	 */
	zl3vni_nh_uninstall_all(zl3vni, true /*flushed_only*/);

	/* The same for the router MACs of a down vxlan interface. */
	zl3vni_rmac_flushed(zl3vni);

	/* send l3-vni del to BGP*/
	frrtrace(3, frr_zebra, send_l3vni_oper_to_client, zl3vni->vrf_id, zl3vni->vni, 1);
	zl3vni_send_del_to_client(zl3vni);
}

static void zevpn_add_to_l3vni_list(struct hash_bucket *bucket, void *ctxt)
{
	struct zebra_evpn *zevpn = (struct zebra_evpn *)bucket->data;
	struct zebra_l3vni *zl3vni = (struct zebra_l3vni *)ctxt;

	if (zevpn->vrf_id == zl3vni_vrf_id(zl3vni))
		listnode_add_sort(zl3vni->l2vnis, zevpn);
}

/* Helper for vni transition iterator */

struct vni_trans_ctx {
	vni_t vni;
	struct zebra_vxlan_vni *vnip;
	struct interface *ret_ifp;
};

static int vni_trans_cb(struct interface *ifp, void *arg)
{
	struct vni_trans_ctx *ctx = arg;
	struct zebra_if *zif;
	struct zebra_vxlan_vni *vnip;

	/* Find VxLAN interface for this VNI. */
	zif = ifp->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;

	vnip = zebra_vxlan_if_vni_find(zif, ctx->vni);
	if (vnip) {
		ctx->ret_ifp = ifp;
		ctx->vnip = vnip;
		return NS_WALK_STOP;
	}

done:
	return NS_WALK_CONTINUE;
}

/*
 * Handle transition of vni from l2 to l3 and vice versa.
 * This function handles only the L2VNI add/delete part of
 * the above transition.
 * L3VNI add/delete is handled by the calling functions.
 */
static int zebra_vxlan_handle_vni_transition(struct zebra_vrf *zvrf, vni_t vni,
					     int add)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;
	struct interface *br_if = NULL;

	/* There is a possibility that VNI notification was already received
	 * from kernel and we programmed it as L2-VNI
	 * In such a case we need to delete this L2-VNI first, so
	 * that it can be reprogrammed as L3-VNI in the system. It is also
	 * possible that the vrf-vni mapping is removed from FRR while the vxlan
	 * interface is still present in kernel. In this case to keep it
	 * symmetric, we will delete the l3-vni and reprogram it as l2-vni
	 */
	if (add) {
		/* Locate hash entry */
		zevpn = zebra_evpn_lookup(vni);
		if (!zevpn)
			return 0;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Del L2-VNI %u - transition to L3-VNI", vni);

		frrtrace(2, frr_zebra, zebra_vxlan_handle_vni_transition, vni, 1);

		/* Delete EVPN from BGP. */
		zebra_evpn_send_del_to_client(zevpn);

		zebra_evpn_neigh_del_all(zevpn, 1, 0, DEL_ALL_NEIGH, NULL);
		zebra_evpn_mac_del_all(zevpn, 1, 0, DEL_ALL_MAC, NULL);

		/* Free up all remote VTEPs, if any. */
		zebra_evpn_vtep_del_all(zevpn, 1, NULL);

		zl3vni = zl3vni_from_vrf(zevpn->vrf_id);
		if (zl3vni)
			listnode_delete(zl3vni->l2vnis, zevpn);

		/* Delete the hash entry. */
		if (zebra_evpn_vxlan_del(zevpn)) {
			flog_err(EC_ZEBRA_VNI_DEL_FAILED, "Failed to del EVPN hash %p, VNI %u",
				 zevpn, zevpn->evi);
			return -1;
		}
	} else {
		struct zebra_vxlan_vni *vnip;
		struct zebra_l2info_vxlan *vxl;
		struct interface *vlan_if;
		struct zebra_if *zif;
		struct vni_trans_ctx ctx = {};

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Adding L2-VNI %u - transition from L3-VNI",
				   vni);

		frrtrace(2, frr_zebra, zebra_vxlan_handle_vni_transition, vni, 2);

		ctx.vni = vni;

		/* Find VxLAN interface for this VNI. */
		zebra_ns_ifp_walk(zvrf->zns, vni_trans_cb, &ctx);

		if (ctx.ret_ifp == NULL) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				flog_err(EC_ZEBRA_UNKNOWN_INTERFACE,
					 "Adding L2-VNI - Failed to find VxLAN interface for VNI %u",
					 vni);
			return -1;
		}

		/* Create VNI hash entry for L2VNI */
		zevpn = zebra_evpn_lookup(vni);
		if (zevpn)
			return 0;

		zif = ctx.ret_ifp->info;
		vnip = ctx.vnip;
		vxl = &zif->l2info.vxl;

		zevpn = zebra_evpn_add(vni, &zebra_evpn_vxlan_dp);

		/*
		 * Restore per-VLAN state for the newly created L2-VNI.
		 * This mirrors the behaviour of zebra_vxlan_if_add_vni() so
		 * that an L3VNI -> L2VNI transition preserves:
		 *  - VLAN id used for the VNI (zevpn->vid)
		 *  - associated SVI (zevpn->svi_if)
		 *  - bridge membership (zevpn->bridge_if)
		 *  - tenant VRF and L3VNI<-L2VNI list membership.
		 */
		br_if = zif->brslave_info.br_if;
		zevpn_bridge_if_set(zevpn, br_if, true /* set */);

		zevpn->vid = vnip->access_vlan;

		vlan_if = zvid_map_to_svi(vnip->access_vlan, br_if);
		if (vlan_if) {
			zevpn->svi_if = vlan_if;
			if (vlan_if->vrf) {
				zevpn->vrf_id = vlan_if->vrf->vrf_id;
				zl3vni = zl3vni_from_vrf(vlan_if->vrf->vrf_id);
			}
			if (zl3vni)
				listnode_add_sort_nodup(zl3vni->l2vnis, zevpn);
		}

		zevpn->overlay_if = ctx.ret_ifp;
		zevpn->originator_ip = vxl->vtep_ip;

		/* Inform BGP if the VNI is up and mapped to a bridge. */
		if (if_is_operative(ctx.ret_ifp) && zif->brslave_info.br_if) {
			zebra_evpn_send_add_to_client(zevpn);
			zebra_evpn_read_mac_neigh(zevpn, ctx.ret_ifp);
		}

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("L2-VNI:%d transition from L3-VNI, unlink from %s vni_info table",
				   vni, ctx.ret_ifp->name);

		zebra_vxlan_if_vni_deref(zif, vni);
	}

	return 0;
}

struct l3vni_walk_ctx {
	struct zebra_l3vni *zl3vni;
	bool gr_stale_cleanup;
	uint64_t gr_cleanup_time;
};

/* delete and uninstall rmac hash entry */
static void zl3vni_del_rmac_hash_entry(struct hash_bucket *bucket, void *ctx)
{
	struct zebra_mac *zrmac = NULL;
	struct zebra_l3vni *zl3vni = NULL;
	struct l3vni_walk_ctx *wctx = ctx;

	zrmac = (struct zebra_mac *)bucket->data;
	zl3vni = wctx->zl3vni;

	/*
	 * If we are doing stale cleanup but this RMAC is not
	 * marked stale, then do not delete it
	 */
	if (wctx->gr_stale_cleanup && (zrmac->gr_refresh_time > wctx->gr_cleanup_time))
		return;

	zl3vni_rmac_uninstall(zl3vni, zrmac);

	/* Send RMAC for FPM processing */
	hook_call(zebra_rmac_update, zrmac, zl3vni, true, "RMAC deleted");

	zl3vni_rmac_del(zl3vni, zrmac);
}

/* delete and uninstall nh hash entry */
static void zl3vni_del_nh_hash_entry(struct l3vni_walk_ctx *wctx, struct zebra_neigh *n)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = (struct zebra_l3vni *)wctx->zl3vni;

	/*
	 * If we are doing stale cleanup but this neigh is not
	 * marked stale, then do not delete it
	 */
	if (wctx->gr_stale_cleanup && (n->gr_refresh_time > wctx->gr_cleanup_time))
		return;

	zl3vni_nh_uninstall(zl3vni, n);
	zl3vni_nh_del(zl3vni, n);
}

/*
 * 1 when the router-MAC was queued for install, 0 when zebra has no
 * such MAC, -1 when the install could not be queued.
 */
static int zebra_vxlan_readd_remote_rmac(struct zebra_l3vni *zl3vni, struct ethaddr *rmac)
{
	struct zebra_mac *zrmac = NULL;

	zrmac = zl3vni_rmac_lookup(zl3vni, rmac);
	if (!zrmac)
		return 0;

	if (zl3vni_rmac_install(zl3vni, zrmac) != 0)
		return -1;

	return 1;
}

/* Reinstall this MAC only when the VNI is an L3VNI on this vxlan port. */
static void rmac_reinstall_on_vni(struct interface *ifp, struct zebra_if *zif, struct ethaddr *mac,
				  vlanid_t vid, vni_t vni)
{
	struct zebra_l3vni *zl3vni;
	struct zebra_vxlan_vni *vnip;
	int rc;

	zl3vni = zl3vni_lookup(vni);
	if (!zl3vni || zl3vni->overlay_if != ifp)
		return;

	/*
	 * Install reads this entry for the access VLAN. Skip when the
	 * kernel no longer has it, or this delete is for another VLAN.
	 */
	vnip = zebra_vxlan_if_vni_find(zif, vni);
	if (!vnip)
		return;

	if (vid && vnip->access_vlan != vid)
		return;

	rc = zebra_vxlan_readd_remote_rmac(zl3vni, mac);

	/*
	 * One line per router-MAC. Build it only while vxlan debug is on.
	 * rc is 1 when queued, 0 when absent, -1 when install failed.
	 */
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s: if %s mac %pEA vrf %s vni %u vlan %u reason bridge-fdb-del rc %d",
			   __func__, ifp->name, mac, vrf_id_to_name(zl3vni->vrf_id), zl3vni->vni,
			   vid, rc);
}

/*
 * Bridge-row delete. Reinstall the router-MAC if zebra still has it.
 * One dplane install restores the bridge entry the flush removed.
 */
void zebra_vxlan_check_readd_rmac(struct interface *ifp, struct ethaddr *mac, vlanid_t vid,
				  vni_t vni)
{
	struct zebra_if *zif;
	struct interface *br_if;
	struct zebra_if *br_zif;
	struct zebra_l2_bridge_if *br;
	struct zebra_l3vni *zl3vni;
	vni_t l3vni;

	if (!ifp || !ifp->info || !mac)
		return;

	zif = ifp->info;

	/* One-VNI device, or the message already carried a VNI. */
	if (vni) {
		rmac_reinstall_on_vni(ifp, zif, mac, vid, vni);
		return;
	}

	/*
	 * Shared vxlan device. The delete names a VLAN. The bridge VLAN
	 * hash holds the VNI for that VLAN, so this is one lookup.
	 */
	if (!vid || IS_ZEBRA_VXLAN_IF_VNI(zif))
		return;

	br_if = zif->brslave_info.br_if;
	if (!br_if || !br_if->info || !IS_ZEBRA_IF_BRIDGE(br_if))
		return;

	br_zif = br_if->info;
	br = BRIDGE_FROM_ZEBRA_IF(br_zif);
	if (!br->vlan_table)
		return;

	l3vni = zebra_l2_bridge_if_dp_id_find(br_zif, vid, &zebra_evpn_vxlan_dp);
	if (!l3vni)
		return;

	/*
	 * The bridge VLAN can name an L2 VNI. Only an L3VNI on this
	 * vxlan port has a router-MAC to reinstall.
	 */
	zl3vni = zl3vni_lookup(l3vni);
	if (!zl3vni || zl3vni->overlay_if != ifp)
		return;

	rmac_reinstall_on_vni(ifp, zif, mac, vid, l3vni);
}

/* Public functions */

int is_l3vni_for_prefix_routes_only(vni_t vni)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_lookup(vni);
	if (!zl3vni)
		return 0;

	return CHECK_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY) ? 1 : 0;
}

/* handle evpn route in vrf table */
void zebra_vxlan_evpn_vrf_route_add(vrf_id_t vrf_id, const struct ethaddr *rmac,
				    const struct ipaddr *vtep_ip,
				    const struct prefix *host_prefix)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni || !is_l3vni_oper_up(zl3vni))
		return;

	/*
	 * add the next hop neighbor -
	 * neigh to be installed is the ipv6 nexthop neigh
	 */
	zl3vni_remote_nh_add(zl3vni, vtep_ip, rmac, host_prefix);

	/* Add dataplane-specific next hop state */
	if (zl3vni->dp->l3_remote_nh_add)
		zl3vni->dp->l3_remote_nh_add(zl3vni, vtep_ip, rmac, host_prefix);

	/*
	 * Type-2 imports without the Router MAC extcomm carry a zero RMAC;
	 * a zero-MAC FDB entry would become a BUM flood destination.
	 */
	if (!is_zero_mac(rmac))
		zl3vni_remote_rmac_add(zl3vni, rmac, vtep_ip);
	else if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Skip zero RMAC for VRF %s(%u) L3VNI %u prefix %pFX VTEP %pIA",
			   vrf_id_to_name(vrf_id), vrf_id, zl3vni->vni, host_prefix, vtep_ip);
}

/* handle evpn vrf route delete */
void zebra_vxlan_evpn_vrf_route_del(vrf_id_t vrf_id,
				    struct ipaddr *vtep_ip,
				    struct prefix *host_prefix)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_neigh *nh = NULL;
	struct zebra_mac *zrmac = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni)
		return;

	/* find the next hop entry and rmac entry */
	nh = zl3vni_nh_lookup(zl3vni, vtep_ip);
	if (!nh)
		return;
	zrmac = zl3vni_rmac_lookup(zl3vni, &nh->emac);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("l3vni %u del nexthop: rmac %pEA%s vtep-ip %pIA", zl3vni->vni,
			   &nh->emac, (zrmac ? "" : " (not-found)"), vtep_ip);
	/* delete the next hop entry */
	zl3vni_remote_nh_del(zl3vni, nh, host_prefix);

	/* delete the rmac entry */
	if (zrmac)
		zl3vni_remote_rmac_del(zl3vni, zrmac, vtep_ip);
}

void zebra_vxlan_print_specific_rmac_l3vni(struct vty *vty, vni_t l3vni,
					   struct ethaddr *rmac, bool use_json)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_mac *zrmac = NULL;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zl3vni = zl3vni_lookup(l3vni);
	if (!zl3vni) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% L3-VNI %u doesn't exist\n", l3vni);
		return;
	}

	zrmac = zl3vni_rmac_lookup(zl3vni, rmac);
	if (!zrmac) {
		if (use_json)
			vty_json(vty, json);
		else
			vty_out(vty,
				"%% Requested RMAC doesn't exist in L3-VNI %u\n",
				l3vni);
		return;
	}

	zl3vni_print_rmac(zrmac, vty, json);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_print_rmacs_l3vni(struct vty *vty, vni_t l3vni, bool use_json)
{
	struct zebra_l3vni *zl3vni;
	uint32_t num_rmacs;
	struct rmac_walk_ctx wctx;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zl3vni = zl3vni_lookup(l3vni);
	if (!zl3vni) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% L3-VNI %u does not exist\n", l3vni);
		return;
	}
	num_rmacs = hashcount(zl3vni->rmac_table);
	if (!num_rmacs) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json;
	if (!use_json) {
		vty_out(vty, "Number of Remote RMACs known for this VNI: %u\n",
			num_rmacs);
		vty_out(vty, "%-17s %-39s\n", "MAC", "Remote VTEP");
	} else
		json_object_int_add(json, "numRmacs", num_rmacs);

	hash_iterate(zl3vni->rmac_table, zl3vni_print_rmac_hash, &wctx);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_print_rmacs_all_l3vni(struct vty *vty, bool use_json)
{
	json_object *json = NULL;
	void *args[2];

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	args[0] = vty;
	args[1] = json;
	hash_iterate(zrouter.l3vni_table,
		     (void (*)(struct hash_bucket *,
			       void *))zl3vni_print_rmac_hash_all_vni,
		     args);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_print_specific_nh_l3vni(struct vty *vty, vni_t l3vni,
					 struct ipaddr *ip, bool use_json)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_neigh *n = NULL;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	/* If vni=0 passed, assume svd lookup */
	if (!l3vni)
		n = svd_nh_lookup(ip);
	else {
		zl3vni = zl3vni_lookup(l3vni);
		if (!zl3vni) {
			if (use_json)
				vty_json(vty, json);
			else
				vty_out(vty, "%% L3-VNI %u does not exist\n",
					l3vni);
			return;
		}

		n = zl3vni_nh_lookup(zl3vni, ip);
	}

	if (!n) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty,
				"%% Requested next-hop not present for L3-VNI %u\n",
				l3vni);
		return;
	}

	zl3vni_print_nh(n, vty, json);

	if (use_json)
		vty_json(vty, json);
}

static void l3vni_print_nh_table(struct zebra_neigh_db_head *nh_table, struct vty *vty,
				 bool use_json)
{
	uint32_t num_nh;
	struct nh_walk_ctx wctx;
	struct zebra_neigh *n;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	num_nh = zebra_neigh_db_count(nh_table);
	if (!num_nh) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	wctx.vty = vty;
	wctx.json = json;
	if (!use_json) {
		vty_out(vty, "Number of NH Neighbors known for this VNI: %u\n",
			num_nh);
		vty_out(vty, "%-39s %-17s\n", "IP", "RMAC");
	} else
		json_object_int_add(json, "numNextHops", num_nh);

	frr_each (zebra_neigh_db, nh_table, n)
		zl3vni_print_nh_hash(&wctx, n);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_print_nh_l3vni(struct vty *vty, vni_t l3vni, bool use_json)
{
	struct zebra_l3vni *zl3vni = NULL;

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	zl3vni = zl3vni_lookup(l3vni);
	if (!zl3vni) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% L3-VNI %u does not exist\n", l3vni);
		return;
	}

	l3vni_print_nh_table(zl3vni->nh_table, vty, use_json);
}

void zebra_vxlan_print_nh_svd(struct vty *vty, bool use_json)
{
	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	l3vni_print_nh_table(svd_nh_table, vty, use_json);
}

void zebra_vxlan_print_nh_all_l3vni(struct vty *vty, bool use_json)
{
	json_object *json = NULL;
	void *args[2];

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	args[0] = vty;
	args[1] = json;
	hash_iterate(zrouter.l3vni_table,
		     (void (*)(struct hash_bucket *,
			       void *))zl3vni_print_nh_hash_all_vni,
		     args);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display L3 VNI information (VTY command handler).
 */
void zebra_vxlan_print_l3vni(struct vty *vty, vni_t vni, bool use_json)
{
	void *args[2];
	json_object *json = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zl3vni = zl3vni_lookup(vni);
	if (!zl3vni) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}

	args[0] = vty;
	args[1] = json;
	zl3vni_print(zl3vni, (void *)args);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_print_vrf_vni(struct vty *vty, struct zebra_vrf *zvrf,
			       json_object *json_vrfs)
{
	char buf[ETHER_ADDR_STRLEN];
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (!zl3vni)
		return;

	if (!json_vrfs) {
		vty_out(vty, "%-37s %-10u %-20s %-20s %-5s %-18s\n", zvrf_name(zvrf), zl3vni->vni,
			zl3vni_overlay_if_name(zl3vni), zl3vni_svi_if_name(zl3vni),
			zl3vni_state2str(zl3vni), zl3vni_rmac2str(zl3vni, buf, sizeof(buf)));
	} else {
		json_object *json_vrf = NULL;

		json_vrf = json_object_new_object();
		json_object_string_add(json_vrf, "vrf", zvrf_name(zvrf));
		json_object_int_add(json_vrf, "vni", zl3vni->vni);
		json_object_string_add(json_vrf, "vxlanIntf", zl3vni_overlay_if_name(zl3vni));
		json_object_string_add(json_vrf, "sviIntf",
				       zl3vni_svi_if_name(zl3vni));
		json_object_string_add(json_vrf, "state",
				       zl3vni_state2str(zl3vni));
		json_object_string_add(
			json_vrf, "routerMac",
			zl3vni_rmac2str(zl3vni, buf, sizeof(buf)));
		json_object_array_add(json_vrfs, json_vrf);
	}
}

/*
 * Display Neighbors for a VNI (VTY command handler).
 */
void zebra_vxlan_print_neigh_vni(struct vty *vty, struct zebra_vrf *zvrf,
				 vni_t vni, bool use_json)
{
	struct zebra_evpn *zevpn;
	uint32_t num_neigh;
	struct neigh_walk_ctx wctx;
	struct zebra_neigh *n;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (!num_neigh) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	/* Since we have IPv6 addresses to deal with which can vary widely in
	 * size, we try to be a bit more elegant in display by first computing
	 * the maximum width.
	 */
	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json;

	int addr_width = 0;
	int r_vtep_width = 0;

	zebra_evpn_find_neigh_addr_width(zevpn->neigh_table, &addr_width, &r_vtep_width);

	if (!use_json) {
		vty_out(vty,
			"Number of ARPs (local and remote) known for this VNI: %u\n",
			num_neigh);
		zebra_evpn_print_neigh_hdr(vty, addr_width, r_vtep_width);
	} else
		json_object_int_add(json, "numArpNd", num_neigh);

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_print_neigh_hash(&wctx, n, addr_width, r_vtep_width);
	if (use_json)
		vty_json(vty, json);
}

/*
 * Display neighbors across all VNIs (VTY command handler).
 */
void zebra_vxlan_print_neigh_all_vni(struct vty *vty, struct zebra_vrf *zvrf,
				     bool print_dup, bool use_json)
{
	json_object *json = NULL;
	void *args[3];

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	args[0] = vty;
	args[1] = json;
	args[2] = (void *)(ptrdiff_t)print_dup;

	hash_iterate(zvrf->evpn_table,
		     (void (*)(struct hash_bucket *,
			       void *))zevpn_print_neigh_hash_all_evpn,
		     args);
	if (use_json)
		vty_json(vty, json);
}

/*
 * Display neighbors across all VNIs in detail(VTY command handler).
 */
void zebra_vxlan_print_neigh_all_vni_detail(struct vty *vty,
					    struct zebra_vrf *zvrf,
					    bool print_dup, bool use_json)
{
	json_object *json = NULL;
	void *args[3];

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	args[0] = vty;
	args[1] = json;
	args[2] = (void *)(ptrdiff_t)print_dup;

	hash_iterate(zvrf->evpn_table,
		     (void (*)(struct hash_bucket *,
			       void *))zevpn_print_neigh_hash_all_evpn_detail,
		     args);
	if (use_json)
		vty_json(vty, json);
}

/*
 * Display specific neighbor for a VNI, if present (VTY command handler).
 */
void zebra_vxlan_print_specific_neigh_vni(struct vty *vty,
					  struct zebra_vrf *zvrf, vni_t vni,
					  struct ipaddr *ip, bool use_json)
{
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!n) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% Requested neighbor does not exist in VNI %u\n",
				vni);
		return;
	}

	zebra_evpn_print_neigh(n, vty, json);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display neighbors for a VNI from specific VTEP (VTY command handler).
 * By definition, these are remote neighbors.
 */
void zebra_vxlan_print_neigh_vni_vtep(struct vty *vty, struct zebra_vrf *zvrf, vni_t vni,
				      struct ipaddr *vtep_ip, bool use_json)
{
	struct zebra_evpn *zevpn;
	uint32_t num_neigh;
	struct neigh_walk_ctx wctx;
	struct zebra_neigh *n;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (!num_neigh) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.flags = SHOW_REMOTE_NEIGH_FROM_VTEP;
	wctx.r_vtep_ip = *vtep_ip;
	wctx.json = json;

	int addr_width = 15;
	/* r_vtep_width starts at 39 to print IPv6 vtep from remote MH neighbors */
	int r_vtep_width = 39;

	zebra_evpn_find_neigh_addr_width(zevpn->neigh_table, &addr_width, &r_vtep_width);

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_print_neigh_hash(&wctx, n, addr_width, r_vtep_width);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display Duplicate detected Neighbors for a VNI
 * (VTY command handler).
 */
void zebra_vxlan_print_neigh_vni_dad(struct vty *vty,
				     struct zebra_vrf *zvrf,
				     vni_t vni,
				     bool use_json)
{
	struct zebra_evpn *zevpn;
	uint32_t num_neigh;
	struct neigh_walk_ctx wctx;
	struct zebra_neigh *n;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}

	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (!num_neigh) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	num_neigh = num_dup_detected_neighs(zevpn);
	if (!num_neigh) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	/* Since we have IPv6 addresses to deal with which can vary widely in
	 * size, we try to be a bit more elegant in display by first computing
	 * the maximum width.
	 */
	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json;

	int addr_width = 15;
	int r_vtep_width = 39;

	zebra_evpn_find_neigh_addr_width(zevpn->neigh_table, &addr_width, &r_vtep_width);

	if (!use_json) {
		vty_out(vty,
			"Number of ARPs (local and remote) known for this VNI: %u\n",
			num_neigh);
		vty_out(vty, "%*s %-6s %-8s %-17s %*s\n", -addr_width, "IP", "Type", "State",
			"MAC", -r_vtep_width, "Remote ES/VTEP");
	} else
		json_object_int_add(json, "numArpNd", num_neigh);

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_print_dad_neigh_hash(&wctx, n, addr_width, r_vtep_width);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display MACs for a VNI (VTY command handler).
 */
void zebra_vxlan_print_macs_vni(struct vty *vty, struct zebra_vrf *zvrf,
				vni_t vni, bool use_json, bool detail)
{
	struct zebra_evpn *zevpn;
	uint32_t num_macs;
	struct mac_walk_ctx wctx;
	json_object *json = NULL;
	json_object *json_mac = NULL;

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	num_macs = num_valid_macs(zevpn);
	if (!num_macs) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	if (use_json) {
		json = json_object_new_object();
		json_mac = json_object_new_object();
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json_mac;

	if (!use_json) {
		if (detail) {
			vty_out(vty, "\nVNI %u #MACs (local and remote) %u\n\n", zevpn->evi,
				num_macs);
		} else {
			vty_out(vty,
				"Number of MACs (local and remote) known for this VNI: %u\n",
				num_macs);
			vty_out(vty,
				"Flags: N=sync-neighs, I=local-inactive, P=peer-active, X=peer-proxy\n");
			vty_out(vty, "%-17s %-6s %-5s %-39s %-5s %s\n", "MAC", "Type", "Flags",
				"Intf/Remote ES/VTEP", "VLAN", "Seq #'s");
		}
	} else
		json_object_int_add(json, "numMacs", num_macs);

	if (detail)
		hash_iterate(zevpn->mac_table, zebra_evpn_print_mac_hash_detail,
			     &wctx);
	else
		hash_iterate(zevpn->mac_table, zebra_evpn_print_mac_hash,
			     &wctx);

	if (use_json) {
		json_object_object_add(json, "macs", json_mac);
		/*
		 * This is an extremely expensive operation at scale
		 * and non-pretty reduces memory footprint significantly.
		 */
		vty_json_no_pretty(vty, json);
	}
}

/*
 * Display MACs for all VNIs (VTY command handler).
 */
void zebra_vxlan_print_macs_all_vni(struct vty *vty, struct zebra_vrf *zvrf,
				    bool print_dup, bool use_json)
{
	struct mac_walk_ctx wctx;
	json_object *json = NULL;

	if (use_json) {
		json = json_object_new_object();
		frr_json_set_open(json);
	}

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json;
	wctx.top_json = json;
	wctx.print_dup = print_dup;
	hash_iterate(zvrf->evpn_table, zevpn_print_mac_hash_all_evpn, &wctx);

	if (use_json) {
		frr_json_set_complete(json);
		frr_json_vty_out(vty, json);
	}
}

/*
 * Display MACs in detail for all VNIs (VTY command handler).
 */
void zebra_vxlan_print_macs_all_vni_detail(struct vty *vty,
					   struct zebra_vrf *zvrf,
					   bool print_dup, bool use_json)
{
	struct mac_walk_ctx wctx;
	json_object *json = NULL;

	if (use_json) {
		json = json_object_new_object();
		frr_json_set_open(json);
	}

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.json = json;
	wctx.print_dup = print_dup;

	wctx.top_json = json;

	hash_iterate(zvrf->evpn_table, zevpn_print_mac_hash_all_evpn_detail,
		     &wctx);

	if (use_json) {
		frr_json_set_complete(json);
		frr_json_vty_out(vty, json);
	}
}

/*
 * Display MACs for all VNIs (VTY command handler).
 */
void zebra_vxlan_print_macs_all_vni_vtep(struct vty *vty, struct zebra_vrf *zvrf,
					 struct ipaddr *vtep_ip, bool use_json)
{
	struct mac_walk_ctx wctx;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.vty = vty;
	wctx.flags = SHOW_REMOTE_MAC_FROM_VTEP;
	wctx.r_vtep_ip = *vtep_ip;
	wctx.json = json;
	hash_iterate(zvrf->evpn_table, zevpn_print_mac_hash_all_evpn, &wctx);

	if (use_json)
		vty_json(vty, json);
}

/*
 * Display specific MAC for a VNI, if present (VTY command handler).
 */
void zebra_vxlan_print_specific_mac_vni(struct vty *vty, struct zebra_vrf *zvrf,
					vni_t vni, struct ethaddr *macaddr,
					bool use_json)
{
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;
	json_object *json = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json(vty, json);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac) {
		if (use_json)
			vty_json(vty, json);
		else
			vty_out(vty,
				"%% Requested MAC does not exist in VNI %u\n",
				vni);
		return;
	}

	zebra_evpn_print_mac(mac, vty, json);

	if (use_json)
		vty_json(vty, json);
}

/* Print Duplicate MACs per VNI */
void zebra_vxlan_print_macs_vni_dad(struct vty *vty,
				    struct zebra_vrf *zvrf,
				    vni_t vni, bool use_json)
{
	struct zebra_evpn *zevpn;
	struct mac_walk_ctx wctx;
	uint32_t num_macs;
	json_object *json = NULL;
	json_object *json_mac = NULL;

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}

	num_macs = num_valid_macs(zevpn);
	if (!num_macs) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	num_macs = num_dup_detected_macs(zevpn);
	if (!num_macs) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	if (use_json) {
		json = json_object_new_object();
		json_mac = json_object_new_object();
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.json = json_mac;

	if (!use_json) {
		vty_out(vty,
		"Number of MACs (local and remote) known for this VNI: %u\n",
			num_macs);
		vty_out(vty, "%-17s %-6s %-5s %-39s %-5s\n", "MAC", "Type", "Flags",
			"Intf/Remote ES/VTEP", "VLAN");
	} else
		json_object_int_add(json, "numMacs", num_macs);

	hash_iterate(zevpn->mac_table, zebra_evpn_print_dad_mac_hash, &wctx);

	if (use_json) {
		json_object_object_add(json, "macs", json_mac);
		vty_json(vty, json);
	}

}

int zebra_vxlan_clear_dup_detect_vni_mac(struct zebra_vrf *zvrf, vni_t vni,
					 struct ethaddr *macaddr, char *errmsg,
					 size_t errmsg_len)
{
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;
	struct listnode *node = NULL;
	struct zebra_neigh *nbr = NULL;

	if (!is_evpn_enabled())
		return 0;

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		snprintfrr(errmsg, errmsg_len, "VNI %u does not exist", vni);
		return -1;
	}

	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac) {
		snprintf(errmsg, errmsg_len,
			 "Requested MAC does not exist in VNI %u\n", vni);
		return -1;
	}

	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_DUPLICATE)) {
		snprintfrr(errmsg, errmsg_len,
			   "Requested MAC is not duplicate detected\n");
		return -1;
	}

	/* Remove all IPs as duplicate associated with this MAC */
	for (ALL_LIST_ELEMENTS_RO(mac->neigh_list, node, nbr)) {
		/* For local neigh mark inactive so MACIP update is generated
		 * to BGP. This is a scenario where MAC update received
		 * and detected as duplicate which marked neigh as duplicate.
		 * Later local neigh update did not get a chance to relay
		 * to BGP. Similarly remote macip update, neigh needs to be
		 * installed locally.
		 */
		if (zvrf->dad_freeze &&
		    CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE)) {
			if (CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_LOCAL))
				ZEBRA_NEIGH_SET_INACTIVE(nbr);
			else if (CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_REMOTE))
				zebra_evpn_rem_neigh_install(
					zevpn, nbr, false /*was_static*/);
		}

		UNSET_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE);
		nbr->dad_count = 0;
		nbr->detect_start_time.tv_sec = 0;
		nbr->dad_dup_detect_time = 0;
	}

	UNSET_FLAG(mac->flags, ZEBRA_MAC_DUPLICATE);
	mac->dad_count = 0;
	mac->detect_start_time.tv_sec = 0;
	mac->detect_start_time.tv_usec = 0;
	mac->dad_dup_detect_time = 0;
	event_cancel(&mac->dad_mac_auto_recovery_timer);

	/* warn-only action return */
	if (!zvrf->dad_freeze)
		return 0;

	/* Local: Notify Peer VTEPs, Remote: Install the entry */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
		/* Inform to BGP */
		if (zebra_evpn_mac_send_add_to_client(zevpn->evi, &mac->macaddr, mac->flags,
						      mac->loc_seq, mac->es))
			return 0;

		/* Process all neighbors associated with this MAC. */
		zebra_evpn_process_neigh_on_local_mac_change(zevpn, mac, 0,
							     0 /*es_change*/);

	} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
		zebra_evpn_process_neigh_on_remote_mac_add(zevpn, mac);

		/* Install the entry. */
		zebra_evpn_rem_mac_install(zevpn, mac, false /* was_static */);
	}

	return 0;
}

int zebra_vxlan_clear_dup_detect_vni_ip(struct zebra_vrf *zvrf, vni_t vni,
					struct ipaddr *ip, char *errmsg,
					size_t errmsg_len)
{
	struct zebra_evpn *zevpn;
	struct zebra_neigh *nbr;
	struct zebra_mac *mac;
	char buf[INET6_ADDRSTRLEN];
	char buf2[ETHER_ADDR_STRLEN];

	if (!is_evpn_enabled())
		return 0;

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		snprintfrr(errmsg, errmsg_len, "VNI %u does not exist\n", vni);
		return -1;
	}

	nbr = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!nbr) {
		snprintfrr(errmsg, errmsg_len,
			   "Requested host IP does not exist in VNI %u\n", vni);
		return -1;
	}

	ipaddr2str(&nbr->ip, buf, sizeof(buf));

	if (!CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE)) {
		snprintfrr(errmsg, errmsg_len,
			   "Requested host IP %s is not duplicate detected\n",
			   buf);
		return -1;
	}

	mac = zebra_evpn_mac_lookup(zevpn, &nbr->emac);

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_DUPLICATE)) {
		snprintfrr(
			errmsg, errmsg_len,
			"Requested IP's associated MAC %s is still in duplicate state\n",
			prefix_mac2str(&nbr->emac, buf2, sizeof(buf2)));
		return -1;
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s: clear neigh %s in dup state, flags 0x%x seq %u",
			   __func__, buf, nbr->flags, nbr->loc_seq);

	UNSET_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE);
	nbr->dad_count = 0;
	nbr->detect_start_time.tv_sec = 0;
	nbr->detect_start_time.tv_usec = 0;
	nbr->dad_dup_detect_time = 0;
	event_cancel(&nbr->dad_ip_auto_recovery_timer);

	if (!!CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_LOCAL)) {
		zebra_evpn_neigh_send_add_to_client(zevpn->evi, ip, &nbr->emac, nbr->mac,
						    nbr->flags, nbr->loc_seq);
	} else if (!!CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_REMOTE)) {
		zebra_evpn_rem_neigh_install(zevpn, nbr, false /*was_static*/);
	}

	return 0;
}

static void zevpn_clear_dup_mac_hash(struct hash_bucket *bucket, void *ctxt)
{
	struct mac_walk_ctx *wctx = ctxt;
	struct zebra_mac *mac;
	struct zebra_evpn *zevpn;
	struct listnode *node = NULL;
	struct zebra_neigh *nbr = NULL;

	mac = (struct zebra_mac *)bucket->data;
	if (!mac)
		return;

	zevpn = wctx->zevpn;

	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_DUPLICATE))
		return;

	UNSET_FLAG(mac->flags, ZEBRA_MAC_DUPLICATE);
	mac->dad_count = 0;
	mac->detect_start_time.tv_sec = 0;
	mac->detect_start_time.tv_usec = 0;
	mac->dad_dup_detect_time = 0;
	event_cancel(&mac->dad_mac_auto_recovery_timer);

	/* Remove all IPs as duplicate associated with this MAC */
	for (ALL_LIST_ELEMENTS_RO(mac->neigh_list, node, nbr)) {
		if (CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_LOCAL)
		    && nbr->dad_count)
			ZEBRA_NEIGH_SET_INACTIVE(nbr);

		UNSET_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE);
		nbr->dad_count = 0;
		nbr->detect_start_time.tv_sec = 0;
		nbr->dad_dup_detect_time = 0;
	}

	/* Local: Notify Peer VTEPs, Remote: Install the entry */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
		/* Inform to BGP */
		if (zebra_evpn_mac_send_add_to_client(zevpn->evi, &mac->macaddr, mac->flags,
						      mac->loc_seq, mac->es))
			return;

		/* Process all neighbors associated with this MAC. */
		zebra_evpn_process_neigh_on_local_mac_change(zevpn, mac, 0,
							     0 /*es_change*/);

	} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
		zebra_evpn_process_neigh_on_remote_mac_add(zevpn, mac);

		/* Install the entry. */
		zebra_evpn_rem_mac_install(zevpn, mac, false /* was_static */);
	}
}

static void zevpn_clear_dup_detect_hash_vni_all(struct hash_bucket *bucket,
					    void **args)
{
	struct zebra_evpn *zevpn;
	struct zebra_vrf *zvrf;
	struct mac_walk_ctx m_wctx;

	zevpn = (struct zebra_evpn *)bucket->data;
	if (!zevpn)
		return;

	zvrf = (struct zebra_vrf *)args[0];

	if (zebra_neigh_db_count(zevpn->neigh_table)) {
		struct zebra_neigh *n;

		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_clear_dup_neigh_hash(zevpn, n);
	}

	if (num_valid_macs(zevpn)) {
		memset(&m_wctx, 0, sizeof(m_wctx));
		m_wctx.zevpn = zevpn;
		m_wctx.zvrf = zvrf;
		hash_iterate(zevpn->mac_table, zevpn_clear_dup_mac_hash, &m_wctx);
	}

}

int zebra_vxlan_clear_dup_detect_vni_all(struct zebra_vrf *zvrf)
{
	void *args[1];

	if (!is_evpn_enabled())
		return 0;

	args[0] = zvrf;

	hash_iterate(zvrf->evpn_table,
		     (void (*)(struct hash_bucket *, void *))
		     zevpn_clear_dup_detect_hash_vni_all, args);

	return 0;
}

int zebra_vxlan_clear_dup_detect_vni(struct zebra_vrf *zvrf, vni_t vni)
{
	struct zebra_evpn *zevpn;
	struct mac_walk_ctx m_wctx;

	if (!is_evpn_enabled())
		return 0;

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		zlog_warn("VNI %u does not exist", vni);
		return CMD_WARNING;
	}

	if (zebra_neigh_db_count(zevpn->neigh_table)) {
		struct zebra_neigh *n;

		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_clear_dup_neigh_hash(zevpn, n);
	}

	if (num_valid_macs(zevpn)) {
		memset(&m_wctx, 0, sizeof(m_wctx));
		m_wctx.zevpn = zevpn;
		m_wctx.zvrf = zvrf;
		hash_iterate(zevpn->mac_table, zevpn_clear_dup_mac_hash, &m_wctx);
	}

	return 0;
}

/*
 * Display MACs for a VNI from specific VTEP (VTY command handler).
 */
void zebra_vxlan_print_macs_vni_vtep(struct vty *vty, struct zebra_vrf *zvrf, vni_t vni,
				     struct ipaddr *vtep_ip, bool use_json)
{
	struct zebra_evpn *zevpn;
	uint32_t num_macs;
	struct mac_walk_ctx wctx;
	json_object *json = NULL;
	json_object *json_mac = NULL;

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% VNI %u does not exist\n", vni);
		return;
	}
	num_macs = num_valid_macs(zevpn);
	if (!num_macs) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	if (use_json) {
		json = json_object_new_object();
		json_mac = json_object_new_object();
	}

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;
	wctx.vty = vty;
	wctx.flags = SHOW_REMOTE_MAC_FROM_VTEP;
	wctx.r_vtep_ip = *vtep_ip;
	wctx.json = json_mac;
	hash_iterate(zevpn->mac_table, zebra_evpn_print_mac_hash, &wctx);

	if (use_json) {
		json_object_int_add(json, "numMacs", wctx.count);
		if (wctx.count)
			json_object_object_add(json, "macs", json_mac);
		vty_json(vty, json);
	}
}


/*
 * Display VNI information (VTY command handler).
 *
 * use_json flag indicates that output should be in JSON format.
 * json_array is non NULL when JSON output needs to be aggregated (by the
 * caller) and then printed, otherwise, JSON evpn vni info is printed
 * right away.
 */
void zebra_vxlan_print_vni(struct vty *vty, struct zebra_vrf *zvrf, vni_t vni,
			   bool use_json, json_object *json_array)
{
	json_object *json = NULL;
	void *args[2];
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_evpn *zevpn = NULL;

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	args[0] = vty;
	args[1] = json;

	zl3vni = zl3vni_lookup(vni);
	if (zl3vni) {
		zl3vni_print(zl3vni, (void *)args);
	} else {
		zevpn = zebra_evpn_lookup(vni);
		if (zevpn)
			zebra_evpn_print(zevpn, (void *)args);
		else if (!json)
			vty_out(vty, "%% VNI %u does not exist\n", vni);
	}

	if (use_json) {
		/*
		 * Each "json" object contains info about 1 VNI.
		 * When "json_array" is non-null, we aggregate the json output
		 * into json_array and print it as a JSON array.
		 */
		if (json_array)
			json_object_array_add(json_array, json);
		else
			vty_json(vty, json);
	}
}

/* Display all global details for EVPN */
void zebra_vxlan_print_evpn(struct vty *vty, bool uj)
{
	int num_l2vnis = 0;
	int num_l3vnis = 0;
	int num_vnis = 0;
	json_object *json = NULL;
	struct zebra_vrf *zvrf = NULL;

	if (uj)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (uj)
			vty_json(vty, json);
		return;
	}

	zvrf = zebra_vrf_get_evpn();

	num_l3vnis = hashcount(zrouter.l3vni_table);
	num_l2vnis = hashcount(zvrf->evpn_table);
	num_vnis = num_l2vnis + num_l3vnis;

	if (uj) {
		json_object_string_add(json, "advertiseGatewayMacip",
				       zvrf->advertise_gw_macip ? "Yes" : "No");
		json_object_string_add(json, "advertiseSviMacip",
				       zvrf->advertise_svi_macip ? "Yes"
								 : "No");
		json_object_string_add(json, "advertiseSviMac",
				       zebra_evpn_mh_do_adv_svi_mac() ? "Yes"
								      : "No");
		json_object_int_add(json, "numVnis", num_vnis);
		json_object_int_add(json, "numL2Vnis", num_l2vnis);
		json_object_int_add(json, "numL3Vnis", num_l3vnis);
		if (zebra_evpn_do_dup_addr_detect(zvrf))
			json_object_boolean_true_add(json,
						"isDuplicateAddrDetection");
		else
			json_object_boolean_false_add(json,
						"isDuplicateAddrDetection");
		json_object_int_add(json, "maxMoves", zvrf->dad_max_moves);
		json_object_int_add(json, "detectionTime", zvrf->dad_time);
		json_object_int_add(json, "detectionFreezeTime",
				    zvrf->dad_freeze_time);
		json_object_boolean_add(json, "isDetectionFreeze",
					zvrf->dad_freeze);
		zebra_evpn_mh_json(json);
	} else {
		vty_out(vty, "L2 VNIs: %u\n", num_l2vnis);
		vty_out(vty, "L3 VNIs: %u\n", num_l3vnis);
		vty_out(vty, "Advertise gateway mac-ip: %s\n",
			zvrf->advertise_gw_macip ? "Yes" : "No");
		vty_out(vty, "Advertise svi mac-ip: %s\n",
			zvrf->advertise_svi_macip ? "Yes" : "No");
		vty_out(vty, "Advertise svi mac: %s\n",
			zebra_evpn_mh_do_adv_svi_mac() ? "Yes" : "No");
		vty_out(vty, "Duplicate address detection: %s\n",
			zebra_evpn_do_dup_addr_detect(zvrf) ? "Enable"
							    : "Disable");
		vty_out(vty, "  Detection max-moves %u, time %d\n",
			zvrf->dad_max_moves, zvrf->dad_time);
		if (zvrf->dad_freeze) {
			if (zvrf->dad_freeze_time)
				vty_out(vty, "  Detection freeze %u\n",
					zvrf->dad_freeze_time);
			else
				vty_out(vty, "  Detection freeze %s\n",
					"permanent");
		}
		zebra_evpn_mh_print(vty);
	}

	if (uj)
		vty_json(vty, json);
}

/*
 * Display VNI hash table (VTY command handler).
 */
void zebra_vxlan_print_vnis(struct vty *vty, struct zebra_vrf *zvrf,
			    bool use_json)
{
	json_object *json = NULL;
	void *args[2];

	if (use_json)
		json = json_object_new_object();

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, json);
		return;
	}

	if (!use_json)
		vty_out(vty, "%-10s %-4s %-21s %-8s %-8s %-15s %-15s %-10s %-37s\n", "VNI", "Type",
			"VxLAN IF", "# MACs", "# ARPs", "# Remote VTEPs", "Tenant VRF", "VLAN",
			"BRIDGE");

	args[0] = vty;
	args[1] = json;

	/* Display all L2-VNIs */
	hash_iterate(
		zvrf->evpn_table,
		(void (*)(struct hash_bucket *, void *))zebra_evpn_print_hash,
		args);

	/* Display all L3-VNIs */
	hash_iterate(zrouter.l3vni_table,
		     (void (*)(struct hash_bucket *, void *))zl3vni_print_hash,
		     args);

	if (use_json)
		vty_json(vty, json);
}

void zebra_vxlan_dup_addr_detection(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	int time = 0;
	uint32_t max_moves = 0;
	uint32_t freeze_time = 0;
	bool dup_addr_detect = false;
	bool freeze = false;
	bool old_addr_detect;

	s = msg;
	STREAM_GETL(s, dup_addr_detect);
	STREAM_GETL(s, time);
	STREAM_GETL(s, max_moves);
	STREAM_GETL(s, freeze);
	STREAM_GETL(s, freeze_time);

	old_addr_detect = zebra_evpn_do_dup_addr_detect(zvrf);
	zvrf->dup_addr_detect = dup_addr_detect;
	dup_addr_detect = zebra_evpn_do_dup_addr_detect(zvrf);

	/* Warn-only duplicates may be installed; freeze would skip them. */
	if (old_addr_detect && (!dup_addr_detect || (!zvrf->dad_freeze && freeze)))
		zebra_vxlan_clear_dup_detect_vni_all(zvrf);

	zvrf->dad_time = time;
	zvrf->dad_max_moves = max_moves;
	zvrf->dad_freeze = freeze;
	zvrf->dad_freeze_time = freeze_time;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug(
			"VRF %s duplicate detect %s max_moves %u timeout %u freeze %s freeze_time %u",
			vrf_id_to_name(zvrf->vrf->vrf_id),
			dup_addr_detect ? "enable" : "disable",
			zvrf->dad_max_moves, zvrf->dad_time,
			zvrf->dad_freeze ? "enable" : "disable",
			zvrf->dad_freeze_time);

stream_failure:
	return;
}

/*
 * Display VNI hash table in detail(VTY command handler).
 */
void zebra_vxlan_print_vnis_detail(struct vty *vty, struct zebra_vrf *zvrf,
				   bool use_json)
{
	json_object *json_array = NULL;
	struct zebra_ns *zns = NULL;
	struct zebra_evpn_show zes;

	if (!is_evpn_enabled()) {
		if (use_json)
			vty_json_empty(vty, NULL);
		return;
	}

	zns = zebra_ns_lookup(NS_DEFAULT);
	if (!zns)
		return;

	if (use_json)
		json_array = json_object_new_array();

	zes.vty = vty;
	zes.json = json_array;
	zes.zvrf = zvrf;
	zes.use_json = use_json;

	/* Display all L2-VNIs */
	hash_iterate(zvrf->evpn_table,
		     (void (*)(struct hash_bucket *,
			       void *))zebra_evpn_print_hash_detail,
		     &zes);

	/* Display all L3-VNIs */
	hash_iterate(zrouter.l3vni_table,
		     (void (*)(struct hash_bucket *,
			       void *))zl3vni_print_hash_detail,
		     &zes);

	/*
	 * This is an extremely expensive operation at scale
	 * and non-pretty reduces memory footprint significantly.
	 */
	if (use_json)
		vty_json_no_pretty(vty, json_array);
}

/*
 * Handle neighbor delete notification from the kernel (on a VLAN device
 * / L3 interface). This may result in either the neighbor getting deleted
 * from our database or being re-added to the kernel (if it is a valid
 * remote neighbor).
 */
int zebra_vxlan_handle_kernel_neigh_del(struct interface *ifp,
					struct interface *link_if,
					struct ipaddr *ip)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	/* check if this is a remote neigh entry corresponding to remote
	 * next-hop
	 */
	zl3vni = zl3vni_from_svi(ifp, link_if);
	if (zl3vni)
		return zl3vni_local_nh_del(zl3vni, ip);

	/* We are only interested in neighbors on an SVI that resides on top
	 * of a VxLAN bridge.
	 */
	zevpn = zebra_evpn_from_svi(ifp, link_if);
	if (!zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"%s: Del neighbor %pIA EVPN is not present for interface %s",
				__func__, ip, ifp->name);
		return 0;
	}

	if (!zevpn->overlay_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p doesn't have intf upon local neighbor DEL",
				   zevpn->evi, zevpn);
		return -1;
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Del neighbor %pIA intf %s(%u) -> L2-VNI %u", ip, ifp->name,
			   ifp->ifindex, zevpn->evi);

	return zebra_evpn_neigh_del_ip(zevpn, ip);
}

/*
 * Handle neighbor add or update notification from the kernel (on a VLAN
 * device / L3 interface). This is typically for a local neighbor but can
 * also be for a remote neighbor (e.g., ageout notification). It could
 * also be a "move" scenario.
 */
int zebra_vxlan_handle_kernel_neigh_update(struct interface *ifp, struct interface *link_if,
					   struct ipaddr *ip, struct ethaddr *macaddr,
					   uint16_t state, bool is_own, bool is_router,
					   bool local_inactive, bool dp_static)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	/* check if this is a remote neigh entry corresponding to remote
	 * next-hop
	 */
	zl3vni = zl3vni_from_svi(ifp, link_if);
	if (zl3vni) {
		/* Restore remote nexthops if zebra started gracefully*/
		if (zrouter.graceful_restart && is_own)
			zl3vni_stale_remote_nh_read_add(zl3vni, ifp, ip, macaddr);

		return zl3vni_local_nh_add_update(zl3vni, ip, state);
	}

	/* We are only interested in neighbors on an SVI that resides on top
	 * of a VxLAN bridge.
	 */
	zevpn = zebra_evpn_from_svi(ifp, link_if);
	if (!zevpn)
		return 0;

	if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug("Add/Update neighbor %pIA MAC %pEA intf %s(%u) state 0x%x %s%s%s%s-> L2-VNI %u",
			   ip, macaddr, ifp->name, ifp->ifindex, state,
			   is_own ? "ext-learned proto zebra" : "", is_router ? "router " : "",
			   local_inactive ? "local_inactive " : "", dp_static ? "peer_sync " : "",
			   zevpn->evi);

	/* The kernel can hold a neighbor for an IP that has moved to the SVI
	 * since. It must not replace the MAC we advertise the IP with.
	 */
	if (!is_own && zebra_evpn_svi_ip_lookup(zevpn, ip))
		return 0;

	/* Is this about a local neighbor or a remote one? */
	if (!is_own)
		return zebra_evpn_local_neigh_update(zevpn, ifp, ip, macaddr,
						     is_router, local_inactive,
						     dp_static);

	return zebra_evpn_remote_neigh_update(zevpn, ifp, ip, macaddr, state, is_router);
}

static int32_t zebra_vxlan_remote_macip_helper(bool add, struct stream *s, vni_t *vni,
					       struct ethaddr *macaddr, uint16_t *ipa_len,
					       struct ipaddr *ip, struct ipaddr *vtep_ip,
					       uint8_t *flags, uint32_t *seq, esi_t *esi)
{
	uint16_t l = 0;

	/*
	 * Obtain each remote MACIP and process.
	 * Message contains VNI, followed by MAC followed by IP (if any)
	 * followed by remote VTEP IP.
	 */
	memset(ip, 0, sizeof(*ip));
	STREAM_GETL(s, *vni);
	STREAM_GET(macaddr->octet, s, ETH_ALEN);
	STREAM_GETW(s, *ipa_len);

	if (*ipa_len) {
		if (*ipa_len == IPV4_MAX_BYTELEN)
			ip->ipa_type = IPADDR_V4;
		else if (*ipa_len == IPV6_MAX_BYTELEN)
			ip->ipa_type = IPADDR_V6;
		else {
			if (IS_ZEBRA_DEBUG_VXLAN)
				flog_err(EC_ZEBRA_INVALID_PREFIX_LEN,
					 "ipa_len *must* be %d or %d bytes in length not %d",
					 IPV4_MAX_BYTELEN, IPV6_MAX_BYTELEN, *ipa_len);
			goto stream_failure;
		}

		STREAM_GET(&ip->ip.addr, s, *ipa_len);
	}
	l += 4 + ETH_ALEN + 4 + *ipa_len;

	STREAM_GET_IPADDR(s, vtep_ip);
	l += IPADDRSZ(vtep_ip);

	if (add) {
		STREAM_GETC(s, *flags);
		STREAM_GETL(s, *seq);
		l += 5;
		STREAM_GET(esi, s, sizeof(esi_t));
		l += sizeof(esi_t);
	}

	return l;

stream_failure:
	return -1;
}

/*
 * Handle message from client to delete a remote MACIP for a VNI.
 */
void zebra_vxlan_remote_macip_del(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	vni_t vni;
	struct ethaddr macaddr;
	struct ipaddr ip;
	struct ipaddr vtep_ip;
	uint16_t l = 0, ipa_len;
	char buf1[INET6_ADDRSTRLEN];

	s = msg;

	while (l < hdr->length) {
		int res_length = zebra_vxlan_remote_macip_helper(
			false, s, &vni, &macaddr, &ipa_len, &ip, &vtep_ip, NULL,
			NULL, NULL);

		if (res_length == -1)
			goto stream_failure;

		l += res_length;
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv MACIP DEL VNI %u MAC %pEA%s%s Remote VTEP %pIA from %s",
				   vni, &macaddr, ipa_len ? " IP " : "",
				   ipa_len ? ipaddr2str(&ip, buf1, sizeof(buf1)) : "", &vtep_ip,
				   zebra_route_string(client->proto));

		frrtrace(5, frr_zebra, zebra_vxlan_remote_macip_del, &macaddr, &ip, vni, &vtep_ip,
			 ipa_len);

		/* Enqueue to workqueue for processing */
		zebra_rib_queue_evpn_rem_macip_del(vni, &macaddr, &ip, &vtep_ip);
	}

stream_failure:
	return;
}

/*
 * Handle message from client to add a remote MACIP for a VNI. This
 * could be just the add of a MAC address or the add of a neighbor
 * (IP+MAC).
 */
void zebra_vxlan_remote_macip_add(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	vni_t vni;
	struct ethaddr macaddr;
	struct ipaddr ip;
	struct ipaddr vtep_ip;
	uint16_t l = 0, ipa_len;
	uint8_t flags = 0;
	uint32_t seq;
	char buf1[INET6_ADDRSTRLEN];
	esi_t esi;
	char esi_buf[ESI_STR_LEN];

	if (!EVPN_ENABLED(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN not enabled, ignoring remote MACIP ADD");
		return;
	}

	s = msg;

	while (l < hdr->length) {

		int res_length = zebra_vxlan_remote_macip_helper(
			true, s, &vni, &macaddr, &ipa_len, &ip, &vtep_ip,
			&flags, &seq, &esi);

		if (res_length == -1)
			goto stream_failure;

		l += res_length;
		if (IS_ZEBRA_DEBUG_VXLAN) {
			if (memcmp(&esi, zero_esi, sizeof(esi_t)))
				esi_to_str(&esi, esi_buf, sizeof(esi_buf));
			else
				strlcpy(esi_buf, "-", ESI_STR_LEN);
			zlog_debug("Recv %sMACIP ADD VNI %u MAC %pEA%s%s flags 0x%x seq %u VTEP %pIA ESI %s from %s",
				   (flags & ZEBRA_MACIP_TYPE_SYNC_PATH) ? "sync-" : "", vni,
				   &macaddr, ipa_len ? " IP " : "",
				   ipa_len ? ipaddr2str(&ip, buf1, sizeof(buf1)) : "", flags, seq,
				   &vtep_ip, esi_buf, zebra_route_string(client->proto));
		}
		frrtrace(6, frr_zebra, zebra_vxlan_remote_macip_add, &macaddr, &ip, vni, &vtep_ip,
			 flags, &esi);

		/* Enqueue to workqueue for processing */
		zebra_rib_queue_evpn_rem_macip_add(vni, &macaddr, &ip, flags, seq, &vtep_ip, &esi);
	}

stream_failure:
	return;
}

/*
 * Handle remote vtep delete by kernel; re-add the vtep if we have it
 */
int zebra_vxlan_check_readd_vtep(struct interface *ifp, vni_t vni, struct ipaddr *vtep_ip)
{
	struct zebra_if *zif;
	struct zebra_vrf *zvrf = NULL;
	struct zebra_evpn *zevpn = NULL;
	struct zebra_vtep *zvtep = NULL;
	struct zebra_vxlan_vni *vnip;

	zif = ifp->info;
	assert(zif);

	/* If EVPN is not enabled, nothing to do. */
	if (!is_evpn_enabled())
		return 0;

	/* Locate VRF corresponding to interface. */
	zvrf = ifp->vrf->info;
	if (!zvrf)
		return -1;

	vnip = zebra_vxlan_if_vni_find(zif, vni);
	if (!vnip)
		return 0;

	/* Locate hash entry; it is expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn)
		return 0;

	/* If the remote vtep entry doesn't exists nothing to do */
	zvtep = zebra_evpn_vtep_find(zevpn, vtep_ip);
	if (!zvtep)
		return 0;

	zvtep->gr_refresh_time = monotime(NULL);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Del MAC for remote VTEP %pIA intf %s(%u) VNI %u - readd", vtep_ip,
			   ifp->name, ifp->ifindex, vni);

	zebra_evpn_vtep_install(zevpn, zvtep);
	return 0;
}

/*
 * Handle notification of MAC add/update over VxLAN. If the kernel is notifying
 * us, this must involve a multihoming scenario. Treat this as implicit delete
 * of any prior local MAC.
 */
static int zebra_vxlan_check_del_local_mac(struct interface *ifp,
					   struct interface *br_if,
					   struct ethaddr *macaddr,
					   vlanid_t vid, vni_t vni)
{
	struct zebra_if *zif;
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;

	zif = ifp->info;
	assert(zif);

	/* Check if EVPN is enabled. */
	if (!is_evpn_enabled())
		return 0;

	/* Locate hash entry; it is expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn)
		return 0;

	/* If entry doesn't exist, nothing to do. */
	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac)
		return 0;

	/* Is it a local entry? */
	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
		return 0;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug(
			"Add/update remote MAC %pEA intf %s(%u) VNI %u flags 0x%x - del local",
			macaddr, ifp->name, ifp->ifindex, vni, mac->flags);

	/* Remove MAC from BGP. */
	zebra_evpn_mac_send_del_to_client(zevpn->evi, macaddr, mac->flags, false /* force */);

	/*
	 * If there are no neigh associated with the mac delete the mac
	 * else mark it as AUTO for forward reference
	 */
	if (!listcount(mac->neigh_list)) {
		zebra_evpn_mac_del(zevpn, mac);
	} else {
		zebra_evpn_mac_clear_fwd_info(mac);
		UNSET_FLAG(mac->flags, ZEBRA_MAC_ALL_LOCAL_FLAGS);
		UNSET_FLAG(mac->flags, ZEBRA_MAC_STICKY);
		SET_FLAG(mac->flags, ZEBRA_MAC_AUTO);
		mac->rem_seq = 0;
	}

	return 0;
}

/* MAC notification from the dataplane with a network dest port -
 * 1. This can be a local MAC on a down ES (if fast-failover is not possible
 * 2. Or it can be a remote MAC
 */
int zebra_vxlan_dp_network_mac_add(struct interface *ifp, struct interface *br_if,
				   struct ethaddr *macaddr, vlanid_t vid, vni_t vni,
				   uint32_t nhg_id, bool sticky, bool dp_static,
				   const struct ipaddr *vtep_ip)
{
	struct zebra_evpn_es *es;
	struct interface *acc_ifp;

	/* If netlink message is with vid, it will have no nexthop.
	 * So skip it.
	 */
	if (vid) {
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
			zlog_debug("dpAdd MAC %pEA VID %u - ignore as no nhid",
				   macaddr, vid);
		return 0;
	}

	/* Get vxlan's vid for netlink message has no it. */
	vid = ((struct zebra_if *)ifp->info)
		      ->l2info.vxl.vni_info.vni.access_vlan;

	/*
	 * An extern_learn entry to a VTEP, without a nexthop group, is one
	 * zebra installed for a remote MAC, not something the dataplane
	 * learnt. Seen for a MAC that is local, it is a leftover of the MAC
	 * moving back (see zebra_evpn_rem_mac_net_entry_del()), from this
	 * zebra or a previous one - never a move. Remove it and keep the
	 * local MAC. This is also the backstop for a failed delete on the
	 * remote-to-local transition.
	 *
	 * On the VXLAN device dp_static is the entry's extern_learn flag.
	 *
	 * The kernel records no owner for a VXLAN FDB entry, so "zebra
	 * installed it" is an assumption: zebra is taken to be the only
	 * control plane that installs extern_learn entries on this device.
	 * It also assumes the dataplane does not learn on the VXLAN port
	 * ("learning off", as EVPN requires): a switchdev driver that learns
	 * there installs the same flags and state with a VTEP, and such an
	 * entry would be removed here instead of being taken for a move.
	 *
	 * EVPN-MH remote MACs are installed with a nexthop group and no
	 * VTEP address, and never reach this function; see
	 * zebra_evpn_rem_mac_net_entry_del().
	 */
	if (!nhg_id && dp_static && vtep_ip && !ipaddr_is_zero(vtep_ip)) {
		struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);
		struct zebra_mac *mac = zevpn ? zebra_evpn_mac_lookup(zevpn, macaddr) : NULL;

		if (mac && CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug(
					"dpAdd own remote MAC %pEA VTEP %pIA VNI %u for a local MAC - leftover, removing it",
					macaddr, vtep_ip, vni);
			zebra_evpn_rem_mac_net_entry_del(zevpn, macaddr, vtep_ip);
			return 0;
		}
	}

	/* if remote mac delete the local entry */
	if (!nhg_id || !zebra_evpn_nhg_is_local_es(nhg_id, &es)
	    || !zebra_evpn_es_local_mac_via_network_port(es)) {
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
			zlog_debug("dpAdd remote MAC %pEA VID %u", macaddr,
				   vid);
		return zebra_vxlan_check_del_local_mac(ifp, br_if, macaddr, vid,
						       vni);
	}

	/* If local MAC on a down local ES translate the network-mac-add
	 * to a local-active-mac-add
	 */
	if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
		zlog_debug("dpAdd local-nw-MAC %pEA VID %u", macaddr, vid);
	acc_ifp = es->zif->ifp;
	return zebra_vxlan_local_mac_add_update(
		acc_ifp, br_if, macaddr, vid, sticky,
		false /* local_inactive */, dp_static);
}

/*
 * Handle network MAC delete by kernel -
 * 1. readd the remote MAC if we have it
 * 2. local MAC with does ES may also need to be re-installed
 */
int zebra_vxlan_dp_network_mac_del(struct interface *ifp,
				   struct interface *br_if,
				   struct ethaddr *macaddr, vlanid_t vid,
				   vni_t vni)
{
	struct zebra_if *zif = NULL;
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_mac *mac = NULL;

	zif = ifp->info;
	assert(zif);

	/* Check if EVPN is enabled. */
	if (!is_evpn_enabled())
		return 0;

	/* check if this is a remote RMAC and readd similar to remote macs */
	zl3vni = zl3vni_lookup(vni);
	if (zl3vni)
		return zebra_vxlan_readd_remote_rmac(zl3vni, macaddr);

	/* Locate hash entry; it is expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn)
		return 0;

	/* If entry doesn't exist, nothing to do. */
	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac)
		return 0;

	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
		/* If remote entry simply re-install */
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
			zlog_debug(
				"dpDel remote MAC %pEA intf %s(%u) VNI %u - readd",
				macaddr, ifp->name, ifp->ifindex, vni);
		zebra_evpn_rem_mac_install(zevpn, mac, false /* was_static */);
	} else if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL) && mac->es
		   && zebra_evpn_es_local_mac_via_network_port(mac->es)) {
		/* If local entry via nw-port call local-del which will
		 * re-install entry in the dataplane is needed
		 */
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
			zlog_debug("dpDel local-nw-MAC %pEA VNI %u", macaddr,
				   vni);

		zebra_evpn_del_local_mac(zevpn, mac, false);
	}

	return 0;
}

/*
 * Handle local MAC delete (on a port or VLAN corresponding to this VNI).
 */
int zebra_vxlan_local_mac_del(struct interface *ifp, struct interface *br_if,
			      struct ethaddr *macaddr, vlanid_t vid)
{
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac;

	/* We are interested in MACs only on ports or (port, VLAN) that
	 * map to a VNI.
	 */
	zevpn = zebra_evpn_map_vlan(ifp, br_if, vid);
	if (!zevpn)
		return 0;
	if (!zevpn->overlay_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p doesn't have intf upon local MAC DEL",
				   zevpn->evi, zevpn);
		return -1;
	}

	/* If entry doesn't exist, nothing to do. */
	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!mac)
		return 0;

	/* Is it a local entry? */
	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL))
		return 0;

	return zebra_evpn_del_local_mac(zevpn, mac, false);
}

/*
 * Handle local MAC add (on a port or VLAN corresponding to this VNI).
 */
int zebra_vxlan_local_mac_add_update(struct interface *ifp,
				     struct interface *br_if,
				     struct ethaddr *macaddr, vlanid_t vid,
					 bool sticky, bool local_inactive,
					 bool dp_static)
{
	struct zebra_evpn *zevpn;
	struct zebra_vrf *zvrf;

	assert(ifp);

	/* We are interested in MACs only on ports or (port, VLAN) that
	 * map to an EVPN.
	 */
	zevpn = zebra_evpn_map_vlan(ifp, br_if, vid);
	if (!zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"        Add/Update %sMAC %pEA intf %s(%u) VID %u, could not find EVPN",
				sticky ? "sticky " : "", macaddr,
				ifp->name, ifp->ifindex, vid);
		return 0;
	}

	if (!zevpn->overlay_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("        VNI %u hash %p doesn't have intf upon local MAC ADD",
				   zevpn->evi, zevpn);
		return -1;
	}

	zvrf = zebra_vrf_get_evpn();
	return zebra_evpn_add_update_local_mac(zvrf, zevpn, ifp, macaddr, vid,
					       sticky, local_inactive,
					       dp_static, NULL);
}

/*
 * Handle message from client to delete a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_del_zapi(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	unsigned short l = 0;
	vni_t vni;
	struct ipaddr vtep_ip;

	if (!is_evpn_enabled()) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: EVPN is not enabled yet we have received a VTEP DEL msg",
				   __func__);
		return;
	}

	if (!EVPN_ENABLED(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv VTEP DEL zapi for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;

	while (l < hdr->length) {
		int flood_control __attribute__((unused));

		/* Obtain each remote VTEP and process. */
		STREAM_GETL(s, vni);
		l += 4;

		STREAM_GET_IPADDR(s, &vtep_ip);
		l += 2 + IPADDRSZ(&vtep_ip);

		/* Flood control is intentionally ignored right now */
		STREAM_GETL(s, flood_control);
		l += 4;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv VTEP DEL %pIA VNI %u from %s", &vtep_ip, vni,
				   zebra_route_string(client->proto));

		frrtrace(3, frr_zebra, zebra_vxlan_remote_vtep_del, &vtep_ip, vni, client->proto);
		/* Enqueue for processing */
		zebra_rib_queue_evpn_rem_vtep_del(zvrf_id(zvrf), vni, &vtep_ip);
	}

stream_failure:
	return;
}

/*
 * Handle message from client to delete a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_del(vrf_id_t vrf_id, vni_t vni, struct ipaddr *vtep_ip)
{
	struct zebra_evpn *zevpn;
	struct zebra_vtep *zvtep;
	struct interface *ifp;
	struct zebra_if *zif;
	struct zebra_vrf *zvrf;

	if (!is_evpn_enabled()) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: Can't process vtep del: EVPN is not enabled", __func__);
		return;
	}

	zvrf = zebra_vrf_lookup_by_id(vrf_id);
	if (!zvrf)
		return;

	if (!EVPN_ENABLED(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Can't process VTEP DEL for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	/* Locate VNI hash entry - expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Failed to locate VNI hash for remote VTEP DEL, VNI %u",
				vni);
		return;
	}

	ifp = zevpn->overlay_if;
	if (!ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p doesn't have intf upon remote VTEP DEL",
				   zevpn->evi, zevpn);
		return;
	}
	zif = ifp->info;

	/* If down or not mapped to a bridge, we're done. */
	if (!if_is_operative(ifp) || !zif->brslave_info.br_if)
		return;

	/* If the remote VTEP does not exist, there's nothing more to
	 * do.
	 * Otherwise, uninstall any remote MACs pointing to this VTEP
	 * and then, the VTEP entry itself and remove it.
	 */
	zvtep = zebra_evpn_vtep_find(zevpn, vtep_ip);
	if (!zvtep)
		return;

	zvtep->gr_refresh_time = monotime(NULL);

	zebra_evpn_vtep_uninstall(zevpn, zvtep, true);
	zebra_evpn_vtep_del(zevpn, zvtep);
}

/*
 * Handle message from client to add a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_add(vrf_id_t vrf_id, vni_t vni, struct ipaddr *vtep_ip,
				 int flood_control)
{
	struct zebra_evpn *zevpn;
	struct interface *ifp;
	struct zebra_if *zif;
	struct zebra_vtep *zvtep;
	struct zebra_vrf *zvrf;

	if (!is_evpn_enabled()) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: EVPN not enabled: can't process a VTEP ADD", __func__);
		return;
	}

	zvrf = zebra_vrf_lookup_by_id(vrf_id);
	if (!zvrf)
		return;

	if (!EVPN_ENABLED(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Can't process VTEP ADD for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	/* Locate VNI hash entry - expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		flog_err(
			EC_ZEBRA_VTEP_ADD_FAILED,
			"Failed to locate EVPN hash upon remote VTEP ADD, VNI %u",
			vni);
		return;
	}

	ifp = zevpn->overlay_if;
	if (!ifp) {
		flog_err(EC_ZEBRA_VTEP_ADD_FAILED,
			 "VNI %u hash %p doesn't have intf upon remote VTEP ADD", zevpn->evi,
			 zevpn);
		return;
	}

	zif = ifp->info;

	/* If down or not mapped to a bridge, we're done. */
	if (!if_is_operative(ifp) || !zif->brslave_info.br_if) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s VNI %u VTEP %pIA ifp %s oper %u br_if %u skipping update",
				   __func__, zevpn->evi, vtep_ip, ifp->name, if_is_operative(ifp),
				   !zif->brslave_info.br_if);
		return;
	}

	zvtep = zebra_evpn_vtep_find(zevpn, vtep_ip);
	if (zvtep) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: VTEP %pIA already exists for VNI %u flood_control %d (received flood_control %d)",
				   __func__, vtep_ip, vni, zvtep->flood_control, flood_control);

		/* Refresh entry */
		zvtep->gr_refresh_time = monotime(NULL);
		monotime(&zvtep->gr_imet_refresh_time);

		/* If the remote VTEP already exists check if
		 * the flood mode has changed: installing it again removes
		 * the HER fdb entry installed before if the new mode is not
		 * head-end-replication.
		 */
		if (zvtep->flood_control != flood_control) {
			zvtep->flood_control = flood_control;
			zebra_evpn_vtep_install(zevpn, zvtep);
		}
	} else {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: VTEP %pIA does not exist for VNI %u flood_control %d, adding it",
				   __func__, vtep_ip, vni, flood_control);

		zvtep = zebra_evpn_vtep_add(zevpn, vtep_ip, flood_control);
		if (zvtep) {
			monotime(&zvtep->gr_imet_refresh_time);
			zebra_evpn_vtep_install(zevpn, zvtep);
		} else {
			flog_err(EC_ZEBRA_VTEP_ADD_FAILED,
				 "Failed to add remote VTEP, VNI %u zevpn %p",
				 vni, zevpn);
		}
	}
}

/*
 * Handle message from client to add a remote VTEP for an EVPN.
 */
void zebra_vxlan_remote_vtep_add_zapi(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	unsigned short l = 0;
	vni_t vni;
	struct ipaddr vtep_ip;
	int flood_control;

	if (!is_evpn_enabled()) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: EVPN not enabled yet we received a VTEP ADD zapi msg",
				   __func__);
		return;
	}

	if (!EVPN_ENABLED(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv VTEP ADD zapi for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;

	while (l < hdr->length) {
		/* Obtain each remote VTEP and process. */
		STREAM_GETL(s, vni);
		l += 4;

		STREAM_GET_IPADDR(s, &vtep_ip);
		l += 2 + IPADDRSZ(&vtep_ip);

		STREAM_GETL(s, flood_control);
		l += 4;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Recv VTEP ADD %pIA VNI %u flood %d from %s", &vtep_ip, vni,
				   flood_control, zebra_route_string(client->proto));

		frrtrace(3, frr_zebra, zebra_vxlan_remote_vtep_add, &vtep_ip, vni, flood_control);
		/* Enqueue for processing */
		zebra_rib_queue_evpn_rem_vtep_add(zvrf_id(zvrf), vni, &vtep_ip, flood_control);
	}

stream_failure:
	return;
}

/*
 * Add/Del gateway macip to evpn
 * g/w can be:
 *  1. SVI interface on a vlan aware bridge
 *  2. SVI interface on a vlan unaware bridge
 *  3. vrr interface (MACVLAN) associated to a SVI
 * We advertise macip routes for an interface if it is associated to VxLan vlan
 */
int zebra_vxlan_add_del_gw_macip(struct interface *ifp, const struct prefix *p,
				 int add)
{
	struct ipaddr ip;
	struct ethaddr macaddr;
	struct zebra_evpn *zevpn = NULL;

	memset(&ip, 0, sizeof(ip));
	memset(&macaddr, 0, sizeof(macaddr));

	/* Check if EVPN is enabled. */
	if (!is_evpn_enabled())
		return 0;

	if (IS_ZEBRA_IF_MACVLAN(ifp)) {
		struct interface *svi_if =
			NULL; /* SVI corresponding to the MACVLAN */
		struct zebra_if *ifp_zif =
			NULL; /* Zebra daemon specific info for MACVLAN */
		struct zebra_if *svi_if_zif =
			NULL; /* Zebra daemon specific info for SVI*/

		ifp_zif = ifp->info;
		if (!ifp_zif)
			return -1;

		/*
		 * for a MACVLAN interface the link represents the svi_if
		 */
		svi_if = ifp_zif->link;
		if (!svi_if) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("MACVLAN %s(%u) without link information", ifp->name,
					   ifp->ifindex);
			return -1;
		}

		if (IS_ZEBRA_IF_VLAN(svi_if)) {
			/*
			 * If it is a vlan aware bridge then the link gives the
			 * bridge information
			 */
			struct interface *svi_if_link = NULL;

			svi_if_zif = svi_if->info;
			if (svi_if_zif) {
				svi_if_link = svi_if_zif->link;
				zevpn = zebra_evpn_from_svi(svi_if,
							    svi_if_link);
			}
		} else if (IS_ZEBRA_IF_BRIDGE(svi_if)) {
			/*
			 * If it is a vlan unaware bridge then svi is the bridge
			 * itself
			 */
			zevpn = zebra_evpn_from_svi(svi_if, svi_if);
		}
	} else if (IS_ZEBRA_IF_VLAN(ifp)) {
		struct zebra_if *svi_if_zif =
			NULL; /* Zebra daemon specific info for SVI */
		struct interface *svi_if_link =
			NULL; /* link info for the SVI = bridge info */

		svi_if_zif = ifp->info;
		if (svi_if_zif) {
			svi_if_link = svi_if_zif->link;
			if (svi_if_link)
				zevpn = zebra_evpn_from_svi(ifp, svi_if_link);
		}
	} else if (IS_ZEBRA_IF_BRIDGE(ifp)) {
		zevpn = zebra_evpn_from_svi(ifp, ifp);
	}

	if (!zevpn)
		return 0;

	if (!zevpn->overlay_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p doesn't have intf upon MACVLAN up", zevpn->evi,
				   zevpn);
		return -1;
	}

	/* VRR IP is advertised only if gw-macip-adv-enabled */
	if (IS_ZEBRA_IF_MACVLAN(ifp)) {
		if (!advertise_gw_macip_enabled(zevpn))
			return 0;
	} else {
		/* SVI IP is advertised if gw or svi macip-adv-enabled */
		if (!advertise_svi_macip_enabled(zevpn)
		    && !advertise_gw_macip_enabled(zevpn))
			return 0;
	}

	memcpy(&macaddr.octet, ifp->hw_addr, ETH_ALEN);

	if (p->family == AF_INET) {
		ip.ipa_type = IPADDR_V4;
		memcpy(&(ip.ipaddr_v4), &(p->u.prefix4),
		       sizeof(struct in_addr));
	} else if (p->family == AF_INET6) {
		ip.ipa_type = IPADDR_V6;
		memcpy(&(ip.ipaddr_v6), &(p->u.prefix6),
		       sizeof(struct in6_addr));
	}


	if (add)
		zebra_evpn_gw_macip_add(ifp, zevpn, &macaddr, &ip);
	else
		zebra_evpn_gw_macip_del(ifp, zevpn, &ip);

	return 0;
}

struct zl3vni_svi_walk_ctx {
	const struct interface *svi_if;
	struct zebra_l3vni *zl3vni;
};

/* Find the L3VNI using an SVI. */
static int zl3vni_svi_walk(struct hash_bucket *bucket, void *arg)
{
	struct zebra_l3vni *zl3vni = bucket->data;
	struct zl3vni_svi_walk_ctx *wctx = arg;

	if (zl3vni->svi_if != wctx->svi_if)
		return HASHWALK_CONTINUE;

	wctx->zl3vni = zl3vni;
	return HASHWALK_ABORT;
}

/*
 * Handle SVI interface going down.
 * SVI can be associated to either L3-VNI or L2-VNI.
 * For L2-VNI: At this point, this is a NOP since
 *	the kernel deletes the neighbor entries on this SVI (if any).
 *      We only need to update the vrf corresponding to zevpn.
 * For L3-VNI: L3-VNI is operationally down, update mac-ip routes and delete
 *	from bgp
 */
int zebra_vxlan_svi_down(struct interface *ifp, struct interface *link_if)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zl3vni_svi_walk_ctx wctx = {};

	zl3vni = zl3vni_from_svi(ifp, link_if);
	if (zl3vni) {

		/* process l3-vni down */
		zebra_vxlan_process_l3vni_oper_down(zl3vni);

		/* remove association with svi-if */
		zl3vni->svi_if = NULL;
	} else {
		struct zebra_evpn *zevpn = NULL;

		/* Unlink the SVI from the access VLAN */
		zebra_evpn_acc_bd_svi_set(ifp->info, link_if->info, false);

		/* since we dont have svi corresponding to zevpn, we associate it
		 * to default vrf. Note: the corresponding neigh entries on the
		 * SVI would have already been deleted */
		zevpn = zebra_evpn_from_svi(ifp, link_if);

		if (zevpn) {
			/* The kernel removed the remote neighbors: the FPM too. */
			zebra_evpn_rem_neigh_svi_down(zevpn, ifp);

			/* remove from l3-vni list */
			zl3vni = zl3vni_from_vrf(zevpn->vrf_id);
			if (zl3vni)
				listnode_delete(zl3vni->l2vnis, zevpn);

			zevpn->svi_if = NULL;
			zevpn->vrf_id = VRF_DEFAULT;

			/* update the tenant vrf in BGP */
			if (zevpn->overlay_if && if_is_operative(zevpn->overlay_if))
				zebra_evpn_send_add_to_client(zevpn);
		}

		/*
		 * Without VLAN filtering, the SVI (the bridge itself) only maps
		 * to an L3VNI whose vxlan interface is up. One whose vxlan
		 * interface went down first, the L3VNI with it, still has its
		 * next hops installed on the SVI: the kernel removes them now,
		 * remove them from the FPM too, so that they are installed
		 * again when the L3VNI comes back up.
		 */
		wctx.svi_if = ifp;
		hash_walk(zrouter.l3vni_table, zl3vni_svi_walk, &wctx);
		if (wctx.zl3vni)
			zl3vni_nh_uninstall_all(wctx.zl3vni, true /*flushed_only*/);
	}
	return 0;
}

/*
 * Handle SVI interface coming up.
 * SVI can be associated to L3-VNI (l3vni vxlan interface) or L2-VNI (l2-vni
 * vxlan intf).
 * For L2-VNI: we need to install any remote neighbors entries (used for
 * arp-suppression)
 * For L3-VNI: SVI will be used to get the rmac to be used with L3-VNI
 */
int zebra_vxlan_svi_up(struct interface *ifp, struct interface *link_if)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_svi(ifp, link_if);
	if (zl3vni) {

		/* associate with svi */
		zl3vni->svi_if = ifp;

		/* process oper-up */
		if (is_l3vni_oper_up(zl3vni))
			zebra_vxlan_process_l3vni_oper_up(zl3vni);
	} else {
		/* process SVI up for l2-vni */
		struct zebra_neigh *n;

		zevpn = zebra_evpn_from_svi(ifp, link_if);
		if (!zevpn)
			return 0;

		if (!zevpn->overlay_if) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("VNI %u hash %p doesn't have intf upon SVI up",
					   zevpn->evi, zevpn);
			return -1;
		}

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("SVI %s(%u) VNI %u VRF %s is UP, installing neighbors",
				   ifp->name, ifp->ifindex, zevpn->evi, ifp->vrf->name);

		/* update the vrf information for l2-vni and inform bgp */
		zevpn->svi_if = ifp;
		zevpn->vrf_id = ifp->vrf->vrf_id;

		zl3vni = zl3vni_from_vrf(zevpn->vrf_id);
		if (zl3vni)
			listnode_add_sort_nodup(zl3vni->l2vnis, zevpn);

		if (if_is_operative(zevpn->overlay_if))
			zebra_evpn_send_add_to_client(zevpn);

		/* Install any remote neighbors for this VNI. */
		frr_each (zebra_neigh_db, zevpn->neigh_table, n)
			zebra_evpn_install_neigh_hash(zevpn, n);

		/* Link the SVI from the access VLAN */
		zebra_evpn_acc_bd_svi_set(ifp->info, link_if->info, true);

		/* Update MACIP routes created by advertise-svi-ip */
		if (advertise_svi_macip_enabled(zevpn)) {
			zebra_evpn_del_macip_for_intf(ifp, zevpn);
			zebra_evpn_add_macip_for_intf(ifp, zevpn);
		}
	}

	return 0;
}

/*
 * Handle MAC-VLAN interface going down.
 * L3VNI: When MAC-VLAN interface goes down,
 * find its associated SVI and update type2/type-5 routes
 * with SVI as RMAC
 */
void zebra_vxlan_macvlan_down(struct interface *ifp)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_if *zif, *link_zif;
	struct interface *link_ifp, *link_if;

	zif = ifp->info;
	assert(zif);
	link_ifp = zif->link;
	if (!link_ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"macvlan parent link is not found. Parent index %d ifp %s",
				zif->link_ifindex,
				ifindex2ifname(zif->link_ifindex,
					       ifp->vrf->vrf_id));
		return;
	}
	link_zif = link_ifp->info;
	assert(link_zif);

	/*
	 * The parent of the MAC-VLAN interface is the SVI. When the bridge is
	 * not VLAN-aware, the SVI is the bridge itself.
	 */
	if (IS_ZEBRA_IF_BRIDGE(link_ifp))
		link_if = link_ifp;
	else
		link_if = link_zif->link;

	zl3vni = zl3vni_from_svi(link_ifp, link_if);
	if (zl3vni) {
		zl3vni->mac_vlan_if = NULL;
		if (is_l3vni_oper_up(zl3vni))
			zebra_vxlan_process_l3vni_oper_up(zl3vni);
	}
}

/*
 * Handle MAC-VLAN interface going up.
 * L3VNI: When MAC-VLAN interface comes up,
 * find its associated SVI and update type-2 routes
 * with MAC-VLAN's MAC as RMAC and for type-5 routes
 * use SVI's MAC as RMAC.
 */
void zebra_vxlan_macvlan_up(struct interface *ifp)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_if *zif, *link_zif;
	struct interface *link_ifp, *link_if;

	zif = ifp->info;
	assert(zif);

	if (zif->link_nsid)
		/* the link interface is another namespace */
		return;

	link_ifp = zif->link;
	if (!link_ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"macvlan parent link is not found. Parent index %d ifp %s",
				zif->link_ifindex,
				ifindex2ifname(zif->link_ifindex,
					       ifp->vrf->vrf_id));
		return;
	}
	link_zif = link_ifp->info;
	assert(link_zif);

	/*
	 * The parent of the MAC-VLAN interface is the SVI. When the bridge is
	 * not VLAN-aware, the SVI is the bridge itself.
	 */
	if (IS_ZEBRA_IF_BRIDGE(link_ifp))
		link_if = link_ifp;
	else
		link_if = link_zif->link;

	zl3vni = zl3vni_from_svi(link_ifp, link_if);
	if (zl3vni) {
		/* associate with macvlan (VRR) interface */
		zl3vni->mac_vlan_if = ifp;

		/* process oper-up */
		if (is_l3vni_oper_up(zl3vni))
			zebra_vxlan_process_l3vni_oper_up(zl3vni);
	}
}

static void zl3vni_ifp_ref_cleanup_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_l3vni *zl3vni = bucket->data;
	const struct interface *ifp = arg;

	if (zl3vni->overlay_if == ifp)
		zl3vni->overlay_if = NULL;
	if (zl3vni->svi_if == ifp)
		zl3vni->svi_if = NULL;
	if (zl3vni->mac_vlan_if == ifp)
		zl3vni->mac_vlan_if = NULL;
	if (zl3vni->bridge_if == ifp) {
		zl3vni->bridge_if = NULL;
		zl3vni->vid = 0;
	}
}

static void zevpn_ifp_ref_cleanup_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn *zevpn = bucket->data;
	const struct interface *ifp = arg;

	if (zevpn->overlay_if == ifp)
		zevpn->overlay_if = NULL;
	if (zevpn->svi_if == ifp)
		zevpn->svi_if = NULL;
	if (zevpn->bridge_if == ifp) {
		zevpn->bridge_if = NULL;
		zevpn->vid = 0;
	}
}

void zebra_vxlan_if_ref_cleanup(struct interface *ifp)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	if (zvrf && zvrf->evpn_table)
		hash_iterate(zvrf->evpn_table, zevpn_ifp_ref_cleanup_cb, ifp);

	if (zrouter.l3vni_table)
		hash_iterate(zrouter.l3vni_table, zl3vni_ifp_ref_cleanup_cb, ifp);
}

void zebra_vxlan_process_vrf_vni_cmd(struct zebra_vrf *zvrf, vni_t vni,
				     int filter, int add)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct zebra_vrf *zvrf_evpn = NULL;
	struct zebra_vxlan_vni *vnip = NULL;
	struct zebra_if *vxlan_if_zif = NULL;
	struct interface *br_if = NULL;

	zvrf_evpn = zebra_vrf_get_evpn();

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("vrf %s vni %u %s", zvrf_name(zvrf), vni,
			   add ? "ADD" : "DEL");

	if (add) {
		/* Remove L2VNI if present */
		zebra_vxlan_handle_vni_transition(zvrf, vni, add);

		/* add the L3-VNI to the global table */
		zl3vni = zl3vni_add(vni, zvrf_id(zvrf), &zebra_evpn_vxlan_dp);

		/* associate the vrf with vni */
		zvrf->l3vni = vni;

		/* set the filter in l3vni to denote if we are using l3vni only
		 * for prefix routes
		 */
		if (filter)
			SET_FLAG(zl3vni->filter, PREFIX_ROUTES_ONLY);

		/* associate with vxlan-intf;
		 * we need to associate with the vxlan-intf first
		 */
		zl3vni->overlay_if = zl3vni_map_to_vxlan_if(zl3vni);

		if (zl3vni->overlay_if)
			vxlan_if_zif = zl3vni->overlay_if->info;

		/* associate with corresponding SVI interface, we can associate
		 * with svi-if only after vxlan interface association is
		 * complete
		 */
		zl3vni->svi_if = zl3vni_map_to_svi_if(zl3vni);

		zl3vni->mac_vlan_if = zl3vni_map_to_mac_vlan_if(zl3vni);

		if (vxlan_if_zif) {
			vnip = zebra_vxlan_if_vni_find(vxlan_if_zif, vni);
			br_if = vxlan_if_zif->brslave_info.br_if;
		}

		if (vnip) {
			zl3vni->vid = vnip->access_vlan;

			/*
			 * Re-establish VLAN<->VxLAN reference for L3-VNI.
			 * This is needed when transitioning from L2-VNI back to
			 * L3-VNI (e.g., "no vni X" followed by "vni X"), as the
			 * reference was dropped during the L3->L2 transition by
			 * zebra_vxlan_if_vni_remove(). This call increments the
			 * reference count to maintain proper VLAN association.
			 * Note: zebra_evpn_vl_overlay_ref() is idempotent and safely
			 * handles duplicate calls for the same VNI.
			 */
			if (vxlan_if_zif)
				zebra_evpn_vl_overlay_ref(vnip->access_vlan, &zebra_evpn_vxlan_dp,
							  vnip->vni, vxlan_if_zif);
		}

		if (br_if)
			zl3vni_bridge_if_set(zl3vni, br_if, true);

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"%s: l3vni %u svi_if %s mac_vlan_if %s",
				__func__, vni,
				zl3vni->svi_if ? zl3vni->svi_if->name : "NIL",
				zl3vni->mac_vlan_if ? zl3vni->mac_vlan_if->name
						    : "NIL");

		/* formulate l2vni list */
		hash_iterate(zvrf_evpn->evpn_table, zevpn_add_to_l3vni_list,
			     zl3vni);

		if (is_l3vni_oper_up(zl3vni))
			zebra_vxlan_process_l3vni_oper_up(zl3vni);

	} else {
		zl3vni = zl3vni_lookup(vni);
		assert(zl3vni);

		zebra_vxlan_process_l3vni_oper_down(zl3vni);

		struct l3vni_walk_ctx wctx;
		struct zebra_neigh *n;

		wctx.zl3vni = zl3vni;
		wctx.gr_stale_cleanup = false;
		wctx.gr_cleanup_time = 0;

		/* delete and uninstall all rmacs */
		hash_iterate(zl3vni->rmac_table, zl3vni_del_rmac_hash_entry, &wctx);

		/* delete and uninstall all next-hops */
		frr_each_safe (zebra_neigh_db, zl3vni->nh_table, n)
			zl3vni_del_nh_hash_entry(&wctx, n);

		zvrf->l3vni = 0;
		zl3vni_del(zl3vni);

		/* Add L2VNI for this VNI */
		zebra_vxlan_handle_vni_transition(zvrf, vni, add);
	}
}

int zebra_vxlan_vrf_enable(struct zebra_vrf *zvrf)
{
	struct zebra_l3vni *zl3vni = NULL;

	if (zvrf->l3vni)
		zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (!zl3vni)
		return 0;

	zl3vni->vrf_id = zvrf_id(zvrf);
	if (is_l3vni_oper_up(zl3vni))
		zebra_vxlan_process_l3vni_oper_up(zl3vni);
	return 0;
}

int zebra_vxlan_vrf_disable(struct zebra_vrf *zvrf)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct l3vni_walk_ctx wctx;
	struct zebra_neigh *n;

	if (zvrf->l3vni)
		zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (!zl3vni)
		return 0;

	zebra_vxlan_process_l3vni_oper_down(zl3vni);

	wctx.zl3vni = zl3vni;
	wctx.gr_stale_cleanup = false;
	wctx.gr_cleanup_time = 0;

	/* delete and uninstall all rmacs */
	hash_iterate(zl3vni->rmac_table, zl3vni_del_rmac_hash_entry, &wctx);
	/* delete and uninstall all next-hops */
	frr_each_safe (zebra_neigh_db, zl3vni->nh_table, n)
		zl3vni_del_nh_hash_entry(&wctx, n);

	zl3vni->vrf_id = VRF_UNKNOWN;

	return 0;
}

int zebra_vxlan_vrf_delete(struct zebra_vrf *zvrf)
{
	struct zebra_l3vni *zl3vni = NULL;
	vni_t vni;

	if (zvrf->l3vni)
		zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (!zl3vni)
		return 0;

	vni = zl3vni->vni;
	zl3vni_del(zl3vni);

	if (!zrouter.in_shutdown)
		zebra_vxlan_handle_vni_transition(zvrf, vni, 0);

	return 0;
}

/*
 * Handle message from client to specify the flooding mechanism for
 * BUM packets. The default is to do head-end (ingress) replication
 * and the other supported option is to disable it. This applies to
 * all BUM traffic and disabling it applies to both the transmit and
 * receive direction.
 */
void zebra_vxlan_flood_control(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	vni_t vni = 0;
	enum vxlan_flood_control flood_ctrl;
	void *args[2];

	if (!EVPN_ENABLED(zvrf)) {
		flog_err(EC_ZEBRA_VXLAN_FLOOD_CONTROL_NON_EVPN,
			 "EVPN flood control for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;
	STREAM_GETC(s, flood_ctrl);
	STREAM_GETL(s, vni);

	if (vni == VNI_MAX) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN flood control %u, currently %u", flood_ctrl,
				   zvrf->vxlan_flood_ctrl);

		if (zvrf->vxlan_flood_ctrl == flood_ctrl)
			return;

		zvrf->vxlan_flood_ctrl = flood_ctrl;
	} else {
		/* A per-VNI mode only applies to its VNI: the global mode stays
		 * for the other VNIs.  bgpd sends it again when the VNI comes up.
		 */
		struct zebra_evpn *zevpn = zebra_evpn_lookup(vni);

		if (!zevpn) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("EVPN flood control for unknown VNI %u", vni);
			return;
		}

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN flood control %u for VNI %u, currently %u", flood_ctrl,
				   vni, zevpn->flood_ctrl);

		if (zevpn->flood_ctrl == flood_ctrl)
			return;

		zevpn->flood_ctrl = flood_ctrl;
	}

	args[0] = &vni;
	args[1] = zvrf;

	/* Install or uninstall flood entries corresponding to
	 * remote VTEPs.
	 */
	hash_iterate(zvrf->evpn_table,
		     (void (*)(struct hash_bucket *, void *))zebra_evpn_handle_flooding_remote_vteps,
		     args);

stream_failure:
	return;
}

/*
 * Handle message from client to enable/disable advertisement of svi macip
 * routes
 */
void zebra_vxlan_advertise_svi_macip(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	int advertise;
	vni_t vni = 0;
	struct zebra_evpn *zevpn = NULL;
	struct interface *ifp = NULL;

	if (!EVPN_ENABLED(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN SVI-MACIP Adv for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;
	STREAM_GETC(s, advertise);
	STREAM_GETL(s, vni);

	if (!vni) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN SVI-MACIP Adv %s, currently %s",
				   advertise ? "enabled" : "disabled",
				   advertise_svi_macip_enabled(NULL)
					   ? "enabled"
					   : "disabled");

		if (zvrf->advertise_svi_macip == advertise)
			return;


		zvrf->advertise_svi_macip = advertise;
		if (advertise)
			hash_iterate(zvrf->evpn_table,
				     zebra_evpn_gw_macip_add_for_evpn_hash,
				     NULL);
		else
			hash_iterate(zvrf->evpn_table, zebra_evpn_svi_macip_del_for_evpn_hash,
				     NULL);

	} else {
		struct zebra_if *zif = NULL;
		struct interface *vlan_if = NULL;
		vlanid_t vid;
		int old_advertise;

		zevpn = zebra_evpn_lookup(vni);
		if (!zevpn)
			return;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"EVPN SVI macip Adv %s on VNI %d, currently %s",
				advertise ? "enabled" : "disabled", vni,
				advertise_svi_macip_enabled(zevpn)
					? "enabled"
					: "disabled");

		old_advertise = advertise_svi_macip_enabled(zevpn);

		/* Store flag even though SVI is not present.
		 * Once SVI comes up triggers self MAC-IP route add.
		 */
		zevpn->advertise_svi_macip = advertise;
		if (advertise_svi_macip_enabled(zevpn) == old_advertise)
			return;

		ifp = zevpn->overlay_if;
		if (!ifp)
			return;

		zif = ifp->info;

		/* If down or not mapped to a bridge, we're done. */
		if (!if_is_operative(ifp) || !zif->brslave_info.br_if)
			return;

		if (!zebra_evpn_access_vlan_get(zevpn, &vid))
			return;

		vlan_if = zvid_map_to_svi(vid, zif->brslave_info.br_if);
		if (!vlan_if)
			return;

		if (advertise) {
			/* Add primary SVI MAC-IP */
			zebra_evpn_add_macip_for_intf(vlan_if, zevpn);
		} else if (!advertise_gw_macip_enabled(zevpn)) {
			/* Del primary SVI MAC-IP */
			zebra_evpn_del_macip_for_intf(vlan_if, zevpn);
		}
	}

stream_failure:
	return;
}

/*
 * Handle message from client to enable/disable advertisement of g/w macip
 * routes
 */
void zebra_vxlan_advertise_subnet(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	int advertise;
	vni_t vni = 0;
	struct zebra_evpn *zevpn = NULL;
	struct interface *ifp = NULL;
	struct zebra_if *zif = NULL;
	struct interface *vlan_if = NULL;
	vlanid_t vid;

	if (!EVPN_ENABLED(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN GW-MACIP Adv for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;
	STREAM_GETC(s, advertise);
	STREAM_GETL(s, vni);

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn)
		return;

	if (zevpn->advertise_subnet == advertise)
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN subnet Adv %s on VNI %d, currently %s",
			   advertise ? "enabled" : "disabled", vni,
			   zevpn->advertise_subnet ? "enabled" : "disabled");


	zevpn->advertise_subnet = advertise;

	ifp = zevpn->overlay_if;
	if (!ifp)
		return;

	zif = ifp->info;

	/* If down or not mapped to a bridge, we're done. */
	if (!if_is_operative(ifp) || !zif->brslave_info.br_if)
		return;

	if (!zebra_evpn_access_vlan_get(zevpn, &vid))
		return;

	vlan_if = zvid_map_to_svi(vid, zif->brslave_info.br_if);
	if (!vlan_if)
		return;

	if (zevpn->advertise_subnet)
		zebra_evpn_advertise_subnet(zevpn, vlan_if, 1);
	else
		zebra_evpn_advertise_subnet(zevpn, vlan_if, 0);

stream_failure:
	return;
}

/*
 * Handle message from client to enable/disable advertisement of g/w macip
 * routes
 */
void zebra_vxlan_advertise_gw_macip(ZAPI_HANDLER_ARGS)
{
	struct stream *s;
	int advertise;
	vni_t vni = 0;
	struct zebra_evpn *zevpn = NULL;
	struct interface *ifp = NULL;

	if (!EVPN_ENABLED(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN GW-MACIP Adv for non-EVPN VRF %u", zvrf_id(zvrf));
		return;
	}

	s = msg;
	STREAM_GETC(s, advertise);
	STREAM_GETL(s, vni);

	if (!vni) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN gateway macip Adv %s, currently %s",
				   advertise ? "enabled" : "disabled",
				   advertise_gw_macip_enabled(NULL)
					   ? "enabled"
					   : "disabled");

		if (zvrf->advertise_gw_macip == advertise)
			return;

		zvrf->advertise_gw_macip = advertise;

		/* zevpn is NULL in the global branch; the walkers re-check
		 * the per-EVPN override themselves.
		 */
		if (advertise_gw_macip_enabled(NULL))
			hash_iterate(zvrf->evpn_table,
				     zebra_evpn_gw_macip_add_for_evpn_hash,
				     NULL);
		else
			hash_iterate(zvrf->evpn_table,
				     zebra_evpn_gw_macip_del_for_evpn_hash,
				     NULL);

	} else {
		struct zebra_if *zif = NULL;
		struct interface *vlan_if = NULL;
		struct interface *vrr_if = NULL;
		vlanid_t vid;
		int old_advertise;

		zevpn = zebra_evpn_lookup(vni);
		if (!zevpn)
			return;

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"EVPN gateway macip Adv %s on VNI %d, currently %s",
				advertise ? "enabled" : "disabled", vni,
				advertise_gw_macip_enabled(zevpn) ? "enabled"
								  : "disabled");

		old_advertise = advertise_gw_macip_enabled(zevpn);
		frrtrace(3, frr_zebra, zebra_vxlan_advertise_gw_macip, advertise, vni,
			 old_advertise);

		zevpn->advertise_gw_macip = advertise;
		if (advertise_gw_macip_enabled(zevpn) == old_advertise)
			return;

		ifp = zevpn->overlay_if;
		if (!ifp)
			return;

		zif = ifp->info;

		/* If down or not mapped to a bridge, we're done. */
		if (!if_is_operative(ifp) || !zif->brslave_info.br_if)
			return;

		if (!zebra_evpn_access_vlan_get(zevpn, &vid))
			return;

		vlan_if = zvid_map_to_svi(vid, zif->brslave_info.br_if);
		if (!vlan_if)
			return;

		if (advertise_gw_macip_enabled(zevpn)) {
			/* Add primary SVI MAC-IP */
			zebra_evpn_add_macip_for_intf(vlan_if, zevpn);

			/* Add VRR MAC-IP - if any*/
			vrr_if = zebra_get_vrr_intf_for_svi(vlan_if);
			if (vrr_if)
				zebra_evpn_add_macip_for_intf(vrr_if, zevpn);
		} else {
			/* Del primary MAC-IP */
			zebra_evpn_del_macip_for_intf(vlan_if, zevpn);

			/* Re-advertise it as an SVI route, if enabled. */
			if (advertise_svi_macip_enabled(zevpn))
				zebra_evpn_add_macip_for_intf(vlan_if, zevpn);

			/* Del VRR MAC-IP - if any*/
			vrr_if = zebra_get_vrr_intf_for_svi(vlan_if);
			if (vrr_if)
				zebra_evpn_del_macip_for_intf(vrr_if, zevpn);
		}
	}

stream_failure:
	return;
}

static int macfdb_read_ns(struct ns *ns,
			  void *_in_param __attribute__((unused)),
			  void **out_param __attribute__((unused)))
{
	struct zebra_ns *zns = ns->info;

	dplane_fdb_read(zns);
	return NS_WALK_CONTINUE;
}

static int neigh_read_ns(struct ns *ns,
			 void *_in_param __attribute__((unused)),
			 void **out_param __attribute__((unused)))
{
	struct zebra_ns *zns = ns->info;

	dplane_neigh_read(zns);
	return NS_WALK_CONTINUE;
}

/*
 * Handle message from client to learn (or stop learning) about VNIs and MACs.
 * When enabled, the VNI hash table will be built and MAC FDB table read;
 * when disabled, the entries should be deleted and remote VTEPs and MACs
 * uninstalled from the kernel.
 * This also informs the setting for BUM handling at the time this change
 * occurs; it is relevant only when specifying "learn".
 */
void zebra_vxlan_advertise_all_vni(ZAPI_HANDLER_ARGS)
{
	struct stream *s = NULL;
	int advertise = 0;
	enum vxlan_flood_control flood_ctrl;

	/* Mismatch between EVPN VRF and current VRF (should be prevented by
	 * bgpd's cli) */
	if (is_evpn_enabled() && !EVPN_ENABLED(zvrf))
		return;

	s = msg;
	STREAM_GETC(s, advertise);
	STREAM_GETC(s, flood_ctrl);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN VRF %s(%u) VNI Adv %s, currently %s, flood control %u",
			   zvrf_name(zvrf), zvrf_id(zvrf),
			   advertise ? "enabled" : "disabled",
			   is_evpn_enabled() ? "enabled" : "disabled",
			   flood_ctrl);

	if (zvrf->advertise_all_vni == advertise)
		return;

	zvrf->advertise_all_vni = advertise;
	if (EVPN_ENABLED(zvrf)) {
		zrouter.evpn_vrf = zvrf;

		/* Note BUM handling */
		zvrf->vxlan_flood_ctrl = flood_ctrl;

		/* Build EVPN hash table and inform BGP. */
		zevpn_build_hash_table();

		/* Replay ESs after VNIs so ES-EVIs can resolve their VNI. */
		zebra_evpn_es_send_all_to_client(true /* add */);

		/* Add all SVI (L3 GW) MACs to BGP*/
		hash_iterate(zvrf->evpn_table,
			     zebra_evpn_gw_macip_add_for_evpn_hash, NULL);

		/* Read the MAC FDB */
		ns_walk_func(macfdb_read_ns, NULL, NULL);

		/* Read neighbors */
		ns_walk_func(neigh_read_ns, NULL, NULL);
	} else {
		/* Cleanup VTEPs for all EVPNs - uninstall from
		 * kernel and free entries.
		 */
		hash_iterate(zvrf->evpn_table, zebra_evpn_vxlan_cleanup_all,
			     zvrf);

		/* Delete all ESs in BGP */
		zebra_evpn_es_send_all_to_client(false /* add */);

		/* cleanup all l3vnis */
		hash_iterate(zrouter.l3vni_table, zl3vni_cleanup_all, NULL);

		/* Mark as "no EVPN VRF" */
		zrouter.evpn_vrf = NULL;
	}

stream_failure:
	return;
}

/*
 * Allocate EVPN hash table for this VRF and do other initialization.
 * NOTE: Currently supported only for default VRF.
 */
void zebra_vxlan_init_tables(struct zebra_vrf *zvrf)
{
	char buffer[80];

	if (!zvrf)
		return;

	snprintf(buffer, sizeof(buffer), "Zebra VRF EVPN Table: %s",
		 zvrf->vrf->name);
	zvrf->evpn_table = hash_create_size(8, zebra_evpn_hash_keymake,
					    zebra_evpn_hash_cmp, buffer);

	snprintf(buffer, sizeof(buffer), "Zebra VxLAN SG Table: %s",
		 zvrf->vrf->name);
	zvrf->vxlan_sg_table = hash_create_size(8, zebra_vxlan_sg_hash_key_make,
						zebra_vxlan_sg_hash_eq, buffer);
}

/* Cleanup EVPN info, but don't free the table. */
void zebra_vxlan_cleanup_tables(struct zebra_vrf *zvrf)
{
	struct zebra_vrf *evpn_zvrf = zebra_vrf_get_evpn();

	hash_iterate(zvrf->evpn_table, zebra_evpn_vxlan_cleanup_all, zvrf);
	zebra_vxlan_cleanup_sg_table(zvrf);

	if (zvrf == evpn_zvrf)
		zebra_evpn_es_cleanup();
}

/* Close all EVPN handling */
void zebra_vxlan_close_tables(struct zebra_vrf *zvrf)
{
	if (!zvrf)
		return;
	hash_iterate(zvrf->evpn_table, zebra_evpn_vxlan_cleanup_all, zvrf);
	hash_clean_and_free(&zvrf->evpn_table, NULL);
	if (zvrf->vxlan_sg_table) {
		zebra_vxlan_cleanup_sg_table(zvrf);
		hash_clean_and_free(&zvrf->vxlan_sg_table, NULL);
	}
}

/* init the l3vni table */
void zebra_vxlan_init(void)
{
	zrouter.l3vni_table = hash_create(l3vni_hash_keymake, l3vni_hash_cmp,
					  "Zebra VRF L3 VNI table");

	zebra_neigh_db_init(svd_nh_table);

	zrouter.evpn_vrf = NULL;
	zebra_evpn_mh_init();

	zebra_evpn_dp_register(&zebra_evpn_vxlan_dp);
}

void zebra_vxlan_terminate(void)
{
	struct zebra_neigh *n;

	while ((n = zebra_neigh_db_pop(svd_nh_table)))
		svd_nh_del_terminate(n);

	zebra_neigh_db_fini(svd_nh_table);
}

/* free l3vni table */
void zebra_vxlan_disable(void)
{
	hash_clean_and_free(&zrouter.l3vni_table, NULL);
	zebra_evpn_mh_terminate();
}

/* get the l3vni svi ifindex */
ifindex_t get_l3vni_svi_ifindex(vrf_id_t vrf_id)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni || !is_l3vni_oper_up(zl3vni))
		return 0;

	return zl3vni->svi_if->ifindex;
}

/* get the l3vni vxlan ifindex */
ifindex_t get_l3vni_vxlan_ifindex(vrf_id_t vrf_id)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni || !is_l3vni_oper_up(zl3vni))
		return 0;

	return zl3vni->overlay_if->ifindex;
}

/* get the l3vni vni */
vni_t get_l3vni_vni(vrf_id_t vrf_id)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni || !is_l3vni_oper_up(zl3vni))
		return 0;

	return zl3vni->vni;
}

/* is the vrf l3vni SVD backed? */
bool is_vrf_l3vni_svd_backed(vrf_id_t vrf_id)
{
	struct zebra_l3vni *zl3vni = NULL;

	zl3vni = zl3vni_from_vrf(vrf_id);
	if (!zl3vni || !is_l3vni_oper_up(zl3vni))
		return false;

	return IS_ZL3VNI_SVD_BACKED(zl3vni);
}

/************************** vxlan SG cache management ************************/
/* Inform PIM about the mcast group */
static int zebra_vxlan_sg_send(struct zebra_vrf *zvrf,
		struct prefix_sg *sg,
		char *sg_str, uint16_t cmd)
{
	struct zserv *client = NULL;
	struct stream *s = NULL;

	client = zserv_find_client(ZEBRA_ROUTE_PIM, 0);
	if (!client)
		return 0;

	if (!CHECK_FLAG(zvrf->flags, ZEBRA_PIM_SEND_VXLAN_SG))
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, cmd, VRF_DEFAULT);
	stream_putl(s, IPV4_MAX_BYTELEN);
	/*
	 * There is currently no support for IPv6 VTEPs with PIM.
	 */
	stream_put(s, &sg->src.ipaddr_v4, IPV4_MAX_BYTELEN);
	stream_put(s, &sg->grp.ipaddr_v4, IPV4_MAX_BYTELEN);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug(
			"Send %s %s to %s",
			(cmd == ZEBRA_VXLAN_SG_ADD) ? "add" : "del", sg_str,
			zebra_route_string(client->proto));

	if (cmd == ZEBRA_VXLAN_SG_ADD)
		client->vxlan_sg_add_cnt++;
	else
		client->vxlan_sg_del_cnt++;

	frrtrace(2, frr_zebra, zebra_vxlan_sg_send, sg_str, cmd);

	return zserv_send_message(client, s);
}

static unsigned int zebra_vxlan_sg_hash_key_make(const void *p)
{
	const struct zebra_vxlan_sg *vxlan_sg = p;
	uint32_t hash1;

	if (IS_IPADDR_V4(&vxlan_sg->sg.src)) {
		return (jhash_2words(vxlan_sg->sg.src.ipaddr_v4.s_addr,
				     vxlan_sg->sg.grp.ipaddr_v4.s_addr, 0));
	} else {
		hash1 = jhash_1word(vxlan_sg->sg.grp.ipaddr_v4.s_addr, 0);
		return jhash2(vxlan_sg->sg.src.ipaddr_v6.s6_addr32,
			      array_size(vxlan_sg->sg.src.ipaddr_v6.s6_addr32),
			      hash1);
	}
}

static bool zebra_vxlan_sg_hash_eq(const void *p1, const void *p2)
{
	const struct zebra_vxlan_sg *sg1 = p1;
	const struct zebra_vxlan_sg *sg2 = p2;

	return (ipaddr_is_same(&sg1->sg.src, &sg2->sg.src) &&
		(sg1->sg.grp.ipaddr_v4.s_addr == sg2->sg.grp.ipaddr_v4.s_addr));
}

static struct zebra_vxlan_sg *zebra_vxlan_sg_new(struct zebra_vrf *zvrf,
						 struct prefix_sg *sg)
{
	struct zebra_vxlan_sg *vxlan_sg;

	vxlan_sg = XCALLOC(MTYPE_ZVXLAN_SG, sizeof(*vxlan_sg));
	assert(sg);
	assert(zvrf);

	vxlan_sg->zvrf = zvrf;
	vxlan_sg->sg = *sg;
	prefix_sg2str(sg, vxlan_sg->sg_str);

	vxlan_sg = hash_get(zvrf->vxlan_sg_table, vxlan_sg, hash_alloc_intern);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("vxlan SG %s created", vxlan_sg->sg_str);

	frrtrace(1, frr_zebra, zebra_vxlan_sg_new, vxlan_sg->sg_str);

	return vxlan_sg;
}

static struct zebra_vxlan_sg *zebra_vxlan_sg_find(struct zebra_vrf *zvrf,
						  struct prefix_sg *sg)
{
	struct zebra_vxlan_sg lookup;

	lookup.sg = *sg;
	return hash_lookup(zvrf->vxlan_sg_table, &lookup);
}

static struct zebra_vxlan_sg *zebra_vxlan_sg_add(struct zebra_vrf *zvrf,
						 struct prefix_sg *sg)
{
	struct zebra_vxlan_sg *vxlan_sg;
	struct zebra_vxlan_sg *parent = NULL;
	struct ipaddr sip;

	vxlan_sg = zebra_vxlan_sg_find(zvrf, sg);
	if (vxlan_sg)
		return vxlan_sg;

	/* create a *G entry for every BUM group implicitly -
	 * 1. The SG entry is used by pimd to setup the vxlan-origination-mroute
	 * 2. the XG entry is used by pimd to setup the
	 * vxlan-termination-mroute
	 */
	if (!ipaddr_is_zero(&sg->src)) {
		memset(&sip, 0, sizeof(sip));
		parent = zebra_vxlan_sg_do_ref(zvrf, &sip, sg->grp.ipaddr_v4);
		if (!parent)
			return NULL;
	}

	vxlan_sg = zebra_vxlan_sg_new(zvrf, sg);

	zebra_vxlan_sg_send(zvrf, sg, vxlan_sg->sg_str,
			ZEBRA_VXLAN_SG_ADD);

	return vxlan_sg;
}

static void zebra_vxlan_sg_del(struct zebra_vxlan_sg *vxlan_sg)
{
	struct ipaddr sip;
	struct zebra_vrf *zvrf;

	assert(vxlan_sg);
	zvrf = vrf_info_lookup(VRF_DEFAULT);

	/* On SG entry deletion remove the reference to its parent XG
	 * entry
	 */
	if (!ipaddr_is_zero(&vxlan_sg->sg.src)) {
		memset(&sip, 0, sizeof(sip));
		zebra_vxlan_sg_do_deref(zvrf, &sip, vxlan_sg->sg.grp.ipaddr_v4);
	}

	zebra_vxlan_sg_send(zvrf, &vxlan_sg->sg, vxlan_sg->sg_str,
			    ZEBRA_VXLAN_SG_DEL);

	hash_release(vxlan_sg->zvrf->vxlan_sg_table, vxlan_sg);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VXLAN SG %s deleted", vxlan_sg->sg_str);

	frrtrace(1, frr_zebra, zebra_vxlan_sg_del, vxlan_sg->sg_str);
	XFREE(MTYPE_ZVXLAN_SG, vxlan_sg);
}

static void zebra_vxlan_sg_do_deref(struct zebra_vrf *zvrf,
				    const struct ipaddr *sip,
				    const struct in_addr mcast_grp)
{
	struct zebra_vxlan_sg *vxlan_sg;
	struct prefix_sg sg = { 0 };

	sg.family = AF_INET;
	sg.prefixlen = IPV4_MAX_BYTELEN;
	sg.src = *sip;
	sg.grp.ipaddr_v4 = mcast_grp;
	vxlan_sg = zebra_vxlan_sg_find(zvrf, &sg);
	if (!vxlan_sg)
		return;

	if (vxlan_sg->ref_cnt)
		--vxlan_sg->ref_cnt;

	if (!vxlan_sg->ref_cnt)
		zebra_vxlan_sg_del(vxlan_sg);
}

static struct zebra_vxlan_sg *
zebra_vxlan_sg_do_ref(struct zebra_vrf *zvrf, const struct ipaddr *sip,
		      const struct in_addr mcast_grp)
{
	struct zebra_vxlan_sg *vxlan_sg;
	struct prefix_sg sg = { 0 };

	sg.family = AF_INET;
	sg.prefixlen = IPV4_MAX_BYTELEN;
	sg.src = *sip;
	sg.grp.ipaddr_v4 = mcast_grp;
	vxlan_sg = zebra_vxlan_sg_add(zvrf, &sg);
	if (vxlan_sg)
		++vxlan_sg->ref_cnt;

	return vxlan_sg;
}

void zebra_vxlan_sg_deref(struct ipaddr *local_vtep_ip, struct in_addr mcast_grp)
{
	struct zebra_vrf *zvrf;

	if (ipaddr_is_zero(local_vtep_ip) || mcast_grp.s_addr == INADDR_ANY)
		return;

	zvrf = vrf_info_lookup(VRF_DEFAULT);

	zebra_vxlan_sg_do_deref(zvrf, local_vtep_ip, mcast_grp);
}

void zebra_vxlan_sg_ref(struct ipaddr *local_vtep_ip, struct in_addr mcast_grp)
{
	struct zebra_vrf *zvrf;

	if (ipaddr_is_zero(local_vtep_ip) || mcast_grp.s_addr == INADDR_ANY)
		return;

	zvrf = vrf_info_lookup(VRF_DEFAULT);

	zebra_vxlan_sg_do_ref(zvrf, local_vtep_ip, mcast_grp);
}

static void zebra_vxlan_xg_pre_cleanup(struct hash_bucket *bucket, void *arg)
{
	struct zebra_vxlan_sg *vxlan_sg = (struct zebra_vxlan_sg *)bucket->data;

	/* increment the ref count against (*,G) to prevent them from being
	 * deleted
	 */
	if (ipaddr_is_zero(&vxlan_sg->sg.src))
		++vxlan_sg->ref_cnt;
}

static void zebra_vxlan_xg_post_cleanup(struct hash_bucket *bucket, void *arg)
{
	struct zebra_vxlan_sg *vxlan_sg = (struct zebra_vxlan_sg *)bucket->data;

	/* decrement the dummy ref count against (*,G) to delete them */
	if (ipaddr_is_zero(&vxlan_sg->sg.src)) {
		if (vxlan_sg->ref_cnt)
			--vxlan_sg->ref_cnt;
		if (!vxlan_sg->ref_cnt)
			zebra_vxlan_sg_del(vxlan_sg);
	}
}

static void zebra_vxlan_sg_cleanup(struct hash_bucket *bucket, void *arg)
{
	struct zebra_vxlan_sg *vxlan_sg = (struct zebra_vxlan_sg *)bucket->data;

	zebra_vxlan_sg_del(vxlan_sg);
}

static void zebra_vxlan_cleanup_sg_table(struct zebra_vrf *zvrf)
{
	/* increment the ref count against (*,G) to prevent them from being
	 * deleted
	 */
	hash_iterate(zvrf->vxlan_sg_table, zebra_vxlan_xg_pre_cleanup, NULL);

	hash_iterate(zvrf->vxlan_sg_table, zebra_vxlan_sg_cleanup, NULL);

	/* decrement the dummy ref count against the XG entries */
	hash_iterate(zvrf->vxlan_sg_table, zebra_vxlan_xg_post_cleanup, NULL);
}

static void zebra_vxlan_sg_replay_send(struct hash_bucket *bucket, void *arg)
{
	struct zebra_vxlan_sg *vxlan_sg = (struct zebra_vxlan_sg *)bucket->data;

	zebra_vxlan_sg_send(vxlan_sg->zvrf, &vxlan_sg->sg,
			vxlan_sg->sg_str, ZEBRA_VXLAN_SG_ADD);
}

/* Handle message from client to replay vxlan SG entries */
void zebra_vxlan_sg_replay(ZAPI_HANDLER_ARGS)
{
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VxLAN SG updates to PIM, start");

	SET_FLAG(zvrf->flags, ZEBRA_PIM_SEND_VXLAN_SG);

	if (!EVPN_ENABLED(zvrf)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VxLAN SG replay request on unexpected vrf %d",
				   zvrf->vrf->vrf_id);
		return;
	}

	hash_iterate(zvrf->vxlan_sg_table, zebra_vxlan_sg_replay_send, NULL);
}


/* Cleanup EVPN configuration of a specific VRF */
static void zebra_evpn_vrf_cfg_cleanup(struct zebra_vrf *zvrf, bool stale_cleanup,
				       uint64_t gr_cleanup_time,
				       const struct timeval *gr_imet_cleanup_time)
{
	struct zebra_l3vni *zl3vni = NULL;
	struct evpn_l2_walk_ctx wctx = { 0 };

	if (!stale_cleanup) {
		zvrf->advertise_all_vni = 0;
		zvrf->advertise_gw_macip = 0;
		zvrf->advertise_svi_macip = 0;
		zvrf->vxlan_flood_ctrl = VXLAN_FLOOD_HEAD_END_REPL;
	}

	wctx.gr_stale_cleanup = stale_cleanup;
	wctx.gr_cleanup_time = gr_cleanup_time;
	if (gr_imet_cleanup_time)
		wctx.gr_imet_cleanup_time = *gr_imet_cleanup_time;
	hash_iterate(zvrf->evpn_table, zebra_evpn_cfg_cleanup, &wctx);

	if (zvrf->l3vni)
		zl3vni = zl3vni_lookup(zvrf->l3vni);
	if (zl3vni) {
		struct l3vni_walk_ctx l3wctx;
		struct zebra_neigh *n;

		l3wctx.zl3vni = zl3vni;
		l3wctx.gr_stale_cleanup = stale_cleanup;
		l3wctx.gr_cleanup_time = gr_cleanup_time;

		/* delete and uninstall all rmacs */
		hash_iterate(zl3vni->rmac_table, zl3vni_del_rmac_hash_entry, &l3wctx);
		/* delete and uninstall all next-hops */
		frr_each_safe (zebra_neigh_db, zl3vni->nh_table, n)
			zl3vni_del_nh_hash_entry(&l3wctx, n);
	}
}

/*
 * Cleanup stale EVPN entries in VRF
 */
void zebra_evpn_stale_entries_cleanup(uint64_t gr_cleanup_time,
				      const struct timeval *gr_imet_cleanup_time)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	if (IS_ZEBRA_DEBUG_EVENT)
		zlog_debug("EVPN-GR: Cleaning up stale entries in all VRFs");

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		if (IS_ZEBRA_DEBUG_EVENT)
			zlog_debug("EVPN-GR: Cleaning up stale entries in  %s(%u)", vrf->name,
				   vrf->vrf_id);
		frrtrace(2, frr_zebra, gr_evpn_stale_entries_cleanup, VRF_LOGNAME(vrf),
			 gr_cleanup_time);

		zvrf = vrf->info;
		if (zvrf)
			zebra_evpn_vrf_cfg_cleanup(zvrf, true, gr_cleanup_time,
						   gr_imet_cleanup_time);
	}
}

/* Cleanup BGP EVPN configuration upon client disconnect */
static int zebra_evpn_bgp_cfg_clean_up(struct zserv *client)
{
	struct vrf *vrf;
	struct zebra_vrf *zvrf;

	RB_FOREACH (vrf, vrf_id_head, &vrfs_by_id) {
		zvrf = vrf->info;
		if (zvrf)
			zebra_evpn_vrf_cfg_cleanup(zvrf, false, 0, NULL);
	}

	return 0;
}

static int zebra_evpn_pim_cfg_clean_up(struct zserv *client)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	if (CHECK_FLAG(zvrf->flags, ZEBRA_PIM_SEND_VXLAN_SG)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VxLAN SG updates to PIM, stop");
		UNSET_FLAG(zvrf->flags, ZEBRA_PIM_SEND_VXLAN_SG);
	}

	return 0;
}

static int zebra_evpn_cfg_clean_up(struct zserv *client)
{
	if (client->proto == ZEBRA_ROUTE_BGP) {
		if (DYNAMIC_CLIENT_GR_DISABLED(client)) {
			if (IS_ZEBRA_DEBUG_EVENT)
				zlog_debug(
					"EVPN-GR: client bgp has GR disabled. Cleaning up EVPN entries");

			/*
			 * ES VTEPs are not L2VNI VTEPs, so the configuration cleanup
			 * below does not remove them. bgpd's main ZAPI client owns
			 * them. bgpd also opens a synchronous label-manager connection
			 * that identifies itself as BGP. Closing that socket must not
			 * flush ES VTEPs while the main connection is still up.
			 * With GR enabled, leave the VTEPs installed. bgpd does not
			 * replay them on reconnect.
			 */
			if (!client->synchronous)
				zebra_evpn_remote_es_cleanup();

			return zebra_evpn_bgp_cfg_clean_up(client);
		}
		/*
		 * BGP has GR enabled, do not cleanup the neigh
		 * and fdb entries from kernel.
		 */
		if (IS_ZEBRA_DEBUG_EVENT)
			zlog_debug("EVPN-GR: client bgp has GR enabled. Retaining EVPN entries");

		if (!client->synchronous && IS_ZEBRA_DEBUG_EVPN_MH_ES)
			zlog_debug("EVPN-GR: retaining remote ES VTEPs across bgp disconnect");
	}

	if (client->proto == ZEBRA_ROUTE_PIM)
		return zebra_evpn_pim_cfg_clean_up(client);

	return 0;
}

/*
 * Handle results for vxlan dataplane operations.
 */
extern void zebra_vxlan_handle_result(struct zebra_dplane_ctx *ctx)
{
	return;
}

/* Config knob for accepting lower sequence numbers */
void zebra_vxlan_set_accept_bgp_seq(bool set)
{
	accept_bgp_seq = set;
}

bool zebra_vxlan_get_accept_bgp_seq(void)
{
	return accept_bgp_seq;
}

/* Cleanup BGP EVPN configuration upon client disconnect */
extern void zebra_evpn_init(void)
{
	hook_register(zserv_client_close, zebra_evpn_cfg_clean_up);
}

static const char *port_state2str(uint8_t state)
{
	switch (state) {
	case ZEBRA_DPLANE_BR_STATE_DISABLED:
		return "DISABLED";
	case ZEBRA_DPLANE_BR_STATE_LISTENING:
		return "LISTENING";
	case ZEBRA_DPLANE_BR_STATE_LEARNING:
		return "LEARNING";
	case ZEBRA_DPLANE_BR_STATE_FORWARDING:
		return "FORWARDING";
	case ZEBRA_DPLANE_BR_STATE_BLOCKING:
		return "BLOCKING";
	}

	return "UNKNOWN";
}

static void vxlan_vni_state_change(struct zebra_if *zif, uint16_t id,
				   uint8_t state)
{
	struct zebra_vxlan_vni *vnip;

	vnip = zebra_vxlan_if_vlanid_vni_find(zif, id);

	if (!vnip) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Cannot find VNI for VID (%u) IF %s for vlan state update",
				   id, zif->ifp->name);

		frrtrace(3, frr_zebra, netlink_intf_err, zif->ifp->name, zif->ifp->ifindex, 3);

		return;
	}

	frrtrace(4, frr_zebra, vxlan_vni_state_change, id, zif, vnip->vni, state);

	switch (state) {
	case ZEBRA_DPLANE_BR_STATE_FORWARDING:
		zebra_vxlan_if_vni_up(zif->ifp, vnip);
		break;
	case ZEBRA_DPLANE_BR_STATE_BLOCKING:
		zebra_vxlan_if_vni_down(zif->ifp, vnip);
		break;
	case ZEBRA_DPLANE_BR_STATE_DISABLED:
	case ZEBRA_DPLANE_BR_STATE_LISTENING:
	case ZEBRA_DPLANE_BR_STATE_LEARNING:
	default:
		/* Not used for anything at the moment */
		break;
	}
}

static void vlan_id_range_state_change(struct interface *ifp, uint16_t id_start,
				       uint16_t id_end, uint8_t state)
{
	struct zebra_if *zif;

	zif = (struct zebra_if *)ifp->info;

	if (!zif)
		return;

	for (uint16_t i = id_start; i <= id_end; i++)
		vxlan_vni_state_change(zif, i, state);
}

void zebra_vlan_dplane_result(struct zebra_dplane_ctx *ctx)
{
	int i;
	struct interface *ifp = NULL;
	ns_id_t ns_id = dplane_ctx_get_ns_id(ctx);
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	const struct zebra_vxlan_vlan_array *vlan_array =
		dplane_ctx_get_vxlan_vlan_array(ctx);
	ifindex_t ifindex = dplane_ctx_get_vlan_ifindex(ctx);

	ifp = if_lookup_by_index_per_ns(zebra_ns_lookup(ns_id), ifindex);
	if (!ifp) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Cannot find bridge-vlan IF (%u) for vlan update", ifindex);

		frrtrace(3, frr_zebra, netlink_intf_err, INTF_INVALID_NAME, INTF_INVALID_INDEX, 4);

		return;
	}

	if (!IS_ZEBRA_IF_VXLAN(ifp)) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Ignoring non-vxlan IF (%s) for vlan update",
				   ifp->name);

		frrtrace(3, frr_zebra, netlink_intf_err, ifp->name, ifp->ifindex, 5);

		return;
	}

	if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Dequeuing in zebra main..%s IF %s ifindex %u NS %u",
			   dplane_op2str(op), ifp->name, ifindex, ns_id);

	for (i = 0; i < vlan_array->count; i++) {
		vlanid_t vid = vlan_array->vlans[i].vid;
		uint8_t state = vlan_array->vlans[i].state;
		uint32_t vrange = vlan_array->vlans[i].vrange;

		if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_VXLAN) {
			if (vrange)
				zlog_debug("VLANDB_ENTRY: VID (%u-%u) state=%s",
					   vid, vrange, port_state2str(state));
			else
				zlog_debug("VLANDB_ENTRY: VID (%u) state=%s",
					   vid, port_state2str(state));
		}

		vlan_id_range_state_change(ifp, vid, (vrange ? vrange : vid),
					   state);
	}
}

/*
 * Handle a kernel VXLAN VNI-filter tunnel notification on the zebra
 * master pthread. The dplane thread is only the decoder; interface
 * lookup and any later policy belong here.
 *
 * Live RTM_NEWTUNNEL/RTM_DELTUNNEL events were previously ignored on
 * the main netlink socket. Preserve that until VNI-filter apply is
 * wired up here.
 */
void zebra_tunnel_dplane_result(struct zebra_dplane_ctx *ctx)
{
	ns_id_t ns_id = dplane_ctx_get_ns_id(ctx);
	ifindex_t ifindex = dplane_ctx_tunnel_notify_get_ifindex(ctx);
	enum dplane_tunnel_notify_e notify_type = dplane_ctx_tunnel_notify_get_type(ctx);
	struct interface *ifp;

	ifp = if_lookup_by_index_per_ns(zebra_ns_lookup(ns_id), ifindex);

	if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s: %s IF %s ifindex %u NS %u family %u vni %u-%u startup %d", __func__,
			   notify_type == DPLANE_TUNNEL_NOTIFY_NEW ? "new" : "del",
			   ifp ? ifp->name : "unknown", ifindex, ns_id,
			   dplane_ctx_tunnel_notify_get_family(ctx),
			   dplane_ctx_tunnel_notify_get_vni_start(ctx),
			   dplane_ctx_tunnel_notify_get_vni_end(ctx),
			   dplane_ctx_get_startup(ctx));
}

/*********************** EVPN graceful restart *******************/
void zebra_vxlan_stale_hrep_add(struct ipaddr vtep_ip, vni_t vni)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_vtep *zvtep = NULL;

	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn || !zevpn->overlay_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: Add HREP %pIA, VNI %u,could not find EVPN inst/intf (%p)",
				   &vtep_ip, vni, zevpn);
		return;
	}

	zvtep = zebra_evpn_vtep_find(zevpn, &vtep_ip);
	if (!zvtep) {
		/* Remote VTEP will be installed in kernel only if
		 * flood_control type is VXLAN_FLOOD_HEAD_END_REPL. So
		 * if we found the remote neigh with 0 MAC, then it's
		 * safe to set the flood_control type to
		 * VXLAN_FLOOD_HEAD_END_REPL
		 */
		zvtep = zebra_evpn_vtep_add(zevpn, &vtep_ip, VXLAN_FLOOD_HEAD_END_REPL);
		if (!zvtep) {
			zlog_debug("EVPN-GR: Failed to add HREP entry for %pIA, vni %u)", &vtep_ip,
				   vni);
			return;
		}

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: Added stale HREP entry for %pIA, vni %u", &vtep_ip,
				   vni);
	}

	/*
	 * The flood entry is in the kernel: mark it installed, like
	 * `zebra_evpn_vtep_install()` does, so that it is moved and removed
	 * with its VLAN, and sent to a new FPM connection.
	 */
	if (!CHECK_FLAG(zvtep->flags, ZEBRA_VTEP_INSTALLED)) {
		zvtep->vid = zebra_evpn_access_vid(zevpn);
		SET_FLAG(zvtep->flags, ZEBRA_VTEP_INSTALLED);
	}
}

void zebra_vxlan_stale_remote_mac_add_l3vni(struct zebra_l3vni *zl3vni, struct ethaddr *macaddr,
					    struct ipaddr vtep_ip)
{
	struct zebra_mac *zrmac = NULL;

	zrmac = zl3vni_rmac_lookup(zl3vni, macaddr);
	if (zrmac) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: RMAC %pEA (%p) zl3vni %p,VTEP %pIA L3VNI %d exists",
				   macaddr, zrmac, zl3vni, &vtep_ip, zl3vni->vni);
		return;
	}

	/* Create the RMAC entry*/
	zrmac = zl3vni_rmac_add(zl3vni, macaddr);
	if (!zrmac) {
		zlog_debug("EVPN-GR: Failed to add RMAC %pEA. VTEP %pIA L3VNI %u", macaddr,
			   &vtep_ip, zl3vni->vni);
		return;
	}

	zrmac->fwd_info.r_vtep_ip = vtep_ip;

	/*
	 * The router MAC is in the kernel: mark it installed, with the
	 * current access VLAN, like `zl3vni_rmac_install()` would have.
	 */
	zrmac->rmac_vid = zl3vni_access_vid(zl3vni);
	SET_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_INSTALLED);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN-GR: Added stale RMAC %pEA (%p) zl3vni %p, VTEP %pIA L3VNI %d",
			   macaddr, zrmac, zl3vni, &vtep_ip, zl3vni->vni);
}

static void zl3vni_stale_remote_nh_read_add(struct zebra_l3vni *zl3vni, struct interface *ifp,
					    struct ipaddr *ip, struct ethaddr *macaddr)
{
#ifdef GNU_LINUX
	struct zebra_neigh *n = NULL;

	/* Return if the NH exists */
	if (zl3vni_nh_lookup(zl3vni, ip))
		return;

	/* Create remote NH */
	n = zl3vni_nh_add(zl3vni, ip, macaddr);
	if (!n) {
		zlog_debug("EVPN-GR: Failed to add remote NH:IP %pIA MAC %pEA, L3VNI %u)", ip,
			   macaddr, zl3vni->vni);
		return;
	}

	/* In the kernel, on the SVI: installed (see `_nh_install()`). */
	_nh_set_installed(n, ifp);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN-GR: Added stale remote NH entry: IP %pIA MAC %pEA, L3VNI %u", ip,
			   macaddr, zl3vni->vni);
#endif
}

/*
 * Install remote MAC into the forwarding plane.
 */
static int zebra_evpn_vxlan_rem_mac_install(struct zebra_evpn *zevpn, struct zebra_mac *mac,
					    bool was_static)
{
	const struct zebra_if *zif;
	const struct zebra_vxlan_vni *vni;
	bool sticky;
	enum zebra_dplane_result res;
	const struct interface *br_ifp;
	vlanid_t vid;
	uint32_t nhg_id;
	struct ipaddr vtep_ip;

	zif = zevpn->overlay_if->info;
	if (!zif)
		return -1;

	br_ifp = zif->brslave_info.br_if;
	if (br_ifp == NULL)
		return -1;

	vni = zebra_vxlan_if_vni_find(zif, ZEBRA_EVPN_VXLAN_VNI(zevpn));
	if (!vni)
		return -1;

	sticky = !!CHECK_FLAG(mac->flags, (ZEBRA_MAC_STICKY | ZEBRA_MAC_REMOTE_DEF_GW));
	memset(&vtep_ip, 0, sizeof(vtep_ip));

	if (mac->es) {
		nhg_id = mac->es->nhg_id;
		SET_IPADDR_NONE(&vtep_ip);
	} else {
		/*
		 * No VTEP: a stale remote MAC a graceful restart read back
		 * from a kernel FDB entry without a destination (e.g. one
		 * behind an EVPN-MH next hop group), until BGP refreshes it:
		 * not installed.
		 */
		if (ipaddr_is_zero(&mac->fwd_info.r_vtep_ip))
			return -1;

		nhg_id = 0;
		vtep_ip = mac->fwd_info.r_vtep_ip;
	}

	vid = zebra_evpn_access_vid(zevpn);

	/*
	 * A MAC not remote is a local MAC of an ES that is down, redirected
	 * to the ES peers (`zebra_evpn_es_local_mac_via_network_port()`): not
	 * for the FPM, which only gets the remote MACs.
	 */
	res = dplane_rem_mac_add(zevpn->overlay_if, br_ifp, vid, &mac->macaddr, vni->vni, &vtep_ip,
				 sticky, nhg_id, was_static,
				 !CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) /*skip_fpm*/);
	if (res != ZEBRA_DPLANE_REQUEST_FAILURE)
		return 0;
	else
		return -1;
}

/*
 * Uninstall remote MAC from the forwarding plane.
 */
static int zebra_evpn_vxlan_rem_mac_uninstall(struct zebra_evpn *zevpn, struct zebra_mac *mac)
{
	const struct zebra_if *zif;
	struct zebra_vxlan_vni *vni;
	struct ipaddr vtep_ip;
	const struct interface *ifp, *br_ifp;
	vlanid_t vid;
	enum zebra_dplane_result res;

	if (!zevpn->overlay_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p couldn't be uninstalled - no intf", zevpn->evi,
				   zevpn);
		return -1;
	}

	zif = zevpn->overlay_if->info;
	if (!zif)
		return -1;

	br_ifp = zif->brslave_info.br_if;
	if (br_ifp == NULL)
		return -1;

	vni = zebra_vxlan_if_vni_find(zif, ZEBRA_EVPN_VXLAN_VNI(zevpn));
	if (!vni)
		return -1;

	vid = zebra_evpn_access_vid(zevpn);

	ifp = zevpn->overlay_if;
	vtep_ip = mac->fwd_info.r_vtep_ip;

	/* A MAC not remote: see `zebra_evpn_vxlan_rem_mac_install()`. */
	res = dplane_rem_mac_del(ifp, br_ifp, vid, &mac->macaddr, vni->vni, &vtep_ip,
				 !CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) /*skip_fpm*/);
	if (res != ZEBRA_DPLANE_REQUEST_FAILURE)
		return 0;
	else
		return -1;
}

/*
 * Delete the VXLAN device's own FDB entry (NTF_SELF, dst = the VTEP) that
 * zebra installed for a remote MAC which is now local. When a remote MAC is
 * learnt locally the bridge takes over only its own entry for the VLAN the
 * frame arrived on; the VXLAN device's entry, and the copies the bridge made
 * for the other VLANs of the vxlan port, are left behind. The bridge's copies
 * carry no destination and are ignored here; the VXLAN device's entry is not:
 * whenever zebra reads it back (a restart, a VNI rebuild) it is taken for a
 * remote learn and the local MAC is deleted. So remove it.
 *
 * The delete carries NTF_SELF without NTF_MASTER, so the kernel hands it to
 * the VXLAN device only and never to the bridge, whose entry for the MAC is
 * now the local one. NDA_MASTER is still encoded, as for every MAC update,
 * but the kernel does not use it to route a delete. NDA_SRC_VNI and NDA_DST
 * narrow the delete to this VNI's entry to this VTEP, which matters on a
 * single VXLAN device that carries several VNIs.
 *
 * Best effort: the result is not checked and there is no retry, and a
 * kernel error on a delete is logged at debug level only. If the delete
 * fails, the entry is removed the next time zebra reads it back
 * (zebra_vxlan_dp_network_mac_add()).
 *
 * The delete carries the access VLAN the MAC was installed with
 * (zebra_evpn_access_vid()): the kernel ignores it, but the FPM got the
 * remote MAC with it and needs it to find the entry.
 *
 * Only for single-homed MACs: see zebra_evpn_vxlan_rem_es_mac_net_entry_del()
 * for the ones behind an ES, installed with a nexthop group and no VTEP.
 */
static void zebra_evpn_vxlan_rem_mac_net_entry_del(struct zebra_evpn *zevpn,
						   const struct ethaddr *macaddr,
						   const struct ipaddr *vtep_ip)
{
	const struct zebra_if *zif;
	const struct interface *br_ifp;

	if (!zevpn->overlay_if || ipaddr_is_zero(vtep_ip))
		return;
	zif = zevpn->overlay_if->info;
	if (!zif)
		return;
	br_ifp = zif->brslave_info.br_if;
	if (!br_ifp)
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u MAC %pEA is local, removing the vxlan entry to VTEP %pIA",
			   zevpn->evi, macaddr, vtep_ip);

	dplane_rem_mac_net_del(zevpn->overlay_if, br_ifp, zebra_evpn_access_vid(zevpn), macaddr,
			       ZEBRA_EVPN_VXLAN_VNI(zevpn), vtep_ip, 0 /*nhg_id*/,
			       false /*skip_kernel*/);
}

/*
 * A remote MAC behind an ES becomes local: like for a single-homed MAC (see
 * zebra_evpn_vxlan_rem_mac_net_entry_del()), the VXLAN device's entry, to the
 * ES nexthop group, stays behind. zebra ignores it when it reads the FDB back,
 * but the kernel does not replace it when the MAC is installed again behind
 * a single VTEP: the MAC would keep going to the ES VTEPs, until a vxlan
 * flap flushes the entry. The FPM, too, would keep it as the remote MAC.
 * Delete it from both.
 */
static void zebra_evpn_vxlan_rem_es_mac_net_entry_del(struct zebra_evpn *zevpn,
						      const struct zebra_mac *mac)
{
	const struct zebra_if *zif;
	const struct interface *br_ifp;
	struct ipaddr vtep_ip;

	if (!zevpn->overlay_if)
		return;
	zif = zevpn->overlay_if->info;
	if (!zif)
		return;
	br_ifp = zif->brslave_info.br_if;
	if (!br_ifp)
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u MAC %pEA is local, removing its vxlan entry to ES %s",
			   zevpn->evi, &mac->macaddr, mac->es->esi_str);

	/*
	 * Like `zebra_evpn_vxlan_rem_mac_uninstall()`: an all-zero VTEP, which
	 * the kernel takes as the whole entry.
	 */
	memset(&vtep_ip, 0, sizeof(vtep_ip));
	SET_IPADDR_V4(&vtep_ip);
	dplane_rem_mac_net_del(zevpn->overlay_if, br_ifp, zebra_evpn_access_vid(zevpn),
			       &mac->macaddr, ZEBRA_EVPN_VXLAN_VNI(zevpn), &vtep_ip, 0 /*nhg_id*/,
			       false /*skip_kernel*/);
}

static void zebra_evpn_vxlan_rem_mac_flushed_hash(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn *zevpn = arg;
	struct zebra_mac *mac = bucket->data;
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();
	const struct zebra_if *zif = zevpn->overlay_if->info;
	const struct interface *br_ifp = zif->brslave_info.br_if;
	struct ipaddr vtep_ip;
	uint32_t nhg_id = 0;

	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE))
		return;

	/* Kept by the kernel (NUD_NOARP, see `netlink_macfdb_update_ctx()`). */
	if (CHECK_FLAG(mac->flags, (ZEBRA_MAC_STICKY | ZEBRA_MAC_REMOTE_DEF_GW)))
		return;

	/* Duplicate MAC updates are not installed while frozen. */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_DUPLICATE) && zvrf && zvrf->dad_freeze)
		return;

	/* The same entry `zebra_evpn_vxlan_rem_mac_install()` installs. */
	memset(&vtep_ip, 0, sizeof(vtep_ip));
	if (mac->es) {
		if (!CHECK_FLAG(mac->es->flags, ZEBRA_EVPNES_NHG_ACTIVE))
			return;

		nhg_id = mac->es->nhg_id;
		SET_IPADDR_NONE(&vtep_ip);
	} else {
		if (ipaddr_is_zero(&mac->fwd_info.r_vtep_ip))
			return;

		vtep_ip = mac->fwd_info.r_vtep_ip;
	}

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("VNI %u MAC %pEA flushed by the kernel, removing it from the FPM",
			   zevpn->evi, &mac->macaddr);

	dplane_rem_mac_net_del(zevpn->overlay_if, br_ifp, zebra_evpn_access_vid(zevpn),
			       &mac->macaddr, ZEBRA_EVPN_VXLAN_VNI(zevpn), &vtep_ip, nhg_id,
			       true /*skip_kernel*/);
}

/*
 * The vxlan interface of the VNI went down: the kernel flushed the remote
 * MACs from it, but the sticky ones (NUD_NOARP), and kept the bridge's
 * entries. Their removal, coming next (`zebra_evpn_mac_del_all()`), then
 * fails, and a failed removal never reaches the FPM: send it the removal of
 * the flushed ones on its own, leaving the kernel alone.
 *
 * Nothing is flushed while the vxlan interface stays up (a VNI going down
 * with the STP state of its VLAN on a single vxlan device).
 */
void zebra_evpn_vxlan_rem_mac_flushed(struct zebra_evpn *zevpn)
{
	const struct zebra_if *zif;

	if (!zevpn->overlay_if || if_is_operative(zevpn->overlay_if) || !zevpn->mac_table)
		return;

	zif = zevpn->overlay_if->info;
	if (!zif || !zif->brslave_info.br_if)
		return;

	hash_iterate(zevpn->mac_table, zebra_evpn_vxlan_rem_mac_flushed_hash, zevpn);
}

/*
 * Install the flood entry of a remote VTEP into the kernel.
 */
static int zebra_evpn_vxlan_flood_install(struct zebra_evpn *zevpn, const struct ipaddr *vtep_ip,
					  vlanid_t vid, bool vlan_move)
{
	if (!zevpn->overlay_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p couldn't be installed - no intf", zevpn->evi,
				   zevpn);
		return -1;
	}

	if (dplane_vtep_add(zevpn->overlay_if, vtep_ip, ZEBRA_EVPN_VXLAN_VNI(zevpn), vid,
			    vlan_move) == ZEBRA_DPLANE_REQUEST_FAILURE)
		return -1;

	return 0;
}

/*
 * Uninstall the flood entry of a remote VTEP from the kernel.
 *
 * `vlan_move`: the kernel vxlan FDB does not key the flood entries by VLAN,
 * so only the other dataplanes (FPM) get the removal: the kernel keeps its
 * entry and no BUM traffic to the remote VTEP is lost.
 */
static int zebra_evpn_vxlan_flood_uninstall(struct zebra_evpn *zevpn, const struct ipaddr *vtep_ip,
					    vlanid_t vid, bool vlan_move)
{
	if (!zevpn->overlay_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p couldn't be uninstalled - no intf", zevpn->evi,
				   zevpn);
		return -1;
	}

	if (dplane_vtep_delete(zevpn->overlay_if, vtep_ip, ZEBRA_EVPN_VXLAN_VNI(zevpn), vid,
			       vlan_move) == ZEBRA_DPLANE_REQUEST_FAILURE)
		return -1;

	return 0;
}

/*
 * Read the FDB entry for BUM handling via multicast, if any.
 */
static void zebra_evpn_vxlan_flood_read(struct zebra_evpn *zevpn, struct zebra_ns *zns)
{
	if (!zevpn->overlay_if)
		return;

	dplane_fdb_read_mcast_for_vni(zns, zevpn->overlay_if, ZEBRA_EVPN_VXLAN_VNI(zevpn));
}

/*
 * Uninstall a remote RMAC of an L3-VNI from the kernel, and from the FPM but
 * with `skip_fpm`.
 */
static int zebra_evpn_vxlan_l3_rmac_uninstall(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac,
					      bool skip_fpm)
{
	const struct zebra_if *zif = NULL;
	const struct zebra_vxlan_vni *vni;
	const struct interface *br_ifp;
	vlanid_t vid;
	enum zebra_dplane_result res;

	if (!zl3vni->overlay_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("RMAC %pEA on L3-VNI %u hash %p couldn't be uninstalled - no vxlan_if",
				   &zrmac->macaddr, zl3vni->vni, zl3vni);
		return -1;
	}

	zif = zl3vni->overlay_if->info;
	if (!zif)
		return -1;

	br_ifp = zif->brslave_info.br_if;
	if (br_ifp == NULL)
		return -1;

	vni = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
	if (!vni)
		return -1;

	/*
	 * Removed with the VLAN it was installed with, whatever changed in
	 * the bridge or the access VLAN since. Not known for an entry zebra
	 * did not install itself: the current one then.
	 */
	if (CHECK_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_INSTALLED))
		vid = zrmac->rmac_vid;
	else
		vid = zl3vni_access_vid(zl3vni);
	UNSET_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_INSTALLED);

	frrtrace(5, frr_zebra, evpn_dplane_remote_rmac_del, zrmac, &zrmac->fwd_info.r_vtep_ip,
		 vni->vni, vid, zl3vni->overlay_if);

	res = dplane_rem_mac_del(zl3vni->overlay_if, br_ifp, vid, &zrmac->macaddr, vni->vni,
				 &zrmac->fwd_info.r_vtep_ip, skip_fpm);
	if (res != ZEBRA_DPLANE_REQUEST_FAILURE)
		return 0;
	else
		return -1;
}

/*
 * Install a remote RMAC of an L3-VNI into the kernel.
 */
static int zebra_evpn_vxlan_l3_rmac_install(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac)
{
	const struct zebra_if *zif = NULL;
	const struct zebra_vxlan_vni *vni;
	const struct interface *br_ifp;
	enum zebra_dplane_result res;
	vlanid_t vid;

	if (!zl3vni->overlay_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("RMAC %pEA on L3-VNI %u install in dplane failed as vni has no vxlan_if",
				   &zrmac->macaddr, zl3vni->vni);
		return -1;
	}

	zif = zl3vni->overlay_if->info;
	if (!zif)
		return -1;

	br_ifp = zif->brslave_info.br_if;
	if (br_ifp == NULL)
		return -1;

	vni = zebra_vxlan_if_vni_find(zif, zl3vni->vni);
	if (!vni)
		return -1;

	vid = zl3vni_access_vid(zl3vni);

	frrtrace(5, frr_zebra, evpn_dplane_remote_rmac_add, zrmac, &zrmac->fwd_info.r_vtep_ip,
		 vni->vni, vid, zl3vni->overlay_if);

	/*
	 * Installed with another VLAN: remove it first (a move). The kernel
	 * may have removed the entry with the old VLAN already (the vxlan
	 * interface moved to another bridge): its removal then fails, and a
	 * failed removal never reaches the FPM. So send the FPM the removal on
	 * its own (the removal of the whole entry), and the kernel its
	 * removal alone, so that the FPM gets it once.
	 */
	if (CHECK_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_INSTALLED) && zrmac->rmac_vid != vid) {
		dplane_rem_mac_net_del(zl3vni->overlay_if, br_ifp, zrmac->rmac_vid,
				       &zrmac->macaddr, vni->vni, &zrmac->fwd_info.r_vtep_ip,
				       0 /*nhg_id*/, true /*skip_kernel*/);
		zebra_evpn_vxlan_l3_rmac_uninstall(zl3vni, zrmac, true /*skip_fpm*/);
	}

	res = dplane_rem_mac_add(zl3vni->overlay_if, br_ifp, vid, &zrmac->macaddr, vni->vni,
				 &zrmac->fwd_info.r_vtep_ip, 0, 0, false /*was_static*/,
				 false /*skip_fpm*/);
	if (res == ZEBRA_DPLANE_REQUEST_FAILURE)
		return -1;

	zrmac->rmac_vid = vid;
	SET_FLAG(zrmac->flags, ZEBRA_MAC_RMAC_INSTALLED);

	return 0;
}

static void zebra_evpn_vxlan_l3_remote_nh_add(struct zebra_l3vni *zl3vni,
					      const struct ipaddr *vtep_ip,
					      const struct ethaddr *rmac,
					      const struct prefix *host_prefix)
{
	/* Add SVD next hop neighbor */
	svd_remote_nh_add(zl3vni, vtep_ip, rmac, host_prefix);
}

static void zebra_evpn_vxlan_l3_remote_nh_del(struct zebra_l3vni *zl3vni,
					      const struct zebra_neigh *nh)
{
	/* Release the SVD next hop entry, if this next hop references it */
	if (CHECK_FLAG(nh->flags, ZEBRA_NEIGH_SVD_NH_REF))
		svd_remote_nh_del(zl3vni, &nh->ip);
}

/* The EVPN instance implemented by the VNI vni, none for an L3-VNI */
static evi_t zebra_evpn_vxlan_overlay_id_evi(uint32_t vni)
{
	if (zl3vni_lookup(vni))
		return 0;

	return ZEBRA_EVPN_VXLAN_EVI(vni);
}

static bool zebra_evpn_vxlan_overlay_if_evi_get(struct zebra_if *zif, struct interface *br_if,
						evi_t *evi)
{
	vni_t vni;

	if (zif->zif_type != ZEBRA_IF_VXLAN)
		return false;

	vni = zebra_vxlan_if_access_vlan_vni_find(zif, br_if);
	if (!vni)
		return false;

	*evi = ZEBRA_EVPN_VXLAN_EVI(vni);
	return true;
}

static bool zebra_evpn_vxlan_overlay_if_has_id(struct zebra_if *zif, uint32_t vni)
{
	if (zif->zif_type != ZEBRA_IF_VXLAN)
		return false;

	return !!zebra_vxlan_if_vni_find(zif, vni);
}

/*
 * Ethernet Segment nexthops (and groups) are FDB nexthops in the kernel,
 * which are only usable by VXLAN FDB entries.
 */
static void zebra_evpn_vxlan_es_nh_install(uint32_t nh_id, const struct ipaddr *vtep_ip)
{
	dplane_nh_fdb_add(nh_id, vtep_ip);
}

static void zebra_evpn_vxlan_es_nh_uninstall(uint32_t nh_id)
{
	dplane_nh_fdb_del(nh_id);
}

static void zebra_evpn_vxlan_es_nhg_install(uint32_t nhg_id, uint32_t nh_cnt, struct nh_grp *nh_ids)
{
	dplane_nhg_fdb_add(nhg_id, nh_cnt, nh_ids);
}

static void zebra_evpn_vxlan_es_nhg_uninstall(uint32_t nhg_id)
{
	dplane_nh_fdb_del(nhg_id);
}

static bool zebra_evpn_vxlan_access_vlan_get(const struct zebra_evpn *zevpn, vlanid_t *vid)
{
	const struct zebra_vxlan_vni *vnip;
	const struct zebra_if *zif;

	if (!zevpn->overlay_if)
		return false;

	zif = zevpn->overlay_if->info;
	if (!zif)
		return false;

	vnip = zebra_vxlan_if_vni_find(zif, ZEBRA_EVPN_VXLAN_VNI(zevpn));
	if (!vnip)
		return false;

	*vid = vnip->access_vlan;
	return true;
}

/* EVPN dataplane driver for VXLAN */
const struct zebra_evpn_dp zebra_evpn_vxlan_dp = {
	.name = "VXLAN",
	.overlay_if_evi_get = zebra_evpn_vxlan_overlay_if_evi_get,
	.overlay_id_evi = zebra_evpn_vxlan_overlay_id_evi,
	.overlay_if_has_id = zebra_evpn_vxlan_overlay_if_has_id,
	.es_nh_install = zebra_evpn_vxlan_es_nh_install,
	.es_nh_uninstall = zebra_evpn_vxlan_es_nh_uninstall,
	.es_nhg_install = zebra_evpn_vxlan_es_nhg_install,
	.es_nhg_uninstall = zebra_evpn_vxlan_es_nhg_uninstall,
	.access_vlan_get = zebra_evpn_vxlan_access_vlan_get,
	.rem_mac_install = zebra_evpn_vxlan_rem_mac_install,
	.rem_mac_uninstall = zebra_evpn_vxlan_rem_mac_uninstall,
	.rem_mac_net_entry_del = zebra_evpn_vxlan_rem_mac_net_entry_del,
	.rem_es_mac_net_entry_del = zebra_evpn_vxlan_rem_es_mac_net_entry_del,
	.flood_install = zebra_evpn_vxlan_flood_install,
	.flood_uninstall = zebra_evpn_vxlan_flood_uninstall,
	.flood_read = zebra_evpn_vxlan_flood_read,
	.l3_rmac_install = zebra_evpn_vxlan_l3_rmac_install,
	.l3_rmac_uninstall = zebra_evpn_vxlan_l3_rmac_uninstall,
	.l3_remote_nh_add = zebra_evpn_vxlan_l3_remote_nh_add,
	.l3_remote_nh_del = zebra_evpn_vxlan_l3_remote_nh_del,
};
