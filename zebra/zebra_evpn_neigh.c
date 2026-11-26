// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN Neighbor code
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 */

#include <zebra.h>

#ifdef GNU_LINUX
#include <linux/neighbour.h>
#endif

#include "darr.h"
#include "hash.h"
#include "interface.h"
#include "jhash.h"
#include "memory.h"
#include "prefix.h"
#include "vlan.h"
#include "json.h"

#include "zebra/zserv.h"
#include "zebra/zapi_msg.h"
#include "zebra/debug.h"
#include "zebra/zebra_router.h"
#include "zebra/rt.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/interface.h"
#include "zebra/zebra_neigh.h"

DEFINE_MTYPE_STATIC(ZEBRA, NEIGH, "EVI Neighbor");
DEFINE_MTYPE_STATIC(ZEBRA, L3_NIDX, "L3MH neighbor index");

/* Pure-L3 neighbor IPs indexed by host (L3VNI, MAC, VLAN). IPs rather than
 * pointers, re-validated on use: generic EVPN cleanup can free singleton
 * neighbors without going through the L3MH paths.
 */
PREDECL_HASH(zebra_l3_nidx_hash);
PREDECL_DLIST(zebra_l3_nidx_ips);

struct zebra_l3_nidx_ip {
	struct zebra_l3_nidx_ips_item item;
	struct ipaddr ip;
};

DECLARE_DLIST(zebra_l3_nidx_ips, struct zebra_l3_nidx_ip, item);

struct zebra_l3_nidx {
	struct zebra_l3_nidx_hash_item item;
	vni_t vni;
	struct ethaddr mac;
	vlanid_t vid;
	struct zebra_l3_nidx_ips_head ips;
};

static int zebra_l3_nidx_cmp(const struct zebra_l3_nidx *e1, const struct zebra_l3_nidx *e2)
{
	if (e1->vni != e2->vni)
		return numcmp(e1->vni, e2->vni);
	if (e1->vid != e2->vid)
		return numcmp(e1->vid, e2->vid);
	return memcmp(&e1->mac, &e2->mac, ETH_ALEN);
}

static uint32_t zebra_l3_nidx_key(const struct zebra_l3_nidx *e)
{
	return jhash(&e->mac, ETH_ALEN, jhash_2words(e->vni, e->vid, 0));
}

DECLARE_HASH(zebra_l3_nidx_hash, struct zebra_l3_nidx, item, zebra_l3_nidx_cmp, zebra_l3_nidx_key);

static struct zebra_l3_nidx_hash_head zebra_l3_mac_idx = INIT_HASH(zebra_l3_mac_idx);

static void zebra_l3_nidx_free(struct zebra_l3_nidx *e)
{
	struct zebra_l3_nidx_ip *ipe;

	while ((ipe = zebra_l3_nidx_ips_pop(&e->ips)))
		XFREE(MTYPE_L3_NIDX, ipe);
	zebra_l3_nidx_ips_fini(&e->ips);
	XFREE(MTYPE_L3_NIDX, e);
}

static struct zebra_l3_nidx *zebra_l3_nidx_find(vni_t vni, const struct ethaddr *mac, vlanid_t vid)
{
	struct zebra_l3_nidx key = { .vni = vni, .mac = *mac, .vid = vid };

	return zebra_l3_nidx_hash_find(&zebra_l3_mac_idx, &key);
}

static void zebra_l3_nidx_release(struct zebra_l3_nidx *e)
{
	if (zebra_l3_nidx_ips_count(&e->ips))
		return;
	zebra_l3_nidx_hash_del(&zebra_l3_mac_idx, e);
	zebra_l3_nidx_free(e);
}

/* Drop every index entry, e.g. when l3vni-neigh is disabled. */
static void zebra_l3_nidx_flush(void)
{
	struct zebra_l3_nidx *e;

	while ((e = zebra_l3_nidx_hash_pop(&zebra_l3_mac_idx)))
		zebra_l3_nidx_free(e);
}

static void zebra_l3_nidx_add(vni_t vni, const struct ethaddr *mac, vlanid_t vid,
			      const struct ipaddr *ip)
{
	struct zebra_l3_nidx *e = zebra_l3_nidx_find(vni, mac, vid);
	struct zebra_l3_nidx_ip *ipe;

	if (!e) {
		e = XCALLOC(MTYPE_L3_NIDX, sizeof(*e));
		e->vni = vni;
		e->mac = *mac;
		e->vid = vid;
		zebra_l3_nidx_ips_init(&e->ips);
		zebra_l3_nidx_hash_add(&zebra_l3_mac_idx, e);
	}
	frr_each (zebra_l3_nidx_ips, &e->ips, ipe)
		if (!ipaddr_cmp(&ipe->ip, ip))
			return;
	ipe = XCALLOC(MTYPE_L3_NIDX, sizeof(*ipe));
	ipe->ip = *ip;
	zebra_l3_nidx_ips_add_tail(&e->ips, ipe);
}

static void zebra_l3_nidx_del(vni_t vni, const struct ethaddr *mac, vlanid_t vid,
			      const struct ipaddr *ip)
{
	struct zebra_l3_nidx *e = zebra_l3_nidx_find(vni, mac, vid);
	struct zebra_l3_nidx_ip *ipe;

	if (!e)
		return;
	frr_each_safe (zebra_l3_nidx_ips, &e->ips, ipe) {
		if (!ipaddr_cmp(&ipe->ip, ip)) {
			zebra_l3_nidx_ips_del(&e->ips, ipe);
			XFREE(MTYPE_L3_NIDX, ipe);
			break;
		}
	}
	zebra_l3_nidx_release(e);
}

/* Visit the live pure-L3 neighbors of one host (MAC, VLAN), dropping stale
 * IPs. Stops at, and returns, the first neighbor for which cb returns true.
 */
static struct zebra_neigh *zebra_l3_nidx_walk(struct zebra_evpn *zevpn, const struct ethaddr *mac,
					      vlanid_t vid,
					      bool (*cb)(struct zebra_neigh *n, void *arg),
					      void *arg)
{
	struct zebra_l3_nidx *e = zebra_l3_nidx_find(zevpn->vni, mac, vid);
	struct zebra_l3_nidx_ip *ipe;
	struct zebra_neigh *n, *hit = NULL;

	if (!e)
		return NULL;

	frr_each_safe (zebra_l3_nidx_ips, &e->ips, ipe) {
		n = zebra_evpn_neigh_lookup(zevpn, &ipe->ip);
		if (!n || n->mac || n->eth_tag != vid || memcmp(&n->emac, mac, ETH_ALEN)) {
			zebra_l3_nidx_ips_del(&e->ips, ipe);
			XFREE(MTYPE_L3_NIDX, ipe);
			continue;
		}
		if (cb(n, arg)) {
			hit = n;
			break;
		}
	}
	zebra_l3_nidx_release(e);
	return hit;
}

/* Re-key a pure-L3 neighbor after its MAC or VLAN changed (old_vid 0: new). */
static void zebra_evpn_l3vni_nidx_move(struct zebra_evpn *zevpn, struct zebra_neigh *n,
				       const struct ethaddr *old_mac, vlanid_t old_vid)
{
	if (old_vid == n->eth_tag && !memcmp(old_mac, &n->emac, ETH_ALEN))
		return;

	if (old_vid)
		zebra_l3_nidx_del(zevpn->vni, old_mac, old_vid, &n->ip);
	zebra_l3_nidx_add(zevpn->vni, &n->emac, n->eth_tag, &n->ip);
}

static void zebra_evpn_l3vni_nidx_unlink(struct zebra_evpn *zevpn, struct zebra_neigh *n)
{
	zebra_l3_nidx_del(zevpn->vni, &n->emac, n->eth_tag, &n->ip);
}

static struct zebra_neigh *zebra_evpn_neigh_add(struct zebra_evpn *zevpn, const struct ipaddr *ip,
						const struct ethaddr *mac, struct zebra_mac *zmac,
						uint32_t n_flags);
static void zebra_evpn_l3vni_remote_neigh_teardown(struct zebra_evpn *zevpn, struct zebra_neigh *n,
						   enum zebra_l3mh_neigh_removal_reason reason);
static void zebra_evpn_l3vni_remote_neigh_uninstall(struct zebra_neigh *n);
static void zebra_evpn_l3vni_sync_mac_del(struct zebra_neigh *n);
static void zebra_evpn_l3mh_neigh_debug_transition(const struct zebra_neigh *n,
						   enum zebra_l3mh_neigh_lifecycle current,
						   const char *event,
						   enum zebra_l3mh_neigh_lifecycle next,
						   enum zebra_l3mh_neigh_removal_reason reason,
						   struct interface *binding_ifp);

static const char *zebra_evpn_l3mh_nud_event(uint16_t state)
{
#ifdef GNU_LINUX
	if (state & NUD_REACHABLE)
		return "nud-reachable";
	if (state & NUD_STALE)
		return "nud-stale";
	if (state & NUD_DELAY)
		return "nud-delay";
	if (state & NUD_PROBE)
		return "nud-probe";
	if (state & NUD_FAILED)
		return "nud-failed";
	if (state & NUD_INCOMPLETE)
		return "nud-incomplete";
	if (state & NUD_PERMANENT)
		return "nud-permanent";
	if (state & NUD_NOARP)
		return "nud-noarp";
#endif
	return "kernel-neigh-update";
}
static void zebra_evpn_l3vni_remote_neigh_reinstall(vni_t l3vni, struct zebra_neigh *n);
static bool zebra_evpn_l3vni_peer_loss_probe(struct zebra_neigh *n);
static void zebra_evpn_l3vni_validation_probe(struct zebra_neigh *n);
static bool zebra_evpn_l3vni_expiry_pending(ns_id_t ns_id, ifindex_t ifindex,
					    const struct ipaddr *ip);
static void zebra_evpn_l3vni_expiry_delete(struct zebra_neigh *n);

/* Index current peer metadata for both synced neighbors and local fallbacks. */
PREDECL_HASH(zebra_l3mh_peers);
DECLARE_DLIST(zebra_l3mh_peer_neighs, struct zebra_neigh, l3mh_peer_item);

struct zebra_l3mh_peer {
	struct zebra_l3mh_peers_item item;
	struct zebra_l3mh_peer_neighs_head neighs;
	struct ipaddr origin;
	esi_t esi;
	vni_t vni;
};

static int zebra_l3mh_peer_cmp(const struct zebra_l3mh_peer *a, const struct zebra_l3mh_peer *b)
{
	return a->vni != b->vni || memcmp(&a->esi, &b->esi, sizeof(a->esi)) ||
	       ipaddr_cmp(&a->origin, &b->origin);
}

static uint32_t zebra_l3mh_peer_hash(const struct zebra_l3mh_peer *peer)
{
	return jhash(&peer->esi, sizeof(peer->esi),
		     jhash_2words(peer->vni, ipaddr_hash(&peer->origin), 0));
}

DECLARE_HASH(zebra_l3mh_peers, struct zebra_l3mh_peer, item, zebra_l3mh_peer_cmp,
	     zebra_l3mh_peer_hash);
DEFINE_MTYPE_STATIC(ZEBRA, L3MH_PEER, "L3MH peer neighbor index");
static struct zebra_l3mh_peers_head zebra_l3mh_peer_table = INIT_HASH(zebra_l3mh_peer_table);

static void zebra_l3mh_peer_unlink(struct zebra_neigh *n)
{
	struct zebra_l3mh_peer *peer = n->l3mh_peer;

	if (!peer)
		return;
	n->l3mh_peer = NULL;
	zebra_l3mh_peer_neighs_del(&peer->neighs, n);
	if (!zebra_l3mh_peer_neighs_count(&peer->neighs)) {
		zebra_l3mh_peers_del(&zebra_l3mh_peer_table, peer);
		zebra_l3mh_peer_neighs_fini(&peer->neighs);
		XFREE(MTYPE_L3MH_PEER, peer);
	}
}

static void zebra_l3mh_peer_link(struct zebra_neigh *n)
{
	struct zebra_l3mh_peer key = { .origin = n->l3mh_peer_origin,
				       .esi = n->rem_esi,
				       .vni = n->zevpn->vni };
	struct zebra_l3mh_peer *peer = n->l3mh_peer;

	if (peer && !zebra_l3mh_peer_cmp(peer, &key))
		return;

	zebra_l3mh_peer_unlink(n);
	if (ipaddr_is_zero(&key.origin))
		return;
	peer = zebra_l3mh_peers_find(&zebra_l3mh_peer_table, &key);
	if (!peer) {
		peer = XCALLOC(MTYPE_L3MH_PEER, sizeof(*peer));
		*peer = key;
		zebra_l3mh_peer_neighs_init(&peer->neighs);
		zebra_l3mh_peers_add(&zebra_l3mh_peer_table, peer);
	}
	n->l3mh_peer = peer;
	zebra_l3mh_peer_neighs_add_tail(&peer->neighs, n);
}

/* Remember the peer's RT-2 metadata so a later local delete can fall back
 * to the peer copy.
 */
static void zebra_evpn_l3vni_peer_meta_set(struct zebra_neigh *n, uint32_t seq, const esi_t *esi,
					   const struct ipaddr *origin, bool is_router)
{
	esi = esi ? esi : zero_esi;
	n->l3mh_peer_rt1_lost = false;
	n->rem_seq = seq;
	n->rem_esi = *esi;
	n->l3mh_peer_origin = *origin;
	zebra_l3mh_peer_link(n);
	if (is_router)
		SET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ROUTER);
	else
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ROUTER);
}

static void zebra_evpn_l3vni_peer_copy_save(struct zebra_neigh *n, uint32_t seq, const esi_t *esi,
					    const struct ipaddr *origin, bool is_router)
{
	SET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE);
	zebra_evpn_l3vni_peer_meta_set(n, seq, esi, origin, is_router);
}

static void zebra_evpn_l3vni_peer_copy_clear(struct zebra_neigh *n)
{
	zebra_l3mh_peer_unlink(n);
	UNSET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE);
	UNSET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ROUTER);
	n->rem_seq = 0;
	n->rem_esi = *zero_esi;
	n->l3mh_peer_origin = (struct ipaddr){};
	n->l3mh_peer_rt1_lost = false;
}

static bool zebra_evpn_l3vni_has_peer(const struct zebra_neigh *n)
{
	return !ipaddr_is_zero(&n->l3mh_peer_origin);
}

/* Index protected bindings by their recorded access port and ESI. */
PREDECL_HASH(zebra_l3mh_ports);
DECLARE_DLIST(zebra_l3mh_port_neighs, struct zebra_neigh, l3mh_port_item);

struct zebra_l3mh_port {
	struct zebra_l3mh_ports_item item;
	struct zebra_l3mh_port_neighs_head neighs;
	ifindex_t ifindex;
	esi_t esi;
};

static int zebra_l3mh_port_cmp(const struct zebra_l3mh_port *a, const struct zebra_l3mh_port *b)
{
	return a->ifindex != b->ifindex || memcmp(&a->esi, &b->esi, sizeof(a->esi));
}

static uint32_t zebra_l3mh_port_hash(const struct zebra_l3mh_port *port)
{
	return jhash(&port->esi, sizeof(port->esi), port->ifindex);
}

DECLARE_HASH(zebra_l3mh_ports, struct zebra_l3mh_port, item, zebra_l3mh_port_cmp,
	     zebra_l3mh_port_hash);
DEFINE_MTYPE_STATIC(ZEBRA, L3MH_PORT, "L3MH port neighbor index");
static struct zebra_l3mh_ports_head zebra_l3mh_port_table = INIT_HASH(zebra_l3mh_port_table);

static void zebra_l3mh_port_unlink(struct zebra_neigh *n)
{
	struct zebra_l3mh_port *port = n->l3mh_port;

	if (!port)
		return;
	n->l3mh_port = NULL;
	zebra_l3mh_port_neighs_del(&port->neighs, n);
	if (!zebra_l3mh_port_neighs_count(&port->neighs)) {
		zebra_l3mh_ports_del(&zebra_l3mh_port_table, port);
		zebra_l3mh_port_neighs_fini(&port->neighs);
		XFREE(MTYPE_L3MH_PORT, port);
	}
}

static void zebra_l3mh_port_update(struct zebra_neigh *n)
{
	struct zebra_l3mh_port key = { .ifindex = n->l3mh_expected_ifindex,
				       .esi = n->l3mh_expected_esi };
	struct zebra_l3mh_port *port = n->l3mh_port;

	if (port && !zebra_l3mh_port_cmp(port, &key))
		return;

	zebra_l3mh_port_unlink(n);
	if (!key.ifindex)
		return;
	port = zebra_l3mh_ports_find(&zebra_l3mh_port_table, &key);
	if (!port) {
		port = XCALLOC(MTYPE_L3MH_PORT, sizeof(*port));
		*port = key;
		zebra_l3mh_port_neighs_init(&port->neighs);
		zebra_l3mh_ports_add(&zebra_l3mh_port_table, port);
	}
	n->l3mh_port = port;
	zebra_l3mh_port_neighs_add_tail(&port->neighs, n);
}

int neigh_list_cmp(void *p1, void *p2)
{
	const struct zebra_neigh *n1 = p1;
	const struct zebra_neigh *n2 = p2;

	return ipaddr_cmp(&n1->ip, &n2->ip);
}

uint32_t num_dup_detected_neighs(struct zebra_evpn *zevpn)
{
	uint32_t num_neighs = 0;
	struct zebra_neigh *nbr;

	frr_each (zebra_neigh_db, zevpn->neigh_table, nbr)
		if (CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE))
			num_neighs++;

	return num_neighs;
}

void zebra_evpn_find_neigh_addr_width(const struct zebra_neigh_db_head *table,
				      int *restrict addr_width, int *restrict r_vtep_width)
{
	const struct zebra_neigh *n;

	frr_each (zebra_neigh_db_const, table, n) {
		char buf[INET6_ADDRSTRLEN];
		int width;

		width = strlen(ipaddr2str(&n->ip, buf, sizeof(buf)));
		if (width > *addr_width)
			*addr_width = width;

		width = strlen(ipaddr2str(&n->r_vtep_ip, buf, sizeof(buf)));
		if (width > *r_vtep_width)
			*r_vtep_width = width;
	}
}

/*
 * Count of remote neighbors referencing this MAC.
 */
int remote_neigh_count(struct zebra_mac *zmac)
{
	struct zebra_neigh *n = NULL;
	struct listnode *node = NULL;
	int count = 0;

	for (ALL_LIST_ELEMENTS_RO(zmac->neigh_list, node, n)) {
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE))
			count++;
	}

	return count;
}

/*
 * Install remote neighbor into the kernel.
 */
int zebra_evpn_rem_neigh_install(struct zebra_evpn *zevpn,
				 struct zebra_neigh *n, bool was_static)
{
	struct interface *vlan_if;
	int flags;
	int ret = 0;

	if (!(n->flags & ZEBRA_NEIGH_REMOTE))
		return 0;

	vlan_if = zevpn_map_to_svi(zevpn, true);
	if (!vlan_if)
		return -1;

	flags = DPLANE_NTF_EXT_LEARNED;
	if (n->flags & ZEBRA_NEIGH_ROUTER_FLAG)
		flags |= DPLANE_NTF_ROUTER;
	ZEBRA_NEIGH_SET_ACTIVE(n);

	dplane_rem_neigh_add(vlan_if, &n->ip, &n->emac, flags, was_static);

	return ret;
}

/*
 * Install neighbor hash entry - called upon access VLAN change.
 */
void zebra_evpn_install_neigh_hash(struct zebra_evpn *zevpn, struct zebra_neigh *n)
{
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE))
		zebra_evpn_rem_neigh_install(zevpn, n, false /*was_static*/);
}

/*
 * Callback to allocate neighbor hash entry.
 */
static void *zebra_evpn_neigh_alloc(void *p)
{
	const struct zebra_neigh *tmp_n = p;
	struct zebra_neigh *n;

	n = XCALLOC(MTYPE_NEIGH, sizeof(struct zebra_neigh));
	*n = *tmp_n;

	return ((void *)n);
}

static void zebra_evpn_local_neigh_ref_mac(struct zebra_neigh *n,
					   const struct ethaddr *macaddr,
					   struct zebra_mac *mac,
					   bool send_mac_update)
{
	bool old_static;
	bool new_static;

	/* The neighbor must be unlinked from its previous MAC first;
	 * relinking without an unlink leaves the neighbor on the old
	 * MAC's neigh_list, which is later freed from under it.
	 */
	assert(!n->mac);
	assert(!mac || !memcmp(macaddr, &mac->macaddr, ETH_ALEN));

	memcpy(&n->emac, macaddr, ETH_ALEN);
	n->mac = mac;

	/* Link to new MAC */
	if (!mac)
		return;

	assert(!listnode_lookup(mac->neigh_list, n));
	listnode_add_sort(mac->neigh_list, n);
	if (n->flags & ZEBRA_NEIGH_ALL_PEER_FLAGS) {
		old_static = zebra_evpn_mac_is_static(mac);
		++mac->sync_neigh_cnt;
		new_static = zebra_evpn_mac_is_static(mac);
		if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
			zlog_debug(
				"sync-neigh ref mac vni %u ip %pIA mac %pEA ref %d",
				n->zevpn->vni, &n->ip, &n->emac,
				mac->sync_neigh_cnt);
		if ((old_static != new_static) && send_mac_update)
			/* program the local mac in the kernel */
			zebra_evpn_sync_mac_dp_install(
				mac, false /*set_inactive*/,
				false /*force_clear_static*/, __func__);
	}
}

/* sync-path that is active on an ES peer */
static void zebra_evpn_sync_neigh_dp_install(struct zebra_neigh *n,
					     bool set_inactive,
					     bool force_clear_static,
					     const char *caller)
{
	struct zebra_ns *zns;
	struct interface *ifp;
	bool set_static;
	bool set_router;

	zns = zebra_ns_lookup(NS_DEFAULT);
	ifp = if_lookup_by_index_per_ns(zns, n->ifindex);
	if (!ifp) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
			zlog_debug(
				"%s: dp-install sync-neigh vni %u ip %pIA mac %pEA if %d f 0x%x skipped",
				caller, n->zevpn->vni, &n->ip, &n->emac,
				n->ifindex, n->flags);
		return;
	}

	if (force_clear_static)
		set_static = false;
	else
		set_static = zebra_evpn_neigh_is_static(n);

	set_router = !!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);

	/* XXX - this will change post integration with the new kernel */
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE))
		set_inactive = true;

	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug(
			"%s: dp-install sync-neigh vni %u ip %pIA mac %pEA if %s(%d) f 0x%x%s%s%s",
			caller, n->zevpn->vni, &n->ip, &n->emac,
			ifp->name, n->ifindex, n->flags,
			set_router ? " router" : "",
			set_static ? " static" : "",
			set_inactive ? " inactive" : "");
	dplane_local_neigh_add(ifp, &n->ip, &n->emac, set_router, set_static,
			       set_inactive);
}

/*
 * Inform BGP about local neighbor addition.
 */
int zebra_evpn_neigh_send_add_to_client(vni_t vni, const struct ipaddr *ip,
					const struct ethaddr *macaddr,
					struct zebra_mac *zmac,
					uint32_t neigh_flags, uint32_t seq)
{
	uint8_t flags = 0;

	if (CHECK_FLAG(neigh_flags, ZEBRA_NEIGH_LOCAL_INACTIVE)) {
		/* host reachability has not been verified locally */

		/* if no ES peer is claiming reachability we can't advertise
		 * the entry
		 */
		if (!CHECK_FLAG(neigh_flags, ZEBRA_NEIGH_ES_PEER_ACTIVE))
			return 0;

		/* ES peers are claiming reachability; we will
		 * advertise the entry but with a proxy flag
		 */
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
	}

	if (CHECK_FLAG(neigh_flags, ZEBRA_NEIGH_DEF_GW))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_GW);
	/* Set router flag (R-bit) based on local neigh entry add */
	if (CHECK_FLAG(neigh_flags, ZEBRA_NEIGH_ROUTER_FLAG))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_ROUTER_FLAG);
	if (CHECK_FLAG(neigh_flags, ZEBRA_NEIGH_SVI_IP))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_SVI_IP);

	return zebra_evpn_macip_send_msg_to_client(vni, macaddr, ip, flags, seq, ZEBRA_NEIGH_ACTIVE,
						   0, zmac ? zmac->es : NULL, ZEBRA_MACIP_ADD);
}

/*
 * Inform BGP about local neighbor deletion.
 */
int zebra_evpn_neigh_send_del_to_client(vni_t vni, struct ipaddr *ip,
					struct ethaddr *macaddr, uint32_t flags,
					int state, bool force)
{
	if (!force) {
		if (CHECK_FLAG(flags, ZEBRA_NEIGH_LOCAL_INACTIVE)
		    && !CHECK_FLAG(flags, ZEBRA_NEIGH_ES_PEER_ACTIVE))
			/* the neigh was not advertised - nothing  to delete */
			return 0;
	}

	return zebra_evpn_macip_send_msg_to_client(vni, macaddr, ip, 0, 0, state, 0, NULL,
						   ZEBRA_MACIP_DEL);
}

/* Inform BGP about a pure-L3 (no-L2VNI) local neighbor deletion. */
static int zebra_evpn_neigh_send_del_to_client_l3(vni_t vni, const struct ipaddr *ip,
						  const struct ethaddr *macaddr, vlanid_t eth_tag)
{
	return zebra_evpn_macip_send_msg_to_client(vni, macaddr, ip, 0, 0, ZEBRA_NEIGH_ACTIVE,
						   eth_tag, NULL, ZEBRA_MACIP_L3_DEL);
}

/*
 * Advertise a pure-L3 (no-L2VNI) local neighbor to BGP. The MAC/IP is tagged
 * ZEBRA_MACIP_TYPE_L3_NEIGH_SYNC and carries the BD VLAN as the ETAG so bgpd
 * originates it as a label[0]=0 RT-2 sourced from the VRF's L3VNI, with the
 * ESI of the host's access port. Without a usable local ES (port unknown, not
 * an ES, or in bypass) the RT-2 is withdrawn and the neighbor kept. An FDB
 * learn or ES change can re-advertise it while the kernel IP binding is usable.
 */
static int zebra_evpn_l3vni_neigh_advertise(vni_t vni, struct zebra_neigh *n,
					    struct interface *svi_ifp)
{
	uint8_t flags = ZEBRA_MACIP_TYPE_L3_NEIGH_SYNC;
	struct zebra_evpn_es *es;
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();
	bool validating = n->l3mh_state == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING;

	if (zvrf && zvrf->l3mh_fdb_reads_pending)
		return 0;

	/* The retained kernel entry cannot validate local reachability. */
	if (n->l3mh_state == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT ||
	    (validating && !n->l3mh_validation_learned))
		return 0;

	es = zebra_evpn_l3vni_neigh_es(&n->emac, svi_ifp);
	if (es && (!es->zif || !es->zif->ifp))
		es = NULL;
	if (es && n->sync_mac_ifindex && n->sync_mac_ifindex != es->zif->ifp->ifindex)
		zebra_evpn_l3vni_sync_mac_del(n);
	if (es && !zebra_neigh_mac_state(NS_DEFAULT, svi_ifp->ifindex, &n->ip, &n->emac)) {
		/* INCOMPLETE can keep an existing RT-2 on the same ES, but a
		 * MAC learn alone cannot originate or replace the route.
		 */
		if (n->l3mh_state == ZEBRA_L3MH_NEIGH_LOCAL_DYNAMIC &&
		    n->l3mh_expected_ifindex == es->zif->ifp->ifindex &&
		    !memcmp(&n->l3mh_expected_esi, &es->esi, sizeof(es->esi)))
			return 0;
		es = NULL;
	}
	if (validating && !es)
		return 0;
	zebra_evpn_l3mh_neigh_record_local(n, es ? es->zif->ifp->ifindex : 0, es ? &es->esi : NULL);
	zebra_l3mh_port_update(n);
	if (!es)
		return zebra_evpn_neigh_send_del_to_client_l3(vni, &n->ip, &n->emac, n->eth_tag);

	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG))
		SET_FLAG(flags, ZEBRA_MACIP_TYPE_ROUTER_FLAG);

	return zebra_evpn_macip_send_msg_to_client(vni, &n->emac, &n->ip, flags, n->loc_seq,
						   ZEBRA_NEIGH_ACTIVE, n->eth_tag, es,
						   ZEBRA_MACIP_L3_ADD);
}

/* Release the binding's index entry and singleton hold. */
static void zebra_evpn_l3vni_neigh_forget(struct zebra_evpn *zevpn, struct zebra_neigh *n)
{
	zebra_evpn_l3vni_nidx_unlink(zevpn, n);
	zebra_evpn_neigh_del(zevpn, n);
	zebra_evpn_l3_neigh_sync_unref(zevpn);
}

static void zebra_evpn_l3vni_neigh_delete_installed(const struct zebra_neigh *n)
{
	struct interface *svi_ifp;

	svi_ifp = if_lookup_by_index_per_ns(zebra_ns_lookup(NS_DEFAULT), n->ifindex);
	if (svi_ifp)
		dplane_rem_neigh_delete(svi_ifp, &n->ip);
}

/* Withdraw one local RT-2 and release the binding and its MAC pin. */
static void zebra_evpn_l3vni_neigh_del_one(struct zebra_evpn *zevpn, struct zebra_neigh *neigh)
{
	if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
		zlog_debug("local L3VNI-neigh del ip %pIA mac %pEA L3-VNI %u", &neigh->ip,
			   &neigh->emac, zevpn->vni);

	zebra_evpn_neigh_send_del_to_client_l3(zevpn->vni, &neigh->ip, &neigh->emac,
					       neigh->eth_tag);
	if (neigh->l3mh_state == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT)
		zebra_evpn_l3vni_neigh_delete_installed(neigh);
	zebra_evpn_l3vni_sync_mac_del(neigh);
	zebra_evpn_l3vni_neigh_forget(zevpn, neigh);
}

static void zebra_evpn_l3vni_down_expire(struct event *event)
{
	struct zebra_neigh *n = EVENT_ARG(event);

	if (!zebra_evpn_l3mh_down_expire(n))
		return;

	zebra_evpn_l3mh_neigh_debug_transition(n, n->l3mh_state, "down-peering-expired",
					       ZEBRA_L3MH_NEIGH_NOT_MANAGED,
					       ZEBRA_L3MH_NEIGH_REMOVE_AGEOUT, NULL);
	zebra_evpn_l3vni_expiry_delete(n);
	zebra_evpn_l3mh_neigh_record(n, ZEBRA_L3MH_NEIGH_NOT_MANAGED, 0, NULL);
	zebra_evpn_l3vni_neigh_del_one(n->zevpn, n);
}

bool zebra_evpn_l3vni_neigh_start_down_timer(struct zebra_neigh *n)
{
	enum zebra_l3mh_neigh_lifecycle current = n->l3mh_state;

	if (!zebra_evpn_l3mh_down_begin(n, zrouter.master, zmh_info->l3_neigh_down_peering_time,
					zebra_evpn_l3vni_down_expire))
		return false;

	zebra_evpn_l3mh_neigh_debug_transition(n, current, "down-peering-start", n->l3mh_state,
					       ZEBRA_L3MH_NEIGH_REMOVE_NONE, NULL);
	return true;
}

/* Withdraw a LOCAL entry and restore the still-advertised peer copy. Used
 * when the kernel deletes the local neighbor and when an SVI leaves this
 * L3VNI's VRF. remote_neigh_add holds the entry if the SVI is gone or in
 * another VRF; reinstall_bd programs it when the SVI returns.
 */
static void zebra_evpn_l3vni_local_fallback_peer(struct zebra_evpn *zevpn, struct zebra_neigh *n)
{
	struct ipaddr pip = n->ip;
	struct ipaddr origin = n->l3mh_peer_origin;
	struct ethaddr pmac = n->emac;
	vlanid_t petag = n->eth_tag;
	uint32_t pseq = n->rem_seq;
	bool prouter = CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ROUTER);
	esi_t pesi = n->rem_esi;
	vni_t vni = zevpn->vni;

	zebra_evpn_l3vni_neigh_del_one(zevpn, n);
	zebra_evpn_l3vni_remote_neigh_add(vni, &pip, &pmac, petag, pseq, &pesi, &origin,
					  prouter ? ZEBRA_MACIP_TYPE_ROUTER_FLAG : 0);
}

/*
 * Local ARP/ND learn on a no-L2VNI SVI: build a pure-L3 neighbor in the
 * L3VNI-keyed neighbor-sync singleton and advertise it to bgpd. The host MAC
 * is kept in n->emac (it is part of the RT-2 NLRI and becomes the neighbor's
 * lladdr on the peering leaf); the kernel bridge still learns that MAC in the
 * access BD's FDB. The RT-2 is advertised, with the ESI of the host's access
 * port, only while that port is known (see zebra_evpn_l3vni_neigh_advertise()).
 * With no L2VNI the BD has
 * no EVPN L2 instance, so no linked zebra_mac is created or advertised as an
 * EVPN MAC route. The existing zebra_evpn_local_neigh_update() cannot be reused
 * here: it dereferences zevpn->vxlan_if (NULL for the singleton) and
 * auto-creates a zebra_mac.
 */
int zebra_evpn_l3vni_local_neigh_update(struct interface *ifp, struct interface *br_if,
					const struct ipaddr *ip, const struct ethaddr *macaddr,
					uint16_t nud_state, bool is_own, bool is_router,
					bool replay, bool became_usable)
{
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;
	struct ipaddr vtep_ip = {};
	struct ethaddr old_mac = {};
	enum zebra_l3mh_neigh_lifecycle current = ZEBRA_L3MH_NEIGH_NOT_MANAGED;
	vlanid_t old_vid = 0;
	vni_t vni = 0;
	vlanid_t vid = 0;

	/* Only local learn originates here; remote sync-install is handled by
	 * the RX path in a later phase.
	 */
	if (is_own)
		return 0;

	/* Link-local is per link and gets no L3 attributes, as in L2VNI */
	if (IS_IPADDR_V6(ip) && IN6_IS_ADDR_LINKLOCAL(&ip->ipaddr_v6))
		return 0;

	if (!zebra_evpn_l3vni_neigh_sync_bd(ifp, br_if, &vni, &vtep_ip, &vid)) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
			zlog_debug("local neigh ip %pIA on %s: not an L3VNI-neigh BD", ip,
				   ifp->name);
		return 0;
	}

	zevpn = zebra_evpn_l3_neigh_sync_ref(vni);
	zevpn->local_vtep_ip = vtep_ip;

	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (n && n->l3mh_state == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT) {
		/* An update from the retained SVI may precede the static install. */
		if (n->ifindex == ifp->ifindex) {
			zebra_evpn_l3_neigh_sync_unref(zevpn);
			return 0;
		}
		zebra_evpn_l3vni_neigh_delete_installed(n);
		zebra_l3mh_port_unlink(n);
		zebra_evpn_l3mh_neigh_record(n, ZEBRA_L3MH_NEIGH_NOT_MANAGED, 0, NULL);
	}
	if (!n) {
		/* Keep the hold taken above as this neighbor's reference. */
		n = zebra_evpn_neigh_add(zevpn, ip, macaddr, NULL, ZEBRA_NEIGH_LOCAL);
	} else {
		bool mac_changed = !!memcmp(&n->emac, macaddr, ETH_ALEN);
		bool etag_changed = n->eth_tag != vid;
		bool remote = CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
		bool keep_pin;

		current = n->l3mh_state;
		if (current == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING) {
			if (n->ifindex == ifp->ifindex &&
			    !(nud_state & (ZEBRA_NEIGH_STATE_REACHABLE |
					   ZEBRA_NEIGH_STATE_STALE))) {
				zebra_evpn_l3_neigh_sync_unref(zevpn);
				return 0;
			}
			if (mac_changed || etag_changed || n->ifindex != ifp->ifindex) {
				/* The old SVI can still hold the retained neighbor. */
				if (n->ifindex != ifp->ifindex && !n->l3mh_validation_learned &&
				    CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
					zebra_evpn_l3vni_neigh_delete_installed(n);
				zebra_l3mh_port_unlink(n);
				zebra_evpn_l3mh_neigh_record(n, ZEBRA_L3MH_NEIGH_NOT_MANAGED, 0,
							     NULL);
			} else {
				n->l3mh_validation_learned = true;
			}
		}
		n->l3mh_check_seq = 0;
		n->l3mh_check_reprobe = false;
		n->l3mh_validation_loss_pending = false;
		/* A reply on the same binding keeps its forwarding pin. */
		keep_pin = !mac_changed && !etag_changed && n->ifindex == ifp->ifindex &&
			   n->sync_mac_bridge_ifindex == br_if->ifindex &&
			   (!remote || current == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING ||
			    zebra_evpn_l3mh_probe_current(n));
		zebra_evpn_l3mh_probe_cancel(n);
		if (remote && n->ifindex != ifp->ifindex)
			zebra_evpn_l3vni_remote_neigh_uninstall(n);
		else if (!keep_pin)
			zebra_evpn_l3vni_sync_mac_del(n);
		old_mac = n->emac;
		old_vid = n->eth_tag;

		/* Existing neighbor: drop the transient hold. */
		zebra_evpn_l3_neigh_sync_unref(zevpn);

		if (remote) {
			/* Local learn supersedes the peer's IP binding. The
			 * remote install's hold carries over to the local entry.
			 */
			UNSET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
			if (mac_changed || etag_changed || !zebra_evpn_l3vni_has_peer(n)) {
				zebra_evpn_l3vni_peer_copy_clear(n);
			} else {
				/* Same (MAC, ETAG): keep the peer ESI and
				 * snapshot the router flag before local
				 * origination overwrites ROUTER_FLAG.
				 */
				SET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE);
				if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG))
					SET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ROUTER);
				else
					UNSET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ROUTER);
			}
			if (mac_changed)
				memcpy(&n->emac, macaddr, ETH_ALEN);
		} else if (!mac_changed && !etag_changed &&
			   (is_router == !!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG))) {
			/* The retained local entry may have missed the MAC relearn
			 * while its kernel binding was unusable.
			 */
			if (!replay && !became_usable &&
			    current != ZEBRA_L3MH_NEIGH_VALIDATION_PENDING &&
			    n->ifindex == ifp->ifindex && IS_ZEBRA_NEIGH_ACTIVE(n))
				return 0;
			n->ifindex = ifp->ifindex;
			ZEBRA_NEIGH_SET_ACTIVE(n);
			zebra_evpn_l3vni_neigh_advertise(vni, n, ifp);
			zebra_evpn_l3mh_neigh_debug_transition(n, current,
							       zebra_evpn_l3mh_nud_event(nud_state),
							       n->l3mh_state,
							       ZEBRA_L3MH_NEIGH_REMOVE_NONE, NULL);
			return 0;
		} else if (mac_changed || etag_changed) {
			/* The RT-2 NLRI key is (MAC, IP, ETAG): a MAC or ETAG
			 * change is a different route (the singleton's neigh
			 * table is IP-keyed and shared across no-L2VNI BDs), so
			 * withdraw the old (old-MAC, IP, old-ETAG) first.
			 */
			zebra_evpn_neigh_send_del_to_client_l3(vni, &n->ip, &n->emac, n->eth_tag);
			zebra_evpn_l3vni_peer_copy_clear(n);
			if (mac_changed)
				memcpy(&n->emac, macaddr, ETH_ALEN);
		}
	}

	SET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL);
	if (is_router)
		SET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
	else
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
	n->ifindex = ifp->ifindex;
	n->eth_tag = vid;
	zebra_evpn_l3vni_nidx_move(zevpn, n, &old_mac, old_vid);

	/* Mark active so generic client replay picks it up (zebra_evpn_neigh_add
	 * leaves the entry inactive).
	 */
	ZEBRA_NEIGH_SET_ACTIVE(n);

	if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
		zlog_debug("local L3VNI-neigh add ip %pIA mac %pEA L3-VNI %u ETAG %u", ip, macaddr,
			   vni, vid);

	zebra_evpn_l3vni_neigh_advertise(vni, n, ifp);
	zebra_evpn_l3mh_neigh_debug_transition(n, current, zebra_evpn_l3mh_nud_event(nud_state),
					       n->l3mh_state, ZEBRA_L3MH_NEIGH_REMOVE_NONE, NULL);
	return 0;
}

/* Migrate one pure-L3 neighbor into the L2VNI EVI when the VLAN gains an L2VNI:
 * build the L2 local MAC on its access port (resolved from the BD MAC->port
 * cache, not the SVI) then re-drive the L2 local neighbor, so the handoff
 * originates a normal L2 MAC-IP from the existing reachable kernel ARP state.
 * Returns false if the access port is unresolved or either L2 update fails.
 * The caller still drops the pure-L3 copy because the L2VNI owns the BD/ETAG.
 */
static bool zebra_evpn_l3vni_neigh_migrate_to_l2(struct zebra_evpn *l2zevpn,
						 struct interface *svi_ifp, const struct ipaddr *ip,
						 const struct ethaddr *mac, bool is_router,
						 vlanid_t vid)
{
	struct interface *acc_ifp;
	struct zebra_vrf *zvrf;

	if (!l2zevpn || !svi_ifp)
		return false;
	acc_ifp = zebra_evpn_l3vni_neigh_acc_ifp(mac, svi_ifp);
	zvrf = zebra_vrf_get_evpn();
	if (!acc_ifp || !zvrf)
		return false;

	if (zebra_evpn_add_update_local_mac(zvrf, l2zevpn, acc_ifp, mac, vid, false /* sticky */,
					    false /* local_inactive */, false /* dp_static */,
					    NULL) < 0)
		return false;
	if (zebra_evpn_local_neigh_update(l2zevpn, svi_ifp, ip, mac, is_router,
					  false /* local_inactive */, false /* dp_static */) < 0)
		return false;
	return true;
}

/*
 * Handle NUD_FAILED or RTM_DELNEIGH on a no-L2VNI SVI.
 * The existing zebra_evpn_neigh_del_ip() rejects a neighbor that has no linked
 * zebra_mac and dereferences vxlan_if, so a dedicated delete is required. The
 * lookup is mode-independent (resolves the L3VNI from the SVI's VRF, not the
 * current mode) so a synced neighbor can still be torn down after the BD
 * has left L3VNI neighbor-sync mode (knob off, L3VNI down, or an L2VNI
 * appeared).
 */
static void zebra_evpn_l3vni_neigh_repair(struct zebra_neigh *n, const struct interface *ifp,
					  uint16_t state)
{
	uint32_t flags = CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG) ? DPLANE_NTF_ROUTER : 0;
	uint32_t seq;

	if (n->l3mh_repair_seq || !IS_ZEBRA_NEIGH_ACTIVE(n) || !ifp || !if_is_operative(ifp))
		return;
	seq = zebra_router_get_next_sequence();
	if (dplane_l3mh_neigh_repair(ifp, &n->ip, &n->emac, flags, state, n->zevpn->vni, seq) ==
	    ZEBRA_DPLANE_REQUEST_QUEUED)
		n->l3mh_repair_seq = seq;
}

int zebra_evpn_l3vni_local_neigh_del(struct interface *ifp, const struct ipaddr *ip,
				     enum zebra_l3mh_nud_event event)
{
	bool failed = event == ZEBRA_L3MH_NUD_FAILED;
	enum zebra_l3mh_neigh_removal_reason reason =
		failed ? ZEBRA_L3MH_NEIGH_REMOVE_AGEOUT : ZEBRA_L3MH_NEIGH_REMOVE_KERNEL_DELETE;
	const char *name = failed ? "nud-failed" : "kernel-neigh-delete";
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;
	bool retained;
	bool remote;
	vni_t vni = 0;

	if (!zebra_evpn_l3vni_from_svi(ifp, &vni))
		return 0;

	/* Look up without a hold: an empty container must not be resurrected
	 * only to delete nothing.
	 */
	zevpn = zebra_evpn_l3_neigh_sync_lookup(vni);
	if (!zevpn)
		return 0;

	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!n || n->mac) /* pure-L3 neighbors have no linked zebra_mac */
		return 0;

	/* Ignore a stale kernel delete from a different SVI than the one this
	 * neighbor is currently installed on (e.g. the old SVI flushed during an
	 * ETAG/service-VLAN move): it must not evict the neighbor on its current
	 * SVI.
	 */
	if (ifp && n->ifindex && ifp->ifindex != n->ifindex)
		return 0;

	retained = n->l3mh_state == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT;
	remote = CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
	if (n->l3mh_state == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING && !n->l3mh_validation_learned &&
	    !zebra_evpn_l3mh_probe_current(n))
		return 0;

	/* A delete may be for the old dynamic entry. Repair only an empty slot. */
	if (retained || (remote && !zebra_evpn_l3mh_probe_current(n))) {
		if (!failed && (retained || !n->l3mh_peer_rt1_lost) && IS_ZEBRA_NEIGH_ACTIVE(n) &&
		    if_is_operative(ifp)) {
			uint32_t flags = CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG)
						 ? DPLANE_NTF_ROUTER
						 : 0;

			dplane_l3mh_neigh_add(ifp, &n->ip, &n->emac, flags, true);
		}
		return 0;
	}
	if (remote) {
		if (zebra_evpn_l3vni_has_peer(n) && !n->l3mh_peer_rt1_lost) {
			n->l3mh_last_removal_reason = reason;
			zebra_evpn_l3mh_neigh_debug_transition(n, n->l3mh_state, name,
							       n->l3mh_state, reason, NULL);
			zebra_evpn_l3vni_remote_neigh_reinstall(vni, n);
			return 0;
		}
	} else if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
		return 0;
	}

	zebra_evpn_l3mh_neigh_debug_transition(n, n->l3mh_state, name,
					       ZEBRA_L3MH_NEIGH_NOT_MANAGED, reason, NULL);
	if (remote) {
		/* Leave a failed dynamic neighbor for kernel GC. */
		zebra_evpn_l3vni_sync_mac_del(n);
		zebra_evpn_l3vni_neigh_forget(zevpn, n);
	} else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE) && !n->l3mh_peer_rt1_lost) {
		zebra_evpn_l3vni_local_fallback_peer(zevpn, n);
	} else {
		zebra_evpn_l3vni_neigh_del_one(zevpn, n);
	}
	return 0;
}

static struct zebra_neigh *zebra_evpn_l3vni_check_local(struct interface *ifp,
							const struct ipaddr *ip)
{
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;
	vni_t vni;

	if (!zebra_evpn_l3vni_from_svi(ifp, &vni))
		return NULL;
	zevpn = zebra_evpn_l3_neigh_sync_lookup(vni);
	n = zevpn ? zebra_evpn_neigh_lookup(zevpn, ip) : NULL;
	if (!n || n->mac || n->ifindex != ifp->ifindex || !CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
		return NULL;
	return n;
}

enum zebra_l3mh_neigh_check_action {
	ZEBRA_L3MH_CHECK_LOSS,
	ZEBRA_L3MH_CHECK_REPROBE,
	ZEBRA_L3MH_CHECK_REPAIR,
};

static bool zebra_evpn_l3vni_neigh_check_queue(struct zebra_neigh *n, ns_id_t ns_id,
					       uint16_t state, bool deleted,
					       enum zebra_l3mh_neigh_check_action action)
{
	uint32_t seq = zebra_router_get_next_sequence();

	if (dplane_l3mh_neigh_check(zebra_ns_lookup(ns_id), n->ifindex, &n->ip, &n->emac, seq) !=
	    ZEBRA_DPLANE_REQUEST_QUEUED)
		return false;
	n->l3mh_check_seq = seq;
	n->l3mh_check_state = state;
	n->l3mh_check_deleted = deleted;
	n->l3mh_check_reprobe |= action == ZEBRA_L3MH_CHECK_REPROBE;
	n->l3mh_check_retried = false;
	n->l3mh_check_repair = action == ZEBRA_L3MH_CHECK_REPAIR;
	return true;
}

bool zebra_evpn_l3vni_neigh_check_loss(struct interface *ifp, ns_id_t ns_id,
				       const struct ipaddr *ip, uint16_t state, bool deleted)
{
	struct zebra_neigh *n = zebra_evpn_l3vni_check_local(ifp, ip);

	if (!n)
		return false;
	if (n->l3mh_state == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT) {
		if (deleted)
			return false;
		/* NTF_USE can invalidate a permanent entry before probes fail. */
		if (!n->l3mh_check_seq)
			zebra_evpn_l3vni_neigh_check_queue(n, ns_id, state, false,
							   ZEBRA_L3MH_CHECK_REPAIR);
		return true;
	}
	if (state == ZEBRA_NEIGH_STATE_NONE && !deleted)
		return false;
	if (n->l3mh_check_seq && n->l3mh_check_repair)
		return true;
	/* Judge loss after the probe has reached the kernel. It might still
	 * be queued, or its acknowledgement might follow a genuine failure.
	 */
	if (n->l3mh_state == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING && n->l3mh_probe_seq &&
	    zebra_evpn_l3mh_probe_current(n)) {
		n->l3mh_check_state = state;
		n->l3mh_check_deleted = deleted;
		n->l3mh_validation_loss_pending = true;
		return true;
	}
	/* Expiry checks the slot once the queued delete has reached the kernel. */
	if (!zebra_evpn_l3vni_expiry_pending(ns_id, ifp->ifindex, ip))
		zebra_evpn_l3vni_neigh_check_queue(n, ns_id, state, deleted, ZEBRA_L3MH_CHECK_LOSS);
	return true;
}

void zebra_evpn_l3vni_neigh_check_result(const struct zebra_dplane_ctx *ctx)
{
	uint32_t seq = dplane_ctx_get_seq(ctx);
	ns_id_t ns_id = dplane_ctx_get_ns_id(ctx);
	struct ipaddr ip = *dplane_ctx_get_neigh_read_ip(ctx);
	struct interface *ifp;
	struct zebra_neigh *n;
	struct ethaddr mac;
	bool deleted;
	bool reprobe;

	if (!seq)
		return;
	ifp = if_lookup_by_index_per_nsid(ns_id, dplane_ctx_get_neigh_read_ifindex(ctx));
	n = zebra_evpn_l3vni_check_local(ifp, &ip);
	if (!n || n->l3mh_check_seq != seq)
		return;
	/* A failed read leaves the kernel binding unknown. Try once more. */
	if (dplane_ctx_get_status(ctx) != ZEBRA_DPLANE_REQUEST_SUCCESS) {
		if (!n->l3mh_check_retried &&
		    zebra_evpn_l3vni_neigh_check_queue(n, ns_id, n->l3mh_check_state,
						       n->l3mh_check_deleted,
						       n->l3mh_check_repair
							       ? ZEBRA_L3MH_CHECK_REPAIR
							       : ZEBRA_L3MH_CHECK_LOSS)) {
			n->l3mh_check_retried = true;
			return;
		}
		n->l3mh_check_seq = 0;
		n->l3mh_check_reprobe = false;
		if (n->l3mh_check_repair)
			zebra_evpn_l3vni_validation_probe(n);
		return;
	}
	n->l3mh_check_seq = 0;
	if (n->l3mh_check_repair) {
		uint16_t state = dplane_ctx_neigh_read_state(ctx);
		int error = dplane_ctx_get_errno(ctx);

		/* An absent slot already has a create-only delete or probe path. */
		if (error != ENOENT && error != ESRCH &&
		    (!state || (state & (ZEBRA_NEIGH_STATE_INCOMPLETE | ZEBRA_NEIGH_STATE_FAILED))))
			zebra_evpn_l3vni_neigh_repair(n, ifp, DPLANE_NUD_PERMANENT);
		zebra_evpn_l3vni_validation_probe(n);
		return;
	}
	reprobe = n->l3mh_check_reprobe &&
		  (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE) || n->l3mh_peer_rt1_lost) &&
		  if_is_operative(ifp);
	n->l3mh_check_reprobe = false;
	if (dplane_ctx_neigh_read_matches(ctx))
		return;

	deleted = n->l3mh_check_deleted;
	mac = n->emac;
	zsend_neighbor_notify(deleted ? ZEBRA_NEIGH_REMOVED : ZEBRA_NEIGH_ADDED, ifp, &ip,
			      n->l3mh_check_state, NULL, 0);
	zebra_neigh_del(ns_id, ifp, &ip);
	zebra_evpn_l3vni_local_neigh_del(ifp, &ip,
					 deleted ? ZEBRA_L3MH_NUD_DELETE : ZEBRA_L3MH_NUD_FAILED);
	if (reprobe)
		dplane_neigh_probe(ifp, &ip, &mac, 0, 0);
}

/* Withdraw and delete every pure-L3 neighbor in a singleton. Used when a
 * BD leaves L3VNI neighbor-sync mode (L3VNI oper-down, knob off) so no stale
 * RT-2, per-neighbor hold, or kernel state is left behind. Locally-learned
 * entries are withdrawn to bgpd; remote synced entries have their kernel
 * neighbor and sync-MAC removed.
 */
void zebra_evpn_l3vni_neigh_flush(struct zebra_evpn *zevpn)
{
	const enum zebra_l3mh_neigh_removal_reason reason =
		ZEBRA_L3MH_NEIGH_REMOVE_CONFIG_CHANGE;
	struct zebra_neigh *n;

	if (!zevpn || !CHECK_FLAG(zevpn->flags, ZEVPN_L3_NEIGH_SYNC))
		return;

	/* Pin the singleton across the walk so releasing the last neighbor's
	 * hold does not free it mid-iteration.
	 */
	zevpn->l3_sync_holders++;

	frr_each_safe (zebra_neigh_db, zevpn->neigh_table, n) {
		if (n->mac)
			continue;
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
			zebra_evpn_l3vni_neigh_del_one(zevpn, n);
		else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE))
			zebra_evpn_l3vni_remote_neigh_teardown(zevpn, n, reason);
	}

	/* Drop the pin; frees the singleton if it is now unheld and empty. */
	zebra_evpn_l3_neigh_sync_unref(zevpn);
}

static void zebra_evpn_l3vni_neigh_flush_cb(struct zebra_evpn *zevpn, void *arg)
{
	zebra_evpn_l3vni_neigh_flush(zevpn);
}

void zebra_evpn_l3vni_neigh_flush_all(void)
{
	zebra_evpn_l3_neigh_sync_walk(zebra_evpn_l3vni_neigh_flush_cb, NULL);

	/* Also drops IPs of neighbors freed outside the L3MH paths. */
	zebra_l3_nidx_flush();
}

/* A BD just gained an L2VNI: hand its LOCAL pure-L3 neighbors off to the new
 * L2VNI EVI so the config transition itself re-originates them as normal L2
 * MAC-IP routes from the existing reachable kernel ARP state, then drop the
 * pure-L3 entry. The local kernel neighbor is owned by the kernel and stays in
 * place (as long as it is reachable), so re-driving it through
 * zebra_evpn_local_neigh_update() links the L2 MAC and originates the MAC-IP.
 * REMOTE synced entries are torn down instead; the L2 path relearns them
 * through its own sync.
 */
void zebra_evpn_l3vni_neigh_handoff_bd(vni_t l3vni, vlanid_t vid, struct zebra_evpn *l2zevpn,
				       struct interface *svi_ifp)
{
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;

	zevpn = zebra_evpn_l3_neigh_sync_lookup(l3vni);
	if (!zevpn)
		return;

	/* Pin across the walk so releasing the last hold does not free it. */
	zevpn->l3_sync_holders++;

	frr_each_safe (zebra_neigh_db, zevpn->neigh_table, n) {
		if (n->mac || n->eth_tag != vid)
			continue;

		if (n->l3mh_state == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT) {
			zebra_evpn_l3vni_neigh_del_one(zevpn, n);
			continue;
		}
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
			struct ipaddr ip = n->ip;
			struct ethaddr mac = n->emac;

			/* Attempt to migrate to the L2VNI (originates the L2
			 * MAC-IP), then drop the pure-L3 copy regardless: once the
			 * L2VNI owns the BD/ETAG, pure-L3 must relinquish it. If
			 * migration failed (unresolved access port), the L2 path
			 * re-learns the host through its own kernel/sync.
			 */
			zebra_evpn_l3vni_neigh_migrate_to_l2(l2zevpn, svi_ifp, &ip, &mac,
							     !!CHECK_FLAG(n->flags,
									  ZEBRA_NEIGH_ROUTER_FLAG),
							     vid);
			zebra_evpn_l3vni_neigh_del_one(zevpn, n);
		} else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)) {
			if (!zebra_evpn_l3vni_has_peer(n)) {
				zebra_evpn_l3vni_remote_neigh_teardown(
					zevpn, n, ZEBRA_L3MH_NEIGH_REMOVE_CONFIG_CHANGE);
				continue;
			}

			/* Hold for the peer's RT-2 in case the L2VNI goes away. */
			ifindex_t bond_ifindex = n->sync_mac_ifindex;

			zebra_evpn_l3vni_remote_neigh_uninstall(n);
			n->sync_mac_ifindex = bond_ifindex;
			ZEBRA_NEIGH_SET_INACTIVE(n);
			zebra_evpn_l3mh_neigh_record(n, ZEBRA_L3MH_NEIGH_NOT_MANAGED, 0, NULL);
			zebra_l3mh_port_unlink(n);
		}
	}

	zebra_evpn_l3_neigh_sync_unref(zevpn);
}

/* The VLAN is losing its L2VNI: copy each local host MAC into the pure-L3
 * MAC->port cache, then originate the L2VNI's active LOCAL host neighbors as
 * pure-L3 RT-2s from the existing L2 state. This is the reverse of
 * zebra_evpn_l3vni_neigh_migrate_to_l2() and must run AFTER the BD's L2VNI
 * has been cleared so the pure-L3 BD check passes.
 *
 * Discovery programs NUD_INCOMPLETE and drops the kernel neighbor's MAC.
 * On a dual-homed anycast SVI the
 * subsequent ARP reply is LACP-hashed to one leaf, so the originator can
 * lose the host and never re-originate.
 */
void zebra_evpn_l2vni_neigh_handoff_to_l3(struct zebra_evpn *l2zevpn, struct interface *svi_ifp)
{
	struct zebra_neigh *n;
	struct zebra_if *svi_zif;
	struct interface *br_if;
	bool pure_l3;

	if (!l2zevpn || !svi_ifp)
		return;

	svi_zif = svi_ifp->info;
	if (!svi_zif || !IS_ZEBRA_IF_VLAN(svi_ifp) || !svi_zif->link)
		return;
	br_if = svi_zif->link;
	pure_l3 = zebra_evpn_l3vni_neigh_sync_bd(svi_ifp, br_if, NULL, NULL, NULL);

	zebra_evpn_mac_handoff_to_l3(l2zevpn, svi_ifp);

	frr_each_safe (zebra_neigh_db, l2zevpn->neigh_table, n) {
		const struct ethaddr *macaddr;

		/* Only convert genuine, active local host entries; skip
		 * gateway/SVI-IP control-plane and ES-peer LOCAL_INACTIVE
		 * state. The MAC->port cache still receives those MACs so a
		 * later local ARP originates with the right ESI.
		 */
		if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
			continue;
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_DEF_GW) ||
		    CHECK_FLAG(n->flags, ZEBRA_NEIGH_SVI_IP))
			continue;
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE)) {
			if (pure_l3 && zebra_evpn_neigh_is_static(n)) {
				/* Retire peer-only state before SVI replay and before
				 * L2 cleanup can rewrite it as an ordinary stale entry.
				 */
				zebra_neigh_l3_mark_l2_peer(svi_ifp, &n->ip, &n->emac);
				zebra_evpn_neigh_send_del_to_client(l2zevpn->vni, &n->ip, &n->emac,
								    n->flags, n->state, false);
				dplane_rem_neigh_delete(svi_ifp, &n->ip);
				zebra_evpn_neigh_del(l2zevpn, n);
			}
			continue;
		}
		if (!IS_ZEBRA_NEIGH_ACTIVE(n))
			continue;

		if (n->mac)
			macaddr = &n->mac->macaddr;
		else if (!is_zero_mac(&n->emac))
			macaddr = &n->emac;
		else
			continue;

		if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
			zlog_debug("L2VNI %u handoff to L3 ip %pIA mac %pEA", l2zevpn->vni, &n->ip,
				   macaddr);

		zebra_evpn_l3vni_local_neigh_update(svi_ifp, br_if, &n->ip, macaddr,
						    0 /* nud_state */, false /* is_own */,
						    !!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG),
						    true /* replay */, false /* became_usable */);
	}
}

/* Re-advertise every pure-L3 neighbor learned for a given host MAC/ETAG after
 * its FDB-derived ESI became known, changed, or was cleared, so the RT-2 and
 * the ARP/ND learn converge regardless of the order the two events arrive in.
 */
static bool zebra_evpn_l3vni_readvertise_cb(struct zebra_neigh *n, void *arg)
{
	struct interface *svi_ifp;

	if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) || !IS_ZEBRA_NEIGH_ACTIVE(n))
		return false;

	svi_ifp = if_lookup_by_index_per_ns(zebra_ns_lookup(NS_DEFAULT), n->ifindex);
	zebra_evpn_l3vni_neigh_advertise(n->zevpn->vni, n, svi_ifp);
	return false;
}

void zebra_evpn_l3vni_neigh_readvertise_mac(vni_t l3vni, const struct ethaddr *macaddr,
					    vlanid_t vid)
{
	struct zebra_evpn *zevpn;

	zevpn = zebra_evpn_l3_neigh_sync_lookup(l3vni);
	if (!zevpn)
		return;

	zebra_l3_nidx_walk(zevpn, macaddr, vid, zebra_evpn_l3vni_readvertise_cb, NULL);
}

/* Re-advertise every pure-L3 neighbor of an access BD (all MACs on one ETAG),
 * re-resolving each ESI. Used when a change affects a whole BD rather than a
 * single MAC -- e.g. an access port's ES was added, removed, or toggled bypass,
 * which changes the ESI even for neighbors whose MAC->port binding is not
 * cached (they resolve via a static sync-MAC FDB entry).
 */
void zebra_evpn_l3vni_neigh_readvertise_bd(vni_t l3vni, vlanid_t vid)
{
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;

	zevpn = zebra_evpn_l3_neigh_sync_lookup(l3vni);
	if (!zevpn)
		return;

	frr_each_safe (zebra_neigh_db, zevpn->neigh_table, n) {
		struct interface *svi_ifp;

		if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) || n->mac)
			continue;
		if (n->eth_tag != vid || !IS_ZEBRA_NEIGH_ACTIVE(n))
			continue;

		svi_ifp = if_lookup_by_index_per_ns(zebra_ns_lookup(NS_DEFAULT), n->ifindex);
		zebra_evpn_l3vni_neigh_advertise(l3vni, n, svi_ifp);
	}
}


/* Resolve the access-BD SVI for an ETAG within an L3VNI's bridge. Return
 * the access BD when found even if it has no usable SVI.
 */
static struct interface *zebra_evpn_l3vni_etag_svi(struct zebra_l3vni *zl3vni, vlanid_t vid,
						   struct zebra_evpn_access_bd **acc_bd_out)
{
	struct zebra_evpn_access_bd *acc_bd;

	if (!zl3vni || !zl3vni->bridge_if)
		return NULL;

	acc_bd = zebra_evpn_acc_vl_find(vid, zl3vni->bridge_if);
	if (acc_bd_out)
		*acc_bd_out = acc_bd;
	if (!acc_bd || !acc_bd->vlan_zif || !acc_bd->vlan_zif->ifp)
		return NULL;

	/* The ETAG is only a VLAN number; its local SVI must be in the L3VNI's VRF. */
	if (!acc_bd->vlan_zif->ifp->vrf ||
	    acc_bd->vlan_zif->ifp->vrf->vrf_id != zl3vni_vrf_id(zl3vni)) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
			zlog_debug("L3-VNI %u ETAG %u SVI %s not in the L3VNI's VRF", zl3vni->vni,
				   vid, acc_bd->vlan_zif->ifp->name);
		return NULL;
	}

	return acc_bd->vlan_zif->ifp;
}

static struct interface *zebra_l3mh_sync_bond(ifindex_t bridge_ifindex, ifindex_t port)
{
	struct interface *bond = if_lookup_by_index_per_nsid(NS_DEFAULT, port);
	const struct zebra_if *zif = bond ? bond->info : NULL;
	const struct interface *br_if = zif ? zif->brslave_info.br_if : NULL;

	return br_if && br_if->ifindex == bridge_ifindex ? bond : NULL;
}

static bool zebra_evpn_l3vni_sync_mac_user_cb(struct zebra_neigh *n, void *arg)
{
	const ifindex_t *bridge_ifindex = arg;

	return n->sync_mac_ifindex && IS_ZEBRA_NEIGH_ACTIVE(n) &&
	       n->sync_mac_bridge_ifindex == *bridge_ifindex &&
	       zebra_l3mh_sync_bond(*bridge_ifindex, n->sync_mac_ifindex);
}

static bool zebra_evpn_l3vni_sync_mac_confirmed_cb(struct zebra_neigh *n, void *arg)
{
	return n->sync_mac_confirmed && zebra_evpn_l3vni_sync_mac_user_cb(n, arg);
}

static bool zebra_evpn_l3vni_sync_mac_result_cb(struct zebra_neigh *n, void *arg)
{
	const struct zebra_dplane_ctx *ctx = arg;

	if (n->sync_mac_seq != dplane_ctx_get_seq(ctx) ||
	    n->sync_mac_ifindex != dplane_ctx_get_ifindex(ctx) ||
	    n->sync_mac_bridge_ifindex != dplane_ctx_mac_get_br_ifindex(ctx))
		return false;

	n->sync_mac_seq = 0;
	if (dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS)
		n->sync_mac_confirmed = true;
	return true;
}

void zebra_evpn_l3vni_sync_mac_result(const struct zebra_dplane_ctx *ctx)
{
	const struct ethaddr *mac = dplane_ctx_mac_get_addr(ctx);
	vlanid_t vid = dplane_ctx_mac_get_vlan(ctx);
	struct zebra_evpn_access_bd *bd;
	struct zebra_evpn *zevpn;
	struct interface *br_if;
	vni_t vni;

	if (dplane_ctx_get_op(ctx) != DPLANE_OP_MAC_INSTALL || !dplane_ctx_get_seq(ctx))
		return;

	br_if = if_lookup_by_index_per_nsid(dplane_ctx_get_ns_id(ctx),
					    dplane_ctx_mac_get_br_ifindex(ctx));
	bd = br_if ? zebra_evpn_acc_vl_find(vid, br_if) : NULL;
	if (!bd || !bd->vlan_zif || !zebra_evpn_l3vni_from_svi(bd->vlan_zif->ifp, &vni))
		return;

	zevpn = zebra_evpn_l3_neigh_sync_lookup(vni);
	if (zevpn &&
	    zebra_l3_nidx_walk(zevpn, mac, vid, zebra_evpn_l3vni_sync_mac_result_cb, (void *)ctx))
		zebra_evpn_l3vni_neigh_readvertise_mac(vni, mac, vid);
}

static bool zebra_evpn_l3vni_sync_mac_pin(struct zebra_neigh *n, const struct interface *bond,
					  const struct interface *br_if)
{
	const struct zebra_if *zif = bond ? bond->info : NULL;
	uint32_t seq;

	if (!br_if || !zif || zif->brslave_info.br_if != br_if)
		return false;
	seq = zebra_router_get_next_sequence();
	if (dplane_l3mh_mac_pin(bond, br_if, n->eth_tag, &n->emac, seq) !=
	    ZEBRA_DPLANE_REQUEST_QUEUED)
		return false;
	if (n->sync_mac_ifindex != bond->ifindex || n->sync_mac_bridge_ifindex != br_if->ifindex)
		n->sync_mac_confirmed = false;
	n->sync_mac_ifindex = bond->ifindex;
	n->sync_mac_bridge_ifindex = br_if->ifindex;
	n->sync_mac_seq = seq;
	return true;
}

struct l3mh_sync_mac_event {
	ifindex_t bridge;
	ifindex_t port;
	bool deleted;
	bool pinned_or_pending;
	struct zebra_neigh *user;
};

static bool zebra_evpn_l3vni_sync_mac_event_cb(struct zebra_neigh *n, void *arg)
{
	struct l3mh_sync_mac_event *event = arg;

	if (!IS_ZEBRA_NEIGH_ACTIVE(n) || n->sync_mac_bridge_ifindex != event->bridge ||
	    n->sync_mac_ifindex != event->port)
		return false;
	if (event->deleted) {
		n->sync_mac_confirmed = false;
		n->sync_mac_seq = 0;
	}
	event->pinned_or_pending |= n->sync_mac_confirmed || n->sync_mac_seq;
	if (!event->user)
		event->user = n;
	return false;
}

bool zebra_evpn_l3vni_sync_mac_event(vni_t vni, const struct interface *bond,
				     const struct interface *br_if, const struct ethaddr *mac,
				     vlanid_t vid, bool deleted)
{
	struct zebra_evpn *zevpn = zebra_evpn_l3_neigh_sync_lookup(vni);
	struct l3mh_sync_mac_event event = {
		.bridge = br_if->ifindex,
		.port = bond->ifindex,
		.deleted = deleted,
	};

	if (!zevpn)
		return false;
	zebra_l3_nidx_walk(zevpn, mac, vid, zebra_evpn_l3vni_sync_mac_event_cb, &event);
	if (!event.user || event.pinned_or_pending)
		return false;

	/* A delete invalidated all confirmations for this port. A dynamic
	 * learn can also give a static user a chance to recover a failed pin.
	 */
	zebra_evpn_l3vni_sync_mac_pin(event.user, bond, br_if);
	return true;
}

static bool zebra_evpn_l3vni_peer_on_bd(const struct zebra_evpn_es *es,
					const struct zebra_evpn_access_bd *bd)
{
	return bd && es && CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL) &&
	       !CHECK_FLAG(es->flags, ZEBRA_EVPNES_BYPASS) && es->zif &&
	       listnode_lookup(bd->mbr_zifs, es->zif);
}

static struct zebra_evpn_access_bd *zebra_evpn_l3vni_neigh_port_bd(struct zebra_neigh *n,
								   struct zebra_if *zif)
{
	struct zebra_evpn_access_bd *bd = NULL;
	struct interface *svi =
		zebra_evpn_l3vni_etag_svi(zl3vni_lookup(n->zevpn->vni), n->eth_tag, &bd);

	if (!svi || !if_is_operative(svi) || svi->ifindex != n->ifindex ||
	    zebra_evpn_bd_evpn_mode(bd) != ZEBRA_EVPN_BD_MODE_L3VNI_NEIGH ||
	    !listnode_lookup(bd->mbr_zifs, zif))
		return NULL;
	return bd;
}

static void zebra_evpn_l3vni_neigh_retain(struct zebra_neigh *n, struct zebra_if *zif)
{
	bool local = CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL);
	struct zebra_evpn_access_bd *acc_bd;
	bool peer;
	uint32_t flags;

	if (!local && n->l3mh_state != ZEBRA_L3MH_NEIGH_VALIDATION_PENDING)
		return;
	acc_bd = zebra_evpn_l3vni_neigh_port_bd(n, zif);
	if (!acc_bd)
		return;

	peer = zebra_evpn_l3vni_has_peer(n) && !n->l3mh_peer_rt1_lost &&
	       zebra_evpn_l3vni_peer_on_bd(zebra_evpn_es_find(&n->rem_esi), acc_bd);
	if (!local) {
		if (peer) {
			zebra_evpn_l3vni_remote_neigh_reinstall(n->zevpn->vni, n);
		} else {
			zebra_evpn_l3vni_neigh_delete_installed(n);
			zebra_evpn_l3vni_sync_mac_del(n);
			zebra_evpn_l3vni_neigh_forget(n->zevpn, n);
		}
		return;
	}
	if (peer) {
		zebra_evpn_l3vni_local_fallback_peer(n->zevpn, n);
		return;
	}
	if (!zebra_evpn_l3vni_neigh_start_down_timer(n))
		return;

	flags = CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG) ? DPLANE_NTF_ROUTER : 0;
	dplane_l3mh_neigh_add(acc_bd->vlan_zif->ifp, &n->ip, &n->emac, flags,
			      false /* create_only */);
	zebra_evpn_l3vni_sync_mac_pin(n, zif->ifp, zif->brslave_info.br_if);
}

static void zebra_evpn_l3vni_neigh_validate(struct zebra_neigh *n, struct zebra_if *zif)
{
	enum zebra_l3mh_neigh_lifecycle current = n->l3mh_state;

	if (current != ZEBRA_L3MH_NEIGH_HANDOFF_WAIT &&
	    (current != ZEBRA_L3MH_NEIGH_PEER_SYNC_PROTECTED || !zebra_evpn_l3vni_has_peer(n) ||
	     n->l3mh_peer_rt1_lost))
		return;
	if (!IS_ZEBRA_NEIGH_ACTIVE(n) || !zebra_evpn_l3vni_neigh_port_bd(n, zif))
		return;

	zebra_evpn_l3mh_neigh_record(n, ZEBRA_L3MH_NEIGH_VALIDATION_PENDING,
				     n->l3mh_expected_ifindex, &n->l3mh_expected_esi);
	zebra_evpn_l3mh_neigh_debug_transition(n, current, "port-up", n->l3mh_state,
					       ZEBRA_L3MH_NEIGH_REMOVE_NONE, zif->ifp);
	zebra_evpn_l3vni_validation_probe(n);
}

static void zebra_evpn_l3vni_neigh_port_walk(struct zebra_if *zif, bool up)
{
	struct zebra_evpn_es *es = zif->es_info.es;
	struct zebra_l3mh_port key = { .ifindex = zif->ifp->ifindex };
	struct zebra_l3mh_port *port;
	struct zebra_neigh *n;
	struct {
		vni_t vni;
		struct ipaddr ip;
	} *bindings;
	size_t count = 0;

	if (!es || !zif->brslave_info.br_if)
		return;

	key.esi = es->esi;
	port = zebra_l3mh_ports_find(&zebra_l3mh_port_table, &key);
	if (!port)
		return;

	/* Starting validation queues work without changing the port index. */
	if (up) {
		frr_each (zebra_l3mh_port_neighs, &port->neighs, n)
			zebra_evpn_l3vni_neigh_validate(n, zif);
		return;
	}

	/* Handoff can remove a binding and re-evaluate others sharing its MAC. */
	bindings = XMALLOC(MTYPE_L3MH_PORT,
			   zebra_l3mh_port_neighs_count(&port->neighs) * sizeof(*bindings));
	frr_each (zebra_l3mh_port_neighs, &port->neighs, n) {
		if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) &&
		    n->l3mh_state != ZEBRA_L3MH_NEIGH_VALIDATION_PENDING)
			continue;
		bindings[count].vni = n->zevpn->vni;
		bindings[count++].ip = n->ip;
	}
	for (size_t i = 0; i < count; i++) {
		struct zebra_evpn *zevpn = zebra_evpn_l3_neigh_sync_lookup(bindings[i].vni);

		n = zevpn ? zebra_evpn_neigh_lookup(zevpn, &bindings[i].ip) : NULL;
		if (n && n->l3mh_port && !zebra_l3mh_port_cmp(n->l3mh_port, &key))
			zebra_evpn_l3vni_neigh_retain(n, zif);
	}
	XFREE(MTYPE_L3MH_PORT, bindings);
}

void zebra_evpn_l3vni_neigh_port_down(struct zebra_if *zif)
{
	zebra_evpn_l3vni_neigh_port_walk(zif, false);
}

void zebra_evpn_l3vni_neigh_port_up(struct zebra_if *zif)
{
	zebra_evpn_l3vni_neigh_port_walk(zif, true);
}

/* ES bond carrying the static sync-MAC FDB entry for (mac, vid), or 0. zebra
 * never sees that entry as an FDB learn, so the MAC->port cache misses it.
 */
ifindex_t zebra_evpn_l3vni_sync_mac_ifindex(vni_t l3vni, const struct ethaddr *mac, vlanid_t vid,
					    const struct interface *br_if)
{
	ifindex_t bridge_ifindex;
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;

	zevpn = zebra_evpn_l3_neigh_sync_lookup(l3vni);
	if (!zevpn || !br_if)
		return 0;

	bridge_ifindex = br_if->ifindex;
	n = zebra_l3_nidx_walk(zevpn, mac, vid, zebra_evpn_l3vni_sync_mac_confirmed_cb,
			       &bridge_ifindex);
	return n ? n->sync_mac_ifindex : 0;
}

/* Release this user's pin on the bridge where it was installed. */
static void zebra_evpn_l3vni_sync_mac_del(struct zebra_neigh *n)
{
	ifindex_t bridge_ifindex = n->sync_mac_bridge_ifindex;
	ifindex_t port = n->sync_mac_ifindex;
	struct interface *bond;
	const struct zebra_if *zif;
	struct zebra_neigh *user;

	n->sync_mac_ifindex = 0;
	n->sync_mac_bridge_ifindex = 0;
	n->sync_mac_seq = 0;
	n->sync_mac_confirmed = false;
	if (!port || !bridge_ifindex || !IS_ZEBRA_NEIGH_ACTIVE(n))
		return;

	user = zebra_l3_nidx_walk(n->zevpn, &n->emac, n->eth_tag,
				  zebra_evpn_l3vni_sync_mac_user_cb, &bridge_ifindex);
	if (user && user->sync_mac_ifindex == port &&
	    (user->sync_mac_confirmed || user->sync_mac_seq))
		return;

	bond = zebra_l3mh_sync_bond(bridge_ifindex, user ? user->sync_mac_ifindex : port);
	if (!bond)
		return;
	zif = bond->info;
	if (user)
		zebra_evpn_l3vni_sync_mac_pin(user, bond, zif->brslave_info.br_if);
	else
		/* A new user queues its pin after this delete. */
		dplane_local_mac_del(bond, zif->brslave_info.br_if, n->eth_tag, &n->emac);
}

/* Remove a remote pure-L3 neighbor's kernel state: the NTF_EXT_LEARNED neighbor
 * on its ETAG SVI and its local-ES sync-MAC. Leaves the DB entry in place.
 */
static void zebra_evpn_l3vni_remote_neigh_uninstall(struct zebra_neigh *n)
{
	/* A held entry has no kernel state; the BD's owner may use that IP. */
	if (!IS_ZEBRA_NEIGH_ACTIVE(n)) {
		n->sync_mac_ifindex = 0;
		n->sync_mac_bridge_ifindex = 0;
		n->sync_mac_seq = 0;
		n->sync_mac_confirmed = false;
		return;
	}

	/* Resolve the SVI by the installed ifindex (not the ETAG's access BD,
	 * which a service VLAN move can remove) so the kernel neighbor is not
	 * orphaned.
	 */
	if (zebra_evpn_l3vni_has_peer(n))
		zebra_evpn_l3vni_neigh_delete_installed(n);
	zebra_evpn_l3vni_sync_mac_del(n);
}

static void zebra_evpn_l3mh_neigh_record_peer(struct zebra_neigh *n, ifindex_t ifindex,
					      const struct zebra_evpn_access_bd *acc_bd,
					      const char *event)
{
	enum zebra_l3mh_neigh_lifecycle current = n->l3mh_state;
	const esi_t *esi = ifindex && (!acc_bd || !acc_bd->zevpn) ? &n->rem_esi : NULL;

	zebra_evpn_l3mh_neigh_record(n, ZEBRA_L3MH_NEIGH_PEER_SYNC_PROTECTED, ifindex, esi);
	zebra_l3mh_port_update(n);
	zebra_evpn_l3mh_neigh_debug_transition(n, current, event, n->l3mh_state,
					       ZEBRA_L3MH_NEIGH_REMOVE_NONE, NULL);
}

PREDECL_HASH(l3mh_expiry_delete);
struct l3mh_expiry_delete {
	struct l3mh_expiry_delete_item item;
	struct ipaddr ip;
	ns_id_t ns_id;
	ifindex_t ifindex;
	uint32_t seq;
	vni_t vni;
	bool retried;
};

static uint32_t l3mh_expiry_delete_hash(const struct l3mh_expiry_delete *d)
{
	return jhash_2words(d->ns_id, d->ifindex, ipaddr_hash(&d->ip));
}

static int l3mh_expiry_delete_cmp(const struct l3mh_expiry_delete *a,
				  const struct l3mh_expiry_delete *b)
{
	return a->ns_id != b->ns_id || a->ifindex != b->ifindex || ipaddr_cmp(&a->ip, &b->ip);
}

DECLARE_HASH(l3mh_expiry_delete, struct l3mh_expiry_delete, item, l3mh_expiry_delete_cmp,
	     l3mh_expiry_delete_hash);
DEFINE_MTYPE_STATIC(ZEBRA, L3MH_EXPIRY_DELETE, "L3MH expiry delete");
static struct l3mh_expiry_delete_head l3mh_expiry_deletes = INIT_HASH(l3mh_expiry_deletes);

void zebra_evpn_l3vni_neigh_terminate(void)
{
	struct l3mh_expiry_delete *pending;

	while ((pending = l3mh_expiry_delete_pop(&l3mh_expiry_deletes)))
		XFREE(MTYPE_L3MH_EXPIRY_DELETE, pending);
	l3mh_expiry_delete_fini(&l3mh_expiry_deletes);
}

static bool zebra_evpn_l3vni_expiry_pending(ns_id_t ns_id, ifindex_t ifindex,
					    const struct ipaddr *ip)
{
	struct l3mh_expiry_delete key = { .ns_id = ns_id, .ifindex = ifindex, .ip = *ip };
	struct l3mh_expiry_delete *expected = l3mh_expiry_delete_find(&l3mh_expiry_deletes, &key);

	return expected != NULL;
}

static void zebra_evpn_l3vni_expiry_delete_slot(const struct interface *ifp,
						const struct ipaddr *ip, vni_t vni)
{
	struct l3mh_expiry_delete key, *expected;
	uint32_t seq;

	if (!ifp)
		return;
	key = (struct l3mh_expiry_delete){ .ns_id = zebra_ns_lookup(ifp->vrf->vrf_id)->ns_id,
					   .ifindex = ifp->ifindex,
					   .ip = *ip,
					   .vni = vni };
	seq = zebra_router_get_next_sequence();
	if (dplane_l3mh_expiry_delete(ifp, ip, vni, seq) != ZEBRA_DPLANE_REQUEST_QUEUED)
		return;
	expected = l3mh_expiry_delete_find(&l3mh_expiry_deletes, &key);
	if (!expected) {
		expected = XCALLOC(MTYPE_L3MH_EXPIRY_DELETE, sizeof(*expected));
		*expected = key;
		l3mh_expiry_delete_add(&l3mh_expiry_deletes, expected);
	}
	expected->seq = seq;
	expected->retried = false;
}

static void zebra_evpn_l3vni_expiry_delete(struct zebra_neigh *n)
{
	struct interface *ifp = if_lookup_by_index_per_nsid(NS_DEFAULT, n->ifindex);

	zebra_evpn_l3vni_expiry_delete_slot(ifp, &n->ip, n->zevpn->vni);
}

static bool zebra_evpn_l3vni_expiry_retry(struct l3mh_expiry_delete *expected, vni_t vni)
{
	struct interface *ifp = if_lookup_by_index_per_nsid(expected->ns_id, expected->ifindex);
	vni_t current_vni;
	uint32_t seq;

	if (expected->retried || !zebra_evpn_l3vni_from_svi(ifp, &current_vni) ||
	    current_vni != vni)
		return false;
	seq = zebra_router_get_next_sequence();
	if (dplane_l3mh_expiry_delete(ifp, &expected->ip, vni, seq) != ZEBRA_DPLANE_REQUEST_QUEUED)
		return false;
	expected->seq = seq;
	expected->retried = true;
	return true;
}

static void zebra_evpn_l3vni_expiry_result(const struct zebra_dplane_ctx *ctx)
{
	struct l3mh_expiry_delete key = { .ns_id = dplane_ctx_get_ns_id(ctx),
					  .ifindex = dplane_ctx_get_ifindex(ctx),
					  .ip = *dplane_ctx_neigh_get_ipaddr(ctx) };
	struct l3mh_expiry_delete *expected = l3mh_expiry_delete_find(&l3mh_expiry_deletes, &key);
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;
	vni_t vni = dplane_ctx_neigh_get_vni(ctx);
	bool replacement;

	if (!expected || expected->seq != dplane_ctx_get_seq(ctx))
		return;
	zevpn = zebra_evpn_l3_neigh_sync_lookup(vni);
	n = zevpn ? zebra_evpn_neigh_lookup(zevpn, &key.ip) : NULL;
	replacement = n && n->ifindex == key.ifindex;
	if (!replacement && dplane_ctx_get_status(ctx) != ZEBRA_DPLANE_REQUEST_SUCCESS) {
		if (zebra_evpn_l3vni_expiry_retry(expected, vni))
			return;
		zlog_warn("L3MH expiry cleanup could not delete %pIA on interface %u", &key.ip,
			  key.ifindex);
	}
	l3mh_expiry_delete_del(&l3mh_expiry_deletes, expected);
	XFREE(MTYPE_L3MH_EXPIRY_DELETE, expected);
	if (!replacement)
		return;
	if (n->l3mh_state == ZEBRA_L3MH_NEIGH_LOCAL_DYNAMIC || n->l3mh_validation_learned)
		zebra_evpn_l3vni_neigh_check_queue(n, key.ns_id, ZEBRA_NEIGH_STATE_FAILED, true,
						   ZEBRA_L3MH_CHECK_REPROBE);
	else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) && n->l3mh_peer_rt1_lost)
		zebra_evpn_l3vni_peer_loss_probe(n);
	zebra_evpn_l3vni_validation_probe(n);
}

static bool zebra_evpn_l3vni_neigh_probe_submit(struct zebra_neigh *n, const struct interface *ifp,
						bool existing)
{
	enum zebra_dplane_result result;
	uint32_t seq = zebra_router_get_next_sequence();
	vni_t vni = n->zevpn->vni;

	if (!zebra_evpn_l3mh_probe_begin(n, seq))
		return false;

	if (existing)
		result = dplane_neigh_probe_existing(ifp, &n->ip, vni, seq);
	else
		result = dplane_neigh_probe(ifp, &n->ip, &n->emac, vni, seq);
	if (result == ZEBRA_DPLANE_REQUEST_QUEUED)
		return true;
	zebra_evpn_l3mh_probe_complete(n, seq, false);
	return false;
}

bool zebra_evpn_l3vni_neigh_start_probe(struct zebra_neigh *n, const struct interface *ifp)
{
	ns_id_t ns_id = zebra_ns_lookup(ifp->vrf->vrf_id)->ns_id;

	if (n->mac || !IS_ZEBRA_NEIGH_ACTIVE(n) || n->ifindex != ifp->ifindex ||
	    is_zero_mac(&n->emac) || zebra_evpn_l3mh_probe_current(n) ||
	    zebra_evpn_l3vni_expiry_pending(ns_id, ifp->ifindex, &n->ip))
		return false;

	return zebra_evpn_l3vni_neigh_probe_submit(n, ifp, true);
}

static void zebra_evpn_l3vni_validation_probe(struct zebra_neigh *n)
{
	struct interface *svi_ifp;

	if (n->l3mh_state != ZEBRA_L3MH_NEIGH_VALIDATION_PENDING || n->l3mh_validation_learned ||
	    n->l3mh_probe_seq || zebra_evpn_l3mh_probe_current(n) || n->l3mh_repair_seq ||
	    (n->l3mh_check_seq && n->l3mh_check_repair))
		return;
	svi_ifp = if_lookup_by_index_per_nsid(NS_DEFAULT, n->ifindex);
	if (svi_ifp && if_is_operative(svi_ifp))
		zebra_evpn_l3vni_neigh_start_probe(n, svi_ifp);
}

static void zebra_evpn_l3vni_probe_start_failed(struct zebra_neigh *n)
{
	zlog_warn("L3MH could not start a probe for %pIA on interface %u", &n->ip, n->ifindex);
	if (zebra_evpn_l3vni_has_peer(n) && !n->l3mh_peer_rt1_lost) {
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
			zebra_evpn_l3vni_local_fallback_peer(n->zevpn, n);
		else
			zebra_evpn_l3vni_remote_neigh_reinstall(n->zevpn->vni, n);
	} else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
		zebra_evpn_l3vni_neigh_del_one(n->zevpn, n);
	} else {
		zebra_evpn_l3vni_sync_mac_del(n);
		zebra_evpn_l3vni_neigh_forget(n->zevpn, n);
	}
}

static void zebra_evpn_l3vni_repair_result(const struct zebra_dplane_ctx *ctx,
					   struct zebra_neigh *n)
{
	const struct ipaddr *ip = dplane_ctx_neigh_get_ipaddr(ctx);
	ifindex_t ifindex = dplane_ctx_get_ifindex(ctx);
	ns_id_t ns_id = dplane_ctx_get_ns_id(ctx);
	struct interface *ifp = if_lookup_by_index_per_nsid(ns_id, ifindex);
	vni_t vni = dplane_ctx_neigh_get_vni(ctx);
	vni_t current_vni;
	uint16_t state;
	bool router;

	if (n && n->l3mh_repair_seq == dplane_ctx_get_seq(ctx))
		n->l3mh_repair_seq = 0;
	if (dplane_ctx_get_status(ctx) != ZEBRA_DPLANE_REQUEST_SUCCESS) {
		if (dplane_ctx_get_errno(ctx) != ENOENT && dplane_ctx_get_errno(ctx) != ESRCH)
			zlog_warn("L3MH could not repair neighbor %pIA on interface %u", ip,
				  ifindex);
		goto validate;
	}
	if (!zebra_evpn_l3vni_from_svi(ifp, &current_vni) || current_vni != vni)
		goto validate;
	if (!n || n->ifindex != ifindex || !IS_ZEBRA_NEIGH_ACTIVE(n)) {
		if (!zebra_evpn_l3vni_expiry_pending(ns_id, ifindex, ip))
			zebra_evpn_l3vni_expiry_delete_slot(ifp, ip, vni);
		goto validate;
	}

	/* The write can have executed after the binding changed. Reconcile
	 * the kernel with the current binding before accepting its result.
	 */
	if (n->l3mh_validation_learned || n->l3mh_state == ZEBRA_L3MH_NEIGH_LOCAL_DYNAMIC ||
	    (n->l3mh_state == ZEBRA_L3MH_NEIGH_NOT_MANAGED &&
	     CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)))
		state = DPLANE_NUD_STALE;
	else if (zebra_evpn_l3mh_probe_current(n))
		state = DPLANE_NUD_PROBE;
	else if (n->l3mh_state == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT ||
		 (n->l3mh_state == ZEBRA_L3MH_NEIGH_PEER_SYNC_PROTECTED &&
		  !n->l3mh_peer_rt1_lost && zebra_evpn_l3vni_has_peer(n)))
		state = DPLANE_NUD_PERMANENT;
	else if (n->l3mh_state == ZEBRA_L3MH_NEIGH_PEER_SYNC_PROTECTED && n->l3mh_peer_rt1_lost) {
		zebra_evpn_l3vni_peer_loss_probe(n);
		return;
	} else
		goto validate;

	router = CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
	if (state != dplane_ctx_neigh_get_state(ctx) ||
	    router != !!CHECK_FLAG(dplane_ctx_neigh_get_flags(ctx), DPLANE_NTF_ROUTER) ||
	    memcmp(&n->emac, dplane_ctx_neigh_get_mac(ctx), sizeof(n->emac)))
		zebra_evpn_l3vni_neigh_repair(n, ifp, state);

validate:
	if (n)
		zebra_evpn_l3vni_validation_probe(n);
}

/* Update a present neighbor in place. Only an absent slot permits a
 * create-only probe. A late result can belong to an older binding.
 */
bool zebra_evpn_l3vni_neigh_probe_result(const struct zebra_dplane_ctx *ctx)
{
	uint32_t seq = dplane_ctx_get_seq(ctx);
	vni_t vni = dplane_ctx_neigh_get_vni(ctx);
	uint32_t flags = dplane_ctx_neigh_get_update_flags(ctx);
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;
	struct interface *ifp;
	bool success = dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS;
	bool existing = CHECK_FLAG(flags, DPLANE_NEIGH_EXISTING_ONLY);
	bool advance, unbacked, validating, canceled, current, occupied, same_if;

	if (!seq || !vni)
		return false;
	if (CHECK_FLAG(flags, DPLANE_NEIGH_L3MH_EXPIRY)) {
		zebra_evpn_l3vni_expiry_result(ctx);
		return true;
	}
	zevpn = zebra_evpn_l3_neigh_sync_lookup(vni);
	n = zevpn ? zebra_evpn_neigh_lookup(zevpn, dplane_ctx_neigh_get_ipaddr(ctx)) : NULL;
	if (CHECK_FLAG(flags, DPLANE_NEIGH_L3MH_REPAIR)) {
		zebra_evpn_l3vni_repair_result(ctx, n);
		return true;
	}
	if (!n)
		return true;

	same_if = n->ifindex == dplane_ctx_get_ifindex(ctx);
	canceled = n->l3mh_probe_seq == seq && !zebra_evpn_l3mh_probe_current(n);
	validating = n->l3mh_state == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING;
	current = same_if && n->l3mh_probe_seq == seq && zebra_evpn_l3mh_probe_current(n);
	unbacked = current && CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) &&
		   (!zebra_evpn_l3vni_has_peer(n) || n->l3mh_peer_rt1_lost);
	occupied = !existing && !success && dplane_ctx_get_errno(ctx) == EEXIST;
	advance = zebra_evpn_l3mh_probe_complete(n, seq,
						 same_if && (success || (validating && occupied)));
	if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
		zlog_debug("L3MH probe result %s VNI %u IP %pIA seq %u status %u current %u",
			   dplane_op2str(dplane_ctx_get_op(ctx)), vni, &n->ip, seq,
			   dplane_ctx_get_status(ctx), advance);
	if (advance) {
		if (n->l3mh_validation_loss_pending) {
			n->l3mh_validation_loss_pending = false;
			zebra_evpn_l3vni_neigh_check_queue(n, dplane_ctx_get_ns_id(ctx),
							   n->l3mh_check_state,
							   n->l3mh_check_deleted,
							   ZEBRA_L3MH_CHECK_LOSS);
		}
		return true;
	}
	ifp = if_lookup_by_index_per_nsid(dplane_ctx_get_ns_id(ctx), dplane_ctx_get_ifindex(ctx));
	if (current && !success && !occupied) {
		/* A present slot without a usable MAC cannot start an in-place probe. */
		if (existing && dplane_ctx_get_errno(ctx) == EINVAL && validating &&
		    CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) &&
		    !n->l3mh_validation_repair_attempted && ifp && if_is_operative(ifp) &&
		    zebra_evpn_l3vni_neigh_check_queue(n, dplane_ctx_get_ns_id(ctx), 0, false,
						       ZEBRA_L3MH_CHECK_REPAIR)) {
			n->l3mh_validation_repair_attempted = true;
			n->l3mh_validation_loss_pending = false;
			return true;
		}
		if (existing && dplane_ctx_get_errno(ctx) == ENOENT) {
			if (ifp && if_is_operative(ifp) &&
			    zebra_evpn_l3vni_neigh_probe_submit(n, ifp, false))
				return true;
		} else if (existing && (!zebra_evpn_l3vni_has_peer(n) || n->l3mh_peer_rt1_lost)) {
			/* A rejected update can leave the old permanent entry installed. */
			zebra_evpn_l3vni_expiry_delete(n);
		}
		zebra_evpn_l3vni_probe_start_failed(n);
		return true;
	}
	if (unbacked) {
		zebra_evpn_l3vni_sync_mac_del(n);
		zebra_evpn_l3vni_neigh_forget(zevpn, n);
		return true;
	}

	/* An old in-place update may have changed a replacement already installed
	 * by a newer generation. Restore static state only on its current SVI.
	 */
	if (existing && success && same_if && !zebra_evpn_l3mh_probe_current(n) &&
	    (n->l3mh_state == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT ||
	     (n->l3mh_state == ZEBRA_L3MH_NEIGH_PEER_SYNC_PROTECTED && !n->l3mh_peer_rt1_lost &&
	      zebra_evpn_l3vni_has_peer(n))))
		zebra_evpn_l3vni_neigh_repair(n, ifp, DPLANE_NUD_PERMANENT);
	if (canceled) {
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) && n->l3mh_peer_rt1_lost)
			zebra_evpn_l3vni_peer_loss_probe(n);
		zebra_evpn_l3vni_validation_probe(n);
	}
	return true;
}

/* Re-program a held remote pure-L3 neighbor if its ETAG's BD can host it;
 * otherwise keep holding it until the BD/SVI returns.
 */
static void zebra_evpn_l3vni_remote_neigh_reinstall(vni_t l3vni, struct zebra_neigh *n)
{
	struct zebra_evpn_access_bd *acc_bd = NULL;
	struct interface *svi_ifp, *bond_ifp = NULL, *br_if;
	struct zebra_evpn_es *es;
	ifindex_t expected_ifindex = 0;
	uint32_t flags = DPLANE_NTF_EXT_LEARNED;

	if (!zebra_evpn_l3vni_has_peer(n))
		return;
	if (n->l3mh_peer_rt1_lost) {
		zebra_evpn_l3vni_peer_loss_probe(n);
		return;
	}

	svi_ifp = zebra_evpn_l3vni_etag_svi(zl3vni_lookup(l3vni), n->eth_tag, &acc_bd);
	es = zebra_evpn_es_find(&n->rem_esi);
	if (es && CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL) && es->zif && es->zif->ifp)
		bond_ifp = es->zif->ifp;
	if (bond_ifp)
		expected_ifindex = bond_ifp->ifindex;
	zebra_evpn_l3mh_neigh_record_peer(n, expected_ifindex, acc_bd, "peer-sync-reinstall");
	if (!svi_ifp || !if_is_operative(svi_ifp) ||
	    zebra_evpn_bd_evpn_mode(acc_bd) != ZEBRA_EVPN_BD_MODE_L3VNI_NEIGH) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
			zlog_debug("remote L3VNI-neigh hold ip %pIA mac %pEA L3-VNI %u ETAG %u",
				   &n->ip, &n->emac, l3vni, n->eth_tag);
		return;
	}

	if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
		zlog_debug("remote L3VNI-neigh re-install ip %pIA mac %pEA L3-VNI %u ETAG %u",
			   &n->ip, &n->emac, l3vni, n->eth_tag);

	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG))
		flags |= DPLANE_NTF_ROUTER;
	n->ifindex = svi_ifp->ifindex;
	ZEBRA_NEIGH_SET_ACTIVE(n);
	zebra_evpn_l3mh_probe_cancel(n);
	dplane_l3mh_neigh_add(svi_ifp, &n->ip, &n->emac, flags, false /* create_only */);

	/* The kernel only accepts the sync-MAC while the bond is in the BD. */
	br_if = acc_bd->bridge_zif ? acc_bd->bridge_zif->ifp : NULL;
	if (n->sync_mac_ifindex != expected_ifindex ||
	    (br_if && n->sync_mac_bridge_ifindex != br_if->ifindex))
		zebra_evpn_l3vni_sync_mac_del(n);
	if (bond_ifp && bond_ifp->info && listnode_lookup(acc_bd->mbr_zifs, bond_ifp->info))
		zebra_evpn_l3vni_sync_mac_pin(n, bond_ifp, br_if);
}

/* Re-install the held remote pure-L3 neighbors of one access BD (ETAG). */
void zebra_evpn_l3vni_remote_neigh_reinstall_bd(vni_t l3vni, vlanid_t vid)
{
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;

	zevpn = zebra_evpn_l3_neigh_sync_lookup(l3vni);
	if (!zevpn)
		return;

	frr_each (zebra_neigh_db, zevpn->neigh_table, n) {
		if (n->mac || n->eth_tag != vid || !CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE))
			continue;
		zebra_evpn_l3vni_remote_neigh_reinstall(l3vni, n);
	}
}

/* SVI finished a VRF move. Flush the old VRF's L3VNI neighbors for this
 * ifindex (locals withdrawn, remotes uninstalled and held) so a leftover
 * cannot stay installed on an SVI that is no longer in that L3VNI's VRF.
 * Then re-install held remotes and replay locals for the new VRF's L3VNI.
 * Uses old_vrf_id because zebra_evpn_l3vni_from_svi() looks at the current
 * VRF. Called after if_update so a kernel DELNEIGH from the move cannot
 * reinstall into the old VRF.
 */
void zebra_evpn_l3vni_svi_vrf_change(struct interface *ifp, vrf_id_t old_vrf_id)
{
	struct zebra_l3vni *zl3vni;
	struct zebra_evpn *zevpn;
	struct zebra_neigh *n;
	struct zebra_if *zif;
	vlanid_t vid;
	vni_t vni;

	if (!ifp || !ifp->info || !IS_ZEBRA_IF_VLAN(ifp))
		return;

	zl3vni = zl3vni_from_vrf(old_vrf_id);
	if (zl3vni) {
		zevpn = zebra_evpn_l3_neigh_sync_lookup(zl3vni->vni);
		if (zevpn) {
			struct zebra_neigh **fallbacks = NULL;
			unsigned int i;

			/* Keep the singleton alive through the walk and deferred fallbacks. */
			zevpn->l3_sync_holders++;

			frr_each_safe (zebra_neigh_db, zevpn->neigh_table, n) {
				ifindex_t bond_ifindex;

				if (n->mac || n->ifindex != ifp->ifindex)
					continue;

				if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) &&
				    CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE) &&
				    !n->l3mh_peer_rt1_lost) {
					darr_push(fallbacks, n);
				} else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
					zebra_evpn_l3vni_neigh_del_one(zevpn, n);
				} else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)) {
					if (!zebra_evpn_l3vni_has_peer(n)) {
						zebra_evpn_l3vni_remote_neigh_teardown(
							zevpn, n,
							ZEBRA_L3MH_NEIGH_REMOVE_CONFIG_CHANGE);
						continue;
					}

					bond_ifindex = n->sync_mac_ifindex;
					zebra_evpn_l3vni_remote_neigh_uninstall(n);
					n->ifindex = 0;
					n->sync_mac_ifindex = bond_ifindex;
					ZEBRA_NEIGH_SET_INACTIVE(n);
					zebra_l3mh_port_unlink(n);
				}
			}

			/* Fallback replaces an entry and may resize the neighbor hash. */
			darr_foreach_i (fallbacks, i)
				zebra_evpn_l3vni_local_fallback_peer(zevpn, fallbacks[i]);
			darr_free(fallbacks);
			zebra_evpn_l3_neigh_sync_unref(zevpn);
		}
	}

	zif = ifp->info;
	vid = zif->l2info.vl.vid;

	if (zebra_evpn_l3vni_from_svi(ifp, &vni))
		zebra_evpn_l3vni_remote_neigh_reinstall_bd(vni, vid);

	zebra_neigh_l3_replay_ifp(ifp);
}

/* An SVI just gained a connected address. Re-program held remotes for its
 * ETAG: a peer RT-2 can arrive before the anycast-GW subnet is moved onto
 * this SVI (ETAG/PVID mobility), and the kernel then drops the neigh add.
 */
void zebra_evpn_l3vni_svi_addr_add(struct interface *ifp)
{
	struct zebra_if *zif;
	vlanid_t vid;
	vni_t vni;

	if (!ifp || !ifp->info || !IS_ZEBRA_IF_VLAN(ifp))
		return;

	zif = ifp->info;
	vid = zif->l2info.vl.vid;

	if (zebra_evpn_l3vni_from_svi(ifp, &vni))
		zebra_evpn_l3vni_remote_neigh_reinstall_bd(vni, vid);
}

/* Fully tear down a remote pure-L3 neighbor: kernel state, DB entry, and the
 * singleton hold it took when installed.
 */
static void zebra_evpn_l3vni_remote_neigh_teardown(struct zebra_evpn *zevpn, struct zebra_neigh *n,
						   enum zebra_l3mh_neigh_removal_reason reason)
{
	enum zebra_l3mh_neigh_lifecycle current = n->l3mh_state;

	if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
		zlog_debug("remote L3VNI-neigh del ip %pIA mac %pEA L3-VNI %u", &n->ip, &n->emac,
			   zevpn->vni);

	zebra_evpn_l3mh_neigh_record(n, ZEBRA_L3MH_NEIGH_NOT_MANAGED, 0, NULL);
	zebra_evpn_l3mh_neigh_debug_transition(n, current, "peer-sync-withdraw",
					       ZEBRA_L3MH_NEIGH_NOT_MANAGED, reason, NULL);
	zebra_evpn_l3vni_remote_neigh_uninstall(n);
	zebra_evpn_l3vni_neigh_forget(zevpn, n);
}

/*
 * Install a pure-L3 (no-L2VNI) synced neighbor received as an ESI-matched
 * label[0]=0 RT-2. There is no L2VNI/zebra_mac: the host MAC lives only on the
 * zebra_neigh (n->mac stays NULL) and the kernel neighbor is programmed
 * NTF_EXT_LEARNED on the ETAG-selected access SVI (no bridge FDB for it). When
 * the RT-2's ESI is a local ES on a no-L2VNI BD, the host MAC is also pinned
 * into the bridge FDB against that ES bond so routed delivery reaches the exact
 * port instead of flooding the VLAN.
 *
 * A locally-learned neighbor for the same host is authoritative (all-active
 * L3MH can see both), so the redundant remote copy is ignored when one exists.
 */
void zebra_evpn_l3vni_remote_neigh_add(vni_t vni, const struct ipaddr *ip,
				       const struct ethaddr *macaddr, vlanid_t eth_tag,
				       uint32_t seq, const esi_t *esi, const struct ipaddr *origin,
				       uint8_t macip_flags)
{
	struct zebra_evpn *zevpn;
	struct zebra_evpn_access_bd *acc_bd = NULL;
	struct interface *svi_ifp, *bond_ifp = NULL, *br_if;
	struct zebra_neigh *n;
	struct zebra_evpn_es *es;
	struct zebra_vrf *zvrf;
	struct zebra_l3vni *zl3vni;
	struct ethaddr old_mac = {};
	vlanid_t old_vid = 0;
	ifindex_t desired_mac_ifindex;
	uint32_t flags;
	bool install;
	bool is_router = CHECK_FLAG(macip_flags, ZEBRA_MACIP_TYPE_ROUTER_FLAG);

	/* Honor the RX gate: ignore a queued or late ADD once the operator has
	 * disabled l3vni-neigh (DEL is still processed for cleanup).
	 */
	zvrf = zebra_vrf_get_evpn();
	if (!zvrf || !zvrf->advertise_l3vni_neigh)
		return;

	/* A queued ADD can outlive the L3VNI it was sent for. */
	zl3vni = zl3vni_lookup(vni);
	if (!zl3vni)
		return;

	/* With no usable SVI for the ETAG yet, hold the entry like an
	 * L2VNI-owned BD; linking the SVI re-installs it.
	 */
	svi_ifp = zebra_evpn_l3vni_etag_svi(zl3vni, eth_tag, &acc_bd);
	br_if = acc_bd && acc_bd->bridge_zif ? acc_bd->bridge_zif->ifp : NULL;

	/* Desired local-ES sync-MAC pin (0 = none): only for a local ES on a
	 * no-L2VNI BD. Computed from the incoming ESI so an ESI change is
	 * reconciled below even when MAC/ETAG are unchanged.
	 */
	es = zebra_evpn_es_find(esi);
	if (es && CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL) && es->zif && es->zif->ifp)
		bond_ifp = es->zif->ifp;
	desired_mac_ifindex = bond_ifp ? bond_ifp->ifindex : 0;
	install = svi_ifp && zebra_evpn_bd_evpn_mode(acc_bd) == ZEBRA_EVPN_BD_MODE_L3VNI_NEIGH;

	zevpn = zebra_evpn_l3_neigh_sync_ref(vni);

	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (n && CHECK_FLAG(macip_flags, ZEBRA_MACIP_TYPE_L3_NEIGH_RESTORE)) {
		/* Restore the old key only if it has not been replaced. Cache the
		 * path for active local bindings and probes. Retained bindings
		 * waiting for handoff use the normal peer install path.
		 */
		if (n->mac || n->eth_tag != eth_tag || memcmp(&n->emac, macaddr, ETH_ALEN) ||
		    (zebra_evpn_l3vni_has_peer(n) && !n->l3mh_peer_rt1_lost))
			goto restore_done;
		if ((CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) &&
		     n->l3mh_state != ZEBRA_L3MH_NEIGH_HANDOFF_WAIT) ||
		    zebra_evpn_l3mh_probe_current(n)) {
			if (install && zebra_evpn_l3vni_peer_on_bd(es, acc_bd)) {
				if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
					zebra_evpn_l3vni_peer_copy_save(n, seq, esi, origin,
									is_router);
				else {
					zebra_evpn_l3vni_peer_meta_set(n, seq, esi, origin,
								       is_router);
					COND_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG, is_router);
				}
			}
			goto restore_done;
		}
	}
	if (n && CHECK_FLAG(macip_flags, ZEBRA_MACIP_TYPE_L3_NEIGH_FALLBACK)) {
		if (n->l3mh_peer_rt1_lost && n->eth_tag == eth_tag &&
		    !memcmp(&n->emac, macaddr, ETH_ALEN) && install &&
		    zebra_evpn_l3vni_peer_on_bd(es, acc_bd)) {
			if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
				zebra_evpn_l3vni_peer_copy_save(n, seq, esi, origin, is_router);
			else {
				zebra_evpn_l3vni_peer_meta_set(n, seq, esi, origin, is_router);
				COND_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG, is_router);
			}
		}
		zebra_evpn_l3_neigh_sync_unref(zevpn);
		return;
	}
	if (CHECK_FLAG(macip_flags, ZEBRA_MACIP_TYPE_L3_NEIGH_REFRESH)) {
		/* A surviving path for an old key cannot replace a newer binding. */
		if (!n || n->mac || n->eth_tag != eth_tag || memcmp(&n->emac, macaddr, ETH_ALEN)) {
			zebra_evpn_l3_neigh_sync_unref(zevpn);
			return;
		}
		/* Withdrawal of the old path can refresh the cached fallback
		 * while a probe is running. Keep that probe in flight.
		 */
		if (((!n->l3mh_probe_seq && !zebra_evpn_l3mh_probe_current(n)) ||
		     (!n->l3mh_peer_rt1_lost && ipaddr_is_same(&n->l3mh_peer_origin, origin))) &&
		    CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) &&
		    !memcmp(&n->rem_esi, esi, sizeof(*esi)) &&
		    !!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG) == is_router) {
			zebra_evpn_l3vni_peer_meta_set(n, seq, esi, origin, is_router);
			zebra_evpn_l3_neigh_sync_unref(zevpn);
			return;
		}
	}
	if (n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) &&
	    n->l3mh_state == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING && n->eth_tag == eth_tag &&
	    !memcmp(&n->emac, macaddr, ETH_ALEN) && install &&
	    zebra_evpn_l3vni_peer_on_bd(es, acc_bd)) {
		zebra_evpn_l3vni_peer_meta_set(n, seq, esi, origin, is_router);
		COND_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG, is_router);
		zebra_evpn_l3_neigh_sync_unref(zevpn);
		return;
	}
	if (n && CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
		bool same_key = n->eth_tag == eth_tag && !memcmp(&n->emac, macaddr, ETH_ALEN);
		bool usable_peer = install && if_is_operative(svi_ifp) &&
				   zebra_evpn_l3vni_peer_on_bd(es, acc_bd);
		bool keep_local = n->l3mh_state == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING;

		if (same_key && usable_peer && n->l3mh_state != ZEBRA_L3MH_NEIGH_HANDOFF_WAIT &&
		    !keep_local) {
			uint16_t state = zebra_neigh_mac_state(NS_DEFAULT, n->ifindex, &n->ip,
							       &n->emac);

			keep_local = CHECK_FLAG(state, ZEBRA_NEIGH_STATE_DELAY |
							       ZEBRA_NEIGH_STATE_PROBE) ||
				     ((state || n->l3mh_state == ZEBRA_L3MH_NEIGH_LOCAL_DYNAMIC) &&
				      zebra_evpn_l3vni_neigh_es(&n->emac, svi_ifp));
		}

		/* An eligible peer can back IP1 if the local adjacency is missing
		 * and no local validation or aging probe is in progress.
		 */
		if (same_key && (!usable_peer || keep_local)) {
			zebra_evpn_l3vni_peer_copy_save(n, seq, esi, origin, is_router);
			zebra_evpn_l3mh_neigh_debug_transition(n, n->l3mh_state, "peer-sync-add",
							       n->l3mh_state,
							       ZEBRA_L3MH_NEIGH_REMOVE_NONE, NULL);
			zebra_evpn_l3_neigh_sync_unref(zevpn);
			return;
		}
		/* A peer takeover or mobility supersedes the local route. */
		if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
			zlog_debug("local L3VNI-neigh ip %pIA mac %pEA ETAG %u superseded by peer mac %pEA ETAG %u",
				   ip, &n->emac, n->eth_tag, macaddr, eth_tag);
		zebra_evpn_neigh_send_del_to_client_l3(vni, &n->ip, &n->emac, n->eth_tag);
		zebra_l3mh_port_unlink(n);
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL);
		zebra_evpn_l3vni_peer_copy_clear(n);
	}

	if (!n) {
		/* Keep the hold taken above as this neighbor's reference. */
		n = zebra_evpn_neigh_add(zevpn, ip, macaddr, NULL, ZEBRA_NEIGH_REMOTE);
	} else {
		bool mac_chg = !!memcmp(&n->emac, macaddr, ETH_ALEN);
		bool etag_chg = n->eth_tag != eth_tag;

		old_mac = n->emac;
		old_vid = n->eth_tag;

		/* Existing remote entry: drop the transient hold. */
		zebra_evpn_l3_neigh_sync_unref(zevpn);

		/* An ETAG change moves the kernel neighbor to another SVI. Delete
		 * the old kernel neighbor by its installed SVI ifindex, not by
		 * re-resolving the ETAG's access BD: a service VLAN move can
		 * remove the old BD, which would orphan the neighbor.
		 */
		if (etag_chg && IS_ZEBRA_NEIGH_ACTIVE(n))
			zebra_evpn_l3vni_neigh_delete_installed(n);

		/* Remove the old sync-MAC when its pin, MAC, or ETAG changed;
		 * its removal keys off the pre-update emac/eth_tag, so do it
		 * before those are overwritten.
		 */
		if (n->sync_mac_ifindex &&
		    (n->sync_mac_ifindex != desired_mac_ifindex || mac_chg || etag_chg ||
		     (br_if && n->sync_mac_bridge_ifindex != br_if->ifindex)))
			zebra_evpn_l3vni_sync_mac_del(n);

		memcpy(&n->emac, macaddr, ETH_ALEN);
	}

	UNSET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL);
	SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
	if (is_router)
		SET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
	else
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
	n->eth_tag = eth_tag;
	zebra_evpn_l3vni_peer_meta_set(n, seq, esi, origin, is_router);
	zebra_evpn_l3vni_nidx_move(zevpn, n, &old_mac, old_vid);
	zebra_evpn_l3mh_neigh_record_peer(n, desired_mac_ifindex, acc_bd, "peer-sync-add");

	/* Hold, as reinstall does, while the BD is owned elsewhere (L2VNI) or
	 * has no usable SVI.
	 */
	if (!install) {
		zebra_evpn_l3vni_remote_neigh_uninstall(n);
		n->ifindex = 0;
		n->sync_mac_ifindex = desired_mac_ifindex;
		ZEBRA_NEIGH_SET_INACTIVE(n);
		if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
			zlog_debug("remote L3VNI-neigh hold ip %pIA mac %pEA L3-VNI %u ETAG %u",
				   ip, macaddr, vni, eth_tag);
		return;
	}

	n->ifindex = svi_ifp->ifindex;

	/* A held entry's sync-MAC was never programmed. */
	if (!IS_ZEBRA_NEIGH_ACTIVE(n))
		n->sync_mac_ifindex = 0;

	flags = DPLANE_NTF_EXT_LEARNED;
	if (is_router)
		flags |= DPLANE_NTF_ROUTER;
	ZEBRA_NEIGH_SET_ACTIVE(n);
	zebra_evpn_l3mh_probe_cancel(n);
	dplane_l3mh_neigh_add(svi_ifp, &n->ip, &n->emac, flags, false /* create_only */);

	if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
		zlog_debug("remote L3VNI-neigh add ip %pIA mac %pEA L3-VNI %u ETAG %u", ip,
			   macaddr, vni, eth_tag);

	/* (Re)install the local-ES sync-MAC against the ES bond (bridge master)
	 * so routed delivery hits the exact port instead of flooding the VLAN.
	 */
	if (n->sync_mac_ifindex != desired_mac_ifindex ||
	    (!n->sync_mac_confirmed && !n->sync_mac_seq))
		zebra_evpn_l3vni_sync_mac_pin(n, bond_ifp, br_if);
	return;

restore_done:
	zebra_evpn_l3_neigh_sync_unref(zevpn);
}

static bool zebra_evpn_l3vni_peer_loss_probe(struct zebra_neigh *n)
{
	struct zebra_evpn_access_bd *acc_bd = NULL;
	struct zebra_evpn_es *es = zebra_evpn_es_find(&n->rem_esi);
	struct interface *svi_ifp =
		zebra_evpn_l3vni_etag_svi(zl3vni_lookup(n->zevpn->vni), n->eth_tag, &acc_bd);

	return es && CHECK_FLAG(es->flags, ZEBRA_EVPNES_LOCAL) && es->zif && svi_ifp &&
	       if_is_operative(svi_ifp) &&
	       zebra_evpn_bd_evpn_mode(acc_bd) == ZEBRA_EVPN_BD_MODE_L3VNI_NEIGH &&
	       listnode_lookup(acc_bd->mbr_zifs, es->zif) &&
	       zebra_evpn_l3vni_neigh_start_probe(n, svi_ifp);
}

/* Withdraw a remote pure-L3 synced neighbor. A locally-learned neighbor for the
 * same host is left untouched (a remote withdraw must not delete local state),
 * and the (MAC, ETAG) must match so a stale withdraw does not delete a newer
 * entry that reused this IP.
 */
void zebra_evpn_l3vni_remote_neigh_del(struct zebra_evpn *zevpn, const struct ipaddr *ip,
				       const struct ethaddr *macaddr, vlanid_t eth_tag)
{
	struct zebra_neigh *n;

	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!n || n->mac)
		return;

	if (memcmp(&n->emac, macaddr, ETH_ALEN) || n->eth_tag != eth_tag)
		return;

	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) || zebra_evpn_l3mh_probe_current(n) ||
	    n->l3mh_state == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING) {
		zebra_evpn_l3vni_peer_copy_clear(n);
		return;
	}
	if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE))
		return;

	/* BGP selects any surviving path before withdrawing the sync key. */
	if (zebra_evpn_l3vni_peer_loss_probe(n)) {
		zebra_evpn_l3vni_peer_copy_clear(n);
		return;
	}
	zebra_evpn_l3vni_remote_neigh_teardown(zevpn, n, ZEBRA_L3MH_NEIGH_REMOVE_PEER_WITHDRAW);
}

static void zebra_evpn_neigh_send_add_del_to_client(struct zebra_neigh *n,
						    bool old_bgp_ready,
						    bool new_bgp_ready)
{
	if (new_bgp_ready)
		zebra_evpn_neigh_send_add_to_client(n->zevpn->vni, &n->ip,
						    &n->emac, n->mac, n->flags,
						    n->loc_seq);
	else if (old_bgp_ready)
		zebra_evpn_neigh_send_del_to_client(n->zevpn->vni, &n->ip,
						    &n->emac, n->flags,
						    n->state, true /*force*/);
}

/* if the static flag associated with the neigh changes we need
 * to update the sync-neigh references against the MAC
 * and inform the dataplane about the static flag changes.
 */
void zebra_evpn_sync_neigh_static_chg(struct zebra_neigh *n, bool old_n_static,
				      bool new_n_static, bool defer_n_dp,
				      bool defer_mac_dp, const char *caller)
{
	struct zebra_mac *mac = n->mac;
	bool old_mac_static;
	bool new_mac_static;

	if (old_n_static == new_n_static)
		return;

	/* update the neigh sync references in the dataplane. if
	 * the neigh is in the middle of updates the caller can
	 * request for a defer
	 */
	if (!defer_n_dp)
		zebra_evpn_sync_neigh_dp_install(n, false /* set_inactive */,
						 false /* force_clear_static */,
						 __func__);

	if (!mac)
		return;

	/* update the mac sync ref cnt */
	old_mac_static = zebra_evpn_mac_is_static(mac);
	if (new_n_static) {
		++mac->sync_neigh_cnt;
	} else if (old_n_static) {
		if (mac->sync_neigh_cnt)
			--mac->sync_neigh_cnt;
	}
	new_mac_static = zebra_evpn_mac_is_static(mac);

	/* update the mac sync references in the dataplane */
	if ((old_mac_static != new_mac_static) && !defer_mac_dp)
		zebra_evpn_sync_mac_dp_install(mac, false /* set_inactive */,
					       false /* force_clear_static */,
					       __func__);

	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug(
			"sync-neigh ref-chg vni %u ip %pIA mac %pEA f 0x%x %d%s%s%s%s by %s",
			n->zevpn ? n->zevpn->vni : 0, &n->ip, &n->emac, n->flags,
			mac->sync_neigh_cnt,
			old_n_static ? " old_n_static" : "",
			new_n_static ? " new_n_static" : "",
			old_mac_static ? " old_mac_static" : "",
			new_mac_static ? " new_mac_static" : "", caller);
}

/* Neigh hold timer is used to age out peer-active flag.
 *
 * During this wait time we expect the dataplane component or an
 * external neighmgr daemon to probe existing hosts to independently
 * establish their presence on the ES.
 */
static void zebra_evpn_neigh_hold_exp_cb(struct event *t)
{
	struct zebra_neigh *n;
	bool old_bgp_ready;
	bool new_bgp_ready;
	bool old_n_static;
	bool new_n_static;

	n = EVENT_ARG(t);
	/* the purpose of the hold timer is to age out the peer-active
	 * flag
	 */
	if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE))
		return;

	old_bgp_ready = zebra_evpn_neigh_is_ready_for_bgp(n);
	old_n_static = zebra_evpn_neigh_is_static(n);
	UNSET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE);
	new_bgp_ready = zebra_evpn_neigh_is_ready_for_bgp(n);
	new_n_static = zebra_evpn_neigh_is_static(n);

	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug("sync-neigh vni %u ip %pIA mac %pEA 0x%x hold expired",
			   n->zevpn ? n->zevpn->vni : 0, &n->ip, &n->emac, n->flags);

	/* re-program the local neigh in the dataplane if the neigh is no
	 * longer static
	 */
	if (old_n_static != new_n_static)
		zebra_evpn_sync_neigh_static_chg(
			n, old_n_static, new_n_static, false /*defer_n_dp*/,
			false /*defer_mac_dp*/, __func__);

	/* inform bgp if needed */
	if (old_bgp_ready != new_bgp_ready)
		zebra_evpn_neigh_send_add_del_to_client(n, old_bgp_ready,
							new_bgp_ready);
}

static inline void zebra_evpn_neigh_start_hold_timer(struct zebra_neigh *n)
{
	if (event_is_scheduled(n->hold_timer))
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH && n->zevpn)
		zlog_debug("sync-neigh vni %u ip %pIA mac %pEA 0x%x hold start",
			   n->zevpn->vni, &n->ip, &n->emac, n->flags);
	event_add_timer(zrouter.master, zebra_evpn_neigh_hold_exp_cb, n,
			zmh_info->neigh_hold_time, &n->hold_timer);
}

/* Unlink the neighbor from its MAC: sync-ref accounting and neigh_list
 * membership. Does not drop the ip2mac reference; use
 * zebra_evpn_local_neigh_deref_mac for that.
 */
static void zebra_evpn_local_neigh_unlink_mac(struct zebra_neigh *n, bool send_mac_update)
{
	struct zebra_mac *mac = n->mac;
	bool old_static;
	bool new_static;

	n->mac = NULL;
	if (!mac)
		return;

	if ((n->flags & ZEBRA_NEIGH_ALL_PEER_FLAGS) && mac->sync_neigh_cnt) {
		old_static = zebra_evpn_mac_is_static(mac);
		--mac->sync_neigh_cnt;
		new_static = zebra_evpn_mac_is_static(mac);
		if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
			zlog_debug(
				"sync-neigh deref mac vni %u ip %pIA mac %pEA ref %d",
				n->zevpn->vni, &n->ip, &n->emac,
				mac->sync_neigh_cnt);
		if ((old_static != new_static) && send_mac_update)
			/* program the local mac in the kernel */
			zebra_evpn_sync_mac_dp_install(
				mac, false /* set_inactive */,
				false /* force_clear_static */, __func__);
	}

	listnode_delete(mac->neigh_list, n);
}

static void zebra_evpn_local_neigh_deref_mac(struct zebra_neigh *n, bool send_mac_update)
{
	struct zebra_mac *mac = n->mac;
	struct zebra_evpn *zevpn = n->zevpn;

	zebra_evpn_local_neigh_unlink_mac(n, send_mac_update);
	if (mac)
		zebra_evpn_deref_ip2mac(zevpn, mac);
}

bool zebra_evpn_neigh_is_bgp_seq_ok(struct zebra_evpn *zevpn,
				    struct zebra_neigh *n,
				    const struct ethaddr *macaddr, uint32_t seq,
				    bool sync)
{
	uint32_t tmp_seq;
	const char *n_type;
	bool is_local = false;

	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
		tmp_seq = n->loc_seq;
		n_type = "local";
		is_local = true;
	} else {
		tmp_seq = n->rem_seq;
		n_type = "remote";
	}

	if (seq < tmp_seq) {
		if (is_local && !zebra_evpn_neigh_is_ready_for_bgp(n)) {
			if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH ||
			    IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug(
					"%s-macip not ready vni %u %s mac %pEA IP %pIA lower seq %u f 0x%x",
					sync ? "sync" : "remote", zevpn->vni,
					n_type, macaddr, &n->ip, tmp_seq,
					n->flags);
			return true;
		}

		/* if the neigh was never advertised to bgp we must accept
		 * whatever sequence number bgp sends
		 */
		if (!is_local && zebra_vxlan_get_accept_bgp_seq()) {
			if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH
			    || IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug(
					"%s-macip accept vni %u %s mac %pEA IP %pIA lower seq %u f 0x%x",
					sync ? "sync" : "remote", zevpn->vni,
					n_type, macaddr, &n->ip,
					tmp_seq, n->flags);
			return true;
		}

		if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH || IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"%s-macip ignore vni %u %s mac %pEA IP %pIA as existing has higher seq %u f 0x%x",
				sync ? "sync" : "remote", zevpn->vni, n_type,
				macaddr, &n->ip, tmp_seq, n->flags);
		return false;
	}

	return true;
}

/*
 * Add neighbor entry.
 */
static struct zebra_neigh *zebra_evpn_neigh_add(struct zebra_evpn *zevpn,
						const struct ipaddr *ip,
						const struct ethaddr *mac,
						struct zebra_mac *zmac,
						uint32_t n_flags)
{
	struct zebra_neigh tmp_n;
	struct zebra_neigh *n = NULL;

	memset(&tmp_n, 0, sizeof(tmp_n));
	memcpy(&tmp_n.ip, ip, sizeof(struct ipaddr));
	n = zebra_neigh_db_find(zevpn->neigh_table, &tmp_n);
	if (!n) {
		n = zebra_evpn_neigh_alloc(&tmp_n);
		zebra_neigh_db_add(zevpn->neigh_table, n);
	} else {
		/* Callers create only after a failed lookup, but if an
		 * existing entry is ever reused it must be unlinked from
		 * its old MAC before the flags are reset below.
		 */
		zebra_evpn_local_neigh_deref_mac(n, false /* send_mac_update */);
		zebra_l3mh_peer_unlink(n);
		zebra_l3mh_port_unlink(n);
		zebra_evpn_l3mh_down_cancel(n);
	}

	n->state = ZEBRA_NEIGH_INACTIVE;
	n->zevpn = zevpn;
	event_cancel(&n->dad_ip_auto_recovery_timer);
	n->l3mh_state = ZEBRA_L3MH_NEIGH_NOT_MANAGED;
	n->l3mh_last_removal_reason = ZEBRA_L3MH_NEIGH_REMOVE_NONE;
	n->l3mh_expected_mac = (struct ethaddr){};
	n->l3mh_expected_esi = (esi_t){};
	n->l3mh_expected_ifindex = 0;
	n->l3mh_expected_eth_tag = 0;
	n->l3mh_generation = 0;
	n->l3mh_peer_origin = (struct ipaddr){};
	n->flags = n_flags;
	n->uptime = monotime(NULL);
	n->gr_refresh_time = monotime(NULL);

	if (!zmac && !CHECK_FLAG(zevpn->flags, ZEVPN_L3_NEIGH_SYNC))
		zmac = zebra_evpn_mac_lookup(zevpn, mac);
	zebra_evpn_local_neigh_ref_mac(n, mac, zmac,
				       false /* send_mac_update */);

	return n;
}

/*
 * Delete neighbor entry.
 */
int zebra_evpn_neigh_del(struct zebra_evpn *zevpn, struct zebra_neigh *n)
{
	zebra_l3mh_peer_unlink(n);
	zebra_l3mh_port_unlink(n);
	zebra_evpn_local_neigh_unlink_mac(n, false /* send_mac_update */);

	/* Cancel auto recovery */
	event_cancel(&n->dad_ip_auto_recovery_timer);

	/* Cancel proxy hold timer */
	zebra_evpn_neigh_stop_hold_timer(n);
	zebra_evpn_l3mh_down_cancel(n);

	/* Free the VNI hash entry and allocated memory. */
	zebra_neigh_db_del(zevpn->neigh_table, n);
	XFREE(MTYPE_NEIGH, n);

	return 0;
}

void zebra_evpn_sync_neigh_del(struct zebra_neigh *n)
{
	bool old_n_static;
	bool new_n_static;

	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH && n->zevpn)
		zlog_debug("sync-neigh del vni %u ip %pIA mac %pEA f 0x%x",
			   n->zevpn->vni, &n->ip, &n->emac, n->flags);

	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE)) {
		struct zebra_ns *zns = NULL;
		struct interface *ifp = NULL;

		if (n->zevpn && n->zevpn->vxlan_if && n->zevpn->vxlan_if->vrf) {
			struct zebra_vrf *zvrf = n->zevpn->vxlan_if->vrf->info;

			if (zvrf)
				zns = zvrf->zns;
		}

		if (zns)
			ifp = if_lookup_by_index_per_ns(zns, n->ifindex);

		/* Only start the hold timer if the local interface is operative.
		 * If the interface is down, ES_PEER_ACTIVE will stay until
		 * the interface comes up and BGP provides a new update.
		 */

		if (ifp && if_is_operative(ifp)) {
			zebra_evpn_neigh_start_hold_timer(n);
		} else {
			if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH) {
				char if_name_buf[64] = "unknown";

				if (ifp)
					strlcpy(if_name_buf, ifp->name, sizeof(if_name_buf));
				else if (n->ifindex != 0)
					snprintf(if_name_buf, sizeof(if_name_buf), "ifindex %d",
						 n->ifindex);

				zlog_debug("sync-neigh vni %u ip %pIA DEL: ifp %s (idx %d) is not operative, not starting hold_timer for ES_PEER_ACTIVE flag 0x%x",
					   n->zevpn ? n->zevpn->vni : 0, &n->ip, if_name_buf,
					   n->ifindex, n->flags);
			}
		}
	}

	old_n_static = zebra_evpn_neigh_is_static(n);
	UNSET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_PROXY);
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE))
		zebra_evpn_neigh_start_hold_timer(n);
	new_n_static = zebra_evpn_neigh_is_static(n);

	if (old_n_static != new_n_static && n->zevpn)
		zebra_evpn_sync_neigh_static_chg(
			n, old_n_static, new_n_static, false /*defer-dp*/,
			false /*defer_mac_dp*/, __func__);
}

struct zebra_neigh *zebra_evpn_proc_sync_neigh_update(
	struct zebra_evpn *zevpn, struct zebra_neigh *n, uint16_t ipa_len,
	const struct ipaddr *ipaddr, uint8_t flags, uint32_t seq,
	const esi_t *esi, struct zebra_mac *mac)
{
	struct interface *ifp = NULL;
	bool is_router;
	uint32_t tmp_seq;
	bool old_router = false;
	bool old_bgp_ready = false;
	bool new_bgp_ready;
	bool inform_dataplane = false;
	bool inform_bgp = false;
	bool old_mac_static;
	bool new_mac_static;
	bool set_dp_inactive = false;
	bool created;
	ifindex_t ifindex = 0;

	/* locate l3-svi */
	ifp = zevpn_map_to_svi(zevpn, true);
	if (ifp)
		ifindex = ifp->ifindex;

	is_router = !!CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_ROUTER_FLAG);
	old_mac_static = zebra_evpn_mac_is_static(mac);

	if (!n) {
		uint32_t n_flags = 0;

		/* New neighbor - create */
		SET_FLAG(n_flags, ZEBRA_NEIGH_LOCAL);
		if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT))
			SET_FLAG(n_flags, ZEBRA_NEIGH_ES_PEER_PROXY);
		else
			SET_FLAG(n_flags, ZEBRA_NEIGH_ES_PEER_ACTIVE);
		SET_FLAG(n_flags, ZEBRA_NEIGH_LOCAL_INACTIVE);

		n = zebra_evpn_neigh_add(zevpn, ipaddr, &mac->macaddr, mac,
					 n_flags);
		n->ifindex = ifindex;
		ZEBRA_NEIGH_SET_ACTIVE(n);

		created = true;
		inform_dataplane = true;
		inform_bgp = true;
		set_dp_inactive = true;
	} else {
		bool mac_change;
		uint32_t old_flags = n->flags;
		bool old_n_static;
		bool new_n_static;

		created = false;
		old_n_static = zebra_evpn_neigh_is_static(n);
		old_bgp_ready = zebra_evpn_neigh_is_ready_for_bgp(n);
		old_router = !!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);

		mac_change = !!memcmp(&n->emac, &mac->macaddr, ETH_ALEN);

		/* deref and clear old info */
		if (mac_change) {
			if (old_bgp_ready) {
				zebra_evpn_neigh_send_del_to_client(
					zevpn->vni, &n->ip, &n->emac, n->flags,
					n->state, false /*force*/);
				old_bgp_ready = false;
			}
			zebra_evpn_local_neigh_deref_mac(n,
							 false /*send_mac_update*/);
		}
		/* clear old fwd info */
		n->rem_seq = 0;
		memset(&n->r_vtep_ip.ip.addr, 0, sizeof(n->r_vtep_ip.ip));

		/* setup new flags */
		n->flags = 0;
		SET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL);
		/* retain activity flag if the neigh was
		 * previously local
		 */
		if (old_flags & ZEBRA_NEIGH_LOCAL) {
			n->flags |= (old_flags & ZEBRA_NEIGH_LOCAL_INACTIVE);
		} else {
			inform_dataplane = true;
			set_dp_inactive = true;
			n->flags |= ZEBRA_NEIGH_LOCAL_INACTIVE;
		}

		if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT)) {
			SET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_PROXY);
			/* if the neigh was peer-active previously we
			 * need to keep the flag and start the
			 * holdtimer on it. the peer-active flag is
			 * cleared on holdtimer expiry.
			 */
			if (CHECK_FLAG(old_flags, ZEBRA_NEIGH_ES_PEER_ACTIVE)) {
				SET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE);
				zebra_evpn_neigh_start_hold_timer(n);
			}
		} else {
			SET_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE);
			/* stop hold timer if a peer has verified
			 * reachability
			 */
			zebra_evpn_neigh_stop_hold_timer(n);
		}
		ZEBRA_NEIGH_SET_ACTIVE(n);

		if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH && (old_flags != n->flags))
			zlog_debug(
				"sync-neigh vni %u ip %pIA mac %pEA old_f 0x%x new_f 0x%x",
				n->zevpn->vni, &n->ip, &n->emac,
				old_flags, n->flags);

		new_n_static = zebra_evpn_neigh_is_static(n);
		if (mac_change) {
			set_dp_inactive = true;
			n->flags |= ZEBRA_NEIGH_LOCAL_INACTIVE;
			inform_dataplane = true;
			zebra_evpn_local_neigh_ref_mac(
				n, &mac->macaddr, mac,
				false /*send_mac_update*/);
		} else if (old_n_static != new_n_static) {
			inform_dataplane = true;
			/* if static flags have changed without a mac change
			 * we need to create the correct sync-refs against
			 * the existing mac
			 */
			zebra_evpn_sync_neigh_static_chg(
				n, old_n_static, new_n_static,
				true /*defer_dp*/, true /*defer_mac_dp*/,
				__func__);
		}

		/* Update the forwarding info. */
		if (n->ifindex != ifindex) {
			n->ifindex = ifindex;
			inform_dataplane = true;
		}

		n->uptime = monotime(NULL);
		n->gr_refresh_time = monotime(NULL);
	}

	/* update the neigh seq. we don't bother with the mac seq as
	 * sync_mac_update already took care of that
	 */
	tmp_seq = MAX(n->loc_seq, seq);
	if (tmp_seq != n->loc_seq) {
		n->loc_seq = tmp_seq;
		inform_bgp = true;
	}

	/* Mark Router flag (R-bit) */
	if (is_router)
		SET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
	else
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);

	if (old_router != is_router)
		inform_dataplane = true;

	new_bgp_ready = zebra_evpn_neigh_is_ready_for_bgp(n);
	if (old_bgp_ready != new_bgp_ready)
		inform_bgp = true;

	new_mac_static = zebra_evpn_mac_is_static(mac);
	if (old_mac_static != new_mac_static)
		zebra_evpn_sync_mac_dp_install(mac, false /* set_inactive */,
					       false /* force_clear_static */,
					       __func__);

	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug(
			"sync-neigh %s vni %u ip %pIA mac %pEA if %s(%d) seq %d f 0x%x%s%s",
			created ? "created" : "updated", n->zevpn->vni,
			&n->ip, &n->emac,
			ifp ? ifp->name : "", ifindex, n->loc_seq, n->flags,
			inform_bgp ? " inform_bgp" : "",
			inform_dataplane ? " inform_dp" : "");

	if (inform_dataplane)
		zebra_evpn_sync_neigh_dp_install(n, set_dp_inactive,
						 false /* force_clear_static */,
						 __func__);

	if (inform_bgp)
		zebra_evpn_neigh_send_add_del_to_client(n, old_bgp_ready,
							new_bgp_ready);

	return n;
}

/*
 * Uninstall remote neighbor from the kernel.
 */
int zebra_evpn_neigh_uninstall(struct zebra_evpn *zevpn, struct zebra_neigh *n)
{
	struct interface *vlan_if;

	if (!(n->flags & ZEBRA_NEIGH_REMOTE))
		return 0;

	vlan_if = zevpn_map_to_svi(zevpn, false);
	if (!vlan_if)
		return -1;

	ZEBRA_NEIGH_SET_INACTIVE(n);
	n->loc_seq = 0;

	dplane_rem_neigh_delete(vlan_if, &n->ip);

	return 0;
}

/*
 * Delete all neighbor entries for this EVPN.
 */
void zebra_evpn_neigh_del_all(struct zebra_evpn *zevpn, int uninstall, int upd_client,
			      uint32_t flags, struct l2vni_walk_ctx *l2_wctx)
{
	struct zebra_neigh *n;

	frr_each_safe (zebra_neigh_db, zevpn->neigh_table, n) {
		bool hit_local = (flags & DEL_LOCAL_NEIGH) && (n->flags & ZEBRA_NEIGH_LOCAL);
		bool hit_remote = (flags & DEL_REMOTE_NEIGH) && (n->flags & ZEBRA_NEIGH_REMOTE);

		if (!hit_local && !hit_remote)
			continue;

		/*
		 * If we are doing stale cleanup of remote neighs
		 * and if this neigh is not marked stale, then don't delete it.
		 */
		if (l2_wctx && l2_wctx->gr_stale_cleanup &&
		    CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) &&
		    (n->gr_refresh_time > l2_wctx->gr_cleanup_time))
			continue;

		if (upd_client && (n->flags & ZEBRA_NEIGH_LOCAL))
			zebra_evpn_neigh_send_del_to_client(zevpn->vni, &n->ip, &n->emac, n->flags,
							    n->state, false /*force*/);

		if (uninstall) {
			if (zebra_evpn_neigh_is_static(n))
				zebra_evpn_sync_neigh_dp_install(
					n, false /* set_inactive */,
					true /* force_clear_static */,
					__func__);
			if ((n->flags & ZEBRA_NEIGH_REMOTE))
				zebra_evpn_neigh_uninstall(zevpn, n);
		}

		zebra_evpn_neigh_del(zevpn, n);
	}
}

/*
 * Look up neighbor hash entry.
 */
struct zebra_neigh *zebra_evpn_neigh_lookup(struct zebra_evpn *zevpn,
					    const struct ipaddr *ip)
{
	struct zebra_neigh tmp;
	struct zebra_neigh *n;

	memset(&tmp, 0, sizeof(tmp));
	memcpy(&tmp.ip, ip, sizeof(struct ipaddr));
	n = zebra_neigh_db_find(zevpn->neigh_table, &tmp);

	return n;
}

/*
 * Process all neighbors associated with a MAC upon the MAC being learnt
 * locally or undergoing any other change (such as sequence number).
 */
void zebra_evpn_process_neigh_on_local_mac_change(struct zebra_evpn *zevpn,
						  struct zebra_mac *zmac,
						  bool seq_change,
						  bool es_change)
{
	struct zebra_neigh *n = NULL;
	struct listnode *node = NULL;
	struct zebra_vrf *zvrf = NULL;

	zvrf = zevpn->vxlan_if->vrf->info;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Processing neighbors on local MAC %pEA %s, VNI %u",
			   &zmac->macaddr, seq_change ? "CHANGE" : "ADD",
			   zevpn->vni);

	/* Walk all neighbors and mark any inactive local neighbors as
	 * active and/or update sequence number upon a move, and inform BGP.
	 * The action for remote neighbors is TBD.
	 * NOTE: We can't simply uninstall remote neighbors as the kernel may
	 * accidentally end up deleting a just-learnt local neighbor.
	 */
	for (ALL_LIST_ELEMENTS_RO(zmac->neigh_list, node, n)) {
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
			if (IS_ZEBRA_NEIGH_INACTIVE(n) || seq_change
			    || es_change) {
				ZEBRA_NEIGH_SET_ACTIVE(n);
				n->loc_seq = zmac->loc_seq;
				if (!(zebra_evpn_do_dup_addr_detect(zvrf)
				      && zvrf->dad_freeze
				      && !!CHECK_FLAG(n->flags,
						      ZEBRA_NEIGH_DUPLICATE)))
					zebra_evpn_neigh_send_add_to_client(
						zevpn->vni, &n->ip, &n->emac,
						n->mac, n->flags, n->loc_seq);
			}
		}
	}
}

/*
 * Process all neighbors associated with a local MAC upon the MAC being
 * deleted.
 */
void zebra_evpn_process_neigh_on_local_mac_del(struct zebra_evpn *zevpn,
					       struct zebra_mac *zmac)
{
	struct zebra_neigh *n = NULL;
	struct listnode *node = NULL;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Processing neighbors on local MAC %pEA DEL, VNI %u",
			   &zmac->macaddr, zevpn->vni);

	/* Walk all local neighbors and mark as inactive and inform
	 * BGP, if needed.
	 * TBD: There is currently no handling for remote neighbors. We
	 * don't expect them to exist, if they do, do we install the MAC
	 * as a remote MAC and the neighbor as remote?
	 */
	for (ALL_LIST_ELEMENTS_RO(zmac->neigh_list, node, n)) {
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
			if (IS_ZEBRA_NEIGH_ACTIVE(n)) {
				ZEBRA_NEIGH_SET_INACTIVE(n);
				n->loc_seq = 0;
				zebra_evpn_neigh_send_del_to_client(
					zevpn->vni, &n->ip, &n->emac, n->flags,
					ZEBRA_NEIGH_ACTIVE, false /*force*/);
			}
		}
	}
}

/*
 * Process all neighbors associated with a MAC upon the MAC being remotely
 * learnt.
 */
void zebra_evpn_process_neigh_on_remote_mac_add(struct zebra_evpn *zevpn,
						struct zebra_mac *zmac)
{
	struct zebra_neigh *n = NULL;
	struct listnode *node = NULL;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Processing neighbors on remote MAC %pEA ADD, VNI %u",
			   &zmac->macaddr, zevpn->vni);

	/* Walk all local neighbors and mark as inactive and inform
	 * BGP, if needed.
	 */
	for (ALL_LIST_ELEMENTS_RO(zmac->neigh_list, node, n)) {
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
			if (IS_ZEBRA_NEIGH_ACTIVE(n)) {
				ZEBRA_NEIGH_SET_INACTIVE(n);
				n->loc_seq = 0;
				zebra_evpn_neigh_send_del_to_client(
					zevpn->vni, &n->ip, &n->emac, n->flags,
					ZEBRA_NEIGH_ACTIVE, false /* force */);
			}
		}
	}
}

/*
 * Process all neighbors associated with a remote MAC upon the MAC being
 * deleted.
 */
void zebra_evpn_process_neigh_on_remote_mac_del(struct zebra_evpn *zevpn,
						struct zebra_mac *zmac)
{
	/* NOTE: Currently a NO-OP. */
}

static inline void zebra_evpn_local_neigh_update_log(
	const char *pfx, struct zebra_neigh *n, bool is_router,
	bool local_inactive, bool old_bgp_ready, bool new_bgp_ready,
	bool inform_dataplane, bool inform_bgp, const char *sfx)
{
	if (!IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		return;

	zlog_debug("%s neigh vni %u ip %pIA mac %pEA f 0x%x%s%s%s%s%s%s %s", pfx,
		   n->zevpn->vni, &n->ip, &n->emac, n->flags,
		   is_router ? " router" : "",
		   local_inactive ? " local-inactive" : "",
		   old_bgp_ready ? " old_bgp_ready" : "",
		   new_bgp_ready ? " new_bgp_ready" : "",
		   inform_dataplane ? " inform_dp" : "",
		   inform_bgp ? " inform_bgp" : "", sfx);
}

/* As part Duplicate Address Detection (DAD) for IP mobility
 * MAC binding changes, ensure to inherit duplicate flag
 * from MAC.
 */
static int zebra_evpn_ip_inherit_dad_from_mac(struct zebra_vrf *zvrf,
					      bool is_old_mac_dup,
					      struct zebra_mac *new_zmac,
					      struct zebra_neigh *nbr)
{
	bool is_new_mac_dup = false;

	if (!zebra_evpn_do_dup_addr_detect(zvrf))
		return 0;
	/* Check old or new MAC is detected as duplicate
	 * mark this neigh as duplicate
	 */
	if (new_zmac)
		is_new_mac_dup =
			CHECK_FLAG(new_zmac->flags, ZEBRA_MAC_DUPLICATE);
	/* Old and/or new MAC can be in duplicate state,
	 * based on that IP/Neigh Inherits the flag.
	 * If New MAC is marked duplicate, inherit to the IP.
	 * If old MAC is duplicate but new MAC is not, clear
	 * duplicate flag for IP and reset detection params
	 * and let IP DAD retrigger.
	 */
	if (is_new_mac_dup && !CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE)) {
		SET_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE);
		/* Capture Duplicate detection time */
		nbr->dad_dup_detect_time = monotime(NULL);
		/* Mark neigh inactive */
		ZEBRA_NEIGH_SET_INACTIVE(nbr);

		return 1;
	} else if (is_old_mac_dup && !is_new_mac_dup) {
		UNSET_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE);
		nbr->dad_count = 0;
		nbr->detect_start_time.tv_sec = 0;
		nbr->detect_start_time.tv_usec = 0;
	}
	return 0;
}

static void zebra_evpn_dad_ip_auto_recovery_exp(struct event *t)
{
	struct zebra_vrf *zvrf = NULL;
	struct zebra_neigh *nbr = NULL;
	struct zebra_evpn *zevpn = NULL;

	nbr = EVENT_ARG(t);

	/* since this is asynchronous we need sanity checks*/
	zvrf = vrf_info_lookup(nbr->zevpn->vrf_id);
	if (!zvrf)
		return;

	zevpn = zebra_evpn_lookup(nbr->zevpn->vni);
	if (!zevpn)
		return;

	nbr = zebra_evpn_neigh_lookup(zevpn, &nbr->ip);
	if (!nbr)
		return;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug(
			"%s: duplicate addr MAC %pEA IP %pIA flags 0x%x learn count %u vni %u auto recovery expired",
			__func__, &nbr->emac, &nbr->ip, nbr->flags,
			nbr->dad_count, zevpn->vni);

	UNSET_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE);
	nbr->dad_count = 0;
	nbr->detect_start_time.tv_sec = 0;
	nbr->detect_start_time.tv_usec = 0;
	nbr->dad_dup_detect_time = 0;
	nbr->dad_ip_auto_recovery_timer = NULL;
	ZEBRA_NEIGH_SET_ACTIVE(nbr);

	/* Send to BGP */
	if (CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_LOCAL)) {
		zebra_evpn_neigh_send_add_to_client(zevpn->vni, &nbr->ip,
						    &nbr->emac, nbr->mac,
						    nbr->flags, nbr->loc_seq);
	} else if (!!CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_REMOTE)) {
		zebra_evpn_rem_neigh_install(zevpn, nbr, false /*was_static*/);
	}
}

static void zebra_evpn_dup_addr_detect_for_neigh(struct zebra_vrf *zvrf, struct zebra_neigh *nbr,
						 struct ipaddr *vtep_ip, bool do_dad,
						 bool *is_dup_detect, bool is_local)
{

	struct timeval elapsed = {0, 0};
	bool reset_params = false;

	if (!zebra_evpn_do_dup_addr_detect(zvrf))
		return;

	/* IP is detected as duplicate or inherit dup
	 * state, hold on to install as remote entry
	 * only if freeze is enabled.
	 */
	if (CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"%s: duplicate addr MAC %pEA IP %pIA flags 0x%x skip installing, learn count %u recover time %u",
				__func__, &nbr->emac, &nbr->ip,
				nbr->flags, nbr->dad_count,
				zvrf->dad_freeze_time);

		if (zvrf->dad_freeze)
			*is_dup_detect = true;

		/* warn-only action, neigh will be installed.
		 * freeze action, it will not be installed.
		 */
		return;
	}

	if (!do_dad)
		return;

	/* Check if detection time (M-secs) expired.
	 * Reset learn count and detection start time.
	 * During remote mac add, count should already be 1
	 * via local learning.
	 */
	monotime_since(&nbr->detect_start_time, &elapsed);
	reset_params = (elapsed.tv_sec > zvrf->dad_time);

	if (is_local && !reset_params) {
		/* RFC-7432: A PE/VTEP that detects a MAC mobility
		 * event via LOCAL learning starts an M-second timer.
		 *
		 * NOTE: This is the START of the probe with count is
		 * 0 during LOCAL learn event.
		 */
		reset_params = !nbr->dad_count;
	}

	if (reset_params) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"%s: duplicate addr MAC %pEA IP %pIA flags 0x%x detection time passed, reset learn count %u",
				__func__, &nbr->emac, &nbr->ip,
				nbr->flags, nbr->dad_count);
		/* Reset learn count but do not start detection
		 * during REMOTE learn event.
		 */
		nbr->dad_count = 0;
		/* Start dup. addr detection (DAD) start time,
		 * ONLY during LOCAL learn.
		 */
		if (is_local)
			monotime(&nbr->detect_start_time);

	} else if (!is_local) {
		/* For REMOTE IP/Neigh, increment detection count
		 * ONLY while in probe window, once window passed,
		 * next local learn event should trigger DAD.
		 */
		nbr->dad_count++;
	}

	/* For LOCAL IP/Neigh learn event, once count is reset above via either
	 * initial/start detection time or passed the probe time, the count
	 * needs to be incremented.
	 */
	if (is_local)
		nbr->dad_count++;

	if (nbr->dad_count >= zvrf->dad_max_moves) {
		flog_warn(EC_ZEBRA_DUP_IP_DETECTED,
			  "VNI %u: MAC %pEA IP %pIA detected as duplicate during %s VTEP %pIA",
			  nbr->zevpn->vni, &nbr->emac, &nbr->ip,
			  is_local ? "local update, last" : "remote update, from", vtep_ip);

		SET_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE);

		/* Capture Duplicate detection time */
		nbr->dad_dup_detect_time = monotime(NULL);

		/* Start auto recovery timer for this IP */
		event_cancel(&nbr->dad_ip_auto_recovery_timer);
		if (zvrf->dad_freeze && zvrf->dad_freeze_time) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug(
					"%s: duplicate addr MAC %pEA IP %pIA flags 0x%x auto recovery time %u start",
					__func__, &nbr->emac, &nbr->ip,
					nbr->flags, zvrf->dad_freeze_time);

			event_add_timer(zrouter.master,
					zebra_evpn_dad_ip_auto_recovery_exp,
					nbr, zvrf->dad_freeze_time,
					&nbr->dad_ip_auto_recovery_timer);
		}
		if (zvrf->dad_freeze)
			*is_dup_detect = true;
	}
}

int zebra_evpn_local_neigh_update(struct zebra_evpn *zevpn,
				  struct interface *ifp,
				  const struct ipaddr *ip,
				  const struct ethaddr *macaddr, bool is_router,
				  bool local_inactive, bool dp_static)
{
	struct zebra_vrf *zvrf;
	struct zebra_neigh *n = NULL;
	struct zebra_mac *zmac = NULL, *old_zmac = NULL;
	uint32_t old_mac_seq = 0, mac_new_seq = 0;
	bool upd_mac_seq = false;
	bool neigh_mac_change = false;
	bool neigh_on_hold = false;
	bool neigh_was_remote = false;
	bool do_dad = false;
	struct ipaddr vtep_ip = { .ipa_type = IPADDR_NONE };
	bool inform_dataplane = false;
	bool created = false;
	bool new_static = false;
	bool old_bgp_ready = false;
	bool new_bgp_ready;
	bool is_old_mac_dup = false;

	/* Check if the MAC exists. */
	zmac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!zmac) {
		/* create a dummy MAC if the MAC is not already present */
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("AUTO MAC %pEA created for neigh %pIA on VNI %u",
				   macaddr, ip, zevpn->vni);

		zmac = zebra_evpn_mac_add_auto(zevpn, macaddr);
		if (!zmac) {
			zlog_debug("Failed to add MAC %pEA VNI %u", macaddr,
				   zevpn->vni);
			return -1;
		}
	} else {
		if (CHECK_FLAG(zmac->flags, ZEBRA_MAC_REMOTE)) {
			/*
			 * We don't change the MAC to local upon a neighbor
			 * learn event, we wait for the explicit local MAC
			 * learn. However, we have to compute its sequence
			 * number in preparation for when it actually turns
			 * local.
			 */
			upd_mac_seq = true;
		}
	}

	zvrf = zevpn->vxlan_if->vrf->info;
	if (!zvrf) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("        Unable to find vrf for: %d",
				   zevpn->vxlan_if->vrf->vrf_id);
		return -1;
	}

	/* Check if the neighbor exists. */
	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!n) {
		/* New neighbor - create */
		n = zebra_evpn_neigh_add(zevpn, ip, macaddr, zmac, 0);

		/* Set "local" forwarding info. */
		SET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL);
		n->ifindex = ifp->ifindex;
		created = true;
	} else {
		n->gr_refresh_time = monotime(NULL);

		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
			bool mac_different;
			bool cur_is_router;
			bool old_local_inactive;

			old_local_inactive = !!CHECK_FLAG(
				n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE);

			old_bgp_ready = zebra_evpn_neigh_is_ready_for_bgp(n);

			/* Note any changes and see if of interest to BGP. */
			mac_different = !!memcmp(&n->emac, macaddr, ETH_ALEN);
			cur_is_router =
				!!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
			new_static = zebra_evpn_neigh_is_static(n);
			if (!mac_different && is_router == cur_is_router
			    && old_local_inactive == local_inactive
			    && dp_static != new_static) {
				if (IS_ZEBRA_DEBUG_VXLAN)
					zlog_debug(
						"        Ignoring entry mac is the same and is_router == cur_is_router");
				n->ifindex = ifp->ifindex;
				return 0;
			}

			old_zmac = n->mac;
			if (!mac_different) {
				/* XXX - cleanup this code duplication */
				bool is_neigh_freezed = false;

				/* Only the router flag has changed. */
				if (is_router)
					SET_FLAG(n->flags,
						 ZEBRA_NEIGH_ROUTER_FLAG);
				else
					UNSET_FLAG(n->flags,
						   ZEBRA_NEIGH_ROUTER_FLAG);

				if (local_inactive)
					SET_FLAG(n->flags,
						 ZEBRA_NEIGH_LOCAL_INACTIVE);
				else
					UNSET_FLAG(n->flags,
						   ZEBRA_NEIGH_LOCAL_INACTIVE);
				new_bgp_ready =
					zebra_evpn_neigh_is_ready_for_bgp(n);

				if (dp_static != new_static)
					inform_dataplane = true;

				/* Neigh is in freeze state and freeze action
				 * is enabled, do not send update to client.
				 */
				is_neigh_freezed =
					(zebra_evpn_do_dup_addr_detect(zvrf)
					 && zvrf->dad_freeze
					 && CHECK_FLAG(n->flags,
						       ZEBRA_NEIGH_DUPLICATE));

				zebra_evpn_local_neigh_update_log(
					"local", n, is_router, local_inactive,
					old_bgp_ready, new_bgp_ready, false,
					false, "flag-update");

				if (inform_dataplane)
					zebra_evpn_sync_neigh_dp_install(
						n, false /* set_inactive */,
						false /* force_clear_static */,
						__func__);

				/* if the neigh can no longer be advertised
				 * remove it from bgp
				 */
				if (!is_neigh_freezed) {
					zebra_evpn_neigh_send_add_del_to_client(
						n, old_bgp_ready,
						new_bgp_ready);
				} else {
					if (IS_ZEBRA_DEBUG_VXLAN
					    && IS_ZEBRA_NEIGH_ACTIVE(n))
						zlog_debug(
							"        Neighbor active and frozen");
				}
				return 0;
			}

			/* The MAC has changed, need to issue a delete
			 * first as this means a different MACIP route.
			 * Also, need to do some unlinking/relinking.
			 * We also need to update the MAC's sequence number
			 * in different situations.
			 */
			if (old_bgp_ready) {
				zebra_evpn_neigh_send_del_to_client(
					zevpn->vni, &n->ip, &n->emac, n->flags,
					n->state, false /*force*/);
				old_bgp_ready = false;
			}
			if (old_zmac) {
				is_old_mac_dup = CHECK_FLAG(old_zmac->flags, ZEBRA_MAC_DUPLICATE);
				old_mac_seq = CHECK_FLAG(old_zmac->flags,
							 ZEBRA_MAC_REMOTE)
						      ? old_zmac->rem_seq
						      : old_zmac->loc_seq;
				neigh_mac_change = upd_mac_seq = true;
				zebra_evpn_local_neigh_deref_mac(
					n, true /* send_mac_update */);
			}

			/* if mac changes abandon peer flags and tell
			 * dataplane to clear the static flag
			 */
			if (zebra_evpn_neigh_clear_sync_info(n))
				inform_dataplane = true;
			/* Update the forwarding info. */
			n->ifindex = ifp->ifindex;

			/* Link to new MAC */
			zebra_evpn_local_neigh_ref_mac(
				n, macaddr, zmac, true /* send_mac_update */);
		} else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)) {
			/*
			 * Neighbor has moved from remote to local. Its
			 * MAC could have also changed as part of the move.
			 */
			if (memcmp(n->emac.octet, macaddr->octet, ETH_ALEN)
			    != 0) {
				old_zmac = n->mac;
				if (old_zmac) {
					is_old_mac_dup = CHECK_FLAG(old_zmac->flags, ZEBRA_MAC_DUPLICATE);
					old_mac_seq =
						CHECK_FLAG(old_zmac->flags,
							   ZEBRA_MAC_REMOTE)
							? old_zmac->rem_seq
							: old_zmac->loc_seq;
					neigh_mac_change = upd_mac_seq = true;
					zebra_evpn_local_neigh_deref_mac(
						n, true /* send_update */);
				}

				/* Link to new MAC */
				zebra_evpn_local_neigh_ref_mac(
					n, macaddr, zmac, true /*send_update*/);
			}
			/* Based on Mobility event Scenario-B from the
			 * draft, neigh's previous state was remote treat this
			 * event for DAD.
			 */
			neigh_was_remote = true;
			vtep_ip = n->r_vtep_ip;
			/* Mark appropriately */
			UNSET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
			memset(&n->r_vtep_ip.ip.addr, 0, sizeof(n->r_vtep_ip.ip));
			SET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL);
			n->ifindex = ifp->ifindex;
		}
	}

	/* If MAC was previously remote, or the neighbor had a different
	 * MAC earlier, recompute the sequence number.
	 */
	if (upd_mac_seq) {
		uint32_t seq1, seq2;

		seq1 = CHECK_FLAG(zmac->flags, ZEBRA_MAC_REMOTE)
			       ? zmac->rem_seq + 1
			       : zmac->loc_seq;
		seq2 = neigh_mac_change ? old_mac_seq + 1 : 0;
		mac_new_seq = zmac->loc_seq < MAX(seq1, seq2) ? MAX(seq1, seq2)
							      : zmac->loc_seq;
	}

	if (local_inactive)
		SET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE);
	else
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE);

	/* Mark Router flag (R-bit) */
	if (is_router)
		SET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
	else
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);

	/* if zebra and dataplane don't agree this is a sync entry
	 * re-install in the dataplane */
	new_static = zebra_evpn_neigh_is_static(n);
	if (dp_static != new_static)
		inform_dataplane = true;

	/* Check old and/or new MAC detected as duplicate mark
	 * the neigh as duplicate
	 */
	if (zebra_evpn_ip_inherit_dad_from_mac(zvrf, is_old_mac_dup, zmac, n)) {
		flog_warn(
			EC_ZEBRA_DUP_IP_INHERIT_DETECTED,
			"VNI %u: MAC %pEA IP %pIA detected as duplicate during local update, inherit duplicate from MAC",
			zevpn->vni, macaddr, &n->ip);
	}

	/* For IP Duplicate Address Detection (DAD) is trigger,
	 * when the event is extended mobility based on scenario-B
	 * from the draft, IP/Neigh's MAC binding changed and
	 * neigh's previous state was remote.
	 */
	if (neigh_mac_change && neigh_was_remote)
		do_dad = true;

	zebra_evpn_dup_addr_detect_for_neigh(zvrf, n, &vtep_ip, do_dad, &neigh_on_hold, true);

	if (inform_dataplane)
		zebra_evpn_sync_neigh_dp_install(n, false /* set_inactive */,
						 false /* force_clear_static */,
						 __func__);

	/* Before we program this in BGP, we need to check if MAC is locally
	 * learnt. If not, force neighbor to be inactive and reset its seq.
	 */
	if (!CHECK_FLAG(zmac->flags, ZEBRA_MAC_LOCAL)) {
		zebra_evpn_local_neigh_update_log(
			"local", n, is_router, local_inactive, false, false,
			inform_dataplane, false, "auto-mac");
		ZEBRA_NEIGH_SET_INACTIVE(n);
		n->loc_seq = 0;
		zmac->loc_seq = mac_new_seq;
		return 0;
	}

	zebra_evpn_local_neigh_update_log("local", n, is_router, local_inactive,
					  false, false, inform_dataplane, true,
					  created ? "created" : "updated");

	/* If the MAC's sequence number has changed, inform the MAC and all
	 * neighbors associated with the MAC to BGP, else just inform this
	 * neighbor.
	 */
	if (upd_mac_seq && zmac->loc_seq != mac_new_seq) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Seq changed for MAC %pEA VNI %u - old %u new %u",
				macaddr, zevpn->vni,
				zmac->loc_seq, mac_new_seq);
		zmac->loc_seq = mac_new_seq;
		if (zebra_evpn_mac_send_add_to_client(zevpn->vni, macaddr,
						      zmac->flags,
						      zmac->loc_seq, zmac->es))
			return -1;
		zebra_evpn_process_neigh_on_local_mac_change(zevpn, zmac, 1,
							     0 /*es_change*/);
		return 0;
	}

	n->loc_seq = zmac->loc_seq;

	if (!neigh_on_hold) {
		ZEBRA_NEIGH_SET_ACTIVE(n);
		new_bgp_ready = zebra_evpn_neigh_is_ready_for_bgp(n);
		zebra_evpn_neigh_send_add_del_to_client(n, old_bgp_ready,
							new_bgp_ready);
	} else {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("        Neighbor on hold not sending");
	}
	return 0;
}

static void zebra_evpn_stale_remote_neigh_add(struct zebra_evpn *zevpn, const struct ipaddr *ip,
					      const struct ethaddr *macaddr, bool is_router)
{
	struct zebra_neigh *n = NULL;
	struct zebra_mac *zmac = NULL;

	/* Nothing to do if the entry already exists */
	if (zebra_evpn_neigh_lookup(zevpn, ip))
		return;

	/* Check if the MAC exists. */
	zmac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (!zmac) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: zmac for MAC %pEA not found. L2VNI %u", macaddr,
				   zevpn->vni);
		return;
	}

	/* New neighbor - create */
	n = zebra_evpn_neigh_add(zevpn, ip, macaddr, zmac, 0);
	if (!n) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("EVPN-GR: Can't create neigh entry for IP %pIA MAC %pEA, L2VNI %u",
				   ip, macaddr, zevpn->vni);
		return;
	}

	/* Set "remote" forwarding info. */
	SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
	ZEBRA_NEIGH_SET_ACTIVE(n);
	n->r_vtep_ip = zmac->fwd_info.r_vtep_ip;

	if (is_router)
		SET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
	else
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("EVPN-GR: Added stale remote %sneigh entry IP %pIA MAC %pEA, L2VNI %u",
			   is_router ? "router " : "", ip, macaddr, zevpn->vni);
}

int zebra_evpn_remote_neigh_update(struct zebra_evpn *zevpn, struct interface *ifp,
				   const struct ipaddr *ip, const struct ethaddr *macaddr,
				   uint16_t state, bool is_router)
{
	struct zebra_neigh *n = NULL;
	struct zebra_mac *zmac = NULL;

	/* If the neighbor is unknown, there is no further action. */
	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!n) {
		if (zrouter.graceful_restart)
			zebra_evpn_stale_remote_neigh_add(zevpn, ip, macaddr, is_router);
		return 0;
	}

	/* If a remote entry, see if it needs to be refreshed */
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)) {
#ifdef GNU_LINUX
		if (state & NUD_STALE)
			zebra_evpn_rem_neigh_install(zevpn, n,
						     false /*was_static*/);
#endif
	} else {
		/* We got a "remote" neighbor notification for an entry
		 * we think is local. This can happen in a multihoming
		 * scenario - but only if the MAC is already "remote".
		 * Just mark our entry as "remote".
		 */
		zmac = zebra_evpn_mac_lookup(zevpn, macaddr);
		if (!zmac || !CHECK_FLAG(zmac->flags, ZEBRA_MAC_REMOTE)) {
			zlog_debug(
				"Ignore remote neigh %pIA (MAC %pEA) on L2-VNI %u - MAC unknown or local",
				&n->ip, macaddr, zevpn->vni);
			return -1;
		}

		UNSET_FLAG(n->flags, ZEBRA_NEIGH_ALL_LOCAL_FLAGS);
		SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
		ZEBRA_NEIGH_SET_ACTIVE(n);
		n->r_vtep_ip = zmac->fwd_info.r_vtep_ip;
	}

	return 0;
}

/* Notify Neighbor entries to the Client, skips the GW entry */
static void zebra_evpn_send_neigh_hash_entry_to_client(struct mac_walk_ctx *wctx,
						       struct zebra_neigh *zn)
{
	struct zebra_mac *zmac = NULL;

	if (CHECK_FLAG(zn->flags, ZEBRA_NEIGH_DEF_GW))
		return;

	if (!CHECK_FLAG(zn->flags, ZEBRA_NEIGH_LOCAL) || !IS_ZEBRA_NEIGH_ACTIVE(zn))
		return;

	/* Pure-L3 (no-L2VNI) neighbors carry the host MAC in emac but have no
	 * linked zebra_mac; replay them tagged as L3-neigh-sync, skipping the
	 * zebra_mac lookup the L2 path requires. Re-resolve the ESI from the
	 * neighbor's SVI so a changed ES state is reflected on replay.
	 */
	if (CHECK_FLAG(wctx->zevpn->flags, ZEVPN_L3_NEIGH_SYNC)) {
		struct interface *svi_ifp = if_lookup_by_index_per_ns(zebra_ns_lookup(NS_DEFAULT),
								      zn->ifindex);

		zebra_evpn_l3vni_neigh_advertise(wctx->zevpn->vni, zn, svi_ifp);
		return;
	}

	zmac = zebra_evpn_mac_lookup(wctx->zevpn, &zn->emac);
	if (!zmac)
		return;

	zebra_evpn_neigh_send_add_to_client(wctx->zevpn->vni, &zn->ip, &zn->emac, zn->mac,
					    zn->flags, zn->loc_seq);
}

/* Iterator of a specific EVPN */
void zebra_evpn_send_neigh_to_client(struct zebra_evpn *zevpn)
{
	struct mac_walk_ctx wctx;
	struct zebra_neigh *n;

	memset(&wctx, 0, sizeof(wctx));
	wctx.zevpn = zevpn;

	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_send_neigh_hash_entry_to_client(&wctx, n);
}

void zebra_evpn_clear_dup_neigh_hash(struct zebra_evpn *zevpn, struct zebra_neigh *nbr)
{
	char buf[INET6_ADDRSTRLEN];

	if (!nbr)
		return;

	if (!CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE))
		return;

	if (IS_ZEBRA_DEBUG_VXLAN) {
		ipaddr2str(&nbr->ip, buf, sizeof(buf));
		zlog_debug("%s: clear neigh %s dup state, flags 0x%x seq %u",
			   __func__, buf, nbr->flags, nbr->loc_seq);
	}

	UNSET_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE);
	nbr->dad_count = 0;
	nbr->detect_start_time.tv_sec = 0;
	nbr->detect_start_time.tv_usec = 0;
	nbr->dad_dup_detect_time = 0;
	event_cancel(&nbr->dad_ip_auto_recovery_timer);

	if (CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_LOCAL)) {
		zebra_evpn_neigh_send_add_to_client(zevpn->vni, &nbr->ip,
						    &nbr->emac, nbr->mac,
						    nbr->flags, nbr->loc_seq);
	} else if (CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_REMOTE)) {
		zebra_evpn_rem_neigh_install(zevpn, nbr, false /*was_static*/);
	}
}

/*
 * Print a specific neighbor entry.
 */
const char *
zebra_evpn_l3mh_neigh_lifecycle_name(enum zebra_l3mh_neigh_lifecycle state)
{
	switch (state) {
	case ZEBRA_L3MH_NEIGH_NOT_MANAGED:
		return "not-managed";
	case ZEBRA_L3MH_NEIGH_LOCAL_DYNAMIC:
		return "local-dynamic";
	case ZEBRA_L3MH_NEIGH_PEER_SYNC_PROTECTED:
		return "peer-sync-protected";
	case ZEBRA_L3MH_NEIGH_HANDOFF_WAIT:
		return "handoff-wait";
	case ZEBRA_L3MH_NEIGH_VALIDATION_PENDING:
		return "validation-pending";
	}

	return "unknown";
}

const char *zebra_evpn_l3mh_neigh_removal_reason_name(
	enum zebra_l3mh_neigh_removal_reason reason)
{
	switch (reason) {
	case ZEBRA_L3MH_NEIGH_REMOVE_NONE:
		return "none";
	case ZEBRA_L3MH_NEIGH_REMOVE_PEER_WITHDRAW:
		return "peer-withdraw";
	case ZEBRA_L3MH_NEIGH_REMOVE_INTERFACE_DOWN:
		return "interface-down";
	case ZEBRA_L3MH_NEIGH_REMOVE_MAC_LOSS:
		return "mac-loss";
	case ZEBRA_L3MH_NEIGH_REMOVE_KERNEL_DELETE:
		return "kernel-delete";
	case ZEBRA_L3MH_NEIGH_REMOVE_CONFIG_CHANGE:
		return "config-change";
	case ZEBRA_L3MH_NEIGH_REMOVE_AGEOUT:
		return "ageout";
	case ZEBRA_L3MH_NEIGH_REMOVE_ADMIN:
		return "administrative";
	}

	return "unknown";
}

static const char *
zebra_evpn_neigh_compat_mac_ownership(const struct zebra_neigh *n)
{
	if ((n->sync_mac_ifindex && IS_ZEBRA_NEIGH_ACTIVE(n)) ||
	    (n->mac && zebra_evpn_mac_is_static(n->mac)))
		return "sync-static";
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
		return "local-dynamic";

	return "none";
}

static uint32_t
zebra_evpn_neigh_compat_associated_count(const struct zebra_neigh *n)
{
	struct zebra_l3_nidx *e;

	if (n->mac && n->mac->neigh_list)
		return listcount(n->mac->neigh_list);
	if (!n->zevpn)
		return 0;

	e = zebra_l3_nidx_find(n->zevpn->vni, &n->emac, n->eth_tag);
	return e ? zebra_l3_nidx_ips_count(&e->ips) : 0;
}

static struct interface *zebra_evpn_l3mh_neigh_expected_ifp(const struct zebra_neigh *n)
{
	if (!n->l3mh_expected_ifindex)
		return NULL;

	return if_lookup_by_index_per_ns(zebra_ns_lookup(NS_DEFAULT), n->l3mh_expected_ifindex);
}

static void zebra_evpn_l3mh_neigh_debug_transition(const struct zebra_neigh *n,
						   enum zebra_l3mh_neigh_lifecycle current,
						   const char *event,
						   enum zebra_l3mh_neigh_lifecycle next,
						   enum zebra_l3mh_neigh_removal_reason reason,
						   struct interface *binding_ifp)
{
	uint32_t associated_count;

	if (!IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH || !n)
		return;
	if (current == ZEBRA_L3MH_NEIGH_NOT_MANAGED && next == ZEBRA_L3MH_NEIGH_NOT_MANAGED)
		return;

	if (!binding_ifp)
		binding_ifp = zebra_evpn_l3mh_neigh_expected_ifp(n);
	associated_count = zebra_evpn_neigh_compat_associated_count(n);

	zlog_debug("L3MH-neigh transition state %s event %s next %s ip %pIA mac %pEA interface %s(%u) L3-VNI %u ETAG %u generation %u reason %s forwarding bridge associated-neighbors %u",
		   zebra_evpn_l3mh_neigh_lifecycle_name(current), event,
		   zebra_evpn_l3mh_neigh_lifecycle_name(next), &n->ip, &n->emac,
		   binding_ifp ? binding_ifp->name : "-", binding_ifp ? binding_ifp->ifindex : 0,
		   n->zevpn ? n->zevpn->vni : 0, n->eth_tag, n->l3mh_generation,
		   zebra_evpn_l3mh_neigh_removal_reason_name(reason), associated_count);
}

struct zebra_evpn_l3mh_mac_debug_ctx {
	struct interface *acc_ifp;
	bool present;
};

static bool zebra_evpn_l3mh_mac_debug_cb(struct zebra_neigh *n, void *arg)
{
	struct zebra_evpn_l3mh_mac_debug_ctx *ctx = arg;

	zebra_evpn_l3mh_neigh_debug_transition(n, n->l3mh_state,
					       ctx->present ? "dynamic-mac-learn"
							    : "dynamic-mac-ageout",
					       n->l3mh_state,
					       ctx->present ? ZEBRA_L3MH_NEIGH_REMOVE_NONE
							    : ZEBRA_L3MH_NEIGH_REMOVE_MAC_LOSS,
					       ctx->acc_ifp);
	return false;
}

void zebra_evpn_l3vni_neigh_debug_mac_event(vni_t l3vni, const struct ethaddr *macaddr,
					    vlanid_t vid, struct interface *acc_ifp, bool present)
{
	struct zebra_evpn_l3mh_mac_debug_ctx ctx = {
		.acc_ifp = acc_ifp,
		.present = present,
	};
	struct zebra_evpn *zevpn;

	if (!IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
		return;

	zevpn = zebra_evpn_l3_neigh_sync_lookup(l3vni);
	if (!zevpn)
		return;

	zebra_l3_nidx_walk(zevpn, macaddr, vid, zebra_evpn_l3mh_mac_debug_cb, &ctx);
}

void zebra_evpn_l3vni_peer_backing_invalidate(vni_t vni, const esi_t *esi,
					      const struct ipaddr *origin)
{
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();
	struct zebra_l3mh_peer key = { .origin = *origin, .esi = *esi, .vni = vni };
	struct zebra_l3mh_peer *peer;
	struct zebra_neigh *n;
	char buf[ESI_STR_LEN];

	if (!zvrf || !zvrf->advertise_l3vni_neigh)
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_L3_NEIGH)
		zlog_debug("L3MH peer backing invalidated VNI %u ESI %s origin %pIA", vni,
			   esi_to_str(esi, buf, sizeof(buf)), origin);

	peer = zebra_l3mh_peers_find(&zebra_l3mh_peer_table, &key);
	if (!peer)
		return;
	frr_each (zebra_l3mh_peer_neighs, &peer->neighs, n) {
		if (n->l3mh_peer_rt1_lost)
			continue;

		n->l3mh_peer_rt1_lost = true;
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE))
			zebra_evpn_l3vni_peer_loss_probe(n);
	}
}

static void zebra_evpn_print_l3mh_neigh(const struct zebra_neigh *n,
					struct vty *vty, json_object *json)
{
	struct interface *expected_ifp;
	struct event *timer = n->hold_timer;
	const char *mac_ownership;
	const char *timer_state;
	const char *neigh_aging;
	const char *mac_aging;
	bool peer_present;
	uint32_t associated_count;
	char thread_buf[EVENT_TIMER_STRLEN];

	if (n->l3mh_state == ZEBRA_L3MH_NEIGH_NOT_MANAGED)
		return;

	expected_ifp = zebra_evpn_l3mh_neigh_expected_ifp(n);
	mac_ownership = zebra_evpn_neigh_compat_mac_ownership(n);
	timer_state = event_is_scheduled(timer) ? "peer-hold" : "inactive";
	if (event_is_scheduled(n->l3mh_down_timer)) {
		timer = n->l3mh_down_timer;
		timer_state = "down-peering";
	}
	peer_present = (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) && zebra_evpn_l3vni_has_peer(n)) ||
		       CHECK_FLAG(n->flags, ZEBRA_NEIGH_ALL_PEER_FLAGS);
	associated_count = zebra_evpn_neigh_compat_associated_count(n);
	neigh_aging = n->l3mh_state == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT ||
				      (n->l3mh_state == ZEBRA_L3MH_NEIGH_PEER_SYNC_PROTECTED &&
				       IS_ZEBRA_NEIGH_ACTIVE(n) && peer_present &&
				       !zebra_evpn_l3mh_probe_current(n))
			      ? "disabled"
			      : "platform-default";
	mac_aging = !strcmp(mac_ownership, "sync-static") ? "disabled" : "platform-default";

	if (!json) {
		vty_out(vty, " L3MH state: %s\n",
			zebra_evpn_l3mh_neigh_lifecycle_name(n->l3mh_state));
		vty_out(vty, " Peer present: %s\n",
			peer_present ? "yes" : "no");
		if (peer_present && !ipaddr_is_zero(&n->l3mh_peer_origin))
			vty_out(vty, " Peer origin: %pIA\n", &n->l3mh_peer_origin);
		if (peer_present && n->l3mh_peer_rt1_lost)
			vty_out(vty, " Peer RT-1 lost: yes\n");
		vty_out(vty, " MAC ownership: %s\n", mac_ownership);
		vty_out(vty, " Timer state: %s", timer_state);
		if (event_is_scheduled(timer))
			vty_out(vty, " (%s)",
				event_timer_to_hhmmss(thread_buf, sizeof(thread_buf), timer));
		vty_out(vty, "\n");
		vty_out(vty, " Forwarding model: bridge\n");
		vty_out(vty, " Expected interface: %s\n",
			expected_ifp ? expected_ifp->name : "-");
		vty_out(vty, " Generation: %u\n", n->l3mh_generation);
		vty_out(vty, " Last removal reason: %s\n",
			zebra_evpn_l3mh_neigh_removal_reason_name(n->l3mh_last_removal_reason));
		vty_out(vty, " Associated neighbors: %u\n",
			associated_count);
		vty_out(vty, " Neighbor aging: %s\n", neigh_aging);
		vty_out(vty, " MAC aging: %s\n", mac_aging);
		return;
	}

	json_object_boolean_true_add(json, "l3mhManaged");
	json_object_string_add(json, "l3mhState",
			       zebra_evpn_l3mh_neigh_lifecycle_name(n->l3mh_state));
	json_object_boolean_add(json, "peerPresent", peer_present);
	if (peer_present && !ipaddr_is_zero(&n->l3mh_peer_origin))
		json_object_string_addf(json, "peerOrigin", "%pIA", &n->l3mh_peer_origin);
	if (peer_present && n->l3mh_peer_rt1_lost)
		json_object_boolean_true_add(json, "peerRt1Lost");
	json_object_string_add(json, "macOwnership", mac_ownership);
	json_object_string_add(json, "timerState", timer_state);
	if (event_is_scheduled(timer))
		json_object_string_add(json, "timerRemaining",
				       event_timer_to_hhmmss(thread_buf, sizeof(thread_buf),
							     timer));
	json_object_string_add(json, "forwardingModel", "bridge");
	json_object_string_add(json, "expectedInterface",
			       expected_ifp ? expected_ifp->name : "-");
	json_object_int_add(json, "generation", n->l3mh_generation);
	json_object_string_add(json, "lastRemovalReason",
			       zebra_evpn_l3mh_neigh_removal_reason_name(
				       n->l3mh_last_removal_reason));
	json_object_int_add(json, "associatedNeighborCount", associated_count);
	json_object_string_add(json, "neighborAging", neigh_aging);
	json_object_string_add(json, "macAging", mac_aging);
}

void zebra_evpn_print_neigh(const struct zebra_neigh *n, void *ctxt, json_object *json)
{
	struct vty *vty;
	char buf1[ETHER_ADDR_STRLEN];
	char buf2[INET6_ADDRSTRLEN];
	const char *type_str;
	const char *state_str;
	bool flags_present = false;
	struct zebra_vrf *zvrf = NULL;
	struct timeval detect_start_time = {0, 0};
	char timebuf[MONOTIME_STRLEN];
	char thread_buf[EVENT_TIMER_STRLEN];
	time_t uptime;
	char up_str[MONOTIME_STRLEN];

	zvrf = zebra_vrf_get_evpn();
	if (!zvrf)
		return;

	uptime = monotime(NULL);
	uptime -= n->uptime;

	frrtime_to_interval(uptime, up_str, sizeof(up_str));

	ipaddr2str(&n->ip, buf2, sizeof(buf2));
	prefix_mac2str(&n->emac, buf1, sizeof(buf1));
	type_str = CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) ? "local" : "remote";
	state_str = IS_ZEBRA_NEIGH_ACTIVE(n) ? "active" : "inactive";
	vty = (struct vty *)ctxt;
	if (json == NULL) {
		bool sync_info = false;

		vty_out(vty, "IP: %s\n",
			ipaddr2str(&n->ip, buf2, sizeof(buf2)));
		vty_out(vty, " Type: %s\n", type_str);
		vty_out(vty, " State: %s\n", state_str);
		vty_out(vty, " Uptime: %s\n", up_str);
		vty_out(vty, " MAC: %s\n",
			prefix_mac2str(&n->emac, buf1, sizeof(buf1)));
		vty_out(vty, " VLAN: %d\n", n->zevpn->vid);
		vty_out(vty, " Sync-info:");
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE)) {
			vty_out(vty, " local-inactive");
			sync_info = true;
		}
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_PROXY)) {
			vty_out(vty, " peer-proxy");
			sync_info = true;
		}
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE)) {
			vty_out(vty, " peer-active");
			sync_info = true;
		}
		if (event_is_scheduled(n->hold_timer)) {
			vty_out(vty, " (ht: %s)",
				event_timer_to_hhmmss(thread_buf,
						      sizeof(thread_buf),
						      n->hold_timer));
			sync_info = true;
		}
		if (!sync_info)
			vty_out(vty, " -");
		vty_out(vty, "\n");
	} else {
		json_object_string_add(json, "uptime", up_str);
		json_object_string_add(json, "ip", buf2);
		json_object_string_add(json, "type", type_str);
		json_object_string_add(json, "state", state_str);
		json_object_string_add(json, "mac", buf1);
		json_object_int_add(json, "vlan", n->zevpn->vid);
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE))
			json_object_boolean_true_add(json, "localInactive");
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_PROXY))
			json_object_boolean_true_add(json, "peerProxy");
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ES_PEER_ACTIVE))
			json_object_boolean_true_add(json, "peerActive");
		if (event_is_scheduled(n->hold_timer))
			json_object_string_add(
				json, "peerActiveHold",
				event_timer_to_hhmmss(thread_buf,
						      sizeof(thread_buf),
						      n->hold_timer));
	}
	zebra_evpn_print_l3mh_neigh(n, vty, json);
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)) {
		if (n->mac && n->mac->es) {
			if (json)
				json_object_string_add(json, "remoteEs",
						       n->mac->es->esi_str);
			else
				vty_out(vty, " Remote ES: %s\n",
					n->mac->es->esi_str);
		} else if (!n->mac) {
			/* pure-L3 (no-L2VNI) neighbor sync: no remote VTEP */
			if (json)
				json_object_boolean_true_add(json, "l3NeighSync");
			else
				vty_out(vty, " L3 neighbor-sync\n");
		} else {
			if (json)
				json_object_string_addf(json, "remoteVtep", "%pIA", &n->r_vtep_ip);
			else
				vty_out(vty, " Remote VTEP: %pIA\n", &n->r_vtep_ip);
		}
	}
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_DEF_GW)) {
		if (!json) {
			vty_out(vty, " Flags: Default-gateway");
			flags_present = true;
		} else
			json_object_boolean_true_add(json, "defaultGateway");
	}
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG)) {
		if (!json) {
			vty_out(vty,
				flags_present ? " ,Router" : " Flags: Router");
			flags_present = true;
		}
	}
	if (json == NULL) {
		if (flags_present)
			vty_out(vty, "\n");
		vty_out(vty, " Local Seq: %u Remote Seq: %u\n", n->loc_seq,
			n->rem_seq);

		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_DUPLICATE)) {
			vty_out(vty, " Duplicate, detected at %s",
				time_to_string(n->dad_dup_detect_time,
					       timebuf));
		} else if (n->dad_count) {
			monotime_since(&n->detect_start_time,
				       &detect_start_time);
			if (detect_start_time.tv_sec <= zvrf->dad_time) {
				time_to_string(n->detect_start_time.tv_sec,
					       timebuf);
				vty_out(vty,
					" Duplicate detection started at %s, detection count %u\n",
					timebuf, n->dad_count);
			}
		}
	} else {
		json_object_int_add(json, "localSequence", n->loc_seq);
		json_object_int_add(json, "remoteSequence", n->rem_seq);
		json_object_int_add(json, "detectionCount", n->dad_count);
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_DUPLICATE))
			json_object_boolean_true_add(json, "isDuplicate");
		else
			json_object_boolean_false_add(json, "isDuplicate");
	}
}

void zebra_evpn_print_neigh_hdr(struct vty *vty, int addr_width, int r_vtep_width)
{
	vty_out(vty, "Flags: I=local-inactive, P=peer-active, X=peer-proxy\n");
	vty_out(vty, "%*s %-6s %-5s %-8s %-17s %*s %s\n", -addr_width, "Neighbor", "Type", "Flags",
		"State", "MAC", -r_vtep_width, "Remote ES/VTEP", "Seq #'s");
}

static char *zebra_evpn_print_neigh_flags(const struct zebra_neigh *n, char *flags_buf,
					  uint32_t flags_buf_sz)
{
	snprintf(flags_buf, flags_buf_sz, "%s%s%s",
			(n->flags & ZEBRA_NEIGH_ES_PEER_ACTIVE) ?
			"P" : "",
			(n->flags & ZEBRA_NEIGH_ES_PEER_PROXY) ?
			"X" : "",
			(n->flags & ZEBRA_NEIGH_LOCAL_INACTIVE) ?
			"I" : "");

	return flags_buf;
}

/*
 * Print neighbor hash entry - called for display of all neighbors.
 */
void zebra_evpn_print_neigh_hash(struct neigh_walk_ctx *wctx, const struct zebra_neigh *n,
				 int addr_width, int r_vtep_width)
{
	struct vty *vty;
	json_object *json_evpn = NULL, *json_row = NULL;
	char buf1[ETHER_ADDR_STRLEN];
	char buf2[INET6_ADDRSTRLEN];
	char addr_buf[INET6_ADDRSTRLEN];
	const char *state_str;
	char flags_buf[6];

	vty = wctx->vty;
	json_evpn = wctx->json;

	prefix_mac2str(&n->emac, buf1, sizeof(buf1));
	ipaddr2str(&n->ip, buf2, sizeof(buf2));
	state_str = IS_ZEBRA_NEIGH_ACTIVE(n) ? "active" : "inactive";
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
		if (wctx->flags & SHOW_REMOTE_NEIGH_FROM_VTEP)
			return;

		if (json_evpn == NULL) {
			vty_out(vty, "%*s %-6s %-5s %-8s %-17s %*s %u/%u\n", -addr_width, buf2,
				"local",
				zebra_evpn_print_neigh_flags(n, flags_buf, sizeof(flags_buf)),
				state_str, buf1, -r_vtep_width, "", n->loc_seq, n->rem_seq);
		} else {
			json_row = json_object_new_object();

			json_object_string_add(json_row, "type", "local");
			json_object_string_add(json_row, "state", state_str);
			json_object_string_add(json_row, "mac", buf1);
			if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_DEF_GW))
				json_object_boolean_true_add(json_row,
							     "defaultGateway");
			json_object_int_add(json_row, "localSequence",
					    n->loc_seq);
			json_object_int_add(json_row, "remoteSequence",
					    n->rem_seq);
			json_object_int_add(json_row, "detectionCount",
					    n->dad_count);
			if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_DUPLICATE))
				json_object_boolean_true_add(json_row,
							     "isDuplicate");
			else
				json_object_boolean_false_add(json_row,
							      "isDuplicate");
		}
		wctx->count++;
	} else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)) {
		if ((wctx->flags & SHOW_REMOTE_NEIGH_FROM_VTEP) &&
		    !ipaddr_is_same(&n->r_vtep_ip, &wctx->r_vtep_ip))
			return;

		if (json_evpn == NULL) {
			if ((wctx->flags & SHOW_REMOTE_NEIGH_FROM_VTEP)
			    && (wctx->count == 0))
				zebra_evpn_print_neigh_hdr(vty, addr_width, r_vtep_width);

			if (!n->mac)
				strlcpy(addr_buf, "l3-sync", sizeof(addr_buf));
			else if (n->mac->es == NULL)
				ipaddr2str(&n->r_vtep_ip, addr_buf, sizeof(addr_buf));

			vty_out(vty, "%*s %-6s %-5s %-8s %-17s %*s %u/%u\n", -addr_width, buf2,
				"remote",
				zebra_evpn_print_neigh_flags(n, flags_buf, sizeof(flags_buf)),
				state_str, buf1, -r_vtep_width,
				(n->mac && n->mac->es) ? n->mac->es->esi_str : addr_buf,
				n->loc_seq, n->rem_seq);
		} else {
			json_row = json_object_new_object();

			json_object_string_add(json_row, "type", "remote");
			json_object_string_add(json_row, "state", state_str);
			json_object_string_add(json_row, "mac", buf1);
			if (n->mac && n->mac->es)
				json_object_string_add(json_row, "remoteEs",
						       n->mac->es->esi_str);
			else if (!n->mac)
				json_object_boolean_true_add(json_row, "l3NeighSync");
			else
				json_object_string_addf(json_row, "remoteVtep", "%pIA",
							&n->r_vtep_ip);
			if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_DEF_GW))
				json_object_boolean_true_add(json_row,
							     "defaultGateway");
			json_object_int_add(json_row, "localSequence",
					    n->loc_seq);
			json_object_int_add(json_row, "remoteSequence",
					    n->rem_seq);
			json_object_int_add(json_row, "detectionCount",
					    n->dad_count);
			if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_DUPLICATE))
				json_object_boolean_true_add(json_row,
							     "isDuplicate");
			else
				json_object_boolean_false_add(json_row,
							      "isDuplicate");
		}
		wctx->count++;
	}

	if (json_evpn)
		json_object_object_add(json_evpn, buf2, json_row);
}

/*
 * Print neighbor hash entry in detail - called for display of all neighbors.
 */
void zebra_evpn_print_neigh_hash_detail(struct neigh_walk_ctx *wctx, const struct zebra_neigh *n)
{
	struct vty *vty;
	json_object *json_evpn = NULL, *json_row = NULL;
	char buf[INET6_ADDRSTRLEN];

	vty = wctx->vty;
	json_evpn = wctx->json;
	if (!n)
		return;

	ipaddr2str(&n->ip, buf, sizeof(buf));
	if (json_evpn)
		json_row = json_object_new_object();

	zebra_evpn_print_neigh(n, vty, json_row);

	if (json_evpn)
		json_object_object_add(json_evpn, buf, json_row);
}

void zebra_evpn_print_dad_neigh_hash(struct neigh_walk_ctx *ctxt, const struct zebra_neigh *nbr,
				     int addr_width, int r_vtep_width)
{
	if (!nbr)
		return;

	if (CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE))
		zebra_evpn_print_neigh_hash(ctxt, nbr, addr_width, r_vtep_width);
}

void zebra_evpn_print_dad_neigh_hash_detail(struct neigh_walk_ctx *ctxt,
					    const struct zebra_neigh *nbr)
{
	if (!nbr)
		return;

	if (CHECK_FLAG(nbr->flags, ZEBRA_NEIGH_DUPLICATE))
		zebra_evpn_print_neigh_hash_detail(ctxt, nbr);
}

void zebra_evpn_neigh_remote_macip_add(struct zebra_evpn *zevpn, struct zebra_vrf *zvrf,
				       const struct ipaddr *ipaddr, struct zebra_mac *mac,
				       struct ipaddr *vtep_ip, uint8_t flags, uint32_t seq)
{
	struct zebra_neigh *n;
	int update_neigh = 0;
	struct zebra_mac *old_mac = NULL;
	bool old_static = false;
	bool do_dad = false;
	bool is_dup_detect = false;
	bool is_router;
	bool is_old_mac_dup = false;

	assert(mac);
	is_router = !!CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_ROUTER_FLAG);

	/* Check if the remote neighbor itself is unknown or has a
	 * change. If so, create or update and then install the entry.
	 */
	n = zebra_evpn_neigh_lookup(zevpn, ipaddr);
	if (n) {
		/* Refresh entry */
		n->gr_refresh_time = monotime(NULL);
	}

	if (!n || !CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE) ||
	    is_router != !!CHECK_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG) ||
	    (memcmp(&n->emac, &mac->macaddr, sizeof(struct ethaddr)) != 0) ||
	    !ipaddr_is_same(&n->r_vtep_ip, vtep_ip) || seq != n->rem_seq)
		update_neigh = 1;

	if (update_neigh) {
		if (!n) {
			n = zebra_evpn_neigh_add(zevpn, ipaddr, &mac->macaddr,
						 mac, 0);
		} else {
			/* When host moves but changes its (MAC,IP)
			 * binding, BGP may install a MACIP entry that
			 * corresponds to "older" location of the host
			 * in transient situations (because {IP1,M1}
			 * is a different route from {IP1,M2}). Check
			 * the sequence number and ignore this update
			 * if appropriate.
			 */

			if (!zebra_evpn_neigh_is_bgp_seq_ok(
				    zevpn, n, &mac->macaddr, seq, false))
				return;
			if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
				old_static = zebra_evpn_neigh_is_static(n);
				if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
					zlog_debug(
						"sync->remote neigh vni %u ip %pIA mac %pEA seq %d f0x%x",
						n->zevpn->vni, &n->ip, &n->emac,
						seq, n->flags);
				if (IS_ZEBRA_NEIGH_ACTIVE(n))
					zebra_evpn_neigh_send_del_to_client(
						zevpn->vni, &n->ip, &n->emac,
						n->flags, n->state,
						false /*force*/);
				zebra_evpn_neigh_clear_sync_info(n);
			}
			if (memcmp(&n->emac, &mac->macaddr,
				   sizeof(struct ethaddr))
			    != 0) {
				/* update neigh list for macs */
				old_mac = n->mac;
				if (old_mac)
					is_old_mac_dup = CHECK_FLAG(old_mac->flags,
								    ZEBRA_MAC_DUPLICATE);
				zebra_evpn_local_neigh_deref_mac(n, false /* send_mac_update */);
				zebra_evpn_local_neigh_ref_mac(n, &mac->macaddr, mac,
							       false /* send_mac_update */);

				/* Check Neigh's current state is local
				 * (this is the case where neigh/host has  moved
				 * from L->R) and check previous detection
				 * started via local learning.
				 *
				 * RFC-7432: A PE/VTEP that detects a MAC
				 * mobilit event via local learning starts
				 * an M-second timer.
				 * VTEP-IP or seq. change along is not
				 * considered for dup. detection.
				 *
				 * Mobilty event scenario-B IP-MAC binding
				 * changed.
				 */
				if ((!CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE))
				    && n->dad_count)
					do_dad = true;
			}
		}

		/* Set "remote" forwarding info. */
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_ALL_LOCAL_FLAGS);
		n->r_vtep_ip = *vtep_ip;
		SET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);

		/* Set router flag (R-bit) to this Neighbor entry */
		if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_ROUTER_FLAG))
			SET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);
		else
			UNSET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);

		/* Check old or new MAC detected as duplicate,
		 * inherit duplicate flag to this neigh.
		 */
		if (zebra_evpn_ip_inherit_dad_from_mac(zvrf, is_old_mac_dup, mac, n)) {
			flog_warn(
				EC_ZEBRA_DUP_IP_INHERIT_DETECTED,
				"VNI %u: MAC %pEA IP %pIA detected as duplicate during remote update, inherit duplicate from MAC",
				zevpn->vni, &mac->macaddr, &n->ip);
		}

		/* Check duplicate address detection for IP */
		zebra_evpn_dup_addr_detect_for_neigh(zvrf, n, &n->r_vtep_ip, do_dad, &is_dup_detect,
						     false);
		/* Install the entry. */
		if (!is_dup_detect)
			zebra_evpn_rem_neigh_install(zevpn, n, old_static);
	}

	/* Update seq number. */
	n->rem_seq = seq;
}

int zebra_evpn_neigh_gw_macip_add(struct interface *ifp,
				  struct zebra_evpn *zevpn, struct ipaddr *ip,
				  struct zebra_mac *mac)
{
	struct zebra_neigh *n;

	assert(mac);

	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!n) {
		n = zebra_evpn_neigh_add(zevpn, ip, &mac->macaddr, mac, 0);
	} else {
		n->gr_refresh_time = monotime(NULL);

		/* The neighbor may exist bound to another MAC, e.g. as a
		 * remote neighbor created from a peer's route for the same
		 * (anycast) IP. Re-link it to the gateway MAC and reclaim
		 * it as local.
		 */
		if (n->mac != mac) {
			zebra_evpn_local_neigh_deref_mac(n, false /* send_mac_update */);
			zebra_evpn_local_neigh_ref_mac(n, &mac->macaddr, mac,
						       false /* send_mac_update */);
		}
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)) {
			zebra_evpn_neigh_uninstall(zevpn, n);
			UNSET_FLAG(n->flags, ZEBRA_NEIGH_REMOTE);
			memset(&n->r_vtep_ip.ip.addr, 0, sizeof(n->r_vtep_ip.ip));
		}
	}

	/* Set "local" forwarding info. */
	SET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL);
	ZEBRA_NEIGH_SET_ACTIVE(n);
	n->ifindex = ifp->ifindex;

	/* Only advertise in BGP if the knob is enabled */
	if (advertise_gw_macip_enabled(zevpn)) {

		SET_FLAG(n->flags, ZEBRA_NEIGH_DEF_GW);
		/* Set Router flag (R-bit) */
		if (ip->ipa_type == IPADDR_V6)
			SET_FLAG(n->flags, ZEBRA_NEIGH_ROUTER_FLAG);

		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"SVI %s(%u) L2-VNI %u, sending GW MAC %pEA IP %pIA add to BGP with flags 0x%x",
				ifp->name, ifp->ifindex, zevpn->vni,
				&mac->macaddr, ip, n->flags);

		zebra_evpn_neigh_send_add_to_client(
			zevpn->vni, ip, &n->emac, n->mac, n->flags, n->loc_seq);
	} else if (advertise_svi_macip_enabled(zevpn)) {

		SET_FLAG(n->flags, ZEBRA_NEIGH_SVI_IP);
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"SVI %s(%u) L2-VNI %u, sending SVI MAC %pEA IP %pIA add to BGP with flags 0x%x",
				ifp->name, ifp->ifindex, zevpn->vni,
				&mac->macaddr, ip, n->flags);

		zebra_evpn_neigh_send_add_to_client(
			zevpn->vni, ip, &n->emac, n->mac, n->flags, n->loc_seq);
	}

	return 0;
}

void zebra_evpn_neigh_remote_uninstall(struct zebra_evpn *zevpn,
				       struct zebra_vrf *zvrf,
				       struct zebra_neigh *n,
				       struct zebra_mac *mac,
				       const struct ipaddr *ipaddr)
{
	if (zvrf->dad_freeze && CHECK_FLAG(n->flags, ZEBRA_NEIGH_DUPLICATE)
	    && CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)
	    && (memcmp(n->emac.octet, mac->macaddr.octet, ETH_ALEN) == 0)) {
		struct interface *vlan_if;

		vlan_if = zevpn_map_to_svi(zevpn, true);
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"%s: IP %pIA (flags 0x%x intf %s) is remote and duplicate, read kernel for local entry",
				__func__, ipaddr, n->flags,
				vlan_if ? vlan_if->name : "Unknown");
		if (vlan_if)
			dplane_neigh_read_specific_ip(zvrf->zns, ipaddr, vlan_if);
	}

	/* When the MAC changes for an IP, it is possible the
	 * client may update the new MAC before trying to delete the
	 * "old" neighbor (as these are two different MACIP routes).
	 * Do the delete only if the MAC matches.
	 */
	if (!memcmp(n->emac.octet, mac->macaddr.octet, ETH_ALEN)) {
		if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL)) {
			zebra_evpn_sync_neigh_del(n);
		} else if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)) {
			zebra_evpn_neigh_uninstall(zevpn, n);
			zebra_evpn_neigh_del(zevpn, n);
			zebra_evpn_deref_ip2mac(zevpn, mac);
		}
	} else {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"%s: IP %pIA MAC %pEA (flags 0x%x) found doesn't match MAC %pEA, ignoring Neigh DEL",
				__func__, ipaddr, &n->emac, n->flags,
				&mac->macaddr);
	}
}

int zebra_evpn_neigh_del_ip(struct zebra_evpn *zevpn, const struct ipaddr *ip)
{
	struct zebra_neigh *n;
	struct zebra_mac *zmac;
	bool old_bgp_ready;
	bool new_bgp_ready;
	struct zebra_vrf *zvrf;

	/* If entry doesn't exist, nothing to do. */
	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!n)
		return 0;

	zmac = zebra_evpn_mac_lookup(zevpn, &n->emac);
	if (!zmac) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Trying to del a neigh %pIA without a mac %pEA on VNI %u",
				ip, &n->emac,
				zevpn->vni);

		return 0;
	}

	/* If it is a remote entry, the kernel has aged this out or someone has
	 * deleted it, it needs to be re-installed as FRR is the owner.
	 */
	if (CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)) {
		zebra_evpn_rem_neigh_install(zevpn, n, false /*was_static*/);
		return 0;
	}

	/* if this is a sync entry it cannot be dropped re-install it in
	 * the dataplane
	 */
	old_bgp_ready = zebra_evpn_neigh_is_ready_for_bgp(n);
	if (zebra_evpn_neigh_is_static(n)) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
			zlog_debug("re-add sync neigh vni %u ip %pIA mac %pEA 0x%x",
				   n->zevpn->vni, &n->ip, &n->emac,
				   n->flags);

		if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE))
			SET_FLAG(n->flags, ZEBRA_NEIGH_LOCAL_INACTIVE);
		/* inform-bgp about change in local-activity if any */
		new_bgp_ready = zebra_evpn_neigh_is_ready_for_bgp(n);
		zebra_evpn_neigh_send_add_del_to_client(n, old_bgp_ready,
							new_bgp_ready);

		/* re-install the entry in the kernel */
		zebra_evpn_sync_neigh_dp_install(n, false /* set_inactive */,
						 false /* force_clear_static */,
						 __func__);

		return 0;
	}

	zvrf = zevpn->vxlan_if->vrf->info;
	if (!zvrf) {
		zlog_debug("%s: VNI %u vrf lookup failed.", __func__,
			   zevpn->vni);
		return -1;
	}

	/* In case of freeze action, if local neigh is in duplicate state,
	 * Mark the Neigh as inactive before sending delete request to BGPd,
	 * If BGPd has remote entry, it will re-install
	 */
	if (zvrf->dad_freeze && CHECK_FLAG(n->flags, ZEBRA_NEIGH_DUPLICATE))
		ZEBRA_NEIGH_SET_INACTIVE(n);

	/* Remove neighbor from BGP. */
	zebra_evpn_neigh_send_del_to_client(zevpn->vni, &n->ip, &n->emac,
					    n->flags, n->state,
					    false /* force */);

	/* Delete this neighbor entry. */
	zebra_evpn_neigh_del(zevpn, n);

	/* see if the AUTO mac needs to be deleted */
	if (CHECK_FLAG(zmac->flags, ZEBRA_MAC_AUTO)
	    && !zebra_evpn_mac_in_use(zmac))
		zebra_evpn_mac_del(zevpn, zmac);

	return 0;
}
