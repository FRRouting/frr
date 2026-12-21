// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN Neighbor Data structures and definitions
 * These are "internal" to this function.
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 * Copyright (C) 2020 Volta Networks.
 */

#ifndef _ZEBRA_EVPN_NEIGH_H
#define _ZEBRA_EVPN_NEIGH_H

#include "lib/typesafe.h"
#include "lib/zclient.h"

#include "zebra/debug.h"

#include "zebra/zebra_evpn_base.h"
#include "zebra/zebra_evpn_mac.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct json_object json_object;
struct l2vni_walk_ctx;
struct zebra_l3mh_peer;
struct zebra_l3mh_port;
struct zebra_if;

PREDECL_DLIST(zebra_l3mh_peer_neighs);
PREDECL_DLIST(zebra_l3mh_port_neighs);

enum zebra_l3mh_neigh_lifecycle {
	ZEBRA_L3MH_NEIGH_NOT_MANAGED,
	ZEBRA_L3MH_NEIGH_LOCAL_DYNAMIC,
	ZEBRA_L3MH_NEIGH_PEER_SYNC_PROTECTED,
	ZEBRA_L3MH_NEIGH_HANDOFF_WAIT,
	ZEBRA_L3MH_NEIGH_VALIDATION_PENDING,
};

enum zebra_l3mh_neigh_removal_reason {
	ZEBRA_L3MH_NEIGH_REMOVE_NONE,
	ZEBRA_L3MH_NEIGH_REMOVE_PEER_WITHDRAW,
	ZEBRA_L3MH_NEIGH_REMOVE_INTERFACE_DOWN,
	ZEBRA_L3MH_NEIGH_REMOVE_MAC_LOSS,
	ZEBRA_L3MH_NEIGH_REMOVE_KERNEL_DELETE,
	ZEBRA_L3MH_NEIGH_REMOVE_CONFIG_CHANGE,
	ZEBRA_L3MH_NEIGH_REMOVE_AGEOUT,
	ZEBRA_L3MH_NEIGH_REMOVE_ADMIN,
};

enum zebra_l3mh_nud_event {
	ZEBRA_L3MH_NUD_IGNORE,
	ZEBRA_L3MH_NUD_LEARN,
	ZEBRA_L3MH_NUD_TRANSIENT,
	ZEBRA_L3MH_NUD_FAILED,
	ZEBRA_L3MH_NUD_DELETE,
};

static inline enum zebra_l3mh_nud_event zebra_evpn_l3mh_nud_classify(uint16_t state, bool deleted)
{
	if (deleted)
		return ZEBRA_L3MH_NUD_DELETE;
	if (state & ZEBRA_NEIGH_STATE_FAILED)
		return ZEBRA_L3MH_NUD_FAILED;
	if (state &
	    (ZEBRA_NEIGH_STATE_INCOMPLETE | ZEBRA_NEIGH_STATE_DELAY | ZEBRA_NEIGH_STATE_PROBE))
		return ZEBRA_L3MH_NUD_TRANSIENT;
	if (state & (ZEBRA_NEIGH_STATE_REACHABLE | ZEBRA_NEIGH_STATE_STALE |
		     ZEBRA_NEIGH_STATE_NOARP | ZEBRA_NEIGH_STATE_PERMANENT))
		return ZEBRA_L3MH_NUD_LEARN;
	return ZEBRA_L3MH_NUD_IGNORE;
}

/* Validate transitions among the currently recorded binding states. */
static inline bool zebra_evpn_l3mh_neigh_transition_valid(enum zebra_l3mh_neigh_lifecycle current,
							  enum zebra_l3mh_neigh_lifecycle next)
{
	if ((unsigned int)current > ZEBRA_L3MH_NEIGH_VALIDATION_PENDING ||
	    (unsigned int)next > ZEBRA_L3MH_NEIGH_VALIDATION_PENDING)
		return false;
	if (next == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT)
		return current == ZEBRA_L3MH_NEIGH_LOCAL_DYNAMIC ||
		       current == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT ||
		       current == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING;
	if (next == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING)
		return current == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT ||
		       current == ZEBRA_L3MH_NEIGH_PEER_SYNC_PROTECTED ||
		       current == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING;
	return true;
}

#define IS_ZEBRA_NEIGH_ACTIVE(n) (n->state == ZEBRA_NEIGH_ACTIVE)

#define IS_ZEBRA_NEIGH_INACTIVE(n) (n->state == ZEBRA_NEIGH_INACTIVE)

#define ZEBRA_NEIGH_SET_ACTIVE(n) n->state = ZEBRA_NEIGH_ACTIVE

#define ZEBRA_NEIGH_SET_INACTIVE(n) n->state = ZEBRA_NEIGH_INACTIVE

/*
 * Neighbor hash table.
 *
 * This table contains the neighbors (IP to MAC bindings) pertaining to
 * this VNI. This includes local neighbors learnt on the attached VLAN
 * device that maps to this VNI as well as remote neighbors learnt and
 * installed by BGP.
 * Local neighbors will be known against the VLAN device (SVI); however,
 * it is sufficient for zebra to maintain against the VNI. The correct
 * VNI will be obtained as zebra maintains the mapping (of VLAN to VNI).
 */
struct zebra_neigh {
	struct zebra_neigh_db_item znd_item;

	/* IP address. */
	struct ipaddr ip;

	/* MAC address. */
	struct ethaddr emac;

	/* Back pointer to MAC. Only applicable to hosts in a L2-VNI. */
	struct zebra_mac *mac;

	/* Underlying interface. */
	ifindex_t ifindex;

	struct zebra_evpn *zevpn;

	/* VLAN / Ethernet Tag (ETAG) of the bridge domain that owns this
	 * neighbor. Used by the L3VNI-keyed neighbor-sync container to
	 * originate the correct per-SVI ETAG and to tear down per-BD.
	 */
	vlanid_t eth_tag;

	/* ES bond and bridge for a pure-L3 static neighbor's MAC pin. A held
	 * peer can record a desired bond alone until its pin is installed.
	 */
	ifindex_t sync_mac_ifindex;
	uint32_t sync_mac_seq;
	bool sync_mac_confirmed;
	ifindex_t sync_mac_bridge_ifindex;

	/* Recorded binding for a local or peer-synced pure-L3 neighbor. */
	enum zebra_l3mh_neigh_lifecycle l3mh_state;
	enum zebra_l3mh_neigh_removal_reason l3mh_last_removal_reason;
	struct ethaddr l3mh_expected_mac;
	esi_t l3mh_expected_esi;
	ifindex_t l3mh_expected_ifindex;
	vlanid_t l3mh_expected_eth_tag;
	uint32_t l3mh_generation;
	uint32_t l3mh_probe_seq;
	uint32_t l3mh_probe_generation;
	uint32_t l3mh_check_seq;
	uint32_t l3mh_repair_seq;
	uint16_t l3mh_check_state;
	bool l3mh_check_deleted;
	bool l3mh_check_reprobe;
	bool l3mh_check_retried;
	bool l3mh_check_repair;
	bool l3mh_validation_repair_attempted;
	bool l3mh_validation_loss_pending;
	uint32_t l3mh_down_generation;
	struct event *l3mh_down_timer;
	struct ipaddr l3mh_peer_origin; /* Advertising PE, separate from forwarding. */
	bool l3mh_peer_rt1_lost;
	bool l3mh_validation_learned;
	struct zebra_l3mh_peer *l3mh_peer;
	struct zebra_l3mh_peer_neighs_item l3mh_peer_item;
	struct zebra_l3mh_port *l3mh_port;
	struct zebra_l3mh_port_neighs_item l3mh_port_item;

	/* Refcnt - Only used by SVD neighs currently */
	uint32_t refcnt;

	uint32_t flags;
#define ZEBRA_NEIGH_LOCAL 0x01
#define ZEBRA_NEIGH_REMOTE 0x02
#define ZEBRA_NEIGH_REMOTE_NH 0x04 /* neigh entry for remote vtep */
/* Neighbor is an EVPN default gateway (SVI IP); it is advertised with
 * the Default Gateway extended community.
 */
#define ZEBRA_NEIGH_DEF_GW 0x08
#define ZEBRA_NEIGH_ROUTER_FLAG 0x10
#define ZEBRA_NEIGH_DUPLICATE 0x20
#define ZEBRA_NEIGH_SVI_IP 0x40
/* rxed from an ES peer */
#define ZEBRA_NEIGH_ES_PEER_ACTIVE 0x80
/* rxed from an ES peer as a proxy advertisement */
#define ZEBRA_NEIGH_ES_PEER_PROXY 0x100
/* We have not been able to independently establish that the host
 * is local connected
 */
#define ZEBRA_NEIGH_LOCAL_INACTIVE 0x200
/* Saved NTF_ROUTER of the peer's copy while a local learn overlays it. */
#define ZEBRA_NEIGH_ES_PEER_ROUTER 0x400
#define ZEBRA_NEIGH_ALL_LOCAL_FLAGS                                            \
	(ZEBRA_NEIGH_LOCAL | ZEBRA_NEIGH_LOCAL_INACTIVE)
#define ZEBRA_NEIGH_ALL_PEER_FLAGS                                             \
	(ZEBRA_NEIGH_ES_PEER_PROXY | ZEBRA_NEIGH_ES_PEER_ACTIVE)

	enum zebra_neigh_state state;

	/* Remote VTEP IP - applicable only for remote neighbors. */
	struct ipaddr r_vtep_ip;

	/*
	 * Mobility sequence numbers associated with this entry. The rem_seq
	 * represents the sequence number from the client (BGP) for the most
	 * recent add or update of this entry while the loc_seq represents
	 * the sequence number informed (or to be informed) by zebra to BGP
	 * for this entry.
	 */
	uint32_t rem_seq;
	uint32_t loc_seq;

	/* Saved ESI of the peer's copy while a local learn overlays it. */
	esi_t rem_esi;

	/* list of hosts pointing to this remote NH entry */
	struct host_rb_tree_entry host_rb;

	/* Duplicate ip detection */
	uint32_t dad_count;

	struct event *dad_ip_auto_recovery_timer;

	struct timeval detect_start_time;

	time_t dad_dup_detect_time;

	time_t uptime;
	/* used for ageing out the PEER_ACTIVE flag */
	struct event *hold_timer;

	/*
	 * Timestamp of when this entry was created/refreshed.
	 * This field is used to do GR stale entry cleanup
	 */
	uint64_t gr_refresh_time;
};

/* Keep the slot occupied through cancellation until its result arrives. */
static inline bool zebra_evpn_l3mh_probe_begin(struct zebra_neigh *n, uint32_t seq)
{
	if (!seq || !n->l3mh_generation || n->l3mh_probe_seq)
		return false;
	n->l3mh_probe_seq = seq;
	n->l3mh_probe_generation = n->l3mh_generation;
	return true;
}

static inline void zebra_evpn_l3mh_probe_cancel(struct zebra_neigh *n)
{
	n->l3mh_probe_generation = 0;
}

static inline bool zebra_evpn_l3mh_probe_current(const struct zebra_neigh *n)
{
	return n->l3mh_probe_generation && n->l3mh_probe_generation == n->l3mh_generation;
}

static inline bool zebra_evpn_l3mh_probe_complete(struct zebra_neigh *n, uint32_t seq, bool success)
{
	if (!seq || n->l3mh_probe_seq != seq)
		return false;
	n->l3mh_probe_seq = 0;
	if (success && zebra_evpn_l3mh_probe_current(n))
		return true;
	zebra_evpn_l3mh_probe_cancel(n);
	return false;
}

static inline void zebra_evpn_l3mh_down_cancel(struct zebra_neigh *n)
{
	if (n->l3mh_down_timer)
		event_cancel(&n->l3mh_down_timer);
	n->l3mh_down_generation = 0;
}

/* Record the ES attachment. A missing ESI clears the binding. */
static inline void zebra_evpn_l3mh_neigh_record(struct zebra_neigh *n,
						enum zebra_l3mh_neigh_lifecycle next,
						ifindex_t ifindex, const esi_t *esi)
{
	struct ethaddr mac = {};
	esi_t expected_esi = {};
	vlanid_t eth_tag = 0;

	if (esi) {
		mac = n->emac;
		expected_esi = *esi;
		eth_tag = n->eth_tag;
	} else {
		next = ZEBRA_L3MH_NEIGH_NOT_MANAGED;
		ifindex = 0;
	}

	if (!zebra_evpn_l3mh_neigh_transition_valid(n->l3mh_state, next))
		return;

	if (n->l3mh_state == next && n->l3mh_expected_ifindex == ifindex &&
	    n->l3mh_expected_eth_tag == eth_tag &&
	    !memcmp(&n->l3mh_expected_mac, &mac, sizeof(mac)) &&
	    !memcmp(&n->l3mh_expected_esi, &expected_esi, sizeof(expected_esi)))
		return;

	zebra_evpn_l3mh_down_cancel(n);
	/* Port-up can reuse a read already checking the same retained slot. */
	if (!(n->l3mh_state == ZEBRA_L3MH_NEIGH_HANDOFF_WAIT &&
	      next == ZEBRA_L3MH_NEIGH_VALIDATION_PENDING && n->l3mh_check_repair))
		n->l3mh_check_seq = 0;
	n->l3mh_check_reprobe = false;
	n->l3mh_state = next;
	n->l3mh_validation_learned = false;
	n->l3mh_validation_repair_attempted = false;
	n->l3mh_validation_loss_pending = false;
	n->l3mh_last_removal_reason = ZEBRA_L3MH_NEIGH_REMOVE_NONE;
	n->l3mh_expected_mac = mac;
	n->l3mh_expected_esi = expected_esi;
	n->l3mh_expected_ifindex = ifindex;
	n->l3mh_expected_eth_tag = eth_tag;
	if (++n->l3mh_generation == 0)
		n->l3mh_generation++;
}

static inline void zebra_evpn_l3mh_neigh_record_local(struct zebra_neigh *n, ifindex_t ifindex,
						      const esi_t *esi)
{
	zebra_evpn_l3mh_neigh_record(n, ZEBRA_L3MH_NEIGH_LOCAL_DYNAMIC, ifindex, esi);
}

static inline bool zebra_evpn_l3mh_down_begin(struct zebra_neigh *n, struct event_loop *loop,
					      uint32_t duration, void (*expire)(struct event *))
{
	if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL) || !IS_ZEBRA_NEIGH_ACTIVE(n) ||
	    !n->l3mh_expected_ifindex ||
	    (n->l3mh_state != ZEBRA_L3MH_NEIGH_LOCAL_DYNAMIC &&
	     n->l3mh_state != ZEBRA_L3MH_NEIGH_VALIDATION_PENDING))
		return false;

	zebra_evpn_l3mh_probe_cancel(n);
	zebra_evpn_l3mh_neigh_record(n, ZEBRA_L3MH_NEIGH_HANDOFF_WAIT, n->l3mh_expected_ifindex,
				     &n->l3mh_expected_esi);
	n->l3mh_down_generation = n->l3mh_generation;
	event_add_timer(loop, expire, n, duration, &n->l3mh_down_timer);
	return true;
}

static inline bool zebra_evpn_l3mh_down_expire(struct zebra_neigh *n)
{
	/* Dispatch clears the timer reference. A scheduled timer belongs to a new hold. */
	if (event_is_scheduled(n->l3mh_down_timer) ||
	    n->l3mh_state != ZEBRA_L3MH_NEIGH_HANDOFF_WAIT ||
	    !n->l3mh_down_generation || n->l3mh_down_generation != n->l3mh_generation)
		return false;

	n->l3mh_down_generation = 0;
	return true;
}

static inline bool zebra_neigh_cmp(const struct zebra_neigh *n1, const struct zebra_neigh *n2)
{
	return ipaddr_cmp(&n1->ip, &n2->ip);
}

static inline uint32_t zebra_neigh_hash(const struct zebra_neigh *n)
{
	return ipaddr_hash(&n->ip);
}


DECLARE_HASH(zebra_neigh_db, struct zebra_neigh, znd_item, zebra_neigh_cmp, zebra_neigh_hash);

/*
 * Context for neighbor hash walk - used by callbacks.
 */
struct neigh_walk_ctx {
	struct zebra_evpn *zevpn; /* VNI hash */

	uint32_t flags;
#define DEL_LOCAL_NEIGH 0x1
#define DEL_REMOTE_NEIGH 0x2
#define DEL_ALL_NEIGH		    (DEL_LOCAL_NEIGH | DEL_REMOTE_NEIGH)
#define SHOW_REMOTE_NEIGH_FROM_VTEP 0x8

	struct ipaddr r_vtep_ip; /* To walk neighbors from specific VTEP */

	struct vty *vty;	  /* Used by VTY handlers */
	uint32_t count;		  /* Used by VTY handlers */
	struct json_object *json; /* Used for JSON Output */
	bool gr_stale_cleanup;	  /* Used for cleaning up stale entries after GR
				   */
	uint64_t gr_cleanup_time;
};

/**************************** SYNC neigh handling **************************/
static inline bool zebra_evpn_neigh_is_static(struct zebra_neigh *neigh)
{
	return !!(neigh->flags & ZEBRA_NEIGH_ALL_PEER_FLAGS);
}

static inline bool zebra_evpn_neigh_is_ready_for_bgp(struct zebra_neigh *n)
{
	bool mac_ready;
	bool neigh_ready;

	/* A neighbor that is not linked to a MAC (transiently, while
	 * being re-linked) is not advertisable.
	 */
	mac_ready = n->mac && (n->mac->flags & ZEBRA_MAC_LOCAL);
	neigh_ready =
		((n->flags & ZEBRA_NEIGH_LOCAL) && IS_ZEBRA_NEIGH_ACTIVE(n)
		 && (!(n->flags & ZEBRA_NEIGH_LOCAL_INACTIVE)
		     || (n->flags & ZEBRA_NEIGH_ES_PEER_ACTIVE)))
			? true
			: false;

	return mac_ready && neigh_ready;
}

static inline void zebra_evpn_neigh_stop_hold_timer(struct zebra_neigh *n)
{
	if (!event_is_scheduled(n->hold_timer))
		return;

	if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
		zlog_debug("sync-neigh vni %u ip %pIA mac %pEA 0x%x hold stop",
			   n->zevpn->vni, &n->ip, &n->emac, n->flags);
	event_cancel(&n->hold_timer);
}

void zebra_evpn_sync_neigh_static_chg(struct zebra_neigh *n, bool old_n_static,
				      bool new_n_static, bool defer_n_dp,
				      bool defer_mac_dp, const char *caller);

static inline bool zebra_evpn_neigh_clear_sync_info(struct zebra_neigh *n)
{
	bool old_n_static = false;
	bool new_n_static = false;

	if (n->flags & ZEBRA_NEIGH_ALL_PEER_FLAGS) {
		if (IS_ZEBRA_DEBUG_EVPN_MH_NEIGH)
			zlog_debug("sync-neigh vni %u ip %pIA mac %pEA 0x%x clear",
				   n->zevpn->vni, &n->ip, &n->emac, n->flags);

		old_n_static = zebra_evpn_neigh_is_static(n);
		UNSET_FLAG(n->flags, ZEBRA_NEIGH_ALL_PEER_FLAGS);
		new_n_static = zebra_evpn_neigh_is_static(n);
		if (old_n_static != new_n_static)
			zebra_evpn_sync_neigh_static_chg(
				n, old_n_static, new_n_static,
				true /*defer_dp)*/, false /*defer_mac_dp*/,
				__func__);
	}
	zebra_evpn_neigh_stop_hold_timer(n);

	/* if the neigh static flag changed inform that a dp
	 * re-install maybe needed
	 */
	return old_n_static != new_n_static;
}

int remote_neigh_count(struct zebra_mac *zmac);

int neigh_list_cmp(void *p1, void *p2);
uint32_t num_dup_detected_neighs(struct zebra_evpn *zevpn);
void zebra_evpn_find_neigh_addr_width(const struct zebra_neigh_db_head *table,
				      int *restrict addr_width, int *restrict r_vtep_width);
int remote_neigh_count(struct zebra_mac *zmac);
int zebra_evpn_rem_neigh_install(struct zebra_evpn *zevpn,
				 struct zebra_neigh *n, bool was_static);
void zebra_evpn_install_neigh_hash(struct zebra_evpn *zevpn, struct zebra_neigh *n);
int zebra_evpn_neigh_uninstall(struct zebra_evpn *zevpn, struct zebra_neigh *n);
int zebra_evpn_neigh_send_add_to_client(vni_t vni, const struct ipaddr *ip,
					const struct ethaddr *macaddr,
					struct zebra_mac *zmac,
					uint32_t neigh_flags, uint32_t seq);
int zebra_evpn_neigh_send_del_to_client(vni_t vni, struct ipaddr *ip,
					struct ethaddr *macaddr, uint32_t flags,
					int state, bool force);
bool zebra_evpn_neigh_is_bgp_seq_ok(struct zebra_evpn *zevpn,
				    struct zebra_neigh *n,
				    const struct ethaddr *macaddr, uint32_t seq,
				    bool sync);
int zebra_evpn_neigh_del(struct zebra_evpn *zevpn, struct zebra_neigh *n);
void zebra_evpn_sync_neigh_del(struct zebra_neigh *n);
struct zebra_neigh *zebra_evpn_proc_sync_neigh_update(
	struct zebra_evpn *zevpn, struct zebra_neigh *n, uint16_t ipa_len,
	const struct ipaddr *ipaddr, uint8_t flags, uint32_t seq,
	const esi_t *esi, struct zebra_mac *mac);
void zebra_evpn_neigh_del_all(struct zebra_evpn *zevpn, int uninstall, int upd_client,
			      uint32_t flags, struct l2vni_walk_ctx *l2_wctx);
struct zebra_neigh *zebra_evpn_neigh_lookup(struct zebra_evpn *zevpn,
					    const struct ipaddr *ip);

int zebra_evpn_rem_neigh_install(struct zebra_evpn *zevpn,
				 struct zebra_neigh *n, bool was_static);
void zebra_evpn_process_neigh_on_remote_mac_add(struct zebra_evpn *zevpn,
						struct zebra_mac *zmac);
void zebra_evpn_process_neigh_on_local_mac_del(struct zebra_evpn *zevpn,
					       struct zebra_mac *zmac);
void zebra_evpn_process_neigh_on_local_mac_change(struct zebra_evpn *zevpn,
						  struct zebra_mac *zmac,
						  bool seq_change,
						  bool es_change);
void zebra_evpn_process_neigh_on_remote_mac_del(struct zebra_evpn *zevpn,
						struct zebra_mac *zmac);
int zebra_evpn_local_neigh_update(struct zebra_evpn *zevpn,
				  struct interface *ifp,
				  const struct ipaddr *ip,
				  const struct ethaddr *macaddr, bool is_router,
				  bool local_inactive, bool dp_static);
int zebra_evpn_l3vni_local_neigh_update(struct interface *ifp, struct interface *br_if,
					const struct ipaddr *ip, const struct ethaddr *macaddr,
					uint16_t nud_state, bool is_own, bool is_router,
					bool replay, bool became_usable);
int zebra_evpn_l3vni_local_neigh_del(struct interface *ifp, const struct ipaddr *ip,
				     enum zebra_l3mh_nud_event event);
struct zebra_dplane_ctx;
bool zebra_evpn_l3vni_neigh_start_probe(struct zebra_neigh *n, const struct interface *ifp);
bool zebra_evpn_l3vni_neigh_start_down_timer(struct zebra_neigh *n);
void zebra_evpn_l3vni_neigh_port_down(struct zebra_if *zif);
void zebra_evpn_l3vni_neigh_port_up(struct zebra_if *zif);
bool zebra_evpn_l3vni_neigh_probe_result(const struct zebra_dplane_ctx *ctx);
void zebra_evpn_l3vni_neigh_flush(struct zebra_evpn *zevpn);
void zebra_evpn_l3vni_neigh_flush_all(void);
void zebra_evpn_l3vni_neigh_terminate(void);
void zebra_evpn_l3vni_neigh_handoff_bd(vni_t l3vni, vlanid_t vid, struct zebra_evpn *l2zevpn,
				       struct interface *svi_ifp);
void zebra_evpn_l2vni_neigh_handoff_to_l3(struct zebra_evpn *l2zevpn, struct interface *svi_ifp);
void zebra_evpn_l3vni_neigh_readvertise_mac(vni_t l3vni, const struct ethaddr *macaddr,
					    vlanid_t vid);
void zebra_evpn_l3vni_neigh_debug_mac_event(vni_t l3vni, const struct ethaddr *macaddr,
					    vlanid_t vid, struct interface *acc_ifp, bool present);
void zebra_evpn_l3vni_neigh_readvertise_bd(vni_t l3vni, vlanid_t vid);
void zebra_evpn_l3vni_remote_neigh_add(vni_t vni, const struct ipaddr *ip,
				       const struct ethaddr *macaddr, vlanid_t eth_tag,
				       uint32_t seq, const esi_t *esi, const struct ipaddr *origin,
				       uint8_t flags);
void zebra_evpn_l3vni_peer_backing_invalidate(vni_t vni, const esi_t *esi,
					      const struct ipaddr *origin);
void zebra_evpn_l3vni_remote_neigh_del(struct zebra_evpn *zevpn, const struct ipaddr *ip,
				       const struct ethaddr *macaddr, vlanid_t eth_tag);
void zebra_evpn_l3vni_remote_neigh_reinstall_bd(vni_t l3vni, vlanid_t vid);
void zebra_evpn_l3vni_svi_vrf_change(struct interface *ifp, vrf_id_t old_vrf_id);
void zebra_evpn_l3vni_svi_addr_add(struct interface *ifp);
void zebra_evpn_l3vni_sync_mac_result(const struct zebra_dplane_ctx *ctx);
bool zebra_evpn_l3vni_sync_mac_event(vni_t vni, const struct interface *bond,
				     const struct interface *br_if, const struct ethaddr *mac,
				     vlanid_t vid, bool deleted);
bool zebra_evpn_l3vni_neigh_check_loss(struct interface *ifp, ns_id_t ns_id,
				       const struct ipaddr *ip, uint16_t state, bool deleted);
void zebra_evpn_l3vni_neigh_check_result(const struct zebra_dplane_ctx *ctx);
ifindex_t zebra_evpn_l3vni_sync_mac_ifindex(vni_t l3vni, const struct ethaddr *mac, vlanid_t vid,
					    const struct interface *br_if);
int zebra_evpn_remote_neigh_update(struct zebra_evpn *zevpn, struct interface *ifp,
				   const struct ipaddr *ip, const struct ethaddr *macaddr,
				   uint16_t state, bool is_router);
void zebra_evpn_send_neigh_to_client(struct zebra_evpn *zevpn);
void zebra_evpn_clear_dup_neigh_hash(struct zebra_evpn *zevpn, struct zebra_neigh *n);
const char *
zebra_evpn_l3mh_neigh_lifecycle_name(enum zebra_l3mh_neigh_lifecycle state);
const char *zebra_evpn_l3mh_neigh_removal_reason_name(
	enum zebra_l3mh_neigh_removal_reason reason);
void zebra_evpn_print_neigh(const struct zebra_neigh *n, void *ctxt, json_object *json);
void zebra_evpn_print_neigh_hash(struct neigh_walk_ctx *ctx, const struct zebra_neigh *n,
				 int addr_width, int r_vtep_width);
void zebra_evpn_print_neigh_hdr(struct vty *vty, int addr_width, int r_vtep_width);
void zebra_evpn_print_neigh_hash_detail(struct neigh_walk_ctx *ctx, const struct zebra_neigh *n);
void zebra_evpn_print_dad_neigh_hash(struct neigh_walk_ctx *ctx, const struct zebra_neigh *n,
				     int addr_width, int r_vtep_width);
void zebra_evpn_print_dad_neigh_hash_detail(struct neigh_walk_ctx *ctx,
					    const struct zebra_neigh *n);
void zebra_evpn_neigh_remote_macip_add(struct zebra_evpn *zevpn, struct zebra_vrf *zvrf,
				       const struct ipaddr *ipaddr, struct zebra_mac *mac,
				       struct ipaddr *vtep_ip, uint8_t flags, uint32_t seq);
int zebra_evpn_neigh_gw_macip_add(struct interface *ifp,
				  struct zebra_evpn *zevpn, struct ipaddr *ip,
				  struct zebra_mac *mac);
void zebra_evpn_neigh_remote_uninstall(struct zebra_evpn *zevpn,
				       struct zebra_vrf *zvrf,
				       struct zebra_neigh *n,
				       struct zebra_mac *mac,
				       const struct ipaddr *ipaddr);
int zebra_evpn_neigh_del_ip(struct zebra_evpn *zevpn, const struct ipaddr *ip);


#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_EVPN_NEIGH_H */
