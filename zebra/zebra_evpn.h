// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN Data structures and definitions
 * These are "internal" to this function.
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 * Copyright (C) 2020 Volta Networks.
 */

#ifndef _ZEBRA_EVPN_H
#define _ZEBRA_EVPN_H

#include "lib/linklist.h"
#include "lib/hash.h"
#include "lib/bitfield.h"
#include "lib/prefix.h"
#include "lib/json.h"
#include "lib/if.h"

#include "zebra/interface.h"
#include "zebra/zebra_vxlan_if.h"
#include "zebra/zebra_evpn_base.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Private Structure to pass callback data for hash iterator */
struct zebra_evpn_show {
	struct vty *vty;
	json_object *json;
	struct zebra_vrf *zvrf;
	bool use_json;
};

/*
 * VTEP info
 *
 * Right now, this just has each remote VTEP's IP address.
 */
struct zebra_vtep {
	/* Remote IP. */
	struct ipaddr vtep_ip;
	/* Flood mode (one of enum vxlan_flood_control) based on the PMSI
	 * tunnel type advertised by the remote VTEP
	 */
	int flood_control;

	uint32_t flags;
#define ZEBRA_VTEP_FPM_SENT  (1 << 0) /* Flood entry sent to the FPM. */
#define ZEBRA_VTEP_INSTALLED (1 << 1) /* Flood entry installed. */

	/*
	 * Access VLAN the flood entry was installed with (0 when the bridge
	 * is not VLAN-aware): removed with the same one.
	 */
	vlanid_t vid;

	/* Links. */
	struct zebra_vtep *next;
	struct zebra_vtep *prev;

	/*
	 * Timestamp of when this entry was created/refreshed.
	 * This field is used to do GR stale entry cleanup
	 */
	uint64_t gr_refresh_time;
	/* Last RT-3 refresh; retained kernel HREP entries leave this unset. */
	struct timeval gr_imet_refresh_time;
};

#define ZEBRA_VTEP_IMET_PRESENT (1 << 2) /* remote RT-3 is present */
#define ZEBRA_VTEP_RETAINED	(1 << 3) /* retained after IMET withdraw or GR */
#define ZEBRA_VTEP_SWEEP_ORPHAN (1 << 4) /* transient, set during vtep sweep */

/* for parsing evpn and vni contexts */
struct zebra_from_svi_param {
	struct interface *br_if;
	struct interface *svi_if;
	struct interface *ret_ifp;
	struct zebra_if *zif;
	struct zebra_evpn *zevpn;
	struct zebra_l3vni *zl3vni;
	uint8_t bridge_vlan_aware;
	vlanid_t vid;
};

struct interface *zvni_map_to_svi(vlanid_t vid, struct interface *br_if);

/*
 * This function is called whenever a remote neigh is to be installed or
 * removed.
 * At the time of remote neigh istalltion, if the ifp is oper down,
 * the remote neigh will not be installed. However, at the time of
 * remote neigh uninstall, neigh will be uninstalled even if ifp is
 * oper down. Caller must set check_oper_state = true at the time of
 * installation and `false` during removal.
 */
static inline struct interface *zevpn_map_to_svi(struct zebra_evpn *zevpn, bool check_oper_state)
{
	struct interface *ifp;
	struct zebra_if *zif = NULL;
	struct zebra_vxlan_vni *vni;

	ifp = zevpn->vxlan_if;
	if (!ifp)
		return NULL;
	zif = ifp->info;
	if (!zif)
		return NULL;
	vni = zebra_vxlan_if_vni_find(zif, zevpn->vni);
	if (!vni)
		return NULL;
	/*
	 * Caller has asked to check operation state of interface and
	 * interface is operationally down. We're done.
	 */
	if (check_oper_state && !if_is_operative(ifp))
		return NULL;

	/* If not mapped to a bridge, we're done. */
	if (!zif->brslave_info.br_if)
		return NULL;

	return zvni_map_to_svi(vni->access_vlan, zif->brslave_info.br_if);
}

struct l2vni_walk_ctx {
	bool gr_stale_cleanup;
	uint64_t gr_cleanup_time;
	struct timeval gr_imet_cleanup_time;
};

int advertise_gw_macip_enabled(struct zebra_evpn *zevpn);
int advertise_svi_macip_enabled(struct zebra_evpn *zevpn);
void zebra_evpn_print(struct zebra_evpn *zevpn, void **ctxt);
void zebra_evpn_print_hash(struct hash_bucket *bucket, void *ctxt[]);
void zebra_evpn_print_hash_detail(struct hash_bucket *bucket, void *data);
int zebra_evpn_add_macip_for_intf(struct interface *ifp,
				  struct zebra_evpn *zevpn);
int zebra_evpn_del_macip_for_intf(struct interface *ifp,
				  struct zebra_evpn *zevpn);
int zebra_evpn_advertise_subnet(struct zebra_evpn *zevpn, struct interface *ifp,
				int advertise);
int zebra_evpn_gw_macip_add(struct interface *ifp, struct zebra_evpn *zevpn,
			    struct ethaddr *macaddr, struct ipaddr *ip);
struct connected *zebra_evpn_svi_ip_lookup(struct zebra_evpn *zevpn, const struct ipaddr *ip);
int zebra_evpn_gw_macip_del(struct interface *ifp, struct zebra_evpn *zevpn,
			    struct ipaddr *ip);
void zebra_evpn_gw_macip_del_for_evpn_hash(struct hash_bucket *bucket,
					   void *ctxt);
void zebra_evpn_gw_macip_add_for_evpn_hash(struct hash_bucket *bucket,
					   void *ctxt);
void zebra_evpn_svi_macip_del_for_evpn_hash(struct hash_bucket *bucket,
					    void *ctxt);
struct zebra_evpn *zebra_evpn_map_vlan(struct interface *ifp,
				       struct interface *br_if, vlanid_t vid);
struct zebra_evpn *zebra_evpn_from_svi(struct interface *ifp,
				       struct interface *br_if);
struct interface *zebra_evpn_map_to_macvlan(struct interface *br_if,
					    struct interface *svi_if);
void zebra_evpn_rem_mac_install_all(struct zebra_evpn *zevpn);
void zebra_evpn_rem_mac_uninstall_all(struct zebra_evpn *zevpn);
void zebra_evpn_bridge_vlan_aware_change(const struct interface *br_if, bool install);
void zebra_evpn_read_mac_neigh(struct zebra_evpn *zevpn, struct interface *ifp);
unsigned int zebra_evpn_hash_keymake(const void *p);
bool zebra_evpn_hash_cmp(const void *p1, const void *p2);
int zebra_evpn_list_cmp(void *p1, void *p2);
void *zebra_evpn_alloc(void *p);
struct zebra_evpn *zebra_evpn_lookup(vni_t vni);
struct zebra_evpn *zebra_evpn_add(vni_t vni);
int zebra_evpn_del(struct zebra_evpn *zevpn);
int zebra_evpn_send_add_to_client(struct zebra_evpn *zevpn);
int zebra_evpn_send_del_to_client(struct zebra_evpn *zevpn);
struct zebra_vtep *zebra_evpn_vtep_find(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip);
struct zebra_vtep *zebra_evpn_vtep_add(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip,
				       int flood_control);
int zebra_evpn_vtep_del(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep);
int zebra_evpn_vtep_del_all(struct zebra_evpn *zevpn, int uninstall,
			    struct l2vni_walk_ctx *l2_wctx);
vlanid_t zebra_evpn_access_vid(const struct zebra_evpn *zevpn);
int zebra_evpn_vtep_install(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep);
int zebra_evpn_vtep_uninstall(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep, bool force);
void zebra_evpn_vtep_vid_update(struct zebra_evpn *zevpn);
void zebra_evpn_handle_flooding_remote_vteps(struct hash_bucket *bucket, void *args[]);
bool zebra_evpn_flooding_head_end(const struct zebra_evpn *zevpn);
void zebra_evpn_cleanup_all(struct hash_bucket *bucket, void *arg);
void zebra_evpn_rem_macip_add(vni_t vni, const struct ethaddr *macaddr, uint16_t ipa_len,
			      const struct ipaddr *ipaddr, uint8_t flags, uint32_t seq,
			      struct ipaddr *vtep_ip, const esi_t *esi);
void zebra_evpn_rem_macip_del(vni_t vni, const struct ethaddr *macaddr, uint16_t ipa_len,
			      const struct ipaddr *ipaddr, struct ipaddr *vtep_ip);
void zebra_evpn_cfg_cleanup(struct hash_bucket *bucket, void *ctxt);
void zebra_evpn_vtep_sweep_start(void);
void zebra_evpn_vtep_sweep_stop(void);

#ifdef DEV_BUILD
/* Set a test interval in seconds, preserving any sweep already in progress. */
void zebra_evpn_vtep_sweep_set_test_interval(uint32_t interval);
#endif

#ifdef __cplusplus
}
#endif

#endif /*_ZEBRA_EVPN_H */
