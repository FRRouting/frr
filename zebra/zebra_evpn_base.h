// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * "base" EVPN definitions that are included from a lot of places
 * (and have caused #include issues/loops)
 *
 * This file should very likely only contain struct definitions.
 */
#ifndef _ZEBRA_EVPN_BASE_H
#define _ZEBRA_EVPN_BASE_H

#include <stdint.h>

#include "lib/typesafe.h"

#include "lib/zebra.h" /* vrf_id_t */
#include "lib/vlan.h"  /* vlanid_t */
#include "lib/vxlan.h" /* vni_t */
#include "lib/evpn.h"  /* evi_t */
#include "lib/ipaddr.h"

PREDECL_HASH(zebra_neigh_db);

RB_HEAD(zebra_es_evi_rb_head, zebra_evpn_es_evi);
RB_PROTOTYPE(zebra_es_evi_rb_head, zebra_evpn_es_evi, rb_node, zebra_es_evi_rb_cmp);

RB_HEAD(host_rb_tree_entry, host_rb_entry);
RB_PROTOTYPE(host_rb_tree_entry, host_rb_entry, hl_entry, host_rb_entry_compare);

struct zebra_evpn;
struct zebra_l3vni;
struct zebra_if;
struct zebra_mac;
struct zebra_ns;
struct prefix;
struct nh_grp;
struct ethaddr;

/*
 * EVPN dataplane driver.
 *
 * The generic EVPN code must not know how an EVPN instance is implemented
 * in the dataplane, i.e., which encapsulation is used (e.g., VXLAN, SRv6,
 * MPLS). Every EVPN instance is bound to a dataplane driver, to which the
 * generic code delegates all encapsulation-specific operations. The
 * operations are mandatory, unless stated otherwise.
 */
struct zebra_evpn_dp {
	/* Name of the encapsulation, for display */
	const char *name;

	/*
	 * Operations on interfaces, when the EVPN instance is not known yet,
	 * optional (for dataplanes with overlay interfaces enslaved to bridges).
	 */

	/*
	 * If zif is an overlay interface of the dataplane, enslaved to the
	 * VLAN-unaware bridge br_if, get the EVI of the EVPN instance which
	 * it is mapped to. Return false otherwise.
	 */
	bool (*overlay_if_evi_get)(struct zebra_if *zif, struct interface *br_if, evi_t *evi);

	/*
	 * Get the EVI identifier of the EVPN instance implemented by the service
	 * which the dataplane identifies by dp_id (e.g., a VNI) on its overlay
	 * interfaces, if any (0 otherwise, e.g., an L3-VNI). Mandatory for the
	 * dataplanes which associate access BDs to their overlay interfaces
	 * (zebra_evpn_vl_overlay_ref()).
	 */
	evi_t (*overlay_id_evi)(uint32_t dp_id);

	/*
	 * Tell whether zif is an overlay interface of the dataplane which
	 * (still) has the service dp_id. Mandatory for the dataplanes which
	 * associate access BDs to their overlay interfaces
	 * (zebra_evpn_vl_overlay_ref()).
	 */
	bool (*overlay_if_has_id)(struct zebra_if *zif, uint32_t dp_id);

	/*
	 * Operations on Ethernet Segments (multihoming), optional.
	 */

	/*
	 * Install (resp. uninstall) the nexthop nh_id towards the remote PE
	 * pe_ip, member of Ethernet Segments, into (resp. from) the dataplane.
	 */
	void (*es_nh_install)(uint32_t nh_id, const struct ipaddr *pe_ip);
	void (*es_nh_uninstall)(uint32_t nh_id);

	/*
	 * Install (resp. uninstall) the nexthop group nhg_id of an Ethernet
	 * Segment, made of the nexthops of its remote PEs, into (resp. from)
	 * the dataplane.
	 */
	void (*es_nhg_install)(uint32_t nhg_id, uint32_t nh_cnt, struct nh_grp *nh_ids);
	void (*es_nhg_uninstall)(uint32_t nhg_id);

	/*
	 * Operations on EVPN instances.
	 */

	/*
	 * Get the access VLAN of an EVPN instance, i.e., the VLAN which
	 * the instance is mapped to on its bridge. Return false if the
	 * instance is not mapped to any VLAN.
	 */
	bool (*access_vlan_get)(const struct zebra_evpn *zevpn, vlanid_t *vid);

	/*
	 * Install a remote MAC into the dataplane, towards its remote PE or
	 * its ES nexthop group. Return 0 on success, -1 otherwise.
	 */
	int (*rem_mac_install)(struct zebra_evpn *zevpn, struct zebra_mac *mac, bool was_static);

	/* Uninstall a remote MAC from the dataplane. Return 0 on success. */
	int (*rem_mac_uninstall)(struct zebra_evpn *zevpn, struct zebra_mac *mac);

	/*
	 * Optional. Delete the dataplane entry installed for a remote MAC,
	 * reachable via the remote PE pe_ip, which is now local, if the
	 * dataplane leaves it behind when the MAC is learnt locally.
	 */
	void (*rem_mac_net_entry_del)(struct zebra_evpn *zevpn, const struct ethaddr *macaddr,
				      const struct ipaddr *pe_ip);

	/*
	 * Optional. Same for a remote MAC behind an ES, installed towards the
	 * ES nexthop group.
	 */
	void (*rem_es_mac_net_entry_del)(struct zebra_evpn *zevpn, const struct zebra_mac *mac);

	/*
	 * Install (resp. uninstall) the BUM flooding entry towards a remote
	 * PE, for ingress replication, with the access VLAN vid. vlan_move: the
	 * entry is only removed to be installed again with another access
	 * VLAN, the dataplanes not keying the flooding entries by VLAN may
	 * leave it alone. Return 0 on success, -1 otherwise.
	 */
	int (*flood_install)(struct zebra_evpn *zevpn, const struct ipaddr *pe_ip, vlanid_t vid,
			     bool vlan_move);
	int (*flood_uninstall)(struct zebra_evpn *zevpn, const struct ipaddr *pe_ip, vlanid_t vid,
			       bool vlan_move);

	/*
	 * Optional. Read the BUM flooding entries of an EVPN instance from
	 * the dataplane, which are not read with the bridge FDB entries.
	 */
	void (*flood_read)(struct zebra_evpn *zevpn, struct zebra_ns *zns);

	/*
	 * Operations on L3-VNIs (IP-VRFs), mandatory for the dataplanes which
	 * implement L3-VNIs.
	 */

	/*
	 * Install (resp. uninstall) a remote router MAC of an L3-VNI into
	 * (resp. from) the dataplane, towards its remote PE, from the kernel
	 * alone with skip_fpm. Return 0 on success, -1 otherwise.
	 */
	int (*l3_rmac_install)(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac);
	int (*l3_rmac_uninstall)(struct zebra_l3vni *zl3vni, struct zebra_mac *zrmac,
				 bool skip_fpm);

	/*
	 * Optional. Add (resp. delete) dataplane-specific state for a remote
	 * PE used as nexthop by routes of an L3-VNI, in addition to the
	 * generic nexthop neighbor and router MAC. On delete, cleanup is set
	 * when walking all the nexthops of the L3-VNI to delete them (e.g.,
	 * removal of the L3-VNI, disable of its VRF, cleanup of the stale
	 * entries after a graceful restart), whatever state they still have.
	 * Note that the cleanup after a graceful restart also does it for the
	 * nexthops which are not stale, and thus kept.
	 */
	void (*l3_remote_nh_add)(struct zebra_l3vni *zl3vni, const struct ipaddr *pe_ip,
				 const struct ethaddr *rmac, const struct prefix *host_prefix);
	void (*l3_remote_nh_del)(struct zebra_l3vni *zl3vni, const struct ipaddr *pe_ip,
				 bool cleanup);
};

/*
 * EVPN instance hash table
 *
 * Contains information pertaining to an EVPN instance:
 * - the list of remote PEs (VTEPs with VXLAN)
 */
struct zebra_evpn {
	/* EVI - key */
	evi_t evi;

	/* Dataplane driver of the EVPN instance */
	const struct zebra_evpn_dp *dp;

	/* ES flags */
	uint32_t flags;
#define ZEVPN_READY_FOR_BGP (1 << 0) /* ready to be sent to BGP */

	/* Corresponding Bridge information */
	vlanid_t vid;
	struct interface *bridge_if;

	/* Flag for advertising gw macip */
	uint8_t advertise_gw_macip;

	/* Flag for advertising svi macip */
	uint8_t advertise_svi_macip;

	/* Flag for advertising gw macip */
	uint8_t advertise_subnet;

	/* Corresponding overlay tunnel interface. */
	struct interface *overlay_if;

	/* Corresponding SVI interface. */
	struct interface *svi_if;

	/* List of remote VTEPs */
	struct zebra_vtep *vteps;

	/* Local IP of the PE (e.g., VXLAN local VTEP IP) */
	struct ipaddr originator_ip;

	/* BUM flooding mode set by bgpd for this EVPN, or
	 * VXLAN_FLOOD_INHERIT_GLOBAL for the global one (zvrf->vxlan_flood_ctrl)
	 */
	enum vxlan_flood_control flood_ctrl;

	/* tenant VRF, if any */
	vrf_id_t vrf_id;

	/* List of local or remote MAC */
	struct hash *mac_table;

	/* List of local or remote neighbors (MAC+IP) */
	struct zebra_neigh_db_head neigh_table[1];

	/* RB tree of ES-EVIs */
	struct zebra_es_evi_rb_head es_evi_rb_tree;

	/* List of local ESs */
	struct list *local_es_evi_list;

	/* Dataplane-specific data, only used by the dataplane driver */
	union {
		/* VXLAN */
		struct {
			/* PIM-SM MDT group for BUM flooding */
			struct in_addr mcast_grp;
		} vxlan;
	} dp_data;
};

#endif /* _ZEBRA_EVPN_BASE_H */
