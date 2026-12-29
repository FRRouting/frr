// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PIM for FRR - PIM Instance
 * Copyright (C) 2017 Cumulus Networks, Inc.
 * Donald Sharp
 */
#ifndef __PIM_INSTANCE_H__
#define __PIM_INSTANCE_H__

#include <mlag.h>

#include "pim_str.h"
#include "pim_msdp.h"
#include "pim_assert.h"
#include "pim_bsm.h"
#include "pim_vxlan_instance.h"
#include "pim_oil.h"
#include "pim_routemap.h"
#include "pim_upstream.h"
#include "pim_mroute.h"
#include "pim_autorp.h"
#include "pim_nht.h"
#include "pim_static.h"
#include "pim_southbound.h"
#include "pim_tib.h"

enum pim_spt_switchover {
	PIM_SPT_IMMEDIATE,
	PIM_SPT_INFINITY,
};

/* stats for updates rxed from the MLAG component during the life of a
 * session
 */
struct pim_mlag_msg_stats {
	uint32_t mroute_add_rx;
	uint32_t mroute_add_tx;
	uint32_t mroute_del_rx;
	uint32_t mroute_del_tx;
	uint32_t mlag_status_updates;
	uint32_t pim_status_updates;
	uint32_t vxlan_updates;
	uint32_t peer_zebra_status_updates;
};

struct pim_mlag_stats {
	/* message stats are reset when the connection to mlagd flaps */
	struct pim_mlag_msg_stats msg;
	uint32_t mlagd_session_downs;
	uint32_t peer_session_downs;
	uint32_t peer_zebra_downs;
};

enum pim_mlag_flags {
	PIM_MLAGF_NONE = 0,
	/* connection to the local MLAG daemon is up */
	PIM_MLAGF_LOCAL_CONN_UP = (1 << 0),
	/* connection to the MLAG daemon on the peer switch is up. note
	 * that there is no direct connection between FRR and the peer MLAG
	 * daemon. this is just a peer-session status provided by the local
	 * MLAG daemon.
	 */
	PIM_MLAGF_PEER_CONN_UP = (1 << 1),
	/* status update rxed from the local daemon */
	PIM_MLAGF_STATUS_RXED = (1 << 2),
	/* initial dump of data done post peerlink flap */
	PIM_MLAGF_PEER_REPLAY_DONE = (1 << 3),
	/* zebra is up on the peer */
	PIM_MLAGF_PEER_ZEBRA_UP = (1 << 4),
	/* Local MLAGD session is not up*/
	PIM_MLAGF_PEER_ZEBRA_UP_NOTIFY_RECEIVE_PENDING = (1 << 5)
};

struct pim_router {
	struct event_loop *master;

	uint32_t debugs;

	int t_periodic;
	int t_prune_limit;
	struct pim_assert_metric infinite_assert_metric;
	long rpf_cache_refresh_delay_msec;
	uint32_t register_suppress_time;
	int packet_process;
	uint32_t register_probe_time;
	uint16_t multipath;

	/*
	 * What is the default vrf that we work in
	 */
	vrf_id_t vrf_id;

	enum mlag_role mlag_role;
	uint32_t pim_mlag_intf_cnt;
	/* if true we have registered with MLAG */
	bool mlag_process_register;
	/* if true local MLAG process reported that it is connected
	 * with the peer MLAG process
	 */
	bool connected_to_mlag;
	/* Holds the client data(unencoded) that need to be pushed to MCLAGD*/
	struct stream_fifo *mlag_fifo;
	struct stream *mlag_stream;
	struct event *zpthread_mlag_write;
	struct in_addr anycast_vtep_ip;
	struct in_addr local_vtep_ip;
	struct pim_mlag_stats mlag_stats;
	enum pim_mlag_flags mlag_flags;
	char peerlink_rif[IFNAMSIZ];
	struct interface *peerlink_rif_p;
};

PREDECL_SORTLIST_UNIQ(multicast_interface_list);
struct pim_multicast_if {
	struct multicast_interface_list_item entry;

	/* Interface index */
	ifindex_t index;
};

extern int pim_instance_mif_cmp(const struct pim_multicast_if *mifa,
				const struct pim_multicast_if *mifb);

DECLARE_SORTLIST_UNIQ(multicast_interface_list, struct pim_multicast_if, entry,
		      pim_instance_mif_cmp);

/* Per VRF PIM DB */
struct pim_instance {
	// vrf_id_t vrf_id;
	struct vrf *vrf;

	/* PIM VRF instance shutdown state */
	bool shutdown;

	struct {
		enum pim_spt_switchover switchover;
		char *plist;
	} spt;

	/* The name of the register-accept prefix-list */
	char *register_plist;

	struct hash *nht_hash;
	struct pim_lookup_mode_head rpf_mode;

	struct pim_ssm *ssm_info; /* per-vrf SSM configuration */
	struct pim_dm *dm_info;	  /* per-vrf DM configuration */

	int send_v6_secondary;

	struct event *event;
	int mroute_socket;
	int reg_sock; /* Socket to send register msg */
	int64_t mroute_socket_creation;
	int64_t mroute_add_events;
	int64_t mroute_add_last;
	int64_t mroute_del_events;
	int64_t mroute_del_last;

	struct interface *regiface;

	// List of static routes;
	struct list *static_routes;
	/* Static mroutes waiting for interface/VIF readiness at boot. */
	struct pim_static_route_cfgs_head static_route_configs;

	// Upstream vrf specific information
	struct rb_pim_upstream_head upstream_head;
	struct timer_wheel *upstream_sg_wheel;

	/*
	 * RP information
	 */
	struct list *rp_list;
	struct route_table *rp_table;

	struct multicast_interface_list_head mif_list;

	struct rb_pim_oil_head channel_oil_head;

#if PIM_IPV == 4
	struct pim_msdp msdp;
#endif /* PIM_IPV == 4 */
	struct pim_vxlan_instance vxlan;

	struct pim_autorp *autorp;

	struct list *ssmpingd_list;
	pim_addr ssmpingd_group_addr;

	unsigned int gm_socket_if_count;
	int gm_socket;
	struct event *t_gm_recv;

	unsigned int gm_group_count;
	unsigned int gm_watermark_limit;
	unsigned int keep_alive_time;
	unsigned int rp_keep_alive_time;
	unsigned int staterefresh_time;

	uint8_t staterefresh_counter;


	bool ecmp_enable;
	bool ecmp_rebalance_enable;

	/* IGMP/MLD proxy (S,G) joins follow the RPF toward the source */
	bool gm_proxy_rpf;
	struct gm_proxy_rpf_head gm_proxy_rpf_sgs;

	/* No. of Dual active I/fs in pim_instance */
	uint32_t inst_mlag_intf_cnt;

	/* Bsm related */
	struct bsm_scope global_scope;
	uint64_t bsm_rcvd;
	uint64_t bsm_sent;
	uint64_t bsm_dropped;

	/* If we need to rescan all our upstreams */
	struct event *rpf_cache_refresher;
	int64_t rpf_cache_refresh_requests;
	int64_t rpf_cache_refresh_events;
	int64_t rpf_cache_refresh_last;
	int64_t scan_oil_events;
	int64_t scan_oil_last;

	int64_t nexthop_lookups;
	int64_t nexthop_lookups_avoided;
	int64_t last_route_change_time;

	uint64_t gm_rx_drop_sys;

	/** Log information flags. */
	uint32_t log_flags;
/** Log neighbor event messages. */
#define PIM_MSDP_LOG_NEIGHBOR_EVENTS 0x01
/** Log SA event messages. */
#define PIM_MSDP_LOG_SA_EVENTS 0x02

	/* Filter on received PIM joins */
	struct pim_filter_ref join_filter;

	bool stopping;

#if PIM_IPV == 6
	struct {
		/** Embedded RP enable state. */
		bool enable;
		/** Embedded RP group prefix list. */
		char *group_list;
		/** Maximum allowed number of embedded RPs at a time. */
		uint32_t maximum_rps;

		/** Embedded RP routing table */
		struct route_table *table;
		/** Embedded RPs count */
		size_t rp_count;
	} embedded_rp;
#endif /* PIM_IPV == 6 */
};

extern void pim_instance_mif_add(struct pim_instance *pim, ifindex_t index);
extern void pim_instance_mif_delete(struct pim_instance *pim, ifindex_t index);

void pim_vrf_init(void);
void pim_vrf_terminate(void);

extern struct pim_router *router;

/*
 * Arguments for the "(%s:%u:%u)" vrf name, vrf id, table id prefix
 * used in front of a prefix or (S,G) in debugs.  For example:
 *
 *   zlog_debug("route (%s:%u:%u)%pSG", PIM_DEBUG_VRF(pim->vrf), &sg);
 *
 * Note that the argument is evaluated more than once.
 */
#define PIM_DEBUG_VRF(vrf)                                                                        \
	(vrf) ? (vrf)->name : "Unknown", (vrf) ? (vrf)->vrf_id : VRF_UNKNOWN,                     \
		(vrf) ? (vrf)->data.l.table_id : 0

struct pim_instance *pim_get_pim_instance(vrf_id_t vrf_id);
void pim_vrf_shutdown(struct pim_instance *pim, bool shutdown);

#endif
