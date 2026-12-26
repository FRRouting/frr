// SPDX-License-Identifier: GPL-2.0-or-later
/* Zebra Router header.
 * Copyright (C) 2018 Cumulus Networks, Inc.
 *                    Donald Sharp
 */
#ifndef __ZEBRA_ROUTER_H__
#define __ZEBRA_ROUTER_H__

#include "lib/mlag.h"
#include "lib/hook.h"
#include "lib/nexthop_group.h"

#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * This header file contains the idea of a router and as such
 * owns data that is associated with a router from zebra's
 * perspective.
 */

struct zebra_router_table {
	RB_ENTRY(zebra_router_table) zebra_router_table_entry;

	uint32_t tableid;
	afi_t afi;
	safi_t safi;
	ns_id_t ns_id;

	struct route_table *table;
};
RB_HEAD(zebra_router_table_head, zebra_router_table);
RB_PROTOTYPE(zebra_router_table_head, zebra_router_table,
	     zebra_router_table_entry, zebra_router_table_entry_compare)

/* An interface can be error-disabled if a protocol (such as EVPN or
 * VRRP) detects a problem with keeping it operationally-up.
 * If any of the protodown bits are set protodown-on is programmed
 * in the dataplane. This results in a carrier/L1 down on the
 * physical device.
 */
enum protodown_reasons {
	/* A process outside of FRR's control protodowned the interface */
	ZEBRA_PROTODOWN_EXTERNAL = (1 << 0),
	/* On startup local ESs are held down for some time to
	 * allow the underlay to converge and EVPN routes to
	 * get learnt
	 */
	ZEBRA_PROTODOWN_EVPN_STARTUP_DELAY = (1 << 1),
	/* If all the uplinks are down the switch has lost access
	 * to the VxLAN overlay and must shut down the access
	 * ports to allow servers to re-direct their traffic to
	 * other switches on the Ethernet Segment
	 */
	ZEBRA_PROTODOWN_EVPN_UPLINK_DOWN = (1 << 2),
	ZEBRA_PROTODOWN_EVPN_ALL = (ZEBRA_PROTODOWN_EVPN_UPLINK_DOWN |
				    ZEBRA_PROTODOWN_EVPN_STARTUP_DELAY),
	ZEBRA_PROTODOWN_VRRP = (1 << 3),
	/* This reason used exclusively for testing */
	ZEBRA_PROTODOWN_SHARP = (1 << 4),
	/* Just used to clear our fields on shutdown, external not included */
	ZEBRA_PROTODOWN_ALL = (ZEBRA_PROTODOWN_EVPN_ALL | ZEBRA_PROTODOWN_VRRP |
			       ZEBRA_PROTODOWN_SHARP)
};
#define ZEBRA_PROTODOWN_RC_STR_LEN 80

struct zebra_mlag_info {
	/* Role this zebra router is playing */
	enum mlag_role role;

	/* The peerlink being used for mlag */
	char *peerlink;
	ifindex_t peerlink_ifindex;

	/* The system mac being used */
	struct ethaddr mac;
	/*
	 * Zebra will open the communication channel with MLAGD only if any
	 * clients are interested and it is controlled dynamically based on
	 * client registers & un-registers.
	 */
	uint32_t clients_interested_cnt;

	/* coomunication channel with MLAGD is established */
	bool connected;

	/* connection retry timer is running */
	bool timer_running;

	/* Holds the client data(unencoded) that need to be pushed to MCLAGD*/
	struct stream_fifo *mlag_fifo;

	/*
	 * A new Kernel thread will be created to post the data to MCLAGD.
	 * where as, read will be performed from the zebra main thread, because
	 * read involves accessing client registration data structures.
	 */
	struct frr_pthread *zebra_pth_mlag;

	/* MLAG Thread context 'master' */
	struct event_loop *th_master;

	/*
	 * Event for Initial MLAG Connection setup & Data Read
	 * Read can be performed only after successful connection establishment,
	 * so no issues.
	 *
	 */
	struct event *t_read;
	/* Event for MLAG write */
	struct event *t_write;
};

#define RTADV_TIMER_WHEEL_PERIOD_MS 1000
#define RTADV_TIMER_WHEEL_SLOTS_NO  100
#define ICMPV6_JOIN_TIMER_EXP_MS    100

/*
 * These are values that are changeable due to some architectural restrictions
 * of the underlying NOS's actual data plane.  They are sequestered into
 * their own area such that we don't necessarily want to expose all of zebra_router
 */
struct zebra_architectural_values {
	uint32_t multipath_num;

	bool asic_offloaded;
	bool notify_on_ack;
	bool v6_with_v4_nexthop;
	bool v6_rr_semantics;

	bool supports_nhgs;

	bool nexthop_weight_is_16bit;

};

/* Flush event log: default size and the range of the hidden size knob */
#define TRACKER_FLUSH_LOG_DEFAULT 1024
#define TRACKER_FLUSH_LOG_MIN	  16
#define TRACKER_FLUSH_LOG_MAX	  4096

/*
 * One tracker flush.  Written when the flush starts; duration, route
 * counts and result are filled in when it completes.
 */
struct tracker_flush_event {
	struct timeval start; /* flush start (monotime) */
	uint32_t seq;	      /* flush number, from 1 */
	uint32_t nhg_id;
	uint32_t tracker_id;
	uint32_t matched;
	uint32_t unmatched;
	uint32_t deleted;
	uint32_t orig_re_count;
	uint32_t silent;
	uint32_t winner_nhg_id;
	ifindex_t ifindex;	 /* link event interface, 0 for an ECMP change */
	uint32_t parked_ms;	 /* tracker creation to flush start */
	uint32_t duration_ms;	 /* flush start to completion */
	uint32_t losers;	 /* loser REs drained */
	uint32_t winners;	 /* winner REs released, silent ones included */
	uint16_t members_before; /* parent NHG depends at flush start */
	uint16_t members_after;	 /* parent NHG depends when the result was set */
	uint8_t cause;		 /* enum nhg_tracker_event */
	uint8_t trigger;	 /* enum tracker_flush_trigger | TRACKER_TRIGGER_WAITED */
	uint8_t winner_flags;
	uint8_t result; /* enum tracker_flush_result */
};

struct zebra_nhg_tracker_counters {
	uint32_t trackers_allocated;
	uint32_t trackers_freed;
	/* Number of times trackers were collapsed due to RE match in older tracker */
	uint32_t trackers_collapsed_re_match;
	/* Number of times tracker timer expired */
	uint32_t tracker_timer_expired;
	/* Total tracker full events (sum of matched + unmatched + combined)
	 * combined = full_combined_matched_gt + full_combined_unmatched_gt
	 */
	uint32_t tracker_full;
	uint32_t tracker_full_matched;
	uint32_t tracker_full_unmatched;
	uint32_t tracker_full_combined;
	/* Combined full, matched count > unmatched count */
	uint32_t tracker_full_combined_matched_gt;
	/* Combined full, unmatched count > matched count */
	uint32_t tracker_full_combined_unmatched_gt;
	/* Flush slice stats: incremented every time the flush iter cb runs */
	uint32_t flush_slices_total;
	uint32_t flush_slices_yielded;
	/*
	 * NHG-reuse debug accounting across the flush/reuse/consolidation
	 * paths.  Debug-only, surfaced via 'show zebra nexthop-group tracker'.
	 */
	uint32_t losers_tagged;		/* LOSER set: phase1 drain + silent enqueue */
	uint32_t losers_consumed;	/* LOSER released on dplane ack */
	uint32_t losers_handed_over;	/* LOSER RE re-tagged by another tracker */
	uint32_t losers_ack_no_tracker; /* LOSER ack, its flushing tracker is gone */
	uint32_t winners_tagged;	/* WINNER set: phase2 release */
	uint32_t winners_consumed;	/* WINNER released by consumer or pre-remove */
	uint32_t flush_reinstall;	/* phase2: no winner, held-back NHG install sent */
	uint32_t reuse_copy;		/* reuse: rework-in-place onto reuse-target */
	uint32_t reuse_fastpath;	/* reuse: target already held resolved content */
	uint32_t reuse_skip;		/* reuse: skipped (route-map / shape mismatch) */
	uint32_t reuse_dup_marked;	/* reuse: reuse-target marked duplicate */
	uint32_t new_nhg_on_loser;	/* loser reinstall created a brand-new NHG id */
	uint32_t consolidations_run;	/* consolidation events that migrated dups */
	uint32_t consolidate_migrated;	/* total routes migrated during consolidation */
	uint32_t consolidate_win_base;	/* winner == base nhe (original id kept) */
	uint32_t consolidate_win_dup;	/* winner == a dup (original id displaced) */
	/*
	 * Anomaly accounting.  These stay at zero in a healthy run; a
	 * non-zero value points at the flush/reuse bookkeeping itself.
	 */
	uint32_t reuse_skip_not_reusable;  /* reuse: parent left the kernel mid-flush */
	uint32_t winner_drained_no_parent; /* winner tag consumed, tagged parent gone */
	uint32_t consolidate_skipped_busy; /* consolidation deferred: base or dup busy */
	uint32_t loser_ack_no_pending;	   /* LOSER ack, tracker had nothing pending */
	/* Ring of recent flush events: log_size entries, log_seq flushes logged */
	struct tracker_flush_event *log;
	uint32_t log_size;
	uint32_t log_seq;
};

struct zebra_router {
	atomic_bool in_shutdown;

	/* Thread master */
	struct event_loop *master;

	/* Wheel to process V6 RA update */
	struct timer_wheel *ra_wheel;

	/* The event that accepts the connections on the zapi listener socket */
	struct event *t_zserv_accept;

	/* Lists of clients who have connected to us */
	struct zserv_client_list_head client_list;

	/* List of clients in GR */
	struct zserv_stale_client_list_head stale_client_list;

	struct zebra_router_table_head tables;

	/* L3-VNI hash table (for EVPN). Only in default instance */
	struct hash *l3vni_table;

	/* Tables and other global info maintained for EVPN multihoming */
	struct zebra_evpn_mh_info *mh_info;

	struct zebra_neigh_info *neigh_info;

	/* EVPN MH broadcast domains indexed by the VID */
	struct hash *evpn_vlan_table;

	struct hash *rules_hash;

	struct hash *ipset_hash;

	struct hash *ipset_entry_hash;

	struct hash *iptable_hash;

	struct hash *qdisc_hash;
	struct hash *class_hash;
	struct hash *filter_hash;

	/* A sequence number used for tracking routes */
	_Atomic uint32_t sequence_num;

	/* rib work queue */
#define ZEBRA_RIB_PROCESS_HOLD_TIME 10
#define ZEBRA_RIB_PROCESS_RETRY_TIME 1
	struct work_queue *ribq;

	/* Meta Queue Information */
	struct meta_queue *mq;

	/* LSP work queue */
	struct work_queue *lsp_process_q;

#define ZEBRA_ZAPI_PACKETS_TO_PROCESS 1000
	_Atomic uint32_t packets_to_process;

	/* Mlag information for the router */
	struct zebra_mlag_info mlag_info;

	/*
	 * The EVPN instance, if any
	 */
	struct zebra_vrf *evpn_vrf;

	struct zebra_architectural_values zav;
	bool gr_stale_cleanup_time_recorded;
	bool gr_update_pending_time_recorded;

	/*
	 * zebra start time and time of sweeping RIB of old routes
	 */
	time_t startup_time;
	time_t rib_sweep_time;

	/* FRR fast/graceful restart info */
	bool graceful_restart;
	int gr_cleanup_time;
#define ZEBRA_GR_DEFAULT_RIB_SWEEP_TIME 500
	struct event *t_rib_sweep;

	/*
	 * The hash of nexthop groups associated with this router
	 */
	struct hash *nhgs;
	struct hash *nhgs_id;

	/* Resilience applied to zebra-created multipath groups, if buckets != 0 */
	struct nhg_resilience nhg_resilience;

	bool all_mc_forwardingv4, default_mc_forwardingv4;
	bool all_mc_forwardingv6, default_mc_forwardingv6;
	bool all_linkdownv4, default_linkdownv4;
	bool all_linkdownv6, default_linkdownv6;

#define ZEBRA_DEFAULT_NHG_KEEP_TIMER 180
	uint32_t nhg_keep;

	uint32_t nhg_tracker_timeout;

	/* NHG event tracker is enabled by default */
	bool nhg_tracker_disabled;

	struct zebra_nhg_tracker_counters tracker_counters;

	/* Should we allow non FRR processes to delete our routes */
	bool allow_delete;

	uint8_t protodown_r_bit;

	uint64_t nexthop_weight_scale_value;

	bool backup_nhs_installed;
};

#define GRACEFUL_RESTART_TIME 60

extern struct zebra_router zrouter;
extern uint32_t rcvbufsize;

extern void zebra_router_init(bool asic_offload, bool notify_on_ack, bool v6_with_v4_nexthop,
			      bool nexthop_weight_16_bit);
extern void zebra_router_cleanup(void);
extern void zebra_router_terminate(void);

extern struct zebra_router_table *zebra_router_find_zrt(struct zebra_vrf *zvrf,
							uint32_t tableid,
							afi_t afi, safi_t safi);
extern struct zebra_router_table *
zebra_router_find_next_zrt(struct zebra_vrf *zvrf, uint32_t tableid, afi_t afi,
			   safi_t safi);
extern struct route_table *zebra_router_find_table(struct zebra_vrf *zvrf,
						   uint32_t tableid, afi_t afi,
						   safi_t safi);
extern struct route_table *zebra_router_get_table(struct zebra_vrf *zvrf,
						  uint32_t tableid, afi_t afi,
						  safi_t safi);
extern void zebra_router_release_table(struct zebra_vrf *zvrf, uint32_t tableid,
				       afi_t afi, safi_t safi);

extern int zebra_router_config_write(struct vty *vty);

extern void zebra_router_sweep_route(void);
extern void zebra_router_sweep_nhgs(void);

extern void zebra_router_show_table_summary(struct vty *vty);

extern uint32_t zebra_router_get_next_sequence(void);

static inline vrf_id_t zebra_vrf_get_evpn_id(void)
{
	return zrouter.evpn_vrf ? zvrf_id(zrouter.evpn_vrf) : VRF_DEFAULT;
}
static inline struct zebra_vrf *zebra_vrf_get_evpn(void)
{
	return zrouter.evpn_vrf ? zrouter.evpn_vrf
			        : zebra_vrf_lookup_by_id(VRF_DEFAULT);
}

extern bool zebra_router_notify_on_ack(void);

static inline void zebra_router_set_supports_nhgs(bool support)
{
	zrouter.zav.supports_nhgs = support;
}

static inline bool zebra_router_in_shutdown(void)
{
	return atomic_load_explicit(&zrouter.in_shutdown, memory_order_relaxed);
}

#define FRR_PROTODOWN_REASON_DEFAULT_BIT 7
/* Protodown bit setter/getter
 *
 * Allow users to change the bit if it conflicts with another
 * on their system.
 */
static inline void if_netlink_set_frr_protodown_r_bit(uint8_t bit)
{
	zrouter.protodown_r_bit = bit;
}

static inline void if_netlink_unset_frr_protodown_r_bit(void)
{
	zrouter.protodown_r_bit = FRR_PROTODOWN_REASON_DEFAULT_BIT;
}

static inline bool if_netlink_frr_protodown_r_bit_is_set(void)
{
	return (zrouter.protodown_r_bit != FRR_PROTODOWN_REASON_DEFAULT_BIT);
}

static inline uint8_t if_netlink_get_frr_protodown_r_bit(void)
{
	return zrouter.protodown_r_bit;
}

extern void zebra_main_router_started(void);

/* zebra_northbound.c */
extern const struct frr_yang_module_info frr_zebra_info;

DECLARE_HOOK(nos_initialize_data, (struct zebra_architectural_values *zav), (zav));

#ifdef __cplusplus
}
#endif

#endif
