// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PIM for Quagga
 * Copyright (C) 2008  Everton da Silva Marques
 */

#include <zebra.h>
#include "log.h"
#include "memory.h"
#include "if.h"
#include "lib_errors.h"
#include "plist.h"
#include "plist_int.h"

#include "pimd.h"
#include "pim_instance.h"
#include "pim_iface.h"
#include "pim_igmp.h"
#include "pim_igmpv3.h"
#include "pim_str.h"
#include "pim_util.h"
#include "pim_time.h"
#include "pim_zebra.h"
#include "pim_oil.h"
#include "pim_ssm.h"

static void group_retransmit_timer_on(struct gm_group *group);
static long igmp_group_timer_remain_msec(struct gm_group *group);
static long igmp_source_timer_remain_msec(struct gm_source *source);
static void group_query_send(struct gm_group *group);
static void source_query_send_by_flag(struct gm_group *group,
				      int num_sources_tosend);

static void on_trace(const char *label, struct interface *ifp,
		     struct in_addr from, struct in_addr group_addr,
		     int num_sources, struct in_addr *sources)
{
	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("%s: from %pI4s on %s: group=%pI4s sources=%d", label, &from, ifp->name,
			   &group_addr, num_sources);
	}
}

static inline long igmp_gmi_msec(struct gm_group *group)
{
	struct pim_interface *pim_ifp = group->interface->info;
	struct gm_sock *igmp;
	struct listnode *sock_node;

	long qrv = 0, qqi = 0;

	for (ALL_LIST_ELEMENTS_RO(pim_ifp->gm_socket_list, sock_node, igmp)) {
		qrv = MAX(qrv, igmp->querier_robustness_variable);
		qqi = MAX(qqi, igmp->querier_query_interval);
	}
	return PIM_IGMP_GMI_MSEC(qrv, qqi,
				 pim_ifp->gm_query_max_response_time_dsec);
}

void igmp_group_reset_gmi(struct gm_group *group)
{
	long group_membership_interval_msec;
	struct interface *ifp;

	ifp = group->interface;

	/*
	  RFC 3376: 8.4. Group Membership Interval

	  The Group Membership Interval is the amount of time that must pass
	  before a multicast router decides there are no more members of a
	  group or a particular source on a network.

	  This value MUST be ((the Robustness Variable) times (the Query
	  Interval)) plus (one Query Response Interval).

	  group_membership_interval_msec = querier_robustness_variable *
					   (1000 * querier_query_interval) +
					   100 * query_response_interval_dsec;
	*/
	group_membership_interval_msec = igmp_gmi_msec(group);

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("Resetting group %pI4s timer to GMI=%ld.%03ld sec on %s",
			   &group->group_addr, group_membership_interval_msec / 1000,
			   group_membership_interval_msec % 1000, ifp->name);
	}

	/*
	  RFC 3376: 6.2.2. Definition of Group Timers

	  The group timer is only used when a group is in EXCLUDE mode and
	  it represents the time for the *filter-mode* of the group to
	  expire and switch to INCLUDE mode.
	*/
	assert(group->group_filtermode_isexcl);

	igmp_group_timer_on(group, group_membership_interval_msec, ifp->name);
}

static void igmp_source_timer(struct event *t)
{
	struct gm_source *source;
	struct gm_group *group;

	source = EVENT_ARG(t);

	group = source->source_group;

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("%s: Source timer expired for group %pI4s source %pI4s on %s", __func__,
			   &group->group_addr, &source->source_addr, group->interface->name);
	}

	/*
	  RFC 3376: 6.3. IGMPv3 Source-Specific Forwarding Rules

	  Group
	  Filter-Mode    Source Timer Value    Action
	  -----------    ------------------    ------
	  INCLUDE        TIMER == 0            Suggest to stop forwarding
					       traffic from source and
					       remove source record.  If
					       there are no more source
					       records for the group, delete
					       group record.

	  EXCLUDE        TIMER == 0            Suggest to not forward
					       traffic from source
					       (DO NOT remove record)

	  Source timer switched from (T > 0) to (T == 0): disable forwarding.
	 */

	if (group->group_filtermode_isexcl) {
		/* EXCLUDE mode */

		igmp_source_forward_stop(source);
	} else {
		/* INCLUDE mode */

		/* igmp_source_delete() will stop forwarding source */
		igmp_source_delete(source);

		/*
		  If there are no more source records for the group, delete
		  group
		  record.
		*/
		if (!listcount(group->group_source_list)) {
			igmp_group_delete_empty_include(group);
		}
	}
}

static void source_timer_off(struct gm_group *group, struct gm_source *source)
{
	if (!event_is_scheduled(source->t_source_timer))
		return;

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("Cancelling TIMER event for group %pI4s source %pI4s on %s",
			   &group->group_addr, &source->source_addr, group->interface->name);
	}

	event_cancel(&source->t_source_timer);
}

static void igmp_source_timer_on(struct gm_group *group,
				 struct gm_source *source, long interval_msec)
{
	source_timer_off(group, source);
	struct pim_interface *pim_ifp = group->interface->info;

	if (PIM_DEBUG_GM_EVENTS) {
		zlog_debug("Scheduling %ld.%03ld sec TIMER event for group %pI4s source %pI4s on %s",
			   interval_msec / 1000, interval_msec % 1000, &group->group_addr,
			   &source->source_addr, group->interface->name);
	}

	event_add_timer_msec(router->master, igmp_source_timer, source,
			     interval_msec, &source->t_source_timer);

	/*
	  RFC 3376: 6.3. IGMPv3 Source-Specific Forwarding Rules

	  Source timer switched from (T == 0) to (T > 0): enable forwarding.
	*/
	igmp_source_forward_start(pim_ifp->pim, source);
}

void igmp_source_reset_gmi(struct gm_group *group, struct gm_source *source)
{
	long group_membership_interval_msec;
	struct interface *ifp;
	struct pim_interface *pim_ifp;
	struct prefix_sg sg = {
		.family = AF_INET,
		.prefixlen = IPV4_MAX_BITLEN,
		.src.ipa_type = IPADDR_V4,
		.src.ipaddr_v4 = source->source_addr,
		.grp.ipa_type = IPADDR_V4,
		.grp.ipaddr_v4 = group->group_addr,
	};

	ifp = group->interface;
	pim_ifp = ifp->info;

	group_membership_interval_msec = igmp_gmi_msec(group);

	if (!pim_filter_match(&pim_ifp->gmp_filter, &sg, group->interface, group->interface)) {
		if (PIM_DEBUG_GM_TRACE)
			zlog_debug("Timer for %pPSG on %s not refreshed due to route-map reject",
				   &sg, ifp->name);
		return;
	}

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("Resetting source %pI4s timer to GMI=%ld.%03ld sec for group %pI4s on %s",
			   &source->source_addr, group_membership_interval_msec / 1000,
			   group_membership_interval_msec % 1000, &group->group_addr, ifp->name);
	}

	igmp_source_timer_on(group, source, group_membership_interval_msec);
}

static void source_mark_delete_flag(struct gm_group *group)
{
	struct listnode *src_node;
	struct gm_source *src;

	for (ALL_LIST_ELEMENTS_RO(group->group_source_list, src_node, src)) {
		IGMP_SOURCE_DO_DELETE(src->source_flags);
	}
}

static void source_mark_send_flag(struct gm_group *group)
{
	struct listnode *src_node;
	struct gm_source *src;

	for (ALL_LIST_ELEMENTS_RO(group->group_source_list, src_node, src)) {
		IGMP_SOURCE_DO_SEND(src->source_flags);
	}
}

static int source_mark_send_flag_by_timer(struct gm_group *group)
{
	struct listnode *src_node;
	struct gm_source *src;
	int num_marked_sources = 0;

	for (ALL_LIST_ELEMENTS_RO(group->group_source_list, src_node, src)) {
		/* Is source timer running? */
		if (event_is_scheduled(src->t_source_timer)) {
			IGMP_SOURCE_DO_SEND(src->source_flags);
			++num_marked_sources;
		} else {
			IGMP_SOURCE_DONT_SEND(src->source_flags);
		}
	}

	return num_marked_sources;
}

static void source_clear_send_flag(struct list *source_list)
{
	struct listnode *src_node;
	struct gm_source *src;

	for (ALL_LIST_ELEMENTS_RO(source_list, src_node, src)) {
		IGMP_SOURCE_DONT_SEND(src->source_flags);
	}
}

/*
  Any source (*,G) is forwarded only if mode is EXCLUDE {empty}
*/
static void group_exclude_fwd_anysrc_ifempty(struct gm_group *group)
{
	struct pim_interface *pim_ifp = group->interface->info;

	assert(group->group_filtermode_isexcl);

	if (listcount(group->group_source_list) < 1) {
		igmp_anysource_forward_start(pim_ifp->pim, group);
	}
}

void igmp_source_free(struct gm_source *source)
{
	/* make sure there is no source timer running */
	assert(!source->t_source_timer);

	XFREE(MTYPE_PIM_IGMP_GROUP_SOURCE, source);
}

/*
  igmp_source_delete:       stop forwarding, and delete the source
  igmp_source_forward_stop: stop forwarding, but keep the source
*/
void igmp_source_delete(struct gm_source *source)
{
	struct gm_group *group;
	struct in_addr src;

	group = source->source_group;

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("Deleting IGMP source %pI4s for group %pI4s from interface %s c_oil ref_count %d",
			   &source->source_addr, &group->group_addr, group->interface->name,
			   source->source_channel_oil ? source->source_channel_oil->oil_ref_count
						      : 0);
	}

	source_timer_off(group, source);

	/*
	 * Unlink before the prune. The proxy interest walk would otherwise
	 * still see this source. A '*' source stays wanted while the group
	 * is EXCLUDE, so deleting it on the way from EXCLUDE {} to
	 * EXCLUDE {S} kept the proxy (*,G) join.
	 *
	 * listnode_delete() stays here, not in igmp_source_free(), because
	 * free() is also called by list_delete_all_node().
	 */
	listnode_delete(group->group_source_list, source);

	igmp_source_forward_stop(source);
	source->source_channel_oil = NULL;

	/* sanity check that forwarding has been disabled */
	if (IGMP_SOURCE_TEST_FORWARDING(source->source_flags)) {
		zlog_warn("%s: forwarding=ON(!) IGMP source %pI4s for group %pI4s from interface %s",
			  __func__, &source->source_addr, &group->group_addr,
			  group->interface->name);
		/* warning only */
	}

	src.s_addr = source->source_addr.s_addr;
	igmp_source_free(source);

	/* Group source list is empty and current source is * then
	 *,G group going away so do not trigger start */
	if (group->group_filtermode_isexcl
	    && (listcount(group->group_source_list) != 0)
	    && src.s_addr != INADDR_ANY) {
		group_exclude_fwd_anysrc_ifempty(group);
	}
}

static void source_delete_by_flag(struct list *source_list)
{
	struct listnode *src_node;
	struct listnode *src_nextnode;
	struct gm_source *src;

	for (ALL_LIST_ELEMENTS(source_list, src_node, src_nextnode, src))
		if (IGMP_SOURCE_TEST_DELETE(src->source_flags))
			igmp_source_delete(src);
}

void igmp_source_delete_expired(struct list *source_list)
{
	struct listnode *src_node;
	struct listnode *src_nextnode;
	struct gm_source *src;

	for (ALL_LIST_ELEMENTS(source_list, src_node, src_nextnode, src))
		if (!event_is_scheduled(src->t_source_timer))
			igmp_source_delete(src);
}

struct gm_source *igmp_find_source_by_addr(struct gm_group *group,
					   struct in_addr src_addr)
{
	struct listnode *src_node;
	struct gm_source *src;

	for (ALL_LIST_ELEMENTS_RO(group->group_source_list, src_node, src))
		if (src_addr.s_addr == src->source_addr.s_addr)
			return src;

	return 0;
}

struct gm_source *igmp_get_source_by_addr(struct gm_group *group,
					  struct in_addr src_addr, bool *new)
{
	const struct pim_interface *pim_interface = group->interface->info;
	struct gm_source *src;
	struct prefix_sg sg = {
		.family = AF_INET,
		.prefixlen = IPV4_MAX_BITLEN,
		.src.ipaddr_v4 = src_addr,
		.grp.ipaddr_v4 = group->group_addr,
	};

	if (new)
		*new = false;

	if (!pim_filter_match(&pim_interface->gmp_filter, &sg, group->interface, group->interface))
		return NULL;

	src = igmp_find_source_by_addr(group, src_addr);
	if (src)
		return src;

	if (listcount(group->group_source_list) >= pim_interface->gm_source_limit) {
		if (PIM_DEBUG_GM_TRACE)
			zlog_debug("interface %s has reached source limit (%u), refusing to add source %pI4 (group %pI4)",
				   group->interface->name, pim_interface->gm_source_limit,
				   &src_addr, &group->group_addr);
		return NULL;
	}

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("Creating new IGMP source %pI4s for group %pI4s on interface %s",
			   &src_addr, &group->group_addr, group->interface->name);
	}

	src = XCALLOC(MTYPE_PIM_IGMP_GROUP_SOURCE, sizeof(*src));

	if (new)
		*new = true;

	src->source_group = group; /* back pointer */
	src->source_addr = src_addr;
	src->source_creation = pim_time_monotonic_sec();

	listnode_add(group->group_source_list, src);

	return src;
}

static void allow(struct gm_sock *igmp, struct in_addr from,
		  struct in_addr group_addr, int num_sources,
		  struct in_addr *sources)
{
	struct gm_source *source;
	struct gm_group *group;
	int i;

	if (num_sources == 0) {
		/*
		  RFC 3376: 3.1. Socket-State
		  If the requested filter mode is INCLUDE *and* the requested
		  source list is empty, then the entry corresponding to the
		  requested interface and multicast address is deleted if
		  present. If no such entry is present, the request is ignored.
		  So, deleting the group present.
		*/
		group = find_group_by_addr(igmp, group_addr);
		if (!group) {
			return;
		}
		if (group->group_filtermode_isexcl) {
			if (listcount(group->group_source_list) == 1) {
				struct in_addr star = {.s_addr = INADDR_ANY};

				source = igmp_find_source_by_addr(group, star);
				if (source)
					igmp_source_reset_gmi(group, source);
			}
			igmp_group_note_report(group, from);
		} else {
			igmp_group_delete(group);
		}

		return;
	}

	/* non-existent group is created as INCLUDE {empty} */
	group = igmp_add_group_by_addr(igmp, group_addr);
	if (!group) {
		return;
	}

	/* scan received sources */
	for (i = 0; i < num_sources; ++i) {
		struct in_addr *src_addr;

		src_addr = sources + i;
		if (pim_is_group_filtered(igmp->interface->info, &group_addr, src_addr))
			continue;

		source = igmp_get_source_by_addr(group, *src_addr, NULL);
		if (!source)
			continue;

		/*
		  RFC 3376: 6.4.1. Reception of Current-State Records

		  When receiving IS_IN reports for groups in EXCLUDE mode is
		  sources should be moved from set with (timers = 0) to set with
		  (timers > 0).

		  igmp_source_reset_gmi() below, resetting the source timers to
		  GMI, accomplishes this.
		*/
		igmp_source_reset_gmi(group, source);

	} /* scan received sources */

	igmp_group_note_report(group, from);
}

void igmpv3_report_isin(struct gm_sock *igmp, struct in_addr from,
			struct in_addr group_addr, int num_sources,
			struct in_addr *sources)
{
	on_trace(__func__, igmp->interface, from, group_addr, num_sources,
		 sources);

	allow(igmp, from, group_addr, num_sources, sources);
}

static void isex_excl(struct gm_group *group, int num_sources,
		      struct in_addr *sources)
{
	struct gm_source *source;
	int i;

	/* EXCLUDE mode */
	assert(group->group_filtermode_isexcl);

	/* E.1: set deletion flag for known sources (X,Y) */
	source_mark_delete_flag(group);

	/* scan received sources (A) */
	for (i = 0; i < num_sources; ++i) {
		struct in_addr *src_addr;
		bool new;

		src_addr = sources + i;

		/* E.2: lookup reported source from (A) in (X,Y) */
		source = igmp_get_source_by_addr(group, *src_addr, &new);
		if (!source)
			continue;

		if (!new) {
			/* E.3: if found, clear deletion flag: (X*A) or (Y*A) */
			IGMP_SOURCE_DONT_DELETE(source->source_flags);
		} else {
			/* E.4: if not found, create source with timer=GMI:
			 * (A-X-Y) */
			assert(!source->t_source_timer); /* timer == 0 */
			igmp_source_reset_gmi(group, source);
			assert(source->t_source_timer); /* (A-X-Y) timer > 0 */
		}

	} /* scan received sources */

	/*
	 * If we are in isexcl mode and num_sources == 0
	 * than that means we have a *,g entry that
	 * needs to be handled
	 */
	if (group->group_filtermode_isexcl && num_sources == 0) {
		struct in_addr star = {.s_addr = INADDR_ANY};
		source = igmp_find_source_by_addr(group, star);
		if (source) {
			IGMP_SOURCE_DONT_DELETE(source->source_flags);
			igmp_source_reset_gmi(group, source);
		}
	}

	/* E.5: delete all sources marked with deletion flag: (X-A) and (Y-A) */
	source_delete_by_flag(group->group_source_list);
}

static void isex_incl(struct gm_group *group, int num_sources,
		      struct in_addr *sources)
{
	int i;

	/* INCLUDE mode */
	assert(!group->group_filtermode_isexcl);

	/* I.1: set deletion flag for known sources (A) */
	source_mark_delete_flag(group);

	/* scan received sources (B) */
	for (i = 0; i < num_sources; ++i) {
		struct gm_source *source;
		struct in_addr *src_addr;
		bool new;

		src_addr = sources + i;

		/* I.2: lookup reported source (B) */
		source = igmp_get_source_by_addr(group, *src_addr, &new);
		if (!source)
			continue;

		if (!new) {
			/* I.3: if found, clear deletion flag (A*B) */
			IGMP_SOURCE_DONT_DELETE(source->source_flags);
		} else {
			/* I.4: if not found, create source with timer=0 (B-A)
			 */
			assert(!source->t_source_timer); /* (B-A) timer=0 */
		}

	} /* scan received sources */

	/* I.5: delete all sources marked with deletion flag (A-B) */
	source_delete_by_flag(group->group_source_list);

	group->group_filtermode_isexcl = 1; /* boolean=true */

	assert(group->group_filtermode_isexcl);

	group_exclude_fwd_anysrc_ifempty(group);
}

void igmpv3_report_isex(struct gm_sock *igmp, struct in_addr from,
			struct in_addr group_addr, int num_sources,
			struct in_addr *sources, int from_igmp_v2_report)
{
	struct interface *ifp = igmp->interface;
	struct gm_group *group;
	struct pim_interface *pim_ifp = ifp->info;
	struct prefix_sg sg = {
		.family = AF_INET,
		.prefixlen = IPV4_MAX_BITLEN,
		.grp.ipa_type = IPADDR_V4,
		.grp.ipaddr_v4 = group_addr,
	};

	on_trace(__func__, ifp, from, group_addr, num_sources, sources);

	if (pim_is_group_filtered(ifp->info, &group_addr, NULL))
		return;

	if (!pim_filter_match(&pim_ifp->gmp_filter, &sg, igmp->interface, igmp->interface)) {
		if (PIM_DEBUG_GM_TRACE)
			zlog_debug("Rejected ISEX %pPSG on %s due to route-map", &sg, ifp->name);
		return;
	}

	/* non-existent group is created as INCLUDE {empty} */
	group = igmp_add_group_by_addr(igmp, group_addr);
	if (!group) {
		return;
	}

	/* So we can display how we learned the group in our show command output
	 */
	if (from_igmp_v2_report)
		group->igmp_version = 2;

	if (group->group_filtermode_isexcl) {
		/* EXCLUDE mode */
		isex_excl(group, num_sources, sources);
	} else {
		/* INCLUDE mode */
		isex_incl(group, num_sources, sources);
		assert(group->group_filtermode_isexcl);
	}

	assert(group->group_filtermode_isexcl);

	igmp_group_reset_gmi(group);
	igmp_group_note_report(group, from);
}

static void toin_incl(struct gm_group *group, int num_sources,
		      struct in_addr *sources)
{
	int num_sources_tosend = listcount(group->group_source_list);
	int i;

	/* Set SEND flag for all known sources (A) */
	source_mark_send_flag(group);

	/* Scan received sources (B) */
	for (i = 0; i < num_sources; ++i) {
		struct gm_source *source;
		struct in_addr *src_addr;
		bool new;

		src_addr = sources + i;

		/* Lookup reported source (B) */
		source = igmp_get_source_by_addr(group, *src_addr, &new);
		if (!source)
			continue;

		if (!new) {
			/* If found, clear SEND flag (A*B) */
			IGMP_SOURCE_DONT_SEND(source->source_flags);
			--num_sources_tosend;
		}

		/* (B)=GMI */
		igmp_source_reset_gmi(group, source);
	}

	/* Send sources marked with SEND flag: Q(G,A-B) */
	if (num_sources_tosend > 0) {
		source_query_send_by_flag(group, num_sources_tosend);
	}
}

static void toin_excl(struct gm_group *group, int num_sources,
		      struct in_addr *sources)
{
	struct listnode *src_node, *src_next;
	struct pim_interface *pim_ifp = group->interface->info;
	int num_sources_tosend;
	int i;

	if (group->igmp_version == 2 && pim_ifp->gmp_immediate_leave) {
		struct gm_source *src;

		if (PIM_DEBUG_GM_TRACE)
			zlog_debug("IGMP(v2) Immediate-leave group %pI4 on %s", &group->group_addr,
				   group->interface->name);

		igmp_group_timer_on(group, 0, group->interface->name);

		for (ALL_LIST_ELEMENTS(group->group_source_list, src_node, src_next, src))
			igmp_source_delete(src);
		return;
	}

	/* Set SEND flag for X (sources with timer > 0) */
	num_sources_tosend = source_mark_send_flag_by_timer(group);

	/* Scan received sources (A) */
	for (i = 0; i < num_sources; ++i) {
		struct gm_source *source;
		struct in_addr *src_addr;
		bool new;

		src_addr = sources + i;

		/* Lookup reported source (A) */
		source = igmp_get_source_by_addr(group, *src_addr, &new);
		if (!source)
			continue;

		if (event_is_scheduled(source->t_source_timer)) {
			/* If found and timer running, clear SEND flag
			 * (X*A) */
			IGMP_SOURCE_DONT_SEND(source->source_flags);
			--num_sources_tosend;
		}

		/* (A)=GMI */
		igmp_source_reset_gmi(group, source);
	}

	/* Send sources marked with SEND flag: Q(G,X-A) */
	if (num_sources_tosend > 0) {
		source_query_send_by_flag(group, num_sources_tosend);
	}

	/* Send Q(G) */
	group_query_send(group);
}

void igmpv3_report_toin(struct gm_sock *igmp, struct in_addr from,
			struct in_addr group_addr, int num_sources,
			struct in_addr *sources)
{
	struct interface *ifp = igmp->interface;
	struct gm_group *group;

	on_trace(__func__, ifp, from, group_addr, num_sources, sources);

	/*
	 * If the requested filter mode is INCLUDE *and* the requested source
	 * list is empty, then the entry corresponding to the requested
	 * interface and multicast address is deleted if present.  If no such
	 * entry is present, the request is ignored.
	 */
	if (num_sources) {
		/* non-existent group is created as INCLUDE {empty} */
		group = igmp_add_group_by_addr(igmp, group_addr);
		if (!group) {
			return;
		}
	} else {
		group = find_group_by_addr(igmp, group_addr);
		if (!group)
			return;
	}

	if (group->group_filtermode_isexcl) {
		/* EXCLUDE mode */
		toin_excl(group, num_sources, sources);
	} else {
		/* INCLUDE mode */
		toin_incl(group, num_sources, sources);
	}

	/* Empty TO_IN is a leave. A source list is a join and names the reporter. */
	if (num_sources)
		igmp_group_note_report(group, from);
}

static void toex_incl(struct gm_group *group, int num_sources,
		      struct in_addr *sources)
{
	int num_sources_tosend = 0;
	int i;

	assert(!group->group_filtermode_isexcl);

	/* Set DELETE flag for all known sources (A) */
	source_mark_delete_flag(group);

	/* Clear off SEND flag from all known sources (A) */
	source_clear_send_flag(group->group_source_list);

	/* Scan received sources (B) */
	for (i = 0; i < num_sources; ++i) {
		struct gm_source *source;
		struct in_addr *src_addr;
		bool new;

		src_addr = sources + i;

		/* Lookup reported source (B) */
		source = igmp_get_source_by_addr(group, *src_addr, &new);
		if (!new && source != NULL) {
			/* If found, clear deletion flag: (A*B) */
			IGMP_SOURCE_DONT_DELETE(source->source_flags);
			/* and set SEND flag (A*B) */
			IGMP_SOURCE_DO_SEND(source->source_flags);
			++num_sources_tosend;
		}

	} /* Scan received sources (B) */

	group->group_filtermode_isexcl = 1; /* boolean=true */

	/* Delete all sources marked with DELETE flag (A-B) */
	source_delete_by_flag(group->group_source_list);

	/* Send sources marked with SEND flag: Q(G,A*B) */
	if (num_sources_tosend > 0) {
		source_query_send_by_flag(group, num_sources_tosend);
	}

	assert(group->group_filtermode_isexcl);

	group_exclude_fwd_anysrc_ifempty(group);
}

static void toex_excl(struct gm_group *group, int num_sources,
		      struct in_addr *sources)
{
	int num_sources_tosend = 0;
	int i;

	/* set DELETE flag for all known sources (X,Y) */
	source_mark_delete_flag(group);

	/* clear off SEND flag from all known sources (X,Y) */
	source_clear_send_flag(group->group_source_list);

	if (num_sources == 0) {
		struct gm_source *source;
		struct in_addr any = {.s_addr = INADDR_ANY};

		source = igmp_find_source_by_addr(group, any);
		if (source)
			IGMP_SOURCE_DONT_DELETE(source->source_flags);
	}

	/* scan received sources (A) */
	for (i = 0; i < num_sources; ++i) {
		struct gm_source *source;
		struct in_addr *src_addr;
		bool new;

		src_addr = sources + i;

		/* lookup reported source (A) in known sources (X,Y) */
		source = igmp_get_source_by_addr(group, *src_addr, &new);
		if (!source)
			continue;

		if (!new) {
			/* if found, clear off DELETE flag from reported source
			 * (A) */
			IGMP_SOURCE_DONT_DELETE(source->source_flags);
		} else {
			/* if not found, create source with Group Timer:
			 * (A-X-Y)=Group Timer */
			long group_timer_msec;

			assert(!source->t_source_timer); /* timer == 0 */
			group_timer_msec = igmp_group_timer_remain_msec(group);
			igmp_source_timer_on(group, source, group_timer_msec);
			assert(source->t_source_timer); /* (A-X-Y) timer > 0 */

			/* make sure source is created with DELETE flag unset */
			assert(!IGMP_SOURCE_TEST_DELETE(source->source_flags));
		}

		/* make sure reported source has DELETE flag unset */
		assert(!IGMP_SOURCE_TEST_DELETE(source->source_flags));

		if (event_is_scheduled(source->t_source_timer)) {
			/* if source timer>0 mark SEND flag: Q(G,A-Y) */
			IGMP_SOURCE_DO_SEND(source->source_flags);
			++num_sources_tosend;
		}

	} /* scan received sources (A) */

	/*
	  delete all sources marked with DELETE flag:
	  Delete (X-A)
	  Delete (Y-A)
	*/
	source_delete_by_flag(group->group_source_list);

	/* send sources marked with SEND flag: Q(G,A-Y) */
	if (num_sources_tosend > 0) {
		source_query_send_by_flag(group, num_sources_tosend);
	}
}

void igmpv3_report_toex(struct gm_sock *igmp, struct in_addr from,
			struct in_addr group_addr, int num_sources,
			struct in_addr *sources)
{
	struct interface *ifp = igmp->interface;
	struct gm_group *group;
	/* non-existent group is created as INCLUDE {empty} */
	struct pim_interface *pim_ifp = ifp->info;
	struct prefix_sg sg = {
		.family = AF_INET,
		.prefixlen = IPV4_MAX_BITLEN,
		.grp.ipa_type = IPADDR_V4,
		.grp.ipaddr_v4 = group_addr,
	};

	on_trace(__func__, ifp, from, group_addr, num_sources, sources);

	if (!pim_filter_match(&pim_ifp->gmp_filter, &sg, igmp->interface, igmp->interface)) {
		if (PIM_DEBUG_GM_TRACE)
			zlog_debug("Rejected TOEX %pPSG on %s due to route-map", &sg, ifp->name);
		return;
	}

	/* non-existent group is created as INCLUDE {empty} */
	group = igmp_add_group_by_addr(igmp, group_addr);
	if (!group) {
		return;
	}

	if (group->group_filtermode_isexcl) {
		/* EXCLUDE mode */
		toex_excl(group, num_sources, sources);
	} else {
		/* INCLUDE mode */
		toex_incl(group, num_sources, sources);
		assert(group->group_filtermode_isexcl);
	}
	assert(group->group_filtermode_isexcl);

	/* Group Timer=GMI */
	igmp_group_reset_gmi(group);
	igmp_group_note_report(group, from);
}

void igmpv3_report_allow(struct gm_sock *igmp, struct in_addr from,
			 struct in_addr group_addr, int num_sources,
			 struct in_addr *sources)
{
	on_trace(__func__, igmp->interface, from, group_addr, num_sources,
		 sources);

	allow(igmp, from, group_addr, num_sources, sources);
}

static void igmp_send_query_group(struct gm_group *group, char *query_buf,
				  size_t query_buf_size, int num_sources,
				  int s_flag)
{
	struct interface *ifp = group->interface;
	struct pim_interface *pim_ifp = ifp->info;
	struct gm_sock *igmp;
	struct listnode *sock_node;

	for (ALL_LIST_ELEMENTS_RO(pim_ifp->gm_socket_list, sock_node, igmp)) {
		igmp_send_query(
			pim_ifp->igmp_version, group, query_buf, query_buf_size,
			num_sources, group->group_addr, group->group_addr,
			pim_ifp->gm_specific_query_max_response_time_dsec,
			s_flag, igmp);
	}

	/* Replay static GMP join groups */
	pim_sb_interface_join(ifp);
}

/*
  RFC3376: 6.6.3.1. Building and Sending Group Specific Queries

  When transmitting a group specific query, if the group timer is
  larger than LMQT, the "Suppress Router-Side Processing" bit is set
  in the query message.
*/
static void group_retransmit_group(struct gm_group *group)
{
	struct pim_interface *pim_ifp;
	long lmqc;      /* Last Member Query Count */
	long lmqi_msec; /* Last Member Query Interval */
	long lmqt_msec; /* Last Member Query Time */
	int s_flag;

	pim_ifp = group->interface->info;

	size_t query_buf_size = igmp_get_max_payload(group->interface);
	char *query_buf = XMALLOC(MTYPE_PIM_IGMP_PACKET, query_buf_size);

	lmqc = if_gm_last_member_query_count(pim_ifp);
	lmqi_msec = 100 * pim_ifp->gm_specific_query_max_response_time_dsec;
	lmqt_msec = lmqc * lmqi_msec;

	/*
	  RFC3376: 6.6.3.1. Building and Sending Group Specific Queries

	  When transmitting a group specific query, if the group timer is
	  larger than LMQT, the "Suppress Router-Side Processing" bit is set
	  in the query message.
	*/
	s_flag = igmp_group_timer_remain_msec(group) > lmqt_msec;

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("retransmit_group_specific_query: group %pI4s on %s: s_flag=%d count=%d",
			   &group->group_addr, group->interface->name, s_flag,
			   group->group_specific_query_retransmit_count);
	}

	/*
	  RFC3376: 4.1.12. IP Destination Addresses for Queries

	  Group-Specific and Group-and-Source-Specific Queries are sent with
	  an IP destination address equal to the multicast address of
	  interest.
	*/

	igmp_send_query_group(group, query_buf, query_buf_size, 0, s_flag);

	XFREE(MTYPE_PIM_IGMP_PACKET, query_buf);
}

/*
  RFC3376: 6.6.3.2. Building and Sending Group and Source Specific Queries

  When building a group and source specific query for a group G, two
  separate query messages are sent for the group.  The first one has
  the "Suppress Router-Side Processing" bit set and contains all the
  sources with retransmission state and timers greater than LMQT.  The
  second has the "Suppress Router-Side Processing" bit clear and
  contains all the sources with retransmission state and timers lower
  or equal to LMQT.  If either of the two calculated messages does not
  contain any sources, then its transmission is suppressed.
 */
struct igmp_v3_query_ctx {
	char *buf;
	char *end;
	size_t buf_size;
	char *s_addr;
	int s_num;
	int s_flag;
};

static int group_retransmit_sources(struct gm_group *group, int send_with_sflag_set,
				    bool marked_only)
{
	struct pim_interface *pim_ifp;
	long lmqc;      /* Last Member Query Count */
	long lmqi_msec; /* Last Member Query Interval */
	long lmqt_msec; /* Last Member Query Time */
	struct igmp_v3_query_ctx query_ctx[2]; /* 0 = s_flag clear, 1 = s_flag set */
	int s_num_total[2] = { 0 };	       /* 0 = s_flag clear, 1 = s_flag set */
	int s_idx;
	struct listnode *src_node;
	struct gm_source *src;
	int num_retransmit_sources_left = 0;

	pim_ifp = group->interface->info;
	lmqc = if_gm_last_member_query_count(pim_ifp);
	lmqi_msec = 100 * pim_ifp->gm_specific_query_max_response_time_dsec;
	lmqt_msec = lmqc * lmqi_msec;

	const size_t buf_size = igmp_get_max_payload(group->interface);

	for (s_idx = 0; s_idx < 2; ++s_idx) {
		struct igmp_v3_query_ctx *ctx = &query_ctx[s_idx];

		if (s_idx == 1 && !send_with_sflag_set) {
			*ctx = (struct igmp_v3_query_ctx){ .buf = NULL, .s_num = 0 };
			continue;
		}

		ctx->buf_size = buf_size;
		ctx->buf = XMALLOC(MTYPE_PIM_IGMP_PACKET, buf_size);
		ctx->end = ctx->buf + buf_size;
		ctx->s_addr = (ctx->buf + IGMP_V3_SOURCES_OFFSET);
		ctx->s_num = 0;
		ctx->s_flag = s_idx;
	}

	/*
	 * RFC3376: 4.1.12. IP Destination Addresses for
	 * Queries
	 *
	 * Group-Specific and Group-and-Source-Specific
	 * Queries are sent with
	 * an IP destination address equal to the
	 * multicast address of
	 * interest.
	 */

	/* Scan all group sources */
	for (ALL_LIST_ELEMENTS_RO(group->group_source_list, src_node, src)) {
		/* Source has retransmission state? */
		if (src->source_query_retransmit_count < 1)
			continue;

		/*
		 * A report sends only the sources it just marked. Other
		 * sources stay on the LMQI timer instead of losing a count.
		 */
		if (marked_only && !IGMP_SOURCE_TEST_SEND(src->source_flags))
			continue;

		s_idx = (igmp_source_timer_remain_msec(src) > lmqt_msec);

		if (s_idx == 1 && !send_with_sflag_set) {
			++num_retransmit_sources_left;
			continue;
		}

		if (--src->source_query_retransmit_count > 0)
			++num_retransmit_sources_left;

		struct igmp_v3_query_ctx *ctx = &query_ctx[s_idx];

		if (ctx->s_addr + sizeof(src->source_addr) > ctx->end) {
			if (ctx->s_num) {
				igmp_send_query_group(group, ctx->buf, ctx->buf_size, ctx->s_num,
						      ctx->s_flag);
			} else {
				zlog_err("%s: query buffer too small for even one source address (buf_size %zu)",
					 __func__, ctx->buf_size);
				continue;
			}

			s_num_total[s_idx] += ctx->s_num;

			ctx->s_addr = (ctx->buf + IGMP_V3_SOURCES_OFFSET);
			ctx->s_num = 0;
		}

		memcpy(ctx->s_addr, &src->source_addr, sizeof(src->source_addr));
		ctx->s_addr += sizeof(src->source_addr);
		++ctx->s_num;
	}

	for (s_idx = 0; s_idx < 2; ++s_idx) {
		struct igmp_v3_query_ctx *ctx = &query_ctx[s_idx];

		if (ctx->s_num) {
			igmp_send_query_group(group, ctx->buf, ctx->buf_size, ctx->s_num,
					      ctx->s_flag);
		}

		s_num_total[s_idx] += ctx->s_num;

		XFREE(MTYPE_PIM_IGMP_PACKET, ctx->buf);
	}

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("retransmit_grp&src_specific_query: group %pI4s on %s: srcs_with_sflag=%d srcs_wo_sflag=%d will_send_sflag=%d retransmit_src_left=%d",
			   &group->group_addr, group->interface->name, s_num_total[1],
			   s_num_total[0], send_with_sflag_set, num_retransmit_sources_left);
	}

	return num_retransmit_sources_left;
}

static void igmp_group_retransmit(struct event *t)
{
	struct gm_group *group;
	int num_retransmit_sources_left;
	int send_with_sflag_set; /* boolean */

	group = EVENT_ARG(t);

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("group_retransmit_timer: group %pI4s on %s", &group->group_addr,
			   group->interface->name);
	}

	/*
	 * Arm before the send. A full source walk can outlast LMQI, and
	 * arming afterwards makes each gap LMQI plus that walk.
	 */
	group_retransmit_timer_on(group);

	/* Retransmit group-specific queries? (RFC3376: 6.6.3.1) */
	if (group->group_specific_query_retransmit_count > 0) {

		/* Retransmit group-specific queries (RFC3376: 6.6.3.1) */
		group_retransmit_group(group);
		--group->group_specific_query_retransmit_count;

		/*
		  RFC3376: 6.6.3.2
		  If a group specific query is scheduled to be transmitted at
		  the
		  same time as a group and source specific query for the same
		  group,
		  then transmission of the group and source specific message
		  with the
		  "Suppress Router-Side Processing" bit set may be suppressed.
		*/
		send_with_sflag_set = 0; /* boolean=false */
	} else {
		send_with_sflag_set = 1; /* boolean=true */
	}

	/* Retransmit group-and-source-specific queries (RFC3376: 6.6.3.2) */
	num_retransmit_sources_left = group_retransmit_sources(group, send_with_sflag_set, false);

	/* Cancel the timer armed above once every retransmit counter is done. */
	if ((num_retransmit_sources_left <= 0) &&
	    (group->group_specific_query_retransmit_count <= 0))
		event_cancel(&group->t_group_query_retransmit_timer);
}

/*
  group_retransmit_timer_on:
  if group retransmit timer isn't running, starts it;
  otherwise, do nothing
*/
static void group_retransmit_timer_on(struct gm_group *group)
{
	struct pim_interface *pim_ifp;
	long lmqi_msec; /* Last Member Query Interval */

	/* if group retransmit timer is running, do nothing */
	if (event_is_scheduled(group->t_group_query_retransmit_timer)) {
		return;
	}

	pim_ifp = group->interface->info;

	lmqi_msec = 100L * pim_ifp->gm_specific_query_max_response_time_dsec;

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("Scheduling %ld.%03ld sec retransmit timer for group %pI4s on %s",
			   lmqi_msec / 1000, lmqi_msec % 1000, &group->group_addr,
			   group->interface->name);
	}

	event_add_timer_msec(router->master, igmp_group_retransmit, group,
			     lmqi_msec, &group->t_group_query_retransmit_timer);
}

static long igmp_group_timer_remain_msec(struct gm_group *group)
{
	return pim_time_timer_remain_msec(group->t_group_timer);
}

static long igmp_source_timer_remain_msec(struct gm_source *source)
{
	return pim_time_timer_remain_msec(source->t_source_timer);
}

/*
  RFC3376: 6.6.3.1. Building and Sending Group Specific Queries
*/
static void group_query_send(struct gm_group *group)
{
	struct pim_interface *pim_ifp;
	long lmqc; /* Last Member Query Count */

	pim_ifp = group->interface->info;
	lmqc = if_gm_last_member_query_count(pim_ifp);

	/* lower group timer to lmqt */
	igmp_group_timer_lower_to_lmqt(group);

	/* reset retransmission counter */
	group->group_specific_query_retransmit_count = lmqc;

	/* Arm before the send so the first gap stays LMQI. */
	group_retransmit_timer_on(group);

	/* immediately send group specific query (decrease retransmit counter by
	 * 1)*/
	group_retransmit_group(group);
}

/*
  RFC3376: 6.6.3.2. Building and Sending Group and Source Specific Queries
*/
static void source_query_send_by_flag(struct gm_group *group,
				      int num_sources_tosend)
{
	struct pim_interface *pim_ifp;
	struct listnode *src_node;
	struct gm_source *src;
	long lmqc;      /* Last Member Query Count */
	long lmqi_msec; /* Last Member Query Interval */
	long lmqt_msec; /* Last Member Query Time */

	assert(num_sources_tosend > 0);

	pim_ifp = group->interface->info;

	lmqc = if_gm_last_member_query_count(pim_ifp);
	lmqi_msec = 100 * pim_ifp->gm_specific_query_max_response_time_dsec;
	lmqt_msec = lmqc * lmqi_msec;

	/*
	  RFC3376: 6.6.3.2. Building and Sending Group and Source Specific
	  Queries

	  (...) for each of the sources in X of group G, with source timer
	  larger
	  than LMQT:
	  o Set number of retransmissions for each source to [Last Member
	  Query Count].
	  o Lower source timer to LMQT.
	*/
	for (ALL_LIST_ELEMENTS_RO(group->group_source_list, src_node, src)) {
		if (IGMP_SOURCE_TEST_SEND(src->source_flags)) {
			/* source "src" in X of group G */
			if (igmp_source_timer_remain_msec(src) > lmqt_msec) {
				src->source_query_retransmit_count = lmqc;
				igmp_source_timer_lower_to_lmqt(src);
			}
		}
	}

	/*
	 * Arm before the send. The source timer is LMQC * LMQI from here;
	 * starting LMQI after the walk expires it short of [LMQC] queries.
	 */
	group_retransmit_timer_on(group);
	group_retransmit_sources(group, 1 /* send_with_sflag_set=true */, true);
}

static void block_excl(struct gm_group *group, int num_sources,
		       struct in_addr *sources)
{
	int num_sources_tosend = 0;
	int i;

	/* 1. clear off SEND flag from all known sources (X,Y) */
	source_clear_send_flag(group->group_source_list);

	/* 2. scan received sources (A) */
	for (i = 0; i < num_sources; ++i) {
		struct gm_source *source;
		struct in_addr *src_addr;
		bool new;

		src_addr = sources + i;

		/* lookup reported source (A) in known sources (X,Y) */
		source = igmp_get_source_by_addr(group, *src_addr, &new);
		if (!source)
			continue;

		if (new) {
			/* 3: if not found, create source with Group Timer:
			 * (A-X-Y)=Group Timer */
			long group_timer_msec;

			assert(!source->t_source_timer); /* timer == 0 */
			group_timer_msec = igmp_group_timer_remain_msec(group);
			igmp_source_timer_on(group, source, group_timer_msec);
			assert(source->t_source_timer); /* (A-X-Y) timer > 0 */
		}

		if (event_is_scheduled(source->t_source_timer)) {
			/* 4. if source timer>0 mark SEND flag: Q(G,A-Y) */
			IGMP_SOURCE_DO_SEND(source->source_flags);
			++num_sources_tosend;
		}
	}

	/* 5. send sources marked with SEND flag: Q(G,A-Y) */
	if (num_sources_tosend > 0) {
		source_query_send_by_flag(group, num_sources_tosend);
	}
}

static void block_incl(struct gm_group *group, int num_sources,
		       struct in_addr *sources)
{
	int num_sources_tosend = 0;
	int i;

	/* 1. clear off SEND flag from all known sources (B) */
	source_clear_send_flag(group->group_source_list);

	/* 2. scan received sources (A) */
	for (i = 0; i < num_sources; ++i) {
		struct gm_source *source;
		struct in_addr *src_addr;

		src_addr = sources + i;

		/* lookup reported source (A) in known sources (B) */
		source = igmp_find_source_by_addr(group, *src_addr);
		if (source) {
			/* 3. if found (A*B), mark SEND flag: Q(G,A*B) */
			IGMP_SOURCE_DO_SEND(source->source_flags);
			++num_sources_tosend;
		}
	}

	/* 4. send sources marked with SEND flag: Q(G,A*B) */
	if (num_sources_tosend > 0) {
		source_query_send_by_flag(group, num_sources_tosend);
	}
}

void igmpv3_report_block(struct gm_sock *igmp, struct in_addr from,
			 struct in_addr group_addr, int num_sources,
			 struct in_addr *sources)
{
	struct interface *ifp = igmp->interface;
	struct gm_group *group;

	on_trace(__func__, ifp, from, group_addr, num_sources, sources);

	/*
	 * A non-existent group is INCLUDE {empty}, and
	 * INCLUDE (A) + BLOCK (B) = INCLUDE (A), Send Q(G,A*B): with A empty
	 * there is nothing to do.  Creating the group here would leave an
	 * empty INCLUDE group with no timer to age it out.
	 */
	group = find_group_by_addr(igmp, group_addr);
	if (!group)
		return;

	if (group->group_filtermode_isexcl) {
		/* EXCLUDE mode */
		block_excl(group, num_sources, sources);
	} else {
		/* INCLUDE mode */
		block_incl(group, num_sources, sources);
	}
}

void igmp_group_timer_lower_to_lmqt(struct gm_group *group)
{
	struct interface *ifp;
	struct pim_interface *pim_ifp;
	char *ifname;
	int lmqi_dsec; /* Last Member Query Interval */
	int lmqc;      /* Last Member Query Count */
	long lmqt_msec; /* Last Member Query Time */

	/*
	  RFC 3376: 6.2.2. Definition of Group Timers

	  The group timer is only used when a group is in EXCLUDE mode and
	  it represents the time for the *filter-mode* of the group to
	  expire and switch to INCLUDE mode.
	*/
	if (!group->group_filtermode_isexcl) {
		return;
	}

	ifp = group->interface;
	pim_ifp = ifp->info;
	ifname = ifp->name;

	lmqi_dsec = pim_ifp->gmp_immediate_leave
			    ? 0
			    : pim_ifp->gm_specific_query_max_response_time_dsec;
	lmqc = if_gm_last_member_query_count(pim_ifp);
	lmqt_msec = PIM_IGMP_LMQT_MSEC(
		lmqi_dsec, lmqc); /* lmqt_msec = (100 * lmqi_dsec) * lmqc */

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("%s: group %pI4s on %s: LMQC=%d LMQI=%d dsec LMQT=%ld msec", __func__,
			   &group->group_addr, ifname, lmqc, lmqi_dsec, lmqt_msec);
	}

	assert(group->group_filtermode_isexcl);

	igmp_group_timer_on(group, lmqt_msec, ifname);
}

void igmp_source_timer_lower_to_lmqt(struct gm_source *source)
{
	struct gm_group *group;
	struct interface *ifp;
	struct pim_interface *pim_ifp;
	char *ifname;
	int lmqi_dsec; /* Last Member Query Interval */
	int lmqc;      /* Last Member Query Count */
	long lmqt_msec; /* Last Member Query Time */

	group = source->source_group;
	ifp = group->interface;
	pim_ifp = ifp->info;
	ifname = ifp->name;

	lmqi_dsec = pim_ifp->gmp_immediate_leave
			    ? 0
			    : pim_ifp->gm_specific_query_max_response_time_dsec;
	lmqc = if_gm_last_member_query_count(pim_ifp);
	lmqt_msec = PIM_IGMP_LMQT_MSEC(
		lmqi_dsec, lmqc); /* lmqt_msec = (100 * lmqi_dsec) * lmqc */

	if (PIM_DEBUG_GM_TRACE) {
		zlog_debug("%s: group %pI4s source %pI4s on %s: LMQC=%d LMQI=%d dsec LMQT=%ld msec",
			   __func__, &group->group_addr, &source->source_addr, ifname, lmqc,
			   lmqi_dsec, lmqt_msec);
	}

	igmp_source_timer_on(group, source, lmqt_msec);
}

int igmp_v3_send_query(struct gm_group *group, int fd, const struct interface *ifp,
		       struct in_addr src_addr, char *query_buf, size_t query_buf_size,
		       int num_sources, struct in_addr dst_addr, struct in_addr group_addr,
		       int query_max_response_time_dsec, uint8_t s_flag,
		       uint8_t querier_robustness_variable, uint16_t querier_query_interval)
{
	const char *ifname = ifp->name;
	ssize_t msg_size;
	uint8_t max_resp_code;
	uint8_t qqic;
	ssize_t sent;
	struct sockaddr_in to;
	socklen_t tolen;
	uint16_t checksum;

	assert(num_sources >= 0);

	msg_size = IGMP_V3_SOURCES_OFFSET + (num_sources << 2);
	if ((size_t)msg_size > query_buf_size) {
		flog_err(EC_LIB_DEVELOPMENT,
			 "%s %s: unable to send: msg_size=%zd larger than query_buf_size=%zu",
			 __FILE__, __func__, msg_size, query_buf_size);
		return -1;
	}

	s_flag = PIM_FORCE_BOOLEAN(s_flag);
	assert((s_flag == 0) || (s_flag == 1));

	max_resp_code = igmp_msg_encode16to8(query_max_response_time_dsec);
	qqic = igmp_msg_encode16to8(querier_query_interval);

	/*
	  RFC 3376: 4.1.6. QRV (Querier's Robustness Variable)

	  If non-zero, the QRV field contains the [Robustness Variable]
	  value used by the querier, i.e., the sender of the Query.  If the
	  querier's [Robustness Variable] exceeds 7, the maximum value of
	  the QRV field, the QRV is set to zero.
	*/
	if (querier_robustness_variable > 7) {
		querier_robustness_variable = 0;
	}

	query_buf[0] = PIM_IGMP_MEMBERSHIP_QUERY;
	query_buf[1] = max_resp_code;
	*(uint16_t *)(query_buf + IGMP_CHECKSUM_OFFSET) =
		0; /* for computing checksum */
	memcpy(query_buf + 4, &group_addr, sizeof(struct in_addr));

	query_buf[8] = (s_flag << 3) | querier_robustness_variable;
	query_buf[9] = qqic;
	*(uint16_t *)(query_buf + IGMP_V3_NUMSOURCES_OFFSET) =
		htons(num_sources);

	checksum = in_cksum(query_buf, msg_size);
	*(uint16_t *)(query_buf + IGMP_CHECKSUM_OFFSET) = checksum;

	if (PIM_DEBUG_GM_PACKETS) {
		zlog_debug("Send IGMPv3 query to %pI4s on %s for group %pI4s, sources=%d msg_size=%zd s_flag=%x QRV=%u QQI=%u QQIC=%02x",
			   &dst_addr, ifname, &group_addr, num_sources, msg_size, s_flag,
			   querier_robustness_variable, querier_query_interval, qqic);
	}

	memset(&to, 0, sizeof(to));
	to.sin_family = AF_INET;
	to.sin_addr = dst_addr;
	tolen = sizeof(to);

	if (pim_sb_owns_interface(ifp))
		sent = pim_southbound.send(ifp, &src_addr, &dst_addr, PIM_IP_PROTO_IGMP, 1,
					   query_buf, msg_size);
	else
		sent = sendto(fd, query_buf, msg_size, MSG_DONTWAIT, (struct sockaddr *)&to, tolen);
	if (sent != (ssize_t)msg_size) {
		if (sent < 0) {
			zlog_warn("Send IGMPv3 query failed due to %pI4s on %s: group=%pI4s msg_size=%zd: errno=%d: %s",
				  &dst_addr, ifname, &group_addr, msg_size, errno,
				  safe_strerror(errno));
		} else {
			zlog_warn("Send IGMPv3 query failed due to %pI4s on %s: group=%pI4s msg_size=%zd: sent=%zd",
				  &dst_addr, ifname, &group_addr, msg_size, sent);
		}
		return -1;
	}

	/*
	  s_flag sanity test: s_flag must be set for general queries

	  RFC 3376: 6.6.1. Timer Updates

	  When a router sends or receives a query with a clear Suppress
	  Router-Side Processing flag, it must update its timers to reflect
	  the correct timeout values for the group or sources being queried.

	  General queries don't trigger timer update.
	*/
	if (!s_flag) {
		/* general query? */
		if (group_addr.s_addr == INADDR_ANY) {
			zlog_warn("%s: to %pI4s on %s: group=%pI4s sources=%d: s_flag is clear for general query!",
				  __func__, &dst_addr, ifname, &group_addr, num_sources);
		}
	}

	return 0;
}

void igmp_v3_recv_query(struct gm_sock *igmp, struct in_addr from, char *igmp_msg, int igmp_msg_len)
{
	struct interface *ifp;
	struct pim_interface *pim_ifp;
	struct in_addr group_addr;
	uint8_t resv_s_qrv = 0;
	uint8_t s_flag = 0;
	uint8_t qrv = 0;
	int i;

	memcpy(&group_addr, igmp_msg + 4, sizeof(struct in_addr));
	ifp = igmp->interface;
	pim_ifp = ifp->info;

	if ((size_t)igmp_msg_len < IGMP_V3_SOURCES_OFFSET) {
		zlog_warn("IGMP query v3 from %pI4s on %s is too short: %d < %u", &from, ifp->name,
			  igmp_msg_len, IGMP_V3_SOURCES_OFFSET);
		return;
	}

	/*
	 * RFC 3376: 4.1.6. QRV (Querier's Robustness Variable)
	 *
	 * Routers adopt the QRV value from the most recently received Query
	 * as their own [Robustness Variable] value, unless that most
	 * recently received QRV was zero, in which case the receivers use
	 * the default [Robustness Variable] value specified in section 8.1
	 * or a statically configured value.
	 */
	resv_s_qrv = igmp_msg[8];
	qrv = 7 & resv_s_qrv;
	igmp->querier_robustness_variable =
		qrv ? qrv : pim_ifp->gm_default_robustness_variable;

	/*
	 * RFC 3376: 4.1.7. QQIC (Querier's Query Interval Code)
	 *
	 * Multicast routers that are not the current querier adopt the QQI
	 * value from the most recently received Query as their own [Query
	 * Interval] value, unless that most recently received QQI was zero,
	 * in which case the receiving routers use the default.
	 */
	if (event_is_scheduled(igmp->t_other_querier_timer)) {
		/* other querier present */
		uint8_t qqic;
		uint16_t qqi;
		qqic = igmp_msg[9];
		qqi = igmp_msg_decode8to16(qqic);
		igmp->querier_query_interval =
			qqi ? qqi : pim_ifp->gm_default_query_interval;

		if (PIM_DEBUG_GM_TRACE) {
			zlog_debug("Querier %pI4s new query interval is %s QQI=%u sec (recv QQIC=%02x from %pI4s)",
				   &igmp->ifaddr, qqi ? "recv-non-default" : "default",
				   igmp->querier_query_interval, qqic, &from);
		}
	}

	/*
	 * RFC 3376: 6.6.1. Timer Updates
	 *
	 * When a router sends or receives a query with a clear Suppress
	 * Router-Side Processing flag, it must update its timers to reflect
	 * the correct timeout values for the group or sources being queried.
	 *
	 * General queries don't trigger timer update.
	 */
	s_flag = (1 << 3) & resv_s_qrv;

	if (!s_flag) {
		/* s_flag is clear */

		if (group_addr.s_addr == INADDR_ANY) {
			/* this is a general query */
			/* log that general query should have the s_flag set */
			if (PIM_DEBUG_GM_TRACE)
				zlog_debug("General IGMP query v3 from %pI4s on %s: Suppress Router-Side Processing flag is clear",
					   &from, ifp->name);
		} else {
			struct gm_group *group;

			/* this is a non-general query: perform timer updates */

			group = find_group_by_addr(igmp, group_addr);
			if (group) {
				uint16_t recv_num_sources_n;
				size_t max_sources;
				int recv_num_sources;

				memcpy(&recv_num_sources_n, igmp_msg + IGMP_V3_NUMSOURCES_OFFSET,
				       sizeof(recv_num_sources_n));
				recv_num_sources = ntohs(recv_num_sources_n);
				/*
				 * Sanitize packet Number of Sources against the
				 * bytes remaining in the message before using it
				 * as a loop bound.
				 */
				max_sources = ((size_t)igmp_msg_len - IGMP_V3_SOURCES_OFFSET) /
					      sizeof(struct in_addr);
				if ((size_t)recv_num_sources > max_sources) {
					zlog_warn("IGMP query v3 from %pI4s on %s truncated source list: sources=%d max=%zu len=%d",
						  &from, ifp->name, recv_num_sources, max_sources,
						  igmp_msg_len);
					return;
				}

				/*
				 * RFC 3376: 6.6.1. Timer Updates
				 * Query Q(G,A): Source Timer for sources in A
				 * are lowered to LMQT
				 * Query Q(G): Group Timer is lowered to LMQT
				 */
				if (recv_num_sources < 1) {
					/* Query Q(G): Group Timer is lowered to
					 * LMQT */

					igmp_group_timer_lower_to_lmqt(group);
				} else {
					/* Query Q(G,A): Source Timer for
					 * sources in A are lowered to LMQT */

					/* Scan sources in query and lower their
					 * timers to LMQT */
					struct in_addr *sources =
						(struct in_addr
							 *)(igmp_msg
							    + IGMP_V3_SOURCES_OFFSET);
					for (i = 0; i < recv_num_sources; ++i) {
						struct in_addr src_addr;
						struct gm_source *src;
						memcpy(&src_addr, sources + i,
						       sizeof(struct in_addr));
						src = igmp_find_source_by_addr(
							group, src_addr);
						if (src) {
							igmp_source_timer_lower_to_lmqt(
								src);
						}
					}
				}
			} else {
				/*
				 * A proxy interface sends joins for groups it
				 * has no local membership for. Queries for
				 * those groups are expected and are not a
				 * missing-state error.
				 */
				if (pim_ifp && pim_ifp->gm_proxy) {
					if (PIM_DEBUG_GM_TRACE)
						zlog_debug("IGMP query v3 from %pI4s on %s: could not find group %pI4s for timer update",
							   &from, ifp->name, &group_addr);
				} else {
					zlog_warn("IGMP query v3 from %pI4s on %s: could not find group %pI4s for timer update",
						  &from, ifp->name, &group_addr);
				}
			}
		}
	} /* s_flag is clear: timer updates */
}

static bool igmp_pkt_grp_addr_ok(struct interface *ifp, struct in_addr from, struct in_addr grp,
				 int rec_type)
{
	struct pim_interface *pim_ifp;

	pim_ifp = ifp->info;

	/* determine filtering status for group */
	if (pim_is_group_filtered(pim_ifp, &grp, NULL)) {
		if (PIM_DEBUG_GM_PACKETS) {
			zlog_debug("Filtering IGMPv3 group record %pI4 from %pI4s on %s per prefix-list %s or access-list %s",
				   &grp.s_addr, &from, ifp->name,
				   (pim_ifp->boundary_oil_plist ? pim_ifp->boundary_oil_plist
								: "(not found)"),
				   (pim_ifp->boundary_acl ? pim_ifp->boundary_acl : "(not found)"));
		}
		return false;
	}

	/*
	 * If we receive a igmp report with the group in 224.0.0.0/24
	 * then we should ignore it
	 */
	if (pim_is_group_224_0_0_0_24(grp)) {
		if (PIM_DEBUG_GM_PACKETS) {
			zlog_debug("Ignoring IGMPv3 group record %pI4 from %pI4s on %s group range falls in 224.0.0.0/24",
				   &grp.s_addr, &from, ifp->name);
		}
		return false;
	}

	/*
	 * RFC 4604
	 * section 2.2.1
	 * EXCLUDE mode does not apply to SSM addresses, and an SSM-aware router
	 * will ignore MODE_IS_EXCLUDE and CHANGE_TO_EXCLUDE_MODE requests in
	 * the SSM range.
	 */
	if (pim_is_grp_ssm(pim_ifp->pim, grp)) {
		switch (rec_type) {
		case IGMP_GRP_REC_TYPE_MODE_IS_EXCLUDE:
		case IGMP_GRP_REC_TYPE_CHANGE_TO_EXCLUDE_MODE:
			if (PIM_DEBUG_GM_PACKETS) {
				zlog_debug("Ignoring IGMPv3 group record %pI4 from %pI4s on %s exclude mode in SSM range",
					   &grp.s_addr, &from, ifp->name);
			}
			return false;
		}
	}

	return true;
}

/*
 * A local join (ip igmp join-group) was added to, or removed from, a proxy
 * join for the same (S,G) on ifp.  Both share one kernel membership, so the
 * kernel reports no change, and our own reports for (S,G) are only learned
 * while the local join exists (see igmp_self_report_joins()).  Apply the
 * change as if we had received the corresponding report from ourselves.
 */
void igmp_local_join_shared(struct interface *ifp, struct in_addr group, struct in_addr source,
			    bool join)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct gm_sock *igmp;

	if (!pim_ifp || !pim_ifp->gm_socket_list || !listcount(pim_ifp->gm_socket_list))
		return;

	igmp = listnode_head(pim_ifp->gm_socket_list);

	if (PIM_DEBUG_GM_EVENTS)
		zlog_debug("%s: local join for (%pI4,%pI4) on %s %s proxy join", __func__, &source,
			   &group, ifp->name, join ? "added to" : "removed from");

	if (pim_addr_is_any(source)) {
		if (join)
			igmpv3_report_isex(igmp, igmp->ifaddr, group, 0, NULL, 0);
		else
			igmpv3_report_toin(igmp, igmp->ifaddr, group, 0, NULL);
	} else {
		if (join)
			igmpv3_report_isin(igmp, igmp->ifaddr, group, 1, &source);
		else
			igmpv3_report_block(igmp, igmp->ifaddr, group, 1, &source);
	}
}

/*
 * Reduce a group record from one of our own reports to what is not owed to
 * proxy-only joins on ifp (see igmp_self_report_joins()):
 *  - EXCLUDE records come from a proxy (*,G) join; keep only the local (S,G)
 *    joins, as an IS_IN record.
 *  - INCLUDE/ALLOW/BLOCK records: drop the sources of proxy-only (S,G)
 *    joins.
 * Returns the number of sources left in *out (to be freed by the caller),
 * or -1 when nothing is left and the record must be ignored.  A TO_IN
 * record is never ignored: with nothing left it becomes TO_IN {}.
 */
static int igmpv3_self_record_filter(struct interface *ifp, struct in_addr group,
				     const struct igmp_self_joins *sj, int *rec_type,
				     int num_sources, const uint8_t *sources, struct in_addr **out)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct listnode *node;
	struct gm_join *ij;
	struct in_addr *srcs;
	int n = 0;

	*out = NULL;
	srcs = XCALLOC(MTYPE_TMP,
		       (MAX(num_sources, (int)pim_ifp->gm_join_list->count) + 1) * sizeof(*srcs));

	switch (*rec_type) {
	case IGMP_GRP_REC_TYPE_MODE_IS_EXCLUDE:
	case IGMP_GRP_REC_TYPE_CHANGE_TO_EXCLUDE_MODE:
		if (!sj->proxy_any) {
			/* not the proxy's: some other local (*,G) membership */
			for (n = 0; n < num_sources; n++)
				memcpy(&srcs[n], sources + n * sizeof(*srcs), sizeof(*srcs));
			*out = srcs;
			return n;
		}
		for (ALL_LIST_ELEMENTS_RO(pim_ifp->gm_join_list, node, ij))
			if (ij->join_type != GM_JOIN_PROXY &&
			    !pim_addr_cmp(ij->group_addr, group) &&
			    !pim_addr_is_any(ij->source_addr))
				srcs[n++] = ij->source_addr;
		*rec_type = IGMP_GRP_REC_TYPE_MODE_IS_INCLUDE;
		break;
	default:
		for (int j = 0; j < num_sources; j++) {
			struct in_addr src;

			memcpy(&src, sources + j * sizeof(src), sizeof(src));
			if (!igmp_proxy_only_join(ifp, group, src))
				srcs[n++] = src;
		}
	}

	if (!n) {
		/*
		 * A change to INCLUDE still applies to whatever we learned
		 * from our own reports for the group (e.g. a local (*,G) join
		 * was just removed while proxy (S,G) joins remain): pass it on
		 * as TO_IN {}, a leave, which is ignored if there is no state.
		 */
		if (*rec_type == IGMP_GRP_REC_TYPE_CHANGE_TO_INCLUDE_MODE) {
			*out = srcs;
			return 0;
		}
		XFREE(MTYPE_TMP, srcs);
		return -1;
	}

	*out = srcs;
	return n;
}

int igmp_v3_recv_report(struct gm_sock *igmp, struct in_addr from, char *igmp_msg, int igmp_msg_len)
{
	int num_groups;
	size_t max_groups;
	uint8_t *group_record;
	uint8_t *report_pastend = (uint8_t *)igmp_msg + igmp_msg_len;
	struct interface *ifp = igmp->interface;
	struct pim_interface *pim_ifp = ifp->info;
	int i;

	if (igmp->mtrace_only)
		return 0;

	if (igmp_msg_len < IGMP_V3_MSG_MIN_SIZE) {
		zlog_warn("Recv IGMP report v3 from %pI4s on %s: size=%d shorter than minimum=%d",
			  &from, ifp->name, igmp_msg_len, IGMP_V3_MSG_MIN_SIZE);
		return -1;
	}

	if (igmp_validate_checksum(igmp_msg, igmp_msg_len) == -1) {
		zlog_warn("Recv IGMPv3 report from %pI4s on %s with invalid checksum", &from,
			  ifp->name);
		return -1;
	}

	/* Collecting IGMP Rx stats */
	igmp->igmp_stats.report_v3++;

	if (pim_ifp->igmp_version == 2) {
		zlog_warn(
			"Received Version 3 packet but interface: %s is configured for version 2",
			ifp->name);
		return -1;
	}

	num_groups = ntohs(
		*(uint16_t *)(igmp_msg + IGMP_V3_REPORT_NUMGROUPS_OFFSET));
	if (num_groups < 1) {
		zlog_warn("Recv IGMP report v3 from %pI4s on %s: missing group records", &from,
			  ifp->name);
		return -1;
	}

	/*
	 * Sanitize Number of Group Records against remaining bytes before using
	 * it as a loop bound (minimum-sized records; larger records are still
	 * rejected by the per-record checks below).
	 */
	max_groups = ((size_t)igmp_msg_len - IGMP_V3_REPORT_GROUPPRECORD_OFFSET) /
		     IGMP_V3_GROUP_RECORD_MIN_SIZE;
	if ((size_t)num_groups > max_groups) {
		zlog_warn("Recv IGMP report v3 from %pI4s on %s: too many group records: groups=%d max=%zu len=%d",
			  &from, ifp->name, num_groups, max_groups, igmp_msg_len);
		return -1;
	}

	if (PIM_DEBUG_GM_PACKETS) {
		zlog_debug("Recv IGMP report v3 from %pI4s on %s: size=%d groups=%d", &from,
			   ifp->name, igmp_msg_len, num_groups);
	}

	group_record = (uint8_t *)igmp_msg + IGMP_V3_REPORT_GROUPPRECORD_OFFSET;

	/* Scan groups */
	for (i = 0; i < num_groups; ++i) {
		struct in_addr rec_group;
		struct in_addr *srcs, *self_srcs;
		struct igmp_self_joins sj;
		uint8_t *sources;
		uint8_t *src;
		int rec_type;
		int rec_auxdatalen;
		int rec_num_sources;
		size_t max_sources;
		size_t record_len;
		int j;

		if ((group_record + IGMP_V3_GROUP_RECORD_MIN_SIZE)
		    > report_pastend) {
			zlog_warn("Recv IGMP report v3 from %pI4s on %s: group record beyond report end",
				  &from, ifp->name);
			return -1;
		}

		rec_type = group_record[IGMP_V3_GROUP_RECORD_TYPE_OFFSET];
		rec_auxdatalen =
			group_record[IGMP_V3_GROUP_RECORD_AUXDATALEN_OFFSET];
		rec_num_sources = ntohs(*(
			uint16_t *)(group_record
				    + IGMP_V3_GROUP_RECORD_NUMSOURCES_OFFSET));

		memcpy(&rec_group,
		       group_record + IGMP_V3_GROUP_RECORD_GROUP_OFFSET,
		       sizeof(struct in_addr));

		if (PIM_DEBUG_GM_PACKETS) {
			zlog_debug("    Recv IGMP report v3 (type %d) from %pI4s on %s: record=%d auxdatalen=%d sources=%d group=%pI4",
				   rec_type, &from, ifp->name, i, rec_auxdatalen, rec_num_sources,
				   &rec_group);
		}

		/* Scan sources */

		sources = group_record + IGMP_V3_GROUP_RECORD_SOURCE_OFFSET;
		/*
		 * Sanitize Number of Sources against remaining bytes before
		 * using it as a loop bound.
		 */
		max_sources = (size_t)(report_pastend - sources) / sizeof(struct in_addr);
		if ((size_t)rec_num_sources > max_sources) {
			zlog_warn("Recv IGMP report v3 from %pI4s on %s: truncated group source list: sources=%d max=%zu",
				  &from, ifp->name, rec_num_sources, max_sources);
			return -1;
		}

		record_len = IGMP_V3_GROUP_RECORD_MIN_SIZE + ((size_t)rec_num_sources << 2) +
			     ((size_t)rec_auxdatalen << 2);
		if (group_record + record_len > report_pastend) {
			zlog_warn("Recv IGMP report v3 from %pI4s on %s: group record beyond report end",
				  &from, ifp->name);
			return -1;
		}

		for (j = 0, src = sources; j < rec_num_sources; ++j, src += 4) {
			if (PIM_DEBUG_GM_PACKETS) {
				char src_str[200];

				if (!inet_ntop(AF_INET, src, src_str,
					       sizeof(src_str)))
					snprintf(src_str, sizeof(src_str),
						 "<source?>");

				zlog_debug("        Recv IGMP report v3 from %pI4s on %s: record=%d group=%pI4 source=%s",
					   &from, ifp->name, i, &rec_group, src_str);
			}
		} /* for (sources) */


		/* Our own report: ignore what our proxy-only joins account for */
		srcs = (struct in_addr *)sources;
		self_srcs = NULL;
		if (igmp_self_report_joins(ifp, from, rec_group, &sj) && !sj.local_any) {
			rec_num_sources = igmpv3_self_record_filter(ifp, rec_group, &sj, &rec_type,
								    rec_num_sources, sources,
								    &self_srcs);
			srcs = self_srcs;
			if (rec_num_sources < 0) {
				if (PIM_DEBUG_GM_PACKETS)
					zlog_debug("    Ignoring IGMP report v3 record=%d group=%pI4 from ourselves on %s: proxied",
						   i, &rec_group, ifp->name);
				group_record += record_len;
				continue;
			}
		}

		if (igmp_pkt_grp_addr_ok(ifp, from, rec_group, rec_type))
			switch (rec_type) {
			case IGMP_GRP_REC_TYPE_MODE_IS_INCLUDE:
				igmpv3_report_isin(igmp, from, rec_group, rec_num_sources, srcs);
				break;
			case IGMP_GRP_REC_TYPE_MODE_IS_EXCLUDE:
				igmpv3_report_isex(igmp, from, rec_group, rec_num_sources, srcs, 0);
				break;
			case IGMP_GRP_REC_TYPE_CHANGE_TO_INCLUDE_MODE:
				igmpv3_report_toin(igmp, from, rec_group, rec_num_sources, srcs);
				break;
			case IGMP_GRP_REC_TYPE_CHANGE_TO_EXCLUDE_MODE:
				igmpv3_report_toex(igmp, from, rec_group, rec_num_sources, srcs);
				break;
			case IGMP_GRP_REC_TYPE_ALLOW_NEW_SOURCES:
				igmpv3_report_allow(igmp, from, rec_group, rec_num_sources, srcs);
				break;
			case IGMP_GRP_REC_TYPE_BLOCK_OLD_SOURCES:
				igmpv3_report_block(igmp, from, rec_group, rec_num_sources, srcs);
				break;
			default:
				zlog_warn("Recv IGMP report v3 from %pI4s on %s: unknown record type: type=%d",
					  &from, ifp->name, rec_type);
			}

		XFREE(MTYPE_TMP, self_srcs);
		group_record += record_len;

	} /* for (group records) */

	return 0;
}
