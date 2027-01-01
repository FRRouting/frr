// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PIM for Quagga
 * Copyright (C) 2008  Everton da Silva Marques
 */

#include <zebra.h>

#include "log.h"
#include "zclient.h"
#include "memory.h"
#include "frrevent.h"
#include "linklist.h"
#include "vty.h"
#include "plist.h"
#include "hash.h"
#include "jhash.h"
#include "wheel.h"
#include "network.h"
#include "frrdistance.h"

#include "pimd.h"
#include "pim_pim.h"
#include "pim_str.h"
#include "pim_time.h"
#include "pim_iface.h"
#include "pim_join.h"
#include "pim_zlookup.h"
#include "pim_upstream.h"
#include "pim_ifchannel.h"
#include "pim_neighbor.h"
#include "pim_rpf.h"
#include "pim_zebra.h"
#include "pim_oil.h"
#include "pim_macro.h"
#include "pim_rp.h"
#include "pim_register.h"
#include "pim_msdp.h"
#include "pim_jp_agg.h"
#include "pim_nht.h"
#include "pim_ssm.h"
#include "pim_vxlan.h"
#include "pim_mlag.h"
#include "pim_state_refresh.h"
#include "pim_dm.h"

static void join_timer_stop(struct pim_upstream *up);
static void prune_timer_stop(struct pim_upstream *up);
static void
pim_upstream_update_assert_tracking_desired(struct pim_upstream *up);
static bool pim_upstream_sg_running_proc(struct pim_upstream *up);

/*
 * A (*,G) or a (*,*) is going away
 * remove the parent pointer from
 * those pointing at us
 */
static void pim_upstream_remove_children(struct pim_instance *pim,
					 struct pim_upstream *up)
{
	struct pim_upstream *child;

	if (!up->sources)
		return;

	while (!list_isempty(up->sources)) {
		child = listnode_head(up->sources);
		listnode_delete(up->sources, child);
		if (PIM_UPSTREAM_FLAG_TEST_SRC_LHR(child->flags)) {
			PIM_UPSTREAM_FLAG_UNSET_SRC_LHR(child->flags);
			child = pim_upstream_del(pim, child, __func__);
		}
		if (child) {
			child->parent = NULL;
			if (PIM_UPSTREAM_FLAG_TEST_USE_RPT(child->flags))
				pim_upstream_mroute_iif_update(
						child->channel_oil,
						__func__);
		}
	}
	list_delete(&up->sources);
}

/*
 * A (*,G) or a (*,*) is being created
 * Find the children that would point
 * at us.
 */
static void pim_upstream_find_new_children(struct pim_instance *pim,
					   struct pim_upstream *up)
{
	struct pim_upstream *child;

	if (!pim_addr_is_any(up->sg.src) && !pim_addr_is_any(up->sg.grp))
		return;

	if (pim_addr_is_any(up->sg.src) && pim_addr_is_any(up->sg.grp))
		return;

	frr_each (rb_pim_upstream, &pim->upstream_head, child) {
		if (!pim_addr_is_any(up->sg.grp) &&
		    !pim_addr_cmp(child->sg.grp, up->sg.grp) && (child != up)) {
			child->parent = up;
			listnode_add_sort(up->sources, child);
			if (PIM_UPSTREAM_FLAG_TEST_USE_RPT(child->flags))
				pim_upstream_mroute_iif_update(
						child->channel_oil,
						__func__);
		}
	}
}

/*
 * If we have a (*,*) || (S,*) there is no parent
 * If we have a (S,G), find the (*,G)
 * If we have a (*,G), find the (*,*)
 */
static struct pim_upstream *pim_upstream_find_parent(struct pim_instance *pim,
						     struct pim_upstream *child)
{
	pim_sgaddr any = child->sg;
	struct pim_upstream *up = NULL;

	// (S,G)
	if (!pim_addr_is_any(child->sg.src) &&
	    !pim_addr_is_any(child->sg.grp)) {
		any.src = PIMADDR_ANY;
		up = pim_upstream_find(pim, &any);

		if (up)
			listnode_add(up->sources, child);

		/*
		 * In case parent is MLAG entry copy the data to child
		 */
		if (up && PIM_UPSTREAM_FLAG_TEST_MLAG_INTERFACE(up->flags)) {
			PIM_UPSTREAM_FLAG_SET_MLAG_INTERFACE(child->flags);
			if (PIM_UPSTREAM_FLAG_TEST_MLAG_NON_DF(up->flags))
				PIM_UPSTREAM_FLAG_SET_MLAG_NON_DF(child->flags);
			else
				PIM_UPSTREAM_FLAG_UNSET_MLAG_NON_DF(
					child->flags);
		}

		return up;
	}

	return NULL;
}

static void upstream_channel_oil_detach(struct pim_instance *pim, struct pim_upstream *up)
{
	struct channel_oil *channel_oil = up->channel_oil;

	if (!channel_oil)
		return;

	/*
	 * Detach upstream ownership first. If the OIL got deleted as a side
	 * effect of prior prune paths, skip deref on the stale pointer.
	 *
	 * We intentionally compare pointer identity here: pimd runs on a
	 * single-threaded event loop, so no concurrent ABA re-create of the
	 * same (S,G) OIL can happen between clearing up->channel_oil and this
	 * lookup.
	 */
	up->channel_oil = NULL;
	if (pim_find_channel_oil(pim, &up->sg) != channel_oil)
		return;

	channel_oil->up = NULL;

	/* attempt to delete channel_oil; if channel_oil is being held
	 * because of other references cleanup info such as "Mute"
	 * inferred from the parent upstream
	 */
	pim_channel_oil_upstream_deref(channel_oil);
}

static void pim_upstream_timers_stop(struct pim_upstream *up)
{
	event_cancel(&up->t_ka_timer);
	event_cancel(&up->t_rs_timer);
	event_cancel(&up->t_msdp_reg_timer);
	event_cancel(&up->t_join_timer);
	event_cancel(&up->t_prune_timer);
	event_cancel(&up->t_staterefresh_timer);
	event_cancel(&up->t_graft_timer);
	event_cancel(&up->t_prune_limit_timer);
}

struct pim_upstream *pim_upstream_del(struct pim_instance *pim,
				      struct pim_upstream *up, const char *name)
{
	struct listnode *node, *nnode;
	struct pim_ifchannel *ch;
	int c_oil_ref_count = up->channel_oil ? up->channel_oil->oil_ref_count : -1;
#if PIM_IPV == 4
	bool notify_msdp = false;
#endif /* PIM_IPV == 4 */

	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("%s(%s): Delete (%s:%u:%u)%s[%s] ref count: %d, flags: %d c_oil ref count %d (Pre decrement)",
			   __func__, name, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, pim->vrf->name,
			   up->ref_count, up->flags, c_oil_ref_count);

	 assert(up->ref_count > 0);

	--up->ref_count;

	if (up->ref_count >= 1)
		return up;

	if (PIM_DEBUG_TRACE)
		zlog_debug("pim_upstream free vrf:%s (%s:%u:%u)%s flags 0x%x", pim->vrf->name,
			   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, up->flags);

	if (pim_up_mlag_is_local(up))
		pim_mlag_up_local_del(pim, up);

	pim_upstream_timers_stop(up);

	if (up->join_state == PIM_UPSTREAM_JOINED) {
		pim_jp_agg_single_upstream_send(&up->rpf, up, 0);

#if PIM_IPV == 4
		if (pim_addr_is_any(up->sg.src)) {
			/* if a (*, G) entry in the joined state is being
			 * deleted we
			 * need to notify MSDP */
			notify_msdp = true;
		}
#endif /* PIM_IPV == 4 */
	}

	prune_timer_stop(up);
	join_timer_stop(up);

	pim_jp_agg_remove_upstream(pim, up);
	pim_jp_agg_upstream_verification(up, false);
	up->rpf.source_nexthop.interface = NULL;

	if (!pim_addr_is_any(up->sg.src)) {
		if (pim->upstream_sg_wheel)
			wheel_remove_item(pim->upstream_sg_wheel, up);
#if PIM_IPV == 4
		notify_msdp = true;
#endif /* PIM_IPV == 4 */
	}

	pim_southbound.mroute_uninstall(up->channel_oil, __func__);
	upstream_channel_oil_detach(pim, up);

	for (ALL_LIST_ELEMENTS(up->ifchannels, node, nnode, ch))
		pim_ifchannel_delete(ch);
	list_delete(&up->ifchannels);

	pim_upstream_remove_children(pim, up);
	if (up->sources)
		list_delete(&up->sources);

	if (up->parent && up->parent->sources)
		listnode_delete(up->parent->sources, up);
	up->parent = NULL;

	rb_pim_upstream_del(&pim->upstream_head, up);

#if PIM_IPV == 4
	if (notify_msdp) {
		pim_msdp_up_del(pim, &up->sg);
	}
#endif /* PIM_IPV == 4 */

	/* When RP gets deleted, pim_rp_del() deregister addr with Zebra NHT
	 * and assign up->upstream_addr as INADDR_ANY.
	 * So before de-registering the upstream address, check if is not equal
	 * to INADDR_ANY. This is done in order to avoid de-registering for
	 * 255.255.255.255 which is maintained for some reason..
	 */
	if (!pim_addr_is_any(up->upstream_addr)) {
		/* Deregister addr with Zebra NHT */
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: Deregister upstream (%s:%u:%u)%s addr %pPA with Zebra NHT",
				   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
				   &up->upstream_addr);
		pim_nht_delete_tracked(pim, up->upstream_addr, up, NULL);
	}

	XFREE(MTYPE_PIM_UPSTREAM, up);

	return NULL;
}

void pim_upstream_send_join(struct pim_upstream *up)
{
	if (!up->rpf.source_nexthop.interface) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		return;
	}

	if (PIM_DEBUG_PIM_TRACE) {
		zlog_debug("%s: RPF'(%s:%u:%u)%s=%pPA(%s) for Interface %s", __func__,
			   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, &up->rpf.rpf_addr,
			   pim_upstream_state2str(up->join_state),
			   up->rpf.source_nexthop.interface->name);
		if (pim_rpf_addr_is_inaddr_any(&up->rpf)) {
			zlog_debug("%s: can't send join upstream: RPF'(%s:%u:%u)%s=%pPA", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, &up->rpf.rpf_addr);
			/* warning only */
		}
	}

	/* send Join(S,G) to the current upstream neighbor */
	pim_jp_agg_single_upstream_send(&up->rpf, up, 1 /* join */);
}

static void on_graft_timer(struct event *t)
{
	struct pim_upstream *up;

	up = EVENT_ARG(t);

	if (!up)
		return;

	if (!up->rpf.source_nexthop.interface) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		return;
	}

	if (!up->channel_oil || !up->channel_oil->installed)
		return;

	pim_mroute_update_counters(up->channel_oil);

	/*
	 * Don't send the join if the outgoing interface is a loopback
	 * But since this might change leave the join timer running
	 */
	if (up->rpf.source_nexthop.interface && !if_is_loopback(up->rpf.source_nexthop.interface))
		pim_dm_graft_send(up->rpf, up);

	graft_timer_start(up);
}

static void on_staterefresh_timer(struct event *t)
{
	struct pim_upstream *up;

	up = EVENT_ARG(t);

	if (!up)
		return;

	if (!up->rpf.source_nexthop.interface) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		return;
	}

	if (!up->channel_oil || !up->channel_oil->installed)
		return;

	pim_mroute_update_counters(up->channel_oil);

	/*
	 * Don't send the message if the outgoing interface is a loopback
	 * But since this might change leave the join timer running
	 */
	if (pim_if_connected_to_source(up->rpf.source_nexthop.interface, up->sg.src)) {
		if (up->rpf.source_nexthop.interface &&
		    !if_is_loopback(up->rpf.source_nexthop.interface))
			pim_send_staterefresh(up);
	}
	staterefresh_timer_start(up);
}


static void on_prune_timer(struct event *t)
{
	struct pim_upstream *up;
	struct pim_instance *pim;

	up = EVENT_ARG(t);
	pim = up->pim;

	if (!up->rpf.source_nexthop.interface) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		return;
	}

	if (!up->channel_oil || !up->channel_oil->installed)
		return;

	pim_mroute_update_counters(up->channel_oil);

	/*
	 * Have we seen packets? Data planes without per route counters report
	 * the traffic instead (see `pim_upstream_sg_running_proc`).
	 */
	if (!pim_southbound.mroute_update_counters) {
		if (!pim_upstream_data_started(up)) {
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("%s[(%s:%u:%u)%s]: %s no traffic reported by the data plane",
					   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
					   pim->vrf->name);
			prune_timer_start(up);
			return;
		}
	} else if ((up->channel_oil->cc.oldpktcnt >= up->channel_oil->cc.pktcnt) &&
		   (up->channel_oil->cc.lastused / 100 > 30)) {
		if (PIM_DEBUG_PIM_TRACE) {
			zlog_debug("%s[(%s:%u:%u)%s]: %s old packet count is equal or lastused is greater than 30, (%ld,%ld,%lld)",
				   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
				   pim->vrf->name, up->channel_oil->cc.oldpktcnt,
				   up->channel_oil->cc.pktcnt, up->channel_oil->cc.lastused / 100);
		}
		prune_timer_start(up);
		return;
	}

	/*
	 * Don't send the join if the outgoing interface is a loopback
	 * But since this might change leave the join timer running
	 */
	if (up->rpf.source_nexthop.interface && !if_is_loopback(up->rpf.source_nexthop.interface))
		pim_dm_prune_send(up->rpf, up, 0);

	prune_timer_start(up);
}

static void on_prune_limit_timer(struct event *t)
{
	struct pim_upstream *up;

	up = EVENT_ARG(t);
	if (PIM_DEBUG_PIM_J_P)
		zlog_debug("%s: Prune limit timer expired for upstream (s,g)=(%s:%u:%u)%pSG",
			   __func__, PIM_DEBUG_VRF(up->pim->vrf), &up->sg);
}


static void on_join_timer(struct event *t)
{
	struct pim_upstream *up;

	up = EVENT_ARG(t);

	if (!up->rpf.source_nexthop.interface) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		return;
	}

	/*
	 * In the case of a FHR we will not have anyone to send this to.
	 */
	if (PIM_UPSTREAM_FLAG_TEST_FHR(up->flags))
		return;

	/*
	 * Don't send the join if the outgoing interface is a loopback
	 * But since this might change leave the join timer running
	 */
	if (up->rpf.source_nexthop
		    .interface && !if_is_loopback(up->rpf.source_nexthop.interface))
		pim_upstream_send_join(up);

	join_timer_start(up);
}

static void prune_timer_stop(struct pim_upstream *up)
{
	event_cancel(&up->t_prune_timer);
}

static void join_timer_stop(struct pim_upstream *up)
{
	struct pim_neighbor *nbr = NULL;

	event_cancel(&up->t_join_timer);

	if (up->rpf.source_nexthop.interface)
		nbr = pim_neighbor_find(up->rpf.source_nexthop.interface,
					up->rpf.rpf_addr, true);

	if (nbr) {
		pim_jp_agg_remove_group(nbr->upstream_jp_agg, up, nbr);

		pim_jp_agg_upstream_verification(up, false);
	}
}

void prune_timer_start(struct pim_upstream *up)
{
	struct pim_neighbor *nbr = NULL;

	if (up->rpf.source_nexthop.interface) {
		nbr = pim_neighbor_find(up->rpf.source_nexthop.interface, up->rpf.rpf_addr, true);

		if (PIM_DEBUG_PIM_EVENTS) {
			zlog_debug("%s: starting %d sec timer for upstream (S,G)=(%s:%u:%u)%s",
				   __func__, router->t_periodic, PIM_DEBUG_VRF(up->pim->vrf),
				   up->sg_str);
		}
	}

	if (nbr) {
		event_cancel(&up->t_prune_timer);
		pim_jp_agg_add_group(nbr->upstream_jp_agg, up, false, nbr);
	} else {
		event_cancel(&up->t_prune_timer);
		event_add_timer(router->master, on_prune_timer, up, router->t_periodic,
				&up->t_prune_timer);
	}
	pim_jp_agg_upstream_verification(up, true);
}

void prune_limit_timer_start(struct pim_upstream *up)
{
	event_cancel(&up->t_prune_limit_timer);
	event_add_timer(router->master, on_prune_limit_timer, up, router->t_prune_limit,
			&up->t_prune_limit_timer);
	if (PIM_DEBUG_PIM_J_P)
		zlog_debug("%s: Started Prune limit timer (%ds) for upstream (s,g)=(%s:%u:%u)%pSG",
			   __func__, router->t_prune_limit, PIM_DEBUG_VRF(up->pim->vrf), &up->sg);
}

bool should_limit_prune(struct pim_upstream *up)
{
	return event_is_scheduled(up->t_prune_limit_timer);
}

void graft_timer_start(struct pim_upstream *up)
{
	if (PIM_DEBUG_PIM_EVENTS) {
		zlog_debug("%s: starting %d sec timer for upstream (S,G)=(%s:%u:%u)%s", __func__,
			   PIM_DEFAULT_GRAFT_RETRY_PERIOD, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
	}

	event_cancel(&up->t_graft_timer);
	event_add_timer(router->master, on_graft_timer, up, PIM_DEFAULT_GRAFT_RETRY_PERIOD,
			&up->t_graft_timer);
	pim_jp_agg_upstream_verification(up, true);
}

void staterefresh_timer_start(struct pim_upstream *up)
{
	event_cancel(&up->t_staterefresh_timer);
	event_add_timer(router->master, on_staterefresh_timer, up, up->pim->staterefresh_time,
			&up->t_staterefresh_timer);
}

void join_timer_start(struct pim_upstream *up)
{
	const struct pim_interface *pim_interface = NULL;
	struct pim_neighbor *nbr = NULL;

	if (up->rpf.source_nexthop.interface) {
		pim_interface = up->rpf.source_nexthop.interface->info;
		nbr = pim_neighbor_find(up->rpf.source_nexthop.interface,
					up->rpf.rpf_addr, true);
	}

	if (nbr) {
		if (PIM_DEBUG_PIM_EVENTS) {
			zlog_debug("%s: starting %d sec timer for upstream (S,G)=(%s:%u:%u)%s neighbor %pPA",
				   __func__, pim_neigh_jp_period(nbr), PIM_DEBUG_VRF(up->pim->vrf),
				   up->sg_str, &nbr->source_addr);
		}

		pim_jp_agg_add_group(nbr->upstream_jp_agg, up, 1, nbr);
	} else {
		int t_periodic = router->t_periodic;

		if (pim_interface)
			t_periodic = pim_if_jp_period(pim_interface);

		if (PIM_DEBUG_PIM_EVENTS) {
			zlog_debug("%s: starting %d sec timer for upstream (S,G)=(%s:%u:%u)%s",
				   __func__, t_periodic, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		}

		event_cancel(&up->t_join_timer);
		event_add_timer(router->master, on_join_timer, up, t_periodic, &up->t_join_timer);
	}

	pim_jp_agg_upstream_verification(up, true);
}

/*
 * This is only called when we are switching the upstream
 * J/P from one neighbor to another
 *
 * As such we need to remove from the old list and
 * add to the new list.
 */
void pim_upstream_join_timer_restart(struct pim_upstream *up,
				     struct pim_rpf *old)
{
	// event_cancel(&up->t_join_timer);
	join_timer_start(up);
}

static void pim_upstream_join_timer_restart_msec(struct pim_upstream *up,
						 int interval_msec)
{
	if (PIM_DEBUG_PIM_EVENTS) {
		zlog_debug("%s: restarting %d msec timer for upstream (S,G)=(%s:%u:%u)%s",
			   __func__, interval_msec, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
	}

	event_cancel(&up->t_join_timer);
	event_add_timer_msec(router->master, on_join_timer, up, interval_msec,
			     &up->t_join_timer);
}

void pim_update_suppress_timers(uint32_t suppress_time)
{
	struct pim_instance *pim;
	struct vrf *vrf;
	unsigned int old_rp_ka_time;

	/* stash the old one so we know which values were manually configured */
	old_rp_ka_time = MIN(PIM_RP_KEEPALIVE_PERIOD, UINT16_MAX);
	router->register_suppress_time = suppress_time;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		pim = vrf->info;
		if (!pim)
			continue;

		/* Only adjust if not manually configured */
		if (pim->rp_keep_alive_time == old_rp_ka_time)
			pim->rp_keep_alive_time = MIN(PIM_RP_KEEPALIVE_PERIOD, UINT16_MAX);
	}
}

void pim_upstream_join_suppress(struct pim_upstream *up, pim_addr rpf,
				int holdtime)
{
	long t_joinsuppress_msec;
	long join_timer_remain_msec = 0;
	struct pim_neighbor *nbr = NULL;

	if (!up->rpf.source_nexthop.interface) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		return;
	}

	t_joinsuppress_msec =
		MIN(pim_if_t_suppressed_msec(up->rpf.source_nexthop.interface),
		    1000 * holdtime);

	if (event_is_scheduled(up->t_join_timer))
		join_timer_remain_msec =
			pim_time_timer_remain_msec(up->t_join_timer);
	else {
		/* Remove it from jp agg from the nbr for suppression */
		nbr = pim_neighbor_find(up->rpf.source_nexthop.interface,
					up->rpf.rpf_addr, true);

		if (nbr) {
			join_timer_remain_msec =
				pim_time_timer_remain_msec(nbr->jp_timer);
		}
	}

	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("%s %s: detected Join(%s:%u:%u)%s to RPF'(S,G)=%pPA: join_timer=%ld msec t_joinsuppress=%ld msec",
			   __FILE__, __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, &rpf,
			   join_timer_remain_msec, t_joinsuppress_msec);

	if (join_timer_remain_msec < t_joinsuppress_msec) {
		if (PIM_DEBUG_PIM_TRACE) {
			zlog_debug("%s %s: suppressing Join(S,G)=(%s:%u:%u)%s for %ld msec",
				   __FILE__, __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
				   t_joinsuppress_msec);
		}

		if (nbr) {
			pim_jp_agg_remove_group(nbr->upstream_jp_agg, up, nbr);

			pim_jp_agg_upstream_verification(up, false);
		}
		pim_upstream_join_timer_restart_msec(up, t_joinsuppress_msec);
	}
}

void pim_upstream_join_timer_decrease_to_t_override(const char *debug_label,
						    struct pim_upstream *up)
{
	long join_timer_remain_msec;
	int t_override_msec;

	if (!up->rpf.source_nexthop.interface) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		return;
	}

	t_override_msec =
		pim_if_t_override_msec(up->rpf.source_nexthop.interface);

	if (event_is_scheduled(up->t_join_timer)) {
		join_timer_remain_msec =
			pim_time_timer_remain_msec(up->t_join_timer);
	} else {
		/* upstream join tracked with neighbor jp timer */
		struct pim_neighbor *nbr;

		nbr = pim_neighbor_find(up->rpf.source_nexthop.interface,
					up->rpf.rpf_addr, true);

		if (nbr)
			join_timer_remain_msec =
				pim_time_timer_remain_msec(nbr->jp_timer);
		else
			/* Manipulate such that override takes place */
			join_timer_remain_msec = t_override_msec + 1;
	}

	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("%s: to RPF'(%s:%u:%u)%s=%pPA: join_timer=%ld msec t_override=%d msec",
			   debug_label, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, &up->rpf.rpf_addr,
			   join_timer_remain_msec, t_override_msec);

	if (join_timer_remain_msec > t_override_msec) {
		if (PIM_DEBUG_PIM_TRACE) {
			zlog_debug("%s: decreasing (S,G)=(%s:%u:%u)%s join timer to t_override=%d msec",
				   debug_label, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
				   t_override_msec);
		}

		pim_upstream_join_timer_restart_msec(up, t_override_msec);
	}
}

static void forward_on(struct pim_upstream *up)
{
	struct listnode *chnode;
	struct listnode *chnextnode;
	struct pim_ifchannel *ch = NULL;

	/* scan (S,G) state */
	for (ALL_LIST_ELEMENTS(up->ifchannels, chnode, chnextnode, ch)) {
		if (pim_macro_chisin_oiflist(ch))
			pim_forward_start(ch);

	} /* scan iface channel list */
}

static void forward_off(struct pim_upstream *up)
{
	struct listnode *chnode;
	struct listnode *chnextnode;
	struct pim_ifchannel *ch;

	/* scan per-interface (S,G) state */
	for (ALL_LIST_ELEMENTS(up->ifchannels, chnode, chnextnode, ch)) {

		pim_forward_stop(ch);

	} /* scan iface channel list */
}

int pim_upstream_could_register(struct pim_upstream *up)
{
	struct pim_interface *pim_ifp = NULL;

	/* FORCE_PIMREG is a generic flag to let an app like VxLAN-AA register
	 * a source on an upstream entry even if the source is not directly
	 * connected on the IIF.
	 */
	if (PIM_UPSTREAM_FLAG_TEST_FORCE_PIMREG(up->flags))
		return 1;

	if (up->rpf.source_nexthop.interface)
		pim_ifp = up->rpf.source_nexthop.interface->info;
	else {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
	}

	if (pim_ifp && PIM_I_am_DR(pim_ifp)
	    && pim_if_connected_to_source(up->rpf.source_nexthop.interface,
					  up->sg.src))
		return 1;

	return 0;
}

static void pim_upstream_transition_dm_to_sm(struct pim_instance *pim, struct pim_upstream *up)
{
	struct interface *ifp = NULL;
	struct pim_interface *pim_ifp = NULL;

	/* A dense (S,G) pruned at its first packet never flooded: DM_PRUNE only */
	if ((!PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags) && !PIM_UPSTREAM_DM_TEST_PRUNE(up->flags)) ||
	    !RP(pim, up->sg.grp))
		return;

	if (PIM_DEBUG_PIM_EVENTS)
		zlog_debug("Setting DM mroute (%s:%u:%u)%s to sparse", PIM_DEBUG_VRF(up->pim->vrf),
			   up->sg_str);
	/* Cancel stale DM timers before transitioning, and drop the dense
	 * Prune parked in JP-agg so it is not refreshed as a sparse one.
	 */
	if (PIM_UPSTREAM_DM_TEST_PRUNE(up->flags) && up->join_state == PIM_UPSTREAM_NOTJOINED)
		pim_dm_jp_agg_stop_prune(up);
	if (up->t_prune_timer)
		event_cancel(&up->t_prune_timer);
	if (up->t_graft_timer)
		event_cancel(&up->t_graft_timer);
	PIM_UPSTREAM_DM_UNSET_PRUNE(up->flags);
	/* Upstream is both sparse and dense, unset dense flag */
	PIM_UPSTREAM_DM_UNSET_INTERFACE(up->flags);
	/* For non-FHR upstreams, default to using the RP tree after
	 * transitioning from dense to sparse. FHR (S,G) entries manage
	 * RPT/SPT state via the SPT switch logic and should not have
	 * USE_RPT forced here.
	 */
	if (!PIM_UPSTREAM_FLAG_TEST_FHR(up->flags))
		PIM_UPSTREAM_FLAG_SET_USE_RPT(up->flags);
	/* Clear all OIFs without per-OIF kernel flushes; one final MFC
	 * update is done after the loop. */
	FOR_ALL_INTERFACES (pim->vrf, ifp) {
		struct channel_oif *oif;

		pim_ifp = ifp->info;
		if (!pim_ifp || pim_ifp->mroute_vif_index < 0)
			continue;

		oif = channel_oil_oif_find(up->channel_oil, pim_ifp->mroute_vif_index);
		if (oif && CHECK_FLAG(oif->flags, PIM_OIF_FLAG_PROTO_ANY)) {
			/* Clear proto and mute flags together so the OIF is
			 * fully released.
			 */
			channel_oil_oif_delete(up->channel_oil, pim_ifp->mroute_vif_index,
					       PIM_OIF_FLAG_PROTO_ANY | PIM_OIF_FLAG_MUTE);
		}

		/*
		 * Dense mode holds its OIFs directly, outside the
		 * `pim_channel_add_oif()` accounting cleared above.
		 */
		if (channel_oil_oif_find(up->channel_oil, pim_ifp->mroute_vif_index))
			channel_oil_oif_delete(up->channel_oil, pim_ifp->mroute_vif_index,
					       PIM_OIF_FLAG_PROTO_DM | PIM_OIF_FLAG_NO_FORWARD);
	}
	/* Rebuild sparse-mode forwarding; already-JOINED upstreams do not
	 * re-enter pim_upstream_switch() via update_join_desired() alone.
	 */
	{
		enum pim_upstream_state join_state_before = up->join_state;

		if (up->join_state == PIM_UPSTREAM_JOINED) {
			struct pim_rpf old_rpf;
			enum pim_rpf_result rpf_result;

			pim_upstream_inherited_olist_decide(pim, up);
			pim_upstream_update_join_desired(pim, up);
			/* update_join_desired() only switches to NOTJOINED when
			 * DR_JOIN_DESIRED was already set; DM graft JOINED
			 * upstreams may never have had that flag.
			 */
			if (up->join_state == PIM_UPSTREAM_JOINED &&
			    !pim_upstream_evaluate_join_desired(pim, up))
				pim_upstream_switch(pim, up, PIM_UPSTREAM_NOTJOINED);
			else if (up->join_state == PIM_UPSTREAM_JOINED &&
				 !pim_addr_is_any(up->upstream_addr) &&
				 !PIM_UPSTREAM_FLAG_TEST_FHR(up->flags)) {
				/* JOINED upstreams skip pim_upstream_switch(), so refresh RPF
				 * and re-send the SM join toward the current upstream
				 * neighbor. Without this, a DM graft cycle leaves the join
				 * timer aimed at the old RPF until the next NHT update.
				 * FHR upstreams register instead; that is handled later by
				 * pim_upstream_register_reevaluate().
				 */
				old_rpf.source_nexthop.interface = up->rpf.source_nexthop.interface;
				old_rpf.rpf_addr = up->rpf.rpf_addr;
				rpf_result = pim_rpf_update(pim, up, &old_rpf, NULL, __func__);
				if (rpf_result == PIM_RPF_CHANGED ||
				    (rpf_result == PIM_RPF_FAILURE &&
				     old_rpf.source_nexthop.interface))
					pim_zebra_upstream_rpf_changed(pim, up, &old_rpf);
				if (!pim_upstream_could_register(up)) {
					pim_upstream_send_join(up);
					join_timer_start(up);
				}
			}
		} else
			pim_upstream_update_join_desired(pim, up);

		/* NOTJOINED→JOINED via update_join_desired already installs MFC. */
		if (!(join_state_before == PIM_UPSTREAM_NOTJOINED &&
		      up->join_state == PIM_UPSTREAM_JOINED))
			pim_upstream_mroute_update(up->channel_oil, __func__);
	}
}

void pim_upstream_dense_reevaluate(struct pim_instance *pim)
{
	struct pim_upstream *up;

	frr_each_safe (rb_pim_upstream, &pim->upstream_head, up)
		pim_upstream_transition_dm_to_sm(pim, up);
}

/* RP address the (S,G) would register to, or PIMADDR_ANY if there is none. */
static pim_addr pim_upstream_current_reg_rp(struct pim_upstream *up)
{
	struct pim_rpf *rpg = RP(up->pim, up->sg.grp);

	if (!rpg || pim_rpf_addr_is_inaddr_any(rpg))
		return PIMADDR_ANY;

	return rpg->rpf_addr;
}

/* CouldRegister -> False, or the group is no longer ASM.
 * Remove the register tunnel and return to NoInfo.
 */
static void pim_upstream_register_clear(struct pim_upstream *up)
{
	struct pim_instance *pim = up->pim;

	event_cancel(&up->t_rs_timer);
	if (up->reg_state != PIM_REG_NOINFO) {
		pim_channel_del_oif(up->channel_oil, pim->regiface, PIM_OIF_FLAG_PROTO_PIM,
				    __func__);
		pim_vxlan_update_sg_reg_state(pim, up, false);
		up->reg_state = PIM_REG_NOINFO;
	}
	up->reg_rp = PIMADDR_ANY;
}

/* Re-evaluate source-registration setup for SSM/ASM and RP-mapping changes.
 *
 * RFC 7761 section 4.4.1, event "RP changed":
 *   Prune or Join-Pending -> Join, add the register tunnel, cancel RST.
 *   Join stays Join; encapsulation uses RP(G) when the Register is sent.
 * With no RP(G), Prune and Join-Pending still go to Join and the
 * Register-Stop timer is cancelled. There is no encapsulation target.
 *
 * A refresh that does not change this group's RP must leave a suppressed
 * FHR in Prune. reg_rp is the RP the machine last joined.
 */
void pim_upstream_register_reevaluate(struct pim_instance *pim)
{
	struct pim_upstream *up;

	frr_each_safe (rb_pim_upstream, &pim->upstream_head, up) {
		pim_addr rp_addr;

		/* If FHR is set CouldRegister is True. Also check if the flow
		 * is actually active; if it is not kat setup will trigger
		 * source registration whenever the flow becomes active.
		 */
		if (!PIM_UPSTREAM_FLAG_TEST_FHR(up->flags) || !pim_upstream_is_kat_running(up))
			continue;

		if (pim_is_grp_ssm(pim, up->sg.grp)) {
			if (up->reg_state != PIM_REG_NOINFO || event_is_scheduled(up->t_rs_timer)) {
				if (PIM_DEBUG_PIM_EVENTS)
					zlog_debug("Clear register for (%s:%u:%u)%s as G is now SSM",
						   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
				pim_upstream_register_clear(up);
			}
			continue;
		}

		/* We became the RP: the data plane forwards natively. */
		if (pim_register_skip_rp(pim, up->sg.grp)) {
			if (up->reg_state != PIM_REG_NOINFO || event_is_scheduled(up->t_rs_timer)) {
				if (PIM_DEBUG_PIM_EVENTS)
					zlog_debug("Clear register for (%s:%u:%u)%s as we are RP",
						   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
				pim_upstream_register_clear(up);
			}
			continue;
		}

		rp_addr = pim_upstream_current_reg_rp(up);
		if (pim_addr_is_any(rp_addr)) {
			/*
			 * RFC 7761 4.4.1 "RP changed": Prune and Join-Pending
			 * go to Join, the register tunnel is added, and the
			 * Register-Stop timer is cancelled. Join stays Join.
			 * NoInfo is unchanged. Encapsulation waits until an
			 * RP is configured again.
			 */
			if (up->reg_state == PIM_REG_NOINFO) {
				event_cancel(&up->t_rs_timer);
				continue;
			}

			if (PIM_DEBUG_PIM_EVENTS)
				zlog_debug("(%s:%u:%u)%s RP(G) unknown; register state -> Join",
					   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
			event_cancel(&up->t_rs_timer);
			pim_register_join(up);
			continue;
		}

		/* register ASM sources with the RP */
		if (up->reg_state == PIM_REG_NOINFO) {
			if (PIM_DEBUG_PIM_EVENTS)
				zlog_debug("Register (%s:%u:%u)%s as G is now ASM",
					   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
			pim_register_join(up);
			continue;
		}

		if (!pim_addr_cmp(up->reg_rp, rp_addr))
			continue;

		if (PIM_DEBUG_PIM_EVENTS)
			zlog_debug("RP(G) changed for (%s:%u:%u)%s from %pPA to %pPA",
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, &up->reg_rp, &rp_addr);

		/* Join: the pimreg OIF stays. The next Register uses RP(G). */
		if (up->reg_state == PIM_REG_JOIN) {
			up->reg_rp = rp_addr;
			continue;
		}

		/* Prune or Join-Pending. */
		event_cancel(&up->t_rs_timer);
		pim_register_join(up);
	}

	/* The LHR SG(*,G) `pimreg` also depends on who the RP is. */
	if (pim_southbound.no_register_on_rp && pim->regiface && pim->regiface->info &&
	    ((struct pim_interface *)pim->regiface->info)->mroute_vif_index >= 0) {
		if (pim->spt.switchover == PIM_SPT_INFINITY)
			pim_upstream_remove_lhr_star_pimreg(pim, pim->spt.plist);
		else
			pim_upstream_add_lhr_star_pimreg(pim);
	}
}

/* RFC7761, Section 4.2 “Data Packet Forwarding Rules” says we should
 * forward a S -
 * 1. along the SPT if SPTbit is set
 * 2. and along the RPT if SPTbit is not set
 * If forwarding is hw accelerated i.e. control and dataplane components
 * are separate you may not be able to reliably set SPT bit on intermediate
 * routers while still forwarding on the (S,G,rpt).
 *
 * This macro is a slight deviation on the RFC and uses "traffic-agnostic"
 * criteria to decide between using the RPT vs. SPT for forwarding.
 */
void pim_upstream_update_use_rpt(struct pim_upstream *up,
			bool update_mroute)
{
	bool old_use_rpt;
	bool new_use_rpt;

	if (pim_addr_is_any(up->sg.src))
		return;

	/* Ignore RP mapping when the upstream is NOT Joined on an FHR, or
	 * when it is a dense-mode stream (no RPT).  Switching those to
	 * USE_RPT clears IIF (no (*,G) parent) and uninstalls the MFC, so
	 * the next packet NOCACHEs and re-floods.
	 */
	if (up->join_state == PIM_UPSTREAM_NOTJOINED &&
	    (PIM_UPSTREAM_FLAG_TEST_FHR(up->flags) || PIM_UPSTREAM_DM_TEST_PRUNE(up->flags) ||
	     PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags)))
		return;

	old_use_rpt = !!PIM_UPSTREAM_FLAG_TEST_USE_RPT(up->flags);

	/* We will use the SPT (IIF=RPF_interface(S) if -
	 * 1. We have decided to join the SPT
	 * 2. We are FHR
	 * 3. Source is directly connected
	 * 4. We are RP (parent's IIF is lo or vrf-device)
	 * 5. Dense-mode (S,G) (no RP tree)
	 * In all other cases the source will stay along the RPT and
	 * IIF=RPF_interface(RP).
	 */
	if (up->join_state == PIM_UPSTREAM_JOINED || PIM_UPSTREAM_FLAG_TEST_FHR(up->flags) ||
	    PIM_UPSTREAM_DM_TEST_PRUNE(up->flags) || PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags) ||
	    pim_if_connected_to_source(up->rpf.source_nexthop.interface, up->sg.src) ||
	    /* XXX - need to switch this to a more efficient
	     * lookup API
	     */
	    I_am_RP(up->pim, up->sg.grp))
		/* use SPT */
		PIM_UPSTREAM_FLAG_UNSET_USE_RPT(up->flags);
	else
		/* use RPT */
		PIM_UPSTREAM_FLAG_SET_USE_RPT(up->flags);

	new_use_rpt = !!PIM_UPSTREAM_FLAG_TEST_USE_RPT(up->flags);
	if (old_use_rpt != new_use_rpt) {
		if (PIM_DEBUG_PIM_EVENTS)
			zlog_debug("(%s:%u:%u)%s switched from %s to %s",
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
				   old_use_rpt ? "RPT" : "SPT", new_use_rpt ? "RPT" : "SPT");
		if (update_mroute)
			pim_upstream_mroute_add(up->channel_oil, __func__);
	}
}

/* some events like RP change require re-evaluation of SGrpt across
 * all groups
 */
void pim_upstream_reeval_use_rpt(struct pim_instance *pim)
{
	struct pim_upstream *up;

	frr_each (rb_pim_upstream, &pim->upstream_head, up) {
		if (pim_addr_is_any(up->sg.src))
			continue;

		pim_upstream_update_use_rpt(up, true /*update_mroute*/);
	}
}

void pim_upstream_switch(struct pim_instance *pim, struct pim_upstream *up,
			 enum pim_upstream_state new_state)
{
	enum pim_upstream_state old_state = up->join_state;

	if (pim_addr_is_any(up->upstream_addr)) {
		if (PIM_DEBUG_PIM_EVENTS)
			zlog_debug("%s: RPF not configured for (%s:%u:%u)%s", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		return;
	}

	if (!up->rpf.source_nexthop.interface)  {
		if (PIM_DEBUG_PIM_EVENTS)
			zlog_debug("%s: RP not reachable for (%s:%u:%u)%s", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		return;
	}

	if (PIM_DEBUG_PIM_EVENTS) {
		zlog_debug("%s: PIM_UPSTREAM_(%s:%u:%u)%s: (S,G) old: %s new: %s", __func__,
			   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
			   pim_upstream_state2str(up->join_state),
			   pim_upstream_state2str(new_state));
	}

	up->join_state = new_state;
	if (old_state != new_state)
		up->state_transition = pim_time_monotonic_sec();

	pim_upstream_update_assert_tracking_desired(up);

	if (new_state == PIM_UPSTREAM_JOINED) {
		pim_upstream_inherited_olist_decide(pim, up);
		if (old_state != PIM_UPSTREAM_JOINED) {
			int old_fhr = PIM_UPSTREAM_FLAG_TEST_FHR(up->flags);

#if PIM_IPV == 4
			pim_msdp_up_join_state_changed(pim, up);
#endif /* PIM_IPV == 4 */
			if (pim_upstream_could_register(up)) {
				if (!PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags))
					PIM_UPSTREAM_FLAG_SET_FHR(up->flags);
				if (!old_fhr
				    && PIM_UPSTREAM_FLAG_TEST_SRC_STREAM(
					       up->flags)) {
					pim_upstream_keep_alive_timer_start(
						up, pim->keep_alive_time);
					if (!PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags))
						pim_register_join(up);
				}
			} else {
				pim_upstream_send_join(up);
				join_timer_start(up);
			}
		}
		if (old_state != new_state)
			pim_upstream_update_use_rpt(up, true /*update_mroute*/);
	} else {
		bool old_use_rpt;
		bool new_use_rpt;
		bool send_xg_jp = false;

		/*
		 * In FHR pimreg interface is needed all the time
		 * inorder to send register packets.
		 * Only for ASM (Any Source Multicast) groups, NOT for SSM or Dense mode.
		 *
		 * pimreg addition to channel_oil is not valid in non-DR
		 * cases; handle the same by pim_upstream_could_register()
		 * check.
		 */
		if (PIM_UPSTREAM_FLAG_TEST_FHR(up->flags) && up->reg_state == PIM_REG_NOINFO &&
		    pim->regiface->configured && !pim_is_grp_ssm(pim, up->sg.grp) &&
		    !PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags) &&
		    pim_upstream_could_register(up) && !pim_register_skip_rp(pim, up->sg.grp)) {
			pim_channel_add_oif(up->channel_oil, pim->regiface, PIM_OIF_FLAG_PROTO_PIM,
					    __func__);
		}
		forward_off(up);
		/*
		 * RFC 4601 Sec 4.5.7:
		 * JoinDesired(S,G) -> False, set SPTbit to false.
		 */
		if (!pim_addr_is_any(up->sg.src))
			up->sptbit = PIM_UPSTREAM_SPTBIT_FALSE;

#if PIM_IPV == 4
		if (old_state == PIM_UPSTREAM_JOINED)
			pim_msdp_up_join_state_changed(pim, up);
#endif /* PIM_IPV == 4 */

		if (old_state != new_state) {
			old_use_rpt =
				!!PIM_UPSTREAM_FLAG_TEST_USE_RPT(up->flags);
			pim_upstream_update_use_rpt(up, true /*update_mroute*/);
			new_use_rpt =
				!!PIM_UPSTREAM_FLAG_TEST_USE_RPT(up->flags);
			if (new_use_rpt &&
					(new_use_rpt != old_use_rpt) &&
					up->parent)
				/* we have decided to switch from the SPT back
				 * to the RPT which means we need to cancel
				 * any previously sent SGrpt prunes immediately
				 */
				send_xg_jp = true;
		}

		/* IHR, Trigger SGRpt on *,G IIF to prune S,G from RPT towards
		   RP.
		   If I am RP for G then send S,G prune to its IIF. */
		if (pim_upstream_is_sg_rpt(up) && up->parent &&
				!I_am_RP(pim, up->sg.grp))
			send_xg_jp = true;

		pim_jp_agg_single_upstream_send(&up->rpf, up, 0 /* prune */);

		/* A parent that went NotJoined has already sent its (*,G)
		 * prune, a (W,G) join here would undo it upstream.
		 */
		if (send_xg_jp && up->parent->join_state == PIM_UPSTREAM_JOINED) {
			if (PIM_DEBUG_PIM_TRACE_DETAIL)
				zlog_debug(
				  "re-join RPT; *,G IIF %s S,G IIF %s ",
				  up->parent->rpf.source_nexthop.interface ?
				  up->parent->rpf.source_nexthop.interface->name
				  : "Unknown",
				  up->rpf.source_nexthop.interface ?
				  up->rpf.source_nexthop.interface->name :
				  "Unknown");
			pim_jp_agg_single_upstream_send(&up->parent->rpf,
							up->parent,
							1 /* (W,G) Join */);
		}
		join_timer_stop(up);
	}
}

int pim_upstream_compare(const struct pim_upstream *up1,
			 const struct pim_upstream *up2)
{
	return pim_sgaddr_cmp(up1->sg, up2->sg);
}

void pim_upstream_fill_static_iif(struct pim_upstream *up,
				struct interface *incoming)
{
	up->rpf.source_nexthop.interface = incoming;

	/* reset other parameters to matched a connected incoming interface */
	up->rpf.source_nexthop.mrib_nexthop_addr = PIMADDR_ANY;
	up->rpf.source_nexthop.mrib_metric_preference =
		ZEBRA_CONNECT_DISTANCE_DEFAULT;
	up->rpf.source_nexthop.mrib_route_metric = 0;
	up->rpf.rpf_addr = PIMADDR_ANY;
}

static struct pim_upstream *pim_upstream_new(struct pim_instance *pim,
					     pim_sgaddr *sg,
					     struct interface *incoming,
					     int flags,
					     struct pim_ifchannel *ch)
{
	enum pim_rpf_result rpf_result;
	struct pim_interface *pim_ifp;
	struct pim_upstream *up;

	up = XCALLOC(MTYPE_PIM_UPSTREAM, sizeof(*up));

	up->pim = pim;
	up->sg = *sg;
	snprintfrr(up->sg_str, sizeof(up->sg_str), "%pSG", sg);
	if (ch)
		ch->upstream = up;

	rb_pim_upstream_add(&pim->upstream_head, up);
	/* Set up->upstream_addr as INADDR_ANY, if RP is not
	 * configured and retain the upstream data structure
	 */
	if (!pim_rp_set_upstream_addr(pim, &up->upstream_addr, sg->src, sg->grp) &&
	    !pim_is_grp_dm(pim, sg->grp)) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: Received a (*,G) with no RP configured",
				   __func__);
	}

	up->parent = pim_upstream_find_parent(pim, up);
	if (pim_addr_is_any(up->sg.src)) {
		up->sources = list_new();
		up->sources->cmp =
			(int (*)(void *, void *))pim_upstream_compare;
	} else
		up->sources = NULL;

	pim_upstream_find_new_children(pim, up);
	up->flags = flags;
	up->ref_count = 1;
	up->join_state = PIM_UPSTREAM_NOTJOINED;
	up->reg_state = PIM_REG_NOINFO;
	up->reg_rp = PIMADDR_ANY;
	up->state_transition = pim_time_monotonic_sec();
	up->channel_oil = pim_channel_oil_add(pim, &up->sg, __func__);
	up->sptbit = PIM_UPSTREAM_SPTBIT_FALSE;

	up->rpf.source_nexthop.interface = NULL;
	up->rpf.source_nexthop.mrib_nexthop_addr = PIMADDR_ANY;
	up->rpf.source_nexthop.mrib_metric_preference =
		router->infinite_assert_metric.metric_preference;
	up->rpf.source_nexthop.mrib_route_metric =
		router->infinite_assert_metric.route_metric;
	up->rpf.rpf_addr = PIMADDR_ANY;
	up->ifchannels = list_new();
	up->ifchannels->cmp = (int (*)(void *, void *))pim_ifchannel_compare;

	if (!pim_addr_is_any(up->sg.src)) {
		wheel_add_item(pim->upstream_sg_wheel, up);

		/* Inherit the DF role from the parent (*, G) entry for
		 * VxLAN BUM groups
		 */
		if (up->parent
		    && PIM_UPSTREAM_FLAG_TEST_MLAG_VXLAN(up->parent->flags)
		    && PIM_UPSTREAM_FLAG_TEST_MLAG_NON_DF(up->parent->flags)) {
			PIM_UPSTREAM_FLAG_SET_MLAG_NON_DF(up->flags);
			if (PIM_DEBUG_VXLAN)
				zlog_debug("upstream (%s:%u:%u)%s inherited mlag non-df flag from parent",
					   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		}
	}

	if (PIM_UPSTREAM_FLAG_TEST_STATIC_IIF(up->flags)
	    || PIM_UPSTREAM_FLAG_TEST_SRC_NOCACHE(up->flags)) {
		pim_upstream_fill_static_iif(up, incoming);
		pim_ifp = up->rpf.source_nexthop.interface->info;
		assert(pim_ifp);
		pim_upstream_update_use_rpt(up,
				false /*update_mroute*/);
		pim_upstream_mroute_iif_update(up->channel_oil, __func__);

		if (PIM_UPSTREAM_FLAG_TEST_SRC_NOCACHE(up->flags)) {
			/*
			 * Set the right RPF so that future changes will
			 * be right
			 */
			(void)pim_rpf_update(pim, up, NULL, NULL, __func__);
			pim_upstream_keep_alive_timer_start(
				up, pim->keep_alive_time);
		}
	} else if (!pim_addr_is_any(up->upstream_addr)) {
		rpf_result = pim_rpf_update(pim, up, NULL, NULL, __func__);
		pim_upstream_update_use_rpt(up, false /*update_mroute*/);
		if (rpf_result == PIM_RPF_FAILURE) {
			up->channel_oil->oil_inherited_rescan = 1;
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("%s: Attempting to create upstream((%s:%u:%u)%s), Unable to RPF for source",
					   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		}

		/* Consider a case where (S,G,rpt) prune is received and this
		 * upstream is getting created due to that, then as per RFC
		 * until prune pending time we need to behave same as NOINFO
		 * state, therefore do not install if OIF is NULL until then
		 * This is for PIM Conformance PIM-SM 16.3 fix
		 * When the prune pending timer pop, this mroute will get
		 * installed with none as OIF */
		if (up->rpf.source_nexthop.interface &&
		    !(pim_upstream_empty_inherited_olist(up) && (ch != NULL) &&
		      pim_ifchannel_is_sg_rpt(ch))) {
			pim_upstream_mroute_iif_update(up->channel_oil,
					__func__);
		}
	}

	/* send the entry to the MLAG peer */
	/* XXX - duplicate send is possible here if pim_rpf_update
	 * successfully resolved the nexthop
	 */
	if (pim_up_mlag_is_local(up)
	    || PIM_UPSTREAM_FLAG_TEST_MLAG_INTERFACE(up->flags))
		pim_mlag_up_local_add(pim, up);

	if (PIM_DEBUG_PIM_TRACE) {
		zlog_debug("%s: Created Upstream (%s:%u:%u)%s upstream_addr %pPAs ref count %d increment",
			   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, &up->upstream_addr,
			   up->ref_count);
	}

	return up;
}

uint32_t pim_up_mlag_local_cost(struct pim_upstream *up)
{
	if (!(pim_up_mlag_is_local(up))
	    && !(up->flags & PIM_UPSTREAM_FLAG_MASK_MLAG_INTERFACE))
		return router->infinite_assert_metric.route_metric;

	if ((up->rpf.source_nexthop.interface ==
				up->pim->vxlan.peerlink_rif) &&
			(up->rpf.source_nexthop.mrib_route_metric <
			 (router->infinite_assert_metric.route_metric -
			  PIM_UPSTREAM_MLAG_PEERLINK_PLUS_METRIC)))
		return up->rpf.source_nexthop.mrib_route_metric +
			PIM_UPSTREAM_MLAG_PEERLINK_PLUS_METRIC;

	return up->rpf.source_nexthop.mrib_route_metric;
}

uint32_t pim_up_mlag_peer_cost(struct pim_upstream *up)
{
	if (!(up->flags & PIM_UPSTREAM_FLAG_MASK_MLAG_PEER))
		return router->infinite_assert_metric.route_metric;

	return up->mlag.peer_mrib_metric;
}

struct pim_upstream *pim_upstream_find(struct pim_instance *pim, pim_sgaddr *sg)
{
	struct pim_upstream lookup;
	struct pim_upstream *up = NULL;

	lookup.sg = *sg;
	up = rb_pim_upstream_find(&pim->upstream_head, &lookup);
	return up;
}

void pim_upstream_ref(struct pim_upstream *up, int flags, const char *name)
{
	/* if a local MLAG reference is being created we need to send the mroute
	 * to the peer
	 */
	if (!PIM_UPSTREAM_FLAG_TEST_MLAG_VXLAN(up->flags) &&
			PIM_UPSTREAM_FLAG_TEST_MLAG_VXLAN(flags)) {
		PIM_UPSTREAM_FLAG_SET_MLAG_VXLAN(up->flags);
		pim_mlag_up_local_add(up->pim, up);
	}

	/* when we go from non-FHR to FHR we need to re-eval traffic
	 * forwarding path
	 */
	if (!PIM_UPSTREAM_FLAG_TEST_FHR(up->flags) && PIM_UPSTREAM_FLAG_TEST_FHR(flags) &&
	    !PIM_UPSTREAM_DM_TEST_INTERFACE(flags)) {
		PIM_UPSTREAM_FLAG_SET_FHR(up->flags);
		pim_upstream_update_use_rpt(up, true /*update_mroute*/);
	}

	/* re-eval joinDesired; clearing peer-msdp-sa flag can
	 * cause JD to change
	 */
	if (!PIM_UPSTREAM_FLAG_TEST_SRC_MSDP(up->flags) && PIM_UPSTREAM_FLAG_TEST_SRC_MSDP(flags) &&
	    !PIM_UPSTREAM_DM_TEST_INTERFACE(flags)) {
		PIM_UPSTREAM_FLAG_SET_SRC_MSDP(up->flags);
		pim_upstream_update_join_desired(up->pim, up);
	}

	up->flags |= flags;
	++up->ref_count;
	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("%s(%s): upstream (%s:%u:%u)%s ref count %d increment", __func__, name,
			   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, up->ref_count);
}

struct pim_upstream *pim_upstream_add(struct pim_instance *pim, pim_sgaddr *sg,
				      struct interface *incoming, int flags,
				      const char *name,
				      struct pim_ifchannel *ch)
{
	struct pim_upstream *up = NULL;
	int found = 0;

	up = pim_upstream_find(pim, sg);
	if (up) {
		pim_upstream_ref(up, flags, name);
		found = 1;
	} else {
		up = pim_upstream_new(pim, sg, incoming, flags, ch);
	}

	if (PIM_DEBUG_PIM_TRACE) {
		zlog_debug("%s(%s): (%s:%u:%u)%s, iif %pPA (%s) found: %d: ref_count: %d", __func__,
			   name, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, &up->rpf.rpf_addr,
			   up->rpf.source_nexthop.interface ? up->rpf.source_nexthop.interface->name
							    : "Unknown",
			   found, up->ref_count);
	}

	return up;
}

/*
 * Passed in up must be the upstream for ch.  starch is NULL if no
 * information
 */
int pim_upstream_evaluate_join_desired_interface(struct pim_upstream *up, struct pim_ifchannel *ch,
						 struct pim_ifchannel *chrpt,
						 struct pim_ifchannel *starch)
{
	if (ch) {
		if (!pim_macro_ch_lost_assert(ch)
		    && pim_macro_chisin_joins_or_include(ch))
			return 1;
	}

	/*
	 * prunes(S,G,rpt) is subtracted from joins(*,G) only, so a neighbour
	 * pruning the RPT cannot cancel a local receiver on this interface.
	 */
	if (chrpt && !(starch && pim_macro_chisin_pim_include(starch)))
		return 0;
	/*
	 * joins (*,G)
	 */
	if (starch) {
		if (!pim_macro_ch_lost_assert(starch)
		    && pim_macro_chisin_joins_or_include(starch))
			return 1;
	}

	return 0;
}

/* Returns true if immediate OIL is empty and is used to evaluate
 * JoinDesired. See pim_upstream_evaluate_join_desired.
 */
static bool pim_upstream_empty_immediate_olist(struct pim_instance *pim,
				       struct pim_upstream *up)
{
	struct interface *ifp;
	struct pim_ifchannel *ch, *chrpt;

	FOR_ALL_INTERFACES (pim->vrf, ifp) {
		if (!ifp->info)
			continue;

		pim_ifchannel_find(ifp, &up->sg, &ch, &chrpt);
		if (!ch)
			continue;

		/* If we have even one immediate OIF we can return with
		 * not-empty
		 */
		if (pim_upstream_evaluate_join_desired_interface(up, ch, chrpt, NULL /* starch */))
			return false;
	} /* scan iface channel list */

	/* immediate_oil is empty */
	return true;
}


static inline bool pim_upstream_is_msdp_peer_sa(struct pim_upstream *up)
{
	return PIM_UPSTREAM_FLAG_TEST_SRC_MSDP(up->flags);
}

/*
 *   bool JoinDesired(*,G) {
 *       if (immediate_olist(*,G) != NULL)
 *           return TRUE
 *       else
 *           return FALSE
 *   }
 *
 *   bool JoinDesired(S,G) {
 *       return( immediate_olist(S,G) != NULL
 *           OR ( KeepaliveTimer(S,G) is running
 *           AND inherited_olist(S,G) != NULL ) )
 *   }
 */
bool pim_upstream_evaluate_join_desired(struct pim_instance *pim,
				       struct pim_upstream *up)
{
	bool empty_imm_oil;
	bool empty_inh_oil;

	/*
	 * Dense-pruned streams that forward nowhere must not emit sparse Join
	 * refreshes.  An Assert loser or muted entry does not forward, so
	 * raw OIL emptiness is not enough.  If a forwarding OIF is present the
	 * prune flag is stale (e.g. Graft added the OIF without clearing
	 * DM_PRUNE).
	 */
	if (PIM_UPSTREAM_DM_TEST_PRUNE(up->flags) && !pim_dm_oil_forwards(up->channel_oil))
		return false;

	empty_imm_oil = pim_upstream_empty_immediate_olist(pim, up);

	/* (*,G) */
	if (pim_addr_is_any(up->sg.src))
		return !empty_imm_oil;

	/* (S,G) */
	if (!empty_imm_oil)
		return true;
	empty_inh_oil = pim_upstream_empty_inherited_olist(up);
	if (!empty_inh_oil &&
			(pim_upstream_is_kat_running(up) ||
			 pim_upstream_is_msdp_peer_sa(up)))
		return true;

	return false;
}

/*
  See also pim_upstream_evaluate_join_desired() above.
*/
void pim_upstream_update_join_desired(struct pim_instance *pim,
				      struct pim_upstream *up)
{
	int was_join_desired; /* boolean */
	int is_join_desired;  /* boolean */

	was_join_desired = PIM_UPSTREAM_FLAG_TEST_DR_JOIN_DESIRED(up->flags);

	is_join_desired = pim_upstream_evaluate_join_desired(pim, up);
	if (is_join_desired)
		PIM_UPSTREAM_FLAG_SET_DR_JOIN_DESIRED(up->flags);
	else
		PIM_UPSTREAM_FLAG_UNSET_DR_JOIN_DESIRED(up->flags);

	/* switched from false to true */
	if (is_join_desired && (up->join_state == PIM_UPSTREAM_NOTJOINED)) {
		pim_upstream_switch(pim, up, PIM_UPSTREAM_JOINED);
		return;
	}

	/* switched from true to false */
	if (!is_join_desired && was_join_desired) {
		pim_upstream_switch(pim, up, PIM_UPSTREAM_NOTJOINED);
		return;
	}
}

/*
  RFC 4601 4.5.7. Sending (S,G) Join/Prune Messages
  Transitions from Joined State
  RPF'(S,G) GenID changes

  The upstream (S,G) state machine remains in Joined state.  If the
  Join Timer is set to expire in more than t_override seconds, reset
  it so that it expires after t_override seconds.
*/
void pim_upstream_rpf_genid_changed(struct pim_instance *pim,
				    pim_addr neigh_addr)
{
	struct pim_upstream *up;

	/*
	 * Scan all (S,G) upstreams searching for RPF'(S,G)=neigh_addr
	 */
	frr_each (rb_pim_upstream, &pim->upstream_head, up) {
		pim_addr rpf_addr;

		rpf_addr = up->rpf.rpf_addr;

		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: matching neigh=%pPA against upstream (S,G)=(%s:%u:%u)%s[%s] joined=%d rpf_addr=%pPA",
				   __func__, &neigh_addr, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
				   pim->vrf->name, up->join_state == PIM_UPSTREAM_JOINED,
				   &rpf_addr);

		/* consider only (S,G) upstream in Joined state */
		if (up->join_state != PIM_UPSTREAM_JOINED)
			continue;

		/* match RPF'(S,G)=neigh_addr */
		if (pim_addr_cmp(rpf_addr, neigh_addr))
			continue;

		pim_upstream_join_timer_decrease_to_t_override(
			"RPF'(S,G) GenID change", up);
	}
}


void pim_upstream_rpf_interface_changed(struct pim_upstream *up,
					struct interface *old_rpf_ifp)
{
	struct listnode *chnode;
	struct listnode *chnextnode;
	struct pim_ifchannel *ch;

	/* search all ifchannels */
	for (ALL_LIST_ELEMENTS(up->ifchannels, chnode, chnextnode, ch)) {
		if (ch->ifassert_state == PIM_IFASSERT_I_AM_LOSER) {
			if (
				/* RPF_interface(S) was NOT I */
				(old_rpf_ifp == ch->interface) &&
				/* RPF_interface(S) stopped being I */
				(ch->upstream->rpf.source_nexthop
					.interface) &&
				(ch->upstream->rpf.source_nexthop
					.interface != ch->interface)) {
				assert_action_a5(ch);
			}
		} /* PIM_IFASSERT_I_AM_LOSER */

		pim_ifchannel_update_assert_tracking_desired(ch);
	}
}

void pim_upstream_update_could_assert(struct pim_upstream *up)
{
	struct listnode *chnode;
	struct listnode *chnextnode;
	struct pim_ifchannel *ch;

	/* scan per-interface (S,G) state */
	for (ALL_LIST_ELEMENTS(up->ifchannels, chnode, chnextnode, ch)) {
		pim_ifchannel_update_could_assert(ch);
	} /* scan iface channel list */
}

void pim_upstream_update_my_assert_metric(struct pim_upstream *up)
{
	struct listnode *chnode;
	struct listnode *chnextnode;
	struct pim_ifchannel *ch;

	/* scan per-interface (S,G) state */
	for (ALL_LIST_ELEMENTS(up->ifchannels, chnode, chnextnode, ch)) {
		pim_ifchannel_update_my_assert_metric(ch);

	} /* scan iface channel list */
}

static void pim_upstream_update_assert_tracking_desired(struct pim_upstream *up)
{
	struct listnode *chnode;
	struct listnode *chnextnode;
	struct pim_interface *pim_ifp;
	struct pim_ifchannel *ch;

	/* scan per-interface (S,G) state */
	for (ALL_LIST_ELEMENTS(up->ifchannels, chnode, chnextnode, ch)) {
		if (!ch->interface)
			continue;
		pim_ifp = ch->interface->info;
		if (!pim_ifp)
			continue;

		pim_ifchannel_update_assert_tracking_desired(ch);

	} /* scan iface channel list */
}

/* When kat is stopped CouldRegister goes to false so we need to
 * transition  the (S, G) on FHR to NI state and remove reg tunnel
 * from the OIL */
static void pim_upstream_fhr_kat_expiry(struct pim_upstream *up)
{
	if (!PIM_UPSTREAM_FLAG_TEST_FHR(up->flags))
		return;

	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("kat expired on (%s:%u:%u)%s; clear fhr reg state",
			   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);

	pim_upstream_register_clear(up);
	PIM_UPSTREAM_FLAG_UNSET_FHR(up->flags);
}

/* When kat is started CouldRegister can go to true. And if it does we
 * need to transition  the (S, G) on FHR to JOINED state and add reg tunnel
 * to the OIL */
void pim_upstream_fhr_kat_start(struct pim_upstream *up)
{
	if (pim_upstream_could_register(up)) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("kat started on (%s:%u:%u)%s; set fhr reg state to joined",
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		if (!PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags))
			PIM_UPSTREAM_FLAG_SET_FHR(up->flags);
		if (up->reg_state == PIM_REG_NOINFO && !PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags))
			pim_register_join(up);
		if (!PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags))
			pim_upstream_update_use_rpt(up, true /*update_mroute*/);
	}
}

/*
 * On an RP, the PMBR value must be cleared when the
 * Keepalive Timer expires
 * KAT expiry indicates that flow is inactive. If the flow was created or
 * maintained by activity now is the time to deref it.
 */
struct pim_upstream *pim_upstream_keep_alive_timer_proc(
		struct pim_upstream *up)
{
	struct pim_instance *pim;

	pim = up->pim;

	if (PIM_UPSTREAM_FLAG_TEST_DISABLE_KAT_EXPIRY(up->flags)) {
		/* if the router is a PIM vxlan encapsulator we prevent expiry
		 * of KAT as the mroute is pre-setup without any traffic
		 */
		pim_upstream_keep_alive_timer_start(up, pim->keep_alive_time);
		return up;
	}

	if (I_am_RP(pim, up->sg.grp)) {
		/*
		 * Handle Border Router
		 * We need to do more here :)
		 * But this is the start.
		 */
	}

#if PIM_IPV == 4
	/* source is no longer active - pull the SA from MSDP's cache */
	pim_msdp_sa_local_del(pim, &up->sg);
#endif /* PIM_IPV == 4 */

	/* JoinDesired can change when KAT is started or stopped */
	pim_upstream_update_join_desired(pim, up);

	/* if entry was created because of activity we need to deref it */
	if (PIM_UPSTREAM_FLAG_TEST_SRC_STREAM(up->flags)) {
		pim_upstream_fhr_kat_expiry(up);
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("kat expired on (%s:%u:%u)%s[%s]; remove stream reference",
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, pim->vrf->name);
		PIM_UPSTREAM_FLAG_UNSET_SRC_STREAM(up->flags);

		/* Return if upstream entry got deleted.*/
		if (!pim_upstream_del(pim, up, __func__))
			return NULL;
	}
	if (PIM_UPSTREAM_FLAG_TEST_SRC_NOCACHE(up->flags)) {
		PIM_UPSTREAM_FLAG_UNSET_SRC_NOCACHE(up->flags);

		if (!pim_upstream_del(pim, up, __func__))
			return NULL;
	}

	/* upstream reference would have been added to track the local
	 * membership if it is LHR. We have to clear it when KAT expires.
	 * Otherwise would result in stale entry with uncleared ref count.
	 */
	if (PIM_UPSTREAM_FLAG_TEST_SRC_LHR(up->flags)) {
		struct pim_upstream *parent = up->parent;

		PIM_UPSTREAM_FLAG_UNSET_SRC_LHR(up->flags);
		up = pim_upstream_del(pim, up, __func__);

		if (parent) {
			pim_jp_agg_single_upstream_send(&parent->rpf, parent,
							true);
		}
	}

	return up;
}
static void pim_upstream_keep_alive_timer(struct event *t)
{
	struct pim_upstream *up;

	up = EVENT_ARG(t);

	/* pull the stats and re-check */
	if (pim_upstream_sg_running_proc(up))
		/* kat was restarted because of new activity */
		return;

	pim_upstream_keep_alive_timer_proc(up);
}

void pim_upstream_keep_alive_timer_start(struct pim_upstream *up, uint32_t time)
{
	if (!PIM_UPSTREAM_FLAG_TEST_SRC_STREAM(up->flags)) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("kat start on (%s:%u:%u)%s with no stream reference",
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
	}
	event_cancel(&up->t_ka_timer);
	event_add_timer(router->master, pim_upstream_keep_alive_timer, up, time,
			&up->t_ka_timer);

#if PIM_IPV == 4
	/* any time keepalive is started against a SG we will have to
	 * re-evaluate our active source database */
	pim_msdp_sa_local_update(up);
#endif /* PIM_IPV == 4 */
	/* JoinDesired can change when KAT is started or stopped */
	pim_upstream_update_join_desired(up->pim, up);
}

/*
 * 4.2.1 Last-Hop Switchover to the SPT
 *
 *  In Sparse-Mode PIM, last-hop routers join the shared tree towards the
 *  RP.  Once traffic from sources to joined groups arrives at a last-hop
 *  router, it has the option of switching to receive the traffic on a
 *  shortest path tree (SPT).
 *
 *  The decision for a router to switch to the SPT is controlled as
 *  follows:
 *
 *    void
 *    CheckSwitchToSpt(S,G) {
 *      if ( ( pim_include(*,G) (-) pim_exclude(S,G)
 *             (+) pim_include(S,G) != NULL )
 *           AND SwitchToSptDesired(S,G) ) {
 *             # Note: Restarting the KAT will result in the SPT switch
 *             set KeepaliveTimer(S,G) to Keepalive_Period
 *      }
 *    }
 *
 *  SwitchToSptDesired(S,G) is a policy function that is implementation
 *  defined.  An "infinite threshold" policy can be implemented by making
 *  SwitchToSptDesired(S,G) return false all the time.  A "switch on
 *  first packet" policy can be implemented by making
 *  SwitchToSptDesired(S,G) return true once a single packet has been
 *  received for the source and group.
 */
int pim_upstream_switch_to_spt_desired_on_rp(struct pim_instance *pim,
					     pim_sgaddr *sg)
{
	if (I_am_RP(pim, sg->grp))
		return 1;

	return 0;
}

int pim_upstream_is_sg_rpt(struct pim_upstream *up)
{
	struct listnode *chnode;
	struct pim_ifchannel *ch;

	for (ALL_LIST_ELEMENTS_RO(up->ifchannels, chnode, ch)) {
		if (pim_ifchannel_is_sg_rpt(ch))
			return 1;
	}

	return 0;
}
/*
 *  After receiving a packet set SPTbit:
 *   void
 *   Update_SPTbit(S,G,iif) {
 *     if ( iif == RPF_interface(S)
 *           AND JoinDesired(S,G) == true
 *           AND ( DirectlyConnected(S) == true
 *                 OR RPF_interface(S) != RPF_interface(RP(G))
 *                 OR inherited_olist(S,G,rpt) == NULL
 *                 OR ( ( RPF'(S,G) == RPF'(*,G) ) AND
 *                      ( RPF'(S,G) != NULL ) )
 *                 OR ( I_Am_Assert_Loser(S,G,iif) ) {
 *        Set SPTbit(S,G) to true
 *     }
 *   }
 */
void pim_upstream_set_sptbit(struct pim_upstream *up,
			     struct interface *incoming)
{
	struct pim_upstream *starup = up->parent;

	// iif == RPF_interfvace(S)
	if (up->rpf.source_nexthop.interface != incoming) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug(
				"%s: Incoming Interface: %s is different than RPF_interface(S) %s",
				__func__, incoming->name, up->rpf.source_nexthop.interface ?
				up->rpf.source_nexthop.interface->name : "NONE");
		return;
	}

	// AND JoinDesired(S,G) == true
	if (!pim_upstream_evaluate_join_desired(up->pim, up)) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: (%s:%u:%u)%s Join is not Desired", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		return;
	}

	// DirectlyConnected(S) == true
	if (pim_if_connected_to_source(up->rpf.source_nexthop.interface,
				       up->sg.src)) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: (%s:%u:%u)%s is directly connected to the source",
				   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		up->sptbit = PIM_UPSTREAM_SPTBIT_TRUE;
		return;
	}

	// OR RPF_interface(S) != RPF_interface(RP(G))
	if (!starup
	    || up->rpf.source_nexthop
			       .interface != starup->rpf.source_nexthop.interface) {
		starup = up->parent;
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: (%s:%u:%u)%s RPF_interface(S) != RPF_interface(RP(G))",
				   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		up->sptbit = PIM_UPSTREAM_SPTBIT_TRUE;

		pim_jp_agg_single_upstream_send(&starup->rpf, starup, true);
		return;
	}

	// OR inherited_olist(S,G,rpt) == NULL
	if (pim_upstream_is_sg_rpt(up)
	    && pim_upstream_empty_inherited_olist(up)) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: (%s:%u:%u)%s OR inherited_olist(S,G,rpt) == NULL",
				   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		up->sptbit = PIM_UPSTREAM_SPTBIT_TRUE;
		return;
	}

	// OR ( ( RPF'(S,G) == RPF'(*,G) ) AND
	//      ( RPF'(S,G) != NULL ) )
	if (up->parent && pim_rpf_is_same(&up->rpf, &up->parent->rpf)) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: (%s:%u:%u)%s RPF'(S,G) is the same as RPF'(*,G)", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		up->sptbit = PIM_UPSTREAM_SPTBIT_TRUE;
		return;
	}

	return;
}

const char *pim_upstream_state2str(enum pim_upstream_state join_state)
{
	switch (join_state) {
	case PIM_UPSTREAM_NOTJOINED:
		return "NotJoined";
	case PIM_UPSTREAM_JOINED:
		return "Joined";
	}
	return "Unknown";
}

const char *pim_reg_state2str(enum pim_reg_state reg_state, char *state_str,
			      size_t state_str_len)
{
	switch (reg_state) {
	case PIM_REG_NOINFO:
		strlcpy(state_str, "RegNoInfo", state_str_len);
		break;
	case PIM_REG_JOIN:
		strlcpy(state_str, "RegJoined", state_str_len);
		break;
	case PIM_REG_JOIN_PENDING:
		strlcpy(state_str, "RegJoinPend", state_str_len);
		break;
	case PIM_REG_PRUNE:
		strlcpy(state_str, "RegPrune", state_str_len);
		break;
	}
	return state_str;
}

static void pim_upstream_start_register_stop_timer(struct pim_upstream *up);

static void pim_upstream_register_stop_timer(struct event *t)
{
	struct pim_interface *pim_ifp;
	struct pim_instance *pim;
	struct pim_upstream *up;
	bool idle;
	up = EVENT_ARG(t);
	pim = up->pim;

	if (PIM_DEBUG_PIM_TRACE) {
		char state_str[PIM_REG_STATE_STR_LEN];
		zlog_debug("%s: (S,G)=(%s:%u:%u)%s[%s] upstream register stop timer %s", __func__,
			   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, pim->vrf->name,
			   pim_reg_state2str(up->reg_state, state_str, sizeof(state_str)));
	}

	/* RP(G) went away. Leave suppression and do not arm another probe. */
	if (up->reg_state != PIM_REG_NOINFO && pim_addr_is_any(pim_upstream_current_reg_rp(up))) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: (%s:%u:%u)%s RP(G) unknown; register state -> Join",
				   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		pim_register_join(up);
		return;
	}

	switch (up->reg_state) {
	case PIM_REG_JOIN_PENDING:
		up->reg_state = PIM_REG_JOIN;
		pim_channel_add_oif(up->channel_oil, pim->regiface,
				    PIM_OIF_FLAG_PROTO_PIM,
					__func__);
		pim_vxlan_update_sg_reg_state(pim, up, true /*reg_join*/);
		break;
	case PIM_REG_JOIN:
		break;
	case PIM_REG_PRUNE:
		/* This is equalent to Couldreg -> False */
		if (!up->rpf.source_nexthop.interface) {
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
					   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
			pim_upstream_register_clear(up);
			PIM_UPSTREAM_FLAG_UNSET_FHR(up->flags);
			return;
		}

		pim_ifp = up->rpf.source_nexthop.interface->info;
		if (!pim_ifp) {
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug(
					"%s: Interface: %s is not configured for pim",
					__func__,
					up->rpf.source_nexthop.interface->name);
			return;
		}
		up->reg_state = PIM_REG_JOIN_PENDING;
		pim_upstream_start_register_stop_timer(up);

		/*
		 * Without route counters (`lastused` never changes) the data
		 * plane reports when the traffic stops instead.
		 */
		if (pim_southbound.mroute_update_counters)
			idle = up->channel_oil->cc.lastused / 100 > pim->keep_alive_time;
		else
			idle = !pim_upstream_data_started(up);

		if (idle && I_am_RP(pim_ifp->pim, up->sg.grp)) {
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug(
					"%s: Stop sending the register, because I am the RP and we haven't seen a packet in a while",
					__func__);
			return;
		}
		pim_null_register_send(up);
		break;
	case PIM_REG_NOINFO:
		break;
	}
}

static void pim_upstream_start_register_stop_timer(struct pim_upstream *up)
{
	uint32_t time;

	event_cancel(&up->t_rs_timer);

	time = router->register_probe_time;

	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("%s: (S,G)=(%s:%u:%u)%s Starting upstream register stop timer %d",
			   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, time);
	event_add_timer(router->master, pim_upstream_register_stop_timer, up,
			time, &up->t_rs_timer);
}

static void pim_upstream_register_probe_timer(struct event *t)
{
	struct pim_upstream *up = EVENT_ARG(t);
	struct pim_instance *pim = up->pim;

	if (pim_addr_is_any(pim_upstream_current_reg_rp(up))) {
		if (PIM_DEBUG_PIM_REG)
			zlog_debug("%s: (%s:%u:%u)%s RP(G) unknown; register state -> Join",
				   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		pim_register_join(up);
		return;
	}

	if (!up->rpf.source_nexthop.interface ||
	    !up->rpf.source_nexthop.interface->info) {
		if (PIM_DEBUG_PIM_REG)
			zlog_debug("cannot send Null register for (%s:%u:%u)%pSG, no path to RP",
				   PIM_DEBUG_VRF(up->pim->vrf), &up->sg);
	} else {
		if (up->channel_oil &&
		    (up->channel_oil->cc.lastused / 100) > pim->keep_alive_time &&
		    I_am_RP(pim, up->sg.grp)) {
			/* A Null-Register sent back to the local RP would restart KAT. */
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("%s: (S,G)=%s Stop sending the null register; local RP and source idle",
					   __func__, up->sg_str);
			pim_upstream_start_register_probe_timer(up);
			return;
		}
		up->reg_state = PIM_REG_JOIN_PENDING;
		if (PIM_DEBUG_PIM_TRACE) {
			char state_str[PIM_REG_STATE_STR_LEN];
			zlog_debug("%s: (S,G)=(%s:%u:%u)%s reg_state=%s", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
				   pim_reg_state2str(up->reg_state, state_str, sizeof(state_str)));
		}
		pim_null_register_send(up);
	}

	pim_upstream_start_register_stop_timer(up);
}

void pim_upstream_start_register_probe_timer(struct pim_upstream *up)
{
	uint32_t time;

	event_cancel(&up->t_rs_timer);

	uint32_t lower = (0.5 * router->register_suppress_time);
	uint32_t upper = (1.5 * router->register_suppress_time);
	time = lower + (frr_weak_random() % (upper - lower + 1));
	/* Make sure we don't wrap around */
	if (time >= router->register_probe_time)
		time -= router->register_probe_time;
	else
		time = 0;

	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("%s: (S,G)=(%s:%u:%u)%s Starting upstream register stop null probe timer %d",
			   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, time);

	event_add_timer(router->master, pim_upstream_register_probe_timer, up,
			time, &up->t_rs_timer);
}

int pim_upstream_inherited_olist_decide(struct pim_instance *pim,
					struct pim_upstream *up)
{
	struct interface *ifp;
	struct pim_ifchannel *ch, *chrpt, *starch, *throwaway;
	struct pim_upstream *starup = up->parent;
	int output_intf = 0;

	if (!up->rpf.source_nexthop.interface)
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);

	FOR_ALL_INTERFACES (pim->vrf, ifp) {
		struct pim_interface *pim_ifp;
		if (!ifp->info)
			continue;

		pim_ifchannel_find(ifp, &up->sg, &ch, &chrpt);
		if (starup)
			pim_ifchannel_find(ifp, &starup->sg, &starch, &throwaway);
		else
			starch = NULL;

		if (!ch && !starch)
			continue;

		pim_ifp = ifp->info;
		if (PIM_I_am_DualActive(pim_ifp)
		    && PIM_UPSTREAM_FLAG_TEST_MLAG_INTERFACE(up->flags)
		    && (PIM_UPSTREAM_FLAG_TEST_MLAG_NON_DF(up->flags)
			|| !PIM_UPSTREAM_FLAG_TEST_MLAG_PEER(up->flags)))
			continue;
		if (pim_upstream_evaluate_join_desired_interface(up, ch, chrpt, starch)) {
			int flag = 0;

			if (!ch)
				flag = PIM_OIF_FLAG_PROTO_STAR;
			else {
				if (PIM_IF_FLAG_TEST_PROTO_IGMP(ch->flags))
					flag = PIM_OIF_FLAG_PROTO_GM;
				if (PIM_IF_FLAG_TEST_PROTO_PIM(ch->flags))
					flag |= PIM_OIF_FLAG_PROTO_PIM;
				if (starch)
					flag |= PIM_OIF_FLAG_PROTO_STAR;
			}

			pim_channel_add_oif(up->channel_oil, ifp, flag,
					__func__);
			output_intf++;
		}
	}

	return output_intf;
}

/*
 * For a given upstream, determine the inherited_olist
 * and apply it.
 *
 * inherited_olist(S,G,rpt) =
 *           ( joins(*,*,RP(G)) (+) joins(*,G) (-) prunes(S,G,rpt) )
 *      (+) ( pim_include(*,G) (-) pim_exclude(S,G))
 *      (-) ( lost_assert(*,G) (+) lost_assert(S,G,rpt) )
 *
 *  inherited_olist(S,G) =
 *      inherited_olist(S,G,rpt) (+)
 *      joins(S,G) (+) pim_include(S,G) (-) lost_assert(S,G)
 *
 * return 1 if there are any output interfaces
 * return 0 if there are not any output interfaces
 */
int pim_upstream_inherited_olist(struct pim_instance *pim,
				 struct pim_upstream *up)
{
	int output_intf = pim_upstream_inherited_olist_decide(pim, up);

	/*
	 * If we have output_intf switch state to Join and work like normal
	 * If we don't have an output_intf that means we are probably a
	 * switch on a stick so turn on forwarding to just accept the
	 * incoming packets so we don't bother the other stuff!
	 */
	pim_upstream_update_join_desired(pim, up);

	if (!output_intf)
		forward_on(up);

	return output_intf;
}

int pim_upstream_empty_inherited_olist(struct pim_upstream *up)
{
	return pim_channel_oil_empty(up->channel_oil);
}

/*
 * When we have a new neighbor,
 * find upstreams that don't have their rpf_addr
 * set and see if the new neighbor allows
 * the join to be sent
 */
void pim_upstream_find_new_rpf(struct pim_instance *pim, struct interface *ifp)
{
	struct pim_upstream *up;
	struct pim_rpf old;
	enum pim_rpf_result rpf_result;

	/*
	 * Scan all (S,G) upstreams searching for RPF'(S,G)=neigh_addr
	 */
	frr_each (rb_pim_upstream, &pim->upstream_head, up) {
		if (pim_addr_is_any(up->upstream_addr)) {
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("%s: RP not configured for Upstream (%s:%u:%u)%s",
					   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
			continue;
		}

		if (pim_rpf_addr_is_inaddr_any(&up->rpf) ||
		    up->rpf.source_nexthop.interface == ifp) {
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("%s: Upstream (%s:%u:%u)%s without a path to send join, or interface being used is getting a new neighbor, checking",
					   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
			old.source_nexthop.interface =
				up->rpf.source_nexthop.interface;
			rpf_result = pim_rpf_update(pim, up, &old, NULL, __func__);
			if (rpf_result == PIM_RPF_CHANGED ||
					(rpf_result == PIM_RPF_FAILURE &&
					 old.source_nexthop.interface))
				pim_zebra_upstream_rpf_changed(pim, up, &old);
			/* update kernel multicast forwarding cache (MFC) */
			pim_upstream_mroute_iif_update(up->channel_oil,
					__func__);
		}
	}
	pim_zebra_update_all_interfaces(pim);
}

unsigned int pim_upstream_hash_key(const void *arg)
{
	const struct pim_upstream *up = arg;

	return pim_sgaddr_hash(up->sg, 0);
}

void pim_upstream_terminate(struct pim_instance *pim)
{
	struct pim_upstream *up;

	while ((up = rb_pim_upstream_first(&pim->upstream_head))) {
		if (pim_upstream_del(pim, up, __func__))
			pim_upstream_timers_stop(up);
	}

	rb_pim_upstream_fini(&pim->upstream_head);

	if (pim->upstream_sg_wheel)
		wheel_delete(pim->upstream_sg_wheel);
	pim->upstream_sg_wheel = NULL;
}
bool pim_sg_is_reevaluate_oil_req(struct pim_instance *pim,
				  struct pim_upstream *up)
{
	struct pim_interface *pim_ifp = NULL;

	/*
	 * Attempt to retrieve the PIM interface information if the RPF
	 * interface is present
	 */
	if (up->rpf.source_nexthop.interface) {
		pim_ifp = up->rpf.source_nexthop.interface->info;
	} else {
		if (PIM_DEBUG_PIM_TRACE) {
			zlog_debug("%s: up (%s:%u:%u)%s RPF is not present", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str);
		}
	}

	/*
	 * Determine if a reevaluation of the outgoing interface list (OIL) is
	 * required. This may be necessary in scenarios such as MSDP where the
	 * RP role for a group changes from secondary to primary. In such cases,
	 * SGRpt may receive a prune, resulting in an S,G entry with a NULL OIL.
	 * The S,G upstream should then inherit the OIL from *,G, which is
	 * particularly important for VXLAN setups.
	 */
	if (up->channel_oil->oil_inherited_rescan ||
	    (pim_ifp && I_am_RP(pim_ifp->pim, up->sg.grp)) ||
	    pim_upstream_empty_inherited_olist(up)) {
		return true;
	}

	return false;
}

bool pim_upstream_equal(const void *arg1, const void *arg2)
{
	const struct pim_upstream *up1 = (const struct pim_upstream *)arg1;
	const struct pim_upstream *up2 = (const struct pim_upstream *)arg2;

	return !pim_sgaddr_cmp(up1->sg, up2->sg);
}

/* rfc4601:section-4.2:"Data Packet Forwarding Rules" defines
 * the cases where kat has to be restarted on rxing traffic -
 *
 * if( DirectlyConnected(S) == true AND iif == RPF_interface(S) ) {
 * set KeepaliveTimer(S,G) to Keepalive_Period
 * # Note: a register state transition or UpstreamJPState(S,G)
 * # transition may happen as a result of restarting
 * # KeepaliveTimer, and must be dealt with here.
 * }
 * if( iif == RPF_interface(S) AND UpstreamJPState(S,G) == Joined AND
 * inherited_olist(S,G) != NULL ) {
 * set KeepaliveTimer(S,G) to Keepalive_Period
 * }
 */
bool pim_upstream_kat_start_ok(struct pim_upstream *up)
{
	struct channel_oil *c_oil = up->channel_oil;
	struct interface *ifp = up->rpf.source_nexthop.interface;
	struct pim_interface *pim_ifp;

	/* "iif == RPF_interface(S)" check is not easy to do as the info
	 * we get from the kernel/ASIC is really a "lookup/key hit".
	 * So we will do an approximate check here to avoid starting KAT
	 * because of (S,G,rpt) forwarding on a non-LHR.
	 */
	if (!ifp)
		return false;

	pim_ifp = ifp->info;

	if (!pim_ifp || !c_oil)
		return false;

	if (pim_ifp->mroute_vif_index != c_oil->iif.index)
		return false;

	if (pim_if_connected_to_source(up->rpf.source_nexthop.interface,
				       up->sg.src)) {
		return true;
	}

	if ((up->join_state == PIM_UPSTREAM_JOINED) && !pim_upstream_empty_inherited_olist(up)) {
		if (PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags))
			return true;
		if (I_am_RP(up->pim, up->sg.grp))
			return true;
	}

	return false;
}

/* Check if any dense mode interface forwards this upstream (an Assert
 * loser does not count) or if any non-RPF interface has an IGMP join for
 * this upstream group.
 * IGMP on RPF_interface(S) is served by the upstream forwarder on that LAN.
 */
bool pim_upstream_up_connected(struct pim_upstream *up)
{
	struct interface *ifp = NULL;
	struct pim_interface *pim_ifp;
	struct interface *rpf_ifp = up->rpf.source_nexthop.interface;

	FOR_ALL_INTERFACES (up->pim->vrf, ifp) {
		pim_ifp = ifp->info;

		if (!pim_ifp || !pim_ifp->pim_enable)
			continue;

		if (rpf_ifp && ifp->ifindex == rpf_ifp->ifindex)
			continue;

		if (HAVE_DENSE_MODE(pim_ifp->pim_mode) &&
		    pim_dm_oif_forwards(up->channel_oil, pim_ifp, 0))
			return true;
		if (pim_gm_has_igmp_join(ifp, up->sg.grp))
			return true;
	}
	return false;
}

static bool pim_upstream_sg_running_proc(struct pim_upstream *up)
{
	bool rv = false;
	bool traffic = true;
	struct pim_instance *pim = up->pim;

	if (!up->channel_oil || !up->channel_oil->installed)
		return rv;

	pim_mroute_update_counters(up->channel_oil);

	/* Have we seen packets?
	 *
	 * The kernel sets lastused when the mroute is installed, so on a
	 * freshly (re-)installed entry it is the age of the entry and not the
	 * time since a packet was forwarded.  Only trust it when a source
	 * stream is already active.
	 *
	 * Data planes unable to report per route counters (they notify us
	 * when the traffic starts and stops instead) leave
	 * oldpktcnt/pktcnt/lastused frozen, which would always look idle and
	 * expire the KAT no matter the real traffic: trust their notification
	 * instead. SPT switched LHR routes are excepted: the data plane may
	 * forward them in hardware without ever reporting their traffic, so
	 * they are kept as if it flowed (keepalive timer and SPT bit), without
	 * taking a stream reference, until the southbound reports the traffic
	 * stopped (see `mroute_update_counters`).
	 */
	if (!pim_southbound.mroute_update_counters) {
		traffic = pim_upstream_data_started(up);
		if (!traffic && !PIM_UPSTREAM_FLAG_TEST_SRC_LHR(up->flags)) {
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("%s[(%s:%u:%u)%s]: %s no traffic reported by the data plane",
					   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
					   pim->vrf->name);
			return rv;
		}
	} else {
		if (PIM_UPSTREAM_FLAG_TEST_SRC_STREAM(up->flags)) {
			if ((up->channel_oil->cc.oldpktcnt >= up->channel_oil->cc.pktcnt) &&
			    (up->channel_oil->cc.lastused / 100 > 30)) {
				if (PIM_DEBUG_PIM_TRACE) {
					zlog_debug("%s[(%s:%u:%u)%s]: %s old packet count is equal or lastused is greater than 30, (%ld,%ld,%lld)",
						   __func__, PIM_DEBUG_VRF(up->pim->vrf),
						   up->sg_str, pim->vrf->name,
						   up->channel_oil->cc.oldpktcnt,
						   up->channel_oil->cc.pktcnt,
						   up->channel_oil->cc.lastused / 100);
				}
				return rv;
			}
		} else {
			if (up->channel_oil->cc.oldpktcnt >= up->channel_oil->cc.pktcnt) {
				if (PIM_DEBUG_PIM_TRACE) {
					zlog_debug("%s[(%s:%u:%u)%s]: %s old packet count is equal, (%ld,%ld)",
						   __func__, PIM_DEBUG_VRF(up->pim->vrf),
						   up->sg_str, pim->vrf->name,
						   up->channel_oil->cc.oldpktcnt,
						   up->channel_oil->cc.pktcnt);
				}
				return rv;
			}
		}
	}

	if (traffic && pim_upstream_kat_start_ok(up)) {
		/* Add a source reference to the stream if
		 * one doesn't already exist */
		if (!PIM_UPSTREAM_FLAG_TEST_SRC_STREAM(up->flags)) {
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("source reference created on kat restart (%s:%u:%u)%s[%s]",
					   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, pim->vrf->name);

			pim_upstream_ref(up, PIM_UPSTREAM_FLAG_MASK_SRC_STREAM,
					 __func__);
			PIM_UPSTREAM_FLAG_SET_SRC_STREAM(up->flags);
			pim_upstream_fhr_kat_start(up);
		}

		/*
		 * Let's ensure that when we have an active source that we do not have any
		 * register state for that is a FHR, that we allow the registration to
		 * happen if it should be
		 */
		if (pim_upstream_could_register(up) && !pim_is_grp_ssm(pim, up->sg.grp) &&
		    up->reg_state == PIM_REG_NOINFO && !event_is_scheduled(up->t_rs_timer) &&
		    !PIM_UPSTREAM_DM_TEST_INTERFACE(up->flags) && pim->regiface &&
		    pim->regiface->configured && !pim_register_skip_rp(pim, up->sg.grp)) {
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("%s: add pimreg to (%s:%u:%u)%s[%s]", __func__,
					   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, pim->vrf->name);
			PIM_UPSTREAM_FLAG_SET_FHR(up->flags);
			pim_register_join(up);
			pim_upstream_update_use_rpt(up, true /*update_mroute*/);
		}
		pim_upstream_keep_alive_timer_start(up, pim->keep_alive_time);
		rv = true;
	} else if (PIM_UPSTREAM_FLAG_TEST_SRC_LHR(up->flags)) {
		pim_upstream_keep_alive_timer_start(up, pim->keep_alive_time);
		rv = true;
	}

	if ((up->sptbit != PIM_UPSTREAM_SPTBIT_TRUE) &&
	    (up->rpf.source_nexthop.interface)) {
		pim_upstream_set_sptbit(up, up->rpf.source_nexthop.interface);
		pim_upstream_update_could_assert(up);
	}

	return rv;
}

/*
 * Code to check and see if we've received packets on a S,G mroute
 * and if so to set the SPT bit appropriately
 */
static void pim_upstream_sg_running(void *arg)
{
	struct pim_upstream *up = (struct pim_upstream *)arg;
	struct pim_instance *pim = up->pim;

	// No packet can have arrived here if this is the case
	if (!up->channel_oil || !up->channel_oil->installed) {
		if (PIM_DEBUG_TRACE)
			zlog_debug("%s: (%s:%u:%u)%s[%s] is not installed in mroute", __func__,
				   PIM_DEBUG_VRF(up->pim->vrf), up->sg_str, pim->vrf->name);
		return;
	}

	/*
	 * This is a bit of a hack
	 * We've noted that we should rescan but
	 * we've missed the window for doing so in
	 * pim_zebra.c for some reason.  I am
	 * only doing this at this point in time
	 * to get us up and working for the moment
	 */
	if (pim_sg_is_reevaluate_oil_req(pim, up)) {
		if (PIM_DEBUG_TRACE)
			zlog_debug("%s: Handling unscanned inherited_olist for (%s:%u:%u)%s[%s]",
				   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
				   pim->vrf->name);
		pim_upstream_inherited_olist_decide(pim, up);
		up->channel_oil->oil_inherited_rescan = 0;
	}

	pim_upstream_sg_running_proc(up);
}

void pim_upstream_add_lhr_star_pimreg(struct pim_instance *pim)
{
	struct pim_upstream *up;

	frr_each (rb_pim_upstream, &pim->upstream_head, up) {
		if (!pim_addr_is_any(up->sg.src))
			continue;

		if (!PIM_UPSTREAM_FLAG_TEST_CAN_BE_LHR(up->flags))
			continue;

		/* We may have become the RP since `pimreg` was added. */
		if (pim_register_skip_rp(pim, up->sg.grp)) {
			pim_channel_del_oif(up->channel_oil, pim->regiface, PIM_OIF_FLAG_PROTO_GM,
					    __func__);
			continue;
		}

		pim_channel_add_oif(up->channel_oil, pim->regiface,
				    PIM_OIF_FLAG_PROTO_GM, __func__);
	}
}

void pim_upstream_spt_prefix_list_update(struct pim_instance *pim,
					 struct prefix_list *pl)
{
	const char *pname = prefix_list_name(pl);

	if (pim->spt.plist && strcmp(pim->spt.plist, pname) == 0) {
		pim_upstream_remove_lhr_star_pimreg(pim, pname);
	}
}

/*
 * nlist -> The new prefix list
 *
 * Per Group Application of pimreg to the OIL
 * If the prefix list tells us DENY then
 * we need to Switchover to SPT immediate
 * so add the pimreg.
 * If the prefix list tells us to ACCEPT than
 * we need to Never do the SPT so remove
 * the interface
 *
 */
void pim_upstream_remove_lhr_star_pimreg(struct pim_instance *pim,
					 const char *nlist)
{
	struct pim_upstream *up;
	struct prefix_list *np;
	struct prefix g;
	enum prefix_list_type apply_new;

	np = prefix_list_lookup(PIM_AFI, nlist);

	frr_each (rb_pim_upstream, &pim->upstream_head, up) {
		if (!pim_addr_is_any(up->sg.src))
			continue;

		if (!PIM_UPSTREAM_FLAG_TEST_CAN_BE_LHR(up->flags))
			continue;

		if (!nlist || pim_register_skip_rp(pim, up->sg.grp)) {
			pim_channel_del_oif(up->channel_oil, pim->regiface,
					    PIM_OIF_FLAG_PROTO_GM, __func__);
			continue;
		}
		pim_addr_to_prefix(&g, up->sg.grp);
		apply_new = prefix_list_apply_ext(np, NULL, &g, true);
		if (apply_new == PREFIX_DENY)
			pim_channel_add_oif(up->channel_oil, pim->regiface,
					    PIM_OIF_FLAG_PROTO_GM, __func__);
		else
			pim_channel_del_oif(up->channel_oil, pim->regiface,
					    PIM_OIF_FLAG_PROTO_GM, __func__);
	}
}

void pim_upstream_init(struct pim_instance *pim)
{
	char name[64];

	snprintf(name, sizeof(name), "PIM %s Timer Wheel", pim->vrf->name);
	pim->upstream_sg_wheel =
		wheel_init(router->master, 31000, 100, pim_upstream_hash_key,
			   pim_upstream_sg_running, name);

	rb_pim_upstream_init(&pim->upstream_head);
}
