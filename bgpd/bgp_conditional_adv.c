// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP Conditional advertisement
 * Copyright (C) 2020  Samsung R&D Institute India - Bangalore.
 *			Madhurilatha Kuruganti
 */

#include <zebra.h>

#include "bgpd/bgp_conditional_adv.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_vty.h"

static route_map_result_t
bgp_check_rmap_prefixes_in_bgp_table(struct bgp_table *table,
				     struct route_map *rmap)
{
	struct attr dummy_attr = {0};
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp_path_info path = {0};
	struct bgp_path_info_extra path_extra;
	const struct prefix *dest_p;
	route_map_result_t ret = RMAP_DENYMATCH;

	/* An undefined route-map matches nothing. */
	if (!rmap)
		return RMAP_DENYMATCH;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		dest_p = bgp_dest_get_prefix(dest);
		assert(dest_p);

		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!bgp_path_info_eligible_for_condition(pi))
				continue;

			bgp_attr_dup_into(&dummy_attr, pi->attr);

			/* Fill temp path_info */
			prep_for_rmap_apply(&path, &path_extra, dest, pi, pi->peer, NULL,
					    &dummy_attr);

			RESET_FLAG(dummy_attr.rmap_change_flags);

			ret = route_map_apply(rmap, dest_p, &path);
			bgp_attr_flush(&dummy_attr);

			if (ret == RMAP_PERMITMATCH) {
				bgp_dest_unlock_node(dest);
				bgp_cond_adv_debug(
					"%s: Condition map routes present in BGP table",
					__func__);

				return ret;
			}
		}
	}

	bgp_cond_adv_debug("%s: Condition map routes not present in BGP table",
			   __func__);

	return ret;
}

/* Evaluate the condition-map for an update group and update condition_met.
 * Returns true if condition_met changed (triggers route refresh for callers).
 */
bool bgp_evaluate_condition_map(struct update_group *updgrp)
{
	route_map_result_t ret;
	struct bgp_table *table;
	bool condition_met;
	bool changed = false;
	int pfx_rcd_safi;

	afi_t afi = UPDGRP_AFI(updgrp);
	safi_t safi = UPDGRP_SAFI(updgrp);
	struct bgp *bgp = UPDGRP_INST(updgrp);
	struct peer *peer = UPDGRP_PEER(updgrp);
	struct bgp_filter *filter = &peer->filter[afi][safi];

	if (!filter->advmap.cname)
		return false;

	/* When cmap is not yet defined, default to condition_met=true so that
	 * routes are advertised (fail-open), consistent with prior behavior.
	 */
	if (!filter->advmap.cmap) {
		if (!filter->advmap.condition_evaluated || !filter->advmap.condition_met) {
			filter->advmap.condition_evaluated = true;
			filter->advmap.condition_met = true;
			return true;
		}
		return false;
	}

	pfx_rcd_safi = (safi == SAFI_LABELED_UNICAST) ? SAFI_UNICAST : safi;
	table = bgp->rib[afi][pfx_rcd_safi];
	if (!table)
		return false;

	ret = bgp_check_rmap_prefixes_in_bgp_table(table, filter->advmap.cmap);

	condition_met = filter->advmap.is_exist_map ? (ret == RMAP_PERMITMATCH)
						    : (ret != RMAP_PERMITMATCH);

	if (!filter->advmap.condition_evaluated) {
		changed = true;
		filter->advmap.condition_evaluated = true;
		filter->advmap.condition_met = condition_met;
	} else if (filter->advmap.condition_met != condition_met) {
		changed = true;
		filter->advmap.condition_met = condition_met;
	}

	bgp_cond_adv_debug("%s: ug-id %" PRIu64 ": cmap %s, condition_met %u, changed %u",
			   __func__, updgrp->id, filter->advmap.cname,
			   filter->advmap.condition_met, changed);

	return changed;
}

/* Handler of conditional advertisement timer event.
 * Evaluates condition-maps per update-group and triggers soft-out if changed.
 */
static void bgp_conditional_adv_timer(struct event *t)
{
	struct bgp *bgp = EVENT_ARG(t);

	assert(bgp);

	event_add_timer(bm->master, bgp_conditional_adv_timer, bgp,
			bgp->condition_check_period, &bgp->t_condition_check);

	update_group_evaluate_condition_map(bgp, true);
}

/* Reschedule the conditional advertisement timer to fire immediately.
 * Called when a condition-map route-map is redefined so condition_met
 * is re-evaluated promptly rather than waiting for the next timer tick.
 */
void bgp_conditional_adv_trigger(struct bgp *bgp)
{
	if (!event_is_scheduled(bgp->t_condition_check))
		return;

	if ((bgp->v_update_delay != 0) && !bgp->update_delay_over)
		return;

	event_cancel(&bgp->t_condition_check);
	event_add_timer(bm->master, bgp_conditional_adv_timer, bgp, 0, &bgp->t_condition_check);
}

void bgp_conditional_adv_enable(struct peer *peer, afi_t afi, safi_t safi)
{
	struct bgp *bgp = peer->bgp;

	assert(bgp);

	/* advertise-map is already configured on at least one of its
	 * neighbors (AFI/SAFI). So just increment the counter.
	 */
	if (++bgp->condition_filter_count > 1) {
		bgp_cond_adv_debug("%s: condition_filter_count %d", __func__,
				   bgp->condition_filter_count);

		return;
	}

	/* Register for conditional routes polling timer */
	if (!event_is_scheduled(bgp->t_condition_check))
		event_add_timer(bm->master, bgp_conditional_adv_timer, bgp, 0,
				&bgp->t_condition_check);
}

void bgp_conditional_adv_disable(struct peer *peer, afi_t afi, safi_t safi)
{
	struct bgp *bgp = peer->bgp;

	assert(bgp);

	/* advertise-map is not configured on any of its neighbors or
	 * it is configured on more than one neighbor(AFI/SAFI).
	 * So there's nothing to do except decrementing the counter.
	 */
	if (--bgp->condition_filter_count != 0) {
		bgp_cond_adv_debug("%s: condition_filter_count %d", __func__,
				   bgp->condition_filter_count);

		return;
	}

	/* Last filter removed. So cancel conditional routes polling thread. */
	event_cancel(&bgp->t_condition_check);
}

void bgp_conditional_adv_period_set(struct bgp *bgp, uint32_t period)
{
	/* Re-applying the same period must not delay the next scan. */
	if (bgp->condition_check_period == period)
		return;

	bgp->condition_check_period = period;

	/*
	 * The scanner picks up the configured period only when it re-arms
	 * itself, so restart it here or the new period would not apply until
	 * the previously armed interval expires.
	 */
	if (event_is_scheduled(bgp->t_condition_check)) {
		event_cancel(&bgp->t_condition_check);
		event_add_timer(bm->master, bgp_conditional_adv_timer, bgp,
				bgp->condition_check_period, &bgp->t_condition_check);
	}
}

static void peer_advertise_map_filter_update(struct peer *peer, afi_t afi, safi_t safi,
					     const char *amap_name, struct route_map *amap,
					     const char *cmap_name, struct route_map *cmap,
					     bool is_exist_map, bool set)
{
	struct bgp_filter *filter;
	bool filter_exists = false;

	filter = &peer->filter[afi][safi];

	/* advertise-map is already configured. */
	if (filter->advmap.aname) {
		filter_exists = true;
		XFREE(MTYPE_BGP_FILTER_NAME, filter->advmap.aname);
		XFREE(MTYPE_BGP_FILTER_NAME, filter->advmap.cname);
	}

	route_map_counter_decrement(filter->advmap.amap);

	/* Removed advertise-map configuration */
	if (!set) {
		memset(&filter->advmap, 0, sizeof(filter->advmap));

		/* decrement condition_filter_count delete timer if
		 * this is the last advertise-map to be removed.
		 */
		if (filter_exists)
			bgp_conditional_adv_disable(peer, afi, safi);

		/* Process peer route updates. */
		peer_on_policy_change(peer, afi, safi, 1);

		return;
	}

	/* Update filter data with newly configured values. */
	filter->advmap.aname = XSTRDUP(MTYPE_BGP_FILTER_NAME, amap_name);
	filter->advmap.cname = XSTRDUP(MTYPE_BGP_FILTER_NAME, cmap_name);
	filter->advmap.amap = amap;
	filter->advmap.cmap = cmap;
	filter->advmap.is_exist_map = is_exist_map;
	route_map_counter_increment(filter->advmap.amap);

	/* Increment condition_filter_count and/or create timer. */
	if (!filter_exists)
		bgp_conditional_adv_enable(peer, afi, safi);

	/* Process peer route updates. */
	peer_on_policy_change(peer, afi, safi, 1);
}

/* Set advertise-map to the peer. */
int peer_advertise_map_set(struct peer *peer, afi_t afi, safi_t safi, const char *advertise_name,
			   struct route_map *advertise_map, const char *condition_name,
			   struct route_map *condition_map, bool is_exist_map)
{
	struct peer *member;
	struct listnode *node, *nnode;

	/* Set configuration on peer. */
	peer_advertise_map_filter_update(peer, afi, safi, advertise_name, advertise_map,
					 condition_name, condition_map, is_exist_map, true);

	/* Check if handling a regular peer & Skip peer-group mechanics. */
	if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		/* Set override-flag and process peer route updates. */
		SET_FLAG(peer->filter_override[afi][safi][RMAP_OUT],
			 PEER_FT_ADVERTISE_MAP);
		return 0;
	}

	/*
	 * Set configuration on all peer-group members, unless they are
	 * explicitly overriding peer-group configuration.
	 */
	for (ALL_LIST_ELEMENTS(peer->group->peer, node, nnode, member)) {
		/* Skip peers with overridden configuration. */
		if (CHECK_FLAG(member->filter_override[afi][safi][RMAP_OUT],
			       PEER_FT_ADVERTISE_MAP))
			continue;

		/* Set configuration on peer-group member. */
		peer_advertise_map_filter_update(member, afi, safi, advertise_name, advertise_map,
						 condition_name, condition_map, is_exist_map, true);
	}

	return 0;
}

/* Unset advertise-map from the peer. */
int peer_advertise_map_unset(struct peer *peer, afi_t afi, safi_t safi, const char *advertise_name,
			     struct route_map *advertise_map, const char *condition_name,
			     struct route_map *condition_map, bool is_exist_map)
{
	struct peer *member;
	struct listnode *node, *nnode;

	/* advertise-map is not configured */
	if (!peer->filter[afi][safi].advmap.aname)
		return 0;

	/* Unset override-flag unconditionally. */
	UNSET_FLAG(peer->filter_override[afi][safi][RMAP_OUT],
		   PEER_FT_ADVERTISE_MAP);

	/* Inherit configuration from peer-group if peer is member. */
	if (peer_group_active(peer)) {
		PEER_STR_ATTR_INHERIT(peer, peer->group,
				      filter[afi][safi].advmap.aname,
				      MTYPE_BGP_FILTER_NAME);
		PEER_ATTR_INHERIT(peer, peer->group, filter[afi][safi].advmap.amap);
		PEER_STR_ATTR_INHERIT(peer, peer->group, filter[afi][safi].advmap.cname,
				      MTYPE_BGP_FILTER_NAME);
		PEER_ATTR_INHERIT(peer, peer->group, filter[afi][safi].advmap.cmap);
		PEER_ATTR_INHERIT(peer, peer->group, filter[afi][safi].advmap.is_exist_map);
		peer_on_policy_change(peer, afi, safi, 1);
	} else
		peer_advertise_map_filter_update(peer, afi, safi, advertise_name, advertise_map,
						 condition_name, condition_map, is_exist_map,
						 false);

	/* Check if handling a regular peer and skip peer-group mechanics. */
	if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		/* Process peer route updates. */
		bgp_cond_adv_debug("%s: Send normal update to %s for %s",
				   __func__, peer->host,
				   get_afi_safi_str(afi, safi, false));

		return 0;
	}

	/*
	 * Remove configuration on all peer-group members, unless they are
	 * explicitly overriding peer-group configuration.
	 */
	for (ALL_LIST_ELEMENTS(peer->group->peer, node, nnode, member)) {
		/* Skip peers with overridden configuration. */
		if (CHECK_FLAG(member->filter_override[afi][safi][RMAP_OUT],
			       PEER_FT_ADVERTISE_MAP))
			continue;
		/* Remove configuration on peer-group member. */
		peer_advertise_map_filter_update(member, afi, safi, advertise_name, advertise_map,
						 condition_name, condition_map, is_exist_map,
						 false);

		/* Process peer route updates. */
		bgp_cond_adv_debug("%s: Send normal update to %s for %s ",
				   __func__, member->host,
				   get_afi_safi_str(afi, safi, false));
	}

	return 0;
}
