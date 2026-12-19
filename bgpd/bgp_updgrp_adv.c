// SPDX-License-Identifier: GPL-2.0-or-later
/**
 * bgp_updgrp_adv.c: BGP update group advertisement and adjacency
 *                   maintenance
 *
 *
 * @copyright Copyright (C) 2014 Cumulus Networks, Inc.
 *
 * @author Avneesh Sachdev <avneesh@sproute.net>
 * @author Rajesh Varadarajan <rajesh@sproute.net>
 * @author Pradosh Mohapatra <pradosh@sproute.net>
 */

#include <zebra.h>

#include "command.h"
#include "memory.h"
#include "prefix.h"
#include "hash.h"
#include "frrevent.h"
#include "queue.h"
#include "routemap.h"
#include "filter.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_nhc.h"
#include "bgpd/bgp_trace.h"


/********************
 * PRIVATE FUNCTIONS
 ********************/
static int bgp_adj_out_compare(const struct bgp_adj_out *o1,
			       const struct bgp_adj_out *o2)
{
	if (o1->subgroup < o2->subgroup)
		return -1;

	if (o1->subgroup > o2->subgroup)
		return 1;

	if (o1->addpath_tx_id < o2->addpath_tx_id)
		return -1;

	if (o1->addpath_tx_id > o2->addpath_tx_id)
		return 1;

	return 0;
}
RB_GENERATE(bgp_adj_out_rb, bgp_adj_out, adj_entry, bgp_adj_out_compare);

static inline struct bgp_adj_out *adj_lookup(struct bgp_dest *dest,
					     struct update_subgroup *subgrp,
					     uint32_t addpath_tx_id)
{
	struct bgp_adj_out lookup;

	if (!dest || !subgrp)
		return NULL;

	/* update-groups that do not support addpath will pass 0 for
	 * addpath_tx_id. */
	lookup.subgroup = subgrp;
	lookup.addpath_tx_id = addpath_tx_id;

	return RB_FIND(bgp_adj_out_rb, &dest->adj_out, &lookup);
}

static void adj_free(struct bgp_adj_out *adj)
{
	bgp_labels_unintern(&adj->labels);

	TAILQ_REMOVE(&(adj->subgroup->adjq), adj, subgrp_adj_train);
	SUBGRP_DECR_STAT(adj->subgroup, adj_count);

	RB_REMOVE(bgp_adj_out_rb, &adj->dest->adj_out, adj);
	bgp_dest_unlock_node(adj->dest);

	XFREE(MTYPE_BGP_ADJ_OUT, adj);
}

static void
subgrp_announce_addpath_best_selected(struct bgp_dest *dest,
				      struct update_subgroup *subgrp)
{
	afi_t afi = SUBGRP_AFI(subgrp);
	safi_t safi = SUBGRP_SAFI(subgrp);
	struct peer *peer = SUBGRP_PEER(subgrp);
	struct bgp_path_info *pi = NULL;
	struct bgp_path_info *best = NULL;
	uint16_t paths_count = 0;
	uint16_t paths_limit = peer->addpath_paths_limit[afi][safi].receive;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED)) {
			best = pi;
			break;
		}
	}

	if (best && subgroup_process_announce_selected(subgrp, best, dest, afi, safi,
						       bgp_addpath_id_for_peer(peer, afi, safi,
									       &best->tx_addpath)))
		paths_count++;

	if (peer->addpath_type[afi][safi] == BGP_ADDPATH_BEST_SELECTED) {
		enum bgp_path_selection_reason reason;
		char pfx_buf[PREFIX2STR_BUFFER] = {};
		int paths_eq = 0;
		struct list *list = list_new();
		uint16_t selected_limit = peer->addpath_best_selected[afi][safi];
		uint16_t selected_count = 0;
		uint16_t remaining = paths_limit ? paths_limit - paths_count : selected_limit;

		/* Pick N next best paths excluding the bestpath */
		while (listcount(list) < selected_limit && selected_count < remaining) {
			struct bgp_path_info *exist = NULL;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				if (pi == best || listnode_lookup(list, pi))
					continue;

				if (bgp_path_info_cmp(peer->bgp, pi, exist, &paths_eq, NULL, 0,
						      pfx_buf, afi, safi, &reason))
					exist = pi;
			}

			if (!exist)
				break;

			listnode_add(list, exist);

			if (subgroup_process_announce_selected(
				    subgrp, exist, dest, afi, safi,
				    bgp_addpath_id_for_peer(peer, afi, safi, &exist->tx_addpath)))
				selected_count++;
		}

		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (pi == best || listnode_lookup(list, pi))
				continue;

			subgroup_process_announce_selected(subgrp, NULL, dest, afi, safi,
							   bgp_addpath_id_for_peer(peer, afi, safi,
										   &pi->tx_addpath));
		}

		list_delete(&list);
		return;
	}

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		uint32_t id = bgp_addpath_id_for_peer(peer, afi, safi,
						      &pi->tx_addpath);

		if (pi == best)
			continue;

		/* No Paths-Limit involved */
		if (!paths_limit) {
			subgroup_process_announce_selected(subgrp, pi, dest, afi, safi, id);
			continue;
		}

		if (paths_count < paths_limit) {
			if (subgroup_process_announce_selected(subgrp, pi, dest, afi, safi, id))
				paths_count++;
		} else {
			subgroup_process_announce_selected(subgrp, NULL, dest, afi, safi, id);
		}
	}
}

static void subgrp_withdraw_stale_addpath(struct updwalk_context *ctx,
					  struct update_subgroup *subgrp)
{
	struct bgp_adj_out *adj, *adj_next;
	struct bgp_adj_out lookup = { .subgroup = subgrp };
	uint32_t id;
	struct bgp_path_info *pi;
	afi_t afi = SUBGRP_AFI(subgrp);
	safi_t safi = SUBGRP_SAFI(subgrp);
	struct peer *peer = SUBGRP_PEER(subgrp);

	/* Look through all of the paths we have advertised for this rn and send
	 * a withdraw for the ones that are no longer present.
	 * adj_out is sorted by subgroup first, so jump to this subgroup's entries.
	 */
	for (adj = RB_NFIND(bgp_adj_out_rb, &ctx->dest->adj_out, &lookup);
	     adj && adj->subgroup == subgrp; adj = adj_next) {
		adj_next = RB_NEXT(bgp_adj_out_rb, adj);

		for (pi = bgp_dest_get_bgp_path_info(ctx->dest); pi;
		     pi = pi->next) {
			id = bgp_addpath_id_for_peer(peer, afi, safi,
						     &pi->tx_addpath);

			if (id == adj->addpath_tx_id) {
				break;
			}
		}

		if (!pi) {
			subgroup_process_announce_selected(subgrp, NULL,
							   ctx->dest, afi, safi,
							   adj->addpath_tx_id);
		}
	}
}

/* Withdraw every Adj-RIB-Out entry this subgroup holds for dest */
static void subgrp_withdraw_adj_out(struct bgp_dest *dest, struct update_subgroup *subgrp,
				    afi_t afi, safi_t safi)
{
	struct bgp_adj_out *adj, *adj_next;
	struct bgp_adj_out lookup = { .subgroup = subgrp };

	/* adj_out is sorted by subgroup first */
	for (adj = RB_NFIND(bgp_adj_out_rb, &dest->adj_out, &lookup);
	     adj && adj->subgroup == subgrp; adj = adj_next) {
		adj_next = RB_NEXT(bgp_adj_out_rb, adj);
		subgroup_process_announce_selected(subgrp, NULL, dest, afi, safi,
						   adj->addpath_tx_id);
	}
}

static int group_announce_route_walkcb(struct update_group *updgrp, void *arg)
{
	struct updwalk_context *ctx = arg;
	struct update_subgroup *subgrp;
	afi_t afi;
	safi_t safi;
	struct peer *peer;
	bool addpath_capable;

	afi = UPDGRP_AFI(updgrp);
	safi = UPDGRP_SAFI(updgrp);
	peer = UPDGRP_PEER(updgrp);
	addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);

	if (BGP_DEBUG(update, UPDATE_OUT)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(ctx->dest);

		zlog_debug("%s: afi=%s, safi=%s, p=(%s:%u:%u)%pBD", __func__, afi2str(afi),
			   safi2str(safi), dv.name, dv.id, dv.table_id, ctx->dest);
	}

	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
		/* An update-group that uses addpath */
		if (addpath_capable) {
			/* Send withdrawals without waiting for coalesting timer
			 * to expire.
			 */
			if (event_is_scheduled(subgrp->t_coalesce)) {
				subgrp_withdraw_stale_addpath(ctx, subgrp);

				goto done;
			}

			subgrp_withdraw_stale_addpath(ctx, subgrp);
			subgrp_announce_addpath_best_selected(ctx->dest, subgrp);
		} else {
			/* Send withdrawals without waiting for coalesting timer
			 * to expire.
			 */
			if (event_is_scheduled(subgrp->t_coalesce)) {
				if (!ctx->pi || CHECK_FLAG(ctx->pi->flags, BGP_PATH_UNUSEABLE))
					subgrp_withdraw_adj_out(ctx->dest, subgrp, afi, safi);

				goto done;
			}

			if (ctx->pi) {
				subgroup_process_announce_selected(
					subgrp, ctx->pi, ctx->dest, afi, safi,
					bgp_addpath_id_for_peer(peer, afi, safi,
								&ctx->pi->tx_addpath));
			} else {
				subgrp_withdraw_adj_out(ctx->dest, subgrp, afi, safi);

				/*
				 * A subgroup that has already withdrawn the prefix
				 * has nothing to send, but has still handled this
				 * change. Without the version, it cannot merge with
				 * the subgroups that did send the withdraw.
				 */
				subgrp->version = MAX(subgrp->version, ctx->dest->version);
			}
		}

done:
		/* Notify BGP Conditional advertisement */
		bgp_notify_conditional_adv_scanner(subgrp);
	}

	return UPDWALK_CONTINUE;
}

static void subgrp_show_adjq_vty(struct update_subgroup *subgrp,
				 struct vty *vty, uint8_t flags)
{
	struct bgp_table *table;
	struct bgp_adj_out *adj;
	unsigned long output_count;
	struct bgp_dest *dest;
	int header1 = 1;
	struct bgp *bgp;
	int header2 = 1;

	bgp = SUBGRP_INST(subgrp);
	if (!bgp)
		return;

	table = bgp->rib[SUBGRP_AFI(subgrp)][SUBGRP_SAFI(subgrp)];

	output_count = 0;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		const struct prefix *dest_p = bgp_dest_get_prefix(dest);

		RB_FOREACH (adj, bgp_adj_out_rb, &dest->adj_out) {
			if (adj->subgroup != subgrp)
				continue;

			if (header1) {
				vty_out(vty,
					"BGP table version is %" PRIu64
					", local router ID is %pI4\n",
					table->version, &bgp->router_id);
				vty_out(vty, BGP_SHOW_SCODE_HEADER);
				vty_out(vty, BGP_SHOW_OCODE_HEADER);
				header1 = 0;
			}
			if (header2) {
				vty_out(vty, BGP_SHOW_HEADER);
				header2 = 0;
			}
			if ((flags & UPDWALK_FLAGS_ADVQUEUE) && adj->adv &&
			    adj->adv->baa) {
				route_vty_out_tmp(vty, bgp, dest, dest_p,
						  adj->adv->baa->attr,
						  SUBGRP_SAFI(subgrp), 0, NULL,
						  false);
				output_count++;
			}
			if ((flags & UPDWALK_FLAGS_ADVERTISED) && adj->attr) {
				route_vty_out_tmp(vty, bgp, dest, dest_p,
						  adj->attr, SUBGRP_SAFI(subgrp),
						  0, NULL, false);
				output_count++;
			}
		}
	}
	if (output_count != 0)
		vty_out(vty, "\nTotal number of prefixes %ld\n", output_count);
}

static int updgrp_show_adj_walkcb(struct update_group *updgrp, void *arg)
{
	struct updwalk_context *ctx = arg;
	struct update_subgroup *subgrp;
	struct vty *vty;

	vty = ctx->vty;
	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
		if (ctx->subgrp_id && (ctx->subgrp_id != subgrp->id))
			continue;
		vty_out(vty, "update group %" PRIu64 ", subgroup %" PRIu64 "\n",
			updgrp->id, subgrp->id);
		subgrp_show_adjq_vty(subgrp, vty, ctx->flags);
	}
	return UPDWALK_CONTINUE;
}

static void updgrp_show_adj(struct bgp *bgp, afi_t afi, safi_t safi,
			    struct vty *vty, uint64_t id, uint8_t flags)
{
	struct updwalk_context ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.vty = vty;
	ctx.subgrp_id = id;
	ctx.flags = flags;

	update_group_af_walk(bgp, afi, safi, updgrp_show_adj_walkcb, &ctx);
}

static void subgroup_coalesce_timer(struct event *event)
{
	struct update_subgroup *subgrp;
	struct bgp *bgp;
	safi_t safi;

	subgrp = EVENT_ARG(event);
	if (bgp_debug_update(NULL, NULL, subgrp->update_group, 0))
		zlog_debug("u%" PRIu64 ":s%" PRIu64" announcing routes upon coalesce timer expiry(%u ms)",
			   (SUBGRP_UPDGRP(subgrp))->id, subgrp->id,
			   subgrp->v_coalesce);

	frrtrace(3, frr_bgp, upd_announce_route_on_coalesce_timer_expiry,
		 (SUBGRP_UPDGRP(subgrp))->id, subgrp->id, subgrp->v_coalesce);

	subgrp->v_coalesce = 0;
	bgp = SUBGRP_INST(subgrp);
	subgroup_announce_route(subgrp);
	safi = SUBGRP_SAFI(subgrp);

	/* While the announce_route() may kick off the route advertisement timer
	 * for
	 * the members of the subgroup, we'd like to send the initial updates
	 * much
	 * faster (i.e., without enforcing MRAI). Also, if there were no routes
	 * to
	 * announce, this is the method currently employed to trigger the EOR.
	 */
	if (!bgp_update_delay_active(SUBGRP_INST(subgrp)) &&
	    !(bgp_fibupd_safi(safi) && BGP_SUPPRESS_FIB_ENABLED(bgp))) {

		struct peer_af *paf;
		struct peer *peer;

		SUBGRP_FOREACH_PEER (subgrp, paf) {
			peer = PAF_PEER(paf);
			struct peer_connection *connection = peer->connection;

			event_cancel(&connection->t_routeadv);
			BGP_TIMER_ON(connection->t_routeadv, bgp_routeadv_timer,
				     0);
		}
	}
}

static int update_group_announce_walkcb(struct update_group *updgrp, void *arg)
{
	struct update_subgroup *subgrp;

	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp)
		subgroup_announce_all(subgrp);

	return UPDWALK_CONTINUE;
}

static int update_group_announce_rrc_walkcb(struct update_group *updgrp,
					    void *arg)
{
	struct update_subgroup *subgrp;
	afi_t afi;
	safi_t safi;
	struct peer *peer;

	afi = UPDGRP_AFI(updgrp);
	safi = UPDGRP_SAFI(updgrp);
	peer = UPDGRP_PEER(updgrp);

	/* Only announce if this is a group of route-reflector-clients */
	if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_REFLECTOR_CLIENT)) {
		UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
			subgroup_announce_all(subgrp);
		}
	}

	return UPDWALK_CONTINUE;
}

/********************
 * PUBLIC FUNCTIONS
 ********************/

/**
 * Allocate an adj-out object. Do proper initialization of its fields,
 * primarily its association with the subgroup and the prefix.
 */
struct bgp_adj_out *bgp_adj_out_alloc(struct update_subgroup *subgrp,
				      struct bgp_dest *dest,
				      uint32_t addpath_tx_id)
{
	struct bgp_adj_out *adj;

	adj = XCALLOC(MTYPE_BGP_ADJ_OUT, sizeof(struct bgp_adj_out));
	adj->subgroup = subgrp;
	adj->addpath_tx_id = addpath_tx_id;

	RB_INSERT(bgp_adj_out_rb, &dest->adj_out, adj);
	bgp_dest_lock_node(dest);
	adj->dest = dest;

	TAILQ_INSERT_TAIL(&(subgrp->adjq), adj, subgrp_adj_train);
	SUBGRP_INCR_STAT(subgrp, adj_count);
	return adj;
}


struct bgp_advertise *
bgp_advertise_clean_subgroup(struct update_subgroup *subgrp,
			     struct bgp_adj_out *adj)
{
	struct bgp_advertise *adv;
	struct bgp_advertise_attr *baa;
	struct bgp_advertise *next;
	struct bgp_adv_fifo_head *fhead;

	adv = adj->adv;
	baa = adv->baa;
	next = NULL;

	if (baa) {
		fhead = &subgrp->sync->update;

		/* Unlink myself from advertise attribute FIFO.  */
		bgp_advertise_delete(baa, adv);

		/* Fetch next advertise candidate. */
		next = bgp_advertise_attr_fifo_first(&baa->fifo);

		/* Unintern BGP advertise attribute.  */
		bgp_advertise_attr_unintern(subgrp->hash, baa);
	} else
		fhead = &subgrp->sync->withdraw;


	/* Unlink myself from advertisement FIFO.  */
	bgp_adv_fifo_del(fhead, adv);

	/* Free memory.  */
	bgp_advertise_free(adj->adv);
	adj->adv = NULL;

	return next;
}

bool bgp_adj_out_set_subgroup(struct bgp_dest *dest,
			      struct update_subgroup *subgrp, struct attr *attr,
			      struct bgp_path_info *path)
{
	struct bgp_adj_out *adj;
	struct bgp_advertise *adv;
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	struct peer *adv_peer;
	struct peer_af *paf;
	struct bgp *bgp;
	struct attr *attr_new;
	bool debug;
	bool refresh_pending = false;
	struct bgp_debug_vrf dv = {
		.name = "Unknown",
		.id = VRF_UNKNOWN,
		.table_id = 0,
	};

	peer = SUBGRP_PEER(subgrp);
	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);
	bgp = SUBGRP_INST(subgrp);

	if (DISABLE_BGP_ANNOUNCE)
		return false;

	debug = BGP_DEBUG(update, UPDATE_OUT);
	if (debug)
		dv = bgp_dest_debug_vrf(dest);

	/* Look for adjacency information. */
	adj = adj_lookup(
		dest, subgrp,
		bgp_addpath_id_for_peer(peer, afi, safi, &path->tx_addpath));

	if (adj) {
		if (CHECK_FLAG(subgrp->sflags, SUBGRP_STATUS_TABLE_REPARSING) ||
		    (adj->adv && !adj->adv->baa))
			subgrp->pscount++;
	} else {
		adj = bgp_adj_out_alloc(
			subgrp, dest,
			bgp_addpath_id_for_peer(peer, afi, safi,
						&path->tx_addpath));
		if (!adj)
			return false;

		subgrp->pscount++;
	}

	/* Check if we are sending the same route. This is needed to
	 * avoid duplicate UPDATES. For instance, filtering communities
	 * at egress, neighbors will see duplicate UPDATES despite
	 * the route wasn't changed actually.
	 * Do not suppress BGP UPDATES for route-refresh.
	 *
	 * It's a duplicate UPDATE if the new attribute is the same as
	 * the one that was sent out, or the one that has been queued.
	 */
	attr_new = bgp_attr_intern(attr);

	/* The refresh walk clears FORCE_UPDATES before its replies are packed.
	 * Until EoRR, the last packed attributes may still predate BoRR. Replace
	 * a queued withdraw or different update even when returning to those
	 * attributes. Refresh state belongs to live peers, not the group config.
	 */
	if (adj->adv && attr_new == adj->attr &&
	    (!adj->adv->baa || attr_new != adj->adv->baa->attr)) {
		SUBGRP_FOREACH_PEER (subgrp, paf) {
			if (CHECK_FLAG(PAF_PEER(paf)->af_sflags[afi][safi], PEER_STATUS_BORR_SEND)) {
				refresh_pending = true;
				break;
			}
		}
	}

	if (CHECK_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES) &&
	    !CHECK_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES) && !refresh_pending &&
	    ((attr_new == adj->attr) ||
	     (adj->adv && adj->adv->baa && (attr_new == adj->adv->baa->attr))) &&
	    bgp_labels_cmp(path->extra ? path->extra->labels : NULL, adj->labels)) {
		if (debug) {
			char attr_str[BUFSIZ] = {0};

			bgp_dump_attr(attr_new, attr_str, sizeof(attr_str));

			zlog_debug("%s suppress UPDATE (%s:%u:%u)%pBD w/ attr: %s, afi=%s, safi=%s",
				   peer->host, dv.name, dv.id, dv.table_id, dest, attr_str,
				   afi2str(afi), safi2str(safi));
		}

		/*
		 * Cancel queued state that differs from the update already sent.
		 * Keep a matching queued advertisement: a forced route-refresh
		 * reply must still be sent even when normal processing sees a
		 * duplicate before that reply leaves the queue.
		 */
		if (adj->adv && attr_new == adj->attr &&
		    (!adj->adv->baa || attr_new != adj->adv->baa->attr)) {
			if (debug) {
				zlog_debug("%s delete queued UPDATE (%s:%u:%u)%pBD, afi=%s, safi=%s",
					   peer->host, dv.name, dv.id, dv.table_id, dest,
					   afi2str(afi), safi2str(safi));
			}

			bgp_advertise_clean_subgroup(subgrp, adj);
		}

		bgp_attr_unintern(&attr_new);

		/*
		 * If BGP is skipping sending this value to it's peers
		 * the version number should be updated just like it
		 * would if it sent the data.  Why?  Because update
		 * groups will not be coalesced until such time that
		 * the version numbers are the same.
		 *
		 * Imagine a scenario with say 2 peers and they come
		 * up and are placed in the same update group.  Then
		 * a new peer comes up a bit later.  Then a prefix is
		 * flapped that we decide for the first 2 peers are
		 * mapped to and we decide not to send the data to
		 * it.  Then unless more network changes happen we
		 * will never be able to coalesce the 3rd peer down
		 */
		subgrp->version = MAX(subgrp->version, dest->version);
		return false;
	}

	if (adj->adv)
		bgp_advertise_clean_subgroup(subgrp, adj);
	adj->adv = bgp_advertise_new();

	adv = adj->adv;
	assert(adv->pathi == NULL);
	/* bgp_path_info adj_out reference */
	adv->pathi = bgp_path_info_lock(path);

	adv->baa = bgp_advertise_attr_intern(subgrp->hash, attr_new);
	adv->adj = adj;
	if (path->extra)
		adj->labels = bgp_labels_intern(path->extra->labels);
	else
		adj->labels = NULL;

	/* Add new advertisement to advertisement attribute list. */
	bgp_advertise_add(adv->baa, adv);

	if (debug) {
		zlog_debug("%s queue UPDATE (%s:%u:%u)%pBD, afi=%s, safi=%s", peer->host, dv.name,
			   dv.id, dv.table_id, dest, afi2str(afi), safi2str(safi));
	}

	/*
	 * If the update adv list is empty, trigger the member peers'
	 * mrai timers so the socket writes can happen.
	 */
	if (!bgp_adv_fifo_count(&subgrp->sync->update)) {
		SUBGRP_FOREACH_PEER (subgrp, paf) {
			/* If there are no routes in the withdraw list, set
			 * the flag PEER_STATUS_ADV_DELAY which will allow
			 * more routes to be sent in the update message
			 */
			if (bgp_fibupd_safi(safi) &&
			    BGP_SUPPRESS_FIB_ENABLED(bgp)) {
				adv_peer = PAF_PEER(paf);
				if (!bgp_adv_fifo_count(
						&subgrp->sync->withdraw))
					SET_FLAG(adv_peer->thread_flags,
						 PEER_THREAD_SUBGRP_ADV_DELAY);
				else
					UNSET_FLAG(adv_peer->thread_flags,
						PEER_THREAD_SUBGRP_ADV_DELAY);
			}
			bgp_adjust_routeadv(PAF_PEER(paf));
		}
	}

	bgp_adv_fifo_add_tail(&subgrp->sync->update, adv);

	subgrp->version = MAX(subgrp->version, dest->version);

	return true;
}

void bgp_adj_out_unset_subgroup(struct bgp_dest *dest, struct update_subgroup *subgrp,
				uint32_t addpath_tx_id)
{
	struct bgp_adj_out *adj;
	struct bgp_advertise *adv;
	afi_t afi;
	safi_t safi;
	struct peer *peer;
	struct peer_af *paf;

	if (DISABLE_BGP_ANNOUNCE)
		return;

	/* Lookup existing adjacency */
	adj = adj_lookup(dest, subgrp, addpath_tx_id);
	if (adj != NULL) {
		/* A pending WITHDRAW (adj->adv with baa == NULL) means pscount
		 * was already decremented when that WITHDRAW was first queued.
		 * Replacing it with another WITHDRAW is a no-op for pscount.
		 */
		bool was_pending_withdraw = adj->adv && !adj->adv->baa;

		/* Clean up previous advertisement.  */
		if (adj->adv)
			bgp_advertise_clean_subgroup(subgrp, adj);

		/* If default originate is enabled and the route is default
		 * route, do not send withdraw. This will prevent deletion of
		 * the default route at the peer.
		 */
		if (subgrp->default_originate_attr && is_default_prefix(bgp_dest_get_prefix(dest)))
			return;

		if (adj->attr) {
			/* We need advertisement structure.  */
			adj->adv = bgp_advertise_new();
			adv = adj->adv;
			adv->adj = adj;

			/*
			 * If the update withdraw list is empty, trigger the MRAI
			 * timer for socket writes.
			 */
			if (!bgp_adv_fifo_count(&subgrp->sync->withdraw)) {
				SUBGRP_FOREACH_PEER(subgrp, paf)
					bgp_adjust_routeadv(PAF_PEER(paf));
			}

			/* Add to synchronization entry for withdraw
			 * announcement.  */
			bgp_adv_fifo_add_tail(&subgrp->sync->withdraw, adv);

			if (BGP_DEBUG(update, UPDATE_OUT)) {
				struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

				peer = SUBGRP_PEER(subgrp);
				afi = SUBGRP_AFI(subgrp);
				safi = SUBGRP_SAFI(subgrp);

				zlog_debug("%s queue UPDATE (withdraw) (%s:%u:%u)%pBD, afi=%s, safi=%s",
					   peer->host, dv.name, dv.id, dv.table_id, dest,
					   afi2str(afi), safi2str(safi));
			}
		} else {
			/* Free allocated information.  */
			adj_free(adj);
		}
		if (!was_pending_withdraw &&
		    !CHECK_FLAG(subgrp->sflags, SUBGRP_STATUS_TABLE_REPARSING))
			subgrp->pscount--;
	}

	subgrp->version = MAX(subgrp->version, dest->version);
}

void bgp_adj_out_remove_subgroup(struct bgp_dest *dest, struct bgp_adj_out *adj,
				 struct update_subgroup *subgrp)
{
	if (adj->attr)
		bgp_attr_unintern(&adj->attr);

	if (adj->adv)
		bgp_advertise_clean_subgroup(subgrp, adj);

	adj_free(adj);
}

/*
 * Go through all the routes and clean up the adj/adv structures corresponding
 * to the subgroup.
 */
void subgroup_clear_table(struct update_subgroup *subgrp)
{
	struct bgp_adj_out *aout, *taout;

	SUBGRP_FOREACH_ADJ_SAFE (subgrp, aout, taout)
		bgp_adj_out_remove_subgroup(aout->dest, aout, subgrp);
}

/*
 * subgroup_announce_table
 */
void subgroup_announce_table(struct update_subgroup *subgrp,
			     struct bgp_table *table)
{
	struct bgp_dest *dest;
	struct bgp_path_info *ri;
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	safi_t safi_rib;
	bool addpath_capable;
	bool announced;

	peer = SUBGRP_PEER(subgrp);
	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);
	addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);

	if (safi == SAFI_LABELED_UNICAST)
		safi_rib = SAFI_UNICAST;
	else
		safi_rib = safi;

	if (!table)
		table = peer->bgp->rib[afi][safi_rib];

	if (safi != SAFI_MPLS_VPN && safi != SAFI_ENCAP && safi != SAFI_EVPN
	    && CHECK_FLAG(peer->af_flags[afi][safi],
			  PEER_FLAG_DEFAULT_ORIGINATE))
		subgroup_default_originate(subgrp);

	subgrp->pscount = 0;
	SET_FLAG(subgrp->sflags, SUBGRP_STATUS_TABLE_REPARSING);

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		if (addpath_capable) {
			struct updwalk_context ctx = { .dest = dest };

			subgrp_withdraw_stale_addpath(&ctx, subgrp);
			subgrp_announce_addpath_best_selected(dest, subgrp);
			continue;
		}

		announced = false;

		for (ri = bgp_dest_get_bgp_path_info(dest); ri; ri = ri->next) {

			if (!bgp_check_selected(ri, peer, addpath_capable, afi,
						safi_rib))
				continue;

			/* If default originate is enabled for
			 * the peer, do not send explicit
			 * withdraw. This will prevent deletion
			 * of default route advertised through
			 * default originate
			 */
			if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_DEFAULT_ORIGINATE) &&
			    is_default_prefix(bgp_dest_get_prefix(dest))) {
				announced = true;
				break;
			}

			if (CHECK_FLAG(ri->flags, BGP_PATH_SELECTED)) {
				subgroup_process_announce_selected(
					subgrp, ri, dest, afi, safi_rib,
					bgp_addpath_id_for_peer(
						peer, afi, safi_rib,
						&ri->tx_addpath));
				announced = true;
			}
		}

		/*
		 * No selected path: withdraw any Adj-RIB-Out entry this
		 * subgroup still holds, e.g. a withdrawal left queued on the
		 * parent subgroup by update_subgroup_copy_adj_out().
		 */
		if (!announced)
			subgrp_withdraw_adj_out(dest, subgrp, afi, safi_rib);
	}
	UNSET_FLAG(subgrp->sflags, SUBGRP_STATUS_TABLE_REPARSING);

	/*
	 * We walked through the whole table -- make sure our version number
	 * is consistent with the one on the table. This should allow
	 * subgroups to merge sooner if a peer comes up when the route node
	 * with the largest version is no longer in the table. This also
	 * covers the pathological case where all routes in the table have
	 * now been deleted.
	 */
	subgrp->version = MAX(subgrp->version, table->version);

	/*
	 * Start a task to merge the subgroup if necessary.
	 */
	update_subgroup_trigger_merge_check(subgrp, 0);
}

/*
 * subgroup_announce_route
 *
 * Refresh all routes out to a subgroup.
 */
void subgroup_announce_route(struct update_subgroup *subgrp)
{
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct peer *onlypeer;
	bool force_update;

	if (update_subgroup_needs_refresh(subgrp)) {
		update_subgroup_set_needs_refresh(subgrp, 0);
	}

	/*
	 * First update is deferred until ORF or ROUTE-REFRESH is received
	 */
	onlypeer = ((SUBGRP_PCOUNT(subgrp) == 1) ? (SUBGRP_PFIRST(subgrp))->peer
						 : NULL);
	if (onlypeer && CHECK_FLAG(onlypeer->af_sflags[SUBGRP_AFI(subgrp)]
						      [SUBGRP_SAFI(subgrp)],
				   PEER_STATUS_ORF_WAIT_REFRESH))
		return;

	force_update = !!CHECK_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES);

	if (SUBGRP_SAFI(subgrp) != SAFI_MPLS_VPN
	    && SUBGRP_SAFI(subgrp) != SAFI_ENCAP
	    && SUBGRP_SAFI(subgrp) != SAFI_EVPN)
		subgroup_announce_table(subgrp, NULL);
	else {
		struct bgp_table *rib = update_subgroup_rib(subgrp);

		if (!rib) {
			if (force_update)
				UNSET_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES);
			return;
		}

		for (dest = bgp_table_top(rib); dest; dest = bgp_route_next(dest)) {
			table = bgp_dest_get_bgp_table_info(dest);
			if (!table)
				continue;
			subgroup_announce_table(subgrp, table);
		}
	}

	if (force_update)
		UNSET_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES);
}

/* Count the matching rules (and calls) in a route-map */
static int route_map_match_rules(struct route_map *rmap)
{
	int count = 0;
	struct route_map_rule *rule;
	struct route_map_index *index;

	for (index = rmap->head; index; index = index->next) {
		/* Count match clauses */
		for (rule = index->match_list.head; rule; rule = rule->next)
			count++;
		/* A "call" to another map may have conditions */
		if (index->nextrm)
			count++;
	}

	return count;
}

/* Perform the "set" operations in a route-map without "match" config */
static route_map_result_t bgp_route_map_setting_only(struct bgp *bgp, struct route_map *rmap,
						     uint8_t rmap_type, const struct prefix *p,
						     struct attr *attr)
{
	struct bgp_path_info rmap_path = { 0 };
	route_map_result_t ret;

	rmap_path.attr = attr;
	rmap_path.peer = bgp->peer_self;

	SET_FLAG(bgp->peer_self->rmap_type, rmap_type);
	ret = route_map_apply(rmap, p, &rmap_path);
	bgp->peer_self->rmap_type = 0;

	return ret;
}

/*
 * Apply the full route-map to every path at prefix p in the BGP table.
 * For each path that the route-map permits, record the matching sequence
 * number (new_pref) returned by route_map_apply_ext().  If new_pref is
 * lower than the caller's current best_pref, update best_pref and write
 * the resulting attributes into new_attr.
 *
 * orig_attr is the original clean default attributes (from bgp_attr_default_set)
 * and is used as the base for bgp_attr_dup_into() for every candidate.
 * new_attr is write-only output for the winner and must NOT be used as a base,
 * since it may already hold a previous winner's unshared community allocation.
 *
 * All paths are examined (no early exit) so that the path with the
 * globally lowest-numbered matching sequence is selected.  Attributes
 * from that sequence govern the synthesized default route.
 *
 * Returns RMAP_PERMITMATCH if any path at p was permitted by the
 * route-map with a sequence number better than best_pref; otherwise
 * RMAP_DENYMATCH.
 */
static route_map_result_t
bgp_route_map_match_one_prefix(struct route_map *rmap, struct bgp_table *table,
			       const struct prefix *p, const struct attr *orig_attr,
			       struct attr *new_attr, uint8_t rmap_type, int *best_pref)
{
	struct attr tmp_attr;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp_path_info rmap_path;
	route_map_result_t ret = RMAP_DENYMATCH;
	route_map_result_t path_ret;
	struct bgp *bgp = table->bgp;
	int new_pref;

	dest = bgp_node_lookup(table, p);
	if (!dest)
		return RMAP_DENYMATCH;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		/* Skip paths that are removed, damped, or history. */
		if (CHECK_FLAG(pi->flags, BGP_PATH_UNUSEABLE))
			continue;

		/*
		 * Skip paths without a valid nexthop, except for locally
		 * configured network routes (BGP_ROUTE_STATIC).  When
		 * bgp network import-check is enabled and no kernel route
		 * exists, the path lacks BGP_PATH_VALID but the prefix is
		 * still intended to serve as a default-originate sentinel.
		 */
		if (pi->sub_type != BGP_ROUTE_STATIC && !CHECK_FLAG(pi->flags, BGP_PATH_VALID))
			continue;

		bgp_attr_dup_into(&tmp_attr, orig_attr);
		memset(&rmap_path, 0, sizeof(rmap_path));
		rmap_path.peer = bgp->peer_self;
		rmap_path.attr = &tmp_attr;
		new_pref = 0;

		SET_FLAG(bgp->peer_self->rmap_type, rmap_type);
		path_ret = route_map_apply_ext(rmap, p, pi, &rmap_path, &new_pref);
		bgp->peer_self->rmap_type = 0;

		if (path_ret == RMAP_PERMITMATCH && new_pref < *best_pref) {
			if (ret == RMAP_PERMITMATCH)
				bgp_attr_flush(new_attr);
			*best_pref = new_pref;
			*new_attr = tmp_attr;
			ret = RMAP_PERMITMATCH;
		} else {
			bgp_attr_flush(&tmp_attr);
		}
	}

	bgp_dest_unlock_node(dest);
	return ret;
}

/*
 * Iterate every exact-prefix PERMIT entry in prefix-list rule_str.  For
 * each entry, call bgp_route_map_match_one_prefix() to apply the full
 * route-map to the matching BGP table routes.
 *
 * All entries are examined (no early exit on first match) because a
 * later entry may match the route-map at a lower sequence number, which
 * would supply higher-priority attributes for the default route.
 * best_pref is shared with the caller so that the global minimum is
 * tracked across multiple prefix-list lookups.
 *
 * ge/le entries and DENY entries are skipped; only exact prefixes are
 * considered.
 */
static route_map_result_t
bgp_check_prefix_in_prefix_list(afi_t afi, char *rule_str, struct bgp_table *table,
				struct route_map *rmap, const struct attr *orig_attr,
				struct attr *new_attr, bool do_debug, int *best_pref)
{
	struct attr pentry_winner;
	struct prefix_list *plist;
	struct prefix_list_entry *pentry;
	route_map_result_t ret = RMAP_DENYMATCH;

	plist = prefix_list_lookup(afi, rule_str);
	if (!plist) {
		if (do_debug)
			zlog_debug("%s: No prefix-list found in route-map", __func__);
		return ret;
	}

	for (pentry = plist->head; pentry; pentry = pentry->next) {
		if (pentry->type == PREFIX_DENY)
			continue;

		if ((pentry->ge != 0) || (pentry->le != 0))
			continue;

		int saved_best_pref = *best_pref;

		memset(&pentry_winner, 0, sizeof(pentry_winner));
		if (bgp_route_map_match_one_prefix(rmap, table, &pentry->prefix, orig_attr,
						   &pentry_winner, PEER_RMAP_TYPE_DEFAULT,
						   best_pref) == RMAP_PERMITMATCH) {
			/* Flush previous winner if one exists.  ret tracks winners
			 * found within this call; saved_best_pref != INT_MAX
			 * indicates a winner from a previous call already occupies
			 * *new_attr.
			 */
			if (ret == RMAP_PERMITMATCH || saved_best_pref != INT_MAX)
				bgp_attr_flush(new_attr);
			*new_attr = pentry_winner;
			ret = RMAP_PERMITMATCH;
			if (do_debug)
				zlog_debug("%s: Condition map routes present in BGP table",
					   __func__);
		}
	}

	return ret;
}

/*
 * Walk the entire RIB to find a prefix that matches the route-map.
 * This is the original O(n) algorithm where n is the number of prefixes.
 *
 * On success, returns RMAP_PERMITMATCH and updates *result_attr to point
 * to an interned attribute.  On failure, returns RMAP_DENYMATCH.
 */
static route_map_result_t bgp_default_originate_rib_walk(struct bgp_table *table,
							 struct route_map *rmap,
							 const struct attr *base_attr,
							 struct attr **result_attr)
{
	struct attr tmp_attr;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp_path_info rmap_path = { 0 };
	route_map_result_t ret = RMAP_DENYMATCH;
	route_map_result_t new_ret;
	struct bgp *bgp = table->bgp;
	int pref = INT_MAX;
	int new_pref = 0;

	*result_attr = NULL;
	rmap_path.peer = bgp->peer_self;

	SET_FLAG(bgp->peer_self->rmap_type, PEER_RMAP_TYPE_DEFAULT);

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		if (!bgp_dest_has_bgp_path_info_data(dest))
			continue;

		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			/* Skip paths that are removed, damped, or history. */
			if (CHECK_FLAG(pi->flags, BGP_PATH_UNUSEABLE))
				continue;

			/* See comment in bgp_route_map_match_one_prefix(). */
			if (pi->sub_type != BGP_ROUTE_STATIC &&
			    !CHECK_FLAG(pi->flags, BGP_PATH_VALID))
				continue;

			bgp_attr_dup_into(&tmp_attr, base_attr);
			rmap_path.attr = &tmp_attr;

			new_ret = route_map_apply_ext(rmap, bgp_dest_get_prefix(dest), pi,
						      &rmap_path, &new_pref);

			if (new_ret == RMAP_PERMITMATCH) {
				if (new_pref < pref) {
					pref = new_pref;
					if (*result_attr)
						bgp_attr_unintern(result_attr);
					bgp_attr_clear_reflection(&tmp_attr);
					*result_attr = bgp_attr_intern(&tmp_attr);
				}
				bgp_attr_flush(&tmp_attr);
				ret = new_ret;
			} else {
				bgp_attr_flush(&tmp_attr);
			}
		}
	}

	bgp->peer_self->rmap_type = 0;

	return ret;
}

/*
 * Optimized condition check for default-originate.  Instead of walking
 * the entire RIB, only the prefixes named in prefix-list match clauses
 * are looked up directly in the BGP table.
 *
 * Best-preference selection
 * -------------------------
 * route_map_apply_ext() evaluates the full route-map for each (prefix,
 * path) candidate and returns the sequence number (pref) of the first
 * sequence that matches.  This function tracks the globally lowest pref
 * seen across all candidates (best_pref).  The candidate whose full
 * route-map evaluation yields the lowest pref wins; its set clauses
 * determine the attributes of the synthesized default route.  This
 * selection is equivalent to what bgp_default_originate_rib_walk() would
 * choose if it walked the entire RIB, but restricted to the prefixes
 * named in the route-map's prefix-list match clauses.
 *
 * Example:
 *   route-map DEFAULT-ORIG permit 10
 *     match ip address prefix-list SENTINELS
 *     match community COMM-HIGH        <- matches 10.0.0.1/32 only
 *     set community 10:10
 *   !
 *   route-map DEFAULT-ORIG permit 20
 *     match ip address prefix-list SENTINELS
 *     match community COMM-LOW         <- matches 10.0.0.2/32 only
 *     set community 20:20
 *
 *   ip prefix-list SENTINELS seq 5 permit 10.0.0.1/32
 *   ip prefix-list SENTINELS seq 10 permit 10.0.0.2/32
 *
 * With both routes in the BGP table:
 *   10.0.0.1/32 (COMM-HIGH): route_map_apply_ext returns pref=10 (seq 10)
 *   10.0.0.2/32 (COMM-LOW):  route_map_apply_ext returns pref=20 (seq 20)
 *
 * best_pref starts at INT_MAX.  After evaluating 10.0.0.1/32, best_pref=10
 * and new_attr carries community 10:10.  For 10.0.0.2/32, pref=20 is not
 * less than best_pref=10, so it is skipped.  The default route is
 * advertised with community 10:10.
 *
 * INT_MAX is used as the initial sentinel rather than UINT16_MAX+1 (65536)
 * because route_map_apply_ext() itself returns pref=65536 when on-match
 * next exhausts the last sequence (index becomes NULL at the end of the
 * loop).  Using INT_MAX ensures that first match is always accepted via
 * new_pref < best_pref, without a special-case guard.
 *
 * Algorithm structure
 * -------------------
 * Three nested loops:
 *   1. Iterate every route-map sequence to discover prefix-list match
 *      rules ("ip address prefix-list" / "ipv6 address prefix-list").
 *   2. For each such rule, examine every exact-prefix entry in the list.
 *   3. For each listed prefix, apply the full route-map to every BGP
 *      path at that destination and record the matching sequence number.
 *
 * All sequences are scanned to discover every prefix-list that may
 * contribute candidate prefixes.  route_map_apply_ext() is authoritative
 * for whether a given (prefix, path) pair is ultimately permitted or
 * denied — it correctly handles on-match goto/next clauses that can jump
 * over DENY sequences.  The outer loop must therefore not short-circuit
 * on a catch-all DENY sequence, because an earlier on-match goto may have
 * made a later sequence reachable.
 *
 * Why the outer loop cannot break on the first match
 * --------------------------------------------------
 * Key distinction: a sequence without a prefix-list match rule is skipped
 * by the outer loop for the purpose of SELECTING CANDIDATE PREFIXES, but
 * it is still included in the FULL ROUTE-MAP EVALUATION performed by
 * route_map_apply_ext() for every candidate.  A prefix discovered via a
 * later sequence's prefix-list may therefore achieve a lower pref (by
 * satisfying an earlier non-prefix-list sequence) than any prefix found
 * so far, making early termination incorrect.
 *
 * Example:
 *   route-map DEFAULT-ORIG permit 5
 *     match community COMM-HIGH        <- no prefix-list; skipped by outer loop
 *     set community 5:5
 *   !
 *   route-map DEFAULT-ORIG permit 10
 *     match ip address prefix-list plist-A   <- 10.0.0.1/32 (no COMM-HIGH)
 *     set community 10:10
 *   !
 *   route-map DEFAULT-ORIG permit 20
 *     match ip address prefix-list plist-B   <- 10.0.0.2/32 (has COMM-HIGH)
 *     set community 20:20
 *
 * Outer loop at seq 10: looks up 10.0.0.1/32 via plist-A.
 *   route_map_apply_ext: seq 5 fails (no COMM-HIGH), seq 10 matches -> pref=10.
 *   best_pref=10.
 *
 * If we stopped here, we would miss seq 20 entirely.
 *
 * Outer loop at seq 20: looks up 10.0.0.2/32 via plist-B.
 *   route_map_apply_ext: seq 5 matches (HAS COMM-HIGH) -> pref=5.
 *   pref=5 < best_pref=10 -> update.  community 5:5 is the correct answer.
 *
 * Breaking after the first match (best_pref=10 at seq 10) would have
 * returned the wrong result (10:10 instead of 5:5).
 */
static route_map_result_t bgp_default_originate_condition(struct bgp_table *table,
							  struct route_map *rmap,
							  const struct attr *orig_attr,
							  struct attr *new_attr, bool do_debug)
{
	struct route_map_rule *rule;
	const struct route_map_rule_cmd *cmd;
	route_map_result_t ret = RMAP_DENYMATCH;
	afi_t afi = table->afi;
	int best_pref = INT_MAX; /* sentinel: no match seen yet */

	for (struct route_map_index *index = rmap->head; index; index = index->next) {
		for (rule = index->match_list.head; rule; rule = rule->next) {
			cmd = rule->cmd;
			if (!cmd || !cmd->str)
				continue;

			if (afi == AFI_IP) {
				if (!IS_RULE_IPv4_PREFIX_LIST(cmd->str))
					continue;
			} else if (afi == AFI_IP6) {
				if (!IS_RULE_IPv6_PREFIX_LIST(cmd->str))
					continue;
			} else {
				continue;
			}

			if (bgp_check_prefix_in_prefix_list(afi, rule->rule_str, table, rmap,
							    orig_attr, new_attr, do_debug,
							    &best_pref) == RMAP_PERMITMATCH)
				ret = RMAP_PERMITMATCH;
		}
	}

	if (ret == RMAP_PERMITMATCH) {
		if (do_debug)
			zlog_debug("%s: condition matched, default-originate advertise", __func__);
	} else {
		if (do_debug)
			zlog_debug("%s: Condition map routes not present in BGP table", __func__);
	}

	return ret;
}

/*
 * Clean up adj-out entries for the default prefix (0.0.0.0/0 or ::/0)
 * belonging to the subgroup.  Called when transitioning from
 * "no default-originate" to "default-originate" to clear stale entries
 * before the synthesized default takes over.
 *
 * Table route entries that were previously advertised must be withdrawn
 * BEFORE the synthesized default is processed.  This ensures the peer
 * receives the withdraw first, then the new synthesized default (if any).
 *
 * For Add-Path neighbors, each path has its own addpath_tx_id, so explicit
 * withdraws are required.  For non-Add-Path, the withdraw is still needed
 * because the default-originate condition may not be met.
 *
 * We first flush all pending packets (withdraws and updates), then add the
 * table route withdraws directly to the bpacket queue.  This ensures proper
 * ordering with the subsequent synthesized default UPDATE, regardless of
 * whether the packet queue was full when we flushed.
 */
static void subgroup_default_originate_adj_out_cleanup(struct update_subgroup *subgrp)
{
	struct bgp *bgp;
	struct prefix p;
	struct bgp_dest *dest;
	struct bgp_adj_out *adj, *adj_next;
	afi_t afi;
	safi_t safi_rib;

	afi = SUBGRP_AFI(subgrp);
	bgp = SUBGRP_PEER(subgrp)->bgp;

	if (SUBGRP_SAFI(subgrp) == SAFI_LABELED_UNICAST)
		safi_rib = SAFI_UNICAST;
	else
		safi_rib = SUBGRP_SAFI(subgrp);

	/*
	 * Flush all pending packets (withdraws and updates) to ensure proper
	 * ordering with the table route withdraws and synthesized default
	 * that will be added next.
	 */
	subgroup_withdraw_packet(subgrp);
	subgroup_update_packet(subgrp);

	memset(&p, 0, sizeof(p));
	p.family = afi2family(afi);
	p.prefixlen = 0;
	dest = bgp_safi_node_lookup(bgp->rib[afi][safi_rib], safi_rib, &p, NULL);
	if (!dest)
		return;

	/*
	 * Process adj-out entries for the default prefix.  These are table
	 * route entries (regular 0.0.0.0/0 from the RIB) that were previously
	 * advertised.  The synthesized default-originate route is sent directly
	 * via subgroup_default_update_packet() without using adj-out.
	 *
	 * We send the table route withdraw directly to the bpacket queue
	 * (bypassing sync->withdraw) to guarantee ordering with the
	 * synthesized default even when the packet queue limit is reached.
	 */
	RB_FOREACH_SAFE (adj, bgp_adj_out_rb, &dest->adj_out, adj_next) {
		if (adj->subgroup != subgrp)
			continue;

		if (adj->adv)
			bgp_advertise_clean_subgroup(subgrp, adj);

		if (adj->attr) {
			/* Table route was previously advertised - send withdraw directly */
			subgroup_table_default_withdraw_packet(subgrp, adj->addpath_tx_id);
			subgrp->scount--;
			bgp_adj_out_remove_subgroup(dest, adj, subgrp);
		} else {
			adj_free(adj);
		}
	}

	subgroup_trigger_write(subgrp);
	bgp_dest_unlock_node(dest);
}

/*
 * Handle the transition from "no default-originate" to "default-originate".
 * This is called once when the configuration is applied.
 *
 * Clears any stale adj-out entries for the default prefix (0.0.0.0/0 or ::/0)
 * that were created when the table route was advertised via the normal path.
 * The synthesized default-originate route will take precedence.
 */
void subgroup_default_originate_config(struct update_subgroup *subgrp)
{
	if (!subgrp)
		return;

	if (!(SUBGRP_AFI(subgrp) == AFI_IP || SUBGRP_AFI(subgrp) == AFI_IP6))
		return;

	/* Clear stale adj-out entries for the default prefix. */
	subgroup_default_originate_adj_out_cleanup(subgrp);

	/* Now originate the synthesized default route. */
	subgroup_default_originate(subgrp);
}

/*
 * Handle the transition from "default-originate" to "no default-originate".
 * This is called once when the configuration is removed.
 *
 * Withdraws the synthesized default if it was previously sent, then advertises
 * the table's default route (0.0.0.0/0 or ::/0) if one exists.
 *
 * Note: No adj-out cleanup is needed here.  While default-originate is active,
 * the table route is not advertised (subgroup_announce_check skips it), so
 * there are no adj-out entries to clean up.
 */
void subgroup_default_originate_unconfig(struct update_subgroup *subgrp)
{
	struct bgp *bgp;
	struct peer *peer;
	struct prefix p;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	afi_t afi;
	safi_t safi;
	safi_t safi_rib;
	bool addpath_capable;

	if (!subgrp)
		return;

	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);

	if (!(afi == AFI_IP || afi == AFI_IP6))
		return;

	peer = SUBGRP_PEER(subgrp);
	bgp = peer->bgp;

	if (safi == SAFI_LABELED_UNICAST)
		safi_rib = SAFI_UNICAST;
	else
		safi_rib = safi;

	/* Build the default prefix for debug and table lookup. */
	memset(&p, 0, sizeof(p));
	p.family = afi2family(afi);
	p.prefixlen = 0;

	/*
	 * Flush pending packets first to ensure proper ordering with the
	 * withdraw and subsequent table route update.
	 */
	subgroup_withdraw_packet(subgrp);
	subgroup_update_packet(subgrp);

	/* Withdraw the synthesized default if it was previously sent. */
	if (subgrp->default_originate_attr) {
		if (bgp_debug_update(NULL, &p, subgrp->update_group, 0))
			zlog_debug("u%" PRIu64 ":s%" PRIu64 " default-originate WITHDRAW (unset)",
				   subgrp->update_group->id, subgrp->id);
		if (!DISABLE_BGP_ANNOUNCE)
			subgrp->scount--;
		bgp_attr_unintern(&subgrp->default_originate_attr);
		subgrp->default_originate_attr = NULL;
		subgroup_default_withdraw_packet(subgrp);
	}

	/* Advertise the table's default route if one exists. */
	dest = bgp_safi_node_lookup(bgp->rib[afi][safi_rib], safi_rib, &p, NULL);
	if (!dest)
		return;

	addpath_capable = bgp_addpath_encode_tx(peer, afi, safi_rib);

	if (addpath_capable) {
		/* For Add-Path, announce all eligible paths with proper path-limit */
		subgrp_announce_addpath_best_selected(dest, subgrp);
	} else {
		/* For non-Add-Path, announce only the selected path */
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!CHECK_FLAG(pi->flags, BGP_PATH_SELECTED))
				continue;

			subgroup_process_announce_selected(subgrp, pi, dest, afi, safi_rib,
							   bgp_addpath_id_for_peer(peer, afi,
										   safi_rib,
										   &pi->tx_addpath));
		}
	}
	bgp_dest_unlock_node(dest);
}

/*
 * Evaluate whether the default route should be originated to a subgroup and
 * originate or withdraw it accordingly.  This is a pure re-evaluation path
 * called from timer, policy changes, and table walks.
 *
 * For config changes (adding/removing default-originate), use
 * subgroup_default_originate_config() or subgroup_default_originate_unconfig()
 * instead.
 */
void subgroup_default_originate(struct update_subgroup *subgrp)
{
	struct bgp *bgp;
	struct attr attr = { 0 };
	struct attr *new_attr = &attr;
	struct aspath *aspath;
	struct peer *from;
	struct peer *peer;
	route_map_result_t ret = RMAP_DENYMATCH;
	afi_t afi;
	safi_t safi;
	safi_t safi_rib;
	int match_rules;
	struct route_map *rmap;
	struct prefix p;
	bool do_withdraw = false;
	bool do_debug;

	if (!subgrp)
		return;

	peer = SUBGRP_PEER(subgrp);
	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);

	if (!(afi == AFI_IP || afi == AFI_IP6))
		return;

	/* Build the default prefix for debug and route-map evaluation. */
	memset(&p, 0, sizeof(p));
	p.family = afi2family(afi);
	p.prefixlen = 0;

	do_debug = bgp_debug_update(NULL, &p, subgrp->update_group, 0);

	/*
	 * Flush pending packets to ensure proper ordering with the
	 * synthesized default UPDATE or WITHDRAW.
	 */
	subgroup_withdraw_packet(subgrp);
	subgroup_update_packet(subgrp);

	if (safi == SAFI_LABELED_UNICAST)
		safi_rib = SAFI_UNICAST;
	else
		safi_rib = safi;

	bgp = peer->bgp;
	from = bgp->peer_self;

	if (bgp_update_delay_active(peer->bgp))
		return;

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);

	/* make coverity happy */
	assert(attr.aspath);

	aspath = attr.aspath;

	bgp_attr_set_med(&attr, 0);

	if ((afi == AFI_IP6) || peer_cap_enhe(peer, afi, safi)) {
		/* IPv6 global nexthop must be included. */
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;

		/* If the peer is on shared nextwork and we have link-local
		   nexthop set it. */
		if (peer->shared_network
		    && !IN6_IS_ADDR_UNSPECIFIED(&peer->nexthop.v6_local))
			attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
	} else {
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		attr.mp_nexthop_len = IPV4_MAX_BYTELEN;
	}

	rmap = peer->default_rmap[afi][safi].map;

	if (peer->default_rmap[afi][safi].name) {
		if (!rmap || !rmap->head) {
			/*
			 * Route-map is configured but undefined or empty.
			 * Treat as implicit deny - withdraw the default.
			 */
			do_withdraw = true;
		}
	}

	match_rules = rmap ? route_map_match_rules(rmap) : 0;

	/*
	 * Walk the table if the route-map has match clauses, OR if it's a
	 * set-only route-map but the bgp instance requires at least one
	 * table route (backward-compatible behavior).
	 */
	if (!do_withdraw && rmap &&
	    (match_rules != 0 ||
	     !CHECK_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL))) {
		/* Use optimized prefix-list-driven lookup or original RIB walk
		 * based on configuration.  The optimized path only applies when
		 * the route-map has match clauses; set-only route-maps must use
		 * the RIB walk to check for at least one table route.
		 */
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_OPTIMIZED) &&
		    match_rules != 0) {
			const struct attr cond_base = *new_attr;

			ret = bgp_default_originate_condition(bgp->rib[afi][safi_rib], rmap,
							      &cond_base, new_attr, do_debug);
			if (ret == RMAP_PERMITMATCH) {
				bgp_attr_clear_reflection(new_attr);
				struct attr *interned = bgp_attr_intern(new_attr);
				bgp_attr_flush(new_attr);
				new_attr = interned;
			}
		} else {
			struct attr *result_attr = NULL;

			ret = bgp_default_originate_rib_walk(bgp->rib[afi][safi_rib], rmap, &attr,
							     &result_attr);
			if (ret == RMAP_PERMITMATCH && result_attr) {
				bgp_attr_flush(new_attr);
				new_attr = result_attr;
			}
		}

		if (ret != RMAP_PERMITMATCH)
			do_withdraw = true;
	}

	if (do_withdraw) {
		/* Withdraw the synthesized default if it was previously sent. */
		if (subgrp->default_originate_attr) {
			if (do_debug)
				zlog_debug("u%" PRIu64 ":s%" PRIu64 " default-originate WITHDRAW",
					   subgrp->update_group->id, subgrp->id);
			if (!DISABLE_BGP_ANNOUNCE)
				subgrp->scount--;
			bgp_attr_unintern(&subgrp->default_originate_attr);
			subgrp->default_originate_attr = NULL;
			subgroup_default_withdraw_packet(subgrp);
		}
	} else {
		struct attr attr_copy;

		/*
		 * Prepend local-AS for EBGP. Make a copy first since
		 * new_attr may be interned (shared) when route-map
		 * matched, and modifying it in place would corrupt
		 * the attribute hash.
		 */
		bgp_attr_dup_into(&attr_copy, new_attr);

		/* Reset nexthop on the unshared copy, not on the interned attr. */
		subgroup_announce_reset_nhop((peer_cap_enhe(peer, afi, safi) ? AF_INET6 : AF_INET),
					     &attr_copy);

		/* Apply set-only route-map to attr_copy (not new_attr)
		 * to avoid memory leak - attr_copy will be flushed.
		 * Only needed when table walk was skipped (new behavior).
		 */
		if (rmap && match_rules == 0 &&
		    CHECK_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL)) {
			if (bgp_route_map_setting_only(bgp, rmap, PEER_RMAP_TYPE_DEFAULT, &p,
						       &attr_copy) == RMAP_DENYMATCH) {
				/* Route-map denied - withdraw default if previously sent. */
				bgp_attr_flush(&attr_copy);
				if (new_attr != &attr)
					bgp_attr_unintern(&new_attr);
				aspath_unintern(&aspath);
				if (subgrp->default_originate_attr) {
					if (do_debug)
						zlog_debug("u%" PRIu64 ":s%" PRIu64
							   " default-originate WITHDRAW (route-map deny)",
							   subgrp->update_group->id, subgrp->id);
					if (!DISABLE_BGP_ANNOUNCE)
						subgrp->scount--;
					bgp_attr_unintern(&subgrp->default_originate_attr);
					subgrp->default_originate_attr = NULL;
					subgroup_default_withdraw_packet(subgrp);
				}
				return;
			}
			/* Clear reflection attributes - default-originate
			 * is self-originated, not reflected.
			 */
			bgp_attr_clear_reflection(&attr_copy);
		}

		/* Add gshut community after set-only so route-map
		 * cannot overwrite the shutdown signal.
		 */
		if (bgp_in_graceful_shutdown(bgp) ||
		    CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN))
			bgp_attr_add_gshut_community(&attr_copy);

		/* Handle "bgp max-med" */
		if (bgp->maxmed_active)
			bgp_attr_set_med(&attr_copy, bgp->maxmed_value);

		bgp_peer_prepend_local_as(peer, afi, safi, &attr_copy);

		bgp_attr_strip_unsent_communities(peer, afi, safi, &attr_copy);

		/*
		 * Suppress duplicate UPDATEs: bgp_attr_intern() returns
		 * the same interned pointer for identical attribute
		 * sets, so a pointer comparison is sufficient.  If the
		 * attrs differ (or this is the first origination),
		 * intern the new set, update the saved copy, and send
		 * the UPDATE.  Otherwise drop the extra reference and
		 * skip the redundant send.
		 */
		struct attr *new_interned = bgp_attr_intern(&attr_copy);

		/* Release the interned reference taken by the optimized path or
		 * RIB walk.  Must come after bgp_attr_intern(&attr_copy) has
		 * bumped the community refcnt — only then is it safe to drop
		 * new_attr's ref without freeing the community that attr_copy
		 * still shares.  new_attr != &attr exactly when it was interned.
		 */
		if (new_attr != &attr)
			bgp_attr_unintern(&new_attr);

		if (subgrp->default_originate_attr != new_interned) {
			/* Attrs changed: update sentinel and send. */
			if (do_debug)
				zlog_debug("u%" PRIu64 ":s%" PRIu64 " default-originate UPDATE",
					   subgrp->update_group->id, subgrp->id);
			if (subgrp->default_originate_attr)
				bgp_attr_unintern(&subgrp->default_originate_attr);
			else if (!DISABLE_BGP_ANNOUNCE)
				subgrp->scount++;
			subgrp->default_originate_attr = new_interned;
			subgroup_default_update_packet(subgrp, new_interned, from);
		} else if (!CHECK_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES) ||
			   CHECK_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES)) {
			/* Attrs unchanged but not suppressing: re-send. */
			if (do_debug)
				zlog_debug("u%" PRIu64 ":s%" PRIu64
					   " default-originate UPDATE (re-send)",
					   subgrp->update_group->id, subgrp->id);
			subgroup_default_update_packet(subgrp, new_interned, from);
			bgp_attr_unintern(&new_interned);
		} else {
			/* Attrs unchanged: suppress duplicate. */
			if (do_debug)
				zlog_debug("u%" PRIu64 ":s%" PRIu64
					   " default-originate UPDATE suppressed (duplicate)",
					   subgrp->update_group->id, subgrp->id);
			bgp_attr_unintern(&new_interned);
		}

		bgp_attr_flush(&attr_copy);
	}

	aspath_unintern(&aspath);
}

/*
 * Announce the BGP table to a subgroup.
 *
 * At startup, we try to optimize route announcement by coalescing the
 * peer-up events. This is done only the first time - from then on,
 * subgrp->v_coalesce will be set to zero and the normal logic
 * prevails.
 */
void subgroup_announce_all(struct update_subgroup *subgrp)
{
	if (!subgrp)
		return;

	/*
	 * If coalesce timer value is not set, announce routes immediately.
	 */
	if (!subgrp->v_coalesce) {
		if (bgp_debug_update(NULL, NULL, subgrp->update_group, 0))
			zlog_debug("u%" PRIu64 ":s%" PRIu64" announcing all routes",
				   subgrp->update_group->id, subgrp->id);

		frrtrace(2, frr_bgp, upd_announce_all_routes, subgrp->update_group->id, subgrp->id);

		subgroup_announce_route(subgrp);
		return;
	}

	/*
	 * We should wait for the coalesce timer. Arm the timer if not done.
	 */
	if (!event_is_scheduled(subgrp->t_coalesce)) {
		event_add_timer_msec(bm->master, subgroup_coalesce_timer,
				     subgrp, subgrp->v_coalesce,
				     &subgrp->t_coalesce);
	}
}

/*
 * Go through all update subgroups and set up the adv queue for the
 * input route.
 */
void group_announce_route(struct bgp *bgp, afi_t afi, safi_t safi,
			  struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct updwalk_context ctx;

	ctx.pi = pi;
	ctx.dest = dest;

	/* If suppress fib is enabled, the route will be advertised when
	 * FIB status is received
	 */
	if (!bgp_check_advertise(bgp, dest, safi))
		return;

	update_group_af_walk(bgp, afi, safi, group_announce_route_walkcb, &ctx);
}

void update_group_show_adj_queue(struct bgp *bgp, afi_t afi, safi_t safi,
				 struct vty *vty, uint64_t id)
{
	updgrp_show_adj(bgp, afi, safi, vty, id, UPDWALK_FLAGS_ADVQUEUE);
}

void update_group_show_advertised(struct bgp *bgp, afi_t afi, safi_t safi,
				  struct vty *vty, uint64_t id)
{
	updgrp_show_adj(bgp, afi, safi, vty, id, UPDWALK_FLAGS_ADVERTISED);
}

void update_group_announce(struct bgp *bgp)
{
	update_group_walk(bgp, update_group_announce_walkcb, NULL);
}

void update_group_announce_rrclients(struct bgp *bgp)
{
	update_group_walk(bgp, update_group_announce_rrc_walkcb, NULL);
}
