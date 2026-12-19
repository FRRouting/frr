// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP packet management routine.
 * Contains utility functions for constructing and consuming BGP messages.
 * Copyright (C) 2017 Cumulus Networks
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>
#include <sys/time.h>

#include "frrevent.h"
#include "stream.h"
#include "network.h"
#include "prefix.h"
#include "command.h"
#include "log.h"
#include "memory.h"
#include "sockunion.h" /* for inet_ntop () */
#include "sockopt.h"
#include "linklist.h"
#include "plist.h"
#include "queue.h"
#include "filter.h"
#include "lib_errors.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_dump.h"
#include "bgpd/bgp_bmp.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_io.h"
#include "bgpd/bgp_keepalives.h"
#include "bgpd/bgp_flowspec.h"
#include "bgpd/bgp_unreach.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_ls.h"

DEFINE_HOOK(bgp_packet_dump,
	    (struct peer_connection *connection, uint8_t type, bgp_size_t size, struct stream *s),
	    (connection, type, size, s));

DEFINE_HOOK(bgp_packet_send,
	    (struct peer_connection *connection, uint8_t type, bgp_size_t size, struct stream *s),
	    (connection, type, size, s));

/**
 * Sets marker and type fields for a BGP message.
 *
 * @param s the stream containing the packet
 * @param type the packet type
 * @return the size of the stream
 */
int bgp_packet_set_marker(struct stream *s, uint8_t type)
{
	int i;

	/* Fill in marker. */
	for (i = 0; i < BGP_MARKER_SIZE; i++)
		stream_putc(s, 0xff);

	/* Dummy total length. This field is should be filled in later on. */
	stream_putw(s, 0);

	/* BGP packet type. */
	stream_putc(s, type);

	/* Return current stream size. */
	return stream_get_endp(s);
}

/**
 * Sets size field for a BGP message.
 *
 * Size field is set to the size of the stream passed.
 *
 * @param s the stream containing the packet
 */
void bgp_packet_set_size(struct stream *s)
{
	int cp;

	/* Preserve current pointer. */
	cp = stream_get_endp(s);
	stream_putw_at(s, BGP_MARKER_SIZE, cp);
}

/*
 * Push a packet onto the beginning of the peer's output queue.
 * This function acquires the peer's write mutex before proceeding.
 */
static void bgp_packet_add(struct peer_connection *connection, struct stream *s)
{
	struct peer *peer = connection->peer;
	intmax_t delta;
	uint32_t holdtime;
	intmax_t sendholdtime;

	frr_with_mutex (&connection->io_mtx) {
		/* if the queue is empty, reset the "last OK" timestamp to
		 * now, otherwise if we write another packet immediately
		 * after it'll get confused
		 */
		if (!stream_fifo_count_safe(connection->obuf))
			atomic_store_explicit(&connection->last_sendq_ok, monotime(NULL),
					      memory_order_relaxed);

		stream_fifo_push(connection->obuf, s);
	}

	delta = monotime(NULL) -
		atomic_load_explicit(&connection->last_sendq_ok, memory_order_relaxed);

	if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER))
		holdtime = atomic_load_explicit(&peer->holdtime, memory_order_relaxed);
	else
		holdtime = peer->bgp->default_holdtime;

	sendholdtime = holdtime * 2;

	/* Note that when we're here, we're adding some packet to the
	 * OutQ.  That includes keepalives when there is nothing to
	 * do, so there's a guarantee we pass by here once in a while.
	 *
	 * That implies there is no need to go set up another separate
	 * timer that ticks down SendHoldTime, as we'll be here sooner
	 * or later anyway and will see the checks below failing.
	 */
	if (!holdtime) {
		/* no holdtime, do nothing. */
	} else if (delta > sendholdtime) {
		flog_err(EC_BGP_SENDQ_STUCK_PROPER,
			 "%pBP has not made any SendQ progress for 2 holdtimes (%jds), terminating session",
			 peer, sendholdtime);
		event_add_event(bm->master, bgp_event_stop_with_notify, connection, 0,
				&connection->t_stop_with_notify);
	} else if (delta > (intmax_t)holdtime && monotime(NULL) - connection->last_sendq_warn > 5) {
		flog_warn(EC_BGP_SENDQ_STUCK_WARN,
			  "%pBP has not made any SendQ progress for 1 holdtime (%us), peer overloaded?",
			  peer, holdtime);
		connection->last_sendq_warn = monotime(NULL);
	}
}

static struct stream *bgp_update_packet_eor(struct peer *peer, afi_t afi,
					    safi_t safi)
{
	struct stream *s;
	iana_afi_t pkt_afi = IANA_AFI_IPV4;
	iana_safi_t pkt_safi = IANA_SAFI_UNICAST;

	if (DISABLE_BGP_ANNOUNCE)
		return NULL;

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("send End-of-RIB for %s to %s",
			   get_afi_safi_str(afi, safi, false), peer->host);

	frrtrace(4, frr_bgp, eor_send, peer->bgp->name_pretty, afi, safi, peer->host);

	s = stream_new(peer->max_packet_size);

	/* Make BGP update packet. */
	bgp_packet_set_marker(s, BGP_MSG_UPDATE);

	/* Unfeasible Routes Length */
	stream_putw(s, 0);

	if (afi == AFI_IP && safi == SAFI_UNICAST) {
		/* Total Path Attribute Length */
		stream_putw(s, 0);
	} else {
		/* Convert AFI, SAFI to values for packet. */
		bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);

		/* Total Path Attribute Length */
		stream_putw(s, 6);
		stream_putc(s, BGP_ATTR_FLAG_OPTIONAL);
		stream_putc(s, BGP_ATTR_MP_UNREACH_NLRI);
		stream_putc(s, 3);
		stream_putw(s, pkt_afi);
		stream_putc(s, pkt_safi);
	}

	bgp_packet_set_size(s);
	return s;
}

/* Called when there is a change in the EOR(implicit or explicit) status of a
 * peer. Ends the update-delay if all expected peers are done with EORs. */
void bgp_check_update_delay(struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct peer *peer = NULL;

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("Checking update delay, T: %d R: %d E: %d", bgp->established,
			   bgp->restarted_peers, bgp->received_eors);

	if (bgp->established <= bgp->restarted_peers + bgp->received_eors) {
		/*
		 * This is an extra sanity check to make sure we wait for all
		 * the eligible configured peers. This check is performed if
		 * establish wait timer is on, or establish wait option is not
		 * given with the update-delay command
		 */
		if (event_is_scheduled(bgp->t_establish_wait)
		    || (bgp->v_establish_wait == bgp->v_update_delay))
			for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
				if (CHECK_FLAG(peer->flags,
					       PEER_FLAG_CONFIG_NODE)
				    && !CHECK_FLAG(peer->flags,
						   PEER_FLAG_SHUTDOWN)
				    && !CHECK_FLAG(peer->bgp->flags,
						   BGP_FLAG_SHUTDOWN)
				    && !peer->update_delay_over) {
					if (bgp_debug_neighbor_events(peer))
						zlog_debug(
							" Peer %s pending, continuing read-only mode",
							peer->host);
					return;
				}
			}

		zlog_info("Update delay ended, restarted: %d, EORs: %d", bgp->restarted_peers,
			  bgp->received_eors);
		bgp_update_delay_end(bgp);
	}
}

/*
 * Called if peer is known to have restarted. The restart-state bit in
 * Graceful-Restart capability is used for that
 */
void bgp_update_restarted_peers(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	if (!bgp_update_delay_active(peer->bgp))
		return; /* BGP update delay has ended */
	if (peer->update_delay_over)
		return; /* This peer has already been considered */

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("Peer %s: Checking restarted", peer->host);

	if (peer_established(connection)) {
		peer->update_delay_over = 1;
		peer->bgp->restarted_peers++;
		bgp_check_update_delay(peer->bgp);
	}
}

/*
 * Should be called only when there is a change in the EOR_RECEIVED status
 * for any afi/safi on a peer.
 */
static void bgp_update_explicit_eors(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	afi_t afi;
	safi_t safi;

	if (!bgp_update_delay_active(peer->bgp))
		return; /* BGP update delay has ended */
	if (peer->update_delay_over)
		return; /* This peer has already been considered */

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("Peer %s: Checking explicit EORs", peer->host);

	FOREACH_AFI_SAFI (afi, safi) {
		if (peer->afc_nego[afi][safi]
		    && !CHECK_FLAG(peer->af_sflags[afi][safi],
				   PEER_STATUS_EOR_RECEIVED)) {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug(
					"   afi %d safi %d didn't receive EOR",
					afi, safi);
			return;
		}
	}

	peer->update_delay_over = 1;
	peer->bgp->received_eors++;
	bgp_check_update_delay(peer->bgp);
}

/**
 * Frontend for NLRI parsing, to fan-out to AFI/SAFI specific parsers.
 *
 * mp_withdraw, if set, is used to nullify attr structure on most of the
 * calling safi function and for evpn, passed as parameter
 */
int bgp_nlri_parse(struct peer *peer, struct attr *attr,
		   struct bgp_nlri *packet, bool mp_withdraw)
{
	int ret = BGP_NLRI_PARSE_ERROR;

	switch (packet->safi) {
	case SAFI_UNICAST:
	case SAFI_MULTICAST:
		ret = bgp_nlri_parse_ip(peer, mp_withdraw ? NULL : attr, packet);
		break;
	case SAFI_LABELED_UNICAST:
		ret = bgp_nlri_parse_label(peer, mp_withdraw ? NULL : attr, packet);
		break;
	case SAFI_MPLS_VPN:
		ret = bgp_nlri_parse_vpn(peer, mp_withdraw ? NULL : attr, packet);
		break;
	case SAFI_EVPN:
		ret = bgp_nlri_parse_evpn(peer, attr, packet, mp_withdraw);
		break;
	case SAFI_FLOWSPEC:
		ret = bgp_nlri_parse_flowspec(peer, attr, packet, mp_withdraw);
		break;
	case SAFI_BGP_LS:
		ret = bgp_nlri_parse_ls(peer, mp_withdraw ? NULL : attr, packet);
		break;
	case SAFI_UNREACH:
		ret = bgp_nlri_parse_unreach(peer, attr, packet, mp_withdraw);
		break;
	}

	if (attr)
		memset(&attr->attr_intern_reuse, 0, sizeof(attr->attr_intern_reuse));

	return ret;
}


/*
 * Check if route-refresh request from peer is pending (received before EoR),
 * and process it now.
 */
static void bgp_process_pending_refresh(struct peer_connection *connection, afi_t afi, safi_t safi)
{
	struct peer *peer = connection->peer;

	if (CHECK_FLAG(peer->af_sflags[afi][safi],
		       PEER_STATUS_REFRESH_PENDING)) {
		UNSET_FLAG(peer->af_sflags[afi][safi],
			   PEER_STATUS_REFRESH_PENDING);
		bgp_route_refresh_send(connection, afi, safi, 0, 0, 0, BGP_ROUTE_REFRESH_BORR);
		if (bgp_debug_neighbor_events(peer))
			zlog_debug(
				"%pBP sending route-refresh (BoRR) for %s/%s (for pending REQUEST)",
				peer, afi2str(afi), safi2str(safi));

		SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_BORR_SEND);
		UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_EORR_SEND);
		bgp_announce_route(peer, afi, safi, true);
	}
}

/*
 * Checks a variety of conditions to determine whether the peer needs to be
 * rescheduled for packet generation again, and does so if necessary.
 *
 * @param peer to check for rescheduling
 */
static void bgp_write_proceed_actions(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	afi_t afi;
	safi_t safi;
	struct peer_af *paf;
	struct bpacket *next_pkt;
	struct update_subgroup *subgrp;
	enum bgp_af_index index;

	for (index = BGP_AF_START; index < BGP_AF_MAX; index++) {
		paf = peer->peer_af_array[index];
		if (!paf)
			continue;

		subgrp = paf->subgroup;
		if (!subgrp)
			continue;

		next_pkt = paf->next_pkt_to_send;
		if (next_pkt && next_pkt->buffer) {
			BGP_TIMER_ON(connection->t_generate_updgrp_packets,
				     bgp_generate_updgrp_packets, 0);
			return;
		}

		/* No packets readily available for AFI/SAFI, are there
		 * subgroup packets
		 * that need to be generated? */
		if (bpacket_queue_is_full(SUBGRP_INST(subgrp),
					  SUBGRP_PKTQ(subgrp))
		    || subgroup_packets_to_build(subgrp)) {
			BGP_TIMER_ON(connection->t_generate_updgrp_packets,
				     bgp_generate_updgrp_packets, 0);
			return;
		}

		afi = paf->afi;
		safi = paf->safi;

		/* No packets to send, see if EOR is pending */
		if (CHECK_FLAG(peer->cap, PEER_CAP_RESTART_RCV)) {
			if (!event_is_scheduled(subgrp->t_coalesce) && peer->afc_nego[afi][safi]
			    && peer->synctime
			    && !CHECK_FLAG(peer->af_sflags[afi][safi],
					   PEER_STATUS_EOR_SEND)
			    && safi != SAFI_MPLS_VPN) {
				BGP_TIMER_ON(connection->t_generate_updgrp_packets,
					     bgp_generate_updgrp_packets, 0);
				return;
			}
		}
	}
}

/*
 * Generate advertisement information (withdraws, updates, EOR) from each
 * update group a peer belongs to, encode this information into packets, and
 * enqueue the packets onto the peer's output buffer.
 */
void bgp_generate_updgrp_packets(struct event *event)
{
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;
	struct stream *s;
	struct peer_af *paf;
	struct bpacket *next_pkt;
	uint32_t wpq;
	uint32_t generated = 0;
	afi_t afi;
	safi_t safi;

	wpq = atomic_load_explicit(&peer->bgp->wpkt_quanta,
				   memory_order_relaxed);

	/*
	 * The code beyond this part deals with update packets, proceed only
	 * if peer is Established and updates are not on hold (as part of
	 * update-delay processing).
	 */
	if (!peer_established(connection))
		return;

	if ((peer->bgp->main_peers_update_hold)
	    || bgp_update_delay_active(peer->bgp))
		return;

#ifdef DEV_BUILD
	if (peer->bgp->updates_plugged || peer->updates_plugged) {
		if (bgp_debug_update(peer, NULL, NULL, 0))
			zlog_debug("%pBP UPDATEs are plugged, not building any", peer);
		return;
	}
#endif

	/* If the MRAI timer is running and we have conditional advertisement
	 * configured, send the updates only after the MRAI timer expires unless
	 * we have pending conditional advertisements.
	 * Pending conditional advertisements are indicated by the conditional
	 * advertisement timer which is set when conditional advertisement
	 * processing is done and routes needs to be conditionally advertised or
	 * withdrawn.
	 */
	if (event_is_scheduled(connection->t_routeadv) &&
	    !CHECK_FLAG(peer->sflags, PEER_STATUS_COND_ADV_PENDING))
		return;

	if (CHECK_FLAG(peer->sflags, PEER_STATUS_COND_ADV_PENDING)) {
		if (event_is_scheduled(connection->t_routeadv) && bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP: Pending conditional advertisement, ignoring MRAI timer",
				   peer);
	}

	/*
	 * Since the following is a do while loop
	 * let's stop adding to the outq if we are
	 * already at the limit.
	 */
	bool outq_full;

	frr_with_mutex (&connection->io_mtx) {
		outq_full = CHECK_FLAG(connection->thread_flags, PEER_THREAD_WRITES_PAUSED) ||
			    connection->obuf->count >= bm->outq_limit;
		if (outq_full)
			SET_FLAG(connection->thread_flags, PEER_THREAD_WRITES_PAUSED);
	}

	if (outq_full) {
		UNSET_FLAG(peer->sflags, PEER_STATUS_COND_ADV_PENDING);
		return;
	}

	/* If a GR restarter, we have to wait till path-selection
	 * is complete.
	 */
	if (!peer->bgp->gr_multihop_peer_exists && bgp_in_graceful_restart()) {
		UNSET_FLAG(peer->sflags, PEER_STATUS_COND_ADV_PENDING);
		return;
	}

	do {
		enum bgp_af_index index;

		s = NULL;
		for (index = BGP_AF_START; index < BGP_AF_MAX; index++) {
			paf = peer->peer_af_array[index];
			if (!paf || !PAF_SUBGRP(paf))
				continue;

			afi = paf->afi;
			safi = paf->safi;

			/*
			 * L2VPN EVPN routes must be advertised to peers only if
			 * GR is done for all the VRFs. Waiting for overall GR
			 * to be done will ensure that all the routes from
			 * non-default VRFs will be exported to default VRF
			 * before sending updates and EOR to peers.
			 */
			if (safi != SAFI_UNICAST && bgp_in_graceful_restart())
				continue;

			if (peer->bgp->gr_multihop_peer_exists && bgp_in_graceful_restart() &&
			    peer->bgp->gr_info[afi][safi].af_enabled &&
			    !peer->bgp->gr_info[afi][safi].route_sync)
				continue;

			next_pkt = paf->next_pkt_to_send;

			/*
			 * Try to generate a packet for the peer if we are at
			 * the end of the list. Always try to push out
			 * WITHDRAWs first.
			 */
			if (!next_pkt || !next_pkt->buffer) {
				next_pkt = subgroup_withdraw_packet(
					PAF_SUBGRP(paf));
				if (!next_pkt || !next_pkt->buffer)
					subgroup_update_packet(PAF_SUBGRP(paf));
				next_pkt = paf->next_pkt_to_send;
			}

			/*
			 * If we still don't have a packet to send to the peer,
			 * then try to find out out if we have to send eor or
			 * if not, skip to the next AFI, SAFI. Don't send the
			 * EOR prematurely; if the subgroup's coalesce timer is
			 * running, the adjacency-out structure is not created
			 * yet.
			 */
			if (!next_pkt || !next_pkt->buffer) {
				if (!event_is_scheduled(paf->t_announce_route)) {
					/* If route-refresh BoRR message was
					 * already sent and we are done with
					 * re-announcing tables for a decent
					 * afi/safi, we ready to send
					 * EoRR request.
					 */
					if (CHECK_FLAG(
						    peer->af_sflags[afi][safi],
						    PEER_STATUS_BORR_SEND)) {
						bgp_route_refresh_send(connection, afi, safi, 0, 0,
								       0, BGP_ROUTE_REFRESH_EORR);

						SET_FLAG(peer->af_sflags[afi]
									[safi],
							 PEER_STATUS_EORR_SEND);
						UNSET_FLAG(
							peer->af_sflags[afi]
								       [safi],
							PEER_STATUS_BORR_SEND);

						if (bgp_debug_neighbor_events(
							    peer))
							zlog_debug(
								"%pBP sending route-refresh (EoRR) for %s/%s",
								peer,
								afi2str(afi),
								safi2str(safi));
					}
				}

				/* rfc4724 says:
				 *   Although the End-of-RIB marker is
				 *   specified for the purpose of BGP
				 *   graceful restart, it is noted that
				 *   the generation of such a marker upon
				 *   completion of the initial update would
				 *   be useful for routing convergence in
				 *   general, and thus the practice is
				 *   recommended.
				 */
				if (!event_is_scheduled((PAF_SUBGRP(paf))->t_coalesce) &&
				    peer->afc_nego[afi][safi] && peer->synctime &&
				    !CHECK_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_EOR_SEND) &&
				    advertise_list_is_empty(PAF_SUBGRP(paf))) {
					/* If EOR is disabled, the message is
					 * not sent.
					 */
					if (!BGP_SEND_EOR(peer->bgp, afi, safi))
						continue;

					SET_FLAG(peer->af_sflags[afi][safi],
						 PEER_STATUS_EOR_SEND);

					/* Update EOR send time */
					peer->eor_stime[afi][safi] =
						monotime(NULL);

					BGP_UPDATE_EOR_PKT(peer, afi, safi, s);
					bgp_process_pending_refresh(connection, afi, safi);
				}
				continue;
			}

			/* Update packet send time */
			peer->pkt_stime[afi][safi] = monotime(NULL);

			/* Found a packet template to send, overwrite
			 * packet with appropriate attributes from peer
			 * and advance peer */
			s = bpacket_reformat_for_peer(next_pkt, paf);
			assert(s);
			bgp_packet_add(connection, s);
			bpacket_queue_advance_peer(paf);
		}
	} while (s && (++generated < wpq) && (connection->obuf->count <= bm->outq_limit) &&
		 !event_should_yield(event));

	if (generated)
		bgp_writes_on(connection);

	UNSET_FLAG(peer->sflags, PEER_STATUS_COND_ADV_PENDING);

	bgp_write_proceed_actions(connection);
}

#ifdef DEV_BUILD
static void bgp_updates_kick(struct peer *peer)
{
	struct peer_connection *connection = peer->connection;

	if (peer_established(connection))
		event_add_timer_msec(bm->master, bgp_generate_updgrp_packets, connection, 0,
				     &connection->t_generate_updgrp_packets);
}

/*
 * Stop building UPDATEs for one peer, or for every peer of the instance
 * when peer is NULL. Routes are still selected and queued per subgroup.
 */
void bgp_updates_plug(struct bgp *bgp, struct peer *peer)
{
	if (peer)
		peer->updates_plugged = true;
	else
		bgp->updates_plugged = true;
}

void bgp_updates_unplug(struct bgp *bgp, struct peer *peer)
{
	struct listnode *node;

	if (peer) {
		peer->updates_plugged = false;
		bgp_updates_kick(peer);
		return;
	}

	bgp->updates_plugged = false;
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		bgp_updates_kick(peer);
}
#endif

/*
 * Creates a BGP Keepalive packet and appends it to the peer's output queue.
 */
void bgp_keepalive_send(struct peer_connection *connection)
{
	struct stream *s;

	s = stream_new(BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE);

	/* Make keepalive packet. */
	bgp_packet_set_marker(s, BGP_MSG_KEEPALIVE);

	/* Set packet size. */
	bgp_packet_set_size(s);

	/* Dump packet if debug option is set. */
	/* bgp_packet_dump (s); */

	if (bgp_debug_keepalive(connection->peer))
		zlog_debug("%s sending KEEPALIVE", connection->peer->host);

	/* Add packet to the peer. */
	bgp_packet_add(connection, s);

	bgp_writes_on(connection);
}

struct stream *bgp_open_make(struct peer_connection *connection, uint16_t send_holdtime,
			     as_t local_as, struct in_addr *id)
{
	struct peer *peer = connection->peer;
	struct stream *s = stream_new(BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE);
	bool ext_opt_params = false;

	/* Make open packet. */
	bgp_packet_set_marker(s, BGP_MSG_OPEN);

	/* Set open packet values. */
	stream_putc(s, BGP_VERSION_4); /* BGP version */
	stream_putw(s, (local_as <= BGP_AS_MAX) ? (uint16_t)local_as
						: BGP_AS_TRANS);
	stream_putw(s, send_holdtime);		/* Hold Time */
	stream_put_in_addr(s, id);		/* BGP Identifier */

	/* Set capabilities */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_EXTENDED_OPT_PARAMS)) {
		ext_opt_params = true;
		(void)bgp_open_capability(s, connection, ext_opt_params);
	} else {
		size_t endp = stream_get_endp(s);

		if (bgp_open_capability(s, connection, ext_opt_params) > BGP_OPEN_NON_EXT_OPT_LEN) {
			stream_set_endp(s, endp);
			ext_opt_params = true;
			(void)bgp_open_capability(s, connection, ext_opt_params);
		}
	}

	/* Set BGP packet length. */
	bgp_packet_set_size(s);

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%pBP fd %d sending OPEN%s, version %d, my as %u, holdtime %d, id %pI4",
			   peer, connection->fd, ext_opt_params ? " (Extended)" : "",
			   BGP_VERSION_4, local_as, send_holdtime, &peer->local_id);

	return s;
}

/*
 * Creates a BGP Open packet and appends it to the peer's output queue.
 * Sets capabilities as necessary.
 */
void bgp_open_send(struct peer_connection *connection)
{
	struct stream *s;
	uint16_t send_holdtime;
	as_t local_as;
	struct peer *peer = connection->peer;

	if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER))
		send_holdtime = peer->holdtime;
	else
		send_holdtime = peer->bgp->default_holdtime;

	/* local-as Change */
	if (peer->change_local_as)
		local_as = peer->change_local_as;
	else
		local_as = peer->local_as;

	s = bgp_open_make(connection, send_holdtime, local_as, &peer->local_id);

	/* Dump packet if debug option is set. */
	/* bgp_packet_dump (s); */
	hook_call(bgp_packet_send, connection, BGP_MSG_OPEN, stream_get_endp(s), s);

	/* Add packet to the peer. */
	bgp_packet_add(connection, s);

	bgp_writes_on(connection);
}

/*
 * Writes NOTIFICATION message directly to a peer socket without waiting for
 * the I/O thread.
 *
 * There must be exactly one stream on the connection->obuf FIFO, and the
 * data within this stream must match the format of a BGP NOTIFICATION message.
 * Transmission is best-effort.
 *
 * @requires connection->io_mtx
 * @param connection
 * @return 0
 */
static void bgp_write_notify(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	int ret, val;
	uint8_t type;
	struct stream *s;

	/* There should be at least one packet. */
	s = stream_fifo_pop(connection->obuf);

	if (!s)
		return;

	assert(stream_get_endp(s) >= BGP_HEADER_SIZE);

	/*
	 * socket is in nonblocking mode, if we can't deliver the NOTIFY, well,
	 * we only care about getting a clean shutdown at this point.
	 */
	ret = write(connection->fd, STREAM_DATA(s), stream_get_endp(s));

	/*
	 * only connection reset/close gets counted as TCP_fatal_error, failure
	 * to write the entire NOTIFY doesn't get different FSM treatment
	 */
	if (ret <= 0) {
		stream_free(s);
		BGP_EVENT_ADD(connection, TCP_fatal_error);
		return;
	}

	/* Disable Nagle, make NOTIFY packet go out right away */
	val = 1;
	(void)setsockopt(connection->fd, IPPROTO_TCP, TCP_NODELAY, (char *)&val,
			 sizeof(val));

	/* Retrieve BGP packet type. */
	stream_set_getp(s, BGP_MARKER_SIZE + 2);
	type = stream_getc(s);

	assert(type == BGP_MSG_NOTIFY);

	/* Type should be notify. */
	atomic_fetch_add_explicit(&peer->notify_out, 1, memory_order_relaxed);

	/* Double start timer. */
	peer->v_start *= 2;

	/* Overflow check. */
	if (peer->v_start >= (60 * 2))
		peer->v_start = (60 * 2);

	/*
	 * Handle Graceful Restart case where the state changes to
	 * Connect instead of Idle
	 */
	BGP_EVENT_ADD(connection, BGP_Stop);

	stream_free(s);
}

/*
 * Encapsulate an original BGP CEASE Notification into Hard Reset
 */
static uint8_t *bgp_notify_encapsulate_hard_reset(uint8_t code, uint8_t subcode,
						  uint8_t *data, size_t datalen)
{
	uint8_t *message = XCALLOC(MTYPE_BGP_NOTIFICATION, datalen + 2);

	/* ErrCode */
	message[0] = code;
	/* Subcode */
	message[1] = subcode;
	/* Data */
	if (datalen)
		memcpy(message + 2, data, datalen);

	return message;
}

/*
 * Decapsulate an original BGP CEASE Notification from Hard Reset
 */
struct bgp_notify bgp_notify_decapsulate_hard_reset(struct bgp_notify *notify)
{
	struct bgp_notify bn = {};

	/* Validate inner length */
	if (notify->length < 2)
		goto done;

	bn.code = notify->raw_data[0];
	bn.subcode = notify->raw_data[1];
	bn.length = notify->length - 2;
	if (bn.length > 0) {
		bn.raw_data = XMALLOC(MTYPE_BGP_NOTIFICATION, bn.length);
		memcpy(bn.raw_data, notify->raw_data + 2, bn.length);
	}

done:
	return bn;
}

/* Check if Graceful-Restart N-bit is exchanged */
bool bgp_has_graceful_restart_notification(struct peer *peer)
{
	return CHECK_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_N_BIT_RCV) &&
	       CHECK_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_N_BIT_ADV);
}

/*
 * Check if to send BGP CEASE Notification/Hard Reset?
 */
bool bgp_notify_send_hard_reset(struct peer *peer, uint8_t code,
				uint8_t subcode)
{
	/* When the "N" bit has been exchanged, a Hard Reset message is used to
	 * indicate to the peer that the session is to be fully terminated.
	 */
	if (!bgp_has_graceful_restart_notification(peer))
		return false;

	/*
	 * https://datatracker.ietf.org/doc/html/rfc8538#section-5.1
	 */
	if (code == BGP_NOTIFY_CEASE) {
		switch (subcode) {
		case BGP_NOTIFY_CEASE_MAX_PREFIX:
		case BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN:
		case BGP_NOTIFY_CEASE_PEER_UNCONFIG:
		case BGP_NOTIFY_CEASE_HARD_RESET:
		case BGP_NOTIFY_CEASE_BFD_DOWN:
			return true;
		case BGP_NOTIFY_CEASE_ADMIN_RESET:
			/* Provide user control:
			 * `bgp hard-adminstrative-reset`
			 */
			if (CHECK_FLAG(peer->bgp->flags,
				       BGP_FLAG_HARD_ADMIN_RESET))
				return true;
			else
				return false;
		default:
			break;
		}
	}

	return false;
}

/*
 * Check if received BGP CEASE Notification/Hard Reset?
 */
bool bgp_notify_received_hard_reset(struct peer *peer, uint8_t code,
				    uint8_t subcode)
{
	/* When the "N" bit has been exchanged, a Hard Reset message is used to
	 * indicate to the peer that the session is to be fully terminated.
	 */
	if (!bgp_has_graceful_restart_notification(peer))
		return false;

	if (code == BGP_NOTIFY_CEASE && subcode == BGP_NOTIFY_CEASE_HARD_RESET)
		return true;

	return false;
}

/* BGP cease subcode to peer down cause */
static uint8_t bgp_cease_to_reset_cause[] = {
	PEER_DOWN_CEASE_UNSPECIFIC,    PEER_DOWN_CEASE_PRX_COUNT,   PEER_DOWN_CEASE_ADMIN_SHUTDOWN,
	PEER_DOWN_CEASE_PEER_UNCONFIG, PEER_DOWN_CEASE_ADMIN_RESET, PEER_DOWN_CEASE_CONNECT_REJECT,
	PEER_DOWN_CEASE_CONFIG_CHANGE, PEER_DOWN_CEASE_COLLISION,   PEER_DOWN_CEASE_NO_RESOURCE,
	PEER_DOWN_CEASE_HARD_RESET,    PEER_DOWN_CEASE_BFD_DOWN,
};

#define CEASE_CAUSES (sizeof(bgp_cease_to_reset_cause) / sizeof(bgp_cease_to_reset_cause[0]))

/*
 * Multi-access round-robin: Bad Peer AS in either direction means the
 * speaker at this link-local is not this unnumbered peer.  Remember the
 * address on the configured peer (an accepted connection runs on a
 * doppelganger) so the round-robin skips it, with the AS its OPEN
 * announced if one arrived on this connection.
 */
static struct peer *bgp_nbr_conn_conf_peer(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	struct peer *conf_peer = peer_is_config_node(peer) ? peer : peer->doppelganger;

	if (!conf_peer || !peer_nbr_conn_multi(conf_peer))
		return NULL;

	if (sockunion_family(&connection->su) != AF_INET6 ||
	    !IN6_IS_ADDR_LINKLOCAL(&connection->su.sin6.sin6_addr))
		return NULL;

	return conf_peer;
}

static void bgp_nbr_conn_bad_peer_as(struct peer_connection *connection)
{
	struct peer *conf_peer = bgp_nbr_conn_conf_peer(connection);

	if (conf_peer)
		peer_nbr_conn_bad_add(conf_peer, &connection->su.sin6.sin6_addr,
				      connection->open_as);
}

/*
 * Multi-access: an OPEN from a neighbor on the Bad Peer AS list that
 * announces the AS it was rejected for is still not this peer.  With
 * another AS it is checked as usual (peer_nbr_conn_bad_open).  Only while
 * the session is down: an Established one is never touched.
 */
static bool bgp_nbr_conn_bad_open(struct peer_connection *connection, as_t remote_as)
{
	struct peer *conf_peer = bgp_nbr_conn_conf_peer(connection);

	if (!conf_peer || peer_established(conf_peer->connection) ||
	    !peer_nbr_conn_bad_open(conf_peer, &connection->su.sin6.sin6_addr, remote_as))
		return false;

	if (bgp_debug_neighbor_events(conf_peer))
		zlog_debug("%s [RR] %pSU still announces AS %u, rejecting it", conf_peer->host,
			   &connection->su, remote_as);
	return true;
}

/*
 * Creates a BGP Notify and appends it to the peer's output queue.
 *
 * This function attempts to write the packet from the thread it is called
 * from, to ensure the packet gets out ASAP.
 *
 * This function may be called from multiple threads. Since the function
 * modifies I/O buffer(s) in the peer, these are locked for the duration of the
 * call to prevent tampering from other threads.
 *
 * Delivery of the NOTIFICATION is attempted once and is best-effort. After
 * return, the peer structure *must* be reset; no assumptions about session
 * state are valid.
 *
 * @param peer
 * @param code      BGP error code
 * @param sub_code  BGP error subcode
 * @param data      Data portion
 * @param datalen   length of data portion
 */
static void bgp_notify_send_internal(struct peer_connection *connection,
				     uint8_t code, uint8_t sub_code,
				     uint8_t *data, size_t datalen,
				     bool use_curr)
{
	struct stream *s;
	struct peer *peer = connection->peer;
	bool hard_reset = bgp_notify_send_hard_reset(peer, code, sub_code);

	/* Lock I/O mutex to prevent other threads from pushing packets */
	frr_mutex_lock_autounlock(&connection->io_mtx);
	/* ============================================== */

	/* Allocate new stream. */
	s = stream_new(peer->max_packet_size);

	/* Make notify packet. */
	bgp_packet_set_marker(s, BGP_MSG_NOTIFY);

	/* Check if we should send Hard Reset Notification or not */
	if (hard_reset) {
		uint8_t *hard_reset_message = bgp_notify_encapsulate_hard_reset(
			code, sub_code, data, datalen);

		/* Hard Reset encapsulates another NOTIFICATION message
		 * in its data portion.
		 */
		stream_putc(s, BGP_NOTIFY_CEASE);
		stream_putc(s, BGP_NOTIFY_CEASE_HARD_RESET);
		stream_write(s, hard_reset_message, datalen + 2);

		XFREE(MTYPE_BGP_NOTIFICATION, hard_reset_message);
	} else {
		stream_putc(s, code);
		stream_putc(s, sub_code);
		if (data)
			stream_write(s, data, datalen);
	}

	/* Set BGP packet length. */
	bgp_packet_set_size(s);

	/* wipe output buffer */
	stream_fifo_clean(connection->obuf);

	/*
	 * If possible, store last packet for debugging purposes. This check is
	 * in place because we are sometimes called with a doppelganger peer,
	 * who tends to have a plethora of fields nulled out.
	 *
	 * Some callers should not attempt this - the io pthread for example
	 * should not touch internals of the peer struct.
	 */
	if (use_curr && connection->curr) {
		if (peer->last_reset_cause)
			stream_free(peer->last_reset_cause);
		peer->last_reset_cause = stream_dup(connection->curr);
	}

	/* For debug */
	{
		struct bgp_notify bgp_notify;
		int first = 0;
		size_t i;
		char c[4];

		bgp_notify.code = code;
		bgp_notify.subcode = sub_code;
		bgp_notify.data = NULL;
		bgp_notify.length = datalen * 3;
		bgp_notify.raw_data = data;

		peer->notify.code = bgp_notify.code;
		peer->notify.subcode = bgp_notify.subcode;
		peer->notify.length = datalen;
		peer->notify.hard_reset = hard_reset;

		if (bgp_notify.length && data) {
			bgp_notify.data = XMALLOC(MTYPE_BGP_NOTIFICATION,
						  bgp_notify.length);
			for (i = 0; i < datalen; i++)
				if (first) {
					snprintf(c, sizeof(c), " %02x",
						 data[i]);

					strlcat(bgp_notify.data, c,
						bgp_notify.length);

				} else {
					first = 1;
					snprintf(c, sizeof(c), "%02x", data[i]);

					strlcpy(bgp_notify.data, c,
						bgp_notify.length);
				}
		}
		bgp_notify_print(peer, &bgp_notify, "sending", hard_reset);

		if (bgp_notify.data) {
			if (data) {
				XFREE(MTYPE_BGP_NOTIFICATION,
				      peer->notify.data);
				peer->notify.data = XCALLOC(
					MTYPE_BGP_NOTIFICATION, datalen);
				memcpy(peer->notify.data, data, datalen);
			}

			XFREE(MTYPE_BGP_NOTIFICATION, bgp_notify.data);
			bgp_notify.length = 0;
		}
	}

	/*
	 * Flag Bad Peer AS for multi-access round-robin (cleared in
	 * bgp_stop).  Set it here rather than after the write: when both
	 * same-ASN speakers reject each other, the write often fails on a
	 * connection the other side has already reset.  Only main-thread
	 * callers (use_curr) send Bad Peer AS.
	 */
	if (use_curr && code == BGP_NOTIFY_OPEN_ERR && sub_code == BGP_NOTIFY_OPEN_BAD_PEER_AS) {
		if (peer_nbr_conn_multi(peer))
			peer->sent_bad_peer_as = true;
		bgp_nbr_conn_bad_peer_as(connection);
	}

	/* peer reset cause */
	if (code == BGP_NOTIFY_CEASE) {
		if (sub_code == BGP_NOTIFY_CEASE_ADMIN_SHUTDOWN)
			peer_set_last_reset(peer,
					    (CHECK_FLAG(peer->sflags, PEER_STATUS_RTT_SHUTDOWN)
						     ? PEER_DOWN_RTT_SHUTDOWN
						     : PEER_DOWN_USER_SHUTDOWN));
		else if (sub_code < CEASE_CAUSES)
			peer_set_last_reset(peer, bgp_cease_to_reset_cause[sub_code]);
		else
			peer_set_last_reset(peer, PEER_DOWN_CEASE_UNKNOWN);
	} else
		peer_set_last_reset(peer, PEER_DOWN_NOTIFY_SEND);

	/* Add packet to peer's output queue */
	stream_fifo_push(connection->obuf, s);

	/* If Graceful-Restart N-bit (Notification) is exchanged,
	 * and it's not a Hard Reset, let's retain the routes.
	 */
	if (bgp_has_graceful_restart_notification(peer) && !hard_reset &&
	    CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_MODE))
		SET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT | PEER_STATUS_NSF_NOTIFY);

	bgp_peer_gr_flags_update(peer);
	BGP_GR_ROUTER_DETECT_AND_SEND_CAPABILITY_TO_ZEBRA(peer->bgp,
							  peer->bgp->peer);

	bgp_write_notify(connection);
}

/*
 * Creates a BGP Notify and appends it to the peer's output queue.
 *
 * This function attempts to write the packet from the thread it is called
 * from, to ensure the packet gets out ASAP.
 *
 * @param peer
 * @param code      BGP error code
 * @param sub_code  BGP error subcode
 */
void bgp_notify_send(struct peer_connection *connection, uint8_t code,
		     uint8_t sub_code)
{
	bgp_notify_send_internal(connection, code, sub_code, NULL, 0, true);
}

/*
 * Enqueue notification; called from the main pthread, peer object access is ok.
 */
void bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
			       uint8_t sub_code, uint8_t *data, size_t datalen)
{
	bgp_notify_send_internal(connection, code, sub_code, data, datalen,
				 true);
}

/*
 * Send a Finite State Machine Error for an unexpected message of the given
 * type.
 *
 * RFC 6608 section 4: with the state specific subcodes, the Data field is a
 * 1-octet unsigned integer that indicates the type of the unexpected message.
 * No Data is defined for the Unspecified subcode, so none is sent with it.
 */
void bgp_notify_send_fsm_error(struct peer_connection *connection, uint8_t type)
{
	uint8_t sub_code = bgp_fsm_error_subcode(connection->status);

	if (sub_code == BGP_NOTIFY_FSM_ERR_SUBCODE_UNSPECIFIC)
		bgp_notify_send(connection, BGP_NOTIFY_FSM_ERR, sub_code);
	else
		bgp_notify_send_with_data(connection, BGP_NOTIFY_FSM_ERR, sub_code, &type, 1);
}

/*
 * For use by the io pthread, queueing a notification but avoiding access to
 * the peer object.
 */
void bgp_notify_io_invalid(struct peer_connection *connection, uint8_t code, uint8_t sub_code,
			   uint8_t *data, size_t datalen)
{
	bgp_notify_send_internal(connection, code, sub_code, data, datalen, false);
}

/*
 * Creates BGP Route Refresh packet and appends it to the peer's output queue.
 *
 * @param peer
 * @param afi               Address Family Identifier
 * @param safi              Subsequent Address Family Identifier
 * @param orf_type          Outbound Route Filtering type
 * @param when_to_refresh   Whether to refresh immediately or defer
 * @param remove            Whether to remove ORF for specified AFI/SAFI
 * @param subtype           BGP enhanced route refresh optional subtypes
 */
void bgp_route_refresh_send(struct peer_connection *connection, afi_t afi, safi_t safi,
			    uint8_t orf_type, uint8_t when_to_refresh, int remove, uint8_t subtype)
{
	struct peer *peer = connection->peer;
	struct stream *s;
	struct bgp_filter *filter;
	int orf_refresh = 0;
	iana_afi_t pkt_afi = IANA_AFI_IPV4;
	iana_safi_t pkt_safi = IANA_SAFI_UNICAST;

	if (DISABLE_BGP_ANNOUNCE)
		return;

	filter = &peer->filter[afi][safi];

	/* Convert AFI, SAFI to values for packet. */
	bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);

	/* Make BGP update packet. */
	if (!CHECK_FLAG(peer->cap, PEER_CAP_REFRESH_RCV))
		return;

	s = stream_new(peer->max_packet_size);

	bgp_packet_set_marker(s, BGP_MSG_ROUTE_REFRESH);

	/* Encode Route Refresh message. */
	stream_putw(s, pkt_afi);
	if (subtype)
		stream_putc(s, subtype);
	else
		stream_putc(s, 0);
	stream_putc(s, pkt_safi);

	if (orf_type == ORF_TYPE_PREFIX)
		if (remove || filter->plist[FILTER_IN].plist) {
			uint16_t orf_len;
			unsigned long orfp;

			orf_refresh = 1;
			stream_putc(s, when_to_refresh);
			stream_putc(s, orf_type);
			orfp = stream_get_endp(s);
			stream_putw(s, 0);

			if (remove) {
				UNSET_FLAG(peer->af_sflags[afi][safi],
					   PEER_STATUS_ORF_PREFIX_SEND);
				stream_putc(s, ORF_COMMON_PART_REMOVE_ALL);
				if (bgp_debug_neighbor_events(peer))
					zlog_debug(
						"%pBP sending REFRESH_REQ to remove ORF(%d) (%s) for afi/safi: %s/%s",
						peer, orf_type,
						(when_to_refresh ==
								 REFRESH_DEFER
							 ? "defer"
							 : "immediate"),
						iana_afi2str(pkt_afi),
						iana_safi2str(pkt_safi));
			} else {
				SET_FLAG(peer->af_sflags[afi][safi],
					 PEER_STATUS_ORF_PREFIX_SEND);
				prefix_bgp_orf_entry(
					s, filter->plist[FILTER_IN].plist,
					ORF_COMMON_PART_ADD,
					ORF_COMMON_PART_PERMIT,
					ORF_COMMON_PART_DENY);
				if (bgp_debug_neighbor_events(peer))
					zlog_debug(
						"%pBP sending REFRESH_REQ with pfxlist ORF(%d) (%s) for afi/safi: %s/%s",
						peer, orf_type,
						(when_to_refresh ==
								 REFRESH_DEFER
							 ? "defer"
							 : "immediate"),
						iana_afi2str(pkt_afi),
						iana_safi2str(pkt_safi));
			}

			/* Total ORF Entry Len. */
			orf_len = stream_get_endp(s) - orfp - 2;
			stream_putw_at(s, orfp, orf_len);
		}

	/* Set packet size. */
	bgp_packet_set_size(s);

	if (bgp_debug_neighbor_events(peer)) {
		if (!orf_refresh)
			zlog_debug(
				"%pBP sending REFRESH_REQ for afi/safi: %s/%s",
				peer, iana_afi2str(pkt_afi),
				iana_safi2str(pkt_safi));
	}

	/* Add packet to the peer. */
	bgp_packet_add(connection, s);

	bgp_writes_on(connection);
}

/*
 * Create a BGP Capability packet and append it to the peer's output queue.
 *
 * @param peer
 * @param afi              Address Family Identifier
 * @param safi             Subsequent Address Family Identifier
 * @param capability_code  BGP Capability Code
 * @param action           Set or Remove capability
 */
void bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
			 int capability_code, int action)
{
	struct peer *peer = connection->peer;
	struct stream *s;
	iana_afi_t pkt_afi = IANA_AFI_IPV4;
	iana_safi_t pkt_safi = IANA_SAFI_UNICAST;
	unsigned long cap_len;
	uint16_t len;
	uint32_t gr_restart_time;
	uint8_t addpath_afi_safi_count = 0;
	unsigned long number_of_orfs_p;
	uint8_t number_of_orfs = 0;
	const char *capability = lookup_msg(capcode_str, capability_code,
					    "Unknown");
	const char *hostname = cmd_hostname_get();
	const char *domainname = cmd_domainname_get();

	if (!peer_established(connection))
		return;

	if (!CHECK_FLAG(peer->cap, PEER_CAP_DYNAMIC_RCV) ||
	    !CHECK_FLAG(peer->cap, PEER_CAP_DYNAMIC_ADV))
		return;

	/* Convert AFI, SAFI to values for packet. */
	bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);

	s = stream_new(peer->max_packet_size);

	/* Make BGP update packet. */
	bgp_packet_set_marker(s, BGP_MSG_CAPABILITY);

	/* Encode MP_EXT capability. */
	switch (capability_code) {
	case CAPABILITY_CODE_LINK_LOCAL:
		stream_putc(s, action);
		stream_putc(s, CAPABILITY_CODE_LINK_LOCAL);
		stream_putc(s, 0);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP sending CAPABILITY has %s %s for afi/safi: %s/%s", peer,
				   action == CAPABILITY_ACTION_SET ? "Advertising" : "Removing",
				   capability, iana_afi2str(pkt_afi), iana_safi2str(pkt_safi));

		COND_FLAG(peer->cap, PEER_CAP_LINK_LOCAL_ADV, action == CAPABILITY_ACTION_SET);
		break;
	case CAPABILITY_CODE_SOFT_VERSION:
		stream_putc(s, action);
		stream_putc(s, CAPABILITY_CODE_SOFT_VERSION);
		cap_len = stream_get_endp(s);
		stream_putc(s, 0); /* Capability Length */

		/* The Capability Length SHOULD be no greater than 64.
		 * This is the limit to allow other capabilities as much
		 * space as they require.
		 */
		const char *soft_version = cmd_software_version_get();

		len = strlen(soft_version);
		if (len > BGP_MAX_SOFT_VERSION)
			len = BGP_MAX_SOFT_VERSION;

		if (peergroup_flag_check(peer, PEER_FLAG_CAPABILITY_SOFT_VERSION_OLD))
			stream_putc(s, len);
		stream_put(s, soft_version, len);

		/* Software Version capability Len. */
		len = stream_get_endp(s) - cap_len - 1;
		stream_putc_at(s, cap_len, len);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP sending CAPABILITY has %s %s for afi/safi: %s/%s",
				   peer,
				   action == CAPABILITY_ACTION_SET
					   ? "Advertising"
					   : "Removing",
				   capability, iana_afi2str(pkt_afi),
				   iana_safi2str(pkt_safi));

		COND_FLAG(peer->cap, PEER_CAP_SOFT_VERSION_ADV,
			  action == CAPABILITY_ACTION_SET);
		break;
	case CAPABILITY_CODE_MP:
		stream_putc(s, action);
		stream_putc(s, CAPABILITY_CODE_MP);
		stream_putc(s, CAPABILITY_CODE_MP_LEN);
		stream_putw(s, pkt_afi);
		stream_putc(s, 0);
		stream_putc(s, pkt_safi);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP sending CAPABILITY has %s %s for afi/safi: %s/%s",
				   peer,
				   action == CAPABILITY_ACTION_SET
					   ? "Advertising"
					   : "Removing",
				   capability, iana_afi2str(pkt_afi),
				   iana_safi2str(pkt_safi));
		break;
	case CAPABILITY_CODE_RESTART:
		stream_putc(s, action);
		stream_putc(s, CAPABILITY_CODE_RESTART);
		cap_len = stream_get_endp(s);
		stream_putc(s, 0);
		gr_restart_time = peer->bgp->restart_time;

		if (event_is_scheduled(peer->bgp->t_startup) || bgp_in_graceful_restart()) {
			SET_FLAG(gr_restart_time, GRACEFUL_RESTART_R_BIT);
			SET_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_R_BIT_ADV);
		}

		if (CHECK_FLAG(peer->bgp->flags,
			       BGP_FLAG_GRACEFUL_NOTIFICATION)) {
			SET_FLAG(gr_restart_time, GRACEFUL_RESTART_N_BIT);
			SET_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_N_BIT_ADV);
		}

		stream_putw(s, gr_restart_time);

		if (CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART)) {
			FOREACH_AFI_SAFI (afi, safi) {
				if (!peer->afc[afi][safi])
					continue;

				bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi,
							  &pkt_safi);
				stream_putw(s, pkt_afi);
				stream_putc(s, pkt_safi);
				if (CHECK_FLAG(peer->bgp->flags,
					       BGP_FLAG_GR_PRESERVE_FWD))
					stream_putc(s, GRACEFUL_RESTART_F_BIT);
				else
					stream_putc(s, 0);
			}
		}

		len = stream_get_endp(s) - cap_len - 1;
		stream_putc_at(s, cap_len, len);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP sending CAPABILITY has %s %s for afi/safi: %s/%s",
				   peer,
				   action == CAPABILITY_ACTION_SET
					   ? "Advertising"
					   : "Removing",
				   capability, iana_afi2str(pkt_afi),
				   iana_safi2str(pkt_safi));

		COND_FLAG(peer->cap, PEER_CAP_RESTART_ADV,
			  action == CAPABILITY_ACTION_SET);
		break;
	case CAPABILITY_CODE_LLGR:
		stream_putc(s, action);
		stream_putc(s, CAPABILITY_CODE_LLGR);
		cap_len = stream_get_endp(s);
		stream_putc(s, 0);

		FOREACH_AFI_SAFI (afi, safi) {
			if (!peer->afc[afi][safi])
				continue;

			bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi,
						  &pkt_safi);

			stream_putw(s, pkt_afi);
			stream_putc(s, pkt_safi);
			stream_putc(s, LLGR_F_BIT);
			stream_put3(s, peer->bgp->llgr_stale_time);

			SET_FLAG(peer->af_cap[afi][safi], PEER_CAP_LLGR_AF_ADV);
		}

		len = stream_get_endp(s) - cap_len - 1;
		stream_putc_at(s, cap_len, len);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP sending CAPABILITY has %s %s for afi/safi: %s/%s",
				   peer,
				   action == CAPABILITY_ACTION_SET
					   ? "Advertising"
					   : "Removing",
				   capability, iana_afi2str(pkt_afi),
				   iana_safi2str(pkt_safi));

		COND_FLAG(peer->cap, PEER_CAP_LLGR_ADV,
			  action == CAPABILITY_ACTION_SET);
		break;
	case CAPABILITY_CODE_PATHS_LIMIT:
		FOREACH_AFI_SAFI (afi, safi) {
			if (!peer->afc[afi][safi])
				continue;

			addpath_afi_safi_count++;
		}

		stream_putc(s, action);
		stream_putc(s, CAPABILITY_CODE_PATHS_LIMIT);
		stream_putc(s, CAPABILITY_CODE_PATHS_LIMIT_LEN *
				       addpath_afi_safi_count);

		FOREACH_AFI_SAFI (afi, safi) {
			if (!peer->afc[afi][safi])
				continue;

			bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi,
						  &pkt_safi);

			stream_putw(s, pkt_afi);
			stream_putc(s, pkt_safi);
			stream_putw(s,
				    peer->addpath_paths_limit[afi][safi].send);

			SET_FLAG(peer->af_cap[afi][safi],
				 PEER_CAP_PATHS_LIMIT_AF_ADV);

			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP sending CAPABILITY has %s %s for afi/safi: %s/%s, limit: %u",
					   peer,
					   action == CAPABILITY_ACTION_SET
						   ? "Advertising"
						   : "Removing",
					   capability, iana_afi2str(pkt_afi),
					   iana_safi2str(pkt_safi),
					   peer->addpath_paths_limit[afi][safi]
						   .send);
		}

		COND_FLAG(peer->cap, PEER_CAP_PATHS_LIMIT_ADV,
			  action == CAPABILITY_ACTION_SET);
		break;
	case CAPABILITY_CODE_ORF:
		/* Convert AFI, SAFI to values for packet. */
		bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);

		stream_putc(s, action);
		stream_putc(s, CAPABILITY_CODE_ORF);
		cap_len = stream_get_endp(s);
		stream_putc(s, 0);

		stream_putw(s, pkt_afi); /* Address Family Identifier */
		stream_putc(s, 0);	 /* Reserved */
		stream_putc(s,
			    pkt_safi); /* Subsequent Address Family Identifier */

		number_of_orfs_p =
			stream_get_endp(s); /* Number of ORFs pointer */
		stream_putc(s, 0);	    /* Number of ORFs */

		/* Address Prefix ORF */
		if (CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_ORF_PREFIX_SM) ||
		    CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_ORF_PREFIX_RM)) {
			stream_putc(s, ORF_TYPE_PREFIX);

			if (CHECK_FLAG(peer->af_flags[afi][safi],
				       PEER_FLAG_ORF_PREFIX_SM) &&
			    CHECK_FLAG(peer->af_flags[afi][safi],
				       PEER_FLAG_ORF_PREFIX_RM)) {
				SET_FLAG(peer->af_cap[afi][safi],
					 PEER_CAP_ORF_PREFIX_SM_ADV);
				SET_FLAG(peer->af_cap[afi][safi],
					 PEER_CAP_ORF_PREFIX_RM_ADV);
				stream_putc(s, ORF_MODE_BOTH);
			} else if (CHECK_FLAG(peer->af_flags[afi][safi],
					      PEER_FLAG_ORF_PREFIX_SM)) {
				SET_FLAG(peer->af_cap[afi][safi],
					 PEER_CAP_ORF_PREFIX_SM_ADV);
				UNSET_FLAG(peer->af_cap[afi][safi],
					   PEER_CAP_ORF_PREFIX_RM_ADV);
				stream_putc(s, ORF_MODE_SEND);
			} else {
				SET_FLAG(peer->af_cap[afi][safi],
					 PEER_CAP_ORF_PREFIX_RM_ADV);
				UNSET_FLAG(peer->af_cap[afi][safi],
					   PEER_CAP_ORF_PREFIX_SM_ADV);
				stream_putc(s, ORF_MODE_RECEIVE);
			}
			number_of_orfs++;
		} else {
			UNSET_FLAG(peer->af_cap[afi][safi],
				   PEER_CAP_ORF_PREFIX_SM_ADV);
			UNSET_FLAG(peer->af_cap[afi][safi],
				   PEER_CAP_ORF_PREFIX_RM_ADV);
		}

		/* Total Number of ORFs. */
		stream_putc_at(s, number_of_orfs_p, number_of_orfs);

		len = stream_get_endp(s) - cap_len - 1;
		stream_putc_at(s, cap_len, len);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP sending CAPABILITY has %s %s for afi/safi: %s/%s",
				   peer,
				   action == CAPABILITY_ACTION_SET
					   ? "Advertising"
					   : "Removing",
				   capability, iana_afi2str(pkt_afi),
				   iana_safi2str(pkt_safi));
		break;
	case CAPABILITY_CODE_FQDN:
		/* No hostname configured. If we never advertised one there is
		 * nothing to do. If we advertised one before (e.g. the hostname
		 * was later removed with `no hostname`), withdraw it so the peer
		 * drops the stale value instead of sending an empty FQDN that
		 * would be rejected as malformed.
		 */
		if (!hostname) {
			if (!CHECK_FLAG(peer->cap, PEER_CAP_HOSTNAME_ADV)) {
				stream_free(s);
				return;
			}
			action = CAPABILITY_ACTION_UNSET;
		}

		stream_putc(s, action);
		stream_putc(s, CAPABILITY_CODE_FQDN);
		cap_len = stream_get_endp(s);
		stream_putc(s, 0); /* Capability Length */

		if (action == CAPABILITY_ACTION_SET) {
			len = strlen(hostname);
			if (len > BGP_MAX_HOSTNAME)
				len = BGP_MAX_HOSTNAME;

			stream_putc(s, len);
			stream_put(s, hostname, len);

			if (domainname) {
				len = strlen(domainname);
				if (len > BGP_MAX_HOSTNAME)
					len = BGP_MAX_HOSTNAME;

				stream_putc(s, len);
				stream_put(s, domainname, len);
			} else
				stream_putc(s, 0);
		} else {
			/* CAPABILITY_CODE_MIN_FQDN_LEN is 2 bytes, so just to make
			 * sure we don't miss that at the receiving end...
			 */
			stream_putc(s, 0);
			stream_putc(s, 0);
		}

		len = stream_get_endp(s) - cap_len - 1;
		stream_putc_at(s, cap_len, len);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP sending CAPABILITY has %s %s for afi/safi: %s/%s",
				   peer,
				   action == CAPABILITY_ACTION_SET
					   ? "Advertising"
					   : "Removing",
				   capability, iana_afi2str(pkt_afi),
				   iana_safi2str(pkt_safi));

		COND_FLAG(peer->cap, PEER_CAP_HOSTNAME_ADV,
			  action == CAPABILITY_ACTION_SET);
		break;
	case CAPABILITY_CODE_REFRESH:
	case CAPABILITY_CODE_AS4:
	case CAPABILITY_CODE_DYNAMIC:
	case CAPABILITY_CODE_ADDPATH:
	case CAPABILITY_CODE_ENHANCED_RR:
	case CAPABILITY_CODE_EXT_MESSAGE:
		break;
	case CAPABILITY_CODE_ENHE:
		FOREACH_AFI_SAFI (afi, safi) {
			if (!peer->afc[afi][safi])
				continue;

			bgp_map_afi_safi_int2iana(afi, safi, &pkt_afi, &pkt_safi);

			if (bgp_connection_enhe_af_adv(connection, afi, safi)) {
				stream_putc(s, action);
				stream_putc(s, CAPABILITY_CODE_ENHE);
				stream_putc(s, CAPABILITY_CODE_ENHE_LEN);
				stream_putw(s, pkt_afi);
				stream_putw(s, pkt_safi);
				stream_putw(s, afi_int2iana(AFI_IP6));

				COND_FLAG(peer->af_cap[AFI_IP][safi], PEER_CAP_ENHE_AF_ADV,
					  action == CAPABILITY_ACTION_SET);

				if (CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ENHE_AF_RCV))
					COND_FLAG(peer->af_cap[afi][safi], PEER_CAP_ENHE_AF_NEGO,
						  action == CAPABILITY_ACTION_SET);
			}
		}
		COND_FLAG(peer->cap, PEER_CAP_ENHE_ADV, action == CAPABILITY_ACTION_SET);
		update_group_adjust_peer_afs(peer);
		bgp_announce_route_all(peer);
		break;
	case CAPABILITY_CODE_ROLE:
		stream_putc(s, action);
		stream_putc(s, CAPABILITY_CODE_ROLE);
		stream_putc(s, CAPABILITY_CODE_ROLE_LEN);
		stream_putc(s, peer->local_role);
		COND_FLAG(peer->cap, PEER_CAP_ROLE_ADV,
			  action == CAPABILITY_ACTION_SET);
		break;
	default:
		break;
	}

	/* Set packet size. */
	bgp_packet_set_size(s);

	/* Add packet to the peer. */
	bgp_packet_add(connection, s);

	bgp_writes_on(connection);
}

/* RFC1771 6.8 Connection collision detection. */
static int bgp_collision_detect(struct peer_connection *connection, struct in_addr remote_id)
{
	struct peer *new = connection->peer;
	struct peer *peer;
	struct peer_connection *other;

	/*
	 * Upon receipt of an OPEN message, the local system must examine
	 * all of its connections that are in the OpenConfirm state.  A BGP
	 * speaker may also examine connections in an OpenSent state if it
	 * knows the BGP Identifier of the peer by means outside of the
	 * protocol.  If among these connections there is a connection to a
	 * remote BGP speaker whose BGP Identifier equals the one in the
	 * OPEN message, then the local system performs the following
	 * collision resolution procedure:
	 */
	peer = new->doppelganger;
	if (peer == NULL)
		return 0;

	other = peer->connection;

	/*
	 * Do not accept the new connection while the existing one is being
	 * cleared.
	 */
	if (other->status == Clearing) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("New connection starting from %pI4 but a competing connection is already in clearing",
				   &remote_id.s_addr);
		bgp_notify_send(connection, BGP_NOTIFY_CEASE,
				BGP_NOTIFY_CEASE_COLLISION_RESOLUTION);
		return -1;
	}

	/*
	 * The existing connection is Established.  RFC 4724 Section 4.2 has
	 * the Receiving Speaker replace the previous session with the new one
	 * when it has not detected termination of the old TCP session.  That
	 * only holds if the peer has actually restarted.
	 *
	 * RFC 4724 Section 4.1 requires a restarting speaker to set the
	 * Restart State (R) bit in the Graceful Restart capability of its
	 * OPEN, so the R bit tells a restart apart from a simultaneous
	 * connection attempt whose accept() was merely processed late.
	 *
	 * The R bit alone is not enough, because a restarting speaker keeps
	 * setting it on every OPEN until its restart completes.  Both halves
	 * of a simultaneous open during a restart therefore carry it, and
	 * acting on the second one would replace the session the first one
	 * just brought up.  Only replace the Established session if that
	 * session was itself brought up by an OPEN without the R bit, which
	 * means it predates the restart and so is the stale session that
	 * RFC 4724 Section 4.2 is about.
	 *
	 * R bit set on the new OPEN, clear on the Established session:
	 *              the peer restarted and we did not notice the old TCP
	 *              session going away.  Close the previous session and
	 *              keep the new one, per RFC 4724 Section 4.2.
	 * Otherwise:   no restart to act on, so this is an ordinary collision.
	 *              Close the new connection and keep the Established
	 *              session, which is what the non-GR path already does.
	 */
	if (peer_established(other)) {
		if (CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_MODE) &&
		    CHECK_FLAG(new->cap, PEER_CAP_GRACEFUL_RESTART_R_BIT_RCV) &&
		    !CHECK_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_R_BIT_RCV)) {
			peer_set_last_reset(peer, PEER_DOWN_NSF_CLOSE_SESSION);

			if ((CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART) ||
			     CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART_HELPER)) &&
			    !peer->notify.hard_reset)
				SET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT);

			if (bgp_debug_neighbor_events(peer) ||
			    BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
				zlog_debug("%s: GR restart from %pI4 with R bit set, replacing established fd %d with new fd %d",
					   peer->host, &remote_id.s_addr, other->fd,
					   connection->fd);

			frrtrace(6, frr_bgp, gr_collision_detect, peer->host, other->fd,
				 connection->fd, peer->sflags, new->cap,
				 CHECK_FLAG(new->cap, PEER_CAP_GRACEFUL_RESTART_R_BIT_RCV));

			bgp_event_update(other, TCP_connection_closed);
			return 1;
		}

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("New connection starting from %pI4 but a competing connection is already established",
				   &remote_id.s_addr);
		bgp_notify_send(connection, BGP_NOTIFY_CEASE,
				BGP_NOTIFY_CEASE_COLLISION_RESOLUTION);
		return -1;
	}

	if ((other->status != OpenConfirm) &&
	    (other->status != OpenSent))
		return 0;

	/*
	 * 1. The BGP Identifier of the local system is
	 * compared to the BGP Identifier of the remote
	 * system (as specified in the OPEN message).
	 *
	 * If the BGP Identifiers of the peers
	 * involved in the connection collision
	 * are identical, then the connection
	 * initiated by the BGP speaker with the
	 * larger AS number is preserved.
	 */
	if (ntohl(peer->local_id.s_addr) < ntohl(remote_id.s_addr)
	    || (ntohl(peer->local_id.s_addr) == ntohl(remote_id.s_addr)
		&& peer->local_as < peer->as))
		if (bgp_peer_get_connection_direction(peer->connection) != CONNECTION_INCOMING) {
			/*
			 * 2. If the value of the local BGP
			 * Identifier is less than the remote one,
			 * the local system closes BGP connection
			 * that already exists (the one that is
			 * already in the OpenConfirm state),
			 * and accepts BGP connection initiated by
			 * the remote system.
			 */
			bgp_notify_send(other, BGP_NOTIFY_CEASE,
					BGP_NOTIFY_CEASE_COLLISION_RESOLUTION);
			return 1;
		} else {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("New Connection received, but existing connection from %pI4 will win collision detection so dropping this new connection",
					   &remote_id.s_addr);
			bgp_notify_send(connection, BGP_NOTIFY_CEASE,
					BGP_NOTIFY_CEASE_COLLISION_RESOLUTION);
			return -1;
		}
	else {
		if (ntohl(peer->local_id.s_addr) == ntohl(remote_id.s_addr)
		    && peer->local_as == peer->as)
			flog_err(EC_BGP_ROUTER_ID_SAME,
				 "Peer's router-id %pI4 is the same as ours",
				 &remote_id);

		/*
		 * 3. Otherwise, the local system closes newly
		 * created BGP connection (the one associated with the
		 * newly received OPEN message), and continues to use
		 * the existing one (the one that is already in the
		 * OpenConfirm state).
		 */
		if (bgp_peer_get_connection_direction(peer->connection) == CONNECTION_INCOMING) {
			bgp_notify_send(other, BGP_NOTIFY_CEASE,
					BGP_NOTIFY_CEASE_COLLISION_RESOLUTION);
			return 1;
		} else {
			bgp_notify_send(connection, BGP_NOTIFY_CEASE,
					BGP_NOTIFY_CEASE_COLLISION_RESOLUTION);
			return -1;
		}
	}
}

/* Packet processing routines ---------------------------------------------- */
/*
 * This is a family of functions designed to be called from
 * bgp_process_packet(). These functions all share similar behavior and should
 * adhere to the following invariants and restrictions:
 *
 * Return codes
 * ------------
 * The return code of any one of those functions should be one of the FSM event
 * codes specified in bgpd.h. If a NOTIFY was sent, this event code MUST be
 * BGP_Stop. Otherwise, the code SHOULD correspond to the function's expected
 * packet type. For example, bgp_open_receive() should return BGP_Stop upon
 * error and Receive_OPEN_message otherwise.
 *
 * If no action is necessary, the correct return code is BGP_PACKET_NOOP as
 * defined below.
 *
 * Side effects
 * ------------
 * - May send NOTIFY messages
 * - May not modify connection->status
 * - May not call bgp_event_update()
 */

#define BGP_PACKET_NOOP 0

/**
 * Process BGP OPEN message for peer.
 *
 * If any errors are encountered in the OPEN message, immediately sends NOTIFY
 * and returns BGP_Stop.
 *
 * @param connection
 * @param size size of the packet
 * @return as in summary
 */
static int bgp_open_receive(struct peer_connection *connection, bgp_size_t size)
{
	struct peer *peer = connection->peer;
	int ret;
	uint8_t version;
	uint16_t optlen;
	uint16_t holdtime;
	uint16_t send_holdtime;
	as_t remote_as;
	as_t as4 = 0, as4_be;
	struct in_addr remote_id;
	int mp_capability;
	uint8_t notify_data_remote_as[2];
	uint8_t notify_data_remote_as4[4];
	uint8_t notify_data_remote_id[4];
	uint8_t notify_data_holdtime[2];
	uint16_t length = size + BGP_HEADER_SIZE;

	/*
	 * RFC 8654: the Extended Message capability never applies to OPEN.
	 * An OPEN larger than the standard maximum (4096) is malformed and is
	 * rejected here regardless of any extended size already negotiated on
	 * this session, so the receive-path guard in bgp_io.c stays type-blind.
	 */
	if (size > BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE - BGP_HEADER_SIZE) {
		flog_err(EC_BGP_PKT_OPEN,
			 "%s: OPEN message size (%u bytes) exceeds the standard maximum",
			 peer->host, length);
		length = htons(length);
		bgp_notify_send_with_data(connection, BGP_NOTIFY_HEADER_ERR,
					  BGP_NOTIFY_HEADER_BAD_MESLEN, (uint8_t *)&length, 2);
		return BGP_Stop;
	}

	/* Parse open packet. */
	if (STREAM_READABLE(connection->curr) < BGP_OPEN_BODY_MIN_SIZE) {
		flog_err(EC_BGP_PKT_OPEN, "%s: OPEN message too short (%zu bytes, need %u)",
			 peer->host, STREAM_READABLE(connection->curr), BGP_OPEN_BODY_MIN_SIZE);
		length = htons(length);
		bgp_notify_send_with_data(connection, BGP_NOTIFY_HEADER_ERR,
					  BGP_NOTIFY_HEADER_BAD_MESLEN, (uint8_t *)&length, 2);
		return BGP_Stop;
	}

	version = stream_getc(connection->curr);
	memcpy(notify_data_remote_as, stream_pnt(connection->curr), 2);
	remote_as = stream_getw(connection->curr);
	memcpy(notify_data_holdtime, stream_pnt(connection->curr), 2);
	holdtime = stream_getw(connection->curr);
	memcpy(notify_data_remote_id, stream_pnt(connection->curr), 4);
	remote_id.s_addr = stream_get_ipv4(connection->curr);

	/* BEGIN to read the capability here, but dont do it yet */
	mp_capability = 0;
	optlen = stream_getc(connection->curr);

	/* If we previously had some more capabilities e.g.:
	 *   FQDN, SOFT_VERSION, we MUST clear the values we used
	 *   before, to avoid using stale data.
	 * Checking peer->cap is enough before checking for the real
	 * data, but we don't have this check everywhere in the code,
	 * thus let's clear the data here too before parsing the
	 * capabilities.
	 */
	if (peer->hostname)
		XFREE(MTYPE_BGP_PEER_HOST, peer->hostname);

	if (peer->domainname)
		XFREE(MTYPE_BGP_PEER_HOST, peer->domainname);

	if (peer->soft_version)
		XFREE(MTYPE_BGP_SOFT_VERSION, peer->soft_version);

	/* Extended Optional Parameters Length for BGP OPEN Message */
	UNSET_FLAG(peer->sflags, PEER_STATUS_EXT_OPT_PARAMS_LENGTH);
	if (optlen) {
		uint8_t opttype;

		if (STREAM_READABLE(connection->curr) < 1) {
			flog_err(
				EC_BGP_PKT_OPEN,
				"%s: stream does not have enough bytes for extended optional parameters",
				peer->host);
			bgp_notify_send(connection, BGP_NOTIFY_OPEN_ERR,
					BGP_NOTIFY_OPEN_MALFORMED_ATTR);
			return BGP_Stop;
		}

		opttype = stream_getc(connection->curr);
		if (opttype == BGP_OPEN_NON_EXT_OPT_TYPE_EXTENDED_LENGTH) {
			if (STREAM_READABLE(connection->curr) < 2) {
				flog_err(
					EC_BGP_PKT_OPEN,
					"%s: stream does not have enough bytes to read the extended optional parameters optlen",
					peer->host);
				bgp_notify_send(connection, BGP_NOTIFY_OPEN_ERR,
						BGP_NOTIFY_OPEN_MALFORMED_ATTR);
				return BGP_Stop;
			}
			optlen = stream_getw(connection->curr);
			SET_FLAG(peer->sflags,
				 PEER_STATUS_EXT_OPT_PARAMS_LENGTH);
		} else {
			/* RFC 9072: the extended format is in use only when the
			 * Non-Ext OP Type octet is 255. A non-zero one-octet
			 * length with any other type is a regular (non-extended)
			 * OPEN message, and the octet we just read is the Type
			 * field of the first Optional Parameter (type 255 is
			 * reserved and never a bona fide parameter type). Rewind
			 * so it is parsed as part of the Optional Parameters
			 * rather than being consumed here.
			 */
			stream_rewind_getp(connection->curr, 1);
		}
	}

	/* Receive OPEN message log  */
	if (bgp_debug_neighbor_events(peer))
		zlog_debug(
			"%s rcv OPEN%s, version %d, remote-as (in open) %u, holdtime %d, id %pI4",
			peer->host,
			CHECK_FLAG(peer->sflags,
				   PEER_STATUS_EXT_OPT_PARAMS_LENGTH)
				? " (Extended)"
				: "",
			version, remote_as, holdtime, &remote_id);

	if (optlen != 0) {
		/* If not enough bytes, it is an error. */
		if (STREAM_READABLE(connection->curr) < optlen) {
			flog_err(EC_BGP_PKT_OPEN,
				 "%s: stream has not enough bytes (%u)",
				 peer->host, optlen);
			bgp_notify_send(connection, BGP_NOTIFY_OPEN_ERR,
					BGP_NOTIFY_OPEN_MALFORMED_ATTR);
			return BGP_Stop;
		}

		/* We need the as4 capability value *right now* because
		 * if it is there, we have not got the remote_as yet, and
		 * without
		 * that we do not know which peer is connecting to us now.
		 */
		as4 = peek_for_as4_capability(connection, optlen);
	}

	as4_be = htonl(as4);
	memcpy(notify_data_remote_as4, &as4_be, 4);

	/* Just in case we have a silly peer who sends AS4 capability set to 0
	 */
	if (CHECK_FLAG(peer->cap, PEER_CAP_AS4_RCV) && as4 == BGP_AS_ZERO) {
		flog_err(EC_BGP_PKT_OPEN,
			 "%s bad OPEN, got AS4 capability, but AS4 set to 0",
			 peer->host);
		bgp_notify_send_with_data(connection, BGP_NOTIFY_OPEN_ERR,
					  BGP_NOTIFY_OPEN_BAD_PEER_AS,
					  notify_data_remote_as4, 4);
		return BGP_Stop;
	}

	/* Codification of AS 0 Processing */
	if (remote_as == BGP_AS_ZERO) {
		flog_err(EC_BGP_PKT_OPEN, "%s bad OPEN, got AS set to 0",
			 peer->host);
		bgp_notify_send(connection, BGP_NOTIFY_OPEN_ERR,
				BGP_NOTIFY_OPEN_BAD_PEER_AS);
		return BGP_Stop;
	}

	if (remote_as == BGP_AS_TRANS) {
		/* Take the AS4 from the capability.  We must have received the
		 * capability now!  Otherwise we have a asn16 peer who uses
		 * BGP_AS_TRANS, for some unknown reason.
		 */
		if (as4 == BGP_AS_TRANS) {
			flog_err(
				EC_BGP_PKT_OPEN,
				"%s [AS4] NEW speaker using AS_TRANS for AS4, not allowed",
				peer->host);
			bgp_notify_send_with_data(connection,
						  BGP_NOTIFY_OPEN_ERR,
						  BGP_NOTIFY_OPEN_BAD_PEER_AS,
						  notify_data_remote_as4, 4);
			return BGP_Stop;
		}

		if (as4 == BGP_AS_ZERO && BGP_DEBUG(as4, AS4))
			zlog_debug(
				"%s [AS4] OPEN remote_as is AS_TRANS, but no AS4. Odd, but proceeding.",
				peer->host);
		else if (as4 < BGP_AS_MAX && BGP_DEBUG(as4, AS4))
			zlog_debug(
				"%s [AS4] OPEN remote_as is AS_TRANS, but AS4 (%u) fits in 2-bytes, very odd peer.",
				peer->host, as4);
		if (as4 != BGP_AS_ZERO)
			remote_as = as4;
	} else {
		/* We may have a partner with AS4 who has an asno < BGP_AS_MAX
		 */
		/* If we have got the capability, peer->as4cap must match
		 * remote_as */
		if (CHECK_FLAG(peer->cap, PEER_CAP_AS4_RCV)
		    && as4 != remote_as) {
			/* raise error, log this, close session */
			flog_err(
				EC_BGP_PKT_OPEN,
				"%s bad OPEN, got AS4 capability, but remote_as %u mismatch with 16bit 'myasn' %u in open",
				peer->host, as4, remote_as);
			bgp_notify_send_with_data(connection,
						  BGP_NOTIFY_OPEN_ERR,
						  BGP_NOTIFY_OPEN_BAD_PEER_AS,
						  notify_data_remote_as4, 4);
			return BGP_Stop;
		}
	}

	connection->open_as = remote_as;

	/* rfc6286:
	 * If the BGP Identifier field of the OPEN message
	 * is zero, or if it is the same as the BGP Identifier
	 * of the local BGP speaker and the message is from an
	 * internal peer, then the Error Subcode is set to
	 * "Bad BGP Identifier".
	 */
	if (remote_id.s_addr == INADDR_ANY
	    || (peer->sort == BGP_PEER_IBGP
		&& ntohl(peer->local_id.s_addr) == ntohl(remote_id.s_addr))) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s bad OPEN, wrong router identifier %pI4",
				   peer->host, &remote_id);
		bgp_notify_send_with_data(connection, BGP_NOTIFY_OPEN_ERR,
					  BGP_NOTIFY_OPEN_BAD_BGP_IDENT,
					  notify_data_remote_id, 4);
		return BGP_Stop;
	}

	/* Peer BGP version check. */
	if (version != BGP_VERSION_4) {
		uint16_t maxver = htons(BGP_VERSION_4);
		/* XXX this reply may not be correct if version < 4  XXX */
		if (bgp_debug_neighbor_events(peer))
			zlog_debug(
				"%s bad protocol version, remote requested %d, local request %d",
				peer->host, version, BGP_VERSION_4);
		/* Data must be in network byte order here */
		bgp_notify_send_with_data(connection, BGP_NOTIFY_OPEN_ERR,
					  BGP_NOTIFY_OPEN_UNSUP_VERSION,
					  (uint8_t *)&maxver, 2);
		return BGP_Stop;
	}

	/* Check neighbor as number. */
	if (peer->as_type == AS_UNSPECIFIED) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug(
				"%s bad OPEN, remote AS is unspecified currently",
				peer->host);
		bgp_notify_send_with_data(connection, BGP_NOTIFY_OPEN_ERR,
					  BGP_NOTIFY_OPEN_BAD_PEER_AS,
					  notify_data_remote_as, 2);
		return BGP_Stop;
	} else if (CHECK_FLAG(peer->as_type, AS_AUTO)) {
		/* Same AS bgp_open_send() puts in My Autonomous System. */
		as_t local_as = peer->change_local_as ? peer->change_local_as : peer->local_as;

		if (remote_as == local_as) {
			peer->as = local_as;
			SET_FLAG(peer->as_type, AS_INTERNAL);
			UNSET_FLAG(peer->as_type, AS_EXTERNAL);
		} else {
			peer->as = remote_as;
			SET_FLAG(peer->as_type, AS_EXTERNAL);
			UNSET_FLAG(peer->as_type, AS_INTERNAL);
		}
		(void)peer_sort(peer);
	} else if (peer->as_type == AS_INTERNAL) {
		as_t local_as = peer->change_local_as ? peer->change_local_as : peer->bgp->as;

		if (remote_as != local_as) {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug(
					"%s bad OPEN, remote AS is %u, internal specified",
					peer->host, remote_as);
			bgp_notify_send_with_data(connection,
						  BGP_NOTIFY_OPEN_ERR,
						  BGP_NOTIFY_OPEN_BAD_PEER_AS,
						  notify_data_remote_as, 2);
			return BGP_Stop;
		}
		peer->as = peer->change_local_as ? peer->change_local_as : peer->local_as;
	} else if (peer->as_type == AS_EXTERNAL) {
		if (remote_as == peer->bgp->as) {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug(
					"%s bad OPEN, remote AS is %u, external specified",
					peer->host, remote_as);
			bgp_notify_send_with_data(connection,
						  BGP_NOTIFY_OPEN_ERR,
						  BGP_NOTIFY_OPEN_BAD_PEER_AS,
						  notify_data_remote_as, 2);
			return BGP_Stop;
		}
		peer->as = remote_as;
	} else if ((peer->as_type == AS_SPECIFIED) && (remote_as != peer->as)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s bad OPEN, remote AS is %u, expected %u",
				   peer->host, remote_as, peer->as);
		bgp_notify_send_with_data(connection, BGP_NOTIFY_OPEN_ERR,
					  BGP_NOTIFY_OPEN_BAD_PEER_AS,
					  notify_data_remote_as, 2);
		return BGP_Stop;
	}

	if (bgp_nbr_conn_bad_open(connection, remote_as)) {
		bgp_notify_send(connection, BGP_NOTIFY_CEASE, BGP_NOTIFY_CEASE_CONNECT_REJECT);
		return BGP_Stop;
	}

	/* If another side disabled sending Software Version capability,
	 * we MUST drop the previous from showing in the outputs to avoid
	 * stale information and due to security reasons.
	 */
	if (peer->soft_version)
		XFREE(MTYPE_BGP_SOFT_VERSION, peer->soft_version);

	/* Open option part parse.  This has to happen before collision
	 * detection so that the Graceful Restart R bit from this OPEN is
	 * available to tell a real restart apart from a late colliding
	 * connection.
	 */
	if (optlen != 0) {
		if (bgp_open_option_parse(connection, optlen, &mp_capability) < 0)
			return BGP_Stop;
	} else {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s rcvd OPEN w/ OPTION parameter len: 0",
				   peer->host);
	}

	/*
	 * When collision is detected and this peer is closed.
	 * Return immediately.
	 */
	ret = bgp_collision_detect(connection, remote_id);
	if (ret < 0)
		return BGP_Stop;

	/* Get sockname. */
	if (bgp_getsockname(connection) < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "%s: bgp_getsockname() failed for peer: %s",
			     __func__, peer->host);
		return BGP_Stop;
	}

	/* Set remote router-id */
	peer->remote_id = remote_id;

	/* From the rfc: Upon receipt of an OPEN message, a BGP speaker MUST
	   calculate the value of the Hold Timer by using the smaller of its
	   configured Hold Time and the Hold Time received in the OPEN message.
	   The Hold Time MUST be either zero or at least three seconds.  An
	   implementation may reject connections on the basis of the Hold Time.
	   */

	if (holdtime < 3 && holdtime != 0) {
		bgp_notify_send_with_data(connection, BGP_NOTIFY_OPEN_ERR,
					  BGP_NOTIFY_OPEN_UNACEP_HOLDTIME,
					  notify_data_holdtime, 2);
		return BGP_Stop;
	}

	/* Send notification message when Hold Time received in the OPEN message
	 * is smaller than configured minimum Hold Time. */
	if (holdtime < peer->bgp->default_min_holdtime
	    && peer->bgp->default_min_holdtime != 0) {
		bgp_notify_send_with_data(connection, BGP_NOTIFY_OPEN_ERR,
					  BGP_NOTIFY_OPEN_UNACEP_HOLDTIME,
					  notify_data_holdtime, 2);
		return BGP_Stop;
	}

	/* From the rfc: A reasonable maximum time between KEEPALIVE messages
	   would be one third of the Hold Time interval.  KEEPALIVE messages
	   MUST NOT be sent more frequently than one per second.  An
	   implementation MAY adjust the rate at which it sends KEEPALIVE
	   messages as a function of the Hold Time interval. */

	if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER))
		send_holdtime = peer->holdtime;
	else
		send_holdtime = peer->bgp->default_holdtime;

	if (holdtime < send_holdtime)
		peer->v_holdtime = holdtime;
	else
		peer->v_holdtime = send_holdtime;

	/* Set effective keepalive to 1/3 the effective holdtime.
	 * Use configured keeplive when < effective keepalive.
	 */
	peer->v_keepalive = peer->v_holdtime / 3;
	if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER)) {
		if (peer->keepalive && peer->keepalive < peer->v_keepalive)
			peer->v_keepalive = peer->keepalive;
	} else {
		if (peer->bgp->default_keepalive
		    && peer->bgp->default_keepalive < peer->v_keepalive)
			peer->v_keepalive = peer->bgp->default_keepalive;
	}

	/*
	 * RFC 9234: check that roles are corresponding to each other. This
	 * must be done also for an OPEN without optional parameters, which
	 * cannot carry the Role capability.
	 */
	if (bgp_role_violation(connection))
		return BGP_Stop;

	/*
	 * Assume that the peer supports the locally configured set of
	 * AFI/SAFIs if the peer did not send us any Mulitiprotocol
	 * capabilities, or if 'override-capability' is configured.
	 */
	if (!mp_capability
	    || CHECK_FLAG(peer->flags, PEER_FLAG_OVERRIDE_CAPABILITY)) {
		peer->afc_nego[AFI_IP][SAFI_UNICAST] =
			peer->afc[AFI_IP][SAFI_UNICAST];
		peer->afc_nego[AFI_IP][SAFI_MULTICAST] =
			peer->afc[AFI_IP][SAFI_MULTICAST];
		peer->afc_nego[AFI_IP][SAFI_LABELED_UNICAST] =
			peer->afc[AFI_IP][SAFI_LABELED_UNICAST];
		peer->afc_nego[AFI_IP][SAFI_FLOWSPEC] =
			peer->afc[AFI_IP][SAFI_FLOWSPEC];
		peer->afc_nego[AFI_IP6][SAFI_UNICAST] =
			peer->afc[AFI_IP6][SAFI_UNICAST];
		peer->afc_nego[AFI_IP6][SAFI_MULTICAST] =
			peer->afc[AFI_IP6][SAFI_MULTICAST];
		peer->afc_nego[AFI_IP6][SAFI_LABELED_UNICAST] =
			peer->afc[AFI_IP6][SAFI_LABELED_UNICAST];
		peer->afc_nego[AFI_L2VPN][SAFI_EVPN] =
			peer->afc[AFI_L2VPN][SAFI_EVPN];
		peer->afc_nego[AFI_IP6][SAFI_FLOWSPEC] =
			peer->afc[AFI_IP6][SAFI_FLOWSPEC];
	}

	/* Verify valid local address present based on negotiated
	 * address-families. */
	if (peer->afc_nego[AFI_IP][SAFI_UNICAST]
	    || peer->afc_nego[AFI_IP][SAFI_LABELED_UNICAST]
	    || peer->afc_nego[AFI_IP][SAFI_MULTICAST]
	    || peer->afc_nego[AFI_IP][SAFI_MPLS_VPN]
	    || peer->afc_nego[AFI_IP][SAFI_ENCAP]) {
		if (peer->nexthop.v4.s_addr == INADDR_ANY) {
#if defined(HAVE_CUMULUS)
			zlog_warn("%s: No local IPv4 addr, BGP routing may not work",
				  peer->host);
#endif
		}
	}
	if (peer->afc_nego[AFI_IP6][SAFI_UNICAST]
	    || peer->afc_nego[AFI_IP6][SAFI_LABELED_UNICAST]
	    || peer->afc_nego[AFI_IP6][SAFI_MULTICAST]
	    || peer->afc_nego[AFI_IP6][SAFI_MPLS_VPN]
	    || peer->afc_nego[AFI_IP6][SAFI_ENCAP]) {
		if (IN6_IS_ADDR_UNSPECIFIED(&peer->nexthop.v6_global) &&
		    !bm->v6_with_v4_nexthops) {
			flog_err(EC_BGP_SND_FAIL,
"%s: No local IPv6 address, and zebra does not support V6 routing with v4 nexthops, BGP routing for V6 will not work",
				 peer->host);
			bgp_notify_send(connection, BGP_NOTIFY_CEASE,
					BGP_NOTIFY_SUBCODE_UNSPECIFIC);
			return BGP_Stop;
		}
	}
	peer->rtt = sockopt_tcp_rtt(connection->fd);

	return Receive_OPEN_message;
}

/**
 * Process BGP KEEPALIVE message for peer.
 *
 * @param connection
 * @param size size of the packet
 * @return as in summary
 */
static int bgp_keepalive_receive(struct peer_connection *connection, bgp_size_t size)
{
	struct peer *peer = connection->peer;
	uint16_t length = size + BGP_HEADER_SIZE;

	/*
	 * RFC 8654: the Extended Message capability never applies to KEEPALIVE,
	 * which stays capped at the standard maximum (4096) even after an
	 * extended size has been negotiated for this session.
	 */
	if (size > BGP_STANDARD_MESSAGE_MAX_PACKET_SIZE - BGP_HEADER_SIZE) {
		flog_err(EC_BGP_KEEP_RCV,
			 "%s: KEEPALIVE message size (%u bytes) exceeds the standard maximum",
			 peer->host, length);
		length = htons(length);
		bgp_notify_send_with_data(connection, BGP_NOTIFY_HEADER_ERR,
					  BGP_NOTIFY_HEADER_BAD_MESLEN, (uint8_t *)&length, 2);
		return BGP_Stop;
	}

	if (bgp_debug_keepalive(peer))
		zlog_debug("%s KEEPALIVE rcvd", peer->host);

	peer->rtt = sockopt_tcp_rtt(connection->fd);

	/* If the peer's RTT is higher than expected, shutdown
	 * the peer automatically.
	 */
	if (!CHECK_FLAG(peer->flags, PEER_FLAG_RTT_SHUTDOWN))
		return Receive_KEEPALIVE_message;

	if (peer->rtt > peer->rtt_expected) {
		peer->rtt_keepalive_rcv++;

		if (peer->rtt_keepalive_rcv > peer->rtt_keepalive_conf) {
			char rtt_shutdown_reason[BUFSIZ] = {};

			snprintfrr(
				rtt_shutdown_reason,
				sizeof(rtt_shutdown_reason),
				"shutdown due to high round-trip-time (%dms > %dms, hit %u times)",
				peer->rtt, peer->rtt_expected,
				peer->rtt_keepalive_rcv);
			zlog_warn("%s %s", peer->host, rtt_shutdown_reason);
			SET_FLAG(peer->sflags, PEER_STATUS_RTT_SHUTDOWN);
			peer_tx_shutdown_message_set(peer, rtt_shutdown_reason);
			peer_flag_set(peer, PEER_FLAG_SHUTDOWN);
		}
	} else {
		if (peer->rtt_keepalive_rcv)
			peer->rtt_keepalive_rcv--;
	}

	return Receive_KEEPALIVE_message;
}

static void bgp_refresh_stalepath_timer_expire(struct event *event)
{
	struct peer_af *paf;

	paf = EVENT_ARG(event);

	afi_t afi = paf->afi;
	safi_t safi = paf->safi;
	struct peer *peer = paf->peer;

	UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_ENHANCED_REFRESH);
	bgp_clear_stale_route(peer, afi, safi);

	if (bgp_debug_neighbor_events(peer))
		zlog_debug(
			"%pBP route-refresh (BoRR) timer expired for afi/safi: %d/%d",
			peer, afi, safi);

	bgp_timer_set(peer->connection);
}

static void bgp_update_receive_eor(struct peer_connection *connection, afi_t afi, safi_t safi)
{
	struct peer *peer = connection->peer;
	struct bgp *bgp = peer->bgp;
	struct vrf *vrf = vrf_lookup_by_id(bgp->vrf_id);

	zlog_info("%s: rcvd End-of-RIB for %s from %s in vrf %s", __func__,
		  get_afi_safi_str(afi, safi, false), peer->host,
		  vrf ? vrf->name : VRF_DEFAULT_NAME);
	frrtrace(4, frr_bgp, eor_received, bgp->name_pretty, afi, safi, peer->host);

	/* End-of-RIB received */
	if (!CHECK_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_EOR_RECEIVED)) {
		SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_EOR_RECEIVED);

		/* update-delay related processing */
		bgp_update_explicit_eors(connection);

		/* graceful-restart related processing */
		UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR);

		if ((event_is_scheduled(bgp->t_startup) || bgp_in_graceful_restart() ||
		     BGP_MULTIHOP_GR_PENDING(bgp, afi, safi)) &&
		    bgp_gr_supported_for_afi_safi(afi, safi)) {
			struct graceful_restart_info *gr_info;

			gr_info = &(bgp->gr_info[afi][safi]);
			if (!gr_info->select_defer_over ||
			    BGP_MULTIHOP_GR_PENDING(bgp, afi, safi)) {
				if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
					zlog_debug("%s: check for deferred path-selection",
						   bgp->name_pretty);
				frrtrace(4, frr_bgp, gr_eors, bgp->name_pretty, afi, safi, 6);
				bgp_gr_check_path_select(bgp, afi, safi);
			}
		}
	}

	/* NSF delete stale route */
	if (peer->nsf[afi][safi])
		bgp_clear_stale_route(peer, afi, safi);

	if (event_is_scheduled(peer->connection->t_gr_stale)) {
		afi_t tafi;
		safi_t tsafi;
		bool pending = false;

		FOREACH_AFI_SAFI_NSF (tafi, tsafi) {
			if (peer->nsf[tafi][tsafi] &&
			    !CHECK_FLAG(peer->af_sflags[tafi][tsafi], PEER_STATUS_EOR_RECEIVED)) {
				pending = true;
				break;
			}
		}

		if (!pending) {
			/*
			 * Every NSF AFI/SAFI has sent EOR; each one was
			 * already stale-cleared above when its EOR arrived.
			 * Cancel t_gr_stale so we do not repeat those full
			 * table walks when the timer fires.
			 */
			event_cancel(&peer->connection->t_gr_stale);
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP stalepath timer stopped - all EORs received",
					   peer);
		}
	}
}

/**
 * Process BGP UPDATE message for peer.
 *
 * Parses UPDATE and creates attribute object.
 *
 * @param connection
 * @param size size of the packet
 * @return as in summary
 */
static int bgp_update_receive(struct peer_connection *connection, bgp_size_t size)
{
	struct peer *peer = connection->peer;
	int ret, nlri_ret;
	uint8_t *end;
	struct stream *s;
	struct attr attr;
	uint8_t mp_nexthop_len;
	bgp_size_t attribute_len;
	bgp_size_t update_len;
	bgp_size_t withdraw_len;
	enum NLRI_TYPES {
		NLRI_WITHDRAW,
		NLRI_MP_WITHDRAW,
		NLRI_UPDATE,
		NLRI_MP_UPDATE,
		NLRI_TYPE_MAX
	};
	struct bgp_nlri nlris[NLRI_TYPE_MAX];

	/* Status must be Established. */
	if (!peer_established(connection)) {
		flog_err(EC_BGP_INVALID_STATUS, "%s [FSM] Update packet received under status %s",
			 peer->host, lookup_msg(bgp_status_msg, connection->status, NULL));
		bgp_notify_send_fsm_error(connection, BGP_MSG_UPDATE);
		return BGP_Stop;
	}

	/* Set initial values. */
	memset(&attr, 0, sizeof(attr));
	attr.label_index = BGP_INVALID_LABEL_INDEX;
	attr.label = MPLS_INVALID_LABEL;
	memset(&nlris, 0, sizeof(nlris));
	bm->rcvd_attr_str[0] = '\0';
	bm->rcvd_attr_printed = false;

	s = connection->curr;
	end = stream_pnt(s) + size;

	/* RFC1771 6.3 If the Unfeasible Routes Length or Total Attribute
	   Length is too large (i.e., if Unfeasible Routes Length + Total
	   Attribute Length + 23 exceeds the message Length), then the Error
	   Subcode is set to Malformed Attribute List.  */
	if (stream_pnt(s) + 2 > end) {
		flog_err(EC_BGP_UPDATE_RCV,
			 "%s [Error] Update packet error (packet length is short for unfeasible length)",
			 peer->host);
		bgp_notify_send(connection, BGP_NOTIFY_UPDATE_ERR,
				BGP_NOTIFY_UPDATE_MAL_ATTR);
		return BGP_Stop;
	}

	/* Unfeasible Route Length. */
	withdraw_len = stream_getw(s);

	/* Unfeasible Route Length check. */
	if (stream_pnt(s) + withdraw_len > end) {
		flog_err(EC_BGP_UPDATE_RCV,
			 "%s [Error] Update packet error (packet unfeasible length overflow %d)",
			 peer->host, withdraw_len);
		bgp_notify_send(connection, BGP_NOTIFY_UPDATE_ERR,
				BGP_NOTIFY_UPDATE_MAL_ATTR);
		return BGP_Stop;
	}

	/* Unfeasible Route packet format check. */
	if (withdraw_len > 0) {
		nlris[NLRI_WITHDRAW].afi = AFI_IP;
		nlris[NLRI_WITHDRAW].safi = SAFI_UNICAST;
		nlris[NLRI_WITHDRAW].nlri = stream_pnt(s);
		nlris[NLRI_WITHDRAW].length = withdraw_len;
		stream_forward_getp(s, withdraw_len);
	}

	/* Attribute total length check. */
	if (stream_pnt(s) + 2 > end) {
		flog_warn(
			EC_BGP_UPDATE_PACKET_SHORT,
			"%s [Error] Packet Error (update packet is short for attribute length)",
			peer->host);
		bgp_notify_send(connection, BGP_NOTIFY_UPDATE_ERR, BGP_NOTIFY_UPDATE_MAL_ATTR);
		return BGP_Stop;
	}

	/* Fetch attribute total length. */
	attribute_len = stream_getw(s);

	/* Attribute length check. */
	if (stream_pnt(s) + attribute_len > end) {
		flog_warn(
			EC_BGP_UPDATE_PACKET_LONG,
			"%s [Error] Packet Error (update packet attribute length overflow %d)",
			peer->host, attribute_len);
		bgp_notify_send(connection, BGP_NOTIFY_UPDATE_ERR,
				BGP_NOTIFY_UPDATE_MAL_ATTR);
		return BGP_Stop;
	}

	/* Certain attribute parsing errors should not be considered bad enough
	 * to reset the session for, most particularly any partial/optional
	 * attributes that have 'tunneled' over speakers that don't understand
	 * them. Instead we withdraw only the prefix concerned.
	 *
	 * Complicates the flow a little though..
	 */
	enum bgp_attr_parse_ret attr_parse_ret = BGP_ATTR_PARSE_PROCEED;
/* This define morphs the update case into a withdraw when lower levels
 * have signalled an error condition where this is best.
 */
#define NLRI_ATTR_ARG                                                                             \
	((attr_parse_ret != BGP_ATTR_PARSE_WITHDRAW &&                                            \
	  attr_parse_ret != BGP_ATTR_PARSE_WITHDRAW_IGNORE)                                       \
		 ? &attr                                                                          \
		 : NULL)

	update_len = end - stream_pnt(s) - attribute_len;

	/* Parse attribute when it exists. */
	if (attribute_len) {
		attr_parse_ret = bgp_attr_parse(connection, &attr, attribute_len,
						&nlris[NLRI_MP_UPDATE], &nlris[NLRI_MP_WITHDRAW],
						update_len > 0);
		if (attr_parse_ret == BGP_ATTR_PARSE_ERROR) {
			bgp_attr_unintern_sub(&attr);
			return BGP_Stop;
		}
	}

	/* Logging the attribute. */
	if (attr_parse_ret == BGP_ATTR_PARSE_WITHDRAW ||
	    attr_parse_ret == BGP_ATTR_PARSE_WITHDRAW_IGNORE || BGP_DEBUG(update, UPDATE_IN) ||
	    BGP_DEBUG(update, UPDATE_PREFIX)) {
		ret = bgp_dump_attr(&attr, bm->rcvd_attr_str, sizeof(bm->rcvd_attr_str));

		if (attr_parse_ret == BGP_ATTR_PARSE_WITHDRAW ||
		    attr_parse_ret == BGP_ATTR_PARSE_WITHDRAW_IGNORE) {
			peer->stat_pfx_withdraw++;
			if (attr_parse_ret == BGP_ATTR_PARSE_WITHDRAW)
				flog_err(EC_BGP_UPDATE_RCV,
					 "%pBP rcvd UPDATE with errors in attr(s)!! Withdrawing route.",
					 peer);
		}

		if (ret && bgp_debug_update(peer, NULL, NULL, 1) &&
		    BGP_DEBUG(update, UPDATE_DETAIL)) {
			zlog_debug("%pBP rcvd UPDATE w/ attr: %s", peer, bm->rcvd_attr_str);
			bm->rcvd_attr_printed = true;
		}
	}

	/* If we received MP_UNREACH_NLRI attribute, but also NLRIs, then
	 * NLRIs should be handled as a new data. Though, if we received
	 * NLRIs without mandatory attributes, they should be ignored.
	 */
	if (update_len && attribute_len &&
	    attr_parse_ret != BGP_ATTR_PARSE_MISSING_MANDATORY) {
		/* Set NLRI portion to structure. */
		nlris[NLRI_UPDATE].afi = AFI_IP;
		nlris[NLRI_UPDATE].safi = SAFI_UNICAST;
		nlris[NLRI_UPDATE].nlri = stream_pnt(s);
		nlris[NLRI_UPDATE].length = update_len;
		stream_forward_getp(s, update_len);
	}

	if (BGP_DEBUG(update, UPDATE_IN) && BGP_DEBUG(update, UPDATE_DETAIL))
		zlog_debug("%pBP rcvd UPDATE wlen %d attrlen %d alen %d", peer,
			   withdraw_len, attribute_len, update_len);

	/* Parse any given NLRIs */
	for (int i = NLRI_WITHDRAW; i < NLRI_TYPE_MAX; i++) {
		if (!nlris[i].nlri)
			continue;

		/* NLRI is processed iff the peer if configured for the specific
		 * afi/safi */
		if (!peer->afc[nlris[i].afi][nlris[i].safi]) {
			zlog_info(
				"%s [Info] UPDATE for non-enabled AFI/SAFI %u/%u",
				peer->host, nlris[i].afi, nlris[i].safi);
			continue;
		}

		/* EoR handled later */
		if (nlris[i].length == 0)
			continue;

		switch (i) {
		case NLRI_UPDATE:
			/* Classic IPv4 NLRI uses NEXT_HOP, not the MP_REACH_NLRI next hop. */
			mp_nexthop_len = attr.mp_nexthop_len;
			attr.mp_nexthop_len = 0;
			nlri_ret = bgp_nlri_parse(peer, NLRI_ATTR_ARG, &nlris[i], 0);
			attr.mp_nexthop_len = mp_nexthop_len;
			break;
		case NLRI_MP_UPDATE:
			nlri_ret = bgp_nlri_parse(peer, NLRI_ATTR_ARG, &nlris[i], 0);
			break;
		case NLRI_WITHDRAW:
		case NLRI_MP_WITHDRAW:
			nlri_ret = bgp_nlri_parse(peer, NLRI_ATTR_ARG,
						  &nlris[i], 1);
			break;
		default:
			nlri_ret = BGP_NLRI_PARSE_ERROR;
		}

		if (nlri_ret < BGP_NLRI_PARSE_OK
		    && nlri_ret != BGP_NLRI_PARSE_ERROR_PREFIX_OVERFLOW) {
			flog_err(EC_BGP_UPDATE_RCV,
				 "%s [Error] Error parsing NLRI", peer->host);
			if (peer_established(connection))
				bgp_notify_send(connection, BGP_NOTIFY_UPDATE_ERR,
						(i == NLRI_WITHDRAW || i == NLRI_UPDATE)
							? BGP_NOTIFY_UPDATE_INVAL_NETWORK
							: BGP_NOTIFY_UPDATE_OPT_ATTR_ERR);
			bgp_attr_unintern_sub(&attr);
			return BGP_Stop;
		}
	}

	/* EoR checks
	 *
	 * Non-MP IPv4/Unicast EoR is a completely empty UPDATE
	 * and MP EoR should have only an empty MP_UNREACH
	 */
	if (!update_len && !withdraw_len && nlris[NLRI_MP_UPDATE].length == 0) {
		afi_t afi = 0;
		safi_t safi;
		/* Non-MP IPv4/Unicast is a completely empty UPDATE - already
		 * checked
		 * update and withdraw NLRI lengths are 0.
		 */
		if (!attribute_len) {
			afi = AFI_IP;
			safi = SAFI_UNICAST;
		} else if (bgp_attr_exists(&attr, BGP_ATTR_MP_UNREACH_NLRI) &&
			   nlris[NLRI_MP_WITHDRAW].length == 0) {
			afi = nlris[NLRI_MP_WITHDRAW].afi;
			safi = nlris[NLRI_MP_WITHDRAW].safi;
		}

		if (afi && peer->afc[afi][safi])
			bgp_update_receive_eor(connection, afi, safi);
	}

	/* Everything is done.  We unintern temporary structures which
	   interned in bgp_attr_parse(). */
	bgp_attr_unintern_sub(&attr);

	peer->update_time = monotime(NULL);

	/* Notify BGP Conditional advertisement scanner process */
	peer->advmap_table_change = true;

	/* Clear attribute string to prevent stale state from other call paths */
	bm->rcvd_attr_str[0] = '\0';

	return Receive_UPDATE_message;
}

/**
 * Process BGP NOTIFY message for peer.
 *
 * @param connection
 * @param size size of the packet
 * @return as in summary
 */
static int bgp_notify_receive(struct peer_connection *connection, bgp_size_t size)
{
	struct peer *peer = connection->peer;
	struct bgp_notify outer = {};
	struct bgp_notify inner = {};
	bool hard_reset = false;

	/* Validate message size */
	if (size < 2) {
		flog_err(EC_BGP_NOTIFY_RCV,
			 "%s [Error] Notify packet error (packet length is short)",
			 peer->host);
		return BGP_Stop;
	}

	if (peer->notify.data) {
		XFREE(MTYPE_BGP_NOTIFICATION, peer->notify.data);
		peer->notify.length = 0;
		peer->notify.hard_reset = false;
	}

	outer.code = stream_getc(connection->curr);
	outer.subcode = stream_getc(connection->curr);
	outer.length = size - 2;
	outer.data = NULL;
	outer.raw_data = NULL;
	if (outer.length > 0) {
		outer.raw_data = XMALLOC(MTYPE_BGP_NOTIFICATION, outer.length);
		memcpy(outer.raw_data, stream_pnt(connection->curr), outer.length);
	}

	hard_reset =
		bgp_notify_received_hard_reset(peer, outer.code, outer.subcode);
	inner = outer;
	if (hard_reset) {
		/* Hard reset treatment: we expect but don't require inner error codes */
		peer->notify.hard_reset = true;
		/* If we have at least an inner code and subcode, capture them */
		if (outer.length > 1)
			inner = bgp_notify_decapsulate_hard_reset(&outer);
	}

	/* Preserve notify code and sub code. */
	peer->notify.code = inner.code;
	peer->notify.subcode = inner.subcode;
	/* For further diagnostic record returned Data. */
	if (inner.length > 0) {
		peer->notify.length = inner.length;
		peer->notify.data =
			XMALLOC(MTYPE_BGP_NOTIFICATION, inner.length);
		memcpy(peer->notify.data, inner.raw_data, inner.length);
	}

	/* For debug */
	{
		int i;
		int first = 0;
		char c[4];

		if (inner.length > 0) {
			inner.data = XMALLOC(MTYPE_BGP_NOTIFICATION,
					     inner.length * 3);
			for (i = 0; i < inner.length; i++)
				if (first) {
					snprintf(c, sizeof(c), " %02x",
						 stream_getc(connection->curr));

					strlcat(inner.data, c,
						inner.length * 3);

				} else {
					first = 1;
					snprintf(c, sizeof(c), "%02x",
						 stream_getc(connection->curr));

					strlcpy(inner.data, c,
						inner.length * 3);
				}
		}

		bgp_notify_print(peer, &inner, "received", hard_reset);
		if (inner.length > 0) {
			XFREE(MTYPE_BGP_NOTIFICATION, inner.data);
			inner.length = 0;
		}
		if (outer.length > 0) {
			/* If this is a Hard Reset notification, we MUST free
			 * the inner (encapsulated) notification too.
			 */
			if (hard_reset && (inner.raw_data != outer.raw_data))
				XFREE(MTYPE_BGP_NOTIFICATION, inner.raw_data);

			XFREE(MTYPE_BGP_NOTIFICATION, outer.data);
			XFREE(MTYPE_BGP_NOTIFICATION, outer.raw_data);

			outer.length = 0;
		}
	}

	/* peer count update */
	atomic_fetch_add_explicit(&peer->notify_in, 1, memory_order_relaxed);

	peer_set_last_reset(peer, PEER_DOWN_NOTIFY_RECEIVED);

	/* We have to check for Notify with Unsupported Optional Parameter.
	   in that case we fallback to open without the capability option.
	   But this done in bgp_stop. We just mark it here to avoid changing
	   the fsm tables.  */
	if (inner.code == BGP_NOTIFY_OPEN_ERR &&
	    inner.subcode == BGP_NOTIFY_OPEN_UNSUP_PARAM)
		UNSET_FLAG(peer->sflags, PEER_STATUS_CAPABILITY_OPEN);

	/* The remote rejected our AS: not this unnumbered peer (unless
	 * dual-as, where the next OPEN uses the other AS).
	 */
	if (inner.code == BGP_NOTIFY_OPEN_ERR && inner.subcode == BGP_NOTIFY_OPEN_BAD_PEER_AS &&
	    !CHECK_FLAG(peer->flags, PEER_FLAG_DUAL_AS))
		bgp_nbr_conn_bad_peer_as(connection);

	/* Resend the next OPEN message with a global AS number if we received
	 * a `Bad Peer AS` notification. This is only valid if `dual-as` is
	 * configured.
	 */
	if (inner.code == BGP_NOTIFY_OPEN_ERR &&
	    inner.subcode == BGP_NOTIFY_OPEN_BAD_PEER_AS &&
	    CHECK_FLAG(peer->flags, PEER_FLAG_DUAL_AS)) {
		if (peer->change_local_as != peer->bgp->as)
			peer->change_local_as = peer->bgp->as;
		else
			peer->change_local_as = peer->local_as;
	}

	/* If Graceful-Restart N-bit (Notification) is exchanged,
	 * and it's not a Hard Reset, let's retain the routes.
	 */
	if (bgp_has_graceful_restart_notification(peer) && !hard_reset &&
	    CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_MODE))
		SET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT | PEER_STATUS_NSF_NOTIFY);

	bgp_peer_gr_flags_update(peer);
	BGP_GR_ROUTER_DETECT_AND_SEND_CAPABILITY_TO_ZEBRA(peer->bgp,
							  peer->bgp->peer);

	return Receive_NOTIFICATION_message;
}

/*
 * Point the peer at its received ORF prefix-list (NULL once it has been
 * deleted). A peer sending ORF to us is placed into a dedicated update-group
 * at session establishment (isolated by peer address), and
 * subgroup_announce_check() reads the filter from the conf peer, so set it
 * there too. Both must change together: the prefix-list can be freed while
 * parsing (Remove-All, a malformed entry, removing its last entry), and a
 * REFRESH_DEFER request returns before any later point could update them.
 */
static void bgp_orf_plist_update(struct peer *peer, afi_t afi, safi_t safi,
				 struct prefix_list *plist)
{
	struct peer_af *paf;

	peer->orf_plist[afi][safi] = plist;

	paf = peer_af_find(peer, afi, safi);
	if (paf && paf->subgroup)
		UPDGRP_PEER(PAF_UPDGRP(paf))->orf_plist[afi][safi] = plist;
}

/*
 * BoRR and EoRR only mark where the peer starts and stops re-sending its
 * routes to us. They ask nothing of us, so nothing is announced back.
 */
static void bgp_route_refresh_marker_receive(struct peer_connection *connection, afi_t afi,
					     safi_t safi, uint8_t subtype)
{
	struct peer *peer = connection->peer;
	struct peer_af *paf = peer_af_find(peer, afi, safi);

	if (!paf)
		return;

	if (subtype == BGP_ROUTE_REFRESH_BORR) {
		/* A BGP speaker that has received the Graceful Restart
		 * Capability from its neighbor MUST ignore any BoRRs for
		 * an <AFI, SAFI> from the neighbor before the speaker
		 * receives the EoR for the given <AFI, SAFI> from the
		 * neighbor.
		 */
		if (CHECK_FLAG(peer->cap, PEER_CAP_RESTART_RCV) &&
		    !CHECK_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_EOR_RECEIVED)) {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP rcvd route-refresh (BoRR) for %s/%s before EoR",
					   peer, afi2str(afi), safi2str(safi));
			return;
		}

		if (event_is_scheduled(paf->t_refresh_stalepath)) {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP rcvd route-refresh (BoRR) for %s/%s, whereas BoRR already received",
					   peer, afi2str(afi), safi2str(safi));
			return;
		}

		SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_BORR_RECEIVED);
		UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_EORR_RECEIVED);

		/* When a BGP speaker receives a BoRR message from
		 * a peer, it MUST mark all the routes with the given
		 * Address Family Identifier and Subsequent Address
		 * Family Identifier, <AFI, SAFI> [RFC2918], from
		 * that peer as stale.
		 */
		SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_ENHANCED_REFRESH);
		bgp_set_stale_route(peer, afi, safi);

		if (peer_established(connection))
			event_add_timer(bm->master, bgp_refresh_stalepath_timer_expire, paf,
					peer->bgp->stalepath_time, &paf->t_refresh_stalepath);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP rcvd route-refresh (BoRR) for %s/%s, triggering timer for %u seconds",
				   peer, afi2str(afi), safi2str(safi), peer->bgp->stalepath_time);
	} else {
		if (!event_is_scheduled(paf->t_refresh_stalepath)) {
			flog_err(EC_BGP_ROUTE_REFRESH_INVALID,
				 "%pBP rcvd route-refresh (EoRR) for %s/%s, whereas no BoRR received",
				 peer, afi2str(afi), safi2str(safi));
			return;
		}

		event_cancel(&paf->t_refresh_stalepath);

		SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_EORR_RECEIVED);
		UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_BORR_RECEIVED);
		UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_ENHANCED_REFRESH);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP rcvd route-refresh (EoRR) for %s/%s, stopping BoRR timer",
				   peer, afi2str(afi), safi2str(safi));

		bgp_clear_stale_route(peer, afi, safi);
	}
}

/*
 * Install or remove one Prefix ORF entry. A REMOVE of an entry that is not
 * installed is ignored (RFC 5291 section 6).
 */
static int bgp_orf_entry_set(struct peer *peer, char *name, afi_t afi, struct orf_prefix *orfp,
			     uint8_t common)
{
	int ret;

	ret = prefix_bgp_orf_set(name, afi, orfp, CHECK_FLAG(common, ORF_COMMON_PART_DENY) ? 0 : 1,
				 CHECK_FLAG(common, ORF_COMMON_PART_REMOVE) ? 0 : 1);
	if (ret == CMD_ERR_NOTHING_TODO) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP ORF Remove seq %u not installed, ignored", peer,
				   orfp->seq);
		return CMD_SUCCESS;
	}

	return ret;
}

/**
 * Process BGP ROUTEREFRESH message for peer.
 *
 * @param connection
 * @param size size of the packet
 * @return as in summary
 */
static int bgp_route_refresh_receive(struct peer_connection *connection, bgp_size_t size)
{
	struct peer *peer = connection->peer;
	iana_afi_t pkt_afi;
	afi_t afi;
	iana_safi_t pkt_safi;
	safi_t safi;
	struct stream *s;
	uint8_t subtype;
	bgp_size_t msg_length =
		size - (BGP_MSG_ROUTE_REFRESH_MIN_SIZE - BGP_HEADER_SIZE);

	/* If peer does not have the capability, send notification. */
	if (!CHECK_FLAG(peer->cap, PEER_CAP_REFRESH_ADV)) {
		flog_err(EC_BGP_NO_CAP,
			 "%s [Error] BGP route refresh is not enabled",
			 peer->host);
		bgp_notify_send(connection, BGP_NOTIFY_HEADER_ERR,
				BGP_NOTIFY_HEADER_BAD_MESTYPE);
		return BGP_Stop;
	}

	/* Status must be Established. */
	if (!peer_established(connection)) {
		flog_err(EC_BGP_INVALID_STATUS,
			 "%s [Error] Route refresh packet received under status %s", peer->host,
			 lookup_msg(bgp_status_msg, connection->status, NULL));
		bgp_notify_send_fsm_error(connection, BGP_MSG_ROUTE_REFRESH);
		return BGP_Stop;
	}

	s = connection->curr;

	/* Parse packet. */
	pkt_afi = stream_getw(s);
	subtype = stream_getc(s);
	pkt_safi = stream_getc(s);

	/* Convert AFI, SAFI to internal values and check. */
	if (bgp_map_afi_safi_iana2int(pkt_afi, pkt_safi, &afi, &safi)) {
		zlog_info(
			"%s REFRESH_REQ for unrecognized afi/safi: %s/%s - ignored",
			peer->host, iana_afi2str(pkt_afi),
			iana_safi2str(pkt_safi));
		return BGP_PACKET_NOOP;
	}

	/* If the peer is not active for the given AFI/SAFI, ignore the message. */
	if (!peer->afc_nego[afi][safi]) {
		zlog_info("%s REFRESH_REQ for afi/safi: %s/%s - ignored (not active)", peer->host,
			  iana_afi2str(pkt_afi), iana_safi2str(pkt_safi));
		return BGP_PACKET_NOOP;
	}

	/*
	 * The RFC 7313 subtypes and their error handling apply only once the
	 * peer has sent the Enhanced Route Refresh capability. Otherwise the
	 * octet is the RFC 2918 Reserved field, which the receiver ignores.
	 */
	if (!CHECK_FLAG(peer->cap, PEER_CAP_ENHANCED_RR_RCV)) {
		subtype = BGP_ROUTE_REFRESH_NORMAL;
	} else if (subtype > BGP_ROUTE_REFRESH_EORR) {
		/* When the BGP speaker receives a ROUTE-REFRESH message
		 * with a "Message Subtype" field other than 0, 1, or 2,
		 * it MUST ignore the received ROUTE-REFRESH message.
		 */
		zlog_info("%s Enhanced Route Refresh invalid subtype %u - ignored", peer->host,
			  subtype);
		return BGP_PACKET_NOOP;
	}

	if (size != BGP_MSG_ROUTE_REFRESH_MIN_SIZE - BGP_HEADER_SIZE) {
		uint8_t *end;
		uint8_t when_to_refresh;
		uint8_t orf_type;
		uint16_t orf_len;

		if (subtype) {
			/* If the length, excluding the fixed-size message
			 * header, of the received ROUTE-REFRESH message with
			 * Message Subtype 1 and 2 is not 4, then the BGP
			 * speaker MUST send a NOTIFICATION message with the
			 * Error Code of "ROUTE-REFRESH Message Error" and the
			 * subcode of "Invalid Message Length".
			 */
			if (msg_length != 4) {
				flog_err(EC_BGP_ROUTE_REFRESH_INVALID,
					 "%s Enhanced Route Refresh message length error",
					 peer->host);
				bgp_notify_send(connection,
						BGP_NOTIFY_ROUTE_REFRESH_ERR,
						BGP_NOTIFY_ROUTE_REFRESH_INVALID_MSG_LEN);
				return BGP_Stop;
			}
		}

		if (msg_length < 5) {
			zlog_info("%s ORF route refresh length error",
				  peer->host);
			bgp_notify_send(connection, BGP_NOTIFY_CEASE,
					BGP_NOTIFY_SUBCODE_UNSPECIFIC);
			return BGP_Stop;
		}

		when_to_refresh = stream_getc(s);
		end = stream_pnt(s) + (size - 5);

		while ((stream_pnt(s) + 2) < end) {
			orf_type = stream_getc(s);
			orf_len = stream_getw(s);

			if ((stream_pnt(s) + orf_len) > end) {
				flog_err(EC_BGP_ROUTE_REFRESH_INVALID,
					 "%s ORF length is too long for the message", peer->host);
				bgp_notify_send(connection, BGP_NOTIFY_CEASE,
						BGP_NOTIFY_SUBCODE_UNSPECIFIC);
				return BGP_Stop;
			}
			if (orf_type == ORF_TYPE_PREFIX) {
				uint8_t *p_pnt = stream_pnt(s);
				uint8_t *p_end = stream_pnt(s) + orf_len;
				struct orf_prefix orfp;
				uint8_t common = 0;
				uint32_t seq;
				int psize;
				char name[BUFSIZ];
				int ret = CMD_SUCCESS;

				if (!CHECK_FLAG(peer->af_cap[afi][safi],
						PEER_CAP_ORF_PREFIX_RM_ADV) ||
				    !CHECK_FLAG(peer->af_cap[afi][safi],
						PEER_CAP_ORF_PREFIX_SM_RCV)) {
					flog_err(EC_BGP_NO_CAP,
						 "%pBP rcvd Prefix ORF for %s/%s, but prefix ORF capability was not negotiated, ignoring",
						 peer, afi2str(afi), safi2str(safi));
					return BGP_PACKET_NOOP;
				}

				if (bgp_debug_neighbor_events(peer)) {
					zlog_debug(
						"%pBP rcvd Prefixlist ORF(%d) length %d",
						peer, orf_type, orf_len);
				}

				/* ORF prefix-list name */
				peer_orf_plist_name(peer, afi, safi, name, sizeof(name));

				/* we're going to read at least 1 byte of common
				 * ORF header,
				 * and 7 bytes of ORF Address-filter entry from
				 * the stream
				 */
				if (p_pnt < p_end &&
				    *p_pnt & ORF_COMMON_PART_REMOVE_ALL) {
					if (bgp_debug_neighbor_events(peer))
						zlog_debug(
							"%pBP rcvd Remove-All pfxlist ORF request",
							peer);
					prefix_bgp_orf_remove_all(afi, name);
					bgp_orf_plist_update(peer, afi, safi, NULL);
					break;
				}

				if (orf_len < 7)
					break;

				while (p_pnt < p_end) {
					/* If the ORF entry is malformed, want
					 * to read as much of it
					 * as possible without going beyond the
					 * bounds of the entry,
					 * to maximise debug information.
					 */
					int ok;
					memset(&orfp, 0, sizeof(orfp));
					common = *p_pnt++;
					/* after ++: p_pnt <= p_end */
					ok = ((uint32_t)(p_end - p_pnt)
					      >= sizeof(uint32_t));
					if (ok) {
						memcpy(&seq, p_pnt,
						       sizeof(uint32_t));
						p_pnt += sizeof(uint32_t);
						orfp.seq = ntohl(seq);
					} else
						p_pnt = p_end;

					/* val checked in prefix_bgp_orf_set */
					if (p_pnt < p_end)
						orfp.ge = *p_pnt++;

					/* val checked in prefix_bgp_orf_set */
					if (p_pnt < p_end)
						orfp.le = *p_pnt++;

					if ((ok = (p_pnt < p_end)))
						orfp.p.prefixlen = *p_pnt++;

					/* afi checked already */
					orfp.p.family = afi2family(afi);

					/* 0 if not ok */
					psize = PSIZE(orfp.p.prefixlen);
					/* valid for family ? */
					if (psize > prefix_blen(&orfp.p)) {
						ok = 0;
						psize = prefix_blen(&orfp.p);
					}
					/* valid for packet ? */
					if (psize > (p_end - p_pnt)) {
						ok = 0;
						psize = p_end - p_pnt;
					}

					if (psize > 0)
						memcpy(&orfp.p.u.prefix, p_pnt,
						       psize);
					p_pnt += psize;

					if (bgp_debug_neighbor_events(peer)) {
						char buf[INET6_BUFSIZ];

						zlog_debug("%pBP rcvd %s %s seq %u %s/%d ge %d le %d%s",
							   peer,
							   (CHECK_FLAG(common, ORF_COMMON_PART_REMOVE)
								    ? "Remove"
								    : "Add"),
							   (CHECK_FLAG(common, ORF_COMMON_PART_DENY)
								    ? "deny"
								    : "permit"),
							   orfp.seq,
							   inet_ntop(orfp.p.family, &orfp.p.u.prefix,
								     buf, INET6_BUFSIZ),
							   orfp.p.prefixlen, orfp.ge, orfp.le,
							   ok ? "" : " MALFORMED");
					}

					if (ok)
						ret = bgp_orf_entry_set(peer, name, afi, &orfp,
									common);

					if (!ok || (ok && ret != CMD_SUCCESS)) {
						zlog_info(
							"%pBP Received misformatted prefixlist ORF. Remove All pfxlist",
							peer);
						prefix_bgp_orf_remove_all(afi,
									  name);
						break;
					}
				}

				bgp_orf_plist_update(peer, afi, safi,
						     prefix_bgp_orf_lookup(afi, name));
			}
			stream_forward_getp(s, orf_len);
		}
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP rcvd Refresh %s ORF request", peer,
				   when_to_refresh == REFRESH_DEFER
					   ? "Defer"
					   : "Immediate");
		if (when_to_refresh == REFRESH_DEFER)
			return BGP_PACKET_NOOP;
	}

	if (subtype == BGP_ROUTE_REFRESH_BORR || subtype == BGP_ROUTE_REFRESH_EORR) {
		bgp_route_refresh_marker_receive(connection, afi, safi, subtype);
		return BGP_PACKET_NOOP;
	}

	/* First update is deferred until ORF or ROUTE-REFRESH is received */
	if (CHECK_FLAG(peer->af_sflags[afi][safi],
		       PEER_STATUS_ORF_WAIT_REFRESH))
		UNSET_FLAG(peer->af_sflags[afi][safi],
			   PEER_STATUS_ORF_WAIT_REFRESH);

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%pBP rcvd route-refresh (REQUEST) for %s/%s", peer, afi2str(afi),
			   safi2str(safi));

	/* In response to a "normal route refresh request" from the
	 * peer, the speaker MUST send a BoRR message.
	 */
	if (CHECK_FLAG(peer->cap, PEER_CAP_ENHANCED_RR_RCV)) {
		/* For a BGP speaker that supports the BGP Graceful
		 * Restart, it MUST NOT send a BoRR for an <AFI, SAFI>
		 * to a neighbor before it sends the EoR for the
		 * <AFI, SAFI> to the neighbor.
		 */
		if (!CHECK_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_EOR_SEND)) {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP rcvd route-refresh (REQUEST) for %s/%s before EoR",
					   peer, afi2str(afi), safi2str(safi));
			/* Can't send BoRR now, postpone after EoR */
			SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_REFRESH_PENDING);
			return BGP_PACKET_NOOP;
		}

		bgp_route_refresh_send(connection, afi, safi, 0, 0, 0, BGP_ROUTE_REFRESH_BORR);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP sending route-refresh (BoRR) for %s/%s", peer,
				   afi2str(afi), safi2str(safi));

		/* Set flag Ready-To-Send to know when we can send EoRR
		 * message.
		 */
		SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_BORR_SEND);
		UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_EORR_SEND);
	}

	/* Perform route refreshment to the peer */
	bgp_announce_route(peer, afi, safi, true);

	/* No FSM action necessary */
	return BGP_PACKET_NOOP;
}

static void bgp_dynamic_capability_paths_limit(uint8_t *pnt, int action,
					       struct capability_header *hdr,
					       struct peer *peer)
{
	uint8_t *data = pnt + 3;
	uint8_t *end = data + hdr->length;
	size_t len = end - data;
	afi_t afi;
	safi_t safi;

	if (action == CAPABILITY_ACTION_SET) {
		if (len % CAPABILITY_CODE_PATHS_LIMIT_LEN) {
			flog_warn(EC_BGP_CAPABILITY_INVALID_LENGTH,
				  "Paths-Limit: Received invalid length %zu, non-multiple of %d",
				  len, CAPABILITY_CODE_PATHS_LIMIT_LEN);
			return;
		}

		if (!CHECK_FLAG(peer->cap, PEER_CAP_ADDPATH_RCV)) {
			flog_warn(EC_BGP_CAPABILITY_INVALID_DATA,
				  "Paths-Limit: Received Paths-Limit capability without Add-Path capability");
			return;
		}

		SET_FLAG(peer->cap, PEER_CAP_PATHS_LIMIT_RCV);

		while (data + CAPABILITY_CODE_PATHS_LIMIT_LEN <= end) {
			iana_afi_t pkt_afi;
			iana_safi_t pkt_safi;
			uint16_t paths_limit = 0;
			struct bgp_paths_limit_capability bpl = {};

			memcpy(&bpl, data, sizeof(bpl));
			pkt_afi = ntohs(bpl.afi);
			pkt_safi = bpl.safi;
			paths_limit = ntohs(bpl.paths_limit);

			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%s OPEN has %s capability for afi/safi: %s/%s limit: %u",
					   peer->host,
					   lookup_msg(capcode_str, hdr->code,
						      NULL),
					   iana_afi2str(pkt_afi),
					   iana_safi2str(pkt_safi), paths_limit);

			if (bgp_map_afi_safi_iana2int(pkt_afi, pkt_safi, &afi,
						      &safi)) {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%s Addr-family %s/%s(afi/safi) not supported. Ignore the Paths-Limit capability for this AFI/SAFI",
						   peer->host,
						   iana_afi2str(pkt_afi),
						   iana_safi2str(pkt_safi));
				goto ignore;
			} else if (!peer->afc[afi][safi]) {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%s Addr-family %s/%s(afi/safi) not enabled. Ignore the Paths-Limit capability for this AFI/SAFI",
						   peer->host,
						   iana_afi2str(pkt_afi),
						   iana_safi2str(pkt_safi));
				goto ignore;
			}

			/* A tuple with zero Paths Limit SHOULD be ignored. Do
			 * it before marking the AFI/SAFI as received, so that
			 * a later tuple for the same AFI/SAFI is still
			 * considered.
			 */
			if (!paths_limit) {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%s Addr-family %s/%s(afi/safi) has zero limit. Ignore the Paths-Limit capability for this AFI/SAFI",
						   peer->host, iana_afi2str(pkt_afi),
						   iana_safi2str(pkt_safi));
				goto ignore;
			}

			/* If more than one tuple is received for the same
			 * AFI/SAFI, only the first one is considered, others
			 * MUST be ignored. This covers all Paths-Limit
			 * capabilities in the same message, because
			 * bgp_capability_msg_parse() clears the flag only
			 * once per message. A tuple received in a previous
			 * message is replaced, though.
			 */
			if (CHECK_FLAG(peer->af_sflags[afi][safi],
				       PEER_STATUS_PATHS_LIMIT_MSG_RCV)) {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%s Addr-family %s/%s(afi/safi) already received. Ignore the duplicate Paths-Limit capability for this AFI/SAFI",
						   peer->host, iana_afi2str(pkt_afi),
						   iana_safi2str(pkt_safi));
				goto ignore;
			}

			SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_PATHS_LIMIT_MSG_RCV);

			SET_FLAG(peer->af_cap[afi][safi],
				 PEER_CAP_PATHS_LIMIT_AF_RCV);
			peer->addpath_paths_limit[afi][safi].receive =
				paths_limit;
ignore:
			data += CAPABILITY_CODE_PATHS_LIMIT_LEN;
		}
	} else {
		/* The capability is removed, so a later SET in the same
		 * message is not a duplicate of the tuples removed here.
		 */
		FOREACH_AFI_SAFI (afi, safi) {
			UNSET_FLAG(peer->af_cap[afi][safi],
				   PEER_CAP_PATHS_LIMIT_AF_RCV);
			peer->addpath_paths_limit[afi][safi].receive = 0;
			UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_PATHS_LIMIT_MSG_RCV);
		}

		UNSET_FLAG(peer->cap, PEER_CAP_PATHS_LIMIT_RCV);
	}

	update_group_adjust_peer_afs(peer);
	bgp_announce_route_all(peer);
}

static void bgp_dynamic_capability_enhe(uint8_t *pnt, int action, struct capability_header *hdr,
					struct peer *peer)
{
	uint8_t *data = pnt + 3;
	uint8_t *end = data + hdr->length;
	size_t len = end - data;

	if (action == CAPABILITY_ACTION_SET) {
		if (data + CAPABILITY_CODE_ENHE_LEN > end) {
			flog_warn(EC_BGP_CAPABILITY_INVALID_LENGTH,
				  "Extended NH: Received invalid length %zu, less than %d", len,
				  CAPABILITY_CODE_ENHE_LEN);
			return;
		}

		if (hdr->length % CAPABILITY_CODE_ENHE_LEN) {
			flog_warn(EC_BGP_CAPABILITY_INVALID_LENGTH,
				  "Extended NH: Received invalid length %d, non-multiple of %d",
				  hdr->length, CAPABILITY_CODE_ENHE_LEN);
			return;
		}

		while (data + CAPABILITY_CODE_ENHE_LEN <= end) {
			afi_t afi;
			safi_t safi;
			afi_t nh_afi;
			struct bgp_enhe_capability bec = {};

			memcpy(&bec, data, sizeof(bec));
			afi = ntohs(bec.afi);
			safi = ntohs(bec.safi);
			nh_afi = afi_iana2int(ntohs(bec.nh_afi));

			/* RFC 5549 specifies use of this capability only for IPv4 AFI,
			 * with the Nexthop AFI being IPv6. A future spec may introduce
			 * other possibilities, so we ignore other values with a log.
			 * Also, only SAFI_UNICAST and SAFI_LABELED_UNICAST are currently
			 * supported (and expected).
			 */
			if (afi != AFI_IP || nh_afi != AFI_IP6 ||
			    !(safi == SAFI_UNICAST || safi == SAFI_MPLS_VPN ||
			      safi == SAFI_LABELED_UNICAST)) {
				flog_warn(EC_BGP_CAPABILITY_INVALID_DATA,
					  "%s Unexpected afi/safi/next-hop afi: %s/%s/%u in Extended Next-hop capability, ignoring",
					  peer->host, afi2str(afi), safi2str(safi), nh_afi);
				goto ignore;
			}

			SET_FLAG(peer->af_cap[afi][safi], PEER_CAP_ENHE_AF_RCV);

			if (CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ENHE_AF_ADV))
				SET_FLAG(peer->af_cap[afi][safi], PEER_CAP_ENHE_AF_NEGO);

ignore:
			data += CAPABILITY_CODE_ENHE_LEN;
		}

		SET_FLAG(peer->cap, PEER_CAP_ENHE_RCV);
		update_group_adjust_peer_afs(peer);
		bgp_announce_route_all(peer);
	} else {
		afi_t afi;
		safi_t safi;

		UNSET_FLAG(peer->cap, PEER_CAP_ENHE_RCV);

		FOREACH_AFI_SAFI (afi, safi) {
			UNSET_FLAG(peer->af_cap[afi][safi], PEER_CAP_ENHE_AF_RCV);

			if (CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_ENHE_AF_ADV))
				UNSET_FLAG(peer->af_cap[afi][safi], PEER_CAP_ENHE_AF_NEGO);
		}
	}
}

static void bgp_dynamic_capability_orf(uint8_t *pnt, int action,
				       struct capability_header *hdr,
				       struct peer *peer)
{
	uint8_t *data = pnt + 3;
	uint8_t *end = data + hdr->length;
	size_t len = end - data;

	struct capability_mp_data mpc;
	uint8_t num;
	iana_afi_t pkt_afi;
	afi_t afi;
	iana_safi_t pkt_safi;
	safi_t safi;
	uint8_t type;
	uint8_t mode;
	uint16_t sm_cap = PEER_CAP_ORF_PREFIX_SM_RCV;
	uint16_t rm_cap = PEER_CAP_ORF_PREFIX_RM_RCV;
	int i;

	if (data + CAPABILITY_CODE_ORF_LEN > end) {
		flog_warn(EC_BGP_CAPABILITY_INVALID_LENGTH,
			  "ORF: Received invalid length %zu, less than %d", len,
			  CAPABILITY_CODE_ORF_LEN);
		return;
	}

	/* ORF Entry header */
	memcpy(&mpc, data, sizeof(mpc));
	data += sizeof(mpc);
	num = *data++;
	pkt_afi = ntohs(mpc.afi);
	pkt_safi = mpc.safi;

	/* Convert AFI, SAFI to internal values, check. */
	if (bgp_map_afi_safi_iana2int(pkt_afi, pkt_safi, &afi, &safi)) {
		zlog_info("%pBP Addr-family %d/%d not supported. Ignoring the ORF capability",
			  peer, pkt_afi, pkt_safi);
		return;
	}

	/* validate number field */
	if (CAPABILITY_CODE_ORF_LEN + (num * 2) > hdr->length) {
		zlog_info("%pBP ORF Capability entry length error, Cap length %u, num %u",
			  peer, hdr->length, num);
		return;
	}

	if (action == CAPABILITY_ACTION_UNSET) {
		UNSET_FLAG(peer->af_cap[afi][safi], sm_cap);
		UNSET_FLAG(peer->af_cap[afi][safi], rm_cap);
		return;
	}

	for (i = 0; i < num; i++) {
		if (data + 1 > end) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
				 "%pBP ORF Capability entry length (type) error, Cap length %u, num %u",
				 peer, hdr->length, num);
			return;
		}
		type = *data++;

		if (data + 1 > end) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
				 "%pBP ORF Capability entry length (mode) error, Cap length %u, num %u",
				 peer, hdr->length, num);
			return;
		}
		mode = *data++;

		/* ORF Mode error check */
		switch (mode) {
		case ORF_MODE_BOTH:
		case ORF_MODE_SEND:
		case ORF_MODE_RECEIVE:
			break;
		default:
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP Addr-family %d/%d has ORF type/mode %d/%d not supported",
					   peer, afi, safi, type, mode);
			continue;
		}

		if (!((afi == AFI_IP && safi == SAFI_UNICAST) ||
		      (afi == AFI_IP && safi == SAFI_MULTICAST) ||
		      (afi == AFI_IP6 && safi == SAFI_UNICAST))) {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP Addr-family %d/%d unsupported AFI/SAFI received",
					   peer, afi, safi);
			continue;
		}

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP OPEN has %s ORF capability as %s for afi/safi: %s/%s",
				   peer, lookup_msg(orf_type_str, type, NULL),
				   lookup_msg(orf_mode_str, mode, NULL),
				   iana_afi2str(pkt_afi),
				   iana_safi2str(pkt_safi));

		switch (mode) {
		case ORF_MODE_BOTH:
			SET_FLAG(peer->af_cap[afi][safi], sm_cap);
			SET_FLAG(peer->af_cap[afi][safi], rm_cap);
			break;
		case ORF_MODE_SEND:
			SET_FLAG(peer->af_cap[afi][safi], sm_cap);
			UNSET_FLAG(peer->af_cap[afi][safi], rm_cap);
			break;
		case ORF_MODE_RECEIVE:
			SET_FLAG(peer->af_cap[afi][safi], rm_cap);
			UNSET_FLAG(peer->af_cap[afi][safi], sm_cap);
			break;
		}
	}
}

static bool bgp_dynamic_capability_role(uint8_t *pnt, int action, struct capability_header *hdr,
					struct peer *peer)
{
	uint8_t role;

	if (action == CAPABILITY_ACTION_SET) {
		if (hdr->length != CAPABILITY_CODE_ROLE_LEN) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
				 "%pBP: ROLE Capability length error: got %u, expected %zu",
				 peer, hdr->length, sizeof(role));
			return false;
		}
		SET_FLAG(peer->cap, PEER_CAP_ROLE_RCV);
		memcpy(&role, pnt + 3, sizeof(role));

		peer->remote_role = role;
	} else {
		UNSET_FLAG(peer->cap, PEER_CAP_ROLE_RCV);
	}

	return true;
}

static void bgp_dynamic_capability_fqdn(uint8_t *pnt, int action,
					struct capability_header *hdr,
					struct peer *peer)
{
	uint8_t *data = pnt + 3;
	uint8_t *end = data + hdr->length;
	char str[BGP_MAX_HOSTNAME + 1] = {};
	char *new_hostname = NULL;
	char *new_domainname = NULL;
	uint8_t len;

	if (action == CAPABILITY_ACTION_SET) {
		/* hostname */
		if (data + 1 > end) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
				 "%pBP: Received invalid FQDN capability (host name length)", peer);
			return;
		}

		len = *data;
		if (!len) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
				 "%pBP: Received invalid FQDN capability (host name length is zero)",
				 peer);
			return;
		}
		if (data + len + 1 > end) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
				 "%pBP: Received invalid FQDN capability length (host name) %d",
				 peer, hdr->length);
			return;
		}
		data++;

		if (len > BGP_MAX_HOSTNAME) {
			memcpy(&str, data, BGP_MAX_HOSTNAME);
			str[BGP_MAX_HOSTNAME] = '\0';
		} else {
			memcpy(&str, data, len);
			str[len] = '\0';
		}
		data += len;

		new_hostname = XSTRDUP(MTYPE_BGP_PEER_HOST, str);

		if (data + 1 > end) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
				 "%pBP: Received invalid FQDN capability (domain name length)",
				 peer);
			XFREE(MTYPE_BGP_PEER_HOST, new_hostname);
			return;
		}

		/* domainname */
		len = *data;
		if (data + len + 1 > end) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
				 "%pBP: Received invalid FQDN capability length (domain name) %d",
				 peer, len);
			XFREE(MTYPE_BGP_PEER_HOST, new_hostname);
			return;
		}
		data++;

		if (len > BGP_MAX_HOSTNAME) {
			memcpy(&str, data, BGP_MAX_HOSTNAME);
			str[BGP_MAX_HOSTNAME] = '\0';
		} else if (len) {
			memcpy(&str, data, len);
			str[len] = '\0';
		}
		/* data += len;  In case new code is ever added */

		if (len)
			new_domainname = XSTRDUP(MTYPE_BGP_PEER_HOST, str);

		XFREE(MTYPE_BGP_PEER_HOST, peer->hostname);
		XFREE(MTYPE_BGP_PEER_HOST, peer->domainname);
		peer->hostname = new_hostname;
		peer->domainname = new_domainname;

		SET_FLAG(peer->cap, PEER_CAP_HOSTNAME_RCV);
	} else {
		UNSET_FLAG(peer->cap, PEER_CAP_HOSTNAME_RCV);
		XFREE(MTYPE_BGP_PEER_HOST, peer->hostname);
		XFREE(MTYPE_BGP_PEER_HOST, peer->domainname);
	}
}

static void bgp_dynamic_capability_llgr(uint8_t *pnt, int action,
					struct capability_header *hdr,
					struct peer *peer)
{
	uint8_t *data = pnt + 3;
	uint8_t *end = data + hdr->length;
	size_t len = end - data;
	afi_t afi;
	safi_t safi;

	if (action == CAPABILITY_ACTION_SET) {
		if (len < BGP_CAP_LLGR_MIN_PACKET_LEN) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
				 "%pBP: Received invalid Long-Lived Graceful-Restart capability length %zu",
				 peer, len);
			return;
		}

		SET_FLAG(peer->cap, PEER_CAP_LLGR_RCV);

		while (data + BGP_CAP_LLGR_MIN_PACKET_LEN <= end) {
			iana_afi_t pkt_afi;
			iana_safi_t pkt_safi;
			struct graceful_restart_af graf;

			memcpy(&graf, data, sizeof(graf));
			pkt_afi = ntohs(graf.afi);
			pkt_safi = graf.safi;

			/* Stale time is after AFI/SAFI/flags.
			 * It's encoded as 24 bits (= 3 bytes), so we need to
			 * put it into 32 bits.
			 */
			uint32_t stale_time;
			uint8_t *stale_time_ptr = data + 4;

			stale_time = stale_time_ptr[0] << 16;
			stale_time |= stale_time_ptr[1] << 8;
			stale_time |= stale_time_ptr[2];

			if (bgp_map_afi_safi_iana2int(pkt_afi, pkt_safi, &afi,
						      &safi)) {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%s Addr-family %s/%s(afi/safi) not supported. Ignore the Long-lived Graceful Restart capability for this AFI/SAFI",
						   peer->host,
						   iana_afi2str(pkt_afi),
						   iana_safi2str(pkt_safi));
			} else if (!peer->afc[afi][safi] ||
				   !CHECK_FLAG(peer->af_cap[afi][safi],
					       PEER_CAP_RESTART_AF_RCV)) {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%s Addr-family %s/%s(afi/safi) not enabled. Ignore the Long-lived Graceful Restart capability",
						   peer->host,
						   iana_afi2str(pkt_afi),
						   iana_safi2str(pkt_safi));
			} else {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%s Addr-family %s/%s(afi/safi) Long-lived Graceful Restart capability stale time %u sec",
						   peer->host,
						   iana_afi2str(pkt_afi),
						   iana_safi2str(pkt_safi),
						   stale_time);

				peer->llgr[afi][safi].flags = graf.flag;
				peer->llgr[afi][safi].stale_time =
					MIN(stale_time,
					    peer->bgp->llgr_stale_time);
				SET_FLAG(peer->af_cap[afi][safi],
					 PEER_CAP_LLGR_AF_RCV);
			}

			data += BGP_CAP_LLGR_MIN_PACKET_LEN;
		}
	} else {
		FOREACH_AFI_SAFI (afi, safi) {
			UNSET_FLAG(peer->af_cap[afi][safi],
				   PEER_CAP_LLGR_AF_RCV);

			peer->llgr[afi][safi].flags = 0;
			peer->llgr[afi][safi].stale_time =
				BGP_DEFAULT_LLGR_STALE_TIME;
		}

		UNSET_FLAG(peer->cap, PEER_CAP_LLGR_RCV);
	}
}

static void bgp_dynamic_capability_graceful_restart(uint8_t *pnt, int action,
						    struct capability_header *hdr,
						    struct peer *peer)
{
#define GRACEFUL_RESTART_CAPABILITY_PER_AFI_SAFI_SIZE 4
	uint16_t gr_restart_flag_time;
	uint8_t *data = pnt + 3;
	uint8_t *end = data + hdr->length;
	size_t len = end - data;
	afi_t afi;
	safi_t safi;

	if (action == CAPABILITY_ACTION_SET) {
		if (len < sizeof(gr_restart_flag_time)) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
				 "%pBP: Received invalid Graceful-Restart capability length %d",
				 peer, hdr->length);
			return;
		}

		SET_FLAG(peer->cap, PEER_CAP_RESTART_RCV);
		ptr_get_be16(data, &gr_restart_flag_time);
		data += sizeof(gr_restart_flag_time);

		if (CHECK_FLAG(gr_restart_flag_time, GRACEFUL_RESTART_R_BIT))
			SET_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_R_BIT_RCV);
		else
			UNSET_FLAG(peer->cap,
				   PEER_CAP_GRACEFUL_RESTART_R_BIT_RCV);

		if (CHECK_FLAG(gr_restart_flag_time, GRACEFUL_RESTART_N_BIT))
			SET_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_N_BIT_RCV);
		else
			UNSET_FLAG(peer->cap,
				   PEER_CAP_GRACEFUL_RESTART_N_BIT_RCV);

		UNSET_FLAG(gr_restart_flag_time, 0xF000);
		peer->v_gr_restart = gr_restart_flag_time;

		while (data + GRACEFUL_RESTART_CAPABILITY_PER_AFI_SAFI_SIZE <=
		       end) {
			iana_afi_t pkt_afi;
			iana_safi_t pkt_safi;
			struct graceful_restart_af graf;

			memcpy(&graf, data, sizeof(graf));
			pkt_afi = ntohs(graf.afi);
			pkt_safi = graf.safi;

			/* Convert AFI, SAFI to internal values, check. */
			if (bgp_map_afi_safi_iana2int(pkt_afi, pkt_safi, &afi,
						      &safi)) {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%pBP: Addr-family %s/%s(afi/safi) not supported. Ignore the Graceful Restart capability for this AFI/SAFI",
						   peer, iana_afi2str(pkt_afi),
						   iana_safi2str(pkt_safi));
			} else if (!peer->afc[afi][safi]) {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%pBP: Addr-family %s/%s(afi/safi) not enabled. Ignore the Graceful Restart capability",
						   peer, iana_afi2str(pkt_afi),
						   iana_safi2str(pkt_safi));
			} else {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%pBP: Address family %s is%spreserved",
						   peer,
						   get_afi_safi_str(afi, safi,
								    false),
						   CHECK_FLAG(peer->af_cap[afi]
									  [safi],
							      PEER_CAP_RESTART_AF_PRESERVE_RCV)
							   ? " "
							   : " not ");

				SET_FLAG(peer->af_cap[afi][safi],
					 PEER_CAP_RESTART_AF_RCV);
				if (CHECK_FLAG(graf.flag,
					       GRACEFUL_RESTART_F_BIT))
					SET_FLAG(peer->af_cap[afi][safi],
						 PEER_CAP_RESTART_AF_PRESERVE_RCV);
			}

			data += GRACEFUL_RESTART_CAPABILITY_PER_AFI_SAFI_SIZE;
		}
	} else {
		FOREACH_AFI_SAFI (afi, safi) {
			UNSET_FLAG(peer->af_cap[afi][safi],
				   PEER_CAP_RESTART_AF_RCV);
			UNSET_FLAG(peer->af_cap[afi][safi],
				   PEER_CAP_RESTART_AF_PRESERVE_RCV);
		}

		UNSET_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_R_BIT_RCV);
		UNSET_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_N_BIT_RCV);
		UNSET_FLAG(peer->cap, PEER_CAP_RESTART_RCV);
	}
}

static void bgp_dynamic_capability_software_version(uint8_t *pnt, int action,
						    struct capability_header *hdr,
						    struct peer *peer)
{
	uint8_t *data = pnt + 3;
	uint8_t *end = data + hdr->length;
	uint8_t len = hdr->length;
	uint8_t cap_value_len_field;
	char soft_version[BGP_MAX_SOFT_VERSION + 1] = {};

	if (action == CAPABILITY_ACTION_SET) {
		if (data >= end)
			return;

		/* For backward compatibility.
		 * Older draft versions defined the length field inside
		 * the capability's value. Newer versions use just the
		 * capability's length which is hdr->length.
		 */
		cap_value_len_field = *data + 1;
		if (cap_value_len_field == len) {
			len = *data;
			data++;
		}

		if (len > BGP_MAX_SOFT_VERSION)
			len = BGP_MAX_SOFT_VERSION;

		memcpy(&soft_version, data, len);
		soft_version[len] = '\0';

		XFREE(MTYPE_BGP_SOFT_VERSION, peer->soft_version);
		peer->soft_version = XSTRDUP(MTYPE_BGP_SOFT_VERSION,
					     soft_version);

		SET_FLAG(peer->cap, PEER_CAP_SOFT_VERSION_RCV);
	} else {
		UNSET_FLAG(peer->cap, PEER_CAP_SOFT_VERSION_RCV);
		XFREE(MTYPE_BGP_SOFT_VERSION, peer->soft_version);
	}
}

/**
 * Parse BGP CAPABILITY message for peer.
 *
 * @param peer
 * @param size size of the packet
 * @return as in summary
 */
static int bgp_capability_msg_parse(struct peer_connection *connection, uint8_t *pnt,
				    bgp_size_t length)
{
	struct peer *peer = connection->peer;
	uint8_t *end;
	struct capability_mp_data mpc;
	struct capability_header *hdr;
	uint8_t action;
	iana_afi_t pkt_afi;
	afi_t afi;
	iana_safi_t pkt_safi;
	safi_t safi;
	const char *capability;

	/* Start every CAPABILITY message with no Paths-Limit tuple received,
	 * so a later message can update the limit.
	 */
	FOREACH_AFI_SAFI (afi, safi)
		UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_PATHS_LIMIT_MSG_RCV);

	end = pnt + length;

	while (pnt < end) {
		/* We need at least action, capability code and capability
		 * length. */
		if (pnt + 3 > end) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH, "%pBP: Capability length error",
				 peer);
			bgp_notify_send(connection, BGP_NOTIFY_CEASE,
					BGP_NOTIFY_SUBCODE_UNSPECIFIC);
			/*
			 * If we did not return then
			 * pnt += length;
			 */
			return BGP_Stop;
		}
		action = *pnt;
		hdr = (struct capability_header *)(pnt + 1);

		/* Action value check.  */
		if (action != CAPABILITY_ACTION_SET
		    && action != CAPABILITY_ACTION_UNSET) {
			flog_err(EC_BGP_CAPABILITY_INVALID_DATA,
				 "%pBP: Capability Action Value error %d", peer, action);
			bgp_notify_send(connection, BGP_NOTIFY_CEASE,
					BGP_NOTIFY_SUBCODE_UNSPECIFIC);
			return BGP_Stop;
		}

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP: CAPABILITY has action: %d, code: %u, length %u",
				   peer, action, hdr->code, hdr->length);

		/* Capability length check. */
		if ((pnt + hdr->length + 3) > end) {
			flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH, "%pBP: Capability length error",
				 peer);
			bgp_notify_send(connection, BGP_NOTIFY_CEASE,
					BGP_NOTIFY_SUBCODE_UNSPECIFIC);
			/*
			 * If we did not return then
			 * pnt += length;
			 */
			return BGP_Stop;
		}

		/* Ignore capability when override-capability is set. */
		if (CHECK_FLAG(peer->flags, PEER_FLAG_OVERRIDE_CAPABILITY))
			goto done;

		capability = lookup_msg(capcode_str, hdr->code, "Unknown");

		/* Length sanity check, type-specific, for known capabilities */
		switch (hdr->code) {
		case CAPABILITY_CODE_MP:
		case CAPABILITY_CODE_REFRESH:
		case CAPABILITY_CODE_ORF:
		case CAPABILITY_CODE_RESTART:
		case CAPABILITY_CODE_AS4:
		case CAPABILITY_CODE_ADDPATH:
		case CAPABILITY_CODE_DYNAMIC:
		case CAPABILITY_CODE_ENHE:
		case CAPABILITY_CODE_FQDN:
		case CAPABILITY_CODE_ENHANCED_RR:
		case CAPABILITY_CODE_EXT_MESSAGE:
		case CAPABILITY_CODE_ROLE:
		case CAPABILITY_CODE_SOFT_VERSION:
		case CAPABILITY_CODE_PATHS_LIMIT:
		case CAPABILITY_CODE_LLGR:
			if (hdr->length < cap_minsizes[hdr->code]) {
				zlog_info("%pBP: %s Capability length error: got %u, expected at least %u",
					  peer, capability, hdr->length,
					  (unsigned int)cap_minsizes[hdr->code]);
				bgp_notify_send(connection, BGP_NOTIFY_OPEN_ERR,
						BGP_NOTIFY_OPEN_MALFORMED_ATTR);
				goto done;
			}
			if (hdr->length &&
			    hdr->length % cap_modsizes[hdr->code] != 0) {
				zlog_info("%pBP %s Capability length error: got %u, expected a multiple of %u",
					  peer, capability, hdr->length,
					  (unsigned int)cap_modsizes[hdr->code]);
				bgp_notify_send(connection, BGP_NOTIFY_OPEN_ERR,
						BGP_NOTIFY_OPEN_MALFORMED_ATTR);
				goto done;
			}
			break;
		default:
			break;
		}

		switch (hdr->code) {
		case CAPABILITY_CODE_SOFT_VERSION:
			bgp_dynamic_capability_software_version(pnt, action,
								hdr, peer);
			break;
		case CAPABILITY_CODE_MP:
			if (hdr->length < sizeof(struct capability_mp_data)) {
				flog_err(EC_BGP_CAPABILITY_INVALID_LENGTH,
					 "%pBP: Capability (%s) structure is not properly filled out, expected at least %zu bytes but header length specified is %d",
					 peer, capability, sizeof(struct capability_mp_data),
					 hdr->length);
				goto done;
			}

			memcpy(&mpc, pnt + 3, sizeof(struct capability_mp_data));
			pkt_afi = ntohs(mpc.afi);
			pkt_safi = mpc.safi;

			/* Convert AFI, SAFI to internal values. */
			if (bgp_map_afi_safi_iana2int(pkt_afi, pkt_safi, &afi,
						      &safi)) {
				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%pBP: Dynamic Capability %s afi/safi invalid (%s/%s)",
						   peer, capability,
						   iana_afi2str(pkt_afi),
						   iana_safi2str(pkt_safi));
				goto done;
			}

			/* Address family check.  */
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP: CAPABILITY has %s %s CAP for afi/safi: %s/%s",
					   peer,
					   action == CAPABILITY_ACTION_SET
						   ? "Advertising"
						   : "Removing",
					   capability, iana_afi2str(pkt_afi),
					   iana_safi2str(pkt_safi));

			if (action == CAPABILITY_ACTION_SET) {
				peer->afc_recv[afi][safi] = 1;
				if (peer->afc[afi][safi]) {
					peer->afc_nego[afi][safi] = 1;
					update_group_adjust_peer(peer_af_find(peer, afi, safi));
					bgp_announce_route(peer, afi, safi,
							   false);
				}
			} else {
				peer->afc_recv[afi][safi] = 0;
				peer->afc_nego[afi][safi] = 0;

				if (peer_active_nego(peer)) {
					struct peer_af *paf = peer_af_find(peer, afi, safi);

					/*
					 * Leave the update-group, so that the
					 * Adj-RIB-Out is flushed and the routes
					 * are re-announced if this AFI/SAFI is
					 * negotiated again later.
					 */
					if (paf) {
						bgp_stop_announce_route_timer(paf);
						update_subgroup_remove_peer(PAF_SUBGRP(paf), paf);
					}

					bgp_clear_route(peer, afi, safi);
				} else
					goto done;
			}
			break;
		case CAPABILITY_CODE_RESTART:
			bgp_dynamic_capability_graceful_restart(pnt, action,
								hdr, peer);
			break;
		case CAPABILITY_CODE_LLGR:
			bgp_dynamic_capability_llgr(pnt, action, hdr, peer);
			break;
		case CAPABILITY_CODE_PATHS_LIMIT:
			bgp_dynamic_capability_paths_limit(pnt, action, hdr,
							   peer);
			break;
		case CAPABILITY_CODE_ORF:
			bgp_dynamic_capability_orf(pnt, action, hdr, peer);
			break;
		case CAPABILITY_CODE_FQDN:
			bgp_dynamic_capability_fqdn(pnt, action, hdr, peer);
			break;
		case CAPABILITY_CODE_REFRESH:
		case CAPABILITY_CODE_AS4:
		case CAPABILITY_CODE_DYNAMIC:
		case CAPABILITY_CODE_ADDPATH:
		case CAPABILITY_CODE_ENHANCED_RR:
		case CAPABILITY_CODE_EXT_MESSAGE:
			break;
		case CAPABILITY_CODE_ENHE:
			bgp_dynamic_capability_enhe(pnt, action, hdr, peer);
			break;
		case CAPABILITY_CODE_ROLE:
			if (!bgp_dynamic_capability_role(pnt, action, hdr, peer)) {
				bgp_notify_send(connection, BGP_NOTIFY_OPEN_ERR,
						BGP_NOTIFY_OPEN_MALFORMED_ATTR);
				return BGP_Stop;
			}
			if (bgp_role_violation(connection))
				return BGP_Stop;
			break;
		default:
			flog_warn(EC_BGP_UNRECOGNIZED_CAPABILITY,
				  "%pBP: unrecognized capability code: %d - ignored",
				  peer, hdr->code);
			break;
		}

done:
		pnt += hdr->length + 3;
	}

	/* No FSM action necessary */
	return BGP_PACKET_NOOP;
}

/**
 * Parse BGP CAPABILITY message for peer.
 *
 * Exported for unit testing.
 *
 * @param connection
 * @param size size of the packet
 * @return as in summary
 */
int bgp_capability_receive(struct peer_connection *connection, bgp_size_t size)
{
	struct peer *peer = connection->peer;
	uint8_t *pnt;

	/* Fetch pointer. */
	pnt = stream_pnt(connection->curr);

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s rcv CAPABILITY", peer->host);

	if (!CHECK_FLAG(peer->cap, PEER_CAP_DYNAMIC_ADV) ||
	    !CHECK_FLAG(peer->cap, PEER_CAP_DYNAMIC_RCV)) {
		flog_err(EC_BGP_NO_CAP,
			 "%s [Error] BGP dynamic capability is not enabled",
			 peer->host);
		bgp_notify_send(connection, BGP_NOTIFY_HEADER_ERR,
				BGP_NOTIFY_HEADER_BAD_MESTYPE);
		return BGP_Stop;
	}

	/* Status must be Established. */
	if (!peer_established(connection)) {
		flog_err(EC_BGP_NO_CAP,
			 "%s [Error] Dynamic capability packet received under status %s",
			 peer->host,
			 lookup_msg(bgp_status_msg, connection->status, NULL));
		bgp_notify_send_fsm_error(connection, BGP_MSG_CAPABILITY);
		return BGP_Stop;
	}

	/* Parse packet. */
	return bgp_capability_msg_parse(connection, pnt, size);
}

/*
 * Called from the close handler, bgp_process_conn_error(), when the peer
 * closes an Established session that will be kept as a graceful restart, but
 * messages it sent before closing are still waiting on ibuf.
 *
 * The close is not handled yet. bgp_process_packet() processes the messages
 * first, in the order they arrived and in its normal bounded runs, and then
 * queues the close again (see bgp_close_if_ibuf_done()). This way the routes
 * kept as stale are the peer's latest ones: for example, a withdraw sent just
 * before the close is applied.
 *
 * If one of the messages ends the session (for example a NOTIFICATION),
 * the close is not needed any more.
 *
 * Our fd stays open until bgp_stop(), which clears close_pending; until then
 * bgp_process_writes() sends nothing.
 */
void bgp_close_after_ibuf(struct peer_connection *connection, size_t queued)
{
	struct peer *peer = connection->peer;

	atomic_store_explicit(&connection->close_pending, true, memory_order_relaxed);

	frrtrace(3, frr_bgp, close_after_ibuf, connection, queued, false);

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s(%s) [Event] Connection closed (error %u, fd %d) with %zu queued message(s); handling the close after them",
			   peer->host, bgp_peer_get_connection_direction_string(connection),
			   connection->connection_errcode, connection->fd, queued);

	frr_with_mutex (&bm->peer_connection_mtx) {
		if (!peer_connection_fifo_member(&bm->connection_fifo, connection))
			peer_connection_fifo_add_tail(&bm->connection_fifo, connection);
	}
	event_add_event(bm->master, bgp_process_packet, NULL, 0, &bm->e_process_packet);
}

/*
 * Called by bgp_process_packet() after each message it processes. If the
 * peer's close is waiting for ibuf and ibuf is now empty, queue the close
 * again so bgp_process_conn_error() handles it.
 */
static void bgp_close_if_ibuf_done(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	size_t count;

	if (!atomic_load_explicit(&connection->close_pending, memory_order_relaxed))
		return;

	frr_with_mutex (&connection->io_mtx) {
		count = connection->ibuf->count;
	}

	if (count)
		return;

	/*
	 * We are good to queue the close now, but it will be handled later, only
	 * when bgp_process_conn_error() runs. Until then our fd is still open but
	 * the peer has gone, so there is a small window where Tx is still
	 * possible, and it will likely fail. A failed write ends the session as a
	 * fatal error, without graceful restart, and that can happen before this
	 * close is handled. So any writes stay blocked until bgp_stop() clears
	 * close_pending and closes the fd.
	 */
	frrtrace(3, frr_bgp, close_after_ibuf, connection, 0, true);

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s(%s) [Event] Queued message(s) processed; handling the close now",
			   peer->host, bgp_peer_get_connection_direction_string(connection));

	bgp_enqueue_conn_err(peer->bgp, connection, connection->connection_errcode);
}

/**
 * Processes a peer's input buffer.
 *
 * This function sidesteps the event loop and directly calls bgp_event_update()
 * after processing each BGP message. This is necessary to ensure proper
 * ordering of FSM events and unifies the behavior that was present previously,
 * whereby some of the packet handling functions would update the FSM and some
 * would not, making event flow difficult to understand. Please think twice
 * before hacking this.
 *
 * packet_processing is now a FIFO of connections that need to be handled
 * This loop has a maximum run of 100(BGP_PACKET_PROCESS_LIMIT) packets,
 * but each individual connection can only handle the quanta value as
 * specified in bgp_vty.c.  If the connection still has work to do, place it
 * back on the back of the queue for more work.  Do note that event_should_yield
 * is also being called to figure out if processing should stop and work
 * picked up after other items can run.  This was added *After* withdrawals
 * started being processed at scale and this function was taking cpu for 40+ seconds
 * On my machine we are getting 2-3 packets before a yield should happen in the
 * update case.  Withdrawal is 1 packet being processed(note this is a very very
 * fast computer) before other items should be run.
 *
 * Thread type: EVENT_EVENT
 * @param thread
 * @return 0
 */
void bgp_process_packet(struct event *event)
{
	/* Yes first of all get peer pointer. */
	struct peer *peer;	// peer
	struct peer_connection *connection;
	uint32_t rpkt_quanta_old; // how many packets to read
	int fsm_update_result;    // return code of bgp_event_update()
	int mprc;		  // message processing return code
	uint32_t processed = 0, curr_connection_processed = 0;
	bool more_work = false;
	size_t count;
	uint32_t total_packets_to_process;

	frr_with_mutex (&bm->peer_connection_mtx)
		connection = peer_connection_fifo_pop(&bm->connection_fifo);

	if (!connection)
		goto done;

	total_packets_to_process = BGP_PACKET_PROCESS_LIMIT;
	peer = connection->peer;
	rpkt_quanta_old = atomic_load_explicit(&peer->bgp->rpkt_quanta,
					       memory_order_relaxed);

	while ((processed < total_packets_to_process) && connection) {
		/* Guard against scheduled events that occur after peer deletion. */
		if (connection->status == Deleted || connection->status == Clearing) {
			frr_with_mutex (&bm->peer_connection_mtx)
				connection = peer_connection_fifo_pop(&bm->connection_fifo);

			if (connection)
				peer = connection->peer;

			continue;
		}

		uint8_t type = 0;
		bgp_size_t size;
		char notify_data_length[2];

		bool rearm_reads = false;

		frr_with_mutex (&connection->io_mtx) {
			rearm_reads = (bm->inq_limit && connection->ibuf->count >= bm->inq_limit);
			connection->curr = stream_fifo_pop(connection->ibuf);
		}

		if (rearm_reads)
			bgp_reads_on(connection);

		if (connection->curr == NULL) {
			frr_with_mutex (&bm->peer_connection_mtx)
				connection = peer_connection_fifo_pop(&bm->connection_fifo);


			if (connection)
				peer = connection->peer;

			continue;
		}

		/* skip the marker and copy the packet length */
		stream_forward_getp(connection->curr, BGP_MARKER_SIZE);
		memcpy(notify_data_length, stream_pnt(connection->curr), 2);

		/* read in the packet length and type */
		size = stream_getw(connection->curr);
		type = stream_getc(connection->curr);

		hook_call(bgp_packet_dump, connection, type, size, connection->curr);

		/* adjust size to exclude the marker + length + type */
		size -= BGP_HEADER_SIZE;

		/* Read rest of the packet and call each sort of packet routine
		 */
		switch (type) {
		case BGP_MSG_OPEN:
			frrtrace(2, frr_bgp, open_process, peer, size);
			atomic_fetch_add_explicit(&peer->open_in, 1,
						  memory_order_relaxed);
			mprc = bgp_open_receive(connection, size);
			if (mprc == BGP_Stop)
				flog_err(EC_BGP_PKT_OPEN,
					 "%s: BGP OPEN receipt failed for peer: %s(%s)", __func__,
					 peer->host,
					 bgp_peer_get_connection_direction_string(connection));
			break;
		case BGP_MSG_UPDATE:
			frrtrace(2, frr_bgp, update_process, peer, size);
			atomic_fetch_add_explicit(&peer->update_in, 1,
						  memory_order_relaxed);
			peer->readtime = monotime(NULL);
			mprc = bgp_update_receive(connection, size);
			if (mprc == BGP_Stop)
				flog_err(EC_BGP_UPDATE_RCV,
					 "%s: BGP UPDATE receipt failed for peer: %s(%s)",
					 __func__, peer->host,
					 bgp_peer_get_connection_direction_string(connection));
			break;
		case BGP_MSG_NOTIFY:
			frrtrace(2, frr_bgp, notification_process, peer, size);
			atomic_fetch_add_explicit(&peer->notify_in, 1,
						  memory_order_relaxed);
			mprc = bgp_notify_receive(connection, size);
			if (mprc == BGP_Stop)
				flog_err(EC_BGP_NOTIFY_RCV,
					 "%s: BGP NOTIFY receipt failed for peer: %s(%s)",
					 __func__, peer->host,
					 bgp_peer_get_connection_direction_string(connection));
			break;
		case BGP_MSG_KEEPALIVE:
			frrtrace(2, frr_bgp, keepalive_process, peer, size);
			peer->readtime = monotime(NULL);
			atomic_fetch_add_explicit(&peer->keepalive_in, 1,
						  memory_order_relaxed);
			mprc = bgp_keepalive_receive(connection, size);
			if (mprc == BGP_Stop)
				flog_err(EC_BGP_KEEP_RCV,
					 "%s: BGP KEEPALIVE receipt failed for peer: %s(%s)",
					 __func__, peer->host,
					 bgp_peer_get_connection_direction_string(connection));
			break;
		case BGP_MSG_ROUTE_REFRESH:
			frrtrace(2, frr_bgp, refresh_process, peer, size);
			atomic_fetch_add_explicit(&peer->refresh_in, 1,
						  memory_order_relaxed);
			mprc = bgp_route_refresh_receive(connection, size);
			if (mprc == BGP_Stop)
				flog_err(EC_BGP_RFSH_RCV,
					 "%s: BGP ROUTEREFRESH receipt failed for peer: %s(%s)",
					 __func__, peer->host,
					 bgp_peer_get_connection_direction_string(connection));
			break;
		case BGP_MSG_CAPABILITY:
			frrtrace(2, frr_bgp, capability_process, peer, size);
			atomic_fetch_add_explicit(&peer->dynamic_cap_in, 1,
						  memory_order_relaxed);
			mprc = bgp_capability_receive(connection, size);
			if (mprc == BGP_Stop)
				flog_err(EC_BGP_CAP_RCV,
					 "%s: BGP CAPABILITY receipt failed for peer: %s(%s)",
					 __func__, peer->host,
					 bgp_peer_get_connection_direction_string(connection));
			break;
		default:
			/* Suppress uninitialized variable warning */
			mprc = 0;
			(void)mprc;
			/*
			 * The message type should have been sanitized before
			 * we ever got here. Receipt of a message with an
			 * invalid header at this point is indicative of a
			 * security issue.
			 */
			assert (!"Message of invalid type received during input processing");
		}

		/* delete processed packet */
		stream_free(connection->curr);
		connection->curr = NULL;
		processed++;
		curr_connection_processed++;

		/* Update FSM */
		fsm_update_result = FSM_PEER_NOOP;

		if (mprc != BGP_PACKET_NOOP)
			fsm_update_result = bgp_event_update(connection, mprc);

		bool yield = event_should_yield(event);

		/*
		 * If peer was deleted, do not process any more packets. This
		 * is usually due to executing BGP_Stop or a stub deletion.
		 */
		if (fsm_update_result == FSM_PEER_TRANSFERRED ||
		    fsm_update_result == FSM_PEER_STOPPED) {
			if (yield)
				connection = NULL;
			else {
				frr_with_mutex (&bm->peer_connection_mtx) {
					connection = peer_connection_fifo_pop(&bm->connection_fifo);
				}
			}

			if (connection)
				peer = connection->peer;

			continue;
		}

		/* If a close is waiting for ibuf and it is now empty, handle it. */
		if (atomic_load_explicit(&connection->close_pending, memory_order_relaxed))
			bgp_close_if_ibuf_done(connection);

		if (curr_connection_processed >= rpkt_quanta_old || yield) {
			curr_connection_processed = 0;
			frr_with_mutex (&bm->peer_connection_mtx) {
				if (!peer_connection_fifo_member(&bm->connection_fifo, connection))
					peer_connection_fifo_add_tail(&bm->connection_fifo,
								      connection);
				if (!yield)
					connection = peer_connection_fifo_pop(&bm->connection_fifo);
				else
					connection = NULL;
			}
			if (connection)
				peer = connection->peer;

			continue;
		}

		frr_with_mutex (&connection->io_mtx) {
			if (connection->ibuf->count > 0)
				more_work = true;
			else
				more_work = false;
		}

		if (!more_work) {
			frr_with_mutex (&bm->peer_connection_mtx)
				connection = peer_connection_fifo_pop(&bm->connection_fifo);

			if (connection)
				peer = connection->peer;
		}
	}

	if (connection) {
		frr_with_mutex (&connection->io_mtx) {
			if (connection->ibuf->count > 0)
				more_work = true;
			else
				more_work = false;
		}
		frr_with_mutex (&bm->peer_connection_mtx) {
			if (more_work &&
			    !peer_connection_fifo_member(&bm->connection_fifo, connection))
				peer_connection_fifo_add_tail(&bm->connection_fifo, connection);
		}
	}

done:
	frr_with_mutex (&bm->peer_connection_mtx)
		count = peer_connection_fifo_count(&bm->connection_fifo);

	if (count)
		event_add_event(bm->master, bgp_process_packet, NULL, 0, &bm->e_process_packet);
}

/* Send EOR when routes are processed by selection deferral timer */
void bgp_send_delayed_eor(struct bgp *bgp)
{
	struct peer *peer;
	struct listnode *node, *nnode;

	/* EOR message sent in bgp_write_proceed_actions */
	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer))
		bgp_write_proceed_actions(peer->connection);
}
