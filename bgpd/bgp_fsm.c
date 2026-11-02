// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP-4 Finite State Machine
 * From RFC1771 [A Border Gateway Protocol 4 (BGP-4)]
 * Copyright (C) 1996, 97, 98 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "linklist.h"
#include "prefix.h"
#include "sockunion.h"
#include "frrevent.h"
#include "log.h"
#include "stream.h"
#include "ringbuf.h"
#include "memory.h"
#include "plist.h"
#include "workqueue.h"
#include "queue.h"
#include "filter.h"
#include "command.h"
#include "lib_errors.h"
#include "zclient.h"
#include "lib/json.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_dump.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_keepalives.h"
#include "bgpd/bgp_io.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_ls.h"

DEFINE_HOOK(peer_backward_transition, (struct peer * peer), (peer));
DEFINE_HOOK(peer_status_changed, (struct peer_connection * connection), (connection));
DEFINE_HOOK(bgp_rpki_connection_status, (const char *vrf_name), (vrf_name));

bool bgp_rpki_cache_connected(struct bgp *bgp)
{
	struct vrf *vrf = vrf_lookup_by_id(bgp->vrf_id);

	return hook_call(bgp_rpki_connection_status, vrf ? vrf->name : VRF_DEFAULT_NAME);
}

/* Definition of display strings corresponding to FSM events. This should be
 * kept consistent with the events defined in bgpd.h
 */
static const char *const bgp_event_str[] = {
	NULL,
	"BGP_Start",
	"BGP_Stop",
	"TCP_connection_open",
	"TCP_connection_open_w_delay",
	"TCP_connection_closed",
	"TCP_connection_open_failed",
	"TCP_fatal_error",
	"ConnectRetry_timer_expired",
	"Hold_Timer_expired",
	"KeepAlive_timer_expired",
	"DelayOpen_timer_expired",
	"Receive_OPEN_message",
	"Receive_KEEPALIVE_message",
	"Receive_UPDATE_message",
	"Receive_NOTIFICATION_message",
	"Clearing_Completed",
};

/* BGP FSM (finite state machine) has three types of functions.  Type
   one is thread functions.  Type two is event functions.  Type three
   is FSM functions.  Timer functions are set by bgp_timer_set
   function. */

/* BGP event function. */
void bgp_event(struct event *event);

/* BGP thread functions. */
static void bgp_start_timer(struct event *event);
static void bgp_connect_timer(struct event *event);
static void bgp_holdtime_timer(struct event *event);
static void bgp_delayopen_timer(struct event *event);
static void bgp_graceful_deferral_timer_expire(struct event *event);
static void bgp_start_deferral_timer(struct bgp *bgp, afi_t afi, safi_t safi,
				     struct graceful_restart_info *gr_info);

/* BGP GR functions. */
static bool bgp_gr_check_all_eors(struct bgp *bgp, afi_t afi, safi_t safi,
				  bool *multihop_eors_pending);

/* Register peer with NHT */
int bgp_peer_connection_reg_with_nht(struct peer_connection *connection)
{
	int connected = 0;
	struct peer *peer = connection->peer;
	struct bgp *bgp = peer->bgp;

	if (peer->sort == BGP_PEER_EBGP && peer->ttl == BGP_DEFAULT_TTL &&
	    !CHECK_FLAG(peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK) &&
	    !CHECK_FLAG(bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK))
		connected = 1;

	return bgp_find_or_add_nexthop(bgp, bgp, family2afi(connection->su.sa.sa_family),
				       SAFI_UNICAST, NULL, peer, connected, NULL, NULL);
}

static void peer_xfer_stats(struct peer *peer_dst, struct peer *peer_src)
{
	/* Copy stats over. These are only the pre-established state stats */
	peer_dst->open_in += peer_src->open_in;
	peer_dst->open_out += peer_src->open_out;
	peer_dst->keepalive_in += peer_src->keepalive_in;
	peer_dst->keepalive_out += peer_src->keepalive_out;
	peer_dst->notify_in += peer_src->notify_in;
	peer_dst->notify_out += peer_src->notify_out;
	peer_dst->dynamic_cap_in += peer_src->dynamic_cap_in;
	peer_dst->dynamic_cap_out += peer_src->dynamic_cap_out;
}

static void bgp_graceful_stale_timer_expire(struct event *event);
static void bgp_graceful_restart_timer_expire(struct event *event);

static struct peer *peer_xfer_conn(struct peer *from_peer)
{
	struct peer *peer;
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;
	enum bgp_fsm_events last_evt, last_maj_evt;
	struct peer_connection *keeper, *going_away;

	assert(from_peer != NULL);

	bgp = from_peer->bgp;
	/*
	 * Keeper is the connection that is staying around
	 */
	keeper = from_peer->connection;
	peer = from_peer->doppelganger;

	if (!peer || !peer_is_config_node(peer))
		return from_peer;

	/*
	 * from_peer is pointing at the non config node and
	 * at this point peer is pointing at the CONFIG node
	 * peer ( non incoming connection ).  The going_away pointer
	 * is the connection that is being placed on to
	 * the non Config node for deletion.
	 */
	going_away = peer->connection;

	/*
	 * Let's check that we are not going to loose known configuration
	 * state based upon doppelganger rules.
	 */
	FOREACH_AFI_SAFI (afi, safi) {
		if (from_peer->afc[afi][safi] != peer->afc[afi][safi]) {
			flog_err(
				EC_BGP_DOPPELGANGER_CONFIG,
				"from_peer->afc[%d][%d] is not the same as what we are overwriting",
				afi, safi);
			return NULL;
		}
	}

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s: peer transfer %p fd %d -> %p fd %d)",
			   from_peer->host, from_peer, from_peer->connection->fd,
			   peer, peer->connection->fd);

	bgp_writes_off(going_away);
	bgp_reads_off(going_away);

	/*
	 * Before exchanging FD remove doppelganger from
	 * keepalive peer hash. It could be possible conf peer
	 * fd is set to -1. If blocked on lock then keepalive
	 * thread can access peer pointer with fd -1.
	 */
	bgp_keepalives_off(keeper);

	event_cancel(&going_away->t_routeadv);
	event_cancel(&going_away->t_connect);
	event_cancel(&going_away->t_delayopen);
	event_cancel(&going_away->t_connect_check_r);
	event_cancel(&going_away->t_connect_check_w);
	event_cancel(&going_away->t_stop_with_notify);
	event_cancel(&keeper->t_routeadv);
	event_cancel(&keeper->t_connect);
	event_cancel(&keeper->t_delayopen);
	event_cancel(&keeper->t_connect_check_r);
	event_cancel(&keeper->t_connect_check_w);

	frr_with_mutex (&bm->peer_connection_mtx) {
		if (peer_connection_fifo_member(&bm->connection_fifo, keeper))
			peer_connection_fifo_del(&bm->connection_fifo, keeper);
	}

	/*
	 * At this point in time, it is possible that there are packets pending
	 * on various buffers. Those need to be transferred or dropped,
	 * otherwise we'll get spurious failures during session establishment.
	 */
	peer->connection = keeper;
	keeper->peer = peer;
	from_peer->connection = going_away;
	going_away->peer = from_peer;

	/*
	 * Migrate GR timers from going_away to keeper.  These were
	 * armed in bgp_stop() on the config peer's old connection.
	 * Cancel and re-arm so EVENT_ARG points to keeper, not the
	 * going_away connection that will be freed with the doppelganger.
	 */
	if (event_is_scheduled(going_away->t_gr_stale)) {
		struct timeval remain = event_timer_remain(going_away->t_gr_stale);

		event_cancel(&going_away->t_gr_stale);
		event_add_timer_tv(bm->master, bgp_graceful_stale_timer_expire, keeper, &remain,
				   &keeper->t_gr_stale);
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP %s: migrated stalepath timer (%ld sec remain) to keeper",
				   peer, __func__, (long)remain.tv_sec);
	}

	if (event_is_scheduled(going_away->t_gr_restart)) {
		struct timeval remain = event_timer_remain(going_away->t_gr_restart);

		event_cancel(&going_away->t_gr_restart);
		event_add_timer_tv(bm->master, bgp_graceful_restart_timer_expire, keeper, &remain,
				   &keeper->t_gr_restart);
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP %s: migrated restart timer (%ld sec remain) to keeper",
				   peer, __func__, (long)remain.tv_sec);
	}

	peer->as = from_peer->as;
	(void)peer_sort(peer);
	peer->v_holdtime = from_peer->v_holdtime;
	peer->v_keepalive = from_peer->v_keepalive;
	peer->v_routeadv = from_peer->v_routeadv;
	peer->v_delayopen = from_peer->v_delayopen;
	peer->v_gr_restart = from_peer->v_gr_restart;
	peer->cap = from_peer->cap;
	peer->remote_role = from_peer->remote_role;
	last_evt = peer->last_event;
	last_maj_evt = peer->last_major_event;
	peer->last_event = from_peer->last_event;
	peer->last_major_event = from_peer->last_major_event;
	from_peer->last_event = last_evt;
	from_peer->last_major_event = last_maj_evt;
	peer->remote_id = from_peer->remote_id;
	peer->max_packet_size = from_peer->max_packet_size;

	BGP_GR_ROUTER_DETECT_AND_SEND_CAPABILITY_TO_ZEBRA(bgp, bgp->peer);

	if (bgp_peer_gr_mode_get(peer) == PEER_DISABLE) {

		UNSET_FLAG(peer->sflags, PEER_STATUS_NSF_MODE);

		if (CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT)) {
			peer_nsf_stop(peer);
		}
	}

	if (peer->hostname) {
		XFREE(MTYPE_BGP_PEER_HOST, peer->hostname);
		peer->hostname = NULL;
	}
	if (from_peer->hostname != NULL)
		peer->hostname = XSTRDUP(MTYPE_BGP_PEER_HOST, from_peer->hostname);

	if (peer->domainname) {
		XFREE(MTYPE_BGP_PEER_HOST, peer->domainname);
		peer->domainname = NULL;
	}
	if (from_peer->domainname != NULL)
		peer->domainname = XSTRDUP(MTYPE_BGP_PEER_HOST, from_peer->domainname);

	if (peer->soft_version) {
		XFREE(MTYPE_BGP_SOFT_VERSION, peer->soft_version);
		peer->soft_version = NULL;
	}
	if (from_peer->soft_version)
		peer->soft_version = XSTRDUP(MTYPE_BGP_SOFT_VERSION, from_peer->soft_version);

	FOREACH_AFI_SAFI (afi, safi) {
		peer->af_sflags[afi][safi] = from_peer->af_sflags[afi][safi];
		peer->af_cap[afi][safi] = from_peer->af_cap[afi][safi];
		peer->afc_nego[afi][safi] = from_peer->afc_nego[afi][safi];
		peer->afc_adv[afi][safi] = from_peer->afc_adv[afi][safi];
		peer->afc_recv[afi][safi] = from_peer->afc_recv[afi][safi];
		peer->orf_plist[afi][safi] = from_peer->orf_plist[afi][safi];
		peer->llgr[afi][safi] = from_peer->llgr[afi][safi];
		peer->addpath_paths_limit[afi][safi] =
			from_peer->addpath_paths_limit[afi][safi];
	}

	if (bgp_getsockname(keeper) < 0) {
		flog_err(EC_LIB_SOCKET,
			 "%%bgp_getsockname() failed for %s peer %s fd %d (from_peer fd %d)",
			 (bgp_peer_get_connection_direction(peer->connection) == CONNECTION_INCOMING
				  ? "accept"
				  : ""),
			 peer->host, going_away->fd, keeper->fd);
		BGP_EVENT_ADD(going_away, BGP_Stop);
		BGP_EVENT_ADD(keeper, BGP_Stop);
		return NULL;
	}
	if (going_away->status > Active) {
		if (bgp_getsockname(going_away) < 0) {
			flog_err(EC_LIB_SOCKET,
				 "%%bgp_getsockname() failed for %s from_peer %s fd %d (peer fd %d)",

				 (bgp_peer_get_connection_direction(from_peer->connection) ==
						  CONNECTION_INCOMING
					  ? "accept"
					  : ""),
				 from_peer->host, going_away->fd, keeper->fd);
			bgp_stop(going_away);
			from_peer = NULL;
		}
	}


	// Note: peer_xfer_stats() must be called with I/O turned OFF
	if (from_peer)
		peer_xfer_stats(peer, from_peer);

	/* Register peer for NHT. This is to allow RAs to be enabled when
	 * needed, even on a passive connection.
	 */
	bgp_peer_connection_reg_with_nht(keeper);
	if (from_peer)
		bgp_replace_nexthop_by_peer(from_peer->connection, peer->connection);

	bgp_reads_on(keeper);
	bgp_writes_on(keeper);

	frr_with_mutex (&bm->peer_connection_mtx) {
		if (!peer_connection_fifo_member(&bm->connection_fifo, keeper)) {
			peer_connection_fifo_add_tail(&bm->connection_fifo, keeper);
		}
	}
	event_add_event(bm->master, bgp_process_packet, NULL, 0, &bm->e_process_packet);

	return (peer);
}

static void bgp_refresh_stalepath_timers_stop(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	struct peer_af *paf;
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi) {
		paf = peer_af_find(peer, afi, safi);
		if (!paf || !event_is_scheduled(paf->t_refresh_stalepath))
			continue;

		event_cancel(&paf->t_refresh_stalepath);

		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP route-refresh stalepath timer for %s/%s stopped for %s",
				   peer, afi2str(afi), safi2str(safi),
				   bgp_peer_get_connection_direction_string(connection));
	}
}

/* Hook function called after bgp event is occered.  And vty's
   neighbor command invoke this function after making neighbor
   structure. */
void bgp_timer_set(struct peer_connection *connection)
{
	afi_t afi;
	safi_t safi;
	struct peer_af *paf;
	struct peer *peer = connection->peer;

	switch (connection->status) {
	case Idle:
		/* First entry point of peer's finite state machine.  In Idle
		   status start timer is on unless peer is shutdown or peer is
		   inactive.  All other timer must be turned off */
		if (BGP_PEER_START_SUPPRESSED(peer) || peer_active(connection) != BGP_PEER_ACTIVE ||
		    peer->bgp->vrf_id == VRF_UNKNOWN) {
			event_cancel(&connection->t_start);
		} else {
			BGP_TIMER_ON(connection->t_start, bgp_start_timer,
				     peer->v_start);
		}
		event_cancel(&connection->t_connect);
		event_cancel(&connection->t_holdtime);
		bgp_keepalives_off(connection);
		event_cancel(&connection->t_routeadv);
		event_cancel(&connection->t_delayopen);
		break;

	case Connect:
		/* After start timer is expired, the peer moves to Connect
		   status.  Make sure start timer is off and connect timer is
		   on. */
		event_cancel(&connection->t_start);
		if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER_DELAYOPEN))
			BGP_TIMER_ON(connection->t_connect, bgp_connect_timer,
				     (peer->v_delayopen + peer->v_connect));
		else
			BGP_TIMER_ON(connection->t_connect, bgp_connect_timer,
				     peer->v_connect);

		event_cancel(&connection->t_holdtime);
		bgp_keepalives_off(connection);
		event_cancel(&connection->t_routeadv);
		break;

	case Active:
		/* Active is waiting connection from remote peer.  And if
		   connect timer is expired, change status to Connect. */
		event_cancel(&connection->t_start);
		/* If peer is passive mode or held by BFD strict mode, do not set
		 * connect timer. Same when waiting for a restarting GR peer,
		 * unless a graceful NOTIFICATION (RFC 8538) started the wait:
		 * then both ends wait, and one of them has to connect.
		 */
		if (CHECK_FLAG(peer->flags, PEER_FLAG_PASSIVE) ||
		    (CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT) &&
		     !CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_NOTIFY)) ||
		    CHECK_FLAG(peer->sflags, PEER_STATUS_BFD_STRICT_HOLD)) {
			event_cancel(&connection->t_connect);
		} else {
			if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER_DELAYOPEN))
				BGP_TIMER_ON(connection->t_connect,
					     bgp_connect_timer,
					     (peer->v_delayopen +
					      peer->v_connect));
			else
				BGP_TIMER_ON(connection->t_connect,
					     bgp_connect_timer, peer->v_connect);
		}
		event_cancel(&connection->t_holdtime);
		bgp_keepalives_off(connection);
		event_cancel(&connection->t_routeadv);
		break;

	case OpenSent:
		/* OpenSent status. */
		event_cancel(&connection->t_start);
		event_cancel(&connection->t_connect);
		if (peer->v_holdtime != 0) {
			BGP_TIMER_ON(connection->t_holdtime, bgp_holdtime_timer,
				     peer->v_holdtime);
		} else {
			event_cancel(&connection->t_holdtime);
		}
		bgp_keepalives_off(connection);
		event_cancel(&connection->t_routeadv);
		event_cancel(&connection->t_delayopen);
		break;

	case OpenConfirm:
		/* OpenConfirm status. */
		event_cancel(&connection->t_start);
		event_cancel(&connection->t_connect);

		/*
		 * If the negotiated Hold Time value is zero, then the Hold Time
		 * timer and KeepAlive timers are not started.
		 * Additionally if a different hold timer has been negotiated
		 * than we must stop then start the timer again
		 */
		event_cancel(&connection->t_holdtime);
		if (peer->v_holdtime == 0)
			bgp_keepalives_off(connection);
		else {
			BGP_TIMER_ON(connection->t_holdtime, bgp_holdtime_timer,
				     peer->v_holdtime);
			bgp_keepalives_on(connection);
		}
		event_cancel(&connection->t_routeadv);
		event_cancel(&connection->t_delayopen);
		break;

	case Established:
		/* In Established status start and connect timer is turned
		   off. */
		event_cancel(&connection->t_start);
		event_cancel(&connection->t_connect);
		event_cancel(&connection->t_delayopen);

		/*
		 * Same as OpenConfirm, if holdtime is zero then both holdtime
		 * and keepalive must be turned off.
		 * Additionally if a different hold timer has been negotiated
		 * then we must stop then start the timer again
		 */
		event_cancel(&connection->t_holdtime);
		if (peer->v_holdtime == 0)
			bgp_keepalives_off(connection);
		else {
			BGP_TIMER_ON(connection->t_holdtime, bgp_holdtime_timer,
				     peer->v_holdtime);
			bgp_keepalives_on(connection);
		}
		break;
	case Deleted:
		event_cancel(&connection->t_gr_restart);
		event_cancel(&connection->t_gr_stale);

		FOREACH_AFI_SAFI (afi, safi) {
			paf = peer_af_find(peer, afi, safi);
			if (paf)
				event_cancel(&paf->t_llgr_stale);
		}

		event_cancel(&connection->t_pmax_restart);
		bgp_refresh_stalepath_timers_stop(connection);
		fallthrough;
	case Clearing:
		event_cancel(&connection->t_start);
		event_cancel(&connection->t_connect);
		event_cancel(&connection->t_holdtime);
		bgp_keepalives_off(connection);
		event_cancel(&connection->t_routeadv);
		event_cancel(&connection->t_delayopen);
		break;
	case BGP_STATUS_MAX:
		flog_err(EC_LIB_DEVELOPMENT,
			 "BGP_STATUS_MAX while a legal state is not valid state for the FSM");
		break;
	}
}

/* BGP start timer.  This function set BGP_Start event to thread value
   and process event. */
static void bgp_start_timer(struct event *event)
{
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;

	frrtrace(2, frr_bgp, session_state_change, peer, 1);
	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s [FSM] Timer (start timer expire for %s).", peer->host,
			   bgp_peer_get_connection_direction_string(connection));

	EVENT_VAL(event) = BGP_Start;
	bgp_event(event); /* bgp_event unlocks peer */
}

/* BGP connect retry timer. */
static void bgp_connect_timer(struct event *event)
{
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;

	/* stop the DelayOpenTimer if it is running */
	event_cancel(&connection->t_delayopen);

	assert(!connection->t_write);
	assert(!connection->t_read);

	frrtrace(2, frr_bgp, session_state_change, peer, 2);
	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s [FSM] Timer (connect timer (%us) expire for %s)", peer->host,
			   peer->v_connect, bgp_peer_get_connection_direction_string(connection));

	if (bgp_peer_get_connection_direction(connection) == CONNECTION_INCOMING)
		bgp_stop(connection);
	else {
		if (frr_default_chosen() != FRR_DEFAULT_DATACENTER) {
			if (!peer->connect)
				peer->v_connect = MIN(BGP_MAX_CONNECT_RETRY, peer->v_connect * 2);
		}
		EVENT_VAL(event) = ConnectRetry_timer_expired;
		bgp_event(event); /* bgp_event unlocks peer */
	}
}

/* BGP holdtime timer. */
static void bgp_holdtime_timer(struct event *event)
{
	atomic_size_t inq_count;
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;

	frrtrace(2, frr_bgp, session_state_change, peer, 3);
	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s [FSM] Timer (holdtime timer expire for %s)", peer->host,
			   bgp_peer_get_connection_direction_string(connection));

	/*
	 * Given that we do not have any expectation of ordering
	 * for handling packets from a peer -vs- handling
	 * the hold timer for a peer as that they are both
	 * events on the peer.  If we have incoming
	 * data on the peers inq, let's give the system a chance
	 * to handle that data.  This can be especially true
	 * for systems where we are heavily loaded for one
	 * reason or another.
	 */
	frr_with_mutex (&connection->io_mtx) {
		inq_count = atomic_load_explicit(&connection->ibuf->count, memory_order_relaxed);
	}

	/*
	 * Also start the hold timer again while the peer's close is pending (see
	 * bgp_close_after_ibuf()). ibuf can already be empty then: all the queued
	 * messages were processed and the close was queued again, but
	 * bgp_process_conn_error() is only scheduled and has not run yet. A hold
	 * timer expiry in this gap sees ibuf as empty and would end the session
	 * itself. In that case, close_pending decides here whether the routes are
	 * kept for graceful restart, not this timer. bgp_stop() cancels this
	 * timer when the close is handled later.
	 */
	if (inq_count || atomic_load_explicit(&connection->close_pending, memory_order_relaxed)) {
		BGP_TIMER_ON(connection->t_holdtime, bgp_holdtime_timer,
			     peer->v_holdtime);
		return;
	}

	EVENT_VAL(event) = Hold_Timer_expired;
	bgp_event(event); /* bgp_event unlocks peer */
}

void bgp_routeadv_timer(struct event *event)
{
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;

	frrtrace(2, frr_bgp, session_state_change, peer, 4);
	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s [FSM] Timer (routeadv timer expire for %s)", peer->host,
			   bgp_peer_get_connection_direction_string(connection));

	peer->synctime = monotime(NULL);

	event_add_timer_msec(bm->master, bgp_generate_updgrp_packets, connection,
			     0, &connection->t_generate_updgrp_packets);

	/* MRAI timer will be started again when FIFO is built, no need to
	 * do it here.
	 */
}

/* RFC 4271 DelayOpenTimer */
void bgp_delayopen_timer(struct event *event)
{
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;

	frrtrace(2, frr_bgp, session_state_change, peer, 5);
	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s [FSM] Timer (DelayOpentimer expire for %s)", peer->host,
			   bgp_peer_get_connection_direction_string(connection));

	EVENT_VAL(event) = DelayOpen_timer_expired;
	bgp_event(event); /* bgp_event unlocks peer */
}

/* BGP Peer Down Cause */
const char *const peer_down_str[] = {
	"never",
	"Router ID changed",
	"Remote AS changed",
	"Local AS change",
	"Cluster ID changed",
	"Confederation identifier changed",
	"Confederation peer changed",
	"RR client config change",
	"RS client config change",
	"Update source change",
	"Address family activated",
	"Admin. shutdown",
	"User reset",
	"BGP Notification received",
	"BGP Notification send",
	"Peer closed the session",
	"Neighbor deleted",
	"Peer-group add member",
	"Peer-group delete member",
	"Capability changed",
	"Passive config change",
	"Multihop config change",
	"NSF peer closed the session",
	"Intf peering v6only config change",
	"BFD down initiated",
	"Interface down",
	"Neighbor address lost",
	"No path to specified Neighbor",
	"Waiting for peer address",
	"Waiting for VRF to be initialized",
	"No AFI/SAFI activated for peer",
	"AS Set config change",
	"No RPKI cache server connected",
	"Reached received prefix count",
	"Socket Error",
	"Admin. shutdown (RTT)",
	"Suppress Fib Turned On or Off",
	"Password config change",
	"Router ID is missing",
	"Cease: unspecific",
	"Cease: peer de-configured",
	"Cease: connection rejected",
	"Cease: other config change",
	"Cease: connection collision",
	"Cease: out of resources",
	"Cease: hard reset",
	"Cease: subcode unknown",
	"Bound interface deleted",
};

static void bgp_graceful_restart_timer_off(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI (afi, safi)
		if (CHECK_FLAG(peer->af_sflags[afi][safi],
			       PEER_STATUS_LLGR_WAIT))
			return;

	UNSET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT | PEER_STATUS_NSF_NOTIFY);
	event_cancel(&connection->t_gr_stale);

	if (peer_dynamic_neighbor(peer) &&
	    !(CHECK_FLAG(peer->flags, PEER_FLAG_DELETE))) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s (dynamic neighbor) deleted (%s) for %s", __func__,
				   peer->host,
				   bgp_peer_get_connection_direction_string(connection));
		peer_delete(peer);
		/*
		 * peer_delete() may free the connection; don't touch it again
		 */
		return;
	}

	bgp_timer_set(connection);
}

static void bgp_llgr_stale_timer_expire(struct event *event)
{
	struct peer_af *paf;
	struct peer *peer;
	afi_t afi;
	safi_t safi;

	paf = EVENT_ARG(event);

	peer = paf->peer;
	afi = paf->afi;
	safi = paf->safi;

	/* If the timer for the "Long-lived Stale Time" expires before the
	 * session is re-established, the helper MUST delete all the
	 * stale routes from the neighbor that it is retaining.
	 */
	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%pBP Long-lived stale timer (%s) expired for %s", peer,
			   get_afi_safi_str(afi, safi, false),
			   bgp_peer_get_connection_direction_string(peer->connection));

	UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_LLGR_WAIT);

	bgp_clear_stale_route(peer, afi, safi);

	bgp_graceful_restart_timer_off(peer->connection);
}

static void bgp_set_llgr_stale(struct peer *peer, afi_t afi, safi_t safi)
{
	struct bgp *bgp = peer->bgp;
	struct bgp_dest *dest;
	struct bgp_path_info *pi, *next;
	struct bgp_table *table;
	struct attr attr;
	struct attr *old_attr;

	if (bgp_safi_has_rd_table(safi)) {
		for (dest = bgp_table_top(bgp->rib[afi][safi]); dest; dest = bgp_route_next(dest)) {
			struct bgp_dest *rm;

			table = bgp_dest_get_bgp_table_info(dest);
			if (!table)
				continue;

			for (rm = bgp_table_top(table); rm;
			     rm = bgp_route_next(rm))
				for (pi = bgp_dest_get_bgp_path_info(rm);
				     (pi != NULL) && (next = pi->next, 1); pi = next) {
					if (pi->peer != peer)
						continue;

					if (bgp_attr_get_community(pi->attr) &&
					    community_include(
						    bgp_attr_get_community(
							    pi->attr),
						    COMMUNITY_NO_LLGR))
						continue;

					if (bgp_attr_get_community(pi->attr) &&
					    community_include(bgp_attr_get_community(pi->attr),
							      COMMUNITY_LLGR_STALE))
						continue;

					if (bgp_debug_neighbor_events(peer))
						zlog_debug("%pBP Long-lived set stale community (LLGR_STALE) for: %pFX",
							   peer, bgp_dest_get_prefix(rm));

					bgp_attr_dup_into(&attr, pi->attr);
					bgp_attr_add_llgr_community(&attr);
					old_attr = pi->attr;
					pi->attr = bgp_attr_intern(&attr);
					bgp_attr_unintern(&old_attr);
					bgp_process(bgp, rm, pi, afi, safi);
				}
		}
	} else {
		for (dest = bgp_table_top(bgp->rib[afi][safi]); dest; dest = bgp_route_next(dest))
			for (pi = bgp_dest_get_bgp_path_info(dest);
			     (pi != NULL) && (next = pi->next, 1); pi = next) {
				if (pi->peer != peer)
					continue;

				if (bgp_attr_get_community(pi->attr) &&
				    community_include(
					    bgp_attr_get_community(pi->attr),
					    COMMUNITY_NO_LLGR))
					continue;

				if (bgp_attr_get_community(pi->attr) &&
				    community_include(bgp_attr_get_community(pi->attr),
						      COMMUNITY_LLGR_STALE))
					continue;

				if (bgp_debug_neighbor_events(peer))
					zlog_debug("%pBP Long-lived set stale community (LLGR_STALE) for: %pFX",
						   peer, bgp_dest_get_prefix(dest));

				bgp_attr_dup_into(&attr, pi->attr);
				bgp_attr_add_llgr_community(&attr);
				old_attr = pi->attr;
				pi->attr = bgp_attr_intern(&attr);
				bgp_attr_unintern(&old_attr);
				bgp_process(bgp, dest, pi, afi, safi);
			}
	}
}

static void bgp_graceful_restart_timer_expire(struct event *event)
{
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;
	struct peer *tmp_peer;
	struct listnode *node, *nnode;
	struct peer_af *paf;
	afi_t afi;
	safi_t safi;

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%pBP graceful restart timer expired and graceful restart stalepath timer stopped for %s",
			   peer, bgp_peer_get_connection_direction_string(connection));

	FOREACH_AFI_SAFI (afi, safi) {
		if (!peer->nsf[afi][safi])
			continue;

		/* Once the "Restart Time" period ends, the LLGR period is
		 * said to have begun and the following procedures MUST be
		 * performed:
		 *
		 * The helper router MUST start a timer for the
		 * "Long-lived Stale Time".
		 *
		 * The helper router MUST attach the LLGR_STALE community
		 * for the stale routes being retained. Note that this
		 * requirement implies that the routes would need to be
		 * readvertised, to disseminate the modified community.
		 */
		if (peer->llgr[afi][safi].stale_time) {
			paf = peer_af_find(peer, afi, safi);
			if (!paf)
				continue;

			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP Long-lived stale timer (%s) started for %d sec for %s",
					   peer, get_afi_safi_str(afi, safi, false),
					   peer->llgr[afi][safi].stale_time,
					   bgp_peer_get_connection_direction_string(connection));

			SET_FLAG(peer->af_sflags[afi][safi],
				 PEER_STATUS_LLGR_WAIT);

			bgp_set_llgr_stale(peer, afi, safi);
			bgp_clear_stale_route(peer, afi, safi);

			event_add_timer(bm->master, bgp_llgr_stale_timer_expire, paf,
					peer->llgr[afi][safi].stale_time, &paf->t_llgr_stale);

			for (ALL_LIST_ELEMENTS(peer->bgp->peer, node, nnode,
					       tmp_peer))
				bgp_announce_route(tmp_peer, afi, safi, false);
		} else {
			bgp_clear_stale_route(peer, afi, safi);
		}
	}

	bgp_graceful_restart_timer_off(connection);
}

static void bgp_graceful_stale_timer_expire(struct event *event)
{
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;
	struct peer_af *paf;
	afi_t afi;
	safi_t safi;

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%pBP graceful restart stalepath timer expired for %s", peer,
			   bgp_peer_get_connection_direction_string(connection));

	/*
	 * RFC 9494 §4.3: for LLGR-negotiated AFI/SAFI, retention is bounded
	 * by the Long-Lived Stale Time, not stalepath-time. Skip the delete
	 * if LLGR retention is (or will be) active for this AFI/SAFI:
	 *   - paf->t_llgr_stale scheduled: the LLGR window is already
	 *     running; t_gr_restart has fired but didn't cancel t_gr_stale
	 *     (bgp_graceful_restart_timer_off() bails when any AFI/SAFI is
	 *     in PEER_STATUS_LLGR_WAIT).
	 *   - t_gr_restart scheduled and LLGR negotiated for this AFI/SAFI:
	 *     still in the restart-time window; t_llgr_stale will be armed
	 *     by bgp_graceful_restart_timer_expire() when t_gr_restart fires.
	 * Using the t_llgr_stale scheduled state (rather than the configured
	 * stale_time) also covers the case where stale_time is reconfigured
	 * to 0 mid-flight while the timer is still running.
	 * Non-LLGR AFI/SAFIs keep the original delete-now behaviour.
	 */
	FOREACH_AFI_SAFI_NSF (afi, safi) {
		if (!peer->nsf[afi][safi])
			continue;

		paf = peer_af_find(peer, afi, safi);
		if ((paf && event_is_scheduled(paf->t_llgr_stale)) ||
		    (peer->llgr[afi][safi].stale_time &&
		     event_is_scheduled(connection->t_gr_restart))) {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP graceful restart stalepath timer expired for %s: LLGR active for %s, skip stale route clear",
					   peer,
					   bgp_peer_get_connection_direction_string(connection),
					   get_afi_safi_str(afi, safi, false));
			continue;
		}

		bgp_clear_stale_route(peer, afi, safi);
	}
}

/*
 * Start the tier-2 selection deferral timer thread for the specified AFI, SAFI,
 * mark peers from whom we need an EOR
 */
void bgp_start_tier2_deferral_timer(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct afi_safi_info *thread_info;

	struct graceful_restart_info *gr_info = &(bgp->gr_info[afi][safi]);

	/*
	 * tier-2 deferral timer is already running
	 */
	if (event_is_scheduled(gr_info->t_select_deferral_tier2)) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: tier-2 path-select deferral timer for %s, duration %d is running",
				   bgp->name_pretty, get_afi_safi_str(afi, safi, false),
				   bgp->select_defer_time);
		return;
	}

	/* Start the timer */
	thread_info = XMALLOC(MTYPE_TMP, sizeof(struct afi_safi_info));

	thread_info->afi = afi;
	thread_info->safi = safi;
	thread_info->bgp = bgp;
	thread_info->tier2_gr = true;

	event_add_timer(bm->master, bgp_graceful_deferral_timer_expire, thread_info,
			bgp->select_defer_time, &gr_info->t_select_deferral_tier2);

	/*
	 * This stage is open again. A previous cycle can leave
	 * select_defer_over_tier2 set, which makes
	 * BGP_GR_SELECT_DEFER_DONE() true as soon as directly connected
	 * peers finish and sends UPDATE_COMPLETE before the multihop
	 * End-of-RIB.
	 */
	gr_info->select_defer_over_tier2 = false;
	gr_info->route_sync_tier2 = false;
	gr_info->select_defer_tier2_required = true;

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: Started tier-2 path-select deferral timer for %s, duration %ds",
			   bgp->name_pretty, get_afi_safi_str(afi, safi, false),
			   bgp->select_defer_time);

	frrtrace(5, frr_bgp, gr_deferral_timer_start, bgp->name_pretty, afi, safi,
		 bgp->select_defer_time, 2);
}

/* Selection deferral timer processing function */
static void bgp_graceful_deferral_timer_expire(struct event *event)
{
	struct afi_safi_info *info;
	afi_t afi;
	safi_t safi;
	struct bgp *bgp;
	bool tier2_gr;
	bool multihop_eors_pending = false;

	info = EVENT_ARG(event);
	afi = info->afi;
	safi = info->safi;
	bgp = info->bgp;
	tier2_gr = info->tier2_gr;
	XFREE(MTYPE_TMP, info);

	/*
	 * If tier 2 timer expired then set then set the
	 * select_defer_over_tier2 to true to indicate that
	 * BGP tier2 bestpath selection can be done now.
	 */
	if (tier2_gr)
		bgp->gr_info[afi][safi].select_defer_over_tier2 = true;
	else
		bgp->gr_info[afi][safi].select_defer_over = true;

	/* Check if graceful restart deferral completion is needed */
	if (BGP_SUPPRESS_FIB_ENABLED(bgp) &&
	    bgp_gr_check_all_eors(bgp, afi, safi, &multihop_eors_pending) &&
	    !bgp->gr_info[afi][safi].gr_deferred && bgp->gr_route_sync_pending) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: Triggering GR deferral completion from timer expiry for %s",
				   bgp->name_pretty, get_afi_safi_str(afi, safi, false));
		bgp_process_gr_deferral_complete(bgp, afi, safi);
		return;
	}

	/* Best path selection */
	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: Starting %s deferred path selection for %s, #routes %d -- timeout",
			   bgp->name_pretty, tier2_gr ? "2nd" : "1st",
			   get_afi_safi_str(afi, safi, false), bgp->gr_info[afi][safi].gr_deferred);

	frrtrace(5, frr_bgp, gr_deferral_timer_expiry, bgp->name_pretty, tier2_gr, afi, safi,
		 bgp->gr_info[afi][safi].gr_deferred);

	bgp_do_deferred_path_selection(bgp, afi, safi);
}

static bool bgp_update_delay_applicable(struct bgp *bgp)
{
	/* update_delay_over flag should be reset (set to 0) for any new
	   applicability of the update-delay during BGP process lifetime.
	   And it should be set after an occurrence of the update-delay is
	   over)*/
	if (!bgp->update_delay_over)
		return true;
	return false;
}

bool bgp_update_delay_active(struct bgp *bgp)
{
	if (event_is_scheduled(bgp->t_update_delay))
		return true;
	return false;
}

bool bgp_update_delay_configured(struct bgp *bgp)
{
	if (bgp->v_update_delay)
		return true;
	return false;
}

bool bgp_advertisement_delay_applicable(struct bgp *bgp)
{
	/* advertisement_delay_over is set when the delay has completed;
	 * until then, the delay is applicable.
	 */
	if (!bgp->advertisement_delay_over)
		return true;
	return false;
}

bool bgp_advertisement_delay_active(struct bgp *bgp)
{
	if (event_is_scheduled(bgp->t_advertisement_delay))
		return true;
	return false;
}

bool bgp_advertisement_delay_configured(struct bgp *bgp)
{
	if (bgp->v_advertisement_delay)
		return true;
	return false;
}

/* Do the post-processing needed when bgp comes out of the read-only mode
   on ending the update delay. */
void bgp_update_delay_end(struct bgp *bgp)
{
	event_cancel(&bgp->t_update_delay);
	event_cancel(&bgp->t_establish_wait);

	/* Reset update-delay related state */
	bgp->update_delay_over = 1;
	bgp->established = 0;
	bgp->restarted_peers = 0;
	bgp->received_eors = 0;

	frr_timestamp(3, bgp->update_delay_end_time,
		      sizeof(bgp->update_delay_end_time));

	/*
	 * Add an end-of-initial-update marker to the main process queues so
	 * that
	 * the route advertisement timer for the peers can be started. Also set
	 * the zebra and peer update hold flags. These flags are used to achieve
	 * three stages in the update-delay post processing:
	 *  1. Finish best-path selection for all the prefixes held on the
	 * queues.
	 *     (routes in BGP are updated, and peers sync queues are populated
	 * too)
	 *  2. As the eoiu mark is reached in the bgp process routine, ship all
	 * the
	 *     routes to zebra. With that zebra should see updates from BGP
	 * close
	 *     to each other.
	 *  3. Unblock the peer update writes. With that peer update packing
	 * with
	 *     the prefixes should be at its maximum.
	 */
	bgp_add_eoiu_mark(bgp);
	bgp->main_zebra_update_hold = 1;
	bgp->main_peers_update_hold = 1;

	/*
	 * Resume the queue processing. This should trigger the event that would
	 * take care of processing any work that was queued during the read-only
	 * mode. A hold taken with bgp_meta_queue_plug() keeps it plugged.
	 */
#ifdef DEV_BUILD
	if (!bgp->meta_queue_plugged)
		work_queue_unplug(bgp->process_queue);
#else
	work_queue_unplug(bgp->process_queue);
#endif

	/* Evaluate condition-maps so condition_met is correct before routes
	 * are re-announced at the end of the update delay.
	 */
	update_group_evaluate_condition_map(bgp, false);

	/* Re-announce the routes once the update-delay timer expires.
	 * This is needed to ensure that the routes are re-advertised to the
	 * peers after the update-delay is over. E.g. default-originate.
	 */
	update_group_announce(bgp);
}

/**
 * see bgp_fsm.h
 */
void bgp_start_routeadv(struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	zlog_info("%s, update hold status %d", __func__,
		  bgp->main_peers_update_hold);

	if (bgp->main_peers_update_hold)
		return;

	frr_timestamp(3, bgp->update_delay_peers_resume_time,
		      sizeof(bgp->update_delay_peers_resume_time));

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		struct peer_connection *connection = peer->connection;

		if (!peer_established(connection))
			continue;

		event_cancel(&connection->t_routeadv);
		BGP_TIMER_ON(connection->t_routeadv, bgp_routeadv_timer, 0);
	}
}

/**
 * see bgp_fsm.h
 */
void bgp_adjust_routeadv(struct peer *peer)
{
	time_t nowtime = monotime(NULL);
	double diff;
	unsigned long remain;
	struct peer_connection *connection = peer->connection;

	/* Bypass checks for special case of MRAI being 0 */
	if (peer->v_routeadv == 0) {
		/* Stop existing timer, just in case it is running for a
		 * different
		 * duration and schedule write thread immediately.
		 */
		event_cancel(&connection->t_routeadv);

		peer->synctime = monotime(NULL);
		/* If suppress fib pending is enabled, route is advertised to
		 * peers when the status is received from the FIB. The delay
		 * is added to update group packet generate which will allow
		 * more routes to be sent in the update message
		 */
		BGP_UPDATE_GROUP_TIMER_ON(&connection->t_generate_updgrp_packets,
					  bgp_generate_updgrp_packets);
		return;
	}


	/*
	 * CASE I:
	 * If the last update was written more than MRAI back, expire the timer
	 * instantly so that we can send the update out sooner.
	 *
	 *                           <-------  MRAI --------->
	 *         |-----------------|-----------------------|
	 *         <------------- m ------------>
	 *         ^                 ^          ^
	 *         |                 |          |
	 *         |                 |     current time
	 *         |            timer start
	 *      last write
	 *
	 *                     m > MRAI
	 */
	diff = difftime(nowtime, peer->last_update);
	if (diff > (double)peer->v_routeadv) {
		event_cancel(&connection->t_routeadv);
		BGP_TIMER_ON(connection->t_routeadv, bgp_routeadv_timer, 0);
		return;
	}

	/*
	 * CASE II:
	 * - Find when to expire the MRAI timer.
	 *   If MRAI timer is not active, assume we can start it now.
	 *
	 *                      <-------  MRAI --------->
	 *         |------------|-----------------------|
	 *         <-------- m ----------><----- r ----->
	 *         ^            ^        ^
	 *         |            |        |
	 *         |            |   current time
	 *         |       timer start
	 *      last write
	 *
	 *                     (MRAI - m) < r
	 */
	if (event_is_scheduled(connection->t_routeadv))
		remain = event_timer_remain_second(connection->t_routeadv);
	else
		remain = peer->v_routeadv;
	diff = peer->v_routeadv - diff;
	if (diff <= (double)remain) {
		event_cancel(&connection->t_routeadv);
		BGP_TIMER_ON(connection->t_routeadv, bgp_routeadv_timer, diff);
	}
}

static bool bgp_maxmed_onstartup_applicable(struct bgp *bgp)
{
	if (!bgp->maxmed_onstartup_over)
		return true;
	return false;
}

bool bgp_maxmed_onstartup_configured(struct bgp *bgp)
{
	if (bgp->v_maxmed_onstartup != BGP_MAXMED_ONSTARTUP_UNCONFIGURED)
		return true;
	return false;
}

bool bgp_maxmed_onstartup_active(struct bgp *bgp)
{
	if (event_is_scheduled(bgp->t_maxmed_onstartup))
		return true;
	return false;
}

void bgp_maxmed_update(struct bgp *bgp)
{
	uint8_t maxmed_active;
	uint32_t maxmed_value;

	if (bgp->v_maxmed_admin) {
		maxmed_active = 1;
		maxmed_value = bgp->maxmed_admin_value;
	} else if (event_is_scheduled(bgp->t_maxmed_onstartup)) {
		maxmed_active = 1;
		maxmed_value = bgp->maxmed_onstartup_value;
	} else {
		maxmed_active = 0;
		maxmed_value = BGP_MAXMED_VALUE_DEFAULT;
	}

	if (bgp->maxmed_active != maxmed_active
	    || bgp->maxmed_value != maxmed_value) {
		bgp->maxmed_active = maxmed_active;
		bgp->maxmed_value = maxmed_value;

		update_group_announce(bgp);
	}
}

int bgp_fsm_error_subcode(int status)
{
	int fsm_err_subcode = BGP_NOTIFY_FSM_ERR_SUBCODE_UNSPECIFIC;

	switch (status) {
	case OpenSent:
		fsm_err_subcode = BGP_NOTIFY_FSM_ERR_SUBCODE_OPENSENT;
		break;
	case OpenConfirm:
		fsm_err_subcode = BGP_NOTIFY_FSM_ERR_SUBCODE_OPENCONFIRM;
		break;
	case Established:
		fsm_err_subcode = BGP_NOTIFY_FSM_ERR_SUBCODE_ESTABLISHED;
		break;
	default:
		break;
	}

	return fsm_err_subcode;
}

/* The maxmed onstartup timer expiry callback. */
static void bgp_maxmed_onstartup_timer(struct event *event)
{
	struct bgp *bgp;

	zlog_info("Max med on startup ended - timer expired.");

	bgp = EVENT_ARG(event);
	event_cancel(&bgp->t_maxmed_onstartup);
	bgp->maxmed_onstartup_over = 1;

	bgp_maxmed_update(bgp);
}

static void bgp_maxmed_onstartup_begin(struct bgp *bgp)
{
	/* Applicable only once in the process lifetime on the startup */
	if (bgp->maxmed_onstartup_over)
		return;

	zlog_info("Begin maxmed onstartup mode - timer %d seconds",
		  bgp->v_maxmed_onstartup);

	event_add_timer(bm->master, bgp_maxmed_onstartup_timer, bgp,
			bgp->v_maxmed_onstartup, &bgp->t_maxmed_onstartup);

	if (!bgp->v_maxmed_admin) {
		bgp->maxmed_active = 1;
		bgp->maxmed_value = bgp->maxmed_onstartup_value;
	}

	/* Route announce to all peers should happen after this in
	 * bgp_establish() */
}

static void bgp_maxmed_onstartup_process_status_change(struct peer *peer)
{
	if (peer_established(peer->connection) && !peer->bgp->established) {
		bgp_maxmed_onstartup_begin(peer->bgp);
	}
}

/* The update delay timer expiry callback. */
static void bgp_update_delay_timer(struct event *event)
{
	struct bgp *bgp;

	zlog_info("Update delay ended - timer expired.");

	bgp = EVENT_ARG(event);
	event_cancel(&bgp->t_update_delay);
	bgp_update_delay_end(bgp);
}

/* The establish wait timer expiry callback. */
static void bgp_establish_wait_timer(struct event *event)
{
	struct bgp *bgp;

	zlog_info("Establish wait - timer expired.");

	bgp = EVENT_ARG(event);
	event_cancel(&bgp->t_establish_wait);
	bgp_check_update_delay(bgp);
}

/* Advertisement-delay timer expiry callback.
 * When both update-delay and advertisement-delay are configured, route
 * advertisements are released at max(update-delay, advertisement-delay).
 * Whichever finishes last clears main_peers_update_hold and calls
 * bgp_start_routeadv(). The other release point is in bgp_route.c
 * (bgp_process_main_one, end-of-initial-update path).
 */
static void bgp_advertisement_delay_timer(struct event *thread)
{
	struct bgp *bgp;

	bgp = EVENT_ARG(thread);
	event_cancel(&bgp->t_advertisement_delay);
	bgp->advertisement_delay_over = 1;

	/* Update-delay is still in progress or best-path/zebra post-processing
	 * has not completed yet. Route advertisements will be released from
	 * bgp_route.c once update-delay post-processing finishes.
	 */
	if (bgp_update_delay_active(bgp) || bgp->main_zebra_update_hold) {
		zlog_info("Advertisement delay expired for %s, update-delay processing not yet complete",
			  bgp->name_pretty);
		return;
	}

	zlog_info("Advertisement delay ended for %s.", bgp->name_pretty);

	frr_timestamp(3, bgp->advertisement_delay_resume_time,
		      sizeof(bgp->advertisement_delay_resume_time));

	bgp->main_peers_update_hold = 0;
	bgp_start_routeadv(bgp);
}

/*
 * Begin advertisement-delay.
 * Set the hold flag and start the timer.
 */
static void bgp_advertisement_delay_begin(struct bgp *bgp)
{
	bgp->advertisement_delay_started = 1;
	bgp->main_peers_update_hold = 1;
	event_add_timer(bm->master, bgp_advertisement_delay_timer, bgp, bgp->v_advertisement_delay,
			&bgp->t_advertisement_delay);
	zlog_info("Advertisement delay started - %d seconds for %s", bgp->v_advertisement_delay,
		  bgp->name_pretty);
}

/*
 * Called when any peer reaches Established.
 * Start advertisement-delay for every instance that has it configured.
 *
 * The peer that triggered this belongs to one instance, but the timer is
 * started for all of them, so graceful-restart has to be checked per instance
 * here.  gr_route_sync_pending is true only while that instance is actually
 * retaining routes for a graceful restart, which is what advertisement-delay
 * has to stay out of the way of.
 */
static void bgp_peer_established_handle_all_vrfs(void)
{
	struct listnode *node;
	struct bgp *bgp;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!bgp_advertisement_delay_configured(bgp))
			continue;

		if (bgp->gr_route_sync_pending)
			continue;

		if (bgp_advertisement_delay_applicable(bgp) && !bgp->advertisement_delay_started)
			bgp_advertisement_delay_begin(bgp);
	}
}

/* Steps to begin the update delay:
     - initialize queues if needed
     - stop the queue processing
     - start the timer */
static void bgp_update_delay_begin(struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	/* Stop the processing of queued work. Enqueue shall continue */
	work_queue_plug(bgp->process_queue);

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer))
		peer->update_delay_over = 0;

	/* Start the update-delay timer */
	event_add_timer(bm->master, bgp_update_delay_timer, bgp,
			bgp->v_update_delay, &bgp->t_update_delay);

	if (bgp->v_establish_wait != bgp->v_update_delay)
		event_add_timer(bm->master, bgp_establish_wait_timer, bgp,
				bgp->v_establish_wait, &bgp->t_establish_wait);

	frr_timestamp(3, bgp->update_delay_begin_time,
		      sizeof(bgp->update_delay_begin_time));
}

static void bgp_update_delay_process_status_change(struct peer *peer)
{
	struct bgp *bgp = peer->bgp;

	if (peer_established(peer->connection)) {
		if (!bgp->established++) {
			bgp_update_delay_begin(bgp);
			zlog_info("Begin read-only mode - update-delay timer %d seconds",
				  bgp->v_update_delay);
		}
		if (CHECK_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_R_BIT_RCV))
			bgp_update_restarted_peers(peer->connection);
	}
	if (peer->connection->ostatus == Established && bgp_update_delay_active(bgp)) {
		/* Adjust the update-delay state to account for this flap.
		   NOTE: Intentionally skipping adjusting implicit_eors or
		   explicit_eors
		   counters. Extra sanity check in bgp_check_update_delay()
		   should
		   be enough to take care of any additive discrepancy in bgp eor
		   counters */
		bgp->established--;
		peer->update_delay_over = 0;
	}
}

static bool bgp_gr_check_all_eors(struct bgp *bgp, afi_t afi, safi_t safi,
				  bool *multihop_eors_pending)
{
	struct listnode *node, *nnode;
	struct peer *peer = NULL;
	bool eor_rcvd_from_all_mh_peers = true;

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: Checking all peers for EOR receipt for %s", bgp->name_pretty,
			   get_afi_safi_str(afi, safi, false));

	frrtrace(4, frr_bgp, gr_eors, bgp->name_pretty, afi, safi, 1);

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("....examining peer %s status %s flags 0x%" PRIx64
				   " af_sflags 0x%x",
				   peer->host,
				   lookup_msg(bgp_status_msg, peer->connection->status, NULL),
				   peer->flags, peer->af_sflags[afi][safi]);
		if (!peer_is_config_node(peer) || CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN) ||
		    !CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART))
			continue;

		if (!CHECK_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR))
			continue;

		if (!CHECK_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_EOR_RECEIVED)) {
			/*
			 * Skip peers that do not have this AFI/SAFI
			 * configured/activated; they cannot have negotiated
			 * the AF nor send an EOR for it, so waiting for one
			 * would block GR fast-cancel indefinitely.
			 */
			if (!peer->afc[afi][safi]) {
				if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
					zlog_debug(".... Ignoring EOR from %s. %s is not configured",
						   peer->host, get_afi_safi_str(afi, safi, false));
				continue;
			}

			if (!bgp->gr_multihop_peer_exists) {
				/*
				 * This instance doesn't have a mix of directly
				 * connected and multihop peers. So we don't
				 * need to do 2 level deferred bestpath
				 * calculation.
				 */
				if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
					zlog_debug(".... EOR still awaited from this peer for %s",
						   get_afi_safi_str(afi, safi, false));
				frrtrace(5, frr_bgp, gr_eor_peer, bgp->name_pretty, afi, safi,
					 peer->host, 1);

				return false;
			}

			/*
			 * This afi-safi(v4-uni or v6-unicast) has a mix
			 * of directly connected and multihop peers.
			 * Since multihop peers could depend on prefixes
			 * learnt from directly connected peers to form
			 * the BGP session, BGP needs to do 2 level
			 * deferred bestpath selection.
			 *
			 * 1st level of deferred bestpath selection will
			 * be done when EORs are received from all the
			 * directly connected peers, or when the
			 * select-deferral-timer expires. If the timer
			 * expired, it means that some of the directly
			 * connected peers didn't come up at all. So on
			 * timer expiry, BGP will check to see if
			 * there's a mix of directly-connected and
			 * multihop peers for that afi-safi. if yes,
			 * then BGP will start the tier2-select-deferral
			 * timer and wait for all the multihop peers to
			 * come up, send EORs and then do 2nd deferred
			 * bestpath selection.
			 *
			 * After EORs are rcvd from all the directly
			 * connected peers, BGP will check if there are
			 * any multihop peers from whom we are yet to
			 * rcv EORs. If yes, BGP will start
			 * tier2-select-deferral timer and wait for all
			 * the multihop peers to come up and send EORs.
			 *
			 * If before tier2-select-deferral timer expiry,
			 * if all multihop peers send EOR then BGP will
			 * cancel the tier2 timer and do 2nd deferred
			 * bestpath selection.
			 *
			 * Here, even if the peerB has
			 * disable-connected-check configured, it will
			 * be treated as directly connected peer. This
			 * is because, peerB's session coming up
			 * wouldn't depend on some other BGP session
			 * coming up and learning prefixes.
			 */
			if (PEER_IS_MULTIHOP(peer)) {
				/*
				 * If we have not received EOR from a
				 * multihop peer, start the tier2
				 * select-deferral-timer only if EORs
				 * are rcvd from all the directly
				 * connected peers
				 */
				eor_rcvd_from_all_mh_peers = false;
				if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
					zlog_debug(".... EOR still awaited from this multihop peer for %s",
						   get_afi_safi_str(afi, safi, false));
				frrtrace(5, frr_bgp, gr_eor_peer, bgp->name_pretty, afi, safi,
					 peer->host, 3);
			} else {
				/*
				 * If EOR from directly connected peer
				 * is not rcvd even after tier1 timer
				 * expiry, then we are going to ignore
				 * this peer since this peer may not
				 * come up at all.
				 */
				if (bgp->gr_info[afi][safi].select_defer_over) {
					if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
						zlog_debug(".... Ignoring directly connected peer %s. Tier1 GR timer has expired already for %s",
							   peer->host,
							   get_afi_safi_str(afi, safi, false));
					frrtrace(5, frr_bgp, gr_eor_peer, bgp->name_pretty, afi,
						 safi, peer->host, 2);
					continue;
				}
				/*
				 * If this is a directly connected peer
				 * and if we haven't received EOR from
				 * this peer yet, then we will wait to
				 * do the 1st round of deferred
				 * bestpath.
				 */
				if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
					zlog_debug(".... EOR still awaited from this directly connected peer for %s",
						   get_afi_safi_str(afi, safi, false));
				frrtrace(5, frr_bgp, gr_eor_peer, bgp->name_pretty, afi, safi,
					 peer->host, 5);

				return false;
			}
		}
	}

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug(".... EOR received from all directly connected peers for %s",
			   get_afi_safi_str(afi, safi, false));
	frrtrace(4, frr_bgp, gr_eors, bgp->name_pretty, afi, safi, 2);

	/*
	 * EOR is rcvd from all the directly connected peers at this point.
	 *
	 * If EOR is not rcvd from all of the multihop(MH) peers
	 * for this AFI-SAFI then start the tier2-select-deferral-timer
	 * and wait for all MH peers to comeup.
	 *
	 * Note that tier2 GR select deferral timer is started only
	 * after EOR is rcvd from all the directly connected peers.
	 *
	 * If EORs is not rcvd from all the directly connected peers
	 * then select deferral timer will expire. So when select deferral timer
	 * expires, we will check if there are any multihop peers from whom
	 * we have not rcvd EOR yet. If we find any and if the tier2 timer has
	 * not been started yet, then we will start the timer there.
	 */
	if (!eor_rcvd_from_all_mh_peers) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug(".... EOR NOT received from all multihop peers for %s",
				   get_afi_safi_str(afi, safi, false));
		frrtrace(4, frr_bgp, gr_eors, bgp->name_pretty, afi, safi, 3);

		bgp_start_tier2_deferral_timer(bgp, afi, safi);
		*multihop_eors_pending = true;
	} else {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug(".... EOR received from all expected peers for %s",
				   get_afi_safi_str(afi, safi, false));
		frrtrace(4, frr_bgp, gr_eors, bgp->name_pretty, afi, safi, 4);
	}

	return true;
}

void bgp_gr_check_path_select(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct graceful_restart_info *gr_info;
	bool multihop_eors_pending = false;

	/*
	 * This function returns true if EORs are rcvd from all the
	 * directly connected peers for this AFI-SAFI in this BGP
	 * instance.
	 *  OR
	 * If none of the directly connected peers have negotiated
	 * this AFI-SAFI.
	 *
	 * This function returns false if EORs are not rcvd for this AFI-SAFI
	 * from all the directly connected peers.
	 */
	if (bgp_gr_check_all_eors(bgp, afi, safi, &multihop_eors_pending)) {
		gr_info = &(bgp->gr_info[afi][safi]);
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: GR check path select for %s, gr_deferred=%u",
				   bgp->name_pretty, get_afi_safi_str(afi, safi, false),
				   bgp->gr_info[afi][safi].gr_deferred);
		/*
		 * Turn off t_select_deferral if wfi feature is not enabled or
		 * if there are no routes for deferred calculation or if
		 * the incoming safi does not support wfi feature.
		 */
		if (!BGP_SUPPRESS_FIB_ENABLED(bgp) || !bgp->gr_info[afi][safi].gr_deferred ||
		    !bgp_fibupd_safi(safi)) {
			if (event_is_scheduled(gr_info->t_select_deferral)) {
				void *info = EVENT_ARG(gr_info->t_select_deferral);

				XFREE(MTYPE_TMP, info);
			}
			event_cancel(&gr_info->t_select_deferral);
		}

		/*
		 * If there are no pending EORs from multihop peers
		 * then cancel the timer.
		 */
		if (!multihop_eors_pending) {
			if (event_is_scheduled(gr_info->t_select_deferral_tier2)) {
				void *info = EVENT_ARG(gr_info->t_select_deferral_tier2);

				XFREE(MTYPE_TMP, info);
			}
			event_cancel(&gr_info->t_select_deferral_tier2);

			gr_info->select_defer_over_tier2 = true;
			if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
				zlog_debug("%s: No multihop EORs pending for %s, #routes %d -- EORs recvd",
					   bgp->name_pretty, get_afi_safi_str(afi, safi, false),
					   gr_info->gr_deferred);

			frrtrace(4, frr_bgp, gr_eors, bgp->name_pretty, afi, safi, 5);
		} else {
			/*
			 * For afi-safi like l2VPN EVPN, we are here because
			 * EORs were rcvd from all directly connected peers and
			 * BGP is waiting to rcv EORs from all multihop peers.
			 * Wait for all directly connected and multihop peers to
			 * send EORs before doing deferred bestpath selection.
			 */
			if (afi == AFI_L2VPN) {
				gr_info->select_defer_over = true;
				return;
			}

			/*
			 * For IPv4/IPv6 unicast, we are here either because
			 * EORs are rcvd for all directly connected peers or
			 * none of the directly connected peers have this
			 * AFI-SAFI negotiated.
			 *
			 * Return if we have already done 1st round of deferred
			 * bestpath selection (Either because tier1
			 * select-deferral-timeout or EORs were rcvd from all
			 * the directly connected peers)
			 * and if we are still waiting on all multihop bgp peers
			 * to come up.
			 */
			if (gr_info->select_defer_over)
				return;
		}

		gr_info->select_defer_over = true;
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: Starting deferred path selection for %s, #routes %d -- EORs recvd",
				   bgp->name_pretty, get_afi_safi_str(afi, safi, false),
				   gr_info->gr_deferred);

		frrtrace(4, frr_bgp, gr_start_deferred_path_selection, bgp->name_pretty, afi, safi,
			 gr_info->gr_deferred);

		bgp_do_deferred_path_selection(bgp, afi, safi);
	}
}

static void bgp_gr_mark_for_deferred_selection(struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct peer *peer;
	afi_t afi;
	safi_t safi;

	/*
	 * Mark all peers in the instance for EOR wait for the
	 * AFI/SAFI supported for GR.
	 */
	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		FOREACH_AFI_SAFI_NSF (afi, safi) {
			if (bgp_gr_supported_for_afi_safi(afi, safi))
				SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR);
			else
				UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR);
		}
	}
}

/*
 * Evaluate if GR is enabled for a mix of directly-connected and
 * multihop peers in ipv4-unicast and ipv6-unicast AFI-SAFI.
 */
static void bgp_gr_evaluate_mix_peer_type(struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct peer *peer;
	afi_t afi;
	safi_t safi;

	bgp->gr_multihop_peer_exists = false;

	FOREACH_AFI_SAFI_GR (afi, safi) {
		for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
			/*
			 * If this is not a config node or
			 * if this peer is admin shutdown or
			 * if GR is not enabled for peer then skip this
			 * peer
			 */
			if (!CHECK_FLAG(peer->flags, PEER_FLAG_CONFIG_NODE) ||
			    CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN) ||
			    !CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART))
				continue;

			/*
			 * If this is a multihop peer with GR supported
			 * afi-safi is configured for it, then set the
			 * value to true.
			 */
			if (PEER_IS_MULTIHOP(peer) && peer->afc[afi][safi]) {
				bgp->gr_multihop_peer_exists = true;
				return;
			}
		}
	}
}

/*
 * Start the selection deferral timer thread for the specified AFI, SAFI,
 * mark peers from whom we need an EOR and inform zebra
 */
static void bgp_start_deferral_timer(struct bgp *bgp, afi_t afi, safi_t safi,
				     struct graceful_restart_info *gr_info)
{
	struct afi_safi_info *thread_info;

	/*
	 * Arming this timer opens a selection-deferral cycle. The first
	 * cycle leaves select_defer_over set, so a later End-of-RIB skips
	 * bgp_gr_check_path_select() and routes stay unsorted until this
	 * timer expires. route_sync* must be cleared too, or zebra never
	 * gets the matching UPDATE_COMPLETE.
	 *
	 * A previous cycle can also leave the tier-2 timer running, with
	 * select_defer_over_tier2 and select_defer_tier2_required still
	 * set. That callback carries no cycle id, so it would mark this
	 * cycle complete and zebra would get UPDATE_COMPLETE before the
	 * new multihop End-of-RIB. Cancel the timer and drop its flags.
	 */
	if (event_is_scheduled(gr_info->t_select_deferral_tier2)) {
		void *info = EVENT_ARG(gr_info->t_select_deferral_tier2);

		XFREE(MTYPE_TMP, info);
	}
	event_cancel(&gr_info->t_select_deferral_tier2);

	gr_info->select_defer_over = false;
	gr_info->select_defer_over_tier2 = false;
	gr_info->select_defer_tier2_required = false;
	gr_info->route_sync = false;
	gr_info->route_sync_tier2 = false;

	/* Start the timer */
	thread_info = XMALLOC(MTYPE_TMP, sizeof(struct afi_safi_info));

	thread_info->afi = afi;
	thread_info->safi = safi;
	thread_info->bgp = bgp;
	thread_info->tier2_gr = false;

	event_add_timer(bm->master, bgp_graceful_deferral_timer_expire, thread_info,
			bgp->select_defer_time, &gr_info->t_select_deferral);

	gr_info->af_enabled = true;
	bgp->gr_route_sync_pending = true;

	/* Inform zebra */
	bgp_zebra_update(bgp, afi, safi, ZEBRA_CLIENT_ROUTE_UPDATE_PENDING);

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: Started path-select deferral timer for %s, duration %ds",
			   bgp->name_pretty, get_afi_safi_str(afi, safi, false),
			   bgp->select_defer_time);

	frrtrace(5, frr_bgp, gr_deferral_timer_start, bgp->name_pretty, afi, safi,
		 bgp->select_defer_time, 1);
}

/*
 * start the GR deferral timer for all GR supported afi-safis
 */
void bgp_gr_start_all_deferral_timers(struct bgp *bgp)
{
	struct graceful_restart_info *gr_info;
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi) {
		gr_info = &(bgp->gr_info[afi][safi]);
		if (!event_is_scheduled(gr_info->t_select_deferral))
			bgp_start_deferral_timer(bgp, afi, safi, gr_info);
	}
}

static void bgp_gr_process_peer_up_ignore(struct bgp *bgp, struct peer *peer)
{
	afi_t afi;
	safi_t safi;

	/*
	 * If peer has restarted, GR is disabled for peer or not negotiated
	 * with the peer, we have to ignore this peer for EOR-wait. This
	 * might also be the last peer we were waiting for, so check if
	 * we can move forward with path-selection.
	 */
	FOREACH_AFI_SAFI_NSF (afi, safi) {
		UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR);
		if (bgp_gr_supported_for_afi_safi(afi, safi))
			bgp_gr_check_path_select(bgp, afi, safi);
	}
}

static void bgp_gr_process_peer_up_include(struct bgp *bgp, struct peer *peer)
{
	afi_t afi;
	safi_t safi;
	struct graceful_restart_info *gr_info;

	/*
	 * If peer has not restarted and is potentially a valid Helper,
	 * we need to wait for EOR from the peer for each AFI/SAFI that
	 * has been negotiated. This should also start the path selection
	 * deferral, if not yet done. OTOH, for non-negotiated AFI/SAFI,
	 * we need to check if path-selection can proceed.
	 */
	FOREACH_AFI_SAFI_NSF (afi, safi) {
		if (!peer->afc_nego[afi][safi]) {
			UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR);
			if (bgp_gr_supported_for_afi_safi(afi, safi))
				bgp_gr_check_path_select(bgp, afi, safi);
		} else if (!bgp_gr_supported_for_afi_safi(afi, safi)) {
			UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR);
		} else {
			SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR);
			gr_info = &(bgp->gr_info[afi][safi]);
			if (!event_is_scheduled(gr_info->t_select_deferral) &&
			    !gr_info->select_defer_over)
				bgp_start_deferral_timer(bgp, afi, safi, gr_info);
		}
	}
}

static void bgp_gr_process_peer_status_change(struct peer *peer)
{
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;

	bgp = peer->bgp;

	if (peer_established(peer->connection)) {
		/*
		 * If we haven't yet evaluated for path selection deferral,
		 * do it now.
		 *
		 * If we haven't yet evaluated the presence of both directly
		 * connected and multihop peers, do it now.
		 */
		if (!bgp->gr_select_defer_evaluated) {
			bgp_gr_mark_for_deferred_selection(bgp);
			bgp_gr_evaluate_mix_peer_type(bgp);
			bgp->gr_select_defer_evaluated = true;
		}

		/*
		 * Peer has come up. We need to figure out if we need to
		 * wait for EOR from this peer for negotiated AFI/SAFI
		 * and potentially start deferred path selection. For any
		 * non-negotiated AFI/SAFI or if the peer has restarted etc.,
		 * evaluate if path-selection deferral should end
		 */
		if (CHECK_FLAG(peer->cap, PEER_CAP_GRACEFUL_RESTART_R_BIT_RCV) ||
		    !CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART) ||
		    !BGP_PEER_GRACEFUL_RESTART_CAPABLE(peer)) {
			if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
				zlog_debug("%s: Peer %s cap 0x%" PRIx64 " flags 0x%" PRIx64
					   " restarted or GR not negotiated, check for path-selection",
					   bgp->name_pretty, peer->host, peer->cap, peer->flags);

			frrtrace(4, frr_bgp, gr_peer_up_ignore, bgp->name_pretty, peer->host,
				 peer->cap, peer->flags);

			bgp_gr_process_peer_up_ignore(bgp, peer);
		} else {
			bgp_gr_process_peer_up_include(bgp, peer);
		}
	} else if (peer->connection->ostatus == Established) {
		/*
		 * If a peer (Helper) went down after establishing the
		 * session, we will not wait for a EOR from it.
		 * Note: This is not spelt out well in the RFC.
		 */
		FOREACH_AFI_SAFI_NSF (afi, safi)
			UNSET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR);
	}
}

static bool gr_path_select_deferral_applicable(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	/* True if BGP has (re)started gracefully (based on start
	 * settings and GR is not complete and path selection
	 * deferral not yet done for this instance
	 */
	if (!event_is_scheduled(bgp->t_startup) && !bgp_in_graceful_restart())
		return false;

	FOREACH_AFI_SAFI_GR (afi, safi) {
		if (!BGP_GR_SELECT_DEFER_DONE(bgp, afi, safi))
			return true;
	}

	return false;
}

/* Called after event occurred, this function change status and reset
   read/write and timer thread. */
void bgp_fsm_change_status(struct peer_connection *connection,
			   enum bgp_fsm_status status)
{
	struct peer *peer = connection->peer;
	struct bgp *bgp = peer->bgp;
	uint32_t peer_count;

	peer_count = bgp->established_peers;

	if (status == Established) {
		bgp->established_peers++;
		/* Reset the retry timer if we already established */
		if (peer->connect)
			peer->v_connect = peer->connect;
		else
			peer->v_connect = bgp->default_connect_retry;
	} else if ((peer_established(connection)) && (status != Established))
		bgp->established_peers--;

	if (bgp_debug_neighbor_events(peer)) {
		struct vrf *vrf = vrf_lookup_by_id(bgp->vrf_id);

		zlog_debug("%s : vrf %s(%u), Status: %s established_peers %u for %s", __func__,
			   vrf ? vrf->name : "Unknown", bgp->vrf_id,
			   lookup_msg(bgp_status_msg, status, NULL), bgp->established_peers,
			   bgp_peer_get_connection_direction_string(connection));
	}

	/* Set to router ID to the value provided by RIB if there are no peers
	 * in the established state and peer count did not change
	 */
	if ((peer_count != bgp->established_peers) &&
	    (bgp->established_peers == 0))
		bgp_router_id_zebra_bump(bgp->vrf_id, NULL);

	/* Transition into Clearing or Deleted must clear all routes,
	 * and must do so before actually changing into Deleted.
	 * Skip the clear if the peer was not in Established state,
	 * as it cannot have any routes in the BGP table (e.g.,
	 * doppelganger peers from collision resolution.
	 * Walking the entire BGP table for such
	 * peers is pure overhead.
	 */
	if (status >= Clearing && peer_established(connection)) {
		bgp_clear_route_all(peer);

		/* If no route was queued for the clear-node processing,
		 * generate the
		 * completion event here. This is needed because if there are no
		 * routes
		 * to trigger the background clear-node thread, the event won't
		 * get
		 * generated and the peer would be stuck in Clearing. Note that
		 * this
		 * event is for the peer and helps the peer transition out of
		 * Clearing
		 * state; it should not be generated per (AFI,SAFI). The event
		 * is
		 * directly posted here without calling clear_node_complete() as
		 * we
		 * shouldn't do an extra unlock. This event will get processed
		 * after
		 * the state change that happens below, so peer will be in
		 * Clearing
		 * (or Deleted).
		 */
		if (!CHECK_FLAG(peer->flags, PEER_FLAG_CLEARING_BATCH) &&
		    !work_queue_is_scheduled(peer->clear_node_queue) &&
		    status != Deleted)
			BGP_EVENT_ADD(connection, Clearing_Completed);
	}

	/* Preserve old status and change into new status. */
	connection->ostatus = connection->status;
	connection->status = status;

	/* Reset received keepalives counter on every FSM change */
	peer->rtt_keepalive_rcv = 0;

	/* Fire backward transition hook if that's the case */
	if (connection->ostatus == Established &&
	    connection->status != Established)
		hook_call(peer_backward_transition, peer);

	/* Save event that caused status change. */
	peer->last_major_event = peer->cur_event;

	hook_call(peer_status_changed, connection);

	if (status == Established)
		connection->dir = ESTABLISHED;

	/* If max-med processing is applicable, do the necessary. */
	if (status == Established) {
		if (bgp_maxmed_onstartup_configured(bgp) && bgp_maxmed_onstartup_applicable(bgp))
			bgp_maxmed_onstartup_process_status_change(peer);
		else
			bgp->maxmed_onstartup_over = 1;
	}

	/* Check for GR restarter or update-delay. */
	if (gr_path_select_deferral_applicable(bgp))
		bgp_gr_process_peer_status_change(peer);
	else if (bgp_update_delay_configured(bgp) && bgp_update_delay_applicable(bgp))
		bgp_update_delay_process_status_change(peer);

	/* advertisement-delay is VRF-aware: a peer reaching Established in any
	 * instance starts the timer for every instance that has it configured.
	 * Graceful-restart is checked per instance inside, so this must not be
	 * gated on the state of the triggering peer's instance.
	 */
	if (status == Established)
		bgp_peer_established_handle_all_vrfs();

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s fd %d went from %s to %s for %s", peer->host, connection->fd,
			   lookup_msg(bgp_status_msg, connection->ostatus, NULL),
			   lookup_msg(bgp_status_msg, connection->status, NULL),
			   bgp_peer_get_connection_direction_string(connection));
}

/*
 * Drop the connection's ready events, but keep a graceful restart timer
 * that has already expired (restart-time 0): its callback is the only
 * place that starts long-lived graceful restart (LLGR).
 */
static void bgp_connection_flush_ready_events(struct peer_connection *connection)
{
	bool gr_restart = event_is_scheduled(connection->t_gr_restart);

	event_cancel_event_ready(bm->master, connection);
	if (gr_restart && !event_is_scheduled(connection->t_gr_restart)) {
		if (bgp_debug_neighbor_events(connection->peer))
			zlog_debug("%pBP graceful restart timer re-armed after event flush for %s",
				   connection->peer,
				   bgp_peer_get_connection_direction_string(connection));
		BGP_TIMER_ON(connection->t_gr_restart, bgp_graceful_restart_timer_expire, 0);
	}
}

/* Flush the event queue and ensure the peer is shut down */
static enum bgp_fsm_state_progress
bgp_clearing_completed(struct peer_connection *connection)
{
	enum bgp_fsm_state_progress rc = bgp_stop(connection);

	if (rc >= BGP_FSM_SUCCESS) {
		bgp_connection_flush_ready_events(connection);
		/* The staged connection runs in Idle, after this event */
		if (connection->staged_fd >= 0)
			event_add_event(bm->master, bgp_accept_staged, connection, 0, NULL);
	}

	return rc;
}

/* Multi-access: should bgp_stop() move this peer's search on?  See there. */
static bool bgp_nbr_conn_search_applies(struct peer *peer, struct peer_connection *connection)
{
	return peer_nbr_conn_multi(peer) && peer_is_config_node(peer) &&
	       !CHECK_FLAG(peer->flags, PEER_FLAG_DELETE) && connection->status != Clearing &&
	       !BGP_PEER_START_SUPPRESSED(peer) && !CHECK_FLAG(peer->flags, PEER_FLAG_PASSIVE);
}

/* Administrative BGP peer stop event. */
/* May be called multiple times for the same peer */
enum bgp_fsm_state_progress bgp_stop(struct peer_connection *connection)
{
	afi_t afi;
	safi_t safi;
	char orf_name[BUFSIZ];
	enum bgp_fsm_state_progress ret = BGP_FSM_SUCCESS;
	struct peer *peer = connection->peer;
	struct bgp *bgp = peer->bgp;

	peer->nsf_af_count = 0;

	if (peer_dynamic_neighbor_no_nsf(peer) &&
	    !(CHECK_FLAG(peer->flags, PEER_FLAG_DELETE))) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s (dynamic neighbor) deleted (%s) for %s", __func__,
				   peer->host,
				   bgp_peer_get_connection_direction_string(connection));
		peer_delete(peer);
		return BGP_FSM_FAILURE_AND_DELETE;
	}

	/* Can't do this in Clearing; events are used for state transitions */
	if (connection->status != Clearing) {
		/*
		 * Delete all existing events of the peer. bgp_stop() can run
		 * again here before the peer re-establishes (e.g. a TCP
		 * failure or hold timer expiry while reconnecting), with
		 * t_gr_restart still armed from the earlier drop, so an
		 * already-expired GR restart timer must be preserved here
		 * the same way as in bgp_clearing_completed().
		 */
		bgp_connection_flush_ready_events(connection);
	}

	/* A staged connection survives only the clearing it waits for */
	if (connection->status != Clearing || CHECK_FLAG(peer->flags, PEER_FLAG_DELETE))
		bgp_accept_staged_close(connection);

	/* Increment Dropped count. */
	if (peer_established(connection)) {
		peer->dropped++;

		/*
		 * A bfd strict peer keeps its session: BGP comes back up only on
		 * its state, so removing it lets BGP establish a session using the
		 * stale BFD Up state, and a strict remote then rejects us.  New
		 * parameters were already applied when the configuration changed.
		 */
		if (peer->bfd_config &&
		    (peer->last_reset == PEER_DOWN_UPDATE_SOURCE_CHANGE ||
		     peer->last_reset == PEER_DOWN_MULTIHOP_CHANGE) &&
		    !CHECK_FLAG(peer->flags, PEER_FLAG_BFD_STRICT)) {
			bfd_sess_uninstall(peer->bfd_config->session);
			/*
			 * The session parameters are kept, so nothing looks changed
			 * when the peer reconnects: install it again from there.
			 */
			peer->bfd_config->install_pending = true;
		}

		if (peer->bfd_config)
			event_cancel(&peer->bfd_config->t_hold_timer);

		/* bgp log-neighbor-changes of neighbor Down */
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_LOG_NEIGHBOR_CHANGES)) {
			struct vrf *vrf = vrf_lookup_by_id(bgp->vrf_id);

			zlog_info(
				"%%ADJCHANGE: neighbor %pBP in vrf %s Down %s",
				peer,
				vrf ? ((vrf->vrf_id != VRF_DEFAULT)
					       ? vrf->name
					       : VRF_DEFAULT_NAME)
				    : "",
				peer_down_str[(int)peer->last_reset]);
		}

		/* graceful restart */
		if (event_is_scheduled(connection->t_gr_stale)) {
			event_cancel(&connection->t_gr_stale);
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP graceful restart stalepath timer stopped for %s",
					   peer,
					   bgp_peer_get_connection_direction_string(connection));
		}
		if (CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT)) {
			if (bgp_debug_neighbor_events(peer)) {
				zlog_debug("%pBP graceful restart timer started for %d sec for %s",
					   peer, peer->v_gr_restart,
					   bgp_peer_get_connection_direction_string(connection));
				zlog_debug("%pBP graceful restart stalepath timer started for %d sec for %s",
					   peer, bgp->stalepath_time,
					   bgp_peer_get_connection_direction_string(connection));
			}
			BGP_TIMER_ON(connection->t_gr_restart,
				     bgp_graceful_restart_timer_expire,
				     peer->v_gr_restart);
			BGP_TIMER_ON(connection->t_gr_stale, bgp_graceful_stale_timer_expire,
				     bgp->stalepath_time);
		} else {
			UNSET_FLAG(peer->sflags, PEER_STATUS_NSF_MODE);

			FOREACH_AFI_SAFI_NSF (afi, safi)
				peer->nsf[afi][safi] = 0;
		}

		bgp_refresh_stalepath_timers_stop(connection);

		/* set last reset time */
		peer->resettime = peer->uptime = monotime(NULL);

		if (BGP_DEBUG(update_groups, UPDATE_GROUPS))
			zlog_debug("%s remove from all update group for %s", peer->host,
				   bgp_peer_get_connection_direction_string(connection));
		update_group_remove_peer_afs(peer);

		/* Withdraw Link NLRI for BGP session (local -> peer) */
		if (bgp->ls_info && bgp->ls_info->enable_distribution)
			if (bgp_ls_withdraw_bgp_link(bgp, peer) != 0)
				zlog_warn("BGP-LS: Failed to withdraw link NLRI for peer %s",
					  peer->host);

		/* Reset peer synctime */
		peer->synctime = 0;
	}

	/* stop keepalives */
	bgp_keepalives_off(connection);

	/* Stop read and write threads. */
	bgp_writes_off(connection);
	bgp_reads_off(connection);

	event_cancel(&connection->t_connect_check_r);
	event_cancel(&connection->t_connect_check_w);

	event_cancel(&connection->t_stop_with_notify);

	/* Stop all timers. */
	event_cancel(&connection->t_start);
	event_cancel(&connection->t_connect);
	event_cancel(&connection->t_holdtime);
	event_cancel(&connection->t_routeadv);
	event_cancel(&connection->t_delayopen);

	UNSET_FLAG(peer->sflags, PEER_STATUS_BFD_STRICT_HOLD);

	/* Clear input and output buffer.  */
	frr_with_mutex (&connection->io_mtx) {
		if (connection->ibuf)
			stream_fifo_clean(connection->ibuf);
		if (connection->obuf)
			stream_fifo_clean(connection->obuf);

		if (connection->ibuf_work) {
			ringbuf_del(connection->ibuf_work);
			connection->ibuf_work = NULL;
		}

		if (connection->curr) {
			stream_free(connection->curr);
			connection->curr = NULL;
		}
	}

	/*
	 * If the peer's close was postponed (see bgp_close_after_ibuf()), it is
	 * done now: allow writes again, the fd is closed below. The reason shows
	 * how it ended: either the close itself was handled, or a queued
	 * NOTIFICATION ended the session before the close.
	 */
	if (atomic_exchange_explicit(&connection->close_pending, false, memory_order_relaxed) &&
	    bgp_debug_neighbor_events(peer))
		zlog_debug("%s(%s) [Event] Postponed close done; session stopped (%s)", peer->host,
			   bgp_peer_get_connection_direction_string(connection),
			   peer_down_str[peer->last_reset]);

	/* Close of file descriptor. */
	if (connection->fd >= 0) {
		close(connection->fd);
		connection->fd = -1;
		connection->dir = UNKNOWN;
	}
	connection->socket_binding_ifindex = IFINDEX_INTERNAL;

	/* Reset capabilities. */
	peer->cap = 0;

	/* Capabilities are gone: revert the message-size limit to standard. */
	bgp_peer_set_max_packet_size(peer);

	FOREACH_AFI_SAFI (afi, safi) {
		/* Reset all negotiated variables */
		peer->afc_nego[afi][safi] = 0;
		peer->afc_adv[afi][safi] = 0;
		peer->afc_recv[afi][safi] = 0;

		/* peer address family capability flags*/
		peer->af_cap[afi][safi] = 0;
		peer->addpath_paths_limit[afi][safi].receive = 0;

		/* peer address family status flags*/
		/* Don't clear WAIT_EOR */
		if (CHECK_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR)) {
			peer->af_sflags[afi][safi] = 0;
			SET_FLAG(peer->af_sflags[afi][safi], PEER_STATUS_GR_WAIT_EOR);
		} else
			peer->af_sflags[afi][safi] = 0;

		/* Received ORF prefix-filter */
		peer->orf_plist[afi][safi] = NULL;

		if ((connection->status == OpenConfirm) ||
		    peer_established(connection)) {
			/* ORF received prefix-filter pnt */
			peer_orf_plist_name(peer, afi, safi, orf_name, sizeof(orf_name));
			prefix_bgp_orf_remove_all(afi, orf_name);
		}
	}

	/* Reset keepalive and holdtime */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER)) {
		peer->v_keepalive = peer->keepalive;
		peer->v_holdtime = peer->holdtime;
	} else {
		peer->v_keepalive = bgp->default_keepalive;
		peer->v_holdtime = bgp->default_holdtime;
	}

	/* Reset DelayOpenTime */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER_DELAYOPEN))
		peer->v_delayopen = peer->delayopen;
	else
		peer->v_delayopen = bgp->default_delayopen;

	peer->update_time = 0;
	connection->open_as = 0;

	if (!peer_is_config_node(peer) && !(CHECK_FLAG(peer->flags, PEER_FLAG_DELETE))) {
		peer_delete(peer);
		ret = BGP_FSM_FAILURE_AND_DELETE;
	} else {
		bgp_peer_conf_if_to_su_update(connection);
	}

	/*
	 * Multi-access round-robin for unnumbered peers.
	 *
	 * With "ipv6 nd multi-access" zebra reports every RA source on the
	 * interface, so nbr_connected may list other servers as well as the
	 * peer.  Without it (point-to-point) there is at most one entry and
	 * none of this runs.
	 *
	 * A Bad Peer AS confirms the current entry is the wrong speaker; the
	 * address is remembered (peer_nbr_conn_bad_add) and skipped for
	 * BGP_NBR_CONN_BAD_HOLD seconds, or until its OPEN announces another
	 * AS than the one rejected.  Transient failures (TCP refused,
	 * connection reset) also move on.  Both retry immediately (~10ms per
	 * wrong entry).
	 *
	 * NHT-not-yet-valid is handled separately: the index is held so
	 * that once NHT resolves, the retry targets the same address
	 * rather than skipping it.
	 *
	 * When dropping from Established, nbr_conn_found is cleared
	 * (deferred until after the round-robin logic) so that if the
	 * nbr_connected list reordered during the outage, subsequent
	 * failures trigger a re-search.  The second bgp_stop() of that
	 * drop, when clearing completes, is skipped so the first reconnect
	 * still goes to the neighbor that was Established.  A peer that may
	 * not start (shutdown, max-prefix) is left to the normal FSM, and so
	 * is a passive one: it never connects out, so there is nothing to
	 * search; bgp_accept takes a connection from any of its neighbors.
	 * So is an accepted connection's doppelganger, including when
	 * peer_delete() stops it again with PEER_FLAG_DELETE set.
	 */
	if (ret == BGP_FSM_SUCCESS && bgp_nbr_conn_search_applies(peer, connection)) {
		uint32_t count = listcount(peer->ifp->nbr_connected);
		bool was_established = peer_established(connection);

		if (peer->sent_bad_peer_as && peer->nbr_conn_tried < count) {
			/* Wrong peer confirmed: advance and retry now.  It is
			 * on the Bad Peer AS list, so the address update above
			 * normally moved past it already.
			 */
			peer->sent_bad_peer_as = false;
			if (!peer->nbr_conn_skipped)
				peer->nbr_conn_idx++;
			peer->nbr_conn_tried++;
			peer->v_start = BGP_INIT_START_TIMER;
			peer->v_connect = BGP_INIT_START_TIMER;
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%s [RR] %s: bad AS, advance idx=%u tried=%u/%u",
					   peer->host, __func__, peer->nbr_conn_idx,
					   peer->nbr_conn_tried, count);
			return BGP_FSM_IMMEDIATE_RETRY;
		}

		if (peer->sent_bad_peer_as) {
			/* Bad-AS cycle exhausted: reset for next round. */
			peer->sent_bad_peer_as = false;
			peer->nbr_conn_tried = 0;
			peer->v_start = BGP_INIT_START_TIMER;
			peer->v_connect = BGP_INIT_START_TIMER;
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%s [RR] %s: bad-AS cycle exhausted tried=%u/%u",
					   peer->host, __func__, peer->nbr_conn_tried, count);
		} else if (peer->nbr_conn_nht_wait) {
			/* NHT was not yet valid -- the peer was never
			 * actually contacted.  Don't count this as a
			 * round-robin attempt; stay on the current address
			 * so that once NHT resolves (via the interface
			 * event scheduled by bgp_connect_fail), the retry
			 * connects to this address rather than skipping it.
			 * A flag, not last_reset: once a peer has been
			 * Established, peer_set_last_reset() keeps last_reset
			 * and records later causes in down_last_reset.
			 */
			peer->nbr_conn_nht_wait = false;
			peer->v_connect = BGP_INIT_START_TIMER;
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%s [RR] %s: NHT pending, hold idx=%u tried=%u/%u",
					   peer->host, __func__, peer->nbr_conn_idx,
					   peer->nbr_conn_tried, count);
		} else if (!peer->nbr_conn_found && peer->nbr_conn_tried < count) {
			/* Transient failure while searching: the TCP connect
			 * was attempted and rejected (~10ms), so move on
			 * without waiting for a timer.  A received Bad Peer AS
			 * lands here with the entry already skipped.
			 */
			if (!peer->nbr_conn_skipped)
				peer->nbr_conn_idx++;
			peer->nbr_conn_tried++;
			peer->v_connect = BGP_INIT_START_TIMER;
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%s [RR] %s: transient, advance idx=%u tried=%u/%u",
					   peer->host, __func__, peer->nbr_conn_idx,
					   peer->nbr_conn_tried, count);
			return BGP_FSM_IMMEDIATE_RETRY;
		} else if (!peer->nbr_conn_found) {
			/* Cycle exhausted, reset for next round. */
			peer->nbr_conn_tried = 0;
			peer->v_connect = BGP_INIT_START_TIMER;
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%s [RR] %s: cycle exhausted tried=%u/%u", peer->host,
					   __func__, peer->nbr_conn_tried, count);
		}

		/* Dropping from Established: the nbr_connected list may
		 * have changed while the session was up (link flap that
		 * reorders entries).  Clear nbr_conn_found AFTER the
		 * round-robin logic so the current (known-good) index is
		 * kept for the first reconnect attempt.  If that attempt
		 * fails, the next bgp_stop will see nbr_conn_found=false
		 * and advance.
		 *
		 * Use a fast connect timer so the first reconnect attempt
		 * fires in ~1s instead of the default 30s retry.
		 */
		if (was_established) {
			peer->nbr_conn_found = false;
			peer->v_connect = BGP_INIT_START_TIMER;
		}
	}

	return ret;
}

/* BGP peer is stopped by the error. */
static enum bgp_fsm_state_progress
bgp_stop_with_error(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	/* Double start timer. */
	peer->v_start *= 2;

	/* Overflow check. */
	if (peer->v_start >= (60 * 2))
		peer->v_start = (60 * 2);

	if (peer_dynamic_neighbor_no_nsf(peer)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s (dynamic neighbor) deleted (%s) for %s", __func__,
				   peer->host,
				   bgp_peer_get_connection_direction_string(connection));
		peer_delete(peer);
		return BGP_FSM_FAILURE;
	}

	return bgp_stop(connection);
}


static enum bgp_fsm_state_progress bgp_stop_without_notify(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	if (peer_dynamic_neighbor_no_nsf(peer)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s (dynamic neighbor) deleted (%s) for %s", __func__,
				   peer->host,
				   bgp_peer_get_connection_direction_string(connection));
		peer_delete(peer);
		return BGP_FSM_FAILURE;
	}

	/* Clear start timer value to default. */
	peer->v_start = BGP_INIT_START_TIMER;

	return bgp_stop(connection);
}

enum bgp_fsm_state_progress bgp_stop_with_notify(struct peer_connection *connection, uint8_t code,
						 uint8_t sub_code)
{
	bgp_notify_send(connection, code, sub_code);

	return bgp_stop_without_notify(connection);
}

/**
 * Determines whether a TCP session has successfully established for a peer and
 * events as appropriate.
 *
 * This function is called when setting up a new session. After connect() is
 * called on the peer's socket (in bgp_start()), the fd is passed to poll()
 * to wait for connection success or failure. When poll() returns, this
 * function is called to evaluate the result.
 *
 * Due to differences in behavior of poll() on Linux and BSD - specifically,
 * the value of .revents in the case of a closed connection - this function is
 * scheduled both for a read and a write event. The write event is triggered
 * when the connection is established. A read event is triggered when the
 * connection is closed. Thus we need to cancel whichever one did not occur.
 */
static void bgp_connect_check(struct event *event)
{
	int status;
	socklen_t slen;
	int ret;
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;

	assert(!CHECK_FLAG(connection->thread_flags, PEER_THREAD_READS_ON));
	assert(!CHECK_FLAG(connection->thread_flags, PEER_THREAD_WRITES_ON));
	assert(!connection->t_read);
	assert(!connection->t_write);

	event_cancel(&connection->t_connect_check_r);
	event_cancel(&connection->t_connect_check_w);

	/* Check file descriptor. */
	slen = sizeof(status);
	ret = getsockopt(connection->fd, SOL_SOCKET, SO_ERROR, (void *)&status,
			 &slen);

	/* If getsockopt is fail, this is fatal error. */
	if (ret < 0) {
		flog_err(EC_LIB_SOCKET, "can't get sockopt for nonblocking connect: %d(%s)", errno,
			 safe_strerror(errno));
		BGP_EVENT_ADD(connection, TCP_fatal_error);
		return;
	}

	/* When status is 0 then TCP connection is established. */
	if (status == 0) {
		if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER_DELAYOPEN))
			BGP_EVENT_ADD(connection,
				      TCP_connection_open_w_delay);
		else
			BGP_EVENT_ADD(connection, TCP_connection_open);
		return;
	} else {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s [Event] Connect failed %d(%s) for connection %s",
				   peer->host, status, safe_strerror(status),
				   bgp_peer_get_connection_direction_string(connection));
		BGP_EVENT_ADD(connection, TCP_connection_open_failed);
		return;
	}
}

/* TCP connection open.  Next we send open message to remote peer. And
   add read thread for reading open message. */
static enum bgp_fsm_state_progress
bgp_connect_success(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	if (connection->fd < 0) {
		flog_err(EC_BGP_CONNECT, "%s peer's fd is negative value %d",
			 __func__, connection->fd);
		return bgp_stop(connection);
	}

	if (bgp_getsockname(connection) < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "%s: bgp_getsockname(): failed for peer %s, fd %d",
			     __func__, peer->host, connection->fd);
		bgp_notify_send(connection, BGP_NOTIFY_FSM_ERR,
				bgp_fsm_error_subcode(connection->status));
		bgp_writes_on(connection);
		return BGP_FSM_FAILURE;
	}

	/*
	 * If we are doing nht for a peer that ls v6 LL based
	 * massage the event system to make things happy
	 */
	bgp_nht_interface_events(peer);

	bgp_reads_on(connection);

	if (bgp_debug_neighbor_events(peer)) {
		if (bgp_peer_get_connection_direction(connection) != CONNECTION_INCOMING)
			zlog_debug("%s open active, local address %pSU for %s", peer->host,
				   connection->su_local,
				   bgp_peer_get_connection_direction_string(connection));
		else
			zlog_debug("%s passive open for %s", peer->host,
				   bgp_peer_get_connection_direction_string(connection));
	}

	/* Send an open message */
	bgp_open_send(connection);

	if (peer->bfd_config)
		bgp_peer_bfd_update_source(peer);

	return BGP_FSM_SUCCESS;
}

/* TCP connection open with RFC 4271 optional session attribute DelayOpen flag
 * set.
 */
static enum bgp_fsm_state_progress
bgp_connect_success_w_delayopen(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	if (connection->fd < 0) {
		flog_err(EC_BGP_CONNECT, "%s: peer's fd is negative value %d",
			 __func__, connection->fd);
		return bgp_stop(connection);
	}

	if (bgp_getsockname(connection) < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "%s: bgp_getsockname(): failed for peer %s, fd %d",
			     __func__, peer->host, connection->fd);
		bgp_notify_send(connection, BGP_NOTIFY_FSM_ERR,
				bgp_fsm_error_subcode(connection->status));
		bgp_writes_on(connection);
		return BGP_FSM_FAILURE;
	}

	/*
	 * If we are doing nht for a peer that ls v6 LL based
	 * massage the event system to make things happy
	 */
	bgp_nht_interface_events(peer);

	bgp_reads_on(connection);

	if (bgp_debug_neighbor_events(peer)) {
		if (bgp_peer_get_connection_direction(connection) != CONNECTION_INCOMING)
			zlog_debug("%s open active, local address %pSU for %s", peer->host,
				   connection->su_local,
				   bgp_peer_get_connection_direction_string(connection));
		else
			zlog_debug("%s passive open for %s", peer->host,
				   bgp_peer_get_connection_direction_string(connection));
	}

	/* set the DelayOpenTime to the initial value */
	peer->v_delayopen = peer->delayopen;

	/* Start the DelayOpenTimer if it is not already running */
	if (!event_is_scheduled(connection->t_delayopen))
		BGP_TIMER_ON(connection->t_delayopen, bgp_delayopen_timer, peer->v_delayopen);

	frrtrace(2, frr_bgp, session_state_change, peer, 6);
	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s [FSM] BGP OPEN message delayed for %d seconds for connection %s",
			   peer->host, peer->delayopen,
			   bgp_peer_get_connection_direction_string(connection));

	if (peer->bfd_config)
		bgp_peer_bfd_update_source(peer);

	return BGP_FSM_SUCCESS;
}

/* TCP connect fail */
static enum bgp_fsm_state_progress
bgp_connect_fail(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	if (peer_dynamic_neighbor_no_nsf(peer)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s (dynamic neighbor) deleted (%s) for %s", __func__,
				   peer->host,
				   bgp_peer_get_connection_direction_string(connection));
		peer_delete(peer);
		return BGP_FSM_FAILURE_AND_DELETE;
	}

	/*
	 * If we are doing nht for a peer that ls v6 LL based
	 * massage the event system to make things happy
	 */
	bgp_nht_interface_events(peer);

	return bgp_stop(connection);
}

/* after connect is called(), getpeername is able to return
 * port and address on non established streams
 */
static void bgp_connect_in_progress_update_connection(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	if (!connection->su_remote && !BGP_CONNECTION_SU_UNSPEC(connection)) {
		/* if connect initiated, then dest port and dest addresses are well known */
		connection->su_remote = sockunion_dup(&connection->su);
		if (sockunion_family(connection->su_remote) == AF_INET)
			connection->su_remote->sin.sin_port = htons(peer->port);
		else if (sockunion_family(connection->su_remote) == AF_INET6)
			connection->su_remote->sin6.sin6_port = htons(peer->port);
	}
}

/* This function is the first starting point of all BGP connection. It
 * try to connect to remote peer with non-blocking IO.
 */
static enum bgp_fsm_state_progress bgp_start(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	enum connect_result status;

	bgp_peer_conf_if_to_su_update(connection);

	if (connection->su.sa.sa_family == AF_UNSPEC) {
		frrtrace(2, frr_bgp, session_state_change, peer, 7);
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s [FSM] Unable to get neighbor's IP address, waiting... for %s",
				   peer->host,
				   bgp_peer_get_connection_direction_string(connection));
		peer_set_last_reset(peer, PEER_DOWN_NBR_ADDR);
		return BGP_FSM_FAILURE;
	}

	if (BGP_PEER_START_SUPPRESSED(peer)) {
		if (bgp_debug_neighbor_events(peer))
			flog_err(EC_BGP_FSM,
				 "%s [FSM] Trying to start suppressed peer - this is never supposed to happen!",
				 peer->host);
		if (CHECK_FLAG(peer->sflags, PEER_STATUS_RTT_SHUTDOWN))
			peer_set_last_reset(peer, PEER_DOWN_RTT_SHUTDOWN);
		else if (CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN))
			peer_set_last_reset(peer, PEER_DOWN_USER_SHUTDOWN);
		else if (CHECK_FLAG(peer->bgp->flags, BGP_FLAG_SHUTDOWN))
			peer_set_last_reset(peer, PEER_DOWN_USER_SHUTDOWN);
		else if (CHECK_FLAG(peer->sflags, PEER_STATUS_PREFIX_OVERFLOW))
			peer_set_last_reset(peer, PEER_DOWN_PFX_COUNT);
		return BGP_FSM_FAILURE;
	}

	/* Clear remote router-id. */
	peer->remote_id.s_addr = INADDR_ANY;

	/* Clear peer capability flag. */
	peer->cap = 0;

	/* Capabilities are gone: revert the message-size limit to standard. */
	bgp_peer_set_max_packet_size(peer);

	if (peergroup_flag_check(peer, PEER_FLAG_RPKI_STRICT) &&
	    !bgp_rpki_cache_connected(peer->bgp)) {
		if (bgp_debug_neighbor_events(peer))
			flog_err(EC_BGP_FSM,
				 "%s [FSM] RPKI strict mode enabled, but RPKI cache is not connected",
				 peer->host);
		peer_set_last_reset(peer, PEER_DOWN_RPKI_DOWN);
		return BGP_FSM_FAILURE;
	}

	if (peer->bgp->vrf_id == VRF_UNKNOWN) {
		if (bgp_debug_neighbor_events(peer))
			flog_err(
				EC_BGP_FSM,
				"%s [FSM] In a VRF that is not initialised yet",
				peer->host);
		peer_set_last_reset(peer, PEER_DOWN_VRF_UNINIT);
		return BGP_FSM_FAILURE;
	}

	/* Register peer for NHT. If next hop is already resolved, proceed
	 * with connection setup, else wait.
	 */
	if (!bgp_peer_connection_reg_with_nht(connection)) {
		if (bgp_zebra_num_connects()) {
			frrtrace(2, frr_bgp, session_state_change, peer, 8);
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%s [FSM] Waiting for NHT, no path to neighbor present for %s",
					   peer->host,
					   bgp_peer_get_connection_direction_string(connection));
			peer_set_last_reset(peer, PEER_DOWN_WAITING_NHT);
			/* Multi-access round-robin: hold this neighbor */
			peer->nbr_conn_nht_wait = true;
			BGP_EVENT_ADD(connection, TCP_connection_open_failed);
			return BGP_FSM_SUCCESS;
		}
	}
	peer->nbr_conn_nht_wait = false;

	/*
	 * A dynamic neighbor kept by graceful restart waits for the
	 * neighbor to connect (see bgp_accept()). An outgoing connection in
	 * progress would make it refuse the neighbor until it times out.
	 */
	if (peer_dynamic_neighbor_nsf_wait(peer)) {
		BGP_EVENT_ADD(connection, TCP_connection_open_failed);
		return BGP_FSM_SUCCESS;
	}

	assert(!connection->t_write);
	assert(!connection->t_read);
	assert(!CHECK_FLAG(connection->thread_flags, PEER_THREAD_WRITES_ON));
	assert(!CHECK_FLAG(connection->thread_flags, PEER_THREAD_READS_ON));
	status = bgp_connect(connection);

	frrtrace(2, frr_bgp, connection_attempt, peer, status);
	switch (status) {
	case connect_error:
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s [FSM] Connect error for %s", peer->host,
				   bgp_peer_get_connection_direction_string(connection));
		BGP_EVENT_ADD(connection, TCP_connection_open_failed);
		break;
	case connect_success:
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s [FSM] Connect immediately success, fd %d for %s",
				   peer->host, connection->fd,
				   bgp_peer_get_connection_direction_string(connection));

		if (CHECK_FLAG(peer->flags, PEER_FLAG_TIMER_DELAYOPEN))
			BGP_EVENT_ADD(connection, TCP_connection_open_w_delay);
		else
			BGP_EVENT_ADD(connection, TCP_connection_open);
		break;
	case connect_in_progress:
		/* To check nonblocking connect, we wait until socket is
		   readable or writable. */
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s [FSM] Non blocking connect waiting result, fd %d for %s",
				   peer->host, connection->fd,
				   bgp_peer_get_connection_direction_string(connection));
		if (connection->fd < 0) {
			flog_err(EC_BGP_FSM, "%s peer's fd is negative value %d", __func__,
				 connection->fd);
			return BGP_FSM_FAILURE;
		}
		bgp_connect_in_progress_update_connection(connection);

		/*
		 * - when the socket becomes ready, poll() will signify POLLOUT
		 * - if it fails to connect, poll() will signify POLLHUP
		 * - POLLHUP is handled as a 'read' event by thread.c
		 *
		 * therefore, we schedule both a read and a write event with
		 * bgp_connect_check() as the handler for each and cancel the
		 * unused event in that function.
		 */
		event_add_read(bm->master, bgp_connect_check, connection,
			       connection->fd, &connection->t_connect_check_r);
		event_add_write(bm->master, bgp_connect_check, connection,
				connection->fd, &connection->t_connect_check_w);
		break;
	}
	return BGP_FSM_SUCCESS;
}

/* Connect retry timer is expired when the peer status is Connect. */
static enum bgp_fsm_state_progress
bgp_reconnect(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	struct bgp *bgp = peer->bgp;
	enum bgp_fsm_state_progress ret;

	ret = bgp_stop(connection);
	if (ret < BGP_FSM_SUCCESS)
		return ret;

	/* Send graceful restart capability */
	BGP_GR_ROUTER_DETECT_AND_SEND_CAPABILITY_TO_ZEBRA(bgp, bgp->peer);

	return bgp_start(connection);
}

static enum bgp_fsm_state_progress
bgp_fsm_open(struct peer_connection *connection)
{
	/* If DelayOpen is active, we may still need to send an open message */
	if ((connection->status == Connect) || (connection->status == Active))
		bgp_open_send(connection);

	/* Send keepalive and make keepalive timer */
	bgp_keepalive_send(connection);

	return BGP_FSM_SUCCESS;
}

/*
 * The type of the received message that raised the event.  Returns false for
 * an event that was not raised by a received message.
 */
static bool bgp_fsm_event_msg_type(enum bgp_fsm_events event, uint8_t *type)
{
	switch (event) {
	case Receive_OPEN_message:
		*type = BGP_MSG_OPEN;
		return true;
	case Receive_KEEPALIVE_message:
		*type = BGP_MSG_KEEPALIVE;
		return true;
	case Receive_UPDATE_message:
		*type = BGP_MSG_UPDATE;
		return true;
	case Receive_NOTIFICATION_message:
		*type = BGP_MSG_NOTIFY;
		return true;
	case BGP_Start:
	case BGP_Stop:
	case TCP_connection_open:
	case TCP_connection_open_w_delay:
	case TCP_connection_closed:
	case TCP_connection_open_failed:
	case TCP_fatal_error:
	case ConnectRetry_timer_expired:
	case Hold_Timer_expired:
	case KeepAlive_timer_expired:
	case DelayOpen_timer_expired:
	case Clearing_Completed:
	case BGP_EVENTS_MAX:
		break;
	}

	return false;
}

/* FSM error, unexpected event.  This is error of BGP connection. So cut the
   peer and change to Idle status. */
static enum bgp_fsm_state_progress
bgp_fsm_event_error(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	uint8_t type;

	flog_err(EC_BGP_FSM, "%s [FSM] unexpected packet received in state %s",
		 peer->host,
		 lookup_msg(bgp_status_msg, connection->status, NULL));

	if (!bgp_fsm_event_msg_type(peer->cur_event, &type))
		return bgp_stop_with_notify(connection, BGP_NOTIFY_FSM_ERR,
					    bgp_fsm_error_subcode(connection->status));

	bgp_notify_send_fsm_error(connection, type);

	return bgp_stop_without_notify(connection);
}

/* Hold timer expire.  This is error of BGP connection. So cut the
   peer and change to Idle status. */
static enum bgp_fsm_state_progress
bgp_fsm_holdtime_expire(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	frrtrace(2, frr_bgp, session_state_change, peer, 9);
	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s [FSM] Hold timer expire for %s", peer->host,
			   bgp_peer_get_connection_direction_string(connection));

	/* RFC8538 updates RFC 4724 by defining an extension that permits
	 * the Graceful Restart procedures to be performed when the BGP
	 * speaker receives a BGP NOTIFICATION message or the Hold Time expires.
	 */
	if (peer_established(connection) &&
	    bgp_has_graceful_restart_notification(peer))
		if (CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_MODE))
			SET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT);

	return bgp_stop_with_notify(connection, BGP_NOTIFY_HOLD_ERR, 0);
}

/* RFC 4271 DelayOpenTimer_Expires event */
static enum bgp_fsm_state_progress
bgp_fsm_delayopen_timer_expire(struct peer_connection *connection)
{
	/* Stop the DelayOpenTimer */
	event_cancel(&connection->t_delayopen);

	/* Send open message to peer */
	bgp_open_send(connection);

	/* Set the HoldTimer to a large value (4 minutes) */
	connection->peer->v_holdtime = 245;

	return BGP_FSM_SUCCESS;
}

/*
 * Upon session becoming established, process the GR capabilities announced
 * by the peer, and clear stale routes if the peer has not announced a
 * previously announced (afi,safi) or doesn't preserve forwarding for them.
 * The clearing of stale routes applies only to a Helper router.
 */
static void bgp_peer_process_gr_cap_clear_stale(struct peer *peer)
{
	afi_t afi;
	safi_t safi;
	int nsf_af_count = 0;

	if (event_is_scheduled(peer->connection->t_gr_restart)) {
		event_cancel(&peer->connection->t_gr_restart);
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%pBP: graceful restart timer stopped", peer);
	}

	UNSET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT | PEER_STATUS_NSF_NOTIFY);
	peer->notify.hard_reset = false;
	FOREACH_AFI_SAFI_NSF (afi, safi) {
		if (peer->afc_nego[afi][safi] && CHECK_FLAG(peer->cap, PEER_CAP_RESTART_ADV) &&
		    CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_RESTART_AF_RCV)) {
			/*
			 * If an (afi,safi) is negotiated with the
			 * peer and it has announced the GR capab
			 * for it, it supports NSF for this (afi,
			 * safi). However, if the peer didn't adv
			 * the F-bit, any previous (stale) routes
			 * should be flushed.
			 *
			 * Exception: SAFI_UNREACH has no forwarding state,
			 * so F-bit has no defined semantics. Per RFC draft,
			 * stale entries must be retained until EOR or
			 * Restart Time expiry, regardless of F-bit.
			 */
			if (peer->nsf[afi][safi] &&
			    !CHECK_FLAG(peer->af_cap[afi][safi],
					PEER_CAP_RESTART_AF_PRESERVE_RCV) &&
			    safi != SAFI_UNREACH)
				bgp_clear_stale_route(peer, afi, safi);

			peer->nsf[afi][safi] = 1;
			nsf_af_count++;
		} else {
			/*
			 * Some other situation like (afi,safi) not
			 * negotiated, GR not negotiated etc. Clear
			 * any previous (stale) routes.
			 */
			if (peer->nsf[afi][safi])
				bgp_clear_stale_route(peer, afi, safi);
			peer->nsf[afi][safi] = 0;
		}
	}

	peer->nsf_af_count = nsf_af_count;

	if (nsf_af_count)
		SET_FLAG(peer->sflags, PEER_STATUS_NSF_MODE);
	else {
		UNSET_FLAG(peer->sflags, PEER_STATUS_NSF_MODE);
		if (event_is_scheduled(peer->connection->t_gr_stale)) {
			event_cancel(&peer->connection->t_gr_stale);
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%s: graceful restart stalepath timer stopped",
					   peer->host);
		}
	}
}

/**
 * Transition to Established state.
 *
 * Convert peer from stub to full fledged peer, set some timers, and generate
 * initial updates.
 */
static enum bgp_fsm_state_progress
bgp_establish(struct peer_connection *connection)
{
	afi_t afi;
	safi_t safi;
	struct peer_af *paf;
	enum bgp_fsm_state_progress ret = BGP_FSM_SUCCESS;
	struct peer *other;
	struct peer *peer = connection->peer;
	struct bgp *bgp = peer->bgp;
	struct vrf *vrf = NULL;

	other = peer->doppelganger;
	hash_release(bgp->connectionhash, connection);
	if (other && other->connection)
		hash_release(bgp->connectionhash, other->connection);

	peer = peer_xfer_conn(peer);
	if (!peer) {
		flog_err(EC_BGP_CONNECT, "%%Neighbor failed in xfer_conn");

		/*
		 * A failure of peer_xfer_conn but not putting the peers
		 * back in the hash ends up with a situation where incoming
		 * connections are rejected, as that the peer is not found
		 * when a lookup is done
		 */
		(void)hash_get(bgp->connectionhash, connection, hash_alloc_intern);
		if (other && other->connection)
			(void)hash_get(bgp->connectionhash, other->connection, hash_alloc_intern);
		return BGP_FSM_FAILURE;
	}

	/*
	 * At this point the connections have been possibly swapped
	 * let's reset it.
	 */
	connection = peer->connection;

	if (other == peer)
		ret = BGP_FSM_SUCCESS_STATE_TRANSFER;

	/* Reset capability open status flag. */
	if (!CHECK_FLAG(peer->sflags, PEER_STATUS_CAPABILITY_OPEN))
		SET_FLAG(peer->sflags, PEER_STATUS_CAPABILITY_OPEN);

	/* Clear start timer value to default. */
	peer->v_start = BGP_INIT_START_TIMER;

	/* Increment established count. */
	peer->established++;

	/* Stamp the session uptime before the status change so that the
	 * peer_status_changed hook (which builds the BMP Peer Up message)
	 * sees this session's establish time rather than the previous
	 * session's disconnect time.
	 */
	peer->uptime = monotime(NULL);

	bgp_fsm_change_status(connection, Established);

	/* bgp log-neighbor-changes of neighbor Up */
	if (CHECK_FLAG(bgp->flags, BGP_FLAG_LOG_NEIGHBOR_CHANGES)) {
		vrf = vrf_lookup_by_id(bgp->vrf_id);
		zlog_info("%%ADJCHANGE: neighbor %pBP in vrf %s Up", peer,
			  vrf ? ((vrf->vrf_id != VRF_DEFAULT)
					 ? vrf->name
					 : VRF_DEFAULT_NAME)
			      : "");
	}

	/* assign update-group/subgroup */
	update_group_adjust_peer_afs(peer);

	/* Stop BFD Strict mode Hold-Timer */
	if (peer->bfd_config)
		event_cancel(&peer->bfd_config->t_hold_timer);

	/* graceful restart handling */
	bgp_peer_process_gr_cap_clear_stale(peer);

	/* Turn on keepalives, send current table. */
	if (!peer->v_holdtime)
		bgp_keepalives_on(connection);

	/* Send route-refresh when ORF is enabled.
	 * Stop Long-lived Graceful Restart timers.
	 */
	FOREACH_AFI_SAFI (afi, safi) {
		paf = peer_af_find(peer, afi, safi);
		if (paf && event_is_scheduled(paf->t_llgr_stale)) {
			event_cancel(&paf->t_llgr_stale);
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP Long-lived stale timer stopped for afi/safi: %d/%d for %s",
					   peer, afi, safi,
					   bgp_peer_get_connection_direction_string(connection));
		}

		if (CHECK_FLAG(peer->af_cap[afi][safi],
			       PEER_CAP_ORF_PREFIX_SM_ADV)) {
			if (CHECK_FLAG(peer->af_cap[afi][safi],
				       PEER_CAP_ORF_PREFIX_RM_RCV))
				bgp_route_refresh_send(connection, afi, safi, ORF_TYPE_PREFIX,
						       REFRESH_IMMEDIATE, 0,
						       BGP_ROUTE_REFRESH_NORMAL);
		}
	}

	/* First update is deferred until ORF or ROUTE-REFRESH is received */
	FOREACH_AFI_SAFI (afi, safi) {
		if (CHECK_FLAG(peer->af_cap[afi][safi],
			       PEER_CAP_ORF_PREFIX_RM_ADV))
			if (CHECK_FLAG(peer->af_cap[afi][safi],
				       PEER_CAP_ORF_PREFIX_SM_RCV))
				SET_FLAG(peer->af_sflags[afi][safi],
					 PEER_STATUS_ORF_WAIT_REFRESH);
	}

	/* Generate Link NLRI for BGP session (local -> peer) */
	if (bgp->ls_info && bgp->ls_info->enable_distribution)
		if (bgp_ls_originate_bgp_link(bgp, peer) != 0)
			zlog_warn("BGP-LS: Failed to originate link NLRI for peer %s", peer->host);

	bgp_announce_peer(peer);

	/* Start the route advertisement timer to send updates to the peer - if
	 * BGP
	 * is not in read-only mode. If it is, the timer will be started at the
	 * end
	 * of read-only mode.
	 */
	if (!bgp_update_delay_active(bgp)) {
		event_cancel(&connection->t_routeadv);
		BGP_TIMER_ON(connection->t_routeadv, bgp_routeadv_timer, 0);
	}

	if (peer->doppelganger &&
	    (peer->doppelganger->connection->status != Deleted)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] Deleting stub connection for peer %s for %s",
				   peer->host,
				   bgp_peer_get_connection_direction_string(
					   peer->doppelganger->connection));

		if (peer->doppelganger->connection->status > Active)
			bgp_notify_send(peer->doppelganger->connection,
					BGP_NOTIFY_CEASE,
					BGP_NOTIFY_CEASE_COLLISION_RESOLUTION);
		else
			peer_delete(peer->doppelganger);
	}

	/*
	 * If we are replacing the old peer for a doppelganger
	 * then switch it around in the bgp->peerhash
	 * the doppelgangers su and this peer's su are the same
	 * so the hash_release is the same for either.
	 */
	(void)hash_get(bgp->connectionhash, connection, hash_alloc_intern);

	/* Start BFD peer if not already running. */
	if (peer->bfd_config)
		bgp_peer_bfd_update_source(peer);

	/* Multi-access: correct peer found, reset round-robin counters */
	if (peer->conf_if) {
		peer->nbr_conn_tried = 0;
		peer->nbr_conn_found = true;
	}

	/* Multi-access: this neighbor passed a non-numeric remote-as */
	if (peer->conf_if && peer->ifp && peer->ifp->nbr_multi_access &&
	    peer->as_type != AS_SPECIFIED && sockunion_family(&connection->su) == AF_INET6 &&
	    IN6_IS_ADDR_LINKLOCAL(&connection->su.sin6.sin6_addr))
		peer_nbr_conn_matched_add(peer, &connection->su.sin6.sin6_addr, peer->as);

	return ret;
}

/* Keepalive packet is received. */
static enum bgp_fsm_state_progress
bgp_fsm_keepalive(struct peer_connection *connection)
{
	event_cancel(&connection->t_holdtime);
	return BGP_FSM_SUCCESS;
}

/* Update packet is received. */
static enum bgp_fsm_state_progress
bgp_fsm_update(struct peer_connection *connection)
{
	event_cancel(&connection->t_holdtime);
	return BGP_FSM_SUCCESS;
}

/* This is empty event. */
static enum bgp_fsm_state_progress bgp_ignore(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	flog_err(EC_BGP_FSM,
		 "%s(%s) [FSM] Ignoring event %s in state %s, prior events %s, %s, fd %d",
		 peer->host, bgp_peer_get_connection_direction_string(connection),
		 bgp_event_str[peer->cur_event],
		 lookup_msg(bgp_status_msg, connection->status, NULL),
		 bgp_event_str[peer->last_event], bgp_event_str[peer->last_major_event],
		 connection->fd);
	return BGP_FSM_SUCCESS;
}

/* This is to handle unexpected events.. */
static enum bgp_fsm_state_progress
bgp_fsm_exception(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	flog_err(EC_BGP_FSM,
		 "%s(%s) [FSM] Unexpected event %s in state %s, prior events %s, %s, fd %d",
		 peer->host, bgp_peer_get_connection_direction_string(connection),
		 bgp_event_str[peer->cur_event],
		 lookup_msg(bgp_status_msg, connection->status, NULL),
		 bgp_event_str[peer->last_event], bgp_event_str[peer->last_major_event],
		 connection->fd);
	return bgp_stop(connection);
}

void bgp_fsm_nht_update(struct peer_connection *connection, struct peer *peer,
			bool has_valid_nexthops)
{
	if (!peer)
		return;

	switch (connection->status) {
	case Idle:
		if (has_valid_nexthops)
			BGP_EVENT_ADD(connection, BGP_Start);
		break;
	case Connect:
		if (!has_valid_nexthops) {
			/* Multi-access: only abort a real TCP connection
			 * (fd >= 0).  When fd < 0 the peer entered Connect via the
			 * NHT-pending path in bgp_start() and there is
			 * no socket to tear down.  Firing TCP_fatal_error
			 * on a synthetic entry creates a feedback loop
			 * through bgp_connect_fail -> bgp_nht_interface_events
			 * that floods the event queue under ASAN-speed
			 * conditions.  The pending TCP_connection_open_failed
			 * event or the connect timer handles the transition.
			 */
			if (connection->fd >= 0 || !peer_nbr_conn_multi(peer)) {
				event_cancel(&connection->t_connect);
				BGP_EVENT_ADD(connection, TCP_fatal_error);
			}
		}
		break;
	case Active:
		/*
		 * Do not disturb a connection held by BFD strict mode. Nor a
		 * dynamic neighbor kept by graceful restart: it does not connect
		 * (see bgp_start()), it waits for the neighbor or already runs
		 * the connection it accepted from it (see bgp_accept()).
		 */
		if (has_valid_nexthops && !CHECK_FLAG(peer->sflags, PEER_STATUS_BFD_STRICT_HOLD) &&
		    !peer_dynamic_neighbor_nsf_wait(peer)) {
			event_cancel(&connection->t_connect);
			BGP_EVENT_ADD(connection, ConnectRetry_timer_expired);
		}
		break;
	case OpenSent:
	case OpenConfirm:
	case Established:
		if (!has_valid_nexthops &&
		    (peer->gtsm_hops == BGP_GTSM_HOPS_CONNECTED || peer->bgp->fast_convergence)) {
			BGP_EVENT_ADD(connection, TCP_fatal_error);
			peer_set_last_reset(peer, PEER_DOWN_WAITING_NHT);
		}
		break;
	case Clearing:
	case Deleted:
	case BGP_STATUS_MAX:
		break;
	}
}

/* Finite State Machine structure */
static const struct {
	enum bgp_fsm_state_progress (*func)(struct peer_connection *);
	enum bgp_fsm_status next_state;
} FSM[BGP_STATUS_MAX - 1][BGP_EVENTS_MAX - 1] = {
	{
		/* Idle state: In Idle state, all events other than BGP_Start is
		   ignored.  With BGP_Start event, finite state machine calls
		   bgp_start(). */
		{bgp_start, Connect}, /* BGP_Start                    */
		{bgp_stop, Idle},     /* BGP_Stop                     */
		{bgp_stop, Idle},     /* TCP_connection_open          */
		{bgp_stop, Idle},     /* TCP_connection_open_w_delay */
		{bgp_stop, Idle},     /* TCP_connection_closed        */
		{bgp_ignore, Idle},   /* TCP_connection_open_failed   */
		{bgp_stop, Idle},     /* TCP_fatal_error              */
		{bgp_ignore, Idle},   /* ConnectRetry_timer_expired   */
		{bgp_ignore, Idle},   /* Hold_Timer_expired           */
		{bgp_ignore, Idle},   /* KeepAlive_timer_expired      */
		{bgp_ignore, Idle},   /* DelayOpen_timer_expired */
		{bgp_ignore, Idle},   /* Receive_OPEN_message         */
		{bgp_ignore, Idle},   /* Receive_KEEPALIVE_message    */
		{bgp_ignore, Idle},   /* Receive_UPDATE_message       */
		{bgp_ignore, Idle},   /* Receive_NOTIFICATION_message */
		{bgp_ignore, Idle},   /* Clearing_Completed           */
	},
	{
		/* Connect */
		{bgp_ignore, Connect}, /* BGP_Start                    */
		{bgp_stop, Idle},      /* BGP_Stop                     */
		{bgp_connect_success, OpenSent}, /* TCP_connection_open */
		{bgp_connect_success_w_delayopen,
		 Connect},		    /* TCP_connection_open_w_delay */
		{bgp_stop, Idle},	    /* TCP_connection_closed        */
		{bgp_connect_fail, Active}, /* TCP_connection_open_failed   */
		{bgp_connect_fail, Idle},   /* TCP_fatal_error              */
		{bgp_reconnect, Connect},   /* ConnectRetry_timer_expired   */
		{bgp_fsm_exception, Idle},  /* Hold_Timer_expired           */
		{bgp_fsm_exception, Idle},  /* KeepAlive_timer_expired      */
		{bgp_fsm_delayopen_timer_expire,
		 OpenSent},		     /* DelayOpen_timer_expired */
		{bgp_fsm_open, OpenConfirm}, /* Receive_OPEN_message         */
		{bgp_fsm_exception, Idle},   /* Receive_KEEPALIVE_message    */
		{bgp_fsm_exception, Idle},   /* Receive_UPDATE_message       */
		{bgp_stop, Idle},	     /* Receive_NOTIFICATION_message */
		{bgp_fsm_exception, Idle},   /* Clearing_Completed           */
	},
	{
		/* Active, */
		{bgp_ignore, Active}, /* BGP_Start                    */
		{bgp_stop, Idle},     /* BGP_Stop                     */
		{bgp_connect_success, OpenSent}, /* TCP_connection_open */
		{bgp_connect_success_w_delayopen,
		 Active},		   /* TCP_connection_open_w_delay */
		{bgp_stop, Idle},	   /* TCP_connection_closed        */
		{bgp_ignore, Active},	   /* TCP_connection_open_failed   */
		{bgp_fsm_exception, Idle}, /* TCP_fatal_error              */
		{bgp_start, Connect},	   /* ConnectRetry_timer_expired   */
		{bgp_fsm_exception, Idle}, /* Hold_Timer_expired           */
		{bgp_fsm_exception, Idle}, /* KeepAlive_timer_expired      */
		{bgp_fsm_delayopen_timer_expire,
		 OpenSent},		     /* DelayOpen_timer_expired */
		{bgp_fsm_open, OpenConfirm}, /* Receive_OPEN_message         */
		{bgp_fsm_exception, Idle},   /* Receive_KEEPALIVE_message    */
		{bgp_fsm_exception, Idle},   /* Receive_UPDATE_message       */
		{bgp_fsm_exception, Idle},   /* Receive_NOTIFICATION_message */
		{bgp_fsm_exception, Idle},   /* Clearing_Completed           */
	},
	{
		/* OpenSent, */
		{bgp_ignore, OpenSent},	   /* BGP_Start                    */
		{bgp_stop, Idle},	   /* BGP_Stop                     */
		{bgp_stop, Active},	   /* TCP_connection_open          */
		{bgp_fsm_exception, Idle}, /* TCP_connection_open_w_delay */
		{bgp_stop, Active},	   /* TCP_connection_closed        */
		{bgp_stop, Active},	   /* TCP_connection_open_failed   */
		{bgp_stop, Active},	   /* TCP_fatal_error              */
		{bgp_fsm_exception, Idle}, /* ConnectRetry_timer_expired   */
		{bgp_fsm_holdtime_expire, Idle}, /* Hold_Timer_expired */
		{bgp_fsm_exception, Idle},   /* KeepAlive_timer_expired      */
		{bgp_fsm_exception, Idle},   /* DelayOpen_timer_expired */
		{bgp_fsm_open, OpenConfirm}, /* Receive_OPEN_message         */
		{bgp_fsm_event_error, Idle}, /* Receive_KEEPALIVE_message    */
		{bgp_fsm_event_error, Idle}, /* Receive_UPDATE_message       */
		{bgp_fsm_event_error, Idle}, /* Receive_NOTIFICATION_message */
		{bgp_fsm_exception, Idle},   /* Clearing_Completed           */
	},
	{
		/* OpenConfirm, */
		{bgp_ignore, OpenConfirm}, /* BGP_Start                    */
		{bgp_stop, Idle},	   /* BGP_Stop                     */
		{bgp_stop, Idle},	   /* TCP_connection_open          */
		{bgp_fsm_exception, Idle}, /* TCP_connection_open_w_delay */
		{bgp_stop, Idle},	   /* TCP_connection_closed        */
		{bgp_stop, Idle},	   /* TCP_connection_open_failed   */
		{bgp_stop, Idle},	   /* TCP_fatal_error              */
		{bgp_fsm_exception, Idle}, /* ConnectRetry_timer_expired   */
		{bgp_fsm_holdtime_expire, Idle}, /* Hold_Timer_expired */
		{bgp_ignore, OpenConfirm},    /* KeepAlive_timer_expired      */
		{bgp_fsm_exception, Idle},    /* DelayOpen_timer_expired */
		{bgp_fsm_exception, Idle},    /* Receive_OPEN_message         */
		{bgp_establish, Established}, /* Receive_KEEPALIVE_message    */
		{bgp_fsm_exception, Idle},    /* Receive_UPDATE_message       */
		{bgp_stop_with_error, Idle},  /* Receive_NOTIFICATION_message */
		{bgp_fsm_exception, Idle},    /* Clearing_Completed           */
	},
	{
		/* Established, */
		{bgp_ignore, Established}, /* BGP_Start                    */
		{bgp_stop, Clearing},	   /* BGP_Stop                     */
		{bgp_stop, Clearing},	   /* TCP_connection_open          */
		{bgp_fsm_exception, Idle}, /* TCP_connection_open_w_delay */
		{bgp_stop, Clearing},	   /* TCP_connection_closed        */
		{bgp_stop, Clearing},	   /* TCP_connection_open_failed   */
		{bgp_stop, Clearing},	   /* TCP_fatal_error              */
		{bgp_stop, Clearing},	   /* ConnectRetry_timer_expired   */
		{bgp_fsm_holdtime_expire, Clearing}, /* Hold_Timer_expired */
		{bgp_ignore, Established}, /* KeepAlive_timer_expired      */
		{bgp_fsm_exception, Idle}, /* DelayOpen_timer_expired */
		{bgp_stop, Clearing},	   /* Receive_OPEN_message         */
		{bgp_fsm_keepalive,
		 Established}, /* Receive_KEEPALIVE_message    */
		{bgp_fsm_update, Established}, /* Receive_UPDATE_message */
		{bgp_stop_with_error,
		 Clearing},		   /* Receive_NOTIFICATION_message */
		{bgp_fsm_exception, Idle}, /* Clearing_Completed           */
	},
	{
		/* Clearing, */
		{bgp_ignore, Clearing}, /* BGP_Start                    */
		{bgp_stop, Clearing},	/* BGP_Stop                     */
		{bgp_stop, Clearing},	/* TCP_connection_open          */
		{bgp_stop, Clearing},	/* TCP_connection_open_w_delay */
		{bgp_stop, Clearing},	/* TCP_connection_closed        */
		{bgp_stop, Clearing},	/* TCP_connection_open_failed   */
		{bgp_stop, Clearing},	/* TCP_fatal_error              */
		{bgp_stop, Clearing},	/* ConnectRetry_timer_expired   */
		{bgp_stop, Clearing},	/* Hold_Timer_expired           */
		{bgp_stop, Clearing},	/* KeepAlive_timer_expired      */
		{bgp_stop, Clearing},	/* DelayOpen_timer_expired */
		{bgp_stop, Clearing},	/* Receive_OPEN_message         */
		{bgp_stop, Clearing},	/* Receive_KEEPALIVE_message    */
		{bgp_stop, Clearing},	/* Receive_UPDATE_message       */
		{bgp_stop, Clearing},	/* Receive_NOTIFICATION_message */
		{bgp_clearing_completed, Idle}, /* Clearing_Completed */
	},
	{
		/* Deleted, */
		{bgp_ignore, Deleted}, /* BGP_Start                    */
		{bgp_ignore, Deleted}, /* BGP_Stop                     */
		{bgp_ignore, Deleted}, /* TCP_connection_open          */
		{bgp_ignore, Deleted}, /* TCP_connection_open_w_delay */
		{bgp_ignore, Deleted}, /* TCP_connection_closed        */
		{bgp_ignore, Deleted}, /* TCP_connection_open_failed   */
		{bgp_ignore, Deleted}, /* TCP_fatal_error              */
		{bgp_ignore, Deleted}, /* ConnectRetry_timer_expired   */
		{bgp_ignore, Deleted}, /* Hold_Timer_expired           */
		{bgp_ignore, Deleted}, /* KeepAlive_timer_expired      */
		{bgp_ignore, Deleted}, /* DelayOpen_timer_expired */
		{bgp_ignore, Deleted}, /* Receive_OPEN_message         */
		{bgp_ignore, Deleted}, /* Receive_KEEPALIVE_message    */
		{bgp_ignore, Deleted}, /* Receive_UPDATE_message       */
		{bgp_ignore, Deleted}, /* Receive_NOTIFICATION_message */
		{bgp_ignore, Deleted}, /* Clearing_Completed           */
	},
};

/* Execute event process. */
void bgp_event(struct event *e)
{
	struct peer_connection *connection = EVENT_ARG(e);
	enum bgp_fsm_events event;
	struct peer *peer = connection->peer;

	event = EVENT_VAL(e);

	peer_lock(peer);
	bgp_event_update(connection, event);
	peer_unlock(peer);
}

int bgp_event_update(struct peer_connection *connection,
		     enum bgp_fsm_events event)
{
	enum bgp_fsm_status next;
	enum bgp_fsm_state_progress ret = 0;
	int fsm_result = FSM_PEER_NOOP;
	int passive_conn = 0;
	int dyn_nbr;
	struct peer *peer = connection->peer;

	passive_conn = (bgp_peer_get_connection_direction(connection) == CONNECTION_INCOMING) ? 1
											      : 0;
	dyn_nbr = peer_dynamic_neighbor(peer);

	/* Logging this event. */
	next = FSM[connection->status - 1][event - 1].next_state;

	if (connection->status != next)
		frrtrace(2, frr_bgp, fsm_event, peer, event, connection->status, next,
			 connection->fd);

	if (bgp_debug_neighbor_events(peer) && connection->status != next)
		zlog_debug("%s [FSM] %s (%s->%s), fd %d for %s", peer->host, bgp_event_str[event],
			   lookup_msg(bgp_status_msg, connection->status, NULL),
			   lookup_msg(bgp_status_msg, next, NULL), connection->fd,
			   bgp_peer_get_connection_direction_string(connection));

	peer->last_event = peer->cur_event;
	peer->cur_event = event;

	/* Call function. */
	if (FSM[connection->status - 1][event - 1].func)
		ret = (*(FSM[connection->status - 1][event - 1].func))(
			connection);

	switch (ret) {
	case BGP_FSM_IMMEDIATE_RETRY:
		/*
		 * Multi-access round-robin: Bad Peer AS detected, force
		 * back to Idle and fire BGP_Start on the next event-loop
		 * iteration to try the next nbr_connected entry.  We
		 * ignore the FSM table's next_state because the paths
		 * through bgp_stop land in states where BGP_Start is a
		 * no-op (e.g. Active).
		 */
		if (connection->status != Idle)
			bgp_fsm_change_status(connection, Idle);
		BGP_EVENT_ADD(connection, BGP_Start);
		fsm_result = FSM_PEER_TRANSITIONED;
		break;
	case BGP_FSM_SUCCESS:
	case BGP_FSM_SUCCESS_STATE_TRANSFER:
		if (ret == BGP_FSM_SUCCESS_STATE_TRANSFER &&
		    next == Established) {
			/* The case when doppelganger swap accurred in
			   bgp_establish.
			   Update the peer pointer accordingly */
			fsm_result = FSM_PEER_TRANSFERRED;
		}

		/* If status is changed. */
		if (next != connection->status) {
			bgp_fsm_change_status(connection, next);

			/*
			 * If we're going to ESTABLISHED then we executed a
			 * peer transfer. In this case we can either return
			 * FSM_PEER_TRANSITIONED or FSM_PEER_TRANSFERRED.
			 * Opting for TRANSFERRED since transfer implies
			 * session establishment.
			 */
			if (fsm_result != FSM_PEER_TRANSFERRED)
				fsm_result = FSM_PEER_TRANSITIONED;
		}

		/* Make sure timer is set. */
		bgp_timer_set(connection);
		break;
	case BGP_FSM_FAILURE:
		/*
		 * If we got a return value of -1, that means there was an
		 * error, restart the FSM. Since bgp_stop() was called on the
		 * peer. only a few fields are safe to access here. In any case
		 * we need to indicate that the peer was stopped in the return
		 * code.
		 */
		if (!dyn_nbr && !passive_conn && peer->bgp &&
		    ret != BGP_FSM_FAILURE_AND_DELETE) {
			flog_err(EC_BGP_FSM,
				 "%s [FSM] Failure handling event %s in state %s, prior events %s, %s, fd %d, last reset: %s",
				 peer->host, bgp_event_str[peer->cur_event],
				 lookup_msg(bgp_status_msg, connection->status,
					    NULL),
				 bgp_event_str[peer->last_event],
				 bgp_event_str[peer->last_major_event],
				 connection->fd,
				 peer_down_str[peer->last_reset]);
			bgp_stop(connection);
			bgp_fsm_change_status(connection, Idle);
			bgp_timer_set(connection);
		}
		fsm_result = FSM_PEER_STOPPED;
		break;
	case BGP_FSM_FAILURE_AND_DELETE:
		fsm_result = FSM_PEER_STOPPED;
		break;
	}

	return fsm_result;
}
/* BGP GR Code */

static inline void
bgp_peer_inherit_global_gr_mode(struct peer *peer,
				enum global_mode global_gr_mode)
{
	switch (global_gr_mode) {
	case GLOBAL_HELPER:
		BGP_PEER_GR_HELPER_ENABLE(peer);
		break;
	case GLOBAL_GR:
		BGP_PEER_GR_ENABLE(peer);
		break;
	case GLOBAL_DISABLE:
		BGP_PEER_GR_DISABLE(peer);
		break;
	case GLOBAL_INVALID:
	default:
		flog_err(EC_LIB_DEVELOPMENT, "Unexpected Global GR mode %d", global_gr_mode);
	}
}

static void bgp_gr_update_mode_of_all_peers(struct bgp *bgp,
					    enum global_mode global_new_state)
{
	struct peer *peer = {0};
	struct listnode *node = {0};
	struct listnode *nnode = {0};
	enum peer_mode peer_old_state = PEER_INVALID;
	struct peer_group *group;
	struct peer *member;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
			peer_old_state = bgp_peer_gr_mode_get(peer);
			if (peer_old_state != PEER_GLOBAL_INHERIT)
				continue;

			bgp_peer_inherit_global_gr_mode(peer, global_new_state);
			bgp_peer_gr_flags_update(peer);

			if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
				zlog_debug("%pBP: Inherited Global GR mode, GR flags 0x%x peer flags 0x%" PRIx64
					   "...resetting session",
					   peer, peer->peer_gr_new_status_flag, peer->flags);

			peer_set_last_reset(peer, PEER_DOWN_CAPABILITY_CHANGE);

			if (!peer_notify_config_change(peer->connection))
				bgp_session_reset_safe(peer, &nnode);
		} else {
			group = peer->group;
			for (ALL_LIST_ELEMENTS(group->peer, node, nnode, member)) {
				peer_old_state = bgp_peer_gr_mode_get(member);
				if (peer_old_state != PEER_GLOBAL_INHERIT)
					continue;

				bgp_peer_inherit_global_gr_mode(member, global_new_state);
				bgp_peer_gr_flags_update(member);

				if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
					zlog_debug("%pBP: Inherited Global GR mode, GR flags 0x%x peer flags 0x%" PRIx64
						   "...resetting session",
						   member, member->peer_gr_new_status_flag,
						   member->flags);

				peer_set_last_reset(member, PEER_DOWN_CAPABILITY_CHANGE);

				if (!peer_notify_config_change(member->connection))
					bgp_session_reset(member);
			}
		}
	}
}

int bgp_gr_update_all(struct bgp *bgp, enum global_gr_command global_gr_cmd)
{
	enum global_mode global_new_state = GLOBAL_INVALID;
	enum global_mode global_old_state = GLOBAL_INVALID;

	global_old_state = bgp_global_gr_mode_get(bgp);
	global_new_state = bgp->GLOBAL_GR_FSM[global_old_state][global_gr_cmd];

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: Handle GR command %s, current GR state %s, new GR state %s",
			   bgp->name_pretty, print_global_gr_cmd(global_gr_cmd),
			   print_global_gr_mode(global_old_state),
			   print_global_gr_mode(global_new_state));

	if (global_old_state == GLOBAL_INVALID)
		return BGP_ERR_GR_OPERATION_FAILED;
	/* Next state 'invalid is actually an 'ignore' */
	if (global_new_state == GLOBAL_INVALID)
		return BGP_GR_NO_OPERATION;
	if (global_new_state == global_old_state)
		return BGP_GR_NO_OPERATION;

	/* Update global GR mode and process all peers in instance. */
	bgp->global_gr_present_state = global_new_state;
	bgp_gr_update_mode_of_all_peers(bgp, global_new_state);

	return BGP_GR_SUCCESS;
}

const char *print_peer_gr_mode(enum peer_mode pr_mode)
{
	switch (pr_mode) {
	case PEER_HELPER:
		return "PEER_HELPER";
	case PEER_GR:
		return "PEER_GR";
	case PEER_DISABLE:
		return "PEER_DISABLE";
	case PEER_INVALID:
		return "PEER_INVALID";
	case PEER_GLOBAL_INHERIT:
		return "PEER_GLOBAL_INHERIT";
	}

	return NULL;
}

const char *print_peer_gr_cmd(enum peer_gr_command pr_gr_cmd)
{
	switch (pr_gr_cmd) {
	case PEER_GR_CMD:
		return "PEER_GR_CMD";
	case NO_PEER_GR_CMD:
		return "NO_PEER_GR_CMD";
	case PEER_DISABLE_CMD:
		return "PEER_DISABLE_GR_CMD";
	case NO_PEER_DISABLE_CMD:
		return "NO_PEER_DISABLE_GR_CMD";
	case PEER_HELPER_CMD:
		return "PEER_HELPER_CMD";
	case NO_PEER_HELPER_CMD:
		return "NO_PEER_HELPER_CMD";
	}

	return NULL;
}

const char *print_global_gr_mode(enum global_mode gl_mode)
{
	switch (gl_mode) {
	case GLOBAL_HELPER:
		return "GLOBAL_HELPER";
	case GLOBAL_GR:
		return "GLOBAL_GR";
	case GLOBAL_DISABLE:
		return "GLOBAL_DISABLE";
	case GLOBAL_INVALID:
		return "GLOBAL_INVALID";
	}

	return "???";
}

const char *print_global_gr_cmd(enum global_gr_command gl_gr_cmd)
{
	switch (gl_gr_cmd) {
	case GLOBAL_GR_CMD:
		return "GLOBAL_GR_CMD";
	case NO_GLOBAL_GR_CMD:
		return "NO_GLOBAL_GR_CMD";
	case GLOBAL_DISABLE_CMD:
		return "GLOBAL_DISABLE_CMD";
	case NO_GLOBAL_DISABLE_CMD:
		return "NO_GLOBAL_DISABLE_CMD";
	}

	return NULL;
}

enum global_mode bgp_global_gr_mode_get(struct bgp *bgp)
{
	return bgp->global_gr_present_state;
}

enum peer_mode bgp_peer_gr_mode_get(struct peer *peer)
{
	return peer->peer_gr_present_state;
}

int bgp_neighbor_graceful_restart(struct peer *peer,
				  enum peer_gr_command peer_gr_cmd)
{
	enum peer_mode peer_new_state = PEER_INVALID;
	enum peer_mode peer_old_state = PEER_INVALID;
	struct bgp_peer_gr gr_fsm;
	int result = BGP_GR_FAILURE;

	peer_old_state = bgp_peer_gr_mode_get(peer);
	gr_fsm = peer->PEER_GR_FSM[peer_old_state][peer_gr_cmd];
	peer_new_state = gr_fsm.next_state;

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%pBP: Handle GR command %s, current GR state %s, new GR state %s",
			   peer, print_peer_gr_cmd(peer_gr_cmd),
			   print_peer_gr_mode(peer_old_state),
			   print_peer_gr_mode(peer_new_state));

	if (peer_old_state == PEER_INVALID)
		return BGP_ERR_GR_OPERATION_FAILED;

	/* Next state 'invalid' is actually an 'ignore' */
	if (peer_new_state == PEER_INVALID)
		return BGP_GR_NO_OPERATION;

	if (peer_new_state == peer_old_state)
		return BGP_GR_NO_OPERATION;

	result = gr_fsm.action_fun(peer, peer_old_state, peer_new_state);

	return result;
}

static inline bool gr_mode_matches(enum peer_mode peer_gr_mode,
				   enum global_mode global_gr_mode)
{
	if ((peer_gr_mode == PEER_HELPER && global_gr_mode == GLOBAL_HELPER) ||
	    (peer_gr_mode == PEER_GR && global_gr_mode == GLOBAL_GR) ||
	    (peer_gr_mode == PEER_DISABLE && global_gr_mode == GLOBAL_DISABLE))
		return true;
	return false;
}

unsigned int bgp_peer_gr_action(struct peer *peer, enum peer_mode old_state,
				enum peer_mode new_state)
{
	enum global_mode global_gr_mode;
	bool session_reset = true;
	struct peer_group *group;
	struct peer *member;
	struct listnode *node, *nnode;

	if (old_state == new_state)
		return BGP_GR_NO_OPERATION;
	if (old_state == PEER_INVALID)
		return BGP_ERR_GR_INVALID_CMD;
	if (new_state == PEER_INVALID)
		return BGP_GR_NO_OPERATION;

	global_gr_mode = bgp_global_gr_mode_get(peer->bgp);

	if ((old_state == PEER_GLOBAL_INHERIT) &&
	    (new_state != PEER_GLOBAL_INHERIT)) {
		BGP_PEER_GR_GLOBAL_INHERIT_UNSET(peer);

		if (gr_mode_matches(new_state, global_gr_mode))
			/* Peer was inheriting the global state and
			 * its new state still is the same, so a
			 * session reset is not needed.
			 */
			session_reset = false;
	} else if ((new_state == PEER_GLOBAL_INHERIT) &&
		   (old_state != PEER_GLOBAL_INHERIT)) {
		BGP_PEER_GR_GLOBAL_INHERIT_SET(peer);

		if (gr_mode_matches(old_state, global_gr_mode))
			/* Peer is inheriting the global state and
			 * its old state was also the same, so a
			 * session reset is not needed.
			 */
			session_reset = false;
	}

	/* Ensure we move to the new state and update flags */
	bgp_peer_move_to_gr_mode(peer, new_state);

	if (session_reset) {
		/*
		 * Reset gr_select_defer_evaluated if startup timer is running
		 * so that deferred path selection
		 * can be reevaluated once sessions come back up after
		 * BGP session reset
		 */
		if (event_is_scheduled(peer->bgp->t_startup))
			peer->bgp->gr_select_defer_evaluated = false;

		if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
			peer_set_last_reset(peer, PEER_DOWN_CAPABILITY_CHANGE);

			if (!peer_notify_config_change(peer->connection))
				bgp_session_reset(peer);
		} else {
			group = peer->group;
			for (ALL_LIST_ELEMENTS(group->peer, node, nnode, member)) {
				peer_set_last_reset(member, PEER_DOWN_CAPABILITY_CHANGE);
				bgp_peer_move_to_gr_mode(member, new_state);

				if (!peer_notify_config_change(member->connection))
					bgp_session_reset(member);
			}
		}
	}

	return BGP_GR_SUCCESS;
}

void bgp_peer_move_to_gr_mode(struct peer *peer, enum peer_mode new_state)

{
	enum global_mode global_gr_mode = bgp_global_gr_mode_get(peer->bgp);
	enum peer_mode old_state = bgp_peer_gr_mode_get(peer);

	switch (new_state) {
	case PEER_HELPER:
		BGP_PEER_GR_HELPER_ENABLE(peer);
		break;
	case PEER_GR:
		BGP_PEER_GR_ENABLE(peer);
		break;
	case PEER_DISABLE:
		BGP_PEER_GR_DISABLE(peer);
		break;
	case PEER_GLOBAL_INHERIT:
		BGP_PEER_GR_GLOBAL_INHERIT_SET(peer);
		bgp_peer_inherit_global_gr_mode(peer, global_gr_mode);
		break;
	case PEER_INVALID:
	default:
		flog_err(EC_LIB_DEVELOPMENT,
			 "[BGP_GR] Default switch mode ::: SOMETHING IS WRONG !!!");
		break;
	}
	bgp_peer_gr_flags_update(peer);
	peer->peer_gr_present_state = new_state;

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%pBP: Peer GR mode changed from %s to %s, GR flags 0x%x peer flags 0x%" PRIx64,
			   peer, print_peer_gr_mode(old_state),
			   print_peer_gr_mode(new_state),
			   peer->peer_gr_new_status_flag, peer->flags);
}

void bgp_peer_gr_flags_update(struct peer *peer)
{
	if (CHECK_FLAG(peer->peer_gr_new_status_flag,
		       PEER_GRACEFUL_RESTART_NEW_STATE_HELPER))
		SET_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART_HELPER);
	else
		UNSET_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART_HELPER);

	if (CHECK_FLAG(peer->peer_gr_new_status_flag,
		       PEER_GRACEFUL_RESTART_NEW_STATE_RESTART))
		SET_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART);
	else
		UNSET_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART);

	if (CHECK_FLAG(peer->peer_gr_new_status_flag,
		       PEER_GRACEFUL_RESTART_NEW_STATE_INHERIT))
		SET_FLAG(peer->flags,
			 PEER_FLAG_GRACEFUL_RESTART_GLOBAL_INHERIT);
	else
		UNSET_FLAG(peer->flags,
			   PEER_FLAG_GRACEFUL_RESTART_GLOBAL_INHERIT);

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%pBP: Peer flags updated to 0x%" PRIx64
			   ", GR flags 0x%x, GR mode %s",
			   peer, peer->flags, peer->peer_gr_new_status_flag,
			   print_peer_gr_mode(bgp_peer_gr_mode_get(peer)));

	/*
	 * If GR has been completely disabled for the peer and we were
	 * acting as the Helper for the peer (i.e., keeping stale routes
	 * and running the restart timer or stalepath timer), clear those
	 * states.
	 */
	if (!CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART) &&
	    !CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART_HELPER)) {
		UNSET_FLAG(peer->sflags, PEER_STATUS_NSF_MODE);

		if (CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT)) {
			if (bgp_debug_neighbor_events(peer))
				zlog_debug("%pBP: GR disabled, stopping NSF and clearing stale routes",
					   peer);
			peer_nsf_stop(peer);
		}
	}
}

void bgp_event_stop_with_notify(struct event *event)
{
	struct peer_connection *connection = EVENT_ARG(event);

	/*
	 * Drive the teardown through the FSM rather than stopping the peer
	 * inline.  bgp_notify_send() -> bgp_write_notify() queues a BGP_Stop
	 * (or TCP_fatal_error, if the stuck send queue rejects the write); the
	 * FSM then advances the state and re-arms the ConnectRetry timer like
	 * every other stop.  Calling bgp_stop() directly here (as
	 * bgp_stop_with_notify() does) runs event_cancel_event_ready(), which
	 * cancels that queued event, so the state is never advanced and the peer
	 * is left stuck in Established with fd == -1 -- a zombie session.
	 */
	bgp_notify_send(connection, BGP_NOTIFY_SEND_HOLD_ERR, 0);
}
