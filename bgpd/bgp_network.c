// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP network related functions
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#include <zebra.h>

#include "frrevent.h"
#include "sockunion.h"
#include "sockopt.h"
#include "memory.h"
#include "log.h"
#include "if.h"
#include "prefix.h"
#include "command.h"
#include "privs.h"
#include "linklist.h"
#include "network.h"
#include "queue.h"
#include "hash.h"
#include "filter.h"
#include "ns.h"
#include "lib_errors.h"
#include "nexthop.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_vty.h"

extern struct zebra_privs_t bgpd_privs;

static char *bgp_get_bound_name(struct peer_connection *connection, ifindex_t *ifindex);

void bgp_dump_listener_info(struct vty *vty)
{
	struct listnode *node;
	struct bgp_listener *listener;

	vty_out(vty, "Name             fd Address\n");
	vty_out(vty, "---------------------------\n");
	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener))
		vty_out(vty, "%-16s %d %pSU\n",
			listener->name ? listener->name : VRF_DEFAULT_NAME,
			listener->fd, &listener->su);
}

/*
 * Set MD5 key for the socket, for the given IPv4 peer address.
 * If the password is NULL or zero-length, the option will be disabled.
 */
static int bgp_md5_set_socket(int socket, union sockunion *su,
			      uint16_t prefixlen, const char *password)
{
	int ret = -1;
	int en = ENOSYS;
#if HAVE_DECL_TCP_MD5SIG
	union sockunion su2;
#endif /* HAVE_TCP_MD5SIG */

	assert(socket >= 0);

#if HAVE_DECL_TCP_MD5SIG
	/* Ensure there is no extraneous port information. */
	memcpy(&su2, su, sizeof(union sockunion));
	if (su2.sa.sa_family == AF_INET)
		su2.sin.sin_port = 0;
	else
		su2.sin6.sin6_port = 0;

	/* For addresses, use the non-extended signature functionality */
	if ((su2.sa.sa_family == AF_INET && prefixlen == IPV4_MAX_BITLEN)
	    || (su2.sa.sa_family == AF_INET6 && prefixlen == IPV6_MAX_BITLEN))
		ret = sockopt_tcp_signature(socket, &su2, password);
	else
		ret = sockopt_tcp_signature_ext(socket, &su2, prefixlen,
						password);
	en = errno;
#endif /* HAVE_TCP_MD5SIG */

	if (ret < 0) {
		switch (ret) {
		case -2:
			flog_warn(
				EC_BGP_NO_TCP_MD5,
				"Unable to set TCP MD5 option on socket for peer %pSU (sock=%d): This platform does not support MD5 auth for prefixes",
				su, socket);
			break;
		default:
			flog_warn(
				EC_BGP_NO_TCP_MD5,
				"Unable to set TCP MD5 option on socket for peer %pSU (sock=%d): %s",
				su, socket, safe_strerror(en));
		}
	}

	return ret;
}

/* Helper for bgp_connect */
static int bgp_md5_set_connect(int socket, union sockunion *su,
			       uint16_t prefixlen, const char *password)
{
	int ret = -1;

#if HAVE_DECL_TCP_MD5SIG
	frr_with_privs(&bgpd_privs) {
		ret = bgp_md5_set_socket(socket, su, prefixlen, password);
	}
#endif /* HAVE_TCP_MD5SIG */

	return ret;
}

static int bgp_md5_set_password(struct peer_connection *connection,
				const char *password)
{
	struct listnode *node;
	int ret = 0;
	struct bgp_listener *listener;
	struct peer *peer = connection->peer;

	/*
	 * Set or unset the password on the listen socket(s). Outbound
	 * connections are taken care of in bgp_connect() below.
	 */
	frr_with_privs(&bgpd_privs) {
		for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener))
			if (listener->su.sa.sa_family ==
			    connection->su.sa.sa_family) {
				uint16_t prefixlen =
					connection->su.sa.sa_family == AF_INET
						? IPV4_MAX_BITLEN
						: IPV6_MAX_BITLEN;

				/*
				 * if we have stored a BGP vrf instance in the
				 * listener it must match the bgp instance in
				 * the peer otherwise the peer bgp instance
				 * must be the default vrf or a view instance
				 */
				if (!listener->bgp) {
					if (peer->bgp->vrf_id != VRF_DEFAULT)
						continue;
				} else if (listener->bgp != peer->bgp)
					continue;

				ret = bgp_md5_set_socket(listener->fd,
							 &connection->su,
							 prefixlen, password);
				break;
			}
	}
	return ret;
}

int bgp_md5_set_prefix(struct bgp *bgp, struct prefix *p, const char *password)
{
	int ret = 0;
	union sockunion su;
	struct listnode *node;
	struct bgp_listener *listener;

	/* Set or unset the password on the listen socket(s). */
	frr_with_privs(&bgpd_privs) {
		for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener))
			/* Match listener socket for the incoming BGP instance if:
			 * 1. Address family matches (IPv4/IPv6)
			 * 2. AND either:
			 *    - incoming BGP instance is in default VRF
			 *      and listener has no BGP instance(default vrf)
			 *    - OR listener's BGP instance matches the
			 *      incoming BGP instance(non-default vrf)
			 * [Note: listener->bgp is always NULL for default VRF.
			 *        listener socket could be shared among multiple
			 *        BGP instances within the same VRF.]
			 */
			if (listener->su.sa.sa_family == p->family &&
			    ((bgp->vrf_id == VRF_DEFAULT && !listener->bgp) ||
			     (listener->bgp == bgp))) {
				prefix2sockunion(p, &su);
				ret = bgp_md5_set_socket(listener->fd, &su,
							 p->prefixlen,
							 password);
				break;
			}
	}

	return ret;
}

int bgp_md5_unset_prefix(struct bgp *bgp, struct prefix *p)
{
	return bgp_md5_set_prefix(bgp, p, NULL);
}

int bgp_md5_set(struct peer_connection *connection)
{
	/* Set the password from listen socket. */
	return bgp_md5_set_password(connection, connection->peer->password);
}

static void bgp_update_setsockopt_tcp_keepalive(struct bgp *bgp, int fd)
{
	if (!bgp)
		return;
	if (bgp->tcp_keepalive_idle != 0) {
		int ret;

		ret = setsockopt_tcp_keepalive(fd, bgp->tcp_keepalive_idle,
					       bgp->tcp_keepalive_intvl,
					       bgp->tcp_keepalive_probes);
		if (ret < 0)
			flog_err(EC_LIB_SOCKET,
				 "Can't set TCP keepalive on socket %d, idle %u intvl %u probes %u",
				 fd, bgp->tcp_keepalive_idle, bgp->tcp_keepalive_intvl,
				 bgp->tcp_keepalive_probes);
	}
}

int bgp_md5_unset(struct peer_connection *connection)
{
	/* Unset the password from listen socket. */
	return bgp_md5_set_password(connection, NULL);
}

int bgp_set_socket_ttl(struct peer *peer, int family, int sock)
{
	int ret = 0;

	if (!peer->gtsm_hops) {
		ret = sockopt_ttl(family, sock, peer->ttl);
		if (ret) {
			flog_err(
				EC_LIB_SOCKET,
				"%s: Can't set TxTTL on peer (rtrid %pI4) socket, err = %d",
				__func__, &peer->remote_id, errno);
			return ret;
		}
	} else {
		/* On Linux, setting minttl without setting ttl seems to mess
		   with the
		   outgoing ttl. Therefore setting both.
		*/
		ret = sockopt_ttl(family, sock, MAXTTL);
		if (ret) {
			flog_err(
				EC_LIB_SOCKET,
				"%s: Can't set TxTTL on peer (rtrid %pI4) socket, err = %d",
				__func__, &peer->remote_id, errno);
			return ret;
		}
		ret = sockopt_minttl(family, sock, MAXTTL + 1 - peer->gtsm_hops);
		if (ret) {
			flog_err(
				EC_LIB_SOCKET,
				"%s: Can't set MinTTL on peer (rtrid %pI4) socket, err = %d",
				__func__, &peer->remote_id, errno);
			return ret;
		}
	}

	return ret;
}

/*
 * Set the TTL options of peer on sock, a connection just accepted from it.
 *
 * The minimum TTL set for ttl-security only applies to what the kernel receives
 * from then on. What it received before the connection was accepted has to be
 * checked here, or a peer that is too far away gets its OPEN processed.
 */
static int bgp_accept_ttl(struct peer *peer, int family, int sock)
{
	int minttl = MAXTTL + 1 - peer->gtsm_hops;
	int syn_ttl;

	if (bgp_set_socket_ttl(peer, family, sock) < 0) {
		flog_err(EC_BGP_TTL_SECURITY_FAIL,
			 "%s: Unable to set min/max TTL on peer %s%s, error received: %s(%d)",
			 __func__, peer->host,
			 CHECK_FLAG(peer->flags, PEER_FLAG_DYNAMIC_NEIGHBOR) ? " (dynamic)" : "",
			 safe_strerror(errno), errno);
		frrtrace(3, frr_bgp, bgp_err_str, peer->host, peer->flags, 1);
		peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
		return -1;
	}

	if (!peer->gtsm_hops)
		return 0;

	syn_ttl = sockopt_tcp_saved_syn_ttl(sock);
	if (syn_ttl >= minttl)
		return 0;

	if (syn_ttl < 0) {
		/* The platform can't tell */
		if (errno == EOPNOTSUPP)
			return 0;

#ifdef TCP_SAVED_SYN
		/*
		 * No SYN is saved for a connection set up with a SYN cookie.
		 * That is fine as long as there is nothing to read that was
		 * received before the minimum TTL was set. (ENODATA, like
		 * TCP_SAVED_SYN, is Linux only.)
		 */
		{
			char byte;

			if (errno == ENODATA &&
			    recv(sock, &byte, 1, MSG_PEEK | MSG_DONTWAIT) < 0 &&
			    ERRNO_IO_RETRY(errno))
				return 0;
		}
#endif /* TCP_SAVED_SYN */
	}

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("[Event] Incoming BGP connection rejected from %s due to ttl-security, SYN TTL %d (-1: unknown), minimum %d",
			   peer->host, syn_ttl, minttl);
	return -1;
}

/*
 * Obtain the BGP instance that the incoming connection should be processed
 * against. This is important because more than one VRF could be using the
 * same IP address space. The instance is got by obtaining the device to
 * which the incoming connection is bound to. This could either be a VRF
 * or it could be an interface, which in turn determines the VRF.
 */
static int bgp_get_instance_for_inc_conn(int sock, struct bgp **bgp_inst)
{
#ifndef SO_BINDTODEVICE
	/* only Linux has SO_BINDTODEVICE, but we're in Linux-specific code here
	 * anyway since the assumption is that the interface name returned by
	 * getsockopt() is useful in identifying the VRF, particularly with
	 * Linux's
	 * VRF l3master device.  The whole mechanism is specific to Linux, so...
	 * when other platforms add VRF support, this will need handling here as
	 * well.  (or, some restructuring) */
	*bgp_inst = bgp_get_default();
	return !*bgp_inst;

#else
	char name[VRF_NAMSIZ + 1];
	socklen_t name_len = VRF_NAMSIZ;
	struct bgp *bgp;
	int rc;
	struct listnode *node, *nnode;

	*bgp_inst = NULL;
	name[0] = '\0';
	rc = getsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, name, &name_len);
	if (rc != 0) {
#if defined(HAVE_CUMULUS)
		flog_err(EC_LIB_SOCKET,
			 "[Error] BGP SO_BINDTODEVICE get failed (%s), sock %d",
			 safe_strerror(errno), sock);
		return -1;
#endif
	}

	if (!strlen(name)) {
		*bgp_inst = bgp_get_default();
		return 0; /* default instance. */
	}

	/* First try match to instance; if that fails, check for interfaces. */
	bgp = bgp_lookup_by_name(name);
	if (bgp) {
		if (!bgp->vrf_id) // unexpected
			return -1;
		*bgp_inst = bgp;
		return 0;
	}

	/* TODO - This will be optimized once interfaces move into the NS */
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		struct interface *ifp;

		if (bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
			continue;

		ifp = if_lookup_by_name(name, bgp->vrf_id);
		if (ifp) {
			*bgp_inst = bgp;
			return 0;
		}
	}

	/* We didn't match to either an instance or an interface. */
	return -1;
#endif
}

int bgp_tcp_mss_set(struct peer *peer)
{
	struct listnode *node;
	int ret = 0;
	struct bgp_listener *listener;
	uint32_t min_mss = 0;
	struct peer *p;

	for (ALL_LIST_ELEMENTS_RO(peer->bgp->peer, node, p)) {
		if (!CHECK_FLAG(p->flags, PEER_FLAG_TCP_MSS))
			continue;

		if (!p->tcp_mss)
			continue;

		if (!min_mss)
			min_mss = p->tcp_mss;

		min_mss = MIN(min_mss, p->tcp_mss);
	}

	frr_with_privs(&bgpd_privs) {
		for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener)) {
			if (listener->su.sa.sa_family !=
			    peer->connection->su.sa.sa_family)
				continue;

			if (!listener->bgp) {
				if (peer->bgp->vrf_id != VRF_DEFAULT)
					continue;
			} else if (listener->bgp != peer->bgp)
				continue;

			/* Set TCP MSS per listener only if there is at least
			 * one peer that is in passive mode. Otherwise, TCP MSS
			 * is set per socket via bgp_connect().
			 */
			if (CHECK_FLAG(peer->flags, PEER_FLAG_PASSIVE))
				sockopt_tcp_mss_set(listener->fd, min_mss);

			break;
		}
	}

	return ret;
}

static void bgp_socket_set_buffer_size(const int fd)
{
	if (getsockopt_so_sendbuf(fd) < (int)bm->socket_buffer)
		setsockopt_so_sendbuf(fd, bm->socket_buffer);
	if (getsockopt_so_recvbuf(fd) < (int)bm->socket_buffer)
		setsockopt_so_recvbuf(fd, bm->socket_buffer);
}

static const char *bgp_peer_active2str(enum bgp_peer_active active)
{
	switch (active) {
	case BGP_PEER_ACTIVE:
		return "active";
	case BGP_PEER_CONNECTION_UNSPECIFIED:
		return "unspecified connection";
	case BGP_PEER_BFD_DOWN:
		return "BFD down";
	case BGP_PEER_BFD_ADMIN_DOWN:
		return "BFD administrative shutdown";
	case BGP_PEER_AF_UNCONFIGURED:
		return "no AF activated";
	}

	assert(!"We should never get here this is a dev escape");
	return "ERROR";
}

/*
 * A dynamic neighbor is deleted when its session goes down, unless graceful
 * restart keeps it, and its routes as stale, while the neighbor restarts
 * (PEER_STATUS_NSF_WAIT, see bgp_stop()). Kept like that, it does not connect
 * (see bgp_start()), so it has no socket: a connection from it is the
 * neighbor coming back. Any other dynamic neighbor that is still found has a
 * connection in progress or is still going away.
 */
static bool bgp_dynamic_peer_gr_waiting(const struct peer *peer)
{
	const struct peer_connection *connection = peer->connection;

	return CHECK_FLAG(peer->flags, PEER_FLAG_DYNAMIC_NEIGHBOR) &&
	       CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT) && !peer->doppelganger &&
	       connection->fd < 0 &&
	       (connection->status == Idle || connection->status == Connect ||
		connection->status == Active);
}

/*
 * Run an accepted connection on a dynamic neighbor's own connection: one just
 * created for it, or one kept by graceful restart. Dynamic neighbors do not go
 * through the doppelganger and peer_xfer_config(). The caller has checked the
 * connection with bgp_accept_ttl(), which works only once per connection.
 */
static void bgp_accept_dynamic_peer(struct peer *dynamic_peer, int bgp_sock,
				    const union sockunion *su)
{
	struct peer_connection *incoming = dynamic_peer->connection;
	ifindex_t ifindex = IFINDEX_INTERNAL;
	const char *bound_name;

	atomic_store_explicit(&incoming->last_sendq_ok, monotime(NULL), memory_order_relaxed);

	/* Let the dynamic neighbor proceed on this socket */
	incoming->fd = bgp_sock;
	incoming->dir = CONNECTION_INCOMING;

	/* A kept neighbor still has the addresses of its last session */
	if (incoming->su_local)
		sockunion_free(incoming->su_local);
	incoming->su_local = sockunion_getsockname(incoming->fd);
	if (incoming->su_remote)
		sockunion_free(incoming->su_remote);
	incoming->su_remote = sockunion_dup(su);

	/* Set the user configured MSS to TCP socket */
	if (CHECK_FLAG(dynamic_peer->flags, PEER_FLAG_TCP_MSS))
		sockopt_tcp_mss_set(bgp_sock, dynamic_peer->tcp_mss);

	frr_with_privs (&bgpd_privs) {
		bound_name = bgp_get_bound_name(incoming, &ifindex);
		if (vrf_bind(dynamic_peer->bgp->vrf_id, bgp_sock, bound_name) == 0)
			incoming->socket_binding_ifindex = ifindex;
	}
	bgp_peer_connection_reg_with_nht(incoming);
	bgp_fsm_change_status(incoming, Active);
	event_cancel(&incoming->t_start);
	event_cancel(&incoming->t_connect);

	/* Rejecting would delete the peer (because it's dynamic) and
	 * deregister BFD, hold instead.
	 */
	if (!bgp_bfd_strict_hold_start(dynamic_peer) && peer_active(incoming) == BGP_PEER_ACTIVE) {
		if (CHECK_FLAG(dynamic_peer->flags, PEER_FLAG_TIMER_DELAYOPEN))
			BGP_EVENT_ADD(incoming, TCP_connection_open_w_delay);
		else
			BGP_EVENT_ADD(incoming, TCP_connection_open);
	}
}

void bgp_accept_staged_close(struct peer_connection *connection)
{
	if (connection->staged_fd < 0)
		return;

	close(connection->staged_fd);
	connection->staged_fd = -1;
}

/* The clearing completed: the neighbor kept by graceful restart takes the staged connection */
void bgp_accept_staged(struct event *event)
{
	struct peer_connection *connection = EVENT_ARG(event);
	struct peer *peer = connection->peer;
	int bgp_sock = connection->staged_fd;

	if (bgp_sock < 0)
		return;

	if (!bgp_dynamic_peer_gr_waiting(peer) || BGP_PEER_START_SUPPRESSED(peer) ||
	    peer_active(connection) != BGP_PEER_ACTIVE) {
		bgp_accept_staged_close(connection);
		return;
	}

	/* bgp_accept() staged the connection before its router-id and RPKI checks */
	if (peer->bgp->router_id.s_addr == INADDR_ANY) {
		zlog_warn("[Event] Staged BGP connection rejected from %s due missing BGP identifier, set it with `bgp router-id`",
			  peer->host);
		peer_set_last_reset(peer, PEER_DOWN_ROUTER_ID_ZERO);
		bgp_accept_staged_close(connection);
		return;
	}

	if (peergroup_flag_check(peer, PEER_FLAG_RPKI_STRICT) &&
	    !bgp_rpki_cache_connected(peer->bgp)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] Staged BGP connection rejected from %s due to RPKI cache not connected (strict mode)",
				   peer->host);
		peer_set_last_reset(peer, PEER_DOWN_RPKI_DOWN);
		bgp_accept_staged_close(connection);
		return;
	}

	/* The SYN was checked with the ttl-security of then, and can't be read again */
	if (peer->gtsm_hops != connection->staged_gtsm_hops) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] Staged BGP connection rejected from %s, ttl-security has changed",
				   peer->host);
		bgp_accept_staged_close(connection);
		return;
	}

	/* ebgp-multihop may have changed too */
	if (bgp_set_socket_ttl(peer, sockunion_family(&connection->staged_su), bgp_sock) < 0) {
		peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
		bgp_accept_staged_close(connection);
		return;
	}

	connection->staged_fd = -1;
	if (bgp_debug_neighbor_events(peer))
		zlog_debug("[Event] %s (dynamic neighbor) is back while graceful restart keeps it, taking its staged connection",
			   peer->host);
	event_cancel_event_ready(bm->master, connection);
	bgp_accept_dynamic_peer(peer, bgp_sock, &connection->staged_su);
}

/* Accept bgp connection. */
static void bgp_accept(struct event *event)
{
	int bgp_sock;
	int accept_sock;
	union sockunion su;
	struct bgp_listener *listener = EVENT_ARG(event);
	struct peer *doppelganger, *peer;
	struct peer_connection *connection, *incoming;
	char buf[SU_ADDRSTRLEN];
	struct bgp *bgp = NULL;
	enum bgp_peer_active active;
	ifindex_t ifindex = IFINDEX_INTERNAL;
	const char *bound_name;
	uint32_t nbr_conn_idx = 0;
	bool nbr_conn_retarget = false;
	bool dynamic_gr_waiting = false;

	sockunion_init(&su);

	bgp = bgp_lookup_by_name(listener->name);

	/* Register accept event. */
	accept_sock = EVENT_FD(event);
	if (accept_sock < 0) {
		flog_err_sys(EC_LIB_SOCKET,
			     "[Error] BGP accept socket fd is negative: %d",
			     accept_sock);
		return;
	}

	event_add_read(bm->master, bgp_accept, listener, accept_sock,
		       &listener->event);

	/* Accept client connection. */
	bgp_sock = sockunion_accept(accept_sock, &su);
	int save_errno = errno;
	if (bgp_sock < 0) {
		if (save_errno == EINVAL) {
			struct vrf *vrf =
				bgp ? vrf_lookup_by_id(bgp->vrf_id) : NULL;

			/*
			 * It appears that sometimes, when VRFs are deleted on
			 * the system, it takes a little while for us to get
			 * notified about that. In the meantime we endlessly
			 * loop on accept(), because the socket, having been
			 * bound to a now-deleted VRF device, is in some weird
			 * state which causes accept() to fail.
			 *
			 * To avoid this, if we see accept() fail with EINVAL,
			 * we cancel ourselves and trust that when the VRF
			 * deletion notification comes in the event handler for
			 * that will take care of cleaning us up.
			 */
			flog_err_sys(
				EC_LIB_SOCKET,
				"[Error] accept() failed with error \"%s\" on BGP listener socket %d for BGP instance in VRF \"%s\"; refreshing socket",
				safe_strerror(save_errno), accept_sock,
				VRF_LOGNAME(vrf));
			event_cancel(&listener->event);
		} else {
			flog_err_sys(
				EC_LIB_SOCKET,
				"[Error] BGP socket accept failed (%s); retrying",
				safe_strerror(save_errno));
		}
		return;
	}
	set_nonblocking(bgp_sock);

	/* Obtain BGP instance this connection is meant for.
	 * - if it is a VRF netns sock, then BGP is in listener structure
	 * - otherwise, the bgp instance need to be demultiplexed
	 */
	if (listener->bgp)
		bgp = listener->bgp;
	else if (bgp_get_instance_for_inc_conn(bgp_sock, &bgp)) {
		if (bgp_debug_neighbor_events(NULL))
			zlog_debug(
				"[Event] Could not get instance for incoming conn from %s",
				inet_sutop(&su, buf));
		close(bgp_sock);
		return;
	}

	bgp_socket_set_buffer_size(bgp_sock);

	/* Set TCP keepalive when TCP keepalive is enabled */
	bgp_update_setsockopt_tcp_keepalive(bgp, bgp_sock);

	/* Check remote IP address */
	peer = peer_lookup(bgp, &su);

	if (!peer) {
		struct peer *dynamic_peer = peer_lookup_dynamic_neighbor(bgp, &su);

		if (dynamic_peer) {
			if (peergroup_flag_check(dynamic_peer, PEER_FLAG_RPKI_STRICT) &&
			    !bgp_rpki_cache_connected(dynamic_peer->bgp)) {
				if (bgp_debug_neighbor_events(dynamic_peer))
					zlog_debug("[Event] Incoming BGP connection rejected from %s due to RPKI cache not connected (strict mode)",
						   dynamic_peer->host);
				peer_delete(dynamic_peer);
				close(bgp_sock);
				return;
			}

			if (bgp_accept_ttl(dynamic_peer, sockunion_family(&su), bgp_sock) < 0) {
				close(bgp_sock);
				peer_delete(dynamic_peer);
				return;
			}

			bgp_accept_dynamic_peer(dynamic_peer, bgp_sock, &su);
			return;
		}
	} else {
		/*
		 * A dynamic neighbor found here is refused unless graceful
		 * restart keeps it for the neighbor to come back: it then takes
		 * the connection itself, further down, or once its last session
		 * is cleared (see bgp_accept_staged()).
		 */
		dynamic_gr_waiting = bgp_dynamic_peer_gr_waiting(peer);
		if (CHECK_FLAG(peer->flags, PEER_FLAG_DYNAMIC_NEIGHBOR) && !dynamic_gr_waiting) {
			zlog_debug("Received an open connection for a peering %s that we have not fully closed down yet",
				   peer->host);

			/* Before it can close the session or replace a staged connection */
			if (bgp_accept_ttl(peer, sockunion_family(&su), bgp_sock) < 0) {
				close(bgp_sock);
				return;
			}

			/*
			 * RFC 4724 4.2: a new connection on an established
			 * graceful restart session means the neighbor restarted.
			 * Close the session and keep the neighbor for it, as
			 * further down for a configured neighbor, with this
			 * connection. This can delete the peer.
			 */
			peer_lock(peer);
			if (peer_established(peer->connection) &&
			    CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_MODE)) {
				peer_set_last_reset(peer, PEER_DOWN_NSF_CLOSE_SESSION);
				if ((CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART) ||
				     CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART_HELPER)) &&
				    !peer->notify.hard_reset)
					SET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT);
				bgp_event_update(peer->connection, TCP_connection_closed);
			}

			/* Only the newest connection is staged */
			if (peer->connection->status == Clearing &&
			    CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT)) {
				bgp_accept_staged_close(peer->connection);
				peer->connection->staged_fd = bgp_sock;
				peer->connection->staged_su = su;
				peer->connection->staged_gtsm_hops = peer->gtsm_hops;
			} else {
				close(bgp_sock);
			}
			peer_unlock(peer);
			return;
		}
	}

	if (!peer) {
		peer = peer_lookup_nbr_conn_multi(bgp, &su, &nbr_conn_idx);
		nbr_conn_retarget = !!peer;
	}

	if (!peer) {
		if (bgp_debug_neighbor_events(NULL)) {
			zlog_debug(
				"[Event] %s connection rejected(%s:%u:%s) - not configured and not valid for dynamic",
				inet_sutop(&su, buf), bgp->name_pretty, bgp->as,
				VRF_LOGNAME(vrf_lookup_by_id(bgp->vrf_id)));
		}
		close(bgp_sock);
		return;
	}

	/* bgp pointer may be null, but since we have a peer data structure we know we have it */
	bgp = peer->bgp;
	connection = peer->connection;
	if (CHECK_FLAG(peer->flags, PEER_FLAG_SHUTDOWN) ||
	    CHECK_FLAG(peer->bgp->flags, BGP_FLAG_SHUTDOWN)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug(
				"[Event] connection from %s rejected(%s:%u:%s) due to admin shutdown",
				inet_sutop(&su, buf), bgp->name_pretty, bgp->as,
				VRF_LOGNAME(vrf_lookup_by_id(bgp->vrf_id)));
		close(bgp_sock);
		return;
	}

	/*
	 * Do not accept incoming connections in Clearing state. This can result
	 * in incorrect state transitions - e.g., the connection goes back to
	 * Established and then the Clearing_Completed event is generated. Also,
	 * block incoming connection in Deleted state.
	 */
	if (connection->status == Clearing || connection->status == Deleted) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] Closing incoming conn for %s (%p) state %d", peer->host,
				   peer, connection->status);
		close(bgp_sock);
		return;
	}

	/* Check that at least one AF is activated for the peer. */
	active = peer_active(connection);
	if (active != BGP_PEER_ACTIVE) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s - incoming conn rejected - %s", peer->host,
				   bgp_peer_active2str(active));
		close(bgp_sock);
		return;
	}

	/* Do not try to reconnect if the peer reached maximum
	 * prefixes, restart timer is still running or the peer
	 * is shutdown, or BGP identifier is not set (0.0.0.0).
	 */
	if (BGP_PEER_START_SUPPRESSED(peer)) {
		if (bgp_debug_neighbor_events(peer)) {
			if (peer->shut_during_cfg)
				zlog_debug("[Event] Incoming BGP connection rejected from %s due to configuration being currently read in",
					   peer->host);
			else
				zlog_debug("[Event] Incoming BGP connection rejected from %s due to maximum-prefix or shutdown",
					   peer->host);
		}
		close(bgp_sock);
		return;
	}

	if (peer->bgp->router_id.s_addr == INADDR_ANY) {
		zlog_warn("[Event] Incoming BGP connection rejected from %s due missing BGP identifier, set it with `bgp router-id`",
			  peer->host);
		peer_set_last_reset(peer, PEER_DOWN_ROUTER_ID_ZERO);
		close(bgp_sock);
		return;
	}

	if (peergroup_flag_check(peer, PEER_FLAG_RPKI_STRICT) &&
	    !bgp_rpki_cache_connected(peer->bgp)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] Incoming BGP connection rejected from %s due to RPKI cache not connected (strict mode)",
				   peer->host);
		peer_set_last_reset(peer, PEER_DOWN_RPKI_DOWN);
		close(bgp_sock);
		return;
	}

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("[Event] connection from %s fd %d, active peer status %d fd %d",
			   inet_sutop(&su, buf), bgp_sock, connection->status, connection->fd);

	/* Before the connection can replace another one of the peer */
	if (bgp_accept_ttl(peer, sockunion_family(&su), bgp_sock) < 0) {
		close(bgp_sock);
		return;
	}

	/* Multi-access: the peer now targets the neighbor that connected */
	if (nbr_conn_retarget)
		peer_nbr_conn_retarget(peer, nbr_conn_idx);

	/* The restarting neighbor is back: the kept dynamic neighbor takes it */
	if (dynamic_gr_waiting) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] %s (dynamic neighbor) is back while graceful restart keeps it, taking its connection",
				   peer->host);
		/*
		 * The kept neighbor can still have events queued, such as a
		 * start posted by NHT or BFD: they must not run on the
		 * accepted socket. It also replaces a staged connection.
		 */
		event_cancel_event_ready(bm->master, connection);
		bgp_accept_staged_close(connection);
		bgp_accept_dynamic_peer(peer, bgp_sock, &su);
		return;
	}

	if (peer->doppelganger) {
		/* We have an existing connection. Kill the existing one and run
		   with this one.
		*/
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("[Event] New active connection from peer %s, Killing previous active connection",
				   peer->host);
		peer_delete(peer->doppelganger);
	}

	doppelganger = peer_create(&su, peer->conf_if, bgp, peer->local_as, peer->as,
				   peer->as_type, NULL, false, NULL, CONNECTION_INCOMING);

	incoming = doppelganger->connection;

	peer_xfer_config(doppelganger, peer);
	bgp_peer_gr_flags_update(doppelganger);

	BGP_GR_ROUTER_DETECT_AND_SEND_CAPABILITY_TO_ZEBRA(bgp, bgp->peer);

	if (bgp_peer_gr_mode_get(doppelganger) == PEER_DISABLE) {
		UNSET_FLAG(doppelganger->sflags, PEER_STATUS_NSF_MODE);

		if (CHECK_FLAG(doppelganger->sflags, PEER_STATUS_NSF_WAIT)) {
			peer_nsf_stop(doppelganger);
		}
	}

	doppelganger->doppelganger = peer;
	peer->doppelganger = doppelganger;

	incoming->fd = bgp_sock;
	incoming->su_local = sockunion_getsockname(incoming->fd);
	incoming->su_remote = sockunion_dup(&su);
	atomic_store_explicit(&incoming->last_sendq_ok, monotime(NULL), memory_order_relaxed);

	frr_with_privs(&bgpd_privs) {
		bound_name = bgp_get_bound_name(incoming, &ifindex);
		if (vrf_bind(bgp->vrf_id, bgp_sock, bound_name) == 0)
			incoming->socket_binding_ifindex = ifindex;
	}
	bgp_peer_connection_reg_with_nht(incoming);
	bgp_fsm_change_status(incoming, Active);
	event_cancel(&incoming->t_start); /* created in peer_create() */

	/* Make dummy peer until read Open packet. */
	if (peer_established(connection) && CHECK_FLAG(peer->sflags, PEER_STATUS_NSF_MODE)) {
		/* If we have an existing established connection with graceful
		 * restart
		 * capability announced with one or more address families, then
		 * drop
		 * existing established connection and move state to connect.
		 */
		peer_set_last_reset(peer, PEER_DOWN_NSF_CLOSE_SESSION);

		if ((CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART) ||
		     CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART_HELPER))
		    && !peer->notify.hard_reset)
			SET_FLAG(peer->sflags, PEER_STATUS_NSF_WAIT);

		bgp_event_update(connection, TCP_connection_closed);
	}

	if (peer_active(incoming) == BGP_PEER_ACTIVE) {
		if (CHECK_FLAG(doppelganger->flags, PEER_FLAG_TIMER_DELAYOPEN))
			BGP_EVENT_ADD(incoming, TCP_connection_open_w_delay);
		else
			BGP_EVENT_ADD(incoming, TCP_connection_open);
	}

	/*
	 * If we are doing nht for a peer that is v6 LL based
	 * massage the event system to make things happy
	 */
	bgp_nht_interface_events(doppelganger);
}

/*
 * BGP socket bind. Returns the name of the device the socket is to be bound to
 * (NULL if none) and, when that device is known, its index in *ifindex. The
 * caller initializes *ifindex to IFINDEX_INTERNAL.
 */
static char *bgp_get_bound_name(struct peer_connection *connection, ifindex_t *ifindex)
{
	struct peer *peer = connection->peer;
	struct vrf *vrf = vrf_lookup_by_id(peer->bgp->vrf_id);
	struct interface *ifp;
	struct connected *c;
	char *name = NULL;

	if (connection->su.sa.sa_family != AF_INET &&
	    connection->su.sa.sa_family != AF_INET6)
		return NULL; // unexpected

	/* For IPv6 peering, interface (unnumbered or link-local with interface)
	 * takes precedence over VRF. For IPv4 peering, explicit interface or
	 * VRF are the situations to bind.
	 */
	if (connection->su.sa.sa_family == AF_INET6 && peer->conf_if)
		name = peer->conf_if;
	else if (peer->ifname)
		name = peer->ifname;

	/*
	 * If a v6 neighbors address is covered by an interfaces connected prefix,
	 * then let's use that interfaces name as the bind point.  This will prevent
	 * 'fun' situations with DAD not fully saying an address is usable and causing
	 * some random source address to be chosen.
	 * Skip link-local neighbors: they match every interface.
	 */
	if (!name && connection->su.sa.sa_family == AF_INET6 &&
	    !IN6_IS_ADDR_LINKLOCAL(&connection->su.sin6.sin6_addr)) {
		c = if_lookup_address(&connection->su.sin6.sin6_addr, connection->su.sa.sa_family,
				      peer->bgp->vrf_id);
		if (c)
			name = c->ifp->name;
	}

	/*
	 * The netns backend has no VRF
	 * device (the VRF is a namespace and the socket is already created inside
	 * it), and neither do the default VRF and views, so there is nothing to
	 * bind to in those cases.
	 */
	if (!name && peer->bgp->inst_type != BGP_INSTANCE_TYPE_VIEW &&
	    peer->bgp->vrf_id != VRF_DEFAULT && !vrf_is_backend_netns())
		name = peer->bgp->name;

	if (!name || !vrf)
		return name;

	ifp = if_lookup_by_name(name, vrf->vrf_id);
	/* A VRF master device can belong to the default VRF. */
	if (!ifp && !vrf_is_backend_netns())
		ifp = if_lookup_by_name(name, VRF_DEFAULT);
#ifdef SO_BINDTODEVICE
	/*
	 * SO_BINDTODEVICE is what ties the socket to the device. Where it is
	 * unavailable the socket stays unbound, so there is no bound ifindex
	 * to record.
	 */
	if (ifp)
		*ifindex = ifp->ifindex;
#endif

	return name;
}

int bgp_update_address(struct interface *ifp, const union sockunion *dst,
			      union sockunion *addr)
{
	struct prefix *p, *sel, d;
	struct connected *connected;
	int common;

	if (!sockunion2hostprefix(dst, &d))
		return 1;

	sel = NULL;
	common = -1;

	frr_each (if_connected, ifp->connected, connected) {
		p = connected->address;
		if (p->family != d.family)
			continue;
		if (prefix_common_bits(p, &d) > common) {
			sel = p;
			common = prefix_common_bits(sel, &d);
		}
	}

	if (!sel)
		return 1;

	prefix2sockunion(sel, addr);
	return 0;
}

/* Update source selection.  */
static int bgp_update_source(struct peer_connection *connection)
{
	struct interface *ifp;
	union sockunion addr;
	int ret = 0;
	struct peer *peer = connection->peer;

	sockunion_init(&addr);

	/* Source is specified with interface name.  */
	if (peer->update_if) {
		ifp = if_lookup_by_name(peer->update_if, peer->bgp->vrf_id);
		if (!ifp)
			return -1;

		if (bgp_update_address(ifp, &connection->su, &addr))
			return -1;

		ret = sockunion_bind(connection->fd, &addr, 0, &addr);
	}

	/* Source is specified with IP address.  */
	if (peer->update_source)
		ret = sockunion_bind(connection->fd, peer->update_source, 0,
				     peer->update_source);

	return ret;
}

/* BGP try to connect to the peer.  */
enum connect_result bgp_connect(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	ifindex_t ifindex = IFINDEX_INTERNAL;
	const char *bound_name;

	assert(!CHECK_FLAG(connection->thread_flags, PEER_THREAD_WRITES_ON));
	assert(!CHECK_FLAG(connection->thread_flags, PEER_THREAD_READS_ON));

	atomic_store_explicit(&connection->last_sendq_ok, monotime(NULL), memory_order_relaxed);

	if (peer->bgp->router_id.s_addr == INADDR_ANY) {
		peer_set_last_reset(peer, PEER_DOWN_ROUTER_ID_ZERO);
		zlog_warn("%s: BGP identifier is missing for peer %s, set it with `bgp router-id`",
			  __func__, peer->host);
		return connect_error;
	}

	if (peer->conf_if && BGP_CONNECTION_SU_UNSPEC(connection)) {
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("Peer address not learnt: Returning from connect");
		return connect_error;
	}
	frr_with_privs(&bgpd_privs) {
		bound_name = bgp_get_bound_name(connection, &ifindex);

		/* Make socket for the peer. */
		connection->fd = vrf_sockunion_socket(&connection->su, peer->bgp->vrf_id,
						      bound_name);
		connection->dir = CONNECTION_OUTGOING;
		/* A valid fd means the bind, if any, succeeded. */
		if (connection->fd >= 0)
			connection->socket_binding_ifindex = ifindex;
	}
	if (connection->fd < 0) {
		peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s: Failure to create socket for connection to %s, error received: %s(%d)",
				   __func__, peer->host, safe_strerror(errno),
				   errno);
		frrtrace(3, frr_bgp, bgp_err_str, peer->host, peer->flags, 2);
		return connect_error;
	}

	set_nonblocking(connection->fd);

	/* Set the user configured MSS to TCP socket */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_TCP_MSS))
		sockopt_tcp_mss_set(connection->fd, peer->tcp_mss);

	/* Neighbor's bind() as a source address when ip transparent is used */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_IP_TRANSPARENT) &&
	    CHECK_FLAG(peer->flags, PEER_FLAG_UPDATE_SOURCE)) {
		frr_with_privs (&bgpd_privs) {
			sockopt_ip_transparent(connection->fd);
		}
	}

	bgp_socket_set_buffer_size(connection->fd);

	/* Set TCP keepalive when TCP keepalive is enabled */
	bgp_update_setsockopt_tcp_keepalive(peer->bgp, connection->fd);

	if (bgp_set_socket_ttl(peer, sockunion_family(&connection->su), connection->fd) < 0) {
		peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
		if (bgp_debug_neighbor_events(peer))
			zlog_debug("%s: Failure to set socket ttl for connection to %s, error received: %s(%d)",
				   __func__, peer->host, safe_strerror(errno),
				   errno);

		return connect_error;
	}

	sockopt_reuseaddr(connection->fd);
	sockopt_reuseport(connection->fd);

#ifdef IPTOS_PREC_INTERNETCONTROL
	frr_with_privs(&bgpd_privs) {
		if (sockunion_family(&connection->su) == AF_INET)
			setsockopt_ipv4_tos(connection->fd, bm->ip_tos);
		else if (sockunion_family(&connection->su) == AF_INET6)
			setsockopt_ipv6_tclass(connection->fd, bm->ip_tos);
	}
#endif

	if (peer->password) {
		uint16_t prefixlen = peer->connection->su.sa.sa_family == AF_INET
					     ? IPV4_MAX_BITLEN
					     : IPV6_MAX_BITLEN;

		if (!BGP_CONNECTION_SU_UNSPEC(connection))
			bgp_md5_set(connection);

		/* Don't connect unauthenticated if the configured TCP MD5 key
		 * could not be installed on the socket.
		 */
		if (bgp_md5_set_connect(connection->fd, &connection->su, prefixlen,
					peer->password) < 0) {
			peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
			return connect_error;
		}
	}

	/* Update source bind. */
	if (bgp_update_source(connection) < 0) {
		peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
		return connect_error;
	}

	/* If the peer is passive mode, force to move to Active mode. */
	if (CHECK_FLAG(peer->flags, PEER_FLAG_PASSIVE)) {
		BGP_EVENT_ADD(connection, TCP_connection_open_failed);
		return connect_error;
	}

	if (bgp_debug_neighbor_events(peer))
		zlog_debug("%s [Event] Connect start to %s fd %d", peer->host,
			   peer->host, connection->fd);

	/* Connect to the remote peer. */
	enum connect_result res;

	res = sockunion_connect(connection->fd, &connection->su, htons(peer->port));

	if (connection->su_remote)
		sockunion_free(connection->su_remote);

	connection->su_remote = sockunion_dup(&connection->su);
	switch (connection->su.sa.sa_family) {
	case AF_INET:
		connection->su_remote->sin.sin_port = htons(peer->port);
		break;
	case AF_INET6:
		connection->su_remote->sin6.sin6_port = htons(peer->port);
		break;
	}

	if (connection->su_local)
		sockunion_free(connection->su_local);
	connection->su_local = sockunion_getsockname(connection->fd);

	return res;
}

/* After TCP connection is established.  Get local address and port. */
int bgp_getsockname(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;

	if (!bgp_zebra_nexthop_set(connection->su_local, connection->su_remote, &peer->nexthop,
				   peer)) {
		/* no nexthop, but the admin has enforced the source address with an ip-transparent mode
		 * so let's honor the configuration.
		 */
		if (CHECK_FLAG(peer->flags, PEER_FLAG_IP_TRANSPARENT) &&
		    CHECK_FLAG(peer->flags, PEER_FLAG_UPDATE_SOURCE))
			return 0;
		flog_err(EC_BGP_NH_UPD,
			 "%s: nexthop_set failed, local: %pSUp remote: %pSUp update_if: %s resetting connection - intf %s",
			 peer->host, connection->su_local, connection->su_remote,
			 peer->update_if ? peer->update_if : "(None)",
			 peer->nexthop.ifp ? peer->nexthop.ifp->name : "(Unknown)");
		return -1;
	}
	return 0;
}

/*
 * Non-default VRF: apply TCP MD5 on the listen socket for one listen-range
 * prefix (see bgp_listener).
 *
 * Returns 0 on success or when MD5 is not configured for this range; on
 * failure returns bgp_md5_set_socket()'s value (negative, not always -1).
 */
static int bgp_listener_md5_listen_range(struct bgp_listener *listener, struct peer_group *group,
					 struct prefix *prefix, struct peer *peer)
{
	union sockunion su;
	int md5_ret;

	if (!peer || !peer->password)
		return 0;

	/* bgp_listener() is per-socket (AF_INET vs AF_INET6); skip wrong family */
	if (listener->su.sa.sa_family != prefix->family)
		return 0;

	prefix2sockunion(prefix, &su);
	md5_ret = bgp_md5_set_socket(listener->fd, &su, prefix->prefixlen, peer->password);
	if (md5_ret < 0) {
		int md5_errno = errno;

		flog_err(EC_BGP_NO_TCP_MD5,
			 "%s: TCP MD5 not applied on listen socket (fd %d) for peer-group %s listen range %pFX: %s",
			 listener->name ? listener->name : VRF_DEFAULT_NAME, listener->fd,
			 group->name ? group->name : "?", prefix, safe_strerror(md5_errno));
		return md5_ret;
	}
	return 0;
}

static int bgp_listener(int sock, struct sockaddr *sa, socklen_t salen,
			struct bgp *bgp)
{
	struct bgp_listener *listener;
	int ret, en;
	bool md5_ok = true;
	struct listnode *node, *nnode;
	struct peer_group *group;

	sockopt_reuseaddr(sock);
	sockopt_reuseport(sock);

	frr_with_privs(&bgpd_privs) {

#ifdef IPTOS_PREC_INTERNETCONTROL
		if (sa->sa_family == AF_INET)
			setsockopt_ipv4_tos(sock, bm->ip_tos);
		else if (sa->sa_family == AF_INET6)
			setsockopt_ipv6_tclass(sock, bm->ip_tos);
#endif

		sockopt_v6only(sa->sa_family, sock);

		ret = bind(sock, sa, salen);
		en = errno;
	}

	if (ret < 0) {
		flog_err_sys(EC_LIB_SOCKET, "bind: %s", safe_strerror(en));
		return ret;
	}

	/* For the ttl-security check in bgp_accept_ttl() */
	sockopt_tcp_save_syn(sock);

	ret = listen(sock, SOMAXCONN);
	if (ret < 0) {
		flog_err_sys(EC_LIB_SOCKET, "listen: %s", safe_strerror(errno));
		return ret;
	}

	listener = XCALLOC(MTYPE_BGP_LISTENER, sizeof(*listener));
	listener->fd = sock;
	listener->name = XSTRDUP(MTYPE_BGP_LISTENER, bgp->name);

	/* this socket is in a vrf record bgp back pointer */
	if (bgp->vrf_id != VRF_DEFAULT)
		listener->bgp = bgp;

	memcpy(&listener->su, sa, salen);

	/*
	 * Default VRF: listen-range MD5 is applied from bgp_md5_set_prefix()
	 * when the password / range is configured. Non-default VRF listeners
	 * have listener->bgp set and are skipped by that path, so apply MD5
	 * here when the socket is created, before registering the listener so
	 * a failure does not require cancelling the read event or removing the
	 * socket from the global list.
	 */
	if (bgp->vrf_id == VRF_DEFAULT) {
		event_add_read(bm->master, bgp_accept, listener, sock, &listener->event);
		listnode_add(bm->listen_sockets, listener);
		return 0;
	}

	frr_with_privs (&bgpd_privs) {
		for (ALL_LIST_ELEMENTS(bgp->group, node, nnode, group)) {
			struct listnode *ln;
			struct prefix *prefix;
			struct peer *peer = group->conf;

			for (ALL_LIST_ELEMENTS_RO(group->listen_range[AFI_IP], ln, prefix)) {
				if (bgp_listener_md5_listen_range(listener, group, prefix, peer) <
				    0) {
					md5_ok = false;
					break;
				}
			}
			if (!md5_ok)
				break;

			for (ALL_LIST_ELEMENTS_RO(group->listen_range[AFI_IP6], ln, prefix)) {
				if (bgp_listener_md5_listen_range(listener, group, prefix, peer) <
				    0) {
					md5_ok = false;
					break;
				}
			}
			if (!md5_ok)
				break;
		}
	}
	if (!md5_ok) {
		XFREE(MTYPE_BGP_LISTENER, listener->name);
		XFREE(MTYPE_BGP_LISTENER, listener);
		return -1;
	}

	event_add_read(bm->master, bgp_accept, listener, sock, &listener->event);
	listnode_add(bm->listen_sockets, listener);
	return 0;
}

/* IPv6 supported version of BGP server socket setup.  */
int bgp_socket(struct bgp *bgp, unsigned short port, const char *address)
{
	struct addrinfo *ainfo;
	struct addrinfo *ainfo_save;
	static const struct addrinfo req = {
		.ai_family = AF_UNSPEC,
		.ai_flags = AI_PASSIVE,
		.ai_socktype = SOCK_STREAM,
	};
	int ret, count;
	char port_str[BUFSIZ];

	snprintf(port_str, sizeof(port_str), "%d", port);
	port_str[sizeof(port_str) - 1] = '\0';

	frr_with_privs(&bgpd_privs) {
		ret = vrf_getaddrinfo(address, port_str, &req, &ainfo_save,
				      bgp->vrf_id);
	}
	if (ret != 0) {
		flog_err_sys(EC_LIB_SOCKET, "getaddrinfo: %s",
			     gai_strerror(ret));
		return -1;
	}
	if (bgp_option_check(BGP_OPT_NO_ZEBRA) &&
	    bgp->vrf_id != VRF_DEFAULT) {
		freeaddrinfo(ainfo_save);
		return -1;
	}
	count = 0;
	for (ainfo = ainfo_save; ainfo; ainfo = ainfo->ai_next) {
		int sock;

		if (ainfo->ai_family != AF_INET && ainfo->ai_family != AF_INET6)
			continue;

		frr_with_privs(&bgpd_privs) {
			sock = vrf_socket(ainfo->ai_family,
					  ainfo->ai_socktype,
					  ainfo->ai_protocol,
					  bgp->vrf_id,
					  (bgp->inst_type
					   == BGP_INSTANCE_TYPE_VRF
					   ? bgp->name : NULL));
		}
		if (sock < 0) {
			flog_err_sys(EC_LIB_SOCKET, "socket: %s",
				     safe_strerror(errno));
			continue;
		}

		/* if we intend to implement ttl-security, this socket needs
		 * ttl=255 */
		ret = sockopt_ttl(ainfo->ai_family, sock, MAXTTL);
		if (ret < 0) {
			flog_err_sys(EC_LIB_SOCKET, "%s: Can't set TTL on socket %d err = %s",
				     __func__, sock, safe_strerror(errno));
			close(sock);
			continue;
		}

		ret = bgp_listener(sock, ainfo->ai_addr, ainfo->ai_addrlen,
				   bgp);
		if (ret == 0)
			++count;
		else
			close(sock);
	}
	freeaddrinfo(ainfo_save);
	if (count == 0 && bgp->inst_type != BGP_INSTANCE_TYPE_VRF) {
		flog_err(
			EC_LIB_SOCKET,
			"%s: no usable addresses please check other programs usage of specified port %d",
			__func__, port);
		flog_err_sys(EC_LIB_SOCKET, "%s: Program cannot continue",
			     __func__);
		exit(-1);
	}

	return 0;
}

/* this function closes vrf socket
 * this should be called only for vrf socket with netns backend
 */
void bgp_close_vrf_socket(struct bgp *bgp)
{
	struct listnode *node, *next;
	struct bgp_listener *listener;

	if (!bgp)
		return;

	if (bm->listen_sockets == NULL)
		return;

	for (ALL_LIST_ELEMENTS(bm->listen_sockets, node, next, listener)) {
		if (listener->bgp == bgp) {
			event_cancel(&listener->event);
			close(listener->fd);
			listnode_delete(bm->listen_sockets, listener);
			XFREE(MTYPE_BGP_LISTENER, listener->name);
			XFREE(MTYPE_BGP_LISTENER, listener);
		}
	}
}

/* this function closes main socket
 */
void bgp_close(void)
{
	struct listnode *node, *next;
	struct bgp_listener *listener;

	if (bm->listen_sockets == NULL)
		return;

	for (ALL_LIST_ELEMENTS(bm->listen_sockets, node, next, listener)) {
		if (listener->bgp)
			continue;
		event_cancel(&listener->event);
		close(listener->fd);
		listnode_delete(bm->listen_sockets, listener);
		XFREE(MTYPE_BGP_LISTENER, listener->name);
		XFREE(MTYPE_BGP_LISTENER, listener);
	}
}
