// SPDX-License-Identifier: GPL-2.0-or-later
/* RIP peer support
 * Copyright (C) 2000 Kunihiro Ishiguro <kunihiro@zebra.org>
 */

#include <zebra.h>

#include "if.h"
#include "prefix.h"
#include "command.h"
#include "linklist.h"
#include "frrevent.h"
#include "memory.h"
#include "table.h"
#include "frrdistance.h"

#include "ripd/ripd.h"
#include "ripd/rip_debug.h"
#include "ripd/rip_bfd.h"

DEFINE_MTYPE_STATIC(RIPD, RIP_PEER, "RIP peer");
DEFINE_MTYPE_STATIC(RIPD, RIP_PEER_AUTH, "RIP peer authentication");

/* The key ID of an authenticated packet has 8 bits. */
#define RIP_AUTH_KEYID_COUNT (UINT8_MAX + 1)

static struct rip_peer *rip_peer_new(void)
{
	return XCALLOC(MTYPE_RIP_PEER, sizeof(struct rip_peer));
}

void rip_peer_free(struct rip_peer *peer)
{
	bfd_sess_free(&peer->bfd_session);
	event_cancel(&peer->t_timeout);
	XFREE(MTYPE_RIP_PEER_AUTH, peer->auth_sequence);
	XFREE(MTYPE_RIP_PEER, peer);
}

struct rip_peer *rip_peer_lookup(struct rip *rip, struct in_addr *addr)
{
	struct rip_peer *peer;

	frr_each (rip_peer_list, &rip->peer_list, peer) {
		if (IPV4_ADDR_SAME(&peer->addr, addr))
			return peer;
	}
	return NULL;
}

struct rip_peer *rip_peer_lookup_next(struct rip *rip, struct in_addr *addr)
{
	struct rip_peer *peer;

	frr_each (rip_peer_list, &rip->peer_list, peer) {
		if (htonl(peer->addr.s_addr) > htonl(addr->s_addr))
			return peer;
	}
	return NULL;
}

/* RIP peer is timeout. */
static void rip_peer_timeout(struct event *t)
{
	struct rip_peer *peer;

	peer = EVENT_ARG(t);
	if (peer->rip->log_neighbor_changes)
		zlog_info("RIP Peer down: %pI4 on %s", &peer->addr, peer->ri->ifp->name);

	rip_peer_list_del(&peer->rip->peer_list, peer);
	rip_peer_free(peer);
}

/* Get RIP peer.  At the same time update timeout thread. */
static struct rip_peer *rip_peer_get(struct rip *rip, struct rip_interface *ri,
				     struct in_addr *addr)
{
	struct rip_peer *peer;

	peer = rip_peer_lookup(rip, addr);

	if (peer) {
		event_cancel(&peer->t_timeout);
	} else {
		if (rip->log_neighbor_changes)
			zlog_info("RIP Peer up: %pI4 on %s", addr, ri->ifp->name);

		peer = rip_peer_new();
		peer->rip = rip;
		peer->ri = ri;
		peer->addr = *addr;
		rip_bfd_session_update(peer);
		rip_peer_list_add(&rip->peer_list, peer);
	}

	/*
	 * Update timeout thread. Do not forget the peer, and with it the
	 * sequence numbers of its packets, before its routes time out.
	 */
	event_add_timer(master, rip_peer_timeout, peer,
			MAX(RIP_PEER_TIMER_DEFAULT, rip->timeout_time), &peer->t_timeout);

	/* Last update time set. */
	time(&peer->uptime);

	return peer;
}

void rip_peer_update(struct rip *rip, struct rip_interface *ri,
		     struct sockaddr_in *from, uint8_t version)
{
	struct rip_peer *peer;
	peer = rip_peer_get(rip, ri, &from->sin_addr);
	peer->version = version;
}

/*
 * Check the sequence number of a packet whose digest is correct.
 *
 * RFC 4822, section 2.3.2: as long as the neighbor was heard from recently
 * enough to have viable routes, a packet with a lower number than the last one
 * received from it with the same key must be discarded. Packets with the same
 * number are fine, one update can take several of them.
 *
 * After that time any number is accepted, the neighbor may have lost its own.
 */
bool rip_peer_auth_sequence(struct rip *rip, struct rip_interface *ri, struct sockaddr_in *from,
			    uint8_t keyid, uint32_t sequence)
{
	struct rip_peer *peer = rip_peer_get(rip, ri, &from->sin_addr);
	time_t now = monotime(NULL);

	if (!peer->auth_sequence || now - peer->auth_last_recv >= rip->timeout_time) {
		XFREE(MTYPE_RIP_PEER_AUTH, peer->auth_sequence);
		peer->auth_sequence = XCALLOC(MTYPE_RIP_PEER_AUTH,
					      RIP_AUTH_KEYID_COUNT * sizeof(uint32_t));
	}

	if (sequence < peer->auth_sequence[keyid]) {
		if (IS_RIP_DEBUG_EVENT)
			zlog_debug("RIPv2 MD5 authentication, sequence number %u from %pI4 is lower than the last one %u (key ID %u)",
				   sequence, &from->sin_addr, peer->auth_sequence[keyid], keyid);
		return false;
	}

	peer->auth_sequence[keyid] = sequence;
	peer->auth_last_recv = now;
	return true;
}

void rip_peer_bad_route(struct rip *rip, struct rip_interface *ri,
			struct sockaddr_in *from)
{
	struct rip_peer *peer;
	peer = rip_peer_get(rip, ri, &from->sin_addr);
	peer->recv_badroutes++;
}

void rip_peer_bad_packet(struct rip *rip, struct rip_interface *ri,
			 struct sockaddr_in *from)
{
	struct rip_peer *peer;
	peer = rip_peer_get(rip, ri, &from->sin_addr);
	peer->recv_badpackets++;
}

/* Display peer uptime. */
static char *rip_peer_uptime(struct rip_peer *peer, char *buf, size_t len)
{
	time_t uptime;

	/* If there is no connection has been done before print `never'. */
	if (peer->uptime == 0) {
		snprintf(buf, len, "never   ");
		return buf;
	}

	/* Get current time. */
	uptime = time(NULL);
	uptime -= peer->uptime;

	frrtime_to_interval(uptime, buf, len);

	return buf;
}

void rip_peer_display(struct vty *vty, struct rip *rip)
{
	struct rip_peer *peer;
#define RIP_UPTIME_LEN 25
	char timebuf[RIP_UPTIME_LEN];

	frr_each (rip_peer_list, &rip->peer_list, peer) {
		vty_out(vty, "    %-17pI4 %9d %9d %9d %11s\n",
			&peer->addr, peer->recv_badpackets,
			peer->recv_badroutes, ZEBRA_RIP_DISTANCE_DEFAULT,
			rip_peer_uptime(peer, timebuf, RIP_UPTIME_LEN));
	}
}

int rip_peer_list_cmp(const struct rip_peer *p1, const struct rip_peer *p2)
{
	if (p1->addr.s_addr == p2->addr.s_addr)
		return 0;

	return (htonl(p1->addr.s_addr) < htonl(p2->addr.s_addr)) ? -1 : 1;
}

void rip_peer_delete_routes(const struct rip_peer *peer)
{
	struct route_node *route_node;

	for (route_node = route_top(peer->rip->table); route_node;
	     route_node = route_next(route_node)) {
		struct rip_info *route_entry;
		struct rip_info_list_head *list;

		list = route_node->info;
		if (list == NULL)
			continue;

		frr_each_safe (rip_info_list, list, route_entry) {
			if (!rip_route_rte(route_entry))
				continue;
			if (route_entry->from.s_addr != peer->addr.s_addr)
				continue;

			if (rip_info_list_count(list) == 1) {
				event_cancel(&route_entry->t_timeout);
				event_cancel(&route_entry->t_garbage_collect);
				rip_info_list_del(list, route_entry);
				if (rip_info_list_count(list) == 0) {
					rip_info_list_fini(list);
					XFREE(MTYPE_RIP_INFO_LIST,
					      route_node->info);
					route_unlock_node(route_node);
				}
				rip_info_free(route_entry);

				/* Signal the output process to trigger an
				 * update (see section 2.5). */
				rip_event(peer->rip, RIP_TRIGGERED_UPDATE, 0);
			} else
				rip_ecmp_delete(peer->rip, route_entry);
			break;
		}
	}
}
