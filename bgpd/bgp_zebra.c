// SPDX-License-Identifier: GPL-2.0-or-later
/* zebra client
 * Copyright (C) 1997, 98, 99 Kunihiro Ishiguro
 * Copyright (c) 2023 LabN Consulting, L.L.C.
 */

#include <zebra.h>

#include "command.h"
#include "libfrr.h"
#include "stream.h"
#include "network.h"
#include "prefix.h"
#include "log.h"
#include "sockunion.h"
#include "zclient.h"
#include "routemap.h"
#include "frrevent.h"
#include "queue.h"
#include "memory.h"
#include "typesafe.h"
#include "lib/json.h"
#include "lib/bfd.h"
#include "lib/route_opaque.h"
#include "filter.h"
#include "mpls.h"
#include "vxlan.h"
#include "pbr.h"
#include "frrdistance.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_nhc.h"
#include "bgpd/bgp_bfd.h"
#include "bgpd/bgp_label.h"
#ifdef ENABLE_BGP_VNC
#include "bgpd/rfapi/rfapi_backend.h"
#include "bgpd/rfapi/vnc_export_bgp.h"
#endif
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_labelpool.h"
#include "bgpd/bgp_pbr.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_vpws.h"
#include "bgpd/bgp_mac.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_srv6.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_ls_ted.h"

/* All information about zebra. */
struct zclient *bgp_zclient = NULL;
struct zclient *bgp_zclient_sync;
static bool bgp_zebra_label_manager_connect(void);
static bool bgp_dad_config_reading;

/* hook to indicate vrf status change for SNMP */
DEFINE_HOOK(bgp_vrf_status_changed, (struct bgp *bgp, struct interface *ifp),
	    (bgp, ifp));

DEFINE_MTYPE_STATIC(BGPD, BGP_IF_INFO, "BGP interface context");
DEFINE_MTYPE_STATIC(BGPD, BGP_SRV6_LOC_CACHE, "BGP SRv6 locator cache entry");

/* Can we install into zebra? */
static inline bool bgp_install_info_to_zebra(struct bgp *bgp)
{
	if (bgp_zclient->sock <= 0)
		return false;

	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: No zebra instance to talk to, not installing information",
				__func__);
		return false;
	}

	return true;
}

int zclient_num_connects;

/* Router-id update message from zebra. */
static int bgp_router_id_update(ZAPI_CALLBACK_ARGS)
{
	struct prefix router_id;

	zebra_router_id_update_read(zclient->ibuf, &router_id);

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx Router Id update VRF %u Id %pFX", vrf_id,
			   &router_id);

	frrtrace(2, frr_bgp, router_id_update_zrecv, vrf_id, &router_id);
	bgp_router_id_zebra_bump(vrf_id, &router_id);
	return 0;
}

/* Set or clear interface on which unnumbered neighbor is configured. This
 * would in turn cause BGP to initiate or turn off IPv6 RAs on this
 * interface.
 */
static void bgp_update_interface_nbrs(struct bgp *bgp, struct interface *ifp,
				      struct interface *upd_ifp)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (peer->conf_if && (strcmp(peer->conf_if, ifp->name) == 0)) {
			if (upd_ifp) {
				peer->ifp = upd_ifp;
				bgp_zebra_initiate_radv(bgp, peer);
			} else {
				bgp_zebra_terminate_radv(bgp, peer);
				peer->ifp = upd_ifp;
			}
		}
	}
}

static int bgp_read_fec_update(ZAPI_CALLBACK_ARGS)
{
	bgp_parse_fec_update();
	return 0;
}

static void bgp_start_interface_nbrs(struct bgp *bgp, struct interface *ifp)
{
	struct listnode *node, *nnode;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (peer->conf_if && (strcmp(peer->conf_if, ifp->name) == 0) &&
		    !peer_established(peer->connection)) {
			/* Point-to-point, or a single RA source so far */
			if (!ifp->nbr_multi_access || listcount(ifp->nbr_connected) < 2) {
				if (peer_active(peer->connection) == BGP_PEER_ACTIVE)
					BGP_EVENT_ADD(peer->connection, BGP_Stop);
				BGP_EVENT_ADD(peer->connection, BGP_Start);
				continue;
			}

			/* An accepted connection's doppelganger runs on its own,
			 * and a peer that may not start (config being read,
			 * shutdown, max-prefix) is started by the FSM later.
			 */
			if (!peer_is_config_node(peer) || BGP_PEER_START_SUPPRESSED(peer))
				continue;

			/*
			 * Only restart a peer that is between attempts.  If a
			 * TCP connect or OPEN exchange is in progress, just
			 * reset the round-robin counters so the next cycle
			 * includes the new entry: on slow systems (e.g. ASAN)
			 * frequent RA arrivals would otherwise kill every
			 * attempt before the OPEN exchange completes.  Clearing
			 * and Deleted are left to the FSM.
			 */
			if (peer->connection->status != Idle && peer->connection->status != Active) {
				peer->nbr_conn_tried = 0;
				peer->nbr_conn_found = false;
				peer->v_connect = BGP_INIT_START_TIMER;
				continue;
			}

			/*
			 * Reset the start and connect timers so a backed-off
			 * peer retries immediately when a new nbr_connected
			 * entry arrives.  v_connect controls the Active-state
			 * ConnectRetry timer (default 30s, doubles each fire);
			 * without resetting it the peer waits far too long
			 * between round-robin attempts.
			 */
			peer->v_start = BGP_INIT_START_TIMER;
			peer->v_connect = BGP_INIT_START_TIMER;
			/*
			 * Stop the peer synchronously rather than via
			 * BGP_EVENT_ADD(BGP_Stop): bgp_stop() calls
			 * event_cancel_event_ready(), which would cancel the
			 * BGP_Start queued after it and leave the peer Idle
			 * until its start timer fires.
			 */
			if (peer_active(peer->connection) == BGP_PEER_ACTIVE &&
			    peer->connection->status != Idle) {
				/* Not a failed attempt: keep the index */
				uint32_t idx = peer->nbr_conn_idx;

				bgp_stop(peer->connection);
				bgp_fsm_change_status(peer->connection, Idle);
				peer->nbr_conn_idx = idx;
			}
			/* Reset round-robin so the new entry is included */
			peer->nbr_conn_tried = 0;
			peer->nbr_conn_found = false;
			BGP_EVENT_ADD(peer->connection, BGP_Start);
		}
	}
}

static void bgp_nbr_connected_add(struct bgp *bgp, struct nbr_connected *ifc)
{
	struct connected *connected;
	struct interface *ifp;
	struct prefix *p;

	/* Kick-off the FSM for any relevant peers only if there is a
	 * valid local address on the interface.
	 */
	ifp = ifc->ifp;
	frr_each (if_connected, ifp->connected, connected) {
		p = connected->address;
		if (p->family == AF_INET6
		    && IN6_IS_ADDR_LINKLOCAL(&p->u.prefix6))
			break;
	}
	if (!connected)
		return;

	bgp_start_interface_nbrs(bgp, ifp);
}

static void bgp_nbr_connected_delete(struct bgp *bgp, struct nbr_connected *ifc,
				     int del)
{
	struct listnode *node, *nnode;
	struct peer *peer;
	struct interface *ifp;

	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (peer->conf_if
		    && (strcmp(peer->conf_if, ifc->ifp->name) == 0)) {
			peer_nbr_conn_del(peer, &ifc->address->u.prefix6);
			/* Multi-access: a session on another neighbor stays up */
			if (ifc->ifp->nbr_multi_access && peer_established(peer->connection) &&
			    sockunion_family(&peer->connection->su) == AF_INET6 &&
			    !IPV6_ADDR_SAME(&peer->connection->su.sin6.sin6_addr,
					    &ifc->address->u.prefix6))
				continue;
			peer_set_last_reset(peer, PEER_DOWN_NBR_ADDR_DEL);
			BGP_EVENT_ADD(peer->connection, BGP_Stop);
		}
	}
	/* Free neighbor also, if we're asked to. */
	if (del) {
		ifp = ifc->ifp;
		listnode_delete(ifp->nbr_connected, ifc);
		nbr_connected_free(ifc);
	}
}

static int bgp_ifp_destroy(struct interface *ifp)
{
	struct bgp *bgp, *nbgp;
	struct listnode *bnode, *node;
	struct peer *peer;

	bgp = ifp->vrf->info;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx Intf del VRF %s IF %s", ifp->vrf->name,
			   ifp->name);

	/*
	 * lib frees an unconfigured ifp once this hook returns. BGP views use
	 * the default VRF's interfaces without being its vrf->info.
	 */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, nbgp)) {
		bool same_netns = true;

		switch (vrf_get_backend()) {
		case VRF_BACKEND_NETNS:
			/* Interface indexes are local to a network namespace. */
			same_netns = nbgp->vrf_id == ifp->vrf->vrf_id;
			break;
		case VRF_BACKEND_VRF_LITE:
			break;
		}

		for (ALL_LIST_ELEMENTS_RO(nbgp->peer, node, peer)) {
			/*
			 * A socket bound to a device that is gone can never
			 * work again. Reset the session now instead of waiting
			 * for the hold timer. Sockets that are not bound to
			 * this device are left alone.
			 */
			if (same_netns && peer->connection->fd >= 0 &&
			    ifp->ifindex != IFINDEX_INTERNAL &&
			    peer->connection->socket_binding_ifindex == ifp->ifindex) {
				peer_set_last_reset(peer, PEER_DOWN_BOUND_IF_DEL);
				BGP_EVENT_ADD(peer->connection, BGP_Stop);
			}

			if (peer->nexthop.ifp == ifp)
				peer->nexthop.ifp = NULL;
		}
	}

	if (bgp) {
		bgp_update_interface_nbrs(bgp, ifp, NULL);
		hook_call(bgp_vrf_status_changed, bgp, ifp);

		if (bgp->evpn_info) {
			bool is_bum_sr6 = (strncmp(ifp->name, "bum-sr6-", strlen("bum-sr6-")) == 0);
			bool is_uni_sr6 = !is_bum_sr6 &&
					  (strncmp(ifp->name, "sr6-", strlen("sr6-")) == 0);

			if (is_bum_sr6 || is_uni_sr6)
				bgp_evpn_srv6_clear_oif_for_ifindex(bgp, ifp->ifindex, is_bum_sr6);
		}
	}

	if (bgp_get_default())
		bgp_evpn_vpws_on_interface_down(bgp_get_default(), ifp);

	bgp_mac_del_mac_entry(ifp);

	return 0;
}

static int bgp_ifp_up(struct interface *ifp)
{
	struct connected *c;
	struct nbr_connected *nc;
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bgp = ifp->vrf->info;

	bgp_mac_add_mac_entry(ifp);

	frrtrace(2, frr_bgp, bgp_ifp_oper, ifp, 1);
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx Intf up VRF %s IF %s", ifp->vrf->name, ifp->name);

	if (!bgp)
		return 0;

	frr_each (if_connected, ifp->connected, c)
		bgp_connected_add(bgp, c);

	for (ALL_LIST_ELEMENTS(ifp->nbr_connected, node, nnode, nc))
		bgp_nbr_connected_add(bgp, nc);

	hook_call(bgp_vrf_status_changed, bgp, ifp);
	bgp_nht_ifp_up(ifp);

	if (bgp_get_default() && if_is_vrf(ifp)) {
		vpn_leak_zebra_vrf_label_update(bgp, AFI_IP);
		vpn_leak_zebra_vrf_label_update(bgp, AFI_IP6);
		vpn_leak_zebra_vrf_sid_update(bgp, AFI_IP);
		vpn_leak_zebra_vrf_sid_update(bgp, AFI_IP6);
		vpn_leak_postchange_all();
	}

	if (ifp->vrf->data.l.table_id == 254 && strmatch(ifp->name, DEFAULT_SRV6_IFNAME) &&
	    bgp->vrf_id == VRF_DEFAULT) {
		bgp_srv6_unicast_sid_endpoint(bgp, AFI_IP, ifp, true);
		bgp_srv6_unicast_sid_endpoint(bgp, AFI_IP6, ifp, true);
	}

	if (bgp_get_default())
		bgp_evpn_vpws_on_interface_up(bgp_get_default(), ifp);

	return 0;
}

static int bgp_ifp_down(struct interface *ifp)
{
	struct connected *c;
	struct nbr_connected *nc;
	struct listnode *node, *nnode;
	struct bgp *bgp;
	struct peer *peer;

	bgp = ifp->vrf->info;

	bgp_mac_del_mac_entry(ifp);

	frrtrace(2, frr_bgp, bgp_ifp_oper, ifp, 2);
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx Intf down VRF %s IF %s", ifp->vrf->name,
			   ifp->name);

	if (!bgp)
		return 0;

	frr_each (if_connected, ifp->connected, c)
		bgp_connected_delete(bgp, c);

	for (ALL_LIST_ELEMENTS(ifp->nbr_connected, node, nnode, nc))
		bgp_nbr_connected_delete(bgp, nc, 1);

	/* Fast external-failover */
	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_NO_FAST_EXT_FAILOVER)) {

		for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
			/* Take down directly connected peers. */
			if ((peer->ttl != BGP_DEFAULT_TTL)
			    && (peer->gtsm_hops != BGP_GTSM_HOPS_CONNECTED))
				continue;

			if (ifp == peer->nexthop.ifp) {
				BGP_EVENT_ADD(peer->connection, BGP_Stop);
				peer_set_last_reset(peer, PEER_DOWN_IF_DOWN);
			}
		}
	}

	hook_call(bgp_vrf_status_changed, bgp, ifp);
	bgp_nht_ifp_down(ifp);

	if (bgp_get_default() && if_is_vrf(ifp)) {
		vpn_leak_zebra_vrf_label_withdraw(bgp, AFI_IP);
		vpn_leak_zebra_vrf_label_withdraw(bgp, AFI_IP6);
		vpn_leak_zebra_vrf_sid_withdraw(bgp, AFI_IP);
		vpn_leak_zebra_vrf_sid_withdraw(bgp, AFI_IP6);
		vpn_leak_postchange_all();
	}

	if (ifp->vrf->data.l.table_id == 254 && strmatch(ifp->name, DEFAULT_SRV6_IFNAME) &&
	    bgp->vrf_id == VRF_DEFAULT) {
		bgp_srv6_unicast_sid_endpoint(bgp, AFI_IP, ifp, false);
		bgp_srv6_unicast_sid_endpoint(bgp, AFI_IP6, ifp, false);
	}

	return 0;
}

static int bgp_interface_address_add(ZAPI_CALLBACK_ARGS)
{
	struct connected *ifc;
	struct bgp *bgp;
	struct peer *peer;
	struct prefix *addr;
	struct listnode *node, *nnode;
	afi_t afi;
	safi_t safi;

	bgp = bgp_lookup_by_vrf_id(vrf_id);

	ifc = zebra_interface_address_read(cmd, zclient->ibuf, vrf_id);

	if (ifc == NULL)
		return 0;

	if (bgp_debug_zebra(ifc->address))
		zlog_debug("Rx Intf address add VRF %s IF %s addr %pFX",
			   ifc->ifp->vrf->name, ifc->ifp->name, ifc->address);

	frrtrace(4, frr_bgp, interface_address_oper_zrecv, vrf_id, ifc->ifp->name, ifc->address, 1);

	bgp_evpn_handle_pip_ip_change(ifc->ifp);

	if (!bgp)
		return 0;

	if (if_is_operative(ifc->ifp)) {
		bgp_connected_add(bgp, ifc);

		/* If we have learnt of any neighbors on this interface,
		 * check to kick off any BGP interface-based neighbors,
		 * but only if this is a link-local address.
		 */
		if (IN6_IS_ADDR_LINKLOCAL(&ifc->address->u.prefix6)
		    && !list_isempty(ifc->ifp->nbr_connected))
			bgp_start_interface_nbrs(bgp, ifc->ifp);
		else {
			addr = ifc->address;

			for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
				if (addr->family == AF_INET)
					continue;

				/*
				 * If the Peer's interface name matches the
				 * interface name for which BGP received the
				 * update and if the received interface address
				 * is a globalV6 and if the peer is currently
				 * using a v4-mapped-v6 addr or a link local
				 * address, then copy the Rxed global v6 addr
				 * into peer's v6_global and send updates out
				 * with new nexthop addr.
				 *
				 * Check both conf_if (unnumbered peers) and ifname
				 * (peers configured with "neighbor IP interface IFNAME").
				 * Update the nexthop even if peer is not established,
				 * so when the session comes up it uses the correct GUA.
				 */
				if ((((peer->conf_if &&
				       (strcmp(peer->conf_if, ifc->ifp->name) == 0)) ||
				      (peer->ifname &&
				       (strcmp(peer->ifname, ifc->ifp->name) == 0)))) &&
				    !IN6_IS_ADDR_LINKLOCAL(&addr->u.prefix6) &&
				    ((IS_MAPPED_IPV6(&peer->nexthop.v6_global)) ||
				     IN6_IS_ADDR_LINKLOCAL(&peer->nexthop.v6_global))) {
					if (bgp_debug_zebra(ifc->address)) {
						zlog_debug(
							"Update peer %pBP's current intf addr %pI6 and send updates",
							peer,
							&peer->nexthop
								 .v6_global);
					}
					memcpy(&peer->nexthop.v6_global,
					       &addr->u.prefix6,
					       IPV6_MAX_BYTELEN);
					FOREACH_AFI_SAFI (afi, safi)
						bgp_announce_route(peer, afi,
								   safi, true);
				}
			}
		}
	}

	return 0;
}

static int bgp_interface_address_delete(ZAPI_CALLBACK_ARGS)
{
	struct listnode *node, *nnode;
	struct connected *ifc;
	struct peer *peer;
	struct bgp *bgp;
	struct prefix *addr;

	bgp = bgp_lookup_by_vrf_id(vrf_id);

	ifc = zebra_interface_address_read(cmd, zclient->ibuf, vrf_id);

	if (ifc == NULL)
		return 0;

	if (bgp_debug_zebra(ifc->address))
		zlog_debug("Rx Intf address del VRF %s IF %s addr %pFX",
			   ifc->ifp->vrf->name, ifc->ifp->name, ifc->address);

	frrtrace(4, frr_bgp, interface_address_oper_zrecv, vrf_id, ifc->ifp->name, ifc->address, 2);

	bgp_evpn_handle_pip_ip_change(ifc->ifp);

	if (bgp && if_is_operative(ifc->ifp)) {
		bgp_connected_delete(bgp, ifc);
	}

	addr = ifc->address;

	if (bgp) {
		/*
		 * When we are using the v6 global as part of the peering
		 * nexthops and we are removing it, then we need to
		 * clear the peer data saved for that nexthop and
		 * cause a re-announcement of the route.  Since
		 * we do not want the peering to bounce.
		 */
		for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
			afi_t afi;
			safi_t safi;

			if (addr->family == AF_INET)
				continue;

			if (peer->nexthop.ifp == ifc->ifp &&
			    !IN6_IS_ADDR_LINKLOCAL(&addr->u.prefix6) &&
			    IPV6_ADDR_CMP(&peer->nexthop.v6_global, &addr->u.prefix6) == 0) {
				/*
				 * When the global v6 address of the interface
				 * is being deleted, Use link-local address as a
				 * next hop. This applies to both unnumbered and
				 * numbered interfaces
				 */
				IPV6_ADDR_COPY(&peer->nexthop.v6_global, &peer->nexthop.v6_local);
				FOREACH_AFI_SAFI (afi, safi)
					bgp_announce_route(peer, afi, safi,
							   true);
			}
		}
	}

	connected_free(&ifc);

	return 0;
}

static int bgp_interface_nbr_address_add(ZAPI_CALLBACK_ARGS)
{
	struct nbr_connected *ifc = NULL;
	struct bgp *bgp;

	ifc = zebra_interface_nbr_address_read(cmd, zclient->ibuf, vrf_id);

	if (ifc == NULL)
		return 0;

	if (bgp_debug_zebra(ifc->address))
		zlog_debug("Rx Intf neighbor add VRF %s IF %s addr %pFX",
			   ifc->ifp->vrf->name, ifc->ifp->name, ifc->address);

	frrtrace(4, frr_bgp, interface_address_oper_zrecv, vrf_id, ifc->ifp->name, ifc->address, 3);

	if (if_is_operative(ifc->ifp)) {
		bgp = bgp_lookup_by_vrf_id(vrf_id);
		if (bgp)
			bgp_nbr_connected_add(bgp, ifc);
	}

	return 0;
}

static int bgp_interface_nbr_address_delete(ZAPI_CALLBACK_ARGS)
{
	struct nbr_connected *ifc = NULL;
	struct bgp *bgp;

	ifc = zebra_interface_nbr_address_read(cmd, zclient->ibuf, vrf_id);

	if (ifc == NULL)
		return 0;

	if (bgp_debug_zebra(ifc->address))
		zlog_debug("Rx Intf neighbor del VRF %s IF %s addr %pFX",
			   ifc->ifp->vrf->name, ifc->ifp->name, ifc->address);

	frrtrace(4, frr_bgp, interface_address_oper_zrecv, vrf_id, ifc->ifp->name, ifc->address, 4);

	if (if_is_operative(ifc->ifp)) {
		bgp = bgp_lookup_by_vrf_id(vrf_id);
		if (bgp)
			bgp_nbr_connected_delete(bgp, ifc, 0);
	}

	nbr_connected_free(ifc);

	return 0;
}

/* Zebra route add and delete treatment. */
static int zebra_read_route(ZAPI_CALLBACK_ARGS)
{
	enum nexthop_types_t nhtype = 0;
	enum blackhole_type bhtype = BLACKHOLE_UNSPEC;
	struct zapi_route api;
	union g_addr nexthop = {};
	ifindex_t ifindex = IFINDEX_INTERNAL;
	uint32_t seg6local_action = ZEBRA_SEG6_LOCAL_ACTION_UNSPEC;
	const struct seg6local_context *seg6local_ctx = NULL;
	int add;
	struct bgp *bgp;

	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp)
		return 0;

	if (zapi_route_decode(zclient->ibuf, &api) < 0)
		return -1;

	/* we completely ignore srcdest routes for now. */
	if (CHECK_FLAG(api.message, ZAPI_MESSAGE_SRCPFX))
		return 0;

	/* ignore link-local address. */
	if (api.prefix.family == AF_INET6
	    && IN6_IS_ADDR_LINKLOCAL(&api.prefix.u.prefix6))
		return 0;

	add = (cmd == ZEBRA_REDISTRIBUTE_ROUTE_ADD);
	if (add) {
		if (api.nexthop_num == 0)
			return 0;

		ifindex = api.nexthops[0].ifindex;
		nhtype = api.nexthops[0].type;

		/* api_nh structure has union of gate and bh_type */
		if (nhtype == NEXTHOP_TYPE_BLACKHOLE) {
			/* bh_type is only applicable if NEXTHOP_TYPE_BLACKHOLE*/
			bhtype = api.nexthops[0].bh_type;
		} else
			nexthop = api.nexthops[0].gate;

		seg6local_action = api.nexthops[0].seg6local_action;
		seg6local_ctx = &api.nexthops[0].seg6local_ctx;

		bgp_redistribute_add(bgp, &api.prefix, &nexthop, ifindex, nhtype, api.distance,
				     bhtype, api.metric, api.type, api.instance, api.tag,
				     seg6local_action, seg6local_ctx);
	} else {
		bgp_redistribute_delete(bgp, &api.prefix, api.type,
					api.instance);
	}

	if (bgp_debug_zebra(&api.prefix)) {
		char buf[PREFIX_STRLEN];

		if (add) {
			inet_ntop(api.prefix.family, &nexthop, buf,
				  sizeof(buf));
			zlog_debug("Rx route ADD %s %s[%d] %pFX nexthop %s (type %d if %u) metric %u distance %u tag %" ROUTE_TAG_PRI,
				   bgp->name_pretty,
				   zebra_route_string(api.type), api.instance,
				   &api.prefix, buf, nhtype, ifindex,
				   api.metric, api.distance, api.tag);
		} else {
			zlog_debug("Rx route DEL %s %s[%d] %pFX",
				   bgp->name_pretty,
				   zebra_route_string(api.type), api.instance,
				   &api.prefix);
		}
	}

	return 0;
}

struct interface *if_lookup_by_ipv4(struct in_addr *addr, vrf_id_t vrf_id)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct connected *connected;
	struct prefix_ipv4 p;
	struct prefix *cp;

	vrf = vrf_lookup_by_id(vrf_id);
	if (!vrf)
		return NULL;

	p.family = AF_INET;
	p.prefix = *addr;
	p.prefixlen = IPV4_MAX_BITLEN;

	FOR_ALL_INTERFACES (vrf, ifp) {
		frr_each (if_connected, ifp->connected, connected) {
			cp = connected->address;

			if (cp->family == AF_INET)
				if (prefix_match(cp, (struct prefix *)&p))
					return ifp;
		}
	}
	return NULL;
}

struct interface *if_lookup_by_ipv4_exact(struct in_addr *addr, vrf_id_t vrf_id)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct connected *connected;
	struct prefix *cp;

	vrf = vrf_lookup_by_id(vrf_id);
	if (!vrf)
		return NULL;

	FOR_ALL_INTERFACES (vrf, ifp) {
		frr_each (if_connected, ifp->connected, connected) {
			cp = connected->address;

			if (cp->family == AF_INET)
				if (IPV4_ADDR_SAME(&cp->u.prefix4, addr))
					return ifp;
		}
	}
	return NULL;
}

struct interface *if_lookup_by_ipv6(struct in6_addr *addr, ifindex_t ifindex,
				    vrf_id_t vrf_id)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct connected *connected;
	struct prefix_ipv6 p;
	struct prefix *cp;

	vrf = vrf_lookup_by_id(vrf_id);
	if (!vrf)
		return NULL;

	p.family = AF_INET6;
	p.prefix = *addr;
	p.prefixlen = IPV6_MAX_BITLEN;

	FOR_ALL_INTERFACES (vrf, ifp) {
		frr_each (if_connected, ifp->connected, connected) {
			cp = connected->address;

			if (cp->family == AF_INET6)
				if (prefix_match(cp, (struct prefix *)&p)) {
					if (IN6_IS_ADDR_LINKLOCAL(
						    &cp->u.prefix6)) {
						if (ifindex == ifp->ifindex)
							return ifp;
					} else
						return ifp;
				}
		}
	}
	return NULL;
}

struct interface *if_lookup_by_ipv6_exact(struct in6_addr *addr,
					  ifindex_t ifindex, vrf_id_t vrf_id)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct connected *connected;
	struct prefix *cp;

	vrf = vrf_lookup_by_id(vrf_id);
	if (!vrf)
		return NULL;

	FOR_ALL_INTERFACES (vrf, ifp) {
		frr_each (if_connected, ifp->connected, connected) {
			cp = connected->address;

			if (cp->family == AF_INET6)
				if (IPV6_ADDR_SAME(&cp->u.prefix6, addr)) {
					if (IN6_IS_ADDR_LINKLOCAL(
						    &cp->u.prefix6)) {
						if (ifindex == ifp->ifindex)
							return ifp;
					} else
						return ifp;
				}
		}
	}
	return NULL;
}

int if_get_ipv6_global(struct interface *ifp, struct in6_addr *addr)
{
	struct connected *connected;
	struct prefix *cp;

	frr_each (if_connected, ifp->connected, connected) {
		cp = connected->address;

		if (cp->family == AF_INET6)
			if (!IN6_IS_ADDR_LINKLOCAL(&cp->u.prefix6)) {
				memcpy(addr, &cp->u.prefix6, IPV6_MAX_BYTELEN);
				return 1;
			}
	}
	return 0;
}

static bool if_get_ipv6_local(struct interface *ifp, struct in6_addr *addr)
{
	struct connected *connected;
	struct prefix *cp;

	frr_each (if_connected, ifp->connected, connected) {
		cp = connected->address;

		if (cp->family == AF_INET6)
			if (IN6_IS_ADDR_LINKLOCAL(&cp->u.prefix6)) {
				memcpy(addr, &cp->u.prefix6, IPV6_MAX_BYTELEN);
				return true;
			}
	}
	return false;
}

static int if_get_ipv4_address(struct interface *ifp, struct in_addr *addr)
{
	struct connected *connected;
	struct prefix *cp;

	frr_each (if_connected, ifp->connected, connected) {
		cp = connected->address;
		if ((cp->family == AF_INET)
		    && !ipv4_martian(&(cp->u.prefix4))) {
			*addr = cp->u.prefix4;
			return 1;
		}
	}
	return 0;
}


bool bgp_zebra_nexthop_set(union sockunion *local, union sockunion *remote,
			   struct bgp_nexthop *nexthop, struct peer *peer)
{
	int ret = 0;
	struct interface *ifp = NULL;
	bool v6_ll_avail = true;
	bool shared_network_original = peer->shared_network;

	memset(nexthop, 0, sizeof(struct bgp_nexthop));

	if (!local)
		return false;
	if (!remote)
		return false;

	if (local->sa.sa_family == AF_INET) {
		nexthop->v4 = local->sin.sin_addr;
		if (peer->update_if)
			ifp = if_lookup_by_name(peer->update_if,
						peer->bgp->vrf_id);
		else
			ifp = if_lookup_by_ipv4_exact(&local->sin.sin_addr,
						      peer->bgp->vrf_id);
	}
	if (local->sa.sa_family == AF_INET6) {
		memcpy(&nexthop->v6_global, &local->sin6.sin6_addr, IPV6_MAX_BYTELEN);
		if (IN6_IS_ADDR_LINKLOCAL(&local->sin6.sin6_addr)) {
			if (peer->conf_if || peer->ifname)
				ifp = if_lookup_by_name(peer->conf_if
								? peer->conf_if
								: peer->ifname,
							peer->bgp->vrf_id);
			else if (peer->update_if)
				ifp = if_lookup_by_name(peer->update_if,
							peer->bgp->vrf_id);
		} else if (peer->update_if)
			ifp = if_lookup_by_name(peer->update_if,
						peer->bgp->vrf_id);
		else
			ifp = if_lookup_by_ipv6_exact(&local->sin6.sin6_addr,
						      local->sin6.sin6_scope_id,
						      peer->bgp->vrf_id);
	}

	/* Handle peerings via loopbacks. For instance, peer between
	 * 127.0.0.1 and 127.0.0.2. In short, allow peering with self
	 * via 127.0.0.0/8.
	 */
	if (!ifp && cmd_allow_reserved_ranges_get())
		ifp = if_get_vrf_loopback(peer->bgp->vrf_id);

	if (!ifp) {
		/*
		 * BGP views do not currently get proper data
		 * from zebra( when attached ) to be able to
		 * properly resolve nexthops, so give this
		 * instance type a pass.
		 */
		if (peer->bgp->inst_type == BGP_INSTANCE_TYPE_VIEW)
			return true;
		/*
		 * If we have no interface data but we have established
		 * some connection w/ zebra than something has gone
		 * terribly terribly wrong here, so say this failed
		 * If we do not any zebra connection then not
		 * having a ifp pointer is ok.
		 */
		return zclient_num_connects ? false : true;
	}

	nexthop->ifp = ifp;

	/* IPv4 connection, fetch and store IPv6 local address(es) if any. */
	if (local->sa.sa_family == AF_INET) {
		/* IPv6 nexthop*/
		ret = if_get_ipv6_global(ifp, &nexthop->v6_global);

		if (!ret) {
			/* There is no global nexthop. Use link-local address as
			 * both the
			 * global and link-local nexthop. In this scenario, the
			 * expectation
			 * for interop is that the network admin would use a
			 * route-map to
			 * specify the global IPv6 nexthop.
			 */
			v6_ll_avail =
				if_get_ipv6_local(ifp, &nexthop->v6_global);
			memcpy(&nexthop->v6_local, &nexthop->v6_global,
			       IPV6_MAX_BYTELEN);
		} else
			v6_ll_avail =
				if_get_ipv6_local(ifp, &nexthop->v6_local);

		/*
		 * If we are a v4 connection and we are not doing unnumbered
		 * not having a v6 LL address is ok, BUT only if IPv6 AF is NOT configured.
		 * If IPv6 AF is configured, we need IPv6 addresses for proper nexthop handling.
		 */

		if (!v6_ll_avail && !peer->conf_if) {
			bool peer_has_ipv6_configured = false;
			struct interface *direct = NULL;
			safi_t safi;

			/* Check if peer has any IPv6 address family configured */
			for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
				if (peer->afc[AFI_IP6][safi]) {
					peer_has_ipv6_configured = true;
					break;
				}
			}

			/* Check if peer is directly connected */
			direct = if_lookup_by_ipv4(&remote->sin.sin_addr, peer->bgp->vrf_id);

			/* Allow bypass if IPv6 AF is NOT configured or connection is NOT direct */
			if (!peer_has_ipv6_configured || !direct)
				v6_ll_avail = true;
		}
		if (if_lookup_by_ipv4(&remote->sin.sin_addr, peer->bgp->vrf_id))
			peer->shared_network = true;
		else
			peer->shared_network = false;
	}

	/* IPv6 connection, fetch and store IPv4 local address if any. */
	if (local->sa.sa_family == AF_INET6) {
		struct interface *direct = NULL;

		/* IPv4 nexthop. */
		ret = if_get_ipv4_address(ifp, &nexthop->v4);
		if (!ret && peer->local_id.s_addr != INADDR_ANY)
			nexthop->v4 = peer->local_id;

		/* Global address*/
		if (!IN6_IS_ADDR_LINKLOCAL(&local->sin6.sin6_addr)) {
			memcpy(&nexthop->v6_global, &local->sin6.sin6_addr,
			       IPV6_MAX_BYTELEN);

			/* If directly connected set link-local address. */
			direct = if_lookup_by_ipv6(&remote->sin6.sin6_addr,
						   remote->sin6.sin6_scope_id,
						   peer->bgp->vrf_id);
			if (direct)
				v6_ll_avail = if_get_ipv6_local(
					ifp, &nexthop->v6_local);
			/*
			 * It's fine to not have a v6 LL when using
			 * update-source loopback/vrf
			 */
			if (!v6_ll_avail && if_is_loopback(ifp))
				v6_ll_avail = true;
			else if (!v6_ll_avail) {
				flog_warn(
					EC_BGP_NO_LL_ADDRESS_AVAILABLE,
					"Interface: %s does not have a v6 LL address associated with it, waiting until one is created for it",
					ifp->name);
			}
		} else
		/* Link-local address. */
		{
			ret = if_get_ipv6_global(ifp, &nexthop->v6_global);

			/* If there is no global address.  Set link-local
			   address as
			   global.  I know this break RFC specification... */
			/* In this scenario, the expectation for interop is that
			 * the
			 * network admin would use a route-map to specify the
			 * global
			 * IPv6 nexthop.
			 */
			if (!ret)
				memcpy(&nexthop->v6_global,
				       &local->sin6.sin6_addr,
				       IPV6_MAX_BYTELEN);
			/* Always set the link-local address */
			memcpy(&nexthop->v6_local, &local->sin6.sin6_addr,
			       IPV6_MAX_BYTELEN);
		}

		if (IN6_IS_ADDR_LINKLOCAL(&local->sin6.sin6_addr)
		    || if_lookup_by_ipv6(&remote->sin6.sin6_addr,
					 remote->sin6.sin6_scope_id,
					 peer->bgp->vrf_id))
			peer->shared_network = true;
		else
			peer->shared_network = false;
	}

	if (shared_network_original != peer->shared_network)
		bgp_peer_bfd_update_source(peer);

	/* If we have identified the local interface, there is no error for now.
	 */
	return v6_ll_avail;
}

static struct in6_addr *
bgp_path_info_to_ipv6_nexthop(struct bgp_path_info *path, ifindex_t *ifindex)
{
	struct in6_addr *nexthop = NULL;

	/* Only global address nexthop exists. */
	if (path->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL
	    || path->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL) {
		nexthop = &path->attr->mp_nexthop_global;
		if (IN6_IS_ADDR_LINKLOCAL(nexthop))
			*ifindex = path->attr->nh_ifindex;
	}

	/* If both global and link-local address present. */
	if (path->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL
	    || path->attr->mp_nexthop_len
		       == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) {
		/* Check if route-map is set to prefer global over link-local */
		if (CHECK_FLAG(path->attr->nh_flags,
			       BGP_ATTR_NH_MP_PREFER_GLOBAL)) {
			nexthop = &path->attr->mp_nexthop_global;
			if (IN6_IS_ADDR_LINKLOCAL(nexthop))
				*ifindex = path->attr->nh_ifindex;
		} else {
			/* Workaround for Cisco's nexthop bug.  */
			if (IN6_IS_ADDR_UNSPECIFIED(&path->attr->mp_nexthop_global) &&
			    path->peer->connection->su_remote &&
			    path->peer->connection->su_remote->sa.sa_family == AF_INET6) {
				nexthop = &path->peer->connection->su_remote->sin6.sin6_addr;
				if (IN6_IS_ADDR_LINKLOCAL(nexthop) && path->peer->nexthop.ifp)
					*ifindex = path->peer->nexthop.ifp->ifindex;
			} else {
				nexthop = &path->attr->mp_nexthop_local;
				if (IN6_IS_ADDR_LINKLOCAL(nexthop))
					*ifindex = path->attr->nh_lla_ifindex;
			}
		}
	}

	return nexthop;
}

static bool bgp_table_map_apply(struct route_map *map, const struct prefix *p,
				struct bgp_path_info *path)
{
	route_map_result_t ret;

	ret = route_map_apply(map, p, path);
	bgp_attr_flush(path->attr);
	bgp_attr_extra_discard(path->attr);

	if (ret != RMAP_DENYMATCH)
		return true;

	if (bgp_debug_zebra(p)) {
		if (p->family == AF_INET) {
			zlog_debug(
				"Zebra rmap deny: IPv4 route %pFX nexthop %pI4",
				p, &path->attr->nexthop);
		}
		if (p->family == AF_INET6) {
			ifindex_t ifindex;
			struct in6_addr *nexthop;

			nexthop = bgp_path_info_to_ipv6_nexthop(path, &ifindex);
			zlog_debug(
				"Zebra rmap deny: IPv6 route %pFX nexthop %pI6",
				p, nexthop);
		}
	}
	return false;
}

static struct event *bgp_tm_thread_connect;
static bool bgp_tm_status_connected;
static bool bgp_tm_chunk_obtained;
#define BGP_FLOWSPEC_TABLE_CHUNK 100000
static uint32_t bgp_tm_min, bgp_tm_max, bgp_tm_chunk_size;
struct bgp *bgp_tm_bgp;

static void bgp_zebra_tm_connect(struct event *t)
{
	struct zclient *zc;
	int delay = 10, ret = 0;

	zc = EVENT_ARG(t);
	if (bgp_tm_status_connected && zc->sock > 0)
		delay = 60;
	else {
		bgp_tm_status_connected = false;
		ret = tm_table_manager_connect(zc);
	}
	if (ret < 0) {
		flog_err(EC_BGP_ZEBRA_SEND, "Error connecting to table manager!");
		bgp_tm_status_connected = false;
	} else {
		if (!bgp_tm_status_connected) {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug(
					"Connecting to table manager. Success");
		}
		bgp_tm_status_connected = true;
		if (!bgp_tm_chunk_obtained) {
			if (bgp_zebra_get_table_range(zc, bgp_tm_chunk_size,
						      &bgp_tm_min,
						      &bgp_tm_max) >= 0) {
				bgp_tm_chunk_obtained = true;
				/* parse non installed entries */
				bgp_zebra_announce_table(bgp_tm_bgp, AFI_IP, SAFI_FLOWSPEC);
			}
		}
	}
	event_add_timer(bm->master, bgp_zebra_tm_connect, zc, delay,
			&bgp_tm_thread_connect);
}

bool bgp_zebra_tm_chunk_obtained(void)
{
	return bgp_tm_chunk_obtained;
}

uint32_t bgp_zebra_tm_get_id(void)
{
	static int table_id;

	if (!bgp_tm_chunk_obtained)
		return ++table_id;
	return bgp_tm_min++;
}

void bgp_zebra_init_tm_connect(struct bgp *bgp)
{
	int delay = 1;

	/* if already set, do nothing
	 */
	if (bgp_tm_thread_connect != NULL)
		return;
	bgp_tm_status_connected = false;
	bgp_tm_chunk_obtained = false;
	bgp_tm_min = bgp_tm_max = 0;
	bgp_tm_chunk_size = BGP_FLOWSPEC_TABLE_CHUNK;
	bgp_tm_bgp = bgp;
	event_add_timer(bm->master, bgp_zebra_tm_connect, bgp_zclient_sync, delay,
			&bgp_tm_thread_connect);
}

int bgp_zebra_get_table_range(struct zclient *zc, uint32_t chunk_size,
			      uint32_t *start, uint32_t *end)
{
	int ret;

	if (!bgp_tm_status_connected)
		return -1;
	ret = tm_get_table_chunk(zc, chunk_size, start, end);
	if (ret < 0) {
		flog_err(EC_BGP_TABLE_CHUNK,
			 "BGP: Error getting table chunk %u", chunk_size);
		return -1;
	}
	zlog_info("BGP: Table Manager returns range from chunk %u is [%u %u]",
		 chunk_size, *start, *end);
	return 0;
}

static bool update_ipv4nh_for_route_install(int nh_othervrf, struct bgp *nh_bgp,
					    struct in_addr *nexthop,
					    struct attr *attr, bool is_evpn,
					    struct zapi_nexthop *api_nh)
{
	struct bgp_route_evpn *bre = bgp_attr_get_evpn_overlay(attr);

	api_nh->gate.ipv4 = *nexthop;
	api_nh->vrf_id = nh_bgp->vrf_id;

	/* Need to set fields appropriately for EVPN routes imported into
	 * a VRF (which are programmed as onlink on l3-vni SVI) as well as
	 * connected routes leaked into a VRF.
	 */
	if (attr->nh_type == NEXTHOP_TYPE_BLACKHOLE) {
		api_nh->type = attr->nh_type;
		api_nh->bh_type = attr->bh_type;
	} else if (is_evpn) {
		/*
		 * If the nexthop is EVPN overlay index gateway IP,
		 * treat the nexthop as NEXTHOP_TYPE_IPV4
		 * Else, mark the nexthop as onlink.
		 */
		if (bre && bre->type == OVERLAY_INDEX_GATEWAY_IP)
			api_nh->type = NEXTHOP_TYPE_IPV4;
		else {
			api_nh->type = NEXTHOP_TYPE_IPV4_IFINDEX;
			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN);
			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_ONLINK);
			api_nh->ifindex = nh_bgp->l3vni_svi_ifindex;
		}
	} else if (nh_othervrf && api_nh->gate.ipv4.s_addr == INADDR_ANY) {
		api_nh->type = NEXTHOP_TYPE_IFINDEX;
		api_nh->ifindex = attr->nh_ifindex;
	} else
		api_nh->type = NEXTHOP_TYPE_IPV4;

	return true;
}

static bool update_ipv6nh_for_route_install(int nh_othervrf, struct bgp *nh_bgp,
					    struct in6_addr *nexthop,
					    ifindex_t ifindex,
					    struct bgp_path_info *pi,
					    struct bgp_path_info *best_pi,
					    bool is_evpn,
					    struct zapi_nexthop *api_nh)
{
	struct attr *attr;
	struct bgp_route_evpn *bre;

	attr = pi->attr;
	api_nh->vrf_id = nh_bgp->vrf_id;
	bre = bgp_attr_get_evpn_overlay(attr);

	if (attr->nh_type == NEXTHOP_TYPE_BLACKHOLE) {
		api_nh->type = attr->nh_type;
		api_nh->bh_type = attr->bh_type;
	} else if (is_evpn) {
		/*
		 * If the nexthop is EVPN overlay index gateway IP,
		 * treat the nexthop as NEXTHOP_TYPE_IPV4
		 * Else, mark the nexthop as onlink.
		 */
		if (bre && bre->type == OVERLAY_INDEX_GATEWAY_IP)
			api_nh->type = NEXTHOP_TYPE_IPV6;
		else {
			api_nh->type = NEXTHOP_TYPE_IPV6_IFINDEX;
			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN);
			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_ONLINK);
			api_nh->ifindex = nh_bgp->l3vni_svi_ifindex;
		}
	} else if (nh_othervrf) {
		if (IN6_IS_ADDR_UNSPECIFIED(nexthop)) {
			api_nh->type = NEXTHOP_TYPE_IFINDEX;
			api_nh->ifindex = attr->nh_ifindex;
		} else if (IN6_IS_ADDR_LINKLOCAL(nexthop)) {
			if (ifindex == 0)
				return false;
			api_nh->type = NEXTHOP_TYPE_IPV6_IFINDEX;
			api_nh->ifindex = ifindex;
		} else {
			api_nh->type = NEXTHOP_TYPE_IPV6;
			api_nh->ifindex = 0;
		}
	} else {
		if (IN6_IS_ADDR_LINKLOCAL(nexthop)) {
			if (pi == best_pi
			    && attr->mp_nexthop_len
				       == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL)
				if (pi->peer->nexthop.ifp)
					ifindex =
						pi->peer->nexthop.ifp->ifindex;
			if (!ifindex) {
				if (pi->peer->conf_if) {
					if (pi->peer->ifp)
						ifindex = pi->peer->ifp->ifindex;
				} else if (pi->peer->ifname)
					ifindex = ifname2ifindex(
						pi->peer->ifname,
						pi->peer->bgp->vrf_id);
				else if (pi->peer->nexthop.ifp)
					ifindex =
						pi->peer->nexthop.ifp->ifindex;
			}

			if (ifindex == 0)
				return false;
			api_nh->type = NEXTHOP_TYPE_IPV6_IFINDEX;
			api_nh->ifindex = ifindex;
		} else {
			api_nh->type = NEXTHOP_TYPE_IPV6;
			api_nh->ifindex = 0;
		}
	}
	/* api_nh structure has union of gate and bh_type */
	if (nexthop && api_nh->type != NEXTHOP_TYPE_BLACKHOLE)
		api_nh->gate.ipv6 = *nexthop;

	return true;
}

static bool bgp_zebra_use_nhop_weighted(struct bgp *bgp, struct bgp_path_info *bpi,
					uint64_t *nh_weight)
{
	/* zero link-bandwidth and link-bandwidth not present are treated
	 * as the same situation.
	 */
	uint64_t link_bw = bgp_path_info_get_link_bw(bpi);

	if (!link_bw) {
		/* the only situations should be if we're either told
		 * to skip or use default weight.
		 */
		if (bgp->lb_handling == BGP_LINK_BW_SKIP_MISSING)
			return false;
		*nh_weight = BGP_ZEBRA_DEFAULT_NHOP_WEIGHT;
	} else
		*nh_weight = link_bw;

	return true;
}

static void bgp_zebra_announce_parse_nexthop(struct bgp_path_info *info, const struct prefix *p,
					     struct bgp *bgp, struct zapi_route *api,
					     unsigned int *valid_nh_count, afi_t afi, safi_t safi,
					     uint32_t *nhg_id, uint32_t *metric, route_tag_t *tag,
					     bool *allow_recursion,
					     enum bgp_wecmp_behavior do_wt_ecmp)
{
	struct zapi_nexthop *api_nh;
	int nh_family;
	struct bgp_path_info *mpinfo;
	struct bgp *bgp_orig;
	struct attr local_attr;
	struct bgp_path_info local_info;
	struct bgp_path_info *mpinfo_cp = &local_info;
	mpls_label_t *labels;
	uint8_t num_labels = 0;
	mpls_label_t nh_label;
	int nh_othervrf = 0;
	bool nh_updated = false;
	uint32_t ttl = 0;
	uint32_t bos = 0;
	uint32_t exp = 0;

	struct bgp_route_evpn *bre = NULL;

	/*
	 * vrf leaking support (will have only one nexthop)
	 */
	if (info->extra && info->extra->vrfleak && info->extra->vrfleak->bgp_orig)
		nh_othervrf = 1;

	/* EVPN MAC-IP routes are installed with a L3 NHG id */
	if (nhg_id && bgp_evpn_path_es_use_nhg(bgp, info, nhg_id)) {
		mpinfo = NULL;
		zapi_route_set_nhg_id(api, nhg_id);
	} else {
		mpinfo = info;
	}

	for (; mpinfo; mpinfo = bgp_path_info_mpath_next(mpinfo)) {
		uint64_t nh_weight;
		bool is_evpn;
		bool is_parent_evpn;

		if (*valid_nh_count >= multipath_num)
			break;

		*mpinfo_cp = *mpinfo;
		nh_weight = 0;

		/* Get nexthop address-family */
		if (p->family == AF_INET &&
		    !BGP_ATTR_MP_NEXTHOP_LEN_IP6(mpinfo_cp->attr))
			nh_family = AF_INET;
		else if (p->family == AF_INET6 ||
			 (p->family == AF_INET &&
			  BGP_ATTR_MP_NEXTHOP_LEN_IP6(mpinfo_cp->attr)))
			nh_family = AF_INET6;
		else
			continue;

		/* If processing for weighted ECMP, determine the next hop's
		 * weight. Based on user setting, we may skip the next hop
		 * in some situations.
		 */
		if (do_wt_ecmp == BGP_WECMP_BEHAVIOR_LINK_BW) {
			if (!bgp_zebra_use_nhop_weighted(bgp, mpinfo, &nh_weight))
				continue;
		} else if (do_wt_ecmp == BGP_WECMP_BEHAVIOR_NNHN_COUNT) {
			if (bgp_attr_exists(mpinfo->attr, BGP_ATTR_NHC))
				nh_weight = bgp_nhc_nnhn_count(bgp_attr_get_nhc(mpinfo->attr));
		}
		api_nh = &api->nexthops[*valid_nh_count];

		zapi_nexthop_init(api_nh);

		api_nh->srte_color = bgp_path_info_get_srte_color(info);

		if (bgp_debug_zebra(&api->prefix)) {
			if (BGP_PATH_INFO_NUM_LABELS(mpinfo)) {
				zlog_debug("%s: p=%pFX, bgp_is_valid_label: %d, num_labels: %d",
					   __func__, p,
					   bgp_is_valid_label(&mpinfo->extra->labels->label[0]),
					   BGP_PATH_INFO_NUM_LABELS(mpinfo));
			} else {
				zlog_debug("%s: p=%pFX, no label", __func__, p);
			}
		}

		if (bgp->table_map[afi][safi].name) {
			/* Copy info and attributes, so the route-map
			   apply doesn't modify the BGP route info. */
			bgp_attr_dup_into(&local_attr, mpinfo->attr);
			mpinfo_cp->attr = &local_attr;
			if (!bgp_table_map_apply(bgp->table_map[afi][safi].map,
						 p, mpinfo_cp))
				continue;

			/* metric/tag is only allowed to be
			 * overridden on 1st nexthop */
			if (mpinfo == info) {
				if (metric)
					*metric = bgp_med_value(mpinfo_cp->attr, bgp);
				if (tag)
					*tag = mpinfo_cp->attr->tag;
			}
		}

		BGP_ORIGINAL_UPDATE(bgp_orig, mpinfo, bgp);

		is_parent_evpn = is_route_parent_evpn(mpinfo);

		/*
		 * SRv6 VRF IRB: Type-2 MAC+IP route imported from EVPN table
		 * into a VRF with SRv6 L3 service.  The parent is EVPN but we
		 * must install using SRv6 encap (not MPLS/EVPN-label path),
		 * so clear is_parent_evpn to let the SRv6 nexthop block fire.
		 */
		struct bgp_attr_srv6_service *srv6_l3service_irb =
			bgp_attr_get_srv6_l3service(mpinfo_cp->attr);
		bool is_srv6_vrf_irb = is_parent_evpn && srv6_l3service_irb &&
				       !IN6_IS_ADDR_UNSPECIFIED(&srv6_l3service_irb->sid);
		if (is_srv6_vrf_irb)
			is_parent_evpn = false;

		if (nh_family == AF_INET) {
			nh_updated = update_ipv4nh_for_route_install(
				nh_othervrf, bgp_orig,
				&mpinfo_cp->attr->nexthop, mpinfo_cp->attr,
				is_parent_evpn, api_nh);
		} else {
			ifindex_t ifindex = IFINDEX_INTERNAL;
			struct in6_addr *nexthop;

			nexthop = bgp_path_info_to_ipv6_nexthop(mpinfo_cp,
								&ifindex);

			if (!nexthop)
				nh_updated = update_ipv4nh_for_route_install(
					nh_othervrf, bgp_orig,
					&mpinfo_cp->attr->nexthop,
					mpinfo_cp->attr, is_parent_evpn,
					api_nh);
			else
				nh_updated = update_ipv6nh_for_route_install(
					nh_othervrf, bgp_orig, nexthop, ifindex,
					mpinfo, info, is_parent_evpn, api_nh);
		}

		/* SRv6 VRF IRB: the SID nexthop lives in the default VRF's
		 * IPv6 table, not in the tenant VRF -- force resolution there.
		 */
		if (is_srv6_vrf_irb)
			api_nh->vrf_id = VRF_DEFAULT;

		is_evpn = !!CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN);
		bre = bgp_attr_get_evpn_overlay(mpinfo->attr);

		/* Did we get proper nexthop info to update zebra? */
		if (!nh_updated)
			continue;

		/* Allow recursion if it is a multipath group with both
		 * eBGP and iBGP paths.
		 */
		if (allow_recursion && !*allow_recursion &&
		    CHECK_FLAG(bgp->flags, BGP_FLAG_PEERTYPE_MULTIPATH_RELAX) &&
		    (mpinfo->peer->sort == BGP_PEER_IBGP ||
		     mpinfo->peer->sort == BGP_PEER_CONFED))
			*allow_recursion = true;

		num_labels = BGP_PATH_INFO_NUM_LABELS(mpinfo);
		labels = num_labels ? mpinfo->extra->labels->label : NULL;

		/* SRv6 VRF IRB: normally suppress MPLS/EVPN label — SRv6 encap
		 * carries the forwarding instruction via seg6_segs below.
		 * Exception: when the attached SID uses the RFC 9252 §4
		 * transposition scheme (transposition_len != 0), the label
		 * field is where the transposed function bits live — it must
		 * survive so the transpose_sid() reconstruction below can run,
		 * otherwise the SID we install into our own kernel FIB would
		 * silently be missing its function bits.
		 */
		if (is_srv6_vrf_irb && srv6_l3service_irb->transposition_len == 0) {
			num_labels = 0;
			labels = NULL;
		}

		/*
		 * The label of a path imported from EVPN is a VNI, which only
		 * goes with an EVPN nexthop. A gateway IP overlay index nexthop
		 * has no label: zebra resolves it through the route to the
		 * gateway, which brings its own encapsulation if it needs one.
		 */
		if (num_labels && (is_evpn || (!is_parent_evpn && bgp_is_valid_label(&labels[0])))) {
			enum lsp_types_t nh_label_type = ZEBRA_LSP_NONE;

			if (is_evpn) {
				nh_label = *bgp_evpn_path_info_labels_get_l3vni(
					labels, num_labels);
				nh_label_type = ZEBRA_LSP_EVPN;

				api_nh->label_num = 1;
				api_nh->labels[0] = nh_label;
			} else {
				uint8_t i;
				int max_elements = MIN(array_size(api_nh->labels),
						       array_size(mpinfo->extra->labels->label));

				api_nh->label_num = num_labels;
				if (api_nh->label_num > max_elements) {
					zlog_warn("%s: too many labels provided for zebra (%d), copying first %d",
						  __func__, num_labels, max_elements);
					api_nh->label_num = max_elements;
				}
				for (i = 0; i < api_nh->label_num; i++) {
					mpls_lse_decode(labels[i], &api_nh->labels[i], &ttl, &exp,
							&bos);
				}
			}

			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_LABEL);
			api_nh->label_type = nh_label_type;
		}

		if (is_evpn && !(bre && bre->type == OVERLAY_INDEX_GATEWAY_IP))
			memcpy(&api_nh->rmac, bgp_attr_get_rmac(mpinfo->attr),
			       sizeof(struct ethaddr));

		api_nh->weight = nh_weight;

		struct bgp_attr_srv6_vpn *vpn_tmp = bgp_attr_get_srv6_vpn(mpinfo->attr);
		struct bgp_attr_srv6_service *srv6_l3service =
			bgp_attr_get_srv6_l3service(mpinfo->attr);

		if (((srv6_l3service && !sid_zero_ipv6(&srv6_l3service->sid)) ||
		     (vpn_tmp && !sid_zero_ipv6(&vpn_tmp->sid))) &&
		    !is_evpn) {
			struct in6_addr *sid_tmp = srv6_l3service ? (&srv6_l3service->sid)
								  : (&vpn_tmp->sid);

			memcpy(&api_nh->seg6_segs[0], sid_tmp,
			       sizeof(api_nh->seg6_segs[0]));
			api_nh->srv6_encap_behavior = bgp_orig->srv6_encap_behavior;

			/* The L3 Service TLV's transposed function travels in
			 * the L3 label slot, which bgp_evpn_path_info_labels_get_l3vni()
			 * already defines for this codebase: the last label.
			 * Type-5 and plain VPN carry one label, so that is
			 * label[0]; a Type-2 carries two and label[0] is the
			 * mandatory L2/EVI label, so the function is in
			 * label[1]. Reading label[0] unconditionally would
			 * splice the EVI label into the SID as if it were
			 * function bits.
			 */
			mpls_label_t *l3_label_slot =
				bgp_evpn_path_info_labels_get_l3vni(labels, num_labels);

			if (srv6_l3service && l3_label_slot && bgp_is_valid_label(l3_label_slot) &&
			    srv6_l3service->transposition_len != 0) {
				mpls_lse_decode(*l3_label_slot, &nh_label, &ttl, &exp, &bos);

				if (nh_label < MPLS_LABEL_UNRESERVED_MIN) {
					if (bgp_debug_zebra(&api->prefix))
						zlog_debug(
							"skip invalid SRv6 routes: transposition scheme is used, but label is too small");
					continue;
				}

				transpose_sid(&api_nh->seg6_segs[0], nh_label,
					      srv6_l3service->transposition_offset,
					      srv6_l3service->transposition_len,
					      BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL);
			}

			api_nh->seg_num = 1;
			SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_SEG6);
		}

		(*valid_nh_count)++;
	}
}

static void bgp_debug_zebra_nh(struct zapi_route *api)
{
	int i;
	int nh_family;
	char nh_buf[INET6_ADDRSTRLEN];
	char eth_buf[ETHER_ADDR_STRLEN + 7] = { '\0' };
	char buf1[ETHER_ADDR_STRLEN];
	/* strlen("label ") + 8 chars per label + '/' or '\0' for each label */
	char label_buf[6 + BGP_MAX_LABEL_DIGITS];
	char segs_buf[256];
	struct zapi_nexthop *api_nh;
	int count;

	count = api->nexthop_num;
	for (i = 0; i < count; i++) {
		api_nh = &api->nexthops[i];
		switch (api_nh->type) {
		case NEXTHOP_TYPE_IFINDEX:
			nh_buf[0] = '\0';
			break;
		case NEXTHOP_TYPE_IPV4:
		case NEXTHOP_TYPE_IPV4_IFINDEX:
			nh_family = AF_INET;
			inet_ntop(nh_family, &api_nh->gate, nh_buf,
				  sizeof(nh_buf));
			break;
		case NEXTHOP_TYPE_IPV6:
		case NEXTHOP_TYPE_IPV6_IFINDEX:
			nh_family = AF_INET6;
			inet_ntop(nh_family, &api_nh->gate, nh_buf,
				  sizeof(nh_buf));
			break;
		case NEXTHOP_TYPE_BLACKHOLE:
			strlcpy(nh_buf, "blackhole", sizeof(nh_buf));
			break;
		default:
			/* Note: add new nexthop case */
			assert(0);
			break;
		}

		label_buf[0] = '\0';
		eth_buf[0] = '\0';
		segs_buf[0] = '\0';
		if (CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_LABEL) &&
		    !CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN)) {
			int label_len;
			int j;

			label_len = snprintf(label_buf, sizeof(label_buf), "label %u",
					     api_nh->labels[0]);

			for (j = 1; j < api_nh->label_num; j++) {
				label_len += snprintf(label_buf + label_len,
						      sizeof(label_buf) - label_len, "/%u",
						      api_nh->labels[j]);
			}
		}
		if (CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_SEG6) &&
		    !CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN)) {
			snprintfrr(segs_buf, sizeof(segs_buf), "segs %pI6", &api_nh->seg6_segs[0]);
		}
		if (CHECK_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN) &&
		    !is_zero_mac(&api_nh->rmac))
			snprintf(eth_buf, sizeof(eth_buf), " RMAC %s",
				 prefix_mac2str(&api_nh->rmac, buf1,
						sizeof(buf1)));
		zlog_debug("  nhop [%d]: %s if %u VRF %u wt %" PRIu64
			   " %s %s %s",
			   i + 1, nh_buf, api_nh->ifindex, api_nh->vrf_id,
			   api_nh->weight, label_buf, segs_buf, eth_buf);
	}
}

enum zclient_send_status bgp_zebra_announce_actual(struct bgp_dest *dest,
						   struct bgp_path_info *info, struct bgp *bgp)
{
	struct bgp_path_info *bpi_ultimate;
	struct zapi_route api;
	unsigned int valid_nh_count = 0;
	bool allow_recursion = false;
	uint8_t distance;
	struct peer *peer;
	uint32_t metric;
	route_tag_t tag;
	uint32_t nhg_id = 0;
	struct bgp_table *table = bgp_dest_table(dest);
	const struct prefix *p = bgp_dest_get_prefix(dest);
	enum bgp_wecmp_behavior do_wt_ecmp = BGP_WECMP_BEHAVIOR_NONE;

	if (table->safi == SAFI_FLOWSPEC) {
		bgp_pbr_update_entry(bgp, p, info, table->afi, table->safi,
				     true);
		return ZCLIENT_SEND_SUCCESS;
	}

	zapi_route_init(&api);

	/* Make Zebra API structure. */
	api.vrf_id = bgp->vrf_id;
	api.type = ZEBRA_ROUTE_BGP;
	api.safi = table->safi;
	api.prefix = *p;
	SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);

	peer = info->peer;

	if (info->type == ZEBRA_ROUTE_BGP) {
		bpi_ultimate = bgp_get_imported_bpi_ultimate(info);
		peer = bpi_ultimate->peer;
	}

	tag = info->attr->tag;

	if (peer->sort == BGP_PEER_IBGP || peer->sort == BGP_PEER_CONFED
	    || info->sub_type == BGP_ROUTE_AGGREGATE) {
		SET_FLAG(api.flags, ZEBRA_FLAG_IBGP);
		SET_FLAG(api.flags, ZEBRA_FLAG_ALLOW_RECURSION);
	}

	if ((peer->sort == BGP_PEER_EBGP && peer->ttl != BGP_DEFAULT_TTL)
	    || CHECK_FLAG(peer->flags, PEER_FLAG_DISABLE_CONNECTED_CHECK)
	    || CHECK_FLAG(bgp->flags, BGP_FLAG_DISABLE_NH_CONNECTED_CHK))

		allow_recursion = true;

	if (info->attr->rmap_table_id) {
		SET_FLAG(api.message, ZAPI_MESSAGE_TABLEID);
		api.tableid = info->attr->rmap_table_id;
	}

	if (bgp_path_info_get_srte_color(info))
		SET_FLAG(api.message, ZAPI_MESSAGE_SRTE);

	/* Metric is currently based on the best-path only */
	metric = info->attr->med;

	/* Determine if we're doing weighted ECMP or not */
	do_wt_ecmp = bgp_path_info_mpath_chkwtd(bgp, dest);
	bgp_zebra_announce_parse_nexthop(info, p, bgp, &api, &valid_nh_count, table->afi,
					 table->safi, &nhg_id, &metric, &tag, &allow_recursion,
					 do_wt_ecmp);

	/*
	 * No usable nexthop is left (e.g. the table-map denied every path).
	 * Withdraw the route instead of sending an ADD without nexthops:
	 * zebra rejects such an ADD, logs a warning and keeps the previously
	 * installed route, which then stays stale in the RIB/FIB.
	 */
	if (!valid_nh_count && !nhg_id)
		return bgp_zebra_withdraw_actual(dest, info, bgp);

	if (do_wt_ecmp == BGP_WECMP_BEHAVIOR_USE_RECURSIVE_VALUE)
		SET_FLAG(api.flags, ZEBRA_FLAG_USE_RECURSIVE_WEIGHT);

	if (CHECK_FLAG(bm->flags, BM_FLAG_SEND_EXTRA_DATA_TO_ZEBRA)) {
		struct bgp_zebra_opaque bzo = {};
		const char *reason =
			bgp_path_selection_reason2str(dest->reason);

		strlcpy(bzo.aspath, info->attr->aspath->str,
			sizeof(bzo.aspath));

		if (bgp_attr_exists(info->attr, BGP_ATTR_COMMUNITIES)) {
			char *str =
				bgp_community2alias_str(bgp_attr_get_community(info->attr)->str);

			strlcpy(bzo.community, str, sizeof(bzo.community));
			XFREE(MTYPE_TMP, str);
		}

		if (bgp_attr_exists(info->attr, BGP_ATTR_LARGE_COMMUNITIES)) {
			char *str =
				bgp_community2alias_str(bgp_attr_get_lcommunity(info->attr)->str);

			strlcpy(bzo.lcommunity, str, sizeof(bzo.lcommunity));
			XFREE(MTYPE_TMP, str);
		}

		strlcpy(bzo.selection_reason, reason,
			sizeof(bzo.selection_reason));

		SET_FLAG(api.message, ZAPI_MESSAGE_OPAQUE);
		api.opaque.length = MIN(sizeof(struct bgp_zebra_opaque),
					ZAPI_MESSAGE_OPAQUE_LENGTH);
		memcpy(api.opaque.data, &bzo, api.opaque.length);
	}

	if (allow_recursion)
		SET_FLAG(api.flags, ZEBRA_FLAG_ALLOW_RECURSION);

	/*
	 * When we create an aggregate route we must also
	 * install a Null0 route in the RIB, so overwrite
	 * what was written into api with a blackhole route
	 */
	if (info->sub_type == BGP_ROUTE_AGGREGATE)
		zapi_route_set_blackhole(&api, BLACKHOLE_NULL);
	/* UPA routes with D-bit set get blackhole nexthop */
	else if (CHECK_FLAG(info->flags, BGP_PATH_UPA) &&
		 CHECK_FLAG(info->flags, BGP_PATH_UPA_DROP)) {
		if (BGP_DEBUG(upa, UPA))
			zlog_debug("UPA route %pFX: setting blackhole nexthop (D-bit=1)", p);
		zapi_route_set_blackhole(&api, BLACKHOLE_NULL);
	} else
		api.nexthop_num = valid_nh_count;

	SET_FLAG(api.message, ZAPI_MESSAGE_METRIC);
	api.metric = metric;

	if (tag) {
		SET_FLAG(api.message, ZAPI_MESSAGE_TAG);
		api.tag = tag;
	}

	distance = bgp_distance_apply(p, info, table->afi, table->safi, bgp);
	if (distance) {
		SET_FLAG(api.message, ZAPI_MESSAGE_DISTANCE);
		api.distance = distance;
	}

	if (bgp_debug_zebra(p)) {
		zlog_debug("Tx route add %s (table id %u) %pFX metric %u tag %" ROUTE_TAG_PRI
			   " count %d nhg %d",
			   bgp->name_pretty, api.tableid, &api.prefix,
			   api.metric, api.tag, api.nexthop_num, nhg_id);
		bgp_debug_zebra_nh(&api);

		zlog_debug("%s: %pFX: announcing to zebra (recursion %sset)",
			   __func__, p, (allow_recursion ? "" : "NOT "));
	}

	return zclient_route_send(ZEBRA_ROUTE_ADD, bgp_zclient, &api);
}


/* Announce all routes of a table to zebra */
void bgp_zebra_announce_table(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	/* Don't try to install if we're not connected to Zebra or Zebra doesn't
	 * know of this instance.
	 */
	if (!bgp_install_info_to_zebra(bgp))
		return;

	table = bgp->rib[afi][safi];
	if (!table)
		return;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED) &&
			    bgp_zebra_announce_eligible(pi)) {
				bool is_add = true;

				if (bgp->table_map[afi][safi].name) {
					struct attr local_attr;
					struct bgp_path_info local_info = *pi;

					bgp_attr_dup_into(&local_attr, pi->attr);

					local_info.attr = &local_attr;

					is_add = bgp_table_map_apply(bgp->table_map[afi][safi].map,
								     bgp_dest_get_prefix(dest),
								     &local_info);
				}

				bgp_zebra_route_install(dest, pi, bgp, is_add, NULL, false);
			}
}

/* Announce routes of any bgp subtype of a table to zebra */
void bgp_zebra_announce_table_all_subtypes(struct bgp *bgp, afi_t afi,
					   safi_t safi)
{
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	if (!bgp_install_info_to_zebra(bgp))
		return;

	table = bgp->rib[afi][safi];
	if (!table)
		return;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED) &&
			    pi->type == ZEBRA_ROUTE_BGP)
				bgp_zebra_route_install(dest, pi, bgp, true,
							NULL, false);
}

enum zclient_send_status bgp_zebra_withdraw_actual(struct bgp_dest *dest,
						   struct bgp_path_info *info,
						   struct bgp *bgp)
{
	struct zapi_route api;
	struct peer *peer;
	struct bgp_table *table = bgp_dest_table(dest);
	const struct prefix *p = bgp_dest_get_prefix(dest);

	if (table->safi == SAFI_FLOWSPEC) {
		peer = info->peer;
		bgp_pbr_update_entry(peer->bgp, p, info, table->afi,
				     table->safi, false);
		return ZCLIENT_SEND_SUCCESS;
	}

	zapi_route_init(&api);
	api.vrf_id = bgp->vrf_id;
	api.type = ZEBRA_ROUTE_BGP;
	api.safi = table->safi;
	api.prefix = *p;

	if (info->attr->rmap_table_id) {
		SET_FLAG(api.message, ZAPI_MESSAGE_TABLEID);
		api.tableid = info->attr->rmap_table_id;
	}

	if (bgp_debug_zebra(p))
		zlog_debug("Tx route delete %s (table id %u) %pFX",
			   bgp->name_pretty, api.tableid, &api.prefix);

	return zclient_route_send(ZEBRA_ROUTE_DELETE, bgp_zclient, &api);
}

/*
 * Walk the new Fifo list one by one and invoke bgp_zebra_announce/withdraw
 * to install/withdraw the routes to zebra.
 *
 * If status = ZCLIENT_SEND_SUCCESS (Buffer empt)y i.e. Zebra is free to
 * receive more incoming data, then pick the next item on the list and
 * continue processing.
 *
 * If status = ZCLIENT_SEND_BUFFERED (Buffer pending) i.e. Zebra is busy,
 * break and bail out of the function because once at some point when zebra
 * is free, a callback is triggered which inturn call this same function and
 * continue processing items on list.
 */
#define ZEBRA_ANNOUNCEMENTS_LIMIT 1000

/* Prefer underlay / early-processed routes: drain early FIFO before default. */
static struct bgp_bp_install_node *bgp_zebra_announce_pop_priority(void)
{
	struct bgp_bp_install_node *inode;

	inode = zebra_announce_pop(&bm->zebra_announce_early_head);
	if (!inode)
		inode = zebra_announce_pop(&bm->zebra_announce_head);
	return inode;
}

static void bgp_zebra_announce_inode_requeue(struct bgp_bp_install_node *inode, bool want_early)
{
	if (inode->early_queue == want_early)
		return;
	if (inode->early_queue) {
		zebra_announce_del(&bm->zebra_announce_early_head, inode);
		zebra_announce_add_tail(&bm->zebra_announce_head, inode);
	} else {
		zebra_announce_del(&bm->zebra_announce_head, inode);
		zebra_announce_add_tail(&bm->zebra_announce_early_head, inode);
	}
	inode->early_queue = want_early;
}

static void bgp_handle_route_announcements_to_zebra(struct event *e)
{
	bool is_evpn = false;
	uint32_t count = 0;
	struct bgp_bp_install_node *inode = NULL;
	struct bgp_dest *dest = NULL;
	struct bgp_table *table = NULL;
	enum zclient_send_status status = ZCLIENT_SEND_SUCCESS;
	bool install;
	const struct prefix_evpn *evp = NULL;

	while (count < ZEBRA_ANNOUNCEMENTS_LIMIT) {
		is_evpn = false;

		inode = bgp_zebra_announce_pop_priority();

		if (!inode)
			break;

		if (inode->type != BGP_BP_INSTALL_ROUTE) {
			XFREE(MTYPE_BGP_BP_INSTALL_NODE, inode);
			count++;
			continue;
		}
		dest = inode->ptr;

		table = bgp_dest_table(dest);
		assert(table->bgp->zebra_announce_queue_cnt > 0);
		table->bgp->zebra_announce_queue_cnt--;
		install = CHECK_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_INSTALL);
		if (table->afi == AFI_L2VPN && table->safi == SAFI_EVPN) {
			is_evpn = true;
			evp = (const struct prefix_evpn *)bgp_dest_get_prefix(
				dest);
		}

		if (bgp_debug_zebra(bgp_dest_get_prefix(dest))) {
			struct bgp_debug_vrf dv = bgp_debug_vrf_get(table->bgp);

			zlog_debug("BGP %s%s route (%s:%u:%u)%pBD with dest %p and flags 0x%x to zebra",
				   install ? "announcing" : "withdrawing",
				   is_evpn ? " evpn" : " ", dv.name, dv.id, dv.table_id, dest,
				   dest, dest->flags);
		}

		if (install) {
			if (is_evpn)
				status =
					evpn_zebra_install(table->bgp,
							   dest->za_vpn,
							   (const struct prefix_evpn
								    *)
								   bgp_dest_get_prefix(
									   dest),
							   dest->za_bgp_pi);
			else
				status = bgp_zebra_announce_actual(dest,
								   dest->za_bgp_pi,
								   table->bgp);
			UNSET_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_INSTALL);
		} else {
			if (is_evpn)
				status = evpn_zebra_uninstall(
					table->bgp, dest->za_vpn,
					(const struct prefix_evpn *)
						bgp_dest_get_prefix(dest),
					dest->za_bgp_pi, false);
			else
				status = bgp_zebra_withdraw_actual(dest,
								   dest->za_bgp_pi,
								   table->bgp);

			UNSET_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_DELETE);
		}

		if (is_evpn && status == ZCLIENT_SEND_FAILURE)
			flog_err(EC_BGP_EVPN_FAIL,
				 "%s (%u): Failed to %s EVPN %pFX %s route in VNI %u",
				 vrf_id_to_name(table->bgp->vrf_id),
				 table->bgp->vrf_id,
				 install ? "install" : "uninstall", evp,
				 evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE
					 ? "MACIP"
					 : "IMET",
				 dest->za_vpn->vni);

		bgp_path_info_unlock(dest->za_bgp_pi);
		dest->za_bgp_pi = NULL;
		dest->za_vpn = NULL;
		dest->za_inode = NULL;
		bgp_dest_unlock_node(dest);
		XFREE(MTYPE_BGP_BP_INSTALL_NODE, inode);

		if (status == ZCLIENT_SEND_BUFFERED)
			break;

		count++;
	}

	if (status != ZCLIENT_SEND_BUFFERED &&
	    (zebra_announce_count(&bm->zebra_announce_early_head) ||
	     zebra_announce_count(&bm->zebra_announce_head)))
		event_add_event(bm->master,
				bgp_handle_route_announcements_to_zebra, NULL,
				0, &bm->t_bgp_zebra_route);
}

/*
 * Callback function invoked when zclient_flush_data() receives a BUFFER_EMPTY
 * i.e. zebra is free to receive more incoming data.
 */
static void bgp_zebra_buffer_write_ready(void)
{
	bgp_handle_route_announcements_to_zebra(NULL);
}

void bgp_zebra_update_fib_install_pending(struct bgp_dest *dest, struct bgp *bgp, bool install)
{
	/*
	 * BGP is installing this route and bgp has been configured
	 * to suppress announcements until the route has been installed
	 * let's set the fact that we expect this route to be installed
	 */
	if (install) {
		if (BGP_SUPPRESS_FIB_ENABLED(bgp)) {
			bgp_dest_increment_gr_fib_install_pending_count(dest);
			SET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
		}
	} else {
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
	}
}

/*
 * Drop any pending announce queue work for dest.  Callers that send dest to
 * zebra directly use this so a later queue drain cannot replace that update
 * with the older path saved in za_bgp_pi.
 */
void bgp_zebra_announce_cancel(struct bgp_dest *dest)
{
	struct bgp_bp_install_node *inode = dest->za_inode;

	if (!inode)
		return;

	if (inode->early_queue)
		zebra_announce_del(&bm->zebra_announce_early_head, inode);
	else
		zebra_announce_del(&bm->zebra_announce_head, inode);
	bgp_dest_table(dest)->bgp->zebra_announce_queue_cnt--;

	UNSET_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_INSTALL);
	UNSET_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_DELETE);
	bgp_path_info_unlock(dest->za_bgp_pi);
	dest->za_bgp_pi = NULL;
	dest->za_vpn = NULL;
	dest->za_inode = NULL;
	XFREE(MTYPE_BGP_BP_INSTALL_NODE, inode);
	bgp_dest_unlock_node(dest);
}

/*
 * BGP is now keeping a list of dests with the dest having a pointer
 * to the bgp_path_info that it will be working on.
 * Here is the sequence of events that should happen:
 *
 *  Current State      New State       Action
 *  -------------      ---------       ------
 *      ----           Install         Place dest on list, save pi, mark
 *                                     as going to be installed
 *      ----           Withdrawal      Place dest on list, save pi, mark
 *                                     as going to be deleted
 *
 *    Install          Install         Leave dest on list, release old pi,
 *                                     save new pi, mark as going to be
 *                                     Installed
 *    Install          Withdrawal      Leave dest on list, release old pi,
 *                                     save new pi, mark as going to be
 *                                     withdrawan, remove install flag
 *
 *    Withdrawal       Install         Leave dest on list, release old pi,
 *                                     save new pi, mark as going to be
 *                                     installed.
 *    Withdrawal       Withdrawal      Leave dest on list, release old pi,
 *                                     save new pi, mark as going to be
 *                                     withdrawn.
 */
void bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *info,
			     struct bgp *bgp, bool install, struct bgpevpn *vpn,
			     bool is_sync)
{
	bool is_evpn = false;
	struct bgp_bp_install_node *inode = NULL;
	struct bgp_table *table = NULL;

	table = bgp_dest_table(dest);
	if (table && table->afi == AFI_L2VPN && table->safi == SAFI_EVPN)
		is_evpn = true;

	/*
	 * BGP is installing this route and bgp has been configured
	 * to suppress announcements until the route has been installed
	 * let's set the fact that we expect this route to be installed
	 */
	if (install) {
		if (BGP_SUPPRESS_FIB_ENABLED(bgp) && !is_evpn) {
			/*
			 * If the dest has already been installed at some point
			 * in time, we know that it is safe to immediately send
			 * the route to peers since they have a path toward us
			 * As such let's just let normal mechanisms fly
			 *
			 * Skip for EVPN: MACIP routes are installed via
			 * ZEBRA_REMOTE_MACIP_ADD which does not send a FIB
			 * install ack back to BGP, so the pending count
			 * would never decrement to zero.
			 */
			if (!CHECK_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED)) {
				bgp_dest_increment_gr_fib_install_pending_count(dest);
				SET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
			}
		}

		if (bgp->main_zebra_update_hold && !is_evpn)
			return;
	} else {
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
	}

	/*
	 * Don't try to install if we're not connected to Zebra or Zebra doesn't
	 * know of this instance.
	 */
	if (!bgp_install_info_to_zebra(bgp) && !is_evpn)
		return;

	if (!CHECK_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_INSTALL) &&
	    !CHECK_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_DELETE)) {
		bool want_early = CHECK_FLAG(dest->flags, BGP_NODE_ZEBRA_ANNOUNCE_EARLY);

		assert(!dest->za_inode);
		inode = XCALLOC(MTYPE_BGP_BP_INSTALL_NODE, sizeof(*inode));
		inode->type = BGP_BP_INSTALL_ROUTE;
		inode->ptr = dest;
		inode->early_queue = want_early;
		if (want_early)
			zebra_announce_add_tail(&bm->zebra_announce_early_head, inode);
		else
			zebra_announce_add_tail(&bm->zebra_announce_head, inode);
		bgp->zebra_announce_queue_cnt++;
		/*
		 * If neither flag is set and za_bgp_pi is not set then it is a bug
		 */
		assert(!dest->za_bgp_pi);
		bgp_path_info_lock(info);
		bgp_dest_lock_node(dest);
		dest->za_inode = inode;
		dest->za_bgp_pi = info;
	} else if (CHECK_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_INSTALL)) {
		assert(dest->za_inode);
		assert(dest->za_bgp_pi);
		bgp_zebra_announce_inode_requeue(dest->za_inode,
						 CHECK_FLAG(dest->flags,
							    BGP_NODE_ZEBRA_ANNOUNCE_EARLY));
		bgp_path_info_unlock(dest->za_bgp_pi);
		bgp_path_info_lock(info);
		dest->za_bgp_pi = info;
	} else if (CHECK_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_DELETE)) {
		assert(dest->za_inode);
		assert(dest->za_bgp_pi);
		bgp_zebra_announce_inode_requeue(dest->za_inode,
						 CHECK_FLAG(dest->flags,
							    BGP_NODE_ZEBRA_ANNOUNCE_EARLY));
		bgp_path_info_unlock(dest->za_bgp_pi);
		bgp_path_info_lock(info);
		dest->za_bgp_pi = info;
	}

	if (is_evpn) {
		dest->za_vpn = vpn;
		dest->za_is_sync = is_sync;
	}

	if (install) {
		UNSET_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_DELETE);
		SET_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_INSTALL);
	} else {
		UNSET_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_INSTALL);
		SET_FLAG(dest->flags, BGP_NODE_SCHEDULE_FOR_DELETE);
	}

	event_add_event(bm->master, bgp_handle_route_announcements_to_zebra,
			NULL, 0, &bm->t_bgp_zebra_route);
}

/* Withdraw all entries in a BGP instances RIB table from Zebra */
void bgp_zebra_withdraw_table_all_subtypes(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_dest *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	if (!bgp_install_info_to_zebra(bgp))
		return;

	table = bgp->rib[afi][safi];
	if (!table)
		return;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED)
			    && (pi->type == ZEBRA_ROUTE_BGP))
				bgp_zebra_route_install(dest, pi, bgp, false,
							NULL, false);
		}
	}
}

struct bgp_redist *bgp_redist_lookup(struct bgp *bgp, afi_t afi, uint8_t type,
				     unsigned short instance)
{
	struct list *red_list;
	struct listnode *node;
	struct bgp_redist *red;

	red_list = bgp->redist[afi][type];
	if (!red_list)
		return (NULL);

	for (ALL_LIST_ELEMENTS_RO(red_list, node, red))
		if (red->instance == instance)
			return red;

	return NULL;
}

struct bgp_redist *bgp_redist_add(struct bgp *bgp, afi_t afi, uint8_t type,
				  unsigned short instance)
{
	struct list *red_list;
	struct bgp_redist *red;

	red = bgp_redist_lookup(bgp, afi, type, instance);
	if (red)
		return red;

	if (!bgp->redist[afi][type])
		bgp->redist[afi][type] = list_new();

	red_list = bgp->redist[afi][type];
	red = XCALLOC(MTYPE_BGP_REDIST, sizeof(struct bgp_redist));
	red->instance = instance;

	listnode_add(red_list, red);

	return red;
}

static void bgp_redist_del(struct bgp *bgp, afi_t afi, uint8_t type,
			   unsigned short instance)
{
	struct bgp_redist *red;

	red = bgp_redist_lookup(bgp, afi, type, instance);

	if (red) {
		listnode_delete(bgp->redist[afi][type], red);
		XFREE(MTYPE_BGP_REDIST, red);
		if (!bgp->redist[afi][type]->count)
			list_delete(&bgp->redist[afi][type]);
	}
}

/* Other routes redistribution into BGP. */
int bgp_redistribute_set(struct bgp *bgp, afi_t afi, int type,
			 unsigned short instance, bool changed)
{
	/* If redistribute options are changed call
	 * bgp_redistribute_unreg() to reset the option and withdraw
	 * the routes
	 */
	if (changed)
		bgp_redistribute_unreg(bgp, afi, type, instance);

	/* Return if already redistribute flag is set. */
	if (instance) {
		if (type == ZEBRA_ROUTE_TABLE_DIRECT) {
			/*
			 * When redistribution type is `table-direct` the
			 * instance means `table identification`.
			 *
			 * `table_id` support 32bit integers, however since
			 * `instance` is being overloaded to `table_id` it
			 * will only be possible to use the first 65535
			 * entries.
			 *
			 * Also the ZAPI must also support `int`
			 * (see `zebra_redistribute_add`).
			 */
			struct redist_table_direct table = {
				.table_id = instance,
				.vrf_id = bgp->vrf_id,
			};
			if (redist_lookup_table_direct(&bgp_zclient->mi_redist[afi][type],
						       &table) != NULL)
				return CMD_WARNING;

			redist_add_table_direct(&bgp_zclient->mi_redist[afi][type], &table);
		} else {
			if (redist_check_instance(&bgp_zclient->mi_redist[afi][type], instance))
				return CMD_WARNING;

			redist_add_instance(&bgp_zclient->mi_redist[afi][type], instance);
		}
	} else {
		if (vrf_bitmap_check(&bgp_zclient->redist[afi][type], bgp->vrf_id))
			return CMD_WARNING;

#ifdef ENABLE_BGP_VNC
		if (EVPN_ENABLED(bgp) && type == ZEBRA_ROUTE_VNC_DIRECT) {
			vnc_export_bgp_enable(
				bgp, afi); /* only enables if mode bits cfg'd */
		}
#endif

		vrf_bitmap_set(&bgp_zclient->redist[afi][type], bgp->vrf_id);
	}

	/*
	 * Don't try to register if we're not connected to Zebra or Zebra
	 * doesn't know of this instance.
	 *
	 * When we come up later well resend if needed.
	 */
	if (!bgp_install_info_to_zebra(bgp))
		return CMD_SUCCESS;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Tx redistribute add %s afi %d %s %d",
			   bgp->name_pretty, afi, zebra_route_string(type),
			   instance);

	/* Send distribute add message to zebra. */
	zebra_redistribute_send(ZEBRA_REDISTRIBUTE_ADD, bgp_zclient, afi, type,
				instance, bgp->vrf_id);

	return CMD_SUCCESS;
}

int bgp_redistribute_resend(struct bgp *bgp, afi_t afi, int type,
			    unsigned short instance)
{
	/* Don't try to send if we're not connected to Zebra or Zebra doesn't
	 * know of this instance.
	 */
	if (!bgp_install_info_to_zebra(bgp))
		return -1;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Tx redistribute del/add %s afi %d %s %d",
			   bgp->name_pretty, afi, zebra_route_string(type),
			   instance);

	/* Send distribute add message to zebra. */
	zebra_redistribute_send(ZEBRA_REDISTRIBUTE_DELETE, bgp_zclient, afi, type,
				instance, bgp->vrf_id);
	zebra_redistribute_send(ZEBRA_REDISTRIBUTE_ADD, bgp_zclient, afi, type,
				instance, bgp->vrf_id);

	return 0;
}

/* Redistribute with route-map specification.  */
bool bgp_redistribute_rmap_set(struct bgp_redist *red, const char *name,
			       struct route_map *route_map)
{
	if (red->rmap.name && (strcmp(red->rmap.name, name) == 0))
		return false;

	XFREE(MTYPE_ROUTE_MAP_NAME, red->rmap.name);
	/* Decrement the count for existing routemap and
	 * increment the count for new route map.
	 */
	route_map_counter_decrement(red->rmap.map);
	red->rmap.name = XSTRDUP(MTYPE_ROUTE_MAP_NAME, name);
	red->rmap.map = route_map;
	route_map_counter_increment(red->rmap.map);

	return true;
}

/* Unset redistribute route-map configuration. */
bool bgp_redistribute_rmap_unset(struct bgp_redist *red)
{
	if (!red->rmap.name)
		return false;

	XFREE(MTYPE_ROUTE_MAP_NAME, red->rmap.name);
	route_map_counter_decrement(red->rmap.map);
	red->rmap.map = NULL;

	return true;
}

/* Core function to set or unset redistribution metric. */
static bool bgp_redistribute_metric_set_core(struct bgp *bgp, struct bgp_redist *red, afi_t afi,
					     int type, uint32_t metric, bool set)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	if (set) {
		if (red->redist_metric_flag && red->redist_metric == metric)
			return false;
		red->redist_metric_flag = 1;
		red->redist_metric = metric;
	} else {
		if (!red->redist_metric_flag)
			return false;
		red->redist_metric_flag = 0;
		red->redist_metric = 0;
	}

	for (dest = bgp_table_top(bgp->rib[afi][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (pi->sub_type == BGP_ROUTE_REDISTRIBUTE
			    && pi->type == type
			    && pi->instance == red->instance) {
				struct attr *old_attr;
				struct attr new_attr;

				bgp_attr_dup_into(&new_attr, pi->attr);
				new_attr.med = red->redist_metric;
				old_attr = pi->attr;
				pi->attr = bgp_attr_intern(&new_attr);
				bgp_attr_unintern(&old_attr);

				bgp_path_info_set_flag(dest, pi,
						       BGP_PATH_ATTR_CHANGED);
				bgp_process(bgp, dest, pi, afi, SAFI_UNICAST);
			}
		}
	}

	return true;
}

/* Set redistribution metric. */
bool bgp_redistribute_metric_set(struct bgp *bgp, struct bgp_redist *red, afi_t afi, int type,
				 uint32_t metric)
{
	return bgp_redistribute_metric_set_core(bgp, red, afi, type, metric, true);
}

/* Unset redistribution metric. */
bool bgp_redistribute_metric_unset(struct bgp *bgp, struct bgp_redist *red, afi_t afi, int type)
{
	return bgp_redistribute_metric_set_core(bgp, red, afi, type, 0, false);
}

/* Unset redistribution.  */
int bgp_redistribute_unreg(struct bgp *bgp, afi_t afi, int type,
			   unsigned short instance)
{
	struct bgp_redist *red;

	red = bgp_redist_lookup(bgp, afi, type, instance);
	if (!red)
		return CMD_SUCCESS;

	/* Return if zebra connection is disabled. */
	if (instance) {
		if (type == ZEBRA_ROUTE_TABLE_DIRECT) {
			struct redist_table_direct table = {
				.table_id = instance,
				.vrf_id = bgp->vrf_id,
			};
			if (redist_lookup_table_direct(&bgp_zclient->mi_redist[afi][type], &table) ==
			    NULL)
				return CMD_WARNING;

			redist_del_table_direct(&bgp_zclient->mi_redist[afi][type], &table);
		} else {
			if (!redist_check_instance(&bgp_zclient->mi_redist[afi][type], instance))
				return CMD_WARNING;

			redist_del_instance(&bgp_zclient->mi_redist[afi][type], instance);
		}
	} else {
		if (!vrf_bitmap_check(&bgp_zclient->redist[afi][type], bgp->vrf_id))
			return CMD_WARNING;
		vrf_bitmap_unset(&bgp_zclient->redist[afi][type], bgp->vrf_id);
	}

	if (bgp_install_info_to_zebra(bgp)) {
		/* Send distribute delete message to zebra. */
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("Tx redistribute del %s afi %d %s %d",
				   bgp->name_pretty, afi,
				   zebra_route_string(type), instance);
		zebra_redistribute_send(ZEBRA_REDISTRIBUTE_DELETE, bgp_zclient, afi,
					type, instance, bgp->vrf_id);
	}

	/* Withdraw redistributed routes from current BGP's routing table. */
	bgp_redistribute_withdraw(bgp, afi, type, instance);

	return CMD_SUCCESS;
}

/* Unset redistribution.  */
static void _bgp_redistribute_unset(struct bgp *bgp, afi_t afi, int type,
				    unsigned short instance)
{
	struct bgp_redist *red;

/*
 * vnc and vpn->vrf checks must be before red check because
 * they operate within bgpd irrespective of zebra connection
 * status. red lookup fails if there is no zebra connection.
 */
#ifdef ENABLE_BGP_VNC
	if (EVPN_ENABLED(bgp) && type == ZEBRA_ROUTE_VNC_DIRECT) {
		vnc_export_bgp_disable(bgp, afi);
	}
#endif

	red = bgp_redist_lookup(bgp, afi, type, instance);
	if (!red)
		return;

	bgp_redistribute_unreg(bgp, afi, type, instance);

	/* Unset route-map. */
	XFREE(MTYPE_ROUTE_MAP_NAME, red->rmap.name);
	route_map_counter_decrement(red->rmap.map);
	red->rmap.map = NULL;

	/* Unset metric. */
	red->redist_metric_flag = 0;
	red->redist_metric = 0;

	bgp_redist_del(bgp, afi, type, instance);
}

void bgp_redistribute_unset(struct bgp *bgp, afi_t afi, int type,
			    unsigned short instance)
{
	struct listnode *node, *nnode;
	struct bgp_redist *red;

	if ((type != ZEBRA_ROUTE_TABLE && type != ZEBRA_ROUTE_TABLE_DIRECT) ||
	    instance != 0)
		return _bgp_redistribute_unset(bgp, afi, type, instance);

	/* walk over instance */
	if (!bgp->redist[afi][type])
		return;

	for (ALL_LIST_ELEMENTS(bgp->redist[afi][type], node, nnode, red))
		_bgp_redistribute_unset(bgp, afi, type, red->instance);
}

void bgp_redistribute_redo(struct bgp *bgp)
{
	afi_t afi;
	int i;
	struct list *red_list;
	struct listnode *node;
	struct bgp_redist *red;

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		for (i = 0; i < ZEBRA_ROUTE_MAX; i++) {

			red_list = bgp->redist[afi][i];
			if (!red_list)
				continue;

			for (ALL_LIST_ELEMENTS_RO(red_list, node, red)) {
				bgp_redistribute_resend(bgp, afi, i,
							red->instance);
			}
		}
	}
}

void bgp_zclient_reset(void)
{
	zclient_reset(bgp_zclient);
}

void bgp_zebra_update_srv6_encap_routes(struct bgp *bgp, afi_t afi, struct bgp *from_bgp, bool add)
{
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	if (!bgp_install_info_to_zebra(bgp))
		return;

	table = bgp->rib[afi][SAFI_UNICAST];
	if (!table)
		return;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!CHECK_FLAG(pi->flags, BGP_PATH_SELECTED) || pi->type != ZEBRA_ROUTE_BGP)
				continue;

			struct bgp_attr_srv6_vpn *vpn = bgp_attr_get_srv6_vpn(pi->attr);
			struct bgp_attr_srv6_service *srv6_l3service =
				bgp_attr_get_srv6_l3service(pi->attr);

			if ((srv6_l3service && !sid_zero_ipv6(&srv6_l3service->sid)) ||
			    (vpn && !sid_zero_ipv6(&vpn->sid)))
				bgp_zebra_route_install(dest, pi, bgp, add, NULL, false);
		}
	}
}

/* Register this instance with Zebra. Invoked upon connect (for
 * default instance) and when other VRFs are learnt (or created and
 * already learnt).
 */
void bgp_zebra_instance_register(struct bgp *bgp)
{
	/* Don't try to register if we're not connected to Zebra */
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Registering %s", bgp->name_pretty);

	/* Register for router-id, interfaces, redistributed routes. */
	zclient_send_reg_requests(bgp_zclient, bgp->vrf_id);

	/*
	 * For EVPN instance, register to learn about VNIs, if appropriate,
	 * and give the BUM handling of the VNIs it knows (zebra reconnects).
	 * The VNI registration is shared by both transport enables
	 * (advertise-all-vni / advertise-srv6-evpn) -> gate on EVPN_ENABLED.
	 */
	if (EVPN_ENABLED(bgp)) {
		bgp_zebra_advertise_all_vni(bgp, 1);
		bgp_evpn_flood_control_send_all(bgp);
	}
	bgp_zebra_dup_addr_detection(bgp);

	bgp_nht_register_nexthops(bgp);

	/*
	 * Request SRv6 locator information from Zebra, if SRv6 is enabled
	 * and a locator is configured for this BGP instance.
	 */
	if (bgp->ls_info && bgp->ls_info->enable_distribution)
		bgp_zebra_srv6_manager_get_locator(NULL);
	else if (bgp_srv6_locator_is_configured(bgp) && !bgp_srv6_locator_lookup(NULL, bgp))
		bgp_zebra_srv6_manager_get_locator(bgp->srv6_locator_name);
}

/* Deregister this instance with Zebra. Invoked upon the instance
 * being deleted (default or VRF) and it is already registered.
 */
void bgp_zebra_instance_deregister(struct bgp *bgp)
{
	/* Don't try to deregister if we're not connected to Zebra */
	if (bgp_zclient->sock < 0)
		return;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Deregistering %s", bgp->name_pretty);

	if (!bm->terminating && bgp->present_zebra_gr_state == ZEBRA_GR_ENABLE)
		bgp_zebra_send_capabilities(bgp, true);

	/* For EVPN instance, unregister learning about VNIs, if appropriate. */
	if (EVPN_ENABLED(bgp))
		bgp_zebra_advertise_all_vni(bgp, 0);

	/* Deregister for router-id, interfaces, redistributed routes. */
	zclient_send_dereg_requests(bgp_zclient, bgp->vrf_id);
}

void bgp_zebra_initiate_radv(struct bgp *bgp, struct peer *peer)
{
	uint32_t ra_interval = BGP_UNNUM_DEFAULT_RA_INTERVAL;

	if (CHECK_FLAG(bgp->flags, BGP_FLAG_IPV6_NO_AUTO_RA))
		return;

	/* Don't try to initiate if we're not connected to Zebra */
	if (bgp_zclient->sock < 0)
		return;

	frrtrace(3, frr_bgp, bgp_zebra_radv_operation, 1, bgp->vrf_id, peer->host);
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%u: Initiating RA for peer %s", bgp->vrf_id,
			   peer->host);

	/*
	 * If unnumbered peer (peer->ifp) call thru zapi to start RAs.
	 * If we don't have an ifp pointer, call function to find the
	 * ifps for a numbered enhe peer to turn RAs on.
	 */
	peer->ifp ? zclient_send_interface_radv_req(bgp_zclient, bgp->vrf_id,
						    peer->ifp, 1, ra_interval)
		  : bgp_nht_reg_enhe_cap_intfs(peer);
}

void bgp_zebra_terminate_radv(struct bgp *bgp, struct peer *peer)
{
	/* Don't try to terminate if we're not connected to Zebra */
	if (bgp_zclient->sock < 0)
		return;

	frrtrace(3, frr_bgp, bgp_zebra_radv_operation, 2, bgp->vrf_id, peer->host);
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%u: Terminating RA for peer %s", bgp->vrf_id,
			   peer->host);

	/*
	 * If unnumbered peer (peer->ifp) call thru zapi to stop RAs.
	 * If we don't have an ifp pointer, call function to find the
	 * ifps for a numbered enhe peer to turn RAs off.
	 */
	peer->ifp ? zclient_send_interface_radv_req(bgp_zclient, bgp->vrf_id,
						    peer->ifp, 0, 0)
		  : bgp_nht_dereg_enhe_cap_intfs(peer);
}

int bgp_zebra_advertise_subnet(struct bgp *bgp, int advertise, vni_t vni)
{
	struct stream *s = NULL;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return 0;

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: No zebra instance to talk to, cannot advertise subnet",
				__func__);
		return 0;
	}

	frrtrace(4, frr_bgp, bgp_zebra_evpn_advertise_type, bgp, advertise, vni, 1);
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s, ZEBRA_ADVERTISE_SUBNET, bgp->vrf_id);
	stream_putc(s, advertise);
	stream_putl(s, vni);
	stream_putw_at(s, 0, stream_get_endp(s));

	return zclient_send_message(bgp_zclient);
}

int bgp_zebra_advertise_svi_macip(struct bgp *bgp, int advertise, vni_t vni)
{
	struct stream *s = NULL;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return 0;

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp))
		return 0;

	frrtrace(4, frr_bgp, bgp_zebra_evpn_advertise_type, bgp, advertise, vni, 2);
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s, ZEBRA_ADVERTISE_SVI_MACIP, bgp->vrf_id);
	stream_putc(s, advertise);
	stream_putl(s, vni);
	stream_putw_at(s, 0, stream_get_endp(s));

	return zclient_send_message(bgp_zclient);
}

int bgp_zebra_advertise_gw_macip(struct bgp *bgp, int advertise, vni_t vni)
{
	struct stream *s = NULL;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return 0;

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: No zebra instance to talk to, not installing gw_macip",
				__func__);
		return 0;
	}

	frrtrace(4, frr_bgp, bgp_zebra_evpn_advertise_type, bgp, advertise, vni, 3);
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s, ZEBRA_ADVERTISE_DEFAULT_GW, bgp->vrf_id);
	stream_putc(s, advertise);
	stream_putl(s, vni);
	stream_putw_at(s, 0, stream_get_endp(s));

	return zclient_send_message(bgp_zclient);
}

int bgp_zebra_vxlan_flood_control(struct bgp *bgp, struct bgpevpn *evpn)
{
	struct stream *s;
	vni_t vni = evpn ? evpn->vni : VNI_MAX;
	/* The mode of the VNI as configured, VXLAN_FLOOD_INHERIT_GLOBAL included:
	 * zebra keeps the global mode apart, for the VNIs that inherit it.
	 */
	int flood_control = evpn ? evpn->vxlan_flood_ctrl : bgp->vxlan_flood_ctrl;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return 0;

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: No zebra instance to talk to, not installing all vni",
				__func__);
		return 0;
	}

	frrtrace(2, frr_bgp, bgp_zebra_vxlan_flood_control, bgp, flood_control);
	s = bgp_zclient->obuf;
	stream_reset(s);

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: Setting flood control for vni %u, flood_ctrl %d", __func__, vni,
			   flood_control);

	zclient_create_header(s, ZEBRA_VXLAN_FLOOD_CONTROL, bgp->vrf_id);
	stream_putc(s, flood_control);
	stream_putl(s, vni);
	stream_putw_at(s, 0, stream_get_endp(s));

	return zclient_send_message(bgp_zclient);
}

int bgp_zebra_advertise_all_vni(struct bgp *bgp, int advertise)
{
	struct stream *s;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return 0;

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp))
		return 0;

	frrtrace(4, frr_bgp, bgp_zebra_evpn_advertise_type, bgp, advertise, 0, 4);
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s, ZEBRA_ADVERTISE_ALL_VNI, bgp->vrf_id);
	stream_putc(s, advertise);
	/* Also inform current BUM handling setting. This is really
	 * relevant only when 'advertise' is set.
	 */
	stream_putc(s, bgp->vxlan_flood_ctrl);
	stream_putw_at(s, 0, stream_get_endp(s));

	return zclient_send_message(bgp_zclient);
}

/*
 * The former bgp_zebra_evpn_encap_mode() (ZEBRA_EVPN_ENCAP_MODE) was removed:
 * EVPN encapsulation is now per-EVI (driven by the per-EVI SIDs zebra already
 * reports in ZEBRA_VNI_ADD), so bgpd no longer signals an instance-wide mode.
 */

int bgp_zebra_dup_addr_detection(struct bgp *bgp)
{
	struct stream *s;

	/* Defer DAD updates until configuration loading finishes. */
	if (!bgp->evpn_info || bgp_config_inprocess() || bgp_dad_config_reading)
		return 0;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return 0;

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp))
		return 0;

	frrtrace(1, frr_bgp, bgp_zebra_dup_addr_detection, bgp);
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("dup addr detect %s max_moves %u time %u freeze %s freeze_time %u",
			   bgp->evpn_info->dup_addr_detect ?
			   "enable" : "disable",
			   bgp->evpn_info->dad_max_moves,
			   bgp->evpn_info->dad_time,
			   bgp->evpn_info->dad_freeze ?
			   "enable" : "disable",
			   bgp->evpn_info->dad_freeze_time);

	s = bgp_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_DUPLICATE_ADDR_DETECTION,
			      bgp->vrf_id);
	stream_putl(s, bgp->evpn_info->dup_addr_detect);
	stream_putl(s, bgp->evpn_info->dad_time);
	stream_putl(s, bgp->evpn_info->dad_max_moves);
	stream_putl(s, bgp->evpn_info->dad_freeze);
	stream_putl(s, bgp->evpn_info->dad_freeze_time);
	stream_putw_at(s, 0, stream_get_endp(s));

	return zclient_send_message(bgp_zclient);
}

static int bgp_zebra_config_read_start(struct event_loop *master)
{
	bgp_dad_config_reading = true;
	return 0;
}

static int bgp_zebra_config_read_finish(struct event_loop *master)
{
	struct listnode *node;
	struct bgp *bgp;

	bgp_dad_config_reading = false;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		bgp_zebra_dup_addr_detection(bgp);
	return 0;
}

static int rule_notify_owner(ZAPI_CALLBACK_ARGS)
{
	uint32_t seqno, priority, unique;
	enum zapi_rule_notify_owner note;
	struct bgp_pbr_action *bgp_pbra;
	struct bgp_pbr_rule *bgp_pbr = NULL;
	char ifname[IFNAMSIZ + 1];

	if (!zapi_rule_notify_decode(zclient->ibuf, &seqno, &priority, &unique,
				     ifname, &note))
		return -1;

	bgp_pbra = bgp_pbr_action_rule_lookup(vrf_id, unique);
	if (!bgp_pbra) {
		/* look in bgp pbr rule */
		bgp_pbr = bgp_pbr_rule_lookup(vrf_id, unique);
		if (!bgp_pbr && note != ZAPI_RULE_REMOVED) {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("%s: Fail to look BGP rule (%u)",
					   __func__, unique);
			return 0;
		}
	}

	switch (note) {
	case ZAPI_RULE_FAIL_INSTALL:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received RULE_FAIL_INSTALL", __func__);
		if (bgp_pbra) {
			bgp_pbra->installed = false;
			bgp_pbra->install_in_progress = false;
		} else {
			bgp_pbr->installed = false;
			bgp_pbr->install_in_progress = false;
		}
		break;
	case ZAPI_RULE_INSTALLED:
		if (bgp_pbra) {
			bgp_pbra->installed = true;
			bgp_pbra->install_in_progress = false;
		} else {
			struct bgp_path_info *path;
			struct bgp_path_info_extra *extra;

			bgp_pbr->installed = true;
			bgp_pbr->install_in_progress = false;
			bgp_pbr->action->refcnt++;
			/* link bgp_info to bgp_pbr */
			path = (struct bgp_path_info *)bgp_pbr->path;
			extra = bgp_path_info_extra_get(path);
			if (!extra->flowspec) {
				extra->flowspec =
					XCALLOC(MTYPE_BGP_ROUTE_EXTRA_FS,
						sizeof(struct bgp_path_info_extra_fs));
				extra->flowspec->bgp_fs_iprule = NULL;
				extra->flowspec->bgp_fs_pbr = NULL;
			}
			listnode_add_force(&extra->flowspec->bgp_fs_iprule, bgp_pbr);
		}
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received RULE_INSTALLED", __func__);
		break;
	case ZAPI_RULE_FAIL_REMOVE:
	case ZAPI_RULE_REMOVED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received RULE REMOVED", __func__);
		break;
	}

	return 0;
}

static int ipset_notify_owner(ZAPI_CALLBACK_ARGS)
{
	uint32_t unique;
	enum zapi_ipset_notify_owner note;
	struct bgp_pbr_match *bgp_pbim;

	if (!zapi_ipset_notify_decode(zclient->ibuf,
				      &unique,
				      &note))
		return -1;

	bgp_pbim = bgp_pbr_match_ipset_lookup(vrf_id, unique);
	if (!bgp_pbim) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Fail to look BGP match ( %u, ID %u)",
				   __func__, note, unique);
		return 0;
	}

	switch (note) {
	case ZAPI_IPSET_FAIL_INSTALL:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET_FAIL_INSTALL", __func__);
		bgp_pbim->installed = false;
		bgp_pbim->install_in_progress = false;
		break;
	case ZAPI_IPSET_INSTALLED:
		bgp_pbim->installed = true;
		bgp_pbim->install_in_progress = false;
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET_INSTALLED", __func__);
		break;
	case ZAPI_IPSET_FAIL_REMOVE:
	case ZAPI_IPSET_REMOVED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET REMOVED", __func__);
		break;
	}

	return 0;
}

static int ipset_entry_notify_owner(ZAPI_CALLBACK_ARGS)
{
	uint32_t unique;
	char ipset_name[ZEBRA_IPSET_NAME_SIZE];
	enum zapi_ipset_entry_notify_owner note;
	struct bgp_pbr_match_entry *bgp_pbime;

	if (!zapi_ipset_entry_notify_decode(
				zclient->ibuf,
				&unique,
				ipset_name,
				&note))
		return -1;
	bgp_pbime = bgp_pbr_match_ipset_entry_lookup(vrf_id,
						     ipset_name,
						     unique);
	if (!bgp_pbime) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: Fail to look BGP match entry (%u, ID %u)",
				__func__, note, unique);
		return 0;
	}

	switch (note) {
	case ZAPI_IPSET_ENTRY_FAIL_INSTALL:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET_ENTRY_FAIL_INSTALL",
				   __func__);
		bgp_pbime->installed = false;
		bgp_pbime->install_in_progress = false;
		break;
	case ZAPI_IPSET_ENTRY_INSTALLED:
		{
		struct bgp_path_info *path;
		struct bgp_path_info_extra *extra;

		bgp_pbime->installed = true;
		bgp_pbime->install_in_progress = false;
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET_ENTRY_INSTALLED",
				   __func__);
		/* link bgp_path_info to bpme */
		path = (struct bgp_path_info *)bgp_pbime->path;
		extra = bgp_path_info_extra_get(path);
		if (!extra->flowspec) {
			extra->flowspec =
				XCALLOC(MTYPE_BGP_ROUTE_EXTRA_FS,
					sizeof(struct bgp_path_info_extra_fs));
			extra->flowspec->bgp_fs_iprule = NULL;
			extra->flowspec->bgp_fs_pbr = NULL;
		}
		listnode_add_force(&extra->flowspec->bgp_fs_pbr, bgp_pbime);
		}
		break;
	case ZAPI_IPSET_ENTRY_FAIL_REMOVE:
	case ZAPI_IPSET_ENTRY_REMOVED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPSET_ENTRY_REMOVED",
				   __func__);
		break;
	}
	return 0;
}

static int iptable_notify_owner(ZAPI_CALLBACK_ARGS)
{
	uint32_t unique;
	enum zapi_iptable_notify_owner note;
	struct bgp_pbr_match *bgpm;

	if (!zapi_iptable_notify_decode(
					zclient->ibuf,
					&unique,
					&note))
		return -1;
	bgpm = bgp_pbr_match_iptable_lookup(vrf_id, unique);
	if (!bgpm) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Fail to look BGP iptable (%u %u)",
				   __func__, note, unique);
		return 0;
	}
	switch (note) {
	case ZAPI_IPTABLE_FAIL_INSTALL:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPTABLE_FAIL_INSTALL",
				   __func__);
		bgpm->installed_in_iptable = false;
		bgpm->install_iptable_in_progress = false;
		break;
	case ZAPI_IPTABLE_INSTALLED:
		bgpm->installed_in_iptable = true;
		bgpm->install_iptable_in_progress = false;
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPTABLE_INSTALLED", __func__);
		bgpm->action->refcnt++;
		break;
	case ZAPI_IPTABLE_FAIL_REMOVE:
	case ZAPI_IPTABLE_REMOVED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Received IPTABLE REMOVED", __func__);
		break;
	}
	return 0;
}

/* Process route notification messages from RIB */
static int bgp_zebra_route_notify_owner(int command, struct zclient *zclient,
					zebra_size_t length, vrf_id_t vrf_id)
{
	struct prefix p;
	enum zapi_route_notify_owner note;
	uint32_t table_id;
	afi_t afi;
	safi_t safi;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp *bgp;
	struct bgp_path_info *pi, *new_select = NULL;
	bool can_clear_fib_installed;
	struct bgp_debug_vrf dv = {
		.name = "Unknown",
		.id = VRF_UNKNOWN,
		.table_id = 0,
	};

	if (!zapi_route_notify_decode(zclient->ibuf, &p, &table_id, &note,
				      &afi, &safi)) {
		flog_err(EC_BGP_ZEBRA_MSG_DECODE, "%s : error in msg decode", __func__);
		return -1;
	}

	/* Get the bgp instance */
	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp) {
		flog_err(EC_BGP_INVALID_BGP_INSTANCE,
			 "%s : bgp instance not found vrf %d", __func__,
			 vrf_id);
		return -1;
	}

	/* Find the bgp route node */
	dest = bgp_safi_node_lookup(bgp->rib[afi][safi], safi, &p,
				    &bgp->vrf_prd);
	if (!dest) {
		if (bgp_debug_zebra(&p))
			zlog_debug("%s: %pFX does not exist in the BGP table, nothing to do for %u",
				   __func__, &p, note);
		return -1;
	}

	frrtrace(3, frr_bgp, bgp_zebra_route_notify_owner, note, dest, &p);
	if (bgp_debug_zebra(&p))
		dv = bgp_dest_debug_vrf(dest);

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED)) {
			new_select = pi;
			break;
		}
	}

	/*
	 * A notification for an old BGP path must not clear a redistributed
	 * path's installed state.
	 */
	can_clear_fib_installed = !new_select || bgp_zebra_announce_eligible(new_select);

	switch (note) {
	case ZAPI_ROUTE_INSTALLED:
		/* Clear the flags so that route can be processed */
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
		SET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);
		if (bgp_debug_zebra(&p))
			zlog_debug("route (%s:%u:%u)%pBD : INSTALLED", dv.name, dv.id,
				   dv.table_id, dest);
		/* Advertise the route.
		 * Note: do NOT call bgp_aggregate_increment() here.
		 * The increment already happened in bgp_update() before
		 * bgp_process() was queued; calling it again here would
		 * double-count the route in aggregate->count.
		 */
		if (new_select)
			group_announce_route(bgp, afi, safi, dest, new_select);
		else {
			flog_err(EC_BGP_INVALID_ROUTE,
				 "selected route %pBD not found", dest);

			return -1;
		}
		break;
	case ZAPI_ROUTE_REMOVED:
		/* Route deleted from dataplane, reset the installed flag
		 * so that route can be reinstalled when client sends
		 * route add later
		 */
		if (can_clear_fib_installed)
			UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);

		if (bgp_debug_zebra(&p))
			zlog_debug("route (%s:%u:%u)%pBD: Removed from Fib", dv.name, dv.id,
				   dv.table_id, dest);
		break;
	case ZAPI_ROUTE_FAIL_INSTALL:
		if (bgp_debug_zebra(&p))
			zlog_debug("route: (%s:%u:%u)%pBD Failed to Install into Fib", dv.name,
				   dv.id, dv.table_id, dest);
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
		if (can_clear_fib_installed)
			UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);

		if (new_select)
			group_announce_route(bgp, afi, safi, dest, new_select);
		/* Error will be logged by zebra module */
		break;
	case ZAPI_ROUTE_BETTER_ADMIN_WON:
		if (bgp_debug_zebra(&p))
			zlog_debug("route: (%s:%u:%u)%pBD removed due to better admin won",
				   dv.name, dv.id, dv.table_id, dest);
		bgp_dest_decrement_gr_fib_install_pending_count(dest);
		UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALL_PENDING);
		if (can_clear_fib_installed)
			UNSET_FLAG(dest->flags, BGP_NODE_FIB_INSTALLED);

		if (new_select)
			group_announce_route(bgp, afi, safi, dest, new_select);
		/* Note: do NOT call bgp_aggregate_decrement() here.  The BGP
		 * path is still present in the RIB with BGP_PATH_VALID set;
		 * only the FIB lost to a better admin-distance route.
		 * Aggregate counting tracks BGP RIB presence, not FIB state.
		 * Decrementing here would underflow the count when the route is
		 * later properly withdrawn via bgp_rib_remove().
		 */
		break;
	case ZAPI_ROUTE_REMOVE_FAIL:
		zlog_warn("%s: Route %pBD failure to remove", __func__, dest);
		break;
	}

	return 0;
}

/* this function is used to forge ip rule,
 * - either for iptable/ipset using fwmark id
 * - or for sample ip rule cmd
 */
static void bgp_encode_pbr_rule_action(struct stream *s,
				       struct bgp_pbr_action *pbra,
				       struct bgp_pbr_rule *pbr)
{
	uint8_t fam = AF_INET;
	struct pbr_rule r;

	if (pbra->nh.type == NEXTHOP_TYPE_IPV6)
		fam = AF_INET6;

	/*
	 * Convert to canonical form
	 */
	memset(&r, 0, sizeof(r));
	/* r.seq unused */
	if (pbr)
		r.priority = pbr->priority;

	/* ruleno unused - priority change
	 * ruleno permits distinguishing various FS PBR entries
	 * - FS PBR entries based on ipset/iptables
	 * - FS PBR entries based on iprule
	 * the latter may contain default routing information injected by FS
	 */
	if (pbr)
		r.unique = pbr->unique;
	else
		r.unique = pbra->unique;

	r.family = fam;

	/* filter */

	if (pbr && pbr->flags & MATCH_IP_SRC_SET) {
		SET_FLAG(r.filter.filter_bm, PBR_FILTER_SRC_IP);
		r.filter.src_ip = pbr->src;
	} else {
		/* ??? */
		r.filter.src_ip.family = fam;
	}
	if (pbr && pbr->flags & MATCH_IP_DST_SET) {
		SET_FLAG(r.filter.filter_bm, PBR_FILTER_DST_IP);
		r.filter.dst_ip = pbr->dst;
	} else {
		/* ??? */
		r.filter.dst_ip.family = fam;
	}
	/* src_port, dst_port, pcp, dsfield not used */
	if (!pbr) {
		SET_FLAG(r.filter.filter_bm, PBR_FILTER_FWMARK);
		r.filter.fwmark = pbra->fwmark;
	}

	SET_FLAG(r.action.flags, PBR_ACTION_TABLE); /* always valid */
	r.action.table = pbra->table_id;

	zapi_pbr_rule_encode(s, &r);
}

static void bgp_encode_pbr_ipset_match(struct stream *s,
				  struct bgp_pbr_match *pbim)
{
	stream_putl(s, pbim->unique);
	stream_putl(s, pbim->type);
	stream_putc(s, pbim->family);
	stream_put(s, pbim->ipset_name,
		   ZEBRA_IPSET_NAME_SIZE);
}

static void bgp_encode_pbr_ipset_entry_match(struct stream *s,
				  struct bgp_pbr_match_entry *pbime)
{
	stream_putl(s, pbime->unique);
	/* check that back pointer is not null */
	stream_put(s, pbime->backpointer->ipset_name,
		   ZEBRA_IPSET_NAME_SIZE);

	stream_putc(s, pbime->src.family);
	stream_putc(s, pbime->src.prefixlen);
	stream_put(s, &pbime->src.u.prefix, prefix_blen(&pbime->src));

	stream_putc(s, pbime->dst.family);
	stream_putc(s, pbime->dst.prefixlen);
	stream_put(s, &pbime->dst.u.prefix, prefix_blen(&pbime->dst));

	stream_putw(s, pbime->src_port_min);
	stream_putw(s, pbime->src_port_max);
	stream_putw(s, pbime->dst_port_min);
	stream_putw(s, pbime->dst_port_max);
	stream_putc(s, pbime->proto);
}

static void bgp_encode_pbr_iptable_match(struct stream *s,
					 struct bgp_pbr_action *bpa,
					 struct bgp_pbr_match *pbm)
{
	stream_putl(s, pbm->unique2);

	stream_putl(s, pbm->type);

	stream_putl(s, pbm->flags);

	/* TODO: correlate with what is contained
	 * into bgp_pbr_action.
	 * currently only forward supported
	 */
	if (bpa->nh.type == NEXTHOP_TYPE_BLACKHOLE)
		stream_putl(s, ZEBRA_IPTABLES_DROP);
	else
		stream_putl(s, ZEBRA_IPTABLES_FORWARD);
	stream_putl(s, bpa->fwmark);
	stream_put(s, pbm->ipset_name,
		   ZEBRA_IPSET_NAME_SIZE);
	stream_putc(s, pbm->family);
	stream_putw(s, pbm->pkt_len_min);
	stream_putw(s, pbm->pkt_len_max);
	stream_putw(s, pbm->tcp_flags);
	stream_putw(s, pbm->tcp_mask_flags);
	stream_putc(s, pbm->dscp_value);
	stream_putc(s, pbm->fragment);
	stream_putc(s, pbm->protocol);
	stream_putw(s, pbm->flow_label);
}

/* BGP has established connection with Zebra. */
static void bgp_zebra_connected(struct zclient *zclient)
{
	struct bgp *bgp;
	struct listnode *bnode;
	afi_t afi;
	safi_t safi;

	zclient_num_connects++; /* increment even if not responding */

	/* Send the client registration */
	bfd_client_sendmsg(zclient, ZEBRA_BFD_CLIENT_REGISTER, VRF_DEFAULT);

	/* A restarted zebra has lost any previously installed BGP routes, and a
	 * stable BGP RIB will not re-select unchanged best paths on its own.
	 * Re-register every BGP instance known to zebra and replay its selected
	 * routes so zebra and the kernel FIB are rebuilt. This must cover the
	 * tenant VRF instances too, not just the default instance, or their
	 * routes are lost after a zebra restart.
	 */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, bnode, bgp)) {
		if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp))
			continue;

		bgp_zebra_instance_register(bgp);

		FOREACH_AFI_SAFI (afi, safi) {
			if (!bgp_fibupd_safi(safi))
				continue;

			bgp_zebra_announce_table(bgp, afi, safi);
		}

		BGP_GR_ROUTER_DETECT_AND_SEND_CAPABILITY_TO_ZEBRA(bgp, bgp->peer);
	}

	/* Retry the deferred suppress-fib-pending configuration */
	bgp_zebra_suppress_fib_pending_config_retry();

	/* TODO - What if we have peers and networks configured, do we have to
	 * kick-start them?
	 */
}

/* BGP has lost its connection with Zebra. */
static void bgp_zebra_disconnected(struct zclient *zclient)
{
	struct bgp *bgp;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		/* zebra has lost the SIDs of BGP */
		vpn_leak_zebra_vrf_sids_forget(bgp);
		if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT)
			bgp_srv6_unicast_sids_forget(bgp);

		/* the locators may have changed when zebra is started again */
		srv6_locator_free(bgp->srv6_locator);
		bgp->srv6_locator = NULL;
	}
}

void bgp_zebra_process_remote_routes_for_l2vni(struct event *e)
{
	/*
	 * If we have learnt and retained remote routes (VTEPs, MACs)
	 * for this VNI, install them.
	 */
	install_uninstall_routes_for_vni(NULL, NULL, true);

	/*
	 * If there are VNIs still pending to be processed, schedule them
	 * after a small sleep so that CPU can be used for other purposes.
	 */
	if (zebra_l2_vni_count(&bm->zebra_l2_vni_head))
		event_add_timer_msec(bm->master, bgp_zebra_process_remote_routes_for_l2vni, NULL,
				     20, &bm->t_bgp_zebra_l2_vni);
}

/*
 * The instance an EVPN message from zebra for vrf_id is meant for: none
 * when there is no instance, or when it is a hidden instance ("no router
 * bgp" with a non-empty MPLS-VPN RIB). bgp_delete() dropped the EVPN state
 * of the hidden instance and told zebra to stop advertising for it, but
 * bgp_zebra_instance_deregister() is skipped for a hidden instance and the
 * VRF lookup still resolves to it: zebra keeps delivering the ES and ES-EVI
 * deletes that answer the disable, ES oper changes and whatever the default
 * VRF produces while hidden. Ignore all of it; zebra replays the VNIs, ESs
 * and L3VNIs once advertise-all-vni is configured again.
 */
static struct bgp *bgp_zebra_evpn_instance(vrf_id_t vrf_id)
{
	struct bgp *bgp = bgp_lookup_by_vrf_id(vrf_id);

	if (!bgp || IS_BGP_INSTANCE_HIDDEN(bgp))
		return NULL;
	return bgp;
}

static int bgp_zebra_process_local_es_add(ZAPI_CALLBACK_ARGS)
{
	esi_t esi;
	struct bgp *bgp = NULL;
	struct stream *s = NULL;
	char buf[ESI_STR_LEN];
	struct ipaddr originator_ip = { .ipa_type = IPADDR_V4 };
	uint8_t active;
	uint8_t bypass;
	uint16_t df_pref;

	bgp = bgp_zebra_evpn_instance(vrf_id);
	if (!bgp)
		return 0;

	s = zclient->ibuf;
	stream_get(&esi, s, sizeof(esi_t));
	if (!stream_get_ipaddr(s, &originator_ip)) {
		flog_err(EC_BGP_EVPN_ROUTE_INVALID, "%u: Failed to read originator IP for ESI %s",
			 vrf_id, esi_to_str(&esi, buf, sizeof(buf)));
		return -1;
	}
	active = stream_getc(s);
	df_pref = stream_getw(s);
	bypass = stream_getc(s);

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx add ESI %s originator-ip %pIA active %u df_pref %u %s",
			   esi_to_str(&esi, buf, sizeof(buf)), &originator_ip, active, df_pref,
			   bypass ? "bypass" : "");

	frrtrace(5, frr_bgp, evpn_mh_local_es_add_zrecv, &esi, &originator_ip, active, bypass,
		 df_pref);

	bgp_evpn_local_es_add(bgp, &esi, originator_ip, active, df_pref,
			      !!bypass);

	return 0;
}

static int bgp_zebra_process_local_es_del(ZAPI_CALLBACK_ARGS)
{
	esi_t esi;
	struct bgp *bgp = NULL;
	struct stream *s = NULL;
	char buf[ESI_STR_LEN];

	memset(&esi, 0, sizeof(esi_t));
	bgp = bgp_zebra_evpn_instance(vrf_id);
	if (!bgp)
		return 0;

	s = zclient->ibuf;
	stream_get(&esi, s, sizeof(esi_t));

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx del ESI %s",
				esi_to_str(&esi, buf, sizeof(buf)));

	frrtrace(1, frr_bgp, evpn_mh_local_es_del_zrecv, &esi);

	bgp_evpn_local_es_del(bgp, &esi);

	return 0;
}

static int bgp_zebra_process_local_es_evi(ZAPI_CALLBACK_ARGS)
{
	esi_t esi;
	vni_t vni;
	struct bgp *bgp;
	struct stream *s;
	char buf[ESI_STR_LEN];

	bgp = bgp_zebra_evpn_instance(vrf_id);
	if (!bgp)
		return 0;

	s = zclient->ibuf;
	stream_get(&esi, s, sizeof(esi_t));
	vni = stream_getl(s);

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx %s ESI %s VNI %u",
			   (cmd == ZEBRA_VNI_ADD) ? "add" : "del",
			   esi_to_str(&esi, buf, sizeof(buf)), vni);

	if (cmd == ZEBRA_LOCAL_ES_EVI_ADD) {
		frrtrace(2, frr_bgp, evpn_mh_local_es_evi_add_zrecv, &esi, vni);

		bgp_evpn_local_es_evi_add(bgp, &esi, vni);
	} else {
		frrtrace(2, frr_bgp, evpn_mh_local_es_evi_del_zrecv, &esi, vni);

		bgp_evpn_local_es_evi_del(bgp, &esi, vni);
	}

	return 0;
}

static int bgp_zebra_process_local_l3vni(ZAPI_CALLBACK_ARGS)
{
	int filter = 0;
	vni_t l3vni = 0;
	struct ethaddr svi_rmac, vrr_rmac = {.octet = {0} };
	struct ipaddr originator_ip;
	struct stream *s;
	ifindex_t svi_ifindex;
	bool is_anycast_mac = false;
	struct bgp *bgp;

	/* bgp_evpn_local_l3vni_add() creates the VRF instance when there is
	 * none yet, so only a hidden instance is turned away here.
	 */
	bgp = bgp_lookup_by_vrf_id(vrf_id);
	if (bgp && IS_BGP_INSTANCE_HIDDEN(bgp))
		return 0;

	memset(&svi_rmac, 0, sizeof(svi_rmac));
	memset(&originator_ip, 0, sizeof(originator_ip));
	s = zclient->ibuf;
	l3vni = stream_getl(s);
	if (cmd == ZEBRA_L3VNI_ADD) {
		stream_get(&svi_rmac, s, sizeof(struct ethaddr));
		if (!stream_get_ipaddr(s, &originator_ip)) {
			zlog_err("Unable to read originator ip address from stream");
			return 0;
		}
		stream_get(&filter, s, sizeof(int));
		svi_ifindex = stream_getl(s);
		stream_get(&vrr_rmac, s, sizeof(struct ethaddr));
		is_anycast_mac = stream_getl(s);

		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("Rx L3VNI ADD VRF %s VNI %u Originator-IP %pIA RMAC svi-mac %pEA vrr-mac %pEA filter %s svi-if %u",
				   vrf_id_to_name(vrf_id), l3vni,
				   &originator_ip, &svi_rmac, &vrr_rmac,
				   filter ? "prefix-routes-only" : "none",
				   svi_ifindex);

		frrtrace(8, frr_bgp, evpn_local_l3vni_add_zrecv, l3vni, vrf_id, &svi_rmac,
			 &vrr_rmac, filter, &originator_ip, svi_ifindex, is_anycast_mac);

		bgp_evpn_local_l3vni_add(l3vni, vrf_id, &svi_rmac, &vrr_rmac,
					 &originator_ip, filter, svi_ifindex,
					 is_anycast_mac);
	} else {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("Rx L3VNI DEL VRF %s VNI %u",
				   vrf_id_to_name(vrf_id), l3vni);

		frrtrace(2, frr_bgp, evpn_local_l3vni_del_zrecv, l3vni, vrf_id);

		bgp_evpn_local_l3vni_del(l3vni, vrf_id);
	}

	return 0;
}

static int bgp_zebra_process_local_vni(ZAPI_CALLBACK_ARGS)
{
	struct stream *s;
	vni_t vni;
	struct bgp *bgp;
	struct ipaddr vtep_ip = { .ipa_type = IPADDR_NONE };
	vrf_id_t tenant_vrf_id = VRF_DEFAULT;
	struct in_addr mcast_grp = {INADDR_ANY};
	ifindex_t svi_ifindex = 0;
	/* SRv6 L2 EVPN per-EVI service SIDs + decap oifs (VXLAN-decoupled). */
	bool have_srv6 = false;
	struct in6_addr srv6_dt2u_sid = {};
	struct in6_addr srv6_dt2m_sid = {};
	uint32_t srv6_dt2u_oif = 0;
	uint32_t srv6_dt2m_oif = 0;
	uint8_t srv6_svc_type = 0;
	char srv6_locator_name[SRV6_LOCNAME_SIZE] = {};
	/* Per-EVI locator metadata (VXLAN-decoupled design). */
	bool srv6_loc_meta_valid = false;
	bool srv6_loc_is_usid = false;
	uint8_t srv6_loc_block_len = 0;
	uint8_t srv6_loc_node_len = 0;
	uint8_t srv6_loc_func_len = 0;
	uint8_t srv6_loc_arg_len = 0;

	s = zclient->ibuf;
	vni = stream_getl(s);
	if (cmd == ZEBRA_VNI_ADD) {
		if (!stream_get_ipaddr(s, &vtep_ip)) {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_err("Unable to read VTEP IP address from stream");
			return 0;
		}
		stream_get(&tenant_vrf_id, s, sizeof(vrf_id_t));
		mcast_grp.s_addr = stream_get_ipv4(s);
		stream_get(&svi_ifindex, s, sizeof(ifindex_t));

		/*
		 * SRv6 L2 EVPN per-EVI service block, always appended by zebra
		 * (zeroed for VXLAN EVIs).  Decoded as one unit via the shared
		 * codec; a zero DT2U/DT2M SID means "not an SRv6 EVI".
		 */
		{
			struct zapi_srv6_l2_evi srv6 = {};

			if (zapi_srv6_l2_evi_decode(s, &srv6) == 0) {
				srv6_dt2u_sid = srv6.dt2u_sid;
				srv6_dt2m_sid = srv6.dt2m_sid;
				srv6_dt2u_oif = srv6.dt2u_oif;
				srv6_dt2m_oif = srv6.dt2m_oif;
				srv6_svc_type = srv6.svc_type;
				strlcpy(srv6_locator_name, srv6.locator_name,
					sizeof(srv6_locator_name));
				srv6_loc_meta_valid = srv6.loc_meta_valid;
				srv6_loc_block_len = srv6.loc_block_len;
				srv6_loc_node_len = srv6.loc_node_len;
				srv6_loc_func_len = srv6.loc_func_len;
				srv6_loc_arg_len = srv6.loc_arg_len;
				srv6_loc_is_usid = srv6.loc_is_usid;
				have_srv6 = true;
			}
		}
	}

	bgp = bgp_zebra_evpn_instance(vrf_id);
	if (!bgp)
		return 0;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug(
			"Rx VNI %s VRF %s VNI %u tenant-vrf %s SVI ifindex %u",
			(cmd == ZEBRA_VNI_ADD) ? "add" : "del",
			vrf_id_to_name(vrf_id), vni,
			vrf_id_to_name(tenant_vrf_id), svi_ifindex);

	/* Preserve legacy behavior for VXLAN devices with no explicit local
	 * address: treat IPv4/IPv6 zero as unspecified and use the router-id as
	 * the EVPN VTEP/originator IP.
	 */
	if (cmd == ZEBRA_VNI_ADD && ipaddr_is_zero(&vtep_ip)) {
		if (!have_srv6 || !bgp_evpn_srv6_local_originator(bgp, &vtep_ip)) {
			/*
			 * No established underlay peer yet (or not SRv6): fall
			 * back to the IPv4 router-id, same as before. For SRv6
			 * this is a known-temporary placeholder - it lets the
			 * local MAC/IP dest get created now (so it exists to be
			 * refreshed later), and bgp_evpn_handle_peer_established()
			 * corrects vpn->originator_ip and re-advertises with a
			 * real nexthop once a peer establishes. Suppressing
			 * route creation entirely here (rather than falling
			 * back) was tried and reverted: it left nothing for the
			 * self-heal to find, since update_all_type2_routes()
			 * only refreshes MAC/IP entries that already exist in
			 * vpn->mac_table/ip_table, not ones never created.
			 */
			if (have_srv6)
				zlog_warn("SRv6 L2 EVPN: no local IPv6 BGP session found for VNI %u; falling back to IPv4 router-id as originator, until one establishes",
					  vni);
			ipaddr_set_v4(&vtep_ip, bgp->router_id);
		}
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("Rx VNI add with unspecified VTEP IP, using router-id %pIA",
				   &vtep_ip);
	}

	if (cmd == ZEBRA_VNI_ADD) {
		int ret;

		frrtrace(4, frr_bgp, evpn_local_vni_add_zrecv, vni, &vtep_ip, tenant_vrf_id,
			 mcast_grp);

		ret = bgp_evpn_local_vni_add(bgp, vni, &vtep_ip, tenant_vrf_id, mcast_grp,
					     svi_ifindex);

		/*
		 * SRv6 L2 EVPN (VXLAN-decoupled): stash this EVI's per-EVI
		 * service SIDs + local decap oifs reported by zebra, install
		 * the local End.DT2U/BUM decap routes, and re-originate the
		 * VNI's Type-2/Type-3 routes so they carry the per-EVI SID.
		 */
		/*
		 * Per-EVI encapsulation: zebra reporting SRv6 SIDs (have_srv6) IS the
		 * SRv6 signal for this VNI; the stored SID-valid flags are what
		 * is_vpn_srv6() then keys on.
		 */
		if (have_srv6) {
			struct bgpevpn *vpn = bgp_evpn_lookup_vni(bgp, vni);

			if (vpn) {
				/*
				 * A locator change (A -> B) re-allocates this
				 * EVI's SIDs: zebra frees the old End.DT2U/DT2M
				 * SIDs and ships the new ones in this VNI_ADD.
				 * The local decap routes are keyed by the SID
				 * value (installed via zclient_send_localsid with
				 * the SID as the prefix), so they MUST be removed
				 * while the cache still holds the OLD SIDs -
				 * bgp_evpn_srv6_uninstall_local_decap() deletes
				 * exactly the cached SIDs.  Overwriting first and
				 * only adding the new routes would strand the old
				 * seg6local routes in the kernel/hardware, and a
				 * later reuse of the freed SID would then forward
				 * into this (old) EVI.  Only churn the kernel when
				 * a SID actually changed; an idempotent re-notify
				 * (same SIDs) leaves the installed decap in place.
				 */
				bool dt2u_changed = vpn->srv6_dt2u_sid_valid &&
						    !IPV6_ADDR_SAME(&vpn->srv6_dt2u_sid,
								    &srv6_dt2u_sid);
				bool dt2m_changed = vpn->srv6_dt2m_sid_valid &&
						    !IPV6_ADDR_SAME(&vpn->srv6_dt2m_sid,
								    &srv6_dt2m_sid);

				if (dt2u_changed || dt2m_changed)
					bgp_evpn_srv6_uninstall_local_decap(bgp, vpn,
									    /*keep_cache=*/false);

				vpn->srv6_dt2u_sid = srv6_dt2u_sid;
				vpn->srv6_dt2m_sid = srv6_dt2m_sid;
				vpn->srv6_dt2u_sid_valid = !IN6_IS_ADDR_UNSPECIFIED(&srv6_dt2u_sid);
				vpn->srv6_dt2m_sid_valid = !IN6_IS_ADDR_UNSPECIFIED(&srv6_dt2m_sid);
				vpn->srv6_dt2u_oif = srv6_dt2u_oif;
				vpn->srv6_dt2m_oif = srv6_dt2m_oif;
				vpn->srv6_svc_type = srv6_svc_type;
				strlcpy(vpn->srv6_locator_name, srv6_locator_name,
					sizeof(vpn->srv6_locator_name));
				vpn->srv6_loc_meta_valid = srv6_loc_meta_valid;
				vpn->srv6_loc_is_usid = srv6_loc_is_usid;
				vpn->srv6_loc_block_len = srv6_loc_block_len;
				vpn->srv6_loc_node_len = srv6_loc_node_len;
				vpn->srv6_loc_func_len = srv6_loc_func_len;
				vpn->srv6_loc_arg_len = srv6_loc_arg_len;

				/* Mark as an SRv6 EVI so it is scoped to the
				 * `advertise-srv6-evpn` enable.
				 */
				if (vpn->srv6_dt2u_sid_valid || vpn->srv6_dt2m_sid_valid)
					SET_FLAG(vpn->flags, VNI_FLAG_EVI);

				/*
				 * Best-effort install now; the authoritative
				 * install happens from the sr6/bum-sr6
				 * interface-add hook (bgp_ifp_create), where the
				 * oif is a known, operative interface - installing
				 * on VNI_ADD alone can race the interface-add.
				 */
				bgp_evpn_srv6_install_local_decap(bgp, vpn);
				update_routes_for_vni(bgp, vpn);
			}
		}

		return ret;
	}

	frrtrace(1, frr_bgp, evpn_local_vni_del_zrecv, vni);

	/*
	 * SRv6 L2 EVPN (VXLAN-decoupled): zebra's "no evi N" releases
	 * the per-EVI SID and sends this VNI_DEL, but the local
	 * End.DT2U/BUM decap routes were installed by bgpd via
	 * zclient_send_localsid, so bgpd must remove them here before
	 * the vpn is freed by bgp_evpn_local_vni_del. Otherwise the
	 * seg6local routes linger in the kernel/hardware.
	 */
	struct bgpevpn *vpn = bgp_evpn_lookup_vni(bgp, vni);

	/* per-EVI: uninstall is a no-op for non-SRv6 EVIs */
	if (vpn && is_vpn_srv6(vpn))
		bgp_evpn_srv6_uninstall_local_decap(bgp, vpn, /*keep_cache=*/false);

	return bgp_evpn_local_vni_del(bgp, vni);
}

static int bgp_zebra_process_local_macip(ZAPI_CALLBACK_ARGS)
{
	struct stream *s;
	vni_t vni;
	struct bgp *bgp;
	struct ethaddr mac;
	struct ipaddr ip;
	int ipa_len;
	uint8_t flags = 0;
	uint32_t seqnum = 0;
	int state = 0;
	char buf2[ESI_STR_LEN];
	esi_t esi;

	memset(&ip, 0, sizeof(ip));
	s = zclient->ibuf;
	vni = stream_getl(s);
	stream_get(&mac.octet, s, ETH_ALEN);
	ipa_len = stream_getl(s);
	if (ipa_len != 0 && ipa_len != IPV4_MAX_BYTELEN
	    && ipa_len != IPV6_MAX_BYTELEN) {
		flog_err(EC_BGP_MACIP_LEN,
			 "%u:Recv MACIP %s with invalid IP addr length %d",
			 vrf_id, (cmd == ZEBRA_MACIP_ADD) ? "Add" : "Del",
			 ipa_len);
		return -1;
	}

	if (ipa_len) {
		ip.ipa_type =
			(ipa_len == IPV4_MAX_BYTELEN) ? IPADDR_V4 : IPADDR_V6;
		stream_get(&ip.ip.addr, s, ipa_len);
	}
	if (cmd == ZEBRA_MACIP_ADD) {
		flags = stream_getc(s);
		seqnum = stream_getl(s);
		stream_get(&esi, s, sizeof(esi_t));
	} else {
		state = stream_getl(s);
		memset(&esi, 0, sizeof(esi_t));
	}

	bgp = bgp_zebra_evpn_instance(vrf_id);
	if (!bgp)
		return 0;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug(
			"%u:Recv MACIP %s f 0x%x MAC %pEA IP %pIA VNI %u seq %u state %d ESI %s",
			vrf_id, (cmd == ZEBRA_MACIP_ADD) ? "Add" : "Del", flags,
			&mac, &ip, vni, seqnum, state,
			esi_to_str(&esi, buf2, sizeof(buf2)));

	if (cmd == ZEBRA_MACIP_ADD) {
		frrtrace(6, frr_bgp, evpn_local_macip_add_zrecv, vni, &mac, &ip,
			 flags, seqnum, &esi);

		return bgp_evpn_local_macip_add(bgp, vni, &mac, &ip,
						flags, seqnum, &esi);
	} else {
		frrtrace(4, frr_bgp, evpn_local_macip_del_zrecv, vni, &mac, &ip,
			 state);

		return bgp_evpn_local_macip_del(bgp, vni, &mac, &ip, state);
	}
}

static int bgp_zebra_process_local_ip_prefix(ZAPI_CALLBACK_ARGS)
{
	struct stream *s = NULL;
	struct bgp *bgp_vrf = NULL;
	struct prefix p;

	memset(&p, 0, sizeof(p));
	s = zclient->ibuf;
	stream_get(&p, s, sizeof(struct prefix));

	bgp_vrf = bgp_zebra_evpn_instance(vrf_id);
	if (!bgp_vrf)
		return 0;

	frrtrace(3, frr_bgp, bgp_zebra_process_local_ip_prefix_zrecv, &p, cmd, vrf_id);
	if (bgp_debug_zebra(&p))
		zlog_debug("Recv prefix %pFX %s on vrf %s", &p,
			   (cmd == ZEBRA_IP_PREFIX_ROUTE_ADD) ? "ADD" : "DEL",
			   vrf_id_to_name(vrf_id));

	if (cmd == ZEBRA_IP_PREFIX_ROUTE_ADD) {

		if (p.family == AF_INET)
			bgp_evpn_advertise_type5_route(bgp_vrf, NULL, &p, NULL, AFI_IP,
						       SAFI_UNICAST, 0);
		else
			bgp_evpn_advertise_type5_route(bgp_vrf, NULL, &p, NULL, AFI_IP6,
						       SAFI_UNICAST, 0);

	} else {
		if (p.family == AF_INET)
			bgp_evpn_withdraw_type5_route(bgp_vrf, NULL, &p, AFI_IP, SAFI_UNICAST, 0);
		else
			bgp_evpn_withdraw_type5_route(bgp_vrf, NULL, &p, AFI_IP6, SAFI_UNICAST, 0);
	}
	return 0;
}

extern struct zebra_privs_t bgpd_privs;

static int bgp_ifp_create(struct interface *ifp)
{
	struct bgp *bgp;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Rx Intf add VRF %s IF %s", ifp->vrf->name,
			   ifp->name);

	/* We don't need to check for vrf->bgp link to add this local MAC
	 * to the hash table as the tenant VRF might not have the BGP instance.
	 */
	bgp_mac_add_mac_entry(ifp);

	bgp = ifp->vrf->info;
	if (!bgp)
		return 0;

	bgp_update_interface_nbrs(bgp, ifp, ifp);
	hook_call(bgp_vrf_status_changed, bgp, ifp);

	if (bgp_get_default() && if_is_loopback(ifp)) {
		vpn_leak_zebra_vrf_label_update(bgp, AFI_IP);
		vpn_leak_zebra_vrf_label_update(bgp, AFI_IP6);
		vpn_leak_zebra_vrf_sid_update(bgp, AFI_IP);
		vpn_leak_zebra_vrf_sid_update(bgp, AFI_IP6);
		/* Be careful when changing: this call is also responsible for
		 * processing deferred route leaks when default BGP instance is
		 * created
		 */
		vpn_leak_postchange_all();
	}

	/*
	 * Re-install the L2VPN local SID install whenever either flavor
	 * of sr6 appears, because the discovery loop in
	 * vpn_leak_zebra_vrf_sid_update_per_af() may now find a
	 * better-suited l2dev (e.g., the just-arrived unicast sr6-N
	 * after the BUM bum-sr6-N had been the only candidate).
	 *
	 * Prefix is authoritative - no integer/parity heuristic.
	 */
	bool is_bum_sr6 = (strncmp(ifp->name, "bum-sr6-", strlen("bum-sr6-")) == 0);
	bool is_uni_sr6 = !is_bum_sr6 && (strncmp(ifp->name, "sr6-", strlen("sr6-")) == 0);

	if ((is_bum_sr6 || is_uni_sr6) && bgp_get_default()) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("Rx Intf add %s (%s) - re-installing L2VPN local SID",
				   ifp->name, is_bum_sr6 ? "BUM" : "unicast");

		vpn_leak_zebra_vrf_sid_update(bgp, AFI_L2VPN);
		/*
		 * Install the per-EVI SRv6 decap route on THIS just-added,
		 * operative interface (matched by ifindex), so the oif is
		 * always current and never a stale cached value.
		 */
		bgp_evpn_srv6_install_for_ifindex(bgp, ifp->ifindex, is_bum_sr6);
	}

	if (bgp_get_default())
		bgp_evpn_vpws_on_interface_up(bgp_get_default(), ifp);

	return 0;
}

static int bgp_zebra_process_srv6_locator_chunk(ZAPI_CALLBACK_ARGS)
{
	struct stream *s = NULL;
	struct bgp *bgp = bgp_get_default();
	struct listnode *node;
	struct srv6_locator_chunk *c;
	struct srv6_locator_chunk *chunk;

	if (!bgp)
		return 0;

	chunk = srv6_locator_chunk_alloc();

	s = zclient->ibuf;
	zapi_srv6_locator_chunk_decode(s, chunk);

	if (strcmp(bgp->srv6_locator_name, chunk->locator_name) != 0) {
		flog_err(EC_BGP_SRV6_LOCATOR_MISMATCH, "%s: Locator name unmatch %s:%s", __func__,
			 bgp->srv6_locator_name, chunk->locator_name);
		srv6_locator_chunk_free(&chunk);
		return 0;
	}

	for (ALL_LIST_ELEMENTS_RO(bgp->srv6_locator_chunks, node, c)) {
		if (!prefix_cmp(&c->prefix, &chunk->prefix)) {
			srv6_locator_chunk_free(&chunk);
			return 0;
		}
	}

	listnode_add(bgp->srv6_locator_chunks, chunk);
	vpn_leak_postchange_all();
	return 0;
}

/**
 * Internal function to process an SRv6 locator
 *
 * @param locator The locator to be processed
 */
static int bgp_zebra_process_srv6_locator_internal(struct srv6_locator *locator, struct bgp *bgp)
{
	if (!bgp || !bgp_srv6_locator_is_configured(bgp) || !locator)
		return -1;

	/*
	 * Check if the BGP instance is configured to use the received
	 * locator
	 */
	if (strcmp(bgp->srv6_locator_name, locator->name) != 0)
		return 0;

	zlog_info("%s(%d): %s, Received SRv6 locator %s %pFX, loc-block-len=%u, loc-node-len=%u func-len=%u, arg-len=%u",
		  bgp->name_pretty, bgp->vrf_id, __func__, locator->name, &locator->prefix,
		  locator->block_bits_length, locator->node_bits_length,
		  locator->function_bits_length, locator->argument_bits_length);

	/*
	 * Detect USID flag transition (legacy <-> uSID).
	 *
	 * When the operator adds/removes `behavior usid` + `format usid-f3216`
	 * on an existing locator, the SRV6_LOCATOR_USID flag in the incoming
	 * locator notification differs from the flag stored in the currently
	 * cached bgp->srv6_locator.  VPWS End.DX2 SIDs (bgpd-allocated) must be
	 * released and re-requested from the new function range; per-EVI
	 * DT2U/DT2M SIDs are re-reported by zebra via ZEBRA_VNI_ADD.
	 *
	 * The comparison must happen here, before bgp->srv6_locator is
	 * overwritten, so we can still read the old flags.
	 */
	bool new_usid = CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID);
	bool old_usid;
	bool locator_changed = false;

	if (bgp->srv6_locator)
		/* Normal path: locator still cached (no DEL before ADD). */
		old_usid = CHECK_FLAG(bgp->srv6_locator->flags, SRV6_LOCATOR_USID);
	else
		/* DEL cleared bgp->srv6_locator; no cached mode to compare. */
		old_usid = new_usid;

	/*
	 * Re-advertise gating: only when the locator actually changed.  The
	 * VPWS End.DX2 rebuild on a legacy<->uSID transition is driven from the
	 * SRV6_LOCATOR_ADD handler via the locator cache (independent of
	 * bgp->srv6_locator_name), so a per-VPWS `locator X` is rebuilt even
	 * when no `router bgp` instance binds X.
	 */
	if (old_usid != new_usid)
		locator_changed = true;

	/* Also treat first-time locator install or prefix change as 'changed'. */
	if (!bgp->srv6_locator ||
	    memcmp(&bgp->srv6_locator->prefix, &locator->prefix, sizeof(locator->prefix)) != 0)
		locator_changed = true;


	/* Store the locator in the BGP instance */
	if (bgp->srv6_locator)
		srv6_locator_free(bgp->srv6_locator);

	bgp->srv6_locator = srv6_locator_alloc(locator->name);
	srv6_locator_copy(bgp->srv6_locator, locator);

	/*
	 * Process VPN-to-VRF and VRF-to-VPN leaks to advertise new locator
	 * and SIDs.
	 */
	vpn_leak_postchange_all();
	bgp_srv6_unicast_ensure_afi_sid(bgp, AFI_IP);
	bgp_srv6_unicast_ensure_afi_sid(bgp, AFI_IP6);

	/*
	 * EVPN per-EVI DT2U/DT2M SIDs are allocated by zebra on the VLAN->EVI
	 * binding and reported to bgpd via ZEBRA_VNI_ADD, so no bgpd-side SID
	 * request is needed here.  VPWS End.DX2 per-instance SIDs, however, are
	 * requested by bgpd, so retry them now that the locator is available
	 * (covers a vpws-instance configured before the locator arrived).
	 */
	bgp_evpn_vpws_request_missing_sids(bgp_get_default());

	/*
	 * Re-originate all locally-generated EVPN Type-2 and Type-3 routes so
	 * that the SRv6 endpoint_behavior codepoint in outbound BGP UPDATEs
	 * reflects the current locator state.
	 *
	 * This is needed when the operator toggles `behavior usid` /
	 * `no behavior usid` (or `format usid-f3216` / `no format`) on a
	 * locator that already has live EVPN SIDs: the locator's
	 * SRV6_LOCATOR_USID flag changes and zebra re-reports the per-EVI
	 * SIDs, but the BGP path_info attributes already in the RIB still
	 * carry the old endpoint_behavior codepoint (uDT2U/uDT2M vs
	 * End.DT2U/End.DT2M).
	 * Calling these re-advertise helpers forces a full attribute rebuild
	 * for every locally-originated EVPN route so the correct codepoint
	 * is sent to peers immediately without requiring a `clear bgp *`.
	 *
	 * bgp_get_default() is used because the EVPN VNI hash (vnihash) lives
	 * on the default BGP instance regardless of which instance the locator
	 * update arrived for.
	 */
	if (locator_changed) {
		struct bgp *bgp_evpn = bgp_get_default();

		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("locator changed, re-advertising EVPN T2/T3");
		bgp_evpn_re_advertise_all_type2_routes(bgp_evpn);
		bgp_evpn_re_advertise_all_type3_routes(bgp_evpn);
	}

	return 0;
}

/*
 * Cache of ALL SRv6 locators advertised by zebra (keyed by name).
 *
 * bgpd only binds ONE instance-level locator (bgp->srv6_locator).  The
 * VXLAN-decoupled design, however, uses PER-EVI / per-VPWS locators (e.g.
 * `evi N locator LOC-X`, `vpws ... locator LOC-Y`) that are never the instance
 * locator, so their metadata (prefix + block/node/func/arg lengths + uSID
 * flag) was decoded from ZEBRA_SRV6_LOCATOR_ADD and then thrown away.  That
 * left the SRv6 SID-notify handler unable to resolve the locator a per-EVI /
 * VPWS SID was allocated from, so it dropped the notify ("locator not set")
 * and e.g. VPWS End.DX2 SIDs were never consumed.
 *
 * Keep a lightweight copy of every advertised locator here so the notify
 * handler can resolve by name without requiring an instance locator.
 */
PREDECL_DLIST(srv6loc_cache);

/*
 * struct srv6_locator is a lib type with no intrusive list linkage, so the
 * cache holds these wrappers, each owning one locator copy.
 */
struct bgp_srv6_loc_cache_entry {
	struct srv6loc_cache_item item;
	struct srv6_locator *loc;
};

DECLARE_DLIST(srv6loc_cache, struct bgp_srv6_loc_cache_entry, item);

static struct srv6loc_cache_head bgp_srv6_locator_cache[1];
static bool bgp_srv6_locator_cache_inited;

static struct srv6_locator *bgp_srv6_locator_cache_lookup(const char *name)
{
	struct bgp_srv6_loc_cache_entry *e;

	if (!bgp_srv6_locator_cache_inited || !name || !name[0])
		return NULL;
	frr_each (srv6loc_cache, bgp_srv6_locator_cache, e)
		if (strmatch(e->loc->name, name))
			return e->loc;
	return NULL;
}

static void bgp_srv6_locator_cache_add(const struct srv6_locator *loc)
{
	struct bgp_srv6_loc_cache_entry *e;
	struct srv6_locator *c;

	if (!loc || !loc->name[0])
		return;
	if (!bgp_srv6_locator_cache_inited) {
		srv6loc_cache_init(bgp_srv6_locator_cache);
		bgp_srv6_locator_cache_inited = true;
	}

	c = bgp_srv6_locator_cache_lookup(loc->name);
	if (c) {
		/* Refresh metadata in place (e.g. legacy<->uSID format change). */
		srv6_locator_copy(c, loc);
		return;
	}
	c = srv6_locator_alloc(loc->name);
	srv6_locator_copy(c, loc);
	e = XCALLOC(MTYPE_BGP_SRV6_LOC_CACHE, sizeof(*e));
	e->loc = c;
	srv6loc_cache_add_tail(bgp_srv6_locator_cache, e);
}

static void bgp_srv6_locator_cache_del(const char *name)
{
	struct bgp_srv6_loc_cache_entry *e;

	if (!bgp_srv6_locator_cache_inited || !name || !name[0])
		return;
	frr_each (srv6loc_cache, bgp_srv6_locator_cache, e)
		if (strmatch(e->loc->name, name)) {
			srv6loc_cache_del(bgp_srv6_locator_cache, e);
			srv6_locator_free(e->loc);
			XFREE(MTYPE_BGP_SRV6_LOC_CACHE, e);
			return;
		}
}

static void bgp_srv6_locator_cache_finish(void)
{
	struct bgp_srv6_loc_cache_entry *e;

	if (!bgp_srv6_locator_cache_inited)
		return;
	frr_each_safe (srv6loc_cache, bgp_srv6_locator_cache, e) {
		srv6loc_cache_del(bgp_srv6_locator_cache, e);
		srv6_locator_free(e->loc); /* frees each cached locator + wrapper */
		XFREE(MTYPE_BGP_SRV6_LOC_CACHE, e);
	}
	srv6loc_cache_fini(bgp_srv6_locator_cache);
	bgp_srv6_locator_cache_inited = false;
}

static int bgp_zebra_srv6_sid_notify(ZAPI_CALLBACK_ARGS)
{
	afi_t afi = AFI_UNSPEC;
	afi_t dt46_afi;
	struct bgp *bgp;
	struct srv6_locator *locator_bgp;
	struct srv6_sid_ctx ctx;
	struct srv6_policy *unicast;
	struct in6_addr sid_addr;
	enum zapi_srv6_sid_notify note;
	struct bgp *bgp_vrf;
	struct vrf *vrf;
	struct listnode *node, *nnode;
	char buf[256];
	struct prefix_ipv6 tmp_prefix;
	uint32_t sid_func, sid_wide_func = 0;
	bool found = false;
	char loc_name[SRV6_LOCNAME_SIZE];

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!bgp_srv6_locator_is_configured(bgp))
			continue;

		if (!bgp_srv6_locator_lookup(NULL, bgp))
			continue;

		/* at least one locator configured and available */
		break;
	}

	/*
	 * No instance-level locator is required in the VXLAN-decoupled design:
	 * per-EVI / per-VPWS SIDs are drawn from their own locators, resolved
	 * from the locator cache below.  Fall back to the default instance for
	 * downstream context/logging instead of dropping the notify.
	 */
	if (!bgp)
		bgp = bgp_get_default();
	if (!bgp) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s, ignoring SRv6 SID notify: no BGP instance", __func__);
		return -1;
	}

	/* Decode the received notification message */
	if (!zapi_srv6_sid_notify_decode(zclient->ibuf, &ctx, &sid_addr, &sid_func, &sid_wide_func,
					 &note, loc_name, sizeof(loc_name))) {
		zlog_err("%s : error in msg decode", __func__);
		return -1;
	}

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: received SRv6 SID notify: ctx %s sid_value %pI6 %s, locator %s",
			   __func__, srv6_sid_ctx2str(buf, sizeof(buf), &ctx), &sid_addr,
			   zapi_srv6_sid_notify2str(note), loc_name);

	/* Get the BGP instance for which the SID has been requested, if any */
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp_vrf)) {
		vrf = vrf_lookup_by_id(bgp_vrf->vrf_id);
		if (!vrf)
			continue;

		if (vrf->vrf_id == ctx.vrf_id) {
			found = true;
			break;
		}
	}

	if (!found) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: ignoring SRv6 SID notify: No VRF suitable for received SID ctx %s sid_value %pI6",
				   __func__,
				   srv6_sid_ctx2str(buf, sizeof(buf), &ctx),
				   &sid_addr);
		return -1;
	}

	locator_bgp = bgp_srv6_locator_lookup(bgp_vrf, bgp_get_default());

	/* Per-EVI / per-VPWS SIDs may be allocated from a locator that is NOT the
	 * BGP-instance locator.  bgp_srv6_locator_lookup() returns the instance
	 * locator regardless of which locator THIS SID actually came from, so
	 * prefer the locator named in the notify (resolved by name from the cache
	 * of zebra-advertised locators) whenever it is known.  Otherwise a SID
	 * from a second locator would be interpreted with the instance locator's
	 * block/node/function lengths and uSID flavor, and its End.DX2 / End.DT2
	 * decap gets programmed wrong (or not installed at all).  Falling back to
	 * the instance locator (or NULL) preserves the original behavior when the
	 * named locator is not (yet) cached.
	 */
	if (loc_name[0]) {
		struct srv6_locator *by_name = bgp_srv6_locator_cache_lookup(loc_name);

		if (by_name)
			locator_bgp = by_name;
	}

	if (!locator_bgp) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: ignoring SRv6 SID notify: no locator (instance or cache) for '%s'",
				   __func__, loc_name);
		return -1;
	}

	if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6)
		afi = AFI_IP6;
	else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4)
		afi = AFI_IP;


	/* VPWS-instance dispatch: per-VPWS End.DX2 allocations are keyed
	 * by (behavior, oif, dt2_bd) and should not flow through the
	 * per-AFI vpn_policy slot below. If a VPWS instance matches, it
	 * consumes the notification.
	 */
	{
		bool allocated = (note == ZAPI_SRV6_SID_ALLOCATED);

		if (bgp_evpn_vpws_handle_sid_notify(bgp_vrf, ctx.ifindex, ctx.dt2_bd, ctx.behavior,
						    &sid_addr, locator_bgp, allocated))
			return 0;
	}

	/* Handle notification */
	switch (note) {
	case ZAPI_SRV6_SID_ALLOCATED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("SRv6 SID %pI6 %s : ALLOCATED", &sid_addr,
				   srv6_sid_ctx2str(buf, sizeof(buf), &ctx));

		if (!strmatch(locator_bgp->name, loc_name) ||
		    (bgp_vrf->srv6_locator_name[0] != '\0' &&
		     !strmatch(bgp_vrf->srv6_locator_name, loc_name))) {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("%s(%d): %s, SRv6 Locator name unmatch %s:%s, releasing SID.",
					   bgp->name_pretty, bgp->vrf_id, __func__,
					   locator_bgp->name, loc_name);
			bgp_zebra_release_srv6_sid(&ctx, loc_name);
			return -1;
		}

		/* Verify that the received SID belongs to the configured locator */
		tmp_prefix.family = AF_INET6;
		tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
		tmp_prefix.prefix = sid_addr;

		if (!prefix_match((struct prefix *)&locator_bgp->prefix,
				  (struct prefix *)&tmp_prefix)) {
			/* locator may have changed - release the SID */
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("SRv6 SID %pI6 %s : locator prefix mismatch (%s), releasing it.",
					   &sid_addr, srv6_sid_ctx2str(buf, sizeof(buf), &ctx),
					   locator_bgp->name);
			bgp_zebra_release_srv6_sid(&ctx, loc_name);
			return -1;
		}

		/* Get label */
		uint8_t func_len = locator_bgp->function_bits_length;
		mpls_label_t label = MPLS_LABEL_IMPLICIT_NULL;

		if (sid_wide_func && (CHECK_FLAG(locator_bgp->flags, SRV6_LOCATOR_F3216) ||
				      CHECK_FLAG(locator_bgp->flags, SRV6_LOCATOR_F4816))) {
			if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6)
				SET_FLAG(bgp_vrf->vpn_policy[AFI_IP6].flags,
					 BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
			else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4)
				SET_FLAG(bgp_vrf->vpn_policy[AFI_IP].flags,
					 BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
			else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46)
				SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);
		} else if (func_len <= BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL)
			label = sid_func
				<< (BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL - func_len);

		/* Un-export VPN to VRF routes */
		if (is_srv6_vpn_enabled(bgp_vrf)) {
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp, bgp_vrf);
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP6, bgp, bgp_vrf);
		}

		/* Store SID, locator, and label */
		bool dt46_changed[AFI_MAX] = {};
		bool dt46_sid_unregistered = false;

		if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 ||
		    ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4) {
			if (is_srv6_vpn_afi_enabled(bgp_vrf, afi)) {
				srv6_locator_free(bgp_vrf->vpn_policy[afi].tovpn_sid_locator);
				sid_unregister(bgp, bgp_vrf->vpn_policy[afi].tovpn_sid);
				XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->vpn_policy[afi].tovpn_sid);

				bgp_vrf->vpn_policy[afi].tovpn_sid =
					XCALLOC(MTYPE_BGP_SRV6_SID, sizeof(struct in6_addr));
				*bgp_vrf->vpn_policy[afi].tovpn_sid = sid_addr;
				bgp_vrf->vpn_policy[afi].tovpn_sid_locator =
					srv6_locator_alloc(locator_bgp->name);
				srv6_locator_copy(bgp_vrf->vpn_policy[afi].tovpn_sid_locator,
						  locator_bgp);
				bgp_vrf->vpn_policy[afi].tovpn_sid_transpose_label = label;

				/* Link any L2 VNIs whose tenant VRF is this VRF so
				 * Type-2 routes carry the L3 SID too (symmetric IRB).
				 */
				bgp_evpn_link_l2vnis_to_vrf(bgp_vrf);

				/* With per-AFI SIDs the EVI may already be linked by
				 * the other address family's SID, so the link above
				 * would not refresh its routes: re-advertise the
				 * Type-2 routes of the linked EVIs (and the VRF's
				 * Type-5 routes) with this SID, as for End.DT46.
				 */
				bgp_evpn_handle_export_rt_change_for_vrf(bgp_vrf);

				/* Register VRF import RTs so incoming Type-2/5 routes
				 * can be matched and imported into this VRF.
				 */
				bgp_evpn_map_vrf_to_its_rts(bgp_vrf);

				/* Import remote routes that match this VRF's RTs now
				 * that the SRv6 VRF is live.
				 */
				bgp_evpn_install_routes_in_vrf(bgp_vrf);
			} else if (is_srv6_unicast_enabled(bgp_vrf, afi)) {
				srv6_locator_free(bgp_vrf->srv6_unicast[afi].sid_locator);
				sid_unregister(bgp, bgp_vrf->srv6_unicast[afi].sid);
				XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->srv6_unicast[afi].sid);

				bgp_vrf->srv6_unicast[afi].sid = XCALLOC(MTYPE_BGP_SRV6_SID,
									 sizeof(struct in6_addr));
				*bgp_vrf->srv6_unicast[afi].sid = sid_addr;
				bgp_vrf->srv6_unicast[afi].sid_locator =
					srv6_locator_alloc(locator_bgp->name);
				srv6_locator_copy(bgp_vrf->srv6_unicast[afi].sid_locator,
						  locator_bgp);
			}
		} else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46) {
			if (is_srv6_vpn_vrf_enabled(bgp_vrf)) {
				srv6_locator_free(bgp_vrf->tovpn_sid_locator);
				sid_unregister(bgp, bgp_vrf->tovpn_sid);
				XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->tovpn_sid);

				bgp_vrf->tovpn_sid = XCALLOC(MTYPE_BGP_SRV6_SID,
							     sizeof(struct in6_addr));
				*bgp_vrf->tovpn_sid = sid_addr;
				bgp_vrf->tovpn_sid_locator = srv6_locator_alloc(locator_bgp->name);
				srv6_locator_copy(bgp_vrf->tovpn_sid_locator, locator_bgp);
				bgp_vrf->tovpn_sid_transpose_label = label;

				/* Install End.DT46 seg6local route in the kernel so
				 * the local PE decapsulates SRv6 packets into VRF.
				 */
				vpn_leak_zebra_vrf_sid_update_per_vrf(bgp_vrf);

				/* Link any L2 VNIs whose tenant VRF is this VRF so
				 * Type-2 routes carry both L2 and L3 SIDs.
				 */
				bgp_evpn_link_l2vnis_to_vrf(bgp_vrf);

				/* Re-advertise this VRF's Type-5 routes AND the
				 * Type-2 (MAC+IP) routes of its linked L2 EVIs
				 * with the now-live End.DT46 SID + L3 export RT.
				 * Using the combined handler (not Type-5 alone)
				 * is what fixes zebra-restart recovery: after a
				 * restart the local MAC+IP Type-2 routes can be
				 * re-originated before this SID notify makes the
				 * VRF SRv6-live, so they come back carrying only
				 * the L2 EVI RT and miss the L3 VRF RT - the
				 * remote PE then never imports them into the
				 * tenant VRF.  Re-originating the Type-2 routes
				 * here re-attaches the L3 RT once the VRF is
				 * live.
				 */
				bgp_evpn_handle_export_rt_change_for_vrf(bgp_vrf);

				/* Register VRF import RTs so incoming Type-2/5 routes
				 * can be matched and imported into this VRF.
				 */
				bgp_evpn_map_vrf_to_its_rts(bgp_vrf);

				/* Import remote routes that match this VRF's RTs now
				 * that the SRv6 VRF is live.
				 */
				bgp_evpn_install_routes_in_vrf(bgp_vrf);
			}

			for (dt46_afi = AFI_IP; dt46_afi <= AFI_IP6; dt46_afi++) {
				unicast = &bgp_vrf->srv6_unicast[dt46_afi];
				if (!is_srv6_unicast_dt46_enabled(bgp_vrf, dt46_afi) ||
				    sid_same(unicast->sid, &sid_addr))
					continue;

				/* DT46 uses one SID shared by both AFIs: unregister it once */
				if (!dt46_sid_unregistered) {
					sid_unregister(bgp, unicast->sid);
					dt46_sid_unregistered = true;
				}

				srv6_locator_free(unicast->sid_locator);
				XFREE(MTYPE_BGP_SRV6_SID, unicast->sid);

				unicast->sid = XCALLOC(MTYPE_BGP_SRV6_SID, sizeof(struct in6_addr));
				*unicast->sid = sid_addr;
				unicast->sid_locator = srv6_locator_alloc(locator_bgp->name);
				srv6_locator_copy(unicast->sid_locator, locator_bgp);

				dt46_changed[dt46_afi] = true;
			}
		} else {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("Unsupported behavior. Not assigned SRv6 SID: %s %pI6, releasing it.",
					   srv6_sid_ctx2str(buf, sizeof(buf), &ctx), &sid_addr);
			bgp_zebra_release_srv6_sid(&ctx, loc_name);
			return -1;
		}

		/* Register the new SID */
		sid_register(bgp, &sid_addr, locator_bgp->name);

		/* Export VPN to VRF routes */
		vpn_leak_postchange_all();

		/* SRv6 unicast */
		if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46) {
			for (dt46_afi = AFI_IP; dt46_afi <= AFI_IP6; dt46_afi++) {
				unicast = &bgp_vrf->srv6_unicast[dt46_afi];
				if (!is_srv6_unicast_dt46_enabled(bgp_vrf, dt46_afi))
					continue;

				/*
				 * If AFI_IP already installed this shared DT46 SID in zebra,
				 * set AFI_IP6 zebra_sid_last_sent to the same SID so AFI_IP6
				 * does not send a duplicate ROUTE_ADD.
				 */
				if (dt46_afi == AFI_IP6 &&
				    sid_same(unicast->sid, bgp_vrf->srv6_unicast[AFI_IP].sid) &&
				    sid_same(bgp_vrf->srv6_unicast[AFI_IP].zebra_sid_last_sent,
					     bgp_vrf->srv6_unicast[AFI_IP].sid)) {
					XFREE(MTYPE_BGP_SRV6_SID, unicast->zebra_sid_last_sent);
					unicast->zebra_sid_last_sent =
						XCALLOC(MTYPE_BGP_SRV6_SID,
							sizeof(struct in6_addr));
					*unicast->zebra_sid_last_sent = *unicast->sid;
				} else if (!sid_same(unicast->zebra_sid_last_sent, unicast->sid)) {
					/* If the SID has not already been installed in zebra, install it. */
					bgp_srv6_unicast_sid_update(bgp_vrf, dt46_afi);
				}
				/* If the SID has changed, re-advertise routes with the new SID. */
				if (dt46_changed[dt46_afi])
					bgp_srv6_unicast_announce(bgp_vrf, dt46_afi);
			}
		} else if (is_srv6_unicast_enabled(bgp_vrf, afi)) {
			bgp_srv6_unicast_sid_update(bgp_vrf, afi);
			bgp_srv6_unicast_announce(bgp_vrf, afi);
		}

		break;
	case ZAPI_SRV6_SID_RELEASED:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("SRv6 SID %pI6 %s: RELEASED", &sid_addr,
				   srv6_sid_ctx2str(buf, sizeof(buf), &ctx));

		if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6 &&
		    !sid_same(bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid, &sid_addr) &&
		    !sid_same(bgp_vrf->srv6_unicast[AFI_IP6].sid, &sid_addr))
			break;
		else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4 &&
			 !sid_same(bgp_vrf->vpn_policy[AFI_IP].tovpn_sid, &sid_addr) &&
			 !sid_same(bgp_vrf->srv6_unicast[AFI_IP].sid, &sid_addr))
			break;
		else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46 &&
			 !sid_same(bgp_vrf->tovpn_sid, &sid_addr) &&
			 !sid_same(bgp_vrf->srv6_unicast[AFI_IP].sid, &sid_addr) &&
			 !sid_same(bgp_vrf->srv6_unicast[AFI_IP6].sid, &sid_addr))
			break;

		/* Un-export VPN to VRF routes */
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp,
				   bgp_vrf);
		vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP6, bgp,
				   bgp_vrf);

		/* Remove SID, locator, and label */
		if ((ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT6) ||
		    (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT4)) {
			if (bgp_vrf->vpn_policy[afi].tovpn_sid_locator) {
				srv6_locator_free(bgp_vrf->vpn_policy[afi].tovpn_sid_locator);
				bgp_vrf->vpn_policy[afi].tovpn_sid_locator = NULL;
			} else if (bgp_vrf->srv6_unicast[afi].sid_locator) {
				srv6_locator_free(bgp_vrf->srv6_unicast[afi].sid_locator);
				bgp_vrf->srv6_unicast[afi].sid_locator = NULL;
			}
			bgp_vrf->vpn_policy[afi].tovpn_sid_transpose_label = 0;

			/* Unregister the SID */
			sid_unregister(bgp, bgp_vrf->vpn_policy[afi].tovpn_sid);
			XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->vpn_policy[afi].tovpn_sid);
			UNSET_FLAG(bgp_vrf->vpn_policy[afi].flags,
				   BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
			sid_unregister(bgp_vrf, bgp_vrf->srv6_unicast[afi].sid);
			XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->srv6_unicast[afi].sid);
		} else if (ctx.behavior == ZEBRA_SEG6_LOCAL_ACTION_END_DT46) {
			if (is_srv6_vpn_vrf_enabled(bgp_vrf)) {
				if (bgp_vrf->tovpn_sid_locator) {
					srv6_locator_free(bgp_vrf->tovpn_sid_locator);
					bgp_vrf->tovpn_sid_locator = NULL;
				}

				bgp_vrf->tovpn_sid_transpose_label = 0;

				/* Unregister the SID */
				sid_unregister(bgp, bgp_vrf->tovpn_sid);
				XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->tovpn_sid);
				UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);
			}

			if (is_srv6_unicast_dt46_enabled(bgp_vrf, AFI_IP) ||
			    is_srv6_unicast_dt46_enabled(bgp_vrf, AFI_IP6)) {
				/* Shared DT46 local SID: delete in zebra at most once across both AFIs. */
				bool shared_sid_deleted_in_zebra = false;
				struct interface *ifp_dt46 = if_lookup_by_name(DEFAULT_SRV6_IFNAME,
									       VRF_DEFAULT);

				for (dt46_afi = AFI_IP; dt46_afi <= AFI_IP6; dt46_afi++) {
					unicast = &bgp_vrf->srv6_unicast[dt46_afi];
					if (!is_srv6_unicast_dt46_enabled(bgp_vrf, dt46_afi) ||
					    !sid_same(unicast->sid, &sid_addr))
						continue;

					/* Send ROUTE_DELETE if we still have last-sent state. */
					if (!shared_sid_deleted_in_zebra && ifp_dt46 &&
					    unicast->zebra_sid_last_sent) {
						bgp_srv6_unicast_sid_endpoint(bgp_vrf, dt46_afi,
									      ifp_dt46, false);
						shared_sid_deleted_in_zebra = true;
					} else {
						XFREE(MTYPE_BGP_SRV6_SID,
						      unicast->zebra_sid_last_sent);
					}

					/* Remove per-route SRv6 attributes and free SID/locator state. */
					bgp_srv6_unicast_withdraw(bgp_vrf, dt46_afi);
					srv6_locator_free(unicast->sid_locator);
					unicast->sid_locator = NULL;
					XFREE(MTYPE_BGP_SRV6_SID, unicast->sid);
				}

				/* Unregister the SID */
				sid_unregister(bgp_vrf, &sid_addr);
			}
		} else {
			if (BGP_DEBUG(zebra, ZEBRA))
				zlog_debug("Unsupported behavior. Not assigned SRv6 SID: %s %pI6",
					   srv6_sid_ctx2str(buf, sizeof(buf),
							    &ctx),
					   &sid_addr);
			bgp_zebra_release_srv6_sid(&ctx, loc_name);
			return -1;
		}

		/* Export VPN to VRF routes*/
		vpn_leak_postchange_all();
		if (afi != AFI_UNSPEC)
			bgp_srv6_unicast_withdraw(bgp_vrf, afi);
		/* Peers must not keep EVPN routes that point at the released SID. */
		bgp_evpn_srv6_vrf_sid_removed(bgp_vrf);
		break;
	case ZAPI_SRV6_SID_FAIL_ALLOC:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("SRv6 SID %pI6 %s: Failed to allocate",
				   &sid_addr,
				   srv6_sid_ctx2str(buf, sizeof(buf), &ctx));

		/* Error will be logged by zebra module */
		break;
	case ZAPI_SRV6_SID_FAIL_RELEASE:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: SRv6 SID %pI6 %s failure to release",
				   __func__, &sid_addr,
				   srv6_sid_ctx2str(buf, sizeof(buf), &ctx));

		/* Error will be logged by zebra module */
		break;
	}

	return 0;
}

static int bgp_zebra_process_srv6_locator_add(ZAPI_CALLBACK_ARGS)
{
	struct srv6_locator loc = {};
	struct bgp *bgp;
	struct listnode *node;

	if (zapi_srv6_locator_decode(zclient->ibuf, &loc) < 0)
		return -1;

	/*
	 * A locator format/encoding change (legacy <-> uSID) re-sends
	 * SRV6_LOCATOR_ADD with the same name.  Capture the previously cached
	 * uSID flag BEFORE the cache is refreshed below, so the transition can
	 * be detected independent of whether any `router bgp` instance binds
	 * this locator.
	 */
	struct srv6_locator *prev = bgp_srv6_locator_cache_lookup(loc.name);
	bool had_cache = (prev != NULL);
	bool old_usid = had_cache && CHECK_FLAG(prev->flags, SRV6_LOCATOR_USID);

	/*
	 * Cache every advertised locator (with full metadata) so per-EVI /
	 * per-VPWS SID-notify handling can resolve non-instance locators by
	 * name.  Independent of whether any BGP instance has this locator
	 * configured.
	 */
	bgp_srv6_locator_cache_add(&loc);

	bgp_ls_originate_srv6_locator_prefix(bgp_get_default(), &loc);

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!bgp_srv6_locator_is_configured(bgp))
			continue;
		bgp_zebra_process_srv6_locator_internal(&loc, bgp);
	}

	/*
	 * VPWS End.DX2 SIDs are bgpd-owned.  On a locator legacy<->uSID
	 * transition the pseudowires drawing from this locator must be fully
	 * rebuilt (route withdraw + kernel teardown + SID reallocation).  The
	 * VPWS instances live on the default BGP instance, and
	 * bgp_evpn_vpws_on_locator_update() matches each one by its effective
	 * locator (per-VPWS `locator X`, else the instance locator), so this
	 * also covers a per-VPWS locator with no `router bgp` binding - the
	 * case the per-instance path above cannot reach.  zebra reallocates the
	 * per-EVI DT2U/DT2M SIDs itself and re-reports them via ZEBRA_VNI_ADD.
	 */
	if (had_cache && old_usid != CHECK_FLAG(loc.flags, SRV6_LOCATOR_USID))
		bgp_evpn_vpws_on_locator_update(bgp_get_default(), loc.name);

	return 0;
}

/* Context used by the hash-iterate callback below. */
struct bgp_locator_del_evi_ctx {
	struct bgp *bgp;
	const char *locator_name;
};

/*
 * Walk the VNI hash and clear the per-EVI SRv6 SID cache for every EVI that
 * was allocated from the locator being deleted.  Called from
 * bgp_zebra_process_srv6_locator_delete_per_bgp().
 */
static void bgp_locator_del_evi_clear_sids_cb(struct hash_bucket *bucket, void *arg)
{
	struct bgpevpn *vpn = bucket->data;
	struct bgp_locator_del_evi_ctx *ctx = arg;

	if (!vpn->srv6_locator_name[0] || strcmp(vpn->srv6_locator_name, ctx->locator_name) != 0)
		return;

	bgp_evpn_srv6_uninstall_local_decap(ctx->bgp, vpn, /*keep_cache=*/false);
	vpn->srv6_locator_name[0] = '\0';

	/*
	 * The Type-2/Type-3 routes already advertised for this VNI still carry
	 * the now-stale SRv6 L2VPN attribute in the local route table (built
	 * from srv6_dt2u_sid/dt2m_sid at origination time) until they are
	 * re-originated. Without this, `show bgp l2vpn evpn srv6` keeps
	 * listing the old SID/behavior in the per-EVI route table even though
	 * the summary row above correctly shows <unallocated>.
	 */
	update_routes_for_vni(ctx->bgp, vpn);
}

static void bgp_zebra_process_srv6_locator_delete_per_bgp(struct srv6_locator *loc, struct bgp *bgp)
{
	struct listnode *node, *nnode;
	struct srv6_locator_chunk *chunk;
	struct srv6_locator *tovpn_sid_locator;
	struct bgp_srv6_function *func;
	struct bgp *bgp_vrf;
	struct in6_addr *tovpn_sid;
	struct in6_addr *unicast_sid;
	struct prefix_ipv6 tmp_prefix;
	struct srv6_locator *sid_locator;
	afi_t afi;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		if (bgp_vrf->inst_type != BGP_INSTANCE_TYPE_VRF)
			/* TODO: accept SRv6 entries on default VRF */
			continue;

		if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF && bgp_vrf != bgp)
			continue;

		tovpn_sid_locator = bgp_srv6_locator_lookup(bgp_vrf, bgp);
		if (!tovpn_sid_locator)
			continue;

		if (!strmatch(tovpn_sid_locator->name, loc->name))
			continue;

		if (bgp_vrf->vpn_policy[AFI_IP].tovpn_sid_locator)
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp_get_default(),
					   bgp_vrf);

		if (bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid_locator)
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP6, bgp_get_default(),
					   bgp_vrf);

		if (bgp_vrf->tovpn_sid_locator) {
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP, bgp_get_default(),
					   bgp_vrf);
			vpn_leak_prechange(BGP_VPN_POLICY_DIR_TOVPN, AFI_IP6, bgp_get_default(),
					   bgp_vrf);
		}
	}

	// refresh chunks
	for (ALL_LIST_ELEMENTS(bgp->srv6_locator_chunks, node, nnode, chunk))
		if (prefix_match((struct prefix *)&loc->prefix, (struct prefix *)&chunk->prefix)) {
			listnode_delete(bgp->srv6_locator_chunks, chunk);
			srv6_locator_chunk_free(&chunk);
		}

	// refresh functions
	for (ALL_LIST_ELEMENTS(bgp->srv6_functions, node, nnode, func)) {
		tmp_prefix.family = AF_INET6;
		tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
		tmp_prefix.prefix = func->sid;
		if (prefix_match((struct prefix *)&loc->prefix, (struct prefix *)&tmp_prefix)) {
			listnode_delete(bgp->srv6_functions, func);
			srv6_function_free(func);
		}
	}

	// refresh tovpn_sid and tovpn_sid_locator
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		if (bgp_vrf->inst_type != BGP_INSTANCE_TYPE_VRF)
			/* TODO: accept SRv6 entries on default VRF */
			continue;

		if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF && bgp != bgp_vrf)
			continue;

		tovpn_sid_locator = bgp_srv6_locator_lookup(bgp_vrf, bgp);
		if (!tovpn_sid_locator)
			continue;

		if (!strmatch(tovpn_sid_locator->name, loc->name))
			continue;

		bool vrf_sid_freed = false;

		// refresh vpnv4 tovpn_sid
		tovpn_sid = bgp_vrf->vpn_policy[AFI_IP].tovpn_sid;
		if (tovpn_sid) {
			tmp_prefix.family = AF_INET6;
			tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
			tmp_prefix.prefix = *tovpn_sid;
			if (prefix_match((struct prefix *)&loc->prefix,
					 (struct prefix *)&tmp_prefix)) {
				XFREE(MTYPE_BGP_SRV6_SID,
				      bgp_vrf->vpn_policy[AFI_IP].tovpn_sid);
				UNSET_FLAG(bgp_vrf->vpn_policy[AFI_IP].flags,
					   BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
				/* refresh vpnv4 tovpn_sid_locator */
				srv6_locator_free(bgp_vrf->vpn_policy[AFI_IP].tovpn_sid_locator);
				bgp_vrf->vpn_policy[AFI_IP].tovpn_sid_locator = NULL;
				vrf_sid_freed = true;
			}
		}

		// refresh vpnv6 tovpn_sid
		tovpn_sid = bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid;
		if (tovpn_sid) {
			tmp_prefix.family = AF_INET6;
			tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
			tmp_prefix.prefix = *tovpn_sid;
			if (prefix_match((struct prefix *)&loc->prefix,
					 (struct prefix *)&tmp_prefix)) {
				XFREE(MTYPE_BGP_SRV6_SID,
				      bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid);
				UNSET_FLAG(bgp_vrf->vpn_policy[AFI_IP6].flags,
					   BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
				/* refresh vpnv6 tovpn_sid_locator */
				srv6_locator_free(bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid_locator);
				bgp_vrf->vpn_policy[AFI_IP6].tovpn_sid_locator = NULL;
				vrf_sid_freed = true;
			}
		}

		/* refresh per-vrf tovpn_sid */
		tovpn_sid = bgp_vrf->tovpn_sid;
		if (tovpn_sid) {
			tmp_prefix.family = AF_INET6;
			tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
			tmp_prefix.prefix = *tovpn_sid;
			if (prefix_match((struct prefix *)&loc->prefix,
					 (struct prefix *)&tmp_prefix)) {
				XFREE(MTYPE_BGP_SRV6_SID, bgp_vrf->tovpn_sid);
				UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);
				/* refresh per-vrf tovpn_sid_locator */
				srv6_locator_free(bgp_vrf->tovpn_sid_locator);
				bgp_vrf->tovpn_sid_locator = NULL;
				vrf_sid_freed = true;
			}
		}

		/* Peers must not keep EVPN routes that point at a SID that is gone. */
		if (vrf_sid_freed)
			bgp_evpn_srv6_vrf_sid_removed(bgp_vrf);
	}

	/* Clear SRv6 unicast SIDs */
	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		unicast_sid = bgp->srv6_unicast[afi].sid;
		sid_locator = bgp->srv6_unicast[afi].sid_locator;
		if (!unicast_sid || !sid_locator)
			continue;
		if (!strmatch(sid_locator->name, loc->name))
			continue;
		tmp_prefix.family = AF_INET6;
		tmp_prefix.prefixlen = IPV6_MAX_BITLEN;
		tmp_prefix.prefix = *unicast_sid;
		if (!prefix_match((struct prefix *)&loc->prefix, (struct prefix *)&tmp_prefix))
			continue;
		bgp_srv6_unicast_withdraw(bgp, afi);
		bgp_srv6_unicast_sid_withdraw(bgp, afi);
		srv6_locator_free(bgp->srv6_unicast[afi].sid_locator);
		bgp->srv6_unicast[afi].sid_locator = NULL;
		sid_unregister(bgp, bgp->srv6_unicast[afi].sid);
		XFREE(MTYPE_BGP_SRV6_SID, bgp->srv6_unicast[afi].sid);
	}

	// clear SRv6 locator
	if (bgp->srv6_locator) {
		srv6_locator_free(bgp->srv6_locator);
		bgp->srv6_locator = NULL;
	}

	vpn_leak_postchange_all();
}

/*
 * Clear per-EVI (End.DT2U/DT2M) and VPWS (End.DX2) SID cache/state bound to a
 * deleted locator, on @bgp.
 *
 * EVIs and VPWS instances draw their SRv6 locator independently via `evi N
 * locator NAME` / vpws sid-auto - unrelated to bgp->srv6_locator (the L3/VRF
 * SID locator configured under `router bgp` -> `segment-routing srv6`).  This
 * must run for every deleted locator regardless of whether it happens to
 * match bgp->srv6_locator, otherwise `show bgp l2vpn evpn srv6` keeps
 * displaying stale SID/locator values for any EVI whose OWN locator was
 * removed while some unrelated (or no) L3 locator remains configured.
 */
static void bgp_zebra_process_srv6_locator_delete_evpn(struct srv6_locator *loc, struct bgp *bgp)
{
	if (bgp->vnihash) {
		struct bgp_locator_del_evi_ctx evi_ctx = {
			.bgp = bgp,
			.locator_name = loc->name,
		};
		hash_iterate(bgp->vnihash, bgp_locator_del_evi_clear_sids_cb, &evi_ctx);
	}

	/* Scope the VPWS rebuild to instances drawing their DX2 SID from the
	 * deleted locator; unrelated pseudowires must not be disturbed.
	 */
	bgp_evpn_vpws_on_locator_update(bgp, loc->name);
}

static int bgp_zebra_process_srv6_locator_delete(ZAPI_CALLBACK_ARGS)
{
	struct srv6_locator loc = {};
	struct bgp *bgp;
	struct listnode *node;

	if (zapi_srv6_locator_decode(zclient->ibuf, &loc) < 0)
		return -1;

	bgp_srv6_locator_cache_del(loc.name);

	bgp_ls_withdraw_srv6_locator_prefix(bgp_get_default(), &loc);

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		bgp_zebra_process_srv6_locator_delete_evpn(&loc, bgp);

		if (!bgp->srv6_locator)
			continue;
		if (!strmatch(bgp->srv6_locator->name, loc.name))
			continue;
		bgp_zebra_process_srv6_locator_delete_per_bgp(&loc, bgp);
	}

	return 0;
}

/* Handle producer registration notifications for BGP-LS link-state sync */
static int bgp_zebra_opaque_notif_handler(ZAPI_CALLBACK_ARGS)
{
	struct zapi_opaque_notif_info info;
	struct bgp *bgp = bgp_get_default();

	if (zclient_opaque_notif_decode(zclient->ibuf, &info) != 0) {
		zlog_err("%s: Failed to decode opaque notification", __func__);
		return -1;
	}

	if (info.msg_type != LINK_STATE_SYNC || !info.reg)
		return 0;

	if (!bgp_ls_is_registered(bgp))
		return 0;

	if (BGP_DEBUG(zebra, ZEBRA) || BGP_DEBUG(linkstate, LINKSTATE))
		zlog_debug("BGP-LS: Link State producer registered, requesting initial sync");

	bgp_ls_request_sync(bgp);
	return 0;
}

/* Handle ZEBRA_OPAQUE_MESSAGE for BGP-LS link-state updates */
static int bgp_zebra_opaque_msg_handler(ZAPI_CALLBACK_ARGS)
{
	int ret = 0;
	struct stream *s;
	struct zapi_opaque_msg info;

	s = zclient->ibuf;
	if (zclient_opaque_decode(s, &info) != 0) {
		zlog_err("%s: Failed to decode opaque message", __func__);
		return -1;
	}

	switch (info.type) {
	case LINK_STATE_SYNC:
	case LINK_STATE_UPDATE:
		ret = bgp_ls_process_linkstate_message(s, info.type);
		break;

	default:
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: Ignoring unknown opaque message type %d", __func__,
				   info.type);
		break;
	}

	return ret;
}

static zclient_handler *const bgp_handlers[] = {
	[ZEBRA_ROUTER_ID_UPDATE] = bgp_router_id_update,
	[ZEBRA_INTERFACE_ADDRESS_ADD] = bgp_interface_address_add,
	[ZEBRA_INTERFACE_ADDRESS_DELETE] = bgp_interface_address_delete,
	[ZEBRA_INTERFACE_NBR_ADDRESS_ADD] = bgp_interface_nbr_address_add,
	[ZEBRA_INTERFACE_NBR_ADDRESS_DELETE] = bgp_interface_nbr_address_delete,
	[ZEBRA_REDISTRIBUTE_ROUTE_ADD] = zebra_read_route,
	[ZEBRA_REDISTRIBUTE_ROUTE_DEL] = zebra_read_route,
	[ZEBRA_FEC_UPDATE] = bgp_read_fec_update,
	[ZEBRA_LOCAL_ES_ADD] = bgp_zebra_process_local_es_add,
	[ZEBRA_LOCAL_ES_DEL] = bgp_zebra_process_local_es_del,
	[ZEBRA_VNI_ADD] = bgp_zebra_process_local_vni,
	[ZEBRA_LOCAL_ES_EVI_ADD] = bgp_zebra_process_local_es_evi,
	[ZEBRA_LOCAL_ES_EVI_DEL] = bgp_zebra_process_local_es_evi,
	[ZEBRA_VNI_DEL] = bgp_zebra_process_local_vni,
	[ZEBRA_MACIP_ADD] = bgp_zebra_process_local_macip,
	[ZEBRA_MACIP_DEL] = bgp_zebra_process_local_macip,
	[ZEBRA_L3VNI_ADD] = bgp_zebra_process_local_l3vni,
	[ZEBRA_L3VNI_DEL] = bgp_zebra_process_local_l3vni,
	[ZEBRA_IP_PREFIX_ROUTE_ADD] = bgp_zebra_process_local_ip_prefix,
	[ZEBRA_IP_PREFIX_ROUTE_DEL] = bgp_zebra_process_local_ip_prefix,
	[ZEBRA_RULE_NOTIFY_OWNER] = rule_notify_owner,
	[ZEBRA_IPSET_NOTIFY_OWNER] = ipset_notify_owner,
	[ZEBRA_IPSET_ENTRY_NOTIFY_OWNER] = ipset_entry_notify_owner,
	[ZEBRA_IPTABLE_NOTIFY_OWNER] = iptable_notify_owner,
	[ZEBRA_ROUTE_NOTIFY_OWNER] = bgp_zebra_route_notify_owner,
	[ZEBRA_SRV6_LOCATOR_ADD] = bgp_zebra_process_srv6_locator_add,
	[ZEBRA_SRV6_LOCATOR_DELETE] = bgp_zebra_process_srv6_locator_delete,
	[ZEBRA_SRV6_MANAGER_GET_LOCATOR_CHUNK] = bgp_zebra_process_srv6_locator_chunk,
	[ZEBRA_SRV6_SID_NOTIFY] = bgp_zebra_srv6_sid_notify,
	[ZEBRA_OPAQUE_NOTIFY] = bgp_zebra_opaque_notif_handler,
	[ZEBRA_OPAQUE_MESSAGE] = bgp_zebra_opaque_msg_handler,
};

static int bgp_if_new_hook(struct interface *ifp)
{
	struct bgp_interface *iifp;

	if (ifp->info)
		return 0;
	iifp = XCALLOC(MTYPE_BGP_IF_INFO, sizeof(struct bgp_interface));
	ifp->info = iifp;

	return 0;
}

static int bgp_if_delete_hook(struct interface *ifp)
{
	XFREE(MTYPE_BGP_IF_INFO, ifp->info);
	return 0;
}

void bgp_if_init(void)
{
	/* Initialize Zebra interface data structure. */
	hook_register_prio(if_add, 0, bgp_if_new_hook);
	hook_register_prio(if_del, 0, bgp_if_delete_hook);
}

static bool bgp_zebra_label_manager_ready(void)
{
	return (bgp_zclient_sync->sock > 0);
}

static void bgp_start_label_manager(struct event *start)
{
	if (!bgp_zebra_label_manager_ready() &&
	    !bgp_zebra_label_manager_connect())
		event_add_timer(bm->master, bgp_start_label_manager, NULL, 1,
				&bm->t_bgp_start_label_manager);
}

static bool bgp_zebra_label_manager_connect(void)
{
	/* Connect to label manager. */
	if (zclient_socket_connect(bgp_zclient_sync) < 0) {
		zlog_warn("%s: failed connecting synchronous zclient!",
			  __func__);
		return false;
	}
	/* make socket non-blocking */
	set_nonblocking(bgp_zclient_sync->sock);

	/* Send hello to notify zebra this is a synchronous client */
	if (zclient_send_hello(bgp_zclient_sync) == ZCLIENT_SEND_FAILURE) {
		zlog_warn("%s: failed sending hello for synchronous zclient!",
			  __func__);
		close(bgp_zclient_sync->sock);
		bgp_zclient_sync->sock = -1;
		return false;
	}

	/* Connect to label manager */
	if (lm_label_manager_connect(bgp_zclient_sync, 0) != 0) {
		zlog_warn("%s: failed connecting to label manager!", __func__);
		if (bgp_zclient_sync->sock > 0) {
			close(bgp_zclient_sync->sock);
			bgp_zclient_sync->sock = -1;
		}
		return false;
	}

	/* tell label pool that zebra is connected */
	bgp_lp_event_zebra_up();

	/* tell BGP L3VPN that label manager is available */
	if (bgp_get_default())
		vpn_leak_postchange_all();
	return true;
}

static void bgp_zebra_capabilities(struct zclient_capabilities *cap)
{
	bm->v6_with_v4_nexthops = cap->v6_with_v4_nexthop;
}

/*
 * Return true and fill @originator with a locally-owned IPv6 address (the
 * local address of an Established IPv6 BGP session) for use as the SRv6 EVPN
 * nexthop.  SRv6 underlays are IPv6, so an IPv4 router-id is unreachable and a
 * strict receiver (e.g. IOS-XR) rejects it.  False until such a session is up.
 */
bool bgp_evpn_srv6_local_originator(struct bgp *bgp, struct ipaddr *originator)
{
	struct listnode *node;
	struct peer *peer;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		if (!peer_established(peer->connection))
			continue;
		if (!peer->connection->su_local ||
		    peer->connection->su_local->sa.sa_family != AF_INET6)
			continue;

		SET_IPADDR_V6(originator);
		IPV6_ADDR_COPY(&originator->ipaddr_v6, &peer->connection->su_local->sin6.sin6_addr);
		return true;
	}

	return false;
}


void bgp_zebra_init(struct event_loop *master, unsigned short instance)
{
	zclient_num_connects = 0;

	hook_register(bgp_config_end, bgp_zebra_dup_addr_detection);
	hook_register(frr_config_pre, bgp_zebra_config_read_start);
	hook_register(frr_config_post, bgp_zebra_config_read_finish);

	hook_register_prio(if_real, 0, bgp_ifp_create);
	hook_register_prio(if_up, 0, bgp_ifp_up);
	hook_register_prio(if_down, 0, bgp_ifp_down);
	hook_register_prio(if_unreal, 0, bgp_ifp_destroy);
	hook_register(peer_established, bgp_evpn_handle_peer_established);

	/* Set default values. */
	bgp_zclient = zclient_new(master, &zclient_options_default, bgp_handlers,
				  array_size(bgp_handlers));
	zclient_init(bgp_zclient, ZEBRA_ROUTE_BGP, 0, &bgpd_privs);
	bgp_zclient->zebra_buffer_write_ready = bgp_zebra_buffer_write_ready;
	bgp_zclient->zebra_connected = bgp_zebra_connected;
	bgp_zclient->zebra_disconnected = bgp_zebra_disconnected;
	bgp_zclient->zebra_capabilities = bgp_zebra_capabilities;
	bgp_zclient->nexthop_update = bgp_nexthop_update;
	bgp_zclient->instance = instance;

	/* Initialize special zclient for synchronous message exchanges. */
	bgp_zclient_sync = zclient_new(master, &zclient_options_sync, NULL, 0);
	bgp_zclient_sync->sock = -1;
	bgp_zclient_sync->redist_default = ZEBRA_ROUTE_BGP;
	bgp_zclient_sync->instance = instance;
	bgp_zclient_sync->session_id = 1;
	bgp_zclient_sync->privs = &bgpd_privs;

	if (!bgp_zebra_label_manager_ready())
		event_add_timer(master, bgp_start_label_manager, NULL, 1,
				&bm->t_bgp_start_label_manager);
}

void bgp_zebra_destroy(void)
{
	bgp_srv6_locator_cache_finish();
	if (bgp_zclient == NULL)
		return;
	zclient_stop(bgp_zclient);
	zclient_free(bgp_zclient);
	bgp_zclient = NULL;

	if (bgp_zclient_sync == NULL)
		return;
	zclient_stop(bgp_zclient_sync);
	zclient_free(bgp_zclient_sync);
	bgp_zclient_sync = NULL;
}

int bgp_zebra_num_connects(void)
{
	return zclient_num_connects;
}

void bgp_send_pbr_rule_action(struct bgp_pbr_action *pbra,
			      struct bgp_pbr_rule *pbr,
			      bool install)
{
	struct stream *s;

	if (pbra->install_in_progress && !pbr)
		return;
	if (pbr && pbr->install_in_progress)
		return;
	if (BGP_DEBUG(zebra, ZEBRA)) {
		if (pbr)
			zlog_debug("%s: table %d (ip rule) %d", __func__,
				   pbra->table_id, install);
		else
			zlog_debug("%s: table %d fwmark %d %d", __func__,
				   pbra->table_id, pbra->fwmark, install);
	}
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s,
			      install ? ZEBRA_RULE_ADD : ZEBRA_RULE_DELETE,
			      VRF_DEFAULT);

	bgp_encode_pbr_rule_action(s, pbra, pbr);

	if ((zclient_send_message(bgp_zclient) != ZCLIENT_SEND_FAILURE)
	    && install) {
		if (!pbr)
			pbra->install_in_progress = true;
		else
			pbr->install_in_progress = true;
	}
}

void bgp_send_pbr_ipset_match(struct bgp_pbr_match *pbrim, bool install)
{
	struct stream *s;

	if (pbrim->install_in_progress)
		return;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: name %s type %d %d, ID %u", __func__,
			   pbrim->ipset_name, pbrim->type, install,
			   pbrim->unique);
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s,
			      install ? ZEBRA_IPSET_CREATE :
			      ZEBRA_IPSET_DESTROY,
			      VRF_DEFAULT);

	stream_putl(s, 1); /* send one pbr action */

	bgp_encode_pbr_ipset_match(s, pbrim);

	stream_putw_at(s, 0, stream_get_endp(s));
	if ((zclient_send_message(bgp_zclient) != ZCLIENT_SEND_FAILURE) && install)
		pbrim->install_in_progress = true;
}

void bgp_send_pbr_ipset_entry_match(struct bgp_pbr_match_entry *pbrime,
				    bool install)
{
	struct stream *s;

	if (pbrime->install_in_progress)
		return;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: name %s %d %d, ID %u", __func__,
			   pbrime->backpointer->ipset_name, pbrime->unique,
			   install, pbrime->unique);
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s,
			      install ? ZEBRA_IPSET_ENTRY_ADD :
			      ZEBRA_IPSET_ENTRY_DELETE,
			      VRF_DEFAULT);

	stream_putl(s, 1); /* send one pbr action */

	bgp_encode_pbr_ipset_entry_match(s, pbrime);

	stream_putw_at(s, 0, stream_get_endp(s));
	if ((zclient_send_message(bgp_zclient) != ZCLIENT_SEND_FAILURE) && install)
		pbrime->install_in_progress = true;
}

static void bgp_encode_pbr_interface_list(struct bgp *bgp, struct stream *s,
					  uint8_t family)
{
	struct bgp_pbr_config *bgp_pbr_cfg = bgp->bgp_pbr_cfg;
	struct bgp_pbr_interface_head *head;
	struct bgp_pbr_interface *pbr_if;
	struct interface *ifp;

	if (!bgp_pbr_cfg)
		return;
	if (family == AF_INET)
		head = &(bgp_pbr_cfg->ifaces_by_name_ipv4);
	else
		head = &(bgp_pbr_cfg->ifaces_by_name_ipv6);
	RB_FOREACH (pbr_if, bgp_pbr_interface_head, head) {
		ifp = if_lookup_by_name(pbr_if->name, bgp->vrf_id);
		if (ifp)
			stream_putl(s, ifp->ifindex);
	}
}

static int bgp_pbr_get_ifnumber(struct bgp *bgp, uint8_t family)
{
	struct bgp_pbr_config *bgp_pbr_cfg = bgp->bgp_pbr_cfg;
	struct bgp_pbr_interface_head *head;
	struct bgp_pbr_interface *pbr_if;
	int cnt = 0;

	if (!bgp_pbr_cfg)
		return 0;
	if (family == AF_INET)
		head = &(bgp_pbr_cfg->ifaces_by_name_ipv4);
	else
		head = &(bgp_pbr_cfg->ifaces_by_name_ipv6);
	RB_FOREACH (pbr_if, bgp_pbr_interface_head, head) {
		if (if_lookup_by_name(pbr_if->name, bgp->vrf_id))
			cnt++;
	}
	return cnt;
}

void bgp_send_pbr_iptable(struct bgp_pbr_action *pba,
			  struct bgp_pbr_match *pbm,
			  bool install)
{
	struct stream *s;
	int ret = 0;
	int nb_interface;

	if (pbm->install_iptable_in_progress)
		return;
	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: name %s type %d mark %d %d, ID %u", __func__,
			   pbm->ipset_name, pbm->type, pba->fwmark, install,
			   pbm->unique2);
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s,
			      install ? ZEBRA_IPTABLE_ADD :
			      ZEBRA_IPTABLE_DELETE,
			      VRF_DEFAULT);

	bgp_encode_pbr_iptable_match(s, pba, pbm);
	nb_interface = bgp_pbr_get_ifnumber(pba->bgp, pbm->family);
	stream_putl(s, nb_interface);
	if (nb_interface)
		bgp_encode_pbr_interface_list(pba->bgp, s, pbm->family);
	stream_putw_at(s, 0, stream_get_endp(s));
	ret = zclient_send_message(bgp_zclient);
	if (install) {
		if (ret != ZCLIENT_SEND_FAILURE)
			pba->refcnt++;
		else
			pbm->install_iptable_in_progress = true;
	}
}

/* inject in table <table_id> a default route to:
 * - if nexthop IP is present : to this nexthop
 * - if vrf is different from local : to the matching VRF
 */
void bgp_zebra_announce_default(struct bgp *bgp, struct nexthop *nh,
				afi_t afi, uint32_t table_id, bool announce)
{
	struct zapi_nexthop *api_nh;
	struct zapi_route api;
	struct prefix p;

	if (!nh || (nh->type != NEXTHOP_TYPE_IPV4
		    && nh->type != NEXTHOP_TYPE_IPV6)
	    || nh->vrf_id == VRF_UNKNOWN)
		return;

	/* in vrf-lite, no default route has to be announced
	 * the table id of vrf is directly used to divert traffic
	 */
	if (!vrf_is_backend_netns() && bgp->vrf_id != nh->vrf_id)
		return;

	memset(&p, 0, sizeof(p));
	if (afi != AFI_IP && afi != AFI_IP6)
		return;
	p.family = afi2family(afi);
	zapi_route_init(&api);
	api.vrf_id = bgp->vrf_id;
	api.type = ZEBRA_ROUTE_BGP;
	api.safi = SAFI_UNICAST;
	api.prefix = p;
	api.tableid = table_id;
	api.nexthop_num = 1;
	SET_FLAG(api.message, ZAPI_MESSAGE_TABLEID);
	SET_FLAG(api.message, ZAPI_MESSAGE_NEXTHOP);
	api_nh = &api.nexthops[0];

	zapi_nexthop_init(api_nh);

	api.distance = ZEBRA_EBGP_DISTANCE_DEFAULT;
	SET_FLAG(api.message, ZAPI_MESSAGE_DISTANCE);

	api_nh->vrf_id = nh->vrf_id;

	if (BGP_DEBUG(zebra, ZEBRA)) {
		struct vrf *vrf;

		vrf = vrf_lookup_by_id(nh->vrf_id);
		zlog_debug("%s: %s default route to %pNHvv(%s) table %d",
			   bgp->name_pretty, announce ? "adding" : "withdrawing",
			   nh, VRF_LOGNAME(vrf), table_id);
	}

	/* redirect IP */
	if (afi == AFI_IP && nh->gate.ipv4.s_addr != INADDR_ANY) {
		api_nh->gate.ipv4 = nh->gate.ipv4;
		api_nh->type = NEXTHOP_TYPE_IPV4;
	} else if (afi == AFI_IP6 && IPV6_ADDR_CMP(&nh->gate.ipv6, &in6addr_any)) {
		memcpy(&api_nh->gate.ipv6, &nh->gate.ipv6,
		       sizeof(struct in6_addr));
		api_nh->type = NEXTHOP_TYPE_IPV6;
	} else if (nh->vrf_id != bgp->vrf_id) {
		struct vrf *vrf;
		struct interface *ifp;

		vrf = vrf_lookup_by_id(nh->vrf_id);
		if (!vrf)
			return;
		/* create default route with interface <VRF>
		 * with nexthop-vrf <VRF>
		 */
		ifp = if_lookup_by_name_vrf(vrf->name, vrf);
		if (!ifp)
			return;
		api_nh->type = NEXTHOP_TYPE_IFINDEX;
		api_nh->ifindex = ifp->ifindex;
	}

	zclient_route_send(announce ? ZEBRA_ROUTE_ADD : ZEBRA_ROUTE_DELETE,
			   bgp_zclient, &api);
}

/* Send capabilities to RIB */
int bgp_zebra_send_capabilities(struct bgp *bgp, bool disable)
{
	struct zapi_cap api;
	int ret = BGP_GR_SUCCESS;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: Sending %sable for %s", __func__,
			   disable ? "dis" : "en", bgp->name_pretty);

	if (bgp_zclient == NULL) {
		if (BGP_DEBUG(zebra, ZEBRA) || BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: %s zclient invalid", __func__,
				   bgp->name_pretty);
		return BGP_GR_FAILURE;
	}

	if (bgp->vrf_id == VRF_UNKNOWN) {
		if (BGP_DEBUG(zebra, ZEBRA) || BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: %s VRF ID invalid", __func__, bgp->name_pretty);
		return BGP_GR_FAILURE;
	}


	/* Check if the client is connected */
	if ((bgp_zclient->sock < 0) || event_is_scheduled(bgp_zclient->t_connect)) {
		if (BGP_DEBUG(zebra, ZEBRA) || BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: %s client not connected", __func__,
				   bgp->name_pretty);
		return BGP_GR_FAILURE;
	}

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s(%d): Sending GR capability %s to zebra",
			   bgp->name_pretty, bgp->vrf_id,
			   disable ? "disabled" : "enabled");

	/* Check if capability is already sent. If the flag force is set
	 * send the capability since this can be initial bgp configuration
	 */
	memset(&api, 0, sizeof(api));
	if (disable) {
		api.cap = ZEBRA_CLIENT_GR_DISABLE;
		api.vrf_id = bgp->vrf_id;
	} else {
		api.cap = ZEBRA_CLIENT_GR_CAPABILITIES;
		api.stale_removal_time = bgp->rib_stale_time;
		api.vrf_id = bgp->vrf_id;
	}

	if (zclient_capabilities_send(ZEBRA_CLIENT_CAPABILITIES, bgp_zclient, &api)
	    == ZCLIENT_SEND_FAILURE) {
		zlog_err("%s(%d): Error sending GR capability to zebra",
			 bgp->name_pretty, bgp->vrf_id);
		ret = BGP_GR_FAILURE;
	} else {
		if (disable)
			bgp->present_zebra_gr_state = ZEBRA_GR_DISABLE;
		else
			bgp->present_zebra_gr_state = ZEBRA_GR_ENABLE;

		if (BGP_DEBUG(zebra, ZEBRA) || BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: %s send capability success", __func__, bgp->name_pretty);

		frrtrace(3, frr_bgp, gr_send_capabilities, bgp->name_pretty, bgp->vrf_id, disable);

		ret = BGP_GR_SUCCESS;
	}
	return ret;
}

/* Send route update pesding or completed status to RIB for the
 * specific AFI, SAFI
 */
int bgp_zebra_update(struct bgp *bgp, afi_t afi, safi_t safi,
		     enum zserv_client_capabilities type)
{
	struct zapi_cap api = {0};

	/*
	 * For non-default VRF do not communicate UPDATE_PENDING or
	 * UPDATE_COMPLTETE for l2vpn evpn AFI SAFI.
	 */
	if (IS_L2VPN_AFI_IN_NON_DEFAULT_VRF(bgp, afi, safi)) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: %s afi: %u safi: %u Command %s ignore", __func__,
				   bgp->name_pretty, afi, safi, zserv_gr_client_cap_string(type));

		return BGP_GR_SUCCESS;
	}

	/*
	 * SAFI_UNREACH has no forwarding state (purely control-plane UI-RIB).
	 * No need to communicate route sync status to zebra.
	 */
	if (safi == SAFI_UNREACH) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
			zlog_debug("%s: %s afi: %u safi: UNREACH Command %s ignore (no FIB)",
				   __func__, bgp->name_pretty, afi,
				   zserv_gr_client_cap_string(type));

		return BGP_GR_SUCCESS;
	}

	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s: %s afi: %u safi: %u Command %s", __func__,
			   bgp->name_pretty, afi, safi,
			   zserv_gr_client_cap_string(type));

	if (bgp_zclient == NULL) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: %s zclient == NULL, invalid", __func__,
				   bgp->name_pretty);
		return BGP_GR_FAILURE;
	}

	/* Check if the client is connected */
	if ((bgp_zclient->sock < 0) || event_is_scheduled(bgp_zclient->t_connect)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: %s client not connected", __func__,
				   bgp->name_pretty);
		return BGP_GR_FAILURE;
	}

	api.afi = afi;
	api.safi = safi;
	api.vrf_id = bgp->vrf_id;
	api.cap = type;

	if (zclient_capabilities_send(ZEBRA_CLIENT_CAPABILITIES, bgp_zclient, &api)
	    == ZCLIENT_SEND_FAILURE) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: %s error sending capability", __func__,
				   bgp->name_pretty);
		return BGP_GR_FAILURE;
	}

	frrtrace(4, frr_bgp, gr_zebra_update, bgp->name_pretty, afi, safi,
		 zserv_gr_client_cap_string(type));

	return BGP_GR_SUCCESS;
}


/* Send RIB stale timer update */
int bgp_zebra_stale_timer_update(struct bgp *bgp)
{
	struct zapi_cap api;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: %s Timer Update to %u", __func__,
			   bgp->name_pretty, bgp->rib_stale_time);

	if (bgp_zclient == NULL) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("zclient invalid");
		return BGP_GR_FAILURE;
	}

	/* Check if the client is connected */
	if ((bgp_zclient->sock < 0) || event_is_scheduled(bgp_zclient->t_connect)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: %s client not connected", __func__,
				   bgp->name_pretty);
		return BGP_GR_FAILURE;
	}

	memset(&api, 0, sizeof(api));
	api.cap = ZEBRA_CLIENT_RIB_STALE_TIME;
	api.stale_removal_time = bgp->rib_stale_time;
	api.vrf_id = bgp->vrf_id;
	if (zclient_capabilities_send(ZEBRA_CLIENT_CAPABILITIES, bgp_zclient, &api)
	    == ZCLIENT_SEND_FAILURE) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: %s error sending capability", __func__,
				   bgp->name_pretty);
		return BGP_GR_FAILURE;
	}

	return BGP_GR_SUCCESS;
}

int bgp_zebra_srv6_manager_get_locator_chunk(const char *name)
{
	return srv6_manager_get_locator_chunk(bgp_zclient, name);
}

int bgp_zebra_srv6_manager_release_locator_chunk(const char *name)
{
	return srv6_manager_release_locator_chunk(bgp_zclient, name);
}

/**
 * Ask the SRv6 Manager (zebra) about a specific locator
 *
 * @param name Locator name
 * @return 0 on success, -1 otherwise
 */
int bgp_zebra_srv6_manager_get_locator(const char *name)
{
	/*
	 * Send the Get Locator request to the SRv6 Manager and return the
	 * result
	 */
	return srv6_manager_get_locator(bgp_zclient, name);
}

/**
 * Ask the SRv6 Manager (zebra) to allocate a SID.
 *
 * Optionally, it is possible to provide an IPv6 address (sid_value parameter).
 *
 * When sid_value is provided, the SRv6 Manager allocates the requested SID
 * address, if the request can be satisfied (explicit allocation).
 *
 * When sid_value is not provided, the SRv6 Manager allocates any available SID
 * from the provided locator (dynamic allocation).
 *
 * @param ctx Context to be associated with the request SID
 * @param sid_value IPv6 address to be associated with the requested SID (optional)
 * @param locator_name Name of the locator from which the SID must be allocated
 * @param sid_func SID Function allocated by the SRv6 Manager.
 */
bool bgp_zebra_request_srv6_sid(const struct srv6_sid_ctx *ctx,
				struct in6_addr *sid_value,
				const char *locator_name, uint32_t *sid_func)
{
	int ret;

	if (!ctx || !locator_name)
		return false;

	/*
	 * Send the Get SRv6 SID request to the SRv6 Manager and check the
	 * result
	 */
	ret = srv6_manager_get_sid(bgp_zclient, ctx, sid_value, locator_name, sid_func, false);
	if (ret < 0) {
		zlog_warn("%s: error getting SRv6 SID!", __func__);
		return false;
	}

	return true;
}

/**
 * Ask the SRv6 Manager (zebra) to release a previously allocated SID.
 *
 * This function is used to tell the SRv6 Manager that BGP no longer intends
 * to use the SID.
 *
 * @param ctx Context to be associated with the SID to be released
 * @param locator_name Parent locator of the SID
 */
void bgp_zebra_release_srv6_sid(const struct srv6_sid_ctx *ctx, const char *locator_name)
{
	int ret;

	if (!ctx || !locator_name)
		return;

	/*
	 * Send the Release SRv6 SID request to the SRv6 Manager and check the
	 * result
	 */
	ret = srv6_manager_release_sid(bgp_zclient, ctx, locator_name, false);
	if (ret < 0) {
		zlog_warn("%s: error releasing SRv6 SID!", __func__);
		return;
	}
}

void bgp_zebra_send_nexthop_label(int cmd, mpls_label_t label,
				  ifindex_t ifindex, vrf_id_t vrf_id,
				  enum lsp_types_t ltype, struct prefix *p,
				  uint8_t num_labels, mpls_label_t out_labels[])
{
	struct zapi_labels zl = {};
	struct zapi_nexthop *znh;
	int i = 0;

	zl.type = ltype;
	zl.local_label = label;
	zl.nexthop_num = 1;
	znh = &zl.nexthops[0];
	if (p->family == AF_INET)
		IPV4_ADDR_COPY(&znh->gate.ipv4, &p->u.prefix4);
	else
		IPV6_ADDR_COPY(&znh->gate.ipv6, &p->u.prefix6);
	if (ifindex == IFINDEX_INTERNAL)
		znh->type = (p->family == AF_INET) ? NEXTHOP_TYPE_IPV4
						   : NEXTHOP_TYPE_IPV6;
	else
		znh->type = (p->family == AF_INET) ? NEXTHOP_TYPE_IPV4_IFINDEX
						   : NEXTHOP_TYPE_IPV6_IFINDEX;
	znh->ifindex = ifindex;
	znh->vrf_id = vrf_id;
	if (num_labels == 0)
		znh->label_num = 0;
	else {
		if (num_labels > MPLS_MAX_LABELS)
			znh->label_num = MPLS_MAX_LABELS;
		else
			znh->label_num = num_labels;
		for (i = 0; i < znh->label_num; i++)
			znh->labels[i] = out_labels[i];
	}
	/* vrf_id is DEFAULT_VRF */
	zebra_send_mpls_labels(bgp_zclient, cmd, &zl);
}

bool bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
				   bool label_auto)
{
	int ret;
	uint32_t start, end;

	if (!bgp_zclient_sync || !bgp_zebra_label_manager_ready())
		return false;

	ret = lm_get_label_chunk(bgp_zclient_sync, 0, base, chunk_size, &start,
				 &end);
	if (ret < 0) {
		zlog_warn("%s: error getting label range!", __func__);
		return false;
	}

	if (start > end || start < MPLS_LABEL_UNRESERVED_MIN ||
	    end > MPLS_LABEL_UNRESERVED_MAX) {
		flog_err(EC_BGP_LM_ERROR, "%s: Invalid Label chunk: %u - %u",
			 __func__, start, end);
		return false;
	}

	if (label_auto)
		/* label automatic is serviced by the bgp label pool
		 * manager, which allocates label chunks in
		 * pre-pools, and which needs to be notified about
		 * new chunks availability
		 */
		bgp_lp_event_chunk(start, end);

	return true;
}

void bgp_zebra_release_label_range(uint32_t start, uint32_t end)
{
	int ret;

	if (!bgp_zclient_sync || !bgp_zebra_label_manager_ready())
		return;


	ret = lm_release_label_chunk(bgp_zclient_sync, start, end);
	if (ret < 0)
		zlog_warn("%s: error releasing label range!", __func__);
}

int bgp_zebra_send_vpws_local(const char *instance, const char *ac_ifname,
			      const char *bridge_ifname, const struct in6_addr *local_sid,
			      uint8_t l2_encap_mode)
{
	struct zapi_vpws_local api = {};
	struct stream *s;


	strlcpy(api.instance_name, instance, sizeof(api.instance_name));
	strlcpy(api.ac_ifname, ac_ifname, sizeof(api.ac_ifname));
	strlcpy(api.bridge_ifname, bridge_ifname, sizeof(api.bridge_ifname));
	api.local_sid = *local_sid;
	api.l2_encap_mode = l2_encap_mode;

	s = bgp_zclient->obuf;
	zapi_vpws_local_encode(ZEBRA_VPWS_LOCAL_ADD, s, &api);
	return zclient_send_message(bgp_zclient);
}


int bgp_zebra_send_vpws_local_del(const char *instance)
{
	zapi_vpws_name_encode(ZEBRA_VPWS_LOCAL_DEL, bgp_zclient->obuf, instance);
	return zclient_send_message(bgp_zclient);
}

int bgp_zebra_send_vpws_remote(const char *instance, const struct in6_addr *peer_sid)
{
	struct zapi_vpws_remote api = {};

	strlcpy(api.instance_name, instance, sizeof(api.instance_name));
	api.peer_sid = *peer_sid;

	zapi_vpws_remote_encode(ZEBRA_VPWS_REMOTE_ADD, bgp_zclient->obuf, &api);
	return zclient_send_message(bgp_zclient);
}

int bgp_zebra_send_vpws_remote_del(const char *instance)
{
	zapi_vpws_name_encode(ZEBRA_VPWS_REMOTE_DEL, bgp_zclient->obuf, instance);
	return zclient_send_message(bgp_zclient);
}
