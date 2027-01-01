// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Router ID for zebra daemon.
 *
 * Copyright (C) 2004 James R. Leu
 *
 * This file is part of Quagga routing suite.
 */

#include <zebra.h>

#include "if.h"
#include "vty.h"
#include "sockunion.h"
#include "prefix.h"
#include "stream.h"
#include "command.h"
#include "memory.h"
#include "ioctl.h"
#include "connected.h"
#include "network.h"
#include "log.h"
#include "table.h"
#include "rib.h"
#include "vrf.h"

#include "zebra/zebra_router.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_vrf.h"
#include "zebra/router-id.h"
#include "zebra/redistribute.h"

static int rid_cmp(const struct zebra_connected *a, const struct zebra_connected *b)
{
	const struct prefix *pa = a->ifc->address;
	const struct prefix *pb = b->ifc->address;
	int ret;

	if (pa->family != pb->family)
		return numcmp(pa->family, pb->family);

	if (pa->family == AF_INET)
		ret = IPV4_ADDR_CMP(&pa->u.prefix4, &pb->u.prefix4);
	else
		ret = IPV6_ADDR_CMP(&pa->u.prefix6, &pb->u.prefix6);

	if (ret)
		return ret;

	return numcmp(pa->prefixlen, pb->prefixlen);
}

/*
 * Not unique: the same address can be on more than one interface,
 * and every one of them is a candidate until it is removed.
 */
DECLARE_RBTREE_NONUNIQ(rid_tree, struct zebra_connected, rid_item, rid_cmp);

/*
 * The highest loopback address wins, else the highest address on
 * any other interface.
 */
static const struct prefix *router_id_best(const struct rid_tree_head *rid_lo,
					   const struct rid_tree_head *rid_all)
{
	const struct zebra_connected *zc;

	zc = rid_tree_const_last(rid_lo);
	if (!zc)
		zc = rid_tree_const_last(rid_all);

	return zc ? zc->ifc->address : NULL;
}

static void router_id_remove(struct zebra_connected *zc)
{
	rid_tree_del(zc->rid_head, zc);
	zc->rid_head = NULL;
}

static int router_id_bad_address(struct connected *ifc)
{
	/* non-redistributable addresses shouldn't be used for RIDs either */
	if (!zebra_check_addr(ifc->address))
		return 1;

	return 0;
}

static bool router_id_v6_is_any(struct prefix *p)
{
	return IPV6_ADDR_CMP(&p->u.prefix6, &in6addr_any) == 0;
}

int router_id_get(afi_t afi, struct prefix *p, struct zebra_vrf *zvrf)
{
	const struct prefix *best;

	switch (afi) {
	case AFI_IP:
		p->u.prefix4.s_addr = INADDR_ANY;
		p->family = AF_INET;
		p->prefixlen = IPV4_MAX_BITLEN;
		if (zvrf->rid_user_assigned.u.prefix4.s_addr != INADDR_ANY) {
			p->u.prefix4.s_addr = zvrf->rid_user_assigned.u.prefix4.s_addr;
		} else {
			best = router_id_best(&zvrf->rid_lo_tree, &zvrf->rid_all_tree);
			if (best)
				p->u.prefix4 = best->u.prefix4;
		}
		return 0;
	case AFI_IP6:
		p->u.prefix6 = in6addr_any;
		p->family = AF_INET6;
		p->prefixlen = IPV6_MAX_BITLEN;
		if (!router_id_v6_is_any(&zvrf->rid6_user_assigned)) {
			p->u.prefix6 = zvrf->rid6_user_assigned.u.prefix6;
		} else {
			best = router_id_best(&zvrf->rid6_lo_tree, &zvrf->rid6_all_tree);
			if (best)
				p->u.prefix6 = best->u.prefix6;
		}
		return 0;
	case AFI_UNSPEC:
	case AFI_L2VPN:
	case AFI_BGP_LS:
	case AFI_MAX:
		return -1;
	}

	assert(!"Reached end of function we should never hit");
	return -1;
}

static void _notify_router_id_change(afi_t afi, struct prefix *new, struct zebra_vrf *zvrf)
{
	struct zserv *client;
	char vrf_path[XPATH_MAXLEN];

	if (afi == AFI_IP)
		snprintf(vrf_path, sizeof(vrf_path),
			 "/frr-vrf:lib/vrf[name=\"%s\"]/frr-zebra:zebra/router-id",
			 zvrf->vrf->name);
	else
		snprintf(vrf_path, sizeof(vrf_path),
			 "/frr-vrf:lib/vrf[name=\"%s\"]/frr-zebra:zebra/ipv6-router-id",
			 zvrf->vrf->name);

	nb_notif_add(vrf_path);

	frr_each (zserv_client_list, &zrouter.client_list, client)
		zsend_router_id_update(client, afi, new, zvrf_id(zvrf));
}

int router_id_set(afi_t afi, struct prefix *p, struct zebra_vrf *zvrf)
{
	struct prefix after, before;

	router_id_get(afi, &before, zvrf);

	switch (afi) {
	case AFI_IP:
		zvrf->rid_user_assigned.u.prefix4.s_addr = p->u.prefix4.s_addr;
		break;
	case AFI_IP6:
		zvrf->rid6_user_assigned.u.prefix6 = p->u.prefix6;
		break;
	case AFI_UNSPEC:
	case AFI_L2VPN:
	case AFI_BGP_LS:
	case AFI_MAX:
		return -1;
	}

	router_id_get(afi, &after, zvrf);

	/*
	 * If we've been told that the router-id is exactly the same
	 * do we need to really do anything here?
	 */
	if (prefix_same(&before, &after))
		return 0;

	_notify_router_id_change(afi, &after, zvrf);

	return 0;
}

/*
 * Return the candidate tree that ifc's address belongs in, and its afi,
 * or NULL if the address family is not one we pick router-ids from.
 */
static struct rid_tree_head *router_id_tree(struct zebra_vrf *zvrf,
					    const struct connected *ifc, afi_t *afi)
{
	bool loopback = if_is_loopback(ifc->ifp);

	switch (ifc->address->family) {
	case AF_INET:
		*afi = AFI_IP;
		return loopback ? &zvrf->rid_lo_tree : &zvrf->rid_all_tree;
	case AF_INET6:
		*afi = AFI_IP6;
		return loopback ? &zvrf->rid6_lo_tree : &zvrf->rid6_all_tree;
	}

	return NULL;
}

void router_id_add_address(struct connected *ifc)
{
	struct prefix before;
	struct prefix after;
	struct zebra_vrf *zvrf = ifc->ifp->vrf->info;
	struct zebra_connected *zc = zebra_connected_get(ifc);
	struct rid_tree_head *head;
	afi_t afi = AFI_UNSPEC;

	/* Already a candidate */
	if (zc->rid_head)
		return;

	if (router_id_bad_address(ifc))
		return;

	head = router_id_tree(zvrf, ifc, &afi);
	if (!head)
		return;

	router_id_get(afi, &before, zvrf);

	rid_tree_add(head, zc);
	zc->rid_head = head;

	router_id_get(afi, &after, zvrf);

	if (prefix_same(&before, &after))
		return;

	_notify_router_id_change(afi, &after, zvrf);
}

void router_id_del_address(struct connected *ifc)
{
	struct prefix after;
	struct prefix before;
	struct zebra_vrf *zvrf = ifc->ifp->vrf->info;
	struct zebra_connected *zc = zebra_connected_get(ifc);
	afi_t afi;

	/* Not a candidate */
	if (!zc->rid_head)
		return;

	afi = family2afi(ifc->address->family);

	router_id_get(afi, &before, zvrf);

	router_id_remove(zc);

	router_id_get(afi, &after, zvrf);

	if (prefix_same(&before, &after))
		return;

	_notify_router_id_change(afi, &after, zvrf);
}

DEFUN (show_ip_router_id,
       show_ip_router_id_cmd,
       "show [ip|ipv6] router-id [vrf NAME]",
       SHOW_STR
       IP_STR
       IPV6_STR
       "Show the configured router-id\n"
       VRF_CMD_HELP_STR)
{
	int idx = 0;
	vrf_id_t vrf_id = VRF_DEFAULT;
	struct zebra_vrf *zvrf;
	const char *vrf_name = "default";
	char addr_name[INET6_ADDRSTRLEN];
	int is_ipv6 = 0;

	is_ipv6 = argv_find(argv, argc, "ipv6", &idx);

	if (argv_find(argv, argc, "NAME", &idx)) {
		if (!vrf_get_id(vty, &vrf_id, argv[idx]->arg, false))
			return CMD_WARNING;
		vrf_name = argv[idx]->arg;
	}

	zvrf = zebra_vrf_lookup_by_id(vrf_id);

	if (zvrf != NULL) {
		if (is_ipv6) {
			if (router_id_v6_is_any(&zvrf->rid6_user_assigned))
				return CMD_SUCCESS;
			inet_ntop(AF_INET6, &zvrf->rid6_user_assigned.u.prefix6,
				  addr_name, sizeof(addr_name));
		} else {
			if (zvrf->rid_user_assigned.u.prefix4.s_addr
			    == INADDR_ANY)
				return CMD_SUCCESS;
			inet_ntop(AF_INET, &zvrf->rid_user_assigned.u.prefix4,
				  addr_name, sizeof(addr_name));
		}

		vty_out(vty, "zebra:\n");
		vty_out(vty, "     router-id %s vrf %s\n", addr_name, vrf_name);
	}

	return CMD_SUCCESS;
}

void router_id_cmd_init(void)
{
	install_element(VIEW_NODE, &show_ip_router_id_cmd);
}

void router_id_init(struct zebra_vrf *zvrf)
{
	rid_tree_init(&zvrf->rid_all_tree);
	rid_tree_init(&zvrf->rid_lo_tree);
	rid_tree_init(&zvrf->rid6_all_tree);
	rid_tree_init(&zvrf->rid6_lo_tree);

	memset(&zvrf->rid_user_assigned, 0, sizeof(zvrf->rid_user_assigned));
	memset(&zvrf->rid6_user_assigned, 0, sizeof(zvrf->rid6_user_assigned));

	zvrf->rid_user_assigned.family = AF_INET;
	zvrf->rid_user_assigned.prefixlen = IPV4_MAX_BITLEN;
	zvrf->rid6_user_assigned.family = AF_INET6;
	zvrf->rid6_user_assigned.prefixlen = IPV6_MAX_BITLEN;
}

/*
 * The candidates belong to their connected addresses, so emptying a
 * tree only unlinks them.
 */
static void router_id_tree_empty(struct rid_tree_head *head)
{
	struct zebra_connected *zc;

	while ((zc = rid_tree_pop(head)))
		zc->rid_head = NULL;

	rid_tree_fini(head);
}

void router_id_terminate(struct zebra_vrf *zvrf)
{
	router_id_tree_empty(&zvrf->rid_all_tree);
	router_id_tree_empty(&zvrf->rid_lo_tree);
	router_id_tree_empty(&zvrf->rid6_all_tree);
	router_id_tree_empty(&zvrf->rid6_lo_tree);
}

/*
 * A connected address is being freed.  It is normally no longer a
 * candidate by now, since router_id_del_address() runs when the
 * address goes away, but make sure the tree can never be left
 * pointing at freed memory.
 */
void router_id_connected_free(struct connected *ifc)
{
	struct zebra_connected *zc = zebra_connected_get(ifc);

	if (zc->rid_head)
		router_id_remove(zc);
}
