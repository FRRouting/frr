// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP connected_table unit tests
 *
 * Copyright (c) 2026, Palo Alto Networks, Inc.
 * Enke Chen <enchen@paloaltonetworks.com>
 */

#include <zebra.h>
#include <assert.h>

#include "debug.h"
#include "if.h"
#include "memory.h"
#include "plist.h"
#include "prefix.h"
#include "vrf.h"
#include "frr_pthread.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_dump.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_zebra.h"

struct zebra_privs_t bgpd_privs = { 0 };
struct event_loop *master;

static void bgp_startup(void)
{
	cmd_init(1);
	debug_init();
	zlog_aux_init("NONE: ", LOG_DEBUG);
	zprivs_preinit(&bgpd_privs);
	zprivs_init(&bgpd_privs);

	master = event_master_create(NULL);
	nb_init(master, NULL, 0, false, false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init(0);
	bgp_pthreads_run();
}

static void bgp_shutdown(void)
{
	struct bgp *bgp;
	struct listnode *node, *nnode;

	bgp_terminate();
	bgp_close();
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_delete(bgp);
	bgp_dump_finish();
	bgp_route_finish();
	bgp_route_map_terminate();
	bgp_attr_finish();
	bgp_labels_finish();
	bgp_lp_finish();
	bgp_evpn_mh_finish();
	bgp_pthreads_finish();
	access_list_add_hook(NULL);
	access_list_delete_hook(NULL);
	access_list_reset();
	as_list_add_hook(NULL);
	as_list_delete_hook(NULL);
	bgp_filter_reset();
	prefix_list_add_hook(NULL);
	prefix_list_delete_hook(NULL);
	prefix_list_reset();
	community_list_terminate(bgp_clist);
	vrf_terminate();
	bgp_zebra_destroy();

	bf_free(bm->rd_idspace);
	list_delete(&bm->bgp);
	list_delete(&bm->addresses);
	memset(bm, 0, sizeof(*bm));

	vty_terminate();
	cmd_terminate();
	nb_terminate();
	yang_terminate();
	zprivs_terminate(&bgpd_privs);
	event_master_free(master);
	master = NULL;
}

/*
 * Probe the connected_table for a /32 host address using longest-prefix match
 * — identical to what bgp_multiaccess_check_v4() does internally.
 */
static bool connected_table_has(struct bgp *bgp, const char *host_addr_str)
{
	struct prefix p;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;

	str2prefix(host_addr_str, &p);
	p.prefixlen = IPV4_MAX_BITLEN;
	dest = bgp_node_match(bgp->connected_table[AFI_IP], &p);
	return dest != NULL;
}

static struct connected *make_ifc(struct interface *ifp, const char *addr_str,
				  uint16_t flags)
{
	struct connected *ifc;
	struct prefix *p;

	ifc = connected_new();
	ifc->ifp = ifp;
	ifc->flags = flags;
	p = prefix_new();
	str2prefix(addr_str, p);
	ifc->address = p;
	if_connected_add_tail(ifp->connected, ifc);
	return ifc;
}

static void free_ifc(struct interface *ifp, struct connected *ifc)
{
	if_connected_del(ifp->connected, ifc);
	connected_free(&ifc);
}

/* Basic: add inserts the masked subnet; delete removes it. */
static void test_add_delete(struct bgp *bgp, struct interface *ifp)
{
	struct connected *ifc = make_ifc(ifp, "10.0.0.1/24", 0);

	bgp_connected_add(bgp, ifc);
	assert(connected_table_has(bgp, "10.0.0.1"));
	assert(connected_table_has(bgp, "10.0.0.254")); /* any addr in subnet */

	bgp_connected_delete(bgp, ifc);
	assert(!connected_table_has(bgp, "10.0.0.1"));

	free_ifc(ifp, ifc);
	printf("PASS: %s\n", __func__);
}

/*
 * Core fix: bgp_ifp_down() must not remove the connected_table entry.
 * The entry must survive the interface-down hook and only be removed
 * when the subsequent ZEBRA_INTERFACE_ADDRESS_DELETE arrives (simulated
 * here by calling bgp_connected_delete() directly).
 */
static void test_down_preserves(struct bgp *bgp, struct interface *ifp)
{
	struct connected *ifc = make_ifc(ifp, "10.1.0.1/24", 0);

	bgp_connected_add(bgp, ifc);
	assert(connected_table_has(bgp, "10.1.0.1"));

	/*
	 * Drive the real interface-down path.  if_down_via_zapi() fires the
	 * if_down hook, which calls bgp_ifp_down().  With our fix, bgp_ifp_down()
	 * does not call bgp_connected_delete(), so the entry must survive.
	 */
	UNSET_FLAG(ifp->flags, IFF_UP | IFF_RUNNING);
	if_down_via_zapi(ifp);
	assert(connected_table_has(bgp, "10.1.0.1"));

	/*
	 * Simulate the ZEBRA_INTERFACE_ADDRESS_DELETE that Zebra sends via
	 * if_uninstall_connected() after the interface goes down.  This is
	 * the authoritative signal that removes the entry.
	 */
	bgp_connected_delete(bgp, ifc);
	assert(!connected_table_has(bgp, "10.1.0.1"));

	/* Bring the interface back UP and verify the entry is restored. */
	SET_FLAG(ifp->flags, IFF_UP | IFF_RUNNING);
	bgp_connected_add(bgp, ifc);
	assert(connected_table_has(bgp, "10.1.0.1"));

	bgp_connected_delete(bgp, ifc);
	free_ifc(ifp, ifc);
	printf("PASS: %s\n", __func__);
}


/*
 * Two host addresses in the same /24 must resolve to the same bgp_dest node.
 * This is the structural invariant that bgp_multiaccess_check_v4() relies on:
 * it looks up the nexthop and the peer separately and compares the resulting
 * bgp_dest pointers.
 */
static void test_same_subnet_node(struct bgp *bgp, struct interface *ifp)
{
	struct bgp_dest *d1, *d2;
	struct prefix p1, p2;
	struct connected *ifc1 = make_ifc(ifp, "10.2.0.1/24", 0);
	struct connected *ifc2 =
		make_ifc(ifp, "10.2.0.5/24", ZEBRA_IFA_SECONDARY);

	bgp_connected_add(bgp, ifc1);
	bgp_connected_add(bgp, ifc2); /* same masked subnet — refcnt becomes 2 */

	str2prefix("10.2.0.3/32", &p1);
	str2prefix("10.2.0.7/32", &p2);
	d1 = bgp_node_match(bgp->connected_table[AFI_IP], &p1);
	d2 = bgp_node_match(bgp->connected_table[AFI_IP], &p2);

	assert(d1 != NULL);
	assert(d1 == d2); /* same node — split-horizon check would fire */

	/* Release match references before deletes so the node refcount is clean. */
	bgp_dest_unlock_node(d1);
	bgp_dest_unlock_node(d2);

	bgp_connected_delete(bgp, ifc2);
	bgp_connected_delete(bgp, ifc1);
	assert(!connected_table_has(bgp, "10.2.0.1"));

	free_ifc(ifp, ifc2);
	free_ifc(ifp, ifc1);
	printf("PASS: %s\n", __func__);
}

int main(void)
{
	struct bgp *bgp;
	struct interface *ifp;
	as_t as = 65001;

	bgp_startup();

	bgp_get(&bgp, &as, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL,
		ASNOTATION_PLAIN);
	assert(bgp);

	ifp = if_get_by_name("eth0", VRF_DEFAULT, VRF_DEFAULT_NAME);
	SET_FLAG(ifp->flags, IFF_UP | IFF_RUNNING);

	test_add_delete(bgp, ifp);
	test_down_preserves(bgp, ifp);
	test_same_subnet_node(bgp, ifp);

	bgp_shutdown();
	return 0;
}
