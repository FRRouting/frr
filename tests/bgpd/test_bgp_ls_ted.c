// SPDX-License-Identifier: GPL-2.0-or-later
/* Regression test for BGP-LS link origination after a reverse-edge UPDATE. */

#include <zebra.h>

#include "frr_pthread.h"
#include "privs.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_ls_nlri.h"
#include "bgpd/bgp_ls_ted.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_table.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static struct ls_node_id node_id(uint8_t id)
{
	struct ls_node_id result = {
		.origin = ISIS_L2,
		.id.iso.level = 2,
	};

	result.id.iso.sys_id[ISO_SYS_ID_LEN - 1] = id;
	return result;
}

static struct in_addr ipv4(const char *address)
{
	struct in_addr result;

	assert(inet_pton(AF_INET, address, &result) == 1);
	return result;
}

static struct ls_attributes *edge_attributes(uint8_t advertiser, const char *local,
					     const char *remote)
{
	struct ls_attributes *attributes;

	attributes = ls_attributes_new(node_id(advertiser), ipv4(local), in6addr_any, 0);
	assert(attributes);

	attributes->standard.remote = ipv4(remote);
	SET_FLAG(attributes->flags, LS_ATTR_NEIGH_ADDR);
	return attributes;
}

static size_t count_link_nlris(struct bgp *bgp)
{
	struct bgp_table *table = bgp->rib[AFI_BGP_LS][SAFI_BGP_LS];
	struct bgp_dest *dest;
	size_t count = 0;

	if (!table)
		return 0;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
		if (dest->ls_nlri && dest->ls_nlri->nlri_type == BGP_LS_NLRI_TYPE_LINK)
			count++;

	return count;
}

static int test_reverse_edge_update(struct bgp *bgp)
{
	struct ls_message msg = {
		.event = LS_MSG_EVENT_ADD,
		.type = LS_MSG_TYPE_ATTRIBUTES,
		.data.attr = edge_attributes(3, "192.0.2.3", "192.0.2.5"),
	};
	struct ls_attributes *reverse_attributes;
	struct ls_edge *reverse_edge;
	size_t before;
	size_t after;
	bool ok;

	/* The first edge arrives before its destination or reverse edge. */
	assert(bgp_ls_process_message(bgp, &msg) == 0);
	before = count_link_nlris(bgp);

	/* The existing edge matches this reverse edge but has no destination. */
	reverse_attributes = edge_attributes(5, "192.0.2.5", "192.0.2.3");
	reverse_edge = ls_find_edge_by_destination(bgp->ls_info->ted, reverse_attributes);
	assert(reverse_edge && reverse_edge->destination == NULL);

	/* Keep the triggering UPDATE explicit; an ADD would take another path. */
	msg.event = LS_MSG_EVENT_UPDATE;
	msg.data.attr = reverse_attributes;
	assert(bgp_ls_process_message(bgp, &msg) == 0);
	after = count_link_nlris(bgp);

	ok = before == 0 && after == 2;
	printf("reverse-edge UPDATE originates both links: %s\n", ok ? "OK" : "failed");
	return !ok;
}

int main(void)
{
	struct bgp *bgp;
	as_t asn = 65000;
	int failed;

	setvbuf(stdout, NULL, _IONBF, 0);
	qobj_init();
	cmd_init(1);
	zlog_aux_init("NONE: ", LOG_ERR);
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init(0);
	bgp_pthreads_run();

	assert(bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) >= 0);
	failed = test_reverse_edge_update(bgp);

	bgp_delete(bgp);
	bgp_pthreads_finish();
	return failed;
}
