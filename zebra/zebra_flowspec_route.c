// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>
#include "lib/if.h"
#include "lib/nexthop.h"
#include "log.h"
#include "zebra/rib.h"
#include "zebra/zebra_nhg.h"
#include "zebra/table_manager.h"
#include "zebra/zebra_flowspec_queue.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_vrf.h"

/* Table-manager lease ownership is independent of the RIB instance. */
#define FSC_TABLE_LEASE_INSTANCE UINT16_MAX

static struct table_manager_chunk *flowspec_table_reserve(struct zebra_vrf *zvrf)
{
	struct table_manager_chunk *chunk;
#ifdef __linux__
	uint32_t skipped[RT_TABLE_ID_LOCAL - RT_TABLE_ID_COMPAT + 1];
	unsigned int count = 0;

	/* Hold reserved IDs until a usable lease is allocated so the native
	 * allocator cannot immediately hand back the same free chunk.
	 */
	while ((chunk = assign_table_chunk(ZEBRA_ROUTE_PBR, FSC_TABLE_LEASE_INSTANCE, 1, zvrf)) !=
	       NULL) {
		if (chunk->start >= RT_TABLE_ID_COMPAT && chunk->start <= RT_TABLE_ID_LOCAL) {
			skipped[count++] = chunk->start;
			continue;
		}
		break;
	}
	while (count) {
		uint32_t table = skipped[--count];

		release_table_chunk(ZEBRA_ROUTE_PBR, FSC_TABLE_LEASE_INSTANCE, table, table, zvrf);
	}
#else
	chunk = assign_table_chunk(ZEBRA_ROUTE_PBR, FSC_TABLE_LEASE_INSTANCE, 1, zvrf);
#endif
	if (chunk && !chunk->start) {
		release_table_chunk(ZEBRA_ROUTE_PBR, FSC_TABLE_LEASE_INSTANCE, 0, 0, zvrf);
		return NULL;
	}
	return chunk;
}

bool zebra_flowspec_vrf_ready(vrf_id_t vrf_id, uint32_t table)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(vrf_id);

	return !vrf_is_backend_netns() && zvrf && zvrf_is_active(zvrf) && zvrf->table_id == table;
}

uint32_t zebra_flowspec_route_reserve(struct in_addr gateway)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);
	struct table_manager_chunk *chunk;
	struct prefix destination = { .family = AF_INET };
	struct nexthop nh = {
		.type = NEXTHOP_TYPE_IPV4,
		.vrf_id = VRF_DEFAULT,
		.gate.ipv4 = gateway,
		.weight = 1,
	};
	uint32_t table;

	if (!zvrf || !zvrf->tbl_mgr)
		return 0;
	chunk = flowspec_table_reserve(zvrf);
	if (!chunk)
		return 0;
	table = chunk->start;
	if (rib_add(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_PBR, FSC_ROUTE_INSTANCE,
		    ZEBRA_FLAG_ALLOW_RECURSION, &destination, NULL, &nh, 0, table, 0, 0, 0, 0,
		    false, false) < 0) {
		release_table_chunk(ZEBRA_ROUTE_PBR, FSC_TABLE_LEASE_INSTANCE, table, chunk->end,
				    zvrf);
		return 0;
	}
	return table;
}

static bool flowspec_nexthop_usable(const struct nexthop_group *group, struct in_addr gateway)
{
	const struct nexthop *nh = group->nexthop;

	if (!nh || (nh->type != NEXTHOP_TYPE_IPV4 && nh->type != NEXTHOP_TYPE_IPV4_IFINDEX) ||
	    nh->gate.ipv4.s_addr != gateway.s_addr)
		return false;

	/* A route can retain its installed bit while the link is going down. */
	for (; nh; nh = nexthop_next(nh)) {
		const struct interface *ifp;

		if (!CHECK_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE) ||
		    CHECK_FLAG(nh->flags, NEXTHOP_FLAG_RECURSIVE) || !nh->ifindex)
			continue;

		ifp = if_lookup_by_index(nh->ifindex, nh->vrf_id);
		if (ifp && if_is_operative(ifp))
			return true;
	}
	return false;
}

bool zebra_flowspec_route_ready(uint32_t table, struct in_addr gateway)
{
	struct route_table *rib = zebra_vrf_lookup_table_with_table_id(AFI_IP, SAFI_UNICAST,
								       VRF_DEFAULT, table);
	const struct prefix destination = { .family = AF_INET };
	struct route_node *rn = rib ? route_node_lookup(rib, &destination) : NULL;
	const rib_dest_t *dest;
	const struct route_entry *route;
	bool ready = false;

	if (!rn)
		return false;
	dest = rib_dest_from_rnode(rn);
	route = dest ? dest->selected_fib : NULL;
	if (route && route->type == ZEBRA_ROUTE_PBR && route->instance == FSC_ROUTE_INSTANCE &&
	    !CHECK_FLAG(route->status, ROUTE_ENTRY_REMOVED) &&
	    CHECK_FLAG(route->status, ROUTE_ENTRY_INSTALLED) && route->nhe)
		ready = flowspec_nexthop_usable(&route->nhe->nhg, gateway);
	route_unlock_node(rn);
	return ready;
}

bool zebra_flowspec_route_remove(uint32_t table)
{
	const struct prefix destination = { .family = AF_INET };

	if (!zrouter.ribq)
		return false;
	rib_delete(AFI_IP, SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_PBR, FSC_ROUTE_INSTANCE, 0,
		   &destination, NULL, NULL, 0, table, 0, 0, false);
	return true;
}

bool zebra_flowspec_route_in_rib(uint32_t table)
{
	const struct prefix destination = { .family = AF_INET };
	struct route_table *rib = zebra_vrf_lookup_table_with_table_id(AFI_IP, SAFI_UNICAST,
								       VRF_DEFAULT, table);
	struct route_node *rn = rib ? route_node_lookup(rib, &destination) : NULL;
	struct route_entry *re;
	bool found = false;

	if (!rn)
		return false;
	RNODE_FOREACH_RE (rn, re) {
		if (re->type == ZEBRA_ROUTE_PBR && re->instance == FSC_ROUTE_INSTANCE) {
			found = true;
			break;
		}
	}
	route_unlock_node(rn);
	return found;
}

void zebra_flowspec_table_release(uint32_t table)
{
	struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(VRF_DEFAULT);

	release_table_chunk(ZEBRA_ROUTE_PBR, FSC_TABLE_LEASE_INSTANCE, table, table, zvrf);
}

bool zebra_flowspec_rule_update(uint32_t mark, uint32_t table, bool install)
{
	struct zebra_pbr_rule rule = {
		.sock = ZEBRA_FLOWSPEC_RULE_SOCK,
		.vrf_id = VRF_DEFAULT,
		.rule = {
			.family = AF_INET,
			.priority = ZEBRA_FLOWSPEC_RULE_PRIORITY,
			.filter = {
				.filter_bm = PBR_FILTER_FWMARK,
				.fwmark = fsc_packet_mark(mark),
			},
			.action = { .flags = PBR_ACTION_TABLE, .table = table },
		},
	};
	enum zebra_dplane_result result;

	result = install ? dplane_pbr_rule_add(&rule) : dplane_pbr_rule_delete(&rule);
	return result == ZEBRA_DPLANE_REQUEST_QUEUED;
}
