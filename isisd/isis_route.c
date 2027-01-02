// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IS-IS Rout(e)ing protocol               - isis_route.c
 * Copyright (C) 2001,2002   Sampo Saaristo
 *                           Tampere University of Technology
 *                           Institute of Communications Engineering
 * Copyright (C) 2003        Ofer Wald, Hannes Gredler
 *
 *                                         based on ../ospf6d/ospf6_route.[ch]
 *                                         by Yasuhiro Ohara
 */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "vty.h"
#include "log.h"
#include "lib_errors.h"
#include "memory.h"
#include "prefix.h"
#include "hash.h"
#include "if.h"
#include "table.h"
#include "srcdest_table.h"

#include "isis_constants.h"
#include "isis_common.h"
#include "isis_flags.h"
#include "isisd.h"
#include "isis_misc.h"
#include "isis_adjacency.h"
#include "isis_circuit.h"
#include "isis_pdu.h"
#include "isis_lsp.h"
#include "isis_spf.h"
#include "isis_spf_private.h"
#include "isis_route.h"
#include "isis_zebra.h"
#include "isis_flex_algo.h"

DEFINE_MTYPE_STATIC(ISISD, ISIS_NEXTHOP, "ISIS nexthop");
DEFINE_MTYPE_STATIC(ISISD, ISIS_ROUTE_INFO, "ISIS route info");
DEFINE_MTYPE_STATIC(ISISD, ISIS_ROUTE_PSID, "ISIS route Prefix-SID");
DEFINE_MTYPE_STATIC(ISISD, ISIS_ROUTE_TABLE_INFO, "ISIS route table info");


DEFINE_HOOK(isis_route_update_hook,
	    (struct isis_area *area, struct prefix *prefix,
	     struct isis_route_info *route_info),
	    (area, prefix, route_info));

static struct isis_nexthop *nexthoplookup(struct list *nexthops, int family, union g_addr *ip,
					  ifindex_t ifindex);
static void isis_route_update(struct isis_area *area, struct prefix *prefix,
			      struct prefix_ipv6 *src_p, struct isis_route_info *route_info);

static struct mpls_label_stack *label_stack_dup(const struct mpls_label_stack *const orig)
{
	struct mpls_label_stack *copy;
	int array_size;

	if (orig == NULL)
		return NULL;

	array_size = orig->num_labels * sizeof(mpls_label_t);
	copy = XCALLOC(MTYPE_ISIS_NEXTHOP_LABELS, sizeof(struct mpls_label_stack) + array_size);
	copy->num_labels = orig->num_labels;
	memcpy(copy->label, orig->label, array_size);
	return copy;
}

static struct isis_nexthop *isis_nexthop_create(int family, const union g_addr *const ip,
						ifindex_t ifindex)
{
	struct isis_nexthop *nexthop;

	nexthop = XCALLOC(MTYPE_ISIS_NEXTHOP, sizeof(struct isis_nexthop));

	nexthop->family = family;
	nexthop->ifindex = ifindex;
	nexthop->ip = *ip;

	return nexthop;
}

static struct isis_nexthop *isis_nexthop_dup(const struct isis_nexthop *const orig)
{
	struct isis_nexthop *nexthop;

	nexthop = isis_nexthop_create(orig->family, &orig->ip, orig->ifindex);
	memcpy(nexthop->sysid, orig->sysid, ISIS_SYS_ID_LEN);
	nexthop->sr = orig->sr;
	nexthop->label_stack = label_stack_dup(orig->label_stack);

	return nexthop;
}

void isis_nexthop_delete(struct isis_nexthop *nexthop)
{
	XFREE(MTYPE_ISIS_NEXTHOP_LABELS, nexthop->label_stack);
	XFREE(MTYPE_ISIS_NEXTHOP, nexthop);
}

static struct list *isis_nexthop_list_dup(const struct list *orig)
{
	struct list *copy;
	struct listnode *node;
	struct isis_nexthop *nh;
	struct isis_nexthop *nhcopy;

	copy = list_new();
	for (ALL_LIST_ELEMENTS_RO(orig, node, nh)) {
		nhcopy = isis_nexthop_dup(nh);
		listnode_add(copy, nhcopy);
	}
	return copy;
}

static struct isis_nexthop *nexthoplookup(struct list *nexthops, int family, union g_addr *ip,
					  ifindex_t ifindex)
{
	struct listnode *node;
	struct isis_nexthop *nh;

	for (ALL_LIST_ELEMENTS_RO(nexthops, node, nh)) {
		if (nh->ifindex != ifindex)
			continue;

		/* if the IP is unspecified, return the first nexthop found on
		 * the interface
		 */
		if (!ip)
			return nh;

		if (nh->family != family)
			continue;

		switch (family) {
		case AF_INET:
			if (IPV4_ADDR_CMP(&nh->ip.ipv4, &ip->ipv4))
				continue;
			break;
		case AF_INET6:
			if (IPV6_ADDR_CMP(&nh->ip.ipv6, &ip->ipv6))
				continue;
			break;
		default:
			flog_err(EC_LIB_DEVELOPMENT, "%s: unknown address family [%d]", __func__,
				 family);
			exit(1);
		}

		return nh;
	}

	return NULL;
}

void adjinfo2nexthop(int family, struct list *nexthops, struct isis_adjacency *adj,
		     struct isis_sr_psid_info *sr, struct mpls_label_stack *label_stack)
{
	struct isis_nexthop *nh;
	union g_addr ip = {};

	switch (family) {
	case AF_INET:
		/* IPv4 over the neighbor's IPv6 link-local address. */
		if (!isis_adj_ipv4_native_usable(adj) && isis_circuit_ipv4_over_ipv6(adj->circuit)) {
			adjinfo2nexthop(AF_INET6, nexthops, adj, sr, label_stack);
			break;
		}

		for (unsigned int i = 0; i < adj->ipv4_address_count; i++) {
			ip.ipv4 = adj->ipv4_addresses[i];

			if (!nexthoplookup(nexthops, AF_INET, &ip,
					   adj->circuit->interface->ifindex)) {
				nh = isis_nexthop_create(AF_INET, &ip,
							 adj->circuit->interface->ifindex);
				memcpy(nh->sysid, adj->sysid, sizeof(nh->sysid));
				if (sr)
					nh->sr = *sr;
				nh->label_stack = label_stack_dup(label_stack);
				listnode_add(nexthops, nh);
				break;
			}
		}
		break;
	case AF_INET6:
		for (unsigned int i = 0; i < adj->ll_ipv6_count; i++) {
			ip.ipv6 = adj->ll_ipv6_addrs[i];

			if (!nexthoplookup(nexthops, AF_INET6, &ip,
					   adj->circuit->interface->ifindex)) {
				nh = isis_nexthop_create(AF_INET6, &ip,
							 adj->circuit->interface->ifindex);
				memcpy(nh->sysid, adj->sysid, sizeof(nh->sysid));
				if (sr)
					nh->sr = *sr;
				nh->label_stack = label_stack_dup(label_stack);
				listnode_add(nexthops, nh);
				break;
			}
		}
		break;
	default:
		flog_err(EC_LIB_DEVELOPMENT, "%s: unknown address family [%d]", __func__, family);
		exit(1);
	}
}

static void isis_route_add_dummy_nexthops(struct isis_route_info *rinfo, const uint8_t *sysid,
					  struct isis_sr_psid_info *sr,
					  struct mpls_label_stack *label_stack)
{
	struct isis_nexthop *nh;

	nh = XCALLOC(MTYPE_ISIS_NEXTHOP, sizeof(struct isis_nexthop));
	memcpy(nh->sysid, sysid, sizeof(nh->sysid));
	nh->sr = *sr;
	nh->label_stack = label_stack_dup(label_stack);
	listnode_add(rinfo->nexthops, nh);
}

int isis_route_psid_cmp(const struct isis_route_psid *a, const struct isis_route_psid *b)
{
	return numcmp(a->sr.algorithm, b->sr.algorithm);
}

struct isis_sr_psid_info *isis_route_psid_find(struct isis_route_psids_head *psids,
					       uint8_t algorithm)
{
	struct isis_route_psid ref = { .sr.algorithm = algorithm };
	struct isis_route_psid *psid = isis_route_psids_find(psids, &ref);

	return psid ? &psid->sr : NULL;
}

static struct isis_sr_psid_info *isis_route_psid_add(struct isis_route_psids_head *psids,
						     const struct isis_sr_psid_info *sr)
{
	struct isis_route_psid *psid = XCALLOC(MTYPE_ISIS_ROUTE_PSID, sizeof(*psid));

	psid->sr = *sr;
	isis_route_psids_add(psids, psid);
	return &psid->sr;
}

static struct isis_route_info *isis_route_info_new(struct prefix *prefix,
						   struct prefix_ipv6 *src_p, uint32_t cost,
						   uint32_t depth, struct isis_sr_psid_info *sr,
						   struct list *adjacencies, bool allow_ecmp)
{
	struct isis_route_info *rinfo;
	struct isis_vertex_adj *vadj;
	struct listnode *node;

	rinfo = XCALLOC(MTYPE_ISIS_ROUTE_INFO, sizeof(struct isis_route_info));
	isis_route_psids_init(&rinfo->psids);
	isis_route_psids_init(&rinfo->psids_previous);

	rinfo->nexthops = list_new();
	for (ALL_LIST_ELEMENTS_RO(adjacencies, node, vadj)) {
		struct isis_spf_adj *sadj = vadj->sadj;
		struct isis_adjacency *adj = sadj->adj;
		struct isis_sr_psid_info *vsr = &vadj->sr;
		struct mpls_label_stack *label_stack = vadj->label_stack;

		/*
		 * Create dummy nexthops when running SPF on a testing
		 * environment.
		 */
		if (CHECK_FLAG(im->options, F_ISIS_UNIT_TEST)) {
			isis_route_add_dummy_nexthops(rinfo, sadj->id, vsr, label_stack);
			if (!allow_ecmp)
				break;
			continue;
		}

		/* check for force resync this route */
		if (CHECK_FLAG(adj->circuit->flags, ISIS_CIRCUIT_FLAPPED_AFTER_SPF))
			SET_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_RESYNC);

		adjinfo2nexthop(prefix->family, rinfo->nexthops, adj, vsr, label_stack);
		if (!allow_ecmp)
			break;
	}

	rinfo->cost = cost;
	rinfo->depth = depth;
	isis_route_psid_add(&rinfo->psids, sr)->nexthops = rinfo->nexthops;

	return rinfo;
}

static void isis_route_psids_free(struct isis_route_psids_head *psids)
{
	struct isis_route_psid *psid;

	while ((psid = isis_route_psids_pop(psids)))
		XFREE(MTYPE_ISIS_ROUTE_PSID, psid);
}

static void isis_route_info_delete(struct isis_route_info *route_info)
{
	struct isis_route_psid *psid;

	while ((psid = isis_route_psids_pop(&route_info->psids))) {
		if (psid->sr.nexthops != route_info->nexthops) {
			psid->sr.nexthops->del = (void (*)(void *))isis_nexthop_delete;
			list_delete(&psid->sr.nexthops);
		}
		XFREE(MTYPE_ISIS_ROUTE_PSID, psid);
	}
	isis_route_psids_free(&route_info->psids_previous);
	isis_route_psids_fini(&route_info->psids);
	isis_route_psids_fini(&route_info->psids_previous);

	if (route_info->nexthops) {
		route_info->nexthops->del = (void (*)(void *))isis_nexthop_delete;
		list_delete(&route_info->nexthops);
	}

	XFREE(MTYPE_ISIS_ROUTE_INFO, route_info);
}

void isis_route_node_cleanup(struct route_table *table, struct route_node *node)
{
	if (node->info)
		isis_route_info_delete(node->info);
}

struct isis_route_table_info *isis_route_table_info_alloc(uint8_t algorithm)
{
	struct isis_route_table_info *info;

	info = XCALLOC(MTYPE_ISIS_ROUTE_TABLE_INFO, sizeof(*info));
	info->algorithm = algorithm;
	return info;
}

void isis_route_table_info_free(void *info)
{
	XFREE(MTYPE_ISIS_ROUTE_TABLE_INFO, info);
}

uint8_t isis_route_table_algorithm(const struct route_table *table)
{
	const struct isis_route_table_info *info = table->info;

	return info ? info->algorithm : 0;
}

static bool isis_sr_psid_info_same(struct isis_sr_psid_info *new, struct isis_sr_psid_info *old)
{
	if (new->present != old->present)
		return false;

	if (new->label != old->label)
		return false;

	if (new->sid.flags != old->sid.flags || new->sid.value != old->sid.value)
		return false;

	if (new->sid.algorithm != old->sid.algorithm)
		return false;

	return true;
}

static bool isis_label_stack_same(struct mpls_label_stack *new, struct mpls_label_stack *old)
{
	if (!new && !old)
		return true;
	if (!new || !old)
		return false;
	if (new->num_labels != old->num_labels)
		return false;
	if (memcmp(&new->label, &old->label, sizeof(mpls_label_t) * new->num_labels))
		return false;

	return true;
}

static int isis_route_info_same(struct isis_route_info *new, struct isis_route_info *old,
				char *buf, size_t buf_size)
{
	struct listnode *node;
	struct isis_nexthop *new_nh, *old_nh;
	struct isis_route_psid *psid;

	if (new->cost != old->cost) {
		if (buf)
			snprintf(buf, buf_size, "cost (old: %u, new: %u)", old->cost, new->cost);
		return 0;
	}

	if (new->depth != old->depth) {
		if (buf)
			snprintf(buf, buf_size, "depth (old: %u, new: %u)", old->depth, new->depth);
		return 0;
	}

	if (isis_route_psids_count(&new->psids) != isis_route_psids_count(&old->psids)) {
		if (buf)
			snprintfrr(buf, buf_size, "SR algorithms num (old: %zu, new: %zu)",
				   isis_route_psids_count(&old->psids),
				   isis_route_psids_count(&new->psids));
		return 0;
	}

	frr_each (isis_route_psids, &new->psids, psid) {
		struct isis_sr_psid_info *old_sr;

		old_sr = isis_route_psid_find(&old->psids, psid->sr.algorithm);
		if (!old_sr || !isis_sr_psid_info_same(&psid->sr, old_sr)) {
			if (buf)
				snprintf(buf, buf_size, "SR input label algo-%u (old: %s, new: %s)",
					 psid->sr.algorithm,
					 old_sr && old_sr->present ? "yes" : "no",
					 psid->sr.present ? "yes" : "no");
			return 0;
		}
	}

	if (new->nexthops->count != old->nexthops->count) {
		if (buf)
			snprintf(buf, buf_size, "nhops num (old: %u, new: %u)",
				 old->nexthops->count, new->nexthops->count);
		return 0;
	}

	for (ALL_LIST_ELEMENTS_RO(new->nexthops, node, new_nh)) {
		old_nh = nexthoplookup(old->nexthops, new_nh->family, &new_nh->ip, new_nh->ifindex);
		if (!old_nh) {
			if (buf)
				snprintf(buf, buf_size, "new nhop"); /* TODO: print nhop */
			return 0;
		}
		if (!isis_sr_psid_info_same(&new_nh->sr, &old_nh->sr)) {
			if (buf)
				snprintf(buf, buf_size, "nhop SR label");
			return 0;
		}
		if (!isis_label_stack_same(new_nh->label_stack, old_nh->label_stack)) {
			if (buf)
				snprintf(buf, buf_size, "nhop label stack");
			return 0;
		}
	}

	/* only the resync flag needs to be checked */
	if (CHECK_FLAG(new->flag, ISIS_ROUTE_FLAG_ZEBRA_RESYNC) !=
	    CHECK_FLAG(old->flag, ISIS_ROUTE_FLAG_ZEBRA_RESYNC)) {
		if (buf)
			snprintf(buf, buf_size, "resync flag");
		return 0;
	}

	return 1;
}

struct isis_route_info *isis_route_create(struct prefix *prefix, struct prefix_ipv6 *src_p,
					  uint32_t cost, uint32_t depth,
					  struct isis_sr_psid_info *sr, struct list *adjacencies,
					  bool allow_ecmp, struct isis_area *area,
					  struct route_table *table)
{
	struct route_node *route_node;
	struct isis_route_info *rinfo_new, *rinfo_old, *route_info = NULL;
	struct isis_route_psid *psid;
	char change_buf[64];

	if (!table)
		return NULL;

	rinfo_new = isis_route_info_new(prefix, src_p, cost, depth, sr, adjacencies, allow_ecmp);
	route_node = srcdest_rnode_get(table, prefix, src_p);

	rinfo_old = route_node->info;
	if (!rinfo_old) {
		if (IS_DEBUG_RTE_EVENTS)
			zlog_debug("ISIS-Rte (%s) route created: (%s:%u:%u)%pFX", area->area_tag,
				   ISIS_DEBUG_VRF(area->isis), prefix);
		route_info = rinfo_new;
		UNSET_FLAG(route_info->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED);
	} else {
		route_unlock_node(route_node);
#ifdef EXTREME_DEBUG
		if (IS_DEBUG_RTE_EVENTS)
			zlog_debug("ISIS-Rte (%s) route already exists: (%s:%u:%u)%pFX",
				   area->area_tag, ISIS_DEBUG_VRF(area->isis), prefix);
#endif /* EXTREME_DEBUG */
		if (isis_route_info_same(rinfo_new, rinfo_old, change_buf, sizeof(change_buf))) {
#ifdef EXTREME_DEBUG
			if (IS_DEBUG_RTE_EVENTS)
				zlog_debug("ISIS-Rte (%s) route unchanged: (%s:%u:%u)%pFX",
					   area->area_tag, ISIS_DEBUG_VRF(area->isis), prefix);
#endif /* EXTREME_DEBUG */
			isis_route_info_delete(rinfo_new);
			route_info = rinfo_old;
		} else {
			if (IS_DEBUG_RTE_EVENTS)
				zlog_debug("ISIS-Rte (%s): route changed: (%s:%u:%u)%pFX, change: %s",
					   area->area_tag, ISIS_DEBUG_VRF(area->isis), prefix,
					   change_buf);
			frr_each (isis_route_psids, &rinfo_old->psids, psid)
				isis_route_psid_add(&rinfo_new->psids_previous, &psid->sr);
			if (CHECK_FLAG(rinfo_old->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED))
				SET_FLAG(rinfo_new->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED |
								  ISIS_ROUTE_FLAG_ZEBRA_RESYNC);
			isis_route_info_delete(rinfo_old);
			route_info = rinfo_new;
		}
	}

	SET_FLAG(route_info->flag, ISIS_ROUTE_FLAG_ACTIVE);
	route_node->info = route_info;

	return route_info;
}

struct isis_route_info *isis_route_find(struct route_table *table, const struct prefix *prefix,
					const struct prefix_ipv6 *src_p)
{
	struct route_node *rnode = srcdest_rnode_lookup(table, prefix, src_p);
	struct isis_route_info *rinfo;

	if (!rnode)
		return NULL;
	rinfo = rnode->info;
	route_unlock_node(rnode);

	return rinfo && CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ACTIVE) ? rinfo : NULL;
}

void isis_route_delete(struct isis_area *area, struct route_node *rode, struct route_table *table)
{
	struct isis_route_info *rinfo;
	char buff[SRCDEST2STR_BUFFER];
	struct prefix *prefix;
	struct prefix_ipv6 *src_p;

	/* for log */
	srcdest_rnode2str(rode, buff, sizeof(buff));

	srcdest_rnode_prefixes(rode, (const struct prefix **)&prefix,
			       (const struct prefix **)&src_p);

	rinfo = rode->info;
	if (rinfo == NULL) {
		if (IS_DEBUG_RTE_EVENTS)
			zlog_debug("ISIS-Rte: tried to delete non-existent route %s", buff);
		return;
	}

	if (CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED)) {
		UNSET_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ACTIVE);
		if (IS_DEBUG_RTE_EVENTS)
			zlog_debug("ISIS-Rte: route delete  %s", buff);
		isis_route_update(area, prefix, src_p, rinfo);
	}
	isis_route_info_delete(rinfo);
	rode->info = NULL;
	route_unlock_node(rode);
}

static void isis_route_remove_previous_sid(struct isis_area *area, struct prefix *prefix,
					   struct isis_route_info *route_info)
{
	/*
	 * Explicitly uninstall previous Prefix-SID label if it has
	 * changed or was removed.
	 */
	struct isis_route_psid *previous;
	struct isis_sr_psid_info *sr;

	while ((previous = isis_route_psids_pop(&route_info->psids_previous))) {
		sr = isis_route_psid_find(&route_info->psids, previous->sr.algorithm);
		if (previous->sr.present &&
		    (!sr || !sr->present || previous->sr.label != sr->label))
			isis_zebra_prefix_sid_uninstall(area, prefix, route_info, &previous->sr);
		XFREE(MTYPE_ISIS_ROUTE_PSID, previous);
	}
}

static void set_merge_route_info_sr_algo(struct isis_route_info *mrinfo,
					 struct isis_route_info *rinfo)
{
	struct isis_route_psid *psid;
	struct isis_sr_psid_info *sr;

	frr_each (isis_route_psids, &rinfo->psids, psid) {
		if (!psid->sr.present)
			continue;

		assert(rinfo->nexthops);
		assert(rinfo->backup ? rinfo->backup->nexthops != NULL : true);

		sr = isis_route_psid_find(&mrinfo->psids, psid->sr.algorithm);
		if (!sr)
			sr = isis_route_psid_add(&mrinfo->psids, &psid->sr);
		else if (sr->nexthops != mrinfo->nexthops) {
			sr->nexthops->del = (void (*)(void *))isis_nexthop_delete;
			list_delete(&sr->nexthops);
		}

		*sr = psid->sr;
		sr->nexthops = isis_nexthop_list_dup(psid->sr.nexthops);
	}

	UNSET_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED);
	UNSET_FLAG(mrinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED);
}

/*
 * All areas of a VRF install their routes into zebra under the same key
 * (protocol + instance 0), so zebra holds a single IS-IS route per prefix.
 * When one area withdraws a prefix, the route it removes may be the entry
 * another area installed. Look for an active route for the same prefix in
 * the other areas so it can be handed back to zebra instead of being lost.
 */
static struct isis_route_info *isis_route_other_area_route(struct isis_area *area,
							   struct prefix *prefix,
							   struct prefix_ipv6 *src_p,
							   struct isis_area **owner)
{
	struct isis_area *other;

	frr_each (isis_area_list, &area->isis->area_list, other) {
		if (other == area)
			continue;

		for (int tree = 0; tree < SPFTREE_COUNT; tree++) {
			for (int level = 0; level < ISIS_LEVELS; level++) {
				struct isis_spftree *spftree = other->spftree[tree][level];
				struct route_node *rnode;
				struct isis_route_info *rinfo;

				if (!spftree || !spftree->route_table ||
				    spftree->family != prefix->family)
					continue;

				rnode = srcdest_rnode_lookup(spftree->route_table, prefix, src_p);
				if (!rnode)
					continue;
				route_unlock_node(rnode);

				rinfo = rnode->info;
				if (rinfo && CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ACTIVE) &&
				    CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED)) {
					*owner = other;
					return rinfo;
				}
			}
		}
	}

	return NULL;
}

static void isis_route_update(struct isis_area *area, struct prefix *prefix,
			      struct prefix_ipv6 *src_p, struct isis_route_info *route_info)
{
	struct isis_area *other_area = NULL;
	struct isis_route_info *other_rinfo;
	struct isis_route_psid *psid;

	if (area == NULL)
		return;

	if (CHECK_FLAG(route_info->flag, ISIS_ROUTE_FLAG_ACTIVE)) {
		if (CHECK_FLAG(route_info->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED) &&
		    !CHECK_FLAG(route_info->flag, ISIS_ROUTE_FLAG_ZEBRA_RESYNC))
			return;

		isis_route_remove_previous_sid(area, prefix, route_info);

		/* Install route. */
		isis_zebra_route_add_route(area->isis, prefix, src_p, route_info);

		/* Install/reinstall Prefix-SID label. */
		frr_each (isis_route_psids, &route_info->psids, psid)
			if (psid->sr.present)
				isis_zebra_prefix_sid_install(area, prefix, &psid->sr);

		hook_call(isis_route_update_hook, area, prefix, route_info);

		SET_FLAG(route_info->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED);
		UNSET_FLAG(route_info->flag, ISIS_ROUTE_FLAG_ZEBRA_RESYNC);
	} else {
		/* Uninstall Prefix-SID label. */
		frr_each (isis_route_psids, &route_info->psids, psid)
			if (psid->sr.present)
				isis_zebra_prefix_sid_uninstall(area, prefix, route_info,
								&psid->sr);

		/* Uninstall route, unless another area still has the prefix:
		 * zebra keeps one entry per prefix for all areas, so hand it
		 * the other area's route instead of deleting.
		 */
		other_rinfo = isis_route_other_area_route(area, prefix, src_p, &other_area);
		if (!other_rinfo)
			isis_zebra_route_del_route(area->isis, prefix, src_p, route_info);
		hook_call(isis_route_update_hook, area, prefix, route_info);

		UNSET_FLAG(route_info->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED);

		/* Reinstall the other area's route, with its Prefix-SID. */
		if (other_rinfo) {
			UNSET_FLAG(other_rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED);
			isis_route_update(other_area, prefix, src_p, other_rinfo);
		}
	}
}

static void isis_route_link_backup(struct isis_route_info *rinfo, struct route_table *table_backup,
				   const struct prefix *prefix, const struct prefix_ipv6 *src_p)
{
	struct isis_route_info *backup = isis_route_find(table_backup, prefix, src_p);
	struct isis_sr_psid_info *sr;

	if (!backup != !rinfo->backup ||
	    (backup && !CHECK_FLAG(backup->flag, ISIS_ROUTE_FLAG_BACKUP_SYNCED)))
		SET_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_RESYNC);

	rinfo->backup = backup;
	sr = isis_route_psid_find(&rinfo->psids, isis_route_table_algorithm(table_backup));
	if (sr)
		sr->nexthops_backup = backup ? backup->nexthops : NULL;
	if (backup) {
		isis_route_psids_free(&backup->psids_previous);
		SET_FLAG(backup->flag, ISIS_ROUTE_FLAG_BACKUP_SYNCED);
		UNSET_FLAG(backup->flag,
			   ISIS_ROUTE_FLAG_ZEBRA_SYNCED | ISIS_ROUTE_FLAG_ZEBRA_RESYNC);
	}
}

static void isis_route_purge_backup(struct route_table *table)
{
	struct isis_route_info *rinfo;
	struct route_node *rnode;

	for (rnode = route_top(table); rnode; rnode = srcdest_route_next(rnode)) {
		rinfo = rnode->info;
		if (!rinfo || CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ACTIVE))
			continue;
		isis_route_info_delete(rinfo);
		rnode->info = NULL;
		route_unlock_node(rnode);
	}
}

static void _isis_route_verify_table(struct isis_area *area, struct route_table *table,
				     struct route_table *table_backup, struct route_table **tables)
{
	struct route_node *rnode, *drnode;
	struct isis_route_info *rinfo;
#ifdef EXTREME_DEBUG
	char buff[SRCDEST2STR_BUFFER];
#endif /* EXTREME_DEBUG */

	for (rnode = route_top(table); rnode; rnode = srcdest_route_next(rnode)) {
		if (rnode->info == NULL)
			continue;
		rinfo = rnode->info;

		struct prefix *dst_p;
		struct prefix_ipv6 *src_p;

		srcdest_rnode_prefixes(rnode, (const struct prefix **)&dst_p,
				       (const struct prefix **)&src_p);

		/* Link primary route to backup route. */
		if (table_backup)
			isis_route_link_backup(rinfo, table_backup, dst_p, src_p);

#ifdef EXTREME_DEBUG
		if (IS_DEBUG_RTE_EVENTS) {
			srcdest2str(dst_p, src_p, buff, sizeof(buff));
			zlog_debug("ISIS-Rte (%s): route validate: %s %s %s %s", area->area_tag,
				   (CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED)
					    ? "synced"
					    : "not-synced"),
				   (CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_RESYNC)
					    ? "resync"
					    : "not-resync"),
				   (CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ACTIVE) ? "active"
										    : "inactive"),
				   buff);
		}
#endif /* EXTREME_DEBUG */

		isis_route_update(area, dst_p, src_p, rinfo);

		if (CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ACTIVE))
			continue;

		/* In case the verify is not for a merge, we use a single table
		 * directly for
		 * validating => no problems with deleting routes. */
		if (!tables) {
			isis_route_delete(area, rnode, table);
			continue;
		}

		/* If we work on a merged table,
		 * therefore we must
		 * delete node from each table as well before deleting
		 * route info. */
		for (int i = 0; tables[i]; i++) {
			drnode = srcdest_rnode_lookup(tables[i], dst_p, src_p);
			if (!drnode)
				continue;

			route_unlock_node(drnode);

			if (drnode->info != rnode->info)
				continue;

			drnode->info = NULL;
			route_unlock_node(drnode);
		}

		isis_route_delete(area, rnode, table);
	}
}

static void _isis_route_verify_merge(struct isis_area *area, struct route_table **tables,
				     struct route_table **tables_backup, int tree);

/*
 * Append the flex-algo route tables of the level to tables, from index next,
 * to be merged with the others. Returns the next free index.
 */
static int isis_route_flex_algo_tables(struct isis_area *area, int tree, int level,
				       struct route_table **tables,
				       struct route_table **tables_backup, int next)
{
#ifndef FABRICD
	struct listnode *node;
	struct flex_algo *fa;
	struct isis_flex_algo_data *data;

	for (ALL_LIST_ELEMENTS_RO(area->flex_algos->flex_algos, node, fa)) {
		data = fa->data;
		tables[next] = data->spftree[tree][level - 1]->route_table;
		tables_backup[next] = data->spftree[tree][level - 1]->route_table_backup;
		next++;
	}
#endif /* ifndef FABRICD */

	return next;
}

void isis_route_verify_table(struct isis_area *area, struct route_table *table,
			     struct route_table *table_backup, int tree)
{
	struct route_table *tables[SR_ALGORITHM_COUNT] = { table };
	struct route_table *tables_backup[SR_ALGORITHM_COUNT] = { table_backup };
	int level = area->is_type == IS_LEVEL_1 ? ISIS_LEVEL1 : ISIS_LEVEL2;
	int next;

	/* In a single level, each flex-algo table is the only one of its algorithm. */
	next = isis_route_flex_algo_tables(area, tree, level, tables, tables_backup, 1);
	for (int i = 1; i < next; i++)
		_isis_route_verify_table(area, tables[i], tables_backup[i], NULL);
	_isis_route_verify_merge(area, tables, tables_backup, tree);
}

/* Function to validate route tables for L1L2 areas. In this case we can't use
 * level route tables directly, we have to merge them at first. L1 routes are
 * preferred over the L2 ones.
 *
 * Merge algorithm is trivial (at least for now). All L1 paths are copied into
 * merge table at first, then L2 paths are added if L1 path for same prefix
 * doesn't already exists there.
 *
 * FIXME: Is it right place to do it at all? Maybe we should push both levels
 * to the RIB with different zebra route types and let RIB handle this? */
/*
 * Delete the routes a flex-algo SPF no longer computes. Verifying the merged
 * routes deletes only the inactive routes that were merged, and one left in a
 * flex-algo table would keep feeding its stale Segment Routing information
 * into the merge.
 */
static void isis_route_purge_inactive(struct isis_area *area, struct route_table *table)
{
	struct route_node *rnode;
	struct isis_route_info *rinfo;

	for (rnode = route_top(table); rnode; rnode = srcdest_route_next(rnode)) {
		rinfo = rnode->info;
		if (rinfo && !CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ACTIVE))
			isis_route_delete(area, rnode, table);
	}
}

void isis_route_verify_merge(struct isis_area *area, struct route_table *level1_table,
			     struct route_table *level1_table_backup,
			     struct route_table *level2_table,
			     struct route_table *level2_table_backup, int tree)
{
	/*
	 * Each level's tables, flex-algos included, L1 first as it is preferred.
	 * As for algorithm 0, only the merged routes are installed: the two
	 * levels can hold the same prefix and algorithm with different paths.
	 */
	struct route_table *tables[2 * SR_ALGORITHM_COUNT] = { level1_table };
	struct route_table *tables_backup[2 * SR_ALGORITHM_COUNT] = { level1_table_backup };
	int next;

	next = isis_route_flex_algo_tables(area, tree, ISIS_LEVEL1, tables, tables_backup, 1);
	tables[next] = level2_table;
	tables_backup[next] = level2_table_backup;
	isis_route_flex_algo_tables(area, tree, ISIS_LEVEL2, tables, tables_backup, next + 1);
	for (int i = 0; tables[i]; i++)
		if (isis_route_table_algorithm(tables[i]) != SR_ALGORITHM_SPF)
			isis_route_purge_inactive(area, tables[i]);
	_isis_route_verify_merge(area, tables, tables_backup, tree);
}

/*
 * Whether an earlier table of the same algorithm has an active route to the
 * prefix: tables are merged in order of preference (L1 before L2), so its
 * Segment Routing information must not be replaced.
 */
static bool isis_route_preferred_earlier(struct route_table **tables, int i,
					 const struct prefix *prefix,
					 const struct prefix_ipv6 *src_p)
{
	uint8_t algorithm = isis_route_table_algorithm(tables[i]);

	for (int j = 0; j < i; j++)
		if (isis_route_table_algorithm(tables[j]) == algorithm &&
		    isis_route_find(tables[j], prefix, src_p))
			return true;

	return false;
}

static void _isis_route_verify_merge(struct isis_area *area, struct route_table **tables,
				     struct route_table **tables_backup, int tree)
{
	struct route_table *merge;
	struct route_node *rnode, *mrnode;

	merge = srcdest_table_init();

	for (int i = 0; tables[i]; i++) {
		for (rnode = route_top(tables[i]); rnode; rnode = srcdest_route_next(rnode)) {
			struct isis_route_info *rinfo = rnode->info;

			if (!rinfo)
				continue;

			struct prefix *prefix;
			struct prefix_ipv6 *src_p;

			srcdest_rnode_prefixes(rnode, (const struct prefix **)&prefix,
					       (const struct prefix **)&src_p);

			/* Link primary route to backup route. */
			isis_route_link_backup(rinfo, tables_backup[i], prefix, src_p);

			mrnode = srcdest_rnode_get(merge, prefix, src_p);
			struct isis_route_info *mrinfo = mrnode->info;
			if (mrinfo) {
				route_unlock_node(mrnode);
				if (!isis_route_preferred_earlier(tables, i, prefix, src_p))
					set_merge_route_info_sr_algo(mrinfo, rinfo);

				if (CHECK_FLAG(mrinfo->flag, ISIS_ROUTE_FLAG_ACTIVE)) {
					/* Clear the ZEBRA_SYNCED flag on the
					 * L2 route when L1 wins, otherwise L2
					 * won't get reinstalled when L1
					 * disappears.
					 */
					UNSET_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED);
					continue;
				} else if (CHECK_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ACTIVE)) {
					/* Clear the ZEBRA_SYNCED flag on the L1
					 * route when L2 wins, otherwise L1
					 * won't get reinstalled when it
					 * reappears.
					 */
					UNSET_FLAG(mrinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED);
				} else if (CHECK_FLAG(mrinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED)) {
					continue;
				}
			} else {
				mrnode->info = rnode->info;
			}
		}
	}

	_isis_route_verify_table(area, merge, NULL, tables);
	route_table_finish(merge);

	for (int i = 0; tables_backup[i]; i++)
		isis_route_purge_backup(tables_backup[i]);
}

void isis_route_invalidate_table(struct route_table *table)
{
	struct route_node *rode;
	struct isis_route_info *rinfo;

	for (rode = route_top(table); rode; rode = srcdest_route_next(rode)) {
		if (rode->info == NULL)
			continue;
		rinfo = rode->info;
		UNSET_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ACTIVE);
	}
}

void isis_route_switchover_nexthop(struct isis_area *area, struct route_table *table,
				   struct route_table *table_backup, int family,
				   union g_addr *nexthop_addr, ifindex_t ifindex)
{
	const char *ifname = NULL, *vrfname = NULL;
	struct isis_route_info *rinfo;
	struct prefix_ipv6 *src_p;
	struct route_node *rnode, *rnode_bck;
	vrf_id_t vrf_id;
	struct prefix *prefix;

	if (IS_DEBUG_EVENTS) {
		if (area && area->isis) {
			vrf_id = area->isis->vrf_id;
			vrfname = vrf_id_to_name(vrf_id);
			ifname = ifindex2ifname(ifindex, vrf_id);
		}
		zlog_debug("%s: initiating fast-reroute %s on VRF %s iface %s", __func__,
			   family2str(family), vrfname ? vrfname : "", ifname ? ifname : "");
	}

	for (rnode = route_top(table); rnode; rnode = srcdest_route_next(rnode)) {
		if (!rnode->info)
			continue;
		rinfo = rnode->info;

		if (!rinfo->backup)
			continue;

		if (!nexthoplookup(rinfo->nexthops, family, nexthop_addr, ifindex))
			continue;

		srcdest_rnode_prefixes(rnode, (const struct prefix **)&prefix,
				       (const struct prefix **)&src_p);

		rnode_bck = srcdest_rnode_lookup(table_backup, prefix, src_p);
		if (!rnode_bck)
			continue;

		/* Switchover route. */
		isis_route_remove_previous_sid(area, prefix, rinfo);
		UNSET_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED);
		isis_route_update(area, prefix, src_p, rinfo->backup);

		/* Move the backup to the table of the primary routes. */
		rnode->info = rinfo->backup;
		rnode_bck->info = NULL;
		route_unlock_node(rnode_bck);
		route_unlock_node(rnode_bck);

		isis_route_info_delete(rinfo);
	}
}

void isis_route_table_clear_synced(struct route_table *table)
{
	struct route_node *rnode;
	struct isis_route_info *rinfo;

	if (!table)
		return;

	for (rnode = route_top(table); rnode; rnode = srcdest_route_next(rnode)) {
		rinfo = rnode->info;
		if (rinfo)
			UNSET_FLAG(rinfo->flag, ISIS_ROUTE_FLAG_ZEBRA_SYNCED);
	}
}
