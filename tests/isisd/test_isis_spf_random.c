// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * SPF, LFA, remote LFA and TI-LFA on random networks with flapping routers.
 *
 * Usage: test_isis_spf_random [<first seed> [<number of networks> [<routers>]]]
 *
 * Copyright (C) 2027 Vincent Jardin <vjardin@free.fr>, Free SAS
 */

#include <zebra.h>

#include "command.h"
#include "jhash.h"
#include "log.h"
#include "typesafe.h"
#include "vty.h"
#include "yang.h"
#include "zclient.h"

#include "isisd/isisd.h"
#include "isisd/isis_adjacency.h"
#include "isisd/isis_circuit.h"
#include "isisd/isis_lfa.h"
#include "isisd/isis_misc.h"
#include "isisd/isis_mt.h"
#include "isisd/isis_route.h"
#include "isisd/isis_spf.h"
#include "isisd/isis_spf_private.h"
#include "isisd/isis_zebra.h"

#include "tests/helpers/c/prng.h"
#include "test_common.h"

#define DEFAULT_NETWORKS 60
#define BIG_NETWORK	 300
#define MAX_LANS	 2
#define MAX_LINKS	 8
#define MAX_NEIGHBORS	 16
#define MAX_MEMORY_TYPES 256
#define MIN_METRIC	 10
#define PREFIX_METRIC	 10
#define NO_PATH		 (UINT32_MAX / 4)

#define ADJ_SID_LABEL_BASE 16
#define SRGB_BASE	   100000
#define SRGB_SIZE	   900000
#define ROUTER_ID_BASE	   0x0a000001

enum algorithm { LFA, REMOTE_LFA, TI_LFA_LINK, TI_LFA_NODE, ALGORITHMS };

static const char *const algorithm_names[] = {
	"LFA",
	"remote LFA",
	"TI-LFA link protection",
	"TI-LFA node protection",
};

struct link {
	int to;
	uint32_t metric;
	bool down;
};

/* The nodes are the routers, then the LANs. */
struct node {
	int dis;
	bool down;
	int link_count;
	struct link links[MAX_LINKS];
	uint32_t seqno;
	uint32_t *distances;
};

static struct {
	unsigned long long seed;
	int routers;
	int nodes;
	struct node *node;
} net;

/* A router that is up and next to root, with what isisd knows about it. */
struct neighbor {
	int router;
	uint32_t metric;
	bool p2p;
	struct interface interface;
	struct isis_circuit circuit;
	struct isis_adjacency adj;
	uint16_t topologies[2];
	struct in_addr ipv4;
	struct in6_addr ipv6;
};

static struct neighbor neighbors[MAX_NEIGHBORS];
static int neighbor_count;

static struct prng *prng;
static int root;
static enum algorithm algorithm;
static enum spf_tree_id tree_id;

/* The link from root to this neighbor fails, or the neighbor itself. */
static int peer;

/* What zebra has: a hash of each route and of each Prefix-SID label, 0 if there is none. */
struct zebra {
	uint32_t *routes[2];
	uint32_t *labels[2];
};
static struct zebra zebra;

static int router_index(const uint8_t *sysid)
{
	return (sysid[3] << 16 | sysid[4] << 8 | sysid[5]) - 1;
}

static void node_id(int u, uint8_t *id)
{
	int router = (u < net.routers ? u : net.node[u].dis) + 1;

	memset(id, 0, ISIS_SYS_ID_LEN + 1);
	id[3] = router >> 16;
	id[4] = router >> 8;
	id[5] = router;
	LSP_PSEUDO_ID(id) = u < net.routers ? 0 : u - net.routers + 1;
}

static mpls_label_t node_sid_label(int router)
{
	return SRGB_BASE + 2 * router + tree_id;
}

static struct prefix router_prefix(int router, enum spf_tree_id tree)
{
	struct prefix prefix = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };
	uint32_t host = htonl(ROUTER_ID_BASE + router);

	if (tree == SPFTREE_IPV4) {
		prefix.u.prefix4.s_addr = host;
		return prefix;
	}
	str2prefix("2001:db8::/128", &prefix);
	memcpy(&prefix.u.prefix6.s6_addr[12], &host, sizeof(host));
	return prefix;
}

static FRR_NORETURN void fail(const char *error, int dest, const struct isis_route_info *route)
{
	struct isis_nexthop *nexthop;
	struct listnode *node;

	fprintf(stderr, "\nseed %llu, %d routers, %s, %s, from r%d to r%d: %s\n", net.seed,
		net.routers, algorithm_names[algorithm], tree_id == SPFTREE_IPV4 ? "IPv4" : "IPv6",
		root, dest, error);

	for (ALL_LIST_ELEMENTS_RO(route ? route->nexthops : NULL, node, nexthop)) {
		fprintf(stderr, "  via r%d, %s", router_index(nexthop->sysid),
			nexthop->label_stack ? "labels" : "no label");
		for (int i = 0; nexthop->label_stack && i < nexthop->label_stack->num_labels; i++)
			fprintf(stderr, " %u", nexthop->label_stack->label[i]);
		fprintf(stderr, "\n");
	}

	for (int u = 0; u < net.routers && net.routers < 100; u++)
		for (int i = 0; i < net.node[u].link_count; i++) {
			const struct link *link = &net.node[u].links[i];

			if (link->to > u)
				fprintf(stderr, "  r%d - %s%d metric %u%s\n", u,
					link->to < net.routers ? "r" : "lan", link->to,
					link->metric, link->down ? ", down" : "");
		}

	printf("failed\n");
	exit(1);
}

static bool link_fails(int from, int to)
{
	if (algorithm == TI_LFA_NODE)
		return from == peer || to == peer;
	return (from == root && to == peer) || (from == peer && to == root);
}

PREDECL_HEAP(candidates);

struct candidate {
	struct candidates_item entry;
	uint32_t distance;
};

static int candidate_cmp(const struct candidate *a, const struct candidate *b)
{
	return numcmp(a->distance, b->distance);
}

DECLARE_HEAP(candidates, struct candidate, entry, candidate_cmp);

static void compute_distances(int from, bool failure, uint32_t *distance)
{
	struct candidate *nodes = XCALLOC(MTYPE_TMP, net.nodes * sizeof(*nodes)), *closest;
	struct candidates_head candidates;

	for (int u = 0; u < net.nodes; u++)
		nodes[u].distance = u == from ? 0 : NO_PATH;
	candidates_init(&candidates);
	candidates_add(&candidates, &nodes[from]);

	while ((closest = candidates_pop(&candidates))) {
		const struct node *node = &net.node[closest - nodes];

		for (int i = 0; i < node->link_count; i++) {
			const struct link *link = &node->links[i];
			struct candidate *next = &nodes[link->to];

			if (link->down || closest->distance + link->metric >= next->distance ||
			    (failure && link_fails(closest - nodes, link->to)))
				continue;
			if (next->distance < NO_PATH)
				candidates_del(&candidates, next);
			next->distance = closest->distance + link->metric;
			candidates_add(&candidates, next);
		}
	}

	candidates_fini(&candidates);
	for (int u = 0; u < net.nodes; u++)
		distance[u] = nodes[u].distance;
	XFREE(MTYPE_TMP, nodes);
}

static const uint32_t *distances(int from)
{
	struct node *node = &net.node[from];

	if (!node->distances) {
		node->distances = XMALLOC(MTYPE_TMP, net.nodes * sizeof(*node->distances));
		compute_distances(from, false, node->distances);
	}
	return node->distances;
}

static uint32_t link_metric(int from, int to)
{
	const struct node *node = &net.node[from];

	for (int i = 0; i < node->link_count; i++)
		if (node->links[i].to == to && !node->links[i].down)
			return node->links[i].metric;
	return NO_PATH;
}

/* One of the shortest paths before the failure uses what fails. */
static bool is_affected(int from, int to)
{
	const uint32_t *distance = distances(from);
	uint32_t metric = link_metric(root, peer);

	if (algorithm == TI_LFA_NODE)
		return distance[peer] + distances(peer)[to] == distance[to];
	return distance[root] + metric + distances(peer)[to] == distance[to] ||
	       distance[peer] + metric + distances(root)[to] == distance[to];
}

static const struct neighbor *find_neighbor(int router)
{
	for (int i = 0; i < neighbor_count; i++)
		if (neighbors[i].router == router)
			return &neighbors[i];
	return NULL;
}

static bool is_nexthop(const struct neighbor *neighbor, int dest)
{
	return neighbor->metric + distances(neighbor->router)[dest] == distances(root)[dest];
}

/* The only next hop of a destination, or -1 when there is nothing to protect. */
static int protected_neighbor(int dest)
{
	int nexthop = -1;

	for (int i = 0; i < neighbor_count; i++) {
		if (!is_nexthop(&neighbors[i], dest))
			continue;
		if (nexthop >= 0 || !neighbors[i].p2p)
			return -1;
		nexthop = neighbors[i].router;
	}
	return nexthop;
}

/* Metric of a repair path, or NO_PATH if it may use what fails. */
static uint32_t repair_path_metric(const struct isis_nexthop *nexthop, int dest)
{
	const struct mpls_label_stack *labels = nexthop->label_stack;
	int at = router_index(nexthop->sysid);
	const struct neighbor *neighbor = find_neighbor(at);
	uint32_t metric;

	if (!neighbor || at == peer)
		return NO_PATH;
	metric = neighbor->metric;

	for (int i = 0; labels && i < labels->num_labels; i++) {
		int label = labels->label[i], to = (label - SRGB_BASE) / 2;
		int link = (label - ADJ_SID_LABEL_BASE) / 2;

		if (label % 2 != (int)tree_id)
			return NO_PATH;
		if (label >= SRGB_BASE) {
			if (to >= net.routers || is_affected(at, to))
				return NO_PATH;
			metric += distances(at)[to];
		} else {
			if (link >= net.node[at].link_count || net.node[at].links[link].down)
				return NO_PATH;
			to = net.node[at].links[link].to;
			if (to >= net.routers || link_fails(at, to))
				return NO_PATH;
			metric += net.node[at].links[link].metric;
		}
		at = to;
	}

	return is_affected(at, dest) ? NO_PATH : metric + distances(at)[dest];
}

static struct isis_route_info *find_route(struct route_table *table, int dest)
{
	struct prefix prefix = router_prefix(dest, tree_id);
	struct route_node *node = route_node_lookup(table, &prefix);

	if (!node)
		return NULL;
	route_unlock_node(node);
	return node->info;
}

static bool has_nexthop(const struct isis_route_info *route, int router)
{
	struct isis_nexthop *nexthop;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(route ? route->nexthops : NULL, node, nexthop))
		if (router_index(nexthop->sysid) == router)
			return true;
	return false;
}

static void check_route(int dest, const struct isis_route_info *route)
{
	if (distances(root)[dest] >= NO_PATH) {
		if (route)
			fail("route to an unreachable router", dest, route);
		return;
	}
	if (!route || route->cost != distances(root)[dest] + PREFIX_METRIC)
		fail("wrong metric", dest, route);
	for (int i = 0; i < neighbor_count; i++)
		if (has_nexthop(route, neighbors[i].router) != is_nexthop(&neighbors[i], dest))
			fail("wrong next hops", dest, route);
}

static void check_lfa(int dest, const struct isis_route_info *route)
{
	for (int i = 0; i < neighbor_count; i++) {
		int router = neighbors[i].router;
		bool loop_free = router != peer && !is_affected(router, dest);

		if (has_nexthop(route, router) != loop_free)
			fail("wrong backup", dest, route);
	}
}

/* A router of the new paths is in the extended P-space and in the Q-space. */
static bool has_pq_node(int dest, const uint32_t *from_root)
{
	uint32_t *to_dest = XMALLOC(MTYPE_TMP, net.nodes * sizeof(*to_dest));
	bool found = false;

	compute_distances(dest, true, to_dest);
	for (int pq = 0; pq < net.routers && !found; pq++) {
		if (from_root[pq] + to_dest[pq] != from_root[dest] || is_affected(pq, peer))
			continue;
		found = !is_affected(root, pq);
		for (int i = 0; i < neighbor_count; i++) {
			int router = neighbors[i].router;

			found |= router != peer &&
				 neighbors[i].metric + to_dest[router] == from_root[dest] &&
				 !is_affected(router, pq);
		}
	}
	XFREE(MTYPE_TMP, to_dest);
	return found;
}

/* The number of hops of the longest of the new shortest paths. */
static int count_hops(int dest, const uint32_t *distance, int *hops)
{
	const struct node *node = &net.node[dest];
	int longest = 0;

	if (dest == root || hops[dest])
		return hops[dest];
	for (int i = 0; i < node->link_count; i++) {
		int from = node->links[i].to;

		if (!link_fails(from, dest) &&
		    distance[from] + link_metric(from, dest) == distance[dest])
			longest = MAX(longest, count_hops(from, distance, hops) + 1);
	}
	hops[dest] = longest;
	return longest;
}

static bool must_have_backup(int dest, const uint32_t *distance)
{
	int *hops, longest;

	if (distance[dest] >= NO_PATH)
		return false;
	if (algorithm == REMOTE_LFA)
		return neighbor_count <= MULTIPATH_NUM && has_pq_node(dest, distance);

	/* A repair path needs at most one label per hop. */
	hops = XCALLOC(MTYPE_TMP, net.nodes * sizeof(*hops));
	longest = count_hops(dest, distance, hops);
	XFREE(MTYPE_TMP, hops);
	return longest <= MPLS_MAX_LABELS;
}

static void check_repair_paths(int dest, const struct isis_route_info *route,
			       const uint32_t *distance)
{
	bool ti_lfa = algorithm >= TI_LFA_LINK;
	struct isis_nexthop *nexthop;
	struct listnode *node;

	if (!route) {
		if (must_have_backup(dest, distance))
			fail("no backup", dest, NULL);
		return;
	}

	/* The labels are only right for one of the next hops. */
	for (ALL_LIST_ELEMENTS_RO(route->nexthops, node, nexthop)) {
		uint32_t metric = repair_path_metric(nexthop, dest);

		if (ti_lfa && nexthop->label_stack && listcount(route->nexthops) == 1 &&
		    !is_affected(router_index(nexthop->sysid), dest))
			fail("useless labels", dest, route);
		if (ti_lfa ? metric == distance[dest] : metric < NO_PATH)
			return;
	}
	fail("wrong backup", dest, route);
}

static bool read_zebra_message(struct stream *s, const struct zmsghdr *hdr, struct zebra *to)
{
	bool add = hdr->command == ZEBRA_ROUTE_ADD || hdr->command == ZEBRA_MPLS_LABELS_REPLACE;
	uint32_t hash = add ? jhash(stream_pnt(s), hdr->length - ZEBRA_HEADER_SIZE, 1) : 0;
	uint32_t host, sid;
	struct zapi_labels labels;
	struct zapi_route route;
	int tree;

	switch (hdr->command) {
	case ZEBRA_ROUTE_ADD:
	case ZEBRA_ROUTE_DELETE:
		assert(!zapi_route_decode(s, &route));
		tree = route.prefix.family == AF_INET ? SPFTREE_IPV4 : SPFTREE_IPV6;
		memcpy(&host, &route.prefix.u.prefix6.s6_addr[tree == SPFTREE_IPV4 ? 0 : 12],
		       sizeof(host));
		to->routes[tree][ntohl(host) - ROUTER_ID_BASE] = hash;
		return add;
	case ZEBRA_MPLS_LABELS_REPLACE:
	case ZEBRA_MPLS_LABELS_DELETE:
		assert(!zapi_labels_decode(s, &labels));
		sid = labels.local_label - SRGB_BASE;
		assert(sid < 2U * net.routers);
		to->labels[sid % 2][sid / 2] = hash;
		return false;
	}
	return false;
}

/* Read what isisd wrote to its zebra socket, a file. Returns the number of routes sent. */
static int read_zebra_messages(struct zebra *to)
{
	int fd = isis_zclient->sock, routes_sent = 0;
	off_t size = lseek(fd, 0, SEEK_END);
	struct stream *s = stream_new(size + 1);
	struct zmsghdr hdr;

	lseek(fd, 0, SEEK_SET);
	assert(stream_read(s, fd, size) == size);
	assert(!ftruncate(fd, 0));
	lseek(fd, 0, SEEK_SET);

	while (STREAM_READABLE(s)) {
		size_t next = stream_get_getp(s);

		assert(zapi_parse_header(s, &hdr));
		next += hdr.length;
		routes_sent += read_zebra_message(s, &hdr, to);
		stream_set_getp(s, next);
	}
	stream_free(s);
	return routes_sent;
}

static void init_zebra(struct zebra *z)
{
	for (int i = 0; i < 2; i++) {
		z->routes[i] = XCALLOC(MTYPE_TMP, net.routers * sizeof(*z->routes[i]));
		z->labels[i] = XCALLOC(MTYPE_TMP, net.routers * sizeof(*z->labels[i]));
	}
}

static void free_zebra(struct zebra *z)
{
	for (int i = 0; i < 2; i++) {
		XFREE(MTYPE_TMP, z->routes[i]);
		XFREE(MTYPE_TMP, z->labels[i]);
	}
}

/* Zebra must have what isisd would send if it had to send all its routes again. */
static void check_zebra(struct isis_area *area)
{
	struct route_table *table, *table_backup;
	struct zebra expected;

	init_zebra(&expected);
	for (tree_id = SPFTREE_IPV4; tree_id <= SPFTREE_IPV6; tree_id++) {
		table = area->spftree[tree_id][0]->route_table;
		table_backup = area->spftree[tree_id][0]->route_table_backup;
		for (int dest = 0; dest < net.routers; dest++) {
			struct isis_route_info *route = find_route(table, dest);
			struct isis_route_info *backup = find_route(table_backup, dest);
			struct prefix prefix = router_prefix(dest, tree_id);
			struct isis_sr_psid_info *sr;

			if (!route)
				continue;
			isis_zebra_route_add_route(area->isis, &prefix, NULL, route);
			sr = isis_route_psid_find(&route->psids, SR_ALGORITHM_SPF);
			if (sr->present)
				isis_zebra_prefix_sid_install(area, &prefix, sr);
			if (route->backup != backup ||
			    sr->nexthops_backup != (backup ? backup->nexthops : NULL))
				fail("route not linked to its backup", dest, route);
		}
	}
	read_zebra_messages(&expected);

	for (tree_id = SPFTREE_IPV4; tree_id <= SPFTREE_IPV6; tree_id++) {
		table = area->spftree[tree_id][0]->route_table;
		for (int dest = 0; dest < net.routers; dest++) {
			struct isis_route_info *route = find_route(table, dest);
			uint32_t route_sent = expected.routes[tree_id][dest];
			uint32_t label_sent = expected.labels[tree_id][dest];

			if (route && dest != root && (!route_sent || !label_sent))
				fail("route or label not sent to zebra", dest, route);
			if (zebra.routes[tree_id][dest] != route_sent)
				fail("zebra has another route", dest, route);
			if (zebra.labels[tree_id][dest] != label_sent)
				fail("zebra has another label", dest, route);
		}
	}
	free_zebra(&expected);
}

static void check_destinations(struct isis_spftree *spftree)
{
	uint32_t *distance = XMALLOC(MTYPE_TMP, net.nodes * sizeof(*distance));
	int sample = MAX(1, net.routers / 1000 * net.routers / 1000);

	for (int dest = 0; dest < net.routers; dest++) {
		struct isis_route_info *route = find_route(spftree->route_table, dest);

		if (dest != root)
			check_route(dest, route);
		if (protected_neighbor(dest) < 0 && find_route(spftree->route_table_backup, dest))
			fail("useless backup", dest, NULL);
	}

	for (int i = 0; i < neighbor_count; i++) {
		peer = neighbors[i].router;
		compute_distances(root, true, distance);
		for (int dest = root % sample; dest < net.routers; dest += sample) {
			struct isis_route_info *backup;

			if (protected_neighbor(dest) != peer)
				continue;
			backup = find_route(spftree->route_table_backup, dest);
			if (algorithm == LFA)
				check_lfa(dest, backup);
			else
				check_repair_paths(dest, backup, distance);
		}
	}
	XFREE(MTYPE_TMP, distance);
}

static void clear_neighbors(struct isis_area *area)
{
	while (neighbor_count) {
		struct neighbor *neighbor = &neighbors[--neighbor_count];

		isis_area_adj_list_del(&area->adjacency_list, &neighbor->adj);
		isis_circuit_list_del(&area->circuit_list, &neighbor->circuit);
		isis_lfa_excluded_ifaces_delete(&neighbor->circuit, ISIS_LEVEL1);
		list_delete(&neighbor->circuit.ip_addrs);
		list_delete(&neighbor->circuit.ipv6_link);
	}
}

static void add_neighbor(struct isis_area *area, int router, uint32_t metric, bool p2p)
{
	struct neighbor *neighbor = &neighbors[neighbor_count++];
	struct isis_circuit *circuit = &neighbor->circuit;
	struct isis_adjacency *adj = &neighbor->adj;
	uint8_t id[ISIS_SYS_ID_LEN + 1];

	assert(neighbor_count <= MAX_NEIGHBORS);
	memset(neighbor, 0, sizeof(*neighbor));
	neighbor->router = router;
	neighbor->metric = metric;
	neighbor->p2p = p2p;
	neighbor->interface.ifindex = router + 1;
	neighbor->topologies[1] = ISIS_MT_IPV6_UNICAST;
	neighbor->ipv4 = router_prefix(router, SPFTREE_IPV4).u.prefix4;
	neighbor->ipv6 = router_prefix(router, SPFTREE_IPV6).u.prefix6;
	neighbor->ipv6.s6_addr[0] = 0xfe;
	neighbor->ipv6.s6_addr[1] = 0x80;

	circuit->area = area;
	circuit->interface = &neighbor->interface;
	circuit->is_type = IS_LEVEL_1;
	circuit->circ_type = p2p ? CIRCUIT_T_P2P : CIRCUIT_T_BROADCAST;
	circuit->ip_addrs = list_new();
	listnode_add(circuit->ip_addrs, neighbor);
	circuit->ipv6_link = list_new();
	listnode_add(circuit->ipv6_link, neighbor);
	isis_lfa_excluded_ifaces_init(circuit, ISIS_LEVEL1);
	if (p2p) {
		circuit->u.p2p.neighbor = adj;
		circuit->lfa_protection[0] = algorithm <= REMOTE_LFA;
		circuit->rlfa_protection[0] = algorithm == REMOTE_LFA;
		circuit->tilfa_protection[0] = algorithm >= TI_LFA_LINK;
		circuit->tilfa_node_protection[0] = algorithm == TI_LFA_NODE;
	}
	isis_circuit_list_add_tail(&area->circuit_list, circuit);

	node_id(router, id);
	memcpy(adj->sysid, id, ISIS_SYS_ID_LEN);
	adj->adj_state = ISIS_ADJ_UP;
	adj->level = IS_LEVEL_1;
	adj->circuit = circuit;
	adj->nlpids = (struct nlpids){ .count = 2, .nlpids = { NLPID_IP, NLPID_IPV6 } };
	adj->mt_set = neighbor->topologies;
	adj->mt_count = array_size(neighbor->topologies);
	adj->ipv4_addresses = &neighbor->ipv4;
	adj->ipv4_address_count = 1;
	adj->ll_ipv6_addrs = &neighbor->ipv6;
	adj->ll_ipv6_count = 1;
	isis_area_adj_list_add_tail(&area->adjacency_list, adj);
}

static void set_neighbors(struct isis_area *area)
{
	uint8_t id[ISIS_SYS_ID_LEN + 1];

	node_id(root, id);
	memcpy(area->isis->sysid, id, ISIS_SYS_ID_LEN);
	area->lfa_protected_links[0] = algorithm <= REMOTE_LFA;
	area->rlfa_protected_links[0] = algorithm == REMOTE_LFA;
	area->tilfa_protected_links[0] = algorithm >= TI_LFA_LINK;

	clear_neighbors(area);
	for (int i = 0; i < net.node[root].link_count; i++) {
		const struct link *link = &net.node[root].links[i];
		const struct node *lan = &net.node[link->to];

		if (link->down)
			continue;
		if (link->to < net.routers) {
			add_neighbor(area, link->to, link->metric, true);
			continue;
		}
		for (int j = 0; j < lan->link_count; j++)
			if (lan->links[j].to != root && !lan->links[j].down)
				add_neighbor(area, lan->links[j].to, link->metric, false);
	}
}

static void activate_remote_lfas(struct isis_area *area, struct isis_spftree *spftree)
{
	struct zapi_rlfa_response response = { .nexthop_num = MIN(neighbor_count, MULTIPATH_NUM) };
	struct rlfa *rlfa;

	for (int i = 0; i < response.nexthop_num; i++) {
		response.nexthops[i].family = spftree->family;
		response.nexthops[i].label = MPLS_LABEL_IMPLICIT_NULL;
		if (spftree->family == AF_INET)
			response.nexthops[i].gate.ipv4 = neighbors[i].ipv4;
		else
			response.nexthops[i].gate.ipv6 = neighbors[i].ipv6;
	}
	frr_each_safe (rlfa_tree, &spftree->lfa.remote.rlfas, rlfa) {
		response.pq_label = node_sid_label(ntohl(rlfa->pq_address.s_addr) - ROUTER_ID_BASE);
		isis_rlfa_activate(spftree, rlfa, &response);
	}
}

static double cpu_time(void)
{
	struct timespec now;

	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &now);
	return now.tv_sec + now.tv_nsec / 1e9;
}

/* Returns the CPU time. */
static double run_spf(struct isis_area *area)
{
	uint32_t runs = area->spf_run_count[0];
	struct event event;
	double start;

	set_neighbors(area);
	start = cpu_time();
	UNSET_FLAG(im->options, F_ISIS_UNIT_TEST);
	isis_spf_schedule(area, IS_LEVEL_1);
	while (area->spf_run_count[0] == runs && event_fetch(master, &event))
		event_call(&event);

	if (algorithm == REMOTE_LFA) {
		for (tree_id = SPFTREE_IPV4; tree_id <= SPFTREE_IPV6; tree_id++)
			activate_remote_lfas(area, area->spftree[tree_id][0]);
		event_cancel(&area->t_rlfa_rib_update);
		isis_area_verify_routes(area);
	}
	SET_FLAG(im->options, F_ISIS_UNIT_TEST);
	return cpu_time() - start;
}

static void check_root(struct isis_area *area)
{
	read_zebra_messages(&zebra);
	check_zebra(area);
	for (tree_id = SPFTREE_IPV4; tree_id <= SPFTREE_IPV6; tree_id++)
		check_destinations(area->spftree[tree_id][0]);
	for (int u = 0; u < net.nodes; u++)
		XFREE(MTYPE_TMP, net.node[u].distances);
}

static void init_network(int routers)
{
	net.routers = net.nodes = routers;
	net.node = XCALLOC(MTYPE_TMP, (routers + MAX_LANS) * sizeof(*net.node));
	init_zebra(&zebra);
}

static bool add_link(int u, int v, uint32_t metric, int max_links)
{
	struct node *from = &net.node[u], *to = &net.node[v];

	if (u == v || link_metric(u, v) < NO_PATH ||
	    MAX(from->link_count, to->link_count) >= max_links)
		return false;

	from->links[from->link_count++] = (struct link){ .to = v, .metric = metric };
	to->links[to->link_count++] = (struct link){ .to = u, .metric = metric };
	return true;
}

static void join_lan(int router, int lan)
{
	struct node *from = &net.node[router], *to = &net.node[lan];

	for (int i = 0; i < to->link_count; i++) {
		int member = to->links[i].to;

		if (member == router || link_metric(router, member) < NO_PATH)
			return;
		for (int other = net.routers; other < lan; other++)
			if (MAX(link_metric(router, other), link_metric(member, other)) < NO_PATH)
				return;
	}
	from->links[from->link_count++] = (struct link){ .to = lan, .metric = MIN_METRIC };
	to->links[to->link_count++] = (struct link){ .to = router };
}

static void add_prefix(struct isis_tlvs *tlvs, int router, enum spf_tree_id tree)
{
	struct sr_prefix_cfg sid = {
		.sid = 2 * router + tree,
		.sid_type = SR_SID_VALUE_TYPE_INDEX,
		.node_sid = true,
		.last_hop_behavior = SR_LAST_HOP_BEHAVIOR_PHP,
	};
	struct sr_prefix_cfg *sids[SR_ALGORITHM_COUNT] = { [SR_ALGORITHM_SPF] = &sid };
	struct prefix prefix = router_prefix(router, tree);

	if (tree == SPFTREE_IPV4)
		isis_tlvs_add_extended_ip_reach(tlvs, (struct prefix_ipv4 *)&prefix, PREFIX_METRIC,
						false, sids);
	else
		isis_tlvs_add_ipv6_reach(tlvs, ISIS_MT_IPV6_UNICAST, (struct prefix_ipv6 *)&prefix,
					 PREFIX_METRIC, false, sids);
}

static void add_adjacency(struct isis_tlvs *tlvs, const struct link *link, enum spf_tree_id tree,
			  mpls_label_t label)
{
	struct isis_ext_subtlvs *subtlvs = isis_alloc_ext_subtlvs();
	struct isis_adj_sid *sid = XCALLOC(MTYPE_ISIS_SUBTLV, sizeof(*sid));
	uint8_t id[ISIS_SYS_ID_LEN + 1];

	sid->family = tree == SPFTREE_IPV4 ? AF_INET : AF_INET6;
	sid->flags = EXT_SUBTLV_LINK_ADJ_SID_VFLG | EXT_SUBTLV_LINK_ADJ_SID_LFLG;
	if (tree == SPFTREE_IPV6)
		SET_FLAG(sid->flags, EXT_SUBTLV_LINK_ADJ_SID_FFLG);
	sid->sid = label + tree;
	isis_tlvs_add_adj_sid(subtlvs, sid);
	node_id(link->to, id);
	isis_tlvs_add_extended_reach(tlvs,
				     tree == SPFTREE_IPV4 ? ISIS_MT_IPV4_UNICAST
							  : ISIS_MT_IPV6_UNICAST,
				     id, link->metric, subtlvs);
	isis_del_ext_subtlvs(subtlvs);
}

static struct isis_tlvs *node_tlvs(int u)
{
	struct nlpids nlpids = { .count = 2, .nlpids = { NLPID_IP, NLPID_IPV6 } };
	struct isis_tlvs *tlvs = isis_alloc_tlvs();
	struct isis_router_cap *cap;
	char hostname[16];

	isis_tlvs_add_mt_router_info(tlvs, ISIS_MT_IPV4_UNICAST, 0, false);
	isis_tlvs_add_mt_router_info(tlvs, ISIS_MT_IPV6_UNICAST, 0, false);
	isis_tlvs_set_protocols_supported(tlvs, &nlpids);
	if (u < net.routers) {
		snprintfrr(hostname, sizeof(hostname), "r%d", u);
		isis_tlvs_set_dynamic_hostname(tlvs, hostname);
		cap = isis_tlvs_init_router_capability(tlvs);
		cap->router_id = router_prefix(u, SPFTREE_IPV4).u.prefix4;
		cap->srgb.flags = ISIS_SUBTLV_SRGB_FLAG_I | ISIS_SUBTLV_SRGB_FLAG_V;
		cap->srgb.lower_bound = SRGB_BASE;
		cap->srgb.range_size = SRGB_SIZE;
		cap->algo[1] = SR_ALGORITHM_UNSET;
		add_prefix(tlvs, u, SPFTREE_IPV4);
		add_prefix(tlvs, u, SPFTREE_IPV6);
	}
	for (int i = 0; i < net.node[u].link_count; i++) {
		if (net.node[u].links[i].down)
			continue;
		for (enum spf_tree_id tree = SPFTREE_IPV4; tree <= SPFTREE_IPV6; tree++)
			add_adjacency(tlvs, &net.node[u].links[i], tree,
				      ADJ_SID_LABEL_BASE + 2 * i);
	}
	return tlvs;
}

/* Returns the CPU time that isisd needs to store this LSP. */
static double receive_lsp(struct isis_area *area, int u)
{
	struct isis_lsp_hdr hdr = { .rem_lifetime = 1200, .seqno = ++net.node[u].seqno };
	size_t header = ISIS_FIXED_HDR_LEN + ISIS_LSP_HDR_LEN;
	struct stream *pdu = stream_new(DEFAULT_LSP_MTU);
	struct isis_tlvs *tlvs = node_tlvs(u);
	struct isis_lsp *lsp;
	const char *log;
	double start;

	node_id(u, hdr.lsp_id);
	stream_put(pdu, NULL, header);
	stream_forward_getp(pdu, header);
	assert(!isis_pack_tlvs(tlvs, pdu, (size_t)-1, false, true));
	isis_free_tlvs(tlvs);

	start = cpu_time();
	assert(!isis_unpack_tlvs(STREAM_READABLE(pdu), pdu, &tlvs, &log));
	lsp = lsp_search(&area->lspdb[0], hdr.lsp_id);
	if (lsp)
		lsp_update(lsp, &hdr, tlvs, pdu, area, IS_LEVEL_1, false);
	else
		lspdb_add(&area->lspdb[0],
			  lsp_new_from_recv(&hdr, tlvs, pdu, NULL, area, IS_LEVEL_1));
	start = cpu_time() - start;
	stream_free(pdu);
	return start;
}

static int random_below(int limit)
{
	return prng_rand(prng) % limit;
}

static uint32_t random_metric(void)
{
	return MIN_METRIC + 10 * random_below(3);
}

static struct isis_area *load_network(void)
{
	struct isis_area *area = isis_area_create("1", NULL);

	area->srdb.enabled = true;
	area->srdb.config.srgb_lower_bound = SRGB_BASE;
	area->srdb.config.srgb_upper_bound = SRGB_BASE + SRGB_SIZE - 1;
	area->min_spf_interval[0] = 0;
	area->ip_circuits = area->ipv6_circuits = 1;
	isis_area_is_type_set(area, IS_LEVEL_1);
	for (int u = 0; u < net.nodes; u++)
		receive_lsp(area, u);
	return area;
}

static void unload_network(struct isis_area *area)
{
	struct isis *isis = area->isis;

	clear_neighbors(area);
	isis_area_destroy(area);
	isis_finish(isis);

	read_zebra_messages(&zebra);
	for (tree_id = SPFTREE_IPV4; tree_id <= SPFTREE_IPV6; tree_id++)
		for (int dest = 0; dest < net.routers; dest++)
			if (zebra.routes[tree_id][dest] || zebra.labels[tree_id][dest])
				fail("route not withdrawn", dest, NULL);
}

static void free_network(void)
{
	XFREE(MTYPE_TMP, net.node);
	free_zebra(&zebra);
}

/* Each stage doubles the number of equal-cost paths from r0 to the last routers. */
static void check_chain(int stages)
{
	int last = 2 * stages + 2;
	struct isis_area *area;

	init_network(last + 1);
	add_link(0, 1, 10, MAX_LINKS);
	add_link(0, last, 10, MAX_LINKS);
	add_link(last, 1, 100, MAX_LINKS);
	for (int u = 2; u < last; u++) {
		int previous = u / 2 * 2 - 2;

		add_link(u, MAX(previous, 1), 10, MAX_LINKS);
		add_link(u, previous + 1, 10, MAX_LINKS);
	}

	root = 0;
	area = load_network();
	for (algorithm = LFA; algorithm < ALGORITHMS; algorithm++) {
		run_spf(area);
		check_root(area);
	}
	unload_network(area);
	free_network();
}

/* On a ring, node protection needs a label for each hop after the P-node. */
static void check_ring(int routers)
{
	struct route_table *backups;
	struct isis_nexthop *nexthop;
	struct isis_area *area;
	struct listnode *node;

	init_network(routers);
	for (int u = 0; u < routers; u++)
		add_link(u, (u + 1) % routers, MIN_METRIC, MAX_LINKS);

	root = 0;
	algorithm = TI_LFA_NODE;
	area = load_network();
	run_spf(area);
	for (tree_id = SPFTREE_IPV4; tree_id <= SPFTREE_IPV6; tree_id++) {
		backups = area->spftree[tree_id][0]->route_table_backup;
		for (int dest = 0; dest < routers; dest++) {
			struct isis_route_info *route = find_route(backups, dest);

			for (ALL_LIST_ELEMENTS_RO(route ? route->nexthops : NULL, node, nexthop))
				if (nexthop->label_stack &&
				    nexthop->label_stack->num_labels > MPLS_MAX_LABELS)
					fail("too many labels", dest, route);
		}
	}
	unload_network(area);
	free_network();
}

static bool add_random_link(int u, int v, int max_links)
{
	return add_link(u, v, random_metric(), max_links);
}

/* 4 to 12 routers and up to 2 LANs, or this number of routers with at most 4 links each. */
static void create_random_network(int routers)
{
	int max_links = routers ? 4 : 6, links, lans;

	init_network(routers ? routers : 4 + random_below(9));
	links = routers ? routers / 2 : random_below(2 * net.routers);
	lans = routers ? 0 : random_below(MAX_LANS + 1);

	for (int u = 1; u < net.routers; u++)
		while (!add_random_link(u, random_below(u), max_links))
			;
	while (links--) {
		int u = random_below(net.routers);

		add_random_link(u, random_below(net.routers), max_links);
	}
	while (lans--) {
		int lan = net.nodes++;

		net.node[lan].dis = random_below(net.routers);
		join_lan(net.node[lan].dis, lan);
		for (int i = 0; i < 3; i++)
			join_lan(random_below(net.routers), lan);
	}
}

/* Use the backup routes until the next SPF. */
static void switch_routes(struct isis_area *area)
{
	for (int i = 0; i < neighbor_count; i++) {
		struct neighbor *neighbor = &neighbors[i];
		union g_addr ipv4 = { .ipv4 = neighbor->ipv4 }, ipv6 = { .ipv6 = neighbor->ipv6 };

		if (!net.node[neighbor->router].down)
			continue;
		isis_area_switchover_routes(area, AF_INET, &ipv4, neighbor->interface.ifindex,
					    IS_LEVEL_1);
		isis_area_switchover_routes(area, AF_INET6, &ipv6, neighbor->interface.ifindex,
					    IS_LEVEL_1);
	}
}

/* The neighbors of each router that goes down or comes back send a new LSP. */
static double flap_routers(struct isis_area *area, int percent, int *lsps)
{
	double time = 0;

	for (int u = 0; u < net.routers; u++)
		net.node[u].down = u != root && random_below(100) < percent;
	for (int u = net.routers; u < net.nodes; u++)
		net.node[u].down = net.node[net.node[u].dis].down;
	switch_routes(area);

	*lsps = 0;
	for (int u = 0; u < net.nodes; u++) {
		struct node *node = &net.node[u];
		bool changed = false;

		for (int i = 0; i < node->link_count; i++) {
			bool down = node->down || net.node[node->links[i].to].down;

			changed |= down != node->links[i].down;
			node->links[i].down = down;
		}
		if (changed && !node->down) {
			time += receive_lsp(area, u);
			(*lsps)++;
		}
	}
	return time;
}

/* The allocations of each memory type of isisd when nothing is down. */
static size_t allocations[MAX_MEMORY_TYPES];

struct memory {
	bool record;
	bool check;
	size_t types;
	size_t bytes;
};

static int walk_memory(void *arg, struct memgroup *mg, struct memtype *mt)
{
	struct memory *memory = arg;
	size_t *expected;

	if (!mt || mt == MTYPE_TMP)
		return 0;

#ifdef HAVE_MALLOC_USABLE_SIZE
	memory->bytes += mt->total;
#endif
	if (strcmp(mg->name, "isisd"))
		return 0;

	assert(memory->types < array_size(allocations));
	expected = &allocations[memory->types++];
	if (memory->record)
		*expected = mt->n_alloc;
	if (memory->check && *expected != mt->n_alloc) {
		fprintf(stderr, "\n%s: %zu allocations instead of %zu", mt->name, mt->n_alloc,
			*expected);
		fail("memory not freed after a flap", root, NULL);
	}
	return 0;
}

static void check_flapping(bool verbose)
{
	static const int percents[] = { 0, 0, 10, 0, 20, 0, 50, 0 };
	struct isis_area *area = load_network();

	if (verbose)
		printf("\n%s, from r%d (%d links)\n"
		       " down   LSPs  CPU time     SPF CPU time  routes sent  memory\n",
		       algorithm_names[algorithm], root, net.node[root].link_count);

	for (size_t i = 0; i < array_size(percents); i++) {
		struct memory memory = { .record = i == 1, .check = i > 1 && !percents[i] };
		double lsp_time, spf_time;
		int lsps, routes_sent;

		lsp_time = flap_routers(area, percents[i], &lsps);
		spf_time = run_spf(area);
		routes_sent = read_zebra_messages(&zebra);
		qmem_walk(walk_memory, &memory);
		if (verbose)
			printf("%4d%% %6d %7.3f s        %7.3f s  %11d %4zu MB\n", percents[i],
			       lsps, lsp_time, spf_time, routes_sent, memory.bytes >> 20);
		fflush(stdout);

		check_root(area);
		if (i == 1 && routes_sent && algorithm != REMOTE_LFA)
			fail("routes sent again although nothing changed", root, NULL);
	}
	unload_network(area);
}

static enum algorithm last_algorithm(void)
{
	return net.nodes > net.routers ? TI_LFA_LINK : TI_LFA_NODE;
}

static void check_random_network(void)
{
	struct isis_area *area;

	prng = prng_new(net.seed);
	create_random_network(0);
	area = load_network();
	for (root = 0; root < net.routers; root++)
		for (algorithm = LFA; algorithm <= last_algorithm(); algorithm++) {
			run_spf(area);
			check_root(area);
		}
	unload_network(area);
	free_network();
	prng_free(prng);
}

static void check_flapping_network(int routers, bool verbose)
{
	prng = prng_new(net.seed);
	create_random_network(routers);
	for (algorithm = LFA; algorithm <= last_algorithm(); algorithm++) {
		root = random_below(net.routers);
		check_flapping(verbose);
	}
	free_network();
	prng_free(prng);
}

int main(int argc, char **argv)
{
	unsigned long long first = argc > 1 ? strtoull(argv[1], NULL, 10) : 1;
	unsigned long long networks = argc > 2 ? strtoull(argv[2], NULL, 10) : DEFAULT_NETWORKS;
	int routers = argc > 3 ? atoi(argv[3]) : 0;

	master = event_master_create(NULL);
	isis_master_init(master);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	yang_init(true, false, false);
	zlog_aux_init("NONE: ", LOG_ERR);
	yang_module_load("frr-isisd", NULL);
	SET_FLAG(im->options, F_ISIS_UNIT_TEST);
	isis_zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	isis_zclient->sock = fileno(tmpfile());
	vrf_init(NULL, NULL, NULL, NULL);
	if_get_by_name("lo", VRF_DEFAULT, VRF_DEFAULT_NAME);

	printf("Chain of equal-cost paths: ");
	fflush(stdout);
	alarm(60);
	check_chain(40);
	alarm(0);
	printf("OK\n");

	printf("Ring: ");
	check_ring(40);
	printf("OK\n");

	for (net.seed = first; net.seed < first + networks && routers; net.seed++)
		check_flapping_network(routers, true);
	if (!routers) {
		printf("Random networks: ");
		for (net.seed = first; net.seed < first + networks; net.seed++) {
			printf("%llu ", net.seed);
			fflush(stdout);
			check_random_network();
		}
		printf("OK\n");

		printf("Flapping routers: ");
		for (net.seed = first; net.seed < first + MAX(networks / 6, 1); net.seed++) {
			printf("%llu ", net.seed);
			fflush(stdout);
			check_flapping_network(0, false);
		}
		check_flapping_network(BIG_NETWORK, false);
		printf("OK\n");
	}

	zclient_free(isis_zclient);
	vrf_terminate();
	cmd_terminate();
	vty_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
