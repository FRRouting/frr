// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * SPF, LFA, remote LFA and TI-LFA on random networks.
 *
 * Usage: test_isis_spf_random [<first seed> [<number of networks>]]
 *
 * Copyright (C) 2027 Vincent Jardin <vjardin@free.fr>, Free SAS
 */

#include <zebra.h>

#include "command.h"
#include "log.h"
#include "vty.h"
#include "yang.h"

#include "isisd/isisd.h"
#include "isisd/isis_misc.h"
#include "isisd/isis_route.h"
#include "isisd/isis_spf.h"
#include "isisd/isis_spf_private.h"

#include "tests/helpers/c/prng.h"
#include "test_common.h"

#define DEFAULT_NETWORKS 40
#define MAX_LANS	 2
#define MIN_METRIC	 10
#define NO_PATH		 (UINT32_MAX / 4)

/* As in test_topology_load() */
#define PREFIX_METRIC	   10
#define ADJ_SID_LABEL_BASE 16
#define NODE_SID_LABEL(r)  (SRGB_DFTL_LOWER_BOUND + ((r) + 1) * 10)
#define NODE_SID_ROUTER(l) ((int)((l) - SRGB_DFTL_LOWER_BOUND) / 10 - 1)

#define SYSID_ROUTER(sysid) ((sysid)[ISIS_SYS_ID_LEN - 1] - 1)

enum algorithm { LFA, REMOTE_LFA, TI_LFA_LINK, TI_LFA_NODE, ALGORITHMS };

static const char *const algorithm_names[] = {
	"LFA",
	"remote LFA",
	"TI-LFA link protection",
	"TI-LFA node protection",
};

/* The nodes are the routers, then the LANs. */
static struct {
	unsigned long long seed;
	int routers;
	int nodes;
	int dis[MAX_NODES];
	uint32_t metric[MAX_NODES][MAX_NODES];
	uint32_t distance[MAX_NODES][MAX_NODES];
} net;

static struct isis_topology topology;
static char router_ids[MAX_NODES][PREFIX_STRLEN];
static char prefixes[MAX_NODES][2][PREFIX_STRLEN];
static struct prng *prng;

static int root;
static enum algorithm algorithm;
static enum spf_tree_id tree_id;

/* The link from root to this neighbor fails, or the neighbor itself. */
static int peer;

static FRR_NORETURN void fail(const char *error, int dest, const struct isis_route_info *route)
{
	struct isis_nexthop *nexthop;
	struct listnode *node;

	fprintf(stderr, "\nseed %llu, %s, %s, from r%d to r%d: %s\n", net.seed,
		algorithm_names[algorithm], tree_id == SPFTREE_IPV4 ? "IPv4" : "IPv6", root, dest,
		error);

	for (ALL_LIST_ELEMENTS_RO(route ? route->nexthops : NULL, node, nexthop)) {
		fprintf(stderr, "  via r%d, %s", SYSID_ROUTER(nexthop->sysid),
			nexthop->label_stack ? "labels" : "no label");
		for (int i = 0; nexthop->label_stack && i < nexthop->label_stack->num_labels; i++)
			fprintf(stderr, " %u", nexthop->label_stack->label[i]);
		fprintf(stderr, "\n");
	}

	for (int u = 0; u < net.routers; u++)
		for (int v = u + 1; v < net.nodes; v++)
			if (net.metric[u][v] < NO_PATH)
				fprintf(stderr, "  r%d - %s%d metric %u\n", u,
					v < net.routers ? "r" : "lan", v, net.metric[u][v]);

	printf("failed\n");
	exit(1);
}

static bool link_fails(int from, int to)
{
	if (algorithm == TI_LFA_NODE)
		return from == peer || to == peer;
	return (from == root && to == peer) || (from == peer && to == root);
}

static void compute_distances(int from, bool failure, uint32_t *distance)
{
	bool changed = true;

	for (int v = 0; v < net.nodes; v++)
		distance[v] = v == from ? 0 : NO_PATH;

	while (changed) {
		changed = false;
		for (int u = 0; u < net.nodes; u++)
			for (int v = 0; v < net.nodes; v++) {
				if (distance[u] + net.metric[u][v] >= distance[v] ||
				    (failure && link_fails(u, v)))
					continue;
				distance[v] = distance[u] + net.metric[u][v];
				changed = true;
			}
	}
}

/* One of the shortest paths before the failure uses what fails. */
static bool is_affected(int from, int to)
{
	for (int u = 0; u < net.nodes; u++)
		for (int v = 0; v < net.nodes; v++)
			if (link_fails(u, v) &&
			    net.distance[from][u] + net.metric[u][v] + net.distance[v][to] ==
				    net.distance[from][to])
				return true;
	return false;
}

static uint32_t neighbor_metric(int from, int to)
{
	uint32_t metric = net.metric[from][to];

	for (int lan = net.routers; lan < net.nodes; lan++)
		metric = MIN(metric, net.metric[from][lan] + net.metric[lan][to]);
	return metric;
}

static bool is_nexthop(int neighbor, int dest)
{
	return neighbor != root && neighbor_metric(root, neighbor) + net.distance[neighbor][dest] ==
					   net.distance[root][dest];
}

/* The only next hop of a destination, or -1 when there is nothing to protect. */
static int protected_neighbor(int dest)
{
	int nexthop = -1;

	for (int neighbor = 0; neighbor < net.routers; neighbor++) {
		if (!is_nexthop(neighbor, dest))
			continue;
		if (nexthop >= 0 || net.metric[root][neighbor] >= NO_PATH)
			return -1;
		nexthop = neighbor;
	}
	return nexthop;
}

static int adj_sid_router(int from, mpls_label_t label)
{
	int adjacency = (label - ADJ_SID_LABEL_BASE) / 2;

	if ((label - ADJ_SID_LABEL_BASE) % 2 != tree_id)
		return -1;
	for (int to = 0; to < net.routers; to++)
		if (net.metric[from][to] < NO_PATH && !adjacency--)
			return to;
	return -1;
}

/* Metric of a repair path, or NO_PATH if it may use what fails. */
static uint32_t repair_path_metric(const struct isis_nexthop *nexthop, int dest)
{
	const struct mpls_label_stack *labels = nexthop->label_stack;
	int at = SYSID_ROUTER(nexthop->sysid);
	uint32_t metric = neighbor_metric(root, at);

	if (at == peer)
		return NO_PATH;

	for (int i = 0; labels && i < labels->num_labels; i++) {
		bool node_sid = labels->label[i] >= SRGB_DFTL_LOWER_BOUND;
		int to = node_sid ? NODE_SID_ROUTER(labels->label[i])
				  : adj_sid_router(at, labels->label[i]);

		if (to < 0 || to >= net.routers ||
		    (node_sid ? is_affected(at, to) : link_fails(at, to)))
			return NO_PATH;
		metric += node_sid ? net.distance[at][to] : net.metric[at][to];
		at = to;
	}

	return is_affected(at, dest) ? NO_PATH : metric + net.distance[at][dest];
}

static struct isis_route_info *find_route(struct route_table *table, int dest)
{
	struct route_node *node;
	struct prefix prefix;

	str2prefix(prefixes[dest][tree_id], &prefix);
	node = route_node_lookup(table, &prefix);
	if (!node)
		return NULL;
	route_unlock_node(node);
	return node->info;
}

static bool has_nexthop(const struct isis_route_info *route, int neighbor)
{
	struct isis_nexthop *nexthop;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(route ? route->nexthops : NULL, node, nexthop))
		if (SYSID_ROUTER(nexthop->sysid) == neighbor)
			return true;
	return false;
}

static void check_routes(struct isis_spftree *spftree)
{
	for (int dest = 0; dest < net.routers; dest++) {
		struct isis_route_info *route = find_route(spftree->route_table, dest);

		if (dest == root)
			continue;
		if (!route || route->cost != net.distance[root][dest] + PREFIX_METRIC)
			fail("wrong metric", dest, route);
		for (int neighbor = 0; neighbor < net.routers; neighbor++)
			if (has_nexthop(route, neighbor) != is_nexthop(neighbor, dest))
				fail("wrong next hops", dest, route);
	}
}

static void check_lfa(int dest, const struct isis_route_info *route)
{
	for (int neighbor = 0; neighbor < net.routers; neighbor++) {
		bool loop_free = neighbor_metric(root, neighbor) < NO_PATH && neighbor != root &&
				 neighbor != peer && !is_affected(neighbor, dest);

		if (has_nexthop(route, neighbor) != loop_free)
			fail("wrong backup", dest, route);
	}
}

/* A router of the new paths is in the extended P-space and in the Q-space. */
static bool has_pq_node(int dest, const uint32_t *from_root)
{
	uint32_t to_dest[MAX_NODES];

	compute_distances(dest, true, to_dest);
	for (int pq = 0; pq < net.routers; pq++) {
		if (from_root[pq] + to_dest[pq] != from_root[dest] || is_affected(pq, peer))
			continue;
		if (!is_affected(root, pq))
			return true;
		for (int neighbor = 0; neighbor < net.routers; neighbor++) {
			uint32_t metric = neighbor_metric(root, neighbor) + to_dest[neighbor];

			if (neighbor != peer && metric == from_root[dest] &&
			    !is_affected(neighbor, pq))
				return true;
		}
	}
	return false;
}

static void check_repair_paths(int dest, const struct isis_route_info *route)
{
	bool ti_lfa = algorithm >= TI_LFA_LINK;
	uint32_t distance[MAX_NODES];
	struct isis_nexthop *nexthop;
	struct listnode *node;

	compute_distances(root, true, distance);
	if (!route) {
		if (distance[dest] < NO_PATH && (ti_lfa || has_pq_node(dest, distance)))
			fail("no backup", dest, NULL);
		return;
	}

	/* The labels are only right for one of the next hops. */
	for (ALL_LIST_ELEMENTS_RO(route->nexthops, node, nexthop)) {
		uint32_t metric = repair_path_metric(nexthop, dest);

		if (ti_lfa && nexthop->label_stack && listcount(route->nexthops) == 1 &&
		    !is_affected(SYSID_ROUTER(nexthop->sysid), dest))
			fail("useless labels", dest, route);
		if (ti_lfa ? metric == distance[dest] : metric < NO_PATH)
			return;
	}
	fail("wrong backup", dest, route);
}

static void check_backup_routes(struct isis_spftree *spftree)
{
	for (int dest = 0; dest < net.routers; dest++) {
		struct isis_route_info *route = find_route(spftree->route_table_backup, dest);

		peer = protected_neighbor(dest);
		if (peer < 0) {
			if (route)
				fail("useless backup", dest, route);
		} else if (algorithm == LFA)
			check_lfa(dest, route);
		else
			check_repair_paths(dest, route);
	}
}

static void protect_neighbor(struct isis_area *area, struct isis_spftree *spftree,
			     struct isis_spftree *reverse, int neighbor)
{
	struct lfa_protected_resource resource = {
		.type = algorithm == TI_LFA_NODE ? LFA_NODE_PROTECTION : LFA_LINK_PROTECTION,
	};

	memcpy(resource.adjacency, topology.nodes[neighbor].sysid, ISIS_SYS_ID_LEN);

	if (algorithm >= TI_LFA_LINK) {
		isis_spftree_del(isis_tilfa_compute(area, spftree, reverse, &resource));
		return;
	}

	isis_lfa_compute(area, NULL, spftree, &resource);
	if (algorithm == REMOTE_LFA)
		listnode_add(spftree->lfa.remote.pc_spftrees,
			     isis_rlfa_compute(area, spftree, reverse, 0, &resource));
}

static void check_algorithm(struct isis_area *area)
{
	struct isis_spftree *spftree, *reverse;
	struct rlfa *rlfa;

	spftree = isis_spftree_new(area, area->lspdb, topology.nodes[root].sysid, IS_LEVEL_1,
				   tree_id, SPF_TYPE_FORWARD, F_SPFTREE_NO_ADJACENCIES,
				   SR_ALGORITHM_SPF);
	isis_run_spf(spftree);
	check_routes(spftree);

	reverse = isis_spf_reverse_run(spftree);
	isis_spf_run_neighbors(spftree);
	for (int neighbor = 0; neighbor < net.routers; neighbor++)
		if (net.metric[root][neighbor] < NO_PATH)
			protect_neighbor(area, spftree, reverse, neighbor);

	frr_each_safe (rlfa_tree, &spftree->lfa.remote.rlfas, rlfa) {
		struct zapi_rlfa_response response = {};

		response.pq_label = NODE_SID_LABEL(ntohl(rlfa->pq_address.s_addr) % 256 - 1);
		isis_rlfa_activate(spftree, rlfa, &response);
	}
	check_backup_routes(spftree);

	isis_spftree_del(reverse);
	isis_spftree_del(spftree);
}

static void check_root(struct isis_area *area)
{
	for (algorithm = LFA; algorithm < ALGORITHMS; algorithm++) {
		if (algorithm == TI_LFA_NODE && net.nodes > net.routers)
			continue;
		for (tree_id = SPFTREE_IPV4; tree_id <= SPFTREE_IPV6; tree_id++)
			check_algorithm(area);
	}
}

static void init_network(int routers)
{
	net.routers = net.nodes = routers;
	for (int u = 0; u < MAX_NODES; u++)
		for (int v = 0; v < MAX_NODES; v++)
			net.metric[u][v] = NO_PATH;
}

static bool add_link(int u, int v, uint32_t metric)
{
	int links_u = 0, links_v = 0;

	for (int w = 0; w < net.routers; w++) {
		links_u += net.metric[u][w] < NO_PATH;
		links_v += net.metric[v][w] < NO_PATH;
	}
	if (u == v || net.metric[u][v] < NO_PATH ||
	    MAX(links_u, links_v) >= MAX_ADJACENCIES - MAX_LANS)
		return false;

	net.metric[u][v] = net.metric[v][u] = metric;
	return true;
}

static void join_lan(int router, int lan)
{
	for (int member = 0; member < net.routers; member++)
		if (net.metric[member][lan] < NO_PATH && neighbor_metric(router, member) < NO_PATH)
			return;

	net.metric[router][lan] = MIN_METRIC;
	net.metric[lan][router] = 0;
}

static struct isis_area *load_network(void)
{
	struct isis_area *area;

	for (int u = 0; u < net.nodes; u++)
		compute_distances(u, false, net.distance[u]);

	memset(&topology, 0, sizeof(topology));
	for (int u = 0; u < net.nodes; u++) {
		struct isis_test_node *node = &topology.nodes[u];
		struct isis_test_adj *adj = node->adjacencies;
		int router = u < net.routers ? u : net.dis[u];

		snprintfrr(node->hostname, sizeof(node->hostname), "r%d", router);
		node->sysid[ISIS_SYS_ID_LEN - 1] = router + 1;
		node->level = IS_LEVEL_1;
		node->protocols.ipv4 = true;
		node->protocols.ipv6 = true;

		if (u < net.routers) {
			snprintfrr(router_ids[u], PREFIX_STRLEN, "10.0.0.%d", u + 1);
			snprintfrr(prefixes[u][SPFTREE_IPV4], PREFIX_STRLEN, "10.0.0.%d/32", u + 1);
			snprintfrr(prefixes[u][SPFTREE_IPV6], PREFIX_STRLEN, "2001:db8::%x/128",
				   u + 1);
			node->router_id = router_ids[u];
			node->networks[0] = prefixes[u][SPFTREE_IPV4];
			node->networks[1] = prefixes[u][SPFTREE_IPV6];
			node->flags = F_ISIS_TEST_NODE_SR;
		} else
			node->pseudonode_id = u;

		for (int v = 0; v < net.nodes; v++) {
			if (net.metric[u][v] >= NO_PATH)
				continue;
			snprintfrr(adj->hostname, sizeof(adj->hostname), "r%d",
				   v < net.routers ? v : net.dis[v]);
			adj->pseudonode_id = v < net.routers ? 0 : v;
			adj->metric = net.metric[u][v];
			adj++;
		}
	}

	area = isis_area_create("1", NULL);
	area->srdb.enabled = true;
	assert(test_topology_load(&topology, area, area->lspdb) == 0);
	return area;
}

static void unload_network(struct isis_area *area)
{
	struct isis *isis = area->isis;

	isis_area_destroy(area);
	isis_finish(isis);
}

/* r0 - r1 - stages of two routers, and the last router between r0 and r1 */
static void check_chain(int stages)
{
	int last = 2 * stages + 2;
	struct isis_area *area;

	init_network(last + 1);
	add_link(0, 1, 10);
	add_link(0, last, 10);
	add_link(last, 1, 100);
	for (int u = 2; u < last; u++) {
		int previous = u / 2 * 2 - 2;

		add_link(u, MAX(previous, 1), 10);
		add_link(u, previous + 1, 10);
	}

	area = load_network();
	root = 0;
	check_root(area);
	unload_network(area);
}

static int random_below(int limit)
{
	return prng_rand(prng) % limit;
}

static uint32_t random_metric(void)
{
	return MIN_METRIC + 10 * random_below(3);
}

static void check_random_network(void)
{
	struct isis_area *area;

	prng = prng_new(net.seed);
	init_network(4 + random_below(9));
	for (int u = 1; u < net.routers; u++) {
		int v;

		do
			v = random_below(u);
		while (!add_link(u, v, random_metric()));
	}
	for (int i = random_below(2 * net.routers); i; i--) {
		int u = random_below(net.routers);
		int v = random_below(net.routers);

		add_link(u, v, random_metric());
	}
	for (int i = random_below(MAX_LANS + 1); i; i--) {
		int lan = net.nodes++;

		net.dis[lan] = random_below(net.routers);
		join_lan(net.dis[lan], lan);
		for (int j = 0; j < 3; j++)
			join_lan(random_below(net.routers), lan);
	}
	prng_free(prng);

	area = load_network();
	for (root = 0; root < net.routers; root++)
		check_root(area);
	unload_network(area);
}

int main(int argc, char **argv)
{
	unsigned long long first = argc > 1 ? strtoull(argv[1], NULL, 10) : 1;
	unsigned long long networks = argc > 2 ? strtoull(argv[2], NULL, 10) : DEFAULT_NETWORKS;

	master = event_master_create(NULL);
	isis_master_init(master);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	yang_init(true, false, false);
	zlog_aux_init("NONE: ", LOG_ERR);
	yang_module_load("frr-isisd", NULL);
	SET_FLAG(im->options, F_ISIS_UNIT_TEST);

	printf("Chain of equal-cost paths: ");
	fflush(stdout);
	alarm(60);
	check_chain(40);
	alarm(0);
	printf("OK\n");

	printf("Random networks: ");
	for (net.seed = first; net.seed < first + networks; net.seed++) {
		printf("%llu ", net.seed);
		fflush(stdout);
		check_random_network();
	}
	printf("OK\n");

	cmd_terminate();
	vty_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
