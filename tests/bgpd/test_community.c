// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Community attribute unit tests.
 */
#include <zebra.h>

#include "vty.h"
#include "stream.h"
#include "privs.h"
#include "memory.h"
#include "filter.h"
#include "qobj.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

/*
 * set_community_string() pre-computes the size of the cached com->str buffer.
 * A large set of numeric communities must not cause the rendered string to be
 * truncated, otherwise consumers that match against the string (e.g. expanded
 * community-lists, which run a regex over com->str) silently miss communities
 * that fall past the truncation point. A BGP peer could then hide a filtered
 * community (e.g. no-export) behind enough numerically-smaller padding
 * communities to evade a route-map match.
 */
static void test_large_community_not_truncated(void)
{
	const int npad = 800;
	struct community *com;
	char *input;
	size_t cap = (size_t)npad * 16 + 32;
	size_t off = 0;
	char *str;

	printf("large-community-not-truncated\n");

	input = XMALLOC(MTYPE_TMP, cap);

	/*
	 * 800 unique communities that each render as an 11-char token and sort
	 * numerically before no-export (0xFFFFFF01). 800 * 12 bytes well
	 * exceeds the historic BUFSIZ (8192) cap.
	 */
	for (int i = 0; i < npad; i++)
		off += snprintf(input + off, cap - off, "65534:%u ",
				(unsigned int)(10000 + i));

	/* The community an operator would filter on - sorts last. */
	snprintf(input + off, cap - off, "no-export");

	com = community_str2com(input);
	assert(com);

	str = community_str(com, false);

	printf("rendered string length: %zu (%d communities)\n", strlen(str),
	       com->size);

	if (strstr(str, "no-export") != NULL) {
		printf("OK\n");
	} else {
		printf("failed: no-export was truncated from the community string\n");
		failed++;
	}

	community_free(&com);
	XFREE(MTYPE_TMP, input);
}

/*
 * Rescanning an as-set aggregate via bgp_aggregate_route() (e.g. after a
 * route-map update) must reset the contributor attribute refcount hashes before
 * re-walking contributors; otherwise withdrawing a contributor leaves phantom
 * references in community/ecommunity/lcommunity/aspath hashes.
 */
static void test_aggregate_rescan_clears_attr_hashes(void)
{
	struct bgp *bgp = NULL;
	struct bgp_aggregate *aggregate;
	struct bgp_dest *agg_dest, *d1, *d2;
	struct bgp_path_info *pi1, *pi2;
	struct attr a1 = {}, a2 = {};
	struct prefix p_agg, p1, p2;
	as_t asn = 65020;
	bool ok;

	printf("aggregate-rescan-clears-attr-hashes\n");

	qobj_init();
	cmd_init(0);
	bgp_vty_init();
	master = event_master_create("test community");
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, NULL);
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_attr_init();
	bgp_community_alias_init();

	assert(bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) >= 0);

	assert(str2prefix("203.0.113.0/24", &p_agg));
	assert(str2prefix("203.0.113.0/25", &p1));
	assert(str2prefix("203.0.113.128/25", &p2));

	bgp_attr_default_set(&a1, bgp, BGP_ORIGIN_IGP);
	aspath_unintern(&a1.aspath);
	a1.aspath = aspath_str2aspath("65010", ASNOTATION_PLAIN);
	bgp_attr_set_community(&a1, community_intern(community_str2com("65000:1")));
	bgp_attr_set_ecommunity(&a1, ecommunity_intern(ecommunity_str2com(
					     "65000:1", ECOMMUNITY_ROUTE_TARGET, 0)));
	bgp_attr_set_lcommunity(&a1, lcommunity_intern(lcommunity_str2com("65000:1:1")));

	bgp_attr_default_set(&a2, bgp, BGP_ORIGIN_IGP);
	aspath_unintern(&a2.aspath);
	a2.aspath = aspath_str2aspath("65011", ASNOTATION_PLAIN);

	d1 = bgp_afi_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], AFI_IP, SAFI_UNICAST, &p1, NULL);
	pi1 = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, bgp->peer_self,
			bgp_attr_intern(&a1), d1);
	SET_FLAG(pi1->flags, BGP_PATH_VALID);
	bgp_path_info_add(d1, pi1);

	d2 = bgp_afi_node_get(bgp->rib[AFI_IP][SAFI_UNICAST], AFI_IP, SAFI_UNICAST, &p2, NULL);
	pi2 = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, 0, bgp->peer_self,
			bgp_attr_intern(&a2), d2);
	SET_FLAG(pi2->flags, BGP_PATH_VALID);
	bgp_path_info_add(d2, pi2);

	aggregate = XCALLOC(MTYPE_BGP_AGGREGATE, sizeof(struct bgp_aggregate));
	aggregate->as_set = 1;
	aggregate->origin = BGP_ORIGIN_UNSPECIFIED;

	agg_dest = bgp_node_get(bgp->aggregate[AFI_IP][SAFI_UNICAST], &p_agg);
	bgp_dest_set_bgp_aggregate_info(agg_dest, aggregate);

	/* Initial scan + rescan (as triggered by route-map update). */
	assert(bgp_aggregate_route(bgp, &p_agg, AFI_IP, SAFI_UNICAST, aggregate));
	assert(bgp_aggregate_route(bgp, &p_agg, AFI_IP, SAFI_UNICAST, aggregate));

	/* Withdraw sole community-bearing contributor 203.0.113.0/25. */
	bgp_aggregate_decrement(bgp, &p1, pi1, AFI_IP, SAFI_UNICAST);

	ok = (aggregate->count == 1) && (aggregate->community == NULL) &&
	     (aggregate->ecommunity == NULL) && (aggregate->lcommunity == NULL) &&
	     (aggregate->aspath != NULL) && (strstr(aggregate->aspath->str, "65010") == NULL) &&
	     (strstr(aggregate->aspath->str, "65011") != NULL);

	if (ok) {
		printf("OK\n");
	} else {
		printf("failed: stale attrs (count=%lu com=%s ecom=%s lcom=%s aspath=%s)\n",
		       aggregate->count,
		       aggregate->community ? community_str(aggregate->community, false) : "NULL",
		       aggregate->ecommunity ? ecommunity_str(aggregate->ecommunity) : "NULL",
		       aggregate->lcommunity ? lcommunity_str(aggregate->lcommunity, false)
					     : "NULL",
		       aggregate->aspath ? aggregate->aspath->str : "NULL");
		failed++;
	}

	bgp_dest_set_bgp_aggregate_info(agg_dest, NULL);
	bgp_free_aggregate_info(aggregate);
	bgp_dest_unlock_node(agg_dest);
	bgp_attr_unintern_sub(&a1);
	bgp_attr_unintern_sub(&a2);
}

int main(void)
{
	test_large_community_not_truncated();
	test_aggregate_rescan_clears_attr_hashes();

	printf("failures: %d\n", failed);
	return failed;
}
