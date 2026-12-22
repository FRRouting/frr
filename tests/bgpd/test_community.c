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
#include "routemap.h"
#include "qobj.h"
#include "vrf.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"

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
 * Regression test for FRR #25037:
 * match community / large-community / extcommunity <list> any must return
 * RMAP_NOMATCH (not RMAP_OKAY) when the path carries no community attribute,
 * otherwise a subsequent match rule in the same clause still matches.
 */
static void test_match_community_any_absent_nomatch(void)
{
	struct route_map *rmap_com, *rmap_com_rev, *rmap_lcom, *rmap_ecom;
	struct route_map_index *idx;
	struct bgp_path_info path = {};
	struct attr attr = {};
	struct prefix p;
	struct community *com;
	struct lcommunity *lcom;
	struct ecommunity *ecom;
	route_map_result_t ret;
	bool ok = true;

	printf("match-community-any-absent-nomatch\n");

	qobj_init();
	cmd_init(0);
	master = event_master_create("test community");
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, NULL);
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_clist = community_list_init();
	bgp_route_map_init();

	community_list_set(bgp_clist, "CL_ALLOW", "65003:100", NULL,
			   COMMUNITY_PERMIT, COMMUNITY_LIST_STANDARD);
	lcommunity_list_set(bgp_clist, "LCL_ALLOW", "65003:1:100", NULL,
			    COMMUNITY_PERMIT, LARGE_COMMUNITY_LIST_STANDARD);
	extcommunity_list_set(bgp_clist, "ECL_ALLOW", "rt 65003:100", NULL,
			      COMMUNITY_PERMIT, EXTCOMMUNITY_LIST_STANDARD);

	rmap_com = route_map_get("RM_COM_ANY");
	idx = route_map_index_get(rmap_com, RMAP_PERMIT, 10);
	route_map_add_match(idx, "community", "CL_ALLOW any",
			    RMAP_EVENT_CLIST_ADDED);
	route_map_add_match(idx, "origin", "igp", RMAP_EVENT_MATCH_ADDED);
	route_map_index_get(rmap_com, RMAP_DENY, 65535);

	rmap_com_rev = route_map_get("RM_COM_ANY_REV");
	idx = route_map_index_get(rmap_com_rev, RMAP_PERMIT, 10);
	route_map_add_match(idx, "origin", "igp", RMAP_EVENT_MATCH_ADDED);
	route_map_add_match(idx, "community", "CL_ALLOW any",
			    RMAP_EVENT_CLIST_ADDED);
	route_map_index_get(rmap_com_rev, RMAP_DENY, 65535);

	rmap_lcom = route_map_get("RM_LCOM_ANY");
	idx = route_map_index_get(rmap_lcom, RMAP_PERMIT, 10);
	route_map_add_match(idx, "large-community", "LCL_ALLOW any",
			    RMAP_EVENT_LLIST_ADDED);
	route_map_add_match(idx, "origin", "igp", RMAP_EVENT_MATCH_ADDED);
	route_map_index_get(rmap_lcom, RMAP_DENY, 65535);

	rmap_ecom = route_map_get("RM_ECOM_ANY");
	idx = route_map_index_get(rmap_ecom, RMAP_PERMIT, 10);
	route_map_add_match(idx, "extcommunity", "ECL_ALLOW any",
			    RMAP_EVENT_ECLIST_ADDED);
	route_map_add_match(idx, "origin", "igp", RMAP_EVENT_MATCH_ADDED);
	route_map_index_get(rmap_ecom, RMAP_DENY, 65535);

	str2prefix("198.51.100.0/24", &p);
	attr.origin = BGP_ORIGIN_IGP;
	path.attr = &attr;

	/* Absent attributes must not match any multi-match clause */
	ret = route_map_apply(rmap_com, &p, &path);
	if (ret != RMAP_DENYMATCH)
		ok = false;

	ret = route_map_apply(rmap_com_rev, &p, &path);
	if (ret != RMAP_DENYMATCH)
		ok = false;

	ret = route_map_apply(rmap_lcom, &p, &path);
	if (ret != RMAP_DENYMATCH)
		ok = false;

	ret = route_map_apply(rmap_ecom, &p, &path);
	if (ret != RMAP_DENYMATCH)
		ok = false;

	/* Positive controls: matching community attributes still permit */
	com = community_str2com("65003:100");
	bgp_attr_set_community(&attr, com);
	if (route_map_apply(rmap_com, &p, &path) != RMAP_PERMITMATCH)
		ok = false;
	bgp_attr_set_community(&attr, NULL);
	community_free(&com);

	lcom = lcommunity_str2com("65003:1:100");
	bgp_attr_set_lcommunity(&attr, lcom);
	if (route_map_apply(rmap_lcom, &p, &path) != RMAP_PERMITMATCH)
		ok = false;
	bgp_attr_set_lcommunity(&attr, NULL);
	lcommunity_free(&lcom);

	ecom = ecommunity_str2com("65003:100", ECOMMUNITY_ROUTE_TARGET, 0);
	bgp_attr_set_ecommunity(&attr, ecom);
	if (route_map_apply(rmap_ecom, &p, &path) != RMAP_PERMITMATCH)
		ok = false;
	bgp_attr_set_ecommunity(&attr, NULL);
	ecommunity_free(&ecom);

	bgp_attr_flush(&attr);

	if (ok) {
		printf("OK\n");
	} else {
		printf("failed: absent community matched 'any' clause\n");
		failed++;
	}
}

int main(void)
{
	test_large_community_not_truncated();
	test_match_community_any_absent_nomatch();

	printf("failures: %d\n", failed);
	return failed;
}
