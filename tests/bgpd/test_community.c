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

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_regex.h"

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

static void test_expanded_community_full_width(void)
{
	struct community *com = community_str2com("65000:10000");
	struct community_entry entry = {
		.direct = COMMUNITY_PERMIT,
		.style = COMMUNITY_LIST_EXPANDED,
	};
	struct community_list list = { .head = &entry, .tail = &entry };
	bool truncated, exact;

	printf("expanded-community-full-width\n");
	assert(com);
	entry.reg = bgp_regcomp("^65000:1000$");
	assert(entry.reg);
	truncated = community_list_any_match(com, &list);

	bgp_regex_free(entry.reg);
	entry.reg = bgp_regcomp("^65000:10000$");
	assert(entry.reg);
	exact = community_list_any_match(com, &list);

	community_list_match_delete(com, &list);
	if (!truncated && exact && com->size == 0)
		printf("OK\n");
	else {
		printf("failed: truncated=%d exact=%d remaining=%d\n", truncated, exact, com->size);
		failed++;
	}
	bgp_regex_free(entry.reg);
	community_free(&com);
}

static bool community_any_match_deny_then_permit(bool expanded)
{
	struct community_entry deny = {}, permit = {};
	struct community_list list = {};
	struct community *both, *only_denied;
	bool matched;

	both = community_str2com("65003:65534 65003:65535");
	only_denied = community_str2com("65003:65534");
	assert(both && only_denied);

	deny.direct = COMMUNITY_DENY;
	deny.style = expanded ? COMMUNITY_LIST_EXPANDED : COMMUNITY_LIST_STANDARD;
	permit.direct = COMMUNITY_PERMIT;
	permit.style = deny.style;
	deny.next = &permit;
	list.head = &deny;
	list.tail = &permit;

	if (expanded) {
		deny.reg = bgp_regcomp("65003:65534");
		/* Also matches the denied value, so only the first matching
		 * entry may apply to 65003:65534.
		 */
		permit.reg = bgp_regcomp("65003:6553[45]");
		assert(deny.reg && permit.reg);
	} else {
		deny.u.com = community_str2com("65003:65534");
		permit.u.com = community_str2com("65003:65534 65003:65535");
		assert(deny.u.com && permit.u.com);
	}

	matched = community_list_any_match(both, &list) &&
		  !community_list_any_match(only_denied, &list);

	if (expanded) {
		bgp_regex_free(deny.reg);
		bgp_regex_free(permit.reg);
	} else {
		community_free(&deny.u.com);
		community_free(&permit.u.com);
	}
	community_free(&both);
	community_free(&only_denied);

	return matched;
}

static bool lcommunity_any_match_deny_then_permit(bool expanded)
{
	struct community_entry deny = {}, permit = {};
	struct community_list list = {};
	struct lcommunity *both, *only_denied;
	bool matched;

	both = lcommunity_str2com("65003:65534:1 65003:65535:1");
	only_denied = lcommunity_str2com("65003:65534:1");
	assert(both && only_denied);

	deny.direct = COMMUNITY_DENY;
	deny.style = expanded ? LARGE_COMMUNITY_LIST_EXPANDED : LARGE_COMMUNITY_LIST_STANDARD;
	permit.direct = COMMUNITY_PERMIT;
	permit.style = deny.style;
	deny.next = &permit;
	list.head = &deny;
	list.tail = &permit;

	if (expanded) {
		deny.reg = bgp_regcomp("65003:65534:1");
		permit.reg = bgp_regcomp("65003:6553[45]:1");
		assert(deny.reg && permit.reg);
	} else {
		deny.u.lcom = lcommunity_str2com("65003:65534:1");
		permit.u.lcom = lcommunity_str2com("65003:65534:1 65003:65535:1");
		assert(deny.u.lcom && permit.u.lcom);
	}

	matched = lcommunity_list_any_match(both, &list) &&
		  !lcommunity_list_any_match(only_denied, &list);

	if (expanded) {
		bgp_regex_free(deny.reg);
		bgp_regex_free(permit.reg);
	} else {
		lcommunity_free(&deny.u.lcom);
		lcommunity_free(&permit.u.lcom);
	}
	lcommunity_free(&both);
	lcommunity_free(&only_denied);

	return matched;
}

static bool ecommunity_any_match_deny_then_permit(bool expanded)
{
	struct community_entry deny = {}, permit = {};
	struct community_list list = {};
	struct ecommunity *both, *only_denied;
	bool matched;

	both = ecommunity_str2com("rt 65003:65534 rt 65003:65535", 0, 1);
	only_denied = ecommunity_str2com("rt 65003:65534", 0, 1);
	assert(both && only_denied);

	deny.direct = COMMUNITY_DENY;
	deny.style = expanded ? EXTCOMMUNITY_LIST_EXPANDED : EXTCOMMUNITY_LIST_STANDARD;
	permit.direct = COMMUNITY_PERMIT;
	permit.style = deny.style;
	deny.next = &permit;
	list.head = &deny;
	list.tail = &permit;

	if (expanded) {
		deny.reg = bgp_regcomp("65003:65534");
		permit.reg = bgp_regcomp("65003:6553[45]");
		assert(deny.reg && permit.reg);
	} else {
		deny.u.ecom = ecommunity_str2com("rt 65003:65534", 0, 1);
		permit.u.ecom = ecommunity_str2com("rt 65003:65534 rt 65003:65535", 0, 1);
		assert(deny.u.ecom && permit.u.ecom);
	}

	matched = ecommunity_list_any_match(both, &list) &&
		  !ecommunity_list_any_match(only_denied, &list);

	if (expanded) {
		bgp_regex_free(deny.reg);
		bgp_regex_free(permit.reg);
	} else {
		ecommunity_free(&deny.u.ecom);
		ecommunity_free(&permit.u.ecom);
	}
	ecommunity_free(&both);
	ecommunity_free(&only_denied);

	return matched;
}

/*
 * A deny entry for one community must not stop *any* matching from checking
 * the remaining communities on the route against the rest of the list.
 */
static void test_any_match_deny_then_permit(void)
{
	bool comm_std, comm_exp, large_std, large_exp, ext_std, ext_exp;

	printf("any-match-deny-then-permit\n");

	comm_std = community_any_match_deny_then_permit(false);
	comm_exp = community_any_match_deny_then_permit(true);
	large_std = lcommunity_any_match_deny_then_permit(false);
	large_exp = lcommunity_any_match_deny_then_permit(true);
	ext_std = ecommunity_any_match_deny_then_permit(false);
	ext_exp = ecommunity_any_match_deny_then_permit(true);

	if (comm_std && comm_exp && large_std && large_exp && ext_std && ext_exp)
		printf("OK\n");
	else {
		printf("failed: community=%d/%d large=%d/%d ext=%d/%d\n", comm_std, comm_exp,
		       large_std, large_exp, ext_std, ext_exp);
		failed++;
	}
}

int main(void)
{
	test_large_community_not_truncated();
	test_expanded_community_full_width();
	test_any_match_deny_then_permit();

	printf("failures: %d\n", failed);
	return failed;
}
