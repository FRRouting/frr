// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Nexthop module test.
 *
 * Copyright (C) 2021 by Volta Networks, Inc.
 */

#include <zebra.h>
#include <nexthop.h>
#include "json.h"

static bool verbose;

static void test_source_family(void)
{
	struct in6_addr gateway;
	struct nexthop *nh4, *nh6, *copy;
	json_object *json, *source;

	inet_pton(AF_INET6, "fe80::2", &gateway);
	nh4 = nexthop_from_ipv6(&gateway, 0);
	inet_pton(AF_INET, "192.168.1.1", &nh4->src.ipv4);
	SET_FLAG(nh4->flags, NEXTHOP_FLAG_IPV4_SRC);
	nh6 = nexthop_from_ipv6(&gateway, 0);
	inet_pton(AF_INET6, "c0a8:101::", &nh6->src.ipv6);

	/* Identical address bytes must not merge sources of different families. */
	assert(memcmp(&nh4->src, &nh6->src, sizeof(nh4->src)) == 0);
	assert(nexthop_cmp(nh4, nh6) != 0);
	assert(nexthop_cmp(nh6, nh4) != 0);
	assert(nexthop_hash(nh4) != nexthop_hash(nh6));

	copy = nexthop_dup(nh4, NULL);
	assert(nexthop_cmp(nh4, copy) == 0);
	assert(nexthop_hash(nh4) == nexthop_hash(copy));

	json = json_object_new_object();
	nexthop_json_helper(json, copy, false, AF_UNSPEC, false);
	assert(json_object_object_get_ex(json, "source", &source));
	assert(strcmp(json_object_get_string(source), "192.168.1.1") == 0);
	json_object_put(json);

	json = json_object_new_object();
	nexthop_json_helper(json, nh6, false, AF_UNSPEC, false);
	assert(json_object_object_get_ex(json, "source", &source));
	assert(strcmp(json_object_get_string(source), "c0a8:101::") == 0);
	json_object_put(json);

	nexthop_free(copy);
	nexthop_free(nh4);
	nexthop_free(nh6);
}

static void test_run_first(void)
{
	int ret, i;
	struct nexthop *nh1, *nh2;
	struct in_addr addr;
	struct in6_addr addr6;
	mpls_label_t labels[MPLS_MAX_LABELS];

	/* Test comparison apis */

	/* ifindex comparisons */
	nh1 = nexthop_from_ifindex(11, 0);
	nh2 = nexthop_from_ifindex(12, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret < 0);

	nexthop_free(nh1);
	nh1 = nexthop_from_ifindex(12, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh1);
	nexthop_free(nh2);

	/* ipv4, vrf */
	addr.s_addr = 0x04030201;
	nh1 = nexthop_from_ipv4(&addr, NULL, 0);
	nh2 = nexthop_from_ipv4(&addr, NULL, 111);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh2);

	addr.s_addr = 0x04030202;
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh2);

	addr.s_addr = 0x04030201;
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	/* Weight */
	nh2->weight = 20;

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh1);
	nexthop_free(nh2);

	/* ipv6 */
	memset(addr6.s6_addr, 0, sizeof(addr6.s6_addr));
	nh1 = nexthop_from_ipv6(&addr6, 0);
	nh2 = nexthop_from_ipv6(&addr6, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh2);

	nh2 = nexthop_from_ipv6(&addr6, 1);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh2);

	addr6.s6_addr[14] = 1;
	addr6.s6_addr[15] = 1;
	nh2 = nexthop_from_ipv6(&addr6, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh1);
	nexthop_free(nh2);

	/* Blackhole */
	nh1 = nexthop_from_blackhole(BLACKHOLE_REJECT, 0);
	nh2 = nexthop_from_blackhole(BLACKHOLE_REJECT, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh2);

	nh2 = nexthop_from_blackhole(BLACKHOLE_NULL, 0);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh1);
	nexthop_free(nh2);

	/* Labels */
	addr.s_addr = 0x04030201;
	nh1 = nexthop_from_ipv4(&addr, NULL, 0);
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);

	memset(labels, 0, sizeof(labels));
	labels[0] = 111;
	labels[1] = 222;

	nexthop_add_labels(nh1, ZEBRA_LSP_STATIC, 2, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_add_labels(nh2, ZEBRA_LSP_STATIC, 2, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh2);

	/* LSP type isn't included */
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);
	nexthop_add_labels(nh2, ZEBRA_LSP_LDP, 2, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh2);

	labels[2] = 333;
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);
	nexthop_add_labels(nh2, ZEBRA_LSP_LDP, 3, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	nexthop_free(nh1);
	nexthop_free(nh2);

	nh1 = nexthop_from_ipv4(&addr, NULL, 0);
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);

	for (i = 0; i < MPLS_MAX_LABELS; i++)
		labels[i] = 111 * (i + 1);

	nexthop_add_labels(nh1, ZEBRA_LSP_LDP, MPLS_MAX_LABELS, labels);
	nexthop_add_labels(nh2, ZEBRA_LSP_LDP, MPLS_MAX_LABELS, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret == 0);

	nexthop_free(nh2);

	/* Test very last label in stack */
	labels[15] = 999;
	nh2 = nexthop_from_ipv4(&addr, NULL, 0);
	nexthop_add_labels(nh2, ZEBRA_LSP_LDP, MPLS_MAX_LABELS, labels);

	ret = nexthop_cmp_basic(nh1, nh2);
	assert(ret != 0);

	/* End */
	nexthop_free(nh1);
	nexthop_free(nh2);
}

int main(int argc, char **argv)
{
	if (argc >= 2 && !strcmp("-v", argv[1]))
		verbose = true;
	test_run_first();
	test_source_family();
	printf("Simple test passed.\n");
}
