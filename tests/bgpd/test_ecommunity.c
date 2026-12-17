// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2007 Sun Microsystems, Inc.
 */
#include <zebra.h>

#include "vty.h"
#include "stream.h"
#include "privs.h"
#include "memory.h"
#include "queue.h"
#include "filter.h"
#include "qobj.h"
#include "routemap.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_clist.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master = NULL;

static int failed = 0;

/* specification for a test - what the results should be */
struct test_spec {
	const char *shouldbe; /* the string the path should parse to */
};


/* test segments to parse and validate, and use for other tests */
static struct test_segment {
	const char *name;
	const char *desc;
	const uint8_t data[1024];
	int len;
	struct test_spec sp;
} test_segments[] = {{/* 0 */
		      "ipaddr",
		      "rt 1.2.3.4:257",
		      {ECOMMUNITY_ENCODE_IP, ECOMMUNITY_ROUTE_TARGET, 0x1, 0x2,
		       0x3, 0x4, 0x1, 0x1},
		      8,
		      {"rt 1.2.3.4:257"}},
		     {/* 1 */
		      "ipaddr-so",
		      "soo 1.2.3.4:257",
		      {ECOMMUNITY_ENCODE_IP, ECOMMUNITY_SITE_ORIGIN, 0x1, 0x2,
		       0x3, 0x4, 0x1, 0x1},
		      8,
		      {"soo 1.2.3.4:257"}},
		     {/* 2 */
		      "asn",
		      "rt 23456:987654321",
		      {ECOMMUNITY_ENCODE_AS, ECOMMUNITY_SITE_ORIGIN, 0x5b, 0xa0,
		       0x3a, 0xde, 0x68, 0xb1},
		      8,
		      {"soo 23456:987654321"}},
		     {/* 3 */
		      "asn4",
		      "rt 168450976:4321",
		      {ECOMMUNITY_ENCODE_AS4, ECOMMUNITY_SITE_ORIGIN, 0xa, 0xa,
		       0x5b, 0xa0, 0x10, 0xe1},
		      8,
		      {"soo 168450976:4321"}},
		     {NULL, NULL, {0}, 0, {NULL}}};


/* validate the given aspath */
static int validate(struct ecommunity *ecom, const struct test_spec *sp)
{
	int fails = 0;
	struct ecommunity *etmp;
	char *str1, *str2;

	printf("got:\n  %s\n", ecommunity_str(ecom));
	str1 = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_COMMUNITY_LIST, 0);
	etmp = ecommunity_str2com(str1, 0, 1);
	if (etmp)
		str2 = ecommunity_ecom2str(etmp,
					   ECOMMUNITY_FORMAT_COMMUNITY_LIST, 0);
	else
		str2 = NULL;

	if (strcmp(sp->shouldbe, str1)) {
		failed++;
		fails++;
		printf("shouldbe: %s\n%s\n", str1, sp->shouldbe);
	}
	if (!etmp || strcmp(str1, str2)) {
		failed++;
		fails++;
		printf("dogfood: in %s\n"
		       "    in->out %s\n",
		       str1, (etmp && str2) ? str2 : "NULL");
	}
	ecommunity_free(&etmp);
	XFREE(MTYPE_ECOMMUNITY_STR, str1);
	XFREE(MTYPE_ECOMMUNITY_STR, str2);

	return fails;
}

/* basic parsing test */
static void parse_test(struct test_segment *t)
{
	struct ecommunity *ecom;

	printf("%s: %s\n", t->name, t->desc);

	ecom = ecommunity_parse((uint8_t *)t->data, t->len, 0);

	printf("ecom: %s\nvalidating...:\n", ecommunity_str(ecom));

	if (!validate(ecom, &t->sp))
		printf("OK\n");
	else
		printf("failed\n");

	printf("\n");
	ecommunity_unintern(&ecom);
}

/*
 * Link-bandwidth display: a rate that is not a whole number of Gbps / Mbps
 * must keep its fraction. The IPv4 values are raw (not IEEE floating point)
 * bytes per second; 187500000 is 1.5 Gbps and 312500 is 2.5 Mbps.
 */
static struct lb_segment {
	const char *name;
	const char *desc;
	bool ipv6;
	const uint8_t data[IPV6_ECOMMUNITY_SIZE];
	int len;
	const char *shouldbe;
} lb_segments[] = {
	{ "lb-gbps",
	  "LB 65000, 1.5 Gbps",
	  false,
	  { ECOMMUNITY_ENCODE_AS, ECOMMUNITY_LINK_BANDWIDTH, 0xfd, 0xe8, 0x0b, 0x2d, 0x05, 0xe0 },
	  ECOMMUNITY_SIZE,
	  "LB:65000:187500000 (1.500 Gbps)" },
	{ "lb-mbps",
	  "LB 65000, 2.5 Mbps",
	  false,
	  { ECOMMUNITY_ENCODE_AS, ECOMMUNITY_LINK_BANDWIDTH, 0xfd, 0xe8, 0x00, 0x04, 0xc4, 0xb4 },
	  ECOMMUNITY_SIZE,
	  "LB:65000:312500 (2.500 Mbps)" },
	{ "lb-ipv6-gbps",
	  "extended LB 65000, 1.5 Gbps",
	  true,
	  { ECOMMUNITY_ENCODE_AS4, ECOMMUNITY_EXTENDED_LINK_BANDWIDTH, 0x00, 0x00, /* reserved */
	    0x00, 0x00, 0x00, 0x00, 0x0b, 0x2d, 0x05, 0xe0,			   /* bandwidth */
	    0x00, 0x00, 0xfd, 0xe8 },						   /* AS */
	  IPV6_ECOMMUNITY_SIZE,
	  "LB:65000:187500000 (1.500 Gbps)" },
	{ NULL, NULL, false, { 0 }, 0, NULL }
};

static void lb_display_test(struct lb_segment *t)
{
	struct ecommunity *ecom;
	char *str = NULL;

	printf("%s: %s\n", t->name, t->desc);

	if (t->ipv6)
		ecom = ecommunity_parse_ipv6((uint8_t *)t->data, t->len);
	else
		ecom = ecommunity_parse((uint8_t *)t->data, t->len, true);
	if (ecom)
		str = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_DISPLAY, 0);

	printf("got: %s\n", str ? str : "NULL");
	if (!str || strcmp(str, t->shouldbe)) {
		failed++;
		printf("shouldbe: %s\nfailed\n\n", t->shouldbe);
	} else {
		printf("OK\n\n");
	}

	XFREE(MTYPE_ECOMMUNITY_STR, str);
	if (ecom)
		ecommunity_unintern(&ecom);
}


/* Color extended-community formatting.
 *
 * COMMUNITY_LIST and ROUTE_MAP render config that has to parse again, so both
 * must emit "color CC:VALUE"; DISPLAY stays human-readable as "Color:CC:VALUE".
 * The CO field is two binary digits, hence 11 == 3.
 */
static struct color_segment {
	const char *name;
	const char *str;     /* input, extcommunity-list syntax */
	const char *reparse; /* expected COMMUNITY_LIST and ROUTE_MAP output */
	const char *display; /* expected DISPLAY output */
} color_segments[] = {
	{"color-format", "color 00:100", "color 00:100", "Color:00:100"},
	{"color-format-co", "color 11:55555", "color 11:55555",
	 "Color:11:55555"},
	{"color-format-max", "color 11:4294967295", "color 11:4294967295",
	 "Color:11:4294967295"},
	{NULL, NULL, NULL, NULL}};

static int check_format(const char *what, struct ecommunity *ecom, int format,
			const char *shouldbe)
{
	char *str = ecommunity_ecom2str(ecom, format, 0);
	int fails = 0;

	printf("  %-14s %s\n", what, str ? str : "NULL");
	if (!str || strcmp(str, shouldbe)) {
		printf("shouldbe: %s\n", shouldbe);
		fails++;
	}
	XFREE(MTYPE_ECOMMUNITY_STR, str);

	return fails;
}

static void color_test(struct color_segment *t)
{
	struct ecommunity *ecom, *etmp;
	char *str1, *str2;
	int fails = 0;

	printf("%s: %s\n", t->name, t->str);

	ecom = ecommunity_str2com(t->str, 0, 1);
	if (!ecom) {
		printf("shouldbe: %s\nparse returned NULL\n", t->reparse);
		failed++;
		printf("failed\n\n");
		return;
	}

	fails += check_format("COMMUNITY_LIST", ecom,
			      ECOMMUNITY_FORMAT_COMMUNITY_LIST, t->reparse);
	fails += check_format("ROUTE_MAP", ecom, ECOMMUNITY_FORMAT_ROUTE_MAP,
			      t->reparse);
	fails += check_format("DISPLAY", ecom, ECOMMUNITY_FORMAT_DISPLAY,
			      t->display);

	/* the re-parseable form must survive a round trip */
	str1 = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_COMMUNITY_LIST, 0);
	etmp = str1 ? ecommunity_str2com(str1, 0, 1) : NULL;
	if (etmp)
		str2 = ecommunity_ecom2str(etmp,
					   ECOMMUNITY_FORMAT_COMMUNITY_LIST, 0);
	else
		str2 = NULL;

	if (!str2 || strcmp(str1, str2)) {
		printf("dogfood: in %s\n"
		       "    in->out %s\n",
		       str1 ? str1 : "NULL", str2 ? str2 : "NULL");
		fails++;
	}

	ecommunity_free(&etmp);
	ecommunity_free(&ecom);
	XFREE(MTYPE_ECOMMUNITY_STR, str1);
	XFREE(MTYPE_ECOMMUNITY_STR, str2);

	failed += fails;
	printf(fails ? "failed\n\n" : "OK\n\n");
}

/* String parsing (extcommunity-list syntax). A NULL shouldbe means the input
 * must be rejected rather than silently turned into something else.
 */
static struct str_segment {
	const char *str;
	const char *shouldbe;
} str_segments[] = { { "rt 65001:100", "rt 65001:100" },
		     { "rt 192.168.1.1:100", "rt 192.168.1.1:100" },
		     { "soo 192.168.1.1:100", "soo 192.168.1.1:100" },
		     { "nt 192.168.1.1:0", "nt 192.168.1.1:0" },
		     { "nt 192.168.1.1:0 nt 10.0.0.1:0", "nt 10.0.0.1:0 nt 192.168.1.1:0" },
		     /* Node Target is only A.B.C.D:0 */
		     { "nt 65001:100", NULL },
		     { "nt 65001:192.168.1.1", NULL },
		     { "nt 1.2:3", NULL },
		     { "nt 4200000000:1", NULL },
		     { "nt 192.168.1.1:5", NULL },
		     /* ':' separator is mandatory (except for color) */
		     { "nt 192.168.1.1", NULL },
		     { "rt 192.168.1.1", NULL },
		     { "rt 100", NULL },
		     { "rt 100:", NULL },
		     { NULL, NULL } };

static void str_test(struct str_segment *t)
{
	struct ecommunity *ecom;
	char *str = NULL;

	printf("str: %s\n", t->str);

	ecom = ecommunity_str2com(t->str, 0, 1);
	if (ecom)
		str = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_COMMUNITY_LIST, 0);

	printf("got: %s\n", str ? str : "NULL");
	if ((!str && t->shouldbe) || (str && !t->shouldbe) || (str && strcmp(str, t->shouldbe))) {
		failed++;
		printf("shouldbe: %s\nfailed\n\n", t->shouldbe ? t->shouldbe : "NULL");
	} else {
		printf("OK\n\n");
	}

	XFREE(MTYPE_ECOMMUNITY_STR, str);
	ecommunity_free(&ecom);
}

/*
 * Flowspec redirect-to-VRF display: the route target must be shown in full,
 * for every encoding, in every output format and up to its longest value.
 */
#define TRANS_EXP ECOMMUNITY_ENCODE_TRANS_EXP
#define PART_2	  ECOMMUNITY_EXTENDED_COMMUNITY_PART_2
#define PART_3	  ECOMMUNITY_EXTENDED_COMMUNITY_PART_3
#define REDIRECT  ECOMMUNITY_REDIRECT_VRF
#define REDIRECT6 ECOMMUNITY_FLOWSPEC_REDIRECT_IPV6

static struct redirect_vrf_case {
	const char *description;
	enum { POSITIVE, NEGATIVE, BOUNDARY, CORNER } kind;
	const char *ip6; /* 20-octet IPv6 community: route target address */
	uint16_t ip6_value;
	enum { DISPLAY, COMMUNITY_LIST, ROUTE_MAP } format;
	uint8_t data[IPV6_ECOMMUNITY_SIZE];
	int len;
	const char *expected; /* NULL: not parsed */
} redirect_vrf_cases[] = {
	/* one of each encoding */
	{ .description = "redirect VRF 2-octet AS route target",
	  .kind = POSITIVE,
	  .data = { TRANS_EXP, REDIRECT, 0xfd, 0xe8, 0, 0, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:65000:100" },
	{ .description = "redirect VRF IPv4 route target",
	  .kind = POSITIVE,
	  .data = { PART_2, REDIRECT, 10, 0, 0, 1, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:10.0.0.1:100" },
	{ .description = "redirect VRF 4-octet AS route target",
	  .kind = POSITIVE,
	  .data = { PART_3, REDIRECT, 0xfa, 0x56, 0xea, 0x00, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:4200000000:100" },
	{ .description = "redirect VRF IPv6 route target",
	  .kind = POSITIVE,
	  .data = { TRANS_EXP, REDIRECT6 },
	  .ip6 = "2001:db8::1",
	  .ip6_value = 100,
	  .len = IPV6_ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:2001:db8::1:100" },
	{ .description = "redirect VRF after a route target",
	  .kind = POSITIVE,
	  .data = { 0x00, ECOMMUNITY_ROUTE_TARGET, 0xfd, 0xe8, 0, 0, 0, 1, PART_3, REDIRECT, 0xfa,
		    0x56, 0xea, 0x00, 0, 100 },
	  .len = 2 * ECOMMUNITY_SIZE,
	  .expected = "RT:65000:1 FS:redirect VRF RT:4200000000:100" },
	{ .description = "redirect VRF in community-list format",
	  .kind = POSITIVE,
	  .format = COMMUNITY_LIST,
	  .data = { PART_3, REDIRECT, 0xfa, 0x56, 0xea, 0x00, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:4200000000:100" },
	{ .description = "redirect VRF in route-map format",
	  .kind = POSITIVE,
	  .format = ROUTE_MAP,
	  .data = { PART_3, REDIRECT, 0xfa, 0x56, 0xea, 0x00, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:4200000000:100" },

	/* not a whole community, or not a redirect VRF */
	{ .description = "redirect VRF of 7 octets is not parsed",
	  .kind = NEGATIVE,
	  .data = { TRANS_EXP, REDIRECT, 0xfd, 0xe8, 0, 0, 0 },
	  .len = ECOMMUNITY_SIZE - 1,
	  .expected = NULL },
	{ .description = "redirect VRF of 9 octets is not parsed",
	  .kind = NEGATIVE,
	  .data = { TRANS_EXP, REDIRECT, 0xfd, 0xe8, 0, 0, 0, 100, 0 },
	  .len = ECOMMUNITY_SIZE + 1,
	  .expected = NULL },
	{ .description = "IPv6 redirect VRF of 19 octets is not parsed",
	  .kind = NEGATIVE,
	  .data = { TRANS_EXP, REDIRECT6 },
	  .ip6 = "::",
	  .len = IPV6_ECOMMUNITY_SIZE - 1,
	  .expected = NULL },
	{ .description = "sub-type 0x08 with type 0x83 is unknown",
	  .kind = NEGATIVE,
	  .data = { 0x83, REDIRECT, 0xfd, 0xe8, 0, 0, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "UNK:131, 8" },
	{ .description = "sub-type 0x09 with type 0x81 is unknown",
	  .kind = NEGATIVE,
	  .data = { PART_2, 0x09, 10, 0, 0, 1, 0, 100 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "UNK:129, 9" },

	/* either side of the old 16-byte buffer, and the shortest values */
	{ .description = "redirect VRF route target of 15 characters",
	  .kind = BOUNDARY,
	  .data = { TRANS_EXP, REDIRECT, 0xfd, 0xe8, 0x00, 0x0f, 0x42, 0x3f },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:65000:999999" },
	{ .description = "redirect VRF route target of 16 characters",
	  .kind = BOUNDARY,
	  .data = { TRANS_EXP, REDIRECT, 0xfd, 0xe8, 0x00, 0x0f, 0x42, 0x40 },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:65000:1000000" },
	{ .description = "redirect VRF shortest 2-octet AS route target",
	  .kind = BOUNDARY,
	  .data = { TRANS_EXP, REDIRECT },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:0:0" },
	{ .description = "redirect VRF shortest IPv4 route target",
	  .kind = BOUNDARY,
	  .data = { PART_2, REDIRECT },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:0.0.0.0:0" },
	{ .description = "redirect VRF shortest 4-octet AS route target",
	  .kind = BOUNDARY,
	  .data = { PART_3, REDIRECT },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:0:0" },
	{ .description = "redirect VRF shortest IPv6 route target",
	  .kind = BOUNDARY,
	  .data = { TRANS_EXP, REDIRECT6 },
	  .ip6 = "::",
	  .len = IPV6_ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT::::0" },

	/* the longest values, alone and together */
	{ .description = "redirect VRF longest 2-octet AS route target",
	  .kind = CORNER,
	  .data = { TRANS_EXP, REDIRECT, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:65535:4294967295" },
	{ .description = "redirect VRF longest IPv4 route target",
	  .kind = CORNER,
	  .data = { PART_2, REDIRECT, 255, 255, 255, 255, 0xff, 0xff },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:255.255.255.255:65535" },
	{ .description = "redirect VRF longest 4-octet AS route target",
	  .kind = CORNER,
	  .data = { PART_3, REDIRECT, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
	  .len = ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:4294967295:65535" },
	/* the longest redirect VRF text (64 characters) */
	{ .description = "redirect VRF longest IPv6 route target",
	  .kind = CORNER,
	  .data = { TRANS_EXP, REDIRECT6 },
	  .ip6 = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	  .ip6_value = 65535,
	  .len = IPV6_ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff:65535" },
	{ .description = "redirect VRF IPv4-mapped IPv6 route target",
	  .kind = CORNER,
	  .data = { TRANS_EXP, REDIRECT6 },
	  .ip6 = "::ffff:10.0.0.1",
	  .ip6_value = 100,
	  .len = IPV6_ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:::ffff:10.0.0.1:100" },
	{ .description = "two longest redirect VRF route targets together",
	  .kind = CORNER,
	  .data = { TRANS_EXP, REDIRECT, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, PART_3, REDIRECT,
		    0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
	  .len = 2 * ECOMMUNITY_SIZE,
	  .expected = "FS:redirect VRF RT:65535:4294967295 FS:redirect VRF RT:4294967295:65535" },
	{ .description = NULL }
};

#undef TRANS_EXP
#undef PART_2
#undef PART_3
#undef REDIRECT
#undef REDIRECT6

static void redirect_vrf_test(const struct redirect_vrf_case *t)
{
	static const char *const kinds[] = { "positive", "negative", "boundary", "corner" };
	static const int formats[] = { ECOMMUNITY_FORMAT_DISPLAY, ECOMMUNITY_FORMAT_COMMUNITY_LIST,
				       ECOMMUNITY_FORMAT_ROUTE_MAP };
	uint8_t data[sizeof(t->data)];
	struct ecommunity *ecom;
	char *str = NULL;

	memcpy(data, t->data, sizeof(data));
	if (t->ip6) {
		if (inet_pton(AF_INET6, t->ip6, data + 2) != 1) {
			failed++;
			printf("[%-8s] %s ... failed (table: bad address \"%s\")\n",
			       kinds[t->kind], t->description, t->ip6);
			return;
		}
		data[18] = t->ip6_value >> 8;
		data[19] = t->ip6_value & 0xff;
		ecom = ecommunity_parse_ipv6(data, t->len);
	} else {
		ecom = ecommunity_parse(data, t->len, true);
	}
	if (ecom)
		str = ecommunity_ecom2str(ecom, formats[t->format], 0);

	printf("    got \"%s\"\n", str ? str : "NULL");
	if ((!str && !t->expected) || (str && t->expected && !strcmp(str, t->expected))) {
		printf("[%-8s] %s ... OK\n", kinds[t->kind], t->description);
	} else {
		failed++;
		printf("    expected \"%s\"\n", t->expected ? t->expected : "NULL");
		printf("[%-8s] %s ... failed\n", kinds[t->kind], t->description);
	}

	XFREE(MTYPE_ECOMMUNITY_STR, str);
	if (ecom)
		ecommunity_unintern(&ecom);
}

static void rmap_set_ecommunity_sort_test(void)
{
	struct route_map *rmap_sort, *rmap_dedup;
	struct route_map_index *idx;
	struct bgp_path_info path = {};
	struct attr attr = {};
	struct prefix p;
	struct ecommunity *init_ecom, *expected, *res_ecom;
	route_map_result_t ret;
	bool ok;

	qobj_init();
	cmd_init(0);
	master = event_master_create("test ecommunity");
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, NULL);
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_clist = community_list_init();
	bgp_route_map_init();

	extcommunity_list_set(bgp_clist, "BOTH", "rt 65001:555 rt 65003:100", NULL,
			      COMMUNITY_PERMIT, EXTCOMMUNITY_LIST_STANDARD);

	rmap_sort = route_map_get("RM_SORT");
	idx = route_map_index_get(rmap_sort, RMAP_PERMIT, 10);
	route_map_add_set(idx, "extcommunity rt", "65001:555");
	idx->exitpolicy = RMAP_NEXT;

	idx = route_map_index_get(rmap_sort, RMAP_DENY, 20);
	route_map_add_match(idx, "extcommunity", "BOTH", RMAP_EVENT_ECLIST_ADDED);

	route_map_index_get(rmap_sort, RMAP_PERMIT, 30);

	str2prefix("198.51.100.0/24", &p);
	init_ecom = ecommunity_str2com("65003:100", ECOMMUNITY_ROUTE_TARGET, 0);
	expected = ecommunity_str2com("65001:555 65003:100", ECOMMUNITY_ROUTE_TARGET, 0);
	bgp_attr_set_ecommunity(&attr, init_ecom);
	path.attr = &attr;

	ret = route_map_apply(rmap_sort, &p, &path);
	res_ecom = bgp_attr_get_ecommunity(&attr);
	ok = (ret == RMAP_DENYMATCH) && res_ecom && ecommunity_cmp(res_ecom, expected);
	printf("rmap set extcommunity sorts merged values ... %s\n", ok ? "OK" : "failed!");
	if (!ok)
		failed++;

	if (res_ecom)
		ecommunity_free(&res_ecom);
	bgp_attr_set_ecommunity(&attr, NULL);
	bgp_attr_flush(&attr);
	ecommunity_free(&expected);

	rmap_dedup = route_map_get("RM_DEDUP");
	idx = route_map_index_get(rmap_dedup, RMAP_PERMIT, 10);
	route_map_add_set(idx, "extcommunity rt", "65003:100");

	init_ecom = ecommunity_str2com("65003:100", ECOMMUNITY_ROUTE_TARGET, 0);
	bgp_attr_set_ecommunity(&attr, init_ecom);
	ret = route_map_apply(rmap_dedup, &p, &path);
	res_ecom = bgp_attr_get_ecommunity(&attr);
	ok = (ret == RMAP_PERMITMATCH) && res_ecom && res_ecom->size == 1;
	printf("rmap set extcommunity deduplicates merged values ... %s\n", ok ? "OK" : "failed!");
	if (!ok)
		failed++;

	if (res_ecom)
		ecommunity_free(&res_ecom);
	bgp_attr_set_ecommunity(&attr, NULL);
	bgp_attr_flush(&attr);
}

int main(void)
{
	int i = 0;
	ecommunity_init();
	while (test_segments[i].name)
		parse_test(&test_segments[i++]);
	for (i = 0; lb_segments[i].name; i++)
		lb_display_test(&lb_segments[i]);

	i = 0;
	while (color_segments[i].name)
		color_test(&color_segments[i++]);

	for (i = 0; redirect_vrf_cases[i].description; i++)
		redirect_vrf_test(&redirect_vrf_cases[i]);

	for (i = 0; str_segments[i].str; i++)
		str_test(&str_segments[i]);

	rmap_set_ecommunity_sort_test();

	printf("failures: %d\n", failed);
	// printf ("aspath count: %ld\n", aspath_count());
	return failed;
	// return (failed + aspath_count());
}
