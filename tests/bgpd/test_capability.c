// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2007 Sun Microsystems, Inc.
 */

#include <zebra.h>

#include "qobj.h"
#include "vty.h"
#include "stream.h"
#include "privs.h"
#include "memory.h"
#include "queue.h"
#include "filter.h"
#include "frr_pthread.h"

#include "bgpd/bgpd.c"
#include "bgpd/bgp_open.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_packet.h"

#define VT100_RESET "\x1b[0m"
#define VT100_RED "\x1b[31m"
#define VT100_GREEN "\x1b[32m"
#define VT100_YELLOW "\x1b[33m"

#define CAPABILITY 0
#define DYNCAP     1
#define OPT_PARAM  2

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master = NULL;

static int failed = 0;
static int tty = 0;

/* test segments to parse and validate, and use for other tests */
static struct test_segment {
	const char *name;
	const char *desc;
	const uint8_t data[1024];
	int len;
#define SHOULD_PARSE	0
#define SHOULD_ERR	-1
	int parses;    /* whether it should parse or not */
	as_t peek_for; /* what peek_for_as4_capability should say */

	/* AFI/SAFI validation */
	int validate_afi;
	iana_afi_t afi;
	iana_safi_t safi;
#define VALID_AFI 1
#define INVALID_AFI 0
	int afi_valid;

	/* Paths-Limit validation */
	int validate_paths_limit;
	uint16_t paths_limit_ipv4;
	uint16_t paths_limit_ipv6;

	/* LLGR validation */
	bool validate_llgr;
	bool llgr_cap_rcv;
	struct {
		bool rcv;
		uint8_t flags;
		uint32_t stale_time;
	} llgr_ipv4, llgr_ipv6;
} test_segments[] = {
	/* 0 */
	{
		"caphdr",
		"capability header, and no more",
		{CAPABILITY_CODE_REFRESH, 0x0},
		2,
		SHOULD_PARSE,
	},
	/* 1 */
	{
		"nodata",
		"header, no data but length says there is",
		{0x1, 0xa},
		2,
		SHOULD_ERR,
	},
	/* 2 */
	{
		"padded",
		"valid, with padding",
		{CAPABILITY_CODE_REFRESH, 0x2, 0x0, 0x0},
		4,
		SHOULD_PARSE,
	},
	/* 3 */
	{
		"minsize",
		"violates minsize requirement",
		{CAPABILITY_CODE_ORF, 0x2, 0x0, 0x0},
		4,
		SHOULD_ERR,
	},
	{NULL, NULL, {0}, 0, 0},
};

static struct test_segment mp_segments[] = {
	{
		"MP4",
		"MP IP/Uni",
		{0x1, 0x4, 0x0, 0x1, 0x0, 0x1},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV4,
		IANA_SAFI_UNICAST,
		VALID_AFI,
	},
	{
		"MPv6",
		"MP IPv6/Uni",
		{0x1, 0x4, 0x0, 0x2, 0x0, 0x1},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV6,
		IANA_SAFI_UNICAST,
		VALID_AFI,
	},
	/* 5 */
	{
		"MP2",
		"MP IP/Multicast",
		{CAPABILITY_CODE_MP, 0x4, 0x0, 0x1, 0x0, 0x2},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV4,
		IANA_SAFI_MULTICAST,
		VALID_AFI,
	},
	/* 6 */
	{
		"MP3",
		"MP IP6/MPLS-labeled VPN",
		{CAPABILITY_CODE_MP, 0x4, 0x0, 0x2, 0x0, 0x80},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV6,
		IANA_SAFI_MPLS_VPN,
		VALID_AFI,
	},
	/* 7 */
	{
		"MP5",
		"MP IP6/MPLS-VPN",
		{CAPABILITY_CODE_MP, 0x4, 0x0, 0x2, 0x0, 0x4},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV6,
		IANA_SAFI_MPLS_VPN,
		VALID_AFI,
	},
	/* 8 */
	{
		"MP6",
		"MP IP4/MPLS-labeled VPN",
		{CAPABILITY_CODE_MP, 0x4, 0x0, 0x1, 0x0, 0x80},
		6,
		SHOULD_PARSE,
		0,
		1,
		IANA_AFI_IPV4,
		IANA_SAFI_MPLS_VPN,
		VALID_AFI,
	},
	/* 10 */
	{
		"MP8",
		"MP unknown AFI/SAFI",
		{CAPABILITY_CODE_MP, 0x4, 0x0, 0xa, 0x0, 0x81},
		6,
		SHOULD_PARSE,
		0,
		1,
		0xa,
		0x81,
		INVALID_AFI, /* parses, but unknown */
	},
	/* 11 */
	{
		"MP-short",
		"MP IP4/Unicast, length too short (< minimum)",
		{CAPABILITY_CODE_MP, 0x2, 0x0, 0x1, 0x0, 0x1},
		6,
		SHOULD_ERR,
	},
	/* 12 */
	{
		"MP-overflow",
		"MP IP4/Unicast, length too long",
		{CAPABILITY_CODE_MP, 0x6, 0x0, 0x1, 0x0, 0x1},
		6,
		SHOULD_ERR,
		0,
		1,
		IANA_AFI_IPV4,
		IANA_SAFI_UNICAST,
		VALID_AFI,
	},
	{NULL, NULL, {0}, 0, 0}};

static struct test_segment misc_segments[] =
	{
		/* 13 */
		{
			"ORF",
			"ORF, simple, single entry, single tuple",
			{/* hdr */ CAPABILITY_CODE_ORF, 0x7,
			 /* mpc */ 0x0, 0x1, 0x0, 0x1,
			 /* num */ 0x1,
			 /* tuples */ 0x40, 0x3},
			9,
			SHOULD_PARSE,
		},
		/* 14 */
		{
			"ORF-many",
			"ORF, multi entry/tuple",
			{
				/* hdr */ CAPABILITY_CODE_ORF,
				0x21,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				ORF_MODE_BOTH,
				0x80,
				ORF_MODE_RECEIVE,
				0x80,
				ORF_MODE_SEND,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				ORF_MODE_BOTH,
				0x80,
				ORF_MODE_RECEIVE,
				0x80,
				ORF_MODE_SEND,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x2,
				/* num */ 0x3,
				/* tuples */ 0x40,
				ORF_MODE_RECEIVE,
				0x80,
				ORF_MODE_SEND,
				0x80,
				ORF_MODE_BOTH,
			},
			35,
			SHOULD_PARSE,
		},
		/* 15 */
		{
			"ORFlo",
			"ORF, multi entry/tuple, hdr length too short",
			{
				/* hdr */ CAPABILITY_CODE_ORF,
				0x15,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x2,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
			},
			35,
			SHOULD_ERR, /* It should error on invalid
				       Route-Refresh.. */
		},
		/* 16 */
		{"ORFlu",
		 "ORF, multi entry/tuple, length too long",
		 {
			 /* hdr */ 0x3,
			 0x22,
			 /* mpc */ 0x0,
			 0x1,
			 0x0,
			 0x1,
			 /* num */ 0x3,
			 /* tuples */ 0x40,
			 0x3,
			 0x80,
			 0x1,
			 0x80,
			 0x2,
			 /* mpc */ 0x0,
			 0x2,
			 0x0,
			 0x1,
			 /* num */ 0x3,
			 /* tuples */ 0x40,
			 0x3,
			 0x80,
			 0x1,
			 0x80,
			 0x2,
			 /* mpc */ 0x0,
			 0x2,
			 0x0,
			 0x2,
			 /* num */ 0x3,
			 /* tuples */ 0x40,
			 0x3,
			 0x80,
			 0x1,
			 0x80,
			 0x2,
		 },
		 35,
		 SHOULD_ERR},
		/* 17 */
		{
			"ORFnu",
			"ORF, multi entry/tuple, entry number too long",
			{
				/* hdr */ 0x3,
				0x21,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x1,
				/* num */ 0x4,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x2,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
			},
			35,
			SHOULD_PARSE, /* parses, but last few tuples should be
					 gibberish */
		},
		/* 18 */
		{
			"ORFno",
			"ORF, multi entry/tuple, entry number too short",
			{
				/* hdr */ 0x3,
				0x21,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x1,
				/* num */ 0x1,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x2,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
			},
			35,
			SHOULD_PARSE, /* Parses, but should get gibberish
					 afi/safis */
		},
		/* 17 */
		{
			"ORFpad",
			"ORF, multi entry/tuple, padded to align",
			{
				/* hdr */ 0x3,
				0x22,
				/* mpc */ 0x0,
				0x1,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x1,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				/* mpc */ 0x0,
				0x2,
				0x0,
				0x2,
				/* num */ 0x3,
				/* tuples */ 0x40,
				0x3,
				0x80,
				0x1,
				0x80,
				0x2,
				0x00,
			},
			36,
			SHOULD_PARSE,
		},
		/* 19 */
		{
			"AS4",
			"AS4 capability",
			{0x41, 0x4, 0xab, 0xcd, 0xef,
			 0x12}, /* AS: 2882400018 */
			6,
			SHOULD_PARSE,
			2882400018,
		},
		{
			"AS4",
			"AS4 capability: short",
			{0x41, 0x4, 0xab, 0xcd, 0xef}, /* AS: 2882400018 */
			5,
			SHOULD_ERR,
		},
		{
			"AS4",
			"AS4 capability: long",
			{0x41, 0x4, 0xab, 0xcd, 0xef, 0x12, 0x12},
			7,
			SHOULD_ERR,
			2882400018,
		},
		{
			"GR",
			"GR capability",
			{
				/* hdr */ CAPABILITY_CODE_RESTART, 0xe,
				/* R-bit, time */ 0xf1, 0x12,
				/* afi */ 0x0, 0x1,
				/* safi */ 0x1,
				/* flags */ 0xf,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x1,
				/* flags */ 0x0,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x2,
				/* flags */ 0x1,
			},
			16,
			SHOULD_PARSE,
		},
		{
			"GR-short",
			"GR capability, but header length too short",
			{
				/* hdr */ 0x40, 0xa,
				/* R-bit, time */ 0xf1, 0x12,
				/* afi */ 0x0, 0x1,
				/* safi */ 0x1,
				/* flags */ 0xf,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x1,
				/* flags */ 0x0,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x2,
				/* flags */ 0x1,
			},
			15 /* array is 16 though */,
			SHOULD_ERR,
		},
		{
			"GR-long",
			"GR capability, but header length too long",
			{
				/* hdr */ 0x40, 0xf,
				/* R-bit, time */ 0xf1, 0x12,
				/* afi */ 0x0, 0x1,
				/* safi */ 0x1,
				/* flags */ 0xf,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x1,
				/* flags */ 0x0,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x2,
				/* flags */ 0x01,
			},
			16,
			SHOULD_ERR,
		},
		{
			"GR-trunc",
			"GR capability, but truncated",
			{
				/* hdr */ 0x40, 0xf,
				/* R-bit, time */ 0xf1, 0x12,
				/* afi */ 0x0, 0x1,
				/* safi */ 0x1,
				/* flags */ 0xf,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x1,
				/* flags */ 0x0,
				/* afi */ 0x0, 0x2,
				/* safi */ 0x2,
				/* flags */ 0x1,
			},
			15,
			SHOULD_ERR,
		},
		{
			"GR-empty",
			"GR capability, but empty.",
			{
				/* hdr */ 0x40, 0x0,
			},
			2,
			SHOULD_ERR,
		},
		{
			"MP-empty",
			"MP capability, but empty.",
			{
				/* hdr */ 0x1, 0x0,
			},
			2,
			SHOULD_ERR,
		},
		{
			"ORF-empty",
			"ORF capability, but empty.",
			{
				/* hdr */ 0x3, 0x0,
			},
			2,
			SHOULD_ERR,
		},
		{
			"AS4-empty",
			"AS4 capability, but empty.",
			{
				/* hdr */ 0x41, 0x0,
			},
			2,
			SHOULD_ERR,
		},
		{
			"dyn-empty",
			"Dynamic capability, but empty.",
			{
				/* hdr */ 0x42, 0x0,
			},
			2,
			SHOULD_PARSE,
		},
		{
			"dyn-old",
			"Dynamic capability (deprecated version)",
			{CAPABILITY_CODE_DYNAMIC, 0x0},
			2,
			SHOULD_PARSE,
		},
		{
			"Role",
			"Role capability",
			{
				/* hdr */ 0x9, 0x1,
				0x1,
			},
			3,
			SHOULD_PARSE,
		},
		{
			"Role-long",
			"Role capability, but too long",
			{
				/* hdr */ 0x9, 0x4,
				0x0, 0x0, 0x0, 0x1,
			},
			6,
			SHOULD_ERR,
		},
		{
			"Role-empty",
			"Role capability, but empty.",
			{
				/* hdr */ 0x9, 0x0,
			},
			2,
			SHOULD_ERR,
		},
		{NULL, NULL, {0}, 0, 0}};

/* DYNAMIC message */
struct test_segment dynamic_cap_msgs[] = {
	{
		"DynCap",
		"Dynamic Capability Message, IP/Multicast",
		{0x0, 0x1, 0x4, 0x0, 0x1, 0x0, 0x2},
		7,
		SHOULD_PARSE, /* horrible alignment, just as with ORF */
	},
	{
		"DynCapLong",
		"Dynamic Capability Message, IP/Multicast, truncated",
		{0x0, 0x1, 0x4, 0x0, 0x1, 0x0, 0x2},
		5,
		SHOULD_ERR,
	},
	{
		"DynCapPadded",
		"Dynamic Capability Message, IP/Multicast, padded",
		{0x0, 0x1, 0x4, 0x0, 0x1, 0x0, 0x2, 0x0},
		8,
		SHOULD_ERR, /* No way to tell padding from data.. */
	},
	{
		"DynCapMPCpadded",
		"Dynamic Capability Message, IP/Multicast, cap data padded",
		{0x0, 0x1, 0x5, 0x0, 0x1, 0x0, 0x2, 0x0},
		8,
		SHOULD_PARSE, /* You can though add padding to the capability
				 data */
	},
	{
		"DynCapMPCoverflow",
		"Dynamic Capability Message, IP/Multicast, cap data != length",
		{0x0, 0x1, 0x3, 0x0, 0x1, 0x0, 0x2, 0x0},
		8,
		SHOULD_ERR,
	},
	{NULL, NULL, {0}, 0, 0}};

/* Paths-Limit capability with more than one tuple for the same AFI/SAFI */
static struct test_segment paths_limit_dup_msgs[] = {
	{
		.name = "PathsLimit-dup",
		.desc = "Paths-Limit capability, same AFI/SAFI twice",
		.data = {
			0x02, 0x0a, CAPABILITY_CODE_ADDPATH, 0x08,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
			0x00, 0x02, 0x01, 0x03, /* IPv6/Uni, send/receive */
			0x02, 0x11, CAPABILITY_CODE_PATHS_LIMIT, 0x0f,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x00, 0x01, 0x01, 0x00, 0x09, /* IPv4/Uni, 9 */
			0x00, 0x02, 0x01, 0x00, 0x07, /* IPv6/Uni, 7 */
		},
		.len = 31,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "PathsLimit-dup-caps",
		.desc = "Two Paths-Limit capabilities, same AFI/SAFI in both",
		.data = {
			0x02, 0x0a, CAPABILITY_CODE_ADDPATH, 0x08,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
			0x00, 0x02, 0x01, 0x03, /* IPv6/Uni, send/receive */
			0x02, 0x07, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x02, 0x0c, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x09, /* IPv4/Uni, 9 */
			0x00, 0x02, 0x01, 0x00, 0x07, /* IPv6/Uni, 7 */
		},
		.len = 35,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-dup",
		.desc = "Dynamic Capability Message, Paths-Limit, same AFI/SAFI twice",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x00, 0x01, 0x01, 0x00, 0x09, /* IPv4/Uni, 9 */
		},
		.len = 13,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-update",
		.desc = "Dynamic Capability Message, Paths-Limit, update AFI/SAFI from previous message",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x09, /* IPv4/Uni, 9 */
		},
		.len = 8,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "PathsLimit-zero",
		.desc = "Paths-Limit capability, zero limit, then same AFI/SAFI again",
		.data = {
			0x02, 0x06, CAPABILITY_CODE_ADDPATH, 0x04,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
			0x02, 0x0c, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x00, /* IPv4/Uni, 0 */
			0x00, 0x01, 0x01, 0x00, 0x0a, /* IPv4/Uni, 10 */
		},
		.len = 22,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-zero",
		.desc = "Dynamic Capability Message, Paths-Limit, zero limit, then same AFI/SAFI again",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x00, /* IPv4/Uni, 0 */
			0x00, 0x01, 0x01, 0x00, 0x0a, /* IPv4/Uni, 10 */
		},
		.len = 13,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-dup-caps",
		.desc = "Dynamic Capability Message, two Paths-Limit capabilities, same AFI/SAFI in both",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x01, /* IPv4/Uni, 1 */
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
		},
		.len = 16,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-unset-set",
		.desc = "Dynamic Capability Message, Paths-Limit SET, UNSET and SET again",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x01, /* IPv4/Uni, 1 */
			CAPABILITY_ACTION_UNSET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x01, /* IPv4/Uni, 1 */
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
		},
		.len = 24,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-zero-keep",
		.desc = "Dynamic Capability Message, Paths-Limit SET with zero limit keeps the old limit",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x00, /* IPv4/Uni, 0 */
		},
		.len = 8,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-remove-unset",
		.desc = "Dynamic Capability Message, Paths-Limit removed, UNSET",
		.data = {
			CAPABILITY_ACTION_UNSET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
		},
		.len = 8,
		.parses = SHOULD_PARSE,
	},
	{
		.name = "DynCapPathsLimit-remove-set",
		.desc = "Dynamic Capability Message, Paths-Limit removed, SET with zero limit",
		.data = {
			CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x00, /* IPv4/Uni, 0 */
		},
		.len = 8,
		.parses = SHOULD_PARSE,
	},
};

/*
 * SAFI in Dynamic Capability Messages is an IANA value. Wire SAFI 4 is
 * labeled-unicast (SAFI_ENCAP internally), 128 is MPLS VPN, and 70 is EVPN
 * (not internal values at all).
 */
static struct test_segment dyncap_safi_msg = {
	.name = "DynCap-SAFI",
	.desc = "Dynamic Capability Message, GR, LLGR and Paths-Limit with IANA SAFIs",
	.data = {
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_RESTART, 0x0a,
		0x00, 0x78, /* restart time 120 */
		0x00, 0x01, 0x04, 0x80, /* IPv4/LU, F-bit */
		0x00, 0x01, 0x80, 0x80, /* IPv4/VPN, F-bit */
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_LLGR, 0x0e,
		0x00, 0x01, 0x04, 0x80, 0x00, 0x00, 0x3c, /* IPv4/LU, 60 */
		0x00, 0x01, 0x80, 0x80, 0x00, 0x00, 0x3c, /* IPv4/VPN, 60 */
		CAPABILITY_ACTION_SET, CAPABILITY_CODE_PATHS_LIMIT, 0x0f,
		0x00, 0x01, 0x04, 0x00, 0x03, /* IPv4/LU, 3 */
		0x00, 0x01, 0x80, 0x00, 0x04, /* IPv4/VPN, 4 */
		0x00, 0x19, 0x46, 0x00, 0x06, /* L2VPN/EVPN, 6 */
	},
	.len = 48,
	.parses = SHOULD_PARSE,
};

static void dyncap_safi_test(struct peer *peer, struct test_segment *t)
{
	struct {
		afi_t afi;
		safi_t safi;
		bool gr;
		uint16_t limit;
	} checks[] = {
		{ AFI_IP, SAFI_LABELED_UNICAST, true, 3 },
		{ AFI_IP, SAFI_MPLS_VPN, true, 4 },
		{ AFI_L2VPN, SAFI_EVPN, false, 6 },
		{ AFI_IP, SAFI_ENCAP, false, 0 },
	};
	uint32_t gr_flags = PEER_CAP_RESTART_AF_RCV | PEER_CAP_LLGR_AF_RCV;
	int oldfailed = failed;
	afi_t afi;
	safi_t safi;
	int ret;

	SET_FLAG(peer->cap, PEER_CAP_ADDPATH_RCV);
	FOREACH_AFI_SAFI (afi, safi) {
		UNSET_FLAG(peer->af_cap[afi][safi], gr_flags | PEER_CAP_PATHS_LIMIT_AF_RCV);
		peer->addpath_paths_limit[afi][safi].receive = 0;
	}

	stream_reset(peer->connection->curr);
	stream_write(peer->connection->curr, t->data, t->len);

	printf("%s: %s\n", t->name, t->desc);

	ret = bgp_capability_receive(peer->connection, t->len);
	ret = (ret == BGP_Stop) ? SHOULD_ERR : SHOULD_PARSE;
	printf("parsed?: %s\n", ret ? "no" : "yes");
	if (ret != t->parses)
		failed++;

	for (size_t i = 0; i < array_size(checks); i++) {
		bool gr = (peer->af_cap[checks[i].afi][checks[i].safi] & gr_flags) == gr_flags;
		uint16_t limit = peer->addpath_paths_limit[checks[i].afi][checks[i].safi].receive;

		printf("%s/%s: GR/LLGR %s (expected %s), Paths-Limit %u (expected %u)\n",
		       afi2str(checks[i].afi), safi2str(checks[i].safi), gr ? "yes" : "no",
		       checks[i].gr ? "yes" : "no", limit, checks[i].limit);

		if (gr != checks[i].gr || limit != checks[i].limit)
			failed++;
	}

	if (tty)
		printf("%s", (failed > oldfailed) ? VT100_RED "failed!" VT100_RESET
						  : VT100_GREEN "OK" VT100_RESET);
	else
		printf("%s", (failed > oldfailed) ? "failed!" : "OK");

	if (failed)
		printf(" (%u)", failed);

	printf("\n\n");
}

static void paths_limit_dup_test(struct peer *peer, struct test_segment *t, int type, bool reset,
				 uint16_t expected_ipv4, uint16_t expected_ipv6)
{
	struct {
		afi_t afi;
		safi_t safi;
		uint16_t expected;
	} checks[] = {
		{ AFI_IP, SAFI_UNICAST, expected_ipv4 },
		{ AFI_IP6, SAFI_UNICAST, expected_ipv6 },
	};
	int oldfailed = failed;
	int capability = 0;
	afi_t afi;
	safi_t safi;
	int ret;

	/* Forget Add-Path and Paths-Limit capabilities from previous tests */
	if (reset) {
		UNSET_FLAG(peer->cap, PEER_CAP_ADDPATH_RCV | PEER_CAP_PATHS_LIMIT_RCV);
		FOREACH_AFI_SAFI (afi, safi) {
			UNSET_FLAG(peer->af_cap[afi][safi], PEER_CAP_ADDPATH_AF_RX_RCV |
								    PEER_CAP_ADDPATH_AF_TX_RCV |
								    PEER_CAP_PATHS_LIMIT_AF_RCV);
			peer->addpath_paths_limit[afi][safi].receive = 0;
		}
	}

	stream_reset(peer->connection->curr);
	stream_write(peer->connection->curr, t->data, t->len);

	printf("%s: %s\n", t->name, t->desc);

	if (type == OPT_PARAM) {
		ret = bgp_open_option_parse(peer->connection, t->len, &capability);
	} else {
		/* Add-Path capability is received in OPEN */
		SET_FLAG(peer->cap, PEER_CAP_ADDPATH_RCV);
		ret = bgp_capability_receive(peer->connection, t->len);
	}

	if (ret != -1)
		ret = (ret == BGP_Stop) ? -1 : 0;

	printf("parsed?: %s\n", ret ? "no" : "yes");
	if (ret != t->parses)
		failed++;

	for (size_t i = 0; i < array_size(checks); i++) {
		uint16_t limit = peer->addpath_paths_limit[checks[i].afi][checks[i].safi].receive;

		printf("Paths-Limit: %s/%s: limit %u (expected %u)\n", afi2str(checks[i].afi),
		       safi2str(checks[i].safi), limit, checks[i].expected);

		if (limit != checks[i].expected)
			failed++;
	}

	if (tty)
		printf("%s", (failed > oldfailed) ? VT100_RED "failed!" VT100_RESET
						  : VT100_GREEN "OK" VT100_RESET);
	else
		printf("%s", (failed > oldfailed) ? "failed!" : "OK");

	if (failed)
		printf(" (%u)", failed);

	printf("\n\n");
}

/* Entire Optional-Parameters block */
struct test_segment opt_params[] = {
	{
		"Cap-singlets",
		"One capability per Optional-Param",
		{
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x01, 0x00, 0x01, /* MP IPv4/Uni */
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x02, 0x00, 0x01, /* MP IPv6/Uni */
			0x02, 0x02, 0x80, 0x00, /* RR (old) */
			0x02, 0x02, 0x02, 0x00, /* RR */
		},
		24,
		SHOULD_PARSE,
	},
	{
		"Cap-series",
		"Series of capability, one Optional-Param",
		{
			0x02, 0x10, 0x01, 0x04, 0x00, 0x01, 0x00,
			0x01,				    /* MP IPv4/Uni */
			0x01, 0x04, 0x00, 0x02, 0x00, 0x01, /* MP IPv6/Uni */
			0x80, 0x00,			    /* RR (old) */
			0x02, 0x00,			    /* RR */
		},
		18,
		SHOULD_PARSE,
	},
	{
		"AS4more",
		"AS4 capability after other caps (singlets)",
		{
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x01, 0x00, 0x01, /* MP IPv4/Uni */
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x02, 0x00, 0x01, /* MP IPv6/Uni */
			0x02, 0x02, 0x80, 0x00, /* RR (old) */
			0x02, 0x02, 0x02, 0x00, /* RR */
			0x02, 0x06, 0x41, 0x04,
			0x00, 0x03, 0x00, 0x06 /* AS4: 1996614 */
		},
		32,
		SHOULD_PARSE,
		196614,
	},
	{
		"AS4series",
		"AS4 capability, in series of capabilities",
		{
			0x02, 0x16, 0x01, 0x04, 0x00, 0x01,
			0x00, 0x01,			    /* MP IPv4/Uni */
			0x01, 0x04, 0x00, 0x02, 0x00, 0x01, /* MP IPv6/Uni */
			0x80, 0x00,			    /* RR (old) */
			0x02, 0x00,			    /* RR */
			0x41, 0x04, 0x00, 0x03, 0x00, 0x06  /* AS4: 1996614 */
		},
		24,
		SHOULD_PARSE,
		196614,
	},
	{
		"AS4real",
		"AS4 capability, in series of capabilities",
		{
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x01, 0x00, 0x01, /* MP IPv4/uni */
			0x02, 0x06, 0x01, 0x04,
			0x00, 0x02, 0x00, 0x01, /* MP IPv6/uni */
			0x02, 0x02, 0x80, 0x00, /* RR old */
			0x02, 0x02, 0x02, 0x00, /* RR */
			0x02, 0x06, 0x41, 0x04,
			0x00, 0x03, 0x00, 0x06, /* AS4 */
		},
		32,
		SHOULD_PARSE,
		196614,
	},
	{
		"AS4real2",
		"AS4 capability, in series of capabilities",
		{
			0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x01, 0x02,
			0x06, 0x01, 0x04, 0x00, 0x02, 0x00, 0x01, 0x02, 0x02,
			0x80, 0x00, 0x02, 0x02, 0x02, 0x00, 0x02, 0x06, 0x41,
			0x04, 0x00, 0x00, 0xfc, 0x03, 0x02, 0x09, 0x82, 0x07,
			0x00, 0x01, 0x00, 0x01, 0x01, 0x80, 0x03, 0x02, 0x09,
			0x03, 0x07, 0x00, 0x01, 0x00, 0x01, 0x01, 0x40, 0x03,
			0x02, 0x02, 0x42, 0x00,
		},
		58,
		SHOULD_PARSE,
		64515,
	},

	{NULL, NULL, {0}, 0, 0}};

/* Paths-Limit with and without Add-Path, as entire Optional-Parameters block */
struct test_segment paths_limit_opt_params[] = {
	{
		.name = "PathsLimit-noAddPath",
		.desc = "Paths-Limit capability without Add-Path capability",
		.data = {
			0x02, 0x07, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
		},
		.len = 9,
		.parses = SHOULD_PARSE,
		.validate_paths_limit = 1,
		.paths_limit_ipv4 = 0,
		.paths_limit_ipv6 = 0,
	},
	{
		.name = "PathsLimit-first",
		.desc = "Paths-Limit capability before Add-Path capability",
		.data = {
			0x02, 0x07, CAPABILITY_CODE_PATHS_LIMIT, 0x05,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x02, 0x06, CAPABILITY_CODE_ADDPATH, 0x04,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
		},
		.len = 17,
		.parses = SHOULD_PARSE,
		.validate_paths_limit = 1,
		.paths_limit_ipv4 = 5,
		.paths_limit_ipv6 = 0,
	},
	{
		.name = "PathsLimit-after",
		.desc = "Paths-Limit capability after Add-Path capability",
		.data = {
			0x02, 0x0a, CAPABILITY_CODE_ADDPATH, 0x08,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
			0x00, 0x02, 0x01, 0x03, /* IPv6/Uni, send/receive */
			0x02, 0x0c, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x00, 0x02, 0x01, 0x00, 0x07, /* IPv6/Uni, 7 */
		},
		.len = 26,
		.parses = SHOULD_PARSE,
		.validate_paths_limit = 1,
		.paths_limit_ipv4 = 5,
		.paths_limit_ipv6 = 7,
	},
	{
		.name = "PathsLimit-AFI",
		.desc = "Paths-Limit capability with AFI/SAFI not in Add-Path capability",
		.data = {
			0x02, 0x06, CAPABILITY_CODE_ADDPATH, 0x04,
			0x00, 0x01, 0x01, 0x03, /* IPv4/Uni, send/receive */
			0x02, 0x0c, CAPABILITY_CODE_PATHS_LIMIT, 0x0a,
			0x00, 0x01, 0x01, 0x00, 0x05, /* IPv4/Uni, 5 */
			0x00, 0x02, 0x01, 0x00, 0x07, /* IPv6/Uni, 7 */
		},
		.len = 22,
		.parses = SHOULD_PARSE,
		.validate_paths_limit = 1,
		.paths_limit_ipv4 = 5,
		.paths_limit_ipv6 = 0,
	},
	{NULL, NULL, {0}, 0, 0}};

/* Forget Add-Path and Paths-Limit capabilities received by previous tests */
static void paths_limit_reset(struct peer *peer)
{
	afi_t afi;
	safi_t safi;

	UNSET_FLAG(peer->cap, PEER_CAP_ADDPATH_RCV | PEER_CAP_PATHS_LIMIT_RCV);

	FOREACH_AFI_SAFI (afi, safi) {
		UNSET_FLAG(peer->af_cap[afi][safi], PEER_CAP_ADDPATH_AF_RX_RCV |
							    PEER_CAP_ADDPATH_AF_TX_RCV |
							    PEER_CAP_PATHS_LIMIT_AF_RCV);
		peer->addpath_paths_limit[afi][safi].receive = 0;
	}
}

static void paths_limit_validate(struct peer *peer, afi_t afi, safi_t safi, uint16_t expected)
{
	uint16_t limit = peer->addpath_paths_limit[afi][safi].receive;
	bool rcv = !!CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_PATHS_LIMIT_AF_RCV);

	printf("Paths-Limit: %s/%s: limit %u (expected %u), received %s\n", afi2str(afi),
	       safi2str(safi), limit, expected, rcv ? "yes" : "no");

	if (limit != expected || rcv != !!expected)
		failed++;
}

/* LLGR with and without GR, as entire Optional-Parameters block */
static struct test_segment llgr_opt_params[] = {
	{
		.name = "LLGR-noGR",
		.desc = "LLGR capability without GR capability",
		.data = {
			0x02, 0x09, CAPABILITY_CODE_LLGR, 0x07,
			0x00, 0x01, 0x01, LLGR_F_BIT, 0x00, 0x00, 0x78, /* IPv4/Uni, F-bit, 120 */
		},
		.len = 11,
		.parses = SHOULD_PARSE,
		.validate_llgr = true,
		.llgr_cap_rcv = false,
		.llgr_ipv4 = { false, 0, 0 },
		.llgr_ipv6 = { false, 0, 0 },
	},
	{
		.name = "LLGR-empty-noGR",
		.desc = "Empty LLGR capability without GR capability",
		.data = {
			0x02, 0x02, CAPABILITY_CODE_LLGR, 0x00,
		},
		.len = 4,
		.parses = SHOULD_PARSE,
		.validate_llgr = true,
		.llgr_cap_rcv = false,
		.llgr_ipv4 = { false, 0, 0 },
		.llgr_ipv6 = { false, 0, 0 },
	},
	{
		.name = "LLGR-empty-first",
		.desc = "Empty LLGR capability before helper-only GR capability",
		.data = {
			0x02, 0x02, CAPABILITY_CODE_LLGR, 0x00,
			0x02, 0x04, CAPABILITY_CODE_RESTART, 0x02,
			0x00, 0x78, /* restart time 120 */
		},
		.len = 10,
		.parses = SHOULD_PARSE,
		.validate_llgr = true,
		.llgr_cap_rcv = true,
		.llgr_ipv4 = { false, 0, 0 },
		.llgr_ipv6 = { false, 0, 0 },
	},
	{
		.name = "LLGR-first",
		.desc = "LLGR capability before GR capability",
		.data = {
			0x02, 0x10, CAPABILITY_CODE_LLGR, 0x0e,
			0x00, 0x01, 0x01, LLGR_F_BIT, 0x00, 0x00, 0x78, /* IPv4/Uni, F-bit, 120 */
			0x00, 0x02, 0x01, 0x00, 0x00, 0x03, 0xe8, /* IPv6/Uni, 1000 */
			0x02, 0x0c, CAPABILITY_CODE_RESTART, 0x0a,
			0x00, 0x78, /* restart time 120 */
			0x00, 0x01, 0x01, GRACEFUL_RESTART_F_BIT, /* IPv4/Uni, F-bit */
			0x00, 0x02, 0x01, 0x00, /* IPv6/Uni */
		},
		.len = 32,
		.parses = SHOULD_PARSE,
		.validate_llgr = true,
		.llgr_cap_rcv = true,
		.llgr_ipv4 = { true, LLGR_F_BIT, 120 },
		.llgr_ipv6 = { true, 0, 600 },
	},
	{
		.name = "LLGR-first-series",
		.desc = "LLGR capability before GR capability in same Optional-Param",
		.data = {
			0x02, 0x11,
			CAPABILITY_CODE_LLGR, 0x07,
			0x00, 0x01, 0x01, LLGR_F_BIT, 0x00, 0x00, 0x78, /* IPv4/Uni, F-bit, 120 */
			CAPABILITY_CODE_RESTART, 0x06,
			0x00, 0x78, /* restart time 120 */
			0x00, 0x01, 0x01, GRACEFUL_RESTART_F_BIT, /* IPv4/Uni, F-bit */
		},
		.len = 19,
		.parses = SHOULD_PARSE,
		.validate_llgr = true,
		.llgr_cap_rcv = true,
		.llgr_ipv4 = { true, LLGR_F_BIT, 120 },
		.llgr_ipv6 = { false, 0, 0 },
	},
	{
		.name = "LLGR-after",
		.desc = "LLGR capability after GR capability",
		.data = {
			0x02, 0x0c, CAPABILITY_CODE_RESTART, 0x0a,
			0x00, 0x78, /* restart time 120 */
			0x00, 0x01, 0x01, GRACEFUL_RESTART_F_BIT, /* IPv4/Uni, F-bit */
			0x00, 0x02, 0x01, 0x00, /* IPv6/Uni */
			0x02, 0x10, CAPABILITY_CODE_LLGR, 0x0e,
			0x00, 0x01, 0x01, LLGR_F_BIT, 0x00, 0x00, 0x78, /* IPv4/Uni, F-bit, 120 */
			0x00, 0x02, 0x01, 0x00, 0x00, 0x03, 0xe8, /* IPv6/Uni, 1000 */
		},
		.len = 32,
		.parses = SHOULD_PARSE,
		.validate_llgr = true,
		.llgr_cap_rcv = true,
		.llgr_ipv4 = { true, LLGR_F_BIT, 120 },
		.llgr_ipv6 = { true, 0, 600 },
	},
	{
		.name = "LLGR-first-AFI",
		.desc = "LLGR capability before GR capability with AFI/SAFI not in GR",
		.data = {
			0x02, 0x10, CAPABILITY_CODE_LLGR, 0x0e,
			0x00, 0x01, 0x01, LLGR_F_BIT, 0x00, 0x00, 0x78, /* IPv4/Uni, F-bit, 120 */
			0x00, 0x02, 0x01, LLGR_F_BIT, 0x00, 0x00, 0xb4, /* IPv6/Uni, F-bit, 180 */
			0x02, 0x08, CAPABILITY_CODE_RESTART, 0x06,
			0x00, 0x78, /* restart time 120 */
			0x00, 0x01, 0x01, GRACEFUL_RESTART_F_BIT, /* IPv4/Uni, F-bit */
		},
		.len = 28,
		.parses = SHOULD_PARSE,
		.validate_llgr = true,
		.llgr_cap_rcv = true,
		.llgr_ipv4 = { true, LLGR_F_BIT, 120 },
		.llgr_ipv6 = { false, 0, 0 },
	},
	{
		.name = "LLGR-dup-first",
		.desc = "Two LLGR capabilities before GR capability",
		.data = {
			0x02, 0x09, CAPABILITY_CODE_LLGR, 0x07,
			0x00, 0x01, 0x01, LLGR_F_BIT, 0x00, 0x00, 0x78, /* IPv4/Uni, F-bit, 120 */
			0x02, 0x09, CAPABILITY_CODE_LLGR, 0x07,
			0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0xb4, /* IPv6/Uni, 180 */
			0x02, 0x0c, CAPABILITY_CODE_RESTART, 0x0a,
			0x00, 0x78, /* restart time 120 */
			0x00, 0x01, 0x01, GRACEFUL_RESTART_F_BIT, /* IPv4/Uni, F-bit */
			0x00, 0x02, 0x01, 0x00, /* IPv6/Uni */
		},
		.len = 36,
		.parses = SHOULD_PARSE,
		.validate_llgr = true,
		.llgr_cap_rcv = true,
		.llgr_ipv4 = { true, LLGR_F_BIT, 120 },
		.llgr_ipv6 = { true, 0, 180 },
	},
	{
		.name = "LLGR-err-opt",
		.desc = "LLGR capability followed by invalid optional parameter",
		.data = {
			0x02, 0x09, CAPABILITY_CODE_LLGR, 0x07,
			0x00, 0x01, 0x01, LLGR_F_BIT, 0x00, 0x00, 0x78, /* IPv4/Uni, F-bit, 120 */
			0x03, 0x00, /* invalid optional parameter */
		},
		.len = 13,
		.parses = SHOULD_ERR,
		.validate_llgr = true,
		.llgr_cap_rcv = false,
		.llgr_ipv4 = { false, 0, 0 },
		.llgr_ipv6 = { false, 0, 0 },
	},
	{ .name = NULL }
};

/* Forget GR and LLGR capabilities received by previous tests */
static void llgr_reset(struct peer *peer)
{
	afi_t afi;
	safi_t safi;

	UNSET_FLAG(peer->cap, PEER_CAP_RESTART_RCV | PEER_CAP_LLGR_RCV |
				      PEER_CAP_GRACEFUL_RESTART_R_BIT_RCV |
				      PEER_CAP_GRACEFUL_RESTART_N_BIT_RCV);

	FOREACH_AFI_SAFI (afi, safi) {
		UNSET_FLAG(peer->af_cap[afi][safi], PEER_CAP_RESTART_AF_RCV |
							    PEER_CAP_RESTART_AF_PRESERVE_RCV |
							    PEER_CAP_LLGR_AF_RCV);
		peer->llgr[afi][safi].flags = 0;
		peer->llgr[afi][safi].stale_time = BGP_DEFAULT_LLGR_STALE_TIME;
	}
}

static void llgr_af_validate(struct peer *peer, afi_t afi, safi_t safi, bool expected_rcv,
			     uint8_t expected_flags, uint32_t expected_stale_time)
{
	bool rcv = !!CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_LLGR_AF_RCV);
	uint8_t flags = peer->llgr[afi][safi].flags;
	uint32_t stale_time = peer->llgr[afi][safi].stale_time;

	printf("LLGR: %s/%s: rcv %s (exp %s), flags 0x%02x (exp 0x%02x), stale %u (exp %u)\n",
	       afi2str(afi), safi2str(safi), rcv ? "yes" : "no", expected_rcv ? "yes" : "no",
	       flags, expected_flags, stale_time, expected_stale_time);

	if (rcv != expected_rcv || flags != expected_flags || stale_time != expected_stale_time)
		failed++;
}

/* basic parsing test */
static void parse_test(struct peer *peer, struct test_segment *t, int type)
{
	int ret;
	int capability = 0;
	as_t as4 = 0;
	int oldfailed = failed;
	int len = t->len;
#define RANDOM_FUZZ 35

	stream_reset(peer->connection->curr);
	stream_put(peer->connection->curr, NULL, RANDOM_FUZZ);
	stream_set_getp(peer->connection->curr, RANDOM_FUZZ);

	switch (type) {
	case CAPABILITY:
		stream_putc(peer->connection->curr, BGP_OPEN_OPT_CAP);
		stream_putc(peer->connection->curr, t->len);
		break;
	case DYNCAP:
		/*        for (i = 0; i < BGP_MARKER_SIZE; i++)
			  stream_putc (peer->, 0xff);
			stream_putw (s, 0);
			stream_putc (s, BGP_MSG_CAPABILITY);*/
		break;
	}
	stream_write(peer->connection->curr, t->data, t->len);

	printf("%s: %s\n", t->name, t->desc);

	switch (type) {
	case CAPABILITY:
		len += 2; /* to cover the OPT-Param header */
		fallthrough;
	case OPT_PARAM:
		printf("len: %u\n", len);
		/* peek_for_as4 wants getp at capibility*/
		as4 = peek_for_as4_capability(peer->connection, len);
		printf("peek_for_as4: as4 is %u\n", as4);
		/* and it should leave getp as it found it */
		assert(stream_get_getp(peer->connection->curr) == RANDOM_FUZZ);

		ret = bgp_open_option_parse(peer->connection, len, &capability);
		break;
	case DYNCAP:
		ret = bgp_capability_receive(peer->connection, t->len);
		break;
	default:
		printf("unknown type %u\n", type);
		exit(1);
	}

	if (ret != BGP_Stop && t->validate_afi) {
		afi_t afi;
		safi_t safi;

		/* Convert AFI, SAFI to internal values, check. */
		if (bgp_map_afi_safi_iana2int(t->afi, t->safi, &afi, &safi)) {
			printf("MP: %u/%u: unsupported AFI/SAFI\n", t->afi, t->safi);
			if (t->afi_valid == VALID_AFI)
				failed++;
		} else {
			printf("MP: %u(%u)/%u(%u): recv %u, nego %u\n", t->afi, afi, t->safi, safi,
			       peer->afc_recv[afi][safi], peer->afc_nego[afi][safi]);

			if (t->afi_valid == VALID_AFI) {
				if (!peer->afc_recv[afi][safi])
					failed++;
				if (!peer->afc_nego[afi][safi])
					failed++;
			}
		}
	}

	if (t->validate_paths_limit) {
		paths_limit_validate(peer, AFI_IP, SAFI_UNICAST, t->paths_limit_ipv4);
		paths_limit_validate(peer, AFI_IP6, SAFI_UNICAST, t->paths_limit_ipv6);
	}

	if (t->validate_llgr) {
		bool cap_rcv = !!CHECK_FLAG(peer->cap, PEER_CAP_LLGR_RCV);

		printf("LLGR: cap received %s (expected %s)\n", cap_rcv ? "yes" : "no",
		       t->llgr_cap_rcv ? "yes" : "no");
		if (cap_rcv != t->llgr_cap_rcv)
			failed++;

		llgr_af_validate(peer, AFI_IP, SAFI_UNICAST, t->llgr_ipv4.rcv, t->llgr_ipv4.flags,
				 t->llgr_ipv4.stale_time);
		llgr_af_validate(peer, AFI_IP6, SAFI_UNICAST, t->llgr_ipv6.rcv, t->llgr_ipv6.flags,
				 t->llgr_ipv6.stale_time);
	}

	if (as4 != t->peek_for) {
		printf("as4 %u != %u\n", as4, t->peek_for);
		failed++;
	}

	/*
	 * Some of the functions used return BGP_Stop on error and some return
	 * -1. If we have -1, keep it; if we have BGP_Stop, transform it to the
	 * correct pass/fail code
	 */
	if (ret != -1)
		ret = (ret == BGP_Stop) ? -1 : 0;

	printf("parsed?: %s\n", ret ? "no" : "yes");

	if (ret != t->parses) {
		printf("t->parses: %d\nret: %d\n", t->parses, ret);
		failed++;
	}

	if (tty)
		printf("%s",
		       (failed > oldfailed) ? VT100_RED "failed!" VT100_RESET
					    : VT100_GREEN "OK" VT100_RESET);
	else
		printf("%s", (failed > oldfailed) ? "failed!" : "OK");

	if (failed)
		printf(" (%u)", failed);

	printf("\n\n");
}

static struct bgp *bgp;
static as_t asn = 100;

int main(void)
{
	struct peer *peer;
	uint32_t saved_llgr_stale_time;
	int i, j;

	conf_bgp_debug_neighbor_events = -1UL;
	conf_bgp_debug_packet = -1UL;
	conf_bgp_debug_as4 = -1UL;
	term_bgp_debug_neighbor_events = -1UL;
	term_bgp_debug_packet = -1UL;
	term_bgp_debug_as4 = -1UL;

	qobj_init();
	master = event_master_create(NULL);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);

	frr_pthread_init();
	bgp_pthreads_init();
	bgp_pth_ka->running = true;

	if (fileno(stdout) >= 0)
		tty = isatty(fileno(stdout));

	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL,
		    ASNOTATION_PLAIN) < 0)
		return -1;

	peer = peer_create_accept(bgp, NULL);
	peer->host = (char *)"foo";

	for (i = AFI_IP; i < AFI_MAX; i++)
		for (j = SAFI_UNICAST; j < SAFI_MAX; j++) {
			peer->afc[i][j] = 1;
			peer->afc_adv[i][j] = 1;
		}

	peer->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);

	i = 0;
	while (mp_segments[i].name)
		parse_test(peer, &mp_segments[i++], CAPABILITY);

	/* These tests assume mp_segments tests set at least
	 * one of the afc_nego's
	 */
	i = 0;
	while (test_segments[i].name)
		parse_test(peer, &test_segments[i++], CAPABILITY);

	i = 0;
	while (misc_segments[i].name)
		parse_test(peer, &misc_segments[i++], CAPABILITY);

	i = 0;
	while (opt_params[i].name)
		parse_test(peer, &opt_params[i++], OPT_PARAM);

	i = 0;
	while (paths_limit_opt_params[i].name) {
		paths_limit_reset(peer);
		parse_test(peer, &paths_limit_opt_params[i++], OPT_PARAM);
	}

	saved_llgr_stale_time = peer->bgp->llgr_stale_time;
	peer->bgp->llgr_stale_time = 600;
	i = 0;
	while (llgr_opt_params[i].name) {
		llgr_reset(peer);
		parse_test(peer, &llgr_opt_params[i++], OPT_PARAM);
	}
	llgr_reset(peer);
	peer->bgp->llgr_stale_time = saved_llgr_stale_time;

	SET_FLAG(peer->cap, PEER_CAP_DYNAMIC_ADV);
	peer->connection->status = Established;

	i = 0;
	while (dynamic_cap_msgs[i].name)
		parse_test(peer, &dynamic_cap_msgs[i++], DYNCAP);

	paths_limit_dup_test(peer, &paths_limit_dup_msgs[0], OPT_PARAM, true, 5, 7);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[1], OPT_PARAM, true, 5, 7);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[2], DYNCAP, true, 5, 0);
	/* Not reset, IPv4/Uni 5 is received in the previous message */
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[3], DYNCAP, false, 9, 0);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[4], OPT_PARAM, true, 10, 0);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[5], DYNCAP, true, 10, 0);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[6], DYNCAP, true, 1, 0);
	/* Not reset, IPv4/Uni 1 is received in the previous message */
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[7], DYNCAP, false, 5, 0);
	/* Not reset, IPv4/Uni 5 from the previous message stays */
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[8], DYNCAP, false, 5, 0);
	/* Removing the limit: UNSET, then SET with zero, as two messages */
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[9], DYNCAP, false, 0, 0);
	paths_limit_dup_test(peer, &paths_limit_dup_msgs[10], DYNCAP, false, 0, 0);

	dyncap_safi_test(peer, &dyncap_safi_msg);

	printf("failures: %d\n", failed);
	return failed;
}
