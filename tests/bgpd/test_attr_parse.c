// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * bgp_attr_parse() malformed-attribute handling tests (RFC 7606).
 *
 * Covers the malformations that cannot be driven through ExaBGP:
 *
 *  - framing errors, which need an attribute length field that disagrees with
 *    the actual data: truncated attribute header, extended-length underflow,
 *    and an attribute length overrunning the Total Attribute Length;
 *  - NEXT_HOP, which ExaBGP either drops or crashes on depending on token
 *    order, because Attributes.add() is first-wins and its NEXT_HOP skip
 *    lambda calls a method GenericAttribute does not have;
 *  - LOCAL_PREF from an external peer, which ExaBGP drops whenever local-as
 *    differs from peer-as.
 */

#include <zebra.h>

#include "qobj.h"
#include "vty.h"
#include "stream.h"
#include "privs.h"
#include "memory.h"
#include "filter.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community_alias.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_label.h"

#define VT100_RESET "\x1b[0m"
#define VT100_RED   "\x1b[31m"
#define VT100_GREEN "\x1b[32m"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;
static int tty;

struct attr_test {
	const char *name;
	const char *desc;
	/* peer sort this case is parsed as */
	enum bgp_peer_sort sort;
	/* peer sub-sort; 0 for none, as bgpd itself spells "not OAD" */
	enum bgp_peer_sub_sort sub_sort;
	/* whether the UPDATE also carries NLRI in the NLRI field */
	bool has_nlri;
	/* raw path-attribute bytes, exactly as they appear on the wire */
	const uint8_t *data;
	/* octet count of .data -- set by ATTR_DATA(), never written by hand */
	size_t len;
	/* expected bgp_attr_parse() return */
	enum bgp_attr_parse_ret expect;
	/* expected attr->transit octets after parse; NULL to skip the check */
	const uint8_t *transit;
	/* octet count of .transit -- set by TRANSIT_DATA(), never by hand */
	size_t transit_len;
	/* attribute whose re-advertised flags octet is checked; 0 to skip */
	uint8_t out_type;
	/* expected flags octet of .out_type in bgp_packet_attribute() output */
	uint8_t out_flags;
	/* received from a two-octet-AS peer, re-advertised to a four-octet one */
	bool as2;
	/* expected MP_REACH_NLRI NLRI octets handed back; 0 to skip the check */
	bgp_size_t mp_update_len;
	/* attribute with `path-attribute treat-as-withdraw` configured; 0 for none */
	uint8_t withdraw_attr;
	/* attribute with `path-attribute discard` configured; 0 for none */
	uint8_t discard_attr;
};

/*
 * Supply the wire bytes of a case and derive its length from them.
 *
 * The length must never be hand-written.  bgp_attr_parse() is told how many
 * octets to read and the harness feeds it exactly that many, so a mistyped
 * length cannot be caught by disagreeing with the stream -- it just quietly
 * parses a different message.  The usual result is BGP_ATTR_PARSE_WITHDRAW,
 * which is also the expected result of most RFC 7606 cases, so the typo
 * would surface as a passing test that exercises nothing.
 *
 * The file-scope compound literal has static storage duration, and sizeof
 * does not evaluate its operand, so this is a valid static initialiser.
 */
#define ATTR_DATA(...)                                                                            \
	.data = (const uint8_t[]){ __VA_ARGS__ }, .len = sizeof((const uint8_t[]){ __VA_ARGS__ })

/* As ATTR_DATA(), for the attribute octets kept for re-advertisement. */
#define TRANSIT_DATA(...)                                                                         \
	.transit = (const uint8_t[]){ __VA_ARGS__ },                                              \
	.transit_len = sizeof((const uint8_t[]){ __VA_ARGS__ })

/*
 * Well-formed baseline: ORIGIN(igp) + AS_PATH(65001) + NEXT_HOP(10.0.0.2).
 * Used to prove the harness itself accepts a valid attribute block.
 */
static const struct attr_test attr_tests[] = {
	{
		.name = "baseline-ebgp",
		.desc = "well-formed ORIGIN + AS_PATH + NEXT_HOP, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02), /* NEXT_HOP */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	{
		.name = "short-attr-header-ebgp",
		.desc = "two trailing octets, too few for an attribute header, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x01),				    /* truncated header */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "short-attr-header-ibgp",
		.desc = "two trailing octets, too few for an attribute header, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	    /* AS_SEQ 65000 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64, /* LOCAL_PREF */
			  0x40, 0x01),				    /* truncated header */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "extlen-underflow-ebgp",
		.desc = "three trailing octets with Extended Length set, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x50, 0x08, 0x00),			    /* extlen COMMUNITIES */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "extlen-underflow-ibgp",
		.desc = "three trailing octets with Extended Length set, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	    /* AS_SEQ 65000 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64, /* LOCAL_PREF */
			  0x50, 0x08, 0x00),			    /* extlen COMMUNITIES */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "repeated-attr-ebgp",
		.desc = "MULTI_EXIT_DISC twice, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x0a,  /* MED 10 */
			  0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x14), /* MED 20, repeat */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	{
		.name = "repeated-attr-ibgp",
		.desc = "MULTI_EXIT_DISC twice, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	     /* AS_SEQ 65000 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64,  /* LOCAL_PREF */
			  0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x0a,  /* MED 10 */
			  0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x14), /* MED 20, repeat */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	{
		.name = "repeated-mp-reach-ibgp",
		.desc = "MP_REACH_NLRI twice must still notify, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = false,
		/*
		 * Each MP_REACH is 30 octets of value: AFI(2) + SAFI(1)
		 * + nhlen(1) + nexthop(16) + reserved(1) + NLRI(9).
		 */
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,				 /* ORIGIN igp */
			  0x40, 0x02, 0x06,					 /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,			 /* AS_SEQ 65000 */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64,		 /* LOCAL_PREF */
			  0x80, 0x0e, 0x1e, 0x00, 0x02, 0x01, 0x10,		 /* MP_REACH #1 */
			  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,	 /* nexthop */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,	 /* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,	 /* NLRI */
			  0x80, 0x0e, 0x1e, 0x00, 0x02, 0x01, 0x10,		 /* MP_REACH #2 */
			  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,	 /* nexthop */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,	 /* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00), /* NLRI */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	/*
	 * RFC 7606 section 3 (h) and (j): when several attributes are
	 * malformed, the strongest approach wins, and treat-as-withdraw is
	 * only possible once MP_REACH_NLRI / MP_UNREACH_NLRI are parsed. An
	 * earlier treat-as-withdraw error (an invalid ORIGIN value here) must
	 * neither hide a later MP_REACH_NLRI / MP_UNREACH_NLRI error calling
	 * for a session reset, nor leave a later well-formed MP_REACH_NLRI
	 * unparsed, which would keep its routes instead of withdrawing them.
	 */
	{
		.name = "withdraw-then-mp-reach-ebgp",
		.desc = "invalid ORIGIN before a valid MP_REACH_NLRI still parses its NLRI, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x05,				 /* ORIGIN invalid */
			  0x40, 0x02, 0x06,					 /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,			 /* AS_SEQ 65001 */
			  0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x0a,		 /* MED 10 */
			  0x80, 0x0e, 0x1e, 0x00, 0x02, 0x01, 0x10,		 /* MP_REACH */
			  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,	 /* nexthop */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,	 /* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00), /* NLRI */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.mp_update_len = 9,
	},
	{
		.name = "withdraw-then-bad-mp-reach-nhlen-ebgp",
		.desc = "invalid ORIGIN before an MP_REACH_NLRI with next-hop length 5, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x05,				 /* ORIGIN invalid */
			  0x40, 0x02, 0x06,					 /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,			 /* AS_SEQ 65001 */
			  0x80, 0x0e, 0x13, 0x00, 0x02, 0x01, 0x05,		 /* MP_REACH */
			  0x20, 0x01, 0x0d, 0xb8, 0x00,				 /* nexthop */
			  0x00,							 /* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00), /* NLRI */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	{
		.name = "bad-mp-reach-nhlen-then-withdraw-ebgp",
		.desc = "MP_REACH_NLRI with next-hop length 5 before an invalid ORIGIN, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x80, 0x0e, 0x13, 0x00, 0x02, 0x01, 0x05,		/* MP_REACH */
			  0x20, 0x01, 0x0d, 0xb8, 0x00,				/* nexthop */
			  0x00,							/* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00, /* NLRI */
			  0x40, 0x01, 0x01, 0x05,				/* ORIGIN invalid */
			  0x40, 0x02, 0x06,					/* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9),			/* AS_SEQ 65001 */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	{
		.name = "withdraw-then-mp-reach-bad-flags-ebgp",
		.desc = "invalid ORIGIN before an MP_REACH_NLRI flagged transitive, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x05,				 /* ORIGIN invalid */
			  0x40, 0x02, 0x06,					 /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,			 /* AS_SEQ 65001 */
			  0xc0, 0x0e, 0x1e, 0x00, 0x02, 0x01, 0x10,		 /* MP_REACH, trans */
			  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,	 /* nexthop */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,	 /* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00), /* NLRI */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	{
		.name = "withdraw-then-repeated-mp-reach-ibgp",
		.desc = "invalid ORIGIN before MP_REACH_NLRI twice, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x05,				 /* ORIGIN invalid */
			  0x40, 0x02, 0x06,					 /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,			 /* AS_SEQ 65000 */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64,		 /* LOCAL_PREF */
			  0x80, 0x0e, 0x1e, 0x00, 0x02, 0x01, 0x10,		 /* MP_REACH #1 */
			  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,	 /* nexthop */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,	 /* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,	 /* NLRI */
			  0x80, 0x0e, 0x1e, 0x00, 0x02, 0x01, 0x10,		 /* MP_REACH #2 */
			  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,	 /* nexthop */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,	 /* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0x00, 0x00), /* NLRI */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	{
		.name = "withdraw-then-short-mp-unreach-ebgp",
		.desc = "invalid ORIGIN before an MP_UNREACH_NLRI of length 2, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x05,	      /* ORIGIN invalid */
			  0x40, 0x02, 0x06,		      /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9, /* AS_SEQ 65001 */
			  0x80, 0x0f, 0x02, 0x00, 0x02),      /* MP_UNREACH, len 2 */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	/*
	 * RFC 7606 section 5.2: an UPDATE carrying attributes other than
	 * MP_UNREACH_NLRI but no reachable NLRI cannot be treat-as-withdraw,
	 * an attribute error there is a session reset. That also keeps a
	 * malformed UPDATE with an empty MP_UNREACH_NLRI from passing as EoR.
	 */
	{
		.name = "withdraw-then-empty-mp-unreach-ebgp",
		.desc = "invalid ORIGIN before an empty MP_UNREACH_NLRI, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x05,	      /* ORIGIN invalid */
			  0x40, 0x02, 0x06,		      /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9, /* AS_SEQ 65001 */
			  0x80, 0x0f, 0x03, 0x00, 0x01, 0x01), /* MP_UNREACH, empty */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	{
		.name = "withdraw-then-mp-unreach-ebgp",
		.desc = "invalid ORIGIN before an MP_UNREACH_NLRI with prefixes, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x05,		    /* ORIGIN invalid */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x80, 0x0f, 0x07, 0x00, 0x01, 0x01,	    /* MP_UNREACH */
			  0x18, 0x0a, 0x01, 0x02),		    /* 10.1.2.0/24 */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	{
		.name = "mp-unreach-then-withdraw-ebgp",
		.desc = "MP_UNREACH_NLRI with prefixes before an invalid ORIGIN, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x80, 0x0f, 0x07, 0x00, 0x01, 0x01,	    /* MP_UNREACH */
			  0x18, 0x0a, 0x01, 0x02,		    /* 10.1.2.0/24 */
			  0x40, 0x01, 0x01, 0x05,		    /* ORIGIN invalid */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9),	    /* AS_SEQ 65001 */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	{
		.name = "withdraw-then-mp-unreach-with-nlri-ebgp",
		.desc = "invalid ORIGIN before an MP_UNREACH_NLRI, NLRI field present, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x05,		    /* ORIGIN invalid */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x80, 0x0f, 0x07, 0x00, 0x01, 0x01,	    /* MP_UNREACH */
			  0x18, 0x0a, 0x01, 0x02),		    /* 10.1.2.0/24 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "configured-withdraw-mp-unreach-ebgp",
		.desc = "configured treat-as-withdraw is no error, MP_UNREACH_NLRI only, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0xc0, 0x08, 0x04, 0xfc, 0x00, 0x00, 0x7b, /* COMMUNITIES */
			  0x80, 0x0f, 0x07, 0x00, 0x01, 0x01,	    /* MP_UNREACH */
			  0x18, 0x0a, 0x01, 0x02),		    /* 10.1.2.0/24 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.withdraw_attr = BGP_ATTR_COMMUNITIES,
	},
	/*
	 * Configured treat-as-withdraw decides when the attribute is seen:
	 * the attributes after it, but MP_REACH_NLRI/MP_UNREACH_NLRI, are not
	 * parsed, so the invalid ORIGIN is not seen either.
	 */
	{
		.name = "configured-withdraw-then-withdraw-mp-unreach-ebgp",
		.desc = "configured treat-as-withdraw before an invalid ORIGIN, MP_UNREACH_NLRI only, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0xc0, 0x08, 0x04, 0xfc, 0x00, 0x00, 0x7b, /* COMMUNITIES */
			  0x40, 0x01, 0x01, 0x05,		    /* ORIGIN invalid */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x80, 0x0f, 0x07, 0x00, 0x01, 0x01,	    /* MP_UNREACH */
			  0x18, 0x0a, 0x01, 0x02),		    /* 10.1.2.0/24 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.withdraw_attr = BGP_ATTR_COMMUNITIES,
	},
	{
		.name = "withdraw-then-configured-withdraw-mp-unreach-ebgp",
		.desc = "invalid ORIGIN before a configured treat-as-withdraw, MP_UNREACH_NLRI only, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x05,		    /* ORIGIN invalid */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0xc0, 0x08, 0x04, 0xfc, 0x00, 0x00, 0x7b, /* COMMUNITIES */
			  0x80, 0x0f, 0x07, 0x00, 0x01, 0x01,	    /* MP_UNREACH */
			  0x18, 0x0a, 0x01, 0x02),		    /* 10.1.2.0/24 */
		.expect = BGP_ATTR_PARSE_ERROR,
		.withdraw_attr = BGP_ATTR_COMMUNITIES,
	},
	/* A well-formed EoR: bgp_update_receive() relies on it not being WITHDRAW */
	{
		.name = "mp-unreach-eor-ebgp",
		.desc = "empty MP_UNREACH_NLRI alone (End-of-RIB), eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x80, 0x0f, 0x03, 0x00, 0x01, 0x01), /* MP_UNREACH, empty */
		.expect = BGP_ATTR_PARSE_MISSING_MANDATORY,
	},
	/*
	 * A martian MP_REACH_NLRI next hop is treat-as-withdraw, the same as a
	 * martian NEXT_HOP. Its NLRI still have to be located, otherwise the
	 * routes it re-advertises are kept with their previous next hop
	 * rather than withdrawn.
	 */
	{
		.name = "mp-reach-martian-nexthop-ebgp",
		.desc = "MP_REACH_NLRI with a martian next hop still parses its NLRI, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x80, 0x0e, 0x0d, 0x00, 0x01, 0x01, 0x04, /* MP_REACH */
			  0x7f, 0x00, 0x00, 0x01,		    /* nexthop 127.0.0.1 */
			  0x00,					    /* reserved */
			  0x18, 0x0a, 0x01, 0x02),		    /* NLRI 10.1.2.0/24 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.mp_update_len = 4,
	},
	{
		.name = "mp-reach-martian-nexthop-then-bad-mp-unreach-ebgp",
		.desc = "MP_REACH_NLRI with a martian next hop before a short MP_UNREACH_NLRI, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x80, 0x0e, 0x0d, 0x00, 0x01, 0x01, 0x04, /* MP_REACH */
			  0x7f, 0x00, 0x00, 0x01,		    /* nexthop 127.0.0.1 */
			  0x00,					    /* reserved */
			  0x18, 0x0a, 0x01, 0x02,		    /* NLRI 10.1.2.0/24 */
			  0x80, 0x0f, 0x02, 0x00, 0x01),	    /* MP_UNREACH, len 2 */
		.expect = BGP_ATTR_PARSE_ERROR,
	},
	/*
	 * RFC 8669 section 6: a speaker receiving a malformed BGP Prefix-SID
	 * attribute "MUST ignore the received BGP Prefix-SID attribute and not
	 * advertise it to other BGP peers", which it states is equivalent to
	 * the "attribute discard" action of RFC 7606 -- so the UPDATE itself is
	 * still processed and bgp_attr_parse() answers PROCEED.
	 *
	 * The PREFIX_SID value below is six octets:
	 *   01 00 00   Label-Index TLV, declared length 0 (must be 7)
	 *              -> bgp_attr_psid_sub() calls bgp_attr_malformed()
	 *   00 00 00   never read, because the walk stops on the first
	 *              malformed TLV
	 *
	 * The trailing 80 00 00 is an unrecognized, optional, non-transitive
	 * attribute, and it is what makes this blob worth keeping: those three
	 * octets are exactly the ones bgp_attr_prefix_sid() used to consume as
	 * a further TLV header, walking past the end of its own attribute,
	 * back when bgp_attr_malformed() answered PROCEED for PREFIX_SID and
	 * the TLV walk carried on from a getp it had already repositioned.
	 */
	{
		.name = "prefix-sid-bad-label-index-ebgp",
		.desc = "PREFIX_SID with a malformed Label-Index TLV, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0xc0, 0x28, 0x06,			    /* PREFIX_SID, len 6 */
			  0x01, 0x00, 0x00,			    /* Label-Index, len 0 */
			  0x00, 0x00, 0x00,			    /* never read */
			  0x80, 0x00, 0x00),			    /* unknown optional */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	{
		.name = "aigp-bad-flags-ibgp",
		.desc = "AIGP with the transitive bit set, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	    /* AS_SEQ 65000 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64, /* LOCAL_PREF */
			  0xc0, 0x1a, 0x0b,			    /* AIGP, optional+trans */
			  0x01, 0x00, 0x0b,			    /* AIGP TLV, len 11 */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a), /* metric 10 */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	/*
	 * RFC 4271 4.3: the lower-order four bits of the Attribute Flags
	 * octet are unused, and MUST be zero when sent.  bgp_attr_unknown()
	 * keeps an unrecognized transitive attribute's octets verbatim for
	 * re-advertisement, so the flags octet it stores is the one that goes
	 * back on the wire and has to be normalized: Partial set, because the
	 * attribute is passed along unrecognized, and the unused nibble
	 * cleared, whatever the sender happened to leave in it.
	 *
	 * 0xc5 is optional + transitive with 0x05 in the unused nibble, so a
	 * missing normalization stores 0xe5 rather than 0xe0.  Type 0xfa is
	 * unassigned, which is what makes the attribute unrecognized.
	 */
	{
		.name = "unknown-transitive-unused-bits-ebgp",
		.desc = "unknown transitive attribute with a nonzero unused nibble, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0xc5, 0xfa, 0x01, 0x99),		    /* unknown opt-trans */
		.expect = BGP_ATTR_PARSE_PROCEED,
		TRANSIT_DATA(0xe0, 0xfa, 0x01, 0x99),
	},
	/*
	 * RFC 4271 section 5: "If a path with a recognized, transitive
	 * optional attribute is accepted and passed along to other BGP peers
	 * and the Partial bit in the Attribute Flags octet is set to 1 by some
	 * previous AS, it MUST NOT be set back to 0 by the current AS."
	 *
	 * COMMUNITIES is recognized, so unlike the case above it is not kept
	 * verbatim but re-encoded by bgp_packet_attribute(); the received
	 * Partial bit has to survive that.  The second case guards against
	 * setting Partial on an attribute that was received complete.
	 */
	{
		.name = "community-partial-ebgp",
		.desc = "COMMUNITIES received with Partial is re-advertised with Partial, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,			  /* ORIGIN igp */
			  0x40, 0x02, 0x06,				  /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,		  /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,	  /* NEXT_HOP */
			  0xe0, 0x08, 0x04, 0xfc, 0x00, 0x00, 0x7b),	  /* COMMUNITIES, partial */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.out_type = BGP_ATTR_COMMUNITIES,
		.out_flags = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_PARTIAL,
	},
	{
		.name = "community-complete-ebgp",
		.desc = "COMMUNITIES received without Partial is re-advertised without it, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,			  /* ORIGIN igp */
			  0x40, 0x02, 0x06,				  /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,		  /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,	  /* NEXT_HOP */
			  0xc0, 0x08, 0x04, 0xfc, 0x00, 0x00, 0x7b),	  /* COMMUNITIES */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.out_type = BGP_ATTR_COMMUNITIES,
		.out_flags = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS,
	},
	/*
	 * RFC 6793: a two-octet-AS speaker carries a four-octet aggregator AS
	 * as AS_TRANS in AGGREGATOR plus the real one in AS4_AGGREGATOR, and
	 * bgp_attr_munge_as4_attrs() folds the latter into AGGREGATOR.  Here
	 * only AS4_AGGREGATOR is partial, so the AGGREGATOR re-advertised to
	 * a four-octet-AS peer carries partial information and must say so.
	 */
	{
		.name = "as4-aggregator-partial-ebgp",
		.desc = "partial AS4_AGGREGATOR re-advertised as a partial AGGREGATOR, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,			  /* ORIGIN igp */
			  0x40, 0x02, 0x04,				  /* AS_PATH */
			  0x02, 0x01, 0xfd, 0xe9,			  /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,	  /* NEXT_HOP */
			  0xc0, 0x07, 0x06, 0x5b, 0xa0,			  /* AGGREGATOR AS_TRANS */
			  0x0a, 0x00, 0x00, 0x01,			  /* 10.0.0.1 */
			  0xe0, 0x12, 0x08, 0x00, 0x01, 0x00, 0x00,	  /* AS4_AGGREGATOR 65536 */
			  0x0a, 0x00, 0x00, 0x01),			  /* 10.0.0.1, partial */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.out_type = BGP_ATTR_AGGREGATOR,
		.out_flags = BGP_ATTR_FLAG_OPTIONAL | BGP_ATTR_FLAG_TRANS | BGP_ATTR_FLAG_PARTIAL,
		.as2 = true,
	},
	/*
	 * NEXT_HOP.  ExaBGP cannot put any of these on the wire: a raw
	 * attribute [0x03 ...] after the next-hop keyword is dropped by the
	 * first-wins Attributes.add(), one placed before it makes
	 * Attributes.pack() call GenericAttribute.ipv4(), which does not
	 * exist, and omitting next-hop is a configuration syntax error.
	 *
	 * The three length cases below declare a NEXT_HOP length that
	 * deliberately disagrees with the octets that follow it -- that
	 * disagreement is the malformation under test.
	 */
	{
		.name = "nexthop-flag-optional-ebgp",
		.desc = "NEXT_HOP with the optional bit set, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0xc0, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02), /* NEXT_HOP, optional */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "nexthop-len-3-ebgp",
		.desc = "NEXT_HOP with length 3, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,	       /* ORIGIN igp */
			  0x40, 0x02, 0x06,		       /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,  /* AS_SEQ 65001 */
			  0x40, 0x03, 0x03, 0x0a, 0x00, 0x00), /* NEXT_HOP, len 3 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "nexthop-len-5-ebgp",
		.desc = "NEXT_HOP with length 5, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,			   /* ORIGIN igp */
			  0x40, 0x02, 0x06,				   /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,		   /* AS_SEQ 65001 */
			  0x40, 0x03, 0x05, 0x0a, 0x00, 0x00, 0x02, 0x00), /* NEXT_HOP, len 5 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "nexthop-len-0-ebgp",
		.desc = "NEXT_HOP with length 0, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,	      /* ORIGIN igp */
			  0x40, 0x02, 0x06,		      /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9, /* AS_SEQ 65001 */
			  0x40, 0x03, 0x00),		      /* NEXT_HOP, len 0 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	/*
	 * LOCAL_PREF.  ExaBGP's Attributes.pack() skips LOCAL_PREF whenever
	 * local-as differs from peer-as, so no external peer it configures can
	 * ever emit one -- these three cases are unreachable from a topotest.
	 *
	 * RFC 7606 section 7.5 makes a malformed LOCAL_PREF an "attribute
	 * discard" from an external neighbour and "treat-as-withdraw" from an
	 * internal one; draft-uttaro-idr-bgp-oad makes an OAD session behave
	 * like an internal one for this attribute.
	 */
	{
		.name = "local-pref-len-3-ebgp",
		.desc = "LOCAL_PREF length 3 from a plain eBGP peer is discarded",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x03, 0x00, 0x00, 0x00),	    /* LOCAL_PREF, len 3 */
		.expect = BGP_ATTR_PARSE_PROCEED,
	},
	{
		.name = "local-pref-len-3-ebgp-oad",
		.desc = "LOCAL_PREF length 3 over an OAD session is treat-as-withdraw",
		.sort = BGP_PEER_EBGP,
		.sub_sort = BGP_PEER_EBGP_OAD,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x03, 0x00, 0x00, 0x00),	    /* LOCAL_PREF, len 3 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	{
		.name = "local-pref-len-0-ebgp-oad",
		.desc = "LOCAL_PREF length 0 over an OAD session is treat-as-withdraw",
		.sort = BGP_PEER_EBGP,
		.sub_sort = BGP_PEER_EBGP_OAD,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x00),			    /* LOCAL_PREF, len 0 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
	},
	/*
	 * `neighbor path-attribute treat-as-withdraw|discard` accepts
	 * LOCAL_PREF, ORIGINATOR_ID and CLUSTER_LIST only for eBGP peers, so
	 * the configured policy must apply before these attributes are
	 * skipped as coming from an external neighbor.
	 */
	{
		.name = "local-pref-treat-as-withdraw-ebgp",
		.desc = "LOCAL_PREF with treat-as-withdraw 5, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64), /* LOCAL_PREF */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.withdraw_attr = BGP_ATTR_LOCAL_PREF,
	},
	{
		.name = "local-pref-treat-as-withdraw-ebgp-oad",
		.desc = "LOCAL_PREF with treat-as-withdraw 5, eBGP-OAD",
		.sort = BGP_PEER_EBGP,
		.sub_sort = BGP_PEER_EBGP_OAD,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64), /* LOCAL_PREF */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.withdraw_attr = BGP_ATTR_LOCAL_PREF,
	},
	{
		.name = "originator-id-treat-as-withdraw-ebgp",
		.desc = "ORIGINATOR_ID with treat-as-withdraw 9, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x80, 0x09, 0x04, 0x0a, 0x00, 0x00, 0x02), /* ORIGINATOR_ID */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.withdraw_attr = BGP_ATTR_ORIGINATOR_ID,
	},
	{
		.name = "cluster-list-treat-as-withdraw-ebgp",
		.desc = "CLUSTER_LIST with treat-as-withdraw 10, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x80, 0x0a, 0x04, 0x0a, 0x00, 0x00, 0x02), /* CLUSTER_LIST */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.withdraw_attr = BGP_ATTR_CLUSTER_LIST,
	},
	{
		.name = "originator-id-discard-ebgp",
		.desc = "ORIGINATOR_ID with discard 9, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x80, 0x09, 0x04, 0x0a, 0x00, 0x00, 0x02), /* ORIGINATOR_ID */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.discard_attr = BGP_ATTR_ORIGINATOR_ID,
	},
	/*
	 * A configured discard/treat-as-withdraw wins over the RFC 7606
	 * handling of a malformed attribute, since its value is never used.
	 */
	{
		.name = "local-pref-len-3-discard-ebgp-oad",
		.desc = "LOCAL_PREF length 3 with discard 5, eBGP-OAD",
		.sort = BGP_PEER_EBGP,
		.sub_sort = BGP_PEER_EBGP_OAD,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x05, 0x03, 0x00, 0x00, 0x00),	    /* LOCAL_PREF, len 3 */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.discard_attr = BGP_ATTR_LOCAL_PREF,
	},
	{
		.name = "atomic-aggregate-len-1-treat-as-withdraw-ebgp",
		.desc = "ATOMIC_AGGREGATE length 1 with treat-as-withdraw 6, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0x40, 0x06, 0x01, 0x00),		    /* ATOMIC_AGGR, len 1 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.withdraw_attr = BGP_ATTR_ATOMIC_AGGREGATE,
	},
	{
		.name = "aggregator-len-5-treat-as-withdraw-ebgp",
		.desc = "AGGREGATOR length 5 with treat-as-withdraw 7, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0xc0, 0x07, 0x05, 0x00, 0x00, 0xfd, 0xe9, /* AGGREGATOR, len 5 */
			  0x0a),
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.withdraw_attr = BGP_ATTR_AGGREGATOR,
	},
	{
		.name = "community-len-0-discard-ebgp",
		.desc = "COMMUNITIES length 0 with discard 8, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0xc0, 0x08, 0x00),			    /* COMMUNITIES, len 0 */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.discard_attr = BGP_ATTR_COMMUNITIES,
	},
	{
		.name = "large-community-len-0-discard-ebgp",
		.desc = "LARGE_COMMUNITIES length 0 with discard 32, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0xc0, 0x20, 0x00),			    /* LARGE_COMM, len 0 */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.discard_attr = BGP_ATTR_LARGE_COMMUNITIES,
	},
	{
		.name = "ipv6-ext-community-len-0-discard-ebgp",
		.desc = "IPV6_EXT_COMMUNITIES length 0 with discard 25, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	    /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02, /* NEXT_HOP */
			  0xc0, 0x19, 0x00),			    /* IPV6_EXT_COMM, len 0 */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.discard_attr = BGP_ATTR_IPV6_EXT_COMMUNITIES,
	},
	/*
	 * Attributes that can't be discarded/treat-as-withdraw for this peer
	 * are parsed as usual, even if the configuration is set, e.g. left
	 * over after the peer changed from eBGP to iBGP.
	 */
	{
		.name = "mp-reach-treat-as-withdraw-ebgp",
		.desc = "MP_REACH_NLRI with treat-as-withdraw 14 is not withdrawn, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,			  /* ORIGIN igp */
			  0x40, 0x02, 0x06,				  /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,		  /* AS_SEQ 65001 */
			  0x80, 0x0e, 0x1c, 0x00, 0x02, 0x01, 0x10,	  /* MP_REACH */
			  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, /* nexthop */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, /* reserved */
			  0x30, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01),	  /* 2001:db8:1::/48 */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.withdraw_attr = BGP_ATTR_MP_REACH_NLRI,
	},
	{
		.name = "originator-id-treat-as-withdraw-ibgp",
		.desc = "ORIGINATOR_ID with treat-as-withdraw 9 is not withdrawn, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	     /* AS_SEQ 65000 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64,  /* LOCAL_PREF */
			  0x80, 0x09, 0x04, 0x0a, 0x00, 0x00, 0x02), /* ORIGINATOR_ID */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.withdraw_attr = BGP_ATTR_ORIGINATOR_ID,
	},
	{
		.name = "local-pref-discard-ibgp",
		.desc = "LOCAL_PREF with discard 5 is not discarded, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	     /* AS_SEQ 65000 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64), /* LOCAL_PREF */
		.expect = BGP_ATTR_PARSE_PROCEED,
		.discard_attr = BGP_ATTR_LOCAL_PREF,
	},
	{
		.name = "otc-zero-discard-ebgp",
		.desc = "OTC 0 with discard 35 is still treat-as-withdraw, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = true,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		     /* ORIGIN igp */
			  0x40, 0x02, 0x06,			     /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,	     /* AS_SEQ 65001 */
			  0x40, 0x03, 0x04, 0x0a, 0x00, 0x00, 0x02,  /* NEXT_HOP */
			  0xc0, 0x23, 0x04, 0x00, 0x00, 0x00, 0x00), /* OTC 0 */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.discard_attr = BGP_ATTR_OTC,
	},
	{
		.name = "community-treat-as-withdraw-then-mp-reach-ebgp",
		.desc = "COMMUNITIES with treat-as-withdraw 8 before MP_REACH_NLRI still parses its NLRI, eBGP",
		.sort = BGP_PEER_EBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,				 /* ORIGIN igp */
			  0x40, 0x02, 0x06,					 /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,			 /* AS_SEQ 65001 */
			  0xc0, 0x08, 0x04, 0xfc, 0x00, 0x00, 0x7b,		 /* COMMUNITIES */
			  0x80, 0x0e, 0x1e, 0x00, 0x02, 0x01, 0x10,		 /* MP_REACH */
			  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,	 /* nexthop */
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,	 /* reserved */
			  0x40, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00), /* NLRI */
		.expect = BGP_ATTR_PARSE_WITHDRAW,
		.mp_update_len = 9,
		.withdraw_attr = BGP_ATTR_COMMUNITIES,
	},
	{
		.name = "originator-id-len-3-treat-as-withdraw-mp-unreach-ibgp",
		.desc = "malformed ORIGINATOR_ID with treat-as-withdraw 9, MP_UNREACH_NLRI only, iBGP",
		.sort = BGP_PEER_IBGP,
		.sub_sort = 0,
		.has_nlri = false,
		ATTR_DATA(0x40, 0x01, 0x01, 0x00,		    /* ORIGIN igp */
			  0x40, 0x02, 0x06,			    /* AS_PATH */
			  0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8,	    /* AS_SEQ 65000 */
			  0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64, /* LOCAL_PREF */
			  0x80, 0x09, 0x03, 0x0a, 0x00, 0x00,	    /* ORIGINATOR_ID, len 3 */
			  0x80, 0x0f, 0x07, 0x00, 0x01, 0x01,	    /* MP_UNREACH */
			  0x18, 0x0a, 0x01, 0x02),		    /* 10.1.2.0/24 */
		.expect = BGP_ATTR_PARSE_ERROR,
		.withdraw_attr = BGP_ATTR_ORIGINATOR_ID,
	},
};

static const char *parse_ret_str(enum bgp_attr_parse_ret ret)
{
	switch (ret) {
	case BGP_ATTR_PARSE_PROCEED:
		return "PROCEED";
	case BGP_ATTR_PARSE_ERROR:
		return "ERROR";
	case BGP_ATTR_PARSE_WITHDRAW:
		return "WITHDRAW";
	case BGP_ATTR_PARSE_ERROR_NOTIFYPLS:
		return "ERROR_NOTIFYPLS";
	case BGP_ATTR_PARSE_MISSING_MANDATORY:
		return "MISSING_MANDATORY";
	}
	return "UNKNOWN";
}

static void print_hex(const char *label, const uint8_t *data, size_t len)
{
	size_t i;

	printf("  %-9s", label);
	for (i = 0; i < len; i++) {
		if (i && !(i % 16))
			printf("\n           ");
		printf(" %02x", data[i]);
	}
	printf("\n");
}

/* Print the octets bgp_attr_parse() is about to be handed, and how many. */
static void print_data(const uint8_t *data, size_t len)
{
	printf("  len:      %zu\n", len);
	print_hex("data:", data, len);
}

/*
 * Re-advertise attr to peer the way an UPDATE would, and return the flags
 * octet bgp_packet_attribute() wrote for attribute type, or -1 if absent.
 */
static int encoded_flags(struct peer *peer, struct attr *attr, uint8_t type)
{
	struct stream *s = stream_new(BGP_MAX_PACKET_SIZE);
	size_t len, i = 0;
	int ret = -1;

	len = bgp_packet_attribute(NULL, peer, s, attr, NULL, NULL, AFI_IP, SAFI_UNICAST, NULL,
				   NULL, NULL, 0, NULL, false, 0, NULL, NULL, false);

	while (i + 3 <= len) {
		uint8_t flags = stream_getc_from(s, i);

		if (stream_getc_from(s, i + 1) == type) {
			ret = flags;
			break;
		}

		if (CHECK_FLAG(flags, BGP_ATTR_FLAG_EXTLEN))
			i += 4 + stream_getw_from(s, i + 2);
		else
			i += 3 + stream_getc_from(s, i + 2);
	}

	stream_free(s);
	return ret;
}

static void parse_test(struct peer *peer, const struct attr_test *t)
{
	struct attr attr = {};
	struct bgp_nlri mp_update = {};
	struct bgp_nlri mp_withdraw = {};
	enum bgp_attr_parse_ret ret;
	int oldfailed = failed;

	printf("%s: %s\n", t->name, t->desc);

	peer->sort = t->sort;
	peer->sub_sort = t->sub_sort;
	peer->as = (t->sort == BGP_PEER_EBGP) ? 65001 : 65000;

	/*
	 * bgp_attr_aspath_check() calls peer_sort(), which *recomputes*
	 * peer->sort from local_as/as_type rather than reading it back.
	 * Without these two fields peer_calc_sort() takes its "local_as == 0"
	 * branch and forces BGP_PEER_INTERNAL, quietly discarding the sort
	 * the case asked for and skipping the eBGP-only AS_PATH checks.
	 */
	peer->local_as = 65000;
	peer->as_type = AS_SPECIFIED;
	assert(peer_sort(peer) == t->sort);

	stream_reset(peer->connection->curr);
	stream_write(peer->connection->curr, t->data, t->len);
	stream_set_getp(peer->connection->curr, 0);

	print_data(t->data, t->len);

	if (t->as2)
		UNSET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);
	if (t->withdraw_attr)
		peer->withdraw_attrs[t->withdraw_attr] = true;
	if (t->discard_attr)
		peer->discard_attrs[t->discard_attr] = true;

	ret = bgp_attr_parse(peer->connection, &attr, t->len, &mp_update, &mp_withdraw,
			     t->has_nlri);

	SET_FLAG(peer->cap, PEER_CAP_AS4_RCV | PEER_CAP_AS4_ADV);
	if (t->withdraw_attr)
		peer->withdraw_attrs[t->withdraw_attr] = false;
	if (t->discard_attr)
		peer->discard_attrs[t->discard_attr] = false;

	printf("  got:      %s\n", parse_ret_str(ret));
	printf("  expected: %s\n", parse_ret_str(t->expect));

	if (ret != t->expect)
		failed++;

	if (t->transit) {
		struct transit *transit = bgp_attr_get_transit(&attr);

		print_hex("transit:", transit ? transit->val : NULL,
			  transit ? (size_t)transit->length : 0);
		print_hex("expected:", t->transit, t->transit_len);

		if (!transit || (size_t)transit->length != t->transit_len ||
		    memcmp(transit->val, t->transit, t->transit_len))
			failed++;
	}

	if (t->mp_update_len) {
		printf("  mp_reach: %u\n", mp_update.nlri ? mp_update.length : 0);
		printf("  expected: %u\n", t->mp_update_len);

		if (!mp_update.nlri || mp_update.length != t->mp_update_len)
			failed++;
	}

	if (t->out_type) {
		int flags = encoded_flags(peer, &attr, t->out_type);

		printf("  flags:    0x%02x\n", flags);
		printf("  expected: 0x%02x\n", t->out_flags);

		if (flags != t->out_flags)
			failed++;
	}

	if (tty)
		printf("%s", (failed > oldfailed) ? VT100_RED "failed!" VT100_RESET
						  : VT100_GREEN "OK" VT100_RESET);
	else
		printf("%s", (failed > oldfailed) ? "failed!" : "OK");
	printf("\n\n");

	bgp_attr_unintern_sub(&attr);
}

static struct bgp *bgp;
static as_t asn = 65000;

/*
 * SAFI_UNREACH: an invalid ORIGIN before an MP_REACH_NLRI makes the UPDATE
 * treat-as-withdraw, so the NLRI reach the SAFI reader with attr == NULL but
 * mp_withdraw == false. The reader must withdraw a route installed earlier
 * rather than skip it, even though the NLRI carries a valid Reporter TLV.
 *
 * MP_REACH_NLRI value: AFI 1, SAFI 81, no next hop, reserved, then one NLRI:
 * NLRI Length 16, 10.99.0.1/32, Reporter TLV (10.0.0.2, AS 65001).
 */
static const uint8_t unreach_update[] = {
	0x40, 0x01, 0x01, 0x00,				/* ORIGIN igp */
	0x40, 0x02, 0x06,				/* AS_PATH */
	0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,		/* AS_SEQ 65001 */
	0x80, 0x0e, 0x17, 0x00, 0x01, 0x51, 0x00, 0x00, /* MP_REACH, no nexthop */
	0x00, 0x10, 0x20, 0x0a, 0x63, 0x00, 0x01,	/* NLRI 10.99.0.1/32 */
	0x01, 0x00, 0x08, 0x0a, 0x00, 0x00, 0x02,	/* Reporter 10.0.0.2 */
	0x00, 0x00, 0xfd, 0xe9,				/* Reporter AS 65001 */
};

static const uint8_t unreach_update_bad_origin[] = {
	0x40, 0x01, 0x01, 0x05,				/* ORIGIN invalid */
	0x40, 0x02, 0x06,				/* AS_PATH */
	0x02, 0x01, 0x00, 0x00, 0xfd, 0xe9,		/* AS_SEQ 65001 */
	0x80, 0x0e, 0x17, 0x00, 0x01, 0x51, 0x00, 0x00, /* MP_REACH, no nexthop */
	0x00, 0x10, 0x20, 0x0a, 0x63, 0x00, 0x01,	/* NLRI 10.99.0.1/32 */
	0x01, 0x00, 0x08, 0x0a, 0x00, 0x00, 0x02,	/* Reporter 10.0.0.2 */
	0x00, 0x00, 0xfd, 0xe9,				/* Reporter AS 65001 */
};

/* Parse an UPDATE and hand MP_REACH_NLRI on as bgp_update_receive() does */
static enum bgp_attr_parse_ret unreach_receive(struct peer *peer, const uint8_t *data, size_t len)
{
	struct attr attr = {};
	struct bgp_nlri mp_update = {};
	struct bgp_nlri mp_withdraw = {};
	enum bgp_attr_parse_ret ret;

	stream_reset(peer->connection->curr);
	stream_write(peer->connection->curr, data, len);
	stream_set_getp(peer->connection->curr, 0);

	ret = bgp_attr_parse(peer->connection, &attr, len, &mp_update, &mp_withdraw, false);
	if ((ret == BGP_ATTR_PARSE_PROCEED || ret == BGP_ATTR_PARSE_WITHDRAW) && mp_update.nlri)
		bgp_nlri_parse(peer, ret == BGP_ATTR_PARSE_WITHDRAW ? NULL : &attr, &mp_update,
			       false);

	bgp_attr_unintern_sub(&attr);

	return ret;
}

static bool unreach_installed(struct peer *peer, const struct prefix *p)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	bool found = false;

	dest = bgp_node_lookup(peer->bgp->rib[AFI_IP][SAFI_UNREACH], p);
	if (!dest)
		return false;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->peer == peer && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			found = true;

	bgp_dest_unlock_node(dest);

	return found;
}

static void unreach_withdraw_test(struct peer *peer)
{
	struct prefix p;
	enum bgp_attr_parse_ret ret;
	bool installed;
	int oldfailed = failed;

	printf("%s: %s\n", "withdraw-then-mp-reach-unreach-ebgp",
	       "invalid ORIGIN before a SAFI_UNREACH MP_REACH_NLRI withdraws the route, eBGP");

	peer->sort = BGP_PEER_EBGP;
	peer->sub_sort = 0;
	peer->as = 65001;
	UNSET_FLAG(peer->bgp->flags, BGP_FLAG_EBGP_REQUIRES_POLICY);
	str2prefix("10.99.0.1/32", &p);

	ret = unreach_receive(peer, unreach_update, sizeof(unreach_update));
	installed = unreach_installed(peer, &p);
	printf("  valid:    %s, %s\n", parse_ret_str(ret), installed ? "installed" : "missing");
	if (ret != BGP_ATTR_PARSE_PROCEED || !installed)
		failed++;

	ret = unreach_receive(peer, unreach_update_bad_origin, sizeof(unreach_update_bad_origin));
	installed = unreach_installed(peer, &p);
	printf("  invalid:  %s, %s\n", parse_ret_str(ret), installed ? "installed" : "withdrawn");
	if (ret != BGP_ATTR_PARSE_WITHDRAW || installed)
		failed++;

	if (tty)
		printf("%s", (failed > oldfailed) ? VT100_RED "failed!" VT100_RESET
						  : VT100_GREEN "OK" VT100_RESET);
	else
		printf("%s", (failed > oldfailed) ? "failed!" : "OK");
	printf("\n\n");
}

int main(void)
{
	struct peer *peer;
	size_t i;
	int afi, safi;

	qobj_init();
	cmd_init(0);
	bgp_vty_init();
	master = event_master_create("test attr parse");
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_attr_init();
	bgp_labels_init();
	/*
	 * community_parse() looks every community up in the alias hash, so a
	 * case carrying a well-formed COMMUNITIES attribute crashes on a NULL
	 * hash without this -- exactly as bgp_init() sets it up in bgpd.
	 */
	bgp_community_alias_init();

	if (fileno(stdout) >= 0)
		tty = isatty(fileno(stdout));

	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		return -1;

	peer = peer_create_accept(bgp, NULL);
	peer->host = (char *)"foo";
	peer->connection = bgp_peer_connection_new(peer, NULL, UNKNOWN);
	peer->connection->status = Established;
	peer->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);

	/* AS_PATH blobs carry 4-octet ASNs */
	SET_FLAG(peer->cap, PEER_CAP_AS4_RCV);
	SET_FLAG(peer->cap, PEER_CAP_AS4_ADV);

	/* re-advertised COMMUNITIES are only encoded with send-community */
	SET_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_SEND_COMMUNITY);

	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
			peer->afc[afi][safi] = 1;
			peer->afc_adv[afi][safi] = 1;
		}

	for (i = 0; i < array_size(attr_tests); i++)
		parse_test(peer, &attr_tests[i]);

	unreach_withdraw_test(peer);

	printf("failures: %d\n", failed);
	return failed;
}
