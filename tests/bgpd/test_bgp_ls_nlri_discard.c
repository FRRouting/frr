// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP-LS NLRI discard test
 *
 * Checks that a BGP-LS NLRI that can be skipped, because its type is unknown
 * or its contents are malformed, does not stop the other NLRIs of the same
 * UPDATE from being processed (RFC 9552 section 8.2.2). A broken NLRI header
 * is still an error.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "privs.h"
#include "qobj.h"
#include "stream.h"
#include "vrf.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_ls_nlri.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_vty.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

static const struct test_case {
	const char *name;
	const char *desc;
	/* put a valid Node NLRI before and after the data */
	bool before;
	bool after;
	uint8_t data[17];
	size_t len;
	int ret;
	/* NLRIs that must have been processed */
	size_t count;
} tests[] = {
	{
		.name = "valid",
		.desc = "two Node NLRIs are processed",
		.before = true,
		.after = true,
		.ret = BGP_NLRI_PARSE_OK,
		.count = 2,
	},
	{
		.name = "unknown-type",
		.desc = "an unknown NLRI type is skipped",
		.before = true,
		.after = true,
		.data = { 0xff, 0x00, 0x00, 0x03, 0xaa, 0xbb, 0xcc },
		.len = 7,
		.ret = BGP_NLRI_PARSE_OK,
		.count = 2,
	},
	{
		.name = "unknown-type-last",
		.desc = "an unknown NLRI type at the end is skipped",
		.before = true,
		.data = { 0xff, 0x00, 0x00, 0x00 },
		.len = 4,
		.ret = BGP_NLRI_PARSE_OK,
		.count = 1,
	},
	{
		.name = "bad-protocol",
		.desc = "a Node NLRI with a reserved Protocol-ID is skipped",
		.after = true,
		.data = { 0x00, 0x01, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			  0x00, 0x01, 0x00, 0x00, 0x00 },
		.len = 17,
		.ret = BGP_NLRI_PARSE_OK,
		.count = 1,
	},
	{
		.name = "bad-descriptor",
		.desc = "a Node NLRI whose descriptor overruns it is skipped",
		.after = true,
		.data = { 0x00, 0x01, 0x00, 0x0d, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			  0x00, 0x01, 0x00, 0x00, 0x08 },
		.len = 17,
		.ret = BGP_NLRI_PARSE_OK,
		.count = 1,
	},
	{
		.name = "truncated-header",
		.desc = "a truncated NLRI header is an error",
		.before = true,
		.data = { 0x00, 0x01, 0x00 },
		.len = 3,
		.ret = BGP_NLRI_PARSE_ERROR,
		.count = 1,
	},
	{
		.name = "length-overrun",
		.desc = "an NLRI length past the end is an error",
		.before = true,
		.data = { 0xff, 0x00, 0x00, 0x04, 0xaa, 0xbb, 0xcc },
		.len = 7,
		.ret = BGP_NLRI_PARSE_ERROR,
		.count = 1,
	},
};

/* Node NLRI, IS-IS L2, AS 65001, every call uses a new IGP Router-ID */
static void put_node_nlri(struct stream *s)
{
	static uint8_t id;

	stream_putw(s, BGP_LS_NLRI_TYPE_NODE);
	stream_putw(s, 31);
	stream_putc(s, BGP_LS_PROTO_ISIS_L2);
	stream_putq(s, 0); /* Identifier */
	stream_putw(s, BGP_LS_TLV_LOCAL_NODE_DESC);
	stream_putw(s, 18);
	stream_putw(s, BGP_LS_TLV_AS_NUMBER);
	stream_putw(s, 4);
	stream_putl(s, 65001);
	stream_putw(s, BGP_LS_TLV_IGP_ROUTER_ID);
	stream_putw(s, 6);
	stream_putl(s, 0);
	stream_putc(s, 0);
	stream_putc(s, ++id);
}

static void run_test(struct peer *peer, const struct test_case *t)
{
	struct bgp_ls_nlri_hash_head *hash = &peer->bgp->ls_info->nlri_hash;
	struct bgp_nlri packet = {
		.afi = AFI_BGP_LS,
		.safi = SAFI_BGP_LS,
	};
	struct stream *s = stream_new(BGP_MAX_PACKET_SIZE);
	size_t before = bgp_ls_nlri_hash_count(hash);
	size_t count;
	int ret;

	printf("%s: %s\n", t->name, t->desc);

	if (t->before)
		put_node_nlri(s);
	stream_put(s, t->data, t->len);
	if (t->after)
		put_node_nlri(s);

	packet.nlri = STREAM_DATA(s);
	packet.length = stream_get_endp(s);

	/* No attributes: the NLRIs are withdrawn */
	ret = bgp_nlri_parse_ls(peer, NULL, &packet);
	count = bgp_ls_nlri_hash_count(hash) - before;
	stream_free(s);

	if (ret != t->ret || count != t->count) {
		printf("ret %d, expected %d; %zu NLRIs, expected %zu\n", ret, t->ret, count,
		       t->count);
		printf("failed\n");
		failed++;
	} else
		printf("OK\n");
}

int main(void)
{
	struct bgp *bgp;
	struct peer *peer;
	as_t asn = 65001;

	qobj_init();
	cmd_init(0);
	bgp_vty_init();
	master = event_master_create("test bgp ls nlri discard");
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_attr_init();
	bgp_labels_init();

	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		return -1;

	peer = peer_create_accept(bgp, NULL);
	peer->host = (char *)"foo";

	for (size_t i = 0; i < array_size(tests); i++)
		run_test(peer, &tests[i]);

	printf("failures: %d\n", failed);
	return failed;
}
