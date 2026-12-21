// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP-LS Link NLRI decoding test
 *
 * Checks that a Link NLRI without Link Descriptor TLVs is decoded and encoded
 * back unchanged (RFC 9552 Section 5.2.2: "it is valid to advertise a BGP-LS
 * Link NLRI without any of these identifiers"), also when another NLRI
 * follows it in the same UPDATE, and that a Link Descriptor TLV running past
 * the end of its NLRI is still refused.
 */

#include <zebra.h>

#include "privs.h"
#include "stream.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_ls_nlri.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

static int failed;

/* clang-format off */
/* Node Descriptors sub-TLVs: AS 65000, then IS-IS system ID 1920.0000.0001 */
#define ROUTER_1                                                                                  \
	0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfd, 0xe8,                                           \
	0x02, 0x03, 0x00, 0x06, 0x19, 0x20, 0x00, 0x00, 0x00, 0x01

/* Node Descriptors sub-TLVs: AS 65000, then IS-IS system ID 1920.0000.0002 */
#define ROUTER_2                                                                                  \
	0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfd, 0xe8,                                           \
	0x02, 0x03, 0x00, 0x06, 0x19, 0x20, 0x00, 0x00, 0x00, 0x02

/* Node Descriptors sub-TLVs: AS 65000, then the pseudonode 1920.0000.0001.02 */
#define PSEUDONODE                                                                                \
	0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfd, 0xe8,                                           \
	0x02, 0x03, 0x00, 0x07, 0x19, 0x20, 0x00, 0x00, 0x00, 0x01, 0x02

#define LOCAL_ROUTER_1	 0x01, 0x00, 0x00, 0x12, ROUTER_1
#define LOCAL_ROUTER_2	 0x01, 0x00, 0x00, 0x12, ROUTER_2
#define REMOTE_ROUTER_2	 0x01, 0x01, 0x00, 0x12, ROUTER_2
#define LOCAL_PSEUDONODE 0x01, 0x00, 0x00, 0x13, PSEUDONODE

/* Protocol-ID IS-IS Level 2, Identifier 0 */
#define ISIS_L2_HDR 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00

/* Node NLRI for router 1920.0000.0002 */
#define NODE_2 0x00, 0x01, 0x00, 0x1f, ISIS_L2_HDR, LOCAL_ROUTER_2

/* A point-to-point link between two routers, no Link Descriptor TLVs */
#define LINK_NO_DESC 0x00, 0x02, 0x00, 0x35, ISIS_L2_HDR, LOCAL_ROUTER_1, REMOTE_ROUTER_2

static const uint8_t link_no_desc[] = { LINK_NO_DESC };

/* The pseudonode's half of a LAN (RFC 9552 Section 5.10), no descriptors */
static const uint8_t link_pseudonode[] = {
	0x00, 0x02, 0x00, 0x36, ISIS_L2_HDR, LOCAL_PSEUDONODE, REMOTE_ROUTER_2,
};

/* The same two routers, with IPv4 interface and neighbor addresses */
static const uint8_t link_ipv4_desc[] = {
	0x00, 0x02, 0x00, 0x45, ISIS_L2_HDR, LOCAL_ROUTER_1, REMOTE_ROUTER_2,
	0x01, 0x03, 0x00, 0x04, 0x0a, 0x00, 0x00, 0x01, /* IPv4 interface 10.0.0.1 */
	0x01, 0x04, 0x00, 0x04, 0x0a, 0x00, 0x00, 0x02, /* IPv4 neighbor 10.0.0.2 */
};

/* A link of a non-default topology: its only Link Descriptor TLV is MT-ID 2 */
static const uint8_t link_mt_only[] = {
	0x00, 0x02, 0x00, 0x3b, ISIS_L2_HDR, LOCAL_ROUTER_1, REMOTE_ROUTER_2,
	0x01, 0x07, 0x00, 0x02, 0x00, 0x02,
};

/* A Link NLRI without descriptors and a Node NLRI, as one MP_REACH_NLRI carries them */
static const uint8_t link_then_node[] = { LINK_NO_DESC, NODE_2 };

/*
 * A Link Descriptor TLV (of a type bgpd does not know) that claims 8 octets
 * of value where its NLRI holds 4: it runs into the Node NLRI that follows.
 */
static const uint8_t link_overrun[] = {
	0x00, 0x02, 0x00, 0x3d, ISIS_L2_HDR, LOCAL_ROUTER_1, REMOTE_ROUTER_2,
	0xff, 0xf0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
	NODE_2,
};

/* clang-format on */

struct test_case {
	const char *name;
	const char *desc;
	const uint8_t *wire;
	size_t len;
};

/* Each is one Link NLRI that bgpd decodes and encodes back unchanged */
static const struct test_case tests[] = {
	{
		"link-no-desc",
		"Link NLRI without Link Descriptor TLVs is decoded and encoded back",
		link_no_desc,
		sizeof(link_no_desc),
	},
	{
		"link-pseudonode",
		"Pseudonode Link NLRI without Link Descriptor TLVs is decoded and encoded back",
		link_pseudonode,
		sizeof(link_pseudonode),
	},
	{
		"link-ipv4-desc",
		"Link NLRI with IPv4 Link Descriptor TLVs is decoded and encoded back",
		link_ipv4_desc,
		sizeof(link_ipv4_desc),
	},
	{
		"link-mt-only",
		"Link NLRI whose only Link Descriptor TLV is MT-ID is decoded and encoded back",
		link_mt_only,
		sizeof(link_mt_only),
	},
};

static void dump(const char *what, const uint8_t *buf, size_t len)
{
	printf("  %s:", what);
	for (size_t i = 0; i < len; i++)
		printf(" %02x", buf[i]);
	printf("\n");
}

static void result(bool ok)
{
	printf("%s\n", ok ? "OK" : "failed");
	failed += !ok;
}

static struct bgp_ls_nlri *decode(const uint8_t *wire, size_t len, int *ret, size_t *left)
{
	struct bgp_ls_nlri *nlri = bgp_ls_nlri_alloc();
	struct stream *s = stream_new(len);

	stream_put(s, wire, len);
	*ret = bgp_ls_decode_nlri(s, nlri);
	*left = STREAM_READABLE(s);
	stream_free(s);
	return nlri;
}

static void run_test(const struct test_case *t)
{
	struct bgp_ls_nlri *nlri;
	struct stream *out = stream_new(256);
	size_t left;
	int ret;
	bool ok;

	printf("%s: %s\n", t->name, t->desc);

	nlri = decode(t->wire, t->len, &ret, &left);
	ok = ret == 0 && left == 0 && nlri->nlri_type == BGP_LS_NLRI_TYPE_LINK;
	if (!ok)
		printf("  decode returned %d with %zu octets left\n", ret, left);

	if (ok) {
		ret = bgp_ls_encode_nlri(out, nlri);
		ok = ret == (int)t->len && memcmp(STREAM_DATA(out), t->wire, t->len) == 0;
		if (!ok) {
			dump("expected", t->wire, t->len);
			dump("got     ", STREAM_DATA(out), stream_get_endp(out));
		}
	}

	result(ok);
	stream_free(out);
	bgp_ls_nlri_free(nlri);
}

/* Decode the NLRIs of one buffer in turn, as bgp_nlri_parse_ls() does */
static int decode_all(const uint8_t *wire, size_t len, enum bgp_ls_nlri_type *types, int max)
{
	struct stream *s = stream_new(len);
	int n = 0;

	stream_put(s, wire, len);
	while (STREAM_READABLE(s) > 0 && n < max) {
		struct bgp_ls_nlri *nlri = bgp_ls_nlri_alloc();
		int ret = bgp_ls_decode_nlri(s, nlri);

		types[n] = nlri->nlri_type;
		bgp_ls_nlri_free(nlri);
		if (ret < 0) {
			n = -1;
			break;
		}
		n++;
	}
	stream_free(s);
	return n;
}

static void run_then_node_test(void)
{
	enum bgp_ls_nlri_type types[4] = {};
	int n;

	printf("%s: %s\n", "link-no-desc-then-node",
	       "Link NLRI without descriptors ends where its length says, before the next NLRI");
	n = decode_all(link_then_node, sizeof(link_then_node), types, 4);
	if (n != 2)
		printf("  decoded %d NLRIs, expected 2\n", n);
	result(n == 2 && types[0] == BGP_LS_NLRI_TYPE_LINK && types[1] == BGP_LS_NLRI_TYPE_NODE);
}

static void run_overrun_test(void)
{
	enum bgp_ls_nlri_type types[4] = {};
	int n;

	printf("%s: %s\n", "link-overrun",
	       "Link Descriptor TLV running past the end of its NLRI is refused");
	n = decode_all(link_overrun, sizeof(link_overrun), types, 4);
	if (n >= 0)
		printf("  decoded %d NLRIs, expected a refusal\n", n);
	result(n < 0);
}

/*
 * A link without descriptors is one link: decoded twice it is the same NLRI.
 * It is not the link of the same two routers that has IPv4 descriptors.
 */
static void run_identity_test(void)
{
	struct bgp_ls_nlri *a, *b, *c;
	size_t left;
	int r1, r2, r3;
	bool ok;

	printf("%s: %s\n", "link-no-desc-identity",
	       "Link NLRI without descriptors is one link, apart from one with IPv4 descriptors");

	a = decode(link_no_desc, sizeof(link_no_desc), &r1, &left);
	b = decode(link_no_desc, sizeof(link_no_desc), &r2, &left);
	c = decode(link_ipv4_desc, sizeof(link_ipv4_desc), &r3, &left);

	ok = r1 == 0 && r2 == 0 && r3 == 0;
	ok = ok && bgp_ls_nlri_cmp(a, b) == 0 && bgp_ls_nlri_hash_cmp(a, b) == 0 &&
	     bgp_ls_nlri_hash_key(a) == bgp_ls_nlri_hash_key(b);
	ok = ok && bgp_ls_nlri_cmp(a, c) != 0 && bgp_ls_nlri_hash_cmp(a, c) != 0;

	result(ok);
	bgp_ls_nlri_free(a);
	bgp_ls_nlri_free(b);
	bgp_ls_nlri_free(c);
}

int main(void)
{
	for (size_t i = 0; i < array_size(tests); i++)
		run_test(&tests[i]);
	run_then_node_test();
	run_overrun_test();
	run_identity_test();

	printf("failures: %d\n", failed);
	return failed;
}
