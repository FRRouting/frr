// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP-LS NLRI withdraw test
 *
 * Checks that a withdrawn BGP-LS NLRI which was never installed does not
 * leave an interned NLRI (and its allocated ID) behind in the NLRI hash.
 */

#include <zebra.h>

#include "qobj.h"
#include "vty.h"
#include "stream.h"
#include "privs.h"
#include "memory.h"
#include "vrf.h"
#include "command.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_ls.h"
#include "bgpd/bgp_ls_nlri.h"
#include "bgpd/bgp_label.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

#define WITHDRAWN_NLRIS 100

/*
 * Node NLRI (RFC 9552 section 5.2) for an OSPFv2 router with the given
 * router ID:
 *
 *   NLRI Type 1, length 21
 *   Protocol-ID 3 (OSPFv2), Identifier 0
 *   Local Node Descriptors TLV (256), length 8
 *     IGP Router-ID sub-TLV (515), length 4
 */
#define NODE_NLRI_LEN 25

static void make_node_nlri(uint8_t buf[NODE_NLRI_LEN], uint32_t router_id)
{
	static const uint8_t hdr[] = { 0x00, 0x01, 0x00, 0x15, 0x03, 0x00, 0x00,
				       0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
				       0x00, 0x00, 0x08, 0x02, 0x03, 0x00, 0x04 };

	memcpy(buf, hdr, sizeof(hdr));
	router_id = htonl(router_id);
	memcpy(buf + sizeof(hdr), &router_id, sizeof(router_id));
}

static size_t ls_nlri_count(struct bgp *bgp)
{
	return bgp_ls_nlri_hash_count(&bgp->ls_info->nlri_hash);
}

static void parse_ls(struct peer *peer, uint8_t *nlri, size_t len, struct attr *attr, int *ret)
{
	struct bgp_nlri packet = {
		.afi = AFI_BGP_LS,
		.safi = SAFI_BGP_LS,
		.nlri = nlri,
		.length = len,
	};

	*ret = bgp_nlri_parse_ls(peer, attr, &packet);
}

/* Number of BGP-LS paths from this peer that are not marked as removed */
static unsigned int live_paths(struct bgp *bgp, struct peer *peer)
{
	struct bgp_table *table = bgp->rib[AFI_BGP_LS][SAFI_BGP_LS];
	struct bgp_dest *dest;
	struct bgp_path_info *bpi;
	unsigned int count = 0;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest))
		for (bpi = bgp_dest_get_bgp_path_info(dest); bpi; bpi = bpi->next)
			if (bpi->peer == peer && !CHECK_FLAG(bpi->flags, BGP_PATH_REMOVED))
				count++;

	return count;
}

static void test_withdraw_unknown(struct bgp *bgp, struct peer *peer)
{
	uint8_t nlri[NODE_NLRI_LEN];
	size_t before, after;
	int ret;
	bool ok = true;

	printf("withdraw-unknown: withdrawing NLRIs that were never installed leaves nothing behind\n");

	before = ls_nlri_count(bgp);
	for (uint32_t i = 1; i <= WITHDRAWN_NLRIS; i++) {
		make_node_nlri(nlri, i);
		parse_ls(peer, nlri, sizeof(nlri), NULL, &ret);
		if (ret != BGP_NLRI_PARSE_OK)
			ok = false;
	}
	after = ls_nlri_count(bgp);

	if (!ok || after != before) {
		printf("  parse failed=%d, NLRIs in hash: %zu before, %zu after %d withdrawals\n",
		       !ok, before, after, WITHDRAWN_NLRIS);
		failed++;
	}
	printf("%s\n", (ok && after == before) ? "OK" : "failed");
}

static void test_withdraw_repeated(struct bgp *bgp, struct peer *peer)
{
	uint8_t nlri[NODE_NLRI_LEN];
	size_t before, after;
	int ret;
	bool ok = true;

	printf("withdraw-repeated: withdrawing the same unknown NLRI again leaves nothing behind\n");

	before = ls_nlri_count(bgp);
	make_node_nlri(nlri, 0x0a000001);
	for (int i = 0; i < 5; i++) {
		parse_ls(peer, nlri, sizeof(nlri), NULL, &ret);
		if (ret != BGP_NLRI_PARSE_OK)
			ok = false;
	}
	after = ls_nlri_count(bgp);

	if (!ok || after != before) {
		printf("  parse failed=%d, NLRIs in hash: %zu before, %zu after\n", !ok, before,
		       after);
		failed++;
	}
	printf("%s\n", (ok && after == before) ? "OK" : "failed");
}

static void test_update_then_withdraw(struct bgp *bgp, struct peer *peer)
{
	uint8_t nlri[NODE_NLRI_LEN];
	struct attr attr = {};
	size_t before, after_update, after_repeat;
	int ret;
	bool ok = true;

	printf("update-known: advertising the same NLRI repeatedly keeps a single entry\n");

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_INCOMPLETE);
	attr.nexthop.s_addr = htonl(0x0a000001);
	SET_FLAG(attr.flag, ATTR_FLAG_BIT(BGP_ATTR_NEXT_HOP));

	before = ls_nlri_count(bgp);
	make_node_nlri(nlri, 0x0a000063);
	parse_ls(peer, nlri, sizeof(nlri), &attr, &ret);
	ok = ret == BGP_NLRI_PARSE_OK;
	after_update = ls_nlri_count(bgp);
	for (int i = 0; i < 3; i++) {
		parse_ls(peer, nlri, sizeof(nlri), &attr, &ret);
		if (ret != BGP_NLRI_PARSE_OK)
			ok = false;
	}
	after_repeat = ls_nlri_count(bgp);

	if (!ok || after_update != before + 1 || after_repeat != before + 1) {
		printf("  parse failed=%d, NLRIs in hash: %zu before, %zu after update, %zu after repeats\n",
		       !ok, before, after_update, after_repeat);
		failed++;
	}
	printf("%s\n",
	       (ok && after_update == before + 1 && after_repeat == before + 1) ? "OK" : "failed");
	bgp_attr_flush(&attr);
}

static void test_withdraw_known(struct bgp *bgp, struct peer *peer)
{
	uint8_t nlri[NODE_NLRI_LEN];
	struct attr attr = {};
	unsigned int before, installed, after_withdraw;
	int ret;
	bool ok;

	printf("withdraw-known: withdrawing an installed NLRI still removes its path\n");

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_INCOMPLETE);
	attr.nexthop.s_addr = htonl(0x0a000001);
	SET_FLAG(attr.flag, ATTR_FLAG_BIT(BGP_ATTR_NEXT_HOP));

	before = live_paths(bgp, peer);
	make_node_nlri(nlri, 0x0a0000c8);
	parse_ls(peer, nlri, sizeof(nlri), &attr, &ret);
	ok = ret == BGP_NLRI_PARSE_OK;
	installed = live_paths(bgp, peer);

	parse_ls(peer, nlri, sizeof(nlri), NULL, &ret);
	if (ret != BGP_NLRI_PARSE_OK)
		ok = false;
	after_withdraw = live_paths(bgp, peer);

	if (!ok || installed != before + 1 || after_withdraw != before) {
		printf("  parse failed=%d, live paths: %u before, %u after update, %u after withdraw\n",
		       !ok, before, installed, after_withdraw);
		failed++;
	}
	printf("%s\n",
	       (ok && installed == before + 1 && after_withdraw == before) ? "OK" : "failed");
	bgp_attr_flush(&attr);
}

static struct bgp *bgp;
static as_t asn = 100;

int main(void)
{
	struct peer *peer;
	int i, j;

	qobj_init();
	cmd_init(0);
	bgp_vty_init();
	master = event_master_create("test bgp ls withdraw");
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_attr_init();
	bgp_labels_init();

	if (bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) < 0)
		return -1;

	peer = peer_create_accept(bgp, NULL);
	peer->host = (char *)"foo";
	peer->connection->status = Established;
	peer->connection->curr = stream_new(BGP_MAX_PACKET_SIZE);

	for (i = AFI_IP; i < AFI_MAX; i++)
		for (j = SAFI_UNICAST; j < SAFI_MAX; j++) {
			peer->afc[i][j] = 1;
			peer->afc_adv[i][j] = 1;
		}

	test_withdraw_unknown(bgp, peer);
	test_withdraw_repeated(bgp, peer);
	test_update_then_withdraw(bgp, peer);
	test_withdraw_known(bgp, peer);

	printf("failures: %d\n", failed);
	return failed;
}
