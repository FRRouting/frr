// SPDX-License-Identifier: GPL-2.0-or-later
/* Verify the BGP UPDATE carried in a BMP Route Monitoring message. */
#include <zebra.h>
#include "privs.h"
#include "stream.h"
#include "pullwr.h"

static struct stream *message;

static void capture(struct stream *s)
{
	/* bmp_monitor writes the BMP header followed by the BGP message. */
	stream_free(message);
	message = stream_dup(s);
}

#define pullwr_write_stream(writer, s) capture(s)
#include "bgpd/bgp_bmp.c"
#undef pullwr_write_stream

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static void check_route(struct peer *peer, struct attr *attr, afi_t afi, uint32_t id,
			bool negotiated, bool locrib)
{
	struct bmp bmp = {};
	struct prefix p;
	uint8_t type = locrib ? BMP_PEER_TYPE_LOC_RIB_INSTANCE : BMP_PEER_TYPE_GLOBAL_INSTANCE;
	bool encoded = negotiated && !locrib;
	size_t pos, end;

	assert(str2prefix(afi == AFI_IP ? "192.0.2.0/24" : "2001:db8::/48", &p));
	peer->af_cap[afi][SAFI_UNICAST] = PEER_CAP_ADDPATH_AF_RX_ADV;
	if (negotiated)
		SET_FLAG(peer->af_cap[afi][SAFI_UNICAST], PEER_CAP_ADDPATH_AF_TX_RCV);

	bmp_monitor(&bmp, peer, 0, type, &p, NULL, attr, NULL, afi, SAFI_UNICAST, monotime(NULL),
		    NULL, 0, id);
	assert(message);
	end = stream_get_endp(message);
	assert(stream_getw_from(message, 16) == end);
	pos = BGP_HEADER_SIZE + BGP_UNFEASIBLE_LEN;
	if (afi == AFI_IP && !attr) {
		assert(stream_getw_from(message, BGP_HEADER_SIZE) == end - pos - 2);
		end -= 2; /* Empty attributes after the withdrawn NLRI. */
	} else {
		size_t attrs = stream_getw_from(message, pos);

		pos += 2;
		if (afi == AFI_IP)
			pos += attrs;
		else {
			/* Find MP_REACH or MP_UNREACH and skip its AFI/SAFI. */
			uint8_t target = attr ? BGP_ATTR_MP_REACH_NLRI : BGP_ATTR_MP_UNREACH_NLRI;

			assert(pos + attrs == end);
			while (pos < end) {
				uint8_t flags = stream_getc_from(message, pos++);
				uint8_t code = stream_getc_from(message, pos++);
				bool wide = CHECK_FLAG(flags, BGP_ATTR_FLAG_EXTLEN);
				size_t len = wide ? stream_getw_from(message, pos)
						  : stream_getc_from(message, pos);

				pos += wide ? 2 : 1;
				if (code == target) {
					assert(pos + len == end);
					pos += 3;
					if (attr)
						pos += stream_getc_from(message, pos) + 2;
					break;
				}
				pos += len;
			}
		}
	}
	assert(end == pos + (encoded ? 4 : 0) + 1 + PSIZE(p.prefixlen));
	if (encoded) {
		assert(stream_getl_from(message, pos) == id);
		pos += 4;
	}
	assert(stream_getc_from(message, pos++) == p.prefixlen);
	assert(memcmp(message->data + pos, &p.u.prefix, PSIZE(p.prefixlen)) == 0);
	stream_free(message);
	message = NULL;
}

/* The same peer can supply several paths for one prefix. The lower ID
 * comes last in Adj-RIB-In and is absent from the post-policy view.
 */
static void check_sync(struct peer *peer, struct attr *attr)
{
	struct bmp_targets bt = {};
	struct bmp bmp = {
		.targets = &bt, .sync_bgp = peer->bgp, .syncafi = AFI_IP, .syncsafi = SAFI_UNICAST
	};
	struct bgp_table **rib = &peer->bgp->rib[AFI_IP][SAFI_UNICAST];
	struct bgp_path_info pi = {
		.peer = peer, .attr = attr, .flags = BGP_PATH_VALID, .addpath_rx_id = 9
	};
	struct bgp_adj_in low = { .peer = peer, .attr = attr, .addpath_rx_id = 0 };
	struct bgp_adj_in high = { .peer = peer, .attr = attr, .addpath_rx_id = 9, .next = &low };
	struct bgp_dest *dest;

	bt.afimon[AFI_IP][SAFI_UNICAST] = BMP_MON_PREPOLICY | BMP_MON_POSTPOLICY;
	peer->connection->status = Established;
	qobj_init();
	QOBJ_REG(peer, peer);
	peer->af_cap[AFI_IP][SAFI_UNICAST] = PEER_CAP_ADDPATH_AF_RX_ADV |
					     PEER_CAP_ADDPATH_AF_TX_RCV;
	*rib = bgp_table_init(peer->bgp, AFI_IP, SAFI_UNICAST);
	assert(str2prefix("192.0.2.0/24", &bmp.syncpos));
	dest = bgp_node_get(*rib, &bmp.syncpos);
	dest->adj_in = &high;
	dest->info = &pi;

	assert(bmp_wrsync(&bmp, NULL));
	assert(bmp.syncpathid == 0 && bmp.cnt_update == 1);
	assert(bmp_wrsync(&bmp, NULL));
	assert(bmp.syncpathid == 9 && bmp.cnt_update == 3);

	/* Path 9 is still valid when path 0 is withdrawn. The two events
	 * must remain distinct even if another update for path 0 arrives.
	 */
	bt.afimon[AFI_IP][SAFI_UNICAST] = BMP_MON_POSTPOLICY;
	bmp.afistate[AFI_IP][SAFI_UNICAST] = BMP_AFI_LIVE;
	bmp_session_init(&bt.sessions);
	bmp_session_add_tail(&bt.sessions, &bmp);
	bmp_rbtree_init(&bt.updhash);
	bmp_qlist_init(&bt.updlist);
	bmp.queuepos = bmp_process_one(&bt, &bt.updhash, &bt.updlist, peer->bgp, AFI_IP,
				       SAFI_UNICAST, dest, peer, 0);
	assert(bmp.queuepos);
	assert(bmp_process_one(&bt, &bt.updhash, &bt.updlist, peer->bgp, AFI_IP, SAFI_UNICAST,
			       dest, peer, 9));
	assert(!bmp_process_one(&bt, &bt.updhash, &bt.updlist, peer->bgp, AFI_IP, SAFI_UNICAST,
				dest, peer, 0));
	assert(bmp_wrqueue(&bmp, NULL));
	assert(stream_getw_from(message, BGP_HEADER_SIZE) == 8);
	assert(stream_getl_from(message, BGP_HEADER_SIZE + BGP_UNFEASIBLE_LEN) == 0);
	assert(bmp_wrqueue(&bmp, NULL));
	assert(stream_getw_from(message, BGP_HEADER_SIZE) == 0);
	assert(stream_getl_from(message, stream_get_endp(message) - 8) == 9);
	assert(!bmp.queuepos);

	bmp_session_del(&bt.sessions, &bmp);
	bmp_session_fini(&bt.sessions);
	bmp_rbtree_fini(&bt.updhash);
	bmp_qlist_fini(&bt.updlist);
	QOBJ_UNREG(peer);
	qobj_finish();
	stream_free(message);
	message = NULL;
	dest->adj_in = NULL;
	dest->info = NULL;
	bgp_dest_unlock_node(dest);
	bgp_table_finish(rib);
}

int main(void)
{
	static struct bgp bgp;
	static struct peer_connection conn;
	static struct peer peer;
	struct attr attr;

	peer.bgp = &bgp;
	peer.connection = &conn;
	aspath_init();
	bgp_attr_default_set(&attr, &bgp, BGP_ORIGIN_IGP);
	for (int i = 0; i < 2; i++) {
		afi_t afi = i ? AFI_IP6 : AFI_IP;

		for (int j = 0; j < 2; j++) {
			struct attr *a = j ? &attr : NULL;

			check_route(&peer, a, afi, 0, false, false);
			check_route(&peer, a, afi, 0, true, false);
			check_route(&peer, a, afi, 0x12345678, true, false);
			check_route(&peer, a, afi, 0x12345678, true, true);
		}
	}
	check_sync(&peer, &attr);
	aspath_unintern(&attr.aspath);
	aspath_finish();
	puts("BMP ADD-PATH: OK");
	return 0;
}
