// SPDX-License-Identifier: GPL-2.0-or-later
/* Exercise the real BMP queues and pull-driven writer after an encoding skip. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <zebra.h>
#include "privs.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_bmp.c"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static void finish(struct event *event)
{
	bool *done = EVENT_ARG(event);

	*done = true;
}

static void write_error(struct bmp *bmp, struct pullwr *writer, bool eof)
{
	assert(!"unexpected BMP socket error");
}

static void run_queue(uint8_t mode, bool syncing)
{
	struct bgp bgp = {};
	struct peer peer = {};
	struct peer_connection connection = {};
	struct bmp_targets targets = {};
	struct bmp bmp = { .targets = &targets, .state = BMP_Run, .syncafi = AFI_MAX };
	struct bgp_path_info paths[2] = {};
	struct bgp_adj_in adjin[2] = {};
	struct bgp_dest *dests[2];
	struct attr small = {}, large;
	struct community community = { .size = UINT16_MAX / 4 + 1 };
	struct event *timer = NULL;
	struct event event;
	struct bgp_table *table;
	bool done = false;
	int sockets[2];
	char host[] = "bmp-queue-unit";
	char name[] = "BMP queue unit";
	unsigned int reports = 0,
		     expected = mode == (BMP_MON_PREPOLICY | BMP_MON_POSTPOLICY) ? 2 : 1;
	uint8_t received[4096];
	ssize_t size;
	size_t offset = 0, pending = 0, kernel_pending;
	uint64_t written;

	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
	master = event_master_create(NULL);
	bgp.as = 65001;
	bgp.name_pretty = name;
	bgp.peer = list_new();
	listnode_add(bgp.peer, &peer);
	bgp.router_id.s_addr = htonl(0xc0000201);
	peer.bgp = &bgp;
	peer.connection = &connection;
	peer.sort = BGP_PEER_EBGP;
	peer.local_as = 65001;
	peer.as = 65002;
	peer.as_type = AS_SPECIFIED;
	peer.host = host;
	peer.remote_id.s_addr = htonl(0xc0000202);
	connection.peer = &peer;
	connection.status = Established;
	connection.su.sa.sa_family = AF_INET;
	peer.afc_nego[AFI_IP][SAFI_UNICAST] = 1;
	SET_FLAG(peer.af_flags[AFI_IP][SAFI_UNICAST],
		 PEER_FLAG_SEND_COMMUNITY | PEER_FLAG_SOFT_RECONFIG);
	QOBJ_REG((&peer), peer);
	if (mode == BMP_MON_LOC_RIB)
		bgp.peer_self = &peer;
	bmp_rbtree_init(&targets.updhash);
	bmp_qlist_init(&targets.updlist);
	bmp_rbtree_init(&targets.locupdhash);
	bmp_qlist_init(&targets.locupdlist);
	targets.bgp = &bgp;
	targets.afimon[AFI_IP][SAFI_UNICAST] = mode;
	bmp.afistate[AFI_IP][SAFI_UNICAST] = syncing ? BMP_AFI_SYNC : BMP_AFI_LIVE;
	if (syncing) {
		bmp.syncafi = AFI_IP;
		bmp.syncsafi = SAFI_UNICAST;
		bmp.sync_bgp = &bgp;
		bmp.syncpos.family = AF_INET;
		targets.bgp_request_sync[AFI_IP][SAFI_UNICAST] = true;
		expected *= 2; /* The valid route followed by End-of-RIB. */
	}
	bmp.pullwr = pullwr_new(master, sockets[0], &bmp, bmp_wrfill, write_error);
	table = bgp_table_init(&bgp, AFI_IP, SAFI_UNICAST);
	bgp.rib[AFI_IP][SAFI_UNICAST] = table;
	small.origin = BGP_ORIGIN_IGP;
	small.aspath = aspath_str2aspath("65002", ASNOTATION_PLAIN);
	bgp_attr_set(&small, BGP_ATTR_ORIGIN);
	bgp_attr_set(&small, BGP_ATTR_AS_PATH);
	bgp_attr_set(&small, BGP_ATTR_NEXT_HOP);
	large = small;
	bgp_attr_set_community(&large, &community);
	for (unsigned int i = 0; i < 2; i++) {
		struct prefix prefix;
		struct bmp_queue_entry *entry;

		assert(str2prefix(i ? "203.0.113.2/32" : "203.0.113.1/32", &prefix));
		dests[i] = bgp_node_get(table, &prefix);
		paths[i].peer = &peer;
		paths[i].attr = i ? &small : &large;
		paths[i].net = dests[i];
		paths[i].flags = BGP_PATH_SELECTED | BGP_PATH_VALID;
		bgp_dest_set_bgp_path_info(dests[i], &paths[i]);
		adjin[i].peer = &peer;
		adjin[i].attr = paths[i].attr;
		dests[i]->adj_in = &adjin[i];
		if (syncing)
			continue;
		entry = XCALLOC(MTYPE_BMP_QUEUE, sizeof(*entry));
		prefix_copy(&entry->p, &prefix);
		entry->peerid = peer.qobj_node.nid;
		entry->afi = AFI_IP;
		entry->safi = SAFI_UNICAST;
		entry->refcount = 1;
		if (mode == BMP_MON_LOC_RIB) {
			bmp_rbtree_add(&targets.locupdhash, entry);
			bmp_qlist_add_tail(&targets.locupdlist, entry);
			if (!i)
				bmp.locrib_queuepos = entry;
		} else {
			bmp_rbtree_add(&targets.updhash, entry);
			bmp_qlist_add_tail(&targets.updlist, entry);
			if (!i)
				bmp.queuepos = entry;
		}
	}
	/* No further updates or unrelated wakeups may rescue a stalled queue. */
	pullwr_bump(bmp.pullwr);
	event_add_timer_msec(master, finish, &done, 1000, &timer);
	while (!done && event_fetch(master, &event)) {
		event_call(&event);
		pullwr_stats(bmp.pullwr, &written, &pending, &kernel_pending);
		if (bmp.cnt_update == expected && !pending)
			break;
	}
	event_cancel(&timer);
	assert(!pending);
	assert(!bmp.queuepos && !bmp.locrib_queuepos);
	assert(bmp.cnt_update == expected);
	assert(bmp.afistate[AFI_IP][SAFI_UNICAST] == BMP_AFI_LIVE);
	size = recv(sockets[1], received, sizeof(received), MSG_DONTWAIT);
	assert(size > 0);
	while (offset < (size_t)size) {
		uint32_t length;

		assert(offset + 6 <= (size_t)size);
		assert(received[offset] == BMP_VERSION_3);
		memcpy(&length, received + offset + 1, sizeof(length));
		length = ntohl(length);
		assert(length >= 6 && offset + length <= (size_t)size);
		assert(received[offset + 5] == BMP_TYPE_ROUTE_MONITORING);
		offset += length;
		reports++;
	}
	assert(reports == expected);
	pullwr_del(bmp.pullwr);
	close(sockets[0]);
	close(sockets[1]);
	for (unsigned int i = 0; i < 2; i++) {
		dests[i]->adj_in = NULL;
		bgp_dest_set_bgp_path_info(dests[i], NULL);
		bgp_dest_unlock_node(dests[i]);
	}
	bgp_table_finish(&table);
	aspath_free(small.aspath);
	QOBJ_UNREG((&peer));
	list_delete(&bgp.peer);
	event_master_free(master);
}

int main(void)
{
	qobj_init();
	bgp_attr_init();
	for (unsigned int syncing = 0; syncing < 2; syncing++) {
		run_queue(BMP_MON_POSTPOLICY, syncing);
		run_queue(BMP_MON_PREPOLICY, syncing);
		run_queue(BMP_MON_POSTPOLICY | BMP_MON_PREPOLICY, syncing);
		run_queue(BMP_MON_LOC_RIB, syncing);
	}
	puts("BMP queue progress after encoding skip: OK");
	return 0;
}
