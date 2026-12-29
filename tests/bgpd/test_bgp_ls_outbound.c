// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP-LS attribute discard must preserve encodable Link-State NLRIs. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <zebra.h>
#include "qobj.h"
#include "vty.h"
#include "hash.h"
#include "memory.h"
#include "stream.h"
#include "privs.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_ls_nlri.h"
#include "bgpd/bgp_memory.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;
static struct bgp *bgp;
static int failed;

static void check(bool ok, const char *description)
{
	if (!ok) {
		fprintf(stderr, "failed: %s\n", description);
		failed++;
	}
}

static void init_peer(struct peer *peer, as_t asn, unsigned int limit)
{
	memset(peer, 0, sizeof(*peer));
	peer->bgp = bgp;
	peer->as = asn;
	peer->local_as = bgp->as;
	peer->sort = BGP_PEER_EBGP;
	peer->host = (char *)"outbound-unit";
	peer->max_packet_size = limit;
	SET_FLAG(peer->cap, PEER_CAP_AS4_ADV | PEER_CAP_AS4_RCV);
}

static struct attr *make_attr(unsigned int srlgs, bool long_path)
{
	struct attr attr = {};
	struct bgp_ls_attr *ls = bgp_ls_attr_alloc();
	struct attr *owner;
	char path[7000] = {};

	ls->igp_metric_len = 2;
	ls->igp_metric = 10;
	SET_FLAG(ls->present_tlvs, BGP_LS_ATTR_IGP_METRIC_BIT | BGP_LS_ATTR_SRLG_BIT);
	ls->srlg_count = srlgs;
	ls->srlg_values = XCALLOC(MTYPE_BGP_LS_ATTR, srlgs * sizeof(uint32_t));
	for (unsigned int i = 0; i < srlgs; i++)
		ls->srlg_values[i] = i + 1;
	attr.origin = BGP_ORIGIN_IGP;
	if (long_path) {
		for (unsigned int i = 0; i < 1100; i++)
			strlcat(path, "65030 ", sizeof(path));
	} else
		strlcpy(path, "65030", sizeof(path));
	attr.aspath = aspath_str2aspath(path, ASNOTATION_PLAIN);
	attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
	assert(inet_pton(AF_INET, "192.0.2.1", &attr.mp_nexthop_global_in) == 1);
	bgp_attr_set(&attr, BGP_ATTR_ORIGIN);
	bgp_attr_set(&attr, BGP_ATTR_AS_PATH);
	bgp_attr_set_ls_attr(&attr, ls);
	owner = bgp_attr_intern(&attr);
	assert(owner && bgp_attr_get_ls_attr(owner));
	bgp_ls_attr_free(ls);
	return owner;
}

/* Read wire fields independently of the encoder's size estimates. */
static const uint8_t *find_attr(const struct stream *s, size_t start, size_t end, uint8_t type,
				size_t *length)
{
	const uint8_t *data = STREAM_DATA(s);

	while (start + 3 <= end) {
		uint8_t flags = data[start];
		uint8_t code = data[start + 1];
		size_t header = flags & BGP_ATTR_FLAG_EXTLEN ? 4 : 3;
		size_t len;

		assert(start + header <= end);
		len = data[start + 2];
		if (header == 4)
			len = (len << 8) | data[start + 3];
		assert(start + header + len <= end);
		if (code == type) {
			*length = len;
			return data + start + header;
		}
		start += header + len;
	}
	assert(start == end);
	return NULL;
}


static void partial_rollback(void)
{
	struct peer peer;
	struct attr *owner = make_attr(16383, false);
	struct attr_extra *extra = owner->extra;
	struct bgp_ls_attr *ls = bgp_attr_get_ls_attr(owner);
	unsigned long refs = ls->refcnt;
	struct stream *s = stream_new_expandable(128);
	size_t len = 0, attrlen = 0;
	int before = failed;
	bool ok;

	puts("BGP-LS partial rollback");
	init_peer(&peer, 65020, 4096);
	ok = bgp_packet_attribute(NULL, &peer, s, owner, NULL, NULL, AFI_BGP_LS, SAFI_BGP_LS, NULL,
				  NULL, NULL, 0, NULL, false, 0, NULL, NULL, false, &len);
	check(ok && len == stream_get_endp(s) && len > 0, "common attributes survive LS failure");
	if (ok) {
		check(find_attr(s, 0, len, BGP_ATTR_ORIGIN, &attrlen) != NULL, "ORIGIN remains");
		check(find_attr(s, 0, len, BGP_ATTR_LINK_STATE, &attrlen) == NULL,
		      "partially written LS attribute is removed");
	}
	check(owner->extra == extra && bgp_attr_get_ls_attr(owner) == ls &&
		      bgp_attr_exists(owner, BGP_ATTR_LINK_STATE) && ls->refcnt == refs,
	      "shared LS attribute and references are unchanged");
	stream_free(s);
	bgp_attr_unintern(&owner);
	puts(failed == before ? "OK" : "failed");
}


/* A previous oversized encoding must not increase withdrawal packet limits. */
static void withdrawals_after_growth(struct update_subgroup *subgroup, struct bgp_table *table,
				     struct peer *source, struct attr *attr,
				     const struct bgp_ls_nlri *template, size_t nlri_len)
{
	enum { ROUTES = 160 };
	struct bgp_dest *dests[ROUTES];
	struct bgp_path_info paths[ROUTES] = {};
	struct bgp_ls_nlri nlris[ROUTES];
	struct prefix prefix = { .family = AF_UNSPEC, .prefixlen = 32 };
	struct bpacket *packet;
	unsigned int withdrawn = 0, packets = 0;

	check(stream_get_size(subgroup->work) >
		      subgroup->update_group->conf->max_packet_size + BGP_MAX_PACKET_SIZE_OVERFLOW,
	      "working stream has grown beyond the old allocation");
	for (unsigned int i = 0; i < ROUTES; i++) {
		prefix.u.val32[0] = i + 100;
		dests[i] = bgp_afi_node_get(table, AFI_BGP_LS, SAFI_BGP_LS, &prefix, NULL);
		nlris[i] = *template;
		nlris[i].nlri_data.link.local_node.asn = 65100 + i;
		dests[i]->ls_nlri = &nlris[i];
		paths[i].lock = 1;
		paths[i].net = dests[i];
		paths[i].peer = source;
		assert(bgp_adj_out_set_subgroup(dests[i], subgroup, attr, &paths[i]));
	}
	while (bgp_adv_fifo_first(&subgroup->sync->update)) {
		packet = subgroup_update_packet(subgroup);
		assert(packet && packet->buffer);
		check(stream_get_endp(packet->buffer) <=
			      subgroup->update_group->conf->max_packet_size,
		      "normal UPDATE after growth respects peer limit");
	}
	for (unsigned int i = 0; i < ROUTES; i++)
		bgp_adj_out_unset_subgroup(dests[i], subgroup, 0);
	while (bgp_adv_fifo_first(&subgroup->sync->withdraw)) {
		const uint8_t *mp;
		size_t len = 0, end;

		packet = subgroup_withdraw_packet(subgroup);
		assert(packet && packet->buffer);
		end = 23 + stream_getw_from(packet->buffer, 21);
		check(stream_get_endp(packet->buffer) <=
				      subgroup->update_group->conf->max_packet_size &&
			      stream_get_endp(packet->buffer) ==
				      stream_getw_from(packet->buffer, 16),
		      "withdrawal after growth respects peer limit and wire length");
		mp = find_attr(packet->buffer, 23, end, BGP_ATTR_MP_UNREACH_NLRI, &len);
		check(mp && len >= 3 && (len - 3) % nlri_len == 0,
		      "withdrawal carries complete Link-State NLRIs");
		if (mp && len >= 3)
			withdrawn += (len - 3) / nlri_len;
		packets++;
	}
	check(packets > 1 && withdrawn == ROUTES, "withdrawals split across packets without loss");
	for (unsigned int i = 0; i < ROUTES; i++) {
		check(paths[i].lock == 1, "withdrawn path ownership is balanced");
		dests[i]->ls_nlri = NULL;
		bgp_dest_unlock_node(dests[i]);
	}
}

static size_t packet_case(const char *name, unsigned int limit, unsigned int srlgs,
			  bool advertised, bool long_path, bool expect_ls)
{
	struct peer peer, source;
	struct update_group group = {};
	struct update_subgroup subgroup = {};
	struct bgp_synchronize sync = {};
	struct bgp_path_info path = {};
	struct bgp_ls_nlri nlri = { .nlri_type = BGP_LS_NLRI_TYPE_LINK };
	struct bgp_ls_link_nlri *link = &nlri.nlri_data.link;
	struct prefix prefix = { .family = AF_UNSPEC, .prefixlen = 32 };
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct attr *small = make_attr(1, false);
	struct attr *owner = make_attr(srlgs, long_path);
	struct attr_extra *extra = owner->extra;
	struct bgp_ls_attr *ls = bgp_attr_get_ls_attr(owner);
	struct bpacket *packet;
	struct stream *wire_nlri = stream_new(512);
	size_t result = 0, attrlen = 0;
	int before = failed;

	puts(name);
	init_peer(&peer, 65020, limit);
	init_peer(&source, 65030, 65535);
	link->protocol_id = BGP_LS_PROTO_OSPFV2;
	link->local_node.present_tlvs = BGP_LS_NODE_DESC_AS_BIT | BGP_LS_NODE_DESC_IGP_ROUTER_BIT;
	link->local_node.asn = 65010;
	link->local_node.igp_router_id_len = 4;
	assert(inet_pton(AF_INET, "192.0.2.1", &link->local_node.igp_router_id.ospf) == 1);
	link->remote_node = link->local_node;
	assert(inet_pton(AF_INET, "192.0.2.2", &link->remote_node.igp_router_id.ospf) == 1);
	link->link_desc.present_tlvs = BGP_LS_LINK_DESC_IPV4_INTF_BIT |
				       BGP_LS_LINK_DESC_IPV4_NEIGH_BIT;
	assert(inet_pton(AF_INET, "192.0.2.1", &link->link_desc.ipv4_intf_addr) == 1);
	assert(inet_pton(AF_INET, "192.0.2.2", &link->link_desc.ipv4_neigh_addr) == 1);
	assert(bgp_ls_encode_nlri(wire_nlri, &nlri) > 0);
	check(stream_get_endp(wire_nlri) ==
		      BGP_LS_NLRI_TYPE_SIZE + BGP_LS_NLRI_LENGTH_SIZE + bgp_ls_nlri_size(&nlri),
	      "NLRI wire-size estimate matches actual encoding");
	group.bgp = bgp;
	group.conf = &peer;
	group.afi = AFI_BGP_LS;
	group.safi = SAFI_BGP_LS;
	subgroup.update_group = &group;
	subgroup.sync = &sync;
	subgroup.work = stream_new_expandable(limit);
	subgroup.scratch = stream_new(limit);
	subgroup.hash = hash_create(bgp_advertise_attr_hash_key, bgp_advertise_attr_hash_cmp,
				    "LS unit");
	TAILQ_INIT(&subgroup.adjq);
	LIST_INIT(&subgroup.peers);
	bgp_adv_fifo_init(&sync.update);
	bgp_adv_fifo_init(&sync.withdraw);
	bpacket_queue_init(&subgroup.pkt_queue);
	bpacket_queue_add(&subgroup.pkt_queue, NULL, NULL);
	prefix.u.val32[0] = 1;
	table = bgp_table_init(bgp, AFI_BGP_LS, SAFI_BGP_LS);
	dest = bgp_afi_node_get(table, AFI_BGP_LS, SAFI_BGP_LS, &prefix, NULL);
	dest->ls_nlri = &nlri;
	path.lock = 1;
	path.net = dest;
	path.peer = &source;
	if (advertised) {
		assert(bgp_adj_out_set_subgroup(dest, &subgroup, small, &path));
		assert(subgroup_update_packet(&subgroup));
	}
	assert(bgp_adj_out_set_subgroup(dest, &subgroup, owner, &path));
	packet = subgroup_update_packet(&subgroup);
	if (long_path && !advertised)
		check(!packet && subgroup.scount == 0, "irreducible new route is suppressed");
	else {
		check(packet && packet->buffer, "UPDATE is queued");
		if (packet && packet->buffer) {
			struct stream *s = packet->buffer;
			const uint8_t *mp;
			size_t start = 23 + stream_getw_from(s, 19);
			size_t end = start + stream_getw_from(s, start - 2);

			result = stream_get_endp(s);
			check(result <= limit && result == stream_getw_from(s, 16) && end == result,
			      "complete UPDATE respects peer limit and wire lengths");
			mp = find_attr(s, start, end,
				       long_path ? BGP_ATTR_MP_UNREACH_NLRI
						 : BGP_ATTR_MP_REACH_NLRI,
				       &attrlen);
			check(mp != NULL,
			      long_path ? "previous route is withdrawn" : "NLRI is preserved");
			if (mp) {
				size_t skip = long_path ? 3 : 5 + mp[3];

				check(attrlen == skip + stream_get_endp(wire_nlri) &&
					      memcmp(mp + skip, STREAM_DATA(wire_nlri),
						     stream_get_endp(wire_nlri)) == 0,
				      "queued UPDATE carries the original Link-State NLRI");
			}
			check((find_attr(s, start, end, BGP_ATTR_LINK_STATE, &attrlen) != NULL) ==
				      expect_ls,
			      "LS attribute presence matches available wire budget");
		}
	}
	check(owner->extra == extra && bgp_attr_get_ls_attr(owner) == ls &&
		      bgp_attr_exists(owner, BGP_ATTR_LINK_STATE),
	      "shared input attribute remains intact");
	assert(bgp_adj_out_set_subgroup(dest, &subgroup, small, &path));
	packet = subgroup_update_packet(&subgroup);
	check(packet && packet->buffer && subgroup.scount == 1, "small replacement recovers");
	if (packet && packet->buffer) {
		size_t end = 23 + stream_getw_from(packet->buffer, 21);

		check(find_attr(packet->buffer, 23, end, BGP_ATTR_LINK_STATE, &attrlen) != NULL,
		      "recovery includes the small LS attribute");
	}
	if (strcmp(name, "BGP-LS withdrawals after growth") == 0)
		withdrawals_after_growth(&subgroup, table, &source, small, &nlri,
					 stream_get_endp(wire_nlri));
	bgp_adj_out_unset_subgroup(dest, &subgroup, 0);
	subgroup_withdraw_packet(&subgroup);
	check(path.lock == 1 && subgroup.scount == 0, "queue and path ownership remain balanced");
	bgp_attr_unintern(&owner);
	bgp_attr_unintern(&small);
	bpacket_queue_cleanup(&subgroup.pkt_queue);
	hash_clean_and_free(&subgroup.hash, NULL);
	stream_free(subgroup.work);
	stream_free(subgroup.scratch);
	stream_free(wire_nlri);
	dest->ls_nlri = NULL;
	bgp_dest_unlock_node(dest);
	bgp_table_finish(&table);
	puts(failed == before ? "OK" : "failed");
	return result;
}

int main(void)
{
	as_t asn = 65010;
	size_t full;

	qobj_init();
	cmd_init(0);
	bgp_vty_init();
	master = event_master_create("BGP-LS outbound unit");
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	vrf_init(NULL, NULL, NULL, NULL);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	bgp_attr_init();
	assert(bgp_get(&bgp, &asn, NULL, BGP_INSTANCE_TYPE_DEFAULT, NULL, ASNOTATION_PLAIN) >= 0);
	bgp->default_subgroup_pkt_queue_max = 100;
	partial_rollback();
	full = packet_case("BGP-LS extended control", 65535, 1125, false, false, true);
	assert(full > 4096 && full < 5120);
	packet_case("BGP-LS extended growth", 65535, 1600, false, false, true);
	packet_case("BGP-LS legacy discard", 4096, 1125, false, false, false);
	packet_case("BGP-LS exact fit", full, 1125, false, false, true);
	packet_case("BGP-LS one byte over", full - 1, 1125, false, false, false);
	packet_case("BGP-LS working buffer discard", 4096, 1600, false, false, false);
	packet_case("BGP-LS withdrawals after growth", 4096, 1600, false, false, false);
	packet_case("BGP-LS advertised replacement", 4096, 1125, true, false, false);
	packet_case("BGP-LS irreducible new route", 4096, 1125, false, true, false);
	packet_case("BGP-LS irreducible replacement", 4096, 1125, true, true, false);
	printf("failures: %d\n", failed);
	return failed;
}
