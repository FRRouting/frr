// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Windows kernel interface for zebra, on top of the IP Helper API: routes.
 *
 * Copyright (C) 2026 Vincent Jardin <vjardin@free.fr>
 */

#include <zebra.h>

#ifdef _WIN32

#include "lib/prefix.h"
#include "lib/if.h"
#include "lib/nexthop.h"
#include "lib/nexthop_group.h"
#include "lib/vrf.h"
#include "lib/memory.h"
#include "lib/log.h"
#include "lib/lib_errors.h"
#include "lib/frr_pthread.h"

#include "zebra/kernel_win32.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_errors.h"
#include "zebra/debug.h"

DEFINE_MTYPE_STATIC(ZEBRA, WIN32_ROUTES, "Windows routes");

#define WIN32_PROTO_BABEL      ((NL_ROUTE_PROTOCOL)42)
#define WIN32_PROTO_SHARP      ((NL_ROUTE_PROTOCOL)194)
#define WIN32_PROTO_STATIC     ((NL_ROUTE_PROTOCOL)196)
#define WIN32_PROTO_OPENFABRIC ((NL_ROUTE_PROTOCOL)197)
#define WIN32_PROTO_FRR	       ((NL_ROUTE_PROTOCOL)200)

static NL_ROUTE_PROTOCOL win32_route_type2proto(int type)
{
	switch (type) {
	case ZEBRA_ROUTE_BGP:
		return MIB_IPPROTO_BGP;
	case ZEBRA_ROUTE_RIP:
	case ZEBRA_ROUTE_RIPNG:
		return MIB_IPPROTO_RIP;
	case ZEBRA_ROUTE_OSPF:
	case ZEBRA_ROUTE_OSPF6:
		return MIB_IPPROTO_OSPF;
	case ZEBRA_ROUTE_ISIS:
		return MIB_IPPROTO_IS_IS;
	case ZEBRA_ROUTE_EIGRP:
		return MIB_IPPROTO_EIGRP;
	case ZEBRA_ROUTE_BABEL:
		return WIN32_PROTO_BABEL;
	case ZEBRA_ROUTE_SHARP:
		return WIN32_PROTO_SHARP;
	case ZEBRA_ROUTE_STATIC:
		return WIN32_PROTO_STATIC;
	case ZEBRA_ROUTE_OPENFABRIC:
		return WIN32_PROTO_OPENFABRIC;
	default:
		return WIN32_PROTO_FRR;
	}
}

/* ZEBRA_ROUTE_KERNEL unless zebra installed the route. */
static int win32_route_proto2type(NL_ROUTE_PROTOCOL proto, int family)
{
	switch ((int)proto) {
	case MIB_IPPROTO_BGP:
		return ZEBRA_ROUTE_BGP;
	case MIB_IPPROTO_RIP:
		return family == AF_INET ? ZEBRA_ROUTE_RIP : ZEBRA_ROUTE_RIPNG;
	case MIB_IPPROTO_OSPF:
		return family == AF_INET ? ZEBRA_ROUTE_OSPF : ZEBRA_ROUTE_OSPF6;
	case MIB_IPPROTO_IS_IS:
		return ZEBRA_ROUTE_ISIS;
	case MIB_IPPROTO_EIGRP:
		return ZEBRA_ROUTE_EIGRP;
	case WIN32_PROTO_BABEL:
		return ZEBRA_ROUTE_BABEL;
	case WIN32_PROTO_SHARP:
		return ZEBRA_ROUTE_SHARP;
	case WIN32_PROTO_OPENFABRIC:
		return ZEBRA_ROUTE_OPENFABRIC;
	case WIN32_PROTO_STATIC:
	case WIN32_PROTO_FRR:
		return ZEBRA_ROUTE_STATIC;
	default:
		return ZEBRA_ROUTE_KERNEL;
	}
}

/* One next hop of a route of the system. */
struct win32_route {
	struct prefix p;
	int type; /* ZEBRA_ROUTE_KERNEL, or the protocol zebra installed it for */
	uint32_t metric;
	union g_addr gate; /* unspecified when the prefix is on-link */
	ifindex_t ifindex;
};

/*
 * The routes of the system zebra has been told about, sorted: next hops of
 * the same prefix and metric are next to each other and make one (multipath)
 * route. Windows only tells that its table changed, so the table is read
 * again and compared with this.
 */
static struct win32_route *win32_routes;
static size_t win32_route_count;
static struct win32_route *win32_self;
static size_t win32_self_count;

/* IPv6 next hops of IPv4 routes, each has an IPv4 link-local address */
static struct win32_gate {
	NET_IFINDEX ifindex;
	struct in6_addr ipv6;
	time_t probed;
} *win32_gates;
static uint32_t win32_gate_count;
static pthread_mutex_t win32_gate_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct event *t_win32_gates;

static bool win32_route_row(MIB_IPFORWARD_ROW2 *row, const struct prefix *p,
			    const struct nexthop *nexthop, int type);
static bool win32_route_row_same(const MIB_IPFORWARD_ROW2 *a, const MIB_IPFORWARD_ROW2 *b);

static int win32_route_group_cmp(const struct win32_route *a, const struct win32_route *b)
{
	int ret;

	ret = prefix_cmp(&a->p, &b->p);
	if (ret)
		return ret;

	ret = numcmp(a->type, b->type);
	if (ret)
		return ret;

	return numcmp(a->metric, b->metric);
}

static int win32_route_cmp(const void *va, const void *vb)
{
	const struct win32_route *a = va, *b = vb;
	int ret;

	ret = win32_route_group_cmp(a, b);
	if (ret)
		return ret;

	ret = memcmp(&a->gate, &b->gate, sizeof(a->gate));
	if (ret)
		return ret;

	return numcmp(a->ifindex, b->ifindex);
}

/* Number of next hops of the route starting at routes[at]. */
static size_t win32_route_group_len(const struct win32_route *routes, size_t count, size_t at)
{
	size_t len = 1;

	while (at + len < count && !win32_route_group_cmp(&routes[at], &routes[at + len]))
		len++;

	return len;
}

/*
 * Routes zebra wants from the system, as kernel routes. Not the ones
 * Windows derives from the interface addresses: the on-link prefix, the
 * host routes of the address and of the broadcast address, and the
 * multicast and link-local prefixes of every interface. zebra makes its
 * own connected and local routes out of the addresses.
 */
static bool win32_route_wanted(const MIB_IPFORWARD_ROW2 *row)
{
	return row->Protocol != MIB_IPPROTO_LOCAL && !row->Loopback;
}

/*
 * Windows adds the metric of the interface to the one of the route to rank
 * routes, that sum is the metric here, as "route print" shows it.
 */
static uint32_t win32_interface_metric(const MIB_IPINTERFACE_TABLE *interfaces,
				       const MIB_IPFORWARD_ROW2 *row)
{
	ULONG i;

	if (!interfaces)
		return 0;

	for (i = 0; i < interfaces->NumEntries; i++) {
		const MIB_IPINTERFACE_ROW *iface = &interfaces->Table[i];

		if (iface->InterfaceIndex == row->InterfaceIndex &&
		    iface->Family == row->DestinationPrefix.Prefix.si_family)
			return iface->Metric;
	}

	return 0;
}

static bool win32_route_convert(const MIB_IPFORWARD_ROW2 *row, uint32_t interface_metric,
				struct win32_route *route)
{
	const SOCKADDR_INET *dest = &row->DestinationPrefix.Prefix;

	/* padding included: these get compared */
	memset(route, 0, sizeof(*route));

	switch (dest->si_family) {
	case AF_INET:
		route->p.family = AF_INET;
		route->p.u.prefix4 = dest->Ipv4.sin_addr;
		route->gate.ipv4 = row->NextHop.Ipv4.sin_addr;
		break;
	case AF_INET6:
		route->p.family = AF_INET6;
		route->p.u.prefix6 = dest->Ipv6.sin6_addr;
		route->gate.ipv6 = row->NextHop.Ipv6.sin6_addr;
		break;
	default:
		return false;
	}
	route->p.prefixlen = row->DestinationPrefix.PrefixLength;
	route->type = win32_route_proto2type(row->Protocol, dest->si_family);
	if (route->type == ZEBRA_ROUTE_KERNEL)
		route->metric = row->Metric + interface_metric;
	route->ifindex = row->InterfaceIndex;

	return true;
}

static ifindex_t win32_loopback_ifindex(void)
{
	NET_LUID luid = { .Info.IfType = IF_TYPE_SOFTWARE_LOOPBACK };
	NET_IFINDEX ifindex;

	return ConvertInterfaceLuidToIndex(&luid, &ifindex) == ERROR_SUCCESS ? ifindex : 0;
}

static void win32_route_nexthop(const struct win32_route *route, struct nexthop *nexthop)
{
	nexthop->vrf_id = VRF_DEFAULT;
	if (route->ifindex == win32_loopback_ifindex()) {
		nexthop->type = NEXTHOP_TYPE_BLACKHOLE;
		nexthop->bh_type = BLACKHOLE_NULL;
		return;
	}
	nexthop->ifindex = route->ifindex;
	nexthop->type = NEXTHOP_TYPE_IFINDEX;

	if (route->p.family == AF_INET && route->gate.ipv4.s_addr != INADDR_ANY) {
		nexthop->type = NEXTHOP_TYPE_IPV4_IFINDEX;
		nexthop->gate.ipv4 = route->gate.ipv4;
	} else if (route->p.family == AF_INET6 && !IN6_IS_ADDR_UNSPECIFIED(&route->gate.ipv6)) {
		nexthop->type = NEXTHOP_TYPE_IPV6_IFINDEX;
		nexthop->gate.ipv6 = route->gate.ipv6;
	}
}

/* Give zebra a route of the system, with its "count" next hops. */
static void win32_route_add(const struct win32_route *route, size_t count, bool startup)
{
	afi_t afi = family2afi(route->p.family);
	struct nexthop_group ng = {};
	struct prefix p = route->p;
	struct route_entry *re;
	struct nexthop *nexthop;
	uint32_t flags = 0;
	size_t i;

	if (route->type != ZEBRA_ROUTE_KERNEL)
		flags = ZEBRA_FLAG_SELFROUTE;

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: %pFX %s metric %u, %zu nexthop(s)", __func__, &p,
			   zebra_route_string(route->type), route->metric, count);

	for (i = 0; i < count; i++) {
		nexthop = nexthop_new();
		win32_route_nexthop(&route[i], nexthop);
		nexthop_group_add_sorted(&ng, nexthop);
	}

	re = zebra_rib_route_entry_new(VRF_DEFAULT, route->type, 0, flags, 0, rt_table_main_id,
				       route->metric, 0, 0, 0);

	/* takes a copy of the next hops; replaces the route if it is known */
	rib_add_multipath(afi, SAFI_UNICAST, &p, NULL, re, &ng, startup, true);

	nexthops_free(ng.nexthop);
}

static void win32_route_delete(const struct win32_route *route)
{
	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: %pFX metric %u", __func__, &route->p, route->metric);

	rib_delete(family2afi(route->p.family), SAFI_UNICAST, VRF_DEFAULT, ZEBRA_ROUTE_KERNEL, 0,
		   0, &route->p, NULL, NULL, 0, rt_table_main_id, route->metric, 0, true);
}

static void win32_route_self_gone(const struct win32_route *route)
{
	afi_t afi = family2afi(route->p.family);
	struct route_table *table = zebra_vrf_table(afi, SAFI_UNICAST, VRF_DEFAULT);
	MIB_IPFORWARD_ROW2 row, fib_row;
	struct nexthop nexthop = {}, *nh = NULL;
	struct route_entry *fib;
	struct route_node *rn;

	if (!table)
		return;
	rn = srcdest_rnode_lookup(table, &route->p, NULL);
	if (!rn)
		return;

	fib = rib_dest_from_rnode(rn)->selected_fib;
	win32_route_nexthop(route, &nexthop);
	if (fib && CHECK_FLAG(fib->status, ROUTE_ENTRY_INSTALLED) &&
	    win32_route_type2proto(fib->type) == win32_route_type2proto(route->type) &&
	    win32_route_row(&row, &route->p, &nexthop, fib->type)) {
		for (ALL_NEXTHOPS(fib->nhe->nhg, nh)) {
			if (!CHECK_FLAG(nh->flags, NEXTHOP_FLAG_RECURSIVE) &&
			    CHECK_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE) &&
			    win32_route_row(&fib_row, &route->p, nh, fib->type) &&
			    win32_route_row_same(&row, &fib_row))
				break;
		}
	}

	if (nh) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %pFX nexthop %pNHs", __func__, &route->p, nh);
		rib_delete(afi, SAFI_UNICAST, VRF_DEFAULT, fib->type, fib->instance,
			   ZEBRA_FLAG_SELFROUTE, &route->p, NULL, nh, 0, fib->table, fib->metric,
			   fib->distance, true);
	}
	route_unlock_node(rn);
}

static bool win32_route_group_same(const struct win32_route *a, size_t alen,
				   const struct win32_route *b, size_t blen)
{
	size_t i;

	if (alen != blen)
		return false;

	for (i = 0; i < alen; i++) {
		if (win32_route_cmp(&a[i], &b[i]))
			return false;
	}

	return true;
}

static bool win32_route_dropped(const struct win32_route *route)
{
	struct interface *ifp = if_lookup_by_index(route->ifindex, VRF_DEFAULT);

	return !ifp || !if_is_up(ifp) ||
	       (route->p.family == AF_INET && !if_is_loopback(ifp) &&
		!if_has_connected_with_family(ifp, AF_INET));
}

void win32_route_sync(bool startup)
{
	MIB_IPINTERFACE_TABLE *interfaces = NULL;
	MIB_IPFORWARD_TABLE2 *table = NULL;
	struct win32_route *routes = NULL, *self = NULL;
	struct win32_route route;
	size_t count = 0, nself = 0;
	size_t o = 0, n = 0;
	DWORD rc;
	ULONG i;

	rc = GetIpForwardTable2(AF_UNSPEC, &table);
	if (rc != ERROR_SUCCESS) {
		flog_err(EC_LIB_SYSTEM_CALL, "Could not read routes: GetIpForwardTable2() error %lu",
			 rc);
		return;
	}

	/* for the interface metrics; routes keep their own metric without */
	if (GetIpInterfaceTable(AF_UNSPEC, &interfaces) != ERROR_SUCCESS)
		interfaces = NULL;

	if (table->NumEntries) {
		routes = XCALLOC(MTYPE_WIN32_ROUTES, table->NumEntries * sizeof(*routes));
		self = XCALLOC(MTYPE_WIN32_ROUTES, table->NumEntries * sizeof(*self));
	}

	for (i = 0; i < table->NumEntries; i++) {
		const MIB_IPFORWARD_ROW2 *row = &table->Table[i];

		if (!win32_route_wanted(row))
			continue;

		if (!win32_route_convert(row, win32_interface_metric(interfaces, row), &route))
			continue;

		/* zebra knows what it installed, except when it starts */
		if (route.type != ZEBRA_ROUTE_KERNEL)
			self[nself++] = route;
		else if (!win32_route_dropped(&route))
			routes[count++] = route;
	}

	FreeMibTable(table);
	if (interfaces)
		FreeMibTable(interfaces);

	if (count)
		qsort(routes, count, sizeof(*routes), win32_route_cmp);

	/* Both sorted the same way: walk them together, a route at a time. */
	while (o < win32_route_count || n < count) {
		size_t olen = 0, nlen = 0;
		int cmp;

		if (o < win32_route_count)
			olen = win32_route_group_len(win32_routes, win32_route_count, o);
		if (n < count)
			nlen = win32_route_group_len(routes, count, n);

		if (!nlen)
			cmp = -1;
		else if (!olen)
			cmp = 1;
		else
			cmp = win32_route_group_cmp(&win32_routes[o], &routes[n]);

		if (cmp < 0) {
			/* gone */
			win32_route_delete(&win32_routes[o]);
			o += olen;
		} else if (cmp > 0) {
			/* new */
			win32_route_add(&routes[n], nlen, startup);
			n += nlen;
		} else {
			/* known: did its next hops change? */
			if (!win32_route_group_same(&win32_routes[o], olen, &routes[n], nlen))
				win32_route_add(&routes[n], nlen, startup);
			o += olen;
			n += nlen;
		}
	}

	XFREE(MTYPE_WIN32_ROUTES, win32_routes);
	win32_routes = routes;
	win32_route_count = count;

	if (nself)
		qsort(self, nself, sizeof(*self), win32_route_cmp);

	/* what a previous zebra installed and did not remove */
	if (startup) {
		for (n = 0; n < nself; n += o) {
			o = win32_route_group_len(self, nself, n);
			win32_route_add(&self[n], o, true);
		}
	}

	for (o = 0; o < win32_self_count; o++) {
		if (!nself ||
		    !bsearch(&win32_self[o], self, nself, sizeof(*self), win32_route_cmp))
			win32_route_self_gone(&win32_self[o]);
	}

	XFREE(MTYPE_WIN32_ROUTES, win32_self);
	win32_self = self;
	win32_self_count = nself;
}

void win32_route_fini(void)
{
	XFREE(MTYPE_WIN32_ROUTES, win32_routes);
	win32_route_count = 0;
	XFREE(MTYPE_WIN32_ROUTES, win32_self);
	win32_self_count = 0;
	XFREE(MTYPE_WIN32_ROUTES, win32_gates);
	win32_gate_count = 0;
}

void nexthop_read(struct zebra_ns *zns)
{
	zebra_dplane_startup_stage(zns->ns_id, ZEBRA_DPLANE_NEXTHOPS_READ);
}

void route_read(struct zebra_ns *zns)
{
	if (zns->ns_id != NS_DEFAULT)
		return;

	win32_route_sync(true);
}

void kernel_read_macfdb(struct zebra_dplane_ctx *ctx)
{
}

void kernel_read_neigh(struct zebra_dplane_ctx *ctx)
{
}

void kernel_read_pbr_rules(struct zebra_ns *zns)
{
}

void kernel_read_tc_qdisc(struct zebra_dplane_ctx *ctx)
{
	zebra_dplane_startup_stage(dplane_ctx_get_ns_id(ctx), ZEBRA_DPLANE_FINISHED_READING);
}

void kernel_read_intf(struct zebra_dplane_ctx *ctx)
{
	zebra_dplane_startup_stage(dplane_ctx_get_ns_id(ctx), ZEBRA_DPLANE_INTERFACES_READ);
}

void vlan_read(struct zebra_ns *zns)
{
}

/* 169.254.0.1 is taken: if_nbr_mac_to_ipv4ll_neigh_update() */
static uint32_t win32_gate_addr(uint32_t i)
{
	return htonl(0xa9fe0002 + i % 0xfffd);
}

static void win32_gate_neigh(struct win32_gate *gate, uint32_t ipv4)
{
	MIB_IPNET_ROW2 row = { .InterfaceIndex = gate->ifindex }, old = row;
	struct sockaddr_in6 to = { .sin6_family = AF_INET6, .sin6_port = htons(9) };
	int sock;

	row.Address.Ipv6.sin6_family = AF_INET6;
	row.Address.Ipv6.sin6_addr = gate->ipv6;
	if (GetIpNetEntry2(&row) != ERROR_SUCCESS || row.State <= NlnsIncomplete) {
		if (gate->probed && monotime(NULL) - gate->probed < 10)
			return;
		gate->probed = monotime(NULL);
		to.sin6_addr = gate->ipv6;
		if (IN6_IS_ADDR_LINKLOCAL(&gate->ipv6))
			to.sin6_scope_id = gate->ifindex;

		/* makes Windows look for the neighbour */
		sock = socket(AF_INET6, SOCK_DGRAM, 0);
		if (sock >= 0) {
			sendto(sock, "", 0, 0, (struct sockaddr *)&to, sizeof(to));
			close(sock);
		}
		return;
	}

	old.Address.Ipv4.sin_family = AF_INET;
	old.Address.Ipv4.sin_addr.s_addr = ipv4;
	if (GetIpNetEntry2(&old) == ERROR_SUCCESS && old.State == NlnsPermanent &&
	    !memcmp(old.PhysicalAddress, row.PhysicalAddress, ETH_ALEN))
		return;

	row.Address = old.Address;
	win32_neigh_set(&row);
}

static void win32_gate_timer(struct event *event)
{
	uint32_t i;

	frr_with_mutex (&win32_gate_mtx) {
		for (i = 0; i < win32_gate_count; i++)
			win32_gate_neigh(&win32_gates[i], win32_gate_addr(i));
	}
	event_add_timer(dplane_get_thread_master(), win32_gate_timer, NULL, 1, &t_win32_gates);
}

static uint32_t win32_gate_get(const struct nexthop *nexthop)
{
	uint32_t i;

	frr_with_mutex (&win32_gate_mtx) {
		for (i = 0; i < win32_gate_count; i++) {
			if (win32_gates[i].ifindex == (NET_IFINDEX)nexthop->ifindex &&
			    IPV6_ADDR_SAME(&win32_gates[i].ipv6, &nexthop->gate.ipv6))
				break;
		}
		if (i == win32_gate_count) {
			win32_gate_count++;
			win32_gates = XREALLOC(MTYPE_WIN32_ROUTES, win32_gates,
					       win32_gate_count * sizeof(*win32_gates));
			win32_gates[i].ifindex = nexthop->ifindex;
			win32_gates[i].ipv6 = nexthop->gate.ipv6;
			win32_gates[i].probed = 0;
			win32_gate_neigh(&win32_gates[i], win32_gate_addr(i));
			event_add_timer(dplane_get_thread_master(), win32_gate_timer, NULL, 1,
					&t_win32_gates);
		}
	}

	return win32_gate_addr(i);
}

/*
 * One next hop of a route, as a row of the system's table. False when
 * Windows does not have such route: IPv6 prefixes with IPv4 next hops, etc.
 */
static bool win32_route_row(MIB_IPFORWARD_ROW2 *row, const struct prefix *p,
			    const struct nexthop *nexthop, int type)
{
	InitializeIpForwardEntry(row);
	row->InterfaceIndex = nexthop->ifindex;
	row->DestinationPrefix.PrefixLength = (UINT8)p->prefixlen;
	row->Metric = ROUTE_INSTALLATION_METRIC;
	row->Protocol = win32_route_type2proto(type);

	switch (p->family) {
	case AF_INET:
		row->DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
		row->DestinationPrefix.Prefix.Ipv4.sin_addr = p->u.prefix4;
		row->NextHop.Ipv4.sin_family = AF_INET;
		break;
	case AF_INET6:
		row->DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
		row->DestinationPrefix.Prefix.Ipv6.sin6_addr = p->u.prefix6;
		row->NextHop.Ipv6.sin6_family = AF_INET6;
		break;
	default:
		return false;
	}

	switch (nexthop->type) {
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		if (p->family != AF_INET)
			return false;
		row->NextHop.Ipv4.sin_addr = nexthop->gate.ipv4;
		break;
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		if (p->family == AF_INET6)
			row->NextHop.Ipv6.sin6_addr = nexthop->gate.ipv6;
		else
			row->NextHop.Ipv4.sin_addr.s_addr = win32_gate_get(nexthop);
		break;
	case NEXTHOP_TYPE_IFINDEX:
		/* on-link: the next hop stays unspecified */
		break;
	case NEXTHOP_TYPE_BLACKHOLE:
		row->InterfaceIndex = win32_loopback_ifindex();
		break;
	}

	return row->InterfaceIndex != 0;
}

static bool win32_route_row_same(const MIB_IPFORWARD_ROW2 *a, const MIB_IPFORWARD_ROW2 *b)
{
	return a->InterfaceIndex == b->InterfaceIndex &&
	       !memcmp(&a->NextHop, &b->NextHop, sizeof(a->NextHop));
}

static void win32_route_no_rights(const struct prefix *p)
{
	static bool warned;

	if (warned)
		return;
	warned = true;
	flog_err(EC_LIB_SYSTEM_CALL,
		 "No right to change the Windows routing table: %pFX and the following routes stay out of it. zebra has to run as Administrator to install routes",
		 p);
}

static int win32_route_uninstall(const struct prefix *p, const struct nexthop_group *ng,
				 int type, const struct nexthop_group *keep, int keep_type,
				 const struct nexthop *end)
{
	MIB_IPFORWARD_ROW2 row, keep_row;
	struct nexthop *nexthop, *kept;
	int err = 0;
	DWORD rc;

	for (ALL_NEXTHOPS_PTR(ng, nexthop)) {
		if (nexthop == end)
			break;
		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_RECURSIVE))
			continue;
		if (end && !CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ACTIVE))
			continue;
		if (!win32_route_row(&row, p, nexthop, type))
			continue;

		kept = NULL;
		if (keep) {
			for (ALL_NEXTHOPS_PTR(keep, kept)) {
				if (!CHECK_FLAG(kept->flags, NEXTHOP_FLAG_RECURSIVE) &&
				    CHECK_FLAG(kept->flags, NEXTHOP_FLAG_ACTIVE) &&
				    win32_route_row(&keep_row, p, kept, keep_type) &&
				    win32_route_row_same(&row, &keep_row))
					break;
			}
		}
		if (kept)
			continue;

		rc = DeleteIpForwardEntry2(&row);
		if (rc != ERROR_SUCCESS && rc != ERROR_NOT_FOUND &&
		    GetIpForwardEntry2(&row) == ERROR_NOT_FOUND)
			rc = ERROR_NOT_FOUND;
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %pFX nexthop %pNHs: %lu", __func__, p, nexthop, rc);
		if (rc == ERROR_ACCESS_DENIED) {
			win32_route_no_rights(p);
			if (!err)
				err = -EACCES;
		} else if (rc != ERROR_SUCCESS && rc != ERROR_NOT_FOUND) {
			flog_err(EC_LIB_SYSTEM_CALL,
				 "Could not remove route %pFX nexthop %pNHs: DeleteIpForwardEntry2() error %lu",
				 p, nexthop, rc);
			if (!err)
				err = -EINVAL;
		}
	}

	return err;
}

static int win32_route_install(const struct prefix *p, const struct nexthop_group *ng, int type,
			       const struct nexthop_group *old, int old_type)
{
	static bool warned_nexthop;
	MIB_IPFORWARD_ROW2 row;
	struct nexthop *nexthop;
	int installed = 0, err = 0;
	DWORD rc;

	for (ALL_NEXTHOPS_PTR(ng, nexthop)) {
		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_RECURSIVE))
			continue;
		if (!CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ACTIVE))
			continue;

		if (!win32_route_row(&row, p, nexthop, type)) {
			if (!warned_nexthop) {
				warned_nexthop = true;
				flog_warn(EC_LIB_UNAVAILABLE,
					  "Windows has no route like %pFX nexthop %pNHs: it and the following ones stay out of the routing table",
					  p, nexthop);
			}
			err = -ENOTSUP;
			break;
		}

		rc = CreateIpForwardEntry2(&row);
		/* left by a previous zebra, or of the protocol this one
		 * replaces: the row only has to change hands
		 */
		if (rc == ERROR_OBJECT_ALREADY_EXISTS)
			rc = SetIpForwardEntry2(&row);
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %pFX nexthop %pNHs: %lu", __func__, p, nexthop, rc);

		if (rc == ERROR_ACCESS_DENIED) {
			win32_route_no_rights(p);
			err = -EACCES;
			break;
		}
		if (rc != ERROR_SUCCESS) {
			flog_err(EC_LIB_SYSTEM_CALL,
				 "Could not install route %pFX nexthop %pNHs: CreateIpForwardEntry2() error %lu",
				 p, nexthop, rc);
			err = -EINVAL;
			break;
		}
		installed++;
	}

	if (!err)
		return installed ? 0 : -ENOENT;

	if (installed) {
		win32_route_uninstall(p, ng, type, old, old_type, nexthop);
		if (old)
			win32_route_install(p, old, old_type, NULL, 0);
	}
	return err;
}

enum zebra_dplane_result kernel_route_update(struct zebra_dplane_ctx *ctx)
{
	const struct prefix *p = dplane_ctx_get_dest(ctx);
	const struct nexthop_group *ng = dplane_ctx_get_ng(ctx);
	int type = dplane_ctx_get_type(ctx);
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	uint32_t table = dplane_ctx_get_table(ctx);
	static bool warned_table;
	int err = 0;

	if (dplane_ctx_get_src(ctx) != NULL) {
		zlog_err("route add: IPv6 sourcedest routes unsupported!");
		return ZEBRA_DPLANE_REQUEST_FAILURE;
	}

	if (table != rt_table_main_id && !warned_table) {
		warned_table = true;
		flog_warn(EC_LIB_UNAVAILABLE,
			  "Windows has a single routing table: %pFX of table %u and the routes of other tables stay in zebra",
			  p, table);
	}

	if (dplane_ctx_get_safi(ctx) == SAFI_MULTICAST || table != rt_table_main_id) {
		/* stays in zebra */
	} else if (op == DPLANE_OP_ROUTE_DELETE) {
		if (!RSYSTEM_ROUTE(type))
			err = win32_route_uninstall(p, ng, type, NULL, 0, NULL);
	} else if (op == DPLANE_OP_ROUTE_INSTALL) {
		if (!RSYSTEM_ROUTE(type))
			err = win32_route_install(p, ng, type, NULL, 0);
	} else if (op == DPLANE_OP_ROUTE_UPDATE) {
		const struct nexthop_group *old = dplane_ctx_get_old_ng(ctx);
		int old_type = dplane_ctx_get_old_type(ctx);

		if (RSYSTEM_ROUTE(old_type))
			old = NULL;
		if (!RSYSTEM_ROUTE(type))
			err = win32_route_install(p, ng, type, old, old_type);
		if (!err && old)
			err = win32_route_uninstall(p, old, old_type,
						    RSYSTEM_ROUTE(type) ? NULL : ng, type, NULL);
	} else {
		zlog_err("Invalid route update op %s (%u)", dplane_op2str(op), op);
		return ZEBRA_DPLANE_REQUEST_FAILURE;
	}

	if (err) {
		dplane_ctx_set_errno(ctx, -err);
		return ZEBRA_DPLANE_REQUEST_FAILURE;
	}

	if (op != DPLANE_OP_ROUTE_DELETE) {
		struct nexthop *nexthop;

		for (ALL_NEXTHOPS_PTR(ng, nexthop)) {
			if (!CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_RECURSIVE) &&
			    CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ACTIVE))
				SET_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB);
		}
	}

	return ZEBRA_DPLANE_REQUEST_SUCCESS;
}

#endif /* _WIN32 */
