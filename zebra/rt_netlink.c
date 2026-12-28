// SPDX-License-Identifier: GPL-2.0-or-later
/* Kernel routing table updates using netlink over GNU/Linux system.
 * Copyright (C) 1997, 98, 99 Kunihiro Ishiguro
 */

#include <zebra.h>

#ifdef HAVE_NETLINK

/* The following definition is to workaround an issue in the Linux kernel
 * header files with redefinition of 'struct in6_addr' in both
 * netinet/in.h and linux/in6.h and redefinition of struct iphdr.
 *
 * Reference - https://sourceware.org/ml/libc-alpha/2013-01/msg00599.html
 */
#define _LINUX_IN6_H
#define _LINUX_IP_H

#include <net/if_arp.h>
#include <linux/lwtunnel.h>
#include <linux/mpls_iptunnel.h>
#include <linux/seg6.h>
#include <linux/seg6_iptunnel.h>
#include <linux/seg6_local.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <linux/nexthop.h>
#include <linux/if_tunnel.h>
#include <linux/if_bridge.h>
#include <string.h>

/*
 * End.DT2U (RFC 8986 Section 4.11) and End.DT2M (RFC 8986 Section 4.12) are not yet
 * in the mainline Linux kernel seg6_local.h.  Define fallback values so FRR
 * can programme them on kernels that carry forward-ported support.
 * Values follow the natural extension of SEG6_LOCAL_ACTION_END_BPF (16).
 */
#ifndef SEG6_LOCAL_ACTION_END_DT2U
#define SEG6_LOCAL_ACTION_END_DT2U 17
#endif
#ifndef SEG6_LOCAL_ACTION_END_DT2M
#define SEG6_LOCAL_ACTION_END_DT2M 18
#endif

/* Hack for GNU libc version 2. */
#ifndef MSG_TRUNC
#define MSG_TRUNC      0x20
#endif /* MSG_TRUNC */

#include "linklist.h"
#include "if.h"
#include "log.h"
#include "prefix.h"
#include "plist.h"
#include "plist_int.h"
#include "connected.h"
#include "table.h"
#include "memory.h"
#include "rib.h"
#include "frrevent.h"
#include "privs.h"
#include "nexthop.h"
#include "vrf.h"
#include "vty.h"
#include "mpls.h"
#include "vxlan.h"
#include "printfrr.h"
#include "lib/netlink_parser.h"

#include "zebra/zapi_msg.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/rt.h"
#include "zebra/redistribute.h"
#include "zebra/interface.h"
#include "zebra/debug.h"
#include "zebra/rtadv.h"
#include "zebra/zebra_ptm.h"
#include "zebra/zebra_mpls.h"
#include "zebra/kernel_netlink.h"
#include "zebra/rt_netlink.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_mroute.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_neigh.h"
#include "lib/srv6.h"
#include "zebra/zebra_sr6.h"
#include "zebra/zebra_dplane.h"

#ifndef AF_MPLS
#define AF_MPLS 28
#endif

/* Re-defining as I am unable to include <linux/if_bridge.h> which has the
 * UAPI for MAC sync. */
#ifndef _UAPI_LINUX_IF_BRIDGE_H
#define BR_SPH_LIST_SIZE 10
#endif

DEFINE_MTYPE_STATIC(LIB, NH_SRV6, "Nexthop srv6");

static vlanid_t filter_vlan = 0;

/* We capture whether the current kernel supports nexthop ids; by
 * default, we'll use them if possible. There's also a configuration
 * available to _disable_ use of kernel nexthops.
 */
static bool supports_nh;

struct gw_family_t {
	uint16_t filler;
	uint16_t family;
	union g_addr gate;
};

static const char ipv4_ll_buf[16] = "169.254.0.1";
static struct in_addr ipv4_ll;

static int netlink_nexthop_msg_encode_end_b6_encaps(struct nlmsghdr *nlmsg,
						    const struct nexthop *nh, size_t buflen);

/* Is this a ipv4 over ipv6 route? */
static bool is_route_v4_over_v6(unsigned char rtm_family,
				enum nexthop_types_t nexthop_type)
{
	if (rtm_family == AF_INET
	    && (nexthop_type == NEXTHOP_TYPE_IPV6
		|| nexthop_type == NEXTHOP_TYPE_IPV6_IFINDEX))
		return true;

	return false;
}

static bool add_v4_over_v6_rta_via_attr(struct nlmsghdr *nlmsg, size_t req_size,
					const struct nexthop *nexthop)
{
	struct gw_family_t gw_fam = {
		.family = AF_INET6,
	};
	uint addr_num_bytes;

	if (nexthop->type == NEXTHOP_TYPE_IPV6 || nexthop->type == NEXTHOP_TYPE_IPV6_IFINDEX) {
		gw_fam.family = AF_INET6;
		memcpy(&gw_fam.gate.ipv6, &nexthop->gate.ipv6, sizeof(nexthop->gate.ipv6));
		addr_num_bytes = sizeof(nexthop->gate.ipv6);
	} else {
		gw_fam.family = AF_INET;
		memcpy(&gw_fam.gate.ipv4, &ipv4_ll, sizeof(nexthop->gate.ipv4));
		addr_num_bytes = sizeof(nexthop->gate.ipv4);
	}

	return nl_attr_put(nlmsg, req_size, RTA_VIA, &gw_fam.family,
			   addr_num_bytes + sizeof(gw_fam.family));
}

/* Helper to control use of kernel-level nexthop ids */
static bool kernel_nexthops_supported(void)
{
	return (supports_nh && !vrf_is_backend_netns()
		&& zebra_nhg_kernel_nexthops_enabled());
}

/*
 * Some people may only want to use NHGs created by protos and not
 * implicitly created by Zebra. This check accounts for that.
 */
static bool proto_nexthops_only(void)
{
	return zebra_nhg_proto_nexthops_only();
}

/* Is this a proto created NHG? */
static bool is_proto_nhg(uint32_t id, int type)
{
	/* If type is available, use it as the source of truth */
	if (type) {
		if (type != ZEBRA_ROUTE_NHG)
			return true;
		return false;
	}

	if (id >= ZEBRA_NHG_PROTO_LOWER)
		return true;

	return false;
}

/*
 * The ipv4_ll data structure is used for all 5549
 * additions to the kernel.  Let's figure out the
 * correct value one time instead for every
 * install/remove of a 5549 type route
 */
void rt_netlink_init(void)
{
	inet_pton(AF_INET, ipv4_ll_buf, &ipv4_ll);
}

/*
 * Mapping from dataplane neighbor flags to netlink flags
 */
static uint8_t neigh_flags_to_netlink(uint8_t dplane_flags)
{
	uint8_t flags = 0;

	if (dplane_flags & DPLANE_NTF_EXT_LEARNED)
		flags |= NTF_EXT_LEARNED;
	if (dplane_flags & DPLANE_NTF_ROUTER)
		flags |= NTF_ROUTER;
	if (dplane_flags & DPLANE_NTF_USE)
		flags |= NTF_USE;

	return flags;
}

/*
 * Mapping from dataplane neighbor state to netlink state
 */
static uint16_t neigh_state_to_netlink(uint16_t dplane_state)
{
	uint16_t state = 0;

	if (dplane_state & DPLANE_NUD_REACHABLE)
		state |= NUD_REACHABLE;
	if (dplane_state & DPLANE_NUD_STALE)
		state |= NUD_STALE;
	if (dplane_state & DPLANE_NUD_NOARP)
		state |= NUD_NOARP;
	if (dplane_state & DPLANE_NUD_PROBE)
		state |= NUD_PROBE;
	if (dplane_state & DPLANE_NUD_INCOMPLETE)
		state |= NUD_INCOMPLETE;
	if (dplane_state & DPLANE_NUD_PERMANENT)
		state |= NUD_PERMANENT;
	if (dplane_state & DPLANE_NUD_FAILED)
		state |= NUD_FAILED;

	return state;
}


static inline bool is_selfroute(int proto)
{
	if ((proto == RTPROT_BGP) || (proto == RTPROT_OSPF)
	    || (proto == RTPROT_ZSTATIC) || (proto == RTPROT_ZEBRA)
	    || (proto == RTPROT_ISIS) || (proto == RTPROT_RIPNG)
	    || (proto == RTPROT_NHRP) || (proto == RTPROT_EIGRP)
	    || (proto == RTPROT_LDP) || (proto == RTPROT_BABEL)
	    || (proto == RTPROT_RIP) || (proto == RTPROT_SHARP)
	    || (proto == RTPROT_PBR) || (proto == RTPROT_OPENFABRIC)
	    || (proto == RTPROT_SRTE)) {
		return true;
	}

	return false;
}

int zebra2proto(int proto)
{
	switch (proto) {
	case ZEBRA_ROUTE_BABEL:
		proto = RTPROT_BABEL;
		break;
	case ZEBRA_ROUTE_BGP:
		proto = RTPROT_BGP;
		break;
	case ZEBRA_ROUTE_OSPF:
	case ZEBRA_ROUTE_OSPF6:
		proto = RTPROT_OSPF;
		break;
	case ZEBRA_ROUTE_STATIC:
		proto = RTPROT_ZSTATIC;
		break;
	case ZEBRA_ROUTE_ISIS:
		proto = RTPROT_ISIS;
		break;
	case ZEBRA_ROUTE_RIP:
		proto = RTPROT_RIP;
		break;
	case ZEBRA_ROUTE_RIPNG:
		proto = RTPROT_RIPNG;
		break;
	case ZEBRA_ROUTE_NHRP:
		proto = RTPROT_NHRP;
		break;
	case ZEBRA_ROUTE_EIGRP:
		proto = RTPROT_EIGRP;
		break;
	case ZEBRA_ROUTE_LDP:
		proto = RTPROT_LDP;
		break;
	case ZEBRA_ROUTE_SHARP:
		proto = RTPROT_SHARP;
		break;
	case ZEBRA_ROUTE_PBR:
		proto = RTPROT_PBR;
		break;
	case ZEBRA_ROUTE_OPENFABRIC:
		proto = RTPROT_OPENFABRIC;
		break;
	case ZEBRA_ROUTE_SRTE:
		proto = RTPROT_SRTE;
		break;
	case ZEBRA_ROUTE_TABLE:
	case ZEBRA_ROUTE_NHG:
		proto = RTPROT_ZEBRA;
		break;
	case ZEBRA_ROUTE_CONNECT:
	case ZEBRA_ROUTE_LOCAL:
	case ZEBRA_ROUTE_KERNEL:
		proto = RTPROT_KERNEL;
		break;
	default:
		/*
		 * When a user adds a new protocol this will show up
		 * to let them know to do something about it.  This
		 * is intentionally a warn because we should see
		 * this as part of development of a new protocol
		 */
		zlog_debug(
			"%s: Please add this protocol(%d) to proper rt_netlink.c handling",
			__func__, proto);
		proto = RTPROT_ZEBRA;
		break;
	}

	return proto;
}

static inline int proto2zebra(int proto, int family, bool is_nexthop)
{
	switch (proto) {
	case RTPROT_BABEL:
		proto = ZEBRA_ROUTE_BABEL;
		break;
	case RTPROT_BGP:
		proto = ZEBRA_ROUTE_BGP;
		break;
	case RTPROT_OSPF:
		proto = (family == AF_INET) ? ZEBRA_ROUTE_OSPF
					    : ZEBRA_ROUTE_OSPF6;
		break;
	case RTPROT_ISIS:
		proto = ZEBRA_ROUTE_ISIS;
		break;
	case RTPROT_RIP:
		proto = ZEBRA_ROUTE_RIP;
		break;
	case RTPROT_RIPNG:
		proto = ZEBRA_ROUTE_RIPNG;
		break;
	case RTPROT_NHRP:
		proto = ZEBRA_ROUTE_NHRP;
		break;
	case RTPROT_EIGRP:
		proto = ZEBRA_ROUTE_EIGRP;
		break;
	case RTPROT_LDP:
		proto = ZEBRA_ROUTE_LDP;
		break;
	case RTPROT_STATIC:
	case RTPROT_ZSTATIC:
		proto = ZEBRA_ROUTE_STATIC;
		break;
	case RTPROT_SHARP:
		proto = ZEBRA_ROUTE_SHARP;
		break;
	case RTPROT_PBR:
		proto = ZEBRA_ROUTE_PBR;
		break;
	case RTPROT_OPENFABRIC:
		proto = ZEBRA_ROUTE_OPENFABRIC;
		break;
	case RTPROT_SRTE:
		proto = ZEBRA_ROUTE_SRTE;
		break;
	case RTPROT_UNSPEC:
	case RTPROT_REDIRECT:
	case RTPROT_KERNEL:
	case RTPROT_BOOT:
	case RTPROT_GATED:
	case RTPROT_RA:
	case RTPROT_MRT:
	case RTPROT_BIRD:
	case RTPROT_DNROUTED:
	case RTPROT_XORP:
	case RTPROT_NTK:
	case RTPROT_MROUTED:
	case RTPROT_KEEPALIVED:
	case RTPROT_OPENR:
		proto = ZEBRA_ROUTE_KERNEL;
		break;
	case RTPROT_ZEBRA:
		if (is_nexthop) {
			proto = ZEBRA_ROUTE_NHG;
			break;
		}
		proto = ZEBRA_ROUTE_KERNEL;
		break;
	default:
		/*
		 * When a user adds a new protocol this will show up
		 * to let them know to do something about it.  This
		 * is intentionally a warn because we should see
		 * this as part of development of a new protocol
		 */
		zlog_debug(
			"%s: Please add this protocol(%d) to proper rt_netlink.c handling",
			__func__, proto);
		proto = ZEBRA_ROUTE_KERNEL;
		break;
	}
	return proto;
}

/**
 * @parse_encap_mpls() - Parses encapsulated mpls attributes
 * @tb:         Pointer to rtattr to look for nested items in.
 * @labels:     Pointer to store labels in.
 *
 * Return:      Number of mpls labels found.
 */
static int parse_encap_mpls(struct rtattr *tb, mpls_label_t *labels)
{
	struct rtattr *tb_encap[MPLS_IPTUNNEL_MAX + 1] = {0};
	mpls_lse_t *lses = NULL;
	int num_labels = 0;
	uint32_t ttl = 0;
	uint32_t bos = 0;
	uint32_t exp = 0;
	mpls_label_t label = 0;

	netlink_parse_rtattr_nested(tb_encap, MPLS_IPTUNNEL_MAX, tb);
	lses = (mpls_lse_t *)RTA_DATA(tb_encap[MPLS_IPTUNNEL_DST]);
	while (!bos && num_labels < MPLS_MAX_LABELS) {
		mpls_lse_decode(lses[num_labels], &label, &ttl, &exp, &bos);
		labels[num_labels++] = label;
	}

	return num_labels;
}

/**
 * @parse_encap_seg6local_flavors() - Parses encapsulated SRv6 flavors
 * attributes
 * @tb:         Pointer to rtattr to look for nested items in.
 * @flv:        Pointer to store SRv6 flavors info in.
 *
 * Return:      0 on success, non-zero on error
 */
static int parse_encap_seg6local_flavors(struct rtattr *tb,
					 struct seg6local_flavors_info *flv)
{
	struct rtattr *tb_encap[SEG6_LOCAL_FLV_MAX + 1] = {};

	netlink_parse_rtattr_nested(tb_encap, SEG6_LOCAL_FLV_MAX, tb);

	if (tb_encap[SEG6_LOCAL_FLV_OPERATION])
		flv->flv_ops = *(uint32_t *)RTA_DATA(
			tb_encap[SEG6_LOCAL_FLV_OPERATION]);

	if (tb_encap[SEG6_LOCAL_FLV_LCBLOCK_BITS])
		flv->lcblock_len = *(uint8_t *)RTA_DATA(
			tb_encap[SEG6_LOCAL_FLV_LCBLOCK_BITS]);

	if (tb_encap[SEG6_LOCAL_FLV_LCNODE_FN_BITS])
		flv->lcnode_func_len = *(uint8_t *)RTA_DATA(
			tb_encap[SEG6_LOCAL_FLV_LCNODE_FN_BITS]);

	return 0;
}

static enum seg6local_action_t
parse_encap_seg6local(struct rtattr *tb,
		      struct seg6local_context *ctx)
{
	struct rtattr *tb_encap[SEG6_LOCAL_MAX + 1] = {};
	enum seg6local_action_t act = ZEBRA_SEG6_LOCAL_ACTION_UNSPEC;

	netlink_parse_rtattr_nested(tb_encap, SEG6_LOCAL_MAX, tb);

	if (tb_encap[SEG6_LOCAL_ACTION])
		act = *(uint32_t *)RTA_DATA(tb_encap[SEG6_LOCAL_ACTION]);

	if (tb_encap[SEG6_LOCAL_NH4])
		ctx->nh4 = *(struct in_addr *)RTA_DATA(
				tb_encap[SEG6_LOCAL_NH4]);

	if (tb_encap[SEG6_LOCAL_NH6])
		ctx->nh6 = *(struct in6_addr *)RTA_DATA(
				tb_encap[SEG6_LOCAL_NH6]);

	if (tb_encap[SEG6_LOCAL_OIF])
		ctx->ifindex = *(uint32_t *)RTA_DATA(tb_encap[SEG6_LOCAL_OIF]);

	if (tb_encap[SEG6_LOCAL_TABLE])
		ctx->table = *(uint32_t *)RTA_DATA(tb_encap[SEG6_LOCAL_TABLE]);

	if (tb_encap[SEG6_LOCAL_VRFTABLE])
		ctx->table =
			*(uint32_t *)RTA_DATA(tb_encap[SEG6_LOCAL_VRFTABLE]);

	if (tb_encap[SEG6_LOCAL_FLAVORS]) {
		parse_encap_seg6local_flavors(tb_encap[SEG6_LOCAL_FLAVORS],
					      &ctx->flv);
	}

	return act;
}

static int parse_encap_seg6(struct rtattr *tb, struct in6_addr *segs,
			    enum srv6_headend_behavior *encap_behavior,
			    struct in6_addr *encap_source)
{
	struct rtattr *tb_encap[SEG6_IPTUNNEL_MAX + 1] = {};
	struct seg6_iptunnel_encap *ipt = NULL;
	int i, ind_seg6;

	netlink_parse_rtattr_nested(tb_encap, SEG6_IPTUNNEL_MAX, tb);

	if (tb_encap[SEG6_IPTUNNEL_SRH]) {
		ipt = (struct seg6_iptunnel_encap *)
			RTA_DATA(tb_encap[SEG6_IPTUNNEL_SRH]);

		switch (ipt->mode) {
		case SEG6_IPTUN_MODE_INLINE:
			*encap_behavior = SRV6_HEADEND_BEHAVIOR_H_INSERT;
			break;
		case SEG6_IPTUN_MODE_ENCAP:
			*encap_behavior = SRV6_HEADEND_BEHAVIOR_H_ENCAPS;
			break;
		case SEG6_IPTUN_MODE_ENCAP_RED:
			*encap_behavior = SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED;
			break;
		case SEG6_IPTUN_MODE_L2ENCAP:
			*encap_behavior = SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2;
			break;
		case SEG6_IPTUN_MODE_L2ENCAP_RED:
			*encap_behavior = SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED;
			break;
		}

		if (tb_encap[SEG6_IPTUNNEL_SRC]) {
			memcpy(encap_source, RTA_DATA(tb_encap[SEG6_IPTUNNEL_SRC]),
			       sizeof(struct in6_addr));
		} else {
			memset(encap_source, 0, sizeof(struct in6_addr));
		}

		ind_seg6 = ipt->srh[0].first_segment;
		if (ind_seg6 >= SRV6_MAX_SIDS) {
			ind_seg6 = SRV6_MAX_SIDS - 1;
			flog_err(EC_ZEBRA_NETLINK_SRV6_SID_NUMBER_ERROR,
				 "%s: nexthop unicast SRV6 Segment truncated from  %d to %d",
				 __func__, ipt->srh[0].first_segment, ind_seg6);
		}

		for (i = ind_seg6; i >= 0; i--)
			memcpy(&segs[ind_seg6 - i], &ipt->srh[0].segments[i],
			       sizeof(struct in6_addr));

		return ind_seg6 + 1;
	}

	return 0;
}

static bool netlink_parse_gateway_attr(const struct rtattr *rta, union g_addr *gate,
				       afi_t *gate_afi)
{
	const struct rtvia *via;
	size_t addr_len;

	if (RTA_PAYLOAD(rta) < sizeof(*via))
		return false;

	via = RTA_DATA(rta);
	switch (via->rtvia_family) {
	case AF_INET:
		addr_len = sizeof(gate->ipv4);
		*gate_afi = AFI_IP;
		break;
	case AF_INET6:
		addr_len = sizeof(gate->ipv6);
		*gate_afi = AFI_IP6;
		break;
	default:
		return false;
	}

	if (RTA_PAYLOAD(rta) != sizeof(*via) + addr_len)
		return false;

	memset(gate, 0, sizeof(*gate));
	memcpy(gate, via->rtvia_addr, addr_len);
	return true;
}


static struct nexthop parse_nexthop_unicast(ns_id_t ns_id, struct rtmsg *rtm, struct rtattr **tb,
					    enum blackhole_type bh_type, int index, void *prefsrc,
					    void *gate, afi_t afi, afi_t gate_afi, vrf_id_t vrf_id)
{
	struct nexthop nh = {.weight = 1};
	mpls_label_t labels[MPLS_MAX_LABELS] = {0};
	int num_labels = 0;
	enum seg6local_action_t seg6l_act = ZEBRA_SEG6_LOCAL_ACTION_UNSPEC;
	struct seg6local_context seg6l_ctx = {};
	struct in6_addr segs[SRV6_MAX_SIDS] = {};
	int num_segs = 0;
	enum srv6_headend_behavior srv6_encap_behavior = SRV6_HEADEND_BEHAVIOR_H_ENCAPS;
	struct in6_addr srv6_encap_source = {};
	size_t src_sz = (afi == AFI_IP) ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
	size_t gate_sz = (gate_afi == AFI_IP) ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;

	(void)ns_id;

	if (bh_type == BLACKHOLE_UNSPEC) {
		if (index && !gate)
			nh.type = NEXTHOP_TYPE_IFINDEX;
		else if (index && gate)
			nh.type = (gate_afi == AFI_IP) ? NEXTHOP_TYPE_IPV4_IFINDEX
						       : NEXTHOP_TYPE_IPV6_IFINDEX;
		else if (!index && gate)
			nh.type = (gate_afi == AFI_IP) ? NEXTHOP_TYPE_IPV4 : NEXTHOP_TYPE_IPV6;
		else {
			nh.type = NEXTHOP_TYPE_BLACKHOLE;
			nh.bh_type = bh_type;
		}
	} else {
		nh.type = NEXTHOP_TYPE_BLACKHOLE;
		nh.bh_type = bh_type;
	}
	nh.ifindex = index;
	nh.vrf_id = vrf_id;
	if (prefsrc) {
		memcpy(&nh.src, prefsrc, src_sz);
		if (afi == AFI_IP && gate_afi == AFI_IP6)
			SET_FLAG(nh.flags, NEXTHOP_FLAG_IPV4_SRC);
	}
	if (gate)
		memcpy(&nh.gate, gate, gate_sz);

	if (tb[RTA_ENCAP] && tb[RTA_ENCAP_TYPE]
	    && *(uint16_t *)RTA_DATA(tb[RTA_ENCAP_TYPE])
		       == LWTUNNEL_ENCAP_MPLS) {
		num_labels = parse_encap_mpls(tb[RTA_ENCAP], labels);
	}
	if (tb[RTA_ENCAP] && tb[RTA_ENCAP_TYPE]
	    && *(uint16_t *)RTA_DATA(tb[RTA_ENCAP_TYPE])
		       == LWTUNNEL_ENCAP_SEG6_LOCAL) {
		seg6l_act = parse_encap_seg6local(tb[RTA_ENCAP], &seg6l_ctx);
	}
	if (tb[RTA_ENCAP] && tb[RTA_ENCAP_TYPE]
	    && *(uint16_t *)RTA_DATA(tb[RTA_ENCAP_TYPE])
		       == LWTUNNEL_ENCAP_SEG6) {
		num_segs = parse_encap_seg6(tb[RTA_ENCAP], segs, &srv6_encap_behavior,
					    &srv6_encap_source);
	}

	if (gate && (rtm->rtm_flags & RTNH_F_ONLINK))
		SET_FLAG(nh.flags, NEXTHOP_FLAG_ONLINK);

	if (rtm->rtm_flags & RTNH_F_LINKDOWN)
		SET_FLAG(nh.flags, NEXTHOP_FLAG_LINKDOWN);

	if (num_labels)
		nexthop_add_labels(&nh, ZEBRA_LSP_STATIC, num_labels, labels);

	/* Resolve default values for SRv6 flavors */
	if (seg6l_ctx.flv.flv_ops != ZEBRA_SEG6_LOCAL_FLV_OP_UNSPEC) {
		if (seg6l_ctx.flv.lcblock_len == 0)
			seg6l_ctx.flv.lcblock_len =
				ZEBRA_DEFAULT_SEG6_LOCAL_FLV_LCBLOCK_LEN;
		if (seg6l_ctx.flv.lcnode_func_len == 0)
			seg6l_ctx.flv.lcnode_func_len =
				ZEBRA_DEFAULT_SEG6_LOCAL_FLV_LCNODE_FN_LEN;
	}

	if (seg6l_act != ZEBRA_SEG6_LOCAL_ACTION_UNSPEC)
		nexthop_add_srv6_seg6local(&nh, seg6l_act, &seg6l_ctx);

	if (num_segs)
		nexthop_add_srv6_seg6(&nh, segs, num_segs, srv6_encap_behavior, &srv6_encap_source);

	return nh;
}

static uint16_t parse_multipath_nexthops_unicast(ns_id_t ns_id, struct nexthop_group *ng,
						 struct rtmsg *rtm, struct rtnexthop *rtnh,
						 struct rtattr **tb, void *prefsrc, vrf_id_t vrf_id)
{
	int index = 0;
	/* MPLS labels */
	mpls_label_t labels[MPLS_MAX_LABELS] = {0};
	int num_labels = 0;
	enum seg6local_action_t seg6l_act = ZEBRA_SEG6_LOCAL_ACTION_UNSPEC;
	struct seg6local_context seg6l_ctx = {};
	struct in6_addr segs[SRV6_MAX_SIDS] = {};
	int num_segs = 0;
	enum srv6_headend_behavior srv6_encap_behavior = SRV6_HEADEND_BEHAVIOR_H_ENCAPS;
	struct rtattr *rtnh_tb[RTA_MAX + 1] = {};
	struct in6_addr srv6_encap_source = {};

	int len = RTA_PAYLOAD(tb[RTA_MULTIPATH]);
	vrf_id_t nh_vrf_id = vrf_id;

	(void)ns_id;

	for (;;) {
		struct nexthop *nh = NULL;
		union g_addr gate_storage = {};
		afi_t gate_afi = family2afi(rtm->rtm_family);
		void *gate = NULL;

		if (len < (int)sizeof(*rtnh) || rtnh->rtnh_len > len)
			break;

		index = rtnh->rtnh_ifindex;
		nh_vrf_id = vrf_id;

		if (rtnh->rtnh_len > sizeof(*rtnh)) {
			netlink_parse_rtattr(rtnh_tb, RTA_MAX, RTNH_DATA(rtnh),
					     rtnh->rtnh_len - sizeof(*rtnh));
			if (rtnh_tb[RTA_GATEWAY])
				gate = RTA_DATA(rtnh_tb[RTA_GATEWAY]);
			else if (rtnh_tb[RTA_VIA] &&
				 netlink_parse_gateway_attr(rtnh_tb[RTA_VIA], &gate_storage,
							    &gate_afi))
				gate = &gate_storage;
			if (rtnh_tb[RTA_ENCAP] && rtnh_tb[RTA_ENCAP_TYPE]
			    && *(uint16_t *)RTA_DATA(rtnh_tb[RTA_ENCAP_TYPE])
				       == LWTUNNEL_ENCAP_MPLS) {
				num_labels = parse_encap_mpls(
					rtnh_tb[RTA_ENCAP], labels);
			}
			if (rtnh_tb[RTA_ENCAP] && rtnh_tb[RTA_ENCAP_TYPE]
			    && *(uint16_t *)RTA_DATA(rtnh_tb[RTA_ENCAP_TYPE])
				       == LWTUNNEL_ENCAP_SEG6_LOCAL) {
				seg6l_act = parse_encap_seg6local(
					rtnh_tb[RTA_ENCAP], &seg6l_ctx);
			}
			if (rtnh_tb[RTA_ENCAP] && rtnh_tb[RTA_ENCAP_TYPE]
			    && *(uint16_t *)RTA_DATA(rtnh_tb[RTA_ENCAP_TYPE])
				       == LWTUNNEL_ENCAP_SEG6) {
				num_segs = parse_encap_seg6(rtnh_tb[RTA_ENCAP], segs,
							    &srv6_encap_behavior,
							    &srv6_encap_source);
			}
		}

		if (gate && gate_afi == AFI_IP) {
			if (index)
				nh = nexthop_from_ipv4_ifindex(
					gate, prefsrc, index, nh_vrf_id);
			else
				nh = nexthop_from_ipv4(gate, prefsrc,
						       nh_vrf_id);
		} else if (gate && gate_afi == AFI_IP6) {
			if (index)
				nh = nexthop_from_ipv6_ifindex(
					gate, index, nh_vrf_id);
			else
				nh = nexthop_from_ipv6(gate, nh_vrf_id);
			if (nh && prefsrc && rtm->rtm_family == AF_INET) {
				memcpy(&nh->src.ipv4, prefsrc, sizeof(nh->src.ipv4));
				SET_FLAG(nh->flags, NEXTHOP_FLAG_IPV4_SRC);
			}
		} else
			nh = nexthop_from_ifindex(index, nh_vrf_id);

		if (nh) {
			nh->weight = rtnh->rtnh_hops + 1;

			if (num_labels)
				nexthop_add_labels(nh, ZEBRA_LSP_STATIC,
						   num_labels, labels);

			/* Resolve default values for SRv6 flavors */
			if (seg6l_ctx.flv.flv_ops !=
			    ZEBRA_SEG6_LOCAL_FLV_OP_UNSPEC) {
				if (seg6l_ctx.flv.lcblock_len == 0)
					seg6l_ctx.flv.lcblock_len =
						ZEBRA_DEFAULT_SEG6_LOCAL_FLV_LCBLOCK_LEN;
				if (seg6l_ctx.flv.lcnode_func_len == 0)
					seg6l_ctx.flv.lcnode_func_len =
						ZEBRA_DEFAULT_SEG6_LOCAL_FLV_LCNODE_FN_LEN;
			}

			if (seg6l_act != ZEBRA_SEG6_LOCAL_ACTION_UNSPEC)
				nexthop_add_srv6_seg6local(nh, seg6l_act,
							   &seg6l_ctx);

			if (num_segs)
				nexthop_add_srv6_seg6(nh, segs, num_segs, srv6_encap_behavior,
						      &srv6_encap_source);

			if (gate && (rtnh->rtnh_flags & RTNH_F_ONLINK))
				SET_FLAG(nh->flags, NEXTHOP_FLAG_ONLINK);

			/* Add to temporary list */
			nexthop_group_add_sorted(ng, nh);
		}

		if (rtnh->rtnh_len == 0)
			break;

		len -= NLMSG_ALIGN(rtnh->rtnh_len);
		rtnh = RTNH_NEXT(rtnh);
	}

	uint16_t nhop_num = nexthop_group_nexthop_num(ng);

	return nhop_num;
}

/*
 * Parse netlink route message and capture info into a dplane ctx.
 * Returns <0 if the message is to be skipped (might be an error)
 */
static int netlink_route_read_unicast_ctx(struct nlmsghdr *h, ns_id_t ns_id,
					  struct rtattr **tb_in,
					  struct zebra_dplane_ctx *ctx)
{
	int ret = 0;
	int len;
	struct rtmsg *rtm;
	struct rtattr **tb, *tb_array[RTA_MAX + 1];
	uint32_t flags = 0;
	bool replace = false;
	struct prefix p;
	struct prefix src_p = {};
	bool selfroute;
	char anyaddr[16] = {};
	int proto = ZEBRA_ROUTE_KERNEL;
	int index = 0;
	int tableid;
	int metric = 0;
	uint32_t mtu = 0;
	uint8_t distance = 0;
	route_tag_t tag = 0;
	uint32_t nhg_id = 0;
	void *dest = NULL;
	void *gate = NULL;
	int gate_len;
	union g_addr gate_storage = {};
	afi_t gate_afi = AFI_UNSPEC;
	void *prefsrc = NULL; /* IPv4 preferred source host address */
	int prefsrc_len;
	void *src = NULL;     /* IPv6 srcdest   source prefix */
	enum blackhole_type bh_type = BLACKHOLE_UNSPEC;
	afi_t afi = AFI_IP;
	struct ipaddr addr = {};

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct rtmsg));
	if (len < 0) {
		zlog_err(
			"%s: Netlink route message received with invalid size %d %zu",
			__func__, h->nlmsg_len,
			(size_t)NLMSG_LENGTH(sizeof(struct rtmsg)));
		return -1;
	}

	rtm = NLMSG_DATA(h);

	switch (rtm->rtm_type) {
	case RTN_UNICAST:
		break;
	case RTN_BLACKHOLE:
		bh_type = BLACKHOLE_NULL;
		break;
	case RTN_UNREACHABLE:
		bh_type = BLACKHOLE_REJECT;
		break;
	case RTN_PROHIBIT:
		bh_type = BLACKHOLE_ADMINPROHIB;
		break;
	default:
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Route rtm_type: %s(%d) intentionally ignoring",
				   nl_rttype_to_str(rtm->rtm_type),
				   rtm->rtm_type);
		ret = -1;
		goto done;
	}

	if ((rtm->rtm_flags & RTM_F_CLONED) ||
	    (rtm->rtm_protocol == RTPROT_REDIRECT)) {
		ret = -1;
		goto done;
	}

	/* We don't care about change notifications for the MPLS table. */
	/* TODO: Revisit this. */
	if (rtm->rtm_family == AF_MPLS) {
		ret = -1;
		goto done;
	}

	dplane_ctx_set_ns_id(ctx, ns_id);

	/* Parse attrs if necessary */
	if (tb_in != NULL) {
		tb = tb_in;
	} else {
		netlink_parse_rtattr(tb_array, RTA_MAX, RTM_RTA(rtm), len);
		tb = tb_array;
	}

	selfroute = is_selfroute(rtm->rtm_protocol);

	/* Table corresponding to route. */
	if (tb[RTA_TABLE])
		tableid = *(int *)RTA_DATA(tb[RTA_TABLE]);
	else
		tableid = rtm->rtm_table;

	/* Map flags values */
	if (rtm->rtm_flags & RTM_F_TRAP)
		flags |= ZEBRA_FLAG_TRAPPED;
	if (rtm->rtm_flags & RTM_F_OFFLOAD)
		flags |= ZEBRA_FLAG_OFFLOADED;
	if (rtm->rtm_flags & RTM_F_OFFLOAD_FAILED)
		flags |= ZEBRA_FLAG_OFFLOAD_FAILED;

	if (h->nlmsg_flags & NLM_F_APPEND)
		flags |= ZEBRA_FLAG_OUTOFSYNC;
	if (h->nlmsg_flags & NLM_F_REPLACE)
		replace = true;

	/* Route which was inserted by Zebra. */
	if (selfroute) {
		flags |= ZEBRA_FLAG_SELFROUTE;
		proto = proto2zebra(rtm->rtm_protocol, rtm->rtm_family, false);
	}
	if (tb[RTA_OIF])
		index = *(int *)RTA_DATA(tb[RTA_OIF]);

	if (tb[RTA_DST])
		dest = RTA_DATA(tb[RTA_DST]);
	else
		dest = anyaddr;

	if (tb[RTA_SRC])
		src = RTA_DATA(tb[RTA_SRC]);
	else
		src = anyaddr;

	if (tb[RTA_PREFSRC]) {
		prefsrc = RTA_DATA(tb[RTA_PREFSRC]);
		prefsrc_len = RTA_PAYLOAD(tb[RTA_PREFSRC]);
	}

	if (tb[RTA_GATEWAY]) {
		gate = RTA_DATA(tb[RTA_GATEWAY]);
		gate_len = RTA_PAYLOAD(tb[RTA_GATEWAY]);
		gate_afi = family2afi(rtm->rtm_family);
	} else if (tb[RTA_VIA] &&
		   netlink_parse_gateway_attr(tb[RTA_VIA], &gate_storage, &gate_afi)) {
		gate = &gate_storage;
		gate_len = (gate_afi == AFI_IP) ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
	}

	if (tb[RTA_NH_ID])
		nhg_id = *(uint32_t *)RTA_DATA(tb[RTA_NH_ID]);

	if (tb[RTA_PRIORITY])
		metric = *(int *)RTA_DATA(tb[RTA_PRIORITY]);

#if defined(SUPPORT_REALMS)
	if (tb[RTA_FLOW])
		tag = *(uint32_t *)RTA_DATA(tb[RTA_FLOW]);
#endif

	if (tb[RTA_METRICS]) {
		struct rtattr *mxrta[RTAX_MAX + 1];

		netlink_parse_rtattr(mxrta, RTAX_MAX, RTA_DATA(tb[RTA_METRICS]),
				     RTA_PAYLOAD(tb[RTA_METRICS]));

		if (mxrta[RTAX_MTU])
			mtu = *(uint32_t *)RTA_DATA(mxrta[RTAX_MTU]);
	}

	if (rtm->rtm_family == AF_INET) {
		p.family = AF_INET;
		if (rtm->rtm_dst_len > IPV4_MAX_BITLEN) {
			flog_err(EC_ZEBRA_NETLINK_INVALID_PREFIX_LEN,
				 "Invalid destination prefix length: %u received from kernel route change",
				 rtm->rtm_dst_len);
			ret = -1;
			goto done;
		}
		memcpy(&p.u.prefix4, dest, 4);
		p.prefixlen = rtm->rtm_dst_len;

		if (rtm->rtm_src_len != 0) {
			flog_warn(
				EC_ZEBRA_UNSUPPORTED_V4_SRCDEST,
				"unsupported IPv4 sourcedest route (dest %pFX table %u)",
				&p, tableid);
			ret = -1;
			goto done;
		}

		/* Force debug below to not display anything for source */
		src_p.prefixlen = 0;
	} else if (rtm->rtm_family == AF_INET6) {
		afi = AFI_IP6;
		p.family = AF_INET6;
		if (rtm->rtm_dst_len > IPV6_MAX_BITLEN) {
			flog_err(EC_ZEBRA_NETLINK_INVALID_PREFIX_LEN,
				 "Invalid destination prefix length: %u received from kernel route change",
				 rtm->rtm_dst_len);
			return -1;
		}
		memcpy(&p.u.prefix6, dest, 16);
		p.prefixlen = rtm->rtm_dst_len;

		src_p.family = AF_INET6;
		if (rtm->rtm_src_len > IPV6_MAX_BITLEN) {
			flog_err(EC_ZEBRA_NETLINK_INVALID_PREFIX_LEN,
				 "Invalid source prefix length: %u received from kernel route change",
				 rtm->rtm_src_len);
			return -1;
		}
		memcpy(&src_p.u.prefix6, src, 16);
		src_p.prefixlen = rtm->rtm_src_len;
	} else {
		/* We only handle the AFs we handle... */
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: unknown address-family %u", __func__,
				   rtm->rtm_family);
		ret = -1;
		goto done;
	}

	/*
	 * For ZEBRA_ROUTE_KERNEL types:
	 *
	 * The metric/priority of the route received from the kernel
	 * is a 32 bit number.  We are going to interpret the high
	 * order byte as the Admin Distance and the low order 3 bytes
	 * as the metric.
	 *
	 * This will allow us to do two things:
	 * 1) Allow the creation of kernel routes that can be
	 *    overridden by zebra.
	 * 2) Allow the old behavior for 'most' kernel route types
	 *    if a user enters 'ip route ...' v4 routes get a metric
	 *    of 0 and v6 routes get a metric of 1024.  Both of these
	 *    values will end up with a admin distance of 0, which
	 *    will cause them to win for the purposes of zebra.
	 */
	if (proto == ZEBRA_ROUTE_KERNEL) {
		distance = (metric >> 24) & 0xFF;
		metric = (metric & 0x00FFFFFF);
	}

	if (IS_ZEBRA_DEBUG_KERNEL) {
		char buf2[PREFIX_STRLEN];

		zlog_debug(
			"%s %pFX%s%s nsid: %u table_id: %u metric: %d Admin Distance: %d",
			nl_msg_type_to_str(h->nlmsg_type), &p,
			src_p.prefixlen ? " from " : "",
			src_p.prefixlen ? prefix2str(&src_p, buf2, sizeof(buf2))
					: "",
			ns_id, tableid, metric, distance);
	}

	/* Set values in ctx. Note that vrf is not set, because we can only
	 * resolve the FRR vrf info in the main pthread.
	 */
	dplane_ctx_set_afi(ctx, afi);
	dplane_ctx_set_safi(ctx, SAFI_UNICAST);
	dplane_ctx_set_table(ctx, tableid);
	dplane_ctx_set_vrf(ctx, VRF_UNKNOWN);
	dplane_ctx_set_ns_id(ctx, ns_id);
	dplane_ctx_set_dest(ctx, &p);
	if (src_p.prefixlen > 0)
		dplane_ctx_set_src(ctx, &src_p);
	else
		dplane_ctx_set_src(ctx, NULL);
	dplane_ctx_set_type(ctx, proto);
	dplane_ctx_route_set_replace(ctx, replace);
	dplane_ctx_set_flags(ctx, flags);
	dplane_ctx_set_route_metric(ctx, metric);
	dplane_ctx_set_route_mtu(ctx, mtu);
	dplane_ctx_set_distance(ctx, distance);
	dplane_ctx_set_tag(ctx, tag);

	dplane_ctx_set_ifindex(ctx, index);
	dplane_ctx_set_route_bhtype(ctx, bh_type);
	if (prefsrc) {
		/* Convert to ipaddr */
		memset(&addr, 0, sizeof(addr));

		if (afi == AFI_IP) {
			SET_IPADDR_V4(&addr);
			memcpy(&addr.ipaddr_v4, prefsrc, prefsrc_len);
		} else {
			SET_IPADDR_V6(&addr);
			memcpy(&addr.ipaddr_v6, prefsrc, prefsrc_len);
		}

		dplane_ctx_set_route_prefsrc(ctx, &addr);
	} else {
		dplane_ctx_set_route_prefsrc(ctx, NULL);
	}

	if (gate) {
		/* Convert to ipaddr */
		memset(&addr, 0, sizeof(addr));

		if (gate_afi == AFI_IP) {
			SET_IPADDR_V4(&addr);
			memcpy(&addr.ipaddr_v4, gate, gate_len);
		} else {
			SET_IPADDR_V6(&addr);
			memcpy(&addr.ipaddr_v6, gate, gate_len);
		}

		dplane_ctx_set_route_gw(ctx, &addr);
	}

	if (nhg_id > 0)
		dplane_ctx_set_nhg_id(ctx, nhg_id);

done:

	return ret;
}

/*
 * Public api for use parsing a route notification message: this notification
 * only parses the top-level route attributes, and doesn't include nexthops.
 */
int netlink_route_notify_read_ctx(struct nlmsghdr *h, ns_id_t ns_id,
				  struct zebra_dplane_ctx *ctx)
{
	/* Use the common parser for route-level netlink message info;
	 * we expect the caller to have set the context up with the correct
	 * dplane opcode, and we expect the caller to submit the resulting ctx
	 * for processing in zebra.
	 */
	return netlink_route_read_unicast_ctx(h, ns_id, NULL, ctx);
}

/*
 * Parse a route update netlink message into a typed dplane context and
 * enqueue it for the zebra master pthread. VRF lookup and RIB apply
 * live there; this function is only the decoder.
 */
static int netlink_route_change_read_unicast_internal(struct nlmsghdr *h,
						      ns_id_t ns_id, int startup)
{
	int len;
	struct rtmsg *rtm;
	struct rtattr *tb[RTA_MAX + 1];
	uint32_t nhe_id;
	struct zebra_dplane_ctx *ctx;
	int ret;

	frrtrace(3, frr_zebra, netlink_route_change_read_unicast, h, ns_id,
		 startup);

	rtm = NLMSG_DATA(h);

	if (startup && h->nlmsg_type != RTM_NEWROUTE)
		return 0;

	switch (rtm->rtm_type) {
	case RTN_UNICAST:
	case RTN_BLACKHOLE:
	case RTN_UNREACHABLE:
	case RTN_PROHIBIT:
		break;
	default:
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Route rtm_type: %s(%d) intentionally ignoring",
				   nl_rttype_to_str(rtm->rtm_type),
				   rtm->rtm_type);
		return 0;
	}

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct rtmsg));
	if (len < 0) {
		zlog_err(
			"%s: Message received from netlink is of a broken size %d %zu",
			__func__, h->nlmsg_len,
			(size_t)NLMSG_LENGTH(sizeof(struct rtmsg)));
		return -1;
	}

	if (rtm->rtm_flags & RTM_F_CLONED) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Route rtm_type: %s(%d) is CLONED intentionally ignoring",
				   nl_rttype_to_str(rtm->rtm_type), rtm->rtm_type);
		return 0;
	}
	if (rtm->rtm_protocol == RTPROT_REDIRECT) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Route rtm_type: %s(%d) is RTPROT_REDIRECT intentionally ignoring",
				   nl_rttype_to_str(rtm->rtm_type), rtm->rtm_type);

		return 0;
	}

	/* We don't care about change notifications for the MPLS table. */
	/* TODO: Revisit this. */
	if (rtm->rtm_family == AF_MPLS) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Route rtm_type: %s(%d) is MPLS intentionally ignoring",
				   nl_rttype_to_str(rtm->rtm_type), rtm->rtm_type);
		return 0;
	}

	netlink_parse_rtattr(tb, RTA_MAX, RTM_RTA(rtm), len);

	/*
	 * Allocate a context object and parse the core parts of the route
	 * message.
	 */
	ctx = dplane_ctx_alloc();

	dplane_ctx_route_init(ctx,
			      h->nlmsg_type == RTM_NEWROUTE ?
			      DPLANE_OP_ROUTE_INSTALL :
			      DPLANE_OP_ROUTE_DELETE, NULL, NULL);

	/* Finish parsing the core route info */
	ret = netlink_route_read_unicast_ctx(h, ns_id, tb, ctx);
	if (ret < 0) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Route rtm_type: %s(%d) netlink_route_read_unicast_ctx failed intentionally ignoring",
				   nl_rttype_to_str(rtm->rtm_type), rtm->rtm_type);
		dplane_ctx_fini(&ctx);
		return 0;
	}

	dplane_ctx_set_route_notif(ctx, true);
	dplane_ctx_set_startup(ctx, startup);

	/*
	 * Decode nexthops into the ctx. Interface/VRF resolution happens
	 * on the zebra master pthread; do not look up interfaces here.
	 */
	nhe_id = dplane_ctx_get_nhg_id(ctx);
	if (!nhe_id) {
		struct nexthop_group *ng = nexthop_group_new();
		const struct ipaddr *prefsrc_addr;
		const struct ipaddr *gate_addr;
		void *prefsrc = NULL;
		void *gate = NULL;
		enum blackhole_type bh_type = dplane_ctx_get_route_bhtype(ctx);
		int index = dplane_ctx_get_ifindex(ctx);
		afi_t afi = dplane_ctx_get_afi(ctx);
		afi_t gate_afi = afi;

		prefsrc_addr = dplane_ctx_get_route_prefsrc(ctx);
		if (prefsrc_addr)
			prefsrc = (void *)&(prefsrc_addr->ip.addr);

		gate_addr = dplane_ctx_get_route_gw(ctx);
		if (!IS_IPADDR_NONE(gate_addr)) {
			gate = (void *)&(gate_addr->ip.addr);
			gate_afi = IS_IPADDR_V4(gate_addr) ? AFI_IP : AFI_IP6;
		}

		if (!tb[RTA_MULTIPATH]) {
			struct nexthop *nexthop, nh;

			nh = parse_nexthop_unicast(ns_id, rtm, tb, bh_type, index, prefsrc, gate,
						   afi, gate_afi, VRF_UNKNOWN);
			nexthop = nexthop_new();
			*nexthop = nh;
			nexthop_group_add_sorted(ng, nexthop);
		} else {
			struct rtnexthop *rtnh = (struct rtnexthop *)RTA_DATA(tb[RTA_MULTIPATH]);
			uint16_t nhop_num;

			nhop_num = parse_multipath_nexthops_unicast(ns_id, ng, rtm, rtnh, tb,
								    prefsrc, VRF_UNKNOWN);
			if (nhop_num == 0) {
				nexthop_group_delete(&ng);
				ng = NULL;
			}
		}

		if (ng && ng->nexthop)
			dplane_ctx_set_nexthops(ctx, ng->nexthop);
		if (ng)
			nexthop_group_delete(&ng);
	}

	/* Hand the decoded fields off to the zebra master pthread. */
	dplane_provider_enqueue_to_zebra(ctx);
	return 0;
}

static int netlink_route_change_read_unicast(struct nlmsghdr *h, ns_id_t ns_id, int startup,
					     void *arg)
{
	return netlink_route_change_read_unicast_internal(h, ns_id, startup);
}

static struct mcast_route_data *mroute = NULL;

static int netlink_route_change_read_multicast(struct nlmsghdr *h, ns_id_t ns_id, int startup,
					       void *arg)
{
	int len;
	struct rtmsg *rtm;
	struct rtattr *tb[RTA_MAX + 1];
	struct mcast_route_data *m;
	int iif = 0;
	int count;
	int oif[256];
	int oif_count = 0;
	char oif_list[256] = "\0";
	vrf_id_t vrf;
	int table;

	assert(mroute);
	m = mroute;

	rtm = NLMSG_DATA(h);

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct rtmsg));

	netlink_parse_rtattr(tb, RTA_MAX, RTM_RTA(rtm), len);

	if (tb[RTA_TABLE])
		table = *(int *)RTA_DATA(tb[RTA_TABLE]);
	else
		table = rtm->rtm_table;

	vrf = zebra_vrf_lookup_by_table(table, ns_id);

	if (tb[RTA_IIF])
		iif = *(int *)RTA_DATA(tb[RTA_IIF]);

	if (tb[RTA_SRC]) {
		if (rtm->rtm_family == RTNL_FAMILY_IPMR)
			m->src.ipaddr_v4 =
				*(struct in_addr *)RTA_DATA(tb[RTA_SRC]);
		else
			m->src.ipaddr_v6 =
				*(struct in6_addr *)RTA_DATA(tb[RTA_SRC]);
	}

	if (tb[RTA_DST]) {
		if (rtm->rtm_family == RTNL_FAMILY_IPMR)
			m->grp.ipaddr_v4 =
				*(struct in_addr *)RTA_DATA(tb[RTA_DST]);
		else
			m->grp.ipaddr_v6 =
				*(struct in6_addr *)RTA_DATA(tb[RTA_DST]);
	}

	if (tb[RTA_EXPIRES]) {
		unsigned long long temporary;

		memcpy(&temporary, RTA_DATA(tb[RTA_EXPIRES]), sizeof(temporary));
		m->lastused = temporary;
	}

	if (tb[RTA_MULTIPATH]) {
		struct rtnexthop *rtnh =
			(struct rtnexthop *)RTA_DATA(tb[RTA_MULTIPATH]);

		len = RTA_PAYLOAD(tb[RTA_MULTIPATH]);
		for (;;) {
			if (len < (int)sizeof(*rtnh) || rtnh->rtnh_len > len)
				break;

			oif[oif_count] = rtnh->rtnh_ifindex;
			oif_count++;

			if (rtnh->rtnh_len == 0)
				break;

			len -= NLMSG_ALIGN(rtnh->rtnh_len);
			rtnh = RTNH_NEXT(rtnh);
		}
	}

	if (rtm->rtm_family == RTNL_FAMILY_IPMR) {
		SET_IPADDR_V4(&m->src);
		SET_IPADDR_V4(&m->grp);
	} else if (rtm->rtm_family == RTNL_FAMILY_IP6MR) {
		SET_IPADDR_V6(&m->src);
		SET_IPADDR_V6(&m->grp);
	} else {
		zlog_warn("%s: Invalid rtm_family received", __func__);
		return 0;
	}

	if (IS_ZEBRA_DEBUG_KERNEL) {
		struct interface *ifp = NULL;
		struct zebra_vrf *zvrf = NULL;

		for (count = 0; count < oif_count; count++) {
			ifp = if_lookup_by_index(oif[count], vrf);
			char temp[256];

			snprintf(temp, sizeof(temp), "%s(%d) ",
				 ifp ? ifp->name : "Unknown", oif[count]);
			strlcat(oif_list, temp, sizeof(oif_list));
		}
		zvrf = zebra_vrf_lookup_by_id(vrf);
		ifp = if_lookup_by_index(iif, vrf);
		zlog_debug(
			"MCAST VRF: %s(%d) %s (%pIA,%pIA) IIF: %s(%d) OIF: %s jiffies: %lld",
			zvrf_name(zvrf), vrf, nl_msg_type_to_str(h->nlmsg_type),
			&m->src, &m->grp, ifp ? ifp->name : "Unknown", iif,
			oif_list, m->lastused);
	}
	return 0;
}

int netlink_route_change(struct nlmsghdr *h, ns_id_t ns_id, int startup, void *arg)
{
	int len;
	struct rtmsg *rtm;

	rtm = NLMSG_DATA(h);

	if (!(h->nlmsg_type == RTM_NEWROUTE || h->nlmsg_type == RTM_DELROUTE)) {
		/* If this is not route add/delete message print warning. */
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Kernel message: %s NS %u", nl_msg_type_to_str(h->nlmsg_type),
				   ns_id);
		return 0;
	}

	switch (rtm->rtm_family) {
	case AF_INET:
	case AF_INET6:
		break;

	case RTNL_FAMILY_IPMR:
	case RTNL_FAMILY_IP6MR:
		/* notifications on IPMR are irrelevant to zebra, we only care
		 * about responses to RTM_GETROUTE requests we sent.
		 */
		return 0;

	default:
		flog_warn(
			EC_ZEBRA_UNKNOWN_FAMILY,
			"Invalid address family: %u received from kernel route change: %s",
			rtm->rtm_family, nl_msg_type_to_str(h->nlmsg_type));
		return 0;
	}

	/* Connected route. */
	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s %s %s proto %s NS %u",
			   nl_msg_type_to_str(h->nlmsg_type),
			   nl_family_to_str(rtm->rtm_family),
			   nl_rttype_to_str(rtm->rtm_type),
			   nl_rtproto_to_str(rtm->rtm_protocol), ns_id);


	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct rtmsg));
	if (len < 0) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s: Message received from netlink is of a broken size: %d %zu", __func__,
			 h->nlmsg_len, (size_t)NLMSG_LENGTH(sizeof(struct rtmsg)));
		return -1;
	}

	/* these are "magic" kernel-managed *unicast* routes used for
	 * outputting locally generated multicast traffic (which uses unicast
	 * handling on Linux because ~reasons~.
	 */
	if (rtm->rtm_type == RTN_MULTICAST)
		return 0;

	netlink_route_change_read_unicast(h, ns_id, startup, arg);
	return 0;
}

/* Request for specific route information from the kernel */
static int netlink_request_route(struct zebra_ns *zns, int family, int type)
{
	struct {
		struct nlmsghdr n;
		struct rtmsg rtm;
	} req;

	/* Form the request, specifying filter (rtattr) if needed. */
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_type = type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
	req.rtm.rtm_family = family;

	return netlink_request(&zns->netlink_cmd, &req);
}

/* Routing table read function using netlink interface.  Only called
   bootstrap time. */
int netlink_route_read(struct zebra_ns *zns)
{
	int ret;
	struct zebra_dplane_info dp_info;

	zebra_dplane_info_from_zns(&dp_info, zns, true /*is_cmd*/);

	/* Get IPv4 routing table. */
	ret = netlink_request_route(zns, AF_INET, RTM_GETROUTE);
	if (ret < 0)
		return ret;
	ret = netlink_parse_info(netlink_route_change_read_unicast, &zns->netlink_cmd, &dp_info, 0,
				 true, NULL, NULL);
	if (ret < 0)
		return ret;

	/* Get IPv6 routing table. */
	ret = netlink_request_route(zns, AF_INET6, RTM_GETROUTE);
	if (ret < 0)
		return ret;
	ret = netlink_parse_info(netlink_route_change_read_unicast, &zns->netlink_cmd, &dp_info, 0,
				 true, NULL, NULL);
	if (ret < 0)
		return ret;

	return 0;
}

/*
 * The function returns true if the gateway info could be added
 * to the message, otherwise false is returned.
 */
static bool _netlink_route_add_gateway_info(uint8_t route_family,
					    uint8_t gw_family,
					    struct nlmsghdr *nlmsg,
					    size_t req_size, int bytelen,
					    const struct nexthop *nexthop)
{
	if (route_family == AF_MPLS) {
		struct gw_family_t gw_fam;

		gw_fam.family = gw_family;
		if (gw_family == AF_INET)
			memcpy(&gw_fam.gate.ipv4, &nexthop->gate.ipv4, bytelen);
		else
			memcpy(&gw_fam.gate.ipv6, &nexthop->gate.ipv6, bytelen);
		if (!nl_attr_put(nlmsg, req_size, RTA_VIA, &gw_fam.family,
				 bytelen + 2))
			return false;
	} else {
		if (!(nexthop->rparent
		      && IS_MAPPED_IPV6(&nexthop->rparent->gate.ipv6))) {
			if (gw_family == AF_INET) {
				if (!nl_attr_put(nlmsg, req_size, RTA_GATEWAY,
						 &nexthop->gate.ipv4, bytelen))
					return false;
			} else {
				if (!nl_attr_put(nlmsg, req_size, RTA_GATEWAY,
						 &nexthop->gate.ipv6, bytelen))
					return false;
			}
		}
	}

	return true;
}

static int build_label_stack(struct mpls_label_stack *nh_label,
			     enum lsp_types_t nh_label_type,
			     mpls_lse_t *out_lse, char *label_buf,
			     size_t label_buf_size)
{
	char label_buf1[20];
	int num_labels = 0;

	for (int i = 0; nh_label && i < nh_label->num_labels; i++) {
		if (nh_label_type != ZEBRA_LSP_EVPN &&
		    nh_label->label[i] == MPLS_LABEL_IMPLICIT_NULL)
			continue;

		if (IS_ZEBRA_DEBUG_KERNEL) {
			if (!num_labels)
				snprintf(label_buf, label_buf_size, "label %u",
					 nh_label->label[i]);
			else {
				snprintf(label_buf1, sizeof(label_buf1), "/%u",
					 nh_label->label[i]);
				strlcat(label_buf, label_buf1, label_buf_size);
			}
		}

		if (nh_label_type == ZEBRA_LSP_EVPN)
			out_lse[num_labels] = label2vni(&nh_label->label[i]);
		else
			out_lse[num_labels] =
				mpls_lse_encode(nh_label->label[i], 0, 0, 0);
		num_labels++;
	}

	return num_labels;
}

static bool _netlink_nexthop_encode_dvni_label(const struct nexthop *nexthop,
					       struct nlmsghdr *nlmsg,
					       mpls_lse_t *out_lse,
					       size_t buflen, char *label_buf)
{
	struct in_addr ipv4;
	uint16_t ival;

	if (!nl_attr_put64(nlmsg, buflen, LWTUNNEL_IP_ID,
			   htonll((uint64_t)out_lse[0])))
		return false;

	if (nexthop->type == NEXTHOP_TYPE_IPV4_IFINDEX) {
		if (!nl_attr_put(nlmsg, buflen, LWTUNNEL_IP_DST, &nexthop->gate.ipv4,
				 IPV4_MAX_BYTELEN))
			return false;

	} else if (nexthop->type == NEXTHOP_TYPE_IPV6_IFINDEX) {
		if (IS_MAPPED_IPV6(&nexthop->gate.ipv6)) {
			ipv4_mapped_ipv6_to_ipv4(&nexthop->gate.ipv6, &ipv4);
			if (!nl_attr_put(nlmsg, buflen, LWTUNNEL_IP_DST, &ipv4, IPV4_MAX_BYTELEN))
				return false;

		} else {
			if (!nl_attr_put(nlmsg, buflen, LWTUNNEL_IP6_DST, &nexthop->gate.ipv6,
					 IPV6_MAX_BYTELEN))
				return false;

			/* This FLAGS value needs to be in net order */
			ival = htons(1U << IP_TUNNEL_CSUM_BIT);
			if (!nl_attr_put16(nlmsg, buflen, LWTUNNEL_IP6_FLAGS, ival))
				return false;
		}
	} else {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"%s: nexthop %pNHv %s must NEXTHOP_TYPE_IPV*_IFINDEX to be vxlan encapped",
				__func__, nexthop, label_buf);

		return false;
	}

	return true;
}

static bool _netlink_route_encode_label_info(const struct nexthop *nexthop,
					     struct nlmsghdr *nlmsg,
					     size_t buflen, struct rtmsg *rtmsg,
					     char *label_buf,
					     size_t label_buf_size)
{
	mpls_lse_t out_lse[MPLS_MAX_LABELS];
	int num_labels;
	struct rtattr *nest;
	struct mpls_label_stack *nh_label;
	enum lsp_types_t nh_label_type;
	enum lwtunnel_encap_types encap_type = LWTUNNEL_ENCAP_IP;

	nh_label = nexthop->nh_label;
	nh_label_type = nexthop->nh_label_type;

	/*
	 * label_buf is *only* currently used within debugging.
	 * As such when we assign it we are guarding it inside
	 * a debug test.  If you want to change this make sure
	 * you fix this assumption
	 */
	label_buf[0] = '\0';

	num_labels = build_label_stack(nh_label, nh_label_type, out_lse,
				       label_buf, label_buf_size);

	if (num_labels && nh_label_type == ZEBRA_LSP_EVPN) {
		if (nexthop->type == NEXTHOP_TYPE_IPV6_IFINDEX &&
		    !IS_MAPPED_IPV6(&nexthop->gate.ipv6))
			encap_type = LWTUNNEL_ENCAP_IP6;

		if (!nl_attr_put16(nlmsg, buflen, RTA_ENCAP_TYPE,
				   encap_type))
			return false;

		nest = nl_attr_nest(nlmsg, buflen, RTA_ENCAP);
		if (!nest)
			return false;

		if (_netlink_nexthop_encode_dvni_label(nexthop, nlmsg, out_lse,
						       buflen,
						       label_buf) == false)
			return false;

		nl_attr_nest_end(nlmsg, nest);

	} else if (num_labels) {
		/* Set the BoS bit */
		out_lse[num_labels - 1] |= htonl(1 << MPLS_LS_S_SHIFT);

		if (rtmsg->rtm_family == AF_MPLS) {
			if (!nl_attr_put(nlmsg, buflen, RTA_NEWDST, &out_lse,
					 num_labels * sizeof(mpls_lse_t)))
				return false;
		} else {
			if (!nl_attr_put16(nlmsg, buflen, RTA_ENCAP_TYPE,
					   LWTUNNEL_ENCAP_MPLS))
				return false;

			nest = nl_attr_nest(nlmsg, buflen, RTA_ENCAP);
			if (!nest)
				return false;

			if (!nl_attr_put(nlmsg, buflen, MPLS_IPTUNNEL_DST,
					 &out_lse,
					 num_labels * sizeof(mpls_lse_t)))
				return false;
			nl_attr_nest_end(nlmsg, nest);
		}
	}

	return true;
}

static bool _netlink_route_encode_nexthop_src(const struct nexthop *nexthop,
					      int family,
					      struct nlmsghdr *nlmsg,
					      size_t buflen, int bytelen)
{
	if (family == AF_INET) {
		if (nexthop->rmap_src.ipv4.s_addr != INADDR_ANY) {
			if (!nl_attr_put(nlmsg, buflen, RTA_PREFSRC,
					 &nexthop->rmap_src.ipv4, bytelen))
				return false;
		} else if (nexthop->src.ipv4.s_addr != INADDR_ANY) {
			if (!nl_attr_put(nlmsg, buflen, RTA_PREFSRC,
					 &nexthop->src.ipv4, bytelen))
				return false;
		}
	} else if (family == AF_INET6) {
		if (!IN6_IS_ADDR_UNSPECIFIED(&nexthop->rmap_src.ipv6)) {
			if (!nl_attr_put(nlmsg, buflen, RTA_PREFSRC,
					 &nexthop->rmap_src.ipv6, bytelen))
				return false;
		} else if (!IN6_IS_ADDR_UNSPECIFIED(&nexthop->src.ipv6)) {
			if (!nl_attr_put(nlmsg, buflen, RTA_PREFSRC,
					 &nexthop->src.ipv6, bytelen))
				return false;
		}
	}

	return true;
}

/*
 * Fill a bare SRv6 SRH (struct ipv6_sr_hdr + the segment list) into @srh for
 * @num SIDs.  Segments are written in reverse wire order (segments[0] is the
 * last SID visited).  The caller must have zeroed the buffer and sized it for
 * SRH_BASE_HEADER_LENGTH + SRH_SEGMENT_LENGTH * num bytes.  Returns the SRH
 * length in bytes.
 *
 * Single source of the SRH layout, shared by fill_seg6ipt_encap() (which wraps
 * it in a seg6_iptunnel_encap for route lwtunnel encap) and the sr6 netdev
 * creation (IFLA_SR6_SEGS, which takes the bare SRH).
 */
size_t fill_srh(struct ipv6_sr_hdr *srh, const struct in6_addr *segs, int num)
{
	size_t srhlen = SRH_BASE_HEADER_LENGTH + SRH_SEGMENT_LENGTH * num;
	int i;

	srh->hdrlen = (srhlen >> 3) - 1;
	srh->type = 4; /* RFC 8754 SRH */
	srh->segments_left = num - 1;
	srh->first_segment = num - 1;

	for (i = 0; i < num; i++)
		memcpy(&srh->segments[num - i - 1], &segs[i], sizeof(struct in6_addr));

	return srhlen;
}

static ssize_t fill_seg6ipt_encap(char *buffer, size_t buflen,
				  struct seg6_seg_stack *segs)
{
	struct seg6_iptunnel_encap *ipt;
	struct ipv6_sr_hdr *srh;
	size_t srhlen;

	if (segs->num_segs > SRV6_MAX_SEGS) {
		/* Exceeding maximum supported SIDs */
		return -1;
	}

	srhlen = SRH_BASE_HEADER_LENGTH + SRH_SEGMENT_LENGTH * segs->num_segs;

	if (buflen < (sizeof(struct seg6_iptunnel_encap) + srhlen))
		return -1;

	memset(buffer, 0, buflen);

	ipt = (struct seg6_iptunnel_encap *)buffer;

	/*
	 * Note: even if Zebra is capable of programming all the SRv6
	 * Headend Behaviors defined in RFC 8986, FRR daemons may support
	 * only a subset of them.
	 * Daemons need to be extended individually to support additional
	 * behaviors.
	 */
	switch (segs->encap_behavior) {
	case SRV6_HEADEND_BEHAVIOR_H_INSERT:
		ipt->mode = SEG6_IPTUN_MODE_INLINE;
		break;
	case SRV6_HEADEND_BEHAVIOR_H_ENCAPS:
		ipt->mode = SEG6_IPTUN_MODE_ENCAP;
		break;
	case SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED:
		ipt->mode = SEG6_IPTUN_MODE_ENCAP_RED;
		break;
	case SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2:
		ipt->mode = SEG6_IPTUN_MODE_L2ENCAP;
		break;
	case SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED:
		ipt->mode = SEG6_IPTUN_MODE_L2ENCAP_RED;
		break;
	}

	srh = (struct ipv6_sr_hdr *)&ipt->srh;
	fill_srh(srh, segs->seg, segs->num_segs);

	return sizeof(struct seg6_iptunnel_encap) + srhlen;
}

static bool _netlink_nexthop_encode_seg6_info(struct nlmsghdr *nlmsg, size_t buflen,
					      struct seg6_seg_stack *segs)
{
	char tun_buf[4096];
	ssize_t tun_len;

	tun_len = fill_seg6ipt_encap(tun_buf, sizeof(tun_buf), segs);
	if (tun_len < 0)
		return false;
	if (!nl_attr_put(nlmsg, buflen, SEG6_IPTUNNEL_SRH, tun_buf, tun_len))
		return false;

	if (!sid_zero_ipv6(&segs->encap_source) &&
	    !nl_attr_put(nlmsg, buflen, SEG6_IPTUNNEL_SRC, &segs->encap_source,
			 sizeof(struct in6_addr)))
		return false;

	return true;
}

static bool
_netlink_nexthop_encode_seg6local_flavor(const struct nexthop *nexthop,
					 struct nlmsghdr *nlmsg, size_t buflen)
{
	struct rtattr *nest;
	struct seg6local_flavors_info *flv;

	assert(nexthop);

	if (!nexthop->nh_srv6)
		return false;

	flv = &nexthop->nh_srv6->seg6local_ctx.flv;

	if (flv->flv_ops == ZEBRA_SEG6_LOCAL_FLV_OP_UNSPEC)
		return true;

	nest = nl_attr_nest(nlmsg, buflen, SEG6_LOCAL_FLAVORS);
	if (!nest)
		return false;

	if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_FLV_OPERATION,
			   flv->flv_ops))
		return false;

	if (flv->lcblock_len)
		if (!nl_attr_put8(nlmsg, buflen, SEG6_LOCAL_FLV_LCBLOCK_BITS,
				  flv->lcblock_len))
			return false;

	if (flv->lcnode_func_len)
		if (!nl_attr_put8(nlmsg, buflen, SEG6_LOCAL_FLV_LCNODE_FN_BITS,
				  flv->lcnode_func_len))
			return false;

	nl_attr_nest_end(nlmsg, nest);

	return true;
}

static bool _netlink_nexthop_encode_seg6local_info(const struct nexthop *nexthop,
						   struct nlmsghdr *nlmsg, size_t buflen)
{
	const struct seg6local_context *ctx;

	ctx = &nexthop->nh_srv6->seg6local_ctx;

	switch (nexthop->nh_srv6->seg6local_action) {
	case ZEBRA_SEG6_LOCAL_ACTION_END:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END))
			return false;
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_X:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_X))
			return false;
		if (!nl_attr_put(nlmsg, buflen, SEG6_LOCAL_NH6, &ctx->nh6, sizeof(struct in6_addr)))
			return false;
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_OIF, ctx->ifindex))
			return false;
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_T:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_T))
			return false;
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_TABLE, ctx->table))
			return false;
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_DX4:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_DX4))
			return false;
		if (!nl_attr_put(nlmsg, buflen, SEG6_LOCAL_NH4, &ctx->nh4, sizeof(struct in_addr)))
			return false;
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_DX6:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_DX6))
			return false;
		if (!nl_attr_put(nlmsg, buflen, SEG6_LOCAL_NH6, &ctx->nh6, sizeof(struct in6_addr)))
			return false;
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_DT6:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_DT6))
			return false;
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_TABLE, ctx->table))
			return false;
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_DT4:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_DT4))
			return false;
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_VRFTABLE, ctx->table))
			return false;
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_DT46:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_DT46))
			return false;
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_VRFTABLE, ctx->table))
			return false;
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_B6_ENCAP:
		if (!netlink_nexthop_msg_encode_end_b6_encaps(nlmsg, nexthop, buflen))
			return false;
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_DX2:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_DX2))
			return false;
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_OIF, ctx->ifindex))
			return false;
		break;
	/* RFC 8986 Section 4.11 - bridge-domain unicast MAC lookup.
	 * Kernel attribute SEG6_LOCAL_L2DEV (NOT SEG6_LOCAL_OIF): the kernel
	 * resolves the bridge via netdev_master_upper_dev_get(l2dev) and runs
	 * the FDB lookup on the inner dst MAC; l2dev's xmit() is never called,
	 * so pointing at an sr6-* encap port is loop-safe.
	 */
	case ZEBRA_SEG6_LOCAL_ACTION_END_DT2U:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_DT2U))
			return false;
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_L2DEV, ctx->ifindex))
			return false;
		if (ctx->dt2_bd && !nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_VRFTABLE, ctx->dt2_bd))
			return false;
		break;
	/* RFC 8986 Section 4.12 - bridge-domain BUM flooding. */
	case ZEBRA_SEG6_LOCAL_ACTION_END_DT2M:
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_DT2M))
			return false;
		if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_L2DEV, ctx->ifindex))
			return false;
		if (ctx->dt2_bd && !nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_VRFTABLE, ctx->dt2_bd))
			return false;
		break;
	case ZEBRA_SEG6_LOCAL_ACTION_END_B6:
	case ZEBRA_SEG6_LOCAL_ACTION_END_BM:
	case ZEBRA_SEG6_LOCAL_ACTION_END_S:
	case ZEBRA_SEG6_LOCAL_ACTION_END_AS:
	case ZEBRA_SEG6_LOCAL_ACTION_END_AM:
	case ZEBRA_SEG6_LOCAL_ACTION_END_BPF:
	case ZEBRA_SEG6_LOCAL_ACTION_UNSPEC:
		zlog_err("%s: unsupported seg6local behavior, action=%u", __func__,
			 nexthop->nh_srv6->seg6local_action);
		return false;
	}

	if (!_netlink_nexthop_encode_seg6local_flavor(nexthop, nlmsg, buflen))
		return false;

	return true;
}

/* This function takes a nexthop as argument and adds
 * the appropriate netlink attributes to an existing
 * netlink message.
 *
 * @param routedesc: Human readable description of route type
 *                   (direct/recursive, single-/multipath)
 * @param bytelen: Length of addresses in bytes.
 * @param nexthop: Nexthop information
 * @param nlmsg: nlmsghdr structure to fill in.
 * @param req_size: The size allocated for the message.
 *
 * The function returns true if the nexthop could be added
 * to the message, otherwise false is returned.
 */
static bool _netlink_route_build_singlepath(const struct prefix *p,
					    const char *routedesc, int bytelen,
					    const struct nexthop *nexthop,
					    struct nlmsghdr *nlmsg,
					    struct rtmsg *rtmsg,
					    size_t req_size, int cmd)
{

	char label_buf[256];
	char addrstr[INET6_ADDRSTRLEN];

	assert(nexthop);

	if (!_netlink_route_encode_label_info(nexthop, nlmsg, req_size, rtmsg,
					      label_buf, sizeof(label_buf)))
		return false;

	if (nexthop->nh_srv6) {
		if (nexthop->nh_srv6->seg6local_action !=
		    ZEBRA_SEG6_LOCAL_ACTION_UNSPEC) {
			struct rtattr *nest;

			if (!nl_attr_put16(nlmsg, req_size, RTA_ENCAP_TYPE,
					   LWTUNNEL_ENCAP_SEG6_LOCAL))
				return false;

			nest = nl_attr_nest(nlmsg, req_size, RTA_ENCAP);
			if (!nest)
				return false;

			if (!_netlink_nexthop_encode_seg6local_info(nexthop, nlmsg, req_size))
				return false;

			nl_attr_nest_end(nlmsg, nest);
		}

		if (nexthop->nh_srv6->seg6_segs && nexthop->nh_srv6->seg6_segs->num_segs &&
		    !sid_zero(nexthop->nh_srv6->seg6_segs)) {
			struct rtattr *nest;

			if (!nl_attr_put16(nlmsg, req_size, RTA_ENCAP_TYPE,
					  LWTUNNEL_ENCAP_SEG6))
				return false;
			nest = nl_attr_nest(nlmsg, req_size, RTA_ENCAP);
			if (!nest)
				return false;
			if (!_netlink_nexthop_encode_seg6_info(nlmsg, req_size,
							       nexthop->nh_srv6->seg6_segs))
				return false;
			nl_attr_nest_end(nlmsg, nest);
		}
	}

	if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ONLINK))
		rtmsg->rtm_flags |= RTNH_F_ONLINK;

	if (is_route_v4_over_v6(rtmsg->rtm_family, nexthop->type)) {
		rtmsg->rtm_flags |= RTNH_F_ONLINK;
		if (!add_v4_over_v6_rta_via_attr(nlmsg, req_size, nexthop))
			return false;
		if (!nl_attr_put32(nlmsg, req_size, RTA_OIF, nexthop->ifindex))
			return false;

		if (cmd == RTM_NEWROUTE) {
			if (!_netlink_route_encode_nexthop_src(
				    nexthop, AF_INET, nlmsg, req_size, bytelen))
				return false;
		}

		if (IS_ZEBRA_DEBUG_KERNEL) {
			inet_ntop(nexthop->type == NEXTHOP_TYPE_IPV6 ||
						  nexthop->type == NEXTHOP_TYPE_IPV6_IFINDEX
					  ? AF_INET6
					  : AF_INET,
				  &nexthop->gate, addrstr, sizeof(addrstr));
			zlog_debug("%s: 5549 (%s): %pFX nexthop via %s %s if %u vrf %u", __func__,
				   routedesc, p, addrstr, label_buf, nexthop->ifindex,
				   nexthop->vrf_id);
		}
		return true;
	}

	if (nexthop->type == NEXTHOP_TYPE_IPV4
	    || nexthop->type == NEXTHOP_TYPE_IPV4_IFINDEX) {
		/* Send deletes to the kernel without specifying the next-hop */
		if (cmd != RTM_DELROUTE) {
			if (!_netlink_route_add_gateway_info(
				    rtmsg->rtm_family, AF_INET, nlmsg, req_size,
				    bytelen, nexthop))
				return false;
		}

		if (cmd == RTM_NEWROUTE) {
			if (!_netlink_route_encode_nexthop_src(
				    nexthop, AF_INET, nlmsg, req_size, bytelen))
				return false;
		}

		if (IS_ZEBRA_DEBUG_KERNEL) {
			inet_ntop(AF_INET, &nexthop->gate.ipv4, addrstr,
				  sizeof(addrstr));
			zlog_debug("%s: (%s): %pFX nexthop via %s %s if %u vrf %u",
				   __func__, routedesc, p, addrstr, label_buf,
				   nexthop->ifindex, nexthop->vrf_id);
		}
	}

	if (!is_route_v4_over_v6(rtmsg->rtm_family, nexthop->type) &&
	    (nexthop->type == NEXTHOP_TYPE_IPV6 || nexthop->type == NEXTHOP_TYPE_IPV6_IFINDEX)) {
		if (!_netlink_route_add_gateway_info(rtmsg->rtm_family,
						     AF_INET6, nlmsg, req_size,
						     bytelen, nexthop))
			return false;

		if (cmd == RTM_NEWROUTE) {
			if (!_netlink_route_encode_nexthop_src(
				    nexthop, AF_INET6, nlmsg, req_size,
				    bytelen))
				return false;
		}

		if (IS_ZEBRA_DEBUG_KERNEL) {
			inet_ntop(AF_INET6, &nexthop->gate.ipv6, addrstr,
				  sizeof(addrstr));
			zlog_debug("%s: (%s): %pFX nexthop via %s %s if %u vrf %u",
				   __func__, routedesc, p, addrstr, label_buf,
				   nexthop->ifindex, nexthop->vrf_id);
		}
	}

	/*
	 * We have the ifindex so we should always send it
	 * This is especially useful if we are doing route
	 * leaking.
	 */
	if (nexthop->type != NEXTHOP_TYPE_BLACKHOLE) {
		if (!nl_attr_put32(nlmsg, req_size, RTA_OIF, nexthop->ifindex))
			return false;
	}

	if (nexthop->type == NEXTHOP_TYPE_IFINDEX) {
		if (cmd == RTM_NEWROUTE) {
			if (!_netlink_route_encode_nexthop_src(
				    nexthop, AF_INET, nlmsg, req_size, bytelen))
				return false;
		}

		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: (%s): %pFX nexthop via if %u vrf %u",
				   __func__, routedesc, p, nexthop->ifindex,
				   nexthop->vrf_id);
	}

	return true;
}

/* This function appends tag value as rtnl flow attribute
 * to the given netlink msg only if value is less than 256.
 * Used only if SUPPORT_REALMS enabled.
 *
 * @param nlmsg: nlmsghdr structure to fill in.
 * @param maxlen: The size allocated for the message.
 * @param tag: The route tag.
 *
 * The function returns true if the flow attribute could
 * be added to the message, otherwise false is returned.
 */
static inline bool _netlink_set_tag(struct nlmsghdr *n, unsigned int maxlen,
				    route_tag_t tag)
{
	if (tag > 0 && tag <= 255) {
		if (!nl_attr_put32(n, maxlen, RTA_FLOW, tag))
			return false;
	}
	return true;
}

/*
 * The function returns true if the attribute could be added
 * to the message, otherwise false is returned.
 */
static int netlink_route_nexthop_encap(bool fpm, struct nlmsghdr *n,
				       size_t nlen, const struct nexthop *nh)
{
	struct rtattr *nest;

	if (!fpm)
		return true;

	switch (nh->nh_encap_type) {
	case NET_VXLAN:
		if (!nl_attr_put16(n, nlen, RTA_ENCAP_TYPE, nh->nh_encap_type))
			return false;

		nest = nl_attr_nest(n, nlen, RTA_ENCAP);
		if (!nest)
			return false;

		if (!nl_attr_put32(n, nlen, 0 /* VXLAN_VNI */, nh->nh_encap.vni))
			return false;
		nl_attr_nest_end(n, nest);
		break;
	}

	return true;
}

/* This function takes a nexthop as argument and
 * appends to the given netlink msg. If the nexthop
 * defines a preferred source, the src parameter
 * will be modified to point to that src, otherwise
 * it will be kept unmodified.
 *
 * @param routedesc: Human readable description of route type
 *                   (direct/recursive, single-/multipath)
 * @param bytelen: Length of addresses in bytes.
 * @param nexthop: Nexthop information
 * @param nlmsg: nlmsghdr structure to fill in.
 * @param req_size: The size allocated for the message.
 * @param src: pointer pointing to a location where
 *             the prefsrc should be stored.
 *
 * The function returns true if the nexthop could be added
 * to the message, otherwise false is returned.
 */
static bool _netlink_route_build_multipath(const struct prefix *p,
					   const char *routedesc, int bytelen,
					   const struct nexthop *nexthop,
					   struct nlmsghdr *nlmsg,
					   size_t req_size, struct rtmsg *rtmsg,
					   const union g_addr **src,
					   route_tag_t tag, bool fpm)
{
	char label_buf[256];
	struct rtnexthop *rtnh;
	char addrstr[INET6_ADDRSTRLEN];

	rtnh = nl_attr_rtnh(nlmsg, req_size);
	if (rtnh == NULL)
		return false;

	assert(nexthop);

	if (!_netlink_route_encode_label_info(nexthop, nlmsg, req_size, rtmsg,
					      label_buf, sizeof(label_buf)))
		return false;

	if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ONLINK))
		rtnh->rtnh_flags |= RTNH_F_ONLINK;

	if (is_route_v4_over_v6(rtmsg->rtm_family, nexthop->type)) {
		rtnh->rtnh_flags |= RTNH_F_ONLINK;
		if (!add_v4_over_v6_rta_via_attr(nlmsg, req_size, nexthop))
			return false;
		rtnh->rtnh_ifindex = nexthop->ifindex;
		if (nexthop->weight)
			rtnh->rtnh_hops = nexthop->weight - 1;

		if (nexthop->rmap_src.ipv4.s_addr != INADDR_ANY)
			*src = &nexthop->rmap_src;
		else if (nexthop->src.ipv4.s_addr != INADDR_ANY)
			*src = &nexthop->src;

		if (IS_ZEBRA_DEBUG_KERNEL) {
			inet_ntop(nexthop->type == NEXTHOP_TYPE_IPV6 ||
						  nexthop->type == NEXTHOP_TYPE_IPV6_IFINDEX
					  ? AF_INET6
					  : AF_INET,
				  &nexthop->gate, addrstr, sizeof(addrstr));
			zlog_debug("%s: 5549 (%s): %pFX nexthop via %s %s if %u vrf %u", __func__,
				   routedesc, p, addrstr, label_buf, nexthop->ifindex,
				   nexthop->vrf_id);
		}
		nl_attr_rtnh_end(nlmsg, rtnh);
		return true;
	}

	if (nexthop->type == NEXTHOP_TYPE_IPV4
	    || nexthop->type == NEXTHOP_TYPE_IPV4_IFINDEX) {
		if (!_netlink_route_add_gateway_info(rtmsg->rtm_family, AF_INET,
						     nlmsg, req_size, bytelen,
						     nexthop))
			return false;

		if (nexthop->rmap_src.ipv4.s_addr != INADDR_ANY)
			*src = &nexthop->rmap_src;
		else if (nexthop->src.ipv4.s_addr != INADDR_ANY)
			*src = &nexthop->src;

		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: (%s): %pFX nexthop via %pI4 %s if %u vrf %u",
				   __func__, routedesc, p, &nexthop->gate.ipv4,
				   label_buf, nexthop->ifindex, nexthop->vrf_id);
	}

	if (!is_route_v4_over_v6(rtmsg->rtm_family, nexthop->type) &&
	    (nexthop->type == NEXTHOP_TYPE_IPV6 || nexthop->type == NEXTHOP_TYPE_IPV6_IFINDEX)) {
		if (!_netlink_route_add_gateway_info(rtmsg->rtm_family,
						     AF_INET6, nlmsg, req_size,
						     bytelen, nexthop))
			return false;

		if (!IN6_IS_ADDR_UNSPECIFIED(&nexthop->rmap_src.ipv6))
			*src = &nexthop->rmap_src;
		else if (!IN6_IS_ADDR_UNSPECIFIED(&nexthop->src.ipv6))
			*src = &nexthop->src;

		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: (%s): %pFX nexthop via %pI6 %s if %u vrf %u",
				   __func__, routedesc, p, &nexthop->gate.ipv6,
				   label_buf, nexthop->ifindex, nexthop->vrf_id);
	}

	/*
	 * We have figured out the ifindex so we should always send it
	 * This is especially useful if we are doing route
	 * leaking.
	 */
	if (nexthop->type != NEXTHOP_TYPE_BLACKHOLE)
		rtnh->rtnh_ifindex = nexthop->ifindex;

	/* ifindex */
	if (nexthop->type == NEXTHOP_TYPE_IFINDEX) {
		if (nexthop->rmap_src.ipv4.s_addr != INADDR_ANY)
			*src = &nexthop->rmap_src;
		else if (nexthop->src.ipv4.s_addr != INADDR_ANY)
			*src = &nexthop->src;

		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: (%s): %pFX nexthop via if %u vrf %u",
				   __func__, routedesc, p, nexthop->ifindex,
				   nexthop->vrf_id);
	}

	if (nexthop->weight)
		rtnh->rtnh_hops = nexthop->weight - 1;

	if (!_netlink_set_tag(nlmsg, req_size, tag))
		return false;

	/*
	 * Add encapsulation information when installing via
	 * FPM.
	 */
	if (!netlink_route_nexthop_encap(fpm, nlmsg, req_size, nexthop))
		return false;

	nl_attr_rtnh_end(nlmsg, rtnh);
	return true;
}

static inline bool
_netlink_mpls_build_singlepath(const struct prefix *p, const char *routedesc,
			       const struct zebra_nhlfe *nhlfe,
			       struct nlmsghdr *nlmsg, struct rtmsg *rtmsg,
			       size_t req_size, int cmd)
{
	int bytelen;
	uint8_t family;

	family = NHLFE_FAMILY(nhlfe);
	bytelen = (family == AF_INET ? 4 : 16);
	return _netlink_route_build_singlepath(p, routedesc, bytelen,
					       nhlfe->nexthop, nlmsg, rtmsg,
					       req_size, cmd);
}


static inline bool
_netlink_mpls_build_multipath(const struct prefix *p, const char *routedesc,
			      const struct zebra_nhlfe *nhlfe,
			      struct nlmsghdr *nlmsg, size_t req_size,
			      struct rtmsg *rtmsg, const union g_addr **src)
{
	int bytelen;
	uint8_t family;

	family = NHLFE_FAMILY(nhlfe);
	bytelen = (family == AF_INET ? 4 : 16);
	return _netlink_route_build_multipath(p, routedesc, bytelen,
					      nhlfe->nexthop, nlmsg, req_size,
					      rtmsg, src, 0, false);
}

static void _netlink_mpls_debug(int cmd, uint32_t label, const char *routedesc)
{
	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("netlink_mpls_multipath_msg_encode() (%s): %s %u/20",
			   routedesc, nl_msg_type_to_str(cmd), label);
}

static int netlink_neigh_update(int cmd, int ifindex, void *addr, char *lla,
				int llalen, ns_id_t ns_id, uint8_t family,
				bool permanent, uint8_t protocol)
{
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char buf[256];
	} req;

	struct zebra_ns *zns = zebra_ns_lookup(ns_id);

	memset(&req, 0, sizeof(req));

	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.n.nlmsg_flags = NLM_F_CREATE | NLM_F_REQUEST;
	req.n.nlmsg_type = cmd; // RTM_NEWNEIGH or RTM_DELNEIGH
	req.n.nlmsg_pid = zns->netlink_cmd.snl.nl_pid;

	req.ndm.ndm_family = family;
	req.ndm.ndm_ifindex = ifindex;
	req.ndm.ndm_type = RTN_UNICAST;
	if (cmd == RTM_NEWNEIGH) {
		if (!permanent)
			req.ndm.ndm_state = NUD_REACHABLE;
		else
			req.ndm.ndm_state = NUD_PERMANENT;
	} else
		req.ndm.ndm_state = NUD_FAILED;

	if (!nl_attr_put(&req.n, sizeof(req), NDA_PROTOCOL, &protocol, sizeof(protocol)))
		return -1;

	req.ndm.ndm_type = RTN_UNICAST;
	if (!nl_attr_put(&req.n, sizeof(req), NDA_DST, addr, family2addrsize(family)))
		return -1;

	if (lla && !nl_attr_put(&req.n, sizeof(req), NDA_LLADDR, lla, llalen))
		return -1;

	if (IS_ZEBRA_DEBUG_KERNEL) {
		char ip_str[INET6_ADDRSTRLEN + 8];
		struct interface *ifp = if_lookup_by_index_per_ns(
			zebra_ns_lookup(ns_id), ifindex);
		if (ifp) {
			if (family == AF_INET6)
				snprintfrr(ip_str, sizeof(ip_str), "ipv6 %pI6",
					   (struct in6_addr *)addr);
			else
				snprintfrr(ip_str, sizeof(ip_str), "ipv4 %pI4",
					   (in_addr_t *)addr);
			zlog_debug(
				"%s: %s ifname %s ifindex %u addr %s mac %pEA vrf %s(%u)",
				__func__, nl_msg_type_to_str(cmd), ifp->name,
				ifindex, ip_str, (struct ethaddr *)lla,
				vrf_id_to_name(ifp->vrf->vrf_id),
				ifp->vrf->vrf_id);
		}
	}
	return netlink_talk(netlink_talk_filter, &req.n, &zns->netlink_cmd, zns, false, NULL, NULL);
}

static bool nexthop_set_src(const struct nexthop *nexthop, int family,
			    union g_addr *src)
{
	if (family == AF_INET) {
		if (nexthop->rmap_src.ipv4.s_addr != INADDR_ANY) {
			src->ipv4 = nexthop->rmap_src.ipv4;
			return true;
		} else if (nexthop->src.ipv4.s_addr != INADDR_ANY) {
			src->ipv4 = nexthop->src.ipv4;
			return true;
		}
	} else if (family == AF_INET6) {
		if (!IN6_IS_ADDR_UNSPECIFIED(&nexthop->rmap_src.ipv6)) {
			src->ipv6 = nexthop->rmap_src.ipv6;
			return true;
		} else if (!IN6_IS_ADDR_UNSPECIFIED(&nexthop->src.ipv6)) {
			src->ipv6 = nexthop->src.ipv6;
			return true;
		}
	}

	return false;
}

/*
 * Returns true if any non-recursive, active nexthop in @ng carries a
 * seg6local encapsulation action.
 *
 * The per-EVI SRv6 L2 EVPN local-SID decap routes (End.DT2U / End.DT2M /
 * End.DX2, and the L3 End.DT46) must be installed with inline nexthops in
 * RTM_NEWROUTE, NOT via a kernel nexthop-group object (RTA_NH_ID): routing
 * these local SIDs through the NHG path does not preserve the per-route
 * seg6local decap action -- the local SID routes silently fail to install
 * (verified: the sr6/bum-sr6 decap netdevs and their End.DT2U/DT2M/DX2
 * routes never appear in the kernel, breaking all L2 EVPN forwarding).  A
 * lone transit End SID can ride an NHG, but these decap SIDs -- which bind an
 * on-demand sr6/bum-sr6/vpws netdev as their l2dev/oif -- cannot, so force
 * the inline path whenever a seg6local action is present.
 */
static bool nexthop_group_has_seg6local(const struct nexthop_group *ng)
{
	const struct nexthop *nh;

	for (ALL_NEXTHOPS_PTR(ng, nh)) {
		if (CHECK_FLAG(nh->flags, NEXTHOP_FLAG_RECURSIVE))
			continue;
		if (nh->nh_srv6 && nh->nh_srv6->seg6local_action != ZEBRA_SEG6_LOCAL_ACTION_UNSPEC)
			return true;
	}
	return false;
}

/*
 * Routing table change via netlink interface, using a dataplane context object
 *
 * Returns -1 on failure, 0 when the msg doesn't fit entirely in the buffer
 * otherwise the number of bytes written to buf.
 */
ssize_t netlink_route_multipath_msg_encode(int cmd, struct zebra_dplane_ctx *ctx,
					   uint8_t *data, size_t datalen,
					   bool fpm, bool force_nhg,
					   bool force_rr)
{
	int bytelen;
	struct nexthop *nexthop = NULL;
	unsigned int nexthop_num;
	const char *routedesc;
	bool setsrc = false;
	union g_addr src;
	const struct prefix *p, *src_p;
	uint32_t table_id;
	route_tag_t tag = 0;

	struct {
		struct nlmsghdr n;
		struct rtmsg r;
		char buf[];
	} *req = (void *)data;

	p = dplane_ctx_get_dest(ctx);
	src_p = dplane_ctx_get_src(ctx);

	if (datalen < sizeof(*req))
		return 0;

	memset(req, 0, sizeof(*req));

	bytelen = (p->family == AF_INET ? 4 : 16);

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
	req->n.nlmsg_flags = NLM_F_CREATE | NLM_F_REQUEST;

	if (((cmd == RTM_NEWROUTE) && ((p->family == AF_INET) || kernel_nexthops_supported() ||
				       zrouter.zav.v6_rr_semantics)) ||
	    force_rr)
		req->n.nlmsg_flags |= NLM_F_REPLACE;

	req->n.nlmsg_type = cmd;

	req->n.nlmsg_pid = dplane_ctx_get_nl_pid(ctx);

	req->r.rtm_family = p->family;
	req->r.rtm_dst_len = p->prefixlen;
	req->r.rtm_src_len = src_p ? src_p->prefixlen : 0;
	req->r.rtm_scope = RT_SCOPE_UNIVERSE;

	if (cmd == RTM_DELROUTE)
		req->r.rtm_protocol = zebra2proto(dplane_ctx_get_old_type(ctx));
	else
		req->r.rtm_protocol = zebra2proto(dplane_ctx_get_type(ctx));

	/*
	 * blackhole routes are not RTN_UNICAST, they are
	 * RTN_ BLACKHOLE|UNREACHABLE|PROHIBIT
	 * so setting this value as a RTN_UNICAST would
	 * cause the route lookup of just the prefix
	 * to fail.  So no need to specify this for
	 * the RTM_DELROUTE case
	 */
	if (cmd != RTM_DELROUTE)
		req->r.rtm_type = RTN_UNICAST;

	if (!nl_attr_put(&req->n, datalen, RTA_DST, &p->u.prefix, bytelen))
		return 0;
	if (src_p) {
		if (!nl_attr_put(&req->n, datalen, RTA_SRC, &src_p->u.prefix,
				 bytelen))
			return 0;
	}

	/* Metric. */
	/* Hardcode the metric for all routes coming from zebra. Metric isn't
	 * used
	 * either by the kernel or by zebra. Its purely for calculating best
	 * path(s)
	 * by the routing protocol and for communicating with protocol peers.
	 */
	if (!nl_attr_put32(&req->n, datalen, RTA_PRIORITY,
			   ROUTE_INSTALLATION_METRIC))
		return 0;

#if defined(SUPPORT_REALMS)
	if (cmd == RTM_DELROUTE)
		tag = dplane_ctx_get_old_tag(ctx);
	else
		tag = dplane_ctx_get_tag(ctx);
#endif

	/* Table corresponding to this route. */
	table_id = dplane_ctx_get_table(ctx);
	if (table_id < 256)
		req->r.rtm_table = table_id;
	else {
		req->r.rtm_table = RT_TABLE_UNSPEC;
		if (!nl_attr_put32(&req->n, datalen, RTA_TABLE, table_id))
			return 0;
	}

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug(
			"%s: %s %pFX vrf %u(%u)", __func__,
					nl_msg_type_to_str(cmd), p, dplane_ctx_get_vrf(ctx),
			table_id);

	/*
	 * If we are not updating the route and we have received
	 * a route delete, then all we need to fill in is the
	 * prefix information to tell the kernel to schwack
	 * it.
	 */
	if (cmd == RTM_DELROUTE) {
		if (!_netlink_set_tag(&req->n, datalen, tag))
			return 0;
		return NLMSG_ALIGN(req->n.nlmsg_len);
	}

	if (dplane_ctx_get_mtu(ctx) || dplane_ctx_get_nh_mtu(ctx)) {
		struct rtattr *nest;
		uint32_t mtu = dplane_ctx_get_mtu(ctx);
		uint32_t nexthop_mtu = dplane_ctx_get_nh_mtu(ctx);

		if (!mtu || (nexthop_mtu && nexthop_mtu < mtu))
			mtu = nexthop_mtu;

		nest = nl_attr_nest(&req->n, datalen, RTA_METRICS);
		if (nest == NULL)
			return 0;

		if (!nl_attr_put(&req->n, datalen, RTAX_MTU, &mtu, sizeof(mtu)))
			return 0;
		nl_attr_nest_end(&req->n, nest);
	}

	/*
	 * Always install blackhole routes without using nexthops, because of
	 * the following kernel problems:
	 * 1. Kernel nexthops don't support unreachable/prohibit route types.
	 * 2. Blackhole kernel nexthops are deleted when loopback is down.
	 */
	nexthop = dplane_ctx_get_ng(ctx)->nexthop;
	if (nexthop) {
		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_RECURSIVE))
			nexthop = nexthop->resolved;

		if (nexthop->type == NEXTHOP_TYPE_BLACKHOLE) {
			switch (nexthop->bh_type) {
			case BLACKHOLE_ADMINPROHIB:
				req->r.rtm_type = RTN_PROHIBIT;
				break;
			case BLACKHOLE_REJECT:
				req->r.rtm_type = RTN_UNREACHABLE;
				break;
			case BLACKHOLE_UNSPEC:
			case BLACKHOLE_NULL:
				req->r.rtm_type = RTN_BLACKHOLE;
				break;
			}
			return NLMSG_ALIGN(req->n.nlmsg_len);
		}
	}

	if ((!fpm && kernel_nexthops_supported() &&
	     (!proto_nexthops_only() || is_proto_nhg(dplane_ctx_get_nhe_id(ctx), 0)) &&
	     (!src_p || !src_p->prefixlen) &&
	     /* seg6local encap is not supported inside kernel NHG objects */
	     !nexthop_group_has_seg6local(dplane_ctx_get_ng(ctx))) ||
	    (fpm && force_nhg)) {
		/* Kernel supports nexthop objects */
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %pFX nhg_id is %u", __func__, p,
				   dplane_ctx_get_nhe_id(ctx));

		if (!nl_attr_put32(&req->n, datalen, RTA_NH_ID,
				   dplane_ctx_get_nhe_id(ctx)))
			return 0;

		/* Have to determine src still */
		for (ALL_NEXTHOPS_PTR(dplane_ctx_get_ng(ctx), nexthop)) {
			if (setsrc)
				break;

			setsrc = nexthop_set_src(nexthop, p->family, &src);
			if (setsrc && IS_ZEBRA_DEBUG_KERNEL) {
				if (p->family == AF_INET)
					zlog_debug("%s: %pFX set src %pI4",
						   __func__, p, &src.ipv4);
				else if (p->family == AF_INET6)
					zlog_debug("%s: %pFX set src %pI6",
						   __func__, p, &src.ipv6);
			}
		}

		if (setsrc) {
			if (p->family == AF_INET) {
				if (!nl_attr_put(&req->n, datalen, RTA_PREFSRC,
						 &src.ipv4, bytelen))
					return 0;
			} else if (p->family == AF_INET6) {
				if (!nl_attr_put(&req->n, datalen, RTA_PREFSRC,
						 &src.ipv6, bytelen))
					return 0;
			}
		}

		return NLMSG_ALIGN(req->n.nlmsg_len);
	}

	/* Count overall nexthops so we can decide whether to use singlepath
	 * or multipath case.
	 */
	nexthop_num = 0;
	for (ALL_NEXTHOPS_PTR(dplane_ctx_get_ng(ctx), nexthop)) {
		if (CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_RECURSIVE))
			continue;
		if (!NEXTHOP_IS_ACTIVE(nexthop->flags))
			continue;

		nexthop_num++;
	}

	/* Singlepath case. */
	if (nexthop_num == 1) {
		nexthop_num = 0;
		for (ALL_NEXTHOPS_PTR(dplane_ctx_get_ng(ctx), nexthop)) {
			if (CHECK_FLAG(nexthop->flags,
				       NEXTHOP_FLAG_RECURSIVE)) {

				if (setsrc)
					continue;

				setsrc = nexthop_set_src(nexthop, p->family,
							 &src);
				if (setsrc && IS_ZEBRA_DEBUG_KERNEL) {
					if (p->family == AF_INET)
						zlog_debug("%s: %pFX set src %pI4",
							   __func__, p,
							   &src.ipv4);
					else if (p->family == AF_INET6)
						zlog_debug("%s: %pFX set src %pI6",
							   __func__, p,
							   &src.ipv6);
				}
				continue;
			}

			if (NEXTHOP_IS_ACTIVE(nexthop->flags)) {
				routedesc = nexthop->rparent
						    ? "recursive, single-path"
						    : "single-path";

				if (!_netlink_set_tag(&req->n, datalen, tag))
					return 0;

				if (!_netlink_route_build_singlepath(
					    p, routedesc, bytelen, nexthop,
					    &req->n, &req->r, datalen, cmd))
					return 0;

				/*
				 * Add encapsulation information when
				 * installing via FPM.
				 */
				if (!netlink_route_nexthop_encap(fpm, &req->n,
								 datalen,
								 nexthop))
					return 0;

				nexthop_num++;
				break;
			}
		}

		if (setsrc) {
			if (p->family == AF_INET) {
				if (!nl_attr_put(&req->n, datalen, RTA_PREFSRC,
						 &src.ipv4, bytelen))
					return 0;
			} else if (p->family == AF_INET6) {
				if (!nl_attr_put(&req->n, datalen, RTA_PREFSRC,
						 &src.ipv6, bytelen))
					return 0;
			}
		}
	} else {    /* Multipath case */
		struct rtattr *nest;
		const union g_addr *src1 = NULL;

		nest = nl_attr_nest(&req->n, datalen, RTA_MULTIPATH);
		if (nest == NULL)
			return 0;

		nexthop_num = 0;
		for (ALL_NEXTHOPS_PTR(dplane_ctx_get_ng(ctx), nexthop)) {
			if (CHECK_FLAG(nexthop->flags,
				       NEXTHOP_FLAG_RECURSIVE)) {
				/* This only works for IPv4 now */
				if (setsrc)
					continue;

				setsrc = nexthop_set_src(nexthop, p->family,
							 &src);
				if (setsrc && IS_ZEBRA_DEBUG_KERNEL) {
					if (p->family == AF_INET)
						zlog_debug("%s: %pFX set src %pI4",
							   __func__, p,
							   &src.ipv4);
					else if (p->family == AF_INET6)
						zlog_debug("%s: %pFX set src %pI6",
							   __func__, p,
							   &src.ipv6);
				}
				continue;
			}

			if (NEXTHOP_IS_ACTIVE(nexthop->flags)) {
				routedesc = nexthop->rparent
						    ? "recursive, multipath"
						    : "multipath";
				nexthop_num++;

				if (!_netlink_route_build_multipath(p, routedesc,
								    bytelen,
								    nexthop,
								    &req->n,
								    datalen,
								    &req->r,
								    &src1, tag,
								    fpm))
					return 0;

				if (!setsrc && src1) {
					if (p->family == AF_INET)
						src.ipv4 = src1->ipv4;
					else if (p->family == AF_INET6)
						src.ipv6 = src1->ipv6;

					setsrc = 1;
				}
			}
		}

		nl_attr_nest_end(&req->n, nest);

		if (setsrc) {
			if (p->family == AF_INET) {
				if (!nl_attr_put(&req->n, datalen, RTA_PREFSRC,
						 &src.ipv4, bytelen))
					return 0;
			} else if (p->family == AF_INET6) {
				if (!nl_attr_put(&req->n, datalen, RTA_PREFSRC,
						 &src.ipv6, bytelen))
					return 0;
			}
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("Setting source");
		}
	}

	/* If there is no useful nexthop then return. */
	if (nexthop_num == 0) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: No useful nexthop.", __func__);
	}

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

int kernel_get_ipmr_sg_stats(struct zebra_vrf *zvrf, void *in)
{
	uint32_t actual_table;
	int suc = 0;
	struct mcast_route_data *mr = (struct mcast_route_data *)in;
	struct {
		struct nlmsghdr n;
		struct rtmsg rtm;
		char buf[256];
	} req;

	mroute = mr;
	struct zebra_ns *zns;

	zns = zvrf->zns;
	memset(&req, 0, sizeof(req));

	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
	req.n.nlmsg_flags = NLM_F_REQUEST;
	req.n.nlmsg_pid = zns->netlink_cmd.snl.nl_pid;

	req.n.nlmsg_type = RTM_GETROUTE;

	if (mroute->family == AF_INET) {
		req.rtm.rtm_family = RTNL_FAMILY_IPMR;
		req.rtm.rtm_dst_len = IPV4_MAX_BITLEN;
		req.rtm.rtm_src_len = IPV4_MAX_BITLEN;

		if (!nl_attr_put(&req.n, sizeof(req), RTA_SRC, &mroute->src.ipaddr_v4,
				 sizeof(mroute->src.ipaddr_v4))) {
			zlog_err("%s: Failed to put ipv4 RTA_SRC nl attribute", __func__);
			return 0;
		}
		if (!nl_attr_put(&req.n, sizeof(req), RTA_DST, &mroute->grp.ipaddr_v4,
				 sizeof(mroute->grp.ipaddr_v4))) {
			zlog_err("%s: Failed to put ipv4 RTA_DST nl attribute", __func__);
			return 0;
		}
	} else {
		req.rtm.rtm_family = RTNL_FAMILY_IP6MR;
		req.rtm.rtm_dst_len = IPV6_MAX_BITLEN;
		req.rtm.rtm_src_len = IPV6_MAX_BITLEN;

		if (!nl_attr_put(&req.n, sizeof(req), RTA_SRC, &mroute->src.ipaddr_v6,
				 sizeof(mroute->src.ipaddr_v6))) {
			zlog_err("%s: Failed to put ipv6 RTA_SRC nl attribute", __func__);
			return 0;
		}
		if (!nl_attr_put(&req.n, sizeof(req), RTA_DST, &mroute->grp.ipaddr_v6,
				 sizeof(mroute->grp.ipaddr_v6))) {
			zlog_err("%s: Failed to put ipv6 RTA_DST nl attribute", __func__);
			return 0;
		}
	}

	/*
	 * What?
	 *
	 * So during the namespace cleanup we started storing
	 * the zvrf table_id for the default table as RT_TABLE_MAIN
	 * which is what the normal routing table for ip routing is.
	 * This change caused this to break our lookups of sg data
	 * because prior to this change the zvrf->table_id was 0
	 * and when the pim multicast kernel code saw a 0,
	 * it was auto-translated to RT_TABLE_DEFAULT.  But since
	 * we are now passing in RT_TABLE_MAIN there is no auto-translation
	 * and the kernel goes screw you and the delicious cookies you
	 * are trying to give me.  So now we have this little hack.
	 */
	if (mroute->family == AF_INET)
		actual_table = (zvrf->table_id == rt_table_main_id)
				       ? RT_TABLE_DEFAULT
				       : zvrf->table_id;
	else
		actual_table = zvrf->table_id;

	if (!nl_attr_put32(&req.n, sizeof(req), RTA_TABLE, actual_table)) {
		zlog_err("%s: Failed to put RTA_TABLE nl attribute", __func__);
		return 0;
	}

	suc = netlink_talk(netlink_route_change_read_multicast, &req.n, &zns->netlink_cmd, zns,
			   false, NULL, NULL);

	mroute = NULL;
	return suc;
}

ssize_t netlink_mroute_encode(const struct zebra_dplane_ctx *ctx, void *nl_buf, size_t nl_buf_len)
{
	const struct nlsock *nl;
	const struct mroute_oif_list_head *output_ifs;
	struct rtnexthop *rtnh;
	struct rtattr *rta;
	const struct ipaddr *ipa;
	size_t output_ifs_num;
	uint32_t table_id;
	struct mrt_extra_attr met = {};
	struct {
		struct nlmsghdr n;
		struct rtmsg rtm;
	} *req = nl_buf;

	if (nl_buf_len < sizeof(*req))
		return -1;

	nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));
	if (nl == NULL)
		return -1;

	/* The attributes fill the rest (all are 4 byte multiples: no padding). */
	memset(req, 0, sizeof(*req));
	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
	req->n.nlmsg_flags = NLM_F_REQUEST;
	req->n.nlmsg_pid = nl->snl.nl_pid;
	if (dplane_ctx_get_op(ctx) == DPLANE_OP_MROUTE_INSTALL)
		req->n.nlmsg_type = RTM_NEWROUTE;
	else
		req->n.nlmsg_type = RTM_DELROUTE;

	if (IS_IPADDR_V6(dplane_ctx_get_mroute_group(ctx))) {
		req->rtm.rtm_family = RTNL_FAMILY_IP6MR;
		req->rtm.rtm_dst_len = IPV6_MAX_BITLEN;
		req->rtm.rtm_src_len = IPV6_MAX_BITLEN;
	} else {
		req->rtm.rtm_family = RTNL_FAMILY_IPMR;
		req->rtm.rtm_dst_len = IPV4_MAX_BITLEN;
		req->rtm.rtm_src_len = IPV4_MAX_BITLEN;
	}
	req->rtm.rtm_tos = 0;
	table_id = dplane_ctx_get_table(ctx);
	req->rtm.rtm_table = table_id < 256 ? table_id : RT_TABLE_UNSPEC;
	req->rtm.rtm_protocol = RTPROT_MROUTED;
	req->rtm.rtm_scope = RT_SCOPE_UNIVERSE;
	req->rtm.rtm_type = RTN_MULTICAST;

	if (!nl_attr_put32(&req->n, (unsigned int)nl_buf_len, RTA_IIF,
			   dplane_ctx_get_mroute_if_input(ctx)))
		return -1;
	if (req->rtm.rtm_family == RTNL_FAMILY_IP6MR) {
		if (!nl_attr_put(&req->n, (unsigned int)nl_buf_len, RTA_SRC,
				 &dplane_ctx_get_mroute_source(ctx)->ipaddr_v6, IPV6_MAX_BYTELEN) ||
		    !nl_attr_put(&req->n, (unsigned int)nl_buf_len, RTA_DST,
				 &dplane_ctx_get_mroute_group(ctx)->ipaddr_v6, IPV6_MAX_BYTELEN))
			return -1;
	} else {
		if (!nl_attr_put32(&req->n, (unsigned int)nl_buf_len, RTA_SRC,
				   dplane_ctx_get_mroute_source(ctx)->ipaddr_v4.s_addr) ||
		    !nl_attr_put32(&req->n, (unsigned int)nl_buf_len, RTA_DST,
				   dplane_ctx_get_mroute_group(ctx)->ipaddr_v4.s_addr))
			return -1;
	}
	if (!nl_attr_put32(&req->n, (unsigned int)nl_buf_len, RTA_TABLE, table_id))
		return -1;

	dplane_ctx_get_mroute_if_output(ctx, &output_ifs, &output_ifs_num);
	if (output_ifs_num) {
		const struct mroute_oif_arg *oif;

		rta = nl_attr_nest(&req->n, (unsigned int)nl_buf_len, RTA_MULTIPATH);
		if (rta == NULL)
			return -1;

		for (oif = mroute_oif_list_const_first(output_ifs); oif;
		     oif = mroute_oif_list_const_next(output_ifs, oif)) {
			rtnh = nl_attr_rtnh(&req->n, (unsigned int)nl_buf_len);
			if (rtnh == NULL)
				return -1;

			rtnh->rtnh_len = sizeof(*rtnh);
			rtnh->rtnh_ifindex = oif->index;
		}
		nl_attr_nest_end(&req->n, rta);
	}

	met.flags = dplane_ctx_get_mroute_flags(ctx);
	met.notif_idx = dplane_ctx_get_mroute_if_notif_idx(ctx);
	met.spt_threshold = dplane_ctx_get_mroute_spt_threshold(ctx);

	ipa = dplane_ctx_get_mroute_local(ctx);
	if (ipa->ipa_type == IPADDR_V4)
		memcpy(&met.local, &ipa->ipaddr_v4, sizeof(ipa->ipaddr_v4));
	else
		memcpy(&met.local, &ipa->ipaddr_v6, sizeof(ipa->ipaddr_v6));

	ipa = dplane_ctx_get_mroute_remote(ctx);
	if (ipa->ipa_type == IPADDR_V4)
		memcpy(&met.remote, &ipa->ipaddr_v4, sizeof(ipa->ipaddr_v4));
	else
		memcpy(&met.remote, &ipa->ipaddr_v6, sizeof(ipa->ipaddr_v6));

	if (!nl_attr_put(&req->n, (unsigned int)nl_buf_len, RTA_MRT_EXTRA, &met, sizeof(met)))
		return -1;

	return req->n.nlmsg_len;
}

/* Char length to debug ID with */
#define ID_LENGTH 10

static bool _netlink_nexthop_build_group(struct nlmsghdr *n, size_t req_size, uint32_t id,
					 const struct nh_grp *z_grp, const uint16_t count,
					 bool resilient, const struct nhg_resilience *nhgr)
{
	struct nexthop_grp grp[count];
	/* Need space for max group size, "/", and null term */
	char buf[(MULTIPATH_NUM * (ID_LENGTH + 1)) + 1];
	char buf1[ID_LENGTH + 2];

	buf[0] = '\0';

	memset(grp, 0, sizeof(grp));

	if (count) {
		for (int i = 0; i < count; i++) {
			grp[i].id = z_grp[i].id;
			if (zrouter.zav.nexthop_weight_is_16bit) {
				uint16_t weight = z_grp[i].weight - 1;

				grp[i].id = z_grp[i].id;
				grp[i].weight = weight & 0xFF;
				grp[i].weight_high = weight >> 8;
			} else
				grp[i].weight = z_grp[i].weight - 1;

			if (IS_ZEBRA_DEBUG_KERNEL) {
				if (i == 0)
					snprintf(buf, sizeof(buf), "group %u",
						 grp[i].id);
				else {
					snprintf(buf1, sizeof(buf1), "/%u",
						 grp[i].id);
					strlcat(buf, buf1, sizeof(buf));
				}
			}
		}
		if (!nl_attr_put(n, req_size, NHA_GROUP, grp,
				 count * sizeof(*grp)))
			return false;

		if (resilient) {
			struct rtattr *nest;

			nest = nl_attr_nest(n, req_size, NHA_RES_GROUP);
			if (!nest)
				return false;

			if (!nl_attr_put16(n, req_size, NHA_RES_GROUP_BUCKETS, nhgr->buckets))
				return false;
			if (!nl_attr_put32(n, req_size, NHA_RES_GROUP_IDLE_TIMER,
					   nhgr->idle_timer * 1000))
				return false;
			if (!nl_attr_put32(n, req_size, NHA_RES_GROUP_UNBALANCED_TIMER,
					   nhgr->unbalanced_timer * 1000))
				return false;
			nl_attr_nest_end(n, nest);

			if (!nl_attr_put16(n, req_size, NHA_GROUP_TYPE, NEXTHOP_GRP_TYPE_RES))
				return false;
		}
	}

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: ID (%u): %s", __func__, id, buf);

	return true;
}

static ssize_t fill_srh_end_b6_encaps(char *buffer, size_t buflen, struct seg6_seg_stack *segs)
{
	struct ipv6_sr_hdr *srh;
	size_t srhlen;
	int i;

	if (!segs || segs->num_segs > SRV6_MAX_SEGS) {
		/* Exceeding maximum supported SIDs */
		return -1;
	}

	srhlen = SRH_BASE_HEADER_LENGTH + SRH_SEGMENT_LENGTH * segs->num_segs;

	if (buflen < srhlen)
		return -1;

	memset(buffer, 0, buflen);

	srh = (struct ipv6_sr_hdr *)buffer;
	srh->hdrlen = (srhlen >> 3) - 1;
	srh->type = 4;
	srh->segments_left = segs->num_segs - 1;
	srh->first_segment = segs->num_segs - 1;

	for (i = 0; i < segs->num_segs; i++) {
		memcpy(&srh->segments[segs->num_segs - i - 1], &segs->seg[i],
		       sizeof(struct in6_addr));
	}

	return srhlen;
}

static int netlink_nexthop_msg_encode_end_b6_encaps(struct nlmsghdr *nlmsg,
						    const struct nexthop *nh, size_t buflen)
{
	int srh_len;
	char srh_buf[4096];

	if (!nl_attr_put32(nlmsg, buflen, SEG6_LOCAL_ACTION, SEG6_LOCAL_ACTION_END_B6_ENCAP))
		return 0;
	srh_len = fill_srh_end_b6_encaps(srh_buf, sizeof(srh_buf), nh->nh_srv6->seg6_segs);
	if (srh_len < 0)
		return 0;
	if (!nl_attr_put(nlmsg, buflen, SEG6_LOCAL_SRH, srh_buf, srh_len))
		return 0;
	return 1;
}

/*
 * Encode a nexthop's resolved-via information (for FPM, not kernel)
 */
static bool encode_nh_resolved_via(struct nlmsghdr *n, size_t buflen,
				   const struct nexthop *nh)
{
	if (nh->res_info == NULL)
		goto done;

	if (!nl_attr_put32(n, buflen, NHA_FPM_RESOLVED_VIA, nh->res_info->id))
		return false;

	if (nh->res_info->addr.ipa_type != IPADDR_NONE) {
		if (!nl_attr_put8(n, buflen, NHA_FPM_RESOLVED_PREFIX_FAM,
				  nh->res_info->addr.ipa_type))
			return false;

		if (IS_IPADDR_V4(&(nh->res_info->addr))) {
			if (!nl_attr_put(n, buflen, NHA_FPM_RESOLVED_PREFIX,
					 &(nh->res_info->addr.ipaddr_v4), IPV4_MAX_BYTELEN))
				return false;
		} else {
			if (!nl_attr_put(n, buflen, NHA_FPM_RESOLVED_PREFIX,
					 &(nh->res_info->addr.ipaddr_v6), IPV6_MAX_BYTELEN))
				return false;
		}

		if (!nl_attr_put8(n, buflen, NHA_FPM_RESOLVED_PREFIX_LEN, nh->res_info->pfxlen))
			return false;
	}

done:

	return true;
}

/**
 * Next hop packet encoding helper function.
 *
 * \param[in] cmd netlink command.
 * \param[in] ctx dataplane context (information snapshot).
 * \param[out] buf buffer to hold the packet.
 * \param[in] buflen amount of buffer bytes.
 *
 * \returns -1 on failure, 0 when the msg doesn't fit entirely in the buffer
 * otherwise the number of bytes written to buf.
 */
ssize_t netlink_nexthop_msg_encode(uint16_t cmd,
				   const struct zebra_dplane_ctx *ctx,
				   void *buf, size_t buflen, bool fpm)
{
	struct {
		struct nlmsghdr n;
		struct nhmsg nhm;
		char buf[];
	} *req = buf;

	mpls_lse_t out_lse[MPLS_MAX_LABELS];
	char label_buf[256];
	int num_labels = 0;
	uint32_t id = dplane_ctx_get_nhe_id(ctx);
	int type = dplane_ctx_get_nhe_type(ctx);
	struct rtattr *nest;
	uint16_t encap;

	if (!id) {
		flog_err(
			EC_ZEBRA_NHG_FIB_UPDATE,
			"Failed trying to update a nexthop group in the kernel that does not have an ID");
		return -1;
	}

	/*
	 * Nothing to do if the kernel doesn't support nexthop objects or
	 * we dont want to install this type of NHG, but FPM may possible to
	 * handle this.
	 */
	if (!fpm && !kernel_nexthops_supported()) {
		if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_NHG)
			zlog_debug(
				"%s: nhg_id %u (%s): kernel nexthops not supported, ignoring",
				__func__, id, zebra_route_string(type));

		frrtrace(3, frr_zebra, netlink_nexthop_msg_encode_err, id,
			 zebra_route_string(type), 1);

		return 0;
	}

	if (proto_nexthops_only() && !is_proto_nhg(id, type)) {
		if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_NHG)
			zlog_debug(
				"%s: nhg_id %u (%s): proto-based nexthops only, ignoring",
				__func__, id, zebra_route_string(type));

		frrtrace(3, frr_zebra, netlink_nexthop_msg_encode_err, id,
			 zebra_route_string(type), 2);

		return 0;
	}

	label_buf[0] = '\0';

	if (buflen < sizeof(*req))
		return 0;

	memset(req, 0, sizeof(*req));

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct nhmsg));
	req->n.nlmsg_flags = NLM_F_CREATE | NLM_F_REQUEST;

	if (cmd == RTM_NEWNEXTHOP)
		req->n.nlmsg_flags |= NLM_F_REPLACE;

	req->n.nlmsg_type = cmd;
	req->n.nlmsg_pid = dplane_ctx_get_nl_pid(ctx);

	req->nhm.nh_family = AF_UNSPEC;
	/* TODO: Scope? */

	if (!nl_attr_put32(&req->n, buflen, NHA_ID, id))
		return 0;

	if (cmd == RTM_NEWNEXTHOP) {
		/*
		 * We distinguish between a "group", which is a collection
		 * of ids, and a singleton nexthop with an id. The
		 * group is installed as an id that just refers to a list of
		 * other ids.
		 */
		if (dplane_ctx_get_nhe_nh_grp_count(ctx)) {
			const struct nexthop_group *nhg;
			const struct nhg_resilience *nhgr;

			nhg = dplane_ctx_get_nhe_ng(ctx);
			nhgr = &nhg->nhgr;
			if (!_netlink_nexthop_build_group(
				    &req->n, buflen, id,
				    dplane_ctx_get_nhe_nh_grp(ctx),
				    dplane_ctx_get_nhe_nh_grp_count(ctx),
				    !!nhgr->buckets, nhgr))
				return 0;
		} else {
			const struct nexthop *nh =
				dplane_ctx_get_nhe_ng(ctx)->nexthop;
			afi_t afi = dplane_ctx_get_nhe_afi(ctx);
			enum lwtunnel_encap_types nh_afi = LWTUNNEL_ENCAP_IP;

			if (afi == AFI_IP) {
				req->nhm.nh_family = AF_INET;
				nh_afi = LWTUNNEL_ENCAP_IP;
			} else if (afi == AFI_IP6) {
				req->nhm.nh_family = AF_INET6;
				if (IS_MAPPED_IPV6(&nh->gate.ipv6))
					nh_afi = LWTUNNEL_ENCAP_IP;
				else
					nh_afi = LWTUNNEL_ENCAP_IP6;
			}

			switch (nh->type) {
			case NEXTHOP_TYPE_IPV4:
			case NEXTHOP_TYPE_IPV4_IFINDEX:
				if (!nl_attr_put(&req->n, buflen, NHA_GATEWAY,
						 &nh->gate.ipv4,
						 IPV4_MAX_BYTELEN))
					return 0;
				break;
			case NEXTHOP_TYPE_IPV6:
			case NEXTHOP_TYPE_IPV6_IFINDEX:
				if (!nl_attr_put(&req->n, buflen, NHA_GATEWAY,
						 &nh->gate.ipv6,
						 IPV6_MAX_BYTELEN))
					return 0;
				break;
			case NEXTHOP_TYPE_BLACKHOLE:
				if (!nl_attr_put(&req->n, buflen, NHA_BLACKHOLE,
						 NULL, 0))
					return 0;
				/* Blackhole shouldn't have anymore attributes
				 */
				goto nexthop_done;
			case NEXTHOP_TYPE_IFINDEX:
				/* Don't need anymore info for this */
				break;
			}

			if (!nh->ifindex) {
				flog_err(
					EC_ZEBRA_NHG_FIB_UPDATE,
					"Context received for kernel nexthop update without an interface");
				return -1;
			}

			if (!nl_attr_put32(&req->n, buflen, NHA_OIF,
					   nh->ifindex))
				return 0;

			if (CHECK_FLAG(nh->flags, NEXTHOP_FLAG_ONLINK))
				req->nhm.nh_flags |= RTNH_F_ONLINK;

			num_labels = build_label_stack(
				nh->nh_label, nh->nh_label_type, out_lse,
				label_buf, sizeof(label_buf));

			if (num_labels && nh->nh_label_type == ZEBRA_LSP_EVPN) {
				if (!nl_attr_put16(&req->n, buflen,
						   NHA_ENCAP_TYPE,
						   nh_afi))
					return 0;

				nest = nl_attr_nest(&req->n, buflen, NHA_ENCAP);
				if (!nest)
					return 0;

				if (_netlink_nexthop_encode_dvni_label(
					    nh, &req->n, out_lse, buflen,
					    label_buf) == false)
					return 0;

				nl_attr_nest_end(&req->n, nest);

			} else if (num_labels) {
				/* Set the BoS bit */
				out_lse[num_labels - 1] |=
					htonl(1 << MPLS_LS_S_SHIFT);

				/*
				 * TODO: MPLS unsupported for now in kernel.
				 */
				if (req->nhm.nh_family == AF_MPLS)
					goto nexthop_done;

				encap = LWTUNNEL_ENCAP_MPLS;
				if (!nl_attr_put16(&req->n, buflen,
						   NHA_ENCAP_TYPE, encap))
					return 0;
				nest = nl_attr_nest(&req->n, buflen, NHA_ENCAP);
				if (!nest)
					return 0;
				if (!nl_attr_put(
					    &req->n, buflen, MPLS_IPTUNNEL_DST,
					    &out_lse,
					    num_labels * sizeof(mpls_lse_t)))
					return 0;

				nl_attr_nest_end(&req->n, nest);
			}

			if (nh->nh_srv6) {
				if (nh->nh_srv6->seg6local_action !=
				    ZEBRA_SEG6_LOCAL_ACTION_UNSPEC) {
					req->nhm.nh_family = AF_INET6;
					encap = LWTUNNEL_ENCAP_SEG6_LOCAL;
					if (!nl_attr_put(&req->n, buflen,
							 NHA_ENCAP_TYPE,
							 &encap,
							 sizeof(uint16_t)))
						return 0;

					nest = nl_attr_nest(&req->n, buflen,
						NHA_ENCAP | NLA_F_NESTED);
					if (!nest)
						return 0;

					if (!_netlink_nexthop_encode_seg6local_info(nh, &req->n,
										    buflen))
						return 0;

					nl_attr_nest_end(&req->n, nest);
				}

				if (nh->nh_srv6->seg6_segs && nh->nh_srv6->seg6_segs->num_segs &&
				    !sid_zero(nh->nh_srv6->seg6_segs) &&
				    nh->nh_srv6->seg6local_action ==
					    ZEBRA_SEG6_LOCAL_ACTION_UNSPEC) {
					if (!nl_attr_put16(&req->n, buflen,
					    NHA_ENCAP_TYPE,
					    LWTUNNEL_ENCAP_SEG6))
						return 0;
					nest = nl_attr_nest(&req->n, buflen,
					    NHA_ENCAP | NLA_F_NESTED);
					if (!nest)
						return 0;
					if (!_netlink_nexthop_encode_seg6_info(&req->n, buflen,
									       nh->nh_srv6
										       ->seg6_segs))
						return 0;
					nl_attr_nest_end(&req->n, nest);
				}
			}

			/* FPM-specific nexthop-group attributes */
			if (fpm) {
				/* Resolved-via info, if present */
				if (!encode_nh_resolved_via(&req->n, buflen, nh))
					return 0;
			}

nexthop_done:

			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("%s: ID (%u): %pNHv(%d) vrf %u %s ", __func__, id, nh,
					   nh->ifindex, nh->vrf_id, label_buf);

			frrtrace(2, frr_zebra, netlink_nexthop_msg_encode, nh, id);
		}

		req->nhm.nh_protocol = zebra2proto(type);

	} else if (cmd != RTM_DELNEXTHOP) {
		flog_err(
			EC_ZEBRA_NHG_FIB_UPDATE,
			"Nexthop group kernel update command (%d) does not exist",
			cmd);
		return -1;
	}

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: %s, id=%u", __func__, nl_msg_type_to_str(cmd),
			   id);

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

static ssize_t netlink_nexthop_msg_encoder(struct zebra_dplane_ctx *ctx,
					   void *buf, size_t buflen)
{
	enum dplane_op_e op;
	int cmd = 0;

	op = dplane_ctx_get_op(ctx);
	if (op == DPLANE_OP_NH_INSTALL || op == DPLANE_OP_NH_UPDATE)
		cmd = RTM_NEWNEXTHOP;
	else if (op == DPLANE_OP_NH_DELETE)
		cmd = RTM_DELNEXTHOP;
	else {
		flog_err(EC_ZEBRA_NHG_FIB_UPDATE,
			 "Context received for kernel nexthop update with incorrect OP code (%u)",
			 op);
		return -1;
	}

	return netlink_nexthop_msg_encode(cmd, ctx, buf, buflen, false);
}

enum netlink_msg_status
netlink_put_nexthop_update_msg(struct nl_batch *bth,
			       struct zebra_dplane_ctx *ctx)
{
	/* Nothing to do if the kernel doesn't support nexthop objects */
	if (!kernel_nexthops_supported())
		return FRR_NETLINK_SUCCESS;

	return netlink_batch_add_msg(bth, ctx, netlink_nexthop_msg_encoder,
				     false);
}

static ssize_t netlink_newroute_msg_encoder(struct zebra_dplane_ctx *ctx,
					    void *buf, size_t buflen)
{
	return netlink_route_multipath_msg_encode(RTM_NEWROUTE, ctx, buf,
						  buflen, false, false, false);
}

static ssize_t netlink_delroute_msg_encoder(struct zebra_dplane_ctx *ctx,
					    void *buf, size_t buflen)
{
	return netlink_route_multipath_msg_encode(RTM_DELROUTE, ctx, buf,
						  buflen, false, false, false);
}

enum netlink_msg_status
netlink_put_route_update_msg(struct nl_batch *bth, struct zebra_dplane_ctx *ctx)
{
	int cmd;
	const struct prefix *p = dplane_ctx_get_dest(ctx);

	if (dplane_ctx_get_op(ctx) == DPLANE_OP_ROUTE_DELETE) {
		cmd = RTM_DELROUTE;
	} else if (dplane_ctx_get_op(ctx) == DPLANE_OP_ROUTE_INSTALL) {
		cmd = RTM_NEWROUTE;
	} else if (dplane_ctx_get_op(ctx) == DPLANE_OP_ROUTE_UPDATE) {
		if (p->family == AF_INET || kernel_nexthops_supported() ||
		    zrouter.zav.v6_rr_semantics) {
			/* Single 'replace' operation */

			/*
			 * With route replace semantics in place
			 * for v4 routes and the new route is a system
			 * route we do not install anything.
			 * The problem here is that the new system
			 * route should cause us to withdraw from
			 * the kernel the old non-system route
			 */
			if (RSYSTEM_ROUTE(dplane_ctx_get_type(ctx))
			    && !RSYSTEM_ROUTE(dplane_ctx_get_old_type(ctx)))
				return netlink_batch_add_msg(
					bth, ctx, netlink_delroute_msg_encoder,
					true);
		} else {
			/*
			 * So v6 route replace semantics are not in
			 * the kernel at this point as I understand it.
			 * so let's do a delete then an add.
			 * In the future once v6 route replace semantics
			 * are in we can figure out what to do here to
			 * allow working with old and new kernels.
			 *
			 * I'm also intentionally ignoring the failure case
			 * of the route delete.  If that happens yeah we're
			 * screwed.
			 */
			if (!RSYSTEM_ROUTE(dplane_ctx_get_old_type(ctx)))
				netlink_batch_add_msg(
					bth, ctx, netlink_delroute_msg_encoder,
					true);
		}

		cmd = RTM_NEWROUTE;
	} else
		return FRR_NETLINK_ERROR;

	if (dplane_ctx_get_safi(ctx) == SAFI_MULTICAST)
		return FRR_NETLINK_SUCCESS;

	if (RSYSTEM_ROUTE(dplane_ctx_get_type(ctx)))
		return FRR_NETLINK_SUCCESS;

	return netlink_batch_add_msg(bth, ctx,
				     cmd == RTM_NEWROUTE
					     ? netlink_newroute_msg_encoder
					     : netlink_delroute_msg_encoder,
				     false);
}

/**
 * netlink_nexthop_parse_nh() - Parse gateway/if/label info from a nexthop
 *
 * Interface lookup and label attachment are left to the zebra pthread.
 * FDB (L2) nexthops have a gateway and no outgoing interface.
 *
 * @tb:			Netlink RTA data
 * @family:		Address family in the nhmsg
 * @nh:			Nexthop to fill in
 * @labels:		Optional label buffer
 * @label_count:	Optional label count output
 *
 * Return:	0 on success, -1 on parse failure
 */
static int netlink_nexthop_parse_nh(struct rtattr **tb, unsigned char family, struct nexthop *nh,
				    mpls_label_t *labels, uint16_t *label_count)
{
	void *gate = NULL;
	enum nexthop_types_t type = 0;
	int if_index = 0;
	size_t sz = 0;

	memset(nh, 0, sizeof(*nh));
	nh->weight = 1;
	nh->vrf_id = VRF_DEFAULT;

	if (tb[NHA_OIF])
		if_index = *(int *)RTA_DATA(tb[NHA_OIF]);

	if (tb[NHA_GATEWAY]) {
		switch (family) {
		case AF_INET:
			type = if_index ? NEXTHOP_TYPE_IPV4_IFINDEX : NEXTHOP_TYPE_IPV4;
			sz = 4;
			break;
		case AF_INET6:
			type = if_index ? NEXTHOP_TYPE_IPV6_IFINDEX : NEXTHOP_TYPE_IPV6;
			sz = 16;
			break;
		default:
			flog_warn(EC_ZEBRA_BAD_NHG_MESSAGE,
				  "Nexthop gateway with bad address family (%d) received from kernel",
				  family);
			return -1;
		}
		gate = RTA_DATA(tb[NHA_GATEWAY]);
	} else if (if_index)
		type = NEXTHOP_TYPE_IFINDEX;
	else
		return -1;

	if (type)
		nh->type = type;

	if (gate)
		memcpy(&(nh->gate), gate, sz);

	if (if_index)
		nh->ifindex = if_index;

	if (label_count)
		*label_count = 0;

	if (labels && label_count && tb[NHA_ENCAP] && tb[NHA_ENCAP_TYPE]) {
		uint16_t encap_type = *(uint16_t *)RTA_DATA(tb[NHA_ENCAP_TYPE]);
		int num_labels = 0;

		if (encap_type == LWTUNNEL_ENCAP_MPLS)
			num_labels = parse_encap_mpls(tb[NHA_ENCAP], labels);

		if (num_labels > 0)
			*label_count = num_labels;
	}

	return 0;
}

static int netlink_nexthop_process_group(struct rtattr **tb,
					 struct nh_grp *z_grp, int z_grp_size,
					 struct nhg_resilience *nhgr)
{
	uint16_t count = 0;
	/* linux/nexthop.h group struct */
	struct nexthop_grp *n_grp = NULL;

	n_grp = (struct nexthop_grp *)RTA_DATA(tb[NHA_GROUP]);
	count = (RTA_PAYLOAD(tb[NHA_GROUP]) / sizeof(*n_grp));

	if (!count || (count * sizeof(*n_grp)) != RTA_PAYLOAD(tb[NHA_GROUP])) {
		flog_warn(EC_ZEBRA_BAD_NHG_MESSAGE,
			  "Invalid nexthop group received from the kernel");
		return count;
	}

	for (int i = 0; ((i < count) && (i < z_grp_size)); i++) {
		uint16_t weight;

		z_grp[i].id = n_grp[i].id;
		if (zrouter.zav.nexthop_weight_is_16bit)
			weight = n_grp[i].weight_high << 8 | n_grp[i].weight;
		else
			weight = n_grp[i].weight;
		z_grp[i].weight = weight + 1;
	}

	memset(nhgr, 0, sizeof(*nhgr));
	if (tb[NHA_RES_GROUP]) {
		struct rtattr *tbn[NHA_RES_GROUP_MAX + 1];
		struct rtattr *rta;
		struct rtattr *res_group = tb[NHA_RES_GROUP];

		netlink_parse_rtattr_nested(tbn, NHA_RES_GROUP_MAX, res_group);

		if (tbn[NHA_RES_GROUP_BUCKETS]) {
			rta = tbn[NHA_RES_GROUP_BUCKETS];
			nhgr->buckets = *(uint16_t *)RTA_DATA(rta);
		}

		if (tbn[NHA_RES_GROUP_IDLE_TIMER]) {
			rta = tbn[NHA_RES_GROUP_IDLE_TIMER];
			nhgr->idle_timer = *(uint32_t *)RTA_DATA(rta);
		}

		if (tbn[NHA_RES_GROUP_UNBALANCED_TIMER]) {
			rta = tbn[NHA_RES_GROUP_UNBALANCED_TIMER];
			nhgr->unbalanced_timer = *(uint32_t *)RTA_DATA(rta);
		}

		if (tbn[NHA_RES_GROUP_UNBALANCED_TIME]) {
			rta = tbn[NHA_RES_GROUP_UNBALANCED_TIME];
			memcpy(&nhgr->unbalanced_time, RTA_DATA(rta),
			       sizeof(nhgr->unbalanced_time));
		}
	}

	return count;
}

/**
 * netlink_nexthop_change() - Read in change about nexthops from the kernel
 *
 * @h:		Netlink message header
 * @ns_id:	Namespace id
 * @startup:	Are we reading under startup conditions?
 *
 * Return:	Result status
 */
int netlink_nexthop_change(struct nlmsghdr *h, ns_id_t ns_id, int startup, void *arg)
{
	int len;
	/* nexthop group id */
	uint32_t id;
	unsigned char family;
	int type;
	afi_t afi = AFI_UNSPEC;
	vrf_id_t vrf_id = VRF_DEFAULT;
	struct nhmsg *nhm = NULL;
	struct nexthop nh;
	struct nh_grp grp[MULTIPATH_NUM] = {};
	/* Count of nexthops in group array */
	uint16_t grp_count = 0;
	struct rtattr *tb[NHA_MAX + 1] = {};
	struct zebra_dplane_ctx *ctx = NULL;
	mpls_label_t labels[MPLS_MAX_LABELS] = {};
	uint16_t label_count = 0;
	struct nhg_resilience nhgr = {};
	bool has_nh = false;

	frrtrace(3, frr_zebra, netlink_nexthop_change, h, ns_id, startup);

	nhm = NLMSG_DATA(h);

	if (ns_id)
		vrf_id = ns_id;

	if (startup && h->nlmsg_type != RTM_NEWNEXTHOP)
		return 0;

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct nhmsg));
	if (len < 0) {
		zlog_warn(
			"%s: Message received from netlink is of a broken size %d %zu",
			__func__, h->nlmsg_len,
			(size_t)NLMSG_LENGTH(sizeof(struct nhmsg)));
		return -1;
	}

	netlink_parse_rtattr_flags(tb, NHA_MAX, RTM_NHA(nhm), len,
				   NLA_F_NESTED);


	if (!tb[NHA_ID]) {
		flog_warn(
			EC_ZEBRA_BAD_NHG_MESSAGE,
			"Nexthop group without an ID received from the kernel");
		return -1;
	}

	/* We use the ID key'd nhg table for kernel updates */
	id = *((uint32_t *)RTA_DATA(tb[NHA_ID]));

	if (zebra_evpn_mh_is_fdb_nh(id)) {
		if (!startup) {
			if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_EVPN_MH_NH)
				zlog_debug("In non startup scenario, ignore kernel update (%u) for fdb-nh 0x%x",
					   h->nlmsg_type, id);
			frrtrace(2, frr_zebra, netlink_nexthop_change_err, h->nlmsg_type, id);
			return 0;
		}
		/* startup: fall through to process stale FDB NH/NHGs from
		 * previous zebra instance are added to the NHG hash table so
		 * the sweep can uninstall them via the standard cleanup path.
		 */
	}

	family = nhm->nh_family;
	afi = family2afi(family);

	type = proto2zebra(nhm->nh_protocol, 0, true);

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s ID (%u) %s NS %u",
			   nl_msg_type_to_str(h->nlmsg_type), id,
			   nl_family_to_str(family), ns_id);

	ctx = dplane_ctx_alloc();
	dplane_ctx_set_ns_id(ctx, ns_id);
	dplane_ctx_set_nhe_id(ctx, id);
	dplane_ctx_set_nhe_afi(ctx, afi);
	dplane_ctx_set_nhe_type(ctx, type);
	dplane_ctx_set_nhe_vrf_id(ctx, vrf_id);
	dplane_ctx_set_nhe_notif(ctx, true);
	dplane_ctx_set_startup(ctx, startup);

	if (h->nlmsg_type == RTM_NEWNEXTHOP) {
		dplane_ctx_set_op(ctx, DPLANE_OP_NH_INSTALL);

		if (tb[NHA_GROUP]) {
			/**
			 * If this is a group message its only going to have
			 * an array of nexthop IDs associated with it
			 */
			grp_count = netlink_nexthop_process_group(
				tb, grp, array_size(grp), &nhgr);
			dplane_ctx_set_nhe_nh_grp(ctx, grp, grp_count);
			dplane_ctx_set_nhe_resilience(ctx, &nhgr);
		} else {
			if (tb[NHA_BLACKHOLE]) {
				/**
				 * This nexthop is just for blackhole-ing
				 * traffic, it should not have an OIF, GATEWAY,
				 * or ENCAP
				 */
				memset(&nh, 0, sizeof(nh));
				nh.weight = 1;
				nh.type = NEXTHOP_TYPE_BLACKHOLE;
				nh.bh_type = BLACKHOLE_UNSPEC;
				has_nh = true;
			} else if (tb[NHA_OIF] || zebra_evpn_mh_is_fdb_nh(id)) {
				/**
				 * Ordinary nexthops have NHA_OIF (and optional
				 * gateway). FDB nexthops have a gateway (remote
				 * VTEP IP) but no outgoing interface.
				 */
				if (zebra_evpn_mh_is_fdb_nh(id) && !tb[NHA_GATEWAY] &&
				    !tb[NHA_OIF]) {
					if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_EVPN_MH_NH)
						zlog_debug("FDB Nexthop message received from the kernel with ID (%u) is missing NHA_GATEWAY",
							   id);
					dplane_ctx_fini(&ctx);
					return -1;
				}
				if (netlink_nexthop_parse_nh(tb, family, &nh, labels,
							     &label_count) < 0) {
					dplane_ctx_fini(&ctx);
					return -1;
				}
				has_nh = true;
			} else {
				flog_warn(
					EC_ZEBRA_BAD_NHG_MESSAGE,
					"Invalid Nexthop message received from the kernel with ID (%u)",
					id);
				dplane_ctx_fini(&ctx);
				return -1;
			}

			if (has_nh) {
				SET_FLAG(nh.flags, NEXTHOP_FLAG_ACTIVE);
				if (nhm->nh_flags & RTNH_F_ONLINK)
					SET_FLAG(nh.flags, NEXTHOP_FLAG_ONLINK);
				dplane_ctx_set_nhe_nh(ctx, &nh);
				dplane_ctx_set_nhe_labels(ctx, labels, label_count);
			}
		}
	} else if (h->nlmsg_type == RTM_DELNEXTHOP) {
		dplane_ctx_set_op(ctx, DPLANE_OP_NH_DELETE);
	} else {
		dplane_ctx_fini(&ctx);
		return 0;
	}

	/* Enqueue ctx for main pthread to process */
	dplane_provider_enqueue_to_zebra(ctx);
	return 0;
}

/**
 * netlink_request_nexthop() - Request nextop information from the kernel
 * @zns:	Zebra namespace
 * @family:	AF_* netlink family
 * @type:	RTM_* route type
 *
 * Return:	Result status
 */
static int netlink_request_nexthop(struct zebra_ns *zns, int family, int type)
{
	struct {
		struct nlmsghdr n;
		struct nhmsg nhm;
	} req;

	/* Form the request, specifying filter (rtattr) if needed. */
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_type = type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct nhmsg));
	req.nhm.nh_family = family;

	return netlink_request(&zns->netlink_cmd, &req);
}


/**
 * netlink_nexthop_read() - Nexthop read function using netlink interface
 *
 * @zns:	Zebra name space
 *
 * Return:	Result status
 * Only called at bootstrap time.
 */
int netlink_nexthop_read(struct zebra_ns *zns)
{
	int ret;
	struct zebra_dplane_info dp_info;

	zebra_dplane_info_from_zns(&dp_info, zns, true /*is_cmd*/);

	/* Get nexthop objects */
	ret = netlink_request_nexthop(zns, AF_UNSPEC, RTM_GETNEXTHOP);
	if (ret < 0)
		return ret;
	ret = netlink_parse_info(netlink_nexthop_change, &zns->netlink_cmd, &dp_info, 0, true,
				 NULL, NULL);

	if (!ret)
		/* If we successfully read in nexthop objects,
		 * this kernel must support them.
		 */
		supports_nh = true;
	if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_NHG)
		zlog_debug("Nexthop objects %ssupported on this kernel",
			   supports_nh ? "" : "not ");

	zebra_router_set_supports_nhgs(supports_nh);

	zebra_dplane_startup_stage(zns->ns_id, ZEBRA_DPLANE_NEXTHOPS_READ);
	return ret;
}


int kernel_neigh_update(int add, int ifindex, void *addr, char *lla, int llalen,
			ns_id_t ns_id, uint8_t family, bool permanent)
{
	return netlink_neigh_update(add ? RTM_NEWNEIGH : RTM_DELNEIGH, ifindex,
				    addr, lla, llalen, ns_id, family, permanent,
				    RTPROT_ZEBRA);
}

/**
 * netlink_neigh_update_msg_encode() - Common helper api for encoding
 * evpn neighbor update as netlink messages using dataplane context object.
 * Here, a neighbor refers to a bridge forwarding database entry for
 * either unicast forwarding or head-end replication or an IP neighbor
 * entry.
 * @ctx:		Dataplane context
 * @cmd:		Netlink command (RTM_NEWNEIGH or RTM_DELNEIGH)
 * @lla:		A pointer to neighbor cache link layer address
 * @llalen:		Length of the pointer to neighbor cache link layer
 * address
 * @ip:		A neighbor cache n/w layer destination address
 *			In the case of bridge FDB, this represents the remote
 *			VTEP IP.
 * @replace_obj:	Whether NEW request should replace existing object or
 *			add to the end of the list
 * @family:		AF_* netlink family
 * @type:		RTN_* route type
 * @flags:		NTF_* flags
 * @state:		NUD_* states
 * @data:		data buffer pointer
 * @datalen:		total amount of data buffer space
 * @protocol:		protocol information
 *
 * Return:		0 when the msg doesn't fit entirely in the buffer
 *				otherwise the number of bytes written to buf.
 */
static ssize_t netlink_neigh_update_msg_encode(
	const struct zebra_dplane_ctx *ctx, int cmd, const void *lla,
	int llalen, const struct ipaddr *ip, bool replace_obj, uint8_t family,
	uint8_t type, uint8_t flags, uint16_t state, uint32_t nhg_id, bool nfy,
	uint8_t nfy_flags, bool ext, uint32_t ext_flags, void *data,
	size_t datalen, uint8_t protocol)
{
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char buf[];
	} *req = data;
	int ipa_len;
	enum dplane_op_e op;

	if (datalen < sizeof(*req))
		return 0;
	memset(req, 0, sizeof(*req));

	op = dplane_ctx_get_op(ctx);

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req->n.nlmsg_flags = NLM_F_REQUEST;
	if (cmd == RTM_NEWNEIGH)
		req->n.nlmsg_flags |=
			NLM_F_CREATE
			| (replace_obj ? NLM_F_REPLACE : NLM_F_APPEND);
	req->n.nlmsg_type = cmd;
	req->ndm.ndm_family = family;
	req->ndm.ndm_type = type;
	req->ndm.ndm_state = state;
	req->ndm.ndm_flags = flags;
	req->ndm.ndm_ifindex = dplane_ctx_get_ifindex(ctx);

	if (!nl_attr_put(&req->n, datalen, NDA_PROTOCOL, &protocol,
			 sizeof(protocol)))
		return 0;

	if (lla) {
		if (!nl_attr_put(&req->n, datalen, NDA_LLADDR, lla, llalen))
			return 0;
	}

	if (nfy) {
		struct rtattr *nest;

		nest = nl_attr_nest(&req->n, datalen,
				    NDA_FDB_EXT_ATTRS | NLA_F_NESTED);
		if (!nest)
			return 0;

		if (!nl_attr_put(&req->n, datalen, NFEA_ACTIVITY_NOTIFY,
				 &nfy_flags, sizeof(nfy_flags)))
			return 0;
		if (!nl_attr_put(&req->n, datalen, NFEA_DONT_REFRESH, NULL, 0))
			return 0;

		nl_attr_nest_end(&req->n, nest);
	}


	if (ext) {
		if (!nl_attr_put(&req->n, datalen, NDA_EXT_FLAGS, &ext_flags,
				 sizeof(ext_flags)))
			return 0;
	}

	if (nhg_id) {
		if (!nl_attr_put32(&req->n, datalen, NDA_NH_ID, nhg_id))
			return 0;
	} else {
		ipa_len =
			IS_IPADDR_V4(ip) ? IPV4_MAX_BYTELEN : IPV6_MAX_BYTELEN;
		if (!nl_attr_put(&req->n, datalen, NDA_DST, &ip->ip.addr,
				 ipa_len))
			return 0;
	}

	if (frrtrace_enabled(frr_zebra, netlink_neigh_update_msg_encode)) {
		if (lla && ip) {
			frrtrace(8, frr_zebra, netlink_neigh_update_msg_encode,
				 (const struct ethaddr *)lla, ip, nhg_id, flags, state, family,
				 type, op);
		} else if (lla) {
			struct ipaddr tmp_ip __attribute__((unused)) = { .ipa_type = IPADDR_NONE };

			frrtrace(8, frr_zebra, netlink_neigh_update_msg_encode,
				 (const struct ethaddr *)lla, &tmp_ip, nhg_id, flags, state,
				 family, type, op);
		}
	}

	if (op == DPLANE_OP_MAC_INSTALL || op == DPLANE_OP_MAC_DELETE) {
		vlanid_t vid = dplane_ctx_mac_get_vlan(ctx);
		vni_t vni = dplane_ctx_mac_get_vni(ctx);

		if (vid > 0) {
			if (!nl_attr_put16(&req->n, datalen, NDA_VLAN, vid))
				return 0;
		}

		if (vni > 0) {
			if (!nl_attr_put32(&req->n, datalen, NDA_SRC_VNI, vni))
				return 0;
		}

		if (!nl_attr_put32(&req->n, datalen, NDA_MASTER,
				   dplane_ctx_mac_get_br_ifindex(ctx)))
			return 0;
	}

	/*
	 * For EVPN type-3 (IMET) flood entries the access VLAN is otherwise
	 * only implied by the vxlan interface ifindex. Advertise it like
	 * type-2 entries carry it (NDA_VLAN, next to NDA_SRC_VNI) so that
	 * data plane implementations which do not own a kernel vxlan
	 * netdevice can associate the entry with its bridge domain. The
	 * kernel ignores NDA_VLAN on a vxlan FDB entry.
	 */
	if (op == DPLANE_OP_VTEP_ADD || op == DPLANE_OP_VTEP_DELETE) {
		vni_t vni = dplane_ctx_neigh_get_vni(ctx);
		vlanid_t vid = dplane_ctx_neigh_get_vid(ctx);

		if (vid > 0 && !nl_attr_put16(&req->n, datalen, NDA_VLAN, vid))
			return 0;

		if (vni > 0) {
			if (!nl_attr_put32(&req->n, datalen, NDA_SRC_VNI, vni))
				return 0;
		}
	}

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

/*
 * Add remote VTEP to the flood list for this VxLAN interface (VNI). This
 * is done by adding an FDB entry with a MAC of 00:00:00:00:00:00.
 */
ssize_t netlink_vxlan_flood_update_ctx(const struct zebra_dplane_ctx *ctx, int cmd, void *buf,
				       size_t buflen)
{
	struct ethaddr dst_mac = {.octet = {0}};
	int proto = RTPROT_ZEBRA;

	if (dplane_ctx_get_type(ctx) != 0)
		proto = zebra2proto(dplane_ctx_get_type(ctx));

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("Tx %s family %s IF %s(%u) VNI %u MAC %pEA VTEP %pIA vid %u",
			   nl_msg_type_to_str(cmd), nl_family_to_str(PF_BRIDGE),
			   dplane_ctx_get_ifname(ctx), dplane_ctx_get_ifindex(ctx),
			   dplane_ctx_neigh_get_vni(ctx), &dst_mac,
			   dplane_ctx_neigh_get_ipaddr(ctx), dplane_ctx_neigh_get_vid(ctx));

	return netlink_neigh_update_msg_encode(
		ctx, cmd, (const void *)&dst_mac, ETH_ALEN,
		dplane_ctx_neigh_get_ipaddr(ctx), false, PF_BRIDGE, 0, NTF_SELF,
		(NUD_NOARP | NUD_PERMANENT), 0 /*nhg*/, false /*nfy*/,
		0 /*nfy_flags*/, false /*ext*/, 0 /*ext_flags*/, buf, buflen,
		proto);
}

#ifndef NDA_RTA
#define NDA_RTA(r)                                                             \
	((struct rtattr *)(((char *)(r)) + NLMSG_ALIGN(sizeof(struct ndmsg))))
#endif

static int netlink_macfdb_change(struct nlmsghdr *h, int len, ns_id_t ns_id)
{
	struct ndmsg *ndm;
	struct rtattr *tb[NDA_MAX + 1];
	struct ethaddr mac;
	vlanid_t vid = 0;
	struct ipaddr vtep_ip;
	int vid_present = 0, dst_present = 0;
	char vid_buf[20];
	char dst_buf[30];
	bool sticky;
	bool local_inactive = false;
	bool dp_static = false;
	vni_t vni = 0;
	uint32_t nhg_id = 0;
	enum dplane_op_e op;

	ndm = NLMSG_DATA(h);

	/* Parse attributes and extract fields of interest. Do basic
	 * validation of the fields.
	 */
	netlink_parse_rtattr_flags(tb, NDA_MAX, NDA_RTA(ndm), len,
				   NLA_F_NESTED);

	if (!tb[NDA_LLADDR]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s AF_BRIDGE IF %u - no LLADDR",
				   nl_msg_type_to_str(h->nlmsg_type),
				   ndm->ndm_ifindex);
		return 0;
	}

	if (RTA_PAYLOAD(tb[NDA_LLADDR]) != ETH_ALEN) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"%s AF_BRIDGE IF %u - LLADDR is not MAC, len %lu",
				nl_msg_type_to_str(h->nlmsg_type), ndm->ndm_ifindex,
				(unsigned long)RTA_PAYLOAD(tb[NDA_LLADDR]));
		return 0;
	}

	memcpy(&mac, RTA_DATA(tb[NDA_LLADDR]), ETH_ALEN);

	if (tb[NDA_VLAN]) {
		vid_present = 1;
		vid = *(uint16_t *)RTA_DATA(tb[NDA_VLAN]);
		snprintf(vid_buf, sizeof(vid_buf), " VLAN %u", vid);
	}

	if (tb[NDA_DST]) {
		dst_present = 1;
		memset(&vtep_ip, 0, sizeof(struct ipaddr));
		if (RTA_PAYLOAD(tb[NDA_DST]) == sizeof(struct in_addr))
			SET_IPADDR_V4(&vtep_ip);
		else
			SET_IPADDR_V6(&vtep_ip);
		memcpy(&vtep_ip.ip.addr, RTA_DATA(tb[NDA_DST]), RTA_PAYLOAD(tb[NDA_DST]));
		snprintfrr(dst_buf, sizeof(dst_buf), " dst %pIA", &vtep_ip);
	} else
		memset(&vtep_ip, 0, sizeof(vtep_ip));

	if (tb[NDA_NH_ID])
		nhg_id = *(uint32_t *)RTA_DATA(tb[NDA_NH_ID]);

	if (ndm->ndm_state & NUD_STALE)
		local_inactive = true;

	if (tb[NDA_FDB_EXT_ATTRS]) {
		struct rtattr *attr = tb[NDA_FDB_EXT_ATTRS];
		struct rtattr *nfea_tb[NFEA_MAX + 1] = {0};

		netlink_parse_rtattr_nested(nfea_tb, NFEA_MAX, attr);
		if (nfea_tb[NFEA_ACTIVITY_NOTIFY]) {
			uint8_t nfy_flags;

			nfy_flags = *(uint8_t *)RTA_DATA(
				nfea_tb[NFEA_ACTIVITY_NOTIFY]);
			if (nfy_flags & FDB_NOTIFY_BIT)
				dp_static = true;
			if (nfy_flags & FDB_NOTIFY_INACTIVE_BIT)
				local_inactive = true;
		}
	}

	if (tb[NDA_SRC_VNI])
		vni = *(vni_t *)RTA_DATA(tb[NDA_SRC_VNI]);

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug(
			"Rx %s AF_BRIDGE IF %u%s st 0x%x fl 0x%x MAC %pEA%s nhg %d vni %d",
			nl_msg_type_to_str(h->nlmsg_type), ndm->ndm_ifindex,
			vid_present ? vid_buf : "", ndm->ndm_state,
			ndm->ndm_flags, &mac, dst_present ? dst_buf : "",
			nhg_id, vni);

	sticky = !!(ndm->ndm_flags & NTF_STICKY);

	if (filter_vlan && vid != filter_vlan) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("        Filtered due to filter vlan: %d",
				   filter_vlan);
		return 0;
	}

	if (h->nlmsg_type == RTM_NEWNEIGH)
		op = DPLANE_OP_NEIGH_INSTALL;
	else if (h->nlmsg_type == RTM_DELNEIGH)
		op = DPLANE_OP_NEIGH_DELETE;
	else
		return 0;

	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_set_ns_id(ctx, ns_id);
	dplane_ctx_set_ifindex(ctx, ndm->ndm_ifindex);
	dplane_ctx_mac_set_addr(ctx, &mac);
	dplane_ctx_mac_set_nhg_id(ctx, nhg_id);
	dplane_ctx_mac_set_ndm_state(ctx, ndm->ndm_state);
	dplane_ctx_mac_set_ndm_flags(ctx, ndm->ndm_flags);
	dplane_ctx_mac_set_dst_present(ctx, dst_present);
	dplane_ctx_mac_set_vtep_ip(ctx, &vtep_ip);
	dplane_ctx_mac_set_vid(ctx, vid);
	dplane_ctx_mac_set_nhg_id(ctx, nhg_id);
	dplane_ctx_mac_set_dp_static(ctx, dp_static);
	dplane_ctx_mac_set_local_inactive(ctx, local_inactive);
	dplane_ctx_mac_set_vni(ctx, vni);
	dplane_ctx_mac_set_is_sticky(ctx, sticky);
	dplane_ctx_set_op(ctx, op);
	frrtrace(6, frr_zebra, netlink_macfdb_change, h, ndm, nhg_id, vni, &mac, &vtep_ip);
	dplane_provider_enqueue_to_zebra(ctx);
	return 0;
}

static int netlink_macfdb_table(struct nlmsghdr *h, ns_id_t ns_id, int startup, void *arg)
{
	int len;
	struct ndmsg *ndm;

	if (h->nlmsg_type != RTM_NEWNEIGH)
		return 0;

	/* Length validity. */
	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct ndmsg));
	if (len < 0)
		return -1;

	/* We are interested only in AF_BRIDGE notifications. */
	ndm = NLMSG_DATA(h);
	if (ndm->ndm_family != AF_BRIDGE)
		return 0;

	return netlink_macfdb_change(h, len, ns_id);
}

/* Request for MAC FDB information from the kernel */
static int netlink_request_macs(struct nlsock *netlink_cmd, int family,
				int type, ifindex_t master_ifindex)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifm;
		char buf[256];
	} req;

	/* Form the request, specifying filter (rtattr) if needed. */
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_type = type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.ifm.ifi_family = family;
	if (master_ifindex)
		if (!nl_attr_put32(&req.n, sizeof(req), IFLA_MASTER, master_ifindex)) {
			zlog_err("%s: Failed to put IFLA_MASTER nl attribute", __func__);
			return -1;
		}

	return netlink_request(netlink_cmd, &req);
}

/*
 * MAC forwarding database read using netlink interface.
 * Called from the dplane pthread.
 */
static int netlink_macfdb_read(struct nlsock *nl, const struct zebra_dplane_info *dp_info,
			       int *nl_err)
{
	int ret;

	/* Get bridge FDB table. */
	ret = netlink_request_macs(nl, AF_BRIDGE, RTM_GETNEIGH, 0);
	if (ret < 0)
		return ret;
	/* We are reading entire table. */
	filter_vlan = 0;
	ret = netlink_parse_info(netlink_macfdb_table, nl, dp_info, 0, true, NULL, nl_err);

	return ret;
}

/*
 * MAC forwarding database read using netlink interface. This is for a
 * specific bridge and matching specific access VLAN (if VLAN-aware bridge).
 * Called from the dplane pthread.
 */
static int netlink_macfdb_read_for_bridge(struct nlsock *nl,
					  const struct zebra_dplane_info *dp_info,
					  ifindex_t br_ifindex, bool vlan_aware, vlanid_t vid,
					  int *nl_err)
{
	int ret = 0;

	/* Save VLAN we're filtering on, if needed. */
	if (vlan_aware)
		filter_vlan = vid;

	/* Get bridge FDB table for specific bridge - we do the VLAN filtering.
	 */
	ret = netlink_request_macs(nl, AF_BRIDGE, RTM_GETNEIGH, br_ifindex);
	if (ret < 0)
		goto done;

	ret = netlink_parse_info(netlink_macfdb_table, nl, dp_info, 0, false, NULL, nl_err);

done:
	/* Reset VLAN filter. */
	filter_vlan = 0;
	return ret;
}

/* Request for MAC FDB for a specific MAC address in VLAN from the kernel.
 * Called from the dplane pthread.
 */
static int netlink_request_specific_mac(struct nlsock *nl, int family, int type, ifindex_t ifindex,
					const struct ethaddr *mac, vlanid_t vid, vni_t vni,
					uint8_t flags, bool vlan_aware, bool is_vxlan)
{
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char buf[256];
	} req;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.n.nlmsg_type = type;	/* RTM_GETNEIGH */
	req.n.nlmsg_flags = NLM_F_REQUEST;
	req.ndm.ndm_family = family;	/* AF_BRIDGE */
	req.ndm.ndm_flags = flags;
	/* req.ndm.ndm_state = NUD_REACHABLE; */

	if (!nl_attr_put(&req.n, sizeof(req), NDA_LLADDR, mac, 6)) {
		zlog_err("%s: Failed to add NDA_LLADDR nl attribute", __func__);
		return -1;
	}

	/* Is this a read on a VXLAN interface? */
	if (is_vxlan) {
		if (!nl_attr_put32(&req.n, sizeof(req), NDA_VNI, vni)) {
			zlog_err("%s: Failed to add NDA_VNI nl attribute", __func__);
			return -1;
		}
		/* TBD: Why is ifindex not filled in the non-vxlan case? */
		req.ndm.ndm_ifindex = ifindex;
	} else {
		if (vlan_aware && vid > 0) {
			if (!nl_attr_put16(&req.n, sizeof(req), NDA_VLAN, vid)) {
				zlog_err("%s: Failed to add NDA_VLAN nl attribute", __func__);
				return -1;
			}
		}
		if (!nl_attr_put32(&req.n, sizeof(req), NDA_MASTER, ifindex)) {
			zlog_err("%s: Failed to add NDA_MASTER nl attribute", __func__);
			return -1;
		}
	}

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("Tx %s %s IF %u MAC %pEA vid %u vni %u",
			   nl_msg_type_to_str(req.n.nlmsg_type),
			   nl_family_to_str(req.ndm.ndm_family), ifindex, mac, vid, vni);

	return netlink_request(nl, &req);
}

static int netlink_macfdb_read_specific_mac(struct nlsock *nl,
					    const struct zebra_dplane_info *dp_info,
					    ifindex_t br_ifindex, const struct ethaddr *mac,
					    vlanid_t vid, bool vlan_aware, int *nl_err)
{
	int ret = 0;

	/* Get bridge FDB table for specific bridge - we do the VLAN filtering.
	 */
	ret = netlink_request_specific_mac(nl, AF_BRIDGE, RTM_GETNEIGH, br_ifindex, mac, vid, 0, 0,
					   vlan_aware, false);
	if (ret < 0)
		return ret;

	return netlink_parse_info(netlink_macfdb_table, nl, dp_info, 1, false, NULL, nl_err);
}

static int netlink_macfdb_read_mcast_for_vni(struct nlsock *nl,
					     const struct zebra_dplane_info *dp_info,
					     ifindex_t ifindex, vni_t vni, bool is_vxlan,
					     int *nl_err)
{
	struct ethaddr mac = {.octet = {0}};
	int ret = 0;

	/* Get specific FDB entry for BUM handling, if any */
	ret = netlink_request_specific_mac(nl, AF_BRIDGE, RTM_GETNEIGH, ifindex, &mac, 0, vni,
					   NTF_SELF, false, is_vxlan);
	if (ret < 0)
		return ret;

	return netlink_parse_info(netlink_macfdb_table, nl, dp_info, 1, false, NULL, nl_err);
}

void kernel_read_macfdb(struct zebra_dplane_ctx *ctx)
{
	const struct zebra_dplane_info *dp_info = dplane_ctx_get_ns(ctx);
	struct nlsock *nl;

	nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));
	if (!nl) {
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
		return;
	}

	ifindex_t ifindex = dplane_ctx_get_macfdb_read_ifindex(ctx);
	ifindex_t br_ifindex = dplane_ctx_get_macfdb_read_br_ifindex(ctx);
	vlanid_t vid = dplane_ctx_get_macfdb_read_vid(ctx);
	vni_t vni = dplane_ctx_get_macfdb_read_vni(ctx);
	const struct ethaddr *mac = dplane_ctx_get_macfdb_read_mac(ctx);
	bool vlan_aware = dplane_ctx_get_macfdb_read_vlan_aware(ctx);
	bool is_vxlan = dplane_ctx_get_macfdb_read_is_vxlan(ctx);
	int nl_err = 0;

	if (!is_zero_mac(mac))
		netlink_macfdb_read_specific_mac(nl, dp_info, br_ifindex, mac, vid, vlan_aware,
						 &nl_err);
	else if (vni)
		netlink_macfdb_read_mcast_for_vni(nl, dp_info, ifindex, vni, is_vxlan, &nl_err);
	else if (ifindex)
		netlink_macfdb_read_for_bridge(nl, dp_info, br_ifindex, vlan_aware, vid, &nl_err);
	else
		netlink_macfdb_read(nl, dp_info, &nl_err);

	/* Pass any error reported by the kernel up to the main pthread. */
	if (nl_err)
		dplane_ctx_set_errno(ctx, -nl_err);

	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
}

/* Forward declaration - defined in the sr6 section at the bottom of the file. */
static ssize_t netlink_sr6_macfdb_encode(const struct zebra_dplane_ctx *ctx, int cmd, void *data,
					 size_t datalen);

/*
 * Netlink-specific handler for MAC updates using dataplane context object.
 *
 * `fpm`: encode for the FPM. A remote MAC is sent to the FPM as one entry
 * (NTF_SELF | NTF_MASTER), so the removal of the VXLAN device's own entry
 * (`DPLANE_MAC_SELF_ONLY`, the bridge's entry being already a local one in
 * the kernel) is the removal of the whole remote MAC for it.
 */
ssize_t netlink_macfdb_update_ctx(struct zebra_dplane_ctx *ctx, void *data, size_t datalen,
				  bool fpm)
{
	struct ipaddr vtep_ip;
	vlanid_t vid;
	ssize_t total;
	int cmd;
	uint8_t flags;
	uint16_t state;
	uint32_t nhg_id;
	uint32_t update_flags;
	bool nfy = false;
	uint8_t nfy_flags = 0;
	int proto = RTPROT_ZEBRA;

	/*
	 * sr6 path: the outgoing port is an sr6 interface that has the SID
	 * bound to it.The FDB entry just names the interface - no NDA_DST.
	 */
	if (dplane_ctx_mac_has_sr6_if(ctx)) {
		cmd = dplane_ctx_get_op(ctx) == DPLANE_OP_MAC_INSTALL ? RTM_NEWNEIGH : RTM_DELNEIGH;
		return netlink_sr6_macfdb_encode(ctx, cmd, data, datalen);
	}

	if (dplane_ctx_get_type(ctx) != 0)
		proto = zebra2proto(dplane_ctx_get_type(ctx));

	cmd = dplane_ctx_get_op(ctx) == DPLANE_OP_MAC_INSTALL
			  ? RTM_NEWNEIGH : RTM_DELNEIGH;

	flags = NTF_MASTER;
	state = NUD_REACHABLE;

	update_flags = dplane_ctx_mac_get_update_flags(ctx);
	if (update_flags & DPLANE_MAC_REMOTE) {
		flags |= NTF_SELF;
		if (dplane_ctx_mac_is_sticky(ctx)) {
			/* NUD_NOARP prevents the entry from expiring */
			state |= NUD_NOARP;
			/* sticky the entry from moving */
			flags |= NTF_STICKY;
		} else {
			flags |= NTF_EXT_LEARNED;
		}
		/* if it was static-local previously we need to clear the
		 * notify flags on replace with remote
		 */
		if (update_flags & DPLANE_MAC_WAS_STATIC)
			nfy = true;
		if ((update_flags & DPLANE_MAC_SELF_ONLY) && !fpm)
			flags &= ~NTF_MASTER;
	} else {
		/* local mac */
		if (update_flags & DPLANE_MAC_SET_STATIC) {
			nfy_flags |= FDB_NOTIFY_BIT;
			state |= NUD_NOARP;
		}

		if (update_flags & DPLANE_MAC_SET_INACTIVE)
			nfy_flags |= FDB_NOTIFY_INACTIVE_BIT;

		nfy = true;
	}

	nhg_id = dplane_ctx_mac_get_nhg_id(ctx);
	vtep_ip = *(dplane_ctx_mac_get_vtep_ip(ctx));

	if (IS_ZEBRA_DEBUG_KERNEL) {
		char vid_buf[20];
		const struct ethaddr *mac = dplane_ctx_mac_get_addr(ctx);

		vid = dplane_ctx_mac_get_vlan(ctx);
		if (vid > 0)
			snprintf(vid_buf, sizeof(vid_buf), " VLAN %u", vid);
		else
			vid_buf[0] = '\0';

		zlog_debug("Tx %s family %s IF %s(%u)%s %sMAC %pEA dst %pIA nhg %u%s%s%s%s%s%s seq %d",
			   nl_msg_type_to_str(cmd), nl_family_to_str(AF_BRIDGE),
			   dplane_ctx_get_ifname(ctx), dplane_ctx_get_ifindex(ctx), vid_buf,
			   dplane_ctx_mac_is_sticky(ctx) ? "sticky " : "", mac, &vtep_ip, nhg_id,
			   (update_flags & DPLANE_MAC_REMOTE) ? " rem" : "",
			   (update_flags & DPLANE_MAC_WAS_STATIC) ? " clr_sync" : "",
			   (update_flags & DPLANE_MAC_SET_STATIC) ? " static" : "",
			   (update_flags & DPLANE_MAC_SET_INACTIVE) ? " inactive" : "",
			   (update_flags & DPLANE_MAC_SELF_ONLY) ? " self_only" : "",
			   nfy ? " nfy" : "",
			   /* netlink_batch_add_msg() stamps this seq on the
			    * message, so a kernel error for it can be matched
			    * to this line (the kernel text carries no MAC).
			    */
			   dplane_ctx_get_ns(ctx)->seq);
	}

	total = netlink_neigh_update_msg_encode(
		ctx, cmd, (const void *)dplane_ctx_mac_get_addr(ctx), ETH_ALEN,
		&vtep_ip, true, AF_BRIDGE, 0, flags, state, nhg_id, nfy,
		nfy_flags, false /*ext*/, 0 /*ext_flags*/, data, datalen,
		proto);

	return total;
}

#define NUD_VALID                                                              \
	(NUD_PERMANENT | NUD_NOARP | NUD_REACHABLE | NUD_PROBE | NUD_STALE     \
	 | NUD_DELAY)
#define NUD_LOCAL_ACTIVE                                                 \
	(NUD_PERMANENT | NUD_NOARP | NUD_REACHABLE)

static int netlink_ipneigh_change(struct nlmsghdr *h, int len, ns_id_t ns_id)
{
	struct ndmsg *ndm;
	struct rtattr *tb[NDA_MAX + 1];
	struct ethaddr mac;
	struct ipaddr ip;
	char buf[ETHER_ADDR_STRLEN];
	int mac_present = 0;
	bool is_own;
	bool is_router;
	bool local_inactive;
	uint32_t ext_flags = 0;
	bool dp_static = false;
	int l2_len = 0;
	enum dplane_op_e op;
	uint8_t rtprot = RTPROT_UNSPEC;

	if (h->nlmsg_type != RTM_NEWNEIGH && h->nlmsg_type != RTM_DELNEIGH &&
	    h->nlmsg_type != RTM_GETNEIGH) {
		return 0;
	}

	ndm = NLMSG_DATA(h);

	/* Parse attributes and extract fields of interest. */
	netlink_parse_rtattr(tb, NDA_MAX, NDA_RTA(ndm), len);

	if (!tb[NDA_DST]) {
		zlog_debug("%s family %s IF %u NSID %u - no DST",
			   nl_msg_type_to_str(h->nlmsg_type),
			   nl_family_to_str(ndm->ndm_family), ndm->ndm_ifindex, ns_id);
		return 0;
	}

	/* we send link layer information to client:
	 * - nlmsg_type = RTM_DELNEIGH|NEWNEIGH|GETNEIGH
	 * - struct ipaddr ( for DEL and GET)
	 * - struct ethaddr mac; (for NEW)
	 */

	if (h->nlmsg_type == RTM_NEWNEIGH)
		op = DPLANE_OP_NEIGH_IP_INSTALL;
	else if (h->nlmsg_type == RTM_DELNEIGH)
		op = DPLANE_OP_NEIGH_IP_DELETE;
	else if (h->nlmsg_type == RTM_GETNEIGH)
		op = DPLANE_OP_NEIGH_DISCOVER;
	else {
		zlog_debug("%s(): unknown nlmsg type %u", __func__,
			   h->nlmsg_type);
		return 0;
	}

	if (tb[NDA_LLADDR]) {
		/* copy LLADDR information */
		l2_len = RTA_PAYLOAD(tb[NDA_LLADDR]);
	}

	union sockunion link_layer_ipv4;

	if (l2_len) {
		sockunion_family(&link_layer_ipv4) = AF_INET;
		memcpy((void *)sockunion_get_addr(&link_layer_ipv4),
		       RTA_DATA(tb[NDA_LLADDR]), l2_len);
	} else
		sockunion_family(&link_layer_ipv4) = AF_UNSPEC;

	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();

	dplane_ctx_neigh_set_link_layer_ipv4(ctx, link_layer_ipv4);
	dplane_ctx_set_op(ctx, op);
	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
	dplane_ctx_set_ifindex(ctx, ndm->ndm_ifindex);
	dplane_ctx_set_ns_id(ctx, ns_id);
	dplane_ctx_neigh_set_ndm_family(ctx, ndm->ndm_family);
	dplane_ctx_neigh_set_ndm_state(ctx, ndm->ndm_state);
	dplane_ctx_neigh_set_l2_len(ctx, l2_len);

	memset(&ip, 0, sizeof(ip));
	ip.ipa_type = (ndm->ndm_family == AF_INET) ? IPADDR_V4 : IPADDR_V6;
	memcpy(&ip.ip.addr, RTA_DATA(tb[NDA_DST]), RTA_PAYLOAD(tb[NDA_DST]));

	dplane_ctx_neigh_set_ipaddr(ctx, &ip);

	memset(&mac, 0, sizeof(mac));
	if (h->nlmsg_type == RTM_NEWNEIGH) {
		if (tb[NDA_LLADDR]) {
			if (RTA_PAYLOAD(tb[NDA_LLADDR]) == ETH_ALEN) {
				mac_present = 1;
				memcpy(&mac, RTA_DATA(tb[NDA_LLADDR]), ETH_ALEN);
			} else if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug(
					"%s family %s IF %u NSID %u - LLADDR is not MAC, len %lu",
					nl_msg_type_to_str(h->nlmsg_type),
					nl_family_to_str(ndm->ndm_family),
					ndm->ndm_ifindex, ns_id,
					(unsigned long)RTA_PAYLOAD(tb[NDA_LLADDR]));
		}

		dplane_ctx_neigh_set_mac(ctx, &mac);

		if (tb[NDA_PROTOCOL])
			rtprot = *(__u8 *)RTA_DATA(tb[NDA_PROTOCOL]);

		is_own = !!(ndm->ndm_flags & NTF_EXT_LEARNED) && rtprot == RTPROT_ZEBRA;
		is_router = !!(ndm->ndm_flags & NTF_ROUTER);

		if (tb[NDA_EXT_FLAGS]) {
			ext_flags = *(uint32_t *)RTA_DATA(tb[NDA_EXT_FLAGS]);
			if (ext_flags & NTF_E_MH_PEER_SYNC)
				dp_static = true;
		}

		dplane_ctx_neigh_set_is_own(ctx, is_own);
		dplane_ctx_neigh_set_is_router(ctx, is_router);
		dplane_ctx_neigh_set_dp_static(ctx, dp_static);

		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("Rx %s family %s IF %u NSID %u IP %pIA MAC %s state 0x%x flags 0x%x ext_flags 0x%x, proto %u",
				   nl_msg_type_to_str(h->nlmsg_type),
				   nl_family_to_str(ndm->ndm_family), ndm->ndm_ifindex,
				   ns_id, &ip,
				   mac_present ? prefix_mac2str(&mac, buf, sizeof(buf)) : "",
				   ndm->ndm_state, ndm->ndm_flags, ext_flags, rtprot);

		if (ndm->ndm_state & NUD_VALID) {
			if (zebra_evpn_mh_do_adv_reachable_neigh_only())
				local_inactive =
					!(ndm->ndm_state & NUD_LOCAL_ACTIVE);
			else
				/* If EVPN-MH is not enabled we treat STALE
				 * neighbors as locally-active and advertise
				 * them
				 */
				local_inactive = false;

			dplane_ctx_neigh_set_local_inactive(ctx, local_inactive);
		}
	}

	dplane_provider_enqueue_to_zebra(ctx);
	return 0;
}

static int netlink_neigh_table(struct nlmsghdr *h, ns_id_t ns_id, int startup, void *arg)
{
	int len;
	struct ndmsg *ndm;

	if (h->nlmsg_type != RTM_NEWNEIGH)
		return 0;

	/* Length validity. */
	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct ndmsg));
	if (len < 0)
		return -1;

	/* We are interested only in AF_INET or AF_INET6 notifications. */
	ndm = NLMSG_DATA(h);
	if (ndm->ndm_family != AF_INET && ndm->ndm_family != AF_INET6)
		return 0;

	return netlink_neigh_change(h, ns_id);
}

/* Request for IP neighbor information from the kernel */
static int netlink_request_neigh(struct nlsock *netlink_cmd, int family,
				 int type, ifindex_t ifindex)
{
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char buf[256];
	} req;

	/* Form the request, specifying filter (rtattr) if needed. */
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_type = type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.ndm.ndm_family = family;
	if (ifindex)
		if (!nl_attr_put32(&req.n, sizeof(req), NDA_IFINDEX, ifindex)) {
			zlog_err("%s: Failed to put NDA_IFINDEX nl attribute", __func__);
			return -1;
		}

	return netlink_request(netlink_cmd, &req);
}

/*
 * Request for a specific IP in VLAN (SVI) device from IP Neighbor table,
 * read using netlink interface.
 */
static int netlink_request_specific_neigh_in_vlan(struct nlsock *nl, int type,
						  const struct ipaddr *ip, ifindex_t ifindex)
{
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char buf[256];
	} req;
	int ipa_len;

	/* Form the request, specifying filter (rtattr) if needed. */
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.n.nlmsg_flags = NLM_F_REQUEST;
	req.n.nlmsg_type = type; /* RTM_GETNEIGH */
	req.ndm.ndm_ifindex = ifindex;

	if (IS_IPADDR_V4(ip)) {
		ipa_len = IPV4_MAX_BYTELEN;
		req.ndm.ndm_family = AF_INET;

	} else {
		ipa_len = IPV6_MAX_BYTELEN;
		req.ndm.ndm_family = AF_INET6;
	}

	if (!nl_attr_put(&req.n, sizeof(req), NDA_DST, &ip->ip.addr, ipa_len)) {
		zlog_err("%s: Failed to put NDA_DST nl attribute", __func__);
		return -1;
	}

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: Tx %s family %s IF %u IP %pIA flags 0x%x",
			   __func__, nl_msg_type_to_str(type),
			   nl_family_to_str(req.ndm.ndm_family), ifindex, ip,
			   req.n.nlmsg_flags);

	return netlink_request(nl, &req);
}

void kernel_read_neigh(struct zebra_dplane_ctx *ctx)
{
	const struct zebra_dplane_info *dp_info = dplane_ctx_get_ns(ctx);
	const struct ipaddr *ip;
	struct nlsock *nl;
	ifindex_t ifindex;
	int ret;
	int nl_err = 0;

	nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));
	if (!nl) {
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
		return;
	}

	ifindex = dplane_ctx_get_neigh_read_ifindex(ctx);
	ip = dplane_ctx_get_neigh_read_ip(ctx);

	if (ip->ipa_type != IPADDR_NONE) {
		ret = netlink_request_specific_neigh_in_vlan(nl, RTM_GETNEIGH, ip, ifindex);
		if (ret >= 0)
			netlink_parse_info(netlink_neigh_table, nl, dp_info, 1, false, NULL,
					   &nl_err);
	} else if (ifindex) {
		ret = netlink_request_neigh(nl, AF_UNSPEC, RTM_GETNEIGH, ifindex);
		if (ret >= 0)
			netlink_parse_info(netlink_neigh_table, nl, dp_info, 0, false, NULL,
					   &nl_err);
	} else {
		ret = netlink_request_neigh(nl, AF_UNSPEC, RTM_GETNEIGH, 0);
		if (ret >= 0)
			netlink_parse_info(netlink_neigh_table, nl, dp_info, 0, true, NULL,
					   &nl_err);
	}

	/* Pass any error reported by the kernel up to the main pthread. */
	if (nl_err)
		dplane_ctx_set_errno(ctx, -nl_err);

	dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
}

int netlink_neigh_change(struct nlmsghdr *h, ns_id_t ns_id)
{
	int len;
	struct ndmsg *ndm;

	if (!(h->nlmsg_type == RTM_NEWNEIGH || h->nlmsg_type == RTM_DELNEIGH
	      || h->nlmsg_type == RTM_GETNEIGH))
		return 0;

	/* Length validity. */
	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct ndmsg));
	if (len < 0) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s: Message received from netlink is of a broken size %d %zu", __func__,
			 h->nlmsg_len, (size_t)NLMSG_LENGTH(sizeof(struct ndmsg)));
		return -1;
	}

	/* Is this a notification for the MAC FDB or IP neighbor table? */
	ndm = NLMSG_DATA(h);
	if (ndm->ndm_family == AF_BRIDGE)
		return netlink_macfdb_change(h, len, ns_id);

	if (ndm->ndm_type != RTN_UNICAST)
		return 0;

	if (ndm->ndm_family == AF_INET || ndm->ndm_family == AF_INET6)
		return netlink_ipneigh_change(h, len, ns_id);
	else {
		flog_warn(
			EC_ZEBRA_UNKNOWN_FAMILY,
			"Invalid address family: %u received from kernel neighbor change: %s",
			ndm->ndm_family, nl_msg_type_to_str(h->nlmsg_type));
		return 0;
	}

	return 0;
}

/*
 * Utility neighbor-update function, using info from dplane context.
 */
ssize_t netlink_neigh_update_ctx(const struct zebra_dplane_ctx *ctx, int cmd, void *buf,
				 size_t buflen)
{
	const struct ipaddr *ip;
	const struct ethaddr *mac = NULL;
	const struct ipaddr *link_ip = NULL;
	const void *link_ptr = NULL;
	char buf2[ETHER_ADDR_STRLEN];

	int llalen;
	uint8_t flags;
	uint16_t state;
	uint8_t family;
	uint32_t update_flags;
	uint32_t ext_flags = 0;
	bool ext = false;
	int proto = RTPROT_ZEBRA;

	if (dplane_ctx_get_type(ctx) != 0)
		proto = zebra2proto(dplane_ctx_get_type(ctx));

	ip = dplane_ctx_neigh_get_ipaddr(ctx);

	if (dplane_ctx_get_op(ctx) == DPLANE_OP_NEIGH_IP_INSTALL
	    || dplane_ctx_get_op(ctx) == DPLANE_OP_NEIGH_IP_DELETE) {
		link_ip = dplane_ctx_neigh_get_link_ip(ctx);
		llalen = IPADDRSZ(link_ip);
		link_ptr = (const void *)&(link_ip->ip.addr);
		ipaddr2str(link_ip, buf2, sizeof(buf2));
	} else {
		mac = dplane_ctx_neigh_get_mac(ctx);
		llalen = ETH_ALEN;
		link_ptr = (const void *)mac;
		if (is_zero_mac(mac))
			mac = NULL;
		if (mac)
			prefix_mac2str(mac, buf2, sizeof(buf2));
		else
			snprintf(buf2, sizeof(buf2), "null");
	}
	update_flags = dplane_ctx_neigh_get_update_flags(ctx);
	flags = neigh_flags_to_netlink(dplane_ctx_neigh_get_flags(ctx));
	state = neigh_state_to_netlink(dplane_ctx_neigh_get_state(ctx));

	family = ipaddr_family(ip);

	if (update_flags & DPLANE_NEIGH_REMOTE) {
		flags |= NTF_EXT_LEARNED;
		/* if it was static-local previously we need to clear the
		 * ext flags on replace with remote
		 */
		if (update_flags & DPLANE_NEIGH_WAS_STATIC)
			ext = true;
	} else if (!(update_flags & DPLANE_NEIGH_NO_EXTENSION)) {
		ext = true;
		/* local neigh */
		if (update_flags & DPLANE_NEIGH_SET_STATIC)
			ext_flags |= NTF_E_MH_PEER_SYNC;
	}
	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug(
			"Tx %s family %s IF %s(%u) Neigh %pIA %s %s flags 0x%x state 0x%x %sext_flags 0x%x",
			nl_msg_type_to_str(cmd), nl_family_to_str(family),
			dplane_ctx_get_ifname(ctx), dplane_ctx_get_ifindex(ctx),
			ip, link_ip ? "Link" : "MAC", buf2, flags, state,
			ext ? "ext " : "", ext_flags);

	return netlink_neigh_update_msg_encode(
		ctx, cmd, link_ptr, llalen, ip, true, family, RTN_UNICAST,
		flags, state, 0 /*nhg*/, false /*nfy*/, 0 /*nfy_flags*/, ext,
		ext_flags, buf, buflen, proto);
}

static int netlink_neigh_table_update_ctx(const struct zebra_dplane_ctx *ctx,
					  void *data, size_t datalen)
{
	struct {
		struct nlmsghdr n;
		struct ndtmsg ndtm;
		char buf[];
	} *req = data;
	const char *name;
	struct rtattr *nest;
	uint8_t family;
	ifindex_t idx;
	uint32_t val;

	if (datalen < sizeof(*req))
		return 0;
	memset(req, 0, sizeof(*req));
	family = dplane_ctx_neightable_get_family(ctx);
	idx = dplane_ctx_get_ifindex(ctx);

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndtmsg));
	req->n.nlmsg_flags = NLM_F_REQUEST | NLM_F_REPLACE;
	req->n.nlmsg_type = RTM_SETNEIGHTBL;
	req->ndtm.ndtm_family = family;

	name = family == AF_INET ? "arp_cache" : "ndisc_cache";
	if (!nl_attr_put(&req->n, datalen, NDTA_NAME, name, strlen(name) + 1))
		return 0;
	nest = nl_attr_nest(&req->n, datalen, NDTA_PARMS);
	if (nest == NULL)
		return 0;
	if (!nl_attr_put(&req->n, datalen, NDTPA_IFINDEX, &idx, sizeof(idx)))
		return 0;
	val = dplane_ctx_neightable_get_app_probes(ctx);
	if (!nl_attr_put(&req->n, datalen, NDTPA_APP_PROBES, &val, sizeof(val)))
		return 0;
	val = dplane_ctx_neightable_get_mcast_probes(ctx);
	if (!nl_attr_put(&req->n, datalen, NDTPA_MCAST_PROBES, &val,
			 sizeof(val)))
		return 0;
	val = dplane_ctx_neightable_get_ucast_probes(ctx);
	if (!nl_attr_put(&req->n, datalen, NDTPA_UCAST_PROBES, &val,
			 sizeof(val)))
		return 0;
	nl_attr_nest_end(&req->n, nest);

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

static ssize_t netlink_neigh_msg_encoder(struct zebra_dplane_ctx *ctx,
					 void *buf, size_t buflen)
{
	ssize_t ret = 0;
	enum dplane_op_e op;

	op = dplane_ctx_get_op(ctx);
	if (op == DPLANE_OP_NEIGH_INSTALL || op == DPLANE_OP_NEIGH_UPDATE ||
	    op == DPLANE_OP_NEIGH_DISCOVER || op == DPLANE_OP_NEIGH_IP_INSTALL)
		ret = netlink_neigh_update_ctx(ctx, RTM_NEWNEIGH, buf, buflen);
	else if (op == DPLANE_OP_NEIGH_DELETE || op == DPLANE_OP_NEIGH_IP_DELETE)
		ret = netlink_neigh_update_ctx(ctx, RTM_DELNEIGH, buf, buflen);
	else if (op == DPLANE_OP_VTEP_ADD)
		ret = netlink_vxlan_flood_update_ctx(ctx, RTM_NEWNEIGH, buf,
						     buflen);
	else if (op == DPLANE_OP_VTEP_DELETE)
		ret = netlink_vxlan_flood_update_ctx(ctx, RTM_DELNEIGH, buf,
						     buflen);
	else if (op == DPLANE_OP_NEIGH_TABLE_UPDATE)
		ret = netlink_neigh_table_update_ctx(ctx, buf, buflen);
	else
		ret = -1;

	return ret;
}

/*
 * Update MAC, using dataplane context object.
 */

static ssize_t netlink_macfdb_msg_encoder(struct zebra_dplane_ctx *ctx, void *data, size_t datalen)
{
	return netlink_macfdb_update_ctx(ctx, data, datalen, false);
}

enum netlink_msg_status netlink_put_mac_update_msg(struct nl_batch *bth,
						   struct zebra_dplane_ctx *ctx)
{
	return netlink_batch_add_msg(bth, ctx, netlink_macfdb_msg_encoder, false);
}

enum netlink_msg_status
netlink_put_neigh_update_msg(struct nl_batch *bth, struct zebra_dplane_ctx *ctx)
{
	return netlink_batch_add_msg(bth, ctx, netlink_neigh_msg_encoder,
				     false);
}

/*
 * MPLS label forwarding table change via netlink interface, using dataplane
 * context information.
 */
ssize_t netlink_mpls_multipath_msg_encode(int cmd, struct zebra_dplane_ctx *ctx,
					  void *buf, size_t buflen)
{
	mpls_lse_t lse;
	const struct nhlfe_list_head *head;
	const struct zebra_nhlfe *nhlfe;
	struct nexthop *nexthop = NULL;
	unsigned int nexthop_num;
	const char *routedesc;
	int route_type;
	struct prefix p = { 0 };

	struct {
		struct nlmsghdr n;
		struct rtmsg r;
		char buf[0];
	} *req = buf;

	if (buflen < sizeof(*req))
		return 0;

	memset(req, 0, sizeof(*req));

	/*
	 * Count # nexthops so we can decide whether to use singlepath
	 * or multipath case.
	 */
	nexthop_num = 0;
	head = dplane_ctx_get_nhlfe_list(ctx);
	frr_each(nhlfe_list_const, head, nhlfe) {
		nexthop = nhlfe->nexthop;
		if (!nexthop)
			continue;
		if (cmd == RTM_NEWROUTE) {
			/* Count all selected NHLFEs */
			if (CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_SELECTED)
			    && CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_ACTIVE))
				nexthop_num++;
		} else { /* DEL */
			/* Count all installed NHLFEs */
			if (CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_INSTALLED)
			    && CHECK_FLAG(nexthop->flags, NEXTHOP_FLAG_FIB))
				nexthop_num++;
		}
	}

	if ((nexthop_num == 0) ||
	    (!dplane_ctx_get_best_nhlfe(ctx) && (cmd != RTM_DELROUTE)))
		return 0;

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
	req->n.nlmsg_flags = NLM_F_CREATE | NLM_F_REQUEST;
	req->n.nlmsg_type = cmd;
	req->n.nlmsg_pid = dplane_ctx_get_nl_pid(ctx);

	req->r.rtm_family = AF_MPLS;
	req->r.rtm_table = rt_table_main_id;
	req->r.rtm_dst_len = MPLS_LABEL_LEN_BITS;
	req->r.rtm_scope = RT_SCOPE_UNIVERSE;
	req->r.rtm_type = RTN_UNICAST;

	if (cmd == RTM_NEWROUTE) {
		/* We do a replace to handle update. */
		req->n.nlmsg_flags |= NLM_F_REPLACE;

		/* set the protocol value if installing */
		route_type = re_type_from_lsp_type(
			dplane_ctx_get_best_nhlfe(ctx)->type);
		req->r.rtm_protocol = zebra2proto(route_type);
	}

	/* Fill destination */
	lse = mpls_lse_encode(dplane_ctx_get_in_label(ctx), 0, 0, 1);
	if (!nl_attr_put(&req->n, buflen, RTA_DST, &lse, sizeof(mpls_lse_t)))
		return 0;

	/* Fill nexthops (paths) based on single-path or multipath. The paths
	 * chosen depend on the operation.
	 */
	if (nexthop_num == 1) {
		routedesc = "single-path";
		_netlink_mpls_debug(cmd, dplane_ctx_get_in_label(ctx),
				    routedesc);

		nexthop_num = 0;
		frr_each(nhlfe_list_const, head, nhlfe) {
			nexthop = nhlfe->nexthop;
			if (!nexthop)
				continue;

			if ((cmd == RTM_NEWROUTE
			     && (CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_SELECTED)
				 && CHECK_FLAG(nexthop->flags,
					       NEXTHOP_FLAG_ACTIVE)))
			    || (cmd == RTM_DELROUTE
				&& (CHECK_FLAG(nhlfe->flags,
					       NHLFE_FLAG_INSTALLED)
				    && CHECK_FLAG(nexthop->flags,
						  NEXTHOP_FLAG_FIB)))) {
				/* Add the gateway */
				if (!_netlink_mpls_build_singlepath(
					    &p, routedesc, nhlfe, &req->n,
					    &req->r, buflen, cmd))
					return false;

				nexthop_num++;
				break;
			}
		}
	} else { /* Multipath case */
		struct rtattr *nest;
		const union g_addr *src1 = NULL;

		nest = nl_attr_nest(&req->n, buflen, RTA_MULTIPATH);
		if (!nest)
			return 0;

		routedesc = "multipath";
		_netlink_mpls_debug(cmd, dplane_ctx_get_in_label(ctx),
				    routedesc);

		nexthop_num = 0;
		frr_each(nhlfe_list_const, head, nhlfe) {
			nexthop = nhlfe->nexthop;
			if (!nexthop)
				continue;

			if ((cmd == RTM_NEWROUTE
			     && (CHECK_FLAG(nhlfe->flags, NHLFE_FLAG_SELECTED)
				 && CHECK_FLAG(nexthop->flags,
					       NEXTHOP_FLAG_ACTIVE)))
			    || (cmd == RTM_DELROUTE
				&& (CHECK_FLAG(nhlfe->flags,
					       NHLFE_FLAG_INSTALLED)
				    && CHECK_FLAG(nexthop->flags,
						  NEXTHOP_FLAG_FIB)))) {
				nexthop_num++;

				/* Build the multipath */
				if (!_netlink_mpls_build_multipath(
					    &p, routedesc, nhlfe, &req->n,
					    buflen, &req->r, &src1))
					return 0;
			}
		}

		/* Add the multipath */
		nl_attr_nest_end(&req->n, nest);
	}

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

/*
 * Encode an EVPN-MH FDB (L2) nexthop / nexthop-group update from a dplane ctx.
 *
 * A single encoder covers both DPLANE_OP_NH_FDB_INSTALL and
 * DPLANE_OP_NH_FDB_DELETE, and within install both the single-nexthop and the
 * nexthop-group case (distinguished by the fdb-nh grp count):
 *   - DELETE            -> RTM_DELNEXTHOP with NHA_ID
 *   - INSTALL, cnt == 0 -> RTM_NEWNEXTHOP with NHA_FDB + NHA_GATEWAY
 *   - INSTALL, cnt  > 0 -> RTM_NEWNEXTHOP with NHA_FDB + NHA_GROUP
 */
ssize_t netlink_fdb_nh_msg_encode(struct zebra_dplane_ctx *ctx, void *buf, size_t buflen)
{
	struct {
		struct nlmsghdr n;
		struct nhmsg nhm;
		char buf[];
	} *req = buf;
	int cmd;
	uint32_t nh_id = dplane_ctx_get_fdb_nh_id(ctx);
	uint16_t nh_cnt = dplane_ctx_get_fdb_nh_grp_count(ctx);
	const struct nh_grp *nh_ids = nh_cnt ? dplane_ctx_get_fdb_nh_grp(ctx) : NULL;
	const struct ipaddr *vtep_ip = NULL;
	enum dplane_op_e op = dplane_ctx_get_op(ctx);

	if (buflen < sizeof(*req))
		return 0;

	/* Defensive: never write past the on-stack group array below. */
	if (nh_cnt > ES_VTEP_MAX_CNT)
		nh_cnt = ES_VTEP_MAX_CNT;

	memset(req, 0, sizeof(*req));

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct nhmsg));
	req->n.nlmsg_flags = NLM_F_REQUEST;

	if (op == DPLANE_OP_NH_FDB_INSTALL) {
		cmd = RTM_NEWNEXTHOP;
		req->n.nlmsg_flags |= (NLM_F_CREATE | NLM_F_REPLACE);
		req->nhm.nh_protocol = RTPROT_ZEBRA;
		if (nh_cnt) {
			/* nexthop-group install: family is unspec */
			req->nhm.nh_family = AF_UNSPEC;
		} else {
			/* single-nexthop install: family from the VTEP IP */
			vtep_ip = dplane_ctx_get_fdb_nh_vtep_ip(ctx);
			req->nhm.nh_family = ipaddr_family(vtep_ip);
		}
	} else {
		cmd = RTM_DELNEXTHOP;
		req->nhm.nh_family = AF_UNSPEC;
	}
	req->n.nlmsg_type = cmd;

	if (!nl_attr_put32(&req->n, buflen, NHA_ID, nh_id))
		return 0;

	if (cmd == RTM_NEWNEXTHOP) {
		if (!nl_attr_put(&req->n, buflen, NHA_FDB, NULL, 0))
			return 0;
		if (nh_cnt) {
			struct nexthop_grp grp[ES_VTEP_MAX_CNT];
			uint16_t i;

			/* memset zeroes the reserved fields not set below */
			memset(grp, 0, sizeof(grp));
			for (i = 0; i < nh_cnt; ++i) {
				grp[i].id = nh_ids[i].id;
				grp[i].weight = nh_ids[i].weight;
			}
			if (!nl_attr_put(&req->n, buflen, NHA_GROUP, grp,
					 nh_cnt * sizeof(struct nexthop_grp)))
				return 0;
		} else if (req->nhm.nh_family == AF_INET) {
			if (!nl_attr_put(&req->n, buflen, NHA_GATEWAY, &vtep_ip->ipaddr_v4,
					 IPV4_MAX_BYTELEN))
				return 0;
		} else {
			if (!nl_attr_put(&req->n, buflen, NHA_GATEWAY, &vtep_ip->ipaddr_v6,
					 IPV6_MAX_BYTELEN))
				return 0;
		}
	}

	if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_EVPN_MH_NH) {
		if (nh_cnt) {
			char vtep_str[ES_VTEP_LIST_STR_SZ];
			char nh_buf[16];
			uint16_t i;

			vtep_str[0] = '\0';
			for (i = 0; i < nh_cnt; ++i) {
				snprintf(nh_buf, sizeof(nh_buf), "%u ", nh_ids[i].id);
				strlcat(vtep_str, nh_buf, sizeof(vtep_str));
			}
			zlog_debug("Tx %s fdb-nhg 0x%x %s", nl_msg_type_to_str(cmd), nh_id,
				   vtep_str);
		} else if (vtep_ip) {
			zlog_debug("Tx %s fdb-nh 0x%x %pIA", nl_msg_type_to_str(cmd), nh_id,
				   vtep_ip);
		} else {
			zlog_debug("Tx %s fdb-nh 0x%x", nl_msg_type_to_str(cmd), nh_id);
		}
	}

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

enum netlink_msg_status netlink_put_nh_fdb_update_msg(struct nl_batch *bth,
						      struct zebra_dplane_ctx *ctx)
{
	return netlink_batch_add_msg(bth, ctx, netlink_fdb_nh_msg_encode, false);
}

/* -------------------------------------------------------------------------- */
/* SRv6 SR-L2 (sr6) interface management moved to if_netlink.c (link ops).    */
/* fill_srh() (defined above) is shared with them, so it is no longer static.  */
/* -------------------------------------------------------------------------- */


/*
 * Build a bridge FDB message that uses an sr6 interface as the outgoing port.
 * Unlike the NDA_DST-based approach for VXLAN/SRv6, the SID is implicit in
 * the sr6 interface itself - no destination address attribute is needed.
 *
 * Kernel equivalent of:
 *   bridge fdb add <mac> dev sr6-N [permanent]
 */
static ssize_t netlink_sr6_macfdb_encode(const struct zebra_dplane_ctx *ctx, int cmd, void *data,
					 size_t datalen)
{
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char buf[256];
	} *req = data;
	const struct ethaddr *mac = dplane_ctx_mac_get_addr(ctx);
	ifindex_t sr6_ifindex = dplane_ctx_mac_get_sr6_ifindex(ctx);
	/*
	 * Flag shape MUST match what zebra's L2VNI MAC watcher considers
	 * a remote BGP-installed entry:
	 *
	 *   NTF_MASTER       - bridge-master FDB (NTF_SELF is rejected by the
	 *                      sr6 driver, which has no ndo_fdb_add).
	 *   NTF_EXT_LEARNED  - programmed by an external control plane (BGP).
	 *   NTF_STICKY       - pin the entry; never let the bridge re-learn or
	 *                      age it.  THIS is what makes `bridge fdb show`
	 *                      print the entry with the `static` keyword and,
	 *                      crucially, what causes zebra_evpn_mac.c to
	 *                      classify the FDB notification as a REMOTE MAC
	 *                      instead of a locally-learned one.  Without it,
	 *                      both VTEPs flip the peer's MAC to "local",
	 *                      both sides re-announce it via Type-2, EVPN
	 *                      duplicate-detection or the import re-eval
	 *                      tears down the IPv6 underlay route, and the
	 *                      seg6 dataplane never converges.
	 *   NUD_NOARP        - paired with NTF_STICKY: kernel must not initiate
	 *                      neighbor resolution for the entry.
	 */
	uint8_t flags = NTF_MASTER | NTF_EXT_LEARNED | NTF_STICKY;
	uint16_t state = NUD_REACHABLE | NUD_NOARP;
	uint8_t protocol = RTPROT_ZEBRA;
	vlanid_t vid;
	int proto = RTPROT_ZEBRA;

	if (dplane_ctx_get_type(ctx) != 0)
		proto = zebra2proto(dplane_ctx_get_type(ctx));
	protocol = proto;

	if (dplane_ctx_mac_is_sticky(ctx)) {
		state |= NUD_NOARP;
		flags = (flags & ~NTF_EXT_LEARNED) | NTF_STICKY;
	}

	if (datalen < sizeof(*req))
		return 0;

	memset(req, 0, sizeof(*req));
	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req->n.nlmsg_flags = NLM_F_REQUEST;
	if (cmd == RTM_NEWNEIGH)
		req->n.nlmsg_flags |= NLM_F_CREATE | NLM_F_REPLACE;
	req->n.nlmsg_type = cmd;

	req->ndm.ndm_family = AF_BRIDGE;
	req->ndm.ndm_ifindex = sr6_ifindex;
	req->ndm.ndm_flags = flags;
	req->ndm.ndm_state = state;

	if (!nl_attr_put(&req->n, datalen, NDA_PROTOCOL, &protocol, sizeof(protocol)))
		return 0;
	if (!nl_attr_put(&req->n, datalen, NDA_LLADDR, mac->octet, ETH_ALEN))
		return 0;

	vid = dplane_ctx_mac_get_vlan(ctx);
	if (vid > 0)
		if (!nl_attr_put16(&req->n, datalen, NDA_VLAN, vid))
			return 0;

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

#endif /* HAVE_NETLINK */
