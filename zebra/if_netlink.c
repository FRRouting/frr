// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Interface looking up by netlink.
 * Copyright (C) 1998 Kunihiro Ishiguro
 */

#include <zebra.h>

#ifdef GNU_LINUX

/* The following definition is to workaround an issue in the Linux kernel
 * header files with redefinition of 'struct in6_addr' in both
 * netinet/in.h and linux/in6.h.
 * Reference - https://sourceware.org/ml/libc-alpha/2013-01/msg00599.html
 */
#define _LINUX_IN6_H
#define _LINUX_IF_H
#define _LINUX_IP_H

#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/if_ether.h>
#include <linux/if_bridge.h>
#include <linux/if_link.h>
#include <linux/seg6.h>
#include <linux/if_tunnel.h>
#include <net/if_arp.h>
#include <linux/sockios.h>
#include <linux/ethtool.h>

#include "linklist.h"
#include "if.h"
#include "log.h"
#include "prefix.h"
#include "connected.h"
#include "table.h"
#include "memory.h"
#include "rib.h"
#include "frrevent.h"
#include "privs.h"
#include "nexthop.h"
#include "vrf.h"
#include "vrf_int.h"
#include "mpls.h"
#include "lib_errors.h"

#include "vty.h"
#include "zebra/zserv.h"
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
#include "zebra/if_netlink.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_l2.h"
#include "zebra/netconf_netlink.h"
#include "zebra/zebra_trace.h"
#include "zebra/zebra_sr6.h"
#include "lib/netlink_parser.h"

extern struct zebra_privs_t zserv_privs;

/*
 * Virtual interface name (string attribute of RTM_NEWLINK), sent by data
 * planes that map interfaces to an OS virtual interface (see
 * `struct interface.vif_index`). It isn't a mainline Linux attribute, so
 * its value stays clear of the mainline IFLA_* range (which keeps growing):
 * the largest attribute type.
 */
#define IFLA_VIF 0x3FFF

/* Utility function to parse hardware link-layer address and update ifp */
static void netlink_interface_update_hw_addr(struct rtattr **tb,
					     struct zebra_dplane_ctx *ctx)
{
	if (tb[IFLA_ADDRESS]) {
		int hw_addr_len;

		hw_addr_len = RTA_PAYLOAD(tb[IFLA_ADDRESS]);

		if (hw_addr_len > INTERFACE_HWADDR_MAX)
			zlog_warn("Hardware address is too large: %d",
				  hw_addr_len);
		else
			dplane_ctx_set_ifp_hw_addr(ctx, hw_addr_len,
						   RTA_DATA(tb[IFLA_ADDRESS]));
	}
}

static enum zebra_link_type netlink_to_zebra_link_type(unsigned int hwt)
{
	switch (hwt) {
	case ARPHRD_ETHER:
		return ZEBRA_LLT_ETHER;
	case ARPHRD_EETHER:
		return ZEBRA_LLT_EETHER;
	case ARPHRD_AX25:
		return ZEBRA_LLT_AX25;
	case ARPHRD_PRONET:
		return ZEBRA_LLT_PRONET;
	case ARPHRD_IEEE802:
		return ZEBRA_LLT_IEEE802;
	case ARPHRD_ARCNET:
		return ZEBRA_LLT_ARCNET;
	case ARPHRD_APPLETLK:
		return ZEBRA_LLT_APPLETLK;
	case ARPHRD_DLCI:
		return ZEBRA_LLT_DLCI;
	case ARPHRD_ATM:
		return ZEBRA_LLT_ATM;
	case ARPHRD_METRICOM:
		return ZEBRA_LLT_METRICOM;
	case ARPHRD_IEEE1394:
		return ZEBRA_LLT_IEEE1394;
	case ARPHRD_EUI64:
		return ZEBRA_LLT_EUI64;
	case ARPHRD_INFINIBAND:
		return ZEBRA_LLT_INFINIBAND;
	case ARPHRD_SLIP:
		return ZEBRA_LLT_SLIP;
	case ARPHRD_CSLIP:
		return ZEBRA_LLT_CSLIP;
	case ARPHRD_SLIP6:
		return ZEBRA_LLT_SLIP6;
	case ARPHRD_CSLIP6:
		return ZEBRA_LLT_CSLIP6;
	case ARPHRD_RSRVD:
		return ZEBRA_LLT_RSRVD;
	case ARPHRD_ADAPT:
		return ZEBRA_LLT_ADAPT;
	case ARPHRD_ROSE:
		return ZEBRA_LLT_ROSE;
	case ARPHRD_X25:
		return ZEBRA_LLT_X25;
	case ARPHRD_PPP:
		return ZEBRA_LLT_PPP;
	case ARPHRD_CISCO:
		return ZEBRA_LLT_CHDLC;
	case ARPHRD_LAPB:
		return ZEBRA_LLT_LAPB;
	case ARPHRD_RAWHDLC:
		return ZEBRA_LLT_RAWHDLC;
	case ARPHRD_TUNNEL:
		return ZEBRA_LLT_IPIP;
	case ARPHRD_TUNNEL6:
		return ZEBRA_LLT_IPIP6;
	case ARPHRD_FRAD:
		return ZEBRA_LLT_FRAD;
	case ARPHRD_SKIP:
		return ZEBRA_LLT_SKIP;
	case ARPHRD_LOOPBACK:
		return ZEBRA_LLT_LOOPBACK;
	case ARPHRD_LOCALTLK:
		return ZEBRA_LLT_LOCALTLK;
	case ARPHRD_FDDI:
		return ZEBRA_LLT_FDDI;
	case ARPHRD_SIT:
		return ZEBRA_LLT_SIT;
	case ARPHRD_IPDDP:
		return ZEBRA_LLT_IPDDP;
	case ARPHRD_IPGRE:
		return ZEBRA_LLT_IPGRE;
	case ARPHRD_PIMREG:
		return ZEBRA_LLT_PIMREG;
	case ARPHRD_HIPPI:
		return ZEBRA_LLT_HIPPI;
	case ARPHRD_ECONET:
		return ZEBRA_LLT_ECONET;
	case ARPHRD_IRDA:
		return ZEBRA_LLT_IRDA;
	case ARPHRD_FCPP:
		return ZEBRA_LLT_FCPP;
	case ARPHRD_FCAL:
		return ZEBRA_LLT_FCAL;
	case ARPHRD_FCPL:
		return ZEBRA_LLT_FCPL;
	case ARPHRD_FCFABRIC:
		return ZEBRA_LLT_FCFABRIC;
	case ARPHRD_IEEE802_TR:
		return ZEBRA_LLT_IEEE802_TR;
	case ARPHRD_IEEE80211:
		return ZEBRA_LLT_IEEE80211;
#ifdef ARPHRD_IEEE802154
	case ARPHRD_IEEE802154:
		return ZEBRA_LLT_IEEE802154;
#endif
#ifdef ARPHRD_IP6GRE
	case ARPHRD_IP6GRE:
		return ZEBRA_LLT_IP6GRE;
#endif
#ifdef ARPHRD_IEEE802154_PHY
	case ARPHRD_IEEE802154_PHY:
		return ZEBRA_LLT_IEEE802154_PHY;
#endif

	default:
		return ZEBRA_LLT_UNKNOWN;
	}
}

static void netlink_determine_zebra_iftype(const char *kind,
					   enum zebra_iftype *zif_type)
{
	*zif_type = ZEBRA_IF_OTHER;

	if (!kind)
		return;

	if (strcmp(kind, "vrf") == 0)
		*zif_type = ZEBRA_IF_VRF;
	else if (strcmp(kind, "bridge") == 0)
		*zif_type = ZEBRA_IF_BRIDGE;
	else if (strcmp(kind, "vlan") == 0)
		*zif_type = ZEBRA_IF_VLAN;
	else if (strcmp(kind, "vxlan") == 0)
		*zif_type = ZEBRA_IF_VXLAN;
	else if (strcmp(kind, "macvlan") == 0)
		*zif_type = ZEBRA_IF_MACVLAN;
	else if (strcmp(kind, "veth") == 0)
		*zif_type = ZEBRA_IF_VETH;
	else if (strcmp(kind, "bond") == 0)
		*zif_type = ZEBRA_IF_BOND;
	else if (strcmp(kind, "team") == 0)
		*zif_type = ZEBRA_IF_BOND;
	else if (strcmp(kind, "gretap") == 0)
		*zif_type = ZEBRA_IF_GRETAP;
	else if (strcmp(kind, "ip6gretap") == 0)
		*zif_type = ZEBRA_IF_IP6GRETAP;
	else if (strcmp(kind, "gre") == 0)
		*zif_type = ZEBRA_IF_GRE;
	else if (strcmp(kind, "ip6gre") == 0)
		*zif_type = ZEBRA_IF_IP6GRE;
	else if (strcmp(kind, "dummy") == 0)
		*zif_type = ZEBRA_IF_DUMMY;
}

static void netlink_vrf_change(struct nlmsghdr *h, struct rtattr *tb,
			       uint32_t ns_id, const char *name,
			       struct zebra_dplane_ctx *ctx)
{
	struct rtattr *linkinfo[IFLA_INFO_MAX + 1];
	struct rtattr *attr[IFLA_VRF_MAX + 1];

	netlink_parse_rtattr_nested(linkinfo, IFLA_INFO_MAX, tb);

	if (!linkinfo[IFLA_INFO_DATA]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"%s: IFLA_INFO_DATA missing from VRF message: %s",
				__func__, name);

		frrtrace(2, frr_zebra, netlink_vrf_change, name, 1);

		return;
	}

	netlink_parse_rtattr_nested(attr, IFLA_VRF_MAX,
				    linkinfo[IFLA_INFO_DATA]);
	if (!attr[IFLA_VRF_TABLE]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"%s: IFLA_VRF_TABLE missing from VRF message: %s",
				__func__, name);

		frrtrace(2, frr_zebra, netlink_vrf_change, name, 2);

		return;
	}

	dplane_ctx_set_ifp_table_id(
		ctx, *(uint32_t *)RTA_DATA(attr[IFLA_VRF_TABLE]));
}

void kernel_read_intf_speed(struct zebra_dplane_ctx *ctx)
{
	const char *ifname = dplane_ctx_get_ifname(ctx);
	struct zebra_ns *zns = zebra_ns_lookup(dplane_ctx_get_ns_id(ctx));
	uint32_t speed;
	int error = 0;
	int err_errno = 0;

	speed = netlink_get_interface_speed(zns, ifname, &error, &err_errno);
	if (err_errno)
		dplane_ctx_set_errno(ctx, err_errno);

	switch (error) {
	case 0:
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
		dplane_ctx_set_ifp_speed(ctx, speed);
		dplane_ctx_set_ifp_speed_set(ctx, true);
		break;
	case INTERFACE_SPEED_ERROR_UNKNOWN:
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_SUCCESS);
		dplane_ctx_set_ifp_speed_set(ctx, false);
		break;
	case INTERFACE_SPEED_ERROR_READ:
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
		dplane_ctx_set_ifp_speed_set(ctx, false);
		break;
	default:
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
		dplane_ctx_set_ifp_speed_set(ctx, false);
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("netlink_get_interface_speed returned an unknown error %d",
				   error);
		break;
	}
}

static ssize_t
netlink_gre_set_msg_encoder(struct zebra_dplane_ctx *ctx, void *buf,
			    size_t buflen)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifi;
		char buf[];
	} *req = buf;
	uint32_t link_idx;
	unsigned int mtu;
	struct rtattr *rta_info, *rta_data;
	const struct zebra_l2info_gre *gre_info;

	if (buflen < sizeof(*req))
		return 0;
	memset(req, 0, sizeof(*req));

	req->n.nlmsg_type =  RTM_NEWLINK;
	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req->n.nlmsg_flags = NLM_F_REQUEST;

	req->ifi.ifi_index = dplane_ctx_get_ifindex(ctx);

	gre_info = dplane_ctx_gre_get_info(ctx);
	if (!gre_info)
		return 0;

	req->ifi.ifi_change = 0xFFFFFFFF;
	link_idx = dplane_ctx_gre_get_link_ifindex(ctx);
	mtu = dplane_ctx_gre_get_mtu(ctx);

	if (mtu && !nl_attr_put32(&req->n, buflen, IFLA_MTU, mtu))
		return 0;

	rta_info = nl_attr_nest(&req->n, buflen, IFLA_LINKINFO);
	if (!rta_info)
		return 0;

	if (!nl_attr_put(&req->n, buflen, IFLA_INFO_KIND, "gre", 3))
		return 0;

	rta_data = nl_attr_nest(&req->n, buflen, IFLA_INFO_DATA);
	if (!rta_data)
		return 0;

	if (!nl_attr_put32(&req->n, buflen, IFLA_GRE_LINK, link_idx))
		return 0;

	if (IS_IPADDR_V4(&gre_info->vtep_ip) &&
	    !nl_attr_put32(&req->n, buflen, IFLA_GRE_LOCAL, gre_info->vtep_ip.ipaddr_v4.s_addr))
		return 0;

	if (IS_IPADDR_V6(&gre_info->vtep_ip) &&
	    !nl_attr_put(&req->n, buflen, IFLA_GRE_LOCAL, &gre_info->vtep_ip.ipaddr_v6,
			 sizeof(struct in6_addr)))
		return 0;

	if (IS_IPADDR_V4(&gre_info->vtep_ip_remote) &&
	    !nl_attr_put32(&req->n, buflen, IFLA_GRE_REMOTE,
			   gre_info->vtep_ip_remote.ipaddr_v4.s_addr))
		return 0;

	if (IS_IPADDR_V6(&gre_info->vtep_ip_remote) &&
	    !nl_attr_put(&req->n, buflen, IFLA_GRE_REMOTE, &gre_info->vtep_ip_remote.ipaddr_v6,
			 sizeof(struct in6_addr)))
		return 0;

	if (gre_info->ikey &&
	    !nl_attr_put32(&req->n, buflen, IFLA_GRE_IKEY,
			   gre_info->ikey))
		return 0;
	if (gre_info->okey &&
	    !nl_attr_put32(&req->n, buflen, IFLA_GRE_OKEY,
			   gre_info->okey))
		return 0;

	if (gre_info->encap_flags &&
	    !nl_attr_put16(&req->n, buflen, IFLA_GRE_ENCAP_FLAGS, gre_info->encap_flags))
		return 0;

	nl_attr_nest_end(&req->n, rta_data);
	nl_attr_nest_end(&req->n, rta_info);

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

static int netlink_extract_bridge_info(struct rtattr *link_data,
				       struct zebra_l2info_bridge *bridge_info)
{
	struct rtattr *attr[IFLA_BR_MAX + 1];

	memset(bridge_info, 0, sizeof(*bridge_info));
	netlink_parse_rtattr_nested(attr, IFLA_BR_MAX, link_data);
	if (attr[IFLA_BR_VLAN_FILTERING])
		bridge_info->bridge.vlan_aware =
			*(uint8_t *)RTA_DATA(attr[IFLA_BR_VLAN_FILTERING]);
	return 0;
}

static int netlink_extract_vlan_info(struct rtattr *link_data,
				     struct zebra_l2info_vlan *vlan_info)
{
	struct rtattr *attr[IFLA_VLAN_MAX + 1];
	vlanid_t vid_in_msg;

	memset(vlan_info, 0, sizeof(*vlan_info));
	netlink_parse_rtattr_nested(attr, IFLA_VLAN_MAX, link_data);
	if (!attr[IFLA_VLAN_ID]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_VLAN_ID missing from VLAN IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 1);

		return -1;
	}

	vid_in_msg = *(vlanid_t *)RTA_DATA(attr[IFLA_VLAN_ID]);
	vlan_info->vid = vid_in_msg;
	return 0;
}

static int netlink_extract_gre_info(struct rtattr *link_data, struct zebra_l2info_gre *gre_info,
				    bool ipv6)
{
	struct rtattr *attr[IFLA_GRE_MAX + 1];

	memset(gre_info, 0, sizeof(*gre_info));
	memset(attr, 0, sizeof(attr));
	netlink_parse_rtattr_nested(attr, IFLA_GRE_MAX, link_data);

	if (!attr[IFLA_GRE_LOCAL]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"IFLA_GRE_LOCAL missing from GRE IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 2);
	} else if (ipv6) {
		ipaddr_set_v6(&gre_info->vtep_ip,
			      (struct in6_addr *)RTA_DATA(attr[IFLA_GRE_LOCAL]));
	} else {
		ipaddr_set_v4(&gre_info->vtep_ip,
			      *(struct in_addr *)RTA_DATA(attr[IFLA_GRE_LOCAL]));
	}
	if (!attr[IFLA_GRE_REMOTE]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"IFLA_GRE_REMOTE missing from GRE IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 3);
	} else if (ipv6) {
		ipaddr_set_v6(&gre_info->vtep_ip_remote,
			      (struct in6_addr *)RTA_DATA(attr[IFLA_GRE_REMOTE]));
	} else {
		ipaddr_set_v4(&gre_info->vtep_ip_remote,
			      *(struct in_addr *)RTA_DATA(attr[IFLA_GRE_REMOTE]));
	}

	if (!attr[IFLA_GRE_LINK]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_GRE_LINK missing from GRE IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 4);
	} else {
		gre_info->ifindex_link =
			*(ifindex_t *)RTA_DATA(attr[IFLA_GRE_LINK]);
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_GRE_LINK obtained is %u",
				   gre_info->ifindex_link);
	}
	if (attr[IFLA_GRE_IKEY])
		gre_info->ikey = *(uint32_t *)RTA_DATA(attr[IFLA_GRE_IKEY]);
	if (attr[IFLA_GRE_OKEY])
		gre_info->okey = *(uint32_t *)RTA_DATA(attr[IFLA_GRE_OKEY]);
	if (attr[IFLA_GRE_ENCAP_FLAGS])
		gre_info->encap_flags = *(uint16_t *)RTA_DATA(attr[IFLA_GRE_ENCAP_FLAGS]);
	return 0;
}

static int netlink_extract_vxlan_info(struct rtattr *link_data,
				      struct zebra_l2info_vxlan *vxl_info)
{
	uint8_t svd = 0;
	struct rtattr *attr[IFLA_VXLAN_MAX + 1];
	vni_t vni_in_msg;
	ifindex_t ifindex_link;

	memset(vxl_info, 0, sizeof(*vxl_info));
	netlink_parse_rtattr_nested(attr, IFLA_VXLAN_MAX, link_data);
	if (attr[IFLA_VXLAN_COLLECT_METADATA]) {
		svd = *(uint8_t *)RTA_DATA(attr[IFLA_VXLAN_COLLECT_METADATA]);
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"IFLA_VXLAN_COLLECT_METADATA=%u in VXLAN IF message",
				svd);
	}

	if (!svd) {
		/*
		 * In case of svd we will not get vni info directly from the
		 * device
		 */
		if (!attr[IFLA_VXLAN_ID]) {
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug(
					"IFLA_VXLAN_ID missing from VXLAN IF message");

			frrtrace(1, frr_zebra, if_netlink_parse_error, 5);

			return -1;
		}

		vxl_info->vni_info.iftype = ZEBRA_VXLAN_IF_VNI;
		vni_in_msg = *(vni_t *)RTA_DATA(attr[IFLA_VXLAN_ID]);
		vxl_info->vni_info.vni.vni = vni_in_msg;
	} else {
		vxl_info->vni_info.iftype = ZEBRA_VXLAN_IF_SVD;
	}


	if (attr[IFLA_VXLAN_LOCAL]) {
		ipaddr_set_v4(&vxl_info->vtep_ip,
			      *(struct in_addr *)RTA_DATA(attr[IFLA_VXLAN_LOCAL]));
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_VXLAN_LOCAL VXLAN IF message, local address V4: %pIA",
				   &vxl_info->vtep_ip);
	} else if (attr[IFLA_VXLAN_LOCAL6]) {
		ipaddr_set_v6(&vxl_info->vtep_ip,
			      (struct in6_addr *)RTA_DATA(attr[IFLA_VXLAN_LOCAL6]));
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_VXLAN_LOCAL VXLAN IF message, local address V6: %pIA",
				   &vxl_info->vtep_ip);
	} else {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug(
				"IFLA_VXLAN_LOCAL missing from VXLAN IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 6);
	}

	if (attr[IFLA_VXLAN_GROUP]) {
		if (!svd)
			vxl_info->vni_info.vni.mcast_grp =
				*(struct in_addr *)RTA_DATA(
					attr[IFLA_VXLAN_GROUP]);
	}

	if (!attr[IFLA_VXLAN_LINK]) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("IFLA_VXLAN_LINK missing from VXLAN IF message");

		frrtrace(1, frr_zebra, if_netlink_parse_error, 7);
	} else {
		ifindex_link =
			*(ifindex_t *)RTA_DATA(attr[IFLA_VXLAN_LINK]);
		vxl_info->ifindex_link = ifindex_link;
	}
	return 0;
}

/*
 * Extract and save L2 params (of interest) for an interface. When a
 * bridge interface is added or updated, take further actions to map
 * its members. Likewise, for VxLAN interface.
 */
static void netlink_interface_update_l2info(struct zebra_dplane_ctx *ctx,
					    enum zebra_iftype zif_type,
					    struct rtattr *link_data, int add,
					    ns_id_t link_nsid)
{
	struct zebra_l2info_bridge bridge_info;
	struct zebra_l2info_vlan vlan_info;
	struct zebra_l2info_vxlan vxlan_info;
	struct zebra_l2info_gre gre_info;

	if (!link_data)
		return;

	switch (zif_type) {
	case ZEBRA_IF_BRIDGE:
		netlink_extract_bridge_info(link_data, &bridge_info);
		dplane_ctx_set_ifp_bridge_info(ctx, &bridge_info);
		break;
	case ZEBRA_IF_VLAN:
		netlink_extract_vlan_info(link_data, &vlan_info);
		dplane_ctx_set_ifp_vlan_info(ctx, &vlan_info);
		break;
	case ZEBRA_IF_VXLAN:
		netlink_extract_vxlan_info(link_data, &vxlan_info);
		vxlan_info.link_nsid = link_nsid;
		dplane_ctx_set_ifp_vxlan_info(ctx, &vxlan_info);
		break;
	case ZEBRA_IF_GRE:
	case ZEBRA_IF_GRETAP:
		netlink_extract_gre_info(link_data, &gre_info, false);
		gre_info.link_nsid = link_nsid;
		dplane_ctx_set_ifp_gre_info(ctx, &gre_info);
		break;
	case ZEBRA_IF_IP6GRE:
	case ZEBRA_IF_IP6GRETAP:
		netlink_extract_gre_info(link_data, &gre_info, true);
		gre_info.link_nsid = link_nsid;
		dplane_ctx_set_ifp_gre_info(ctx, &gre_info);
		break;
	case ZEBRA_IF_OTHER:
	case ZEBRA_IF_VRF:
	case ZEBRA_IF_MACVLAN:
	case ZEBRA_IF_VETH:
	case ZEBRA_IF_BOND:
	case ZEBRA_IF_DUMMY:
		break;
	}
}

static int
netlink_bridge_vxlan_vlan_vni_map_update(struct zebra_dplane_ctx *ctx,
					 struct rtattr *af_spec)
{
	int rem;
	uint16_t flags;
	struct rtattr *i;
	struct zebra_vxlan_vni_array *vniarray = NULL;
	struct zebra_vxlan_vni vni_end;
	struct zebra_vxlan_vni vni_start;
	struct rtattr *aftb[IFLA_BRIDGE_VLAN_TUNNEL_MAX + 1];
	int32_t count = 0;

	memset(&vni_start, 0, sizeof(vni_start));
	memset(&vni_end, 0, sizeof(vni_end));

	for (i = RTA_DATA(af_spec), rem = RTA_PAYLOAD(af_spec); RTA_OK(i, rem);
	     i = RTA_NEXT(i, rem)) {

		if (i->rta_type != IFLA_BRIDGE_VLAN_TUNNEL_INFO)
			continue;

		memset(aftb, 0, sizeof(aftb));
		netlink_parse_rtattr_nested(aftb, IFLA_BRIDGE_VLAN_TUNNEL_MAX,
					    i);
		if (!aftb[IFLA_BRIDGE_VLAN_TUNNEL_ID] ||
		    !aftb[IFLA_BRIDGE_VLAN_TUNNEL_VID])
			/* vlan-vni info missing */
			return 0;

		count++;
		flags = 0;
		vniarray = XREALLOC(
			MTYPE_TMP, vniarray,
			sizeof(struct zebra_vxlan_vni_array) +
				count * sizeof(struct zebra_vxlan_vni));

		memset(&vniarray->vnis[count - 1], 0,
		       sizeof(struct zebra_vxlan_vni));

		vniarray->vnis[count - 1].vni =
			*(vni_t *)RTA_DATA(aftb[IFLA_BRIDGE_VLAN_TUNNEL_ID]);
		vniarray->vnis[count - 1].access_vlan = *(vlanid_t *)RTA_DATA(
			aftb[IFLA_BRIDGE_VLAN_TUNNEL_VID]);

		if (aftb[IFLA_BRIDGE_VLAN_TUNNEL_FLAGS])
			flags = *(uint16_t *)RTA_DATA(
				aftb[IFLA_BRIDGE_VLAN_TUNNEL_FLAGS]);

		vniarray->vnis[count - 1].flags = flags;
	}

	if (count) {
		vniarray->count = count;
		dplane_ctx_set_ifp_vxlan_vni_array(ctx, vniarray);
	} else if (vniarray) {
		/* Free allocated memory if count is 0 */
		XFREE(MTYPE_TMP, vniarray);
	}
	return 0;
}

static int netlink_bridge_vxlan_update(struct zebra_dplane_ctx *ctx,
				       struct rtattr *af_spec)
{
	struct rtattr *aftb[IFLA_BRIDGE_MAX + 1];
	struct bridge_vlan_info *vinfo;
	struct zebra_dplane_bridge_vlan_info bvinfo;

	if (!af_spec) {
		dplane_ctx_set_ifp_no_afspec(ctx);
		return 0;
	}

	netlink_bridge_vxlan_vlan_vni_map_update(ctx, af_spec);

	/* There is a 1-to-1 mapping of VLAN to VxLAN - hence
	 * only 1 access VLAN is accepted.
	 */
	netlink_parse_rtattr_nested(aftb, IFLA_BRIDGE_MAX, af_spec);
	if (!aftb[IFLA_BRIDGE_VLAN_INFO]) {
		dplane_ctx_set_ifp_no_bridge_vlan_info(ctx);
		return 0;
	}

	vinfo = RTA_DATA(aftb[IFLA_BRIDGE_VLAN_INFO]);
	bvinfo.flags = vinfo->flags;
	bvinfo.vid = vinfo->vid;

	dplane_ctx_set_ifp_bridge_vlan_info(ctx, &bvinfo);
	return 0;
}

static void netlink_bridge_vlan_update(struct zebra_dplane_ctx *ctx,
				       struct rtattr *af_spec)
{
	struct rtattr *i;
	int rem;
	struct bridge_vlan_info *vinfo;
	struct zebra_dplane_bridge_vlan_info_array *bvarray = NULL;
	int32_t count = 0;

	if (af_spec) {
		for (i = RTA_DATA(af_spec), rem = RTA_PAYLOAD(af_spec);
		     RTA_OK(i, rem); i = RTA_NEXT(i, rem)) {
			if (i->rta_type != IFLA_BRIDGE_VLAN_INFO)
				continue;

			count++;
			bvarray = XREALLOC(
				MTYPE_TMP, bvarray,
				sizeof(struct
				       zebra_dplane_bridge_vlan_info_array) +
					count * sizeof(struct
						       zebra_dplane_bridge_vlan_info));

			vinfo = RTA_DATA(i);
			bvarray->array[count - 1].flags = vinfo->flags;
			bvarray->array[count - 1].vid = vinfo->vid;
		}
	}

	if (count) {
		bvarray->count = count;
		dplane_ctx_set_ifp_bridge_vlan_info_array(ctx, bvarray);
	} else if (bvarray) {
		/* Free allocated memory if count is 0 */
		XFREE(MTYPE_TMP, bvarray);
	}
}

static int netlink_bridge_interface(struct zebra_dplane_ctx *ctx,
				    struct rtattr *af_spec, int startup)
{

	netlink_bridge_vxlan_update(ctx, af_spec);

	/* build vlan bitmap associated with this interface if that
	 * device type is interested in the vlans
	 */
	netlink_bridge_vlan_update(ctx, af_spec);

	dplane_provider_enqueue_to_zebra(ctx);
	return 0;
}

/*
 * Process interface protodown dplane update.
 *
 * If the interface is an es bond member then it must follow EVPN's
 * protodown setting.
 */
static void netlink_proc_dplane_if_protodown(struct zebra_dplane_ctx *ctx,
					     struct rtattr **tb)
{
	bool protodown;
	uint32_t rc_bitfield = 0;
	struct rtattr *pd_reason_info[IFLA_MAX + 1];

	protodown = !!*(uint8_t *)RTA_DATA(tb[IFLA_PROTO_DOWN]);

	if (tb[IFLA_PROTO_DOWN_REASON]) {
		netlink_parse_rtattr_nested(pd_reason_info, IFLA_INFO_MAX,
					    tb[IFLA_PROTO_DOWN_REASON]);

		if (pd_reason_info[IFLA_PROTO_DOWN_REASON_VALUE])
			rc_bitfield = *(uint32_t *)RTA_DATA(
				pd_reason_info[IFLA_PROTO_DOWN_REASON_VALUE]);
	}

	dplane_ctx_set_ifp_rc_bitfield(ctx, rc_bitfield);
	dplane_ctx_set_ifp_protodown(ctx, protodown);
	dplane_ctx_set_ifp_protodown_set(ctx, true);
}

static uint8_t netlink_parse_lacp_bypass(struct rtattr **linkinfo)
{
	uint8_t bypass = 0;
	struct rtattr *mbrinfo[IFLA_BOND_SLAVE_MAX + 1];

	netlink_parse_rtattr_nested(mbrinfo, IFLA_BOND_SLAVE_MAX,
				    linkinfo[IFLA_INFO_SLAVE_DATA]);
	if (mbrinfo[IFLA_BOND_SLAVE_AD_RX_BYPASS])
		bypass = *(uint8_t *)RTA_DATA(
			mbrinfo[IFLA_BOND_SLAVE_AD_RX_BYPASS]);

	return bypass;
}

/* Request for specific interface or address information from the kernel */
static int netlink_request_intf_addr(struct nlsock *netlink_cmd, int family, int type,
				     uint32_t filter_mask, const uint32_t *seq)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifm;
		char buf[256];
	} req;

	frrtrace(4, frr_zebra, netlink_request_intf_addr, netlink_cmd, family,
		 type, filter_mask);

	/* Form the request, specifying filter (rtattr) if needed. */
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_type = type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.ifm.ifi_family = family;

	/* Include filter, if specified. */
	if (filter_mask && !nl_attr_put32(&req.n, sizeof(req), IFLA_EXT_MASK, filter_mask))
		return -1;

	if (seq)
		return netlink_request_seq(netlink_cmd, &req, *seq);

	return netlink_request(netlink_cmd, &req);
}

enum netlink_msg_status
netlink_put_gre_set_msg(struct nl_batch *bth, struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op;
	enum netlink_msg_status ret;

	op = dplane_ctx_get_op(ctx);
	assert(op == DPLANE_OP_GRE_SET);

	ret = netlink_batch_add_msg(bth, ctx, netlink_gre_set_msg_encoder, false);

	return ret;
}

/* Read initial interface state on the dplane pthread. */
void kernel_read_intf(struct zebra_dplane_ctx *ctx)
{
	const struct zebra_dplane_info *dp_info = dplane_ctx_get_ns(ctx);
	struct nlsock *nl;
	uint32_t seq = dp_info->seq;
	int ret = -1;
	int nl_err = 0;

	nl = kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));
	if (!nl) {
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_FAILURE);
		return;
	}

	/* Get interface information. */
	ret = netlink_request_intf_addr(nl, AF_PACKET, RTM_GETLINK, 0, &seq);
	if (ret < 0)
		goto done;
	ret = netlink_parse_info(netlink_link_change, nl, dp_info, 0, true, NULL, &nl_err);
	if (ret < 0)
		goto done;

	/* Get interface information - for bridge interfaces. */
	seq++;
	ret = netlink_request_intf_addr(nl, AF_BRIDGE, RTM_GETLINK, RTEXT_FILTER_BRVLAN, &seq);
	if (ret < 0)
		goto done;
	ret = netlink_parse_info(netlink_link_change, nl, dp_info, 0, true, NULL, &nl_err);

done:
	if (nl_err)
		dplane_ctx_set_errno(ctx, -nl_err);
	dplane_ctx_set_status(ctx, ret < 0 ? ZEBRA_DPLANE_REQUEST_FAILURE
					   : ZEBRA_DPLANE_REQUEST_SUCCESS);

	/* Keep the completion marker behind all interface results, even on dump error. */
	zebra_dplane_startup_stage(dp_info->ns_id, ZEBRA_DPLANE_INTERFACES_READ);
}

void interface_list_tunneldump(struct zebra_ns *zns)
{
	int ret;

	/*
	 * So netlink_tunneldump_read will initiate a request
	 * per tunnel to get data.  If we are on a kernel that
	 * does not support this then we will get X error messages
	 * (one per tunnel request )back which netlink_parse_info will
	 * stop after the first one.  So we need to read equivalent
	 * error messages per tunnel then we can continue.
	 * if we do not gather all the read failures then
	 * later requests will not work right.
	 */
	ret = netlink_tunneldump_read(zns);
	if (ret < 0)
		return;

	zebra_dplane_startup_stage(zns->ns_id, ZEBRA_DPLANE_TUNNELS_READ);
}


/**
 * interface_addr_lookup_netlink() - Look up interface addresses
 *
 * @zns:	Zebra netlink socket
 * Return:	Result status
 */
static int interface_addr_lookup_netlink(struct zebra_ns *zns)
{
	int ret;
	struct zebra_dplane_info dp_info;
	struct nlsock *netlink_cmd = &zns->netlink_cmd;

	/* Capture key info from ns struct */
	zebra_dplane_info_from_zns(&dp_info, zns, true /*is_cmd*/);

	/* Get IPv4 address of the interfaces. */
	ret = netlink_request_intf_addr(netlink_cmd, AF_INET, RTM_GETADDR, 0, NULL);
	if (ret < 0)
		return ret;
	ret = netlink_parse_info(netlink_interface_addr_dplane, netlink_cmd, &dp_info, 0, true,
				 NULL, NULL);
	if (ret < 0)
		return ret;

	/* Get IPv6 address of the interfaces. */
	ret = netlink_request_intf_addr(netlink_cmd, AF_INET6, RTM_GETADDR, 0, NULL);
	if (ret < 0)
		return ret;
	ret = netlink_parse_info(netlink_interface_addr_dplane, netlink_cmd, &dp_info, 0, true,
				 NULL, NULL);
	if (ret < 0)
		return ret;

	return 0;
}

int kernel_interface_set_master(struct interface *master,
				struct interface *slave)
{
	struct zebra_ns *zns = zebra_ns_lookup(NS_DEFAULT);

	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifa;
		char buf[NL_PKT_BUF_SIZE];
	} req;

	memset(&req, 0, sizeof(req));

	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.n.nlmsg_flags = NLM_F_REQUEST;
	req.n.nlmsg_type = RTM_SETLINK;
	req.n.nlmsg_pid = zns->netlink_cmd.snl.nl_pid;

	req.ifa.ifi_index = slave->ifindex;

	if (!nl_attr_put32(&req.n, sizeof(req), IFLA_MASTER, master->ifindex)) {
		zlog_err("%s: failed to encode IFLA_MASTER nl attribute", __func__);
		return -1;
	}
	if (!nl_attr_put32(&req.n, sizeof(req), IFLA_LINK, slave->ifindex)) {
		zlog_err("%s: failed to encode IFLA_LINK nl attribute", __func__);
		return -1;
	}

	return netlink_talk(netlink_talk_filter, &req.n, &zns->netlink_cmd, zns, false, NULL, NULL);
}

/* -------------------------------------------------------------------------- */
/* SRv6 SR-L2 (sr6) interface management via netlink.                        */
/*                                                                             */
/* An sr6 interface performs RFC 8986 H.Encaps.L2.Red: it wraps an outgoing  */
/* Ethernet frame in an outer IPv6 header whose DA is the SID bound to the    */
/* interface.  No Segment Routing Header is inserted when a single segment is  */
/* used (reduced encapsulation).                                               */
/*                                                                             */
/* IFLA_INFO_DATA attributes for type=sr6 interfaces.                        */
/* These must match the kernel driver's uapi header.                           */
/* -------------------------------------------------------------------------- */

/*
 * Upstream SRv6 L2 tunnel device ("sr6") UAPI (see include/uapi/linux/if_link.h
 * in the sr6 kernel patch).  Defined locally and guarded so this also compiles
 * once the kernel headers ship these definitions.
 *
 * The encapsulation mode is mandatory: the kernel's sr6_validate() rejects a
 * newlink that omits IFLA_SR6_ENCAP_MODE.  FULL keeps the SRH on the wire;
 * REDUCED with a single SID puts it in the outer IPv6 destination address and
 * inserts no SRH (H.Encaps.L2.Red).  The mode is a device-wide policy selected
 * by the `l2-encap-mode` CLI.
 */
#ifndef IFLA_SR6_MAX
enum sr6_encap_mode {
	SR6_ENCAP_MODE_FULL,
	SR6_ENCAP_MODE_REDUCED,
};
enum {
	IFLA_SR6_UNSPEC,
	IFLA_SR6_SRH,	     /* struct ipv6_sr_hdr + segment array (RFC 8754) */
	IFLA_SR6_FIB_TABLE,  /* u32, optional */
	IFLA_SR6_ENCAP_MODE, /* u8 enum sr6_encap_mode, REQUIRED */
	__IFLA_SR6_MAX,
};
#define IFLA_SR6_MAX (__IFLA_SR6_MAX - 1)
#endif

/*
 * Map a zebra sr6 encap-mode value onto the kernel enum sr6_encap_mode value
 * for IFLA_SR6_ENCAP_MODE.
 */
static uint8_t sr6_encap_mode_to_kernel(uint8_t zmode)
{
	return zmode == ZEBRA_SR6_ENCAP_MODE_REDUCED ? SR6_ENCAP_MODE_REDUCED : SR6_ENCAP_MODE_FULL;
}

/*
 * Map a kernel enum sr6_encap_mode value
 * (read from IFLA_SR6_ENCAP_MODE on an sr6 netdev) back onto the zebra sr6
 * encap-mode value.  Lets FRR mirror the operator's kernel-configured mode
 * instead of imposing a software default.
 */
static uint8_t sr6_encap_mode_from_kernel(uint8_t kmode)
{
	return kmode == SR6_ENCAP_MODE_REDUCED ? ZEBRA_SR6_ENCAP_MODE_REDUCED
					       : ZEBRA_SR6_ENCAP_MODE_FULL;
}

/* Interface address modification. */
static ssize_t netlink_address_msg_encoder(struct zebra_dplane_ctx *ctx,
					   void *buf, size_t buflen)
{
	int bytelen;
	const struct prefix *p;
	int cmd;
	const char *label;

	struct {
		struct nlmsghdr n;
		struct ifaddrmsg ifa;
		char buf[0];
	} *req = buf;

	if (buflen < sizeof(*req))
		return 0;

	p = dplane_ctx_get_intf_addr(ctx);
	memset(req, 0, sizeof(*req));

	bytelen = (p->family == AF_INET ? 4 : 16);

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
	req->n.nlmsg_flags = NLM_F_REQUEST;

	if (dplane_ctx_get_op(ctx) == DPLANE_OP_ADDR_INSTALL)
		cmd = RTM_NEWADDR;
	else
		cmd = RTM_DELADDR;

	req->n.nlmsg_type = cmd;
	req->ifa.ifa_family = p->family;

	req->ifa.ifa_index = dplane_ctx_get_ifindex(ctx);

	if (!nl_attr_put(&req->n, buflen, IFA_LOCAL, &p->u.prefix, bytelen))
		return 0;

	if (p->family == AF_INET) {
		if (dplane_ctx_intf_is_connected(ctx)) {
			p = dplane_ctx_get_intf_dest(ctx);
			if (!nl_attr_put(&req->n, buflen, IFA_ADDRESS,
					 &p->u.prefix, bytelen))
				return 0;
		} else if (cmd == RTM_NEWADDR) {
			struct in_addr broad = {
				.s_addr = ipv4_broadcast_addr(p->u.prefix4.s_addr,
							p->prefixlen)
			};
			if (!nl_attr_put(&req->n, buflen, IFA_BROADCAST, &broad,
					 bytelen))
				return 0;
		}
	}

	/* p is now either address or destination/bcast addr */
	req->ifa.ifa_prefixlen = p->prefixlen;

	if (dplane_ctx_intf_is_secondary(ctx))
		SET_FLAG(req->ifa.ifa_flags, IFA_F_SECONDARY);

	if (dplane_ctx_intf_has_label(ctx)) {
		label = dplane_ctx_get_intf_label(ctx);
		if (!nl_attr_put(&req->n, buflen, IFA_LABEL, label,
				 strlen(label) + 1))
			return 0;
	}

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

enum netlink_msg_status
netlink_put_address_update_msg(struct nl_batch *bth,
			       struct zebra_dplane_ctx *ctx)
{
	return netlink_batch_add_msg(bth, ctx, netlink_address_msg_encoder,
				     false);
}

static ssize_t netlink_intf_msg_encoder(struct zebra_dplane_ctx *ctx, void *buf,
					size_t buflen)
{
	enum dplane_op_e op;
	int cmd = 0;

	op = dplane_ctx_get_op(ctx);

	if (op == DPLANE_OP_INTF_UPDATE)
		cmd = RTM_SETLINK;
	else if (op == DPLANE_OP_INTF_INSTALL)
		cmd = RTM_NEWLINK;
	else if (op == DPLANE_OP_INTF_DELETE)
		cmd = RTM_DELLINK;
	else {
		flog_err(
			EC_ZEBRA_NHG_FIB_UPDATE,
			"Context received for kernel interface update with incorrect OP code (%u)",
			op);
		return -1;
	}

	return netlink_intf_msg_encode(cmd, ctx, buf, buflen);
}

enum netlink_msg_status
netlink_put_intf_update_msg(struct nl_batch *bth, struct zebra_dplane_ctx *ctx)
{
	return netlink_batch_add_msg(bth, ctx, netlink_intf_msg_encoder, false);
}

/*
 * Encoder for the SRv6 VPWS bridge-create / port set-master / link-delete
 * dataplane ops.  This is the netlink message building that previously lived in
 * module-private helpers in zebra_srv6_vpws.c (vpws_nl_bridge_create /
 * vpws_nl_set_master / vpws_nl_link_delete), re-homed here so it runs through
 * the dataplane provider's batch socket instead of a private netlink_talk().
 */
static ssize_t netlink_link_update_msg_encoder(struct zebra_dplane_ctx *ctx, void *buf,
					       size_t buflen)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifi;
		char buf[];
	} *req = buf;
	enum dplane_op_e op = dplane_ctx_get_op(ctx);

	if (buflen < sizeof(*req))
		return 0;
	memset(req, 0, sizeof(*req));

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req->n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req->ifi.ifi_family = AF_UNSPEC;

	/*
	 * if/else on op (rather than switch) intentionally: this encoder only
	 * ever handles the three link ops below, and a switch over the full
	 * dplane_op_e would trip -Wswitch-enum.  Mirrors netlink_intf_msg_encoder.
	 */
	if (op == DPLANE_OP_BRPORT_FLAGS) {
		struct rtattr *protinfo;
		bool is_bum = dplane_ctx_get_br_is_bum(ctx);

		/*
		 * sr6 bridge-port profile: never learn (decap'd frames carry a
		 * remote MAC); unicast sr6 floods off, BUM sr6 floods on; both
		 * isolated (EVPN split-horizon - no PE-to-PE re-flood loop).
		 * ARP/ND suppression is on for both: with an anycast gateway the
		 * same address is on every PE, and without it the bridge floods
		 * a request for that address through the sr6 port so each PE
		 * answers.  With it the bridge answers from its own neighbor
		 * entry (the gateway, or a host learned from a Type-2 route)
		 * and does not flood.  Requests for unknown targets still flood.
		 */
		req->n.nlmsg_type = RTM_SETLINK;
		req->ifi.ifi_family = AF_BRIDGE;
		req->ifi.ifi_index = dplane_ctx_get_ifindex(ctx);
		protinfo = nl_attr_nest(&req->n, buflen, IFLA_PROTINFO | NLA_F_NESTED);
		if (!protinfo)
			return 0;
		if (!nl_attr_put8(&req->n, buflen, IFLA_BRPORT_LEARNING, 0) ||
		    !nl_attr_put8(&req->n, buflen, IFLA_BRPORT_UNICAST_FLOOD, is_bum ? 1 : 0) ||
		    !nl_attr_put8(&req->n, buflen, IFLA_BRPORT_MCAST_FLOOD, is_bum ? 1 : 0) ||
		    !nl_attr_put8(&req->n, buflen, IFLA_BRPORT_BCAST_FLOOD, is_bum ? 1 : 0) ||
		    !nl_attr_put8(&req->n, buflen, IFLA_BRPORT_ISOLATED, 1) ||
		    !nl_attr_put8(&req->n, buflen, IFLA_BRPORT_NEIGH_SUPPRESS, 1))
			return 0;
		nl_attr_nest_end(&req->n, protinfo);
	} else if (op == DPLANE_OP_BRIDGE_VLAN_ADD) {
		struct rtattr *afspec;
		struct bridge_vlan_info vinfo = {};
		uint16_t bridge_flags = dplane_ctx_get_br_self(ctx) ? BRIDGE_FLAGS_SELF : 0;

		req->n.nlmsg_type = RTM_SETLINK;
		req->ifi.ifi_family = AF_BRIDGE;
		req->ifi.ifi_index = dplane_ctx_get_ifindex(ctx);
		afspec = nl_attr_nest(&req->n, buflen, IFLA_AF_SPEC);
		if (!afspec)
			return 0;
		/*
		 * A request targeting the bridge device itself (rather than one
		 * of its ports) has no "master" to apply a port-vlan-table
		 * change to; the kernel's br_afspec() falls into that
		 * master-oriented branch by default and rejects the request
		 * with EOPNOTSUPP unless IFLA_BRIDGE_FLAGS/BRIDGE_FLAGS_SELF is
		 * present, matching what the "bridge vlan add dev BR vid V
		 * self ..." CLI command sends.
		 */
		if (dplane_ctx_get_br_self(ctx) &&
		    !nl_attr_put(&req->n, buflen, IFLA_BRIDGE_FLAGS, &bridge_flags,
				 sizeof(bridge_flags)))
			return 0;
		vinfo.vid = dplane_ctx_get_br_vid(ctx);
		if (dplane_ctx_get_br_untagged(ctx))
			vinfo.flags |= BRIDGE_VLAN_INFO_UNTAGGED;
		if (dplane_ctx_get_br_pvid(ctx))
			vinfo.flags |= BRIDGE_VLAN_INFO_PVID;
		if (!nl_attr_put(&req->n, buflen, IFLA_BRIDGE_VLAN_INFO, &vinfo, sizeof(vinfo)))
			return 0;
		nl_attr_nest_end(&req->n, afspec);
	} else if (op == DPLANE_OP_BRIDGE_VLAN_DEL) {
		struct rtattr *afspec;
		struct bridge_vlan_info vinfo = {};
		uint16_t bridge_flags = dplane_ctx_get_br_self(ctx) ? BRIDGE_FLAGS_SELF : 0;

		/*
		 * Removes a stale vlan membership (e.g. the default VLAN 1 left
		 * behind after binding a port/self-entry to the EVI's actual VLAN).
		 * Same AF_BRIDGE/IFLA_AF_SPEC/IFLA_BRIDGE_VLAN_INFO shape as the add
		 * above, but RTM_DELLINK - matching what "bridge vlan del ..." sends.
		 */
		req->n.nlmsg_type = RTM_DELLINK;
		req->ifi.ifi_family = AF_BRIDGE;
		req->ifi.ifi_index = dplane_ctx_get_ifindex(ctx);
		afspec = nl_attr_nest(&req->n, buflen, IFLA_AF_SPEC);
		if (!afspec)
			return 0;
		if (dplane_ctx_get_br_self(ctx) &&
		    !nl_attr_put(&req->n, buflen, IFLA_BRIDGE_FLAGS, &bridge_flags,
				 sizeof(bridge_flags)))
			return 0;
		vinfo.vid = dplane_ctx_get_br_vid(ctx);
		if (!nl_attr_put(&req->n, buflen, IFLA_BRIDGE_VLAN_INFO, &vinfo, sizeof(vinfo)))
			return 0;
		nl_attr_nest_end(&req->n, afspec);
	} else if (op == DPLANE_OP_SR6_UPDATE_SID) {
		struct rtattr *linkinfo, *infodata;
		const struct in6_addr *sid = dplane_ctx_get_sr6_sid(ctx);
		uint32_t mtu = dplane_ctx_get_ifp_mtu(ctx);
		uint8_t kmode = sr6_encap_mode_to_kernel(dplane_ctx_get_sr6_mode(ctx));
		uint8_t srh_buf[sizeof(struct ipv6_sr_hdr) + sizeof(struct in6_addr)];

		/*
		 * Changelink: (re)program an operator-owned sr6 interface in place
		 * (same ifindex).  Always carries the full triplet {MTU, encap-mode,
		 * SID}; the interface is never created or deleted here.  IFLA_MTU is a
		 * top-level attribute and must precede IFLA_LINKINFO.
		 */
		req->n.nlmsg_type = RTM_NEWLINK;
		req->ifi.ifi_index = dplane_ctx_get_ifindex(ctx);
		if (!nl_attr_put32(&req->n, buflen, IFLA_MTU, mtu))
			return 0;
		memset(srh_buf, 0, sizeof(srh_buf));
		fill_srh((struct ipv6_sr_hdr *)srh_buf, sid, 1);
		linkinfo = nl_attr_nest(&req->n, buflen, IFLA_LINKINFO);
		if (!linkinfo)
			return 0;
		if (!nl_attr_put(&req->n, buflen, IFLA_INFO_KIND, "sr6", 4))
			return 0;
		infodata = nl_attr_nest(&req->n, buflen, IFLA_INFO_DATA);
		if (!infodata)
			return 0;
		if (!nl_attr_put(&req->n, buflen, IFLA_SR6_SRH, srh_buf, sizeof(srh_buf)))
			return 0;
		if (!nl_attr_put8(&req->n, buflen, IFLA_SR6_ENCAP_MODE, kmode))
			return 0;
		nl_attr_nest_end(&req->n, infodata);
		nl_attr_nest_end(&req->n, linkinfo);
	} else {
		flog_err(EC_ZEBRA_NHG_FIB_UPDATE,
			 "Context for link update with incorrect OP code (%u)", op);
		return -1;
	}

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

enum netlink_msg_status netlink_put_link_update_msg(struct nl_batch *bth,
						    struct zebra_dplane_ctx *ctx)
{
	return netlink_batch_add_msg(bth, ctx, netlink_link_update_msg_encoder, false);
}

/*
 * Parse and validate an incoming interface address change message,
 * generating a dplane context object.
 * This runs in the dplane pthread; the context is enqueued to the
 * main pthread for processing.
 */
int netlink_interface_addr_dplane(struct nlmsghdr *h, ns_id_t ns_id, int startup /*ignored*/,
				  void *arg)
{
	int len;
	struct ifaddrmsg *ifa;
	struct rtattr *tb[IFA_MAX + 1];
	void *addr;
	void *broad;
	char *label = NULL;
	uint32_t metric = METRIC_MAX;
	uint32_t kernel_flags = 0;
	struct zebra_dplane_ctx *ctx;
	struct prefix p;

	ifa = NLMSG_DATA(h);

	/* Validate message types */
	if (h->nlmsg_type != RTM_NEWADDR && h->nlmsg_type != RTM_DELADDR)
		return 0;

	if (ifa->ifa_family != AF_INET && ifa->ifa_family != AF_INET6) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s: Invalid address family: %u",
				   __func__, nl_msg_type_to_str(h->nlmsg_type),
				   ifa->ifa_family);

		frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type),
			 ifa->ifa_family, 1);

		return 0;
	}

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct ifaddrmsg));
	if (len < 0) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s: netlink msg bad size: %d %zu",
				   __func__, nl_msg_type_to_str(h->nlmsg_type),
				   h->nlmsg_len,
				   (size_t)NLMSG_LENGTH(
					   sizeof(struct ifaddrmsg)));

		frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type),
			 h->nlmsg_len, 2);

		return -1;
	}

	netlink_parse_rtattr(tb, IFA_MAX, IFA_RTA(ifa), len);

	/* Flags passed through */
	if (tb[IFA_FLAGS])
		kernel_flags = *(int *)RTA_DATA(tb[IFA_FLAGS]);
	else
		kernel_flags = ifa->ifa_flags;

	if (IS_ZEBRA_DEBUG_KERNEL) { /* remove this line to see initial ifcfg */
		char buf[PREFIX_STRLEN];

		zlog_debug("%s: %s nsid %u ifindex %u flags 0x%x:", __func__,
			   nl_msg_type_to_str(h->nlmsg_type), ns_id,
			   ifa->ifa_index, kernel_flags);
		if (tb[IFA_LOCAL])
			zlog_debug("  IFA_LOCAL     %s/%d",
				   inet_ntop(ifa->ifa_family,
					     RTA_DATA(tb[IFA_LOCAL]), buf,
					     sizeof(buf)),
				   ifa->ifa_prefixlen);
		if (tb[IFA_ADDRESS])
			zlog_debug("  IFA_ADDRESS   %s/%d",
				   inet_ntop(ifa->ifa_family,
					     RTA_DATA(tb[IFA_ADDRESS]), buf,
					     sizeof(buf)),
				   ifa->ifa_prefixlen);
		if (tb[IFA_BROADCAST])
			zlog_debug("  IFA_BROADCAST %s/%d",
				   inet_ntop(ifa->ifa_family,
					     RTA_DATA(tb[IFA_BROADCAST]), buf,
					     sizeof(buf)),
				   ifa->ifa_prefixlen);
		if (tb[IFA_LABEL])
			zlog_debug("  IFA_LABEL     %s",
				   (const char *)RTA_DATA(tb[IFA_LABEL]));

		if (tb[IFA_CACHEINFO]) {
			struct ifa_cacheinfo *ci = RTA_DATA(tb[IFA_CACHEINFO]);

			zlog_debug("  IFA_CACHEINFO pref %d, valid %d",
				   ci->ifa_prefered, ci->ifa_valid);
		}
	}

	/* Validate prefix length */

	if (ifa->ifa_family == AF_INET
	    && ifa->ifa_prefixlen > IPV4_MAX_BITLEN) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s: Invalid prefix length: %u",
				   __func__, nl_msg_type_to_str(h->nlmsg_type),
				   ifa->ifa_prefixlen);

		frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type),
			 ifa->ifa_prefixlen, 3);

		return -1;
	}

	if (ifa->ifa_family == AF_INET6) {
		if (ifa->ifa_prefixlen > IPV6_MAX_BITLEN) {
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug("%s: %s: Invalid prefix length: %u",
					   __func__,
					   nl_msg_type_to_str(h->nlmsg_type),
					   ifa->ifa_prefixlen);

			frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type),
				 ifa->ifa_prefixlen, 4);

			return -1;
		}
	}

	/* logic copied from iproute2/ip/ipaddress.c:print_addrinfo() */
	if (tb[IFA_LOCAL] == NULL)
		tb[IFA_LOCAL] = tb[IFA_ADDRESS];
	if (tb[IFA_ADDRESS] == NULL)
		tb[IFA_ADDRESS] = tb[IFA_LOCAL];

	/* local interface address */
	addr = (tb[IFA_LOCAL] ? RTA_DATA(tb[IFA_LOCAL]) : NULL);

	/* addr is primary key, SOL if we don't have one */
	if (addr == NULL) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: %s: No local interface address",
				   __func__, nl_msg_type_to_str(h->nlmsg_type));

		frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type),
			 ifa->ifa_index, 6);

		return -1;
	}

	/* Allocate a context object, now that validation is done. */
	ctx = dplane_ctx_alloc();
	if (h->nlmsg_type == RTM_NEWADDR)
		dplane_ctx_set_op(ctx, DPLANE_OP_INTF_ADDR_ADD);
	else
		dplane_ctx_set_op(ctx, DPLANE_OP_INTF_ADDR_DEL);

	dplane_ctx_set_ifindex(ctx, ifa->ifa_index);
	dplane_ctx_set_ns_id(ctx, ns_id);

	/* Convert addr to prefix */
	memset(&p, 0, sizeof(p));
	p.family = ifa->ifa_family;
	p.prefixlen = ifa->ifa_prefixlen;
	if (p.family == AF_INET)
		p.u.prefix4 = *(struct in_addr *)addr;
	else
		p.u.prefix6 = *(struct in6_addr *)addr;

	dplane_ctx_set_intf_addr(ctx, &p);

	/* is there a peer address? */
	if (tb[IFA_ADDRESS]
	    && memcmp(RTA_DATA(tb[IFA_ADDRESS]), RTA_DATA(tb[IFA_LOCAL]),
		      RTA_PAYLOAD(tb[IFA_ADDRESS]))) {
		broad = RTA_DATA(tb[IFA_ADDRESS]);
		dplane_ctx_intf_set_connected(ctx);
	} else if (tb[IFA_BROADCAST]) {
		/* seeking a broadcast address */
		broad = RTA_DATA(tb[IFA_BROADCAST]);
		dplane_ctx_intf_set_broadcast(ctx);
	} else
		broad = NULL;

	if (broad) {
		/* Convert addr to prefix */
		memset(&p, 0, sizeof(p));
		p.family = ifa->ifa_family;
		p.prefixlen = ifa->ifa_prefixlen;
		if (p.family == AF_INET)
			p.u.prefix4 = *(struct in_addr *)broad;
		else
			p.u.prefix6 = *(struct in6_addr *)broad;

		dplane_ctx_set_intf_dest(ctx, &p);
	}

	/* Flags. */
	if (kernel_flags & IFA_F_SECONDARY)
		dplane_ctx_intf_set_secondary(ctx);

	if (kernel_flags & IFA_F_NOPREFIXROUTE)
		dplane_ctx_intf_set_noprefixroute(ctx);

	if (kernel_flags & IFA_F_TENTATIVE)
		dplane_ctx_intf_set_tentative(ctx);

	if (kernel_flags & IFA_F_DADFAILED)
		dplane_ctx_intf_set_dadfailed(ctx);

	/* Label */
	if (tb[IFA_LABEL]) {
		label = (char *)RTA_DATA(tb[IFA_LABEL]);
		dplane_ctx_set_intf_label(ctx, label);
	}

	if (tb[IFA_RT_PRIORITY])
		metric = *(uint32_t *)RTA_DATA(tb[IFA_RT_PRIORITY]);

	dplane_ctx_set_intf_metric(ctx, metric);

	/* Enqueue ctx for main pthread to process */
	dplane_provider_enqueue_to_zebra(ctx);
	return 0;
}

/*
 * Name of the virtual interface the `IFLA_VIF` attribute of the link message
 * `h` carries. Returns NULL when there is no such attribute or it is
 * malformed.
 *
 * This runs in the data plane pthread: the main pthread turns the name into
 * an index (it needs the VRF tables when the VRF backend is netns).
 */
static const char *netlink_vif_name(struct nlmsghdr *h)
{
	struct ifinfomsg *ifi = NLMSG_DATA(h);
	int len = h->nlmsg_len - NLMSG_LENGTH(sizeof(*ifi));
	struct rtattr *rta;
	const char *name;
	size_t payload;

	for (rta = IFLA_RTA(ifi); RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
		if ((rta->rta_type & NLA_TYPE_MASK) == IFLA_VIF)
			break;
	}
	if (!RTA_OK(rta, len))
		return NULL;

	/* An interface name, NUL terminated inside the attribute. */
	name = RTA_DATA(rta);
	payload = RTA_PAYLOAD(rta);
	if (payload == 0 || payload > IFNAMSIZ || strnlen(name, payload) == payload) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: ifindex %d invalid IFLA_VIF attribute (length %zu)",
				   __func__, ifi->ifi_index, payload);
		return NULL;
	}

	return name;
}

int netlink_link_change(struct nlmsghdr *h, ns_id_t ns_id, int startup, void *arg)
{
	int len;
	struct ifinfomsg *ifi;
	struct rtattr *tb[IFLA_MAX + 1];
	struct rtattr *linkinfo[IFLA_MAX + 1];
	char *name = NULL;
	char *kind = NULL;
	char *slave_kind = NULL;
	vrf_id_t vrf_id = VRF_DEFAULT;
	enum zebra_iftype zif_type = ZEBRA_IF_OTHER;
	enum zebra_slave_iftype zif_slave_type = ZEBRA_IF_SLAVE_NONE;
	ifindex_t bridge_ifindex = IFINDEX_INTERNAL;
	ifindex_t bond_ifindex = IFINDEX_INTERNAL;
	ifindex_t link_ifindex = IFINDEX_INTERNAL;
	ns_id_t link_nsid = ns_id;
	ifindex_t master_infindex = IFINDEX_INTERNAL;
	uint8_t bypass = 0;
	uint32_t txqlen = 0;
	uint32_t cchanges = 0;

	frrtrace(3, frr_zebra, netlink_interface, h, ns_id, startup);

	ifi = NLMSG_DATA(h);

	if (!(h->nlmsg_type == RTM_NEWLINK || h->nlmsg_type == RTM_DELLINK)) {
		/* If this is not link add/delete message so print warning. */
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: wrong kernel message %s", __func__,
				   nl_msg_type_to_str(h->nlmsg_type));

		frrtrace(3, frr_zebra, netlink_msg_err, nl_msg_type_to_str(h->nlmsg_type), 0, 7);

		return 0;
	}

	if (!(ifi->ifi_family == AF_UNSPEC || ifi->ifi_family == AF_BRIDGE
	      || ifi->ifi_family == AF_INET6)) {
		flog_warn(
			EC_ZEBRA_UNKNOWN_FAMILY,
			"Invalid address family: %u received from kernel link change: %s",
			ifi->ifi_family, nl_msg_type_to_str(h->nlmsg_type));
		return 0;
	}

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct ifinfomsg));
	if (len < 0) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s: Message received from netlink is of a broken size %d %zu", __func__,
			 h->nlmsg_len, (size_t)NLMSG_LENGTH(sizeof(struct ifinfomsg)));
		return -1;
	}

	/* Looking up interface name. */
	memset(linkinfo, 0, sizeof(linkinfo));
	netlink_parse_rtattr_flags(tb, IFLA_MAX, IFLA_RTA(ifi), len,
				   NLA_F_NESTED);

	/* check for wireless messages to ignore */
	if ((tb[IFLA_WIRELESS] != NULL) && (ifi->ifi_change == 0)) {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: ignoring IFLA_WIRELESS message",
				   __func__);

		frrtrace(1, frr_zebra, if_netlink_parse_error, 8);

		return 0;
	}

	if (tb[IFLA_IFNAME] == NULL)
		return -1;
	name = (char *)RTA_DATA(tb[IFLA_IFNAME]);

	/* Must be valid string. */
	len = RTA_PAYLOAD(tb[IFLA_IFNAME]);
	if (len < 2 || name[len - 1] != '\0') {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("%s: invalid intf name", __func__);

		frrtrace(1, frr_zebra, if_netlink_parse_error, 9);

		return -1;
	}

	if (tb[IFLA_LINKINFO]) {
		netlink_parse_rtattr_nested(linkinfo, IFLA_INFO_MAX,
					    tb[IFLA_LINKINFO]);

		if (linkinfo[IFLA_INFO_KIND])
			kind = RTA_DATA(linkinfo[IFLA_INFO_KIND]);

		if (linkinfo[IFLA_INFO_SLAVE_KIND])
			slave_kind = RTA_DATA(linkinfo[IFLA_INFO_SLAVE_KIND]);

		netlink_determine_zebra_iftype(kind, &zif_type);
	}

	/* If linking to another interface, note it. */
	if (tb[IFLA_LINK])
		link_ifindex = *(ifindex_t *)RTA_DATA(tb[IFLA_LINK]);

	if (tb[IFLA_LINK_NETNSID]) {
		link_nsid = *(ns_id_t *)RTA_DATA(tb[IFLA_LINK_NETNSID]);
		link_nsid = ns_id_get_absolute(ns_id, link_nsid);
	}

	if (tb[IFLA_TXQLEN])
		txqlen = *(uint32_t *)RTA_DATA(tb[IFLA_TXQLEN]);

	if (tb[IFLA_CARRIER_CHANGES])
		cchanges = *(uint32_t *)RTA_DATA(tb[IFLA_CARRIER_CHANGES]);

	struct zebra_dplane_ctx *ctx = dplane_ctx_alloc();
	dplane_ctx_set_ns_id(ctx, ns_id);
	dplane_ctx_set_ifp_link_nsid(ctx, link_nsid);
	dplane_ctx_set_ifp_zif_type(ctx, zif_type);
	dplane_ctx_set_ifindex(ctx, ifi->ifi_index);
	dplane_ctx_set_ifname(ctx, name);
	dplane_ctx_set_startup(ctx, startup);
	dplane_ctx_set_ifp_family(ctx, ifi->ifi_family);
	dplane_ctx_set_intf_txqlen(ctx, txqlen);
	dplane_ctx_set_intf_carrier_changes(ctx, cchanges);
	/* Save virtual interface name. */
	dplane_ctx_set_intf_vif_name(ctx, netlink_vif_name(h));

	/*
	 * sr6 (SRv6 L2 tunnel) netdev: capture the operator's kernel-configured
	 * encap mode from IFLA_SR6_ENCAP_MODE so the SRv6 L2 EVPN backend can
	 * mirror it per EVI / VPWS rather than imposing a software default.
	 */
	if (kind && strcmp(kind, "sr6") == 0 && linkinfo[IFLA_INFO_DATA]) {
		struct rtattr *sr6data[IFLA_SR6_MAX + 1] = {};

		netlink_parse_rtattr_nested(sr6data, IFLA_SR6_MAX, linkinfo[IFLA_INFO_DATA]);
		if (sr6data[IFLA_SR6_ENCAP_MODE] &&
		    RTA_PAYLOAD(sr6data[IFLA_SR6_ENCAP_MODE]) >= sizeof(uint8_t))
			dplane_ctx_set_ifp_sr6_kernel_mode(ctx,
							   sr6_encap_mode_from_kernel(*(uint8_t *)RTA_DATA(
								   sr6data[IFLA_SR6_ENCAP_MODE])));
	}

	/* We are interested in some AF_BRIDGE notifications. */
#ifndef AF_BRIDGE
#define AF_BRIDGE 7
#endif
	if (ifi->ifi_family == AF_BRIDGE) {
		dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
		return netlink_bridge_interface(ctx, tb[IFLA_AF_SPEC], startup);
	}

	if (h->nlmsg_type == RTM_NEWLINK) {
		dplane_ctx_set_ifp_link_ifindex(ctx, link_ifindex);
		dplane_ctx_set_op(ctx, DPLANE_OP_INTF_INSTALL);
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);
		if (tb[IFLA_IFALIAS]) {
			dplane_ctx_set_ifp_desc(ctx,
						RTA_DATA(tb[IFLA_IFALIAS]));
		}
		if (!tb[IFLA_MTU]) {
			if (IS_ZEBRA_DEBUG_KERNEL)
				zlog_debug(
					"RTM_NEWLINK for interface %s(%u) without MTU set",
					name, ifi->ifi_index);

			frrtrace(3, frr_zebra, netlink_intf_err, name, ifi->ifi_index, 2);

			dplane_ctx_fini(&ctx);
			return 0;
		}
		dplane_ctx_set_ifp_mtu(ctx, *(int *)RTA_DATA(tb[IFLA_MTU]));

		/* If VRF, create or update the VRF structure itself. */
		if (zif_type == ZEBRA_IF_VRF && !vrf_is_backend_netns()) {
			netlink_vrf_change(h, tb[IFLA_LINKINFO], ns_id, name,
					   ctx);
			vrf_id = ifi->ifi_index;
		}

		if (tb[IFLA_MASTER]) {
			if (slave_kind && (strcmp(slave_kind, "vrf") == 0)
			    && !vrf_is_backend_netns()) {
				zif_slave_type = ZEBRA_IF_SLAVE_VRF;
				master_infindex = vrf_id =
					*(uint32_t *)RTA_DATA(tb[IFLA_MASTER]);
			} else if (slave_kind
				   && (strcmp(slave_kind, "bridge") == 0)) {
				zif_slave_type = ZEBRA_IF_SLAVE_BRIDGE;
				master_infindex = bridge_ifindex =
					*(ifindex_t *)RTA_DATA(tb[IFLA_MASTER]);
			} else if (slave_kind
				   && (strcmp(slave_kind, "bond") == 0)) {
				zif_slave_type = ZEBRA_IF_SLAVE_BOND;
				master_infindex = bond_ifindex =
					*(ifindex_t *)RTA_DATA(tb[IFLA_MASTER]);
				bypass = netlink_parse_lacp_bypass(linkinfo);
			} else
				zif_slave_type = ZEBRA_IF_SLAVE_OTHER;
		}

		/* The main pthread requests speed after registering the interface. */
		dplane_ctx_set_ifp_speed_set(ctx, false);

		dplane_ctx_set_ifp_zif_slave_type(ctx, zif_slave_type);
		dplane_ctx_set_ifp_vrf_id(ctx, vrf_is_backend_netns() ? ns_id : vrf_id);
		dplane_ctx_set_ifp_master_ifindex(ctx, master_infindex);
		dplane_ctx_set_ifp_bridge_ifindex(ctx, bridge_ifindex);
		dplane_ctx_set_ifp_bond_ifindex(ctx, bond_ifindex);
		dplane_ctx_set_ifp_bypass(ctx, bypass);
		dplane_ctx_set_ifp_zltype(
			ctx, netlink_to_zebra_link_type(ifi->ifi_type));

		dplane_ctx_set_ifp_flags(ctx, ifi->ifi_flags & 0x0000fffff);
		dplane_ctx_set_ifp_change_flags(ctx, ifi->ifi_change & 0x0000fffff);

		if (tb[IFLA_PROTO_DOWN]) {
			dplane_ctx_set_ifp_protodown_set(ctx, true);
			netlink_proc_dplane_if_protodown(ctx, tb);
		} else
			dplane_ctx_set_ifp_protodown_set(ctx, false);

		netlink_interface_update_hw_addr(tb, ctx);

		/* Extract and save L2 interface information, take
		 * additional actions. */
		netlink_interface_update_l2info(
			ctx, zif_type, linkinfo[IFLA_INFO_DATA], 1, link_nsid);
	} else {
		if (IS_ZEBRA_DEBUG_KERNEL)
			zlog_debug("RTM_DELLINK for %s(%u), enqueuing to zebra",
				   name, ifi->ifi_index);

		dplane_ctx_set_op(ctx, DPLANE_OP_INTF_DELETE);
		dplane_ctx_set_status(ctx, ZEBRA_DPLANE_REQUEST_QUEUED);

		dplane_ctx_set_ifp_bond_ifindex(ctx, bond_ifindex);
	}

	dplane_provider_enqueue_to_zebra(ctx);

	return 0;
}

/**
 * Interface encoding helper function.
 *
 * \param[in] cmd netlink command.
 * \param[in] ctx dataplane context (information snapshot).
 * \param[out] buf buffer to hold the packet.
 * \param[in] buflen amount of buffer bytes.
 */

ssize_t netlink_intf_msg_encode(uint16_t cmd,
				const struct zebra_dplane_ctx *ctx, void *buf,
				size_t buflen)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifa;
		char buf[];
	} *req = buf;

	struct rtattr *nest_protodown_reason;
	ifindex_t ifindex = dplane_ctx_get_ifindex(ctx);
	bool down = dplane_ctx_intf_is_protodown(ctx);
	bool pd_reason_val = dplane_ctx_get_intf_pd_reason_val(ctx);
	struct nlsock *nl =
		kernel_netlink_nlsock_lookup(dplane_ctx_get_ns_sock(ctx));

	if (buflen < sizeof(*req))
		return 0;

	memset(req, 0, sizeof(*req));

	if (cmd != RTM_SETLINK)
		flog_err(
			EC_ZEBRA_INTF_UPDATE_FAILURE,
			"Only RTM_SETLINK message type currently supported in dplane pthread");

	req->n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req->n.nlmsg_flags = NLM_F_REQUEST;
	req->n.nlmsg_type = cmd;
	req->n.nlmsg_pid = nl->snl.nl_pid;

	req->ifa.ifi_index = ifindex;

	if (!nl_attr_put8(&req->n, buflen, IFLA_PROTO_DOWN, down))
		return 0;
	if (!nl_attr_put32(&req->n, buflen, IFLA_LINK, ifindex))
		return 0;

	/* Reason info nest */
	nest_protodown_reason =
		nl_attr_nest(&req->n, buflen, IFLA_PROTO_DOWN_REASON);

	if (!nest_protodown_reason)
		return 0;

	if (!nl_attr_put32(&req->n, buflen, IFLA_PROTO_DOWN_REASON_MASK,
			   (1 << if_netlink_get_frr_protodown_r_bit())))
		return 0;
	if (!nl_attr_put32(&req->n, buflen, IFLA_PROTO_DOWN_REASON_VALUE,
			   ((int)pd_reason_val) << if_netlink_get_frr_protodown_r_bit()))
		return 0;

	nl_attr_nest_end(&req->n, nest_protodown_reason);

	if (IS_ZEBRA_DEBUG_KERNEL)
		zlog_debug("%s: %s, protodown=%d reason_val=%d ifindex=%u",
			   __func__, nl_msg_type_to_str(cmd), down,
			   pd_reason_val, ifindex);

	return NLMSG_ALIGN(req->n.nlmsg_len);
}

/* Interface information read by netlink. */
void interface_list(struct zebra_ns *zns)
{
	dplane_intf_read(zns);
}

void interface_list_second(struct zebra_ns *zns)
{
	zebra_if_update_all_links(zns);

	interface_addr_lookup_netlink(zns);

	zebra_dplane_startup_stage(zns->ns_id, ZEBRA_DPLANE_ADDRESSES_READ);
}

/**
 * netlink_request_tunneldump() - Request all tunnels from the linux kernel
 *
 * @zns:	Zebra namespace
 * @family:	AF_* netlink family
 * @type:	RTM_* (RTM_GETTUNNEL) route type
 *
 * Return:	Result status
 */
static int netlink_request_tunneldump(struct zebra_ns *zns, int family,
				      int ifindex)
{
	struct {
		struct nlmsghdr n;
		struct tunnel_msg tmsg;
		char buf[256];
	} req;

	/* Form the request */
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct tunnel_msg));
	req.n.nlmsg_type = RTM_GETTUNNEL;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.tmsg.family = family;
	req.tmsg.ifindex = ifindex;

	return netlink_request(&zns->netlink_cmd, &req);
}

/* Prototype for tunneldump walker */
static int tunneldump_walk_cb(struct interface *ifp, void *arg);

struct tunneldump_ctx {
	struct zebra_ns *zns;
	struct zebra_dplane_info *dp_info;
	int ret;
};

/*
 * Currently we only ask for vxlan l3svd vni information.
 * In the future this can be expanded.
 */
int netlink_tunneldump_read(struct zebra_ns *zns)
{
	int ret = 0;
	struct tunneldump_ctx ctx = {};
	struct zebra_dplane_info dp_info;

	zebra_dplane_info_from_zns(&dp_info, zns, true /*is_cmd*/);

	/* Set up context and call iterator */
	ctx.zns = zns;
	ctx.dp_info = &dp_info;

	zebra_ns_ifp_walk(zns, tunneldump_walk_cb, &ctx);

	ret = ctx.ret;

	return ret;
}

/*
 * netlink_tunnel_change() - Decode an incoming RTM_NEWTUNNEL/RTM_DELTUNNEL
 * (and RTM_GETTUNNEL dump replies) into typed dplane contexts.
 *
 * Each VXLAN_VNIFILTER_ENTRY becomes one DPLANE_OP_TUNNEL_NOTIFY context
 * enqueued to the zebra master pthread. Interface lookup and policy live
 * there; this function is only the decoder.
 *
 * Startup dumps still use netlink_cmd via netlink_tunneldump_read() and
 * netlink_link_change(); this parser is for live dplane inbound events.
 */
int netlink_tunnel_change(struct nlmsghdr *h, ns_id_t ns_id, int startup, void *arg)
{
	struct tunnel_msg *tnlm;
	struct rtattr *attr;
	int len;
	enum dplane_tunnel_notify_e notify_type;

	if (h->nlmsg_type != RTM_NEWTUNNEL && h->nlmsg_type != RTM_DELTUNNEL &&
	    h->nlmsg_type != RTM_GETTUNNEL)
		return 0;

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct tunnel_msg));
	if (len < 0) {
		flog_err(EC_ZEBRA_NETLINK_LENGTH_ERROR,
			 "%s: Message received from netlink is of a broken size %d %zu", __func__,
			 h->nlmsg_len, (size_t)NLMSG_LENGTH(sizeof(struct tunnel_msg)));
		return -1;
	}

	tnlm = NLMSG_DATA(h);
	notify_type = (h->nlmsg_type == RTM_DELTUNNEL) ? DPLANE_TUNNEL_NOTIFY_DEL
						       : DPLANE_TUNNEL_NOTIFY_NEW;

	if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("%s: %s family %u ifindex %u ns %u startup %d", __func__,
			   nl_msg_type_to_str(h->nlmsg_type), tnlm->family, tnlm->ifindex, ns_id,
			   startup);

	for (attr = TUNNEL_RTA(tnlm); RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
		struct rtattr *ttb[VXLAN_VNIFILTER_ENTRY_MAX + 1];
		uint8_t rta_type;
		vni_t vni_start = 0, vni_end = 0;
		struct in_addr *mcast_grp = NULL;
		struct in6_addr *mcast_grp6 = NULL;

		rta_type = attr->rta_type & NLA_TYPE_MASK;
		if (rta_type != VXLAN_VNIFILTER_ENTRY)
			continue;

		memset(ttb, 0, sizeof(ttb));
		netlink_parse_rtattr_flags(ttb, VXLAN_VNIFILTER_ENTRY_MAX, RTA_DATA(attr),
					   RTA_PAYLOAD(attr), NLA_F_NESTED);

		if (!ttb[VXLAN_VNIFILTER_ENTRY_START])
			continue;

		vni_start = *(uint32_t *)RTA_DATA(ttb[VXLAN_VNIFILTER_ENTRY_START]);
		if (ttb[VXLAN_VNIFILTER_ENTRY_END])
			vni_end = *(uint32_t *)RTA_DATA(ttb[VXLAN_VNIFILTER_ENTRY_END]);

		if (ttb[VXLAN_VNIFILTER_ENTRY_GROUP] &&
		    RTA_PAYLOAD(ttb[VXLAN_VNIFILTER_ENTRY_GROUP]) >= sizeof(struct in_addr))
			mcast_grp = (struct in_addr *)RTA_DATA(ttb[VXLAN_VNIFILTER_ENTRY_GROUP]);

		if (ttb[VXLAN_VNIFILTER_ENTRY_GROUP6] &&
		    RTA_PAYLOAD(ttb[VXLAN_VNIFILTER_ENTRY_GROUP6]) >= sizeof(struct in6_addr))
			mcast_grp6 = (struct in6_addr *)RTA_DATA(ttb[VXLAN_VNIFILTER_ENTRY_GROUP6]);

		dplane_tunnel_notify_enqueue(ns_id, notify_type, !!startup, tnlm->family,
					     tnlm->ifindex, vni_start, vni_end, mcast_grp,
					     mcast_grp6);
	}

	return 0;
}

static int tunneldump_walk_cb(struct interface *ifp, void *arg)
{
	int ret;
	struct tunneldump_ctx *ctx = arg;
	struct zebra_if *zif;

	zif = ifp->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;

	ret = netlink_request_tunneldump(ctx->zns, PF_BRIDGE, ifp->ifindex);
	if (ret < 0) {
		ctx->ret = ret;
		return NS_WALK_STOP;
	}

	ret = netlink_parse_info(netlink_link_change, &(ctx->zns->netlink_cmd), ctx->dp_info, 0,
				 true, NULL, NULL);

	if (ret < 0) {
		ctx->ret = ret;
		return NS_WALK_STOP;
	}

done:
	return NS_WALK_CONTINUE;
}

static uint8_t netlink_get_dplane_vlan_state(uint8_t state)
{
	if (state == BR_STATE_LISTENING)
		return ZEBRA_DPLANE_BR_STATE_LISTENING;
	else if (state == BR_STATE_LEARNING)
		return ZEBRA_DPLANE_BR_STATE_LEARNING;
	else if (state == BR_STATE_FORWARDING)
		return ZEBRA_DPLANE_BR_STATE_FORWARDING;
	else if (state == BR_STATE_BLOCKING)
		return ZEBRA_DPLANE_BR_STATE_BLOCKING;

	return ZEBRA_DPLANE_BR_STATE_DISABLED;
}

/**
 * netlink_vlan_change() - Read in change about vlans from the kernel
 *
 * @h:		Netlink message header
 * @ns_id:	Namespace id
 * @startup:	Are we reading under startup conditions?
 *
 * Return:	Result status
 */
int netlink_vlan_change(struct nlmsghdr *h, ns_id_t ns_id, int startup, void *arg)
{
	int len, rem;
	struct br_vlan_msg *bvm;
	struct bridge_vlan_info *vinfo;
	struct rtattr *vtb[BRIDGE_VLANDB_ENTRY_MAX + 1] = {};
	struct rtattr *attr;
	uint8_t state;
	uint32_t vrange;
	int type;
	uint32_t count = 0;
	struct zebra_dplane_ctx *ctx = NULL;
	struct zebra_vxlan_vlan_array *vlan_array = NULL;

	/* We only care about state changes for now */
	if (!(h->nlmsg_type == RTM_NEWVLAN))
		return 0;

	len = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct br_vlan_msg));
	if (len < 0) {
		zlog_warn(
			"%s: Message received from netlink is of a broken size %d %zu",
			__func__, h->nlmsg_len,
			(size_t)NLMSG_LENGTH(sizeof(struct br_vlan_msg)));
		return -1;
	}

	bvm = NLMSG_DATA(h);

	if (bvm->family != AF_BRIDGE)
		return 0;

	ctx = dplane_ctx_alloc();
	dplane_ctx_set_ns_id(ctx, ns_id);
	dplane_ctx_set_op(ctx, DPLANE_OP_VLAN_INSTALL);
	dplane_ctx_set_vlan_ifindex(ctx, bvm->ifindex);

	/* Loop over "ALL" BRIDGE_VLANDB_ENTRY */
	rem = len;
	for (attr = BRVLAN_RTA(bvm); RTA_OK(attr, rem);
	     attr = RTA_NEXT(attr, rem)) {
		vinfo = NULL;
		vrange = 0;

		type = attr->rta_type & NLA_TYPE_MASK;

		if (type != BRIDGE_VLANDB_ENTRY)
			continue;

		/* Parse nested entry data */
		netlink_parse_rtattr_nested(vtb, BRIDGE_VLANDB_ENTRY_MAX, attr);

		/* It must have info for the ID */
		if (!vtb[BRIDGE_VLANDB_ENTRY_INFO])
			continue;

		vinfo = (struct bridge_vlan_info *)RTA_DATA(
			vtb[BRIDGE_VLANDB_ENTRY_INFO]);

		/*
		 * We only care about state info, if there is none, just ignore
		 * it.
		 */
		if (!vtb[BRIDGE_VLANDB_ENTRY_STATE])
			continue;

		count++;
		vlan_array =
			XREALLOC(MTYPE_VLAN_CHANGE_ARR, vlan_array,
				 sizeof(struct zebra_vxlan_vlan_array) +
					 count * sizeof(struct zebra_vxlan_vlan));

		memset(&vlan_array->vlans[count - 1], 0,
		       sizeof(struct zebra_vxlan_vlan));

		state = *(uint8_t *)RTA_DATA(vtb[BRIDGE_VLANDB_ENTRY_STATE]);

		if (vtb[BRIDGE_VLANDB_ENTRY_RANGE])
			vrange = *(uint32_t *)RTA_DATA(
				vtb[BRIDGE_VLANDB_ENTRY_RANGE]);

		vlan_array->vlans[count - 1].state =
			netlink_get_dplane_vlan_state(state);
		vlan_array->vlans[count - 1].vid = vinfo->vid;
		vlan_array->vlans[count - 1].vrange = vrange;
	}

	if (count) {
		vlan_array->count = count;
		dplane_ctx_set_vxlan_vlan_array(ctx, vlan_array);
		if (IS_ZEBRA_DEBUG_KERNEL || IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("RTM_NEWVLAN for ifindex %u NS %u, enqueuing for zebra main",
				   bvm->ifindex, ns_id);

		dplane_provider_enqueue_to_zebra(ctx);
	} else {
		if (vlan_array) {
			/* Free allocated memory if count is 0 */
			XFREE(MTYPE_VLAN_CHANGE_ARR, vlan_array);
		}
		dplane_ctx_fini(&ctx);
	}


	return 0;
}

/**
 * netlink_request_vlan() - Request vlan information from the kernel
 * @zns:	Zebra namespace
 * @family:	AF_* netlink family
 * @type:	RTM_* type
 *
 * Return:	Result status
 */
static int netlink_request_vlan(struct zebra_ns *zns, int family, int type)
{
	struct {
		struct nlmsghdr n;
		struct br_vlan_msg bvm;
		char buf[256];
	} req;

	/* Form the request, specifying filter (rtattr) if needed. */
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_type = type;
	req.n.nlmsg_flags = NLM_F_ROOT | NLM_F_MATCH | NLM_F_REQUEST;
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct br_vlan_msg));
	req.bvm.family = family;

	if (!nl_attr_put32(&req.n, sizeof(req), BRIDGE_VLANDB_DUMP_FLAGS,
			   BRIDGE_VLANDB_DUMPF_STATS)) {
		zlog_err("%s: Failed to put BRIDGE_VLANDB_DUMP_FLAGS nl attribute",
			__func__);
		return -1;
	}

	return netlink_request(&zns->netlink_cmd, &req);
}

/**
 * netlink_vlan_read() - Vlan read function using netlink interface
 *
 * @zns:	Zebra name space
 *
 * Return:	Result status
 * Only called at bootstrap time.
 */
int netlink_vlan_read(struct zebra_ns *zns)
{
	int ret;
	struct zebra_dplane_info dp_info;

	zebra_dplane_info_from_zns(&dp_info, zns, true /*is_cmd*/);

	/* Get bridge vlan info */
	ret = netlink_request_vlan(zns, PF_BRIDGE, RTM_GETVLAN);
	if (ret < 0)
		return ret;

	ret = netlink_parse_info(netlink_vlan_change, &zns->netlink_cmd, &dp_info, 0, 1, NULL, NULL);

	return ret;
}

#endif /* GNU_LINUX */
