// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra EVPN for VxLAN code
 * Copyright (C) 2016, 2017 Cumulus Networks, Inc.
 */
#include <zebra.h>

#include "hash.h"
#include "if.h"
#include "jhash.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "prefix.h"
#include "stream.h"
#include "table.h"
#include "vlan.h"
#include "vxlan.h"
#ifdef GNU_LINUX
#include <linux/neighbour.h>
#endif

#include "zebra/zebra_router.h"
#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/rt.h"
#include "zebra/rt_netlink.h"
#include "zebra/zebra_errors.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_l2_bridge_if.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_vxlan_private.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_srv6_l2evpn.h"
#include "zebra/zebra_srv6.h"
#include "lib/srv6.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_vxlan.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_sr6.h"
#include "zebra/zebra_trace.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN, "VNI hash");
DEFINE_MTYPE_STATIC(ZEBRA, ZEVPN_VTEP, "VNI remote VTEP");

/* PMSI strings. */
#define VXLAN_FLOOD_STR_NO_INFO "-"
#define VXLAN_FLOOD_STR_DEFAULT VXLAN_FLOOD_STR_NO_INFO
static const struct message zvtep_flood_str[] = { { VXLAN_FLOOD_DISABLED, VXLAN_FLOOD_STR_NO_INFO },
						  { VXLAN_FLOOD_PIM_SM, "PIM-SM" },
						  { VXLAN_FLOOD_HEAD_END_REPL, "HER" },
						  { VXLAN_FLOOD_INHERIT_GLOBAL, "Inherit Global" },
						  { 0 } };

int advertise_gw_macip_enabled(struct zebra_evpn *zevpn)
{
	struct zebra_vrf *zvrf;

	zvrf = zebra_vrf_get_evpn();
	if (zvrf->advertise_gw_macip)
		return 1;

	if (zevpn && zevpn->advertise_gw_macip)
		return 1;

	return 0;
}

int advertise_svi_macip_enabled(struct zebra_evpn *zevpn)
{
	struct zebra_vrf *zvrf;

	zvrf = zebra_vrf_get_evpn();
	if (zvrf->advertise_svi_macip)
		return 1;

	if (zevpn && zevpn->advertise_svi_macip)
		return 1;

	return 0;
}

/*
 * Print a specific EVPN entry.
 */
void zebra_evpn_print(struct zebra_evpn *zevpn, void **ctxt)
{

	struct vty *vty = NULL;
	struct zebra_vtep *zvtep = NULL;
	uint32_t num_macs = 0;
	uint32_t num_neigh = 0;
	uint32_t num_vteps = 0;
	json_object *json = NULL;
	json_object *json_vtep_list = NULL;
	json_object *json_vtep = NULL;

	vty = ctxt[0];
	json = ctxt[1];

	if (json == NULL) {
		vty_out(vty, "VNI: %u\n", zevpn->vni);
		vty_out(vty, " Type: %s\n", "L2");
		vty_out(vty, " Vlan: %u\n", zevpn->vid);
		vty_out(vty, " Bridge: %s\n",
			zevpn->bridge_if ? zevpn->bridge_if->name : "-");
		vty_out(vty, " Tenant VRF: %s\n", vrf_id_to_name(zevpn->vrf_id));
	} else {
		json_object_int_add(json, "vni", zevpn->vni);
		json_object_string_add(json, "type", "L2");
		json_object_int_add(json, "vlan", zevpn->vid);
		json_object_string_add(json, "bridge",
				       zevpn->bridge_if ? zevpn->bridge_if->name : "");
		json_object_string_add(json, "tenantVrf", vrf_id_to_name(zevpn->vrf_id));
	}

	/*
	 * SRv6 L2 EVPN EVIs are VXLAN-decoupled: they have no vxlan_if (the
	 * sr6/bum-sr6 backend replaces it), so "VxLAN interface" is not
	 * applicable here rather than "unknown".  Report the backend and the
	 * MAC/ARP counts, then stop before the VxLAN-only VTEP section.
	 */
	if (zevpn->dp_ops == &zevpn_dp_ops_srv6) {
		struct zebra_srv6_evi *evi = zebra_srv6_evi_lookup(zevpn->vni);
		const char *svc = evi ? zevpn_l2_service2str(evi->svc_type) : "-";
		const char *locname = (evi && evi->locator[0]) ? evi->locator : "-";
		const char *encap = evi ? zebra_sr6_encap_mode2str(evi->l2_encap_mode) : "-";

		num_macs = num_valid_macs(zevpn);
		num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
		if (json == NULL) {
			vty_out(vty, " Backend: SRv6 L2 EVPN\n");
			vty_out(vty, " Service Type: %s\n", svc);
			vty_out(vty, " Locator: %s\n", locname);
			vty_out(vty, " L2 Encap Mode: %s\n", encap);
			vty_out(vty, " Num MACs: %u\n", num_macs);
			vty_out(vty, " Num ARP/ND: %u\n", num_neigh);
		} else {
			json_object_string_add(json, "backend", "srv6");
			json_object_string_add(json, "serviceType", svc);
			json_object_string_add(json, "locator", locname);
			json_object_string_add(json, "l2EncapMode", encap);
			json_object_int_add(json, "numMacs", num_macs);
			json_object_int_add(json, "numArpNd", num_neigh);
		}
		return;
	}

	if (!zevpn->vxlan_if) { // unexpected
		if (json == NULL)
			vty_out(vty, " VxLAN interface: unknown\n");
		else
			json_object_string_add(json, "vxlanInterface", "unknown");
		return;
	}
	num_macs = num_valid_macs(zevpn);
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (json == NULL) {
		vty_out(vty, " VxLAN interface: %s\n", zevpn->vxlan_if->name);
		vty_out(vty, " VxLAN ifIndex: %u\n", zevpn->vxlan_if->ifindex);
		vty_out(vty, " SVI interface: %s\n",
			(zevpn->svi_if ? zevpn->svi_if->name : ""));
		vty_out(vty, " SVI ifIndex: %u\n",
			(zevpn->svi_if ? zevpn->svi_if->ifindex : 0));
		vty_out(vty, " Local VTEP IP: %pIA\n", &zevpn->local_vtep_ip);
		vty_out(vty, " Mcast group: %pI4\n", &zevpn->mcast_grp);
	} else {
		json_object_string_add(json, "vxlanInterface", zevpn->vxlan_if->name);
		json_object_int_add(json, "vxlanIfindex", zevpn->vxlan_if->ifindex);
		if (zevpn->svi_if) {
			json_object_string_add(json, "sviInterface", zevpn->svi_if->name);
			json_object_int_add(json, "sviIfindex", zevpn->svi_if->ifindex);
		}
		json_object_string_addf(json, "vtepIp", "%pIA", &zevpn->local_vtep_ip);
		json_object_string_addf(json, "mcastGroup", "%pI4", &zevpn->mcast_grp);
		json_object_string_add(json, "advertiseGatewayMacip",
				       zevpn->advertise_gw_macip ? "Yes" : "No");
		json_object_string_add(json, "advertiseSviMacip",
				       zevpn->advertise_svi_macip ? "Yes" : "No");
		json_object_int_add(json, "numMacs", num_macs);
		json_object_int_add(json, "numArpNd", num_neigh);
	}
	if (!zevpn->vteps) {
		if (json == NULL)
			vty_out(vty, " No remote VTEPs known for this VNI\n");
		else
			json_object_int_add(json, "numRemoteVteps", num_vteps);
	} else {
		if (json == NULL)
			vty_out(vty, " Remote VTEPs for this VNI:\n");
		else
			json_vtep_list = json_object_new_array();
		for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep->next) {
			const char *flood_str = lookup_msg(
				zvtep_flood_str, zvtep->flood_control, VXLAN_FLOOD_STR_DEFAULT);

			if (json == NULL) {
				vty_out(vty, "  %pIA flood: %s\n", &zvtep->vtep_ip, flood_str);
			} else {
				json_vtep = json_object_new_object();
				json_object_string_addf(json_vtep, "ip", "%pIA", &zvtep->vtep_ip);
				json_object_string_add(json_vtep, "flood", flood_str);
				json_object_array_add(json_vtep_list, json_vtep);
			}
			num_vteps++;
		}
		if (json) {
			json_object_int_add(json, "numRemoteVteps", num_vteps);
			json_object_object_add(json, "remoteVteps", json_vtep_list);
		}
	}
	if (json == NULL) {
		vty_out(vty,
			" Number of MACs (local and remote) known for this VNI: %u\n",
			num_macs);
		vty_out(vty,
			" Number of ARPs (IPv4 and IPv6, local and remote) "
			"known for this VNI: %u\n",
			num_neigh);
		vty_out(vty, " Advertise-gw-macip: %s\n",
			zevpn->advertise_gw_macip ? "Yes" : "No");
		vty_out(vty, " Advertise-svi-macip: %s\n",
			zevpn->advertise_svi_macip ? "Yes" : "No");
	}
}

/*
 * Print an EVPN hash entry - called for display of all VNIs.
 */
void zebra_evpn_print_hash(struct hash_bucket *bucket, void *ctxt[])
{
	struct vty *vty;
	struct zebra_evpn *zevpn;
	struct zebra_vtep *zvtep;
	uint32_t num_vteps = 0;
	uint32_t num_macs = 0;
	uint32_t num_neigh = 0;
	json_object *json = NULL;
	json_object *json_evpn = NULL;
	json_object *json_ip_str = NULL;
	json_object *json_vtep_list = NULL;
	char buf[PREFIX_STRLEN];

	vty = ctxt[0];
	json = ctxt[1];

	zevpn = (struct zebra_evpn *)bucket->data;

	zvtep = zevpn->vteps;
	while (zvtep) {
		num_vteps++;
		zvtep = zvtep->next;
	}

	num_macs = num_valid_macs(zevpn);
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (json == NULL)
		vty_out(vty, "%-10u %-4s %-21s %-8u %-8u %-15u %-15s %-10u %-37s\n", zevpn->vni,
			"L2", zevpn->vxlan_if ? zevpn->vxlan_if->name : "unknown", num_macs,
			num_neigh, num_vteps, vrf_id_to_name(zevpn->vrf_id), zevpn->vid,
			zevpn->bridge_if ? zevpn->bridge_if->name : "-");
	else {
		char vni_str[VNI_STR_LEN];
		snprintf(vni_str, VNI_STR_LEN, "%u", zevpn->vni);
		json_evpn = json_object_new_object();
		json_object_int_add(json_evpn, "vni", zevpn->vni);
		json_object_string_add(json_evpn, "type", "L2");
		json_object_string_add(json_evpn, "vxlanIf",
				       zevpn->vxlan_if ? zevpn->vxlan_if->name : "unknown");
		json_object_int_add(json_evpn, "numMacs", num_macs);
		json_object_int_add(json_evpn, "numArpNd", num_neigh);
		json_object_int_add(json_evpn, "numRemoteVteps", num_vteps);
		json_object_string_add(json_evpn, "tenantVrf",
				       vrf_id_to_name(zevpn->vrf_id));
		json_object_int_add(json_evpn, "vlan", zevpn->vid);
		json_object_string_add(json_evpn, "bridge",
				       zevpn->bridge_if ? zevpn->bridge_if->name : "-");
		if (num_vteps) {
			json_vtep_list = json_object_new_array();
			for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep->next) {
				json_ip_str = json_object_new_string(
					ipaddr2str(&zvtep->vtep_ip, buf, sizeof(buf)));
				json_object_array_add(json_vtep_list, json_ip_str);
			}
			json_object_object_add(json_evpn, "remoteVteps", json_vtep_list);
		}
		json_object_object_add(json, vni_str, json_evpn);
	}
}

/*
 * Print a L2 EVPN (EVI) hash entry — SRv6 L2 EVPN backend only, with the
 * VxLAN-specific columns (VxLAN IF, # Remote VTEPs) omitted.  Used by
 * `show evpn evi`.  Mirrors zebra_evpn_print_hash otherwise.
 */
void zebra_evpn_print_evi_hash(struct hash_bucket *bucket, void *ctxt[])
{
	struct vty *vty;
	struct zebra_evpn *zevpn;
	uint32_t num_macs = 0;
	uint32_t num_neigh = 0;
	json_object *json = NULL;
	json_object *json_evpn = NULL;

	vty = ctxt[0];
	json = ctxt[1];

	zevpn = (struct zebra_evpn *)bucket->data;

	/* Only SRv6 L2 EVPN EVIs (VXLAN VNIs are shown by `show evpn vni`). */
	if (zevpn->dp_ops != &zevpn_dp_ops_srv6)
		return;

	num_macs = num_valid_macs(zevpn);
	num_neigh = zebra_neigh_db_count(zevpn->neigh_table);
	if (json == NULL)
		vty_out(vty, "%-10u %-4s %-8u %-8u %-15s %-10u %-37s\n", zevpn->vni, "L2",
			num_macs, num_neigh, vrf_id_to_name(zevpn->vrf_id), zevpn->vid,
			zevpn->bridge_if ? zevpn->bridge_if->name : "-");
	else {
		char vni_str[VNI_STR_LEN];

		snprintfrr(vni_str, VNI_STR_LEN, "%u", zevpn->vni);
		json_evpn = json_object_new_object();
		json_object_int_add(json_evpn, "evi", zevpn->vni);
		json_object_string_add(json_evpn, "type", "L2");
		json_object_int_add(json_evpn, "numMacs", num_macs);
		json_object_int_add(json_evpn, "numArpNd", num_neigh);
		json_object_string_add(json_evpn, "tenantVrf", vrf_id_to_name(zevpn->vrf_id));
		json_object_int_add(json_evpn, "vlan", zevpn->vid);
		json_object_string_add(json_evpn, "bridge",
				       zevpn->bridge_if ? zevpn->bridge_if->name : "-");
		json_object_object_add(json, vni_str, json_evpn);
	}
}

/*
 * Print an EVPN hash entry in detail - called for display of all EVPNs.
 */
void zebra_evpn_print_hash_detail(struct hash_bucket *bucket, void *data)
{
	struct vty *vty;
	struct zebra_evpn *zevpn;
	json_object *json_array = NULL;
	bool use_json = false;
	struct zebra_evpn_show *zes = data;

	vty = zes->vty;
	json_array = zes->json;
	use_json = zes->use_json;

	zevpn = (struct zebra_evpn *)bucket->data;

	zebra_vxlan_print_vni(vty, zes->zvrf, zevpn->vni, use_json, json_array);

	if (!use_json)
		vty_out(vty, "\n");
}

/*
 * Detail variant of the above, restricted to SRv6 L2 EVPN EVIs.  Used by
 * `show evpn evi detail`.
 */
void zebra_evpn_print_evi_hash_detail(struct hash_bucket *bucket, void *data)
{
	struct vty *vty;
	struct zebra_evpn *zevpn;
	json_object *json_array = NULL;
	bool use_json = false;
	struct zebra_evpn_show *zes = data;

	vty = zes->vty;
	json_array = zes->json;
	use_json = zes->use_json;

	zevpn = (struct zebra_evpn *)bucket->data;

	/* SRv6 L2 EVPN EVIs only. */
	if (zevpn->dp_ops != &zevpn_dp_ops_srv6)
		return;

	zebra_vxlan_print_vni(vty, zes->zvrf, zevpn->vni, use_json, json_array);

	if (!use_json)
		vty_out(vty, "\n");
}

int zebra_evpn_del_macip_for_intf(struct interface *ifp,
				  struct zebra_evpn *zevpn)
{
	struct connected *c = NULL;

	frr_each_safe (if_connected, ifp->connected, c) {
		struct ipaddr ip;

		memset(&ip, 0, sizeof(struct ipaddr));
		if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL))
			continue;

		if (c->address->family == AF_INET) {
			ip.ipa_type = IPADDR_V4;
			memcpy(&(ip.ipaddr_v4), &(c->address->u.prefix4),
			       sizeof(struct in_addr));
		} else if (c->address->family == AF_INET6) {
			ip.ipa_type = IPADDR_V6;
			memcpy(&(ip.ipaddr_v6), &(c->address->u.prefix6),
			       sizeof(struct in6_addr));
		} else {
			continue;
		}

		zebra_evpn_gw_macip_del(ifp, zevpn, &ip);
	}

	return 0;
}

int zebra_evpn_add_macip_for_intf(struct interface *ifp,
				  struct zebra_evpn *zevpn)
{
	struct connected *c = NULL;
	struct ethaddr macaddr;

	memcpy(&macaddr.octet, ifp->hw_addr, ETH_ALEN);

	frr_each_safe (if_connected, ifp->connected, c) {
		struct ipaddr ip;

		if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL))
			continue;

		memset(&ip, 0, sizeof(struct ipaddr));
		if (c->address->family == AF_INET) {
			ip.ipa_type = IPADDR_V4;
			memcpy(&(ip.ipaddr_v4), &(c->address->u.prefix4),
			       sizeof(struct in_addr));
		} else if (c->address->family == AF_INET6) {
			ip.ipa_type = IPADDR_V6;
			memcpy(&(ip.ipaddr_v6), &(c->address->u.prefix6),
			       sizeof(struct in6_addr));
		} else {
			continue;
		}

		zebra_evpn_gw_macip_add(ifp, zevpn, &macaddr, &ip);
	}
	return 0;
}

static int ip_prefix_send_to_client(vrf_id_t vrf_id, struct prefix *p,
				    uint16_t cmd)
{
	struct zserv *client = NULL;
	struct stream *s = NULL;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);

	zclient_create_header(s, cmd, vrf_id);
	stream_put(s, p, sizeof(struct prefix));

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN) {
		struct zebra_vrf *zvrf = zebra_vrf_lookup_by_id(vrf_id);

		zlog_debug("Send ip prefix (%s:%u:%u)%pFX %s", vrf_id_to_name(vrf_id), vrf_id,
			   zvrf ? zvrf->table_id : 0, p,
			   (cmd == ZEBRA_IP_PREFIX_ROUTE_ADD) ? "ADD" : "DEL");
	}

	frrtrace(3, frr_zebra, ip_prefix_send_to_client, vrf_id, cmd, p);
	if (cmd == ZEBRA_IP_PREFIX_ROUTE_ADD)
		client->prefixadd_cnt++;
	else
		client->prefixdel_cnt++;

	return zserv_send_message(client, s);
}

int zebra_evpn_advertise_subnet(struct zebra_evpn *zevpn, struct interface *ifp,
				int advertise)
{
	struct connected *c = NULL;

	frr_each (if_connected, ifp->connected, c) {
		struct prefix p;

		memcpy(&p, c->address, sizeof(struct prefix));

		/* skip link local address */
		if (IN6_IS_ADDR_LINKLOCAL(&p.u.prefix6))
			continue;

		apply_mask(&p);
		if (advertise)
			ip_prefix_send_to_client(ifp->vrf->vrf_id, &p,
						 ZEBRA_IP_PREFIX_ROUTE_ADD);
		else
			ip_prefix_send_to_client(ifp->vrf->vrf_id, &p,
						 ZEBRA_IP_PREFIX_ROUTE_DEL);
	}
	return 0;
}

/*
 * zebra_evpn_gw_macip_add_to_client
 */
int zebra_evpn_gw_macip_add(struct interface *ifp, struct zebra_evpn *zevpn,
			    struct ethaddr *macaddr, struct ipaddr *ip)
{
	struct zebra_mac *mac = NULL;
	struct zebra_if *zif = NULL;
	struct zebra_vxlan_vni *vni;

	if (!zevpn->vxlan_if)
		return -1;

	zif = zevpn->vxlan_if->info;
	if (!zif)
		return -1;

	vni = zebra_vxlan_if_vni_find(zif, zevpn->vni);
	if (!vni)
		return -1;

	zebra_evpn_mac_gw_macip_add(ifp, zevpn, ip, &mac, macaddr,
				    vni->access_vlan, true);

	return zebra_evpn_neigh_gw_macip_add(ifp, zevpn, ip, mac);
}

/*
 * Gateway-capable address of a bridge address prefix: IPv4, or IPv6 other than
 * link-local.  Returns false for anything that is not advertised.
 */
static bool zebra_srv6_evpn_gw_prefix2ip(const struct prefix *p, struct ipaddr *ip)
{
	memset(ip, 0, sizeof(*ip));
	if (p->family == AF_INET) {
		ip->ipa_type = IPADDR_V4;
		memcpy(&ip->ipaddr_v4, &p->u.prefix4, sizeof(struct in_addr));
		return true;
	}
	if (p->family == AF_INET6 && !IN6_IS_ADDR_LINKLOCAL(&p->u.prefix6)) {
		ip->ipa_type = IPADDR_V6;
		memcpy(&ip->ipaddr_v6, &p->u.prefix6, sizeof(struct in6_addr));
		return true;
	}
	return false;
}

/*
 * The SVI of an SRv6 EVI: the 802.1Q device with the EVI's VID above a
 * VLAN-aware bridge when there is one, else the bridge itself.  The gateway
 * address and MAC are read from it.
 */
static struct interface *zebra_srv6_evpn_svi(struct interface *bridge_if, struct zebra_evpn *zevpn)
{
	struct interface *svi = zevpn->vid ? zvni_map_to_svi(zevpn->vid, bridge_if) : NULL;

	return svi ? svi : bridge_if;
}

/* Register one SVI address as a local gateway MAC+IP entry. */
static void zebra_srv6_evpn_gw_macip_add_one(struct interface *bridge_if, struct zebra_evpn *zevpn,
					     struct ethaddr *macaddr, struct ipaddr *ip)
{
	struct zebra_mac *mac = NULL;

	zebra_evpn_mac_gw_macip_add(bridge_if, zevpn, ip, &mac, macaddr, zevpn->vid,
				    true /* def_gw */);
	if (mac)
		zebra_evpn_neigh_gw_macip_add(bridge_if, zevpn, ip, mac);
}

/*
 * zebra_srv6_evpn_gw_macip_add - RFC 9135 section 9 anycast gateway advertisement
 * for SRv6 EVIs.
 *
 * Equivalent to zebra_evpn_gw_macip_add() but uses the EVPN bridge interface
 * directly instead of vxlan_if (which is NULL for SRv6 EVIs).  Iterates all
 * real IP addresses on the bridge SVI, skipping IPv6 link-locals, and
 * registers each MAC+IP pair as a DEF_GW entry so bgpd will originate a
 * Type-2 route with:
 *   - Default Gateway extended community   (RFC 9135 section 9)
 *   - MAC Mobility EC, Sticky bit, seq=0   (RFC 9135 section 9 + RFC 7432 section 7.7)
 *   - srv6_l2vpn SID (End.DT2U)            (RFC 9252 section 5)
 *   - srv6_l3service SID (End.DT46)        (RFC 9252 section 5.1)
 *
 * Always registers the local MAC+IP entry; whether it actually gets sent to
 * bgpd is decided by zebra_evpn_neigh_gw_macip_add() via
 * advertise_gw_macip_enabled(zevpn) - the same advertise-default-gw knob
 * (per-VNI or global) used by the VXLAN gw-macip path, so callers must NOT
 * force zevpn->advertise_gw_macip here.
 */
int zebra_srv6_evpn_gw_macip_add(struct interface *bridge_if, struct zebra_evpn *zevpn)
{
	struct ethaddr macaddr;
	struct connected *c;

	struct interface *svi;

	if (!bridge_if || !zevpn)
		return -1;

	svi = zebra_srv6_evpn_svi(bridge_if, zevpn);
	memcpy(&macaddr.octet, svi->hw_addr, ETH_ALEN);

	frr_each_safe (if_connected, svi->connected, c) {
		struct ipaddr ip;

		if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL))
			continue;

		if (!zebra_srv6_evpn_gw_prefix2ip(c->address, &ip))
			continue;

		zebra_srv6_evpn_gw_macip_add_one(svi, zevpn, &macaddr, &ip);
	}

	return 0;
}

/*
 * A real bridge address was added or removed on an SRv6 EVI.
 *
 * The VXLAN path handles these in zebra_vxlan_add_del_gw_macip(), which has
 * nothing to work with when there is no vxlan_if, so without this an address
 * that appears after the EVI is up is never advertised, and a removed one is
 * never withdrawn.  The SVI of an SRv6 EVI is the VLAN device above the bridge
 * when there is one, else the bridge itself, and the EVI must be bound to a
 * tenant VRF, as in zebra_srv6_evpn_gw_macip_add().
 * Before the EVI is ready for BGP nothing is sent; the setup path registers
 * every address when it gets there.
 */
int zebra_srv6_evpn_gw_macip_addr_event(struct interface *ifp, struct zebra_evpn *zevpn,
					const struct prefix *p, bool add)
{
	struct zebra_srv6_evi *evi = zebra_srv6_evi_lookup(zevpn->vni);
	struct ethaddr macaddr;
	struct ipaddr ip;

	if (!evi || !evi->bridge_if || evi->vrf_id == VRF_DEFAULT ||
	    zebra_srv6_evpn_svi(evi->bridge_if, zevpn) != ifp)
		return 0;

	if (!CHECK_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP))
		return 0;

	if (!zebra_srv6_evpn_gw_prefix2ip(p, &ip))
		return 0;

	if (add) {
		memcpy(&macaddr.octet, ifp->hw_addr, ETH_ALEN);
		zebra_srv6_evpn_gw_macip_add_one(ifp, zevpn, &macaddr, &ip);
	} else {
		zebra_evpn_gw_macip_del(ifp, zevpn, &ip);
	}

	return 0;
}

/*
 * The VLAN device that carried the gateway of an SRv6 EVI went down or was
 * removed: withdraw the entries registered from it and fall back to the
 * bridge as the SVI.  The device may no longer be what zebra_srv6_evpn_svi()
 * returns, so its address list is walked directly.
 */
void zebra_srv6_evpn_gw_macip_svi_down(struct interface *svi, struct zebra_evpn *zevpn)
{
	struct connected *c;

	frr_each_safe (if_connected, svi->connected, c) {
		struct ipaddr ip;

		if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL))
			continue;

		if (!zebra_srv6_evpn_gw_prefix2ip(c->address, &ip))
			continue;

		zebra_evpn_gw_macip_del(svi, zevpn, &ip);
	}
}

/*
 * Withdraw the gateway MAC+IP entries of an SRv6 EVI, e.g. when
 * advertise-default-gw is turned off.  Counterpart of
 * zebra_srv6_evpn_gw_macip_add().
 */
static void zebra_srv6_evpn_gw_macip_del(struct interface *bridge_if, struct zebra_evpn *zevpn)
{
	struct interface *svi = zebra_srv6_evpn_svi(bridge_if, zevpn);
	struct connected *c;

	frr_each_safe (if_connected, svi->connected, c) {
		struct ipaddr ip;

		if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL))
			continue;

		if (!zebra_srv6_evpn_gw_prefix2ip(c->address, &ip))
			continue;

		zebra_evpn_gw_macip_del(svi, zevpn, &ip);
	}
}

/*
 * Bring the gateway MAC+IP entries of an SRv6 EVI in line with the current
 * advertise-default-gw / advertise-svi-ip state, after either knob changed at
 * runtime.  With the gateway knob on, (re-)register and send them; with it off,
 * withdraw them and re-advertise as SVI routes if that knob is still on, as the
 * VXLAN path does.  Nothing is sent before the EVI is ready for BGP: the setup
 * path registers the entries then.
 */
void zebra_srv6_evpn_gw_macip_apply(struct zebra_evpn *zevpn)
{
	struct zebra_srv6_evi *evi = zebra_srv6_evi_lookup(zevpn->vni);

	if (!evi || !evi->bridge_if || evi->vrf_id == VRF_DEFAULT)
		return;

	if (!CHECK_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP))
		return;

	if (advertise_gw_macip_enabled(zevpn)) {
		zebra_srv6_evpn_gw_macip_add(evi->bridge_if, zevpn);
		return;
	}

	zebra_srv6_evpn_gw_macip_del(evi->bridge_if, zevpn);
	if (advertise_svi_macip_enabled(zevpn))
		zebra_srv6_evpn_gw_macip_add(evi->bridge_if, zevpn);
}

/*
 * zebra_evpn_gw_macip_del_from_client
 */
int zebra_evpn_gw_macip_del(struct interface *ifp, struct zebra_evpn *zevpn,
			    struct ipaddr *ip)
{
	struct zebra_neigh *n = NULL;
	struct zebra_mac *mac = NULL;

	/* If the neigh entry is not present nothing to do*/
	n = zebra_evpn_neigh_lookup(zevpn, ip);
	if (!n)
		return 0;

	/* mac entry should be present */
	mac = n->mac;
	if (!mac) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("MAC %pEA doesn't exist for neigh %pIA on VNI %u",
				   &n->emac, ip, zevpn->vni);
		return -1;
	}

	/* If the entry is not local nothing to do*/
	if (!CHECK_FLAG(n->flags, ZEBRA_NEIGH_LOCAL))
		return -1;

	/* only need to delete the entry from bgp if we sent it before */
	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug(
			"%u:SVI %s(%u) VNI %u, sending GW MAC %pEA IP %pIA del to BGP",
			ifp->vrf->vrf_id, ifp->name, ifp->ifindex, zevpn->vni,
			&n->emac, ip);

	/* Remove neighbor from BGP. */
	zebra_evpn_neigh_send_del_to_client(zevpn->vni, &n->ip, &n->emac,
					    n->flags, ZEBRA_NEIGH_ACTIVE, false /*force*/);

	/* Delete this neighbor entry. */
	zebra_evpn_neigh_del(zevpn, n);

	/* see if the mac needs to be deleted as well */
	zebra_evpn_deref_ip2mac(zevpn, mac);

	return 0;
}

void zebra_evpn_gw_macip_del_for_evpn_hash(struct hash_bucket *bucket,
					   void *ctxt)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_if *zif = NULL;
	struct zebra_vxlan_vni *vni = NULL;
	struct interface *vlan_if = NULL;
	struct interface *vrr_if = NULL;
	struct interface *ifp;

	/* Add primary SVI MAC*/
	zevpn = (struct zebra_evpn *)bucket->data;

	/* Retain the GW MAC-IP if it is still enabled for this VNI. */
	if (advertise_gw_macip_enabled(zevpn)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI: %u GW-MACIP enabled, retain gw-macip", zevpn->vni);
		return;
	}

	ifp = zevpn->vxlan_if;
	if (!ifp) {
		/* SRv6 EVIs have no vxlan_if: the bridge is the SVI. */
		zebra_srv6_evpn_gw_macip_apply(zevpn);
		return;
	}
	zif = ifp->info;

	/* If down or not mapped to a bridge, we're done. */
	if (!if_is_operative(ifp) || !zif->brslave_info.br_if)
		return;

	vni = zebra_vxlan_if_vni_find(zif, zevpn->vni);
	if (!vni)
		return;

	vlan_if = zvni_map_to_svi(vni->access_vlan, zif->brslave_info.br_if);
	if (!vlan_if)
		return;

	/* Del primary MAC-IP */
	zebra_evpn_del_macip_for_intf(vlan_if, zevpn);

	/* Re-advertise it as an SVI route, if enabled. */
	if (advertise_svi_macip_enabled(zevpn))
		zebra_evpn_add_macip_for_intf(vlan_if, zevpn);

	/* Del VRR MAC-IP - if any*/
	vrr_if = zebra_get_vrr_intf_for_svi(vlan_if);
	if (vrr_if)
		zebra_evpn_del_macip_for_intf(vrr_if, zevpn);

	return;
}

void zebra_evpn_gw_macip_add_for_evpn_hash(struct hash_bucket *bucket,
					   void *ctxt)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_if *zif = NULL;
	struct interface *vlan_if = NULL;
	struct interface *vrr_if = NULL;
	struct interface *ifp = NULL;
	struct zebra_vxlan_vni *vni = NULL;

	zevpn = (struct zebra_evpn *)bucket->data;

	ifp = zevpn->vxlan_if;
	if (!ifp) {
		/*
		 * SRv6 EVIs have no vxlan_if - the bridge itself is the SVI.
		 * Re-run the SRv6 gw/svi-macip registration here so a
		 * knob toggle that arrives *after* the EVI already realized
		 * (and already has a local gw/SVI MAC+IP sitting unsent)
		 * actually gets (re-)evaluated against the new knob state
		 * and sent to bgpd - zebra_evpn_neigh_gw_macip_add() itself
		 * re-checks advertise_svi_macip_enabled()/
		 * advertise_gw_macip_enabled() on every call, so simply
		 * re-invoking the add path here is sufficient; it's a no-op
		 * if the entry was already correctly sent.
		 */
		zebra_srv6_evpn_gw_macip_apply(zevpn);
		return;
	}
	zif = ifp->info;

	/* If down or not mapped to a bridge, we're done. */
	if (!if_is_operative(ifp) || !zif->brslave_info.br_if)
		return;
	vni = zebra_vxlan_if_vni_find(zif, zevpn->vni);
	if (!vni)
		return;

	vlan_if = zvni_map_to_svi(vni->access_vlan, zif->brslave_info.br_if);
	if (!vlan_if)
		return;

	/* Add primary SVI MAC-IP */
	if (advertise_svi_macip_enabled(zevpn)
	    || advertise_gw_macip_enabled(zevpn))
		zebra_evpn_add_macip_for_intf(vlan_if, zevpn);

	if (advertise_gw_macip_enabled(zevpn)) {
		/* Add VRR MAC-IP - if any*/
		vrr_if = zebra_get_vrr_intf_for_svi(vlan_if);
		if (vrr_if)
			zebra_evpn_add_macip_for_intf(vrr_if, zevpn);
	}

	return;
}

void zebra_evpn_svi_macip_del_for_evpn_hash(struct hash_bucket *bucket,
					    void *ctxt)
{
	struct zebra_evpn *zevpn = NULL;
	struct zebra_if *zif = NULL;
	struct interface *vlan_if = NULL;
	struct zebra_vxlan_vni *vni = NULL;
	struct interface *ifp;

	/* Add primary SVI MAC*/
	zevpn = (struct zebra_evpn *)bucket->data;
	if (!zevpn)
		return;
	if (advertise_svi_macip_enabled(zevpn)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI: %u SVI-MACIP enabled, retain svi-macip",
				   zevpn->vni);
		return;
	}
	/* Retain the GW MAC-IP if it is still enabled */
	if (advertise_gw_macip_enabled(zevpn)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI: %u GW-MACIP enabled, retain gw-macip", zevpn->vni);
		return;
	}

	ifp = zevpn->vxlan_if;
	if (!ifp)
		return;
	zif = ifp->info;

	/* If down or not mapped to a bridge, we're done. */
	if (!if_is_operative(ifp) || !zif->brslave_info.br_if)
		return;

	vni = zebra_vxlan_if_vni_find(zif, zevpn->vni);
	if (!vni)
		return;

	vlan_if = zvni_map_to_svi(vni->access_vlan, zif->brslave_info.br_if);
	if (!vlan_if)
		return;

	/* Del primary MAC-IP */
	zebra_evpn_del_macip_for_intf(vlan_if, zevpn);

	return;
}

/* Callback for per-NS ifp walk */
static int zebra_evpn_map_vlan_ns(struct interface *tmp_if, void *_in_param)
{
	bool found = false;
	struct interface *br_if;
	struct zebra_evpn *zevpn;
	struct zebra_if *zif;
	struct zebra_from_svi_param *in_param = _in_param;
	vni_t vni_id = 0;

	assert(in_param);

	br_if = in_param->br_if;
	assert(br_if);
	zif = in_param->zif;
	assert(zif);

	/*
	 * See if this interface (or interface plus VLAN Id) maps to a
	 * VxLAN
	 */
	/* TODO: Optimize with a hash. */
	zif = tmp_if->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;
	if (!if_is_operative(tmp_if))
		goto done;

	if (zif->brslave_info.br_if != br_if)
		goto done;

	vni_id = zebra_vxlan_if_access_vlan_vni_find(zif, br_if);
	if (vni_id)
		found = true;

done:
	if (!found)
		return NS_WALK_CONTINUE;

	zevpn = zebra_evpn_lookup(vni_id);
	in_param->zevpn = zevpn;
	return NS_WALK_STOP;
}

/*
 * Map port or (port, VLAN) to an EVPN. This is invoked upon getting MAC
 * notifications, to see if they are of interest.
 */
struct zebra_evpn *zebra_evpn_map_vlan(struct interface *ifp,
				       struct interface *br_if, vlanid_t vid)
{
	struct zebra_if *zif;
	struct zebra_from_svi_param in_param = {};
	vni_t vni_id = 0;

	/* Determine if bridge is VLAN-aware or not */
	zif = br_if->info;
	assert(zif);

	/* Special case for vlan */
	if (IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zif)) {
		vni_id = zebra_l2_bridge_if_vni_find(zif, vid);
		if (vni_id)
			return zebra_evpn_lookup(vni_id);

		/* SRv6 L2 EVPN: a vlan-aware bridge with no vxlan device has no
		 * vxlan-derived VLAN->VNI entry; map (bridge, vlan) -> SRv6 EVI
		 * directly before giving up.
		 */
		vni_id = zebra_srv6_evi_vni_by_bridge_vlan(br_if, vid);
		if (vni_id)
			return zebra_evpn_lookup(vni_id);

		/* Don't scan all interfaces: the ns walk below only resolves the
		 * VNI for vlan-unaware bridges (zebra_vxlan_if_access_vlan_vni_find
		 * takes no VLAN id).
		 */
		return NULL;
	}

	/* SRv6 L2 EVPN: no vxlan device, so no vxlan-derived bridge VLAN->VNI
	 * entry.  Map (bridge, vlan) -> SRv6 EVI directly.
	 */
	vni_id = zebra_srv6_evi_vni_by_bridge_vlan(br_if, vid);
	if (vni_id)
		return zebra_evpn_lookup(vni_id);

	in_param.vid = vid;
	in_param.br_if = br_if;
	in_param.zif = zif;

	zebra_ns_ifp_walk_all(zebra_evpn_map_vlan_ns, &in_param);

	return in_param.zevpn;
}

/* Callback for from_svi ifp walker */
static int zebra_evpn_from_svi_ns(struct interface *tmp_if, void *_in_param)
{
	struct interface *br_if;
	struct zebra_evpn *zevpn;
	struct zebra_if *zif;
	struct zebra_if *br_zif;
	struct zebra_from_svi_param *in_param = _in_param;
	bool found = false;
	vni_t vni_id = 0;

	if (!in_param)
		return NS_WALK_STOP;

	br_if = in_param->br_if;
	zif = in_param->zif;
	assert(zif);
	br_zif = br_if->info;
	assert(br_zif);

	if (!tmp_if)
		goto done;
	zif = tmp_if->info;
	if (!zif || zif->zif_type != ZEBRA_IF_VXLAN)
		goto done;
	if (!if_is_operative(tmp_if))
		goto done;

	if (zif->brslave_info.br_if != br_if)
		goto done;

	vni_id = zebra_vxlan_if_access_vlan_vni_find(zif, br_if);
	if (vni_id)
		found = true;

done:
	if (!found)
		return NS_WALK_CONTINUE;

	zevpn = zebra_evpn_lookup(vni_id);
	in_param->zevpn = zevpn;
	return NS_WALK_STOP;
}

/* The EVPN instance of an SRv6 EVI whose bridge is br_if, if any. */
static struct zebra_evpn *zebra_evpn_from_srv6_bridge(struct interface *br_if)
{
	struct zebra_srv6_evi *evi = zebra_srv6_evi_find_by_bridge(br_if);

	if (evi)
		return zebra_evpn_lookup(evi->vni);

	return NULL;
}

/*
 * Map SVI and associated bridge to an EVPN. This is invoked upon getting
 * neighbor notifications, to see if they are of interest.
 */
struct zebra_evpn *zebra_evpn_from_svi(struct interface *ifp,
				       struct interface *br_if)
{
	struct zebra_if *zif;
	struct zebra_l2_bridge_vlan *bvlan;
	struct zebra_from_svi_param in_param = {};
	vni_t vni_id = 0;
	struct zebra_evpn *zevpn;
	struct zebra_l2info_vlan *vl;

	if (!br_if)
		return NULL;

	/* Make sure the linked interface is a bridge. */
	if (!IS_ZEBRA_IF_BRIDGE(br_if)) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: br_if NOT a bridge", __func__);
		return NULL;
	}

	/* Determine if bridge is VLAN-aware or not */
	zif = br_if->info;
	assert(zif);
	in_param.bridge_vlan_aware = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zif);
	in_param.vid = 0;

	/* Don't need to search in this case */
	if (in_param.bridge_vlan_aware) {
		if (!IS_ZEBRA_IF_VLAN(ifp)) {
			/* For SRv6 EVIs the bridge itself serves as the SVI
			 * (no VLAN sub-interface).  Continue to the SRv6
			 * EVI lookup below instead of returning NULL.
			 */
			return zebra_evpn_from_srv6_bridge(br_if);
		}

		zevpn = NULL;

		zif = ifp->info;
		assert(zif);
		vl = &zif->l2info.vl;
		in_param.vid = vl->vid;

		bvlan = zebra_l2_bridge_if_vlan_find(br_if->info, vl->vid);
		if (bvlan && bvlan->access_bd && bvlan->access_bd->vni) {
			vni_id = bvlan->access_bd->vni;
			zevpn = zebra_evpn_lookup(vni_id);
		}

		/* An SRv6 EVI has no VXLAN binding: its gateway VLAN device is
		 * matched to the EVI of the bridge by VLAN id.
		 */
		if (!zevpn) {
			zevpn = zebra_evpn_from_srv6_bridge(br_if);
			if (zevpn && zevpn->vid != vl->vid)
				zevpn = NULL;
		}

		return zevpn;
	}

	/* See if this interface (or interface plus VLAN Id) maps to a VxLAN:
	 * search all NSes
	 */
	in_param.br_if = br_if;
	in_param.zif = zif;
	zebra_ns_ifp_walk_all(zebra_evpn_from_svi_ns, &in_param);

	if (in_param.zevpn)
		return in_param.zevpn;

	/* No VxLAN interface found -- check if the bridge belongs to an
	 * SRv6 EVI (vlan-based or vlan-bundle service).  This covers ARP/ND
	 * events arriving on a pure SRv6 bridge that has no vxlan device, and
	 * also the VLAN-aware case where the bridge itself is the SVI.
	 */
	return zebra_evpn_from_srv6_bridge(br_if);
}

static int zvni_map_to_macvlan_ns(struct interface *tmp_if, void *_in_param)
{
	struct zebra_from_svi_param *in_param = _in_param;
	struct zebra_if *zif;

	assert(in_param);

	/* Identify corresponding VLAN interface. */

	/* Check oper status of the SVI. */
	if (!tmp_if || !if_is_operative(tmp_if))
		goto done;

	zif = tmp_if->info;
	if (!zif || zif->zif_type != ZEBRA_IF_MACVLAN)
		goto done;

	if (zif->link == in_param->svi_if) {
		in_param->ret_ifp = tmp_if;
		return NS_WALK_STOP;
	}

done:
	return NS_WALK_CONTINUE;
}

/* Map to MAC-VLAN interface corresponding to specified SVI interface.
 */
struct interface *zebra_evpn_map_to_macvlan(struct interface *br_if,
					    struct interface *svi_if)
{
	struct zebra_if *zif;
	struct zebra_from_svi_param in_param = {};

	/* Defensive check, caller expected to invoke only with valid bridge. */
	if (!br_if)
		return NULL;

	if (!svi_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("%s: svi_if is not passed.", __func__);
		return NULL;
	}

	/* Determine if bridge is VLAN-aware or not */
	zif = br_if->info;
	assert(zif);

	in_param.vid = 0;
	in_param.br_if = br_if;
	in_param.zif = NULL;
	in_param.svi_if = svi_if;

	/* Identify corresponding VLAN interface. */
	zebra_ns_ifp_walk_all(zvni_map_to_macvlan_ns, &in_param);
	return in_param.ret_ifp;
}

/*
 * Uninstall MAC hash entry - called upon access VLAN change.
 */
static void zebra_evpn_uninstall_mac_hash(struct hash_bucket *bucket,
					  void *ctxt)
{
	struct zebra_mac *mac;
	struct mac_walk_ctx *wctx = ctxt;
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	mac = (struct zebra_mac *)bucket->data;

	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE))
		return;

	/*
	 * Duplicate MAC updates are not installed while frozen (the kernel
	 * entry is not this one): leave it alone, like the install does.
	 */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_DUPLICATE) && zvrf && zvrf->dad_freeze)
		return;

	zebra_evpn_rem_mac_uninstall(wctx->zevpn, mac, false);
}

/*
 * Install MAC hash entry - called upon access VLAN change.
 */
static void zebra_evpn_install_mac_hash(struct hash_bucket *bucket, void *ctxt)
{
	struct zebra_mac *mac;
	struct mac_walk_ctx *wctx = ctxt;
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	mac = (struct zebra_mac *)bucket->data;

	if (!CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE))
		return;

	/* Duplicate MAC updates are not installed while frozen. */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_DUPLICATE) && zvrf && zvrf->dad_freeze)
		return;

	zebra_evpn_rem_mac_install(wctx->zevpn, mac, false);
}

/*
 * Uninstall remote MAC entries for this EVPN.
 */
void zebra_evpn_rem_mac_uninstall_all(struct zebra_evpn *zevpn)
{
	struct mac_walk_ctx wctx;

	if (!zevpn->mac_table)
		return;

	memset(&wctx, 0, sizeof(struct mac_walk_ctx));
	wctx.zevpn = zevpn;
	wctx.uninstall = 1;
	wctx.upd_client = 0;
	wctx.flags = ZEBRA_MAC_REMOTE;

	hash_iterate(zevpn->mac_table, zebra_evpn_uninstall_mac_hash, &wctx);
}

/*
 * Install remote MAC entries for this EVPN.
 */
void zebra_evpn_rem_mac_install_all(struct zebra_evpn *zevpn)
{
	struct mac_walk_ctx wctx;

	if (!zevpn->mac_table)
		return;

	memset(&wctx, 0, sizeof(struct mac_walk_ctx));
	wctx.zevpn = zevpn;
	wctx.uninstall = 0;
	wctx.upd_client = 0;
	wctx.flags = ZEBRA_MAC_REMOTE;

	hash_iterate(zevpn->mac_table, zebra_evpn_install_mac_hash, &wctx);
}

struct zebra_evpn_bridge_walk {
	const struct interface *br_if;
	bool install;
};

static void zebra_evpn_bridge_vlan_aware_walk(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn_bridge_walk *wctx = arg;
	struct zebra_evpn *zevpn = bucket->data;
	const struct zebra_if *zif;

	if (!zevpn->vxlan_if)
		return;

	zif = zevpn->vxlan_if->info;
	if (!zif || zif->brslave_info.br_if != wctx->br_if)
		return;

	if (wctx->install) {
		zebra_evpn_rem_mac_install_all(zevpn);
		zebra_evpn_rem_neigh_install_all(zevpn);
		zebra_evpn_vtep_vid_update(zevpn);
	} else {
		zebra_evpn_rem_mac_uninstall_all(zevpn);
		zebra_evpn_rem_neigh_uninstall_all(zevpn);
	}
}

/*
 * The VLAN filtering of the bridge `br_if` changes, and with it the access
 * VLAN the remote MACs and flood entries of its L2VNIs are installed with
 * (zebra_evpn_access_vid()), and the SVI their remote neighbors are
 * installed on (zevpn_map_to_svi(): the VLAN device or the bridge). Called
 * twice, around the bridge update:
 *
 * - `install` false, before the update: remove the remote MACs with the
 *   VLAN they were installed with, and the remote neighbors from the old
 *   SVI;
 * - `install` true, after the update: install the remote MACs again, and
 *   move the flood entries, with the new VLAN, and install the remote
 *   neighbors on the new SVI.
 */
void zebra_evpn_bridge_vlan_aware_change(const struct interface *br_if, bool install)
{
	struct zebra_evpn_bridge_walk wctx = { .br_if = br_if, .install = install };
	struct zebra_vrf *zvrf = zebra_vrf_get_evpn();

	if (!zvrf || !zvrf->evpn_table)
		return;

	hash_iterate(zvrf->evpn_table, zebra_evpn_bridge_vlan_aware_walk, &wctx);
}

/*
 * Read and populate local MACs and neighbors corresponding to this EVPN.
 */
void zebra_evpn_read_mac_neigh(struct zebra_evpn *zevpn, struct interface *ifp)
{
	struct zebra_ns *zns;
	struct zebra_vrf *zvrf;
	struct zebra_if *zif;
	struct interface *vlan_if;
	struct zebra_vxlan_vni *vni;
	struct interface *vrr_if;

	zif = ifp->info;
	vni = zebra_vxlan_if_vni_find(zif, zevpn->vni);
	zvrf = zebra_vrf_lookup_by_id(zevpn->vrf_id);
	if (!zvrf || !zvrf->zns)
		return;
	zns = zvrf->zns;

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug(
			"Reading MAC FDB and Neighbors for intf %s(%u) VNI %u master %u",
			ifp->name, ifp->ifindex, zevpn->vni,
			zif->brslave_info.bridge_ifindex);

	dplane_fdb_read_for_bridge(zns, ifp, zif->brslave_info.br_if, vni->access_vlan);
	/* We need to specifically read and retrieve the entry for BUM handling
	 * via multicast, if any.
	 */
	dplane_fdb_read_mcast_for_vni(zns, ifp, zevpn->vni);
	vlan_if = zvni_map_to_svi(vni->access_vlan, zif->brslave_info.br_if);
	if (vlan_if) {
		/* Add SVI MAC */
		zebra_evpn_acc_bd_svi_mac_add(vlan_if);

		/* Add SVI MAC-IP */
		if (advertise_svi_macip_enabled(zevpn)
		    || advertise_gw_macip_enabled(zevpn))
			zebra_evpn_add_macip_for_intf(vlan_if, zevpn);

		/* Add VRR MAC-IP - if any*/
		if (advertise_gw_macip_enabled(zevpn)) {
			vrr_if = zebra_get_vrr_intf_for_svi(vlan_if);
			if (vrr_if)
				zebra_evpn_add_macip_for_intf(vrr_if, zevpn);
		}

		dplane_neigh_read_for_vlan(zns, vlan_if);
	}
}

/*
 * Hash function for EVPN.
 */
unsigned int zebra_evpn_hash_keymake(const void *p)
{
	const struct zebra_evpn *zevpn = p;

	return (jhash_1word(zevpn->vni, 0));
}

/*
 * Compare 2 evpn hash entries.
 */
bool zebra_evpn_hash_cmp(const void *p1, const void *p2)
{
	const struct zebra_evpn *zevpn1 = p1;
	const struct zebra_evpn *zevpn2 = p2;

	return (zevpn1->vni == zevpn2->vni);
}

int zebra_evpn_list_cmp(void *p1, void *p2)
{
	const struct zebra_evpn *zevpn1 = p1;
	const struct zebra_evpn *zevpn2 = p2;

	if (zevpn1->vni == zevpn2->vni)
		return 0;
	return (zevpn1->vni < zevpn2->vni) ? -1 : 1;
}

/*
 * Callback to allocate VNI hash entry.
 */
void *zebra_evpn_alloc(void *p)
{
	const struct zebra_evpn *tmp_vni = p;
	struct zebra_evpn *zevpn;

	zevpn = XCALLOC(MTYPE_ZEVPN, sizeof(struct zebra_evpn));
	zevpn->vni = tmp_vni->vni;
	/* Default dataplane backend: VXLAN (unchanged behavior). SRv6 EVIs
	 * override this to &zevpn_dp_ops_srv6 (SRv6 L2 EVPN backend).
	 */
	zevpn->dp_ops = &zevpn_dp_ops_vxlan;
	return ((void *)zevpn);
}

/*
 * Look up EVPN hash entry.
 */
struct zebra_evpn *zebra_evpn_lookup(vni_t vni)
{
	struct zebra_vrf *zvrf;
	struct zebra_evpn tmp_vni;
	struct zebra_evpn *zevpn = NULL;

	zvrf = zebra_vrf_get_evpn();
	memset(&tmp_vni, 0, sizeof(tmp_vni));
	tmp_vni.vni = vni;
	zevpn = hash_lookup(zvrf->evpn_table, &tmp_vni);

	return zevpn;
}

/*
 * Add EVPN hash entry.
 */
struct zebra_evpn *zebra_evpn_add(vni_t vni)
{
	char buffer[80];
	struct zebra_vrf *zvrf;
	struct zebra_evpn tmp_zevpn;
	struct zebra_evpn *zevpn = NULL;

	zvrf = zebra_vrf_get_evpn();
	memset(&tmp_zevpn, 0, sizeof(tmp_zevpn));
	tmp_zevpn.vni = vni;
	zevpn = hash_get(zvrf->evpn_table, &tmp_zevpn, zebra_evpn_alloc);
	zevpn->flood_ctrl = VXLAN_FLOOD_INHERIT_GLOBAL;

	zebra_evpn_es_evi_init(zevpn);

	snprintf(buffer, sizeof(buffer), "Zebra EVPN MAC Table vni: %u", vni);
	/* Create hash table for MAC */
	zevpn->mac_table = zebra_mac_db_create(buffer);

	/* Create hash table for neighbors */
	zebra_neigh_db_init(zevpn->neigh_table);

	return zevpn;
}

/*
 * Delete EVPN hash entry.
 */
int zebra_evpn_del(struct zebra_evpn *zevpn)
{
	struct zebra_vrf *zvrf;
	struct zebra_evpn *tmp_zevpn;

	zvrf = zebra_vrf_get_evpn();

	zevpn->svi_if = NULL;

	/* Free the neighbor hash table. */
	zebra_neigh_db_fini(zevpn->neigh_table);

	/* Free the MAC hash table. */
	hash_clean_and_free(&zevpn->mac_table, NULL);

	/* Remove references to the zevpn in the MH databases */
	if (zevpn->vxlan_if)
		zebra_evpn_vxl_evpn_set(zevpn->vxlan_if->info, zevpn, false);
	zebra_evpn_es_evi_cleanup(zevpn);

	/* Free the EVPN hash entry and allocated memory. */
	tmp_zevpn = hash_release(zvrf->evpn_table, zevpn);
	XFREE(MTYPE_ZEVPN, tmp_zevpn);

	return 0;
}

/*
 * ZEBRA_VNI_ADD payload: the fixed VNI fields fit in ZEBRA_SMALL_PACKET_SIZE,
 * but an SRv6 EVI appends a locator name of up to SRV6_L2EVPN_LOCNAME_SIZE
 * bytes, so size the stream for both explicitly rather than relying on their
 * sum happening to exceed the worst case.
 */
#define ZEBRA_VNI_ADD_STREAM_SIZE (ZEBRA_SMALL_PACKET_SIZE + SRV6_L2EVPN_LOCNAME_SIZE)

/*
 * Inform BGP about local EVPN addition.
 */
int zebra_evpn_send_add_to_client(struct zebra_evpn *zevpn)
{
	struct zserv *client;
	struct stream *s;
	ifindex_t svi_index;
	struct ipaddr local_vtep_ip;
	int rc;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	svi_index = zevpn->svi_if ? zevpn->svi_if->ifindex : 0;

	s = stream_new(ZEBRA_VNI_ADD_STREAM_SIZE);

	zclient_create_header(s, ZEBRA_VNI_ADD, zebra_vrf_get_evpn_id());
	stream_putl(s, zevpn->vni);
	local_vtep_ip = zevpn->local_vtep_ip;
	if (IS_IPADDR_NONE(&local_vtep_ip)) {
		SET_IPADDR_V4(&local_vtep_ip);
		local_vtep_ip.ipaddr_v4.s_addr = INADDR_ANY;
	}
	stream_put_ipaddr(s, &local_vtep_ip);
	stream_put(s, &zevpn->vrf_id, sizeof(vrf_id_t)); /* tenant vrf */
	stream_put_in_addr(s, &zevpn->mcast_grp);
	stream_put(s, &svi_index, sizeof(ifindex_t));

	/*
	 * SRv6 L2 EVPN per-EVI service block (VXLAN-decoupled design).  Always
	 * appended; zeroed for VXLAN EVIs.  bgpd treats a zero DT2U/DT2M SID as
	 * "not an SRv6 EVI".  zebra owns SID allocation and sr6 resolution; bgpd
	 * installs + advertises.  Encoded as one unit via the shared codec so
	 * neither side counts bytes by hand (see zapi_srv6_l2_evi_encode()).
	 */
	{
		struct zapi_srv6_l2_evi evi_api = {};
		struct zebra_srv6_evi *evi = zebra_srv6_evi_lookup(zevpn->vni);

		if (evi) {
			if (evi->dt2u_sid_valid)
				evi_api.dt2u_sid = evi->dt2u_sid;
			if (evi->dt2m_sid_valid)
				evi_api.dt2m_sid = evi->dt2m_sid;
			/*
			 * Local decap l2dev is the EVI's dedicated, locally-owned
			 * decap interface - NOT the peer-keyed sr6/bum-sr6 that a
			 * find_on_bridge would return.  Both DT2U and DT2M decap
			 * inject into the bridge via this one flood-off interface;
			 * its lifetime tracks the local EVI config, so the reported
			 * oif is stable across peer advertise/withdraw/SID-change.
			 */
			evi_api.dt2u_oif = evi->local_decap_oif;
			evi_api.dt2m_oif = evi->local_decap_oif;
			evi_api.svc_type = (uint8_t)evi->svc_type;
			if (evi->locator[0]) {
				struct srv6_locator *loc = zebra_srv6_locator_lookup(evi->locator);

				strlcpy(evi_api.locator_name, evi->locator,
					sizeof(evi_api.locator_name));
				/*
				 * Per-EVI locator metadata lets bgpd encode the
				 * SRv6 L2 Service TLV (End.DT2U / End.DT2M) from
				 * the EVI's own locator, without requiring a
				 * BGP-instance locator.
				 */
				if (loc) {
					/* uSID if the locator carries the uSID
					 * flag (`behavior usid`) OR a uSID
					 * sid-format (`format usid-fNNNN`).
					 */
					bool loc_usid = CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID) ||
							(loc->sid_format &&
							 loc->sid_format->type ==
								 SRV6_SID_FORMAT_TYPE_USID);

					evi_api.loc_meta_valid = 1;
					evi_api.loc_block_len = loc->block_bits_length;
					evi_api.loc_node_len = loc->node_bits_length;
					evi_api.loc_func_len = loc->function_bits_length;
					evi_api.loc_arg_len = loc->argument_bits_length;
					evi_api.loc_is_usid = loc_usid ? 1 : 0;
				}
			}
		}
		zapi_srv6_l2_evi_encode(s, &evi_api);
	}

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send EVPN_ADD %u %pIA tenant vrf %s(%u) SVI index %u to %s", zevpn->vni,
			   &local_vtep_ip, vrf_id_to_name(zevpn->vrf_id), zevpn->vrf_id,
			   (zevpn->svi_if ? zevpn->svi_if->ifindex : 0),
			   zebra_route_string(client->proto));

	client->vniadd_cnt++;
	rc = zserv_send_message(client, s);

	if (!CHECK_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP)) {
		SET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
		/* once the EVPN is sent the ES-EVIs can also be replayed
		 * to BGP
		 */
		zebra_evpn_update_all_es(zevpn);
	}
	return rc;
}

/*
 * Inform BGP about local EVPN deletion.
 */
int zebra_evpn_send_del_to_client(struct zebra_evpn *zevpn)
{
	struct zserv *client;
	struct stream *s;

	client = zserv_find_client(ZEBRA_ROUTE_BGP, 0);
	/* BGP may not be running. */
	if (!client)
		return 0;

	if (CHECK_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP)) {
		UNSET_FLAG(zevpn->flags, ZEVPN_READY_FOR_BGP);
		/* the ES-EVIs must be removed from BGP before the EVPN is */
		zebra_evpn_update_all_es(zevpn);
	}

	s = stream_new(ZEBRA_SMALL_PACKET_SIZE);
	stream_reset(s);

	zclient_create_header(s, ZEBRA_VNI_DEL, zebra_vrf_get_evpn_id());
	stream_putl(s, zevpn->vni);

	/* Write packet size. */
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_VXLAN)
		zlog_debug("Send EVPN_DEL %u to %s", zevpn->vni,
			   zebra_route_string(client->proto));

	client->vnidel_cnt++;
	return zserv_send_message(client, s);
}

/*
 * See if remote VTEP matches with prefix.
 */
static int zebra_evpn_vtep_match(struct ipaddr *vtep_ip, struct zebra_vtep *zvtep)
{
	return ipaddr_is_same(vtep_ip, &zvtep->vtep_ip);
}

/*
 * Locate remote VTEP in EVPN hash table.
 */
struct zebra_vtep *zebra_evpn_vtep_find(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip)
{
	struct zebra_vtep *zvtep;

	if (!zevpn)
		return NULL;

	for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep->next) {
		if (zebra_evpn_vtep_match(vtep_ip, zvtep))
			break;
	}

	return zvtep;
}

/*
 * Add remote VTEP to EVPN hash table.
 */
struct zebra_vtep *zebra_evpn_vtep_add(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip,
				       int flood_control)

{
	struct zebra_vtep *zvtep;

	zvtep = XCALLOC(MTYPE_ZEVPN_VTEP, sizeof(struct zebra_vtep));

	zvtep->vtep_ip = *vtep_ip;
	zvtep->flood_control = flood_control;
	zvtep->gr_refresh_time = monotime(NULL);

	if (zevpn->vteps)
		zevpn->vteps->prev = zvtep;
	zvtep->next = zevpn->vteps;
	zevpn->vteps = zvtep;

	return zvtep;
}

/*
 * Remove remote VTEP from EVPN hash table.
 */
int zebra_evpn_vtep_del(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep)
{
	if (zvtep->next)
		zvtep->next->prev = zvtep->prev;
	if (zvtep->prev)
		zvtep->prev->next = zvtep->next;
	else
		zevpn->vteps = zvtep->next;

	zvtep->prev = zvtep->next = NULL;

	/*
	 * Release BUM sr6 interface if one was created for this remote VTEP.
	 * This handles the VTEP-DEL path (remote peer withdrawal / VNI delete).
	 */
	if (zvtep->has_bum_srv6_sid) {
		zebra_sr6_release(&zvtep->bum_srv6_sid, zvtep->sr6_bridge_ifindex, true);
		zvtep->has_bum_srv6_sid = false;
	}

	XFREE(MTYPE_ZEVPN_VTEP, zvtep);

	return 0;
}

/*
 * Delete all remote VTEPs for this EVPN (upon VNI delete). Also
 * uninstall from kernel if asked to.
 */
int zebra_evpn_vtep_del_all(struct zebra_evpn *zevpn, int uninstall, struct l2vni_walk_ctx *l2_wctx)
{
	struct zebra_vtep *zvtep, *zvtep_next;

	if (!zevpn)
		return -1;

	for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep_next) {
		zvtep_next = zvtep->next;
		/*
		 * Skip if we are doing stale cleanup, but this entry is not
		 * stale.
		 */
		if (l2_wctx && l2_wctx->gr_stale_cleanup) {
			if (zvtep->flood_control == VXLAN_FLOOD_HEAD_END_REPL) {
				/* Kernel HREP import is not an RT-3 refresh. Use the
				 * precise RT-3 time to avoid a same-second GR tie.
				 */
				if (timercmp(&zvtep->gr_imet_refresh_time,
					     &l2_wctx->gr_imet_cleanup_time, >))
					continue;
			} else if (zvtep->gr_refresh_time > l2_wctx->gr_cleanup_time) {
				continue;
			}
		}

		if (uninstall && (!l2_wctx || !l2_wctx->gr_stale_cleanup ||
				  zvtep->flood_control != VXLAN_FLOOD_DISABLED))
			zebra_evpn_vtep_uninstall(zevpn, zvtep, true);

		zebra_evpn_vtep_del(zevpn, zvtep);
	}

	return 0;
}

/*
 * Access VLAN to program the EVPN remote MACs (type-2) and flood list
 * (type-3) entries with: only meaningful when the vxlan interface is
 * enslaved to a VLAN-aware bridge, and 0 otherwise.
 */
vlanid_t zebra_evpn_access_vid(const struct zebra_evpn *zevpn)
{
	const struct zebra_if *zif, *br_zif;
	const struct zebra_vxlan_vni *vni;

	if (!zevpn->vxlan_if)
		return 0;

	zif = zevpn->vxlan_if->info;
	if (!zif || !zif->brslave_info.br_if)
		return 0;

	br_zif = (const struct zebra_if *)zif->brslave_info.br_if->info;
	if (!br_zif || !IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(br_zif))
		return 0;

	vni = zebra_vxlan_if_vni_find(zif, zevpn->vni);
	if (!vni)
		return 0;

	return vni->access_vlan;
}

/*
 * Remove the flood entry of a remote VTEP, with the VLAN it was installed
 * with.
 *
 * `vlan_move`: the entry is removed only to be installed again with
 * another access VLAN. The kernel vxlan FDB does not key the flood entries
 * by VLAN, so only the other dataplanes (FPM) get the removal: the kernel
 * keeps its entry and no BUM traffic to the remote VTEP is lost.
 */
static int zebra_evpn_vtep_remove(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep,
				  bool vlan_move)
{
	if (!zevpn->vxlan_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p couldn't be uninstalled - no intf", zevpn->vni,
				   zevpn);
		return -1;
	}

	/*
	 * A move leaves the kernel entry in place: keep the entry installed,
	 * so that its removal still reaches the kernel if installing it with
	 * the new VLAN fails.
	 */
	if (!vlan_move)
		UNSET_FLAG(zvtep->flags, ZEBRA_VTEP_INSTALLED);

	if (dplane_vtep_delete(zevpn->vxlan_if, &zvtep->vtep_ip, zevpn->vni, zvtep->vid,
			       vlan_move) == ZEBRA_DPLANE_REQUEST_FAILURE)
		return -1;

	return 0;
}

/*
 * Install remote VTEP into the kernel if the remote VTEP has asked
 * for head-end-replication, or remove the entry installed before if it
 * no longer does.
 *
 * An entry installed with another access VLAN is moved to the current one:
 * removed and installed again for the dataplanes keying the flood entries
 * by VLAN (FPM), left alone in the kernel.
 */
int zebra_evpn_vtep_install(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep)
{
	bool vlan_move;
	vlanid_t vid;

	if (!zevpn->vxlan_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u hash %p couldn't be installed - no intf", zevpn->vni,
				   zevpn);
		return -1;
	}

	if (!zebra_evpn_flooding_head_end(zevpn) ||
	    zvtep->flood_control != VXLAN_FLOOD_HEAD_END_REPL)
		return zebra_evpn_vtep_uninstall(zevpn, zvtep, false);

	vid = zebra_evpn_access_vid(zevpn);
	vlan_move = CHECK_FLAG(zvtep->flags, ZEBRA_VTEP_INSTALLED) && zvtep->vid != vid;
	if (vlan_move)
		zebra_evpn_vtep_remove(zevpn, zvtep, true);

	/*
	 * Keep the VLAN it was installed with if this fails, so that the
	 * move is tried again on the next update.
	 */
	if (dplane_vtep_add(zevpn->vxlan_if, &zvtep->vtep_ip, zevpn->vni, vid, vlan_move) ==
	    ZEBRA_DPLANE_REQUEST_FAILURE)
		return -1;

	zvtep->vid = vid;
	SET_FLAG(zvtep->flags, ZEBRA_VTEP_INSTALLED);

	return 0;
}

/*
 * Uninstall remote VTEP from the kernel, with the VLAN it was installed with.
 * Nothing to do when its flood entry is not installed, unless `force`: the
 * VTEP goes away, and the kernel may have an entry this zebra did not
 * install (left by a zebra not restarted gracefully), removed with the
 * current access VLAN then. The removal only reaches the FPM when the
 * kernel had such an entry (a failed kernel removal stops there), which
 * the FPM may then never have got from this zebra.
 */
int zebra_evpn_vtep_uninstall(struct zebra_evpn *zevpn, struct zebra_vtep *zvtep, bool force)
{
	if (!CHECK_FLAG(zvtep->flags, ZEBRA_VTEP_INSTALLED)) {
		if (!force)
			return 0;

		zvtep->vid = zebra_evpn_access_vid(zevpn);
	}

	return zebra_evpn_vtep_remove(zevpn, zvtep, false);
}

/*
 * Move the installed flood entries to the current access VLAN, after an
 * access VLAN or bridge change (a new bridge, or a VLAN filtering change of
 * the bridge). Only the entries whose VLAN changed are installed again: SVD
 * devices signal a VLAN change for every VNI on any VLAN to VNI mapping
 * update.
 */
void zebra_evpn_vtep_vid_update(struct zebra_evpn *zevpn)
{
	struct zebra_vtep *zvtep;
	vlanid_t vid = zebra_evpn_access_vid(zevpn);

	for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep->next) {
		if (!CHECK_FLAG(zvtep->flags, ZEBRA_VTEP_INSTALLED) || zvtep->vid == vid)
			continue;

		zebra_evpn_vtep_install(zevpn, zvtep);
	}
}

/*
 * Whether BUM is flooded with head-end replication on EVPN @zevpn: its own
 * mode if bgpd set one, the global one otherwise.
 */
bool zebra_evpn_flooding_head_end(const struct zebra_evpn *zevpn)
{
	if (zevpn->flood_ctrl == VXLAN_FLOOD_INHERIT_GLOBAL)
		return is_vxlan_flooding_head_end();

	return zevpn->flood_ctrl == VXLAN_FLOOD_HEAD_END_REPL;
}

/*
 * Install or uninstall flood entries in the kernel corresponding to
 * remote VTEPs. This is invoked upon change to BUM handling.
 */
void zebra_evpn_handle_flooding_remote_vteps(struct hash_bucket *bucket, void *args[])
{
	struct zebra_evpn *zevpn;
	struct zebra_vtep *zvtep;
	vni_t vni = *(vni_t *)args[0];

	zevpn = (struct zebra_evpn *)bucket->data;
	if (!zevpn)
		return;

	/* If this is a per-VNI flooding change, then check if this is the right VNI.
	 * Ignore if it's a global change.
	 */
	if (vni != VNI_MAX && zevpn->vni != vni)
		return;

	/* A global change does not apply to the VNIs with their own one. */
	if (vni == VNI_MAX && zevpn->flood_ctrl != VXLAN_FLOOD_INHERIT_GLOBAL)
		return;

	/* Installs or removes the flood entry depending on the flooding mode. */
	for (zvtep = zevpn->vteps; zvtep; zvtep = zvtep->next)
		zebra_evpn_vtep_install(zevpn, zvtep);
}

/*
 * Cleanup EVPN/VTEP and update kernel
 */
void zebra_evpn_cleanup_all(struct hash_bucket *bucket, void *arg)
{
	struct zebra_evpn *zevpn = NULL;

	zevpn = (struct zebra_evpn *)bucket->data;

	/* Free up all neighbors and MACs, if any. */
	zebra_evpn_neigh_del_all(zevpn, 1, 0, DEL_ALL_NEIGH, NULL);
	zebra_evpn_mac_del_all(zevpn, 1, 0, DEL_ALL_MAC, NULL);

	/* Free up all remote VTEPs, if any. */
	zebra_evpn_vtep_del_all(zevpn, 1, NULL);

	/* Delete the hash entry. */
	zebra_evpn_del(zevpn);
}

static void zebra_evpn_process_sync_macip_add(struct zebra_evpn *zevpn,
					      const struct ethaddr *macaddr,
					      uint16_t ipa_len,
					      const struct ipaddr *ipaddr,
					      uint8_t flags, uint32_t seq,
					      const esi_t *esi)
{
	char ipbuf[INET6_ADDRSTRLEN];
	bool sticky;
	bool remote_gw;
	struct zebra_neigh *n = NULL;
	struct zebra_mac *mac = NULL;

	sticky = !!CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
	remote_gw = !!CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_GW);
	/* if sticky or remote-gw ignore updates from the peer */
	if (sticky || remote_gw) {
		if (IS_ZEBRA_DEBUG_VXLAN || IS_ZEBRA_DEBUG_EVPN_MH_NEIGH
		    || IS_ZEBRA_DEBUG_EVPN_MH_MAC)
			zlog_debug(
				"Ignore sync-macip vni %u mac %pEA%s%s%s%s",
				zevpn->vni,
				macaddr,
				ipa_len ? " IP " : "",
				ipa_len ? ipaddr2str(ipaddr, ipbuf, sizeof(ipbuf)) : "",
				sticky ? " sticky" : "",
				remote_gw ? " remote_gw" : "");
		return;
	}

	if (!ipa_len) {
		/* MAC update */
		(void)zebra_evpn_proc_sync_mac_update(zevpn, macaddr, ipa_len,
						      ipaddr, flags, seq, esi);
	} else {
		/* MAC-IP update */
		mac = zebra_evpn_mac_lookup(zevpn, macaddr);
		if (!mac) {
			mac = zebra_evpn_proc_sync_mac_update(zevpn, macaddr,
							      ipa_len, ipaddr, flags, seq, esi);
		}
		if (!mac)
			return;

		n = zebra_evpn_neigh_lookup(zevpn, ipaddr);
		if (n && !zebra_evpn_neigh_is_bgp_seq_ok(zevpn, n, macaddr, seq, true))
			return;

		zebra_evpn_proc_sync_neigh_update(zevpn, n, ipa_len, ipaddr,
						  flags, seq, esi, mac);
	}
}

/************************** remote mac-ip handling **************************/
/* Process a remote MACIP add from BGP. */
void zebra_evpn_rem_macip_add(vni_t vni, const struct ethaddr *macaddr, uint16_t ipa_len,
			      const struct ipaddr *ipaddr, uint8_t flags, uint32_t seq,
			      struct ipaddr *vtep_ip, const esi_t *esi,
			      const struct in6_addr *srv6_sid)
{
	struct zebra_evpn *zevpn;
	struct zebra_vtep *zvtep;
	struct zebra_mac *mac = NULL;
	struct interface *ifp = NULL;
	struct zebra_if *zif = NULL;
	struct zebra_vrf *zvrf;

	/* Locate EVPN hash entry - expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Unknown VNI %u upon remote MACIP ADD", vni);
		return;
	}

	ifp = zevpn->vxlan_if;
	if (ifp)
		zif = ifp->info;

	if (zevpn->dp_ops == &zevpn_dp_ops_srv6) {
		/* SRv6 EVI: anchored on a vlan-aware bridge, no vxlan device.
		 * Require bridge_if instead of vxlan_if; MAC egress is the sr6
		 * derived from the route's SRv6 SID (handled in the SRv6
		 * backend mac_install).
		 */
		if (!zevpn->bridge_if) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug("Ignoring remote MACIP ADD VNI %u, SRv6 EVI has no bridge",
					   vni);
			return;
		}
	} else if (!ifp || !if_is_operative(ifp) || !zif || !zif->brslave_info.br_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Ignoring remote MACIP ADD VNI %u, invalid interface state or info",
				vni);
		return;
	}

	/* Type-2 routes from another PE can be interpreted as remote or
	 * SYNC based on the destination ES -
	 * SYNC - if ES is local
	 * REMOTE - if ES is not local
	 */
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_SYNC_PATH)) {
		struct zebra_evpn_es *es;

		es = zebra_evpn_es_find(esi);
		if (es && CHECK_FLAG(es->flags, ZEBRA_EVPNES_READY_FOR_BGP)) {
			zebra_evpn_process_sync_macip_add(zevpn, macaddr,
							  ipa_len, ipaddr, flags, seq, esi);
		} else {
			if (IS_ZEBRA_DEBUG_EVPN_MH_ES) {
				char esi_str[ESI_STR_LEN];

				esi_to_str(esi, esi_str, sizeof(esi_str));
				zlog_debug("Ignore sync-macip add; ES %s is not ready", esi_str);
			}
		}

		return;
	}

	/* The remote VTEP specified should normally exist, but it is
	 * possible that when peering comes up, peer may advertise MACIP
	 * routes before advertising type-3 routes.
	 */
	/* SRv6 EVIs have no VTEP/HER (BUM rides bum-sr6); the VTEP install path
	 * would deref the (null) vxlan_if, so skip it for the SRv6 backend.
	 */
	if (zevpn->dp_ops != &zevpn_dp_ops_srv6 && !ipaddr_is_zero(vtep_ip)) {
		zvtep = zebra_evpn_vtep_find(zevpn, vtep_ip);
		if (!zvtep) {
			zvtep = zebra_evpn_vtep_add(zevpn, vtep_ip, VXLAN_FLOOD_DISABLED);
			if (!zvtep) {
				flog_err(
					EC_ZEBRA_VTEP_ADD_FAILED,
					"Failed to add remote VTEP, VNI %u zevpn %p upon remote MACIP ADD",
					vni, zevpn);
				return;
			}

			zebra_evpn_vtep_install(zevpn, zvtep);
		} else {
			zvtep->gr_refresh_time = monotime(NULL);
		}
	}

	zvrf = zebra_vrf_get_evpn();
	if (!zvrf)
		return;

	if (!ipa_len) {
		/* MAC-only update */
		zebra_evpn_mac_remote_macip_add(zevpn, zvrf, macaddr, vtep_ip, flags, seq, esi,
						srv6_sid);

		/*
		 * Record that a MAC-only route owns this MAC, so a later MAC+IP
		 * withdrawal does not take it away (see rem_macip_del()).
		 */
		if (zevpn->dp_ops == &zevpn_dp_ops_srv6) {
			mac = zebra_evpn_mac_lookup(zevpn, macaddr);
			if (mac && CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE))
				SET_FLAG(mac->flags, ZEBRA_MAC_SRV6_MAC_ONLY);
		}
	} else {
		/* MAC-IP update. For an SRv6 EVI install the MAC first (with its
		 * SRv6 SID if present), then the neighbor entry on the
		 * SVI/bridge. A VXLAN EVI keeps its existing behavior: the MAC
		 * is only created as an auto MAC below, owned by the neighbor,
		 * so it goes away with the neighbor.
		 */
		if (zevpn->dp_ops == &zevpn_dp_ops_srv6)
			zebra_evpn_mac_remote_macip_add(zevpn, zvrf, macaddr, vtep_ip, flags,
							seq, esi, srv6_sid);

		mac = zebra_evpn_mac_lookup(zevpn, macaddr);
		if (!mac) {
			mac = zebra_evpn_mac_add_auto(zevpn, macaddr);

			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug(
					"Neigh %pIA: MAC %pEA not found, Auto MAC created",
					ipaddr, macaddr);
		}

		zebra_evpn_neigh_remote_macip_add(zevpn, zvrf, ipaddr, mac,
						  vtep_ip, flags, seq);
	}
}

/* The SVI address that is the given IP, if advertise-svi-ip advertises it.
 * advertise-default-gw is left out: several VTEPs can own a gateway IP.
 */
struct connected *zebra_evpn_svi_ip_lookup(struct zebra_evpn *zevpn, const struct ipaddr *ip)
{
	struct interface *vlan_if;
	struct connected *c;

	if (!advertise_svi_macip_enabled(zevpn) || advertise_gw_macip_enabled(zevpn))
		return NULL;

	vlan_if = zevpn_map_to_svi(zevpn, true);
	if (!vlan_if)
		return NULL;

	frr_each (if_connected, vlan_if->connected, c) {
		struct ipaddr addr = {};

		if (!CHECK_FLAG(c->conf, ZEBRA_IFC_REAL))
			continue;

		if (c->address->family == AF_INET)
			ipaddr_set_v4(&addr, c->address->u.prefix4);
		else if (c->address->family == AF_INET6)
			ipaddr_set_v6(&addr, &c->address->u.prefix6);
		else
			continue;

		if (ipaddr_is_same(&addr, ip))
			return c;
	}

	return NULL;
}

/* Process a remote MACIP delete from BGP. */
void zebra_evpn_rem_macip_del(vni_t vni, const struct ethaddr *macaddr, uint16_t ipa_len,
			      const struct ipaddr *ipaddr, struct ipaddr *vtep_ip)
{
	struct zebra_evpn *zevpn;
	struct zebra_mac *mac = NULL;
	struct zebra_neigh *n = NULL;
	struct connected *c;
	struct interface *ifp = NULL;
	struct zebra_if *zif = NULL;
	struct zebra_ns *zns;
	struct zebra_vxlan_vni *vnip;
	struct zebra_vrf *zvrf;
	char buf1[INET6_ADDRSTRLEN];

	if (!macaddr) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("NULL MAC address provided for remote MACIP DEL VNI %u", vni);
		return;
	}

	/* Locate EVPN hash entry - expected to exist. */
	zevpn = zebra_evpn_lookup(vni);
	if (!zevpn) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("Unknown VNI %u upon remote MACIP DEL", vni);
		return;
	}

	/*
	 * SRv6 EVI (no vxlan device): handle the remote MAC/neigh withdraw here.
	 * The VXLAN path below early-returns on a NULL vxlan_if, so without this
	 * the remote MAC is never deleted and its peer-facing sr6 leaks (the
	 * sr6 reference is returned by zebra_evpn_mac_del's terminal release
	 * path). SRv6 L2 EVPN Type-2 routes can carry a host IP (symmetric IRB),
	 * so the neigh must be uninstalled first - otherwise it keeps a
	 * reference on the MAC (remote_neigh_count() stays non-zero) and the
	 * MAC/sr6 FDB entry is never uninstalled either.
	 */
	if (zevpn->dp_ops == &zevpn_dp_ops_srv6) {
		mac = zebra_evpn_mac_lookup(zevpn, macaddr);

		/*
		 * MAC+IP withdrawal: remove the neighbor, but leave the MAC alone
		 * while a MAC-only route owns it.  BGP does not resend that
		 * unchanged route when only the IP goes away, so deleting the MAC
		 * here would break the host's remaining L2 traffic.  A MAC that
		 * only existed because of this neighbor (an auto MAC) is already
		 * dropped by zebra_evpn_neigh_remote_uninstall(), as in the VXLAN
		 * path.  A MAC installed by the MAC+IP route itself, with no
		 * MAC-only route behind it, is removed here once its last neighbor
		 * is gone, so it does not stay in the FDB.
		 */
		if (ipa_len) {
			n = zebra_evpn_neigh_lookup(zevpn, ipaddr);
			if (n && mac && CHECK_FLAG(n->flags, ZEBRA_NEIGH_REMOTE)) {
				zvrf = zebra_vrf_get_evpn();
				if (zvrf)
					zebra_evpn_neigh_remote_uninstall(zevpn, zvrf, n, mac,
									  ipaddr);

				/* The uninstall can free an auto MAC; look it up again. */
				mac = zebra_evpn_mac_lookup(zevpn, macaddr);
				if (mac && CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE) &&
				    !CHECK_FLAG(mac->flags, ZEBRA_MAC_SRV6_MAC_ONLY) &&
				    list_isempty(mac->neigh_list))
					zebra_evpn_rem_mac_del(zevpn, mac);
			}
			return;
		}

		/*
		 * MAC-only withdrawal.  If neighbors still reference the MAC it
		 * is kept as an auto MAC and removed when the last one goes.
		 */
		if (mac)
			UNSET_FLAG(mac->flags, ZEBRA_MAC_SRV6_MAC_ONLY);
		if (mac && CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE))
			zebra_evpn_rem_mac_del(zevpn, mac);
		return;
	}

	ifp = zevpn->vxlan_if;
	if (ifp)
		zif = ifp->info;
	if (!ifp || !if_is_operative(ifp) || !zif || !zif->brslave_info.br_if) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Ignoring remote MACIP DEL VNI %u, invalid interface state or info",
				vni);
		return;
	}
	zns = zebra_ns_lookup(NS_DEFAULT);
	vnip = zebra_vxlan_if_vni_find(zif, vni);
	if (!vnip) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug("VNI %u not in interface upon remote MACIP DEL", vni);
		return;
	}

	mac = zebra_evpn_mac_lookup(zevpn, macaddr);
	if (ipa_len)
		n = zebra_evpn_neigh_lookup(zevpn, ipaddr);

	if (n && !mac) {
		zlog_warn(
			"Failed to locate MAC %pEA for Neigh %pIA VNI %u upon remote MACIP DEL",
			macaddr, ipaddr, vni);
		return;
	}

	/* If the remote mac or neighbor doesn't exist there is nothing
	 * more to do. Otherwise, uninstall the entry and then remove it.
	 */
	if (!mac && !n) {
		if (IS_ZEBRA_DEBUG_VXLAN)
			zlog_debug(
				"Failed to locate MAC %pEA & Neigh %pIA VNI %u upon remote MACIP DEL",
				macaddr, ipaddr, vni);
		return;
	}

	zvrf = zevpn->vxlan_if->vrf->info;

	/* Ignore the delete if this mac is a gateway mac-ip */
	if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)
	    && CHECK_FLAG(mac->flags, ZEBRA_MAC_DEF_GW)) {
		zlog_warn(
			"Ignore remote MACIP DEL VNI %u MAC %pEA%s%s as MAC is already configured as gateway MAC",
			vni, macaddr,
			ipa_len ? " IP " : "",
			ipa_len ? ipaddr2str(ipaddr, buf1, sizeof(buf1)) : "");
		return;
	}

	/* Uninstall remote neighbor or MAC. */
	if (n) {
		zebra_evpn_neigh_remote_uninstall(zevpn, zvrf, n, mac, ipaddr);

		/* The remote route had displaced that of our SVI IP in bgpd */
		c = zebra_evpn_svi_ip_lookup(zevpn, ipaddr);
		if (c && !zebra_evpn_neigh_lookup(zevpn, ipaddr))
			zebra_vxlan_add_del_gw_macip(c->ifp, c->address, 1);
	} else {
		/* DAD: when MAC is freeze state as remote learn event,
		 * remote mac-ip delete event is received will result in freeze
		 * entry removal, first fetch kernel for the same entry present
		 * as LOCAL and reachable, avoid deleting this entry instead
		 * use kerenel local entry to update during unfreeze time.
		 */
		if (zvrf->dad_freeze
		    && CHECK_FLAG(mac->flags, ZEBRA_MAC_DUPLICATE)
		    && CHECK_FLAG(mac->flags, ZEBRA_MAC_REMOTE)) {
			if (IS_ZEBRA_DEBUG_VXLAN)
				zlog_debug(
					"%s: MAC %pEA (flags 0x%x) is remote and duplicate, read kernel for local entry",
					__func__, macaddr, mac->flags);
			dplane_fdb_read_specific_mac(zns, zif->brslave_info.br_if, macaddr,
						     vnip->access_vlan);
		}

		if (CHECK_FLAG(mac->flags, ZEBRA_MAC_LOCAL)) {
			if (!ipa_len)
				zebra_evpn_sync_mac_del(mac);
		} else if (CHECK_FLAG(mac->flags, ZEBRA_NEIGH_REMOTE)) {
			zebra_evpn_rem_mac_del(zevpn, mac);
		}
	}
}

/************************** EVPN BGP config management ************************/
void zebra_evpn_cfg_cleanup(struct hash_bucket *bucket, void *ctxt)
{
	struct zebra_evpn *zevpn = NULL;
	struct l2vni_walk_ctx *wctx = ctxt;

	zevpn = (struct zebra_evpn *)bucket->data;

	if (!wctx->gr_stale_cleanup) {
		zevpn->advertise_gw_macip = 0;
		zevpn->advertise_svi_macip = 0;
		zevpn->advertise_subnet = 0;
		zevpn->flood_ctrl = VXLAN_FLOOD_INHERIT_GLOBAL;
	}

	zebra_evpn_neigh_del_all(zevpn, 1, 0, DEL_REMOTE_NEIGH, wctx);
	zebra_evpn_mac_del_all(zevpn, 1, 0, DEL_REMOTE_MAC | DEL_REMOTE_MAC_FROM_VTEP, wctx);
	zebra_evpn_vtep_del_all(zevpn, 1, wctx);
}
