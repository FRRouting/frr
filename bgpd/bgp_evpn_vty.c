// SPDX-License-Identifier: GPL-2.0-or-later
/* Ethernet-VPN Packet and vty Processing File
 * Copyright (C) 2017 6WIND
 *
 * This file is part of FRRouting
 */

#include <zebra.h>
#include "command.h"
#include "prefix.h"
#include "lib/json.h"
#include "lib/printfrr.h"
#include "lib/vxlan.h"
#include "stream.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_vpn.h"
#include "bgpd/bgp_evpn_vty.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_vpws.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_debug.h"
#include "lib/srv6.h"
#include "termtable.h"

#define SHOW_DISPLAY_STANDARD 0
#define SHOW_DISPLAY_TAGS 1
#define SHOW_DISPLAY_OVERLAY 2
#define VNI_STR_LEN 32

/*
 * Context for VNI hash walk - used by callbacks.
 */
struct vni_walk_ctx {
	struct bgp *bgp;
	struct vty *vty;
	struct ipaddr vtep_ip;
	json_object *json;
	int detail;
	int type;
	bool mac_table;
};

int argv_find_and_parse_oly_idx(struct cmd_token **argv, int argc, int *oly_idx,
				enum overlay_index_type *oly)
{
	*oly = OVERLAY_INDEX_TYPE_NONE;
	if (argv_find(argv, argc, "gateway-ip", oly_idx))
		*oly = OVERLAY_INDEX_GATEWAY_IP;
	return 1;
}

/*
 * Decode a route-target extended community into its display form.
 * Returns false if the value is not a displayable route-target.
 */
static bool evpn_format_rt(const struct ecommunity_val *rt, char *rt_buf, size_t rt_buf_size)
{
	const uint8_t *pnt;
	uint8_t type, sub_type;

	pnt = (const uint8_t *)&rt->val;
	type = *pnt++;
	sub_type = *pnt++;
	if (sub_type != ECOMMUNITY_ROUTE_TARGET)
		return false;

	switch (type) {
	case ECOMMUNITY_ENCODE_AS: {
		uint16_t as;
		uint32_t val;

		pnt = ptr_get_be16(pnt, &as);
		ptr_get_be32(pnt, &val);

		snprintfrr(rt_buf, rt_buf_size, "%u:%u", as, val);
		break;
	}

	case ECOMMUNITY_ENCODE_IP: {
		struct in_addr ip;
		uint16_t val;

		memcpy(&ip, pnt, sizeof(ip));
		pnt += sizeof(ip);
		ptr_get_be16(pnt, &val);

		snprintfrr(rt_buf, rt_buf_size, "%pI4:%u", &ip, val);
		break;
	}

	case ECOMMUNITY_ENCODE_AS4: {
		uint32_t as;
		uint16_t val;

		pnt = ptr_get_be32(pnt, &as);
		ptr_get_be16(pnt, &val);

		snprintfrr(rt_buf, rt_buf_size, "%u:%u", as, val);
		break;
	}

	default:
		return false;
	}

	return true;
}

/* Display the list of VRFs importing routes matching one route-target,
 * with the route-target already rendered into rt_buf by the caller.
 */
static void display_import_rt_vrfs(struct vty *vty, struct list *vrfs, const char *rt_buf,
				   json_object *json)
{
	struct listnode *node, *nnode;
	struct bgp *tmp_bgp_vrf = NULL;
	json_object *json_rt = NULL;
	json_object *json_vrfs = NULL;

	if (json) {
		json_rt = json_object_new_object();
		json_vrfs = json_object_new_array();
		json_object_string_add(json_rt, "rt", rt_buf);
	} else {
		vty_out(vty, "Route-target: %s", rt_buf);
		vty_out(vty, "\nList of VRFs importing routes with this route-target:\n");
	}

	for (ALL_LIST_ELEMENTS(vrfs, node, nnode, tmp_bgp_vrf)) {
		if (json)
			json_object_array_add(json_vrfs, json_object_new_string(vrf_id_to_name(
								 tmp_bgp_vrf->vrf_id)));
		else
			vty_out(vty, "  %s\n", vrf_id_to_name(tmp_bgp_vrf->vrf_id));
	}

	if (json) {
		json_object_object_add(json_rt, "vrfs", json_vrfs);
		json_object_object_add(json, rt_buf, json_rt);
	}
}

/* Display one fully-qualified VRF (L3VNI) import route-target and the VRFs
 * importing routes that match it.
 */
static void display_vrf_import_rt(struct vty *vty, struct bgp_evpn_vrf_fq_irt_node *irt,
				  json_object *json)
{
	char rt_buf[RT_ADDRSTRLEN];

	if (!evpn_format_rt(&irt->rt, rt_buf, sizeof(rt_buf)))
		return;

	display_import_rt_vrfs(vty, irt->vrfs, rt_buf, json);
}

/* Display one wildcard VRF (L3VNI) import route-target (matched on local-admin
 * only) and the VRFs importing routes that match it.
 */
static void display_vrf_wildcard_import_rt(struct vty *vty,
					   struct bgp_evpn_vrf_wildcard_irt_node *irt,
					   json_object *json)
{
	char rt_buf[RT_ADDRSTRLEN];

	bgp_evpn_format_wildcard_rt_local_admin(rt_buf, sizeof(rt_buf), irt->local_admin_nbo);

	display_import_rt_vrfs(vty, irt->vrfs, rt_buf, json);
}

/* Display the list of VNIs importing routes matching one route-target,
 * with the route-target already rendered into rt_buf by the caller.
 */
static void display_import_rt_l2vnis(struct vty *vty, struct list *vnis, const char *rt_buf,
				     json_object *json)
{
	struct listnode *node, *nnode;
	struct bgpevpn *tmp_vpn;
	json_object *json_rt = NULL;
	json_object *json_vnis = NULL;

	if (json) {
		json_rt = json_object_new_object();
		json_vnis = json_object_new_array();
		json_object_string_add(json_rt, "rt", rt_buf);
	} else {
		vty_out(vty, "Route-target: %s", rt_buf);
		vty_out(vty, "\nList of VNIs importing routes with this route-target:\n");
	}

	for (ALL_LIST_ELEMENTS(vnis, node, nnode, tmp_vpn)) {
		if (json)
			json_object_array_add(json_vnis, json_object_new_int(tmp_vpn->vni));
		else
			vty_out(vty, "  %u\n", tmp_vpn->vni);
	}

	if (json) {
		json_object_object_add(json_rt, "vnis", json_vnis);
		json_object_object_add(json, rt_buf, json_rt);
	}
}

/* Display one fully-qualified L2VNI import route-target and the VNIs importing
 * routes that match it.
 */
static void display_l2vni_import_rt(struct vty *vty, struct bgp_evpn_l2vni_fq_irt_node *irt,
				    json_object *json)
{
	char rt_buf[RT_ADDRSTRLEN];

	if (!evpn_format_rt(&irt->rt, rt_buf, sizeof(rt_buf)))
		return;

	display_import_rt_l2vnis(vty, irt->vnis, rt_buf, json);
}

/* Display one wildcard L2VNI import route-target (matched on local-admin only)
 * and the VNIs importing routes that match it.
 */
static void display_l2vni_wildcard_import_rt(struct vty *vty,
					     struct bgp_evpn_l2vni_wildcard_irt_node *irt,
					     json_object *json)
{
	char rt_buf[RT_ADDRSTRLEN];

	bgp_evpn_format_wildcard_rt_local_admin(rt_buf, sizeof(rt_buf), irt->local_admin_nbo);

	display_import_rt_l2vnis(vty, irt->vnis, rt_buf, json);
}

static void bgp_evpn_show_route_rd_header(struct vty *vty,
					  struct bgp_dest *rd_dest,
					  json_object *json, char *rd_str,
					  int len)
{
	uint16_t type;
	struct rd_as rd_as;
	struct rd_ip rd_ip;
	const uint8_t *pnt;
	const struct prefix *p = bgp_dest_get_prefix(rd_dest);

	pnt = p->u.val;

	/* Decode RD type. */
	type = decode_rd_type(pnt);

	if (!json)
		vty_out(vty, "Route Distinguisher: ");

	switch (type) {
	case RD_TYPE_AS:
		decode_rd_as(pnt + 2, &rd_as);
		snprintf(rd_str, len, "%u:%d", rd_as.as, rd_as.val);
		if (json)
			json_object_string_add(json, "rd", rd_str);
		else
			vty_out(vty, "%s\n", rd_str);
		break;

	case RD_TYPE_AS4:
		decode_rd_as4(pnt + 2, &rd_as);
		snprintf(rd_str, len, "%u:%d", rd_as.as, rd_as.val);
		if (json)
			json_object_string_add(json, "rd", rd_str);
		else
			vty_out(vty, "%s\n", rd_str);
		break;

	case RD_TYPE_IP:
		decode_rd_ip(pnt + 2, &rd_ip);
		snprintfrr(rd_str, len, "%pI4:%d", &rd_ip.ip, rd_ip.val);
		if (json)
			json_object_string_add(json, "rd", rd_str);
		else
			vty_out(vty, "%s\n", rd_str);
		break;

	default:
		if (json) {
			snprintf(rd_str, len, "Unknown");
			json_object_string_add(json, "rd", rd_str);
		} else {
			snprintf(rd_str, len, "Unknown RD type");
			vty_out(vty, "%s\n", rd_str);
		}
		break;
	}
}

static void bgp_evpn_show_route_header(struct vty *vty, struct bgp *bgp,
				       uint64_t tbl_ver, json_object *json)
{
	char ri_header[] =
		"   Network          Next Hop            Metric LocPrf Weight Path\n";

	if (json)
		return;

	vty_out(vty,
		"BGP table version is %" PRIu64 ", local router ID is %pI4\n",
		tbl_ver, &bgp->router_id);
	vty_out(vty, BGP_SHOW_SCODE_HEADER);
	vty_out(vty, BGP_SHOW_OCODE_HEADER);
	vty_out(vty,
		"EVPN type-1 prefix: [1]:[EthTag]:[ESI]:[IPlen]:[VTEP-IP]:[Frag-id]\n");
	vty_out(vty,
		"EVPN type-2 prefix: [2]:[EthTag]:[MAClen]:[MAC]:[IPlen]:[IP]\n");
	vty_out(vty, "EVPN type-3 prefix: [3]:[EthTag]:[IPlen]:[OrigIP]\n");
	vty_out(vty, "EVPN type-4 prefix: [4]:[ESI]:[IPlen]:[OrigIP]\n");
	vty_out(vty, "EVPN type-5 prefix: [5]:[EthTag]:[IPlen]:[IP]\n\n");
	vty_out(vty, "%s", ri_header);
}

/* Format the state of a per-VNI knob that can also be enabled globally:
 * per vni knob is enabled -- Enabled
 * Global knob is enabled  -- Active
 * default  -- Disabled
 */
static const char *evpn_format_adv_knob_state(bool per_vni, bool global)
{
	if (!per_vni && global)
		return "Active";
	if (per_vni)
		return "Enabled";
	return "Disabled";
}

/* Display the effective import or export route-target list of an L3VNI (VRF)
 * or L2VNI in the detailed view. The wildcard list is optional (export route
 * targets are always fully qualified); wildcard route targets are displayed
 * as *:N, like they match, and come before the fully qualified ones.
 */
static void display_rt_list(struct vty *vty, json_object *json, const char *json_key,
			    const char *header,
			    struct bgp_evpn_effective_wildcard_rt_slu_head *wildcard_rtl,
			    struct bgp_evpn_effective_fq_rt_slu_head *fq_rtl)
{
	char rt_buf[RT_ADDRSTRLEN];
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	json_object *json_rtl = NULL;

	if (json)
		json_rtl = json_object_new_array();
	else
		vty_out(vty, "  %s:\n", header);

	if (wildcard_rtl) {
		frr_each (bgp_evpn_effective_wildcard_rt_slu, wildcard_rtl, wildcard_rt) {
			bgp_evpn_format_wildcard_rt_local_admin(rt_buf, sizeof(rt_buf),
								wildcard_rt->local_admin_nbo);
			if (json)
				json_object_array_add(json_rtl, json_object_new_string(rt_buf));
			else
				vty_out(vty, "    %s\n", rt_buf);
		}
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, fq_rtl, fq_rt) {
		bgp_evpn_format_fq_rt_ecom_val(rt_buf, sizeof(rt_buf), &fq_rt->ecom_val);
		if (json)
			json_object_array_add(json_rtl, json_object_new_string(rt_buf));
		else
			vty_out(vty, "    %s\n", rt_buf);
	}

	if (json)
		json_object_object_add(json, json_key, json_rtl);
}

/* Emit the JSON fields common to the L3VNI (VRF) detailed view and the
 * table-row view. The evpn_info-derived fields are NULL-safe.
 */
static void evpn_l3vni_fill_json(json_object *json_vni, struct bgp *bgp_vrf)
{
	if (bgp_vrf->l3vni)
		json_object_string_addf(json_vni, "vni", "%u", bgp_vrf->l3vni);
	else
		json_object_string_add(json_vni, "vni", "N/A");
	json_object_string_add(json_vni, "type", "L3");
	json_object_string_add(json_vni, "inKernel", is_l3vni_live(bgp_vrf) ? "True" : "False");
	json_object_string_addf(json_vni, "rd", BGP_RD_AS_FORMAT(bgp_vrf->asnotation),
				&bgp_vrf->vrf_prd);
	json_object_string_addf(json_vni, "originatorIp", "%pIA", &bgp_vrf->originator_ip);
	json_object_string_add(json_vni, "advertiseGatewayMacip",
			       bgp_vrf->advertise_gw_macip ? "Active" : "Disabled");
	json_object_string_add(json_vni, "advertiseSviMacIp",
			       (bgp_vrf->evpn_info && bgp_vrf->evpn_info->advertise_svi_macip)
				       ? "Active"
				       : "Disabled");
	if (bgp_vrf->evpn_info) {
		json_object_string_add(json_vni, "advertisePip",
				       bgp_vrf->evpn_info->advertise_pip ? "Enabled" : "Disabled");
		json_object_string_addf(json_vni, "sysIP", "%pIA", &bgp_vrf->evpn_info->pip_ip);
		json_object_string_addf(json_vni, "sysMac", "%pEA", &bgp_vrf->evpn_info->pip_rmac);
	}
	json_object_string_addf(json_vni, "rmac", "%pEA", &bgp_vrf->rmac);
}

/* Emit the JSON fields common to the L2VNI (EVI) detailed view and the
 * table-row view.
 */
static void evpn_l2vni_fill_json(json_object *json_vni, struct bgpevpn *vpn, struct bgp *bgp_evpn,
				 enum asnotation_mode asnotation)
{
	json_object_string_addf(json_vni, "vni", "%u", vpn->vni);
	json_object_string_add(json_vni, "type", "L2");
	json_object_string_add(json_vni, "inKernel", is_vni_live(vpn) ? "True" : "False");
	json_object_string_addf(json_vni, "rd", BGP_RD_AS_FORMAT(asnotation), &vpn->prd);
	json_object_string_addf(json_vni, "originatorIp", "%pIA", &vpn->originator_ip);
	json_object_string_addf(json_vni, "mcastGroup", "%pI4", &vpn->mcast_grp);
	json_object_string_add(json_vni, "advertiseGatewayMacip",
			       evpn_format_adv_knob_state(vpn->advertise_gw_macip,
							  bgp_evpn &&
								  bgp_evpn->advertise_gw_macip));
	json_object_string_add(json_vni, "advertiseSviMacIp",
			       evpn_format_adv_knob_state(vpn->advertise_svi_macip,
							  bgp_evpn && bgp_evpn->evpn_info &&
								  bgp_evpn->evpn_info
									  ->advertise_svi_macip));
}

/* Display information about an L3VNI (VRF) */
static void display_l3vni(struct vty *vty, struct bgp *bgp_vrf, json_object *json)
{
	char *soo_str = NULL;
	struct bgp *bgp_evpn = NULL;
	struct listnode *node = NULL;
	struct bgpevpn *vpn = NULL;
	const char *gw_macip_state = bgp_vrf->advertise_gw_macip ? "Active" : "Disabled";
	const char *svi_macip_state =
		(bgp_vrf->evpn_info && bgp_vrf->evpn_info->advertise_svi_macip) ? "Active"
										: "Disabled";
	const char *vni_filter = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY)
					 ? "prefix-routes-only"
					 : "none";

	bgp_evpn = bgp_get_evpn();

	if (bgp_evpn && bgp_evpn->evpn_info)
		soo_str = ecommunity_ecom2str(bgp_evpn->evpn_info->soo,
					      ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

	if (json) {
		evpn_l3vni_fill_json(json, bgp_vrf);
		if (soo_str)
			json_object_string_add(json, "siteOfOrigin", soo_str);
		json_object_string_add(json, "vniFilter", vni_filter);
	} else {
		vty_out(vty, "VNI: %d", bgp_vrf->l3vni);
		if (is_l3vni_live(bgp_vrf))
			vty_out(vty, " (known to the kernel)");
		vty_out(vty, "\n");

		vty_out(vty, "  Type: %s\n", "L3");
		vty_out(vty, "  Tenant VRF: %s\n", vrf_id_to_name(bgp_vrf->vrf_id));
		vty_out(vty, "  RD: ");
		vty_out(vty, BGP_RD_AS_FORMAT(bgp_vrf->asnotation), &bgp_vrf->vrf_prd);
		vty_out(vty, "\n");
		vty_out(vty, "  Originator IP: %pIA\n", &bgp_vrf->originator_ip);
		if (soo_str)
			vty_out(vty, "  MAC-VRF Site-of-Origin: %s\n", soo_str);
		vty_out(vty, "  Advertise-gw-macip : %s\n", gw_macip_state);
		vty_out(vty, "  Advertise-svi-macip : %s\n", svi_macip_state);
		if (bgp_vrf->evpn_info) {
			vty_out(vty, "  Advertise-pip: %s\n",
				bgp_vrf->evpn_info->advertise_pip ? "Yes" : "No");
			vty_out(vty, "  System-IP: %pIA\n", &bgp_vrf->evpn_info->pip_ip);
			vty_out(vty, "  System-MAC: %pEA\n", &bgp_vrf->evpn_info->pip_rmac);
		}
		vty_out(vty, "  Router-MAC: %pEA\n", &bgp_vrf->rmac);
	}

	display_rt_list(vty, json, "importRts", "Import Route Target",
			&bgp_vrf->effective_wildcard_import_rts, &bgp_vrf->effective_fq_import_rts);
	display_rt_list(vty, json, "exportRts", "Export Route Target", NULL,
			&bgp_vrf->effective_fq_export_rts);

	if (json) {
		json_object *json_l2vnis = json_object_new_array();

		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
			json_object_array_add(json_l2vnis, json_object_new_int(vpn->vni));
		json_object_object_add(json, "l2Vnis", json_l2vnis);
	} else {
		vty_out(vty, "  L3VNI Usage Filter: %s\n", vni_filter);
		vty_out(vty, "  L2-VNI List:\n");
		vty_out(vty, "    ");
		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
			vty_out(vty, "%u  ", vpn->vni);
		vty_out(vty, "\n");
	}

	ecommunity_strfree(&soo_str);
}

/* Display information about an L2VNI (EVI) */
static void display_l2vni(struct vty *vty, struct bgpevpn *vpn, json_object *json)
{
	char *soo_str = NULL;
	struct bgp *bgp_evpn;
	enum asnotation_mode asnotation;
	const char *gw_macip_state;
	const char *svi_macip_state;

	bgp_evpn = bgp_get_evpn();
	asnotation = bgp_get_asnotation(bgp_evpn);

	if (bgp_evpn && bgp_evpn->evpn_info)
		soo_str = ecommunity_ecom2str(bgp_evpn->evpn_info->soo,
					      ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

	gw_macip_state = evpn_format_adv_knob_state(vpn->advertise_gw_macip,
						    bgp_evpn && bgp_evpn->advertise_gw_macip);
	svi_macip_state =
		evpn_format_adv_knob_state(vpn->advertise_svi_macip,
					   bgp_evpn && bgp_evpn->evpn_info &&
						   bgp_evpn->evpn_info->advertise_svi_macip);

	if (json) {
		evpn_l2vni_fill_json(json, vpn, bgp_evpn, asnotation);
		if (soo_str)
			json_object_string_add(json, "siteOfOrigin", soo_str);
		json_object_string_add(json, "sviInterface",
				       ifindex2ifname(vpn->svi_ifindex, vpn->tenant_vrf_id));

		if (CHECK_FLAG(vpn->flags, VNI_FLAG_EVI))
			json_object_boolean_true_add(json, "evi");
	} else {
		vty_out(vty, "%s: %u", CHECK_FLAG(vpn->flags, VNI_FLAG_EVI) ? "EVI" : "VNI",
			vpn->vni);
		if (is_vni_live(vpn))
			vty_out(vty, " (known to the kernel)");
		vty_out(vty, "\n");

		vty_out(vty, "  Type: %s\n",
			CHECK_FLAG(vpn->flags, VNI_FLAG_EVI) ? "L2 (SRv6 EVI)" : "L2");
		vty_out(vty, "  Tenant-Vrf: %s\n", vrf_id_to_name(vpn->tenant_vrf_id));
		vty_out(vty, "  RD: ");
		vty_out(vty, BGP_RD_AS_FORMAT(asnotation), &vpn->prd);
		vty_out(vty, "\n");
		vty_out(vty, "  Originator IP: %pIA\n", &vpn->originator_ip);
		vty_out(vty, "  Mcast group: %pI4\n", &vpn->mcast_grp);
		if (soo_str)
			vty_out(vty, "  MAC-VRF Site-of-Origin: %s\n", soo_str);
		vty_out(vty, "  Advertise-gw-macip : %s\n", gw_macip_state);
		vty_out(vty, "  Advertise-svi-macip : %s\n", svi_macip_state);
		vty_out(vty, "  SVI interface: %s\n",
			ifindex2ifname(vpn->svi_ifindex, vpn->tenant_vrf_id));
	}

	display_rt_list(vty, json, "importRts", "Import Route Target",
			&vpn->effective_wildcard_import_rts, &vpn->effective_fq_import_rts);
	display_rt_list(vty, json, "exportRts", "Export Route Target", NULL,
			&vpn->effective_fq_export_rts);

	ecommunity_strfree(&soo_str);
}

static void show_esi_routes(struct bgp *bgp,
			    struct bgp_evpn_es *es,
			    struct vty *vty,
			    json_object *json)
{
	int header = 1;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	uint32_t prefix_cnt, path_cnt;
	uint64_t tbl_ver;

	prefix_cnt = path_cnt = 0;

	tbl_ver = es->route_table->version;
	for (dest = bgp_table_top(es->route_table); dest;
	     dest = bgp_route_next(dest)) {
		int add_prefix_to_json = 0;
		json_object *json_paths = NULL;
		json_object *json_prefix = NULL;
		const struct prefix *p = bgp_dest_get_prefix(dest);

		if (json)
			json_prefix = json_object_new_object();

		pi = bgp_dest_get_bgp_path_info(dest);
		if (pi) {
			/* Overall header/legend displayed once. */
			if (header) {
				bgp_evpn_show_route_header(vty, bgp,
							   tbl_ver, json);
				header = 0;
			}

			prefix_cnt++;
		}

		if (json)
			json_paths = json_object_new_array();

		/* For EVPN, the prefix is displayed for each path (to fit in
		 * with code that already exists).
		 */
		for (; pi; pi = pi->next) {
			json_object *json_path = NULL;

			if (json)
				json_path = json_object_new_array();

			route_vty_out(vty, p, pi, 0, NULL, SAFI_EVPN, json_path, false, NULL);

			if (json)
				json_object_array_add(json_paths, json_path);

			path_cnt++;
			add_prefix_to_json = 1;
		}

		if (json) {
			if (add_prefix_to_json) {
				json_object_string_addf(json_prefix, "prefix",
							"%pFX", p);
				json_object_int_add(json_prefix, "prefixLen",
						    p->prefixlen);
				json_object_object_add(json_prefix, "paths",
						       json_paths);
				json_object_object_addf(json, json_prefix,
							"%pFX", p);
			} else {
				json_object_free(json_paths);
				json_object_free(json_prefix);
				json_paths = NULL;
				json_prefix = NULL;
			}
		}
	}

	if (json) {
		json_object_int_add(json, "numPrefix", prefix_cnt);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		if (prefix_cnt == 0)
			vty_out(vty, "No EVPN prefixes exist for this ESI\n");
		else
			vty_out(vty, "\nDisplayed %u prefixes (%u paths)\n",
				prefix_cnt, path_cnt);
	}
}

/* Display all MAC-IP VNI routes linked to an ES */
static void bgp_evpn_show_routes_mac_ip_es(struct vty *vty, esi_t *esi,
					   json_object *json, int detail,
					   bool global_table)
{
	struct bgp_dest *bd;
	struct bgp_path_info *pi;
	int header = detail ? 0 : 1;
	uint32_t path_cnt;
	struct listnode *node;
	struct bgp_evpn_es *es;
	struct bgp_path_es_info *es_info;
	struct bgp *bgp = bgp_get_evpn();
	json_object *json_paths = NULL;

	if (!bgp)
		return;

	path_cnt = 0;

	if (json)
		json_paths = json_object_new_array();

	RB_FOREACH (es, bgp_es_rb_head, &bgp_mh_info->es_rb_tree) {
		struct list *es_list;

		if (esi && memcmp(esi, &es->esi, sizeof(*esi)))
			continue;

		if (global_table)
			es_list = es->macip_global_path_list;
		else
			es_list = es->macip_evi_path_list;

		for (ALL_LIST_ELEMENTS_RO(es_list, node, es_info)) {
			json_object *json_path = NULL;

			pi = es_info->pi;
			bd = pi->net;

			if (!CHECK_FLAG(pi->flags, BGP_PATH_VALID))
				continue;

			/* Overall header/legend displayed once. */
			if (header) {
				bgp_evpn_show_route_header(vty, bgp, 0, json);
				header = 0;
			}

			path_cnt++;

			if (json)
				json_path = json_object_new_array();

			if (detail)
				route_vty_out_detail(vty, bgp, bd, bgp_dest_get_prefix(bd), pi,
						     AFI_L2VPN, SAFI_EVPN, RPKI_NOT_BEING_USED,
						     json_path, NULL, 0);
			else
				route_vty_out(vty, &bd->rn->p, pi, 0, NULL, SAFI_EVPN, json_path,
					      false, NULL);

			if (json)
				json_object_array_add(json_paths, json_path);
		}
	}

	if (json) {
		json_object_object_add(json, "paths", json_paths);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		if (path_cnt == 0)
			vty_out(vty, "There are no MAC-IP ES paths");
		else
			vty_out(vty, "\nDisplayed %u paths\n", path_cnt);
		vty_out(vty, "\n");
	}
}

static void bgp_evpn_show_routes_mac_ip_evi_es(struct vty *vty, esi_t *esi,
					       json_object *json, int detail)
{
	bgp_evpn_show_routes_mac_ip_es(vty, esi, json, detail, false);
}

static void bgp_evpn_show_routes_mac_ip_global_es(struct vty *vty, esi_t *esi,
						  json_object *json, int detail)
{
	bgp_evpn_show_routes_mac_ip_es(vty, esi, json, detail, true);
}

static void show_vni_routes(struct bgp *bgp, struct bgpevpn *vpn,
			    struct vty *vty, int type, bool mac_table,
			    struct ipaddr *vtep_ip, json_object *json,
			    int detail)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp_table *table;
	int header = detail ? 0 : 1;
	uint64_t tbl_ver;
	uint32_t prefix_cnt, path_cnt;

	prefix_cnt = path_cnt = 0;

	if (mac_table)
		table = vpn->mac_table;
	else
		table = vpn->ip_table;

	tbl_ver = table->version;
	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		const struct prefix_evpn *evp =
			(const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		int add_prefix_to_json = 0;
		json_object *json_paths = NULL;
		json_object *json_prefix = NULL;
		const struct prefix *p = bgp_dest_get_prefix(dest);

		if (type && evp->prefix.route_type != type)
			continue;

		if (json)
			json_prefix = json_object_new_object();

		pi = bgp_dest_get_bgp_path_info(dest);
		if (pi) {
			/* Overall header/legend displayed once. */
			if (header) {
				bgp_evpn_show_route_header(vty, bgp,
							   tbl_ver, json);
				header = 0;
			}

			prefix_cnt++;
		}

		if (json)
			json_paths = json_object_new_array();

		/* For EVPN, the prefix is displayed for each path (to fit in
		 * with code that already exists).
		 */
		for (; pi; pi = pi->next) {
			struct prefix tmp_p;
			json_object *json_path = NULL;

			if (vtep_ip && IS_IPADDR_V4(vtep_ip) &&
			    !IPV4_ADDR_SAME(&(vtep_ip->ipaddr_v4), &pi->attr->nexthop))
				continue;

			if (vtep_ip && IS_IPADDR_V6(vtep_ip) &&
			    !IPV6_ADDR_SAME(&(vtep_ip->ipaddr_v6), &(pi->attr->mp_nexthop_global)))
				continue;

			if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
				/*
				 * VNI IP/MAC table prefixes don't have MAC/IP
				 * respectively so make sure it's set from path
				 * info here.
				 */
				if (is_evpn_prefix_ipaddr_none(evp)) {
					/* VNI MAC -> Global */
					evpn_type2_prefix_global_copy(
						(struct prefix_evpn *)&tmp_p,
						evp, NULL /* mac */,
						evpn_type2_path_info_get_ip(
							pi));
				} else {
					/* VNI IP -> Global */
					evpn_type2_prefix_global_copy(
						(struct prefix_evpn *)&tmp_p,
						evp,
						evpn_type2_path_info_get_mac(
							pi),
						NULL /* ip */);
				}
			} else
				memcpy(&tmp_p, p, sizeof(tmp_p));


			if (json)
				json_path = json_object_new_array();

			if (detail)
				route_vty_out_detail(vty, bgp, dest, &tmp_p, pi, AFI_L2VPN,
						     SAFI_EVPN, RPKI_NOT_BEING_USED, json_path,
						     NULL, 0);

			else
				route_vty_out(vty, &tmp_p, pi, 0, NULL, SAFI_EVPN, json_path,
					      false, NULL);

			if (json)
				json_object_array_add(json_paths, json_path);

			path_cnt++;
			add_prefix_to_json = 1;
		}

		if (json) {
			if (add_prefix_to_json) {
				json_object_string_addf(json_prefix, "prefix",
							"%pFX", p);
				json_object_int_add(json_prefix, "prefixLen",
						    p->prefixlen);
				json_object_object_add(json_prefix, "paths",
						       json_paths);
				json_object_object_addf(json, json_prefix,
							"%pFX", p);
			} else {
				json_object_free(json_paths);
				json_object_free(json_prefix);
				json_paths = NULL;
				json_prefix = NULL;
			}
		}
	}

	if (json) {
		json_object_int_add(json, "numPrefix", prefix_cnt);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		if (prefix_cnt == 0)
			vty_out(vty, "No EVPN prefixes %sexist for this VNI",
				type ? "(of requested type) " : "");
		else
			vty_out(vty, "\nDisplayed %u prefixes (%u paths)%s\n",
				prefix_cnt, path_cnt,
				type ? " (of requested type)" : "");
		vty_out(vty, "\n");
	}
}

static void show_vni_routes_hash(struct hash_bucket *bucket, void *arg)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;
	struct vni_walk_ctx *wctx = arg;
	struct vty *vty = wctx->vty;
	json_object *json = wctx->json;
	json_object *json_vni = NULL;
	char vni_str[VNI_STR_LEN];

	snprintf(vni_str, sizeof(vni_str), "%u", vpn->vni);
	if (json) {
		json_vni = json_object_new_object();
		json_object_int_add(json_vni, "vni", vpn->vni);
	} else {
		vty_out(vty, "\nVNI: %u\n\n", vpn->vni);
	}

	show_vni_routes(wctx->bgp, vpn, wctx->vty, wctx->type, wctx->mac_table,
			&wctx->vtep_ip, json_vni, wctx->detail);

	if (json)
		json_object_object_add(json, vni_str, json_vni);
}

static void show_vni_routes_all_hash(struct hash_bucket *bucket, void *arg)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;
	struct vni_walk_ctx *wctx = arg;
	struct vty *vty = wctx->vty;
	json_object *json = wctx->json;
	json_object *json_vni = NULL;
	json_object *json_vni_mac = NULL;
	char vni_str[VNI_STR_LEN];

	snprintf(vni_str, sizeof(vni_str), "%u", vpn->vni);
	if (json) {
		json_vni = json_object_new_object();
		json_object_int_add(json_vni, "vni", vpn->vni);
	} else {
		vty_out(vty, "\nVNI: %u\n\n", vpn->vni);
	}

	show_vni_routes(wctx->bgp, vpn, wctx->vty, 0, false, &wctx->vtep_ip, json_vni,
			wctx->detail);

	if (json)
		json_object_object_add(json, vni_str, json_vni);

	if (json)
		json_vni_mac = json_object_new_object();
	else
		vty_out(vty, "\nVNI: %u MAC Table\n\n", vpn->vni);

	show_vni_routes(wctx->bgp, vpn, wctx->vty, 0, true, &wctx->vtep_ip, json_vni_mac,
			wctx->detail);

	if (json)
		json_object_object_add(json_vni, "macTable", json_vni_mac);
}

/* Display one route-target string of a VNI table entry: added to
 * "json_rtl" in the JSON case, printed as a fixed-width column
 * (truncated with ",..." when the list has further entries) otherwise.
 */
static void show_vni_entry_rt_col(struct vty *vty, json_object *json_rtl, const char *rt_str,
				  bool multiple)
{
	/* space + 25 chars column + NUL byte */
	char rt_buf[27];

	if (json_rtl) {
		json_object_array_add(json_rtl, json_object_new_string(rt_str));
		return;
	}

	/* RTs have a max length of 21 (IPv4 type) + 4 bytes for ",..."
	 * fits exactly into the 25-char column
	 */
	if (multiple)
		snprintfrr(rt_buf, sizeof(rt_buf), "%s,...", rt_str);
	else
		snprintfrr(rt_buf, sizeof(rt_buf), "%s", rt_str);
	vty_out(vty, " %-25s", rt_buf);
}

/* Display one effective route-target list of a VNI table entry: all
 * entries in the JSON case, only the first one (as a single column)
 * otherwise. The wildcard list is optional (export route targets are
 * always fully qualified); wildcard route targets are displayed as *:N,
 * like they match, and come before the fully qualified ones. Returns
 * whether there was any entry.
 */
static bool show_vni_entry_rt_list_col(struct vty *vty, json_object *json_rtl,
				       struct bgp_evpn_effective_wildcard_rt_slu_head *wildcard_rtl,
				       struct bgp_evpn_effective_fq_rt_slu_head *fq_rtl)
{
	char rt_buf[RT_ADDRSTRLEN];
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	size_t entry_cnt = bgp_evpn_effective_fq_rt_slu_count(fq_rtl);

	if (wildcard_rtl) {
		entry_cnt += bgp_evpn_effective_wildcard_rt_slu_count(wildcard_rtl);

		frr_each (bgp_evpn_effective_wildcard_rt_slu, wildcard_rtl, wildcard_rt) {
			bgp_evpn_format_wildcard_rt_local_admin(rt_buf, sizeof(rt_buf),
								wildcard_rt->local_admin_nbo);
			show_vni_entry_rt_col(vty, json_rtl, rt_buf, entry_cnt > 1);

			/* If there are multiple RTs we show only the first one */
			if (!json_rtl)
				return true;
		}
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, fq_rtl, fq_rt) {
		bgp_evpn_format_fq_rt_ecom_val(rt_buf, sizeof(rt_buf), &fq_rt->ecom_val);
		show_vni_entry_rt_col(vty, json_rtl, rt_buf, entry_cnt > 1);

		/* If there are multiple RTs we show only the first one */
		if (!json_rtl)
			return true;
	}

	return entry_cnt != 0;
}

/* Display the route-target columns and the trailing site-of-origin /
 * tenant-VRF columns of one VNI table entry, then close the entry.
 * Shared by the L3VNI (VRF) and L2VNI table rows.
 */
static void
show_vni_entry_rt_cols(struct vty *vty, json_object *json, json_object *json_vni, vni_t vni,
		       struct bgp_evpn_effective_wildcard_rt_slu_head *wildcard_import_rtl,
		       struct bgp_evpn_effective_fq_rt_slu_head *fq_import_rtl,
		       struct bgp_evpn_effective_fq_rt_slu_head *fq_export_rtl,
		       vrf_id_t tenant_vrf_id)
{
	json_object *json_import_rtl = NULL;
	json_object *json_export_rtl = NULL;
	char *soo_str = NULL;
	bool have_export_rt;
	struct bgp *bgp_evpn = bgp_get_evpn();

	if (bgp_evpn && bgp_evpn->evpn_info)
		soo_str = ecommunity_ecom2str(bgp_evpn->evpn_info->soo,
					      ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

	if (json) {
		json_import_rtl = json_object_new_array();
		json_export_rtl = json_object_new_array();
	}

	show_vni_entry_rt_list_col(vty, json_import_rtl, wildcard_import_rtl, fq_import_rtl);

	have_export_rt = show_vni_entry_rt_list_col(vty, json_export_rtl, NULL, fq_export_rtl);

	if (!json && have_export_rt) {
		if (soo_str)
			vty_out(vty, " %-25s", soo_str);
		vty_out(vty, " %-37s", vrf_id_to_name(tenant_vrf_id));
	}

	if (json) {
		char vni_str[VNI_STR_LEN];

		json_object_object_add(json_vni, "importRts", json_import_rtl);
		json_object_object_add(json_vni, "exportRts", json_export_rtl);
		if (soo_str)
			json_object_string_add(json_vni, "siteOfOrigin", soo_str);
		snprintfrr(vni_str, sizeof(vni_str), "%u", vni);
		json_object_object_add(json, vni_str, json_vni);
	} else
		vty_out(vty, "\n");

	ecommunity_strfree(&soo_str);
}

static void show_l3vni_entry(struct vty *vty, struct bgp *bgp, json_object *json)
{
	json_object *json_vni = NULL;
	char buf1[10];

	if (!bgp->l3vni)
		return;

	if (json)
		json_vni = json_object_new_object();

	buf1[0] = '\0';
	if (is_l3vni_live(bgp))
		snprintfrr(buf1, sizeof(buf1), "*");

	if (json) {
		evpn_l3vni_fill_json(json_vni, bgp);
	} else {
		vty_out(vty, "%-1s %-10u %-4s ", buf1, bgp->l3vni, "L3");
		vty_out(vty, BGP_RD_AS_FORMAT_SPACE(bgp->asnotation), &bgp->vrf_prd);
	}

	show_vni_entry_rt_cols(vty, json, json_vni, bgp->l3vni,
			       &bgp->effective_wildcard_import_rts, &bgp->effective_fq_import_rts,
			       &bgp->effective_fq_export_rts, bgp->vrf_id);
}

static void show_l2vni_entry(struct hash_bucket *bucket, void *args[])
{
	struct vty *vty;
	json_object *json;
	json_object *json_vni = NULL;
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;
	char buf1[10];
	struct bgp *bgp_evpn;
	enum asnotation_mode asnotation;

	vty = args[0];
	json = args[1];

	bgp_evpn = bgp_get_evpn();
	asnotation = bgp_get_asnotation(bgp_evpn);

	if (json)
		json_vni = json_object_new_object();

	buf1[0] = '\0';
	if (is_vni_live(vpn))
		snprintf(buf1, sizeof(buf1), "*");

	if (json) {
		evpn_l2vni_fill_json(json_vni, vpn, bgp_evpn, asnotation);
	} else {
		vty_out(vty, "%-1s %-10u %-4s ", buf1, vpn->vni, "L2");
		vty_out(vty, BGP_RD_AS_FORMAT_SPACE(asnotation), &vpn->prd);
	}

	show_vni_entry_rt_cols(vty, json, json_vni, vpn->vni, &vpn->effective_wildcard_import_rts,
			       &vpn->effective_fq_import_rts, &vpn->effective_fq_export_rts,
			       vpn->tenant_vrf_id);
}

static int bgp_show_ethernet_vpn(struct vty *vty, struct prefix_rd *prd, enum bgp_show_type type,
				 void *output_arg, int option, bool use_json, bool brief)
{
	afi_t afi = AFI_L2VPN;
	struct bgp *bgp;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_dest *rm;
	struct bgp_path_info *pi;
	int rd_header;
	int header = 1;
	char rd_str[RD_ADDRSTRLEN];
	int no_display;

	unsigned long output_count = 0;
	unsigned long total_count = 0;
	json_object *json = NULL;
	json_object *json_array = NULL;
	json_object *json_prefix_info = NULL;
	int prefix_path_count, multi_path_count, rd_prefix_cnt;
	bool best_path_selected, add_rd_to_json;

	memset(rd_str, 0, RD_ADDRSTRLEN);

	bgp = bgp_get_evpn();
	if (bgp == NULL) {
		if (!use_json)
			vty_out(vty, "No BGP process is configured\n");
		else
			vty_out(vty, "{}\n");
		return CMD_WARNING;
	}

	if (use_json)
		json = json_object_new_object();

	for (dest = bgp_table_top(bgp->rib[afi][SAFI_EVPN]); dest;
	     dest = bgp_route_next(dest)) {
		uint64_t tbl_ver;
		json_object *json_nroute = NULL;
		const struct prefix *p = bgp_dest_get_prefix(dest);
		json_object *json_flags = NULL; /* contains flags under a prefix*/

		if (prd && memcmp(p->u.val, prd->val, 8) != 0)
			continue;

		table = bgp_dest_get_bgp_table_info(dest);
		if (!table)
			continue;

		rd_header = 1;
		tbl_ver = table->version;
		rd_prefix_cnt = 0;
		add_rd_to_json = false;

		for (rm = bgp_table_top(table); rm; rm = bgp_route_next(rm)) {
			pi = bgp_dest_get_bgp_path_info(rm);
			if (pi == NULL)
				continue;

			no_display = 0;
			prefix_path_count = 0;
			best_path_selected = false;
			multi_path_count = 0;
			for (; pi; pi = pi->next) {
				struct community *picomm = NULL;

				picomm = bgp_attr_get_community(pi->attr);

				total_count++;
				if (type == bgp_show_type_neighbor) {
					struct peer *peer = output_arg;

					if (peer_cmp(peer, pi->peer) != 0)
						continue;
				}
				if (type == bgp_show_type_extcommunity) {
					struct ecommunity *ecom = output_arg;

					if (!bgp_attr_get_ecommunity(pi->attr) ||
					    !ecommunity_match(bgp_attr_get_ecommunity(pi->attr),
							      ecom))
						continue;
				}
				if (type == bgp_show_type_extcommunity_exact) {
					struct ecommunity *ecom = output_arg;

					if (!bgp_attr_get_ecommunity(pi->attr) ||
					    !ecommunity_cmp(bgp_attr_get_ecommunity(pi->attr),
							    ecom))
						continue;
				}
				if (type == bgp_show_type_lcommunity_exact) {
					struct lcommunity *lcom = output_arg;

					if (!bgp_attr_get_lcommunity(pi->attr) ||
					    !lcommunity_cmp(bgp_attr_get_lcommunity(pi->attr),
							    lcom))
						continue;
				}
				if (type == bgp_show_type_lcommunity) {
					struct lcommunity *lcom = output_arg;

					if (!bgp_attr_get_lcommunity(pi->attr) ||
					    !lcommunity_match(bgp_attr_get_lcommunity(pi->attr),
							      lcom))
						continue;
				}
				if (type == bgp_show_type_community) {
					struct community *com = output_arg;

					if (!picomm || !community_match(picomm, com))
						continue;
				}
				if (type == bgp_show_type_community_exact) {
					struct community *com = output_arg;

					if (!picomm || !community_cmp(picomm, com))
						continue;
				}
				if (!brief && header) {
					if (use_json) {
						json_object_int_add(json, "bgpTableVersion",
								    tbl_ver);
						json_object_string_addf(json, "bgpLocalRouterId",
									"%pI4", &bgp->router_id);
						json_object_int_add(json, "defaultLocPrf",
								    bgp->default_local_pref);
						asn_asn2json(json, "localAS", bgp->as,
							     bgp->asnotation);
					} else if (option == SHOW_DISPLAY_TAGS) {
						vty_out(vty, V4_HEADER_TAG);
					} else if (option == SHOW_DISPLAY_OVERLAY) {
						vty_out(vty, V4_HEADER_OVERLAY);
					} else {
						bgp_evpn_show_route_header(vty, bgp, tbl_ver, NULL);
					}
					header = 0;
				}
				if (rd_header) {
					if (use_json)
						json_nroute = json_object_new_object();
					bgp_evpn_show_route_rd_header(
						vty, dest, json_nroute, rd_str,
						RD_ADDRSTRLEN);
					rd_header = 0;
				}
				if (!brief) {
					if (use_json && !json_array)
						json_array = json_object_new_array();

					if (option == SHOW_DISPLAY_TAGS)
						route_vty_out_tag(vty, bgp_dest_get_prefix(rm), pi,
								  no_display, SAFI_EVPN,
								  json_array);
					else if (option == SHOW_DISPLAY_OVERLAY)
						route_vty_out_overlay(vty, bgp_dest_get_prefix(rm),
								      pi, no_display, json_array);
					else
						route_vty_out(vty, bgp_dest_get_prefix(rm), pi,
							      no_display, NULL, SAFI_EVPN,
							      json_array, false, NULL);
				}
				prefix_path_count++;
				no_display = 1;
				add_rd_to_json = true;
				if (CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH))
					multi_path_count++;
				if (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED))
					best_path_selected = true;
			}

			if (no_display) {
				output_count++;
				rd_prefix_cnt++;
			}

			if (use_json && no_display) {
				const struct prefix *pfx =
					bgp_dest_get_prefix(rm);

				json_prefix_info = json_object_new_object();

				if (!brief && json_array) {
					json_object_string_addf(json_prefix_info, "prefix", "%pFX",
								pfx);

					json_object_int_add(json_prefix_info, "prefixLen",
							    pfx->prefixlen);

					json_object_object_add(json_prefix_info, "paths",
							       json_array);
				}
				json_object_int_add(json_prefix_info, "pathCount",
						    prefix_path_count);
				/* add +1 to the multipath count because
				 * it does not include the best path
				 * itself
				 */
				if (best_path_selected)
					json_object_int_add(json_prefix_info, "multiPathCount",
							    multi_path_count + 1);
				else
					json_object_int_add(json_prefix_info, "multiPathCount",
							    multi_path_count);
				json_flags = json_object_new_object();
				json_object_boolean_add(json_flags, "bestPathExists",
							best_path_selected);
				json_object_object_add(json_prefix_info, "flags", json_flags);
				json_object_object_addf(json_nroute, json_prefix_info, "%pFX", pfx);
				json_array = NULL;
				json_flags = NULL;
			}
		}

		if (use_json && json_nroute) {
			json_object_int_add(json_nroute, "numPrefixes", rd_prefix_cnt);
			if (add_rd_to_json)
				json_object_object_add(json, rd_str, json_nroute);
		}
	}

	if (use_json) {
		if (!brief) {
			json_object_int_add(json, "numPrefix", output_count);
			json_object_int_add(json, "totalPrefix", total_count);
			vty_json(vty, json);
		} else {
			vty_json_no_pretty(vty, json);
		}
	} else {
		if (output_count == 0)
			vty_out(vty, "No prefixes displayed, %ld exist\n",
				total_count);
		else
			vty_out(vty,
				"\nDisplayed %ld out of %ld total prefixes\n",
				output_count, total_count);
	}
	return CMD_SUCCESS;
}

DEFUN(show_ip_bgp_l2vpn_evpn,
      show_ip_bgp_l2vpn_evpn_cmd,
      "show [ip] bgp l2vpn evpn [json]",
      SHOW_STR IP_STR BGP_STR L2VPN_HELP_STR EVPN_HELP_STR JSON_STR)
{
	return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL, SHOW_DISPLAY_STANDARD,
				     use_json(argc, argv), false);
}

/* ---------------------------------------------------------------------- */
/* `show bgp l2vpn evpn srv6` - focused view of EVPN routes carrying an   */
/* SRv6 L2 Service SID (Type-1/2/3 with attr.srv6_l2service set).             */
/* ---------------------------------------------------------------------- */

/*
 * Map the EVPN route type encoded in the prefix to the SRv6 endpoint
 * behavior we attach to it in this codebase:
 *   Type-1 (EAD/EVI)  -> End.DX2  (cross-connect)
 *   Type-2 (MAC/IP)   -> End.DT2U (unicast bridge MAC lookup)
 *   Type-3 (IMET)     -> End.DT2M (BUM flooding)
 * The actual behavior carried in attr.srv6_l2service->endpoint_behavior is the
 * authoritative value and is what we render; this helper only provides a
 * fallback label when the codepoint is unknown.
 */
static const char *show_evpn_srv6_behavior_str(uint16_t behavior)
{
	const char *s = srv6_endpoint_behavior_codepoint2str(behavior);

	return (s && s[0]) ? s : "unknown";
}

/*
 * Per-route compact line for `show bgp l2vpn evpn srv6` (non-detail).
 * Layout:
 *   [type]  prefix                                sid             behavior   nexthop
 */
static void show_evpn_srv6_route_line(struct ttable *tt, const struct prefix_evpn *evp,
				      const struct prefix *p, struct bgp_path_info *pi,
				      struct json_object *json_route)
{
	const struct bgp_attr_srv6_service *s = bgp_attr_get_srv6_l2service(pi->attr);
	char pfxbuf[PREFIX2STR_BUFFER];
	char sidbuf[INET6_ADDRSTRLEN];
	char nhbuf[INET6_ADDRSTRLEN];

	snprintfrr(pfxbuf, sizeof(pfxbuf), "%pFX", p);
	snprintfrr(sidbuf, sizeof(sidbuf), "%pI6", &s->sid);

	if (pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4 ||
	    pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV4)
		snprintfrr(nhbuf, sizeof(nhbuf), "%pI4", &pi->attr->mp_nexthop_global_in);
	else
		snprintfrr(nhbuf, sizeof(nhbuf), "%pI6", &pi->attr->mp_nexthop_global);

	if (json_route) {
		json_object_int_add(json_route, "routeType", evp->prefix.route_type);
		json_object_string_add(json_route, "prefix", pfxbuf);
		json_object_string_add(json_route, "sid", sidbuf);
		json_object_string_add(json_route, "behavior",
				       show_evpn_srv6_behavior_str(s->endpoint_behavior));
		json_object_string_add(json_route, "nexthop", nhbuf);
		return;
	}

	ttable_add_row(tt, "[%u]|%s|%s|%s|%s", evp->prefix.route_type, pfxbuf, sidbuf,
		       show_evpn_srv6_behavior_str(s->endpoint_behavior), nhbuf);
}

/*
 * Walk one VNI's ip_table + mac_table and render every path that carries an
 * SRv6 L2 service SID.  Header line is emitted lazily so VNIs without any
 * SRv6-tagged routes don't clutter the output.
 */
struct evpn_srv6_walk_ctx {
	struct vty *vty;
	struct bgp *bgp;
	bool detail;
	uint32_t prefix_cnt;
	uint32_t path_cnt;
	struct json_object *json_evis;
};

/*
 * Stringify the EVI L2 service type reported by zebra in ZEBRA_VNI_ADD
 * (enum zevpn_l2_service: 0 = vlan-aware-bundle, 1 = vlan-based,
 * 2 = vlan-bundle).  Kept local to bgpd to avoid a zebra header dependency.
 */
static const char *bgp_evpn_svc_type2str(uint8_t svc)
{
	switch (svc) {
	case 0:
		return "vlan-aware-bundle";
	case 1:
		return "vlan-based";
	case 2:
		return "vlan-bundle";
	default:
		return "unknown";
	}
}

/*
 * Per-EVI End.DT2U (Type-2) / End.DT2M (Type-3) SID row for
 * `show bgp segment-routing srv6 evpn`.  Under the VXLAN-decoupled SRv6
 * design each EVI owns its own End.DT2U/End.DT2M SIDs (allocated by zebra,
 * reported in ZEBRA_VNI_ADD); list them with the EVI id and L2 service type.
 */
static void show_srv6_evi_sid_entry(struct hash_bucket *bucket, void *args[])
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;
	struct ttable *tt = args[0];
	uint32_t *cnt = args[1];
	struct json_object *json_evis = args[2];
	char dt2u[INET6_ADDRSTRLEN];
	char dt2m[INET6_ADDRSTRLEN];

	if (vpn->srv6_dt2u_sid_valid)
		snprintfrr(dt2u, sizeof(dt2u), "%pI6", &vpn->srv6_dt2u_sid);
	else
		strlcpy(dt2u, "<unallocated>", sizeof(dt2u));
	if (vpn->srv6_dt2m_sid_valid)
		snprintfrr(dt2m, sizeof(dt2m), "%pI6", &vpn->srv6_dt2m_sid);
	else
		strlcpy(dt2m, "<unallocated>", sizeof(dt2m));

	if (json_evis) {
		struct json_object *json_evi = json_object_new_object();

		json_object_int_add(json_evi, "vni", vpn->vni);
		json_object_string_add(json_evi, "serviceType",
				       bgp_evpn_svc_type2str(vpn->srv6_svc_type));
		json_object_string_add(json_evi, "locator",
				       vpn->srv6_locator_name[0] ? vpn->srv6_locator_name : "-");
		json_object_string_add(json_evi, "dt2u", dt2u);
		json_object_string_add(json_evi, "dt2m", dt2m);
		json_object_array_add(json_evis, json_evi);
		(*cnt)++;
		return;
	}

	ttable_add_row(tt, "%u|%s|%s|%s|%s", vpn->vni, bgp_evpn_svc_type2str(vpn->srv6_svc_type),
		       vpn->srv6_locator_name[0] ? vpn->srv6_locator_name : "-", dt2u, dt2m);
	(*cnt)++;
}

/* Dump a BLANK-styled ttable to vty, prefixing each line with @indent spaces
 * so the auto-aligned table nests under the surrounding show output.
 */
static void bgp_evpn_srv6_ttable_dump(struct vty *vty, struct ttable *tt, const char *indent)
{
	char *table, *line, *saveptr;

	if (tt->nrows <= 1)
		return;
	table = ttable_dump(tt, "\n");
	for (line = strtok_r(table, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr))
		vty_out(vty, "%s%s\n", indent, line);
	XFREE(MTYPE_TMP_TTABLE, table);
}

/*
 * Render the per-EVI End.DT2U/End.DT2M SID table for the SRv6-encap branch of
 * `show bgp segment-routing srv6 evpn` (bgp_show_srv6_evpn_instance(), which
 * lives in bgp_vty.c and has no access to the private bgpevpn internals).
 */
void bgp_evpn_show_srv6_evi_sids(struct vty *vty, struct bgp *bgp, struct json_object *json_evis)
{
	uint32_t cnt = 0;
	void *args[3];
	struct ttable *tt;

	if (!bgp || !bgp->vnihash)
		return;

	/* JSON mode: build the EVI array directly; no ttable needed. */
	if (json_evis) {
		args[0] = NULL;
		args[1] = &cnt;
		args[2] = json_evis;
		hash_iterate(bgp->vnihash,
			     (void (*)(struct hash_bucket *, void *))show_srv6_evi_sid_entry, args);
		return;
	}

	/* Auto-aligning table so long locator names (e.g. MAIN_VLAN_BUNDLE_2)
	 * no longer push the SID columns out of alignment.
	 */
	tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
	ttable_add_row(tt, "EVI|Service-Type|Locator|End.DT2U (Type-2)|End.DT2M (Type-3)");
	tt->style.cell.rpad = 2;
	tt->style.corner = ' ';
	ttable_restyle(tt);
	ttable_rowseps(tt, 0, BOTTOM, true, '-');

	args[0] = tt;
	args[1] = &cnt;
	args[2] = NULL;
	hash_iterate(bgp->vnihash, (void (*)(struct hash_bucket *, void *))show_srv6_evi_sid_entry,
		     args);

	if (cnt == 0)
		vty_out(vty, "      (no EVIs configured)\n");
	else
		bgp_evpn_srv6_ttable_dump(vty, tt, "      ");
	ttable_del(tt);
}

/*
 * Start the per-EVI section of `show bgp l2vpn evpn srv6 [detail]` the first
 * time a route of the EVI is shown: JSON object, or the text header plus the
 * route table (non-detail only).
 */
static void show_evpn_srv6_evi_header(struct evpn_srv6_walk_ctx *wctx, struct bgpevpn *vpn,
				      struct ttable **tt, struct json_object **json_vni,
				      struct json_object **json_routes)
{
	struct vty *vty = wctx->vty;

	if (wctx->json_evis) {
		*json_vni = json_object_new_object();
		json_object_string_add(*json_vni, "serviceType",
				       bgp_evpn_svc_type2str(vpn->srv6_svc_type));
		if (vpn->prd_pretty)
			json_object_string_add(*json_vni, "rd", vpn->prd_pretty);
		*json_routes = json_object_new_array();
		json_object_object_add(*json_vni, "routes", *json_routes);
		return;
	}

	vty_out(vty, "\n  EVI %u", vpn->vni);
	if (vpn->prd_pretty)
		vty_out(vty, "  (RD %s)", vpn->prd_pretty);
	vty_out(vty, "\n");
	vty_out(vty, "    Service-type: %s\n", bgp_evpn_svc_type2str(vpn->srv6_svc_type));
	if (wctx->detail)
		return;

	/* Auto-aligning table so long Type-2 MAC+IP prefixes don't misalign
	 * the columns.
	 */
	*tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
	ttable_add_row(*tt, "Type|Prefix|SID|Behavior|Nexthop");
	(*tt)->style.cell.rpad = 2;
	(*tt)->style.corner = ' ';
	ttable_restyle(*tt);
	ttable_rowseps(*tt, 0, BOTTOM, true, '-');
}

/* Render one SRv6 L2 service route: JSON entry, detail view or table row. */
static void show_evpn_srv6_route(struct evpn_srv6_walk_ctx *wctx, struct bgp_dest *dest,
				 struct bgp_path_info *pi, struct ttable *tt,
				 struct json_object *json_routes)
{
	const struct prefix *p = bgp_dest_get_prefix(dest);
	const struct prefix_evpn *evp = (const struct prefix_evpn *)p;

	if (wctx->json_evis) {
		struct json_object *json_route = json_object_new_object();

		show_evpn_srv6_route_line(NULL, evp, p, pi, json_route);
		json_object_array_add(json_routes, json_route);
	} else if (wctx->detail) {
		route_vty_out_detail(wctx->vty, wctx->bgp, dest, p, pi, AFI_L2VPN, SAFI_EVPN,
				     RPKI_NOT_BEING_USED, NULL, NULL, 0);
	} else {
		show_evpn_srv6_route_line(tt, evp, p, pi, NULL);
	}
}

static void show_evpn_srv6_routes_per_vni(struct hash_bucket *bucket, void *arg)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;
	struct evpn_srv6_walk_ctx *wctx = arg;
	struct vty *vty = wctx->vty;
	struct bgp_table *tables[2];
	bool header_printed = false;
	struct ttable *tt = NULL;
	struct json_object *json_vni = NULL;
	struct json_object *json_routes = NULL;
	int t;

	tables[0] = vpn->ip_table;
	tables[1] = vpn->mac_table;

	for (t = 0; t < 2; t++) {
		struct bgp_table *table = tables[t];
		struct bgp_dest *dest;

		if (!table)
			continue;

		for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
			struct bgp_path_info *pi;
			bool route_matched = false;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				if (!pi->attr || !bgp_attr_get_srv6_l2service(pi->attr))
					continue;

				if (!header_printed) {
					show_evpn_srv6_evi_header(wctx, vpn, &tt, &json_vni,
								  &json_routes);
					header_printed = true;
				}

				show_evpn_srv6_route(wctx, dest, pi, tt, json_routes);
				wctx->path_cnt++;
				route_matched = true;
			}
			if (route_matched)
				wctx->prefix_cnt++;
		}
	}

	/* Emit the accumulated (auto-aligned) route table for this EVI. */
	if (tt) {
		bgp_evpn_srv6_ttable_dump(vty, tt, "    ");
		ttable_del(tt);
	}

	if (json_vni) {
		char vni_str[16];

		snprintfrr(vni_str, sizeof(vni_str), "%u", vpn->vni);
		json_object_object_add(wctx->json_evis, vni_str, json_vni);
	}
}

/*
 * Top-level body for `show bgp l2vpn evpn srv6 [detail]`.
 * Iterates every BGP instance with EVPN/SRv6 state, prints the per-instance
 * SRv6 SID summary (reused from `show bgp segment-routing srv6 evpn`), then
 * walks the VNI hash to render Type-1/2/3 routes that carry attr.srv6_l2service.
 */
static void bgp_show_l2vpn_evpn_srv6(struct vty *vty, bool detail, struct json_object *json)
{
	struct bgp *bgp;
	struct listnode *node;
	bool any_instance = false;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		struct json_object *json_inst = NULL;
		struct evpn_srv6_walk_ctx wctx = {
			.vty = vty,
			.bgp = bgp,
			.detail = detail,
			.prefix_cnt = 0,
			.path_cnt = 0,
			.json_evis = NULL,
		};

		if (!bgp_has_srv6_evpn_state(bgp))
			continue;
		any_instance = true;

		if (json) {
			json_inst = json_object_new_object();
			json_object_object_add(json, bgp->name ? bgp->name : "default", json_inst);
			wctx.json_evis = json_object_new_object();
		}

		/* Per-instance summary block: encap mode, locator, four
		 * configured SID classes.  Reused from bgp_vty.c.
		 */
		bgp_show_srv6_evpn_instance(vty, bgp, json_inst);

		/* Walk every VNI on this instance and render SRv6-tagged
		 * EVPN routes.
		 */
		if (bgp->vnihash)
			hash_iterate(bgp->vnihash, show_evpn_srv6_routes_per_vni, &wctx);

		if (json_inst) {
			json_object_object_add(json_inst, "routesByEvi", wctx.json_evis);
			json_object_int_add(json_inst, "prefixCount", wctx.prefix_cnt);
			json_object_int_add(json_inst, "pathCount", wctx.path_cnt);
		} else if (wctx.prefix_cnt == 0) {
			vty_out(vty, "  %% No SRv6 EVPN routes received\n");
		} else {
			vty_out(vty,
				"\n  Displayed %u prefixes (%u paths) carrying SRv6 L2 service SIDs\n",
				wctx.prefix_cnt, wctx.path_cnt);
		}
	}

	if (!any_instance && !json)
		vty_out(vty, "%% No BGP instance has EVPN/SRv6 state configured\n");
}

#include "bgpd/bgp_evpn_vty_clippy.c"

DEFPY (show_ip_bgp_l2vpn_evpn_srv6,
       show_ip_bgp_l2vpn_evpn_srv6_cmd,
       "show [ip] bgp l2vpn evpn srv6 [detail$detail] [json$uj]",
       SHOW_STR IP_STR BGP_STR L2VPN_HELP_STR EVPN_HELP_STR
       "SRv6 L2 service view (RFC 9252) - encap mode, locator, configured SIDs, per-route SID attachment\n"
       "Per-route detail with full SID structure\n"
       JSON_STR)
{
	struct json_object *json = uj ? json_object_new_object() : NULL;

	bgp_show_l2vpn_evpn_srv6(vty, !!detail, json);
	if (uj)
		return vty_json(vty, json);
	return CMD_SUCCESS;
}

DEFUN(show_ip_bgp_l2vpn_evpn_rd,
      show_ip_bgp_l2vpn_evpn_rd_cmd,
      "show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> [json]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information for a route distinguisher\n"
      "VPN Route Distinguisher\n"
      "All VPN Route Distinguishers\n"
      JSON_STR)
{
	int idx_ext_community = 0;
	int ret;
	struct prefix_rd prd;
	int rd_all = 0;

	if (argv_find(argv, argc, "all", &rd_all))
		return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL,
					     SHOW_DISPLAY_STANDARD, use_json(argc, argv), false);

	argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN", &idx_ext_community);
	ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
	if (!ret) {
		vty_out(vty, "%% Malformed Route Distinguisher\n");
		return CMD_WARNING;
	}
	return bgp_show_ethernet_vpn(vty, &prd, bgp_show_type_normal, NULL, SHOW_DISPLAY_STANDARD,
				     use_json(argc, argv), false);
}

DEFUN(show_ip_bgp_l2vpn_evpn_all_tags,
      show_ip_bgp_l2vpn_evpn_all_tags_cmd,
      "show [ip] bgp l2vpn evpn all tags",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information about all EVPN NLRIs\n"
      "Display BGP tags for prefixes\n")
{
	return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL, SHOW_DISPLAY_TAGS, 0,
				     false);
}

DEFUN(show_ip_bgp_l2vpn_evpn_rd_tags,
      show_ip_bgp_l2vpn_evpn_rd_tags_cmd,
      "show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> tags",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information for a route distinguisher\n"
      "VPN Route Distinguisher\n"
      "All VPN Route Distinguishers\n"
      "Display BGP tags for prefixes\n")
{
	int idx_ext_community = 0;
	int ret;
	struct prefix_rd prd;
	int rd_all = 0;

	if (argv_find(argv, argc, "all", &rd_all))
		return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL,
					     SHOW_DISPLAY_TAGS, 0, false);

	argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN", &idx_ext_community);
	ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
	if (!ret) {
		vty_out(vty, "%% Malformed Route Distinguisher\n");
		return CMD_WARNING;
	}
	return bgp_show_ethernet_vpn(vty, &prd, bgp_show_type_normal, NULL, SHOW_DISPLAY_TAGS, 0,
				     false);
}

DEFUN(show_ip_bgp_l2vpn_evpn_rd_neighbor_routes,
      show_ip_bgp_l2vpn_evpn_rd_neighbor_routes_cmd,
      "show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> neighbors <A.B.C.D|X:X::X:X|WORD> routes [json]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information for a route distinguisher\n"
      "VPN Route Distinguisher\n"
      "All VPN Route Distinguishers\n"
      "Detailed information on TCP and BGP neighbor connections\n"
      "IPv4 Neighbor to display information about\n"
      "IPv6 Neighbor to display information about\n"
      "Neighbor on BGP configured interface\n"
      "Display routes learned from neighbor\n" JSON_STR)
{
	int idx_ext_community = 0;
	int idx = 0;
	int ret;
	struct peer *peer;
	char *peerstr = NULL;
	struct prefix_rd prd = {};
	bool uj = use_json(argc, argv);
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct bgp *bgp = NULL;
	int rd_all = 0;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi, &bgp, uj);
	if (!idx) {
		if (!uj)
			vty_out(vty, "No index\n");
		return CMD_WARNING;
	}

	if (argv_find(argv, argc, "all", &rd_all)) {
		argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN",
			  &idx_ext_community);
		ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
		if (!ret) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(
					json_no, "warning",
					"Malformed Route Distinguisher");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty,
					"%% Malformed Route Distinguisher\n");
			return CMD_WARNING;
		}
	}

	/* neighbors <A.B.C.D|X:X::X:X|WORD> */
	argv_find(argv, argc, "neighbors", &idx);
	peerstr = argv[++idx]->arg;

	peer = peer_lookup_in_view(vty, bgp, peerstr, uj);
	if (!peer) {
		if (uj) {
			json_object *json_no = NULL;
			json_no = json_object_new_object();
			json_object_string_add(json_no, "warning",
					       "Malformed address");
			vty_out(vty, "%s\n",
				json_object_to_json_string(json_no));
			json_object_free(json_no);
		} else
			vty_out(vty, "Malformed address: %s\n",
				argv[idx]->arg);
		return CMD_WARNING;
	}
	if (!peer->afc[AFI_L2VPN][SAFI_EVPN]) {
		if (uj) {
			json_object *json_no = NULL;
			json_no = json_object_new_object();
			json_object_string_add(json_no, "warning",
					       "No such neighbor or address family");
			vty_out(vty, "%s\n", json_object_to_json_string(json_no));
			json_object_free(json_no);
		} else
			vty_out(vty, "%% No such neighbor or address family\n");
		return CMD_WARNING;
	}


	if (rd_all)
		return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_neighbor, peer,
					     SHOW_DISPLAY_STANDARD, uj, false);
	else
		return bgp_show_ethernet_vpn(vty, &prd, bgp_show_type_neighbor, peer,
					     SHOW_DISPLAY_STANDARD, uj, false);
}

DEFUN(show_ip_bgp_l2vpn_evpn_neighbor_advertised_routes,
      show_ip_bgp_l2vpn_evpn_neighbor_advertised_routes_cmd,
      "show [ip] bgp l2vpn evpn neighbors <A.B.C.D|X:X::X:X|WORD> advertised-routes [json]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Detailed information on TCP and BGP neighbor connections\n"
      "IPv4 Neighbor to display information about\n"
      "IPv6 Neighbor to display information about\n"
      "Neighbor on BGP configured interface\n"
      "Display the routes advertised to a BGP neighbor\n" JSON_STR)
{
	int idx = 0;
	struct peer *peer;
	bool uj = use_json(argc, argv);
	struct bgp *bgp = NULL;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	char *peerstr = NULL;

	if (uj)
		argc--;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx) {
		vty_out(vty, "No index\n");
		return CMD_WARNING;
	}

	/* neighbors <A.B.C.D|X:X::X:X|WORD> */
	argv_find(argv, argc, "neighbors", &idx);
	peerstr = argv[++idx]->arg;

	peer = peer_lookup_in_view(vty, bgp, peerstr, uj);
	if (!peer) {
		if (uj) {
			json_object *json_no = NULL;
			json_no = json_object_new_object();
			json_object_string_add(json_no, "warning",
					       "Malformed address");
			vty_out(vty, "%s\n",
				json_object_to_json_string(json_no));
			json_object_free(json_no);
		} else
			vty_out(vty, "Malformed address: %s\n",
				argv[idx]->arg);
		return CMD_WARNING;
	}
	if (!peer->afc[AFI_L2VPN][SAFI_EVPN]) {
		if (uj) {
			json_object *json_no = NULL;
			json_no = json_object_new_object();
			json_object_string_add(
				json_no, "warning",
				"No such neighbor or address family");
			vty_out(vty, "%s\n",
				json_object_to_json_string(json_no));
			json_object_free(json_no);
		} else
			vty_out(vty, "%% No such neighbor or address family\n");
		return CMD_WARNING;
	}

	return show_adj_route_vpn(vty, peer, NULL, AFI_L2VPN, SAFI_EVPN, uj);
}

DEFUN(show_ip_bgp_l2vpn_evpn_rd_neighbor_advertised_routes,
      show_ip_bgp_l2vpn_evpn_rd_neighbor_advertised_routes_cmd,
      "show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> neighbors <A.B.C.D|X:X::X:X|WORD> advertised-routes [json]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information for a route distinguisher\n"
      "VPN Route Distinguisher\n"
      "All VPN Route Distinguishers\n"
      "Detailed information on TCP and BGP neighbor connections\n"
      "IPv4 Neighbor to display information about\n"
      "IPv6 Neighbor to display information about\n"
      "Neighbor on BGP configured interface\n"
      "Display the routes advertised to a BGP neighbor\n" JSON_STR)
{
	int idx_ext_community = 0;
	int idx = 0;
	int ret;
	struct peer *peer;
	struct prefix_rd prd;
	struct bgp *bgp = NULL;
	bool uj = use_json(argc, argv);
	char *peerstr = NULL;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	int rd_all = 0;

	if (uj)
		argc--;

	if (uj)
		argc--;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi,
					    &bgp, uj);
	if (!idx) {
		vty_out(vty, "No index\n");
		return CMD_WARNING;
	}

	/* neighbors <A.B.C.D|X:X::X:X|WORD> */
	argv_find(argv, argc, "neighbors", &idx);
	peerstr = argv[++idx]->arg;

	peer = peer_lookup_in_view(vty, bgp, peerstr, uj);
	if (!peer) {
		if (uj) {
			json_object *json_no = NULL;
			json_no = json_object_new_object();
			json_object_string_add(json_no, "warning",
					       "Malformed address");
			vty_out(vty, "%s\n",
				json_object_to_json_string(json_no));
			json_object_free(json_no);
		} else
			vty_out(vty, "Malformed address: %s\n",
				argv[idx]->arg);
		return CMD_WARNING;
	}
	if (!peer->afc[AFI_L2VPN][SAFI_EVPN]) {
		if (uj) {
			json_object *json_no = NULL;
			json_no = json_object_new_object();
			json_object_string_add(
				json_no, "warning",
				"No such neighbor or address family");
			vty_out(vty, "%s\n",
				json_object_to_json_string(json_no));
			json_object_free(json_no);
		} else
			vty_out(vty, "%% No such neighbor or address family\n");
		return CMD_WARNING;
	}

	if (argv_find(argv, argc, "all", &rd_all))
		return show_adj_route_vpn(vty, peer, NULL, AFI_L2VPN, SAFI_EVPN,
					  uj);
	else {
		argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN",
			  &idx_ext_community);
		ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
		if (!ret) {
			if (uj) {
				json_object *json_no = NULL;
				json_no = json_object_new_object();
				json_object_string_add(
					json_no, "warning",
					"Malformed Route Distinguisher");
				vty_out(vty, "%s\n",
					json_object_to_json_string(json_no));
				json_object_free(json_no);
			} else
				vty_out(vty,
					"%% Malformed Route Distinguisher\n");
			return CMD_WARNING;
		}
	}

	return show_adj_route_vpn(vty, peer, &prd, AFI_L2VPN, SAFI_EVPN, uj);
}

DEFUN(show_ip_bgp_l2vpn_evpn_all_overlay,
      show_ip_bgp_l2vpn_evpn_all_overlay_cmd,
      "show [ip] bgp l2vpn evpn all overlay [json]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information about all EVPN NLRIs\n"
      "Display BGP Overlay Information for prefixes\n"
      JSON_STR)
{
	return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL, SHOW_DISPLAY_OVERLAY,
				     use_json(argc, argv), false);
}

DEFUN(show_ip_bgp_evpn_rd_overlay,
      show_ip_bgp_evpn_rd_overlay_cmd,
      "show [ip] bgp l2vpn evpn rd <ASN:NN_OR_IP-ADDRESS:NN|all> overlay",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display information for a route distinguisher\n"
      "VPN Route Distinguisher\n"
      "All VPN Route Distinguishers\n"
      "Display BGP Overlay Information for prefixes\n")
{
	int idx_ext_community = 0;
	int ret;
	struct prefix_rd prd;
	int rd_all = 0;

	if (argv_find(argv, argc, "all", &rd_all))
		return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_normal, NULL,
					     SHOW_DISPLAY_OVERLAY, use_json(argc, argv), false);

	argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN", &idx_ext_community);
	ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
	if (!ret) {
		vty_out(vty, "%% Malformed Route Distinguisher\n");
		return CMD_WARNING;
	}
	return bgp_show_ethernet_vpn(vty, &prd, bgp_show_type_normal, NULL, SHOW_DISPLAY_OVERLAY,
				     use_json(argc, argv), false);
}

DEFUN(show_bgp_l2vpn_evpn_rt,
      show_bgp_l2vpn_evpn_rt_cmd,
      "show bgp l2vpn evpn rt RT [exact-match] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display routes matching the route-target\n"
      "Route target (A.B.C.D:MN|AA:NN|AA:NNNNNN)\n"
      "Exact match of the route-target\n"
      JSON_STR)
{
	int idx = 0;
	int ret = 0;
	const char *rt_str;
	struct ecommunity *ecom;
	int show_type = bgp_show_type_extcommunity;

	argv_find(argv, argc, "RT", &idx);
	rt_str = argv[idx]->arg;

	if ((idx + 1) < argc && strmatch(argv[idx + 1]->text, "exact-match"))
		show_type = bgp_show_type_extcommunity_exact;

	ecom = ecommunity_str2com(rt_str, ECOMMUNITY_ROUTE_TARGET, 0);
	if (!ecom) {
		vty_out(vty, "%% Malformed Route Target list\n");
		return CMD_WARNING;
	}

	ret = bgp_show_ethernet_vpn(vty, NULL, show_type, ecom, SHOW_DISPLAY_STANDARD,
				    use_json(argc, argv), false);

	ecommunity_free(&ecom);
	return ret;
}


DEFUN(show_bgp_l2vpn_evpn_com,
      show_bgp_l2vpn_evpn_com_cmd,
      "show bgp l2vpn evpn \
      <community AA:NN|large-community AA:BB:CC> \
      [exact-match] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Display routes matching the community\n"
      "Community number where AA and NN are (0-65535)\n"
      "Display routes matching the large-community\n"
      "List of large-community numbers\n"
      "Exact match of the communities\n"
      JSON_STR)
{
	int idx = 0;
	int ret = 0;
	const char *clist_number_or_name;
	int show_type = bgp_show_type_normal;
	struct community *com;
	struct lcommunity *lcom;

	if (argv_find(argv, argc, "large-community", &idx)) {
		clist_number_or_name = argv[++idx]->arg;
		show_type = bgp_show_type_lcommunity;

		if (++idx < argc && strmatch(argv[idx]->text, "exact-match"))
			show_type = bgp_show_type_lcommunity_exact;

		lcom = lcommunity_str2com(clist_number_or_name);
		if (!lcom) {
			vty_out(vty, "%% Large-community malformed\n");
			return CMD_WARNING;
		}

		ret = bgp_show_ethernet_vpn(vty, NULL, show_type, lcom, SHOW_DISPLAY_STANDARD,
					    use_json(argc, argv), false);

		lcommunity_free(&lcom);
	} else if (argv_find(argv, argc, "community", &idx)) {
		clist_number_or_name = argv[++idx]->arg;
		show_type = bgp_show_type_community;

		if (++idx < argc && strmatch(argv[idx]->text, "exact-match"))
			show_type = bgp_show_type_community_exact;

		com = community_str2com(clist_number_or_name);

		if (!com) {
			vty_out(vty, "%% Community malformed: %s\n",
				clist_number_or_name);
			return CMD_WARNING;
		}

		ret = bgp_show_ethernet_vpn(vty, NULL, show_type, com, SHOW_DISPLAY_STANDARD,
					    use_json(argc, argv), false);
		community_free(&com);
	}

	return ret;
}

/* For testing purpose, static route of EVPN RT-5. */
DEFUN(evpnrt5_network,
      evpnrt5_network_cmd,
      "network <A.B.C.D/M|X:X::X:X/M> rd ASN:NN_OR_IP-ADDRESS:NN ethtag WORD label WORD esi WORD gwip <A.B.C.D|X:X::X:X> routermac WORD [route-map RMAP_NAME]",
      "Specify a network to announce via BGP\n"
      "IP prefix\n"
      "IPv6 prefix\n"
      "Specify Route Distinguisher\n"
      "VPN Route Distinguisher\n"
      "Ethernet Tag\n"
      "Ethernet Tag Value\n"
      "BGP label\n"
      "label value\n"
      "Ethernet Segment Identifier\n"
      "ESI value ( 00:11:22:33:44:55:66:77:88:99 format) \n"
      "Gateway IP\n"
      "Gateway IP ( A.B.C.D )\n"
      "Gateway IPv6 ( X:X::X:X )\n"
      "Router Mac Ext Comm\n"
      "Router Mac address Value ( aa:bb:cc:dd:ee:ff format)\n"
      "Route-map to modify the attributes\n"
      "Name of the route map\n")
{
	int idx_ipv4_prefixlen = 1;
	int idx_route_distinguisher = 3;
	int idx_label = 7;
	int idx_esi = 9;
	int idx_gwip = 11;
	int idx_ethtag = 5;
	int idx_routermac = 13;

	return bgp_static_set(vty, false, argv[idx_ipv4_prefixlen]->arg,
			      argv[idx_route_distinguisher]->arg,
			      argv[idx_label]->arg, AFI_L2VPN, SAFI_EVPN, NULL,
			      0, 0, BGP_EVPN_IP_PREFIX_ROUTE,
			      argv[idx_esi]->arg, argv[idx_gwip]->arg,
			      argv[idx_ethtag]->arg, argv[idx_routermac]->arg);
}

/* For testing purpose, static route of EVPN RT-5. */
DEFUN(no_evpnrt5_network,
      no_evpnrt5_network_cmd,
      "no network <A.B.C.D/M|X:X::X:X/M> rd ASN:NN_OR_IP-ADDRESS:NN ethtag WORD label WORD esi WORD gwip <A.B.C.D|X:X::X:X>",
      NO_STR
      "Specify a network to announce via BGP\n"
      "IP prefix\n"
      "IPv6 prefix\n"
      "Specify Route Distinguisher\n"
      "VPN Route Distinguisher\n"
      "Ethernet Tag\n"
      "Ethernet Tag Value\n"
      "BGP label\n"
      "label value\n"
      "Ethernet Segment Identifier\n"
      "ESI value ( 00:11:22:33:44:55:66:77:88:99 format) \n"
      "Gateway IP\n" "Gateway IP ( A.B.C.D )\n" "Gateway IPv6 ( X:X::X:X )\n")
{
	int idx_ipv4_prefixlen = 2;
	int idx_ext_community = 4;
	int idx_label = 8;
	int idx_ethtag = 6;
	int idx_esi = 10;
	int idx_gwip = 12;

	return bgp_static_set(vty, true, argv[idx_ipv4_prefixlen]->arg,
			      argv[idx_ext_community]->arg,
			      argv[idx_label]->arg, AFI_L2VPN, SAFI_EVPN, NULL,
			      0, 0, BGP_EVPN_IP_PREFIX_ROUTE, argv[idx_esi]->arg,
			      argv[idx_gwip]->arg, argv[idx_ethtag]->arg, NULL);
}

/* Remove a route target from a configured route target list and free it */
static void evpn_l2vni_cfgd_rt_list_del(struct bgp_evpn_cfgd_rt_slu_head *head,
					struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	bgp_evpn_cfgd_rt_slu_del(head, cfgd_rt);
	bgp_evpn_cfgd_rt_free(cfgd_rt);
}

/* Insert a route target into a configured route target list, taking
 * ownership. Duplicates (normally caught by the CLI) are freed.
 */
static void evpn_l2vni_cfgd_rt_list_add(struct bgp_evpn_cfgd_rt_slu_head *head,
					struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	if (bgp_evpn_cfgd_rt_slu_add(head, cfgd_rt))
		bgp_evpn_cfgd_rt_free(cfgd_rt);
}

/*
 * Configure an import route target for an L2VNI (vty handler). Caller expected to
 * check that this is a change. Takes ownership of cfgd_rt.
 */
static void evpn_configure_import_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
					       struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	/* If the VNI is "live", we need to uninstall routes using the current
	 * import RT(s) first before we update the import RT, and subsequently
	 * install routes.
	 */
	if (is_vni_live(vpn))
		bgp_evpn_uninstall_routes(bgp, vpn);

	/* Cleanup the RT to VNI mapping */
	bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);

	evpn_l2vni_cfgd_rt_list_add(&vpn->rt_config->cfgd_import, cfgd_rt);

	/* Rebuild the effective RTs (this also removes the implicit auto
	 * RT) and the RT to VNI mapping
	 */
	bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);
	bgp_evpn_map_vni_to_its_rts(bgp, vpn);

	/* Install routes that match new import RT */
	if (is_vni_live(vpn))
		bgp_evpn_install_routes(bgp, vpn);
}

/*
 * Unconfigure import route target(s) of an L2VNI (vty handler). cfgd_rt is NULL
 * when all import route targets should be removed.
 */
static void evpn_unconfigure_import_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
						 const struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	struct bgp_evpn_cfgd_rt *existing;

	/* Along the lines of "configure" except we have to reset to the
	 * automatic value.
	 */
	if (is_vni_live(vpn))
		bgp_evpn_uninstall_routes(bgp, vpn);

	/* Cleanup the RT to VNI mapping */
	bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);

	/* Delete all import RTs */
	if (cfgd_rt == NULL) {
		while ((existing = bgp_evpn_cfgd_rt_slu_pop(&rt_config->cfgd_import)))
			bgp_evpn_cfgd_rt_free(existing);
	}

	/* Delete a specific import RT */
	else {
		existing = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt);
		if (existing)
			evpn_l2vni_cfgd_rt_list_del(&rt_config->cfgd_import, existing);
	}

	/* Rebuild the effective RTs (this also restores the implicit auto
	 * RT if the last manual import RT was removed) and the RT to VNI
	 * mapping
	 */
	bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);
	bgp_evpn_map_vni_to_its_rts(bgp, vpn);

	/* Install routes that match new import RT */
	if (is_vni_live(vpn))
		bgp_evpn_install_routes(bgp, vpn);
}

/*
 * Configure an export route target for an L2VNI (vty handler). Caller expected to
 * check that this is a change. Takes ownership of cfgd_rt.
 */
static void evpn_configure_export_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
					       struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	evpn_l2vni_cfgd_rt_list_add(&vpn->rt_config->cfgd_export, cfgd_rt);

	/* Rebuild the effective RTs (this also removes the implicit auto
	 * RT)
	 */
	bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);

	if (is_vni_live(vpn))
		bgp_evpn_handle_export_rt_change(bgp, vpn);
}

/*
 * Unconfigure export route target(s) of an L2VNI (vty handler). cfgd_rt is NULL
 * when all export route targets should be removed.
 */
static void evpn_unconfigure_export_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
						 const struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	struct bgp_evpn_cfgd_rt *existing;

	/* Delete all export RTs */
	if (cfgd_rt == NULL) {
		while ((existing = bgp_evpn_cfgd_rt_slu_pop(&rt_config->cfgd_export)))
			bgp_evpn_cfgd_rt_free(existing);
	}

	/* Delete a specific export RT */
	else {
		existing = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt);
		if (existing)
			evpn_l2vni_cfgd_rt_list_del(&rt_config->cfgd_export, existing);
	}

	/* Rebuild the effective RTs (this also restores the implicit auto
	 * RT if the last manual export RT was removed)
	 */
	bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);

	if (is_vni_live(vpn))
		bgp_evpn_handle_export_rt_change(bgp, vpn);
}

/*
 * Configure the auto import RT state for an L2VNI (vty handler).
 */
static void evpn_configure_import_auto_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
						    enum bgp_evpn_autort_cfgd autort)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	if (rt_config->autort_cfgd_import == autort)
		return; /* Already configured */

	if (is_vni_live(vpn))
		bgp_evpn_uninstall_routes(bgp, vpn);

	/* Cleanup the RT to VNI mapping */
	bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);

	rt_config->autort_cfgd_import = autort;

	/* Rebuild the effective RTs and the RT to VNI mapping */
	bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);
	bgp_evpn_map_vni_to_its_rts(bgp, vpn);

	/* Install routes that match new import RT */
	if (is_vni_live(vpn))
		bgp_evpn_install_routes(bgp, vpn);
}

/*
 * Unconfigure the auto import RT state for an L2VNI (vty handler).
 */
static void evpn_unconfigure_import_auto_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	if (rt_config->autort_cfgd_import == BGP_EVPN_AUTORT_NOT_CFGD)
		return; /* Already un-configured */

	if (is_vni_live(vpn))
		bgp_evpn_uninstall_routes(bgp, vpn);

	/* Cleanup the RT to VNI mapping */
	bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);

	rt_config->autort_cfgd_import = BGP_EVPN_AUTORT_NOT_CFGD;

	/* Rebuild the effective RTs and the RT to VNI mapping */
	bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);
	bgp_evpn_map_vni_to_its_rts(bgp, vpn);

	/* Install routes that match new import RT */
	if (is_vni_live(vpn))
		bgp_evpn_install_routes(bgp, vpn);
}

/*
 * Configure the auto export RT state for an L2VNI (vty handler).
 */
static void evpn_configure_export_auto_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn,
						    enum bgp_evpn_autort_cfgd autort)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	if (rt_config->autort_cfgd_export == autort)
		return; /* Already configured */

	rt_config->autort_cfgd_export = autort;

	/* Rebuild the effective RTs */
	bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);

	if (is_vni_live(vpn))
		bgp_evpn_handle_export_rt_change(bgp, vpn);
}

/*
 * Unconfigure the auto export RT state for an L2VNI (vty handler).
 */
static void evpn_unconfigure_export_auto_rt_for_l2vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	if (rt_config->autort_cfgd_export == BGP_EVPN_AUTORT_NOT_CFGD)
		return; /* Already un-configured */

	rt_config->autort_cfgd_export = BGP_EVPN_AUTORT_NOT_CFGD;

	/* Rebuild the effective RTs */
	bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);

	if (is_vni_live(vpn))
		bgp_evpn_handle_export_rt_change(bgp, vpn);
}

/*
 * Configure RD for VRF
 */
static void evpn_configure_vrf_rd(struct bgp *bgp_vrf, struct prefix_rd *rd,
				  const char *rd_pretty)
{
	/* If we have already advertise type-5 routes with a different RD, we
	 * have to delete and withdraw them first
	 */
	bgp_evpn_handle_vrf_rd_change(bgp_vrf, 1);

	if (bgp_vrf->vrf_prd_pretty)
		XFREE(MTYPE_BGP_NAME, bgp_vrf->vrf_prd_pretty);

	/* update RD */
	memcpy(&bgp_vrf->vrf_prd, rd, sizeof(struct prefix_rd));
	bgp_vrf->vrf_prd_pretty = XSTRDUP(MTYPE_BGP_NAME, rd_pretty);
	SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_RD_CFGD);

	/* We have a new RD for VRF.
	 * Advertise all type-5 routes again with the new RD
	 */
	bgp_evpn_handle_vrf_rd_change(bgp_vrf, 0);
}

/*
 * Unconfigure RD for VRF
 */
static void evpn_unconfigure_vrf_rd(struct bgp *bgp_vrf)
{
	/* If we have already advertise type-5 routes with a different RD, we
	 * have to delete and withdraw them first
	 */
	bgp_evpn_handle_vrf_rd_change(bgp_vrf, 1);

	/* fall back to default RD */
	UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_RD_CFGD);
	bgp_evpn_derive_auto_rd_for_vrf(bgp_vrf);
	if (bgp_vrf->vrf_prd_pretty)
		XFREE(MTYPE_BGP_NAME, bgp_vrf->vrf_prd_pretty);
	/* We have a new RD for VRF.
	 * Advertise all type-5 routes again with the new RD
	 */
	bgp_evpn_handle_vrf_rd_change(bgp_vrf, 0);
}

/*
 * Configure RD for a VNI (vty handler)
 */
static void evpn_configure_rd(struct bgp *bgp, struct bgpevpn *vpn,
			      struct prefix_rd *rd, const char *rd_pretty)
{
	/* If the VNI is "live", we need to delete and withdraw this VNI's
	 * local routes with the prior RD first. Then, after updating RD,
	 * need to re-advertise.
	 */
	if (is_vni_live(vpn))
		bgp_evpn_handle_rd_change(bgp, vpn, 1);

	if (vpn->prd_pretty)
		XFREE(MTYPE_BGP_NAME, vpn->prd_pretty);
	/* update RD */
	memcpy(&vpn->prd, rd, sizeof(struct prefix_rd));
	vpn->prd_pretty = XSTRDUP(MTYPE_BGP_NAME, rd_pretty);
	SET_FLAG(vpn->flags, VNI_FLAG_RD_CFGD);

	if (is_vni_live(vpn))
		bgp_evpn_handle_rd_change(bgp, vpn, 0);
}

/*
 * Unconfigure RD for a VNI (vty handler)
 */
static void evpn_unconfigure_rd(struct bgp *bgp, struct bgpevpn *vpn)
{
	/* If the VNI is "live", we need to delete and withdraw this VNI's
	 * local routes with the prior RD first. Then, after resetting RD
	 * to automatic value, need to re-advertise.
	 */
	if (is_vni_live(vpn))
		bgp_evpn_handle_rd_change(bgp, vpn, 1);

	/* reset RD to default */
	bgp_evpn_derive_auto_rd(bgp, vpn);

	if (is_vni_live(vpn))
		bgp_evpn_handle_rd_change(bgp, vpn, 0);
}

/*
 * Create VNI, if not already present (VTY handler). Mark as configured.
 */
static struct bgpevpn *evpn_create_update_vni(struct bgp *bgp, vni_t vni)
{
	struct bgpevpn *vpn;
	struct in_addr mcast_grp = {INADDR_ANY};
	struct ipaddr orignator_ip = {};

	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (!vpn) {
		/* Check if this L2VNI is already configured as L3VNI */
		if (bgp_evpn_lookup_l3vni_l2vni_table(vni)) {
			flog_err(
				EC_BGP_VNI,
				"%u: Failed to create L2VNI %u, it is configured as L3VNI",
				bgp->vrf_id, vni);
			return NULL;
		}

		/* tenant vrf will be updated when we get local_vni_add from
		 * zebra
		 */
		ipaddr_set_v4(&orignator_ip, bgp->router_id);
		vpn = bgp_evpn_new(bgp, vni, &orignator_ip, 0, mcast_grp, 0);
	}

	/* Mark as configured. */
	SET_FLAG(vpn->flags, VNI_FLAG_CFGD);
	return vpn;
}

/*
 * Delete VNI. If VNI does not exist in the system (i.e., just
 * configuration), all that is needed is to free it. Otherwise,
 * any parameters configured for the VNI need to be reset (with
 * appropriate action) and the VNI marked as unconfigured; the
 * VNI will continue to exist, purely as a "learnt" entity.
 */
static void evpn_delete_vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	/* SRv6 L2 EVPN: the per-EVI local decap routes (End.DT2U unicast +
	 * BUM) are installed by bgpd via zclient_send_localsid and are NOT
	 * cleaned up by the RD/RT unconfigure below, so remove them here on
	 * "no evi N". Runs in both the free and keep-as-learnt branches.
	 */
	if (is_vpn_srv6(vpn))
		bgp_evpn_srv6_uninstall_local_decap(bgp, vpn, /*keep_cache=*/false);

	if (!is_vni_live(vpn)) {
		bgp_evpn_free(bgp, vpn);
		return;
	}

	/* We need to take the unconfigure action for each parameter of this VNI
	 * that is configured. Some optimization is possible, but not worth the
	 * additional code for an operation that should be pretty rare.
	 */
	UNSET_FLAG(vpn->flags, VNI_FLAG_CFGD);

	/* Clear any explicit auto route-target configuration. */
	if (vpn->rt_config->autort_cfgd_export != BGP_EVPN_AUTORT_NOT_CFGD)
		evpn_unconfigure_export_auto_rt_for_l2vni(bgp, vpn);
	if (vpn->rt_config->autort_cfgd_import != BGP_EVPN_AUTORT_NOT_CFGD)
		evpn_unconfigure_import_auto_rt_for_l2vni(bgp, vpn);

	/* Deal with the export side - RD and export RT changes. */
	if (is_rd_configured(vpn))
		evpn_unconfigure_rd(bgp, vpn);
	if (bgp_evpn_l2vni_has_manual_export_rt_cfgd(vpn))
		evpn_unconfigure_export_rt_for_l2vni(bgp, vpn, NULL);

	/* Next, deal with the import side. */
	if (bgp_evpn_l2vni_has_manual_import_rt_cfgd(vpn))
		evpn_unconfigure_import_rt_for_l2vni(bgp, vpn, NULL);

	/* Back to the global flooding mode. */
	if (vpn->vxlan_flood_ctrl != VXLAN_FLOOD_INHERIT_GLOBAL) {
		vpn->vxlan_flood_ctrl = VXLAN_FLOOD_INHERIT_GLOBAL;
		bgp_evpn_flood_control_change(bgp);
	}
}

/*
 * Display import RT mapping to VRFs (vty handler)
 * bgp_evpn: evpn bgp instance
 */
static void evpn_show_vrf_import_rts(struct vty *vty, struct bgp *bgp_evpn, json_object *json)
{
	struct bgp_evpn_vrf_fq_irt_node *fq_irt;
	struct bgp_evpn_vrf_wildcard_irt_node *wildcard_irt;

	/* Wildcard import RTs are shown before the fully-qualified ones. */
	frr_each (bgp_evpn_vrf_wildcard_irt, &bgp_evpn->vrf_wildcard_irt_nodes, wildcard_irt)
		display_vrf_wildcard_import_rt(vty, wildcard_irt, json);

	frr_each (bgp_evpn_vrf_fq_irt, &bgp_evpn->vrf_fq_irt_nodes, fq_irt)
		display_vrf_import_rt(vty, fq_irt, json);
}

/*
 * Display import RT mapping to VNIs (vty handler)
 */
static void evpn_show_l2vni_import_rts(struct vty *vty, struct bgp *bgp, json_object *json)
{
	struct bgp_evpn_l2vni_fq_irt_node *fq_irt;
	struct bgp_evpn_l2vni_wildcard_irt_node *wildcard_irt;

	/* Wildcard import RTs are shown before the fully-qualified ones. */
	frr_each (bgp_evpn_l2vni_wildcard_irt, &bgp->l2vni_wildcard_irt_nodes, wildcard_irt)
		display_l2vni_wildcard_import_rt(vty, wildcard_irt, json);

	frr_each (bgp_evpn_l2vni_fq_irt, &bgp->l2vni_fq_irt_nodes, fq_irt)
		display_l2vni_import_rt(vty, fq_irt, json);
}

/*
 * Display EVPN routes for all VNIs - vty handler.
 */
static void evpn_show_routes_vni_all(struct vty *vty, struct bgp *bgp, int type,
				     bool mac_table, const union sockunion *vtep_ip,
				     json_object *json, int detail)
{
	uint32_t num_vnis;
	struct vni_walk_ctx wctx;

	num_vnis = hashcount(bgp->vnihash);
	if (!num_vnis)
		return;
	memset(&wctx, 0, sizeof(wctx));
	wctx.bgp = bgp;
	wctx.vty = vty;
	wctx.type = type;
	wctx.mac_table = mac_table;
	SET_IPADDR_NONE(&wctx.vtep_ip);
	if (vtep_ip) {
		if (sockunion_family(vtep_ip) == AF_INET)
			ipaddr_set_v4(&wctx.vtep_ip, vtep_ip->sin.sin_addr);
		else if (sockunion_family(vtep_ip) == AF_INET6)
			ipaddr_set_v6(&wctx.vtep_ip, &vtep_ip->sin6.sin6_addr);
	}
	wctx.json = json;
	wctx.detail = detail;
	hash_iterate(bgp->vnihash, (void (*)(struct hash_bucket *,
					     void *))show_vni_routes_hash,
		     &wctx);
}

/*
 * Display EVPN routes for all VNIs & all types - vty handler.
 */
static void evpn_show_routes_vni_all_type_all(struct vty *vty, struct bgp *bgp,
					      const union sockunion *vtep_ip,
					      json_object *json, int detail)
{
	uint32_t num_vnis;
	struct vni_walk_ctx wctx;

	num_vnis = hashcount(bgp->vnihash);
	if (!num_vnis)
		return;

	memset(&wctx, 0, sizeof(struct vni_walk_ctx));
	wctx.bgp = bgp;
	wctx.vty = vty;
	SET_IPADDR_NONE(&wctx.vtep_ip);
	if (vtep_ip) {
		if (sockunion_family(vtep_ip) == AF_INET)
			ipaddr_set_v4(&wctx.vtep_ip, vtep_ip->sin.sin_addr);
		else if (sockunion_family(vtep_ip) == AF_INET6)
			ipaddr_set_v6(&wctx.vtep_ip, &vtep_ip->sin6.sin6_addr);
	}
	wctx.json = json;
	wctx.detail = detail;
	hash_iterate(bgp->vnihash,
		     (void (*)(struct hash_bucket *,
			       void *))show_vni_routes_all_hash,
		     &wctx);
}

/*
 * Display EVPN routes for a VNI -- for specific type-3 route (vty handler).
 */
static void evpn_show_route_vni_multicast(struct vty *vty, struct bgp *bgp,
					  vni_t vni, struct ipaddr *orig_ip,
					  json_object *json)
{
	struct bgpevpn *vpn;
	struct prefix_evpn p;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi;
	uint32_t path_cnt = 0;
	afi_t afi;
	safi_t safi;
	json_object *json_paths = NULL;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* Locate VNI. */
	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (!vpn) {
		vty_out(vty, "VNI not found\n");
		return;
	}

	/* See if route exists. */
	build_evpn_type3_prefix(&p, orig_ip);
	dest = bgp_evpn_vni_node_lookup(vpn, &p, NULL);
	if (!dest || !bgp_dest_has_bgp_path_info_data(dest)) {
		if (!json)
			vty_out(vty, "%% Network not in table\n");

		return;
	}

	if (json)
		json_paths = json_object_new_array();

	/* Prefix and num paths displayed once per prefix. */
	route_vty_out_detail_header(vty, bgp, dest, bgp_dest_get_prefix(dest),
				    NULL, afi, safi, json, false, true);

	/* Display each path for this prefix. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		json_object *json_path = NULL;

		if (json)
			json_path = json_object_new_array();

		route_vty_out_detail(vty, bgp, dest, bgp_dest_get_prefix(dest), pi, afi, safi,
				     RPKI_NOT_BEING_USED, json_path, NULL, 0);

		if (json)
			json_object_array_add(json_paths, json_path);

		path_cnt++;
	}

	if (json) {
		if (path_cnt)
			json_object_object_add(json, "paths", json_paths);

		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		vty_out(vty, "\nDisplayed %u paths for requested prefix\n",
			path_cnt);
	}
}

/*
 * Display EVPN routes for a VNI -- for specific MAC and/or IP (vty handler).
 * By definition, only matching type-2 route will be displayed.
 */
static void evpn_show_route_vni_macip(struct vty *vty, struct bgp *bgp,
				      vni_t vni, struct ethaddr *mac,
				      struct ipaddr *ip, json_object *json)
{
	struct bgpevpn *vpn;
	struct prefix_evpn p;
	struct prefix_evpn tmp_p;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi;
	uint32_t path_cnt = 0;
	afi_t afi;
	safi_t safi;
	json_object *json_paths = NULL;
	struct ethaddr empty_mac = {};
	struct ipaddr empty_ip = {};
	const struct prefix_evpn *evp;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* Locate VNI. */
	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (!vpn) {
		if (!json)
			vty_out(vty, "VNI not found\n");
		return;
	}

	build_evpn_type2_prefix(&p, mac ? mac : &empty_mac,
				ip ? ip : &empty_ip);

	/* See if route exists. Look for both non-sticky and sticky. */
	dest = bgp_evpn_vni_node_lookup(vpn, &p, NULL);
	if (!dest || !bgp_dest_has_bgp_path_info_data(dest)) {
		if (!json)
			vty_out(vty, "%% Network not in table\n");

		return;
	}

	/*
	 * MAC is per-path, we have to walk the path_info's and look for it
	 * first here.
	 */
	if (ip && !IS_IPADDR_NONE(ip) && mac) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (memcmp(mac, evpn_type2_path_info_get_mac(pi),
				   sizeof(*mac)) == 0)
				break;
		}

		if (!pi) {
			if (!json)
				vty_out(vty, "%% Network not in table\n");
			return;
		}
	}

	if (json)
		json_paths = json_object_new_array();

	/* Prefix and num paths displayed once per prefix. */
	route_vty_out_detail_header(vty, bgp, dest, (struct prefix *)&p, NULL,
				    afi, safi, json, false, true);

	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	/* Display each path for this prefix. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		json_object *json_path = NULL;

		/* skip non-matching MACs */
		if (ip && !IS_IPADDR_NONE(ip) && mac &&
		    memcmp(mac, evpn_type2_path_info_get_mac(pi), sizeof(*mac)) != 0)
			continue;

		if (json)
			json_path = json_object_new_array();

		/*
		 * VNI table MAC-IP prefixes don't have MAC so
		 * make sure it's set from path info
		 * here.
		 */
		if (is_evpn_prefix_ipaddr_none(evp)) {
			/* VNI MAC -> Global */
			evpn_type2_prefix_global_copy(&tmp_p, evp,
						      NULL /* mac */,
						      evpn_type2_path_info_get_ip(
							      pi));
		} else {
			/* VNI IP -> Global */
			evpn_type2_prefix_global_copy(&tmp_p, evp,
						      evpn_type2_path_info_get_mac(
							      pi),
						      NULL /* ip */);
		}

		route_vty_out_detail(vty, bgp, dest, (struct prefix *)&tmp_p, pi, afi, safi,
				     RPKI_NOT_BEING_USED, json_path, NULL, 0);

		if (json)
			json_object_array_add(json_paths, json_path);

		path_cnt++;
	}

	if (json) {
		if (path_cnt)
			json_object_object_add(json, "paths", json_paths);

		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		vty_out(vty, "\nDisplayed %u paths for requested prefix\n",
			path_cnt);
	}
}

/* Disaplay EVPN routes for a ESI - VTY handler */
static void evpn_show_routes_esi(struct vty *vty, struct bgp *bgp,
				 esi_t *esi, json_object *json)
{
	struct bgp_evpn_es *es = NULL;

	/* locate the ES */
	es = bgp_evpn_es_find(esi);
	if (!es) {
		if (!json)
			vty_out(vty, "ESI not found\n");
		return;
	}

	show_esi_routes(bgp, es, vty, json);
}

/*
 * Display EVPN routes for a VNI - vty handler.
 * If 'type' is non-zero, only routes matching that type are shown.
 * If the vtep_ip is non zero, only routes behind that vtep are shown
 */
static void evpn_show_routes_vni(struct vty *vty, struct bgp *bgp, vni_t vni,
				 int type, bool mac_table,
				 const union sockunion *_vtep_ip, json_object *json)
{
	struct bgpevpn *vpn;
	struct ipaddr vtep_ip;

	/* Locate VNI. */
	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (!vpn) {
		if (!json)
			vty_out(vty, "VNI not found\n");
		return;
	}

	if (_vtep_ip && sockunion_family(_vtep_ip) == AF_INET)
		ipaddr_set_v4(&vtep_ip, _vtep_ip->sin.sin_addr);
	else if (_vtep_ip && sockunion_family(_vtep_ip) == AF_INET6)
		ipaddr_set_v6(&vtep_ip, &_vtep_ip->sin6.sin6_addr);
	else
		SET_IPADDR_NONE(&vtep_ip);

	/* Walk this VNI's route table and display appropriate routes. */
	show_vni_routes(bgp, vpn, vty, type, mac_table, &vtep_ip, json, 0);
}

/*
 * Display BGP EVPN routing table -- across all RDs for a given IP
 * prefix (vty handler).
 */
static void evpn_show_route_rd_all_prefix(struct vty *vty, struct bgp *bgp,
					  struct prefix *ip_prefix, json_object *json)
{
	struct prefix_evpn p;
	struct bgp_dest *rd_dest;
	struct bgp_dest *rn;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	uint32_t prefix_cnt = 0, path_cnt = 0;
	struct bgp_table *rib = bgp->rib[afi][safi];

	build_type5_prefix_from_ip_prefix(&p, ip_prefix);

	for (rd_dest = bgp_table_top(rib); rd_dest; rd_dest = bgp_route_next(rd_dest)) {
		json_object *json_paths = NULL;
		json_object *json_rd = NULL;
		char rd_str[RD_ADDRSTRLEN];
		const struct prefix *rd_destp = bgp_dest_get_prefix(rd_dest);
		struct bgp_table *table;
		uint32_t local_path_cnt = 0;

		table = bgp_dest_get_bgp_table_info(rd_dest);
		if (table == NULL)
			continue;

		rn = bgp_safi_node_lookup(rib, safi, (struct prefix *)&p,
					  (struct prefix_rd *)rd_destp);
		if (!rn)
			continue;
		if (!bgp_dest_has_bgp_path_info_data(rn)) {
			bgp_dest_unlock_node(rn);
			continue;
		}

		prefix_rd2str((struct prefix_rd *)rd_destp, rd_str, sizeof(rd_str),
			      bgp->asnotation);

		if (json) {
			json_rd = json_object_new_object();
			json_paths = json_object_new_array();
		}

		bgp_evpn_show_route_rd_header(vty, rd_dest, json_rd, rd_str, RD_ADDRSTRLEN);

		route_vty_out_detail_header(vty, bgp, rn, bgp_dest_get_prefix(rn),
					    (struct prefix_rd *)rd_destp, afi, safi, json_rd,
					    false, false);

		for (pi = bgp_dest_get_bgp_path_info(rn); pi; pi = pi->next) {
			json_object *json_path = NULL;

			if (json)
				json_path = json_object_new_array();

			route_vty_out_detail(vty, bgp, rn, bgp_dest_get_prefix(rn), pi, afi, safi,
					     RPKI_NOT_BEING_USED, json_path, NULL, 0);

			if (json)
				json_object_array_add(json_paths, json_path);

			local_path_cnt++;
		}

		path_cnt += local_path_cnt;

		if (json) {
			if (local_path_cnt) {
				json_object_object_add(json_rd, "paths", json_paths);
				json_object_object_add(json, rd_str, json_rd);
			} else {
				/* Defensive: parent-add was skipped, so
				 * release the per-iteration objects to
				 * avoid leaking them with the parent.
				 */
				json_object_free(json_paths);
				json_object_free(json_rd);
			}
		}

		if (local_path_cnt)
			prefix_cnt++;

		bgp_dest_unlock_node(rn);
	}

	if (json) {
		json_object_int_add(json, "numPrefix", prefix_cnt);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		if (prefix_cnt == 0)
			vty_out(vty, "%% Network not in table\n");
		else
			vty_out(vty, "\nDisplayed %u prefixes (%u paths)\n", prefix_cnt, path_cnt);
	}
}


/*
 * Display BGP EVPN routing table -- for specific RD and MAC and/or
 * IP (vty handler). By definition, only matching type-2 route will be
 * displayed.
 */
static void evpn_show_route_rd_macip(struct vty *vty, struct bgp *bgp,
				     struct prefix_rd *prd, struct ethaddr *mac,
				     struct ipaddr *ip, json_object *json)
{
	struct prefix_evpn p;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi;
	afi_t afi;
	safi_t safi;
	uint32_t path_cnt = 0;
	json_object *json_paths = NULL;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* See if route exists. Look for both non-sticky and sticky. */
	build_evpn_type2_prefix(&p, mac, ip);
	dest = bgp_safi_node_lookup(bgp->rib[afi][safi], safi,
				    (struct prefix *)&p, prd);
	if (!dest || !bgp_dest_has_bgp_path_info_data(dest)) {
		if (!json)
			vty_out(vty, "%% Network not in table\n");

		return;
	}

	/* Prefix and num paths displayed once per prefix. */
	route_vty_out_detail_header(vty, bgp, dest, bgp_dest_get_prefix(dest),
				    prd, afi, safi, json, false, false);

	if (json)
		json_paths = json_object_new_array();

	/* Display each path for this prefix. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		json_object *json_path = NULL;

		if (json)
			json_path = json_object_new_array();

		route_vty_out_detail(vty, bgp, dest, bgp_dest_get_prefix(dest), pi, afi, safi,
				     RPKI_NOT_BEING_USED, json_path, NULL, 0);

		if (json)
			json_object_array_add(json_paths, json_path);

		path_cnt++;
	}

	if (json) {
		if (path_cnt)
			json_object_object_add(json, "paths", json_paths);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		vty_out(vty, "\nDisplayed %u paths for requested prefix\n",
			path_cnt);
	}
}

/*
 * Display BGP EVPN routing table -- for specific RD and prefix
 * (vty handler). By definition, only matching type-5 route will be
 * displayed.
 */
static void evpn_show_route_rd_prefix(struct vty *vty, struct bgp *bgp, struct prefix_rd *prd,
				      struct prefix *ip_prefix, json_object *json)
{
	struct prefix_evpn p;
	struct bgp_dest *rn BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi;
	afi_t afi;
	safi_t safi;
	uint32_t path_cnt = 0;
	json_object *json_paths = NULL;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* Build type-5 prefix. */
	build_type5_prefix_from_ip_prefix(&p, ip_prefix);

	/* See if route exists. */
	rn = bgp_safi_node_lookup(bgp->rib[afi][safi], safi, (struct prefix *)&p, prd);
	if (!rn || !bgp_dest_has_bgp_path_info_data(rn)) {
		if (!json)
			vty_out(vty, "%% Network not in table\n");
		return;
	}

	/* Prefix and num paths displayed once per prefix. */
	route_vty_out_detail_header(vty, bgp, rn, bgp_dest_get_prefix(rn), prd, afi, safi, json,
				    false, false);

	if (json)
		json_paths = json_object_new_array();

	/* Display each path for this prefix. */
	for (pi = bgp_dest_get_bgp_path_info(rn); pi; pi = pi->next) {
		json_object *json_path = NULL;

		if (json)
			json_path = json_object_new_array();

		route_vty_out_detail(vty, bgp, rn, bgp_dest_get_prefix(rn), pi, afi, safi,
				     RPKI_NOT_BEING_USED, json_path, NULL, 0);

		if (json)
			json_object_array_add(json_paths, json_path);

		path_cnt++;
	}

	if (json) {
		if (path_cnt)
			json_object_object_add(json, "paths", json_paths);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		vty_out(vty, "\nDisplayed %u paths for requested prefix\n", path_cnt);
	}
}

/*
 * Display BGP EVPN routing table -- for specific RD (vty handler)
 * If 'type' is non-zero, only routes matching that type are shown.
 */
static void evpn_show_route_rd(struct vty *vty, struct bgp *bgp, struct prefix_rd *prd, int type,
			       json_object *json, bool brief)
{
	struct bgp_dest *rd_dest;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	int rd_header = 1;
	afi_t afi;
	safi_t safi;
	uint32_t prefix_cnt, path_cnt, rd_prefix_cnt;
	json_object *json_rd = NULL;
	json_object *json_rd_prefixes = NULL;
	int add_rd_to_json = 0;
	int prefix_path_count, multi_path_count;
	bool best_path_selected;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;
	prefix_cnt = path_cnt = rd_prefix_cnt = 0;

	rd_dest = bgp_node_lookup(bgp->rib[afi][safi], (struct prefix *)prd);
	if (!rd_dest)
		return;

	table = bgp_dest_get_bgp_table_info(rd_dest);
	if (table == NULL) {
		bgp_dest_unlock_node(rd_dest);
		return;
	}

	if (json) {
		json_rd = json_object_new_object();
		if (brief) {
			/*
			 * Brief output: keep RD object as a struct of named
			 * fields. Per-prefix entries live in their own
			 * "prefixes" sub-object so the collection is not
			 * mixed with scalar metadata like "numPrefixes".
			 */
			json_rd_prefixes = json_object_new_object();
		} else {
			json_object_string_addf(json_rd, "rd", BGP_RD_AS_FORMAT(bgp->asnotation),
						prd);
		}
	}

	bgp_dest_unlock_node(rd_dest);

	/* Display all prefixes with this RD. */
	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		const struct prefix_evpn *evp =
			(const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		json_object *json_prefix = NULL;
		json_object *json_paths = NULL;
		json_object *json_flags = NULL; /* contains flags under a prefix */
		int add_prefix_to_json = 0;

		if (type && evp->prefix.route_type != type)
			continue;

		if (json)
			json_prefix = json_object_new_object();

		pi = bgp_dest_get_bgp_path_info(dest);
		if (pi) {
			/* RD header and legend - once overall. */
			if (rd_header && !json) {
				vty_out(vty,
					"EVPN type-1 prefix: [1]:[EthTag]:[ESI]:[IPlen]:[VTEP-IP]:[Frag-id]\n");
				vty_out(vty,
					"EVPN type-2 prefix: [2]:[EthTag]:[MAClen]:[MAC]\n");
				vty_out(vty,
					"EVPN type-3 prefix: [3]:[EthTag]:[IPlen]:[OrigIP]\n");
				vty_out(vty,
					"EVPN type-4 prefix: [4]:[ESI]:[IPlen]:[OrigIP]\n");
				vty_out(vty,
					"EVPN type-5 prefix: [5]:[EthTag]:[IPlen]:[IP]\n\n");
				rd_header = 0;
			}

			if (!brief)
				/* Prefix and num paths displayed once per prefix. */
				route_vty_out_detail_header(vty, bgp, dest,
							    bgp_dest_get_prefix(dest), prd, afi,
							    safi, json_prefix, false, false);

			prefix_cnt++;
			rd_prefix_cnt++;
		}

		prefix_path_count = 0;
		best_path_selected = false;
		multi_path_count = 0;
		if (json && !brief)
			json_paths = json_object_new_array();

		/* Display each path for this prefix. */
		for (; pi; pi = pi->next) {
			json_object *json_path = NULL;

			if (!brief) {
				if (json)
					json_path = json_object_new_array();

				route_vty_out_detail(vty, bgp, dest, bgp_dest_get_prefix(dest), pi,
						     afi, safi, RPKI_NOT_BEING_USED, json_path,
						     NULL, 0);

				if (json)
					json_object_array_add(json_paths, json_path);
			}

			path_cnt++;
			add_prefix_to_json = 1;
			add_rd_to_json = 1;

			prefix_path_count++;
			if (CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH))
				multi_path_count++;
			if (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED))
				best_path_selected = true;
		}

		if (json) {
			json_object_int_add(json_prefix, "pathCount", prefix_path_count);
			/* add +1 to the multipath count because it does
			 * not include the best path itself
			 */
			if (best_path_selected)
				json_object_int_add(json_prefix, "multiPathCount",
						    multi_path_count + 1);
			else
				json_object_int_add(json_prefix, "multiPathCount",
						    multi_path_count);

			if (add_prefix_to_json) {
				if (!brief)
					json_object_object_add(json_prefix, "paths", json_paths);

				json_flags = json_object_new_object();
				json_object_boolean_add(json_flags, "bestPathExists",
							best_path_selected);
				json_object_object_add(json_prefix, "flags", json_flags);

				if (brief)
					json_object_object_addf(json_rd_prefixes, json_prefix,
								"%pFX", evp);
				else
					json_object_object_addf(json_rd, json_prefix, "%pFX", evp);
			} else {
				if (!brief) {
					json_object_free(json_paths);
					json_paths = NULL;
				}
				json_object_free(json_prefix);
				json_object_free(json_flags);
				json_prefix = NULL;
				json_flags = NULL;
			}
		}
	}

	if (json) {
		if (add_rd_to_json) {
			if (brief) {
				json_object_int_add(json_rd, "numPrefixes", rd_prefix_cnt);
				json_object_object_add(json_rd, "prefixes", json_rd_prefixes);
				json_rd_prefixes = NULL;
			}
			json_object_object_addf(
				json, json_rd,
				BGP_RD_AS_FORMAT(bgp->asnotation), prd);
		} else {
			json_object_free(json_rd);
			json_rd = NULL;
			if (json_rd_prefixes) {
				json_object_free(json_rd_prefixes);
				json_rd_prefixes = NULL;
			}
		}

		if (!brief) {
			json_object_int_add(json, "numPrefix", prefix_cnt);
			json_object_int_add(json, "numPaths", path_cnt);
		}
	} else {
		if (prefix_cnt == 0)
			vty_out(vty, "No prefixes exist with this RD%s\n",
				type ? " (of requested type)" : "");
		else
			vty_out(vty,
				"\nDisplayed %u prefixes (%u paths) with this RD%s\n",
				prefix_cnt, path_cnt,
				type ? " (of requested type)" : "");
	}
}

/*
 * Display BGP EVPN routing table -- all RDs and MAC and/or IP
 * (vty handler).  Only matching type-2 routes will be displayed.
 */
static void evpn_show_route_rd_all_macip(struct vty *vty, struct bgp *bgp,
					 struct ethaddr *mac, struct ipaddr *ip,
					 json_object *json)
{
	struct bgp_dest *rd_dest;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	uint32_t prefix_cnt, path_cnt;
	prefix_cnt = path_cnt = 0;

	/* EVPN routing table is a 2-level table with the first level being
	 * the RD. We need to look in every RD we know about.
	 */
	for (rd_dest = bgp_table_top(bgp->rib[afi][safi]); rd_dest;
	     rd_dest = bgp_route_next(rd_dest)) {
		json_object *json_paths = NULL;  /* paths array for prefix */
		json_object *json_prefix = NULL; /* prefix within an RD */
		json_object *json_rd = NULL;     /* holds all prefixes for RD */
		char rd_str[RD_ADDRSTRLEN];
		int add_rd_to_json = 0;
		struct prefix_evpn ep;
		const struct prefix *rd_destp = bgp_dest_get_prefix(rd_dest);

		table = bgp_dest_get_bgp_table_info(rd_dest);
		if (table == NULL)
			continue;

		prefix_rd2str((struct prefix_rd *)rd_destp, rd_str,
			      sizeof(rd_str), bgp->asnotation);

		/* Construct an RT-2 from the user-supplied mac(ip),
		 * then search the l2vpn evpn table for it.
		 */
		build_evpn_type2_prefix(&ep, mac, ip);
		dest = bgp_safi_node_lookup(bgp->rib[afi][safi], safi,
					    (struct prefix *)&ep,
					    (struct prefix_rd *)rd_destp);
		if (!dest)
			continue;

		if (json)
			json_rd = json_object_new_object();

		const struct prefix *p = bgp_dest_get_prefix(dest);

		pi = bgp_dest_get_bgp_path_info(dest);
		if (pi) {
			/* RD header - per RD. */
			bgp_evpn_show_route_rd_header(vty, rd_dest, json_rd,
						      rd_str, RD_ADDRSTRLEN);
			prefix_cnt++;
		}

		if (json) {
			json_prefix = json_object_new_object();
			json_paths = json_object_new_array();
			json_object_string_addf(json_prefix, "prefix", "%pFX",
						p);
			json_object_int_add(json_prefix, "prefixLen",
					    p->prefixlen);
		} else
			/* Prefix and num paths displayed once per prefix. */
			route_vty_out_detail_header(vty, bgp, dest, p,
						    (struct prefix_rd *)rd_destp,
						    AFI_L2VPN, SAFI_EVPN,
						    json_prefix, false, false);

		/* For EVPN, the prefix is displayed for each path (to
		 * fit in with code that already exists).
		 */
		for (; pi; pi = pi->next) {
			json_object *json_path = NULL;

			add_rd_to_json = 1;
			path_cnt++;

			if (json)
				json_path = json_object_new_array();

			route_vty_out_detail(vty, bgp, dest, p, pi, AFI_L2VPN, SAFI_EVPN,
					     RPKI_NOT_BEING_USED, json_path, NULL, 0);

			if (json)
				json_object_array_add(json_paths, json_path);
			else
				vty_out(vty, "\n");
		}

		if (json) {
			json_object_object_add(json_prefix, "paths",
					       json_paths);
			json_object_object_addf(json_rd, json_prefix, "%pFX",
						p);
			if (add_rd_to_json)
				json_object_object_add(json, rd_str, json_rd);
			else {
				json_object_free(json_rd);
				json_rd = NULL;
			}
		}

		bgp_dest_unlock_node(dest);
	}

	if (json) {
		json_object_int_add(json, "numPrefix", prefix_cnt);
		json_object_int_add(json, "numPaths", path_cnt);
	} else {
		if (prefix_cnt == 0) {
			vty_out(vty, "No Matching EVPN prefixes exist\n");
		} else {
			vty_out(vty, "Displayed %u prefixes (%u paths)\n",
				prefix_cnt, path_cnt);
		}
	}
}

/*
 * Display BGP EVPN routing table - all routes (vty handler).
 * If 'type' is non-zero, only routes matching that type are shown.
 */
static void evpn_show_all_routes(struct vty *vty, struct bgp *bgp, int type, json_object *json,
				 int detail, bool self_orig, bool brief)
{
	struct bgp_dest *rd_dest;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	int header = detail ? 0 : 1;
	int rd_header;
	afi_t afi;
	safi_t safi;
	uint32_t prefix_cnt, path_cnt, rd_prefix_cnt;
	int first = true;
	int prefix_path_count;
	bool best_path_selected;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;
	prefix_cnt = 0;
	path_cnt = 0;

	/* EVPN routing table is a 2-level table with the first level being
	 * the RD.
	 */
	for (rd_dest = bgp_table_top(bgp->rib[afi][safi]); rd_dest;
	     rd_dest = bgp_route_next(rd_dest)) {
		char rd_str[RD_ADDRSTRLEN];
		json_object *json_rd = NULL; /* contains routes for an RD */
		int add_rd_to_json = 0;
		uint64_t tbl_ver;
		const struct prefix *rd_destp = bgp_dest_get_prefix(rd_dest);

		table = bgp_dest_get_bgp_table_info(rd_dest);
		if (table == NULL)
			continue;

		tbl_ver = table->version;
		prefix_rd2str((struct prefix_rd *)rd_destp, rd_str,
			      sizeof(rd_str), bgp->asnotation);

		if (json) {
			if (first) {
				vty_out(vty, "\"%s\":", rd_str);
				first = false;
			} else {
				vty_out(vty, ",\"%s\":", rd_str);
			}
			json_rd = json_object_new_object();
		}

		rd_header = 1;
		rd_prefix_cnt = 0;

		/* Display all prefixes for an RD */
		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			json_object *json_prefix =
				NULL; /* contains prefix under a RD */
			json_object *json_paths =
				NULL; /* array of paths under a prefix*/
			json_object *json_flags = NULL;
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(
					dest);
			int add_prefix_to_json = 0;
			const struct prefix *p = bgp_dest_get_prefix(dest);

			if (type && evp->prefix.route_type != type)
				continue;

			pi = bgp_dest_get_bgp_path_info(dest);
			if (pi) {
				if (self_orig && (pi->peer != bgp->peer_self))
					continue;

				/* Overall header/legend displayed once. */
				if (header) {
					bgp_evpn_show_route_header(vty, bgp,
								   tbl_ver,
								   json);
					if (!json)
						vty_out(vty,
							"%19s Extended Community\n"
							, " ");
					header = 0;
				}

				/* RD header - per RD. */
				if (rd_header && !brief) {
					bgp_evpn_show_route_rd_header(
						vty, rd_dest, json_rd, rd_str,
						RD_ADDRSTRLEN);
					rd_header = 0;
				}

				prefix_cnt++;
				rd_prefix_cnt++;
			}

			prefix_path_count = 0;
			best_path_selected = false;
			if (json) {
				json_prefix = json_object_new_object();
				if (!brief) {
					json_paths = json_object_new_array();
					json_object_string_addf(json_prefix, "prefix", "%pFX", p);
					json_object_int_add(json_prefix, "prefixLen", p->prefixlen);
				}
			}

			/* Prefix and num paths displayed once per prefix. */
			if (detail && !brief)
				route_vty_out_detail_header(vty, bgp, dest,
							    bgp_dest_get_prefix(
								    dest),
							    (struct prefix_rd *)
								    rd_destp,
							    AFI_L2VPN, SAFI_EVPN,
							    json_prefix, false,
							    false);

			/* For EVPN, the prefix is displayed for each path (to
			 * fit in
			 * with code that already exists).
			 */
			for (; pi; pi = pi->next) {
				json_object *json_path = NULL;

				path_cnt++;
				add_prefix_to_json = 1;
				add_rd_to_json = 1;

				if (!brief) {
					if (json)
						json_path = json_object_new_array();

					if (detail) {
						route_vty_out_detail(vty, bgp, dest,
								     bgp_dest_get_prefix(dest), pi,
								     AFI_L2VPN, SAFI_EVPN,
								     RPKI_NOT_BEING_USED,
								     json_path, NULL, 0);
					} else
						route_vty_out(vty, p, pi, 0, NULL, SAFI_EVPN,
							      json_path, false, rd_str);

					if (json)
						json_object_array_add(json_paths, json_path);
				}

				prefix_path_count++;
				if (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED))
					best_path_selected = true;
			}

			if (json) {
				json_object_int_add(json_prefix, "pathCount", prefix_path_count);
				json_object_int_add(json_prefix, "multiPathCount",
						    best_path_selected
							    ? bgp_path_info_mpath_count(dest)
							    : 0);
				if (add_prefix_to_json) {
					if (!brief)
						json_object_object_add(json_prefix, "paths",
								       json_paths);

					json_flags = json_object_new_object();
					json_object_boolean_add(json_flags, "bestPathExists",
								best_path_selected);
					json_object_object_add(json_prefix, "flags", json_flags);
					json_object_object_addf(json_rd,
								json_prefix,
								"%pFX", p);
				} else {
					json_object_free(json_prefix);
					if (json_paths)
						json_object_free(json_paths);
					json_prefix = NULL;
					json_paths = NULL;
				}
			}
		}

		/* Set numRoutes once per RD after the prefix loop */
		if (json && add_rd_to_json)
			json_object_int_add(json_rd, "numRoutes", rd_prefix_cnt);

		if (json) {
			if (add_rd_to_json) {
				vty_json_no_pretty(vty, json_rd);
			} else {
				vty_out(vty, "{}");
				json_object_free(json_rd);
			}
		}
	}

	if (brief)
		return;

	if (json) {
		/* at least one prefix was printed */
		if (!first)
			vty_out(vty, ",");
		vty_out(vty, "\"numPrefix\":%u", prefix_cnt);
		vty_out(vty, ",\"numPaths\":%u", path_cnt);
	} else {
		if (prefix_cnt == 0) {
			vty_out(vty, "No EVPN prefixes %sexist\n",
				type ? "(of requested type) " : "");
		} else {
			vty_out(vty, "\nDisplayed %u prefixes (%u paths)%s\n",
				prefix_cnt, path_cnt,
				type ? " (of requested type)" : "");
		}
	}
}

int bgp_evpn_show_all_routes(struct vty *vty, struct bgp *bgp, int type,
			     bool use_json, int detail)
{
	json_object *json = NULL;

	if (use_json) {
		json = json_object_new_object();
		vty_out(vty, "{\n");
	}

	evpn_show_all_routes(vty, bgp, type, json, detail, false, false);

	if (use_json) {
		vty_out(vty, "}\n");
		json_object_free(json);
	}

	return CMD_SUCCESS;
}

/*
 * Display specified VNI (vty handler)
 */
static void evpn_show_vni(struct vty *vty, struct bgp *bgp, vni_t vni,
			  json_object *json)
{
	uint8_t found = 0;
	struct bgpevpn *vpn;

	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (vpn) {
		found = 1;
		display_l2vni(vty, vpn, json);
	} else {
		struct bgp *bgp_temp;
		struct listnode *node = NULL;

		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_temp)) {
			if (bgp_temp->l3vni == vni) {
				found = 1;
				display_l3vni(vty, bgp_temp, json);
			}
		}
	}

	if (!found && !json) {
		vty_out(vty, "VNI not found\n");
		return;
	}
}

/*
 * Display a VNI (upon user query).
 */
static void evpn_show_all_vnis(struct vty *vty, struct bgp *bgp, json_object *json, bool use_evi)
{
	void *args[2];
	struct bgp *bgp_temp = NULL;
	struct listnode *node;


	if (!json) {
		vty_out(vty, "Flags: * - Kernel\n");
		vty_out(vty, "  %-10s %-4s %-21s %-25s %-25s %-25s %-37s\n",
			use_evi ? "EVI" : "VNI", "Type", "RD", "Import RT", "Export RT",
			"MAC-VRF Site-of-Origin", "Tenant VRF");
	}

	/* print all L3 VNIs */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_temp))
		show_l3vni_entry(vty, bgp_temp, json);

	/* print all L2 VNIs */
	args[0] = vty;
	args[1] = json;
	hash_iterate(bgp->vnihash, (void (*)(struct hash_bucket *, void *))show_l2vni_entry, args);
}

/*
 * evpn - enable advertisement of svi MAC-IP
 */
static void evpn_set_advertise_svi_macip(struct bgp *bgp, struct bgpevpn *vpn,
					 uint32_t set)
{
	if (!vpn) {
		if (set && bgp->evpn_info->advertise_svi_macip)
			return;
		else if (!set && !bgp->evpn_info->advertise_svi_macip)
			return;

		bgp->evpn_info->advertise_svi_macip = set;
		bgp_zebra_advertise_svi_macip(bgp,
					bgp->evpn_info->advertise_svi_macip, 0);
	} else {
		if (set && vpn->advertise_svi_macip)
			return;
		else if (!set && !vpn->advertise_svi_macip)
			return;

		vpn->advertise_svi_macip = set;
		bgp_zebra_advertise_svi_macip(bgp, vpn->advertise_svi_macip,
					      vpn->vni);
	}
}

/*
 * evpn - enable advertisement of default g/w
 */
static void evpn_set_advertise_default_gw(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (!vpn) {
		if (bgp->advertise_gw_macip)
			return;

		bgp->advertise_gw_macip = 1;
		bgp_zebra_advertise_gw_macip(bgp, bgp->advertise_gw_macip, 0);
	} else {
		if (vpn->advertise_gw_macip)
			return;

		vpn->advertise_gw_macip = 1;
		bgp_zebra_advertise_gw_macip(bgp, vpn->advertise_gw_macip,
					     vpn->vni);
	}
	return;
}

/*
 * evpn - disable advertisement of default g/w
 */
static void evpn_unset_advertise_default_gw(struct bgp *bgp,
					    struct bgpevpn *vpn)
{
	if (!vpn) {
		if (!bgp->advertise_gw_macip)
			return;

		bgp->advertise_gw_macip = 0;
		bgp_zebra_advertise_gw_macip(bgp, bgp->advertise_gw_macip, 0);
	} else {
		if (!vpn->advertise_gw_macip)
			return;

		vpn->advertise_gw_macip = 0;
		bgp_zebra_advertise_gw_macip(bgp, vpn->advertise_gw_macip,
					     vpn->vni);
	}
	return;
}

/*
 * evpn - enable advertisement of default g/w
 */
static void evpn_process_default_originate_cmd(struct bgp *bgp_vrf,
					       afi_t afi, bool add)
{
	safi_t safi = SAFI_UNICAST; /* ipv4/ipv6 unicast */

	if (add) {
		/* bail if we are already advertising default route */
		if (evpn_default_originate_set(bgp_vrf, afi, safi))
			return;

		if (afi == AFI_IP)
			SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				 BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4);
		else if (afi == AFI_IP6)
			SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				 BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6);
	} else {
		/* bail out if we haven't advertised the default route */
		if (!evpn_default_originate_set(bgp_vrf, afi, safi))
			return;
		if (afi == AFI_IP)
			UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				   BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4);
		else if (afi == AFI_IP6)
			UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
				   BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6);
	}

	if (is_l3vni_live(bgp_vrf))
		bgp_evpn_install_uninstall_default_route(bgp_vrf, afi, safi, NULL, add);
}

/*
 * evpn - enable advertisement of default g/w
 */
static void evpn_set_advertise_subnet(struct bgp *bgp,
				      struct bgpevpn *vpn)
{
	if (vpn->advertise_subnet)
		return;

	vpn->advertise_subnet = 1;
	bgp_zebra_advertise_subnet(bgp, vpn->advertise_subnet, vpn->vni);
}

/*
 * evpn - disable advertisement of default g/w
 */
static void evpn_unset_advertise_subnet(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (!vpn->advertise_subnet)
		return;

	vpn->advertise_subnet = 0;
	bgp_zebra_advertise_subnet(bgp, vpn->advertise_subnet, vpn->vni);
}

/*
 * `advertise-all-vni` enabled: advertise VXLAN VNIs only.  The zebra VNI
 * registration is shared with `advertise-srv6-evpn` (zebra advertisement is
 * all-or-nothing), so it is (de)registered on the aggregate EVPN_ENABLED
 * transition; route advertisement/import is scoped via bgp_evpn_advertise_scope.
 */
static void evpn_set_advertise_all_vni(struct bgp *bgp)
{
	bool was_enabled = EVPN_ENABLED(bgp);

	bgp->advertise_all_vni = 1;
	bgp_set_evpn(bgp);
	if (!was_enabled)
		bgp_zebra_advertise_all_vni(bgp, 1);
	bgp_evpn_advertise_scope(bgp, false /* srv6 */, true /* enable */);
}

/*
 * `no advertise-all-vni`: withdraw VXLAN VNIs only.  De-register from zebra and
 * run global EVPN cleanup only once NO transport enable remains.
 */
static void evpn_unset_advertise_all_vni(struct bgp *bgp)
{
	struct bgp *bgp_evpn;

	/* Not the instance advertising VNIs: nothing to disable (an instance
	 * that owns EVPN keeps doing so, and so do the L3VNIs of its VRFs).
	 */
	if (!bgp->advertise_all_vni)
		return;

	bgp->advertise_all_vni = 0;
	bgp_evpn_advertise_scope(bgp, false /* srv6 */, false /* withdraw */);
	if (!EVPN_ENABLED(bgp)) {
		bgp_zebra_advertise_all_vni(bgp, 0);
		/* The VNI and ES cleanup (ES-EVI and EAD routes among others)
		 * resolves the EVPN instance with bgp_get_evpn(): this instance
		 * still is it until the cleanup is done.
		 */
		bgp_evpn_cleanup_on_disable(bgp);
		/* Zebra answers the disable with the deletes of all L3VNIs, and
		 * processing them needs the EVPN instance too (the routes imported
		 * into the VRF, its tunnel IP and its import route-target mappings
		 * live on it): delete them now, while this instance still is it.
		 * Zebra replays the L3VNIs on the next advertise-all-vni.
		 */
		bgp_evpn_local_l3vni_del_all(bgp);
		bgp_evpn = bgp_get_evpn_fallback();
		if (!bgp_evpn)
			/* zebra answers the disable with the deletes of the local
			 * ESs, which can not be processed without an EVPN instance:
			 * delete them now, routes withdrawn.
			 */
			bgp_evpn_es_instance_local_es_del(bgp);
		bgp_set_evpn(bgp_evpn);
	}
}

/*
 * `advertise-srv6-evpn` enabled: advertise SRv6 EVIs only.  Shares the zebra
 * VNI registration with `advertise-all-vni`.
 */
static void evpn_set_advertise_srv6_evpn(struct bgp *bgp)
{
	bool was_enabled = EVPN_ENABLED(bgp);

	bgp->l2vpn_evpn_enabled = 1;
	bgp_set_evpn(bgp);
	if (!was_enabled)
		bgp_zebra_advertise_all_vni(bgp, 1);
	bgp_evpn_advertise_scope(bgp, true /* srv6 */, true /* enable */);
}

/*
 * `no advertise-srv6-evpn`: withdraw SRv6 EVIs only (and release their local
 * decap).  Global teardown/zebra de-register only when no transport remains.
 */
static void evpn_unset_advertise_srv6_evpn(struct bgp *bgp)
{
	bgp->l2vpn_evpn_enabled = 0;
	bgp_evpn_advertise_scope(bgp, true /* srv6 */, false /* withdraw */);
	if (!EVPN_ENABLED(bgp)) {
		bgp_set_evpn(bgp_get_default());
		bgp_zebra_advertise_all_vni(bgp, 0);
		bgp_evpn_cleanup_on_disable(bgp);
	}
}

/*
 * NOTE: the former `encapsulation srv6|vxlan` command and its
 * evpn_set_encap()/evpn_unset_encap() helpers were removed.  EVPN encapsulation
 * is now decided PER-EVI (is_vpn_srv6(vpn), driven by the per-EVI End.DT2U/DT2M
 * SIDs zebra reports), so one bgpd instance can carry mixed VXLAN + SRv6 EVIs.
 */

/* Set resolve overlay index flag */
static void bgp_evpn_set_unset_resolve_overlay_index(struct bgp *bgp, bool set)
{
	if (set == bgp->resolve_overlay_index)
		return;

	if (set) {
		bgp->resolve_overlay_index = true;
		hash_iterate(bgp->vnihash,
			     (void (*)(struct hash_bucket *, void *))
				     bgp_evpn_handle_resolve_overlay_index_set,
			     NULL);
	} else {
		hash_iterate(
			bgp->vnihash,
			(void (*)(struct hash_bucket *, void *))
				bgp_evpn_handle_resolve_overlay_index_unset,
			NULL);
		bgp->resolve_overlay_index = false;
	}
}

/*
 * EVPN - use RFC8365 to auto-derive RT
 */
static void evpn_set_autort_rfc8365(struct bgp *bgp, bool import, bool export)
{
	bool changed = false;

	if (import && !bgp->autort_rfc8365_import) {
		bgp->autort_rfc8365_import = true;
		changed = true;
	}
	if (export && !bgp->autort_rfc8365_export) {
		bgp->autort_rfc8365_export = true;
		changed = true;
	}

	if (changed)
		bgp_evpn_handle_autort_change(bgp);
}

/*
 * EVPN - don't use RFC8365 to auto-derive RT
 */
static void evpn_unset_autort_rfc8365(struct bgp *bgp, bool import, bool export)
{
	bool changed = false;

	if (import && bgp->autort_rfc8365_import) {
		bgp->autort_rfc8365_import = false;
		changed = true;
	}
	if (export && bgp->autort_rfc8365_export) {
		bgp->autort_rfc8365_export = false;
		changed = true;
	}

	if (changed)
		bgp_evpn_handle_autort_change(bgp);
}

/* The add-mode keyword written back for an auto route-target setting, or
 * NULL when nothing should be written (implicit default). Shared by the
 * VRF and per-VNI configuration writers.
 */
static const char *bgp_evpn_autort_mode_str(enum bgp_evpn_autort_cfgd autort)
{
	switch (autort) {
	case BGP_EVPN_AUTORT_ADD_ALWAYS:
		return "add-always";
	case BGP_EVPN_AUTORT_ADD_NEVER:
		return "add-never";
	case BGP_EVPN_AUTORT_ADD_IF_NO_MANUAL:
		return "add-if-no-manual";
	case BGP_EVPN_AUTORT_NOT_CFGD:
		return NULL;
	}

	return NULL;
}

static void write_vni_config(struct vty *vty, struct bgpevpn *vpn)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	const char *autort_mode_str;
	char rt_buf[RT_ADDRSTRLEN];

	if (is_vni_configured(vpn)) {
		vty_out(vty, "  %s %u\n", CHECK_FLAG(vpn->flags, VNI_FLAG_EVI) ? "evi" : "vni",
			vpn->vni);
		if (is_rd_configured(vpn))
			vty_out(vty, "   rd %s\n", vpn->prd_pretty);

		/* The mode of the VNI as configured: it applies whatever the
		 * global mode becomes.
		 */
		if (vpn->vxlan_flood_ctrl == VXLAN_FLOOD_DISABLED)
			vty_out(vty, "   flooding disable\n");
		else if (vpn->vxlan_flood_ctrl == VXLAN_FLOOD_HEAD_END_REPL)
			vty_out(vty, "   flooding head-end-replication\n");

		frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_import, cfgd_rt) {
			bgp_evpn_format_cfgd_rt(rt_buf, sizeof(rt_buf), cfgd_rt);
			vty_out(vty, "   route-target import %s\n", rt_buf);
		}

		autort_mode_str = bgp_evpn_autort_mode_str(rt_config->autort_cfgd_import);
		if (autort_mode_str)
			vty_out(vty, "   auto-route-target import %s\n", autort_mode_str);

		frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_export, cfgd_rt) {
			bgp_evpn_format_cfgd_rt(rt_buf, sizeof(rt_buf), cfgd_rt);
			vty_out(vty, "   route-target export %s\n", rt_buf);
		}

		autort_mode_str = bgp_evpn_autort_mode_str(rt_config->autort_cfgd_export);
		if (autort_mode_str)
			vty_out(vty, "   auto-route-target export %s\n", autort_mode_str);

		if (vpn->advertise_gw_macip)
			vty_out(vty, "   advertise-default-gw\n");

		if (vpn->advertise_svi_macip)
			vty_out(vty, "   advertise-svi-ip\n");

		if (vpn->advertise_subnet)
			vty_out(vty, "   advertise-subnet\n");

		vty_out(vty, "  %s\n",
			CHECK_FLAG(vpn->flags, VNI_FLAG_EVI) ? "exit-evi" : "exit-vni");
	}
}

DEFPY(show_ip_bgp_l2vpn_evpn_neighbor_routes,
      show_ip_bgp_l2vpn_evpn_neighbor_routes_cmd,
      "show [ip] bgp l2vpn evpn neighbors <A.B.C.D|X:X::X:X|WORD>$neighbor routes [json$uj [brief$brief]]",
      SHOW_STR
      IP_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Detailed information on TCP and BGP neighbor connections\n"
      "IPv4 Neighbor to display information about\n"
      "IPv6 Neighbor to display information about\n"
      "Neighbor on BGP configured interface\n"
      "Display routes learned from neighbor\n"
      JSON_STR
      "Brief information on EVPN routes\n")
{
	int idx = 0;
	struct peer *peer;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct bgp *bgp = NULL;

	bgp_vty_find_and_parse_afi_safi_bgp(vty, argv, argc, &idx, &afi, &safi, &bgp, uj);
	if (!idx) {
		vty_out(vty, "No index\n");
		return CMD_WARNING;
	}

	peer = peer_lookup_in_view(vty, bgp, neighbor, uj);
	if (!peer)
		return CMD_WARNING;

	if (!peer->afc[AFI_L2VPN][SAFI_EVPN]) {
		if (uj) {
			json_object *json_no = NULL;

			json_no = json_object_new_object();
			json_object_string_add(json_no, "warning",
					       "No such neighbor or address family");
			vty_out(vty, "%s\n", json_object_to_json_string(json_no));
			json_object_free(json_no);
		} else
			vty_out(vty, "%% No such neighbor or address family\n");
		return CMD_WARNING;
	}

	return bgp_show_ethernet_vpn(vty, NULL, bgp_show_type_neighbor, peer,
				     SHOW_DISPLAY_STANDARD, uj, brief);
}

DEFPY(bgp_evpn_flood_control,
      bgp_evpn_flood_control_cmd,
      "[no$no] flooding <disable$disable|head-end-replication$her>",
      NO_STR
      "Specify handling for BUM packets\n"
      "Do not flood any BUM packets\n"
      "Flood BUM packets using head-end replication\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	enum vxlan_flood_control flood_ctrl;

	if (!bgp)
		return CMD_WARNING;

	if (disable && !no)
		flood_ctrl = VXLAN_FLOOD_DISABLED;
	else if (her || no)
		flood_ctrl = VXLAN_FLOOD_HEAD_END_REPL;
	else
		return CMD_WARNING;

	if (bgp->vxlan_flood_ctrl == flood_ctrl)
		return CMD_SUCCESS;

	bgp->vxlan_flood_ctrl = flood_ctrl;
	bgp_evpn_flood_control_change(bgp);

	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_advertise_default_gw_vni,
       bgp_evpn_advertise_default_gw_vni_cmd,
       "advertise-default-gw",
       "Advertise default g/w mac-ip routes in EVPN for a VNI\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);

	if (!bgp)
		return CMD_WARNING;

	evpn_set_advertise_default_gw(bgp, vpn);

	return CMD_SUCCESS;
}

DEFPY (no_bgp_evpn_advertise_default_vni_gw,
       no_bgp_evpn_advertise_default_gw_vni_cmd,
       "no advertise-default-gw",
       NO_STR
       "Withdraw default g/w mac-ip routes from EVPN for a VNI\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);

	if (!bgp)
		return CMD_WARNING;

	evpn_unset_advertise_default_gw(bgp, vpn);

	return CMD_SUCCESS;
}


DEFPY (bgp_evpn_advertise_default_gw,
       bgp_evpn_advertise_default_gw_cmd,
       "advertise-default-gw",
       "Advertise All default g/w mac-ip routes in EVPN\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty,
			"This command is only supported under the EVPN VRF\n");
		return CMD_WARNING;
	}

	evpn_set_advertise_default_gw(bgp, NULL);

	return CMD_SUCCESS;
}

DEFPY (no_bgp_evpn_advertise_default_gw,
       no_bgp_evpn_advertise_default_gw_cmd,
       "no advertise-default-gw",
       NO_STR
       "Withdraw All default g/w mac-ip routes from EVPN\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);

	if (!bgp)
		return CMD_WARNING;

	evpn_unset_advertise_default_gw(bgp, NULL);

	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_advertise_all_vni,
       bgp_evpn_advertise_all_vni_cmd,
       "advertise-all-vni",
       "Advertise All local VNIs\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgp *bgp_evpn = NULL;

	if (!bgp)
		return CMD_WARNING;

	bgp_evpn = bgp_get_evpn();
	if (bgp_evpn && bgp_evpn != bgp && EVPN_ENABLED(bgp_evpn)) {
		vty_out(vty, "%% Please unconfigure EVPN in %s\n",
			bgp_evpn->name_pretty);
		return CMD_WARNING_CONFIG_FAILED;
	}

	evpn_set_advertise_all_vni(bgp);
	return CMD_SUCCESS;
}

DEFPY (no_bgp_evpn_advertise_all_vni,
       no_bgp_evpn_advertise_all_vni_cmd,
       "no advertise-all-vni",
       NO_STR
       "Advertise All local VNIs\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);

	if (!bgp)
		return CMD_WARNING;
	evpn_unset_advertise_all_vni(bgp);
	return CMD_SUCCESS;
}

#if CONFDATE > 20290206
CPP_NOTICE("Remove `autort rfc8365-compatible` command")
#endif
/* Deprecated on 2026-07-14 */
DEFPY_ATTR(bgp_evpn_advertise_autort_rfc8365,
	   bgp_evpn_advertise_autort_rfc8365_cmd,
	   "autort rfc8365-compatible",
	   "Auto-derivation of RT\n"
	   "Auto-derivation of RT using RFC8365\n",
	   CMD_ATTR_DEPRECATED | CMD_ATTR_HIDDEN)
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);

	if (!bgp)
		return CMD_WARNING;

	vty_out(vty,
		"%% \"autort rfc8365-compatible\" is deprecated, use \"auto-route-target both rfc8365-compatible\"\n");

	evpn_set_autort_rfc8365(bgp, true, true);
	return CMD_SUCCESS;
}

#if CONFDATE > 20290206
CPP_NOTICE("Remove `no autort rfc8365-compatible` command")
#endif
/* Deprecated on 2026-07-14 */
DEFPY_ATTR(no_bgp_evpn_advertise_autort_rfc8365,
	   no_bgp_evpn_advertise_autort_rfc8365_cmd,
	   "no autort rfc8365-compatible",
	   NO_STR
	   "Auto-derivation of RT\n"
	   "Auto-derivation of RT using RFC8365\n",
	   CMD_ATTR_DEPRECATED | CMD_ATTR_HIDDEN)
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);

	if (!bgp)
		return CMD_WARNING;

	vty_out(vty,
		"%% \"no autort rfc8365-compatible\" is deprecated, use \"no auto-route-target both rfc8365-compatible\"\n");

	evpn_unset_autort_rfc8365(bgp, true, true);
	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_advertise_srv6_evpn,
       bgp_evpn_advertise_srv6_evpn_cmd,
       "advertise-srv6-evpn",
       "Advertise local SRv6 L2 EVPN EVIs (End.DT2U/DT2M)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgp *bgp_evpn = NULL;

	if (!bgp)
		return CMD_WARNING;

	bgp_evpn = bgp_get_evpn();
	if (bgp_evpn && bgp_evpn != bgp) {
		vty_out(vty, "%% Please unconfigure EVPN in %s\n", bgp_evpn->name_pretty);
		return CMD_WARNING_CONFIG_FAILED;
	}

	evpn_set_advertise_srv6_evpn(bgp);
	return CMD_SUCCESS;
}

DEFPY (no_bgp_evpn_advertise_srv6_evpn,
       no_bgp_evpn_advertise_srv6_evpn_cmd,
       "no advertise-srv6-evpn",
       NO_STR
       "Advertise local SRv6 L2 EVPN EVIs (End.DT2U/DT2M)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);

	if (!bgp)
		return CMD_WARNING;
	evpn_unset_advertise_srv6_evpn(bgp);
	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_default_originate,
       bgp_evpn_default_originate_cmd,
       "default-originate <ipv4$ipv4 | ipv6$ipv6>",
       "originate a default route\n"
       "ipv4 address family\n"
       "ipv6 address family\n")
{
	afi_t afi = ipv4 ? AFI_IP : AFI_IP6;
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp);

	if (!bgp_vrf)
		return CMD_WARNING;
	evpn_process_default_originate_cmd(bgp_vrf, afi, true);
	return CMD_SUCCESS;
}

DEFPY (no_bgp_evpn_default_originate,
       no_bgp_evpn_default_originate_cmd,
       "no default-originate <ipv4$ipv4 | ipv6$ipv6>",
       NO_STR
       "withdraw a default route\n"
       "ipv4 address family\n"
       "ipv6 address family\n")
{
	afi_t afi = ipv4 ? AFI_IP : AFI_IP6;
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp);

	if (!bgp_vrf)
		return CMD_WARNING;
	evpn_process_default_originate_cmd(bgp_vrf, afi, false);
	return CMD_SUCCESS;
}

DEFPY (dup_addr_detection,
       dup_addr_detection_cmd,
       "dup-addr-detection [max-moves (2-1000)$max_moves_val time (2-1800)$time_val]",
       "Duplicate address detection\n"
       "Max allowed moves before address detected as duplicate\n"
       "Num of max allowed moves (2-1000) default 5\n"
       "Duplicate address detection time\n"
       "Time in seconds (2-1800) default 180\n")
{
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp);

	if (!bgp_vrf)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp_vrf)) {
		vty_out(vty,
			"This command is only supported under the EVPN VRF\n");
		return CMD_WARNING;
	}

	bgp_vrf->evpn_info->dup_addr_detect = true;

	if (time_val)
		bgp_vrf->evpn_info->dad_time = time_val;
	if (max_moves_val)
		bgp_vrf->evpn_info->dad_max_moves = max_moves_val;

	bgp_zebra_dup_addr_detection(bgp_vrf);

	return CMD_SUCCESS;
}

DEFPY (dup_addr_detection_auto_recovery,
       dup_addr_detection_auto_recovery_cmd,
       "dup-addr-detection freeze <permanent |(30-3600)$freeze_time_val>",
       "Duplicate address detection\n"
       "Duplicate address detection freeze\n"
       "Duplicate address detection permanent freeze\n"
       "Duplicate address detection freeze time (30-3600)\n")
{
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp);
	uint32_t freeze_time = freeze_time_val;

	if (!bgp_vrf)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp_vrf)) {
		vty_out(vty,
			"This command is only supported under the EVPN VRF\n");
		return CMD_WARNING;
	}

	bgp_vrf->evpn_info->dup_addr_detect = true;
	bgp_vrf->evpn_info->dad_freeze = true;
	bgp_vrf->evpn_info->dad_freeze_time = freeze_time;

	bgp_zebra_dup_addr_detection(bgp_vrf);

	return CMD_SUCCESS;
}

DEFPY (no_dup_addr_detection,
       no_dup_addr_detection_cmd,
       "no dup-addr-detection [max-moves (2-1000)$max_moves_val time (2-1800)$time_val | freeze <permanent$permanent_val | (30-3600)$freeze_time_val>]",
       NO_STR
       "Duplicate address detection\n"
       "Max allowed moves before address detected as duplicate\n"
       "Num of max allowed moves (2-1000) default 5\n"
       "Duplicate address detection time\n"
       "Time in seconds (2-1800) default 180\n"
       "Duplicate address detection freeze\n"
       "Duplicate address detection permanent freeze\n"
       "Duplicate address detection freeze time (30-3600)\n")
{
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp);
	uint32_t max_moves = (uint32_t)max_moves_val;
	uint32_t freeze_time = (uint32_t)freeze_time_val;

	if (!bgp_vrf)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp_vrf)) {
		vty_out(vty,
			"This command is only supported under the EVPN VRF\n");
		return CMD_WARNING;
	}

	if (argc == 2) {
		if (!bgp_vrf->evpn_info->dup_addr_detect)
			return CMD_SUCCESS;
		/* Reset all parameters to default. */
		bgp_vrf->evpn_info->dup_addr_detect = false;
		bgp_vrf->evpn_info->dad_time = EVPN_DAD_DEFAULT_TIME;
		bgp_vrf->evpn_info->dad_max_moves = EVPN_DAD_DEFAULT_MAX_MOVES;
		bgp_vrf->evpn_info->dad_freeze = false;
		bgp_vrf->evpn_info->dad_freeze_time = 0;
	} else {
		if (max_moves) {
			if (bgp_vrf->evpn_info->dad_max_moves != max_moves) {
				vty_out(vty,
				"%% Value does not match with config\n");
				return CMD_SUCCESS;
			}
			bgp_vrf->evpn_info->dad_max_moves =
				EVPN_DAD_DEFAULT_MAX_MOVES;
		}

		if (time_val) {
			if (bgp_vrf->evpn_info->dad_time != time_val) {
				vty_out(vty,
				"%% Value does not match with config\n");
				return CMD_SUCCESS;
			}
			bgp_vrf->evpn_info->dad_time = EVPN_DAD_DEFAULT_TIME;
		}

		if (freeze_time) {
			if (bgp_vrf->evpn_info->dad_freeze_time
			    != freeze_time) {
				vty_out(vty,
				"%% Value does not match with config\n");
				return CMD_SUCCESS;
			}
			bgp_vrf->evpn_info->dad_freeze_time = 0;
			bgp_vrf->evpn_info->dad_freeze = false;
		}

		if (permanent_val) {
			if (bgp_vrf->evpn_info->dad_freeze_time) {
				vty_out(vty,
				"%% Value does not match with config\n");
				return CMD_SUCCESS;
			}
			bgp_vrf->evpn_info->dad_freeze = false;
		}
	}

	bgp_zebra_dup_addr_detection(bgp_vrf);

	return CMD_SUCCESS;
}

DEFPY(bgp_evpn_advertise_svi_ip,
      bgp_evpn_advertise_svi_ip_cmd,
      "[no$no] advertise-svi-ip",
      NO_STR
      "Advertise svi mac-ip routes in EVPN\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);

	if (!bgp)
		return CMD_WARNING;

	if (no)
		evpn_set_advertise_svi_macip(bgp, NULL, 0);
	else {
		if (!EVPN_ENABLED(bgp)) {
			vty_out(vty,
				"This command is only supported under EVPN VRF\n");
			return CMD_WARNING;
		}
		evpn_set_advertise_svi_macip(bgp, NULL, 1);
	}

	return CMD_SUCCESS;
}

DEFPY(bgp_evpn_advertise_svi_ip_vni,
      bgp_evpn_advertise_svi_ip_vni_cmd,
      "[no$no] advertise-svi-ip",
      NO_STR
      "Advertise svi mac-ip routes in EVPN for a VNI\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);

	if (!bgp)
		return CMD_WARNING;

	if (no)
		evpn_set_advertise_svi_macip(bgp, vpn, 0);
	else
		evpn_set_advertise_svi_macip(bgp, vpn, 1);

	return CMD_SUCCESS;
}

DEFPY(macvrf_soo_global, macvrf_soo_global_cmd,
      "mac-vrf soo ASN:NN_OR_IP-ADDRESS:NN$soo",
      "EVPN MAC-VRF\n"
      "Site-of-Origin extended community\n"
      "VPN extended community\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct ecommunity *ecomm_soo;

	if (!bgp || !bgp_evpn || !bgp_evpn->evpn_info)
		return CMD_WARNING;

	if (bgp != bgp_evpn) {
		vty_out(vty,
			"%% Please configure MAC-VRF SoO in the EVPN underlay: %s\n",
			bgp_evpn->name_pretty);
		return CMD_WARNING_CONFIG_FAILED;
	}

	ecomm_soo = ecommunity_str2com(soo, ECOMMUNITY_SITE_ORIGIN, 0);
	if (!ecomm_soo) {
		vty_out(vty, "%% Malformed SoO extended community\n");
		return CMD_WARNING_CONFIG_FAILED;
	}
	ecommunity_str(ecomm_soo);

	bgp_evpn_handle_global_macvrf_soo_change(bgp_evpn, ecomm_soo);

	return CMD_SUCCESS;
}

DEFPY(no_macvrf_soo_global, no_macvrf_soo_global_cmd,
      "no mac-vrf soo [ASN:NN_OR_IP-ADDRESS:NN$soo]",
      NO_STR
      "EVPN MAC-VRF\n"
      "Site-of-Origin extended community\n"
      "VPN extended community\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgp *bgp_evpn = bgp_get_evpn();

	if (!bgp || !bgp_evpn || !bgp_evpn->evpn_info)
		return CMD_WARNING;

	if (bgp_evpn)
		bgp_evpn_handle_global_macvrf_soo_change(bgp_evpn,
							 NULL /* new_soo */);

	return CMD_SUCCESS;
}

DEFUN_HIDDEN (bgp_evpn_advertise_vni_subnet,
	      bgp_evpn_advertise_vni_subnet_cmd,
	      "advertise-subnet",
	      "Advertise the subnet corresponding to VNI\n")
{
	struct bgp *bgp_vrf = NULL;
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);

	if (!bgp)
		return CMD_WARNING;

	bgp_vrf = bgp_lookup_by_vrf_id(vpn->tenant_vrf_id);
	if (!bgp_vrf)
		return CMD_WARNING;

	evpn_set_advertise_subnet(bgp, vpn);
	return CMD_SUCCESS;
}

DEFUN_HIDDEN (no_bgp_evpn_advertise_vni_subnet,
	      no_bgp_evpn_advertise_vni_subnet_cmd,
	      "no advertise-subnet",
	      NO_STR
	      "Advertise All local VNIs\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);

	if (!bgp)
		return CMD_WARNING;

	evpn_unset_advertise_subnet(bgp, vpn);
	return CMD_SUCCESS;
}

static uint16_t bgp_evpn_suppress_import_from_evpn_flag(afi_t afi)
{
	if (afi == AFI_IP)
		return BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN;
	if (afi == AFI_IP6)
		return BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN;

	return 0;
}

/* Clear EVPN-import Type-5 export suppression. */
static int bgp_evpn_clear_suppress_import_from_evpn(struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	uint16_t flag = bgp_evpn_suppress_import_from_evpn_flag(afi);

	if (!flag)
		return CMD_WARNING;

	if (!CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag))
		return CMD_SUCCESS;

	if (BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF))
		zlog_debug("vrf %s: disable skip-evpn-imported for afi %s; advertising %u",
			   bgp_vrf->name_pretty, afi2str(afi),
			   advertise_type5_routes_bestpath(bgp_vrf, afi, safi) ||
				   advertise_type5_routes_multipath(bgp_vrf, afi, safi));

	UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag);

	/* Re-originate paths that were suppressed. */
	if (advertise_type5_routes_bestpath(bgp_vrf, afi, safi) ||
	    advertise_type5_routes_multipath(bgp_vrf, afi, safi))
		bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);

	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_advertise_type5,
       bgp_evpn_advertise_type5_cmd,
       "advertise " BGP_AFI_CMD_STR "" BGP_SAFI_CMD_STR
       " [gateway-ip] [route-map RMAP_NAME$rmap_name] [skip-evpn-imported$skip_evpn_imported]"
       " [reoriginate$reoriginate]",
       "Advertise prefix routes\n"
       BGP_AFI_HELP_STR
       BGP_SAFI_HELP_STR
       "advertise gateway IP overlay index\n"
       "route-map for filtering specific routes\n"
       "Name of the route map\n"
       "Do not advertise routes imported from EVPN as Type-5 routes\n"
       "Re-originate the routes between the VPN and EVPN domains\n")
{
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp); /* bgp vrf instance */
	int idx_afi = 0;
	int idx_safi = 0;
	afi_t afi = 0;
	safi_t safi = 0;
	int rmap_changed = 0;
	enum overlay_index_type oly = OVERLAY_INDEX_TYPE_NONE;
	int idx_oly = 0;
	bool adv_flag_changed = false;
	uint16_t flag_oi_none, flag_oi_gw_ip;
	uint16_t suppress_flag;
	bool has_flag_oi_none, has_flag_oi_gw_ip;
	bool was_advertising;
	bool skip_evpn_imported_newly_enabled = false;
	bool reoriginate_newly_enabled;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF);

	if (!bgp_vrf)
		return CMD_WARNING;

	argv_find_and_parse_afi(argv, argc, &idx_afi, &afi);
	argv_find_and_parse_safi(argv, argc, &idx_safi, &safi);
	argv_find_and_parse_oly_idx(argv, argc, &idx_oly, &oly);

	if (rmap_name) {
		if (!bgp_vrf->adv_cmd_rmap[afi][safi].name)
			rmap_changed = 1;
		else if (strcmp(rmap_name, bgp_vrf->adv_cmd_rmap[afi][safi].name) != 0)
			rmap_changed = 1;
	}

	if (!(afi == AFI_IP || afi == AFI_IP6)) {
		vty_out(vty,
			"%% Only ipv4 or ipv6 address families are supported\n");
		return CMD_WARNING;
	}

	if (safi != SAFI_UNICAST && safi != SAFI_MPLS_VPN) {
		vty_out(vty, "%% Only unicast and vpn SAFIs are supported\n");
		return CMD_WARNING;
	}

	if ((oly != OVERLAY_INDEX_TYPE_NONE)
	    && (oly != OVERLAY_INDEX_GATEWAY_IP)) {
		vty_out(vty, "%% Unknown overlay-index type specified\n");
		return CMD_WARNING;
	}

	if (safi == SAFI_MPLS_VPN && oly == OVERLAY_INDEX_GATEWAY_IP) {
		vty_out(vty, "%% gateway-ip overlay index is only supported for unicast SAFI\n");
		return CMD_WARNING;
	}

	if (safi == SAFI_MPLS_VPN && skip_evpn_imported) {
		vty_out(vty, "%% skip-evpn-imported is only supported for unicast SAFI\n");
		return CMD_WARNING;
	}

	if (reoriginate && safi == SAFI_MPLS_VPN && bgp_vrf != bgp_get_evpn()) {
		vty_out(vty, "%% reoriginate is only supported in the EVPN instance\n");
		return CMD_WARNING;
	}

	if (safi == SAFI_UNICAST) {
		if (afi == AFI_IP) {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP;
		} else {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP;
		}
		suppress_flag = bgp_evpn_suppress_import_from_evpn_flag(afi);
	} else { /* SAFI_MPLS_VPN */
		if (afi == AFI_IP)
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_VPN;
		else
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_VPN;
		flag_oi_gw_ip = 0;
		suppress_flag = 0;
	}

	has_flag_oi_none = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
	has_flag_oi_gw_ip = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);
	was_advertising = has_flag_oi_none || has_flag_oi_gw_ip;
	skip_evpn_imported_newly_enabled = skip_evpn_imported &&
					   !CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
						       suppress_flag);
	if (safi == SAFI_MPLS_VPN)
		reoriginate_newly_enabled = reoriginate &&
					    !CHECK_FLAG(bgp_vrf->evpn_reoriginate_flags[afi],
							BGP_EVPN_REORIGINATE_VPN);
	else
		reoriginate_newly_enabled = reoriginate &&
					    CHECK_FLAG(bgp_vrf->evpn_reoriginate_flags[afi],
						       BGP_EVPN_NO_REORIGINATE_UNICAST);

	/* Omitting gateway-ip leaves the overlay index as configured, so the
	 * mode only ever moves to gateway-ip here. Use
	 * "no advertise <afi> unicast gateway-ip" to drop back to no overlay
	 * index.
	 */
	adv_flag_changed = oly == OVERLAY_INDEX_GATEWAY_IP && !has_flag_oi_gw_ip;

	if (was_advertising && !adv_flag_changed && !rmap_changed &&
	    !skip_evpn_imported_newly_enabled && !reoriginate_newly_enabled) {
		/* The supplied options are already configured. */
		return CMD_SUCCESS;
	}

	if (debug)
		zlog_debug("%s: vrf %s afi %s safi %s overlay-index %d route-map %u rmap-changed %u advertise-flag-changed %u skip-newly-enabled %u skip-requested %u was-advertising %u oi-none %u oi-gateway-ip %u",
			   __func__, bgp_vrf->name_pretty, afi2str(afi), safi2str(safi), oly,
			   !!rmap_name, rmap_changed, adv_flag_changed,
			   skip_evpn_imported_newly_enabled, !!skip_evpn_imported, was_advertising,
			   has_flag_oi_none, has_flag_oi_gw_ip);

	if (was_advertising && (rmap_changed || adv_flag_changed)) {
		/* If either of these are changed, then FRR needs to withdraw
		 * already advertised type5 routes. This needs to be done
		 * before actually changing the flags, for proper addpath
		 * handling in the withdraw logic.
		 */
		bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);
	}

	/* Enabling skip-evpn-imported drains exactly the EVPN-derived Type-5
	 * routes, instead of withdrawing everything this VRF advertises and
	 * re-originating the remainder. Omitting the option leaves it as
	 * configured, so it is only ever set here.
	 */
	if (skip_evpn_imported_newly_enabled) {
		if (was_advertising)
			bgp_evpn_withdraw_imported_type5_leaked_routes(bgp_vrf, afi);
		SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], suppress_flag);
	}

	/* Export again to VPN the paths imported from EVPN. The type-5 routes
	 * of the paths imported from VPN are advertised again by the walk below.
	 */
	if (reoriginate_newly_enabled && safi == SAFI_UNICAST) {
		UNSET_FLAG(bgp_vrf->evpn_reoriginate_flags[afi], BGP_EVPN_NO_REORIGINATE_UNICAST);
		bgp_evpn_vxlan_reoriginate_vpn_routes(bgp_vrf, afi, false);
	}

	if (rmap_changed && bgp_vrf->adv_cmd_rmap[afi][safi].name) {
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
		route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
		bgp_vrf->adv_cmd_rmap[afi][safi].name = NULL;
		bgp_vrf->adv_cmd_rmap[afi][safi].map = NULL;
	}

	if (adv_flag_changed) {
		/* This is modify case from no overlay index to gateway-ip */
		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
		SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);
	} else if (!was_advertising) {
		/* Type-5 export is enabled for the first time, without an
		 * overlay index. So no need to reset any flag.
		 */
		SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
	}

	if (adv_flag_changed)
		/* Generate/cleanup addpath ids */
		bgp_addpath_type_changed(bgp_vrf);

	/* set the route-map for advertise command */
	if (rmap_name) {
		/* Only allocate/update if the route-map name is different */
		if (!bgp_vrf->adv_cmd_rmap[afi][safi].name ||
		    strcmp(bgp_vrf->adv_cmd_rmap[afi][safi].name, rmap_name) != 0) {
			if (bgp_vrf->adv_cmd_rmap[afi][safi].name) {
				XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
				route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
			}
			bgp_vrf->adv_cmd_rmap[afi][safi].name = XSTRDUP(MTYPE_ROUTE_MAP_NAME,
									rmap_name);
			bgp_vrf->adv_cmd_rmap[afi][safi].map = route_map_lookup_by_name(rmap_name);
			route_map_counter_increment(bgp_vrf->adv_cmd_rmap[afi][safi].map);
		}
	}

	/* Run the advertise walk after first enabling Type-5 export, changing
	 * the route-map, or changing the overlay-index mode. Enabling
	 * skip-evpn-imported only withdraws EVPN-derived Type-5 routes.
	 */
	if ((advertise_type5_routes_bestpath(bgp_vrf, afi, safi) ||
	     advertise_type5_routes_multipath(bgp_vrf, afi, safi)) &&
	    (!was_advertising || rmap_changed || adv_flag_changed ||
	     (reoriginate_newly_enabled && safi == SAFI_UNICAST)))
		bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);

	/* Omitting reoriginate leaves it as configured, so it is only ever
	 * set here.
	 */
	if (reoriginate_newly_enabled && safi == SAFI_MPLS_VPN) {
		SET_FLAG(bgp_vrf->evpn_reoriginate_flags[afi], BGP_EVPN_REORIGINATE_VPN);
		bgp_evpn_reoriginate_vpn_routes_all(afi, false);
	} else if (rmap_changed && safi == SAFI_MPLS_VPN)
		bgp_evpn_reoriginate_vpn_routes_refresh(afi);
	return CMD_SUCCESS;
}

DEFPY (no_bgp_evpn_advertise_type5,
       no_bgp_evpn_advertise_type5_cmd,
       "no advertise " BGP_AFI_CMD_STR "" BGP_SAFI_CMD_STR
       " [gateway-ip$gateway_ip] [route-map RMAP_NAME$rmap_name] [skip-evpn-imported$skip_evpn_imported]"
       " [reoriginate$reoriginate]",
       NO_STR
       "Advertise prefix routes\n"
       BGP_AFI_HELP_STR
       BGP_SAFI_HELP_STR
       "advertise gateway IP overlay index\n"
       "route-map for filtering specific routes\n"
       "Name of the route map\n"
       "Do not advertise routes imported from EVPN as Type-5 routes\n"
       "Re-originate the routes between the VPN and EVPN domains\n")
{
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp); /* bgp vrf instance */
	int idx_afi = 0;
	int idx_safi = 0;
	afi_t afi = 0;
	safi_t safi = 0;
	uint16_t flag_oi_none, flag_oi_gw_ip;
	uint16_t suppress_flag;
	bool has_flag_oi_none, has_flag_oi_gw_ip;

	if (!bgp_vrf)
		return CMD_WARNING;

	argv_find_and_parse_afi(argv, argc, &idx_afi, &afi);
	argv_find_and_parse_safi(argv, argc, &idx_safi, &safi);

	if (!(afi == AFI_IP || afi == AFI_IP6)) {
		vty_out(vty,
			"%% Only ipv4 or ipv6 address families are supported\n");
		return CMD_WARNING;
	}

	if (safi != SAFI_UNICAST && safi != SAFI_MPLS_VPN) {
		vty_out(vty, "%% Only unicast and vpn SAFIs are supported\n");
		return CMD_WARNING;
	}

	if (safi == SAFI_MPLS_VPN && skip_evpn_imported) {
		vty_out(vty, "%% skip-evpn-imported is only supported for unicast SAFI\n");
		return CMD_WARNING;
	}

	if (safi == SAFI_MPLS_VPN && gateway_ip) {
		vty_out(vty, "%% gateway-ip overlay index is only supported for unicast SAFI\n");
		return CMD_WARNING;
	}

	if (reoriginate && safi == SAFI_MPLS_VPN && bgp_vrf != bgp_get_evpn()) {
		vty_out(vty, "%% reoriginate is only supported in the EVPN instance\n");
		return CMD_WARNING;
	}

	if (safi == SAFI_UNICAST) {
		if (afi == AFI_IP) {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP;
		} else {
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST;
			flag_oi_gw_ip = BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP;
		}
	} else { /* SAFI_MPLS_VPN */
		if (afi == AFI_IP)
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV4_VPN;
		else
			flag_oi_none = BGP_L2VPN_EVPN_ADV_IPV6_VPN;
		flag_oi_gw_ip = 0;
	}
	suppress_flag = bgp_evpn_suppress_import_from_evpn_flag(afi);
	has_flag_oi_none = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
	has_flag_oi_gw_ip = CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);

	/* The re-originated Type-5 routes are withdrawn when re-origination
	 * or the Type-5 export is disabled.
	 */
	if (safi == SAFI_MPLS_VPN &&
	    (reoriginate || !(skip_evpn_imported || rmap_name || gateway_ip)) &&
	    CHECK_FLAG(bgp_vrf->evpn_reoriginate_flags[afi], BGP_EVPN_REORIGINATE_VPN)) {
		bgp_evpn_reoriginate_vpn_routes_all(afi, true);
		UNSET_FLAG(bgp_vrf->evpn_reoriginate_flags[afi], BGP_EVPN_REORIGINATE_VPN);
	}

	/* Remove the named advertise options and keep Type-5 export enabled. */
	if (skip_evpn_imported || rmap_name || gateway_ip || reoriginate) {
		if (skip_evpn_imported)
			bgp_evpn_clear_suppress_import_from_evpn(bgp_vrf, afi, safi);

		if (reoriginate && safi == SAFI_UNICAST &&
		    !CHECK_FLAG(bgp_vrf->evpn_reoriginate_flags[afi],
				BGP_EVPN_NO_REORIGINATE_UNICAST)) {
			if (has_flag_oi_none || has_flag_oi_gw_ip)
				bgp_evpn_withdraw_reoriginated_type5_routes(bgp_vrf, afi);
			SET_FLAG(bgp_vrf->evpn_reoriginate_flags[afi],
				 BGP_EVPN_NO_REORIGINATE_UNICAST);
			bgp_evpn_vxlan_reoriginate_vpn_routes(bgp_vrf, afi, true);
		}

		if (rmap_name && bgp_vrf->adv_cmd_rmap[afi][safi].name &&
		    strcmp(bgp_vrf->adv_cmd_rmap[afi][safi].name, rmap_name) == 0) {
			bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);
			XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
			route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
			bgp_vrf->adv_cmd_rmap[afi][safi].name = NULL;
			bgp_vrf->adv_cmd_rmap[afi][safi].map = NULL;

			/* Re-advertise without the removed route-map when Type-5
			 * export remains enabled in normal or gateway-IP
			 * overlay-index mode.
			 */
			if (has_flag_oi_none || has_flag_oi_gw_ip)
				bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
			if (safi == SAFI_MPLS_VPN)
				bgp_evpn_reoriginate_vpn_routes_refresh(afi);
		}

		if (gateway_ip && has_flag_oi_gw_ip) {
			/* Drop back to no overlay index. Type-5 export stays
			 * enabled, so the routes are re-originated without a
			 * gateway IP.
			 */
			bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);
			UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);
			SET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
			/* Cleanup addpath IDs allocated for the overlay index */
			bgp_addpath_type_changed(bgp_vrf);
			bgp_evpn_advertise_type5_routes(bgp_vrf, afi, safi);
		}

		return CMD_SUCCESS;
	}

	/* if we are not advertising ipv4/ipv6 prefix as type-5, nothing to do */
	if (has_flag_oi_none || has_flag_oi_gw_ip) {
		bgp_evpn_withdraw_type5_routes(bgp_vrf, afi, safi);

		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_none);
		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], flag_oi_gw_ip);

		/* cleanup addpath IDs if evpn export was the only consumer */
		if (has_flag_oi_gw_ip)
			bgp_addpath_type_changed(bgp_vrf);
	}

	/* Type-5 export is disabled entirely, so clear skip-evpn-imported
	 * along with all other advertise options.
	 */
	if (safi == SAFI_UNICAST) {
		UNSET_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN], suppress_flag);
		if (CHECK_FLAG(bgp_vrf->evpn_reoriginate_flags[afi],
			       BGP_EVPN_NO_REORIGINATE_UNICAST)) {
			UNSET_FLAG(bgp_vrf->evpn_reoriginate_flags[afi],
				   BGP_EVPN_NO_REORIGINATE_UNICAST);
			bgp_evpn_vxlan_reoriginate_vpn_routes(bgp_vrf, afi, false);
		}
	}

	/* clear the route-map information for advertise ipv4/ipv6 unicast */
	if (bgp_vrf->adv_cmd_rmap[afi][safi].name) {
		XFREE(MTYPE_ROUTE_MAP_NAME, bgp_vrf->adv_cmd_rmap[afi][safi].name);
		route_map_counter_decrement(bgp_vrf->adv_cmd_rmap[afi][safi].map);
		bgp_vrf->adv_cmd_rmap[afi][safi].name = NULL;
		bgp_vrf->adv_cmd_rmap[afi][safi].map = NULL;
	}

	return CMD_SUCCESS;
}

DEFPY (show_bgp_vrf_unicast_skip_evpn_imported,
       show_bgp_vrf_unicast_skip_evpn_imported_cmd,
       "show bgp vrf VRFNAME$vrf_name <ipv4|ipv6>$afi_str unicast "
       "<A.B.C.D/M|X:X::X:X/M>$prefix skip-evpn-imported [json$json]",
       SHOW_STR
       BGP_STR
       "VRF\n"
       "VRF name\n"
       BGP_AFI_HELP_STR
       "Unicast\n"
       "IPv4 prefix\n"
       "IPv6 prefix\n"
       "Display paths suppressed by skip-evpn-imported\n"
       JSON_STR)
{
	struct bgp *bgp_vrf;
	struct bgp_table *table;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	json_object *json_out;
	json_object *json_paths = NULL;
	afi_t afi = strmatch(afi_str, "ipv4") ? AFI_IP : AFI_IP6;
	unsigned int count = 0;
	bool use_json = !!json;

	if (family2afi(prefix->family) != afi) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% Invalid %s prefix\n", afi_str);
		return CMD_WARNING;
	}

	bgp_vrf = strmatch(vrf_name, VRF_DEFAULT_NAME)
			  ? bgp_get_default()
			  : bgp_lookup_by_name(vrf_name);
	if (!bgp_vrf || IS_BGP_INSTANCE_HIDDEN(bgp_vrf)) {
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% Specified BGP instance not found\n");
		return CMD_WARNING;
	}

	/* If the feature knob itself is not enabled, nothing is suppressed by it. */
	if (!CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
			afi == AFI_IP ? BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN
				      : BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN))
		goto not_suppressed;

	table = bgp_vrf->rib[afi][SAFI_UNICAST];
	if (!table)
		goto not_suppressed;

	/* Look up the exact prefix */
	dest = bgp_node_lookup(table, prefix);
	if (!dest || !bgp_dest_has_bgp_path_info_data(dest)) {
		if (dest)
			bgp_dest_unlock_node(dest);
		if (use_json)
			vty_json_empty(vty, NULL);
		else
			vty_out(vty, "%% Network not in table\n");
		return CMD_SUCCESS;
	}

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (!CHECK_FLAG(pi->flags, BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED) ||
		    CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;

		/* Allocate the array only once a path matches, so the no-match
		 * case below has nothing to release.
		 */
		if (!count) {
			if (use_json) {
				json_paths = json_object_new_array();
			} else {
				vty_out(vty,
					"EVPN Type-5 export suppressed by skip-evpn-imported\n\n");
				route_vty_out_detail_header(vty, bgp_vrf, dest,
							    bgp_dest_get_prefix(dest), NULL, afi,
							    SAFI_UNICAST, NULL, false, false);
			}
		}
		route_vty_out_detail(vty, bgp_vrf, dest,
				     bgp_dest_get_prefix(dest), pi, afi, SAFI_UNICAST,
				     RPKI_NOT_BEING_USED, json_paths, NULL, 0);
		count++;
	}

	bgp_dest_unlock_node(dest);

	if (!count)
		goto not_suppressed;

	if (use_json) {
		json_out = json_object_new_object();
		json_object_string_addf(json_out, "prefix", "%pFX", prefix);
		json_object_int_add(json_out, "pathCount", count);
		json_object_object_add(json_out, "paths", json_paths);
		return vty_json(vty, json_out);
	}

	vty_out(vty, "\nDisplayed %u suppressed path%s\n", count,
		count == 1 ? "" : "s");
	return CMD_SUCCESS;

not_suppressed:
	if (use_json)
		vty_json_empty(vty, NULL);
	else
		vty_out(vty,
			"No paths for this prefix are suppressed by skip-evpn-imported\n");
	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_use_es_l3nhg,
       bgp_evpn_use_es_l3nhg_cmd,
       "[no$no] use-es-l3nhg",
       NO_STR
       "use L3 nexthop group for host routes with ES destination\n")
{
	bgp_mh_info->host_routes_use_l3nhg = no ? false :true;
	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_ead_evi_rx_disable,
       bgp_evpn_ead_evi_rx_disable_cmd,
       "[no$no] disable-ead-evi-rx",
       NO_STR
       "Activate PE on EAD-ES even if EAD-EVI is not received\n")
{
	bool old_ead_evi_rx = no ? true : false;

	if (old_ead_evi_rx != bgp_mh_info->enable_ead_evi_rx) {
		bgp_mh_info->enable_ead_evi_rx = old_ead_evi_rx;
		bgp_evpn_switch_ead_evi_rx();
	}

	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_ead_evi_tx_disable,
       bgp_evpn_ead_evi_tx_disable_cmd,
       "[no$no] disable-ead-evi-tx",
       NO_STR
       "Don't advertise EAD-EVI for local ESs\n")
{
	bool old_ead_evi_tx = no ? true : false;

	if (old_ead_evi_tx != bgp_mh_info->enable_ead_evi_tx) {
		bgp_mh_info->enable_ead_evi_tx = old_ead_evi_tx;
		bgp_evpn_switch_ead_evi_tx();
	}

	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_enable_resolve_overlay_index,
       bgp_evpn_enable_resolve_overlay_index_cmd,
       "[no$no] enable-resolve-overlay-index",
       NO_STR
       "Enable Recursive Resolution of type-5 route overlay index\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);

	if (!bgp)
		return CMD_WARNING;

	if (bgp != bgp_get_evpn()) {
		vty_out(vty, "This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	bgp_evpn_set_unset_resolve_overlay_index(bgp, no ? false : true);
	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_advertise_pip_ip_mac,
       bgp_evpn_advertise_pip_ip_mac_cmd,
       "[no$no] advertise-pip [ip <A.B.C.D> [mac <X:X:X:X:X:X|X:X:X:X:X:X/M>]]",
       NO_STR
       "evpn system primary IP\n"
       IP_STR
       "ip address\n"
       MAC_STR MAC_STR MAC_STR)
{
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp); /* bgp vrf instance */
	struct bgp *bgp_evpn = NULL;

	if (!bgp_vrf || EVPN_ENABLED(bgp_vrf)) {
		vty_out(vty,
			"This command is supported under L3VNI BGP EVPN VRF\n");
		return CMD_WARNING_CONFIG_FAILED;
	}
	bgp_evpn = bgp_get_evpn();

	if (!no) {
		/* pip is already enabled */
		if (argc == 1 && bgp_vrf->evpn_info->advertise_pip)
			return CMD_SUCCESS;

		bgp_vrf->evpn_info->advertise_pip = true;
		if (ip.s_addr != INADDR_ANY) {
			/* Already configured with same IP */
			if (IPV4_ADDR_SAME(&ip, &bgp_vrf->evpn_info->pip_ip_static.ipaddr_v4))
				return CMD_SUCCESS;

			ipaddr_set_v4(&bgp_vrf->evpn_info->pip_ip_static, ip);
		} else
			bgp_vrf->evpn_info->pip_ip_static.ipaddr_v4.s_addr = INADDR_ANY;

		bgp_evpn_derive_pip_ip(bgp_vrf);
		/* parse sys mac */
		if (!is_zero_mac(&mac->eth_addr)) {
			/* Already configured with same MAC */
			if (memcmp(&bgp_vrf->evpn_info->pip_rmac_static,
				   &mac->eth_addr, ETH_ALEN) == 0)
				return CMD_SUCCESS;

			memcpy(&bgp_vrf->evpn_info->pip_rmac_static,
			       &mac->eth_addr, ETH_ALEN);
			memcpy(&bgp_vrf->evpn_info->pip_rmac,
			       &bgp_vrf->evpn_info->pip_rmac_static,
			       ETH_ALEN);
		} else {
			/* Copy zebra sys mac */
			if (!is_zero_mac(&bgp_vrf->evpn_info->pip_rmac_zebra))
				memcpy(&bgp_vrf->evpn_info->pip_rmac,
				       &bgp_vrf->evpn_info->pip_rmac_zebra,
				       ETH_ALEN);
		}
	} else {
		if (argc == 2) {
			if (!bgp_vrf->evpn_info->advertise_pip)
				return CMD_SUCCESS;
			/* Disable PIP feature */
			bgp_vrf->evpn_info->advertise_pip = false;
			/* copy anycast mac */
			memcpy(&bgp_vrf->evpn_info->pip_rmac,
			       &bgp_vrf->rmac, ETH_ALEN);
		} else {
			/* remove MAC-IP option retain PIP knob. */
			if ((ip.s_addr != INADDR_ANY) &&
			    !IPV4_ADDR_SAME(&ip, &bgp_vrf->evpn_info->pip_ip_static.ipaddr_v4)) {
				vty_out(vty,
					"%% BGP EVPN PIP IP does not match\n");
				return CMD_WARNING_CONFIG_FAILED;
			}

			if (!is_zero_mac(&mac->eth_addr) &&
			    memcmp(&bgp_vrf->evpn_info->pip_rmac_static,
				   &mac->eth_addr, ETH_ALEN) != 0) {
				vty_out(vty,
					"%% BGP EVPN PIP MAC does not match\n");
				return CMD_WARNING_CONFIG_FAILED;
			}
			/* pip_rmac can carry vrr_rmac reset only if it matches
			 * with static value.
			 */
			if (memcmp(&bgp_vrf->evpn_info->pip_rmac,
				   &bgp_vrf->evpn_info->pip_rmac_static,
				   ETH_ALEN) == 0) {
				/* Copy zebra sys mac */
				if (!is_zero_mac(
					&bgp_vrf->evpn_info->pip_rmac_zebra))
					memcpy(&bgp_vrf->evpn_info->pip_rmac,
					&bgp_vrf->evpn_info->pip_rmac_zebra,
					       ETH_ALEN);
				else {
					/* copy anycast mac */
					memcpy(&bgp_vrf->evpn_info->pip_rmac,
					       &bgp_vrf->rmac, ETH_ALEN);
				}
			}
		}
		/* reset user configured sys MAC */
		memset(&bgp_vrf->evpn_info->pip_rmac_static, 0, ETH_ALEN);
		/* reset user configured sys IP */
		bgp_vrf->evpn_info->pip_ip_static.ipaddr_v4.s_addr = INADDR_ANY;
		/* assign the default system IP again */
		bgp_evpn_derive_pip_ip(bgp_vrf);
	}

	if (is_evpn_enabled()) {
		struct listnode *node = NULL;
		struct bgpevpn *vpn = NULL;

		/*
		 * At this point if bgp_evpn is NULL and evpn is enabled
		 * something stupid has gone wrong
		 */
		assert(bgp_evpn);

		update_advertise_vrf_routes(bgp_vrf);

		/* Update (svi) type-2 routes */
		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn)) {
			if (!bgp_evpn_is_svi_macip_enabled(vpn))
				continue;
			update_routes_for_vni(bgp_evpn, vpn);
		}
	}

	return CMD_SUCCESS;
}

/*
 * Display VNI information - for all or a specific VNI
 */
DEFPY(show_bgp_l2vpn_evpn_vni,
      show_bgp_l2vpn_evpn_vni_cmd,
      "show bgp l2vpn evpn vni [" CMD_VNI_RANGE "$vni] [json$uj]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Show VNI\n"
      "VNI number\n"
      JSON_STR)
{
	struct bgp *bgp_evpn;
	json_object *json = NULL;
	uint32_t num_l2vnis = 0;
	uint32_t num_l3vnis = 0;
	uint32_t num_vnis = 0;
	struct listnode *node = NULL;
	struct bgp *bgp_temp = NULL;

	int evi_idx = 0;
	bool use_evi;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return CMD_WARNING;

	/* Invoked as "... evpn evi" (SRv6 L2 EVPN) rather than "... evpn vni":
	 * label the summary output EVI instead of VNI.
	 */
	use_evi = argv_find(argv, argc, "evi", &evi_idx) != 0;

	if (uj)
		json = json_object_new_object();

	if (!vni_str) {
		num_l2vnis = hashcount(bgp_evpn->vnihash);

		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_temp)) {
			if (bgp_temp->l3vni)
				num_l3vnis++;
		}
		num_vnis = num_l2vnis + num_l3vnis;
		if (uj) {
			json_object_string_add(json, "advertiseGatewayMacip",
					       bgp_evpn->advertise_gw_macip
						       ? "Enabled"
						       : "Disabled");
			json_object_string_add(json, "advertiseSviMacIp",
					       bgp_evpn->evpn_info->advertise_svi_macip
						       ? "Enabled"
						       : "Disabled");
			json_object_string_add(
				json, "flooding",
				bgp_evpn->vxlan_flood_ctrl ==
						VXLAN_FLOOD_HEAD_END_REPL
					? "Head-end replication"
					: "Disabled");
			json_object_string_add(
				json, "vxlanFlooding",
				bgp_evpn->vxlan_flood_ctrl ==
						VXLAN_FLOOD_HEAD_END_REPL
					? "Enabled"
					: "Disabled");
			json_object_int_add(json, "numVnis", num_vnis);
			json_object_int_add(json, "numL2Vnis", num_l2vnis);
			json_object_int_add(json, "numL3Vnis", num_l3vnis);
		} else {
			vty_out(vty, "Advertise Gateway Macip: %s\n",
				bgp_evpn->advertise_gw_macip ? "Enabled"
							    : "Disabled");
			vty_out(vty, "Advertise SVI Macip: %s\n",
				bgp_evpn->evpn_info->advertise_svi_macip ? "Enabled" : "Disabled");
			vty_out(vty, "BUM flooding: %s\n",
				bgp_evpn->vxlan_flood_ctrl ==
						VXLAN_FLOOD_HEAD_END_REPL
					? "Head-end replication"
					: "Disabled");
			vty_out(vty, "VXLAN flooding: %s\n",
				bgp_evpn->vxlan_flood_ctrl ==
						VXLAN_FLOOD_HEAD_END_REPL
					? "Enabled"
					: "Disabled");
			vty_out(vty, "Number of L2 %s: %u\n", use_evi ? "EVIs" : "VNIs",
				num_l2vnis);
			vty_out(vty, "Number of L3 VNIs: %u\n", num_l3vnis);
		}
		evpn_show_all_vnis(vty, bgp_evpn, json, use_evi);
	} else {
		/* Display specific VNI */
		evpn_show_vni(vty, bgp_evpn, vni, json);
	}

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

ALIAS(show_bgp_l2vpn_evpn_vni,
      show_bgp_l2vpn_evpn_evi_cmd,
      "show bgp l2vpn evpn evi [" CMD_VNI_RANGE "] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Show EVI (SRv6 L2 EVPN)\n"
      "EVI number\n"
      JSON_STR)

DEFUN_HIDDEN(show_bgp_l2vpn_evpn_vni_remote_ip_hash,
	     show_bgp_l2vpn_evpn_vni_remote_ip_hash_cmd,
	     "show bgp l2vpn evpn vni remote-ip-hash",
	     SHOW_STR
	     BGP_STR
	     L2VPN_HELP_STR
	     EVPN_HELP_STR
	     "Show VNI\n"
	     "Remote IP hash\n")
{
	struct bgp *bgp_evpn;
	int idx = 0;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return CMD_WARNING;

	if (!argv_find(argv, argc, "evpn", &idx))
		return CMD_WARNING;

	hash_iterate(bgp_evpn->vnihash,
		     (void (*)(struct hash_bucket *,
			       void *))bgp_evpn_show_remote_ip_hash,
		     vty);

	return CMD_SUCCESS;
}

DEFUN_HIDDEN(show_bgp_l2vpn_evpn_vni_svi_hash,
	     show_bgp_l2vpn_evpn_vni_svi_hash_cmd,
	     "show bgp l2vpn evpn vni-svi-hash",
	     SHOW_STR
	     BGP_STR
	     L2VPN_HELP_STR
	     EVPN_HELP_STR
	     "Show vni-svi-hash\n")
{
	struct bgp *bgp_evpn;
	int idx = 0;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return CMD_WARNING;

	if (!argv_find(argv, argc, "evpn", &idx))
		return CMD_WARNING;

	hash_iterate(bgp_evpn->vni_svi_hash,
		     (void (*)(struct hash_bucket *,
			       void *))bgp_evpn_show_vni_svi_hash,
		     vty);

	return CMD_SUCCESS;
}

DEFPY(show_bgp_l2vpn_evpn_es_evi,
      show_bgp_l2vpn_evpn_es_evi_cmd,
      "show bgp l2vpn evpn es-evi [vni (1-16777215)$vni] [json$uj] [detail$detail]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "ES per EVI\n"
      "VxLAN Network Identifier\n"
      "VNI\n"
      JSON_STR
      "Detailed information\n")
{
	if (vni)
		bgp_evpn_es_evi_show_vni(vty, vni, !!uj, !!detail);
	else
		bgp_evpn_es_evi_show(vty, !!uj, !!detail);

	return CMD_SUCCESS;
}

DEFPY(show_bgp_l2vpn_evpn_es,
      show_bgp_l2vpn_evpn_es_cmd,
      "show bgp l2vpn evpn es [NAME$esi_str|detail$detail] [json$uj]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Ethernet Segment\n"
      "ES ID\n"
      "Detailed information\n"
      JSON_STR)
{
	esi_t esi;

	if (esi_str) {
		if (!str_to_esi(esi_str, &esi)) {
			vty_out(vty, "%% Malformed ESI\n");
			return CMD_WARNING;
		}
		bgp_evpn_es_show_esi(vty, &esi, uj);
	} else {

		bgp_evpn_es_show(vty, uj, !!detail);
	}

	return CMD_SUCCESS;
}

DEFPY(show_bgp_l2vpn_evpn_es_vrf, show_bgp_l2vpn_evpn_es_vrf_cmd,
      "show bgp l2vpn evpn es-vrf [NAME$esi_str] [json$uj]",
      SHOW_STR BGP_STR L2VPN_HELP_STR EVPN_HELP_STR
      "Ethernet Segment\n"
      "ES ID\n" JSON_STR)
{
	esi_t esi;

	if (esi_str) {
		if (!str_to_esi(esi_str, &esi)) {
			vty_out(vty, "%% Malformed ESI\n");
			return CMD_WARNING;
		}
		bgp_evpn_es_vrf_show_esi(vty, &esi, uj);
	} else {

		bgp_evpn_es_vrf_show(vty, uj, NULL);
	}

	return CMD_SUCCESS;
}

DEFPY(show_bgp_l2vpn_evpn_nh,
      show_bgp_l2vpn_evpn_nh_cmd,
      "show bgp l2vpn evpn next-hops [json$uj]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Nexthops\n"
      JSON_STR)
{
	bgp_evpn_nh_show(vty, uj);

	return CMD_SUCCESS;
}

/*
 * Display EVPN neighbor summary.
 */
DEFPY(show_bgp_l2vpn_evpn_summary, show_bgp_l2vpn_evpn_summary_cmd,
      "show bgp [vrf VRFNAME] l2vpn evpn summary [established$established|failed$failed] [<neighbor <A.B.C.D|X:X::X:X|WORD>$neighbor|remote-as <ASNUM$asnum|internal$internal|external$external>>] [terse$terse] [wide$wide] [json$uj]",
      SHOW_STR BGP_STR
      "bgp vrf\n"
      "vrf name\n" L2VPN_HELP_STR EVPN_HELP_STR
      "Summary of BGP neighbor status\n"
      "Show only sessions in Established state\n"
      "Show only sessions not in Established state\n"
      "Show only the specified neighbor session\n"
      "Neighbor to display information about\n"
      "Neighbor to display information about\n"
      "Neighbor on BGP configured interface\n"
      "Show only the specified remote AS sessions\n"
      "AS number\n"
      "Internal (iBGP) AS sessions\n"
      "External (eBGP) AS sessions\n"
      "Shorten the information on BGP instances\n"
      "Increase table width for longer output\n" JSON_STR)
{
	as_t as = 0; /* 0 means AS filter not set */
	enum peer_asn_type as_type = AS_UNSPECIFIED;
	uint16_t show_flags = 0;

	if (failed)
		SET_FLAG(show_flags, BGP_SHOW_OPT_FAILED);
	else if (established)
		SET_FLAG(show_flags, BGP_SHOW_OPT_ESTABLISHED);

	if (asnum_str)
		as = asnum;
	else if (internal)
		as_type = AS_INTERNAL;
	else if (external)
		as_type = AS_EXTERNAL;

	if (terse)
		SET_FLAG(show_flags, BGP_SHOW_OPT_TERSE);

	if (wide)
		SET_FLAG(show_flags, BGP_SHOW_OPT_WIDE);

	if (uj)
		SET_FLAG(show_flags, BGP_SHOW_OPT_JSON);

	return bgp_show_summary_vty(vty, vrfname, AFI_L2VPN, SAFI_EVPN, neighbor, as_type, as,
				    show_flags);
}

static int bgp_evpn_cli_parse_type_cmp(int *type, const char *type_str)
{
	if ((strncmp(type_str, "ma", 2) == 0) || (strmatch(type_str, "2")))
		*type = BGP_EVPN_MAC_IP_ROUTE;
	else if ((strncmp(type_str, "mu", 2) == 0) || (strmatch(type_str, "3")))
		*type = BGP_EVPN_IMET_ROUTE;
	else if ((strncmp(type_str, "es", 2) == 0) || (strmatch(type_str, "4")))
		*type = BGP_EVPN_ES_ROUTE;
	else if ((strncmp(type_str, "ea", 2) == 0) || (strmatch(type_str, "1")))
		*type = BGP_EVPN_AD_ROUTE;
	else if ((strncmp(type_str, "p", 1) == 0) || (strmatch(type_str, "5")))
		*type = BGP_EVPN_IP_PREFIX_ROUTE;
	else
		return -1;

	return 0;
}

int bgp_evpn_cli_parse_type(int *type, struct cmd_token **argv, int argc)
{
	int type_idx = 0;

	if (argv_find(argv, argc, "type", &type_idx)) {
		/* Specific type is requested */
		if (bgp_evpn_cli_parse_type_cmp(type,
						argv[type_idx + 1]->arg) != 0)
			return -1;
	}

	return 0;
}

/*
 * Display global EVPN routing table.
 */
DEFPY(show_bgp_l2vpn_evpn_route,
      show_bgp_l2vpn_evpn_route_cmd,
      "show bgp l2vpn evpn route [detail$detail] [type "EVPN_TYPE_ALL_LIST"] ["BGP_SELF_ORIG_CMD_STR"] [json$uj [brief$brief]]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "Display Detailed Information\n"
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_ALL_LIST_HELP_STR
      BGP_SELF_ORIG_HELP_STR
      JSON_STR
      "Brief information on EVPN routes\n")
{
	struct bgp *bgp;
	int type = 0;
	int arg_idx = 0;
	bool self_orig = false;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	if (bgp_evpn_cli_parse_type(&type, argv, argc) < 0)
		return CMD_WARNING;

	if (uj) {
		json = json_object_new_object();
		vty_out(vty, "{\n");
	}

	if (argv_find(argv, argc, BGP_SELF_ORIG_CMD_STR, &arg_idx))
		self_orig = true;

	evpn_show_all_routes(vty, bgp, type, json, detail ? 1 : 0, self_orig, brief);

	if (uj) {
		vty_out(vty, "}\n");
		json_object_free(json);
	}

	return CMD_SUCCESS;
}

/*
 * Display global EVPN routing table for specific RD.
 */
DEFPY(show_bgp_l2vpn_evpn_route_rd,
      show_bgp_l2vpn_evpn_route_rd_cmd,
      "show bgp l2vpn evpn route rd <ASN:NN_OR_IP-ADDRESS:NN|all> [type "EVPN_TYPE_ALL_LIST"] [json$uj [brief$brief]]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      EVPN_RT_DIST_HELP_STR
      EVPN_ASN_IP_HELP_STR
      "All VPN Route Distinguishers\n"
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_ALL_LIST_HELP_STR
      JSON_STR
      "Brief information on EVPN routes (JSON output)\n")
{
	struct bgp *bgp;
	int ret = 0;
	struct prefix_rd prd;
	int type = 0;
	json_object *json = NULL;
	int idx_ext_community = 0;
	int rd_all = 0;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	if (!argv_find(argv, argc, "all", &rd_all)) {
		/* get the RD */
		if (argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN",
			      &idx_ext_community)) {
			ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
			if (!ret) {
				vty_out(vty,
					"%% Malformed Route Distinguisher\n");
				return CMD_WARNING;
			}
		}
	}

	if (bgp_evpn_cli_parse_type(&type, argv, argc) < 0)
		return CMD_WARNING;

	if (uj)
		json = json_object_new_object();

	if (rd_all) {
		if (uj)
			vty_out(vty, "{\n");

		evpn_show_all_routes(vty, bgp, type, json, 1, false, uj && brief);

		if (uj) {
			vty_out(vty, "}\n");
			json_object_free(json);
			return CMD_SUCCESS;
		}
	} else {
		evpn_show_route_rd(vty, bgp, &prd, type, json, uj && brief);
	}

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display global EVPN routing table for specific RD and MACIP.
 */
DEFUN(show_bgp_l2vpn_evpn_route_rd_macip,
      show_bgp_l2vpn_evpn_route_rd_macip_cmd,
      "show bgp l2vpn evpn route rd <ASN:NN_OR_IP-ADDRESS:NN|all> mac WORD [ip WORD] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      EVPN_RT_DIST_HELP_STR
      EVPN_ASN_IP_HELP_STR
      "All VPN Route Distinguishers\n"
      "MAC\n"
      "MAC address (e.g., 00:e0:ec:20:12:62)\n"
      "IP\n"
      "IP address (IPv4 or IPv6)\n"
      JSON_STR)
{
	struct bgp *bgp;
	int ret = 0;
	struct prefix_rd prd;
	struct ethaddr mac;
	struct ipaddr ip;
	int idx_ext_community = 0;
	int mac_idx = 0;
	int ip_idx = 0;
	bool uj = false;
	json_object *json = NULL;
	int rd_all = 0;

	memset(&mac, 0, sizeof(struct ethaddr));
	memset(&ip, 0, sizeof(struct ipaddr));

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	uj = use_json(argc, argv);

	/* get the prd */
	if (!argv_find(argv, argc, "all", &rd_all)) {
		if (argv_find(argv, argc, "ASN:NN_OR_IP-ADDRESS:NN",
			      &idx_ext_community)) {
			ret = str2prefix_rd(argv[idx_ext_community]->arg, &prd);
			if (!ret) {
				vty_out(vty,
					"%% Malformed Route Distinguisher\n");
				return CMD_WARNING;
			}
		}
	}

	/* get the mac */
	if (argv_find(argv, argc, "mac", &mac_idx)) {
		if (!prefix_str2mac(argv[mac_idx + 1]->arg, &mac)) {
			vty_out(vty, "%% Malformed MAC address\n");
			return CMD_WARNING;
		}
	}

	/* get the ip if specified */
	if (argv_find(argv, argc, "ip", &ip_idx)) {
		if (str2ipaddr(argv[ip_idx + 1]->arg, &ip) != 0) {
			vty_out(vty, "%% Malformed IP address\n");
			return CMD_WARNING;
		}
	}

	if (uj)
		json = json_object_new_object();

	if (rd_all)
		evpn_show_route_rd_all_macip(vty, bgp, &mac, &ip, json);
	else
		evpn_show_route_rd_macip(vty, bgp, &prd, &mac, &ip, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display global EVPN routing table for specific RD and prefix (type-5).
 */
DEFPY(show_bgp_l2vpn_evpn_route_rd_prefix,
      show_bgp_l2vpn_evpn_route_rd_prefix_cmd,
      "show bgp l2vpn evpn route rd <ASN:NN_OR_IP-ADDRESS:NN$rd_str|all$rd_all> prefix "
      "<A.B.C.D/M|X:X::X:X/M>$prefix [json$uj]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "EVPN route information\n"
      "Route Distinguisher\n"
      "ASN:XX or A.B.C.D:XX\n"
      "All VPN Route Distinguishers\n"
      "Prefix\n"
      "IP prefix\n"
      "IPv6 prefix\n"
      JSON_STR)
{
	struct bgp *bgp;
	int ret;
	struct prefix_rd prd = {};
	struct prefix ip_prefix = *prefix;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	if (!rd_all) {
		ret = str2prefix_rd(rd_str, &prd);
		if (!ret) {
			if (uj)
				vty_json_empty(vty, json);
			else
				vty_out(vty, "%% Malformed Route Distinguisher\n");
			return CMD_WARNING;
		}
	}

	if (rd_all)
		evpn_show_route_rd_all_prefix(vty, bgp, &ip_prefix, json);
	else
		evpn_show_route_rd_prefix(vty, bgp, &prd, &ip_prefix, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/* Display per ESI routing table */
DEFUN(show_bgp_l2vpn_evpn_route_esi,
      show_bgp_l2vpn_evpn_route_esi_cmd,
      "show bgp l2vpn evpn route esi ESI [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "Ethernet Segment Identifier\n"
      "ESI ID\n"
      JSON_STR)
{
	bool uj = false;
	esi_t esi;
	struct bgp *bgp = NULL;
	json_object *json = NULL;

	memset(&esi, 0, sizeof(esi));
	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	uj = use_json(argc, argv);

	/* get the ESI - ESI-ID is at argv[6] */
	if (!str_to_esi(argv[6]->arg, &esi)) {
		vty_out(vty, "%% Malformed ESI\n");
		return CMD_WARNING;
	}

	if (uj)
		json = json_object_new_object();

	evpn_show_routes_esi(vty, bgp, &esi, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}


/*
 * Display per-VNI EVPN routing table.
 */
DEFPY(show_bgp_l2vpn_evpn_route_vni, show_bgp_l2vpn_evpn_route_vni_cmd,
      "show bgp l2vpn evpn route vni " CMD_VNI_RANGE " [<type <ead|1|macip|2|multicast|3> | vtep <A.B.C.D|X:X::X:X>$vtep_ip>] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "VXLAN Network Identifier\n"
      "VNI number\n"
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_1_HELP_STR
      EVPN_TYPE_1_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_3_HELP_STR
      EVPN_TYPE_3_HELP_STR
      "Remote VTEP address\n"
      "Remote VTEP IPv4 address\n"
      "Remote VTEP IPv6 address\n"
      JSON_STR)
{
	struct bgp *bgp;
	int type = 0;
	int idx = 0;
	bool uj = false;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	uj = use_json(argc, argv);

	if (!argv_find(argv, argc, "evpn", &idx))
		return CMD_WARNING;

	if (bgp_evpn_cli_parse_type(&type, argv, argc) < 0)
		return CMD_WARNING;

	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni(vty, bgp, vni, type, false, vtep_ip, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN routing table for specific MACIP.
 */
DEFUN(show_bgp_l2vpn_evpn_route_vni_macip,
      show_bgp_l2vpn_evpn_route_vni_macip_cmd,
      "show bgp l2vpn evpn route vni " CMD_VNI_RANGE " mac WORD [ip WORD] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "VXLAN Network Identifier\n"
      "VNI number\n"
      "MAC\n"
      "MAC address (e.g., 00:e0:ec:20:12:62)\n"
      "IP\n"
      "IP address (IPv4 or IPv6)\n"
      JSON_STR)
{
	vni_t vni;
	struct bgp *bgp;
	struct ethaddr mac;
	struct ipaddr ip;
	int idx = 0;
	bool uj = false;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	uj = use_json(argc, argv);

	if (!argv_find(argv, argc, "evpn", &idx))
		return CMD_WARNING;

	/* get the VNI */
	vni = strtoul(argv[idx + 3]->arg, NULL, 10);

	/* get the mac */
	if (!prefix_str2mac(argv[idx + 5]->arg, &mac)) {
		vty_out(vty, "%% Malformed MAC address\n");
		return CMD_WARNING;
	}

	/* get the ip */
	memset(&ip, 0, sizeof(ip));
	if ((!uj && ((argc == (idx + 1 + 7)) && argv[idx + 7]->arg != NULL))
	    || (uj
		&& ((argc == (idx + 1 + 8)) && argv[idx + 7]->arg != NULL))) {
		if (str2ipaddr(argv[idx + 7]->arg, &ip) != 0) {
			vty_out(vty, "%% Malformed IP address\n");
			return CMD_WARNING;
		}
	}

	if (uj)
		json = json_object_new_object();

	evpn_show_route_vni_macip(vty, bgp, vni, &mac, &ip, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN routing table for specific multicast IP (remote VTEP).
 */
DEFUN(show_bgp_l2vpn_evpn_route_vni_multicast,
      show_bgp_l2vpn_evpn_route_vni_multicast_cmd,
      "show bgp l2vpn evpn route vni " CMD_VNI_RANGE " multicast A.B.C.D [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "VXLAN Network Identifier\n"
      "VNI number\n"
      EVPN_TYPE_3_HELP_STR
      "Originating Router IP address\n"
      JSON_STR)
{
	vni_t vni;
	struct bgp *bgp;
	int ret;
	struct ipaddr orig_ip;
	int idx = 0;
	bool uj = false;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	uj = use_json(argc, argv);

	if (!argv_find(argv, argc, "evpn", &idx))
		return CMD_WARNING;

	/* get the VNI */
	vni = strtoul(argv[idx + 3]->arg, NULL, 10);

	/* get the ip */
	ret = inet_aton(argv[idx + 5]->arg, &orig_ip.ipaddr_v4);
	SET_IPADDR_V4(&orig_ip);
	if (!ret) {
		vty_out(vty, "%% Malformed Originating Router IP address\n");
		return CMD_WARNING;
	}

	if (uj)
		json = json_object_new_object();

	evpn_show_route_vni_multicast(vty, bgp, vni, &orig_ip, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN routing table - for all VNIs.
 */
DEFPY(show_bgp_l2vpn_evpn_route_vni_all,
      show_bgp_l2vpn_evpn_route_vni_all_cmd,
      "show bgp l2vpn evpn route vni all [detail] [vtep <A.B.C.D|X:X::X:X>$vtep_ip] [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      EVPN_RT_HELP_STR
      "VXLAN Network Identifier\n"
      "All VNIs\n"
      "Print Detailed Output\n"
      "Remote VTEP\n"
      "Remote VTEP IPv4 address\n"
      "Remote VTEP IPv6 address\n"
      JSON_STR)
{
	struct bgp *bgp;
	int idx = 0;
	bool uj = false;
	json_object *json = NULL;
	/* Detail Adjust. Adjust indexes according to detail option */
	int da = 0;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	uj = use_json(argc, argv);

	if (!argv_find(argv, argc, "evpn", &idx))
		return CMD_WARNING;

	if (argv_find(argv, argc, "detail", &da))
		da = 1;

	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all(vty, bgp, 0, false, vtep_ip, json, da);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN ALL routing tables - for all VNIs.
 */
DEFPY(show_bgp_vni_all,
      show_bgp_vni_all_cmd,
      "show bgp vni all [vtep <A.B.C.D|X:X::X:X>$addr] [detail$detail] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_ALL_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      DETAIL_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all_type_all(vty, bgp, addr, json, !!detail);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN EAD routing table - for all VNIs.
 */
DEFPY(show_bgp_vni_all_ead,
      show_bgp_vni_all_ead_cmd,
      "show bgp vni all type <1|ead> [vtep <A.B.C.D|X:X::X:X>$addr] [<detail$detail|json$uj>]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_ALL_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_1_HELP_STR
      EVPN_TYPE_1_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      DETAIL_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all(vty, bgp, BGP_EVPN_AD_ROUTE, false, addr, json,
				 !!detail);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN MAC routing table - for all VNIs.
 */
DEFPY(show_bgp_vni_all_macip_mac,
      show_bgp_vni_all_macip_mac_cmd,
      "show bgp vni all type <2|macip> mac [vtep <A.B.C.D|X:X::X:X>$addr] [<detail$detail|json$uj>]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_ALL_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      "MAC Table\n"
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      DETAIL_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all(vty, bgp, BGP_EVPN_MAC_IP_ROUTE, true, addr,
				 json, !!detail);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN IP routing table - for all VNIs.
 */
DEFPY(show_bgp_vni_all_macip_ip,
      show_bgp_vni_all_macip_ip_cmd,
      "show bgp vni all type <2|macip> ip [vtep <A.B.C.D|X:X::X:X>$addr] [<detail$detail|json$uj>]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_ALL_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      "IP Table\n"
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      DETAIL_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all(vty, bgp, BGP_EVPN_MAC_IP_ROUTE, false, addr,
				 json, !!detail);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN Multicast routing table - for all VNIs.
 */
DEFPY(show_bgp_vni_all_imet,
      show_bgp_vni_all_imet_cmd,
      "show bgp vni all type <3|multicast> [vtep <A.B.C.D|X:X::X:X>$addr] [<detail$detail|json$uj>]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_ALL_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_3_HELP_STR
      EVPN_TYPE_3_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      DETAIL_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni_all(vty, bgp, BGP_EVPN_IMET_ROUTE, false, addr,
				 json, !!detail);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN ALL routing tables - for select VNI
 */
DEFPY(show_bgp_vni,
      show_bgp_vni_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni [vtep <A.B.C.D|X:X::X:X>$addr] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;
	json_object *json_mac = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj) {
		json = json_object_new_object();
		json_mac = json_object_new_object();
	}

	evpn_show_routes_vni(vty, bgp, vni, 0, false, addr, json);

	if (!uj)
		vty_out(vty, "\n\nMAC Table:\n\n");

	evpn_show_routes_vni(vty, bgp, vni, 0, true, addr, json_mac);

	if (uj) {
		json_object_object_add(json, "macTable", json_mac);
		vty_json(vty, json);
	}

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN EAD routing table - for select VNI
 */
DEFPY(show_bgp_vni_ead,
      show_bgp_vni_ead_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni type <1|ead> [vtep <A.B.C.D|X:X::X:X>$addr] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_1_HELP_STR
      EVPN_TYPE_1_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni(vty, bgp, vni, BGP_EVPN_AD_ROUTE, false, addr,
			     json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN MAC-IP MAC routing table - for select VNI
 */
DEFPY(show_bgp_vni_macip_mac,
      show_bgp_vni_macip_mac_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni type <2|macip> mac [vtep <A.B.C.D|X:X::X:X>$addr] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      "MAC Table\n"
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni(vty, bgp, vni, BGP_EVPN_MAC_IP_ROUTE, true, addr,
			     json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN MAC-IP IP routing table - for select VNI
 */
DEFPY(show_bgp_vni_macip_ip,
      show_bgp_vni_macip_ip_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni type <2|macip> ip [vtep <A.B.C.D|X:X::X:X>$addr] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      "IP Table\n"
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni(vty, bgp, vni, BGP_EVPN_MAC_IP_ROUTE, false, addr,
			     json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN Multicast routing table - for select VNI
 */
DEFPY(show_bgp_vni_imet,
      show_bgp_vni_imet_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni type <3|multicast> [vtep <A.B.C.D|X:X::X:X>$addr] [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_3_HELP_STR
      EVPN_TYPE_3_HELP_STR
      VTEP_HELP_STR
      VTEP_IP_HELP_STR
      VTEP_IPV6_HELP_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_routes_vni(vty, bgp, vni, BGP_EVPN_IMET_ROUTE, false, addr,
			     json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN MACIP MAC routing table - for select VNI & MAC
 */
DEFPY(show_bgp_vni_macip_mac_addr,
      show_bgp_vni_macip_mac_addr_cmd,
      "show bgp vni "CMD_VNI_RANGE"$vni type <2|macip> mac X:X:X:X:X:X [json$uj]",
      SHOW_STR
      BGP_STR
      VNI_HELP_STR
      VNI_NUM_HELP_STR
      EVPN_TYPE_HELP_STR
      EVPN_TYPE_2_HELP_STR
      EVPN_TYPE_2_HELP_STR
      "MAC Table\n"
      MAC_STR
      JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	evpn_show_route_vni_macip(vty, bgp, vni, &mac->eth_addr, NULL, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display per-VNI EVPN MACIP IP routing table - for select VNI & IP
 */
DEFPY(show_bgp_vni_macip_ip_addr, show_bgp_vni_macip_ip_addr_cmd,
      "show bgp vni " CMD_VNI_RANGE
      "$vni type <2|macip> ip <A.B.C.D|X:X::X:X> [json$uj]",
      SHOW_STR BGP_STR VNI_HELP_STR VNI_NUM_HELP_STR EVPN_TYPE_HELP_STR
	      EVPN_TYPE_2_HELP_STR EVPN_TYPE_2_HELP_STR
      "IP Table\n" IP_ADDR_STR IP6_ADDR_STR JSON_STR)
{
	struct bgp *bgp;
	json_object *json = NULL;
	struct ipaddr ip_addr = {.ipa_type = IPADDR_NONE};

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	/* check if we need json output */
	if (uj)
		json = json_object_new_object();

	if (sockunion_family(ip) == AF_INET) {
		ip_addr.ipa_type = IPADDR_V4;
		ip_addr.ipaddr_v4.s_addr = sockunion2ip(ip);
	} else {
		ip_addr.ipa_type = IPADDR_V6;
		memcpy(&ip_addr.ipaddr_v6, &ip->sin6.sin6_addr,
				sizeof(struct in6_addr));
	}
	evpn_show_route_vni_macip(vty, bgp, vni, NULL, &ip_addr, json);


	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

DEFPY_HIDDEN(
	show_bgp_l2vpn_evpn_route_mac_ip_evi_es,
	show_bgp_l2vpn_evpn_route_mac_ip_evi_es_cmd,
	"show bgp l2vpn evpn route mac-ip-evi-es [NAME$esi_str|detail$detail] [json$uj]",
	SHOW_STR BGP_STR L2VPN_HELP_STR EVPN_HELP_STR
	"EVPN route information\n"
	"MAC IP routes in the EVI tables linked to the ES\n"
	"ES ID\n"
	"Detailed information\n" JSON_STR)
{
	esi_t esi;
	esi_t *esi_p;
	json_object *json = NULL;

	if (esi_str) {
		if (!str_to_esi(esi_str, &esi)) {
			vty_out(vty, "%% Malformed ESI\n");
			return CMD_WARNING;
		}
		esi_p = &esi;
	} else {
		esi_p = NULL;
	}

	if (uj)
		json = json_object_new_object();
	bgp_evpn_show_routes_mac_ip_evi_es(vty, esi_p, json, !!detail);
	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

DEFPY_HIDDEN(
	show_bgp_l2vpn_evpn_route_mac_ip_global_es,
	show_bgp_l2vpn_evpn_route_mac_ip_global_es_cmd,
	"show bgp l2vpn evpn route mac-ip-global-es [NAME$esi_str|detail$detail] [json$uj]",
	SHOW_STR BGP_STR L2VPN_HELP_STR EVPN_HELP_STR
	"EVPN route information\n"
	"MAC IP routes in the global table linked to the ES\n"
	"ES ID\n"
	"Detailed information\n" JSON_STR)
{
	esi_t esi;
	esi_t *esi_p;
	json_object *json = NULL;

	if (esi_str) {
		if (!str_to_esi(esi_str, &esi)) {
			vty_out(vty, "%% Malformed ESI\n");
			return CMD_WARNING;
		}
		esi_p = &esi;
	} else {
		esi_p = NULL;
	}

	if (uj)
		json = json_object_new_object();
	bgp_evpn_show_routes_mac_ip_global_es(vty, esi_p, json, !!detail);
	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display EVPN import route-target hash table
 */
DEFUN(show_bgp_l2vpn_evpn_vrf_import_rt,
      show_bgp_l2vpn_evpn_vrf_import_rt_cmd,
      "show bgp l2vpn evpn vrf-import-rt [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Show vrf import route target\n"
      JSON_STR)
{
	bool uj = false;
	struct bgp *bgp_evpn = NULL;
	json_object *json = NULL;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return CMD_WARNING;

	uj = use_json(argc, argv);
	if (uj)
		json = json_object_new_object();

	evpn_show_vrf_import_rts(vty, bgp_evpn, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

/*
 * Display EVPN import route-target hash table
 */
DEFUN(show_bgp_l2vpn_evpn_import_rt,
      show_bgp_l2vpn_evpn_import_rt_cmd,
      "show bgp l2vpn evpn import-rt [json]",
      SHOW_STR
      BGP_STR
      L2VPN_HELP_STR
      EVPN_HELP_STR
      "Show import route target\n"
      JSON_STR)
{
	struct bgp *bgp;
	bool uj = false;
	json_object *json = NULL;

	bgp = bgp_get_evpn();
	if (!bgp)
		return CMD_WARNING;

	uj = use_json(argc, argv);
	if (uj)
		json = json_object_new_object();

	evpn_show_l2vni_import_rts(vty, bgp, json);

	if (uj)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

DEFPY_HIDDEN(test_es_add,
      test_es_add_cmd,
      "[no$no] test es NAME$esi_str [state NAME$state_str]",
      NO_STR
      "Test\n"
      "Ethernet-segment\n"
      "Ethernet-Segment Identifier\n"
      "ES link state\n"
      "up|down\n"
)
{
	int ret = 0;
	esi_t esi;
	struct bgp *bgp;
	struct ipaddr vtep_ip = {};
	bool oper_up;

	bgp = bgp_get_evpn();
	if (!bgp) {
		vty_out(vty, "%% EVPN BGP instance not yet created\n");
		return CMD_WARNING;
	}

	if (!str_to_esi(esi_str, &esi)) {
		vty_out(vty, "%% Malformed ESI\n");
		return CMD_WARNING;
	}

	if (no) {
		ret = bgp_evpn_local_es_del(bgp, &esi);
		if (ret == -1) {
			vty_out(vty, "%% Failed to delete ES\n");
			return CMD_WARNING;
		}
	} else {
		if (state_str && !strcmp(state_str, "up"))
			oper_up = true;
		else
			oper_up = false;
		ipaddr_set_v4(&vtep_ip, bgp->router_id);

		ret = bgp_evpn_local_es_add(bgp, &esi, vtep_ip, oper_up,
					    EVPN_MH_DF_PREF_MIN, false);
		if (ret == -1) {
			vty_out(vty, "%% Failed to add ES\n");
			return CMD_WARNING;
		}
	}
	return CMD_SUCCESS;
}

DEFPY_HIDDEN(test_es_vni_add,
      test_es_vni_add_cmd,
      "[no$no] test es NAME$esi_str vni (1-16777215)$vni",
      NO_STR
      "Test\n"
      "Ethernet-segment\n"
      "Ethernet-Segment Identifier\n"
      "VNI\n"
      "1-16777215\n"
)
{
	int ret = 0;
	esi_t esi;
	struct bgp *bgp;

	bgp = bgp_get_evpn();
	if (!bgp) {
		vty_out(vty, "%% EVPN BGP instance not yet created\n");
		return CMD_WARNING;
	}

	if (!str_to_esi(esi_str, &esi)) {
		vty_out(vty, "%% Malformed ESI\n");
		return CMD_WARNING;
	}

	if (no) {
		ret = bgp_evpn_local_es_evi_del(bgp, &esi, vni);
		if (ret == -1) {
			vty_out(vty, "%% Failed to deref ES VNI\n");
			return CMD_WARNING;
		}
	} else {
		ret = bgp_evpn_local_es_evi_add(bgp, &esi, vni);
		if (ret == -1) {
			vty_out(vty, "%% Failed to ref ES VNI\n");
			return CMD_WARNING;
		}
	}
	return CMD_SUCCESS;
}

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_vni, show_bgp_evpn_vni_cmd,
	     "show bgp evpn vni [" CMD_VNI_RANGE "]", SHOW_STR BGP_STR EVPN_HELP_STR
	     "Show VNI\n"
	     "VNI number\n")

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_summary, show_bgp_evpn_summary_cmd,
	     "show bgp evpn summary [json]", SHOW_STR BGP_STR EVPN_HELP_STR
	     "Summary of BGP neighbor status\n" JSON_STR)

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_route, show_bgp_evpn_route_cmd,
	     "show bgp evpn route [detail] [type <macip|2|multicast|3>]",
	     SHOW_STR BGP_STR EVPN_HELP_STR
	     EVPN_RT_HELP_STR
	     "Display Detailed Information\n"
	     EVPN_TYPE_HELP_STR
	     EVPN_TYPE_2_HELP_STR
	     EVPN_TYPE_2_HELP_STR
	     EVPN_TYPE_3_HELP_STR
	     EVPN_TYPE_3_HELP_STR)

ALIAS_HIDDEN(
	show_bgp_l2vpn_evpn_route_rd, show_bgp_evpn_route_rd_cmd,
	"show bgp evpn route rd ASN:NN_OR_IP-ADDRESS:NN [type <macip|2|multicast|3>]",
	SHOW_STR BGP_STR EVPN_HELP_STR
	EVPN_RT_HELP_STR
	EVPN_RT_DIST_HELP_STR
	EVPN_ASN_IP_HELP_STR
	EVPN_TYPE_HELP_STR
	EVPN_TYPE_2_HELP_STR
	EVPN_TYPE_2_HELP_STR
	EVPN_TYPE_3_HELP_STR
	EVPN_TYPE_3_HELP_STR)

ALIAS_HIDDEN(
	show_bgp_l2vpn_evpn_route_rd_macip, show_bgp_evpn_route_rd_macip_cmd,
	"show bgp evpn route rd ASN:NN_OR_IP-ADDRESS:NN mac WORD [ip WORD]",
	SHOW_STR BGP_STR EVPN_HELP_STR
	EVPN_RT_HELP_STR
	EVPN_RT_DIST_HELP_STR
	EVPN_ASN_IP_HELP_STR
	"MAC\n"
	"MAC address (e.g., 00:e0:ec:20:12:62)\n"
	"IP\n"
	"IP address (IPv4 or IPv6)\n")

ALIAS_HIDDEN(
	show_bgp_l2vpn_evpn_route_rd_prefix, show_bgp_evpn_route_rd_prefix_cmd,
	"show bgp evpn route rd <ASN:NN_OR_IP-ADDRESS:NN$rd_str|all$rd_all> prefix "
	"<A.B.C.D/M|X:X::X:X/M>$prefix [json$uj]",
	SHOW_STR
	BGP_STR
	EVPN_HELP_STR
	"EVPN route information\n"
	"Route Distinguisher\n"
	"ASN:XX or A.B.C.D:XX\n"
	"All VPN Route Distinguishers\n"
	"Prefix\n"
	"IP prefix\n"
	"IPv6 prefix\n"
	JSON_STR)

ALIAS_HIDDEN(
	show_bgp_l2vpn_evpn_route_vni, show_bgp_evpn_route_vni_cmd,
	"show bgp evpn route vni " CMD_VNI_RANGE " [<type <macip|2|multicast|3> | vtep A.B.C.D>]",
	SHOW_STR BGP_STR EVPN_HELP_STR
	EVPN_RT_HELP_STR
	"VXLAN Network Identifier\n"
	"VNI number\n"
	EVPN_TYPE_HELP_STR
	EVPN_TYPE_2_HELP_STR
	EVPN_TYPE_2_HELP_STR
	EVPN_TYPE_3_HELP_STR
	EVPN_TYPE_3_HELP_STR
	"Remote VTEP\n"
	"Remote VTEP IP address\n")

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_route_vni_macip,
	     show_bgp_evpn_route_vni_macip_cmd,
	     "show bgp evpn route vni " CMD_VNI_RANGE " mac WORD [ip WORD]",
	     SHOW_STR BGP_STR EVPN_HELP_STR
	     EVPN_RT_HELP_STR
	     "VXLAN Network Identifier\n"
	     "VNI number\n"
	     "MAC\n"
	     "MAC address (e.g., 00:e0:ec:20:12:62)\n"
	     "IP\n"
	     "IP address (IPv4 or IPv6)\n")

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_route_vni_multicast,
	     show_bgp_evpn_route_vni_multicast_cmd,
	     "show bgp evpn route vni " CMD_VNI_RANGE " multicast A.B.C.D",
	     SHOW_STR BGP_STR EVPN_HELP_STR
	     EVPN_RT_HELP_STR
	     "VXLAN Network Identifier\n"
	     "VNI number\n"
	     EVPN_TYPE_3_HELP_STR
	     "Originating Router IP address\n")

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_route_vni_all, show_bgp_evpn_route_vni_all_cmd,
	     "show bgp evpn route vni all [detail] [vtep A.B.C.D]",
	     SHOW_STR BGP_STR EVPN_HELP_STR
	     EVPN_RT_HELP_STR
	     "VXLAN Network Identifier\n"
	     "All VNIs\n"
	     "Print Detailed Output\n"
	     "Remote VTEP\n"
	     "Remote VTEP IP address\n")

ALIAS_HIDDEN(show_bgp_l2vpn_evpn_import_rt, show_bgp_evpn_import_rt_cmd,
	     "show bgp evpn import-rt",
	     SHOW_STR BGP_STR EVPN_HELP_STR "Show import route target\n")

DEFPY(bgp_evpn_flood_control_vni,
      bgp_evpn_flood_control_vni_cmd,
      "[no$no] flooding <disable$disable|head-end-replication$her>",
      NO_STR
      "Specify handling for BUM packets\n"
      "Do not flood any BUM packets\n"
      "Flood BUM packets using head-end replication\n")
{
	struct bgpevpn *evpn = NULL;
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	enum vxlan_flood_control flood_ctrl = VXLAN_FLOOD_INHERIT_GLOBAL;

	if (vty->node == BGP_EVPN_VNI_NODE)
		evpn = VTY_GET_CONTEXT_SUB(bgpevpn);

	if (!bgp)
		return CMD_WARNING;

	if (!evpn)
		return CMD_WARNING;

	if (no) {
		flood_ctrl = VXLAN_FLOOD_INHERIT_GLOBAL;
	} else {
		if (disable)
			flood_ctrl = VXLAN_FLOOD_DISABLED;
		else if (her)
			flood_ctrl = VXLAN_FLOOD_HEAD_END_REPL;
	}

	if (evpn->vxlan_flood_ctrl == flood_ctrl)
		return CMD_SUCCESS;

	evpn->vxlan_flood_ctrl = flood_ctrl;
	bgp_evpn_flood_control_change(bgp);

	return CMD_SUCCESS;
}

DEFUN_NOSH (bgp_evpn_vni,
            bgp_evpn_vni_cmd,
            "vni " CMD_VNI_RANGE,
            "VXLAN Network Identifier\n"
            "VNI number\n")
{
	vni_t vni;
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgpevpn *vpn;

	if (!bgp)
		return CMD_WARNING;

	vni = strtoul(argv[1]->arg, NULL, 10);

	/* Create VNI, or mark as configured. */
	vpn = evpn_create_update_vni(bgp, vni);
	if (!vpn) {
		vty_out(vty, "%% Failed to create VNI \n");
		return CMD_WARNING;
	}

	VTY_PUSH_CONTEXT_SUB(BGP_EVPN_VNI_NODE, vpn);
	return CMD_SUCCESS;
}

DEFUN (no_bgp_evpn_vni,
       no_bgp_evpn_vni_cmd,
       "no vni " CMD_VNI_RANGE,
       NO_STR
       "VXLAN Network Identifier\n"
       "VNI number\n")
{
	vni_t vni;
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgpevpn *vpn;

	if (!bgp)
		return CMD_WARNING;

	vni = strtoul(argv[2]->arg, NULL, 10);

	/* Check if we should disallow. */
	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (!vpn) {
		vty_out(vty, "%% Specified VNI does not exist\n");
		return CMD_WARNING;
	}
	if (!is_vni_configured(vpn)) {
		vty_out(vty, "%% Specified VNI is not configured\n");
		return CMD_WARNING;
	}

	evpn_delete_vni(bgp, vpn);
	return CMD_SUCCESS;
}

DEFUN_YANG_NOSH (exit_vni,
            exit_vni_cmd,
            "exit-vni",
            "Exit from VNI mode\n")
{
	if (vty->node == BGP_EVPN_VNI_NODE)
		vty->node = BGP_EVPN_NODE;
	return CMD_SUCCESS;
}

DEFPY_NOSH (exit_evi,
            exit_evi_cmd,
            "exit-evi",
            "Exit from EVI mode (SRv6 L2 EVPN)\n")
{
	if (vty->node == BGP_EVPN_VNI_NODE)
		vty->node = BGP_EVPN_NODE;
	return CMD_SUCCESS;
}

/*
 * SRv6 L2 EVPN: 'evi' is an alias of 'vni' for SRv6 EVPN instances, where the
 * EVI identifier shares the VNI value space (the EVI is announced to BGP via
 * ZEBRA_VNI_ADD).  It enters the same BGP_EVPN_VNI_NODE so rd/route-target/etc.
 * are configured identically.
 */
DEFPY_NOSH (bgp_evpn_evi,
            bgp_evpn_evi_cmd,
	    "evi "CMD_VNI_RANGE"$vni",
            "EVPN Virtual Instance (SRv6 L2 EVPN; alias of vni)\n"
            "EVI / VNI number\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgpevpn *vpn;

	if (!bgp)
		return CMD_WARNING;

	vpn = evpn_create_update_vni(bgp, vni);
	if (!vpn) {
		vty_out(vty, "%% Failed to create EVI\n");
		return CMD_WARNING;
	}

	/* Mark as configured via 'evi' so it persists/displays as EVI. */
	SET_FLAG(vpn->flags, VNI_FLAG_EVI);

	VTY_PUSH_CONTEXT_SUB(BGP_EVPN_VNI_NODE, vpn);
	return CMD_SUCCESS;
}

DEFPY (no_bgp_evpn_evi,
       no_bgp_evpn_evi_cmd,
       "no evi "CMD_VNI_RANGE"$vni",
       NO_STR
       "EVPN Virtual Instance (SRv6 L2 EVPN; alias of vni)\n"
       "EVI / VNI number\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgpevpn *vpn;

	if (!bgp)
		return CMD_WARNING;

	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (!vpn) {
		vty_out(vty, "%% Specified EVI does not exist\n");
		return CMD_WARNING;
	}
	if (!is_vni_configured(vpn)) {
		vty_out(vty, "%% Specified EVI is not configured\n");
		return CMD_WARNING;
	}

	evpn_delete_vni(bgp, vpn);
	return CMD_SUCCESS;
}

DEFUN (bgp_evpn_vrf_rd,
       bgp_evpn_vrf_rd_cmd,
       "rd ASN:NN_OR_IP-ADDRESS:NN",
       EVPN_RT_DIST_HELP_STR
       EVPN_ASN_IP_HELP_STR)
{
	int ret;
	struct prefix_rd prd;
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp);

	if (!bgp_vrf)
		return CMD_WARNING;

	ret = str2prefix_rd(argv[1]->arg, &prd);
	if (!ret) {
		vty_out(vty, "%% Malformed Route Distinguisher\n");
		return CMD_WARNING;
	}

	/* If same as existing value, there is nothing more to do. */
	if (bgp_evpn_vrf_rd_matches_existing(bgp_vrf, &prd))
		return CMD_SUCCESS;

	/* Configure or update the RD. */
	evpn_configure_vrf_rd(bgp_vrf, &prd, argv[1]->arg);
	return CMD_SUCCESS;
}

DEFUN (no_bgp_evpn_vrf_rd,
       no_bgp_evpn_vrf_rd_cmd,
       "no rd ASN:NN_OR_IP-ADDRESS:NN",
       NO_STR
       EVPN_RT_DIST_HELP_STR
       EVPN_ASN_IP_HELP_STR)
{
	int ret;
	struct prefix_rd prd;
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp);

	if (!bgp_vrf)
		return CMD_WARNING;

	ret = str2prefix_rd(argv[2]->arg, &prd);
	if (!ret) {
		vty_out(vty, "%% Malformed Route Distinguisher\n");
		return CMD_WARNING;
	}

	/* Check if we should disallow. */
	if (!is_vrf_rd_configured(bgp_vrf)) {
		vty_out(vty, "%% RD is not configured for this VRF\n");
		return CMD_WARNING;
	}

	if (!bgp_evpn_vrf_rd_matches_existing(bgp_vrf, &prd)) {
		vty_out(vty,
			"%% RD specified does not match configuration for this VRF\n");
		return CMD_WARNING;
	}

	evpn_unconfigure_vrf_rd(bgp_vrf);
	return CMD_SUCCESS;
}

DEFUN (no_bgp_evpn_vrf_rd_without_val,
       no_bgp_evpn_vrf_rd_without_val_cmd,
       "no rd",
       NO_STR
       EVPN_RT_DIST_HELP_STR)
{
	struct bgp *bgp_vrf = VTY_GET_CONTEXT(bgp);

	if (!bgp_vrf)
		return CMD_WARNING;

	/* Check if we should disallow. */
	if (!is_vrf_rd_configured(bgp_vrf)) {
		vty_out(vty, "%% RD is not configured for this VRF\n");
		return CMD_WARNING;
	}

	evpn_unconfigure_vrf_rd(bgp_vrf);
	return CMD_SUCCESS;
}

DEFUN (bgp_evpn_vni_rd,
       bgp_evpn_vni_rd_cmd,
       "rd ASN:NN_OR_IP-ADDRESS:NN",
       EVPN_RT_DIST_HELP_STR
       EVPN_ASN_IP_HELP_STR)
{
	struct prefix_rd prd;
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);
	int ret;

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty,
			"This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	ret = str2prefix_rd(argv[1]->arg, &prd);
	if (!ret) {
		vty_out(vty, "%% Malformed Route Distinguisher\n");
		return CMD_WARNING;
	}

	/* If same as existing value, there is nothing more to do. */
	if (bgp_evpn_rd_matches_existing(vpn, &prd))
		return CMD_SUCCESS;

	/* Configure or update the RD. */
	evpn_configure_rd(bgp, vpn, &prd, argv[1]->arg);
	return CMD_SUCCESS;
}

DEFUN (no_bgp_evpn_vni_rd,
       no_bgp_evpn_vni_rd_cmd,
       "no rd ASN:NN_OR_IP-ADDRESS:NN",
       NO_STR
       EVPN_RT_DIST_HELP_STR
       EVPN_ASN_IP_HELP_STR)
{
	struct prefix_rd prd;
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);
	int ret;

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty,
			"This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	ret = str2prefix_rd(argv[2]->arg, &prd);
	if (!ret) {
		vty_out(vty, "%% Malformed Route Distinguisher\n");
		return CMD_WARNING;
	}

	/* Check if we should disallow. */
	if (!is_rd_configured(vpn)) {
		vty_out(vty, "%% RD is not configured for this VNI\n");
		return CMD_WARNING;
	}

	if (!bgp_evpn_rd_matches_existing(vpn, &prd)) {
		vty_out(vty,
			"%% RD specified does not match configuration for this VNI\n");
		return CMD_WARNING;
	}

	evpn_unconfigure_rd(bgp, vpn);
	return CMD_SUCCESS;
}

DEFUN (no_bgp_evpn_vni_rd_without_val,
       no_bgp_evpn_vni_rd_without_val_cmd,
       "no rd",
       NO_STR
       EVPN_RT_DIST_HELP_STR)
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty,
			"This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	/* Check if we should disallow. */
	if (!is_rd_configured(vpn)) {
		vty_out(vty, "%% RD is not configured for this VNI\n");
		return CMD_WARNING;
	}

	evpn_unconfigure_rd(bgp, vpn);
	return CMD_SUCCESS;
}

/*
 * Loop over all extended-communities in the route-target list rtl and
 * return 1 if we find ecomtarget
 */
static bool bgp_evpn_rt_matches_existing(struct list *rtl, struct ecommunity *ecomtarget)
{
	struct listnode *node;
	struct ecommunity *ecom;

	for (ALL_LIST_ELEMENTS_RO(rtl, node, ecom)) {
		if (ecommunity_match(ecom, ecomtarget))
			return true;
	}

	return false;
}

/* display L3VNI related info for a VRF instance */
DEFUN (show_bgp_vrf_l3vni_info,
       show_bgp_vrf_l3vni_info_cmd,
       "show bgp vrf VRFNAME vni [json]",
       SHOW_STR
       BGP_STR
       "show bgp vrf\n"
       "VRF Name\n"
       "L3-VNI\n"
       JSON_STR)
{
	char buf[ETHER_ADDR_STRLEN];
	char rt_buf[RT_ADDRSTRLEN];
	int idx_vrf = 3;
	const char *name = NULL;
	struct bgp *bgp = NULL;
	struct listnode *node = NULL;
	struct bgpevpn *vpn = NULL;
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	json_object *json = NULL;
	bool uj = use_json(argc, argv);

	if (uj)
		json = json_object_new_object();

	name = argv[idx_vrf]->arg;
	bgp = bgp_lookup_by_name_filter(name, false);
	if (strmatch(name, VRF_DEFAULT_NAME))
		bgp = bgp_get_default();

	if (!bgp) {
		if (!uj)
			vty_out(vty, "BGP instance for VRF %s not found\n", name);
		else {
			json_object_string_add(json, "warning", "BGP instance not found");
			vty_out(vty, "%s\n", json_object_to_json_string(json));
			json_object_free(json);
		}
		return CMD_WARNING;
	}

	if (!json) {
		vty_out(vty, "BGP VRF: %s\n", name);
		vty_out(vty, "  Local-Ip: %pIA\n", &bgp->originator_ip);
		vty_out(vty, "  L3-VNI: %u\n", bgp->l3vni);
		vty_out(vty, "  Rmac: %s\n", prefix_mac2str(&bgp->rmac, buf, sizeof(buf)));
		vty_out(vty, "  VNI Filter: %s\n",
			CHECK_FLAG(bgp->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY)
				? "prefix-routes-only"
				: "none");
		vty_out(vty, "  L2-VNI List:\n");
		vty_out(vty, "    ");
		for (ALL_LIST_ELEMENTS_RO(bgp->l2vnis, node, vpn))
			vty_out(vty, "%u  ", vpn->vni);
		vty_out(vty, "\n");
		vty_out(vty, "  Export-RTs:\n");
		vty_out(vty, "    ");
		frr_each (bgp_evpn_effective_fq_rt_slu, &bgp->effective_fq_export_rts, fq_rt) {
			bgp_evpn_format_fq_rt_ecom_val(rt_buf, sizeof(rt_buf), &fq_rt->ecom_val);
			vty_out(vty, "RT:%s  ", rt_buf);
		}
		vty_out(vty, "\n");
		vty_out(vty, "  Import-RTs:\n");
		vty_out(vty, "    ");
		frr_each (bgp_evpn_effective_wildcard_rt_slu, &bgp->effective_wildcard_import_rts,
			  wildcard_rt) {
			bgp_evpn_format_wildcard_rt_local_admin(rt_buf, sizeof(rt_buf),
								wildcard_rt->local_admin_nbo);
			vty_out(vty, "RT:%s  ", rt_buf);
		}
		frr_each (bgp_evpn_effective_fq_rt_slu, &bgp->effective_fq_import_rts, fq_rt) {
			bgp_evpn_format_fq_rt_ecom_val(rt_buf, sizeof(rt_buf), &fq_rt->ecom_val);
			vty_out(vty, "RT:%s  ", rt_buf);
		}
		vty_out(vty, "\n");
		vty_out(vty, "  RD: ");
		vty_out(vty, BGP_RD_AS_FORMAT(bgp->asnotation), &bgp->vrf_prd);
		vty_out(vty, "\n");
	} else {
		/* Emit the common L3VNI schema */
		display_l3vni(vty, bgp, json);
	}

	if (uj)
		vty_json(vty, json);
	return CMD_SUCCESS;
}

/* Queue a manual route target for addition to the VRF (L3VNI)
 * configuration. Takes ownership of cfgd_rt on success. "both" is an
 * alias for import plus export. An RT queued by an earlier entry of the
 * same list counts as configured.
 */
static int vrf_rt_add(struct bgp *bgp, struct bgp_evpn_cfgd_rt *cfgd_rt,
		      enum bgp_evpn_rt_direction rt_direction,
		      struct bgp_evpn_cfgd_rt_slu_head *import_rts,
		      struct bgp_evpn_cfgd_rt_slu_head *export_rts)
{
	struct bgp_evpn_rt_config *rt_config = bgp->vrf_route_target_config;
	bool have_import, have_export;

	have_import = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt) ||
		      bgp_evpn_cfgd_rt_slu_find(import_rts, cfgd_rt);
	have_export = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt) ||
		      bgp_evpn_cfgd_rt_slu_find(export_rts, cfgd_rt);

	/* Do nothing if we already have this route-target */
	switch (rt_direction) {
	case RT_TYPE_IMPORT:
		if (have_import)
			return -1;

		bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
		break;
	case RT_TYPE_EXPORT:
		if (have_export)
			return -1;

		bgp_evpn_cfgd_rt_slu_add(export_rts, cfgd_rt);
		break;
	case RT_TYPE_BOTH:
		if (have_import && have_export)
			return -1;

		if (!have_import && !have_export) {
			bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
			bgp_evpn_cfgd_rt_slu_add(export_rts, bgp_evpn_cfgd_rt_dup(cfgd_rt));
		} else if (!have_import) {
			bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
		} else {
			bgp_evpn_cfgd_rt_slu_add(export_rts, cfgd_rt);
		}
		break;
	default:
		return -1;
	}

	return 0;
}

/* Queue a manual route target for removal from the VRF (L3VNI)
 * configuration. Takes ownership of cfgd_rt on success. "both" removes
 * whichever of the two directions is configured. An RT queued by an
 * earlier entry of the same list counts as no longer configured.
 */
static int vrf_rt_del(struct bgp *bgp, struct bgp_evpn_cfgd_rt *cfgd_rt,
		      enum bgp_evpn_rt_direction rt_direction,
		      struct bgp_evpn_cfgd_rt_slu_head *import_rts,
		      struct bgp_evpn_cfgd_rt_slu_head *export_rts)
{
	struct bgp_evpn_rt_config *rt_config = bgp->vrf_route_target_config;
	bool have_import, have_export;

	have_import = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt) &&
		      !bgp_evpn_cfgd_rt_slu_find(import_rts, cfgd_rt);
	have_export = bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt) &&
		      !bgp_evpn_cfgd_rt_slu_find(export_rts, cfgd_rt);

	/* Verify we already have this route-target */
	switch (rt_direction) {
	case RT_TYPE_IMPORT:
		if (!have_import)
			return -1;

		bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
		break;
	case RT_TYPE_EXPORT:
		if (!have_export)
			return -1;

		bgp_evpn_cfgd_rt_slu_add(export_rts, cfgd_rt);
		break;
	case RT_TYPE_BOTH:
		if (!have_import && !have_export)
			return -1;

		if (have_import && have_export) {
			bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
			bgp_evpn_cfgd_rt_slu_add(export_rts, bgp_evpn_cfgd_rt_dup(cfgd_rt));
		} else if (have_import) {
			bgp_evpn_cfgd_rt_slu_add(import_rts, cfgd_rt);
		} else {
			bgp_evpn_cfgd_rt_slu_add(export_rts, cfgd_rt);
		}
		break;
	default:
		return -1;
	}

	return 0;
}

/* Add a manual route target to an L2VNI (an EVI, strictly speaking;
 * FRR uses the terms interchangeably). Takes ownership of cfgd_rt on
 * success. "both" is an alias for import plus export.
 */
static int l2vni_rt_add(struct bgp *bgp, struct bgpevpn *vpn, struct bgp_evpn_cfgd_rt *cfgd_rt,
			enum bgp_evpn_rt_direction rt_direction)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	bool have_import, have_export;

	/* Do nothing if we already have this route-target */
	switch (rt_direction) {
	case RT_TYPE_IMPORT:
		if (bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt))
			return -1;

		evpn_configure_import_rt_for_l2vni(bgp, vpn, cfgd_rt);
		break;
	case RT_TYPE_EXPORT:
		if (bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt))
			return -1;

		evpn_configure_export_rt_for_l2vni(bgp, vpn, cfgd_rt);
		break;
	case RT_TYPE_BOTH:
		have_import = !!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt);
		have_export = !!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt);

		if (have_import && have_export)
			return -1;

		if (!have_import && !have_export) {
			evpn_configure_import_rt_for_l2vni(bgp, vpn, cfgd_rt);
			evpn_configure_export_rt_for_l2vni(bgp, vpn, bgp_evpn_cfgd_rt_dup(cfgd_rt));
		} else if (!have_import) {
			evpn_configure_import_rt_for_l2vni(bgp, vpn, cfgd_rt);
		} else {
			evpn_configure_export_rt_for_l2vni(bgp, vpn, cfgd_rt);
		}
		break;
	default:
		return -1;
	}

	return 0;
}

/* Remove a manual route target from an L2VNI. The caller keeps
 * ownership of cfgd_rt. "both" removes whichever of the two directions
 * is configured.
 */
static int l2vni_rt_del(struct bgp *bgp, struct bgpevpn *vpn,
			const struct bgp_evpn_cfgd_rt *cfgd_rt,
			enum bgp_evpn_rt_direction rt_direction)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	bool have_import, have_export;

	/* Verify we already have this route-target */
	switch (rt_direction) {
	case RT_TYPE_IMPORT:
		if (!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt))
			return -1;

		evpn_unconfigure_import_rt_for_l2vni(bgp, vpn, cfgd_rt);
		break;
	case RT_TYPE_EXPORT:
		if (!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt))
			return -1;

		evpn_unconfigure_export_rt_for_l2vni(bgp, vpn, cfgd_rt);
		break;
	case RT_TYPE_BOTH:
		have_import = !!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_import, cfgd_rt);
		have_export = !!bgp_evpn_cfgd_rt_slu_find(&rt_config->cfgd_export, cfgd_rt);

		if (!have_import && !have_export)
			return -1;

		if (have_import)
			evpn_unconfigure_import_rt_for_l2vni(bgp, vpn, cfgd_rt);
		if (have_export)
			evpn_unconfigure_export_rt_for_l2vni(bgp, vpn, cfgd_rt);
		break;
	default:
		return -1;
	}

	return 0;
}

/* Free and clear a partially or fully parsed route-target list of n_rts
 * entries; used to undo a parse that failed partway through.
 */
static void evpn_cfgd_rtlist_free(struct bgp_evpn_cfgd_rt **cfgd_rts, int n_rts)
{
	for (int i = 0; i < n_rts; i++) {
		if (cfgd_rts[i] == NULL)
			continue;

		bgp_evpn_cfgd_rt_free(cfgd_rts[i]);
		cfgd_rts[i] = NULL;
	}
}

/* Parse a route-target list from the n_rts command tokens rt_argv[0 .. n_rts-1]
 * into cfgd_rts[0 .. n_rts-1].
 *
 *   vty         - for error output.
 *   rt_argv     - the route-target command tokens (an argv sub-slice).
 *   n_rts       - number of route-target tokens.
 *   wildcard_ok - whether a wildcard '*' route-target is allowed (import only).
 *   cfgd_rts    - output array. Must be pre-allocated by the caller with room
 *                 for n_rts entries; the caller owns the array and, on success,
 *                 the parsed entries.
 *
 * Returns 0 on success. On any parse error nothing is left allocated: every
 * cfgd_rts[0 .. n_rts-1] is freed and set to NULL, and -1 is returned.
 */
static int evpn_parse_rtlist(struct vty *vty, struct cmd_token **rt_argv, int n_rts,
			     bool wildcard_ok, struct bgp_evpn_cfgd_rt **cfgd_rts)
{
	struct ecommunity *ecom;
	bool is_wildcard;
	int i;

	for (i = 0; i < n_rts; i++) {
		is_wildcard = false;

		/* The wildcard '*' is converted to 0 so the ecommunity
		 * parser does not need to know about it.
		 */
		if ((rt_argv[i]->arg)[0] == '*') {
			if (!wildcard_ok) {
				vty_out(vty, "%% Wildcard '*' only applicable for import: %s\n",
					rt_argv[i]->arg);
				evpn_cfgd_rtlist_free(cfgd_rts, n_rts);
				return -1;
			}

			(rt_argv[i]->arg)[0] = '0';
			is_wildcard = true;
		}

		/* Parse the RT string into a temporary extended community. */
		ecom = ecommunity_str2com(rt_argv[i]->arg, ECOMMUNITY_ROUTE_TARGET, 0);

		/* Put it back as was */
		if (is_wildcard)
			(rt_argv[i]->arg)[0] = '*';

		if (!ecom) {
			vty_out(vty, "%% Malformed Route Target: %s\n", rt_argv[i]->arg);
			evpn_cfgd_rtlist_free(cfgd_rts, n_rts);
			return -1;
		}

		/* Convert the extended community into a typed configured RT. */
		cfgd_rts[i] = bgp_evpn_cfgd_rt_from_ecom(ecom, is_wildcard);
		ecommunity_free(&ecom);

		if (!cfgd_rts[i]) {
			vty_out(vty, "%% Malformed Route Target: %s\n", rt_argv[i]->arg);
			evpn_cfgd_rtlist_free(cfgd_rts, n_rts);
			return -1;
		}
	}

	return 0;
}

/* Apply a parsed route target list to the VRF (L3VNI) configuration, adding
 * (is_add) or removing each entry. Consumes the cfgd_rts entries. Reach it
 * through the vrf_process_rtlist_add()/vrf_process_rtlist_del() wrappers.
 */
static int vrf_process_rtlist_internal(struct bgp *bgp, struct vty *vty, struct cmd_token **rt_argv,
				       int n_rts, struct bgp_evpn_cfgd_rt **cfgd_rts, bool is_add,
				       enum bgp_evpn_rt_direction rt_direction)
{
	struct bgp_evpn_cfgd_rt_slu_head import_rts, export_rts;
	int ret = CMD_SUCCESS;

	bgp_evpn_cfgd_rt_slu_init(&import_rts);
	bgp_evpn_cfgd_rt_slu_init(&export_rts);

	for (int i = 0; i < n_rts; i++) {
		struct bgp_evpn_cfgd_rt *cfgd_rt = cfgd_rts[i];

		cfgd_rts[i] = NULL;

		if (is_add) {
			if (vrf_rt_add(bgp, cfgd_rt, rt_direction, &import_rts, &export_rts) != 0) {
				vty_out(vty,
					"%% RT specified already configured for this VRF: %s\n",
					rt_argv[i]->arg);
				bgp_evpn_cfgd_rt_free(cfgd_rt);
				ret = CMD_WARNING;
			}

		} else {
			if (vrf_rt_del(bgp, cfgd_rt, rt_direction, &import_rts, &export_rts) != 0) {
				vty_out(vty,
					"%% RT specified does not match configuration for this VRF: %s\n",
					rt_argv[i]->arg);
				bgp_evpn_cfgd_rt_free(cfgd_rt);
				ret = CMD_WARNING;
			}
		}
	}

	/* Hand each direction's RTs to EVPN as one set, so the VRF's routes
	 * are rebuilt once per direction instead of once per RT.
	 */
	if (is_add) {
		bgp_evpn_configure_import_rts_for_vrf_batch(bgp, &import_rts);
		bgp_evpn_configure_export_rts_for_vrf_batch(bgp, &export_rts);
	} else {
		bgp_evpn_unconfigure_import_rts_for_vrf_batch(bgp, &import_rts);
		bgp_evpn_unconfigure_export_rts_for_vrf_batch(bgp, &export_rts);
	}

	bgp_evpn_cfgd_rt_slu_fini(&import_rts);
	bgp_evpn_cfgd_rt_slu_fini(&export_rts);

	return ret;
}

/* Add each parsed route target in cfgd_rts to the VRF (L3VNI) configuration. */
static int vrf_process_rtlist_add(struct bgp *bgp, struct vty *vty, struct cmd_token **rt_argv,
				  int n_rts, struct bgp_evpn_cfgd_rt **cfgd_rts,
				  enum bgp_evpn_rt_direction rt_direction)
{
	return vrf_process_rtlist_internal(bgp, vty, rt_argv, n_rts, cfgd_rts, true, rt_direction);
}

/* Remove each parsed route target in cfgd_rts from the VRF (L3VNI) configuration. */
static int vrf_process_rtlist_del(struct bgp *bgp, struct vty *vty, struct cmd_token **rt_argv,
				  int n_rts, struct bgp_evpn_cfgd_rt **cfgd_rts,
				  enum bgp_evpn_rt_direction rt_direction)
{
	return vrf_process_rtlist_internal(bgp, vty, rt_argv, n_rts, cfgd_rts, false, rt_direction);
}

/* Apply a parsed route target list to an L2VNI configuration, adding (is_add)
 * or removing each entry. Consumes the cfgd_rts entries. Reach it through the
 * l2vni_process_rtlist_add()/l2vni_process_rtlist_del() wrappers.
 */
static int l2vni_process_rtlist_internal(struct bgp *bgp, struct bgpevpn *vpn, struct vty *vty,
					 struct cmd_token **rt_argv, int n_rts,
					 struct bgp_evpn_cfgd_rt **cfgd_rts, bool is_add,
					 enum bgp_evpn_rt_direction rt_direction)
{
	int ret = CMD_SUCCESS;

	for (int i = 0; i < n_rts; i++) {
		struct bgp_evpn_cfgd_rt *cfgd_rt = cfgd_rts[i];

		cfgd_rts[i] = NULL;

		if (is_add) {
			if (l2vni_rt_add(bgp, vpn, cfgd_rt, rt_direction) != 0) {
				vty_out(vty,
					"%% RT specified already configured for this VNI: %s\n",
					rt_argv[i]->arg);
				bgp_evpn_cfgd_rt_free(cfgd_rt);
				ret = CMD_WARNING;
			}

		} else {
			if (l2vni_rt_del(bgp, vpn, cfgd_rt, rt_direction) != 0) {
				vty_out(vty,
					"%% RT specified does not match configuration for this VNI: %s\n",
					rt_argv[i]->arg);
				ret = CMD_WARNING;
			}

			bgp_evpn_cfgd_rt_free(cfgd_rt);
		}
	}

	return ret;
}

/* Add each parsed route target in cfgd_rts to the L2VNI configuration. */
static int l2vni_process_rtlist_add(struct bgp *bgp, struct bgpevpn *vpn, struct vty *vty,
				    struct cmd_token **rt_argv, int n_rts,
				    struct bgp_evpn_cfgd_rt **cfgd_rts,
				    enum bgp_evpn_rt_direction rt_direction)
{
	return l2vni_process_rtlist_internal(bgp, vpn, vty, rt_argv, n_rts, cfgd_rts, true,
					     rt_direction);
}

/* Remove each parsed route target in cfgd_rts from the L2VNI configuration. */
static int l2vni_process_rtlist_del(struct bgp *bgp, struct bgpevpn *vpn, struct vty *vty,
				    struct cmd_token **rt_argv, int n_rts,
				    struct bgp_evpn_cfgd_rt **cfgd_rts,
				    enum bgp_evpn_rt_direction rt_direction)
{
	return l2vni_process_rtlist_internal(bgp, vpn, vty, rt_argv, n_rts, cfgd_rts, false,
					     rt_direction);
}

/* import/export rt for l3vni-vrf */
DEFPY (bgp_evpn_vrf_rt,
       bgp_evpn_vrf_rt_cmd,
       "route-target <both$both|import$import|export$export> RTLIST...",
       "Route Target\n"
       "import and export\n"
       "import\n"
       "export\n"
       "Space separated route target list (A.B.C.D:MN|EF:OPQR|GHJK:MN|*:OPQR|*:MN)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgp_evpn_cfgd_rt **cfgd_rts;
	enum bgp_evpn_rt_direction rt_direction;
	int ret;

	if (!bgp)
		return CMD_WARNING_CONFIG_FAILED;

	if (import)
		rt_direction = RT_TYPE_IMPORT;
	else if (export)
		rt_direction = RT_TYPE_EXPORT;
	else if (both)
		rt_direction = RT_TYPE_BOTH;
	else {
		/* Should not happen: the grammar only offers these three. */
		vty_out(vty, "%% Invalid Route Target type\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	/* The route-target list follows "route-target <type>" (argv[0..1]); the
	 * RTLIST... grammar guarantees at least one, but re-check before indexing.
	 */
	if (argc <= 2) {
		vty_out(vty, "%% No route-target specified\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (strmatch(argv[2]->arg, "auto")) {
		vty_out(vty,
			"%% Use \"auto-route-target\" to configure the automatic route-target\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	int n_rts = argc - 2;
	struct cmd_token **rt_argv = argv + 2;

	cfgd_rts = XCALLOC(MTYPE_TMP, n_rts * sizeof(*cfgd_rts));

	/* Wildcard '*' route-targets are only valid for import. */
	bool wildcard_ok = (rt_direction == RT_TYPE_IMPORT);
	int parse_ret = evpn_parse_rtlist(vty, rt_argv, n_rts, wildcard_ok, cfgd_rts);

	if (parse_ret != 0) {
		XFREE(MTYPE_TMP, cfgd_rts);
		return CMD_WARNING_CONFIG_FAILED;
	}

	ret = vrf_process_rtlist_add(bgp, vty, rt_argv, n_rts, cfgd_rts, rt_direction);
	XFREE(MTYPE_TMP, cfgd_rts);

	return ret;
}

/* Map an "auto-route-target" add-mode keyword to its enum. */
static enum bgp_evpn_autort_cfgd bgp_evpn_autort_mode_from_str(const char *mode)
{
	if (strmatch(mode, "add-always"))
		return BGP_EVPN_AUTORT_ADD_ALWAYS;
	if (strmatch(mode, "add-never"))
		return BGP_EVPN_AUTORT_ADD_NEVER;

	/* add-if-no-manual */
	return BGP_EVPN_AUTORT_ADD_IF_NO_MANUAL;
}

DEFPY (bgp_evpn_vrf_auto_rt,
       bgp_evpn_vrf_auto_rt_cmd,
       "auto-route-target <both|import|export>$type <add-always|add-never|add-if-no-manual|rfc8365-compatible>$mode",
       "Automatic route-target configuration\n"
       "Import and export\n"
       "Import\n"
       "Export\n"
       "Always add the automatic route-target, even when manual route-targets are configured\n"
       "Never add the automatic route-target\n"
       "Add the automatic route-target only when no manual route-target is configured (default)\n"
       "Encode the automatic route-target as RFC 8365 compatible (set the VXLAN encapsulation bits in the local admin field)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	bool do_import, do_export;

	if (!bgp)
		return CMD_WARNING_CONFIG_FAILED;

	/* "both" is an alias for import plus export */
	do_import = strmatch(type, "import") || strmatch(type, "both");
	do_export = strmatch(type, "export") || strmatch(type, "both");

	/* rfc8365-compatible is orthogonal to the add-mode: it only affects
	 * how the automatic route-target is encoded.
	 */
	if (strmatch(mode, "rfc8365-compatible")) {
		evpn_set_autort_rfc8365(bgp, do_import, do_export);
	} else {
		enum bgp_evpn_autort_cfgd autort = bgp_evpn_autort_mode_from_str(mode);

		if (do_import)
			bgp_evpn_configure_import_auto_rt_for_vrf(bgp, autort);
		if (do_export)
			bgp_evpn_configure_export_auto_rt_for_vrf(bgp, autort);
	}

	return CMD_SUCCESS;
}

#if CONFDATE > 20290206
CPP_NOTICE("Remove `route-target <both|import|export> auto` command")
#endif
/* Deprecated on 2026-07-14 */
DEFPY_ATTR(bgp_evpn_vrf_rt_auto,
	   bgp_evpn_vrf_rt_auto_cmd,
	   "route-target <both|import|export>$type auto",
	   "Route Target\n"
	   "import and export\n"
	   "import\n"
	   "export\n"
	   "Automatically derive route target\n",
	   CMD_ATTR_DEPRECATED | CMD_ATTR_HIDDEN)
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);

	if (!bgp)
		return CMD_WARNING_CONFIG_FAILED;

	vty_out(vty,
		"%% \"route-target %s auto\" is deprecated, use \"auto-route-target %s add-always\"\n",
		type, type);

	/* "both" is an alias for import plus export */
	if (strmatch(type, "import") || strmatch(type, "both"))
		bgp_evpn_configure_import_auto_rt_for_vrf(bgp, BGP_EVPN_AUTORT_ADD_ALWAYS);
	if (strmatch(type, "export") || strmatch(type, "both"))
		bgp_evpn_configure_export_auto_rt_for_vrf(bgp, BGP_EVPN_AUTORT_ADD_ALWAYS);

	return CMD_SUCCESS;
}

DEFPY (no_bgp_evpn_vrf_rt,
       no_bgp_evpn_vrf_rt_cmd,
       "no route-target <both$both|import$import|export$export> RTLIST...",
       NO_STR
       "Route Target\n"
       "import and export\n"
       "import\n"
       "export\n"
       "Space separated route target list (A.B.C.D:MN|EF:OPQR|GHJK:MN|*:OPQR|*:MN)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgp_evpn_cfgd_rt **cfgd_rts;
	enum bgp_evpn_rt_direction rt_direction;
	int ret;

	if (!bgp)
		return CMD_WARNING_CONFIG_FAILED;

	if (import)
		rt_direction = RT_TYPE_IMPORT;
	else if (export)
		rt_direction = RT_TYPE_EXPORT;
	else if (both)
		rt_direction = RT_TYPE_BOTH;
	else {
		/* Should not happen: the grammar only offers these three. */
		vty_out(vty, "%% Invalid Route Target type\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	/* The route-target list follows "no route-target <type>" (argv[0..2]); the
	 * RTLIST... grammar guarantees at least one, but re-check before indexing.
	 */
	if (argc <= 3) {
		vty_out(vty, "%% No route-target specified\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (strmatch(argv[3]->arg, "auto")) {
		vty_out(vty,
			"%% Use \"no auto-route-target\" to unconfigure the automatic route-target\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	int n_rts = argc - 3;
	struct cmd_token **rt_argv = argv + 3;

	cfgd_rts = XCALLOC(MTYPE_TMP, n_rts * sizeof(*cfgd_rts));

	/* Wildcard '*' route-targets are only valid for import. Unconfigured RTs
	 * (not currently present) are reported per-entry by vrf_process_rtlist_del().
	 */
	bool wildcard_ok = (rt_direction == RT_TYPE_IMPORT);
	int parse_ret = evpn_parse_rtlist(vty, rt_argv, n_rts, wildcard_ok, cfgd_rts);

	if (parse_ret != 0) {
		XFREE(MTYPE_TMP, cfgd_rts);
		return CMD_WARNING_CONFIG_FAILED;
	}

	ret = vrf_process_rtlist_del(bgp, vty, rt_argv, n_rts, cfgd_rts, rt_direction);
	XFREE(MTYPE_TMP, cfgd_rts);

	return ret;
}

DEFPY (no_bgp_evpn_vrf_auto_rt,
       no_bgp_evpn_vrf_auto_rt_cmd,
       "no auto-route-target [<both|import|export>$type [<add-always|add-never|add-if-no-manual|rfc8365-compatible>$mode]]",
       NO_STR
       "Automatic route-target configuration\n"
       "Import and export\n"
       "Import\n"
       "Export\n"
       "Always add the automatic route-target, even when manual route-targets are configured\n"
       "Never add the automatic route-target\n"
       "Add the automatic route-target only when no manual route-target is configured (default)\n"
       "Encode the automatic route-target as RFC 8365 compatible (set the VXLAN encapsulation bits in the local admin field)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgp_evpn_rt_config *rt_config;
	bool do_import, do_export;
	bool clear_add_import, clear_add_export;
	bool clear_rfc_import, clear_rfc_export;

	if (!bgp)
		return CMD_WARNING_CONFIG_FAILED;

	rt_config = bgp->vrf_route_target_config;

	/* A missing direction means both; "both" is an alias for both too. */
	do_import = !type || strmatch(type, "import") || strmatch(type, "both");
	do_export = !type || strmatch(type, "export") || strmatch(type, "both");

	if (mode && strmatch(mode, "rfc8365-compatible")) {
		/* Clear the (orthogonal) rfc8365 setting, exact match. */
		bool clear_import = do_import && bgp->autort_rfc8365_import;
		bool clear_export = do_export && bgp->autort_rfc8365_export;

		if (!clear_import && !clear_export) {
			vty_out(vty,
				"%% RFC 8365 compatible automatic route-target is not configured for this VRF\n");
			return CMD_WARNING_CONFIG_FAILED;
		}

		evpn_unset_autort_rfc8365(bgp, clear_import, clear_export);
		return CMD_SUCCESS;
	}

	if (mode) {
		/* With an explicit add-mode the configured state must match it
		 * exactly, otherwise nothing is changed.
		 */
		enum bgp_evpn_autort_cfgd autort = bgp_evpn_autort_mode_from_str(mode);
		bool clear_import = do_import && rt_config->autort_cfgd_import == autort;
		bool clear_export = do_export && rt_config->autort_cfgd_export == autort;

		if (!clear_import && !clear_export) {
			vty_out(vty,
				"%% Automatic route-target \"%s\" is not configured for this VRF\n",
				mode);
			return CMD_WARNING_CONFIG_FAILED;
		}

		if (clear_import)
			bgp_evpn_unconfigure_import_auto_rt_for_vrf(bgp);
		if (clear_export)
			bgp_evpn_unconfigure_export_auto_rt_for_vrf(bgp);

		return CMD_SUCCESS;
	}

	/* Without a mode, clear both the add-mode and the rfc8365 setting for
	 * the direction(s).
	 */
	clear_add_import = do_import && rt_config->autort_cfgd_import != BGP_EVPN_AUTORT_NOT_CFGD;
	clear_add_export = do_export && rt_config->autort_cfgd_export != BGP_EVPN_AUTORT_NOT_CFGD;
	clear_rfc_import = do_import && bgp->autort_rfc8365_import;
	clear_rfc_export = do_export && bgp->autort_rfc8365_export;

	if (!clear_add_import && !clear_add_export && !clear_rfc_import && !clear_rfc_export) {
		vty_out(vty, "%% Automatic route-target is not configured for this VRF\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (clear_add_import)
		bgp_evpn_unconfigure_import_auto_rt_for_vrf(bgp);
	if (clear_add_export)
		bgp_evpn_unconfigure_export_auto_rt_for_vrf(bgp);
	evpn_unset_autort_rfc8365(bgp, clear_rfc_import, clear_rfc_export);

	return CMD_SUCCESS;
}

#if CONFDATE > 20290206
CPP_NOTICE("Remove `no route-target <both|import|export> auto` command")
#endif
/* Deprecated on 2026-07-14 */
DEFPY_ATTR(no_bgp_evpn_vrf_rt_auto,
	   no_bgp_evpn_vrf_rt_auto_cmd,
	   "no route-target <both|import|export>$type auto",
	   NO_STR
	   "Route Target\n"
	   "import and export\n"
	   "import\n"
	   "export\n"
	   "Automatically derive route target\n",
	   CMD_ATTR_DEPRECATED | CMD_ATTR_HIDDEN)
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct bgp_evpn_rt_config *rt_config;
	bool do_import, do_export;
	bool clear_import, clear_export;

	if (!bgp)
		return CMD_WARNING_CONFIG_FAILED;

	vty_out(vty,
		"%% \"no route-target %s auto\" is deprecated, use \"no auto-route-target %s add-always\"\n",
		type, type);

	rt_config = bgp->vrf_route_target_config;
	do_import = strmatch(type, "import") || strmatch(type, "both");
	do_export = strmatch(type, "export") || strmatch(type, "both");

	/* The deprecated form only ever set ADD_ALWAYS; its no-form must
	 * match that exactly so it can never clobber new-style state.
	 */
	clear_import = do_import && rt_config->autort_cfgd_import == BGP_EVPN_AUTORT_ADD_ALWAYS;
	clear_export = do_export && rt_config->autort_cfgd_export == BGP_EVPN_AUTORT_ADD_ALWAYS;

	if (!clear_import && !clear_export) {
		vty_out(vty, "%% Automatic route-target is not configured for this VRF\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (clear_import)
		bgp_evpn_unconfigure_import_auto_rt_for_vrf(bgp);
	if (clear_export)
		bgp_evpn_unconfigure_export_auto_rt_for_vrf(bgp);

	return CMD_SUCCESS;
}

DEFPY(bgp_evpn_ead_ess_frag_evi_limit, bgp_evpn_ead_es_frag_evi_limit_cmd,
      "[no$no] ead-es-frag evi-limit (1-1000)$limit",
      NO_STR
      "EAD ES fragment config\n"
      "EVIs per-fragment\n"
      "limit\n")
{
	bgp_mh_info->evi_per_es_frag =
		no ? BGP_EVPN_MAX_EVI_PER_ES_FRAG : limit;

	return CMD_SUCCESS;
}

DEFUN(bgp_evpn_ead_es_rt, bgp_evpn_ead_es_rt_cmd,
      "ead-es-route-target export RT",
      "EAD ES Route Target\n"
      "export\n"
      "Route target (A.B.C.D:MN|EF:OPQR|GHJK:MN)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct ecommunity *ecomadd = NULL;

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty, "This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	/* Add/update the export route-target */
	ecomadd = ecommunity_str2com(argv[2]->arg, ECOMMUNITY_ROUTE_TARGET, 0);
	if (!ecomadd) {
		vty_out(vty, "%% Malformed Route Target list\n");
		return CMD_WARNING;
	}
	ecommunity_str(ecomadd);

	/* Do nothing if we already have this export route-target */
	if (!bgp_evpn_rt_matches_existing(bgp_mh_info->ead_es_export_rtl,
					  ecomadd))
		bgp_evpn_mh_config_ead_export_rt(bgp, ecomadd, false);
	else
		ecommunity_free(&ecomadd);

	return CMD_SUCCESS;
}

DEFUN(no_bgp_evpn_ead_es_rt, no_bgp_evpn_ead_es_rt_cmd,
      "no ead-es-route-target export RT",
      NO_STR
      "EAD ES Route Target\n"
      "export\n" EVPN_ASN_IP_HELP_STR)
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	struct ecommunity *ecomdel = NULL;

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty, "This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	ecomdel = ecommunity_str2com(argv[3]->arg, ECOMMUNITY_ROUTE_TARGET, 0);
	if (!ecomdel) {
		vty_out(vty, "%% Malformed Route Target list\n");
		return CMD_WARNING;
	}
	ecommunity_str(ecomdel);

	if (!bgp_evpn_rt_matches_existing(bgp_mh_info->ead_es_export_rtl,
					  ecomdel)) {
		ecommunity_free(&ecomdel);
		vty_out(vty,
			"%% RT specified does not match EAD-ES RT configuration\n");
		return CMD_WARNING;
	}
	bgp_evpn_mh_config_ead_export_rt(bgp, ecomdel, true);

	ecommunity_free(&ecomdel);
	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_vni_rt,
       bgp_evpn_vni_rt_cmd,
       "route-target <both$both|import$import|export$export> RTLIST...",
       "Route Target\n"
       "import and export\n"
       "import\n"
       "export\n"
       "Space separated route target list (A.B.C.D:MN|EF:OPQR|GHJK:MN|*:OPQR|*:MN)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);
	struct bgp_evpn_cfgd_rt **cfgd_rts;
	enum bgp_evpn_rt_direction rt_direction;
	int ret;

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty, "This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	if (import)
		rt_direction = RT_TYPE_IMPORT;
	else if (export)
		rt_direction = RT_TYPE_EXPORT;
	else if (both)
		rt_direction = RT_TYPE_BOTH;
	else {
		/* Should not happen: the grammar only offers these three. */
		vty_out(vty, "%% Invalid Route Target type\n");
		return CMD_WARNING;
	}

	/* The route-target list follows "route-target <type>" (argv[0..1]); the
	 * RTLIST... grammar guarantees at least one, but re-check before indexing.
	 */
	if (argc <= 2) {
		vty_out(vty, "%% No route-target specified\n");
		return CMD_WARNING;
	}

	int n_rts = argc - 2;
	struct cmd_token **rt_argv = argv + 2;

	cfgd_rts = XCALLOC(MTYPE_TMP, n_rts * sizeof(*cfgd_rts));

	/* Wildcard '*' route-targets are only valid for import. */
	bool wildcard_ok = (rt_direction == RT_TYPE_IMPORT);
	int parse_ret = evpn_parse_rtlist(vty, rt_argv, n_rts, wildcard_ok, cfgd_rts);

	if (parse_ret != 0) {
		XFREE(MTYPE_TMP, cfgd_rts);
		return CMD_WARNING;
	}

	ret = l2vni_process_rtlist_add(bgp, vpn, vty, rt_argv, n_rts, cfgd_rts, rt_direction);
	XFREE(MTYPE_TMP, cfgd_rts);

	return ret;
}

DEFPY (no_bgp_evpn_vni_rt,
       no_bgp_evpn_vni_rt_cmd,
       "no route-target <both$both|import$import|export$export> RTLIST...",
       NO_STR
       "Route Target\n"
       "import and export\n"
       "import\n"
       "export\n"
       "Space separated route target list (A.B.C.D:MN|EF:OPQR|GHJK:MN|*:OPQR|*:MN)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);
	struct bgp_evpn_cfgd_rt **cfgd_rts;
	enum bgp_evpn_rt_direction rt_direction;
	int ret;

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty, "This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	if (import)
		rt_direction = RT_TYPE_IMPORT;
	else if (export)
		rt_direction = RT_TYPE_EXPORT;
	else if (both)
		rt_direction = RT_TYPE_BOTH;
	else {
		/* Should not happen: the grammar only offers these three. */
		vty_out(vty, "%% Invalid Route Target type\n");
		return CMD_WARNING;
	}

	/* The route-target list follows "no route-target <type>" (argv[0..2]); the
	 * RTLIST... grammar guarantees at least one, but re-check before indexing.
	 */
	if (argc <= 3) {
		vty_out(vty, "%% No route-target specified\n");
		return CMD_WARNING;
	}

	int n_rts = argc - 3;
	struct cmd_token **rt_argv = argv + 3;

	cfgd_rts = XCALLOC(MTYPE_TMP, n_rts * sizeof(*cfgd_rts));

	/* Wildcard '*' route-targets are only valid for import. Unconfigured RTs
	 * (not currently present) are reported per-entry by l2vni_process_rtlist_del().
	 */
	bool wildcard_ok = (rt_direction == RT_TYPE_IMPORT);
	int parse_ret = evpn_parse_rtlist(vty, rt_argv, n_rts, wildcard_ok, cfgd_rts);

	if (parse_ret != 0) {
		XFREE(MTYPE_TMP, cfgd_rts);
		return CMD_WARNING;
	}

	ret = l2vni_process_rtlist_del(bgp, vpn, vty, rt_argv, n_rts, cfgd_rts, rt_direction);
	XFREE(MTYPE_TMP, cfgd_rts);

	return ret;
}

DEFPY (no_bgp_evpn_vni_rt_without_val,
       no_bgp_evpn_vni_rt_without_val_cmd,
       "no route-target <import$import|export$export>",
       NO_STR
       "Route Target\n"
       "import\n"
       "export\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);
	enum bgp_evpn_rt_direction rt_direction;

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty, "This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	if (import)
		rt_direction = RT_TYPE_IMPORT;
	else if (export)
		rt_direction = RT_TYPE_EXPORT;
	else {
		/* Should not happen: the grammar only offers import/export. */
		vty_out(vty, "%% Invalid Route Target type\n");
		return CMD_WARNING;
	}

	/* Bulk-remove all RTs of the direction; nothing to do (and an error) if
	 * that direction has no manually configured RT.
	 */
	if (rt_direction == RT_TYPE_IMPORT) {
		if (!bgp_evpn_l2vni_has_manual_import_rt_cfgd(vpn)) {
			vty_out(vty, "%% Import RT is not configured for this VNI\n");
			return CMD_WARNING;
		}
		evpn_unconfigure_import_rt_for_l2vni(bgp, vpn, NULL);
	} else {
		if (!bgp_evpn_l2vni_has_manual_export_rt_cfgd(vpn)) {
			vty_out(vty, "%% Export RT is not configured for this VNI\n");
			return CMD_WARNING;
		}
		evpn_unconfigure_export_rt_for_l2vni(bgp, vpn, NULL);
	}

	return CMD_SUCCESS;
}

DEFPY (bgp_evpn_vni_auto_rt,
       bgp_evpn_vni_auto_rt_cmd,
       "auto-route-target <both|import|export>$type <add-always|add-never|add-if-no-manual>$mode",
       "Automatic route-target configuration\n"
       "Import and export\n"
       "Import\n"
       "Export\n"
       "Always add the automatic route-target, even when manual route-targets are configured\n"
       "Never add the automatic route-target\n"
       "Add the automatic route-target only when no manual route-target is configured (default)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);
	enum bgp_evpn_autort_cfgd autort;

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty, "This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	autort = bgp_evpn_autort_mode_from_str(mode);

	/* "both" is an alias for import plus export */
	if (strmatch(type, "import") || strmatch(type, "both"))
		evpn_configure_import_auto_rt_for_l2vni(bgp, vpn, autort);
	if (strmatch(type, "export") || strmatch(type, "both"))
		evpn_configure_export_auto_rt_for_l2vni(bgp, vpn, autort);

	return CMD_SUCCESS;
}

DEFPY (no_bgp_evpn_vni_auto_rt,
       no_bgp_evpn_vni_auto_rt_cmd,
       "no auto-route-target [<both|import|export>$type [<add-always|add-never|add-if-no-manual>$mode]]",
       NO_STR
       "Automatic route-target configuration\n"
       "Import and export\n"
       "Import\n"
       "Export\n"
       "Always add the automatic route-target, even when manual route-targets are configured\n"
       "Never add the automatic route-target\n"
       "Add the automatic route-target only when no manual route-target is configured (default)\n")
{
	struct bgp *bgp = VTY_GET_CONTEXT(bgp);
	VTY_DECLVAR_CONTEXT_SUB(bgpevpn, vpn);
	struct bgp_evpn_rt_config *rt_config;
	bool do_import, do_export;
	bool clear_import, clear_export;

	if (!bgp)
		return CMD_WARNING;

	if (!EVPN_ENABLED(bgp)) {
		vty_out(vty, "This command is only supported under EVPN VRF\n");
		return CMD_WARNING;
	}

	rt_config = vpn->rt_config;

	/* A missing direction means both; "both" is an alias for both too. */
	do_import = !type || strmatch(type, "import") || strmatch(type, "both");
	do_export = !type || strmatch(type, "export") || strmatch(type, "both");

	if (mode) {
		/* With an explicit mode the configured state must match it
		 * exactly, otherwise nothing is changed.
		 */
		enum bgp_evpn_autort_cfgd autort = bgp_evpn_autort_mode_from_str(mode);

		clear_import = do_import && rt_config->autort_cfgd_import == autort;
		clear_export = do_export && rt_config->autort_cfgd_export == autort;

		if (!clear_import && !clear_export) {
			vty_out(vty,
				"%% Automatic route-target \"%s\" is not configured for this VNI\n",
				mode);
			return CMD_WARNING;
		}
	} else {
		/* Without a mode, clear whatever is configured for the
		 * direction(s).
		 */
		clear_import = do_import &&
			       rt_config->autort_cfgd_import != BGP_EVPN_AUTORT_NOT_CFGD;
		clear_export = do_export &&
			       rt_config->autort_cfgd_export != BGP_EVPN_AUTORT_NOT_CFGD;

		if (!clear_import && !clear_export) {
			vty_out(vty, "%% Automatic route-target is not configured for this VNI\n");
			return CMD_WARNING;
		}
	}

	if (clear_import)
		evpn_unconfigure_import_auto_rt_for_l2vni(bgp, vpn);
	if (clear_export)
		evpn_unconfigure_export_auto_rt_for_l2vni(bgp, vpn);

	return CMD_SUCCESS;
}

static int vni_cmp(const void **a, const void **b)
{
	const struct bgpevpn *first = *a;
	const struct bgpevpn *secnd = *b;

	return secnd->vni - first->vni;
}

/*
 * Output EVPN configuration information.
 */
void bgp_config_write_evpn_info(struct vty *vty, struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_evpn_rt_config *rt_config = bgp->vrf_route_target_config;
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	const char *autort_mode_str;
	char rt_buf[RT_ADDRSTRLEN];

	/*
	 * EVPN encapsulation is per-EVI now (no 'encapsulation srv6' line).
	 * The two transport-scoped enables are emitted independently:
	 *   advertise-all-vni    -> VXLAN VNIs
	 *   advertise-srv6-evpn  -> SRv6 EVIs
	 */
	if (bgp->advertise_all_vni)
		vty_out(vty, "  advertise-all-vni\n");

	if (bgp->l2vpn_evpn_enabled)
		vty_out(vty, "  advertise-srv6-evpn\n");

	if (hashcount(bgp->vnihash)) {
		struct list *vnilist = hash_to_list(bgp->vnihash);
		struct listnode *ln;
		struct bgpevpn *data;

		list_sort(vnilist, vni_cmp);
		for (ALL_LIST_ELEMENTS_RO(vnilist, ln, data))
			write_vni_config(vty, data);

		list_delete(&vnilist);
	}

	/* EVPN-VPWS service instances */
	bgp_evpn_vpws_config_write_all(vty, bgp);

	if (bgp->advertise_gw_macip)
		vty_out(vty, "  advertise-default-gw\n");

	if (bgp->evpn_info->advertise_svi_macip)
		vty_out(vty, "  advertise-svi-ip\n");

	if (bgp->evpn_info->soo) {
		char *ecom_str;

		ecom_str = ecommunity_ecom2str(bgp->evpn_info->soo, ECOMMUNITY_FORMAT_ROUTE_MAP, 0);
		vty_out(vty, "  mac-vrf soo %s\n", ecom_str);
		ecommunity_strfree(&ecom_str);
	}

	if (bgp->resolve_overlay_index)
		vty_out(vty, "  enable-resolve-overlay-index\n");

	if (bgp_mh_info->evi_per_es_frag != BGP_EVPN_MAX_EVI_PER_ES_FRAG)
		vty_out(vty, "  ead-es-frag evi-limit %u\n", bgp_mh_info->evi_per_es_frag);

	if (bgp_mh_info->host_routes_use_l3nhg != BGP_EVPN_MH_USE_ES_L3NHG_DEF) {
		if (bgp_mh_info->host_routes_use_l3nhg)
			vty_out(vty, "  use-es-l3nhg\n");
		else
			vty_out(vty, "  no use-es-l3nhg\n");
	}

	if (bgp_mh_info->enable_ead_evi_rx != BGP_EVPN_MH_EAD_EVI_RX_DEF) {
		if (bgp_mh_info->enable_ead_evi_rx)
			vty_out(vty, "  no disable-ead-evi-rx\n");
		else
			vty_out(vty, "  disable-ead-evi-rx\n");
	}

	if (bgp_mh_info->enable_ead_evi_tx != BGP_EVPN_MH_EAD_EVI_TX_DEF) {
		if (bgp_mh_info->enable_ead_evi_tx)
			vty_out(vty, "  no disable-ead-evi-tx\n");
		else
			vty_out(vty, "  disable-ead-evi-tx\n");
	}

	if (!bgp->evpn_info->dup_addr_detect)
		vty_out(vty, "  no dup-addr-detection\n");

	if (bgp->evpn_info->dad_max_moves != EVPN_DAD_DEFAULT_MAX_MOVES ||
	    bgp->evpn_info->dad_time != EVPN_DAD_DEFAULT_TIME)
		vty_out(vty, "  dup-addr-detection max-moves %u time %u\n",
			bgp->evpn_info->dad_max_moves, bgp->evpn_info->dad_time);

	if (bgp->evpn_info->dad_freeze) {
		if (bgp->evpn_info->dad_freeze_time)
			vty_out(vty, "  dup-addr-detection freeze %u\n",
				bgp->evpn_info->dad_freeze_time);
		else
			vty_out(vty, "  dup-addr-detection freeze permanent\n");
	}

	if (bgp->vxlan_flood_ctrl == VXLAN_FLOOD_DISABLED)
		vty_out(vty, "  flooding disable\n");

	if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST) ||
	    CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP)) {
		vty_out(vty, "  advertise ipv4 unicast");
		if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			       BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP))
			vty_out(vty, " gateway-ip");
		if (bgp->adv_cmd_rmap[AFI_IP][SAFI_UNICAST].name)
			vty_out(vty, " route-map %s", bgp->adv_cmd_rmap[AFI_IP][SAFI_UNICAST].name);
		if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			       BGP_L2VPN_EVPN_SUPPRESS_IPV4_IMPORT_FROM_EVPN))
			vty_out(vty, " skip-evpn-imported");
		vty_out(vty, "\n");
	}

	if (CHECK_FLAG(bgp->evpn_reoriginate_flags[AFI_IP], BGP_EVPN_NO_REORIGINATE_UNICAST))
		vty_out(vty, "  no advertise ipv4 unicast reoriginate\n");

	if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV4_VPN)) {
		vty_out(vty, "  advertise ipv4 vpn");
		if (bgp->adv_cmd_rmap[AFI_IP][SAFI_MPLS_VPN].name)
			vty_out(vty, " route-map %s",
				bgp->adv_cmd_rmap[AFI_IP][SAFI_MPLS_VPN].name);
		if (CHECK_FLAG(bgp->evpn_reoriginate_flags[AFI_IP], BGP_EVPN_REORIGINATE_VPN))
			vty_out(vty, " reoriginate");
		vty_out(vty, "\n");
	}

	/* EAD ES export route-target */
	if (EVPN_ENABLED(bgp) && listcount(bgp_mh_info->ead_es_export_rtl)) {
		struct ecommunity *ecom;
		char *ecom_str;
		struct listnode *node;

		for (ALL_LIST_ELEMENTS_RO(bgp_mh_info->ead_es_export_rtl, node, ecom)) {
			ecom_str = ecommunity_ecom2str(ecom, ECOMMUNITY_FORMAT_ROUTE_MAP, 0);
			vty_out(vty, "  ead-es-route-target export %s\n", ecom_str);
			XFREE(MTYPE_ECOMMUNITY_STR, ecom_str);
		}
	}

	if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV6_UNICAST) ||
	    CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP)) {
		vty_out(vty, "  advertise ipv6 unicast");
		if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			       BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP))
			vty_out(vty, " gateway-ip");
		if (bgp->adv_cmd_rmap[AFI_IP6][SAFI_UNICAST].name)
			vty_out(vty, " route-map %s",
				bgp->adv_cmd_rmap[AFI_IP6][SAFI_UNICAST].name);
		if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN],
			       BGP_L2VPN_EVPN_SUPPRESS_IPV6_IMPORT_FROM_EVPN))
			vty_out(vty, " skip-evpn-imported");
		vty_out(vty, "\n");
	}

	if (CHECK_FLAG(bgp->evpn_reoriginate_flags[AFI_IP6], BGP_EVPN_NO_REORIGINATE_UNICAST))
		vty_out(vty, "  no advertise ipv6 unicast reoriginate\n");

	if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_ADV_IPV6_VPN)) {
		vty_out(vty, "  advertise ipv6 vpn");
		if (bgp->adv_cmd_rmap[AFI_IP6][SAFI_MPLS_VPN].name)
			vty_out(vty, " route-map %s",
				bgp->adv_cmd_rmap[AFI_IP6][SAFI_MPLS_VPN].name);
		if (CHECK_FLAG(bgp->evpn_reoriginate_flags[AFI_IP6], BGP_EVPN_REORIGINATE_VPN))
			vty_out(vty, " reoriginate");
		vty_out(vty, "\n");
	}

	if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV4))
		vty_out(vty, "  default-originate ipv4\n");

	if (CHECK_FLAG(bgp->af_flags[AFI_L2VPN][SAFI_EVPN], BGP_L2VPN_EVPN_DEFAULT_ORIGINATE_IPV6))
		vty_out(vty, "  default-originate ipv6\n");

	if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF) {
		if (bgp->evpn_info->advertise_pip &&
		    bgp->evpn_info->pip_ip_static.ipaddr_v4.s_addr != INADDR_ANY) {
			vty_out(vty, "  advertise-pip ip %pIA", &bgp->evpn_info->pip_ip_static);
			if (!is_zero_mac(&(bgp->evpn_info->pip_rmac_static))) {
				char buf[ETHER_ADDR_STRLEN];

				vty_out(vty, " mac %s",
					prefix_mac2str(&bgp->evpn_info->pip_rmac, buf,
						       sizeof(buf)));
			}
			vty_out(vty, "\n");
		} else if (bgp->evpn_info->advertise_pip != SAVE_BGP_EVPN_ADVERTISE_PIP) {
			vty_out(vty, "  %sadvertise-pip\n",
				bgp->evpn_info->advertise_pip ? "" : "no ");
		}
	}
	if (CHECK_FLAG(bgp->vrf_flags, BGP_VRF_RD_CFGD))
		vty_out(vty, "  rd %s\n", bgp->vrf_prd_pretty);

	/* import route-target */
	frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_import, cfgd_rt) {
		bgp_evpn_format_cfgd_rt(rt_buf, sizeof(rt_buf), cfgd_rt);
		vty_out(vty, "  route-target import %s\n", rt_buf);
	}

	/* import auto route-target */
	autort_mode_str = bgp_evpn_autort_mode_str(rt_config->autort_cfgd_import);
	if (autort_mode_str)
		vty_out(vty, "  auto-route-target import %s\n", autort_mode_str);
	if (bgp->autort_rfc8365_import)
		vty_out(vty, "  auto-route-target import rfc8365-compatible\n");

	/* export route-target */
	frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_export, cfgd_rt) {
		bgp_evpn_format_cfgd_rt(rt_buf, sizeof(rt_buf), cfgd_rt);
		vty_out(vty, "  route-target export %s\n", rt_buf);
	}

	/* export auto route-target */
	autort_mode_str = bgp_evpn_autort_mode_str(rt_config->autort_cfgd_export);
	if (autort_mode_str)
		vty_out(vty, "  auto-route-target export %s\n", autort_mode_str);
	if (bgp->autort_rfc8365_export)
		vty_out(vty, "  auto-route-target export rfc8365-compatible\n");
}

void bgp_ethernetvpn_init(void)
{
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_srv6_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_rd_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_all_tags_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_rd_tags_cmd);
	install_element(VIEW_NODE,
			&show_ip_bgp_l2vpn_evpn_neighbor_routes_cmd);
	install_element(VIEW_NODE,
			&show_ip_bgp_l2vpn_evpn_rd_neighbor_routes_cmd);
	install_element(
		VIEW_NODE,
		&show_ip_bgp_l2vpn_evpn_neighbor_advertised_routes_cmd);
	install_element(
		VIEW_NODE,
		&show_ip_bgp_l2vpn_evpn_rd_neighbor_advertised_routes_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_evpn_rd_overlay_cmd);
	install_element(VIEW_NODE, &show_ip_bgp_l2vpn_evpn_all_overlay_cmd);
	install_element(BGP_EVPN_NODE, &no_evpnrt5_network_cmd);
	install_element(BGP_EVPN_NODE, &evpnrt5_network_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_advertise_all_vni_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_advertise_all_vni_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_advertise_srv6_evpn_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_advertise_srv6_evpn_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_advertise_autort_rfc8365_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_advertise_autort_rfc8365_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_advertise_default_gw_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_advertise_default_gw_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_advertise_svi_ip_cmd);
	install_element(BGP_EVPN_NODE, &macvrf_soo_global_cmd);
	install_element(BGP_EVPN_NODE, &no_macvrf_soo_global_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_advertise_type5_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_advertise_type5_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_default_originate_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_default_originate_cmd);
	install_element(BGP_EVPN_NODE, &dup_addr_detection_cmd);
	install_element(BGP_EVPN_NODE, &dup_addr_detection_auto_recovery_cmd);
	install_element(BGP_EVPN_NODE, &no_dup_addr_detection_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_flood_control_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_advertise_pip_ip_mac_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_use_es_l3nhg_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_ead_evi_rx_disable_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_ead_evi_tx_disable_cmd);
	install_element(BGP_EVPN_NODE,
			&bgp_evpn_enable_resolve_overlay_index_cmd);

	/* test commands */
	install_element(BGP_EVPN_NODE, &test_es_add_cmd);
	install_element(BGP_EVPN_NODE, &test_es_vni_add_cmd);

	/* "show bgp l2vpn evpn" commands. */
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_es_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_es_evi_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_es_vrf_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_nh_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_vni_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_evi_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_vni_remote_ip_hash_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_vni_svi_hash_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_summary_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_rd_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_rd_macip_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_rd_prefix_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_esi_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_vni_cmd);
	install_element(VIEW_NODE,
			&show_bgp_l2vpn_evpn_route_vni_multicast_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_vni_macip_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_route_vni_all_cmd);
	install_element(VIEW_NODE,
			&show_bgp_l2vpn_evpn_route_mac_ip_evi_es_cmd);
	install_element(VIEW_NODE,
			&show_bgp_l2vpn_evpn_route_mac_ip_global_es_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_import_rt_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_vrf_import_rt_cmd);
	install_element(VIEW_NODE,
			&show_bgp_vrf_unicast_skip_evpn_imported_cmd);

	/* "show bgp vni" commands. */
	install_element(VIEW_NODE, &show_bgp_vni_all_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_all_ead_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_all_macip_mac_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_all_macip_ip_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_all_imet_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_ead_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_macip_mac_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_macip_ip_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_imet_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_macip_mac_addr_cmd);
	install_element(VIEW_NODE, &show_bgp_vni_macip_ip_addr_cmd);

	/* "show bgp evpn" commands. */
	install_element(VIEW_NODE, &show_bgp_evpn_vni_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_summary_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_rd_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_rd_macip_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_rd_prefix_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_vni_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_vni_multicast_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_vni_macip_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_route_vni_all_cmd);
	install_element(VIEW_NODE, &show_bgp_evpn_import_rt_cmd);
	install_element(VIEW_NODE, &show_bgp_vrf_l3vni_info_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_com_cmd);
	install_element(VIEW_NODE, &show_bgp_l2vpn_evpn_rt_cmd);

	install_element(BGP_EVPN_NODE, &bgp_evpn_vni_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_vni_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_evi_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_evi_cmd);
	install_element(BGP_EVPN_VNI_NODE, &exit_vni_cmd);
	install_element(BGP_EVPN_VNI_NODE, &exit_evi_cmd);
	install_element(BGP_EVPN_VNI_NODE, &bgp_evpn_flood_control_vni_cmd);
	install_element(BGP_EVPN_VNI_NODE, &bgp_evpn_vni_rd_cmd);
	install_element(BGP_EVPN_VNI_NODE, &no_bgp_evpn_vni_rd_cmd);
	install_element(BGP_EVPN_VNI_NODE, &no_bgp_evpn_vni_rd_without_val_cmd);
	install_element(BGP_EVPN_VNI_NODE, &bgp_evpn_vni_rt_cmd);
	install_element(BGP_EVPN_VNI_NODE, &no_bgp_evpn_vni_rt_cmd);
	install_element(BGP_EVPN_VNI_NODE, &no_bgp_evpn_vni_rt_without_val_cmd);
	install_element(BGP_EVPN_VNI_NODE, &bgp_evpn_vni_auto_rt_cmd);
	install_element(BGP_EVPN_VNI_NODE, &no_bgp_evpn_vni_auto_rt_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_vrf_rd_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_vrf_rd_cmd);
	install_element(BGP_NODE, &no_bgp_evpn_vrf_rd_without_val_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_vrf_rt_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_vrf_rt_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_vrf_auto_rt_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_vrf_auto_rt_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_vrf_rt_auto_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_vrf_rt_auto_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_ead_es_rt_cmd);
	install_element(BGP_EVPN_NODE, &no_bgp_evpn_ead_es_rt_cmd);
	install_element(BGP_EVPN_NODE, &bgp_evpn_ead_es_frag_evi_limit_cmd);
	install_element(BGP_EVPN_VNI_NODE, &bgp_evpn_advertise_svi_ip_vni_cmd);
	install_element(BGP_EVPN_VNI_NODE,
			&bgp_evpn_advertise_default_gw_vni_cmd);
	install_element(BGP_EVPN_VNI_NODE,
			&no_bgp_evpn_advertise_default_gw_vni_cmd);
	install_element(BGP_EVPN_VNI_NODE, &bgp_evpn_advertise_vni_subnet_cmd);
	install_element(BGP_EVPN_VNI_NODE,
			&no_bgp_evpn_advertise_vni_subnet_cmd);
}
