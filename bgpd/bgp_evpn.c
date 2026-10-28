// SPDX-License-Identifier: GPL-2.0-or-later
/* Ethernet-VPN Packet and vty Processing File
 * Copyright (C) 2016 6WIND
 * Copyright (C) 2017 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "prefix.h"
#include "log.h"
#include "memory.h"
#include "stream.h"
#include "hash.h"
#include "jhash.h"
#include "zclient.h"

#include "lib/printfrr.h"

#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_vpws.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_nexthop.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_mac.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_packet.h"

/*
 * Definitions and external declarations.
 */
DEFINE_QOBJ_TYPE(bgpevpn);
DEFINE_QOBJ_TYPE(bgp_evpn_es);

DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_INFO, "BGP EVPN instance information");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_RT_CONFIG, "BGP EVPN Route Target Config");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_CFGD_RT, "BGP EVPN Configured Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_EFFECTIVE_WILDCARD_RT,
		    "BGP EVPN Effective Wildcard Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_EFFECTIVE_FQ_RT,
		    "BGP EVPN Effective Fully Qualified Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_L2VNI_FQ_IRT_NODE,
		    "BGP EVPN L2VNI Fully Qualified Import Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_L2VNI_WILDCARD_IRT_NODE,
		    "BGP EVPN L2VNI Wildcard Import Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_VRF_FQ_IRT_NODE,
		    "BGP EVPN VRF Fully Qualified Import Route Target");
DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_VRF_WILDCARD_IRT_NODE,
		    "BGP EVPN VRF Wildcard Import Route Target");

/*
 * Static function declarations
 */
static void bgp_evpn_remote_ip_hash_init(struct bgpevpn *evpn);
static void bgp_evpn_remote_ip_hash_destroy(struct bgpevpn *evpn, bool force);
static void bgp_evpn_remote_ip_hash_add(struct bgpevpn *vpn,
					struct bgp_path_info *pi);
static void bgp_evpn_remote_ip_hash_del(struct bgpevpn *vpn,
					struct bgp_path_info *pi);
static void bgp_evpn_remote_ip_hash_iterate(struct bgpevpn *vpn,
					    void (*func)(struct hash_bucket *,
							 void *),
					    void *arg);
static void bgp_evpn_link_to_vni_svi_hash(struct bgp *bgp, struct bgpevpn *vpn);
static void bgp_evpn_unlink_from_vni_svi_hash(struct bgp *bgp,
					      struct bgpevpn *vpn);
static unsigned int vni_svi_hash_key_make(const void *p);
static bool vni_svi_hash_cmp(const void *p1, const void *p2);
static int bgp_evpn_install_uninstall_table(struct bgp *bgp, afi_t afi, safi_t safi,
					    const struct prefix *p, struct bgp_path_info *pi,
					    int import, bool in_vni_rt, bool in_vrf_rt);
static void bgp_evpn_remote_ip_process_nexthops(struct bgpevpn *vpn, struct ipaddr *addr,
						bool resolve, bool force);
static void bgp_evpn_gateway_ip_reevaluate(struct bgpevpn *vpn, const struct prefix_evpn *evp);
static void bgp_evpn_remote_ip_hash_link_nexthop(struct hash_bucket *bucket,
						 void *args);
static void bgp_evpn_remote_ip_hash_unlink_nexthop(struct hash_bucket *bucket,
						   void *args);
static bool bgp_evpn_pip_ip_usable(struct bgp *bgp_vrf, const struct ipaddr *vtep_ip);
static void update_advertise_vni_routes(struct bgp *bgp, struct bgpevpn *vpn);

/*
 * Whether this VRF has any live encapsulation to originate Type-5 routes
 * over.  Moved here (out of bgp_evpn.h) since the SRv6 check requires
 * bgp_evpn_private.h, which the public header intentionally doesn't include.
 */
/* Whether the VRF has an SRv6 SID that can carry routes of this family. */
static bool bgp_evpn_vrf_has_srv6_sid(const struct bgp *bgp_vrf, afi_t afi)
{
	return bgp_vrf->tovpn_sid || bgp_vrf->vpn_policy[afi].tovpn_sid;
}

/*
 * A VRF originates Type-5 routes from its unicast table if it has an L3VNI,
 * or an SRv6 SID for the address family and at least one linked EVI
 * (symmetric IRB).  An SRv6 VRF without EVI only re-originates VPN routes, as
 * a VRF without L3VNI does.
 */
static bool bgp_evpn_vrf_type5_unicast_capable(const struct bgp *bgp_vrf, afi_t afi)
{
	if (bgp_vrf->l3vni)
		return true;

	return bgp_evpn_vrf_has_srv6_sid(bgp_vrf, afi) && bgp_vrf->l2vnis &&
	       listcount(bgp_vrf->l2vnis);
}

int advertise_type5_routes_bestpath(const struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	uint16_t flags = bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN];

	if (safi == SAFI_MPLS_VPN) {
		if (afi == AFI_IP && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV4_VPN))
			return 1;

		if (afi == AFI_IP6 && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV6_VPN))
			return 1;

		return 0;
	}

	if (!bgp_evpn_vrf_type5_unicast_capable(bgp_vrf, afi))
		return 0;

	if (afi == AFI_IP && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST))
		return 1;
	if (afi == AFI_IP6 && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV6_UNICAST))
		return 1;

	return 0;
}

int advertise_type5_routes_multipath(const struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	uint16_t flags = bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN];

	if (safi == SAFI_MPLS_VPN)
		return 0;

	if (!bgp_evpn_vrf_type5_unicast_capable(bgp_vrf, afi))
		return 0;

	if (afi == AFI_IP && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP))
		return 1;
	if (afi == AFI_IP6 && CHECK_FLAG(flags, BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP))
		return 1;

	return 0;
}

static struct ipaddr zero_vtep_ip = {
	.ipa_type = IPADDR_V4,
	.ip = {
		._v4_addr = {0},
	}
};

static uint32_t bgp_evpn_addpath_id_for_path(const struct bgp *bgp, const struct bgp_path_info *pi,
					     afi_t afi);

static const char *vxlan_flood_control_str(enum vxlan_flood_control flood_ctrl)
{
	switch (flood_ctrl) {
	case VXLAN_FLOOD_HEAD_END_REPL:
		return "Flooding";
	case VXLAN_FLOOD_DISABLED:
		return "Disabled";
	case VXLAN_FLOOD_PIM_SM:
		return "PIM-SM";
	case VXLAN_FLOOD_INHERIT_GLOBAL:
		return "Inherit Global";
	default:
		return "unknown";
	}
}

/*
 * Private functions.
 */

/* Allocate a user configured route target */
static struct bgp_evpn_cfgd_rt *bgp_evpn_cfgd_rt_new(void)
{
	return XCALLOC(MTYPE_BGP_EVPN_CFGD_RT, sizeof(struct bgp_evpn_cfgd_rt));
}

/* Free a user configured route target */
void bgp_evpn_cfgd_rt_free(struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	if (!cfgd_rt)
		return;

	XFREE(MTYPE_BGP_EVPN_CFGD_RT, cfgd_rt);
}

/* Duplicate a user configured route target. Needed by "route-target
 * both", which is an alias for import plus export and thus stores two
 * copies, one per direction.
 */
struct bgp_evpn_cfgd_rt *bgp_evpn_cfgd_rt_dup(const struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	struct bgp_evpn_cfgd_rt *new_rt = bgp_evpn_cfgd_rt_new();

	new_rt->type = cfgd_rt->type;
	new_rt->payload = cfgd_rt->payload;

	return new_rt;
}

/*
 * Convert a single-entry ecommunity to a newly allocated bgp_evpn_cfgd_rt.
 * is_wildcard must be set when the original route target string used '*'
 * as the global admin (the caller replaces '*' with '0' before parsing,
 * so the ecommunity itself carries AS=0 and is indistinguishable from a
 * real AS=0 route target). Returns NULL on any validation failure.
 */
struct bgp_evpn_cfgd_rt *bgp_evpn_cfgd_rt_from_ecom(const struct ecommunity *ecom, bool is_wildcard)
{
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	const uint8_t *ecom_val;
	uint8_t type, sub_type;

	if (!ecom || ecom->size != 1 || ecom->unit_size != ECOMMUNITY_SIZE)
		return NULL;

	ecom_val = ecom->val;
	type = ecom_val[0];
	sub_type = ecom_val[1];

	if (sub_type != ECOMMUNITY_ROUTE_TARGET)
		return NULL;

	if (is_wildcard) {
		/* Wildcard parsing uses AS 0, so the ecommunity must be an
		 * AS2 type route target.
		 */
		if (type != ECOMMUNITY_ENCODE_AS)
			return NULL;

		cfgd_rt = bgp_evpn_cfgd_rt_new();
		cfgd_rt->type = BGP_EVPN_CFGD_RT_TYPE_WILDCARD;
		ptr_get_be32(ecom_val + 4, &cfgd_rt->payload.wildcard_rt.local_admin);

		return cfgd_rt;
	}

	switch (type) {
	case ECOMMUNITY_ENCODE_AS:
		cfgd_rt = bgp_evpn_cfgd_rt_new();
		cfgd_rt->type = BGP_EVPN_CFGD_RT_TYPE_AS2;
		ptr_get_be16(ecom_val + 2, &cfgd_rt->payload.as2_rt.as);
		ptr_get_be32(ecom_val + 4, &cfgd_rt->payload.as2_rt.local_admin);

		return cfgd_rt;
	case ECOMMUNITY_ENCODE_IP:
		cfgd_rt = bgp_evpn_cfgd_rt_new();
		cfgd_rt->type = BGP_EVPN_CFGD_RT_TYPE_IP4;
		memcpy(&cfgd_rt->payload.ip4_rt.ip, ecom_val + 2, sizeof(struct in_addr));
		ptr_get_be16(ecom_val + 6, &cfgd_rt->payload.ip4_rt.local_admin);

		return cfgd_rt;
	case ECOMMUNITY_ENCODE_AS4:
		cfgd_rt = bgp_evpn_cfgd_rt_new();
		cfgd_rt->type = BGP_EVPN_CFGD_RT_TYPE_AS4;
		ptr_get_be32(ecom_val + 2, &cfgd_rt->payload.as4_rt.as);
		ptr_get_be16(ecom_val + 6, &cfgd_rt->payload.as4_rt.local_admin);

		return cfgd_rt;
	default:
		return NULL;
	}
}

/*
 * Comparison function for user configured route targets. Sort order:
 * 1) by type, in order of enum bgp_evpn_cfgd_rt_type
 * 2) within a type by AS number/IP address (ascending), then by local
 *    admin (ascending)
 */
int bgp_evpn_cfgd_rt_cmp(const struct bgp_evpn_cfgd_rt *rt1, const struct bgp_evpn_cfgd_rt *rt2)
{
	if (rt1->type != rt2->type)
		return rt1->type < rt2->type ? -1 : 1;

	switch (rt1->type) {
	case BGP_EVPN_CFGD_RT_TYPE_WILDCARD:
		if (rt1->payload.wildcard_rt.local_admin != rt2->payload.wildcard_rt.local_admin)
			return rt1->payload.wildcard_rt.local_admin <
					       rt2->payload.wildcard_rt.local_admin
				       ? -1
				       : 1;

		return 0;

	case BGP_EVPN_CFGD_RT_TYPE_AS2:
		if (rt1->payload.as2_rt.as != rt2->payload.as2_rt.as)
			return rt1->payload.as2_rt.as < rt2->payload.as2_rt.as ? -1 : 1;

		if (rt1->payload.as2_rt.local_admin != rt2->payload.as2_rt.local_admin)
			return rt1->payload.as2_rt.local_admin < rt2->payload.as2_rt.local_admin
				       ? -1
				       : 1;

		return 0;

	case BGP_EVPN_CFGD_RT_TYPE_IP4:
		if (rt1->payload.ip4_rt.ip.s_addr != rt2->payload.ip4_rt.ip.s_addr)
			return ntohl(rt1->payload.ip4_rt.ip.s_addr) <
					       ntohl(rt2->payload.ip4_rt.ip.s_addr)
				       ? -1
				       : 1;

		if (rt1->payload.ip4_rt.local_admin != rt2->payload.ip4_rt.local_admin)
			return rt1->payload.ip4_rt.local_admin < rt2->payload.ip4_rt.local_admin
				       ? -1
				       : 1;

		return 0;

	case BGP_EVPN_CFGD_RT_TYPE_AS4:
		if (rt1->payload.as4_rt.as != rt2->payload.as4_rt.as)
			return rt1->payload.as4_rt.as < rt2->payload.as4_rt.as ? -1 : 1;

		if (rt1->payload.as4_rt.local_admin != rt2->payload.as4_rt.local_admin)
			return rt1->payload.as4_rt.local_admin < rt2->payload.as4_rt.local_admin
				       ? -1
				       : 1;

		return 0;

	default:
		assert(!"Unknown configured route target type, only valid types are constructed");
		return 0;
	}
}

int bgp_evpn_effective_wildcard_rt_cmp(const struct bgp_evpn_effective_wildcard_rt *rt1,
				       const struct bgp_evpn_effective_wildcard_rt *rt2)
{
	if (rt1->local_admin_nbo != rt2->local_admin_nbo)
		return rt1->local_admin_nbo < rt2->local_admin_nbo ? -1 : 1;

	return 0;
}

/*
 * Comparison function for effective fully qualified route targets.
 * Sorts by ecommunity type (AS2 before IP4 before AS4), then by AS
 * number/IP address, then by local admin, each ascending.
 */
int bgp_evpn_effective_fq_rt_cmp(const struct bgp_evpn_effective_fq_rt *rt1,
				 const struct bgp_evpn_effective_fq_rt *rt2)
{
	uint8_t rt1_type = rt1->ecom_val.val[0];
	uint8_t rt2_type = rt2->ecom_val.val[0];
	uint8_t rt1_sub_type = rt1->ecom_val.val[1];
	uint8_t rt2_sub_type = rt2->ecom_val.val[1];

	/* Only ECOMMUNITY_ROUTE_TARGET should ever be stored here */
	if (rt1_sub_type != rt2_sub_type)
		return rt1_sub_type < rt2_sub_type ? -1 : 1;

	if (rt1_type != rt2_type)
		return rt1_type < rt2_type ? -1 : 1;

	switch (rt1_type) {
	case ECOMMUNITY_ENCODE_AS: {
		uint16_t rt1_as, rt2_as;
		uint32_t rt1_local_admin, rt2_local_admin;

		ptr_get_be16(rt1->ecom_val.val + 2, &rt1_as);
		ptr_get_be16(rt2->ecom_val.val + 2, &rt2_as);

		if (rt1_as != rt2_as)
			return rt1_as < rt2_as ? -1 : 1;

		ptr_get_be32(rt1->ecom_val.val + 4, &rt1_local_admin);
		ptr_get_be32(rt2->ecom_val.val + 4, &rt2_local_admin);

		if (rt1_local_admin != rt2_local_admin)
			return rt1_local_admin < rt2_local_admin ? -1 : 1;

		return 0;
	}
	case ECOMMUNITY_ENCODE_IP: {
		uint16_t rt1_local_admin, rt2_local_admin;
		int ip_cmp;

		ip_cmp = IPV4_ADDR_CMP(rt1->ecom_val.val + 2, rt2->ecom_val.val + 2);
		if (ip_cmp != 0)
			return ip_cmp;

		ptr_get_be16(rt1->ecom_val.val + 6, &rt1_local_admin);
		ptr_get_be16(rt2->ecom_val.val + 6, &rt2_local_admin);

		if (rt1_local_admin != rt2_local_admin)
			return rt1_local_admin < rt2_local_admin ? -1 : 1;

		return 0;
	}
	case ECOMMUNITY_ENCODE_AS4: {
		uint32_t rt1_as, rt2_as;
		uint16_t rt1_local_admin, rt2_local_admin;

		ptr_get_be32(rt1->ecom_val.val + 2, &rt1_as);
		ptr_get_be32(rt2->ecom_val.val + 2, &rt2_as);

		if (rt1_as != rt2_as)
			return rt1_as < rt2_as ? -1 : 1;

		ptr_get_be16(rt1->ecom_val.val + 6, &rt1_local_admin);
		ptr_get_be16(rt2->ecom_val.val + 6, &rt2_local_admin);

		if (rt1_local_admin != rt2_local_admin)
			return rt1_local_admin < rt2_local_admin ? -1 : 1;

		return 0;
	}
	default:
		assert(!"Unknown extended community encoding, only route targets are stored here");
		return 0;
	}
}

struct bgp_evpn_rt_config *bgp_evpn_rt_config_new(void)
{
	struct bgp_evpn_rt_config *rt_config;

	rt_config = XCALLOC(MTYPE_BGP_EVPN_RT_CONFIG, sizeof(struct bgp_evpn_rt_config));

	bgp_evpn_cfgd_rt_slu_init(&rt_config->cfgd_import);
	bgp_evpn_cfgd_rt_slu_init(&rt_config->cfgd_export);

	return rt_config;
}

void bgp_evpn_rt_config_free(struct bgp_evpn_rt_config *rt_config)
{
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	if (!rt_config)
		return;

	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(&rt_config->cfgd_import)))
		bgp_evpn_cfgd_rt_free(cfgd_rt);
	bgp_evpn_cfgd_rt_slu_fini(&rt_config->cfgd_import);

	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(&rt_config->cfgd_export)))
		bgp_evpn_cfgd_rt_free(cfgd_rt);
	bgp_evpn_cfgd_rt_slu_fini(&rt_config->cfgd_export);

	XFREE(MTYPE_BGP_EVPN_RT_CONFIG, rt_config);
}

static void bgp_evpn_format_wildcard_rt(char *buf, size_t buflen, uint32_t local_admin)
{
	snprintfrr(buf, buflen, "*:%u", local_admin);
}

static void bgp_evpn_format_as2_rt(char *buf, size_t buflen, uint16_t as, uint32_t local_admin)
{
	snprintfrr(buf, buflen, "%u:%u", as, local_admin);
}

static void bgp_evpn_format_ip4_rt(char *buf, size_t buflen, struct in_addr ip,
				   uint16_t local_admin)
{
	snprintfrr(buf, buflen, "%pI4:%u", &ip, local_admin);
}

static void bgp_evpn_format_as4_rt(char *buf, size_t buflen, uint32_t as, uint16_t local_admin)
{
	snprintfrr(buf, buflen, "%u:%u", as, local_admin);
}

void bgp_evpn_format_wildcard_rt_local_admin(char *buf, size_t buflen, uint32_t local_admin_nbo)
{
	bgp_evpn_format_wildcard_rt(buf, buflen, ntohl(local_admin_nbo));
}

void bgp_evpn_format_fq_rt_ecom_val(char *buf, size_t buflen, const struct ecommunity_val *eval)
{
	uint8_t sub_type = eval->val[1];

	if (sub_type != ECOMMUNITY_ROUTE_TARGET) {
		snprintfrr(buf, buflen, "(Invalid RT, wrong subtype)");
		return;
	}

	switch (eval->val[0]) {
	case ECOMMUNITY_ENCODE_AS: {
		uint16_t as2;
		uint32_t local_admin;

		ptr_get_be16(eval->val + 2, &as2);
		ptr_get_be32(eval->val + 4, &local_admin);
		bgp_evpn_format_as2_rt(buf, buflen, as2, local_admin);
		break;
	}
	case ECOMMUNITY_ENCODE_IP: {
		struct in_addr ip;
		uint16_t local_admin;

		memcpy(&ip, eval->val + 2, sizeof(struct in_addr));
		ptr_get_be16(eval->val + 6, &local_admin);
		bgp_evpn_format_ip4_rt(buf, buflen, ip, local_admin);
		break;
	}
	case ECOMMUNITY_ENCODE_AS4: {
		uint32_t as4;
		uint16_t local_admin;

		ptr_get_be32(eval->val + 2, &as4);
		ptr_get_be16(eval->val + 6, &local_admin);
		bgp_evpn_format_as4_rt(buf, buflen, as4, local_admin);
		break;
	}
	default:
		snprintfrr(buf, buflen, "(Invalid RT, wrong type)");
		break;
	}
}

void bgp_evpn_format_cfgd_rt(char *buf, size_t buflen, const struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	switch (cfgd_rt->type) {
	case BGP_EVPN_CFGD_RT_TYPE_WILDCARD:
		bgp_evpn_format_wildcard_rt(buf, buflen, cfgd_rt->payload.wildcard_rt.local_admin);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_AS2:
		bgp_evpn_format_as2_rt(buf, buflen, cfgd_rt->payload.as2_rt.as,
				       cfgd_rt->payload.as2_rt.local_admin);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_IP4:
		bgp_evpn_format_ip4_rt(buf, buflen, cfgd_rt->payload.ip4_rt.ip,
				       cfgd_rt->payload.ip4_rt.local_admin);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_AS4:
		bgp_evpn_format_as4_rt(buf, buflen, cfgd_rt->payload.as4_rt.as,
				       cfgd_rt->payload.as4_rt.local_admin);
		break;
	default:
		snprintfrr(buf, buflen, "(Invalid RT, unknown type)");
		break;
	}
}

/* Allocate an effective wildcard route target */
static struct bgp_evpn_effective_wildcard_rt *
bgp_evpn_effective_wildcard_rt_new(uint32_t local_admin_nbo)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;

	wildcard_rt = XCALLOC(MTYPE_BGP_EVPN_EFFECTIVE_WILDCARD_RT,
			      sizeof(struct bgp_evpn_effective_wildcard_rt));
	wildcard_rt->local_admin_nbo = local_admin_nbo;

	return wildcard_rt;
}

/* Free an effective wildcard route target */
static void bgp_evpn_effective_wildcard_rt_free(struct bgp_evpn_effective_wildcard_rt *wildcard_rt)
{
	XFREE(MTYPE_BGP_EVPN_EFFECTIVE_WILDCARD_RT, wildcard_rt);
}

/* Allocate an effective fully qualified route target */
static struct bgp_evpn_effective_fq_rt *
bgp_evpn_effective_fq_rt_new(const struct ecommunity_val *eval)
{
	struct bgp_evpn_effective_fq_rt *fq_rt;

	fq_rt = XCALLOC(MTYPE_BGP_EVPN_EFFECTIVE_FQ_RT, sizeof(struct bgp_evpn_effective_fq_rt));
	memcpy(&fq_rt->ecom_val, eval, ECOMMUNITY_SIZE);

	return fq_rt;
}

/* Free an effective fully qualified route target */
static void bgp_evpn_effective_fq_rt_free(struct bgp_evpn_effective_fq_rt *fq_rt)
{
	XFREE(MTYPE_BGP_EVPN_EFFECTIVE_FQ_RT, fq_rt);
}

/* Remove and free all entries of an effective wildcard route target list */
static void
bgp_evpn_effective_wildcard_rt_list_flush(struct bgp_evpn_effective_wildcard_rt_slu_head *head)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;

	while ((wildcard_rt = bgp_evpn_effective_wildcard_rt_slu_pop(head)))
		bgp_evpn_effective_wildcard_rt_free(wildcard_rt);
}

/* Remove and free all entries of an effective fully qualified route
 * target list
 */
static void bgp_evpn_effective_fq_rt_list_flush(struct bgp_evpn_effective_fq_rt_slu_head *head)
{
	struct bgp_evpn_effective_fq_rt *fq_rt;

	while ((fq_rt = bgp_evpn_effective_fq_rt_slu_pop(head)))
		bgp_evpn_effective_fq_rt_free(fq_rt);
}

/*
 * Make vni hash key.
 */
static unsigned int vni_hash_key_make(const void *p)
{
	const struct bgpevpn *vpn = p;
	return (jhash_1word(vpn->vni, 0));
}

/*
 * Comparison function for vni hash
 */
static bool vni_hash_cmp(const void *p1, const void *p2)
{
	const struct bgpevpn *vpn1 = p1;
	const struct bgpevpn *vpn2 = p2;

	return vpn1->vni == vpn2->vni;
}

int vni_list_cmp(void *p1, void *p2)
{
	const struct bgpevpn *vpn1 = p1;
	const struct bgpevpn *vpn2 = p2;

	return vpn1->vni - vpn2->vni;
}

/*
 * Comparison and hash key functions for the vrf import rt hashes
 */
int bgp_evpn_vrf_fq_irt_cmp(const struct bgp_evpn_vrf_fq_irt_node *irt1,
			    const struct bgp_evpn_vrf_fq_irt_node *irt2)
{
	return memcmp(irt1->rt.val, irt2->rt.val, ECOMMUNITY_SIZE);
}

uint32_t bgp_evpn_vrf_fq_irt_hash(const struct bgp_evpn_vrf_fq_irt_node *irt)
{
	return jhash(irt->rt.val, ECOMMUNITY_SIZE, 0x5abc1234);
}

int bgp_evpn_vrf_wildcard_irt_cmp(const struct bgp_evpn_vrf_wildcard_irt_node *irt1,
				  const struct bgp_evpn_vrf_wildcard_irt_node *irt2)
{
	if (irt1->local_admin_nbo != irt2->local_admin_nbo)
		return irt1->local_admin_nbo < irt2->local_admin_nbo ? -1 : 1;

	return 0;
}

uint32_t bgp_evpn_vrf_wildcard_irt_hash(const struct bgp_evpn_vrf_wildcard_irt_node *irt)
{
	return jhash_1word(irt->local_admin_nbo, 0x5abc1234);
}

/*
 * Create a new fully qualified vrf import rt node in the evpn instance
 */
static struct bgp_evpn_vrf_fq_irt_node *
bgp_evpn_vrf_fq_irt_node_new(struct bgp *bgp_evpn, const struct ecommunity_val *rt)
{
	struct bgp_evpn_vrf_fq_irt_node *irt;

	irt = XCALLOC(MTYPE_BGP_EVPN_VRF_FQ_IRT_NODE, sizeof(struct bgp_evpn_vrf_fq_irt_node));

	memcpy(&irt->rt, rt, ECOMMUNITY_SIZE);
	irt->vrfs = list_new();

	bgp_evpn_vrf_fq_irt_add(&bgp_evpn->vrf_fq_irt_nodes, irt);

	return irt;
}

/*
 * Free a fully qualified vrf import rt node
 */
static void bgp_evpn_vrf_fq_irt_node_free(struct bgp *bgp_evpn,
					  struct bgp_evpn_vrf_fq_irt_node *irt)
{
	bgp_evpn_vrf_fq_irt_del(&bgp_evpn->vrf_fq_irt_nodes, irt);
	list_delete(&irt->vrfs);
	XFREE(MTYPE_BGP_EVPN_VRF_FQ_IRT_NODE, irt);
}

/*
 * Lookup a fully qualified vrf import rt node by exact RT value
 */
static struct bgp_evpn_vrf_fq_irt_node *
bgp_evpn_lookup_vrf_fq_irt_node(struct bgp *bgp_evpn, const struct ecommunity_val *rt)
{
	struct bgp_evpn_vrf_fq_irt_node tmp = {};

	memcpy(&tmp.rt, rt, ECOMMUNITY_SIZE);

	return bgp_evpn_vrf_fq_irt_find(&bgp_evpn->vrf_fq_irt_nodes, &tmp);
}

/*
 * Create a new wildcard vrf import rt node in the evpn instance
 */
static struct bgp_evpn_vrf_wildcard_irt_node *
bgp_evpn_vrf_wildcard_irt_node_new(struct bgp *bgp_evpn, uint32_t local_admin_nbo)
{
	struct bgp_evpn_vrf_wildcard_irt_node *irt;

	irt = XCALLOC(MTYPE_BGP_EVPN_VRF_WILDCARD_IRT_NODE,
		      sizeof(struct bgp_evpn_vrf_wildcard_irt_node));

	irt->local_admin_nbo = local_admin_nbo;
	irt->vrfs = list_new();

	bgp_evpn_vrf_wildcard_irt_add(&bgp_evpn->vrf_wildcard_irt_nodes, irt);

	return irt;
}

/*
 * Free a wildcard vrf import rt node
 */
static void bgp_evpn_vrf_wildcard_irt_node_free(struct bgp *bgp_evpn,
						struct bgp_evpn_vrf_wildcard_irt_node *irt)
{
	bgp_evpn_vrf_wildcard_irt_del(&bgp_evpn->vrf_wildcard_irt_nodes, irt);
	list_delete(&irt->vrfs);
	XFREE(MTYPE_BGP_EVPN_VRF_WILDCARD_IRT_NODE, irt);
}

/*
 * Lookup a wildcard vrf import rt node by local admin value
 */
static struct bgp_evpn_vrf_wildcard_irt_node *
bgp_evpn_lookup_vrf_wildcard_irt_node(struct bgp *bgp_evpn, uint32_t local_admin_nbo)
{
	struct bgp_evpn_vrf_wildcard_irt_node tmp = {};

	tmp.local_admin_nbo = local_admin_nbo;

	return bgp_evpn_vrf_wildcard_irt_find(&bgp_evpn->vrf_wildcard_irt_nodes, &tmp);
}

/*
 * Comparison and hash key functions for the l2vni import rt tables
 */
int bgp_evpn_l2vni_fq_irt_cmp(const struct bgp_evpn_l2vni_fq_irt_node *irt1,
			      const struct bgp_evpn_l2vni_fq_irt_node *irt2)
{
	return memcmp(irt1->rt.val, irt2->rt.val, ECOMMUNITY_SIZE);
}

uint32_t bgp_evpn_l2vni_fq_irt_hash(const struct bgp_evpn_l2vni_fq_irt_node *irt)
{
	return jhash(irt->rt.val, ECOMMUNITY_SIZE, 0xdeadbeef);
}

int bgp_evpn_l2vni_wildcard_irt_cmp(const struct bgp_evpn_l2vni_wildcard_irt_node *irt1,
				    const struct bgp_evpn_l2vni_wildcard_irt_node *irt2)
{
	if (irt1->local_admin_nbo != irt2->local_admin_nbo)
		return irt1->local_admin_nbo < irt2->local_admin_nbo ? -1 : 1;

	return 0;
}

uint32_t bgp_evpn_l2vni_wildcard_irt_hash(const struct bgp_evpn_l2vni_wildcard_irt_node *irt)
{
	return jhash_1word(irt->local_admin_nbo, 0xdeadbeef);
}

/*
 * Create a new fully qualified l2vni import rt node
 */
static struct bgp_evpn_l2vni_fq_irt_node *
bgp_evpn_l2vni_fq_irt_node_new(struct bgp *bgp, const struct ecommunity_val *rt)
{
	struct bgp_evpn_l2vni_fq_irt_node *irt;

	irt = XCALLOC(MTYPE_BGP_EVPN_L2VNI_FQ_IRT_NODE, sizeof(struct bgp_evpn_l2vni_fq_irt_node));

	memcpy(&irt->rt, rt, ECOMMUNITY_SIZE);
	irt->vnis = list_new();

	bgp_evpn_l2vni_fq_irt_add(&bgp->l2vni_fq_irt_nodes, irt);

	return irt;
}

/*
 * Free a fully qualified l2vni import rt node
 */
static void bgp_evpn_l2vni_fq_irt_node_free(struct bgp *bgp, struct bgp_evpn_l2vni_fq_irt_node *irt)
{
	bgp_evpn_l2vni_fq_irt_del(&bgp->l2vni_fq_irt_nodes, irt);
	list_delete(&irt->vnis);
	XFREE(MTYPE_BGP_EVPN_L2VNI_FQ_IRT_NODE, irt);
}

/*
 * Lookup a fully qualified l2vni import rt node by exact RT value
 */
static struct bgp_evpn_l2vni_fq_irt_node *
bgp_evpn_lookup_l2vni_fq_irt_node(struct bgp *bgp, const struct ecommunity_val *rt)
{
	struct bgp_evpn_l2vni_fq_irt_node tmp = {};

	memcpy(&tmp.rt, rt, ECOMMUNITY_SIZE);

	return bgp_evpn_l2vni_fq_irt_find(&bgp->l2vni_fq_irt_nodes, &tmp);
}

/*
 * Create a new wildcard l2vni import rt node
 */
static struct bgp_evpn_l2vni_wildcard_irt_node *
bgp_evpn_l2vni_wildcard_irt_node_new(struct bgp *bgp, uint32_t local_admin_nbo)
{
	struct bgp_evpn_l2vni_wildcard_irt_node *irt;

	irt = XCALLOC(MTYPE_BGP_EVPN_L2VNI_WILDCARD_IRT_NODE,
		      sizeof(struct bgp_evpn_l2vni_wildcard_irt_node));

	irt->local_admin_nbo = local_admin_nbo;
	irt->vnis = list_new();

	bgp_evpn_l2vni_wildcard_irt_add(&bgp->l2vni_wildcard_irt_nodes, irt);

	return irt;
}

/*
 * Free a wildcard l2vni import rt node
 */
static void bgp_evpn_l2vni_wildcard_irt_node_free(struct bgp *bgp,
						  struct bgp_evpn_l2vni_wildcard_irt_node *irt)
{
	bgp_evpn_l2vni_wildcard_irt_del(&bgp->l2vni_wildcard_irt_nodes, irt);
	list_delete(&irt->vnis);
	XFREE(MTYPE_BGP_EVPN_L2VNI_WILDCARD_IRT_NODE, irt);
}

/*
 * Lookup a wildcard l2vni import rt node by local admin value
 */
static struct bgp_evpn_l2vni_wildcard_irt_node *
bgp_evpn_lookup_l2vni_wildcard_irt_node(struct bgp *bgp, uint32_t local_admin_nbo)
{
	struct bgp_evpn_l2vni_wildcard_irt_node tmp = {};

	tmp.local_admin_nbo = local_admin_nbo;

	return bgp_evpn_l2vni_wildcard_irt_find(&bgp->l2vni_wildcard_irt_nodes, &tmp);
}

/*
 * Extract the local admin value used for wildcard import RT matching
 * from a route target extended community value, in network byte order.
 * Returns false for types that cannot be matched against wildcard
 * import RTs.
 *
 * NOTE: this must stay bit-identical with how the former
 * mask_ecom_global_admin() built the masked hash keys: for AS2-typed
 * values the full 4-byte local admin (bytes 4-7) is used, while for
 * AS4- and IPv4-typed values only the 2-byte local admin (bytes 6-7)
 * is kept and the two leading bytes are zero. Wildcard table entries
 * are keyed the same way (the 4-byte local admin of an AS2-typed RT).
 */
static bool bgp_evpn_wildcard_rt_local_admin_from_eval(uint8_t type,
						       const struct ecommunity_val *eval,
						       uint32_t *local_admin_nbo)
{
	uint8_t raw[sizeof(*local_admin_nbo)] = { 0, 0, 0, 0 };

	switch (type) {
	case ECOMMUNITY_ENCODE_AS:
		memcpy(raw, eval->val + 4, sizeof(raw));
		break;
	case ECOMMUNITY_ENCODE_AS4:
	case ECOMMUNITY_ENCODE_IP:
		memcpy(raw + 2, eval->val + 6, 2);
		break;
	default:
		return false;
	}

	memcpy(local_admin_nbo, raw, sizeof(*local_admin_nbo));

	return true;
}

/* Flag if the route is injectable into EVPN.
 *
 * A direct EVPN import into VRF1 retains the legacy unconditional suppression.
 * For other multilevel leak like VRF1->VRF2 and VRF1->VRF2->VRF3 , suppression
 * is only with "skip-evpn-imported" cli option, by default the route will be
 * injected.
 */
bool is_route_injectable_into_evpn_non_supp(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
					    struct bgp_path_info *pi)
{
	struct bgp_path_info *ultimate;
	struct bgp_path_info *parent_pi;
	struct bgp_dest *dest;
	struct bgp_table *table;

	if (pi->sub_type == BGP_ROUTE_IMPORTED && pi->extra && pi->extra->vrfleak &&
	    pi->extra->vrfleak->parent) {
		parent_pi = pi->extra->vrfleak->parent;
		dest = parent_pi->net;
		table = dest ? bgp_dest_table(dest) : NULL;
		if (table && table->afi == AFI_L2VPN && table->safi == SAFI_EVPN) {
			if (BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF))
				zlog_debug("vrf %s: skip EVPN re-export of directly imported prefix %pFX",
					   bgp_vrf ? bgp_vrf->name_pretty : "unknown",
					   bgp_dest_get_prefix(pi->net));
			return false;
		}
	}

	/*
	 * Without L3VNI (SRv6), this VRF originates only its own routes:
	 *  - an EVPN route is imported through the VPN RIB, so the check above
	 *    does not see it, and it must not go back with the remote SID;
	 *  - a route from L3VPN is only re-originated on request, by
	 *    bgp_evpn_reoriginate_vpn_route().
	 */
	if (safi == SAFI_UNICAST && !bgp_vrf->l3vni) {
		if (bgp_evpn_path_is_reoriginable(pi) || IS_PATH_IMPORTED_FROM_EVPN_TABLE(pi))
			return false;

		/* The VPN copy of a Type-5 only records its originator */
		ultimate = bgp_get_imported_bpi_ultimate(pi);
		if (ultimate->extra && ultimate->extra->evpn &&
		    ultimate->extra->evpn->type5_originator)
			return false;
	}

	if (safi == SAFI_UNICAST && bgp_evpn_suppress_import_from_evpn(bgp_vrf, afi) &&
	    IS_PATH_IMPORTED_FROM_EVPN_TABLE(pi)) {
		if (BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF))
			zlog_debug("vrf %s: skip EVPN re-export of EVPN-derived prefix %pFX",
				   bgp_vrf->name_pretty, bgp_dest_get_prefix(pi->net));
		SET_FLAG(pi->flags, BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED);
		return false;
	}

	if (safi == SAFI_UNICAST &&
	    CHECK_FLAG(bgp_vrf->evpn_reoriginate_flags[afi], BGP_EVPN_NO_REORIGINATE_UNICAST) &&
	    bgp_evpn_path_is_reoriginable(pi))
		return false;

	/* Not suppressed - clear any stale mark */
	if (CHECK_FLAG(pi->flags, BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED))
		UNSET_FLAG(pi->flags, BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED);

	if (safi == SAFI_MPLS_VPN) {
		if (pi->peer != bgp_vrf->peer_self)
			return false;
		if (IS_PATH_IMPORTED_FROM_EVPN_TABLE(pi))
			return false;
		if (pi->extra && pi->extra->evpn && pi->extra->evpn->type5_originator)
			return false;
		ultimate = bgp_get_imported_bpi_ultimate(pi);
		if (ultimate->extra && ultimate->extra->evpn &&
		    ultimate->extra->evpn->type5_originator)
			return false;
	}

	return true;
}

/* Flag if the route is injectable into EVPN.
 * This includes the imported-from-EVPN suppression check above and skips
 * aggregate-suppressed paths.
 */
bool is_route_injectable_into_evpn(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
				   struct bgp_path_info *pi)
{
	/* do not import aggr suppressed routes */
	if (bgp_path_suppressed(pi)) {
		frrtrace(2, frr_bgp, evpn_ignore_suppress_route, pi->net, pi->peer);
		return false;
	}

	return is_route_injectable_into_evpn_non_supp(bgp_vrf, afi, safi, pi);
}

/* Flag if the VRF path is imported from a VPN path received from a peer.
 * The VPN paths exported from a local VRF or imported from EVPN are not
 * received from a peer.
 */
bool bgp_evpn_path_is_reoriginable(const struct bgp_path_info *pi)
{
	const struct bgp_path_info *parent;
	struct bgp_table *table;

	if (pi->sub_type != BGP_ROUTE_IMPORTED || !pi->extra || !pi->extra->vrfleak ||
	    !pi->extra->vrfleak->parent)
		return false;

	parent = pi->extra->vrfleak->parent;
	if (parent->sub_type != BGP_ROUTE_NORMAL || !parent->net)
		return false;

	table = bgp_dest_table(parent->net);

	return table && table->safi == SAFI_MPLS_VPN;
}

/* Flag if 'advertise <afi> vpn reoriginate' is configured */
bool bgp_evpn_reoriginate_vpn_configured(afi_t afi)
{
	struct bgp *bgp_evpn = bgp_get_evpn();

	return bgp_evpn &&
	       CHECK_FLAG(bgp_evpn->evpn_reoriginate_flags[afi], BGP_EVPN_REORIGINATE_VPN) &&
	       advertise_type5_routes_bestpath(bgp_evpn, afi, SAFI_MPLS_VPN);
}

/* Flag if the VRF path is imported from a VPN path, itself imported from an
 * EVPN type-5 route.
 */
bool bgp_evpn_path_is_imported_from_evpn_vpn(const struct bgp_path_info *pi)
{
	const struct bgp_path_info *parent;

	if (pi->sub_type != BGP_ROUTE_IMPORTED || !pi->extra || !pi->extra->vrfleak ||
	    !pi->extra->vrfleak->parent)
		return false;

	parent = pi->extra->vrfleak->parent;

	return is_pi_family_vpn(parent) && parent->extra && parent->extra->evpn &&
	       parent->extra->evpn->type5_originator;
}

/* Flag if the VRF re-originates as MPLS VPN routes its paths imported from
 * EVPN type-5 routes.
 */
bool bgp_evpn_reoriginate_evpn_active(struct bgp *bgp_vrf, afi_t afi)
{
	return bgp_vrf->inst_type == BGP_INSTANCE_TYPE_VRF && !bgp_vrf->l3vni &&
	       bgp_evpn_reoriginate_vpn_configured(afi);
}

/* Flag if the VRF re-originates its paths imported from VPN as type-5 routes
 * with its VPN export RD, route-targets and SRv6 SID.
 */
bool bgp_evpn_reoriginate_vpn_active(struct bgp *bgp_vrf, afi_t afi)
{
	if (bgp_vrf->inst_type != BGP_INSTANCE_TYPE_VRF || bgp_vrf->l3vni ||
	    !bgp_evpn_reoriginate_vpn_configured(afi))
		return false;

	if (!vpn_leak_to_vpn_active(bgp_vrf, afi, NULL, false))
		return false;

	return (bgp_vrf->vpn_policy[afi].tovpn_sid && bgp_vrf->vpn_policy[afi].tovpn_sid_locator) ||
	       (bgp_vrf->tovpn_sid && bgp_vrf->tovpn_sid_locator);
}

/* Advertise the type-5 route re-originated from the VRF path if the route-map
 * of 'advertise <afi> vpn' permits it, otherwise withdraw it.
 */
static void bgp_evpn_reoriginate_vpn_advertise(struct bgp *bgp_evpn, struct bgp *bgp_vrf,
					       struct bgp_dest *dest, struct bgp_path_info *pi,
					       afi_t afi)
{
	const struct prefix *p = bgp_dest_get_prefix(dest);
	struct route_map *rmap = bgp_evpn->adv_cmd_rmap[afi][SAFI_MPLS_VPN].map;
	struct bgp_path_info tmp_pi;
	struct bgp_path_info_extra tmp_pie;
	struct attr tmp_attr;

	if (!rmap) {
		bgp_evpn_advertise_type5_route(bgp_vrf, pi, p, pi->attr, afi, SAFI_UNICAST, 0);
		return;
	}

	bgp_attr_dup_into(&tmp_attr, pi->attr);
	prep_for_rmap_apply(&tmp_pi, &tmp_pie, dest, pi, pi->peer, NULL, &tmp_attr);
	RESET_FLAG(tmp_attr.rmap_change_flags);

	if (route_map_apply(rmap, p, &tmp_pi) == RMAP_DENYMATCH) {
		bgp_attr_flush(&tmp_attr);
		bgp_evpn_withdraw_type5_route(bgp_vrf, pi, p, afi, SAFI_UNICAST, 0);
		return;
	}

	bgp_evpn_advertise_type5_route(bgp_vrf, pi, p, &tmp_attr, afi, SAFI_UNICAST, 0);
	bgp_attr_extra_discard(&tmp_attr);
}

void bgp_evpn_reoriginate_vpn_route(struct bgp *bgp_vrf, afi_t afi, struct bgp_dest *dest,
				    struct bgp_path_info *new_select,
				    struct bgp_path_info *old_select)
{
	const struct prefix *p = bgp_dest_get_prefix(dest);
	struct bgp *bgp_evpn = bgp_get_evpn();

	if (!bgp_evpn ||
	    !CHECK_FLAG(bgp_evpn->evpn_reoriginate_flags[afi], BGP_EVPN_REORIGINATE_VPN))
		return;

	if (old_select && old_select != new_select && bgp_evpn_path_is_reoriginable(old_select))
		bgp_evpn_withdraw_type5_route(bgp_vrf, old_select, p, afi, SAFI_UNICAST, 0);

	if (!new_select || !bgp_evpn_path_is_reoriginable(new_select))
		return;

	if (!bgp_evpn_reoriginate_vpn_active(bgp_vrf, afi) || bgp_path_suppressed(new_select))
		bgp_evpn_withdraw_type5_route(bgp_vrf, new_select, p, afi, SAFI_UNICAST, 0);
	else
		bgp_evpn_reoriginate_vpn_advertise(bgp_evpn, bgp_vrf, dest, new_select, afi);
}

/* Advertise, or withdraw, the type-5 routes re-originated by a VRF */
void bgp_evpn_reoriginate_vpn_routes(struct bgp *bgp_vrf, afi_t afi, bool withdraw)
{
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	if (!bgp_evpn ||
	    !CHECK_FLAG(bgp_evpn->evpn_reoriginate_flags[afi], BGP_EVPN_REORIGINATE_VPN))
		return;

	if (bgp_vrf->inst_type != BGP_INSTANCE_TYPE_VRF || bgp_vrf->l3vni ||
	    !bgp_vrf->rib[afi][SAFI_UNICAST])
		return;

	if (!withdraw && !bgp_evpn_reoriginate_vpn_active(bgp_vrf, afi))
		withdraw = true;

	for (dest = bgp_table_top(bgp_vrf->rib[afi][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!bgp_evpn_path_is_reoriginable(pi))
				continue;

			if (withdraw)
				bgp_evpn_withdraw_type5_route(bgp_vrf, pi,
							      bgp_dest_get_prefix(dest), afi,
							      SAFI_UNICAST, 0);
			else if (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED) &&
				 !bgp_path_suppressed(pi))
				bgp_evpn_reoriginate_vpn_advertise(bgp_evpn, bgp_vrf, dest, pi,
								   afi);
		}
	}
}

/* Advertise again the type-5 routes re-originated by all VRFs */
void bgp_evpn_reoriginate_vpn_routes_refresh(afi_t afi)
{
	struct listnode *node;
	struct bgp *bgp_vrf;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf))
		bgp_evpn_reoriginate_vpn_routes(bgp_vrf, afi, false);
}

/* Advertise, or withdraw, the VPN routes re-originated by a VRF from its
 * paths imported from EVPN.
 */
static void bgp_evpn_reoriginate_evpn_routes(struct bgp *bgp_vpn, struct bgp *bgp_vrf, afi_t afi,
					     bool withdraw)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	if (bgp_vrf->inst_type != BGP_INSTANCE_TYPE_VRF || !bgp_vrf->rib[afi][SAFI_UNICAST])
		return;

	for (dest = bgp_table_top(bgp_vrf->rib[afi][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!bgp_evpn_path_is_imported_from_evpn_vpn(pi))
				continue;

			if (withdraw)
				vpn_leak_from_vrf_withdraw(bgp_vpn, bgp_vrf, pi);
			else
				vpn_leak_from_vrf_update(bgp_vpn, bgp_vrf, pi);
		}
	}
}

/* Advertise, or withdraw, the routes re-originated by a VRF, in both directions */
static void bgp_evpn_reoriginate_vrf_routes(struct bgp *bgp_vrf, afi_t afi, bool withdraw)
{
	struct bgp *bgp_vpn = bgp_get_default();

	bgp_evpn_reoriginate_vpn_routes(bgp_vrf, afi, withdraw);
	if (bgp_vpn)
		bgp_evpn_reoriginate_evpn_routes(bgp_vpn, bgp_vrf, afi, withdraw);
}

void bgp_evpn_reoriginate_vpn_routes_all(afi_t afi, bool withdraw)
{
	struct listnode *node;
	struct bgp *bgp_vrf;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf))
		bgp_evpn_reoriginate_vrf_routes(bgp_vrf, afi, withdraw);
}

/*
 * Compare Route Targets.
 */
int bgp_evpn_route_target_cmp(struct ecommunity *ecom1,
			      struct ecommunity *ecom2)
{
	if (ecom1 && !ecom2)
		return -1;

	if (!ecom1 && ecom2)
		return 1;

	if (!ecom1 && !ecom2)
		return 0;

	if (ecom1->str && !ecom2->str)
		return -1;

	if (!ecom1->str && ecom2->str)
		return 1;

	if (!ecom1->str && !ecom2->str)
		return 0;

	return strcmp(ecom1->str, ecom2->str);
}

void bgp_evpn_xxport_delete_ecomm(void *val)
{
	struct ecommunity *ecomm = val;
	ecommunity_free(&ecomm);
}

static void bgp_evpn_get_rmac_nexthop(struct bgpevpn *vpn,
				      const struct prefix_evpn *p,
				      struct attr *attr, uint8_t flags)
{
	struct bgp *bgp_vrf = vpn->bgp_vrf;

	bgp_attr_set_rmac(attr, &(struct ethaddr){ 0 });
	if (!bgp_vrf)
		return;

	if (p->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return;

	/* Copy sys (pip) RMAC and PIP IP as nexthop
	 * in case of route is self MAC-IP,
	 * advertise-pip and advertise-svi-ip features
	 * are enabled.
	 * Otherwise, for all host MAC-IP route's
	 * copy anycast RMAC.
	 */
	if (CHECK_FLAG(flags, BGP_EVPN_MACIP_TYPE_SVI_IP) && bgp_vrf->evpn_info->advertise_pip &&
	    bgp_vrf->evpn_info->is_anycast_mac &&
	    bgp_evpn_pip_ip_usable(bgp_vrf, &vpn->originator_ip)) {
		/* copy sys rmac and the system IP of the VTEP-IP family */
		bgp_attr_set_rmac(attr, &bgp_vrf->evpn_info->pip_rmac);
		bgp_evpn_vtep_ip_to_attr_nh(&bgp_vrf->evpn_info->pip_ip, attr);
	} else
		bgp_attr_set_rmac(attr, &bgp_vrf->rmac);
}

/*
 * Derive RD and RT for a VNI automatically. Invoked at the time of
 * creation of a VNI.
 */
static void derive_rd_rt_for_vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	bgp_evpn_derive_auto_rd(bgp, vpn);
	bgp_evpn_derive_auto_rt_import(bgp, vpn);
	bgp_evpn_derive_auto_rt_export(bgp, vpn);
}

/*
 * Convert nexthop (remote VTEP IP) into an IPv6 address.
 */
static void evpn_convert_nexthop_to_ipv6(struct attr *attr)
{
	if (BGP_ATTR_NEXTHOP_AFI_IP6(attr))
		return;
	ipv4_to_ipv4_mapped_ipv6(&attr->mp_nexthop_global, attr->nexthop);
	attr->mp_nexthop_len = IPV6_MAX_BYTELEN;
}

/*
 * Wrapper for node get in global table.
 */
struct bgp_dest *bgp_evpn_global_node_get(struct bgp_table *table, afi_t afi,
					  safi_t safi,
					  const struct prefix_evpn *evp,
					  struct prefix_rd *prd,
					  const struct bgp_path_info *local_pi)
{
	struct prefix_evpn global_p = {};

	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE) {
		/* prefix in the global table doesn't include the VTEP-IP so
		 * we need to create a different copy of the prefix
		 */
		evpn_type1_prefix_global_copy(&global_p, evp);
		evp = &global_p;
	} else if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE &&
		   local_pi) {
		/*
		 * prefix in the global table needs MAC/IP, ensure they are
		 * present, using one's from local table's path_info.
		 */
		if (is_evpn_prefix_ipaddr_none(evp)) {
			/* VNI MAC -> Global */
			evpn_type2_prefix_global_copy(
				&global_p, evp, NULL /* mac */,
				evpn_type2_path_info_get_ip(local_pi));
		} else {
			/* VNI IP -> Global */
			evpn_type2_prefix_global_copy(
				&global_p, evp,
				evpn_type2_path_info_get_mac(local_pi),
				NULL /* ip */);
		}

		evp = &global_p;
	}
	return bgp_afi_node_get(table, afi, safi, (struct prefix *)evp, prd);
}

/*
 * Wrapper for node lookup in global table.
 */
struct bgp_dest *bgp_evpn_global_node_lookup(
	struct bgp_table *table, safi_t safi, const struct prefix_evpn *evp,
	struct prefix_rd *prd, const struct bgp_path_info *local_pi)
{
	struct prefix_evpn global_p = {};

	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE) {
		/* prefix in the global table doesn't include the VTEP-IP so
		 * we need to create a different copy of the prefix
		 */
		evpn_type1_prefix_global_copy(&global_p, evp);
		evp = &global_p;
	} else if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE &&
		   local_pi) {
		/*
		 * prefix in the global table needs MAC/IP, ensure they are
		 * present, using one's from local table's path_info.
		 */
		if (is_evpn_prefix_ipaddr_none(evp)) {
			/* VNI MAC -> Global */
			evpn_type2_prefix_global_copy(
				&global_p, evp, NULL /* mac */,
				evpn_type2_path_info_get_ip(local_pi));
		} else {
			/* VNI IP -> Global */
			evpn_type2_prefix_global_copy(
				&global_p, evp,
				evpn_type2_path_info_get_mac(local_pi),
				NULL /* ip */);
		}

		evp = &global_p;
	}
	return bgp_safi_node_lookup(table, safi, (struct prefix *)evp, prd);
}

/*
 * Wrapper for node get in VNI IP table.
 */
struct bgp_dest *bgp_evpn_vni_ip_node_get(struct bgp_table *const table,
					  const struct prefix_evpn *evp,
					  const struct bgp_path_info *parent_pi)
{
	struct prefix_evpn vni_p = {};

	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE && parent_pi) {
		/* prefix in the global table doesn't include the VTEP-IP so
		 * we need to create a different copy for the VNI
		 */
		evpn_type1_prefix_vni_ip_copy(&vni_p, evp, parent_pi->attr);
		evp = &vni_p;
	} else if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		/* Only MAC-IP should go into this table, not mac-only */
		assert(is_evpn_prefix_ipaddr_none(evp) == false);

		/*
		 * prefix in the vni IP table doesn't include MAC so
		 * we need to create a different copy of the prefix.
		 */
		evpn_type2_prefix_vni_ip_copy(&vni_p, evp);
		evp = &vni_p;
	}
	return bgp_node_get(table, (struct prefix *)evp);
}

/*
 * Wrapper for node lookup in VNI IP table.
 */
struct bgp_dest *
bgp_evpn_vni_ip_node_lookup(const struct bgp_table *const table,
			    const struct prefix_evpn *evp,
			    const struct bgp_path_info *parent_pi)
{
	struct prefix_evpn vni_p = {};

	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE && parent_pi) {
		/* prefix in the global table doesn't include the VTEP-IP so
		 * we need to create a different copy for the VNI
		 */
		evpn_type1_prefix_vni_ip_copy(&vni_p, evp, parent_pi->attr);
		evp = &vni_p;
	} else if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		/* Only MAC-IP should go into this table, not mac-only */
		assert(is_evpn_prefix_ipaddr_none(evp) == false);

		/*
		 * prefix in the vni IP table doesn't include MAC so
		 * we need to create a different copy of the prefix.
		 */
		evpn_type2_prefix_vni_ip_copy(&vni_p, evp);
		evp = &vni_p;
	}
	return bgp_node_lookup(table, (struct prefix *)evp);
}

/*
 * Wrapper for node get in VNI MAC table.
 */
struct bgp_dest *
bgp_evpn_vni_mac_node_get(struct bgp_table *const table,
			  const struct prefix_evpn *evp,
			  const struct bgp_path_info *parent_pi)
{
	struct prefix_evpn vni_p = {};

	/* Only type-2 should ever go into this table */
	assert(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE);

	/*
	 * prefix in the vni MAC table doesn't include IP so
	 * we need to create a different copy of the prefix.
	 */
	evpn_type2_prefix_vni_mac_copy(&vni_p, evp);
	evp = &vni_p;
	return bgp_node_get(table, (struct prefix *)evp);
}

/*
 * Wrapper for node lookup in VNI MAC table.
 */
struct bgp_dest *
bgp_evpn_vni_mac_node_lookup(const struct bgp_table *const table,
			     const struct prefix_evpn *evp,
			     const struct bgp_path_info *parent_pi)
{
	struct prefix_evpn vni_p = {};

	/* Only type-2 should ever go into this table */
	assert(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE);

	/*
	 * prefix in the vni MAC table doesn't include IP so
	 * we need to create a different copy of the prefix.
	 */
	evpn_type2_prefix_vni_mac_copy(&vni_p, evp);
	evp = &vni_p;
	return bgp_node_lookup(table, (struct prefix *)evp);
}

/*
 * Wrapper for node get in both VNI tables.
 */
struct bgp_dest *bgp_evpn_vni_node_get(struct bgpevpn *vpn,
				       const struct prefix_evpn *p,
				       const struct bgp_path_info *parent_pi)
{
	if ((p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) &&
	    (is_evpn_prefix_ipaddr_none(p) == true))
		return bgp_evpn_vni_mac_node_get(vpn->mac_table, p, parent_pi);

	return bgp_evpn_vni_ip_node_get(vpn->ip_table, p, parent_pi);
}

/*
 * Wrapper for node lookup in both VNI tables.
 */
struct bgp_dest *bgp_evpn_vni_node_lookup(const struct bgpevpn *vpn,
					  const struct prefix_evpn *p,
					  const struct bgp_path_info *parent_pi)
{
	if ((p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) &&
	    (is_evpn_prefix_ipaddr_none(p) == true))
		return bgp_evpn_vni_mac_node_lookup(vpn->mac_table, p,
						    parent_pi);

	return bgp_evpn_vni_ip_node_lookup(vpn->ip_table, p, parent_pi);
}

/*
 * Add (update) or delete MACIP from zebra.
 */
static enum zclient_send_status
bgp_zebra_send_remote_macip(struct bgp *bgp, struct bgpevpn *vpn, const struct prefix_evpn *p,
			    const struct ethaddr *mac, struct ipaddr *remote_vtep_ip, int add,
			    uint8_t flags, uint32_t seq, const esi_t *esi,
			    const struct in6_addr *srv6_sid)
{
	struct stream *s;
	uint16_t ipa_len;
	static struct ipaddr zero_remote_vtep_ip = { .ipa_type = IPADDR_V4, .ipaddr_v4 = { INADDR_ANY } };
	bool esi_valid;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: No zclient or zclient->sock exists",
				   __func__);
		return ZCLIENT_SEND_SUCCESS;
	}

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: No zebra instance to talk to, not installing remote macip",
				__func__);
		return ZCLIENT_SEND_SUCCESS;
	}

	if (!esi)
		esi = zero_esi;
	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(
		s, add ? ZEBRA_REMOTE_MACIP_ADD : ZEBRA_REMOTE_MACIP_DEL,
		bgp->vrf_id);
	stream_putl(s, vpn->vni);

	if (mac) /* Mac Addr */
		stream_put(s, &mac->octet, ETH_ALEN);
	else
		stream_put(s, &p->prefix.macip_addr.mac.octet, ETH_ALEN);

	/* IP address length and IP address, if any. */
	if (is_evpn_prefix_ipaddr_none(p))
		stream_putw(s, 0);
	else {
		ipa_len = is_evpn_prefix_ipaddr_v4(p) ? IPV4_MAX_BYTELEN
						      : IPV6_MAX_BYTELEN;
		stream_putw(s, ipa_len);
		stream_put(s, &p->prefix.macip_addr.ip.ip.addr, ipa_len);
	}
	/* If the ESI is valid that becomes the nexthop; tape out the
	 * VTEP-IP for that case
	 */
	if (bgp_evpn_is_esi_valid(esi)) {
		esi_valid = true;
		stream_put_ipaddr(s, &zero_remote_vtep_ip);
	} else {
		esi_valid = false;
		stream_put_ipaddr(s, remote_vtep_ip);
	}

	/* TX flags - MAC sticky status and/or gateway mac */
	/* Also TX the sequence number of the best route. */
	if (add) {
		stream_putc(s, flags);
		stream_putl(s, seq);
		stream_put(s, esi, sizeof(esi_t));

		/*
		 * Optional SRv6 SID: 1-byte presence flag + 16-byte SID + 4-byte oif.
		 * Zebra uses the oif (l2dev interface index) to set IPv6 NDA_DST
		 * in the bridge FDB entry and to determine the seg6local action
		 * interface for SRv6 L2 service routes.
		 */
		if (srv6_sid && !sid_zero_ipv6(srv6_sid)) {
			stream_putc(s, 1);
			stream_put(s, srv6_sid, IPV6_MAX_BYTELEN);
			/* Include the DT2U interface oif for proper seg6local installation */
			uint32_t dt2u_oif = vpn ? vpn->srv6_dt2u_oif : 0;

			stream_putl(s, dt2u_oif);
		} else {
			stream_putc(s, 0);
		}
	}

	stream_putw_at(s, 0, stream_get_endp(s));

	if (bgp_debug_zebra(NULL)) {
		char esi_buf[ESI_STR_LEN];

		if (esi_valid)
			esi_to_str(esi, esi_buf, sizeof(esi_buf));
		else
			snprintf(esi_buf, sizeof(esi_buf), "-");
		zlog_debug(
			"Tx %s MACIP, VNI %u MAC %pEA IP %pIA flags 0x%x seq %u remote VTEP %pIA esi %s",
			add ? "ADD" : "DEL", (vpn ? vpn->vni : 0),
			(mac ? mac : &p->prefix.macip_addr.mac),
			&p->prefix.macip_addr.ip, flags, seq, remote_vtep_ip,
			esi_buf);
	}

	frrtrace(5, frr_bgp, evpn_mac_ip_zsend, add, vpn, p, remote_vtep_ip,
		 esi);

	return zclient_send_message(bgp_zclient);
}

/*
 * Add (update) or delete remote VTEP from zebra.
 */
static enum zclient_send_status bgp_zebra_send_remote_vtep(struct bgp *bgp, struct bgpevpn *vpn,
							   const struct prefix_evpn *p,
							   int flood_control, int add,
							   const struct in6_addr *bum_sid)
{
	struct stream *s;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: No zclient or zclient->sock exists",
				   __func__);
		return ZCLIENT_SEND_SUCCESS;
	}

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug(
				"%s: No zebra instance to talk to, not installing remote vtep",
				__func__);
		return ZCLIENT_SEND_SUCCESS;
	}

	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(
		s, add ? ZEBRA_REMOTE_VTEP_ADD : ZEBRA_REMOTE_VTEP_DEL,
		bgp->vrf_id);
	stream_putl(s, vpn ? vpn->vni : 0);
	stream_put_ipaddr(s, &p->prefix.imet_addr.ip);
	stream_putl(s, flood_control);

	/*
	 * Backward-compatible tail extension: optional SRv6 BUM SID.
	 * Wire format (after flood_control):
	 *     uint8_t  have_bum_sid     (0 or 1)
	 *     struct in6_addr  bum_sid  (only when have_bum_sid == 1)
	 *     uint32_t  srv6_dt2m_oif   (only when have_bum_sid == 1 and oif != 0)
	 *
	 * IMPORTANT: only the ADD path carries this tail. The ADD decoder
	 * (zebra_vxlan_remote_vtep_add_zapi) reads and length-accounts for it,
	 * but the DEL decoder (zebra_vxlan_remote_vtep_del_zapi) does NOT - it
	 * loops `while (l < hdr->length)` counting only vni+ipaddr+flood_control.
	 * Appending any trailing byte on DEL inflates hdr->length past that
	 * accounting, triggering a bogus second loop iteration that reads off
	 * the end of the stream and crashes zebra. So emit the tail on ADD only.
	 */
	if (add) {
		if (bum_sid && !IN6_IS_ADDR_UNSPECIFIED(bum_sid)) {
			stream_putc(s, 1);
			stream_put(s, bum_sid, sizeof(struct in6_addr));
			/* Include the DT2M interface oif for proper seg6local installation */
			uint32_t dt2m_oif = vpn ? vpn->srv6_dt2m_oif : 0;

			stream_putl(s, dt2m_oif);
		} else {
			stream_putc(s, 0);
		}
	}

	stream_putw_at(s, 0, stream_get_endp(s));

	if (bgp_debug_zebra(NULL))
		zlog_debug("Tx %s Remote VTEP, VNI %u (flood control %d) remote VTEP %pIA",
			   add ? "ADD" : "DEL", (vpn ? vpn->vni : 0), flood_control,
			   &p->prefix.imet_addr.ip);

	frrtrace(3, frr_bgp, evpn_bum_vtep_zsend, add, vpn, p);

	return zclient_send_message(bgp_zclient);
}

/*
 * Build extended communities for EVPN prefix route.
 */
static void build_evpn_type5_route_extcomm(struct bgp *bgp_vrf, struct attr *attr,
					   bgp_encap_types tnl_type)
{
	struct ecommunity_val eval_tmp;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct ecommunity *old_ecom;
	struct ecommunity *ecom;

	/* Build the extended community locally, starting from the attribute's
	 * existing one (if any); the encap community is the first addition.
	 */
	if (bgp_attr_get_ecommunity(attr)) {
		old_ecom = bgp_attr_get_ecommunity(attr);
		ecom = ecommunity_dup(old_ecom);
		if (!old_ecom->refcnt)
			ecommunity_free(&old_ecom);
	} else
		ecom = ecommunity_new();

	/* Encap. Only for VXLAN-encapsulated VRFs - an SRv6-backed VRF's
	 * actual encapsulation is signalled by the Prefix-SID L3 Service
	 * TLV (attached by the caller), not this community. Tagging an
	 * SRv6 Type-5 route VXLAN here contradicts that TLV - a receiver
	 * that trusts the encap community (e.g. Cisco IOS-XR CEF) gets a
	 * contradictory signal and can fail to resolve the route into a
	 * forwarding adjacency. Mirrors the equivalent fix already applied
	 * to the Type-2/Type-3 builder, build_evpn_route_extcomm(), which
	 * guards on !is_vpn_srv6(vpn) for the same reason.
	 */
	if (tnl_type == BGP_ENCAP_TYPE_VXLAN && !is_srv6_vrf_live(bgp_vrf)) {
		encode_encap_extcomm(tnl_type, &eval_tmp);
		ecommunity_append_val_unchecked(ecom, &eval_tmp);
		attr->encap_tunneltype = tnl_type;
	}

	/* Add the export RTs for L3VNI/VRF (the effective export list is
	 * sorted and duplicate free)
	 */
	frr_each (bgp_evpn_effective_fq_rt_slu, &bgp_vrf->effective_fq_export_rts, fq_rt)
		ecommunity_append_val_unchecked(ecom, &fq_rt->ecom_val);

	/* add the router mac extended community */
	if (!is_zero_mac(bgp_attr_get_rmac(attr))) {
		encode_rmac_extcomm(&eval_tmp, bgp_attr_get_rmac(attr));
		ecommunity_add_val(ecom, &eval_tmp, true, true);
	}

	/* Attach the extended community last: bgp_attr_set_ecommunity()
	 * derives the EXT_COMMUNITIES attribute flag from the community size,
	 * so it must see the fully built (non-empty) community.
	 */
	bgp_attr_set_ecommunity(attr, ecom);
}

/*
 * Build extended communities for EVPN route.
 * This function is applicable for type-2 and type-3 routes. The layer-2 RT
 * and ENCAP extended communities are applicable for all routes.
 * The default gateway extended community and MAC mobility (sticky) extended
 * community are added as needed based on passed settings - only for type-2
 * routes. Likewise, the layer-3 RT and Router MAC extended communities are
 * added, if present, based on passed settings - only for non-link-local
 * type-2 routes.
 */
static void build_evpn_route_extcomm(struct bgpevpn *vpn, struct attr *attr, int add_l3_ecomm,
				     struct ecommunity *macvrf_soo)
{
	struct ecommunity_val eval_tmp;
	bool proxy;

	bgp_encap_types tnl_type;
	struct ecommunity *ecom;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_effective_fq_rt_slu_head *vrf_export_rtl = NULL;
	uint32_t seqnum;

	ecom = ecommunity_new();

	/* Encap. This is the first community; the ones below extend it.
	 * Only for VXLAN-encapsulated VNIs - an SRv6-backed VNI's actual
	 * encapsulation is signalled by the Prefix-SID L2 Service TLV
	 * (attached above, in update_evpn_route()), not this community.
	 * Tagging an SRv6 route VXLAN here contradicts that TLV; mirrors
	 * the `add_l3_ecomm && !is_vpn_srv6(vpn)` guard on the RMAC
	 * community below, which already handles this correctly.
	 */
	if (!is_vpn_srv6(vpn)) {
		tnl_type = BGP_ENCAP_TYPE_VXLAN;
		encode_encap_extcomm(tnl_type, &eval_tmp);
		ecommunity_append_val_unchecked(ecom, &eval_tmp);
		attr->encap_tunneltype = tnl_type;
	}

	/* Add the export RTs for L2VNI (the effective export list is
	 * sorted and duplicate free)
	 */
	frr_each (bgp_evpn_effective_fq_rt_slu, &vpn->effective_fq_export_rts, fq_rt)
		ecommunity_append_val_unchecked(ecom, &fq_rt->ecom_val);

	/* Add the export RTs for L3VNI if told to - caller determines
	 * when this should be done.
	 */
	if (add_l3_ecomm) {
		vrf_export_rtl = bgpevpn_get_vrf_export_rtl(vpn);
		if (vrf_export_rtl)
			frr_each (bgp_evpn_effective_fq_rt_slu, vrf_export_rtl, fq_rt)
				ecommunity_append_val_unchecked(ecom, &fq_rt->ecom_val);
	}

	/* Add MAC mobility (sticky) if needed. */
	if (CHECK_FLAG(bgp_attr_get_evpn_flags(attr), ATTR_EVPN_FLAG_STICKY)) {
		seqnum = 0;
		encode_mac_mobility_extcomm(1, seqnum, &eval_tmp);
		ecommunity_append_val_unchecked(ecom, &eval_tmp);
	}

	/* Add RMAC, if told to.
	 * RMAC exists so a remote VXLAN PE can resolve L3 reachability via a
	 * shared Router MAC + ARP/ND suppression; SRv6 does L3 resolution via
	 * the End.DT4/DT6 SID (attr->srv6_l3service) instead, so the RMAC EC
	 * is meaningless there - and since SRv6 codepaths never populate
	 * attr->rmac, it would otherwise show up as an all-zero MAC.
	 */
	if (add_l3_ecomm && !is_vpn_srv6(vpn)) {
		encode_rmac_extcomm(&eval_tmp, bgp_attr_get_rmac(attr));
		ecommunity_add_val(ecom, &eval_tmp, true, true);
	}

	/* Add default gateway, if needed. */
	if (CHECK_FLAG(bgp_attr_get_evpn_flags(attr), ATTR_EVPN_FLAG_DEFAULT_GW)) {
		encode_default_gw_extcomm(&eval_tmp);
		ecommunity_append_val_unchecked(ecom, &eval_tmp);
	}

	proxy = !!(bgp_attr_get_es_flags(attr) & ATTR_ES_PROXY_ADVERT);
	if (CHECK_FLAG(bgp_attr_get_evpn_flags(attr), ATTR_EVPN_FLAG_ROUTER) || proxy) {
		encode_na_flag_extcomm(&eval_tmp,
				       CHECK_FLAG(bgp_attr_get_evpn_flags(attr),
						  ATTR_EVPN_FLAG_ROUTER),
				       proxy);
		ecommunity_append_val_unchecked(ecom, &eval_tmp);
	}

	/* Add MAC-VRF SoO, if configured */
	if (macvrf_soo)
		ecommunity_merge(ecom, macvrf_soo);

	/* Attach the extended community last: bgp_attr_set_ecommunity()
	 * derives the EXT_COMMUNITIES attribute flag from the community size,
	 * so it must see the fully built (non-empty) community.
	 */
	bgp_attr_set_ecommunity(attr, ecom);
}

/*
 * Add MAC mobility extended community to attribute.
 */
static void add_mac_mobility_to_attr(uint32_t seq_num, struct attr *attr)
{
	struct ecommunity ecom_tmp;
	struct ecommunity_val eval;
	uint8_t *ecom_val_ptr;
	uint32_t i;
	uint8_t *pnt;
	int type = 0;
	int sub_type = 0;
	struct ecommunity *ecomm = bgp_attr_get_ecommunity(attr);

	/* MM carries the sticky flag and the seq in one community (RFC 7432 7.7) */
	encode_mac_mobility_extcomm(!!CHECK_FLAG(bgp_attr_get_evpn_flags(attr),
						 ATTR_EVPN_FLAG_STICKY),
				    seq_num, &eval);

	/* Find current MM ecommunity */
	ecom_val_ptr = NULL;

	if (ecomm) {
		for (i = 0; i < ecomm->size; i++) {
			pnt = ecomm->val + (i * ecomm->unit_size);
			type = *pnt++;
			sub_type = *pnt++;

			if (type == ECOMMUNITY_ENCODE_EVPN
			    && sub_type
				       == ECOMMUNITY_EVPN_SUBTYPE_MACMOBILITY) {
				ecom_val_ptr =
					(ecomm->val + (i * ecomm->unit_size));
				break;
			}
		}
	}

	/* Update the existing MM ecommunity */
	if (ecom_val_ptr) {
		memcpy(ecom_val_ptr, eval.val, sizeof(char) * ecomm->unit_size);
	}
	/* Add MM to existing */
	else {
		memset(&ecom_tmp, 0, sizeof(ecom_tmp));
		ecom_tmp.size = 1;
		ecom_tmp.unit_size = ECOMMUNITY_SIZE;
		ecom_tmp.val = (uint8_t *)eval.val;

		if (ecomm)
			bgp_attr_set_ecommunity(
				attr, ecommunity_merge(ecomm, &ecom_tmp));
		else
			bgp_attr_set_ecommunity(attr,
						ecommunity_dup(&ecom_tmp));
	}
}

/*
 * Real SID of a received L2VNI DT2U/DT2M route.
 *
 * With SRv6 SID transposition (RFC 9252) a peer leaves the function bits
 * out of the SID address and carries them in the route's label instead
 * (e.g. IOS-XR: len 16, offset 48) - using svc->sid as-is then gives the
 * bare locator, and installing that decodes/encapsulates to the wrong
 * place. Same mechanism as the L3VPN paths (bgp_nht.c, bgp_zebra.c) and
 * bgp_evpn_vpws.c's remote-EAD handler; FRR's own DT2U/DT2M senders
 * always use transposition_len=0 (see update_evpn_route()), so this only
 * matters against a peer that actually transposes.
 */
static void evpn_l2vni_remote_sid(const struct bgp_attr_srv6_service *svc,
				  struct bgp_path_info *pi, struct in6_addr *sid)
{
	mpls_label_t label = (pi->extra && pi->extra->labels && pi->extra->labels->num_labels)
				     ? pi->extra->labels->label[0]
				     : MPLS_INVALID_LABEL;

	*sid = svc->sid;
	if (!svc->transposition_len)
		return;

	if (label == MPLS_INVALID_LABEL) {
		zlog_warn("EVPN: SID %pI6 uses transposition (len %u offset %u) but the path has no label, using it as received",
			  &svc->sid, svc->transposition_len, svc->transposition_offset);
		return;
	}

	transpose_sid(sid, decode_label(&label), svc->transposition_offset, svc->transposition_len,
		      BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL);
}

/* Install EVPN route into zebra. */
enum zclient_send_status evpn_zebra_install(struct bgp *bgp, struct bgpevpn *vpn,
					    const struct prefix_evpn *p,
					    struct bgp_path_info *pi)
{
	uint8_t flags;
	int flood_control = VXLAN_FLOOD_DISABLED;
	uint32_t seq;
	enum zclient_send_status ret = ZCLIENT_SEND_SUCCESS;
	struct ipaddr vtep_ip = { .ipa_type = IPADDR_V4, .ipaddr_v4 = { INADDR_ANY } };

	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		flags = 0;

		if (pi->sub_type == BGP_ROUTE_IMPORTED) {
			if (CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr), ATTR_EVPN_FLAG_STICKY))
				SET_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY);
			if (CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr),
				       ATTR_EVPN_FLAG_DEFAULT_GW))
				SET_FLAG(flags, ZEBRA_MACIP_TYPE_GW);
			if (is_evpn_prefix_ipaddr_v6(p) &&
			    CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr), ATTR_EVPN_FLAG_ROUTER))
				SET_FLAG(flags, ZEBRA_MACIP_TYPE_ROUTER_FLAG);

			seq = bgp_attr_get_mm_seqnum(pi->attr);
			/* If local ES notify zebra that this is a sync path.
			 * ES is non-local while in LACP Bypass.
			 */
			if (bgp_evpn_attr_is_local_es(pi->attr)) {
				SET_FLAG(flags, ZEBRA_MACIP_TYPE_SYNC_PATH);
				if (bgp_evpn_attr_is_proxy(pi->attr))
					SET_FLAG(flags,
						ZEBRA_MACIP_TYPE_PROXY_ADVERT);
			}
		} else {
			if (!bgp_evpn_attr_is_sync(pi->attr))
				return 0;

			/* If local ES notify zebra that this is a sync path.
			 * ES is non-local while in LACP Bypass.
			 */
			if (bgp_evpn_attr_is_local_es(pi->attr)) {
				/* if a local path is being turned around and
				 * sent to zebra it is because it is a sync path
				 * on a local ES
				 */
				SET_FLAG(flags, ZEBRA_MACIP_TYPE_SYNC_PATH);
				/* supply the highest peer seq number to zebra
				 * for MM seq syncing
				 */
				seq = bgp_evpn_attr_get_sync_seq(pi->attr);
				/* if any of the paths from the peer have the
				 * ROUTER flag set install the local entry as a
				 * router entry
				 */
				if (is_evpn_prefix_ipaddr_v6(p) &&
				    CHECK_FLAG(bgp_attr_get_es_flags(pi->attr),
					       ATTR_ES_PEER_ROUTER))
					SET_FLAG(flags, ZEBRA_MACIP_TYPE_ROUTER_FLAG);

				if (!CHECK_FLAG(bgp_attr_get_es_flags(pi->attr),
						ATTR_ES_PEER_ACTIVE))
					SET_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT);
			} else
				seq = bgp_attr_get_mm_seqnum(pi->attr);
		}

		uint8_t nhfamily = NEXTHOP_FAMILY(pi->attr->mp_nexthop_len);

		switch (nhfamily) {
		case AF_INET:
			ipaddr_set_v4(&vtep_ip, pi->attr->mp_nexthop_global_in);
			break;
		case AF_INET6:
			ipaddr_set_v6(&vtep_ip, &pi->attr->mp_nexthop_global);
			break;
		}

		{
			struct in6_addr dt2u_sid;
			struct bgp_attr_srv6_service *svc = bgp_attr_get_srv6_l2service(pi->attr);

			if (svc)
				evpn_l2vni_remote_sid(svc, pi, &dt2u_sid);

			ret = bgp_zebra_send_remote_macip(bgp, vpn, p,
							  (is_evpn_prefix_ipaddr_none(p)
								   ? NULL /* MAC update */
								   : evpn_type2_path_info_get_mac(
									     pi) /* MAC-IP update */),
							  &vtep_ip, 1, flags, seq,
							  bgp_evpn_attr_get_esi(pi->attr),
							  svc ? &dt2u_sid : NULL);
		}
	} else if (p->prefix.route_type == BGP_EVPN_AD_ROUTE) {
		ret = bgp_evpn_remote_es_evi_add(bgp, vpn, p, pi);
	} else {
		/*
		 * BGP_EVPN_IMET_ROUTE (Type-3): if it carries an SRv6 L2
		 * service TLV (the BUM/DT2M SID), reconstruct that SID and
		 * reuse it as the BUM-flood target passed to zebra below.
		 */
		struct bgp_attr_srv6_service *svc = bgp_attr_get_srv6_l2service(pi->attr);
		struct in6_addr dt2m_sid;
		const struct in6_addr *bum_sid = NULL;

		if (svc) {
			evpn_l2vni_remote_sid(svc, pi, &dt2m_sid);

			/*
			 * Only advertise this as a BUM-flood target for the
			 * DT2M/uDT2M behaviours. Both codepoints must be
			 * accepted: a remote peer running in legacy SRv6 mode
			 * advertises End.DT2M (0x0018) while a peer running in
			 * uSID mode advertises uDT2M (0x0044); checking only
			 * for End.DT2M would silently drop the BUM SID when
			 * the remote peer migrates to uSID.
			 */
			if (svc->endpoint_behavior == SRV6_ENDPOINT_BEHAVIOR_END_DT2M ||
			    svc->endpoint_behavior == SRV6_ENDPOINT_BEHAVIOR_UDT2M)
				bum_sid = &dt2m_sid;
		}

		switch (bgp_attr_get_pmsi_tnl_type(pi->attr)) {
		case PMSI_TNLTYPE_INGR_REPL:
			flood_control = VXLAN_FLOOD_HEAD_END_REPL;
			break;

		case PMSI_TNLTYPE_PIM_SM:
			flood_control = VXLAN_FLOOD_PIM_SM;
			break;

		case PMSI_TNLTYPE_NO_INFO:
		case PMSI_TNLTYPE_RSVP_TE_P2MP:
		case PMSI_TNLTYPE_MLDP_P2MP:
		case PMSI_TNLTYPE_PIM_SSM:
		case PMSI_TNLTYPE_PIM_BIDIR:
		case PMSI_TNLTYPE_MLDP_MP2MP:
			flood_control = VXLAN_FLOOD_DISABLED;
			break;
		}

		ret = bgp_zebra_send_remote_vtep(bgp, vpn, p, flood_control, 1, bum_sid);
	}

	return ret;
}

/* Uninstall EVPN route from zebra. */
enum zclient_send_status evpn_zebra_uninstall(struct bgp *bgp,
					      struct bgpevpn *vpn,
					      const struct prefix_evpn *p,
					      struct bgp_path_info *pi,
					      bool is_sync)
{
	enum zclient_send_status ret = ZCLIENT_SEND_SUCCESS;
	struct ipaddr vtep_ip;

	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		uint8_t nhfamily = NEXTHOP_FAMILY(pi->attr->mp_nexthop_len);

		switch (nhfamily) {
		case AF_INET:
			ipaddr_set_v4(&vtep_ip, pi->attr->mp_nexthop_global_in);
			break;
		case AF_INET6:
			ipaddr_set_v6(&vtep_ip, &pi->attr->mp_nexthop_global);
			break;
		}
	}

	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		ret = bgp_zebra_send_remote_macip(bgp, vpn, p,
						  (is_evpn_prefix_ipaddr_none(p)
							   ? NULL /* MAC update */
							   : evpn_type2_path_info_get_mac(
								     pi) /* MAC-IP update */),
						  (is_sync ? &zero_vtep_ip : &vtep_ip), 0, 0, 0,
						  NULL, NULL);
	} else if (p->prefix.route_type == BGP_EVPN_AD_ROUTE) {
		ret = bgp_evpn_remote_es_evi_del(bgp, vpn, p, pi);
	} else {
		ret = bgp_zebra_send_remote_vtep(bgp, vpn, p, VXLAN_FLOOD_DISABLED, 0, NULL);
	}

	return ret;
}

/*
 * Due to MAC mobility, the prior "local" best route has been supplanted
 * by a "remote" best route. The prior route has to be deleted and withdrawn
 * from peers.
 */
static void evpn_delete_old_local_route(struct bgp *bgp, struct bgpevpn *vpn,
					struct bgp_dest *dest,
					struct bgp_path_info *old_local,
					struct bgp_path_info *new_select)
{
	struct bgp_dest *global_dest;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT)) {
		char esi_buf[ESI_STR_LEN];
		char esi_buf2[ESI_STR_LEN];
		struct prefix_evpn *evp =
			(struct prefix_evpn *)bgp_dest_get_prefix(dest);

		zlog_debug("local path deleted %pFX es %s; new-path-es %s", evp,
			   esi_to_str(bgp_attr_get_esi(old_local->attr), esi_buf, sizeof(esi_buf)),
			   new_select ? esi_to_str(bgp_attr_get_esi(new_select->attr), esi_buf2,
						   sizeof(esi_buf2))
				      : "");
	}

	/* Locate route node in the global EVPN routing table. Note that
	 * this table is a 2-level tree (RD-level + Prefix-level) similar to
	 * L3VPN routes.
	 */
	global_dest = bgp_evpn_global_node_lookup(
		bgp->rib[afi][safi], safi,
		(const struct prefix_evpn *)bgp_dest_get_prefix(dest),
		&vpn->prd, old_local);
	if (global_dest) {
		/* Delete route entry in the global EVPN table. */
		pi = delete_evpn_route_entry(bgp, afi, safi, global_dest, NULL, 0);

		/* Schedule for processing - withdraws to peers happen from
		 * this table.
		 */
		if (pi)
			bgp_process(bgp, global_dest, pi, afi, safi);
		bgp_dest_unlock_node(global_dest);
	}

	/* Delete route entry in the VNI route table, caller to remove. */
	bgp_path_info_mark_for_delete(dest, old_local);
}

/*
 * Calculate the best path for an EVPN route. Install/update best path in zebra,
 * if appropriate.
 * Note: vpn is NULL for local EAD-ES routes.
 */
int evpn_route_select_install(struct bgp *bgp, struct bgpevpn *vpn,
			      struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_path_info *old_select, *new_select, *first;
	struct bgp_path_info_pair old_and_new;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	int ret = 0;

	/* If the flag BGP_NODE_SELECT_DEFER is set, do not add route to
	 * the workqueue
	 */
	if (CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER)) {
		if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART)) {
			struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

			zlog_debug("%s: SELECT_DEFER flag set for EVPN route (%s:%u:%u)%pBD, dest %p",
				   bgp->name_pretty, dv.name, dv.id, dv.table_id, dest, dest);
		}

		return ret;
	}

	first = bgp_dest_get_bgp_path_info(dest);
	SET_FLAG(pi->flags, BGP_PATH_UNSORTED);
	if (pi != first) {
		if (pi->next)
			pi->next->prev = pi->prev;
		if (pi->prev)
			pi->prev->next = pi->next;

		if (first)
			first->prev = pi;
		pi->next = first;
		pi->prev = NULL;
		bgp_dest_set_bgp_path_info(dest, pi);
	}

	/* Compute the best path. */
	bgp_best_selection(bgp, dest, &bgp->maxpaths[afi][safi], &old_and_new,
			   afi, safi);
	old_select = old_and_new.old;
	new_select = old_and_new.new;

	/* If the best path hasn't changed - see if there is still something to
	 * update to zebra RIB.
	 * Remote routes and SYNC route (i.e. local routes with
	 * SYNCED_FROM_PEER flag) need to updated to zebra on any attr
	 * change.
	 */
	if (old_select && old_select == new_select
	    && old_select->type == ZEBRA_ROUTE_BGP
	    && (old_select->sub_type == BGP_ROUTE_IMPORTED ||
			bgp_evpn_attr_is_sync(old_select->attr))
	    && !CHECK_FLAG(dest->flags, BGP_NODE_USER_CLEAR)
	    && !CHECK_FLAG(old_select->flags, BGP_PATH_ATTR_CHANGED)
	    && !bgp_addpath_is_addpath_used(&bgp->tx_addpath, afi, safi)) {
		if (bgp_zebra_has_route_changed(old_select)) {
			/* BP is disabled when  BGP instance is being deleted or
			 * GR is in progress.
			 */
			if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
			    CHECK_FLAG(bgp->gr_info[afi][safi].flags, BGP_GR_SKIP_BP)) {
				bgp_zebra_announce_cancel(dest);
				ret = evpn_zebra_install(bgp, vpn,
							 (const struct prefix_evpn *)
								 bgp_dest_get_prefix(dest),
							 old_select);
			} else {
				bgp_zebra_route_install(dest, old_select, bgp,
							true, vpn, false);
			}
		}

		UNSET_FLAG(old_select->flags, BGP_PATH_MULTIPATH_CHG);
		UNSET_FLAG(old_select->flags, BGP_PATH_LINK_BW_CHG);
		bgp_zebra_clear_route_change_flags(dest);
		return ret;
	}

	/* If the user did a "clear" this flag will be set */
	UNSET_FLAG(dest->flags, BGP_NODE_USER_CLEAR);

	/* bestpath has changed; update relevant fields and install or uninstall
	 * into the zebra RIB.
	 */
	if (old_select || new_select)
		bgp_bump_version(dest);

	if (old_select)
		bgp_path_info_unset_flag(dest, old_select, BGP_PATH_SELECTED);
	if (new_select) {
		bgp_path_info_set_flag(dest, new_select, BGP_PATH_SELECTED);
		bgp_path_info_unset_flag(dest, new_select,
					 BGP_PATH_ATTR_CHANGED);
		UNSET_FLAG(new_select->flags, BGP_PATH_MULTIPATH_CHG);
		UNSET_FLAG(new_select->flags, BGP_PATH_LINK_BW_CHG);
	}

	/* a local entry with the SYNC flag also results in a MAC-IP update
	 * to zebra
	 */
	if (new_select && new_select->type == ZEBRA_ROUTE_BGP
	    && (new_select->sub_type == BGP_ROUTE_IMPORTED ||
			bgp_evpn_attr_is_sync(new_select->attr))) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
		    CHECK_FLAG(bgp->gr_info[afi][safi].flags, BGP_GR_SKIP_BP)) {
			bgp_zebra_announce_cancel(dest);
			ret = evpn_zebra_install(bgp, vpn,
						 (const struct prefix_evpn *)bgp_dest_get_prefix(
							 dest),
						 new_select);
		} else {
			bgp_zebra_route_install(dest, new_select, bgp, true,
						vpn, false);
		}

		/* If an old best existed and it was a "local" route, the only
		 * reason
		 * it would be supplanted is due to MAC mobility procedures. So,
		 * we
		 * need to do an implicit delete and withdraw that route from
		 * peers.
		 */
		if (new_select->sub_type == BGP_ROUTE_IMPORTED &&
				old_select && old_select->peer == bgp->peer_self
				&& old_select->type == ZEBRA_ROUTE_BGP
				&& old_select->sub_type == BGP_ROUTE_STATIC
				&& vpn)
			evpn_delete_old_local_route(bgp, vpn, dest,
					old_select, new_select);
	} else {
		if (old_select && old_select->type == ZEBRA_ROUTE_BGP &&
		    old_select->sub_type == BGP_ROUTE_IMPORTED) {
			if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) ||
			    CHECK_FLAG(bgp->flags, BGP_FLAG_VNI_DOWN) ||
			    CHECK_FLAG(bgp->gr_info[afi][safi].flags, BGP_GR_SKIP_BP)) {
				bgp_zebra_announce_cancel(dest);
				ret = evpn_zebra_uninstall(bgp, vpn,
							   (const struct prefix_evpn *)
								   bgp_dest_get_prefix(dest),
							   old_select, false);
			} else {
				bgp_zebra_route_install(dest, old_select, bgp,
							false, vpn, false);
			}
		}
	}

	/* Clear any route change flags. */
	bgp_zebra_clear_route_change_flags(dest);

	/* Reap old select bgp_path_info, if it has been removed */
	if (old_select && CHECK_FLAG(old_select->flags, BGP_PATH_REMOVED))
		bgp_path_info_reap(dest, old_select);

	return ret;
}

static struct bgp_path_info *bgp_evpn_route_get_local_path(struct bgp *bgp, struct bgp_dest *dest,
							   uint32_t addpath_id)
{
	struct bgp_path_info *pi = NULL;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (bgp_evpn_is_path_local(bgp, pi) && pi->addpath_rx_id == addpath_id)
			return pi;
	}

	return NULL;
}

static int update_evpn_type5_route_entry(struct bgp *bgp_evpn, struct bgp *bgp_vrf, afi_t afi,
					 safi_t safi, struct bgp_dest *dest,
					 struct bgp_path_info *originator, struct attr *attr,
					 const mpls_label_t *label, int *route_changed,
					 struct bgp_path_info **entry, uint32_t addpath_id)
{
	struct attr *attr_new = NULL;
	struct bgp_path_info *pi = NULL;
	struct bgp_labels bgp_labels = {};
	struct bgp_path_info *local_pi = NULL;
	struct bgp_path_info *tmp_pi = NULL;
	struct aspath *new_aspath;
	struct attr static_attr = { 0 };
	bool label_changed = false;

	*route_changed = 0;

	for (local_pi = bgp_dest_get_bgp_path_info(dest); local_pi; local_pi = local_pi->next) {
		if (!bgp_evpn_is_path_local(bgp_evpn, local_pi))
			continue;

		if (local_pi->extra->evpn->type5_originator == originator)
			break;
	}

	bgp_attr_dup_into(&static_attr, attr);

	/*
	 * create a new route entry if one doesn't exist.
	 * Otherwise see if route attr has changed
	 */
	if (!local_pi) {

		/* route has changed as this is the first entry */
		*route_changed = 1;

		/*
		 * if the asn values are different, copy the as of
		 * source vrf to the target entry
		 */
		if (bgp_vrf->as != bgp_evpn->as) {
			new_aspath = aspath_dup(static_attr.aspath);
			new_aspath = aspath_add_seq(new_aspath, bgp_vrf->as);
			static_attr.aspath = new_aspath;
		}

		/* Add (or update) attribute to hash. */
		attr_new = bgp_attr_intern(&static_attr);
		bgp_attr_flush(&static_attr);

		/* create the route info from attribute */
		pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0,
			       bgp_evpn->peer_self, attr_new, dest);
		SET_FLAG(pi->flags, BGP_PATH_VALID);
		if (local_pi)
			SET_FLAG(pi->flags, BGP_PATH_MULTIPATH);

		/* Type-5 routes advertise the L3-VNI, except when the SRv6
		 * L3 Service SID attached above uses the RFC 9252 §4
		 * transposition scheme (compressed locator, small function) -
		 * in that case the label field must carry the transposed
		 * function value instead, so a receiver applying the
		 * transposition (per the attribute's Transposition
		 * Length/Offset) can reconstruct the full SID.
		 */
		bgp_evpn_path_info_extra_get(pi);
		pi->extra->evpn->type5_originator = originator;
		if (label) {
			bgp_labels.label[0] = *label;
			bgp_labels.num_labels = 1;
		} else if (originator && is_pi_family_vpn(originator)) {
			if (BGP_PATH_INFO_NUM_LABELS(originator)) {
				bgp_labels.label[0] = originator->extra->labels->label[0];
				bgp_labels.num_labels = 1;
			}
		} else {
			vni2label(bgp_vrf->l3vni, &bgp_labels.label[0]);
			bgp_labels.num_labels = 1;
		}
		if (!bgp_path_info_labels_same(pi, &bgp_labels.label[0],
					       bgp_labels.num_labels)) {
			bgp_labels_unintern(&pi->extra->labels);
			pi->extra->labels = bgp_labels_intern(&bgp_labels);
		}

		/* handle addpath: use the original route's tx id as our rx id */
		pi->addpath_rx_id = addpath_id;

		/* add the route entry to route node*/
		bgp_path_info_add(dest, pi);
		*entry = pi;
	} else {
		tmp_pi = local_pi;
		if (label && !bgp_path_info_labels_same(tmp_pi, label, 1)) {
			bgp_labels.label[0] = *label;
			bgp_labels.num_labels = 1;
			bgp_labels_unintern(&tmp_pi->extra->labels);
			tmp_pi->extra->labels = bgp_labels_intern(&bgp_labels);
			label_changed = true;
		}

		if (label_changed || CHECK_FLAG(tmp_pi->flags, BGP_PATH_REMOVED) ||
		    !attrhash_cmp(tmp_pi->attr, attr)) {
			if (originator != local_pi->extra->evpn->type5_originator)
				zlog_warn(
					"Changing the originator of a type5 route, this is not right");

			local_pi->extra->evpn->type5_originator = originator;

			/* attribute changed */
			*route_changed = 1;

			/* if the asn values are different, copy the asn of
			 * source vrf to the target (evpn) vrf entry.
			 */
			if (bgp_vrf->as != bgp_evpn->as) {
				new_aspath = aspath_dup(static_attr.aspath);
				new_aspath = aspath_add_seq(new_aspath, bgp_vrf->as);
				static_attr.aspath = new_aspath;
			}
			/* The attribute has changed. */
			/* Add (or update) attribute to hash. */
			attr_new = bgp_attr_intern(&static_attr);
			bgp_attr_flush(&static_attr);
			bgp_path_info_set_flag(dest, tmp_pi,
					       BGP_PATH_ATTR_CHANGED);

			/* Restore route, if needed. */
			if (CHECK_FLAG(tmp_pi->flags, BGP_PATH_REMOVED))
				bgp_path_info_restore(dest, tmp_pi);

			/* Unintern existing, set to new. */
			bgp_attr_unintern(&tmp_pi->attr);
			tmp_pi->attr = attr_new;
			tmp_pi->uptime = monotime(NULL);
			tmp_pi->addpath_rx_id = addpath_id;
		} else
			bgp_attr_flush(&static_attr);
		*entry = local_pi;
	}
	bgp_attr_extra_discard(&static_attr);
	return 0;
}

static int delete_evpn_type5_route(struct bgp *bgp_vrf, const struct bgp_path_info *originator,
				   struct prefix_evpn *evp, uint32_t addpath_id);

/* update evpn type-5 route entry */
static int update_evpn_type5_route(struct bgp *bgp_vrf, struct bgp_path_info *originator,
				   struct prefix_evpn *evp, struct attr *src_attr, afi_t src_afi,
				   safi_t src_safi, uint32_t addpath_id)
{
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct attr attr;
	struct bgp_dest *dest = NULL;
	struct bgp *bgp_evpn = NULL;
	int route_changed = 0;
	struct bgp_path_info *pi = NULL;
	struct ipaddr vtep_ip;
	struct prefix_rd *prd = &bgp_vrf->vrf_prd;
	bgp_encap_types tnl_type = BGP_ENCAP_TYPE_VXLAN;
	mpls_label_t label;
	mpls_label_t *labelp = NULL;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return 0;

	/* Build path attribute for this route - use the source attr, if
	 * present, else treat as locally originated.
	 */
	if (src_attr)
		bgp_attr_dup_into(&attr, src_attr);
	else {
		memset(&attr, 0, sizeof(attr));
		bgp_attr_default_set(&attr, bgp_vrf, BGP_ORIGIN_IGP);
	}

	/* Advertise Primary IP (PIP) is enabled, send individual
	 * IP (default instance router-id) as nexthop.
	 * PIP is disabled or vrr interface is not present
	 * use anycast-IP as nexthop and anycast RMAC.
	 */
	bgp_evpn_fill_rmac_nh_to_attr(bgp_vrf, &attr, evp, &vtep_ip);

	/*
	 * SRv6 mode with no valid originator yet (peer not Established when
	 * this Type-5 route was triggered) - don't advertise with the
	 * unspecified address as nexthop; RFC 9136 3.2 requires the
	 * opposite. bgp_evpn_handle_peer_established() re-triggers this via
	 * bgp_evpn_advertise_type5_routes() once a valid originator becomes
	 * available. Scoped to SRv6 only - is_srv6_vrf_live() is false for
	 * every VXLAN VRF, so this is unreachable for the VXLAN path.
	 */
	if (is_srv6_vrf_live(bgp_vrf) && ipaddr_is_zero(&vtep_ip)) {
		if (bgp_debug_zebra(NULL))
			zlog_debug("SRv6 L2 EVPN: no valid originator yet for VRF %s type-5 route %pFX, deferring advertisement",
				   vrf_id_to_name(bgp_vrf->vrf_id), evp);
		bgp_attr_flush(&attr);
		return 0;
	}

	if (bgp_debug_zebra(NULL))
		zlog_debug("VRF %s type-5 route evp %pFX RMAC %pEA nexthop %pI4 mp_nexthop %pI6 orig vtep %pIA",
			   vrf_id_to_name(bgp_vrf->vrf_id), evp, bgp_attr_get_rmac(&attr),
			   &attr.nexthop, &attr.mp_nexthop_global, &bgp_vrf->originator_ip);

	frrtrace(4, frr_bgp, evpn_advertise_type5, bgp_vrf->vrf_id, evp, bgp_attr_get_rmac(&attr),
		 &vtep_ip);

	if (src_safi == SAFI_MPLS_VPN) {
		/* Set tnl_type to BGP_ENCAP_TYPE_RESERVED for VPN routes so
		 * build_evpn_type5_route_extcomm() does not add a Tunnel
		 * Encapsulation Extended Community.
		 *
		 * MPLS and SRv6 VPN routes do not need that extended community
		 * because the VPN label or SRv6 L3 service attribute already
		 * carries the forwarding information.
		 */
		tnl_type = BGP_ENCAP_TYPE_RESERVED;
		prd = (struct prefix_rd *)bgp_dest_get_prefix(originator->net->pdest);
	} else if (src_safi == SAFI_UNICAST && originator && !bgp_vrf->l3vni &&
		   bgp_evpn_path_is_reoriginable(originator)) {
		/* Re-originate the path imported from VPN with the VPN
		 * export RD, route-targets and SRv6 SID of the VRF.
		 */
		struct ecommunity *old_ecom = bgp_attr_get_ecommunity(&attr);
		struct ecommunity *ecom;
		struct ecommunity *rtlist =
			bgp_vrf->vpn_policy[src_afi].rtlist[BGP_VPN_POLICY_DIR_TOVPN];
		struct route_map *rmap =
			bgp_vrf->vpn_policy[src_afi].rmap[BGP_VPN_POLICY_DIR_TOVPN];
		bool deny = false;

		if (old_ecom) {
			ecom = ecommunity_dup(old_ecom);
			if (!old_ecom->refcnt)
				ecommunity_free(&old_ecom);
		} else
			ecom = ecommunity_new();
		ecommunity_strip_rts(ecom);
		if (rtlist)
			ecom = ecommunity_merge(ecom, rtlist);
		bgp_attr_set_ecommunity(&attr, ecom);

		if (rmap) {
			struct bgp_path_info tmp_pi;
			struct bgp_path_info_extra tmp_pie;

			prep_for_rmap_apply(&tmp_pi, &tmp_pie, originator->net, originator,
					    originator->peer ? originator->peer
							     : bgp_vrf->peer_self,
					    NULL, &attr);
			deny = route_map_apply(rmap, bgp_dest_get_prefix(originator->net),
					       &tmp_pi) == RMAP_DENYMATCH;
		}
		if (deny || !ecommunity_has_route_target(bgp_attr_get_ecommunity(&attr))) {
			bgp_attr_flush(&attr);
			bgp_attr_extra_discard(&attr);
			return delete_evpn_type5_route(bgp_vrf, originator, evp, addpath_id);
		}

		bgp_attr_set_rmac(&attr, NULL);
		if (!vpn_leak_from_vrf_fill_srv6(&attr, bgp_vrf, src_afi, &label)) {
			bgp_attr_flush(&attr);
			bgp_attr_extra_discard(&attr);
			return 0;
		}
		labelp = &label;
		tnl_type = BGP_ENCAP_TYPE_RESERVED;
		prd = &bgp_vrf->vpn_policy[src_afi].tovpn_rd;
	} else if (src_afi == AFI_IP6 && CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
						    BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP)) {
		if (src_attr && !IN6_IS_ADDR_UNSPECIFIED(&src_attr->mp_nexthop_global)) {
			struct bgp_route_evpn *bre =
				XCALLOC(MTYPE_BGP_EVPN_OVERLAY,
					sizeof(struct bgp_route_evpn));

			bre->type = OVERLAY_INDEX_GATEWAY_IP;
			ipaddr_set_v6(&bre->gw_ip, &src_attr->mp_nexthop_global);
			bgp_attr_set_evpn_overlay(&attr, bre);
		}
	} else if (src_afi == AFI_IP && CHECK_FLAG(bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN],
						   BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP)) {
		if (src_attr && src_attr->nexthop.s_addr != 0) {
			struct bgp_route_evpn *bre =
				XCALLOC(MTYPE_BGP_EVPN_OVERLAY,
					sizeof(struct bgp_route_evpn));

			bre->type = OVERLAY_INDEX_GATEWAY_IP;
			ipaddr_set_v4(&bre->gw_ip, src_attr->nexthop);
			bgp_attr_set_evpn_overlay(&attr, bre);
		}
	}

	/* SRv6 VRF SID: attach to Type-5 route so the remote PE can perform
	 * L3 lookup after SRv6 decap. Mirrors vpn_leak_from_vrf_fill_srv6()
	 * (bgp_mplsvpn.c): when the locator's function fits in the label
	 * (RFC 9252 §4 transposition scheme, e.g. a compressed F3216
	 * locator), send only the locator prefix as the SID, carry the
	 * function in the NLRI label, and set real Transposition
	 * Length/Offset - some receivers (e.g. IOS-XR CEF) require this to
	 * resolve the SID into a forwarding adjacency, rejecting the
	 * fully-explicit-SID form this used to always send. Otherwise fall
	 * back to the fully-explicit SID with transposition_len=0.
	 *
	 * Prefer the per-AFI SID (End.DT4/End.DT6, "sid vpn export auto"
	 * under address-family ipv4/ipv6 unicast) matching this route's
	 * src_afi; fall back to the shared per-VRF SID (End.DT46, "sid vpn
	 * per-vrf export auto") when no per-AFI SID is configured. Without
	 * this, a per-AFI IPv6 route would incorrectly get tagged with the
	 * IPv4-only End.DT4 SID.
	 */
	if (!bgp_attr_get_srv6_l3service(&attr) && bgp_vrf->vpn_policy[src_afi].tovpn_sid_locator &&
	    bgp_vrf->vpn_policy[src_afi].tovpn_sid) {
		struct srv6_locator *loc = bgp_vrf->vpn_policy[src_afi].tovpn_sid_locator;

		struct bgp_attr_srv6_service *l3s = XCALLOC(MTYPE_BGP_SRV6_SERVICE,
							    sizeof(struct bgp_attr_srv6_service));
		l3s->sid_flags = 0x00;
		l3s->endpoint_behavior = src_afi == AFI_IP
						 ? (CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
							    ? SRV6_ENDPOINT_BEHAVIOR_END_DT4_USID
							    : SRV6_ENDPOINT_BEHAVIOR_END_DT4)
						 : (CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
							    ? SRV6_ENDPOINT_BEHAVIOR_END_DT6_USID
							    : SRV6_ENDPOINT_BEHAVIOR_END_DT6);
		l3s->loc_block_len = loc->block_bits_length;
		l3s->loc_node_len = loc->node_bits_length;
		/* A wide function does not fit the label: full SID */
		l3s->func_len = CHECK_FLAG(bgp_vrf->vpn_policy[src_afi].flags,
					   BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE)
					? BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP
					: loc->function_bits_length;
		l3s->arg_len = loc->argument_bits_length;
		if (l3s->func_len <= BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL &&
		    bgp_vrf->l3vni == 0) {
			l3s->transposition_len = loc->function_bits_length;
			l3s->transposition_offset = loc->block_bits_length + loc->node_bits_length;
			IPV6_ADDR_COPY(&l3s->sid, &loc->prefix.prefix);
			encode_label(bgp_vrf->vpn_policy[src_afi].tovpn_sid_transpose_label, &label);
			bgp_set_valid_label(&label);
			labelp = &label;
		} else {
			l3s->transposition_len = 0;
			l3s->transposition_offset = 0;
			IPV6_ADDR_COPY(&l3s->sid, bgp_vrf->vpn_policy[src_afi].tovpn_sid);
		}
		bgp_attr_set_srv6_l3service(&attr, l3s);
	} else if (!bgp_attr_get_srv6_l3service(&attr) && bgp_vrf->tovpn_sid_locator &&
		   bgp_vrf->tovpn_sid) {
		struct srv6_locator *loc = bgp_vrf->tovpn_sid_locator;

		struct bgp_attr_srv6_service *l3s = XCALLOC(MTYPE_BGP_SRV6_SERVICE,
							    sizeof(struct bgp_attr_srv6_service));
		l3s->sid_flags = 0x00;
		l3s->endpoint_behavior = CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
						 ? SRV6_ENDPOINT_BEHAVIOR_END_DT46_USID
						 : SRV6_ENDPOINT_BEHAVIOR_END_DT46;
		l3s->loc_block_len = loc->block_bits_length;
		l3s->loc_node_len = loc->node_bits_length;
		/* A wide function does not fit the label: full SID */
		l3s->func_len = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE)
					? BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP
					: loc->function_bits_length;
		l3s->arg_len = loc->argument_bits_length;
		if (l3s->func_len <= BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL &&
		    bgp_vrf->l3vni == 0) {
			l3s->transposition_len = loc->function_bits_length;
			l3s->transposition_offset = loc->block_bits_length + loc->node_bits_length;
			IPV6_ADDR_COPY(&l3s->sid, &loc->prefix.prefix);
			encode_label(bgp_vrf->tovpn_sid_transpose_label, &label);
			bgp_set_valid_label(&label);
			labelp = &label;
		} else {
			l3s->transposition_len = 0;
			l3s->transposition_offset = 0;
			IPV6_ADDR_COPY(&l3s->sid, bgp_vrf->tovpn_sid);
		}
		bgp_attr_set_srv6_l3service(&attr, l3s);
	}

	/* Setup RT and encap extended community */
	build_evpn_type5_route_extcomm(bgp_vrf, &attr, tnl_type);

	/* get the route node in global table */
	dest = bgp_evpn_global_node_get(bgp_evpn->rib[afi][safi], afi, safi, evp, prd, NULL);
	assert(dest);

	/* create or update the route entry within the route node */
	update_evpn_type5_route_entry(bgp_evpn, bgp_vrf, afi, safi, dest, originator, &attr,
				      labelp, &route_changed, &pi, addpath_id);

	/* schedule for processing and unlock node */
	if (route_changed) {
		bgp_process(bgp_evpn, dest, pi, afi, safi);
		bgp_dest_unlock_node(dest);
	}

	/* uninten temporary */
	if (!src_attr)
		aspath_unintern(&attr.aspath);
	bgp_attr_extra_discard(&attr);

	return 0;
}

static void bgp_evpn_get_sync_info(struct bgp *bgp, const esi_t *esi, struct bgp_dest *dest,
				   uint32_t loc_seq, uint32_t *max_sync_seq, bool *active_on_peer,
				   bool *peer_router, bool *proxy_from_peer,
				   const struct ethaddr *mac)
{
	struct bgp_path_info *tmp_pi;
	struct bgp_path_info *second_best_path = NULL;
	uint32_t tmp_mm_seq = 0;
	const esi_t *tmp_esi;
	int paths_eq;
	struct ethaddr *tmp_mac;
	bool mac_cmp = false;
	struct prefix_evpn *evp = (struct prefix_evpn *)&dest->rn->p;


	/* mac comparison is not needed for MAC-only routes */
	if (mac && !is_evpn_prefix_ipaddr_none(evp))
		mac_cmp = true;

	/* find the best non-local path. a local path can only be present
	 * as best path
	 */
	for (tmp_pi = bgp_dest_get_bgp_path_info(dest); tmp_pi;
	     tmp_pi = tmp_pi->next) {
		if (tmp_pi->sub_type != BGP_ROUTE_IMPORTED ||
			!CHECK_FLAG(tmp_pi->flags, BGP_PATH_VALID))
			continue;

		/* ignore paths that have a different mac */
		if (mac_cmp) {
			tmp_mac = evpn_type2_path_info_get_mac(tmp_pi);
			if (memcmp(mac, tmp_mac, sizeof(*mac)))
				continue;
		}

		if (bgp_evpn_path_info_cmp(bgp, tmp_pi, second_best_path,
					   &paths_eq, false))
			second_best_path = tmp_pi;
	}

	if (!second_best_path)
		return;

	tmp_esi = bgp_evpn_attr_get_esi(second_best_path->attr);
	/* if this has the same ES destination as the local path
	 * it is a sync path
	 */
	if (!memcmp(esi, tmp_esi, sizeof(esi_t))) {
		tmp_mm_seq = bgp_attr_get_mm_seqnum(second_best_path->attr);
		if (tmp_mm_seq < loc_seq)
			return;

		/* we have a non-proxy path from the ES peer.  */
		if (bgp_attr_get_es_flags(second_best_path->attr) & ATTR_ES_PROXY_ADVERT)
			*proxy_from_peer = true;
		else
			*active_on_peer = true;

		if (CHECK_FLAG(bgp_attr_get_evpn_flags(second_best_path->attr),
			       ATTR_EVPN_FLAG_ROUTER))
			*peer_router = true;

		/* we use both proxy and non-proxy imports to
		 * determine the max sync sequence
		 */
		if (tmp_mm_seq > *max_sync_seq)
			*max_sync_seq = tmp_mm_seq;
	}
}

/* Bubble up sync-info from all paths (non-best) to the local-path.
 * This is need for MM sequence number syncing and proxy advertisement.
 * Note: The local path can only exist as a best path in the
 * VPN route table. It will take precedence over all sync paths.
 */
static void update_evpn_route_entry_sync_info(struct bgp *bgp,
					      struct bgp_dest *dest,
					      struct attr *attr,
					      uint32_t loc_seq, bool setup_sync,
					      const struct ethaddr *mac)
{
	const esi_t *esi;
	uint8_t es_flags;
	struct prefix_evpn *evp =
		(struct prefix_evpn *)bgp_dest_get_prefix(dest);

	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return;

	esi = bgp_evpn_attr_get_esi(attr);
	if (bgp_evpn_is_esi_valid(esi)) {
		if (setup_sync) {
			uint32_t max_sync_seq = 0;
			bool active_on_peer = false;
			bool peer_router = false;
			bool proxy_from_peer = false;

			bgp_evpn_get_sync_info(bgp, esi, dest, loc_seq,
					       &max_sync_seq, &active_on_peer,
					       &peer_router, &proxy_from_peer,
					       mac);
			bgp_attr_set_mm_sync_seqnum(attr, max_sync_seq);
			es_flags = bgp_attr_get_es_flags(attr);
			if (active_on_peer)
				SET_FLAG(es_flags, ATTR_ES_PEER_ACTIVE);
			else
				UNSET_FLAG(es_flags, ATTR_ES_PEER_ACTIVE);
			if (proxy_from_peer)
				SET_FLAG(es_flags, ATTR_ES_PEER_PROXY);
			else
				UNSET_FLAG(es_flags, ATTR_ES_PEER_PROXY);
			if (peer_router)
				SET_FLAG(es_flags, ATTR_ES_PEER_ROUTER);
			else
				UNSET_FLAG(es_flags, ATTR_ES_PEER_ROUTER);
			bgp_attr_set_es_flags(attr, es_flags);

			if (BGP_DEBUG(evpn_mh, EVPN_MH_RT)) {
				char esi_buf[ESI_STR_LEN];

				zlog_debug("setup sync info for %pFX es %s max_seq %d %s%s%s", evp,
					   esi_to_str(esi, esi_buf, sizeof(esi_buf)), max_sync_seq,
					   CHECK_FLAG(bgp_attr_get_es_flags(attr),
						      ATTR_ES_PEER_ACTIVE)
						   ? "peer-active "
						   : "",
					   CHECK_FLAG(bgp_attr_get_es_flags(attr),
						      ATTR_ES_PEER_PROXY)
						   ? "peer-proxy "
						   : "",
					   CHECK_FLAG(bgp_attr_get_es_flags(attr),
						      ATTR_ES_PEER_ROUTER)
						   ? "peer-router "
						   : "");
			}
		}
	} else {
		es_flags = bgp_attr_get_es_flags(attr);

		bgp_attr_set_mm_sync_seqnum(attr, 0);
		UNSET_FLAG(es_flags, ATTR_ES_PEER_ACTIVE);
		UNSET_FLAG(es_flags, ATTR_ES_PEER_PROXY);
		bgp_attr_set_es_flags(attr, es_flags);
	}
}

/*
 * Check if the route is a type-2 MAC-IP route with a valid global address
 * (IPv4 or non-link-local IPv6) and the VPN has a valid L3 VNI configured,
 * or its SRv6 VRF has a SID for the host's address family.
 */
static inline bool bgp_evpn_is_macip_with_l3vni(struct bgpevpn *vpn, const struct prefix_evpn *p)
{
	bool is_ip_macip = p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE &&
			   (is_evpn_prefix_ipaddr_v4(p) ||
			    (is_evpn_prefix_ipaddr_v6(p) &&
			     !IN6_IS_ADDR_LINKLOCAL(&p->prefix.macip_addr.ip.ipaddr_v6)));

	if (!is_ip_macip)
		return false;

	/* SRv6 symmetric IRB: VRF has an SRv6 SID instead of l3vni.
	 * Check before VNI_FLAG_USE_TWO_LABELS since that flag is only
	 * set via the L3VNI path, not the SRv6 path.  Without a SID for
	 * this family there is no L3 service, so no VRF route-target either.
	 */
	if (vpn->bgp_vrf && is_srv6_vrf_live(vpn->bgp_vrf))
		return bgp_evpn_vrf_has_srv6_sid(vpn->bgp_vrf, is_evpn_prefix_ipaddr_v4(p)
								       ? AFI_IP
								       : AFI_IP6);

	if (!CHECK_FLAG(vpn->flags, VNI_FLAG_USE_TWO_LABELS))
		return false;

	return bgpevpn_get_l3vni(vpn) != 0;
}

/*
 * While adding l3-attrs such as rmac and l3 RTs we need an added check for ES
 * as well along with checking for mac-ip with l3vni.
 */
static inline bool bgp_evpn_route_add_l3_attrs_ok(struct bgpevpn *vpn, const struct prefix_evpn *p,
						  const esi_t *esi)
{
	return bgp_evpn_is_macip_with_l3vni(vpn, p) && bgp_evpn_es_add_l3_attrs_ok(esi);
}

/* If this Type-2 route's L3 SID (attached in update_evpn_route() /
 * bgp_evpn_update_type2_route_entry()) uses the RFC 9252 §4 transposition
 * scheme, compute the function value to encode into the route's second
 * label slot and return true. label[0] is already the mandatory L2/EVI
 * label for Type-2, so the transposed function - unlike Type-5, which has
 * a free label[0] - has to go in label[1] instead. Mutually exclusive
 * with the classic VXLAN L3-VNI second label (bgp_evpn_is_macip_with_l3vni()):
 * an SRv6 VRF has l3vni == 0, which is exactly the guard used when this
 * transposition_len was set in the first place.
 */
static bool bgp_evpn_type2_srv6_transpose_label(struct bgpevpn *vpn, const struct prefix_evpn *evp,
						struct attr *attr, mpls_label_t *label)
{
	struct bgp_attr_srv6_service *l3s = bgp_attr_get_srv6_l3service(attr);
	struct bgp *bgp_vrf = vpn->bgp_vrf;
	afi_t host_afi;
	mpls_label_t transpose_label;

	if (!l3s || l3s->transposition_len == 0 || !bgp_vrf)
		return false;

	host_afi = is_evpn_prefix_ipaddr_v4(evp) ? AFI_IP : AFI_IP6;
	if (bgp_vrf->vpn_policy[host_afi].tovpn_sid_locator &&
	    bgp_vrf->vpn_policy[host_afi].tovpn_sid)
		transpose_label = bgp_vrf->vpn_policy[host_afi].tovpn_sid_transpose_label;
	else
		transpose_label = bgp_vrf->tovpn_sid_transpose_label;

	encode_label(transpose_label, label);
	bgp_set_valid_label(label);
	return true;
}

/*
 * Create or update EVPN route entry. This could be in the VNI route tables
 * or the global route table.
 */
static int update_evpn_route_entry(struct bgp *bgp, struct bgpevpn *vpn,
				   afi_t afi, safi_t safi,
				   struct bgp_dest *dest, struct attr *attr,
				   const struct ethaddr *mac,
				   const struct ipaddr *ip, int add,
				   struct bgp_path_info **pi, uint8_t flags,
				   uint32_t seq, bool vpn_rt, bool *old_is_sync)
{
	struct bgp_path_info *tmp_pi;
	struct bgp_path_info *local_pi;
	struct attr *attr_new;
	struct attr local_attr;
	struct bgp_labels bgp_labels = {};
	int route_change = 1;
	const struct prefix_evpn *evp;

	*pi = NULL;
	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	/* See if this is an update of an existing route, or a new add. */
	local_pi = bgp_evpn_route_get_local_path(bgp, dest, 0);

	/* If route doesn't exist already, create a new one, if told to.
	 * Otherwise act based on whether the attributes of the route have
	 * changed or not.
	 */
	if (!local_pi && !add)
		return 0;

	if (old_is_sync && local_pi)
		*old_is_sync = bgp_evpn_attr_is_sync(local_pi->attr);

	/* if a local path is being added with a non-zero esi look
	 * for SYNC paths from ES peers and bubble up the sync-info
	 */
	update_evpn_route_entry_sync_info(bgp, dest, attr, seq, vpn_rt, mac);

	/* For non-GW MACs, update MAC mobility seq number, if needed. */
	if (seq && !CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_GW))
		add_mac_mobility_to_attr(seq, attr);

	if (!local_pi) {
		bgp_attr_dup_into(&local_attr, attr);

		/* Extract MAC mobility sequence number, if any. */
		bgp_attr_set_mm_seqnum(&local_attr, bgp_attr_mac_mobility_seqnum(&local_attr));

		/* Add (or update) attribute to hash. */
		attr_new = bgp_attr_intern(&local_attr);

		/* Create new route with its attribute. */
		tmp_pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0,
				   bgp->peer_self, attr_new, dest);
		SET_FLAG(tmp_pi->flags, BGP_PATH_VALID);
		bgp_path_info_extra_get(tmp_pi);

		/*
		 * The VNI goes into the 'label' field of the route.  For SRv6
		 * the SID is carried in the L2 Service TLV with no transposition,
		 * so RFC 9252 Sections 6.1.2/6.2 require the advertised label to
		 * be Implicit NULL rather than the VNI.
		 */
		if (is_vpn_srv6(vpn))
			encode_label(MPLS_LABEL_IMPLICIT_NULL, &bgp_labels.label[0]);
		else
			vni2label(vpn->vni, &bgp_labels.label[0]);
		bgp_labels.num_labels = 1;

		/* Type-2 routes may carry a second label - the L3-VNI for
		 * classic VXLAN, or the transposed SRv6 function for an
		 * SRv6-live VRF (bgp_evpn_is_macip_with_l3vni() returns true
		 * for both cases - l3vni distinguishes which one applies).
		 */
		if (bgp_evpn_is_macip_with_l3vni(vpn, evp)) {
			vni_t l3vni;

			l3vni = bgpevpn_get_l3vni(vpn);
			if (l3vni) {
				vni2label(l3vni, &bgp_labels.label[1]);
				bgp_labels.num_labels++;
			} else if (bgp_evpn_type2_srv6_transpose_label(vpn, evp, tmp_pi->attr,
								       &bgp_labels.label[1])) {
				/* Use the interned attr: bgp_attr_intern() above may have
				 * freed the L3 service shared with the caller's attr.
				 */
				bgp_labels.num_labels = 2;
			}
		}

		if (!bgp_path_info_labels_same(tmp_pi, &bgp_labels.label[0],
					       bgp_labels.num_labels)) {
			bgp_labels_unintern(&tmp_pi->extra->labels);
			tmp_pi->extra->labels = bgp_labels_intern(&bgp_labels);
		}

		if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
			if (mac)
				evpn_type2_path_info_set_mac(tmp_pi, *mac);
			else if (ip)
				evpn_type2_path_info_set_ip(tmp_pi, *ip);
		}

		/* Mark route as self type-2 route */
		if (flags && CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_SVI_IP))
			tmp_pi->extra->evpn->af_flags =
				BGP_EVPN_MACIP_TYPE_SVI_IP;
		bgp_path_info_add(dest, tmp_pi);
	} else {
		tmp_pi = local_pi;

		/*
		 * Build the labels this route must carry now, before deciding
		 * whether anything changed.  With SRv6 transposition the L3
		 * function travels in label[1] and the attributes stay the same
		 * when only the VRF SID function changes under the same locator,
		 * so comparing the attributes alone would keep advertising the
		 * old, already released function.
		 */
		/* SRv6 advertises Implicit NULL (RFC 9252 Sections 6.1.2/6.2); VXLAN the VNI. */
		if (is_vpn_srv6(vpn))
			encode_label(MPLS_LABEL_IMPLICIT_NULL, &bgp_labels.label[0]);
		else
			vni2label(vpn->vni, &bgp_labels.label[0]);
		bgp_labels.num_labels = 1;
		if (bgp_evpn_is_macip_with_l3vni(vpn, evp)) {
			vni_t l3vni;

			l3vni = bgpevpn_get_l3vni(vpn);
			if (l3vni) {
				vni2label(l3vni, &bgp_labels.label[1]);
				bgp_labels.num_labels++;
			} else if (bgp_evpn_type2_srv6_transpose_label(vpn, evp, attr,
								       &bgp_labels.label[1])) {
				bgp_labels.num_labels = 2;
			}
		}

		if (!CHECK_FLAG(tmp_pi->flags, BGP_PATH_REMOVED) && attrhash_cmp(tmp_pi->attr, attr) &&
		    bgp_path_info_labels_same(tmp_pi, &bgp_labels.label[0], bgp_labels.num_labels))
			route_change = 0;
		else {
			/*
			 * The attributes or the labels have changed, type-2
			 * routes need to be advertised with the right labels.
			 */
			if (!bgp_path_info_labels_same(tmp_pi, &bgp_labels.label[0],
						       bgp_labels.num_labels)) {
				bgp_labels_unintern(&tmp_pi->extra->labels);
				tmp_pi->extra->labels = bgp_labels_intern(&bgp_labels);
			}

			if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
				if (mac)
					evpn_type2_path_info_set_mac(tmp_pi,
								     *mac);
				else if (ip)
					evpn_type2_path_info_set_ip(tmp_pi,
								    *ip);
			}

			/* The attribute has changed. */
			/* Add (or update) attribute to hash. */
			bgp_attr_dup_into(&local_attr, attr);
			bgp_path_info_set_flag(dest, tmp_pi,
					       BGP_PATH_ATTR_CHANGED);

			/* Extract MAC mobility sequence number, if any. */
			bgp_attr_set_mm_seqnum(&local_attr,
					       bgp_attr_mac_mobility_seqnum(&local_attr));

			attr_new = bgp_attr_intern(&local_attr);

			/* Restore route, if needed. */
			if (CHECK_FLAG(tmp_pi->flags, BGP_PATH_REMOVED))
				bgp_path_info_restore(dest, tmp_pi);

			/* Unintern existing, set to new. */
			bgp_attr_unintern(&tmp_pi->attr);
			tmp_pi->attr = attr_new;
			tmp_pi->uptime = monotime(NULL);
		}
	}

	/* local MAC-IP routes in the VNI table are linked to
	 * the destination ES
	 */
	if (route_change && vpn_rt
	    && (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE))
		bgp_evpn_path_es_link(tmp_pi, vpn->vni,
				      bgp_evpn_attr_get_esi(tmp_pi->attr));

	/* Return back the route entry. */
	*pi = tmp_pi;
	return route_change;
}

static void evpn_zebra_reinstall_best_route(struct bgp *bgp,
					    struct bgpevpn *vpn,
					    struct bgp_dest *dest)
{
	struct bgp_path_info *tmp_ri;
	struct bgp_path_info *curr_select = NULL;

	for (tmp_ri = bgp_dest_get_bgp_path_info(dest); tmp_ri;
	     tmp_ri = tmp_ri->next) {
		if (CHECK_FLAG(tmp_ri->flags, BGP_PATH_SELECTED)) {
			curr_select = tmp_ri;
			break;
		}
	}

	if (curr_select && curr_select->type == ZEBRA_ROUTE_BGP &&
	    (curr_select->sub_type == BGP_ROUTE_IMPORTED ||
	     bgp_evpn_attr_is_sync(curr_select->attr))) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			evpn_zebra_install(bgp, vpn,
					   (const struct prefix_evpn *)
						   bgp_dest_get_prefix(dest),
					   curr_select);
		else
			bgp_zebra_route_install(dest, curr_select, bgp, true,
						vpn, false);
	}
}

/*
 * If the local route was not selected evict it and tell zebra to re-add
 * the best remote dest.
 *
 * Typically a local path added by zebra is expected to be selected as
 * best. In which case when a remote path wins as best (later)
 * evpn_route_select_install itself evicts the older-local-best path.
 *
 * However if bgp's add and zebra's add cross paths (race condition) it
 * is possible that the local path is no longer the "older" best path.
 * It is a path that was never designated as best and hence requires
 * additional handling to prevent bgp from injecting and holding on to a
 * non-best local path.
 */
static struct bgp_dest *
evpn_cleanup_local_non_best_route(struct bgp *bgp, struct bgpevpn *vpn,
				  struct bgp_dest *dest,
				  struct bgp_path_info *local_pi)
{
	/* local path was not picked as the winner; kick it out */
	if (bgp_debug_zebra(NULL)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

		zlog_debug("evicting local evpn prefix (%s:%u:%u)%pBD as remote won", dv.name,
			   dv.id, dv.table_id, dest);
	}

	evpn_delete_old_local_route(bgp, vpn, dest, local_pi, NULL);

	/* tell zebra to re-add the best remote path */
	evpn_zebra_reinstall_best_route(bgp, vpn, dest);

	return bgp_path_info_reap(dest, local_pi);
}

/*
 * Create or update EVPN route (of type based on prefix) for specified VNI
 * and schedule for processing.
 */
static int update_evpn_route(struct bgp *bgp, struct bgpevpn *vpn, struct prefix_evpn *p,
			     uint8_t flags, uint32_t seq, const esi_t *esi)
{
	struct bgp_dest *dest;
	struct attr attr;
	struct attr *attr_new;
	bool add_l3_attrs = false;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	int route_change;
	bool old_is_sync = false;
	bool mac_only = false;
	struct ecommunity *macvrf_soo = NULL;
	uint8_t evpn_flags;
	uint8_t es_flags;

	/* Transport-scoped origination gate: a local EVPN route is originated
	 * (per-VNI table + global advertisement) only while its transport is
	 * enabled -- SRv6 EVIs under `advertise-srv6-evpn`, VXLAN VNIs under
	 * `advertise-all-vni`.  update_evpn_route() is the single local
	 * origination choke point, so this covers the ordinary event paths that
	 * reach it directly -- VNI-activation Type-3 (bgp_evpn_local_vni_add),
	 * local MAC Type-2 (bgp_evpn_local_macip_add) and flood-mode Type-3
	 * (advertise_withdraw_type3) -- not just the bulk update_routes_for_vni()
	 * re-advertise.  A disable always tears down via delete_routes_for_vni();
	 * the matching advertise-scope enable replays the transport once it is
	 * back on.
	 */
	if (!vni_advertise_enabled(bgp, vpn))
		return 0;

	memset(&attr, 0, sizeof(attr));

	/* Build path-attribute for this route. */
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	bgp_evpn_vtep_ip_to_attr_nh(&vpn->originator_ip, &attr);

	evpn_flags = bgp_attr_get_evpn_flags(&attr);
	es_flags = bgp_attr_get_es_flags(&attr);
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY))
		SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_STICKY);
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_GW))
		SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_DEFAULT_GW);
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_ROUTER_FLAG))
		SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_ROUTER);
	bgp_attr_set_evpn_flags(&attr, evpn_flags);
	if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_PROXY_ADVERT))
		SET_FLAG(es_flags, ATTR_ES_PROXY_ADVERT);

	if (esi && bgp_evpn_is_esi_valid(esi)) {
		bgp_attr_set_esi(&attr, esi);
		/* ES should not be marked local if ESI is in bypass */
		if (bgp_evpn_is_esi_local_and_non_bypass(esi))
			SET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
		else
			UNSET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
	}
	bgp_attr_set_es_flags(&attr, es_flags);

	/* PMSI is only needed for type-3 routes */
	if (p->prefix.route_type == BGP_EVPN_IMET_ROUTE) {
		struct in6_addr tunn_id = {};

		bgp_attr_set(&attr, BGP_ATTR_PMSI_TUNNEL);
		bgp_attr_set_pmsi_tnl_type(&attr, PMSI_TNLTYPE_INGR_REPL);
		if (attr.mp_nexthop_len == BGP_ATTR_NHLEN_IPV4)
			ipv4_to_ipv4_mapped_ipv6(&tunn_id, attr.mp_nexthop_global_in);
		else
			IPV6_ADDR_COPY(&tunn_id, &attr.mp_nexthop_global);
		bgp_attr_set_tunn_id(&attr, &tunn_id);
	}

	/* router mac is only needed for type-2 routes here. */
	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		uint8_t af_flags = 0;

		if (CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_SVI_IP))
			SET_FLAG(af_flags, BGP_EVPN_MACIP_TYPE_SVI_IP);

		bgp_evpn_get_rmac_nexthop(vpn, p, &attr, af_flags);
	}

	if (bgp_debug_zebra(NULL)) {
		char buf3[ESI_STR_LEN];

		zlog_debug("VRF %s vni %u type-%u route evp %pFX RMAC %pEA nexthop %pIA esi %s",
			   vpn->bgp_vrf ? vrf_id_to_name(vpn->bgp_vrf->vrf_id) : "None", vpn->vni,
			   p->prefix.route_type, p, bgp_attr_get_rmac(&attr), &vpn->originator_ip,
			   esi_to_str(esi, buf3, sizeof(buf3)));
	}

	/*
	 * SRv6 carries the SID in the L2 Service TLV with no transposition,
	 * so RFC 9252 Sections 6.1.2/6.2 require Implicit NULL in the label.
	 */
	if (is_vpn_srv6(vpn))
		encode_label(MPLS_LABEL_IMPLICIT_NULL, &(attr.label));
	else
		vni2label(vpn->vni, &(attr.label));

	/* RFC 9252 - attach SRv6 L2 Service SID (Prefix-SID type 6) only when
	 * the operator has selected SRv6 as the EVPN data-plane encapsulation
	 * (`address-family l2vpn evpn` -> `encapsulation srv6`) AND an SRv6
	 * SID is bound to this address-family.  The per-EVI End.DT2U SID
	 * (allocated by zebra from the VLAN->EVI binding, reported in
	 * ZEBRA_VNI_ADD) is preferred; a per-instance `sid l2 unicast export`
	 * SID is the single-EVI fallback.
	 * Only relevant for Type-2 (MAC/IP) routes.
	 *
	 * If `encapsulation` is left at its default (vxlan), we do NOT attach
	 * the L2 service SID even when a locator happens to be bound -- this
	 * is what lets a deployment configure SRv6 plumbing ahead of time and
	 * cut over only when the operator types `encapsulation srv6`.
	 */
	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE && is_vpn_srv6(vpn)) {
		struct srv6_locator *loc = NULL;
		struct in6_addr *sid = NULL;

		/*
		 * Per-EVI End.DT2U SID (VXLAN-decoupled design): allocated by
		 * zebra and reported in ZEBRA_VNI_ADD, so each VNI advertises
		 * its own SID.  Locator metadata comes from the bound locator.
		 */
		if (vpn->srv6_dt2u_sid_valid) {
			sid = &vpn->srv6_dt2u_sid;
			loc = bgp_srv6_locator_lookup(bgp, bgp_get_default());
		}

		/*
		 * Emit the TLV if we have the SID AND locator metadata from
		 * either source: the BGP-instance locator (loc), or the per-EVI
		 * locator metadata shipped by zebra in ZEBRA_VNI_ADD
		 * (vpn->srv6_loc_meta_valid).  The latter lets a VXLAN-decoupled
		 * deployment with per-EVI locators advertise the SID without an
		 * instance-level `router bgp` locator.  `loc` takes precedence.
		 */
		if (sid && (vpn->srv6_loc_meta_valid || loc)) {
			/* Per-EVI: prefer THIS EVI's own locator metadata (shipped
			 * by zebra in VNI_ADD) over the single BGP-instance locator,
			 * so each EVI's uSID/format follows its own `behavior usid` /
			 * `format`, not the instance locator's.
			 */
			bool use_meta = vpn->srv6_loc_meta_valid;
			bool usid = use_meta ? vpn->srv6_loc_is_usid
					     : (loc && CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID));
			struct bgp_attr_srv6_service *srv6_l2service =
				XCALLOC(MTYPE_BGP_SRV6_SERVICE,
					sizeof(struct bgp_attr_srv6_service));
			srv6_l2service->sid_flags = 0x00;
			/* uSID-flavoured behavior when the locator is uSID. */
			srv6_l2service->endpoint_behavior = usid ? SRV6_ENDPOINT_BEHAVIOR_UDT2U
								 : SRV6_ENDPOINT_BEHAVIOR_END_DT2U;
			srv6_l2service->loc_block_len = use_meta ? vpn->srv6_loc_block_len
								 : (loc ? loc->block_bits_length
									: 0);
			srv6_l2service->loc_node_len = use_meta
							       ? vpn->srv6_loc_node_len
							       : (loc ? loc->node_bits_length : 0);
			srv6_l2service->func_len = use_meta
							   ? vpn->srv6_loc_func_len
							   : (loc ? loc->function_bits_length : 0);
			srv6_l2service->arg_len = use_meta ? vpn->srv6_loc_arg_len
							   : (loc ? loc->argument_bits_length : 0);
			srv6_l2service->transposition_len = 0;
			srv6_l2service->transposition_offset = 0;
			memcpy(&srv6_l2service->sid, sid, sizeof(struct in6_addr));
			bgp_attr_set_srv6_l2service(&attr, srv6_l2service);
		}
	}

	/* RFC 9252 / RFC 8986 Section 4.1.13 - attach SRv6 L2 Service SID with
	 * End.DT2M endpoint behaviour for EVPN Type-3 (IMET) routes when SRv6 is
	 * selected as the EVPN data-plane encapsulation.  This is the
	 * BUM-flooding counterpart to the End.DT2U SID attached above for
	 * Type-2.
	 *
	 * The PMSI Tunnel Attribute on the Type-3 route stays as
	 * PMSI_TNLTYPE_INGR_REPL; the SID rides as a separate Prefix-SID
	 * type-6 TLV alongside it, which is the only SRv6 carrier in EVPN.
	 */
	if (p->prefix.route_type == BGP_EVPN_IMET_ROUTE && is_vpn_srv6(vpn)) {
		struct srv6_locator *bum_loc = NULL;
		struct in6_addr *bum_sid = NULL;

		/*
		 * Per-EVI End.DT2M SID (VXLAN-decoupled design): allocated by
		 * zebra and reported in ZEBRA_VNI_ADD.
		 */
		if (vpn->srv6_dt2m_sid_valid) {
			bum_sid = &vpn->srv6_dt2m_sid;
			bum_loc = bgp_srv6_locator_lookup(bgp, bgp_get_default());
		}

		/*
		 * As with End.DT2U above: emit the BUM TLV using either the
		 * BGP-instance locator (bum_loc) or the per-EVI locator metadata
		 * shipped by zebra (vpn->srv6_loc_meta_valid), so a
		 * VXLAN-decoupled deployment with per-EVI locators advertises the
		 * End.DT2M SID without an instance-level locator.  Without this
		 * the TLV is dropped and the receiving PE never builds bum-sr6.
		 */
		if (bum_sid && (vpn->srv6_loc_meta_valid || bum_loc)) {
			/* Per-EVI: prefer this EVI's own locator metadata over the
			 * BGP-instance locator (see End.DT2U block above).
			 */
			bool use_meta = vpn->srv6_loc_meta_valid;
			bool usid = use_meta ? vpn->srv6_loc_is_usid
					     : (bum_loc &&
						CHECK_FLAG(bum_loc->flags, SRV6_LOCATOR_USID));
			struct bgp_attr_srv6_service *srv6_l2service =
				XCALLOC(MTYPE_BGP_SRV6_SERVICE,
					sizeof(struct bgp_attr_srv6_service));
			srv6_l2service->sid_flags = 0x00;
			/* uDT2M when the locator is uSID. */
			srv6_l2service->endpoint_behavior = usid ? SRV6_ENDPOINT_BEHAVIOR_UDT2M
								 : SRV6_ENDPOINT_BEHAVIOR_END_DT2M;
			srv6_l2service->loc_block_len =
				use_meta ? vpn->srv6_loc_block_len
					 : (bum_loc ? bum_loc->block_bits_length : 0);
			srv6_l2service->loc_node_len =
				use_meta ? vpn->srv6_loc_node_len
					 : (bum_loc ? bum_loc->node_bits_length : 0);
			srv6_l2service->func_len =
				use_meta ? vpn->srv6_loc_func_len
					 : (bum_loc ? bum_loc->function_bits_length : 0);
			srv6_l2service->arg_len =
				use_meta ? vpn->srv6_loc_arg_len
					 : (bum_loc ? bum_loc->argument_bits_length : 0);
			srv6_l2service->transposition_len = 0;
			srv6_l2service->transposition_offset = 0;
			memcpy(&srv6_l2service->sid, bum_sid, sizeof(struct in6_addr));
			bgp_attr_set_srv6_l2service(&attr, srv6_l2service);
		}
	}

	/* RFC 9252 section 5.1 Symmetric IRB: for SRv6 MAC+IP (Type-2) routes,
	 * attach an L3 service SID (End.DT4 or End.DT6) alongside the L2
	 * DT2U SID above.  The remote PE uses the L3 SID to install the host
	 * IP (/32 or /128) into its IP-VRF with SRv6 encapsulation.
	 * vpn->bgp_vrf is set by bgpevpn_link_to_l3vni() when the VRF has
	 * a DT46 SID (is_srv6_vrf_live).  Requires BOTH the EVI to be
	 * L2-SRv6 (is_vpn_srv6) AND the tenant VRF to be L3-SRv6
	 * (is_srv6_vrf_live).
	 */
	if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE && !is_evpn_prefix_ipaddr_none(p) &&
	    is_vpn_srv6(vpn) && vpn->bgp_vrf && is_srv6_vrf_live(vpn->bgp_vrf)) {
		struct bgp *bgp_vrf = vpn->bgp_vrf;
		bool is_v4 = is_evpn_prefix_ipaddr_v4(p);
		afi_t host_afi = is_v4 ? AFI_IP : AFI_IP6;
		/* Prefer the per-AFI SID (VRF using "sid vpn export auto"
		 * under address-family ipv4/ipv6 unicast) matching this
		 * host route's own AF; fall back to the shared per-VRF SID
		 * ("sid vpn per-vrf export auto") when no per-AFI SID is
		 * configured. Mirrors update_evpn_type5_route()'s per-AFI
		 * fix. Guarding on both loc and sid being non-NULL also
		 * fixes a latent NULL dereference below for VRFs that only
		 * have a per-AFI SID (bgp_vrf->tovpn_sid_locator is NULL in
		 * that case).
		 */
		struct srv6_locator *loc = bgp_vrf->vpn_policy[host_afi].tovpn_sid_locator;
		struct in6_addr *sid = bgp_vrf->vpn_policy[host_afi].tovpn_sid;

		bool wide = CHECK_FLAG(bgp_vrf->vpn_policy[host_afi].flags,
				       BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
		bool shared = false; /* the per-VRF SID, installed as End.DT46 */

		if (!loc || !sid) {
			loc = bgp_vrf->tovpn_sid_locator;
			sid = bgp_vrf->tovpn_sid;
			wide = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);
			shared = true;
		}

		if (loc && sid) {
			struct bgp_attr_srv6_service *l3s =
				XCALLOC(MTYPE_BGP_SRV6_SERVICE,
					sizeof(struct bgp_attr_srv6_service));
			l3s->sid_flags = 0x00;
			if (shared)
				l3s->endpoint_behavior =
					CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
						? SRV6_ENDPOINT_BEHAVIOR_END_DT46_USID
						: SRV6_ENDPOINT_BEHAVIOR_END_DT46;
			else if (is_v4)
				l3s->endpoint_behavior =
					CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
						? SRV6_ENDPOINT_BEHAVIOR_END_DT4_USID
						: SRV6_ENDPOINT_BEHAVIOR_END_DT4;
			else
				l3s->endpoint_behavior =
					CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
						? SRV6_ENDPOINT_BEHAVIOR_END_DT6_USID
						: SRV6_ENDPOINT_BEHAVIOR_END_DT6;
			l3s->loc_block_len = loc->block_bits_length;
			l3s->loc_node_len = loc->node_bits_length;
			/* A wide function does not fit the label: full SID */
			l3s->func_len = wide
						? BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP
						: loc->function_bits_length;
			l3s->arg_len = loc->argument_bits_length;
			/* RFC 9252 §4 transposition scheme - mirrors
			 * update_evpn_type5_route(). Encoded into the route's
			 * second label slot by update_evpn_route_entry() via
			 * bgp_evpn_type2_srv6_transpose_label(), since label[0]
			 * is already the mandatory L2/EVI label for Type-2.
			 */
			if (l3s->func_len <= BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL &&
			    bgp_vrf->l3vni == 0) {
				l3s->transposition_len = loc->function_bits_length;
				l3s->transposition_offset = loc->block_bits_length +
							    loc->node_bits_length;
				IPV6_ADDR_COPY(&l3s->sid, &loc->prefix.prefix);
			} else {
				l3s->transposition_len = 0;
				l3s->transposition_offset = 0;
				IPV6_ADDR_COPY(&l3s->sid, sid);
			}
			bgp_attr_set_srv6_l3service(&attr, l3s);
		}
	}

	/* Include L3 VNI related attributes (RTs, RMAC and MPLS Label2)
	 * for type-2 routes, if they're IPv4 or IPv6 global addresses and
	 * we're advertising L3VNI (VxLAN) or SRv6 VRF SID with these routes.
	 */
	add_l3_attrs = bgp_evpn_route_add_l3_attrs_ok(vpn, p,
						      CHECK_FLAG(bgp_attr_get_es_flags(&attr),
								 ATTR_ES_IS_LOCAL)
							      ? bgp_attr_get_esi(&attr)
							      : NULL);

	if (bgp->evpn_info)
		macvrf_soo = bgp->evpn_info->soo;

	/* Set up extended community. */
	build_evpn_route_extcomm(vpn, &attr, add_l3_attrs, macvrf_soo);

	/* First, create (or fetch) route node within the VNI.
	 * NOTE: There is no RD here.
	 */
	dest = bgp_evpn_vni_node_get(vpn, p, NULL);

	if ((p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) &&
	    (is_evpn_prefix_ipaddr_none(p) == true))
		mac_only = true;

	/* Create or update route entry. */
	route_change = update_evpn_route_entry(
		bgp, vpn, afi, safi, dest, &attr,
		(mac_only ? NULL : &p->prefix.macip_addr.mac), NULL /* ip */, 1,
		&pi, flags, seq, true /* setup_sync */, &old_is_sync);
	assert(pi);
	attr_new = pi->attr;

	/* lock ri to prevent freeing in evpn_route_select_install */
	bgp_path_info_lock(pi);

	/* Perform route selection. Normally, the local route in the
	 * VNI is expected to win and be the best route. However, if
	 * there is a race condition where a host moved from local to
	 * remote and the remote route was received in BGP just prior
	 * to the local MACIP notification from zebra, the remote
	 * route would win, and we should evict the defunct local route
	 * and (re)install the remote route into zebra.
	 */
	evpn_route_select_install(bgp, vpn, dest, pi);
	/*
	 * If the new local route was not selected evict it and tell zebra
	 * to re-add the best remote dest. BGP doesn't retain non-best local
	 * routes.
	 */
	if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
		route_change = 0;
	} else {
		if (!CHECK_FLAG(pi->flags, BGP_PATH_SELECTED)) {
			route_change = 0;
			dest = evpn_cleanup_local_non_best_route(bgp, vpn, dest,
								 pi);
		} else {
			bool new_is_sync;

			/* If the local path already existed and is still the
			 * best path we need to also check if it transitioned
			 * from being a sync path to a non-sync path. If it
			 * it did we need to notify zebra that the sync-path
			 * has been removed.
			 */
			new_is_sync = bgp_evpn_attr_is_sync(pi->attr);
			if (!new_is_sync && old_is_sync) {
				if (CHECK_FLAG(bgp->flags,
					       BGP_FLAG_DELETE_IN_PROGRESS))
					evpn_zebra_uninstall(bgp, vpn, p, pi,
							     true);
				else
					bgp_zebra_route_install(dest, pi, bgp,
								false, vpn,
								true);
			}
		}
	}
	bgp_path_info_unlock(pi);

	if (dest)
		bgp_dest_unlock_node(dest);

	/* The MAC/IP may be the gateway IP of a type-5 route */
	bgp_evpn_gateway_ip_reevaluate(vpn, p);

	/* If this is a new route or some attribute has changed, export the
	 * route to the global table. The route will be advertised to peers
	 * from there. Note that this table is a 2-level tree (RD-level +
	 * Prefix-level) similar to L3VPN routes.
	 */
	if (route_change) {
		struct bgp_path_info *global_pi;

		dest = bgp_evpn_global_node_get(bgp->rib[afi][safi], afi, safi,
						p, &vpn->prd, NULL);
		update_evpn_route_entry(
			bgp, vpn, afi, safi, dest, attr_new, NULL /* mac */,
			NULL /* ip */, 1, &global_pi, flags, seq,
			false /* setup_sync */, NULL /* old_is_sync */);

		if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE && !mac_only) {
			SET_FLAG(global_pi->flags, BGP_PATH_LOCAL_IMPORT_EVPN_RT2_MACIP);
			/*
			 * VRF-only: this reflects the local host route into any
			 * VRF whose import RT matches (symmetric IRB leak).
			 * in_vni_rt=true would also self-import it into this
			 * same VNI's own mac_table/ip_table, since a VNI's
			 * import RT normally equals its own export RT - that
			 * created a second BGP_ROUTE_IMPORTED path_info next
			 * to the BGP_ROUTE_STATIC one already installed by
			 * update_evpn_route_entry() just above, which
			 * "show bgp l2vpn evpn srv6" then printed as an
			 * apparent duplicate MAC/IP entry.
			 */
			bgp_evpn_install_uninstall_table(bgp, afi, safi, bgp_dest_get_prefix(dest),
							 global_pi, 1 /* import */,
							 false /* in_vni_rt */,
							 true /* in_vrf_rt */);
		}

		/* Schedule for processing and unlock node. */
		bgp_process(bgp, dest, global_pi, afi, safi);
		bgp_dest_unlock_node(dest);
	}

	/* Unintern temporary. */
	aspath_unintern(&attr.aspath);
	bgp_attr_extra_discard(&attr);

	return 0;
}

/*
 * Delete EVPN route entry.
 * The entry can be in ESI/VNI table or the global table.
 */
struct bgp_path_info *delete_evpn_route_entry(struct bgp *bgp, afi_t afi, safi_t safi,
					      struct bgp_dest *dest,
					      const struct bgp_path_info *originator,
					      uint32_t addpath_id)
{
	struct bgp_path_info *pi = NULL;

	/* Now, find matching route. */
	if (originator) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!bgp_evpn_is_path_local(bgp, pi))
				continue;

			if (pi->extra->evpn->type5_originator == originator)
				break;
		}
	} else
		pi = bgp_evpn_route_get_local_path(bgp, dest, addpath_id);

	/* Mark route for delete. */
	if (pi) {
		if (BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF))
			zlog_debug("%s: mark EVPN route for delete: prefix %pFX dest %p path %p originator %p addpath %u",
				   __func__, bgp_dest_get_prefix(dest), dest, pi, originator,
				   addpath_id);
		bgp_path_info_mark_for_delete(dest, pi);
	}

	return pi;
}

/* Delete EVPN type5 route */
static int delete_evpn_type5_route(struct bgp *bgp_vrf, const struct bgp_path_info *originator,
				   struct prefix_evpn *evp, uint32_t addpath_id)
{
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct bgp_dest *dest = NULL;
	struct bgp_path_info *pi = NULL;
	struct bgp *bgp_evpn = NULL; /* evpn bgp instance */
	struct prefix_rd *prd = &bgp_vrf->vrf_prd;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return 0;

	if (originator && is_pi_family_vpn(originator)) {
		prd = (struct prefix_rd *)bgp_dest_get_prefix(originator->net->pdest);
	} else if (originator && !bgp_vrf->l3vni && bgp_evpn_path_is_reoriginable(originator)) {
		afi_t src_afi = is_evpn_prefix_ipaddr_v4(evp) ? AFI_IP : AFI_IP6;

		prd = &bgp_vrf->vpn_policy[src_afi].tovpn_rd;
	}

	/* locate the global route entry for this type-5 prefix */
	dest = bgp_evpn_global_node_lookup(bgp_evpn->rib[afi][safi], safi, evp, prd, NULL);
	if (!dest)
		return 0;

	frrtrace(2, frr_bgp, evpn_withdraw_type5, bgp_vrf->vrf_id, evp);

	pi = delete_evpn_route_entry(bgp_evpn, afi, safi, dest, originator, addpath_id);
	if (pi)
		bgp_process(bgp_evpn, dest, pi, afi, safi);
	bgp_dest_unlock_node(dest);
	return 0;
}

/*
 * Delete EVPN route (of type based on prefix) for specified VNI and
 * schedule for processing.
 */
static int delete_evpn_route(struct bgp *bgp, struct bgpevpn *vpn,
			     struct prefix_evpn *p)
{
	struct bgp_dest *dest, *global_dest;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	/* First, locate the route node within the VNI. If it doesn't exist,
	 * there
	 * is nothing further to do.
	 * NOTE: There is no RD here.
	 */
	dest = bgp_evpn_vni_node_lookup(vpn, p, NULL);
	if (!dest)
		return 0;

	/* Next, locate route node in the global EVPN routing table. Note that
	 * this table is a 2-level tree (RD-level + Prefix-level) similar to
	 * L3VPN routes.
	 */
	global_dest = bgp_evpn_global_node_lookup(bgp->rib[afi][safi], safi, p,
						  &vpn->prd, NULL);
	if (global_dest) {
		/* Delete route entry in the global EVPN table. */
		pi = delete_evpn_route_entry(bgp, afi, safi, global_dest, NULL, 0);

		/* Schedule for processing - withdraws to peers happen from
		 * this table.
		 */
		if (pi)
			bgp_process(bgp, global_dest, pi, afi, safi);
		bgp_dest_unlock_node(global_dest);
	}

	/* Delete route entry in the VNI route table. This can just be removed.
	 */
	pi = delete_evpn_route_entry(bgp, afi, safi, dest, NULL, 0);
	if (pi) {
		bgp_path_info_mark_for_delete(dest, pi);
		evpn_route_select_install(bgp, vpn, dest, pi);
	}

	/* dest should still exist due to locking make coverity happy */
	assert(dest);
	bgp_dest_unlock_node(dest);

	/* The MAC/IP may be the gateway IP of a type-5 route */
	bgp_evpn_gateway_ip_reevaluate(vpn, p);

	return 0;
}

void bgp_evpn_update_type2_route_entry(struct bgp *bgp, struct bgpevpn *vpn,
				       struct bgp_dest *dest,
				       struct bgp_path_info *local_pi,
				       const char *caller)
{
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct bgp_path_info *pi;
	struct attr attr;
	struct attr *attr_new;
	uint32_t seq;
	bool add_l3_attrs = false;
	struct bgp_dest *global_dest;
	struct bgp_path_info *global_pi;
	struct prefix_evpn evp;
	int route_change;
	bool old_is_sync = false;
	struct ecommunity *macvrf_soo = NULL;
	uint8_t es_flags;
	uint8_t evpn_flags;
	bool mac_ip = false;

	if (CHECK_FLAG(local_pi->flags, BGP_PATH_REMOVED))
		return;

	/*
	 * VNI table MAC-IP prefixes don't have MAC so make sure it's set from
	 * path info here.
	 */
	if (is_evpn_prefix_ipaddr_none((struct prefix_evpn *)&dest->rn->p)) {
		/* VNI MAC -> Global */
		evpn_type2_prefix_global_copy(
			&evp, (struct prefix_evpn *)&dest->rn->p, NULL /* mac */,
			evpn_type2_path_info_get_ip(local_pi));
	} else {
		/* VNI IP -> Global */
		evpn_type2_prefix_global_copy(
			&evp, (struct prefix_evpn *)&dest->rn->p,
			evpn_type2_path_info_get_mac(local_pi), NULL /* ip */);
		mac_ip = true;
	}

	/*
	 * Build attribute per local route as the MAC mobility and
	 * some other values could differ for different routes. The
	 * attributes will be shared in the hash table.
	 */
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	bgp_evpn_vtep_ip_to_attr_nh(&vpn->originator_ip, &attr);
	es_flags = bgp_attr_get_es_flags(local_pi->attr);
	evpn_flags = bgp_attr_get_evpn_flags(local_pi->attr);

	if (CHECK_FLAG(evpn_flags, ATTR_EVPN_FLAG_DEFAULT_GW)) {
		SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_DEFAULT_GW);
		if (is_evpn_prefix_ipaddr_v6(&evp))
			SET_FLAG(evpn_flags, ATTR_EVPN_FLAG_ROUTER);
	}
	bgp_attr_set_evpn_flags(&attr, evpn_flags);
	bgp_attr_set_esi(&attr, bgp_attr_get_esi(local_pi->attr));
	/*
	 * We are evaluating a change in local/non-local status.
	 * The es_flags need to align with the local ES status
	 */
	if (bgp_evpn_is_esi_local_and_non_bypass(bgp_attr_get_esi(&attr)))
		SET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
	else
		UNSET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
	bgp_attr_set_es_flags(&attr, es_flags);

	bgp_evpn_get_rmac_nexthop(vpn, &evp, &attr, local_pi->extra->evpn->af_flags);
	/* SRv6: Implicit NULL label, SID rides in the L2 Service TLV
	 * (RFC 9252 Sections 6.1.2/6.2).
	 */
	if (is_vpn_srv6(vpn))
		encode_label(MPLS_LABEL_IMPLICIT_NULL, &(attr.label));
	else
		vni2label(vpn->vni, &(attr.label));

	/*
	 * RFC 9252 - attach SRv6 L2 Service SID (End.DT2U) for this local
	 * Type-2 (MAC/IP) route.  Each EVI advertises its OWN per-EVI SID (the
	 * VXLAN-decoupled design: zebra allocates one End.DT2U SID per VNI and
	 * reports it in ZEBRA_VNI_ADD) so multiple EVIs don't collapse onto a
	 * single SID.  Mirrors update_evpn_route().
	 */
	if (is_vpn_srv6(vpn)) {
		struct srv6_locator *loc = NULL;
		struct in6_addr *sid = NULL;

		if (vpn->srv6_dt2u_sid_valid) {
			sid = &vpn->srv6_dt2u_sid;
			loc = bgp_srv6_locator_lookup(bgp, bgp_get_default());
		}

		/*
		 * Same per-EVI fallback as update_evpn_route(): emit the End.DT2U
		 * TLV using either the BGP-instance locator (loc) or the per-EVI
		 * locator metadata shipped by zebra (vpn->srv6_loc_meta_valid).
		 * Without this fallback, this re-origination path (reached from
		 * update_all_type2_routes on VNI_ADD / route refresh) would drop
		 * the TLV whenever there is no instance locator and OVERWRITE the
		 * good route originated by bgp_evpn_local_macip_add — so local
		 * Type-2 MACs would silently lose their End.DT2U SID.
		 */
		if (sid && (vpn->srv6_loc_meta_valid || loc)) {
			/* Per-EVI: prefer this EVI's own locator metadata over the
			 * BGP-instance locator (see End.DT2U block in
			 * update_evpn_route()).
			 */
			bool use_meta = vpn->srv6_loc_meta_valid;
			bool usid = use_meta ? vpn->srv6_loc_is_usid
					     : (loc && CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID));
			struct bgp_attr_srv6_service *srv6_l2service =
				XCALLOC(MTYPE_BGP_SRV6_SERVICE,
					sizeof(struct bgp_attr_srv6_service));
			srv6_l2service->sid_flags = 0x00;
			/* uDT2U when the locator is uSID. */
			srv6_l2service->endpoint_behavior = usid ? SRV6_ENDPOINT_BEHAVIOR_UDT2U
								 : SRV6_ENDPOINT_BEHAVIOR_END_DT2U;
			srv6_l2service->loc_block_len = use_meta ? vpn->srv6_loc_block_len
								 : (loc ? loc->block_bits_length
									: 0);
			srv6_l2service->loc_node_len = use_meta
							       ? vpn->srv6_loc_node_len
							       : (loc ? loc->node_bits_length : 0);
			srv6_l2service->func_len = use_meta
							   ? vpn->srv6_loc_func_len
							   : (loc ? loc->function_bits_length : 0);
			srv6_l2service->arg_len = use_meta ? vpn->srv6_loc_arg_len
							   : (loc ? loc->argument_bits_length : 0);
			srv6_l2service->transposition_len = 0;
			srv6_l2service->transposition_offset = 0;
			memcpy(&srv6_l2service->sid, sid, sizeof(struct in6_addr));
			bgp_attr_set_srv6_l2service(&attr, srv6_l2service);
		}
	}

	/* RFC 9252 section 5.1 Symmetric IRB: attach L3 SID (End.DT4/DT6) alongside
	 * the L2 SID above so the remote PE can install a /32 host route into
	 * its IP-VRF.  Mirrors the equivalent block in update_evpn_route().
	 * L3 SID requires BOTH the EVI to be L2-SRv6 (is_vpn_srv6) AND the
	 * tenant VRF to be L3-SRv6 (is_srv6_vrf_live).
	 */
	if (is_vpn_srv6(vpn) && !is_evpn_prefix_ipaddr_none(&evp) && vpn->bgp_vrf &&
	    is_srv6_vrf_live(vpn->bgp_vrf)) {
		struct bgp *bgp_vrf = vpn->bgp_vrf;
		bool is_v4 = is_evpn_prefix_ipaddr_v4(&evp);
		afi_t host_afi = is_v4 ? AFI_IP : AFI_IP6;
		/* Prefer the per-AFI SID matching this host route's own AF,
		 * falling back to the shared per-VRF SID - see the matching
		 * block in update_evpn_route() for the full rationale. The
		 * loc/sid NULL guard also fixes a latent NULL dereference
		 * below for VRFs with only a per-AFI SID configured.
		 */
		struct srv6_locator *loc = bgp_vrf->vpn_policy[host_afi].tovpn_sid_locator;
		struct in6_addr *sid = bgp_vrf->vpn_policy[host_afi].tovpn_sid;

		bool wide = CHECK_FLAG(bgp_vrf->vpn_policy[host_afi].flags,
				       BGP_VPN_POLICY_TOVPN_SID_FUNC_WIDE);
		bool shared = false; /* the per-VRF SID, installed as End.DT46 */

		if (!loc || !sid) {
			loc = bgp_vrf->tovpn_sid_locator;
			sid = bgp_vrf->tovpn_sid;
			wide = CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_FUNC_WIDE);
			shared = true;
		}

		if (loc && sid) {
			struct bgp_attr_srv6_service *l3s =
				XCALLOC(MTYPE_BGP_SRV6_SERVICE,
					sizeof(struct bgp_attr_srv6_service));
			l3s->sid_flags = 0x00;
			if (shared)
				l3s->endpoint_behavior =
					CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
						? SRV6_ENDPOINT_BEHAVIOR_END_DT46_USID
						: SRV6_ENDPOINT_BEHAVIOR_END_DT46;
			else if (is_v4)
				l3s->endpoint_behavior =
					CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
						? SRV6_ENDPOINT_BEHAVIOR_END_DT4_USID
						: SRV6_ENDPOINT_BEHAVIOR_END_DT4;
			else
				l3s->endpoint_behavior =
					CHECK_FLAG(loc->flags, SRV6_LOCATOR_USID)
						? SRV6_ENDPOINT_BEHAVIOR_END_DT6_USID
						: SRV6_ENDPOINT_BEHAVIOR_END_DT6;
			l3s->loc_block_len = loc->block_bits_length;
			l3s->loc_node_len = loc->node_bits_length;
			/* A wide function does not fit the label: full SID */
			l3s->func_len = wide
						? BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP
						: loc->function_bits_length;
			l3s->arg_len = loc->argument_bits_length;
			/* RFC 9252 §4 transposition scheme - mirrors
			 * update_evpn_type5_route(). Encoded into the route's
			 * second label slot by update_evpn_route_entry() via
			 * bgp_evpn_type2_srv6_transpose_label(), since label[0]
			 * is already the mandatory L2/EVI label for Type-2.
			 */
			if (l3s->func_len <= BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL &&
			    bgp_vrf->l3vni == 0) {
				l3s->transposition_len = loc->function_bits_length;
				l3s->transposition_offset = loc->block_bits_length +
							    loc->node_bits_length;
				IPV6_ADDR_COPY(&l3s->sid, &loc->prefix.prefix);
			} else {
				l3s->transposition_len = 0;
				l3s->transposition_offset = 0;
				IPV6_ADDR_COPY(&l3s->sid, sid);
			}
			bgp_attr_set_srv6_l3service(&attr, l3s);
		}
	}

	/* Add L3 VNI RTs and RMAC for non IPv6 link-local if
	 * using L3 VNI for type-2 routes also.
	 */
	add_l3_attrs = bgp_evpn_route_add_l3_attrs_ok(vpn, &evp,
						      CHECK_FLAG(bgp_attr_get_es_flags(&attr),
								 ATTR_ES_IS_LOCAL)
							      ? bgp_attr_get_esi(&attr)
							      : NULL);

	if (bgp->evpn_info)
		macvrf_soo = bgp->evpn_info->soo;

	/* Set up extended community. */
	build_evpn_route_extcomm(vpn, &attr, add_l3_attrs, macvrf_soo);
	seq = bgp_attr_get_mm_seqnum(local_pi->attr);

	if (bgp_debug_zebra(NULL)) {
		char buf3[ESI_STR_LEN];

		zlog_debug("VRF %s vni %u evp %pFX RMAC %pEA nexthop %pI4 esi %s esf 0x%x from %s",
			   vpn->bgp_vrf ? vrf_id_to_name(vpn->bgp_vrf->vrf_id) : " ", vpn->vni,
			   &evp, bgp_attr_get_rmac(&attr), &attr.mp_nexthop_global_in,
			   esi_to_str(bgp_attr_get_esi(&attr), buf3, sizeof(buf3)),
			   bgp_attr_get_es_flags(&attr), caller);
	}

	/* Update the route entry. */
	route_change = update_evpn_route_entry(
		bgp, vpn, afi, safi, dest, &attr, NULL /* mac */, NULL /* ip */,
		0, &pi, 0, seq, true /* setup_sync */, &old_is_sync);

	assert(pi);
	attr_new = pi->attr;
	/* lock ri to prevent freeing in evpn_route_select_install */
	bgp_path_info_lock(pi);

	/* Perform route selection. Normally, the local route in the
	 * VNI is expected to win and be the best route. However,
	 * under peculiar situations (e.g., tunnel (next hop) IP change
	 * that causes best selection to be based on next hop), a
	 * remote route could win. If the local route is the best,
	 * ensure it is updated in the global EVPN route table and
	 * advertised to peers; otherwise, ensure it is evicted and
	 * (re)install the remote route into zebra.
	 */
	evpn_route_select_install(bgp, vpn, dest, pi);

	if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
		route_change = 0;
	} else {
		if (!CHECK_FLAG(pi->flags, BGP_PATH_SELECTED)) {
			route_change = 0;
			evpn_cleanup_local_non_best_route(bgp, vpn, dest, pi);
		} else {
			bool new_is_sync;

			/* If the local path already existed and is still the
			 * best path we need to also check if it transitioned
			 * from being a sync path to a non-sync path. If it
			 * it did we need to notify zebra that the sync-path
			 * has been removed.
			 */
			new_is_sync = bgp_evpn_attr_is_sync(pi->attr);
			if (!new_is_sync && old_is_sync) {
				if (CHECK_FLAG(bgp->flags,
					       BGP_FLAG_DELETE_IN_PROGRESS))
					(void)evpn_zebra_uninstall(bgp, vpn,
								   &evp, pi,
								   true);
				else
					bgp_zebra_route_install(dest, pi, bgp,
								false, vpn,
								true);
			}
		}
	}


	/* unlock pi */
	bgp_path_info_unlock(pi);

	if (route_change) {
		/* Update route in global routing table. */
		global_dest = bgp_evpn_global_node_get(
			bgp->rib[afi][safi], afi, safi, &evp, &vpn->prd, NULL);
		assert(global_dest);
		update_evpn_route_entry(bgp, vpn, afi, safi, global_dest, attr_new, NULL /* mac */,
					NULL /* ip */, 0, &global_pi, 0,
					bgp_attr_get_mm_seqnum(attr_new), false /* setup_sync */,
					NULL /* old_is_sync */);

		/* Schedule for processing and unlock node. */
		bgp_process(bgp, global_dest, global_pi, afi, safi);

		if (mac_ip) {
			SET_FLAG(global_pi->flags, BGP_PATH_LOCAL_IMPORT_EVPN_RT2_MACIP);
			/* VRF-only self-reflect; see comment at the other
			 * local-origination call site in
			 * bgp_evpn_update_type2_route_entry().
			 */
			bgp_evpn_install_uninstall_table(bgp, afi, safi, (struct prefix *)&evp,
							 global_pi, 1 /* import */,
							 false /* in_vni_rt */,
							 true /* in_vrf_rt */);
		}

		bgp_dest_unlock_node(global_dest);
	}

	/* Unintern temporary. */
	aspath_unintern(&attr.aspath);

	/* Free the stack attr's extra (allocated for the SRv6 L2 Service SID).
	 * When bgp_attr_intern() reuses an existing (duplicate) interned attr the
	 * extra is not transferred, so it must be released here - otherwise the
	 * struct attr_extra leaks (as in update_evpn_route()).
	 */
	bgp_attr_extra_discard(&attr);
}

static void update_type2_route(struct bgp *bgp, struct bgpevpn *vpn,
			       struct bgp_dest *dest)
{
	struct bgp_path_info *tmp_pi;

	const struct prefix_evpn *evp =
		(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return;

	/* Identify local route. */
	tmp_pi = bgp_evpn_route_get_local_path(bgp, dest, 0);
	if (!tmp_pi)
		return;

	bgp_evpn_update_type2_route_entry(bgp, vpn, dest, tmp_pi, __func__);
}

/*
 * Update all type-2 (MACIP) local routes for this VNI - these should also
 * be scheduled for advertise to peers.
 */
static void update_all_type2_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_dest *dest;

	/* Walk this VNI's route MAC & IP table and update local type-2
	 * routes. For any routes updated, update corresponding entry in the
	 * global table too.
	 */
	for (dest = bgp_table_top(vpn->mac_table); dest;
	     dest = bgp_route_next(dest))
		update_type2_route(bgp, vpn, dest);

	for (dest = bgp_table_top(vpn->ip_table); dest;
	     dest = bgp_route_next(dest))
		update_type2_route(bgp, vpn, dest);
}

/*
 * Delete all type-2 (MACIP) local routes for this VNI - only from the
 * global routing table. These are also scheduled for withdraw from peers.
 */
static void delete_global_type2_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	afi_t afi;
	safi_t safi;
	struct bgp_dest *rddest, *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	rddest = bgp_node_lookup(bgp->rib[afi][safi],
				 (struct prefix *)&vpn->prd);
	if (rddest) {
		table = bgp_dest_get_bgp_table_info(rddest);
		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(
					dest);

			if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
				continue;

			pi = delete_evpn_route_entry(bgp, afi, safi, dest, NULL, 0);
			if (pi)
				bgp_process(bgp, dest, pi, afi, safi);
		}

		/* Unlock RD node. */
		bgp_dest_unlock_node(rddest);
	}
}

static struct bgp_dest *delete_vni_type2_route(struct bgp *bgp,
					       struct bgp_dest *dest)
{
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	const struct prefix_evpn *evp =
		(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return dest;

	pi = delete_evpn_route_entry(bgp, afi, safi, dest, NULL, 0);

	/* Route entry in local table gets deleted immediately. */
	if (pi)
		dest = bgp_path_info_reap(dest, pi);

	return dest;
}

static void delete_vni_type2_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_dest *dest;
	const struct prefix_evpn *evp;

	/* Next, walk this VNI's MAC & IP route table and delete local type-2
	 * routes.
	 */
	for (dest = bgp_table_top(vpn->mac_table); dest;
	     dest = bgp_route_next(dest)) {
		dest = delete_vni_type2_route(bgp, dest);
		assert(dest);
	}

	for (dest = bgp_table_top(vpn->ip_table); dest;
	     dest = bgp_route_next(dest)) {
		dest = delete_vni_type2_route(bgp, dest);
		assert(dest);
		evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		bgp_evpn_gateway_ip_reevaluate(vpn, evp);
	}
}

/*
 * Delete all type-2 (MACIP) local routes for this VNI - from the global
 * table as well as the per-VNI route table.
 */
static void delete_all_type2_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	/* First, walk the global route table for this VNI's type-2 local
	 * routes.
	 * EVPN routes are a 2-level table, first get the RD table.
	 */
	delete_global_type2_routes(bgp, vpn);
	delete_vni_type2_routes(bgp, vpn);
}

/*
 * Delete all routes in the per-VNI route table.
 */
static void delete_all_vni_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi, *nextpi;

	/* Walk this VNI's MAC & IP route table and delete all routes. */
	for (dest = bgp_table_top(vpn->mac_table); dest;
	     dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest);
		     (pi != NULL) && (nextpi = pi->next, 1); pi = nextpi) {
			bgp_path_info_mark_for_delete(dest, pi);
			dest = bgp_path_info_reap(dest, pi);

			assert(dest);
		}
	}

	for (dest = bgp_table_top(vpn->ip_table); dest;
	     dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest);
		     (pi != NULL) && (nextpi = pi->next, 1); pi = nextpi) {
			bgp_evpn_remote_ip_hash_del(vpn, pi);
			bgp_path_info_mark_for_delete(dest, pi);
			dest = bgp_path_info_reap(dest, pi);

			assert(dest);
		}
	}
}

/* BUM traffic flood mode per-l2-vni */
static int bgp_evpn_vni_flood_mode_get(struct bgp *bgp,
					struct bgpevpn *vpn)
{
	if (bgp_debug_zebra(NULL))
		zlog_debug("VRF %s vni %u flood mode %d (global flood mode %d)",
			   vpn->bgp_vrf ? vrf_id_to_name(vpn->bgp_vrf->vrf_id) : "UNKNOWN",
			   vpn->vni, vpn->vxlan_flood_ctrl, bgp->vxlan_flood_ctrl);

	/* If per-VNI flood mode is set and differs from global mode,
	 * use per-VNI mode.
	 */
	if (vpn->vxlan_flood_ctrl != VXLAN_FLOOD_INHERIT_GLOBAL &&
	    vpn->vxlan_flood_ctrl != bgp->vxlan_flood_ctrl)
		return vpn->vxlan_flood_ctrl;

	/* if flooding has been globally disabled per-vni mode is
	 * not relevant
	 */
	if (bgp->vxlan_flood_ctrl == VXLAN_FLOOD_DISABLED)
		return VXLAN_FLOOD_DISABLED;

	/* if mcast group ip has been specified we use a PIM-SM MDT */
	if (vpn->mcast_grp.s_addr != INADDR_ANY)
		return VXLAN_FLOOD_PIM_SM;

	/* default is ingress replication */
	return VXLAN_FLOOD_HEAD_END_REPL;
}

/*
 * Update (and advertise) local routes for a VNI. Invoked upon the VNI
 * export RT getting modified or change to tunnel IP. Note that these
 * situations need the route in the per-VNI table as well as the global
 * table to be updated (as attributes change).
 */
int update_routes_for_vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	int ret;
	struct prefix_evpn p;

	/* Transport-scoped enable: advertise SRv6 EVIs only under
	 * `advertise-srv6-evpn`, VXLAN VNIs only under `advertise-all-vni`.
	 */
	if (!vni_advertise_enabled(bgp, vpn))
		return 0;

	update_type1_routes_for_evi(bgp, vpn);

	/* Update and advertise the type-3 route (only one) followed by the
	 * locally learnt type-2 routes (MACIP) - for this VNI.
	 *
	 * RT-3 only if doing head-end replication
	 */
	if (bgp_evpn_vni_flood_mode_get(bgp, vpn)
				== VXLAN_FLOOD_HEAD_END_REPL) {
		build_evpn_type3_prefix(&p, &vpn->originator_ip);
		ret = update_evpn_route(bgp, vpn, &p, 0, 0, NULL);
		if (ret)
			return ret;
	}

	update_all_type2_routes(bgp, vpn);
	return 0;
}

/*
 * SRv6 L2 EVPN (VXLAN-decoupled): install the local End.DT2U/End.DT2M decap
 * route for the EVI whose sr6 / bum-sr6 is the interface that just appeared.
 *
 * The decap install needs an oif that is (a) the EVI's current sr6 ifindex and
 * (b) a known, *operative* interface in bgpd.  Installing on ZEBRA_VNI_ADD alone
 * races the interface-add (oif not yet learned -> "no valid outgoing interface")
 * and, after an sr6 delete/recreate, can use a stale cached oif ("l2dev device
 * not found").  The interface-add hook gives us the freshly created, operative
 * ifindex; we install only the EVI whose reported oif matches it, so a stale
 * cached oif is never used (no IF_ADD ever arrives for a deleted ifindex).
 */
struct evpn_srv6_oif_ctx {
	struct bgp *bgp;
	ifindex_t ifindex;
	bool is_bum_sr6;
};

static void bgp_evpn_srv6_oif_install_cb(struct hash_bucket *bucket, void *arg)
{
	struct bgpevpn *vpn = bucket->data;
	struct evpn_srv6_oif_ctx *ctx = arg;
	bool install = false;

	/*
	 * Only (re)install for the EVI whose decap oif ALREADY matches the
	 * interface that appeared.  The authoritative per-EVI oif is reported
	 * by zebra (ZAPI VNI update carrying SID+oif, refreshed when the sr6
	 * netdev appears via realize_on_bridge) - it must NOT be adopted here.
	 * This callback runs for every EVI, and ctx carries only {ifindex,
	 * role}; adopting an unset (0) oif would bind an unrelated EVI's SID to
	 * this netdev and cross bridge domains.
	 */
	if (ctx->is_bum_sr6) {
		if (!vpn->srv6_dt2m_sid_valid)
			return;
		if (vpn->srv6_dt2m_oif == ctx->ifindex)
			install = true;
	} else {
		if (!vpn->srv6_dt2u_sid_valid)
			return;
		if (vpn->srv6_dt2u_oif == ctx->ifindex)
			install = true;
	}

	if (install)
		bgp_evpn_srv6_install_local_decap(ctx->bgp, vpn);
}

static void bgp_evpn_srv6_oif_clear_cb(struct hash_bucket *bucket, void *arg)

{
	struct bgpevpn *vpn = bucket->data;
	struct evpn_srv6_oif_ctx *ctx = arg;

	if (ctx->is_bum_sr6) {
		if (vpn->srv6_dt2m_oif == ctx->ifindex)
			vpn->srv6_dt2m_oif = 0;
	} else {
		if (vpn->srv6_dt2u_oif == ctx->ifindex)
			vpn->srv6_dt2u_oif = 0;
	}
}

void bgp_evpn_srv6_install_for_ifindex(struct bgp *bgp, ifindex_t ifindex, bool is_bum_sr6)
{
	struct evpn_srv6_oif_ctx ctx = {
		.bgp = bgp,
		.ifindex = ifindex,
		.is_bum_sr6 = is_bum_sr6,
	};

	if (!bgp || !bgp->vnihash || ifindex == 0)
		return;
	hash_iterate(bgp->vnihash, bgp_evpn_srv6_oif_install_cb, &ctx);
}

void bgp_evpn_srv6_clear_oif_for_ifindex(struct bgp *bgp, ifindex_t ifindex, bool is_bum_sr6)
{
	struct evpn_srv6_oif_ctx ctx = {
		.bgp = bgp,
		.ifindex = ifindex,
		.is_bum_sr6 = is_bum_sr6,
	};

	if (!bgp || !bgp->vnihash || ifindex == 0)
		return;
	hash_iterate(bgp->vnihash, bgp_evpn_srv6_oif_clear_cb, &ctx);
}

/* Update Type-2/3 Routes for L2VNI.
 * Called by hash_iterate()
 */
static void update_routes_for_vni_hash(struct hash_bucket *bucket,
				       struct bgp *bgp)
{
	struct bgpevpn *vpn;

	if (!bucket)
		return;

	vpn = (struct bgpevpn *)bucket->data;
	update_routes_for_vni(bgp, vpn);
}

/*
 * Called (via hash_iterate over bgp_evpn->vnihash) from
 * bgp_evpn_handle_peer_established() for every SRv6 L2VNI whose
 * originator was left as the IPv4 router-id (or unset) at VNI-add time
 * because no underlay peer had established yet - see the zero-vtep_ip
 * handling in bgp_zebra_process_local_vni(). A correctly-derived SRv6
 * originator is always IPv6, so any IPv4 value here is definitionally
 * the temporary fallback, not a legitimate one. Re-derives the originator
 * now that a peer is up, then re-triggers Type-1/2/3 route origination
 * for it. A no-op for VNIs whose originator is already IPv6 (i.e.
 * already valid).
 */

/*
 * Same class of startup race as the originator fixup below, for the RD
 * instead: bgp_evpn_derive_auto_rd() can run before bgp->router_id is set
 * (zebra can realize this EVI and notify bgpd before bgpd finishes applying
 * its own "bgp router-id" config line), producing an AS-based RD (see
 * bgp_evpn_derive_auto_rd()'s fallback) instead of the intended
 * router-id-based one. bgp_router_id_set()'s own hook is supposed to fix
 * this up when the router-id is actually set, but its IPV4_ADDR_SAME
 * early-return can defeat that on some restarts, leaving the fallback RD
 * stuck permanently even once a real router-id is available.
 * Peer-Established is a late, reliable point by which router-id should
 * have long since settled, so use it as a second chance: if this VNI's RD
 * is still auto (not user-configured) and still AS-based while router-id
 * is now valid, re-derive and re-advertise. A no-op once the RD is already
 * router-id-based.
 */
static int delete_withdraw_vni_routes(struct bgp *bgp, struct bgpevpn *vpn);
static void delete_withdraw_vrf_routes(struct bgp *bgp_vrf);

static void bgp_evpn_srv6_refresh_vni_rd(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (!is_rd_configured(vpn) && bgp->router_id.s_addr != INADDR_ANY) {
		uint16_t rd_type = decode_rd_type(vpn->prd.val);

		if (rd_type == RD_TYPE_AS || rd_type == RD_TYPE_AS4) {
			/* The routes already advertised carry the old RD: withdraw
			 * them before it changes, as the router-id update path
			 * does, or they would stay on the peers.
			 */
			delete_withdraw_vni_routes(bgp, vpn);
			bgp_evpn_derive_auto_rd(bgp, vpn);
			update_advertise_vni_routes(bgp, vpn);
		}
	}
}

/*
 * Same startup race, same second-chance-on-Established fix, but for the
 * VRF-level RD (bgp_vrf->vrf_prd) used by Type-5 routes instead of the
 * per-VNI RD used by Type-2/3. bgp_evpn_handle_peer_established()'s Type-5
 * re-trigger block re-advertises Type-5 routes on every peer-Established,
 * but without this it re-sends them with whatever RD is already stuck on
 * the VRF - it never fixes the RD itself, unlike the Type-2 path above.
 */
static void bgp_evpn_srv6_refresh_vrf_rd(struct bgp *bgp_vrf)
{
	if (!is_vrf_rd_configured(bgp_vrf) && bgp_vrf->router_id.s_addr != INADDR_ANY) {
		uint16_t rd_type = decode_rd_type(bgp_vrf->vrf_prd.val);

		if (rd_type == RD_TYPE_AS || rd_type == RD_TYPE_AS4) {
			/* Withdraw the Type-5 routes carrying the old RD first. The
			 * caller re-advertises them under the new one.
			 */
			delete_withdraw_vrf_routes(bgp_vrf);
			bgp_evpn_derive_auto_rd_for_vrf(bgp_vrf);
		}
	}
}

static void handle_tunnel_ip_change(struct bgp *bgp_vrf, struct bgp *bgp_evpn,
				    struct bgpevpn *vpn, struct ipaddr *originator_ip);

static void bgp_evpn_srv6_refresh_vni_originator_hash(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct bgpevpn *vpn;
	struct ipaddr originator;

	if (!bucket)
		return;

	vpn = (struct bgpevpn *)bucket->data;

	/* Only SRv6 EVIs fall back to a local session address. The originator
	 * of a VXLAN VNI is its configured VTEP address and must stay as is.
	 */
	if (!is_vpn_srv6(vpn))
		return;

	bgp_evpn_srv6_refresh_vni_rd(bgp, vpn);

	if (IS_IPADDR_V6(&vpn->originator_ip))
		return;

	if (!bgp_evpn_srv6_local_originator(bgp, &originator))
		return;

	/* The originator is part of the Type-3 route key and of the tunnel-IP
	 * hash, so withdraw the old Type-3 route and move the hash entry before
	 * rebuilding the routes.
	 */
	handle_tunnel_ip_change(NULL, bgp, vpn, &originator);

	if (is_vni_live(vpn))
		update_routes_for_vni(bgp, vpn);
}

/*
 * Delete (and withdraw) local routes for specified VNI from the global
 * table and per-VNI table. After this, remove all other routes from
 * the per-VNI table. Invoked upon the VNI being deleted or EVPN
 * (advertise-all-vni) being disabled.
 */
static int delete_routes_for_vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	int ret;
	struct prefix_evpn p;

	/* Delete and withdraw locally learnt type-2 routes (MACIP)
	 * followed by type-3 routes (only one) - for this VNI.
	 */
	delete_all_type2_routes(bgp, vpn);

	build_evpn_type3_prefix(&p, &vpn->originator_ip);

	/*
	 * To handle the following scenario:
	 *  - Say, the new zebra announce fifo list has few vni Evpn prefixes yet
	 *    to be sent to zebra.
	 *  - At this point if we have triggers like "no advertise-all-vni" or
	 *    "networking restart", where a vni is going down.
	 *
	 * Perform the below
	 *    1) send withdraw routes to zebra immediately in case it is installed.
	 *    2) before we blow up the vni table, we need to walk the list and
	 *       pop all the dest whose za_vpn points to this vni.
	 */
	SET_FLAG(bgp->flags, BGP_FLAG_VNI_DOWN);
	ret = delete_evpn_route(bgp, vpn, &p);
	UNSET_FLAG(bgp->flags, BGP_FLAG_VNI_DOWN);
	if (ret)
		return ret;

	/* Delete all routes from the per-VNI table. */
	delete_all_vni_routes(bgp, vpn);
	return 0;
}

/*
 * There is a flood mcast IP address change. Update the mcast-grp and
 * remove the type-3 route if any. A new type-3 route will be generated
 * post tunnel_ip update if the new flood mode is head-end-replication.
 */
static int bgp_evpn_mcast_grp_change(struct bgp *bgp, struct bgpevpn *vpn,
		struct in_addr mcast_grp)
{
	struct prefix_evpn p;

	vpn->mcast_grp = mcast_grp;

	if (is_vni_live(vpn)) {
		build_evpn_type3_prefix(&p, &vpn->originator_ip);
		delete_evpn_route(bgp, vpn, &p);
	}

	return 0;
}

/*
 * If there is a tunnel endpoint IP address (VTEP-IP) change for this VNI.
     - Deletes tip_hash entry for old VTEP-IP
     - Adds tip_hash entry/refcount for new VTEP-IP
     - Deletes prior type-3 route for L2VNI (if needed)
     - Updates originator_ip
 * Note: Route re-advertisement happens elsewhere after other processing
 * other changes.
 */
static void handle_tunnel_ip_change(struct bgp *bgp_vrf, struct bgp *bgp_evpn,
				    struct bgpevpn *vpn,
				    struct ipaddr *originator_ip)
{
	struct prefix_evpn p;
	struct ipaddr old_vtep_ip;

	if (bgp_vrf) /* L3VNI */
		old_vtep_ip = bgp_vrf->originator_ip;
	else /* L2VNI */
		old_vtep_ip = vpn->originator_ip;

	/* TIP didn't change, nothing to do */
	if (ipaddr_is_same(&old_vtep_ip, originator_ip))
		return;

	/* If L2VNI is not live, we only need to update the originator_ip.
	 * L3VNIs are updated immediately, so we can't bail out early.
	 */
	if (!bgp_vrf && !is_vni_live(vpn)) {
		vpn->originator_ip = *originator_ip;
		return;
	}

	/* Update the tunnel-ip hash */
	bgp_tip_del(bgp_evpn, &old_vtep_ip);
	if (bgp_tip_add(bgp_evpn, originator_ip))
		/* The originator_ip was not already present in the
		 * bgp martian next-hop table as a tunnel-ip, so we
		 * need to go back and filter routes matching the new
		 * martian next-hop.
		 */
		bgp_filter_evpn_routes_upon_martian_change(bgp_evpn,
							   BGP_MARTIAN_TUN_IP);

	if (!bgp_vrf) {
		/* Need to withdraw type-3 route as the originator IP is part
		 * of the key.
		 */
		build_evpn_type3_prefix(&p, &vpn->originator_ip);
		delete_evpn_route(bgp_evpn, vpn, &p);

		vpn->originator_ip = *originator_ip;
	} else
		bgp_vrf->originator_ip = *originator_ip;

	return;
}

static struct bgp_path_info *
bgp_create_evpn_bgp_path_info(struct bgp_path_info *parent_pi,
			      struct bgp_dest *dest, struct attr *attr)
{
	struct attr *attr_new;
	struct bgp_path_info *pi;

	/* Add (or update) attribute to hash. */
	attr_new = bgp_attr_intern(attr);

	/* Create new route with its attribute. */
	pi = info_make(parent_pi->type, BGP_ROUTE_IMPORTED, 0, parent_pi->peer,
		       attr_new, dest);
	SET_FLAG(pi->flags, BGP_PATH_VALID);
	bgp_path_info_extra_get(pi);
	if (!pi->extra->vrfleak)
		pi->extra->vrfleak =
			XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
				sizeof(struct bgp_path_info_extra_vrfleak));
	pi->extra->vrfleak->parent = bgp_path_info_lock(parent_pi);
	bgp_dest_lock_node((struct bgp_dest *)parent_pi->net);
	if (parent_pi->extra)
		pi->extra->igpmetric = parent_pi->extra->igpmetric;

	if (BGP_PATH_INFO_NUM_LABELS(parent_pi))
		pi->extra->labels = bgp_labels_intern(parent_pi->extra->labels);

	bgp_path_info_extra_propagate(pi, parent_pi);

	bgp_path_info_add(dest, pi);

	return pi;
}

/*
 * According to draft-ietf-bess-evpn-ipvpn-interworking-13, strip the following
 * extended communities for VRF routes imported from EVPN.
 *
 *   a. BGP Encapsulation extended communities.
 *   b. Route Target extended communities.
 *   c. All the extended communities of type EVPN.
 */
static bool bgp_evpn_filter_ecommunity(uint8_t *val, uint8_t size, void *arg)
{
	switch (val[0]) {
	case ECOMMUNITY_ENCODE_AS:
	case ECOMMUNITY_ENCODE_IP:
	case ECOMMUNITY_ENCODE_AS4:
		if (val[1] == ECOMMUNITY_ROUTE_TARGET)
			return false;
		break;
	case ECOMMUNITY_ENCODE_OPAQUE:
		if (val[1] == ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP)
			return false;
		break;
	case ECOMMUNITY_ENCODE_EVPN:
		return false;
	}
	return true;
}

static bool bgp_evpn_filter_vpn_ecommunity(uint8_t *val, uint8_t size, void *arg)
{
	switch (val[0]) {
	case ECOMMUNITY_ENCODE_OPAQUE:
	case ECOMMUNITY_ENCODE_OPAQUE_NON_TRANS:
		if (val[1] == ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP)
			return false;
		break;
	case ECOMMUNITY_ENCODE_EVPN:
		return false;
	}
	return true;
}

/*
 * Install route entry into the VRF routing table and invoke route selection.
 */
static int install_evpn_route_entry_in_vrf(struct bgp *bgp_vrf,
					   const struct prefix_evpn *evp,
					   struct bgp_path_info *parent_pi)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct attr attr;
	struct attr *attr_new;
	int ret = 0;
	struct prefix p;
	struct prefix *pp = &p;
	afi_t afi = 0;
	safi_t safi = 0;
	bool new_pi = false;
	bool use_l3nhg = false;
	bool is_l3nhg_active = false;
	char buf1[INET6_ADDRSTRLEN];
	struct bgp_route_evpn *bre;
	struct ecommunity *ecom;
	uint8_t es_flags;

	memset(pp, 0, sizeof(struct prefix));
	ip_prefix_from_evpn_prefix(evp, pp);

	if (bgp_debug_zebra(NULL))
		zlog_debug(
			"vrf %s: import evpn prefix %pFX parent %p flags 0x%x",
			vrf_id_to_name(bgp_vrf->vrf_id), evp, parent_pi,
			parent_pi->flags);

	if (bgp_vrf->vrf_id == VRF_UNKNOWN)
		return -1;

	/* Create (or fetch) route within the VRF. */
	/* NOTE: There is no RD here. */
	if (is_evpn_prefix_ipaddr_v4(evp)) {
		afi = AFI_IP;
		safi = SAFI_UNICAST;
		dest = bgp_node_get(bgp_vrf->rib[afi][safi], pp);
	} else if (is_evpn_prefix_ipaddr_v6(evp)) {
		afi = AFI_IP6;
		safi = SAFI_UNICAST;
		dest = bgp_node_get(bgp_vrf->rib[afi][safi], pp);
	} else
		return 0;

	/* EVPN routes may carry either an IPv4 or IPv6 next hop corresponding
	 * to the remote VTEP. When importing into a VRF, IPv6 host/prefix routes
	 * use an IPv6 MP nexthop. For IPv4 routes, set the legacy NEXT_HOP
	 * attribute only when the imported nexthop is IPv4; IPv6 nexthops are
	 * preserved as MP nexthops.
	 */
	bgp_attr_dup_into(&attr, parent_pi->attr);
	bre = bgp_attr_get_evpn_overlay(&attr);

	/* RFC 9252 section 5.1 Symmetric IRB: if the remote Type-2 route carries both
	 * an L2 SID (srv6_l2service / DT2U) and an L3 SID (srv6_l3service / DT4
	 * or DT6), use the L3 SID as the nexthop for the IP-VRF entry.
	 * The egress PE will perform SRv6 End.DT4/DT6 decap and lookup in
	 * its IP-VRF, providing symmetric IRB without a VxLAN tunnel.
	 */
	if (is_srv6_vrf_live(bgp_vrf) && bgp_attr_get_srv6_l3service(parent_pi->attr) &&
	    !IN6_IS_ADDR_UNSPECIFIED(&bgp_attr_get_srv6_l3service(parent_pi->attr)->sid)) {
		/* Use the BGP peer's session address (underlay, e.g. fd00::2)
		 * as the nexthop so zebra can resolve it via the connected
		 * underlay interface.  The SID in srv6_l3service carries the
		 * SRv6 encap instruction (ZAPI_NEXTHOP_FLAG_SEG6).
		 */
		if (parent_pi->peer->connection && parent_pi->peer->connection->su_remote &&
		    parent_pi->peer->connection->su_remote->sa.sa_family == AF_INET6) {
			IPV6_ADDR_COPY(&attr.mp_nexthop_global,
				       &parent_pi->peer->connection->su_remote->sin6.sin6_addr);
			attr.mp_nexthop_len = IPV6_MAX_BYTELEN;
		} else {
			attr.nexthop = attr.mp_nexthop_global_in;
			SET_FLAG(attr.flag, ATTR_FLAG_BIT(BGP_ATTR_NEXT_HOP));
		}
		if (bgp_debug_zebra(NULL))
			zlog_debug("SRv6 IRB: L3 SID %pI6, nexthop %pI6 for %pFX in vrf %s",
				   &bgp_attr_get_srv6_l3service(parent_pi->attr)->sid,
				   &attr.mp_nexthop_global, pp, vrf_id_to_name(bgp_vrf->vrf_id));
	} else if (bre && bre->type == OVERLAY_INDEX_GATEWAY_IP) {
		/*
		 * If gateway IP overlay index is specified in the NLRI of
		 * EVPN RT-5, this gateway IP should be used as the nexthop
		 * for the prefix in the VRF
		 */
		if (bgp_debug_zebra(NULL)) {
			zlog_debug("Install gateway IP %s as nexthop for prefix %pFX in vrf %s",
				   inet_ntop(pp->family, &bre->gw_ip, buf1,
					     sizeof(buf1)),
				   pp, vrf_id_to_name(bgp_vrf->vrf_id));
		}

		if (afi == AFI_IP6) {
			memcpy(&attr.mp_nexthop_global, &bre->gw_ip.ipaddr_v6,
			       sizeof(struct in6_addr));
			attr.mp_nexthop_len = IPV6_MAX_BYTELEN;
		} else {
			attr.nexthop = bre->gw_ip.ipaddr_v4;
			bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		}
	} else {
		if (afi == AFI_IP) {
			if (!BGP_ATTR_MP_NEXTHOP_LEN_IP6(&attr)) {
				attr.nexthop = attr.mp_nexthop_global_in;
				bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
			}
		} else if (afi == AFI_IP6) {
			evpn_convert_nexthop_to_ipv6(&attr);
		}
	}

	es_flags = bgp_attr_get_es_flags(&attr);

	bgp_evpn_es_vrf_use_nhg(bgp_vrf, bgp_attr_get_esi(parent_pi->attr), &use_l3nhg,
				&is_l3nhg_active, NULL);
	if (use_l3nhg)
		SET_FLAG(es_flags, ATTR_ES_L3_NHG_USE);
	if (is_l3nhg_active)
		SET_FLAG(es_flags, ATTR_ES_L3_NHG_ACTIVE);
	bgp_attr_set_es_flags(&attr, es_flags);

	ecom = ecommunity_filter(bgp_attr_get_ecommunity(&attr), bgp_evpn_filter_ecommunity, NULL);
	bgp_attr_set_ecommunity(&attr, ecom);

	/* Check if route entry is already present. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->extra && pi->extra->vrfleak &&
		    (struct bgp_path_info *)pi->extra->vrfleak->parent ==
			    parent_pi)
			break;

	if (!pi) {
		pi = bgp_create_evpn_bgp_path_info(parent_pi, dest, &attr);
		new_pi = true;
	} else {
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) && attrhash_cmp(pi->attr, &attr) &&
		    bgp_path_info_extra_same(pi, parent_pi)) {
			bgp_dest_unlock_node(dest);
			bgp_attr_extra_discard(&attr);
			return 0;
		}
		/* The attribute has changed. */
		/* Add (or update) attribute to hash. */
		attr_new = bgp_attr_intern(&attr);

		/* Restore route, if needed. */
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			bgp_path_info_restore(dest, pi);

		/* Mark if nexthop has changed. */
		if (afi == AFI_IP) {
			bool old_v6nh = BGP_ATTR_MP_NEXTHOP_LEN_IP6(pi->attr);
			bool new_v6nh = BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr_new);

			if (old_v6nh != new_v6nh ||
			    (old_v6nh && !IPV6_ADDR_SAME(&pi->attr->mp_nexthop_global,
							 &attr_new->mp_nexthop_global)) ||
			    (!old_v6nh && !IPV4_ADDR_SAME(&pi->attr->nexthop, &attr_new->nexthop)))
				SET_FLAG(pi->flags, BGP_PATH_IGP_CHANGED);
		} else if (afi == AFI_IP6 && !IPV6_ADDR_SAME(&pi->attr->mp_nexthop_global,
							     &attr_new->mp_nexthop_global))
			SET_FLAG(pi->flags, BGP_PATH_IGP_CHANGED);

		bgp_path_info_set_flag(dest, pi, BGP_PATH_ATTR_CHANGED);
		/* Unintern existing, set to new. */
		bgp_attr_unintern(&pi->attr);
		pi->attr = attr_new;
		pi->uptime = monotime(NULL);
		bgp_path_info_extra_propagate(pi, parent_pi);
	}

	bgp_dest_set_defer_flag(dest, false);

	/*
	 * An RT-5 can carry an overlay index (RFC 9136, Table 1). With a GW IP
	 * overlay index it works like a static route "prefix X via GW IP Y".
	 * The BGP next hop is meaningless, and the originator need not be in
	 * the path to X. Traffic for X must be sent to Y, so Y MUST resolve,
	 * and the path is only valid while it does.
	 *
	 * Y is resolved by nexthop tracking in this VRF, and only with
	 * enable-resolve-overlay-index. In addition, Y must be a host known
	 * from a MAC/IP route (RT-2), either in the EVI of the L2VNI SVI that
	 * Y resolves over, or in any EVI of this VRF if Y resolves over the
	 * L3VNI SVI (symmetric IRB host route). See
	 * bgp_evpn_is_gateway_ip_resolved().
	 */
	if (bre && bre->type == OVERLAY_INDEX_GATEWAY_IP) {
		if (bgp_find_or_add_nexthop(bgp_vrf, bgp_vrf, afi, safi, pi, NULL, 0, NULL, NULL))
			bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
		else {
			if (BGP_DEBUG(nht, NHT)) {
				inet_ntop(pp->family, &bre->gw_ip, buf1,
					  sizeof(buf1));
				zlog_debug("%s: gateway IP NH unresolved",
					   buf1);
			}
			bgp_path_info_unset_flag(dest, pi, BGP_PATH_VALID);
		}
	} else {
		/*
		 * A route without GW IP. It is an RT-2 MAC+IP host route, or an
		 * RT-5 for the Interface-less IP-VRF-to-IP-VRF Model (RFC 9136,
		 * 4.4.1) with no ESI, no GW IP, and with the Router's MAC
		 * extended community and the label (L3VNI) set. Note that the
		 * Router's MAC is an overlay index type in Table 1 too. For this
		 * RT-5 case Table 1 gives the overlay index as "MAC or None",
		 * depending on local policy:
		 * - MAC: resolve the Router's MAC recursively via an RT-2 that
		 *   advertises it, and forward to the VTEP of that RT-2. RFC
		 *   9136 uses it in the example of 4.4.3 (Interface-ful
		 *   IP-VRF-to-IP-VRF with Unnumbered SBD IRB).
		 * - None: no recursive resolution. Forward to the BGP next hop,
		 *   the VTEP, with the label. The Router's MAC is only used as
		 *   inner destination MAC.
		 * FRR always uses None. "None" without any Router's MAC is the
		 * IP NVO tunnel case only. VXLAN is an Ethernet NVO tunnel, so
		 * the Router's MAC must be present. An ESI overlay index is not
		 * resolved here either.
		 *
		 * The VRF path is only imported while its parent EVPN path is
		 * valid, and the parent tracks the VTEP in the underlay. So the
		 * VRF path needs no nexthop tracking of its own and is valid,
		 * as bgp_create_evpn_bgp_path_info() makes a new one. Only the
		 * GW IP branch above links a VRF path to nexthop tracking, and
		 * only it and that tracking clear BGP_PATH_VALID. A linked path
		 * therefore had a GW IP before, so unlink it. Marking the path
		 * valid repairs a GW IP that did not resolve, and changes
		 * nothing on any other update.
		 */
		if (!new_pi) {
			if (pi->nexthop)
				bgp_unlink_nexthop(pi);
			bgp_path_info_set_flag(dest, pi, BGP_PATH_VALID);
		}
		/*
		 * The nexthop of this route is a VTEP and thus only meaningful
		 * within EVPN. When the VRF re-advertises this route to a
		 * non-EVPN peer, for example a CE via IPv4 unicast, announce
		 * ourselves as next hop. A GW IP path does not get this, its GW
		 * IP is reachable in the VRF and stays the next hop.
		 */
		bgp_path_info_set_flag(dest, pi, BGP_PATH_ANNC_NH_SELF);
	}

	/* Link path to evpn nexthop */
	bgp_evpn_path_nh_add(bgp_vrf, pi);

	bgp_aggregate_increment(bgp_vrf, bgp_dest_get_prefix(dest), pi, afi,
				safi);

	/* Perform route selection and update zebra, if required. */
	bgp_process(bgp_vrf, dest, pi, afi, safi);

	/* Process for route leaking. */
	vpn_leak_from_vrf_update(bgp_get_default(), bgp_vrf, pi);

	if (bgp_debug_zebra(NULL)) {
		struct ipaddr nhip = {};

		if (pi->net->rn->p.family == AF_INET6)
			ipaddr_set_v6(&nhip, &pi->attr->mp_nexthop_global);
		else
			ipaddr_set_v4(&nhip, pi->attr->nexthop);

		zlog_debug("... %s pi %s dest %p (l %d) pi %p (l %d, f 0x%x) nh %pIA",
			   new_pi ? "new" : "update",
			   bgp_vrf->name_pretty, dest,
			   bgp_dest_get_lock_count(dest), pi, pi->lock,
			   pi->flags, &nhip);
	}

	bgp_dest_unlock_node(dest);

	bgp_attr_extra_discard(&attr);

	return ret;
}

/*
 * Common handling for vni route tables install/selection.
 */
static int install_evpn_route_entry_in_vni_common(
	struct bgp *bgp, struct bgpevpn *vpn, const struct prefix_evpn *p,
	struct bgp_dest *dest, struct bgp_path_info *parent_pi)
{
	struct bgp_path_info *pi;
	struct bgp_path_info *local_pi;
	struct attr *attr_new;
	int ret;
	bool old_local_es = false;
	bool new_local_es;

	/* Check if route entry is already present. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->extra && pi->extra->vrfleak &&
		    (struct bgp_path_info *)pi->extra->vrfleak->parent ==
			    parent_pi)
			break;

	if (!pi) {
		/* Create an info */
		pi = bgp_create_evpn_bgp_path_info(parent_pi, dest,
						    parent_pi->attr);

		if (p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
			if (is_evpn_type2_dest_ipaddr_none(dest))
				evpn_type2_path_info_set_ip(
					pi, p->prefix.macip_addr.ip);
			else
				evpn_type2_path_info_set_mac(
					pi, p->prefix.macip_addr.mac);
		}

		new_local_es = bgp_evpn_attr_is_local_es(pi->attr);
	} else {
		/* Return early if attributes haven't changed
		 * and dest isn't flagged for removal.
		 * dest will be unlocked by either
		 * install_evpn_route_entry_in_vni_mac() or
		 * install_evpn_route_entry_in_vni_ip()
		 */
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    attrhash_cmp(pi->attr, parent_pi->attr))
			return 0;
		/* The attribute has changed. */
		/* Add (or update) attribute to hash. */
		attr_new = bgp_attr_intern(parent_pi->attr);

		/* Restore route, if needed. */
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			bgp_path_info_restore(dest, pi);

		/* Mark if nexthop has changed. */
		if (pi->attr->mp_nexthop_len != attr_new->mp_nexthop_len) {
			/* Nexthop address family changed */
			SET_FLAG(pi->flags, BGP_PATH_IGP_CHANGED);
		} else if (BGP_ATTR_MP_NEXTHOP_LEN_IP6(pi->attr)) {
			/* IPv6 nexthop */
			if (!IPV6_ADDR_SAME(&pi->attr->mp_nexthop_global,
					    &attr_new->mp_nexthop_global))
				SET_FLAG(pi->flags, BGP_PATH_IGP_CHANGED);
			/* Also check link-local nexthop if present */
			else if ((pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
				  pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) &&
				 !IPV6_ADDR_SAME(&pi->attr->mp_nexthop_local,
						 &attr_new->mp_nexthop_local))
				SET_FLAG(pi->flags, BGP_PATH_IGP_CHANGED);
		} else if (pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4 ||
			   pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV4) {
			/* IPv4 nexthop in mp_nexthop_global_in */
			if (!IPV4_ADDR_SAME(&pi->attr->mp_nexthop_global_in,
					    &attr_new->mp_nexthop_global_in))
				SET_FLAG(pi->flags, BGP_PATH_IGP_CHANGED);
		} else {
			/* IPv4 nexthop in nexthop field */
			if (!IPV4_ADDR_SAME(&pi->attr->nexthop, &attr_new->nexthop))
				SET_FLAG(pi->flags, BGP_PATH_IGP_CHANGED);
		}

		old_local_es = bgp_evpn_attr_is_local_es(pi->attr);
		new_local_es = bgp_evpn_attr_is_local_es(attr_new);
		/* If ESI is different or if its type has changed we
		 * need to reinstall the path in zebra
		 */
		if ((old_local_es != new_local_es) ||
		    memcmp(bgp_attr_get_esi(pi->attr), bgp_attr_get_esi(attr_new), sizeof(esi_t))) {
			if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
				zlog_debug("VNI %d path %pFX chg to %s es",
					   vpn->vni, &pi->net->rn->p,
					   new_local_es ? "local" : "non-local");
			bgp_path_info_set_flag(dest, pi, BGP_PATH_ATTR_CHANGED);
		}
		/* IMET PMSI changes update the remote VTEP flood mode in zebra. */
		if (p->prefix.route_type == BGP_EVPN_IMET_ROUTE &&
		    bgp_attr_get_pmsi_tnl_type(pi->attr) != bgp_attr_get_pmsi_tnl_type(attr_new))
			bgp_path_info_set_flag(dest, pi, BGP_PATH_ATTR_CHANGED);

		/*
		 * SRv6 L2 SID change requires a zebra reinstall:
		 * evpn_route_select_install() only calls zebra when
		 * BGP_PATH_ATTR_CHANGED is set (for same-path updates).
		 * The ESI check above does not cover an SRv6 SID change
		 * (e.g. remote peer migrates from legacy to uSID range).
		 * Without this flag the old sr6 interface in the kernel
		 * keeps its stale segs= attribute indefinitely.
		 */
		{
			struct bgp_attr_srv6_service *old_svc =
				bgp_attr_get_srv6_l2service(pi->attr);
			struct bgp_attr_srv6_service *new_svc =
				bgp_attr_get_srv6_l2service(attr_new);
			bool old_l2 = (old_svc != NULL);
			bool new_l2 = (new_svc != NULL);
			struct in6_addr old_eff = in6addr_any;
			struct in6_addr new_eff = in6addr_any;
			bool eff_changed = false;

			/*
			 * Compare the EFFECTIVE forwarding SID, not the raw
			 * svc->sid.  Zebra programs svc->sid transposed with the
			 * route label at (transposition_offset, transposition_len)
			 * - see evpn_l2vni_remote_sid().  A peer can change the
			 * transposition fields (or the label) while leaving
			 * svc->sid unchanged; a raw-address compare would miss
			 * that, leave BGP_PATH_ATTR_CHANGED unset, and
			 * evpn_route_select_install() would then skip the zebra
			 * update, stranding traffic on the old reconstructed SID.
			 * Reconstruct each side with its own path's label: the old
			 * path (pi) for the installed SID, the incoming path
			 * (parent_pi) for the new one.
			 */
			if (old_l2)
				evpn_l2vni_remote_sid(old_svc, pi, &old_eff);
			if (new_l2)
				evpn_l2vni_remote_sid(new_svc, parent_pi, &new_eff);
			if (old_l2 && new_l2)
				eff_changed = !IPV6_ADDR_SAME(&old_eff, &new_eff);

			if (old_l2 != new_l2 || eff_changed) {
				if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
					zlog_debug("VNI %u path %pFX SRv6 L2 forwarding SID changed %pI6 -> %pI6, setting ATTR_CHANGED",
						   vpn->vni, &pi->net->rn->p, &old_eff, &new_eff);
				bgp_path_info_set_flag(dest, pi, BGP_PATH_ATTR_CHANGED);
			}
		}

		/* Unintern existing, set to new. */
		bgp_attr_unintern(&pi->attr);
		pi->attr = attr_new;
		pi->uptime = monotime(NULL);
	}

	bgp_dest_set_defer_flag(dest, false);

	/* Add this route to remote IP hashtable */
	bgp_evpn_remote_ip_hash_add(vpn, pi);

	/* Perform route selection and update zebra, if required. */
	ret = evpn_route_select_install(bgp, vpn, dest, pi);

	/* if the best path is a local path with a non-zero ES
	 * sync info against the local path may need to be updated
	 * when a remote path is added/updated (including changes
	 * from sync-path to remote-path)
	 */
	local_pi = bgp_evpn_route_get_local_path(bgp, dest, 0);
	if (local_pi && (old_local_es || new_local_es))
		bgp_evpn_update_type2_route_entry(bgp, vpn, dest, local_pi,
						  __func__);

	return ret;
}

/*
 * Common handling for vni route tables uninstall/selection.
 */
static int uninstall_evpn_route_entry_in_vni_common(
	struct bgp *bgp, struct bgpevpn *vpn, const struct prefix_evpn *p,
	struct bgp_dest *dest, struct bgp_path_info *parent_pi)
{
	struct bgp_path_info *pi;
	struct bgp_path_info *local_pi;
	int ret;

	/* Find matching route entry. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->extra && pi->extra->vrfleak &&
		    (struct bgp_path_info *)pi->extra->vrfleak->parent ==
			    parent_pi)
			break;

	if (!pi)
		return 0;

	bgp_evpn_remote_ip_hash_del(vpn, pi);

	/* Mark entry for deletion */
	bgp_path_info_mark_for_delete(dest, pi);

	/* Perform route selection and update zebra, if required. */
	ret = evpn_route_select_install(bgp, vpn, dest, pi);

	/* if the best path is a local path with a non-zero ES
	 * sync info against the local path may need to be updated
	 * when a remote path is deleted
	 */
	local_pi = bgp_evpn_route_get_local_path(bgp, dest, 0);
	if (local_pi && bgp_evpn_attr_is_local_es(local_pi->attr))
		bgp_evpn_update_type2_route_entry(bgp, vpn, dest, local_pi,
						  __func__);

	return ret;
}

/*
 * Install route entry into VNI IP table and invoke route selection.
 */
static int install_evpn_route_entry_in_vni_ip(struct bgp *bgp,
					      struct bgpevpn *vpn,
					      const struct prefix_evpn *p,
					      struct bgp_path_info *parent_pi)
{
	int ret;
	struct bgp_dest *dest;

	/* Ignore MAC Only Type-2 */
	if ((p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) &&
	    (is_evpn_prefix_ipaddr_none(p) == true))
		return 0;

	/* Create (or fetch) route within the VNI IP table. */
	dest = bgp_evpn_vni_ip_node_get(vpn->ip_table, p, parent_pi);

	ret = install_evpn_route_entry_in_vni_common(bgp, vpn, p, dest,
						     parent_pi);

	bgp_dest_unlock_node(dest);

	return ret;
}

/*
 * Install route entry into VNI MAC table and invoke route selection.
 */
static int install_evpn_route_entry_in_vni_mac(struct bgp *bgp,
					       struct bgpevpn *vpn,
					       const struct prefix_evpn *p,
					       struct bgp_path_info *parent_pi)
{
	int ret;
	struct bgp_dest *dest;

	/* Only type-2 routes go into this table */
	if (p->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return 0;

	/* Create (or fetch) route within the VNI MAC table. */
	dest = bgp_evpn_vni_mac_node_get(vpn->mac_table, p, parent_pi);

	ret = install_evpn_route_entry_in_vni_common(bgp, vpn, p, dest,
						     parent_pi);

	bgp_dest_unlock_node(dest);

	return ret;
}

/*
 * Uninstall route entry from VNI IP table and invoke route selection.
 */
static int uninstall_evpn_route_entry_in_vni_ip(struct bgp *bgp,
						struct bgpevpn *vpn,
						const struct prefix_evpn *p,
						struct bgp_path_info *parent_pi)
{
	int ret;
	struct bgp_dest *dest;

	/* Ignore MAC Only Type-2 */
	if ((p->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) &&
	    (is_evpn_prefix_ipaddr_none(p) == true))
		return 0;

	/* Locate route within the VNI IP table. */
	dest = bgp_evpn_vni_ip_node_lookup(vpn->ip_table, p, parent_pi);
	if (!dest)
		return 0;

	ret = uninstall_evpn_route_entry_in_vni_common(bgp, vpn, p, dest,
						       parent_pi);

	bgp_dest_unlock_node(dest);

	return ret;
}

/*
 * Uninstall route entry from VNI IP table and invoke route selection.
 */
static int
uninstall_evpn_route_entry_in_vni_mac(struct bgp *bgp, struct bgpevpn *vpn,
				      const struct prefix_evpn *p,
				      struct bgp_path_info *parent_pi)
{
	int ret;
	struct bgp_dest *dest;

	/* Only type-2 routes go into this table */
	if (p->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
		return 0;

	/* Locate route within the VNI MAC table. */
	dest = bgp_evpn_vni_mac_node_lookup(vpn->mac_table, p, parent_pi);
	if (!dest)
		return 0;

	ret = uninstall_evpn_route_entry_in_vni_common(bgp, vpn, p, dest,
						       parent_pi);

	bgp_dest_unlock_node(dest);

	return ret;
}
/*
 * Uninstall route entry from the VRF routing table and send message
 * to zebra, if appropriate.
 */
int uninstall_evpn_route_entry_in_vrf(struct bgp *bgp_vrf, const struct prefix_evpn *evp,
				      struct bgp_path_info *parent_pi)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	int ret = 0;
	struct prefix p;
	struct prefix *pp = &p;
	afi_t afi = 0;
	safi_t safi = 0;

	memset(pp, 0, sizeof(struct prefix));
	ip_prefix_from_evpn_prefix(evp, pp);

	if (bgp_debug_zebra(NULL))
		zlog_debug(
			"vrf %s: unimport evpn prefix %pFX parent %p flags 0x%x",
			vrf_id_to_name(bgp_vrf->vrf_id), evp, parent_pi,
			parent_pi->flags);

	/* Locate route within the VRF. */
	/* NOTE: There is no RD here. */
	if (is_evpn_prefix_ipaddr_v4(evp)) {
		afi = AFI_IP;
		safi = SAFI_UNICAST;
		dest = bgp_node_lookup(bgp_vrf->rib[afi][safi], pp);
	} else {
		afi = AFI_IP6;
		safi = SAFI_UNICAST;
		dest = bgp_node_lookup(bgp_vrf->rib[afi][safi], pp);
	}

	if (!dest)
		return 0;

	/* Find matching route entry. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->extra && pi->extra->vrfleak &&
		    (struct bgp_path_info *)pi->extra->vrfleak->parent ==
			    parent_pi)
			break;

	if (!pi) {
		bgp_dest_unlock_node(dest);
		return 0;
	}

	if (bgp_debug_zebra(NULL)) {
		struct ipaddr nhip = {};

		if (pi->net->rn->p.family == AF_INET6)
			ipaddr_set_v6(&nhip, &pi->attr->mp_nexthop_global);
		else
			ipaddr_set_v4(&nhip, pi->attr->nexthop);

		zlog_debug("... delete pi %s dest %p (l %d) pi %p (l %d, f 0x%x) nh %pIA",
			   bgp_vrf->name_pretty, dest,
			   bgp_dest_get_lock_count(dest), pi, pi->lock,
			   pi->flags, &nhip);
	}

	/* Process for route leaking. */
	vpn_leak_from_vrf_withdraw(bgp_get_default(), bgp_vrf, pi);

	bgp_aggregate_decrement(bgp_vrf, bgp_dest_get_prefix(dest), pi, afi,
				safi);

	/*
	 * Force a zebra reinstall only when this path is the selected path
	 * or a multipath member. Those are the paths zebra installed.
	 * Withdrawing any other import still runs best-path selection, but
	 * must not bump the version and reinstall an unchanged best path.
	 */
	if (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED) || CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH))
		SET_FLAG(dest->flags, BGP_NODE_PROCESS_CLEAR);

	/* Mark entry for deletion */
	bgp_path_info_mark_for_delete(dest, pi);

	/* Unlink path to evpn nexthop */
	bgp_evpn_path_nh_del(bgp_vrf, pi);

	/* Perform route selection and update zebra, if required. */
	bgp_process(bgp_vrf, dest, pi, afi, safi);

	/* Unlock route node. */
	bgp_dest_unlock_node(dest);

	return ret;
}

/*
 * Install route entry into the VNI routing tables.
 */
static int install_evpn_route_entry(struct bgp *bgp, struct bgpevpn *vpn,
				    const struct prefix_evpn *p,
				    struct bgp_path_info *parent_pi)
{
	int ret = 0;
	char prefix_str[PREFIX2STR_BUFFER] = { 0 };
	struct prefix tmp;

	/* Transport-scoped import gate: a remote EVPN route is imported into a
	 * VNI only while its transport is enabled.  install_evpn_route_entry()
	 * is the single import choke point, so this also covers the zebra-driven
	 * fifo walk (install_evpn_remote_route_per_l2vni) and the per-route
	 * import list (install_uninstall_route_in_vnis) that bypass the bulk
	 * install_uninstall_routes_for_vni() gate.  Uninstall has its own path
	 * (uninstall_evpn_route_entry) and is never gated, so a disable can
	 * always tear down.
	 */
	if (!vni_advertise_enabled(bgp, vpn))
		return 0;

	if (bgp_debug_update(parent_pi->peer, NULL, NULL, 1) || bgp_debug_zebra(NULL))
		zlog_debug(
			"%s (%u): Installing EVPN %pFX route in VNI %u IP/MAC table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

	tmp.family = p->family;
	tmp.prefixlen = p->prefixlen;
	tmp.u.prefix_evpn = p->prefix;
	prefix2str(&tmp, prefix_str, sizeof(prefix_str));
	frrtrace(4, frr_bgp, upd_evpn_route_entry, 1, bgp->vrf_id, prefix_str, vpn->vni);

	ret = install_evpn_route_entry_in_vni_mac(bgp, vpn, p, parent_pi);

	if (ret) {
		flog_err(
			EC_BGP_EVPN_FAIL,
			"%s (%u): Failed to install EVPN %pFX route in VNI %u MAC table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

		return ret;
	}

	ret = install_evpn_route_entry_in_vni_ip(bgp, vpn, p, parent_pi);

	if (ret) {
		flog_err(
			EC_BGP_EVPN_FAIL,
			"%s (%u): Failed to install EVPN %pFX route in VNI %u IP table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

		return ret;
	}

	return ret;
}

/*
 * Uninstall route entry from the VNI routing tables.
 */
static int uninstall_evpn_route_entry(struct bgp *bgp, struct bgpevpn *vpn,
				      const struct prefix_evpn *p,
				      struct bgp_path_info *parent_pi)
{
	int ret = 0;
	char prefix_str[PREFIX2STR_BUFFER] = { 0 };
	struct prefix tmp;

	if (bgp_debug_update(parent_pi->peer, NULL, NULL, 1))
		zlog_debug(
			"%s (%u): Uninstalling EVPN %pFX route from VNI %u IP/MAC table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

	tmp.family = p->family;
	tmp.prefixlen = p->prefixlen;
	tmp.u.prefix_evpn = p->prefix;
	prefix2str(&tmp, prefix_str, sizeof(prefix_str));
	frrtrace(4, frr_bgp, upd_evpn_route_entry, 0, bgp->vrf_id, prefix_str, vpn->vni);

	ret = uninstall_evpn_route_entry_in_vni_ip(bgp, vpn, p, parent_pi);

	if (ret) {
		flog_err(
			EC_BGP_EVPN_FAIL,
			"%s (%u): Failed to uninstall EVPN %pFX route from VNI %u IP table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

		return ret;
	}

	ret = uninstall_evpn_route_entry_in_vni_mac(bgp, vpn, p, parent_pi);

	if (ret) {
		flog_err(
			EC_BGP_EVPN_FAIL,
			"%s (%u): Failed to uninstall EVPN %pFX route from VNI %u MAC table",
			vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, p, vpn->vni);

		return ret;
	}

	return ret;
}

/*
 * Given a route entry and a VRF, see if this route entry should be
 * imported into the VRF i.e., RTs match + Site-of-Origin check passes.
 */
static int is_route_matching_for_vrf(struct bgp *bgp_vrf, struct bgp_path_info *pi)
{
	struct attr *attr = pi->attr;
	struct ecommunity *ecom;
	struct bgp *bgp_evpn;
	uint32_t i;

	assert(attr);
	/* Route should have valid RT to be even considered. */
	if (!bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES))
		return 0;

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size)
		return 0;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT, "vrf import rt lookup - evpn instance not created yet");
		return 0;
	}

	/* For each extended community RT, see if it matches this VNI. If any RT
	 * matches, we're done.
	 */
	for (i = 0; i < ecom->size; i++) {
		uint8_t *pnt;
		uint8_t type, sub_type;
		struct ecommunity_val *eval;
		uint32_t local_admin_nbo;
		struct bgp_evpn_vrf_fq_irt_node *fq_irt;
		struct bgp_evpn_vrf_wildcard_irt_node *wildcard_irt;

		/* Only deal with RTs */
		pnt = (ecom->val + (i * ecom->unit_size));
		eval = (struct ecommunity_val *)(ecom->val + (i * ecom->unit_size));
		type = *pnt++;
		sub_type = *pnt++;
		if (sub_type != ECOMMUNITY_ROUTE_TARGET)
			continue;

		/* See if this RT matches specified VNIs import RTs */
		fq_irt = bgp_evpn_lookup_vrf_fq_irt_node(bgp_evpn, eval);
		if (fq_irt && listnode_lookup(fq_irt->vrfs, bgp_vrf))
			return 1;

		/* Also check for a wildcard (non-exact) match, on the
		 * local-admin sub-field alone. This is to facilitate using
		 * VNI as the RT for EBGP peering too.
		 */
		if (bgp_evpn_wildcard_rt_local_admin_from_eval(type, eval, &local_admin_nbo)) {
			wildcard_irt = bgp_evpn_lookup_vrf_wildcard_irt_node(bgp_evpn,
									     local_admin_nbo);
			if (wildcard_irt && listnode_lookup(wildcard_irt->vrfs, bgp_vrf))
				return 1;
		}
	}

	return 0;
}

/*
 * Given a route entry and a VNI, see if this route entry should be
 * imported into the VNI i.e., RTs match.
 */
static int is_route_matching_for_vni(struct bgp *bgp, struct bgpevpn *vpn, struct bgp_path_info *pi)
{
	struct attr *attr = pi->attr;
	struct ecommunity *ecom;
	uint32_t i;

	assert(attr);
	/* Route should have valid RT to be even considered. */
	if (!bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES))
		return 0;

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size)
		return 0;

	/* For each extended community RT, see if it matches this VNI. If any RT
	 * matches, we're done.
	 */
	for (i = 0; i < ecom->size; i++) {
		uint8_t *pnt;
		uint8_t type, sub_type;
		struct ecommunity_val *eval;
		uint32_t local_admin_nbo;
		struct bgp_evpn_l2vni_fq_irt_node *fq_irt;
		struct bgp_evpn_l2vni_wildcard_irt_node *wildcard_irt;

		/* Only deal with RTs */
		pnt = (ecom->val + (i * ecom->unit_size));
		eval = (struct ecommunity_val *)(ecom->val + (i * ecom->unit_size));
		type = *pnt++;
		sub_type = *pnt++;
		if (sub_type != ECOMMUNITY_ROUTE_TARGET)
			continue;

		/* See if this RT matches specified VNIs import RTs */
		fq_irt = bgp_evpn_lookup_l2vni_fq_irt_node(bgp, eval);
		if (fq_irt && listnode_lookup(fq_irt->vnis, vpn))
			return 1;

		/* Also check for a wildcard (non-exact) match, on the
		 * local-admin sub-field alone. This is to facilitate using
		 * VNI as the RT for EBGP peering too.
		 */
		if (bgp_evpn_wildcard_rt_local_admin_from_eval(type, eval, &local_admin_nbo)) {
			wildcard_irt = bgp_evpn_lookup_l2vni_wildcard_irt_node(bgp,
									       local_admin_nbo);
			if (wildcard_irt && listnode_lookup(wildcard_irt->vnis, vpn))
				return 1;
		}
	}

	return 0;
}

static bool bgp_evpn_route_matches_macvrf_soo(struct bgp_path_info *pi,
					      const struct prefix_evpn *evp)
{
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct ecommunity *macvrf_soo;
	bool ret = false;

	if (!bgp_evpn || !bgp_evpn->evpn_info)
		return false;

	/* We only stamp the mac-vrf soo on routes from our local L2VNI.
	 * No need to filter additional EVPN routes that originated outside
	 * the MAC-VRF/L2VNI.
	 */
	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE &&
	    evp->prefix.route_type != BGP_EVPN_IMET_ROUTE)
		return false;

	macvrf_soo = bgp_evpn->evpn_info->soo;
	ret = route_matches_soo(pi, macvrf_soo);

	if (ret && bgp_debug_zebra(NULL)) {
		char *ecom_str;

		ecom_str = ecommunity_ecom2str(macvrf_soo,
					       ECOMMUNITY_FORMAT_ROUTE_MAP, 0);
		zlog_debug(
			"import of evpn prefix %pFX skipped, local mac-vrf soo %s",
			evp, ecom_str);
		ecommunity_strfree(&ecom_str);
	}

	return ret;
}

/* This API will scan evpn routes for checking attribute's rmac
 * matches with bgp instance router mac. It avoid installing
 * route into bgp vrf table and remote rmac in bridge table.
 */
static int bgp_evpn_route_rmac_self_check(struct bgp *bgp_vrf,
					  const struct prefix_evpn *evp,
					  struct bgp_path_info *pi)
{
	/* evpn route could have learnt prior to L3vni has come up,
	 * perform rmac check before installing route and
	 * remote router mac.
	 * The route will be removed from global bgp table once
	 * SVI comes up with MAC and stored in hash, triggers
	 * bgp_mac_rescan_all_evpn_tables.
	 *
	 * Skip this check for SRv6 routes: RMAC is always zero for SRv6
	 * (the concept doesn't apply) so a zero RMAC is NOT an indicator
	 * of a self-originated route.
	 */
	if (is_zero_mac(bgp_attr_get_rmac(pi->attr)))
		return 0;

	if (memcmp(&bgp_vrf->rmac, bgp_attr_get_rmac(pi->attr), ETH_ALEN) == 0) {
		/* Only do expensive string formatting if debug or trace is enabled. */
		if (bgp_debug_update(pi->peer, NULL, NULL, 1) ||
		    frrtrace_enabled(frr_bgp, upd_prefix_denied_due_to_self_mac)) {
			char prefix_str[PREFIX2STR_BUFFER] = { 0 };
			char attr_str[BUFSIZ] = { 0 };
			struct prefix tmp;

			bgp_dump_attr(pi->attr, attr_str, sizeof(attr_str));

			if (bgp_debug_update(pi->peer, NULL, NULL, 1))
				zlog_debug("%s: bgp %u prefix %pFX with attr %s - DENIED due to self mac",
					   __func__, bgp_vrf->vrf_id, evp, attr_str);

			tmp.family = evp->family;
			tmp.prefixlen = evp->prefixlen;
			tmp.u.prefix_evpn = evp->prefix;
			prefix2str(&tmp, prefix_str, sizeof(prefix_str));
			frrtrace(3, frr_bgp, upd_prefix_denied_due_to_self_mac, bgp_vrf->vrf_id,
				 prefix_str, attr_str);
		}

		return 1;
	}

	return 0;
}

/* don't import hosts that are locally attached */
bool bgp_evpn_skip_vrf_import_of_local_es(struct bgp *bgp_vrf, const struct prefix_evpn *evp,
					  struct bgp_path_info *pi, int install)
{
	const esi_t *esi;

	if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		esi = bgp_evpn_attr_get_esi(pi->attr);

		/* Don't import routes that point to a local destination */
		if (bgp_evpn_attr_is_local_es(pi->attr)) {
			if (BGP_DEBUG(evpn_mh, EVPN_MH_RT)) {
				char esi_buf[ESI_STR_LEN];

				zlog_debug(
					"vrf %s of evpn prefix %pFX skipped, local es %s",
					install ? "import" : "unimport", evp,
					esi_to_str(esi, esi_buf,
						   sizeof(esi_buf)));
			}
			return true;
		}
	}
	return false;
}

/*
 * Install or uninstall a mac-ip route in the provided vrf if
 * there is a rt match
 */
int bgp_evpn_route_entry_install_if_vrf_match(struct bgp *bgp_vrf,
					      struct bgp_path_info *pi,
					      int install)
{
	int ret = 0;
	const struct prefix_evpn *evp =
		(const struct prefix_evpn *)bgp_dest_get_prefix(pi->net);

	/* Consider "valid" remote routes applicable for this VRF. */
	if (!(CHECK_FLAG(pi->flags, BGP_PATH_VALID) && pi->type == ZEBRA_ROUTE_BGP &&
	      pi->sub_type == BGP_ROUTE_NORMAL))
		return 0;

	if (is_route_matching_for_vrf(bgp_vrf, pi)) {
		if (bgp_evpn_route_rmac_self_check(bgp_vrf, evp, pi))
			return 0;

		/* don't import hosts that are locally attached */
		if (install && (bgp_evpn_skip_vrf_import_of_local_es(
					bgp_vrf, evp, pi, install) ||
				bgp_evpn_route_matches_macvrf_soo(pi, evp)))
			return 0;

		if (install)
			ret = install_evpn_route_entry_in_vrf(bgp_vrf, evp, pi);
		else
			ret = uninstall_evpn_route_entry_in_vrf(bgp_vrf, evp,
								pi);

		if (ret)
			flog_err(EC_BGP_EVPN_FAIL,
				 "Failed to %s EVPN %pFX route in VRF %s",
				 install ? "install" : "uninstall", evp,
				 vrf_id_to_name(bgp_vrf->vrf_id));
	}

	return ret;
}

/*
 * Install or uninstall mac-ip routes are appropriate for this
 * particular VRF.
 */
static int install_uninstall_routes_for_vrf(struct bgp *bgp_vrf, bool install)
{
	afi_t afi;
	safi_t safi;
	struct bgp_dest *rd_dest, *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;
	int ret;
	struct bgp *bgp_evpn = NULL;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;
	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return -1;

	/* Walk entire global routing table and evaluate routes which could be
	 * imported into this VRF. Note that we need to loop through all global
	 * routes to determine which route matches the import rt on vrf
	 */
	for (rd_dest = bgp_table_top(bgp_evpn->rib[afi][safi]); rd_dest;
	     rd_dest = bgp_route_next(rd_dest)) {
		table = bgp_dest_get_bgp_table_info(rd_dest);
		if (!table)
			continue;

		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(
					dest);

			/* if not mac-ip route skip this route */
			if (!(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE ||
			      evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE))
				continue;

			/* if not a mac+ip route skip this route */
			if (!(is_evpn_prefix_ipaddr_v4(evp) || is_evpn_prefix_ipaddr_v6(evp)))
				continue;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next) {
				ret = bgp_evpn_route_entry_install_if_vrf_match(bgp_vrf, pi,
										install);
				if (ret) {
					bgp_dest_unlock_node(rd_dest);
					bgp_dest_unlock_node(dest);
					return ret;
				}
			}
		}
	}

	return 0;
}

#define BGP_PROC_L2VNI_LIMIT 10
static int install_evpn_remote_route_per_l2vni(struct bgp *bgp, struct bgp_path_info *pi,
					       const struct prefix_evpn *evp)
{
	int ret = 0;
	uint8_t vni_iter = 0;
	struct bgpevpn *t_vpn = NULL;
	struct bgpevpn *t_vpn_next = NULL;

	for (t_vpn = zebra_l2_vni_first(&bm->zebra_l2_vni_head);
	     t_vpn && vni_iter < BGP_PROC_L2VNI_LIMIT; t_vpn = t_vpn_next) {
		t_vpn_next = zebra_l2_vni_next(&bm->zebra_l2_vni_head, t_vpn);
		vni_iter++;
		/*
		 * Skip install/uninstall if the route entry is not needed to
		 * be imported into the VNI i.e. RTs dont match
		 */
		if (!is_route_matching_for_vni(bgp, t_vpn, pi))
			continue;

		ret = install_evpn_route_entry(bgp, t_vpn, evp, pi);

		if (ret) {
			flog_err(EC_BGP_EVPN_FAIL,
				 "%u: Failed to install EVPN %s route in VNI %u during BP",
				 bgp->vrf_id, bgp_evpn_route_type_str[evp->prefix.route_type].str,
				 t_vpn->vni);
			zebra_l2_vni_del(&bm->zebra_l2_vni_head, t_vpn);

			return ret;
		}
	}

	return 0;
}

/*
 * Install or uninstall routes of specified type that are appropriate for this
 * particular VNI.
 */
int install_uninstall_routes_for_vni(struct bgp *bgp, struct bgpevpn *vpn, bool install)
{
	afi_t afi;
	safi_t safi;
	struct bgp_dest *rd_dest, *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;
	int ret = 0;
	uint8_t count = 0;
	bool walk_fifo = false;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	if (!bgp) {
		walk_fifo = true;
		bgp = bgp_get_evpn();
		if (!bgp) {
			zlog_warn("%s: No BGP EVPN instance found...", __func__);

			return -1;
		}
	}

	/* Transport-scoped enable: skip IMPORT for a specific VNI whose transport
	 * is not enabled.  This is an early-out for the specific-VNI path
	 * (walk_fifo == false) that avoids walking the whole global RIB; the fifo
	 * walk is gated per route downstream in install_evpn_route_entry().
	 * Uninstall is never gated so a disable can always tear down.
	 */
	if (!walk_fifo && install && !vni_advertise_enabled(bgp, vpn))
		return 0;

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("%s: Total %u L2VNI VPNs pending to be processed for remote route installation",
			   __func__, (uint32_t)zebra_l2_vni_count(&bm->zebra_l2_vni_head));
	/*
	 * Walk entire global routing table and evaluate routes which could be
	 * imported into this VPN. Note that we cannot just look at the routes
	 * for the VNI's RD - remote routes applicable for this VNI could have
	 * any RD.
	 * Note: EVPN routes are a 2-level table.
	 */
	for (rd_dest = bgp_table_top(bgp->rib[afi][safi]); rd_dest;
	     rd_dest = bgp_route_next(rd_dest)) {
		table = bgp_dest_get_bgp_table_info(rd_dest);
		if (!table)
			continue;

		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			const struct prefix_evpn *evp =
				(const struct prefix_evpn *)bgp_dest_get_prefix(
					dest);

			/* Proceed only for AD, MAC_IP and IMET routes */
			switch (evp->prefix.route_type) {
			case BGP_EVPN_AD_ROUTE:
			case BGP_EVPN_MAC_IP_ROUTE:
			case BGP_EVPN_IMET_ROUTE:
				break;
			case BGP_EVPN_ES_ROUTE:
			case BGP_EVPN_IP_PREFIX_ROUTE:
				continue;
			}

			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next) {
				/*
				 * Skip install/uninstall if
				 * - Not a valid remote routes
				 * - Install & evpn route matchesi macvrf SOO
				 */
				if (!(CHECK_FLAG(pi->flags, BGP_PATH_VALID) &&
				      pi->type == ZEBRA_ROUTE_BGP &&
				      pi->sub_type == BGP_ROUTE_NORMAL) ||
				    (install && bgp_evpn_route_matches_macvrf_soo(pi, evp)))
					continue;

				if (walk_fifo) {
					ret = install_evpn_remote_route_per_l2vni(bgp, pi, evp);
					if (ret) {
						bgp_dest_unlock_node(rd_dest);
						bgp_dest_unlock_node(dest);
						return ret;
					}
				} else {
					/*
					 * Skip install/uninstall if the route
					 * entry is not needed to be imported
					 * into the VNI i.e. RTs dont match
					 */
					if (!is_route_matching_for_vni(bgp, vpn, pi))
						continue;

					if (install)
						ret = install_evpn_route_entry(bgp, vpn, evp, pi);
					else
						ret = uninstall_evpn_route_entry(bgp, vpn, evp, pi);

					if (ret) {
						flog_err(EC_BGP_EVPN_FAIL,
							 "%u: Failed to %s EVPN %s route in VNI %u",
							 bgp->vrf_id,
							 install ? "install" : "uninstall",
							 bgp_evpn_route_type_str[evp->prefix.route_type]
								 .str,
							 vpn->vni);

						bgp_dest_unlock_node(rd_dest);
						bgp_dest_unlock_node(dest);
						return ret;
					}
				}
			}
		}
	}

	if (walk_fifo) {
		while (count < BGP_PROC_L2VNI_LIMIT) {
			vpn = zebra_l2_vni_pop(&bm->zebra_l2_vni_head);
			if (!vpn)
				return 0;

			UNSET_FLAG(vpn->flags, VNI_FLAG_ADD);
			count++;
		}
	}

	return 0;
}

/* Install any existing remote routes applicable for this VRF into VRF RIB. This
 * is invoked upon l3vni-add or l3vni import rt change
 */
static int install_routes_for_vrf(struct bgp *bgp_vrf)
{
	return install_uninstall_routes_for_vrf(bgp_vrf, true);
}

void bgp_evpn_install_routes_in_vrf(struct bgp *bgp_vrf)
{
	install_routes_for_vrf(bgp_vrf);
}

/*
 * Install any existing remote routes applicable for this VNI into its
 * routing table. This is invoked when a VNI becomes "live" or its Import
 * RT is changed.
 */
static int install_routes_for_vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	/*
	 * Install type-3 routes followed by type-2 routes - the ones applicable
	 * for this VNI.
	 */
	return install_uninstall_routes_for_vni(bgp, vpn, true);
}

/* uninstall routes from l3vni vrf. */
static int uninstall_routes_for_vrf(struct bgp *bgp_vrf)
{
	return install_uninstall_routes_for_vrf(bgp_vrf, false);
}

/*
 * Uninstall any existing remote routes for this VNI. One scenario in which
 * this is invoked is upon an import RT change.
 */
static int uninstall_routes_for_vni(struct bgp *bgp, struct bgpevpn *vpn)
{
	/*
	 * Uninstall type-2 routes followed by type-3 routes - the ones
	 * applicable for this VNI.
	 */
	return install_uninstall_routes_for_vni(bgp, vpn, false);
}

/*
 * Install or uninstall route in matching VRFs (list).
 */
static int install_uninstall_route_in_vrfs(struct bgp *bgp_def, afi_t afi,
					   safi_t safi, struct prefix_evpn *evp,
					   struct bgp_path_info *pi,
					   struct list *vrfs, int install)
{
	struct bgp *bgp_vrf;
	struct listnode *node, *nnode;

	/* Only type-2/type-5 routes go into a VRF */
	if (!(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE
	      || evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE))
		return 0;

	/* if it is type-2 route and not a mac+ip route skip this route */
	if ((evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
	    && !(is_evpn_prefix_ipaddr_v4(evp)
		 || is_evpn_prefix_ipaddr_v6(evp)))
		return 0;

	/* Never import our own locally-originated route back into a VRF as if
	 * it were a remote one - the VRF already has the connected/local entry
	 * it was generated from. The other import path guards this with
	 * bgp_evpn_route_rmac_self_check(), but that is RMAC-based and so is
	 * bypassed for SRv6, where the RMAC is always zero; and
	 * bgp_evpn_skip_vrf_import_of_local_es() below only catches
	 * ES/multihoming, so a zero-ESI single-homed SRv6 IRB host route passes
	 * straight through. Comparing against peer_self is reliable regardless
	 * of AFI or encapsulation.
	 */
	if (pi->peer == bgp_def->peer_self)
		return 0;

	for (ALL_LIST_ELEMENTS(vrfs, node, nnode, bgp_vrf)) {
		int ret;

		/* don't import hosts that are locally attached */
		if (install && bgp_evpn_skip_vrf_import_of_local_es(
				       bgp_vrf, evp, pi, install))
			return 0;

		if (install)
			ret = install_evpn_route_entry_in_vrf(bgp_vrf, evp, pi);
		else
			ret = uninstall_evpn_route_entry_in_vrf(bgp_vrf, evp,
								pi);

		if (ret) {
			flog_err(EC_BGP_EVPN_FAIL,
				 "%u: Failed to %s prefix %pFX in VRF %s",
				 bgp_def->vrf_id,
				 install ? "install" : "uninstall", evp,
				 vrf_id_to_name(bgp_vrf->vrf_id));
			return ret;
		}
	}

	return 0;
}

/*
 * Install or uninstall route in matching VNIs (list).
 */
static int install_uninstall_route_in_vnis(struct bgp *bgp, afi_t afi,
					   safi_t safi, struct prefix_evpn *evp,
					   struct bgp_path_info *pi,
					   struct list *vnis, int install)
{
	struct bgpevpn *vpn;
	struct listnode *node, *nnode;

	for (ALL_LIST_ELEMENTS(vnis, node, nnode, vpn)) {
		int ret;

		if (!is_vni_live(vpn))
			continue;

		if (install)
			ret = install_evpn_route_entry(bgp, vpn, evp, pi);
		else
			ret = uninstall_evpn_route_entry(bgp, vpn, evp, pi);

		if (ret) {
			flog_err(EC_BGP_EVPN_FAIL,
				 "%u: Failed to %s EVPN %s route in VNI %u",
				 bgp->vrf_id, install ? "install" : "uninstall",
				 evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE
					 ? "MACIP"
					 : "IMET",
				 vpn->vni);
			return ret;
		}
	}

	return 0;
}

static bool bgp_evpn_type5_route_has_tunnel_encap(const struct bgp_path_info *pi)
{
	struct ecommunity *ecom;
	uint32_t i;

	ecom = bgp_attr_get_ecommunity(pi->attr);
	if (!ecom)
		return false;

	for (i = 0; i < ecom->size; i++) {
		bgp_encap_types tnl_type;

		if (ecommunity_tunnel_type(ecom, i, &tnl_type))
			return true;
	}

	return false;
}

static bool bgp_evpn_type5_route_is_vpn(const struct prefix_evpn *evp,
					const struct bgp_path_info *pi)
{
	if (evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE)
		return false;

	if (!(is_evpn_prefix_ipaddr_v4(evp) || is_evpn_prefix_ipaddr_v6(evp)))
		return false;

	if (bgp_evpn_type5_route_has_tunnel_encap(pi))
		return false;

	return bgp_attr_get_srv6_l3service(pi->attr) || BGP_PATH_INFO_NUM_LABELS(pi);
}

static int install_uninstall_type5_route_in_vpn_rib(struct bgp *bgp, struct prefix_evpn *evp,
						    struct bgp_path_info *pi, int install)
{
	struct attr attr;
	struct attr *attr_new;
	struct bgp *bgp_vpn = bgp_get_default();
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *vpn_pi;
	struct ecommunity *ecom;
	struct prefix_rd *prd;
	struct prefix p = {};
	const mpls_label_t *labels;
	uint8_t num_labels;
	afi_t afi;

	if (!bgp_evpn_type5_route_is_vpn(evp, pi))
		return 0;

	if (bgp_evpn_is_path_local(bgp, pi))
		return 0;

	if (!pi->net || !pi->net->pdest)
		return -1;

	ip_prefix_from_evpn_prefix(evp, &p);
	if (is_evpn_prefix_ipaddr_v4(evp))
		afi = AFI_IP;
	else
		afi = AFI_IP6;

	if (!bgp_vpn->rib[afi][SAFI_MPLS_VPN])
		return -1;

	if (install &&
	    !CHECK_FLAG(bgp_vpn->af_flags[afi][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL) &&
	    vpn_leak_to_vrf_no_retain_filter_check(bgp_vpn, pi->attr, afi))
		return 0;

	prd = (struct prefix_rd *)bgp_dest_get_prefix(pi->net->pdest);
	if (install) {
		dest = bgp_afi_node_get(bgp_vpn->rib[afi][SAFI_MPLS_VPN], afi, SAFI_MPLS_VPN, &p,
					prd);
		if (!dest)
			return -1;
	} else {
		dest = bgp_safi_node_lookup(bgp_vpn->rib[afi][SAFI_MPLS_VPN], SAFI_MPLS_VPN, &p,
					    prd);
		if (!dest)
			return 0;
	}

	for (vpn_pi = bgp_dest_get_bgp_path_info(dest); vpn_pi; vpn_pi = vpn_pi->next)
		if (vpn_pi->extra && vpn_pi->extra->evpn &&
		    vpn_pi->extra->evpn->type5_originator == pi)
			break;

	if (!install) {
		if (vpn_pi) {
			vpn_leak_to_vrf_withdraw(vpn_pi);
			bgp_rib_remove(dest, vpn_pi, vpn_pi->peer, afi, SAFI_MPLS_VPN);
		}
		return 0;
	}

	num_labels = BGP_PATH_INFO_NUM_LABELS(pi);
	labels = num_labels ? pi->extra->labels->label : NULL;

	bgp_attr_dup_into(&attr, pi->attr);
	ecom = ecommunity_filter(bgp_attr_get_ecommunity(&attr), bgp_evpn_filter_vpn_ecommunity,
				 NULL);
	bgp_attr_set_ecommunity(&attr, ecom);
	attr.encap_tunneltype = BGP_ENCAP_TYPE_RESERVED;
	bgp_attr_set_rmac(&attr, &(struct ethaddr){ 0 });

	if (!vpn_pi) {
		attr_new = bgp_attr_intern(&attr);
		vpn_pi = info_make(pi->type, BGP_ROUTE_IMPORTED, 0, pi->peer, attr_new, dest);
		SET_FLAG(vpn_pi->flags, BGP_PATH_VALID);
		bgp_evpn_path_info_extra_get(vpn_pi);
		vpn_pi->extra->evpn->type5_originator = pi;

		if (num_labels)
			vpn_pi->extra->labels = bgp_labels_intern(pi->extra->labels);

		bgp_path_info_add(dest, vpn_pi);
	} else {
		if (!CHECK_FLAG(vpn_pi->flags, BGP_PATH_REMOVED) &&
		    attrhash_cmp(vpn_pi->attr, &attr) &&
		    bgp_path_info_labels_same(vpn_pi, labels, num_labels)) {
			bgp_attr_extra_discard(&attr);
			return 0;
		}

		attr_new = bgp_attr_intern(&attr);

		if (CHECK_FLAG(vpn_pi->flags, BGP_PATH_REMOVED))
			bgp_path_info_restore(dest, vpn_pi);
		else
			bgp_aggregate_decrement(bgp_vpn, bgp_dest_get_prefix(dest), vpn_pi, afi,
						SAFI_MPLS_VPN);

		bgp_path_info_set_flag(dest, vpn_pi, BGP_PATH_ATTR_CHANGED);
		bgp_attr_unintern(&vpn_pi->attr);
		vpn_pi->attr = attr_new;
		vpn_pi->uptime = monotime(NULL);

		if (!bgp_path_info_labels_same(vpn_pi, labels, num_labels)) {
			bgp_path_info_extra_get(vpn_pi);
			bgp_labels_unintern(&vpn_pi->extra->labels);
			if (num_labels)
				vpn_pi->extra->labels = bgp_labels_intern(pi->extra->labels);
		}
	}

	bgp_aggregate_increment(bgp_vpn, bgp_dest_get_prefix(dest), vpn_pi, afi, SAFI_MPLS_VPN);
	bgp_process(bgp_vpn, dest, vpn_pi, afi, SAFI_MPLS_VPN);
	vpn_leak_to_vrf_update(bgp_vpn, vpn_pi, prd, vpn_pi->peer);
	bgp_attr_flush(&attr);

	return 0;
}

/*
 * Install or uninstall route for appropriate VNIs/ESIs.
 */
static int bgp_evpn_install_uninstall_table(struct bgp *bgp, afi_t afi, safi_t safi,
					    const struct prefix *p, struct bgp_path_info *pi,
					    int import, bool in_vni_rt, bool in_vrf_rt)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)p;
	struct attr *attr = pi->attr;
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct ecommunity *ecom;
	uint32_t i;
	struct prefix_evpn ad_evp;

	assert(attr);

	/* Only EVPN route-types 1-5 are supported currently */
	if (!(evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE ||
	      evp->prefix.route_type == BGP_EVPN_IMET_ROUTE ||
	      evp->prefix.route_type == BGP_EVPN_ES_ROUTE ||
	      evp->prefix.route_type == BGP_EVPN_AD_ROUTE ||
	      evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE))
		return 0;

	/* If we don't have Route Target, nothing much to do. */
	if (!bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES))
		return 0;

	/* EAD prefix in the global table doesn't include the VTEP-IP so
	 * we need to create a different copy for the VNI
	 */
	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE)
		evp = evpn_type1_prefix_vni_ip_copy(&ad_evp, evp, attr);

	ecom = bgp_attr_get_ecommunity(attr);
	if (!ecom || !ecom->size)
		return -1;

	/* Filter routes carrying a Site-of-Origin that matches our
	 * local MAC-VRF SoO.
	 */
	if (import && bgp_evpn_route_matches_macvrf_soo(pi, evp))
		return 0;

	if (bgp_evpn_type5_route_is_vpn(evp, pi))
		return install_uninstall_type5_route_in_vpn_rib(bgp, evp, pi, import);

	/* An EVPN route belongs to a VNI or a VRF or an ESI based on the RTs
	 * attached to the route
	 */
	for (i = 0; i < ecom->size; i++) {
		uint8_t *pnt;
		uint8_t type, sub_type;
		struct ecommunity_val *eval;
		uint32_t local_admin_nbo;
		/* import rts for l2vni */
		struct bgp_evpn_l2vni_fq_irt_node *fq_irt;
		struct bgp_evpn_l2vni_wildcard_irt_node *wildcard_irt;
		/* import rts for l3vni */
		struct bgp_evpn_vrf_fq_irt_node *vrf_fq_irt;
		struct bgp_evpn_vrf_wildcard_irt_node *vrf_wildcard_irt;
		struct bgp_evpn_es *es;

		/* Only deal with RTs */
		pnt = (ecom->val + (i * ecom->unit_size));
		eval = (struct ecommunity_val *)(ecom->val + (i * ecom->unit_size));
		type = *pnt++;
		sub_type = *pnt++;
		if (sub_type != ECOMMUNITY_ROUTE_TARGET)
			continue;

		/* non-local MAC-IP routes in the global route table are linked
		 * to the destination ES
		 */
		if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE)
			bgp_evpn_path_es_link(pi, 0, bgp_evpn_attr_get_esi(pi->attr));

		/*
		 * AD/IMET routes (type-1/3) are imported into VNI table.
		 * MACIP routes (type-2) are imported into VNI and VRF tables.
		 * Prefix routes (type 5) are imported into VRF table.
		 */
		if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE ||
		    evp->prefix.route_type == BGP_EVPN_IMET_ROUTE ||
		    evp->prefix.route_type == BGP_EVPN_AD_ROUTE ||
		    evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE) {
			if (evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE) {
				fq_irt = in_vni_rt ? bgp_evpn_lookup_l2vni_fq_irt_node(bgp, eval)
						   : NULL;
				if (fq_irt)
					install_uninstall_route_in_vnis(bgp, afi, safi, evp, pi,
									fq_irt->vnis, import);
			}

			if (evp->prefix.route_type != BGP_EVPN_AD_ROUTE &&
			    evp->prefix.route_type != BGP_EVPN_IMET_ROUTE) {
				/* The VRF import RT tables live on the EVPN
				 * instance, which is not necessarily the
				 * owner of the table this route sits in,
				 * and which may not exist.
				 */
				vrf_fq_irt = (in_vrf_rt && bgp_evpn)
						     ? bgp_evpn_lookup_vrf_fq_irt_node(bgp_evpn, eval)
						     : NULL;
				if (vrf_fq_irt)
					install_uninstall_route_in_vrfs(bgp, afi, safi, evp, pi,
									vrf_fq_irt->vrfs, import);
			}

			/* Also check for a wildcard (non-exact) match, on
			 * the local-admin sub-field alone. This is to
			 * facilitate using VNI as the RT for EBGP peering
			 * too.
			 */
			wildcard_irt = NULL;
			vrf_wildcard_irt = NULL;
			if (bgp_evpn_wildcard_rt_local_admin_from_eval(type, eval,
								       &local_admin_nbo)) {
				if (in_vni_rt)
					wildcard_irt =
						bgp_evpn_lookup_l2vni_wildcard_irt_node(bgp,
											local_admin_nbo);
				if (in_vrf_rt && bgp_evpn)
					vrf_wildcard_irt =
						bgp_evpn_lookup_vrf_wildcard_irt_node(bgp_evpn,
										      local_admin_nbo);
			}

			if (wildcard_irt)
				install_uninstall_route_in_vnis(bgp, afi, safi, evp, pi,
								wildcard_irt->vnis, import);
			if (vrf_wildcard_irt)
				install_uninstall_route_in_vrfs(bgp, afi, safi, evp, pi,
								vrf_wildcard_irt->vrfs, import);
		}

		/* es route is imported into the es table */
		if (evp->prefix.route_type == BGP_EVPN_ES_ROUTE) {
			/* we will match based on the entire esi to avoid
			 * import of an es route for esi2 into esi1
			 */
			es = bgp_evpn_es_find(&evp->prefix.es_addr.esi);
			if (es && bgp_evpn_is_es_local(es))
				bgp_evpn_es_route_install_uninstall(bgp, es, afi, safi, evp, pi,
								    import);
		}
	}

	return 0;
}

/*
 * Install or uninstall route for appropriate VNIs/ESIs.
 */
static int install_uninstall_evpn_route(struct bgp *bgp, afi_t afi, safi_t safi,
					const struct prefix *p,
					struct bgp_path_info *pi, int import)
{
	return bgp_evpn_install_uninstall_table(bgp, afi, safi, p, pi, import,
						true, true);
}

void bgp_evpn_import_type2_route(struct bgp_path_info *pi, int import)
{
	struct bgp *bgp_evpn;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return;

	install_uninstall_evpn_route(bgp_evpn, AFI_L2VPN, SAFI_EVPN,
				     &pi->net->rn->p, pi, import);
}

/*
 * delete and withdraw all ipv4 and ipv6 routes in the vrf table as type-5
 * routes
 */
static void delete_withdraw_vrf_routes(struct bgp *bgp_vrf)
{
	/* Delete ipv4 default route and withdraw from peers */
	if (evpn_default_originate_set(bgp_vrf, AFI_IP, SAFI_UNICAST))
		bgp_evpn_install_uninstall_default_route(bgp_vrf, AFI_IP, SAFI_UNICAST, NULL,
							 false);

	/* delete all ipv4 routes and withdraw from peers */
	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP, SAFI_UNICAST) ||
	    advertise_type5_routes_multipath(bgp_vrf, AFI_IP, SAFI_UNICAST))
		bgp_evpn_withdraw_type5_routes(bgp_vrf, AFI_IP, SAFI_UNICAST);

	/* Delete ipv6 default route and withdraw from peers */
	if (evpn_default_originate_set(bgp_vrf, AFI_IP6, SAFI_UNICAST))
		bgp_evpn_install_uninstall_default_route(bgp_vrf, AFI_IP6, SAFI_UNICAST, NULL,
							 false);

	/* delete all ipv6 routes and withdraw from peers */
	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP6, SAFI_UNICAST) ||
	    advertise_type5_routes_multipath(bgp_vrf, AFI_IP6, SAFI_UNICAST))
		bgp_evpn_withdraw_type5_routes(bgp_vrf, AFI_IP6, SAFI_UNICAST);

	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP, SAFI_MPLS_VPN))
		bgp_evpn_withdraw_type5_routes(bgp_vrf, AFI_IP, SAFI_MPLS_VPN);

	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP6, SAFI_MPLS_VPN))
		bgp_evpn_withdraw_type5_routes(bgp_vrf, AFI_IP6, SAFI_MPLS_VPN);
}

/*
 * update and advertise all ipv4 and ipv6 routes in thr vrf table as type-5
 * routes
 */
void update_advertise_vrf_routes(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn = NULL; /* EVPN bgp instance */

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return;

	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP, SAFI_MPLS_VPN))
		bgp_evpn_advertise_type5_routes(bgp_vrf, AFI_IP, SAFI_MPLS_VPN);

	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP6, SAFI_MPLS_VPN))
		bgp_evpn_advertise_type5_routes(bgp_vrf, AFI_IP6, SAFI_MPLS_VPN);

	if (!is_l3vni_live(bgp_vrf) && !is_srv6_vrf_live(bgp_vrf))
		return; /* Nothing to do if no l3vni and no SRv6 DT46 SID */

	/* update all ipv4 routes */
	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP, SAFI_UNICAST) ||
	    advertise_type5_routes_multipath(bgp_vrf, AFI_IP, SAFI_UNICAST))
		bgp_evpn_advertise_type5_routes(bgp_vrf, AFI_IP, SAFI_UNICAST);

	/* update ipv4 default route and withdraw from peers */
	if (evpn_default_originate_set(bgp_vrf, AFI_IP, SAFI_UNICAST))
		bgp_evpn_install_uninstall_default_route(bgp_vrf, AFI_IP, SAFI_UNICAST, NULL, true);

	/* update all ipv6 routes */
	if (advertise_type5_routes_bestpath(bgp_vrf, AFI_IP6, SAFI_UNICAST) ||
	    advertise_type5_routes_multipath(bgp_vrf, AFI_IP6, SAFI_UNICAST))
		bgp_evpn_advertise_type5_routes(bgp_vrf, AFI_IP6, SAFI_UNICAST);

	/* update ipv6 default route and withdraw from peers */
	if (evpn_default_originate_set(bgp_vrf, AFI_IP6, SAFI_UNICAST))
		bgp_evpn_install_uninstall_default_route(bgp_vrf, AFI_IP6, SAFI_UNICAST, NULL,
							 true);
}

/*
 * update and advertise local routes for a VRF as type-5 routes.
 * This is invoked upon RD change for a VRF. Note that the processing is only
 * done in the global route table using the routes which already exist in the
 * VRF routing table
 */
static void update_router_id_vrf(struct bgp *bgp_vrf)
{
	/* skip if the RD is configured */
	if (is_vrf_rd_configured(bgp_vrf))
		return;

	/* derive the RD for the VRF based on new router-id */
	bgp_evpn_derive_auto_rd_for_vrf(bgp_vrf);

	/* update advertise ipv4|ipv6 routes as type-5 routes */
	update_advertise_vrf_routes(bgp_vrf);
}

/*
 * Delete and withdraw all type-5 routes  for the RD corresponding to VRF.
 * This is invoked upon VRF RD change. The processing is done only from global
 * table.
 */
static void withdraw_router_id_vrf(struct bgp *bgp_vrf)
{
	/* skip if the RD is configured */
	if (is_vrf_rd_configured(bgp_vrf))
		return;

	/* delete/withdraw ipv4|ipv6 routes as type-5 routes */
	delete_withdraw_vrf_routes(bgp_vrf);
}

static void update_advertise_vni_route(struct bgp *bgp, struct bgpevpn *vpn,
				       struct bgp_dest *dest)
{
	struct bgp_dest *global_dest;
	struct bgp_path_info *pi, *global_pi;
	struct attr *attr;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	bool mac_ip = false;
	struct prefix_evpn tmp_evp;
	const struct prefix_evpn *evp =
		(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	/*
	 * We have already processed type-3 routes.
	 * Process only type-1 and type-2 routes here.
	 */
	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE &&
	    evp->prefix.route_type != BGP_EVPN_AD_ROUTE)
		return;

	pi = bgp_evpn_route_get_local_path(bgp, dest, 0);
	if (!pi)
		return;

	/*
	 * VNI table MAC-IP prefixes don't have MAC so make sure it's
	 * set from path info here.
	 */
	if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		if (is_evpn_prefix_ipaddr_none(evp)) {
			/* VNI MAC -> Global */
			evpn_type2_prefix_global_copy(
				&tmp_evp, evp, NULL /* mac */,
				evpn_type2_path_info_get_ip(pi));
		} else {
			/* VNI IP -> Global */
			evpn_type2_prefix_global_copy(
				&tmp_evp, evp, evpn_type2_path_info_get_mac(pi),
				NULL /* ip */);
		}
	} else {
		memcpy(&tmp_evp, evp, sizeof(tmp_evp));
	}

	/* Create route in global routing table using this route entry's
	 * attribute.
	 */
	attr = pi->attr;
	global_dest = bgp_evpn_global_node_get(bgp->rib[afi][safi], afi, safi,
					       &tmp_evp, &vpn->prd, NULL);
	assert(global_dest);

	if (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE) {
		/* Type-2 route */
		update_evpn_route_entry(
			bgp, vpn, afi, safi, global_dest, attr, NULL /* mac */,
			NULL /* ip */, 1, &global_pi, 0,
			bgp_attr_get_mm_seqnum(attr), false /* setup_sync */,
			NULL /* old_is_sync */);

		if (mac_ip) {
			SET_FLAG(global_pi->flags, BGP_PATH_LOCAL_IMPORT_EVPN_RT2_MACIP);
			/* VRF-only self-reflect; see comment at the other
			 * local-origination call site in
			 * bgp_evpn_update_type2_route_entry().
			 */
			bgp_evpn_install_uninstall_table(bgp, afi, safi, (struct prefix *)&tmp_evp,
							 global_pi, 1 /* import */,
							 false /* in_vni_rt */,
							 true /* in_vrf_rt */);
		}
	} else {
		/* Type-1 route */
		struct bgp_evpn_es *es;
		int route_changed = 0;

		es = bgp_evpn_es_find(&evp->prefix.ead_addr.esi);
		bgp_evpn_mh_route_update(bgp, es, vpn, afi, safi, global_dest,
					 attr, &global_pi, &route_changed);
	}

	/* Schedule for processing and unlock node. */
	bgp_process(bgp, global_dest, global_pi, afi, safi);
	bgp_dest_unlock_node(global_dest);
}

/*
 * Update and advertise local routes for a VNI. Invoked upon router-id/RD
 * change. Note that the processing is done only on the global route table
 * using routes that already exist in the per-VNI table.
 */
static void update_advertise_vni_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct prefix_evpn p;
	struct bgp_dest *dest, *global_dest;
	struct bgp_path_info *pi;
	struct attr *attr;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	/* Locate type-3 route for VNI in the per-VNI table and use its
	 * attributes to create and advertise the type-3 route for this VNI
	 * in the global table.
	 *
	 * RT-3 only if doing head-end replication
	 */
	if (bgp_evpn_vni_flood_mode_get(bgp, vpn)
				== VXLAN_FLOOD_HEAD_END_REPL) {
		build_evpn_type3_prefix(&p, &vpn->originator_ip);
		dest = bgp_evpn_vni_node_lookup(vpn, &p, NULL);
		if (!dest) /* unexpected */
			return;
		pi = bgp_evpn_route_get_local_path(bgp, dest, 0);
		if (!pi) {
			bgp_dest_unlock_node(dest);
			return;
		}

		attr = pi->attr;

		global_dest = bgp_evpn_global_node_get(
			bgp->rib[afi][safi], afi, safi, &p, &vpn->prd, NULL);
		update_evpn_route_entry(bgp, vpn, afi, safi, global_dest, attr, NULL /* mac */,
					NULL /* ip */, 1, &pi, 0, bgp_attr_get_mm_seqnum(attr),
					false /* setup_sync */, NULL /* old_is_sync */);

		/* Schedule for processing and unlock node. */
		bgp_process(bgp, global_dest, pi, afi, safi);
		bgp_dest_unlock_node(global_dest);
	}

	/* Now, walk this VNI's MAC & IP route table and use the route and its
	 * attribute to create and schedule route in global table.
	 */
	for (dest = bgp_table_top(vpn->mac_table); dest;
	     dest = bgp_route_next(dest))
		update_advertise_vni_route(bgp, vpn, dest);

	for (dest = bgp_table_top(vpn->ip_table); dest;
	     dest = bgp_route_next(dest))
		update_advertise_vni_route(bgp, vpn, dest);
}

/*
 * Delete (and withdraw) local routes for a VNI - only from the global
 * table. Invoked upon router-id change.
 */
static int delete_withdraw_vni_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct prefix_evpn p;
	struct bgp_dest *global_dest;
	struct bgp_path_info *pi;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	/* Delete and withdraw locally learnt type-2 routes (MACIP)
	 * for this VNI - from the global table.
	 */
	delete_global_type2_routes(bgp, vpn);

	/* Remove type-3 route for this VNI from global table. */
	build_evpn_type3_prefix(&p, &vpn->originator_ip);
	global_dest = bgp_evpn_global_node_lookup(bgp->rib[afi][safi], safi, &p,
						  &vpn->prd, NULL);
	if (global_dest) {
		/* Delete route entry in the global EVPN table. */
		pi = delete_evpn_route_entry(bgp, afi, safi, global_dest, NULL, 0);

		/* Schedule for processing - withdraws to peers happen from
		 * this table.
		 */
		if (pi)
			bgp_process(bgp, global_dest, pi, afi, safi);
		bgp_dest_unlock_node(global_dest);
	}


	delete_global_ead_evi_routes(bgp, vpn);
	return 0;
}

/*
 * Handle router-id change. Update and advertise local routes corresponding
 * to this VNI from peers. Note that this is invoked after updating the
 * router-id. The routes in the per-VNI table are used to create routes in
 * the global table and schedule them.
 */
static void update_router_id_vni(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;

	/* Skip VNIs with configured RD. */
	if (is_rd_configured(vpn))
		return;

	bgp_evpn_derive_auto_rd(bgp, vpn);
	update_advertise_vni_routes(bgp, vpn);
}

/*
 * Handle router-id change. Delete and withdraw local routes corresponding
 * to this VNI from peers. Note that this is invoked prior to updating
 * the router-id and is done only on the global route table, the routes
 * are needed in the per-VNI table to re-advertise with new router id.
 */
static void withdraw_router_id_vni(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;

	/* Skip VNIs with configured RD. */
	if (is_rd_configured(vpn))
		return;

	delete_withdraw_vni_routes(bgp, vpn);
}

static void advertise_withdraw_type3(struct hash_bucket *bucket, void *data)
{
	struct bgpevpn *vpn = bucket->data;
	struct bgp *bgp = data;
	struct prefix_evpn p;
	int flood_control;

	if (!vpn || !is_vni_live(vpn))
		return;

	zlog_info("L2VPN EVPN BUM handling for VNI %u is %s", vpn->vni,
		  vxlan_flood_control_str(vpn->vxlan_flood_ctrl));

	if (bgp->advertise_all_vni)
		bgp_zebra_vxlan_flood_control(bgp, vpn);

	flood_control = bgp_evpn_vni_flood_mode_get(bgp, vpn);

	/* Create RT-3 for a VNI and schedule for processing and advertisement.
	 * This is invoked upon flooding mode changing to head-end replication.
	 */
	if (flood_control == VXLAN_FLOOD_HEAD_END_REPL) {
		build_evpn_type3_prefix(&p, &vpn->originator_ip);
		if (update_evpn_route(bgp, vpn, &p, 0, 0, NULL))
			flog_err(EC_BGP_EVPN_ROUTE_CREATE,
				 "Type3 route creation failure for VNI %u", vpn->vni);
	} else if (flood_control == VXLAN_FLOOD_DISABLED) {
		/* Delete RT-3 for a VNI and schedule for processing and withdrawal.
		 * This is invoked upon flooding mode changing to drop BUM packets.
		 */
		build_evpn_type3_prefix(&p, &vpn->originator_ip);
		delete_evpn_route(bgp, vpn, &p);
	}
}

/*
 * Process received EVPN type-2 route (advertise or withdraw).
 */
static int process_type2_route(struct peer *peer, afi_t afi, safi_t safi,
			       struct attr *attr, uint8_t *pfx, int psize,
			       uint32_t addpath_id)
{
	struct prefix_rd prd;
	struct prefix_evpn p = {};
	uint8_t ipaddr_len;
	uint8_t macaddr_len;
	/* holds the VNI(s) as in packet */
	mpls_label_t label[BGP_MAX_LABELS] = {};
	uint8_t num_labels = 0;
	uint32_t eth_tag;
	int ret = 0;
	esi_t esi;
	uint8_t es_flags;

	/* Type-2 route should be either 33, 37 or 49 bytes or an
	 * additional 3 bytes if there is a second label (VNI):
	 * RD (8), ESI (10), Eth Tag (4), MAC Addr Len (1),
	 * MAC Addr (6), IP len (1), IP (0, 4 or 16),
	 * MPLS Lbl1 (3), MPLS Lbl2 (0 or 3)
	 */
	if (psize != 33 && psize != 37 && psize != 49 && psize != 36
	    && psize != 40 && psize != 52) {
		flog_err(EC_BGP_EVPN_ROUTE_INVALID,
			 "%u:%s - Rx EVPN Type-2 NLRI with invalid length %d",
			 peer->bgp->vrf_id, peer->host, psize);
		return -1;
	}

	struct stream *pkt = stream_new(psize);
	stream_put(pkt, pfx, psize);

	/* Make prefix_rd */
	prd.family = AF_UNSPEC;
	prd.prefixlen = 64;

	STREAM_GET(&prd.val, pkt, 8);

	/* Make EVPN prefix. */
	p.family = AF_EVPN;
	p.prefixlen = EVPN_ROUTE_PREFIXLEN;
	p.prefix.route_type = BGP_EVPN_MAC_IP_ROUTE;

	/* Copy Ethernet Seg Identifier */
	if (attr) {
		STREAM_GET(&esi, pkt, sizeof(esi_t));
		bgp_attr_set_esi(attr, &esi);

		es_flags = bgp_attr_get_es_flags(attr);
		if (bgp_evpn_is_esi_local_and_non_bypass(bgp_attr_get_esi(attr)))
			SET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
		else
			UNSET_FLAG(es_flags, ATTR_ES_IS_LOCAL);
		bgp_attr_set_es_flags(attr, es_flags);
	} else {
		STREAM_FORWARD_GETP(pkt, sizeof(esi_t));
	}

	/* Copy Ethernet Tag */
	STREAM_GET(&eth_tag, pkt, 4);
	p.prefix.macip_addr.eth_tag = ntohl(eth_tag);

	/* Get the MAC Addr len */
	STREAM_GETC(pkt, macaddr_len);

	/* Get the MAC Addr */
	if (macaddr_len == (ETH_ALEN * 8)) {
		STREAM_GET(&p.prefix.macip_addr.mac.octet, pkt, ETH_ALEN);
	} else {
		flog_err(
			EC_BGP_EVPN_ROUTE_INVALID,
			"%u:%s - Rx EVPN Type-2 NLRI with unsupported MAC address length %d",
			peer->bgp->vrf_id, peer->host, macaddr_len);
		goto fail;
	}


	/* Get the IP. */
	STREAM_GETC(pkt, ipaddr_len);

	if (ipaddr_len != 0 && ipaddr_len != IPV4_MAX_BITLEN
	    && ipaddr_len != IPV6_MAX_BITLEN) {
		flog_err(
			EC_BGP_EVPN_ROUTE_INVALID,
			"%u:%s - Rx EVPN Type-2 NLRI with unsupported IP address length %d",
			peer->bgp->vrf_id, peer->host, ipaddr_len);
		goto fail;
	}

	/* Validate ipaddr_len against the NLRI length */
	if ((psize != 33 + (ipaddr_len / 8)) && (psize != 36 + (ipaddr_len / 8))) {
		flog_err(EC_BGP_EVPN_ROUTE_INVALID,
			 "%u:%s - Rx EVPN Type-2 NLRI with invalid IP address length %d",
			 peer->bgp->vrf_id, peer->host, ipaddr_len);
		goto fail;
	}

	if (ipaddr_len) {
		ipaddr_len /= 8; /* Convert to bytes. */
		p.prefix.macip_addr.ip.ipa_type = (ipaddr_len == IPV4_MAX_BYTELEN)
					       ? IPADDR_V4
					       : IPADDR_V6;
		STREAM_GET(&p.prefix.macip_addr.ip.ip.addr, pkt, ipaddr_len);
	}

	/* Get the VNI(s). Stored as bytes here. */
	STREAM_GET(&label[0], pkt, BGP_LABEL_BYTES);
	num_labels++;

	/* Do we have a second VNI? */
	if (STREAM_READABLE(pkt)) {
		num_labels++;
		STREAM_GET(&label[1], pkt, BGP_LABEL_BYTES);

		/* With an SRv6 L3 service SID the second label carries the
		 * transposed function, not a VNI. Mark it valid as the
		 * Type-5 receive path does, so the transposition applies
		 * whatever the sender put in the bits below the label. A
		 * VXLAN second label is a VNI and stays as received.
		 */
		if (attr && bgp_attr_get_srv6_l3service(attr))
			bgp_set_valid_label(&label[1]);
	}

	/* Process the route. */
	if (attr)
		bgp_update(peer, (struct prefix *)&p, addpath_id, attr, afi,
			   safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd,
			   &label[0], num_labels, 0, NULL, NULL);
	else
		bgp_withdraw(peer, (struct prefix *)&p, addpath_id, afi, safi,
			     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, &label[0],
			     num_labels);
	goto done;

fail:
stream_failure:
	flog_err(EC_BGP_EVPN_ROUTE_INVALID,
		 "%u:%s - Rx EVPN Type-2 NLRI - corrupt, discarding",
		 peer->bgp->vrf_id, peer->host);
	ret = -1;
done:
	stream_free(pkt);
	return ret;
}

/*
 * Process received EVPN type-3 route (advertise or withdraw).
 */
static int process_type3_route(struct peer *peer, afi_t afi, safi_t safi,
			       struct attr *attr, uint8_t *pfx, int psize,
			       uint32_t addpath_id)
{
	struct prefix_rd prd;
	struct prefix_evpn p;
	uint8_t ipaddr_len;
	uint32_t eth_tag;

	/* Type-3 route should be either 17 or 29 bytes: RD (8), Eth Tag (4),
	 * IP len (1) and IP (4 or 16).
	 */
	if (psize != 17 && psize != 29) {
		flog_err(EC_BGP_EVPN_ROUTE_INVALID,
			 "%u:%s - Rx EVPN Type-3 NLRI with invalid length %d",
			 peer->bgp->vrf_id, peer->host, psize);
		return -1;
	}

	/* If PMSI is present, log if it is anything other than IR.
	 * Note: We just simply ignore the values as it is not clear if
	 * doing anything else is better.
	 */
	if (attr && bgp_attr_exists(attr, BGP_ATTR_PMSI_TUNNEL)) {
		enum pta_type pmsi_tnl_type = bgp_attr_get_pmsi_tnl_type(attr);

		if (pmsi_tnl_type != PMSI_TNLTYPE_INGR_REPL
		    && pmsi_tnl_type != PMSI_TNLTYPE_PIM_SM) {
			flog_warn(
				EC_BGP_EVPN_PMSI_PRESENT,
				"%u:%s - Rx EVPN Type-3 NLRI with unsupported PTA %d",
				peer->bgp->vrf_id, peer->host, pmsi_tnl_type);
		}
	}

	/* Make prefix_rd */
	prd.family = AF_UNSPEC;
	prd.prefixlen = 64;
	memcpy(&prd.val, pfx, 8);
	pfx += 8;

	/* Make EVPN prefix. */
	memset(&p, 0, sizeof(p));
	p.family = AF_EVPN;
	p.prefixlen = EVPN_ROUTE_PREFIXLEN;
	p.prefix.route_type = BGP_EVPN_IMET_ROUTE;

	/* Copy Ethernet Tag */
	memcpy(&eth_tag, pfx, 4);
	p.prefix.imet_addr.eth_tag = ntohl(eth_tag);
	pfx += 4;

	/* Get the IP. */
	ipaddr_len = *pfx++;

	/* Validate */
	if (psize != 13 + (ipaddr_len / 8)) {
		flog_err(EC_BGP_EVPN_ROUTE_INVALID,
			 "%u:%s - Rx EVPN Type-3 NLRI with invalid IP address length %d",
			 peer->bgp->vrf_id, peer->host, ipaddr_len);
		return -1;
	}

	if (ipaddr_len == IPV4_MAX_BITLEN) {
		SET_IPADDR_V4(&p.prefix.imet_addr.ip);
		memcpy(&p.prefix.imet_addr.ip.ip.addr, pfx, IPV4_MAX_BYTELEN);
	} else if (ipaddr_len == IPV6_MAX_BITLEN) {
		SET_IPADDR_V6(&p.prefix.imet_addr.ip);
		IPV6_ADDR_COPY(&p.prefix.imet_addr.ip.ipaddr_v6, pfx);
	} else {
		flog_err(
			EC_BGP_EVPN_ROUTE_INVALID,
			"%u:%s - Rx EVPN Type-3 NLRI with unsupported IP address length %d",
			peer->bgp->vrf_id, peer->host, ipaddr_len);
		return -1;
	}

	/* Process the route. */
	if (attr)
		bgp_update(peer, (struct prefix *)&p, addpath_id, attr, afi,
			   safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, NULL,
			   0, 0, NULL, NULL);
	else
		bgp_withdraw(peer, (struct prefix *)&p, addpath_id, afi, safi,
			     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, NULL, 0);
	return 0;
}

/*
 * Process received EVPN type-5 route (advertise or withdraw).
 */
static int process_type5_route(struct peer *peer, afi_t afi, safi_t safi,
			       struct attr *attr, uint8_t *pfx, int psize,
			       uint32_t addpath_id)
{
	struct prefix_rd prd;
	struct prefix_evpn p;
	struct bgp_route_evpn *evpn = XCALLOC(MTYPE_BGP_EVPN_OVERLAY,
					      sizeof(struct bgp_route_evpn));
	uint8_t ippfx_len;
	uint32_t eth_tag;
	mpls_label_t label; /* holds the VNI as in the packet */
	bool is_valid_update = true;

	/* Type-5 route should be 34 or 58 bytes:
	 * RD (8), ESI (10), Eth Tag (4), IP len (1), IP (4 or 16),
	 * GW (4 or 16) and VNI (3).
	 * Note that the IP and GW should both be IPv4 or both IPv6.
	 */
	if (psize != 34 && psize != 58) {
		flog_err(EC_BGP_EVPN_ROUTE_INVALID,
			 "%u:%s - Rx EVPN Type-5 NLRI with invalid length %d",
			 peer->bgp->vrf_id, peer->host, psize);
		evpn_overlay_free(evpn);
		return -1;
	}

	/* Make prefix_rd */
	prd.family = AF_UNSPEC;
	prd.prefixlen = 64;
	memcpy(&prd.val, pfx, 8);
	pfx += 8;

	/* Make EVPN prefix. */
	memset(&p, 0, sizeof(p));
	p.family = AF_EVPN;
	p.prefixlen = EVPN_ROUTE_PREFIXLEN;
	p.prefix.route_type = BGP_EVPN_IP_PREFIX_ROUTE;

	/* Fetch ESI overlay index */
	if (attr)
		memcpy(&evpn->eth_s_id, pfx, sizeof(esi_t));
	pfx += ESI_BYTES;

	/* Fetch Ethernet Tag. */
	memcpy(&eth_tag, pfx, 4);
	p.prefix.prefix_addr.eth_tag = ntohl(eth_tag);
	pfx += 4;

	/* Fetch IP prefix length. */
	ippfx_len = *pfx++;
	if (ippfx_len > IPV6_MAX_BITLEN) {
		flog_err(
			EC_BGP_EVPN_ROUTE_INVALID,
			"%u:%s - Rx EVPN Type-5 NLRI with invalid IP Prefix length %d",
			peer->bgp->vrf_id, peer->host, ippfx_len);
		evpn_overlay_free(evpn);
		return -1;
	}
	p.prefix.prefix_addr.ip_prefix_length = ippfx_len;

	/* Determine IPv4 or IPv6 prefix */
	/* Since the address and GW are from the same family, this just becomes
	 * a simple check on the total size.
	 */
	if (psize == 34) {
		if (ippfx_len > IPV4_MAX_BITLEN) {
			flog_err(EC_BGP_EVPN_ROUTE_INVALID,
				 "%u:%s - Rx EVPN Type-5 NLRI with IPv4 psize but IP Prefix length %d (max %d)",
				 peer->bgp->vrf_id, peer->host, ippfx_len, IPV4_MAX_BITLEN);
			evpn_overlay_free(evpn);
			return -1;
		}
		SET_IPADDR_V4(&p.prefix.prefix_addr.ip);
		memcpy(&p.prefix.prefix_addr.ip.ipaddr_v4, pfx, 4);
		pfx += 4;
		SET_IPADDR_V4(&evpn->gw_ip);
		memcpy(&evpn->gw_ip.ipaddr_v4, pfx, 4);
		pfx += 4;
	} else {
		SET_IPADDR_V6(&p.prefix.prefix_addr.ip);
		memcpy(&p.prefix.prefix_addr.ip.ipaddr_v6, pfx,
		       IPV6_MAX_BYTELEN);
		pfx += IPV6_MAX_BYTELEN;
		SET_IPADDR_V6(&evpn->gw_ip);
		memcpy(&evpn->gw_ip.ipaddr_v6, pfx, IPV6_MAX_BYTELEN);
		pfx += IPV6_MAX_BYTELEN;
	}

	/* Get the VNI (in MPLS label field). Stored as bytes here. */
	memset(&label, 0, sizeof(label));
	memcpy(&label, pfx, BGP_LABEL_BYTES);

	/* Mark this label valid the same way bgp_nlri_get_labels() does
	 * immediately after its own memcpy of the wire label bytes (see
	 * bgp_label.c). Without this bgp_is_valid_label() reads false for
	 * every Type-5 route further down the pipeline - notably in
	 * bgp_zebra.c's SRv6 nexthop-building loop, where it gates the
	 * transpose_sid() call that reconstructs a per-VRF SRv6 SID from
	 * this field's transposition bits. For an SRv6-backed Type-5 route
	 * this field carries a transposition-encoded function value rather
	 * than a traditional MPLS label, but it still needs the same
	 * "valid" marker bit to be treated as usable downstream. Our own
	 * VRF-import path (leak_update() in bgp_mplsvpn.c) happens to
	 * re-mark every label unconditionally when leaking a route into a
	 * VRF, which masks this gap for that specific import path - but
	 * bgp_create_evpn_bgp_path_info()'s simpler intern-only path does
	 * not, so which import route a given deployment takes determines
	 * whether this bites. Fixing it at the source makes every
	 * downstream consumer correct regardless.
	 */
	/* Only for SRv6 routes: a VXLAN Type-5 route's label is a VNI and must
	 * stay as received.
	 */
	if (attr && bgp_attr_get_srv6_l3service(attr))
		bgp_set_valid_label(&label);

	/*
	 * If in future, we are required to access additional fields,
	 * we MUST increment pfx by BGP_LABEL_BYTES in before reading the next
	 * field
	 */

	/*
	 * An update containing a non-zero gateway IP and a non-zero ESI
	 * at the same time is should be treated as withdraw
	 */
	if (bgp_evpn_is_esi_valid(&evpn->eth_s_id) &&
	    !ipaddr_is_zero(&evpn->gw_ip)) {
		flog_err(EC_BGP_EVPN_ROUTE_INVALID,
			 "%s - Rx EVPN Type-5 ESI and gateway-IP both non-zero.",
			 peer->host);
		is_valid_update = false;
	} else if (bgp_evpn_is_esi_valid(&evpn->eth_s_id))
		evpn->type = OVERLAY_INDEX_ESI;
	else if (!ipaddr_is_zero(&evpn->gw_ip))
		evpn->type = OVERLAY_INDEX_GATEWAY_IP;
	if (attr) {
		if (is_zero_mac(bgp_attr_get_rmac(attr)) &&
		    !bgp_evpn_is_esi_valid(&evpn->eth_s_id) &&
		    ipaddr_is_zero(&evpn->gw_ip) && label == 0) {
			/* SRv6: L3 SID in extended community is valid without
			 * label/RMAC/ESI/GW-IP
			 */
			bool has_srv6_sid =
				bgp_attr_get_srv6_l3service(attr) &&
				!IN6_IS_ADDR_UNSPECIFIED(&bgp_attr_get_srv6_l3service(attr)->sid);
			if (!has_srv6_sid) {
				flog_err(EC_BGP_EVPN_ROUTE_INVALID,
					 "%s - Rx EVPN Type-5 ESI, gateway-IP, RMAC and label all zero",
					 peer->host);
				is_valid_update = false;
			}
		}

		if (is_mcast_mac(bgp_attr_get_rmac(attr)) || is_bcast_mac(bgp_attr_get_rmac(attr)))
			is_valid_update = false;
	}

	/* Process the route. */
	if (attr && is_valid_update)
		bgp_update(peer, (struct prefix *)&p, addpath_id, attr, afi,
			   safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd,
			   &label, 1, 0, evpn, NULL);
	else {
		if (!is_valid_update) {
			char attr_str[BUFSIZ] = {0};

			bgp_dump_attr(attr, attr_str, BUFSIZ);
			zlog_warn(
				"Invalid update from peer %s vrf %u prefix %pFX attr %s - treat as withdraw",
				peer->hostname, peer->bgp->vrf_id, &p,
				attr_str);
		}
		bgp_withdraw(peer, (struct prefix *)&p, addpath_id, afi, safi,
			     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, &label, 1);
		evpn_overlay_free(evpn);
	}

	return 0;
}

static void evpn_mpattr_encode_type5(struct stream *s, const struct prefix *p,
				     const struct prefix_rd *prd,
				     mpls_label_t *label, uint8_t num_labels,
				     struct attr *attr)
{
	int len;
	char temp[16];
	const struct evpn_addr *p_evpn_p;
	struct bgp_route_evpn *bre = NULL;

	memset(&temp, 0, sizeof(temp));
	if (p->family != AF_EVPN)
		return;
	p_evpn_p = &(p->u.prefix_evpn);

	if (attr)
		bre = bgp_attr_get_evpn_overlay(attr);

	/* len denites the total len of IP and GW-IP in the route
	   IP and GW-IP have to be both ipv4 or ipv6
	 */
	if (IS_IPADDR_V4(&p_evpn_p->prefix_addr.ip))
		len = 8; /* IP and GWIP are both ipv4 */
	else
		len = 32; /* IP and GWIP are both ipv6 */
	/* Prefix contains RD, ESI, EthTag, IP length, IP, GWIP and VNI */
	stream_putc(s, 8 + 10 + 4 + 1 + len + 3);
	stream_put(s, prd->val, 8);
	if (attr && bre && bre->type == OVERLAY_INDEX_ESI)
		stream_put(s, bgp_attr_get_esi(attr), sizeof(esi_t));
	else
		stream_put(s, 0, sizeof(esi_t));
	stream_putl(s, p_evpn_p->prefix_addr.eth_tag);
	stream_putc(s, p_evpn_p->prefix_addr.ip_prefix_length);
	if (IS_IPADDR_V4(&p_evpn_p->prefix_addr.ip))
		stream_put_ipv4(s, p_evpn_p->prefix_addr.ip.ipaddr_v4.s_addr);
	else
		stream_put(s, &p_evpn_p->prefix_addr.ip.ipaddr_v6, 16);
	if (attr && bre && bre->type == OVERLAY_INDEX_GATEWAY_IP) {
		if (IS_IPADDR_V4(&p_evpn_p->prefix_addr.ip))
			stream_put_ipv4(s, bre->gw_ip.ipaddr_v4.s_addr);
		else
			stream_put(s, &(bre->gw_ip.ipaddr_v6), 16);
	} else {
		if (IS_IPADDR_V4(&p_evpn_p->prefix_addr.ip))
			stream_put_ipv4(s, 0);
		else
			stream_put(s, &temp, 16);
	}

	if (num_labels)
		stream_put(s, label, 3);
	else
		stream_put3(s, 0);
}

/*
 * In cases such as 'no advertise-all-vni' and L2 VNI DELETE, we need to
 * pop all the VPN routes present in the bgp_zebra_announce FIFO yet to
 * be processed regardless of VNI is configured or not.
 *
 * NOTE: NO need to pop the VPN routes in two cases
 *  1) In free_vni_entry
 *     - Called by bgp_free()->bgp_evpn_cleanup() or
 *       bgp_delete()->bgp_evpn_cleanup() when terminating.
 *     - Since bgp_delete is called before bgp_free and we pop all the dest
 *       pertaining to bgp under delete.
 *  2) evpn_delete_vni() when user configures "no vni" since the withdraw
 *     of all routes happen in normal cycle.
 */
void bgp_zebra_evpn_pop_items_from_announce_fifo(struct bgpevpn *vpn)
{
	struct bgp_dest *dest = NULL;
	struct bgp_bp_install_node *inode = NULL;
	struct bgp_bp_install_node *inode_next = NULL;

	for (inode = zebra_announce_first(&bm->zebra_announce_early_head); inode;
	     inode = inode_next) {
		inode_next = zebra_announce_next(&bm->zebra_announce_early_head, inode);
		if (inode->type != BGP_BP_INSTALL_ROUTE)
			continue;
		dest = inode->ptr;
		if (dest->za_vpn == vpn) {
			zebra_announce_del(&bm->zebra_announce_early_head, inode);
			bgp_dest_table(dest)->bgp->zebra_announce_queue_cnt--;
			bgp_path_info_unlock(dest->za_bgp_pi);
			dest->za_inode = NULL;
			bgp_dest_unlock_node(dest);
			XFREE(MTYPE_BGP_BP_INSTALL_NODE, inode);
		}
	}
	for (inode = zebra_announce_first(&bm->zebra_announce_head); inode; inode = inode_next) {
		inode_next = zebra_announce_next(&bm->zebra_announce_head, inode);
		if (inode->type != BGP_BP_INSTALL_ROUTE)
			continue;
		dest = inode->ptr;
		if (dest->za_vpn == vpn) {
			zebra_announce_del(&bm->zebra_announce_head, inode);
			bgp_dest_table(dest)->bgp->zebra_announce_queue_cnt--;
			bgp_path_info_unlock(dest->za_bgp_pi);
			dest->za_inode = NULL;
			bgp_dest_unlock_node(dest);
			XFREE(MTYPE_BGP_BP_INSTALL_NODE, inode);
		}
	}
}
/*
 * Cleanup specific VNI upon EVPN (advertise-all-vni) being disabled.
 */
static void cleanup_vni_on_disable(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;

	/* Remove EVPN routes and schedule for processing. */
	delete_routes_for_vni(bgp, vpn);

	/* Tunnel is no longer active.
	 * Delete VTEP-IP from EVPN underlay's tip_hash.
	 */
	if (is_vni_live(vpn))
		bgp_tip_del(bgp, &vpn->originator_ip);

	/* Clear "live" flag and see if hash needs to be freed. */
	UNSET_FLAG(vpn->flags, VNI_FLAG_LIVE);
	/* Pop items from bgp_zebra_announce FIFO for any VPN routes pending*/
	bgp_zebra_evpn_pop_items_from_announce_fifo(vpn);
	if (!is_vni_configured(vpn))
		bgp_evpn_free(bgp, vpn);
}

/*
 * Free a VNI entry; iterator function called during cleanup.
 */
static void free_vni_entry(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;

	delete_all_vni_routes(bgp, vpn);
	bgp_evpn_free(bgp, vpn);
}

/*
 * Iterator helper: drain per-VNI route tables (mac_table/ip_table) without
 * freeing the bgpevpn struct itself.  Used during early cleanup so that the
 * imported per-VNI bgp_path_info entries (which reference parent path_info
 * and dest objects in the global EVPN RIB) are reaped before the global
 * EVPN RIB is finalized by bgp_cleanup_routes().
 */
static void drain_vni_routes(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;

	delete_all_vni_routes(bgp, vpn);
}

/*
 * Drain the per-VNI route tables for every VNI owned by this bgp instance.
 *
 * Per-VNI imported paths (in vpn->mac_table and vpn->ip_table) hold
 * extra->vrfleak->parent references back to BPI/dest objects in the global
 * EVPN RIB.  bgp_cleanup_routes() later finalizes those tables via
 * bgp_table_finish() which forcibly zeroes the dest lock counts and frees the
 * dest nodes, leaving dangling pointers behind.  Reap the per-VNI paths now
 * so that their bgp_path_info_extra_free() can safely unlock parent dests
 * while those parents are still alive; the subsequent bgp_evpn_cleanup() then
 * walks empty per-VNI tables and is a no-op for routes.
 */
void bgp_evpn_cleanup_per_vni_routes(struct bgp *bgp)
{
	if (!bgp->vnihash)
		return;

	hash_iterate(bgp->vnihash, (void (*)(struct hash_bucket *, void *))drain_vni_routes, bgp);
}

/*
 * Should the auto import RT be part of the effective import route
 * targets of the VRF?
 */
static bool bgp_evpn_vrf_should_generate_import_auto_rt(struct bgp *bgp_vrf)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	/* Never add the auto route target */
	if (rt_config->autort_cfgd_import == BGP_EVPN_AUTORT_ADD_NEVER)
		return false;

	/* Always add the auto route target, even when manual route targets
	 * are configured as well
	 */
	if (rt_config->autort_cfgd_import == BGP_EVPN_AUTORT_ADD_ALWAYS)
		return true;

	/* NOT_CFGD and ADD_IF_NO_MANUAL only differ in the configuration
	 * round-trip: add the auto route target unless a manual route
	 * target is configured for this direction.
	 */
	return !bgp_evpn_vrf_has_manual_import_rt_cfgd(bgp_vrf);
}

/*
 * Should the auto export RT be part of the effective export route
 * targets of the VRF?
 */
static bool bgp_evpn_vrf_should_generate_export_auto_rt(struct bgp *bgp_vrf)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	/* Never add the auto route target */
	if (rt_config->autort_cfgd_export == BGP_EVPN_AUTORT_ADD_NEVER)
		return false;

	/* Always add the auto route target, even when manual route targets
	 * are configured as well
	 */
	if (rt_config->autort_cfgd_export == BGP_EVPN_AUTORT_ADD_ALWAYS)
		return true;

	/* NOT_CFGD and ADD_IF_NO_MANUAL only differ in the configuration
	 * round-trip: add the auto route target unless a manual route
	 * target is configured for this direction.
	 */
	return !bgp_evpn_vrf_has_manual_export_rt_cfgd(bgp_vrf);
}

/*
 * Create the auto export RT extended community value for the VRF, of
 * the form AS:VNI. Only the export direction uses this fully qualified
 * form; the auto import route target is a wildcard route target.
 * NOTE: We use only the lower 16 bits of the AS. This is sufficient as
 * the need is to get a RT value that will be unique across different
 * VNIs but the same across routers (in the same AS) for a particular
 * VNI.
 */
static void bgp_evpn_vrf_form_auto_rt_eval(struct bgp *bgp_vrf, struct ecommunity_val *eval)
{
	vni_t vni = bgp_vrf->l3vni;

	if (bgp_vrf->autort_rfc8365_export)
		SET_FLAG(vni, EVPN_AUTORT_VXLAN);
	encode_route_target_as((bgp_vrf->as & 0xFFFF), vni, eval, true);
}

/* Encode a fully qualified user configured route target into an
 * extended community value. Must not be called for wildcard route
 * targets (they have no fully qualified form).
 */
static void bgp_evpn_cfgd_rt_to_eval(const struct bgp_evpn_cfgd_rt *cfgd_rt,
				     struct ecommunity_val *eval)
{
	switch (cfgd_rt->type) {
	case BGP_EVPN_CFGD_RT_TYPE_AS2:
		encode_route_target_as(cfgd_rt->payload.as2_rt.as,
				       cfgd_rt->payload.as2_rt.local_admin, eval, true);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_IP4:
		encode_route_target_ip(&cfgd_rt->payload.ip4_rt.ip,
				       cfgd_rt->payload.ip4_rt.local_admin, eval, true);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_AS4:
		encode_route_target_as4(cfgd_rt->payload.as4_rt.as,
					cfgd_rt->payload.as4_rt.local_admin, eval, true);
		break;
	case BGP_EVPN_CFGD_RT_TYPE_WILDCARD:
	default:
		assert(!"Wildcard or unknown type, callers handle wildcards themselves");
		break;
	}
}

/* Add an effective wildcard import route target to the VRF */
static void bgp_evpn_vrf_add_effective_wildcard_import_rt(struct bgp *bgp_vrf,
							  uint32_t local_admin_nbo)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;

	wildcard_rt = bgp_evpn_effective_wildcard_rt_new(local_admin_nbo);
	if (bgp_evpn_effective_wildcard_rt_slu_add(&bgp_vrf->effective_wildcard_import_rts,
						   wildcard_rt))
		bgp_evpn_effective_wildcard_rt_free(wildcard_rt); /* duplicate */
}

/*
 * Recompute the effective import route targets of the VRF from its
 * route-target configuration.
 *
 * Auto route target generation is gated on l3vni != 0: the auto route
 * target encodes the VNI, so there is nothing to derive without one.
 * This matches the previous behavior where the auto route target was
 * only formed from the L3VNI add path and from configuration changes
 * guarded by is_l3vni_live().
 */
static void bgp_evpn_vrf_regenerate_effective_import_rts(struct bgp *bgp_vrf)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	struct ecommunity_val eval;

	bgp_evpn_effective_wildcard_rt_list_flush(&bgp_vrf->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&bgp_vrf->effective_fq_import_rts);

	if (bgp_vrf->l3vni && bgp_evpn_vrf_should_generate_import_auto_rt(bgp_vrf)) {
		vni_t vni = bgp_vrf->l3vni;

		if (bgp_vrf->autort_rfc8365_import)
			SET_FLAG(vni, EVPN_AUTORT_VXLAN);

		/* The auto import route target is a wildcard route
		 * target: it matches any route target carrying the VNI
		 * as local admin value, regardless of the AS.
		 */
		bgp_evpn_vrf_add_effective_wildcard_import_rt(bgp_vrf, htonl(vni));
	}

	frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_import, cfgd_rt) {
		if (cfgd_rt->type == BGP_EVPN_CFGD_RT_TYPE_WILDCARD) {
			uint32_t local_admin = cfgd_rt->payload.wildcard_rt.local_admin;

			bgp_evpn_vrf_add_effective_wildcard_import_rt(bgp_vrf, htonl(local_admin));
			continue;
		}

		bgp_evpn_cfgd_rt_to_eval(cfgd_rt, &eval);
		fq_rt = bgp_evpn_effective_fq_rt_new(&eval);
		if (bgp_evpn_effective_fq_rt_slu_add(&bgp_vrf->effective_fq_import_rts, fq_rt))
			bgp_evpn_effective_fq_rt_free(fq_rt); /* duplicate */
	}
}

/*
 * Recompute the effective export route targets of the VRF from its
 * route-target configuration. See the import variant above for the
 * l3vni gating of the auto route target. Wildcard route targets never
 * occur here (rejected for export by the CLI).
 */
static void bgp_evpn_vrf_regenerate_effective_export_rts(struct bgp *bgp_vrf)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	struct ecommunity_val eval;

	bgp_evpn_effective_fq_rt_list_flush(&bgp_vrf->effective_fq_export_rts);

	if (bgp_vrf->l3vni && bgp_evpn_vrf_should_generate_export_auto_rt(bgp_vrf)) {
		bgp_evpn_vrf_form_auto_rt_eval(bgp_vrf, &eval);
		fq_rt = bgp_evpn_effective_fq_rt_new(&eval);
		if (bgp_evpn_effective_fq_rt_slu_add(&bgp_vrf->effective_fq_export_rts, fq_rt))
			bgp_evpn_effective_fq_rt_free(fq_rt); /* duplicate */
	}

	frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_export, cfgd_rt) {
		bgp_evpn_cfgd_rt_to_eval(cfgd_rt, &eval);
		fq_rt = bgp_evpn_effective_fq_rt_new(&eval);
		if (bgp_evpn_effective_fq_rt_slu_add(&bgp_vrf->effective_fq_export_rts, fq_rt))
			bgp_evpn_effective_fq_rt_free(fq_rt); /* duplicate */
	}
}

/*
 * Should the auto import RT be part of the effective import route
 * targets of the L2VNI?
 */
static bool bgp_evpn_l2vni_should_generate_import_auto_rt(struct bgpevpn *vpn)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	/* Never add the auto route target */
	if (rt_config->autort_cfgd_import == BGP_EVPN_AUTORT_ADD_NEVER)
		return false;

	/* Always add the auto route target, even when manual route targets
	 * are configured as well
	 */
	if (rt_config->autort_cfgd_import == BGP_EVPN_AUTORT_ADD_ALWAYS)
		return true;

	/* NOT_CFGD and ADD_IF_NO_MANUAL only differ in the configuration
	 * round-trip: add the auto route target unless a manual route
	 * target is configured for this direction.
	 */
	return !bgp_evpn_l2vni_has_manual_import_rt_cfgd(vpn);
}

/*
 * Should the auto export RT be part of the effective export route
 * targets of the L2VNI? See the import variant above.
 */
static bool bgp_evpn_l2vni_should_generate_export_auto_rt(struct bgpevpn *vpn)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;

	/* Never add the auto route target */
	if (rt_config->autort_cfgd_export == BGP_EVPN_AUTORT_ADD_NEVER)
		return false;

	/* Always add the auto route target, even when manual route targets
	 * are configured as well
	 */
	if (rt_config->autort_cfgd_export == BGP_EVPN_AUTORT_ADD_ALWAYS)
		return true;

	/* NOT_CFGD and ADD_IF_NO_MANUAL only differ in the configuration
	 * round-trip: add the auto route target unless a manual route
	 * target is configured for this direction.
	 */
	return !bgp_evpn_l2vni_has_manual_export_rt_cfgd(vpn);
}

/*
 * Create the auto export RT extended community value for the L2VNI, of
 * the form AS:VNI. The AS and the RFC 8365 export setting are taken
 * from the EVPN instance. Only the export direction uses this fully
 * qualified form; the auto import route target is a wildcard route
 * target.
 * NOTE: We use only the lower 16 bits of the AS. This is sufficient as
 * the need is to get a RT value that will be unique across different
 * VNIs but the same across routers (in the same AS) for a particular
 * VNI.
 */
static void bgp_evpn_l2vni_form_auto_rt_eval(struct bgp *bgp, struct bgpevpn *vpn,
					     struct ecommunity_val *eval)
{
	vni_t vni = vpn->vni;

	if (bgp->autort_rfc8365_export)
		SET_FLAG(vni, EVPN_AUTORT_VXLAN);
	encode_route_target_as((bgp->as & 0xFFFF), vni, eval, true);
}

/* Add an effective wildcard import route target to the L2VNI */
static void bgp_evpn_l2vni_add_effective_wildcard_import_rt(struct bgpevpn *vpn,
							    uint32_t local_admin_nbo)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;

	wildcard_rt = bgp_evpn_effective_wildcard_rt_new(local_admin_nbo);
	if (bgp_evpn_effective_wildcard_rt_slu_add(&vpn->effective_wildcard_import_rts,
						   wildcard_rt))
		bgp_evpn_effective_wildcard_rt_free(wildcard_rt); /* duplicate */
}

/*
 * Recompute the effective import route targets of the L2VNI from its
 * route-target configuration. The wildcard entries are the manually
 * configured wildcard route targets and the auto import route target
 * (which matches any route target carrying the VNI as local admin
 * value, regardless of the AS).
 */
void bgp_evpn_l2vni_regenerate_effective_import_rts(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	struct ecommunity_val eval;

	bgp_evpn_effective_wildcard_rt_list_flush(&vpn->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&vpn->effective_fq_import_rts);

	if (bgp_evpn_l2vni_should_generate_import_auto_rt(vpn)) {
		vni_t vni = vpn->vni;

		if (bgp->autort_rfc8365_import)
			SET_FLAG(vni, EVPN_AUTORT_VXLAN);

		bgp_evpn_l2vni_add_effective_wildcard_import_rt(vpn, htonl(vni));
	}

	frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_import, cfgd_rt) {
		if (cfgd_rt->type == BGP_EVPN_CFGD_RT_TYPE_WILDCARD) {
			uint32_t local_admin = cfgd_rt->payload.wildcard_rt.local_admin;

			bgp_evpn_l2vni_add_effective_wildcard_import_rt(vpn, htonl(local_admin));
			continue;
		}

		bgp_evpn_cfgd_rt_to_eval(cfgd_rt, &eval);
		fq_rt = bgp_evpn_effective_fq_rt_new(&eval);
		if (bgp_evpn_effective_fq_rt_slu_add(&vpn->effective_fq_import_rts, fq_rt))
			bgp_evpn_effective_fq_rt_free(fq_rt); /* duplicate */
	}
}

/*
 * Recompute the effective export route targets of the L2VNI from its
 * route-target configuration.
 */
void bgp_evpn_l2vni_regenerate_effective_export_rts(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_evpn_rt_config *rt_config = vpn->rt_config;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_cfgd_rt *cfgd_rt;
	struct ecommunity_val eval;

	bgp_evpn_effective_fq_rt_list_flush(&vpn->effective_fq_export_rts);

	if (bgp_evpn_l2vni_should_generate_export_auto_rt(vpn)) {
		bgp_evpn_l2vni_form_auto_rt_eval(bgp, vpn, &eval);
		fq_rt = bgp_evpn_effective_fq_rt_new(&eval);
		if (bgp_evpn_effective_fq_rt_slu_add(&vpn->effective_fq_export_rts, fq_rt))
			bgp_evpn_effective_fq_rt_free(fq_rt);
	}

	frr_each (bgp_evpn_cfgd_rt_slu, &rt_config->cfgd_export, cfgd_rt) {
		bgp_evpn_cfgd_rt_to_eval(cfgd_rt, &eval);
		fq_rt = bgp_evpn_effective_fq_rt_new(&eval);
		if (bgp_evpn_effective_fq_rt_slu_add(&vpn->effective_fq_export_rts, fq_rt))
			bgp_evpn_effective_fq_rt_free(fq_rt); /* duplicate */
	}
}

void bgp_evpn_handle_export_rt_change_for_vrf(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn = NULL;
	struct listnode *node = NULL;
	struct bgpevpn *vpn = NULL;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return;

	/* update all type-5 routes */
	update_advertise_vrf_routes(bgp_vrf);

	/* update all type-2 routes */
	for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
		update_routes_for_vni(bgp_evpn, vpn);
}

static void bgp_evpn_withdraw_type5_walk(struct bgp *bgp_vrf, afi_t afi, safi_t safi);

/*
 * An SRv6 SID of the VRF has been released (unconfigured, or its locator went
 * away). Peers must not keep routes that point at a service which no longer
 * exists: withdraw the VRF's Type-5 routes when no SID is left, and
 * re-originate the Type-2 routes of its linked EVIs without the L3 SID.
 * While another SID is still in place, just re-originate with what is left.
 * No effect on VXLAN VRFs.
 */
void bgp_evpn_srv6_vrf_sid_removed(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct listnode *node;
	struct bgpevpn *vpn;
	afi_t afi;

	if (!bgp_evpn || bgp_vrf->l3vni || !bgp_vrf->l2vnis ||
	    CHECK_FLAG(bgp_vrf->flags, BGP_FLAG_DELETE_IN_PROGRESS))
		return;

	/*
	 * Withdraw the families left without a SID.  delete_withdraw_vrf_routes()
	 * cannot be used here: it only acts while the VRF has a live
	 * encapsulation.  Go by the advertise configuration instead.
	 */
	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		uint16_t flags = bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN];
		uint16_t uni = afi == AFI_IP ? (BGP_L2VPN_EVPN_ADV_IPV4_UNICAST |
						BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP)
					     : (BGP_L2VPN_EVPN_ADV_IPV6_UNICAST |
						BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP);

		if (bgp_evpn_vrf_has_srv6_sid(bgp_vrf, afi))
			continue;

		if (!is_srv6_vrf_live(bgp_vrf) &&
		    evpn_default_originate_set(bgp_vrf, afi, SAFI_UNICAST))
			bgp_evpn_install_uninstall_default_route(bgp_vrf, afi, SAFI_UNICAST, NULL,
								 false);
		/* The walk itself: the gate of
		 * bgp_evpn_withdraw_type5_routes() is closed without a SID.
		 */
		if (flags & uni)
			bgp_evpn_withdraw_type5_walk(bgp_vrf, afi, SAFI_UNICAST);
	}

	/* Re-originate what a remaining SID still carries */
	if (is_srv6_vrf_live(bgp_vrf)) {
		bgp_evpn_handle_export_rt_change_for_vrf(bgp_vrf);
		return;
	}

	for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
		update_routes_for_vni(bgp_evpn, vpn);
}

/* The first EVI got linked to an SRv6 VRF: it may now originate Type-5. */
void bgp_evpn_srv6_vrf_first_evi_linked(struct bgp *bgp_vrf)
{
	if (bgp_vrf->l3vni)
		return;

	update_advertise_vrf_routes(bgp_vrf);
}

/* The last EVI left an SRv6 VRF: withdraw the Type-5 routes it originated. */
void bgp_evpn_srv6_vrf_last_evi_unlinked(struct bgp *bgp_vrf)
{
	afi_t afi;

	if (bgp_vrf->l3vni || !is_srv6_vrf_live(bgp_vrf) || !bgp_get_evpn() ||
	    CHECK_FLAG(bgp_vrf->flags, BGP_FLAG_DELETE_IN_PROGRESS) || bm->terminating)
		return;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++) {
		uint16_t flags = bgp_vrf->af_flags[AFI_L2VPN][SAFI_EVPN];
		uint16_t uni = afi == AFI_IP ? (BGP_L2VPN_EVPN_ADV_IPV4_UNICAST |
						BGP_L2VPN_EVPN_ADV_IPV4_UNICAST_GW_IP)
					     : (BGP_L2VPN_EVPN_ADV_IPV6_UNICAST |
						BGP_L2VPN_EVPN_ADV_IPV6_UNICAST_GW_IP);

		if (flags & uni)
			bgp_evpn_withdraw_type5_walk(bgp_vrf, afi, SAFI_UNICAST);
	}
}

/*
 * Handle autort change for a given VNI.
 */
static void update_autort_vni(struct hash_bucket *bucket, struct bgp *bgp)
{
	struct bgpevpn *vpn = bucket->data;

	/* Re-derive whenever the direction has an auto route target in
	 * effect - with "add-always" that includes directions that also
	 * have manual route targets.
	 */
	if (bgp_evpn_l2vni_should_generate_import_auto_rt(vpn)) {
		if (is_vni_live(vpn))
			bgp_evpn_uninstall_routes(bgp, vpn);
		bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);
		bgp_evpn_derive_auto_rt_import(bgp, vpn);
		if (is_vni_live(vpn))
			bgp_evpn_install_routes(bgp, vpn);
	}
	if (bgp_evpn_l2vni_should_generate_export_auto_rt(vpn)) {
		bgp_evpn_derive_auto_rt_export(bgp, vpn);
		if (is_vni_live(vpn))
			bgp_evpn_handle_export_rt_change(bgp, vpn);
	}
}

/*
 * Handle autort change for L3VNI.
 */
static void update_autort_l3vni(struct bgp *bgp)
{
	bool import_auto = bgp_evpn_vrf_should_generate_import_auto_rt(bgp);
	bool export_auto = bgp_evpn_vrf_should_generate_export_auto_rt(bgp);

	/* Re-derive whenever the direction has an auto route target in
	 * effect - with "add-always" that includes directions that also
	 * have manual route targets.
	 */
	if (!import_auto && !export_auto)
		return;

	if (import_auto) {
		if (is_l3vni_live(bgp))
			uninstall_routes_for_vrf(bgp);

		/* Cleanup the RT to VRF mapping */
		bgp_evpn_unmap_vrf_from_its_rts(bgp);

		/* Rederive the auto RT */
		bgp_evpn_vrf_regenerate_effective_import_rts(bgp);

		/* Map auto derived RTs */
		bgp_evpn_map_vrf_to_its_rts(bgp);
	}

	if (export_auto) {
		bgp_evpn_vrf_regenerate_effective_export_rts(bgp);

		if (is_l3vni_live(bgp))
			bgp_evpn_map_vrf_to_its_rts(bgp);
	}

	if (!is_l3vni_live(bgp))
		return;

	/* advertise type-5 routes if needed */
	update_advertise_vrf_routes(bgp);

	/* install all remote routes belonging to this l3vni
	 * into corresponding vrf
	 */
	install_routes_for_vrf(bgp);
}

/*
 * Public functions.
 */

/* withdraw type-5 route corresponding to ip prefix */
void bgp_evpn_withdraw_type5_route(struct bgp *bgp_vrf, const struct bgp_path_info *originator,
				   const struct prefix *p, afi_t afi, safi_t safi,
				   uint32_t addpath_id)
{
	int ret = 0;
	struct prefix_evpn evp;

	build_type5_prefix_from_ip_prefix(&evp, p);
	ret = delete_evpn_type5_route(bgp_vrf, originator, &evp, addpath_id);
	if (ret)
		flog_err(
			EC_BGP_EVPN_ROUTE_DELETE,
			"%u failed to delete type-5 route for prefix %pFX in vrf %s",
			bgp_vrf->vrf_id, p, vrf_id_to_name(bgp_vrf->vrf_id));
}

/* withdraw all type-5 routes for an address family */
/* Walk the VRF table and withdraw the Type-5 routes originated from it. */
static void bgp_evpn_withdraw_type5_walk(struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	struct bgp_table *table = NULL;
	struct bgp_dest *dest = NULL;
	struct bgp_path_info *pi;
	uint32_t addpath_id;

	table = bgp_vrf->rib[afi][safi];
	if (!table)
		return;

	if (safi == SAFI_MPLS_VPN) {
		struct bgp_dest *pdest;

		for (pdest = bgp_table_top(table); pdest; pdest = bgp_route_next(pdest)) {
			struct bgp_table *rd_table;

			/* This is the per-RD table of prefixes. */
			rd_table = bgp_dest_get_bgp_table_info(pdest);
			if (!rd_table)
				continue;

			for (dest = bgp_table_top(rd_table); dest; dest = bgp_route_next(dest)) {
				for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
					if (!is_route_injectable_into_evpn(bgp_vrf, afi, safi, pi))
						continue;

					bgp_evpn_withdraw_type5_route(bgp_vrf, pi,
								      bgp_dest_get_prefix(dest),
								      afi, safi, 0);
					break;
				}
			}
		}
		return;
	}

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		/* Use _non_supp variant: withdraw must not skip suppressed
		 * routes. A route may have been advertised while unsuppressed
		 * and later re-suppressed. Skipping it would leave stale
		 * type-5s in the EVPN table.
		 */
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!is_route_injectable_into_evpn_non_supp(bgp_vrf, afi, safi, pi))
				continue;
			addpath_id = bgp_evpn_addpath_id_for_path(bgp_vrf, pi, afi);
			bgp_evpn_withdraw_type5_route(bgp_vrf, pi, bgp_dest_get_prefix(dest), afi,
						      safi, addpath_id);

			if (advertise_type5_routes_bestpath(bgp_vrf, afi, safi))
				break;
		}
	}
}

void bgp_evpn_withdraw_type5_routes(struct bgp *bgp_vrf, afi_t afi, safi_t safi)
{
	/* Without L3VNI, "advertise <afi> unicast" advertises no route */
	if (!advertise_type5_routes_bestpath(bgp_vrf, afi, safi) &&
	    !advertise_type5_routes_multipath(bgp_vrf, afi, safi))
		return;

	bgp_evpn_withdraw_type5_walk(bgp_vrf, afi, safi);
}

/* Flag if the VRF path is imported from the EVPN table, and if
 * 'no advertise <afi> unicast reoriginate' stops its VPN export.
 */
bool bgp_evpn_vxlan_reoriginate_disabled(struct bgp *bgp_vrf, afi_t afi,
					 const struct bgp_path_info *pi)
{
	if (!CHECK_FLAG(bgp_vrf->evpn_reoriginate_flags[afi], BGP_EVPN_NO_REORIGINATE_UNICAST))
		return false;

	return pi->sub_type == BGP_ROUTE_IMPORTED && pi->extra && pi->extra->vrfleak &&
	       pi->extra->vrfleak->parent && is_pi_family_evpn(pi->extra->vrfleak->parent);
}

/* Export to VPN, or withdraw from VPN, the VRF paths imported from the EVPN
 * table.
 */
void bgp_evpn_vxlan_reoriginate_vpn_routes(struct bgp *bgp_vrf, afi_t afi, bool withdraw)
{
	struct bgp *bgp_vpn = bgp_get_default();
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	if (!bgp_vpn || !bgp_vrf->rib[afi][SAFI_UNICAST])
		return;

	for (dest = bgp_table_top(bgp_vrf->rib[afi][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (pi->sub_type != BGP_ROUTE_IMPORTED || !pi->extra ||
			    !pi->extra->vrfleak || !pi->extra->vrfleak->parent ||
			    !is_pi_family_evpn(pi->extra->vrfleak->parent))
				continue;

			if (withdraw)
				vpn_leak_from_vrf_withdraw(bgp_vpn, bgp_vrf, pi);
			else
				vpn_leak_from_vrf_update(bgp_vpn, bgp_vrf, pi);
		}
	}
}

/* Withdraw the type-5 routes of the VRF paths imported from VPN peers */
void bgp_evpn_withdraw_reoriginated_type5_routes(struct bgp *bgp_vrf, afi_t afi)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	uint32_t addpath_id;

	/* Without L3VNI, these routes are re-originated by the EVPN instance */
	if (!bgp_vrf->l3vni || !bgp_vrf->rib[afi][SAFI_UNICAST])
		return;

	for (dest = bgp_table_top(bgp_vrf->rib[afi][SAFI_UNICAST]); dest;
	     dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!bgp_evpn_path_is_reoriginable(pi))
				continue;

			addpath_id = bgp_evpn_addpath_id_for_path(bgp_vrf, pi, afi);
			bgp_evpn_withdraw_type5_route(bgp_vrf, pi, bgp_dest_get_prefix(dest), afi,
						      SAFI_UNICAST, addpath_id);
		}
	}
}

/*
 * Walk the VRF unicast RIB and withdraw the Type-5 corresponding to each
 * EVPN-derived VRF-leak source path.
 */
void bgp_evpn_withdraw_imported_type5_leaked_routes(struct bgp *bgp_vrf, afi_t afi)
{
	struct bgp_table *table = bgp_vrf->rib[afi][SAFI_UNICAST];
	struct bgp_dest *dest;
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct bgp_path_info *src_pi;
	uint32_t addpath_id;
	int debug = BGP_DEBUG(vpn, VPN_LEAK_FROM_VRF) || BGP_DEBUG(vpn, VPN_LEAK_TO_VRF);

	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT,
			 "vrf %s: skip EVPN-derived type-5 cleanup for afi %s: EVPN instance is unavailable",
			 bgp_vrf->name_pretty, afi2str(afi));
		return;
	}

	if (!table) {
		zlog_warn("vrf %s: skip EVPN-derived type-5 cleanup for afi %s: unicast RIB is unavailable",
			  bgp_vrf->name_pretty, afi2str(afi));
		return;
	}

	if (debug)
		zlog_debug("vrf %s: withdraw EVPN-derived type-5 routes for afi %s",
			   bgp_vrf->name_pretty, afi2str(afi));

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		for (src_pi = bgp_dest_get_bgp_path_info(dest); src_pi; src_pi = src_pi->next) {
			/* Direct EVPN imports are never exported as Type-5 routes, so
			 * withdrawing them here is unnecessary.
			 */
			if (src_pi->sub_type == BGP_ROUTE_IMPORTED && src_pi->extra &&
			    src_pi->extra->vrfleak && src_pi->extra->vrfleak->parent &&
			    is_pi_family_evpn(src_pi->extra->vrfleak->parent))
				continue;

			if (!IS_PATH_IMPORTED_FROM_EVPN_TABLE(src_pi))
				continue;

			addpath_id = bgp_evpn_addpath_id_for_path(bgp_vrf, src_pi, afi);
			if (debug)
				zlog_debug("vrf %s: withdraw EVPN-derived type-5 prefix %pFX addpath %u",
					   bgp_vrf->name_pretty, bgp_dest_get_prefix(dest),
					   addpath_id);
			bgp_evpn_withdraw_type5_route(bgp_vrf, src_pi, bgp_dest_get_prefix(dest),
						      afi, SAFI_UNICAST, addpath_id);
			SET_FLAG(src_pi->flags, BGP_PATH_EVPN_TYPE5_SKIP_IMPORTED);
		}
	}
}

/*
 * evpn - enable advertisement of default g/w
 */
void bgp_evpn_install_uninstall_default_route(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
					      struct bgp_path_info *originator, bool add)
{
	struct prefix ip_prefix;

	/* form the default prefix 0.0.0.0/0 */
	memset(&ip_prefix, 0, sizeof(ip_prefix));
	ip_prefix.family = afi2family(afi);

	if (add)
		bgp_evpn_advertise_type5_route(bgp_vrf, originator, &ip_prefix, NULL, afi, safi, 0);
	else
		bgp_evpn_withdraw_type5_route(bgp_vrf, originator, &ip_prefix, afi, safi, 0);
}


/*
 * Advertise IP prefix as type-5 route. The afi/safi and src_attr passed
 * to this function correspond to those of the source IP prefix (best
 * path in the case of the attr. In the case of a local prefix (when we
 * are advertising local subnets), the src_attr will be NULL.
 */
void bgp_evpn_advertise_type5_route(struct bgp *bgp_vrf, struct bgp_path_info *originator,
				    const struct prefix *p, struct attr *src_attr, afi_t afi,
				    safi_t safi, uint32_t addpath_id)
{
	int ret = 0;
	struct prefix_evpn evp;

	build_type5_prefix_from_ip_prefix(&evp, p);
	ret = update_evpn_type5_route(bgp_vrf, originator, &evp, src_attr, afi, safi, addpath_id);
	if (ret)
		flog_err(EC_BGP_EVPN_ROUTE_CREATE,
			 "%u: Failed to create type-5 route for prefix %pFX",
			 bgp_vrf->vrf_id, p);
}

/* Inject all IPv4/IPv6 prefixes into EVPN as type-5 routes.
 * This is invoked when the advertisement is enabled.
 */
void bgp_evpn_advertise_type5_routes(struct bgp *bgp_vrf, afi_t afi,
				     safi_t safi)
{
	struct bgp_table *table = NULL;
	struct bgp_dest *dest = NULL;
	struct bgp_path_info *pi;

	/* Without L3VNI, "advertise <afi> unicast" advertises no route */
	if (!advertise_type5_routes_bestpath(bgp_vrf, afi, safi) &&
	    !advertise_type5_routes_multipath(bgp_vrf, afi, safi))
		return;

	table = bgp_vrf->rib[afi][safi];
	if (!table || !table->route_table)
		return;

	if (safi == SAFI_MPLS_VPN) {
		struct bgp_dest *pdest;

		for (pdest = bgp_table_top(table); pdest; pdest = bgp_route_next(pdest)) {
			struct bgp_table *rd_table;

			/* This is the per-RD table of prefixes. */
			rd_table = bgp_dest_get_bgp_table_info(pdest);
			if (!rd_table)
				continue;

			for (dest = bgp_table_top(rd_table); dest; dest = bgp_route_next(dest)) {
				for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
					if (!is_route_injectable_into_evpn(bgp_vrf, afi, safi, pi))
						continue;

					if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ||
					    (!CHECK_FLAG(pi->flags, BGP_PATH_SELECTED) &&
					     !CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH)))
						continue;

					bgp_evpn_export_type5_route(bgp_vrf, dest, pi, afi, safi);
					break;
				}
			}
		}
		return;
	}

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		/* Need to identify the "selected" route entry to use its
		 * attribute. Also, ensure that the route is injectable
		 * into EVPN.
		 */
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (!is_route_injectable_into_evpn(bgp_vrf, afi, safi, pi))
				continue;

			if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ||
			    (!CHECK_FLAG(pi->flags, BGP_PATH_SELECTED) &&
			     !CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH)))
				continue;

			bgp_evpn_export_type5_route(bgp_vrf, dest, pi, afi, safi);

			if (advertise_type5_routes_bestpath(bgp_vrf, afi, safi))
				break;
		}
	}
}

static void evpn_vrf_rt_routes_map(struct bgp *bgp_vrf)
{
	/* map VRFs to its RTs and install routes matching this new RT.
	 * Works for both VxLAN (l3vni) and SRv6 (tovpn_sid) VRFs.
	 */
	if (is_l3vni_live(bgp_vrf) || is_srv6_vrf_live(bgp_vrf)) {
		bgp_evpn_map_vrf_to_its_rts(bgp_vrf);
		install_routes_for_vrf(bgp_vrf);
	}
}

static void evpn_vrf_rt_routes_unmap(struct bgp *bgp_vrf)
{
	/* uninstall routes from vrf */
	if (is_l3vni_live(bgp_vrf) || is_srv6_vrf_live(bgp_vrf))
		uninstall_routes_for_vrf(bgp_vrf);

	/* Cleanup the RT to VRF mapping */
	bgp_evpn_unmap_vrf_from_its_rts(bgp_vrf);
}

/* Remove a route target from a configured route target list and free it */
static void cfgd_rt_list_del(struct bgp_evpn_cfgd_rt_slu_head *head,
			     struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	bgp_evpn_cfgd_rt_slu_del(head, cfgd_rt);
	bgp_evpn_cfgd_rt_free(cfgd_rt);
}

/* Insert a route target into a configured route target list, taking
 * ownership. Duplicates (normally caught by the CLI) are freed.
 */
static void cfgd_rt_list_add(struct bgp_evpn_cfgd_rt_slu_head *head,
			     struct bgp_evpn_cfgd_rt *cfgd_rt)
{
	if (bgp_evpn_cfgd_rt_slu_add(head, cfgd_rt))
		bgp_evpn_cfgd_rt_free(cfgd_rt);
}

/* Move every RT of cfgd_rts into a configured route target list, leaving
 * cfgd_rts empty.
 */
static void cfgd_rt_list_add_batch(struct bgp_evpn_cfgd_rt_slu_head *head,
				   struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	struct bgp_evpn_cfgd_rt *cfgd_rt;

	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(cfgd_rts)))
		cfgd_rt_list_add(head, cfgd_rt);
}

/* Remove every RT of cfgd_rts from a configured route target list, then
 * free cfgd_rts' entries, leaving it empty. RTs not configured are ignored.
 */
static void cfgd_rt_list_del_batch(struct bgp_evpn_cfgd_rt_slu_head *head,
				   struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	struct bgp_evpn_cfgd_rt *cfgd_rt, *existing;

	while ((cfgd_rt = bgp_evpn_cfgd_rt_slu_pop(cfgd_rts))) {
		existing = bgp_evpn_cfgd_rt_slu_find(head, cfgd_rt);
		if (existing)
			cfgd_rt_list_del(head, existing);
		bgp_evpn_cfgd_rt_free(cfgd_rt);
	}
}

/* Add a set of import RTs to the VRF, taking ownership of every entry and
 * leaving cfgd_rts empty. The VRF's routes are unmapped and remapped once
 * for the whole set instead of once per RT.
 */
void bgp_evpn_configure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
						 struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	if (!bgp_evpn_cfgd_rt_slu_count(cfgd_rts))
		return;

	evpn_vrf_rt_routes_unmap(bgp_vrf);

	cfgd_rt_list_add_batch(&rt_config->cfgd_import, cfgd_rts);

	/* This also removes the implicit auto RT, if there was one */
	bgp_evpn_vrf_regenerate_effective_import_rts(bgp_vrf);

	evpn_vrf_rt_routes_map(bgp_vrf);
}

void bgp_evpn_configure_import_auto_rt_for_vrf(struct bgp *bgp_vrf,
					       enum bgp_evpn_autort_cfgd autort)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	if (rt_config->autort_cfgd_import == autort)
		return; /* Already configured */

	rt_config->autort_cfgd_import = autort;

	if (!is_l3vni_live(bgp_vrf))
		return; /* Wait for VNI before adding rts */

	evpn_vrf_rt_routes_unmap(bgp_vrf);

	bgp_evpn_vrf_regenerate_effective_import_rts(bgp_vrf);

	evpn_vrf_rt_routes_map(bgp_vrf);
}

/* Remove a set of import RTs from the VRF. Every entry of cfgd_rts is
 * freed and cfgd_rts is left empty. The VRF's routes are unmapped and
 * remapped once for the whole set instead of once per RT.
 */
void bgp_evpn_unconfigure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
						   struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	if (!bgp_evpn_cfgd_rt_slu_count(cfgd_rts))
		return;

	evpn_vrf_rt_routes_unmap(bgp_vrf);

	cfgd_rt_list_del_batch(&rt_config->cfgd_import, cfgd_rts);

	/* This also restores the implicit auto RT if the last manual import
	 * RT was removed
	 */
	bgp_evpn_vrf_regenerate_effective_import_rts(bgp_vrf);

	evpn_vrf_rt_routes_map(bgp_vrf);
}

void bgp_evpn_unconfigure_import_auto_rt_for_vrf(struct bgp *bgp_vrf)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	if (rt_config->autort_cfgd_import == BGP_EVPN_AUTORT_NOT_CFGD)
		return; /* Already un-configured */

	rt_config->autort_cfgd_import = BGP_EVPN_AUTORT_NOT_CFGD;

	evpn_vrf_rt_routes_unmap(bgp_vrf);

	bgp_evpn_vrf_regenerate_effective_import_rts(bgp_vrf);

	evpn_vrf_rt_routes_map(bgp_vrf);
}

/* Add a set of export RTs to the VRF, taking ownership of every entry and
 * leaving cfgd_rts empty. The VRF's routes are re-advertised once for the
 * whole set instead of once per RT.
 */
void bgp_evpn_configure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
						 struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	if (!bgp_evpn_cfgd_rt_slu_count(cfgd_rts))
		return;

	cfgd_rt_list_add_batch(&rt_config->cfgd_export, cfgd_rts);

	/* This also removes the implicit auto RT, if there was one */
	bgp_evpn_vrf_regenerate_effective_export_rts(bgp_vrf);

	/* Works for both VxLAN (l3vni) and SRv6 (tovpn_sid) VRFs. */
	if (is_l3vni_live(bgp_vrf) || is_srv6_vrf_live(bgp_vrf))
		bgp_evpn_handle_export_rt_change_for_vrf(bgp_vrf);
}

void bgp_evpn_configure_export_auto_rt_for_vrf(struct bgp *bgp_vrf,
					       enum bgp_evpn_autort_cfgd autort)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	if (rt_config->autort_cfgd_export == autort)
		return; /* Already configured */

	rt_config->autort_cfgd_export = autort;

	if (!is_l3vni_live(bgp_vrf))
		return; /* Wait for VNI before adding rts */

	bgp_evpn_vrf_regenerate_effective_export_rts(bgp_vrf);

	bgp_evpn_handle_export_rt_change_for_vrf(bgp_vrf);
}

/* Remove a set of export RTs from the VRF. Every entry of cfgd_rts is
 * freed and cfgd_rts is left empty. The VRF's routes are re-advertised
 * once for the whole set instead of once per RT.
 */
void bgp_evpn_unconfigure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
						   struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	if (!bgp_evpn_cfgd_rt_slu_count(cfgd_rts))
		return;

	cfgd_rt_list_del_batch(&rt_config->cfgd_export, cfgd_rts);

	/* This also restores the implicit auto RT if the last manual export
	 * RT was removed
	 */
	bgp_evpn_vrf_regenerate_effective_export_rts(bgp_vrf);

	/* Works for both VxLAN (l3vni) and SRv6 (tovpn_sid) VRFs. */
	if (is_l3vni_live(bgp_vrf) || is_srv6_vrf_live(bgp_vrf))
		bgp_evpn_handle_export_rt_change_for_vrf(bgp_vrf);
}

void bgp_evpn_unconfigure_export_auto_rt_for_vrf(struct bgp *bgp_vrf)
{
	struct bgp_evpn_rt_config *rt_config = bgp_vrf->vrf_route_target_config;

	if (rt_config->autort_cfgd_export == BGP_EVPN_AUTORT_NOT_CFGD)
		return; /* Already un-configured */

	rt_config->autort_cfgd_export = BGP_EVPN_AUTORT_NOT_CFGD;

	bgp_evpn_vrf_regenerate_effective_export_rts(bgp_vrf);

	if (is_l3vni_live(bgp_vrf))
		bgp_evpn_handle_export_rt_change_for_vrf(bgp_vrf);
}

/*
 * Handle change to BGP router id. This is invoked twice by the change
 * handler, first before the router id has been changed and then after
 * the router id has been changed. The first invocation will result in
 * local routes for all VNIs/VRF being deleted and withdrawn and the next
 * will result in the routes being re-advertised.
 */
void bgp_evpn_handle_router_id_update(struct bgp *bgp, int withdraw)
{
	struct listnode *node;
	struct bgp *bgp_vrf;

	if (withdraw) {

		/* delete and withdraw all the type-5 routes
		   stored in the global table for this vrf
		 */
		withdraw_router_id_vrf(bgp);

		/* delete all the VNI routes (type-2/type-3) routes for all the
		 * L2-VNIs
		 */
		hash_iterate(bgp->vnihash,
			     (void (*)(struct hash_bucket *,
				       void *))withdraw_router_id_vni,
			     bgp);

		if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) {
			for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
				/* advertise pip is enabled,
				 * bgp instance L3VNI VTEP-IP is IPv4
				 * advertise pip IP is not user configured.
				 */
				if (bgp_vrf->evpn_info->advertise_pip &&
				    IS_IPADDR_V4(&bgp_vrf->originator_ip) &&
				    (bgp_vrf->evpn_info->pip_ip_static.ipaddr_v4.s_addr ==
				     INADDR_ANY)) {
					bgp_vrf->evpn_info->pip_ip.ipaddr_v4.s_addr = INADDR_ANY;
				}
			}
		}
	} else {

		/* Assign new default instance router-id */
		if (bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT) {
			for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
				/* advertise pip is enabled,
				 * bgp instance L3VNI VTEP-IP is IPv4
				 * advertise pip IP is not user configured.
				 * assign the bgp default router-id as pip IP.
				 */
				if (bgp_vrf->evpn_info->advertise_pip &&
				    IS_IPADDR_V4(&bgp_vrf->originator_ip) &&
				    (bgp_vrf->evpn_info->pip_ip_static.ipaddr_v4.s_addr ==
				     INADDR_ANY)) {
					ipaddr_set_v4(&bgp_vrf->evpn_info->pip_ip, bgp->router_id);
					/* advertise type-5 routes with
					 * new nexthop
					 */
					update_advertise_vrf_routes(bgp_vrf);
				}
			}
		}

		/* advertise all routes in the vrf as type-5 routes with the new
		 * RD
		 */
		update_router_id_vrf(bgp);

		/* advertise all the VNI routes (type-2/type-3) routes with the
		 * new RD
		 */
		hash_iterate(bgp->vnihash,
			     (void (*)(struct hash_bucket *,
				       void *))update_router_id_vni,
			     bgp);

		/* Re-originate VPWS EAD-EVI routes: vpws_build_prefix() bakes
		 * bgp->router_id into the NLRI once, at origination time. If a
		 * VPWS SID became ready before the router-id was learned, the
		 * route is stuck advertising 0.0.0.0 forever since nothing else
		 * re-triggers it. Withdraw and re-advertise with the current
		 * router-id now that it has (re)changed.
		 */
		bgp_evpn_vpws_reorigin_all(bgp);
	}
}

/*
 * Self-heal for the SRv6 EVPN nexthop bootstrap race: at startup (or any
 * bgpd restart), Type-5/Type-2/3 route origination for an SRv6 VRF/VNI can
 * fire before its underlay BGP session reaches Established, so the "find a
 * local IPv6 session address" fallback (bgp_evpn_srv6_local_originator())
 * finds nothing and origination is deferred (see the suppress-if-invalid
 * checks in update_evpn_type5_route()/update_evpn_route()). This hook,
 * called every time any peer transitions to Established, re-derives the
 * originator and re-triggers origination for anything still deferred.
 *
 * Scoped cheaply before doing any RIB/VNI walk: only peers of the main
 * EVPN instance are ever candidates for the fallback's peer-address search
 * (it always searches bgp_get_evpn()'s peer list, never a VRF instance's
 * own - which is empty in typical configs anyway), and only an
 * IPv6-locally-addressed peer could ever be what that search picks.
 */
int bgp_evpn_handle_peer_established(struct peer *peer)
{
	struct bgp *bgp_evpn;
	struct listnode *node;
	struct bgp *bgp_vrf;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn || peer->bgp != bgp_evpn)
		return 0;

	if (!peer->connection->su_local || peer->connection->su_local->sa.sa_family != AF_INET6)
		return 0;

	/* Type-5: re-trigger for every SRv6-live VRF instance. A no-op if
	 * the nexthop was already correct (attrhash_cmp short-circuits).
	 * Re-derive the VRF-level RD first - otherwise a still-stuck RD from
	 * the startup race just gets re-sent unchanged (see
	 * bgp_evpn_srv6_refresh_vrf_rd()).
	 */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		if (bgp_vrf->inst_type != BGP_INSTANCE_TYPE_VRF || !is_srv6_vrf_live(bgp_vrf))
			continue;
		bgp_evpn_srv6_refresh_vrf_rd(bgp_vrf);
		/* Honors the per-AFI "advertise ipv4|ipv6 unicast" settings. */
		update_advertise_vrf_routes(bgp_vrf);
	}

	/* Type-2/3: refresh any L2VNI whose originator was left deferred at
	 * VNI-add time, then re-trigger origination for it.
	 */
	if (bgp_evpn->vnihash)
		hash_iterate(bgp_evpn->vnihash,
			     (void (*)(struct hash_bucket *,
				       void *))bgp_evpn_srv6_refresh_vni_originator_hash,
			     bgp_evpn);

	return 0;
}

/*
 * Handle change to auto-RT algorithm - update and advertise local routes.
 */
void bgp_evpn_handle_autort_change(struct bgp *bgp)
{
	hash_iterate(bgp->vnihash,
		     (void (*)(struct hash_bucket *,
			       void*))update_autort_vni,
		     bgp);
	if (bgp->l3vni)
		update_autort_l3vni(bgp);
}

struct vni_gr_walk {
	struct bgp *bgp;
	uint16_t cnt;
};

/*
 * Iterate over all the deferred prefixes in this table
 * and calculate the bestpath.
 */
uint16_t bgp_deferred_path_selection(struct bgp *bgp, afi_t afi, safi_t safi,
				     struct bgp_table *table, uint16_t cnt, struct bgpevpn *vpn,
				     bool evpn_select)
{
	struct bgp_dest *dest = NULL;

	for (dest = bgp_table_top(table);
	     dest && bgp->gr_info[afi][safi].gr_deferred != 0 && cnt < BGP_MAX_BEST_ROUTE_SELECT;
	     dest = bgp_route_next(dest)) {
		if (!CHECK_FLAG(dest->flags, BGP_NODE_SELECT_DEFER))
			continue;

		UNSET_FLAG(dest->flags, BGP_NODE_SELECT_DEFER);
		bgp->gr_info[afi][safi].gr_deferred--;

		if (evpn_select) {
			struct bgp_path_info *pi = bgp_dest_get_bgp_path_info(dest);

			/*
			 * Mark them all as unsorted and just pass
			 * the first one in to do work on.  Clear
			 * everything since at this point it is
			 * unknown what was or was not done for
			 * all the deferred paths
			 */
			while (pi) {
				SET_FLAG(pi->flags, BGP_PATH_UNSORTED);
				pi = pi->next;
			}

			evpn_route_select_install(bgp, vpn, dest, bgp_dest_get_bgp_path_info(dest));
		} else
			bgp_process_main_one(bgp, dest, afi, safi);

		cnt++;
	}

	/* If iteration stopped before the entire table was traversed then the
	 * node needs to be unlocked.
	 */
	if (dest) {
		bgp_dest_unlock_node(dest);
		dest = NULL;
	}

	return cnt;
}

static void bgp_evpn_handle_deferred_bestpath_per_vni(struct hash_bucket *bucket, void *arg)
{
	struct bgpevpn *vpn = bucket->data;
	struct vni_gr_walk *ctx = arg;
	struct bgp *bgp = ctx->bgp;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;

	/*
	 * Now, walk this VNI's MAC & IP route table and do deferred bestpath
	 * selection
	 */
	if (BGP_DEBUG(graceful_restart, GRACEFUL_RESTART))
		zlog_debug("%s (%u): GR walking IP and MAC table for VNI %u. Deferred paths %d, batch cnt %d",
			   vrf_id_to_name(bgp->vrf_id), bgp->vrf_id, vpn->vni,
			   bgp->gr_info[afi][safi].gr_deferred, ctx->cnt);

	if (!bgp->gr_info[afi][safi].gr_deferred || ctx->cnt >= BGP_MAX_BEST_ROUTE_SELECT)
		return;

	ctx->cnt = bgp_deferred_path_selection(bgp, afi, safi, vpn->mac_table, ctx->cnt, vpn, true);
	ctx->cnt = bgp_deferred_path_selection(bgp, afi, safi, vpn->ip_table, ctx->cnt, vpn, true);
}

void bgp_evpn_handle_deferred_bestpath_for_vnis(struct bgp *bgp, uint16_t cnt)
{
	struct vni_gr_walk ctx;

	/*
	 * GR deferred path selection for SAFI_EVPN runs for any bgp instance
	 * with peers participating in graceful restart, but vnihash is only
	 * allocated by bgp_evpn_init() on instances that actually configure
	 * "address-family l2vpn evpn".  Skip non-EVPN instances cleanly
	 * instead of crashing in hash_iterate().
	 */
	if (!bgp->vnihash)
		return;

	ctx.bgp = bgp;
	ctx.cnt = cnt;

	hash_iterate(bgp->vnihash,
		     (void (*)(struct hash_bucket *,
			       void *))bgp_evpn_handle_deferred_bestpath_per_vni,
		     &ctx);
}
/*
 * Handle change to export RT - update and advertise local routes.
 */
int bgp_evpn_handle_export_rt_change(struct bgp *bgp, struct bgpevpn *vpn)
{
	return update_routes_for_vni(bgp, vpn);
}

void bgp_evpn_handle_vrf_rd_change(struct bgp *bgp_vrf, int withdraw)
{
	if (withdraw)
		delete_withdraw_vrf_routes(bgp_vrf);
	else
		update_advertise_vrf_routes(bgp_vrf);
}

/*
 * Handle change to RD. This is invoked twice by the change handler,
 * first before the RD has been changed and then after the RD has
 * been changed. The first invocation will result in local routes
 * of this VNI being deleted and withdrawn and the next will result
 * in the routes being re-advertised.
 */
void bgp_evpn_handle_rd_change(struct bgp *bgp, struct bgpevpn *vpn,
			       int withdraw)
{
	if (withdraw)
		delete_withdraw_vni_routes(bgp, vpn);
	else
		update_advertise_vni_routes(bgp, vpn);
}

/* "mac-vrf soo" vty handler
 * Handle change to the global MAC-VRF Site-of-Origin:
 *   - Unimport routes with new SoO from VNI/VRF
 *   - Import routes with old SoO into VNI/VRF
 *   - Update SoO on local VNI routes + re-advertise
 */
void bgp_evpn_handle_global_macvrf_soo_change(struct bgp *bgp,
					      struct ecommunity *new_soo)
{
	struct ecommunity *old_soo;

	old_soo = bgp->evpn_info->soo;

	/* cleanup and bail out if old_soo == new_soo */
	if (ecommunity_match(old_soo, new_soo)) {
		ecommunity_free(&new_soo);
		return;
	}

	/* set new_soo */
	bgp->evpn_info->soo = new_soo;

	/* Unimport routes matching the new_soo */
	bgp_filter_evpn_routes_upon_martian_change(bgp, BGP_MARTIAN_SOO);

	/* Reimport routes with old_soo and !new_soo.
	 */
	bgp_reimport_evpn_routes_upon_martian_change(
		bgp, BGP_MARTIAN_SOO, (void *)old_soo, (void *)new_soo);

	/* Update locally originated routes for all L2VNIs */
	hash_iterate(bgp->vnihash,
		     (void (*)(struct hash_bucket *,
			       void *))update_routes_for_vni_hash,
		     bgp);

	/* clear old_soo */
	ecommunity_free(&old_soo);
}

/*
 * Install routes for this VNI. Invoked upon change to Import RT.
 */
int bgp_evpn_install_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	return install_routes_for_vni(bgp, vpn);
}

/*
 * Uninstall all routes installed for this VNI. Invoked upon change
 * to Import RT.
 */
int bgp_evpn_uninstall_routes(struct bgp *bgp, struct bgpevpn *vpn)
{
	return uninstall_routes_for_vni(bgp, vpn);
}

/*
 * TODO: Hardcoded for a maximum of 2 VNIs right now
 */
char *bgp_evpn_label2str(mpls_label_t *label, uint8_t num_labels, char *buf,
			 int len)
{
	vni_t vni1, vni2;

	vni1 = label2vni(label);
	if (num_labels == 2) {
		vni2 = label2vni(label + 1);
		snprintf(buf, len, "%u/%u", vni1, vni2);
	} else
		snprintf(buf, len, "%u", vni1);
	return buf;
}

/*
 * Function to convert evpn route to json format.
 * NOTE: We don't use prefix2str as the output here is a bit different.
 */
void bgp_evpn_route2json(const struct prefix_evpn *p, json_object *json)
{
	char buf1[ETHER_ADDR_STRLEN];
	char buf2[PREFIX2STR_BUFFER];
	uint8_t family;
	uint8_t prefixlen;

	if (!json)
		return;

	json_object_int_add(json, "routeType", p->prefix.route_type);

	switch (p->prefix.route_type) {
	case BGP_EVPN_MAC_IP_ROUTE:
		json_object_int_add(json, "ethTag",
			p->prefix.macip_addr.eth_tag);
		json_object_int_add(json, "macLen", 8 * ETH_ALEN);
		json_object_string_add(json, "mac",
			prefix_mac2str(&p->prefix.macip_addr.mac, buf1,
			sizeof(buf1)));

		if (!is_evpn_prefix_ipaddr_none(p)) {
			family = is_evpn_prefix_ipaddr_v4(p) ? AF_INET :
				AF_INET6;
			prefixlen = (family == AF_INET) ?
				IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
			inet_ntop(family, &p->prefix.macip_addr.ip.ip.addr,
				buf2, PREFIX2STR_BUFFER);
			json_object_int_add(json, "ipLen", prefixlen);
			json_object_string_add(json, "ip", buf2);
		}
	break;

	case BGP_EVPN_IMET_ROUTE:
		json_object_int_add(json, "ethTag",
			p->prefix.imet_addr.eth_tag);
		family = is_evpn_prefix_ipaddr_v4(p) ? AF_INET : AF_INET6;
		prefixlen = (family == AF_INET) ?  IPV4_MAX_BITLEN :
			IPV6_MAX_BITLEN;
		inet_ntop(family, &p->prefix.imet_addr.ip.ip.addr, buf2,
			PREFIX2STR_BUFFER);
		json_object_int_add(json, "ipLen", prefixlen);
		json_object_string_add(json, "ip", buf2);
	break;

	case BGP_EVPN_IP_PREFIX_ROUTE:
		json_object_int_add(json, "ethTag",
			p->prefix.prefix_addr.eth_tag);
		family = is_evpn_prefix_ipaddr_v4(p) ? AF_INET : AF_INET6;
		inet_ntop(family, &p->prefix.prefix_addr.ip.ip.addr,
			  buf2, sizeof(buf2));
		json_object_int_add(json, "ipLen",
				    p->prefix.prefix_addr.ip_prefix_length);
		json_object_string_add(json, "ip", buf2);
	break;

	default:
	break;
	}
}

/*
 * Encode EVPN prefix in Update (MP_REACH)
 */
void bgp_evpn_encode_prefix(struct stream *s, const struct prefix *p,
			    const struct prefix_rd *prd, mpls_label_t *label,
			    uint8_t num_labels, struct attr *attr,
			    bool addpath_capable, uint32_t addpath_tx_id)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)p;
	int len, ipa_len = 0;

	if (addpath_capable)
		stream_putl(s, addpath_tx_id);

	/* Route type */
	stream_putc(s, evp->prefix.route_type);

	switch (evp->prefix.route_type) {
	case BGP_EVPN_MAC_IP_ROUTE:
		if (is_evpn_prefix_ipaddr_v4(evp))
			ipa_len = IPV4_MAX_BYTELEN;
		else if (is_evpn_prefix_ipaddr_v6(evp))
			ipa_len = IPV6_MAX_BYTELEN;
		/* RD, ESI, EthTag, MAC+len, IP len, [IP], 1 VNI */
		len = 8 + 10 + 4 + 1 + 6 + 1 + ipa_len + 3;
		if (ipa_len && num_labels > 1) /* There are 2 VNIs */
			len += 3;
		stream_putc(s, len);
		stream_put(s, prd->val, 8);   /* RD */
		if (attr)
			stream_put(s, bgp_attr_get_esi(attr), ESI_BYTES);
		else
			stream_put(s, 0, 10);
		stream_putl(s, evp->prefix.macip_addr.eth_tag);	/* Ethernet Tag ID */
		stream_putc(s, 8 * ETH_ALEN); /* Mac Addr Len - bits */
		stream_put(s, evp->prefix.macip_addr.mac.octet, 6); /* Mac Addr */
		stream_putc(s, 8 * ipa_len); /* IP address Length */
		if (ipa_len) /* IP */
			stream_put(s, &evp->prefix.macip_addr.ip.ip.addr,
				   ipa_len);
		/* 1st label is the L2 VNI */
		stream_put(s, label, BGP_LABEL_BYTES);
		/* Include 2nd label (L3 VNI) if advertising MAC+IP */
		if (ipa_len && num_labels > 1)
			stream_put(s, label + 1, BGP_LABEL_BYTES);
		break;

	case BGP_EVPN_IMET_ROUTE: {
		uint8_t orig_ip_bits = 0;
		/* RFC-7432 IMET NLRI 13 = RD (8) + Ethtag (4) + IP length (1) */
		uint8_t total_bytes = 13; /* Fixed part excluding Originator IP */

		/* If Originator IP, add bytes to sizes */
		if (IS_IPADDR_V4(&evp->prefix.imet_addr.ip)) {
			orig_ip_bits = IPV4_MAX_BITLEN;
			total_bytes += IPV4_MAX_BYTELEN; /* V4 Originator IP */
		} else if (IS_IPADDR_V6(&evp->prefix.imet_addr.ip)) {
			orig_ip_bits = IPV6_MAX_BITLEN;
			total_bytes += IPV6_MAX_BYTELEN; /* V6 Originator IP */
		}

		stream_putc(s, total_bytes);
		stream_put(s, prd->val, 8);		       /* RD */
		stream_putl(s, evp->prefix.imet_addr.eth_tag); /* Ethernet Tag ID */

		stream_putc(s, orig_ip_bits); /* Originator IP address Length - bits */
		if (orig_ip_bits)
			stream_put(s, &evp->prefix.imet_addr.ip.ip, orig_ip_bits / 8);

		break;
	}

	case BGP_EVPN_ES_ROUTE: {
		uint8_t ipaddr_bits = 0;
		/* RFC-7432 ES NLRI 19 = RD (8) + ESI (10) + IP length (1) */
		uint8_t total_bytes = 19; /* Fixed independent of IP family */

		if (IS_IPADDR_V4(&evp->prefix.es_addr.ip)) {
			ipaddr_bits = IPV4_MAX_BITLEN;
			total_bytes += IPV4_MAX_BYTELEN; /* V4 Originator IP */
		} else if (IS_IPADDR_V6(&evp->prefix.es_addr.ip)) {
			ipaddr_bits = IPV6_MAX_BITLEN;
			total_bytes += IPV6_MAX_BYTELEN; /* V6 Originator IP */
		}

		stream_putc(s, total_bytes);
		stream_put(s, prd->val, 8); /* RD */
		stream_put(s, evp->prefix.es_addr.esi.val, 10); /* ESI */
		stream_putc(s, ipaddr_bits); /* Originator IP address Length - bits */
		/* VTEP IP */
		if (ipaddr_bits)
			stream_put(s, &evp->prefix.es_addr.ip.ip, ipaddr_bits / 8);
		else
			flog_err(EC_BGP_EVPN_ROUTE_CREATE,
				 "evpn ES route %pFX created with ip field as empty", evp);

		break;
	}

	case BGP_EVPN_AD_ROUTE:
		/* RD, ESI, EthTag, 1 VNI */
		len = RD_BYTES + ESI_BYTES + EVPN_ETH_TAG_BYTES + BGP_LABEL_BYTES;
		stream_putc(s, len);
		stream_put(s, prd->val, RD_BYTES); /* RD */
		stream_put(s, evp->prefix.ead_addr.esi.val, ESI_BYTES); /* ESI */
		stream_putl(s, evp->prefix.ead_addr.eth_tag); /* Ethernet Tag */
		stream_put(s, label, BGP_LABEL_BYTES);
		break;

	case BGP_EVPN_IP_PREFIX_ROUTE:
		evpn_mpattr_encode_type5(s, p, prd, label, num_labels, attr);
		break;

	default:
		break;
	}
}

/*
 * Walks the EVPN NLRIs in the MP_REACH/MP_UNREACH attribute from "packet"
 * and hands each route (type 1-5) to its per-type processor, which runs
 * bgp_update() / bgp_withdraw() against the shared parent attr.
 * Returns BGP_NLRI_PARSE_OK or an error code on malformed input.
 */
static int _bgp_nlri_parse_evpn_internal(struct peer *peer, struct attr *attr,
					 const struct bgp_nlri *packet, bool withdraw)
{
	uint8_t *pnt;
	uint8_t *lim;
	afi_t afi;
	safi_t safi;
	uint32_t addpath_id;
	bool addpath_capable;
	int psize = 0;
	uint8_t rtype;
	struct prefix p;

	/* Start processing the NLRI - there may be multiple in the MP_REACH */
	pnt = packet->nlri;
	lim = pnt + packet->length;
	afi = packet->afi;
	safi = packet->safi;
	addpath_id = 0;

	addpath_capable = bgp_addpath_encode_rx(peer, afi, safi);

	for (; pnt < lim; pnt += psize) {
		/* Clear prefix structure. */
		memset(&p, 0, sizeof(p));

		if (attr) {
			attr->attr_intern_reuse.valid = false;
			attr->attr_intern_reuse.interned = NULL;
		}

		/* Deal with path-id if AddPath is supported. */
		if (addpath_capable) {
			/* When packet overflow occurs return immediately. */
			if (pnt + BGP_ADDPATH_ID_LEN > lim)
				return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;

			memcpy(&addpath_id, pnt, BGP_ADDPATH_ID_LEN);
			addpath_id = ntohl(addpath_id);
			pnt += BGP_ADDPATH_ID_LEN;
		}

		/* All EVPN NLRI types start with type and length. */
		if (pnt + 2 > lim)
			return BGP_NLRI_PARSE_ERROR_EVPN_MISSING_TYPE;

		rtype = *pnt++;
		psize = *pnt++;

		/* When packet overflow occur return immediately. */
		if (pnt + psize > lim)
			return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;

		switch (rtype) {
		case BGP_EVPN_MAC_IP_ROUTE:
			if (process_type2_route(peer, afi, safi,
						withdraw ? NULL : attr, pnt,
						psize, addpath_id)) {
				flog_err(
					EC_BGP_EVPN_FAIL,
					"%u:%s - Error in processing EVPN type-2 NLRI size %d",
					peer->bgp->vrf_id, peer->host, psize);
				return BGP_NLRI_PARSE_ERROR_EVPN_TYPE2_SIZE;
			}
			break;

		case BGP_EVPN_IMET_ROUTE:
			if (process_type3_route(peer, afi, safi,
						withdraw ? NULL : attr, pnt,
						psize, addpath_id)) {
				flog_err(
					EC_BGP_PKT_PROCESS,
					"%u:%s - Error in processing EVPN type-3 NLRI size %d",
					peer->bgp->vrf_id, peer->host, psize);
				return BGP_NLRI_PARSE_ERROR_EVPN_TYPE3_SIZE;
			}
			break;

		case BGP_EVPN_ES_ROUTE:
			if (bgp_evpn_type4_route_process(peer, afi, safi,
						withdraw ? NULL : attr, pnt,
						psize, addpath_id)) {
				flog_err(
					EC_BGP_PKT_PROCESS,
					"%u:%s - Error in processing EVPN type-4 NLRI size %d",
					peer->bgp->vrf_id, peer->host, psize);
				return BGP_NLRI_PARSE_ERROR_EVPN_TYPE4_SIZE;
			}
			break;

		case BGP_EVPN_AD_ROUTE:
			if (bgp_evpn_type1_route_process(peer, afi, safi,
						withdraw ? NULL : attr, pnt,
						psize, addpath_id)) {
				flog_err(
					EC_BGP_PKT_PROCESS,
					"%u:%s - Error in processing EVPN type-1 NLRI size %d",
					peer->bgp->vrf_id, peer->host, psize);
				return BGP_NLRI_PARSE_ERROR_EVPN_TYPE1_SIZE;
			}
			break;

		case BGP_EVPN_IP_PREFIX_ROUTE:
			if (process_type5_route(peer, afi, safi,
						withdraw ? NULL : attr, pnt,
						psize, addpath_id)) {
				flog_err(
					EC_BGP_PKT_PROCESS,
					"%u:%s - Error in processing EVPN type-5 NLRI size %d",
					peer->bgp->vrf_id, peer->host, psize);
				return BGP_NLRI_PARSE_ERROR_EVPN_TYPE5_SIZE;
			}
			break;

		default:
			break;
		}
	}

	/* Packet length consistency check. */
	if (pnt != lim)
		return BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;

	return BGP_NLRI_PARSE_OK;
}

/*
 * Wrapper function for _bgp_nlri_parse_evpn_internal().
 * Walks the EVPN NLRIs in the MP_REACH/MP_UNREACH attribute from "packet"
 * and hands each route (type 1-5) to its per-type processor.
 * Anchors the parent attr for the duration of the parse (see below),
 * then delegates to _bgp_nlri_parse_evpn_internal().
 * Without the anchor, the first bgp_attr_intern() of the parent attr
 * (e.g. via bgp_adj_in_set() with soft-reconfiguration inbound) would
 * see bgp_attr_owns_extra() true and strip attr->extra, losing the
 * PMSI tunnel attribute for the routes processed after it.
 */
int bgp_nlri_parse_evpn(struct peer *peer, struct attr *attr, const struct bgp_nlri *packet,
			bool withdraw)
{
	int ret;

	/* Self-anchor the parsed parent attr so bgp_attr_owns_extra() does
	 * not treat it as transient and steal or discard attr->extra (which
	 * carries pmsi_tnl_type/tunn_id) on the first intern, the NLRI loop
	 * passes this attr to bgp_update() once per prefix. Mirrors
	 * bgp_nlri_parse_ip()/bgp_nlri_parse_vpn().
	 */
	if (attr) {
		memset(&attr->attr_intern_reuse, 0, sizeof(attr->attr_intern_reuse));
		attr->attr_intern_reuse.parsed_attr = attr;
	}

	ret = _bgp_nlri_parse_evpn_internal(peer, attr, packet, withdraw);

	/* Reset the attr_intern_reuse cache */
	if (attr)
		memset(&attr->attr_intern_reuse, 0, sizeof(attr->attr_intern_reuse));

	return ret;
}

/*
 * Map the RTs (configured or automatically derived) of a VRF to the VRF.
 * The mapping will be used during route processing.
 * bgp_vrf: specific bgp vrf instance on which RT is configured
 */
void bgp_evpn_map_vrf_to_its_rts(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn;
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_vrf_wildcard_irt_node *wildcard_irt;
	struct bgp_evpn_vrf_fq_irt_node *fq_irt;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT, "vrf import rt map - evpn instance not created yet");
		return;
	}

	frr_each (bgp_evpn_effective_wildcard_rt_slu, &bgp_vrf->effective_wildcard_import_rts,
		  wildcard_rt) {
		/* Wildcard route targets are matched on the local admin
		 * value alone.
		 */
		wildcard_irt = bgp_evpn_lookup_vrf_wildcard_irt_node(bgp_evpn,
								     wildcard_rt->local_admin_nbo);
		if (wildcard_irt && listnode_lookup(wildcard_irt->vrfs, bgp_vrf))
			continue; /* Already mapped. */

		if (!wildcard_irt)
			wildcard_irt =
				bgp_evpn_vrf_wildcard_irt_node_new(bgp_evpn,
								   wildcard_rt->local_admin_nbo);

		/* Add VRF to the list for this RT. */
		listnode_add(wildcard_irt->vrfs, bgp_vrf);
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, &bgp_vrf->effective_fq_import_rts, fq_rt) {
		fq_irt = bgp_evpn_lookup_vrf_fq_irt_node(bgp_evpn, &fq_rt->ecom_val);
		if (fq_irt && listnode_lookup(fq_irt->vrfs, bgp_vrf))
			continue; /* Already mapped. */

		if (!fq_irt)
			fq_irt = bgp_evpn_vrf_fq_irt_node_new(bgp_evpn, &fq_rt->ecom_val);

		/* Add VRF to the list for this RT. */
		listnode_add(fq_irt->vrfs, bgp_vrf);
	}
}

/*
 * Unmap the RTs (configured or automatically derived) of a VRF from the VRF.
 * If there are no other VRFs for a RT, then the RT hash entry is deleted.
 */
void bgp_evpn_unmap_vrf_from_its_rts(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn;
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_vrf_wildcard_irt_node *wildcard_irt;
	struct bgp_evpn_vrf_fq_irt_node *fq_irt;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT, "vrf import rt unmap - evpn instance not created yet");
		return;
	}

	frr_each (bgp_evpn_effective_wildcard_rt_slu, &bgp_vrf->effective_wildcard_import_rts,
		  wildcard_rt) {
		/* Wildcard route targets are matched on the local admin
		 * value alone.
		 */
		wildcard_irt = bgp_evpn_lookup_vrf_wildcard_irt_node(bgp_evpn,
								     wildcard_rt->local_admin_nbo);
		if (!wildcard_irt)
			continue; /* Not mapped */

		/* Delete VRF from list for this RT. */
		listnode_delete(wildcard_irt->vrfs, bgp_vrf);

		if (!listnode_head(wildcard_irt->vrfs))
			bgp_evpn_vrf_wildcard_irt_node_free(bgp_evpn, wildcard_irt);
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, &bgp_vrf->effective_fq_import_rts, fq_rt) {
		fq_irt = bgp_evpn_lookup_vrf_fq_irt_node(bgp_evpn, &fq_rt->ecom_val);
		if (!fq_irt)
			continue; /* Not mapped */

		/* Delete VRF from list for this RT. */
		listnode_delete(fq_irt->vrfs, bgp_vrf);

		if (!listnode_head(fq_irt->vrfs))
			bgp_evpn_vrf_fq_irt_node_free(bgp_evpn, fq_irt);
	}
}

/*
 * Map the RTs (configured or automatically derived) of a VNI to the VNI.
 * The mapping will be used during route processing.
 */
void bgp_evpn_map_vni_to_its_rts(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_l2vni_wildcard_irt_node *wildcard_irt;
	struct bgp_evpn_l2vni_fq_irt_node *fq_irt;

	frr_each (bgp_evpn_effective_wildcard_rt_slu, &vpn->effective_wildcard_import_rts,
		  wildcard_rt) {
		/* Wildcard route targets are matched on the local admin
		 * value alone. This is to facilitate using VNI as the RT
		 * for EBGP peering too.
		 */
		wildcard_irt =
			bgp_evpn_lookup_l2vni_wildcard_irt_node(bgp, wildcard_rt->local_admin_nbo);
		if (wildcard_irt && listnode_lookup(wildcard_irt->vnis, vpn))
			continue; /* Already mapped. */

		if (!wildcard_irt)
			wildcard_irt =
				bgp_evpn_l2vni_wildcard_irt_node_new(bgp,
								     wildcard_rt->local_admin_nbo);

		/* Add VNI to the hash list for this RT. */
		listnode_add(wildcard_irt->vnis, vpn);
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, &vpn->effective_fq_import_rts, fq_rt) {
		fq_irt = bgp_evpn_lookup_l2vni_fq_irt_node(bgp, &fq_rt->ecom_val);
		if (fq_irt && listnode_lookup(fq_irt->vnis, vpn))
			continue; /* Already mapped. */

		if (!fq_irt)
			fq_irt = bgp_evpn_l2vni_fq_irt_node_new(bgp, &fq_rt->ecom_val);

		/* Add VNI to the hash list for this RT. */
		listnode_add(fq_irt->vnis, vpn);
	}
}

/*
 * Unmap the RTs (configured or automatically derived) of a VNI from the VNI.
 * If there are no other VNIs for a RT, then the RT hash entry is deleted.
 */
void bgp_evpn_unmap_vni_from_its_rts(struct bgp *bgp, struct bgpevpn *vpn)
{
	struct bgp_evpn_effective_wildcard_rt *wildcard_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_l2vni_wildcard_irt_node *wildcard_irt;
	struct bgp_evpn_l2vni_fq_irt_node *fq_irt;

	frr_each (bgp_evpn_effective_wildcard_rt_slu, &vpn->effective_wildcard_import_rts,
		  wildcard_rt) {
		/* Wildcard route targets are matched on the local admin
		 * value alone.
		 */
		wildcard_irt =
			bgp_evpn_lookup_l2vni_wildcard_irt_node(bgp, wildcard_rt->local_admin_nbo);
		if (!wildcard_irt)
			continue; /* Not mapped */

		/* Delete VNI from list for this RT. */
		listnode_delete(wildcard_irt->vnis, vpn);

		if (!listnode_head(wildcard_irt->vnis))
			bgp_evpn_l2vni_wildcard_irt_node_free(bgp, wildcard_irt);
	}

	frr_each (bgp_evpn_effective_fq_rt_slu, &vpn->effective_fq_import_rts, fq_rt) {
		fq_irt = bgp_evpn_lookup_l2vni_fq_irt_node(bgp, &fq_rt->ecom_val);
		if (!fq_irt)
			continue; /* Not mapped */

		/* Delete VNI from list for this RT. */
		listnode_delete(fq_irt->vnis, vpn);

		if (!listnode_head(fq_irt->vnis))
			bgp_evpn_l2vni_fq_irt_node_free(bgp, fq_irt);
	}
}

/*
 * Derive Import RT automatically for VNI and map VNI to RT.
 * The mapping will be used during route processing.
 */
void bgp_evpn_derive_auto_rt_import(struct bgp *bgp, struct bgpevpn *vpn)
{
	bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn);

	/* Map RT to VNI */
	bgp_evpn_map_vni_to_its_rts(bgp, vpn);
}

/*
 * Derive Export RT automatically for VNI.
 */
void bgp_evpn_derive_auto_rt_export(struct bgp *bgp, struct bgpevpn *vpn)
{
	bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn);
}

/*
 * Derive RD automatically for VNI using passed information - it
 * is of the form RouterId:unique-id-for-vni.
 */
void bgp_evpn_derive_auto_rd_for_vrf(struct bgp *bgp)
{
	char buf[BGP_EVPN_PREFIX_RD_LEN];

	if (is_vrf_rd_configured(bgp))
		return;

	/* Same router-id dependency (and the same reason to avoid it) as
	 * bgp_evpn_derive_auto_rd() above - fall back to an AS-number RD
	 * rather than baking in an unconfigured 0.0.0.0 router-id.
	 */
	if (bgp->router_id.s_addr == INADDR_ANY) {
		bgp->vrf_prd.family = AF_UNSPEC;
		bgp->vrf_prd.prefixlen = 64;
		snprintfrr(buf, sizeof(buf), "%u:%hu", bgp->as, bgp->vrf_rd_id);
		(void)str2prefix_rd(buf, &bgp->vrf_prd);
	} else
		form_auto_rd(bgp->router_id, bgp->vrf_rd_id, &bgp->vrf_prd);
}

/*
 * Derive RD automatically for VNI using passed information - it
 * is of the form RouterId:unique-id-for-vni.
 *
 * On a classic VXLAN EVPN router the router-id is virtually always already
 * valid by the time any VNI can exist: it auto-derives from an IPv4
 * loopback address, which is a plain kernel interface property synced from
 * zebra to bgpd at connection time - long before any VNI-specific
 * processing, and completely independent of bgpd's own config-file line
 * ordering. An all-IPv6 SRv6 L2 EVPN router has no such early, non-config
 * source for an IPv4 router-id: the only source is the explicit
 * "bgp router-id X" config line, applied as bgpd sequentially parses its
 * own config. zebra has no such dependency and can realize an EVI (whose
 * bridge/interfaces already exist from prior provisioning) and notify bgpd
 * over the already-open zclient socket before bgpd reaches that line,
 * permanently baking router-id 0.0.0.0 into this VNI's RD - even though
 * bgp_evpn_handle_router_id_update() will fix EVERY OTHER already-created
 * VNI's RD once the config line is processed, this one's self-heal can be
 * defeated by bgp_router_id_set()'s IPV4_ADDR_SAME early-return on a
 * restart that re-hits the identical race.
 *
 * Root-cause fix, matching how VXLAN avoids this rather than racing to win
 * it: don't require an IPv4 router-id for the RD's administrator subfield
 * in the first place. Fall back to an AS-number RD (RFC 4364 Type 0/2,
 * "ASN:vni" - str2prefix_rd() already auto-selects 2- vs 4-byte AS
 * encoding) whenever the router-id is still the unconfigured default. This
 * still self-heals to the IPv4-based RD once a real router-id is set,
 * exactly as before - it only replaces the confusing, effectively-blackholed
 * "0.0.0.0:N" RD with an always-valid one for that window.
 */
void bgp_evpn_derive_auto_rd(struct bgp *bgp, struct bgpevpn *vpn)
{
	char buf[BGP_EVPN_PREFIX_RD_LEN];

	vpn->prd.family = AF_UNSPEC;
	vpn->prd.prefixlen = 64;
	if (bgp->router_id.s_addr == INADDR_ANY)
		snprintfrr(buf, sizeof(buf), "%u:%hu", bgp->as, vpn->rd_id);
	else
		snprintfrr(buf, sizeof(buf), "%pI4:%hu", &bgp->router_id, vpn->rd_id);
	(void)str2prefix_rd(buf, &vpn->prd);
	if (vpn->prd_pretty)
		XFREE(MTYPE_BGP_NAME, vpn->prd_pretty);
	UNSET_FLAG(vpn->flags, VNI_FLAG_RD_CFGD);
}

/*
 * Lookup L3-VNI
 */
bool bgp_evpn_lookup_l3vni_l2vni_table(vni_t vni)
{
	struct list *inst = bm->bgp;
	struct listnode *node;
	struct bgp *bgp_vrf;

	for (ALL_LIST_ELEMENTS_RO(inst, node, bgp_vrf)) {
		if (bgp_vrf->l3vni == vni)
			return true;
	}

	return false;
}

/*
 * Lookup VNI.
 */
struct bgpevpn *bgp_evpn_lookup_vni(struct bgp *bgp, vni_t vni)
{
	struct bgpevpn *vpn;
	struct bgpevpn tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.vni = vni;
	vpn = hash_lookup(bgp->vnihash, &tmp);
	return vpn;
}

/*
 * Create a new vpn - invoked upon configuration or zebra notification.
 */
struct bgpevpn *bgp_evpn_new(struct bgp *bgp, vni_t vni, struct ipaddr *originator_ip,
			     vrf_id_t tenant_vrf_id, struct in_addr mcast_grp,
			     ifindex_t svi_ifindex)
{
	struct bgpevpn *vpn;

	vpn = XCALLOC(MTYPE_BGP_EVPN, sizeof(struct bgpevpn));

	/* Set values - RD and RT set to defaults. */
	vpn->vni = vni;
	vpn->originator_ip = *originator_ip;
	vpn->tenant_vrf_id = tenant_vrf_id;
	vpn->mcast_grp = mcast_grp;
	vpn->svi_ifindex = svi_ifindex;
	vpn->vxlan_flood_ctrl = VXLAN_FLOOD_INHERIT_GLOBAL;

	/* Initialize the route-target configuration and effective lists */
	vpn->rt_config = bgp_evpn_rt_config_new();
	bgp_evpn_effective_wildcard_rt_slu_init(&vpn->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_slu_init(&vpn->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_slu_init(&vpn->effective_fq_export_rts);
	bf_assign_index(bm->rd_idspace, vpn->rd_id);
	derive_rd_rt_for_vni(bgp, vpn);

	/* Initialize EVPN route tables. */
	vpn->ip_table = bgp_table_init(bgp, AFI_L2VPN, SAFI_EVPN);
	vpn->mac_table = bgp_table_init(bgp, AFI_L2VPN, SAFI_EVPN);

	/* Add to hash */
	(void)hash_get(bgp->vnihash, vpn, hash_alloc_intern);

	bgp_evpn_remote_ip_hash_init(vpn);
	bgp_evpn_link_to_vni_svi_hash(bgp, vpn);

	/* add to l2vni list on corresponding vrf */
	bgpevpn_link_to_l3vni(vpn);

	bgp_evpn_vni_es_init(vpn);

	QOBJ_REG(vpn, bgpevpn);
	return vpn;
}

/*
 * Free a given VPN - called in multiple scenarios such as zebra
 * notification, configuration being deleted, advertise-all-vni disabled etc.
 * This just frees appropriate memory, caller should have taken other
 * needed actions.
 */
void bgp_evpn_free(struct bgp *bgp, struct bgpevpn *vpn)
{
	bgp_evpn_remote_ip_hash_destroy(vpn, false);
	bgp_evpn_vni_es_cleanup(vpn);
	bgpevpn_unlink_from_l3vni(vpn);
	bgp_table_unlock(vpn->ip_table);
	bgp_table_unlock(vpn->mac_table);
	bgp_evpn_unmap_vni_from_its_rts(bgp, vpn);
	bgp_evpn_rt_config_free(vpn->rt_config);
	vpn->rt_config = NULL;
	bgp_evpn_effective_wildcard_rt_list_flush(&vpn->effective_wildcard_import_rts);
	bgp_evpn_effective_wildcard_rt_slu_fini(&vpn->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&vpn->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_slu_fini(&vpn->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&vpn->effective_fq_export_rts);
	bgp_evpn_effective_fq_rt_slu_fini(&vpn->effective_fq_export_rts);
	bf_release_index(bm->rd_idspace, vpn->rd_id);
	hash_release(bgp->vni_svi_hash, vpn);
	hash_release(bgp->vnihash, vpn);
	if (vpn->prd_pretty)
		XFREE(MTYPE_BGP_NAME, vpn->prd_pretty);
	QOBJ_UNREG(vpn);
	XFREE(MTYPE_BGP_EVPN, vpn);
}

static void hash_evpn_free(struct bgpevpn *vpn)
{
	XFREE(MTYPE_BGP_EVPN, vpn);
}

/*
 * Import evpn route from global table to VNI/VRF/ESI.
 */
int bgp_evpn_import_route(struct bgp *bgp, afi_t afi, safi_t safi,
			  const struct prefix *p, struct bgp_path_info *pi)
{
	return install_uninstall_evpn_route(bgp, afi, safi, p, pi, 1);
}

/*
 * Unimport evpn route from VNI/VRF/ESI.
 */
int bgp_evpn_unimport_route(struct bgp *bgp, afi_t afi, safi_t safi,
			    const struct prefix *p, struct bgp_path_info *pi)
{
	return install_uninstall_evpn_route(bgp, afi, safi, p, pi, 0);
}

/*
 * Export IPv[46] unicast or VPN route as EVPN type-5 route.
 */
void bgp_evpn_export_type5_route(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
				 afi_t afi, safi_t safi)
{
	const struct prefix *prefix = bgp_dest_get_prefix(dest);
	route_map_result_t ret;
	struct bgp_path_info tmp_pi;
	struct bgp_path_info_extra tmp_pie;
	struct attr tmp_attr;
	uint32_t addpath_id;

	/* For addpath we need to have valid TX addpath IDs when exporting to
	 * EVPN (well, at least the ID for ALL strategy). Those will be used as
	 * the RX ID in the EVPN paths, helping identifying them for withdraws.
	 * Such IDs are populated after bestpath selection, which is a bummer
	 * for us. Force populate those.
	 */
	bgp_addpath_update_ids(bgp, dest, afi, safi);

	addpath_id = safi == SAFI_MPLS_VPN ? 0 : bgp_evpn_addpath_id_for_path(bgp, pi, afi);
	if (!bgp->adv_cmd_rmap[afi][safi].map) {
		bgp_evpn_advertise_type5_route(bgp, pi, prefix, pi->attr, afi, safi, addpath_id);
		return;
	}

	bgp_attr_dup_into(&tmp_attr, pi->attr);

	/* Fill temp path_info */
	prep_for_rmap_apply(&tmp_pi, &tmp_pie, dest, pi, pi->peer, NULL, &tmp_attr);
	RESET_FLAG(tmp_attr.rmap_change_flags);

	ret = route_map_apply(bgp->adv_cmd_rmap[afi][safi].map, prefix, &tmp_pi);
	if (ret == RMAP_DENYMATCH) {
		bgp_attr_flush(&tmp_attr);
		return;
	}
	bgp_evpn_advertise_type5_route(bgp, pi, prefix, &tmp_attr, afi, safi, addpath_id);
	bgp_attr_extra_discard(&tmp_attr);
}

/*
 * Unexport IPv[46] unicast or VPN route from EVPN.
 */
void bgp_evpn_unexport_type5_route(struct bgp *bgp, const struct bgp_dest *dest,
				   const struct bgp_path_info *pi, afi_t afi, safi_t safi)
{
	const struct prefix *prefix = bgp_dest_get_prefix(dest);
	uint32_t addpath_id;

	addpath_id = safi == SAFI_MPLS_VPN ? 0 : bgp_evpn_addpath_id_for_path(bgp, pi, afi);
	bgp_evpn_withdraw_type5_route(bgp, pi, prefix, afi, safi, addpath_id);
}

/* Refresh previously-discarded EVPN routes carrying "self" MAC-VRF SoO.
 * Walk global EVPN rib + import remote routes with old_soo && !new_soo.
 */
void bgp_reimport_evpn_routes_upon_macvrf_soo_change(struct bgp *bgp,
						     struct ecommunity *old_soo,
						     struct ecommunity *new_soo)
{
	afi_t afi;
	safi_t safi;
	struct bgp_dest *rd_dest, *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* EVPN routes are a 2-level table: outer=prefix_rd, inner=prefix_evpn.
	 * A remote route could have any RD, so we need to walk them all.
	 */
	for (rd_dest = bgp_table_top(bgp->rib[afi][safi]); rd_dest;
	     rd_dest = bgp_route_next(rd_dest)) {
		table = bgp_dest_get_bgp_table_info(rd_dest);
		if (!table)
			continue;

		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			const struct prefix *p;
			struct prefix_evpn *evp;

			p = bgp_dest_get_prefix(dest);
			evp = (struct prefix_evpn *)p;

			/* On export we only add MAC-VRF SoO to RT-2/3, so we
			 * can skip evaluation of other RTs.
			 */
			if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE &&
			    evp->prefix.route_type != BGP_EVPN_IMET_ROUTE)
				continue;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next) {
				bool old_soo_fnd = false;
				bool new_soo_fnd = false;

				/* Only consider routes learned from peers */
				if (!(pi->type == ZEBRA_ROUTE_BGP &&
				      pi->sub_type == BGP_ROUTE_NORMAL))
					continue;

				if (!CHECK_FLAG(pi->flags, BGP_PATH_VALID))
					continue;

				old_soo_fnd = route_matches_soo(pi, old_soo);
				new_soo_fnd = route_matches_soo(pi, new_soo);

				if (old_soo_fnd && !new_soo_fnd) {
					if (bgp_debug_update(pi->peer, p, NULL,
							     1)) {
						struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);
						char attr_str[BUFSIZ] = {0};

						bgp_dump_attr(pi->attr,
							      attr_str, BUFSIZ);

						zlog_debug(
							"mac-vrf soo changed: evaluating reimport of prefix (%s:%u:%u)%pBD with attr %s",
							dv.name, dv.id, dv.table_id, dest,
							attr_str);
					}

					bgp_evpn_import_route(bgp, afi, safi, p,
							      pi);
				}
			}
		}
	}
}

/* Filter learned (!local) EVPN routes carrying "self" attributes.
 * Walk the Global EVPN loc-rib unimporting martian routes from the appropriate
 * L2VNIs (MAC-VRFs) / L3VNIs (IP-VRFs), and deleting them from the Global
 * loc-rib when applicable (based on martian_type).
 * This function is the handler for new martian entries, which is triggered by
 * events occurring on the local system,
 * e.g.
 * - New VTEP-IP
 *   + bgp_zebra_process_local_vni
 *   + bgp_zebra_process_local_l3vni
 * - New MAC-VRF Site-of-Origin
 *   + bgp_evpn_handle_global_macvrf_soo_change
 * This will likely be extended in the future to cover these events too:
 * - New Interface IP
 *   + bgp_interface_address_add
 * - New Interface MAC
 *   + bgp_ifp_up
 *   + bgp_ifp_create
 * - New RMAC
 *   + bgp_zebra_process_local_l3vni
 */
static void bgp_evpn_log_martian_discard(struct bgp *bgp, struct bgp_path_info *pi,
					 struct bgp_dest *dest, const struct prefix *p,
					 enum bgp_martian_type martian_type)
{
	/* Only do expensive string formatting if debug or trace is enabled. */
	if (!bgp_debug_update(pi->peer, p, NULL, 1) &&
	    !frrtrace_enabled(frr_bgp, upd_attr_discarded_due_to_martian))
		return;

	char attr_str[BUFSIZ] = { 0 };
	char prefix_str[PREFIX2STR_BUFFER] = { 0 };

	bgp_dump_attr(pi->attr, attr_str, sizeof(attr_str));
	prefix2str(p, prefix_str, sizeof(prefix_str));

	if (bgp_debug_update(pi->peer, p, NULL, 1)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

		zlog_debug("(%s:%u:%u)%pBD with attr %s - DISCARDED due to Martian/%s", dv.name,
			   dv.id, dv.table_id, dest, attr_str,
			   bgp_martian_type2str(martian_type));
	}

	frrtrace(4, frr_bgp, upd_attr_discarded_due_to_martian, bgp->vrf_id, prefix_str, attr_str,
		 bgp_martian_type2str(martian_type));
}

void bgp_filter_evpn_routes_upon_martian_change(
	struct bgp *bgp, enum bgp_martian_type martian_type)
{
	afi_t afi;
	safi_t safi;
	struct bgp_dest *rd_dest, *dest;
	struct bgp_table *table;
	struct bgp_path_info *pi;
	struct ecommunity *macvrf_soo;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;
	macvrf_soo = bgp->evpn_info->soo;

	/* EVPN routes are a 2-level table: outer=prefix_rd, inner=prefix_evpn.
	 * A remote route could have any RD, so we need to walk them all.
	 */
	for (rd_dest = bgp_table_top(bgp->rib[afi][safi]); rd_dest;
	     rd_dest = bgp_route_next(rd_dest)) {
		table = bgp_dest_get_bgp_table_info(rd_dest);
		if (!table)
			continue;

		for (dest = bgp_table_top(table); dest;
		     dest = bgp_route_next(dest)) {
			struct bgp_path_info *next;

			for (pi = bgp_dest_get_bgp_path_info(dest);
			     (pi != NULL) && (next = pi->next, 1); pi = next) {
				bool affected = false;
				const struct prefix *p;

				/* Only consider routes learned from peers */
				if (!(pi->type == ZEBRA_ROUTE_BGP
				      && pi->sub_type == BGP_ROUTE_NORMAL))
					continue;

				p = bgp_dest_get_prefix(dest);

				switch (martian_type) {
				case BGP_MARTIAN_TUN_IP:
					affected = bgp_nexthop_self(
						bgp, afi, pi->type,
						pi->sub_type, pi->attr, dest);
					break;
				case BGP_MARTIAN_SOO:
					affected = route_matches_soo(
						pi, macvrf_soo);
					break;
				case BGP_MARTIAN_IF_IP:
				case BGP_MARTIAN_IF_MAC:
				case BGP_MARTIAN_RMAC:
					break;
				}

				if (affected) {
					bgp_evpn_log_martian_discard(bgp, pi, dest, p,
								     martian_type);

					bgp_evpn_unimport_route(bgp, afi, safi,
								p, pi);

					/* For now, retain existing handling of
					 * tip_hash updates: (Self SoO routes
					 * are unimported from L2VNI/VRF but
					 *  retained in global loc-rib, but Self
					 * IP/MAC routes are also deleted from
					 * global loc-rib).
					 * TODO: use consistent handling for all
					 * martian types
					 */
					if (martian_type == BGP_MARTIAN_TUN_IP)
						bgp_rib_remove(dest, pi,
							       pi->peer, afi,
							       safi);
				}
			}
		}
	}
}

/* Refresh previously-discarded EVPN routes carrying "self" attributes.
 * This function is the handler for deleted martian entries, which is triggered
 * by events occurring on the local system,
 * e.g.
 * - Del MAC-VRF Site-of-Origin
 *   + bgp_evpn_handle_global_macvrf_soo_change
 * This will likely be extended in the future to cover these events too:
 * - Del VTEP-IP
 *   + bgp_zebra_process_local_vni
 *   + bgp_zebra_process_local_l3vni
 * - Del Interface IP
 *   + bgp_interface_address_delete
 * - Del Interface MAC
 *   + bgp_ifp_down
 *   + bgp_ifp_destroy
 * - Del RMAC
 *   + bgp_zebra_process_local_l3vni
 */
void bgp_reimport_evpn_routes_upon_martian_change(
	struct bgp *bgp, enum bgp_martian_type martian_type, void *old_martian,
	void *new_martian)
{
	struct listnode *node;
	struct peer *peer;
	safi_t safi;
	afi_t afi;
	struct ecommunity *old_soo, *new_soo;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* Self-SoO routes are held in the global EVPN loc-rib, so we can
	 * reimport routes w/o triggering soft-reconfig/route-refresh.
	 */
	if (martian_type == BGP_MARTIAN_SOO) {
		old_soo = (struct ecommunity *)old_martian;
		new_soo = (struct ecommunity *)new_martian;

		/* If !old_soo, then we can skip the reimport because we
		 * wouldn't have filtered anything via the self-SoO import check
		 */
		if (old_martian)
			bgp_reimport_evpn_routes_upon_macvrf_soo_change(
				bgp, old_soo, new_soo);

		return;
	}

	/* Self-TIP/IP/MAC/RMAC routes are deleted from the global EVPN
	 * loc-rib, so we need to re-learn the routes via soft-reconfig/
	 * route-refresh.
	 */
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {

		if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP))
			continue;

		if (peer->connection->status != Established)
			continue;

		if (CHECK_FLAG(peer->af_flags[afi][safi],
			       PEER_FLAG_SOFT_RECONFIG)) {
			if (bgp_debug_update(peer, NULL, NULL, 1))
				zlog_debug(
					"Processing EVPN Martian/%s change on peer %s (inbound, soft-reconfig)",
					bgp_martian_type2str(martian_type),
					peer->host);

			frrtrace(3, frr_bgp, upd_evpn_martian_change, peer->host,
				 bgp_martian_type2str(martian_type), 1);

			bgp_soft_reconfig_in(peer, afi, safi);
		} else {
			if (bgp_debug_update(peer, NULL, NULL, 1))
				zlog_debug(
					"Processing EVPN Martian/%s change on peer %s",
					bgp_martian_type2str(martian_type),
					peer->host);

			frrtrace(3, frr_bgp, upd_evpn_martian_change, peer->host,
				 bgp_martian_type2str(martian_type), 0);

			bgp_route_refresh_send(peer->connection, afi, safi, 0, REFRESH_IMMEDIATE,
					       0, BGP_ROUTE_REFRESH_NORMAL);
		}
	}
}

/*
 * Handle del of a local MACIP.
 */
int bgp_evpn_local_macip_del(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
			     struct ipaddr *ip, int state)
{
	struct bgpevpn *vpn;
	struct prefix_evpn p;
	struct bgp_dest *dest;

	/* Lookup VNI hash - should exist. */
	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (!vpn || !is_vni_live(vpn)) {
		flog_warn(EC_BGP_EVPN_VPN_VNI,
			  "%u: VNI hash entry for VNI %u %s at MACIP DEL",
			  bgp->vrf_id, vni, vpn ? "not live" : "not found");
		return -1;
	}

	build_evpn_type2_prefix(&p, mac, ip);
	if (state == ZEBRA_NEIGH_ACTIVE) {
		/* Remove EVPN type-2 route and schedule for processing. */
		delete_evpn_route(bgp, vpn, &p);
	} else {
		/* Re-instate the current remote best path if any */
		dest = bgp_evpn_vni_node_lookup(vpn, &p, NULL);
		if (dest) {
			evpn_zebra_reinstall_best_route(bgp, vpn, dest);
			bgp_dest_unlock_node(dest);
		}
	}

	return 0;
}

/*
 * Handle add of a local MACIP.
 */
int bgp_evpn_local_macip_add(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
		struct ipaddr *ip, uint8_t flags, uint32_t seq, esi_t *esi)
{
	struct bgpevpn *vpn;
	struct prefix_evpn p;

	/* Lookup VNI hash - should exist. */
	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (!vpn || !is_vni_live(vpn)) {
		flog_warn(EC_BGP_EVPN_VPN_VNI,
			  "%u: VNI hash entry for VNI %u %s at MACIP ADD",
			  bgp->vrf_id, vni, vpn ? "not live" : "not found");
		return -1;
	}

	/*
	 * C10: vlan-bundle is an L2-only service (RFC 7432 - 6.2).Because a
	 * bundle collapses N customer VLANs into one bridge-domain, the
	 * C-VLAN -> IP subnet mapping is undefined, so we must NOT originate a
	 * MAC-IP (IRB) Type-2 route or any gateway/router-flagged route for it.
	 * Force MAC-only advertisement by clearing the IP (to IPADDR_NONE) and
	 * dropping the L3 attribute flags.  vlan-based and vlan-aware-bundle
	 * EVIs (and all VXLAN VNIs) are not bundles, so this leaves their
	 * MAC-IP / IRB origination completely unchanged.
	 */
	if (is_vpn_vlan_bundle(vpn)) {
		static const struct ipaddr macip_none; /* IPADDR_NONE, all-zero */

		if (ip && !is_zero_mac(mac) && ip->ipa_type != IPADDR_NONE &&
		    BGP_DEBUG(evpn_mh, EVPN_MH_RT))
			zlog_debug("VNI %u vlan-bundle: dropping IP %pIA from local MAC %pEA (L2-only)",
				   vni, ip, mac);

		ip = (struct ipaddr *)&macip_none;
		UNSET_FLAG(flags, BGP_EVPN_MACIP_TYPE_SVI_IP);
		UNSET_FLAG(flags, ZEBRA_MACIP_TYPE_GW);
		UNSET_FLAG(flags, ZEBRA_MACIP_TYPE_ROUTER_FLAG);
	}

	/* Create EVPN type-2 route and schedule for processing. */
	build_evpn_type2_prefix(&p, mac, ip);
	if (update_evpn_route(bgp, vpn, &p, flags, seq, esi)) {
		flog_err(
			EC_BGP_EVPN_ROUTE_CREATE,
			"%u:Failed to create Type-2 route, VNI %u %s MAC %pEA IP %pIA (flags: 0x%x)",
			bgp->vrf_id, vpn->vni,
			CHECK_FLAG(flags, ZEBRA_MACIP_TYPE_STICKY)
				? "sticky gateway"
				: "",
			mac, ip, flags);
		return -1;
	}

	return 0;
}

static void link_l2vni_hash_to_l3vni(struct hash_bucket *bucket,
				     struct bgp *bgp_vrf)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;
	struct bgp *bgp_evpn;
	bool was_linked;

	bgp_evpn = bgp_get_evpn();
	assert(bgp_evpn);

	if (vpn->tenant_vrf_id != bgp_vrf->vrf_id)
		return;

	was_linked = (vpn->bgp_vrf != NULL);
	bgpevpn_link_to_l3vni(vpn);

	/* Zebra may have replayed existing local neighbors to bgpd before the
	 * DT46 SID arrived, causing Type-2 routes to be built without the L3
	 * SID. Now that the VNI is freshly linked (was_linked == false),
	 * re-advertise all Type-2 routes so they carry the DT46 SID.
	 *
	 * VNI_FLAG_USE_TWO_LABELS is only ever set via the classic VXLAN
	 * L3VNI path (see bgp_evpn_is_macip_with_l3vni()'s own comment) - it
	 * is never set for an SRv6 EVI, so gating solely on it made this
	 * self-heal dead code for every SRv6 symmetric-IRB EVI. Also check
	 * is_srv6_vrf_live(bgp_vrf), which is what bgpevpn_link_to_l3vni()
	 * actually keys off for the SRv6 case.
	 */
	if (!was_linked &&
	    (CHECK_FLAG(vpn->flags, VNI_FLAG_USE_TWO_LABELS) || is_srv6_vrf_live(bgp_vrf)) &&
	    is_vni_live(vpn))
		update_all_type2_routes(bgp_evpn, vpn);
}

/* Re-link all L2 VNIs whose tenant VRF matches bgp_vrf to that VRF.
 * Called after bgp_vrf->tovpn_sid is set so that VNIs that arrived before
 * the DT46 SID (and therefore skipped the SRv6 link path) get a second
 * chance to set vpn->bgp_vrf and VNI_FLAG_USE_TWO_LABELS.
 */
void bgp_evpn_link_l2vnis_to_vrf(struct bgp *bgp_vrf)
{
	struct bgp *bgp_evpn = bgp_get_evpn();

	if (!bgp_evpn || !bgp_evpn->vnihash)
		return;

	hash_iterate(bgp_evpn->vnihash,
		     (void (*)(struct hash_bucket *, void *))link_l2vni_hash_to_l3vni, bgp_vrf);
}

/*
 * Pick the address an L3VNI with an IPv6 tunnel source uses as its
 * advertise-pip system IP. Remote VTEPs encapsulate towards it, so an
 * address they cannot reach is of no use: the loopback carries ::1 before
 * any address of the operator, and it is not link-local, so the generic
 * global address lookup does not skip it. The anycast tunnel source often
 * lives on the same loopback, and using it as the system IP would defeat
 * advertise-pip.
 */
static bool bgp_evpn_get_pip_ipv6(struct interface *ifp, const struct in6_addr *vtep_ip,
				  struct in6_addr *addr)
{
	struct connected *connected;
	struct prefix *cp;

	frr_each (if_connected, ifp->connected, connected) {
		cp = connected->address;

		if (cp->family != AF_INET6)
			continue;

		if (IN6_IS_ADDR_UNSPECIFIED(&cp->u.prefix6) ||
		    IN6_IS_ADDR_LOOPBACK(&cp->u.prefix6) ||
		    IN6_IS_ADDR_LINKLOCAL(&cp->u.prefix6) || IN6_IS_ADDR_MULTICAST(&cp->u.prefix6) ||
		    IPV6_ADDR_SAME(&cp->u.prefix6, vtep_ip))
			continue;

		IPV6_ADDR_COPY(addr, &cp->u.prefix6);

		return true;
	}

	return false;
}

/*
 * Derive the advertise-pip system IP of a tenant VRF instance. A statically
 * configured system IP takes precedence, otherwise the system IP follows the
 * family of the L3VNI tunnel source: a global IPv6 address of the default VRF
 * loopback for an IPv6 tunnel source, the EVPN instance router-id for an IPv4
 * one.
 *
 * Returns true if the system IP changed.
 */
bool bgp_evpn_derive_pip_ip(struct bgp *bgp_vrf)
{
	struct ipaddr *pip_ip_static = &bgp_vrf->evpn_info->pip_ip_static;
	struct ipaddr pip_ip = { .ipa_type = IPADDR_NONE };
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct interface *ifp;
	struct in6_addr addr;

	/* Remote VTEPs encapsulate towards the system IP, so it can only stand
	 * in for a tunnel source of its own family. The CLI takes an IPv4
	 * address today, which leaves an IPv6 tunnel source to the loopback
	 * lookup below. The tunnel source is unknown until zebra announces the
	 * L3VNI, keep the configured address until then.
	 */
	if (!ipaddr_is_zero(pip_ip_static) &&
	    (IS_IPADDR_NONE(&bgp_vrf->originator_ip) ||
	     pip_ip_static->ipa_type == bgp_vrf->originator_ip.ipa_type)) {
		pip_ip = *pip_ip_static;
	} else if (IS_IPADDR_V6(&bgp_vrf->originator_ip)) {
		ifp = if_get_vrf_loopback(VRF_DEFAULT);
		if (ifp && bgp_evpn_get_pip_ipv6(ifp, &bgp_vrf->originator_ip.ipaddr_v6, &addr))
			ipaddr_set_v6(&pip_ip, &addr);
	} else if (bgp_evpn) {
		ipaddr_set_v4(&pip_ip, bgp_evpn->router_id);
	}

	if (ipaddr_is_same(&bgp_vrf->evpn_info->pip_ip, &pip_ip))
		return false;

	if (bgp_debug_zebra(NULL))
		zlog_debug("VRF %s vni %u advertise-pip primary ip %pIA replaced by %pIA",
			   vrf_id_to_name(bgp_vrf->vrf_id), bgp_vrf->l3vni,
			   &bgp_vrf->evpn_info->pip_ip, &pip_ip);

	bgp_vrf->evpn_info->pip_ip = pip_ip;

	return true;
}

/*
 * The advertise-pip system IP of an L3VNI with an IPv6 tunnel source is taken
 * from the default VRF loopback, which bgpd may well learn about only after
 * zebra has announced the L3VNI. Re-derive it and re-advertise the routes
 * carrying it whenever the addresses of that loopback change.
 */
void bgp_evpn_handle_pip_ip_change(struct interface *ifp)
{
	struct bgp *bgp_evpn = bgp_get_evpn();
	struct listnode *node;
	struct bgp *bgp_vrf;

	if (ifp->vrf->vrf_id != VRF_DEFAULT || !if_is_loopback(ifp))
		return;

	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		struct listnode *vni_node;
		struct bgpevpn *vpn;

		if (!bgp_vrf->l3vni || !IS_IPADDR_V6(&bgp_vrf->originator_ip))
			continue;

		/* nothing advertises the system IP unless PIP is in use, the
		 * CLI derives it again when the feature is turned on
		 */
		if (!bgp_vrf->evpn_info->advertise_pip || !bgp_vrf->evpn_info->is_anycast_mac)
			continue;

		if (!bgp_evpn_derive_pip_ip(bgp_vrf))
			continue;

		update_advertise_vrf_routes(bgp_vrf);

		/* the SVI MAC-IP routes of the L2VNIs carry it as well */
		if (!bgp_evpn)
			continue;

		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, vni_node, vpn)) {
			if (!bgp_evpn_is_svi_macip_enabled(vpn))
				continue;

			update_routes_for_vni(bgp_evpn, vpn);
		}
	}
}

int bgp_evpn_local_l3vni_add(vni_t l3vni, vrf_id_t vrf_id, struct ethaddr *svi_rmac,
			     struct ethaddr *vrr_rmac, struct ipaddr *originator_ip, int filter,
			     ifindex_t svi_ifindex, bool is_anycast_mac)
{
	struct bgp *bgp_vrf = NULL;  /* bgp VRF instance */
	struct bgp *bgp_evpn = NULL; /* EVPN bgp instance */
	struct listnode *node = NULL;
	struct bgpevpn *vpn = NULL;
	as_t as = 0;

	/* get the EVPN instance - required to get the AS number for VRF
	 * auto-creatio
	 */
	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn) {
		flog_err(EC_BGP_NO_DFLT,
			 "Cannot process L3VNI  %u ADD - EVPN BGP instance not yet created", l3vni);
		return -1;
	}

	if (CHECK_FLAG(bgp_evpn->flags, BGP_FLAG_DELETE_IN_PROGRESS)) {
		flog_err(EC_BGP_NO_DFLT,
			 "Cannot process L3VNI %u ADD - EVPN BGP instance is shutting down", l3vni);
		return -1;
	}

	as = bgp_evpn->as;

	/* if the BGP vrf instance doesn't exist - create one */
	bgp_vrf = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp_vrf) {
		int ret = 0;

		ret = bgp_get_vty(&bgp_vrf, &as, vrf_id_to_name(vrf_id),
				  vrf_id == VRF_DEFAULT ? BGP_INSTANCE_TYPE_DEFAULT
							: BGP_INSTANCE_TYPE_VRF,
				  NULL, ASNOTATION_UNDEFINED);
		switch (ret) {
		case BGP_ERR_AS_MISMATCH:
			flog_err(EC_BGP_EVPN_AS_MISMATCH,
				 "BGP instance is already running; AS is %s", bgp_vrf->as_pretty);
			return -1;
		case BGP_ERR_INSTANCE_MISMATCH:
			flog_err(EC_BGP_EVPN_INSTANCE_MISMATCH, "BGP instance type mismatch");
			return -1;
		}

		/* mark as auto created */
		SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_AUTO);
	}

	/* Without an L3VNI the instance holds no reference on its VTEP-IP
	 * (bgp_evpn_local_l3vni_del() released it): forget the IP, so that
	 * handle_tunnel_ip_change() takes the reference for this L3VNI even
	 * when zebra replays it with the same VTEP-IP.
	 */
	if (!bgp_vrf->l3vni)
		memset(&bgp_vrf->originator_ip, 0, sizeof(bgp_vrf->originator_ip));

	/* a VRF with an L3VNI re-originates no route, and the re-originated
	 * type-5 routes have the VPN export RD of the VRF
	 */
	bgp_evpn_reoriginate_vrf_routes(bgp_vrf, AFI_IP, true);
	bgp_evpn_reoriginate_vrf_routes(bgp_vrf, AFI_IP6, true);

	/* associate the vrf with l3vni and related parameters */
	bgp_vrf->l3vni = l3vni;
	bgp_vrf->l3vni_svi_ifindex = svi_ifindex;
	bgp_vrf->evpn_info->is_anycast_mac = is_anycast_mac;

	/* Update tip_hash of the EVPN underlay BGP instance (bgp_evpn)
	 * if the VTEP-IP (originator_ip) has changed
	 */
	handle_tunnel_ip_change(bgp_vrf, bgp_evpn, vpn, originator_ip);

	/* copy anycast MAC from VRR MAC */
	memcpy(&bgp_vrf->rmac, vrr_rmac, ETH_ALEN);
	/* copy sys RMAC from SVI MAC */
	memcpy(&bgp_vrf->evpn_info->pip_rmac_zebra, svi_rmac, ETH_ALEN);
	/* PIP user configured mac is not present use svi mac as sys mac */
	if (is_zero_mac(&bgp_vrf->evpn_info->pip_rmac_static))
		memcpy(&bgp_vrf->evpn_info->pip_rmac, svi_rmac, ETH_ALEN);
	/* the system IP follows the family of the L3VNI tunnel source */
	bgp_evpn_derive_pip_ip(bgp_vrf);

	if (bgp_debug_zebra(NULL))
		zlog_debug("VRF %s vni %u pip %s IP %pIA RMAC %pEA sys RMAC %pEA static RMAC %pEA is_anycast_mac %s",
			   vrf_id_to_name(bgp_vrf->vrf_id), bgp_vrf->l3vni,
			   bgp_vrf->evpn_info->advertise_pip ? "enable" : "disable",
			   &bgp_vrf->evpn_info->pip_ip, &bgp_vrf->rmac,
			   &bgp_vrf->evpn_info->pip_rmac, &bgp_vrf->evpn_info->pip_rmac_static,
			   is_anycast_mac ? "Enable" : "Disable");

	/* set the right filter - are we using l3vni only for prefix routes? */
	if (filter) {
		SET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY);

		/*
		 * VNI_FLAG_USE_TWO_LABELS flag for linked L2VNIs should not be
		 * set before linking vrf to L3VNI. Thus, no need to clear
		 * that explicitly.
		 */
	} else {
		UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY);

		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn)) {
			if (!CHECK_FLAG(vpn->flags, VNI_FLAG_USE_TWO_LABELS)) {
				/*
				 * If we are flapping VNI_FLAG_USE_TWO_LABELS
				 * flag, update all MACIP routes in this VNI
				 */
				SET_FLAG(vpn->flags, VNI_FLAG_USE_TWO_LABELS);
				update_all_type2_routes(bgp_evpn, vpn);
			}
		}
	}

	/* Derive the effective RTs (this includes the auto RT, unless
	 * suppressed by manual RT configuration) and map the VRF to its
	 * import RTs
	 */
	bgp_evpn_vrf_regenerate_effective_import_rts(bgp_vrf);
	bgp_evpn_vrf_regenerate_effective_export_rts(bgp_vrf);
	bgp_evpn_map_vrf_to_its_rts(bgp_vrf);

	/* auto derive RD */
	bgp_evpn_derive_auto_rd_for_vrf(bgp_vrf);

	/* link all corresponding l2vnis */
	hash_iterate(bgp_evpn->vnihash,
		     (void (*)(struct hash_bucket *, void *))link_l2vni_hash_to_l3vni, bgp_vrf);

	/* Only update all corresponding type-2 routes if we are advertising two
	 * labels along with type-2 routes
	 */
	if (!filter)
		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
			update_routes_for_vni(bgp_evpn, vpn);

	/* advertise type-5 routes if needed */
	update_advertise_vrf_routes(bgp_vrf);

	/* install all remote routes belonging to this l3vni into corresponding
	 * vrf */
	install_routes_for_vrf(bgp_vrf);

	return 0;
}

/*
 * Drop the L3VNI state of a VRF instance: the routes imported into it, its
 * type-5 routes, its tunnel IP reference, its router MAC and its route-target
 * mappings, and the instance itself when it was auto-created for the L3VNI.
 * bgp_evpn is the EVPN instance, NULL when there is none.
 */
static void bgp_evpn_l3vni_del(struct bgp *bgp_vrf, struct bgp *bgp_evpn)
{
	struct listnode *node = NULL;
	struct listnode *next = NULL;
	struct bgpevpn *vpn = NULL;

	/* Remove remote routes from BGT VRF even if BGP_VRF_AUTO is configured,
	 * bgp_delete would not remove/decrement bgp_path_info of the ip_prefix
	 * routes. This will uninstalling the routes from zebra and decremnt the
	 * bgp info count.
	 */
	uninstall_routes_for_vrf(bgp_vrf);

	/* delete/withdraw all type-5 routes */
	delete_withdraw_vrf_routes(bgp_vrf);

	/* Tunnel is no longer active.
	 * Delete VTEP-IP from EVPN underlay's tip_hash.
	 */
	if (bgp_evpn)
		bgp_tip_del(bgp_evpn, &bgp_vrf->originator_ip);
	memset(&bgp_vrf->originator_ip, 0, sizeof(bgp_vrf->originator_ip));

	/* remove the l3vni from vrf instance */
	bgp_vrf->l3vni = 0;

	/* remove the Rmac from the BGP vrf */
	memset(&bgp_vrf->rmac, 0, sizeof(struct ethaddr));
	memset(&bgp_vrf->evpn_info->pip_rmac_zebra, 0, ETH_ALEN);
	if (is_zero_mac(&bgp_vrf->evpn_info->pip_rmac_static) &&
	    !is_zero_mac(&bgp_vrf->evpn_info->pip_rmac))
		memset(&bgp_vrf->evpn_info->pip_rmac, 0, ETH_ALEN);

	/* Unmap the VRF from its import RTs and rederive the effective RTs;
	 * with the L3VNI gone this removes the auto RTs, while manually
	 * configured RTs remain
	 */
	bgp_evpn_unmap_vrf_from_its_rts(bgp_vrf);
	bgp_evpn_vrf_regenerate_effective_import_rts(bgp_vrf);
	bgp_evpn_vrf_regenerate_effective_export_rts(bgp_vrf);

	/* update all corresponding local mac-ip routes, as the VNI add does:
	 * only of the VNIs that are live, or the type-3 route of a configured
	 * VNI is originated again once advertise-all-vni is disabled
	 */
	if (!CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY)) {
		for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn)) {
			UNSET_FLAG(vpn->flags, VNI_FLAG_USE_TWO_LABELS);
			if (bgp_evpn && is_vni_live(vpn))
				update_routes_for_vni(bgp_evpn, vpn);
		}
	}

	/* If any L2VNIs point to this instance, unlink them. */
	for (ALL_LIST_ELEMENTS(bgp_vrf->l2vnis, node, next, vpn))
		bgpevpn_unlink_from_l3vni(vpn);

	UNSET_FLAG(bgp_vrf->vrf_flags, BGP_VRF_L3VNI_PREFIX_ROUTES_ONLY);

	bgp_evpn_reoriginate_vrf_routes(bgp_vrf, AFI_IP, false);
	bgp_evpn_reoriginate_vrf_routes(bgp_vrf, AFI_IP6, false);

	/* Delete the instance if it was autocreated */
	if (CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_AUTO))
		bgp_delete(bgp_vrf);
}

int bgp_evpn_local_l3vni_del(vni_t l3vni, vrf_id_t vrf_id)
{
	struct bgp *bgp_vrf = NULL;  /* bgp vrf instance */
	struct bgp *bgp_evpn = NULL; /* EVPN bgp instance */

	bgp_vrf = bgp_lookup_by_vrf_id(vrf_id);
	if (!bgp_vrf) {
		flog_err(EC_BGP_NO_DFLT,
			 "Cannot process L3VNI %u Del - Could not find BGP instance", l3vni);
		return -1;
	}

	/* Already deleted, with the other L3VNIs, when the EVPN instance
	 * stopped advertising VNIs: zebra answers that with this delete.
	 */
	if (!bgp_vrf->l3vni)
		return 0;

	/* The EVPN instance may be gone already (it was deleted or stopped
	 * advertising VNIs, which is what makes zebra delete the L3VNIs):
	 * the VRF instance still has to drop its own L3VNI state, or it can
	 * not be deleted afterwards ("Please unconfigure l3vni").
	 */
	bgp_evpn = bgp_get_evpn();
	if (bgp_evpn && CHECK_FLAG(bgp_evpn->flags, BGP_FLAG_DELETE_IN_PROGRESS)) {
		flog_err(EC_BGP_NO_DFLT,
			 "Cannot process L3VNI %u Del - EVPN BGP instance is shutting down", l3vni);
		return -1;
	}

	bgp_evpn_l3vni_del(bgp_vrf, bgp_evpn);

	return 0;
}

/*
 * Delete the L3VNIs of every instance, the VRF instances first and bgp_evpn
 * itself last, while bgp_evpn still is the EVPN instance: called when it
 * stops advertising VNIs, as zebra answers that with the deletes of all
 * L3VNIs and processing them needs the EVPN instance (the routes imported
 * into a VRF are found through its table, the tunnel IP reference is held
 * there, and so are the import route-target mappings of the VRF). Unlike
 * the deletes zebra sends, these are not refused while bgp_evpn is being
 * deleted: a "no router bgp" that keeps the instance hidden runs them from
 * bgp_delete() with BGP_FLAG_DELETE_IN_PROGRESS set, before the RIBs are
 * cleaned up. Zebra replays the L3VNIs on the next advertise-all-vni.
 */
void bgp_evpn_local_l3vni_del_all(struct bgp *bgp_evpn)
{
	struct bgp *bgp_vrf;
	struct listnode *node;
	struct listnode *nnode;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp_vrf))
		if (bgp_vrf != bgp_evpn && bgp_vrf->l3vni)
			bgp_evpn_l3vni_del(bgp_vrf, bgp_evpn);
	if (bgp_evpn->l3vni)
		bgp_evpn_l3vni_del(bgp_evpn, bgp_evpn);
}

static void bgp_evpn_l2vni_remote_route_processing(struct bgpevpn *vpn)
{
	/*
	 * Anytime BGP gets a Bulk of L2 VNIs ADD/UPD from zebra,
	 *  - Walking the entire global routing table per VNI is very expensive.
	 *  - The next read (say of another VNI ADD/UPD) from the socket does
	 *    not proceed unless this walk is complete.
	 *  This results in huge output buffer FIFO growth spiking up the
	 *  memory in zebra.
	 *
	 * To avoid this, idea is to hookup the VPN off the struct bgp_master
	 * and maintain a VPN FIFO list which is processed later on, where we
	 * walk a chunk of VPNs and do the remote route install.
	 */
	if (!CHECK_FLAG(vpn->flags, VNI_FLAG_ADD)) {
		zebra_l2_vni_add_tail(&bm->zebra_l2_vni_head, vpn);
		SET_FLAG(vpn->flags, VNI_FLAG_ADD);
	}

	if (BGP_DEBUG(zebra, ZEBRA))
		zlog_debug("Scheduling L2VNI ADD to be processed later for VNI %u", vpn->vni);

	/*
	 * If there are no VNI's in the bgp VPN FIFO list i.e. an update
	 * for an already processed VNI comes in, schedule the remote
	 * route install immediately.
	 *
	 * In all other cases, it is ok to schedule the remote route install
	 * after a small sleep. This is to give benefit of doubt in case more
	 * L2VNI ADD events come.
	 */
	if (zebra_l2_vni_count(&bm->zebra_l2_vni_head))
		event_add_timer_msec(bm->master, bgp_zebra_process_remote_routes_for_l2vni, NULL,
				     10, &bm->t_bgp_zebra_l2_vni);
	else
		event_add_event(bm->master, bgp_zebra_process_remote_routes_for_l2vni, NULL, 0,
				&bm->t_bgp_zebra_l2_vni);
}

/*
 * When bgp instance goes down also clean up what might have been left over
 * from evpn.
 */
void bgp_evpn_instance_down(struct bgp *bgp)
{
	/* If we have a stale local vni, delete it */
	if (bgp->l3vni)
		bgp_evpn_local_l3vni_del(bgp->l3vni, bgp->vrf_id);
}

/*
 * Handle del of a local VNI.
 */
int bgp_evpn_local_vni_del(struct bgp *bgp, vni_t vni)
{
	struct bgpevpn *vpn;

	/* Locate VNI hash */
	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (!vpn)
		return 0;

	/* Remove the VPN from the bgp VPN FIFO (if exists) */
	UNSET_FLAG(vpn->flags, VNI_FLAG_ADD);
	zebra_l2_vni_del(&bm->zebra_l2_vni_head, vpn);

	/* Remove all local EVPN routes and schedule for processing (to
	 * withdraw from peers).
	 */
	delete_routes_for_vni(bgp, vpn);

	bgp_evpn_unlink_from_vni_svi_hash(bgp, vpn);

	vpn->svi_ifindex = 0;
	/* Tunnel is no longer active.
	 * Delete VTEP-IP from EVPN underlay's tip_hash.
	 */
	bgp_tip_del(bgp, &vpn->originator_ip);

	/* Clear "live" flag and see if hash needs to be freed. */
	UNSET_FLAG(vpn->flags, VNI_FLAG_LIVE);
	/* Pop items from bgp_zebra_announce FIFO for any VPN routes pending*/
	bgp_zebra_evpn_pop_items_from_announce_fifo(vpn);
	if (!is_vni_configured(vpn))
		bgp_evpn_free(bgp, vpn);

	return 0;
}

/*
 * Handle add (or update) of a local VNI. The VNI changes we care
 * about are for the local-tunnel-ip and the (tenant) VRF.
 */
int bgp_evpn_local_vni_add(struct bgp *bgp, vni_t vni,
			   struct ipaddr *originator_ip,
			   vrf_id_t tenant_vrf_id,
			   struct in_addr mcast_grp,
			   ifindex_t svi_ifindex)
{
	struct bgpevpn *vpn;
	struct prefix_evpn p;
	struct bgp *bgp_evpn = bgp_get_evpn();

	/* Lookup VNI. If present and no change, exit. */
	vpn = bgp_evpn_lookup_vni(bgp, vni);
	if (vpn) {

		if (is_vni_live(vpn)
		    && ipaddr_is_same(&vpn->originator_ip, originator_ip)
		    && IPV4_ADDR_SAME(&vpn->mcast_grp, &mcast_grp)
		    && vpn->tenant_vrf_id == tenant_vrf_id
		    && vpn->svi_ifindex == svi_ifindex)
			/* Probably some other param has changed that we don't
			 * care about.
			 */
			return 0;

		bgp_evpn_mcast_grp_change(bgp, vpn, mcast_grp);

		if (vpn->svi_ifindex != svi_ifindex) {

			/*
			 * Unresolve all the gateway IP nexthops for this VNI
			 * for old SVI
			 */
			bgp_evpn_remote_ip_hash_iterate(
				vpn,
				(void (*)(struct hash_bucket *, void *))
					bgp_evpn_remote_ip_hash_unlink_nexthop,
				vpn);
			bgp_evpn_unlink_from_vni_svi_hash(bgp, vpn);
			vpn->svi_ifindex = svi_ifindex;
			bgp_evpn_link_to_vni_svi_hash(bgp, vpn);

			/*
			 * Resolve all the gateway IP nexthops for this VNI
			 * for new SVI
			 */
			bgp_evpn_remote_ip_hash_iterate(
				vpn,
				(void (*)(struct hash_bucket *, void *))
					bgp_evpn_remote_ip_hash_link_nexthop,
				vpn);
		}

		/* Update tenant_vrf_id if it has changed. */
		if (vpn->tenant_vrf_id != tenant_vrf_id) {

			/*
			 * Unresolve all the gateway IP nexthops for this VNI
			 * in old tenant vrf
			 */
			bgp_evpn_remote_ip_hash_iterate(
				vpn,
				(void (*)(struct hash_bucket *, void *))
					bgp_evpn_remote_ip_hash_unlink_nexthop,
				vpn);
			bgpevpn_unlink_from_l3vni(vpn);
			vpn->tenant_vrf_id = tenant_vrf_id;
			bgpevpn_link_to_l3vni(vpn);

			/*
			 * Resolve all the gateway IP nexthops for this VNI
			 * in new tenant vrf
			 */
			bgp_evpn_remote_ip_hash_iterate(
				vpn,
				(void (*)(struct hash_bucket *, void *))
					bgp_evpn_remote_ip_hash_link_nexthop,
				vpn);
		}

		/* If tunnel endpoint IP has changed, update (and delete prior
		 * type-3 route, if needed.)
		 */
		handle_tunnel_ip_change(NULL, bgp, vpn, originator_ip);

		/* Update all routes with new endpoint IP and/or export RT
		 * for VRFs
		 */
		if (is_vni_live(vpn))
			update_routes_for_vni(bgp, vpn);
	} else {
		/* Create or update as appropriate. */
		vpn = bgp_evpn_new(bgp, vni, originator_ip, tenant_vrf_id,
				   mcast_grp, svi_ifindex);
	}

	/* if the VNI is live already, there is nothing more to do */
	if (is_vni_live(vpn))
		return 0;

	/* Mark as "live" */
	SET_FLAG(vpn->flags, VNI_FLAG_LIVE);

	/* Tunnel is newly active.
	 * Add TIP to tip_hash of the EVPN underlay instance (bgp_get_evpn()).
	 */
	if (bgp_tip_add(bgp, originator_ip) && bgp_evpn)
		/* The originator_ip was not already present in the
		 * bgp martian next-hop table as a tunnel-ip, so we
		 * need to go back and filter routes matching the new
		 * martian next-hop.
		 */
		bgp_filter_evpn_routes_upon_martian_change(bgp_evpn,
							   BGP_MARTIAN_TUN_IP);

	/*
	 * Create EVPN type-3 route and schedule for processing.
	 *
	 * RT-3 only if doing head-end replication
	 */
	if (bgp_evpn_vni_flood_mode_get(bgp, vpn)
			== VXLAN_FLOOD_HEAD_END_REPL) {
		build_evpn_type3_prefix(&p, &vpn->originator_ip);
		if (update_evpn_route(bgp, vpn, &p, 0, 0, NULL)) {
			flog_err(EC_BGP_EVPN_ROUTE_CREATE,
				 "%u: Type3 route creation failure for VNI %u",
				 bgp->vrf_id, vni);
			return -1;
		}
	}

	/* The flooding mode of the VNI must be conveyed to zebra too, inherit
	 * included: zebra may still have a mode of its own for the VNI that was
	 * removed while the VNI was down, or by a bgpd restart.
	 */
	bgp_zebra_vxlan_flood_control(bgp, vpn);

	/* If we are advertising gateway mac-ip
	   It needs to be conveyed again to zebra */
	bgp_zebra_advertise_gw_macip(bgp, vpn->advertise_gw_macip, vpn->vni);

	/* advertise svi mac-ip knob to zebra */
	bgp_zebra_advertise_svi_macip(bgp, vpn->advertise_svi_macip, vpn->vni);

	bgp_evpn_l2vni_remote_route_processing(vpn);

	return 0;
}

static void flood_control_send(struct hash_bucket *bucket, void *data)
{
	struct bgpevpn *vpn = bucket->data;
	struct bgp *bgp = data;

	if (vpn && is_vni_live(vpn))
		bgp_zebra_vxlan_flood_control(bgp, vpn);
}

/*
 * Send zebra the BUM handling of the live VNIs again: a zebra that
 * (re)connects only got the global one.
 */
void bgp_evpn_flood_control_send_all(struct bgp *bgp)
{
	if (bgp->advertise_all_vni)
		hash_iterate(bgp->vnihash, flood_control_send, bgp);
}

/*
 * Handle change in setting for BUM handling. The supported values
 * are head-end replication and dropping all BUM packets. Any change
 * should be registered with zebra. Also, if doing head-end replication,
 * need to advertise local VNIs as EVPN RT-3 whereas, if BUM packets are
 * to be dropped, the RT-3s must be withdrawn.
 */
void bgp_evpn_flood_control_change(struct bgp *bgp)
{
	/* The global mode first, for the VNIs that inherit it in zebra. zebra
	 * gets it with advertise-all-vni otherwise.
	 */
	if (EVPN_ENABLED(bgp))
		bgp_zebra_vxlan_flood_control(bgp, NULL);
	hash_iterate(bgp->vnihash, advertise_withdraw_type3, bgp);
}

/*
 * Re-advertise all locally-originated EVPN Type-2 (MAC/IP) routes for the
 * given VNI.  Called by bgp_evpn_re_advertise_all_type2_routes() on every
 * L2VNI when the operator changes a global attribute-affecting knob - most
 * notably `address-family l2vpn evpn` -> `encapsulation [srv6|vxlan]`.
 *
 * Walks the per-VNI MAC table, identifies locally-originated path_info
 * entries (peer == bgp->peer_self) and re-invokes update_evpn_route() with
 * the original flags/seq/esi pulled out of the stored attribute set.  This
 * re-runs the full Type-2 attribute construction including the conditional
 * SRv6 L2 service SID attach logic in update_evpn_route() - so flipping
 * `encapsulation srv6` causes every existing local MAC to be re-advertised
 * with the L2 SID, and flipping back to `encapsulation vxlan` strips it.
 *
 * Remote routes (non-self peer) are skipped - they were originated
 * elsewhere and will be re-advertised when their owners go through the
 * same flip on their side.
 */
static void bgp_evpn_re_advertise_type2_for_vni_cb(struct hash_bucket *bucket, void *arg)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;
	struct bgp *bgp = (struct bgp *)arg;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	if (!vpn || !bgp || !vpn->mac_table)
		return;

	for (dest = bgp_table_top(vpn->mac_table); dest; dest = bgp_route_next(dest)) {
		struct prefix_evpn *evp = (struct prefix_evpn *)bgp_dest_get_prefix(dest);
		uint8_t flags = 0;
		uint32_t seq = 0;
		const esi_t *esi = NULL;
		bool is_local = false;

		/* Only EVPN Type-2 (MAC/IP) routes carry an L2 service SID. */
		if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
			continue;

		/* Find a locally-originated path on this destination. */
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (pi->peer != bgp->peer_self)
				continue;
			is_local = true;
			if (pi->attr) {
				/*
				 * Reconstruct the ZEBRA_MACIP_TYPE_* flags from
				 * the stored attribute, mapping each bit
				 * separately (the inverse of the encoding in
				 * update_evpn_route()).  Collapsing any nonzero
				 * evpn_flags to STICKY would corrupt every local
				 * MAC - including VXLAN ones, since this walks all
				 * VNIs - turning a gateway/router/proxy
				 * advertisement into a sticky host route.
				 */
				if (CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr),
					       ATTR_EVPN_FLAG_STICKY))
					flags |= ZEBRA_MACIP_TYPE_STICKY;
				if (CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr),
					       ATTR_EVPN_FLAG_DEFAULT_GW))
					flags |= ZEBRA_MACIP_TYPE_GW;
				if (CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr),
					       ATTR_EVPN_FLAG_ROUTER))
					flags |= ZEBRA_MACIP_TYPE_ROUTER_FLAG;
				if (CHECK_FLAG(bgp_attr_get_es_flags(pi->attr),
					       ATTR_ES_PROXY_ADVERT))
					flags |= ZEBRA_MACIP_TYPE_PROXY_ADVERT;
				seq = bgp_attr_get_mm_seqnum(pi->attr);
				/* Pass ESI only if non-zero; update_evpn_route()
				 * accepts NULL for the unset case.
				 */
				if (memcmp(bgp_attr_get_esi(pi->attr), zero_esi, sizeof(esi_t)) !=
				    0)
					esi = bgp_attr_get_esi(pi->attr);
			}
			break;
		}

		if (!is_local)
			continue;

		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: re-emitting Type-2 vni %u mac %pEA seq %u under new encap",
				   __func__, vpn->vni, &evp->prefix.macip_addr.mac, seq);

		(void)update_evpn_route(bgp, vpn, evp, flags, seq, esi);
	}
}

/*
 * Walk every L2VNI on this BGP instance and re-advertise every locally-
 * originated Type-2 route.  Used by evpn_set_encap() so that an in-flight
 * `encapsulation srv6` / `encapsulation vxlan` change immediately reflects
 * on the outbound attribute set without waiting for the operator to flap
 * local MACs.
 */
void bgp_evpn_re_advertise_all_type2_routes(struct bgp *bgp)
{
	if (!bgp || !bgp->vnihash)
		return;

	hash_iterate(bgp->vnihash, bgp_evpn_re_advertise_type2_for_vni_cb, bgp);
}

/*
 * Per-VNI callback: re-originate the Type-3 (IMET) route.
 *
 * Called via hash_iterate() from bgp_evpn_re_advertise_all_type3_routes()
 * when a global attribute-affecting knob changes - notably the SRv6 locator
 * uSID flag toggling (`behavior usid` / `no behavior usid`).  Re-running
 * update_evpn_route() with a Type-3 prefix forces the full attribute
 * construction path, which re-evaluates CHECK_FLAG(loc->flags,
 * SRV6_LOCATOR_USID) and writes the correct endpoint_behavior codepoint
 * (End.DT2M vs uDT2M) into the outbound UPDATE.
 */
static void bgp_evpn_re_advertise_type3_for_vni_cb(struct hash_bucket *bucket, void *arg)
{
	struct bgpevpn *vpn = bucket->data;
	struct bgp *bgp = arg;
	struct prefix_evpn p;

	if (!vpn || !is_vni_live(vpn))
		return;

	/* Only re-originate when head-end replication is active - same
	 * guard used by the flood-control path in advertise_withdraw_type3().
	 */
	if (bgp_evpn_vni_flood_mode_get(bgp, vpn) != VXLAN_FLOOD_HEAD_END_REPL)
		return;

	build_evpn_type3_prefix(&p, &vpn->originator_ip);
	if (update_evpn_route(bgp, vpn, &p, 0, 0, NULL))
		zlog_warn("%s: Type-3 route re-origination failed for VNI %u", __func__, vpn->vni);
}

/*
 * Walk every live L2VNI and re-originate its Type-3 (IMET) route so that
 * the SRv6 endpoint_behavior codepoint in the outbound UPDATE reflects the
 * current locator uSID flag.  Called from bgp_zebra_process_srv6_locator_
 * internal() after the BGP locator copy is refreshed and ensure_vrf_tovpn_sid()
 * has re-installed the kernel SID route with the correct NEXT_CSID flavor.
 */
void bgp_evpn_re_advertise_all_type3_routes(struct bgp *bgp)
{
	if (!bgp || !bgp->vnihash)
		return;

	hash_iterate(bgp->vnihash, bgp_evpn_re_advertise_type3_for_vni_cb, bgp);
}

/*
 * Cleanup EVPN information on disable - Need to delete and withdraw
 * EVPN routes from peers.
 */
void bgp_evpn_cleanup_on_disable(struct bgp *bgp)
{
	struct bgpevpn *vpn = NULL;
	uint32_t vni_count = zebra_l2_vni_count(&bm->zebra_l2_vni_head);

	/* Cleanup VNI FIFO list from this bgp instance */
	while (vni_count) {
		vpn = zebra_l2_vni_pop(&bm->zebra_l2_vni_head);
		UNSET_FLAG(vpn->flags, VNI_FLAG_ADD);
		vni_count--;
	}

	hash_iterate(bgp->vnihash, (void (*)(struct hash_bucket *, void *))cleanup_vni_on_disable,
		     bgp);
}

/*
 * Cleanup EVPN information - invoked at the time of bgpd exit or when the
 * BGP instance (default) is being freed.
 */
void bgp_evpn_cleanup(struct bgp *bgp)
{
	struct bgp_evpn_l2vni_fq_irt_node *l2vni_fq_irt;
	struct bgp_evpn_l2vni_wildcard_irt_node *l2vni_wildcard_irt;
	struct bgp_evpn_vrf_fq_irt_node *vrf_fq_irt;
	struct bgp_evpn_vrf_wildcard_irt_node *vrf_wildcard_irt;

	/* Guard against double-call during termination */
	if (!bgp->vnihash)
		return;

	hash_iterate(bgp->vnihash, (void (*)(struct hash_bucket *, void *))free_vni_entry, bgp);

	while ((l2vni_fq_irt = bgp_evpn_l2vni_fq_irt_pop(&bgp->l2vni_fq_irt_nodes))) {
		list_delete(&l2vni_fq_irt->vnis);
		XFREE(MTYPE_BGP_EVPN_L2VNI_FQ_IRT_NODE, l2vni_fq_irt);
	}
	bgp_evpn_l2vni_fq_irt_fini(&bgp->l2vni_fq_irt_nodes);

	while ((l2vni_wildcard_irt =
			bgp_evpn_l2vni_wildcard_irt_pop(&bgp->l2vni_wildcard_irt_nodes))) {
		list_delete(&l2vni_wildcard_irt->vnis);
		XFREE(MTYPE_BGP_EVPN_L2VNI_WILDCARD_IRT_NODE, l2vni_wildcard_irt);
	}
	bgp_evpn_l2vni_wildcard_irt_fini(&bgp->l2vni_wildcard_irt_nodes);

	while ((vrf_fq_irt = bgp_evpn_vrf_fq_irt_pop(&bgp->vrf_fq_irt_nodes))) {
		list_delete(&vrf_fq_irt->vrfs);
		XFREE(MTYPE_BGP_EVPN_VRF_FQ_IRT_NODE, vrf_fq_irt);
	}
	bgp_evpn_vrf_fq_irt_fini(&bgp->vrf_fq_irt_nodes);

	while ((vrf_wildcard_irt = bgp_evpn_vrf_wildcard_irt_pop(&bgp->vrf_wildcard_irt_nodes))) {
		list_delete(&vrf_wildcard_irt->vrfs);
		XFREE(MTYPE_BGP_EVPN_VRF_WILDCARD_IRT_NODE, vrf_wildcard_irt);
	}
	bgp_evpn_vrf_wildcard_irt_fini(&bgp->vrf_wildcard_irt_nodes);

	hash_clean_and_free(&bgp->vni_svi_hash, (void (*)(void *))hash_evpn_free);

	/*
	 * Why is the vnihash freed at the top of this function and
	 * then deleted here?
	 */
	hash_clean_and_free(&bgp->vnihash, NULL);

	bgp_evpn_rt_config_free(bgp->vrf_route_target_config);
	bgp->vrf_route_target_config = NULL;

	bgp_evpn_effective_wildcard_rt_list_flush(&bgp->effective_wildcard_import_rts);
	bgp_evpn_effective_wildcard_rt_slu_fini(&bgp->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&bgp->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_slu_fini(&bgp->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_list_flush(&bgp->effective_fq_export_rts);
	bgp_evpn_effective_fq_rt_slu_fini(&bgp->effective_fq_export_rts);

	list_delete(&bgp->l2vnis);

	if (bgp->evpn_info) {
		ecommunity_free(&bgp->evpn_info->soo);
		XFREE(MTYPE_BGP_EVPN_INFO, bgp->evpn_info);
	}

	if (bgp->vrf_prd_pretty)
		XFREE(MTYPE_BGP_NAME, bgp->vrf_prd_pretty);
}

/*
 * Initialization for EVPN
 * Create
 *  VNI hash table
 *  hash for RT to VNI
 */
/*
 * Is this VNI an SRv6 EVI?  True if zebra reported per-EVI SRv6 SIDs
 * (is_vpn_srv6) OR it was configured via the `evi` CLI (VNI_FLAG_EVI).
 */
static bool vpn_is_srv6_evi(const struct bgpevpn *vpn)
{
	return is_vpn_srv6(vpn) || CHECK_FLAG(vpn->flags, VNI_FLAG_EVI);
}

/*
 * Per-VNI advertise gate: SRv6 EVIs advertise only under `advertise-srv6-evpn`;
 * VXLAN VNIs only under `advertise-all-vni`.
 */
bool vni_advertise_enabled(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (!bgp || !vpn)
		return false;
	return vpn_is_srv6_evi(vpn) ? (bgp->l2vpn_evpn_enabled != 0)
				    : (bgp->advertise_all_vni != 0);
}

struct evpn_scope_ctx {
	struct bgp *bgp;
	bool srv6;   /* operate on SRv6 EVIs (true) or VXLAN VNIs (false) */
	bool enable; /* advertise+import (true) or withdraw+uninstall (false) */
};

static void bgp_evpn_advertise_scope_cb(struct hash_bucket *bucket, void *arg)
{
	struct bgpevpn *vpn = bucket->data;
	struct evpn_scope_ctx *ctx = arg;

	if (vpn_is_srv6_evi(vpn) != ctx->srv6)
		return; /* not this transport */

	if (ctx->enable) {
		/*
		 * Only a live VNI/EVI has routes to originate and install.  A
		 * configured-but-not-live VNI (e.g. `vni N` with no kernel
		 * device, or an EVI before zebra reports it) has empty tables;
		 * originating here would populate them, and a later `no vni`/
		 * `no evi` frees the VNI through the !is_vni_live shortcut in
		 * evpn_delete_vni() without tearing those routes down, tripping
		 * the bgp_pi_hash_fini() assert in bgp_table_unlock().  zebra
		 * sets VNI_FLAG_LIVE for both VXLAN VNIs and SRv6 EVIs, and the
		 * per-VNI add path re-originates once it goes live.
		 */
		if (!is_vni_live(vpn))
			return;
		update_routes_for_vni(ctx->bgp, vpn);
		install_uninstall_routes_for_vni(ctx->bgp, vpn, true);
		/*
		 * Re-enabling (`advertise-srv6-evpn`) while advertise-all-vni
		 * stays up gets no EVI replay from zebra, so restore the local
		 * End.DT2U/DT2M decap from the SID cache the disable kept.  The
		 * re-originated routes above already carry the retained SIDs.
		 */
		if (ctx->srv6)
			bgp_evpn_srv6_install_local_decap(ctx->bgp, vpn);
	} else {
		delete_routes_for_vni(ctx->bgp, vpn);
		install_uninstall_routes_for_vni(ctx->bgp, vpn, false);
		/*
		 * Keep the cached SIDs on this (advertise-toggle) disable so a
		 * later re-enable can restore decap + SID-bearing routes without
		 * a zebra re-notify.
		 */
		if (ctx->srv6)
			bgp_evpn_srv6_uninstall_local_decap(ctx->bgp, vpn, /*keep_cache=*/true);
	}
}

void bgp_evpn_advertise_scope(struct bgp *bgp, bool srv6, bool enable)
{
	struct evpn_scope_ctx ctx = { .bgp = bgp, .srv6 = srv6, .enable = enable };

	if (!bgp || !bgp->vnihash)
		return;
	hash_iterate(bgp->vnihash,
		     (void (*)(struct hash_bucket *, void *))bgp_evpn_advertise_scope_cb, &ctx);
}

void bgp_evpn_init(struct bgp *bgp)
{
	bgp->vnihash = hash_create(vni_hash_key_make, vni_hash_cmp, "BGP VNI Hash");
	bgp->vni_svi_hash = hash_create(vni_svi_hash_key_make, vni_svi_hash_cmp,
					"BGP VNI hash based on SVI ifindex");
	bgp_evpn_l2vni_fq_irt_init(&bgp->l2vni_fq_irt_nodes);
	bgp_evpn_l2vni_wildcard_irt_init(&bgp->l2vni_wildcard_irt_nodes);
	bgp_evpn_vrf_fq_irt_init(&bgp->vrf_fq_irt_nodes);
	bgp_evpn_vrf_wildcard_irt_init(&bgp->vrf_wildcard_irt_nodes);
	bgp->vrf_route_target_config = bgp_evpn_rt_config_new();
	bgp_evpn_effective_wildcard_rt_slu_init(&bgp->effective_wildcard_import_rts);
	bgp_evpn_effective_fq_rt_slu_init(&bgp->effective_fq_import_rts);
	bgp_evpn_effective_fq_rt_slu_init(&bgp->effective_fq_export_rts);
	bgp->l2vnis = list_new();
	bgp->l2vnis->cmp = vni_list_cmp;
	bgp->evpn_info = XCALLOC(MTYPE_BGP_EVPN_INFO, sizeof(struct bgp_evpn_info));
	/* By default Duplicate Address Detection is enabled.
	 * Max-moves (N) 5, detection time (M) 180
	 * default action is warning-only
	 * freeze action permanently freezes address,
	 * and freeze time (auto-recovery) is disabled.
	 */
	if (bgp->evpn_info) {
		bgp->evpn_info->dup_addr_detect = true;
		bgp->evpn_info->dad_time = EVPN_DAD_DEFAULT_TIME;
		bgp->evpn_info->dad_max_moves = EVPN_DAD_DEFAULT_MAX_MOVES;
		bgp->evpn_info->dad_freeze = false;
		bgp->evpn_info->dad_freeze_time = 0;
		/* Initialize zebra vxlan */
		bgp_zebra_dup_addr_detection(bgp);

		if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF) {
			struct bgp *bgp_default;

			bgp->evpn_info->advertise_pip = DFLT_BGP_EVPN_ADVERTISE_PIP;
			bgp_default = bgp_get_default();
			if (bgp_default)
				ipaddr_set_v4(&bgp->evpn_info->pip_ip, bgp_default->router_id);
		}
	}

	/* Default BUM handling is to do head-end replication. */
	bgp->vxlan_flood_ctrl = VXLAN_FLOOD_HEAD_END_REPL;

	bgp_evpn_nh_init(bgp);
}

void bgp_evpn_vrf_delete(struct bgp *bgp_vrf)
{
	bgp_evpn_unmap_vrf_from_its_rts(bgp_vrf);
	bgp_evpn_nh_finish(bgp_vrf);
}

/*
 * Get the prefixlen of the ip prefix carried within the type5 evpn route.
 */
int bgp_evpn_get_type5_prefixlen(const struct prefix *pfx)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)pfx;

	if (!pfx || pfx->family != AF_EVPN)
		return 0;

	if (evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE)
		return 0;

	return evp->prefix.prefix_addr.ip_prefix_length;
}

/*
 * Should we register nexthop for this EVPN prefix for nexthop tracking?
 */
bool bgp_evpn_is_prefix_nht_supported(const struct prefix *pfx)
{
	struct prefix_evpn *evp = (struct prefix_evpn *)pfx;

	/*
	 * EVPN routes should be marked as valid only if the nexthop is
	 * reachable. Only if this happens, the route should be imported
	 * (into VNI or VRF routing tables) and/or advertised.
	 * Note: This is currently applied for EVPN type-1, type-2,
	 * type-3, type-4 and type-5 routes.
	 * It may be tweaked later on for other routes, or
	 * even removed completely when all routes are handled.
	 */
	if (pfx && pfx->family == AF_EVPN
	    && (evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE
		|| evp->prefix.route_type == BGP_EVPN_AD_ROUTE
		|| evp->prefix.route_type == BGP_EVPN_ES_ROUTE
		|| evp->prefix.route_type == BGP_EVPN_IMET_ROUTE
		|| evp->prefix.route_type == BGP_EVPN_IP_PREFIX_ROUTE))
		return true;

	return false;
}

static void *bgp_evpn_remote_ip_hash_alloc(void *p)
{
	const struct evpn_remote_ip *key = (const struct evpn_remote_ip *)p;
	struct evpn_remote_ip *ip;

	ip = XMALLOC(MTYPE_EVPN_REMOTE_IP, sizeof(struct evpn_remote_ip));
	*ip = *key;
	ip->macip_path_list = list_new();

	return ip;
}

static unsigned int bgp_evpn_remote_ip_hash_key_make(const void *p)
{
	const struct evpn_remote_ip *ip = p;
	const struct ipaddr *addr = &ip->addr;

	if (IS_IPADDR_V4(addr))
		return jhash_1word(addr->ipaddr_v4.s_addr, 0);

	return jhash2(addr->ipaddr_v6.s6_addr32,
		      array_size(addr->ipaddr_v6.s6_addr32), 0);
}

static bool bgp_evpn_remote_ip_hash_cmp(const void *p1, const void *p2)
{
	const struct evpn_remote_ip *ip1 = p1;
	const struct evpn_remote_ip *ip2 = p2;

	return !ipaddr_cmp(&ip1->addr, &ip2->addr);
}

static void bgp_evpn_remote_ip_hash_init(struct bgpevpn *vpn)
{
	if (!evpn_resolve_overlay_index())
		return;

	vpn->remote_ip_hash = hash_create(bgp_evpn_remote_ip_hash_key_make,
					  bgp_evpn_remote_ip_hash_cmp,
					  "BGP EVPN remote IP hash");
}

struct evpn_remote_ip_free_args {
	struct bgpevpn *vpn;
	bool force;
};

static void bgp_evpn_remote_ip_hash_free(struct hash_bucket *bucket, void *args)
{
	struct evpn_remote_ip *ip = (struct evpn_remote_ip *)bucket->data;
	struct evpn_remote_ip_free_args *free_args = args;
	struct bgpevpn *vpn = free_args->vpn;

	bgp_evpn_remote_ip_process_nexthops(vpn, &ip->addr, false, free_args->force);

	list_delete(&ip->macip_path_list);

	hash_release(vpn->remote_ip_hash, ip);
	XFREE(MTYPE_EVPN_REMOTE_IP, ip);
}

/*
 * Free the remote IP hash of the EVI, unresolving the gateway IP nexthops it
 * resolved. With force, unresolve them even if another EVI still knows them.
 */
static void bgp_evpn_remote_ip_hash_destroy(struct bgpevpn *vpn, bool force)
{
	struct evpn_remote_ip_free_args args = { .vpn = vpn, .force = force };

	if (!evpn_resolve_overlay_index() || vpn->remote_ip_hash == NULL)
		return;

	hash_iterate(vpn->remote_ip_hash,
		     (void (*)(struct hash_bucket *, void *))bgp_evpn_remote_ip_hash_free, &args);

	hash_clean_and_free(&vpn->remote_ip_hash, NULL);
}

/* Add a remote MAC/IP route to hash table */
static void bgp_evpn_remote_ip_hash_add(struct bgpevpn *vpn,
					struct bgp_path_info *pi)
{
	struct evpn_remote_ip tmp;
	struct evpn_remote_ip *ip;
	struct prefix_evpn *evp;

	if (!evpn_resolve_overlay_index())
		return;

	if (pi->type != ZEBRA_ROUTE_BGP || pi->sub_type != BGP_ROUTE_IMPORTED
	    || !CHECK_FLAG(pi->flags, BGP_PATH_VALID))
		return;

	evp = (struct prefix_evpn *)&pi->net->rn->p;

	if (evp->family != AF_EVPN
	    || evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE
	    || is_evpn_prefix_ipaddr_none(evp))
		return;

	tmp.addr = evp->prefix.macip_addr.ip;
	ip = hash_lookup(vpn->remote_ip_hash, &tmp);
	if (ip) {
		if (listnode_lookup(ip->macip_path_list, pi) != NULL)
			return;
		(void)listnode_add(ip->macip_path_list, pi);
		return;
	}

	ip = hash_get(vpn->remote_ip_hash, &tmp, bgp_evpn_remote_ip_hash_alloc);
	(void)listnode_add(ip->macip_path_list, pi);

	bgp_evpn_gateway_ip_reevaluate(vpn, evp);
}

/* Delete a remote MAC/IP route from hash table */
static void bgp_evpn_remote_ip_hash_del(struct bgpevpn *vpn,
					struct bgp_path_info *pi)
{
	struct evpn_remote_ip tmp;
	struct evpn_remote_ip *ip;
	struct prefix_evpn *evp;

	if (!evpn_resolve_overlay_index())
		return;

	evp = (struct prefix_evpn *)&pi->net->rn->p;

	if (evp->family != AF_EVPN
	    || evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE
	    || is_evpn_prefix_ipaddr_none(evp))
		return;

	tmp.addr = evp->prefix.macip_addr.ip;
	ip = hash_lookup(vpn->remote_ip_hash, &tmp);
	if (ip == NULL)
		return;

	listnode_delete(ip->macip_path_list, pi);

	if (ip->macip_path_list->count == 0) {
		hash_release(vpn->remote_ip_hash, ip);
		list_delete(&ip->macip_path_list);
		XFREE(MTYPE_EVPN_REMOTE_IP, ip);
		bgp_evpn_gateway_ip_reevaluate(vpn, evp);
	}
}

static void bgp_evpn_remote_ip_hash_iterate(struct bgpevpn *vpn,
					    void (*func)(struct hash_bucket *,
							 void *),
					    void *arg)
{
	if (!evpn_resolve_overlay_index())
		return;

	hash_iterate(vpn->remote_ip_hash, func, arg);
}

static void show_remote_ip_entry(struct hash_bucket *bucket, void *args)
{
	char buf[INET6_ADDRSTRLEN];
	struct listnode *node = NULL;
	struct bgp_path_info *pi = NULL;
	struct vty *vty = (struct vty *)args;
	struct evpn_remote_ip *ip = (struct evpn_remote_ip *)bucket->data;

	vty_out(vty, "  Remote IP: %s\n",
		ipaddr2str(&ip->addr, buf, sizeof(buf)));
	vty_out(vty, "      Linked MAC/IP routes:\n");
	for (ALL_LIST_ELEMENTS_RO(ip->macip_path_list, node, pi))
		vty_out(vty, "        %pFX\n", &pi->net->rn->p);
}

void bgp_evpn_show_remote_ip_hash(struct hash_bucket *bucket, void *args)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;
	struct vty *vty = (struct vty *)args;

	vty_out(vty, "VNI: %u\n", vpn->vni);
	bgp_evpn_remote_ip_hash_iterate(
		vpn,
		(void (*)(struct hash_bucket *, void *))show_remote_ip_entry,
		vty);
	vty_out(vty, "\n");
}

static void bgp_evpn_remote_ip_hash_link_nexthop(struct hash_bucket *bucket,
						 void *args)
{
	struct evpn_remote_ip *ip = (struct evpn_remote_ip *)bucket->data;
	struct bgpevpn *vpn = (struct bgpevpn *)args;

	bgp_evpn_remote_ip_process_nexthops(vpn, &ip->addr, true, false);
}

static void bgp_evpn_remote_ip_hash_unlink_nexthop(struct hash_bucket *bucket,
						   void *args)
{
	struct evpn_remote_ip *ip = (struct evpn_remote_ip *)bucket->data;
	struct bgpevpn *vpn = (struct bgpevpn *)args;

	bgp_evpn_remote_ip_process_nexthops(vpn, &ip->addr, false, false);
}

static unsigned int vni_svi_hash_key_make(const void *p)
{
	const struct bgpevpn *vpn = p;

	return jhash_1word(vpn->svi_ifindex, 0);
}

static bool vni_svi_hash_cmp(const void *p1, const void *p2)
{
	const struct bgpevpn *vpn1 = p1;
	const struct bgpevpn *vpn2 = p2;

	return (vpn1->svi_ifindex == vpn2->svi_ifindex);
}

static struct bgpevpn *bgp_evpn_vni_svi_hash_lookup(struct bgp *bgp,
						    ifindex_t svi)
{
	struct bgpevpn *vpn;
	struct bgpevpn tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.svi_ifindex = svi;
	vpn = hash_lookup(bgp->vni_svi_hash, &tmp);
	return vpn;
}

static void bgp_evpn_link_to_vni_svi_hash(struct bgp *bgp, struct bgpevpn *vpn)
{
	if (vpn->svi_ifindex == 0)
		return;

	(void)hash_get(bgp->vni_svi_hash, vpn, hash_alloc_intern);
}

static void bgp_evpn_unlink_from_vni_svi_hash(struct bgp *bgp,
					      struct bgpevpn *vpn)
{
	if (vpn->svi_ifindex == 0)
		return;

	hash_release(bgp->vni_svi_hash, vpn);
}

void bgp_evpn_show_vni_svi_hash(struct hash_bucket *bucket, void *args)
{
	struct bgpevpn *evpn = (struct bgpevpn *)bucket->data;
	struct vty *vty = (struct vty *)args;

	vty_out(vty, "SVI: %u VNI: %u\n", evpn->svi_ifindex, evpn->vni);
}

/*
 * Check if the IP is a known host in the EVI: there is a remote MAC/IP route
 * for it (in the EVI remote_ip_hash table) or a local one (a locally
 * originated path in the EVI IP table).
 */
static bool bgp_evpn_is_ip_known_in_vni(struct bgp *bgp_evpn, struct bgpevpn *vpn,
					const struct ipaddr *addr)
{
	struct evpn_remote_ip tmp;
	struct ethaddr mac = {};
	struct ipaddr ip = *addr;
	struct prefix_evpn p;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	bool found = false;

	memset(&tmp, 0, sizeof(tmp));
	tmp.addr = *addr;
	if (vpn->remote_ip_hash && hash_lookup(vpn->remote_ip_hash, &tmp))
		return true;

	build_evpn_type2_prefix(&p, &mac, &ip);
	dest = bgp_evpn_vni_ip_node_lookup(vpn->ip_table, &p, NULL);
	if (!dest)
		return false;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (bgp_evpn_is_path_local(bgp_evpn, pi) &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED)) {
			found = true;
			break;
		}
	}
	bgp_dest_unlock_node(dest);

	return found;
}

/*
 * This function is called for a bgp_nexthop_cache entry when the nexthop is
 * gateway IP overlay index.
 * This function returns true if the gateway IP is a known host, from a remote
 * or a local MAC/IP route, in the EVI the gateway IP is reachable through:
 * - nht resolved it over an L2VNI SVI: the EVI of that SVI;
 * - nht resolved it over the L3VNI SVI of the tenant VRF, i.e. with a
 *   symmetric IRB host route: any EVI of that VRF.
 */
bool bgp_evpn_is_gateway_ip_resolved(struct bgp_nexthop_cache *bnc)
{
	struct bgp *bgp_evpn = NULL;
	struct bgpevpn *vpn = NULL;
	struct listnode *node;
	struct ipaddr addr;
	struct prefix *p;

	if (!evpn_resolve_overlay_index())
		return false;

	if (!bnc->nexthop || bnc->nexthop->ifindex == 0)
		return false;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return false;

	memset(&addr, 0, sizeof(addr));

	p = &bnc->prefix;
	if (p->family == AF_INET) {
		SET_IPADDR_V4(&addr);
		memcpy(&addr.ipaddr_v4, &p->u.prefix4, sizeof(struct in_addr));
	} else if (p->family == AF_INET6) {
		SET_IPADDR_V6(&addr);
		memcpy(&addr.ipaddr_v6, &p->u.prefix6, sizeof(struct in6_addr));
	} else
		return false;

	/*
	 * Gateway IP is resolved by nht over SVI interface.
	 * Use this SVI to find corresponding EVI(L2 context)
	 */
	vpn = bgp_evpn_vni_svi_hash_lookup(bgp_evpn, bnc->nexthop->ifindex);
	if (vpn)
		return vpn->bgp_vrf == bnc->bgp &&
		       bgp_evpn_is_ip_known_in_vni(bgp_evpn, vpn, &addr);

	/*
	 * Gateway IP is resolved over the L3VNI SVI, with the host route of a
	 * remote MAC/IP route (symmetric IRB). Look for the host in the EVIs
	 * of the tenant VRF.
	 */
	if (bnc->bgp->l3vni_svi_ifindex == 0 ||
	    bnc->nexthop->ifindex != bnc->bgp->l3vni_svi_ifindex)
		return false;

	for (ALL_LIST_ELEMENTS_RO(bnc->bgp->l2vnis, node, vpn))
		if (bgp_evpn_is_ip_known_in_vni(bgp_evpn, vpn, &addr))
			return true;

	return false;
}

/* Find the gateway IP nexthop for an IP address in a tenant VRF */
static struct bgp_nexthop_cache *bgp_evpn_gateway_ip_bnc_find(struct bgp *bgp_vrf,
							      const struct ipaddr *addr)
{
	afi_t afi;
	struct prefix p;
	struct bgp_nexthop_cache *bnc;

	memset(&p, 0, sizeof(p));

	if (addr->ipa_type == IPADDR_V4) {
		afi = AFI_IP;
		p.family = AF_INET;
		memcpy(&(p.u.prefix4), &(addr->ipaddr_v4),
		       sizeof(struct in_addr));
		p.prefixlen = IPV4_MAX_BITLEN;
	} else if (addr->ipa_type == IPADDR_V6) {
		afi = AFI_IP6;
		p.family = AF_INET6;
		memcpy(&(p.u.prefix6), &(addr->ipaddr_v6),
		       sizeof(struct in6_addr));
		p.prefixlen = IPV6_MAX_BITLEN;
	} else
		return NULL;

	bnc = bnc_find(&bgp_vrf->nexthop_cache_table[afi], &p, 0, 0);
	if (!bnc || !bnc->is_evpn_gwip_nexthop)
		return NULL;

	return bnc;
}

/*
 * A MAC/IP route was added to or deleted from the EVI. If its IP is the
 * gateway IP of a nexthop that is L3 reachable, check again whether the
 * gateway IP is resolved: the IP may still (or now) be known from another
 * MAC/IP route, local or remote, or from another EVI.
 */
static void bgp_evpn_gateway_ip_reevaluate(struct bgpevpn *vpn, const struct prefix_evpn *evp)
{
	struct bgp_nexthop_cache *bnc;
	bool resolved;

	if (!evpn_resolve_overlay_index() || !vpn->bgp_vrf)
		return;

	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE || is_evpn_prefix_ipaddr_none(evp))
		return;

	bnc = bgp_evpn_gateway_ip_bnc_find(vpn->bgp_vrf, &evp->prefix.macip_addr.ip);
	if (!bnc)
		return;

	resolved = bgp_evpn_is_gateway_ip_resolved(bnc);

	if (resolved && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE)) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
		SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
	} else if (!resolved && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID)) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		SET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
	} else
		return;

	if (BGP_DEBUG(nht, NHT))
		zlog_debug("%s(%u): vni %u mac/ip change, NH %pFX %s", vpn->bgp_vrf->name_pretty,
			   vpn->tenant_vrf_id, vpn->vni, &bnc->prefix,
			   resolved ? "resolved" : "unresolved");

	SET_FLAG(bnc->change_flags, BGP_NEXTHOP_MACIP_CHANGED);
	evaluate_paths(bnc);
}

/*
 * Check if the IP is a known host in an EVI of the tenant VRF other than
 * exclude. That is enough to resolve a gateway IP reached over the L3VNI SVI,
 * see bgp_evpn_is_gateway_ip_resolved().
 */
static bool bgp_evpn_ip_known_in_other_evi(struct bgp *bgp_vrf, const struct ipaddr *addr,
					   const struct bgpevpn *exclude)
{
	struct bgp *bgp_evpn;
	struct bgpevpn *vpn;
	struct listnode *node;

	bgp_evpn = bgp_get_evpn();
	if (!bgp_evpn)
		return false;

	for (ALL_LIST_ELEMENTS_RO(bgp_vrf->l2vnis, node, vpn))
		if (vpn != exclude && bgp_evpn_is_ip_known_in_vni(bgp_evpn, vpn, addr))
			return true;

	return false;
}

/*
 * Resolve/Unresolve nexthops when the SVI or the tenant VRF of the EVI
 * changes, or when the EVI goes away. With force, unresolve even a gateway IP
 * that another EVI still knows, for when gateway IP resolution is turned off.
 */
static void bgp_evpn_remote_ip_process_nexthops(struct bgpevpn *vpn, struct ipaddr *addr,
						bool resolve, bool force)
{
	struct bgp_nexthop_cache *bnc;

	if (!vpn->bgp_vrf || vpn->svi_ifindex == 0)
		return;

	bnc = bgp_evpn_gateway_ip_bnc_find(vpn->bgp_vrf, addr);
	if (!bnc)
		return;

	/*
	 * The gateway IP is reachable through the SVI of this EVI, or through
	 * the L3VNI SVI with the host route of a MAC/IP route of this EVI.
	 */
	if (!bnc->nexthop || (bnc->nexthop->ifindex != vpn->svi_ifindex &&
			      (vpn->bgp_vrf->l3vni_svi_ifindex == 0 ||
			       bnc->nexthop->ifindex != vpn->bgp_vrf->l3vni_svi_ifindex)))
		return;

	/*
	 * Over the L3VNI SVI, a MAC/IP route in any EVI of the VRF resolves the
	 * gateway IP: keep it while another EVI still knows the IP.
	 */
	if (!resolve && !force && bnc->nexthop->ifindex != vpn->svi_ifindex &&
	    bgp_evpn_ip_known_in_other_evi(vpn->bgp_vrf, addr, vpn))
		return;

	if (BGP_DEBUG(nht, NHT))
		zlog_debug("%s(%u): vni %u mac/ip %s for NH %pFX",
			   vpn->bgp_vrf->name_pretty, vpn->tenant_vrf_id,
			   vpn->vni, (resolve ? "add" : "delete"),
			   &bnc->prefix);

	/*
	 * MAC/IP route or SVI or tenant vrf being added to EVI.
	 * Set nexthop as valid only if it is already L3 reachable
	 */
	if (resolve && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE)) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
		SET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_MACIP_CHANGED);
		evaluate_paths(bnc);
	}

	 /* MAC/IP route or SVI or tenant vrf being deleted from EVI */
	if (!resolve && CHECK_FLAG(bnc->flags, BGP_NEXTHOP_VALID)) {
		UNSET_FLAG(bnc->flags, BGP_NEXTHOP_VALID);
		SET_FLAG(bnc->flags, BGP_NEXTHOP_EVPN_INCOMPLETE);
		SET_FLAG(bnc->change_flags, BGP_NEXTHOP_MACIP_CHANGED);
		evaluate_paths(bnc);
	}
}

void bgp_evpn_handle_resolve_overlay_index_set(struct hash_bucket *bucket,
					       void *arg)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;
	const struct prefix_evpn *evp;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;

	bgp_evpn_remote_ip_hash_init(vpn);

	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			bgp_evpn_remote_ip_hash_add(vpn, pi);

		/* The gateway IP may be known from a local MAC/IP route */
		evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		bgp_evpn_gateway_ip_reevaluate(vpn, evp);
	}
}

void bgp_evpn_handle_resolve_overlay_index_unset(struct hash_bucket *bucket,
						 void *arg)
{
	struct bgpevpn *vpn = (struct bgpevpn *)bucket->data;
	const struct prefix_evpn *evp;
	struct bgp_dest *dest;
	struct ipaddr ip;

	bgp_evpn_remote_ip_hash_destroy(vpn, true);

	/* Unresolve the gateway IPs known from local MAC/IP routes too */
	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest)) {
		evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE ||
		    is_evpn_prefix_ipaddr_none(evp))
			continue;

		ip = evp->prefix.macip_addr.ip;
		bgp_evpn_remote_ip_process_nexthops(vpn, &ip, false, true);
	}
}

/*
 * Helper function for getting the correct label index for l3vni.
 *
 * Returns the label with the l3vni of the path's label stack.
 *
 * L3vni is always last label. Type5 will only
 * have one label, Type2 will have two.
 *
 */
mpls_label_t *bgp_evpn_path_info_labels_get_l3vni(mpls_label_t *labels,
						  uint8_t num_labels)
{
	if (!labels)
		return NULL;

	if (!num_labels)
		return NULL;

	return &labels[num_labels - 1];
}

/*
 * Returns the l3vni of the path converted from the label stack.
 */
vni_t bgp_evpn_path_info_get_l3vni(const struct bgp_path_info *pi)
{
	if (!BGP_PATH_INFO_NUM_LABELS(pi))
		return 0;

	return label2vni(
		bgp_evpn_path_info_labels_get_l3vni(pi->extra->labels->label,
						    pi->extra->labels
							    ->num_labels));
}

/*
 * Returns true if the l3vni of any of this path doesn't match vrf's l3vni.
 */
bool bgp_evpn_path_is_dvni(const struct bgp *bgp_vrf, const struct bgp_path_info *pi)
{
	vni_t vni = 0;

	vni = bgp_evpn_path_info_get_l3vni(pi);

	if ((vni > 0) && (vni != bgp_vrf->l3vni))
		return true;

	return false;
}

/*
 * Returns true if the l3vni of any of the mpath's doesn't match vrf's l3vni.
 */
bool bgp_evpn_mpath_has_dvni(const struct bgp *bgp_vrf,
			     struct bgp_path_info *mpinfo)
{
	for (; mpinfo; mpinfo = bgp_path_info_mpath_next(mpinfo)) {
		if (bgp_evpn_path_is_dvni(bgp_vrf, mpinfo))
			return true;
	}

	return false;
}


/*
 * The system IP is only usable as a nexthop if it is set and belongs to the
 * same family as the VTEP-IP it replaces. struct ipaddr is a union, taking
 * the address of the other family would advertise the bytes of whatever is
 * stored in it, padded with zeroes.
 */
static bool bgp_evpn_pip_ip_usable(struct bgp *bgp_vrf, const struct ipaddr *vtep_ip)
{
	struct ipaddr *pip_ip = &bgp_vrf->evpn_info->pip_ip;

	if (pip_ip->ipa_type != vtep_ip->ipa_type)
		return false;

	return !ipaddr_is_zero(pip_ip);
}

/*
 * From tenant vrf instance's L3VNI source VTEP_IP fill V4 or V6
 * version of attr's nexthop field from PIP.
 */
void bgp_evpn_fill_rmac_nh_to_attr(struct bgp *bgp_vrf, struct attr *attr, struct prefix_evpn *evp,
				   struct ipaddr *vtep_ip)
{
	bool use_pip;

	if (!bgp_vrf || !attr)
		return;

	use_pip = bgp_vrf->evpn_info->advertise_pip && bgp_vrf->evpn_info->is_anycast_mac;

	/* The system IP is derived from the L3VNI tunnel source, it is not
	 * available before zebra has announced the L3VNI. Both the RMAC and
	 * the nexthop have to fall back to the anycast values then, remote
	 * VTEPs use the pair to encapsulate towards this VTEP.
	 */
	if (use_pip && !bgp_evpn_pip_ip_usable(bgp_vrf, &bgp_vrf->originator_ip)) {
		if (bgp_debug_zebra(NULL))
			zlog_debug("VRF %s evp %pFX advertise-pip primary ip %pIA does not match VTEP-IP %pIA, using the anycast IP",
				   vrf_id_to_name(bgp_vrf->vrf_id), evp,
				   &bgp_vrf->evpn_info->pip_ip, &bgp_vrf->originator_ip);
		use_pip = false;
	}

	/* Advertise Primary IP (PIP) is enabled, send individual
	 * IP (default instance router-id) as nexthop.
	 * PIP is disabled or vrr interface is not present
	 * use anycast-IP as nexthop and anycast RMAC.
	 */
	if (!use_pip) {
		struct ipaddr originator = bgp_vrf->originator_ip;

		/*
		 * bgp_vrf->originator_ip is only ever populated from zebra's
		 * VXLAN L3VNI notification (ZEBRA_L3VNI_ADD), which a pure-SRv6
		 * VRF never receives, so it stays unset forever. Fall back to a
		 * local IPv6 BGP session address (same pattern used for SRv6
		 * L2VNI EVPN routes) rather than advertise an all-zero nexthop,
		 * which would violate RFC 9136 3.2 (BGP MUST NOT install an
		 * RT-5 whose next hop has no underlay route).
		 */
		if (ipaddr_is_zero(&originator) && is_srv6_vrf_live(bgp_vrf))
			bgp_evpn_srv6_local_originator(bgp_get_evpn(), &originator);

		bgp_attr_set_rmac(attr, &bgp_vrf->rmac);
		if (IS_IPADDR_V4(&originator)) {
			attr->nexthop = originator.ipaddr_v4;
			attr->mp_nexthop_global_in = originator.ipaddr_v4;
			attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
			bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);
		} else {
			IPV6_ADDR_COPY(&attr->mp_nexthop_global, &originator.ipaddr_v6);
			attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
		}
		if (vtep_ip)
			*vtep_ip = originator;
	} else {
		/* copy sys rmac and the system IP of the VTEP-IP family */
		bgp_attr_set_rmac(attr, &bgp_vrf->evpn_info->pip_rmac);
		bgp_evpn_vtep_ip_to_attr_nh(&bgp_vrf->evpn_info->pip_ip, attr);
		if (vtep_ip)
			*vtep_ip = bgp_vrf->evpn_info->pip_ip;
	}
}

/* Upon aggregate set trigger unimport suppressed routes
 * from EVPN
 */
void bgp_aggr_supp_withdraw_from_evpn(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_dest *agg_dest, *dest, *top;
	const struct prefix *aggr_p;
	struct bgp_aggregate *bgp_aggregate;
	struct bgp_table *table;
	struct bgp_path_info *pi;
	uint32_t addpath_id;

	if (!bgp_get_evpn() || !(advertise_type5_routes_bestpath(bgp, afi, safi) ||
				 advertise_type5_routes_multipath(bgp, afi, safi)))
		return;

	/* Aggregate-address table walk. */
	table = bgp->rib[afi][safi];
	for (agg_dest = bgp_table_top(bgp->aggregate[afi][safi]); agg_dest;
	     agg_dest = bgp_route_next(agg_dest)) {
		bgp_aggregate = bgp_dest_get_bgp_aggregate_info(agg_dest);

		if (bgp_aggregate == NULL)
			continue;

		aggr_p = bgp_dest_get_prefix(agg_dest);

		/* Look all nodes below the aggregate prefix in
		 * global AFI/SAFI table (IPv4/IPv6).
		 * Trigger withdrawal (this will be Type-5 routes only)
		 * from EVPN Global table.
		 */
		top = bgp_node_get(table, aggr_p);
		for (dest = bgp_node_get(table, aggr_p); dest;
		     dest = bgp_route_next_until(dest, top)) {
			const struct prefix *dest_p = bgp_dest_get_prefix(dest);

			if (dest_p->prefixlen <= aggr_p->prefixlen)
				continue;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next) {
				if (pi->sub_type == BGP_ROUTE_AGGREGATE)
					continue;

				/* Only Suppressed route remove from EVPN */
				if (!bgp_path_suppressed(pi))
					continue;

				if (BGP_DEBUG(zebra, ZEBRA))
					zlog_debug("%s aggregated %pFX remove suppressed route %pFX",
						   __func__, aggr_p, dest_p);

				if (!is_route_injectable_into_evpn_non_supp(bgp, afi, safi, pi))
					continue;

				addpath_id = bgp_evpn_addpath_id_for_path(bgp, pi, afi);
				bgp_evpn_withdraw_type5_route(bgp, NULL, dest_p, afi, safi,
							      addpath_id);
			}
		}
		bgp_dest_unlock_node(top);
	}
}

static uint32_t bgp_evpn_addpath_id_for_path(const struct bgp *bgp, const struct bgp_path_info *pi,
					     afi_t afi)
{
	if (!bgp || !pi)
		return 0;
	if (afi != AFI_IP && afi != AFI_IP6)
		return 0;
	if (!advertise_type5_routes_multipath(bgp, afi, SAFI_UNICAST))
		return 0;

	return pi->tx_addpath.addpath_tx_id[BGP_ADDPATH_ALL];
}
