// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP VTY interface.
 * Copyright (C) 1996, 97, 98, 99, 2000 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGP_VTY_H
#define _QUAGGA_BGP_VTY_H

#include "bgpd/bgpd.h"
#include "stream.h"
struct bgp;

FRR_CFG_DEFAULT_ULONG(BGP_KEEPALIVE,
	{ .val_ulong = 3, .match_profile = "datacenter", },
	{ .val_ulong = BGP_DEFAULT_KEEPALIVE },
);
FRR_CFG_DEFAULT_ULONG(BGP_HOLDTIME,
	{ .val_ulong = 9, .match_profile = "datacenter", },
	{ .val_ulong = BGP_DEFAULT_HOLDTIME },
);
FRR_CFG_DEFAULT_ULONG(BGP_CONNECT_RETRY,
	{ .val_ulong = 10, .match_profile = "datacenter", },
	{ .val_ulong = BGP_DEFAULT_CONNECT_RETRY },
);

#define BGP_INSTANCE_HELP_STR "BGP view\nBGP VRF\nView/VRF name\n"
#define BGP_INSTANCE_ALL_HELP_STR "BGP view\nBGP VRF\nAll Views/VRFs\n"

#define BGP_AFI_CMD_STR         "<ipv4|ipv6>"
#define BGP_AFI_HELP_STR BGP_AF_STR BGP_AF_STR
#define BGP_SAFI_CMD_STR        "<unicast|multicast|vpn>"
#define BGP_SAFI_HELP_STR                                                      \
	BGP_AF_MODIFIER_STR BGP_AF_MODIFIER_STR BGP_AF_MODIFIER_STR
#define BGP_AFI_SAFI_CMD_STR    BGP_AFI_CMD_STR" "BGP_SAFI_CMD_STR
#define BGP_AFI_SAFI_HELP_STR   BGP_AFI_HELP_STR BGP_SAFI_HELP_STR

#define BGP_SAFI_WITH_LABEL_CMD_STR                                                                \
	"<unicast|multicast|vpn|labeled-unicast|flowspec|unreachability>"
#define BGP_SAFI_WITH_LABEL_HELP_STR                                                               \
	BGP_AF_MODIFIER_STR BGP_AF_MODIFIER_STR BGP_AF_MODIFIER_STR BGP_AF_MODIFIER_STR            \
		BGP_AF_MODIFIER_STR BGP_AF_MODIFIER_STR

#define BGP_SELF_ORIG_CMD_STR       "self-originate"
#define BGP_SELF_ORIG_HELP_STR      "Display only self-originated routes\n"

#define SHOW_GR_HEADER \
	"Codes: GR - Graceful Restart," \
	" * -  Inheriting Global GR Config,\n" \
	"       Restart - GR Mode-Restarting," \
	" Helper - GR Mode-Helper,\n" \
	"       Disable - GR Mode-Disable.\n\n"

#define BGP_SHOW_SUMMARY_HEADER_ALL                                            \
	"V         AS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc\n"
#define BGP_SHOW_SUMMARY_HEADER_ALL_WIDE                                       \
	"V         AS    LocalAS   MsgRcvd   MsgSent   TblVer  InQ OutQ  Up/Down State/PfxRcd   PfxSnt Desc\n"
#define BGP_SHOW_SUMMARY_HEADER_FAILED "EstdCnt DropCnt ResetTime Reason\n"

#define BGP_SHOW_NEIGHBORS_BRIEF_HEADER                                                           \
	"\nNeighbor                AS   MsgRcvd   MsgSent  ResetTime        State         Afi/Safi    PfxRcd    PfxSnt\n"

#define BGP_SHOW_PEER_GR_CAPABILITY(vty, p, json)                                                 \
	do {                                                                                      \
		bgp_show_neighbor_graceful_restart_local_mode(vty, p, json);                      \
		bgp_show_neighbor_graceful_restart_remote_mode(vty, p, json);                     \
		bgp_show_neighnor_graceful_restart_flags(vty, p, json);                           \
		bgp_show_neighbor_graceful_restart_time(vty, p, json);                            \
		bgp_show_peer_gr_info_afi_safi(vty, p, use_json, json);                           \
	} while (0)

#define VTY_BGP_GR_DEFINE_LOOP_VARIABLE                                        \
	struct peer *peer_loop = NULL;                                         \
	struct listnode *node = NULL;                                          \
	struct listnode *nnode = NULL;                                         \
	bool gr_router_detected = false

#define VTY_BGP_GR_ROUTER_DETECT(_bgp, _peer, _peer_list)                      \
	do {                                                                   \
		for (ALL_LIST_ELEMENTS(_peer_list, node, nnode, peer_loop)) {  \
			if (CHECK_FLAG(peer_loop->flags,                       \
				       PEER_FLAG_GRACEFUL_RESTART))            \
				gr_router_detected = true;                     \
		}                                                              \
	} while (0)


#define VTY_SEND_BGP_GR_CAPABILITY_TO_ZEBRA(_bgp, _ret)                        \
	do {                                                                   \
		if (gr_router_detected                                         \
		    && _bgp->present_zebra_gr_state == ZEBRA_GR_DISABLE) {     \
			if (bgp_zebra_send_capabilities(_bgp, false))          \
				_ret = BGP_ERR_INVALID_VALUE;                  \
		} else if (!gr_router_detected                                 \
			   && _bgp->present_zebra_gr_state                     \
				      == ZEBRA_GR_ENABLE) {                    \
			if (bgp_zebra_send_capabilities(_bgp, true))           \
				_ret = BGP_ERR_INVALID_VALUE;                  \
		}                                                              \
	} while (0)

#define VTY_BGP_GR_ROUTER_DETECT_AND_SEND_CAPABILITY_TO_ZEBRA(_bgp,             \
							      _peer_list, _ret) \
	do {                                                                    \
		struct peer *peer_loop;                                         \
		bool gr_router_detected = false;                                \
		struct listnode *node = { 0 };                                  \
		struct listnode *nnode = { 0 };                                 \
		for (ALL_LIST_ELEMENTS(_peer_list, node, nnode, peer_loop)) {   \
			if (CHECK_FLAG(peer_loop->flags,                        \
				       PEER_FLAG_GRACEFUL_RESTART))             \
				gr_router_detected = true;                      \
		}                                                               \
		if (gr_router_detected &&                                       \
		    _bgp->present_zebra_gr_state == ZEBRA_GR_DISABLE) {         \
			if (bgp_zebra_send_capabilities(_bgp, false))           \
				_ret = BGP_ERR_INVALID_VALUE;                   \
		} else if (!gr_router_detected &&                               \
			   _bgp->present_zebra_gr_state == ZEBRA_GR_ENABLE) {   \
			if (bgp_zebra_send_capabilities(_bgp, true))            \
				_ret = BGP_ERR_INVALID_VALUE;                   \
		}                                                               \
	} while (0)


#define PRINT_EOR(_eor_flag)                                                   \
	do {                                                                   \
		if (eor_flag)                                                  \
			vty_out(vty, "Yes\n");                                 \
		else                                                           \
			vty_out(vty, "No\n");                                  \
	} while (0)

#define PRINT_EOR_JSON(_eor_flag)                                              \
	do {                                                                   \
		if (eor_flag)                                                  \
			json_object_boolean_true_add(                          \
				json_endofrib_status,                          \
				"endOfRibSentAfterUpdate");                    \
		else                                                           \
			json_object_boolean_false_add(                         \
				json_endofrib_status,                          \
				"endOfRibSentAfterUpdate");                    \
	} while (0)

extern void bgp_clear_soft_in(struct bgp *bgp, afi_t afi, safi_t safi);

/* Peer show flags */
/* Value of 0 means show all information */
#define VTY_BGP_PEER_SHOW_GR_INFO (1 << 0)
/* Value of 2 means - show brief info for neighbors */
#define VTY_BGP_PEER_SHOW_BRIEF_INFO (1 << 1)
/* Value of 4 means - list brief info for established neighbors */
#define VTY_BGP_PEER_SHOW_STATE_ESTABLISHED_INFO (1 << 2)
/* Value of 8 means - list brief info for not-established neighbors */
#define VTY_BGP_PEER_SHOW_STATE_FAILED_INFO (1 << 3)

#define BGP_ALLOWAS_IN_DEFAULT 3

extern void bgp_vty_init(void);
extern void community_alias_vty(void);
extern const char *get_afi_safi_str(afi_t afi, safi_t safi, bool for_json);
extern int bgp_get_vty(struct bgp **bgp, as_t *as, const char *name,
		       enum bgp_instance_type inst_type, const char *as_pretty,
		       enum asnotation_mode asnotation);
extern void bgp_config_write_update_delay(struct vty *vty, struct bgp *bgp);
extern void bgp_config_write_advertisement_delay(struct vty *vty, struct bgp *bgp);
extern void bgp_config_write_wpkt_quanta(struct vty *vty, struct bgp *bgp);
extern void bgp_config_write_rpkt_quanta(struct vty *vty, struct bgp *bgp);
extern void bgp_config_write_listen(struct vty *vty, struct bgp *bgp);
extern void bgp_config_write_coalesce_time(struct vty *vty, struct bgp *bgp);
extern int bgp_vty_return(struct vty *vty, enum bgp_create_error_code ret);
extern bool bgp_config_inprocess(void);
extern bool bgp_vpn_policy_import_allowas_in_configured(struct bgp *bgp, afi_t afi);
extern struct peer *peer_and_group_lookup_vty(struct vty *vty,
					      const char *peer_str);

extern afi_t bgp_vty_afi_from_str(const char *afi_str);

extern safi_t bgp_vty_safi_from_str(const char *safi_str);

extern int argv_find_and_parse_afi(struct cmd_token **argv, int argc,
				   int *index, afi_t *afi);

extern int argv_find_and_parse_safi(struct cmd_token **argv, int argc,
				    int *index, safi_t *safi);

extern int bgp_vty_find_and_parse_afi_safi_bgp(struct vty *vty,
					       struct cmd_token **argv,
					       int argc, int *idx, afi_t *afi,
					       safi_t *safi, struct bgp **bgp,
					       bool use_json);
int bgp_vty_find_and_parse_bgp(struct vty *vty, struct cmd_token **argv,
			       int argc, struct bgp **bgp, bool use_json);
extern int bgp_show_summary_vty(struct vty *vty, const char *name, afi_t afi,
				safi_t safi, const char *neighbor,
				enum peer_asn_type as_type, as_t as,
				uint16_t show_flags);
extern bool peergroup_flag_check(struct peer *peer, uint64_t flag);
extern bool peergroup_af_flag_check(struct peer *peer, afi_t afi, safi_t safi,
				    uint64_t flag);
extern void bgp_init_ipv6_nexthop_prefer_global(struct bgp *bgp);

extern int set_ecom_list(struct vty *vty, int argc, struct cmd_token **argv,
			 struct ecommunity **list, bool is_rt6);

/* EVPN-context SRv6 show helpers (used by `show bgp segment-routing srv6
 * evpn` in bgp_vty.c and by `show bgp l2vpn evpn srv6` in bgp_evpn_vty.c).
 */
struct srv6_locator;
extern bool bgp_has_srv6_evpn_state(const struct bgp *bgp);
extern void show_srv6_evpn_sid_row(struct vty *vty, const char *label, const struct in6_addr *sid,
				   const char *mode, const struct srv6_locator *locator,
				   const char *behavior, const char *oif_ifname,
				   struct json_object *json_row);
extern void show_srv6_evpn_render_class(struct vty *vty, const char *label,
					const struct in6_addr *sid, uint32_t idx,
					const struct in6_addr *explicit_sid,
					const struct srv6_locator *locator, bool is_auto,
					bool is_explicit, const char *behavior,
					const char *oif_ifname,
					struct json_object *json_row);
extern void bgp_show_srv6_evpn_instance(struct vty *vty, struct bgp *bgp,
					struct json_object *json);
extern void bgp_show_srv6_evpn(struct vty *vty, struct json_object *json);

#endif /* _QUAGGA_BGP_VTY_H */
