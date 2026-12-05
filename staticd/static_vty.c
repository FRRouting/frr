// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * STATICd - vty code
 * Copyright (C) 2018 Cumulus Networks, Inc.
 *               Donald Sharp
 */
#include <zebra.h>

#include "command.h"
#include "vty.h"
#include "vrf.h"
#include "prefix.h"
#include "nexthop.h"
#include "table.h"
#include "srcdest_table.h"
#include "mgmt_be_client.h"
#include "mpls.h"
#include "northbound.h"
#include "libfrr.h"
#include "routing_nb.h"
#include "northbound_cli.h"
#include "frrdistance.h"
#include "lib/json.h"

#include "static_vrf.h"
#include "static_vty.h"
#include "static_routes.h"
#include "static_debug.h"
#include "staticd/static_vty_clippy.c"
#include "static_nb.h"
#include "static_srv6.h"
#include "static_zebra.h"

#define STATICD_STR "Static route daemon\n"

/** All possible route parameters available in CLI. */
struct static_route_args {
	/** "no" command? */
	bool delete;
	/** Is VRF obtained from XPath? */
	bool xpath_vrf;

	bool onlink;
	afi_t afi;
	safi_t safi;

	const char *vrf;
	const char *nexthop_vrf;
	const char *prefix;
	const char *prefix_mask;
	const char *source;
	const char *gateway;
	const char *interface_name;
	const char *segs;
	const char *flag;
	const char *tag;
	const char *distance;
	const char *metric;
	const char *label;
	const char *table;
	const char *color;
	const char *weight;

	bool bfd;
	bool bfd_multi_hop;
	const char *bfd_source;
	const char *bfd_profile;

	const char *srv6_encap_behavior;
	const char *srv6_encap_source;
};

/*
 * Non-presence containers may be materialized without LYD_DEFAULT. Inspect
 * their children rather than relying on the container's flags. Explicit leaf
 * values, presence containers and list entries must keep their configuration.
 */
static bool static_subtree_is_implicit(const struct lyd_node *dnode)
{
	const struct lyd_node *child;

	switch (dnode->schema->nodetype) {
	case LYS_CONTAINER:
		if (CHECK_FLAG(dnode->schema->flags, LYS_PRESENCE))
			return false;

		LY_LIST_FOR (lyd_child(dnode), child)
			if (!static_subtree_is_implicit(child))
				return false;

		return true;
	case LYS_LEAF:
	case LYS_LEAFLIST:
		return CHECK_FLAG(dnode->flags, LYD_DEFAULT);
	default:
		return false;
	}
}

/*
 * Remove empty parents with the last path, including the protocol entry that
 * owns staticd's per-VRF tables. Check all siblings so SRv6 configuration and
 * other paths or routes are preserved, and never walk beyond this protocol.
 */
static const struct lyd_node *static_route_deletion_root(const struct lyd_node *dnode)
{
	const struct lyd_node *protocol;
	const struct lyd_node *node, *parent, *child;

	protocol = yang_dnode_get_parent(dnode, "control-plane-protocol");
	assert(protocol);

	for (node = dnode; node != protocol; node = parent) {
		parent = lyd_parent(node);
		if (parent->schema->nodetype == LYS_CONTAINER &&
		    CHECK_FLAG(parent->schema->flags, LYS_PRESENCE))
			break;

		LY_LIST_FOR (lyd_child(parent), child)
			if (child != node && !lysc_is_key(child->schema) &&
			    !static_subtree_is_implicit(child))
				break;
		if (child)
			break;
	}

	return node;
}

/* Reject invalid keywords interpreted as interface names */
static bool staticd_ifname_invalid(const char *ifname)
{
	const char *const *cp;
	static const char *const invalid_names[] = {
		"tag",
		"vrf",
		"label",
		"color",
		"table",
		"segments",
		"nexthop-vrf",
		NULL /*End sentinel*/
	};

	for (cp = invalid_names; cp != NULL && *cp != NULL; cp++)
		if (strmatch(*cp, ifname))
			return true;

	return false;
}

static int static_route_nb_run(struct vty *vty, struct static_route_args *args)
{
	int ret;
	struct prefix p, src;
	struct in_addr mask;
	enum static_nh_type type;
	const char *bh_type;
	char xpath_prefix[XPATH_MAXLEN];
	char xpath_nexthop[XPATH_MAXLEN];
	char xpath_mpls[XPATH_MAXLEN];
	char xpath_label[XPATH_MAXLEN];
	char xpath_segs[XPATH_MAXLEN];
	char xpath_seg[XPATH_MAXLEN];
	char xpath_srv6_encap_behavior[XPATH_MAXLEN];
	char xpath_srv6_encap_source[XPATH_MAXLEN];
	char ab_xpath[XPATH_MAXLEN];
	char buf_prefix[PREFIX_STRLEN];
	char buf_src_prefix[PREFIX_STRLEN] = "::/0";
	char buf_nh_type[PREFIX_STRLEN] = {};
	char buf_distance[PREFIX_STRLEN];
	char buf_tag[PREFIX_STRLEN];
	char buf_metric[PREFIX_STRLEN];
	uint8_t label_stack_id = 0;
	uint8_t segs_stack_id = 0;
	char *orig_label = NULL, *orig_seg = NULL;
	const char *buf_gate_str;
	struct ipaddr gate_ip;
	uint8_t distance = ZEBRA_STATIC_DISTANCE_DEFAULT;
	route_tag_t tag = 0;
	uint32_t metric = 0;
	uint32_t table_id = 0;
	const struct lyd_node *dnode;
	const struct lyd_node *vrf_dnode;
	const char *srv6_encap_behavior = "ietf-srv6-types:H.Encaps";

	if (args->xpath_vrf) {
		vrf_dnode = yang_dnode_get(vty->candidate_config->dnode,
					   VTY_CURR_XPATH);
		if (vrf_dnode == NULL) {
			vty_out(vty,
				"%% Failed to get vrf dnode in candidate db\n");
			return CMD_WARNING_CONFIG_FAILED;
		}

		args->vrf = yang_dnode_get_string(vrf_dnode, "name");
	} else {
		if (args->vrf == NULL)
			args->vrf = VRF_DEFAULT_NAME;
	}
	if (args->nexthop_vrf == NULL)
		args->nexthop_vrf = args->vrf;

	/* Interface token validation */
	if (args->interface_name) {
		if (strcasecmp(args->interface_name, "Null0") == 0) {
			args->flag = "Null0";
			args->interface_name = NULL;
		} else if (staticd_ifname_invalid(args->interface_name)) {
			/* Check for prohibited keywords as ifname */
			vty_out(vty, "%% Invalid interface name %s\n",
				args->interface_name);
			return CMD_WARNING_CONFIG_FAILED;
		}
	}

	assert(!!str2prefix(args->prefix, &p));
	src = (struct prefix){ .family = p.family, .prefixlen = 0 };

	switch (args->afi) {
	case AFI_IP:
		/* Cisco like mask notation. */
		if (args->prefix_mask) {
			assert(inet_pton(AF_INET, args->prefix_mask, &mask) ==
			       1);
			p.prefixlen = ip_masklen(mask);
		}
		break;
	case AFI_IP6:
		/* srcdest routing */
		if (args->source)
			assert(!!str2prefix(args->source, &src));
		break;
	case AFI_L2VPN:
	case AFI_BGP_LS:
	case AFI_UNSPEC:
	case AFI_MAX:
		break;
	}

	/* Apply mask for given prefix. */
	apply_mask(&p);
	prefix2str(&p, buf_prefix, sizeof(buf_prefix));

	if (args->bfd && args->gateway == NULL) {
		vty_out(vty, "%% Route monitoring requires a gateway\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (src.prefixlen)
		prefix2str(&src, buf_src_prefix, sizeof(buf_src_prefix));

	if (args->gateway) {
		buf_gate_str = args->gateway;
		if (str2ipaddr(args->gateway, &gate_ip) != 0) {
			vty_out(vty, "%% Invalid gateway address %s\n", args->gateway);
			return CMD_WARNING_CONFIG_FAILED;
		}
	} else
		buf_gate_str = "";

	if (args->gateway == NULL && args->interface_name == NULL)
		type = STATIC_BLACKHOLE;
	else if (args->gateway && args->interface_name) {
		if (gate_ip.ipa_type == IPADDR_V4)
			type = STATIC_IPV4_GATEWAY_IFNAME;
		else
			type = STATIC_IPV6_GATEWAY_IFNAME;
	} else if (args->interface_name)
		type = STATIC_IFNAME;
	else {
		if (gate_ip.ipa_type == IPADDR_V4)
			type = STATIC_IPV4_GATEWAY;
		else
			type = STATIC_IPV6_GATEWAY;
	}

	/* Administrative distance. */
	if (args->distance)
		distance = strtol(args->distance, NULL, 10);

	/* tag */
	if (args->tag)
		tag = strtoul(args->tag, NULL, 10);

	/* metric */
	if (args->metric)
		metric = strtoul(args->metric, NULL, 10);

	/* TableID */
	if (args->table)
		table_id = strtol(args->table, NULL, 10);

	static_get_nh_type(type, buf_nh_type, sizeof(buf_nh_type));
	if (!args->delete) {
		/* Each path-list entry represents one nexthop; build its xpath. */
		snprintf(xpath_prefix, sizeof(xpath_prefix), FRR_STATIC_ROUTE_INFO_KEY_XPATH,
			 "frr-staticd:staticd", "staticd", args->vrf, buf_prefix, buf_src_prefix,
			 yang_afi_safi_value2identity(args->afi, args->safi), table_id,
			 buf_nh_type, args->nexthop_vrf, buf_gate_str, args->interface_name);

		/*
		 * Only CREATE when the path-list entry is new; if it already
		 * exists the MODIFY operations below (distance, tag, metric)
		 * are sufficient — the respective _modify callbacks handle
		 * the data-plane update.
		 */
		dnode = yang_dnode_get(vty->candidate_config->dnode, xpath_prefix);
		if (!dnode)
			nb_cli_enqueue_change(vty, xpath_prefix, NB_OP_CREATE, NULL);

		/* Distance processing */
		strlcpy(ab_xpath, xpath_prefix, sizeof(ab_xpath));
		strlcat(ab_xpath, FRR_STATIC_ROUTE_PATH_DISTANCE_XPATH, sizeof(ab_xpath));
		snprintf(buf_distance, sizeof(buf_distance), "%u", distance);
		nb_cli_enqueue_change(vty, ab_xpath, NB_OP_MODIFY, buf_distance);

		/* Tag processing */
		snprintf(buf_tag, sizeof(buf_tag), "%u", tag);
		strlcpy(ab_xpath, xpath_prefix, sizeof(ab_xpath));
		strlcat(ab_xpath, FRR_STATIC_ROUTE_PATH_TAG_XPATH,
			sizeof(ab_xpath));
		nb_cli_enqueue_change(vty, ab_xpath, NB_OP_MODIFY, buf_tag);

		/* Metric processing */
		snprintf(buf_metric, sizeof(buf_metric), "%u", metric);
		strlcpy(ab_xpath, xpath_prefix, sizeof(ab_xpath));
		strlcat(ab_xpath, FRR_STATIC_ROUTE_PATH_METRIC_XPATH, sizeof(ab_xpath));
		nb_cli_enqueue_change(vty, ab_xpath, NB_OP_MODIFY, buf_metric);

		/* The path-list entry is the nexthop; xpath_nexthop == xpath_prefix. */
		strlcpy(xpath_nexthop, xpath_prefix, sizeof(xpath_nexthop));

		if (type == STATIC_BLACKHOLE) {
			strlcpy(ab_xpath, xpath_nexthop, sizeof(ab_xpath));
			strlcat(ab_xpath, FRR_STATIC_ROUTE_NH_BH_XPATH,
				sizeof(ab_xpath));

			/* Route flags */
			if (args->flag) {
				switch (args->flag[0]) {
				case 'r':
					bh_type = "reject";
					break;
				case 'b':
					bh_type = "unspec";
					break;
				case 'N':
					bh_type = "null";
					break;
				default:
					bh_type = NULL;
					break;
				}
				nb_cli_enqueue_change(vty, ab_xpath,
						      NB_OP_MODIFY, bh_type);
			} else {
				nb_cli_enqueue_change(vty, ab_xpath,
						      NB_OP_MODIFY, "null");
			}
		}
		if ((type == STATIC_IFNAME || type == STATIC_IPV4_GATEWAY ||
		     type == STATIC_IPV6_GATEWAY || type == STATIC_IPV4_GATEWAY_IFNAME ||
		     type == STATIC_IPV6_GATEWAY_IFNAME) &&
		    args->weight) {
			strlcpy(ab_xpath, xpath_nexthop, sizeof(ab_xpath));
			strlcat(ab_xpath, FRR_STATIC_ROUTE_NH_WEIGHT_XPATH, sizeof(ab_xpath));

			nb_cli_enqueue_change(vty, ab_xpath, NB_OP_MODIFY, args->weight);
		}
		if (type == STATIC_IPV4_GATEWAY_IFNAME
		    || type == STATIC_IPV6_GATEWAY_IFNAME) {
			strlcpy(ab_xpath, xpath_nexthop, sizeof(ab_xpath));
			strlcat(ab_xpath, FRR_STATIC_ROUTE_NH_ONLINK_XPATH,
				sizeof(ab_xpath));

			if (args->onlink)
				nb_cli_enqueue_change(vty, ab_xpath,
						      NB_OP_MODIFY, "true");
			else
				nb_cli_enqueue_change(vty, ab_xpath,
						      NB_OP_MODIFY, "false");
		}
		if (type == STATIC_IPV4_GATEWAY ||
		    type == STATIC_IPV6_GATEWAY ||
		    type == STATIC_IPV4_GATEWAY_IFNAME ||
		    type == STATIC_IPV6_GATEWAY_IFNAME) {
			strlcpy(ab_xpath, xpath_nexthop, sizeof(ab_xpath));
			strlcat(ab_xpath, FRR_STATIC_ROUTE_NH_COLOR_XPATH,
				sizeof(ab_xpath));
			if (args->color)
				nb_cli_enqueue_change(vty, ab_xpath,
						      NB_OP_MODIFY,
						      args->color);
		}
		if (args->label) {
			/* copy of label string (start) */
			char *ostr;
			/* pointer to next segment */
			char *nump;

			strlcpy(xpath_mpls, xpath_nexthop, sizeof(xpath_mpls));
			strlcat(xpath_mpls, FRR_STATIC_ROUTE_NH_LABEL_XPATH,
				sizeof(xpath_mpls));

			nb_cli_enqueue_change(vty, xpath_mpls, NB_OP_DESTROY,
					      NULL);

			orig_label = ostr = XSTRDUP(MTYPE_TMP, args->label);
			while ((nump = strsep(&ostr, "/")) != NULL) {
				snprintf(ab_xpath, sizeof(ab_xpath),
					 FRR_STATIC_ROUTE_NHLB_KEY_XPATH,
					 label_stack_id);
				strlcpy(xpath_label, xpath_mpls,
					sizeof(xpath_label));
				strlcat(xpath_label, ab_xpath,
					sizeof(xpath_label));
				nb_cli_enqueue_change(vty, xpath_label,
						      NB_OP_MODIFY, nump);
				label_stack_id++;
			}
		} else {
			strlcpy(xpath_mpls, xpath_nexthop, sizeof(xpath_mpls));
			strlcat(xpath_mpls, FRR_STATIC_ROUTE_NH_LABEL_XPATH,
				sizeof(xpath_mpls));
			nb_cli_enqueue_change(vty, xpath_mpls, NB_OP_DESTROY,
					      NULL);
		}
		if (args->segs) {
			/* copy of seg string (start) */
			char *ostr;
			/* pointer to next segment */
			char *nump;

			strlcpy(xpath_segs, xpath_nexthop, sizeof(xpath_segs));
			strlcat(xpath_segs, FRR_STATIC_ROUTE_NH_SRV6_SEGS_XPATH,
				sizeof(xpath_segs));

			nb_cli_enqueue_change(vty, xpath_segs, NB_OP_DESTROY,
					      NULL);

			orig_seg = ostr = XSTRDUP(MTYPE_TMP, args->segs);
			while ((nump = strsep(&ostr, "/")) != NULL) {
				snprintf(ab_xpath, sizeof(ab_xpath),
					 FRR_STATIC_ROUTE_NH_SRV6_KEY_SEG_XPATH,
					 segs_stack_id);
				strlcpy(xpath_seg, xpath_segs,
					sizeof(xpath_seg));
				strlcat(xpath_seg, ab_xpath, sizeof(xpath_seg));
				nb_cli_enqueue_change(vty, xpath_seg,
						      NB_OP_MODIFY, nump);
				segs_stack_id++;
			}

			strlcpy(xpath_srv6_encap_behavior, xpath_segs,
				sizeof(xpath_srv6_encap_behavior));
			strlcat(xpath_srv6_encap_behavior,
				FRR_STATIC_ROUTE_NH_SRV6_ENCAP_BEHAVIOR_XPATH,
				sizeof(xpath_srv6_encap_behavior));

			if (args->srv6_encap_behavior) {
				if (strmatch(args->srv6_encap_behavior, "H_Encaps")) {
					srv6_encap_behavior = "ietf-srv6-types:H.Encaps";
				} else if (strmatch(args->srv6_encap_behavior, "H_Encaps_Red")) {
					srv6_encap_behavior = "ietf-srv6-types:H.Encaps.Red";
				} else {
					vty_out(vty, "%% Unsupported encap behavior: %s\n",
						args->srv6_encap_behavior);
					return CMD_WARNING_CONFIG_FAILED;
				}
			}

			nb_cli_enqueue_change(vty, xpath_srv6_encap_behavior, NB_OP_MODIFY,
					      srv6_encap_behavior);

			strlcpy(xpath_srv6_encap_source, xpath_segs,
				sizeof(xpath_srv6_encap_source));
			strlcat(xpath_srv6_encap_source,
				FRR_STATIC_ROUTE_NH_SRV6_ENCAP_SOURCE_XPATH,
				sizeof(xpath_srv6_encap_source));

			if (args->srv6_encap_source) {
				nb_cli_enqueue_change(vty, xpath_srv6_encap_source, NB_OP_MODIFY,
						      args->srv6_encap_source);
			} else {
				nb_cli_enqueue_change(vty, xpath_srv6_encap_source, NB_OP_DESTROY,
						      NULL);
			}
		} else {
			strlcpy(xpath_segs, xpath_nexthop, sizeof(xpath_segs));
			strlcat(xpath_segs, FRR_STATIC_ROUTE_NH_SRV6_SEGS_XPATH,
				sizeof(xpath_segs));
			nb_cli_enqueue_change(vty, xpath_segs, NB_OP_DESTROY, NULL);
		}
		if (args->bfd) {
			char xpath_bfd[XPATH_MAXLEN];

			strlcpy(xpath_bfd, xpath_nexthop, sizeof(xpath_bfd));
			strlcat(xpath_bfd, "/frr-staticd:bfd-monitoring/source", sizeof(xpath_bfd));
			if (args->bfd_source) {
				nb_cli_enqueue_change(vty, xpath_bfd, NB_OP_MODIFY,
						      args->bfd_source);
			} else if (yang_dnode_get(vty->candidate_config->dnode, xpath_bfd)) {
				/*
				 * Explicitly destroy the source leaf when it is
				 * absent from the current command so that
				 * re-entering the route without "source X"
				 * triggers the bfd_source_destroy NB callback
				 * and the BFD session switches to auto-source.
				 */
				nb_cli_enqueue_change(vty, xpath_bfd, NB_OP_DESTROY, NULL);
			}

			strlcpy(xpath_bfd, xpath_nexthop, sizeof(xpath_bfd));
			strlcat(xpath_bfd, "/frr-staticd:bfd-monitoring/multi-hop",
				sizeof(xpath_bfd));
			nb_cli_enqueue_change(vty, xpath_bfd, NB_OP_MODIFY,
					      args->bfd_multi_hop ? "true" : "false");

			strlcpy(xpath_bfd, xpath_nexthop, sizeof(xpath_bfd));
			strlcat(xpath_bfd, "/frr-staticd:bfd-monitoring/profile",
				sizeof(xpath_bfd));
			if (args->bfd_profile) {
				nb_cli_enqueue_change(vty, xpath_bfd, NB_OP_MODIFY,
						      args->bfd_profile);
			} else if (yang_dnode_get(vty->candidate_config->dnode, xpath_bfd)) {
				nb_cli_enqueue_change(vty, xpath_bfd, NB_OP_DESTROY, NULL);
			}
		}

		ret = nb_cli_apply_changes(vty, "%s", xpath_prefix);

		if (orig_label)
			XFREE(MTYPE_TMP, orig_label);
		if (orig_seg)
			XFREE(MTYPE_TMP, orig_seg);
	} else {
		/* Delete the path-list entry identified by nexthop identity. */
		snprintf(ab_xpath, sizeof(ab_xpath), FRR_DEL_S_ROUTE_NH_KEY_XPATH,
			 "frr-staticd:staticd", "staticd", args->vrf, buf_prefix, buf_src_prefix,
			 yang_afi_safi_value2identity(args->afi, args->safi), table_id,
			 buf_nh_type, args->nexthop_vrf, buf_gate_str, args->interface_name);

		dnode = yang_dnode_get(vty->candidate_config->dnode, ab_xpath);
		if (!dnode) {
			vty_out(vty,
				"%% Refusing to remove a non-existent route\n");
			return CMD_SUCCESS;
		}

		if (args->flag) {
			enum blackhole_type bh_type_new;
			enum blackhole_type bh_type_exist = yang_dnode_get_enum(dnode, "bh-type");

			switch (args->flag[0]) {
			case 'r':
				bh_type_new = BLACKHOLE_REJECT;
				break;
			case 'b':
				bh_type_new = BLACKHOLE_UNSPEC;
				break;
			case 'N':
				bh_type_new = BLACKHOLE_NULL;
				break;
			default:
				bh_type_new = BLACKHOLE_UNSPEC;
				break;
			}

			if (bh_type_new != bh_type_exist) {
				vty_out(vty,
					"%% Refusing to remove a non-existent route (blackhole type mismatch)\n");
				return CMD_SUCCESS;
			}
		}

		dnode = static_route_deletion_root(dnode);
		assert(dnode);
		yang_dnode_get_path(dnode, ab_xpath, XPATH_MAXLEN);

		nb_cli_enqueue_change(vty, ab_xpath, NB_OP_DESTROY, NULL);
		ret = nb_cli_apply_changes(vty, "%s", ab_xpath);
	}

	return ret;
}

/* Static unicast routes for multicast RPF lookup. */
DEFPY_YANG (ip_mroute_dist,
       ip_mroute_dist_cmd,
       "[no] ip mroute A.B.C.D/M$prefix <A.B.C.D$gate|INTERFACE$ifname> [{"
       "(1-255)$distance"
       "|metric (0-4294967295)"
       "|bfd$bfd [{multi-hop$bfd_multi_hop|source A.B.C.D$bfd_source|profile BFDPROF$bfd_profile}]"
       "}]",
       NO_STR
       IP_STR
       "Configure static unicast route into MRIB for multicast RPF lookup\n"
       "IP destination prefix (e.g. 10.0.0.0/8)\n"
       "Nexthop address\n"
       "Nexthop interface name\n"
       "Distance\n"
       "Route metric\n"
       "Metric value\n"
       BFD_INTEGRATION_STR
       BFD_INTEGRATION_MULTI_HOP_STR
       BFD_INTEGRATION_SOURCE_STR
       BFD_INTEGRATION_SOURCEV4_STR
       BFD_PROFILE_STR
       BFD_PROFILE_NAME_STR)
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP,
		.safi = SAFI_MULTICAST,
		.prefix = prefix_str,
		.gateway = gate_str,
		.interface_name = ifname,
		.distance = distance_str,
		.metric = metric_str,
		.bfd = !!bfd,
		.bfd_multi_hop = !!bfd_multi_hop,
		.bfd_source = bfd_source_str,
		.bfd_profile = bfd_profile,
	};

	return static_route_nb_run(vty, &args);
}

/* Static route configuration.  */
DEFPY_YANG(ip_route_blackhole,
      ip_route_blackhole_cmd,
      "[no] ip route\
	<A.B.C.D/M$prefix|A.B.C.D$prefix A.B.C.D$mask>                        \
	<reject|blackhole>$flag                                               \
	[{                                                                    \
	  tag (1-4294967295)                                                  \
	  |(1-255)$distance                                                   \
	  |metric (0-4294967295)                                              \
	  |vrf NAME                                                           \
	  |label WORD                                                         \
          |table (1-4294967295)                                               \
          }]",
      NO_STR IP_STR
      "Establish static routes\n"
      "IP destination prefix (e.g. 10.0.0.0/8)\n"
      "IP destination prefix\n"
      "IP destination prefix mask\n"
      "Emit an ICMP unreachable when matched\n"
      "Silently discard pkts when matched\n"
      "Set tag for this route\n"
      "Tag value\n"
      "Distance value for this route\n"
      "Route metric\n"
      "Metric value\n"
      VRF_CMD_HELP_STR
      MPLS_LABEL_HELPSTR
      "Table to configure\n"
      "The table number to configure\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP,
		.safi = SAFI_UNICAST,
		.prefix = prefix,
		.prefix_mask = mask_str,
		.flag = flag,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.vrf = vrf,
	};

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ip_route_blackhole_vrf,
      ip_route_blackhole_vrf_cmd,
      "[no] ip route\
	<A.B.C.D/M$prefix|A.B.C.D$prefix A.B.C.D$mask>                        \
	<reject|blackhole>$flag                                               \
	[{                                                                    \
	  tag (1-4294967295)                                                  \
	  |(1-255)$distance                                                   \
	  |metric (0-4294967295)                                              \
	  |label WORD                                                         \
	  |table (1-4294967295)                                               \
          }]",
      NO_STR IP_STR
      "Establish static routes\n"
      "IP destination prefix (e.g. 10.0.0.0/8)\n"
      "IP destination prefix\n"
      "IP destination prefix mask\n"
      "Emit an ICMP unreachable when matched\n"
      "Silently discard pkts when matched\n"
      "Set tag for this route\n"
      "Tag value\n"
      "Distance value for this route\n"
      "Route metric\n"
      "Metric value\n"
      MPLS_LABEL_HELPSTR
      "Table to configure\n"
      "The table number to configure\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP,
		.safi = SAFI_UNICAST,
		.prefix = prefix,
		.prefix_mask = mask_str,
		.flag = flag,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.xpath_vrf = true,
	};

	/*
	 * Coverity is complaining that prefix could
	 * be dereferenced, but we know that prefix will
	 * valid.  Add an assert to make it happy
	 */
	assert(args.prefix);

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ip_route_address_interface,
      ip_route_address_interface_cmd,
      "[no] ip route\
	<A.B.C.D/M$prefix|A.B.C.D$prefix A.B.C.D$mask> \
	<A.B.C.D|X:X::X:X>$gate                        \
	<INTERFACE|Null0>$ifname                       \
	[{                                             \
	  tag (1-4294967295)                           \
	  |(1-255)$distance                            \
	  |metric (0-4294967295)                       \
	  |vrf NAME                                    \
	  |label WORD                                  \
	  |table (1-4294967295)                        \
	  |nexthop-vrf NAME                            \
	  |weight (1-65535)                            \
	  |onlink$onlink                               \
	  |color (1-4294967295)                        \
	  |bfd$bfd [{multi-hop$bfd_multi_hop|source A.B.C.D$bfd_source|profile BFDPROF$bfd_profile}] \
	  |segments WORD [encap-behavior <H_Encaps|H_Encaps_Red>$encap_behavior] [encap-source X:X::X:X$encap_source] \
          }]",
      NO_STR IP_STR
      "Establish static routes\n"
      "IP destination prefix (e.g. 10.0.0.0/8)\n"
      "IP destination prefix\n"
      "IP destination prefix mask\n"
      "IPv4 gateway address\n"
      "IPv6 gateway address\n"
      "IP gateway interface name\n"
      "Null interface\n"
      "Set tag for this route\n"
      "Tag value\n"
      "Distance value for this route\n"
      "Route metric\n"
      "Metric value\n"
      VRF_CMD_HELP_STR
      MPLS_LABEL_HELPSTR
      "Table to configure\n"
      "The table number to configure\n"
      VRF_CMD_HELP_STR
      "Set weight of nexthop\n"
      "Weight value\n"
      "Treat the nexthop as directly attached to the interface\n"
      "SR-TE color\n"
      "The SR-TE color to configure\n"
      BFD_INTEGRATION_STR
      BFD_INTEGRATION_MULTI_HOP_STR
      BFD_INTEGRATION_SOURCE_STR
      BFD_INTEGRATION_SOURCEV4_STR
      BFD_PROFILE_STR
      BFD_PROFILE_NAME_STR
      "Steer this route over an SRv6 SID list\n"
      "SRv6 SID list\n"
	  "Configure SRv6 encap mode\n"
	  "H.Encaps\n"
	  "H.Encaps.Red\n"
	  "Configure SRv6 encap source address\n"
	  "SRv6 encap source address\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP,
		.safi = SAFI_UNICAST,
		.prefix = prefix,
		.prefix_mask = mask_str,
		.gateway = gate_str,
		.interface_name = ifname,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.color = color_str,
		.onlink = !!onlink,
		.vrf = vrf,
		.nexthop_vrf = nexthop_vrf,
		.bfd = !!bfd,
		.bfd_multi_hop = !!bfd_multi_hop,
		.bfd_source = bfd_source_str,
		.bfd_profile = bfd_profile,
		.segs = segments,
		.srv6_encap_behavior = encap_behavior,
		.srv6_encap_source = encap_source_str,
		.weight = weight_str,
	};

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ip_route_address_interface_vrf,
      ip_route_address_interface_vrf_cmd,
      "[no] ip route\
	<A.B.C.D/M$prefix|A.B.C.D$prefix A.B.C.D$mask> \
	<A.B.C.D|X:X::X:X>$gate                        \
	<INTERFACE|Null0>$ifname                       \
	[{                                             \
	  tag (1-4294967295)                           \
	  |(1-255)$distance                            \
	  |metric (0-4294967295)                       \
	  |label WORD                                  \
	  |table (1-4294967295)                        \
	  |nexthop-vrf NAME                            \
	  |weight (1-65535)                            \
	  |onlink$onlink                               \
	  |color (1-4294967295)                        \
	  |bfd$bfd [{multi-hop$bfd_multi_hop|source A.B.C.D$bfd_source|profile BFDPROF$bfd_profile}] \
	  |segments WORD [encap-behavior <H_Encaps|H_Encaps_Red>$encap_behavior] [encap-source X:X::X:X$encap_source] \
	  }]",
      NO_STR IP_STR
      "Establish static routes\n"
      "IP destination prefix (e.g. 10.0.0.0/8)\n"
      "IP destination prefix\n"
      "IP destination prefix mask\n"
      "IPv4 gateway address\n"
      "IPv6 gateway address\n"
      "IP gateway interface name\n"
      "Null interface\n"
      "Set tag for this route\n"
      "Tag value\n"
      "Distance value for this route\n"
      "Route metric\n"
      "Metric value\n"
      MPLS_LABEL_HELPSTR
      "Table to configure\n"
      "The table number to configure\n"
      VRF_CMD_HELP_STR
      "Set weight of nexthop\n"
      "Weight value\n"
      "Treat the nexthop as directly attached to the interface\n"
      "SR-TE color\n"
      "The SR-TE color to configure\n"
      BFD_INTEGRATION_STR
      BFD_INTEGRATION_MULTI_HOP_STR
      BFD_INTEGRATION_SOURCE_STR
      BFD_INTEGRATION_SOURCEV4_STR
      BFD_PROFILE_STR
      BFD_PROFILE_NAME_STR
      "Steer this route over an SRv6 SID list\n"
      "SRv6 SID list\n"
	  "Configure SRv6 encap mode\n"
	  "H.Encaps\n"
	  "H.Encaps.Red\n"
	  "Configure SRv6 encap source address\n"
	  "SRv6 encap source address\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP,
		.safi = SAFI_UNICAST,
		.prefix = prefix,
		.prefix_mask = mask_str,
		.gateway = gate_str,
		.interface_name = ifname,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.color = color_str,
		.onlink = !!onlink,
		.xpath_vrf = true,
		.nexthop_vrf = nexthop_vrf,
		.bfd = !!bfd,
		.bfd_multi_hop = !!bfd_multi_hop,
		.bfd_source = bfd_source_str,
		.bfd_profile = bfd_profile,
		.segs = segments,
		.srv6_encap_behavior = encap_behavior,
		.srv6_encap_source = encap_source_str,
		.weight = weight_str,
	};

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ip_route,
      ip_route_cmd,
      "[no] ip route\
	<A.B.C.D/M$prefix|A.B.C.D$prefix A.B.C.D$mask>     \
	<<A.B.C.D|X:X::X:X>$gate|<INTERFACE|Null0>$ifname> \
	[{                                             	   \
	  tag (1-4294967295)                               \
	  |(1-255)$distance                                \
	  |metric (0-4294967295)                           \
	  |vrf NAME                                        \
	  |label WORD                                      \
	  |table (1-4294967295)                            \
	  |nexthop-vrf NAME                                \
	  |weight (1-65535)                                \
	  |color (1-4294967295)                            \
	  |bfd$bfd [{multi-hop$bfd_multi_hop|source A.B.C.D$bfd_source|profile BFDPROF$bfd_profile}] \
	  |segments WORD [encap-behavior <H_Encaps|H_Encaps_Red>$encap_behavior] [encap-source X:X::X:X$encap_source] \
          }]",
      NO_STR IP_STR
      "Establish static routes\n"
      "IP destination prefix (e.g. 10.0.0.0/8)\n"
      "IP destination prefix\n"
      "IP destination prefix mask\n"
      "IPv4 gateway address\n"
      "IPv6 gateway address\n"
      "IP gateway interface name\n"
      "Null interface\n"
      "Set tag for this route\n"
      "Tag value\n"
      "Distance value for this route\n"
      "Route metric\n"
      "Metric value\n"
      VRF_CMD_HELP_STR
      MPLS_LABEL_HELPSTR
      "Table to configure\n"
      "The table number to configure\n"
      VRF_CMD_HELP_STR
      "Set weight of nexthop\n"
      "Weight value\n"
      "SR-TE color\n"
      "The SR-TE color to configure\n"
      BFD_INTEGRATION_STR
      BFD_INTEGRATION_MULTI_HOP_STR
      BFD_INTEGRATION_SOURCE_STR
      BFD_INTEGRATION_SOURCEV4_STR
      BFD_PROFILE_STR
      BFD_PROFILE_NAME_STR
      "Steer this route over an SRv6 SID list\n"
      "SRv6 SID list\n"
	  "Configure SRv6 encap mode\n"
	  "H.Encaps\n"
	  "H.Encaps.Red\n"
	  "Configure SRv6 encap source address\n"
	  "SRv6 encap source address\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP,
		.safi = SAFI_UNICAST,
		.prefix = prefix,
		.prefix_mask = mask_str,
		.gateway = gate_str,
		.interface_name = ifname,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.color = color_str,
		.vrf = vrf,
		.nexthop_vrf = nexthop_vrf,
		.bfd = !!bfd,
		.bfd_multi_hop = !!bfd_multi_hop,
		.bfd_source = bfd_source_str,
		.bfd_profile = bfd_profile,
		.segs = segments,
		.srv6_encap_behavior = encap_behavior,
		.srv6_encap_source = encap_source_str,
		.weight = weight_str,
	};

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ip_route_vrf,
      ip_route_vrf_cmd,
      "[no] ip route\
	<A.B.C.D/M$prefix|A.B.C.D$prefix A.B.C.D$mask>     \
	<<A.B.C.D|X:X::X:X>$gate|<INTERFACE|Null0>$ifname> \
	[{                                                 \
	  tag (1-4294967295)                               \
	  |(1-255)$distance                                \
	  |metric (0-4294967295)                           \
	  |label WORD                                      \
	  |table (1-4294967295)                            \
	  |nexthop-vrf NAME                                \
	  |weight (1-65535)                                \
	  |color (1-4294967295)                            \
	  |bfd$bfd [{multi-hop$bfd_multi_hop|source A.B.C.D$bfd_source|profile BFDPROF$bfd_profile}] \
	  |segments WORD [encap-behavior <H_Encaps|H_Encaps_Red>$encap_behavior] [encap-source X:X::X:X$encap_source] \
          }]",
      NO_STR IP_STR
      "Establish static routes\n"
      "IP destination prefix (e.g. 10.0.0.0/8)\n"
      "IP destination prefix\n"
      "IP destination prefix mask\n"
      "IPv4 gateway address\n"
      "IPv6 gateway address\n"
      "IP gateway interface name\n"
      "Null interface\n"
      "Set tag for this route\n"
      "Tag value\n"
      "Distance value for this route\n"
      "Route metric\n"
      "Metric value\n"
      MPLS_LABEL_HELPSTR
      "Table to configure\n"
      "The table number to configure\n"
      VRF_CMD_HELP_STR
      "Set weight of nexthop\n"
      "Weight value\n"
      "SR-TE color\n"
      "The SR-TE color to configure\n"
      BFD_INTEGRATION_STR
      BFD_INTEGRATION_MULTI_HOP_STR
      BFD_INTEGRATION_SOURCE_STR
      BFD_INTEGRATION_SOURCEV4_STR
      BFD_PROFILE_STR
      BFD_PROFILE_NAME_STR
      "Steer this route over an SRv6 SID list\n"
      "SRv6 SID list\n"
	  "Configure SRv6 encap mode\n"
	  "H.Encaps\n"
	  "H.Encaps.Red\n"
	  "Configure SRv6 encap source address\n"
	  "SRv6 encap source address\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP,
		.safi = SAFI_UNICAST,
		.prefix = prefix,
		.prefix_mask = mask_str,
		.gateway = gate_str,
		.interface_name = ifname,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.color = color_str,
		.xpath_vrf = true,
		.nexthop_vrf = nexthop_vrf,
		.bfd = !!bfd,
		.bfd_multi_hop = !!bfd_multi_hop,
		.bfd_source = bfd_source_str,
		.bfd_profile = bfd_profile,
		.segs = segments,
		.srv6_encap_behavior = encap_behavior,
		.srv6_encap_source = encap_source_str,
		.weight = weight_str,
	};

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ipv6_route_blackhole,
      ipv6_route_blackhole_cmd,
      "[no] ipv6 route X:X::X:X/M$prefix [from X:X::X:X/M] \
          <reject|blackhole>$flag                          \
          [{                                               \
            tag (1-4294967295)                             \
            |(1-255)$distance                              \
            |metric (0-4294967295)                         \
            |vrf NAME                                      \
            |label WORD                                    \
            |table (1-4294967295)                          \
          }]",
      NO_STR
      IPV6_STR
      "Establish static routes\n"
      "IPv6 destination prefix (e.g. 3ffe:506::/32)\n"
      "IPv6 source-dest route\n"
      "IPv6 source prefix\n"
      "Emit an ICMP unreachable when matched\n"
      "Silently discard pkts when matched\n"
      "Set tag for this route\n"
      "Tag value\n"
      "Distance value for this prefix\n"
      "Route metric\n"
      "Metric value\n"
      VRF_CMD_HELP_STR
      MPLS_LABEL_HELPSTR
      "Table to configure\n"
      "The table number to configure\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP6,
		.safi = SAFI_UNICAST,
		.prefix = prefix_str,
		.source = from_str,
		.flag = flag,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.vrf = vrf,
	};

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ipv6_route_blackhole_vrf,
      ipv6_route_blackhole_vrf_cmd,
      "[no] ipv6 route X:X::X:X/M$prefix [from X:X::X:X/M] \
          <reject|blackhole>$flag                          \
          [{                                               \
            tag (1-4294967295)                             \
            |(1-255)$distance                              \
            |metric (0-4294967295)                         \
            |label WORD                                    \
            |table (1-4294967295)                          \
          }]",
      NO_STR
      IPV6_STR
      "Establish static routes\n"
      "IPv6 destination prefix (e.g. 3ffe:506::/32)\n"
      "IPv6 source-dest route\n"
      "IPv6 source prefix\n"
      "Emit an ICMP unreachable when matched\n"
      "Silently discard pkts when matched\n"
      "Set tag for this route\n"
      "Tag value\n"
      "Distance value for this prefix\n"
      "Route metric\n"
      "Metric value\n"
      MPLS_LABEL_HELPSTR
      "Table to configure\n"
      "The table number to configure\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP6,
		.safi = SAFI_UNICAST,
		.prefix = prefix_str,
		.source = from_str,
		.flag = flag,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.xpath_vrf = true,
	};

	/*
	 * Coverity is complaining that prefix could
	 * be dereferenced, but we know that prefix will
	 * valid.  Add an assert to make it happy
	 */
	assert(args.prefix);

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ipv6_route_address_interface, ipv6_route_address_interface_cmd,
	   "[no] ipv6 route X:X::X:X/M$prefix [from X:X::X:X/M] \
          X:X::X:X$gate                                    \
          <INTERFACE|Null0>$ifname                         \
          [{                                               \
            tag (1-4294967295)                             \
            |(1-255)$distance                              \
            |metric (0-4294967295)                         \
            |vrf NAME                                      \
            |label WORD                                    \
	    |table (1-4294967295)                          \
            |nexthop-vrf NAME                              \
	    |weight (1-65535)                              \
	    |onlink$onlink                                 \
	    |color (1-4294967295)                          \
	    |bfd$bfd [{multi-hop$bfd_multi_hop|source X:X::X:X$bfd_source|profile BFDPROF$bfd_profile}] \
		|segments WORD [encap-behavior <H_Encaps|H_Encaps_Red>$encap_behavior] [encap-source X:X::X:X$encap_source] \
          }]",
	   NO_STR IPV6_STR
	   "Establish static routes\n"
	   "IPv6 destination prefix (e.g. 3ffe:506::/32)\n"
	   "IPv6 source-dest route\n"
	   "IPv6 source prefix\n"
	   "IPv6 gateway address\n"
	   "IPv6 gateway interface name\n"
	   "Null interface\n"
	   "Set tag for this route\n"
	   "Tag value\n"
	   "Distance value for this prefix\n"
	   "Route metric\n"
	   "Metric value\n"
	   VRF_CMD_HELP_STR MPLS_LABEL_HELPSTR
	   "Table to configure\n"
	   "The table number to configure\n" VRF_CMD_HELP_STR
	   "Set weight of nexthop\n"
	   "Weight value\n"
	   "Treat the nexthop as directly attached to the interface\n"
	   "SR-TE color\n"
	   "The SR-TE color to configure\n" BFD_INTEGRATION_STR
		   BFD_INTEGRATION_MULTI_HOP_STR BFD_INTEGRATION_SOURCE_STR
			   BFD_INTEGRATION_SOURCEV4_STR BFD_PROFILE_STR
				   BFD_PROFILE_NAME_STR "Value of segs\n"
	   "Segs (SIDs)\n"
	  "Configure SRv6 encap mode\n"
	  "H.Encaps\n"
	  "H.Encaps.Red\n"
	  "Configure SRv6 encap source address\n"
	  "SRv6 encap source address\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP6,
		.safi = SAFI_UNICAST,
		.prefix = prefix_str,
		.source = from_str,
		.gateway = gate_str,
		.interface_name = ifname,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.color = color_str,
		.onlink = !!onlink,
		.vrf = vrf,
		.nexthop_vrf = nexthop_vrf,
		.bfd = !!bfd,
		.bfd_multi_hop = !!bfd_multi_hop,
		.bfd_source = bfd_source_str,
		.bfd_profile = bfd_profile,
		.segs = segments,
		.srv6_encap_behavior = encap_behavior,
		.srv6_encap_source = encap_source_str,
		.weight = weight_str,
	};

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ipv6_route_address_interface_vrf,
	   ipv6_route_address_interface_vrf_cmd,
	   "[no] ipv6 route X:X::X:X/M$prefix [from X:X::X:X/M] \
          X:X::X:X$gate                                    \
          <INTERFACE|Null0>$ifname                         \
          [{                                               \
            tag (1-4294967295)                             \
            |(1-255)$distance                              \
            |metric (0-4294967295)                         \
            |label WORD                                    \
	    |table (1-4294967295)                          \
            |nexthop-vrf NAME                              \
	    |weight (1-65535)                              \
	    |onlink$onlink                                 \
	    |color (1-4294967295)                          \
	    |bfd$bfd [{multi-hop$bfd_multi_hop|source X:X::X:X$bfd_source|profile BFDPROF$bfd_profile}] \
		|segments WORD [encap-behavior <H_Encaps|H_Encaps_Red>$encap_behavior] [encap-source X:X::X:X$encap_source] \
          }]",
	   NO_STR IPV6_STR
	   "Establish static routes\n"
	   "IPv6 destination prefix (e.g. 3ffe:506::/32)\n"
	   "IPv6 source-dest route\n"
	   "IPv6 source prefix\n"
	   "IPv6 gateway address\n"
	   "IPv6 gateway interface name\n"
	   "Null interface\n"
	   "Set tag for this route\n"
	   "Tag value\n"
	   "Distance value for this prefix\n"
	   "Route metric\n"
	   "Metric value\n"
	   MPLS_LABEL_HELPSTR
	   "Table to configure\n"
	   "The table number to configure\n" VRF_CMD_HELP_STR
	   "Set weight of nexthop\n"
	   "Weight value\n"
	   "Treat the nexthop as directly attached to the interface\n"
	   "SR-TE color\n"
	   "The SR-TE color to configure\n" BFD_INTEGRATION_STR
		   BFD_INTEGRATION_MULTI_HOP_STR BFD_INTEGRATION_SOURCE_STR
			   BFD_INTEGRATION_SOURCEV4_STR BFD_PROFILE_STR
				   BFD_PROFILE_NAME_STR "Value of segs\n"
	   "Segs (SIDs)\n"
	  "Configure SRv6 encap mode\n"
	  "H.Encaps\n"
	  "H.Encaps.Red\n"
	  "Configure SRv6 encap source address\n"
	  "SRv6 encap source address\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP6,
		.safi = SAFI_UNICAST,
		.prefix = prefix_str,
		.source = from_str,
		.gateway = gate_str,
		.interface_name = ifname,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.color = color_str,
		.onlink = !!onlink,
		.xpath_vrf = true,
		.nexthop_vrf = nexthop_vrf,
		.bfd = !!bfd,
		.bfd_multi_hop = !!bfd_multi_hop,
		.bfd_source = bfd_source_str,
		.bfd_profile = bfd_profile,
		.segs = segments,
		.srv6_encap_behavior = encap_behavior,
		.srv6_encap_source = encap_source_str,
		.weight = weight_str,
	};

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ipv6_route, ipv6_route_cmd,
	   "[no] ipv6 route X:X::X:X/M$prefix [from X:X::X:X/M] \
          <X:X::X:X$gate|<INTERFACE|Null0>$ifname>         \
          [{                                               \
            tag (1-4294967295)                             \
            |(1-255)$distance                              \
            |metric (0-4294967295)                         \
            |vrf NAME                                      \
            |label WORD                                    \
	    |table (1-4294967295)                          \
            |nexthop-vrf NAME                              \
	    |weight (1-65535)                              \
            |color (1-4294967295)                          \
	    |bfd$bfd [{multi-hop$bfd_multi_hop|source X:X::X:X$bfd_source|profile BFDPROF$bfd_profile}] \
			|segments WORD [encap-behavior <H_Encaps|H_Encaps_Red>$encap_behavior] [encap-source X:X::X:X$encap_source] \
          }]",
	   NO_STR IPV6_STR
	   "Establish static routes\n"
	   "IPv6 destination prefix (e.g. 3ffe:506::/32)\n"
	   "IPv6 source-dest route\n"
	   "IPv6 source prefix\n"
	   "IPv6 gateway address\n"
	   "IPv6 gateway interface name\n"
	   "Null interface\n"
	   "Set tag for this route\n"
	   "Tag value\n"
	   "Distance value for this prefix\n"
	   "Route metric\n"
	   "Metric value\n"
	   VRF_CMD_HELP_STR MPLS_LABEL_HELPSTR
	   "Table to configure\n"
	   "The table number to configure\n" VRF_CMD_HELP_STR
	   "Set weight of nexthop\n"
	   "Weight value\n"
	   "SR-TE color\n"
	   "The SR-TE color to configure\n" BFD_INTEGRATION_STR
		   BFD_INTEGRATION_MULTI_HOP_STR BFD_INTEGRATION_SOURCE_STR
			   BFD_INTEGRATION_SOURCEV4_STR BFD_PROFILE_STR
				   BFD_PROFILE_NAME_STR "Value of segs\n"
	   "Segs (SIDs)\n"
	  "Configure SRv6 encap mode\n"
	  "H.Encaps\n"
	  "H.Encaps.Red\n"
	  "Configure SRv6 encap source address\n"
	  "SRv6 encap source address\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP6,
		.safi = SAFI_UNICAST,
		.prefix = prefix_str,
		.source = from_str,
		.gateway = gate_str,
		.interface_name = ifname,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.color = color_str,
		.vrf = vrf,
		.nexthop_vrf = nexthop_vrf,
		.bfd = !!bfd,
		.bfd_multi_hop = !!bfd_multi_hop,
		.bfd_source = bfd_source_str,
		.bfd_profile = bfd_profile,
		.segs = segments,
		.srv6_encap_behavior = encap_behavior,
		.srv6_encap_source = encap_source_str,
		.weight = weight_str,

	};

	return static_route_nb_run(vty, &args);
}

DEFPY_YANG(ipv6_route_vrf, ipv6_route_vrf_cmd,
	   "[no] ipv6 route X:X::X:X/M$prefix [from X:X::X:X/M] \
          <X:X::X:X$gate|<INTERFACE|Null0>$ifname>                 \
          [{                                               \
            tag (1-4294967295)                             \
            |(1-255)$distance                              \
            |metric (0-4294967295)                         \
            |label WORD                                    \
	    |table (1-4294967295)                          \
            |nexthop-vrf NAME                              \
	    |weight (1-65535)                              \
	    |color (1-4294967295)                          \
	    |bfd$bfd [{multi-hop$bfd_multi_hop|source X:X::X:X$bfd_source|profile BFDPROF$bfd_profile}] \
		|segments WORD [encap-behavior <H_Encaps|H_Encaps_Red>$encap_behavior] [encap-source X:X::X:X$encap_source] \
          }]",
	   NO_STR IPV6_STR
	   "Establish static routes\n"
	   "IPv6 destination prefix (e.g. 3ffe:506::/32)\n"
	   "IPv6 source-dest route\n"
	   "IPv6 source prefix\n"
	   "IPv6 gateway address\n"
	   "IPv6 gateway interface name\n"
	   "Null interface\n"
	   "Set tag for this route\n"
	   "Tag value\n"
	   "Distance value for this prefix\n"
	   "Route metric\n"
	   "Metric value\n"
	   MPLS_LABEL_HELPSTR
	   "Table to configure\n"
	   "The table number to configure\n" VRF_CMD_HELP_STR
	   "Set weight of nexthop\n"
	   "Weight value\n"
	   "SR-TE color\n"
	   "The SR-TE color to configure\n" BFD_INTEGRATION_STR
		   BFD_INTEGRATION_MULTI_HOP_STR BFD_INTEGRATION_SOURCE_STR
			   BFD_INTEGRATION_SOURCEV4_STR BFD_PROFILE_STR
				   BFD_PROFILE_NAME_STR "Value of segs\n"
	   "Segs (SIDs)\n"
	  "Configure SRv6 encap mode\n"
	  "H.Encaps\n"
	  "H.Encaps.Red\n"
	  "Configure SRv6 encap source address\n"
	  "SRv6 encap source address\n")
{
	struct static_route_args args = {
		.delete = !!no,
		.afi = AFI_IP6,
		.safi = SAFI_UNICAST,
		.prefix = prefix_str,
		.source = from_str,
		.gateway = gate_str,
		.interface_name = ifname,
		.tag = tag_str,
		.distance = distance_str,
		.metric = metric_str,
		.label = label,
		.table = table_str,
		.color = color_str,
		.xpath_vrf = true,
		.nexthop_vrf = nexthop_vrf,
		.bfd = !!bfd,
		.bfd_multi_hop = !!bfd_multi_hop,
		.bfd_source = bfd_source_str,
		.bfd_profile = bfd_profile,
		.segs = segments,
		.srv6_encap_behavior = encap_behavior,
		.srv6_encap_source = encap_source_str,
		.weight = weight_str,
	};

	return static_route_nb_run(vty, &args);
}

DEFUN_NOSH (static_segment_routing, static_segment_routing_cmd,
      "segment-routing",
      "Segment Routing\n")
{
	VTY_PUSH_CONTEXT_NULL(SEGMENT_ROUTING_NODE);
	return CMD_SUCCESS;
}

DEFUN_NOSH (static_srv6, static_srv6_cmd,
      "srv6",
      "Segment Routing SRv6\n")
{
	VTY_PUSH_CONTEXT_NULL(SRV6_NODE);
	return CMD_SUCCESS;
}

DEFUN_YANG (no_static_srv6, no_static_srv6_cmd,
      "no srv6",
      NO_STR
      "Segment Routing SRv6\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath), FRR_STATIC_SRV6_INFO_KEY_XPATH, "frr-staticd:staticd",
		 "staticd", VRF_DEFAULT_NAME);

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, "%s", xpath);
}

DEFPY_YANG_NOSH (static_srv6_sids, static_srv6_sids_cmd,
      "[no] static-sids",
	  NO_STR
      "Segment Routing SRv6 SIDs\n")
{
	char xpath[XPATH_MAXLEN];

	if (no) {
		snprintf(xpath, sizeof(xpath), FRR_STATIC_SRV6_STATIC_SIDS_XPATH,
			 "frr-staticd:staticd", "staticd", VRF_DEFAULT_NAME);

		nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

		return nb_cli_apply_changes(vty, "%s", xpath);
	}

	VTY_PUSH_CONTEXT_NULL(SRV6_SIDS_NODE);
	return CMD_SUCCESS;
}

DEFPY_YANG(srv6_sid, srv6_sid_cmd,
      "sid X:X::X:X/M locator NAME$locator_name behavior <uN | uA interface INTERFACE$interface [nexthop X:X::X:X$nh6] | uDT6 vrf VIEWVRFNAME | uDT4 vrf VIEWVRFNAME | uDT46 vrf VIEWVRFNAME>",
	  "Configure SRv6 SID\n"
      "Specify SRv6 SID\n"
	  "Locator name\n"
      "Specify Locator name\n"
      "Specify SRv6 SID behavior\n"
      "Apply the code to a uN SID\n"
      "Behavior uA\n"
      "Configure the interface\n"
      "Interface name\n"
      "Configure the nexthop\n"
      "IPv6 address of the nexthop\n"
      "Apply the code to an uDT6 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n"
      "Apply the code to an uDT4 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n"
      "Apply the code to an uDT46 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n")
{
	enum srv6_endpoint_behavior_codepoint behavior = SRV6_ENDPOINT_BEHAVIOR_RESERVED;
	int idx = 0;
	const char *vrf_name = NULL;
	char xpath_srv6[XPATH_MAXLEN];
	char xpath_sid[XPATH_MAXLEN];
	char xpath_behavior[XPATH_MAXLEN];
	char xpath_vrf_name[XPATH_MAXLEN];
	char xpath_ifname[XPATH_MAXLEN];
	char xpath_nexthop[XPATH_MAXLEN];
	char xpath_locator_name[XPATH_MAXLEN];
	char ab_xpath[XPATH_MAXLEN];

	if (argv_find(argv, argc, "uN", &idx)) {
		behavior = SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID;
	} else if (argv_find(argv, argc, "uDT6", &idx)) {
		behavior = SRV6_ENDPOINT_BEHAVIOR_END_DT6_USID;
		vrf_name = argv[idx + 2]->arg;
	} else if (argv_find(argv, argc, "uDT4", &idx)) {
		behavior = SRV6_ENDPOINT_BEHAVIOR_END_DT4_USID;
		vrf_name = argv[idx + 2]->arg;
	} else if (argv_find(argv, argc, "uDT46", &idx)) {
		behavior = SRV6_ENDPOINT_BEHAVIOR_END_DT46_USID;
		vrf_name = argv[idx + 2]->arg;
	} else if (argv_find(argv, argc, "uA", &idx)) {
		behavior = SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID;
	}

	snprintf(xpath_srv6, sizeof(xpath_srv6), FRR_STATIC_SRV6_INFO_KEY_XPATH,
		 "frr-staticd:staticd", "staticd", VRF_DEFAULT_NAME);

	snprintf(xpath_sid, sizeof(xpath_sid), FRR_STATIC_SRV6_SID_KEY_XPATH, "frr-staticd:staticd",
		 "staticd", VRF_DEFAULT_NAME, sid_str);

	strlcpy(xpath_behavior, xpath_sid, sizeof(xpath_behavior));
	strlcat(xpath_behavior, FRR_STATIC_SRV6_SID_BEHAVIOR_XPATH, sizeof(xpath_behavior));

	nb_cli_enqueue_change(vty, xpath_sid, NB_OP_CREATE, sid_str);

	nb_cli_enqueue_change(vty, xpath_behavior, NB_OP_MODIFY,
			      srv6_endpoint_behavior_codepoint2str(behavior));

	if (vrf_name) {
		strlcpy(xpath_vrf_name, xpath_sid, sizeof(xpath_vrf_name));
		strlcat(xpath_vrf_name, FRR_STATIC_SRV6_SID_VRF_NAME_XPATH, sizeof(xpath_vrf_name));

		nb_cli_enqueue_change(vty, xpath_vrf_name, NB_OP_MODIFY, vrf_name);
	}

	if (interface) {
		snprintf(ab_xpath, sizeof(ab_xpath), FRR_STATIC_SRV6_SID_INTERFACE_XPATH, 0);
		strlcpy(xpath_ifname, xpath_sid, sizeof(xpath_ifname));
		strlcat(xpath_ifname, ab_xpath, sizeof(xpath_ifname));

		nb_cli_enqueue_change(vty, xpath_ifname, NB_OP_MODIFY, interface);
	}

	if (nh6_str) {
		snprintf(ab_xpath, sizeof(ab_xpath), FRR_STATIC_SRV6_SID_NEXTHOP_XPATH, 0);
		strlcpy(xpath_nexthop, xpath_sid, sizeof(xpath_nexthop));
		strlcat(xpath_nexthop, ab_xpath, sizeof(xpath_nexthop));

		nb_cli_enqueue_change(vty, xpath_nexthop, NB_OP_MODIFY, nh6_str);
	}

	strlcpy(xpath_locator_name, xpath_sid, sizeof(xpath_locator_name));
	strlcat(xpath_locator_name, FRR_STATIC_SRV6_SID_LOCATOR_NAME_XPATH,
		sizeof(xpath_locator_name));

	nb_cli_enqueue_change(vty, xpath_locator_name, NB_OP_MODIFY, locator_name);

	return nb_cli_apply_changes(vty, "%s", xpath_sid);
}

DEFPY_YANG(no_srv6_sid, no_srv6_sid_cmd,
      "no sid X:X::X:X/M [locator NAME$locator_name] [behavior <uN | uA interface INTERFACE$interface [nexthop X:X::X:X$nh6] | uDT6 vrf VIEWVRFNAME | uDT4 vrf VIEWVRFNAME | uDT46 vrf VIEWVRFNAME>]",
      NO_STR
	  "Configure SRv6 SID\n"
      "Specify SRv6 SID\n"
	  "Locator name\n"
      "Specify Locator name\n"
      "Specify SRv6 SID behavior\n"
      "Apply the code to a uN SID\n"
      "Behavior uA\n"
      "Configure the interface\n"
      "Interface name\n"
      "Configure the nexthop\n"
      "IPv6 address of the nexthop\n"
      "Apply the code to an uDT6 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n"
      "Apply the code to an uDT4 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n"
      "Apply the code to an uDT46 SID\n"
      "Configure VRF name\n"
      "Specify VRF name\n")
{
	char xpath[XPATH_MAXLEN + 37];

	snprintf(xpath, sizeof(xpath), FRR_STATIC_SRV6_SID_KEY_XPATH, "frr-staticd:staticd",
		 "staticd", VRF_DEFAULT_NAME, sid_str);

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

#ifdef INCLUDE_MGMTD_CMDDEFS_ONLY

static struct cmd_node sr_node = {
	.name = "sr",
	.node = SEGMENT_ROUTING_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-sr)# ",
};

static struct cmd_node srv6_node = {
	.name = "srv6",
	.node = SRV6_NODE,
	.parent_node = SEGMENT_ROUTING_NODE,
	.prompt = "%s(config-srv6)# ",
};

static struct cmd_node srv6_sids_node = {
	.name = "srv6-sids",
	.node = SRV6_SIDS_NODE,
	.parent_node = SRV6_NODE,
	.prompt = "%s(config-srv6-sids)# ",
};

static void static_cli_show(struct vty *vty, const struct lyd_node *dnode,
			    bool show_defaults)
{
	const char *vrf;

	vrf = yang_dnode_get_string(dnode, "../vrf");
	if (strcmp(vrf, VRF_DEFAULT_NAME))
		vty_out(vty, "vrf %s\n", vrf);
}

static void static_cli_show_end(struct vty *vty, const struct lyd_node *dnode)
{
	const char *vrf;

	vrf = yang_dnode_get_string(dnode, "../vrf");
	if (strcmp(vrf, VRF_DEFAULT_NAME))
		vty_out(vty, "exit-vrf\n");
}

struct mpls_label_iter {
	struct vty *vty;
	bool first;
};

static int mpls_label_iter_cb(const struct lyd_node *dnode, void *arg)
{
	struct mpls_label_iter *iter = arg;

	if (yang_dnode_exists(dnode, "label")) {
		if (iter->first)
			vty_out(iter->vty, " label %s",
				yang_dnode_get_string(dnode, "label"));
		else
			vty_out(iter->vty, "/%s",
				yang_dnode_get_string(dnode, "label"));
		iter->first = false;
	}

	return YANG_ITER_CONTINUE;
}

struct srv6_seg_iter {
	struct vty *vty;
	bool first;
};

static int srv6_seg_iter_cb(const struct lyd_node *dnode, void *arg)
{
	struct srv6_seg_iter *iter = arg;
	char buffer[INET6_ADDRSTRLEN];
	struct in6_addr cli_seg;

	if (yang_dnode_exists(dnode, "seg")) {
		if (iter->first) {
			yang_dnode_get_ipv6(&cli_seg, dnode, "seg");
			if (inet_ntop(AF_INET6, &cli_seg, buffer,
				      INET6_ADDRSTRLEN) == NULL) {
				return 1;
			}
			vty_out(iter->vty, " segments %s", buffer);
		} else {
			yang_dnode_get_ipv6(&cli_seg, dnode, "seg");
			if (inet_ntop(AF_INET6, &cli_seg, buffer,
				      INET6_ADDRSTRLEN) == NULL) {
				return 1;
			}
			vty_out(iter->vty, "/%s", buffer);
		}
		iter->first = false;
	}

	return YANG_ITER_CONTINUE;
}

static void nexthop_cli_show(struct vty *vty, const struct lyd_node *route,
			     const struct lyd_node *path, const struct lyd_node *nexthop,
			     bool show_defaults)
{
	const char *vrf;
	const char *afi_safi;
	afi_t afi;
	safi_t safi;
	enum static_nh_type nh_type;
	enum static_blackhole_type bh_type;
	uint32_t tag;
	uint8_t distance;
	struct mpls_label_iter iter;
	struct srv6_seg_iter seg_iter;
	enum srv6_headend_behavior srv6_encap_behavior = SRV6_HEADEND_BEHAVIOR_H_ENCAPS;
	const char *srv6_encap_behavior_str;
	const char *nexthop_vrf;
	uint32_t table_id;
	struct prefix src_prefix;
	bool onlink;
	struct in6_addr srv6_encap_source;

	vrf = yang_dnode_get_string(route, "../../vrf");

	afi_safi = yang_dnode_get_string(route, "afi-safi");
	yang_afi_safi_identity2value(afi_safi, &afi, &safi);

	if (afi == AFI_IP)
		vty_out(vty, "%sip",
			strmatch(vrf, VRF_DEFAULT_NAME) ? "" : " ");
	else
		vty_out(vty, "%sipv6",
			strmatch(vrf, VRF_DEFAULT_NAME) ? "" : " ");

	if (safi == SAFI_UNICAST)
		vty_out(vty, " route");
	else
		vty_out(vty, " mroute");

	vty_out(vty, " %s", yang_dnode_get_string(route, "prefix"));

	yang_dnode_get_prefix(&src_prefix, route, "src-prefix");
	if (src_prefix.prefixlen)
		vty_out(vty, " from %pFX", &src_prefix);

	nh_type = yang_dnode_get_enum(nexthop, "nh-type");
	switch (nh_type) {
	case STATIC_IFNAME:
		vty_out(vty, " %s",
			yang_dnode_get_string(nexthop, "interface"));
		break;
	case STATIC_IPV4_GATEWAY:
	case STATIC_IPV6_GATEWAY:
		vty_out(vty, " %s",
			yang_dnode_get_string(nexthop, "gateway"));
		break;
	case STATIC_IPV4_GATEWAY_IFNAME:
	case STATIC_IPV6_GATEWAY_IFNAME:
		vty_out(vty, " %s",
			yang_dnode_get_string(nexthop, "gateway"));
		vty_out(vty, " %s",
			yang_dnode_get_string(nexthop, "interface"));
		break;
	case STATIC_BLACKHOLE:
		bh_type = yang_dnode_get_enum(nexthop, "bh-type");
		switch (bh_type) {
		case STATIC_BLACKHOLE_DROP:
			vty_out(vty, " blackhole");
			break;
		case STATIC_BLACKHOLE_NULL:
			vty_out(vty, " Null0");
			break;
		case STATIC_BLACKHOLE_REJECT:
			vty_out(vty, " reject");
			break;
		}
		break;
	}

	if (yang_dnode_exists(path, "tag")) {
		tag = yang_dnode_get_uint32(path, "tag");
		if (tag != 0 || show_defaults)
			vty_out(vty, " tag %" PRIu32, tag);
	}

	distance = yang_dnode_get_uint8(path, "distance");
	if (distance != ZEBRA_STATIC_DISTANCE_DEFAULT || show_defaults)
		vty_out(vty, " %" PRIu8, distance);

	if (yang_dnode_exists(path, "metric")) {
		uint32_t metric = yang_dnode_get_uint32(path, "metric");

		if (metric != 0 || show_defaults)
			vty_out(vty, " metric %" PRIu32, metric);
	}

	iter.vty = vty;
	iter.first = true;
	yang_dnode_iterate(mpls_label_iter_cb, &iter, nexthop,
			   "./mpls-label-stack/entry");

	seg_iter.vty = vty;
	seg_iter.first = true;
	yang_dnode_iterate(srv6_seg_iter_cb, &seg_iter, nexthop,
			   "./srv6-segs-stack/entry");

	if (yang_dnode_exists(nexthop, "./srv6-segs-stack/encap-behavior")) {
		srv6_encap_behavior_str = yang_dnode_get_string(nexthop,
								"./srv6-segs-stack/encap-behavior");
		if (strmatch(srv6_encap_behavior_str, "ietf-srv6-types:H.Encaps"))
			srv6_encap_behavior = SRV6_HEADEND_BEHAVIOR_H_ENCAPS;
		else if (strmatch(srv6_encap_behavior_str, "ietf-srv6-types:H.Encaps.Red"))
			srv6_encap_behavior = SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED;

		if (srv6_encap_behavior != SRV6_HEADEND_BEHAVIOR_H_ENCAPS || show_defaults)
			vty_out(vty, " encap-behavior %s",
				srv6_headend_behavior2str(srv6_encap_behavior, true));
	}

	if (yang_dnode_exists(nexthop, "./srv6-segs-stack/encap-source")) {
		yang_dnode_get_ipv6(&srv6_encap_source, nexthop, "./srv6-segs-stack/encap-source");
		vty_out(vty, " encap-source %pI6", &srv6_encap_source);
	}

	nexthop_vrf = yang_dnode_get_string(nexthop, "vrf");
	if (strcmp(vrf, nexthop_vrf))
		vty_out(vty, " nexthop-vrf %s", nexthop_vrf);

	table_id = yang_dnode_get_uint32(path, "table-id");
	if (table_id || show_defaults)
		vty_out(vty, " table %" PRIu32, table_id);

	if (yang_dnode_exists(nexthop, "weight"))
		vty_out(vty, " weight %u", yang_dnode_get_uint16(nexthop, "weight"));

	if (yang_dnode_exists(nexthop, "onlink")) {
		onlink = yang_dnode_get_bool(nexthop, "onlink");
		if (onlink)
			vty_out(vty, " onlink");
	}

	if (yang_dnode_exists(nexthop, "srte-color"))
		vty_out(vty, " color %s",
			yang_dnode_get_string(nexthop, "srte-color"));

	if (yang_dnode_exists(nexthop, "bfd-monitoring")) {
		const struct lyd_node *bfd_dnode =
			yang_dnode_get(nexthop, "bfd-monitoring");

		if (yang_dnode_get_bool(bfd_dnode, "multi-hop"))
			vty_out(vty, " bfd multi-hop");
		else
			vty_out(vty, " bfd");

		if (yang_dnode_exists(bfd_dnode, "source"))
			vty_out(vty, " source %s",
				yang_dnode_get_string(bfd_dnode,
						      "./source"));

		if (yang_dnode_exists(bfd_dnode, "profile"))
			vty_out(vty, " profile %s",
				yang_dnode_get_string(bfd_dnode, "profile"));
	}

	vty_out(vty, "\n");
}

static void static_nexthop_cli_show(struct vty *vty,
				    const struct lyd_node *dnode,
				    bool show_defaults)
{
	const struct lyd_node *route = yang_dnode_get_parent(dnode, "route-list");

	/* The path-list entry is the nexthop; pass dnode for both args. */
	nexthop_cli_show(vty, route, dnode, dnode, show_defaults);
}

static int static_nexthop_cli_cmp(const struct lyd_node *dnode1,
				  const struct lyd_node *dnode2)
{
	enum static_nh_type nh_type1, nh_type2;
	struct prefix prefix1, prefix2;
	const char *vrf1, *vrf2;
	int ret = 0;

	nh_type1 = yang_dnode_get_enum(dnode1, "nh-type");
	nh_type2 = yang_dnode_get_enum(dnode2, "nh-type");

	if (nh_type1 != nh_type2)
		return (int)nh_type1 - (int)nh_type2;

	switch (nh_type1) {
	case STATIC_IFNAME:
		ret = if_cmp_name_func(
			yang_dnode_get_string(dnode1, "interface"),
			yang_dnode_get_string(dnode2, "interface"));
		break;
	case STATIC_IPV4_GATEWAY:
	case STATIC_IPV6_GATEWAY:
		yang_dnode_get_prefix(&prefix1, dnode1, "gateway");
		yang_dnode_get_prefix(&prefix2, dnode2, "gateway");
		ret = prefix_cmp(&prefix1, &prefix2);
		break;
	case STATIC_IPV4_GATEWAY_IFNAME:
	case STATIC_IPV6_GATEWAY_IFNAME:
		yang_dnode_get_prefix(&prefix1, dnode1, "gateway");
		yang_dnode_get_prefix(&prefix2, dnode2, "gateway");
		ret = prefix_cmp(&prefix1, &prefix2);
		if (!ret)
			ret = if_cmp_name_func(
				yang_dnode_get_string(dnode1, "interface"),
				yang_dnode_get_string(dnode2, "interface"));
		break;
	case STATIC_BLACKHOLE:
		/* There's only one blackhole nexthop per route */
		ret = 0;
		break;
	}

	if (ret)
		return ret;

	vrf1 = yang_dnode_get_string(dnode1, "vrf");
	if (strmatch(vrf1, "default"))
		vrf1 = "";
	vrf2 = yang_dnode_get_string(dnode2, "vrf");
	if (strmatch(vrf2, "default"))
		vrf2 = "";

	return if_cmp_name_func(vrf1, vrf2);
}

static int static_route_list_cli_cmp(const struct lyd_node *dnode1,
				     const struct lyd_node *dnode2)
{
	const char *afi_safi1, *afi_safi2;
	afi_t afi1, afi2;
	safi_t safi1, safi2;
	struct prefix prefix1, prefix2;
	struct prefix src_prefix1, src_prefix2;
	int rv;

	afi_safi1 = yang_dnode_get_string(dnode1, "afi-safi");
	yang_afi_safi_identity2value(afi_safi1, &afi1, &safi1);

	afi_safi2 = yang_dnode_get_string(dnode2, "afi-safi");
	yang_afi_safi_identity2value(afi_safi2, &afi2, &safi2);

	if (afi1 != afi2)
		return (int)afi1 - (int)afi2;

	if (safi1 != safi2)
		return (int)safi1 - (int)safi2;

	yang_dnode_get_prefix(&prefix1, dnode1, "prefix");
	yang_dnode_get_prefix(&prefix2, dnode2, "prefix");
	rv = prefix_cmp(&prefix1, &prefix2);
	if (rv)
		return rv;

	yang_dnode_get_prefix(&src_prefix1, dnode1, "src-prefix");
	yang_dnode_get_prefix(&src_prefix2, dnode2, "src-prefix");
	return prefix_cmp(&src_prefix1, &src_prefix2);
}

static int static_path_list_cli_cmp(const struct lyd_node *dnode1,
				    const struct lyd_node *dnode2)
{
	uint32_t table_id1, table_id2;
	uint8_t distance1, distance2;
	uint32_t metric1, metric2;

	table_id1 = yang_dnode_get_uint32(dnode1, "table-id");
	table_id2 = yang_dnode_get_uint32(dnode2, "table-id");

	if (table_id1 != table_id2)
		return (int)table_id1 - (int)table_id2;

	distance1 = yang_dnode_get_uint8(dnode1, "distance");
	distance2 = yang_dnode_get_uint8(dnode2, "distance");

	if (distance1 != distance2)
		return (int)distance1 - (int)distance2;

	metric1 = yang_dnode_get_uint32(dnode1, "metric");
	metric2 = yang_dnode_get_uint32(dnode2, "metric");

	if (metric1 != metric2)
		return (metric1 > metric2) ? 1 : -1;

	/* Within the same (table-id, distance, metric) group, sort by nexthop identity */
	return static_nexthop_cli_cmp(dnode1, dnode2);
}

static void static_segment_routing_cli_show(struct vty *vty, const struct lyd_node *dnode,
					    bool show_defaults)
{
	vty_out(vty, "segment-routing\n");
}

static void static_segment_routing_cli_show_end(struct vty *vty, const struct lyd_node *dnode)
{
	vty_out(vty, "exit\n");
	vty_out(vty, "!\n");
}

static void static_srv6_cli_show(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	vty_out(vty, " srv6\n");
}

static void static_srv6_cli_show_end(struct vty *vty, const struct lyd_node *dnode)
{
	vty_out(vty, " exit\n");
	vty_out(vty, " !\n");
}

static void static_sids_cli_show(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	vty_out(vty, "  static-sids\n");
}

static void static_sids_cli_show_end(struct vty *vty, const struct lyd_node *dnode)
{
	vty_out(vty, "  exit\n");
	vty_out(vty, "  !\n");
}

static void srv6_sid_cli_show(struct vty *vty, const struct lyd_node *sid, bool show_defaults)
{
	enum srv6_endpoint_behavior_codepoint srv6_behavior;
	struct prefix_ipv6 sid_value;
	struct ipaddr nexthop;

	yang_dnode_get_ipv6p(&sid_value, sid, "sid");

	vty_out(vty, "   sid %pFX", &sid_value);
	vty_out(vty, " locator %s", yang_dnode_get_string(sid, "locator-name"));

	srv6_behavior = yang_dnode_get_enum(sid, "behavior");
	switch (srv6_behavior) {
	case SRV6_ENDPOINT_BEHAVIOR_END:
		vty_out(vty, " behavior End");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_PSP:
		vty_out(vty, " behavior End PSP");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_PSP_USD:
		vty_out(vty, " behavior End PSP/USD");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X:
		vty_out(vty, " behavior End.X");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X_PSP:
		vty_out(vty, " behavior End.X PSP");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS:
		vty_out(vty, " behavior End.B6.Encaps");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X_PSP_USD:
		vty_out(vty, " behavior End.X PSP/USD");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT6:
		vty_out(vty, " behavior End.DT6");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT4:
		vty_out(vty, " behavior End.DT4");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT46:
		vty_out(vty, " behavior End.DT46");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DX2:
		vty_out(vty, " behavior End.DX2");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DX2V:
		vty_out(vty, " behavior End.DX2V");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT2U:
		vty_out(vty, " behavior End.DT2U");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT2M:
		vty_out(vty, " behavior End.DT2M");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS_RED:
		vty_out(vty, " behavior End.B6.Encaps.Red");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID:
		vty_out(vty, " behavior uN");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID_PSP:
		vty_out(vty, " behavior uN PSP");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID_PSP_USD:
		vty_out(vty, " behavior uN PSP/USD");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID:
		vty_out(vty, " behavior uA");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID_PSP:
		vty_out(vty, " behavior uA PSP");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID_PSP_USD:
		vty_out(vty, " behavior uA PSP/USD");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT6_USID:
		vty_out(vty, " behavior uDT6");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT4_USID:
		vty_out(vty, " behavior uDT4");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_DT46_USID:
		vty_out(vty, " behavior uDT46");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_UDX2:
		vty_out(vty, " behavior uDX2");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_UDX2V:
		vty_out(vty, " behavior uDX2V");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_UDT2U:
		vty_out(vty, " behavior uDT2U");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_UDT2M:
		vty_out(vty, " behavior uDT2M");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS_NEXT_CSID:
		vty_out(vty, " behavior uB6.Encaps");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS_RED_NEXT_CSID:
		vty_out(vty, " behavior uB6.Encaps.Red");
		break;
	case SRV6_ENDPOINT_BEHAVIOR_RESERVED:
	case SRV6_ENDPOINT_BEHAVIOR_OPAQUE:
		vty_out(vty, " behavior unknown");
		break;
	}

	if (yang_dnode_exists(sid, "vrf-name"))
		vty_out(vty, " vrf %s", yang_dnode_get_string(sid, "vrf-name"));

	if (yang_dnode_exists(sid, "paths[path-index=0]/interface")) {
		vty_out(vty, " interface %s",
			yang_dnode_get_string(sid, "paths[path-index=0]/interface"));

		if (yang_dnode_exists(sid, "paths[path-index=0]/next-hop")) {
			yang_dnode_get_ip(&nexthop, sid, "paths[path-index=0]/next-hop");
			vty_out(vty, " nexthop %pI6", &nexthop.ipaddr_v6);
		}
	}

	vty_out(vty, "\n");
}

static void static_srv6_sid_cli_show(struct vty *vty, const struct lyd_node *dnode,
				     bool show_defaults)
{
	srv6_sid_cli_show(vty, dnode, show_defaults);
}

const struct frr_yang_module_info frr_staticd_cli_info = {
	.name = "frr-staticd",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd",
			.cbs = {
				.cli_show = static_cli_show,
				.cli_show_end = static_cli_show_end,
			}
		},
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/route-list",
			.cbs = {
				.cli_cmp = static_route_list_cli_cmp,
			}
		},
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/route-list/path-list",
			.cbs = {
				.cli_show = static_nexthop_cli_show,
				.cli_cmp = static_path_list_cli_cmp,
			}
		},
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing",
			.cbs = {
				.cli_show = static_segment_routing_cli_show,
				.cli_show_end = static_segment_routing_cli_show_end,
			}
		},
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6",
			.cbs = {
				.cli_show = static_srv6_cli_show,
				.cli_show_end = static_srv6_cli_show_end,
			}
		},
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/static-sids",
			.cbs = {
				.cli_show = static_sids_cli_show,
				.cli_show_end = static_sids_cli_show_end,
			}
		},
		{
			.xpath = "/frr-routing:routing/control-plane-protocols/control-plane-protocol/frr-staticd:staticd/segment-routing/srv6/static-sids/sid",
			.cbs = {
				.cli_show = static_srv6_sid_cli_show,
			}
		},
		{
			.xpath = NULL,
		},
	}
};

#else /* ifdef INCLUDE_MGMTD_CMDDEFS_ONLY */

DEFPY_YANG(debug_staticd, debug_staticd_cmd,
	   "[no] debug static [{events$events|route$route|bfd$bfd|srv6$srv6}]",
	   NO_STR DEBUG_STR STATICD_STR
	   "Debug events\n"
	   "Debug route\n"
	   "Debug bfd\n"
	   "Debug srv6\n")
{
	/* If no specific category, change all */
	if (strmatch(argv[argc - 1]->text, "static"))
		static_debug_set(vty->node, !no, true, true, true, true);
	else
		static_debug_set(vty->node, !no, !!events, !!route, !!bfd, !!srv6);

	return CMD_SUCCESS;
}

DEFPY(staticd_show_bfd_routes, staticd_show_bfd_routes_cmd,
      "show bfd static route [json]$isjson",
      SHOW_STR
      BFD_INTEGRATION_STR
      STATICD_STR
      ROUTE_STR
      JSON_STR)
{
	static_bfd_show(vty, !!isjson);
	return CMD_SUCCESS;
}

DEFUN_NOSH (show_debugging_static,
	    show_debugging_static_cmd,
	    "show debugging [static]",
	    SHOW_STR
	    DEBUG_STR
	    "Static Information\n")
{
	vty_out(vty, "StaticD debugging status:\n");

	cmd_show_lib_debugs(vty);

	return CMD_SUCCESS;
}

static const char *static_nh_state_str(enum static_install_states state)
{
	switch (state) {
	case STATIC_START:
		return "pending";
	case STATIC_SENT_TO_ZEBRA:
		return "sent-to-zebra";
	case STATIC_INSTALLED:
		return "installed";
	case STATIC_NOT_INSTALLED:
		return "not-installed";
	}
	return "unknown";
}

static const char *static_nh_type_str(enum static_nh_type type)
{
	switch (type) {
	case STATIC_IFNAME:
		return "interface";
	case STATIC_IPV4_GATEWAY:
		return "ipv4-gateway";
	case STATIC_IPV4_GATEWAY_IFNAME:
		return "ipv4-gateway-ifname";
	case STATIC_IPV6_GATEWAY:
		return "ipv6-gateway";
	case STATIC_IPV6_GATEWAY_IFNAME:
		return "ipv6-gateway-ifname";
	case STATIC_BLACKHOLE:
		return "blackhole";
	}
	return "unknown";
}

static const char *static_bh_type_str(enum static_blackhole_type bh_type)
{
	switch (bh_type) {
	case STATIC_BLACKHOLE_DROP:
		return "drop";
	case STATIC_BLACKHOLE_NULL:
		return "null0";
	case STATIC_BLACKHOLE_REJECT:
		return "reject";
	}
	return "unknown";
}

/*
 * Determine whether a specific nexthop is "active", i.e. whether it
 * would actually be included when sending the route to zebra.
 * This mirrors the skip-logic in static_zebra_route_add().
 *
 * Note: route_notify_owner sets nh->state on ALL nexthops in a path
 * (via static_nht_mark_state), so an inactive/skipped nexthop can
 * still show STATIC_INSTALLED if other nexthops in the same path
 * were successfully installed.
 */
static bool static_nexthop_is_active(const struct static_nexthop *nh)
{
	if (nh->nh_vrf_id == VRF_UNKNOWN)
		return false;

	if (nh->path_down)
		return false;

	switch (nh->type) {
	case STATIC_IFNAME:
		if (nh->ifindex == IFINDEX_INTERNAL)
			return false;
		break;
	case STATIC_IPV4_GATEWAY:
	case STATIC_IPV6_GATEWAY:
		if (!nh->nh_valid)
			return false;
		break;
	case STATIC_IPV4_GATEWAY_IFNAME:
	case STATIC_IPV6_GATEWAY_IFNAME:
		if (nh->ifindex == IFINDEX_INTERNAL)
			return false;
		break;
	case STATIC_BLACKHOLE:
		break;
	}

	return true;
}

/*
 * Determine the reason why a nexthop is not active / not installed.
 * Returns a human-readable string describing why the nexthop
 * cannot be used.
 */
static const char *static_nh_reason_inactive(const struct static_nexthop *nh)
{
	struct interface *ifp;

	if (static_nexthop_is_active(nh))
		return NULL;

	/* Check for unknown VRF */
	if (nh->nh_vrf_id == VRF_UNKNOWN)
		return "nexthop vrf is not active/known";

	/* BFD path down */
	if (nh->path_down)
		return "BFD session is down";

	/* Check nexthop validity for gateway types */
	switch (nh->type) {
	case STATIC_IPV4_GATEWAY:
	case STATIC_IPV6_GATEWAY:
		if (!nh->nh_registered)
			return "nexthop not yet registered with zebra";
		if (!nh->nh_valid)
			return "nexthop is not reachable (no route to nexthop)";
		break;
	case STATIC_IPV4_GATEWAY_IFNAME:
	case STATIC_IPV6_GATEWAY_IFNAME:
		if (nh->ifindex == IFINDEX_INTERNAL) {
			ifp = if_lookup_by_name(nh->ifname, nh->nh_vrf_id);
			if (!ifp)
				return "interface does not exist in specified vrf";
			return "interface is not active";
		}
		break;
	case STATIC_IFNAME:
		if (nh->ifindex == IFINDEX_INTERNAL) {
			ifp = if_lookup_by_name(nh->ifname, nh->nh_vrf_id);
			if (!ifp)
				return "interface does not exist in specified vrf";
			return "interface is not active";
		}
		break;
	case STATIC_BLACKHOLE:
		break;
	}

	/*
	 * If the route-level state is NOT_INSTALLED, zebra rejected the
	 * whole route (e.g. a lower-distance route from another protocol).
	 */
	if (nh->state == STATIC_NOT_INSTALLED)
		return "rejected by zebra (e.g. another route with lower distance exists)";

	if (nh->state == STATIC_START)
		return "waiting for initial processing";

	if (nh->state == STATIC_SENT_TO_ZEBRA)
		return "awaiting response from zebra";

	return "unknown";
}

static void static_show_nh(struct vty *vty, const struct static_nexthop *nh, const char *vrf_name,
			   struct json_object *jo_nh)
{
	const char *reason;
	bool active = static_nexthop_is_active(nh);

	if (jo_nh) {
		json_object_string_add(jo_nh, "type", static_nh_type_str(nh->type));
		json_object_boolean_add(jo_nh, "active", active);
		json_object_string_add(jo_nh, "routeState", static_nh_state_str(nh->state));
		json_object_string_add(jo_nh, "nexthopVrf", nh->nh_vrfname);
		json_object_int_add(jo_nh, "nexthopVrfId", nh->nh_vrf_id);
	} else {
		vty_out(vty, "        nexthop");
	}

	switch (nh->type) {
	case STATIC_IPV4_GATEWAY:
		if (jo_nh) {
			json_object_string_addf(jo_nh, "gateway", "%pI4", &nh->addr.ipv4);
			json_object_boolean_add(jo_nh, "nhRegistered", nh->nh_registered);
			json_object_boolean_add(jo_nh, "nhValid", nh->nh_valid);
		} else {
			vty_out(vty, " via %pI4", &nh->addr.ipv4);
		}
		break;
	case STATIC_IPV6_GATEWAY:
		if (jo_nh) {
			json_object_string_addf(jo_nh, "gateway", "%pI6", &nh->addr.ipv6);
			json_object_boolean_add(jo_nh, "nhRegistered", nh->nh_registered);
			json_object_boolean_add(jo_nh, "nhValid", nh->nh_valid);
		} else {
			vty_out(vty, " via %pI6", &nh->addr.ipv6);
		}
		break;
	case STATIC_IPV4_GATEWAY_IFNAME:
		if (jo_nh) {
			json_object_string_addf(jo_nh, "gateway", "%pI4", &nh->addr.ipv4);
			json_object_string_add(jo_nh, "interface", nh->ifname);
			json_object_int_add(jo_nh, "interfaceIndex", nh->ifindex);
			json_object_boolean_add(jo_nh, "nhRegistered", nh->nh_registered);
			json_object_boolean_add(jo_nh, "nhValid", nh->nh_valid);
			json_object_boolean_add(jo_nh, "onlink", nh->onlink);
		} else {
			vty_out(vty, " via %pI4 dev %s", &nh->addr.ipv4, nh->ifname);
		}
		break;
	case STATIC_IPV6_GATEWAY_IFNAME:
		if (jo_nh) {
			json_object_string_addf(jo_nh, "gateway", "%pI6", &nh->addr.ipv6);
			json_object_string_add(jo_nh, "interface", nh->ifname);
			json_object_int_add(jo_nh, "interfaceIndex", nh->ifindex);
			json_object_boolean_add(jo_nh, "nhRegistered", nh->nh_registered);
			json_object_boolean_add(jo_nh, "nhValid", nh->nh_valid);
			json_object_boolean_add(jo_nh, "onlink", nh->onlink);
		} else {
			vty_out(vty, " via %pI6 dev %s", &nh->addr.ipv6, nh->ifname);
		}
		break;
	case STATIC_IFNAME:
		if (jo_nh) {
			json_object_string_add(jo_nh, "interface", nh->ifname);
			json_object_int_add(jo_nh, "interfaceIndex", nh->ifindex);
		} else {
			vty_out(vty, " dev %s", nh->ifname);
		}
		break;
	case STATIC_BLACKHOLE:
		if (jo_nh)
			json_object_string_add(jo_nh, "blackholeType",
					       static_bh_type_str(nh->bh_type));
		else
			vty_out(vty, " %s", static_bh_type_str(nh->bh_type));
		break;
	}

	if (jo_nh) {
		if (nh->color)
			json_object_int_add(jo_nh, "color", nh->color);
		if (nh->weight)
			json_object_int_add(jo_nh, "weight", nh->weight);
		if (nh->snh_label.num_labels) {
			struct json_object *jo_labels = json_object_new_array();

			for (uint8_t i = 0; i < nh->snh_label.num_labels; i++)
				json_object_array_add(jo_labels,
						      json_object_new_int(nh->snh_label.label[i]));
			json_object_object_add(jo_nh, "labels", jo_labels);
		}

		json_object_boolean_add(jo_nh, "bfdMonitored", nh->bsp != NULL);
		if (nh->bsp)
			json_object_boolean_add(jo_nh, "bfdPathDown", nh->path_down);
	} else {
		if (strcmp(nh->nh_vrfname, vrf_name))
			vty_out(vty, " nexthop-vrf %s", nh->nh_vrfname);

		if (nh->onlink)
			vty_out(vty, " onlink");

		if (nh->color)
			vty_out(vty, " color %" PRIu32, nh->color);

		if (nh->weight)
			vty_out(vty, " weight %u", nh->weight);

		if (nh->snh_label.num_labels) {
			vty_out(vty, " label");
			for (uint8_t i = 0; i < nh->snh_label.num_labels; i++)
				vty_out(vty, "%s%u", i ? "/" : " ", nh->snh_label.label[i]);
		}

		if (nh->bsp)
			vty_out(vty, " (bfd %s)", nh->path_down ? "down" : "up");

		vty_out(vty, "\n");

		/* Show active/inactive and detailed status */
		vty_out(vty, "          %s", active ? "active" : "inactive");

		switch (nh->type) {
		case STATIC_IPV4_GATEWAY:
		case STATIC_IPV6_GATEWAY:
		case STATIC_IPV4_GATEWAY_IFNAME:
		case STATIC_IPV6_GATEWAY_IFNAME:
			vty_out(vty, ", nh-registered: %s, nh-valid: %s",
				nh->nh_registered ? "yes" : "no", nh->nh_valid ? "yes" : "no");
			break;
		case STATIC_IFNAME:
			vty_out(vty, ", ifindex: %u", nh->ifindex);
			break;
		case STATIC_BLACKHOLE:
			break;
		}

		if (nh->nh_vrf_id == VRF_UNKNOWN)
			vty_out(vty, ", nh-vrf: UNKNOWN");

		vty_out(vty, "\n");
	}

	/* Show reason if nexthop is not active */
	if (!active) {
		reason = static_nh_reason_inactive(nh);
		if (reason) {
			if (jo_nh)
				json_object_string_add(jo_nh, "reasonInactive", reason);
			else
				vty_out(vty, "          inactive reason: %s\n", reason);
		}
	}
}

static void static_show_route_table(struct vty *vty, struct route_table *stable,
				    const char *vrf_name, const char *afi_str,
				    const char *safi_str, struct json_object *jo_routes)
{
	struct route_node *rn;
	struct static_route_info *si;
	struct static_path *pn;
	struct static_nexthop *nh;
	const struct prefix *dst_p, *src_p;
	bool header_shown = false;

	for (rn = route_top(stable); rn; rn = srcdest_route_next(rn)) {
		si = static_route_info_from_rnode(rn);
		if (!si)
			continue;

		srcdest_rnode_prefixes(rn, &dst_p, &src_p);

		if (jo_routes) {
			struct json_object *jo_route = json_object_new_object();

			json_object_string_addf(jo_route, "prefix", "%pFX", dst_p);
			if (src_p && src_p->prefixlen)
				json_object_string_addf(jo_route, "sourcePrefix", "%pFX", src_p);
			json_object_string_add(jo_route, "vrf", vrf_name);
			json_object_string_add(jo_route, "afi", afi_str);
			json_object_string_add(jo_route, "safi", safi_str);

			struct json_object *jo_paths = json_object_new_array();

			frr_each (static_path_list, &si->path_list, pn) {
				struct json_object *jo_path = json_object_new_object();

				json_object_int_add(jo_path, "distance", pn->distance);
				json_object_int_add(jo_path, "tag", pn->tag);
				json_object_int_add(jo_path, "tableId", pn->table_id);

				struct json_object *jo_nhs = json_object_new_array();

				frr_each (static_nexthop_list, &pn->nexthop_list, nh) {
					struct json_object *jo_nh = json_object_new_object();

					static_show_nh(vty, nh, vrf_name, jo_nh);
					json_object_array_add(jo_nhs, jo_nh);
				}
				json_object_object_add(jo_path, "nexthops", jo_nhs);
				json_object_array_add(jo_paths, jo_path);
			}
			json_object_object_add(jo_route, "paths", jo_paths);
			json_object_array_add(jo_routes, jo_route);
		} else {
			if (!header_shown) {
				vty_out(vty, "  %s:\n", afi_str);
				header_shown = true;
			}

			if (src_p && src_p->prefixlen)
				vty_out(vty, "    %pFX (from %pFX)\n", dst_p, src_p);
			else
				vty_out(vty, "    %pFX\n", dst_p);

			frr_each (static_path_list, &si->path_list, pn) {
				vty_out(vty, "      distance %u, tag %" PRIu32, pn->distance,
					pn->tag);
				if (pn->table_id)
					vty_out(vty, ", table %" PRIu32, pn->table_id);
				vty_out(vty, "\n");

				frr_each (static_nexthop_list, &pn->nexthop_list, nh)
					static_show_nh(vty, nh, vrf_name, NULL);
			}
		}
	}
}

static void static_show_routes_vrf(struct vty *vty, struct static_vrf *svrf, bool json,
				   struct json_object *jo)
{
	struct route_table *stable;
	const char *vrf_name;

	vrf_name = svrf->vrf ? svrf->vrf->name : "unknown";

	if (json) {
		struct json_object *jo_vrf = json_object_new_object();
		struct json_object *jo_routes = json_object_new_array();

		stable = static_vrf_static_table(AFI_IP, SAFI_UNICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "ipv4", "unicast",
						jo_routes);

		stable = static_vrf_static_table(AFI_IP, SAFI_MULTICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "ipv4", "multicast",
						jo_routes);

		stable = static_vrf_static_table(AFI_IP6, SAFI_UNICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "ipv6", "unicast",
						jo_routes);

		stable = static_vrf_static_table(AFI_IP6, SAFI_MULTICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "ipv6", "multicast",
						jo_routes);

		json_object_object_add(jo_vrf, "routes", jo_routes);
		json_object_object_add(jo, vrf_name, jo_vrf);
	} else {
		vty_out(vty, "VRF %s:\n", vrf_name);

		stable = static_vrf_static_table(AFI_IP, SAFI_UNICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "IPv4 Unicast", NULL, NULL);

		stable = static_vrf_static_table(AFI_IP, SAFI_MULTICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "IPv4 Multicast", NULL,
						NULL);

		stable = static_vrf_static_table(AFI_IP6, SAFI_UNICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "IPv6 Unicast", NULL, NULL);

		stable = static_vrf_static_table(AFI_IP6, SAFI_MULTICAST, svrf);
		if (stable)
			static_show_route_table(vty, stable, vrf_name, "IPv6 Multicast", NULL,
						NULL);

		vty_out(vty, "\n");
	}
}

DEFPY(show_static_routes, show_static_routes_cmd,
      "show static routes [vrf NAME$vrf_name] [json]$isjson",
      SHOW_STR
      STATICD_STR
      "Configured static routes\n"
      VRF_CMD_HELP_STR
      JSON_STR)
{
	struct static_vrf *svrf;
	bool json = !!isjson;
	struct json_object *jo = NULL;

	if (json)
		jo = json_object_new_object();

	if (vrf_name) {
		bool found = false;

		RB_FOREACH (svrf, svrf_name_head, &svrfs) {
			if (svrf->vrf && strmatch(svrf->vrf->name, vrf_name)) {
				static_show_routes_vrf(vty, svrf, json, jo);
				found = true;
				break;
			}
		}
		if (!found) {
			if (json) {
				vty_out(vty, "%s\n",
					json_object_to_json_string_ext(jo,
								       JSON_C_TO_STRING_PRETTY));
				json_object_free(jo);
			} else {
				vty_out(vty, "%% VRF %s not found\n", vrf_name);
			}
			return CMD_WARNING;
		}
	} else {
		RB_FOREACH (svrf, svrf_name_head, &svrfs)
			static_show_routes_vrf(vty, svrf, json, jo);
	}

	if (json) {
		vty_out(vty, "%s\n", json_object_to_json_string_ext(jo, JSON_C_TO_STRING_PRETTY));
		json_object_free(jo);
	}

	return CMD_SUCCESS;
}

#endif /* ifndef INCLUDE_MGMTD_CMDDEFS_ONLY */

void static_vty_init(void)
{
#ifndef INCLUDE_MGMTD_CMDDEFS_ONLY
	install_element(ENABLE_NODE, &debug_staticd_cmd);
	install_element(CONFIG_NODE, &debug_staticd_cmd);
	install_element(ENABLE_NODE, &show_debugging_static_cmd);
	install_element(ENABLE_NODE, &staticd_show_bfd_routes_cmd);
	install_element(VIEW_NODE, &show_static_routes_cmd);
#else /* else INCLUDE_MGMTD_CMDDEFS_ONLY */
	install_element(CONFIG_NODE, &ip_mroute_dist_cmd);

	install_element(CONFIG_NODE, &ip_route_blackhole_cmd);
	install_element(VRF_NODE, &ip_route_blackhole_vrf_cmd);
	install_element(CONFIG_NODE, &ip_route_address_interface_cmd);
	install_element(VRF_NODE, &ip_route_address_interface_vrf_cmd);
	install_element(CONFIG_NODE, &ip_route_cmd);
	install_element(VRF_NODE, &ip_route_vrf_cmd);

	install_element(CONFIG_NODE, &ipv6_route_blackhole_cmd);
	install_element(VRF_NODE, &ipv6_route_blackhole_vrf_cmd);
	install_element(CONFIG_NODE, &ipv6_route_address_interface_cmd);
	install_element(VRF_NODE, &ipv6_route_address_interface_vrf_cmd);
	install_element(CONFIG_NODE, &ipv6_route_cmd);
	install_element(VRF_NODE, &ipv6_route_vrf_cmd);

	install_node(&sr_node);
	install_node(&srv6_node);
	install_node(&srv6_sids_node);
	install_default(SEGMENT_ROUTING_NODE);
	install_default(SRV6_NODE);
	install_default(SRV6_SIDS_NODE);

	install_element(CONFIG_NODE, &static_segment_routing_cmd);
	install_element(SEGMENT_ROUTING_NODE, &static_srv6_cmd);
	install_element(SEGMENT_ROUTING_NODE, &no_static_srv6_cmd);
	install_element(SRV6_NODE, &static_srv6_sids_cmd);
	install_element(SRV6_SIDS_NODE, &srv6_sid_cmd);
	install_element(SRV6_SIDS_NODE, &no_srv6_sid_cmd);

#endif /* ifndef INCLUDE_MGMTD_CMDDEFS_ONLY */

#ifndef INCLUDE_MGMTD_CMDDEFS_ONLY
	mgmt_be_client_lib_vty_init();
#endif
}
