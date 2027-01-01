// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BFD daemon CLI implementation.
 *
 * Copyright (C) 2019 Network Device Education Foundation, Inc. ("NetDEF")
 *                    Rafael Zalamena
 */

#include <zebra.h>

#include "lib/command.h"
#include "lib/log.h"
#include "lib/northbound_cli.h"
#include "lib/ipaddr.h"

#ifndef VTYSH_EXTRACT_PL
#include "bfdd/bfdd_cli_clippy.c"
#endif /* VTYSH_EXTRACT_PL */

#include "bfd.h"
#include "bfdd_nb.h"

/*
 * Definitions.
 */
#define PEER_STR "Configure peer\n"
#define INTERFACE_NAME_STR "Configure interface name to use\n"
#define PEER_IPV4_STR "IPv4 peer address\n"
#define PEER_IPV6_STR "IPv6 peer address\n"
#define MHOP_STR "Configure multihop\n"
#define LOCAL_STR "Configure local address\n"
#define LOCAL_IPV4_STR "IPv4 local address\n"
#define LOCAL_IPV6_STR "IPv6 local address\n"
#define LOCAL_INTF_STR "Configure local interface name to use\n"
#define VRF_STR "Configure VRF\n"
#define VRF_NAME_STR "Configure VRF name\n"
#define SESSION_NAME_STR       "Specify bfd session name\n"
#define SET_SESSION_NAME_STR   "bfd session name\n"
#define SESSION_MODE_STR       "Specify bfd session mode\n"
#define APPLY_SESSION_MODE_STR "Enable bfd mode\n"

/*
 * Prototypes.
 */
static bool
bfd_cli_is_single_hop(struct vty *vty)
{
	return strstr(VTY_CURR_XPATH, "/single-hop") != NULL;
}

static bool bfd_cli_is_sbfd_echo(struct vty *vty)
{
	return strstr(VTY_CURR_XPATH, "/sbfd-echo") != NULL;
}


static bool
bfd_cli_is_profile(struct vty *vty)
{
	return strstr(VTY_CURR_XPATH, "/bfd/profile") != NULL;
}

static bool bfd_cli_name_too_long(struct vty *vty, const char *ifname, const char *vrf,
				  const char *bfdname)
{
	if (ifname && strlen(ifname) >= IFNAMSIZ) {
		vty_out(vty, "%% ERROR: interface name longer than %d bytes\n", IFNAMSIZ - 1);
		return true;
	}
	if (vrf && strlen(vrf) > VRF_NAMSIZ) {
		vty_out(vty, "%% ERROR: VRF name longer than %d bytes\n", VRF_NAMSIZ);
		return true;
	}
	if (bfdname && strlen(bfdname) > BFD_NAME_SIZE) {
		vty_out(vty, "%% ERROR: bfd name longer than %d bytes\n", BFD_NAME_SIZE);
		return true;
	}
	return false;
}

/*
 * Functions.
 */
DEFPY_YANG_NOSH(
	bfd_enter, bfd_enter_cmd,
	"bfd",
	"Configure BFD peers\n")
{
	int ret;

	nb_cli_enqueue_change(vty, "/frr-bfdd:bfdd/bfd", NB_OP_CREATE, NULL);
	ret = nb_cli_apply_changes(vty, NULL);
	if (ret == CMD_SUCCESS)
		VTY_PUSH_XPATH(BFD_NODE, "/frr-bfdd:bfdd/bfd");

	return ret;
}

DEFUN_YANG(
	bfd_config_reset, bfd_config_reset_cmd,
	"no bfd",
	NO_STR
	"Configure BFD peers\n")
{
	nb_cli_enqueue_change(vty, "/frr-bfdd:bfdd/bfd", NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_header(struct vty *vty,
			 const struct lyd_node *dnode
			 __attribute__((__unused__)),
			 bool show_defaults __attribute__((__unused__)))
{
	vty_out(vty, "!\nbfd\n");
}

void bfd_cli_show_header_end(struct vty *vty, const struct lyd_node *dnode
			     __attribute__((__unused__)))
{
	vty_out(vty, "exit\n");
	vty_out(vty, "!\n");
}

DEFPY_YANG_NOSH(
	bfd_peer_enter, bfd_peer_enter_cmd,
	"peer <A.B.C.D|X:X::X:X>$peer [{multihop$multihop|local-address <A.B.C.D|X:X::X:X>|interface IFNAME$ifname|vrf NAME}]",
	PEER_STR
	PEER_IPV4_STR
	PEER_IPV6_STR
	MHOP_STR
	LOCAL_STR
	LOCAL_IPV4_STR
	LOCAL_IPV6_STR
	INTERFACE_STR
	LOCAL_INTF_STR
	VRF_STR
	VRF_NAME_STR)
{
	int ret, slen;
	char source_str[INET6_ADDRSTRLEN + 32];
	char xpath[XPATH_MAXLEN], xpath_srcaddr[XPATH_MAXLEN + 32];

	if (multihop) {
		if (!local_address_str) {
			vty_out(vty,
				"%% local-address is required when using multihop\n");
			return CMD_WARNING_CONFIG_FAILED;
		}
		if (ifname) {
			vty_out(vty,
				"%% interface is prohibited when using multihop\n");
			return CMD_WARNING_CONFIG_FAILED;
		}
		snprintf(source_str, sizeof(source_str), "[source-addr='%s']",
			 local_address_str);
	} else
		source_str[0] = 0;

	if (bfd_cli_name_too_long(vty, ifname, vrf, NULL))
		return CMD_WARNING_CONFIG_FAILED;

	slen = snprintf(xpath, sizeof(xpath),
			"/frr-bfdd:bfdd/bfd/sessions/%s%s[dest-addr='%s']",
			multihop ? "multi-hop" : "single-hop", source_str,
			peer_str);
	if (ifname)
		slen += snprintf(xpath + slen, sizeof(xpath) - slen,
				 "[interface='%s']", ifname);
	else if (!multihop)
		slen += snprintf(xpath + slen, sizeof(xpath) - slen,
				 "[interface='*']");
	if (vrf)
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", vrf);
	else
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']",
			 VRF_DEFAULT_NAME);

	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	if (multihop == NULL && local_address_str != NULL) {
		snprintf(xpath_srcaddr, sizeof(xpath_srcaddr),
			 "%s/source-addr", xpath);
		nb_cli_enqueue_change(vty, xpath_srcaddr, NB_OP_MODIFY,
				      local_address_str);
	}

	/* Apply settings immediately. */
	ret = nb_cli_apply_changes(vty, NULL);
	if (ret == CMD_SUCCESS)
		VTY_PUSH_XPATH(BFD_PEER_NODE, xpath);

	return ret;
}

DEFPY_YANG(
	bfd_no_peer, bfd_no_peer_cmd,
	"no peer <A.B.C.D|X:X::X:X>$peer [{multihop$multihop|local-address <A.B.C.D|X:X::X:X>|interface IFNAME$ifname|vrf NAME}]",
	NO_STR
	PEER_STR
	PEER_IPV4_STR
	PEER_IPV6_STR
	MHOP_STR
	LOCAL_STR
	LOCAL_IPV4_STR
	LOCAL_IPV6_STR
	INTERFACE_STR
	LOCAL_INTF_STR
	VRF_STR
	VRF_NAME_STR)
{
	int slen;
	char xpath[XPATH_MAXLEN];
	char source_str[INET6_ADDRSTRLEN + 32];

	if (multihop) {
		if (!local_address_str) {
			vty_out(vty,
				"%% local-address is required when using multihop\n");
			return CMD_WARNING_CONFIG_FAILED;
		}
		if (ifname) {
			vty_out(vty,
				"%% interface is prohibited when using multihop\n");
			return CMD_WARNING_CONFIG_FAILED;
		}
		snprintf(source_str, sizeof(source_str), "[source-addr='%s']",
			 local_address_str);
	} else
		source_str[0] = 0;

	if (bfd_cli_name_too_long(vty, ifname, vrf, NULL))
		return CMD_WARNING_CONFIG_FAILED;

	slen = snprintf(xpath, sizeof(xpath),
			"/frr-bfdd:bfdd/bfd/sessions/%s%s[dest-addr='%s']",
			multihop ? "multi-hop" : "single-hop", source_str,
			peer_str);
	if (ifname)
		slen += snprintf(xpath + slen, sizeof(xpath) - slen,
				 "[interface='%s']", ifname);
	else if (!multihop)
		slen += snprintf(xpath + slen, sizeof(xpath) - slen,
				 "[interface='*']");
	if (vrf)
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", vrf);
	else
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']",
			 VRF_DEFAULT_NAME);

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	/* Apply settings immediately. */
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG_NOSH(
	sbfd_echo_peer_enter, sbfd_echo_peer_enter_cmd,
	"peer <A.B.C.D|X:X::X:X>$peer bfd-mode sbfd-echo bfd-name BFDNAME$bfdname \
	[multihop$multihop] local-address <A.B.C.D|X:X::X:X> [vrf NAME] \
	srv6-source-ipv6 X:X::X:X srv6-encap-data X:X::X:X...",
	PEER_STR
	PEER_IPV4_STR
	PEER_IPV6_STR
	SESSION_MODE_STR
	"Enable sbfd-echo mode\n"
	SESSION_NAME_STR
	SET_SESSION_NAME_STR
	MHOP_STR
	LOCAL_STR
	LOCAL_IPV4_STR
	LOCAL_IPV6_STR
	VRF_STR
	VRF_NAME_STR
	"Configure source ipv6 address for srv6 encap\n"
	LOCAL_IPV6_STR
	"Configure sidlist data for srv6 encap\n"
	"X:X::X:X IPv6 sid address\n")
{
	int ret, slen, data_idx = 11;
	char xpath[XPATH_MAXLEN], xpath_sl[XPATH_MAXLEN + 32], xpath_mh[XPATH_MAXLEN + 32];

	if (!bfdname) {
		vty_out(vty, "%% ERROR: bfd name is required\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (strcmp(peer_str, local_address_str)) {
		vty_out(vty,
			"%% ERROR: peer and local-address must be the same in sbfd-echo mode\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (bfd_cli_name_too_long(vty, NULL, vrf, bfdname))
		return CMD_WARNING_CONFIG_FAILED;

	slen = snprintf(xpath, sizeof(xpath),
			"/frr-bfdd:bfdd/bfd/sessions/sbfd-echo[source-addr='%s'][bfd-name='%s']",
			local_address_str, bfdname);

	if (vrf) {
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", vrf);
		data_idx += 2;
	} else
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", VRF_DEFAULT_NAME);

	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);

	if (multihop) {
		snprintf(xpath_mh, sizeof(xpath_mh), "%s/multi-hop", xpath);
		nb_cli_enqueue_change(vty, xpath_mh, NB_OP_MODIFY, "true");
		data_idx += 1;
	}

	for (int i = data_idx; i < argc; i++) {
		snprintf(xpath_sl, sizeof(xpath_sl), "%s/srv6-encap-data", xpath);
		nb_cli_enqueue_change(vty, xpath_sl, NB_OP_CREATE, argv[i]->arg);
	}

	snprintf(xpath_sl, sizeof(xpath_sl), "%s/srv6-source-ipv6", xpath);
	nb_cli_enqueue_change(vty, xpath_sl, NB_OP_MODIFY, srv6_source_ipv6_str);

	snprintf(xpath_sl, sizeof(xpath_sl), "%s/dest-addr", xpath);
	nb_cli_enqueue_change(vty, xpath_sl, NB_OP_MODIFY, peer_str);

	/* Apply settings immediately. */
	ret = nb_cli_apply_changes(vty, NULL);
	if (ret == CMD_SUCCESS)
		VTY_PUSH_XPATH(BFD_PEER_NODE, xpath);

	return ret;
}

DEFPY_YANG(
	sbfd_echo_no_peer, sbfd_echo_no_peer_cmd,
	"no peer <A.B.C.D|X:X::X:X>$peer bfd-mode sbfd-echo bfd-name BFDNAME$bfdname \
	[multihop$multihop] local-address <A.B.C.D|X:X::X:X> [vrf NAME] \
	srv6-source-ipv6 X:X::X:X srv6-encap-data X:X::X:X...",
	NO_STR
	PEER_STR
	PEER_IPV4_STR
	PEER_IPV6_STR
	SESSION_MODE_STR
	"Enable sbfd-echo mode\n"
	SESSION_NAME_STR
	SET_SESSION_NAME_STR
	MHOP_STR
	LOCAL_STR
	LOCAL_IPV4_STR
	LOCAL_IPV6_STR
	VRF_STR
	VRF_NAME_STR
	"Configure source ipv6 address for srv6 encap\n"
	LOCAL_IPV6_STR
	"Configure sidlist data for srv6 encap\n"
	"X:X::X:X IPv6 sid address\n")
{
	int slen;
	char xpath[XPATH_MAXLEN];

	if (bfd_cli_name_too_long(vty, NULL, vrf, bfdname))
		return CMD_WARNING_CONFIG_FAILED;

	slen = snprintf(xpath, sizeof(xpath),
			"/frr-bfdd:bfdd/bfd/sessions/sbfd-echo[source-addr='%s'][bfd-name='%s']",
			local_address_str, bfdname);

	if (vrf)
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", vrf);
	else
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", VRF_DEFAULT_NAME);

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	/* Apply settings immediately. */
	return nb_cli_apply_changes(vty, NULL);
}


DEFPY_YANG_NOSH(
	sbfd_init_peer_enter, sbfd_init_peer_enter_cmd,
	"peer <A.B.C.D|X:X::X:X>$peer bfd-mode sbfd-init bfd-name BFDNAME$bfdname \
	[multihop$multihop] local-address <A.B.C.D|X:X::X:X> [vrf NAME] \
	remote-discr (1-4294967295)$discr srv6-source-ipv6 X:X::X:X srv6-encap-data X:X::X:X...",
	PEER_STR
	PEER_IPV4_STR
	PEER_IPV6_STR
	SESSION_MODE_STR
	"Enable sbfd-init mode\n"
	SESSION_NAME_STR
	SET_SESSION_NAME_STR
	MHOP_STR
	LOCAL_STR
	LOCAL_IPV4_STR
	LOCAL_IPV6_STR
	VRF_STR
	VRF_NAME_STR
	"Configure bfd session remote discriminator\n"
	"Configure remote discriminator\n"
	"Configure source ipv6 address for srv6 encap\n"
	LOCAL_IPV6_STR
	"Configure sidlist data for srv6 encap\n"
	"X:X::X:X IPv6 sid address\n")
{
	int ret, slen, data_idx = 13;
	char xpath[XPATH_MAXLEN], xpath_sl[XPATH_MAXLEN + 32], xpath_rd[XPATH_MAXLEN + 32],
		xpath_mh[XPATH_MAXLEN + 32];
	struct ipaddr peer_addr = { 0 };
	struct ipaddr local_addr = { 0 };

	if (!bfdname) {
		vty_out(vty, "%% ERROR: bfd name is required\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	str2ipaddr(peer_str, &peer_addr);
	if (peer_addr.ipa_type == AF_UNSPEC) {
		vty_out(vty, "%% ERROR: peer is invalid address\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	str2ipaddr(local_address_str, &local_addr);
	if (local_addr.ipa_type == AF_UNSPEC) {
		vty_out(vty, "%% ERROR: local_address is invalid address\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (peer_addr.ipa_type != local_addr.ipa_type) {
		vty_out(vty, "%% ERROR: peer and local_address are not the same ip version\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (bfd_cli_name_too_long(vty, NULL, vrf, bfdname))
		return CMD_WARNING_CONFIG_FAILED;

	slen = snprintf(xpath, sizeof(xpath),
			"/frr-bfdd:bfdd/bfd/sessions/sbfd-init[source-addr='%s'][dest-addr='%s'][bfd-name='%s']",
			local_address_str, peer_str, bfdname);

	if (vrf) {
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", vrf);
		data_idx += 2;
	} else
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", VRF_DEFAULT_NAME);

	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);

	if (multihop) {
		snprintf(xpath_mh, sizeof(xpath_mh), "%s/multi-hop", xpath);
		nb_cli_enqueue_change(vty, xpath_mh, NB_OP_MODIFY, "true");
		data_idx += 1;
	}

	if (srv6_source_ipv6_str) {
		for (int i = data_idx; i < argc; i++) {
			snprintf(xpath_sl, sizeof(xpath_sl), "%s/srv6-encap-data", xpath);
			nb_cli_enqueue_change(vty, xpath_sl, NB_OP_CREATE, argv[i]->arg);
		}

		snprintf(xpath_sl, sizeof(xpath_sl), "%s/srv6-source-ipv6", xpath);
		nb_cli_enqueue_change(vty, xpath_sl, NB_OP_MODIFY, srv6_source_ipv6_str);
	}

	snprintf(xpath_rd, sizeof(xpath_rd), "%s/remote-discr", xpath);
	nb_cli_enqueue_change(vty, xpath_rd, NB_OP_MODIFY, discr_str);

	/* Apply settings immediately. */
	ret = nb_cli_apply_changes(vty, NULL);
	if (ret == CMD_SUCCESS)
		VTY_PUSH_XPATH(BFD_PEER_NODE, xpath);

	return ret;
}

DEFPY_YANG(
	sbfd_init_no_peer, sbfd_init_no_peer_cmd,
	"no peer <A.B.C.D|X:X::X:X>$peer bfd-mode sbfd-init bfd-name BFDNAME$bfdname \
	[multihop$multihop] local-address <A.B.C.D|X:X::X:X> [vrf NAME] \
	remote-discr (0-4294967295)$discr srv6-source-ipv6 X:X::X:X srv6-encap-data X:X::X:X...",
	NO_STR
	PEER_STR
	PEER_IPV4_STR
	PEER_IPV6_STR
	SESSION_MODE_STR
	"Enable sbfd-init mode\n"
	SESSION_NAME_STR
	SET_SESSION_NAME_STR
	MHOP_STR
	LOCAL_STR
	LOCAL_IPV4_STR
	LOCAL_IPV6_STR
	VRF_STR
	VRF_NAME_STR
	"Configure bfd session remote discriminator\n"
	"Configure remote discriminator\n"
	"Configure source ipv6 address for srv6 encap\n"
	LOCAL_IPV6_STR
	"Configure sidlist data for srv6 encap\n"
	"X:X::X:X IPv6 sid address\n")
{
	int slen;
	char xpath[XPATH_MAXLEN];

	if (bfd_cli_name_too_long(vty, NULL, vrf, bfdname))
		return CMD_WARNING_CONFIG_FAILED;

	slen = snprintf(xpath, sizeof(xpath),
			"/frr-bfdd:bfdd/bfd/sessions/sbfd-init[source-addr='%s'][dest-addr='%s'][bfd-name='%s']",
			local_address_str, peer_str, bfdname);

	if (vrf)
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", vrf);
	else
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", VRF_DEFAULT_NAME);

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	/* Apply settings immediately. */
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG_NOSH(
	sbfd_init_peer_raw_enter, sbfd_init_peer_raw_enter_cmd,
	"peer <A.B.C.D|X:X::X:X>$peer bfd-mode sbfd-init bfd-name BFDNAME$bfdname \
	[multihop$multihop] local-address <A.B.C.D|X:X::X:X> [vrf NAME] \
	remote-discr (1-4294967295)$discr",
	PEER_STR
	PEER_IPV4_STR
	PEER_IPV6_STR
	SESSION_MODE_STR
	"Enable sbfd-init mode\n"
	SESSION_NAME_STR
	SET_SESSION_NAME_STR
	MHOP_STR
	LOCAL_STR
	LOCAL_IPV4_STR
	LOCAL_IPV6_STR
	VRF_STR
	VRF_NAME_STR
	"Configure bfd session remote discriminator\n"
	"Configure remote discriminator\n")
{
	int ret, slen;
	char xpath[XPATH_MAXLEN], xpath_rd[XPATH_MAXLEN + 32], xpath_mh[XPATH_MAXLEN + 32];
	struct ipaddr peer_addr = { 0 };
	struct ipaddr local_addr = { 0 };

	if (!bfdname) {
		vty_out(vty, "%% ERROR: bfd name is required\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	str2ipaddr(peer_str, &peer_addr);
	if (peer_addr.ipa_type == AF_UNSPEC) {
		vty_out(vty, "%% ERROR: peer is invalid address\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	str2ipaddr(local_address_str, &local_addr);
	if (local_addr.ipa_type == AF_UNSPEC) {
		vty_out(vty, "%% ERROR: local_address is invalid address\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (peer_addr.ipa_type != local_addr.ipa_type) {
		vty_out(vty, "%% ERROR: peer and local_address are not the same ip version\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (bfd_cli_name_too_long(vty, NULL, vrf, bfdname))
		return CMD_WARNING_CONFIG_FAILED;

	slen = snprintf(xpath, sizeof(xpath),
			"/frr-bfdd:bfdd/bfd/sessions/sbfd-init[source-addr='%s'][dest-addr='%s'][bfd-name='%s']",
			local_address_str, peer_str, bfdname);

	if (vrf)
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", vrf);
	else
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", VRF_DEFAULT_NAME);

	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);

	if (multihop) {
		snprintf(xpath_mh, sizeof(xpath_mh), "%s/multi-hop", xpath);
		nb_cli_enqueue_change(vty, xpath_mh, NB_OP_MODIFY, "true");
	}

	snprintf(xpath_rd, sizeof(xpath_rd), "%s/remote-discr", xpath);
	nb_cli_enqueue_change(vty, xpath_rd, NB_OP_MODIFY, discr_str);

	/* Apply settings immediately. */
	ret = nb_cli_apply_changes(vty, NULL);
	if (ret == CMD_SUCCESS)
		VTY_PUSH_XPATH(BFD_PEER_NODE, xpath);

	return ret;
}

DEFPY_YANG(
	sbfd_init_no_peer_raw, sbfd_init_no_peer_raw_cmd,
	"no peer <A.B.C.D|X:X::X:X>$peer bfd-mode sbfd-init bfd-name BFDNAME$bfdname \
	[multihop$multihop] local-address <A.B.C.D|X:X::X:X> [vrf NAME] \
	remote-discr (0-4294967295)$discr",
	NO_STR
	PEER_STR
	PEER_IPV4_STR
	PEER_IPV6_STR
	SESSION_MODE_STR
	"Enable sbfd-init mode\n"
	SESSION_NAME_STR
	SET_SESSION_NAME_STR
	MHOP_STR
	LOCAL_STR
	LOCAL_IPV4_STR
	LOCAL_IPV6_STR
	VRF_STR
	VRF_NAME_STR
	"Configure bfd session remote discriminator\n"
	"Configure remote discriminator\n")
{
	int slen;
	char xpath[XPATH_MAXLEN];

	if (bfd_cli_name_too_long(vty, NULL, vrf, bfdname))
		return CMD_WARNING_CONFIG_FAILED;

	slen = snprintf(xpath, sizeof(xpath),
			"/frr-bfdd:bfdd/bfd/sessions/sbfd-init[source-addr='%s'][dest-addr='%s'][bfd-name='%s']",
			local_address_str, peer_str, bfdname);

	if (vrf)
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", vrf);
	else
		snprintf(xpath + slen, sizeof(xpath) - slen, "[vrf='%s']", VRF_DEFAULT_NAME);

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	/* Apply settings immediately. */
	return nb_cli_apply_changes(vty, NULL);
}

static const char *_bfd_cli_bfd_mode_type_to_string(enum bfd_mode_type mode)
{
	switch (mode) {
	case BFD_MODE_TYPE_BFD:
		return "bfd";
	case BFD_MODE_TYPE_SBFD_ECHO:
		return "sbfd-echo";
	case BFD_MODE_TYPE_SBFD_INIT:
		return "sbfd-init";
	default:
		return "Unknown";
	}
}

struct sidlist_show_iter {
	char buf[INET6_ADDRSTRLEN * SRV6_MAX_SEGS];
};

static int sidlist_show_iter_cb(const struct lyd_node *dnode, void *arg)
{
	struct sidlist_show_iter *iter = arg;
	const char *addr;

	addr = yang_dnode_get_string(dnode, NULL);

	strlcat(iter->buf, addr, INET6_ADDRSTRLEN * SRV6_MAX_SEGS);
	strlcat(iter->buf, " ", INET6_ADDRSTRLEN * SRV6_MAX_SEGS);

	return YANG_ITER_CONTINUE;
}

static void _bfd_cli_show_peer(struct vty *vty, const struct lyd_node *dnode,
			       bool show_defaults __attribute__((__unused__)), bool mhop,
			       uint32_t bfd_mode)
{
	const char *vrf = yang_dnode_get_string(dnode, "vrf");
	struct sidlist_show_iter iter = { 0 };

	vty_out(vty, " peer %s", yang_dnode_get_string(dnode, "./dest-addr"));
	if (bfd_mode == BFD_MODE_TYPE_BFD) {
		if (mhop)
			vty_out(vty, " multihop");

		if (yang_dnode_exists(dnode, "./source-addr"))
			vty_out(vty, " local-address %s",
				yang_dnode_get_string(dnode, "./source-addr"));

		if (strcmp(vrf, VRF_DEFAULT_NAME))
			vty_out(vty, " vrf %s", vrf);

		if (!mhop) {
			const char *ifname = yang_dnode_get_string(dnode, "./interface");

			if (strcmp(ifname, "*"))
				vty_out(vty, " interface %s", ifname);
		}
		vty_out(vty, "\n");
	} else if (bfd_mode == BFD_MODE_TYPE_SBFD_ECHO || bfd_mode == BFD_MODE_TYPE_SBFD_INIT) {
		vty_out(vty, " bfd-mode %s", _bfd_cli_bfd_mode_type_to_string(bfd_mode));

		if (yang_dnode_exists(dnode, "bfd-name"))
			vty_out(vty, " bfd-name %s", yang_dnode_get_string(dnode, "bfd-name"));

		if (mhop)
			vty_out(vty, " multihop");

		if (yang_dnode_exists(dnode, "source-addr"))
			vty_out(vty, " local-address %s",
				yang_dnode_get_string(dnode, "source-addr"));

		if (strcmp(vrf, VRF_DEFAULT_NAME))
			vty_out(vty, " vrf %s", vrf);

		if (bfd_mode == BFD_MODE_TYPE_SBFD_INIT) {
			if (yang_dnode_exists(dnode, "remote-discr"))
				vty_out(vty, " remote-discr %u",
					yang_dnode_get_uint32(dnode, "remote-discr"));
		}

		if (yang_dnode_exists(dnode, "srv6-source-ipv6"))
			vty_out(vty, " srv6-source-ipv6 %s",
				yang_dnode_get_string(dnode, "srv6-source-ipv6"));

		if (yang_dnode_exists(dnode, "srv6-encap-data")) {
			yang_dnode_iterate(sidlist_show_iter_cb, &iter, dnode, "./srv6-encap-data");
			vty_out(vty, " srv6-encap-data %s", iter.buf);
		}

		vty_out(vty, "\n");
	}
}

void bfd_cli_show_single_hop_peer(struct vty *vty, const struct lyd_node *dnode,
				  bool show_defaults)
{
	_bfd_cli_show_peer(vty, dnode, show_defaults, false, BFD_MODE_TYPE_BFD);
}

void bfd_cli_show_multi_hop_peer(struct vty *vty, const struct lyd_node *dnode,
				 bool show_defaults)
{
	_bfd_cli_show_peer(vty, dnode, show_defaults, true, BFD_MODE_TYPE_BFD);
}

void bfd_cli_show_sbfd_echo_peer(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	bool mhop = yang_dnode_exists(dnode, "multi-hop");

	_bfd_cli_show_peer(vty, dnode, show_defaults, mhop, BFD_MODE_TYPE_SBFD_ECHO);
}

void bfd_cli_show_sbfd_init_peer(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	bool mhop = yang_dnode_exists(dnode, "multi-hop");

	_bfd_cli_show_peer(vty, dnode, show_defaults, mhop, BFD_MODE_TYPE_SBFD_INIT);
}

void bfd_cli_show_peer_end(struct vty *vty, const struct lyd_node *dnode
			   __attribute__((__unused__)))
{
	vty_out(vty, " exit\n");
	vty_out(vty, " !\n");
}

DEFPY_YANG(
	bfd_peer_shutdown, bfd_peer_shutdown_cmd,
	"[no] shutdown",
	NO_STR
	"Disable BFD peer\n")
{
	nb_cli_enqueue_change(vty, "./administrative-down", NB_OP_MODIFY,
			      no ? "false" : "true");
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_shutdown(struct vty *vty, const struct lyd_node *dnode,
			   bool show_defaults)
{
	vty_out(vty, "  %sshutdown\n",
		yang_dnode_get_bool(dnode, NULL) ? "" : "no ");
}

DEFPY_YANG(
	bfd_peer_passive, bfd_peer_passive_cmd,
	"[no] passive-mode",
	NO_STR
	"Don't attempt to start sessions\n")
{
	nb_cli_enqueue_change(vty, "./passive-mode", NB_OP_MODIFY,
			      no ? "false" : "true");
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_passive(struct vty *vty, const struct lyd_node *dnode,
			  bool show_defaults)
{
	vty_out(vty, "  %spassive-mode\n",
		yang_dnode_get_bool(dnode, NULL) ? "" : "no ");
}

DEFPY_YANG(bfd_peer_log_session_changes, bfd_peer_log_session_changes_cmd,
	   "[no] log-session-changes",
	   NO_STR
	   "Log Up/Down changes for the session\n")
{
	nb_cli_enqueue_change(vty, "./log-session-changes", NB_OP_MODIFY, no ? "false" : "true");
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_log_session_changes(struct vty *vty, const struct lyd_node *dnode,
				      bool show_defaults)
{
	vty_out(vty, "  %slog-session-changes\n", yang_dnode_get_bool(dnode, NULL) ? "" : "no ");
}

DEFPY_YANG(
	bfd_peer_minimum_ttl, bfd_peer_minimum_ttl_cmd,
	"[no] minimum-ttl (1-254)$ttl",
	NO_STR
	"Expect packets with at least this TTL\n"
	"Minimum TTL expected\n")
{
	if (bfd_cli_is_single_hop(vty)) {
		vty_out(vty, "%% Minimum TTL is only available for multi hop sessions.\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	if (no)
		nb_cli_enqueue_change(vty, "./minimum-ttl", NB_OP_DESTROY,
				      NULL);
	else
		nb_cli_enqueue_change(vty, "./minimum-ttl", NB_OP_MODIFY,
				      ttl_str);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(
	no_bfd_peer_minimum_ttl, no_bfd_peer_minimum_ttl_cmd,
	"no minimum-ttl",
	NO_STR
	"Expect packets with at least this TTL\n")
{
	nb_cli_enqueue_change(vty, "./minimum-ttl", NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_minimum_ttl(struct vty *vty, const struct lyd_node *dnode,
			      bool show_defaults)
{
	vty_out(vty, "  minimum-ttl %s\n", yang_dnode_get_string(dnode, NULL));
}

DEFPY_YANG(
	bfd_peer_mult, bfd_peer_mult_cmd,
	"[no] detect-multiplier ![(1-255)$multiplier]",
	NO_STR
	"Configure peer detection multiplier\n"
	"Configure peer detection multiplier value\n")
{
	nb_cli_enqueue_change(vty, "./detection-multiplier", no ? NB_OP_DESTROY : NB_OP_MODIFY,
			      multiplier_str);
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_mult(struct vty *vty, const struct lyd_node *dnode,
		       bool show_defaults)
{
	vty_out(vty, "  detect-multiplier %s\n",
		yang_dnode_get_string(dnode, NULL));
}

DEFPY_YANG(
	bfd_peer_rx, bfd_peer_rx_cmd,
	"[no] receive-interval ![(10-4294967)$interval]",
	NO_STR
	"Configure peer receive interval\n"
	"Configure peer receive interval value in milliseconds\n")
{
	char value[32];

	snprintfrr(value, sizeof(value), "%" PRId64, interval * 1000);
	nb_cli_enqueue_change(vty, "./required-receive-interval", no ? NB_OP_DESTROY : NB_OP_MODIFY,
			      value);

	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_rx(struct vty *vty, const struct lyd_node *dnode,
		     bool show_defaults)
{
	uint32_t value = yang_dnode_get_uint32(dnode, NULL);

	vty_out(vty, "  receive-interval %u\n", value / 1000);
}

DEFPY_YANG(
	bfd_peer_tx, bfd_peer_tx_cmd,
	"[no] transmit-interval ![(10-4294967)$interval]",
	NO_STR
	"Configure peer transmit interval\n"
	"Configure peer transmit interval value in milliseconds\n")
{
	char value[32];

	snprintfrr(value, sizeof(value), "%" PRId64, interval * 1000);
	nb_cli_enqueue_change(vty, "./desired-transmission-interval",
			      no ? NB_OP_DESTROY : NB_OP_MODIFY, value);

	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_tx(struct vty *vty, const struct lyd_node *dnode,
		     bool show_defaults)
{
	uint32_t value = yang_dnode_get_uint32(dnode, NULL);

	vty_out(vty, "  transmit-interval %u\n", value / 1000);
}

DEFPY_YANG(
	bfd_peer_demand, bfd_peer_demand_cmd,
	"[no] demand-mode",
	NO_STR
	"Configure demand mode\n")
{
	nb_cli_enqueue_change(vty, "./demand-mode", NB_OP_MODIFY, no ? "false" : "true");
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_demand(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	vty_out(vty, "  %sdemand-mode\n", yang_dnode_get_bool(dnode, NULL) ? "" : "no ");
}

DEFPY_YANG(
	bfd_peer_echo, bfd_peer_echo_cmd,
	"[no] echo-mode",
	NO_STR
	"Configure echo mode\n")
{
	if (!bfd_cli_is_profile(vty) && !bfd_cli_is_single_hop(vty)) {
		vty_out(vty,
			"%% Echo mode is only available for single hop sessions.\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	nb_cli_enqueue_change(vty, "./echo-mode", NB_OP_MODIFY,
			      no ? "false" : "true");
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_echo(struct vty *vty, const struct lyd_node *dnode,
		       bool show_defaults)
{
	vty_out(vty, "  %secho-mode\n",
		yang_dnode_get_bool(dnode, NULL) ? "" : "no ");
}

DEFPY_YANG(
	bfd_peer_echo_interval, bfd_peer_echo_interval_cmd,
	"[no] echo-interval ![(10-4294967)$interval]",
	NO_STR
	"Configure peer echo intervals\n"
	"Configure peer echo rx/tx intervals value in milliseconds\n")
{
	char value[32];

	if (!bfd_cli_is_profile(vty) && !bfd_cli_is_single_hop(vty) && !bfd_cli_is_sbfd_echo(vty)) {
		vty_out(vty,
			"%% Echo mode is only available for single hop or sbfd echo sessions.\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	snprintfrr(value, sizeof(value), "%" PRId64, interval * 1000);
	nb_cli_enqueue_change(vty, "./desired-echo-transmission-interval",
			      no ? NB_OP_DESTROY : NB_OP_MODIFY, value);
	nb_cli_enqueue_change(vty, "./required-echo-receive-interval",
			      no ? NB_OP_DESTROY : NB_OP_MODIFY, value);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(
	bfd_peer_echo_transmit_interval, bfd_peer_echo_transmit_interval_cmd,
	"[no] echo transmit-interval ![(10-4294967)$interval]",
	NO_STR
	"Configure peer echo intervals\n"
	"Configure desired transmit interval\n"
	"Configure interval value in milliseconds\n")
{
	char value[32];

	if (!bfd_cli_is_profile(vty) && !bfd_cli_is_single_hop(vty) && !bfd_cli_is_sbfd_echo(vty)) {
		vty_out(vty,
			"%% Echo mode is only available for single hop or sbfd echo sessions.\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	snprintfrr(value, sizeof(value), "%" PRId64, interval * 1000);
	nb_cli_enqueue_change(vty, "./desired-echo-transmission-interval",
			      no ? NB_OP_DESTROY : NB_OP_MODIFY, value);

	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_desired_echo_transmission_interval(
	struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	uint32_t value = yang_dnode_get_uint32(dnode, NULL);

	vty_out(vty, "  echo transmit-interval %u\n", value / 1000);
}

DEFPY_YANG(
	bfd_peer_echo_receive_interval, bfd_peer_echo_receive_interval_cmd,
	"[no] echo receive-interval ![<disabled$disabled|(10-4294967)$interval>]",
	NO_STR
	"Configure peer echo intervals\n"
	"Configure required receive interval\n"
	"Disable echo packets receive\n"
	"Configure interval value in milliseconds\n")
{
	char value[32];

	if (!bfd_cli_is_profile(vty) && !bfd_cli_is_single_hop(vty) && !bfd_cli_is_sbfd_echo(vty)) {
		vty_out(vty,
			"%% Echo mode is only available for single hop or sbfd echo sessions.\n");
		return CMD_WARNING_CONFIG_FAILED;
	}


	if (disabled)
		snprintf(value, sizeof(value), "0");
	else
		snprintfrr(value, sizeof(value), "%" PRId64, interval * 1000);

	nb_cli_enqueue_change(vty, "./required-echo-receive-interval",
			      no ? NB_OP_DESTROY : NB_OP_MODIFY, value);

	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_required_echo_receive_interval(struct vty *vty,
						 const struct lyd_node *dnode,
						 bool show_defaults)
{
	uint32_t value = yang_dnode_get_uint32(dnode, NULL);

	if (value)
		vty_out(vty, "  echo receive-interval %u\n", value / 1000);
	else
		vty_out(vty, "  echo receive-interval disabled\n");
}

DEFPY_YANG(bfd_peer_auth, bfd_peer_auth_cmd,
	   "[no] authentication key-chain NAME$keychain_name",
	   NO_STR
	   "Configure BFD peer authentication\n"
	   "Authentication key chain\n"
	   "Authentication key chain name\n")
{
	if (no) {
		nb_cli_enqueue_change(vty, "./authentication-key-chain", NB_OP_DESTROY, NULL);
		return nb_cli_apply_changes(vty, NULL);
	}

	nb_cli_enqueue_change(vty, "./authentication-key-chain", NB_OP_MODIFY, keychain_name);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(bfd_peer_auth_meticulous, bfd_peer_auth_meticulous_cmd,
	   "[no] authentication algorithm meticulous",
	   NO_STR
	   "Configure BFD peer authentication\n"
	   "Authentication algorithm configuration\n"
	   "Use meticulous mode when using SHA-1 algorithm\n")
{
	if (no) {
		nb_cli_enqueue_change(vty, "./authentication-algorithm-meticulous", NB_OP_DESTROY,
				      NULL);
		return nb_cli_apply_changes(vty, NULL);
	}
	nb_cli_enqueue_change(vty, "./authentication-algorithm-meticulous", NB_OP_MODIFY, "true");
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_auth(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	const char *key_chain = yang_dnode_get_string(dnode, NULL);

	if (key_chain)
		vty_out(vty, "  authentication key-chain %s\n", key_chain);
}

void bfd_cli_show_auth_algorithm_meticulous(struct vty *vty, const struct lyd_node *dnode,
					    bool show_defaults)
{
	bool meticulous;

	meticulous = yang_dnode_get_bool(dnode, NULL);
	if (meticulous)
		vty_out(vty, "  authentication algorithm meticulous\n");
}

/*
 * Profile commands.
 */
DEFPY_YANG_NOSH(bfd_profile, bfd_profile_cmd,
	   "profile BFDPROF$name",
	   BFD_PROFILE_STR
	   BFD_PROFILE_NAME_STR)
{
	char xpath[XPATH_MAXLEN];
	int rv;

	snprintf(xpath, sizeof(xpath), "/frr-bfdd:bfdd/bfd/profile[name='%s']",
		 name);

	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);

	/* Apply settings immediately. */
	rv = nb_cli_apply_changes(vty, NULL);
	if (rv == CMD_SUCCESS)
		VTY_PUSH_XPATH(BFD_PROFILE_NODE, xpath);

	return CMD_SUCCESS;
}

DEFPY_YANG(no_bfd_profile, no_bfd_profile_cmd,
      "no profile BFDPROF$name",
      NO_STR
      BFD_PROFILE_STR
      BFD_PROFILE_NAME_STR)
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath), "/frr-bfdd:bfdd/bfd/profile[name='%s']",
		 name);

	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	/* Apply settings immediately. */
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_profile(struct vty *vty, const struct lyd_node *dnode,
			  bool show_defaults)
{
	vty_out(vty, " profile %s\n", yang_dnode_get_string(dnode, "name"));
}

DEFPY_YANG(bfd_profile_set_authentication_key_chain, bfd_profile_set_authentication_key_chain_cmd,
	   "[no] authentication key-chain NAME$keychain_name",
	   NO_STR
	   "Configure BFD profile authentication\n"
	   "Authentication key chain\n"
	   "Authentication key chain name\n")
{
	if (no)
		nb_cli_enqueue_change(vty, "./profile-authentication/authentication-key-chain",
				      NB_OP_DESTROY, NULL);
	else
		nb_cli_enqueue_change(vty, "./profile-authentication/authentication-key-chain",
				      NB_OP_MODIFY, keychain_name);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(bfd_profile_set_authentication_algorithm_meticulous, bfd_profile_set_authentication_algorithm_meticulous_cmd,
	   "[no] authentication algorithm meticulous",
	   NO_STR
	   "Configure BFD peer authentication\n"
	   "Authentication algorithm configuration\n"
	   "Use meticulous mode when using SHA-1 algorithm\n")
{
	if (no) {
		nb_cli_enqueue_change(vty,
				      "./profile-authentication/authentication-algorithm-meticulous",
				      NB_OP_DESTROY, NULL);
		return nb_cli_apply_changes(vty, NULL);
	}
	nb_cli_enqueue_change(vty, "./profile-authentication/authentication-algorithm-meticulous",
			      NB_OP_MODIFY, "true");
	return nb_cli_apply_changes(vty, NULL);
}

void bfd_cli_show_profile_authentication_key_chain(struct vty *vty, const struct lyd_node *dnode,
						   bool show_defaults)
{
	const char *key_chain = yang_dnode_get_string(dnode, NULL);

	if (key_chain && key_chain[0])
		vty_out(vty, "  authentication key-chain %s\n", key_chain);
}

void bfd_cli_show_profile_authentication_algorithm_meticulous(struct vty *vty,
							      const struct lyd_node *dnode,
							      bool show_defaults)
{
	bool meticulous;

	meticulous = yang_dnode_get_bool(dnode, NULL);
	if (meticulous)
		vty_out(vty, "  authentication algorithm meticulous\n");
}

ALIAS_YANG(bfd_peer_mult, bfd_profile_mult_cmd,
      "[no] detect-multiplier ![(1-255)$multiplier]",
      NO_STR
      "Configure peer detection multiplier\n"
      "Configure peer detection multiplier value\n")

ALIAS_YANG(bfd_peer_tx, bfd_profile_tx_cmd,
      "[no] transmit-interval ![(10-4294967)$interval]",
      NO_STR
      "Configure peer transmit interval\n"
      "Configure peer transmit interval value in milliseconds\n")

ALIAS_YANG(bfd_peer_rx, bfd_profile_rx_cmd,
      "[no] receive-interval ![(10-4294967)$interval]",
      NO_STR
      "Configure peer receive interval\n"
      "Configure peer receive interval value in milliseconds\n")

ALIAS_YANG(bfd_peer_shutdown, bfd_profile_shutdown_cmd,
      "[no] shutdown",
      NO_STR
      "Disable BFD peer\n")

ALIAS_YANG(bfd_peer_passive, bfd_profile_passive_cmd,
      "[no] passive-mode",
      NO_STR
      "Don't attempt to start sessions\n")

ALIAS_YANG(bfd_peer_log_session_changes, bfd_profile_log_session_changes_cmd,
	   "[no] log-session-changes", NO_STR "Log Up/Down session changes in the profile\n")

ALIAS_YANG(bfd_peer_minimum_ttl, bfd_profile_minimum_ttl_cmd,
      "[no] minimum-ttl (1-254)$ttl",
      NO_STR
      "Expect packets with at least this TTL\n"
      "Minimum TTL expected\n")

ALIAS_YANG(no_bfd_peer_minimum_ttl, no_bfd_profile_minimum_ttl_cmd,
      "no minimum-ttl",
      NO_STR
      "Expect packets with at least this TTL\n")

ALIAS_YANG(bfd_peer_demand, bfd_profile_demand_cmd,
      "[no] demand-mode",
      NO_STR
      "Configure demand mode\n")

ALIAS_YANG(bfd_peer_echo, bfd_profile_echo_cmd,
      "[no] echo-mode",
      NO_STR
      "Configure echo mode\n")

ALIAS_YANG(bfd_peer_echo_interval, bfd_profile_echo_interval_cmd,
      "[no] echo-interval ![(10-4294967)$interval]",
      NO_STR
      "Configure peer echo interval\n"
      "Configure peer echo interval value in milliseconds\n")

ALIAS_YANG(
	bfd_peer_echo_transmit_interval, bfd_profile_echo_transmit_interval_cmd,
	"[no] echo transmit-interval ![(10-4294967)$interval]",
	NO_STR
	"Configure peer echo intervals\n"
	"Configure desired transmit interval\n"
	"Configure interval value in milliseconds\n")

ALIAS_YANG(
	bfd_peer_echo_receive_interval, bfd_profile_echo_receive_interval_cmd,
	"[no] echo receive-interval ![<disabled$disabled|(10-4294967)$interval>]",
	NO_STR
	"Configure peer echo intervals\n"
	"Configure required receive interval\n"
	"Disable echo packets receive\n"
	"Configure interval value in milliseconds\n")

DEFPY_YANG(bfd_peer_profile, bfd_peer_profile_cmd,
      "[no] profile BFDPROF$pname",
      NO_STR
      "Use BFD profile settings\n"
      BFD_PROFILE_NAME_STR)
{
	if (no)
		nb_cli_enqueue_change(vty, "./profile", NB_OP_DESTROY, NULL);
	else
		nb_cli_enqueue_change(vty, "./profile", NB_OP_MODIFY, pname);

	return nb_cli_apply_changes(vty, NULL);
}

struct sbfd_reflector_range {
	uint32_t from;
	uint32_t to;
	char srcip[INET6_ADDRSTRLEN];
};

struct sbfd_reflector_range_list {
	struct sbfd_reflector_range *items;
	size_t count;
	size_t cap;
};

static void sbfd_range_list_fini(struct sbfd_reflector_range_list *list)
{
	XFREE(MTYPE_TMP, list->items);
	list->count = 0;
	list->cap = 0;
}

static void sbfd_range_list_push(struct sbfd_reflector_range_list *list, uint32_t from,
				 uint32_t to, const char *srcip)
{
	if (list->count == list->cap) {
		list->cap = list->cap ? list->cap * 2 : 16;
		list->items = XREALLOC(MTYPE_TMP, list->items, list->cap * sizeof(*list->items));
	}

	list->items[list->count].from = from;
	list->items[list->count].to = to;
	strlcpy(list->items[list->count].srcip, srcip, sizeof(list->items[list->count].srcip));
	list->count++;
}

static int sbfd_range_collect_cb(const struct lyd_node *dnode, void *arg)
{
	struct sbfd_reflector_range_list *list = arg;

	sbfd_range_list_push(list, yang_dnode_get_uint32(dnode, "discriminator-start"),
			     yang_dnode_get_uint32(dnode, "discriminator-end"),
			     yang_dnode_get_string(dnode, "source-address"));
	return YANG_ITER_CONTINUE;
}

static const char sbfd_reflectors_xpath[] = "/frr-bfdd:bfdd/bfd/sbfd-reflectors";

static void sbfd_range_list_load(struct vty *vty, struct sbfd_reflector_range_list *list)
{
	const struct lyd_node *dnode;

	dnode = yang_dnode_get(vty->candidate_config->dnode, sbfd_reflectors_xpath);
	if (dnode)
		yang_dnode_iterate(sbfd_range_collect_cb, list, dnode, "./sbfd-reflector");
}

static void sbfd_range_list_copy(struct sbfd_reflector_range_list *dst,
				 const struct sbfd_reflector_range_list *src)
{
	for (size_t i = 0; i < src->count; i++)
		sbfd_range_list_push(dst, src->items[i].from, src->items[i].to,
				     src->items[i].srcip);
}

static const struct sbfd_reflector_range *
sbfd_range_list_find(const struct sbfd_reflector_range_list *list, uint32_t from, uint32_t to)
{
	for (size_t i = 0; i < list->count; i++) {
		if (list->items[i].from == from && list->items[i].to == to)
			return &list->items[i];
	}
	return NULL;
}

/*
 * Push a range unless one with the same key is already there. Ranges may
 * overlap when they share a source address, so cutting a hole in two of
 * them can leave equal pieces (100-110 and 105-110 minus 107 both give
 * 108-110). Those pieces have the same source address, and the list key
 * must stay unique.
 */
static void sbfd_range_list_push_unique(struct sbfd_reflector_range_list *list, uint32_t from,
					uint32_t to, const char *srcip)
{
	if (sbfd_range_list_find(list, from, to))
		return;

	sbfd_range_list_push(list, from, to, srcip);
}

static void sbfd_range_list_subtract(struct sbfd_reflector_range_list *list, uint32_t from,
				     uint32_t to)
{
	struct sbfd_reflector_range_list out = {};

	for (size_t i = 0; i < list->count; i++) {
		const struct sbfd_reflector_range *r = &list->items[i];

		if (r->to < from || r->from > to) {
			sbfd_range_list_push_unique(&out, r->from, r->to, r->srcip);
			continue;
		}

		if (r->from < from)
			sbfd_range_list_push_unique(&out, r->from, from - 1, r->srcip);
		if (r->to > to)
			sbfd_range_list_push_unique(&out, to + 1, r->to, r->srcip);
	}

	sbfd_range_list_fini(list);
	*list = out;
}

static bool sbfd_range_lists_equal(const struct sbfd_reflector_range_list *a,
				   const struct sbfd_reflector_range_list *b)
{
	if (a->count != b->count)
		return false;

	for (size_t i = 0; i < a->count; i++) {
		const struct sbfd_reflector_range *found;

		found = sbfd_range_list_find(b, a->items[i].from, a->items[i].to);
		if (!found || strcmp(found->srcip, a->items[i].srcip) != 0)
			return false;
	}
	return true;
}

/*
 * Install @list as the whole sbfd-reflectors container.
 *
 * One logical update of this list can add or remove more ranges than
 * nb_cli_enqueue_change() can hold. The candidate gets the finished
 * container in one replace. A single modify of a leaf that already has
 * this value follows, so nb_cli_apply_changes() commits: mgmtd skips the
 * commit when the change queue is empty and the edit would otherwise sit
 * in the shared candidate. The value pointer stays valid through that
 * apply; the caller frees @list afterwards.
 */
static int sbfd_reflectors_replace(struct vty *vty, const struct sbfd_reflector_range_list *list)
{
	struct lyd_node *tree = NULL, *parent = NULL, *refl = NULL;
	char xpath[XPATH_MAXLEN];
	char errmsg[BUFSIZ] = { 0 };
	char xpath_created[XPATH_MAXLEN];
	char *json = NULL;
	struct nb_config *backup;
	bool created = false;
	LY_ERR err;
	int ret;

	if (vty->num_cfg_changes >= VTY_MAXCFGCHANGES) {
		vty_out(vty,
			"%% Exceeded the maximum number of changes (%u) for a single command\n\n",
			VTY_MAXCFGCHANGES);
		return CMD_WARNING_CONFIG_FAILED;
	}

	err = yang_new_path2(NULL, ly_native_ctx, "/frr-bfdd:bfdd/bfd", NULL, 0, 0, &tree, &parent);
	if (err != LY_SUCCESS) {
		vty_out(vty, "%% Failed to build SBFD reflector configuration\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	for (size_t i = 0; i < list->count; i++) {
		const struct sbfd_reflector_range *n = &list->items[i];

		snprintfrr(xpath, sizeof(xpath),
			   "sbfd-reflectors/sbfd-reflector[discriminator-start='%u'][discriminator-end='%u']/source-address",
			   n->from, n->to);
		err = yang_new_path2(parent, ly_native_ctx, xpath, n->srcip, 0, 0, NULL, NULL);
		if (err != LY_SUCCESS) {
			lyd_free_all(tree);
			vty_out(vty, "%% Failed to build SBFD reflector configuration\n");
			return CMD_WARNING_CONFIG_FAILED;
		}
	}

	err = lyd_find_path(tree, sbfd_reflectors_xpath, 0, &refl);
	if (err != LY_SUCCESS) {
		lyd_free_all(tree);
		vty_out(vty, "%% Failed to build SBFD reflector configuration\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	err = lyd_print_mem(&json, refl, LYD_JSON, LYD_PRINT_SHRINK);
	lyd_free_all(tree);
	if (err != LY_SUCCESS || !json) {
		free(json);
		vty_out(vty, "%% Failed to build SBFD reflector configuration\n");
		return CMD_WARNING_CONFIG_FAILED;
	}

	/*
	 * The candidate may be shared with other sessions, and the datastore
	 * locks are only taken inside nb_cli_apply_changes(). Keep a copy so
	 * a rejected command (e.g. the lock is held elsewhere) leaves the
	 * candidate as it was instead of leaking our edit to another session.
	 */
	backup = nb_config_dup(vty->candidate_config);

	ret = nb_candidate_edit_tree(vty->candidate_config, NB_OP_REPLACE, LYD_JSON,
				     sbfd_reflectors_xpath, json, &created, xpath_created, errmsg,
				     sizeof(errmsg));
	free(json);
	if (ret != NB_OK) {
		/* Takes ownership of backup and frees it. */
		nb_config_replace(vty->candidate_config, backup, false);
		vty_out(vty, "%% Failed to update SBFD reflectors\n");
		if (errmsg[0])
			vty_out(vty, "%s\n", errmsg);
		return CMD_WARNING_CONFIG_FAILED;
	}

	snprintfrr(xpath, sizeof(xpath),
		   "%s/sbfd-reflector[discriminator-start='%u'][discriminator-end='%u']/source-address",
		   sbfd_reflectors_xpath, list->items[0].from, list->items[0].to);
	nb_cli_enqueue_change(vty, xpath, NB_OP_MODIFY, list->items[0].srcip);
	ret = nb_cli_apply_changes(vty, NULL);
	if (ret != CMD_SUCCESS)
		/* Takes ownership of backup and frees it. */
		nb_config_replace(vty->candidate_config, backup, false);
	else
		nb_config_free(backup);
	return ret;
}

static int sbfd_range_list_apply_diff(struct vty *vty,
				      const struct sbfd_reflector_range_list *old_list,
				      const struct sbfd_reflector_range_list *new_list)
{
	if (sbfd_range_lists_equal(old_list, new_list))
		return CMD_SUCCESS;

	/*
	 * Removing every range is the same edit as "no sbfd reflector all":
	 * the container has no destroy callback, and the diff destroys each
	 * reflector under it.
	 */
	if (new_list->count == 0) {
		nb_cli_enqueue_change(vty, sbfd_reflectors_xpath, NB_OP_DESTROY, NULL);
		return nb_cli_apply_changes(vty, NULL);
	}

	return sbfd_reflectors_replace(vty, new_list);
}

static bool sbfd_reflector_parse_value(const char *str, const char **end, uint32_t *discr)
{
	unsigned long long value;
	char *endp;

	/* strtoull() would also take blanks, a sign or a 0x prefix. */
	if (!isdigit((unsigned char)str[0]))
		return false;

	errno = 0;
	value = strtoull(str, &endp, 10);
	if (errno != 0 || value == 0 || value > UINT32_MAX)
		return false;

	*discr = value;
	*end = endp;
	return true;
}

/*
 * Parse one discriminator argument: a value "N" or a range "N-M" with N < M,
 * all in 1-4294967295.
 */
static bool sbfd_reflector_parse_discr(struct vty *vty, const char *arg, uint32_t *from,
				       uint32_t *to)
{
	const char *end;

	if (!sbfd_reflector_parse_value(arg, &end, from))
		goto illegal;

	if (*end == '\0') {
		*to = *from;
		return true;
	}

	if (*end != '-' || !sbfd_reflector_parse_value(end + 1, &end, to) || *end != '\0')
		goto illegal;

	if (*from >= *to) {
		vty_out(vty,
			"%% Discriminator range %s is illegal, the first value must be lower than the last\n",
			arg);
		return false;
	}

	return true;

illegal:
	vty_out(vty,
		"%% Discriminator %s is illegal, use a value or a range of values in 1-4294967295\n",
		arg);
	return false;
}

DEFPY_YANG(
	sbfd_reflector, sbfd_reflector_cmd,
	"sbfd reflector source-address X:X::X:X$srcip discriminator WORD...",
	"seamless BFD\n"
	"sbfd reflector\n"
	"binding source ip address\n"
	IPV6_STR
	"discriminator\n"
	"discriminator value or range (e.g. 100 or 100 200 300 or 100-300)\n")
{
	int idx_discr = 5;
	int i, ret;
	uint32_t from, to;
	uint64_t count = 0;
	char canonical_ip[INET6_ADDRSTRLEN];
	struct sbfd_reflector_range_list old_list = {};
	struct sbfd_reflector_range_list new_list = {};

	/*
	 * Check every argument before adding anything, so that a bad one
	 * leaves the configuration unchanged.
	 */
	for (i = idx_discr; i < argc; i++) {
		if (!sbfd_reflector_parse_discr(vty, argv[i]->arg, &from, &to))
			return CMD_WARNING_CONFIG_FAILED;

		count += (uint64_t)to - from + 1;
	}

	if (count > SBFD_REFLECTOR_DISCR_MAX) {
		vty_out(vty, "%% Too many discriminators (%" PRIu64 "), the limit is %u\n", count,
			SBFD_REFLECTOR_DISCR_MAX);
		return CMD_WARNING_CONFIG_FAILED;
	}

	inet_ntop(AF_INET6, &srcip, canonical_ip, sizeof(canonical_ip));

	sbfd_range_list_load(vty, &old_list);
	sbfd_range_list_copy(&new_list, &old_list);

	for (i = idx_discr; i < argc; i++) {
		(void)sbfd_reflector_parse_discr(vty, argv[i]->arg, &from, &to);
		sbfd_range_list_subtract(&new_list, from, to);
		sbfd_range_list_push(&new_list, from, to, canonical_ip);
	}

	ret = sbfd_range_list_apply_diff(vty, &old_list, &new_list);

	sbfd_range_list_fini(&old_list);
	sbfd_range_list_fini(&new_list);

	return ret;
}

DEFPY_YANG(
	no_sbfd_reflector_all, no_sbfd_reflector_all_cmd,
	"no sbfd reflector [all]",
	NO_STR
	"seamless BFD\n"
	"sbfd reflector\n"
	"all\n")
{
	nb_cli_enqueue_change(vty, sbfd_reflectors_xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(
	no_sbfd_reflector, no_sbfd_reflector_cmd,
	"no sbfd reflector (0-4294967295)$start_discr [(0-4294967295)$end_discr]",
	NO_STR
	"seamless BFD\n"
	"sbfd reflector\n"
	"start discriminator\n"
	"end discriminator\n")
{
	struct sbfd_reflector_range_list old_list = {};
	struct sbfd_reflector_range_list new_list = {};
	uint32_t del_from, del_to;
	int ret;

	if (end_discr == 0) {
		if (start_discr == 0) {
			vty_out(vty, "input reflector discriminator is illegal.\n");
			return CMD_WARNING_CONFIG_FAILED;
		}
		del_from = (uint32_t)start_discr;
		del_to = (uint32_t)start_discr;
	} else {
		if (end_discr <= start_discr) {
			vty_out(vty, "input reflector discriminator is illegal.\n");
			return CMD_WARNING_CONFIG_FAILED;
		}
		del_from = (uint32_t)start_discr;
		del_to = (uint32_t)end_discr;
	}

	sbfd_range_list_load(vty, &old_list);
	sbfd_range_list_copy(&new_list, &old_list);
	sbfd_range_list_subtract(&new_list, del_from, del_to);

	ret = sbfd_range_list_apply_diff(vty, &old_list, &new_list);

	sbfd_range_list_fini(&old_list);
	sbfd_range_list_fini(&new_list);

	return ret;
}

void bfd_cli_peer_profile_show(struct vty *vty, const struct lyd_node *dnode,
			       bool show_defaults)
{
	vty_out(vty, "  profile %s\n", yang_dnode_get_string(dnode, NULL));
}

void bfd_cli_show_sbfd_reflector(struct vty *vty, const struct lyd_node *dnode, bool show_defaults)
{
	uint32_t start = yang_dnode_get_uint32(dnode, "discriminator-start");
	uint32_t end = yang_dnode_get_uint32(dnode, "discriminator-end");
	const char *srcip = yang_dnode_get_string(dnode, "source-address");

	if (start == end)
		vty_out(vty, " sbfd reflector source-address %s discriminator %u\n", srcip, start);
	else
		vty_out(vty, " sbfd reflector source-address %s discriminator %u-%u\n", srcip,
			start, end);
}

struct cmd_node bfd_node = {
	.name = "bfd",
	.node = BFD_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-bfd)# ",
};

struct cmd_node bfd_peer_node = {
	.name = "bfd peer",
	.node = BFD_PEER_NODE,
	.parent_node = BFD_NODE,
	.prompt = "%s(config-bfd-peer)# ",
};

struct cmd_node bfd_profile_node = {
	.name = "bfd profile",
	.node = BFD_PROFILE_NODE,
	.parent_node = BFD_NODE,
	.prompt = "%s(config-bfd-profile)# ",
};

void
bfdd_cli_init(void)
{
	install_node(&bfd_node);
	install_default(BFD_NODE);

	install_node(&bfd_peer_node);
	install_default(BFD_PEER_NODE);

	install_element(CONFIG_NODE, &bfd_enter_cmd);
	install_element(CONFIG_NODE, &bfd_config_reset_cmd);

	install_element(BFD_NODE, &bfd_peer_enter_cmd);
	install_element(BFD_NODE, &bfd_no_peer_cmd);

	install_element(BFD_NODE, &sbfd_echo_peer_enter_cmd);
	install_element(BFD_NODE, &sbfd_echo_no_peer_cmd);

	install_element(BFD_NODE, &sbfd_init_peer_enter_cmd);
	install_element(BFD_NODE, &sbfd_init_no_peer_cmd);
	install_element(BFD_NODE, &sbfd_init_peer_raw_enter_cmd);
	install_element(BFD_NODE, &sbfd_init_no_peer_raw_cmd);

	install_element(BFD_NODE, &sbfd_reflector_cmd);
	install_element(BFD_NODE, &no_sbfd_reflector_all_cmd);
	install_element(BFD_NODE, &no_sbfd_reflector_cmd);

	install_element(BFD_PEER_NODE, &bfd_peer_shutdown_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_mult_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_rx_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_tx_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_echo_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_demand_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_echo_interval_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_echo_transmit_interval_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_echo_receive_interval_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_profile_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_passive_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_log_session_changes_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_minimum_ttl_cmd);
	install_element(BFD_PEER_NODE, &no_bfd_peer_minimum_ttl_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_auth_cmd);
	install_element(BFD_PEER_NODE, &bfd_peer_auth_meticulous_cmd);

	/* Profile commands. */
	install_node(&bfd_profile_node);
	install_default(BFD_PROFILE_NODE);

	install_element(BFD_NODE, &bfd_profile_cmd);
	install_element(BFD_NODE, &no_bfd_profile_cmd);

	install_element(BFD_PROFILE_NODE, &bfd_profile_mult_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_tx_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_rx_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_shutdown_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_echo_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_demand_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_echo_interval_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_echo_transmit_interval_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_echo_receive_interval_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_passive_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_log_session_changes_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_minimum_ttl_cmd);
	install_element(BFD_PROFILE_NODE, &no_bfd_profile_minimum_ttl_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_set_authentication_key_chain_cmd);
	install_element(BFD_PROFILE_NODE, &bfd_profile_set_authentication_algorithm_meticulous_cmd);
}

/* clang-format off */
const struct frr_yang_module_info frr_bfdd_cli_info = {
	.name = "frr-bfdd",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = "/frr-bfdd:bfdd/bfd",
			.cbs.cli_show = bfd_cli_show_header,
			.cbs.cli_show_end = bfd_cli_show_header_end,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile",
			.cbs.cli_show = bfd_cli_show_profile,
			.cbs.cli_show_end = bfd_cli_show_peer_end,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/detection-multiplier",
			.cbs.cli_show = bfd_cli_show_mult,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/desired-transmission-interval",
			.cbs.cli_show = bfd_cli_show_tx,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/required-receive-interval",
			.cbs.cli_show = bfd_cli_show_rx,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/administrative-down",
			.cbs.cli_show = bfd_cli_show_shutdown,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/passive-mode",
			.cbs.cli_show = bfd_cli_show_passive,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/log-session-changes",
			.cbs.cli_show = bfd_cli_show_log_session_changes,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/minimum-ttl",
			.cbs.cli_show = bfd_cli_show_minimum_ttl,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/echo-mode",
			.cbs.cli_show = bfd_cli_show_echo,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/demand-mode",
			.cbs.cli_show = bfd_cli_show_demand,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/desired-echo-transmission-interval",
			.cbs.cli_show = bfd_cli_show_desired_echo_transmission_interval,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/required-echo-receive-interval",
			.cbs.cli_show = bfd_cli_show_required_echo_receive_interval,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/profile-authentication/authentication-key-chain",
			.cbs.cli_show = bfd_cli_show_profile_authentication_key_chain,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/profile/profile-authentication/authentication-algorithm-meticulous",
			.cbs.cli_show = bfd_cli_show_profile_authentication_algorithm_meticulous,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop",
			.cbs.cli_show = bfd_cli_show_single_hop_peer,
			.cbs.cli_show_end = bfd_cli_show_peer_end,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/profile",
			.cbs.cli_show = bfd_cli_peer_profile_show,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/detection-multiplier",
			.cbs.cli_show = bfd_cli_show_mult,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/desired-transmission-interval",
			.cbs.cli_show = bfd_cli_show_tx,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/required-receive-interval",
			.cbs.cli_show = bfd_cli_show_rx,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/administrative-down",
			.cbs.cli_show = bfd_cli_show_shutdown,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/passive-mode",
			.cbs.cli_show = bfd_cli_show_passive,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/log-session-changes",
			.cbs.cli_show = bfd_cli_show_log_session_changes,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/echo-mode",
			.cbs.cli_show = bfd_cli_show_echo,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/demand-mode",
			.cbs.cli_show = bfd_cli_show_demand,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/desired-echo-transmission-interval",
			.cbs.cli_show = bfd_cli_show_desired_echo_transmission_interval,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/required-echo-receive-interval",
			.cbs.cli_show = bfd_cli_show_required_echo_receive_interval,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/authentication-key-chain",
			.cbs.cli_show = bfd_cli_show_auth,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/single-hop/authentication-algorithm-meticulous",
			.cbs.cli_show = bfd_cli_show_auth_algorithm_meticulous,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop",
			.cbs.cli_show = bfd_cli_show_multi_hop_peer,
			.cbs.cli_show_end = bfd_cli_show_peer_end,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/profile",
			.cbs.cli_show = bfd_cli_peer_profile_show,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/detection-multiplier",
			.cbs.cli_show = bfd_cli_show_mult,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/desired-transmission-interval",
			.cbs.cli_show = bfd_cli_show_tx,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/required-receive-interval",
			.cbs.cli_show = bfd_cli_show_rx,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/administrative-down",
			.cbs.cli_show = bfd_cli_show_shutdown,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/passive-mode",
			.cbs.cli_show = bfd_cli_show_passive,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/log-session-changes",
			.cbs.cli_show = bfd_cli_show_log_session_changes,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/minimum-ttl",
			.cbs.cli_show = bfd_cli_show_minimum_ttl,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/demand-mode",
			.cbs.cli_show = bfd_cli_show_demand,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/authentication-key-chain",
			.cbs.cli_show = bfd_cli_show_auth,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/multi-hop/authentication-algorithm-meticulous",
			.cbs.cli_show = bfd_cli_show_auth_algorithm_meticulous,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo",
			.cbs.cli_show = bfd_cli_show_sbfd_echo_peer,
			.cbs.cli_show_end = bfd_cli_show_peer_end,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/profile",
			.cbs.cli_show = bfd_cli_peer_profile_show,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/detection-multiplier",
			.cbs.cli_show = bfd_cli_show_mult,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/desired-transmission-interval",
			.cbs.cli_show = bfd_cli_show_tx,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/required-receive-interval",
			.cbs.cli_show = bfd_cli_show_rx,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/desired-echo-transmission-interval",
			.cbs.cli_show = bfd_cli_show_desired_echo_transmission_interval,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/required-echo-receive-interval",
			.cbs.cli_show = bfd_cli_show_required_echo_receive_interval,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/administrative-down",
			.cbs.cli_show = bfd_cli_show_shutdown,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/passive-mode",
			.cbs.cli_show = bfd_cli_show_passive,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/log-session-changes",
			.cbs.cli_show = bfd_cli_show_log_session_changes,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/minimum-ttl",
			.cbs.cli_show = bfd_cli_show_minimum_ttl,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/authentication-key-chain",
			.cbs.cli_show = bfd_cli_show_auth,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-echo/authentication-algorithm-meticulous",
			.cbs.cli_show = bfd_cli_show_auth_algorithm_meticulous,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init",
			.cbs.cli_show = bfd_cli_show_sbfd_init_peer,
			.cbs.cli_show_end = bfd_cli_show_peer_end,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init/profile",
			.cbs.cli_show = bfd_cli_peer_profile_show,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init/detection-multiplier",
			.cbs.cli_show = bfd_cli_show_mult,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init/desired-transmission-interval",
			.cbs.cli_show = bfd_cli_show_tx,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init/required-receive-interval",
			.cbs.cli_show = bfd_cli_show_rx,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init/administrative-down",
			.cbs.cli_show = bfd_cli_show_shutdown,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init/passive-mode",
			.cbs.cli_show = bfd_cli_show_passive,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init/log-session-changes",
			.cbs.cli_show = bfd_cli_show_log_session_changes,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init/minimum-ttl",
			.cbs.cli_show = bfd_cli_show_minimum_ttl,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init/authentication-key-chain",
			.cbs.cli_show = bfd_cli_show_auth,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sessions/sbfd-init/authentication-algorithm-meticulous",
			.cbs.cli_show = bfd_cli_show_auth_algorithm_meticulous,
		},
		{
			.xpath = "/frr-bfdd:bfdd/bfd/sbfd-reflectors/sbfd-reflector",
			.cbs.cli_show = bfd_cli_show_sbfd_reflector,
		},
		{
			.xpath = NULL,
		},
	}
};
/* clang-format on */
