// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BFD daemon code
 * Copyright (C) 2018 Network Device Education Foundation, Inc. ("NetDEF")
 */

#include <zebra.h>

#include "lib/command.h"
#include "lib/json.h"
#include "lib/log.h"
#include "lib/northbound_cli.h"
#include "lib/vty.h"
#include "lib/termtable.h"
#include "lib/mgmt_be_client.h"

#include "bfd.h"
#include "bfd_trace.h"

#include "bfdd/bfdd_vty_clippy.c"

/*
 * Commands help string definitions.
 */
#define PEER_IPV4_STR "IPv4 peer address\n"
#define PEER_IPV6_STR "IPv6 peer address\n"
#define MHOP_STR "Configure multihop\n"
#define LOCAL_STR "Configure local address\n"
#define LOCAL_IPV4_STR "IPv4 local address\n"
#define LOCAL_IPV6_STR "IPv6 local address\n"
#define LOCAL_INTF_STR "Configure local interface name to use\n"

/*
 * Prototypes
 */
static int bfd_configure_peer(struct bfd_peer_cfg *bpc, bool mhop,
			      const struct sockaddr_any *peer,
			      const struct sockaddr_any *local,
			      const char *ifname, const char *vrfname,
			      char *ebuf, size_t ebuflen);

static void _display_peer_header(struct vty *vty, struct bfd_session *bs);
static struct json_object *__display_peer_json(struct bfd_session *bs);
static struct json_object *_peer_json_header(struct bfd_session *bs);
static void _display_peer_json(struct vty *vty, struct bfd_session *bs);
static void _display_peer(struct vty *vty, struct bfd_session *bs);
static void _display_all_peers(struct vty *vty, char *vrfname, bool use_json);
static void _display_peer_iter(struct hash_bucket *hb, void *arg);
static void _display_peer_json_iter(struct hash_bucket *hb, void *arg);
static void _display_peer_brief_json_iter(struct hash_bucket *hb, void *arg);
static void _display_peer_counter(struct vty *vty, struct bfd_session *bs);
static struct json_object *__display_peer_counters_json(struct bfd_session *bs);
static void _display_peer_counters_json(struct vty *vty, struct bfd_session *bs);
static void _display_peer_counter_iter(struct hash_bucket *hb, void *arg);
static void _display_peer_counter_json_iter(struct hash_bucket *hb, void *arg);
static void _display_peers_counter(struct vty *vty, char *vrfname, bool use_json);
static void _display_rtt(uint32_t *min, uint32_t *avg, uint32_t *max,
			 struct bfd_session *bs);

static struct bfd_session *
_find_peer_or_error(struct vty *vty, int argc, struct cmd_token **argv,
		    const char *label, const char *peer_str,
		    const char *local_str, const char *ifname,
		    const char *vrfname);
static void _display_bfd_by_bfdname_json_iter(struct hash_bucket *hb, void *arg);
static void _display_bfd_by_bfdname_iter(struct hash_bucket *hb, void *arg);
static void _display_bfd_by_bfdname(struct vty *vty, const char *vrfname, const char *bfdname,
				    bool use_json);
static void _display_bfd_counters_by_bfdname_iter(struct hash_bucket *hb, void *arg);
static void _display_bfd_counters_json_by_bfdname_iter(struct hash_bucket *hb, void *arg);
static void _display_bfd_counters_by_bfdname(struct vty *vty, const char *vrfname,
					     const char *bfdname, bool use_json);
static void _clear_bfd_counters_by_bfdname(const char *vrfname, const char *bfdname);
static void _clear_peer_counter(struct bfd_session *bs);

static const char *bfd_mode_type_to_string(enum bfd_mode_type mode)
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

static char *sbfd_sidlist_to_string(struct in6_addr *sidlist, uint8_t segnum)
{
	static char buf[INET6_ADDRSTRLEN * SRV6_MAX_SEGS];
	int pos = 0;
	uint8_t i = 0;
	char addr_buf[INET6_ADDRSTRLEN];

	memset(buf, 0, 256);

	pos = snprintf(buf, sizeof(buf), "%s",
		       inet_ntop(AF_INET6, &sidlist[0], addr_buf, sizeof(addr_buf)));

	for (i = 1; i < segnum; i++)
		pos += snprintf(buf + pos, sizeof(buf) - pos, " %s",
				inet_ntop(AF_INET6, &sidlist[i], addr_buf, sizeof(addr_buf)));

	return buf;
}

/*
 * Show commands helper functions
 */
static void _display_peer_header(struct vty *vty, struct bfd_session *bs)
{
	char addr_buf[INET6_ADDRSTRLEN];

	vty_out(vty, "\tpeer %s",
		inet_ntop(bs->key.family, &bs->key.peer, addr_buf,
			  sizeof(addr_buf)));

	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO || bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT)
		vty_out(vty, " bfd-mode %s", bfd_mode_type_to_string(bs->bfd_mode));

	if (bs->bfd_name[0])
		vty_out(vty, " bfd-name %s", bs->bfd_name);

	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH))
		vty_out(vty, " multihop");

	if (memcmp(&bs->key.local, &zero_addr, sizeof(bs->key.local)))
		vty_out(vty, " local-address %s",
			inet_ntop(bs->key.family, &bs->key.local, addr_buf,
				  sizeof(addr_buf)));

	if (bs->key.vrfname[0])
		vty_out(vty, " vrf %s", bs->key.vrfname);
	if (bs->key.ifname[0])
		vty_out(vty, " interface %s", bs->key.ifname);

	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO || bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT) {
		if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT)
			vty_out(vty, " remote-discr %u", bs->discrs.remote_discr);

		if (bs->bfd_name[0] && bs->segnum) {
			vty_out(vty, " srv6-source-ipv6 %s",
				inet_ntop(AF_INET6, &bs->out_sip6, addr_buf, sizeof(addr_buf)));

			vty_out(vty, " srv6-encap-data %s",
				sbfd_sidlist_to_string(bs->seg_list, bs->segnum));
		}
	}

	vty_out(vty, "\n");
}

static void _display_peer(struct vty *vty, struct bfd_session *bs)
{
	char buf[256];
	time_t now;
	uint32_t min = 0;
	uint32_t avg = 0;
	uint32_t max = 0;
	struct key *key = NULL;
	enum bfd_auth_type auth_type;

	_display_peer_header(vty, bs);

	if (bs->kc)
		key = bfd_keychain_key_find_active(bs->kc, bs->auth_meticulous);
	if (key) {
		auth_type = map_keychain_algo_to_bfd_auth_type(key->hash_algo, bs->auth_meticulous);

		vty_out(vty, "\t\tAuthentication is enabled");
		vty_out(vty, " (key-chain-name %s, crypto-used %s%s)\n", bs->kc->name,
			bfd_auth_type_get_description(auth_type),
			bs->auth_meticulous ? ", algo meticulous" : "");
	} else if (bs->peer_profile.auth_config.key_chain_name[0] != '\0')
		vty_out(vty, "\t\tAuthentication is configured (key-chain-name %s)\n",
			bs->peer_profile.auth_config.key_chain_name);
	else if (bs->profile && bs->profile->auth_config.key_chain_name[0] != '\0')
		vty_out(vty, "\t\tAuthentication is configured (key-chain-name %s)\n",
			bs->profile->auth_config.key_chain_name);

	vty_out(vty, "\t\tID: %u\n", bs->discrs.my_discr);
	vty_out(vty, "\t\tRemote ID: %u\n", bs->discrs.remote_discr);
	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_PASSIVE))
		vty_out(vty, "\t\tPassive mode\n");
	else
		vty_out(vty, "\t\tActive mode\n");
	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES))
		vty_out(vty, "\t\tLog session changes\n");
	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_DEMAND))
		vty_out(vty, "\t\tDemand mode: %s\n",
			bs->ses_state == PTM_BFD_UP && bs->remote_ses_state == PTM_BFD_UP
				? "active"
				: "configured");
	if (bs->remote_demand_mode)
		vty_out(vty, "\t\tPeer is in demand mode\n");
	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH))
		vty_out(vty, "\t\tMinimum TTL: %d\n", bs->mh_ttl);
	vty_out(vty, "\t\tStatus: ");
	switch (bs->ses_state) {
	case PTM_BFD_ADM_DOWN:
		vty_out(vty, "shutdown\n");
		break;
	case PTM_BFD_DOWN:
		vty_out(vty, "down\n");

		now = monotime(NULL);
		integer2timestr(now - bs->downtime.tv_sec, buf, sizeof(buf));
		vty_out(vty, "\t\tDowntime: %s\n", buf);
		break;
	case PTM_BFD_INIT:
		vty_out(vty, "init\n");
		break;
	case PTM_BFD_UP:
		vty_out(vty, "up\n");

		now = monotime(NULL);
		integer2timestr(now - bs->uptime.tv_sec, buf, sizeof(buf));
		vty_out(vty, "\t\tUptime: %s\n", buf);
		break;

	default:
		vty_out(vty, "unknown\n");
		break;
	}

	vty_out(vty, "\t\tDiagnostics: %s\n", diag2str(bs->local_diag));
	vty_out(vty, "\t\tRemote diagnostics: %s\n", diag2str(bs->remote_diag));
	if (bs->bdc)
		vty_out(vty, "\t\tRuns in: data plane\n");
	else if (bs->dplane_declined)
		vty_out(vty, "\t\tRuns in: bfdd (declined by the data plane: %s)\n",
			bfd_dplane_decline_reason2str(bs->dplane_decline_reason, buf, sizeof(buf)));
	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT) {
		vty_out(vty, "\t\tPeer Type: sbfd initiator\n");
	} else if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO) {
		vty_out(vty, "\t\tPeer Type: echo\n");
	} else {
		vty_out(vty, "\t\tPeer Type: %s\n",
			CHECK_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG) ? "configured" : "dynamic");
		_display_rtt(&min, &avg, &max, bs);
		vty_out(vty, "\t\tRTT min/avg/max: %u/%u/%u usec\n", min, avg, max);
	}
	if (bs->profile_name)
		vty_out(vty, "\t\tProfile: %s\n", bs->profile_name);

	vty_out(vty, "\t\tLocal timers:\n");
	vty_out(vty, "\t\t\tDetect-multiplier: %u\n",
		bs->detect_mult);
	vty_out(vty, "\t\t\tReceive interval: %ums\n",
		bs->timers.required_min_rx / 1000);
	vty_out(vty, "\t\t\tTransmission interval: %ums\n",
		bs->timers.desired_min_tx / 1000);
	if (bs->xmt_TO_actual > 0)
		vty_out(vty, "\t\t\tTransmission interval (actual with jitter): %" PRIu64 "ms\n",
			bs->xmt_TO_actual / 1000);
	if (bs->detect_TO > 0)
		vty_out(vty, "\t\t\tDetection timeout: %" PRIu64 "ms\n",
			bs->detect_TO / 1000);
	if (bs->timers.required_min_echo_rx != 0)
		vty_out(vty, "\t\t\tEcho receive interval: %ums\n",
			bs->timers.required_min_echo_rx / 1000);
	else
		vty_out(vty, "\t\t\tEcho receive interval: disabled\n");
	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO) || bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO) {
		vty_out(vty, "\t\t\tEcho transmission interval: %ums\n",
			bs->timers.desired_min_echo_tx / 1000);
		if (bs->echo_xmt_TO_actual > 0)
			vty_out(vty,
				"\t\t\tEcho transmission interval (actual with jitter): %" PRIu64
				"ms\n",
				bs->echo_xmt_TO_actual / 1000);
	} else
		vty_out(vty, "\t\t\tEcho transmission interval: disabled\n");


	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT || bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO) {
		vty_out(vty, "\t\tRemote timers:\n");
		vty_out(vty, "\t\t\tDetect-multiplier: -\n");
		vty_out(vty, "\t\t\tReceive interval: -\n");
		vty_out(vty, "\t\t\tTransmission interval: -\n");
		vty_out(vty, "\t\t\tEcho receive interval: -\n");
	} else {
		vty_out(vty, "\t\tRemote timers:\n");
		vty_out(vty, "\t\t\tDetect-multiplier: %u\n", bs->remote_detect_mult);
		vty_out(vty, "\t\t\tReceive interval: %ums\n",
			bs->remote_timers.required_min_rx / 1000);
		vty_out(vty, "\t\t\tTransmission interval: %ums\n",
			bs->remote_timers.desired_min_tx / 1000);
		if (bs->remote_timers.required_min_echo != 0)
			vty_out(vty, "\t\t\tEcho receive interval: %ums\n",
				bs->remote_timers.required_min_echo / 1000);
		else
			vty_out(vty, "\t\t\tEcho receive interval: disabled\n");
	}

	vty_out(vty, "\n");
}

static struct json_object *_peer_json_header(struct bfd_session *bs)
{
	struct json_object *jo = json_object_new_object();
	char addr_buf[INET6_ADDRSTRLEN];

	if (bs->key.mhop)
		json_object_boolean_true_add(jo, "multihop");
	else
		json_object_boolean_false_add(jo, "multihop");

	json_object_string_add(jo, "peer",
			       inet_ntop(bs->key.family, &bs->key.peer,
					 addr_buf, sizeof(addr_buf)));
	if (memcmp(&bs->key.local, &zero_addr, sizeof(bs->key.local)))
		json_object_string_add(jo, "local",
				       inet_ntop(bs->key.family, &bs->key.local,
						 addr_buf, sizeof(addr_buf)));

	if (bs->key.vrfname[0])
		json_object_string_add(jo, "vrf", bs->key.vrfname);
	if (bs->key.ifname[0])
		json_object_string_add(jo, "interface", bs->key.ifname);

	return jo;
}

static struct json_object *__display_peer_json(struct bfd_session *bs)
{
	struct json_object *jo = _peer_json_header(bs);
	uint32_t min = 0;
	uint32_t avg = 0;
	uint32_t max = 0;
	struct json_object *auth_jo = json_object_new_object();
	struct key *key = NULL;
	enum bfd_auth_type auth_type;

	if (bs->key.ifname[0])
		json_object_string_add(jo, "interface", bs->key.ifname);

	if (bs->kc)
		key = bfd_keychain_key_find_active(bs->kc, bs->auth_meticulous);

	if (key) {
		auth_type = map_keychain_algo_to_bfd_auth_type(key->hash_algo, bs->auth_meticulous);
		json_object_boolean_add(auth_jo, "enabled", true);
		json_object_boolean_add(auth_jo, "configured", true);
		json_object_string_add(auth_jo, "key-chain-name", bs->kc->name);
		json_object_boolean_add(auth_jo, "key-algorithm-meticulous", bs->auth_meticulous);
		json_object_string_add(auth_jo, "cryptoName",
				       bfd_auth_type_get_description(auth_type));
	} else {
		json_object_boolean_add(auth_jo, "enabled", false);
		if (bs->peer_profile.auth_config.key_chain_name[0] != '\0') {
			json_object_boolean_add(auth_jo, "configured", true);
			json_object_string_add(auth_jo, "key-chain-name",
					       bs->peer_profile.auth_config.key_chain_name);
		} else if (bs->profile && bs->profile->auth_config.key_chain_name[0] != '\0') {
			json_object_boolean_add(auth_jo, "configured", true);
			json_object_string_add(auth_jo, "key-chain-name",
					       bs->profile->auth_config.key_chain_name);
		} else
			json_object_boolean_add(auth_jo, "configured", false);
	}
	json_object_object_add(jo, "authentication", auth_jo);

	json_object_int_add(jo, "id", bs->discrs.my_discr);
	json_object_int_add(jo, "remote-id", bs->discrs.remote_discr);
	json_object_boolean_add(jo, "passive-mode",
				CHECK_FLAG(bs->flags, BFD_SESS_FLAG_PASSIVE));
	json_object_boolean_add(jo, "log-session-changes",
				CHECK_FLAG(bs->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES));
	json_object_boolean_add(jo, "demand-mode", CHECK_FLAG(bs->flags, BFD_SESS_FLAG_DEMAND));
	json_object_boolean_add(jo, "remote-demand-mode", bs->remote_demand_mode);
	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH))
		json_object_int_add(jo, "minimum-ttl", bs->mh_ttl);

	if (bs->bfd_mode != BFD_MODE_TYPE_BFD)
		json_object_string_add(jo, "bfd-name", bs->bfd_name);

	switch (bs->ses_state) {
	case PTM_BFD_ADM_DOWN:
		json_object_string_add(jo, "status", "shutdown");
		break;
	case PTM_BFD_DOWN:
		json_object_string_add(jo, "status", "down");
		json_object_int_add(jo, "downtime",
				    monotime(NULL) - bs->downtime.tv_sec);
		break;
	case PTM_BFD_INIT:
		json_object_string_add(jo, "status", "init");
		break;
	case PTM_BFD_UP:
		json_object_string_add(jo, "status", "up");
		json_object_int_add(jo, "uptime",
				    monotime(NULL) - bs->uptime.tv_sec);
		break;

	default:
		json_object_string_add(jo, "status", "unknown");
		break;
	}

	if (bs->bdc) {
		json_object_string_add(jo, "runs-in", "data-plane");
	} else if (bs->dplane_declined) {
		char reason[32];

		json_object_string_add(jo, "runs-in", "bfdd");
		json_object_boolean_true_add(jo, "declined-by-data-plane");
		json_object_string_add(jo, "decline-reason",
				       bfd_dplane_decline_reason2str(bs->dplane_decline_reason,
								     reason, sizeof(reason)));
	}
	json_object_string_add(jo, "diagnostic", diag2str(bs->local_diag));
	json_object_string_add(jo, "remote-diagnostic",
			       diag2str(bs->remote_diag));
	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG))
		json_object_string_add(jo, "type", "configured");
	else
		json_object_string_add(jo, "type", "dynamic");

	if (bs->profile_name)
		json_object_string_add(jo, "profile", bs->profile_name);

	json_object_int_add(jo, "receive-interval",
			    bs->timers.required_min_rx / 1000);
	json_object_int_add(jo, "transmit-interval",
			    bs->timers.desired_min_tx / 1000);
	if (bs->xmt_TO_actual > 0)
		json_object_int_add(jo, "transmit-interval-actual",
				    bs->xmt_TO_actual / 1000);
	if (bs->detect_TO > 0)
		json_object_int_add(jo, "detection-timeout",
				    bs->detect_TO / 1000);
	json_object_int_add(jo, "echo-receive-interval",
			    bs->timers.required_min_echo_rx / 1000);
	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT || bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO) {
		json_object_int_add(jo, "configured-echo-transmit-interval",
				    bs->timers.desired_min_echo_tx / 1000);
		json_object_int_add(jo, "current-echo-transmit-interval", bs->echo_xmt_TO / 1000);
		json_object_int_add(jo, "current-detect-echo-receive-interval",
				    bs->echo_detect_TO / 1000);
	} else if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO))
		json_object_int_add(jo, "echo-transmit-interval",
				    bs->timers.desired_min_echo_tx / 1000);
	else
		json_object_int_add(jo, "echo-transmit-interval", 0);

	json_object_int_add(jo, "detect-multiplier", bs->detect_mult);

	json_object_int_add(jo, "remote-receive-interval",
			    bs->remote_timers.required_min_rx / 1000);
	json_object_int_add(jo, "remote-transmit-interval",
			    bs->remote_timers.desired_min_tx / 1000);
	json_object_int_add(jo, "remote-echo-receive-interval",
			    bs->remote_timers.required_min_echo / 1000);
	json_object_int_add(jo, "remote-detect-multiplier",
			    bs->remote_detect_mult);

	_display_rtt(&min, &avg, &max, bs);
	json_object_int_add(jo, "rtt-min", min);
	json_object_int_add(jo, "rtt-avg", avg);
	json_object_int_add(jo, "rtt-max", max);

	return jo;
}

static void _display_peer_json(struct vty *vty, struct bfd_session *bs)
{
	struct json_object *jo = __display_peer_json(bs);

	vty_json(vty, jo);
}

struct bfd_vrf_tuple {
	const char *vrfname;
	struct vty *vty;
	struct json_object *jo;
	const char *bfdname;
};

static void _display_peer_iter(struct hash_bucket *hb, void *arg)
{
	struct bfd_vrf_tuple *bvt = (struct bfd_vrf_tuple *)arg;
	struct vty *vty;
	struct bfd_session *bs = hb->data;

	if (!bvt)
		return;
	vty = bvt->vty;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] ||
		    !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}
	_display_peer(vty, bs);
}

static void _display_bfd_by_bfdname_iter(struct hash_bucket *hb, void *arg)
{
	struct bfd_vrf_tuple *bvt = (struct bfd_vrf_tuple *)arg;
	struct vty *vty;
	struct bfd_session *bs = hb->data;

	if (!bvt)
		return;
	vty = bvt->vty;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	if (bvt->bfdname) {
		if ((!bs->key.bfdname[0] || !strmatch(bs->key.bfdname, bvt->bfdname)) &&
		    (!bs->bfd_name[0] || !strmatch(bs->bfd_name, bvt->bfdname)))
			return;
	}

	_display_peer(vty, bs);
}

static void _display_peer_json_iter(struct hash_bucket *hb, void *arg)
{
	struct bfd_vrf_tuple *bvt = (struct bfd_vrf_tuple *)arg;
	struct json_object *jo, *jon = NULL;
	struct bfd_session *bs = hb->data;

	if (!bvt)
		return;
	jo = bvt->jo;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] ||
		    !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	jon = __display_peer_json(bs);
	if (jon == NULL) {
		zlog_warn("%s: not enough memory", __func__);
		return;
	}

	json_object_array_add(jo, jon);
}

static void _display_bfd_by_bfdname_json_iter(struct hash_bucket *hb, void *arg)
{
	struct bfd_vrf_tuple *bvt = (struct bfd_vrf_tuple *)arg;
	struct json_object *jo, *jon = NULL;
	struct bfd_session *bs = hb->data;

	if (!bvt)
		return;
	jo = bvt->jo;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	if (bvt->bfdname) {
		if ((!bs->key.bfdname[0] || !strmatch(bs->key.bfdname, bvt->bfdname)) &&
		    (!bs->bfd_name[0] || !strmatch(bs->bfd_name, bvt->bfdname)))
			return;
	}

	jon = __display_peer_json(bs);
	if (jon == NULL) {
		zlog_warn("%s: not enough memory", __func__);
		return;
	}

	json_object_array_add(jo, jon);
}
static void _display_bfd_by_bfdname(struct vty *vty, const char *vrfname, const char *bfdname,
				    bool use_json)
{
	struct json_object *jo;
	struct bfd_vrf_tuple bvt = { 0 };

	bvt.vrfname = vrfname;
	bvt.bfdname = bfdname;

	if (!use_json) {
		bvt.vty = vty;
		vty_out(vty, "BFD Peers:\n");
		bfd_id_iterate(_display_bfd_by_bfdname_iter, &bvt);
		return;
	}

	jo = json_object_new_array();
	bvt.jo = jo;
	bfd_id_iterate(_display_bfd_by_bfdname_json_iter, &bvt);

	vty_json(vty, jo);
}

static void _display_all_peers(struct vty *vty, char *vrfname, bool use_json)
{
	struct json_object *jo;
	struct bfd_vrf_tuple bvt = {0};

	bvt.vrfname = vrfname;

	if (!use_json) {
		bvt.vty = vty;
		vty_out(vty, "BFD Peers:\n");
		bfd_id_iterate(_display_peer_iter, &bvt);
		return;
	}

	jo = json_object_new_array();
	bvt.jo = jo;
	bfd_id_iterate(_display_peer_json_iter, &bvt);

	vty_json(vty, jo);
}

static void _display_peer_counter(struct vty *vty, struct bfd_session *bs)
{
	_display_peer_header(vty, bs);

	/* Ask data plane for updated counters. */
	if (bfd_dplane_update_session_counters(bs) == -1) {
		zlog_debug("%s: failed to update BFD session counters (%s)",
			   __func__, bs_to_string(bs));
		frrtrace(3, frr_bfd, stats_error, 1, bs->discrs.my_discr, -1);
	}

	vty_out(vty, "\t\tID: %u\n", bs->discrs.my_discr);
	vty_out(vty, "\t\tControl packet input: %" PRIu64 " packets\n",
		bs->stats.rx_ctrl_pkt);
	vty_out(vty, "\t\tControl packet output: %" PRIu64 " packets\n",
		bs->stats.tx_ctrl_pkt);
	vty_out(vty, "\t\tEcho packet input: %" PRIu64 " packets\n",
		bs->stats.rx_echo_pkt);
	vty_out(vty, "\t\tEcho packet output: %" PRIu64 " packets\n",
		bs->stats.tx_echo_pkt);
	vty_out(vty, "\t\tSession up events: %" PRIu64 "\n",
		bs->stats.session_up);
	vty_out(vty, "\t\tSession down events: %" PRIu64 "\n",
		bs->stats.session_down);
	vty_out(vty, "\t\tZebra notifications: %" PRIu64 "\n",
		bs->stats.znotification);
	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT || bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO)
		vty_out(vty, "\t\tTx fail packet: %" PRIu64 "\n", bs->stats.tx_fail_pkt);
	vty_out(vty, "\t\tRX fail packet: %" PRIu64 "\n", bs->stats.rx_bad_ctrl_pkt);
	if (bs->stats.rx_pkt_authentication_failure)
		vty_out(vty, "\t\tRx Authentication failure: %" PRIu64 "\n",
			bs->stats.rx_pkt_authentication_failure);
	if (bs->stats.rx_pkt_authentication_type_mismatch)
		vty_out(vty, "\t\tRx Authentication type mismatch: %" PRIu64 "\n",
			bs->stats.rx_pkt_authentication_type_mismatch);
	if (bs->stats.rx_pkt_authentication_simple_password_mismatch)
		vty_out(vty, "\t\tRx Authentication type simple password mismatch: %" PRIu64 "\n",
			bs->stats.rx_pkt_authentication_simple_password_mismatch);
	if (bs->stats.rx_pkt_authentication_keyed_sha1_mismatch)
		vty_out(vty, "\t\tRx Authentication type keyed sha-1 mismatch: %" PRIu64 "\n",
			bs->stats.rx_pkt_authentication_keyed_sha1_mismatch);
	if (bs->stats.rx_pkt_authentication_keyed_sha1_sequence_error)
		vty_out(vty, "\t\tRx Authentication type keyed sha-1 sequence error: %" PRIu64 "\n",
			bs->stats.rx_pkt_authentication_keyed_sha1_sequence_error);
	if (bs->stats.rx_pkt_authentication_keyed_sha1_sequence_meticulous_error)
		vty_out(vty,
			"\t\tRx Authentication type keyed sha-1 meticulous sequence error: %" PRIu64
			"\n",
			bs->stats.rx_pkt_authentication_keyed_sha1_sequence_meticulous_error);
	vty_out(vty, "\n");
}

static struct json_object *__display_peer_counters_json(struct bfd_session *bs)
{
	struct json_object *jo = _peer_json_header(bs);

	/* Ask data plane for updated counters. */
	if (bfd_dplane_update_session_counters(bs) == -1) {
		zlog_debug("%s: failed to update BFD session counters (%s)",
			   __func__, bs_to_string(bs));
		frrtrace(3, frr_bfd, stats_error, 1, bs->discrs.my_discr, -1);
	}

	json_object_int_add(jo, "id", bs->discrs.my_discr);
	json_object_int_add(jo, "control-packet-input", bs->stats.rx_ctrl_pkt);
	json_object_int_add(jo, "controlPacketBadInput", bs->stats.rx_bad_ctrl_pkt);
	json_object_int_add(jo, "control-packet-output", bs->stats.tx_ctrl_pkt);
	json_object_int_add(jo, "echo-packet-input", bs->stats.rx_echo_pkt);
	json_object_int_add(jo, "echo-packet-output", bs->stats.tx_echo_pkt);
	json_object_int_add(jo, "session-up", bs->stats.session_up);
	json_object_int_add(jo, "session-down", bs->stats.session_down);
	json_object_int_add(jo, "zebra-notifications", bs->stats.znotification);
	if (bs->stats.rx_pkt_authentication_failure)
		json_object_int_add(jo, "rx-pkt-authentication-failure",
				    bs->stats.rx_pkt_authentication_failure);
	if (bs->stats.rx_pkt_authentication_type_mismatch)
		json_object_int_add(jo, "rx-pkt-authentication-type-mismatch",
				    bs->stats.rx_pkt_authentication_type_mismatch);
	if (bs->stats.rx_pkt_authentication_simple_password_mismatch)
		json_object_int_add(jo, "rx-pkt-authentication-simple-password-mismatch",
				    bs->stats.rx_pkt_authentication_simple_password_mismatch);
	if (bs->stats.rx_pkt_authentication_keyed_sha1_mismatch)
		json_object_int_add(jo, "rx-pkt-authentication-keyed-sha1-mismatch",
				    bs->stats.rx_pkt_authentication_keyed_sha1_mismatch);
	if (bs->stats.rx_pkt_authentication_keyed_sha1_sequence_error)
		json_object_int_add(jo, "rx-pkt-authentication-keyed-sha1-sequence-error",
				    bs->stats.rx_pkt_authentication_keyed_sha1_sequence_error);
	if (bs->stats.rx_pkt_authentication_keyed_sha1_sequence_meticulous_error)
		json_object_int_add(jo,
				    "rx-pkt-authentication-keyed-sha1-sequence-meticulous-error",
				    bs->stats.rx_pkt_authentication_keyed_sha1_sequence_meticulous_error);

	if (bs->bfd_mode == BFD_MODE_TYPE_SBFD_INIT || bs->bfd_mode == BFD_MODE_TYPE_SBFD_ECHO)
		json_object_int_add(jo, "tx-fail-packet", bs->stats.tx_fail_pkt);

	return jo;
}

static void _display_peer_counters_json(struct vty *vty, struct bfd_session *bs)
{
	struct json_object *jo = __display_peer_counters_json(bs);

	vty_json(vty, jo);
}

static void _display_peer_counter_iter(struct hash_bucket *hb, void *arg)
{
	struct bfd_vrf_tuple *bvt = arg;
	struct vty *vty;
	struct bfd_session *bs = hb->data;

	if (!bvt)
		return;
	vty = bvt->vty;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] ||
		    !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	_display_peer_counter(vty, bs);
}

static void _display_peer_counter_json_iter(struct hash_bucket *hb, void *arg)
{
	struct json_object *jo, *jon = NULL;
	struct bfd_session *bs = hb->data;
	struct bfd_vrf_tuple *bvt = arg;

	if (!bvt)
		return;
	jo  = bvt->jo;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] ||
		    !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	jon = __display_peer_counters_json(bs);
	if (jon == NULL) {
		zlog_warn("%s: not enough memory", __func__);
		return;
	}

	json_object_array_add(jo, jon);
}

static void _display_peers_counter(struct vty *vty, char *vrfname, bool use_json)
{
	struct json_object *jo;
	struct bfd_vrf_tuple bvt = {0};

	bvt.vrfname = vrfname;
	if (!use_json) {
		bvt.vty = vty;
		vty_out(vty, "BFD Peers:\n");
		bfd_id_iterate(_display_peer_counter_iter, &bvt);
		return;
	}

	jo = json_object_new_array();
	bvt.jo = jo;
	bfd_id_iterate(_display_peer_counter_json_iter, &bvt);

	vty_json(vty, jo);
}

static void _display_bfd_counters_by_bfdname_iter(struct hash_bucket *hb, void *arg)
{
	struct bfd_vrf_tuple *bvt = arg;
	struct vty *vty;
	struct bfd_session *bs = hb->data;

	if (!bvt)
		return;
	vty = bvt->vty;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	if (bvt->bfdname) {
		if (!bs->key.bfdname[0] || !strmatch(bs->key.bfdname, bvt->bfdname))
			return;
	}

	_display_peer_counter(vty, bs);
}
static void _display_bfd_counters_json_by_bfdname_iter(struct hash_bucket *hb, void *arg)
{
	struct json_object *jo, *jon = NULL;
	struct bfd_session *bs = hb->data;
	struct bfd_vrf_tuple *bvt = arg;

	if (!bvt)
		return;
	jo = bvt->jo;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	if (bvt->bfdname) {
		if (!bs->key.bfdname[0] || !strmatch(bs->key.bfdname, bvt->bfdname))
			return;
	}

	jon = __display_peer_counters_json(bs);
	if (jon == NULL) {
		zlog_warn("%s: not enough memory", __func__);
		return;
	}

	json_object_array_add(jo, jon);
}
static void _display_bfd_counters_by_bfdname(struct vty *vty, const char *vrfname,
					     const char *bfdname, bool use_json)
{
	struct json_object *jo;
	struct bfd_vrf_tuple bvt = { 0 };

	bvt.vrfname = vrfname;
	bvt.bfdname = bfdname;

	if (!use_json) {
		bvt.vty = vty;
		vty_out(vty, "BFD Peers:\n");
		bfd_id_iterate(_display_bfd_counters_by_bfdname_iter, &bvt);
		return;
	}

	jo = json_object_new_array();
	bvt.jo = jo;
	bfd_id_iterate(_display_bfd_counters_json_by_bfdname_iter, &bvt);

	vty_json(vty, jo);
}
static void _clear_bfd_counters_by_bfdname_iter(struct hash_bucket *hb, void *arg)
{
	struct bfd_vrf_tuple *bvt = arg;
	struct bfd_session *bs = hb->data;

	if (!bvt)
		return;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	if (bvt->bfdname) {
		if (!bs->key.bfdname[0] || !strmatch(bs->key.bfdname, bvt->bfdname))
			return;
	}

	_clear_peer_counter(bs);
}

static void _clear_bfd_counters_by_bfdname(const char *vrfname, const char *bfdname)
{
	struct bfd_vrf_tuple bvt = { 0 };

	bvt.vrfname = vrfname;
	bvt.bfdname = bfdname;

	bfd_id_iterate(_clear_bfd_counters_by_bfdname_iter, &bvt);
}

static void _clear_peer_counter(struct bfd_session *bs)
{
	/* Clear only pkt stats, intention is not to loose system
	   events counters */
	bs->stats.rx_ctrl_pkt = 0;
	bs->stats.rx_bad_ctrl_pkt = 0;
	bs->stats.tx_ctrl_pkt = 0;
	bs->stats.rx_echo_pkt = 0;
	bs->stats.tx_echo_pkt = 0;
}

static void _display_peer_brief(struct vty *vty, struct bfd_session *bs)
{
	char addr_buf[INET6_ADDRSTRLEN];

	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH)) {
		vty_out(vty, "%-10u", bs->discrs.my_discr);
		inet_ntop(bs->key.family, &bs->key.local, addr_buf, sizeof(addr_buf));
		vty_out(vty, " %-40s", addr_buf);
		inet_ntop(bs->key.family, &bs->key.peer, addr_buf, sizeof(addr_buf));
		vty_out(vty, " %-40s", addr_buf);
		vty_out(vty, "%-15s", state_list[bs->ses_state].str);
		vty_out(vty, " %-20s\n", bs->profile_name ? bs->profile_name : "-");
	} else {
		vty_out(vty, "%-10u", bs->discrs.my_discr);
		if (memcmp(&bs->key.local, &zero_addr, sizeof(bs->key.local)))
			vty_out(vty, " %-40s",
				inet_ntop(bs->key.family, &bs->key.local, addr_buf,
					  sizeof(addr_buf)));
		else
			vty_out(vty, " %-40s", satostr(&bs->local_address));
		inet_ntop(bs->key.family, &bs->key.peer, addr_buf, sizeof(addr_buf));
		vty_out(vty, " %-40s", addr_buf);

		vty_out(vty, "%-15s", state_list[bs->ses_state].str);
		vty_out(vty, " %-20s\n", bs->profile_name ? bs->profile_name : "-");
	}
}

static void _display_peer_brief_iter(struct hash_bucket *hb, void *arg)
{
	struct bfd_vrf_tuple *bvt = arg;
	struct vty *vty;
	struct bfd_session *bs = hb->data;

	if (!bvt)
		return;
	vty = bvt->vty;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] ||
			!strmatch(bs->key.vrfname, bvt->vrfname))
		return;
	}

	_display_peer_brief(vty, bs);
}

static struct json_object *_display_peer_brief_json(struct bfd_session *bs)
{
	struct json_object *jo = json_object_new_object();
	struct in6_addr key_local = bs->key.local;
	struct in6_addr key_peer = bs->key.peer;

	json_object_int_add(jo, "id", bs->discrs.my_discr);

	if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_MH)) {
		if (bs->key.family == AF_INET)
			json_object_string_addf(jo, "local", "%pI4",
						(const struct in_addr *)&key_local);
		else
			json_object_string_addf(jo, "local", "%pI6", &key_local);
	} else {
		if (memcmp(&bs->key.local, &zero_addr, sizeof(bs->key.local))) {
			if (bs->key.family == AF_INET)
				json_object_string_addf(jo, "local", "%pI4",
							(const struct in_addr *)&key_local);
			else
				json_object_string_addf(jo, "local", "%pI6", &key_local);
		} else
			json_object_string_add(jo, "local", satostr(&bs->local_address));
	}

	if (bs->key.family == AF_INET)
		json_object_string_addf(jo, "peer", "%pI4", (const struct in_addr *)&key_peer);
	else
		json_object_string_addf(jo, "peer", "%pI6", &key_peer);

	switch (bs->ses_state) {
	case PTM_BFD_ADM_DOWN:
		json_object_string_add(jo, "status", "shutdown");
		break;
	case PTM_BFD_DOWN:
		json_object_string_add(jo, "status", "down");
		break;
	case PTM_BFD_INIT:
		json_object_string_add(jo, "status", "init");
		break;
	case PTM_BFD_UP:
		json_object_string_add(jo, "status", "up");
		break;
	default:
		json_object_string_add(jo, "status", "unknown");
		break;
	}

	if (bs->profile_name)
		json_object_string_add(jo, "profile", bs->profile_name);

	return jo;
}

static void _display_peer_brief_json_iter(struct hash_bucket *hb, void *arg)
{
	struct bfd_vrf_tuple *bvt = (struct bfd_vrf_tuple *)arg;
	struct json_object *jo;
	struct bfd_session *bs = hb->data;

	if (!bvt)
		return;
	jo = bvt->jo;

	if (bvt->vrfname) {
		if (!bs->key.vrfname[0] || !strmatch(bs->key.vrfname, bvt->vrfname))
			return;
	}

	json_object_array_add(jo, _display_peer_brief_json(bs));
}

static void _display_peers_brief(struct vty *vty, const char *vrfname, bool use_json)
{
	struct json_object *jo;
	struct bfd_vrf_tuple bvt = {0};

	bvt.vrfname = vrfname;

	if (!use_json) {
		bvt.vty = vty;

		vty_out(vty, "Session count: %lu\n", bfd_get_session_count());
		vty_out(vty, "%-10s", "SessionId");
		vty_out(vty, " %-40s", "LocalAddress");
		vty_out(vty, " %-40s", "PeerAddress");
		vty_out(vty, "%-15s", "Status");
		vty_out(vty, " %-20s\n", "Profile");

		vty_out(vty, "%-10s", "=========");
		vty_out(vty, " %-40s", "============");
		vty_out(vty, " %-40s", "===========");
		vty_out(vty, "%-15s", "======");
		vty_out(vty, " %-20s\n", "=======");

		bfd_id_iterate(_display_peer_brief_iter, &bvt);
		return;
	}

	jo = json_object_new_array();
	bvt.jo = jo;

	bfd_id_iterate(_display_peer_brief_json_iter, &bvt);

	vty_json(vty, jo);
}

static struct bfd_session *
_find_peer_or_error(struct vty *vty, int argc, struct cmd_token **argv,
		    const char *label, const char *peer_str,
		    const char *local_str, const char *ifname,
		    const char *vrfname)
{
	int idx;
	bool mhop;
	struct bfd_session *bs = NULL;
	struct bfd_peer_cfg bpc;
	struct sockaddr_any psa, lsa, *lsap;
	char errormsg[128];
	struct vrf *vrf = NULL;
	char *tmpName = NULL;

	if (peer_str) {
		strtosa(peer_str, &psa);
		if (local_str) {
			strtosa(local_str, &lsa);
			lsap = &lsa;
		} else
			lsap = NULL;

		idx = 0;
		mhop = argv_find(argv, argc, "multihop", &idx);

		tmpName = (char *)vrfname;
		if (vrfname) {
			vrf = vrf_lookup_by_name(vrfname);
			if (vrf == NULL) {
				vty_out(vty, "%% Vrf is not exist: %s\n", vrfname);
				return NULL;
			}
			tmpName = vrf->name;
		}

		if (bfd_configure_peer(&bpc, mhop, &psa, lsap, ifname, tmpName, errormsg,
				       sizeof(errormsg)) != 0) {
			vty_out(vty, "%% Invalid peer configuration: %s\n",
				errormsg);
			return NULL;
		}

		bs = bs_peer_find(&bpc);
	} else {
		vty_out(vty, "%% Invalid arguments\n");
		return NULL;
	}

	/* Find peer data. */
	if (bs == NULL) {
		vty_out(vty, "%% Unable to find 'peer %s",
			label ? label : peer_str);
		if (ifname)
			vty_out(vty, " interface %s", ifname);
		if (local_str)
			vty_out(vty, " local-address %s", local_str);
		if (vrfname)
			vty_out(vty, " vrf %s", vrfname);
		vty_out(vty, "'\n");

		return NULL;
	}

	return bs;
}

void _display_rtt(uint32_t *min, uint32_t *avg, uint32_t *max,
		  struct bfd_session *bs)
{
#if defined(BFD_LINUX) || defined(BFD_BSD)
	uint8_t i;
	uint32_t average = 0;

	if (bs->rtt_valid == 0)
		return;

	*max = bs->rtt[0];
	*min = bs->rtt[0];
	*avg = 0;

	for (i = 0; i < bs->rtt_valid; i++) {
		if (bs->rtt[i] < *min)
			*min = bs->rtt[i];
		if (bs->rtt[i] > *max)
			*max = bs->rtt[i];
		average += bs->rtt[i];
	}
	*avg = average / bs->rtt_valid;

#endif
}

/*
 * Show commands.
 */
DEFPY(bfd_show_by_bfdname, bfd_show_by_bfdname_cmd,
      "show bfd [vrf NAME$vrf_name] bfd-name BFDNAME$bfdname [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
	  "Specify bfd session name\n"
	  "bfd session name\n"
	  JSON_STR)
{
	_display_bfd_by_bfdname(vty, vrf_name, bfdname, use_json(argc, argv));

	return CMD_SUCCESS;
}

DEFPY(bfd_show_counters_by_bfdname, bfd_show_counters_by_bfdname_cmd,
      "show bfd [vrf NAME$vrf_name] bfd-name BFDNAME$bfdname counters [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
	  "Specify bfd session name\n"
	  "bfd session name\n"
      "Show BFD peer counters information\n"
      JSON_STR)
{
	_display_bfd_counters_by_bfdname(vty, vrf_name, bfdname, use_json(argc, argv));

	return CMD_SUCCESS;
}

DEFPY(bfd_clear_counters_by_bfdname, bfd_clear_counters_by_bfdname_cmd,
      "clear bfd [vrf NAME$vrfname] bfd-name BFDNAME$bfdname counters",
      CLEAR_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
	  "Specify bfd session name\n"
	  "bfd session name\n"
	  "clear BFD peer counters information\n")
{
	_clear_bfd_counters_by_bfdname(vrfname, bfdname);

	return CMD_SUCCESS;
}

DEFPY(bfd_show_peers, bfd_show_peers_cmd, "show bfd [vrf NAME] peers [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
       VRF_CMD_HELP_STR
      "BFD peers status\n" JSON_STR)
{
	char *vrf_name = NULL;
	int idx_vrf = 0;

	if (argv_find(argv, argc, "vrf", &idx_vrf))
		vrf_name = argv[idx_vrf + 1]->arg;

	_display_all_peers(vty, vrf_name, use_json(argc, argv));

	return CMD_SUCCESS;
}

DEFPY(bfd_show_peer, bfd_show_peer_cmd,
      "show bfd [vrf NAME$vrf_name] peer <WORD$label|<A.B.C.D|X:X::X:X>$peer [{multihop|local-address <A.B.C.D|X:X::X:X>$local|interface IFNAME$ifname}]> [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
      "BFD peers status\n"
      "Peer label\n" PEER_IPV4_STR PEER_IPV6_STR MHOP_STR LOCAL_STR
	      LOCAL_IPV4_STR LOCAL_IPV6_STR INTERFACE_STR LOCAL_INTF_STR JSON_STR)
{
	struct bfd_session *bs;

	/* Look up the BFD peer. */
	bs = _find_peer_or_error(vty, argc, argv, label, peer_str, local_str,
				 ifname, vrf_name);
	if (bs == NULL)
		return CMD_WARNING_CONFIG_FAILED;

	if (use_json(argc, argv)) {
		_display_peer_json(vty, bs);
	} else {
		vty_out(vty, "BFD Peer:\n");
		_display_peer(vty, bs);
	}

	return CMD_SUCCESS;
}

DEFPY(bfd_show_peer_counters, bfd_show_peer_counters_cmd,
      "show bfd [vrf NAME$vrf_name] peer <WORD$label|<A.B.C.D|X:X::X:X>$peer [{multihop|local-address <A.B.C.D|X:X::X:X>$local|interface IFNAME$ifname}]> counters [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
      "BFD peers status\n"
      "Peer label\n"
      PEER_IPV4_STR
      PEER_IPV6_STR
      MHOP_STR
      LOCAL_STR
      LOCAL_IPV4_STR
      LOCAL_IPV6_STR
      INTERFACE_STR
      LOCAL_INTF_STR
      "Show BFD peer counters information\n"
      JSON_STR)
{
	struct bfd_session *bs;

	/* Look up the BFD peer. */
	bs = _find_peer_or_error(vty, argc, argv, label, peer_str, local_str,
				 ifname, vrf_name);
	if (bs == NULL)
		return CMD_WARNING_CONFIG_FAILED;

	if (use_json(argc, argv))
		_display_peer_counters_json(vty, bs);
	else
		_display_peer_counter(vty, bs);

	return CMD_SUCCESS;
}

DEFPY(bfd_show_peers_counters, bfd_show_peers_counters_cmd,
      "show bfd [vrf NAME] peers counters [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
      "BFD peers status\n"
      "Show BFD peer counters information\n"
      JSON_STR)
{
	char *vrf_name = NULL;
	int idx_vrf = 0;

	if (argv_find(argv, argc, "vrf", &idx_vrf))
		vrf_name = argv[idx_vrf + 1]->arg;

	_display_peers_counter(vty, vrf_name, use_json(argc, argv));

	return CMD_SUCCESS;
}

DEFPY(bfd_clear_peer_counters, bfd_clear_peer_counters_cmd,
      "clear bfd [vrf <NAME$vrfname>] peer <WORD$label|<A.B.C.D|X:X::X:X>$peer [{multihop|local-address <A.B.C.D|X:X::X:X>$local|interface IFNAME$ifname}]> counters",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
      "BFD peers status\n"
      "Peer label\n"
      PEER_IPV4_STR
      PEER_IPV6_STR
      MHOP_STR
      LOCAL_STR
      LOCAL_IPV4_STR
      LOCAL_IPV6_STR
      INTERFACE_STR
      LOCAL_INTF_STR
      "clear BFD peer counters information\n")
{
	struct bfd_session *bs;

	/* Look up the BFD peer. */
	bs = _find_peer_or_error(vty, argc, argv, label, peer_str, local_str,
				ifname, vrfname);
	if (bs == NULL)
		return CMD_WARNING_CONFIG_FAILED;

	_clear_peer_counter(bs);

	return CMD_SUCCESS;
}

DEFPY(bfd_show_peers_brief, bfd_show_peers_brief_cmd,
      "show bfd [vrf <NAME$vrfname>] peers brief [json]",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      VRF_CMD_HELP_STR
      "BFD peers status\n"
      "Show BFD peer information in tabular form\n"
      JSON_STR)
{
	char *vrf_name = NULL;
	int idx_vrf = 0;

	if (argv_find(argv, argc, "vrf", &idx_vrf))
		vrf_name = argv[idx_vrf + 1]->arg;

	_display_peers_brief(vty, vrf_name, use_json(argc, argv));

	return CMD_SUCCESS;
}

DEFPY(show_bfd_distributed, show_bfd_distributed_cmd,
      "show bfd distributed",
      SHOW_STR
      "Bidirection Forwarding Detection\n"
      "Show BFD data plane (distributed BFD) statistics\n")
{
	bfd_dplane_show_counters(vty);
	return CMD_SUCCESS;
}

DEFPY(
	bfd_debug_distributed, bfd_debug_distributed_cmd,
	"[no] debug bfd distributed",
	NO_STR
	DEBUG_STR
	"Bidirection Forwarding Detection\n"
	"BFD data plane (distributed BFD) debugging\n")
{
	bglobal.debug_dplane = !no;
	return CMD_SUCCESS;
}

DEFPY(
	bfd_debug_peer, bfd_debug_peer_cmd,
	"[no] debug bfd peer",
	NO_STR
	DEBUG_STR
	"Bidirection Forwarding Detection\n"
	"Peer events debugging\n")
{
	bglobal.debug_peer_event = !no;
	return CMD_SUCCESS;
}

DEFPY(
	bfd_debug_zebra, bfd_debug_zebra_cmd,
	"[no] debug bfd zebra",
	NO_STR
	DEBUG_STR
	"Bidirection Forwarding Detection\n"
	"Zebra events debugging\n")
{
	bglobal.debug_zebra = !no;
	return CMD_SUCCESS;
}

DEFPY(
	bfd_debug_network, bfd_debug_network_cmd,
	"[no] debug bfd network",
	NO_STR
	DEBUG_STR
	"Bidirection Forwarding Detection\n"
	"Network layer debugging\n")
{
	bglobal.debug_network = !no;
	return CMD_SUCCESS;
}

static void _sbfd_reflector_show(struct hash_bucket *hb, void *arg)
{
	struct sbfd_reflector *sr = hb->data;
	struct ttable *tt;
	char buf[INET6_ADDRSTRLEN];

	tt = (struct ttable *)arg;

	ttable_add_row(tt, "%u|%s|%s|%s", sr->discr,
		       inet_ntop(AF_INET6, &sr->local, buf, sizeof(buf)), "Active", "Software");
}

DEFPY(
	sbfd_reflector_show_info, sbfd_reflector_show_info_cmd,
	"show sbfd reflector",
	"show\n"
	"seamless BFD\n"
	"sbfd reflector\n")
{
	struct ttable *tt;
	char *out;

	vty_out(vty, "sbfd reflector discriminator :\n");
	tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
	ttable_add_row(tt, "SBFD-Discr|SourceIP|State|CreateType");
	ttable_rowseps(tt, 0, BOTTOM, true, '-');

	sbfd_discr_iterate(_sbfd_reflector_show, tt);

	out = ttable_dump(tt, "\n");
	vty_out(vty, "%s", out);
	XFREE(MTYPE_TMP_TTABLE, out);
	ttable_del(tt);

	return CMD_SUCCESS;
}

/*
 * Function definitions.
 */

/*
 * Configuration rules:
 *
 * Single hop:
 * peer + (interface name)
 *
 * Multi hop:
 * peer + local + (optional vrf)
 *
 * Anything else is misconfiguration.
 */
static int bfd_configure_peer(struct bfd_peer_cfg *bpc, bool mhop,
			      const struct sockaddr_any *peer,
			      const struct sockaddr_any *local,
			      const char *ifname, const char *vrfname,
			      char *ebuf, size_t ebuflen)
{
	memset(bpc, 0, sizeof(*bpc));

	/* Defaults */
	bpc->bpc_shutdown = false;
	bpc->bpc_log_session_changes = false;
	bpc->bpc_detectmultiplier = BPC_DEF_DETECTMULTIPLIER;
	bpc->bpc_recvinterval = BPC_DEF_RECEIVEINTERVAL;
	bpc->bpc_txinterval = BPC_DEF_TRANSMITINTERVAL;
	bpc->bpc_echorecvinterval = BPC_DEF_ECHORECEIVEINTERVAL;
	bpc->bpc_echotxinterval = BPC_DEF_ECHOTRANSMITINTERVAL;

	/* Safety check: when no error buf is provided len must be zero. */
	if (ebuf == NULL)
		ebuflen = 0;

	/* Peer is always mandatory. */
	if (peer == NULL) {
		snprintf(ebuf, ebuflen, "peer must not be empty");
		return -1;
	}

	/* Validate address families. */
	if (peer->sa_sin.sin_family == AF_INET) {
		if (local && local->sa_sin.sin_family != AF_INET) {
			snprintf(ebuf, ebuflen,
				 "local is IPv6, but peer is IPv4");
			return -1;
		}

		bpc->bpc_ipv4 = true;
	} else if (peer->sa_sin.sin_family == AF_INET6) {
		if (local && local->sa_sin.sin_family != AF_INET6) {
			snprintf(ebuf, ebuflen,
				 "local is IPv4, but peer is IPv6");
			return -1;
		}

		bpc->bpc_ipv4 = false;
	} else {
		snprintf(ebuf, ebuflen, "invalid peer address family");
		return -1;
	}

	/* Copy local and/or peer addresses. */
	if (local)
		bpc->bpc_local = *local;

	bpc->bpc_peer = *peer;
	bpc->bpc_mhop = mhop;

	/* Handle interface specification configuration. */
	if (ifname) {
		bpc->bpc_has_localif = true;
		if (strlcpy(bpc->bpc_localif, ifname, sizeof(bpc->bpc_localif))
		    > sizeof(bpc->bpc_localif)) {
			snprintf(ebuf, ebuflen, "interface name too long");
			return -1;
		}
	}

	/* Handle VRF configuration. */
	if (vrfname) {
		bpc->bpc_has_vrfname = true;
		if (strlcpy(bpc->bpc_vrfname, vrfname, sizeof(bpc->bpc_vrfname))
		    > sizeof(bpc->bpc_vrfname)) {
			snprintf(ebuf, ebuflen, "vrf name too long");
			return -1;
		}
	} else {
		bpc->bpc_has_vrfname = true;
		strlcpy(bpc->bpc_vrfname, VRF_DEFAULT_NAME, sizeof(bpc->bpc_vrfname));
	}

	return 0;
}

DEFUN_NOSH(show_debugging_bfd,
	   show_debugging_bfd_cmd,
	   "show debugging [bfd]",
	   SHOW_STR
	   DEBUG_STR
	   "BFD daemon\n")
{
	vty_out(vty, "BFD debugging status:\n");
	if (bglobal.debug_dplane)
		vty_out(vty, "  Distributed BFD debugging is on.\n");
	if (bglobal.debug_peer_event)
		vty_out(vty, "  Peer events debugging is on.\n");
	if (bglobal.debug_zebra)
		vty_out(vty, "  Zebra events debugging is on.\n");
	if (bglobal.debug_network)
		vty_out(vty, "  Network layer debugging is on.\n");

	cmd_show_lib_debugs(vty);

	return CMD_SUCCESS;
}

static int config_write_debug(struct vty *vty)
{
	int written = 0;

	if (bglobal.debug_dplane) {
		vty_out(vty, "debug bfd distributed\n");
		written = 1;
	}

	if (bglobal.debug_peer_event) {
		vty_out(vty, "debug bfd peer\n");
		written = 1;
	}

	if (bglobal.debug_zebra) {
		vty_out(vty, "debug bfd zebra\n");
		written = 1;
	}

	if (bglobal.debug_network) {
		vty_out(vty, "debug bfd network\n");
		written = 1;
	}

	return written;
}

static struct cmd_node debug_node = {
	.name = "debug",
	.node = DEBUG_NODE,
	.prompt = "",
	.config_write = config_write_debug,
};

static void bfd_profile_var(vector comps, struct cmd_token *token)
{
	struct bfd_profile *bp;

	TAILQ_FOREACH (bp, &bplist, entry) {
		vector_set(comps, XSTRDUP(MTYPE_COMPLETION, bp->name));
	}
}

struct bfd_peer_var_walk_ctx {
	vector comps;
	struct cmd_token *token;
};

static void bfd_peer_var_walker(struct hash_bucket *hb, void *arg)
{
	struct bfd_peer_var_walk_ctx *ctx = arg;
	struct bfd_session *bs = hb->data;
	char addr_buf[INET6_ADDRSTRLEN];
	enum cmd_token_type match_type;

	if (!CHECK_FLAG(bs->flags, BFD_SESS_FLAG_CONFIG))
		return;

	if (bs->key.family == AF_INET)
		match_type = IPV4_TKN;
	else if (bs->key.family == AF_INET6)
		match_type = IPV6_TKN;
	else
		return;

	if (ctx->token->type != match_type)
		return;

	if (inet_ntop(bs->key.family, &bs->key.peer, addr_buf, sizeof(addr_buf)))
		vector_set(ctx->comps, XSTRDUP(MTYPE_COMPLETION, addr_buf));
}

static void bfd_peer_var(vector comps, struct cmd_token *token)
{
	struct bfd_peer_var_walk_ctx ctx = {
		.comps = comps,
		.token = token,
	};

	bfd_key_iterate(bfd_peer_var_walker, &ctx);
}

static const struct cmd_variable_handler bfd_vars[] = {
	{ .varname = "peer", .completions = bfd_peer_var },
	{ .tokenname = "BFDPROF", .completions = bfd_profile_var },
	{ .completions = NULL }
};

void bfdd_vty_init(void)
{
	install_node(&debug_node);

	mgmt_be_client_lib_vty_init();

	install_element(ENABLE_NODE, &bfd_show_peers_counters_cmd);
	install_element(ENABLE_NODE, &bfd_show_peer_counters_cmd);
	install_element(ENABLE_NODE, &bfd_clear_peer_counters_cmd);
	install_element(ENABLE_NODE, &bfd_show_peers_cmd);
	install_element(ENABLE_NODE, &bfd_show_by_bfdname_cmd);
	install_element(ENABLE_NODE, &bfd_show_counters_by_bfdname_cmd);
	install_element(ENABLE_NODE, &bfd_clear_counters_by_bfdname_cmd);
	install_element(ENABLE_NODE, &bfd_show_peer_cmd);
	install_element(ENABLE_NODE, &bfd_show_peers_brief_cmd);
	install_element(ENABLE_NODE, &show_bfd_distributed_cmd);
	install_element(ENABLE_NODE, &show_debugging_bfd_cmd);

	install_element(ENABLE_NODE, &bfd_debug_distributed_cmd);
	install_element(ENABLE_NODE, &bfd_debug_peer_cmd);
	install_element(ENABLE_NODE, &bfd_debug_zebra_cmd);
	install_element(ENABLE_NODE, &bfd_debug_network_cmd);

	install_element(CONFIG_NODE, &bfd_debug_distributed_cmd);
	install_element(CONFIG_NODE, &bfd_debug_peer_cmd);
	install_element(CONFIG_NODE, &bfd_debug_zebra_cmd);
	install_element(CONFIG_NODE, &bfd_debug_network_cmd);

	install_element(VIEW_NODE, &sbfd_reflector_show_info_cmd);

	cmd_variable_handler_register(bfd_vars);
}
