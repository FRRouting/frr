// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP TCP Authentication Option (RFC 5925)
 * Copyright (C) 2026 Lincoln Thurlow
 */

#include <zebra.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "json.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "monotime.h"
#include "vty.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_tcp_ao.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_TCP_AO_PEER, "BGP TCP-AO peer");
DEFINE_MTYPE_STATIC(BGPD, BGP_TCP_AO_KEY, "BGP TCP-AO key");

/* Seconds between attempts to install a neighbor's keys on the listeners */
#define BGP_TCP_AO_RETRY_INTERVAL 5
/* Seconds between warnings about rejected inbound connections */
#define BGP_TCP_AO_REJECT_LOG_INTERVAL 60

/* One Master Key Tuple, identified within the neighbor by its send ID */
struct bgp_tcp_ao_key {
	char *path;
	struct sockopt_tcp_ao_key key;
	/* One byte more than the maximum, to detect a key file that is too long */
	uint8_t secret[SOCKOPT_TCP_AO_MAX_KEY_LEN + 1];
	int file_error;
	bool installed;
};

struct bgp_tcp_ao_peer {
	/* Keys in configuration order; the first is current unless current-key is set */
	struct list *keys;
	int current_send_id;
	/* A BGP_ERR_TCP_AO code when the neighbor cannot use TCP-AO as configured */
	int config_error;
	int error;
	/* The algorithm of the key whose add failed with error, or -1 */
	int error_algorithm;
	uint64_t generation;
	time_t reject_logged;
	struct event *retry;
	bool ready;
};

static const char *tcp_ao_algorithm_name(enum sockopt_tcp_ao_algorithm algorithm)
{
	return algorithm == SOCKOPT_TCP_AO_AES_128_CMAC_96 ? "aes-128-cmac-96" : "hmac-sha-1-96";
}

static void tcp_ao_key_free(void *arg)
{
	struct bgp_tcp_ao_key *key = arg;

	explicit_bzero(key->secret, sizeof(key->secret));
	XFREE(MTYPE_BGP_TCP_AO_KEY, key->path);
	XFREE(MTYPE_BGP_TCP_AO_KEY, key);
}

static void tcp_ao_peer_free(struct bgp_tcp_ao_peer *policy)
{
	event_cancel(&policy->retry);
	list_delete(&policy->keys);
	XFREE(MTYPE_BGP_TCP_AO_PEER, policy);
}

#ifdef __linux__
static bool tcp_ao_trusted_owner(const struct stat *st)
{
	return st->st_uid == 0 || st->st_uid == geteuid();
}

/* Walk from a verified directory descriptor so each lookup uses the parent we checked */
static int tcp_ao_open_key(const char *path)
{
	char *components = XSTRDUP(MTYPE_TMP, path + 1);
	char *remaining = components, *name;
	struct stat st;
	int dir = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
	int fd = -1, error = dir < 0 ? errno : 0;

	while (dir >= 0) {
		if (fstat(dir, &st) < 0) {
			error = errno;
			break;
		}
		if (!tcp_ao_trusted_owner(&st) || (st.st_mode & 0022)) {
			error = EACCES;
			break;
		}
		name = strsep(&remaining, "/");
		if (!*name || !strcmp(name, ".") || !strcmp(name, "..")) {
			error = EINVAL;
			break;
		}
		if (!remaining) {
			fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
			error = fd < 0 ? errno : 0;
			break;
		}
		fd = openat(dir, name, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
		error = fd < 0 ? errno : 0;
		close(dir);
		dir = fd;
		fd = -1;
	}
	if (dir >= 0)
		close(dir);
	XFREE(MTYPE_TMP, components);
	errno = error;
	return fd;
}

static int tcp_ao_read_secret(struct bgp_tcp_ao_key *key)
{
	struct stat st;
	size_t length = 0;
	int fd, error = 0;

	if (key->path[0] != '/')
		return -EINVAL;
	fd = tcp_ao_open_key(key->path);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &st) < 0) {
		error = errno;
		goto done;
	}
	if (!S_ISREG(st.st_mode) || !tcp_ao_trusted_owner(&st) || (st.st_mode & 0077)) {
		error = EACCES;
		goto done;
	}
	while (length < sizeof(key->secret)) {
		ssize_t count = read(fd, key->secret + length, sizeof(key->secret) - length);

		if (count == 0)
			break;
		if (count < 0) {
			if (errno == EINTR)
				continue;
			error = errno;
			goto done;
		}
		length += count;
	}
	if (!length || length > SOCKOPT_TCP_AO_MAX_KEY_LEN) {
		error = EINVAL;
		goto done;
	}
	key->key.secret = key->secret;
	key->key.secret_len = length;
done:
	close(fd);
	if (error)
		explicit_bzero(key->secret, sizeof(key->secret));
	return -error;
}
#else
static int tcp_ao_read_secret(struct bgp_tcp_ao_key *key)
{
	return -ENOPROTOOPT;
}
#endif

static struct bgp_tcp_ao_key *tcp_ao_key_find(const struct bgp_tcp_ao_peer *policy, int send_id)
{
	struct bgp_tcp_ao_key *key;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(policy->keys, node, key))
		if (key->key.send_id == send_id)
			return key;
	return NULL;
}

static struct bgp_tcp_ao_key *tcp_ao_current_key(const struct bgp_tcp_ao_peer *policy)
{
	struct bgp_tcp_ao_key *key = tcp_ao_key_find(policy, policy->current_send_id);

	return key ? key : listnode_head(policy->keys);
}

static bool tcp_ao_listener_matches(const struct bgp_listener *listener, const struct peer *peer)
{
	return !listener->bgp && listener->su.sa.sa_family == peer->connection->su.sa.sa_family;
}

static int tcp_ao_listener_add(struct peer *peer, struct bgp_listener *listener,
			       const struct bgp_tcp_ao_key *key)
{
	int error = 0;

	frr_with_privs (&bgpd_privs) {
		if (sockopt_tcp_ao_add_key(listener->fd, &peer->connection->su, &key->key) < 0)
			error = errno;
	}
	/* A retry finds the key already on listeners where it succeeded */
	if (error && error != EEXIST)
		return error;
	listener->tcp_ao_used = true;
	return 0;
}

static int tcp_ao_key_install(struct peer *peer, struct bgp_tcp_ao_key *key)
{
	struct bgp_listener *listener;
	struct listnode *node;
	int error;

	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener)) {
		if (!tcp_ao_listener_matches(listener, peer))
			continue;
		error = tcp_ao_listener_add(peer, listener, key);
		if (error)
			return error;
	}
	key->installed = true;
	return 0;
}

static int tcp_ao_key_uninstall(struct peer *peer, struct bgp_tcp_ao_key *key)
{
	struct bgp_listener *listener;
	struct listnode *node;
	int ret, error = 0;

	/* A key whose install failed part way may still be on some listeners */
	for (ALL_LIST_ELEMENTS_RO(bm->listen_sockets, node, listener)) {
		if (!tcp_ao_listener_matches(listener, peer))
			continue;
		ret = 0;
		frr_with_privs (&bgpd_privs) {
			if (sockopt_tcp_ao_del_key(listener->fd, &peer->connection->su,
						   key->key.send_id, key->key.recv_id) < 0)
				ret = errno;
		}
		if (ret && ret != ENOENT && ret != ENOPROTOOPT)
			error = ret;
	}
	if (!error)
		key->installed = false;
	return error;
}

static const char *tcp_ao_errno_str(int error, int algorithm)
{
	/* What a kernel built without CONFIG_TCP_AO returns */
	if (error == ENOPROTOOPT)
		return "the kernel does not support TCP-AO (CONFIG_TCP_AO)";
	/* Adding a key fails with ENOENT only when the kernel cannot load its MAC */
	if (error == ENOENT && algorithm == SOCKOPT_TCP_AO_AES_128_CMAC_96)
		return "the kernel cannot load cmac(aes128) for aes-128-cmac-96";
	if (error == ENOENT && algorithm == SOCKOPT_TCP_AO_HMAC_SHA_1_96)
		return "the kernel cannot load hmac(sha1) for hmac-sha-1-96";
	return safe_strerror(error);
}

/* Record a peer error, with the key when adding that key failed */
static void tcp_ao_peer_key_error(struct peer *peer, int error, const struct bgp_tcp_ao_key *key)
{
	struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	int algorithm = error && key ? (int)key->key.algorithm : -1;

	if (error && (error != policy->error || algorithm != policy->error_algorithm))
		zlog_warn("%s: TCP-AO key not installed: %s", peer->host,
			  tcp_ao_errno_str(error, algorithm));
	policy->error = error;
	policy->error_algorithm = algorithm;
}

static void tcp_ao_peer_error(struct peer *peer, int error)
{
	tcp_ao_peer_key_error(peer, error, NULL);
}

static void tcp_ao_update_ready(struct bgp_tcp_ao_peer *policy)
{
	const struct bgp_tcp_ao_key *current = tcp_ao_current_key(policy);

	policy->ready = !policy->config_error && current && current->installed;
}

static void tcp_ao_listener_retry(struct event *event);

static void tcp_ao_retry_schedule(struct peer *peer)
{
	event_add_timer(bm->master, tcp_ao_listener_retry, peer, BGP_TCP_AO_RETRY_INTERVAL,
			&peer->tcp_ao->retry);
}

/* Install every usable key on the listeners; only the current key decides readiness */
static void tcp_ao_listener_sync(struct peer *peer)
{
	struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	struct bgp_tcp_ao_key *key, *failed = NULL;
	struct listnode *node;
	int error = 0, ret;

	event_cancel(&policy->retry);
	if (!policy->config_error && sockopt_tcp_ao_probe() < 0) {
		error = errno;
	} else if (!policy->config_error) {
		/* Keep the first error, but still install the keys after a refused one */
		for (ALL_LIST_ELEMENTS_RO(policy->keys, node, key)) {
			if (key->file_error || key->installed)
				continue;
			ret = tcp_ao_key_install(peer, key);
			if (ret && !error) {
				error = ret;
				failed = key;
			}
		}
	}
	tcp_ao_update_ready(policy);
	tcp_ao_peer_key_error(peer, error, failed);
	/* A key file problem waits for the operator, a socket problem is retried */
	if (error && error != ENOPROTOOPT)
		tcp_ao_retry_schedule(peer);
}

/* The connections whose sockets carry this neighbor's keys */
static int tcp_ao_live_connections(struct peer *peer, struct peer_connection *live[2])
{
	struct peer_connection *candidates[2] = {
		peer->connection,
		peer->doppelganger ? peer->doppelganger->connection : NULL,
	};
	int count = 0;

	for (int i = 0; i < 2; i++)
		if (candidates[i] && candidates[i]->fd >= 0 &&
		    candidates[i]->tcp_ao_generation == peer->tcp_ao->generation)
			live[count++] = candidates[i];
	return count;
}

/* Whether a live socket may hold the key; a failed lookup counts as yes */
static bool tcp_ao_live_has_key(struct peer *peer, const struct bgp_tcp_ao_key *key)
{
	struct peer_connection *live[2];
	int count = tcp_ao_live_connections(peer, live);
	uint64_t good, bad;

	for (int i = 0; i < count; i++)
		if (sockopt_tcp_ao_key_counters(live[i]->fd, &live[i]->su, key->key.send_id,
						key->key.recv_id, &good, &bad) == 0 ||
		    errno != ENOENT)
			return true;
	return false;
}

/* Bring live sockets up to the installed keys and the current key, without a reset */
static int tcp_ao_live_sync(struct peer *peer)
{
	struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	const struct bgp_tcp_ao_key *current = tcp_ao_current_key(policy);
	struct peer_connection *live[2];
	struct bgp_tcp_ao_key *key;
	struct listnode *node;
	int count = tcp_ao_live_connections(peer, live);
	int error = 0;

	for (int i = 0; i < count && !error; i++) {
		frr_with_privs (&bgpd_privs) {
			for (ALL_LIST_ELEMENTS_RO(policy->keys, node, key)) {
				if (!key->installed)
					continue;
				if (sockopt_tcp_ao_add_key(live[i]->fd, &live[i]->su, &key->key) <
					    0 &&
				    errno != EEXIST) {
					error = errno;
					break;
				}
			}
			if (!error && sockopt_tcp_ao_set_current(live[i]->fd, current->key.send_id,
								 current->key.recv_id) < 0)
				error = errno;
		}
	}
	return error;
}

static uint64_t tcp_ao_generation;

static void tcp_ao_session_reset(struct peer *peer)
{
	peer->tcp_ao->generation = ++tcp_ao_generation;
	peer_set_last_reset(peer, PEER_DOWN_PASSWORD_CHANGE);
	bgp_session_reset(peer);
}

/* Apply a policy change, resetting the session only when the keys in use changed */
static void tcp_ao_apply(struct peer *peer, bool reset)
{
	struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	bool was_ready = policy->ready;
	int error;

	tcp_ao_listener_sync(peer);
	if (reset || (was_ready && !policy->ready)) {
		tcp_ao_session_reset(peer);
		return;
	}
	if (!policy->ready)
		return;
	error = tcp_ao_live_sync(peer);
	if (error) {
		tcp_ao_peer_error(peer, error);
		tcp_ao_session_reset(peer);
	}
}

static void tcp_ao_listener_retry(struct event *event)
{
	struct peer *peer = EVENT_ARG(event);
	bool was_ready = peer->tcp_ao->ready;

	tcp_ao_apply(peer, false);
	if (!was_ready && peer->tcp_ao->ready)
		bgp_session_reset(peer);
}

const char *bgp_tcp_ao_error_str(int code)
{
	switch (code) {
	case BGP_ERR_TCP_AUTH_CONFLICT:
		return "TCP-AO and TCP-MD5 cannot be configured on the same neighbor";
	case BGP_ERR_TCP_AO_UNSUPPORTED:
		return "FRR supports TCP-AO only on Linux";
	case BGP_ERR_TCP_AO_PEER_GROUP:
		return "TCP-AO is configured on each neighbor, not on a peer-group";
	case BGP_ERR_TCP_AO_UNNUMBERED:
		return "TCP-AO requires a neighbor configured by address, not by interface";
	case BGP_ERR_TCP_AO_DYNAMIC:
		return "TCP-AO is not supported on dynamic neighbors";
	case BGP_ERR_TCP_AO_INSTANCE:
		return "TCP-AO is supported only in the default BGP instance";
	case BGP_ERR_TCP_AO_ADDRESS:
		return "TCP-AO does not support link-local or IPv4-mapped IPv6 neighbor addresses";
	case BGP_ERR_TCP_AO_PATH:
		return "TCP-AO key file must be an absolute path";
	case BGP_ERR_TCP_AO_RECV_ID:
		return "Another TCP-AO key of this neighbor already uses that recv-id";
	case BGP_ERR_TCP_AO_NO_KEY:
		return "Configure a TCP-AO key for the neighbor first";
	default:
		return "TCP-AO configuration error";
	}
}

/* Groups and dynamic neighbors cannot hold a policy, so their commands are refused */
static int tcp_ao_peer_refused(struct peer *peer)
{
	if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP))
		return BGP_ERR_TCP_AO_PEER_GROUP;
	if (peer_dynamic_neighbor(peer) || !peer_is_config_node(peer))
		return BGP_ERR_TCP_AO_DYNAMIC;
	return BGP_SUCCESS;
}

/* Other problems still store the key, holding the neighbor down until corrected */
static int tcp_ao_peer_check(struct peer *peer, const char *path)
{
	const union sockunion *address = &peer->connection->su;

	if (peer->conf_if || BGP_CONNECTION_SU_UNSPEC(peer->connection))
		return BGP_ERR_TCP_AO_UNNUMBERED;
	if (peer->bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT)
		return BGP_ERR_TCP_AO_INSTANCE;
	if (address->sa.sa_family == AF_INET6 && (IN6_IS_ADDR_LINKLOCAL(&address->sin6.sin6_addr) ||
						  IN6_IS_ADDR_V4MAPPED(&address->sin6.sin6_addr)))
		return BGP_ERR_TCP_AO_ADDRESS;
	if (path[0] != '/')
		return BGP_ERR_TCP_AO_PATH;
	if (peer->password)
		return BGP_ERR_TCP_AUTH_CONFLICT;
#ifndef __linux__
	return BGP_ERR_TCP_AO_UNSUPPORTED;
#else
	return BGP_SUCCESS;
#endif
}

static bool tcp_ao_same_key(const struct bgp_tcp_ao_key *a, const struct bgp_tcp_ao_key *b)
{
	return !a->file_error && !b->file_error && a->key.secret_len == b->key.secret_len &&
	       !memcmp(a->secret, b->secret, a->key.secret_len);
}

/* Reusing a key is allowed, but each session should normally have its own */
static void tcp_ao_reuse_warn(const struct peer *peer, const struct bgp_tcp_ao_key *key)
{
	const struct bgp_tcp_ao_key *existing;
	struct listnode *node, *knode;
	struct peer *other;

	for (ALL_LIST_ELEMENTS_RO(peer->bgp->peer, node, other)) {
		if (other == peer || !other->tcp_ao || other->tcp_ao->config_error)
			continue;
		for (ALL_LIST_ELEMENTS_RO(other->tcp_ao->keys, knode, existing))
			if (!strcmp(existing->path, key->path) || tcp_ao_same_key(existing, key))
				zlog_warn("%s: TCP-AO key is also used by neighbor %s", peer->host,
					  other->host);
	}
}

static bool tcp_ao_key_equal(const struct bgp_tcp_ao_key *old, const struct bgp_tcp_ao_key *key)
{
	return old->file_error == key->file_error && !strcmp(old->path, key->path) &&
	       old->key.algorithm == key->key.algorithm && old->key.recv_id == key->key.recv_id &&
	       old->key.exclude_options == key->key.exclude_options &&
	       old->key.secret_len == key->key.secret_len &&
	       !memcmp(old->secret, key->secret, key->key.secret_len);
}

static struct bgp_tcp_ao_peer *tcp_ao_policy_new(struct peer *peer)
{
	struct bgp_tcp_ao_peer *policy = XCALLOC(MTYPE_BGP_TCP_AO_PEER, sizeof(*policy));

	policy->keys = list_new();
	policy->keys->del = tcp_ao_key_free;
	policy->current_send_id = -1;
	policy->error_algorithm = -1;
	peer->tcp_ao = policy;
	return policy;
}

int bgp_tcp_ao_peer_set(struct peer *peer, const char *path,
			enum sockopt_tcp_ao_algorithm algorithm, uint8_t send_id, uint8_t recv_id,
			bool exclude_options)
{
	struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	struct bgp_tcp_ao_key *key, *old, *other;
	struct listnode *node;
	bool reset = false;
	int ret;

	ret = tcp_ao_peer_refused(peer);
	if (ret != BGP_SUCCESS)
		return ret;
	ret = tcp_ao_peer_check(peer, path);
	/* A refused command keeps a working policy unchanged */
	if (ret != BGP_SUCCESS && policy && !policy->config_error)
		return ret;
	if (policy) {
		old = tcp_ao_key_find(policy, send_id);
		for (ALL_LIST_ELEMENTS_RO(policy->keys, node, other))
			if (other != old && other->key.recv_id == recv_id)
				return BGP_ERR_TCP_AO_RECV_ID;
	} else {
		old = NULL;
	}

	key = XCALLOC(MTYPE_BGP_TCP_AO_KEY, sizeof(*key));
	key->path = XSTRDUP(MTYPE_BGP_TCP_AO_KEY, path);
	key->key.algorithm = algorithm;
	key->key.send_id = send_id;
	key->key.recv_id = recv_id;
	key->key.exclude_options = exclude_options;
	key->file_error = -tcp_ao_read_secret(key);

	/* Reapplying a loaded key leaves the session up */
	if (old && !ret && !policy->config_error && tcp_ao_key_equal(old, key) &&
	    (old->installed || old->file_error)) {
		tcp_ao_key_free(key);
		return BGP_SUCCESS;
	}

	if (!policy) {
		policy = tcp_ao_policy_new(peer);
		reset = true;
	}
	if (ret != BGP_SUCCESS) {
		policy->config_error = ret;
		zlog_warn("%s: %s, neighbor held down", peer->host, bgp_tcp_ao_error_str(ret));
	} else if (policy->config_error) {
		policy->config_error = 0;
		reset = true;
	}
	if (!ret)
		tcp_ao_reuse_warn(peer, key);

	if (old) {
		/* RFC 5925 forbids changing an MKT in use, so a replaced key resets the session */
		if (old->installed || tcp_ao_live_has_key(peer, old))
			reset = true;
		tcp_ao_key_uninstall(peer, old);
		node = listnode_lookup(policy->keys, old);
		listnode_add_before(policy->keys, node, key);
		listnode_delete(policy->keys, old);
		tcp_ao_key_free(old);
	} else {
		listnode_add(policy->keys, key);
	}
	tcp_ao_apply(peer, reset);
	return ret;
}

int bgp_tcp_ao_peer_unset(struct peer *peer)
{
	struct bgp_tcp_ao_key *key;
	struct listnode *node;
	int error = 0, ret;

	if (!peer->tcp_ao)
		return BGP_SUCCESS;
	peer->tcp_ao->ready = false;
	for (ALL_LIST_ELEMENTS_RO(peer->tcp_ao->keys, node, key)) {
		ret = tcp_ao_key_uninstall(peer, key);
		if (ret)
			error = ret;
	}
	if (error)
		tcp_ao_peer_error(peer, error);
	else {
		tcp_ao_peer_free(peer->tcp_ao);
		peer->tcp_ao = NULL;
	}
	peer_set_last_reset(peer, PEER_DOWN_PASSWORD_CHANGE);
	bgp_session_reset(peer);
	return error ? BGP_ERR_TCPSIG_FAILED : BGP_SUCCESS;
}

int bgp_tcp_ao_key_unset(struct peer *peer, uint8_t send_id)
{
	struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	const struct bgp_tcp_ao_key *current;
	struct bgp_tcp_ao_key *key;
	struct peer_connection *live[2];
	bool reset = false;
	int count, error;

	key = policy ? tcp_ao_key_find(policy, send_id) : NULL;
	if (!key)
		return BGP_SUCCESS;
	if (listcount(policy->keys) == 1)
		return bgp_tcp_ao_peer_unset(peer);

	listnode_delete(policy->keys, key);
	current = tcp_ao_current_key(policy);
	/* Move live sockets off the key before the kernel deletes it, or reset them */
	if (tcp_ao_live_has_key(peer, key)) {
		if (!policy->ready || !current->installed)
			reset = true;
		count = tcp_ao_live_connections(peer, live);
		for (int i = 0; i < count && !reset; i++) {
			error = 0;
			frr_with_privs (&bgpd_privs) {
				if (sockopt_tcp_ao_set_current(live[i]->fd, current->key.send_id,
							       current->key.recv_id) < 0)
					error = errno;
				else if (sockopt_tcp_ao_del_key(live[i]->fd, &live[i]->su,
								key->key.send_id,
								key->key.recv_id) < 0 &&
					 errno != ENOENT)
					error = errno;
			}
			if (error) {
				tcp_ao_peer_error(peer, error);
				reset = true;
			}
		}
	}
	tcp_ao_key_uninstall(peer, key);
	tcp_ao_key_free(key);
	tcp_ao_apply(peer, reset);
	return BGP_SUCCESS;
}

int bgp_tcp_ao_current_set(struct peer *peer, int send_id)
{
	struct bgp_tcp_ao_peer *policy = peer->tcp_ao;

	if (!policy)
		return send_id < 0 ? BGP_SUCCESS : BGP_ERR_TCP_AO_NO_KEY;
	if (policy->current_send_id == send_id)
		return BGP_SUCCESS;
	policy->current_send_id = send_id;
	tcp_ao_apply(peer, false);
	return BGP_SUCCESS;
}

void bgp_tcp_ao_peer_delete(struct peer *peer)
{
	struct bgp_tcp_ao_key *key;
	struct listnode *node;

	if (!peer->tcp_ao)
		return;
	for (ALL_LIST_ELEMENTS_RO(peer->tcp_ao->keys, node, key))
		tcp_ao_peer_error(peer, tcp_ao_key_uninstall(peer, key));
	tcp_ao_peer_free(peer->tcp_ao);
	peer->tcp_ao = NULL;
}

int bgp_tcp_ao_connect(struct peer_connection *connection)
{
	struct peer *peer = connection->peer;
	struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	const struct bgp_tcp_ao_key *current;
	struct bgp_tcp_ao_key *key, *failed = NULL;
	struct listnode *node;
	int error = 0;

	connection->tcp_ao_generation = 0;
	if (!policy)
		return 0;
	if (!policy->ready) {
		peer_set_last_reset(peer, PEER_DOWN_TCP_AO_NOT_READY);
		return -1;
	}
	current = tcp_ao_current_key(policy);
	frr_with_privs (&bgpd_privs) {
		for (ALL_LIST_ELEMENTS_RO(policy->keys, node, key)) {
			if (!key->installed)
				continue;
			if (sockopt_tcp_ao_add_key(connection->fd, &connection->su, &key->key) < 0) {
				error = errno;
				failed = key;
				break;
			}
		}
		if (!error && sockopt_tcp_ao_set_current(connection->fd, current->key.send_id,
							 current->key.recv_id) < 0)
			error = errno;
	}
	if (error) {
		tcp_ao_peer_key_error(peer, error, failed);
		peer_set_last_reset(peer, PEER_DOWN_SOCKET_ERROR);
		return -1;
	}
	tcp_ao_peer_error(peer, 0);
	connection->tcp_ao_generation = policy->generation;
	return 0;
}

static void tcp_ao_reject_log(struct peer *peer, const char *reason)
{
	struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	time_t now = monotime(NULL);

	if (policy->reject_logged && now - policy->reject_logged < BGP_TCP_AO_REJECT_LOG_INTERVAL)
		return;
	policy->reject_logged = now;
	zlog_warn("%s: TCP-AO rejected an inbound connection: %s", peer->host, reason);
}

/* The accepted socket must hold exactly the installed keys, as copied from the listener */
static bool tcp_ao_accept_verify(struct peer *peer, const struct bgp_listener *listener, int sock,
				 const union sockunion *address)
{
	struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	const struct bgp_tcp_ao_key *current = tcp_ao_current_key(policy);
	struct bgp_tcp_ao_key *key;
	struct listnode *node;
	int installed = 0, ret = 0;

	frr_with_privs (&bgpd_privs) {
		for (ALL_LIST_ELEMENTS_RO(policy->keys, node, key)) {
			if (!key->installed)
				continue;
			installed++;
			ret = sockopt_tcp_ao_verify_key(sock, listener->fd, address,
							key->key.send_id, key->key.recv_id);
			if (ret < 0)
				break;
		}
		if (!ret && sockopt_tcp_ao_key_count(sock) != installed)
			ret = -1;
		/* The kernel started with the peer's choice of key; send with ours */
		if (!ret)
			ret = sockopt_tcp_ao_set_current(sock, current->key.send_id,
							 current->key.recv_id);
	}
	return ret == 0;
}

bool bgp_tcp_ao_accept(struct peer *peer, const struct bgp_listener *listener, int sock,
		       const union sockunion *address)
{
	struct sockopt_tcp_ao_info info;
	struct bgp_tcp_ao_peer *policy = peer ? peer->tcp_ao : NULL;

	if (!policy && !listener->tcp_ao_used)
		return true;
	/* A neighbor without TCP-AO must not inherit a key from the listener */
	if (!policy)
		return sockopt_tcp_ao_get_info(sock, &info) < 0 &&
		       (errno == ENOENT || errno == ENOPROTOOPT);
	if (!policy->ready) {
		tcp_ao_reject_log(peer, "key not installed");
		return false;
	}
	if (!tcp_ao_listener_matches(listener, peer)) {
		tcp_ao_reject_log(peer, "connection arrived on a listener without its keys");
		return false;
	}
	if (!tcp_ao_accept_verify(peer, listener, sock, address)) {
		tcp_ao_reject_log(peer, "socket keys do not match the configured keys");
		return false;
	}
	return true;
}

void bgp_tcp_ao_inherit_socket(struct peer_connection *incoming, const struct peer *peer)
{
	incoming->tcp_ao_generation = peer->tcp_ao ? peer->tcp_ao->generation : 0;
}

void bgp_tcp_ao_listener_replay(struct bgp *bgp, struct bgp_listener *listener)
{
	struct bgp_tcp_ao_key *key;
	struct listnode *node, *knode;
	struct peer *peer;
	bool was_ready;
	int error;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		struct bgp_tcp_ao_peer *policy = peer->tcp_ao;

		if (!policy || policy->config_error || !tcp_ao_listener_matches(listener, peer))
			continue;
		was_ready = policy->ready;
		for (ALL_LIST_ELEMENTS_RO(policy->keys, knode, key)) {
			if (!key->installed)
				continue;
			error = tcp_ao_listener_add(peer, listener, key);
			if (!error)
				continue;
			/* The retry runs once this listener is on the list */
			key->installed = false;
			tcp_ao_peer_key_error(peer, error, key);
			tcp_ao_retry_schedule(peer);
		}
		tcp_ao_update_ready(policy);
		if (was_ready && !policy->ready)
			bgp_session_reset(peer);
	}
}

void bgp_tcp_ao_peer_write(struct vty *vty, const struct peer *peer)
{
	const struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	const struct bgp_tcp_ao_key *key;
	struct listnode *node;

	if (!policy)
		return;
	for (ALL_LIST_ELEMENTS_RO(policy->keys, node, key)) {
		vty_out(vty, " neighbor %s tcp-ao key-file %s", peer->host, key->path);
		if (key->key.algorithm != SOCKOPT_TCP_AO_HMAC_SHA_1_96)
			vty_out(vty, " algorithm %s", tcp_ao_algorithm_name(key->key.algorithm));
		vty_out(vty, " send-id %u recv-id %u", key->key.send_id, key->key.recv_id);
		if (key->key.exclude_options)
			vty_out(vty, " exclude-tcp-options");
		vty_out(vty, "\n");
	}
	if (policy->current_send_id >= 0)
		vty_out(vty, " neighbor %s tcp-ao current-key send-id %d\n", peer->host,
			policy->current_send_id);
}

static const char *tcp_ao_key_error(const struct bgp_tcp_ao_key *key)
{
	if (key->file_error)
		return safe_strerror(key->file_error);
	return key->installed ? NULL : "not installed";
}

void bgp_tcp_ao_show(struct vty *vty, struct peer *peer, json_object *json)
{
	const struct bgp_tcp_ao_peer *policy = peer->tcp_ao;
	struct peer_connection *connection = peer->connection;
	const struct bgp_tcp_ao_key *current, *key;
	struct sockopt_tcp_ao_info info = {};
	json_object *ao, *keys, *json_key;
	struct listnode *node;
	uint64_t good, bad;
	bool installed, socket_key_known = false, live;
	const char *error;

	if (!policy)
		return;
	current = tcp_ao_current_key(policy);
	installed = peer_established(connection) &&
		    sockopt_tcp_ao_get_info(connection->fd, &info) == 0;
	if (installed && info.has_current_key) {
		key = tcp_ao_key_find(policy, info.current_key);
		socket_key_known = key && key->installed;
	}
	/* The socket must carry this policy and send with one of its installed keys */
	live = installed && policy->ready && connection->tcp_ao_generation == policy->generation &&
	       socket_key_known;

	if (!json) {
		vty_out(vty, "TCP-AO: %s", policy->ready ? "ready" : "blocked");
		if (current)
			vty_out(vty, ", current key send ID %u", current->key.send_id);
		vty_out(vty, "\n");
		if (policy->config_error)
			vty_out(vty, "  Error: %s\n", bgp_tcp_ao_error_str(policy->config_error));
		else if (policy->error)
			vty_out(vty, "  Error: %s\n",
				tcp_ao_errno_str(policy->error, policy->error_algorithm));
		for (ALL_LIST_ELEMENTS_RO(policy->keys, node, key)) {
			error = tcp_ao_key_error(key);
			vty_out(vty,
				"  Key send ID %u, receive ID %u, algorithm %s%s, file %s: %s\n",
				key->key.send_id, key->key.recv_id,
				tcp_ao_algorithm_name(key->key.algorithm),
				key->key.exclude_options ? ", TCP options excluded" : "",
				key->path, error ? error : "installed");
		}
		if (installed)
			vty_out(vty,
				"  Session %s, socket send ID %u, next receive ID %u, good %" PRIu64
				", bad %" PRIu64 ", key not found %" PRIu64 "\n",
				live ? "authenticated" : "stale", info.current_key, info.rnext,
				info.pkt_good, info.pkt_bad, info.pkt_key_not_found);
		return;
	}

	ao = json_object_new_object();
	json_object_boolean_add(ao, "ready", policy->ready);
	json_object_boolean_add(ao, "authenticated", live);
	if (current)
		json_object_int_add(ao, "currentKeySendId", current->key.send_id);
	if (policy->current_send_id >= 0)
		json_object_int_add(ao, "configuredCurrentKeySendId", policy->current_send_id);
	if (policy->config_error)
		json_object_string_add(ao, "error", bgp_tcp_ao_error_str(policy->config_error));
	else if (policy->error)
		json_object_string_add(ao, "error",
				       tcp_ao_errno_str(policy->error, policy->error_algorithm));
	keys = json_object_new_array();
	for (ALL_LIST_ELEMENTS_RO(policy->keys, node, key)) {
		json_key = json_object_new_object();
		json_object_string_add(json_key, "keyFile", key->path);
		json_object_string_add(json_key, "algorithm",
				       tcp_ao_algorithm_name(key->key.algorithm));
		json_object_int_add(json_key, "sendId", key->key.send_id);
		json_object_int_add(json_key, "receiveId", key->key.recv_id);
		json_object_boolean_add(json_key, "excludeTcpOptions", key->key.exclude_options);
		json_object_boolean_add(json_key, "installed", key->installed);
		error = tcp_ao_key_error(key);
		if (error)
			json_object_string_add(json_key, "error", error);
		if (installed && key->installed &&
		    sockopt_tcp_ao_key_counters(connection->fd, &connection->su, key->key.send_id,
						key->key.recv_id, &good, &bad) == 0) {
			json_object_int_add(json_key, "packetsGood", good);
			json_object_int_add(json_key, "packetsBad", bad);
		}
		json_object_array_add(keys, json_key);
	}
	json_object_object_add(ao, "keys", keys);
	if (installed) {
		if (info.has_current_key)
			json_object_int_add(ao, "socketSendId", info.current_key);
		if (info.has_rnext)
			json_object_int_add(ao, "socketNextReceiveId", info.rnext);
		json_object_int_add(ao, "packetsGood", info.pkt_good);
		json_object_int_add(ao, "packetsBad", info.pkt_bad);
		json_object_int_add(ao, "keyNotFound", info.pkt_key_not_found);
		json_object_int_add(ao, "authenticationRequired", info.pkt_ao_required);
		json_object_int_add(ao, "discardedIcmp", info.pkt_dropped_icmp);
	}
	json_object_object_add(json, "tcpAo", ao);
}

/* Handshakes the kernel discards are only visible on the listener (RFC 5925 section 7.3) */
void bgp_tcp_ao_listener_show(struct vty *vty, const struct bgp_listener *listener)
{
	struct sockopt_tcp_ao_info info = {};

	if (!listener->tcp_ao_used || sockopt_tcp_ao_get_info(listener->fd, &info) < 0)
		return;
	vty_out(vty,
		"  TCP-AO: good %" PRIu64 ", bad %" PRIu64 ", key not found %" PRIu64
		", required %" PRIu64 ", ICMP dropped %" PRIu64 "\n",
		info.pkt_good, info.pkt_bad, info.pkt_key_not_found, info.pkt_ao_required,
		info.pkt_dropped_icmp);
}
