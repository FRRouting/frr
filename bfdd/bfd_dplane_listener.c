// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BFD data plane listener.
 *
 * A minimal stand-in for a real BFD data plane, used by the topology
 * tests. It accepts the bfdd data plane connection, tracks the sessions
 * bfdd registers, reports them up, answers session counter requests,
 * and dumps what it has seen on SIGUSR1 so a test can inspect it.
 *
 * With `-c <bits>` it declares those capabilities when bfdd connects, and
 * SIGUSR2 withdraws them all.
 *
 * With `-D <address>` it declines the sessions towards that IPv4 address
 * with BFD_SESSION_DECLINE instead of taking them, and SIGWINCH asks for
 * the ones it declined back and stops declining.
 *
 * With `-Q` it answers a request for the counters of a session with a
 * BFD_SESSION_DECLINE for that session instead of the counters, the first
 * without a message ID, the next with the ID of the request, and so on.
 *
 * With `-C <port>` it connects to the data plane socket of the daemon (the
 * daemon listens, `--dplaneaddr ipv4:127.0.0.1:<port>`) instead of listening.
 *
 * It runs no BFD state machine and sends no BFD packets: a session is
 * declared up as soon as it is registered. That is enough for the
 * daemon to treat it as established, which is what lets a test reach
 * the code paths that only run when a data plane is attached.
 *
 * `-e` sets the Required Min Echo RX it reports for the peer, and the
 * dump shows the echo interval the daemon asked for in return.
 *
 * With `-S <seconds>` the receive buffer is small, and the first connection
 * gets a burst of ECHO_REQUESTs (which the daemon answers) and is then not
 * read for that long and closed: a data plane that stops reading and dies
 * while the daemon is answering.
 *
 * With `-n <count>` it sends that many ECHO_REQUESTs before each counters
 * reply, as a data plane does when it has something else to tell the
 * daemon at that moment. `-g <ms>` pauses between them and the reply;
 * without it they go out in the same write.
 *
 * Copyright (C) 2026 Abdul Wasey <awasey8905@gmail.com>
 */

#include "config.h"

#include <arpa/inet.h>
#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "lib/libfrr.h"
#include "lib/frratomic.h"

#include "bfddp_packet.h"

XREF_SETUP();

#define BFD_DPLANE_DEFAULT_PORT 50700
#define BFD_DPLANE_MAX_SESSIONS 256
#define BFD_DPLANE_MSG_TYPES	11
/* Keys recorded from the most recent DP_SESSION_AUTH, for a test to read. */
#define BFD_DPLANE_MAX_AUTH_KEYS 8
#define BFD_DPLANE_BUFSIZ	65536
/* ECHO_REQUESTs `-S` offers the daemon, more than it can answer into its buffers. */
#define BFD_DPLANE_STALL_REQUESTS 20000
/* Seconds before the rest of a message that was sent in part follows. */
#define BFD_DPLANE_TAIL_DELAY 3
/* A BFD_SESSION_DECLINE message: the header and the payload. */
#define BFD_DPLANE_DECLINE_MSG_LEN                                                                \
	(sizeof(struct bfddp_message_header) + sizeof(struct bfddp_session_decline))

static const char *const msgtype_str[BFD_DPLANE_MSG_TYPES] = {
	"ECHO_REQUEST",		"ECHO_REPLY",	    "DP_ADD_SESSION",
	"DP_DELETE_SESSION",	"BFD_STATE_CHANGE", "DP_REQUEST_SESSION_COUNTERS",
	"BFD_SESSION_COUNTERS", "DP_SESSION_AUTH",  "BFD_DP_CAPABILITIES",
	"BFD_SESSION_DECLINE",	"UNKNOWN",
};

/* One key as it arrived, so the lifetimes can be checked as sent. */
struct listener_auth_key {
	uint8_t type;
	uint8_t key_id;
	uint8_t key_len;
	uint8_t flags;
	int64_t send_start;
	int64_t send_end;
	int64_t accept_start;
	int64_t accept_end;
};

struct listener_glob {
	FILE *output_file;
	const char *dump_file;
	int server_sock;
	int client_sock;
	bool connected;

	/* Declared on every connection when `caps_set`, `-c`. */
	uint64_t caps;
	bool caps_set;

	/* `-n`, `-g`: ECHO_REQUESTs ahead of every counters reply, and the
	 * pause in milliseconds before the reply.
	 */
	unsigned int noise;
	unsigned int noise_gap;

	/* `-S`: seconds the first connection is not read before it is closed. */
	unsigned int stall;

	/* `-Q`: answer counters requests with a decline. */
	bool decline_counters;
	unsigned long counters_declined;
	/* The rest of a message that was sent in part, and when it is sent. */
	uint8_t tail[BFD_DPLANE_DECLINE_MSG_LEN];
	size_t tail_len;
	struct timespec tail_due;

	/* `-C`: connect to the daemon on this port instead of listening. */
	int connect_port;

	/* `-D`: the peer address whose sessions are declined, 0 for none. */
	uint32_t decline_dst;
	/* Sessions declined and not asked back yet. */
	uint32_t declined[BFD_DPLANE_MAX_SESSIONS];
	size_t declined_count;

	unsigned long connections;
	unsigned long msg_count[BFD_DPLANE_MSG_TYPES];
	unsigned long counter_replies;
	unsigned long state_changes;
	unsigned long bytes_in;

	/* Sessions registered that said they authenticate. */
	unsigned long auth_sessions;

	/* Authentication keys, from the most recent message carrying any. */
	unsigned long auth_keys;
	uint32_t auth_lid;
	size_t auth_key_count;
	struct listener_auth_key auth_key[BFD_DPLANE_MAX_AUTH_KEYS];

	/* Handed out as the remote discriminator, one per session. */
	uint32_t next_rid;

	/* Reported as the peer's Required Min Echo RX (-e), and the echo
	 * interval the daemon last asked for in return.
	 */
	uint32_t echo_rx;
	uint32_t echo_tx_requested;
	bool echo_flag;

	uint32_t sessions[BFD_DPLANE_MAX_SESSIONS];
	size_t session_count;

	/* The interface each session last arrived with, by `sessions` slot. */
	uint32_t session_ifindex[BFD_DPLANE_MAX_SESSIONS];
	char session_ifname[BFD_DPLANE_MAX_SESSIONS][sizeof(((struct bfddp_session *)0)->ifname) + 1];
};

/* Set by SIGUSR2; the connection loop withdraws the capabilities. */
static atomic_bool caps_withdraw;
/* Set by SIGWINCH; the connection loop asks for the declined sessions back. */
static atomic_bool decline_withdraw;
/* The signal mask to wait with: SIGUSR2 is blocked everywhere else. */
static sigset_t wait_mask;

static struct listener_glob glob_space;
static struct listener_glob *glob = &glob_space;

static const char *get_timestamp(void)
{
	static char buf[64];
	time_t now = time(NULL);
	struct tm tm;

	localtime_r(&now, &tm);
	strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);

	return buf;
}

static bool session_add(uint32_t lid)
{
	size_t i;

	for (i = 0; i < glob->session_count; i++)
		if (glob->sessions[i] == lid)
			return false;

	if (glob->session_count >= BFD_DPLANE_MAX_SESSIONS)
		return false;

	glob->sessions[glob->session_count++] = lid;

	return true;
}

static void session_del(uint32_t lid)
{
	size_t i, last;

	for (i = 0; i < glob->session_count; i++) {
		if (glob->sessions[i] != lid)
			continue;

		last = glob->session_count - 1;
		glob->sessions[i] = glob->sessions[last];
		glob->session_ifindex[i] = glob->session_ifindex[last];
		memcpy(glob->session_ifname[i], glob->session_ifname[last],
		       sizeof(glob->session_ifname[i]));
		glob->session_count--;
		return;
	}
}

/* Keep the interface a registration, first or repeated, came with. */
static void session_set_iface(const struct bfddp_session *session)
{
	uint32_t lid = ntohl(session->lid);
	size_t i;

	for (i = 0; i < glob->session_count; i++) {
		if (glob->sessions[i] != lid)
			continue;

		glob->session_ifindex[i] = ntohl(session->ifindex);
		/* Need not be NUL-terminated; the slot has room for one. */
		memcpy(glob->session_ifname[i], session->ifname, sizeof(session->ifname));
		glob->session_ifname[i][sizeof(session->ifname)] = '\0';
		return;
	}
}

/* Signal handler for SIGUSR1: write everything seen so far. */
static void sigusr1_handler(int signum)
{
	FILE *out = glob->output_file;
	FILE *dump_fp = NULL;
	size_t i;

	(void)signum;

	if (glob->dump_file) {
		dump_fp = fopen(glob->dump_file, "w");
		if (dump_fp) {
			out = dump_fp;
			setbuf(dump_fp, NULL);
		}
	}

	fprintf(out, "\n=== BFD Data Plane Listener Dump ===\n");
	fprintf(out, "Timestamp: %s\n", get_timestamp());
	fprintf(out, "Connections accepted: %lu\n", glob->connections);
	fprintf(out, "Connection state: %s\n", glob->connected ? "connected" : "disconnected");
	fprintf(out, "Bytes received: %lu\n", glob->bytes_in);
	if (glob->caps_set)
		fprintf(out, "Capabilities declared: 0x%016llx\n", (unsigned long long)glob->caps);
	else
		fprintf(out, "Capabilities declared: none\n");
	fprintf(out, "Counter replies sent: %lu\n", glob->counter_replies);
	fprintf(out, "State changes sent: %lu\n", glob->state_changes);

	fprintf(out, "Messages received:\n");
	for (i = 0; i < BFD_DPLANE_MSG_TYPES; i++)
		fprintf(out, "  %s: %lu\n", msgtype_str[i], glob->msg_count[i]);

	fprintf(out, "Auth sessions: %lu\n", glob->auth_sessions);
	fprintf(out, "Auth keys received: %lu\n", glob->auth_keys);
	fprintf(out, "Auth last lid: %u\n", glob->auth_lid);
	fprintf(out, "Auth last key count: %zu\n", glob->auth_key_count);
	for (i = 0; i < glob->auth_key_count; i++)
		fprintf(out,
			"  auth key: id %u type %u len %u send %lld %lld accept %lld %lld flags %u\n",
			glob->auth_key[i].key_id, glob->auth_key[i].type,
			glob->auth_key[i].key_len, (long long)glob->auth_key[i].send_start,
			(long long)glob->auth_key[i].send_end,
			(long long)glob->auth_key[i].accept_start,
			(long long)glob->auth_key[i].accept_end, glob->auth_key[i].flags);
	fprintf(out, "Echo requested: %s\n", glob->echo_flag ? "yes" : "no");
	fprintf(out, "Echo interval requested: %u\n", glob->echo_tx_requested);

	fprintf(out, "Sessions declined: %zu\n", glob->declined_count);
	for (i = 0; i < glob->declined_count; i++)
		fprintf(out, "  declined lid: %u\n", glob->declined[i]);

	fprintf(out, "Sessions registered: %zu\n", glob->session_count);
	for (i = 0; i < glob->session_count; i++)
		fprintf(out, "  lid: %u\n", glob->sessions[i]);
	for (i = 0; i < glob->session_count; i++)
		fprintf(out, "  interface: lid %u ifindex %u ifname %s\n", glob->sessions[i],
			glob->session_ifindex[i],
			glob->session_ifname[i][0] ? glob->session_ifname[i] : "-");

	fprintf(out, "====================================\n\n");
	fflush(out);

	if (dump_fp)
		fclose(dump_fp);
}

FRR_NORETURN
static void sigterm_handler(int signum)
{
	(void)signum;

	if (glob->client_sock >= 0)
		close(glob->client_sock);
	if (glob->server_sock >= 0)
		close(glob->server_sock);

	exit(0);
}

/* Connect to the data plane socket of the daemon, which may not listen yet. */
static int connect_to_daemon(int port)
{
	struct sockaddr_in addr = {};
	int tries, sock;

	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	for (tries = 0; tries < 240; tries++) {
		sock = socket(AF_INET, SOCK_STREAM, 0);
		if (sock < 0)
			return -1;
		if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0)
			return sock;
		close(sock);
		usleep(250 * 1000);
	}

	fprintf(stderr, "The daemon does not listen on port %d\n", port);
	return -1;
}

static bool create_listen_sock(int port, int *sock_p)
{
	int sock;
	int one = 1;
	struct sockaddr_in addr = {};

	sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock < 0) {
		fprintf(stderr, "Failed to create socket: %s\n", strerror(errno));
		return false;
	}

	if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one))) {
		fprintf(stderr, "Failed to set SO_REUSEADDR: %s\n", strerror(errno));
		close(sock);
		return false;
	}

	/* A data plane that cannot keep up: a small receive buffer (inherited by the accepted socket). */
	if (glob->stall) {
		int rcvbuf = 2048;

		if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)))
			fprintf(stderr, "Failed to set SO_RCVBUF: %s\n", strerror(errno));
	}

	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (bind(sock, (struct sockaddr *)&addr, sizeof(addr))) {
		fprintf(stderr, "Failed to bind to port %d: %s\n", port, strerror(errno));
		close(sock);
		return false;
	}

	if (listen(sock, 5)) {
		fprintf(stderr, "Failed to listen: %s\n", strerror(errno));
		close(sock);
		return false;
	}

	*sock_p = sock;

	return true;
}

/* Append an ECHO_REQUEST to `buf` at `off`; returns its length. */
static size_t put_echo_request(uint8_t *buf, size_t off)
{
	struct bfddp_message msg = {};
	uint16_t len = sizeof(struct bfddp_message_header) + sizeof(struct bfddp_echo);
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);

	msg.header.version = BFD_DP_VERSION;
	msg.header.type = htons(ECHO_REQUEST);
	msg.header.length = htons(len);
	msg.data.echo.dp_time = htobe64((uint64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000);
	memcpy(buf + off, &msg, len);

	return len;
}

/*
 * Answer a counter request. Control packets in is the number of this
 * reply and control packets out the session's own discriminator, so a
 * test can tell a stale reply, or one given to another session, from
 * the right one.
 */
static bool send_counters_reply(int sock, uint16_t id, uint32_t lid)
{
	struct bfddp_message msg = {};
	uint16_t len = sizeof(struct bfddp_message_header) + sizeof(struct bfddp_session_counters);
	size_t elen = sizeof(struct bfddp_message_header) + sizeof(struct bfddp_echo);
	uint8_t buf[BFD_DPLANE_BUFSIZ];
	size_t off = 0;
	unsigned int i;

	for (i = 0; i < glob->noise && off + elen + len <= sizeof(buf); i++)
		off += put_echo_request(buf, off);
	if (off && glob->noise_gap) {
		if (write(sock, buf, off) != (ssize_t)off)
			return false;
		usleep(glob->noise_gap * 1000);
		off = 0;
	}

	msg.header.version = BFD_DP_VERSION;
	msg.header.type = htons(BFD_SESSION_COUNTERS);
	msg.header.id = id;
	msg.header.length = htons(len);
	msg.data.session_counters.lid = lid;
	msg.data.session_counters.control_input_packets = htobe64(glob->counter_replies + 1);
	msg.data.session_counters.control_output_packets = htobe64(ntohl(lid));
	memcpy(buf + off, &msg, len);
	off += len;

	if (write(sock, buf, off) != (ssize_t)off) {
		fprintf(glob->output_file, "Failed to send counters: %s\n", strerror(errno));
		return false;
	}

	glob->counter_replies++;

	return true;
}

/*
 * Declare capabilities as the first message on the connection, the way a
 * data plane should, before the daemon has offered it anything.
 */
static bool send_capabilities(int sock)
{
	struct bfddp_message msg = {};
	uint16_t len = sizeof(struct bfddp_message_header) + sizeof(struct bfddp_capabilities);

	msg.header.version = BFD_DP_VERSION;
	msg.header.type = htons(BFD_DP_CAPABILITIES);
	msg.header.length = htons(len);
	msg.data.capabilities.capabilities = htobe64(glob->caps);

	if (write(sock, &msg, len) != len) {
		fprintf(glob->output_file, "Failed to send capabilities: %s\n", strerror(errno));
		return false;
	}

	return true;
}

/* Signal handler for SIGUSR2: withdraw every capability declared. */
static void sigusr2_handler(int signum)
{
	(void)signum;

	atomic_store_explicit(&caps_withdraw, true, memory_order_relaxed);
}

/* Signal handler for SIGWINCH: ask for every declined session back. */
static void sigwinch_handler(int signum)
{
	(void)signum;

	atomic_store_explicit(&decline_withdraw, true, memory_order_relaxed);
}

static void fill_decline(uint8_t *out, uint32_t lid_be, bool decline, uint16_t id_be)
{
	struct bfddp_message msg = {};

	msg.header.version = BFD_DP_VERSION;
	msg.header.type = htons(BFD_SESSION_DECLINE);
	msg.header.id = id_be;
	msg.header.length = htons(BFD_DPLANE_DECLINE_MSG_LEN);
	msg.data.session_decline.lid = lid_be;
	msg.data.session_decline.decline = decline;
	memcpy(out, &msg, BFD_DPLANE_DECLINE_MSG_LEN);
}

/*
 * Sends a decline. With `ask_back` the request to have the session back goes in
 * the same write, and so does the start of one more message for a session
 * bfdd does not know: the rest of it follows a few seconds later, so bfdd
 * cannot wait for it while it waits for the counters.
 */
static bool send_decline_ex(int sock, uint32_t lid_be, bool decline, uint16_t id_be, bool ask_back)
{
	uint8_t buf[3 * BFD_DPLANE_DECLINE_MSG_LEN];
	size_t total = BFD_DPLANE_DECLINE_MSG_LEN;

	fill_decline(buf, lid_be, decline, id_be);
	if (ask_back) {
		/* The header and four bytes of the last message are sent. */
		const size_t part = sizeof(struct bfddp_message_header) + 4;

		fill_decline(buf + BFD_DPLANE_DECLINE_MSG_LEN, lid_be, false, 0);
		fill_decline(buf + 2 * BFD_DPLANE_DECLINE_MSG_LEN, htonl(0x7ffffff0), true, 0);
		total = 2 * BFD_DPLANE_DECLINE_MSG_LEN + part;
		glob->tail_len = BFD_DPLANE_DECLINE_MSG_LEN - part;
		memcpy(glob->tail, buf + total, glob->tail_len);
		clock_gettime(CLOCK_MONOTONIC, &glob->tail_due);
		glob->tail_due.tv_sec += BFD_DPLANE_TAIL_DELAY;
	}

	if (write(sock, buf, total) != (ssize_t)total) {
		fprintf(glob->output_file, "Failed to send decline: %s\n", strerror(errno));
		return false;
	}

	return true;
}

static bool send_decline(int sock, uint32_t lid_be, bool decline, uint16_t id_be)
{
	return send_decline_ex(sock, lid_be, decline, id_be, false);
}

/* Does the session go towards the address `-D` names? */
static bool session_is_declined_peer(const struct bfddp_session *session)
{
	/* IPv4 addresses sit in the first four bytes of the in6_addr. */
	return glob->decline_dst &&
	       memcmp(&session->dst, &glob->decline_dst, sizeof(glob->decline_dst)) == 0;
}

static bool send_echo_reply(int sock, const struct bfddp_message *req)
{
	struct bfddp_message msg = {};
	uint16_t len = sizeof(struct bfddp_message_header) + sizeof(struct bfddp_echo);

	msg.header.version = BFD_DP_VERSION;
	msg.header.type = htons(ECHO_REPLY);
	msg.header.id = req->header.id;
	msg.header.length = htons(len);
	msg.data.echo = req->data.echo;

	return write(sock, &msg, len) == len;
}

/*
 * Report a session as up.
 *
 * A real data plane runs the BFD state machine and tells the daemon when
 * a session changes state. This one has no peer to talk to, so it simply
 * declares the session up as soon as it is registered and echoes the
 * timers back. That is enough for the daemon to treat the session as
 * established, which is what the tests need.
 */
static bool send_state_change(int sock, const struct bfddp_session *session)
{
	struct bfddp_message msg = {};
	uint16_t len = sizeof(struct bfddp_message_header) + sizeof(struct bfddp_state_change);

	msg.header.version = BFD_DP_VERSION;
	msg.header.type = htons(BFD_STATE_CHANGE);
	msg.header.id = 0; /* asynchronous, not a reply */
	msg.header.length = htons(len);

	msg.data.state.lid = session->lid;
	msg.data.state.rid = htonl(glob->next_rid++);
	msg.data.state.state = STATE_UP;
	msg.data.state.diagnostics = 0;
	msg.data.state.detection_multiplier = session->detect_mult;
	msg.data.state.desired_tx = session->min_tx;
	msg.data.state.required_rx = session->min_rx;
	msg.data.state.required_echo_rx = htonl(glob->echo_rx);

	if (write(sock, &msg, len) != len) {
		fprintf(glob->output_file, "Failed to send state change: %s\n", strerror(errno));
		return false;
	}

	glob->state_changes++;

	return true;
}

/*
 * Keep what a DP_SESSION_AUTH carried.
 *
 * The keys travel with the periods in which they may be used, so a test
 * can check that the lifetimes configured are the lifetimes that arrived,
 * not merely that some key turned up.
 */
static void record_auth_keys(const struct bfddp_message *msg)
{
	const struct bfddp_auth_key *keys;
	uint16_t count;
	size_t i;

	count = ntohs(msg->data.session_auth.key_count);
	glob->auth_lid = ntohl(msg->data.session_auth.lid);
	glob->auth_keys += count;

	keys = msg->data.session_auth.keys;

	glob->auth_key_count = count < BFD_DPLANE_MAX_AUTH_KEYS ? count : BFD_DPLANE_MAX_AUTH_KEYS;

	for (i = 0; i < glob->auth_key_count; i++) {
		glob->auth_key[i].type = keys[i].type;
		glob->auth_key[i].key_id = keys[i].key_id;
		glob->auth_key[i].key_len = keys[i].key_len;
		glob->auth_key[i].flags = keys[i].flags;
		glob->auth_key[i].send_start = (int64_t)be64toh((uint64_t)keys[i].send.start);
		glob->auth_key[i].send_end = (int64_t)be64toh((uint64_t)keys[i].send.end);
		glob->auth_key[i].accept_start = (int64_t)be64toh((uint64_t)keys[i].accept.start);
		glob->auth_key[i].accept_end = (int64_t)be64toh((uint64_t)keys[i].accept.end);
	}
}

static void handle_message(int sock, const struct bfddp_message *msg)
{
	uint16_t type = ntohs(msg->header.type);

	if (type < BFD_DPLANE_MSG_TYPES - 1)
		glob->msg_count[type]++;
	else
		glob->msg_count[BFD_DPLANE_MSG_TYPES - 1]++;

	switch (type) {
	case ECHO_REQUEST:
		send_echo_reply(sock, msg);
		break;
	case DP_ADD_SESSION:
		if (ntohl(msg->data.session.flags) & SESSION_AUTH)
			glob->auth_sessions++;
		glob->echo_flag = !!(ntohl(msg->data.session.flags) & SESSION_ECHO);
		glob->echo_tx_requested = ntohl(msg->data.session.min_echo_tx);
		if (session_is_declined_peer(&msg->data.session)) {
			if (glob->declined_count < BFD_DPLANE_MAX_SESSIONS)
				glob->declined[glob->declined_count++] =
					ntohl(msg->data.session.lid);
			send_decline(sock, msg->data.session.lid, true, 0);
			break;
		}
		if (session_add(ntohl(msg->data.session.lid)))
			send_state_change(sock, &msg->data.session);
		session_set_iface(&msg->data.session);
		break;
	case DP_DELETE_SESSION:
		session_del(ntohl(msg->data.session.lid));
		break;
	case DP_REQUEST_SESSION_COUNTERS:
		if (glob->decline_counters) {
			session_del(ntohl(msg->data.counters_req.lid));
			/*
			 * The first without an ID. The next one with the ID of the
			 * request, and asked back at once: the same read of bfdd
			 * ends up with a session it waits no answer for.
			 */
			if (glob->counters_declined++ % 2) {
				send_decline_ex(sock, msg->data.counters_req.lid, true,
						msg->header.id, true);
			} else {
				send_decline(sock, msg->data.counters_req.lid, true, 0);
			}
			break;
		}
		send_counters_reply(sock, msg->header.id, msg->data.counters_req.lid);
		break;
	case DP_SESSION_AUTH:
		record_auth_keys(msg);
		break;
	default:
		break;
	}
}

static void handle_connection(int sock)
{
	uint8_t buf[BFD_DPLANE_BUFSIZ];
	size_t buflen = 0;

	if (glob->stall) {
		unsigned int left = glob->stall;
		struct bfddp_message req = {};
		/*
		 * Padded to 32 bytes, which divides the daemon's 8192 byte input
		 * buffer: every read ends on a message boundary, which is the
		 * case where the daemon has nothing left to read after the
		 * handler and re-arms the read event.
		 */
		uint16_t len = 32;
		unsigned int sent;
		size_t off = 0;

		req.header.version = BFD_DP_VERSION;
		req.header.type = htons(ECHO_REQUEST);
		req.header.length = htons(len);

		/*
		 * Keep sending while the daemon keeps reading. Once it stops
		 * (it is stuck answering) nothing goes out for a second, which
		 * ends the burst.
		 */
		fcntl(sock, F_SETFL, fcntl(sock, F_GETFL) | O_NONBLOCK);
		for (sent = 0; sent < BFD_DPLANE_STALL_REQUESTS;) {
			struct pollfd pfd = { .fd = sock, .events = POLLOUT };

			/*
			 * A non-blocking write can take part of the message.
			 * Go on where it stopped, or the framing is lost.
			 */
			ssize_t n = write(sock, (char *)&req + off, len - off);

			if (n > 0) {
				off += n;
				if (off == len) {
					off = 0;
					sent++;
				}
				continue;
			}
			if (n < 0 && errno == EINTR)
				continue;
			/* The daemon is gone: nothing more to send. */
			if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
				break;
			if (poll(&pfd, 1, 1000) <= 0 || (pfd.revents & (POLLERR | POLLHUP)))
				break;
		}
		fprintf(glob->output_file, "Sent %u echo requests, not reading\n", sent);

		/* A signal ends sleep() early. */
		glob->stall = 0;
		while (left)
			left = sleep(left);
		fprintf(glob->output_file, "Stalled connection closed\n");
		return;
	}

	while (true) {
		ssize_t rv;
		int prv;
		size_t offset = 0;

		fd_set rfds;

		/*
		 * Nothing else may go out between the start of a message and its
		 * rest, or the framing is lost: wait here until it is due. bfdd
		 * sends one request at a time, so nothing else is read meanwhile.
		 */
		if (glob->tail_len) {
			struct timespec now, left;

			clock_gettime(CLOCK_MONOTONIC, &now);
			left.tv_sec = glob->tail_due.tv_sec - now.tv_sec;
			left.tv_nsec = glob->tail_due.tv_nsec - now.tv_nsec;
			if (left.tv_nsec < 0) {
				left.tv_sec--;
				left.tv_nsec += 1000000000;
			}
			while (left.tv_sec >= 0 && nanosleep(&left, &left) == -1 && errno == EINTR)
				;
			if (write(sock, glob->tail, glob->tail_len) != (ssize_t)glob->tail_len)
				fprintf(glob->output_file, "Failed to send the rest\n");
			glob->tail_len = 0;
		}

		if (atomic_exchange_explicit(&caps_withdraw, false, memory_order_relaxed)) {
			glob->caps = 0;
			glob->caps_set = true;
			send_capabilities(sock);
		}

		if (atomic_exchange_explicit(&decline_withdraw, false, memory_order_relaxed)) {
			size_t i;

			glob->decline_dst = 0;
			for (i = 0; i < glob->declined_count; i++)
				send_decline(sock, htonl(glob->declined[i]), false, 0);
			glob->declined_count = 0;
		}

		/* SIGUSR2 and SIGWINCH can only arrive in here, so they are never missed. */
		FD_ZERO(&rfds);
		FD_SET(sock, &rfds);
		prv = pselect(sock + 1, &rfds, NULL, NULL, NULL, &wait_mask);
		if (prv < 0) {
			if (errno == EINTR)
				continue;
			fprintf(glob->output_file, "Wait failed: %s\n", strerror(errno));
			break;
		}

		rv = read(sock, buf + buflen, sizeof(buf) - buflen);
		if (rv == 0) {
			fprintf(glob->output_file, "Connection closed\n");
			break;
		}
		if (rv < 0) {
			if (errno == EINTR)
				continue;
			fprintf(glob->output_file, "Read failed: %s\n", strerror(errno));
			break;
		}

		buflen += (size_t)rv;
		glob->bytes_in += (size_t)rv;

		while (buflen - offset >= sizeof(struct bfddp_message_header)) {
			struct bfddp_message msg;
			struct bfddp_message_header hdr;
			uint16_t msglen;

			/*
			 * Copy rather than cast: the message starts at an
			 * arbitrary offset in the byte buffer, and the
			 * structures hold 32 and 64 bit fields that must
			 * not be read unaligned.
			 */
			memcpy(&hdr, buf + offset, sizeof(hdr));
			msglen = ntohs(hdr.length);

			if (hdr.version != BFD_DP_VERSION || msglen < sizeof(hdr) ||
			    msglen > sizeof(msg)) {
				fprintf(glob->output_file, "Framing error: version %d length %d\n",
					hdr.version, msglen);
				return;
			}

			if (buflen - offset < msglen)
				break;

			memcpy(&msg, buf + offset, msglen);
			handle_message(sock, &msg);
			offset += msglen;
		}

		if (offset) {
			memmove(buf, buf + offset, buflen - offset);
			buflen -= offset;
		}

		/*
		 * A message larger than the buffer cannot be assembled, and
		 * the protocol has none that big.
		 */
		if (buflen == sizeof(buf)) {
			fprintf(glob->output_file, "Buffer full with an incomplete message\n");
			return;
		}
	}
}

int main(int argc, char **argv)
{
	struct sigaction sa;
	sigset_t usr2;
	bool fork_daemon = false;
	const char *output_file = NULL;
	int port = BFD_DPLANE_DEFAULT_PORT;
	int r;

	memset(glob, 0, sizeof(*glob));
	glob->output_file = stdout;
	glob->server_sock = -1;
	glob->client_sock = -1;
	glob->next_rid = 1;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigusr1_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_RESTART;
	if (sigaction(SIGUSR1, &sa, NULL) < 0) {
		fprintf(stderr, "Failed to set up SIGUSR1 handler: %s\n", strerror(errno));
		exit(1);
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigusr2_handler;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR2, &sa, NULL) < 0) {
		fprintf(stderr, "Failed to set up SIGUSR2 handler: %s\n", strerror(errno));
		exit(1);
	}

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigwinch_handler;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGWINCH, &sa, NULL) < 0) {
		fprintf(stderr, "Failed to set up SIGWINCH handler: %s\n", strerror(errno));
		exit(1);
	}

	/* Blocked except while the connection loop waits for bfdd. */
	sigemptyset(&usr2);
	sigaddset(&usr2, SIGUSR2);
	sigaddset(&usr2, SIGWINCH);
	sigprocmask(SIG_BLOCK, &usr2, &wait_mask);

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigterm_handler;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGTERM, &sa, NULL) < 0 || sigaction(SIGINT, &sa, NULL) < 0 ||
	    sigaction(SIGHUP, &sa, NULL) < 0) {
		fprintf(stderr, "Failed to set up signal handlers: %s\n", strerror(errno));
		exit(1);
	}

	signal(SIGPIPE, SIG_IGN);

	while ((r = getopt(argc, argv, "c:C:dD:e:g:n:o:p:QS:z:")) != -1) {
		switch (r) {
		case 'c':
			glob->caps = strtoull(optarg, NULL, 0);
			glob->caps_set = true;
			break;
		case 'C':
			glob->connect_port = atoi(optarg);
			break;
		case 'd':
			fork_daemon = true;
			break;
		case 'D':
			if (inet_pton(AF_INET, optarg, &glob->decline_dst) != 1) {
				fprintf(stderr, "Not an IPv4 address: %s\n", optarg);
				exit(1);
			}
			break;
		case 'e':
			glob->echo_rx = strtoul(optarg, NULL, 10);
			break;
		case 'g':
			glob->noise_gap = strtoul(optarg, NULL, 10);
			break;
		case 'n':
			glob->noise = strtoul(optarg, NULL, 10);
			break;
		case 'Q':
			glob->decline_counters = true;
			break;
		case 'S':
			glob->stall = strtoul(optarg, NULL, 10);
			break;
		case 'o':
			output_file = optarg;
			break;
		case 'p':
			port = atoi(optarg);
			break;
		case 'z':
			glob->dump_file = optarg;
			break;
		}
	}

	if (output_file) {
		glob->output_file = fopen(output_file, "w");
		if (!glob->output_file) {
			fprintf(stderr, "Failed to open output file %s: %s\n", output_file,
				strerror(errno));
			exit(1);
		}
	}

	setbuf(glob->output_file, NULL);

	/*
	 * Bind before forking. The daemon that connects to us is started
	 * as soon as the parent exits, so the socket has to be accepting
	 * by then or that first connection attempt is refused.
	 */
	if (!glob->connect_port && !create_listen_sock(port, &glob->server_sock))
		exit(1);

	if (fork_daemon) {
		if (fork())
			exit(0);

		if (glob->dump_file) {
			char *copy = strdup(glob->dump_file);
			char pid_path[PATH_MAX];
			FILE *pid_file;

			snprintf(pid_path, sizeof(pid_path), "%s/bfd_dplane_listener.pid",
				 dirname(copy));

			pid_file = fopen(pid_path, "w");
			if (pid_file) {
				fprintf(pid_file, "%d\n", getpid());
				fclose(pid_file);
			} else {
				fprintf(stderr, "Failed to write PID file %s: %s\n", pid_path,
					strerror(errno));
			}
			free(copy);
		}
	}

	if (glob->connect_port)
		fprintf(glob->output_file, "Connecting to 127.0.0.1:%d\n", glob->connect_port);
	else
		fprintf(glob->output_file, "Listening on 127.0.0.1:%d\n", port);

	while (true) {
		struct sockaddr_in from = {};
		socklen_t fromlen = sizeof(from);
		int sock;

		if (glob->connect_port) {
			/* The daemon may not listen yet: try until it does. */
			sock = connect_to_daemon(glob->connect_port);
			if (sock < 0)
				exit(1);
		} else {
			sock = accept(glob->server_sock, (struct sockaddr *)&from, &fromlen);
		}
		if (sock < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "Failed to accept: %s\n", strerror(errno));
			exit(1);
		}

		glob->connections++;
		glob->connected = true;
		glob->client_sock = sock;
		fprintf(glob->output_file, "Connection %lu accepted\n", glob->connections);

		if (glob->caps_set)
			send_capabilities(sock);

		handle_connection(sock);

		glob->connected = false;
		glob->client_sock = -1;
		close(sock);
	}

	return 0;
}
