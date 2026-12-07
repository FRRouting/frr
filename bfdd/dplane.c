// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BFD data plane implementation (distributed BFD).
 *
 * Copyright (C) 2020 Network Device Education Foundation, Inc. ("NetDEF")
 *                    Rafael Zalamena
 */

#include <zebra.h>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/un.h>

#ifdef __FreeBSD__
#include <sys/endian.h>
#else
#include <endian.h>
#endif /* __FreeBSD__ */

#include <errno.h>
#include <time.h>

#include "lib/hook.h"
#include "lib/keychain.h"
#include "lib/network.h"
#include "lib/printfrr.h"
#include "lib/stream.h"
#include "lib/frrevent.h"
#include "lib/sockopt.h"

#include "bfd.h"
#include "bfddp_packet.h"
#include "bfd_trace.h"

#include "lib/openbsd-queue.h"

/**
 * Data plane connections `bfd_session.dplane_declined` can tell apart, one bit
 * each. More at once than this is far beyond what is realistic; the last
 * connection then shares the last bit.
 */
#define BFD_DPLANE_SLOTS 64

DEFINE_MTYPE_STATIC(BFDD, BFDD_DPLANE_CTX,
		    "Data plane client allocated memory");

/** Data plane client socket buffer size. */
#define BFD_DPLANE_CLIENT_BUF_SIZE 8192

/** Shortest `BFD_DP_CAPABILITIES` message that carries the whole set. */
#define BFD_DPLANE_CAPS_LEN                                                                       \
	(sizeof(struct bfddp_message_header) + sizeof(struct bfddp_capabilities))

/** Shortest `BFD_SESSION_DECLINE` message that carries the whole payload. */
#define BFD_DPLANE_DECLINE_LEN                                                                    \
	(sizeof(struct bfddp_message_header) + sizeof(struct bfddp_session_decline))

struct bfd_dplane_ctx {
	/** Client file descriptor. */
	int sock;
	/** Is this a connected or accepted? */
	bool client;
	/** Is the socket still connecting? */
	bool connecting;
	/** Client/server address. */
	union {
		struct sockaddr sa;
		struct sockaddr_in sin;
		struct sockaddr_in6 sin6;
		struct sockaddr_un sun;
	} addr;
	/** Address length. */
	socklen_t addrlen;
	/** Data plane current last used ID. */
	uint16_t last_id;
	/** What the data plane declared it supports. \see BFD_DP_CAPABILITIES. */
	uint64_t caps;
	/** Whether it has declared them on this connection. */
	bool caps_declared;
	/** Bit of this connection in `bfd_session.dplane_declined`, -1 if it has none. */
	int slot;
	/** Is a request for the counters of a session waiting for its answer? */
	bool counters_wait;
	/** Local discriminator of the session whose counters are waited for. */
	uint32_t counters_lid;
	/** That session was declined or asked back while waiting: no answer comes. */
	bool wait_interrupted;

	/** Input buffer data. */
	struct stream *inbuf;
	/** Output buffer data. */
	struct stream *outbuf;
	/** Input event data. */
	struct event *inbufev;
	/** Output event data. */
	struct event *outbufev;
	/** Connection event. */
	struct event *connectev;
	/** Is a message handler running for this connection? */
	bool in_handler;
	/** The connection failed inside a handler, free it when the handler returns. */
	bool free_pending;
	/** Handles messages that a synchronous call left in the input buffer. */
	struct event *bufferedev;

	/** Amount of bytes read. */
	uint64_t in_bytes;
	/** Amount of bytes read peak. */
	uint64_t in_bytes_peak;
	/** Amount of bytes written. */
	uint64_t out_bytes;
	/** Amount of bytes written peak. */
	uint64_t out_bytes_peak;
	/** Amount of output buffer full events (`bfd_dplane_enqueue` failed).
	 */
	uint64_t out_fullev;

	/** Amount of messages read (full messages). */
	uint64_t in_msgs;
	/** Amount of messages enqueued (maybe written). */
	uint64_t out_msgs;

	TAILQ_ENTRY(bfd_dplane_ctx) entry;
};

/**
 * Callback type for `bfd_dplane_expect`. \see bfd_dplane_expect.
 */
typedef void (*bfd_dplane_expect_cb)(struct bfddp_message *msg, void *arg);

static void bfd_dplane_client_connect(struct event *t);
static bool bfd_dplane_client_connecting(struct bfd_dplane_ctx *bdc);
static void bfd_dplane_capabilities_handle(struct bfd_dplane_ctx *bdc,
					   const struct bfddp_message *msg);
static void bfd_dplane_decline_handle(struct bfd_dplane_ctx *bdc, const struct bfddp_message *msg);
static void bfd_dplane_ctx_free(struct bfd_dplane_ctx *bdc);
static int _bfd_dplane_add_session(struct bfd_dplane_ctx *bdc,
				   struct bfd_session *bs);
static int _bfd_dplane_update_session(struct bfd_session *bs, bool detach);

/*
 * BFD data plane helper functions.
 */
static const char *bfd_dplane_messagetype2str(enum bfddp_message_type bmt)
{
	switch (bmt) {
	case ECHO_REQUEST:
		return "ECHO_REQUEST";
	case ECHO_REPLY:
		return "ECHO_REPLY";
	case DP_ADD_SESSION:
		return "DP_ADD_SESSION";
	case DP_DELETE_SESSION:
		return "DP_DELETE_SESSION";
	case BFD_STATE_CHANGE:
		return "BFD_STATE_CHANGE";
	case DP_REQUEST_SESSION_COUNTERS:
		return "DP_REQUEST_SESSION_COUNTERS";
	case BFD_SESSION_COUNTERS:
		return "BFD_SESSION_COUNTERS";
	case DP_SESSION_AUTH:
		return "DP_SESSION_AUTH";
	case BFD_DP_CAPABILITIES:
		return "BFD_DP_CAPABILITIES";
	case BFD_SESSION_DECLINE:
		return "BFD_SESSION_DECLINE";
	default:
		return "UNKNOWN";
	}
}

static void bfd_dplane_debug_message(const struct bfddp_message *msg)
{
	enum bfddp_message_type bmt;
	char buf[256], addrs[256];
	uint32_t flags;
	int rv;

	if (!bglobal.debug_dplane)
		return;

	bmt = ntohs(msg->header.type);
	zlog_debug("dplane-packet: [version=%d length=%d type=%s (%d)]",
		   msg->header.version, ntohs(msg->header.length),
		   bfd_dplane_messagetype2str(bmt), bmt);

	switch (bmt) {
	case ECHO_REPLY:
	case ECHO_REQUEST:
		zlog_debug("  [dp_time=%" PRIu64 " bfdd_time=%" PRIu64 "]",
			   be64toh(msg->data.echo.dp_time),
			   be64toh(msg->data.echo.bfdd_time));
		break;

	case DP_ADD_SESSION:
	case DP_DELETE_SESSION:
		flags = ntohl(msg->data.session.flags);
		if (flags & SESSION_IPV6)
			snprintfrr(addrs, sizeof(addrs), "src=%pI6 dst=%pI6",
				   &msg->data.session.src,
				   &msg->data.session.dst);
		else
			snprintfrr(addrs, sizeof(addrs), "src=%pI4 dst=%pI4",
				   (struct in_addr *)&msg->data.session.src,
				   (struct in_addr *)&msg->data.session.dst);

		buf[0] = 0;
		if (flags & SESSION_CBIT)
			strlcat(buf, "cpi ", sizeof(buf));
		if (flags & SESSION_ECHO)
			strlcat(buf, "echo ", sizeof(buf));
		if (flags & SESSION_IPV6)
			strlcat(buf, "ipv6 ", sizeof(buf));
		if (flags & SESSION_DEMAND)
			strlcat(buf, "demand ", sizeof(buf));
		if (flags & SESSION_PASSIVE)
			strlcat(buf, "passive ", sizeof(buf));
		if (flags & SESSION_MULTIHOP)
			strlcat(buf, "multihop ", sizeof(buf));
		if (flags & SESSION_SHUTDOWN)
			strlcat(buf, "shutdown ", sizeof(buf));

		/* Remove the last space to make things prettier. */
		rv = (int)strlen(buf);
		if (rv > 0)
			buf[rv - 1] = 0;

		zlog_debug(
			"  [flags=0x%08x{%s} %s ttl=%d detect_mult=%d "
			"ifindex=%d ifname=%s]",
			flags, buf, addrs, msg->data.session.ttl,
			msg->data.session.detect_mult,
			ntohl(msg->data.session.ifindex),
			msg->data.session.ifname);
		break;

	case DP_SESSION_AUTH:
		/*
		 * Key material is deliberately absent: this is written to
		 * the log at debug level.
		 */
		zlog_debug("  [lid=%u keys=%u]", ntohl(msg->data.session_auth.lid),
			   ntohs(msg->data.session_auth.key_count));
		break;

	case BFD_DP_CAPABILITIES:
		if (ntohs(msg->header.length) < BFD_DPLANE_CAPS_LEN)
			break;
		zlog_debug("  [capabilities=0x%016" PRIx64 "]",
			   be64toh(msg->data.capabilities.capabilities));
		break;

	case BFD_SESSION_DECLINE:
		if (ntohs(msg->header.length) < BFD_DPLANE_DECLINE_LEN)
			break;
		zlog_debug("  [lid=%u decline=%u]", ntohl(msg->data.session_decline.lid),
			   msg->data.session_decline.decline);
		break;

	case BFD_STATE_CHANGE:
		buf[0] = 0;
		flags = ntohl(msg->data.state.remote_flags);
		if (flags & RBIT_CPI)
			strlcat(buf, "cbit ", sizeof(buf));
		if (flags & RBIT_DEMAND)
			strlcat(buf, "demand ", sizeof(buf));
		if (flags & RBIT_MP)
			strlcat(buf, "mp ", sizeof(buf));

		/* Remove the last space to make things prettier. */
		rv = (int)strlen(buf);
		if (rv > 0)
			buf[rv - 1] = 0;

		zlog_debug(
			"  [lid=%u rid=%u flags=0x%02x{%s} state=%s "
			"diagnostics=%s mult=%d tx=%u rx=%u erx=%u]",
			ntohl(msg->data.state.lid), ntohl(msg->data.state.rid),
			flags, buf, state_list[msg->data.state.state].str,
			diag2str(msg->data.state.diagnostics),
			msg->data.state.detection_multiplier,
			ntohl(msg->data.state.desired_tx),
			ntohl(msg->data.state.required_rx),
			ntohl(msg->data.state.required_echo_rx));
		break;

	case DP_REQUEST_SESSION_COUNTERS:
		zlog_debug("  [lid=%u]", ntohl(msg->data.counters_req.lid));
		break;

	case BFD_SESSION_COUNTERS:
		zlog_debug(
			"  [lid=%u "
			"control{in %" PRIu64 " bytes (%" PRIu64
			" packets), "
			"out %" PRIu64 " bytes (%" PRIu64
			" packets)} "
			"echo{in %" PRIu64 " bytes (%" PRIu64
			" packets), "
			"out %" PRIu64 " bytes (%" PRIu64 " packets)}]",
			ntohl(msg->data.session_counters.lid),
			be64toh(msg->data.session_counters.control_input_bytes),
			be64toh(msg->data.session_counters
				.control_input_packets),
			be64toh(msg->data.session_counters
				.control_output_bytes),
			be64toh(msg->data.session_counters
				.control_output_packets),
			be64toh(msg->data.session_counters.echo_input_bytes),
			be64toh(msg->data.session_counters.echo_input_packets),
			be64toh(msg->data.session_counters.echo_output_bytes),
			be64toh(msg->data.session_counters
				.echo_output_packets));
		break;
	}
}

/**
 * Gets the next unused non zero identification.
 *
 * \param bdc the data plane context.
 *
 * \returns next usable id.
 */
static uint16_t bfd_dplane_next_id(struct bfd_dplane_ctx *bdc)
{
	bdc->last_id++;

	/* Don't use reserved id `0`. */
	if (bdc->last_id == 0)
		bdc->last_id = 1;

	return bdc->last_id;
}

static ssize_t bfd_dplane_flush(struct bfd_dplane_ctx *bdc)
{
	ssize_t total = 0;
	int rv;

	/* Same answer as when the flush itself frees the context. */
	if (bdc->free_pending)
		return 0;

	while (STREAM_READABLE(bdc->outbuf)) {
		/* Flush buffer contents to socket. */
		rv = stream_flush(bdc->outbuf, bdc->sock);
		if (rv == -1) {
			/* Interruption: try again. */
			if (errno == EAGAIN || errno == EWOULDBLOCK
			    || errno == EINTR)
				continue;

			zlog_warn("%s: socket failed: %s", __func__,
				  strerror(errno));
			bfd_dplane_ctx_free(bdc);
			return 0;
		}
		if (rv == 0) {
			if (bglobal.debug_dplane)
				zlog_info("%s: connection closed", __func__);

			bfd_dplane_ctx_free(bdc);
			return 0;
		}

		/* Account total written. */
		total += rv;

		/* Account output bytes. */
		bdc->out_bytes += (uint64_t)rv;

		/* Forward pointer. */
		stream_forward_getp(bdc->outbuf, (size_t)rv);
	}

	/* Make more space for new data. */
	stream_pulldown(bdc->outbuf);

	/* Disable write ready events. */
	event_cancel(&bdc->outbufev);

	return total;
}

static void bfd_dplane_write(struct event *t)
{
	struct bfd_dplane_ctx *bdc = EVENT_ARG(t);

	/* Handle connection stage. */
	if (bdc->connecting && bfd_dplane_client_connecting(bdc))
		return;

	bfd_dplane_flush(bdc);
}

/*
 * RFC 5880 Section 6.8.9: echo packets must not be transmitted faster
 * than the interval the peer advertises it is able to receive them at.
 *
 * The data plane performs echo transmission but does not process control
 * packets, so it never sees the peer's Required Min Echo RX. The daemon
 * performs the negotiation on its behalf and pushes the result down
 * whenever it changes.
 */
void bfd_dplane_echo_negotiate(struct bfd_session *bs)
{
	uint32_t negotiated;

	if (bs->bdc == NULL || !CHECK_FLAG(bs->flags, BFD_SESS_FLAG_ECHO))
		return;

	/*
	 * A peer advertising zero does not accept echo packets at all, which
	 * the software path honours by stopping echo (RFC 5880 Section 6.8.9).
	 */
	if (bs->remote_timers.required_min_echo == 0)
		negotiated = 0;
	else if (bs->remote_timers.required_min_echo > bs->timers.desired_min_echo_tx)
		negotiated = bs->remote_timers.required_min_echo;
	else
		negotiated = bs->timers.desired_min_echo_tx;

	if (bs->echo_xmt_TO == negotiated)
		return;

	bs->echo_xmt_TO = negotiated;
	bfd_dplane_update_session(bs);
}

static void
bfd_dplane_session_state_change(struct bfd_dplane_ctx *bdc,
				const struct bfddp_state_change *state)
{
	struct bfd_session *bs;
	uint32_t flags;
	int old_state;

	/* Look up session. */
	bs = bfd_id_lookup(ntohl(state->lid));
	if (bs == NULL) {
		frrtrace(1, frr_bfd, dplane_session_not_found, ntohl(state->lid));

		if (bglobal.debug_dplane)
			zlog_debug("%s: failed to find session to update",
				   __func__);
		return;
	}

	/* Only the data plane that holds the session says how it is doing. */
	if (bs->bdc != bdc) {
		if (bglobal.debug_dplane)
			zlog_debug("%s: [%s] state change from a data plane that does not hold the session, ignored",
				   __func__, bs_to_string(bs));
		return;
	}

	flags = ntohl(state->remote_flags);
	old_state = bs->ses_state;

	/* Update session state. */
	bs->ses_state = state->state;
	bs->remote_diag = state->diagnostics;
	bs->discrs.remote_discr = ntohl(state->rid);
	bs->remote_cbit = !!(flags & RBIT_CPI);
	/*
	 * Only the peer's Demand bit is recorded here. The data plane
	 * owns transmission and detection for offloaded sessions, so
	 * demand mode is reported as configured rather than active.
	 */
	bs->remote_demand_mode = !!(flags & RBIT_DEMAND);
	bs->remote_detect_mult = state->detection_multiplier;
	bs->remote_timers.desired_min_tx = ntohl(state->desired_tx);
	bs->remote_timers.required_min_rx = ntohl(state->required_rx);
	bs->remote_timers.required_min_echo = ntohl(state->required_echo_rx);

	bfd_dplane_echo_negotiate(bs);

	/* Notify and update counters. */
	ptm_bfd_notify(bs, bs->ses_state);

	/* No state change. */
	if (old_state == bs->ses_state)
		return;

	switch (bs->ses_state) {
	case PTM_BFD_ADM_DOWN:
	case PTM_BFD_DOWN:
		/* Both states mean down. */
		if (old_state == PTM_BFD_ADM_DOWN || old_state == PTM_BFD_DOWN)
			break;

		monotime(&bs->downtime);
		bs->stats.session_down++;
		break;
	case PTM_BFD_UP:
		monotime(&bs->uptime);
		bs->stats.session_up++;
		break;
	case PTM_BFD_INIT:
		/* NOTHING */
		break;

	default:
		zlog_warn("%s: unhandled new state %d", __func__,
			  bs->ses_state);
		break;
	}

	if (bglobal.debug_peer_event) {
		zlog_debug("state-change: [data plane: %s] %s -> %s",
			   bs_to_string(bs), state_list[old_state].str,
			   state_list[bs->ses_state].str);
		if (CHECK_FLAG(bs->flags, BFD_SESS_FLAG_LOG_SESSION_CHANGES) &&
		    old_state != bs->ses_state)
			zlog_notice("Session-Change: [data plane: %s] %s -> %s", bs_to_string(bs),
				    state_list[old_state].str, state_list[bs->ses_state].str);
	}
}

/**
 * Enqueue message in output buffer.
 *
 * \param[in,out] bdc data plane client context.
 * \param[in] buf the message to buffer.
 * \param[in] buflen the amount of bytes to buffer.
 *
 * \returns `-1` on failure (buffer full) or `0` on success.
 */
static int bfd_dplane_enqueue(struct bfd_dplane_ctx *bdc, const void *buf,
			      size_t buflen)
{
	size_t rlen;

	/* Handle not connected yet client. */
	if (bdc->client && bdc->sock == -1)
		return -1;

	/* The connection failed inside a handler, nothing goes out on it. */
	if (bdc->free_pending)
		return -1;

	/*
	 * Not enough space: the buffer may simply not have been drained
	 * yet, e.g. the initial session registration burst enqueues all
	 * sessions before the write event ever runs. Try flushing
	 * synchronously before giving up: the socket is normally
	 * writable. Skip clients still connecting (flush would spin on
	 * EAGAIN until the connection finishes).
	 */
	if (buflen > STREAM_WRITEABLE(bdc->outbuf) &&
	    !(bdc->client && bdc->connecting)) {
		/*
		 * On socket failure or close the context is freed by
		 * the flush. The buffer is non empty here, so a zero
		 * return means exactly that: don't touch `bdc` again.
		 */
		if (bfd_dplane_flush(bdc) == 0)
			return -1;
	}

	/* Not enough space. */
	if (buflen > STREAM_WRITEABLE(bdc->outbuf)) {
		bdc->out_fullev++;
		return -1;
	}

	/* Show debug message if active. */
	bfd_dplane_debug_message((struct bfddp_message *)buf);

	/* Buffer the message. */
	stream_write(bdc->outbuf, buf, buflen);

	/* Account message as sent. */
	bdc->out_msgs++;
	/* Register peak buffered bytes. */
	rlen = STREAM_READABLE(bdc->outbuf);
	if (bdc->out_bytes_peak < rlen)
		bdc->out_bytes_peak = rlen;

	/* Schedule if it is not yet. */
	if (!event_is_scheduled(bdc->outbufev))
		event_add_write(master, bfd_dplane_write, bdc, bdc->sock,
				&bdc->outbufev);

	return 0;
}

static void bfd_dplane_echo_request_handle(struct bfd_dplane_ctx *bdc,
					   const struct bfddp_message *bm)
{
	struct bfddp_message msg = {};
	uint16_t msglen = sizeof(msg.header) + sizeof(msg.data.echo);
	struct timeval tv;

	uint64_t dp_time __attribute__((unused)), bfdd_time __attribute__((unused));

	gettimeofday(&tv, NULL);

	/* Prepare header. */
	msg.header.version = BFD_DP_VERSION;
	msg.header.type = htons(ECHO_REPLY);
	msg.header.length = htons(msglen);

	/* Prepare payload. */
	msg.data.echo.dp_time = bm->data.echo.dp_time;
	msg.data.echo.bfdd_time =
		htobe64((uint64_t)((tv.tv_sec * 1000000) + tv.tv_usec));

	dp_time = be64toh(bm->data.echo.dp_time);
	bfdd_time = be64toh(msg.data.echo.bfdd_time);
	frrtrace(3, frr_bfd, dplane_echo, true, dp_time, bfdd_time);

	/* Enqueue for output. */
	bfd_dplane_enqueue(bdc, &msg, msglen);
}

static void bfd_dplane_handle_message(struct bfddp_message *msg, void *arg)
{
	enum bfddp_message_type bmt;
	struct bfd_dplane_ctx *bdc = arg;

	/* Call the appropriated handler. */
	bmt = ntohs(msg->header.type);
	switch (bmt) {
	case ECHO_REQUEST:
		bfd_dplane_echo_request_handle(bdc, msg);
		break;
	case BFD_STATE_CHANGE:
		bfd_dplane_session_state_change(bdc, &msg->data.state);
		break;
	case ECHO_REPLY:
		/* NOTHING: we don't do anything with this information. */
		break;
	case DP_ADD_SESSION:
	case DP_DELETE_SESSION:
	case DP_REQUEST_SESSION_COUNTERS:
	case DP_SESSION_AUTH:
		/* NOTHING: we are not supposed to receive this. */
		break;
	case BFD_SESSION_COUNTERS:
		/*
		 * NOTHING: caller of DP_REQUEST_SESSION_COUNTERS should
		 * handle this with `bfd_dplane_expect`.
		 */
		break;
	case BFD_DP_CAPABILITIES:
		bfd_dplane_capabilities_handle(bdc, msg);
		break;
	case BFD_SESSION_DECLINE:
		bfd_dplane_decline_handle(bdc, msg);
		break;

	default:
		zlog_debug("%s: unhandled message type %d", __func__, bmt);
		break;
	}
}

/**
 * Reads the socket immediately to receive data plane answer to query.
 *
 * \param bdc the data plane context.
 * \param id the message ID waiting response.
 * \param type the type of the message that answers, the ID alone does not tell.
 * \param cb the callback to call when ready.
 * \param arg the callback argument.
 *
 * \return
 * `-2` on unavailability (try again), `-1` on failure or `0` on success.
 */
static int bfd_dplane_expect(struct bfd_dplane_ctx *bdc, uint16_t id, uint16_t type,
			     bfd_dplane_expect_cb cb, void *arg)
{
	struct bfddp_message_header *bh;
	size_t rlen = 0, reads = 0;
	ssize_t rv;
	bool found, was_in_handler;

	/*
	 * Reclaim space consumed by previous calls. Synchronous callers
	 * (e.g. the counters request) consume one message per call, so the
	 * `reads`-based pulldown below never runs for them and consumed
	 * bytes would otherwise accumulate until the buffer artificially
	 * fills mid-message and a zero-length read is misdiagnosed as the
	 * peer closing the connection.
	 */
	stream_pulldown(bdc->inbuf);

	/*
	 * What an earlier call left in the buffer (it returns after the answer
	 * it waited for) is handled before anything is read: nothing more may
	 * come, and a message waiting here, a decline for example, would wait
	 * for ever on a socket that blocks. This also covers a full buffer,
	 * where a read would be misdiagnosed as the peer closing the connection.
	 */
	rlen = STREAM_READABLE(bdc->inbuf);
	if (rlen > 0)
		goto skip_read;

read_again:
	/*
	 * A decline handled on the way may have taken the session we wait
	 * for: no answer comes, so do not wait for more bytes either. What is
	 * unread stays in the buffer for the next read event.
	 */
	if (id && bdc->wait_interrupted)
		return -2;

	/*
	 * Never issue a zero-length read: `read()` returns 0 and would be
	 * misdiagnosed below as the peer closing the connection. If there
	 * is no headroom, reclaim consumed space first; a buffer that is
	 * still full after that holds a message larger than the buffer,
	 * which is a protocol violation.
	 */
	if (STREAM_WRITEABLE(bdc->inbuf) == 0) {
		stream_pulldown(bdc->inbuf);
		if (STREAM_WRITEABLE(bdc->inbuf) == 0) {
			/*
			 * A single message larger than the whole buffer:
			 * protocol violation, this peer cannot be parsed.
			 * Tear the connection down like the other fatal
			 * paths do.
			 */
			zlog_err("%s: input buffer full with incomplete message", __func__);
			bfd_dplane_ctx_free(bdc);
			return -1;
		}
	}

	/* Attempt to read message from client. */
	rv = stream_read_try(bdc->inbuf, bdc->sock,
			     STREAM_WRITEABLE(bdc->inbuf));
	if (rv == 0) {
		if (bglobal.debug_dplane)
			zlog_info("%s: socket closed", __func__);

		bfd_dplane_ctx_free(bdc);
		return -1;
	}
	if (rv == -1) {
		zlog_warn("%s: socket failed: %s", __func__, strerror(errno));
		bfd_dplane_ctx_free(bdc);
		return -1;
	}

	/* We got interrupted, reschedule read. */
	if (rv == -2)
		return -2;

	/* Account read bytes. */
	bdc->in_bytes += (uint64_t)rv;
	/* Register peak buffered bytes. */
	rlen = STREAM_READABLE(bdc->inbuf);
	if (bdc->in_bytes_peak < rlen)
		bdc->in_bytes_peak = rlen;

skip_read:
	while (rlen > 0) {
		bh = (struct bfddp_message_header *)stream_pnt(bdc->inbuf);
		/* Not enough data read. */
		if (ntohs(bh->length) > rlen)
			goto read_again;

		/* Account full message read. */
		bdc->in_msgs++;

		/* Account this message as whole read for buffer reorganize. */
		reads++;

		/* Check for bad version. */
		if (bh->version != BFD_DP_VERSION) {
			frrtrace(2, frr_bfd, dplane_client_error, 1, bh->version);
			zlog_err("%s: bad data plane client version: %d",
				 __func__, bh->version);
			return -1;
		}

		/* Show debug message if active. */
		bfd_dplane_debug_message((struct bfddp_message *)bh);

		/*
		 * Handle incoming message with callback if the ID matches,
		 * otherwise fallback to default handler. Decided here: the
		 * pulldown below can move the message out from under `bh`.
		 */
		found = id && ntohs(bh->id) == id && ntohs(bh->type) == type;
		was_in_handler = bdc->in_handler;
		bdc->in_handler = true;
		if (found)
			cb((struct bfddp_message *)bh, arg);
		else
			bfd_dplane_handle_message((struct bfddp_message *)bh,
						  bdc);
		bdc->in_handler = was_in_handler;

		/*
		 * The connection failed inside the handler (a flush that found
		 * the peer gone, see `bfd_dplane_ctx_free`): nothing below may
		 * touch the context or its buffers. Free it here, where it is
		 * safe, unless an outer handler is still running, which does
		 * it when it returns.
		 */
		if (bdc->free_pending) {
			if (!was_in_handler) {
				bdc->free_pending = false;
				bfd_dplane_ctx_free(bdc);
			}
			return -1;
		}

		/* Advance current read pointer. */
		stream_forward_getp(bdc->inbuf, ntohs(bh->length));

		/* Reduce the buffer available bytes. */
		rlen -= ntohs(bh->length);

		/* Reorganize buffer to handle more bytes read. */
		if (reads >= 3) {
			stream_pulldown(bdc->inbuf);
			reads = 0;
		}

		/* We found the message, return to caller. */
		if (found)
			return 0;
	}

	/*
	 * The answer can arrive after other messages the data plane had
	 * queued, which are handled above. Returning now would leave the
	 * caller without it, and the reply would arrive while the next
	 * request waits, to be dropped as unexpected.
	 */
	if (id)
		goto read_again;

	return 0;
}

static void bfd_dplane_read(struct event *t)
{
	struct bfd_dplane_ctx *bdc = EVENT_ARG(t);
	int rv;

	rv = bfd_dplane_expect(bdc, 0, 0, bfd_dplane_handle_message, NULL);
	if (rv == -1)
		return;

	stream_pulldown(bdc->inbuf);
	event_add_read(master, bfd_dplane_read, bdc, bdc->sock, &bdc->inbufev);
}

/* The capabilities a data plane must have declared to run this session. */
static uint64_t bfd_dplane_session_needs(const struct bfd_session *bs)
{
	struct listnode *node;
	struct key *key;
	uint64_t needs = 0;

	if (!bs->kc)
		return needs;

	needs |= BFDDP_CAP_SESSION_AUTH;
	for (ALL_LIST_ELEMENTS_RO(bs->kc->key, node, key))
		if (key->hash_algo == KEYCHAIN_ALGO_SHA1)
			needs |= BFDDP_CAP_AUTH_RFC_SHA1;

	return needs;
}

static bool bfd_dplane_can_run(const struct bfd_dplane_ctx *bdc, const struct bfd_session *bs)
{
	uint64_t missing;

	/* The data plane said it cannot run this one, on this connection. */
	if (bdc->slot >= 0 && (bs->dplane_declined & (1ULL << bdc->slot))) {
		if (bglobal.debug_dplane)
			zlog_debug("%s: [%s] data plane declined the session, keeping it in bfdd",
				   __func__, bs_to_string(bs));
		return false;
	}

	missing = bfd_dplane_session_needs(bs) & ~bdc->caps;

	if (!missing)
		return true;

	if (bglobal.debug_dplane)
		zlog_debug("%s: [%s] data plane lacks capabilities 0x%016" PRIx64
			   ", keeping the session in bfdd",
			   __func__, bs_to_string(bs), missing);

	return false;
}

/* Moves a session that runs in bfdd to the data plane, if it can run it. */
static void bfd_dplane_offer_session(struct bfd_dplane_ctx *bdc, struct bfd_session *bs)
{
	struct interface *ifp;
	struct vrf *vrf;

	if (bs->bdc != NULL)
		return;

	/*
	 * The connection failed in the handler that runs this and nothing goes
	 * out on it any more: leave the sessions in bfdd undisturbed, moving one
	 * would only take it down and bring it back.
	 */
	if (bdc->free_pending)
		return;

	/* Checked first, so a session it cannot run is not disturbed. */
	if (!bfd_dplane_can_run(bdc, bs))
		return;

	ifp = bs->ifp;
	vrf = bs->vrf;

	/* Disable software session. */
	bfd_session_disable(bs);

	/*
	 * Disabling forgets the interface and VRF the session was enabled
	 * with, but the data plane needs the interface to know where the
	 * session runs. Neither changed by moving the session.
	 */
	bs->ifp = ifp;
	bs->vrf = vrf;

	/* Move session to data plane. */
	if (_bfd_dplane_add_session(bdc, bs) != 0) {
		/*
		 * The data plane didn't take the session (e.g. output
		 * buffer full): return it to the software
		 * implementation instead of leaving it implemented by
		 * neither. Same recovery as data plane detach
		 * (`_bfd_session_unregister_dplane`).
		 */
		zlog_warn(
			"%s: failed to register session with data plane, keeping it in software",
			__func__);
		bfd_session_enable(bs);
	}
}

static void _bfd_session_register_dplane(struct hash_bucket *hb, void *arg)
{
	bfd_dplane_offer_session(arg, hb->data);
}

static void _bfd_session_forget_declined(struct hash_bucket *hb, void *arg)
{
	struct bfd_session *bs = hb->data;

	bs->dplane_declined &= ~(1ULL << *(int *)arg);
}

/*
 * Gives a connection the lowest slot no other connection holds, and forgets
 * what an earlier connection in that slot declined: a new connection is
 * offered everything.
 */
static void bfd_dplane_slot_assign(struct bfd_dplane_ctx *bdc)
{
	struct bfd_dplane_ctx *other;
	uint64_t used = 0;
	int slot;

	TAILQ_FOREACH (other, &bglobal.bg_dplaneq, entry)
		if (other != bdc && other->slot >= 0)
			used |= 1ULL << other->slot;

	for (slot = 0; slot < BFD_DPLANE_SLOTS - 1; slot++)
		if (!(used & (1ULL << slot)))
			break;

	bdc->slot = slot;
	bfd_key_iterate(_bfd_session_forget_declined, &slot);
}

static struct bfd_dplane_ctx *bfd_dplane_ctx_new(int sock)
{
	struct bfd_dplane_ctx *bdc;

	bdc = XCALLOC(MTYPE_BFDD_DPLANE_CTX, sizeof(*bdc));

	bdc->sock = sock;
	bdc->slot = -1;
	bdc->inbuf = stream_new(BFD_DPLANE_CLIENT_BUF_SIZE);
	bdc->outbuf = stream_new(BFD_DPLANE_CLIENT_BUF_SIZE);

	/* If not socket ready, skip read and session registration. */
	if (sock == -1)
		return bdc;

	bfd_dplane_slot_assign(bdc);

	event_add_read(master, bfd_dplane_read, bdc, sock, &bdc->inbufev);

	/* Register all unattached sessions. */
	bfd_key_iterate(_bfd_session_register_dplane, bdc);

	return bdc;
}

static void _bfd_session_unregister_dplane(struct hash_bucket *hb, void *arg)
{
	struct bfd_session *bs = hb->data;
	struct bfd_dplane_ctx *bdc = arg;

	if (bs->bdc != bdc)
		return;

	bs->bdc = NULL;

	/* Fallback to software. */
	bfd_session_enable(bs);
}

static void _bfd_session_withdraw_dplane(struct hash_bucket *hb, void *arg)
{
	struct bfd_session *bs = hb->data;
	struct bfd_dplane_ctx *bdc = arg;

	if (bs->bdc != bdc || bfd_dplane_can_run(bdc, bs))
		return;

	zlog_info("%s: [%s] data plane withdrew a capability the session needs, running it in bfdd",
		  __func__, bs_to_string(bs));

	bfd_dplane_delete_session(bs);
	bfd_session_enable(bs);
}

static void bfd_dplane_capabilities_handle(struct bfd_dplane_ctx *bdc,
					   const struct bfddp_message *msg)
{
	if (ntohs(msg->header.length) < BFD_DPLANE_CAPS_LEN) {
		zlog_warn("%s: capabilities message too short (%u bytes), ignored", __func__,
			  ntohs(msg->header.length));
		return;
	}

	bdc->caps = be64toh(msg->data.capabilities.capabilities);
	bdc->caps_declared = true;

	/*
	 * The set replaces the previous one. Take back what the data plane
	 * can no longer run, then offer it what it now can.
	 */
	bfd_key_iterate(_bfd_session_withdraw_dplane, bdc);
	if (!bdc->free_pending)
		bfd_key_iterate(_bfd_session_register_dplane, bdc);

	/* What it declined now runs in bfdd. */
	bfd_vrfs_listen_update();
}

static void bfd_dplane_decline_handle(struct bfd_dplane_ctx *bdc, const struct bfddp_message *msg)
{
	const struct bfddp_session_decline *dec = &msg->data.session_decline;
	struct bfd_session *bs;

	if (ntohs(msg->header.length) < BFD_DPLANE_DECLINE_LEN) {
		zlog_warn("%s: decline message too short (%u bytes), ignored", __func__,
			  ntohs(msg->header.length));
		return;
	}

	bs = bfd_id_lookup(ntohl(dec->lid));
	if (bs == NULL) {
		if (bglobal.debug_dplane)
			zlog_debug("%s: no session with discriminator %u", __func__,
				   ntohl(dec->lid));
		return;
	}

	if (dec->decline) {
		/* Not held by this data plane: nothing it can hand back. */
		if (bs->bdc != bdc) {
			if (bglobal.debug_dplane)
				zlog_debug("%s: [%s] session is not held by this data plane, ignored",
					   __func__, bs_to_string(bs));
			return;
		}

		zlog_info("%s: [%s] data plane declined the session", __func__, bs_to_string(bs));

		/*
		 * The data plane drops a request for the counters of a session
		 * it declines: no answer comes, stop waiting for one.
		 */
		if (bdc->counters_wait && bdc->counters_lid == ntohl(dec->lid))
			bdc->wait_interrupted = true;

		/*
		 * A data plane that declines a session knows what bfdd does
		 * with it: the session now runs here, so bfdd has to listen
		 * for it, which it only does once the data plane has declared
		 * itself (see `bfd_dplane_declared`).
		 */
		bdc->caps_declared = true;

		/*
		 * The session keeps existing, the data plane just does not run
		 * it: only forget the association, nothing is deleted there.
		 */
		if (bdc->slot >= 0)
			bs->dplane_declined |= 1ULL << bdc->slot;
		bs->bdc = NULL;

		/*
		 * What the data plane reported (up, the remote discriminator and
		 * timers) is not what bfdd has seen, and a passive session starts
		 * no timer here: take the session down before it runs here, and
		 * tell the clients, or it stays up for a peer that has stopped
		 * sending. A session that is shut down stays so.
		 */
		if (bs->ses_state != PTM_BFD_ADM_DOWN)
			ptm_bfd_sess_dn(bs, BD_PATH_DOWN, false);

		bfd_session_enable(bs);

		/*
		 * A shut down session advertises AdminDown for a while, as it
		 * does when it is shut down in bfdd. The data plane did that
		 * until now, and the peer would only find out from a timeout.
		 */
		if (bs->bdc == NULL && bs->ses_state == PTM_BFD_ADM_DOWN) {
			bfd_recvtimer_delete(bs);
			bfd_echo_recvtimer_delete(bs);
			bfd_echo_xmttimer_delete(bs);
			bfd_admin_down_start(bs);
		}

		/* What it declined now runs in bfdd. */
		bfd_vrfs_listen_update();
		return;
	}

	/* Asked back: only a session this connection declined is offered again. */
	if (bdc->slot < 0 || !(bs->dplane_declined & (1ULL << bdc->slot))) {
		if (bglobal.debug_dplane)
			zlog_debug("%s: [%s] session was not declined by this connection, ignored",
				   __func__, bs_to_string(bs));
		return;
	}

	bs->dplane_declined &= ~(1ULL << bdc->slot);
	bfd_dplane_offer_session(bdc, bs);
	bfd_vrfs_listen_update();
}

/*
 * A data plane is connected and has declared what it supports: a session
 * left in bfdd then is one it cannot run, not one it is about to take.
 */
bool bfd_dplane_declared(void)
{
	struct bfd_dplane_ctx *bdc;

	TAILQ_FOREACH (bdc, &bglobal.bg_dplaneq, entry) {
		if (bdc->sock != -1 && !bdc->connecting && bdc->caps_declared)
			return true;
	}

	return false;
}

/*
 * Best-effort synchronous drain of the output buffer during shutdown.
 *
 * At shutdown every session enqueues a `DP_DELETE_SESSION` message, but
 * the event loop never runs again to service the write event, so anything
 * still buffered when the context is freed would be silently lost. Write
 * it out here with a bounded retry so the data plane learns about all
 * teardowns.
 *
 * This must not call `bfd_dplane_flush()`: its error path frees the
 * context, and we are called from inside `bfd_dplane_ctx_free()`.
 */
static void bfd_dplane_ctx_shutdown_drain(struct bfd_dplane_ctx *bdc)
{
	size_t remaining;
	ssize_t rv;

	/* Nothing to write or nowhere to write it. */
	if (bdc->sock == -1 || bdc->connecting)
		return;

	/*
	 * Best-effort flush of the queued session deletions. The event
	 * loop is already gone at shutdown and the socket is owned by the
	 * frrevent machinery, so we do not re-arm a write event or block
	 * waiting on it: a single pass writing whatever the socket will
	 * take, and if it would block or errors we give up. Any unsent
	 * deletions are simply timed out by the data plane instead.
	 */
	while ((remaining = STREAM_READABLE(bdc->outbuf)) > 0) {
		rv = write(bdc->sock, stream_pnt(bdc->outbuf), remaining);
		if (rv <= 0)
			break;
		bdc->out_bytes += (uint64_t)rv;
		stream_forward_getp(bdc->outbuf, (size_t)rv);
	}

	remaining = STREAM_READABLE(bdc->outbuf);
	if (remaining)
		zlog_warn("%s: %zu bytes of data plane messages lost on shutdown", __func__,
			  remaining);
}

static void bfd_dplane_ctx_free(struct bfd_dplane_ctx *bdc)
{
	/*
	 * A message handler is running and its caller still uses the context
	 * (the receive loop reads the input buffer and the socket after it).
	 * Free it when the handler returns, see `bfd_dplane_expect`.
	 * Same pattern as `msg_conn_proc_msgs` in lib/mgmt_msg.c.
	 */
	if (bdc->in_handler) {
		bdc->free_pending = true;
		return;
	}

	if (bglobal.debug_dplane)
		zlog_debug("%s: terminating data plane client %d", __func__,
			   bdc->sock);

	/* Client mode has special treatment. */
	if (bdc->client) {
		/* Disable connection event if any. */
		event_cancel(&bdc->connectev);
		event_cancel(&bdc->bufferedev);

		/* Normal treatment on shutdown. */
		if (bglobal.bg_shutdown)
			goto free_resources;

		/* Attempt reconnection. */
		socket_close(&bdc->sock);
		event_cancel(&bdc->inbufev);
		event_cancel(&bdc->outbufev);
		event_add_timer(master, bfd_dplane_client_connect, bdc, 3,
				&bdc->connectev);
		bfd_vrfs_listen_update();
		return;
	}

free_resources:
	/* Remove from the list of attached data planes. */
	TAILQ_REMOVE(&bglobal.bg_dplaneq, bdc, entry);

	/* Detach all associated sessions. */
	if (bglobal.bg_shutdown == false)
		bfd_key_iterate(_bfd_session_unregister_dplane, bdc);

	/* Deliver pending messages (e.g. session deletions) on shutdown. */
	if (bglobal.bg_shutdown)
		bfd_dplane_ctx_shutdown_drain(bdc);

	/* Free resources. */
	event_cancel(&bdc->bufferedev);
	socket_close(&bdc->sock);
	stream_free(bdc->inbuf);
	stream_free(bdc->outbuf);
	event_cancel(&bdc->inbufev);
	event_cancel(&bdc->outbufev);
	XFREE(MTYPE_BFDD_DPLANE_CTX, bdc);

	if (!bglobal.bg_shutdown)
		bfd_vrfs_listen_update();
}

static void _bfd_dplane_session_fill(const struct bfd_session *bs,
				     struct bfddp_message *msg)
{
	uint16_t msglen = sizeof(msg->header) + sizeof(msg->data.session);

	/* Message header. */
	msg->header.version = BFD_DP_VERSION;
	msg->header.length = ntohs(msglen);
	msg->header.type = ntohs(DP_ADD_SESSION);

	/* Message payload. */
	msg->data.session.dst = bs->key.peer;
	msg->data.session.src = bs->key.local;
	msg->data.session.detect_mult = bs->detect_mult;

	if (bs->ifp) {
		msg->data.session.ifindex = htonl(bs->ifp->ifindex);
		strlcpy(msg->data.session.ifname, bs->ifp->name,
			sizeof(msg->data.session.ifname));
	}
	if (bs->flags & BFD_SESS_FLAG_MH) {
		msg->data.session.flags |= SESSION_MULTIHOP;
		msg->data.session.ttl = bs->mh_ttl;
	} else
		msg->data.session.ttl = BFD_TTL_VAL;

	if (bs->flags & BFD_SESS_FLAG_IPV6)
		msg->data.session.flags |= SESSION_IPV6;
	if (bs->flags & BFD_SESS_FLAG_ECHO)
		msg->data.session.flags |= SESSION_ECHO;
	if (bs->flags & BFD_SESS_FLAG_CBIT)
		msg->data.session.flags |= SESSION_CBIT;
	if (bs->flags & BFD_SESS_FLAG_DEMAND)
		msg->data.session.flags |= SESSION_DEMAND;
	if (bs->flags & BFD_SESS_FLAG_PASSIVE)
		msg->data.session.flags |= SESSION_PASSIVE;
	if (bs->kc)
		msg->data.session.flags |= SESSION_AUTH;
	if (bs->flags & BFD_SESS_FLAG_SHUTDOWN)
		msg->data.session.flags |= SESSION_SHUTDOWN;

	msg->data.session.flags = htonl(msg->data.session.flags);
	msg->data.session.lid = htonl(bs->discrs.my_discr);
	msg->data.session.min_tx = htonl(bs->timers.desired_min_tx);
	msg->data.session.min_rx = htonl(bs->timers.required_min_rx);
	/*
	 * Echo transmission is performed by the data plane, but only bfdd
	 * sees the peer's Required Min Echo RX in control packets, so send
	 * the negotiated interval rather than the configured one. It is zero,
	 * no echo, until the peer has advertised a nonzero Required Min Echo
	 * RX (RFC 5880 Section 6.8.9).
	 */
	msg->data.session.min_echo_tx = htonl(bs->echo_xmt_TO);
	msg->data.session.min_echo_rx = htonl(bs->timers.required_min_echo_rx);
}

static int _bfd_dplane_add_session(struct bfd_dplane_ctx *bdc,
				   struct bfd_session *bs)
{
	int rv;

	/* Associate session. */
	bs->bdc = bdc;

	/* Reset previous state. */
	bs->remote_diag = 0;
	bs->local_diag = 0;
	bs->ses_state = PTM_BFD_DOWN;

	/* Enqueue message to data plane client. */
	rv = _bfd_dplane_update_session(bs, false);
	if (rv != 0)
		bs->bdc = NULL;

	return rv;
}

/** What a counters request waits for: the session and the data plane that was asked. */
struct bfd_dplane_counters_wait {
	struct bfd_session *bs;
	struct bfd_dplane_ctx *bdc;
};

static void _bfd_dplane_update_session_counters(struct bfddp_message *msg,
						void *arg)
{
	struct bfd_dplane_counters_wait *wait = arg;
	struct bfd_session *bs = wait->bs;

	/* A message that is too short is not the counters, do not read past it. */
	if (ntohs(msg->header.length) < sizeof(msg->header) + sizeof(msg->data.session_counters)) {
		zlog_warn("%s: [%s] counters reply too short (%u bytes), ignored", __func__,
			  bs_to_string(bs), ntohs(msg->header.length));
		return;
	}

	/*
	 * The data plane declined the session while we waited: the session
	 * runs in bfdd now and the reply is not about it any more.
	 */
	if (bs->bdc != wait->bdc)
		return;

	/* The reply is about another session than the one we asked for. */
	if (ntohl(msg->data.session_counters.lid) != bs->discrs.my_discr) {
		zlog_warn("%s: [%s] counters reply for another session (%u), ignored", __func__,
			  bs_to_string(bs), ntohl(msg->data.session_counters.lid));
		return;
	}

	bs->stats.rx_ctrl_pkt =
		be64toh(msg->data.session_counters.control_input_packets);
	bs->stats.tx_ctrl_pkt =
		be64toh(msg->data.session_counters.control_output_packets);
	bs->stats.rx_echo_pkt =
		be64toh(msg->data.session_counters.echo_input_packets);
	bs->stats.tx_echo_pkt =
		be64toh(msg->data.session_counters.echo_output_packets);
}

/**
 * Send message to data plane requesting the session counters.
 *
 * \param bs the BFD session.
 *
 * \returns `0` on failure or the request id.
 */
static uint16_t bfd_dplane_request_counters(const struct bfd_session *bs)
{
	struct bfddp_message msg = {};
	size_t msglen = sizeof(msg.header) + sizeof(msg.data.counters_req);

	/* Fill header information. */
	msg.header.version = BFD_DP_VERSION;
	msg.header.length = htons(msglen);
	msg.header.type = htons(DP_REQUEST_SESSION_COUNTERS);
	msg.header.id = htons(bfd_dplane_next_id(bs->bdc));

	/* Session to get counters. */
	msg.data.counters_req.lid = htonl(bs->discrs.my_discr);

	/* If enqueue failed, let caller know. */
	if (bfd_dplane_enqueue(bs->bdc, &msg, msglen) == -1)
		return 0;

	/* Flush socket. */
	bfd_dplane_flush(bs->bdc);

	return ntohs(msg.header.id);
}

/*
 * Data plane listening socket.
 */
static void bfd_dplane_accept(struct event *t)
{
	struct bfd_global *bg = EVENT_ARG(t);
	struct bfd_dplane_ctx *bdc;
	int sock;

	/* Accept new connection. */
	sock = accept(bg->bg_dplane_sock, NULL, 0);
	if (sock == -1) {
		frrtrace(2, frr_bfd, dplane_init_error, 4, errno);
		zlog_warn("%s: accept failed: %s", __func__, strerror(errno));
		goto reschedule_and_return;
	}

	/* Create and handle new connection. */
	bdc = bfd_dplane_ctx_new(sock);
	TAILQ_INSERT_TAIL(&bglobal.bg_dplaneq, bdc, entry);

	if (bglobal.debug_dplane)
		zlog_debug("%s: new data plane client connected", __func__);

reschedule_and_return:
	event_add_read(master, bfd_dplane_accept, bg, bg->bg_dplane_sock,
		       &bglobal.bg_dplane_sockev);
}

/*
 * Data plane connecting socket.
 */
static void _bfd_dplane_client_bootstrap(struct bfd_dplane_ctx *bdc)
{
	bdc->connecting = false;

	/* Whatever answers this time declares its own capabilities. */
	bdc->caps = 0;
	bdc->caps_declared = false;
	bdc->counters_wait = false;
	bdc->wait_interrupted = false;

	/* A new connection is offered what the last one declined. */
	bfd_dplane_slot_assign(bdc);

	/* Clean up buffers. */
	stream_reset(bdc->inbuf);
	stream_reset(bdc->outbuf);

	/* Ask for read notifications. */
	event_add_read(master, bfd_dplane_read, bdc, bdc->sock, &bdc->inbufev);

	/* Remove all sessions then register again to send them all. */
	bfd_key_iterate(_bfd_session_unregister_dplane, bdc);
	bfd_key_iterate(_bfd_session_register_dplane, bdc);
}

static bool bfd_dplane_client_connecting(struct bfd_dplane_ctx *bdc)
{
	int rv;
	socklen_t rvlen = sizeof(rv);

	/* Make sure `errno` is reset, then test `getsockopt` success. */
	errno = 0;
	if (getsockopt(bdc->sock, SOL_SOCKET, SO_ERROR, &rv, &rvlen) == -1)
		rv = -1;

	/* Connection successful. */
	if (rv == 0) {
		if (bglobal.debug_dplane)
			zlog_debug("%s: connected to server: %d", __func__,
				   bdc->sock);

		_bfd_dplane_client_bootstrap(bdc);
		return false;
	}

	switch (rv) {
	case EINTR:
	case EAGAIN:
	case EALREADY:
	case EINPROGRESS:
		/* non error, wait more. */
		return true;

	default:
		frrtrace(2, frr_bfd, dplane_init_error, 5, errno);
		zlog_warn("%s: connection failed: %s", __func__,
			  strerror(errno));
		bfd_dplane_ctx_free(bdc);
		return true;
	}
}

static void bfd_dplane_client_connect(struct event *t)
{
	struct bfd_dplane_ctx *bdc = EVENT_ARG(t);
	int rv, sock;
	socklen_t rvlen = sizeof(rv);

	/* Allocate new socket. */
	sock = socket(bdc->addr.sa.sa_family, SOCK_STREAM, 0);
	if (sock == -1) {
		frrtrace(2, frr_bfd, dplane_init_error, 1, errno);
		zlog_warn("%s: failed to initialize socket: %s", __func__,
			  strerror(errno));
		goto reschedule_connect;
	}

	/* Set non blocking socket. */
	set_nonblocking(sock);

	/* Set 'no delay' (disables nagle algorithm) for IPv4/IPv6. */
	rv = 1;
	if (bdc->addr.sa.sa_family != AF_UNIX
	    && setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &rv, rvlen) == -1)
		zlog_warn("%s: TCP_NODELAY: %s", __func__, strerror(errno));

	/* Attempt to connect. */
	rv = connect(sock, &bdc->addr.sa, bdc->addrlen);
	if (rv == -1 && (errno != EINPROGRESS && errno != EAGAIN)) {
		frrtrace(2, frr_bfd, dplane_init_error, 5, errno);
		zlog_warn("%s: data plane connection failed: %s", __func__,
			  strerror(errno));
		goto reschedule_connect;
	}

	bdc->sock = sock;
	if (rv == -1) {
		if (bglobal.debug_dplane)
			zlog_debug("%s: server connection in progress: %d",
				   __func__, sock);

		/* If we are not connected yet, ask for write notifications. */
		bdc->connecting = true;
		event_add_write(master, bfd_dplane_write, bdc, bdc->sock,
				&bdc->outbufev);
	} else {
		if (bglobal.debug_dplane)
			zlog_debug("%s: server connection: %d", __func__, sock);

		/* Otherwise just start accepting data. */
		_bfd_dplane_client_bootstrap(bdc);
	}

	/* Continue with the connection */
	return;

reschedule_connect:
	event_cancel(&bdc->inbufev);
	event_cancel(&bdc->outbufev);
	socket_close(&sock);
	event_add_timer(master, bfd_dplane_client_connect, bdc, 3,
			&bdc->connectev);
}

static void bfd_dplane_client_init(const struct sockaddr *sa, socklen_t salen)
{
	struct bfd_dplane_ctx *bdc;

	/* Allocate context and copy address for reconnection. */
	bdc = bfd_dplane_ctx_new(-1);
	if (salen <= sizeof(bdc->addr)) {
		memcpy(&bdc->addr, sa, salen);
		bdc->addrlen = salen;
	} else {
		memcpy(&bdc->addr, sa, sizeof(bdc->addr));
		bdc->addrlen = sizeof(bdc->addr);
		zlog_warn("%s: server address truncated (from %d to %d)",
			  __func__, salen, bdc->addrlen);
	}

	bdc->client = true;

	event_add_timer(master, bfd_dplane_client_connect, bdc, 0,
			&bdc->connectev);

	/* Insert into data plane lists. */
	TAILQ_INSERT_TAIL(&bglobal.bg_dplaneq, bdc, entry);
}

/**
 * Termination phase of the distributed BFD infrastructure: free all allocated
 * resources.
 */
static int bfd_dplane_finish_late(void)
{
	struct bfd_dplane_ctx *bdc;

	if (bglobal.debug_dplane)
		zlog_debug("%s: terminating distributed BFD", __func__);

	/* Free all data plane client contexts. */
	while ((bdc = TAILQ_FIRST(&bglobal.bg_dplaneq)) != NULL)
		bfd_dplane_ctx_free(bdc);

	/* Cancel accept thread and close socket. */
	event_cancel(&bglobal.bg_dplane_sockev);
	socket_close(&bglobal.bg_dplane_sock);

	return 0;
}

/*
 * Data plane exported functions.
 */
void bfd_dplane_init(const struct sockaddr *sa, socklen_t salen, bool client)
{
	int sock;

	zlog_info("initializing distributed BFD");

	/* Initialize queue header. */
	TAILQ_INIT(&bglobal.bg_dplaneq);

	/* Initialize listening socket. */
	bglobal.bg_dplane_sock = -1;

	/* Observe shutdown events. */
	hook_register(frr_fini, bfd_dplane_finish_late);

	/* Handle client mode. */
	if (client) {
		bfd_dplane_client_init(sa, salen);
		return;
	}

	/*
	 * Data plane socket creation:
	 * - Set REUSEADDR option for taking over previously open socket.
	 * - Bind to address requested (maybe IPv4, IPv6, UNIX etc...).
	 * - Listen on that address for new connections.
	 * - Ask to be waken up when a new connection comes.
	 */
	sock = socket(sa->sa_family, SOCK_STREAM, 0);
	if (sock == -1) {
		frrtrace(2, frr_bfd, dplane_init_error, 1, errno);
		zlog_warn("%s: failed to initialize socket: %s", __func__,
			  strerror(errno));
		return;
	}

	if (sockopt_reuseaddr(sock) == -1) {
		frrtrace(2, frr_bfd, dplane_init_error, 6, errno);
		zlog_warn("%s: failed to set reuseaddr: %s", __func__,
			  strerror(errno));
		close(sock);
		return;
	}

	/* Handle UNIX socket: delete previous socket if any. */
	if (sa->sa_family == AF_UNIX)
		unlink(((struct sockaddr_un *)sa)->sun_path);

	if (bind(sock, sa, salen) == -1) {
		frrtrace(2, frr_bfd, dplane_init_error, 2, errno);
		zlog_warn("%s: failed to bind socket: %s", __func__,
			  strerror(errno));
		close(sock);
		return;
	}

	if (listen(sock, SOMAXCONN) == -1) {
		frrtrace(2, frr_bfd, dplane_init_error, 3, errno);
		zlog_warn("%s: failed to put socket on listen: %s", __func__,
			  strerror(errno));
		close(sock);
		return;
	}

	bglobal.bg_dplane_sock = sock;
	event_add_read(master, bfd_dplane_accept, &bglobal, sock,
		       &bglobal.bg_dplane_sockev);
}

int bfd_dplane_add_session(struct bfd_session *bs)
{
	struct bfd_dplane_ctx *bdc;

	/* Select a data plane client to install session. */
	TAILQ_FOREACH (bdc, &bglobal.bg_dplaneq, entry) {
		if (!bfd_dplane_can_run(bdc, bs))
			continue;
		if (_bfd_dplane_add_session(bdc, bs) == 0)
			return 0;
	}

	return -1;
}

/*
 * Whether this data plane connection can be trusted with a shared secret.
 *
 * A UNIX socket is bounded by the file system, and the documentation already
 * tells an operator to set its permissions. A TCP connection to the loopback
 * never leaves the host. Anything else is a plain TCP session with no
 * transport security and no peer authentication: bfdd cannot tell who
 * accepted it, and cannot stop anyone on the path from reading it.
 *
 * Every other message in this protocol describes a session. This one carries
 * the key that protects it, which is the one thing that must not be given
 * away, so the test is on the connection rather than on the operator.
 */
static bool bfd_dplane_addr_is_confined(const struct sockaddr *sa)
{
	const struct sockaddr_in6 *sin6;
	const struct sockaddr_in *sin;
	uint32_t v4;

	switch (sa->sa_family) {
	case AF_UNIX:
		return true;
	case AF_INET:
		sin = (const struct sockaddr_in *)sa;
		/* The whole of 127.0.0.0/8, not just 127.0.0.1. */
		return IPV4_NET127(ntohl(sin->sin_addr.s_addr));
	case AF_INET6:
		sin6 = (const struct sockaddr_in6 *)sa;
		if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr))
			return true;
		/*
		 * A v4 client on a dual stack listener arrives mapped, and
		 * the whole of 127.0.0.0/8 maps.
		 */
		if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
			memcpy(&v4, &sin6->sin6_addr.s6_addr[12], sizeof(v4));
			return IPV4_NET127(ntohl(v4));
		}
		return false;
	default:
		return false;
	}
}

static bool bfd_dplane_transport_is_confined(const struct bfd_dplane_ctx *bdc)
{
	union {
		struct sockaddr sa;
		struct sockaddr_in sin;
		struct sockaddr_in6 sin6;
		struct sockaddr_storage ss;
	} peer = {};
	socklen_t peerlen = sizeof(peer);

	/*
	 * In client mode the address bfdd was told to connect to is the one
	 * to judge, and it is known before the connection completes. That
	 * matters: sessions are registered while the connect is still in
	 * flight, which `bfd_dplane_enqueue` has its own case for, and
	 * `getpeername` on a socket that is still connecting fails. Asking
	 * the socket here would refuse every session registered during a
	 * connect, which is how a data plane that starts with bfdd looks.
	 */
	if (bdc->client)
		return bfd_dplane_addr_is_confined(&bdc->addr.sa);

	/*
	 * In server mode `bdc->addr` is what bfdd bound, which says nothing
	 * about who reached it, so ask the socket instead. An accepted socket
	 * is connected by definition, so this does not have the problem
	 * above.
	 */
	if (getpeername(bdc->sock, &peer.sa, &peerlen) == -1)
		return false;

	return bfd_dplane_addr_is_confined(&peer.sa);
}

/* How a key stands relative to the moment it is being offloaded. */
enum bfd_dplane_key_class {
	/* Cannot go on the wire at all. */
	BFD_DPLANE_KEY_UNUSABLE,
	/* Its accept period has closed; it can never verify anything again. */
	BFD_DPLANE_KEY_CLOSED,
	/* Acceptable now, so the data plane needs it now. */
	BFD_DPLANE_KEY_LIVE,
	/* Its accept period has not opened yet; it is a future rollover. */
	BFD_DPLANE_KEY_FUTURE,
};

/*
 * Decide whether a key can be offloaded and, if so, whether it is needed
 * now or is one the chain has yet to roll on to.
 *
 * The periods are read the way `key_valid` reads them: a key is stored
 * zeroed, so a zero start means no lifetime was configured and the key is
 * always acceptable. Only a key that was given a period can be outside one.
 *
 * `warn` is set on the pass that visits every key once, so a key is only
 * ever complained about once per message.
 */
static enum bfd_dplane_key_class bfd_dplane_classify_key(const struct bfd_session *bs,
							 const struct key *key, time_t now,
							 enum bfd_auth_type *type, size_t *keylen,
							 bool warn)
{
	if (key->string == NULL)
		return BFD_DPLANE_KEY_UNUSABLE;

	/* A key whose algorithm has no BFD equivalent is unusable. */
	*type = map_keychain_algo_to_bfd_auth_type(key->hash_algo, bs->auth_meticulous);
	if (*type == BFD_AUTH_TYPE_RESERVED) {
		if (warn)
			zlog_warn("%s: %s: key id %u has no BFD authentication type, not offloaded",
				  __func__, bs->kc->name, key->index);
		return BFD_DPLANE_KEY_UNUSABLE;
	}

	*keylen = strlen(key->string);
	if (*keylen == 0 || *keylen > BFDDP_AUTH_KEY_MAX) {
		if (warn)
			zlog_warn("%s: %s: key id %u is %zu bytes, outside 1..%u, not offloaded",
				  __func__, bs->kc->name, key->index, *keylen, BFDDP_AUTH_KEY_MAX);
		return BFD_DPLANE_KEY_UNUSABLE;
	}

	/*
	 * RFC 5880 gives the Auth Key ID eight bits, so a key chain index
	 * above that cannot be put on the wire. Skipping it keeps the data
	 * plane's view of the key chain honest; truncating would give two
	 * keys the same identifier.
	 */
	if (key->index > UINT8_MAX) {
		if (warn)
			zlog_warn("%s: %s: key id %u does not fit the eight bit Auth Key ID, not offloaded",
				  __func__, bs->kc->name, key->index);
		return BFD_DPLANE_KEY_UNUSABLE;
	}

	if (key->accept.start == 0)
		return BFD_DPLANE_KEY_LIVE;
	if (key->accept.start > now)
		return BFD_DPLANE_KEY_FUTURE;
	if (key->accept.end != -1 && key->accept.end < now)
		return BFD_DPLANE_KEY_CLOSED;

	return BFD_DPLANE_KEY_LIVE;
}

/*
 * The end of a period as the protocol spells it. The key chain stores a key
 * never given a period zeroed and reads a zero start as always valid,
 * whatever the end says; bfddp_packet.h promises a data plane a zero start
 * with an end of -1 instead, so it need not know the key chain's convention.
 */
static int64_t bfd_dplane_key_end(const struct key_range *range)
{
	return range->start == 0 ? -1 : (int64_t)range->end;
}

/*
 * Send every key the session's key chain holds, with the lifetimes that
 * say when each may be used.
 *
 * The data plane picks the key, not us. It has the packets, so it is the
 * only side that can tell which key applies to one, and pushing a new key
 * at every rollover would put the BFD daemon back in a path that
 * offloading exists to keep it out of.
 *
 * Only sent for a session that has a key chain. `SESSION_AUTH` in the
 * session message is what says whether the session authenticates at all,
 * so a data plane drops the keys it holds when that flag goes away.
 */
static int bfd_dplane_send_session_auth(const struct bfd_session *bs)
{
	struct bfddp_message msg = {};
	struct bfddp_auth_key *keys = msg.data.session_auth.keys;
	struct listnode *node;
	struct key *key;
	uint16_t count = 0;
	uint16_t msglen;
	time_t now = time(NULL);
	bool truncated = false;
	int pass;

	if (!bfd_dplane_transport_is_confined(bs->bdc)) {
		zlog_err("%s: [%s] refusing to send authentication keys over an unprotected data plane connection; use a UNIX socket or a loopback address",
			 __func__, bs_to_string(bs));
		return -1;
	}

	/*
	 * Two passes, because the message holds fewer keys than a chain may.
	 *
	 * A key that is acceptable now is one the data plane needs to verify
	 * the packets arriving at it, so those go in first and cannot be
	 * displaced. Whatever room is left goes to the keys the chain has yet
	 * to roll on to, in chain order, so the next handover is covered
	 * before a distant one. Taking the list as it comes would let key ids
	 * that sorted early spend every slot on rollovers years away.
	 *
	 * Only the first pass warns, so each key is complained about once.
	 */
	for (pass = 0; pass < 2; pass++) {
		enum bfd_dplane_key_class want = pass == 0 ? BFD_DPLANE_KEY_LIVE
							   : BFD_DPLANE_KEY_FUTURE;

		for (ALL_LIST_ELEMENTS_RO(bs->kc->key, node, key)) {
			enum bfd_auth_type type;
			size_t keylen;

			if (bfd_dplane_classify_key(bs, key, now, &type, &keylen, pass == 0) !=
			    want)
				continue;

			if (count == BFDDP_AUTH_KEY_COUNT_MAX) {
				if (!truncated) {
					truncated = true;
					zlog_warn("%s: %s: more keys are usable than the %u a message holds, the rest are not offloaded",
						  __func__, bs->kc->name, BFDDP_AUTH_KEY_COUNT_MAX);
				}
				break;
			}

			keys[count].type = type;
			if (key->hash_algo == KEYCHAIN_ALGO_SHA1)
				keys[count].flags = BFDDP_AUTH_KEY_RFC_SHA1;
			keys[count].key_id = (uint8_t)key->index;
			keys[count].key_len = (uint8_t)keylen;
			keys[count].send.start = htobe64((uint64_t)key->send.start);
			keys[count].send.end = htobe64((uint64_t)bfd_dplane_key_end(&key->send));
			keys[count].accept.start = htobe64((uint64_t)key->accept.start);
			keys[count].accept.end =
				htobe64((uint64_t)bfd_dplane_key_end(&key->accept));
			memcpy(keys[count].key, key->string, keylen);
			count++;
		}
	}

	/*
	 * Only the keys that are present go on the wire, so the message is
	 * shorter than the structure it was built in.
	 */
	msglen = sizeof(msg.header) + offsetof(struct bfddp_session_auth, keys) +
		 (uint16_t)(count * sizeof(*keys));

	msg.header.version = BFD_DP_VERSION;
	msg.header.length = htons(msglen);
	msg.header.type = htons(DP_SESSION_AUTH);

	msg.data.session_auth.lid = htonl(bs->discrs.my_discr);
	msg.data.session_auth.key_count = htons(count);

	return bfd_dplane_enqueue(bs->bdc, &msg, msglen);
}

/*
 * `detach` says whether this call is allowed to take the session back from
 * the data plane when its keys cannot be sent.
 *
 * Registration must not: `bfd_session_enable` is what calls
 * `bfd_dplane_add_session` in the first place, so falling back from
 * underneath it would call it again with the association already cleared
 * and recurse. That path has its own handling, in `_bfd_dplane_add_session`.
 */
static int _bfd_dplane_update_session(struct bfd_session *bs, bool detach)
{
	struct bfddp_message msg = {};
	int rv;

	if (bs->bdc == NULL)
		return 0;

	_bfd_dplane_session_fill(bs, &msg);

	frrtrace(5, frr_bfd, dplane_session_update, true, bs->discrs.my_discr,
		 ntohl(msg.data.session.flags), msg.data.session.detect_mult, msg.data.session.ttl);

	/* Enqueue message to data plane client. */
	rv = bfd_dplane_enqueue(bs->bdc, &msg, ntohs(msg.header.length));
	if (rv != 0)
		return rv;

	if (bs->kc == NULL)
		return rv;

	rv = bfd_dplane_send_session_auth(bs);
	if (rv == 0)
		return rv;

	/*
	 * The session and its keys are separate messages and the queue can
	 * take the first and refuse the second, which would leave the data
	 * plane running a session whose keys no longer match what is
	 * configured. There is no transaction here to roll back with, so
	 * withdraw the session: `bfd_dplane_delete_session` asks the data
	 * plane to drop it, best effort on the same queue, and clears the
	 * association whether or not that message fits.
	 *
	 * The withdrawal is not conditional on `detach`. Registration has
	 * already queued `DP_ADD_SESSION` by the time the keys are refused,
	 * so clearing only the local association would leave the data plane
	 * holding a session bfdd believes it never offloaded, and a data
	 * plane that ignores `SESSION_AUTH` would run it unprotected. That is
	 * the downgrade the confinement check above exists to prevent, and it
	 * would happen every time on a connection that check rejects.
	 *
	 * Losing the fast path is the smaller harm. The alternative is a
	 * session the data plane believes it is protecting with keys that are
	 * no longer the configured ones.
	 */
	zlog_err("%s: [%s] authentication keys did not reach the data plane, withdrawing the session",
		 __func__, bs_to_string(bs));

	bfd_dplane_delete_session(bs);

	/*
	 * Only an update may start the session in the daemon from here.
	 * `bfd_session_enable` is what calls `bfd_dplane_add_session` in the
	 * first place, so doing it on the registration path would re-enter it
	 * with the association already cleared and recurse; that caller opens
	 * a socket itself once this returns non-zero.
	 */
	if (detach)
		bfd_session_enable(bs);

	return rv;
}

int bfd_dplane_update_session(struct bfd_session *bs)
{
	/*
	 * A configuration change can give an offloaded session a need the
	 * data plane never declared, such as a key chain for one that cannot
	 * authenticate. Take the session back rather than send it something
	 * the data plane would ignore.
	 */
	if (bs->bdc && !bfd_dplane_can_run(bs->bdc, bs)) {
		zlog_info("%s: [%s] data plane lacks a capability the session now needs, running it in bfdd",
			  __func__, bs_to_string(bs));
		bfd_dplane_delete_session(bs);
		bfd_session_enable(bs);
		return -1;
	}

	return _bfd_dplane_update_session(bs, true);
}

int bfd_dplane_delete_session(struct bfd_session *bs)
{
	struct bfddp_message msg = {};
	int rv;

	/* Not using data plane, just return success. */
	if (bs->bdc == NULL)
		return 0;

	/* Fill most of the common fields. */
	_bfd_dplane_session_fill(bs, &msg);

	/* Change the message type. */
	msg.header.type = ntohs(DP_DELETE_SESSION);

	frrtrace(5, frr_bfd, dplane_session_update, false, bs->discrs.my_discr,
		 ntohl(msg.data.session.flags), msg.data.session.detect_mult, msg.data.session.ttl);

	/* Enqueue message to data plane client. */
	rv = bfd_dplane_enqueue(bs->bdc, &msg, ntohs(msg.header.length));

	/* Remove association. */
	bs->bdc = NULL;

	return rv;
}

/* Is there a whole message in the input buffer? */
static bool bfd_dplane_has_buffered_message(const struct bfd_dplane_ctx *bdc)
{
	const struct bfddp_message_header *bh;
	size_t rlen = STREAM_READABLE(bdc->inbuf);

	if (rlen < sizeof(*bh))
		return false;

	bh = (const struct bfddp_message_header *)stream_pnt(bdc->inbuf);
	return ntohs(bh->length) >= sizeof(*bh) && ntohs(bh->length) <= rlen;
}

/*
 * Runs from the event loop for messages a wait left in the buffer. Whatever
 * handled them first (the next wait does) leaves nothing to do, and reading
 * then would block on a socket that has nothing for us.
 */
static void bfd_dplane_read_buffered(struct event *t)
{
	struct bfd_dplane_ctx *bdc = EVENT_ARG(t);

	if (bfd_dplane_has_buffered_message(bdc))
		bfd_dplane_read(t);
}

/*
 * The wait for an answer returns when the answer is found, and what came with
 * it stays in the buffer: a decline right behind the last reply, for example.
 * Nothing wakes the read event for it when the data plane is quiet, so handle
 * it from the event loop, without a read that could block.
 */
static void bfd_dplane_schedule_buffered(struct bfd_dplane_ctx *bdc)
{
	if (bfd_dplane_has_buffered_message(bdc))
		event_add_event(master, bfd_dplane_read_buffered, bdc, 0, &bdc->bufferedev);
}

/*
 * Data plane CLI.
 */
void bfd_dplane_show_counters(struct vty *vty)
{
	struct bfd_dplane_ctx *bdc;

#define SHOW_COUNTER(label, counter, formatter)                                \
	vty_out(vty, "%28s: %" formatter "\n", (label), (counter))

	vty_out(vty, "%28s\n%28s\n", "Data plane", "==========");
	TAILQ_FOREACH (bdc, &bglobal.bg_dplaneq, entry) {
		SHOW_COUNTER("File descriptor", bdc->sock, "d");
		SHOW_COUNTER("Capabilities", bdc->caps, "#" PRIx64);
		SHOW_COUNTER("Input bytes", bdc->in_bytes, PRIu64);
		SHOW_COUNTER("Input bytes peak", bdc->in_bytes_peak, PRIu64);
		SHOW_COUNTER("Input messages", bdc->in_msgs, PRIu64);
		SHOW_COUNTER("Input current usage", STREAM_READABLE(bdc->inbuf),
			     "zu");
		SHOW_COUNTER("Output bytes", bdc->out_bytes, PRIu64);
		SHOW_COUNTER("Output bytes peak", bdc->out_bytes_peak, PRIu64);
		SHOW_COUNTER("Output messages", bdc->out_msgs, PRIu64);
		SHOW_COUNTER("Output full events", bdc->out_fullev, PRIu64);
		SHOW_COUNTER("Output current usage",
			     STREAM_READABLE(bdc->inbuf), "zu");
		vty_out(vty, "\n");
	}
#undef SHOW_COUNTER
}

int bfd_dplane_update_session_counters(struct bfd_session *bs)
{
	struct bfd_dplane_counters_wait wait = { .bs = bs, .bdc = bs->bdc };
	uint16_t id;
	int rv;

	/* If session is not using data plane, then just return success. */
	if (bs->bdc == NULL)
		return 0;

	/* Make the request. */
	id = bfd_dplane_request_counters(bs);
	if (id == 0) {
		zlog_debug("%s: counters request failed", __func__);
		return -1;
	}

	/* Sending the request failed and freed the data plane: nobody to wait for. */
	if (bs->bdc != wait.bdc)
		return -1;

	/* Handle interruptions. */
	wait.bdc->counters_wait = true;
	wait.bdc->counters_lid = bs->discrs.my_discr;
	wait.bdc->wait_interrupted = false;
	do {
		rv = bfd_dplane_expect(wait.bdc, id, BFD_SESSION_COUNTERS,
				       _bfd_dplane_update_session_counters, &wait);
	} while (rv == -2 && !wait.bdc->wait_interrupted && bs->bdc == wait.bdc);

	/* Declined or asked back while we waited: no answer comes. */
	if (rv == -2 && (wait.bdc->wait_interrupted || bs->bdc != wait.bdc))
		rv = 0;

	/* After a failure the context may be gone, or restarts anyway. */
	if (rv != -1) {
		wait.bdc->counters_wait = false;
		wait.bdc->wait_interrupted = false;
		bfd_dplane_schedule_buffered(wait.bdc);
	}

	return rv;
}
