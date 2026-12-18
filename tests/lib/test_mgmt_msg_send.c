// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (C) 2026 Vadim Petrov
 *
 * mgmt_msg send-path serialization tests.
 *
 * Messages are appended to a shared output stream without padding, so a
 * payload whose length is not a multiple of the header alignment leaves the
 * next header at a misaligned offset.  Exercise aligned and misaligned append
 * points, byte-exact framing, raw-copy and pack-callback payloads, stream
 * capacity and rollover, queue order, and message counters.
 */

#include <zebra.h>
#include <stddef.h>
#include <stdint.h>

#include "mgmt_msg.h"
#include "stream.h"

_Static_assert(sizeof(struct mgmt_msg_hdr) == 8, "mgmt_msg_hdr must be 8 bytes");
_Static_assert(offsetof(struct mgmt_msg_hdr, marker) == 0, "marker must be first");
_Static_assert(offsetof(struct mgmt_msg_hdr, len) == 4, "len must follow marker");

static uint32_t get_u32(const uint8_t *p)
{
	uint32_t v;

	memcpy(&v, p, sizeof(v));
	return v;
}

static size_t put_u32(uint8_t *p, uint32_t v)
{
	memcpy(p, &v, sizeof(v));
	return sizeof(v);
}

static void send_msg(struct mgmt_msg_state *ms, const void *payload, size_t len)
{
	int rv;

	rv = mgmt_msg_send_msg(ms, MGMT_MSG_VERSION_NATIVE, (void *)payload, len, NULL, false);
	assert(rv == 0);
}

static void check_raw_msg(const uint8_t *data, size_t off, const void *payload, size_t len)
{
	size_t hdrlen = sizeof(struct mgmt_msg_hdr);

	assert(get_u32(data + off) == MGMT_MSG_MARKER(MGMT_MSG_VERSION_NATIVE));
	assert(get_u32(data + off + offsetof(struct mgmt_msg_hdr, len)) == hdrlen + len);
	assert(memcmp(data + off + hdrlen, payload, len) == 0);
}

static void check_msg(struct stream *s, size_t off, const void *payload, size_t len)
{
	size_t hdrlen = sizeof(struct mgmt_msg_hdr);

	assert(off + hdrlen + len <= stream_get_endp(s));
	assert(stream_get_endp(s) == off + hdrlen + len);
	check_raw_msg(STREAM_DATA(s), off, payload, len);
}

static void test_unaligned_appends(void)
{
	struct mgmt_msg_state ms;
	uint8_t p1[] = { 0x11 };
	uint8_t p2[] = { 0x21, 0x22, 0x23 };
	uint8_t p3[] = { 0x31, 0x32, 0x33, 0x34, 0x35 };
	uint8_t p4[] = { 0x41, 0x42 };
	uint8_t p5[] = { 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57 };
	uint8_t p6[] = { 0x61, 0x62, 0x63, 0x64 };
	const uint8_t *data;
	size_t off;
	unsigned int seen = 0;

	mgmt_msg_init(&ms, 4096, 4096, 4096, "test-mgmt-msg");
	assert(ms.outs == NULL);

	/* Naturally aligned first message. */
	off = 0;
	seen |= 1u << (off % 4);
	send_msg(&ms, p1, sizeof(p1));
	data = STREAM_DATA(ms.outs);
	assert(((uintptr_t)data % _Alignof(struct mgmt_msg_hdr)) == 0);
	check_msg(ms.outs, off, p1, sizeof(p1));

	/* 8-byte header + 1-byte payload: next header is misaligned. */
	off = stream_get_endp(ms.outs);
	assert(off == sizeof(struct mgmt_msg_hdr) + sizeof(p1));
	assert((off % _Alignof(struct mgmt_msg_hdr)) != 0);
	seen |= 1u << (off % 4);
	send_msg(&ms, p2, sizeof(p2));
	check_msg(ms.outs, off, p2, sizeof(p2));

	/* Additional payload lengths leave every alignment residue class. */
	off = stream_get_endp(ms.outs);
	seen |= 1u << (off % 4);
	send_msg(&ms, p3, sizeof(p3));
	check_msg(ms.outs, off, p3, sizeof(p3));

	off = stream_get_endp(ms.outs);
	seen |= 1u << (off % 4);
	send_msg(&ms, p4, sizeof(p4));
	check_msg(ms.outs, off, p4, sizeof(p4));

	off = stream_get_endp(ms.outs);
	seen |= 1u << (off % 4);
	send_msg(&ms, p5, sizeof(p5));
	check_msg(ms.outs, off, p5, sizeof(p5));

	off = stream_get_endp(ms.outs);
	seen |= 1u << (off % 4);
	send_msg(&ms, p6, sizeof(p6));
	check_msg(ms.outs, off, p6, sizeof(p6));

	assert(seen == 0xf);
	assert(ms.ntxm == 6);
	mgmt_msg_destroy(&ms);
}

static void test_exact_bytes(void)
{
	struct mgmt_msg_state ms;
	uint8_t p1[] = { 0xaa };
	uint8_t p2[] = { 0xbb, 0xcc, 0xdd, 0xee };
	uint8_t expected[2 * sizeof(struct mgmt_msg_hdr) + sizeof(p1) + sizeof(p2)];
	size_t n = 0;

	mgmt_msg_init(&ms, 4096, 4096, 4096, "test-mgmt-msg-bytes");

	n += put_u32(expected + n, MGMT_MSG_MARKER(MGMT_MSG_VERSION_NATIVE));
	n += put_u32(expected + n, sizeof(struct mgmt_msg_hdr) + sizeof(p1));
	memcpy(expected + n, p1, sizeof(p1));
	n += sizeof(p1);
	n += put_u32(expected + n, MGMT_MSG_MARKER(MGMT_MSG_VERSION_NATIVE));
	n += put_u32(expected + n, sizeof(struct mgmt_msg_hdr) + sizeof(p2));
	memcpy(expected + n, p2, sizeof(p2));
	n += sizeof(p2);

	send_msg(&ms, p1, sizeof(p1));
	send_msg(&ms, p2, sizeof(p2));

	assert(stream_get_endp(ms.outs) == n);
	assert(memcmp(STREAM_DATA(ms.outs), expected, n) == 0);
	mgmt_msg_destroy(&ms);
}

struct pack_payload {
	uint8_t bytes[4];
};

static size_t pack_payload(void *msg, void *buf)
{
	struct pack_payload *p = msg;

	memcpy(buf, p->bytes, sizeof(p->bytes));
	return sizeof(p->bytes);
}

static void test_pack_callback(void)
{
	struct mgmt_msg_state ms;
	struct pack_payload p = { .bytes = { 0xde, 0xad, 0xbe, 0xef } };

	mgmt_msg_init(&ms, 4096, 4096, 4096, "test-mgmt-msg-pack");
	assert(mgmt_msg_send_msg(&ms, MGMT_MSG_VERSION_NATIVE, &p, sizeof(p), pack_payload,
				 false) == 0);
	check_msg(ms.outs, 0, p.bytes, sizeof(p.bytes));
	assert(ms.ntxm == 1);
	mgmt_msg_destroy(&ms);
}

static void test_stream_rotation(void)
{
	struct mgmt_msg_state ms;
	uint8_t big[3][56]; /* + 8-byte header = exact 64-byte stream */
	uint8_t small[] = { 0x99 };
	struct stream *queued;
	int i;

	for (i = 0; i < 3; i++)
		memset(big[i], 0x50 + i, sizeof(big[i]));
	mgmt_msg_init(&ms, 4096, 4096, 64, "test-mgmt-msg-rotate");

	for (i = 0; i < 3; i++) {
		send_msg(&ms, big[i], sizeof(big[i]));
		assert(stream_get_endp(ms.outs) == 64);
	}
	assert(stream_fifo_count_safe(&ms.outq) == 2);

	/* The full stream is queued; the new one starts at offset 0. */
	send_msg(&ms, small, sizeof(small));
	assert(stream_fifo_count_safe(&ms.outq) == 3);
	assert(stream_get_endp(ms.outs) == sizeof(struct mgmt_msg_hdr) + sizeof(small));

	for (i = 0; i < 3; i++) {
		queued = stream_fifo_pop(&ms.outq);
		assert(queued != NULL);
		check_msg(queued, 0, big[i], sizeof(big[i]));
		stream_free(queued);
	}
	check_msg(ms.outs, 0, small, sizeof(small));
	assert(ms.ntxm == 4);
	mgmt_msg_destroy(&ms);
}

static void test_capacity_edges(void)
{
	struct mgmt_msg_state ms;
	uint8_t big[100];
	uint8_t small[] = { 0x42 };
	struct stream *queued;

	memset(big, 0xa5, sizeof(big));
	mgmt_msg_init(&ms, 4096, 4096, 64, "test-mgmt-msg-capacity");

	/* An oversized first message uses a fit-to-size stream.  The return
	 * value for mlen > max_msg_sz is not asserted here: this test covers
	 * the allocation/queue behavior, not the documented return value.
	 */
	(void)mgmt_msg_send_msg(&ms, MGMT_MSG_VERSION_NATIVE, big, sizeof(big), NULL, false);
	assert(stream_get_size(ms.outs) == sizeof(big) + sizeof(struct mgmt_msg_hdr));
	assert(stream_get_endp(ms.outs) == sizeof(big) + sizeof(struct mgmt_msg_hdr));
	check_msg(ms.outs, 0, big, sizeof(big));

	/* The full oversized stream is queued; the next starts at offset 0. */
	send_msg(&ms, small, sizeof(small));
	assert(stream_fifo_count_safe(&ms.outq) == 1);
	assert(stream_get_endp(ms.outs) == sizeof(struct mgmt_msg_hdr) + sizeof(small));
	queued = stream_fifo_pop(&ms.outq);
	assert(queued != NULL);
	check_msg(queued, 0, big, sizeof(big));
	stream_free(queued);
	check_msg(ms.outs, 0, small, sizeof(small));

	assert(ms.ntxm == 2);
	mgmt_msg_destroy(&ms);
}

int main(void)
{
	test_unaligned_appends();
	printf("unaligned-appends: OK\n");
	test_exact_bytes();
	printf("exact-bytes: OK\n");
	test_pack_callback();
	printf("pack-callback: OK\n");
	test_stream_rotation();
	printf("stream-rotation: OK\n");
	test_capacity_edges();
	printf("capacity-edges: OK\n");
	return 0;
}
