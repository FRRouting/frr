// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>

#define zclient_send_mlag_data capture_mlag_data
#include "pimd/pim_zpthread.c"
#undef zclient_send_mlag_data

static struct pim_router test_router;
struct pim_router *router = &test_router;
struct zclient *pim_zclient;

#define MAX_RECORDS 2048
static uint32_t expected_types[MAX_RECORDS];
static unsigned int expected_count;
static unsigned int received_count;
static unsigned int failures;
static unsigned int cases;
static unsigned int failed_cases;
static const char *case_name;

static void record_failure(const char *reason)
{
	if (failures < 12)
		fprintf(stderr, "%s: %s\n", case_name, reason);
	failures++;
}

enum zclient_send_status capture_mlag_data(struct zclient *client, struct stream *buffer)
{
	struct stream *copy;
	struct mlag_msg header;
	size_t length;
	uint32_t type;
	unsigned int i;

	/* The existing overflow/type-change paths may flush an empty buffer. */
	if (!stream_get_endp(buffer))
		return ZCLIENT_SEND_SUCCESS;

	copy = stream_dup(buffer);
	stream_set_getp(copy, 0);
	if (mlag_lib_decode_mlag_hdr(copy, &header, &length)) {
		record_failure("invalid header");
		stream_free(copy);
		return ZCLIENT_SEND_FAILURE;
	}
	if (header.msg_type == MLAG_REGISTER || header.msg_type == MLAG_DEREGISTER) {
		if (header.msg_cnt != 1 || stream_get_getp(copy) != stream_get_endp(copy) ||
		    received_count >= expected_count ||
		    expected_types[received_count] != header.msg_type)
			record_failure("control message was lost, bulked or reordered");
		received_count++;
		stream_free(copy);
		return ZCLIENT_SEND_SUCCESS;
	}

	type = header.msg_type == MLAG_MROUTE_ADD_BULK ? MLAG_MROUTE_ADD : MLAG_MROUTE_DEL;
	for (i = 0; i < header.msg_cnt; i++) {
		uint32_t id;
		int result;

		if (type == MLAG_MROUTE_ADD) {
			struct mlag_mroute_add add = {};

			result = mlag_lib_decode_mroute_add(copy, &add, &length);
			id = add.source_ip;
		} else {
			struct mlag_mroute_del del = {};

			result = mlag_lib_decode_mroute_del(copy, &del, &length);
			id = del.source_ip;
		}
		if (result || received_count >= expected_count || id != received_count + 1 ||
		    type != expected_types[received_count])
			record_failure("record missing, duplicated, reordered or mistyped");
		received_count++;
	}
	if (stream_get_getp(copy) != stream_get_endp(copy))
		record_failure("advertised count leaves unconsumed payload");
	stream_free(copy);
	return ZCLIENT_SEND_SUCCESS;
}

static void enqueue_record(uint32_t type, uint32_t id)
{
	struct stream *message = stream_new(256);

	stream_putl(message, type);
	if (type == MLAG_REGISTER || type == MLAG_DEREGISTER) {
		stream_fifo_push_safe(router->mlag_fifo, message);
		return;
	}

	stream_put(message, NULL, VRF_NAMSIZ);
	stream_putl(message, id);
	stream_putl(message, 0xef010101);
	if (type == MLAG_MROUTE_ADD)
		stream_putl(message, 100);
	stream_putl(message, MLAG_OWNER_VXLAN);
	if (type == MLAG_MROUTE_ADD) {
		stream_putc(message, false);
		stream_putc(message, true);
	}
	stream_putl(message, VRF_DEFAULT);
	stream_put(message, NULL, IFNAMSIZ);
	stream_fifo_push_safe(router->mlag_fifo, message);
}

static void run_case(const char *name, const uint32_t *types, unsigned int count)
{
	unsigned int i;

	unsigned int failures_before = failures;

	case_name = name;
	expected_count = count;
	received_count = 0;
	cases++;
	router->mlag_fifo = stream_fifo_new();
	router->mlag_stream = stream_new(MLAG_BUF_LIMIT);
	for (i = 0; i < count; i++) {
		expected_types[i] = types[i];
		enqueue_record(types[i], i + 1);
	}
	do {
		pim_mlag_zthread_handler(NULL);
	} while (stream_fifo_count_safe(router->mlag_fifo));
	if (received_count != expected_count)
		record_failure("not every queued record reached the consumer");
	if (mlag_bulk_cnt || stream_get_endp(router->mlag_stream))
		record_failure("batch state was not reset");
	stream_fifo_free(router->mlag_fifo);
	stream_free(router->mlag_stream);
	if (failures != failures_before)
		failed_cases++;
}

int main(int argc, char **argv)
{
	uint32_t types[MAX_RECORDS];
	unsigned int length, pattern, i, cut, before, after;
	const unsigned int boundaries[] = { 1,	2,  3,	20,  21,  22,  23,  24,	 25,
					    49, 50, 99, 100, 101, 199, 200, 201, 1000 };

	const uint32_t transitions[] = { MLAG_REGISTER, MLAG_DEREGISTER, MLAG_MROUTE_ADD,
					 MLAG_MROUTE_DEL };

	for (before = 0; before < array_size(transitions); before++) {
		for (after = 0; after < array_size(transitions); after++) {
			types[0] = types[1] = transitions[before];
			types[2] = types[3] = transitions[after];
			run_case("control/route transition", types, 4);
		}
	}

	types[0] = types[1] = MLAG_MROUTE_DEL;
	types[2] = types[3] = MLAG_MROUTE_ADD;
	run_case("DEL,DEL,ADD,ADD", types, 4);

	for (length = 0; length <= 8; length++) {
		for (pattern = 0; pattern < (1U << length); pattern++) {
			for (i = 0; i < length; i++)
				types[i] = pattern & (1U << i) ? MLAG_MROUTE_ADD : MLAG_MROUTE_DEL;
			run_case("short sequence", types, length);
		}
	}
	for (i = 0; i < array_size(boundaries); i++) {
		length = boundaries[i];
		for (cut = 0; cut <= length; cut++) {
			unsigned int j;

			for (j = 0; j < length; j++)
				types[j] = j < cut ? MLAG_MROUTE_DEL : MLAG_MROUTE_ADD;
			run_case("delete/add boundary", types, length);
			for (j = 0; j < length; j++)
				types[j] = j < cut ? MLAG_MROUTE_ADD : MLAG_MROUTE_DEL;
			run_case("add/delete boundary", types, length);
		}
	}
	printf("%u cases, %u failed cases\n", cases, failed_cases);
	return failures ? 1 : 0;
}
