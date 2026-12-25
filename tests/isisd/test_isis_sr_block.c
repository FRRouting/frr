// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * SR Global Block and SR Local Block sub-TLVs of the Router Capability TLV
 * (RFC 8667 sections 3.1 and 3.3): a malformed or out of range block must be
 * left empty, and must not hide a valid one that follows.
 */
#include <zebra.h>

#include "memory.h"
#include "sbuf.h"
#include "stream.h"

#include "isisd/isis_circuit.h"
#include "isisd/isis_tlvs.h"

#include "test_common.h"

struct block {
	uint32_t range_size;
	uint8_t sid_len;
	uint32_t lower_bound;
	/* octets after the SID/Label length, 3 or 4 */
	uint8_t lower_bound_len;
};

static const struct test_case {
	const char *name;
	struct block blocks[2];
	uint32_t range_size;
	uint32_t lower_bound;
} tests[] = {
	{ "label", { { 8000, 3, 16000, 3 } }, 8000, 16000 },
	{ "index", { { 8000, 4, 16000, 4 } }, 8000, 16000 },
	{ "whole label space", { { 1048560, 3, 16, 3 } }, 1048560, 16 },
	{ "only the first valid block is used",
	  { { 8000, 3, 16000, 3 }, { 100, 3, 50000, 3 } },
	  8000,
	  16000 },
	{ "empty range", { { 0, 3, 16000, 3 } } },
	{ "reserved labels", { { 100, 3, 15, 3 } } },
	{ "range past the label space", { { 1048561, 3, 16, 3 } } },
	{ "lower bound past the label space", { { 1, 4, 1048576, 4 } } },
	{ "end of the range wraps", { { 0x200, 4, 0xffffff00, 4 } } },
	{ "label length in a longer sub-TLV", { { 8000, 3, 16000, 4 } } },
	{ "index length in a shorter sub-TLV", { { 8000, 4, 16000, 3 } } },
	{ "unknown length", { { 8000, 5, 16000, 4 } } },
	{ "malformed, then valid", { { 100, 5, 0, 4 }, { 8000, 3, 16000, 3 } }, 8000, 16000 },
};

static void put_block(struct stream *s, uint8_t type, const struct block *b)
{
	stream_putc(s, type);
	stream_putc(s, 6 + b->lower_bound_len);
	stream_putc(s, 0);
	stream_put3(s, b->range_size);
	stream_putc(s, 1); /* SID/Label sub-TLV */
	stream_putc(s, b->sid_len);
	if (b->lower_bound_len == 3)
		stream_put3(s, b->lower_bound);
	else
		stream_putl(s, b->lower_bound);
}

static bool run_test(const struct test_case *t, uint8_t type)
{
	bool is_srgb = type == ISIS_SUBTLV_SID_LABEL_RANGE;
	const struct isis_sr_block *block;
	struct stream *s = stream_new(64);
	struct isis_tlvs *tlvs;
	const char *log;
	bool ok;

	stream_putc(s, ISIS_TLV_ROUTER_CAPABILITY);
	stream_putc(s, 0);
	stream_putl(s, 0x0a000001);
	stream_putc(s, 0);
	for (size_t i = 0; i < array_size(t->blocks); i++)
		if (t->blocks[i].lower_bound_len)
			put_block(s, type, &t->blocks[i]);
	/* A sub-TLV after the blocks, to check that they are fully consumed */
	stream_putc(s, ISIS_SUBTLV_NODE_MSD);
	stream_putc(s, 2);
	stream_putc(s, MSD_TYPE_BASE_MPLS_IMPOSITION);
	stream_putc(s, 10);
	stream_putc_at(s, 1, stream_get_endp(s) - 2);

	assert(!isis_unpack_tlvs(STREAM_READABLE(s), s, &tlvs, &log));
	assert(tlvs->router_cap);
	block = is_srgb ? &tlvs->router_cap->srgb : &tlvs->router_cap->srlb;
	ok = block->range_size == t->range_size && block->lower_bound == t->lower_bound &&
	     tlvs->router_cap->msd == 10;

	if (ok)
		printf("%s, %s: ok\n", is_srgb ? "SRGB" : "SRLB", t->name);
	else
		printf("%s, %s: failed, base %u range %u, expected base %u range %u\n",
		       is_srgb ? "SRGB" : "SRLB", t->name, block->lower_bound, block->range_size,
		       t->lower_bound, t->range_size);

	isis_free_tlvs(tlvs);
	stream_free(s);
	return ok;
}

int main(int argc, char **argv)
{
	int failed = 0;

	for (size_t i = 0; i < array_size(tests); i++) {
		failed += !run_test(&tests[i], ISIS_SUBTLV_SID_LABEL_RANGE);
		failed += !run_test(&tests[i], ISIS_SUBTLV_SRLB);
	}

	isis_tlvs_terminate();
	printf("failures: %d\n", failed);
	return failed;
}
