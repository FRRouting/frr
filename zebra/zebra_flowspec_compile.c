// SPDX-License-Identifier: GPL-2.0-or-later
/* IPv4 FlowSpec compiler. Keep the wire parser free of daemon/kernel state. */
#include <zebra.h>
#include "printfrr.h"
#include "zapi_flowspec.h"
#include "zebra_flowspec_compile.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct range {
	unsigned int lo, hi;
};
struct operator_list {
	const uint8_t *data;
	size_t len;
};

struct rule {
	char src[32], dst[32];
	struct operator_list num[13];
	struct operator_list protocol, flags, fragment;
	bool payload;
	uint8_t otype, size;
	uint16_t offset;
	const uint8_t *content, *mask;
};

static size_t component_size(const uint8_t *component)
{
	if (*component <= 2)
		return 2 + (component[1] + 7) / 8;
	if (*component == 14)
		return 5 + 2 * component[4];

	const uint8_t *op = component + 1;
	bool end;

	do {
		end = *op & 0x80;
		op += 1 + (1U << ((*op >> 4) & 3));
	} while (!end);
	return op - component;
}

static int prefix_cmp(const uint8_t *a, const uint8_t *b)
{
	unsigned int bits = MIN(a[0], b[0]);
	unsigned int bytes = bits / 8;
	int cmp = memcmp(a + 1, b + 1, bytes);

	if (cmp)
		return cmp;
	if (bits % 8) {
		unsigned int mask = 0xff << (8 - bits % 8);

		cmp = (int)(a[bytes + 1] & mask) - (int)(b[bytes + 1] & mask);
		if (cmp)
			return cmp;
	}
	return b[0] - a[0];
}

static int content_cmp(const uint8_t *a, const uint8_t *b)
{
	int cmp = b[3] - a[3];

	if (cmp)
		return cmp;
	cmp = (b[0] & 0x0f) - (a[0] & 0x0f);
	if (cmp)
		return cmp;
	cmp = ((b[1] << 8) | b[2]) - ((a[1] << 8) | a[2]);
	if (cmp)
		return cmp;
	/* The equal-length Content bytes immediately precede the Mask bytes. */
	return memcmp(a + 4, b + 4, 2 * a[3]);
}

int zebra_flowspec_nlri_cmp(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
	/* RFC 8955 section 5.1, with the Packet Content type-specific ordering. */
	while (a_len && b_len) {
		int cmp = a[0] - b[0];
		size_t a_size, b_size;

		if (cmp)
			return cmp;
		a_size = component_size(a);
		b_size = component_size(b);
		if (a[0] <= 2)
			cmp = prefix_cmp(a + 1, b + 1);
		else if (a[0] == 14)
			cmp = content_cmp(a + 1, b + 1);
		else {
			cmp = memcmp(a + 1, b + 1, MIN(a_size, b_size) - 1);
			if (!cmp && a_size != b_size)
				cmp = a_size > b_size ? -1 : 1;
		}
		if (cmp)
			return cmp;
		a += a_size;
		b += b_size;
		a_len -= a_size;
		b_len -= b_size;
	}
	return (b_len != 0) - (a_len != 0);
}

int zebra_flowspec_add_arg(struct fsc_spec *s, const char *format, ...)
{
	va_list ap;
	ssize_t n;

	if (s->argc + 1 >= FSC_MAX_ARGS || s->used >= sizeof(s->text))
		return -1;
	va_start(ap, format);
	n = vsnprintfrr(s->text + s->used, sizeof(s->text) - s->used, format, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= sizeof(s->text) - s->used)
		return -1;
	s->argv[s->argc++] = s->text + s->used;
	s->used += n + 1;
	s->argv[s->argc] = NULL;
	return 0;
}

static int parse(const uint8_t *p, size_t len, struct rule *r)
{
	size_t pos = 0;
	unsigned int previous = 0;

	memset(r, 0, sizeof(*r));

	while (pos < len) {
		unsigned int kind = p[pos++];

		if (kind <= previous || kind > 14 || kind == 13)
			return -1;
		previous = kind;
		if (kind == 1 || kind == 2) {
			uint8_t ip[4] = { 0 };
			char address[INET_ADDRSTRLEN];
			unsigned int bits, bytes;

			if (pos == len)
				return -1;
			bits = p[pos++];
			bytes = (bits + 7) / 8;
			if (bits > 32 || bytes > len - pos)
				return -1;
			memcpy(ip, p + pos, bytes);
			pos += bytes;
			if (bytes && bits % 8)
				ip[bytes - 1] &= 0xff << (8 - bits % 8);
			if (!inet_ntop(AF_INET, ip, address, sizeof(address)))
				return -1;
			snprintfrr(kind == 1 ? r->dst : r->src, sizeof(r->dst), "%s/%u", address,
				   bits);
			continue;
		}
		if (kind == 14) {
			unsigned int n;
			bool any = false;

			if (len - pos < 4)
				return -1;
			r->otype = p[pos] & 15;
			r->offset = (p[pos + 1] << 8) | p[pos + 2];
			r->size = p[pos + 3];
			n = 4 + 2 * r->size;
			if ((p[pos] >> 4) != 1 || r->otype > 3 || !r->size || n > len - pos)
				return -1;
			r->content = p + pos + 4;
			r->mask = r->content + r->size;
			for (unsigned int i = 0; i < r->size; i++)
				any |= r->mask[i] != 0;
			if (!any)
				return -1;
			r->payload = true;
			pos += n;
			continue;
		}
		struct operator_list *expr = kind == 3	  ? &r->protocol
					     : kind == 9  ? &r->flags
					     : kind == 12 ? &r->fragment
							  : &r->num[kind];

		expr->data = p + pos;
		expr->len = fsc_operator_list_size(expr->data, len - pos, kind);
		if (!expr->len)
			return -1;
		pos += expr->len;
	}
	return previous ? 0 : -1;
}

static uint64_t operator_value(const uint8_t *data, size_t width)
{
	uint64_t value = 0;

	for (size_t i = 0; i < width; i++)
		value = (value << 8) | data[i];
	return value;
}

static bool expression_matches(const struct operator_list *expr, unsigned int data,
			       uint32_t bitmask)
{
	bool group = true;

	for (size_t offset = 0; offset < expr->len;) {
		uint8_t op = expr->data[offset++];
		size_t width = 1U << ((op >> 4) & 3);
		uint64_t value = operator_value(expr->data + offset, width);
		bool matches;

		if (offset > 1 && !(op & 0x40)) {
			if (group)
				return true;
			group = true;
		}
		if (bitmask) {
			value &= bitmask;
			matches = (op & 1) ? (data & value) == value : (data & value) != 0;
			if (op & 2)
				matches = !matches;
		} else {
			matches = ((op & 1) && data == value) || ((op & 2) && data > value) ||
				  ((op & 4) && data < value);
		}
		group &= matches;
		offset += width;
	}
	return group;
}

static int compare_boundaries(const void *a, const void *b)
{
	unsigned int left = *(const unsigned int *)a;
	unsigned int right = *(const unsigned int *)b;

	return (left > right) - (left < right);
}

static unsigned int numeric_ranges(const struct operator_list *expr, unsigned int maximum,
				   struct range *ranges)
{
	/* Each operand adds at most two boundaries and occupies at least two bytes.
	 * An expression's value is constant between consecutive boundaries.
	 */
	unsigned int boundaries[FSC_NLRI_MAX + 2] = { 0, maximum + 1 };
	unsigned int count = 2, used = 0;

	for (size_t offset = 0; offset < expr->len;) {
		uint8_t op = expr->data[offset++];
		size_t width = 1U << ((op >> 4) & 3);
		uint64_t value = operator_value(expr->data + offset, width);

		if (value > maximum || (op & 8))
			return 0;
		boundaries[count++] = value;
		boundaries[count++] = value + 1;
		offset += width;
	}
	qsort(boundaries, count, sizeof(*boundaries), compare_boundaries);
	for (unsigned int i = 1; i < count; i++) {
		unsigned int lo = boundaries[i - 1];
		unsigned int end = boundaries[i];

		if (lo == end || !expression_matches(expr, lo, 0))
			continue;
		if (used && ranges[used - 1].hi + 1 == lo)
			ranges[used - 1].hi = end - 1;
		else
			ranges[used++] = (struct range){ lo, end - 1 };
	}
	return used;
}

static int format_ranges(char *text, size_t size, const struct range *ranges, unsigned int count)
{
	size_t used = 0;

	for (unsigned int i = 0; i < count; i++) {
		int n = snprintfrr(text + used, size - used, "%s%u", i ? "," : "", ranges[i].lo);

		if (n < 0 || (size_t)n >= size - used)
			return -1;
		used += n;
		if (ranges[i].hi == ranges[i].lo)
			continue;
		n = snprintfrr(text + used, size - used, ":%u", ranges[i].hi);
		if (n < 0 || (size_t)n >= size - used)
			return -1;
		used += n;
	}
	return 0;
}

static int add_u32_ranges(struct fsc_spec *s, const char *location, const struct range *ranges,
			  unsigned int count)
{
	char values[15 * sizeof("65535:65535,")];

	if (format_ranges(values, sizeof(values), ranges, count))
		return -1;
	return zebra_flowspec_add_arg(s, "-m") || zebra_flowspec_add_arg(s, "u32") ||
	       zebra_flowspec_add_arg(s, "--u32") ||
	       zebra_flowspec_add_arg(s, "%s=%s", location, values);
}

static int add_numeric_match(struct fsc_spec *s, const struct operator_list *expr,
			     unsigned int kind)
{
	/* Multiport accepts up to 15 ports, with a range using two slots.
	 * A u32 test accepts up to 10 alternative ranges.
	 */
	enum { MULTIPORT_SLOTS = 15, U32_RANGES = 10 };
	static const char *const locations[] = {
		[7] = "0>>22&0x3c@0>>24&0xff",
		[8] = "0>>22&0x3c@0>>16&0xff",
		[10] = "0&0xffff",
		[11] = "0>>16&0xfc>>2",
	};
	struct range ranges[FSC_NLRI_MAX / 2 + 1];
	unsigned int maximum = kind <= 6 || kind == 10 ? UINT16_MAX : kind == 11 ? 63 : UINT8_MAX;
	unsigned int count = numeric_ranges(expr, maximum, ranges);

	if (!count)
		return -1;
	if (kind <= 6) {
		unsigned int slots = count;
		char values[MULTIPORT_SLOTS * sizeof("65535:65535,")];
		const char *option = kind == 4 ? "--ports" : kind == 5 ? "--dports" : "--sports";

		for (unsigned int i = 0; i < count; i++)
			slots += ranges[i].lo != ranges[i].hi;
		if (slots > MULTIPORT_SLOTS || format_ranges(values, sizeof(values), ranges, count))
			return -1;
		return zebra_flowspec_add_arg(s, "-m") || zebra_flowspec_add_arg(s, "multiport") ||
		       zebra_flowspec_add_arg(s, "%s", option) ||
		       zebra_flowspec_add_arg(s, "%s", values);
	}
	if (kind == 10 && count == 1)
		return zebra_flowspec_add_arg(s, "-m") || zebra_flowspec_add_arg(s, "length") ||
		       zebra_flowspec_add_arg(s, "--length") ||
		       zebra_flowspec_add_arg(s, "%u:%u", ranges[0].lo, ranges[0].hi);
	if (count <= U32_RANGES)
		return add_u32_ranges(s, locations[kind], ranges, count);

	/* Each u32 test checks a distinct interval and allows every value
	 * outside that interval. Their conjunction preserves the full union.
	 */
	unsigned int first = 0;
	const unsigned int chunk = U32_RANGES - 2;

	for (unsigned int i = 0; i < count; i += chunk) {
		struct range allowed[U32_RANGES];
		unsigned int size = MIN(chunk, count - i), used = 0;
		unsigned int end = ranges[i + size - 1].hi + 1;

		if (first)
			allowed[used++] = (struct range){ 0, first - 1 };
		memcpy(allowed + used, ranges + i, size * sizeof(*ranges));
		used += size;
		if (i + size < count)
			allowed[used++] = (struct range){ end, maximum };
		if (add_u32_ranges(s, locations[kind], allowed, used))
			return -1;
		first = end;
	}
	return 0;
}

#define FSC_BPF_MAX_INSNS 64

struct flowspec_bpf {
	char code[24576];
	size_t used;
	unsigned int count;
};

static int append_bpf_instruction(struct flowspec_bpf *bpf, unsigned int opcode, unsigned int jt,
				  unsigned int value)
{
	ssize_t written;

	written = snprintfrr(bpf->code + bpf->used, sizeof(bpf->code) - bpf->used, ",%u %u 0 %u",
			     opcode, jt, value);
	if (written < 0 || (size_t)written >= sizeof(bpf->code) - bpf->used)
		return -1;
	bpf->used += written;
	bpf->count++;
	return 0;
}

static int append_bpf_match(struct fsc_spec *s, const struct flowspec_bpf *bpf)
{
	return bpf->count > FSC_BPF_MAX_INSNS || zebra_flowspec_add_arg(s, "-m") ||
	       zebra_flowspec_add_arg(s, "bpf") || zebra_flowspec_add_arg(s, "--bytecode") ||
	       zebra_flowspec_add_arg(s, "%u%s", bpf->count, bpf->code);
}

static int append_bpf_minimum(struct flowspec_bpf *bpf, unsigned int opcode, unsigned int value)
{
	/* Skip the local reject if the accumulator reaches the minimum. */
	return append_bpf_instruction(bpf, opcode, 1, value) ||
	       append_bpf_instruction(bpf, 0x06, 0, 0);
}

static int append_tcp_payload_offset(struct flowspec_bpf *bpf, bool first)
{
	/* X starts at the IPv4 header length. Add the TCP header length to it. */
	if (append_bpf_instruction(bpf, 0x50, 0, 12) ||	    /* ldb [X + 12] */
	    append_bpf_instruction(bpf, 0x54, 0, 0xf0) ||   /* and #0xf0 */
	    append_bpf_instruction(bpf, 0x74, 0, 2) ||	    /* rsh #2: words to bytes */
	    (first && append_bpf_minimum(bpf, 0x35, 20)) || /* jge #20 */
	    append_bpf_instruction(bpf, 0x0c, 0, 0) ||	    /* add X */
	    append_bpf_instruction(bpf, 0x07, 0, 0))	    /* tax */
		return -1;
	return 0;
}

static int append_transport_bounds(struct flowspec_bpf *bpf, uint8_t otype, unsigned int window_end)
{
	/* UDP Length bounds the payload even if there are more IPv4 payload bytes. */
	if (otype == 2 && (append_bpf_instruction(bpf, 0x48, 0, 4) || /* ldh [X + 4] */
			   append_bpf_minimum(bpf, 0x35, window_end)))
		return -1;

	/* Within this IPv4 packet or initial fragment, require the whole window.
	 * X is the start of the UDP header or TCP payload, respectively.
	 */
	if (append_bpf_instruction(bpf, 0x28, 0, 2) || /* ldh [2]: IPv4 total length */
	    append_bpf_minimum(bpf, 0x3d, 0) ||	       /* jge X: prevent underflow */
	    append_bpf_instruction(bpf, 0x1c, 0, 0) || /* sub X */
	    append_bpf_minimum(bpf, 0x35, window_end))
		return -1;
	return 0;
}

/* xt_bpf reads the IPv4 network header. Local rejects keep jumps within 8 bits. */
static int append_packet_content_chunk(struct fsc_spec *s, const struct rule *r,
				       unsigned int start, unsigned int end)
{
	struct flowspec_bpf bpf = {};
	unsigned int load = 0x30, base = r->offset;
	bool first = start == 0;

	if (r->otype) {
		/* ldxb 4*([0]&0xf): IPv4 IHL, including any options. */
		if (append_bpf_instruction(&bpf, 0xb1, 0, 0))
			return -1;
		load = 0x50;
		if (r->otype == 2)
			base += 8;
		if (r->otype == 3 && append_tcp_payload_offset(&bpf, first))
			return -1;
	}
	if (first) {
		unsigned int window_end = base + r->size;

		if (r->otype >= 2 && append_transport_bounds(&bpf, r->otype, window_end))
			return -1;
		/* The buffer must include even a masked-out last byte. */
		if (append_bpf_instruction(&bpf, load, 0, window_end - 1))
			return -1;
	}
	for (unsigned int i = start; i < end; i++) {
		if (!r->mask[i])
			continue;
		if (append_bpf_instruction(&bpf, load, 0, base + i))
			return -1;
		if (r->mask[i] != 255 && append_bpf_instruction(&bpf, 0x54, 0, r->mask[i]))
			return -1;
		if (append_bpf_instruction(&bpf, 0x15, 1, r->content[i] & r->mask[i]) ||
		    append_bpf_instruction(&bpf, 0x06, 0, 0))
			return -1;
	}
	if (append_bpf_instruction(&bpf, 0x06, 0, UINT32_MAX) || append_bpf_match(s, &bpf))
		return -1;
	return 0;
}

static int append_packet_content_match(struct fsc_spec *s, const struct rule *r)
{
	/* xt_bpf's inline program ABI permits only 64 instructions per match.
	 * AND several bounded matches inside one iptables rule.
	 */
	for (unsigned int start = 0; start < r->size; start += 12) {
		unsigned int end = MIN(start + 12, r->size);
		bool any = false;

		for (unsigned int i = start; i < end; i++)
			any |= r->mask[i] != 0;
		if ((start == 0 || any) && append_packet_content_chunk(s, r, start, end))
			return -1;
	}
	return 0;
}

/* The accumulator holds the selected header bits. X is the bit index
 * within a 32-bit lookup word. Each bounded program checks disjoint spans
 * of words and accepts values outside its spans.
 */
static int append_bitmap_span(struct flowspec_bpf *bpf, unsigned int first, unsigned int end,
			      uint32_t word)
{
	return append_bpf_instruction(bpf, 0x35, 1, first) || /* jge first */
	       append_bpf_instruction(bpf, 0x06, 0, UINT32_MAX) ||
	       append_bpf_instruction(bpf, 0x35, 4, end) ||  /* jge end */
	       append_bpf_instruction(bpf, 0x00, 0, word) || /* ld #word */
	       append_bpf_instruction(bpf, 0x7c, 0, 0) ||    /* rsh X */
	       append_bpf_instruction(bpf, 0x54, 0, 1) ||    /* and #1 */
	       append_bpf_instruction(bpf, 0x16, 0, 0);	     /* ret A */
}

static int append_bitmap_match(struct fsc_spec *s, const struct operator_list *expr, bool tcp)
{
	struct flowspec_bpf prefix = {}, bpf;
	uint32_t words[128] = {};
	unsigned int mask = UINT8_MAX;
	unsigned int count;
	bool added = false;

	if (tcp) {
		mask = 0;
		for (size_t offset = 0; offset < expr->len;) {
			size_t width = 1U << ((expr->data[offset++] >> 4) & 3);

			mask |= operator_value(expr->data + offset, width) & 0x0fff;
			offset += width;
		}
		/* X is the IPv4 header length. Read the two TCP flag octets. */
		if (append_bpf_instruction(&prefix, 0xb1, 0, 0) ||
		    append_transport_bounds(&prefix, 3, 14) ||
		    append_bpf_instruction(&prefix, 0x48, 0, 12) ||
		    append_bpf_instruction(&prefix, 0x54, 0, mask))
			return -1;
	} else if (append_bpf_instruction(&prefix, 0x30, 0, 9)) {
		return -1;
	}

	count = mask / 32 + 1;
	for (unsigned int i = 0; i < count * 32; i++)
		if (expression_matches(expr, i & mask, tcp ? UINT16_MAX : 0))
			words[i / 32] |= UINT32_C(1) << (i % 32);

	if (append_bpf_instruction(&prefix, 0x02, 0, 0) || /* st M[0] */
	    append_bpf_instruction(&prefix, 0x54, 0, 31) ||
	    append_bpf_instruction(&prefix, 0x07, 0, 0) || /* tax */
	    append_bpf_instruction(&prefix, 0x60, 0, 0))   /* ld M[0] */
		return -1;

	bpf = prefix;
	for (unsigned int first = 0, end; first < count; first = end) {
		for (end = first + 1; end < count && words[end] == words[first]; end++)
			;
		if (words[first] == UINT32_MAX)
			continue;
		/* Leave space for this seven-instruction span and the final return. */
		if (bpf.count + 8 > FSC_BPF_MAX_INSNS) {
			if (append_bpf_instruction(&bpf, 0x06, 0, UINT32_MAX) ||
			    append_bpf_match(s, &bpf))
				return -1;
			bpf = prefix;
		}
		if (append_bitmap_span(&bpf, first * 32, end * 32, words[first]))
			return -1;
		added = true;
	}
	/* Even an unconditional TCP expression requires readable flag octets. */
	if (!added && !tcp)
		return 0;
	return append_bpf_instruction(&bpf, 0x06, 0, UINT32_MAX) || append_bpf_match(s, &bpf);
}

static int append_fragment_match(struct fsc_spec *s, const struct operator_list *expr)
{
	struct flowspec_bpf bpf = {};
	uint32_t allowed = 0;

	for (unsigned int state = 0; state < 8; state++) {
		bool mf = state & 2;
		bool offset = state & 1;
		unsigned int flags = (state & 4) ? 1 : 0; /* DF */

		if (offset)
			flags |= mf ? 2 : 10; /* IsF, and LF if MF is clear. */
		else if (mf)
			flags |= 4; /* FF */
		if (expression_matches(expr, flags, 0x0f))
			allowed |= UINT32_C(1) << state;
	}
	/* Index the bitmap with DF, MF and a boolean nonzero fragment offset. */
	return append_bpf_instruction(&bpf, 0x28, 0, 6) || /* ldh [6] */
	       append_bpf_instruction(&bpf, 0x02, 0, 0) ||
	       append_bpf_instruction(&bpf, 0x54, 0, 0x6000) ||
	       append_bpf_instruction(&bpf, 0x74, 0, 12) ||
	       append_bpf_instruction(&bpf, 0x07, 0, 0) ||
	       append_bpf_instruction(&bpf, 0x60, 0, 0) ||
	       append_bpf_instruction(&bpf, 0x54, 0, 0x1fff) ||
	       append_bpf_instruction(&bpf, 0x15, 1, 0) ||
	       append_bpf_instruction(&bpf, 0x00, 0, 1) ||
	       append_bpf_instruction(&bpf, 0x0c, 0, 0) ||
	       append_bpf_instruction(&bpf, 0x07, 0, 0) ||
	       append_bpf_instruction(&bpf, 0x00, 0, allowed) ||
	       append_bpf_instruction(&bpf, 0x7c, 0, 0) ||
	       append_bpf_instruction(&bpf, 0x54, 0, 1) ||
	       append_bpf_instruction(&bpf, 0x16, 0, 0) || append_bpf_match(s, &bpf);
}

static int matches(struct fsc_spec *s, const struct rule *r, int proto)
{
	if (r->src[0]) {
		{
			if (zebra_flowspec_add_arg(s, "-s"))
				return -1;
		}
		if (zebra_flowspec_add_arg(s, "%s", r->src))
			return -1;
	}
	if (r->dst[0]) {
		{
			if (zebra_flowspec_add_arg(s, "-d"))
				return -1;
		}
		if (zebra_flowspec_add_arg(s, "%s", r->dst))
			return -1;
	}
	if (proto > 0) {
		{
			if (zebra_flowspec_add_arg(s, "-p"))
				return -1;
		}
		if (zebra_flowspec_add_arg(s, "%d", proto))
			return -1;
	} else if (r->protocol.len && append_bitmap_match(s, &r->protocol, false))
		return -1;
	for (unsigned int k = 4; k <= 11; k++) {
		if (k == 9) {
			if (r->flags.len && append_bitmap_match(s, &r->flags, true))
				return -1;
			continue;
		}
		if (!r->num[k].len)
			continue;
		if ((k <= 6 && proto != 6 && proto != 17) || add_numeric_match(s, &r->num[k], k))
			return -1;
	}
	if (r->fragment.len && append_fragment_match(s, &r->fragment))
		return -1;
	/* Transport-relative tests cannot inspect non-initial fragments. */
	if ((r->payload && (r->otype == 2 || r->otype == 3)) || r->num[7].len || r->num[8].len ||
	    r->flags.len) {
		const struct range zero = {};

		if (add_u32_ranges(s, "4&0x1fff", &zero, 1))
			return -1;
	}
	return r->payload ? append_packet_content_match(s, r) : 0;
}

int zebra_flowspec_compile(const uint8_t *p, size_t len, const uint8_t *ecom,
			   size_t ecommunity_len, const char *id, struct fsc_plan *out)
{
	struct rule r;
	int protocols[2] = { -1, -1 }, required = -1, action = 0;
	unsigned int count = 1;
	float rate = 0;

	memset(out, 0, sizeof(*out));
	out->dscp = -1;

	if (!p || len > FSC_NLRI_MAX || !ecom || !id || ecommunity_len % 8 || parse(p, len, &r))
		return -1;
	for (size_t i = 0; i < ecommunity_len; i += 8) {
		const uint8_t *e = ecom + i;

		if (e[0] == 0x80 && (e[1] == 6 || e[1] == 12)) {
			uint32_t bits = ((uint32_t)e[4] << 24) | ((uint32_t)e[5] << 16) |
					((uint32_t)e[6] << 8) | e[7];
			memcpy(&rate, &bits, sizeof(rate));
			if (!isfinite(rate))
				return -1;
			/* RFC 8955 requires negative rates to be decoded as discard. */
			if (action)
				return -1;
			action = rate <= 0 ? 1 : e[1] == 12 ? 3 : 2;
		} else if (e[0] == FSC_REDIRECT_IPV4_TYPE && e[1] == FSC_REDIRECT_IPV4_SUBTYPE) {
			if (out->redirect || !fsc_redirect_ipv4(e, FSC_ECOM_UNIT).s_addr)
				return -1;
			out->redirect = true;
		} else if ((e[0] == 0x80 || e[0] == 0x81 || e[0] == 0x82) && e[1] == 8) {
			uint32_t a, b;

			if (out->redirect)
				return -1;
			if (e[0] == 0x80) {
				a = (e[2] << 8) | e[3];
				b = ((uint32_t)e[4] << 24) | ((uint32_t)e[5] << 16) |
				    ((uint32_t)e[6] << 8) | e[7];
			} else if (e[0] == 0x81) {
				snprintfrr(out->target, sizeof(out->target), "%u.%u.%u.%u:%u",
					   e[2], e[3], e[4], e[5], (e[6] << 8) | e[7]);
				out->redirect = true;
				continue;
			} else {
				a = ((uint32_t)e[2] << 24) | ((uint32_t)e[3] << 16) |
				    ((uint32_t)e[4] << 8) | e[5];
				b = (e[6] << 8) | e[7];
			}
			snprintfrr(out->target, sizeof(out->target), "%u:%u", a, b);
			out->redirect = true;
		} else if (e[0] == 0x80 && e[1] == 7) {
			/* Sampling requires a separate dataplane implementation. */
			if (e[7] & 2)
				return -1;
			out->continue_matching |= (e[7] & 1) != 0;
		} else if (e[0] == 0x80 && e[1] == 9) {
			int dscp = e[7] & 0x3f;

			if (out->dscp >= 0 && out->dscp != dscp)
				return -1;
			out->dscp = dscp;
		} else if ((e[0] & 0xbf) == 0x80) {
			/* Never silently ignore an unknown FlowSpec action community. */
			return -1;
		}
	}
	if (!action && !out->redirect && out->dscp < 0)
		return -1;
	/* An unconditional discard makes the redirect unnecessary. */
	if (action == 1)
		out->redirect = false;
	if (r.payload && r.otype == 2)
		required = 17;
	if (r.payload && r.otype == 3)
		required = 6;
	if (r.num[7].len || r.num[8].len) {
		if (required >= 0 && required != 1)
			return -1;
		required = 1;
	}
	if (r.flags.len) {
		if (required >= 0 && required != 6)
			return -1;
		required = 6;
	}
	if (required >= 0 && !expression_matches(&r.protocol, required, 0))
		return -1;
	if (required >= 0)
		protocols[0] = required;
	else if (r.protocol.len == 2 && (r.protocol.data[0] & 7) == 1)
		protocols[0] = r.protocol.data[1];
	if (r.num[4].len || r.num[5].len || r.num[6].len) {
		if (protocols[0] < 0) {
			count = 0;
			if (expression_matches(&r.protocol, 6, 0))
				protocols[count++] = 6;
			if (expression_matches(&r.protocol, 17, 0))
				protocols[count++] = 17;
			if (!count)
				return -1;
		} else if (protocols[0] != 6 && protocols[0] != 17)
			return -1;
	}
	for (unsigned int i = 0; i < count; i++) {
		struct fsc_spec *s = &out->spec[i];

		if (matches(s, &r, protocols[i]))
			return -1;
		if (zebra_flowspec_add_arg(s, "-m"))
			return -1;
		if (zebra_flowspec_add_arg(s, "comment"))
			return -1;
		if (zebra_flowspec_add_arg(s, "--comment"))
			return -1;
		if (zebra_flowspec_add_arg(s, FSC_ID_PREFIX "%s", id))
			return -1;
		s->action_start = s->argc;
		if (action == 1) {
			{
				if (zebra_flowspec_add_arg(s, "-j"))
					return -1;
			}
			if (zebra_flowspec_add_arg(s, "DROP"))
				return -1;
		} else if (action == 2 || action == 3) {
			double configured_rate = rate;
			uint32_t amount;

			if (configured_rate <= 0 || configured_rate > UINT32_MAX)
				return -1;
			amount = (uint32_t)configured_rate;
			if (action == 3) {
				if (amount > 16777216 || amount != configured_rate)
					return -1;
			} else if (amount < configured_rate) {
				/* Round byte rates up to the next whole byte per second. */
				amount++;
			}
			if (zebra_flowspec_add_arg(s, "-m"))
				return -1;
			if (zebra_flowspec_add_arg(s, "hashlimit"))
				return -1;
			if (zebra_flowspec_add_arg(s, "--hashlimit-above"))
				return -1;
			if (zebra_flowspec_add_arg(s, "%" PRIu32 "%s/second", amount,
						   action == 3 ? "" : "b"))
				return -1;
			/* Above the plain numeric burst limit, let hashlimit use
			 * its default. Clamping can fall below the byte-rate minimum.
			 */
			if (action == 3 || amount <= 1000000) {
				if (zebra_flowspec_add_arg(s, "--hashlimit-burst") ||
				    zebra_flowspec_add_arg(s, "%" PRIu32,
							   action == 3 ? 1U : amount))
					return -1;
			}
			if (zebra_flowspec_add_arg(s, "--hashlimit-name"))
				return -1;
			if (zebra_flowspec_add_arg(s, "fs%.12s", id))
				return -1;
			if (zebra_flowspec_add_arg(s, "-j"))
				return -1;
			if (zebra_flowspec_add_arg(s, "DROP"))
				return -1;
		}
		/* Redirect's MARK and map lookup are supplied by the daemon adapter. */
	}
	out->count = count;
	return 0;
}
