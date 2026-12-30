// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FRR_ZEBRA_FLOWSPEC_COMPILE_H
#define FRR_ZEBRA_FLOWSPEC_COMPILE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "compiler.h"
/* Per-rule userspace argument slots (including NULL) and argument storage.
 * Independent of the kernel's 64-instruction limit per inline xt_bpf match.
 */
#define FSC_MAX_ARGS  256
#define FSC_TEXT_SIZE 32768
struct fsc_spec {
	char *argv[FSC_MAX_ARGS];
	unsigned int argc;
	unsigned int action_start;
	size_t used;
	char text[FSC_TEXT_SIZE];
};
struct fsc_plan {
	struct fsc_spec spec[2];
	unsigned int count;
	int dscp;
	bool redirect;
	char target[64];
	bool continue_matching;
};
/* Pure compiler: does not invoke programs or modify kernel state. */
int zebra_flowspec_compile(const uint8_t *nlri, size_t len, const uint8_t *ecom,
			   size_t ecommunity_len, const char *id, struct fsc_plan *out);
int zebra_flowspec_add_arg(struct fsc_spec *spec, const char *format, ...) PRINTFRR(2, 3);
/* Compare validated IPv4 FlowSpec NLRIs, highest precedence first. */
int zebra_flowspec_nlri_cmp(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len);
#endif
