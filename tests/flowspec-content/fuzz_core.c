// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>

#include "zebra/zebra_flowspec_compile.h"

int main(void)
{
	uint8_t data[4095], ecom[16] = { 0x80, 6 };
	struct fsc_plan *p = malloc(sizeof(*p));
	uint32_t state = 42;

	for (unsigned int i = 0; i < 30000; i++) {
		state = state * 1664525U + 1013904223U;
		size_t n = state % sizeof(data);

		for (size_t j = 0; j < n; j++) {
			state = state * 1664525U + 1013904223U;
			data[j] = state >> 24;
		}
		zebra_flowspec_compile(data, n, ecom, i % 2 ? 8 : 16, "test", p);
	}
	free(p);
	return 0;
}
