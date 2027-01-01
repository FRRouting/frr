// SPDX-License-Identifier: GPL-2.0-or-later
/* Check reuse scheduling independently of the timer wheel's current position. */

#include <zebra.h>

/* Include the implementation to exercise its private reuse-index helpers. */
#include "bgpd/bgp_damp.c"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

/* max_ticks is ceil(t / DELTA_REUSE) + 1 for the penalty's decay time t. */
static void check_schedule(struct bgp_damp_config *bdc, int penalty, unsigned int max_ticks)
{
	for (unsigned int offset = 0; offset < bdc->reuse_list_size; offset++) {
		unsigned int bucket, ticks;

		bdc->reuse_offset = offset;
		bucket = bgp_reuse_index(penalty, bdc);
		assert(bucket < bdc->reuse_list_size);
		ticks = (bucket + bdc->reuse_list_size - offset) % bdc->reuse_list_size + 1;
		assert(ticks <= max_ticks);
	}
}

static void check_parameters(time_t half_life, unsigned int reuse, unsigned int suppress,
			     time_t max_suppress, int penalty, unsigned int max_ticks)
{
	struct bgp_damp_config bdc = {};

	bgp_damp_parameter_set(half_life, reuse, suppress, max_suppress, &bdc);
	assert(isfinite(bdc.scale_factor) && bdc.scale_factor > 0);
	for (unsigned int i = 1; i < bdc.reuse_index_size; i++)
		assert(bdc.reuse_index[i] >= bdc.reuse_index[i - 1]);

	check_schedule(&bdc, penalty, max_ticks);

	/* Even the largest indexed penalty must not wrap around the wheel. */
	assert(bdc.reuse_index[bdc.reuse_index_size - 1] - bdc.reuse_index[0] <
	       (int)bdc.reuse_list_size);
	bgp_damp_config_clean(&bdc);
}

int main(void)
{
	check_parameters(60, 390, 400, 60, 500, 4);
	check_parameters(60, 390, 400, 60, 396, 2);
	check_parameters(900, 750, 2000, 3600, 1000, 39);
	check_parameters(2700, 750, 2000, 60, 761, 7);
	check_parameters(2700, 750, 2000, 60, 755, 4);
	check_parameters(900, 750, 2000, 14400, 1000, 39);
	/* Small reuse limits can round the integer ceiling down to reuse. */
	check_parameters(2700, 1, 1000, 60, 1000, 7);
	check_parameters(2700, 64, 1000, 60, 1000, 7);
	check_parameters(2700, 65, 1000, 60, 1000, 7);
	return 0;
}
