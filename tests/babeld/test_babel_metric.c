// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * babeld metric computation tests.
 *
 * Copyright (c) 2026 by Robson Pereira
 */

#include <zebra.h>

#include "babeld/babeld.h"
#include "babeld/route.h"

/*
 * route_metric_noninterfering() reads this when diversity routing is enabled.
 * The value below 256 is the one that scales the cost down, which is where an
 * infinite cost could otherwise become finite.
 */
int diversity_factor = 1;

static int route_metric_noninterfering_at(unsigned short cost)
{
	struct babel_route route = {};

	route.refmetric = 0;
	route.add_metric = 0;
	route.cost = cost;

	return route_metric_noninterfering(&route);
}

int main(void)
{
	/* An infinite link cost must stay infinite (RFC 8966 3.5.2). */
	assert(route_metric_noninterfering_at(INFINITY) == INFINITY);

	/* A reachable link keeps a finite, strictly positive metric. */
	int m = route_metric_noninterfering_at(96);

	assert(m > 0 && m < INFINITY);

	printf("OK\n");
	return 0;
}
