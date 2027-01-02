// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Large community unit tests.
 */
#include <zebra.h>

#include "vty.h"
#include "privs.h"
#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_lcommunity.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

static const struct {
	const char *str;
	bool valid;
} tests[] = {
	{ "65001:2:3", true },
	{ "0:0:4294967295", true },
	{ "4294967296:2:3", false },
	{ "-1:2:3", false },
	{ "+1:2:3", false },
	{ "1:+2:3", false },
	{ "1:2:+3", false },
	{ "1:2:3a", false },
	{ "1:2:", false },
	{ "1:2", false },
};

int main(void)
{
	for (unsigned int i = 0; i < array_size(tests); i++) {
		struct lcommunity *lcom = lcommunity_str2com(tests[i].str);
		bool ok = !!lcom == tests[i].valid;

		if (ok && lcom)
			ok = strmatch(lcommunity_str(lcom, false), tests[i].str);

		printf("%s: %s\n", tests[i].str, ok ? "OK" : "failed");
		if (!ok)
			failed++;
		if (lcom)
			lcommunity_free(&lcom);
	}

	printf("failures: %d\n", failed);
	return failed;
}
