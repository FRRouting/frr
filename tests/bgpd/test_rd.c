// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Route distinguisher unit tests.
 */
#include <zebra.h>

#include "vty.h"
#include "privs.h"
#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_rd.h"

/* need these to link in libbgp */
struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

static int failed;

static const struct {
	const char *str;
	const char *expect; /* NULL: must be rejected */
} tests[] = {
	{ "65000:100", "65000:100" },
	{ "65000:4294967295", "65000:4294967295" },
	{ "65000:4294967296", NULL },
	{ "65000:99999999999999999999", NULL },
	{ "70000:65535", "70000:65535" },
	{ "70000:65536", NULL },
	{ "192.0.2.1:65535", "192.0.2.1:65535" },
	{ "192.0.2.1:65536", NULL },
	{ "0:65000:100", "65000:100" },
	{ "0:65000:7", "65000:7" },
	{ "1:192.0.2.1:55", "192.0.2.1:55" },
	{ "2:70000:12", "70000:12" },
	{ "0:192.0.2.1:55", NULL },
	{ "65000", NULL },
	{ "65000:1a", NULL },
};

int main(void)
{
	for (unsigned int i = 0; i < array_size(tests); i++) {
		struct prefix_rd prd = {};
		char buf[RD_ADDRSTRLEN] = "rejected";
		const char *expect = tests[i].expect ? tests[i].expect : "rejected";

		if (str2prefix_rd(tests[i].str, &prd))
			prefix_rd2str(&prd, buf, sizeof(buf), ASNOTATION_PLAIN);

		if (strmatch(buf, expect)) {
			printf("rd %s: OK\n", tests[i].str);
		} else {
			printf("rd %s: failed, got %s, expected %s\n", tests[i].str, buf, expect);
			failed++;
		}
	}

	printf("failures: %d\n", failed);
	return failed;
}
