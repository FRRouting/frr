// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The value leaf of a route-map set action is not mandatory in YANG, so a
 * "set-action" entry can exist without it. Check that the show callback skips
 * such an entry, and renders it once the value is there.
 *
 * Copyright (C) 2026  Vasilii Volkov
 */

#include <zebra.h>

#include "command.h"
#include "routemap.h"
#include "vty.h"
#include "yang.h"

#define ENTRY "/frr-route-map:lib/route-map[name='RM']/entry[sequence='10']"

static const struct {
	const char *identity;
	const char *leaf;
	const char *value;
	const char *expected;
} cases[] = {
	{ "frr-bgp-route-map:set-extcommunity-color", "frr-bgp-route-map:extcommunity-color",
	  "00:100", " set extcommunity color 00:100\n" },
	{ "frr-bgp-route-map:originator-id", "frr-bgp-route-map:originator-id", "192.0.2.1",
	  " set originator-id 192.0.2.1\n" },
	{ "frr-route-map:ipv4-next-hop", "ipv4-address", "192.0.2.2",
	  " set ip next-hop 192.0.2.2\n" },
	{ "frr-bgp-route-map:ipv4-vpn-address", "frr-bgp-route-map:ipv4-address", "192.0.2.3",
	  " set ipv4 vpn next-hop 192.0.2.3\n" },
};

/* Show the set action and compare what is printed with "expected". */
static bool check_show(struct vty *vty, const struct lyd_node *action, const char *expected)
{
	char buf[256] = {};
	size_t len;

	vty->of = tmpfile();
	assert(vty->of);

	route_map_action_show(vty, action, false);

	rewind(vty->of);
	len = fread(buf, 1, sizeof(buf) - 1, vty->of);
	buf[len] = '\0';
	fclose(vty->of);
	vty->of = NULL;

	return strcmp(buf, expected) == 0;
}

static bool check_action(struct vty *vty, size_t i)
{
	struct lyd_node *tree = NULL, *action;
	char xpath[XPATH_MAXLEN], leaf[128];
	bool ok = false;

	/* A set action without its value, as a config could not spell it. */
	snprintfrr(xpath, sizeof(xpath), ENTRY "/set-action[action='%s']", cases[i].identity);
	snprintfrr(leaf, sizeof(leaf), "rmap-set-action/%s", cases[i].leaf);
	if (lyd_new_path(NULL, ly_native_ctx, xpath, NULL, 0, &tree) != LY_SUCCESS)
		return false;

	action = (struct lyd_node *)yang_dnode_get(tree, xpath);

	/* The entry is there, its value is not: nothing to show. */
	if (action && !yang_dnode_exists(action, leaf) && check_show(vty, action, "") &&
	    lyd_new_path(action, NULL, leaf, cases[i].value, 0, NULL) == LY_SUCCESS)
		ok = check_show(vty, action, cases[i].expected);

	lyd_free_all(tree);

	return ok;
}

int main(int argc, char **argv)
{
	struct vty *vty;
	int rc = 0;

	yang_init(true, false, false);
	assert(yang_module_load("frr-route-map", NULL));
	assert(yang_module_load("frr-bgp-route-map", NULL));

	vty = vty_new();
	vty->type = VTY_SHELL;

	for (size_t i = 0; i < array_size(cases); i++) {
		if (check_action(vty, i)) {
			printf("%s: OK\n", cases[i].identity);
		} else {
			printf("%s: failed\n", cases[i].identity);
			rc = 1;
		}
	}

	vty_close(vty);
	yang_terminate();

	return rc;
}
