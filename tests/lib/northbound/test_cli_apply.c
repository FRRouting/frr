// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Check what nb_cli_apply_changes() leaves behind when a command is refused,
 * in the classic CLI mode (with and without a pending commit) and in the
 * transactional one.
 *
 * Copyright (C) 2026  Vasilii Volkov
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "libfrr.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "vty.h"

#define HOST  "/frr-host:host"
#define LEAF  "./allow-reserved-ranges"
#define PLIST "/frr-filter:lib/prefix-list[type='%s'][name='PL']"

enum test_mode {
	TEST_CLASSIC,
	TEST_GROUPED,
	TEST_TRANSACTIONAL,
};

/* What is wrong with the second change of the refused command. */
enum test_failure {
	TEST_BAD_VALUE,
	TEST_BAD_KEY,
	TEST_KEY_OPERATION,
	/* Valid path and value, the edit itself fails. */
	TEST_BAD_EDIT,
};

static struct frr_daemon_info di = {
	.name = "test",
	.logname = "TEST",
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
};

static bool get_leaf(const struct nb_config *config)
{
	return yang_dnode_get_bool(config->dnode, HOST "/allow-reserved-ranges");
}

/* What lib/command.c does before running a command. */
static void begin_command(struct vty *vty, const char *command)
{
	vty->num_cfg_changes = 0;
	memset(vty->cfg_changes, 0, sizeof(vty->cfg_changes));
	strlcpy(vty->buf, command, vty->max);
}

static int set_leaf(struct vty *vty, const char *command, const char *value)
{
	begin_command(vty, command);
	nb_cli_enqueue_change(vty, LEAF, NB_OP_MODIFY, value);

	return nb_cli_apply_changes(vty, HOST);
}

static struct vty *session_open(enum test_mode mode)
{
	struct vty *vty;

	di.cli_mode = mode == TEST_TRANSACTIONAL ? FRR_CLI_TRANSACTIONAL : FRR_CLI_CLASSIC;

	vty = vty_new();
	vty->type = VTY_SHELL;
	vty->of = tmpfile();
	assert(vty->of);
	vty->candidate_config = nb_config_dup(running_config);
	vty->pending_allowed = mode == TEST_GROUPED;

	return vty;
}

static void session_close(struct vty *vty)
{
	nb_config_free(vty->candidate_config);
	vty->candidate_config = NULL;
	fclose(vty->of);
	vty->of = NULL;
	vty_close(vty);
}

static void reset_running(void)
{
	struct vty *vty = session_open(TEST_CLASSIC);

	assert(set_leaf(vty, "reset\n", "false") == CMD_SUCCESS);
	session_close(vty);
}

/*
 * A command of two changes: the first one is fine, the second one is not.
 * Returns the result of nb_cli_apply_changes().
 */
static int refused_command(struct vty *vty, enum test_failure failure, const char *first)
{
	char xpath[XPATH_MAXLEN];

	begin_command(vty, "refused command\n");
	nb_cli_enqueue_change(vty, LEAF, NB_OP_MODIFY, first);

	switch (failure) {
	case TEST_BAD_VALUE:
		nb_cli_enqueue_change(vty, LEAF, NB_OP_MODIFY, "invalid");
		break;
	case TEST_BAD_KEY:
		snprintfrr(xpath, sizeof(xpath), PLIST, "invalid");
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
		break;
	case TEST_KEY_OPERATION:
		/* The path and value are valid, but a key cannot be modified. */
		snprintfrr(xpath, sizeof(xpath), PLIST "/name", "ipv4");
		assert(nb_node_find(xpath));
		nb_cli_enqueue_change(vty, xpath, NB_OP_MODIFY, "PL");
		break;
	case TEST_BAD_EDIT:
		/* The first change has just created this leaf. */
		nb_cli_enqueue_change(vty, LEAF, NB_OP_CREATE_EXCL, "false");
		break;
	}

	return nb_cli_apply_changes(vty, HOST);
}

static bool test_classic(enum test_failure failure)
{
	struct vty *vty = session_open(TEST_CLASSIC);
	bool ok;

	ok = refused_command(vty, failure, "true") == CMD_WARNING_CONFIG_FAILED &&
	     !get_leaf(vty->candidate_config) && !get_leaf(running_config);

	/* The next command works. */
	ok = ok && set_leaf(vty, "next command\n", "true") == CMD_SUCCESS &&
	     get_leaf(running_config);

	session_close(vty);

	return ok;
}

/* A refused command must not touch the changes waiting for the commit. */
static bool test_grouped(enum test_failure failure)
{
	struct vty *vty = session_open(TEST_GROUPED);
	bool ok;

	ok = set_leaf(vty, "prior command\n", "true") == CMD_SUCCESS && vty->pending_commit &&
	     !get_leaf(running_config);

	ok = ok && refused_command(vty, failure, "false") == CMD_WARNING_CONFIG_FAILED &&
	     vty->pending_commit && vty->buffer_cmd_count == 1 &&
	     get_leaf(vty->candidate_config) && !get_leaf(running_config);

	ok = ok && nb_cli_pending_commit_check(vty) == CMD_SUCCESS && get_leaf(running_config);

	session_close(vty);

	return ok;
}

/*
 * A failed edit can't be undone alone: the whole pending commit is dropped and
 * its commands are listed.
 */
static bool test_grouped_bad_edit(void)
{
	struct vty *vty = session_open(TEST_GROUPED);
	char output[1024] = {};
	bool ok;

	ok = set_leaf(vty, "prior command\n", "true") == CMD_SUCCESS && vty->pending_commit;

	ok = ok && refused_command(vty, TEST_BAD_EDIT, "true") == CMD_WARNING_CONFIG_FAILED &&
	     !vty->pending_commit && vty->buffer_cmd_count == 0 && !vty->pending_cmds_buf &&
	     !get_leaf(vty->candidate_config) && !get_leaf(running_config);

	rewind(vty->of);
	ok = ok && fread(output, 1, sizeof(output) - 1, vty->of) > 0 &&
	     strstr(output, "grouped into the same transaction and rejected:\n- prior command\n");

	ok = ok && nb_cli_pending_commit_check(vty) == CMD_SUCCESS && !get_leaf(running_config);

	session_close(vty);

	return ok;
}

/*
 * In transactional mode the changes preceding the failed one may stay in the
 * candidate: only check that the command fails and nothing is committed.
 */
static bool test_transactional_bad_edit(void)
{
	struct vty *vty = session_open(TEST_TRANSACTIONAL);
	bool ok;

	ok = refused_command(vty, TEST_BAD_EDIT, "true") == CMD_WARNING_CONFIG_FAILED &&
	     !get_leaf(running_config);

	session_close(vty);

	return ok;
}

/* A refused command must not touch the changes prepared before. */
static bool test_transactional(enum test_failure failure)
{
	struct vty *vty = session_open(TEST_TRANSACTIONAL);
	bool ok;

	ok = set_leaf(vty, "prior command\n", "true") == CMD_SUCCESS &&
	     get_leaf(vty->candidate_config);

	ok = ok && refused_command(vty, failure, "false") == CMD_WARNING_CONFIG_FAILED &&
	     get_leaf(vty->candidate_config) && !get_leaf(running_config);

	session_close(vty);

	return ok;
}

/* Deletions and NULL values have no value to check. */
static bool test_no_value(void)
{
	struct vty *vty = session_open(TEST_CLASSIC);
	char xpath[XPATH_MAXLEN];
	bool ok;

	ok = set_leaf(vty, "set\n", "true") == CMD_SUCCESS && get_leaf(running_config);

	snprintfrr(xpath, sizeof(xpath), PLIST, "ipv4");
	begin_command(vty, "unset\n");
	nb_cli_enqueue_change(vty, LEAF, NB_OP_MODIFY, NULL);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	ok = ok && nb_cli_apply_changes(vty, HOST) == CMD_SUCCESS && !get_leaf(running_config);

	session_close(vty);

	return ok;
}

static bool report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	reset_running();

	return ok;
}

int main(int argc, char **argv)
{
	struct event_loop *master;
	char xpath[XPATH_MAXLEN];
	bool ok = true;

	frr_preinit(&di, argc, argv);

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false, false);

	/* The lists used below are known, so only their keys can be refused. */
	snprintfrr(xpath, sizeof(xpath), PLIST, "ipv4");
	assert(nb_node_find(xpath));

	ok &= report("classic, refused value", test_classic(TEST_BAD_VALUE));
	ok &= report("classic, refused key", test_classic(TEST_BAD_KEY));
	ok &= report("grouped, refused value", test_grouped(TEST_BAD_VALUE));
	ok &= report("grouped, refused key", test_grouped(TEST_BAD_KEY));
	ok &= report("grouped, modify key", test_grouped(TEST_KEY_OPERATION));
	ok &= report("transactional, refused value", test_transactional(TEST_BAD_VALUE));
	ok &= report("transactional, refused key", test_transactional(TEST_BAD_KEY));
	ok &= report("transactional, modify key", test_transactional(TEST_KEY_OPERATION));
	ok &= report("deletion and default", test_no_value());
	ok &= report("classic, failed edit", test_classic(TEST_BAD_EDIT));
	ok &= report("grouped, failed edit", test_grouped_bad_edit());
	ok &= report("transactional, failed edit", test_transactional_bad_edit());

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);

	return ok ? 0 : 1;
}
