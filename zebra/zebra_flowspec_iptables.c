// SPDX-License-Identifier: GPL-2.0-or-later
/* In-daemon backend: no helper socket, Python runtime or extra service.
 * iptables and ip remain standard Linux userspace kernel interfaces.
 */
#include <zebra.h>
#include "zebra/zebra_flowspec_queue.h"

#ifdef __linux__
#include "printfrr.h"
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/capability.h>
#include "memory.h"
#include "typesafe.h"
#include "privs.h"
#include "json.h"
#include "log.h"
#include "libfrr.h"
#include "zebra/zebra_flowspec_compile.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_netns_notify.h"

PREDECL_DLIST(flowspec_installed);

struct installed_spec {
	const char **argv;
	char *text;
	size_t used;
	unsigned int action_start;
};

struct installed_plan {
	struct installed_spec spec[2];
	unsigned int count;
	int dscp;
	bool redirect;
	bool continue_matching;
	char target[64];
};

struct installed {
	struct flowspec_installed_item list_item;
	uint16_t len;
	char id[FSC_ID_LEN];
	uint8_t nlri[FSC_NLRI_MAX];
	struct installed_plan plan;
	uint32_t redirect_mark;
	bool committed;
	struct fsc_scope scope;
};
DECLARE_DLIST(flowspec_installed, struct installed, list_item);

static struct flowspec_installed_head rules = INIT_DLIST(rules);
static void save_plan(struct installed_plan *dst, const struct fsc_plan *src)
{
	dst->count = src->count;
	dst->dscp = src->dscp;
	dst->redirect = src->redirect;
	dst->continue_matching = src->continue_matching;
	memcpy(dst->target, src->target, sizeof(dst->target));
	for (unsigned int i = 0; i < src->count; i++) {
		const struct fsc_spec *from = &src->spec[i];
		struct installed_spec *to = &dst->spec[i];

		to->used = from->used;
		to->action_start = from->action_start;
		to->text = XMALLOC(MTYPE_TMP, from->used);
		memcpy(to->text, from->text, from->used);
		to->argv = XCALLOC(MTYPE_TMP, (from->argc + 1) * sizeof(*to->argv));
		for (unsigned int j = 0; j < from->argc; j++)
			to->argv[j] = to->text + (from->argv[j] - from->text);
	}
}

static void free_installed(struct installed *entry)
{
	for (unsigned int i = 0; i < entry->plan.count; i++) {
		XFREE(MTYPE_TMP, entry->plan.spec[i].argv);
		XFREE(MTYPE_TMP, entry->plan.spec[i].text);
	}
	XFREE(MTYPE_TMP, entry);
}

static bool initialized;
static bool startup_cleaned;
static bool repair_pending;

#define FSC_INGRESS_CHAIN "FRR-FSC-INGRESS"
static struct fsc_ingress installed_ingress;
static bool ingress_valid;

#ifdef FSC_TEST_BACKEND
#include "tests/flowspec-content/test_native_lifecycle.h"

#define run		      fsc_test_run
#define access		      fsc_test_access
#define json_object_from_file fsc_test_json_from_file
#else

/* Drop every capability except NET_ADMIN/NET_RAW in the exec child. The parent
 * continues to use FRR's normal privilege raising/lowering interface.
 */
static int child_caps(void)
{
#ifdef __linux__
	struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
	struct __user_cap_data_struct data[2] = { { 0 }, { 0 } };
	unsigned int slot = CAP_NET_ADMIN / 32;
	unsigned int bit = (1U << (CAP_NET_ADMIN % 32)) | (1U << (CAP_NET_RAW % 32));

	if (geteuid() == 0)
		return 0;
	if (syscall(SYS_capget, &h, data))
		return -1;
	if ((data[slot].permitted & bit) != bit)
		return -1;
	memset(data, 0, sizeof(data));
	data[slot].effective = data[slot].permitted = data[slot].inheritable = bit;
	if (syscall(SYS_capset, &h, data))
		return -1;
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0))
		return -1;
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_ADMIN, 0, 0))
		return -1;
	return prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_RAW, 0, 0);
#else
	return -1;
#endif
}

static int run(const char *binary, const char *const argv[], int output)
{
	pid_t pid = -1, result;
	int status;

	frr_with_privs (&zserv_privs) {
		pid = fork();
		if (pid == 0) {
			/* Bound a misbehaving child and avoid inheriting signal handlers. */
			sigset_t empty;

			sigemptyset(&empty);

			sigprocmask(SIG_SETMASK, &empty, NULL);
			signal(SIGALRM, SIG_DFL);
			alarm(8);
			if (output == -1)
				output = open("/dev/null", O_WRONLY);
			if (output == -1 || dup2(output, STDOUT_FILENO) == -1)
				_exit(126);
			if (child_caps())
				_exit(126);
			/* Do not allow exec'ed tools to inherit routing/VTY sockets. */
#ifdef SYS_close_range
			if (syscall(SYS_close_range, 3U, ~0U, 0) < 0)
#endif
				for (int fd = 3; fd < 65536; fd++)
					close(fd);
			execv(binary, (char *const *)argv);
			_exit(127);
		}
	}
	if (pid < 0)
		return -1;
	do {
		result = waitpid(pid, &status, 0);
	} while (result < 0 && errno == EINTR);
	return result == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

#endif

/* These commands run with privileges. Search only fixed system paths. */
static const char *tool_path(const char *const paths[], size_t count)
{
	for (size_t i = 0; i < count; i++)
		if (!access(paths[i], X_OK))
			return paths[i];
	return paths[0];
}

static const char *iptables_path(void)
{
	static const char *const paths[] = { "/usr/sbin/iptables", "/sbin/iptables" };

	return tool_path(paths, array_size(paths));
}

bool zebra_flowspec_backend_available(void)
{
	return access(iptables_path(), X_OK) == 0;
}

static int ipt(const char *table, const char *op, const char *chain, const char *const *args,
	       const char *ifname, unsigned int position)
{
	const char *argv[FSC_MAX_ARGS + 12];
	char position_text[16];
	unsigned int n = 0;

	argv[n++] = iptables_path();

	argv[n++] = "-w";
	argv[n++] = "5";
	argv[n++] = "-t";
	argv[n++] = table;
	argv[n++] = op;
	argv[n++] = chain;
	if (position) {
		snprintfrr(position_text, sizeof(position_text), "%u", position);
		argv[n++] = position_text;
	}
	if (ifname) {
		argv[n++] = "-i";
		argv[n++] = ifname;
	}
	if (args)
		for (unsigned int i = 0; args[i]; i++)
			argv[n++] = args[i];
	argv[n] = NULL;
	int rc = run(argv[0], argv, -1);

	if (rc && !(rc == 1 && (!strcmp(op, "-C") || !strcmp(op, "-N") || !strcmp(op, "-S"))))
		zlog_warn("FlowSpec iptables %s %s/%s failed: status %d", op, table, chain, rc);
	return rc;
}

static void action_chain_name(char *chain, size_t size, const char *id)
{
	snprintfrr(chain, size, FSC_ACTION_PREFIX "%s", id);
}

static bool is_rule_id(const char *id)
{
	return strlen(id) == FSC_ID_LEN - 1 && strspn(id, "0123456789abcdef") == FSC_ID_LEN - 1;
}

static int compare_sample_name(const void *key, const void *value)
{
	const struct fsc_counter *sample = value;

	return strncmp(key, sample->name, sizeof(sample->name) - 1);
}

bool zebra_flowspec_backend_counters(struct fsc_counter *samples, size_t count)
{
	static const char prefix[] = "/* " FSC_ID_PREFIX;
	const char *const argv[] = {
		iptables_path(), "-w", "5", "-t", "mangle", "-nvxL", FSC_CHAIN, NULL,
	};
	FILE *output = tmpfile();
	char *line = NULL;
	size_t size = 0;
	bool success = false;

	if (!output)
		return false;
	if (run(argv[0], argv, fileno(output)) || fseek(output, 0, SEEK_SET))
		goto done;
	while (getline(&line, &size, output) >= 0) {
		const char *comment = strstr(line, prefix);
		struct fsc_counter *sample;
		unsigned long long packets, bytes;

		if (!comment || sscanf(line, "%llu %llu", &packets, &bytes) != 2)
			continue;
		sample = bsearch(comment + 3, samples, count, sizeof(*samples),
				 compare_sample_name);
		if (!sample)
			continue;
		sample->packets += packets;
		sample->bytes += bytes;
		sample->valid = true;
	}
	success = !ferror(output);
done:
	free(line);
	fclose(output);
	return success;
}

static int remove_action_chain(const char *chain)
{
	if (ipt("mangle", "-F", chain, NULL, NULL, 0))
		return -1;
	return ipt("mangle", "-X", chain, NULL, NULL, 0);
}

static int cleanup_action_chains(void)
{
	const char *const argv[] = { iptables_path(), "-w", "5", "-t", "mangle", "-S", NULL };
	static const char prefix[] = "-N " FSC_ACTION_PREFIX;
	FILE *output = tmpfile();
	char *line = NULL;
	size_t size = 0;
	int result = -1;

	if (!output)
		return -1;
	if (run(argv[0], argv, fileno(output)) || fseek(output, 0, SEEK_SET))
		goto done;
	while (getline(&line, &size, output) >= 0) {
		if (strncmp(line, prefix, sizeof(prefix) - 1))
			continue;
		line[strcspn(line, "\n")] = '\0';
		if (is_rule_id(line + sizeof(prefix) - 1) && remove_action_chain(line + 3))
			goto done;
	}
	result = ferror(output) ? -1 : 0;
done:
	free(line);
	fclose(output);
	return result;
}

/* A missing jump target can return status 2 with iptables-nft. Confirm
 * chain existence with a successful table listing instead of interpreting
 * a command error as absence.
 */
static int chain_present(const char *chain)
{
	const char *const argv[] = { iptables_path(), "-w", "5", "-t", "mangle", "-S", NULL };
	FILE *output = tmpfile();
	char *line = NULL;
	size_t size = 0;
	int result = -1;

	if (!output)
		return -1;
	if (run(argv[0], argv, fileno(output)) || fseek(output, 0, SEEK_SET))
		goto done;
	result = 0;
	while (getline(&line, &size, output) >= 0) {
		line[strcspn(line, "\n")] = '\0';
		if (!strncmp(line, "-N ", 3) && strmatch(line + 3, chain)) {
			result = 1;
			break;
		}
	}
	if (ferror(output))
		result = -1;
done:
	free(line);
	fclose(output);
	return result;
}

/* Only owned, unconditional jumps are removed; unrelated rules are untouched. */
static int detach_hook(const char *target)
{
	const char *const jump[] = { "-j", target, NULL };
	int rc = chain_present(target);

	if (rc <= 0)
		return rc;
	while (!(rc = ipt("mangle", "-C", "PREROUTING", jump, NULL, 0)))
		if (ipt("mangle", "-D", "PREROUTING", jump, NULL, 0))
			return -1;
	return rc == 1 ? 0 : -1;
}

static int ensure_hook(void)
{
	const char *const jump[] = { "-j", FSC_INGRESS_CHAIN, NULL };
	int rc = ipt("mangle", "-C", "PREROUTING", jump, NULL, 0);

	return rc == 1 ? ipt("mangle", "-I", "PREROUTING", jump, NULL, 1) : rc;
}

/* Compare the entire private ingress chain, including unexpected entries.
 * The snapshot is sorted by the native interface-name tree.
 */
static bool ingress_matches(const struct fsc_ingress *scope)
{
	const char *const argv[] = { iptables_path(),	"-w", "5", "-t", "mangle", "-S",
				     FSC_INGRESS_CHAIN, NULL };
	FILE *output = tmpfile();
	char *line = NULL;
	size_t size = 0, count = 0;
	bool valid = false;

	if (!output)
		return false;
	if (run(argv[0], argv, fileno(output)) || fseek(output, 0, SEEK_SET))
		goto done;
	while (getline(&line, &size, output) >= 0) {
		char expected[128];

		if (strmatch(line, "-N " FSC_INGRESS_CHAIN "\n"))
			continue;
		if (count >= scope->count)
			goto done;
		snprintfrr(expected, sizeof(expected),
			   "-A " FSC_INGRESS_CHAIN " -i %s -j " FSC_CHAIN "\n",
			   scope->names[count]);
		if (!strmatch(line, expected))
			goto done;
		count++;
	}
	valid = !ferror(output) && count == scope->count;
done:
	free(line);
	fclose(output);
	return valid;
}

static int sync_ingress(const struct fsc_ingress *scope, bool verify)
{
	const char *const jump[] = { "-j", FSC_CHAIN, NULL };
	int rc;

	if (ingress_valid && installed_ingress.count == scope->count &&
	    (!scope->count || !memcmp(installed_ingress.names, scope->names,
				      scope->count * sizeof(*scope->names))) &&
	    (!verify || ingress_matches(scope)))
		return 0;

	/* Detach before changing permissions. Never attach a partial scope.
	 * The classifier and its counters remain intact during scope changes.
	 */
	ingress_valid = false;
	if (detach_hook(FSC_INGRESS_CHAIN))
		return -1;
	rc = ipt("mangle", "-N", FSC_CHAIN, NULL, NULL, 0);
	if (rc && rc != 1)
		return -1;
	rc = ipt("mangle", "-N", FSC_INGRESS_CHAIN, NULL, NULL, 0);
	if (rc && rc != 1)
		return -1;
	if (ipt("mangle", "-F", FSC_INGRESS_CHAIN, NULL, NULL, 0))
		return -1;
	for (size_t i = 0; i < scope->count; i++)
		if (ipt("mangle", "-A", FSC_INGRESS_CHAIN, jump, scope->names[i], 0))
			return -1;
	XFREE(MTYPE_TMP, installed_ingress.names);
	installed_ingress.count = scope->count;
	if (scope->count) {
		installed_ingress.names = XMALLOC(MTYPE_TMP, scope->count * sizeof(*scope->names));
		memcpy(installed_ingress.names, scope->names, scope->count * sizeof(*scope->names));
	}
	ingress_valid = true;
	return 0;
}

static int remove_owned_chain(const char *chain)
{
	int rc = chain_present(chain);

	if (rc <= 0)
		return rc;
	return remove_action_chain(chain);
}

static int initialize(void)
{
	int rc = ipt("mangle", "-N", FSC_CHAIN, NULL, NULL, 0);

	if (rc != 0 && rc != 1)
		return -1;
	/* Reconcile the private chains before installing any current rules. */
	if (ipt("mangle", "-F", FSC_CHAIN, NULL, NULL, 0) || cleanup_action_chains())
		return -1;
	initialized = true;
	return 0;
}

static bool policy_rule_line_matches(char *line, const char *mark)
{
	char *saveptr;
	const char *token;
	unsigned int priority;
	int offset = 0;
	bool has_mark = false, has_table = false;

	if (sscanf(line, "%u:%n", &priority, &offset) != 1 || !offset)
		return false;
	for (token = strtok_r(line + offset, " \t\r\n", &saveptr); token;
	     token = strtok_r(NULL, " \t\r\n", &saveptr)) {
		if (strmatch(token, "not"))
			return false;
		if (strmatch(token, "fwmark")) {
			token = strtok_r(NULL, " \t\r\n", &saveptr);
			has_mark = token && strmatch(token, mark);
		} else if (strmatch(token, "lookup")) {
			/* ip rule show already filters by the numeric table. */
			token = strtok_r(NULL, " \t\r\n", &saveptr);
			has_table = token != NULL;
		}
		if (!token)
			break;
	}
	return has_mark && has_table;
}

static bool mapping_has_policy_rule(uint32_t mark, uint32_t table)
{
	static const char *const paths[] = { "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip" };
	char mark_text[sizeof("0xffffffff/0xffffffff")], table_text[sizeof("4294967295")];
	const char *const argv[] = { tool_path(paths, array_size(paths)),
				     "-4",
				     "rule",
				     "show",
				     "fwmark",
				     mark_text,
				     "table",
				     table_text,
				     NULL };
	FILE *output = tmpfile();
	char *line = NULL;
	size_t size = 0;
	bool present = false;

	if (!output)
		return false;
	snprintfrr(mark_text, sizeof(mark_text), "0x%x/0x%x", mark, FSC_MARK_MASK);
	snprintfrr(table_text, sizeof(table_text), "%u", table);
	if (run(argv[0], argv, fileno(output)) || fseek(output, 0, SEEK_SET))
		goto done;
	while (getline(&line, &size, output) >= 0)
		if (policy_rule_line_matches(line, mark_text)) {
			present = !ferror(output);
			break;
		}
done:
	free(line);
	fclose(output);
	return present;
}

static int redirect_by_mapping(struct installed *entry)
{
	json_object *map, *item, *mark, *table;
	int64_t m, t;
	char path[PATH_MAX];

	snprintfrr(path, sizeof(path), "%s/flowspec-vpn-targets.json", frr_sysconfdir);

	map = json_object_from_file(path);
	if (!map)
		return -1;
	if (!json_object_object_get_ex(map, entry->plan.target, &item) ||
	    !json_object_object_get_ex(item, "mark", &mark) ||
	    !json_object_object_get_ex(item, "table", &table) ||
	    !json_object_is_type(mark, json_type_int) ||
	    !json_object_is_type(table, json_type_int)) {
		json_object_put(map);
		return -1;
	}
	m = json_object_get_int64(mark);
	t = json_object_get_int64(table);
	json_object_put(map);
	if (m <= 0 || m > UINT32_MAX || !fsc_mapping_mark_valid(m) || t <= 0 || t > UINT32_MAX ||
	    !mapping_has_policy_rule(m, t))
		return -1;
	entry->redirect_mark = m;
	return 0;
}

static int ipt_match(const char *op, const struct installed_spec *spec, const char *chain,
		     const char *ifname, unsigned int position, bool continue_matching)
{
	const char *args[FSC_MAX_ARGS + 2];
	unsigned int count = spec->action_start;

	memcpy(args, spec->argv, count * sizeof(*args));
	/* Without the T bit, return to PREROUTING past the classifier. */
	args[count++] = continue_matching ? "-j" : "-g";
	args[count++] = chain;
	args[count] = NULL;
	return ipt("mangle", op, FSC_CHAIN, args, ifname, position);
}

static int install_action_rule(const char *chain, const char *const *args)
{
	int rc = ipt("mangle", "-C", chain, args, NULL, 0);

	return rc != 1 ? rc : ipt("mangle", "-A", chain, args, NULL, 0);
}

static int install_action(const struct installed *entry)
{
	const struct installed_spec *spec = &entry->plan.spec[0];
	char chain[sizeof(FSC_ACTION_PREFIX) + FSC_ID_LEN - 1];
	const char *const *args = spec->argv + spec->action_start;
	int rc;

	action_chain_name(chain, sizeof(chain), entry->id);
	rc = ipt("mangle", "-N", chain, NULL, NULL, 0);
	if (rc != 0 && rc != 1)
		return -1;
	if (entry->plan.dscp >= 0) {
		char value[4];
		const char *const marking[] = { "-j", "DSCP", "--set-dscp", value, NULL };

		snprintfrr(value, sizeof(value), "%d", entry->plan.dscp);
		if (install_action_rule(chain, marking))
			return -1;
	}
	if (*args && install_action_rule(chain, args))
		return -1;
	if (entry->redirect_mark) {
		char value[sizeof("0xffffffff/0xffffffff")];
		const char *const mark[] = { "-j", "MARK", "--set-xmark", value, NULL };
		struct installed *old;

		snprintfrr(value, sizeof(value), "0x%x/0x%x", entry->redirect_mark, FSC_MARK_MASK);
		if (install_action_rule(chain, mark))
			return -1;
		frr_each (flowspec_installed, &rules, old) {
			int result;

			if (!old->redirect_mark || old->redirect_mark == entry->redirect_mark ||
			    !strmatch(old->id, entry->id))
				continue;
			snprintfrr(value, sizeof(value), "0x%x/0x%x", old->redirect_mark,
				   FSC_MARK_MASK);
			result = ipt("mangle", "-C", chain, mark, NULL, 0);
			if (result != 1 && (result || ipt("mangle", "-D", chain, mark, NULL, 0)))
				return -1;
		}
	}
	return 0;
}

static int remove_plan(const struct installed *entry, const char *ifname)
{
	char chain[sizeof(FSC_ACTION_PREFIX) + FSC_ID_LEN - 1];

	action_chain_name(chain, sizeof(chain), entry->id);
	for (unsigned int i = 0; i < entry->plan.count; i++) {
		const struct installed_spec *spec = &entry->plan.spec[i];
		int rc = ipt_match("-C", spec, chain, ifname, 0, entry->plan.continue_matching);

		if (rc == 1)
			continue;
		if (rc == 2) {
			/* No classifier can reference an absent action chain. */
			int present = chain_present(FSC_CHAIN);

			if (present <= 0)
				return present;
			present = chain_present(chain);
			if (present <= 0)
				return present;
		}
		if (rc || ipt_match("-D", spec, chain, ifname, 0, entry->plan.continue_matching))
			return -1;
	}
	return 0;
}

static int remove_unused_action(const struct installed *entry)
{
	char chain[sizeof(FSC_ACTION_PREFIX) + FSC_ID_LEN - 1];
	struct installed *r;

	frr_each (flowspec_installed, &rules, r) {
		if (r == entry)
			continue;
		if (strmatch(r->id, entry->id))
			return 0;
	}

	action_chain_name(chain, sizeof(chain), entry->id);
	return remove_owned_chain(chain);
}

static bool has_precedence(const struct installed *a, const struct installed *b)
{
	return zebra_flowspec_nlri_cmp(a->nlri, a->len, b->nlri, b->len) < 0;
}

static int compare_rule_ids(const void *lhs, const void *rhs)
{
	const struct installed *const *left = lhs;
	const struct installed *const *right = rhs;

	return strcmp((*left)->id, (*right)->id);
}

static int find_rule_id(const void *key, const void *element)
{
	const struct installed *const *entry = element;

	return strncmp(key, (*entry)->id, FSC_ID_LEN - 1);
}

static unsigned int install_position(const struct installed *entry)
{
	const char *const argv[] = {
		iptables_path(),  "-w", "5", "-t", "mangle", "-nvxL", FSC_CHAIN,
		"--line-numbers", NULL
	};
	FILE *output = tmpfile();
	char *line = NULL;
	size_t size = 0;
	unsigned int position = 0;
	const size_t count = flowspec_installed_count(&rules);
	const struct installed **entries = NULL;
	struct installed *rule;
	size_t index = 0;

	if (!output)
		return 0;
	if (run(argv[0], argv, fileno(output)) || fseek(output, 0, SEEK_SET))
		goto done;

	entries = XMALLOC(MTYPE_TMP, MAX(count, 1) * sizeof(*entries));
	frr_each (flowspec_installed, &rules, rule)
		entries[index++] = rule;
	qsort(entries, count, sizeof(*entries), compare_rule_ids);
	position = 1;
	/* Read actual positions since a previous attempt may be partially installed. */
	while (getline(&line, &size, output) >= 0) {
		const char *id = strstr(line, "/* " FSC_ID_PREFIX);
		const struct installed *const *match;
		unsigned int number;

		if (sscanf(line, "%u", &number) != 1)
			continue;
		position = number + 1;
		if (!id)
			continue;
		id += strlen("/* " FSC_ID_PREFIX);
		match = bsearch(id, entries, count, sizeof(*entries), find_rule_id);
		if (match && has_precedence(entry, *match)) {
			position = number;
			break;
		}
	}
	if (ferror(output))
		position = 0;
done:
	XFREE(MTYPE_TMP, entries);
	free(line);
	fclose(output);
	return position;
}

static int install_plan(const struct installed *entry, const char *ifname, unsigned int *position,
			bool *added)
{
	const struct installed_plan *plan = &entry->plan;
	char chain[sizeof(FSC_ACTION_PREFIX) + FSC_ID_LEN - 1];
	const unsigned int count = plan->count;
	unsigned int done = 0;

	if (count > array_size(plan->spec))
		return -1;
	action_chain_name(chain, sizeof(chain), entry->id);
	for (; done < count; done++) {
		int rc = ipt_match("-C", &plan->spec[done], chain, ifname, 0,
				   plan->continue_matching);

		if (rc == 0)
			continue;
		if (rc != 1 || ipt_match("-I", &plan->spec[done], chain, ifname, *position,
					 plan->continue_matching))
			break;
		(*position)++;
		added[done] = true;
	}
	return done == count ? 0 : -1;
}

static void rollback_plan(const struct installed *entry, const char *ifname, const bool *added)
{
	const struct installed_plan *plan = &entry->plan;
	char chain[sizeof(FSC_ACTION_PREFIX) + FSC_ID_LEN - 1];

	action_chain_name(chain, sizeof(chain), entry->id);
	for (unsigned int i = 0; i < plan->count; i++)
		if (added[i])
			ipt_match("-D", &plan->spec[i], chain, ifname, 0, plan->continue_matching);
}

static bool scope_contains(const struct fsc_scope *scope, const char *ifname)
{
	if (!scope)
		return false;
	if (!ifname)
		return scope->count == 0;
	for (uint16_t i = 0; i < scope->count; i++)
		if (strmatch(scope->names[i], ifname))
			return true;
	return false;
}

static int remove_scoped_plan(const struct installed *entry, const struct fsc_scope *keep)
{
	if (!entry->scope.count)
		return scope_contains(keep, NULL) ? 0 : remove_plan(entry, NULL);

	for (uint16_t i = 0; i < entry->scope.count; i++) {
		const char *ifname = entry->scope.names[i];

		if (!scope_contains(keep, ifname) && remove_plan(entry, ifname))
			return -1;
	}
	return 0;
}

static int install_scoped_plan(const struct installed *entry)
{
	bool added[FSC_IFACE_MAX][array_size(entry->plan.spec)] = {};
	const unsigned int count = MAX(entry->scope.count, 1);
	unsigned int position = install_position(entry);

	if (!position)
		return -1;
	for (unsigned int i = 0; i < count; i++) {
		const char *name = entry->scope.count ? entry->scope.names[i] : NULL;

		if (!install_plan(entry, name, &position, added[i]))
			continue;
		for (unsigned int j = 0; j <= i; j++)
			rollback_plan(entry, entry->scope.count ? entry->scope.names[j] : NULL,
				      added[j]);
		return -1;
	}
	return 0;
}

static bool same_plan(const struct installed_plan *a, const struct installed_plan *b)
{
	if (a->redirect != b->redirect || a->count != b->count || a->dscp != b->dscp ||
	    a->continue_matching != b->continue_matching)
		return false;
	for (unsigned int i = 0; i < a->count; i++)
		if (a->spec[i].used != b->spec[i].used ||
		    memcmp(a->spec[i].text, b->spec[i].text, a->spec[i].used))
			return false;
	return true;
}

static bool same_nlri(const struct installed *r, const struct fsc_job *job)
{
	return r->len == job->nlri_len && !memcmp(r->nlri, job->data, job->nlri_len);
}

static int reconcile_classifier(const struct fsc_ingress *scope, bool verify_entries);

static int apply_job(struct fsc_job *job)
{
	struct installed *entry = NULL, *r;
	int result = FSC_OK;

	if (job->operation != FSC_INSTALL && job->operation != FSC_REMOVE)
		return FSC_PERMANENT;
	if (job->operation == FSC_INSTALL) {
		struct fsc_plan *plan = XMALLOC(MTYPE_TMP, sizeof(*plan));
		int compiled;

		entry = XCALLOC(MTYPE_TMP, sizeof(*entry));
		entry->len = job->nlri_len;
		entry->scope = job->scope;
		memcpy(entry->nlri, job->data, job->nlri_len);
		fsc_rule_id_with_table(entry->id, job->data, job->nlri_len,
				       job->data + job->nlri_len, job->ecommunity_len,
				       job->target_vrf_table);
		compiled = zebra_flowspec_compile(job->data, job->nlri_len,
						  job->data + job->nlri_len, job->ecommunity_len,
						  entry->id, plan);

		if (!compiled)
			save_plan(&entry->plan, plan);
		XFREE(MTYPE_TMP, plan);
		if (compiled) {
			zlog_warn("FlowSpec IPv4 backend: unsupported match/action %s", entry->id);
			free_installed(entry);
			entry = NULL;
			result = FSC_PERMANENT;
			goto remove_obsolete;
		}
		frr_each (flowspec_installed, &rules, r) {
			if (!same_nlri(r, job))
				continue;
			/* Remove obsolete interface matches before widening or retrying
			 * an install. Never keep an unrestricted match after narrowing.
			 */
			if (r->scope.count != entry->scope.count ||
			    memcmp(r->scope.names, entry->scope.names,
				   entry->scope.count * FSC_IFACE_LEN))
				r->committed = false;
			if (remove_scoped_plan(r, &entry->scope)) {
				free_installed(entry);
				return FSC_RETRY;
			}
		}
		if (entry->plan.redirect) {
			if (!entry->plan.target[0] || job->target_vrf_table) {
				if (!job->redirect_mark || !job->redirect_ready) {
					free_installed(entry);
					return FSC_RETRY;
				}
				entry->redirect_mark = fsc_packet_mark(job->redirect_mark);
				if (!entry->redirect_mark) {
					free_installed(entry);
					return FSC_RETRY;
				}
			} else if (redirect_by_mapping(entry)) {
				free_installed(entry);
				return FSC_RETRY;
			}
		}
		frr_each (flowspec_installed, &rules, r) {
			if (same_nlri(r, job) && r->redirect_mark == entry->redirect_mark &&
			    same_plan(&r->plan, &entry->plan) &&
			    r->scope.count == entry->scope.count &&
			    !memcmp(r->scope.names, entry->scope.names,
				    entry->scope.count * FSC_IFACE_LEN)) {
				free_installed(entry);
				entry = r;
				break;
			}
		}
		/* Retain partial installs so a newer update or withdraw can clean up. */
		if (!r)
			flowspec_installed_add_head(&rules, entry);
		if (reconcile_classifier(&job->ingress, false) != FSC_OK ||
		    (!initialized &&
		     (initialize() || reconcile_classifier(&job->ingress, false) != FSC_OK)) ||
		    install_action(entry) || install_scoped_plan(entry))
			return FSC_RETRY;
	}
remove_obsolete:
	frr_each_safe (flowspec_installed, &rules, r) {
		if (r == entry || !same_nlri(r, job))
			continue;
		r->committed = false;
		if (remove_scoped_plan(r, entry && same_plan(&r->plan, &entry->plan) ? &entry->scope
										     : NULL) ||
		    remove_unused_action(r)) {
			result = FSC_RETRY;
			continue;
		}
		flowspec_installed_del(&rules, r);
		free_installed(r);
	}
	if (entry && result == FSC_OK) {
		entry->committed = true;
		/* Report only the redirect resource referenced by the installed plan. */
		if (!entry->plan.redirect)
			job->redirect_mark = 0;
	}
	return result;
}

static int classifier_incomplete(void)
{
	const char *const argv[] = {
		iptables_path(),  "-w", "5", "-t", "mangle", "-nvxL", FSC_CHAIN,
		"--line-numbers", NULL,
	};
	struct installed *entry;
	size_t expected = 0, found = 0, size = 0;
	char *line = NULL;
	int result = -1;
	FILE *output;

	frr_each (flowspec_installed, &rules, entry)
		if (entry->committed)
			expected += entry->plan.count * MAX(entry->scope.count, 1);
	if (!expected)
		return 0;
	output = tmpfile();
	if (!output)
		return -1;
	if (!run(argv[0], argv, fileno(output)) && !fseek(output, 0, SEEK_SET)) {
		while (getline(&line, &size, output) >= 0) {
			unsigned int position;

			if (sscanf(line, "%u", &position) == 1)
				found++;
		}
		if (!ferror(output))
			result = found < expected;
	}
	free(line);
	fclose(output);
	return result;
}

/* Before the worker starts, this may run once on the Zebra startup thread. */
bool zebra_flowspec_backend_cleanup_stale(void)
{
	if (startup_cleaned)
		return true;
	/* Also detach the old unscoped hook after upgrade or restart. */
	if (detach_hook(FSC_CHAIN) || detach_hook(FSC_INGRESS_CHAIN) ||
	    remove_owned_chain(FSC_INGRESS_CHAIN) || remove_owned_chain(FSC_CHAIN) ||
	    cleanup_action_chains())
		return false;
	startup_cleaned = true;
	return true;
}

static int reconcile_classifier(const struct fsc_ingress *scope, bool verify_entries)
{
	const char *const jump[] = { "-j", FSC_INGRESS_CHAIN, NULL };
	struct installed *entry;
	int result;

	if (!zebra_flowspec_backend_cleanup_stale())
		return FSC_RETRY;
	if (!initialized)
		return FSC_OK;
	/* Reconcile ingress before installing or repairing any classifiers. */
	if (sync_ingress(scope, verify_entries))
		return FSC_RETRY;
	result = ipt("mangle", "-C", "PREROUTING", jump, NULL, 0);
	if (result == 1)
		repair_pending = true;
	else if (result)
		return FSC_RETRY;
	if (!repair_pending && verify_entries) {
		result = classifier_incomplete();
		if (result < 0)
			return FSC_RETRY;
		repair_pending = result != 0;
	}
	if (!repair_pending)
		return FSC_OK;
	result = ipt("mangle", "-N", FSC_CHAIN, NULL, NULL, 0);
	if (result && result != 1)
		return FSC_RETRY;
	frr_each (flowspec_installed, &rules, entry)
		if (entry->committed && (install_action(entry) || install_scoped_plan(entry)))
			return FSC_RETRY;
	if (ensure_hook())
		return FSC_RETRY;
	repair_pending = false;
	return FSC_OK;
}

static int flowspec_iptable_update(int cmd, struct zebra_pbr_iptable *iptable)
{
	struct fsc_job *job = iptable->content ? iptable->content->job : NULL;

	if (!job || cmd != (job->operation == FSC_INSTALL))
		return 0;

	/* Preserve retry vs permanent failure for the worker completion path. */
	job->result = apply_job(job);
	return job->result == FSC_OK;
}

void zebra_flowspec_backend_init(void)
{
	hook_register_prio(zebra_pbr_iptable_update, 0, flowspec_iptable_update);
}

int zebra_flowspec_backend_execute(struct fsc_job *job)
{
	struct zebra_pbr_packet_content content = { .job = job };
	struct zebra_pbr_iptable iptable = { .family = AF_INET, .content = &content };

	if (job->operation == FSC_RECONCILE)
		return reconcile_classifier(&job->ingress, true);
	job->result = FSC_PERMANENT;
	zebra_pbr_update_iptable(job->operation == FSC_INSTALL, &iptable);
	return job->result;
}

void zebra_flowspec_backend_close(void)
{
	struct installed *entry;

	if (initialized &&
	    (detach_hook(FSC_INGRESS_CHAIN) || remove_owned_chain(FSC_INGRESS_CHAIN)))
		zlog_warn("Could not detach the FlowSpec ingress chain");
	XFREE(MTYPE_TMP, installed_ingress.names);
	installed_ingress.count = 0;
	ingress_valid = false;
	for (entry = flowspec_installed_pop(&rules); entry;
	     entry = flowspec_installed_pop(&rules)) {
		if (remove_scoped_plan(entry, NULL) || remove_unused_action(entry))
			zlog_warn("FlowSpec backend cleanup failed");
		free_installed(entry);
	}
}

#else

bool zebra_flowspec_backend_cleanup_stale(void)
{
	return true;
}

bool zebra_flowspec_backend_available(void)
{
	return false;
}

void zebra_flowspec_backend_init(void)
{
}

bool zebra_flowspec_backend_counters(struct fsc_counter *samples, size_t count)
{
	return false;
}

int zebra_flowspec_backend_execute(struct fsc_job *job)
{
	(void)job;
	return FSC_PERMANENT;
}

void zebra_flowspec_backend_close(void)
{
}

#endif
