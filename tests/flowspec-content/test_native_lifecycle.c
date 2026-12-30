// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>
#include "json.h"
#include "printfrr.h"
#include <string.h>
#include "tests/flowspec-content/test_native_lifecycle.h"
#include "zebra/zebra_flowspec_queue.h"
#include "zebra/zebra_pbr.h"

DEFINE_HOOK(zebra_pbr_iptable_update, (int cmd, struct zebra_pbr_iptable *iptable), (cmd, iptable));

int zebra_pbr_update_iptable(int cmd, struct zebra_pbr_iptable *iptable)
{
	return hook_call(zebra_pbr_iptable_update, cmd, iptable);
}

static char *kernel[32];
static unsigned int count;
static int fail_insert, fail_delete;
static bool fail_action, fail_listing, fail_check;
static bool prerouting_hook, legacy_hook;
static bool ingress_chain, classifier_chain;
static char allowed[8][FSC_IFACE_LEN];
static size_t allowed_count;
static int fail_ingress_add = -1;
static struct {
	char name[sizeof(FSC_ACTION_PREFIX) + FSC_ID_LEN - 1];
	char *rule;
	char *second;
} actions[8];

static unsigned int mapping_mark = 102;
static const char *mapping_rule;
static bool legacy_tool_paths;

int fsc_test_access(const char *path, int mode)
{
	const char *iptables = legacy_tool_paths ? "/sbin/iptables" : "/usr/sbin/iptables";
	const char *ip = legacy_tool_paths ? "/bin/ip" : "/usr/sbin/ip";

	assert(mode == X_OK);
	return strmatch(path, iptables) || strmatch(path, ip) ? 0 : -1;
}

struct json_object *fsc_test_json_from_file(const char *path)
{
	assert(strstr(path, "flowspec-vpn-targets.json"));
	char value[80];

	snprintfrr(value, sizeof(value), "{\"65000:100\":{\"mark\":%u,\"table\":102}}",
		   (FSC_MARK_EXTERNAL_TAG | (mapping_mark << 16)));
	return json_tokener_parse(value);
}

static char *spec(const char *const argv[], unsigned int start)
{
	char text[32768];
	size_t used = 0;

	used += snprintfrr(text + used, sizeof(text) - used, "%s:", argv[4]);

	for (unsigned int i = start; argv[i]; i++) {
		int n = snprintfrr(text + used, sizeof(text) - used, "%s|", argv[i]);

		assert(n >= 0 && (size_t)n < sizeof(text) - used);

		used += n;
	}
	return strdup(text);
}

static int action_command(const char *op, const char *const argv[], int output)
{
	unsigned int i;

	for (i = 0; i < array_size(actions); i++)
		if (strmatch(actions[i].name, argv[6]))
			break;
	if (strmatch(op, "-N")) {
		if (i < array_size(actions))
			return 1;
		for (i = 0; i < array_size(actions) && actions[i].name[0]; i++)
			;
		assert(i < array_size(actions));
		strlcpy(actions[i].name, argv[6], sizeof(actions[i].name));
		return 0;
	}
	if (i == array_size(actions))
		return 2;
	if (strmatch(op, "-S"))
		return 0;
	if (strmatch(op, "-C")) {
		char *key = spec(argv, 7);
		int result = (!actions[i].rule || !strmatch(actions[i].rule, key)) &&
			     (!actions[i].second || !strmatch(actions[i].second, key));

		free(key);
		return result;
	}
	if (strmatch(op, "-A")) {
		assert(!actions[i].second);
		if (fail_action) {
			fail_action = false;
			return 4;
		}
		if (actions[i].rule)
			actions[i].second = spec(argv, 7);
		else
			actions[i].rule = spec(argv, 7);
		return 0;
	}
	if (strmatch(op, "-D")) {
		char *key = spec(argv, 7);

		assert(actions[i].rule && strmatch(actions[i].rule, key));
		free(key);
		free(actions[i].rule);
		actions[i].rule = actions[i].second;
		actions[i].second = NULL;
		return 0;
	}
	if (strmatch(op, "-nvxL")) {
		assert(actions[i].rule);
		dprintf(output, " 7 700 DROP all\n");
		if (actions[i].second)
			dprintf(output, " 7 700 DSCP all\n");
		return 0;
	}
	if (strmatch(op, "-F")) {
		free(actions[i].rule);
		actions[i].rule = NULL;
		free(actions[i].second);
		actions[i].second = NULL;
		return 0;
	}
	assert(strmatch(op, "-X") && !actions[i].rule);
	for (unsigned int j = 0; j < count; j++)
		assert(!strstr(kernel[j], argv[6]));
	actions[i].name[0] = '\0';
	return 0;
}

int fsc_test_run(const char *binary, const char *const argv[], int output)
{
	const char *op = argv[5];

	if (strmatch(binary, legacy_tool_paths ? "/bin/ip" : "/usr/sbin/ip")) {
		char expected[sizeof("0xffffffff/0xffffffff")];

		assert(strmatch(argv[1], "-4") && strmatch(argv[2], "rule"));
		assert(strmatch(argv[3], "show") && strmatch(argv[4], "fwmark"));
		snprintfrr(expected, sizeof(expected), "0x%x/0x%x",
			   FSC_MARK_EXTERNAL_TAG | (mapping_mark << 16), FSC_MARK_MASK);
		assert(strmatch(argv[5], expected));
		assert(strmatch(argv[6], "table") && strmatch(argv[7], "102"));
		if (mapping_rule)
			dprintf(output, "%s", mapping_rule);
		else
			dprintf(output, "100:\tfrom all fwmark %s lookup sample_table\n", expected);
		return 0;
	}
	assert(strmatch(binary, legacy_tool_paths ? "/sbin/iptables" : "/usr/sbin/iptables"));
	assert(strmatch(argv[4], "mangle"));
	if (!argv[6]) {
		assert(strmatch(op, "-S"));
		if (fail_listing) {
			fail_listing = false;
			return 4;
		}
		if (classifier_chain)
			dprintf(output, "-N " FSC_CHAIN "\n");
		if (ingress_chain)
			dprintf(output, "-N FRR-FSC-INGRESS\n");
		for (unsigned int i = 0; i < array_size(actions); i++)
			if (actions[i].name[0])
				dprintf(output, "-N %s\n", actions[i].name);
		return 0;
	}
	if (strmatch(argv[6], "PREROUTING")) {
		bool *hook = strmatch(argv[strmatch(op, "-I") ? 9 : 8], FSC_CHAIN)
				     ? &legacy_hook
				     : &prerouting_hook;

		if (strmatch(op, "-C")) {
			if (hook == &legacy_hook ? !classifier_chain : !ingress_chain)
				return 2;
			return !*hook;
		}
		if (strmatch(op, "-D")) {
			assert(*hook);
			*hook = false;
			return 0;
		}
		assert(strmatch(op, "-I") && strmatch(argv[7], "1"));
		assert(hook != &legacy_hook);
		*hook = true;
		return 0;
	}
	if (strmatch(argv[6], "FRR-FSC-INGRESS")) {
		if (strmatch(op, "-N")) {
			if (ingress_chain)
				return 1;
			ingress_chain = true;
			return 0;
		}
		if (!ingress_chain)
			return 2;
		if (strmatch(op, "-S")) {
			if (output >= 0) {
				dprintf(output, "-N FRR-FSC-INGRESS\n");
				for (size_t i = 0; i < allowed_count; i++)
					dprintf(output,
						"-A FRR-FSC-INGRESS -i %s -j " FSC_CHAIN "\n",
						allowed[i]);
			}
			return 0;
		}
		if (strmatch(op, "-F")) {
			allowed_count = 0;
			return 0;
		}
		if (strmatch(op, "-X")) {
			assert(!allowed_count && !prerouting_hook);
			ingress_chain = false;
			return 0;
		}
		assert(strmatch(op, "-A") && strmatch(argv[7], "-i") && strmatch(argv[9], "-j") &&
		       strmatch(argv[10], FSC_CHAIN));
		assert(classifier_chain && allowed_count < array_size(allowed));
		if (fail_ingress_add == (int)allowed_count) {
			fail_ingress_add = -1;
			return 4;
		}
		strlcpy(allowed[allowed_count++], argv[8], FSC_IFACE_LEN);
		return 0;
	}
	if (strncmp(argv[6], FSC_ACTION_PREFIX, sizeof(FSC_ACTION_PREFIX) - 1) == 0)
		return action_command(op, argv, output);
	assert(strmatch(argv[6], FSC_CHAIN));
	if (!strcmp(op, "-nvxL")) {
		for (unsigned int i = 0; i < count; i++) {
			const char *name = strstr(kernel[i], "--comment|");

			assert(name);
			name += strlen("--comment|");
			if (argv[7] && strmatch(argv[7], "--line-numbers"))
				dprintf(output, "%u ", i + 1);
			dprintf(output, "7 700 /* %.*s */\n", (int)strcspn(name, "|"), name);
		}
		return 0;
	}
	if (!strcmp(op, "-N")) {
		if (classifier_chain)
			return 1;
		classifier_chain = true;
		return 0;
	}
	if (!classifier_chain)
		return 2;
	if (!strcmp(op, "-S"))
		return 0;
	if (!strcmp(op, "-X")) {
		assert(!count);
		classifier_chain = false;
		return 0;
	}
	if (!strcmp(op, "-F")) {
		for (unsigned int i = 0; i < count;) {
			if (!strncmp(kernel[i], argv[4], strlen(argv[4]))) {
				free(kernel[i]);
				kernel[i] = kernel[--count];
			} else
				i++;
		}
		return 0;
	}
	char *key = spec(argv, !strcmp(op, "-I") ? 8 : 7);
	unsigned int index = 0;

	while (index < count && strcmp(kernel[index], key))

		index++;
	if (!strcmp(op, "-C")) {
		bool target_present = false;

		for (unsigned int i = 0; i < array_size(actions); i++)
			if (actions[i].name[0] && strstr(key, actions[i].name))
				target_present = true;
		free(key);
		if (fail_check) {
			fail_check = false;
			return 2;
		}
		if (!target_present)
			return 2;
		return index < count ? 0 : 1;
	}
	if (!strcmp(op, "-I")) {
		unsigned int position = strtoul(argv[7], NULL, 10);

		if (fail_insert > 0 && --fail_insert == 0) {
			free(key);
			return 4;
		}
		assert(count < array_size(kernel) && position && position <= count + 1);
		index = position - 1;
		memmove(kernel + index + 1, kernel + index, (count - index) * sizeof(*kernel));
		kernel[index] = key;
		count++;
		return 0;
	}
	if (!strcmp(op, "-D")) {
		free(key);
		if (fail_delete > 0 && --fail_delete == 0)
			return 4;
		assert(index < count);
		free(kernel[index]);
		memmove(kernel + index, kernel + index + 1, (--count - index) * sizeof(*kernel));
		return 0;
	}
	abort();
}
static bool read_counters(const char *name, uint64_t *packets, uint64_t *bytes)
{
	struct fsc_counter sample = {};

	strlcpy(sample.name, name, sizeof(sample.name));
	if (!zebra_flowspec_backend_counters(&sample, 1) || !sample.valid)
		return false;
	*packets = sample.packets;
	*bytes = sample.bytes;
	return true;
}

static char default_interfaces[][FSC_IFACE_LEN] = { "eth0", "eth1" };
static struct fsc_job job = {
	.operation = FSC_INSTALL,
	.ingress = { .count = 2, .names = default_interfaces },
};
static const uint8_t nlri[] = { 3,    0x81, 17, 5, 0x91, 0x23, 0x28, 14,
				0x12, 0,    0,	2, 88,	 88,   255,  255 };
static const uint8_t deny[] = { 0x80, 6, 0, 0, 0, 0, 0, 0 };
static const uint8_t traffic_action_only[] = { 0x80, 7, 0, 0, 0, 0, 0, 1 };
static const uint8_t rate[] = { 0x80, 12, 0, 0, 0x42, 0xc8, 0, 0 };
static const uint8_t redirect_rt[] = { 0x80, 8, 0xfd, 0xe8, 0, 0, 0, 100 };
static void setjob(const uint8_t *n, size_t len, const uint8_t *e)
{
	job.operation = FSC_INSTALL;
	job.nlri_len = len;
	job.ecommunity_len = 8;
	job.redirect_mark = 0;
	job.target_vrf_table = 0;
	job.redirect_ready = false;
	memcpy(job.data, n, len);
	memcpy(job.data + len, e, 8);
}

static void check_priority_pair(const uint8_t *first, size_t first_len, const uint8_t *second,
				size_t second_len)
{
	char first_id[FSC_ID_LEN], second_id[FSC_ID_LEN];
	char name[sizeof(FSC_ID_PREFIX) + FSC_ID_LEN - 1];
	uint64_t packets, bytes;

	fsc_rule_id(first_id, first, first_len, deny, sizeof(deny));
	fsc_rule_id(second_id, second, second_len, rate, sizeof(rate));
	snprintfrr(name, sizeof(name), FSC_ID_PREFIX "%s", first_id);
	for (unsigned int reverse = 0; reverse < 2; reverse++) {
		if (reverse) {
			setjob(second, second_len, rate);
			assert(zebra_flowspec_backend_execute(&job) == FSC_OK);
			setjob(first, first_len, deny);
		} else {
			setjob(first, first_len, deny);
			assert(zebra_flowspec_backend_execute(&job) == FSC_OK);
			setjob(second, second_len, rate);
		}
		assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 2);
		assert(strstr(kernel[0], first_id) && strstr(kernel[1], second_id));
		struct fsc_counter samples[2] = {};
		bool first_is_lower = strcmp(first_id, second_id) < 0;

		snprintfrr(samples[0].name, sizeof(samples[0].name), FSC_ID_PREFIX "%s",
			   first_is_lower ? first_id : second_id);
		snprintfrr(samples[1].name, sizeof(samples[1].name), FSC_ID_PREFIX "%s",
			   first_is_lower ? second_id : first_id);
		assert(zebra_flowspec_backend_counters(samples, array_size(samples)));
		for (unsigned int i = 0; i < array_size(samples); i++)
			assert(samples[i].valid && samples[i].packets == 7 &&
			       samples[i].bytes == 700);

		setjob(first, first_len, deny);
		job.operation = FSC_REMOVE;
		assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
		assert(strstr(kernel[0], second_id));
		assert(!read_counters(name, &packets, &bytes));

		zebra_flowspec_backend_close();
		assert(count == 0);
	}
}

static void check_mixed_rule_priority(void)
{
	static const uint8_t ordinary_host[] = { 1, 32, 192, 0, 2, 7 };
	static const uint8_t ordinary_prefix[] = { 1, 24, 192, 0, 2 };
	static const uint8_t ordinary_protocol[] = { 1, 24, 192, 0, 2, 3, 0x81, 17 };
	static const uint8_t content_prefix[] = { 1, 24, 192, 0,    2, 14,   0x10,
						  0, 0,	 2,   0x45, 0, 0xff, 0xff };
	static const uint8_t content_host[] = {
		1, 32, 192, 0, 2, 7, 14, 0x10, 0, 0, 1, 0x45, 0xff,
	};

	/* An earlier component decides the order before Packet Content. */
	check_priority_pair(ordinary_host, sizeof(ordinary_host), content_prefix,
			    sizeof(content_prefix));
	check_priority_pair(ordinary_protocol, sizeof(ordinary_protocol), content_prefix,
			    sizeof(content_prefix));
	check_priority_pair(content_host, sizeof(content_host), content_prefix,
			    sizeof(content_prefix));

	/* The longer component list wins when the common components match. */
	check_priority_pair(content_prefix, sizeof(content_prefix), ordinary_prefix,
			    sizeof(ordinary_prefix));
}

static const char *check_action(const char *id)
{
	for (unsigned int i = 0; i < array_size(actions); i++)
		if (actions[i].name[0] && strstr(actions[i].name, id))
			return actions[i].rule;
	return NULL;
}

static void check_cross_action_priority(void)
{
	static const uint8_t short_match[] = { 3,  0x81, 17, 5, 0x91, 0x23, 0x28,
					       14, 0x12, 0,  0, 1,    88,   255 };
	char higher[FSC_ID_LEN], lower[FSC_ID_LEN];

	fsc_rule_id(higher, nlri, sizeof(nlri), rate, sizeof(rate));
	fsc_rule_id(lower, short_match, sizeof(short_match), redirect_rt, sizeof(redirect_rt));
	for (unsigned int reverse = 0; reverse < 2; reverse++) {
		setjob(reverse ? nlri : short_match, reverse ? sizeof(nlri) : sizeof(short_match),
		       reverse ? rate : redirect_rt);
		assert(zebra_flowspec_backend_execute(&job) == FSC_OK);
		setjob(reverse ? short_match : nlri, reverse ? sizeof(short_match) : sizeof(nlri),
		       reverse ? redirect_rt : rate);
		assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 2);
		assert(strstr(kernel[0], "-g|" FSC_ACTION_PREFIX) && strstr(kernel[0], higher));
		assert(strstr(kernel[1], "-g|" FSC_ACTION_PREFIX) && strstr(kernel[1], lower));
		const char *higher_action = check_action(higher);
		const char *lower_action = check_action(lower);

		assert(higher_action && strstr(higher_action, "--hashlimit-above|100/second|"));
		assert(lower_action &&
		       strstr(lower_action, "-j|MARK|--set-xmark|0xc0660000/0xffff0000|"));
		zebra_flowspec_backend_close();
		assert(count == 0 && !check_action(higher) && !check_action(lower));
	}
}

static void check_redirect_to_ip(void)
{
	static const uint8_t ordinary_host[] = { 1, 32, 192, 0, 2, 7 };
	static const uint8_t redirect_ip[] = { 0x01, 0x0c, 198, 51, 100, 2, 0, 0 };
	char id[FSC_ID_LEN];

	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	setjob(ordinary_host, sizeof(ordinary_host), redirect_ip);
	job.redirect_mark = 512;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 1);
	job.redirect_ready = true;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 2);
	fsc_rule_id(id, ordinary_host, sizeof(ordinary_host), redirect_ip, sizeof(redirect_ip));
	assert(strstr(kernel[0], id));
	assert(strstr(check_action(id), "-j|MARK|--set-xmark|0x82000000/0xffff0000|"));

	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	assert(!check_action(id));
	zebra_flowspec_backend_close();
	assert(count == 0);
}

static void check_discard_overrides_redirect(void)
{
	static const uint8_t redirect_ip[] = { 0x01, 0x0c, 198, 51, 100, 2, 0, 0 };
	const uint8_t *const actions_to_check[] = { redirect_ip, redirect_rt };
	char id[FSC_ID_LEN];

	for (unsigned int i = 0; i < array_size(actions_to_check); i++) {
		setjob(nlri, sizeof(nlri), actions_to_check[i]);
		job.target_vrf_table = i ? 80000 : 0;
		job.redirect_mark = 1;
		job.redirect_ready = true;
		assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
		assert(job.redirect_mark == 1);

		memcpy(job.data + job.nlri_len + job.ecommunity_len, deny, sizeof(deny));
		job.ecommunity_len += sizeof(deny);
		assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
		assert(!job.redirect_mark);
		fsc_rule_id_with_table(id, nlri, sizeof(nlri), job.data + job.nlri_len,
				       job.ecommunity_len, job.target_vrf_table);
		assert(strstr(check_action(id), "-j|DROP|"));

		job.operation = FSC_REMOVE;
		assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
		assert(!check_action(id));
	}
}

static void check_mapping_change(void)
{
	char id[FSC_ID_LEN];

	setjob(nlri, sizeof(nlri), redirect_rt);
	fsc_rule_id(id, nlri, sizeof(nlri), redirect_rt, sizeof(redirect_rt));
	static const char *const invalid[] = {
		"",
		"100:\tfrom all lookup sample_table\n",
		"100:\tfrom all fwmark 0xc0660000/0xff000000 lookup sample_table\n",
		"100:\tnot from all fwmark 0xc0660000/0xffff0000 lookup sample_table\n",
	};

	legacy_tool_paths = true;
	assert(zebra_flowspec_backend_available());
	for (unsigned int i = 0; i < array_size(invalid); i++) {
		mapping_rule = invalid[i];
		assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 0);
	}
	mapping_rule = NULL;
	for (unsigned int i = 0; i < 3; i++) {
		mapping_mark = i == 1 ? 103 : 102;
		assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
		assert(strstr(check_action(id), i == 1 ? "--set-xmark|0xc0670000/0xffff0000|"
						       : "--set-xmark|0xc0660000/0xffff0000|"));
	}
	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	legacy_tool_paths = false;
}

static void check_dscp_marking(void)
{
	static const uint8_t marking[] = { 0x80, 9, 0, 0, 0, 0, 0, 32 };
	char id[FSC_ID_LEN];
	char name[sizeof(FSC_ID_PREFIX) + FSC_ID_LEN - 1];
	uint64_t packets, bytes;

	setjob(nlri, sizeof(nlri), marking);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	fsc_rule_id(id, nlri, sizeof(nlri), marking, sizeof(marking));
	assert(strstr(check_action(id), "-j|DSCP|--set-dscp|32|"));

	memcpy(job.data + job.nlri_len + sizeof(marking), deny, sizeof(deny));
	job.ecommunity_len += sizeof(deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	fsc_rule_id(id, nlri, sizeof(nlri), job.data + job.nlri_len, job.ecommunity_len);
	assert(strstr(check_action(id), "-j|DSCP|--set-dscp|32|"));
	for (unsigned int i = 0; i < array_size(actions); i++)
		if (actions[i].name[0] && strstr(actions[i].name, id))
			assert(strstr(actions[i].second, "-j|DROP|"));
	snprintfrr(name, sizeof(name), FSC_ID_PREFIX "%s", id);
	assert(read_counters(name, &packets, &bytes));
	assert(packets == 7 && bytes == 700);

	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	assert(!check_action(id));
}

int main(void)
{
	struct zebra_pbr_iptable ordinary = {};
	uint64_t packets, bytes;
	char id[FSC_ID_LEN], name[sizeof(FSC_ID_PREFIX) + FSC_ID_LEN - 1];

	assert(fsc_packet_mark(512) == 0x82000000);
	assert(fsc_mark_id(fsc_packet_mark(512)) == 512);
	assert(!fsc_mark_id(512) && !fsc_mark_id(0x82000001));
	assert(!fsc_packet_mark(FSC_MARK_MAX + 1));
	assert(fsc_policy_mark_owned(0x82000000, 0xffff0000));
	assert(!fsc_policy_mark_owned(0x82000000, UINT32_MAX));
	assert(!fsc_policy_mark_owned(0x7a, 0xff));
	assert(!fsc_policy_mark_owned(0xc0660000, FSC_MARK_MASK));
	assert(fsc_mapping_mark_valid(0xc0660000));
	assert(!fsc_mapping_mark_valid(0x80660000));
	zebra_flowspec_backend_init();
	assert(zebra_pbr_update_iptable(1, &ordinary) == 0 && count == 0);
	/* Listing failure is not proof of an absent chain. No filters exist yet. */
	setjob(nlri, sizeof(nlri), deny);
	fail_listing = true;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY);
	assert(!classifier_chain && !ingress_chain && !prerouting_hook);
	job.operation = FSC_REMOVE;
	fail_listing = true;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK);
	strlcpy(actions[0].name, FSC_ACTION_PREFIX "0123456789abcdef0123", sizeof(actions[0].name));
	actions[0].rule = strdup("mangle:-j|DROP|");
	assert(actions[0].rule);
	assert(!read_counters("match0x0000", &packets, &bytes));
	/* A previous release may have left a namespace-wide hook. */
	legacy_hook = true;
	classifier_chain = true;
	assert(zebra_flowspec_backend_cleanup_stale());
	assert(!legacy_hook && !classifier_chain && !check_action("0123456789abcdef0123"));
	assert(zebra_flowspec_backend_cleanup_stale());
	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	assert(prerouting_hook && !legacy_hook && allowed_count == 2);
	assert(strmatch(allowed[0], "eth0") && strmatch(allowed[1], "eth1"));
	/* A moved interface is removed even when the selected NLRI is unchanged. */
	job.operation = FSC_RECONCILE;
	job.ingress.count = 1;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && allowed_count == 1);
	assert(strmatch(allowed[0], "eth0") && count == 1);
	job.ingress.count = 0;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && !allowed_count);
	job.ingress.count = 2;
	fail_ingress_add = 1;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && allowed_count == 1 &&
	       !prerouting_hook);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && allowed_count == 2);
	/* A missing guard entry is also repaired, not broadened to any. */
	allowed_count = 1;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && allowed_count == 2);
	strlcpy(allowed[0], "foreign", sizeof(allowed[0]));
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && strmatch(allowed[0], "eth0"));
	prerouting_hook = false;
	job.operation = FSC_RECONCILE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && prerouting_hook && count == 1);
	free(kernel[0]);
	count = 0;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && prerouting_hook && count == 1);
	job.operation = FSC_INSTALL;
	assert(!check_action("0123456789abcdef0123"));
	fsc_rule_id(id, nlri, sizeof(nlri), deny, sizeof(deny));
	snprintfrr(name, sizeof(name), FSC_ID_PREFIX "%s", id);
	assert(read_counters(name, &packets, &bytes));
	assert(packets == 7 && bytes == 700);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	setjob(nlri, sizeof(nlri), rate);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	job.operation = FSC_REMOVE;
	/* Status 2 with both chains still present is a real failure. */
	fail_check = true;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 1);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	/* A failed action install must never publish its classifier entry. */
	setjob(nlri, sizeof(nlri), deny);
	fail_action = true;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 0);
	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK);
	/* Narrow an existing unrestricted rule, retain overlapping interface
	 * matches during replacement, then restore the unrestricted rule.
	 */
	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	job.scope.count = 2;
	strlcpy(job.scope.names[0], "eth0", sizeof(job.scope.names[0]));
	strlcpy(job.scope.names[1], "eth1", sizeof(job.scope.names[1]));
	fail_insert = 2;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 0);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 2);
	assert(strstr(kernel[0], "-i|eth0|") && strstr(kernel[1], "-i|eth1|"));
	assert(read_counters(name, &packets, &bytes));
	assert(packets == 14 && bytes == 1400);
	job.scope.count = 1;
	strlcpy(job.scope.names[0], "eth1", sizeof(job.scope.names[0]));
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	assert(strstr(kernel[0], "-i|eth1|"));
	strlcpy(job.scope.names[0], "eth2", sizeof(job.scope.names[0]));
	fail_insert = 1;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 0);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	assert(strstr(kernel[0], "-i|eth2|"));
	job.scope.count = 0;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	assert(!strstr(kernel[0], "-i|"));
	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	/* Failed expansion AND failed rollback must remain withdrawable. */
	uint8_t port[] = { 5, 0x91, 0, 80 };

	setjob(port, sizeof(port), deny);

	fail_insert = 2;
	fail_delete = 1;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 1);
	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	/* Failed new update must not hide an older installed action. */
	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK);
	setjob(nlri, sizeof(nlri), rate);
	fail_insert = 1;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 1);
	job.operation = FSC_REMOVE;
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 0);
	/* A permanent replacement failure retires the old action and retries
	 * removal errors before reporting permanent rejection.
	 */
	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK && count == 1);
	assert(check_action(id));
	setjob(nlri, sizeof(nlri), traffic_action_only);
	fail_delete = 1;
	assert(zebra_flowspec_backend_execute(&job) == FSC_RETRY && count == 1);
	assert(zebra_flowspec_backend_execute(&job) == FSC_PERMANENT && count == 0);
	for (unsigned int i = 0; i < array_size(actions); i++)
		assert(!actions[i].name[0]);
	setjob(nlri, sizeof(nlri), deny);
	assert(zebra_flowspec_backend_execute(&job) == FSC_OK);
	zebra_flowspec_backend_close();
	assert(count == 0);
	check_mixed_rule_priority();
	check_cross_action_priority();
	check_redirect_to_ip();
	check_discard_overrides_redirect();
	check_mapping_change();
	check_dscp_marking();
	for (unsigned int i = 0; i < array_size(actions); i++)
		assert(!actions[i].name[0]);
	puts("native lifecycle, partial install, failed rollback and superseding withdraw passed");
	return 0;
}
