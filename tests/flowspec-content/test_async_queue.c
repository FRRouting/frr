// SPDX-License-Identifier: GPL-2.0-or-later
/* Link against the real async object and libfrr. Backend alone is simulated. */
#include <zebra.h>
#include <stdatomic.h>
#include "frr_pthread.h"
#include "libfrr.h"
#include "sigevent.h"
#include "zlog.h"
#include "zebra/zserv.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_flowspec_queue.h"
#include "zebra/zebra_pbr.h"

struct zebra_router zrouter;
static struct zebra_pbr_iptable *registered[4];

struct zebra_pbr_iptable *zebra_pbr_content_register(struct zserv *client, const char *name)
{
	struct zebra_pbr_iptable **slot = NULL;

	for (size_t i = 0; i < array_size(registered); i++) {
		struct zebra_pbr_iptable *entry = registered[i];

		if (entry && strmatch(entry->ipset_name, name)) {
			slot = &registered[i];
			break;
		}
		if (!entry && !slot)
			slot = &registered[i];
	}
	assert(slot);
	if (!*slot) {
		*slot = calloc(1, sizeof(**slot));
		(*slot)->content = calloc(1, sizeof(*(*slot)->content));
		strlcpy((*slot)->ipset_name, name, sizeof((*slot)->ipset_name));
	}
	(*slot)->content->installed = false;
	return *slot;
}

void zebra_pbr_content_unregister(struct zebra_pbr_iptable **iptable)
{
	if (!*iptable)
		return;
	for (size_t i = 0; i < array_size(registered); i++) {
		if (registered[i] != *iptable)
			continue;
		free((*iptable)->content);
		free(*iptable);
		registered[i] = NULL;
		*iptable = NULL;
		return;
	}
	abort();
}

static unsigned int startup_cleanups;

bool zebra_flowspec_backend_available(void)
{
	return true;
}

bool zebra_flowspec_backend_cleanup_stale(void)
{
	startup_cleanups++;
	return true;
}

static unsigned int counter_samples;

static void check_interface_names(void)
{
	const char unterminated[FSC_IFACE_LEN] = {
		'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a',
	};

	assert(fsc_iface_name_valid("eth0"));
	assert(fsc_iface_name_valid("vlan.42"));
	assert(!fsc_iface_name_valid(""));
	assert(!fsc_iface_name_valid("eth+"));
	assert(!fsc_iface_name_valid("!"));
	assert(!fsc_iface_name_valid("-j"));
	assert(!fsc_iface_name_valid("eth 0"));
	assert(!fsc_iface_name_valid(unterminated));
}

bool zebra_flowspec_backend_counters(struct fsc_counter *samples, size_t count)
{
	assert(count == 1);
	assert(!strncmp(samples[0].name, FSC_ID_PREFIX, strlen(FSC_ID_PREFIX)));
	counter_samples++;
	samples[0].packets = 7 * counter_samples;
	samples[0].bytes = 700 * counter_samples;
	samples[0].valid = true;
	return true;
}

static struct zserv client, other_client;
static uint64_t next_request;
static uint64_t last_request;
static unsigned int replies, successful_replies;
static uint8_t last_status;

int zserv_send_message(struct zserv *recipient, struct stream *msg)
{
	enum zapi_iptable_notify_owner note;
	uint32_t unique;
	uint8_t proto;

	assert(recipient == &client || recipient == &other_client);
	assert(stream_get_endp(msg) == ZEBRA_HEADER_SIZE + 21);
	stream_set_getp(msg, ZEBRA_HEADER_SIZE - sizeof(uint16_t));
	assert(stream_getw(msg) == ZEBRA_IPTABLE_NOTIFY_OWNER);
	assert(zapi_iptable_notify_decode(msg, &unique, &note));
	assert(note == ZAPI_IPTABLE_FLOWSPEC_RESULT && !unique);
	last_request = stream_getq(msg);
	assert(stream_getc(msg) <= 1);
	last_status = stream_getc(msg);
	if (last_status == FSC_OK)
		successful_replies++;
	assert(stream_getw(msg) == 3);
	assert(stream_getc(msg) == 3);
	assert(stream_getc(msg) == 0x81);
	proto = stream_getc(msg);
	assert(proto == 17 || proto == 6);
	assert(STREAM_READABLE(msg) == 0);
	stream_free(msg);
	replies++;
	return 0;
}

static pthread_t main_id;
static atomic_int calls, removes, closed, other_calls;
static atomic_bool release_job;
static uint64_t last_gen;
static int mode, ticks, phase;
static bool finished;
static atomic_llong first_ms, second_ms;
static long long retry_progress_ms;
static uint8_t nlri[] = { 3, 0x81, 17 };
static const uint8_t ec[] = { 0x80, 6, 0, 0, 0, 0, 0, 0 };
static const uint8_t traffic_action_only[] = { 0x80, 7, 0, 0, 0, 0, 0, 1 };
static uint8_t redirect_ec[] = { 0x01, 0x0c, 198, 51, 100, 2, 0, 0 };
static const uint32_t existing_vrf_table = 80000;
static const vrf_id_t existing_vrf_id = 100;
static vrf_id_t requested_vrf_id = 100, active_vrf_id = 100;

bool zebra_flowspec_vrf_ready(vrf_id_t vrf_id, uint32_t table)
{
	return table == existing_vrf_table && vrf_id == active_vrf_id;
}
static unsigned int reserves, releases, rule_adds, rule_deletes;
static unsigned int reserve_attempts;
static unsigned int pending_add, pending_delete, pending_rib, pending_purge;
static unsigned int purge_requests;
static bool rib_present;
static bool route_ready;
static uint8_t other_redirect_nlri[] = { 3, 0x81, 6 };
static uint32_t active_rule_table[513], pending_add_table;

enum mixed_redirect_action {
	MIXED_VRF,
	MIXED_GATEWAY,
	MIXED_VRF_DISCARD,
};
static enum mixed_redirect_action mixed_action;

static uint32_t redirect_table(unsigned int index)
{
	return index ? 70000 : 512;
}

static uint32_t redirect_id(unsigned int index)
{
	return index ? 1 : 512;
}

bool zebra_flowspec_rule_update(uint32_t mark, uint32_t table, bool install)
{
	assert(pthread_equal(pthread_self(), main_id));
	if (mode == 11 || mode == 13 || mode == 16) {
		assert(table == existing_vrf_table && mark == 1);
		if (install) {
			assert(!pending_add);
			pending_add = mark;
		} else {
			assert(!pending_delete);
			pending_delete = mark;
		}
		return true;
	}
	if (mode == 12) {
		assert(mark && mark < array_size(active_rule_table));
		assert(table == existing_vrf_table || table == redirect_table(0));
		if (install) {
			assert(!pending_add && !active_rule_table[mark]);
			pending_add = mark;
			pending_add_table = table;
		} else {
			assert(!pending_delete && active_rule_table[mark] == table);
			pending_delete = mark;
		}
		return true;
	}
	assert(mode == 10 || mode == 14);
	if (install) {
		assert(table == redirect_table(reserves - 1));
		assert(route_ready && mark == redirect_id(reserves - 1) && !pending_add);
		pending_add = mark;
		rule_adds++;
	} else {
		assert(table == redirect_table(releases));
		assert(mark == redirect_id(releases) && !pending_delete);
		assert(atomic_load(&calls) == 2 || atomic_load(&removes) == 1);
		pending_delete = mark;
		rule_deletes++;
	}
	return true;
}

uint32_t zebra_flowspec_route_reserve(struct in_addr gateway)
{
	assert((mode == 10 || mode == 12 || mode == 14) && pthread_equal(pthread_self(), main_id));
	assert(ntohl(gateway.s_addr) == 0xc6336402 || ntohl(gateway.s_addr) == 0xc6336403);
	/* Exhaust the allocator once; a later retry can acquire a table. */
	if (mode == 14 && !reserve_attempts++)
		return 0;
	return redirect_table(reserves++);
}

bool zebra_flowspec_route_ready(uint32_t table, struct in_addr gateway)
{
	assert((mode == 10 || mode == 12 || mode == 14) && pthread_equal(pthread_self(), main_id));
	assert(table == redirect_table(reserves - 1));
	assert(ntohl(gateway.s_addr) == 0xc6336401 + reserves);
	return route_ready;
}

bool zebra_flowspec_route_remove(uint32_t table)
{
	assert((mode == 10 || mode == 12 || mode == 14) && pthread_equal(pthread_self(), main_id));
	assert(table == redirect_table(releases) && !pending_rib);
	pending_rib = table;
	rib_present = true;
	return true;
}

bool zebra_flowspec_route_in_rib(uint32_t table)
{
	assert((mode == 10 || mode == 12 || mode == 14) && table == redirect_table(releases));
	return rib_present;
}

enum zebra_dplane_result dplane_flowspec_route_delete(uint32_t table)
{
	assert(mode == 10 || mode == 12 || mode == 14);
	assert(table == redirect_table(releases) && !pending_purge && !rib_present);
	pending_purge = table;
	purge_requests++;
	return ZEBRA_DPLANE_REQUEST_QUEUED;
}

void zebra_flowspec_table_release(uint32_t table)
{
	assert((mode == 10 || mode == 12 || mode == 14) && pthread_equal(pthread_self(), main_id));
	assert(table == redirect_table(releases) && !pending_rib && !rib_present);
	releases++;
}

static long long nowms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);

	return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

int zebra_flowspec_backend_execute(struct fsc_job *job)
{
	assert(!pthread_equal(pthread_self(), main_id));
	if (job->operation == FSC_RECONCILE)
		return FSC_OK;
	if (mode == 8 && job->data[2] == 6) {
		atomic_fetch_add(&other_calls, 1);
		return FSC_OK;
	}
	assert(job->nlri_len == sizeof(nlri));
	assert(!memcmp(job->data, nlri, sizeof(nlri)) ||
	       (mode == 12 &&
		!memcmp(job->data, other_redirect_nlri, sizeof(other_redirect_nlri))));
	if (job->operation == FSC_REMOVE) {
		atomic_fetch_add(&removes, 1);
		return FSC_OK;
	}
	if (mode == 16) {
		assert(job->ecommunity_len == 8);
		if (job->data[job->nlri_len + 1] == 8) {
			assert(job->target_vrf_table == existing_vrf_table);
			if (!job->redirect_ready)
				return FSC_RETRY;
		} else {
			assert(job->data[job->nlri_len + 1] == 6);
			assert(!job->redirect_mark && !job->target_vrf_table);
			if (!atomic_load(&release_job))
				return FSC_RETRY;
		}
		atomic_fetch_add(&calls, 1);
		return FSC_OK;
	}
	if (mode == 12) {
		assert(job->ecommunity_len == 8 || job->ecommunity_len == 16);
		if (job->ecommunity_len == 16) {
			assert(!job->target_vrf_table && !job->redirect_mark);
		} else {
			assert(job->redirect_mark);
			if (!job->redirect_ready)
				return FSC_RETRY;
		}
		atomic_fetch_add(&calls, 1);
		return FSC_OK;
	}
	assert(job->ecommunity_len == 8);
	if (mode == 10 || mode == 14) {
		assert(job->data[job->nlri_len] == 1);
		if (!job->redirect_mark) {
			assert(!job->redirect_ready);
			return FSC_RETRY;
		}
		assert(job->redirect_mark == redirect_id(job->data[job->nlri_len + 5] - 2));
		if (!job->redirect_ready)
			return FSC_RETRY;
	} else {
		assert(job->data[job->nlri_len] == 0x80);
		if (mode == 11 || mode == 13) {
			assert(job->target_vrf_table == existing_vrf_table);
			assert(job->redirect_mark == 1);
			if (!job->redirect_ready)
				return FSC_RETRY;
		}
	}
	if (mode == 9) {
		assert(job->scope.count == 1);
		assert(!strcmp(job->scope.names[0], "eth0"));
	} else {
		assert(job->scope.count == 0);
	}
	int n = atomic_fetch_add(&calls, 1) + 1;

	if (mode == 1 || mode == 4 || mode == 7) {
		if (n == 1)
			while (!atomic_load(&release_job))
				usleep(1000);
	}
	if (mode == 2 && n == 2)
		assert(job->generation > last_gen);
	last_gen = job->generation;
	if (mode == 3) {
		if (n == 1) {
			first_ms = nowms();
			return FSC_RETRY;
		}
		second_ms = nowms();
	}
	if ((mode == 4 && n == 1) || mode == 8)
		return FSC_RETRY;
	if (mode == 5 && n != 2)
		return FSC_PERMANENT;
	return FSC_OK;
}

void zebra_flowspec_backend_close(void)
{
	assert(!pthread_equal(pthread_self(), main_id));
	atomic_fetch_add(&closed, 1);
}

static void submit(struct zserv *sender, uint8_t *rule, bool withdraw, bool truncated)
{
	struct stream *msg = stream_new(64);
	bool local_vrf = !withdraw &&
			 (mode == 11 || mode == 13 ||
			  (mode == 12 && mixed_action != MIXED_GATEWAY) || (mode == 16 && !phase));

	stream_putq(msg, ++next_request);
	stream_putw(msg, sizeof(nlri));
	stream_putw(msg, withdraw					   ? 0
			 : mode == 12 && mixed_action == MIXED_VRF_DISCARD ? 2 * sizeof(ec)
									   : sizeof(ec));
	stream_putw(msg, !withdraw && mode == 9 ? 1 : 0);
	stream_putl(msg, local_vrf ? existing_vrf_table : 0);
	stream_putl(msg, local_vrf ? requested_vrf_id : VRF_DEFAULT);
	stream_put(msg, rule, sizeof(nlri));
	if (!withdraw && !truncated) {
		const uint8_t *action = (mode == 10 || mode == 14) ? redirect_ec : ec;

		static const uint8_t redirect_vrf_ec[] = { 0x80, 8, 0, 0, 0, 0, 0, 1 };

		if (local_vrf)
			action = redirect_vrf_ec;
		else if (mode == 12)
			action = redirect_ec;
		if (mode == 5 && phase == 1)
			action = traffic_action_only;
		stream_put(msg, action, sizeof(ec));
		if (mode == 12 && mixed_action == MIXED_VRF_DISCARD)
			stream_put(msg, ec, sizeof(ec));
	}
	if (!withdraw && mode == 9 && !truncated) {
		static const char iface[FSC_IFACE_LEN] = "eth0";

		stream_put(msg, iface, sizeof(iface));
	}
	zebra_flowspec_read(sender, msg, withdraw);
	stream_free(msg);
}

/* Inject a complete envelope containing invalid or duplicate interface names.
 * A malformed request must not claim the owner or reach the worker.
 */
static void reject_scope(const char *name, bool duplicate)
{
	struct stream *msg = stream_new(128);
	char iface[FSC_IFACE_LEN] = {};

	strlcpy(iface, name, sizeof(iface));
	stream_putq(msg, ++next_request);
	stream_putw(msg, sizeof(nlri));
	stream_putw(msg, sizeof(ec));
	stream_putw(msg, duplicate ? 2 : 1);
	stream_putl(msg, 0);
	stream_putl(msg, VRF_DEFAULT);
	stream_put(msg, nlri, sizeof(nlri));
	stream_put(msg, ec, sizeof(ec));
	stream_put(msg, iface, sizeof(iface));
	if (duplicate)
		stream_put(msg, iface, sizeof(iface));
	zebra_flowspec_read(&other_client, msg, false);
	stream_free(msg);
	assert(!replies && !registered[0]);
}

static void put(bool withdraw)
{
	submit(&client, nlri, withdraw, false);
}

static void *release_later(void *unused)
{
	usleep(50000);
	atomic_store(&release_job, true);
	return NULL;
}

static bool test_mixed_redirect(void)
{
	if (pending_add) {
		active_rule_table[pending_add] = pending_add_table;
		zebra_flowspec_rule_result(pending_add, true, true);
		pending_add = 0;
	}
	if (pending_delete) {
		active_rule_table[pending_delete] = 0;
		zebra_flowspec_rule_result(pending_delete, false, true);
		pending_delete = 0;
	}
	if (pending_rib) {
		zebra_flowspec_rib_removed(pending_rib);
		pending_rib = 0;
		rib_present = false;
	}
	if (pending_purge) {
		zebra_flowspec_route_delete_result(pending_purge, true);
		pending_purge = 0;
	}

	if (phase == 0 && successful_replies == 1) {
		assert(active_rule_table[1] == existing_vrf_table && !reserves);
		submit(&client, other_redirect_nlri, false, false);
		phase++;
	} else if (phase == 1 && successful_replies == 2) {
		assert(active_rule_table[1] == existing_vrf_table);
		assert(active_rule_table[2] == existing_vrf_table && !reserves);
		mixed_action = MIXED_GATEWAY;
		route_ready = true;
		put(false);
		phase++;
	} else if (phase == 2 && successful_replies == 3 && !active_rule_table[1]) {
		assert(active_rule_table[2] == existing_vrf_table);
		assert(active_rule_table[512] == redirect_table(0) && reserves == 1 && !releases);
		mixed_action = MIXED_VRF;
		put(false);
		phase++;
	} else if (phase == 3 && successful_replies == 4 && releases == 1) {
		assert(!active_rule_table[512]);
		assert(active_rule_table[1] == existing_vrf_table);
		assert(active_rule_table[2] == existing_vrf_table && purge_requests == 1);
		mixed_action = MIXED_VRF_DISCARD;
		put(false);
		phase++;
	} else if (phase == 4 && successful_replies == 5 && !active_rule_table[1]) {
		assert(active_rule_table[2] == existing_vrf_table);
		active_vrf_id = VRF_DEFAULT;
		zebra_flowspec_vrf_disabled(existing_vrf_id);
		phase++;
	} else if (phase == 5 && successful_replies == 6 && !active_rule_table[2]) {
		assert(atomic_load(&removes) == 1);
		put(false);
		phase++;
	} else if (phase == 6 && successful_replies == 7) {
		size_t installed = 0;

		assert(atomic_load(&calls) == 6 && atomic_load(&removes) == 1);
		for (size_t i = 0; i < array_size(registered); i++)
			installed += registered[i] && registered[i]->content->installed;
		assert(installed == 1);
		put(true);
		phase++;
	} else if (phase == 7 && successful_replies == 8) {
		assert(!active_rule_table[1] && !active_rule_table[512]);
		assert(reserves == 1 && releases == 1 && purge_requests == 1);
		assert(atomic_load(&removes) == 2);
		return true;
	}
	return false;
}

static void tick(struct event *event)
{
	ticks++;
	assert(ticks < 900); /* under 9 seconds; no hung worker/test */
	int n = atomic_load(&calls), r = atomic_load(&removes);

	if (mode == 1 || mode == 4) {
		if (!phase && n == 1 && ticks > 20) {
			assert(ticks >= 20);
			put(true);
			atomic_store(&release_job, true);
			phase = 1;
		}
		if (phase && r == 1) {
			assert(n == 1);
			finished = true;
			return;
		}
	} else if (mode == 2) {
		if (!phase && n == 1) {
			put(true);
			phase = 1;
		} else if (phase == 1 && r == 1) {
			put(false);
			phase = 2;
		} else if (phase == 2 && n == 2) {
			finished = true;
			return;
		}
	} else if (mode == 3) {
		long long first = atomic_load(&first_ms);
		long long second = atomic_load(&second_ms);
		long long now = nowms();

		/* Observe main-loop progress during the retry delay. */
		if (first && !second && !retry_progress_ms && now - first >= 250)
			retry_progress_ms = now;

		if (n == 2 && second) {
			assert(second - first >= 900);
			assert(retry_progress_ms);
			assert(retry_progress_ms < second);
			finished = true;
			return;
		}
	} else if (mode == 5) {
		if (!phase && ticks > 150) {
			assert(n == 1 && replies == 1 && last_status == FSC_PERMANENT);
			assert(!registered[0]);
			put(false);
			phase = 1;
		} else if (phase == 1 && replies == 2) {
			assert(last_status == FSC_OK && registered[0]->content->installed);
			put(false);
			phase = 2;
		} else if (phase == 2 && replies == 3) {
			assert(n == 3 && last_status == FSC_PERMANENT);
			assert(!registered[0] && !registered[1]);
			finished = true;
			return;
		}
	} else if (mode == 6) {
		if (!phase && n == 1 && replies == 1) {
			assert(last_request == next_request && last_status == FSC_OK);
			submit(&other_client, nlri, false, false);
			assert(replies == 2 && last_status == FSC_PERMANENT);
			zebra_flowspec_client_close(&client);
			phase = 1;
		} else if (phase == 1 && r == 1 && ticks > 20) {
			assert(replies == 2);
			submit(&other_client, nlri, false, false);
			phase = 2;
		} else if (phase == 2 && n == 2 && replies == 3) {
			finished = true;
			return;
		}
	} else if (mode == 9 && n == 1 && replies == 1) {
		assert(last_request == next_request && last_status == FSC_OK);
		assert(registered[0] && registered[0]->content->installed);
		if (!phase) {
			assert(!registered[0]->content->counters_valid);
			zebra_flowspec_request_counters();
			phase = 1;
		} else if (phase == 1 && registered[0]->content->counters_valid) {
			assert(registered[0]->content->packets == 7);
			assert(registered[0]->content->bytes == 700);
			zebra_flowspec_request_counters();
			phase = 2;
		} else if (phase == 2 && registered[0]->content->packets == 14) {
			assert(registered[0]->content->counters_valid);
			assert(registered[0]->content->bytes == 1400);
			finished = true;
			return;
		}
	} else if (mode == 10) {
		if (!phase && ticks > 15) {
			assert(reserves == 1 && !rule_adds && !n);
			route_ready = true;
			phase = 1;
		} else if (phase == 1 && pending_add) {
			assert(!n && !successful_replies && rule_adds == 1);
			zebra_flowspec_rule_result(pending_add, true, false);
			pending_add = 0;
			phase = 2;
		} else if (phase == 2 && pending_add) {
			assert(!n && !successful_replies && rule_adds == 2);
			zebra_flowspec_rule_result(pending_add, true, true);
			pending_add = 0;
			phase = 3;
		} else if (phase == 3 && successful_replies == 1) {
			assert(reserves == 1 && releases == 0 && n == 1);
			redirect_ec[5] = 3;
			put(false);
			phase = 4;
		} else if (phase == 4 && pending_add) {
			assert(n == 1 && !rule_deletes);
			zebra_flowspec_rule_result(pending_add, true, true);
			pending_add = 0;
			phase = 5;
		} else if (phase == 5 && pending_delete) {
			assert(reserves == 2 && releases == 0 && successful_replies == 2);
			zebra_flowspec_rule_result(pending_delete, false, false);
			pending_delete = 0;
			phase = 6;
		} else if (phase == 6 && pending_delete) {
			assert(releases == 0 && rule_deletes == 2);
			zebra_flowspec_rule_result(pending_delete, false, true);
			pending_delete = 0;
			phase = 7;
		} else if (phase == 7 && pending_rib) {
			assert(!releases && !purge_requests);
			zebra_flowspec_rib_removed(pending_rib);
			pending_rib = 0;
			phase = 8;
		} else if (phase == 8) {
			assert(!releases && !purge_requests && rib_present);
			rib_present = false;
			phase = 9;
		} else if (phase == 9 && pending_purge) {
			assert(!releases && purge_requests == 1);
			zebra_flowspec_route_delete_result(pending_purge, false);
			pending_purge = 0;
			phase = 10;
		} else if (phase == 10 && pending_purge) {
			assert(!releases && purge_requests == 2);
			zebra_flowspec_route_delete_result(pending_purge, true);
			pending_purge = 0;
			assert(releases == 1);
			put(true);
			phase = 11;
		} else if (phase == 11 && pending_delete) {
			assert(r == 1 && releases == 1 && successful_replies == 3);
			zebra_flowspec_rule_result(pending_delete, false, true);
			pending_delete = 0;
			phase = 12;
		} else if (phase == 12 && pending_rib) {
			zebra_flowspec_rib_removed(pending_rib);
			pending_rib = 0;
			rib_present = false;
			phase = 13;
		} else if (phase == 13 && pending_purge) {
			assert(releases == 1 && purge_requests == 3);
			zebra_flowspec_route_delete_result(pending_purge, true);
			pending_purge = 0;
			assert(releases == 2);
			finished = true;
			return;
		}
	} else if (mode == 11) {
		if (!phase && pending_add) {
			assert(!n && !reserves);
			zebra_flowspec_rule_result(pending_add, true, true);
			pending_add = 0;
			phase = 1;
		} else if (phase == 1 && successful_replies == 1) {
			/* Replace the VRF, keeping the Linux table number. */
			active_vrf_id = existing_vrf_id + 1;
			zebra_flowspec_vrf_disabled(existing_vrf_id);
			phase = 2;
		} else if (phase == 2 && pending_delete) {
			assert(r == 1 && !releases && !pending_rib && !pending_purge);
			zebra_flowspec_rule_result(pending_delete, false, true);
			pending_delete = 0;
			put(false);
			phase = 3;
		} else if (phase == 3 && successful_replies == 3) {
			assert(n == 1 && r == 2 && !pending_add && !registered[0]);
			requested_vrf_id = active_vrf_id;
			put(false);
			phase = 4;
		} else if (phase == 4 && pending_add) {
			assert(n == 1);
			zebra_flowspec_rule_result(pending_add, true, true);
			pending_add = 0;
			phase = 5;
		} else if (phase == 5 && successful_replies == 4) {
			assert(n == 2 && !reserves && !releases);
			finished = true;
			return;
		}
	} else if (mode == 13) {
		if (!phase && pending_add) {
			/* Miss the disable notification: the next retry must revalidate. */
			active_vrf_id = existing_vrf_id + 1;
			zebra_flowspec_rule_result(pending_add, true, false);
			pending_add = 0;
			phase = 1;
		} else if (phase == 1 && pending_delete) {
			assert(!n && r == 1 && !pending_add);
			zebra_flowspec_rule_result(pending_delete, false, true);
			pending_delete = 0;
			assert(!registered[0] && !reserves && !releases);
			finished = true;
			return;
		}
	} else if (mode == 16) {
		if (!phase && pending_add) {
			zebra_flowspec_rule_result(pending_add, true, true);
			pending_add = 0;
			phase = 1;
		} else if (phase == 1 && successful_replies == 1) {
			/* Lose the old VRF without a notification and hold its
			 * discard replacement in retry until the old rule is gone.
			 */
			active_vrf_id = existing_vrf_id + 1;
			phase = 2;
			put(false);
		} else if (phase == 2 && pending_delete) {
			assert(n == 1 && r == 1 && !reserves && !releases);
			zebra_flowspec_rule_result(pending_delete, false, true);
			pending_delete = 0;
			atomic_store(&release_job, true);
			phase = 3;
		} else if (phase == 3 && successful_replies == 2) {
			assert(n == 2 && r == 1 && !pending_add);
			finished = true;
			return;
		}
	} else if (mode == 14) {
		if (!phase && pending_add) {
			assert(reserve_attempts == 2 && reserves == 1 && !n);
			zebra_flowspec_rule_result(pending_add, true, true);
			pending_add = 0;
			phase = 1;
		} else if (phase == 1 && successful_replies == 1) {
			assert(n == 1 && !r);
			put(true);
			phase = 2;
		} else if (phase == 2 && pending_delete) {
			assert(r == 1 && !releases);
			zebra_flowspec_rule_result(pending_delete, false, true);
			pending_delete = 0;
			phase = 3;
		} else if (phase == 3 && pending_rib) {
			zebra_flowspec_rib_removed(pending_rib);
			pending_rib = 0;
			rib_present = false;
			phase = 4;
		} else if (phase == 4 && pending_purge) {
			zebra_flowspec_route_delete_result(pending_purge, true);
			pending_purge = 0;
			assert(releases == 1 && !registered[0]);
			finished = true;
			return;
		}
	} else if (mode == 12 && test_mixed_redirect()) {
		finished = true;
		return;
	} else if (mode == 8 && atomic_load(&other_calls) == 1) {
		assert(n == 1 && ticks < 50);
		finished = true;
		return;
	} else if (mode == 7 && n == 1) {
		pthread_t thread;

		pthread_create(&thread, NULL, release_later, NULL);

		zebra_flowspec_finish();
		pthread_join(thread, NULL);
		assert(atomic_load(&closed) == 1);
		finished = true;
		return;
	}
	event_add_timer_msec(zrouter.master, tick, NULL, 10, NULL);
}

int main(int argc, char **argv)
{
	assert(argc == 2);
	mode = atoi(argv[1]);
	main_id = pthread_self();
	zlog_aux_init("flowspec-test", LOG_WARNING);
	zrouter.master = event_master_create("flowspec-test");
	signal_init(zrouter.master, 0, NULL);
	frr_pthread_init();
	frr_is_after_fork = true;
	if (mode == 15) {
		unsetenv("FRR_FLOWSPEC_PACKET_CONTENT");
		zebra_flowspec_start();
		assert(startup_cleanups == 1 && !atomic_load(&calls));
		put(false);
		assert(replies == 1 && last_status == FSC_PERMANENT);
		setenv("FRR_FLOWSPEC_PACKET_CONTENT", "0", 1);
		put(false);
		put(true);
		assert(replies == 3 && last_status == FSC_PERMANENT);
		zebra_flowspec_request_counters();
		zebra_flowspec_finish();
		assert(!atomic_load(&calls) && !atomic_load(&removes) && !atomic_load(&closed));
		assert(!registered[0] && !reserves && !rule_adds && !counter_samples);
		event_master_free(zrouter.master);
		printf("scenario 15 passed; disabled requests rejected without worker\n");
		return 0;
	}
	setenv("FRR_FLOWSPEC_PACKET_CONTENT", "1", 1);
	if (mode == 16)
		zebra_flowspec_start();
	if (mode == 9) {
		check_interface_names();
		reject_scope("-j", false);
		reject_scope("eth+", false);
		reject_scope("eth0", true);
		submit(&other_client, nlri, false, true);
	}
	if (mode == 14)
		route_ready = true;
	put(false);
	if (mode == 2) {
		put(false);
		put(true);
		put(false);
	}
	if (mode == 8) {
		uint8_t other[] = { 3, 0x81, 6 };

		submit(&client, other, false, false);
	}
	/* The request data is copied before the ZAPI input stream is freed. */
	event_add_timer_msec(zrouter.master, tick, NULL, 10, NULL);
	struct event event;

	while (!finished && event_fetch(zrouter.master, &event))
		event_call(&event);
	zebra_flowspec_finish();
	assert(finished && atomic_load(&closed) == 1);
	for (size_t i = 0; i < array_size(registered); i++)
		assert(registered[i] == NULL);
	frr_pthread_finish();
	event_master_free(zrouter.master);
	printf("scenario %d passed; event loop ticks=%d, installs=%d, withdrawals=%d\n", mode,
	       ticks, atomic_load(&calls), atomic_load(&removes));
	return 0;
}
