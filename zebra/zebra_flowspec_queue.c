// SPDX-License-Identifier: GPL-2.0-or-later
/* Main-thread desired state + one FRR worker. No BGP object crosses threads. */
#include <zebra.h>
#include "typesafe.h"
#include "frr_pthread.h"
#include "frrevent.h"
#include "monotime.h"
#include "memory.h"
#include "log.h"
#include "zebra/zserv.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_flowspec_queue.h"
#include "lib/printfrr.h"
#include "zebra/zebra_pbr.h"
#include "if.h"
#include "vrf.h"

PREDECL_DLIST(flowspec_desired);
PREDECL_DLIST(flowspec_redirects);

enum flowspec_rule_state {
	FLOWSPEC_RULE_IDLE,
	FLOWSPEC_RULE_ADD_PENDING,
	FLOWSPEC_RULE_INSTALLED,
	FLOWSPEC_RULE_DELETE_PENDING,
	FLOWSPEC_ROUTE_REMOVE,
	FLOWSPEC_ROUTE_RIB_PENDING,
	FLOWSPEC_ROUTE_DRAINING,
	FLOWSPEC_ROUTE_DELETE_PENDING,
};

struct redirect_lease {
	struct flowspec_redirects_item list_item;
	struct in_addr gateway;
	uint32_t target_table;
	vrf_id_t target_vrf_id;
	uint32_t mark, table;
	enum flowspec_rule_state state;
	bool used;
	int64_t retry_at;
};
DECLARE_DLIST(flowspec_redirects, struct redirect_lease, list_item);

struct desired {
	struct fsc_scope scope;
	struct flowspec_desired_item list_item;
	uint64_t generation, request;
	int64_t due;
	uint16_t nlri_len, ecommunity_len;
	unsigned int failures;
	uint32_t target_vrf_table;
	vrf_id_t target_vrf_id;
	struct in_addr gateway;
	struct flowspec_redirects_head redirects;
	bool withdraw, dirty, suspend;
	struct zebra_pbr_iptable *iptable;
	struct zebra_pbr_iptable *previous_iptable;
	uint8_t data[FSC_NLRI_MAX + FSC_ECOM_MAX];
};
DECLARE_DLIST(flowspec_desired, struct desired, list_item);

static struct flowspec_desired_head desired_rules = INIT_DLIST(desired_rules);
static struct flowspec_redirects_head retired_redirects = INIT_DLIST(retired_redirects);
static struct frr_pthread *worker;
static struct event *timer, *job_event, *completion, *cleanup_event;
static struct fsc_job *active_job;
static int64_t reconcile_due;
static struct fsc_ingress ingress_scope;
static uint64_t sequence;
static bool stopped;
static bool reconcile_enabled;
static struct zserv *owner;

/* Only the Zebra main thread reads the native interface/VRF database. The
 * worker receives an owned, immutable copy; no interface pointer crosses it.
 */
static bool ingress_interface(const struct interface *ifp)
{
	const char *name = ifp->name;
	size_t len = strlen(name);

	/* Use exact interface names, never an iptables wildcard or option. */
	return ifp->ifindex != IFINDEX_INTERNAL && !if_is_vrf(ifp) && len && len < FSC_IFACE_LEN &&
	       name[0] != '-' &&
	       strspn(name,
		      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-") == len;
}

static void refresh_ingress(void)
{
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);
	struct interface *ifp;
	struct fsc_ingress next = {};
	bool changed = false;
	size_t index = 0;

	FOR_ALL_INTERFACES (vrf, ifp) {
		if (!ingress_interface(ifp))
			continue;
		if (next.count >= ingress_scope.count ||
		    !strmatch(ingress_scope.names[next.count], ifp->name))
			changed = true;
		next.count++;
	}
	if (!changed && next.count == ingress_scope.count)
		return;
	if (next.count) {
		next.names = XCALLOC(MTYPE_TMP, next.count * sizeof(*next.names));
		FOR_ALL_INTERFACES (vrf, ifp) {
			if (!ingress_interface(ifp))
				continue;
			assert(next.names && index < next.count);
			strlcpy(next.names[index++], ifp->name, FSC_IFACE_LEN);
		}
		assert(index == next.count);
	}
	XFREE(MTYPE_TMP, ingress_scope.names);
	ingress_scope = next;
	reconcile_due = 0;
}

static void copy_ingress(struct fsc_job *job)
{
	job->ingress.count = ingress_scope.count;
	if (!ingress_scope.count)
		return;
	job->ingress.names = XMALLOC(MTYPE_TMP, ingress_scope.count * sizeof(*ingress_scope.names));
	memcpy(job->ingress.names, ingress_scope.names,
	       ingress_scope.count * sizeof(*ingress_scope.names));
}


struct flowspec_counter_request {
	size_t count;
	bool valid;
	struct fsc_counter samples[];
};

static struct flowspec_counter_request *counter_request;
static struct event *counter_event, *counter_completion;

static int compare_counter_names(const void *left, const void *right)
{
	const struct fsc_counter *a = left;
	const struct fsc_counter *b = right;

	return strcmp(a->name, b->name);
}

static int find_counter_name(const void *key, const void *value)
{
	const struct fsc_counter *sample = value;

	return strcmp(key, sample->name);
}

static void publish_counters(struct event *event)
{
	struct flowspec_counter_request *request = EVENT_ARG(event);
	struct desired *d;

	frr_each (flowspec_desired, &desired_rules, d) {
		struct zebra_pbr_packet_content *content = d->iptable ? d->iptable->content : NULL;
		const struct fsc_counter *sample;

		if (!content || !content->installed)
			continue;
		sample = bsearch(d->iptable->ipset_name, request->samples, request->count,
				 sizeof(*sample), find_counter_name);
		if (!sample || sample->generation != d->generation)
			continue;
		content->counters_valid = request->valid && sample->valid;
		content->packets = sample->packets;
		content->bytes = sample->bytes;
	}
	XFREE(MTYPE_TMP, counter_request);
}

static void read_counters(struct event *event)
{
	struct flowspec_counter_request *request = EVENT_ARG(event);

	request->valid = zebra_flowspec_backend_counters(request->samples, request->count);
	event_add_event(zrouter.master, publish_counters, request, 0, &counter_completion);
}

void zebra_flowspec_request_counters(void)
{
	struct desired *d;
	size_t count = 0;

	if (stopped || !worker || counter_request)
		return;
	frr_each (flowspec_desired, &desired_rules, d)
		if (d->iptable && d->iptable->content->installed)
			count++;
	if (!count)
		return;
	counter_request = XCALLOC(MTYPE_TMP, sizeof(*counter_request) +
						     count * sizeof(*counter_request->samples));
	frr_each (flowspec_desired, &desired_rules, d) {
		struct fsc_counter *sample;

		if (!d->iptable || !d->iptable->content->installed)
			continue;
		sample = &counter_request->samples[counter_request->count++];
		sample->generation = d->generation;
		strlcpy(sample->name, d->iptable->ipset_name, sizeof(sample->name));
	}
	qsort(counter_request->samples, count, sizeof(*counter_request->samples),
	      compare_counter_names);
	event_add_event(worker->master, read_counters, counter_request, 0, &counter_event);
}

static int64_t now_msec(void)
{
	struct timeval now;

	monotime(&now);

	return (int64_t)now.tv_sec * 1000 + now.tv_usec / 1000;
}

static void dispatch_pending_job(struct event *event);
static void send_result(struct zserv *client, uint64_t request, bool withdraw, int result,
			const uint8_t *nlri, uint16_t nlri_len)
{
	struct stream *s = stream_new(ZEBRA_HEADER_SIZE + 18 + nlri_len);

	zclient_create_header(s, ZEBRA_IPTABLE_NOTIFY_OWNER, VRF_DEFAULT);
	stream_putw(s, ZAPI_IPTABLE_FLOWSPEC_RESULT);
	stream_putl(s, 0);
	stream_putq(s, request);
	stream_putc(s, withdraw);
	stream_putc(s, result);
	stream_putw(s, nlri_len);
	stream_put(s, nlri, nlri_len);
	stream_putw_at(s, 0, stream_get_endp(s));
	zserv_send_message(client, s);
}

static void retire_redirects(struct desired *d, uint32_t keep)
{
	struct redirect_lease *lease;

	frr_each_safe (flowspec_redirects, &d->redirects, lease) {
		if (lease->mark == keep)
			continue;
		flowspec_redirects_del(&d->redirects, lease);
		flowspec_redirects_add_tail(&retired_redirects, lease);
	}
}

static bool update_redirect_rule(struct redirect_lease *lease, bool install)
{
	uint32_t table = lease->target_table ? lease->target_table : lease->table;

	return zebra_flowspec_rule_update(lease->mark, table, install);
}

/* Mark IDs are independent of Linux routing table numbers. */
static uint32_t redirect_marks[(FSC_MARK_MAX + 32) / 32];
static uint32_t redirect_mark_count;

static bool redirect_mark_used(uint32_t mark)
{
	return redirect_marks[mark / 32] & (UINT32_C(1) << (mark % 32));
}

static uint32_t allocate_redirect_mark(uint32_t table)
{
	uint32_t mark = table;

	assert(redirect_mark_count < FSC_MARK_MAX);
	if (!fsc_packet_mark(mark) || redirect_mark_used(mark)) {
		for (mark = 1; redirect_mark_used(mark); mark++)
			;
	}
	redirect_marks[mark / 32] |= UINT32_C(1) << (mark % 32);
	redirect_mark_count++;
	return mark;
}

static void release_redirect_mark(uint32_t mark)
{
	assert(redirect_mark_used(mark));
	redirect_marks[mark / 32] &= ~(UINT32_C(1) << (mark % 32));
	redirect_mark_count--;
}

static void release_retired_redirect(struct redirect_lease *lease)
{
	if (lease->table)
		zebra_flowspec_table_release(lease->table);
	release_redirect_mark(lease->mark);
	flowspec_redirects_del(&retired_redirects, lease);
	XFREE(MTYPE_TMP, lease);
}

static void delete_retired_redirects(int64_t now)
{
	struct redirect_lease *lease;

	frr_each (flowspec_redirects, &retired_redirects, lease) {
		if (lease->retry_at > now)
			continue;
		switch (lease->state) {
		case FLOWSPEC_RULE_IDLE:
		case FLOWSPEC_RULE_INSTALLED:
			if (update_redirect_rule(lease, false))
				lease->state = FLOWSPEC_RULE_DELETE_PENDING;
			else
				lease->retry_at = now + 1000;
			break;
		case FLOWSPEC_ROUTE_REMOVE:
			if (zebra_flowspec_route_remove(lease->table))
				lease->state = FLOWSPEC_ROUTE_RIB_PENDING;
			else
				lease->retry_at = now + 1000;
			break;
		case FLOWSPEC_ROUTE_DRAINING:
			if (zebra_flowspec_route_in_rib(lease->table))
				break;
			/* Queue the final delete after the RIB has drained its old work. */
			if (dplane_flowspec_route_delete(lease->table) ==
			    ZEBRA_DPLANE_REQUEST_QUEUED)
				lease->state = FLOWSPEC_ROUTE_DELETE_PENDING;
			else
				lease->retry_at = now + 1000;
			break;
		case FLOWSPEC_RULE_ADD_PENDING:
		case FLOWSPEC_RULE_DELETE_PENDING:
		case FLOWSPEC_ROUTE_RIB_PENDING:
		case FLOWSPEC_ROUTE_DELETE_PENDING:
			break;
		}
	}
}

void zebra_flowspec_rib_removed(uint32_t table)
{
	struct redirect_lease *lease;

	frr_each (flowspec_redirects, &retired_redirects, lease)
		if (lease->table == table && lease->state == FLOWSPEC_ROUTE_RIB_PENDING) {
			lease->state = FLOWSPEC_ROUTE_DRAINING;
			return;
		}
}

void zebra_flowspec_route_delete_result(uint32_t table, bool success)
{
	struct redirect_lease *lease;

	frr_each_safe (flowspec_redirects, &retired_redirects, lease)
		if (lease->table == table && lease->state == FLOWSPEC_ROUTE_DELETE_PENDING) {
			if (success)
				release_retired_redirect(lease);
			else {
				lease->state = FLOWSPEC_ROUTE_DRAINING;
				lease->retry_at = now_msec() + 1000;
			}
			return;
		}
}

void zebra_flowspec_rule_result(uint32_t mark, bool install, bool success)
{
	struct redirect_lease *lease;
	struct desired *d;

	if (stopped)
		return;

	frr_each_safe (flowspec_redirects, &retired_redirects, lease) {
		if (lease->mark != mark)
			continue;
		if (install && lease->state == FLOWSPEC_RULE_ADD_PENDING) {
			lease->state = FLOWSPEC_RULE_IDLE;
		} else if (!install && lease->state == FLOWSPEC_RULE_DELETE_PENDING) {
			if (!success) {
				lease->state = FLOWSPEC_RULE_IDLE;
				lease->retry_at = now_msec() + 1000;
				return;
			}
			if (lease->gateway.s_addr) {
				lease->state = FLOWSPEC_ROUTE_REMOVE;
				lease->retry_at = 0;
			} else
				release_retired_redirect(lease);
		}
		return;
	}
	if (!install)
		return;

	frr_each (flowspec_desired, &desired_rules, d)
		frr_each (flowspec_redirects, &d->redirects, lease)
			if (lease->mark == mark && lease->state == FLOWSPEC_RULE_ADD_PENDING) {
				lease->state = success ? FLOWSPEC_RULE_INSTALLED
						       : FLOWSPEC_RULE_IDLE;
				if (success) {
					d->due = 0;
					d->failures = 0;
				}
				return;
			}
}

static void prepare_redirect(struct desired *d, struct fsc_job *job)
{
	struct in_addr gateway = d->gateway;
	uint32_t target = gateway.s_addr ? 0 : d->target_vrf_table;
	struct redirect_lease *lease;
	uint32_t table = 0;

	job->target_vrf_table = target;
	if (!gateway.s_addr && !target)
		return;
	if (target && !zebra_flowspec_vrf_ready(d->target_vrf_id, target))
		return;
	/* Unready candidates have never been referenced by a classifier. */
	frr_each_safe (flowspec_redirects, &d->redirects, lease) {
		if (lease->used ||
		    (lease->gateway.s_addr == gateway.s_addr && lease->target_table == target &&
		     lease->target_vrf_id == d->target_vrf_id))
			continue;
		flowspec_redirects_del(&d->redirects, lease);
		flowspec_redirects_add_tail(&retired_redirects, lease);
	}
	frr_each (flowspec_redirects, &d->redirects, lease)
		if (lease->gateway.s_addr == gateway.s_addr && lease->target_table == target &&
		    lease->target_vrf_id == d->target_vrf_id)
			break;
	if (!lease) {
		if (redirect_mark_count == FSC_MARK_MAX) {
			if (!d->failures)
				zlog_warn("IPv4 FlowSpec redirect: no policy mark IDs available");
			return;
		}
		if (gateway.s_addr) {
			table = zebra_flowspec_route_reserve(gateway);
			if (!table) {
				if (!d->failures)
					zlog_warn("IPv4 FlowSpec redirect to %pI4: route table allocation failed",
						  &gateway);
				return;
			}
		}
		lease = XCALLOC(MTYPE_TMP, sizeof(*lease));
		lease->gateway = gateway;
		lease->target_table = target;
		lease->target_vrf_id = d->target_vrf_id;
		lease->table = table;
		lease->mark = allocate_redirect_mark(table);
		flowspec_redirects_add_tail(&d->redirects, lease);
	}
	job->redirect_mark = lease->mark;
	if (!target && !zebra_flowspec_route_ready(lease->table, gateway))
		return;
	if (lease->state == FLOWSPEC_RULE_IDLE && update_redirect_rule(lease, true))
		lease->state = FLOWSPEC_RULE_ADD_PENDING;
	job->redirect_ready = lease->state == FLOWSPEC_RULE_INSTALLED;
	lease->used |= job->redirect_ready;
}

static void handle_job_completion(struct event *event)
{
	struct fsc_job *job = EVENT_ARG(event);
	struct desired *d;

	frr_each (flowspec_desired, &desired_rules, d)
		if (d->nlri_len == job->nlri_len && memcmp(d->data, job->data, job->nlri_len) == 0)
			break;

	if (d && d->generation == job->generation) {
		if (job->suspend && !d->withdraw) {
			if (job->result == FSC_OK) {
				d->suspend = false;
				/* Retire old resources before trying the redirect again. */
				retire_redirects(d, 0);
			}
			job->result = FSC_RETRY;
		}
		if (job->result == FSC_OK)
			retire_redirects(d, d->withdraw ? 0 : job->redirect_mark);
		else if (job->result == FSC_PERMANENT)
			retire_redirects(d, 0);
		if (owner && d->request)
			send_result(owner, d->request, d->withdraw, job->result, job->data,
				    job->nlri_len);
		if (job->result == FSC_RETRY) {
			unsigned int delay = 1U << MIN(d->failures, 5U);

			d->failures++;
			d->due = now_msec() + (int64_t)delay * 1000;
		} else if (d->withdraw && job->result == FSC_OK) {
			flowspec_desired_del(&desired_rules, d);
			zebra_pbr_content_unregister(&d->iptable);
			zebra_pbr_content_unregister(&d->previous_iptable);
			XFREE(MTYPE_TMP, d);
		} else {
			d->dirty = false;
			if (d->iptable && job->result == FSC_OK) {
				d->iptable->content->installed = true;
				zebra_pbr_content_unregister(&d->previous_iptable);
			} else if (job->result == FSC_PERMANENT) {
				zebra_pbr_content_unregister(&d->iptable);
				zebra_pbr_content_unregister(&d->previous_iptable);
			}
		}
	}
	active_job = NULL;
	XFREE(MTYPE_TMP, job->ingress.names);
	XFREE(MTYPE_TMP, job);
	event_cancel(&timer);
	event_add_timer_msec(zrouter.master, dispatch_pending_job, NULL, 10, &timer);
}

static void zebra_flowspec_execute(struct event *event)
{
	struct fsc_job *job = EVENT_ARG(event);

	job->result = zebra_flowspec_backend_execute(job);

	event_add_event(zrouter.master, handle_job_completion, job, 0, &completion);
}

static void check_redirect_routes(void)
{
	struct desired *d;

	frr_each (flowspec_desired, &desired_rules, d) {
		struct redirect_lease *lease;
		bool invalid = false;

		if (d->suspend || d->withdraw)
			continue;
		/* A dirty replacement can coexist with an older, or partially
		 * installed, classifier. Check every lease exposed to the worker.
		 */
		frr_each (flowspec_redirects, &d->redirects, lease) {
			if (!lease->used)
				continue;
			if (lease->target_table) {
				if (zebra_flowspec_vrf_ready(lease->target_vrf_id,
							     lease->target_table))
					continue;
				if (!d->gateway.s_addr &&
				    d->target_vrf_table == lease->target_table &&
				    d->target_vrf_id == lease->target_vrf_id)
					d->withdraw = true;
			} else if (!lease->gateway.s_addr ||
				   zebra_flowspec_route_ready(lease->table, lease->gateway))
				continue;
			invalid = true;
		}
		if (!invalid)
			continue;
		d->suspend = true;
		d->dirty = true;
		d->due = 0;
		d->failures = 0;
		if (d->iptable)
			d->iptable->content->installed = false;
	}
}

static void dispatch_pending_job(struct event *event)
{
	struct desired *d, *chosen = NULL;
	int64_t now = now_msec();

	if (stopped)
		return;
	delete_retired_redirects(now);
	if (active_job)
		goto later;
	refresh_ingress();
	if (reconcile_enabled && reconcile_due <= now) {
		reconcile_due = now + 5000;
		check_redirect_routes();
		active_job = XCALLOC(MTYPE_TMP, sizeof(*active_job));
		active_job->operation = FSC_RECONCILE;
		copy_ingress(active_job);
		event_add_event(worker->master, zebra_flowspec_execute, active_job, 0, &job_event);
		goto later;
	}
	frr_each (flowspec_desired, &desired_rules, d) {
		if (d->dirty && d->due <= now) {
			chosen = d;
			/* Round-robin selection prevents a failing rule starving peers. */
			flowspec_desired_del(&desired_rules, d);
			flowspec_desired_add_tail(&desired_rules, d);
			break;
		}
	}

	if (!chosen)
		goto later;
	/* Recheck on every retry, not just when the request enters Zebra. */
	if (!chosen->withdraw && !chosen->gateway.s_addr && chosen->target_vrf_table &&
	    !zebra_flowspec_vrf_ready(chosen->target_vrf_id, chosen->target_vrf_table)) {
		chosen->withdraw = true;
		if (chosen->iptable)
			chosen->iptable->content->installed = false;
	}
	active_job = XCALLOC(MTYPE_TMP, sizeof(*active_job));
	active_job->generation = chosen->generation;
	active_job->nlri_len = chosen->nlri_len;
	active_job->ecommunity_len = chosen->ecommunity_len;
	active_job->scope = chosen->scope;
	copy_ingress(active_job);
	active_job->suspend = chosen->suspend;
	active_job->operation = chosen->withdraw || chosen->suspend ? FSC_REMOVE : FSC_INSTALL;
	if (active_job->operation == FSC_INSTALL)
		prepare_redirect(chosen, active_job);
	memcpy(active_job->data, chosen->data, chosen->nlri_len + chosen->ecommunity_len);
	event_add_event(worker->master, zebra_flowspec_execute, active_job, 0, &job_event);
later:
	event_add_timer_msec(zrouter.master, dispatch_pending_job, NULL, 100, &timer);
}

static int zebra_flowspec_async_start(void)
{
	if (worker)
		return 0;
	if (stopped)
		return -1;
	worker = frr_pthread_new(NULL, "FlowSpec iptables worker", "zebra_fspec");
	if (frr_pthread_run(worker, NULL)) {
		frr_pthread_destroy(worker);
		worker = NULL;
		return -1;
	}
	frr_pthread_wait_running(worker);
	event_add_timer_msec(zrouter.master, dispatch_pending_job, NULL, 10, &timer);
	return 0;
}

void zebra_flowspec_start(void)
{
	/* No periodic work or thread on startup. After the pidfile is acquired,
	 * detach stale private chains even when the feature is disabled.
	 * Failure is reported; an enabled backend retries upon the first request.
	 */
	bool available = zebra_flowspec_backend_available();

	reconcile_enabled = available && fsc_experimental_enabled();
	if (available && !zebra_flowspec_backend_cleanup_stale())
		zlog_warn("FlowSpec startup cleanup failed; check residual Netfilter rules");
}

void zebra_flowspec_vrf_disabled(vrf_id_t vrf_id)
{
	struct desired *d;

	frr_each (flowspec_desired, &desired_rules, d) {
		struct redirect_lease *lease;
		bool withdraw = d->target_vrf_table && d->target_vrf_id == vrf_id;

		if (d->withdraw)
			continue;
		frr_each (flowspec_redirects, &d->redirects, lease)
			if (lease->target_table && lease->target_vrf_id == vrf_id)
				break;
		if (!withdraw && !lease)
			continue;

		/* Ignore completion of any install already queued for this rule. */
		d->generation = ++sequence;
		d->withdraw = withdraw;
		d->suspend = true;
		d->dirty = true;
		d->due = 0;
		d->failures = 0;
		if (d->iptable)
			d->iptable->content->installed = false;
	}
}

void zebra_flowspec_read(struct zserv *client, struct stream *msg, bool withdraw)
{
	uint64_t request;
	uint32_t target_vrf_table;
	vrf_id_t target_vrf_id;
	uint16_t nlri_len, ecommunity_len, count;
	const uint8_t *data;
	const char *interfaces;
	struct in_addr gateway = {};
	size_t data_len;
	struct desired *d;

	STREAM_GETQ(msg, request);
	STREAM_GETW(msg, nlri_len);
	STREAM_GETW(msg, ecommunity_len);
	STREAM_GETW(msg, count);
	STREAM_GETL(msg, target_vrf_table);
	STREAM_GETL(msg, target_vrf_id);
	data_len = (size_t)nlri_len + ecommunity_len;
	if (!request || !nlri_len || nlri_len > FSC_NLRI_MAX || ecommunity_len > FSC_ECOM_MAX ||
	    count > FSC_IFACE_MAX || ecommunity_len % 8 ||
	    (!!target_vrf_table != (target_vrf_id != VRF_DEFAULT)) ||
	    (withdraw ? ecommunity_len != 0 || count != 0 || target_vrf_table
		      : ecommunity_len == 0) ||
	    STREAM_READABLE(msg) != data_len + count * FSC_IFACE_LEN)
		goto stream_failure;

	data = STREAM_DATA(msg) + stream_get_getp(msg);
	interfaces = (const char *)data + data_len;
	for (uint16_t i = 0; i < count; i++) {
		const char *name = interfaces + i * FSC_IFACE_LEN;
		size_t len = strnlen(name, FSC_IFACE_LEN);

		if (!len || len == FSC_IFACE_LEN || name[len - 1] == '+' || strmatch(name, "!"))
			goto stream_failure;
	}

	/* One bgpd client owns this experimental kernel chain per Zebra. */
	if (!fsc_experimental_enabled() || !zebra_flowspec_backend_available() || stopped ||
	    (owner && owner != client) || zebra_flowspec_async_start()) {
		send_result(client, request, withdraw, FSC_PERMANENT, data, nlri_len);
		return;
	}
	owner = client;
	if (fsc_has_discard_rate(data + nlri_len, ecommunity_len)) {
		target_vrf_table = 0;
		target_vrf_id = VRF_DEFAULT;
	} else {
		gateway = fsc_redirect_ipv4(data + nlri_len, ecommunity_len);
	}
	if (target_vrf_table && !zebra_flowspec_vrf_ready(target_vrf_id, target_vrf_table))
		withdraw = true;
	frr_each (flowspec_desired, &desired_rules, d)
		if (d->nlri_len == nlri_len && !memcmp(d->data, data, nlri_len))
			break;
	if (!d) {
		d = XCALLOC(MTYPE_TMP, sizeof(*d));
		d->nlri_len = nlri_len;
		flowspec_redirects_init(&d->redirects);
		flowspec_desired_add_tail(&desired_rules, d);
	}
	d->ecommunity_len = ecommunity_len;
	d->target_vrf_table = target_vrf_table;
	d->target_vrf_id = target_vrf_id;
	d->gateway = gateway;
	memcpy(d->data, data, data_len);
	d->scope.count = count;
	memcpy(d->scope.names, interfaces, count * FSC_IFACE_LEN);
	d->generation = ++sequence;
	d->request = request;
	d->withdraw = withdraw;
	d->dirty = true;
	if (!withdraw) {
		char id[FSC_ID_LEN];
		char name[sizeof(FSC_ID_PREFIX) + FSC_ID_LEN - 1];

		fsc_rule_id_with_table(id, data, nlri_len, data + nlri_len, ecommunity_len,
				       target_vrf_table);
		snprintfrr(name, sizeof(name), FSC_ID_PREFIX "%s", id);
		if (d->iptable && !strmatch(d->iptable->ipset_name, name)) {
			if (d->iptable->content->installed) {
				zebra_pbr_content_unregister(&d->previous_iptable);
				d->previous_iptable = d->iptable;
				d->previous_iptable->content->installed = false;
				d->iptable = NULL;
			} else
				zebra_pbr_content_unregister(&d->iptable);
		}
		d->iptable = zebra_pbr_content_register(client, name);
		if (d->iptable == d->previous_iptable)
			d->previous_iptable = NULL;
	} else if (d->iptable)
		d->iptable->content->installed = false;
	d->due = 0;
	d->failures = 0;
	return;

stream_failure:
	zlog_warn("Invalid IPv4 FlowSpec ZAPI request");
}

void zebra_flowspec_client_close(struct zserv *client)
{
	struct desired *d;

	if (client != owner)
		return;

	owner = NULL;
	frr_each (flowspec_desired, &desired_rules, d) {
		d->generation = ++sequence;
		d->request = 0;
		d->withdraw = true;
		d->suspend = false;
		d->ecommunity_len = 0;
		d->scope.count = 0;
		if (d->iptable)
			d->iptable->content->installed = false;
		d->dirty = true;
		d->due = 0;
		d->failures = 0;
	}
}

static void cleanup(struct event *event)
{
	zebra_flowspec_backend_close();
}

void zebra_flowspec_finish(void)
{
	struct redirect_lease *lease;

	if (stopped)
		return;
	stopped = true;
	event_cancel(&timer);
	if (worker) {
		/* FIFO cleanup follows any in-flight operation. Join before freeing
		 * job/record memory or cancelling the worker's completion event.
		 */
		event_add_event(worker->master, cleanup, NULL, 0, &cleanup_event);
		frr_pthread_stop(worker, NULL);
		assert(!job_event && !counter_event && !cleanup_event);
		event_cancel(&completion);
		event_cancel(&counter_completion);
		XFREE(MTYPE_TMP, counter_request);
		if (active_job)
			XFREE(MTYPE_TMP, active_job->ingress.names);
		XFREE(MTYPE_TMP, active_job);
		frr_pthread_destroy(worker);
		worker = NULL;
	}
	XFREE(MTYPE_TMP, ingress_scope.names);
	ingress_scope.count = 0;
	for (struct desired *d = flowspec_desired_pop(&desired_rules); d;
	     d = flowspec_desired_pop(&desired_rules)) {
		zebra_pbr_content_unregister(&d->iptable);
		zebra_pbr_content_unregister(&d->previous_iptable);
		retire_redirects(d, 0);
		XFREE(MTYPE_TMP, d);
	}
	/* No table IDs are reused while Zebra is shutting down. */
	while ((lease = flowspec_redirects_pop(&retired_redirects)) != NULL) {
		if (lease->state < FLOWSPEC_RULE_DELETE_PENDING &&
		    !update_redirect_rule(lease, false))
			zlog_warn("FlowSpec: failed to queue deletion of policy rule for mark %u",
				  lease->mark);
		if (lease->gateway.s_addr && lease->state <= FLOWSPEC_ROUTE_REMOVE)
			zebra_flowspec_route_remove(lease->table);
		release_redirect_mark(lease->mark);
		XFREE(MTYPE_TMP, lease);
	}
}
