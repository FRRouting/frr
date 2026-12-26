// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Exercise Zebra's external MAC learning with a simulated ASIC.
 * Copyright (C) 2026 Patrice Brissette
 */

#include "config.h"
#include "lib/zebra.h"
#include "lib/libfrr.h"
#include "lib/command.h"
#include "lib/json.h"
#include "lib/prefix.h"
#include "lib/typesafe.h"
#include "zebra/interface.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_mac.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_vxlan.h"

#include "tests/zebra/dplane_test_mac_clippy.c"

DEFINE_MTYPE_STATIC(ZEBRA, TEST_ASIC_MAC, "Test ASIC MAC");

PREDECL_DLIST(asic_mac_list);

struct asic_mac {
	struct asic_mac_list_item item;
	struct interface *port;
	struct ethaddr mac;
	vlanid_t vlan;
	bool sticky;
};

DECLARE_DLIST(asic_mac_list, struct asic_mac, item);

struct mac_update {
	struct ethaddr mac;
	struct ipaddr vtep;
	ifindex_t ifindex;
	vlanid_t vlan;
	vni_t vni;
	uint32_t nhg;
	uint32_t flags;
	int error;
	bool install;
};

/* The ASIC table belongs to the main thread. The dataplane thread records
 * kernel completions for the CLI to inspect under the journal lock.
 */
static struct asic_mac_list_head asic_macs = INIT_DLIST(asic_macs);
static struct mac_update journal[256];
static uint64_t updates;
static pthread_mutex_t journal_lock = PTHREAD_MUTEX_INITIALIZER;
static struct dplane_ctx_list_head pending;
static atomic_bool hold;

static struct interface *bridge_of(struct interface *port)
{
	const struct zebra_if *zif = port->info;

	return zif ? zif->brslave_info.br_if : NULL;
}

static void learn(struct asic_mac *entry, struct interface *bridge)
{
	dplane_local_mac_add(entry->port, bridge, entry->vlan, &entry->mac, entry->sticky, 0, 0);
	zebra_vxlan_local_mac_add_update(entry->port, bridge, &entry->mac, entry->vlan,
					 entry->sticky, false, false);
}

DEFPY_HIDDEN(test_asic_mac, test_asic_mac_cmd,
	     "test asic mac <learn|age>$action IFNAME$ifname (1-4094)$vlan X:X:X:X:X:X$address [sticky$sticky]",
	     "Test command\n"
	     "Simulated ASIC\n"
	     "Host MAC\n"
	     "Learn a MAC\n"
	     "Age a MAC\n"
	     "Bridge port\n"
	     "VLAN\n"
	     "MAC address\n"
	     "Sticky MAC\n")
{
	struct ethaddr *mac = &address->eth_addr;
	struct interface *port, *bridge;
	struct asic_mac *entry;

	if (!zebra_neigh_dplane_mac_learning())
		return CMD_SUCCESS;
	port = if_lookup_by_name(ifname, VRF_DEFAULT);
	bridge = port ? bridge_of(port) : NULL;
	if (!bridge) {
		vty_out(vty, "%% Invalid bridge port\n");
		return CMD_WARNING;
	}

	frr_each (asic_mac_list, &asic_macs, entry)
		if (entry->vlan == vlan && memcmp(&entry->mac, mac, sizeof(*mac)) == 0)
			break;

	if (strcmp(action, "age") == 0) {
		struct zebra_evpn *evpn = zebra_evpn_map_vlan(port, bridge, vlan);
		struct zebra_mac *remaining;

		if (entry) {
			asic_mac_list_del(&asic_macs, entry);
			XFREE(MTYPE_TEST_ASIC_MAC, entry);
		}
		zebra_vxlan_local_mac_del(port, bridge, mac, vlan);
		remaining = evpn ? zebra_evpn_mac_lookup(evpn, mac) : NULL;
		if (!remaining || !zebra_evpn_mac_is_static(remaining))
			dplane_local_mac_del(port, bridge, vlan, mac);
		return CMD_SUCCESS;
	}

	/* Dynamic learns on a down port are discarded by the simulated ASIC. */
	if (!sticky && !if_is_operative(port))
		return CMD_SUCCESS;
	if (!entry) {
		entry = XCALLOC(MTYPE_TEST_ASIC_MAC, sizeof(*entry));
		entry->mac = *mac;
		entry->vlan = vlan;
		asic_mac_list_add_tail(&asic_macs, entry);
	}
	entry->port = port;
	entry->sticky = sticky != NULL;
	if (if_is_operative(port))
		learn(entry, bridge);
	return CMD_SUCCESS;
}

static int replay_macs(struct zebra_evpn *evpn)
{
	struct asic_mac *entry;

	frr_each (asic_mac_list, &asic_macs, entry) {
		struct interface *bridge = bridge_of(entry->port);
		struct zebra_evpn *mapped;
		struct zebra_mac *known;

		if (!bridge || !if_is_operative(entry->port))
			continue;
		mapped = zebra_evpn_map_vlan(entry->port, bridge, entry->vlan);
		if (!mapped || (evpn && evpn != mapped))
			continue;
		known = zebra_evpn_mac_lookup(mapped, &entry->mac);
		if (!known || CHECK_FLAG(known->flags, ZEBRA_MAC_LOCAL_INACTIVE))
			learn(entry, bridge);
	}
	return 0;
}

static int port_up(struct interface *port)
{
	struct asic_mac *entry;

	frr_each (asic_mac_list, &asic_macs, entry)
		if (entry->port == port && entry->sticky)
			learn(entry, bridge_of(port));
	return 0;
}

static int port_flush(struct interface *port)
{
	struct asic_mac *entry;

	frr_each_safe (asic_mac_list, &asic_macs, entry)
		if (entry->port == port) {
			asic_mac_list_del(&asic_macs, entry);
			XFREE(MTYPE_TEST_ASIC_MAC, entry);
		}
	return 0;
}

/* Exercise Zebra's bridge handlers independently of Linux's event order. */
DEFPY_HIDDEN(test_asic_bridge, test_asic_bridge_cmd,
	     "test asic bridge <delete IFNAME$bridge|move IFNAME$port IFNAME$master>",
	     "Test command\n"
	     "Simulated ASIC\n"
	     "Bridge notification\n"
	     "Notify Zebra of bridge deletion before slave updates\n"
	     "Bridge interface\n"
	     "Notify Zebra of a direct bridge master change\n"
	     "Bridge port\n"
	     "New bridge interface\n")
{
	struct interface *br_if, *ifp;
	const struct zebra_if *zif;

	if (!zebra_neigh_dplane_mac_learning())
		return CMD_SUCCESS;

	br_if = if_lookup_by_name(bridge ? bridge : master, VRF_DEFAULT);
	if (!br_if || !IS_ZEBRA_IF_BRIDGE(br_if)) {
		vty_out(vty, "%% Invalid bridge\n");
		return CMD_WARNING;
	}

	if (bridge) {
		struct zebra_l2info_bridge info = { 0 };

		/* The real link still exists. Restore its bridge state so that
		 * the kernel deletion can finish the interface lifecycle.
		 */
		zif = br_if->info;
		info.bridge.vlan_aware = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE(zif);
		zebra_l2_bridge_del(br_if);
		zebra_l2_bridge_add_update(br_if, &info);
		return CMD_SUCCESS;
	}

	ifp = if_lookup_by_name(port, VRF_DEFAULT);
	zif = ifp ? ifp->info : NULL;
	if (!zif || !zif->brslave_info.br_if) {
		vty_out(vty, "%% Invalid bridge port\n");
		return CMD_WARNING;
	}

	zebra_l2if_update_bridge_slave(ifp, br_if->ifindex, zif->brslave_info.ns_id,
				       ZEBRA_BRIDGE_NO_ACTION);
	return CMD_SUCCESS;
}

DEFPY_HIDDEN(test_asic_hold, test_asic_hold_cmd,
	     "test asic <hold|release>$action",
	     "Test command\n"
	     "Simulated ASIC\n"
	     "Hold dataplane work before the kernel\n"
	     "Release queued dataplane work\n")
{
	atomic_store(&hold, strcmp(action, "hold") == 0);
	dplane_provider_work_ready();
	return CMD_SUCCESS;
}

static int before_kernel(struct zebra_dplane_provider *provider)
{
	struct zebra_dplane_ctx *ctx;
	int limit = dplane_provider_get_work_limit(provider);

	dplane_provider_dequeue_in_list(provider, &pending);
	if (atomic_load(&hold))
		return 0;
	while (limit-- && (ctx = dplane_ctx_dequeue(&pending)))
		dplane_provider_enqueue_out_ctx(provider, ctx);
	if (dplane_ctx_get_head(&pending))
		dplane_provider_work_ready();
	return 0;
}

static int after_kernel(struct zebra_dplane_provider *provider)
{
	struct zebra_dplane_ctx *ctx;
	int limit = dplane_provider_get_work_limit(provider);

	while (limit-- && (ctx = dplane_provider_dequeue_in_ctx(provider))) {
		enum dplane_op_e op = dplane_ctx_get_op(ctx);

		if (op == DPLANE_OP_MAC_INSTALL || op == DPLANE_OP_MAC_DELETE) {
			pthread_mutex_lock(&journal_lock);
			journal[updates++ % array_size(journal)] = (struct mac_update){
				.mac = *dplane_ctx_mac_get_addr(ctx),
				.vtep = *dplane_ctx_mac_get_vtep_ip(ctx),
				.ifindex = dplane_ctx_get_ifindex(ctx),
				.vlan = dplane_ctx_mac_get_vlan(ctx),
				.vni = dplane_ctx_mac_get_vni(ctx),
				.nhg = dplane_ctx_mac_get_nhg_id(ctx),
				.flags = dplane_ctx_mac_get_update_flags(ctx),
				.error = dplane_ctx_get_errno(ctx),
				.install = op == DPLANE_OP_MAC_INSTALL,
			};
			pthread_mutex_unlock(&journal_lock);
		}
		dplane_provider_enqueue_out_ctx(provider, ctx);
	}
	return 0;
}

DEFPY_HIDDEN(show_test_asic_updates, show_test_asic_updates_cmd,
	     "show test asic updates json",
	     SHOW_STR
	     "Test command\n"
	     "Simulated ASIC\n"
	     "MAC updates after kernel processing\n"
	     JSON_STR)
{
	struct json_object *rows = json_object_new_array();
	uint64_t seq;

	pthread_mutex_lock(&journal_lock);
	seq = updates > array_size(journal) ? updates - array_size(journal) : 0;
	for (; seq < updates; seq++) {
		const struct mac_update *update = &journal[seq % array_size(journal)];
		struct json_object *row = json_object_new_object();

		json_object_int_add(row, "sequence", seq);
		json_object_string_addf(row, "mac", "%pEA", &update->mac);
		json_object_boolean_add(row, "install", update->install);
		json_object_boolean_add(row, "remote",
					CHECK_FLAG(update->flags, DPLANE_MAC_REMOTE));
		json_object_boolean_add(row, "static",
					CHECK_FLAG(update->flags, DPLANE_MAC_SET_STATIC));
		json_object_int_add(row, "ifindex", update->ifindex);
		json_object_int_add(row, "vlan", update->vlan);
		json_object_int_add(row, "vni", update->vni);
		json_object_int_add(row, "nhg", update->nhg);
		json_object_int_add(row, "errno", update->error);
		if (!ipaddr_is_zero(&update->vtep))
			json_object_string_addf(row, "vtep", "%pIA", &update->vtep);
		json_object_array_add(rows, row);
	}
	pthread_mutex_unlock(&journal_lock);
	vty_json(vty, rows);
	return CMD_SUCCESS;
}

static int finish(struct zebra_dplane_provider *provider, bool early)
{
	if (early) {
		atomic_store(&hold, false);
		dplane_provider_work_ready();
	} else {
		struct asic_mac *entry;
		struct zebra_dplane_ctx *ctx;

		hook_unregister(zebra_dplane_mac_read, replay_macs);
		hook_unregister(zebra_dplane_mac_port_up, port_up);
		hook_unregister(zebra_dplane_mac_port_flush, port_flush);

		/* The dataplane thread has stopped. Its public queues can be
		 * empty while this provider still owns held work.
		 */
		while ((ctx = dplane_ctx_dequeue(&pending)) != NULL)
			dplane_ctx_fini(&ctx);
		while ((entry = asic_mac_list_pop(&asic_macs)) != NULL)
			XFREE(MTYPE_TEST_ASIC_MAC, entry);
	}
	return 0;
}

static int test_mac_start(struct event_loop *master)
{
	dplane_ctx_q_init(&pending);
	if (dplane_provider_register("test-mac-hold", DPLANE_PRIO_PRE_KERNEL,
				     DPLANE_PROV_FLAGS_DEFAULT, NULL, before_kernel, finish, NULL,
				     NULL) ||
	    dplane_provider_register("test-mac-journal", DPLANE_PRIO_POSTPROCESS,
				     DPLANE_PROV_FLAGS_DEFAULT, NULL, after_kernel, NULL, NULL,
				     NULL))
		return -1;
	hook_register(zebra_dplane_mac_read, replay_macs);
	hook_register(zebra_dplane_mac_port_up, port_up);
	hook_register(zebra_dplane_mac_port_flush, port_flush);
	zebra_neigh_set_dplane_mac_learning(true);
	install_element(ENABLE_NODE, &test_asic_mac_cmd);
	install_element(ENABLE_NODE, &test_asic_bridge_cmd);
	install_element(ENABLE_NODE, &test_asic_hold_cmd);
	install_element(ENABLE_NODE, &show_test_asic_updates_cmd);
	return 0;
}

static int test_mac_init(void)
{
	hook_register(frr_late_init, test_mac_start);
	return 0;
}

FRR_MODULE_SETUP(.name = "dplane_test_mac", .version = "1.0",
		 .description = "External MAC learning test provider", .init = test_mac_init);
