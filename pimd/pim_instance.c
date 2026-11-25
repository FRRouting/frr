// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PIM for FRR - PIM Instance
 * Copyright (C) 2017 Cumulus Networks, Inc.
 * Donald Sharp
 */
#include <zebra.h>

#include "hash.h"
#include "vrf.h"
#include "lib_errors.h"

#include "pimd.h"
#include "pim_instance.h"
#include "pim_ssm.h"
#include "pim_iface.h"
#include "pim_dm.h"
#include "pim_rpf.h"
#include "pim_rp.h"
#include "pim_nht.h"
#include "pim_mroute.h"
#include "pim_oil.h"
#include "pim_static.h"
#include "pim_ssmpingd.h"
#include "pim_vty.h"
#include "pim_bsm.h"
#include "pim_mlag.h"
#include "pim_sock.h"

struct pim_sb_cbs pim_southbound = {
	.interface_max = MAXVIFS,
	.pim_fd = -1,
	.mroute_enable = pim_mroute_socket_enable,
	.mroute_disable = pim_mroute_socket_disable,
	.mroute_install = pim_mroute_add,
	.mroute_uninstall = pim_mroute_del,
	.interface_enable = pim_mroute_add_vif,
	.interface_disable = pim_mroute_del_vif,
	.interface_update_counters = pim_mroute_update_interface_counters_kernel,
	.mroute_update_counters = pim_mroute_update_counters_kernel,
};

void pim_sb_check(void)
{
	assert(pim_southbound.interface_max > 0);
	assert(pim_southbound.mroute_enable && pim_southbound.mroute_disable);
	assert(pim_southbound.mroute_install && pim_southbound.mroute_uninstall);
	assert(pim_southbound.interface_enable && pim_southbound.interface_disable);

	/* Owning the sockets means sending and announcing the static joins. */
	if (pim_southbound.own_sockets)
		assert(pim_southbound.send && pim_southbound.interface_join &&
		       pim_southbound.interface_leave);
}

DEFINE_MTYPE_STATIC(PIMD, PIM_MULTICAST_IF, "PIM multicast interface index");

int pim_instance_mif_cmp(const struct pim_multicast_if *mifa, const struct pim_multicast_if *mifb)
{
	return (mifa->index > mifb->index) ? 1 : (mifa->index < mifb->index) ? -1 : 0;
}

static struct pim_multicast_if *pim_instance_mif_find(struct pim_instance *pim, ifindex_t index)
{
	struct pim_multicast_if entry = { .index = index };

	return multicast_interface_list_find(&pim->mif_list, &entry);
}

void pim_instance_mif_add(struct pim_instance *pim, ifindex_t index)
{
	struct pim_multicast_if *mif = pim_instance_mif_find(pim, index);

	if (mif)
		return;

	mif = XCALLOC(MTYPE_PIM_MULTICAST_IF, sizeof(*mif));
	mif->index = index;
	multicast_interface_list_add(&pim->mif_list, mif);
}

void pim_instance_mif_delete(struct pim_instance *pim, ifindex_t index)
{
	struct pim_multicast_if *mif = pim_instance_mif_find(pim, index);

	if (!mif)
		return;

	multicast_interface_list_del(&pim->mif_list, mif);
	XFREE(MTYPE_PIM_MULTICAST_IF, mif);
}

static void pim_instance_terminate(struct pim_instance *pim)
{
	struct pim_multicast_if *mif;

	pim->stopping = true;

	frr_each_safe (multicast_interface_list, &pim->mif_list, mif)
		pim_instance_mif_delete(pim, mif->index);

	pim_vxlan_exit(pim);

	if (pim->static_routes)
		list_delete(&pim->static_routes);
	pim_static_route_configs_fini(pim);

	pim_instance_mlag_terminate(pim);

	pim_upstream_terminate(pim);

	pim_bsm_proc_free(pim);

	tib_sg_proxy_rpf_fini(pim);

	pim_nht_terminate(pim);

	pim_if_terminate(pim);

	pim_rp_free(pim);

	pim_oil_terminate(pim);

#if PIM_IPV == 4
	pim_msdp_exit(pim);
#endif /* PIM_IPV == 4 */

	if (pim->reg_sock > 0)
		close(pim->reg_sock);
	pim->reg_sock = -1;

	pim_southbound.mroute_disable(pim);

	pim_ssm_terminate(pim);

	pim_dm_terminate(pim);

#if PIM_IPV == 4
	pim_autorp_finish(pim);
#endif

	XFREE(MTYPE_PIM_PLIST_NAME, pim->spt.plist);
	XFREE(MTYPE_PIM_PLIST_NAME, pim->register_plist);

	pim_filter_ref_fini(&pim->join_filter);

	pim->vrf = NULL;
	XFREE(MTYPE_PIM_PIM_INSTANCE, pim);
}

static struct pim_instance *pim_instance_init(struct vrf *vrf)
{
	struct pim_instance *pim;

	pim = XCALLOC(MTYPE_PIM_PIM_INSTANCE, sizeof(struct pim_instance));

	multicast_interface_list_init(&pim->mif_list);

	pim_ssm_init(pim);
	pim_dm_init(pim);
	tib_sg_proxy_rpf_init(pim);

	pim->keep_alive_time = PIM_KEEPALIVE_PERIOD;
	pim->rp_keep_alive_time = PIM_RP_KEEPALIVE_PERIOD;
	pim->staterefresh_time = PIM_STATEREFRESH_PERIOD;

	pim->ecmp_enable = false;
	pim->ecmp_rebalance_enable = false;

	pim->vrf = vrf;

	pim->spt.switchover = PIM_SPT_IMMEDIATE;
	pim->spt.plist = NULL;

#if PIM_IPV == 4
	pim_msdp_init(pim, router->master);
#endif /* PIM_IPV == 4 */
	pim_vxlan_init(pim);

	pim_nht_init(pim);

	pim->static_routes = list_new();
	pim->static_routes->del = (void (*)(void *))pim_static_route_free;
	pim_static_route_cfgs_init(&pim->static_route_configs);

	pim->send_v6_secondary = 1;

	pim->gm_socket = -1;

	pim_rp_init(pim);

	pim_bsm_proc_init(pim);

	pim_oil_init(pim);

	pim_upstream_init(pim);

	pim_instance_mlag_init(pim);

	pim->last_route_change_time = -1;

	pim->reg_sock = pim_reg_sock();
	if (pim->reg_sock < 0)
		assert(0);

#if PIM_IPV == 4
	pim_autorp_init(pim);
#endif

	pim_filter_ref_init(&pim->join_filter);

	return pim;
}

struct pim_instance *pim_get_pim_instance(vrf_id_t vrf_id)
{
	struct vrf *vrf = vrf_lookup_by_id(vrf_id);

	if (vrf)
		return vrf->info;

	return NULL;
}

static int pim_vrf_new(struct vrf *vrf)
{
	struct pim_instance *pim = pim_instance_init(vrf);

	zlog_debug("VRF Created: %s(%u)", vrf->name, vrf->vrf_id);

	vrf->info = (void *)pim;

	pim_ssmpingd_init(pim);
	return 0;
}

static int pim_vrf_delete(struct vrf *vrf)
{
	struct pim_instance *pim = vrf->info;

	if (!pim)
		return 0;

	zlog_debug("VRF Deletion: %s(%u)", vrf->name, vrf->vrf_id);

	pim_ssmpingd_destroy(pim);
	pim_instance_terminate(pim);

	vrf->info = NULL;

	return 0;
}

/*
 * Code to turn on the pim instance that
 * we have created with new
 */
static int pim_vrf_enable(struct vrf *vrf)
{
	struct pim_instance *pim = (struct pim_instance *)vrf->info;
	struct interface *ifp;

	zlog_debug("%s: for %s %u", __func__, vrf->name, vrf->vrf_id);

	if (vrf_bind(vrf->vrf_id, pim->reg_sock, NULL) < 0)
		zlog_warn("Failed to bind register socket to VRF %s", vrf->name);

	pim_southbound.mroute_enable(pim);

#if PIM_IPV == 4
	pim_autorp_enable(pim);
#endif

	FOR_ALL_INTERFACES (vrf, ifp) {
		if (!ifp->info)
			continue;

		pim_if_create_pimreg(pim);
		break;
	}

	frr_with_privs (&pimd_privs) {
		vrf_bind(pim->vrf->vrf_id, pim->global_scope.unicast_sock, NULL);
	}

	/*
	 * Any RP / upstream nexthop registrations attempted during config
	 * load were skipped (or silently dropped by zebra) because they
	 * carried vrf_id == VRF_UNKNOWN. Re-register them now that the vrf
	 * id is resolved so zebra can track these nexthops.
	 */
	pim_nht_reregister_all(pim);

	return 0;
}

static int pim_vrf_disable(struct vrf *vrf)
{
	/* Note: This is a callback, the VRF will be deleted by the caller. */
	return 0;
}

static int pim_vrf_config_write(struct vty *vty)
{
	struct vrf *vrf;
	struct pim_instance *pim;
	char spaces[10];

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		pim = vrf->info;

		if (!pim)
			continue;

		if (vrf->vrf_id != VRF_DEFAULT) {
			vty_frame(vty, "vrf %s\n", vrf->name);
			snprintf(spaces, sizeof(spaces), "%s", " ");
		} else {
			snprintf(spaces, sizeof(spaces), "%s", "");
		}

		/* Global IGMP/MLD configuration */
		if (pim->gm_watermark_limit != 0) {
#if PIM_IPV == 4
			vty_out(vty,
				"%s" PIM_AF_NAME " igmp watermark-warn %u\n",
				spaces, pim->gm_watermark_limit);
#else
			vty_out(vty, "%s" PIM_AF_NAME " mld watermark-warn %u\n",
				spaces, pim->gm_watermark_limit);
#endif
		}

		if (vrf->vrf_id != VRF_DEFAULT)
			vty_endframe(vty, "exit-vrf\n!\n");
	}

	return 0;
}

void pim_vrf_init(void)
{
	vrf_init(pim_vrf_new, pim_vrf_enable, pim_vrf_disable, pim_vrf_delete);

	vrf_cmd_init(pim_vrf_config_write);
}

void pim_vrf_terminate(void)
{
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		struct pim_instance *pim;

		pim = vrf->info;
		if (!pim)
			continue;

		pim_crp_db_clear(&pim->global_scope);
		pim_ssmpingd_destroy(pim);
		pim_instance_terminate(pim);

		vrf->info = NULL;
	}

	vrf_terminate();
	/* Delete the vxlan_info.work_list as all the VRFs are deleted*/
	pim_vxlan_work_list_delete();
}

bool pim_msdp_log_neighbor_events(const struct pim_instance *pim)
{
	return (pim->log_flags & PIM_MSDP_LOG_NEIGHBOR_EVENTS);
}

bool pim_msdp_log_sa_events(const struct pim_instance *pim)
{
	return (pim->log_flags & PIM_MSDP_LOG_SA_EVENTS);
}
