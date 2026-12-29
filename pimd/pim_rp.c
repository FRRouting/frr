// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PIM for Quagga
 * Copyright (C) 2015 Cumulus Networks, Inc.
 * Donald Sharp
 */
#include <zebra.h>

#include "lib/json.h"
#include "log.h"
#include "network.h"
#include "if.h"
#include "linklist.h"
#include "prefix.h"
#include "memory.h"
#include "vty.h"
#include "vrf.h"
#include "plist.h"
#include "nexthop.h"
#include "table.h"
#include "lib_errors.h"

#include "pimd.h"
#include "pim_instance.h"
#include "pim_vty.h"
#include "pim_str.h"
#include "pim_iface.h"
#include "pim_rp.h"
#include "pim_register.h"
#include "pim_rpf.h"
#include "pim_sock.h"
#include "pim_memory.h"
#include "pim_neighbor.h"
#include "pim_msdp.h"
#include "pim_nht.h"
#include "pim_mroute.h"
#include "pim_oil.h"
#include "pim_zebra.h"
#include "pim_bsm.h"
#include "pim_util.h"
#include "pim_ssm.h"
#include "termtable.h"

static void pim_rp_info_free(struct rp_info *rp_info)
{
	XFREE(MTYPE_PIM_FILTER_NAME, rp_info->plist);

	XFREE(MTYPE_PIM_RP, rp_info);
}

int pim_rp_list_cmp(void *v1, void *v2)
{
	struct rp_info *rp1 = (struct rp_info *)v1;
	struct rp_info *rp2 = (struct rp_info *)v2;
	int ret;

	/*
	 * Sort by RP IP address
	 */
	ret = pim_addr_cmp(rp1->rp.rpf_addr, rp2->rp.rpf_addr);
	if (ret)
		return ret;

	/*
	 * Sort by group IP address
	 */
	ret = prefix_cmp(&rp1->group, &rp2->group);
	if (ret)
		return ret;

	return 0;
}

void pim_rp_init(struct pim_instance *pim)
{
	struct rp_info *rp_info;
	struct route_node *rn;

	pim->rp_list = list_new();
	pim->rp_list->del = (void (*)(void *))pim_rp_info_free;
	pim->rp_list->cmp = pim_rp_list_cmp;

	pim->rp_table = route_table_init();

	rp_info = XCALLOC(MTYPE_PIM_RP, sizeof(*rp_info));

	pim_get_all_mcast_group(&rp_info->group);
	rp_info->rp.rpf_addr = PIMADDR_ANY;

	listnode_add(pim->rp_list, rp_info);

	rn = route_node_get(pim->rp_table, &rp_info->group);
	rn->info = rp_info;
	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("Allocated: %p for rp_info: %p((%s:%u:%u)%pFX) Lock: %d", rn, rp_info,
			   PIM_DEBUG_VRF(pim->vrf), &rp_info->group, route_node_get_lock_count(rn));

#if PIM_IPV == 6
	/*
	 * Embedded RP defaults
	 */
	pim->embedded_rp.enable = false;
	pim->embedded_rp.group_list = NULL;
	pim->embedded_rp.maximum_rps = PIM_EMBEDDED_RP_MAXIMUM;

	pim->embedded_rp.table = route_table_init();
#endif /* PIM_IPV == 6 */
}

void pim_rp_free(struct pim_instance *pim)
{
#if PIM_IPV == 6
	struct route_node *rn;

	pim_embedded_rp_set_group_list(pim, NULL);

	for (rn = route_top(pim->embedded_rp.table); rn; rn = route_next(rn)) {
		if (rn->info == NULL)
			continue;

		pim_embedded_rp_free(pim, rn->info);
		rn->info = NULL;
	}

	route_table_finish(pim->embedded_rp.table);
	pim->embedded_rp.table = NULL;
#endif /* PIM_IPV == 6 */

	if (pim->rp_table)
		route_table_finish(pim->rp_table);
	pim->rp_table = NULL;

	if (pim->rp_list)
		list_delete(&pim->rp_list);
}

/*
 * Given an RP's prefix-list, return the RP's rp_info for that prefix-list
 */
static struct rp_info *pim_rp_find_prefix_list(struct pim_instance *pim,
					       pim_addr rp, const char *plist)
{
	struct listnode *node;
	struct rp_info *rp_info;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if ((!pim_addr_cmp(rp, rp_info->rp.rpf_addr)) &&
		    rp_info->plist && strcmp(rp_info->plist, plist) == 0) {
			return rp_info;
		}
	}

	return NULL;
}

/*
 * Return true if plist is used by any rp_info
 */
static int pim_rp_prefix_list_used(struct pim_instance *pim, const char *plist)
{
	struct listnode *node;
	struct rp_info *rp_info;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if (rp_info->plist && strcmp(rp_info->plist, plist) == 0) {
			return 1;
		}
	}

	return 0;
}

/*
 * Given an RP's address, return the RP's rp_info that is an exact match for
 * 'group'. Prefix-list RPs are skipped: their group is 224.0.0.0/4 too, but
 * they are looked up by prefix-list (`pim_rp_find_prefix_list`).
 */
static struct rp_info *pim_rp_find_exact(struct pim_instance *pim, pim_addr rp,
					 const struct prefix *group)
{
	struct listnode *node;
	struct rp_info *rp_info;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if (!rp_info->plist && !pim_addr_cmp(rp, rp_info->rp.rpf_addr) &&
		    prefix_same(&rp_info->group, group))
			return rp_info;
	}

	return NULL;
}

/*
 * XXX: long-term issue:  we don't actually have a good "ip address-list"
 * implementation.  ("access-list XYZ" is the closest but honestly it's
 * kinda garbage.)
 *
 * So it's using a prefix-list to match an address here, which causes very
 * unexpected results for the user since prefix-lists by default only match
 * when the prefix length is an exact match too.  i.e. you'd have to add the
 * "le 32" and do "ip prefix-list foo permit 10.0.0.0/24 le 32"
 *
 * To avoid this pitfall, this code uses "address_mode = true" for the prefix
 * list match (this is the only user for that.)
 *
 * In the long run, we need to add a "ip address-list", but that's a wholly
 * separate bag of worms, and existing configs using ip prefix-list would
 * drop into the UX pitfall.
 */

#include "lib/plist_int.h"

/*
 * Given a group, return the rp_info for that group
 */
struct rp_info *pim_rp_find_match_group(struct pim_instance *pim,
					       const struct prefix *group)
{
	struct listnode *node;
	struct rp_info *best = NULL;
	struct rp_info *rp_info;
	struct prefix_list *plist;
	const struct prefix *bp;
	const struct prefix_list_entry *entry;
	struct route_node *rn;

	/*
	 * return early if we don't have an rp table (could happen during shutdown)
	 */
	if (!pim->rp_table)
		return NULL;

#if PIM_IPV == 6
	/*
	 * Embedded RP search. Always try to match against embedded RP first.
	 */
	if (pim->embedded_rp.table) {
		rn = route_node_match(pim->embedded_rp.table, group);
		if (rn != NULL) {
			rp_info = rn->info ? rn->info : NULL;

			if (rp_info && PIM_DEBUG_PIM_TRACE_DETAIL) {
				zlog_debug("Lookedup((%s:%u:%u)%pFX): rn %p found:(%s:%u:%u)%pFX",
					   PIM_DEBUG_VRF(pim->vrf), group, rn,
					   PIM_DEBUG_VRF(pim->vrf), &rp_info->group);
			}

			route_unlock_node(rn);
			if (rp_info)
				return rp_info;
		}
	}
#endif /* PIM_IPV == 6 */

	bp = NULL;
	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if (rp_info->plist) {
			plist = prefix_list_lookup(PIM_AFI, rp_info->plist);

			if (prefix_list_apply_ext(plist, &entry, group, true)
			    == PREFIX_DENY || !entry)
				continue;

			if (!best) {
				best = rp_info;
				bp = &entry->prefix;
				continue;
			}

			if (bp && bp->prefixlen < entry->prefix.prefixlen) {
				best = rp_info;
				bp = &entry->prefix;
			}
		}
	}

	rn = route_node_match(pim->rp_table, group);
	if (!rn) {
		flog_err(
			EC_LIB_DEVELOPMENT,
			"%s: BUG We should have found default group information",
			__func__);
		return best;
	}

	rp_info = rn->info;
	if (PIM_DEBUG_PIM_TRACE_DETAIL) {
		if (best)
			zlog_debug("Lookedup((%s:%u:%u)%pFX): prefix_list match %s, rn %p found: (%s:%u:%u)%pFX",
				   PIM_DEBUG_VRF(pim->vrf), group, best->plist, rn,
				   PIM_DEBUG_VRF(pim->vrf), &rp_info->group);
		else
			zlog_debug("Lookedup((%s:%u:%u)%pFX): rn %p found:(%s:%u:%u)%pFX",
				   PIM_DEBUG_VRF(pim->vrf), group, rn, PIM_DEBUG_VRF(pim->vrf),
				   &rp_info->group);
	}

	route_unlock_node(rn);

	/*
	 * rp's with prefix lists have the group as 224.0.0.0/4 which will
	 * match anything.  So if we have a rp_info that should match a prefix
	 * list then if we do match then best should be the answer( even
	 * if it is NULL )
	 */
	if (!rp_info || (rp_info && rp_info->plist))
		return best;

	/*
	 * So we have a non plist rp_info found in the lookup and no plists
	 * at all to be chosen, return it!
	 */
	if (!best)
		return rp_info;

	/*
	 * If we have a matching non prefix list and a matching prefix
	 * list we should return the actual rp_info that has the LPM
	 * If they are equal, use the prefix-list( but let's hope
	 * the end-operator doesn't do this )
	 */
	if (rp_info->group.prefixlen > bp->prefixlen)
		best = rp_info;

	return best;
}

#ifdef PIM_SOUTHBOUND_COMMON
bool pim_rp_sb_registers(const struct rp_info *rp, struct channel_oil *oil)
{
	/*
	 * Only sources register: the LHR SG(*,G) `pimreg` only allows the
	 * SPT switch (see `MRT_FLAG_JOIN_SPT_ALLOWED`).
	 */
	if (pim_addr_is_any(oil->source))
		return false;

	/* The 224.0.0.0/4 RP is kept (without address) when deleted. */
	if (rp == NULL || pim_addr_is_any(rp->rp.rpf_addr) ||
	    rp->rp.source_nexthop.interface == NULL ||
	    rp->rp.source_nexthop.interface->info == NULL)
		return false;

	return channel_oil_oif_find(oil, PIM_OIF_PIM_REGISTER_VIF) != NULL;
}

pim_addr pim_rp_sb_register_source(const struct rp_info *rp)
{
	struct pim_interface *pim_ifp = rp->rp.source_nexthop.interface->info;
#if PIM_IPV == 6
	/* The same source as our own (null-)registers. */
	return pim_register_get_unicast_v6_addr(pim_ifp);
#else
	return pim_ifp->primary_address;
#endif /* PIM_IPV == 6 */
}

/*
 * The southbound installs the RP address for register encapsulation, so
 * reinstall the (S,G) mroutes whose RP changed.
 */
void pim_rp_sb_register_update(struct pim_instance *pim)
{
	struct pim_upstream *up;

	/* Only the southbound module programs the register destination. */
	if (!pim_southbound.fpm_sync)
		return;

	frr_each (rb_pim_upstream, &pim->upstream_head, up) {
		struct prefix grp;
		struct rp_info *trp_info;
		pim_addr register_to = PIMADDR_ANY;
		pim_addr register_from = PIMADDR_ANY;

		if (pim_addr_is_any(up->sg.src))
			continue;

		/* Not installed routes get the current RP when installed. */
		if (!up->channel_oil || !up->channel_oil->installed)
			continue;

		/* Same as `pimsb_mroute_do`: only registering routes carry the RP. */
		pim_addr_to_prefix(&grp, up->sg.grp);
		trp_info = pim_rp_find_match_group(pim, &grp);
		if (pim_rp_sb_registers(trp_info, up->channel_oil)) {
			register_to = trp_info->rp.rpf_addr;
			register_from = pim_rp_sb_register_source(trp_info);
		}

		/* The RP, the interface towards it or its address changed. */
		if (pim_addr_cmp(register_to, up->sb_register_to) ||
		    pim_addr_cmp(register_from, up->sb_register_from))
			pim_upstream_mroute_add(up->channel_oil, __func__);
	}
}
#endif /* PIM_SOUTHBOUND_COMMON */

/*
 * Return the all multicast (224.0.0.0/4 or ff00::/8) pseudo-RP: it always
 * exists in the RP table, even when unconfigured (RP address is any), and it
 * must not be confused with a prefix-list RP matching the same range.
 */
struct rp_info *pim_rp_get_root(struct pim_instance *pim)
{
	struct route_node *rn;
	struct rp_info *rpi;
	struct prefix g;

	/* Can happen during shutdown, like in pim_rp_find_match_group. */
	if (!pim->rp_table)
		return NULL;

	pim_get_all_mcast_group(&g);
	rn = route_node_lookup(pim->rp_table, &g);
	assertf(rn, "cannot find the all multicast pseudo-RP");
	rpi = rn->info;
	route_unlock_node(rn);
	return rpi;
}

/*
 * When the user makes "ip pim rp" configuration changes or if they change the
 * prefix-list(s) used by these statements we must tickle the upstream state
 * for each group to make them re-lookup who their RP should be.
 *
 * Source registration follows RFC 7761 section 4.4.1: an FHR in Prune
 * whose RP(G) changed or disappeared goes to Join and cancels the
 * Register-Stop timer. Encapsulation uses the new RP when one exists.
 */
void pim_rp_refresh_group_to_rp_mapping(struct pim_instance *pim)
{
#if PIM_IPV == 4
	pim_msdp_i_am_rp_changed(pim);
#endif /* PIM_IPV == 4 */
	/* Transition DM->SM upstreams first, then re-evaluate RPT/SPT usage
	 * and finally re-evaluate source registration state.
	 */
	pim_upstream_dense_reevaluate(pim);
	pim_upstream_reeval_use_rpt(pim);
	pim_upstream_register_reevaluate(pim);
	/* After `pimreg` got added/removed by the registration changes. */
	pim_rp_sb_register_update(pim);
}

void pim_rp_prefix_list_update(struct pim_instance *pim,
			       struct prefix_list *plist)
{
	struct listnode *node;
	struct rp_info *rp_info;
	int refresh_needed = 0;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if (rp_info->plist
		    && strcmp(rp_info->plist, prefix_list_name(plist)) == 0) {
			refresh_needed = 1;
			break;
		}
	}

	if (refresh_needed)
		pim_rp_refresh_group_to_rp_mapping(pim);
}

static int pim_rp_check_interface_addrs(struct rp_info *rp_info,
					struct pim_interface *pim_ifp)
{
	struct listnode *node;
	struct pim_secondary_addr *sec_addr;
	pim_addr sec_paddr;

	if (!pim_addr_cmp(pim_ifp->primary_address, rp_info->rp.rpf_addr))
		return 1;

	if (!pim_ifp->sec_addr_list)
		return 0;

	for (ALL_LIST_ELEMENTS_RO(pim_ifp->sec_addr_list, node, sec_addr)) {
		sec_paddr = pim_addr_from_prefix(&sec_addr->addr);
		/* If an RP-address is self, It should be enough to say
		 * I am RP the prefix-length should not matter here */
		if (!pim_addr_cmp(sec_paddr, rp_info->rp.rpf_addr))
			return 1;
	}

	return 0;
}

static void pim_rp_check_interfaces(struct pim_instance *pim,
				    struct rp_info *rp_info)
{
	struct interface *ifp;

	rp_info->i_am_rp = 0;
	FOR_ALL_INTERFACES (pim->vrf, ifp) {
		struct pim_interface *pim_ifp = ifp->info;

		if (!pim_ifp)
			continue;

		if (pim_rp_check_interface_addrs(rp_info, pim_ifp)) {
			rp_info->i_am_rp = 1;
		}
	}
}

void pim_upstream_update(struct pim_instance *pim, struct pim_upstream *up)
{
	struct pim_rpf old_rpf;
	enum pim_rpf_result rpf_result;
	pim_addr old_upstream_addr;
	pim_addr new_upstream_addr;

	old_upstream_addr = up->upstream_addr;
	pim_rp_set_upstream_addr(pim, &new_upstream_addr, up->sg.src,
				 up->sg.grp);

	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("%s: pim upstream update for old upstream %pPA",
			   __func__, &old_upstream_addr);

	if (!pim_addr_cmp(old_upstream_addr, new_upstream_addr))
		return;

	/* Lets consider a case, where a PIM upstream has a better RP as a
	 * result of a new RP configuration with more precise group range.
	 * This upstream has to be added to the upstream hash of new RP's
	 * NHT(pnc) and has to be removed from old RP's NHT upstream hash
	 */
	if (!pim_addr_is_any(old_upstream_addr)) {
		/* Deregister addr with Zebra NHT */
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("%s: Deregister upstream (%s:%u:%u)%s addr %pPA with Zebra NHT",
				   __func__, PIM_DEBUG_VRF(up->pim->vrf), up->sg_str,
				   &old_upstream_addr);
		pim_nht_delete_tracked(pim, old_upstream_addr, up, NULL);
	}

	/* Update the upstream address */
	up->upstream_addr = new_upstream_addr;

	old_rpf.source_nexthop.interface = up->rpf.source_nexthop.interface;

	rpf_result = pim_rpf_update(pim, up, &old_rpf, NULL, __func__);
	if (rpf_result == PIM_RPF_FAILURE && up->channel_oil)
		pim_southbound.mroute_uninstall(up->channel_oil, __func__);

	/* update kernel multicast forwarding cache (MFC) */
	if (up->rpf.source_nexthop.interface && up->channel_oil)
		pim_upstream_mroute_iif_update(up->channel_oil, __func__);

	if (rpf_result == PIM_RPF_CHANGED ||
			(rpf_result == PIM_RPF_FAILURE &&
			 old_rpf.source_nexthop.interface))
		pim_zebra_upstream_rpf_changed(pim, up, &old_rpf);

}

int pim_rp_new(struct pim_instance *pim, pim_addr rp_addr, struct prefix group,
	       const char *plist, enum rp_source rp_src_flag)
{
	int result = 0;
	struct rp_info *rp_info;
	struct rp_info *rp_all;
	struct listnode *node, *nnode;
	struct rp_info *tmp_rp_info;
	char buffer[BUFSIZ];
	pim_addr nht_p;
	struct route_node *rn = NULL;
	struct pim_upstream *up;
	bool upstream_updated = false;

	if (pim_addr_is_any(rp_addr))
		return PIM_RP_BAD_ADDRESS;

	rp_info = XCALLOC(MTYPE_PIM_RP, sizeof(*rp_info));

	rp_info->rp.rpf_addr = rp_addr;
	prefix_copy(&rp_info->group, &group);
	rp_info->rp_src = rp_src_flag;

	if (plist) {
		/*
		 * Return if the prefix-list is already configured for this RP
		 */
		if (pim_rp_find_prefix_list(pim, rp_addr, plist)) {
			XFREE(MTYPE_PIM_RP, rp_info);
			return PIM_SUCCESS;
		}

		/*
		 * Barf if the prefix-list is already configured for an RP
		 */
		if (pim_rp_prefix_list_used(pim, plist)) {
			XFREE(MTYPE_PIM_RP, rp_info);
			return PIM_RP_PFXLIST_IN_USE;
		}

		/*
		 * Free any existing rp_info entries for this RP
		 */
		for (ALL_LIST_ELEMENTS(pim->rp_list, node, nnode,
				       tmp_rp_info)) {
			if (!pim_addr_cmp(rp_info->rp.rpf_addr,
					  tmp_rp_info->rp.rpf_addr)) {
				if (tmp_rp_info->plist)
					pim_rp_del_config(pim, rp_addr, NULL,
							  tmp_rp_info->plist);
				else
					pim_rp_del_config(
						pim, rp_addr,
						prefix2str(&tmp_rp_info->group,
							   buffer, BUFSIZ),
						NULL);
			}
		}

		rp_info->plist = XSTRDUP(MTYPE_PIM_FILTER_NAME, plist);
	} else {
		rp_all = pim_rp_get_root(pim);

		/*
		 * Barf if group is a non-multicast subnet
		 */
		if (!prefix_match(&rp_all->group, &rp_info->group)) {
			XFREE(MTYPE_PIM_RP, rp_info);
			return PIM_GROUP_BAD_ADDRESS;
		}

		/*
		 * Remove any prefix-list rp_info entries for this RP
		 */
		for (ALL_LIST_ELEMENTS(pim->rp_list, node, nnode,
				       tmp_rp_info)) {
			if (tmp_rp_info->plist &&
			    (!pim_addr_cmp(rp_info->rp.rpf_addr,
					   tmp_rp_info->rp.rpf_addr))) {
				pim_rp_del_config(pim, rp_addr, NULL,
						  tmp_rp_info->plist);
			}
		}

		/*
		 * Take over the 224.0.0.0/4 group if the rp is INADDR_ANY
		 */
		if (prefix_same(&rp_all->group, &rp_info->group) &&
		    pim_rpf_addr_is_inaddr_any(&rp_all->rp)) {
			rp_all->rp.rpf_addr = rp_info->rp.rpf_addr;
			rp_all->rp_src = rp_src_flag;
			XFREE(MTYPE_PIM_RP, rp_info);

			/* Keep the RP list sorted by address. */
			listnode_delete(pim->rp_list, rp_all);
			listnode_add_sort(pim->rp_list, rp_all);

			/* Register addr with Zebra NHT */
			nht_p = rp_all->rp.rpf_addr;
			if (PIM_DEBUG_PIM_NHT_RP)
				zlog_debug("%s: NHT Register rp_all addr %pPA grp (%s:%u:%u)%pFX ",
					   __func__, &nht_p, PIM_DEBUG_VRF(pim->vrf),
					   &rp_all->group);

			frr_each (rb_pim_upstream, &pim->upstream_head, up) {
				/* Find (*, G) upstream whose RP is not
				 * configured yet
				 */
				if (pim_addr_is_any(up->upstream_addr) &&
				    pim_addr_is_any(up->sg.src)) {
					struct prefix grp;
					struct rp_info *trp_info;

					pim_addr_to_prefix(&grp, up->sg.grp);
					trp_info = pim_rp_find_match_group(
						pim, &grp);
					if (trp_info == rp_all) {
						pim_upstream_update(pim, up);
						upstream_updated = true;
					}
				}
			}
			if (upstream_updated)
				pim_zebra_update_all_interfaces(pim);

			pim_rp_check_interfaces(pim, rp_all);
			if (rp_all->i_am_rp && PIM_DEBUG_PIM_NHT_RP)
				zlog_debug("new RP %pPA for (%s:%u:%u)%pFX is ourselves",
					   &rp_all->rp.rpf_addr, PIM_DEBUG_VRF(pim->vrf),
					   &rp_all->group);
			pim_rp_refresh_group_to_rp_mapping(pim);
			pim_nht_find_or_track(pim, nht_p, NULL, rp_all, NULL);

			if (!pim_nht_lookup_ecmp(pim, &rp_all->rp.source_nexthop, nht_p,
						 &rp_all->group, true, NULL, PIMADDR_ANY))
				return PIM_RP_NO_PATH;

			/* The register destination needs the RP nexthop found above. */
			pim_rp_sb_register_update(pim);
			return PIM_SUCCESS;
		}

		/*
		 * Return if the group is already configured for this RP
		 */
		tmp_rp_info = pim_rp_find_exact(pim, rp_addr, &rp_info->group);
		if (tmp_rp_info) {
			if ((tmp_rp_info->rp_src != rp_src_flag)
			    && (rp_src_flag == RP_SRC_STATIC))
				tmp_rp_info->rp_src = rp_src_flag;
			XFREE(MTYPE_PIM_RP, rp_info);
			return result;
		}

		/*
		 * Barf if this group is already covered by some other RP. The
		 * 224.0.0.0/4 pseudo-RP covers its range, even when a
		 * prefix-list RP matches it too.
		 */
		if (prefix_same(&rp_info->group, &rp_all->group))
			tmp_rp_info = rp_all;
		else
			tmp_rp_info = pim_rp_find_match_group(pim, &rp_info->group);

		if (tmp_rp_info) {
			if (tmp_rp_info->plist) {
				XFREE(MTYPE_PIM_RP, rp_info);
				return PIM_GROUP_PFXLIST_OVERLAP;
			} else {
				/*
				 * If the only RP that covers this group is an
				 * RP configured for
				 * 224.0.0.0/4 that is fine, ignore that one.
				 * For all others
				 * though we must return PIM_GROUP_OVERLAP
				 */
				if (prefix_same(&rp_info->group,
						&tmp_rp_info->group)) {
					if ((rp_src_flag == RP_SRC_STATIC)
					    && (tmp_rp_info->rp_src
						== RP_SRC_STATIC)) {
						XFREE(MTYPE_PIM_RP, rp_info);
						return PIM_GROUP_OVERLAP;
					}

					result = pim_rp_change(
						pim, rp_addr,
						tmp_rp_info->group,
						rp_src_flag);
					XFREE(MTYPE_PIM_RP, rp_info);
					return result;
				}
			}
		}
	}

	listnode_add_sort(pim->rp_list, rp_info);

	if (!rp_info->plist) {
		rn = route_node_get(pim->rp_table, &rp_info->group);
		rn->info = rp_info;
	}

	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("Allocated: %p for rp_info: %p((%s:%u:%u)%pFX) Lock: %d", rn, rp_info,
			   PIM_DEBUG_VRF(pim->vrf), &rp_info->group,
			   rn ? route_node_get_lock_count(rn) : 0);

	frr_each (rb_pim_upstream, &pim->upstream_head, up) {
		if (pim_addr_is_any(up->sg.src)) {
			struct prefix grp;
			struct rp_info *trp_info;

			pim_addr_to_prefix(&grp, up->sg.grp);
			trp_info = pim_rp_find_match_group(pim, &grp);

			if (trp_info == rp_info) {
				pim_upstream_update(pim, up);
				upstream_updated = true;
			}
		}
	}

	if (upstream_updated)
		pim_zebra_update_all_interfaces(pim);

	pim_rp_check_interfaces(pim, rp_info);
	if (rp_info->i_am_rp && PIM_DEBUG_PIM_NHT_RP)
		zlog_debug("new RP %pPA for (%s:%u:%u)%pFX is ourselves", &rp_info->rp.rpf_addr,
			   PIM_DEBUG_VRF(pim->vrf), &rp_info->group);
	pim_rp_refresh_group_to_rp_mapping(pim);

	/* Register addr with Zebra NHT */
	nht_p = rp_info->rp.rpf_addr;
	if (PIM_DEBUG_PIM_NHT_RP)
		zlog_debug("%s: NHT Register RP addr %pPA grp (%s:%u:%u)%pFX with Zebra ",
			   __func__, &nht_p, PIM_DEBUG_VRF(pim->vrf), &rp_info->group);
	pim_nht_find_or_track(pim, nht_p, NULL, rp_info, NULL);
	if (!pim_nht_lookup_ecmp(pim, &rp_info->rp.source_nexthop, nht_p, &rp_info->group, true,
				 NULL, PIMADDR_ANY))
		return PIM_RP_NO_PATH;

	/* The register destination needs the RP nexthop found above. */
	pim_rp_sb_register_update(pim);

	return PIM_SUCCESS;
}

void pim_rp_del_config(struct pim_instance *pim, pim_addr rp_addr,
		       const char *group_range, const char *plist)
{
	struct prefix group;
	int result;

	if (group_range == NULL) {
		result = 0;
		pim_get_all_mcast_group(&group);
	} else
		result = str2prefix(group_range, &group);

	if (!result) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug(
				"%s: String to prefix failed for %pPAs group",
				__func__, &rp_addr);
		return;
	}

	pim_rp_del(pim, rp_addr, group, plist, RP_SRC_STATIC);
}

int pim_rp_del(struct pim_instance *pim, pim_addr rp_addr, struct prefix group,
	       const char *plist, enum rp_source rp_src_flag)
{
	struct rp_info *rp_info;
	struct rp_info *rp_all;
	pim_addr nht_p;
	struct route_node *rn;
	bool was_plist = false;
	struct rp_info *trp_info;
	struct pim_upstream *up;
	struct bsgrp_node *bsgrp = NULL;
	struct bsm_rpinfo *bsrp = NULL;
	bool upstream_updated = false;

	if (plist)
		rp_info = pim_rp_find_prefix_list(pim, rp_addr, plist);
	else
		rp_info = pim_rp_find_exact(pim, rp_addr, &group);

	if (!rp_info)
		return PIM_RP_NOT_FOUND;

	if (rp_info->plist) {
		XFREE(MTYPE_PIM_FILTER_NAME, rp_info->plist);
		was_plist = true;
	}

	if (PIM_DEBUG_PIM_TRACE)
		zlog_debug("%s: Delete RP %pPA for the group (%s:%u:%u)%pFX", __func__, &rp_addr,
			   PIM_DEBUG_VRF(pim->vrf), &group);

	/* While static RP is getting deleted, we need to check if dynamic RP
	 * present for the same group in BSM RP table, then install the dynamic
	 * RP for the group node into the main rp table
	 */
	if (rp_src_flag == RP_SRC_STATIC && !was_plist) {
		bsgrp = pim_bsm_get_bsgrp_node(&pim->global_scope, &group);

		if (bsgrp) {
			bsrp = bsm_rpinfos_first(bsgrp->bsrp_list);
			if (bsrp) {
				if (PIM_DEBUG_PIM_TRACE)
					zlog_debug("%s: BSM RP %pPA found for the group (%s:%u:%u)%pFX",
						   __func__, &bsrp->rp_address,
						   PIM_DEBUG_VRF(pim->vrf), &group);
				return pim_rp_change(pim, bsrp->rp_address,
						     group, RP_SRC_BSR);
			}
		} else {
			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("%s: BSM RP not found for the group (%s:%u:%u)%pFX",
					   __func__, PIM_DEBUG_VRF(pim->vrf), &group);
		}
	}

	/* Deregister addr with Zebra NHT */
	nht_p = rp_info->rp.rpf_addr;
	if (PIM_DEBUG_PIM_NHT_RP)
		zlog_debug("%s: Deregister RP addr %pPA with Zebra ", __func__,
			   &nht_p);
	pim_nht_delete_tracked(pim, nht_p, NULL, rp_info);

	rp_all = pim_rp_get_root(pim);

	if (rp_all == rp_info) {
		frr_each (rb_pim_upstream, &pim->upstream_head, up) {
			/* Find the upstream (*, G) whose upstream address is
			 * same as the deleted RP
			 */
			pim_addr rpf_addr;

			rpf_addr = rp_info->rp.rpf_addr;
			if (!pim_addr_cmp(up->upstream_addr, rpf_addr) &&
			    pim_addr_is_any(up->sg.src)) {
				struct prefix grp;

				pim_addr_to_prefix(&grp, up->sg.grp);
				trp_info = pim_rp_find_match_group(pim, &grp);
				if (trp_info == rp_all) {
					pim_nht_delete_tracked_upstream(pim, rpf_addr, up);
					pim_upstream_rpf_clear(pim, up);
					up->upstream_addr = PIMADDR_ANY;
				}
			}
		}
		rp_all->rp.rpf_addr = PIMADDR_ANY;
		rp_all->i_am_rp = 0;
		pim_nht_rp_del(rp_all);

		/* Also stops registering to the deleted RP (southbound). */
		pim_rp_refresh_group_to_rp_mapping(pim);
		return PIM_SUCCESS;
	}

	listnode_delete(pim->rp_list, rp_info);

	if (!was_plist) {
		rn = route_node_get(pim->rp_table, &rp_info->group);
		if (rn) {
			if (rn->info != rp_info)
				flog_err(
					EC_LIB_DEVELOPMENT,
					"Expected rn->info to be equal to rp_info");

			if (PIM_DEBUG_PIM_TRACE)
				zlog_debug("%s:Found for Freeing: %p for rp_info: %p((%s:%u:%u)%pFX) Lock: %d",
					   __func__, rn, rp_info, PIM_DEBUG_VRF(pim->vrf),
					   &rp_info->group, route_node_get_lock_count(rn));

			rn->info = NULL;
			route_unlock_node(rn);
			route_unlock_node(rn);
		}
	}

	pim_rp_refresh_group_to_rp_mapping(pim);

	frr_each (rb_pim_upstream, &pim->upstream_head, up) {
		/* Find the upstream (*, G) whose upstream address is same as
		 * the deleted RP
		 */
		pim_addr rpf_addr;

		rpf_addr = rp_info->rp.rpf_addr;
		if (!pim_addr_cmp(up->upstream_addr, rpf_addr) &&
		    pim_addr_is_any(up->sg.src)) {
			struct prefix grp;

			pim_addr_to_prefix(&grp, up->sg.grp);
			trp_info = pim_rp_find_match_group(pim, &grp);

			/* RP not found for the group grp */
			if (!trp_info || pim_rpf_addr_is_inaddr_any(&trp_info->rp)) {
				pim_nht_delete_tracked_upstream(pim, rpf_addr, up);
				pim_upstream_rpf_clear(pim, up);
				pim_rp_set_upstream_addr(
					pim, &up->upstream_addr, up->sg.src,
					up->sg.grp);
			}

			/* RP found for the group grp */
			else {
				pim_upstream_update(pim, up);
				upstream_updated = true;
			}
		}
	}

	if (upstream_updated)
		pim_zebra_update_all_interfaces(pim);

	XFREE(MTYPE_PIM_RP, rp_info);
	return PIM_SUCCESS;
}

int pim_rp_change(struct pim_instance *pim, pim_addr new_rp_addr,
		  struct prefix group, enum rp_source rp_src_flag)
{
	pim_addr nht_p;
	struct route_node *rn;
	int result = 0;
	struct rp_info *rp_info = NULL;
	struct pim_upstream *up;
	bool upstream_updated = false;
	pim_addr old_rp_addr;

	rn = route_node_lookup(pim->rp_table, &group);
	if (!rn) {
		result = pim_rp_new(pim, new_rp_addr, group, NULL, rp_src_flag);
		return result;
	}

	rp_info = rn->info;

	if (!rp_info) {
		route_unlock_node(rn);
		result = pim_rp_new(pim, new_rp_addr, group, NULL, rp_src_flag);
		return result;
	}

	old_rp_addr = rp_info->rp.rpf_addr;
	if (!pim_addr_cmp(new_rp_addr, old_rp_addr)) {
		int old_i_am_rp = rp_info->i_am_rp;

		if (rp_info->rp_src != rp_src_flag)
			rp_info->rp_src = rp_src_flag;

		/* RP address unchanged: reconcile i_am_rp and return. NHT
		 * tracking and rp_list updates below apply only when the
		 * address changes (g2rp refresh and BSM re-confirm both
		 * call here with the same address).
		 */
		pim_rp_check_interfaces(pim, rp_info);
		if (old_i_am_rp != rp_info->i_am_rp)
			pim_rp_refresh_group_to_rp_mapping(pim);
		route_unlock_node(rn);
		return PIM_SUCCESS;
	}

	/* Deregister old RP addr with Zebra NHT */

	if (!pim_addr_is_any(old_rp_addr)) {
		nht_p = rp_info->rp.rpf_addr;
		if (PIM_DEBUG_PIM_NHT_RP)
			zlog_debug("%s: Deregister RP addr %pPA with Zebra ",
				   __func__, &nht_p);
		pim_nht_delete_tracked(pim, nht_p, NULL, rp_info);
	}

	pim_nht_rp_del(rp_info);
	listnode_delete(pim->rp_list, rp_info);
	/* Update the new RP address*/

	rp_info->rp.rpf_addr = new_rp_addr;
	rp_info->rp_src = rp_src_flag;
	rp_info->i_am_rp = 0;

	listnode_add_sort(pim->rp_list, rp_info);

	frr_each (rb_pim_upstream, &pim->upstream_head, up) {
		if (pim_addr_is_any(up->sg.src)) {
			struct prefix grp;
			struct rp_info *trp_info;

			pim_addr_to_prefix(&grp, up->sg.grp);
			trp_info = pim_rp_find_match_group(pim, &grp);

			if (trp_info == rp_info) {
				pim_upstream_update(pim, up);
				upstream_updated = true;
			}
		}
	}

	if (upstream_updated)
		pim_zebra_update_all_interfaces(pim);

	pim_rp_check_interfaces(pim, rp_info);

	/* Register new RP addr with Zebra NHT */
	nht_p = rp_info->rp.rpf_addr;
	if (PIM_DEBUG_PIM_NHT_RP)
		zlog_debug("%s: NHT Register RP addr %pPA grp (%s:%u:%u)%pFX with Zebra ",
			   __func__, &nht_p, PIM_DEBUG_VRF(pim->vrf), &rp_info->group);

	pim_nht_find_or_track(pim, nht_p, NULL, rp_info, NULL);
	if (!pim_nht_lookup_ecmp(pim, &rp_info->rp.source_nexthop, nht_p, &rp_info->group, true,
				 NULL, PIMADDR_ANY))
		result = PIM_RP_NO_PATH;

	route_unlock_node(rn);

	/* The RP changed even if it is unreachable. */
	pim_rp_refresh_group_to_rp_mapping(pim);

	return result;
}

void pim_rp_setup(struct pim_instance *pim)
{
	struct listnode *node;
	struct rp_info *rp_info;
	pim_addr nht_p;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if (pim_rpf_addr_is_inaddr_any(&rp_info->rp))
			continue;

		nht_p = rp_info->rp.rpf_addr;

		pim_nht_find_or_track(pim, nht_p, NULL, rp_info, NULL);
		if (!pim_nht_lookup_ecmp(pim, &rp_info->rp.source_nexthop, nht_p, &rp_info->group,
					 true, NULL, PIMADDR_ANY)) {
			if (PIM_DEBUG_PIM_NHT_RP)
				zlog_debug("%s: unable to lookup nexthop for rp %pPA", __func__,
					   &rp_info->rp.rpf_addr);

			pim_nht_rp_del(rp_info);
		}
	}

	/* The RP nexthops (e.g. a new PIM neighbor) set the register destination. */
	pim_rp_sb_register_update(pim);
}

/*
 * Checks to see if we should elect ourself the actual RP when new if
 * addresses are added against an interface.
 */
void pim_rp_check_on_if_add(struct pim_interface *pim_ifp)
{
	struct listnode *node;
	struct rp_info *rp_info;
	bool i_am_rp_changed = false;
	struct pim_instance *pim = pim_ifp->pim;

	if (pim->rp_list == NULL)
		return;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if (pim_rpf_addr_is_inaddr_any(&rp_info->rp))
			continue;

		/* if i_am_rp is already set nothing to be done (adding new
		 * addresses
		 * is not going to make a difference). */
		if (rp_info->i_am_rp) {
			continue;
		}

		if (pim_rp_check_interface_addrs(rp_info, pim_ifp)) {
			i_am_rp_changed = true;
			rp_info->i_am_rp = 1;
			if (PIM_DEBUG_PIM_NHT_RP)
				zlog_debug("%s: %pPA: i am rp", __func__,
					   &rp_info->rp.rpf_addr);
		}
	}

	if (i_am_rp_changed) {
#if PIM_IPV == 4
		pim_msdp_i_am_rp_changed(pim);
#endif /* PIM_IPV == 4 */
		pim_upstream_reeval_use_rpt(pim);

		/* `pimreg` usage depends on being the RP (see `no_register_on_rp`). */
		if (pim_southbound.no_register_on_rp)
			pim_upstream_register_reevaluate(pim);
	}
}

/* up-optimized re-evaluation of "i_am_rp". this is used when ifaddresses
 * are removed. Removing numbers is an uncommon event in an active network
 * so I have made no attempt to optimize it. */
void pim_i_am_rp_re_evaluate(struct pim_instance *pim)
{
	struct listnode *node;
	struct rp_info *rp_info;
	bool i_am_rp_changed = false;
	int old_i_am_rp;

	if (pim->rp_list == NULL)
		return;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if (pim_rpf_addr_is_inaddr_any(&rp_info->rp))
			continue;

		old_i_am_rp = rp_info->i_am_rp;
		pim_rp_check_interfaces(pim, rp_info);

		if (old_i_am_rp != rp_info->i_am_rp) {
			i_am_rp_changed = true;
			if (PIM_DEBUG_PIM_NHT_RP) {
				if (rp_info->i_am_rp)
					zlog_debug("%s: %pPA: i am rp",
						   __func__,
						   &rp_info->rp.rpf_addr);
				else
					zlog_debug(
						"%s: %pPA: i am no longer rp",
						__func__,
						&rp_info->rp.rpf_addr);
			}
		}
	}

	if (i_am_rp_changed) {
#if PIM_IPV == 4
		pim_msdp_i_am_rp_changed(pim);
#endif /* PIM_IPV == 4 */
		pim_upstream_reeval_use_rpt(pim);

		/* `pimreg` usage depends on being the RP (see `no_register_on_rp`). */
		if (pim_southbound.no_register_on_rp)
			pim_upstream_register_reevaluate(pim);
	}
}

/*
 * I_am_RP(G) is true if the group-to-RP mapping indicates that
 * this router is the RP for the group.
 *
 * Since we only have static RP, all groups are part of this RP
 */
int pim_rp_i_am_rp(struct pim_instance *pim, pim_addr group)
{
	struct prefix g;
	struct rp_info *rp_info;

	memset(&g, 0, sizeof(g));
	pim_addr_to_prefix(&g, group);
	rp_info = pim_rp_find_match_group(pim, &g);

	if (rp_info)
		return rp_info->i_am_rp;
	return 0;
}

/*
 * RP(G)
 *
 * Return the RP that the Group belongs too.
 */
struct pim_rpf *pim_rp_g(struct pim_instance *pim, pim_addr group)
{
	struct prefix g;
	struct rp_info *rp_info;

	memset(&g, 0, sizeof(g));
	pim_addr_to_prefix(&g, group);

	rp_info = pim_rp_find_match_group(pim, &g);

	if (rp_info) {
		pim_addr nht_p;

		if (pim_addr_is_any(rp_info->rp.rpf_addr)) {
			if (PIM_DEBUG_PIM_NHT_RP)
				zlog_debug(
					"%s: Skipping NHT Register since RP is not configured for the group %pPA",
					__func__, &group);
			return &rp_info->rp;
		}

		/* Register addr with Zebra NHT */
		nht_p = rp_info->rp.rpf_addr;
		if (PIM_DEBUG_PIM_NHT_RP)
			zlog_debug("%s: NHT Register RP addr %pPA grp (%s:%u:%u)%pFX with Zebra",
				   __func__, &nht_p, PIM_DEBUG_VRF(pim->vrf), &rp_info->group);
		pim_nht_find_or_track(pim, nht_p, NULL, rp_info, NULL);
		pim_rpf_set_refresh_time(pim);
		if (!pim_nht_lookup_ecmp(pim, &rp_info->rp.source_nexthop, nht_p, &rp_info->group,
					 true, NULL, PIMADDR_ANY))
			if (PIM_DEBUG_PIM_NHT_RP)
				zlog_debug("%s: unable to lookup nexthop for rp %pPA", __func__,
					   &rp_info->rp.rpf_addr);

		return (&rp_info->rp);
	}

	// About to Go Down
	return NULL;
}

/*
 * Set the upstream IP address we want to talk to based upon
 * the rp configured and the source address
 *
 * If we have don't have a RP configured and the source address is *
 * then set the upstream addr as INADDR_ANY and return failure.
 *
 */
int pim_rp_set_upstream_addr(struct pim_instance *pim, pim_addr *up,
			     pim_addr source, pim_addr group)
{
	struct rp_info *rp_info;
	struct prefix g = {};

	if (!pim_addr_is_any(source)) {
		*up = source;
		return 1;
	}

	pim_addr_to_prefix(&g, group);
	rp_info = pim_rp_find_match_group(pim, &g);

	if (!rp_info || pim_rpf_addr_is_inaddr_any(&rp_info->rp)) {
		if (PIM_DEBUG_PIM_NHT_RP)
			zlog_debug("%s: Received a (*,G) with no RP configured",
				   __func__);
		*up = PIMADDR_ANY;
		return 0;
	}

	*up = rp_info->rp.rpf_addr;
	return 1;
}

int pim_rp_config_write(struct pim_instance *pim, struct vty *vty)
{
	struct listnode *node;
	struct rp_info *rp_info;
	int count = 0;
	pim_addr rp_addr;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if (pim_rpf_addr_is_inaddr_any(&rp_info->rp))
			continue;

		if (rp_info->rp_src != RP_SRC_NONE &&
		    rp_info->rp_src != RP_SRC_STATIC)
			continue;

		rp_addr = rp_info->rp.rpf_addr;
		if (rp_info->plist)
			vty_out(vty, " rp %pPA prefix-list %s\n", &rp_addr,
				rp_info->plist);
		else
			vty_out(vty, " rp %pPA %pFX\n", &rp_addr,
				&rp_info->group);
		count++;
	}

	return count;
}

void pim_rp_show_information(struct pim_instance *pim, struct prefix *range,
			     struct vty *vty, json_object *json)
{
	struct rp_info *rp_info;
	struct rp_info *prev_rp_info = NULL;
	struct listnode *node;
	struct ttable *tt = NULL;
	char *table = NULL;
	char source[7];
	char grp[INET6_ADDRSTRLEN];

	json_object *json_rp_rows = NULL;
	json_object *json_row = NULL;

	if (!json) {
		/* Prepare table. */
		tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
		ttable_add_row(
			tt,
			"RP address|group/prefix-list|OIF|I am RP|Source|Group-Type");
		tt->style.cell.rpad = 2;
		tt->style.corner = '+';
		ttable_restyle(tt);
	}

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if (pim_rpf_addr_is_inaddr_any(&rp_info->rp))
			continue;

#if PIM_IPV == 4
		pim_addr group = rp_info->group.u.prefix4;
#else
		pim_addr group = rp_info->group.u.prefix6;
#endif
		const char *group_type =
			pim_is_grp_ssm(pim, group) ? "SSM" : "ASM";

		if (range && !prefix_match(&rp_info->group, range))
			continue;

		if (rp_info->rp_src == RP_SRC_STATIC)
			strlcpy(source, "Static", sizeof(source));
		else if (rp_info->rp_src == RP_SRC_BSR)
			strlcpy(source, "BSR", sizeof(source));
		else if (rp_info->rp_src == RP_SRC_AUTORP)
			strlcpy(source, "AutoRP", sizeof(source));
#if PIM_IPV == 6
		else if (rp_info->rp_src == RP_SRC_EMBEDDED_RP)
			strlcpy(source, "Embedded-RP", sizeof(source));
#endif /* PIM_IPV == 6 */
		else
			strlcpy(source, "None", sizeof(source));
		if (json) {
			/*
			 * If we have moved on to a new RP then add the
			 * entry for the previous RP
			 */
			if (prev_rp_info &&
			    (pim_addr_cmp(prev_rp_info->rp.rpf_addr,
					  rp_info->rp.rpf_addr))) {
				json_object_object_addf(
					json, json_rp_rows, "%pPA",
					&prev_rp_info->rp.rpf_addr);
				json_rp_rows = NULL;
			}

			if (!json_rp_rows)
				json_rp_rows = json_object_new_array();

			json_row = json_object_new_object();
			json_object_string_addf(json_row, "rpAddress", "%pPA",
						&rp_info->rp.rpf_addr);
			if (rp_info->rp.source_nexthop.interface)
				json_object_string_add(
					json_row, "outboundInterface",
					rp_info->rp.source_nexthop
						.interface->name);
			else
				json_object_string_add(json_row,
						       "outboundInterface",
						       "Unknown");
			if (rp_info->i_am_rp)
				json_object_boolean_true_add(json_row, "iAmRP");
			else
				json_object_boolean_false_add(json_row,
							      "iAmRP");

			if (rp_info->plist)
				json_object_string_add(json_row, "prefixList",
						       rp_info->plist);
			else
				json_object_string_addf(json_row, "group",
							"%pFX",
							&rp_info->group);
			json_object_string_add(json_row, "source", source);
			json_object_string_add(json_row, "groupType",
					       group_type);

			json_object_array_add(json_rp_rows, json_row);
		} else {
			prefix2str(&rp_info->group, grp, sizeof(grp));
			ttable_add_row(tt, "%pPA|%s|%s|%s|%s|%s",
					  &rp_info->rp.rpf_addr,
					  rp_info->plist
					  ? rp_info->plist
					  : grp,
					  rp_info->rp.source_nexthop.interface
					  ? rp_info->rp.source_nexthop
						.interface->name
						: "Unknown",
					  rp_info->i_am_rp
					  ? "yes"
					  : "no",
					  source, group_type);
		}
		prev_rp_info = rp_info;
	}

	/* Dump the generated table. */
	if (!json) {
		table = ttable_dump(tt, "\n");
		vty_out(vty, "%s\n", table);
		XFREE(MTYPE_TMP_TTABLE, table);
		ttable_del(tt);
	} else {
		if (prev_rp_info && json_rp_rows)
			json_object_object_addf(json, json_rp_rows, "%pPA",
						&prev_rp_info->rp.rpf_addr);
	}
}

void pim_resolve_rp_nh(struct pim_instance *pim, struct pim_neighbor *nbr)
{
	struct listnode *node = NULL;
	struct rp_info *rp_info = NULL;
	pim_addr nht_p;
	struct pim_nexthop_cache pnc;

	for (ALL_LIST_ELEMENTS_RO(pim->rp_list, node, rp_info)) {
		if (pim_rpf_addr_is_inaddr_any(&rp_info->rp))
			continue;

		nht_p = rp_info->rp.rpf_addr;
		memset(&pnc, 0, sizeof(struct pim_nexthop_cache));

		if (!pim_nht_find_or_track(pim, nht_p, NULL, rp_info, &pnc))
			continue;

		pim_nht_set_gateway(pim, &pnc, nbr->source_addr, nbr->interface);
	}
}

#if PIM_IPV == 6
DEFINE_MTYPE_STATIC(PIMD, PIM_EMBEDDED_RP_GROUP_LIST, "PIM embedded RP group list");
DEFINE_MTYPE_STATIC(PIMD, PIM_EMBEDDED_RP_ENTRY, "PIM embedded RP configuration");

void pim_embedded_rp_enable(struct pim_instance *pim, bool enable)
{
	struct route_node *rn;

	pim->embedded_rp.enable = enable;
	if (enable)
		return;

	/* Remove all learned embedded RPs and reallocate data structure. */
	for (rn = route_top(pim->embedded_rp.table); rn; rn = route_next(rn)) {
		pim_embedded_rp_free(pim, rn->info);
		rn->info = NULL;
	}
	route_table_finish(pim->embedded_rp.table);

	pim->embedded_rp.table = route_table_init();
}

void pim_embedded_rp_set_group_list(struct pim_instance *pim, const char *group_list)
{
	if (pim->embedded_rp.group_list)
		XFREE(MTYPE_PIM_EMBEDDED_RP_GROUP_LIST, pim->embedded_rp.group_list);

	if (group_list == NULL)
		return;

	pim->embedded_rp.group_list = XSTRDUP(MTYPE_PIM_EMBEDDED_RP_GROUP_LIST, group_list);
}

void pim_embedded_rp_set_maximum_rps(struct pim_instance *pim, uint32_t maximum)
{
	pim->embedded_rp.maximum_rps = maximum;
}

bool pim_embedded_rp_filter_match(const struct pim_instance *pim, const pim_addr *group)
{
	struct prefix_list *list;
	struct prefix group_prefix = {
		.family = PIM_AF,
		.prefixlen = PIM_MAX_BITLEN,
		.u.prefix6 = *group,
	};

	list = prefix_list_lookup(PIM_AFI, pim->embedded_rp.group_list);
	if (list == NULL)
		return false;

	if (prefix_list_apply_ext(list, NULL, &group_prefix, true) == PREFIX_DENY) {
		if (PIM_DEBUG_PIM_TRACE)
			zlog_debug("filtering embedded-rp group %pPA", group);
		return true;
	}

	return false;
}

bool pim_embedded_rp_is_embedded(const pim_addr *group)
{
	/*
	 * Embedded RP basic format:
	 * - First byte:         0xFF
	 * - Third nibble:       0x7 (binary 0111)
	 * - Fourth nibble:      Scope
	 * - Fifth nibble:       Reserved (zero)
	 * - Sixth nibble:       RIID (RP interface ID)
	 * - Fourth byte:        Prefix length (1..64)
	 * - Fifth byte and on:  RP address prefix
	 * - Last four bytes:    Multicast group ID
	 */
	if (group->s6_addr[0] != 0xFF)
		return false;
	/* Embedded RP flags must all be set. */
	if ((group->s6_addr[1] & 0xF0) != 0x70)
		return false;
	/* Reserved nibble */
	if ((group->s6_addr[2] & 0xF0) != 0x00)
		return false;
	/* RP Interface ID must not be zero */
	if ((group->s6_addr[2] & 0x0F) == 0x00)
		return false;
	/* Prefix length must be between 1 and 64. */
	if (group->s6_addr[3] == 0 || group->s6_addr[3] > 64)
		return false;

	return true;
}

bool pim_embedded_rp_extract(const pim_addr *group, pim_addr *rp)
{
	struct prefix prefix;

	if (!pim_embedded_rp_is_embedded(group))
		return false;

	/* Copy at most the prefix bytes length to RP prefix. */
	prefix = (struct prefix){
		.family = PIM_AF,
		.prefixlen = group->s6_addr[3],
	};
	memcpy(&prefix.u.prefix6, &group->s6_addr[4],
	       (prefix.prefixlen % 8) == 0 ? (prefix.prefixlen / 8) : (prefix.prefixlen / 8) + 1);
	/* Zero unused address bits. */
	apply_mask(&prefix);

	/* Return assembled RP address. */
	*rp = prefix.u.prefix6;
	rp->s6_addr[15] = group->s6_addr[2] & 0x0F;
	return true;
}

void pim_embedded_rp_new(struct pim_instance *pim, const pim_addr *group, const pim_addr *rp)
{
	struct route_node *rnode;
	struct rp_info *rp_info;
	struct prefix group_prefix = {
		.family = PIM_AF,
		.prefixlen = PIM_MAX_BITLEN,
		.u.prefix6 = *group,
	};

	rnode = route_node_get(pim->embedded_rp.table, &group_prefix);
	if (rnode->info != NULL) {
		route_unlock_node(rnode);
		return;
	}

	if (pim->embedded_rp.rp_count >= pim->embedded_rp.maximum_rps) {
		zlog_info("Embedded RP maximum (%u) has been reached. Disregarding new RP %pPA",
			  pim->embedded_rp.maximum_rps, rp);
		route_unlock_node(rnode);
		return;
	}

	pim->embedded_rp.rp_count++;

	rnode->info = rp_info = XCALLOC(MTYPE_PIM_EMBEDDED_RP_ENTRY, sizeof(struct rp_info));
	rp_info->rp.rpf_addr = *rp;
	prefix_copy(&rp_info->group, &group_prefix);
	rp_info->rp_src = RP_SRC_EMBEDDED_RP;
	listnode_add_sort(pim->rp_list, rp_info);
	if (PIM_DEBUG_TRACE)
		zlog_debug("add embedded RP %pPA for group %pPA", rp, group);

	/*
	 * PIM RP regular maintenance
	 */
	pim_zebra_update_all_interfaces(pim);
	pim_rp_check_interfaces(pim, rp_info);
	if (rp_info->i_am_rp && PIM_DEBUG_PIM_NHT_RP)
		zlog_debug("new RP %pPA for (%s:%u:%u)%pFX is ourselves", &rp_info->rp.rpf_addr,
			   PIM_DEBUG_VRF(pim->vrf), &rp_info->group);

	pim_rp_refresh_group_to_rp_mapping(pim);
	if (PIM_DEBUG_PIM_NHT_RP)
		zlog_debug("%s: NHT Register RP addr %pPA grp (%s:%u:%u)%pFX with Zebra", __func__,
			   &rp_info->rp.rpf_addr, PIM_DEBUG_VRF(pim->vrf), &rp_info->group);

	pim_nht_find_or_track(pim, rp_info->rp.rpf_addr, NULL, rp_info, NULL);
	if (!pim_nht_lookup_ecmp(pim, &rp_info->rp.source_nexthop, rp_info->rp.rpf_addr,
				 &rp_info->group, 1, NULL, PIMADDR_ANY)) {
		if (PIM_DEBUG_PIM_NHT_RP)
			zlog_debug("%s: Embedded RP %pPA learned but no next hop", __func__,
				   &rp_info->rp.rpf_addr);
	}
}

void pim_embedded_rp_delete(struct pim_instance *pim, const pim_addr *group)
{
	struct route_node *rnode;
	struct prefix group_prefix = {
		.family = PIM_AF,
		.prefixlen = PIM_MAX_BITLEN,
		.u.prefix6 = *group,
	};

	/* Avoid NULL accesses during shutdown */
	if (pim->embedded_rp.table == NULL)
		return;

	rnode = route_node_lookup(pim->embedded_rp.table, &group_prefix);
	if (rnode == NULL)
		return;

	pim_embedded_rp_free(pim, rnode->info);
	rnode->info = NULL;

	/* Unlock twice to remove the node */
	route_unlock_node(rnode);
	route_unlock_node(rnode);
}

void pim_embedded_rp_free(struct pim_instance *pim, struct rp_info *rp_info)
{
	if (pim->embedded_rp.rp_count > 0)
		pim->embedded_rp.rp_count--;

	if (PIM_DEBUG_TRACE)
		zlog_debug("delete embedded RP %pPA", &rp_info->rp.rpf_addr);

	pim_nht_delete_tracked(pim, rp_info->rp.rpf_addr, NULL, rp_info);
	listnode_delete(pim->rp_list, rp_info);
	XFREE(MTYPE_PIM_EMBEDDED_RP_ENTRY, rp_info);
}
#endif /* PIM_IPV == 6 */
