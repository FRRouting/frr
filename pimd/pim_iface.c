// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PIM for Quagga
 * Copyright (C) 2008  Everton da Silva Marques
 */

#include <zebra.h>

#include "if.h"
#include "log.h"
#include "vty.h"
#include "memory.h"
#include "prefix.h"
#include "vrf.h"
#include "linklist.h"
#include "plist.h"
#include "hash.h"
#include "ferr.h"
#include "network.h"
#include "filter.h"

#include "pimd.h"
#include "pim_instance.h"
#include "pim_zebra.h"
#include "pim_iface.h"
#include "pim_igmp.h"
#include "pim_mroute.h"
#include "pim_oil.h"
#include "pim_str.h"
#include "pim_pim.h"
#include "pim_neighbor.h"
#include "pim_ifchannel.h"
#include "pim_sock.h"
#include "pim_time.h"
#include "pim_ssmpingd.h"
#include "pim_rp.h"
#include "pim_rpf.h"
#include "pim_nht.h"
#include "pim_jp_agg.h"
#include "pim_igmp_join.h"
#include "pim_vxlan.h"
#if PIM_IPV == 4
#include "pim_msdp.h"
#endif
#include "pim_static.h"
#include "pim_tib.h"
#include "pim_util.h"
#include "pim_routemap.h"

#include "pim6_mld.h"

static void pim_if_gm_join_del_all(struct interface *ifp);
static void pim_if_static_group_del_all(struct interface *ifp);
static void pim_if_gm_join_replay(struct interface *ifp);

static int gm_join_sock(const char *ifname, ifindex_t ifindex,
			pim_addr group_addr, pim_addr source_addr,
			struct pim_interface *pim_ifp);

void pim_if_terminate(struct pim_instance *pim)
{
	struct interface *ifp;

	FOR_ALL_INTERFACES (pim->vrf, ifp) {
		struct pim_interface *pim_ifp = ifp->info;

		if (!pim_ifp)
			continue;

		pim_if_delete(ifp);
	}
	return;
}

static void pim_sec_addr_free(struct pim_secondary_addr *sec_addr)
{
	XFREE(MTYPE_PIM_SEC_ADDR, sec_addr);
}

__attribute__((unused))
static int pim_sec_addr_comp(const void *p1, const void *p2)
{
	const struct pim_secondary_addr *sec1 = p1;
	const struct pim_secondary_addr *sec2 = p2;

	if (sec1->addr.family == AF_INET && sec2->addr.family == AF_INET6)
		return -1;

	if (sec1->addr.family == AF_INET6 && sec2->addr.family == AF_INET)
		return 1;

	if (sec1->addr.family == AF_INET) {
		if (ntohl(sec1->addr.u.prefix4.s_addr)
		    < ntohl(sec2->addr.u.prefix4.s_addr))
			return -1;

		if (ntohl(sec1->addr.u.prefix4.s_addr)
		    > ntohl(sec2->addr.u.prefix4.s_addr))
			return 1;
	} else {
		return IPV6_ADDR_CMP(&sec1->addr.u.prefix6, &sec2->addr.u.prefix6);
	}

	return 0;
}

struct pim_interface *pim_if_new(struct interface *ifp, bool gm, bool pim,
				 bool ispimreg, bool is_vxlan_term)
{
	struct pim_interface *pim_ifp;

	assert(ifp);
	assert(!ifp->info);

	pim_ifp = XCALLOC(MTYPE_PIM_INTERFACE, sizeof(*pim_ifp));

	pim_ifp->pim = ifp->vrf->info;
	pim_ifp->mroute_vif_index = -1;

	pim_ifp->igmp_version = IGMP_DEFAULT_VERSION;
	pim_ifp->mld_version = MLD_DEFAULT_VERSION;
	pim_ifp->gm_default_robustness_variable =
		GM_DEFAULT_ROBUSTNESS_VARIABLE;
	pim_ifp->gm_default_query_interval = GM_GENERAL_QUERY_INTERVAL;
	pim_ifp->gm_query_max_response_time_dsec =
		GM_QUERY_MAX_RESPONSE_TIME_DSEC;
	pim_ifp->gm_specific_query_max_response_time_dsec =
		GM_SPECIFIC_QUERY_MAX_RESPONSE_TIME_DSEC;
	pim_ifp->gm_last_member_query_count = 0;
	pim_ifp->gm_group_limit = UINT32_MAX;
	pim_ifp->gm_source_limit = UINT32_MAX;
	pim_ifp->periodic_jp_sec = -1;
	pim_ifp->assert_msec = PIM_ASSERT_TIME;
	pim_ifp->assert_override_msec = -1;

	/* BSM config on interface: true by default */
	pim_ifp->bsm_enable = true;
	pim_ifp->ucast_bsm_accept = true;
	pim_ifp->am_i_dr = false;

	/*
	  RFC 3376: 8.3. Query Response Interval
	  The number of seconds represented by the [Query Response Interval]
	  must be less than the [Query Interval].
	 */
	assert(pim_ifp->gm_query_max_response_time_dsec <
	       pim_ifp->gm_default_query_interval);

	pim_ifp->pim_enable = pim;
	pim_ifp->pim_mode = PIM_MODE_SPARSE;
	pim_ifp->gm_enable = gm;
	pim_ifp->gm_proxy = false;

	pim_ifp->gm_join_list = NULL;
	pim_ifp->static_group_list = NULL;
	pim_ifp->pim_neighbor_list = NULL;
	pim_ifp->upstream_switch_list = NULL;
	pim_ifp->pim_generation_id = 0;

	/* list of struct gm_sock */
	pim_igmp_if_init(pim_ifp, ifp);

	/* list of struct pim_neighbor */
	pim_ifp->pim_neighbor_list = list_new();
	pim_ifp->pim_neighbor_list->del = (void (*)(void *))pim_neighbor_free;

	pim_ifp->upstream_switch_list = list_new();
	pim_ifp->upstream_switch_list->del =
		(void (*)(void *))pim_jp_agg_group_list_free;
	pim_ifp->upstream_switch_list->cmp = pim_jp_agg_group_list_cmp;

	pim_ifp->sec_addr_list = list_new();
	pim_ifp->sec_addr_list->del = (void (*)(void *))pim_sec_addr_free;
	pim_ifp->sec_addr_list->cmp =
		(int (*)(void *, void *))pim_sec_addr_comp;

	pim_ifp->activeactive = false;

	RB_INIT(pim_ifchannel_rb, &pim_ifp->ifchannel_rb);

	ifp->info = pim_ifp;

	pim_sock_reset(ifp);

	pim_if_add_vif(ifp, ispimreg, is_vxlan_term);

	pim_filter_ref_init(&pim_ifp->gmp_filter);
	pim_filter_ref_init(&pim_ifp->gm_proxy_filter);

	return pim_ifp;
}

void pim_if_delete(struct interface *ifp)
{
	struct pim_interface *pim_ifp;
	struct pim_instance *pim;

	assert(ifp);
	pim_ifp = ifp->info;
	assert(pim_ifp);
	pim = pim_ifp->pim;

	pim_upstream_rpf_interface_del(ifp);
	/* Its joins go below: RPF proxy state must not point at them */
	tib_sg_proxy_rpf_proxy_if_down(pim, ifp);

	if (pim_ifp->gm_join_list) {
		pim_if_gm_join_del_all(ifp);
		/*
		 * Sometimes gm_join_del_all does not delete them all
		 * and as such it's not actually freed.  Let's
		 * just clean this up if it wasn't to prevent
		 * the problem.
		 */
		if (pim_ifp->gm_join_list)
			list_delete(&pim_ifp->gm_join_list);
	}

	if (pim_ifp->static_group_list)
		pim_if_static_group_del_all(ifp);

	pim_ifchannel_delete_all(ifp);
#if PIM_IPV == 4
	igmp_sock_delete_all(ifp);
#endif
	if (pim_ifp->pim_sock_fd >= 0)
		pim_sock_delete(ifp, "Interface removed from configuration");

	pim_if_del_vif(ifp);

	pim_igmp_if_fini(pim_ifp);

	pim_filter_ref_fini(&pim_ifp->gmp_filter);
	pim_filter_ref_fini(&pim_ifp->gm_proxy_filter);

	list_delete(&pim_ifp->pim_neighbor_list);
	list_delete(&pim_ifp->upstream_switch_list);
	list_delete(&pim_ifp->sec_addr_list);

	if (pim_ifp->bfd_config.profile)
		XFREE(MTYPE_TMP, pim_ifp->bfd_config.profile);

	XFREE(MTYPE_PIM_PLIST_NAME, pim_ifp->nbr_plist);
	XFREE(MTYPE_PIM_PLIST_NAME, pim_ifp->allow_rp_plist);
	XFREE(MTYPE_PIM_PLIST_NAME, pim_ifp->boundary_oil_plist);
	pim_ifp->boundary_oil_plist_p = NULL;
	XFREE(MTYPE_PIM_PLIST_NAME, pim_ifp->boundary_acl);
	pim_ifp->boundary_acl_p = NULL;
	XFREE(MTYPE_PIM_INTERFACE, pim_ifp);

	ifp->info = NULL;

	tib_sg_proxy_rpf_if_del(ifp);
}

void pim_boundary_oil_plist_set(struct pim_interface *pim_ifp, const char *name)
{
	XFREE(MTYPE_PIM_PLIST_NAME, pim_ifp->boundary_oil_plist);
	pim_ifp->boundary_oil_plist_p = NULL;

	if (!name)
		return;

	pim_ifp->boundary_oil_plist = XSTRDUP(MTYPE_PIM_PLIST_NAME, name);
	pim_ifp->boundary_oil_plist_p = prefix_list_lookup(AFI_IP, name);
}

void pim_boundary_acl_set(struct pim_interface *pim_ifp, const char *name)
{
	XFREE(MTYPE_PIM_PLIST_NAME, pim_ifp->boundary_acl);
	pim_ifp->boundary_acl_p = NULL;

	if (!name)
		return;

	pim_ifp->boundary_acl = XSTRDUP(MTYPE_PIM_PLIST_NAME, name);
	pim_ifp->boundary_acl_p = access_list_lookup(AFI_IP, name);
}

static void pim_boundary_prefix_list_update_intf(struct pim_interface *pim_ifp,
						 struct prefix_list *plist)
{
	if (!pim_ifp->boundary_oil_plist)
		return;

	if (pim_ifp->boundary_oil_plist_p == plist)
		pim_ifp->boundary_oil_plist_p = NULL;

	if (plist && !strcmp(pim_ifp->boundary_oil_plist, prefix_list_name(plist)))
		pim_ifp->boundary_oil_plist_p = prefix_list_lookup(AFI_IP,
								   pim_ifp->boundary_oil_plist);
}

static void pim_boundary_access_list_update_intf(struct pim_interface *pim_ifp,
						 struct access_list *access)
{
	if (!pim_ifp->boundary_acl)
		return;

	if (pim_ifp->boundary_acl_p == access)
		pim_ifp->boundary_acl_p = NULL;

	if (access && !strcmp(pim_ifp->boundary_acl, access->name))
		pim_ifp->boundary_acl_p = access_list_lookup(AFI_IP, pim_ifp->boundary_acl);
}

void pim_boundary_prefix_list_update(struct prefix_list *plist)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct pim_interface *pim_ifp;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		if (!vrf->info)
			continue;

		FOR_ALL_INTERFACES (vrf, ifp) {
			pim_ifp = ifp->info;
			if (!pim_ifp)
				continue;

			pim_boundary_prefix_list_update_intf(pim_ifp, plist);
		}
	}
}

void pim_boundary_access_list_update(struct access_list *access)
{
	struct vrf *vrf;
	struct interface *ifp;
	struct pim_interface *pim_ifp;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		if (!vrf->info)
			continue;

		FOR_ALL_INTERFACES (vrf, ifp) {
			pim_ifp = ifp->info;
			if (!pim_ifp)
				continue;

			pim_boundary_access_list_update_intf(pim_ifp, access);
		}
	}
}

void pim_if_update_could_assert(struct interface *ifp)
{
	struct pim_interface *pim_ifp;
	struct pim_ifchannel *ch;

	pim_ifp = ifp->info;
	assert(pim_ifp);

	RB_FOREACH (ch, pim_ifchannel_rb, &pim_ifp->ifchannel_rb) {
		pim_ifchannel_update_could_assert(ch);
	}
}

static void pim_if_update_my_assert_metric(struct interface *ifp)
{
	struct pim_interface *pim_ifp;
	struct pim_ifchannel *ch;

	pim_ifp = ifp->info;
	assert(pim_ifp);

	RB_FOREACH (ch, pim_ifchannel_rb, &pim_ifp->ifchannel_rb) {
		pim_ifchannel_update_my_assert_metric(ch);
	}
}

static void pim_addr_change(struct interface *ifp)
{
	struct pim_interface *pim_ifp;

	pim_ifp = ifp->info;
	assert(pim_ifp);

	pim_if_dr_election(ifp);

	if (!pim_ifp->pim_enable)
		return;

	pim_if_update_join_desired(pim_ifp); /* depends on DR */
	pim_if_update_could_assert(ifp);     /* depends on DR */
	pim_if_update_my_assert_metric(ifp); /* depends on could_assert */
	pim_if_update_assert_tracking_desired(
		ifp); /* depends on DR, join_desired */

	/*
	  RFC 4601: 4.3.1.  Sending Hello Messages

	  1) Before an interface goes down or changes primary IP address, a
	  Hello message with a zero HoldTime should be sent immediately
	  (with the old IP address if the IP address changed).
	  -- Done at the caller of the function as new ip already updated here

	  2) After an interface has changed its IP address, it MUST send a
	  Hello message with its new IP address.
	  -- DONE below

	  3) If an interface changes one of its secondary IP addresses, a
	  Hello message with an updated Address_List option and a non-zero
	  HoldTime should be sent immediately.
	  -- FIXME See TODO T31
	 */
	PIM_IF_FLAG_UNSET_HELLO_SENT(pim_ifp->flags);
	if (pim_ifp->pim_sock_fd < 0)
		return;
	pim_hello_restart_now(ifp); /* send hello and restart timer */
}

static int detect_primary_address_change(struct interface *ifp,
					 int force_prim_as_any,
					 const char *caller)
{
	struct pim_interface *pim_ifp = ifp->info;
	pim_addr new_prim_addr;
	int changed;

	if (force_prim_as_any)
		new_prim_addr = PIMADDR_ANY;
	else
		new_prim_addr = pim_find_primary_addr(ifp);

	changed = pim_addr_cmp(new_prim_addr, pim_ifp->primary_address);

	if (PIM_DEBUG_ZEBRA)
		zlog_debug("%s: old=%pPA new=%pPA on interface %s: %s",
			   __func__, &pim_ifp->primary_address, &new_prim_addr,
			   ifp->name, changed ? "changed" : "unchanged");

	if (changed) {
		/* Before updating pim_ifp send Hello time with 0 hold time */
		if (pim_ifp->pim_enable) {
			pim_hello_send(ifp, 0 /* zero-sec holdtime */);
		}
		pim_ifp->primary_address = new_prim_addr;
	}

	return changed;
}

static struct pim_secondary_addr *
pim_sec_addr_find(struct pim_interface *pim_ifp, struct prefix *addr)
{
	struct pim_secondary_addr *sec_addr;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(pim_ifp->sec_addr_list, node, sec_addr)) {
		if (prefix_cmp(&sec_addr->addr, addr) == 0) {
			return sec_addr;
		}
	}

	return NULL;
}

static void pim_sec_addr_del(struct pim_interface *pim_ifp,
			     struct pim_secondary_addr *sec_addr)
{
	listnode_delete(pim_ifp->sec_addr_list, sec_addr);
	pim_sec_addr_free(sec_addr);
}

static int pim_sec_addr_add(struct pim_interface *pim_ifp, struct prefix *addr)
{
	int changed = 0;
	struct pim_secondary_addr *sec_addr;

	sec_addr = pim_sec_addr_find(pim_ifp, addr);
	if (sec_addr) {
		sec_addr->flags &= ~PIM_SEC_ADDRF_STALE;
		return changed;
	}

	sec_addr = XCALLOC(MTYPE_PIM_SEC_ADDR, sizeof(*sec_addr));

	changed = 1;
	sec_addr->addr = *addr;
	listnode_add_sort(pim_ifp->sec_addr_list, sec_addr);

	return changed;
}

static int pim_sec_addr_del_all(struct pim_interface *pim_ifp)
{
	int changed = 0;

	if (!list_isempty(pim_ifp->sec_addr_list)) {
		changed = 1;
		/* remove all nodes and free up the list itself */
		list_delete_all_node(pim_ifp->sec_addr_list);
	}

	return changed;
}

static int pim_sec_addr_update(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct connected *ifc;
	struct listnode *node;
	struct listnode *nextnode;
	struct pim_secondary_addr *sec_addr;
	int changed = 0;

	for (ALL_LIST_ELEMENTS_RO(pim_ifp->sec_addr_list, node, sec_addr)) {
		sec_addr->flags |= PIM_SEC_ADDRF_STALE;
	}

	frr_each (if_connected, ifp->connected, ifc) {
		pim_addr addr = pim_addr_from_prefix(ifc->address);

		if (pim_addr_is_any(addr))
			continue;

		if (!pim_addr_cmp(addr, pim_ifp->primary_address)) {
			/* don't add the primary address into the secondary
			 * address list */
			continue;
		}

		if (pim_sec_addr_add(pim_ifp, ifc->address)) {
			changed = 1;
		}
	}

	/* Drop stale entries */
	for (ALL_LIST_ELEMENTS(pim_ifp->sec_addr_list, node, nextnode,
			       sec_addr)) {
		if (sec_addr->flags & PIM_SEC_ADDRF_STALE) {
			pim_sec_addr_del(pim_ifp, sec_addr);
			changed = 1;
		}
	}

	return changed;
}

static int detect_secondary_address_change(struct interface *ifp,
					   int force_prim_as_any,
					   const char *caller)
{
	struct pim_interface *pim_ifp = ifp->info;
	int changed = 0;

	if (force_prim_as_any) {
		/* if primary address is being forced to zero just flush the
		 * secondary address list */
		changed = pim_sec_addr_del_all(pim_ifp);
	} else {
		/* re-evaluate the secondary address list */
		changed = pim_sec_addr_update(ifp);
	}

	return changed;
}

static void detect_address_change(struct interface *ifp, int force_prim_as_any,
				  const char *caller)
{
	int changed = 0;
	struct pim_interface *pim_ifp;

	pim_ifp = ifp->info;
	if (!pim_ifp)
		return;

	if (detect_primary_address_change(ifp, force_prim_as_any, caller)) {
		changed = 1;
	}

	if (detect_secondary_address_change(ifp, force_prim_as_any, caller)) {
		changed = 1;
	}


	if (changed) {
		pim_addr_change(ifp);
		/* The southbound registers from the address towards the RP. */
		pim_rp_sb_register_update(pim_ifp->pim);
	}

	/* XXX: if we have unnumbered interfaces we need to run detect address
	 * address change on all of them when the lo address changes */
}

int pim_update_source_set(struct interface *ifp, pim_addr source)
{
	struct pim_interface *pim_ifp = ifp->info;

	if (!pim_ifp) {
		return PIM_IFACE_NOT_FOUND;
	}

	if (!pim_addr_cmp(pim_ifp->update_source, source)) {
		return PIM_UPDATE_SOURCE_DUP;
	}

	pim_ifp->update_source = source;
	detect_address_change(ifp, 0 /* force_prim_as_any */, __func__);

	return PIM_SUCCESS;
}

void pim_if_addr_add(struct connected *ifc)
{
	struct pim_interface *pim_ifp;
	struct interface *ifp;
	bool vxlan_term;

	assert(ifc);

	ifp = ifc->ifp;
	assert(ifp);
	pim_ifp = ifp->info;
	if (!pim_ifp)
		return;

	if (!if_is_operative(ifp))
		return;

	if (PIM_DEBUG_ZEBRA)
		zlog_debug("%s: %s ifindex=%d connected IP address (%s:%u:%u)%pFX %s", __func__,
			   ifp->name, ifp->ifindex, PIM_DEBUG_VRF(ifc->ifp->vrf), ifc->address,
			   CHECK_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY) ? "secondary" : "primary");
#if PIM_IPV != 4
	if (IN6_IS_ADDR_LINKLOCAL(&ifc->address->u.prefix6) ||
	    IN6_IS_ADDR_LOOPBACK(&ifc->address->u.prefix6)) {
		if (IN6_IS_ADDR_UNSPECIFIED(&pim_ifp->ll_lowest))
			pim_ifp->ll_lowest = ifc->address->u.prefix6;
		else if (IPV6_ADDR_CMP(&ifc->address->u.prefix6,
				       &pim_ifp->ll_lowest) < 0)
			pim_ifp->ll_lowest = ifc->address->u.prefix6;

		if (IPV6_ADDR_CMP(&ifc->address->u.prefix6,
				  &pim_ifp->ll_highest) > 0)
			pim_ifp->ll_highest = ifc->address->u.prefix6;

		if (PIM_DEBUG_ZEBRA)
			zlog_debug(
				"%s: new link-local %pI6, lowest now %pI6, highest %pI6",
				ifc->ifp->name, &ifc->address->u.prefix6,
				&pim_ifp->ll_lowest, &pim_ifp->ll_highest);
	}
#endif

	detect_address_change(ifp, 0, __func__);

#if PIM_IPV == 4
	if (ifc->address->family == AF_INET) {
		struct in_addr ifaddr = ifc->address->u.prefix4;

		if (pim_ifp->gm_enable) {
			struct gm_sock *igmp;

			/* lookup IGMP socket */
			igmp = pim_igmp_sock_lookup_ifaddr(pim_ifp->gm_socket_list, ifaddr);
			if (!igmp) {
				/* if addr new, add IGMP socket */
				pim_igmp_sock_add(pim_ifp->gm_socket_list,
						  ifaddr, ifp, false);
			} else if (igmp->mtrace_only) {
				igmp_sock_delete(igmp);
				pim_igmp_sock_add(pim_ifp->gm_socket_list, ifaddr, ifp, false);
			}

			/* Replay join-group socket joins */
			pim_if_gm_join_replay(ifp);
		} /* igmp */
		else {
			struct gm_sock *igmp;

			/* lookup IGMP socket */
			igmp = pim_igmp_sock_lookup_ifaddr(pim_ifp->gm_socket_list, ifaddr);
			if (igmp)
				igmp_sock_delete(igmp);
			/* if addr new, add IGMP socket */
			pim_igmp_sock_add(pim_ifp->gm_socket_list, ifaddr, ifp,
					  true);
		} /* igmp mtrace only */
	}
#else
	/* Replay static MLD join-groups.  IPv4 replays inside the gm_enable
	 * branch above; without this, a join deferred from startup config
	 * (no ifindex from zebra yet) or issued against a stale ifindex
	 * would never be (re)joined for IPv6.
	 */
	if (pim_ifp->gm_enable)
		pim_if_gm_join_replay(ifp);
#endif

	/* Replay static GMP join groups */
	pim_sb_interface_join(ifp);

	if (pim_ifp->pim_enable) {

		if (!pim_addr_is_any(pim_ifp->primary_address)) {

			/* Interface has a valid socket ? */
			if (pim_ifp->pim_sock_fd < 0) {
				if (pim_sock_add(ifp)) {
					zlog_warn(
						"Failure creating PIM socket for interface %s",
						ifp->name);
				}
			}

			/* RP config might come prior to local RP's interface IF UP event.
			 * In this case, pnc would not have pim enabled nexthops. Once
			 * Interface is UP and pim info is available, reregister with RNH
			 * address to receive update and add the interface as nexthop.
			 */
			pim_nht_get(pim_ifp->pim, pim_addr_from_prefix(ifc->address));
		}
	} /* pim */

	/*
	  PIM or IGMP is enabled on interface, and there is at least one
	  address assigned, then try to create a vif_index.
	*/
	if (pim_ifp->mroute_vif_index < 0) {
		vxlan_term = pim_vxlan_is_term_dev_cfg(pim_ifp->pim, ifp);
		pim_if_add_vif(ifp, false, vxlan_term);
	}
	pim_if_static_group_replay(ifp);
	gm_ifp_update(ifp);
	pim_ifchannel_scan_forward_start(ifp);
}

static void pim_if_addr_del_igmp(struct connected *ifc)
{
#if PIM_IPV == 4
	struct pim_interface *pim_ifp = ifc->ifp->info;
	struct gm_sock *igmp;
	struct in_addr ifaddr;

	if (ifc->address->family != AF_INET) {
		/* non-IPv4 address */
		return;
	}

	if (!pim_ifp) {
		/* IGMP not enabled on interface */
		return;
	}

	ifaddr = ifc->address->u.prefix4;

	/* lookup IGMP socket */
	igmp = pim_igmp_sock_lookup_ifaddr(pim_ifp->gm_socket_list, ifaddr);
	if (igmp) {
		/* if addr found, del IGMP socket */
		igmp_sock_delete(igmp);
	}
#endif
}

static void pim_if_addr_del_pim(struct connected *ifc)
{
	struct pim_interface *pim_ifp = ifc->ifp->info;

	if (ifc->address->family != PIM_AF) {
		/* non-IPv4 address */
		return;
	}

	if (!pim_ifp) {
		/* PIM not enabled on interface */
		return;
	}

	if (!pim_addr_is_any(pim_ifp->primary_address)) {
		/* Interface keeps a valid primary address */
		return;
	}

	if (pim_ifp->pim_sock_fd < 0) {
		/* Interface does not hold a valid socket any longer */
		return;
	}

	pim_upstream_rpf_interface_del(ifc->ifp);

	/*
	  pim_sock_delete() closes the socket, stops read and timer threads,
	  and kills all neighbors.
	 */
	pim_sock_delete(ifc->ifp,
			"last address has been removed from interface");
}

void pim_if_addr_del(struct connected *ifc, int force_prim_as_any)
{
	struct interface *ifp;

	assert(ifc);
	ifp = ifc->ifp;
	assert(ifp);

	if (PIM_DEBUG_ZEBRA)
		zlog_debug("%s: %s ifindex=%d disconnected IP address (%s:%u:%u)%pFX %s", __func__,
			   ifp->name, ifp->ifindex, PIM_DEBUG_VRF(ifc->ifp->vrf), ifc->address,
			   CHECK_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY) ? "secondary" : "primary");

#if PIM_IPV == 6
	struct pim_interface *pim_ifp = ifc->ifp->info;

	if (pim_ifp &&
	    (!IPV6_ADDR_CMP(&ifc->address->u.prefix6, &pim_ifp->ll_lowest) ||
	     !IPV6_ADDR_CMP(&ifc->address->u.prefix6, &pim_ifp->ll_highest))) {
		struct connected *cc;

		memset(&pim_ifp->ll_lowest, 0xff, sizeof(pim_ifp->ll_lowest));
		memset(&pim_ifp->ll_highest, 0, sizeof(pim_ifp->ll_highest));

		frr_each (if_connected, ifc->ifp->connected, cc) {
			if (!IN6_IS_ADDR_LINKLOCAL(&cc->address->u.prefix6) &&
			    !IN6_IS_ADDR_LOOPBACK(&cc->address->u.prefix6))
				continue;

			if (IPV6_ADDR_CMP(&cc->address->u.prefix6,
					  &pim_ifp->ll_lowest) < 0)
				pim_ifp->ll_lowest = cc->address->u.prefix6;
			if (IPV6_ADDR_CMP(&cc->address->u.prefix6,
					  &pim_ifp->ll_highest) > 0)
				pim_ifp->ll_highest = cc->address->u.prefix6;
		}

		if (pim_ifp->ll_lowest.s6_addr[0] == 0xff)
			memset(&pim_ifp->ll_lowest, 0,
			       sizeof(pim_ifp->ll_lowest));

		if (PIM_DEBUG_ZEBRA)
			zlog_debug(
				"%s: removed link-local %pI6, lowest now %pI6, highest %pI6",
				ifc->ifp->name, &ifc->address->u.prefix6,
				&pim_ifp->ll_lowest, &pim_ifp->ll_highest);

		gm_ifp_update(ifp);
	}
#endif

	detect_address_change(ifp, force_prim_as_any, __func__);

	pim_if_addr_del_igmp(ifc);
	pim_if_addr_del_pim(ifc);
}

void pim_if_addr_add_all(struct interface *ifp)
{
	struct connected *ifc;
	int v4_addrs = 0;
	int v6_addrs = 0;
	struct pim_interface *pim_ifp = ifp->info;
	bool vxlan_term;


	/* PIM/IGMP enabled ? */
	if (!pim_ifp)
		return;

	frr_each (if_connected, ifp->connected, ifc) {
		struct prefix *p = ifc->address;

		if (p->family != AF_INET)
			v6_addrs++;
		else
			v4_addrs++;
		pim_if_addr_add(ifc);
	}

	if (!v4_addrs && v6_addrs && !if_is_loopback(ifp) &&
	    pim_ifp->pim_enable && !pim_addr_is_any(pim_ifp->primary_address) &&
	    pim_ifp->pim_sock_fd < 0 && pim_sock_add(ifp)) {
		/* Interface has a valid primary address ? */
		/* Interface has a valid socket ? */
		zlog_warn("Failure creating PIM socket for interface %s",
			  ifp->name);
	}
	/*
	 * PIM or IGMP/MLD is enabled on interface, and there is at least one
	 * address assigned, then try to create a vif_index.
	 */
	if (pim_ifp->mroute_vif_index < 0) {
		vxlan_term = pim_vxlan_is_term_dev_cfg(pim_ifp->pim, ifp);
		pim_if_add_vif(ifp, false, vxlan_term);
	}
	gm_ifp_update(ifp);
	pim_ifchannel_scan_forward_start(ifp);

	pim_rp_setup(pim_ifp->pim);
	pim_rp_check_on_if_add(pim_ifp);
}

void pim_if_addr_del_all(struct interface *ifp)
{
	struct connected *ifc;
	struct pim_instance *pim;

	pim = ifp->vrf->info;
	if (!pim)
		return;

	/* PIM/IGMP enabled ? */
	if (!ifp->info)
		return;

	frr_each_safe (if_connected, ifp->connected, ifc) {
		struct prefix *p = ifc->address;

		if (p->family != PIM_AF)
			continue;

		pim_if_addr_del(ifc, 1 /* force_prim_as_any=true */);
	}

	pim_rp_setup(pim);
	pim_i_am_rp_re_evaluate(pim);
}

void pim_if_addr_del_all_igmp(struct interface *ifp)
{
	struct connected *ifc;

	/* PIM/IGMP enabled ? */
	if (!ifp->info)
		return;

	frr_each_safe (if_connected, ifp->connected, ifc) {
		struct prefix *p = ifc->address;

		if (p->family != AF_INET)
			continue;

		pim_if_addr_del_igmp(ifc);
	}
}

pim_addr pim_find_primary_addr(struct interface *ifp)
{
	struct connected *ifc;
	struct pim_interface *pim_ifp = ifp->info;

	if (pim_ifp && !pim_addr_is_any(pim_ifp->update_source))
		return pim_ifp->update_source;

#if PIM_IPV == 6
	if (pim_ifp && !pim_addr_is_any(pim_ifp->ll_highest))
		return pim_ifp->ll_highest;

	pim_addr best_addr = PIMADDR_ANY;

	frr_each (if_connected, ifp->connected, ifc) {
		pim_addr addr;

		if (ifc->address->family != AF_INET6)
			continue;

		addr = pim_addr_from_prefix(ifc->address);
		if (!IN6_IS_ADDR_LINKLOCAL(&addr))
			continue;
		if (pim_addr_cmp(addr, best_addr) > 0)
			best_addr = addr;
	}

	return best_addr;
#else
	int v4_addrs = 0;
	int v6_addrs = 0;
	struct connected *promote_ifc = NULL;

	frr_each (if_connected, ifp->connected, ifc) {
		switch (ifc->address->family) {
		case AF_INET:
			v4_addrs++;
			break;
		case AF_INET6:
			v6_addrs++;
			break;
		default:
			continue;
		}

		if (ifc->address->family != PIM_AF)
			continue;

		if (CHECK_FLAG(ifc->flags, ZEBRA_IFA_SECONDARY)) {
			promote_ifc = ifc;
			continue;
		}

		return pim_addr_from_prefix(ifc->address);
	}


	/* Promote the new primary address. */
	if (v4_addrs && promote_ifc) {
		UNSET_FLAG(promote_ifc->flags, ZEBRA_IFA_SECONDARY);
		return pim_addr_from_prefix(promote_ifc->address);
	}

	/*
	 * If we have no v4_addrs and v6 is configured
	 * We probably are using unnumbered
	 * So let's grab the loopbacks v4 address
	 * and use that as the primary address
	 */
	if (!v4_addrs && v6_addrs) {
		struct interface *lo_ifp;

		// DBS - Come back and check here
		if (ifp->vrf->vrf_id == VRF_DEFAULT)
			lo_ifp = if_lookup_by_name("lo", ifp->vrf->vrf_id);
		else
			lo_ifp = if_lookup_by_name(ifp->vrf->name,
						   ifp->vrf->vrf_id);

		if (lo_ifp && (lo_ifp != ifp))
			return pim_find_primary_addr(lo_ifp);
	}
	return PIMADDR_ANY;
#endif
}

static ifindex_t pim_iface_next_vif_index(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct pim_instance *pim = pim_ifp->pim;
	struct pim_multicast_if *mif;
	ifindex_t index;

	/*
	 * The pimreg vif is always going to be in index 0
	 * of the table.
	 */
	if (ifp->ifindex == PIM_OIF_PIM_REGISTER_VIF)
		return 0;

	/* Look for holes in the list or return the next highest number. */
	index = 1;
	frr_each (multicast_interface_list, &pim->mif_list, mif) {
		/*
		 * Index is less than the minimum, just skip it
		 * (e.g. pimreg).
		 */
		if (mif->index < index)
			continue;
		/* Index points to already existing interface, go to the next one. */
		if (mif->index == index) {
			index++;
			continue;
		}

		/* Found the hole */
		break;
	}

	if (index >= pim_southbound.interface_max)
		return -1;

	return index;
}

/*
  pim_if_add_vif() uses ifindex as mroute_vif_index

  see also pim_if_find_vifindex_by_ifindex()
 */
int pim_if_add_vif(struct interface *ifp, bool ispimreg, bool is_vxlan_term)
{
	struct pim_interface *pim_ifp = ifp->info;
	pim_addr ifaddr;
	unsigned char flags = 0;

	assert(pim_ifp);

	if (pim_ifp->mroute_vif_index > 0) {
		zlog_warn("%s: vif_index=%d > 0 on interface %s ifindex=%d",
			  __func__, pim_ifp->mroute_vif_index, ifp->name,
			  ifp->ifindex);
		return -1;
	}

	if (ifp->ifindex < 0) {
		zlog_warn("%s: ifindex=%d < 0 on interface %s", __func__,
			  ifp->ifindex, ifp->name);
		return -2;
	} else if ((ifp->ifindex == PIM_OIF_PIM_REGISTER_VIF) &&
		   ((strncmp(ifp->name, "pimreg", 6)) &&
		    (strncmp(ifp->name, "pim6reg", 7)))) {
		zlog_warn("%s: ifindex=%d on interface %s", __func__,
			  ifp->ifindex, ifp->name);
		return -2;
	}

	ifaddr = pim_ifp->primary_address;
#if PIM_IPV != 6
	/* IPv6 API is always by interface index */
	if (!ispimreg && !is_vxlan_term && pim_addr_is_any(ifaddr)) {
		zlog_warn(
			"%s: could not get address for interface %s ifindex=%d",
			__func__, ifp->name, ifp->ifindex);
		return -4;
	}
#endif

	pim_ifp->mroute_vif_index = pim_iface_next_vif_index(ifp);

	if (pim_ifp->mroute_vif_index == -1) {
		zlog_warn("%s: Attempting to configure more than %d multicast interfaces on pim enabled interface %s",
			  __func__, pim_southbound.interface_max, ifp->name);
		return -3;
	}

	if (ifp->ifindex == PIM_OIF_PIM_REGISTER_VIF)
		flags = VIFF_REGISTER;
#ifdef VIFF_USE_IFINDEX
	else
		flags = VIFF_USE_IFINDEX;
#endif

	if (pim_southbound.interface_enable(ifp, ifaddr, flags)) {
		/* pim_southbound.interface_enable reported error */
		return -5;
	}

	pim_instance_mif_add(pim_ifp->pim, pim_ifp->mroute_vif_index);

	if (!ispimreg)
		gm_ifp_update(ifp);

	/* if the device qualifies as pim_vxlan iif/oif update vxlan entries */
	pim_vxlan_add_vif(ifp);
	pim_static_reconcile(pim_ifp->pim);
	if (!ispimreg)
		pim_if_static_group_replay(ifp);
	return 0;
}

int pim_if_del_vif(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;

	pim_upstream_rpf_interface_del(ifp);

	if (pim_ifp->mroute_vif_index < 1) {
		/*
		 * Nothing to delete. The interface never got a vif (it has no
		 * usable address or never came up), or it already lost it when
		 * it went down or was removed from the kernel. pimreg always
		 * uses vif 0 and is left to the kernel, which removes it with
		 * the other vifs when the mroute socket is closed. This is
		 * routine (e.g. for every such interface at shutdown), so don't
		 * warn.
		 */
		if (PIM_DEBUG_ZEBRA)
			zlog_debug("%s: no vif to delete on interface %s (vif_index=%d ifindex=%d)",
				   __func__, ifp->name, pim_ifp->mroute_vif_index, ifp->ifindex);
		return -1;
	}

	if (PIM_DEBUG_ZEBRA)
		zlog_debug("%s: vif_index=%d  on interface %s ifindex=%d", __func__,
			   pim_ifp->mroute_vif_index, ifp->name, ifp->ifindex);

	/* if the device was a pim_vxlan iif/oif update vxlan mroute entries */
	pim_vxlan_del_vif(ifp);

	gm_ifp_teardown(ifp);

	pim_southbound.interface_disable(ifp);

	pim_instance_mif_delete(pim_ifp->pim, pim_ifp->mroute_vif_index);

	pim_ifp->mroute_vif_index = -1;
	return 0;
}

// DBS - VRF Revisit
struct interface *pim_if_find_by_vif_index(struct pim_instance *pim,
					   ifindex_t vif_index)
{
	struct interface *ifp;

	FOR_ALL_INTERFACES (pim->vrf, ifp) {
		if (ifp->info) {
			struct pim_interface *pim_ifp;
			pim_ifp = ifp->info;

			if (vif_index == pim_ifp->mroute_vif_index)
				return ifp;
		}
	}

	return 0;
}

/*
  pim_if_add_vif() uses ifindex as vif_index
 */
int pim_if_find_vifindex_by_ifindex(struct pim_instance *pim, ifindex_t ifindex)
{
	struct pim_interface *pim_ifp;
	struct interface *ifp;

	ifp = if_lookup_by_index(ifindex, pim->vrf->vrf_id);
	if (!ifp || !ifp->info)
		return -1;
	pim_ifp = ifp->info;

	return pim_ifp->mroute_vif_index;
}

int pim_if_lan_delay_enabled(struct interface *ifp)
{
	struct pim_interface *pim_ifp;

	pim_ifp = ifp->info;
	assert(pim_ifp);
	assert(pim_ifp->pim_number_of_nonlandelay_neighbors >= 0);

	return pim_ifp->pim_number_of_nonlandelay_neighbors == 0;
}

uint16_t pim_if_effective_propagation_delay_msec(struct interface *ifp)
{
	if (pim_if_lan_delay_enabled(ifp)) {
		struct pim_interface *pim_ifp;
		pim_ifp = ifp->info;
		return pim_ifp->pim_neighbors_highest_propagation_delay_msec;
	} else {
		return PIM_DEFAULT_PROPAGATION_DELAY_MSEC;
	}
}

uint16_t pim_if_effective_override_interval_msec(struct interface *ifp)
{
	if (pim_if_lan_delay_enabled(ifp)) {
		struct pim_interface *pim_ifp;
		pim_ifp = ifp->info;
		return pim_ifp->pim_neighbors_highest_override_interval_msec;
	} else {
		return PIM_DEFAULT_OVERRIDE_INTERVAL_MSEC;
	}
}

int pim_if_t_override_msec(struct interface *ifp)
{
	int effective_override_interval_msec;
	int t_override_msec;

	effective_override_interval_msec =
		pim_if_effective_override_interval_msec(ifp);

	t_override_msec =
		frr_weak_random() % (effective_override_interval_msec + 1);

	return t_override_msec;
}

uint16_t pim_if_jp_override_interval_msec(struct interface *ifp)
{
	return pim_if_effective_propagation_delay_msec(ifp)
	       + pim_if_effective_override_interval_msec(ifp);
}

int pim_if_jp_period(const struct pim_interface *pim_interface)
{
	if (pim_interface->periodic_jp_sec != -1)
		return pim_interface->periodic_jp_sec;

	return router->t_periodic;
}

int pim_if_jp_hold(const struct pim_interface *pim_interface)
{
	return pim_if_jp_period(pim_interface) * 7 / 2;
}

/*
  RFC 4601: 4.1.6.  State Summarization Macros

  The function NBR( I, A ) uses information gathered through PIM Hello
  messages to map the IP address A of a directly connected PIM
  neighbor router on interface I to the primary IP address of the same
  router (Section 4.3.4).  The primary IP address of a neighbor is the
  address that it uses as the source of its PIM Hello messages.
*/
struct pim_neighbor *pim_if_find_neighbor(struct interface *ifp, pim_addr addr)
{
	struct listnode *neighnode;
	struct pim_neighbor *neigh, *second_neigh = NULL;
	struct pim_interface *pim_ifp;
	struct prefix p;

	assert(ifp);

	pim_ifp = ifp->info;
	if (!pim_ifp) {
		zlog_warn("%s: multicast not enabled on interface %s", __func__,
			  ifp->name);
		return 0;
	}

	pim_addr_to_prefix(&p, addr);

	/*
	 * The goal here should always to prefer the primary address
	 * if one matches, else choose a secondary
	 */
	for (ALL_LIST_ELEMENTS_RO(pim_ifp->pim_neighbor_list, neighnode,
				  neigh)) {

		/*
		 * If we find a primary address that matches, stop looking
		 * for the primary address
		 */
		if (!pim_addr_cmp(neigh->source_addr, addr))
			return neigh;

		/*
		 * Find the first secondary address that matches this
		 * address.
		 */
		if (!second_neigh && pim_neighbor_find_secondary(neigh, &p)) {
			second_neigh = neigh;
			continue;
		}
	}

	if (PIM_DEBUG_PIM_TRACE && !second_neigh)
		zlog_debug(
			"%s: neighbor not found for address %pPA on interface %s",
			__func__, &addr, ifp->name);

	return second_neigh;
}

long pim_if_t_suppressed_msec(struct interface *ifp)
{
	struct pim_interface *pim_ifp;
	long t_suppressed_msec;
	uint32_t ramount = 0;

	pim_ifp = ifp->info;
	assert(pim_ifp);

	/* join suppression disabled ? */
	if (pim_ifp->pim_can_disable_join_suppression)
		return 0;

	/* t_suppressed = t_periodic * rand(1.1, 1.4) */
	ramount = 1100 + (frr_weak_random() % (1400 - 1100 + 1));
	t_suppressed_msec = pim_if_jp_period(pim_ifp) * ramount;

	return t_suppressed_msec;
}

static void gm_join_free(struct gm_join *ij)
{
	XFREE(MTYPE_PIM_IGMP_JOIN, ij);
}

static void static_group_free(struct static_group *stgrp)
{
	XFREE(MTYPE_PIM_STATIC_GROUP, stgrp);
}

static struct gm_join *gm_join_find(struct list *join_list, pim_addr group_addr,
				    pim_addr source_addr)
{
	struct listnode *node;
	struct gm_join *ij;

	assert(join_list);

	for (ALL_LIST_ELEMENTS_RO(join_list, node, ij)) {
		if ((!pim_addr_cmp(group_addr, ij->group_addr)) &&
		    (!pim_addr_cmp(source_addr, ij->source_addr)))
			return ij;
	}

	return NULL;
}

static struct static_group *static_group_find(struct list *static_group_list,
					      pim_addr group_addr,
					      pim_addr source_addr)
{
	struct listnode *node;
	struct static_group *stgrp;

	assert(static_group_list);

	for (ALL_LIST_ELEMENTS_RO(static_group_list, node, stgrp)) {
		if ((!pim_addr_cmp(group_addr, stgrp->group_addr)) &&
		    (!pim_addr_cmp(source_addr, stgrp->source_addr)))
			return stgrp;
	}

	return NULL;
}

static int gm_join_sock(const char *ifname, ifindex_t ifindex,
			pim_addr group_addr, pim_addr source_addr,
			struct pim_interface *pim_ifp)
{
	int join_fd;

	if (pim_is_group_filtered(pim_ifp, &group_addr, &source_addr)) {
		if (PIM_DEBUG_GM_EVENTS) {
			zlog_debug("%s: join failed for (S,G)=(%pPAs,%pPAs) due to multicast boundary filtering",
				   __func__, &source_addr, &group_addr);
		}
		return -1;
	}

	pim_ifp->igmp_ifstat_joins_sent++;

	join_fd = pim_socket_raw(IPPROTO_GM);
	if (join_fd < 0) {
		pim_ifp->igmp_ifstat_joins_failed++;
		return -1;
	}

	if (pim_gm_join_source(join_fd, ifindex, group_addr, source_addr)) {
		zlog_warn(
			"%s: setsockopt(fd=%d) failure for " GM
			" group %pPAs source %pPAs ifindex %d on interface %s: errno=%d: %s",
			__func__, join_fd, &group_addr, &source_addr, ifindex,
			ifname, errno, safe_strerror(errno));

		pim_ifp->igmp_ifstat_joins_failed++;

		close(join_fd);
		return -2;
	}

	return join_fd;
}

static struct gm_join *gm_join_new(struct interface *ifp, pim_addr group_addr,
				   pim_addr source_addr,
				   enum gm_join_type join_type)
{
	struct pim_interface *pim_ifp;
	struct gm_join *ij;
	int join_fd;

	pim_ifp = ifp->info;
	assert(pim_ifp);

	if (pim_southbound.own_sockets) {
		/* Like `gm_join_sock`: the boundary applies to static joins too. */
		if (pim_is_group_filtered(pim_ifp, &group_addr, &source_addr)) {
			if (PIM_DEBUG_GM_EVENTS)
				zlog_debug("%s: join failed for (S,G)=(%pPAs,%pPAs) due to multicast boundary filtering",
					   __func__, &source_addr, &group_addr);
			return NULL;
		}

		/*
		 * The southbound owns the membership: see `pim_sb_interface_join`
		 * below. Counted like the OS joins: when issued, so the deferred
		 * ones count on replay.
		 */
		if (ifp->ifindex != IFINDEX_INTERNAL)
			pim_ifp->igmp_ifstat_joins_sent++;
		join_fd = -1;
	} else if (ifp->ifindex == IFINDEX_INTERNAL) {
		/* The interface has no ifindex yet -- startup config is
		 * read before zebra delivers interfaces.  Issuing the join
		 * now would not just fail: with gsr_interface == 0 the
		 * kernel resolves the interface through a route lookup and
		 * silently subscribes on whatever device that returns.
		 * Defer instead; pim_if_gm_join_replay() issues the join
		 * once the interface has an address (and gm is enabled).
		 */
		join_fd = -1;
	} else {
		join_fd = gm_join_sock(ifp->name, ifp->ifindex, group_addr, source_addr, pim_ifp);
		if (join_fd < 0) {
			zlog_warn("%s: gm_join_sock() failure for " GM
				  " group %pPAs source %pPAs on interface %s",
				  __func__, &group_addr, &source_addr, ifp->name);
			return 0;
		}
	}

	ij = XCALLOC(MTYPE_PIM_IGMP_JOIN, sizeof(*ij));

	ij->sock_fd = join_fd;
	ij->group_addr = group_addr;
	ij->source_addr = source_addr;
	ij->join_type = join_type;
	ij->sock_creation = pim_time_monotonic_sec();

	listnode_add(pim_ifp->gm_join_list, ij);

	/* Start static GMP join group (deferred ones start on replay). */
	pim_sb_interface_join(ifp);

	return ij;
}

/* (Re)issue the kernel socket joins for every configured join-group on
 * the interface, against its current ifindex.  This is what makes
 * deferred joins (sock_fd == -1, created while the interface had no
 * ifindex) real, and what re-targets existing joins when the interface
 * is recreated under a new ifindex.  Entries that fail here keep their
 * previous socket (or stay deferred) and are retried on the next
 * replay.
 */
static void pim_if_gm_join_replay(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct listnode *node;
	struct listnode *nextnode;
	struct gm_join *ij;
	int join_fd;

	if (!pim_ifp || !pim_ifp->gm_join_list)
		return;

	if (ifp->ifindex == IFINDEX_INTERNAL)
		return;

	/*
	 * The southbound owns the memberships: `pim_if_addr_add` (our only
	 * caller) reissues them through `pim_sb_interface_join`. Count them
	 * like `gm_join_sock` does.
	 */
	if (pim_southbound.own_sockets) {
		for (ALL_LIST_ELEMENTS_RO(pim_ifp->gm_join_list, node, ij))
			if (!pim_is_group_filtered(pim_ifp, &ij->group_addr, &ij->source_addr))
				pim_ifp->igmp_ifstat_joins_sent++;
		return;
	}

	for (ALL_LIST_ELEMENTS(pim_ifp->gm_join_list, node, nextnode, ij)) {
		/* Open the replacement join before dropping any existing
		 * membership, so a failed reopen keeps whatever the old
		 * socket still holds (the kernel refcounts the interface's
		 * group membership across sockets, so both briefly
		 * coexisting is fine).
		 */
		join_fd = gm_join_sock(ifp->name, ifp->ifindex, ij->group_addr, ij->source_addr,
				       pim_ifp);
		if (join_fd < 0) {
			zlog_warn("%s: gm_join_sock() failure for " GM
				  " group %pPAs source %pPAs on interface %s",
				  __func__, &ij->group_addr, &ij->source_addr, ifp->name);
			/* warning only; keep the existing socket, if any */
			continue;
		}
		if (ij->sock_fd >= 0)
			close(ij->sock_fd);
		ij->sock_fd = join_fd;
	}
}

/*
 * Drop the channel-oil reference taken by a failed tib_sg_gm_join().
 * That call publishes *oilp before the OIF and local membership exist.
 * Keeping the pointer makes replay treat the group as installed.
 */
static void static_group_oil_drop(struct pim_instance *pim, struct static_group *stgrp,
				  pim_sgaddr *sg)
{
	struct channel_oil *live;

	if (!stgrp->oilp)
		return;

	live = pim_find_channel_oil(pim, sg);
	if (live == stgrp->oilp)
		pim_channel_oil_del(live, __func__);

	stgrp->oilp = NULL;
}

/*
 * oilp is already held. Put the GM OIF and INCLUDE membership back.
 * pim_channel_add_oif() returns -3 when this protocol already owns the OIF.
 */
static bool static_group_reassert(struct interface *ifp, struct static_group *stgrp)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct pim_ifchannel *ch = NULL;
	struct pim_ifchannel *chrpt = NULL;
	struct channel_oif *coif;
	pim_sgaddr sg;
	int result;

	if (!pim_ifp)
		return false;

	memset(&sg, 0, sizeof(sg));
	sg.src = stgrp->source_addr;
	sg.grp = stgrp->group_addr;

	/*
	 * Already forwarding. Address and vif replays hit this on every
	 * connected address; don't walk child (S,G)s again.
	 */
	pim_ifchannel_find(ifp, &sg, &ch, &chrpt);
	coif = channel_oil_oif_find(stgrp->oilp, pim_ifp->mroute_vif_index);
	if (ch && ch->local_ifmembership == PIM_IFMEMBERSHIP_INCLUDE && coif &&
	    CHECK_FLAG(coif->flags, PIM_OIF_FLAG_PROTO_GM))
		return true;

	result = pim_channel_add_oif(stgrp->oilp, ifp, PIM_OIF_FLAG_PROTO_GM, __func__);
	if (result && result != -3) {
		zlog_warn("%s: add_oif failed (%d) for static group (S,G)=(%pPA,%pPA) on interface %s",
			  __func__, result, &stgrp->source_addr, &stgrp->group_addr, ifp->name);
		return false;
	}

	if (!pim_ifchannel_local_membership_add(ifp, &sg, false /*is_vxlan*/)) {
		zlog_warn("%s: local membership failed for static group (S,G)=(%pPA,%pPA) on interface %s",
			  __func__, &stgrp->source_addr, &stgrp->group_addr, ifp->name);
		return false;
	}

	return true;
}

static bool static_group_activate(struct interface *ifp, struct static_group *stgrp)
{
	struct pim_interface *pim_ifp = ifp->info;
	pim_sgaddr sg;

	/*
	 * Startup config applies "ip igmp static-group" before "ip pim".
	 * tib_sg_gm_join() would store an oil pointer and then fail in
	 * pim_ifchannel_local_membership_add(). Defer that local join until
	 * PIM, a vif, and DR status are ready.
	 *
	 * The upstream proxy report does not wait. An IGMP-only downstream,
	 * or a non-DR, still has to request the group. tib_sg_gm_join()
	 * sends that report before it installs an OIF.
	 */
	if (!pim_ifp || !pim_ifp->pim || pim_ifp->mroute_vif_index < 0)
		return false;

	memset(&sg, 0, sizeof(sg));
	sg.src = stgrp->source_addr;
	sg.grp = stgrp->group_addr;

	if (!pim_ifp->pim_enable) {
		tib_sg_proxy_join_prune_check(pim_ifp->pim, sg, ifp, true);
		return false;
	}

	/*
	 * A held oil is a previous successful join. Re-assert it: membership
	 * refresh clears INCLUDE and would otherwise delete the ifchannel
	 * and its mroute OIF while this pointer still looks active.
	 */
	if (stgrp->oilp)
		return static_group_reassert(ifp, stgrp);

	/* Non-DR does not install a new GM OIF. Retried from DR election. */
	if (!(PIM_I_am_DR(pim_ifp) || PIM_I_am_DualActive(pim_ifp))) {
		tib_sg_proxy_join_prune_check(pim_ifp->pim, sg, ifp, true);
		return false;
	}

	if (!tib_sg_gm_join(pim_ifp->pim, sg, ifp, &(stgrp->oilp))) {
		zlog_warn("%s: activation failed for static group (S,G)=(%pPA,%pPA) on interface %s",
			  __func__, &stgrp->source_addr, &stgrp->group_addr, ifp->name);
		static_group_oil_drop(pim_ifp->pim, stgrp, &sg);
		return false;
	}

	return true;
}

void pim_if_static_group_replay(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct listnode *node;
	struct static_group *stgrp;

	if (!pim_ifp || !pim_ifp->static_group_list)
		return;

	if (pim_ifp->mroute_vif_index < 0)
		return;

	for (ALL_LIST_ELEMENTS_RO(pim_ifp->static_group_list, node, stgrp))
		static_group_activate(ifp, stgrp);
}

static struct static_group *static_group_new(struct interface *ifp,
					     pim_addr group_addr,
					     pim_addr source_addr)
{
	struct pim_interface *pim_ifp;
	struct static_group *stgrp;

	pim_ifp = ifp->info;
	assert(pim_ifp);

	stgrp = XCALLOC(MTYPE_PIM_STATIC_GROUP, sizeof(*stgrp));

	stgrp->group_addr = group_addr;
	stgrp->source_addr = source_addr;
	stgrp->oilp = NULL;

	listnode_add(pim_ifp->static_group_list, stgrp);

	static_group_activate(ifp, stgrp);

	return stgrp;
}

/*
 * A proxy-only (*,G) join puts the interface in EXCLUDE {} for G, so the
 * kernel reports no change when a local (S,G) join is added or removed
 * beside it.  Report it ourselves, as for a shared entry.
 */
static bool gm_join_beside_proxy_asm(struct pim_interface *pim_ifp, pim_addr group_addr,
				     pim_addr source_addr, enum gm_join_type join_type)
{
	struct gm_join *ij;

	if (join_type != GM_JOIN_STATIC || pim_addr_is_any(source_addr) || !pim_ifp->gm_join_list)
		return false;

	ij = gm_join_find(pim_ifp->gm_join_list, group_addr, PIMADDR_ANY);
	return ij && ij->join_type == GM_JOIN_PROXY;
}

ferr_r pim_if_gm_join_add(struct interface *ifp, pim_addr group_addr,
			  pim_addr source_addr, enum gm_join_type join_type)
{
	struct pim_interface *pim_ifp;
	struct gm_join *ij;

	pim_ifp = ifp->info;
	if (!pim_ifp) {
		return ferr_cfg_invalid("multicast not enabled on interface %s",
					ifp->name);
	}

	if (!pim_ifp->gm_join_list) {
		pim_ifp->gm_join_list = list_new();
		pim_ifp->gm_join_list->del = (void (*)(void *))gm_join_free;
	}

	ij = gm_join_find(pim_ifp->gm_join_list, group_addr, source_addr);

	/* This interface has already been configured to join this IGMP/MLD
	 * group
	 */
	if (ij) {
		/* turn an existing join into a "both" join */
		if (ij->join_type != join_type) {
			if (ij->join_type == GM_JOIN_PROXY)
				igmp_local_join_shared(ifp, group_addr, source_addr, true);
			ij->join_type = GM_JOIN_BOTH;
		}
		return ferr_ok();
	}

	if (!gm_join_new(ifp, group_addr, source_addr, join_type)) {
		return ferr_cfg_invalid("can't join (%pPA,%pPA) on interface %s",
					&source_addr, &group_addr, ifp->name);
	}

	if (gm_join_beside_proxy_asm(pim_ifp, group_addr, source_addr, join_type))
		igmp_local_join_shared(ifp, group_addr, source_addr, true);

	if (PIM_DEBUG_GM_EVENTS) {
		zlog_debug("%s: issued join-group " GM
			   " join for channel (S,G)=(%pPA,%pPA) on interface %s(%s)",
			   __func__, &source_addr, &group_addr, ifp->name, ifp->vrf->name);
	}

	return ferr_ok();
}

bool pim_if_gm_proxy_join_exists(struct interface *ifp, pim_addr group_addr, pim_addr source_addr)
{
	struct pim_interface *pim_ifp = ifp ? ifp->info : NULL;
	struct gm_join *ij;

	if (!pim_ifp || !pim_ifp->gm_join_list)
		return false;

	ij = gm_join_find(pim_ifp->gm_join_list, group_addr, source_addr);
	return ij && ij->join_type != GM_JOIN_STATIC;
}

int pim_if_gm_join_del(struct interface *ifp, pim_addr group_addr,
		       pim_addr source_addr, enum gm_join_type join_type)
{
	struct pim_interface *pim_ifp;
	struct gm_join *ij;
	bool beside_proxy;

	pim_ifp = ifp->info;
	if (!pim_ifp) {
		zlog_warn("%s: multicast not enabled on interface %s", __func__,
			  ifp->name);
		return -1;
	}

	if (!pim_ifp->gm_join_list) {
		zlog_warn("%s: no " GM " join on interface %s", __func__,
			  ifp->name);
		return -2;
	}

	ij = gm_join_find(pim_ifp->gm_join_list, group_addr, source_addr);
	if (!ij) {
		zlog_warn("%s: could not find " GM
			  " group %pPAs source %pPAs on interface %s",
			  __func__, &group_addr, &source_addr, ifp->name);
		return -3;
	}

	if (ij->join_type != join_type) {
		if (ij->join_type != GM_JOIN_BOTH) {
			zlog_warn("%s: wrong  " GM
				  " gm_join_type %pPAs source %pPAs on interface %s",
				  __func__, &group_addr, &source_addr,
				  ifp->name);
			return -4;
		}
		/* drop back to a single join type from current setting of GM_JOIN_BOTH */
		ij->join_type = (join_type == GM_JOIN_STATIC ? GM_JOIN_PROXY
							     : GM_JOIN_STATIC);
		if (ij->join_type == GM_JOIN_PROXY)
			igmp_local_join_shared(ifp, group_addr, source_addr, false);
		return 0;
	}

	beside_proxy = gm_join_beside_proxy_asm(pim_ifp, group_addr, source_addr, join_type);

	/* Leave the group immediately */
	pim_sb_interface_leave(ifp, &ij->source_addr, &ij->group_addr);

	if (ij->sock_fd >= 0 && close(ij->sock_fd)) {
		zlog_warn(
			"%s: failure closing sock_fd=%d for " GM
			" group %pPAs source %pPAs on interface %s: errno=%d: %s",
			__func__, ij->sock_fd, &group_addr, &source_addr,
			ifp->name, errno, safe_strerror(errno));
		/* warning only */
	}
	listnode_delete(pim_ifp->gm_join_list, ij);
	gm_join_free(ij);
	if (listcount(pim_ifp->gm_join_list) < 1)
		list_delete(&pim_ifp->gm_join_list);

	if (beside_proxy)
		igmp_local_join_shared(ifp, group_addr, source_addr, false);

	return 0;
}

static void pim_if_gm_join_del_all(struct interface *ifp)
{
	struct pim_interface *pim_ifp;
	struct listnode *node;
	struct listnode *nextnode;
	struct gm_join *ij;

	pim_ifp = ifp->info;
	if (!pim_ifp) {
		zlog_warn("%s: multicast not enabled on interface %s", __func__,
			  ifp->name);
		return;
	}

	if (!pim_ifp->gm_join_list)
		return;

	for (ALL_LIST_ELEMENTS(pim_ifp->gm_join_list, node, nextnode, ij))
		pim_if_gm_join_del(ifp, ij->group_addr, ij->source_addr, ij->join_type);
}

ferr_r pim_if_static_group_add(struct interface *ifp, pim_addr group_addr,
			       pim_addr source_addr)
{
	struct pim_interface *pim_ifp;
	struct static_group *stgrp;

	pim_ifp = ifp->info;
	if (!pim_ifp) {
		return ferr_cfg_invalid("multicast not enabled on interface %s",
					ifp->name);
	}

	if (!pim_ifp->static_group_list) {
		pim_ifp->static_group_list = list_new();
		pim_ifp->static_group_list->del =
			(void (*)(void *))static_group_free;
	}

	stgrp = static_group_find(pim_ifp->static_group_list, group_addr,
				  source_addr);

	/* This interface has already been configured with this static group
	 */
	if (stgrp)
		return ferr_ok();

	(void)static_group_new(ifp, group_addr, source_addr);

	if (PIM_DEBUG_GM_EVENTS) {
		zlog_debug("%s: Added static group (S,G)=(%pPA,%pPA) on interface %s",
			   __func__, &source_addr, &group_addr, ifp->name);
	}

	return ferr_ok();
}

int pim_if_static_group_del(struct interface *ifp, pim_addr group_addr,
			    pim_addr source_addr)
{
	struct pim_interface *pim_ifp;
	struct static_group *stgrp;
	pim_sgaddr sg;

	pim_ifp = ifp->info;
	if (!pim_ifp) {
		zlog_warn("%s: multicast not enabled on interface %s", __func__,
			  ifp->name);
		return -1;
	}

	if (!pim_ifp->static_group_list) {
		zlog_warn("%s: no static groups on interface %s", __func__,
			  ifp->name);
		return -2;
	}

	stgrp = static_group_find(pim_ifp->static_group_list, group_addr,
				  source_addr);
	if (!stgrp) {
		zlog_warn("%s: could not find static group %pPAs source %pPAs on interface %s",
			  __func__, &group_addr, &source_addr, ifp->name);
		return -3;
	}

	memset(&sg, 0, sizeof(sg));
	sg.src = source_addr;
	sg.grp = group_addr;

	/* Unlink first, so the prune does not count this static group. */
	listnode_delete(pim_ifp->static_group_list, stgrp);
	tib_sg_gm_prune(pim_ifp->pim, sg, ifp, &(stgrp->oilp));
	static_group_free(stgrp);
	if (listcount(pim_ifp->static_group_list) < 1) {
		list_delete(&pim_ifp->static_group_list);
		pim_ifp->static_group_list = 0;
	}

	return 0;
}

static void pim_if_static_group_del_all(struct interface *ifp)
{
	struct pim_interface *pim_ifp;
	struct listnode *node;
	struct listnode *nextnode;
	struct static_group *stgrp;

	pim_ifp = ifp->info;
	if (!pim_ifp) {
		zlog_warn("%s: multicast not enabled on interface %s", __func__,
			  ifp->name);
		return;
	}

	if (!pim_ifp->static_group_list)
		return;

	for (ALL_LIST_ELEMENTS(pim_ifp->static_group_list, node, nextnode,
			       stgrp))
		pim_if_static_group_del(ifp, stgrp->group_addr,
					stgrp->source_addr);
}

/* Is ifp an IGMP/MLD proxy (upstream) interface? */
bool pim_if_is_gm_proxy(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp ? ifp->info : NULL;

	return pim_ifp && pim_ifp->gm_enable && pim_ifp->gm_proxy;
}

/*
 * Would proxy_ifp send a proxy join for (src,grp)?  That needs downstream
 * interest in (src,grp) on another interface (IGMP/MLD membership, a static
 * group or a local join) that the proxy route-map, if any, lets out
 * proxy_ifp.  The route-map may match on the receiver's interface, so test
 * each interface with interest.  No group to test permits.
 *
 * NHT runs this for each candidate nexthop on a proxy interface, so the
 * route-map, the costly part, is only run on interfaces with interest.
 */
bool pim_if_gm_proxy_permits(struct interface *proxy_ifp, pim_addr src, pim_addr grp)
{
	struct pim_interface *pim_proxy = proxy_ifp->info;
	pim_sgaddr sg = { .src = src, .grp = grp };
	struct prefix_sg pfx;
	struct interface *ifp;

	if (!pim_proxy || pim_addr_is_any(grp))
		return true;

	pim_sg_to_prefix(&sg, &pfx);
	FOR_ALL_INTERFACES (proxy_ifp->vrf, ifp) {
		if (ifp == proxy_ifp || !ifp->info)
			continue;
		if (!tib_sg_ifp_has_downstream_interest(ifp, sg))
			continue;
		if (pim_filter_match(&pim_proxy->gm_proxy_filter, &pfx, proxy_ifp, ifp))
			return true;
	}

	return false;
}

void pim_if_gm_proxy_finis(struct pim_instance *pim, struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct listnode *join_node;
	struct listnode *next_join_node;
	struct gm_join *join;

	if (!pim_ifp)
		return;

	/*
	 * The loop below removes the RPF proxy (S,G) joins on ifp too, so the
	 * RPF state must stop pointing at ifp first.  While ifp still counts
	 * as a proxy interface (IGMP/MLD being removed), the caller re-runs
	 * the selection once that is cleared.
	 */
	tib_sg_proxy_rpf_proxy_if_down(pim, ifp);
	if (!pim_if_is_gm_proxy(ifp))
		tib_sg_proxy_rpf_update_all(pim);

	for (ALL_LIST_ELEMENTS(pim_ifp->gm_join_list, join_node, next_join_node,
			       join)) {
		/* A local join-group alone is not ours to remove here. */
		if (join && join->join_type != GM_JOIN_STATIC)
			pim_if_gm_join_del(ifp, join->group_addr,
					   join->source_addr, GM_JOIN_PROXY);
	}
}

/*
  RFC 4601

  Transitions from "I am Assert Loser" State

  Current Winner's GenID Changes or NLT Expires

  The Neighbor Liveness Timer associated with the current winner
  expires or we receive a Hello message from the current winner
  reporting a different GenID from the one it previously reported.
  This indicates that the current winner's interface or router has
  gone down (and may have come back up), and so we must assume it no
  longer knows it was the winner.
 */
void pim_if_assert_on_neighbor_down(struct interface *ifp, pim_addr neigh_addr)
{
	struct pim_interface *pim_ifp;
	struct pim_ifchannel *ch;

	pim_ifp = ifp->info;
	assert(pim_ifp);

	RB_FOREACH (ch, pim_ifchannel_rb, &pim_ifp->ifchannel_rb) {
		/* Is (S,G,I) assert loser ? */
		if (ch->ifassert_state != PIM_IFASSERT_I_AM_LOSER)
			continue;
		/* Dead neighbor was winner ? */
		if (pim_addr_cmp(ch->ifassert_winner, neigh_addr))
			continue;

		assert_action_a5(ch);
	}
}

void pim_if_update_join_desired(struct pim_interface *pim_ifp)
{
	struct pim_ifchannel *ch;

	/* clear off flag from interface's upstreams */
	RB_FOREACH (ch, pim_ifchannel_rb, &pim_ifp->ifchannel_rb) {
		PIM_UPSTREAM_FLAG_UNSET_DR_JOIN_DESIRED_UPDATED(
			ch->upstream->flags);
	}

	/* scan per-interface (S,G,I) state on this I interface */
	RB_FOREACH (ch, pim_ifchannel_rb, &pim_ifp->ifchannel_rb) {
		struct pim_upstream *up = ch->upstream;

		if (PIM_UPSTREAM_FLAG_TEST_DR_JOIN_DESIRED_UPDATED(up->flags))
			continue;

		/* update join_desired for the global (S,G) state */
		pim_upstream_update_join_desired(pim_ifp->pim, up);
		PIM_UPSTREAM_FLAG_SET_DR_JOIN_DESIRED_UPDATED(up->flags);
	}
}

void pim_if_update_assert_tracking_desired(struct interface *ifp)
{
	struct pim_interface *pim_ifp;
	struct pim_ifchannel *ch;

	pim_ifp = ifp->info;
	if (!pim_ifp)
		return;

	RB_FOREACH (ch, pim_ifchannel_rb, &pim_ifp->ifchannel_rb) {
		pim_ifchannel_update_assert_tracking_desired(ch);
	}
}

/*
 * PIM wants to have an interface pointer for everything it does.
 * The pimreg is a special interface that we have that is not
 * quite an interface but a VIF is created for it.
 */
void pim_if_create_pimreg(struct pim_instance *pim)
{
	char pimreg_name[IFNAMSIZ];

	if (!pim->regiface) {
		if (pim->vrf->vrf_id == VRF_DEFAULT)
			strlcpy(pimreg_name, PIMREG, sizeof(pimreg_name));
		else
			snprintf(pimreg_name, sizeof(pimreg_name), PIMREG "%u",
				 pim->vrf->data.l.table_id);

		pim_reg_sock_bind(pim);
		pim->regiface = if_get_by_name(pimreg_name, pim->vrf->vrf_id,
					       pim->vrf->name);
		pim->regiface->ifindex = PIM_OIF_PIM_REGISTER_VIF;

		/*
		 * The pimreg interface might has been removed from
		 * kernel with the VRF's deletion.  It must be
		 * recreated, so delete the old one first.
		 */
		if (pim->regiface->info)
			pim_if_delete(pim->regiface);

		pim_if_new(pim->regiface, false, false, true,
			   false /*vxlan_term*/);

		/*
		 * On vrf moves we delete the interface if there
		 * is nothing going on with it.  We cannot have
		 * the pimregiface deleted.
		 */
		pim->regiface->configured = true;

	}
}

struct prefix *pim_if_connected_to_source(struct interface *ifp, pim_addr src)
{
	struct connected *c;
	struct prefix p;

	if (!ifp)
		return NULL;

	pim_addr_to_prefix(&p, src);

	frr_each (if_connected, ifp->connected, c) {
		if (c->address->family != PIM_AF)
			continue;
		if (prefix_match(c->address, &p))
			return c->address;
		if (CONNECTED_PEER(c) && prefix_match(c->destination, &p))
			/* this is not a typo, on PtP we need to return the
			 * *local* address that lines up with src.
			 */
			return c->address;
	}

	return NULL;
}

int pim_if_ifchannel_count(struct pim_interface *pim_ifp)
{
	struct pim_ifchannel *ch;
	int count = 0;

	RB_FOREACH (ch, pim_ifchannel_rb, &pim_ifp->ifchannel_rb) {
		count++;
	}

	return count;
}

static int pim_ifp_create(struct interface *ifp)
{
	struct pim_instance *pim;

	pim = ifp->vrf->info;
	if (PIM_DEBUG_ZEBRA) {
		zlog_debug(
			"%s: %s index %d vrf %s(%u) flags %ld metric %d mtu %d operative %d",
			__func__, ifp->name, ifp->ifindex, ifp->vrf->name,
			ifp->vrf->vrf_id, (long)ifp->flags, ifp->metric,
			ifp->mtu, if_is_operative(ifp));
	}

	if (ifp->vrf->vrf_id != VRF_DEFAULT && strcmp(ifp->name, ifp->vrf->name) == 0) {
#if PIM_IPV == 4
		pim_msdp_vrf_iface_up(pim);
#endif
	}

	if (if_is_operative(ifp)) {
		struct pim_interface *pim_ifp;

		pim_ifp = ifp->info;
		/*
		 * If we have a pim_ifp already and this is an if_add
		 * that means that we probably have a vrf move event
		 * If that is the case, set the proper vrfness.
		 */
		if (pim_ifp)
			pim_ifp->pim = pim;
		pim_if_addr_add_all(ifp);

		/*
		 * Due to ordering issues based upon when
		 * a command is entered we should ensure that
		 * the pim reg is created for this vrf if we
		 * have configuration for it already.
		 *
		 * this is a no-op if it's already been done.
		 */
		pim_if_create_pimreg(pim);
	}

#if PIM_IPV == 4
	/*
	 * If we are a vrf device that is up, open up the pim_socket for
	 * listening
	 * to incoming pim messages irrelevant if the user has configured us
	 * for pim or not.
	 */
	if (if_is_vrf(ifp)) {
		struct pim_interface *pim_ifp;

		if (!ifp->info) {
			pim_ifp = pim_if_new(ifp, false, false, false,
					     false /*vxlan_term*/);
			ifp->info = pim_ifp;
		}

		pim_sock_add(ifp);
	}

	if (!strncmp(ifp->name, PIM_VXLAN_TERM_DEV_NAME,
		     sizeof(PIM_VXLAN_TERM_DEV_NAME))) {
		if (multicast_interface_list_count(&pim->mif_list) <
		    (size_t)pim_southbound.interface_max)
			pim_vxlan_add_term_dev(pim, ifp);
		else
			zlog_warn("%s: Cannot enable pim on %s. Multicast interface limit (%d) reached. Deleting and readding the vxlan termimation device after unconfiguring pim from other interfaces may succeed.",
				  __func__, ifp->name, pim_southbound.interface_max);
	}
#endif

	return 0;
}

static void pimreg_set_master(struct interface *ifp)
{
	struct interface *master;
	struct vrf *vrf;
	uint32_t table_id;

	/* Check if we are dealing with a pimreg interface */
	if (sscanf(ifp->name, "" PIMREG "%" SCNu32, &table_id) != 1)
		return;

	/*
	 * Go through all VRFs and make sure the pimreg<NUMBER> belongs to
	 * the correct VRF.
	 */
	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		if (table_id != vrf->data.l.table_id)
			continue;
		if (ifp->vrf->vrf_id == vrf->vrf_id)
			continue;

		master = if_lookup_by_name(vrf->name, vrf->vrf_id);
		if (master == NULL) {
			if (PIM_DEBUG_ZEBRA)
				zlog_debug("%s: Unable to find Master interface for %s", __func__,
					   vrf->name);
			return;
		}

		pim_zebra_interface_set_master(master, ifp);
		return;
	}
}

static int pim_ifp_up(struct interface *ifp)
{
	struct pim_interface *pim_ifp;
	struct pim_instance *pim;

	if (PIM_DEBUG_ZEBRA) {
		zlog_debug(
			"%s: %s index %d vrf %s(%u) flags %ld metric %d mtu %d operative %d",
			__func__, ifp->name, ifp->ifindex, ifp->vrf->name,
			ifp->vrf->vrf_id, (long)ifp->flags, ifp->metric,
			ifp->mtu, if_is_operative(ifp));
	}

	/*
	 * If we have a pimreg device callback and it's for a specific
	 * table set the master appropriately.
	 *
	 * This must run before the double-activation guard below: the kernel
	 * places the pimreg interface in the default VRF initially, so the
	 * first if_up event arrives while the interface is still in the wrong
	 * VRF. The guard would otherwise return early and
	 * `pim_zebra_interface_set_master()` would never be reached,
	 * leaving pimreg<NUMBER> permanently in default VRF.
	 */
	pimreg_set_master(ifp);

	pim = ifp->vrf->info;

	if (pim == NULL || pim->shutdown)
		return 0;

	if (ifp->vrf->vrf_id != VRF_DEFAULT && strcmp(ifp->name, ifp->vrf->name) == 0) {
#if PIM_IPV == 4
		pim_msdp_vrf_iface_up(pim);
#endif
	}

	pim_ifp = ifp->info;

	/* Avoid enabling the same interface twice */
	if (pim_ifp && pim_ifp->mroute_vif_index != -1)
		return 0;

	/*
	 * If we have a pim_ifp already and this is an if_add
	 * that means that we probably have a vrf move event
	 * If that is the case, set the proper vrfness.
	 */
	if (pim_ifp)
		pim_ifp->pim = pim;

	/*
	  pim_if_addr_add_all() suffices for bringing up both IGMP and
	  PIM
	*/
	pim_if_addr_add_all(ifp);

	/*pimreg interface might not be created in pim_ifp_create as
	 * operational state may  be down at that moment, create one now if
	 * not created.
	 */
	if (if_is_operative(ifp) && (!pim->regiface))
		pim_if_create_pimreg(pim);

#if PIM_IPV == 4
	pim_autorp_add_ifp(ifp);
#endif

	pim_cand_addrs_changed();
	return 0;
}

static int pim_ifp_down(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct pim_instance *pim;

	if (PIM_DEBUG_ZEBRA) {
		zlog_debug(
			"%s: %s index %d vrf %s(%u) flags %ld metric %d mtu %d operative %d",
			__func__, ifp->name, ifp->ifindex, ifp->vrf->name,
			ifp->vrf->vrf_id, (long)ifp->flags, ifp->metric,
			ifp->mtu, if_is_operative(ifp));
	}

	/* Avoid disabling the same interface twice */
	if (pim_ifp && pim_ifp->mroute_vif_index == -1)
		return 0;

	pim = ifp->vrf->info;
	if (!if_is_operative(ifp) || (pim && pim->shutdown)) {
		pim_ifchannel_delete_all(ifp);
		gm_group_delete(ifp);

		/*
		  pim_if_addr_del_all() suffices for shutting down IGMP,
		  but not for shutting down PIM
		*/
		pim_if_addr_del_all(ifp);

		/*
		  pim_sock_delete() closes the socket, stops read and timer
		  threads,
		  and kills all neighbors.
		*/
		if (ifp->info) {
			pim_sock_delete(ifp, "link down");
		}
	}

	if (ifp->info) {
		pim_if_del_vif(ifp);
		pim_ifstat_reset(ifp);
	}

#if PIM_IPV == 4
	pim_autorp_rm_ifp(ifp);
#endif

	pim_cand_addrs_changed();
	return 0;
}

static int pim_ifp_destroy(struct interface *ifp)
{
	if (PIM_DEBUG_ZEBRA) {
		zlog_debug(
			"%s: %s index %d vrf %s(%u) flags %ld metric %d mtu %d operative %d",
			__func__, ifp->name, ifp->ifindex, ifp->vrf->name,
			ifp->vrf->vrf_id, (long)ifp->flags, ifp->metric,
			ifp->mtu, if_is_operative(ifp));
	}

	if (ifp->info)
		pim_upstream_rpf_interface_del(ifp);

	if (!if_is_operative(ifp))
		pim_if_addr_del_all(ifp);

#if PIM_IPV == 4
	struct pim_instance *pim;

	pim = ifp->vrf->info;
	if (pim && pim->vxlan.term_if == ifp)
		pim_vxlan_del_term_dev(pim);
#endif

	return 0;
}

static int pim_if_new_hook(struct interface *ifp)
{
	return 0;
}

static int pim_if_delete_hook(struct interface *ifp)
{
	if (ifp->info)
		pim_if_delete(ifp);

	return 0;
}

void pim_iface_init(void)
{
	hook_register_prio(if_add, 0, pim_if_new_hook);
	hook_register_prio(if_del, 0, pim_if_delete_hook);

	hook_register_prio(if_real, 0, pim_ifp_create);
	hook_register_prio(if_up, 0, pim_ifp_up);
	hook_register_prio(if_down, 0, pim_ifp_down);
	hook_register_prio(if_unreal, 0, pim_ifp_destroy);
}

static void pim_if_membership_clear(struct interface *ifp)
{
	struct pim_interface *pim_ifp;

	pim_ifp = ifp->info;
	assert(pim_ifp);

	if (pim_ifp->pim_enable && pim_ifp->gm_enable)
		return;

	pim_ifchannel_membership_clear(ifp);
}

void pim_pim_interface_delete(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;

	if (!pim_ifp)
		return;

	pim_ifp->pim_enable = false;

	pim_upstream_rpf_interface_del(ifp);

#if PIM_IPV == 4
	pim_autorp_rm_ifp(ifp);
#endif

	pim_if_membership_clear(ifp);

	/*
	 * pim_sock_delete() removes all neighbors from
	 * pim_ifp->pim_neighbor_list.
	 */
	pim_sock_delete(ifp, "pim unconfigured on interface");
	pim_nht_upstream_if_update(pim_ifp->pim, ifp);

	if (!pim_ifp->gm_enable) {
		pim_if_addr_del_all(ifp);
		pim_if_delete(ifp);
	}

	/* RPF proxy mode only joins toward a source over a PIM interface */
	tib_sg_proxy_rpf_if_changed(ifp);
}

void pim_gm_interface_delete(struct interface *ifp)
{
	struct pim_interface *pim_ifp = ifp->info;
	struct pim_instance *pim;
	bool was_proxy;

	if (!pim_ifp)
		return;

	pim = pim_ifp->pim;
	was_proxy = pim_if_is_gm_proxy(ifp);

	/* Without IGMP/MLD this is no longer a proxy interface. */
	if (was_proxy)
		pim_if_gm_proxy_finis(pim, ifp);

	pim_ifp->gm_enable = false;

	pim_if_membership_clear(ifp);

#if PIM_IPV == 4
	igmp_sock_delete_all(ifp);
#else
	gm_ifp_teardown(ifp);
#endif

	if (!pim_ifp->pim_enable)
		pim_if_delete(ifp);

	/* RPF over ifp may have relied on the proxy neighbor waiver. */
	if (was_proxy)
		pim_nht_upstream_if_update(pim, ifp);

	/* Without IGMP/MLD, ifp no longer carries RPF proxy joins */
	tib_sg_proxy_rpf_if_changed(ifp);
}


const char *pim_mod_str(enum pim_iface_mode mode)
{
	switch (mode) {
	case PIM_MODE_SPARSE:
		return "SPARSE";
	case PIM_MODE_DENSE:
		return "DENSE";
	case PIM_MODE_SPARSE_DENSE:
		return "SPARSE_DENSE";
	case PIM_MODE_SSM:
		return "SSM";
	}

	return "";
}

void pim_vrf_shutdown(struct pim_instance *pim, bool shutdown)
{
	struct interface *ifp;

	if (shutdown == pim->shutdown)
		return;

	pim->shutdown = shutdown;

	if (PIM_DEBUG_ZEBRA) {
		if (shutdown)
			zlog_debug("%s: entering admin shutdown on vrf %s", __func__,
				   VRF_LOGNAME(pim->vrf));
		else
			zlog_debug("%s: leaving admin shutdown on vrf %s", __func__,
				   VRF_LOGNAME(pim->vrf));
	}

	FOR_ALL_INTERFACES (pim->vrf, ifp) {
		struct pim_interface *pim_ifp = ifp->info;

		if (pim_ifp == NULL)
			continue;
		if (pim->regiface == ifp)
			/* pimreg stays up, too much breakage otherwise */
			continue;

		if (shutdown)
			pim_ifp_down(ifp);
		else
			pim_ifp_up(ifp);
	}
}
