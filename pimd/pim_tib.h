// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * TIB (Tree Information Base) - just PIM <> IGMP/MLD glue for now
 * Copyright (C) 2022  David Lamparter for NetDEF, Inc.
 */

#ifndef _FRR_PIM_GLUE_H
#define _FRR_PIM_GLUE_H

#include "if.h"
#include "typesafe.h"
#include "pim_addr.h"

struct pim_instance;
struct channel_oil;

PREDECL_RBTREE_UNIQ(gm_proxy_rpf);

/*
 * RPF proxy mode: per-(S,G) proxy state.  The proxy join for sg is placed
 * only on the proxy interface that is the RPF interface toward sg.src.
 */
struct gm_proxy_rpf {
	struct gm_proxy_rpf_item item;

	pim_sgaddr sg;

	/*
	 * Proxy interface currently carrying the join, NULL if none.  Kept as
	 * the interface itself, not its ifindex, so that the join is still
	 * found and released after the kernel interface goes away and comes
	 * back.  pim_if_delete() drops an interface from every entry.
	 */
	struct interface *proxy_ifp;

	/* Downstream interfaces with GM interest in sg */
	struct interface **ds_ifp;
	unsigned int ds_count;
	unsigned int ds_alloc;
};

extern bool tib_sg_gm_join(struct pim_instance *pim, pim_sgaddr sg,
			   struct interface *oif, struct channel_oil **oilp);
extern void tib_sg_gm_prune(struct pim_instance *pim, pim_sgaddr sg,
			    struct interface *oif, struct channel_oil **oilp);
extern void tib_sg_proxy_join_prune_check(struct pim_instance *pim,
					  pim_sgaddr sg, struct interface *oif,
					  bool join);
/*
 * Invoke cb for each non-proxy interface with GM interest in sg that
 * proxy_ifp's proxy route-map would accept. skip_ifp is excluded (may be NULL).
 */
extern void tib_sg_downstream_ifaces_foreach(struct pim_instance *pim, pim_sgaddr sg,
					     struct interface *proxy_ifp,
					     struct interface *skip_ifp,
					     void (*cb)(struct interface *ifp, void *arg),
					     void *arg);

struct interface;

/* Does ifp have IGMP/MLD membership, a static group or a local join for sg? */
extern bool tib_sg_ifp_has_downstream_interest(struct interface *ifp, pim_sgaddr sg);

/*
 * Recompute proxy joins on proxy_ifp from current downstream interest and
 * its proxy route-map. Used when the route-map is attached, detached, or
 * its contents change, which is not a membership event.
 */
extern void tib_sg_proxy_filter_reeval(struct pim_instance *pim, struct interface *proxy_ifp);

/*
 * Route-map rmap_name changed: re-evaluate every proxy interface that has a
 * proxy route-map, after a short delay, since rmap_name may be called from
 * any of them.
 */
extern void pim_gm_proxy_filter_update(const char *rmap_name);
extern void pim_gm_proxy_filter_terminate(void);

/* True when sg is handled by RPF proxy mode (enabled, and sg is an (S,G)) */
extern bool tib_sg_proxy_rpf_applies(struct pim_instance *pim, pim_sgaddr sg);
/* Switch RPF proxy mode on/off, rebuilding proxy joins on all proxy ifaces */
extern void tib_sg_proxy_rpf_set(struct pim_instance *pim, bool enable);
/* Re-evaluate the proxy interface of every (S,G) with source src */
extern void tib_sg_proxy_rpf_nht_update(struct pim_instance *pim, pim_addr src);
/* Re-evaluate the proxy interface of every (S,G) */
extern void tib_sg_proxy_rpf_update_all(struct pim_instance *pim);
/* ifp gained or lost PIM or IGMP/MLD: re-evaluate */
extern void tib_sg_proxy_rpf_if_changed(struct interface *ifp);
/* ifp stops being a proxy interface: it no longer carries RPF proxy joins */
extern void tib_sg_proxy_rpf_proxy_if_down(struct pim_instance *pim, struct interface *ifp);
/* ifp was removed from pim: drop it from all RPF proxy state */
extern void tib_sg_proxy_rpf_if_del(struct interface *ifp);
extern void tib_sg_proxy_rpf_init(struct pim_instance *pim);
extern void tib_sg_proxy_rpf_fini(struct pim_instance *pim);

#endif /* _FRR_PIM_GLUE_H */
