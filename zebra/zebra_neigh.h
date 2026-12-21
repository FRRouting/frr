// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra neighbor table management
 *
 * Copyright (C) 2021 Nvidia
 * Anuradha Karuppiah
 */

#ifndef _ZEBRA_NEIGH_H
#define _ZEBRA_NEIGH_H

#include "lib/typesafe.h"
#include "lib/ipaddr.h"
#include "lib/prefix.h"
#include "lib/ns.h"
#include "lib/if.h"

struct zebra_pbr_rule;
struct zebra_dplane_ctx;

#define zneigh_info zrouter.neigh_info

struct zebra_neigh_ent {
	ns_id_t ns_id;
	ifindex_t ifindex;
	struct ipaddr ip;

	struct ethaddr mac;

	/* State as received from the kernel */
	uint16_t neigh_state;

	uint32_t flags;
#define ZEBRA_NEIGH_ENT_ACTIVE (1 << 0) /* can be used for traffic */
#define ZEBRA_NEIGH_ENT_ROUTER	(1 << 1) /* kernel NTF_ROUTER was set */
#define ZEBRA_NEIGH_ENT_L2_PEER (1 << 2) /* learned only through L2 sync */

	/* memory used for adding the neigt entry to zneigh_info->es_rb_tree */
	RB_ENTRY(zebra_neigh_ent) rb_node;

	/* list of pbr rules associated with this neigh */
	struct list *pbr_rule_list;
};
RB_HEAD(zebra_neigh_rb_head, zebra_neigh_ent);
RB_PROTOTYPE(zebra_neigh_rb_head, zebra_neigh_ent, rb_node, zebra_es_rb_cmp);

struct zebra_neigh_info {
	/* RB tree of neighbor entries  */
	struct zebra_neigh_rb_head neigh_rb_tree;
};


/****************************************************************************/
extern bool zebra_neigh_add(ns_id_t ns_id, struct interface *ifp, struct ipaddr *ip,
			    struct ethaddr *mac, uint16_t ndm_state, bool is_router, bool l2_peer,
			    bool *became_usable);
extern uint16_t zebra_neigh_mac_state(ns_id_t ns_id, ifindex_t ifindex, const struct ipaddr *ip,
				      const struct ethaddr *mac);
extern void zebra_neigh_del(ns_id_t ns_id, struct interface *ifp, struct ipaddr *ip);
extern void zebra_neigh_del_all(struct interface *ifp);
extern void zebra_neigh_l3_replay(void);
extern void zebra_neigh_l3_replay_ifp(struct interface *ifp);
extern void zebra_neigh_l3_mark_l2_peer(struct interface *ifp, struct ipaddr *ip,
					const struct ethaddr *mac);
extern void zebra_neigh_show(struct vty *vty, enum ipaddr_type_t afi, bool use_json);
extern void zebra_neigh_init(void);
extern void zebra_neigh_terminate(void);
extern void zebra_neigh_deref(struct zebra_pbr_rule *rule);
extern void zebra_neigh_ref(ns_id_t ns_id, int ifindex, struct ipaddr *ip,
			    struct zebra_pbr_rule *rule);
void zebra_neigh_dplane_update(struct zebra_dplane_ctx *ctx);
#endif /* _ZEBRA_NEIGH_H */
