// SPDX-License-Identifier: GPL-2.0-or-later
/* Route map function.
 * Copyright (C) 1998 Kunihiro Ishiguro
 */

#ifndef _LDP_L2VPN_H
#define _LDP_L2VPN_H

#ifdef __cplusplus
extern "C" {
#endif

extern const struct frr_yang_module_info frr_ldp_l2vpn;
extern const struct frr_yang_module_info frr_ldp_l2vpn_cli_info;

struct vty;
struct lyd_node;

extern void ldp_l2vpn_cli_init(void);
extern void l2vpn_instance_show(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
extern void l2vpn_instance_show_end(struct vty *vty, const struct lyd_node *dnode);
extern void l2vpn_instance_member_interface_show(struct vty *vty, const struct lyd_node *dnode,
						 bool show_defaults);
extern void l2vpn_instance_member_pseudowire_show(struct vty *vty, const struct lyd_node *dnode,
						  bool show_defaults);
extern void l2vpn_instance_member_pseudowire_show_end(struct vty *vty,
						      const struct lyd_node *dnode);
extern void ldp_l2vpn_init(void);

#ifdef __cplusplus
}
#endif

#endif /* _LDP_L2VPN_H */
