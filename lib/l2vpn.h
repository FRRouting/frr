// SPDX-License-Identifier: GPL-2.0-or-later
/* Route map function.
 * Copyright (C) 1998 Kunihiro Ishiguro
 */

#ifndef _L2VPN_H
#define _L2VPN_H

#ifdef __cplusplus
extern "C" {
#endif

#include "lib/zebra.h"
#include "openbsd-tree.h"
#include "lib/if.h"
#include "lib/pw.h"
#include "lib/qobj.h"
#include "lib/nexthop.h"

/* clang-format off */

#define        DEFAULT_L2VPN_MTU       1500
#define        MIN_L2VPN_MTU           512
#define        MAX_L2VPN_MTU           0xffff

#define DEFAULT_PW_TYPE PW_TYPE_ETHERNET

struct l2vpn_if {
	RB_ENTRY(l2vpn_if)	 entry;
	struct l2vpn		*l2vpn;
	char ifname[IFNAMSIZ];
	ifindex_t		 ifindex;
	int			 operative;
	uint8_t			 mac[ETH_ALEN];

	QOBJ_FIELDS;
};
RB_HEAD(l2vpn_if_head, l2vpn_if);
RB_PROTOTYPE(l2vpn_if_head, l2vpn_if, entry, l2vpn_if_compare);
DECLARE_QOBJ_TYPE(l2vpn_if);

struct l2vpn_pw {
	RB_ENTRY(l2vpn_pw)	 entry;
	struct l2vpn		*l2vpn;
	struct in_addr		 lsr_id;
	int			 af;
	union g_addr addr;
	uint32_t		 pwid;
	char ifname[IFNAMSIZ];
	ifindex_t		 ifindex;
	bool			 enabled;
	uint32_t		 remote_group;
	uint16_t		 remote_mtu;
	uint32_t		 local_status;
	uint32_t		 remote_status;

	/* PW flags */
#define F_PW_STATUSTLV_CONF     (1 << 0) /* status tlv configured */
#define F_PW_STATUSTLV          (1 << 1) /* status tlv negotiated */
#define F_PW_CWORD_CONF         (1 << 2) /* control word configured */
#define F_PW_CWORD              (1 << 3) /* control word negotiated */
#define F_PW_STATIC_NBR_ADDR    (1 << 4) /* static neighbor address configured */
#define F_PW_SEND_REMOTE        (1 << 5) /* send pw message to remote */
	uint8_t			 flags;

	/* PW reason code */
#define F_PW_NO_ERR             (1 << 0) /* no error reported */
#define F_PW_LOCAL_NOT_FWD      (1 << 1) /* locally can't forward over PW */
#define F_PW_REMOTE_NOT_FWD     (1 << 2) /* remote end of PW reported fwd error*/
#define F_PW_NO_REMOTE_LABEL    (1 << 3) /* have not recvd label from peer */
#define F_PW_MTU_MISMATCH       (1 << 4) /* mtu mismatch between peers */
	uint8_t			 reason;

	QOBJ_FIELDS;
};
RB_HEAD(l2vpn_pw_head, l2vpn_pw);
RB_PROTOTYPE(l2vpn_pw_head, l2vpn_pw, entry, l2vpn_pw_compare);
DECLARE_QOBJ_TYPE(l2vpn_pw);



struct l2vpn {
	RB_ENTRY(l2vpn)		 entry;
	char			 name[L2VPN_NAME_LEN];
	int			 type;
	int			 pw_type;
	int			 mtu;
	char br_ifname[IFNAMSIZ];
	ifindex_t		 br_ifindex;
	struct l2vpn_if_head	 if_tree;
	struct l2vpn_pw_head	 pw_tree;
	struct l2vpn_pw_head	 pw_inactive_tree;

	QOBJ_FIELDS;
};
RB_HEAD(l2vpn_head, l2vpn);
RB_PROTOTYPE(l2vpn_head, l2vpn, entry, l2vpn_compare);
DECLARE_QOBJ_TYPE(l2vpn);
#define L2VPN_TYPE_VPWS		1
#define L2VPN_TYPE_VPLS		2

/* clang-format on */

extern const struct frr_yang_module_info frr_l2vpn;
extern const struct frr_yang_module_info frr_l2vpn_cli_info;

struct vty;
struct lyd_node;

extern void l2vpn_cli_init(void);
extern void l2vpn_instance_show(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
extern void l2vpn_instance_show_end(struct vty *vty, const struct lyd_node *dnode);
extern void l2vpn_instance_member_interface_show(struct vty *vty, const struct lyd_node *dnode,
						 bool show_defaults);
extern void l2vpn_instance_member_pseudowire_show(struct vty *vty, const struct lyd_node *dnode,
						  bool show_defaults);
extern void l2vpn_instance_member_pseudowire_show_end(struct vty *vty,
						      const struct lyd_node *dnode);
extern void l2vpn_init(void);

struct l2vpn *l2vpn_new(const char *name);
struct l2vpn *l2vpn_find(struct l2vpn_head *l2vpn_tree, const char *name);
void l2vpn_del(struct l2vpn *l2vpn);
void l2vpn_terminate(void);

struct l2vpn_if *l2vpn_if_new(struct l2vpn *l2vpn, const char *ifname);
struct l2vpn_if *l2vpn_if_find(struct l2vpn *l2vpn, const char *ifname);
void l2vpn_if_del(struct l2vpn_if *lif);

struct l2vpn_pw *l2vpn_pw_new(struct l2vpn *l2vpn, const char *ifname);
struct l2vpn_pw *l2vpn_pw_find(struct l2vpn *l2vpn, const char *ifname);
void l2vpn_pw_del(struct l2vpn_pw *pw);
struct l2vpn_pw *l2vpn_pw_find_active(struct l2vpn *l2vpn, const char *ifname);
struct l2vpn_pw *l2vpn_pw_find_inactive(struct l2vpn *l2vpn, const char *ifname);

struct l2vpn_lib_register {
	void (*add_hook)(const char *name);
	void (*del_hook)(const char *name);
	void (*event_hook)(struct l2vpn_pw *l2vpn_pw);
	bool (*iface_ok_for_l2vpn)(const char *ifname);
};

extern struct l2vpn_lib_register l2vpn_lib_master;
extern struct l2vpn_head l2vpn_tree_config;

int l2vpn_iface_is_configured(const char *ifname);

void l2vpn_register_hook(void (*func_add)(const char *), void (*func_del)(const char *),
			 void (*func_event)(struct l2vpn_pw *),
			 bool (*func_iface_ok_for_l2vpn)(const char *));

#ifdef __cplusplus
}
#endif

#endif /* _L2VPN_H */
