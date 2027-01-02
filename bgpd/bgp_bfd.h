// SPDX-License-Identifier: GPL-2.0-or-later
/**
 * bgp_bfd.h: BGP BFD definitions and structures
 *
 * @copyright Copyright (C) 2015 Cumulus Networks, Inc.
 */

#ifndef _QUAGGA_BGP_BFD_H
#define _QUAGGA_BGP_BFD_H

/*
 * A neighbor on an IPv6 link-local address is on the link, and so is an
 * interface neighbor as long as no IPv4 address is derived for it. It is not a
 * multihop neighbor, whatever TTL its peer-group's ebgp-multihop or
 * ttl-security gave it: a multihop BFD session to a link-local address cannot
 * come up.
 */
static inline bool peer_is_link_local(const struct peer *peer)
{
	const union sockunion *su = &peer->connection->su;

	if (su->sa.sa_family == AF_INET6)
		return IN6_IS_ADDR_LINKLOCAL(&su->sin6.sin6_addr);

	return peer->conf_if && su->sa.sa_family != AF_INET;
}

#define PEER_IS_MULTIHOP(peer)                                                                    \
	((((peer)->sort == BGP_PEER_IBGP) && !(peer)->shared_network) ||                          \
	 (is_ebgp_multihop_configured((peer)) && !peer_is_link_local((peer))))

extern void bgp_bfd_init(struct event_loop *tm);

extern void bgp_bfd_peer_config_write(struct vty *vty, struct peer *peer, const char *addr);

/**
 * Show BFD information helper.
 *
 * \param vty the VTY pointer.
 * \param peer the BGP configuration pointer.
 * \param use_json unused.
 * \param json_neigh JSON object when called as JSON command.
 */
extern void bgp_bfd_show_info(struct vty *vty, struct peer *peer, json_object *json_neigh);

/**
 * When called on a group it applies configuration to all peers in that group,
 * otherwise just applies the configuration to a single peer.
 *
 * This function should be called when configuration changes either on group
 * or peer.
 *
 * \param p the BGP peer pointer.
 * \param pg the BGP group to copy configuration from (it is usually
 *           `p->group` exception when copying new group configuration
 *           see `peer_group2peer_config_copy` function case).
 */
extern void bgp_peer_config_apply(struct peer *p, struct peer_group *pg);

/**
 * Allocates and configure BFD session for peer. If it is already configured,
 * then it does nothing.
 *
 * Always call `bgp_peer_config_apply` afterwards if you need the changes
 * immediately applied.
 */
extern void bgp_peer_configure_bfd(struct peer *p, bool manual);

/**
 * Removes BFD configuration from either peer or peer group.
 */
extern void bgp_peer_remove_bfd_config(struct peer *p);

/**
 * Special function to handle the case of changing source address. This
 * happens when the peer/group is configured with `neighbor X update-source Y`.
 */
extern void bgp_peer_bfd_update_source(struct peer *p);

/**
 * Keep an accepted connection in Active while `bfd strict` is configured and
 * BFD is not up yet. Arms the strict mode hold timer.
 */
extern bool bgp_bfd_strict_hold_start(struct peer *p);

/**
 * Let a held connection proceed.
 */
extern void bgp_bfd_strict_hold_release(struct peer *p);

#endif /* _QUAGGA_BGP_BFD_H */
