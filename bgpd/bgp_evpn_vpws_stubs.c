// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * SRv6 L2 EVPN VPWS - bgpd stub translation unit.
 *
 * Compiled ONLY when the feature is disabled (--disable-srv6-l2evpn, the
 * default), in place of bgp_evpn_vpws.c / bgp_evpn_vpws_vty.c.  Provides no-op
 * definitions of the VPWS entry points that always-compiled bgpd code
 * references, so bgpd links without the SRv6 L2 EVPN dataplane.
 *
 * Copyright (c) 2026 Aviz Networks
 */
#include <zebra.h>

#include "lib/prefix.h"
#include "lib/if.h"
#include "lib/srv6.h"
#include "lib/mpls.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn_vpws.h"

int bgp_evpn_vpws_init(struct bgp *bgp)
{
	return 0;
}

void bgp_evpn_vpws_finish(struct bgp *bgp)
{
}

struct bgp_evpn_vpws *bgp_evpn_vpws_find(struct bgp *bgp, const char *name)
{
	return NULL;
}

struct bgp_evpn_vpws *bgp_evpn_vpws_find_by_target(struct bgp *bgp, uint32_t evi, uint32_t eth_tag)
{
	return NULL;
}

struct bgp_evpn_vpws *bgp_evpn_vpws_create(struct bgp *bgp, const char *name)
{
	return NULL;
}

void bgp_evpn_vpws_delete(struct bgp_evpn_vpws *vpws)
{
}

int bgp_evpn_vpws_set_ac_ids(struct bgp_evpn_vpws *vpws, uint32_t source, uint32_t target)
{
	return 0;
}

int bgp_evpn_vpws_set_evi(struct bgp_evpn_vpws *vpws, uint32_t evi)
{
	return 0;
}

int bgp_evpn_vpws_set_rd(struct bgp_evpn_vpws *vpws, const struct prefix_rd *prd)
{
	return 0;
}

int bgp_evpn_vpws_set_rt(struct bgp_evpn_vpws *vpws, struct ecommunity *rt, int direction)
{
	return 0;
}

int bgp_evpn_vpws_clear_rt(struct bgp_evpn_vpws *vpws, int direction)
{
	return 0;
}

int bgp_evpn_vpws_originate(struct bgp_evpn_vpws *vpws)
{
	return 0;
}

void bgp_evpn_vpws_withdraw(struct bgp_evpn_vpws *vpws)
{
}

void bgp_evpn_vpws_reorigin_all(struct bgp *bgp)
{
}

void bgp_evpn_vpws_peer_established(struct bgp *bgp)
{
}

void bgp_evpn_vpws_peer_sid(const struct bgp_attr_srv6_service *svc, mpls_label_t label,
			    struct in6_addr *sid)
{
}

void bgp_evpn_vpws_handle_remote_ead(struct bgp *bgp, const struct prefix_evpn *p,
				     const struct bgp_attr_srv6_service *svc, struct attr *attr,
				     struct peer *peer, mpls_label_t label)
{
}

void bgp_evpn_vpws_reconcile_remote_ead(struct bgp *bgp, struct bgp_dest *dest,
					const struct prefix_evpn *p,
					struct bgp_path_info *exclude_pi)
{
}

void bgp_evpn_vpws_vty_init(void)
{
}

void bgp_evpn_vpws_config_write_all(struct vty *vty, struct bgp *bgp)
{
}

int bgp_evpn_vpws_set_interface(struct bgp_evpn_vpws *vpws, const char *ifname, bool sid_auto,
				const char *bridge_ifname)
{
	return 0;
}

int bgp_evpn_vpws_clear_interface(struct bgp_evpn_vpws *vpws)
{
	return 0;
}

int bgp_evpn_vpws_set_locator(struct bgp_evpn_vpws *vpws, const char *locname)
{
	return 0;
}

void bgp_evpn_vpws_set_l2_encap_mode(struct bgp_evpn_vpws *vpws, uint8_t mode)
{
}

bool bgp_evpn_vpws_handle_sid_notify(struct bgp *bgp, ifindex_t oif, uint32_t evi,
				     uint16_t behavior, const struct in6_addr *sid_addr,
				     const struct srv6_locator *locator, bool allocated)
{
	return false;
}

void bgp_evpn_vpws_on_locator_update(struct bgp *bgp, const char *locname)
{
}

void bgp_evpn_vpws_request_missing_sids(struct bgp *bgp)
{
}

void bgp_evpn_vpws_on_interface_up(struct bgp *bgp, struct interface *ifp)
{
}

void bgp_evpn_vpws_on_interface_down(struct bgp *bgp, struct interface *ifp)
{
}
