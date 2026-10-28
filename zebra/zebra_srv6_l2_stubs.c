// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * SRv6 L2 EVPN/VPWS - zebra stub translation unit.
 *
 * Compiled ONLY when the feature is disabled (--disable-srv6-l2evpn, the
 * default), in place of zebra_sr6.c / zebra_srv6_l2evpn.c / zebra_srv6_vpws.c.
 * It provides no-op definitions of every entry point those modules export and
 * that always-compiled zebra code references, so zebra links without the
 * out-of-tree sr6 kernel UAPI.  None of these are ever reached at runtime when
 * the feature is off: every EVI keeps dp_ops == &zevpn_dp_ops_vxlan, and the
 * dispatch guard `dp_ops != &zevpn_dp_ops_vxlan` is always false, so the
 * dummy ops tables below only need to exist as distinct symbols.
 *
 * Copyright (c) 2026 Aviz Networks
 */
#include <zebra.h>

#include "lib/if.h"
#include "lib/vty.h"
#include "lib/srv6.h"

#include "zebra/zebra_srv6_l2evpn.h"
#include "zebra/zebra_sr6.h"
#include "zebra/zebra_srv6_vpws.h"

/* QOBJ type referenced by the (always-compiled) EVI CLI in zebra_srv6_vty.c. */
DEFINE_QOBJ_TYPE(zebra_srv6_evi);

/* Dummy backend ops tables: only their addresses are used (pointer compares in
 * zebra_evpn.c / zebra_evpn_mac.c / zebra_vxlan.c); the methods are never
 * dispatched while the feature is off.
 */
const struct zevpn_dp_ops zevpn_dp_ops_vxlan = {
	.name = "vxlan",
};
const struct zevpn_dp_ops zevpn_dp_ops_srv6 = {
	.name = "srv6",
};

void zebra_sr6_set_encap_mode(enum zebra_sr6_encap_mode mode)
{
}

enum zebra_sr6_encap_mode zebra_sr6_get_encap_mode(void)
{
	return 0;
}

const char *zebra_sr6_encap_mode2str(enum zebra_sr6_encap_mode mode)
{
	return "";
}

void zebra_sr6_set_encap_mode_resolver(uint8_t (*fn)(ifindex_t bridge_ifindex))
{
}

void zebra_sr6_set_bridge_realize_hook(void (*fn)(ifindex_t bridge_ifindex))
{
}

void zebra_sr6_set_mtu_apply_hook(void (*fn)(uint32_t apply))
{
}

uint8_t zebra_sr6_kernel_encap_mode(ifindex_t ifindex, uint8_t fallback)
{
	return 0;
}

void zebra_sr6_reprogram_on_bridge(ifindex_t bridge_ifindex)
{
}

ifindex_t zebra_sr6_discover_on_bridge(ifindex_t bridge_ifindex, bool is_bum, char *namebuf)
{
	return 0;
}

void zebra_sr6_set_mtu(uint32_t mtu)
{
}

uint32_t zebra_sr6_get_mtu(void)
{
	return 0;
}

void zebra_sr6_init(void)
{
}

void zebra_sr6_if_add(struct interface *ifp)
{
}

void zebra_sr6_if_del(struct interface *ifp)
{
}

void zebra_sr6_terminate(void)
{
}

struct zebra_sr6 *zebra_sr6_get_or_create(const struct in6_addr *sid, ifindex_t bridge_ifindex,
					  bool is_bum, vlanid_t vid)
{
	return NULL;
}

struct zebra_sr6 *zebra_sr6_get_or_create_local_decap(const struct in6_addr *sid,
						      ifindex_t bridge_ifindex, vlanid_t vid)
{
	return NULL;
}

void zebra_sr6_release(const struct in6_addr *sid, ifindex_t bridge_ifindex, bool is_bum)
{
}

struct zebra_sr6 *zebra_sr6_update_sid(const struct in6_addr *old_sid,
				       const struct in6_addr *new_sid, ifindex_t bridge_ifindex,
				       bool is_bum)
{
	return NULL;
}

struct zebra_sr6 *zebra_sr6_lookup(const struct in6_addr *sid, ifindex_t bridge_ifindex,
				   bool is_bum)
{
	return NULL;
}

void zebra_sr6_walk(void (*cb)(struct zebra_sr6 *sr6, void *arg), void *arg)
{
}

struct zebra_sr6 *zebra_sr6_find_on_bridge(ifindex_t bridge_ifindex, bool is_bum)
{
	return NULL;
}

void zebra_sr6_release_all_on_bridge(ifindex_t bridge_ifindex)
{
}

void zebra_sr6_bind_vlan_on_bridge(ifindex_t bridge_ifindex, vlanid_t vid)
{
}

void zebra_srv6_l2evpn_init(void)
{
}

void zebra_srv6_l2evpn_terminate(void)
{
}

struct zebra_srv6_evi *zebra_srv6_evi_lookup(vni_t vni)
{
	return NULL;
}

struct zebra_srv6_evi *zebra_srv6_evi_get_or_create(vni_t vni)
{
	return NULL;
}

void zebra_srv6_evi_del(struct zebra_srv6_evi *evi)
{
}

struct zebra_srv6_evi_bd *zebra_srv6_evi_vlan_add(struct zebra_srv6_evi *evi, vlanid_t vid)
{
	return NULL;
}

int zebra_srv6_evi_vlan_del(struct zebra_srv6_evi *evi, vlanid_t vid)
{
	return 0;
}

struct zebra_srv6_evi_bd *zebra_srv6_evi_vlan_find(struct zebra_srv6_evi *evi, vlanid_t vid)
{
	return NULL;
}

void zebra_srv6_evi_set_locator(struct zebra_srv6_evi *evi, const char *locator)
{
}

void zebra_srv6_evi_set_bridge(struct zebra_srv6_evi *evi, const char *bridge_name,
			       struct interface *bridge_if)
{
}

void zebra_srv6_evi_set_vrf(struct zebra_srv6_evi *evi, vrf_id_t vrf_id)
{
}

void zebra_srv6_l2evpn_bridge_resolve(struct interface *ifp)
{
}

void zebra_srv6_l2evpn_bridge_unresolve(struct interface *ifp)
{
}

int zebra_srv6_evi_set_service(struct zebra_srv6_evi *evi, enum zevpn_l2_service svc)
{
	return 0;
}

void zebra_srv6_evi_realize(struct zebra_srv6_evi *evi)
{
}

void zebra_srv6_l2evpn_realize_on_bridge(ifindex_t bridge_ifindex)
{
}

void zebra_srv6_evi_remote_bum(struct zebra_evpn *zevpn, struct ipaddr *vtep_ip,
			       const struct in6_addr *bum_sid)
{
}

void zebra_srv6_l2evpn_replay(void)
{
}

void zebra_srv6_evi_on_locator_update(const char *locname)
{
}

void zebra_srv6_evi_on_locator_delete(const char *locname)
{
}

vni_t zebra_srv6_evi_vni_by_bridge_vlan(const struct interface *br_if, vlanid_t vid)
{
	return 0;
}

struct zebra_srv6_evi *zebra_srv6_evi_find_by_bridge(const struct interface *br_if)
{
	return NULL;
}

void zebra_srv6_evi_set_encap_mode(struct zebra_srv6_evi *evi, uint8_t mode)
{
}

uint8_t zebra_srv6_evi_encap_mode_by_bridge(ifindex_t bridge_ifindex)
{
	return 0;
}

const char *zevpn_l2_service2str(enum zevpn_l2_service svc)
{
	return "";
}

int zevpn_l2_service_str2enum(const char *s, enum zevpn_l2_service *out)
{
	return 0;
}

int zebra_srv6_l2evpn_config_write(struct vty *vty)
{
	return 0;
}

int zebra_srv6_vpws_local_add(const struct zapi_vpws_local *api)
{
	return 0;
}

int zebra_srv6_vpws_local_del(const char *instance_name)
{
	return 0;
}

int zebra_srv6_vpws_remote_add(const struct zapi_vpws_remote *api)
{
	return 0;
}

int zebra_srv6_vpws_remote_del(const char *instance_name)
{
	return 0;
}

void zebra_srv6_vpws_init(void)
{
}

void zebra_srv6_vpws_fini(void)
{
}

void zebra_srv6_vpws_if_add(struct interface *ifp)
{
}

void zebra_srv6_vpws_if_del(struct interface *ifp)
{
}

void zebra_srv6_vpws_walk_encap(void (*cb)(const struct in6_addr *peer_sid, ifindex_t sr6_ifindex,
					   void *arg),
				void *arg)
{
}

void zebra_srv6_vpws_apply_mtu(uint32_t mtu)
{
}
