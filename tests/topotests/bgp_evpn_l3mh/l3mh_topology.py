#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# l3mh_topology.py
#
# Copyright (c) 2026 by
# Cisco Systems, Inc.
# Patrice Brissette
#
# EVPN L3 multihoming -- RT-2 without L2VNI, pure-L3 ARP/ND neighbor sync.
#
#
# The base-convergence tests below pass against the current code; the pure-L3
# RT-2 acceptance tests are enabled as the feature lands (origination, ES-peer
# neighbor sync, and the non-peer type-5-route / no-sync-neighbor checks now
# pass).
#

"""
EVPN L3 multihoming (RT-2 without L2VNI) -- reference topology

    +--------+        +--------+
    | spine1 |        | spine2 |      full leaf-spine mesh (eBGP)
    +--------+        +--------+
       |    \\        /     |
       |     \\      /      |
    +-------+ +-------+ +-------+
    | leaf1 | | leaf2 | | leaf3 |     VTEPs, L3VNI per VRF, NO L2VNI
    +-------+ +-------+ +-------+
        \\       /          |
         \\ ESI /           |          host1 dual-homed to leaf1+leaf2
        +-------+       +-------+       host2 single-homed to leaf3
        | host1 |       | host2 |
        +-------+       +-------+

Dataplane model: FRR drives the Linux kernel in *VLAN-aware* bridge mode (a
single VLAN-filtering bridge carrying multiple VLANs). Each VLAN is a broadcast
domain; the per-VLAN SVI (vlanNNN) provides the VLAN id that becomes the RT-2
Ethernet Tag (ETAG) used to select the destination BD/SVI on receive:

  * VLAN 4000 : the L3VNI broadcast domain. SVI vlan4000 (dummy, no host IP) in
                vrf1; realized as a per-VNI VXLAN device vni4000 (id 4000)
                enslaved to the VLAN-aware bridge.
  * VLAN 100  : host1's access broadcast domain on the MH pair (leaf1/leaf2).
                SVI vlan100 holds the anycast gateway in vrf1 and is NOT mapped
                to any VNI -> NO L2VNI. leaf3 uses its own access BD VLAN 200
                (SVI vlan200, a different subnet) for the single-homed host2, so
                host2 -> host1 is inter-subnet routed over the L3VNI.

VLAN 100 having an SVI but no VNI mapping is the "acc_bd->zevpn == NULL"
precondition the feature under test targets. Because the bridge is VLAN-aware,
the access BD carries a real vid (100), which the feature emits as the RT-2 ETAG
so a receiving leaf knows which SVI to install the synced neighbor on.
"""

import os
import sys
import json
import re
import platform
import contextlib
import subprocess
from functools import partial

import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import linux, topotest
from lib.l3mh_netlink import observe_fdb_delete
from lib.evpn import (
    evpn_add_access_vxlan,
    evpn_attach_access_vxlan,
    evpn_forwarding_barrier,
    evpn_kernel_link_error,
    evpn_link_mac,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger


#####################################################
##
##   Topology
##
#####################################################

# VTEP loopback / router-id addresses.
LEAF_LO = {
    "leaf1": "10.0.0.11",
    "leaf2": "10.0.0.12",
    "leaf3": "10.0.0.13",
    "leaf4": "10.0.0.14",
}

# ESI bond system-mac shared by the leaf1/leaf2 multihoming pair (es-id 1).
# The resulting type-3 ESI is 03:44:38:39:ff:ff:01:00:00:01.
ES_SYS_MAC = "44:38:39:ff:ff:01"
ES1_ID = "03:44:38:39:ff:ff:01:00:00:01"
# Reprogrammed ESI (es-id 2, same sys-mac) used by the ESI-change tests.
ES2_ID = "03:44:38:39:ff:ff:01:00:00:02"

# Tenant VRF / L3VNI / host broadcast-domain layout.
VRF = "vrf1"
VRF_TABLE = 1001
L3VNI = 4000
HOST_VID = 100  # host access BD VLAN -- has an SVI but is NOT mapped to any L2VNI
ANYCAST_GW = "45.0.0.1"

# leaf3 / host2 live in a DIFFERENT subnet from host1, so host2 -> host1 is
# inter-subnet routed: host2 resolves its own gateway, leaf3 routes over the
# L3VNI fabric, and the last hop to host1 uses the ES-peer's synced neighbor.
LEAF3_VID = 200
LEAF3_GW = "46.0.0.1"

HOST_IP = {
    "host1": "45.0.0.101",
    "host2": "46.0.0.102",
}

# IPv6 dual-stack overlay on host1's BD (VLAN 100), used by the ND-sync smoke
# test. Only the MH pair's host BD is dual-stacked; leaf3/host2 stay IPv4-only.
ANYCAST_GW6 = "fd00:45::1"
HOST_IP6 = {"host1": "fd00:45::101"}

# Additional no-L2VNI BDs on the MH pair (leaf1/leaf2), same VRF/L3VNI, to prove
# per-BD/ETAG isolation. VLAN 101 carries host3 (a second IP on host1's bond,
# tagged); VLAN 102 exists as an SVI only (a third BD with no sync traffic).
HOST_VID2 = 101
HOST_VID3 = 102
ANYCAST_GW2 = "45.0.1.1"
ANYCAST_GW3 = "45.0.2.1"
HOST3_IP = "45.0.1.103"

# L2VNI mapped to VLAN100 at runtime by the tests where the VLAN gains or loses
# an L2VNI.
L2VNI_100 = 10100

# run_and_expect polling bounds: max retries and per-retry wait (seconds).
# run_and_expect returns as soon as the check passes, so these are upper bounds.
WAIT_COUNT = 30
WAIT_STEP = 2
EVENT_WAIT = 0.2
EVENT_CHECKS = 300


def build_topo(tgen, extra_es_peer=False):
    """
    2 spines, 3 leaves (VTEPs), host1 dual-homed to leaf1+leaf2 via an ESI bond,
    host2 single-homed to leaf3. The three-peer fixture adds leaf4 to host1.
    """
    for name in (
        "spine1",
        "spine2",
        "leaf1",
        "leaf2",
        "leaf3",
        "host1",
        "host2",
    ):
        tgen.add_router(name)

    # Leaf-spine mesh. Order of add_link determines interface numbering, so we
    # create the switches so that:
    #   leaf1/2/3-eth0 -> spine1, -eth1 -> spine2, -eth2 -> host
    #   spine1-eth0/1/2 -> leaf1/2/3, spine2-eth0/1/2 -> leaf1/2/3
    def link(swname, a, b):
        sw = tgen.add_switch(swname)
        sw.add_link(tgen.gears[a])
        sw.add_link(tgen.gears[b])

    link("sw1", "spine1", "leaf1")
    link("sw2", "spine1", "leaf2")
    link("sw3", "spine1", "leaf3")
    link("sw4", "spine2", "leaf1")
    link("sw5", "spine2", "leaf2")
    link("sw6", "spine2", "leaf3")

    # Access side: host1 dual-homed (leaf1-eth2 + leaf2-eth2), host2 on leaf3.
    link("sw7", "leaf1", "host1")
    link("sw8", "leaf2", "host1")
    link("sw9", "leaf3", "host2")

    if extra_es_peer:
        tgen.add_router("leaf4")
        link("sw10", "spine1", "leaf4")
        link("sw11", "spine2", "leaf4")
        link("sw12", "leaf4", "host1")


#####################################################
##
##   Kernel dataplane setup
##
#####################################################


def _bridge_mac(lo_ip, alt=False):
    """Per-leaf bridge MAC derived from its loopback; alt gives a second one."""
    return "44:38:39:00:%02x:%02x" % (int(alt), int(lo_ip.split(".")[-1]))


def config_leaf_base(
    node, lo_ip, host_vid=HOST_VID, gw_ip=ANYCAST_GW, gw_ip6=None, extra_host_bds=None
):
    """VLAN-aware bridge (single VLAN-filtering bridge), tenant VRF, and a
    per-VNI VXLAN device for the L3VNI only. host_vid is the host access BD (its
    SVI has no VXLAN device -> no L2VNI): VLAN 100 for host1 on the MH pair,
    VLAN 200 for host2 on leaf3. VLAN 4000 is the L3VNI (SVI vlan4000, carried
    by the per-VNI device vni4000). Both SVIs are in the tenant VRF.

    extra_host_bds is an optional list of (vid, gw_ip) additional no-L2VNI BDs
    in the same VRF (used on the MH pair to test per-BD/ETAG isolation).
    """
    # Loopback (VTEP source). Applied in the kernel so the VXLAN 'local' address
    # exists before the device is created and so redistribute-connected has it.
    node.run("ip addr add %s/32 dev lo 2>/dev/null || true" % lo_ip)

    # VLAN-aware bridge.
    node.run("ip link del br_default 2>/dev/null || true")
    node.run("ip link add dev br_default type bridge stp_state 0")
    # A fixed MAC stops ports added by tests from changing it, which would
    # bounce the L3VNI (see test_pure_l3_bridge_mac_change_resyncs).
    node.run("ip link set dev br_default address %s" % _bridge_mac(lo_ip))
    node.run("ip link set dev br_default type bridge vlan_filtering 1")
    node.run("ip link set dev br_default up")

    # Tenant VRF.
    node.run("ip link add %s type vrf table %d 2>/dev/null || true" % (VRF, VRF_TABLE))
    node.run("ip link set dev %s up" % VRF)

    # L3VNI VXLAN device (per-VNI device layout): one netdev per VNI, added to
    # the VLAN-aware bridge as an access port on its VLAN. The host access VLAN
    # (100) deliberately has NO VXLAN device, hence NO L2VNI.
    node.run("ip link del vni%d 2>/dev/null || true" % L3VNI)
    node.run(
        "ip link add vni%d type vxlan id %d dstport 4789 local %s nolearning"
        % (L3VNI, L3VNI, lo_ip)
    )
    node.run("ip link set dev vni%d master br_default" % L3VNI)
    node.run("bridge link set dev vni%d learning off" % L3VNI)
    node.run("bridge vlan del vid 1 dev vni%d" % L3VNI)
    node.run("bridge vlan add vid %d dev vni%d pvid untagged" % (L3VNI, L3VNI))
    node.run("ip link set dev vni%d up" % L3VNI)

    # Bridge self VLAN membership.
    node.run("bridge vlan add vid %d dev br_default self" % host_vid)
    node.run("bridge vlan add vid %d dev br_default self" % L3VNI)

    # L3VNI SVI in the VRF.
    node.run("ip link add link br_default name vlan%d type vlan id %d" % (L3VNI, L3VNI))
    # Set, not inherited: the SVI MAC (the router MAC) must not follow a bridge
    # MAC change.
    node.run("ip link set dev vlan%d address %s" % (L3VNI, _bridge_mac(lo_ip)))
    node.run("ip link set dev vlan%d master %s" % (L3VNI, VRF))
    node.run("ip link set dev vlan%d up" % L3VNI)

    # Host access-BD SVI in the VRF, with the anycast gateway. This VLAN has an
    # SVI but NO VNI mapping -- it is the "acc_bd->zevpn == NULL" (no-L2VNI)
    # case the feature targets. Its vid is the RT-2 ETAG source.
    node.run(
        "ip link add link br_default name vlan%d type vlan id %d" % (host_vid, host_vid)
    )
    node.run("ip link set dev vlan%d address %s" % (host_vid, _bridge_mac(lo_ip)))
    node.run("ip link set dev vlan%d master %s" % (host_vid, VRF))
    node.run("ip link set dev vlan%d up" % host_vid)
    node.run("ip addr add %s/24 dev vlan%d" % (gw_ip, host_vid))
    node.run("sysctl -w net.ipv4.conf.vlan%d.proxy_arp=1" % host_vid)

    # Optional IPv6 anycast gateway on the host BD (ND-sync smoke coverage).
    if gw_ip6:
        node.run("sysctl -w net.ipv6.conf.vlan%d.forwarding=1" % host_vid)
        node.run("sysctl -w net.ipv6.conf.vlan%d.proxy_ndp=1" % host_vid)
        # nodad: the anycast GW is intentionally identical on both MH leaves.
        node.run("ip addr add %s/64 dev vlan%d nodad" % (gw_ip6, host_vid))

    # Additional no-L2VNI BDs (extra VLANs/SVIs) in the same VRF.
    for bd_vid, bd_gw in extra_host_bds or ():
        node.run("bridge vlan add vid %d dev br_default self" % bd_vid)
        node.run(
            "ip link add link br_default name vlan%d type vlan id %d" % (bd_vid, bd_vid)
        )
        node.run("ip link set dev vlan%d address %s" % (bd_vid, _bridge_mac(lo_ip)))
        node.run("ip link set dev vlan%d master %s" % (bd_vid, VRF))
        node.run("ip link set dev vlan%d up" % bd_vid)
        node.run("ip addr add %s/24 dev vlan%d" % (bd_gw, bd_vid))
        node.run("sysctl -w net.ipv4.conf.vlan%d.proxy_arp=1" % bd_vid)


def config_esi_bond(node, member, extra_vids=()):
    """Leaf-side ESI bond (es-id 1) facing host1, added to the
    VLAN-aware bridge as an access port on host1's VLAN 100."""
    node.run("ip link add dev hostbond1 type bond mode 802.3ad")
    node.run("ip link set dev hostbond1 type bond lacp_rate 1")
    node.run("ip link set dev hostbond1 type bond miimon 100")
    node.run("ip link set dev hostbond1 type bond xmit_hash_policy layer3+4")
    node.run("ip link set dev hostbond1 type bond min_links 1")
    node.run("ip link set dev hostbond1 type bond ad_actor_system %s" % ES_SYS_MAC)
    node.run("ip link set dev %s down" % member)
    node.run("ip link set dev %s master hostbond1" % member)
    node.run("ip link set dev %s up" % member)
    node.run("ip link set dev hostbond1 up")
    node.run("ip link set dev hostbond1 master br_default")
    node.run("bridge vlan del vid 1 dev hostbond1")
    node.run("bridge vlan add vid %d dev hostbond1 pvid untagged" % HOST_VID)
    # Trunk the extra BDs (tagged) so host1's bond can carry a second BD.
    for v in extra_vids:
        node.run("bridge vlan add vid %d dev hostbond1" % v)


def config_access_port(node, member, vid=HOST_VID):
    """Leaf-side single-homed access port (no ESI), added to the VLAN-aware
    bridge as an access port on its VLAN."""
    node.run("ip link set dev %s master br_default" % member)
    node.run("bridge vlan del vid 1 dev %s" % member)
    node.run("bridge vlan add vid %d dev %s pvid untagged" % (vid, member))


def config_add_l2vni(node, lo_ip, vid, vni):
    """Map an L2VNI to an existing access VLAN at runtime: a per-VNI
    VXLAN device added to the bridge as an access port on that VLAN."""
    evpn_add_access_vxlan(node, "br_default", vid, vni, lo_ip)


def config_del_l2vni(node, vni, unslave_first=False):
    """Remove the L2VNI mapping, returning the BD to pure-L3. unslave_first
    makes the kernel report the device leaving the bridge before its delete,
    as some kernels do on a plain delete."""
    if unslave_first:
        node.run("ip link set dev vni%d nomaster 2>/dev/null || true" % vni)
    node.run("ip link del vni%d 2>/dev/null || true" % vni)


def config_host_bond(node, members, ip, ip6=None):
    """Host-side LACP bond across two uplinks (dual-homed host)."""
    node.run("ip link add dev bond0 type bond mode 802.3ad")
    node.run("ip link set dev bond0 type bond lacp_rate 1")
    node.run("ip link set dev bond0 type bond miimon 100")
    node.run("ip link set dev bond0 type bond xmit_hash_policy layer3+4")
    for member in members:
        node.run("ip link set dev %s down" % member)
        node.run("ip link set dev %s master bond0" % member)
        node.run("ip link set dev %s up" % member)
    node.run("ip link set dev bond0 up")
    node.run("ip addr add %s/24 dev bond0" % ip)
    node.run("ip route add default via %s" % ANYCAST_GW)
    if ip6:
        node.run("ip -6 addr add %s/64 dev bond0" % ip6)


def config_host_single(node, member, ip, gw):
    """Host-side single uplink (single-homed host)."""
    node.run("ip link set dev %s up" % member)
    node.run("ip addr add %s/24 dev %s" % (ip, member))
    node.run("ip route add default via %s" % gw)


def config_dataplane(tgen):
    leaves = (
        ("leaf1", "leaf2", "leaf4") if "leaf4" in tgen.gears else ("leaf1", "leaf2")
    )
    for name in leaves:
        leaf = tgen.gears[name]
        config_leaf_base(
            leaf,
            LEAF_LO[name],
            gw_ip6=ANYCAST_GW6,
            extra_host_bds=[(HOST_VID2, ANYCAST_GW2), (HOST_VID3, ANYCAST_GW3)],
        )
        config_esi_bond(leaf, f"{name}-eth2", extra_vids=(HOST_VID2, HOST_VID3))

    leaf3 = tgen.gears["leaf3"]
    config_leaf_base(leaf3, LEAF_LO["leaf3"], LEAF3_VID, LEAF3_GW)
    config_access_port(leaf3, "leaf3-eth2", LEAF3_VID)


def config_hosts(tgen):
    # Host addressing is applied after the routers start so it is not lost when
    # the framework finishes bringing the host veths up.
    members = ["host1-eth0", "host1-eth1"]
    if "leaf4" in tgen.gears:
        members.append("host1-eth2")
    config_host_bond(
        tgen.gears["host1"],
        members,
        HOST_IP["host1"],
        ip6=HOST_IP6["host1"],
    )
    # host3: a second BD on host1's bond (VLAN 101, tagged) in the same VRF.
    h1 = tgen.gears["host1"]
    h1.run(
        "ip link add link bond0 name bond0.%d type vlan id %d" % (HOST_VID2, HOST_VID2)
    )
    h1.run("ip link set dev bond0.%d up" % HOST_VID2)
    h1.run("ip addr add %s/24 dev bond0.%d" % (HOST3_IP, HOST_VID2))
    config_host_single(tgen.gears["host2"], "host2-eth0", HOST_IP["host2"], LEAF3_GW)


#####################################################
##
##   setup / teardown
##
#####################################################


def start_l3mh_topology(extra_es_peer=False, name="bgp_evpn_l3mh", daemons=None):
    if not topotest.platform_has_evpn():
        pytest.skip("EVPN multihoming requires Linux bridge interfaces")

    tgen = Topogen(partial(build_topo, extra_es_peer=extra_es_peer), name)
    tgen.start_topology()
    error = evpn_kernel_link_error(tgen.gears["leaf1"])
    if error:
        tgen.stop_topology()
        pytest.skip(error)

    krel = platform.release()
    if topotest.version_cmp(krel, "4.19") < 0:
        tgen.errors = "kernel 4.19+ needed for EVPN multihoming tests"
        pytest.skip(tgen.errors)

    config_dataplane(tgen)

    # Load a single unified frr.conf per FRR-running router (no split
    # zebra.conf/evpn.conf). Hosts run no FRR daemons.
    frr_routers = ["spine1", "spine2", "leaf1", "leaf2", "leaf3"]
    if extra_es_peer:
        frr_routers.append("leaf4")
    for rname in frr_routers:
        router = tgen.gears[rname]
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % rname),
            daemons=daemons.get(rname) if daemons else None,
        )

    tgen.start_router()

    if extra_es_peer:
        for index, subnet in ((1, 7), (2, 8)):
            spine = tgen.gears[f"spine{index}"]
            addr = f"192.168.{subnet}"
            spine.vtysh_cmd(
                "configure terminal\n"
                f"interface spine{index}-eth3\n"
                f" ip address {addr}.1/24\n"
                f"exit\n"
                f"router bgp {65000 + index}\n"
                f" neighbor {addr}.2 remote-as external\n"
                f" address-family ipv4 unicast\n"
                f"  neighbor {addr}.2 activate\n"
                f" exit-address-family\n"
                f" address-family l2vpn evpn\n"
                f"  neighbor {addr}.2 activate",
                raises=True,
            )

    # Host IPs are applied last so the framework's veth bring-up does not wipe
    # a single-homed host's address.
    config_hosts(tgen)
    return tgen


#####################################################
##
##   Verification helpers
##
#####################################################


def _bgp_peers_established(dut, afi_key, neighbors):
    out = dut.vtysh_cmd("show bgp %s summary json" % afi_key)
    try:
        js = json.loads(out)
    except Exception as exc:  # pragma: no cover - defensive
        return "%s: cannot parse '%s summary': %s" % (dut.name, afi_key, exc)

    # summary json is keyed per-afi (e.g. "ipv4Unicast" / "l2VpnEvpn") or flat.
    peers = None
    for key in ("ipv4Unicast", "l2VpnEvpn", "peers"):
        block = js.get(key)
        if isinstance(block, dict):
            peers = block.get("peers", block) if key != "peers" else block
            if isinstance(peers, dict) and peers:
                break
    if not isinstance(peers, dict):
        return "%s: no peers block in '%s summary'" % (dut.name, afi_key)

    for neigh in neighbors:
        state = peers.get(neigh, {}).get("state", "")
        if state != "Established":
            return "%s: neighbor %s not Established (state=%s)" % (
                dut.name,
                neigh,
                state,
            )
    return None


def check_underlay_bgp(dut, neighbors):
    return _bgp_peers_established(dut, "ipv4 unicast", neighbors)


def check_evpn_bgp(dut, neighbors):
    return _bgp_peers_established(dut, "l2vpn evpn", neighbors)


def check_local_es(dut, esi):
    """Verify `esi` is present and flagged local in bgpd's ES table."""
    out = dut.vtysh_cmd("show bgp l2vpn evpn es json")
    try:
        js = json.loads(out)
    except Exception as exc:  # pragma: no cover - defensive
        return "%s: cannot parse ES json: %s" % (dut.name, exc)

    entries = js if isinstance(js, list) else js.get("es", [])
    for es in entries:
        if es.get("esi") == esi:
            types = es.get("type", [])
            if "local" in types:
                return None
            return "%s: ES %s present but not local (type=%s)" % (dut.name, esi, types)
    return "%s: local ES %s not found" % (dut.name, esi)


def check_local_es_zebra(dut, esi):
    """Verify `esi` is a local, oper-up ES in zebra (bond/ESI substrate).

    This validates the multihoming substrate at the zebra level and does NOT
    depend on the ES being advertised to bgpd -- which, with no L2VNI, requires
    the L3VNI-sourced base EVPN provided by the feature.
    """
    out = dut.vtysh_cmd("show evpn es json")
    try:
        js = json.loads(out)
    except Exception as exc:  # pragma: no cover - defensive
        return "%s: cannot parse zebra ES json: %s" % (dut.name, exc)

    entries = js if isinstance(js, list) else js.get("es", [])
    for es in entries:
        if es.get("esi") == esi:
            flags = es.get("flags", [])
            if "local" not in flags:
                return "%s: ES %s present but not local (flags=%s)" % (
                    dut.name,
                    esi,
                    flags,
                )
            state = es.get("state", "")
            if state != "up":
                return "%s: local ES %s not oper-up (state=%s)" % (dut.name, esi, state)
            return None
    return "%s: local ES %s not found in zebra" % (dut.name, esi)


#####################################################
##
##   Base convergence tests (pass with current code)
##
#####################################################


#####################################################
##
##   Pure-L3 RT-2 acceptance tests
##
##   These encode the section-5 acceptance targets. Tests for features that are
##   not yet implemented carry an xfail/skip marker; the markers are removed as
##   each phase lands (the remaining proxy-ARP/ND responder work is pending).
##
#####################################################


def _ping(host, dst, count=2):
    return host.run("ping -c %d -W 1 %s" % (count, dst))


def _settle(leaves=None):
    if leaves is None:
        tgen = get_topogen()
        leaves = [
            tgen.gears[name]
            for name in ("leaf1", "leaf2", "leaf3", "leaf4")
            if name in tgen.gears
        ]
    evpn_forwarding_barrier(leaves, VRF, EVENT_CHECKS, EVENT_WAIT)


def _assert_settled(bad_fn, msg):
    """Assert bad_fn() is false once every earlier event has been processed:
    no fixed observation window, so neither a slow nor a fast platform can let
    a delayed churn or withdraw slip through."""
    _settle()
    assert not bad_fn(), msg() if callable(msg) else msg


def _pure_l3_rt2_path(
    dut, asn, ip=None, eth_tag=HOST_VID, mac=None, *, rd=None, label_vni=L3VNI
):
    """Return the pure-L3 RT-2 path dict for ip/eth_tag on dut, or None.

    A pure-L3 RT-2 is a routeType-2 macip route for the host IP with ethTag =
    the host VLAN, vni "0/L3VNI" (label[0]=0 Explicit NULL / label[1]=L3VNI)
    and the IP-VRF route-target. When `mac` is given the path's MAC must match
    too (the RT-2 NLRI key is (MAC, IP, ETAG)), so a mobility move can assert
    the old-key route is gone and the new-key route is present. Override
    label_vni to inspect an update with a different L3VNI label.
    """
    if ip is None:
        ip = HOST_IP["host1"]
    out = dut.vtysh_cmd("show bgp l2vpn evpn route detail type macip json")
    try:
        js = json.loads(out)
    except Exception:  # pragma: no cover - defensive
        return None

    want_rt = "RT:%d:%d" % (asn, L3VNI)
    want_vni = "0/%d" % label_vni
    for rd_key, rdval in js.items():
        if (rd is not None and rd_key != rd) or not isinstance(rdval, dict):
            continue
        for entry in rdval.values():
            if not isinstance(entry, dict) or "paths" not in entry:
                continue
            if (
                entry.get("routeType") != 2
                or entry.get("ip") != ip
                or entry.get("ethTag") != eth_tag
            ):
                continue
            if mac is not None and entry.get("mac", "").lower() != mac.lower():
                continue
            for pathset in entry["paths"]:
                for path in pathset:
                    ec = path.get("extendedCommunity", {}).get("string", "")
                    if path.get("vni") == want_vni and want_rt in ec:
                        return path
    return None


def _l2vni_present(dut, vni=None):
    """True if the L2VNI is live and mapped to the host VLAN on `dut`.

    Ownership of the BD moves to the L2VNI when it appears.
    """
    if vni is None:
        vni = L2VNI_100
    out = dut.vtysh_cmd("show evpn vni %d json" % vni)
    try:
        js = json.loads(out)
    except Exception:  # pragma: no cover - defensive
        return False
    return (
        js.get("vni") == vni
        and js.get("type") == "L2"
        and js.get("vlan") == HOST_VID
        and js.get("sviInterface") == "vlan%d" % HOST_VID
    )


def _l2vni_rt2_path(dut, vni, asn, ip=None, eth_tag=0):
    """Return the locally-originated L2VNI MAC-IP RT-2 path for `ip`, or None.

    vni == the plain L2VNI (e.g. "10100") vs the pure-L3 "0/L3VNI". The route
    target (AS:VNI) is filtered to `asn` so a remote peer's path is not mistaken
    for the local side's L2VNI ownership.
    """
    if ip is None:
        ip = HOST_IP["host1"]
    out = dut.vtysh_cmd("show bgp l2vpn evpn route detail type macip json")
    try:
        js = json.loads(out)
    except Exception:  # pragma: no cover - defensive
        return None

    want_vni = str(vni)
    want_rt = "RT:%d:%d" % (asn, vni)
    for rdval in js.values():
        if not isinstance(rdval, dict):
            continue
        for entry in rdval.values():
            if not isinstance(entry, dict) or "paths" not in entry:
                continue
            if (
                entry.get("routeType") != 2
                or entry.get("ip") != ip
                or entry.get("ethTag") != eth_tag
            ):
                continue
            for pathset in entry["paths"]:
                for path in pathset:
                    ec = path.get("extendedCommunity", {}).get("string", "")
                    # Symmetric-IRB MAC-IP vni is "<L2VNI>/<L3VNI>"; match the
                    # L2VNI component.
                    pvni = path.get("vni", "")
                    if pvni.split("/")[0] == want_vni and want_rt in ec:
                        return path
    return None


def _host1_neigh_line(dut, vid=HOST_VID):
    """host1's own `ip neigh` line on dev vlan<vid>, or None. Other entries on
    the VLAN (e.g. a remote anycast-gateway neighbor) may be extern_learn."""
    for line in dut.run("ip neigh show dev vlan%d" % vid).splitlines():
        if line.split()[:1] == [HOST_IP["host1"]]:
            return line
    return None


def _host1_synced(dut, vid=HOST_VID):
    """True if host1 is installed as a pure-L3 extern_learn (synced) neighbor
    on dev vlan<vid>."""
    line = _host1_neigh_line(dut, vid)
    return line is not None and "extern_learn" in line


def _host1_local(dut, vid=HOST_VID):
    """True if host1 is learned locally (not synced) on dev vlan<vid>: present
    with an lladdr but without the extern_learn flag."""
    line = _host1_neigh_line(dut, vid)
    return line is not None and "lladdr" in line and "extern_learn" not in line


def _pure_l3_mh_pair_ok(leaf1, leaf2, mac, vid=HOST_VID):
    """Return None when the MH pair's pure-L3 view of host1 matches the LACP
    hash.

    The leaf that learned host1 locally is the hash target: it must originate
    the pure-L3 RT-2. The other leaf must be extern_learn with a sync-MAC pin.
    If both learned locally, both originate. A leaf that still originates from
    an L2VNI handoff (RT-2 present, no local ARP) is also an originator.
    """
    asns = {"leaf1": 65011, "leaf2": 65012}
    originated = 0
    errors = []
    for leaf in (leaf1, leaf2):
        path = _pure_l3_rt2_path(leaf, asns[leaf.name], eth_tag=vid)
        if _host1_local(leaf, vid) or path is not None:
            originated += 1
            if path is None:
                errors.append(
                    "%s is the local learner but has no pure-L3 RT-2" % leaf.name
                )
            elif path.get("esi") != ES1_ID:
                errors.append(
                    "%s RT-2 esi %s, want %s" % (leaf.name, path.get("esi"), ES1_ID)
                )
        elif _host1_synced(leaf, vid):
            if not _mac_static_pinned(leaf, mac, vid):
                errors.append(
                    "%s synced but pin missing: %s"
                    % (leaf.name, _host1_sync_dump(leaf, mac, vid))
                )
        else:
            errors.append(
                "%s has neither local, originated RT-2, nor synced host1: %s"
                % (leaf.name, _host1_sync_dump(leaf, mac, vid))
            )
    if not originated:
        errors.append(
            "no MH leaf originated a pure-L3 RT-2 (leaf1=%s leaf2=%s)"
            % (
                _host1_neigh_line(leaf1, vid) or "none",
                _host1_neigh_line(leaf2, vid) or "none",
            )
        )
    return "\n".join(errors) if errors else None


def _synced_or_local_on_vlan_only(leaf1, leaf2, ip, want_vid, all_vids):
    """Return None when `ip` is absent from every VLAN in `all_vids` except
    `want_vid` on both MH leaves. Pair local-vs-sync ownership is
    `_pure_l3_mh_pair_ok`; this only checks ETAG isolation (a leak onto the
    old SVI after a PVID move, or a VRF-wide replay).
    """
    for leaf in (leaf1, leaf2):
        for vid in all_vids:
            if vid == want_vid:
                continue
            out = leaf.run("ip neigh show dev vlan%d" % vid)
            if ip in out and "lladdr" in out:
                return "%s has IP %s on vlan%d (ETAG leak): %s" % (
                    leaf.name,
                    ip,
                    vid,
                    out,
                )
    return None


def _synced_neigh_on_vlan_only(dut, ip, want_vid, all_vids):
    """Assert `ip` is an extern_learn (synced) neighbor on exactly `dev
    vlan<want_vid>` and on none of the other `all_vids`. Returns None on
    success or an error string. This catches a VRF-wide replay that programs
    the neighbor without ETAG filtering.
    """
    for vid in all_vids:
        out = dut.run("ip neigh show dev vlan%d" % vid)
        present = ip in out and "extern_learn" in out
        if vid == want_vid and not present:
            return "IP %s not extern_learn on vlan%d: %s" % (ip, vid, out)
        if vid != want_vid and present:
            return "IP %s wrongly extern_learn on vlan%d (ETAG leak): %s" % (
                ip,
                vid,
                out,
            )
    return None


def _host1_mac(dut, vid=HOST_VID):
    """Return host1's neighbor lladdr on dev vlan<vid>, or None."""
    for line in dut.run("ip neigh show dev vlan%d" % vid).splitlines():
        if HOST_IP["host1"] in line and "lladdr" in line:
            return line.split("lladdr")[1].split()[0]
    return None


def _mac_static_pinned(dut, mac, vid, dev="hostbond1"):
    """True if `mac` is a static (sync-MAC pin) FDB entry on `dev` for vlan
    <vid>.

    The pin is programmed NUD_NOARP -> rendered "static"; a dynamically learned
    entry lacks that flag. Matching the VLAN too avoids a same-MAC pin on a
    different BD (host1's bond carries VLAN 100 and 101) satisfying the check.
    """
    for line in dut.run("bridge fdb show dev %s" % dev).splitlines():
        toks = line.split()
        if mac.lower() not in line.lower() or "static" not in toks:
            continue
        if "vlan" in toks:
            i = toks.index("vlan")
            if i + 1 < len(toks) and toks[i + 1] == str(vid):
                return True
    return False


def _host1_sync_dump(dut, mac, vid=HOST_VID):
    """Kernel neigh line plus whether the sync-MAC pin is present. Distinguishes
    empty vs local vs synced-but-unpinned when a baseline wait fails."""
    line = _host1_neigh_line(dut, vid) or "none"
    return "neigh=%s pin=%s" % (line, _mac_static_pinned(dut, mac, vid))


def _host1_peer_sync_ok(dut, mac, vid=HOST_VID):
    """None when host1 is extern_learn and the sync-MAC pin is present."""
    if _host1_synced(dut, vid) and _mac_static_pinned(dut, mac, vid):
        return None
    return "host1 not synced on %s at baseline: %s" % (
        dut.name,
        _host1_sync_dump(dut, mac, vid),
    )


def _host_bond_mac(host):
    """Return host1's bond0 MAC (its neighbor lladdr on the leaves)."""
    return evpn_link_mac(host, "bond0")


def _l3mh_knob(dut, asn, enable):
    dut.vtysh_cmd(
        "configure terminal\n"
        "router bgp %d\n"
        " address-family l2vpn evpn\n"
        "  advertise-all-vni%s\n" % (asn, " l3vni-neigh" if enable else "")
    )


def _fallback_host1_to_peer_sync(dut, vid=HOST_VID):
    """One-shot: drop a local ARP, or bounce l3vni-neigh if the kernel neighbor
    is gone, so the ES peer's RT-2 can install as extern_learn. Rolling L2VNI
    hold is an RX-path test and needs that synced state."""
    svi = "vlan%d" % vid
    if _host1_local(dut, vid):
        dut.run("ip neigh del %s dev %s 2>/dev/null" % (HOST_IP["host1"], svi))
    elif not _host1_synced(dut, vid):
        asn = {"leaf1": 65011, "leaf2": 65012}.get(dut.name)
        if asn is not None:
            _l3mh_knob(dut, asn, False)
            _l3mh_knob(dut, asn, True)


def _neigh_synced(dut, ip, vid=HOST_VID):
    """True if `ip` is an extern_learn (synced) neighbor on dev vlan<vid>."""
    fam = "-6 " if ":" in ip else ""
    for line in dut.run("ip %sneigh show dev vlan%d" % (fam, vid)).splitlines():
        if line.split()[:1] == [ip] and "extern_learn" in line:
            return True
    return False


@pytest.fixture
def l3mh_transition_binding(request):
    """Use an unassigned address so only the test can learn or refresh it."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaves = (tgen.gears["leaf1"], tgen.gears["leaf2"])
    ip, mac, vids = getattr(
        request, "param", ("45.0.0.182", "00:00:5e:00:53:b6", (HOST_VID,))
    )
    previous = {}
    try:
        for leaf in leaves:
            _expect_transition(partial(check_local_es_zebra, leaf, ES1_ID), "ES up")
            for vid in vids:
                setting = f"net.ipv4.neigh.vlan{vid}.base_reachable_time_ms"
                previous[leaf, setting] = leaf.cmd_raises(
                    f"sysctl -n {setting}"
                ).strip()
                leaf.cmd_raises(f"sysctl -qw {setting}=600000")
        yield ip, mac
    finally:
        configured = tuple(dict.fromkeys(leaf for leaf, _ in previous))
        try:
            for leaf in configured:
                config_del_l2vni(leaf, L2VNI_100)
            if configured:
                _expect_transition(
                    partial(_transition_vni, configured, False), "remove test L2VNIs"
                )
            for leaf in configured:
                for vid in vids:
                    # Emit a notification even if bridge reconfiguration
                    # already removed the kernel entry while Zebra kept its copy.
                    leaf.cmd_raises(
                        f"ip neigh replace {ip} lladdr {mac} dev vlan{vid} nud failed"
                    )
                    leaf.run(f"ip neigh del {ip} dev vlan{vid} 2>/dev/null")
                    leaf.run(
                        f"bridge fdb del {mac} dev hostbond1 master vlan {vid} 2>/dev/null"
                    )

            def _clean():
                for leaf in configured:
                    neighbor = _transition_neigh(leaf, L3VNI, ip)
                    if neighbor.get("type"):
                        return "%s retained the test binding: %s" % (
                            leaf.name,
                            neighbor,
                        )
                    for vid in vids:
                        if _mac_static_pinned(leaf, mac, vid):
                            return f"{leaf.name} retained the FDB pin on VLAN {vid}"
                        for asn in (65011, 65012):
                            if _pure_l3_rt2_path(
                                leaf, asn, ip=ip, eth_tag=vid, mac=mac
                            ):
                                return f"{leaf.name} retained AS {asn}'s RT-2 on VLAN {vid}"
                        kernel = json.loads(
                            leaf.cmd_raises(
                                [
                                    "ip",
                                    "-j",
                                    "neigh",
                                    "show",
                                    "to",
                                    ip,
                                    "dev",
                                    f"vlan{vid}",
                                ]
                            )
                        )
                        if kernel and kernel[0]["state"] == ["FAILED"]:
                            # An outstanding kernel probe can leave an unusable
                            # entry after Zebra deletes the test binding.
                            linux.neighbor_delete(leaf, ip, f"vlan{vid}", check=False)
                        if kernel:
                            return f"{leaf.name} retained the kernel test neighbor on VLAN {vid}: {kernel}"
                return None

            _expect_transition(_clean, "clean test binding")
        finally:
            for (leaf, setting), value in previous.items():
                leaf.cmd_raises("sysctl -qw %s=%s" % (setting, value))


def _expect_transition(check, step):
    _, result = topotest.run_and_expect(
        check, None, count=EVENT_CHECKS, wait=EVENT_WAIT
    )
    assert result is None, "%s: %s" % (step, result)


def _transition_vni(leaves, enabled):
    for leaf in leaves:
        if _l2vni_present(leaf) != enabled:
            return "%s: expected L2VNI %s" % (leaf.name, "up" if enabled else "absent")
    return None


def _evpn_vni_config(dut, commands):
    dut.vtysh_cmd(
        "configure terminal\nrouter bgp %d\n address-family l2vpn evpn\n %s"
        % (65010 + int(dut.name[-1]), commands),
        raises=True,
    )


def _learn_transition_binding(origin, ip, mac, vid=HOST_VID, *, peer_static=False):
    family = "-6 " if ":" in ip else ""
    learn_ip = f"ip {family}neigh replace {ip} lladdr {mac} dev vlan{vid} nud reachable"
    if peer_static:
        # The local learn releases the last static pin before the MAC relearns.
        with observe_fdb_delete(origin, (ip, mac, vid)):
            origin.cmd_raises(learn_ip)
    origin.cmd_raises(
        "bridge fdb replace %s dev hostbond1 master vlan %d dynamic" % (mac, vid)
    )
    if not peer_static:
        origin.cmd_raises(learn_ip)


def _transition_neigh(dut, vni, ip):
    out = dut.vtysh_cmd("show evpn arp-cache vni %d ip %s json" % (vni, ip))
    return json.loads(out or "{}")


def _check_transition_binding(origin, peer, ip, mac, *, pure_l3, vid=HOST_VID):
    """Check Zebra ownership, local and received RT-2, and kernel sync."""
    asn = 65010 + int(origin.name[-1])
    vni = L3VNI if pure_l3 else L2VNI_100
    neighbor = _transition_neigh(origin, vni, ip)
    if (
        neighbor.get("type") != "local"
        or neighbor.get("state") != "active"
        or neighbor.get("mac") != mac
        or neighbor.get("localInactive")
    ):
        return "%s: no active local Zebra binding in VNI %d: %s" % (
            origin.name,
            vni,
            neighbor,
        )
    local = origin.cmd_raises(f"ip neigh show {ip} dev vlan{vid}").split()
    if mac not in local or "extern_learn" in local:
        return f"{origin.name}: expected local kernel neighbor on VLAN {vid}: {local}"
    for leaf in (origin, peer):
        pure_path = _pure_l3_rt2_path(leaf, asn, ip=ip, eth_tag=vid, mac=mac)
        l2_path = _l2vni_rt2_path(leaf, L2VNI_100, asn, ip=ip)
        path, old_path = (pure_path, l2_path) if pure_l3 else (l2_path, pure_path)
        if path is None or path.get("esi") != ES1_ID or old_path is not None:
            return "%s: expected only the VNI %d RT-2 with ESI %s (L3=%s, L2=%s)" % (
                leaf.name,
                vni,
                ES1_ID,
                pure_path,
                l2_path,
            )
    remote = _transition_neigh(peer, L3VNI, ip)
    if pure_l3:
        installed = peer.cmd_raises(f"ip neigh show {ip} dev vlan{vid}").split()
        pinned = _mac_static_pinned(peer, mac, vid)
        if (
            remote.get("type") != "remote"
            or remote.get("state") != "active"
            or remote.get("mac") != mac
            or mac not in installed
            or "extern_learn" not in installed
            or not pinned
        ):
            return (
                f"{peer.name}: inactive L3 sync on VLAN {vid}: "
                f"Zebra={remote} kernel={installed} pin={pinned}"
            )
    elif remote.get("state") == "active":
        return "%s: pure-L3 binding still active under L2VNI ownership: %s" % (
            peer.name,
            remote,
        )
    return None


@pytest.fixture(scope="module")
def l2_peer_neigh_capability():
    """The L2 peer-copy fixture requires the kernel's external validation bit."""
    result = subprocess.check_output(
        ["unshare", "-n", sys.executable, os.path.join(CWD, "probe_peer_neigh.py")],
        text=True,
    ).strip()
    if result != "supported":
        if os.environ.get("FRR_L3MH_REQUIRE_L2_PEER") == "1":
            pytest.fail(result)
        pytest.skip(result)


@contextlib.contextmanager
def _raw_evpn_peer(receiver, leaf3, mac, ip, *, esi=ES1_ID, etag=HOST_VID, rt=L3VNI):
    """Run evpn_rawpeer.py on leaf3's loopback as an eBGP EVPN peer of receiver
    advertising RT-2s; yields a function sending one command."""
    peer_ip, peer_as = LEAF_LO["leaf3"], 65099
    receiver_as = 65010 + int(receiver.name[-1])

    def _established():
        out = receiver.vtysh_cmd("show bgp neighbor %s json" % peer_ip)
        state = json.loads(out).get(peer_ip, {}).get("bgpState")
        return None if state == "Established" else "raw peer %s" % state

    receiver.vtysh_cmd(
        "configure terminal\n"
        f"router bgp {receiver_as}\n"
        " neighbor %s remote-as %d\n"
        " neighbor %s passive\n"
        " neighbor %s ebgp-multihop 5\n"
        " address-family l2vpn evpn\n"
        "  neighbor %s activate\n" % (peer_ip, peer_as, peer_ip, peer_ip, peer_ip)
    )
    logfile = os.path.join(leaf3.logdir, "leaf3", "evpn_rawpeer.log")
    speaker = leaf3.popen(
        [
            leaf3.net.get_exec_path(["python3", "python"]),
            os.path.join(CWD, "evpn_rawpeer.py"),
            peer_ip,
            str(peer_as),
            LEAF_LO[receiver.name],
            esi,
            str(etag),
            mac,
            ip,
            str(rt),
        ],
        stdin=subprocess.PIPE,
        stdout=open(logfile, "a"),
        stderr=subprocess.STDOUT,
        text=True,
    )

    def _send(cmd):
        speaker.stdin.write(cmd + "\n")
        speaker.stdin.flush()

    try:
        _, result = topotest.run_and_expect(
            _established, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result
        yield _send
    finally:
        speaker.stdin.close()
        speaker.terminate()
        speaker.wait()
        receiver.vtysh_cmd(
            f"configure terminal\nrouter bgp {receiver_as}\n no neighbor {peer_ip}\n"
        )


def _local_rt2_version(dut, ip=None):
    """Table version of dut's own pure-L3 RT-2 for ip on HOST_VID, or None."""
    ip = ip or HOST_IP["host1"]
    out = dut.vtysh_cmd("show bgp l2vpn evpn route detail type macip json")
    for rd, rdval in json.loads(out).items():
        if not rd.startswith(LEAF_LO[dut.name] + ":") or not isinstance(rdval, dict):
            continue
        for entry in rdval.values():
            if not isinstance(entry, dict) or entry.get("ip") != ip:
                continue
            if entry.get("ethTag") != HOST_VID:
                continue
            for pathset in entry.get("paths", []):
                for path in pathset:
                    if path.get("vni") == "0/%d" % L3VNI:
                        return path.get("version")
    return None


def _es2_bond_add(dut):
    """A second ES bond (es-id 2) on VLAN 100, kept up by a veth member."""
    dut.run("ip link add l3mhes2 type bond mode active-backup")
    dut.run("ip link add l3mhv0 type veth peer name l3mhv1")
    dut.run("ip link set dev l3mhv0 master l3mhes2")
    dut.run("ip link set dev l3mhv1 up")
    dut.run("ip link set dev l3mhes2 master br_default")
    dut.run("bridge vlan del vid 1 dev l3mhes2")
    dut.run("bridge vlan add vid %d dev l3mhes2 pvid untagged" % HOST_VID)
    dut.run("ip link set dev l3mhes2 up")
    dut.vtysh_cmd(
        "configure terminal\n"
        "interface l3mhes2\n"
        " evpn mh es-id 2\n"
        " evpn mh es-sys-mac %s\n" % ES_SYS_MAC
    )


def _es2_bond_del(dut):
    dut.vtysh_cmd(
        "configure terminal\n"
        "interface l3mhes2\n"
        " no evpn mh es-id 2\n"
        " no evpn mh es-sys-mac %s\n" % ES_SYS_MAC
    )
    dut.run("ip link del l3mhes2")
    dut.run("ip link del l3mhv0")


def _leaf3_es2_add(leaf3):
    """leaf3: VLAN 100 SVI in vrf1, an ES2 bond on it, and l3vni-neigh."""
    leaf3.run("bridge vlan add vid %d dev br_default self" % HOST_VID)
    leaf3.run(
        "ip link add link br_default name vlan%d type vlan id %d" % (HOST_VID, HOST_VID)
    )
    leaf3.run("ip link set dev vlan%d master %s" % (HOST_VID, VRF))
    leaf3.run("ip link set dev vlan%d up" % HOST_VID)
    _es2_bond_add(leaf3)
    _l3mh_knob(leaf3, 65013, True)


def _leaf3_es2_del(leaf3):
    _l3mh_knob(leaf3, 65013, False)
    _es2_bond_del(leaf3)
    leaf3.run("ip link del vlan%d" % HOST_VID)
    leaf3.run("bridge vlan del vid %d dev br_default self" % HOST_VID)


def _barrier_round(leaves):
    evpn_forwarding_barrier(leaves, VRF, EVENT_CHECKS, EVENT_WAIT, rounds=1)


def _relearn_local_fdb(dut, mac, vid=HOST_VID, leaves=None):
    # The synthetic ARP learn releases the last pin. Model the later MAC learn.
    _settle(leaves)
    linux.bridge_fdb(dut, "replace", "hostbond1", mac, vid, flags=("dynamic",))


@contextlib.contextmanager
def _withdraw_rt1(leaf, *neighbors):
    """Withdraw the origin's RT-1 on the selected spines while retaining RT-2."""
    asn = 65010 + int(leaf.name[-1])
    route_map = "L3MH-WITHDRAW-RT1"
    bgp = f"router bgp {asn}\n address-family l2vpn evpn\n"
    try:
        commands = [
            f"route-map {route_map} deny 10",
            " match evpn route-type ead",
            "exit",
            f"route-map {route_map} permit 20",
            "exit",
            bgp,
            *(f" neighbor {peer} route-map {route_map} out" for peer in neighbors),
        ]
        leaf.vtysh_cmd("configure terminal\n" + "\n".join(commands), raises=True)
        for peer in neighbors:
            leaf.vtysh_cmd(f"clear bgp l2vpn evpn {peer} soft out", raises=True)
        yield
    finally:
        commands = [
            bgp,
            *(f" no neighbor {peer} route-map {route_map} out" for peer in neighbors),
            "exit-address-family",
            "exit",
            f"no route-map {route_map}",
        ]
        leaf.vtysh_cmd("configure terminal\n" + "\n".join(commands), raises=True)
        for peer in neighbors:
            leaf.vtysh_cmd(f"clear bgp l2vpn evpn {peer} soft out", raises=True)
