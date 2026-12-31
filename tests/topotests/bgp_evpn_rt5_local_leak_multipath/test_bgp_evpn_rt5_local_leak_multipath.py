#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright 2026 Free SAS
# Authored by Vincent Jardin <vjardin@free.fr>
#

"""
Check that a VRF uses all the nexthops of the EVPN type-5 routes exported by
another VRF of the same router
(https://github.com/FRRouting/frr/issues/17920).

    lb1, lb2 --- vrf1 (L3VNI 100) r1 vrf2 (L3VNI 200) --- lo2
                                  ||
                                  r2 (same VRFs)

vrf1 and vrf2 import the route-target of each other. The load balancers lb1 and
lb2 are iBGP unicast peers of r1 in vrf1 and announce the same addresses. Their
subnet is an L2VNI of r1 and r2, which have a single VXLAN device, as in
https://github.com/alcelafranque/network-lab.
"""

import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step
from lib.evpn import add_svd_vlan_vni_mapping, evpn_type5_prefix_count
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

LB_PREFIX = "203.0.113.1/32"
LB_PREFIX6 = "2001:db8:1::1/128"
LB_SUBNET = "10.0.110.0/24"
LO2_PREFIX = "192.0.2.2/32"


def plumb_vtep(router, local, rmac):
    "Create the VRFs, and a single VXLAN device that maps each VLAN to its VNI"
    for cmd in (
        "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0",
        f"ip link set br0 address {rmac} up",
        f"ip link add vxlan0 type vxlan external local {local} dstport 4789 nolearning",
        "ip link set vxlan0 master br0 up",
        "bridge link set dev vxlan0 vlan_tunnel on learning off",
    ):
        router.cmd_raises(cmd)
    for vrf, table, vnis in (("vrf1", 1001, (100, 110)), ("vrf2", 1002, (200,))):
        router.net.add_l3vrf(vrf, table)
        for vni in vnis:
            add_svd_vlan_vni_mapping(router, vni, vni)
            router.cmd_raises(f"bridge vlan add vid {vni} dev br0 self")
            router.net.add_vlan(f"vlan{vni}", "br0", vni)
            router.net.attach_iface_to_l3vrf(f"vlan{vni}", vrf)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    topology = {"s1": ("r1", "r2"), "s2": ("r1", "lb1", "lb2")}
    tgen = Topogen(topology, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    plumb_vtep(r1, "10.10.10.1", "00:00:5e:00:53:01")
    plumb_vtep(tgen.gears["r2"], "10.10.10.2", "00:00:5e:00:53:02")
    r1.cmd_raises("ip link set r1-eth1 master br0")
    r1.cmd_raises("bridge vlan add vid 110 dev r1-eth1 pvid untagged")
    r1.cmd_raises("ip link add lo2 type dummy")
    r1.cmd_raises("ip link set lo2 master vrf2 up")

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, rname, "frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def wait_for(func, expected):
    _, result = topotest.run_and_expect(func, expected, count=60, wait=1)
    assert result == expected


def configure(rname, *commands):
    get_topogen().gears[rname].vtysh_cmd(
        "configure terminal\n" + "\n".join(commands), isjson=False
    )


def fib_nexthops(rname, vrf, prefix):
    "Address, interface and VNI of the nexthops that are in the FIB"
    family = "ipv6" if ":" in prefix else "ip"
    cmd = f"show {family} route vrf {vrf} {prefix} json"
    routes = get_topogen().gears[rname].vtysh_cmd(cmd, isjson=True)
    return sorted(
        (
            (nexthop.get("ip"), nexthop["interfaceName"], nexthop.get("labels"))
            for route in routes.get(prefix, [])
            for nexthop in route["nexthops"]
            if nexthop.get("fib")
        ),
        key=str,
    )


def check_multipath(count):
    "Wait for vrf2 of r1 to use the nexthops of vrf1, one per load balancer"

    def nexthops(vrf):
        return [fib_nexthops("r1", vrf, p) for p in (LB_PREFIX, LB_PREFIX6)]

    wait_for(lambda: [len(x) for x in nexthops("vrf1")], [count, count])
    wait_for(lambda: nexthops("vrf2"), nexthops("vrf1"))


def test_multipath():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("vrf2 uses both load balancers, and follows their sessions")
    check_multipath(2)
    for rname in ("lb1", "lb2"):
        configure(rname, "router bgp 64600", "neighbor 10.0.110.1 shutdown")
        check_multipath(1)
        configure(rname, "router bgp 64600", "no neighbor 10.0.110.1 shutdown")
        check_multipath(2)


def test_connected_subnet():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("vrf2 reaches the load balancers through vrf1 of the same router")
    for rname in ("r1", "r2"):
        nexthops = partial(fib_nexthops, rname, "vrf2", LB_SUBNET)
        wait_for(nexthops, [(None, "vrf1", None)])


def test_remote_vtep():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("r2 gets each route of r1 once, with the VNI of the exporting VRF")
    for vrf, prefix, vni in (("vrf2", LB_PREFIX, 100), ("vrf1", LO2_PREFIX, 200)):
        nexthops = partial(fib_nexthops, "r2", vrf, prefix)
        wait_for(nexthops, [("10.10.10.1", "vxlan0", [vni])])
    for prefix in (LB_PREFIX, LB_PREFIX6, LO2_PREFIX):
        assert evpn_type5_prefix_count(tgen.gears["r2"], prefix) == 1, prefix


def test_vpn_leak():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("vrf2 uses each load balancer once when VPN leaks the same routes")
    ipv4 = "address-family ipv4 unicast"
    export = ("rd vpn export 64600:1", "rt vpn export 64600:1", "export vpn")
    configure("r1", "router bgp 64600 vrf vrf1", ipv4, *export)
    configure(
        "r1", "router bgp 64600 vrf vrf2", ipv4, "rt vpn import 64600:1", "import vpn"
    )
    cmd = f"show bgp vrf vrf2 ipv4 unicast {LB_PREFIX} json"
    wait_for(lambda: tgen.gears["r1"].vtysh_cmd(cmd, isjson=True).get("pathCount"), 4)
    check_multipath(2)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
