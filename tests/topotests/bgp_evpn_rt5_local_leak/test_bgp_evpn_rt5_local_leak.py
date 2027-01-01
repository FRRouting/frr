#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright 2026 Free SAS
# Authored by Vincent Jardin <vjardin@free.fr>
#

"""
Check that a VRF imports the EVPN type-5 routes exported by another VRF of the
same router (https://github.com/FRRouting/frr/issues/17920).

    h1 --- vrf1 (L3VNI 100) r1 vrf2 (L3VNI 200) --- lo2

vrf1 and vrf2 import the route-target of each other. They have the same AS,
which is not the one of the EVPN instance. h1 is an iBGP unicast peer in vrf1,
the nexthop of its route 203.0.113.2/32 is recursive.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.checkping import check_ping
from lib.common_config import step
from lib.evpn import evpn_plumb_l3vni, evpn_type5_prefix_count
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

H1_PREFIXES = ("203.0.113.1/32", "203.0.113.2/32", "2001:db8:1::1/128")
LO2_PREFIX = "192.0.2.2/32"

LEAKED_FROM_VRF1 = {
    "distance": 200,
    "nexthops": [{"fib": True, "interfaceName": "r1-eth0", "vrf": "vrf1"}],
}
LEAKED_FROM_VRF2 = {
    "nexthops": [{"fib": True, "directlyConnected": True, "vrf": "vrf2"}],
}


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen({"s1": ("r1", "h1")}, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    for vrf, table, vni in (("vrf1", 1001, 100), ("vrf2", 1002, 200)):
        evpn_plumb_l3vni(r1, vrf, table, vni, "192.168.100.1")
        r1.cmd_raises("ip link set br{} address 00:00:5e:00:53:01".format(vni))
    r1.cmd_raises("ip link set r1-eth0 master vrf1")
    r1.cmd_raises("ip link add lo2 type dummy")
    r1.cmd_raises("ip link set lo2 master vrf2 up")

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, rname, "frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def check_route(rname, vrf, prefix, expected):
    "Wait for the BGP route to be installed as expected, or to be absent if None"
    router = get_topogen().gears[rname]
    family = "ipv6" if ":" in prefix else "ip"
    cmd = "show {} route vrf {} {} json".format(family, vrf, prefix)
    if expected is not None:
        expected = [dict(expected, protocol="bgp", installed=True)]
    _, diff = topotest.run_and_expect(
        lambda: topotest.json_cmp(
            router.vtysh_cmd(cmd, isjson=True), {prefix: expected}
        ),
        None,
        count=60,
        wait=1,
    )
    assert diff is None, "{}: {}: {}".format(rname, cmd, diff)


def check_vrf2(expected):
    for prefix in H1_PREFIXES:
        check_route("r1", "vrf2", prefix, expected)


def configure(rname, *commands):
    get_topogen().gears[rname].vtysh_cmd(
        "configure terminal\n" + "\n".join(commands), isjson=False
    )


def test_import():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("vrf2 imports the routes of h1 from vrf1, vrf1 the route of vrf2")
    check_vrf2(LEAKED_FROM_VRF1)
    check_route("r1", "vrf1", LO2_PREFIX, LEAKED_FROM_VRF2)

    step("h1 and vrf2 reach each other")
    check_route("h1", "default", LO2_PREFIX, {"nexthops": [{"ip": "10.0.110.1"}]})
    check_ping("r1", "203.0.113.1", True, 10, 1, source_addr="192.0.2.2", vrf="vrf2")

    step("The imported routes are not exported again")
    for prefix in H1_PREFIXES + (LO2_PREFIX,):
        assert evpn_type5_prefix_count(tgen.gears["r1"], prefix) == 1, prefix


def test_import_route_target():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    evpn = ("router bgp 64600 vrf vrf2", "address-family l2vpn evpn")
    configure("r1", *evpn, "no route-target import 64600:100")
    check_vrf2(None)
    configure("r1", *evpn, "route-target import 64600:100")
    check_vrf2(LEAKED_FROM_VRF1)


def test_withdraw():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    configure("h1", "router bgp 64600", "neighbor 10.0.110.1 shutdown")
    check_vrf2(None)
    configure("h1", "router bgp 64600", "no neighbor 10.0.110.1 shutdown")
    check_vrf2(LEAKED_FROM_VRF1)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
