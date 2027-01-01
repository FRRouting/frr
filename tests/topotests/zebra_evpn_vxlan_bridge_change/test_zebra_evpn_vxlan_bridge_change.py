#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright 2027 Free SAS
# Authored by Vincent Jardin <vjardin@free.fr>
#

"""
Check that zebra forgets the VNIs of a bridge once their VXLAN devices left it.

vxlan0 is a single VXLAN device, which maps VLAN 10 to VNI 1010. vxlan20 only
has VNI 1020, on VLAN 20. Both move from br0 to br1.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

VXLAN = {10: ("vxlan0", 1010), 20: ("vxlan20", 1020)}


def setup_module(mod):
    tgen = Topogen(lambda tgen: tgen.add_router("r1"), mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    for bridge in ("br0", "br1"):
        r1.cmd_raises(
            "ip link add {} up type bridge vlan_filtering 1 vlan_default_pvid 0".format(
                bridge
            )
        )
        for vlan in VXLAN:
            r1.cmd_raises("bridge vlan add vid {} dev {} self".format(vlan, bridge))
            r1.cmd_raises(
                "ip link add {0}.{1} link {0} up type vlan id {1}".format(bridge, vlan)
            )
    vxlan = "ip link add {} up type vxlan {} dstport {} local 10.0.0.1 nolearning"
    r1.cmd_raises(vxlan.format("vxlan0", "external", 4789))
    r1.cmd_raises(vxlan.format("vxlan20", "id 1020", 4790))
    join(r1, "br0")

    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def join(r1, bridge):
    r1.cmd_raises("ip link set vxlan0 master {}".format(bridge))
    r1.cmd_raises("bridge link set dev vxlan0 vlan_tunnel on")
    r1.cmd_raises("bridge vlan add vid 10 dev vxlan0")
    r1.cmd_raises("bridge vlan add vid 10 dev vxlan0 tunnel_info id 1010")
    r1.cmd_raises("ip link set vxlan20 master {}".format(bridge))
    r1.cmd_raises("bridge vlan add vid 20 dev vxlan20 pvid untagged")


def leave(r1):
    for vxlan, _ in VXLAN.values():
        r1.cmd_raises("ip link set {} nomaster".format(vxlan))


def check(r1, cmd, expected):
    _, diff = topotest.run_and_expect(
        lambda: topotest.router_json_cmp(r1, cmd, expected), None, count=30, wait=1
    )
    assert diff is None, "{}: {}".format(cmd, diff)


def check_bridge(r1, bridge, present):
    for vlan, (vxlan, vni) in VXLAN.items():
        check(
            r1,
            "show evpn access-vlan {} {} json".format(bridge, vlan),
            {"vxlanIf": vxlan if present else None, "vni": vni if present else None},
        )


def check_bgp(r1, present):
    check(
        r1,
        "show bgp l2vpn evpn vni json",
        {str(vni): {} if present else None for _, vni in VXLAN.values()},
    )


def test_leave_bridge():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    step("The VNIs are on the VLANs of br0")
    check_bridge(r1, "br0", True)
    check_bgp(r1, True)

    step("They are not anymore when the VXLAN devices leave br0")
    leave(r1)
    check_bridge(r1, "br0", False)

    step("bgpd does not get them again when the SVIs of br0 go down")
    for vlan in VXLAN:
        svi = "br0.{}".format(vlan)
        check(
            r1,
            "show interface {} json".format(svi),
            {svi: {"operationalStatus": "down"}},
        )
    check_bgp(r1, False)


def test_join_bridge():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    step("The VNIs are on the VLANs of br1, br0 can be deleted")
    join(r1, "br1")
    check_bridge(r1, "br1", True)
    r1.cmd_raises("ip link del br0")
    check_bgp(r1, True)

    step("The VNIs come back on br1 when the VXLAN devices leave it and join it")
    leave(r1)
    check_bridge(r1, "br1", False)
    join(r1, "br1")
    check_bridge(r1, "br1", True)
    check_bgp(r1, True)

    assert not tgen.routers_have_failure(), tgen.errors


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
