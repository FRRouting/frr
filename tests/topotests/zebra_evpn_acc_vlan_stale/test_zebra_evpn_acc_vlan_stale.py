#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Check the VLAN <-> VxLAN association in the EVPN access-vlan cache
(acc_bd->vxlan_zif) when several VNIs map the same access VLAN.

When two VxLAN interfaces map the same access VLAN, the second one only
bumped acc_bd->vni_refcnt. When the first one left the VLAN,
zebra_evpn_vl_vxl_deref() only decremented the counter and acc_bd kept
pointing to the interface that left.

test_acc_vlan_stale_after_vlan_move:
    The first VxLAN moves to another VLAN, and the access VLAN must then
    be owned by the remaining VxLAN.
"""

import os
import sys
import json
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

VTEP_IP = "10.0.0.1"


def build_topo(tgen):
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    for cmd in [
        "ip link add br0 type bridge vlan_filtering 1 stp_state 0",
        "ip link set br0 up",
    ]:
        r1.run(cmd)

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def add_vxlan(router, name, vni, vid, dstport=4789):
    "Traditional (per-VNI) VxLAN, enslaved to br0 with vid as access VLAN."
    for cmd in [
        "ip link add {} type vxlan id {} local {} dstport {} nolearning".format(
            name, vni, VTEP_IP, dstport
        ),
        "ip link set {} master br0".format(name),
        "bridge link set dev {} learning off".format(name),
        "bridge vlan del vid 1 dev {}".format(name),
        "bridge vlan add vid {} dev br0 self".format(vid),
        "bridge vlan add vid {} pvid untagged dev {}".format(vid, name),
        "ip link set {} up".format(name),
    ]:
        router.run(cmd)


def check_acc_vlan(router, vid, expected):
    output = json.loads(
        router.vtysh_cmd("show evpn access-vlan br0 {} json".format(vid))
    )
    return topotest.json_cmp(output, expected)


def wait_acc_vlan(router, vid, expected, msg):
    test_func = partial(check_acc_vlan, router, vid, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "{}: {}".format(msg, result)


def wait_shared_acc_vlan(router, vid, owner, other):
    """
    Wait until 'other' is up and has been accounted on the access VLAN
    still owned by 'owner'. vniCount >= 2: it was over-counted before the fix.
    """

    def _check():
        out = json.loads(
            router.vtysh_cmd("show evpn access-vlan br0 {} json".format(vid))
        )
        if out.get("vxlanIf") != owner or out.get("vniCount", 0) < 2:
            return "access-vlan {}: {}".format(vid, out)
        intf = json.loads(router.vtysh_cmd("show interface {} json".format(other)))
        if intf.get(other, {}).get("administrativeStatus") != "up":
            return "{} not up in zebra".format(other)
        return None

    _, result = topotest.run_and_expect(_check, None, count=30, wait=1)
    assert result is None, "VLAN {} not shared yet: {}".format(vid, result)


def check_zebra_alive(tgen):
    if tgen.routers_have_failure():
        pytest.fail("zebra/bgpd crashed: {}".format(tgen.errors))


def test_evpn_enabled():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # "show evpn json" is an empty object while EVPN is disabled
    def _evpn_enabled():
        output = json.loads(r1.vtysh_cmd("show evpn json"))
        return None if output else "EVPN disabled"

    _, result = topotest.run_and_expect(_evpn_enabled, None, count=30, wait=1)
    assert result is None, "EVPN advertise-all-vni not active in zebra"


def test_acc_vlan_stale_after_vlan_move():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # vxlan1000 owns VLAN 10, vxlan2000 then only bumps the refcount
    add_vxlan(r1, "vxlan1000", 1000, 10)
    wait_acc_vlan(r1, 10, {"vxlanIf": "vxlan1000", "vni": 1000},
                  "VLAN 10 not mapped to vxlan1000")
    add_vxlan(r1, "vxlan2000", 2000, 10)
    wait_shared_acc_vlan(r1, 10, "vxlan1000", "vxlan2000")

    logger.info("Move vxlan1000 from VLAN 10 to VLAN 20")
    r1.run("bridge vlan add vid 20 dev br0 self")
    r1.run("bridge vlan add vid 20 pvid untagged dev vxlan1000")
    r1.run("bridge vlan del vid 10 dev vxlan1000")
    wait_acc_vlan(r1, 20, {"vxlanIf": "vxlan1000", "vni": 1000},
                  "VLAN 20 not mapped to vxlan1000")

    # Flap the remaining VxLAN: goes through zebra_evpn_vl_vxl_ref()
    r1.run("ip link set vxlan2000 down")
    r1.run("ip link set vxlan2000 up")
    check_zebra_alive(tgen)

    # Bug: acc_bd(10) still points to vxlan1000 / VNI 1000
    wait_acc_vlan(r1, 10, {"vxlanIf": "vxlan2000", "vni": 2000},
                  "VLAN 10 still bound to the VxLAN that left it")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
