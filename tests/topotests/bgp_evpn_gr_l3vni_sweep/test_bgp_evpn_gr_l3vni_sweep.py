#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Verify an L3VNI's router MAC and next hops while its VRF is still deferred."""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

VNI = 1000
RMAC = "02:00:00:00:10:{:02x}"
VTEP = "198.51.100.{}"
GONE_VTEP = 9


def build_topo(tgen):
    for name in ("PE1", "PE2"):
        tgen.add_router(name)
    tgen.add_link(tgen.gears["PE1"], tgen.gears["PE2"], "PE1-eth0", "PE2-eth0")


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for suffix, name in enumerate(("PE1", "PE2"), start=1):
        tgen.net[name].cmd_raises(f"""
ip link add vrf-blue type vrf table 10
ip link set vrf-blue up
ip link add br1000 address {RMAC.format(suffix)} type bridge stp_state 0
ip link set br1000 master vrf-blue
ip link add vxlan1000 type vxlan id {VNI} dstport 4789 local {VTEP.format(suffix)} nolearning
ip link set vxlan1000 master br1000
ip link set br1000 up
ip link set vxlan1000 up
ip route add {VTEP.format(3 - suffix)}/32 via 203.0.113.{3 - suffix} dev {name}-eth0 onlink
""")

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()

    # PE2 does not wait for a peer in its own startup window, which PE1 opened
    # before it read restart-time: open it again.
    tgen.gears["PE1"].vtysh_cmd(
        "configure terminal\nrouter bgp 101\nbgp shutdown\nno bgp shutdown\nend"
    )


def teardown_module(_mod):
    get_topogen().stop_topology()


def _kernel_entries(router, suffix):
    rmac = RMAC.format(suffix)
    neighbors = json.loads(router.cmd("ip -j neigh show dev br1000 nud all"))
    fdb = json.loads(router.cmd("bridge -j fdb show dev vxlan1000"))
    return {n["dst"] for n in neighbors if n.get("lladdr") == rmac} | {
        f["mac"]
        for f in fdb
        if f["mac"] == rmac and f.get("dst") == VTEP.format(suffix)
    }


def _all_entries(suffix):
    return {VTEP.format(suffix), f"::ffff:{VTEP.format(suffix)}", RMAC.format(suffix)}


def _expect_entries(router, suffix, expected, message):
    check = functools.partial(_kernel_entries, router, suffix)
    _, result = topotest.run_and_expect(check, expected, count=130, wait=1)
    assert result == expected, f"{message}: {result}"


def _add_kernel_entries(router, suffix):
    vtep, rmac = VTEP.format(suffix), RMAC.format(suffix)
    for nexthop in (vtep, f"::ffff:{vtep}"):
        router.net.cmd_raises(
            f"ip neigh add {nexthop} lladdr {rmac} dev br1000 nud noarp extern_learn protocol zebra"
        )
    router.net.cmd_raises(
        f"bridge fdb add {rmac} dev vxlan1000 dst {vtep} self master dynamic extern_learn"
    )


def _l3vnis(router):
    output = router.vtysh_cmd("show vrf vrf-blue vni json", isjson=True)
    return [vrf["vni"] for vrf in output.get("vrfs", [])]


def _synced(router, vrf, afi):
    """Whether zebra has the update complete of BGP for the VRF and AFI."""
    clients = router.vtysh_cmd("show zebra client json", isjson=True)
    for client in clients.get("bgp", []):
        for info in client.get("gracefulRestartInfo", []):
            for item in info["afis"]:
                if (info["vrf"], item["afi"]) == (vrf, afi):
                    return item["routeSync"]
    return None


def test_vrf_deferred_after_evpn():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe2 = tgen.gears["PE2"]
    _expect_entries(pe2, 1, _all_entries(1), "PE1 is missing before the restart")

    assert not kill_router_daemons(
        tgen, "PE2", ["zebra", "bgpd", "mgmtd"], save_config=False
    )
    _add_kernel_entries(pe2, GONE_VTEP)
    assert _kernel_entries(pe2, 1) == _all_entries(1), "lost without zebra"

    # Without the L3VNI in zebra, bgpd makes it an L2VNI first
    pe2.load_frr_config(daemons=[("zebra", "-K180"), "bgpd"])
    assert not start_router_daemons(tgen, "PE2", ["mgmtd", "zebra"])
    check = functools.partial(_l3vnis, pe2)
    _, result = topotest.run_and_expect(check, [VNI], count=30, wait=1)
    assert result == [VNI], f"zebra has the L3VNIs {result}"
    assert not start_router_daemons(tgen, "PE2", ["bgpd"])

    check = functools.partial(_synced, pe2, "default", 3)
    _, result = topotest.run_and_expect(check, True, count=130, wait=1)
    assert result, "EVPN is not complete"
    assert _synced(pe2, "vrf-blue", 1) is False, "vrf-blue did not wait"

    lost = set()

    def _vrf_synced():
        lost.update(_all_entries(1) - _kernel_entries(pe2, 1))
        return _synced(pe2, "vrf-blue", 1) and _synced(pe2, "vrf-blue", 2)

    _, result = topotest.run_and_expect(_vrf_synced, True, count=130, wait=1)
    assert result, "vrf-blue is not complete"
    assert not lost, f"removed before vrf-blue was complete: {lost}"

    _expect_entries(pe2, GONE_VTEP, set(), "entries BGP did not refresh are left")
    assert _kernel_entries(pe2, 1) == _all_entries(1), "PE1 is missing at the end"


def test_vrf_deferred_after_bgpd_restart():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe2 = tgen.gears["PE2"]
    assert not kill_router_daemons(tgen, "PE2", ["bgpd"], save_config=False)
    assert not start_router_daemons(tgen, "PE2", ["bgpd"])

    check = functools.partial(_synced, pe2, "vrf-blue", 1)
    _, result = topotest.run_and_expect(check, False, count=30, wait=1)
    assert result is False, "vrf-blue is still complete from before the restart"


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
