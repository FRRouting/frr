#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Verify an L3VNI's router MAC and next hops across a graceful start of zebra."""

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


def _zebra_entries(router, vni_type):
    vni = router.vtysh_cmd(f"show evpn vni {VNI} json", isjson=True)
    if vni.get("type") != vni_type:
        return f"VNI type is {vni.get('type')}"

    if vni_type == "L2":
        macs = router.vtysh_cmd(f"show evpn mac vni {VNI} json", isjson=True)
        neighbors = router.vtysh_cmd(f"show evpn arp-cache vni {VNI} json", isjson=True)
        macs = macs.get("macs", {})
    else:
        macs = router.vtysh_cmd(f"show evpn rmac vni {VNI} json", isjson=True)
        neighbors = router.vtysh_cmd(f"show evpn next-hops vni {VNI} json", isjson=True)

    known = _all_entries(1) | _all_entries(GONE_VTEP)
    return known & (set(macs) | set(neighbors))


def _configure_vni(router, command):
    # mgmtd refuses configuration while a daemon that connects to it reads its own
    def _refused():
        config = f"configure terminal\nvrf vrf-blue\n{command}\nend"
        return "% " in router.vtysh_cmd(config)

    _, refused = topotest.run_and_expect(_refused, False, count=30, wait=1)
    assert not refused, f"'{command}' was refused"


def test_vni_unmapped_and_mapped():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe2 = tgen.gears["PE2"]
    _expect_entries(pe2, 1, _all_entries(1), "PE1 is missing before the change")

    _configure_vni(pe2, f"no vni {VNI}")
    _expect_entries(pe2, 1, set(), "entries are left without the L3VNI")
    check = functools.partial(pe2.cmd, "ip route show vrf vrf-blue 192.0.2.1")
    _, result = topotest.run_and_expect(check, "", count=130, wait=1)
    assert result == "", f"PE1's route is left without the L3VNI: {result}"

    _configure_vni(pe2, f"vni {VNI}")
    _expect_entries(pe2, 1, _all_entries(1), "PE1 is missing after the change")


@pytest.mark.parametrize("mapping", ["before-bgp", "after-bgp"])
def test_graceful_start(mapping):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1, pe2 = tgen.gears["PE1"], tgen.gears["PE2"]
    everything = _all_entries(1) | _all_entries(GONE_VTEP)

    _expect_entries(pe2, 1, _all_entries(1), "PE1 is missing before the restart")

    assert not kill_router_daemons(
        tgen, "PE2", ["zebra", "bgpd", "mgmtd"], save_config=False
    )
    # PE2 must not refresh anything before the VNI is mapped
    pe1.vtysh_cmd(
        "configure terminal\nrouter bgp 101\nneighbor 203.0.113.2 shutdown\nend"
    )
    try:
        _add_kernel_entries(pe2, GONE_VTEP)
        assert _kernel_entries(pe2, 1) == _all_entries(1), "lost without zebra"

        pe2.load_frr_config(daemons=[("zebra", "-K120"), "bgpd"])
        pe2.net.cmd_raises(f"sed -i '/^ vni {VNI}$/d' /etc/frr/frr.conf")
        if mapping == "before-bgp":
            assert not start_router_daemons(tgen, "PE2", ["mgmtd", "zebra"])
            _configure_vni(pe2, f"vni {VNI}")
            assert not start_router_daemons(tgen, "PE2", ["bgpd"])
        else:
            assert not start_router_daemons(tgen, "PE2", ["mgmtd", "zebra", "bgpd"])
            check = functools.partial(_zebra_entries, pe2, "L2")
            _, result = topotest.run_and_expect(check, everything, count=30, wait=1)
            assert result == everything, f"not read into the L2VNI: {result}"
            _configure_vni(pe2, f"vni {VNI}")

        check = functools.partial(_zebra_entries, pe2, "L3")
        _, result = topotest.run_and_expect(check, everything, count=30, wait=1)
        assert result == everything, f"not in the L3VNI: {result}"
        for suffix in (1, GONE_VTEP):
            assert _kernel_entries(pe2, suffix) == _all_entries(suffix)
    finally:
        pe1.vtysh_cmd(
            "configure terminal\nrouter bgp 101\nno neighbor 203.0.113.2 shutdown\nend"
        )

    _expect_entries(pe2, GONE_VTEP, set(), "entries BGP did not refresh are left")
    _expect_entries(pe2, 1, _all_entries(1), "PE1 is missing after the restart")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
