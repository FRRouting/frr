#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_zebra_stale_evpn_sweep.py
#
# Copyright (c) 2026 by NVIDIA Corporation
#

"""
Test the on-demand sweep of stale EVPN entries:

    zebra stale sweep evpn [vni <all|VNI> [vtep [IP] | mac [MAC] | ip [IP] |
                                           rmac [MAC] | next-hop [IP]]] [json]

zebra runs with -K 600, so after a restart it restores the remote VTEPs,
MACs, neighbors, router MACs and next-hops it finds in the kernel and only
removes them 10 minutes later unless BGP refreshes them.  The test kills
zebra and bgpd, leaves such entries in the kernel for two L2VNIs and one
L3VNI, restarts the daemons with no BGP peer, and checks that each form of
the command removes exactly the selected entries from zebra and the kernel.
"""

import json
import os
import sys
import time
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons, step
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]

LOCAL_VTEP = "192.0.2.1"
VTEP1 = "192.0.2.10"
VTEP2 = "192.0.2.11"

# L2VNI -> (bridge, SVI address)
L2VNI = {100: ("br100", "198.51.100.1/24"), 200: ("br200", "203.0.113.1/24")}
L3VNI = 4001

# Remote entries left in the kernel while zebra is down
VTEPS = [(100, VTEP1), (100, VTEP2), (200, VTEP1)]
MACS = [
    (100, "00:00:5e:00:53:01", VTEP1),
    (100, "00:00:5e:00:53:02", VTEP2),
    (100, "00:00:5e:00:53:03", VTEP1),
    (200, "00:00:5e:00:53:04", VTEP1),
]
NEIGHS = [
    (100, "198.51.100.51", "00:00:5e:00:53:01"),
    (100, "198.51.100.52", "00:00:5e:00:53:02"),
    (200, "203.0.113.54", "00:00:5e:00:53:04"),
]
RMACS = [("00:00:5e:00:53:a1", VTEP1), ("00:00:5e:00:53:a2", VTEP2)]
NEXTHOPS = [(VTEP1, "00:00:5e:00:53:a1"), (VTEP2, "00:00:5e:00:53:a2")]

ZEBRA_L3VNI_CONFIG = """
configure terminal
vrf red
 vni {}
exit-vrf
""".format(L3VNI)

BGP_CONFIG = """
configure terminal
router bgp 65001
 bgp router-id {}
 no bgp default ipv4-unicast
 address-family l2vpn evpn
  advertise-all-vni
 exit-address-family
""".format(LOCAL_VTEP)


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_switch("s1").add_link(tgen.gears["r1"])


def _add_vni(router, vni, bridge, master=None):
    vxlan = "vxlan{}".format(vni)
    router.cmd_raises("ip link add {} type bridge".format(bridge))
    router.cmd_raises(
        "ip link add {} type vxlan id {} local {} dstport 4789 nolearning".format(
            vxlan, vni, LOCAL_VTEP
        )
    )
    router.cmd_raises("ip link set {} master {}".format(vxlan, bridge))
    if master:
        router.cmd_raises("ip link set {} master {}".format(bridge, master))
    router.cmd_raises("ip link set {} up".format(bridge))
    router.cmd_raises("ip link set {} up".format(vxlan))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.run("ip link add red type vrf table 10")
    r1.run("ip link set red up")
    for vni, (bridge, address) in L2VNI.items():
        _add_vni(r1, vni, bridge)
        r1.cmd_raises("ip addr add {} dev {}".format(address, bridge))
    _add_vni(r1, L3VNI, "br{}".format(L3VNI), master="red")

    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        [
            (TopoRouter.RD_ZEBRA, "-K 600"),
            (TopoRouter.RD_MGMTD, None),
            (TopoRouter.RD_BGP, None),
        ],
    )
    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def _json(router, cmd):
    return json.loads(router.vtysh_cmd(cmd))


def _zebra_has(router, kind, vni, key):
    "Whether zebra holds the remote entry key of the given kind in vni"
    cmd = {
        "vtep": "show evpn vni {} json",
        "mac": "show evpn mac vni {} json",
        "ip": "show evpn arp-cache vni {} json",
        "rmac": "show evpn rmac vni {} json",
        "next-hop": "show evpn next-hops vni {} json",
    }[kind]
    return '"{}"'.format(key) in json.dumps(_json(router, cmd.format(vni)))


def _kernel_has(router, kind, vni, key):
    "Whether the kernel holds the entry zebra installs for it"
    if kind == "vtep":
        out = router.run("bridge fdb show dev vxlan{}".format(vni))
        return "00:00:00:00:00:00 dst {} ".format(key) in out
    if kind in ("mac", "rmac"):
        return key in router.run("bridge fdb show dev vxlan{}".format(vni))
    if kind == "ip":
        bridge = L2VNI[vni][0]
    else:
        bridge = "br{}".format(vni)
    return router.run("ip neigh show {} dev {}".format(key, bridge)).strip() != ""


def _all_entries():
    "Every injected entry as (kind, vni, key)"
    entries = [("vtep", vni, ip) for vni, ip in VTEPS]
    entries += [("mac", vni, mac) for vni, mac, _ in MACS]
    entries += [("ip", vni, ip) for vni, ip, _ in NEIGHS]
    entries += [("rmac", L3VNI, mac) for mac, _ in RMACS]
    entries += [("next-hop", L3VNI, ip) for ip, _ in NEXTHOPS]
    return entries


def _check_entries(router, gone):
    """None when every entry in gone is removed and all others remain."""
    for entry in _all_entries():
        expect = entry not in gone
        if _zebra_has(router, *entry) != expect:
            return "zebra {} {}".format("lacks" if expect else "still has", entry)
        if _kernel_has(router, *entry) != expect:
            return "kernel {} {}".format("lacks" if expect else "still has", entry)
    return None


def _expect_entries(router, gone, count=60):
    test_func = partial(_check_entries, router, gone)
    _, result = topotest.run_and_expect(test_func, None, count=count, wait=1)
    assert result is None, result


def _vtysh(router, cmd):
    "Run a sweep command, retrying while zebra's rib work queue drains"
    for _ in range(30):
        out = router.vtysh_cmd(cmd)
        if "still queued" not in out:
            break
        time.sleep(1)
    return out


def _sweep(router, args):
    cmd = "zebra stale sweep evpn {} json".format(args).replace("  ", " ")
    return json.loads(_vtysh(router, cmd))["evpn"]


def _counts(vteps=0, macs=0, neighs=0, rmacs=0, nhs=0):
    return {
        "vtepsSwept": vteps,
        "macsSwept": macs,
        "neighborsSwept": neighs,
        "routerMacsSwept": rmacs,
        "nextHopsSwept": nhs,
    }


GONE = set()


def _swept(*entries):
    GONE.update(entries)
    return GONE


def test_vnis_up():
    "zebra knows both L2VNIs and the L3VNI"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    def _vnis():
        out = _json(r1, "show evpn vni json")
        return all(str(vni) in out for vni in list(L2VNI) + [L3VNI])

    _, result = topotest.run_and_expect(_vnis, True, count=60, wait=1)
    assert result, "VNIs not up: {}".format(r1.vtysh_cmd("show evpn vni"))


def test_create_stale_entries():
    "Restart zebra with remote EVPN entries in the kernel; they stay stale"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    step("Kill zebra and bgpd")
    kill_router_daemons(tgen, "r1", ["bgpd", "zebra"], save_config=False)

    step("Leave the entries zebra installs for remote EVPN state in the kernel")
    for vni, ip in VTEPS:
        r1.cmd_raises(
            "bridge fdb append 00:00:00:00:00:00 dev vxlan{} dst {}".format(vni, ip)
        )
    fdb = [(vni, mac, vtep) for vni, mac, vtep in MACS]
    fdb += [(L3VNI, mac, vtep) for mac, vtep in RMACS]
    for vni, mac, vtep in fdb:
        r1.cmd_raises(
            "bridge fdb replace {} dev vxlan{} dst {} master self extern_learn dynamic".format(
                mac, vni, vtep
            )
        )
    neighs = [(L2VNI[vni][0], ip, mac) for vni, ip, mac in NEIGHS]
    neighs += [("br{}".format(L3VNI), ip, mac) for ip, mac in NEXTHOPS]
    for dev, ip, mac in neighs:
        r1.cmd_raises(
            "ip neigh replace {} lladdr {} dev {} extern_learn nud noarp proto zebra".format(
                ip, mac, dev
            )
        )

    step("Restart zebra (-K 600) and give it the L3VNI before EVPN is enabled")
    start_router_daemons(tgen, "r1", ["zebra"])
    r1.vtysh_multicmd(ZEBRA_L3VNI_CONFIG)

    def _l3vni():
        return '"vni":{}'.format(L3VNI) in r1.vtysh_cmd("show vrf vni json").replace(
            " ", ""
        )

    _, result = topotest.run_and_expect(_l3vni, True, count=30, wait=1)
    assert result, r1.vtysh_cmd("show vrf vni")

    step("Start bgpd with no peer: zebra re-reads the kernel and keeps the entries")
    start_router_daemons(tgen, "r1", ["bgpd"])
    r1.vtysh_multicmd(BGP_CONFIG)
    _expect_entries(r1, set())


def test_sweep_errors():
    "Unknown VNIs and entry kinds that do not match the VNI type are rejected"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    out = _vtysh(r1, "zebra stale sweep evpn vni 999")
    assert "% VNI 999 not found" in out, out
    out = _vtysh(r1, "zebra stale sweep evpn vni 100 rmac")
    assert "% VNI 100 is an L2VNI" in out, out
    out = _vtysh(r1, "zebra stale sweep evpn vni 100 next-hop {}".format(VTEP1))
    assert "% VNI 100 is an L2VNI" in out, out
    for kind in ("vtep", "mac", "ip"):
        out = _vtysh(r1, "zebra stale sweep evpn vni {} {}".format(L3VNI, kind))
        assert "% VNI {} is an L3VNI".format(L3VNI) in out, out
    _expect_entries(r1, set(), count=5)


def test_sweep_neighbor():
    "evpn vni 100 ip IP removes only that neighbor; an unknown IP removes none"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    assert _sweep(r1, "vni 100 ip 198.51.100.99") == _counts()
    assert _sweep(r1, "vni 100 ip 198.51.100.51") == _counts(neighs=1)
    _expect_entries(r1, _swept(("ip", 100, "198.51.100.51")))


def test_sweep_mac():
    "evpn vni 100 mac MAC removes only that MAC"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    assert _sweep(r1, "vni 100 mac 00:00:5e:00:53:01") == _counts(macs=1)
    _expect_entries(r1, _swept(("mac", 100, "00:00:5e:00:53:01")))


def test_sweep_vtep():
    "evpn vni 100 vtep IP removes that VTEP from VNI 100 only"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    assert _sweep(r1, "vni 100 vtep {}".format(VTEP2)) == _counts(vteps=1)
    _expect_entries(r1, _swept(("vtep", 100, VTEP2)))


def test_sweep_kind_in_vni():
    "evpn vni 100 ip / mac remove every stale entry of that kind in VNI 100"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    assert _sweep(r1, "vni 100 ip") == _counts(neighs=1)
    _swept(("ip", 100, "198.51.100.52"))
    assert _sweep(r1, "vni 100 mac") == _counts(macs=2)
    _expect_entries(
        r1,
        _swept(("mac", 100, "00:00:5e:00:53:02"), ("mac", 100, "00:00:5e:00:53:03")),
    )


def test_sweep_l3vni():
    "evpn vni 4001 rmac MAC / next-hop [IP] on the L3VNI"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    rmac = RMACS[0][0]
    assert _sweep(r1, "vni {} rmac {}".format(L3VNI, rmac)) == _counts(rmacs=1)
    _swept(("rmac", L3VNI, rmac))
    assert _sweep(r1, "vni {} next-hop {}".format(L3VNI, VTEP2)) == _counts(nhs=1)
    _swept(("next-hop", L3VNI, VTEP2))
    assert _sweep(r1, "vni {} next-hop".format(L3VNI)) == _counts(nhs=1)
    _expect_entries(r1, _swept(("next-hop", L3VNI, VTEP1)))


def test_sweep_vni():
    "evpn vni 100 removes what is left in VNI 100 and nothing else"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    assert _sweep(r1, "vni 100") == _counts(vteps=1)
    _expect_entries(r1, _swept(("vtep", 100, VTEP1)))


def test_sweep_vni_all_entry():
    "evpn vni all ip IP finds the neighbor in any L2VNI"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    assert _sweep(r1, "vni all ip 203.0.113.54") == _counts(neighs=1)
    _expect_entries(r1, _swept(("ip", 200, "203.0.113.54")))


def test_sweep_evpn_all():
    "evpn removes everything left; a second run and the full sweep find nothing"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    out = _vtysh(r1, "zebra stale sweep evpn")
    expect = (
        "Swept 1 VTEP(s), 1 MAC(s), 0 neighbor(s), 1 router MAC(s) and 0 next-hop(s)"
    )
    assert out.strip() == expect, out
    _expect_entries(r1, set(_all_entries()))

    assert _sweep(r1, "vni all") == _counts()
    assert _sweep(r1, "") == _counts()
    out = json.loads(_vtysh(r1, "zebra stale sweep json"))
    assert out["evpn"] == _counts(), out


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
