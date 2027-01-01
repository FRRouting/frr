#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
A kernel refresh of a local EVPN neighbor that changes nothing zebra tracks
(same MAC, router flag, activity and peer-sync flag) must not be sent to
bgpd again.

    h1 ---- r1 (br100: r1-eth0 + vxlan100, VNI 100)
"""

import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.evpn import evpn_plumb_l2vni
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

VNI = 100
HOST_MAC = "02:00:00:00:00:10"
HOST_IP = "10.100.0.10"
SENTINEL_IP = "10.100.0.11"
REFRESHES = 5


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_host("h1", "{}/24".format(HOST_IP), "via 10.100.0.1")
    tgen.add_link(tgen.gears["h1"], tgen.gears["r1"], "h1-eth0", "r1-eth0")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("EVPN support is required")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    h1 = tgen.gears["h1"]
    h1.cmd_raises("ip link set dev h1-eth0 down")
    h1.cmd_raises("ip link set dev h1-eth0 address {}".format(HOST_MAC))
    h1.cmd_raises("ip link set dev h1-eth0 up")

    r1 = tgen.gears["r1"]
    evpn_plumb_l2vni(r1, VNI, "10.0.0.1")
    r1.cmd_raises("ip link set dev r1-eth0 master br100")
    r1.cmd_raises("ip link set dev r1-eth0 up")
    r1.cmd_raises("ip link set dev br100 address 02:00:00:00:00:01")
    r1.cmd_raises("ip addr add 10.100.0.1/24 dev br100")

    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, None)],
    )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def macip_adds(router):
    clients = router.vtysh_cmd("show zebra client json", isjson=True).get("bgp", [])
    return sum(client["evpn"]["macIp"]["add"] for client in clients)


def neigh_advertisable(router, ip):
    output = router.vtysh_cmd(
        "show evpn arp-cache vni {} ip {} json".format(VNI, ip), isjson=True
    )
    entry = output.get(ip, output)
    if entry.get("type") != "local" or entry.get("state") != "active":
        return "{} is not an active local neighbor: {}".format(ip, output)

    output = router.vtysh_cmd(
        "show evpn mac vni {} mac {} json".format(VNI, HOST_MAC), isjson=True
    )
    if output.get(HOST_MAC, {}).get("type") != "local":
        return "{} is not a local MAC: {}".format(HOST_MAC, output)
    return None


def test_local_neigh_learned():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    h1 = tgen.gears["h1"]

    def _learn():
        h1.cmd("ping -c 1 -W 1 10.100.0.1")
        return neigh_advertisable(r1, HOST_IP)

    _, result = topotest.run_and_expect(_learn, None, count=30, wait=1)
    assert result is None, result


def test_unchanged_refresh_not_sent_to_bgp():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    before = macip_adds(r1)

    # Each state change makes the kernel notify zebra. MAC, router flag and
    # local activity stay the same, so BGP has nothing new to learn.
    for _ in range(REFRESHES):
        for state in ("stale", "reachable"):
            r1.cmd_raises(
                "ip neigh change {} lladdr {} dev br100 nud {}".format(
                    HOST_IP, HOST_MAC, state
                )
            )

    # Zebra reads netlink in order: once this new neighbor is known, every
    # refresh above has been handled too. Being new, it is sent once.
    r1.cmd_raises(
        "ip neigh replace {} lladdr {} dev br100 nud reachable".format(
            SENTINEL_IP, HOST_MAC
        )
    )
    _, result = topotest.run_and_expect(
        partial(neigh_advertisable, r1, SENTINEL_IP), None, count=30, wait=1
    )
    assert result is None, result

    after = macip_adds(r1)
    assert after == before + 1, (
        "{} MAC/IP adds sent to bgpd for {} unchanged refreshes of {} "
        "and one new neighbor, expected 1".format(
            after - before, REFRESHES * 2, HOST_IP
        )
    )


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
