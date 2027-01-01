#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Verify remote neighbors that BGP refreshes right after its restart."""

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
from lib.evpn import evpn_plumb_l2vni, evpn_plumb_l3vni
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

VTEP = "198.51.100.{}"
HOST_MAC = "02:00:00:00:00:11"
HOST_IPS = {"192.0.2.11", "2001:db8::11"}
GONE_IPS = {"192.0.2.99", "2001:db8::99"}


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
        router = tgen.gears[name]
        evpn_plumb_l3vni(router, "vrf-blue", 10, 1000, VTEP.format(suffix))
        evpn_plumb_l2vni(router, 100, VTEP.format(suffix))
        router.net.cmd_raises(f"""
ip link set br100 master vrf-blue
ip route add {VTEP.format(3 - suffix)}/32 via 203.0.113.{3 - suffix} dev {name}-eth0 onlink
""")

    pe1 = tgen.gears["PE1"]
    pe1.net.cmd_raises("ip link add host1 master br100 up type dummy")
    pe1.net.cmd_raises(f"bridge fdb add {HOST_MAC} dev host1 master static")
    for address in HOST_IPS:
        pe1.net.cmd_raises(
            f"ip neigh add {address} lladdr {HOST_MAC} dev br100 nud permanent"
        )

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()

    # PE2 does not wait for a peer in its own startup window, which PE1 opened
    # before it read restart-time: open it again.
    pe1.vtysh_cmd(
        "configure terminal\nrouter bgp 101\nbgp shutdown\nno bgp shutdown\nend"
    )


def teardown_module(_mod):
    get_topogen().stop_topology()


def _remote_neighbors(router):
    neighbors = json.loads(router.cmd("ip -j neigh show dev br100 nud noarp"))
    return {n["dst"] for n in neighbors if n.get("lladdr") == HOST_MAC}


def _expect_neighbors(router, expected, message):
    check = functools.partial(_remote_neighbors, router)
    _, result = topotest.run_and_expect(check, expected, count=130, wait=1)
    assert result == expected, f"{message}: {result}"


def _evpn_synced(router):
    """Whether zebra has the update complete of BGP for EVPN."""
    clients = router.vtysh_cmd("show zebra client json", isjson=True)
    for client in clients.get("bgp", []):
        for info in client.get("gracefulRestartInfo", []):
            for item in info["afis"]:
                if (info["vrf"], item["afi"]) == ("default", 3):
                    return item["routeSync"]
    return None


def test_refresh_right_after_restart():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe2 = tgen.gears["PE2"]
    _expect_neighbors(pe2, HOST_IPS, "neighbors before the restart")

    assert not kill_router_daemons(
        tgen, "PE2", ["zebra", "bgpd", "mgmtd"], save_config=False
    )
    for address in GONE_IPS:
        pe2.net.cmd_raises(
            f"ip neigh add {address} lladdr {HOST_MAC} dev br100 nud noarp extern_learn protocol zebra"
        )
    result = _remote_neighbors(pe2)
    assert result == HOST_IPS | GONE_IPS, f"neighbors without zebra: {result}"

    pe2.load_frr_config(daemons=[("zebra", "-K180"), "bgpd"])
    assert not start_router_daemons(tgen, "PE2", ["mgmtd", "zebra", "bgpd"])

    check = functools.partial(_evpn_synced, pe2)
    _, result = topotest.run_and_expect(check, True, count=130, wait=1)
    assert result, "EVPN is not complete"

    # BGP does not send the neighbors again, so a removed one stays away
    _expect_neighbors(pe2, HOST_IPS, "neighbors after the restart")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
