#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Andrew Luebke
#

"""
"clear ip ospf vrf NAME neighbor" and "clear ip ospf vrf NAME process" must
leave the OSPF instances of the other VRFs alone.

r1 and r2 have one link in the default VRF and one in VRF blue. VRF red has no
OSPF instance.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.ospfd]


def build_topo(tgen):
    for router in ("r1", "r2"):
        tgen.add_router(router)

    for switch in ("s1", "s2"):
        tgen.add_switch(switch)
        tgen.gears[switch].add_link(tgen.gears["r1"])
        tgen.gears[switch].add_link(tgen.gears["r2"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for name, router in tgen.routers().items():
        router.net.add_l3vrf("blue", 100)
        router.net.attach_iface_to_l3vrf(f"{name}-eth1", "blue")
        router.net.add_l3vrf("red", 101)
        router.load_frr_config()

    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def uptime(vrf):
    "Milliseconds since r1's adjacency in the VRF came up, 0 when it isn't full"
    r1 = get_topogen().gears["r1"]
    output = r1.vtysh_cmd(f"show ip ospf vrf {vrf} neighbor json", isjson=True)
    router_id = "10.0.1.2" if vrf == "blue" else "10.0.0.2"
    neighbors = output.get(vrf, {}).get("neighbors", {})
    neighbor = neighbors.get(router_id, [{}])[0]
    if not neighbor.get("nbrState", "").startswith("Full"):
        return 0
    return neighbor.get("upTimeInMsec", 0)


@pytest.mark.parametrize("what", ["neighbor", "process"])
@pytest.mark.parametrize("vrf", ["blue", "red"])
def test_clear_only_one_vrf(vrf, what):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def old_adjacencies():
        return min(uptime("default"), uptime("blue")) > 5000

    _, result = topotest.run_and_expect(old_adjacencies, True, count=60, wait=1)
    assert result is True, "The adjacencies did not stay up for 5 seconds"

    start = time.monotonic()
    tgen.gears["r1"].vtysh_cmd(f"clear ip ospf vrf {vrf} {what}")

    def is_older(name):
        "Is the adjacency in the VRF older than the clear command?"
        age = uptime(name)
        return age > (time.monotonic() - start) * 1000 + 1000

    def survivors():
        return [name for name in ("default", "blue") if is_older(name)]

    expected = ["default"] if vrf == "blue" else ["default", "blue"]
    _, result = topotest.run_and_expect(survivors, expected, count=10, wait=1)
    assert result == expected, f"clear ip ospf vrf {vrf} {what} reset the wrong VRFs"


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", "-v", __file__]))
