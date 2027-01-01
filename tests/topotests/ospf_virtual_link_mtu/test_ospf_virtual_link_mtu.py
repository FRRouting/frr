#!/usr/bin/env python
# SPDX-License-Identifier: ISC

r"""
test_ospf_virtual_link_mtu.py: Test that a virtual link uses the MTU of its
outgoing interface. It used to have a fixed MTU of 1500: over a transit area
with a smaller MTU, a Database Description packet filled up to that size could
not be sent (EMSGSIZE), and the neighbors stayed in Exchange.

          area 0.0.0.1                 area 0.0.0.1
    +----+  10.1.12.0/24   +----+  10.1.23.0/24   +----+
    | r1 |-----------------| r2 |-----------------| r3 |
    +----+ eth0       eth0 +----+ eth1       eth0 +----+
     lo 10.0.0.1/32 (area 0)            lo 10.0.0.3/32 (area 0)
     dummy0 (area 2), 100 prefixes
        \______________ virtual-link (area 0.0.0.1) _______/

The virtual link is configured once r1 has originated its 100 summaries in the
backbone, so that the first Database Description packet of r1 that carries LSA
headers is a full one.
"""

import os
import sys
import json
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.ospfd]

MTU = 1400
PREFIXES = 100


def build_topo(tgen):
    "Build function"

    for rname in ["r1", "r2", "r3"]:
        tgen.add_router(rname)

    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"])
    tgen.add_link(tgen.gears["r2"], tgen.gears["r3"])


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, ifname in [
        ("r1", "r1-eth0"),
        ("r2", "r2-eth0"),
        ("r2", "r2-eth1"),
        ("r3", "r3-eth0"),
    ]:
        tgen.gears[rname].run("ip link set {} mtu {}".format(ifname, MTU))

    r1 = tgen.gears["r1"]
    r1.run("ip link add dummy0 type dummy")
    r1.run("ip link set dummy0 up")
    for i in range(PREFIXES):
        r1.run("ip addr add 10.2.{}.1/24 dev dummy0".format(i))

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def _summaries(router, count):
    output = json.loads(router.vtysh_cmd("show ip ospf database summary json"))
    areas = output.get("summaryLinkStates", {}).get("areas", {})
    found = len(areas.get("0.0.0.0", []))
    return None if found >= count else "{} summaries".format(found)


def _neighbors_full(router, count):
    output = json.loads(router.vtysh_cmd("show ip ospf neighbor json"))
    states = [n["nbrState"] for nbrs in output["neighbors"].values() for n in nbrs]
    if len([s for s in states if s.startswith("Full")]) == count:
        return None
    return "neighbors {}".format(states)


def _vlink_state(router):
    output = json.loads(router.vtysh_cmd("show ip ospf interface VLINK0 json"))
    expected = {
        "interfaces": {
            "VLINK0": {
                "state": "Point-To-Point",
                "nbrAdjacentCount": 1,
            }
        }
    }
    return topotest.json_cmp(output, expected)


def test_transit_area_converges():
    "r1, r2 and r3 are adjacent in the transit area"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname, count in [("r1", 1), ("r2", 2), ("r3", 1)]:
        test_func = functools.partial(_neighbors_full, tgen.gears[rname], count)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "{}: {}".format(rname, result)


def test_backbone_database_is_large():
    "r1 has enough LSAs in the backbone to fill a packet"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        "configure terminal\ninterface dummy0\nip ospf area 0.0.0.2\n"
        "ip ospf passive\n"
    )
    test_func = functools.partial(_summaries, r1, PREFIXES)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1: {} in the backbone".format(result)


def test_virtual_link_full():
    "The virtual link comes up over the small MTU"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname, peer in [("r1", "3.3.3.3"), ("r3", "1.1.1.1")]:
        tgen.gears[rname].vtysh_cmd(
            "configure terminal\nrouter ospf\narea 0.0.0.1 virtual-link {} "
            "hello-interval 1 dead-interval 4\n".format(peer)
        )

    for rname in ["r1", "r3"]:
        router = tgen.gears[rname]
        test_func = functools.partial(_vlink_state, router)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "{}: VLINK0 is not up: {}\n{}".format(
            rname, result, router.vtysh_cmd("show ip ospf neighbor")
        )

        output = json.loads(router.vtysh_cmd("show ip ospf interface VLINK0 json"))
        mtu = output["interfaces"]["VLINK0"]["mtuBytes"]
        assert mtu == MTU, "{}: VLINK0 has an MTU of {}".format(rname, mtu)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
