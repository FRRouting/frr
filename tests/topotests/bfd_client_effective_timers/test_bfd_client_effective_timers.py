#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright 2026 6WIND
#

"""
BGP, OSPF and OSPFv3 use a BFD profile that sets 250 ms timers, while their
own BFD configuration keeps the default timers (3 x 300 ms).

Check that bgpd, ospfd and ospf6d show the timers bfdd uses in a separate
container, and that they follow a change of the profile.
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen, TopoRouter
from lib.common_config import step

pytestmark = [pytest.mark.bfdd, pytest.mark.bgpd, pytest.mark.ospfd, pytest.mark.ospf6d]


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            [
                (TopoRouter.RD_ZEBRA, None),
                (TopoRouter.RD_MGMTD, None),
                (TopoRouter.RD_BFD, None),
                (TopoRouter.RD_BGP, None),
                (TopoRouter.RD_OSPF, None),
                (TopoRouter.RD_OSPF6, None),
            ],
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def check_r1_bfd_timers(rx_tx):
    """
    Check the BFD sessions of the three protocols on r1 are up, and that each
    protocol shows its configured timers and the effective ones apart.
    """
    r1 = get_topogen().gears["r1"]
    configured = {"detectMultiplier": 3, "rxMinInterval": 300, "txMinInterval": 300}
    effective = {"detectMultiplier": 3, "rxMinInterval": rx_tx, "txMinInterval": rx_tx}

    expected = {
        "10.0.12.2": {
            "peerBfdInfo": dict(configured, status="Up"),
            "peerBfdEffectiveInfo": effective,
        }
    }
    output = json.loads(r1.vtysh_cmd("show bgp neighbors 10.0.12.2 json"))
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return "bgpd: {}".format(result)

    # ospfd names the multiplier detectionMultiplier in its own container.
    expected = {
        "interfaces": {
            "r1-eth0": {
                "peerBfdInfo": {
                    "detectionMultiplier": 3,
                    "rxMinInterval": 300,
                    "txMinInterval": 300,
                },
                "peerBfdEffectiveInfo": {"10.0.12.2": effective},
            }
        }
    }
    output = json.loads(r1.vtysh_cmd("show ip ospf interface r1-eth0 json"))
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return "ospfd: {}".format(result)

    expected = {
        "r1-eth0": {
            "peerBfdInfo": configured,
            "peerBfdEffectiveInfo": {"10.254.0.2": effective},
        }
    }
    output = json.loads(r1.vtysh_cmd("show ipv6 ospf6 interface r1-eth0 json"))
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return "ospf6d: {}".format(result)

    return None


def test_bfd_effective_timers_from_profile():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("BGP, OSPF and OSPFv3 show the 250 ms timers of profile fast")
    test_func = functools.partial(check_r1_bfd_timers, 250)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1: {}".format(result)


def test_bfd_effective_timers_follow_profile_change():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Change the timers of profile fast on r1 to 400 ms")
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
         bfd
          profile fast
           receive-interval 400
           transmit-interval 400
        """
    )

    step("BGP, OSPF and OSPFv3 show the 400 ms timers")
    test_func = functools.partial(check_r1_bfd_timers, 400)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1: {}".format(result)

    step("Restore the timers of profile fast on r1")
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
         bfd
          profile fast
           receive-interval 250
           transmit-interval 250
        """
    )
    test_func = functools.partial(check_r1_bfd_timers, 250)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1: {}".format(result)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
