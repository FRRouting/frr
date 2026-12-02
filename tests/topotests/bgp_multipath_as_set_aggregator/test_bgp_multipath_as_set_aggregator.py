#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

"""
With `bgp bestpath as-path multipath-relax as-set`, r1 merges the r2 and r3
paths into an AS_SET. r1 is the aggregating speaker, hence the AGGREGATORs
of the contributing paths MUST NOT be carried (RFC 4271 9.2.2.2) and r1
attaches its own (RFC 4271 5.1.7, RFC 9774 6.1).

         r2 (AGGREGATOR 65102 10.255.0.12)
          \\
           r1 ---- r4
          /
         r3 (AGGREGATOR 65103 10.255.0.13)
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
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

PREFIX = "10.10.10.10/32"


def build_topo(tgen):
    for routern in range(1, 5):
        tgen.add_router("r{}".format(routern))

    for routern in range(2, 5):
        switch = tgen.add_switch("s{}".format(routern))
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears["r{}".format(routern)])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _bgp_check_prefix(router, expected):
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 unicast {} json".format(PREFIX))
    )
    return topotest.json_cmp(output, expected)


def _bgp_wait_for(router, expected, msg):
    test_func = functools.partial(_bgp_check_prefix, router, expected)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, msg


def test_bgp_multipath_as_set_aggregator():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r4 = tgen.gears["r4"]

    step("Check if r1 has both paths as multipaths, r2 is the bestpath")
    _bgp_wait_for(
        r1,
        {
            "paths": [
                {
                    "aspath": {"string": "65002"},
                    "aggregatorAs": 65102,
                    "aggregatorId": "10.255.0.12",
                    "multipath": True,
                    "bestpath": {"overall": True},
                },
                {
                    "aspath": {"string": "65003"},
                    "aggregatorAs": 65103,
                    "aggregatorId": "10.255.0.13",
                    "multipath": True,
                },
            ]
        },
        "r1 does not have both paths as multipaths",
    )

    step("Check if r4 receives an AS_SET with AGGREGATOR set to r1")
    _bgp_wait_for(
        r4,
        {
            "paths": [
                {
                    "aspath": {"string": "65000 {65002,65003}"},
                    "aggregatorAs": 65000,
                    "aggregatorId": "10.255.0.1",
                    "atomicAggregate": None,
                }
            ]
        },
        "r4 did not receive r1's AGGREGATOR with the merged AS_SET",
    )


def test_bgp_multipath_as_set_aggregator_reject_as_sets():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r4 = tgen.gears["r4"]

    step("Enable `bgp reject-as-sets` on r1 (brief aggregation on egress)")
    r1.vtysh_cmd(
        """
    configure terminal
     router bgp 65000
      bgp reject-as-sets
    """
    )

    step("Check if r4 receives ATOMIC_AGGREGATE and AGGREGATOR set to r1")
    _bgp_wait_for(
        r4,
        {
            "paths": [
                {
                    "aspath": {"string": "65000"},
                    "aggregatorAs": 65000,
                    "aggregatorId": "10.255.0.1",
                    "atomicAggregate": True,
                }
            ]
        },
        "r4 did not receive ATOMIC_AGGREGATE and r1's AGGREGATOR",
    )


def test_bgp_multipath_disabled_aggregator_propagated():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r4 = tgen.gears["r4"]

    step("Disable multipath on r1")
    r1.vtysh_cmd(
        """
    configure terminal
     router bgp 65000
      address-family ipv4 unicast
       maximum-paths 1
    """
    )

    step("Check if r4 receives the bestpath's AGGREGATOR unmodified")
    _bgp_wait_for(
        r4,
        {
            "paths": [
                {
                    "aspath": {"string": "65000 65002"},
                    "aggregatorAs": 65102,
                    "aggregatorId": "10.255.0.12",
                    "atomicAggregate": None,
                }
            ]
        },
        "r4 did not receive r2's AGGREGATOR unmodified",
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
