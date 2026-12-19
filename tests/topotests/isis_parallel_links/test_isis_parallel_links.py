#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (C) 2026 Nikita Olenets
#

"""
Test that IS-IS routes over the right one of parallel links to the same
neighbor.

         10.0.1.0/24, p2p, metric 10
    +----+--------------------+----+
    | r1 |                    | r2 |
    +----+--------------------+----+
         10.0.2.0/24, p2p, metric 50

         10.0.3.0/24, LAN, metric 50
    +----+--------------------+----+
    | r3 |                    | r4 |
    +----+--------------------+----+
         10.0.4.0/24, p2p, metric 0

The SPF paired the IS reachability entries of the router's own LSP with
its adjacencies by order. Once the metric-10 link came back while the
metric-50 link was up, its adjacency was second in the list: the route
kept the metric-50 link's nexthop at the metric-10 link's cost.

A LAN neighbor is listed in the pseudonode LSP at metric 0: it must stay
paired with the LAN adjacency, not with a metric-0 p2p one.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.isisd]


def build_topo(tgen):
    for router in ("r1", "r2", "r3", "r4"):
        tgen.add_router(router)

    for switch, pair in (
        ("s1", ("r1", "r2")),
        ("s2", ("r1", "r2")),
        ("s3", ("r3", "r4")),
        ("s4", ("r3", "r4")),
    ):
        s = tgen.add_switch(switch)
        for router in pair:
            s.add_link(tgen.gears[router])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def _check_route(router, prefix, iface, metric):
    """The router's IS-IS route to prefix: one nexthop, over iface, at metric."""
    output = json.loads(router.vtysh_cmd("show ip route {} json".format(prefix)))
    routes = [r for r in output.get(prefix, []) if r.get("protocol") == "isis"]
    if not routes:
        return "{}: no IS-IS route to {}".format(router.name, prefix)
    route = routes[0]
    got = (
        route.get("metric"),
        [nh.get("interfaceName") for nh in route.get("nexthops", [])],
    )
    if got != (metric, [iface]):
        return "{}: {} via {} at {}, want {} at {}".format(
            router.name, prefix, got[1], got[0], iface, metric
        )
    return None


def _expect_routes(pair, link, metric):
    tgen = get_topogen()
    a, b = pair
    for name, peer in ((a, b), (b, a)):
        router = tgen.gears[name]
        prefix = "10.255.0.{}/32".format(peer[1:])
        test_func = functools.partial(
            _check_route, router, prefix, "{}-{}".format(name, link), metric
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
        assert result is None, result


def _set_link(pair, link, up):
    tgen = get_topogen()
    for name in pair:
        tgen.gears[name].vtysh_cmd(
            "configure terminal\ninterface {}-{}\n{}shutdown".format(
                name, link, "no " if up else ""
            )
        )


def test_parallel_p2p_links():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pair = ("r1", "r2")

    step("Both links up: the metric-10 link carries the routes")
    _expect_routes(pair, "eth0", 20)

    step("The metric-10 link goes down: the metric-50 link takes over")
    _set_link(pair, "eth0", False)
    _expect_routes(pair, "eth1", 60)

    step("The metric-10 link comes back: the routes move back to it")
    _set_link(pair, "eth0", True)
    _expect_routes(pair, "eth0", 20)


def test_parallel_lan_and_p2p_links():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pair = ("r3", "r4")

    step("Only the LAN is up: it carries the routes")
    _expect_routes(pair, "eth0", 60)

    step("The metric-0 p2p link comes up after the LAN: it carries the routes")
    _set_link(pair, "eth1", True)
    _expect_routes(pair, "eth1", 10)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
