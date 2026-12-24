#!/usr/bin/env python
# SPDX-License-Identifier: ISC

r"""
Test that the routes of a prefix are removed from zebra and the kernel once
the prefix disappears from a neighbor's LSP, on a router running both levels.

          level-1
    +----+  s1  +----+
    | r1 |------| r2 |      r1, r2: level-1-2 (r2 advertises the prefixes)
    +----+      +----+      r3: level-2-only
       \          /
     s3 \        / s2      s2, s3: level-2
         +----+
         | r3 |
         +----+

r1 reaches r2 in level 1 and, through r3, in level 2, so it holds each prefix
in both its level-1 and its level-2 route tables and merges them before
installing. Some prefixes have a Prefix-SID and a flex-algo 128 Prefix-SID.
The prefixes are added to the r2 loopback and removed again. r1 must not keep
any of the routes or labels in zebra or in the kernel.

When r1 loses both of its neighbors it must withdraw the routes, and install
them again once the links are back.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.isisd]

PLAIN = ["10.99.0.{}/32".format(i) for i in range(1, 11)]
WITH_SID = ["10.99.0.{}/32".format(i) for i in range(11, 16)]
PREFIXES = PLAIN + WITH_SID
SID_BASE = 16000
SID_INDEX = 200
FLEX_ALGO_INDEX = 300


def build_topo(tgen):
    """Build the r1 - r2 - r3 triangle."""
    for router in ("r1", "r2", "r3"):
        tgen.add_router(router)

    for switch, members in (
        ("s1", ("r1", "r2")),
        ("s2", ("r2", "r3")),
        ("s3", ("r3", "r1")),
    ):
        sw = tgen.add_switch(switch)
        for member in members:
            sw.add_link(tgen.gears[member])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def _isis_prefixes_on_r1():
    """Return the prefixes of the IS-IS routes that zebra holds on r1."""
    r1 = get_topogen().gears["r1"]
    routes = r1.vtysh_cmd("show ip route isis json", isjson=True)
    return sorted(prefix for prefix in routes if prefix in PREFIXES)


def _kernel_prefixes_on_r1():
    """Return the prefixes of the IS-IS routes that the kernel holds on r1."""
    r1 = get_topogen().gears["r1"]
    output = r1.run("ip route show proto isis")
    return sorted(
        "{}/32".format(line.split()[0].split("/")[0])
        for line in output.splitlines()
        if line.split() and line.split()[0].startswith("10.99.0.")
    )


def _labels_on_r1():
    """Return the Prefix-SID labels of the prefixes that zebra holds on r1."""
    r1 = get_topogen().gears["r1"]
    table = r1.vtysh_cmd("show mpls table json", isjson=True)
    return sorted(int(label) for label in table if int(label) >= SID_BASE + SID_INDEX)


def _sid_labels():
    """Return the labels of the prefixes that have Prefix-SIDs."""
    labels = []
    for prefix in WITH_SID:
        offset = int(prefix.split("/")[0].split(".")[-1])
        labels.append(SID_BASE + SID_INDEX + offset)
        labels.append(SID_BASE + FLEX_ALGO_INDEX + offset)
    return sorted(labels)


def _configure_sids(router, no=""):
    commands = ["configure terminal", "router isis TEST"]
    for prefix in WITH_SID:
        offset = int(prefix.split("/")[0].split(".")[-1])
        commands.append(
            " {}segment-routing prefix {} index {}".format(
                no, prefix, SID_INDEX + offset
            )
        )
        commands.append(
            " {}segment-routing prefix {} algorithm 128 index {}".format(
                no, prefix, FLEX_ALGO_INDEX + offset
            )
        )
    router.vtysh_cmd("\n".join(commands))


def test_routes_learned():
    "r1 learns the prefixes of r2 through IS-IS."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    for prefix in PREFIXES:
        r2.run("ip addr add {} dev lo".format(prefix))
    _configure_sids(r2)

    expected = sorted(PREFIXES)
    for func in (_isis_prefixes_on_r1, _kernel_prefixes_on_r1):
        _, result = topotest.run_and_expect(func, expected, count=120, wait=1)
        assert result == expected, "{} did not learn all the prefixes: {}".format(
            func.__name__, result
        )

    expected = _sid_labels()
    _, result = topotest.run_and_expect(_labels_on_r1, expected, count=120, wait=1)
    assert result == expected, "r1 did not install all the labels: {}".format(result)


def test_routes_return_after_link_flap():
    "r1 withdraws the routes when it loses its neighbors and installs them again."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    expected = sorted(PREFIXES)

    for interface in ("r1-eth0", "r1-eth1"):
        r1.run("ip link set {} down".format(interface))

    # With no neighbor left, neither zebra nor the kernel may keep the routes
    for func in (_isis_prefixes_on_r1, _kernel_prefixes_on_r1):
        _, result = topotest.run_and_expect(func, [], count=60, wait=1)
        assert result == [], "{} kept routes after the links went down: {}".format(
            func.__name__, result
        )

    for interface in ("r1-eth0", "r1-eth1"):
        r1.run("ip link set {} up".format(interface))

    # The routes have to come back, in zebra and in the kernel
    for func in (_isis_prefixes_on_r1, _kernel_prefixes_on_r1):
        _, result = topotest.run_and_expect(func, expected, count=120, wait=1)
        assert (
            result == expected
        ), "{} did not install the routes after the links came up: {}".format(
            func.__name__, result
        )

    expected = _sid_labels()
    _, result = topotest.run_and_expect(_labels_on_r1, expected, count=120, wait=1)
    assert result == expected, "r1 did not install all the labels again: {}".format(
        result
    )


def test_routes_removed_when_withdrawn():
    "r1 removes the routes and labels once r2 stops advertising."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    for prefix in PREFIXES:
        r2.run("ip addr del {} dev lo".format(prefix))
    _configure_sids(r2, no="no ")

    for func in (_isis_prefixes_on_r1, _kernel_prefixes_on_r1, _labels_on_r1):
        _, result = topotest.run_and_expect(func, [], count=180, wait=1)
        assert result == [], "{} still holds withdrawn routes or labels: {}".format(
            func.__name__, result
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
