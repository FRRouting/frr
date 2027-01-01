#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (C) 2026 Andrei-Alexandru Bleortu
#

r"""
Test flex-algo in level-2 and level-1-2 routers.

          level-1
    +----+  s1  +----+
    | r1 |------| r2 |      r1, r2: level-1-2
    +----+      +----+      r3: level-2-only
       \          /
     s3 \        / s2      s2, s3: level-2
         +----+
         | r3 |
         +----+

Every router advertises the definition of flex-algo 128 and an algorithm 128
prefix SID. A definition is flooded only within its level, so it must be
elected in each level: electing it from the level-1 database only left r3
without flex-algo routes. A level-1-2 router must also install the flex-algo
routes of both levels, preferring level 1: r1 reaches r2 directly in level 1
and through r3 in level 2. A level-1-2 router drops the flex-algo SID of a
prefix the flex-algo no longer reaches, even if algorithm 0 still does.

The later tests add prefixes to the r2 loopback, some with a Prefix-SID and a
flex-algo 128 Prefix-SID. r1 holds each of them in both its level-1 and its
level-2 route tables. r1 must withdraw them when it loses both of its
neighbors, install them again once the links are back, and keep none of the
routes or labels in zebra or in the kernel once r2 stops advertising them.
"""

import functools
import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.isisd]

PLAIN = ["10.99.0.{}/32".format(i) for i in range(1, 11)]
WITH_SID = ["10.99.0.{}/32".format(i) for i in range(11, 16)]
PREFIXES = PLAIN + WITH_SID
SID_BASE = 16000
SID_INDEX = 200
FLEX_ALGO_INDEX = 300


def build_topo(tgen):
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


def _check_labels(router, present, absent=()):
    table = json.loads(router.vtysh_cmd("show mpls table json"))
    missing = [label for label in present if str(label) not in table]
    stale = [label for label in absent if str(label) in table]
    if missing or stale:
        return "{}: labels {} missing, {} present in {}".format(
            router.name, missing, stale, list(table)
        )
    return None


def _check_spf_ran(router, level):
    summary = router.vtysh_cmd("show isis summary")
    match = re.search(
        r"  Level-{}:\n.*?IPv4 route computation:\n.*?run count\s*:\s*(\d+)".format(
            level
        ),
        summary,
        re.S,
    )
    if not match or int(match.group(1)) == 0:
        return "{}: no level-{} SPF run yet".format(router.name, level)
    return None


def _expect(func, *args):
    test_func = functools.partial(func, *args)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, result


def _check_label_via(router, label, intf):
    table = json.loads(router.vtysh_cmd("show mpls table json"))
    if str(label) not in table:
        return "{}: no label {}".format(router.name, label)
    interfaces = [nh.get("interface") for nh in table[str(label)]["nexthops"]]
    if interfaces != [intf]:
        return "{}: label {} via {}, not {}".format(
            router.name, label, interfaces, intf
        )
    return None


def test_flex_algo_levels():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = (tgen.gears[r] for r in ("r1", "r2", "r3"))

    step("level-2-only r3 installs the algorithm 128 prefix SIDs of r1 and r2")
    _expect(_check_labels, r3, [16001, 16101, 16002, 16102])

    step("level-1-2 routers install the algorithm 128 SIDs of both levels")
    for router in (r1, r2):
        _expect(_check_spf_ran, router, 2)
    _expect(_check_labels, r2, [16001, 16101, 16003, 16103])
    _expect(_check_labels, r1, [16002, 16102, 16003, 16103])

    step("r1 reaches r2 in both levels and labels it the level-1 way")
    _expect(_check_label_via, r1, 16002, "r1-eth0")
    _expect(_check_label_via, r1, 16102, "r1-eth0")

    step("r3 withdraws its algorithm 128 SID: level-1-2 routers remove it")
    r3.vtysh_cmd(
        "configure terminal\nrouter isis TEST\n"
        "no segment-routing prefix 10.255.0.3/32 algorithm 128 index 103"
    )
    for router in (r1, r2):
        _expect(_check_labels, router, [16003], [16103])

    # The election picks the highest system ID among equal definitions.
    step("r2 elects r2's definition in level 1 and r3's in level 2")
    output = r2.vtysh_cmd("show isis flex-algo 128")
    for level, source in ((1, "0000.0000.0002"), (2, "0000.0000.0003")):
        assert re.search(
            r"Definition \(level-{}\):\n  Source: {}\n".format(
                level, re.escape(source)
            ),
            output,
        ), output

    step("r3 advertises its algorithm 128 SID again")
    r3.vtysh_cmd(
        "configure terminal\nrouter isis TEST\n"
        "segment-routing prefix 10.255.0.3/32 algorithm 128 index 103"
    )
    for router in (r1, r2):
        _expect(_check_labels, router, [16003, 16103])

    # r3 stays reachable in algorithm 0, so its algorithm 0 route remains.
    step("level-2 flex-algo 128 excludes the links to r3: r1 and r2 remove its SID")
    for router, intf in (
        (r1, "r1-eth1"),
        (r2, "r2-eth1"),
        (r3, "r3-eth0"),
        (r3, "r3-eth1"),
    ):
        router.vtysh_cmd(
            "configure terminal\naffinity-map red bit-position 0\n"
            "interface {}\nlink-params\naffinity red".format(intf)
        )
    r3.vtysh_cmd(
        "configure terminal\nrouter isis TEST\nflex-algo 128\n"
        "affinity exclude-any red"
    )
    for router in (r1, r2):
        _expect(_check_labels, router, [16003], [16103])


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
        r1.link_enable(interface, enabled=False)

    # With no neighbor left, neither zebra nor the kernel may keep the routes
    for func in (_isis_prefixes_on_r1, _kernel_prefixes_on_r1):
        _, result = topotest.run_and_expect(func, [], count=60, wait=1)
        assert result == [], "{} kept routes after the links went down: {}".format(
            func.__name__, result
        )

    for interface in ("r1-eth0", "r1-eth1"):
        r1.link_enable(interface, enabled=True)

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
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
