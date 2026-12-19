#!/usr/bin/env python
# SPDX-License-Identifier: ISC

r"""
Test that the "Adjacency flaps" count of "show isis neighbor detail" keeps
counting when the adjacency goes down and comes back.

    r1 ---- r2   point-to-point circuit (eth0)
    r1 ---- r2   broadcast circuit (eth1)

The adjacency is deleted when it goes down and a new one is created when the
neighbor comes back. The count must not start over with the new adjacency.
"""

import functools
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

CIRCUITS = ("eth0", "eth1")


def build_topo(tgen):
    """Build the r1 - r2 topology, with two links between them."""
    for router in ("r1", "r2"):
        tgen.add_router(router)

    for name in ("s1", "s2"):
        switch = tgen.add_switch(name)
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def _flaps(router):
    """Return {interface: flaps} of the adjacencies that are Up."""
    output = router.vtysh_cmd("show isis neighbor detail")
    flaps = {}
    for block in output.split("Interface: ")[1:]:
        name = block.split(",")[0].strip()
        up = re.search(r"State: Up", block)
        count = re.search(r"Adjacency flaps: (\d+)", block)
        if up and count:
            flaps[name] = int(count.group(1))
    return flaps


def _check_flaps(router, ifname, expected):
    actual = _flaps(router).get(ifname)
    if actual != expected:
        return "{} {}: expected {} flaps, got {}".format(
            router.name, ifname, expected, actual
        )
    return None


def _check_listed(router, ifname):
    if ifname not in _flaps(router):
        return "{} {}: no Up adjacency".format(router.name, ifname)
    return None


def _expect_flaps(circuit, expected):
    """Both routers must have an Up adjacency on circuit with that count."""
    tgen = get_topogen()
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        test_func = functools.partial(
            _check_flaps, router, "{}-{}".format(name, circuit), expected
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, result


def _flap_link(circuit):
    """Take the link down on r2, wait for r1 to lose the adjacency, bring it up."""
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    ifname = "r2-" + circuit

    tgen.gears["r2"].link_enable(ifname, enabled=False)

    def _gone():
        if "r1-" + circuit in _flaps(r1):
            return "adjacency on r1-{} is still up".format(circuit)
        return None

    _, result = topotest.run_and_expect(_gone, None, count=60, wait=1)
    assert result is None, result

    tgen.gears["r2"].link_enable(ifname, enabled=True)


def test_initial_adjacencies():
    "Both adjacencies come up once."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for circuit in CIRCUITS:
        _expect_flaps(circuit, 1)


@pytest.mark.parametrize("circuit", CIRCUITS)
def test_flaps_accumulate(circuit):
    "Each time the link goes down and up again the count goes up by one."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    other = [c for c in CIRCUITS if c != circuit][0]
    # Wait for the adjacency of the other circuit to be listed before
    # reading its count
    r1 = tgen.gears["r1"]
    test_func = functools.partial(_check_listed, r1, "r1-" + other)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, result
    before = _flaps(r1)["r1-" + other]

    for expected in (2, 3):
        step("Flap {} (expect {} flaps)".format(circuit, expected))
        _flap_link(circuit)
        _expect_flaps(circuit, expected)

    step("The other circuit is not affected")
    _expect_flaps(other, before)


def test_clear_neighbor_counts():
    "clear isis neighbor tears the adjacency down and up: one more flap."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    before = _flaps(r1)["r1-eth0"]

    r1.vtysh_cmd("clear isis neighbor")

    # Only r1 is checked: r2 is not told that the adjacency was cleared
    test_func = functools.partial(_check_flaps, r1, "r1-eth0", before + 1)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, result


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
