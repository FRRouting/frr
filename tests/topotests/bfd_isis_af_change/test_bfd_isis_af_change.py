#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test that the BFD session of an IS-IS adjacency follows the address families
enabled on the circuit.

    rt1 (eth-rt2) ---- (eth-rt1) rt2

The circuit runs IS-IS for IPv4 and IPv6, so BFD runs over IPv6 (the
link-local addresses). When IPv6 is removed from the circuit the session
must move to IPv4 without the adjacency being cleared, and move back to
IPv6 when IPv6 is enabled again.
"""

import functools
import json
import os
import re
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.isisd, pytest.mark.bfdd]


def setup_module(mod):
    topodef = {"s1": ("rt1:eth-rt2", "rt2:eth-rt1")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def _bfd_peers(router):
    """Return {"family": [peer addresses that are up]} of the BFD sessions."""
    output = json.loads(router.vtysh_cmd("show bfd peers json"))
    peers = {"ipv4": [], "ipv6": []}
    for peer in output:
        if peer.get("status") != "up":
            continue
        family = "ipv6" if ":" in peer["peer"] else "ipv4"
        peers[family].append(peer["peer"])
    return peers


def _check_family(router, family):
    """The only session that is up is of the given family."""
    other = "ipv4" if family == "ipv6" else "ipv6"
    peers = _bfd_peers(router)
    if len(peers[family]) != 1 or peers[other]:
        return "{}: expected a single {} BFD session, got {}".format(
            router.name, family, peers
        )
    return None


def _expect_family(family):
    tgen = get_topogen()
    for name in ("rt1", "rt2"):
        test_func = functools.partial(_check_family, tgen.gears[name], family)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, result


ROUTERS = (("rt1", "eth-rt2"), ("rt2", "eth-rt1"))


def _interface_cmds(name, ifname, *commands):
    """Run the commands under the IS-IS interface of one router."""
    get_topogen().gears[name].vtysh_multicmd(
        "configure terminal\ninterface {}\n{}".format(ifname, "\n".join(commands))
    )


SECONDS = {
    "Y": 31536000,
    "M": 2592000,
    "w": 604800,
    "d": 86400,
    "h": 3600,
    "m": 60,
    "s": 1,
}


def _adjacency_age(router):
    """Seconds since the adjacency was created, or None if it is not Up."""
    output = json.loads(router.vtysh_cmd("show isis neighbor detail json"))
    for area in output.get("areas", []):
        for circuit in area.get("circuits", []):
            adj = circuit.get("interface", {})
            if adj.get("state") != "Up":
                continue
            return sum(
                int(number) * SECONDS[unit]
                for number, unit in re.findall(r"(\d+)([YMwdhms])", adj["last-ago"])
            )
    return None


def _check_adjacency_age(router, minimum):
    age = _adjacency_age(router)
    if age is None or age < minimum:
        return "{}: adjacency is not Up for {} seconds yet: {}".format(
            router.name, minimum, age
        )
    return None


def _adjacency_created(router):
    """When the adjacency of the router was created, in seconds since the epoch."""
    # Old enough for the check below to tell a new adjacency from this one
    test_func = functools.partial(_check_adjacency_age, router, 5)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, result
    return time.time() - _adjacency_age(router)


def _change_circuit(family, *commands):
    """
    Run the commands on the circuit of both routers, one after the other, and
    check that BFD moves to the family.

    The router that is changed must keep its adjacency: it is not cleared, so it
    is not created again. Its neighbor is not checked until it is changed too:
    once one router moves its BFD session to the other family, the session of the
    neighbor goes down, and BFD takes that adjacency down for a moment.
    """
    tgen = get_topogen()
    for name, ifname in ROUTERS:
        router = tgen.gears[name]
        created = _adjacency_created(router)

        _interface_cmds(name, ifname, *commands)
        time.sleep(2)

        age = _adjacency_age(router)
        assert age is not None, "{}: the adjacency is not Up".format(name)
        # Both times are rounded down to the second
        assert (
            abs((time.time() - age) - created) <= 3
        ), "{}: the adjacency was created again".format(name)

    _expect_family(family)


def test_bfd_over_ipv6():
    "The circuit runs IPv4 and IPv6: BFD uses IPv6."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _expect_family("ipv6")


def test_bfd_moves_to_ipv4():
    "Removing IPv6 from the circuit moves BFD to IPv4, without a clear."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Remove IPv6 from the circuit on both routers")
    _change_circuit("ipv4", "no ipv6 router isis TEST")


def test_bfd_moves_back_to_ipv6():
    "Enabling IPv6 again moves BFD back to IPv6."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Enable IPv6 on the circuit again on both routers")
    _change_circuit("ipv6", "ipv6 router isis TEST")


def test_bfd_stays_ipv6_without_ipv4():
    "Removing IPv4 from the circuit leaves the IPv6 session alone."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Remove IPv4 from the circuit on both routers")
    _change_circuit("ipv6", "no ip router isis TEST")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
