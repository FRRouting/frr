#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Serge Krier <serge.krier@gmail.com>

"""
BGP NHC attribute (RFC 10093) for routes with an IPv6 next hop.

    r3 (AS 65003) ---\\            /--- r1 (AS 65001), unnumbered
                      r2 (65002) ---- r5 (AS 65005), and capability link-local
    r4 (AS 65004) ---/       |    \\--- r6 (AS 65006), global address
                             \\-------- r7 (AS 65002), global address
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
from lib.bgp import verify_bgp_convergence_from_running_config
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

NNHN = ["10.255.0.3", "10.255.0.4"]
BGPID = {"bgpId": "10.255.0.2", "bgpIdAs": 65002}


def setup_module(mod):
    topodef = {
        "s1": ("r1", "r2"),
        "s2": ("r2", "r3"),
        "s3": ("r2", "r4"),
        "s4": ("r2", "r5"),
        "s5": ("r2", "r6"),
        "s6": ("r2", "r7"),
    }
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _check_path(router, command, expected):
    output = json.loads(router.vtysh_cmd("show bgp {} json".format(command)))
    if len(output.get("paths", [])) != 1:
        return "no path"

    path = output["paths"][0]
    found = {key: path.get(key) for key in expected}
    return None if found == expected else found


def test_bgp_convergence():
    "All sessions come up"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = verify_bgp_convergence_from_running_config(tgen)
    assert result is True, "BGP is not converged: {}".format(result)


@pytest.mark.parametrize(
    "name,expected",
    [("r1", BGPID), ("r5", BGPID), ("r6", {})],
    ids=["unnumbered", "capability-link-local", "global"],
)
@pytest.mark.parametrize(
    "command,extra",
    [
        ("ipv4 unicast 10.0.0.1/32", {}),
        ("ipv6 labeled-unicast 2001:db8::1/128", {"entropyLabelCapable": True}),
    ],
    ids=["ipv4", "ipv6-labeled"],
)
def test_nhc_accepted(name, expected, command, extra):
    "The NHC sent by r2 is accepted, whatever the next hop"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expected = dict(expected, nextNextHopNodes=NNHN, **extra)
    test_func = functools.partial(_check_path, tgen.gears[name], command, expected)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "{}: {} has {}, expected {}".format(
        name, command, result, expected
    )


@pytest.mark.parametrize(
    "name,prefix,expected",
    [
        ("r7", "10.0.0.6/32", {"bgpId": "10.255.0.6", "bgpIdAs": 65006}),
        ("r7", "10.0.0.66/32", BGPID),
        ("r1", "10.0.0.6/32", {"bgpId": None, "bgpIdAs": None}),
        ("r1", "0.0.0.0/0", BGPID),
    ],
    ids=["unchanged", "peer-address", "link-local-added", "default-originate"],
)
def test_bgpid_of_next_hop(name, prefix, expected):
    "The BGPID is the one of the next hop, or it is not sent"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    command = "ipv4 unicast {}".format(prefix)
    test_func = functools.partial(_check_path, tgen.gears[name], command, expected)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "{}: {} has {}, expected {}".format(
        name, command, result, expected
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
