#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Nvidia Corporation
# Karthikeya Venkat Muppalla <kmuppalla@nvidia.com>
#

"""
Check that a route damped by an attribute change stops being used.

r2 (AS 65002) originates 10.10.10.10/32 to r1 (AS 65001), which dampens it
and advertises it to r3 (AS 65003).

An attribute change costs a penalty of 500. With a suppress limit of 400 a
single change damps the route. r1 used to mark the path damped but keep it
selected: it stayed in zebra, and r3 kept the route with its old attributes.
A withdraw while damped then left a history entry as the best path.
"""

import os
import sys
import json
import pytest
import functools

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

PREFIX = "10.10.10.10/32"


def setup_module(mod):
    topodef = {"s1": ("r1", "r2"), "s2": ("r1", "r3")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _expect_path(router, path, best, count=30, wait=1):
    """
    Wait until the router's only path for PREFIX matches the expected fields
    and is, or is not, the best path.
    """

    def _check():
        output = json.loads(
            router.vtysh_cmd("show bgp ipv4 unicast {} json".format(PREFIX))
        )
        result = topotest.json_cmp(output, {"paths": [path]})
        if result is not None:
            return result

        # A path that is not best can still carry a "bestpath" object, with
        # "bestpathFromAs" in it, so only "overall" tells.
        is_best = output["paths"][0].get("bestpath", {}).get("overall", False)
        if is_best != best:
            return "{} is {}the best path".format(PREFIX, "" if is_best else "not ")
        return None

    _, result = topotest.run_and_expect(
        functools.partial(_check), None, count=count, wait=wait
    )
    return result


def _expect_no_path(router, count=30, wait=1):
    "Wait until the router has no path at all for PREFIX."

    def _check():
        output = json.loads(
            router.vtysh_cmd("show bgp ipv4 unicast {} json".format(PREFIX))
        )
        if output.get("paths"):
            return "{} still has paths: {}".format(PREFIX, output["paths"])
        return None

    _, result = topotest.run_and_expect(
        functools.partial(_check), None, count=count, wait=wait
    )
    return result


def _expect_rib(router, installed, count=30, wait=1):
    "Wait until PREFIX is, or is not, a BGP route in the router's RIB."

    def _check():
        output = json.loads(router.vtysh_cmd("show ip route {} json".format(PREFIX)))
        if installed:
            expected = {PREFIX: [{"protocol": "bgp", "installed": True}]}
            return topotest.json_cmp(output, expected)
        if output.get(PREFIX):
            return "{} is still in the RIB: {}".format(PREFIX, output[PREFIX])
        return None

    _, result = topotest.run_and_expect(
        functools.partial(_check), None, count=count, wait=wait
    )
    return result


def _set_network(r2, config):
    r2.vtysh_cmd(
        """
    configure terminal
     router bgp
      address-family ipv4 unicast
       {}
    """.format(
            config
        )
    )


def _usable(community):
    return {
        "valid": True,
        "dampeningHistoryEntry": None,
        "dampeningSuppressed": None,
        "community": {"string": community},
    }


def test_bgp_dampening_attr_change_converge():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    assert (
        _expect_path(r1, _usable("65002:1"), True) is None
    ), "{} did not converge on r1".format(PREFIX)
    assert _expect_rib(r1, True) is None, "{} is not installed on r1".format(PREFIX)
    assert (
        _expect_path(r3, _usable("65002:1"), True) is None
    ), "{} did not converge on r3".format(PREFIX)


def test_bgp_dampening_attr_change_suppresses():
    "A route damped by an attribute change is no longer best, installed or advertised."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    _set_network(r2, "network {} route-map COMM2".format(PREFIX))

    suppressed = {
        "valid": True,
        "dampeningSuppressed": True,
        "community": {"string": "65002:2"},
    }
    assert (
        _expect_path(r1, suppressed, False) is None
    ), "{} is not suppressed, or is still best, on r1".format(PREFIX)
    assert (
        _expect_rib(r1, False) is None
    ), "{} is still installed on r1 while suppressed".format(PREFIX)
    assert (
        _expect_no_path(r3) is None
    ), "{} is still advertised to r3 while suppressed".format(PREFIX)


def test_bgp_dampening_attr_change_withdraw_while_damped():
    "A withdraw while damped leaves a history entry that is not best."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    _set_network(r2, "no network {}".format(PREFIX))

    history = {"dampeningHistoryEntry": True}
    assert (
        _expect_path(r1, history, False) is None
    ), "{} is not a history entry, or is still best, on r1".format(PREFIX)
    assert (
        _expect_rib(r1, False) is None
    ), "{} is installed on r1 as a history entry".format(PREFIX)
    assert _expect_no_path(r3) is None, "{} is advertised to r3".format(PREFIX)
    assert r1.check_router_running() == "", "a daemon died on r1"


def test_bgp_dampening_attr_change_reuse():
    "Once its dampening state is cleared the route is used with its new attributes."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    _set_network(r2, "network {} route-map COMM2".format(PREFIX))

    suppressed = {"valid": True, "dampeningSuppressed": True}
    assert (
        _expect_path(r1, suppressed, False) is None
    ), "{} is not suppressed after it is announced again".format(PREFIX)

    r1.vtysh_cmd("clear ip bgp dampening {}".format(PREFIX))

    assert (
        _expect_path(r1, _usable("65002:2"), True) is None
    ), "{} is not usable on r1 after the clear".format(PREFIX)
    assert _expect_rib(r1, True) is None, "{} is not installed on r1".format(PREFIX)
    assert (
        _expect_path(r3, _usable("65002:2"), True) is None
    ), "{} is not advertised to r3 with its new community".format(PREFIX)


def test_bgp_dampening_attr_change_auto_reuse():
    "A path damped by an attribute change recovers automatically when its penalty decays."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    # Half-life 1 min, reuse 390, suppress 400, max-suppress 1 min.
    # A penalty of 500 decays below 390 in ~22 seconds.
    r1.vtysh_cmd(
        """
    configure terminal
     router bgp 65001
      address-family ipv4 unicast
       bgp dampening 1 390 400 1
    """
    )

    _set_network(r2, "network {} route-map COMM1".format(PREFIX))

    suppressed = {
        "valid": True,
        "dampeningSuppressed": True,
        "community": {"string": "65002:1"},
    }
    assert (
        _expect_path(r1, suppressed, False) is None
    ), "{} is not suppressed, or is still best, on r1".format(PREFIX)
    assert (
        _expect_rib(r1, False) is None
    ), "{} is still installed on r1 while suppressed".format(PREFIX)
    assert (
        _expect_no_path(r3) is None
    ), "{} is still advertised to r3 while suppressed".format(PREFIX)

    assert (
        _expect_path(r1, _usable("65002:1"), True, count=60, wait=1) is None
    ), "{} did not recover automatically on r1".format(PREFIX)
    assert (
        _expect_rib(r1, True) is None
    ), "{} is not reinstalled on r1 after automatic recovery".format(PREFIX)
    assert (
        _expect_path(r3, _usable("65002:1"), True) is None
    ), "{} is not readvertised to r3 after automatic recovery".format(PREFIX)


def test_bgp_dampening_attr_change_soft_reconfig():
    "A soft reconfiguration that changes attributes does not damp the path."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    assert (
        _expect_path(r1, _usable("65002:1"), True) is None
    ), "{} is not usable on r1 before the soft reconfiguration".format(PREFIX)
    r1.vtysh_cmd("clear ip bgp dampening")

    r1.vtysh_cmd(
        """
    configure terminal
     route-map IN_LP permit 10
      set local-preference 200
     router bgp 65001
      address-family ipv4 unicast
       neighbor 192.168.1.2 route-map IN_LP in
    """
    )
    r1.vtysh_cmd("clear ip bgp 192.168.1.2 soft in")

    local_pref = {
        "valid": True,
        "bestpath": {"overall": True},
        "dampeningSuppressed": None,
        "locPrf": 200,
    }
    result = _expect_path(r1, local_pref, True)
    assert (
        result is None
    ), "{} is not usable on r1 after a soft reconfiguration: {}".format(PREFIX, result)
    assert (
        _expect_rib(r1, True) is None
    ), "{} is not installed on r1 after a soft reconfiguration".format(PREFIX)
    assert (
        _expect_path(r3, _usable("65002:1"), True) is None
    ), "{} is not advertised to r3 after a soft reconfiguration".format(PREFIX)


def test_bgp_dampening_attr_change_nexthop_reuse():
    "A damped path with an unreachable new nexthop stays invalid when reused."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    assert (
        _expect_path(r1, _usable("65002:1"), True) is None
    ), "{} is not usable on r1 before the nexthop change".format(PREFIX)

    r1.vtysh_cmd("clear ip bgp dampening {}".format(PREFIX))
    r1.vtysh_cmd(
        """
    configure terminal
     router bgp 65001
      address-family ipv4 unicast
       bgp dampening 1 390 400 1
    """
    )

    r2.vtysh_cmd(
        """
    configure terminal
     route-map NH_BAD permit 10
      set ip next-hop 10.99.99.99
     router bgp 65002
      address-family ipv4 unicast
       neighbor 192.168.1.1 route-map NH_BAD out
    """
    )

    damped = {"valid": False, "dampeningSuppressed": True}
    assert (
        _expect_path(r1, damped, False) is None
    ), "{} is not a suppressed, invalid path on r1".format(PREFIX)

    reused = {"valid": False, "dampeningSuppressed": None}
    result = _expect_path(r1, reused, False, count=60, wait=1)
    assert (
        result is None
    ), "{} did not become unsuppressed and remain invalid on r1: {}".format(
        PREFIX, result
    )
    assert (
        _expect_rib(r1, False) is None
    ), "{} is installed on r1 with an unreachable nexthop".format(PREFIX)
    assert (
        _expect_no_path(r3) is None
    ), "{} is advertised to r3 with an unreachable nexthop".format(PREFIX)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
