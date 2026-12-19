#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Nvidia Corporation
# Karthikeya Venkat Muppalla <kmuppalla@nvidia.com>
#

"""
Check that "clear ip bgp dampening" only drops the dampening state of the
routes and leaves dampening itself working.

r1 dampens the routes it learns from its eBGP neighbor r2. The clear used to
free the dampening tables while dampening stayed configured, so the next
withdraw that crossed the suppress limit crashed bgpd.

The clear also used to need a vty that had entered "router bgp" before, and
failed on any other. It is run both ways here.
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
    topodef = {"s1": ("r1", "r2")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _show_prefix(r1):
    "Return what r1 shows for PREFIX, or None if bgpd does not answer."
    output = r1.vtysh_cmd("show bgp ipv4 unicast {} json".format(PREFIX))
    try:
        return json.loads(output)
    except ValueError:
        return None


def _expect_path(r1, path, count=30, wait=1):
    "Wait until r1's only path for PREFIX matches the expected fields."

    def _check():
        output = _show_prefix(r1)
        if output is None:
            return "no answer from bgpd on r1"
        return topotest.json_cmp(output, {"paths": [path]})

    _, result = topotest.run_and_expect(
        functools.partial(_check), None, count=count, wait=wait
    )
    return result


def _expect_no_path(r1, count=30, wait=1):
    "Wait until r1 has no path at all for PREFIX."

    def _check():
        output = _show_prefix(r1)
        if output is None:
            return "no answer from bgpd on r1"
        if output.get("paths"):
            return "{} still has paths: {}".format(PREFIX, output["paths"])
        return None

    _, result = topotest.run_and_expect(
        functools.partial(_check), None, count=count, wait=wait
    )
    return result


def _set_redistribute(r2, enable):
    r2.vtysh_cmd(
        """
    configure terminal
     router bgp
      address-family ipv4 unicast
       {}redistribute connected
    """.format(
            "" if enable else "no "
        )
    )


def _clear_dampening(r1, in_router_bgp=False):
    """
    Run "clear ip bgp dampening" on r1 and check that it was accepted.

    vtysh exits with 0 for a command that only returns a warning, which is
    what the clear did when it could not find the BGP instance. It prints
    nothing when it works, so check the output as well as the status.
    """
    command = "vtysh "
    if in_router_bgp:
        command += '-c "configure terminal" -c "router bgp 65001" -c "end" '
    command += '-c "clear ip bgp dampening"'

    status, output, _ = r1.net.cmd_status(command, warn=False)
    assert status == 0, "the clear failed on r1 with status {}".format(status)
    assert not output.strip(), "the clear was not accepted on r1: {}".format(output)


USABLE = {
    "valid": True,
    "bestpath": {"overall": True},
    "dampeningHistoryEntry": None,
    "dampeningSuppressed": None,
}
HISTORY = {"dampeningHistoryEntry": True}
SUPPRESSED = {"valid": True, "dampeningSuppressed": True}


def test_bgp_dampening_clear_converge():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    assert _expect_path(r1, USABLE) is None, "{} did not converge".format(PREFIX)


def test_bgp_dampening_clear_then_withdraw():
    "A withdraw right after the clear must be dampened, not crash bgpd."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # Clear from a vty that has been in "router bgp", the only kind the clear
    # used to work on.
    _clear_dampening(r1, in_router_bgp=True)

    # One withdraw carries a penalty of 1000, above the suppress limit of
    # 400, so the route goes straight onto a reuse list.
    _set_redistribute(r2, False)

    assert (
        _expect_path(r1, HISTORY) is None
    ), "{} is not a history entry after the withdraw".format(PREFIX)
    assert r1.check_router_running() == "", "a daemon died on r1 after the withdraw"


def test_bgp_dampening_clear_releases_suppressed_route():
    "The clear must make a suppressed route usable again."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _set_redistribute(r2, True)

    assert (
        _expect_path(r1, SUPPRESSED) is None
    ), "{} is not suppressed after it is announced again".format(PREFIX)

    _clear_dampening(r1)

    assert (
        _expect_path(r1, USABLE) is None
    ), "{} is not usable after the clear".format(PREFIX)

    def _check_rib():
        output = json.loads(r1.vtysh_cmd("show ip route {} json".format(PREFIX)))
        expected = {PREFIX: [{"protocol": "bgp", "installed": True}]}
        return topotest.json_cmp(output, expected)

    _, result = topotest.run_and_expect(
        functools.partial(_check_rib), None, count=30, wait=1
    )
    assert result is None, "{} is not installed after the clear".format(PREFIX)


def test_bgp_dampening_clear_removes_history_entry():
    "The clear must remove the history entry of a withdrawn route."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _set_redistribute(r2, False)

    assert (
        _expect_path(r1, HISTORY) is None
    ), "{} is not a history entry after the withdraw".format(PREFIX)

    _clear_dampening(r1)

    assert (
        _expect_no_path(r1) is None
    ), "{} history entry is still present after the clear".format(PREFIX)
    assert r1.check_router_running() == "", "a daemon died on r1 after the clear"


def test_bgp_dampening_clear_route_returns():
    "With its history cleared, the route comes back undamped."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _set_redistribute(r2, True)

    assert (
        _expect_path(r1, USABLE) is None
    ), "{} is not usable after it is announced again".format(PREFIX)
    assert r1.check_router_running() == "", "a daemon died on r1"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
