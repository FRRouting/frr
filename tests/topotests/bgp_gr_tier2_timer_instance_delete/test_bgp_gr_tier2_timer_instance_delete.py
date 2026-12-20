#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 by Nick Bouliane <nbouliane@coreweave.com>
#

"""
bgpd must stop the tier-2 selection deferral timer of a BGP instance that it
deletes.

r1 starts with graceful restart and defers its path selection. It has a
directly connected peer, r2, and a multihop peer, so it does this in two
stages: once r2 is done, it starts the tier-2 selection deferral timer and
waits for the End-of-RIB of the multihop peer.

There is no router at the address of the multihop peer, so the tier-2 timer
runs until it expires, after 20 seconds. The test deletes the BGP instance
while the timer is running, in two ways:

- it terminates bgpd. bgpd writes the memory that it did not free at exit to
  its stderr, which must be empty. Without the fix it has the argument of the
  timer:

    bgpd: memstats:  Temporary memory              :      1 * (variably sized)

- it removes the instance from the configuration. bgpd must not have the
  timer anymore: "show event timers" must not have a timer that calls
  bgp_graceful_deferral_timer_expire(). Without the fix the timer is still
  there, and bgpd crashes in that function when it expires.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

R2_IP = "192.168.1.2"

# What the selection deferral timers call when they expire
DEFERRAL_TIMER_FUNC = "bgp_graceful_deferral_timer_expire"


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(r2)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _has_key(node, key):
    "Tell if key is somewhere in the JSON output node."
    if isinstance(node, dict):
        return key in node or any(_has_key(value, key) for value in node.values())
    if isinstance(node, list):
        return any(_has_key(value, key) for value in node)
    return False


def _wait_tier2_timer(router):
    "Wait until router has started the tier-2 selection deferral timer."

    def _tier2_timer_running():
        try:
            output = json.loads(
                router.vtysh_cmd(
                    "show bgp neighbors {} graceful-restart json".format(R2_IP)
                )
            )
        except ValueError:
            return "bgpd does not answer"
        if not _has_key(output, "selectionDeferralTier2TimerRemaining"):
            return "the tier-2 selection deferral timer is not running"
        return None

    _, result = topotest.run_and_expect(_tier2_timer_running, None, count=60, wait=1)
    assert result is None, result


def _gr_state(router):
    "The graceful-restart state of r2 in router, and the timers of its bgpd."
    return "\n".join(
        [
            "show bgp neighbors {} graceful-restart json:".format(R2_IP),
            router.vtysh_cmd(
                "show bgp neighbors {} graceful-restart json".format(R2_IP)
            ),
            "show event timers:",
            router.vtysh_cmd("show event timers", daemon="bgpd"),
        ]
    )


def _deferral_timers(router):
    "The selection deferral timers that the bgpd of router has scheduled."
    output = router.vtysh_cmd("show event timers", daemon="bgpd")
    return [line for line in output.splitlines() if DEFERRAL_TIMER_FUNC in line]


def test_nothing_left_at_exit():
    "bgpd frees everything when it exits while the tier-2 timer is running."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    _wait_tier2_timer(r1)

    running = r1.net.stopRouterDaemons(["bgpd"])
    assert not running, "bgpd is still running"

    left = [
        line
        for line in r1.net.getStdErr("bgpd").splitlines()
        if "memstats:" in line or "showing active allocations" in line
    ]

    # The next test needs bgpd, with its configuration
    r1.startDaemons(["bgpd"])

    assert not left, "bgpd did not free everything at exit:\n{}".format(
        "\n".join(left)
    )


def test_instance_deleted():
    "bgpd keeps running when its instance is deleted with the tier-2 timer running."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    _wait_tier2_timer(r1)

    # What is checked below must be there before the instance is deleted
    timers = _deferral_timers(r1)
    assert timers, "bgpd has no selection deferral timer scheduled\n" + _gr_state(r1)

    pid = r1.net.getDaemonPid("bgpd")
    assert pid is not None, "bgpd is not running on r1"

    r1.vtysh_cmd(
        """
        configure terminal
        no router bgp 65001
        """
    )

    # Not waiting for the timer to expire: how long that takes depends on how
    # busy bgpd is, and a timer that is late would go unnoticed.
    left = _deferral_timers(r1)
    assert not left, "bgpd still has a timer of the deleted instance:\n{}".format(
        "\n".join(left)
    )

    assert r1.net.pid_exists(pid), "bgpd is not running anymore"


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
