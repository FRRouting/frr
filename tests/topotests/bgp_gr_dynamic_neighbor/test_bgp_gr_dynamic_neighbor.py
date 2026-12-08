#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by NVIDIA Corporation
#
#   +----+  192.168.1.0/24  +----+
#   | r1 +--------+---------+ r2 |
#   +----+        |         +----+
#                 |         +----+
#                 +---------+ r3 | (link down at first)
#                           +----+
#
# r1 accepts r2 through a listen range (r2 is a dynamic neighbor of r1) and is
# a graceful restart helper (the default). r2 has graceful restart enabled,
# without the N-bit (RFC 8538), and announces 10.0.0.2/32.
#
# bgpd on r2 is killed, so r2 sends no NOTIFICATION: r1 keeps the dynamic
# neighbor and its routes, as stale, for the restart time r2 advertised
# (120 s), and waits for r2 to connect again. bgpd on r2 is then started again
# as a restarting speaker (-K). r1 must take r2's new connection on the
# neighbor it kept: the session is back long before the restart time, on the
# same peer, and r2's route is in r1's BGP table and kernel before and after.
#
# Then r2 restarts without r1 seeing its session close: r3, with r2's address,
# AS and router ID, stands for r2 after a reboot. r2's link goes down and r3's
# comes up, so r1 still has the session, half-open, when r3 connects. As RFC
# 4724 4.2 says, r1 must close the session and keep the neighbor, and r3's
# connection for it. r3 uses the default ConnectRetry time (30 s) and the hold
# time is 60 s: r3 is back within seconds only if r1 keeps that connection.

import functools
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    kill_router_daemons,
    shutdown_bringup_interface,
    start_router_daemons,
    step,
)
from lib.kernel_routes import kernel_routes
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

R2 = "192.168.1.2"
R2_ROUTE = "10.0.0.2/32"


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _r1_neighbor(r1):
    output = r1.vtysh_cmd("show bgp neighbors {} json".format(R2), isjson=True)
    return output.get(R2, {})


def _r1_session_up(r1, established):
    """r2 is Established as a dynamic neighbor, for the given time."""
    expected = {
        "bgpState": "Established",
        "peerSubnetRangeGroup": "192.168.1.0/24",
        "connectionsEstablished": established,
    }
    return topotest.json_cmp(_r1_neighbor(r1), expected)


def _r1_gr_waiting(r1):
    """r1 keeps r2 and waits for it to connect again (Active, NSF passive)."""
    expected = {
        "bgpState": "Active",
        "bgpStateIs": "passiveNSF",
        "peerSubnetRangeGroup": "192.168.1.0/24",
    }
    return topotest.json_cmp(_r1_neighbor(r1), expected)


def _r1_route(r1, stale):
    """r2's route is in r1's BGP table (stale, not, or either if None) and kernel."""
    output = r1.vtysh_cmd("show bgp ipv4 unicast {} json".format(R2_ROUTE), isjson=True)
    paths = output.get("paths", [])
    if len(paths) != 1:
        return "{} paths for {}: {}".format(len(paths), R2_ROUTE, paths)
    if stale is not None and bool(paths[0].get("stale")) != stale:
        return "{} stale={}, expected {}".format(R2_ROUTE, paths[0].get("stale"), stale)
    if not paths[0].get("valid"):
        return "{} not valid: {}".format(R2_ROUTE, paths[0])
    dst = R2_ROUTE.split("/")[0]
    if not any(route.get("dst") == dst for route in kernel_routes(r1)):
        return "{} not in r1's kernel".format(R2_ROUTE)
    return None


def test_bgp_gr_dynamic_neighbor_converge():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("r2 is a dynamic neighbor of r1 and r1 has r2's route")
    test_func = functools.partial(_r1_session_up, r1, 1)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2 is not Established on r1: {}".format(result)

    test_func = functools.partial(_r1_route, r1, False)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, result


def test_bgp_gr_dynamic_neighbor_restart():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    established = _r1_neighbor(r1).get("connectionsEstablished")
    assert isinstance(established, int), "no session count for r2 on r1"

    step("Kill bgpd on r2: r1 keeps r2 and its route, as stale, and waits")
    result = kill_router_daemons(tgen, "r2", ["bgpd"], save_config=False)
    assert not result, "killing bgpd on r2 failed: {}".format(result)

    test_func = functools.partial(_r1_gr_waiting, r1)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1 does not keep r2 for graceful restart: {}".format(result)

    test_func = functools.partial(_r1_route, r1, True)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, result

    step("Start bgpd on r2 again, as a restarting speaker")
    saved_opts = r2.net.daemons_options.get("bgpd", "")
    r2.net.daemons_options["bgpd"] = "{} -K".format(saved_opts).strip()
    try:
        result = start_router_daemons(tgen, "r2", ["bgpd"])
    finally:
        r2.net.daemons_options["bgpd"] = saved_opts
    assert not result, "starting bgpd on r2 failed: {}".format(result)
    r2.cmd("vtysh -f {}".format(os.path.join(CWD, "r2/frr.conf")))

    step("r1 takes r2 back on the kept neighbor, long before the restart time")
    # The restart time is 120 s. Without the fix r1 refused r2 until it ran
    # out, then deleted the neighbor and its route, and only then let r2 in.
    test_func = functools.partial(_r1_session_up, r1, established + 1)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2 is not back on the kept neighbor: {}".format(result)

    test_func = functools.partial(_r1_route, r1, False)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, result


def _r1_gr_session_up(r1):
    """r2 is Established with graceful restart, a 60 s hold time and no N-bit."""
    expected = {
        "bgpState": "Established",
        "bgpTimerHoldTimeMsecs": 60000,
        "neighborCapabilities": {"gracefulRestart": "advertisedAndReceived"},
    }
    neighbor = _r1_neighbor(r1)
    result = topotest.json_cmp(neighbor, expected)
    if result is None and "nBitReceived" in neighbor["neighborCapabilities"]:
        return "r2 negotiated the N-bit"
    return result


def _r1_keepalive_sent(r1, sent):
    """r1 sent r2 a keepalive after the given count of them."""
    count = _r1_neighbor(r1).get("messageStats", {}).get("keepalivesSent", 0)
    if count > sent:
        return None
    return "r1 sent {} keepalives to r2, waiting for one more".format(count)


def _r1_back_keeping_route(r1, established):
    """r2 is back on the kept neighbor, and its route stays on r1 meanwhile."""
    result = _r1_route(r1, None)
    assert result is None, "r2's route left r1: {}".format(result)
    return _r1_session_up(r1, established)


def test_bgp_gr_dynamic_neighbor_half_open():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("r2 is Established on r1, with graceful restart, no N-bit, 60 s hold time")
    test_func = functools.partial(_r1_gr_session_up, r1)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2 is not Established as expected on r1: {}".format(result)
    neighbor = _r1_neighbor(r1)
    established = neighbor["connectionsEstablished"]

    step("Wait for r1's next keepalive: r1 then sends r2 nothing for 20 s")
    sent = neighbor["messageStats"]["keepalivesSent"]
    test_func = functools.partial(_r1_keepalive_sent, r1, sent)
    _, result = topotest.run_and_expect(test_func, None, count=50, wait=0.5)
    assert result is None, result

    step("r2 is gone without closing its session and r3 connects in its place")
    shutdown_bringup_interface(tgen, "r2", "r2-eth0", False)
    shutdown_bringup_interface(tgen, "r3", "r3-eth0", True)

    step("r1 closes the old session and runs r3's connection on the kept neighbor")
    start = time.monotonic()
    test_func = functools.partial(_r1_back_keeping_route, r1, established + 1)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    elapsed = time.monotonic() - start
    assert result is None, "r3 is not back on the kept neighbor: {}".format(result)
    logger.info("r3 is back on the kept neighbor after %.1f s", elapsed)
    # Refusing the connection left r3 waiting for its ConnectRetry time (30 s)
    assert elapsed < 10, "r3 is back only after {:.1f} s".format(elapsed)

    expected = {"lastResetDueTo": "NSF peer closed the session"}
    result = topotest.json_cmp(_r1_neighbor(r1), expected)
    assert result is None, "unexpected last reset on r1: {}".format(result)

    test_func = functools.partial(_r1_route, r1, False)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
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
