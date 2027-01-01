#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Nvidia Inc.
#                    Donald Sharp

"""
A config reload must preserve completed selection deferral.

r1 is the graceful-restart speaker. r2 originates 102.0.20.1/32, which
r3 learns only from r1. r2 stays shut while r3's End-of-RIB completes
selection deferral. Administrative shutdown/unshutdown re-arms r1's
startup timer, then r3 reconverges before a no-op file load.

That load emits XFRR_end_configuration and must leave completed selection
alone: no new timer or zebra PENDING/COMPLETE notifications. A late r2
must still deliver its End-of-RIB and select and advertise its prefix
promptly. The 3600s select-defer-time prevents a busy host from passing
by waiting out an accidentally restarted timer; route checks allow 120s.
"""

import os
import sys
import json
import time
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

PREFIX = "102.0.20.1/32"
R2_NEIGHBOR = "192.168.12.2"
R3_NEIGHBOR = "192.168.13.3"
HELPERS = (("r2", R2_NEIGHBOR, 65002), ("r3", R3_NEIGHBOR, 65003))
# 40 * 3s = 120s. Above run_and_expect's 15s floor, and far below the
# 3600s select-defer-time configured on r1.
POLL_COUNT = 40
POLL_WAIT = 3
# zebra logs the numeric AFI/SAFI. AFI_IP and SAFI_UNICAST are both 1.
# PENDING does not clear zebra's route_sync bit, so the test counts a
# new "complete" line instead of reading show zebra client.
ZEBRA_PENDING = "route update pending for AFI 1, SAFI 1"
ZEBRA_COMPLETE = "route update complete for AFI 1, SAFI 1"


def build_topo(tgen):
    for routern in range(1, 4):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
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


def _bgp_json(router, cmd):
    raw = router.vtysh_cmd(cmd)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {"_parse_error": raw.strip()}


def _neighbor(router, neighbor):
    data = _bgp_json(router, "show bgp ipv4 neighbor {} json".format(neighbor))
    return data.get(neighbor, data)


def _gr(entry):
    return entry.get("gracefulRestartInfo", {})


def _deferral_remaining(router, neighbor):
    timers = _gr(_neighbor(router, neighbor)).get("ipv4Unicast", {}).get("timers", {})
    return timers.get("selectionDeferralTimerRemaining")


def _eor_received(router, neighbor):
    return _gr(_neighbor(router, neighbor)).get("endOfRibRecv", {}).get(
        "ipv4Unicast"
    ) is True


def _path_is_best(path):
    # Prefix detail JSON uses {"overall": true}. Table JSON uses a boolean.
    best = path.get("bestpath")
    if best is True:
        return True
    if isinstance(best, dict):
        return best.get("overall") is True
    return False


def _prefix_best(router):
    data = _bgp_json(router, "show bgp ipv4 unicast {} json".format(PREFIX))
    paths = data.get("paths") or []
    if not paths:
        return False, data
    return _path_is_best(paths[0]), paths[0]


def _zebra_log_count(tgen, needle):
    path = os.path.join(tgen.logdir, "r1", "zebra.log")
    if not os.path.isfile(path):
        return 0
    with open(path, encoding="utf-8", errors="replace") as logf:
        return sum(1 for line in logf if needle in line)


def _set_shutdown(router, asn, shut):
    router.vtysh_cmd(
        """
        configure terminal
        router bgp {}
         {}bgp shutdown
        """.format(asn, "" if shut else "no ")
    )


def test_reload_preserves_completed_selection():
    """Reload must not defer completed selection or block a late peer."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    step("Re-arm helper startup timers for their configured 1s restart-time")
    for name, _peer, asn in HELPERS:
        _set_shutdown(tgen.gears[name], asn, True)
        _set_shutdown(tgen.gears[name], asn, False)

    def _first_deferral_done():
        if not _eor_received(r1, R3_NEIGHBOR):
            return "r1 has not received IPv4 End-of-RIB from r3"
        remaining = _deferral_remaining(r1, R3_NEIGHBOR)
        if remaining is not None:
            return "first deferral timer still running ({}s left)".format(
                remaining
            )
        return None

    step("Wait for the first selection deferral to finish on End-of-RIB")
    test_func = functools.partial(_first_deferral_done)
    _, result = topotest.run_and_expect(
        test_func, None, count=POLL_COUNT, wait=POLL_WAIT
    )
    assert result is None, "First GR deferral did not finish: {}".format(
        result
    )

    step("Re-arm r1's startup timer and let r3 finish the first cycle")
    _set_shutdown(r1, 65001, True)
    _set_shutdown(r1, 65001, False)

    def _first_cycle_after_rearm():
        entry = _neighbor(r1, R3_NEIGHBOR)
        if entry.get("bgpState") != "Established":
            return "r1-r3 is {}".format(entry.get("bgpState"))
        if not _gr(entry).get("endOfRibRecv", {}).get("ipv4Unicast"):
            return "IPv4 End-of-RIB not received from r3 after re-arm"
        remaining = _deferral_remaining(r1, R3_NEIGHBOR)
        if remaining is not None:
            return "deferral timer still running after r3 End-of-RIB ({}s)".format(
                remaining
            )
        return None

    test_func = functools.partial(_first_cycle_after_rearm)
    _, result = topotest.run_and_expect(
        test_func, None, count=POLL_COUNT, wait=POLL_WAIT
    )
    assert result is None, "First cycle did not finish after re-arm: {}".format(
        result
    )

    # A file load emits XFRR_end_configuration while r3 is already up.
    # Count notifications because zebra keeps route_sync true across PENDING.
    step("Enable zebra event debug before reloading completed selection")
    r1.vtysh_cmd(
        """
        configure terminal
        debug zebra events
        """
    )
    pending_before = _zebra_log_count(tgen, ZEBRA_PENDING)
    complete_before = _zebra_log_count(tgen, ZEBRA_COMPLETE)

    r1.vtysh_multicmd(
        """
        router bgp 65001
         bgp graceful-restart select-defer-time 3600
        """,
        pretty_output=False,
    )

    def _reload_kept_completed():
        entry = _neighbor(r1, R3_NEIGHBOR)
        if entry.get("bgpState") != "Established":
            return "r1-r3 is {}".format(entry.get("bgpState"))
        if not _eor_received(r1, R3_NEIGHBOR):
            return "r3 End-of-RIB completion was lost"
        remaining = _deferral_remaining(r1, R3_NEIGHBOR)
        if remaining is not None:
            return "reload restarted selection deferral ({}s left)".format(remaining)
        if _zebra_log_count(tgen, ZEBRA_PENDING) != pending_before:
            return "reload sent a new zebra route-update pending"
        if _zebra_log_count(tgen, ZEBRA_COMPLETE) != complete_before:
            return "reload sent a new zebra route-update complete"
        return None

    step("Reload must preserve completion without new timers or notifications")
    # Observe beyond the synchronous file load so queued configuration events
    # cannot turn an immediate absence check into a false pass.
    for _ in range(3):
        time.sleep(1)
        result = _reload_kept_completed()
        assert result is None, result

    step("Unshut r2 so its prefix arrives after completed selection")
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
         no neighbor 192.168.12.2 shutdown
        """
    )

    def _eor_from_r2():
        entry = _neighbor(r1, R2_NEIGHBOR)
        state = entry.get("bgpState")
        if state != "Established":
            return "r1-r2 is {}".format(state)
        if _gr(entry).get("rBit") is True:
            tgen.gears["r2"].vtysh_cmd("clear bgp *")
            return "r2 is still advertising the R bit"
        if not _gr(entry).get("endOfRibRecv", {}).get("ipv4Unicast"):
            return "IPv4 End-of-RIB not received from r2"
        return None

    step("Wait for r2's End-of-RIB")
    test_func = functools.partial(_eor_from_r2)
    _, result = topotest.run_and_expect(
        test_func, None, count=POLL_COUNT, wait=POLL_WAIT
    )
    assert result is None, "r2 did not send End-of-RIB: {}".format(result)

    def _bestpath_after_eor():
        if not _eor_received(r1, R2_NEIGHBOR):
            return "IPv4 End-of-RIB from r2 went away"
        best, path = _prefix_best(r1)
        remaining = _deferral_remaining(r1, R2_NEIGHBOR)
        if not best:
            return (
                "{} not best after End-of-RIB (valid={}, "
                "deferralRemaining={})".format(
                    PREFIX, path.get("valid"), remaining
                )
            )
        best, path = _prefix_best(r3)
        if not best:
            return "r3 has not learned {} after End-of-RIB ({})".format(
                PREFIX, path
            )
        if remaining is not None:
            return "selection deferral still running ({}s left)".format(
                remaining
            )
        result = _reload_kept_completed()
        if result is not None:
            return result
        return None

    step("Late-peer End-of-RIB and best-path must finish without new deferral")
    test_func = functools.partial(_bestpath_after_eor)
    _, result = topotest.run_and_expect(
        test_func, None, count=POLL_COUNT, wait=POLL_WAIT
    )
    assert result is None, "Selection stayed deferred after End-of-RIB: {}".format(
        result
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
