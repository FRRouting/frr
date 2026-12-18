#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 by
# Mahesh Maddikayala <mmaddikayala@upscaleai.com>
#

"""
Check that a session reset by a configuration change (Cease/Other
Configuration Change) with the Graceful Restart N-bit negotiated (RFC 8538)
is graceful and does not wait for the restart timer to expire.

Topology:

    +----+   192.168.255.0/24   +----+
    | r1 |----------------------| r2 |
    +----+                      +----+
    AS 65001                    AS 65002
    172.16.255.1/32             172.16.255.2/32

A Cease/Other Configuration Change NOTIFICATION is not a Hard Reset, so
both the sender and the receiver keep the routes of the peer as stale and
wait for the session to come back. Both of them must keep connecting,
otherwise nobody reconnects until the restart timer (120 seconds) expires.

Both routers have a DelayOpenTimer of 15 seconds: once the TCP connection is
open again, nobody sends an OPEN before that timer expires. That is the time
the test has to look at the state of a session that is down, whatever the
load of the machine it runs on.

TC1: `neighbor ... ttl-security hops` on both ends, one after the other.
    While only R1 is configured the TTLs do not match, so the session
    cannot come back, and both ends go to Active:
    1) R2 receives Cease/Other Configuration Change, not a Hard Reset
    2) The routes are retained as stale on R1 and R2
    3) Once R2 is configured too, the session is re-established well
       within the restart time and the routes are not stale anymore
TC2: `neighbor ... update-source` on R1 only.
    1) R2 receives Cease/Other Configuration Change, not a Hard Reset
    2) The routes are retained as stale on R1 and R2
    3) The session is re-established well within the restart time and
       the routes are not stale anymore
"""

import os
import sys
import json
import time
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

R1_ADDR = "192.168.255.1"
R2_ADDR = "192.168.255.2"
R1_PREFIX = "172.16.255.1/32"
R2_PREFIX = "172.16.255.2/32"
# bgp graceful-restart restart-time of r1 and r2
RESTART_TIME = 120


def build_topo(tgen):
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for _, (rname, router) in enumerate(tgen.routers().items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _bgp_neighbor(router, neighbor):
    output = json.loads(router.vtysh_cmd("show bgp neighbor {} json".format(neighbor)))
    return output.get(neighbor, {})


def _bgp_converge(router, neighbor, established=None):
    """
    The session is Established, with the N-bit and the routes of the peer.
    With established, it also has been established that many times.
    """
    output = _bgp_neighbor(router, neighbor)
    expected = {
        "bgpState": "Established",
        "gracefulRestartInfo": {"nBit": True},
        "addressFamilyInfo": {"ipv4Unicast": {"acceptedPrefixCounter": 2}},
    }
    if established is not None:
        expected["connectionsEstablished"] = established
    return topotest.json_cmp(output, expected)


def _bgp_converge_both(r1, r2, established_r1=None, established_r2=None):
    result = _bgp_converge(r1, R2_ADDR, established_r1)
    if result is not None:
        return result
    return _bgp_converge(r2, R1_ADDR, established_r2)


def _bgp_check_graceful_reset(router, neighbor, dropped):
    """
    The session was dropped since the counter was read, by a Cease/Other
    Configuration Change NOTIFICATION that is not a Hard Reset.
    """
    output = _bgp_neighbor(router, neighbor)
    if output.get("connectionsDropped", 0) <= dropped:
        return "{} did not drop the session".format(router.name)
    expected = {
        "lastNotificationReason": "Cease/Other Configuration Change",
        "lastNotificationHardReset": False,
    }
    return topotest.json_cmp(output, expected)


def _bgp_check_stale(router, prefix, stale):
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 unicast {} json".format(prefix))
    )
    paths = output.get("paths", [])
    if not paths:
        return "{} has no path for {}".format(router.name, prefix)
    for path in paths:
        if not path.get("valid"):
            return "{} path for {} is not valid".format(router.name, prefix)
        if bool(path.get("stale")) != stale:
            return "{} path for {} stale is not {}".format(router.name, prefix, stale)
    return None


def _expect(func, msg, count=60, wait=0.5):
    _, result = topotest.run_and_expect(func, None, count=count, wait=wait)
    assert result is None, msg


def _expect_converged(
    r1,
    r2,
    established_r1=None,
    established_r2=None,
    msg="Failed to see BGP convergence",
):
    _expect(
        functools.partial(_bgp_converge_both, r1, r2, established_r1, established_r2),
        msg,
        count=150,
    )


def _expect_reestablished(r1, r2, established_r1, established_r2, reset_time):
    "The session is established once more, before the restart timer expires."
    _expect_converged(
        r1, r2, established_r1, established_r2, "Session was not re-established"
    )
    elapsed = time.monotonic() - reset_time
    assert (
        elapsed < RESTART_TIME
    ), "Session was re-established {:.0f} seconds after the reset".format(elapsed)


def test_bgp_gr_config_change_ttl_security():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("Initial BGP converge, Graceful Restart N-bit negotiated")
    _expect_converged(r1, r2)

    established_r1 = _bgp_neighbor(r1, R2_ADDR)["connectionsEstablished"]
    established_r2 = _bgp_neighbor(r2, R1_ADDR)["connectionsEstablished"]
    dropped_r2 = _bgp_neighbor(r2, R1_ADDR)["connectionsDropped"]

    step("Enable ttl-security on R1 only, the session is reset")
    reset_time = time.monotonic()
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp
         neighbor 192.168.255.2 ttl-security hops 1
        """
    )

    step("Check if R2 received Cease/Other Configuration Change, not a Hard Reset")
    _expect(
        functools.partial(_bgp_check_graceful_reset, r2, R1_ADDR, dropped_r2),
        "Failed to see Cease/Other Configuration Change notification on R2",
    )

    step("Check if the routes are retained as stale on R1 and R2")
    _expect(
        functools.partial(_bgp_check_stale, r1, R2_PREFIX, True),
        "Failed to see retained stale routes on R1",
    )
    _expect(
        functools.partial(_bgp_check_stale, r2, R1_PREFIX, True),
        "Failed to see retained stale routes on R2",
    )

    step("Enable ttl-security on R2 too")
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp
         neighbor 192.168.255.1 ttl-security hops 1
        """
    )

    step("Check if the session is re-established well within the restart time")
    _expect_reestablished(r1, r2, established_r1 + 1, established_r2 + 1, reset_time)

    step("Check if the routes are not stale anymore on R1 and R2")
    _expect(
        functools.partial(_bgp_check_stale, r1, R2_PREFIX, False),
        "Routes are still stale on R1",
    )
    _expect(
        functools.partial(_bgp_check_stale, r2, R1_PREFIX, False),
        "Routes are still stale on R2",
    )


def test_bgp_gr_config_change_update_source():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("BGP converge, Graceful Restart N-bit negotiated")
    _expect_converged(r1, r2)

    established_r1 = _bgp_neighbor(r1, R2_ADDR)["connectionsEstablished"]
    established_r2 = _bgp_neighbor(r2, R1_ADDR)["connectionsEstablished"]
    dropped_r2 = _bgp_neighbor(r2, R1_ADDR)["connectionsDropped"]

    step("Change update-source on R1 only, the session is reset")
    reset_time = time.monotonic()
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp
         neighbor 192.168.255.2 update-source r1-eth0
        """
    )

    # Nothing but the DelayOpenTimer keeps this session down: the checks of
    # the next two steps are done before it expires.
    step("Check if R2 received Cease/Other Configuration Change, not a Hard Reset")
    _expect(
        functools.partial(_bgp_check_graceful_reset, r2, R1_ADDR, dropped_r2),
        "Failed to see Cease/Other Configuration Change notification on R2",
    )

    step("Check if the routes are retained as stale on R1 and R2")
    _expect(
        functools.partial(_bgp_check_stale, r1, R2_PREFIX, True),
        "Failed to see retained stale routes on R1",
    )
    _expect(
        functools.partial(_bgp_check_stale, r2, R1_PREFIX, True),
        "Failed to see retained stale routes on R2",
    )

    step("Check if the session is re-established well within the restart time")
    _expect_reestablished(r1, r2, established_r1 + 1, established_r2 + 1, reset_time)

    step("Check if the routes are not stale anymore on R1 and R2")
    _expect(
        functools.partial(_bgp_check_stale, r1, R2_PREFIX, False),
        "Routes are still stale on R1",
    )
    _expect(
        functools.partial(_bgp_check_stale, r2, R1_PREFIX, False),
        "Routes are still stale on R2",
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
