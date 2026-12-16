#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 by
# Akhilesh Akhade <aakhade@nvidia.com>
#

"""
Check graceful restart when the restarting speaker only has a listen range,
so that the helper is the only side that can re-open the session.

Topology:

    +----+   192.168.255.0/24   +----+
    | r1 |----------------------| r2 |
    +----+                      +----+
    AS 65001                    AS 65002
    172.16.255.1/32             172.16.255.2/32

R1 has no neighbor statement at all, only "bgp listen range ... peer-group
PG", so R2 shows up on R1 as a dynamic neighbor and R2 is the side that
opens the TCP connection.

When bgpd on R1 restarts, R1 comes back with no record that R2 ever existed:
a dynamic neighbor is named nowhere in the configuration, so R1 cannot open
the session. That leaves R2, which has a perfectly good neighbor statement
to dial from. R2 is the Receiving Speaker of RFC 4724 though, and
bgp_timer_set() cancels its ConnectRetryTimer in Active for as long as
PEER_STATUS_NSF_WAIT is set. Neither side opens anything, and the session
only returns once R2 gives up on graceful restart and flushes the stale
routes - the whole restart time spent in the outage the feature exists to
avoid.

TC1: R1 and R2 converge, with R2 as a dynamic neighbor of R1.
TC2: bgpd on R1 is killed and restarted.
     1) R2 retains R1's route as stale and parks in Active
     2) R2 keeps its ConnectRetryTimer, so it re-opens the session
     3) The session is back well within the restart time, and R1's route on
        R2 is still there and went fresh again
TC3: bgpd on R1 is killed and left down.
     R2 now keeps retrying, which must not extend how long it holds the
     stale routes: RFC 4724 section 4.2 requires it to delete them once the
     restart time that R1 advertised has passed.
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
from lib.topolog import logger
from lib.common_config import step, kill_router_daemons, start_router_daemons

pytestmark = [pytest.mark.bgpd]

R1_ADDR = "192.168.255.1"
R2_ADDR = "192.168.255.2"
R1_PREFIX = "172.16.255.1/32"
R2_PREFIX = "172.16.255.2/32"

# "bgp graceful-restart restart-time" of r1, which is the upper bound r2
# applies to the stale routes it holds for r1.
RESTART_TIME = 60

# "neighbor 192.168.255.1 timers connect" of r2. With the connect timer kept,
# r2 re-opens the session at most one of these after r1 is listening again.
CONNECT_TIME = 5

# r2 starts the restart timer when it notices the session is gone, a moment
# after bgpd on r1 is killed, and the checks below only sample twice a second.
RESTART_TIME_SLACK = 15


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


def _expect(func, msg, count=60, wait=0.5):
    _, result = topotest.run_and_expect(func, None, count=count, wait=wait)
    assert result is None, msg


def _bgp_neighbor(router, neighbor):
    output = json.loads(router.vtysh_cmd("show bgp neighbor {} json".format(neighbor)))
    return output.get(neighbor, {})


def _r1_sees_r2_established():
    tgen = get_topogen()
    output = json.loads(tgen.gears["r1"].vtysh_cmd("show bgp summary json"))
    expected = {
        "ipv4Unicast": {
            "peers": {R2_ADDR: {"state": "Established", "dynamicPeer": True}}
        }
    }
    return topotest.json_cmp(output, expected)


def _r2_sees_r1_established(min_established=None):
    tgen = get_topogen()
    output = _bgp_neighbor(tgen.gears["r2"], R1_ADDR)
    expected = {
        "bgpState": "Established",
        "gracefulRestartInfo": {"endOfRibRecv": {"ipv4Unicast": True}},
    }
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return result
    # Established on its own would also match the session r2 had before the
    # restart. A count tells the two apart.
    if min_established is not None:
        established = output.get("connectionsEstablished", 0)
        if established < min_established:
            return "r2 established {} session(s), expected at least {}".format(
                established, min_established
            )
    return None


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


def _wait_converged(r2):
    """
    r2 is a dynamic neighbor of r1 and holds r1's prefix, not stale.

    Every test starts from here rather than relying on the one before it:
    pytest-xdist hands the test functions of a file to different workers,
    and each of them starts the topology again from scratch.
    """
    _expect(
        _r1_sees_r2_established,
        "r2 did not come up as a dynamic neighbor on r1",
        count=120,
    )
    _expect(_r2_sees_r1_established, "r2 did not converge with r1", count=120)
    _expect(
        functools.partial(_bgp_check_stale, r2, R1_PREFIX, False),
        "r2 did not learn {} from r1".format(R1_PREFIX),
        count=120,
    )


def test_bgp_gr_listen_range_converge():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("Converge, r2 joins r1 as a dynamic neighbor")
    _wait_converged(r2)

    step("Check nothing in r1's configuration names r2")
    # Without this the restarting speaker would have something to dial from
    # after all, and the test would not be testing anything.
    running = r1.vtysh_cmd("show running-config")
    assert (
        "neighbor {}".format(R2_ADDR) not in running
    ), "r1 persisted the dynamic neighbor into its configuration"


def test_bgp_gr_listen_range_restart():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("Converge, r2 joins r1 as a dynamic neighbor")
    _wait_converged(r2)

    established = _bgp_neighbor(r2, R1_ADDR)["connectionsEstablished"]

    step("Kill bgpd on r1")
    kill_router_daemons(tgen, "r1", ["bgpd"], save_config=True)
    restart_time = time.monotonic()

    step("Check r2 took the helper role and kept r1's route as stale")
    _expect(
        functools.partial(_bgp_check_stale, r2, R1_PREFIX, True),
        "r2 did not retain {} as stale".format(R1_PREFIX),
    )

    step("Check r2 parks in Active waiting for a peer that cannot dial it")

    def _r2_active_nsf():
        output = _bgp_neighbor(r2, R1_ADDR)
        return topotest.json_cmp(
            output, {"bgpState": "Active", "bgpStateIs": "passiveNSF"}
        )

    _expect(_r2_active_nsf, "r2 did not park in Active as a graceful restart helper")

    step("Check r2 kept its ConnectRetryTimer, it is the only side that can dial")

    def _r2_connect_timer_armed():
        output = _bgp_neighbor(r2, R1_ADDR)
        if "nextConnectTimerDueInMsecs" not in output:
            return (
                "r2 has no ConnectRetryTimer while it holds r1's routes as "
                "stale. r1 only has a listen range, so it cannot dial either, "
                "and the session can only come back when the restart timer "
                "expires and the stale routes are flushed."
            )
        return None

    _expect(_r2_connect_timer_armed, "r2 cancelled its ConnectRetryTimer")

    step("Bring bgpd back up on r1")
    start_router_daemons(tgen, "r1", ["bgpd"])

    step("Check r2 re-opened the session well within the restart time")
    _expect(
        functools.partial(_r2_sees_r1_established, established + 1),
        "r2 did not re-establish with r1",
        count=(RESTART_TIME - CONNECT_TIME) * 2,
    )
    elapsed = time.monotonic() - restart_time
    logger.info("Session came back {:.1f}s after bgpd on r1 was killed".format(elapsed))
    assert elapsed < RESTART_TIME, (
        "Session only came back {:.0f}s after the restart, which is not "
        "within the {}s restart time r1 advertised".format(elapsed, RESTART_TIME)
    )

    step("Check r1 took r2 back as a dynamic neighbor and relearned its prefix")
    _expect(_r1_sees_r2_established, "r1 did not take r2 back as a dynamic neighbor")
    _expect(
        functools.partial(_bgp_check_stale, r1, R2_PREFIX, False),
        "r1 did not relearn {} from r2".format(R2_PREFIX),
    )

    step("Check r1's route on r2 is still there and went fresh again")
    # The route was seen present and stale while r1 was down, so this is the
    # other end of that. Polling cannot rule out a withdrawal between two
    # samples; it checks that r2 ends up holding the route, not a hole.
    _expect(
        functools.partial(_bgp_check_stale, r2, R1_PREFIX, False),
        "r2 did not clear the stale flag on {}".format(R1_PREFIX),
    )


def test_bgp_gr_listen_range_restart_time_is_an_upper_bound():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("Converge, r2 joins r1 as a dynamic neighbor")
    _wait_converged(r2)

    step("Kill bgpd on r1 and leave it down")
    kill_router_daemons(tgen, "r1", ["bgpd"], save_config=True)
    killed = time.monotonic()

    step("Check r2 retains r1's route as stale and retries the connect")
    _expect(
        functools.partial(_bgp_check_stale, r2, R1_PREFIX, True),
        "r2 did not retain {} as stale".format(R1_PREFIX),
    )

    step("Check r2 still drops the stale routes when the restart time passes")

    def _r2_dropped_r1_prefix():
        output = json.loads(
            r2.vtysh_cmd("show bgp ipv4 unicast {} json".format(R1_PREFIX))
        )
        if output.get("paths"):
            return "r2 still has {}".format(R1_PREFIX)
        return None

    _expect(
        _r2_dropped_r1_prefix,
        "r2 held {} beyond the {}s restart time r1 advertised. Retrying the "
        "connect must not extend how long stale routes are kept "
        "(RFC 4724 section 4.2)".format(R1_PREFIX, RESTART_TIME),
        count=(RESTART_TIME + 30) * 2,
    )
    elapsed = time.monotonic() - killed
    logger.info("r2 flushed {} after {:.1f}s".format(R1_PREFIX, elapsed))
    assert elapsed < RESTART_TIME + RESTART_TIME_SLACK, (
        "r2 flushed {} {:.0f}s after the restart, past the {}s restart time "
        "r1 advertised. Retrying the connect must not extend how long stale "
        "routes are kept (RFC 4724 section 4.2)".format(
            R1_PREFIX, elapsed, RESTART_TIME
        )
    )

    step("Restore the topology for whatever runs next")
    start_router_daemons(tgen, "r1", ["bgpd"])
    _expect(_r1_sees_r2_established, "r1 and r2 did not come back up")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
