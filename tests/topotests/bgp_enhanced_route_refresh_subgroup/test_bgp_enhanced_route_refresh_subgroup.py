#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Keep r2's paths from r1 while r1 delays its second BGP session to r2.

    r1 (AS 65001)                         r2 (AS 65002)
    10.0.1.1 -------- first session ------ 10.0.1.2
    10.0.2.1 -------- second session ----- 10.0.2.2

Both sessions carry IPv4 and IPv6. r1 advertises 120 prefixes per family,
each with a different MED, so r1 needs more than its 39 shared packet slots.

After the second session reconnects, r1 sends its table to r2 again and
advances that peer's last_update. r1 can then hold the next refresh on
connection->t_routeadv for that session while sending on the first one.
r2 must retain every path from each r1 address until both refreshes finish.
r2's route-refresh counters identify BoRR and EoRR from each r1 address.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, ".."))

from lib import topotest
from lib.common_config import create_route_in_kernel
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]
PREFIX_COUNT = 120
ROUTES = {
    "ipv4": ["10.100.{}.0/24".format(i) for i in range(1, PREFIX_COUNT + 1)],
    "ipv6": ["fd00:100:{:x}::/64".format(i) for i in range(1, PREFIX_COUNT + 1)],
}
# r1 and r2 interface addresses, ordered by the first and second sessions.
R1_ADDRESSES = ("10.0.1.1", "10.0.2.1")
R2_ADDRESSES = ("10.0.1.2", "10.0.2.2")
# r1's advertisement-interval holds refreshed UPDATEs on its second session to r2.
ADVERTISEMENT_INTERVAL = 15
# Require three r1 announce-delay windows (500 ms each) to observe r1's queue.
MINIMUM_HOLD_MS = 1500
# r1's BGP_DEFAULT_SUBGROUP_PKT_QUEUE_MAX is 40, including one sentinel.
SHARED_PACKET_CAPACITY = 39
# Bound polling of r1/r2 state; protocol state determines completion.
CONVERGENCE_TIMEOUT = 90
POLL_INTERVAL = 0.1
# 90 / 0.1 = 900 attempts to check r1/r2 state.
POLL_COUNT = int(CONVERGENCE_TIMEOUT / POLL_INTERVAL)


def build_topo(tgen):
    """Join r1 and r2 with two independent links carrying their BGP sessions."""
    for name in ("r1", "r2"):
        tgen.add_router(name)
    for index in range(2):
        switch = tgen.add_switch("s{}".format(index))
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    """Start FRR on r1/r2 and originate distinct-MED routes on r1."""
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    # Configure r1/r2 interface addresses and both BGP sessions between them.
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    # Start r1/r2 before adding the kernel routes that r1 redistributes.
    tgen.start_router()
    # r1 redistributes each kernel metric as MED, preventing UPDATE packing.
    for prefixes in ROUTES.values():
        for metric, prefix in enumerate(prefixes, start=1):
            create_route_in_kernel(tgen, "r1", prefix, ifname="lo", metric=metric)


def teardown_module(_mod):
    """Stop r1/r2 and remove their namespaces, links and routes."""
    get_topogen().stop_topology()


def _get_neighbor_state(router, session):
    """Read neighbor counters and timers on the supplied r1 or r2 router.

    session is the remote address as seen by that router: an R2_ADDRESSES
    entry when querying r1, or an R1_ADDRESSES entry when querying r2.
    """
    output = router.vtysh_cmd("show bgp neighbor {} json".format(session), isjson=True)
    return output.get(session, {})


# r1 is the sender; r2's two addresses must share one subgroup on r1.
def _find_shared_group(family):
    """Find the r1 subgroup containing both r2 addresses for this family."""
    r1 = get_topogen().gears["r1"]
    output = r1.vtysh_cmd(
        "show bgp {} unicast update-groups json".format(family), isjson=True
    )
    # r1's JSON default VRF maps update-group IDs to subGroup lists.
    for group in output.get("default", {}).values():
        for subgroup in group.get("subGroup", []):
            if sorted(subgroup.get("peers", [])) == sorted(R2_ADDRESSES):
                return subgroup
    return None


# This helper assumes r2 is the receiver and r1 advertises over both sessions.
def _get_r2_paths(family):
    """Read r2's BGP paths for the expected prefixes of the given family.

    Parse "show bgp <family> unicast json" on r2 and select ROUTES[family].
    Group the paths by peerId for r1's two addresses in R1_ADDRESSES, returning
    {session: {prefix: path}}. A missing prefix has no entry for that session.
    """
    r2 = get_topogen().gears["r2"]
    output = r2.vtysh_cmd("show bgp {} unicast json".format(family), isjson=True)
    routes = output.get("routes", {})
    paths = {session: {} for session in R1_ADDRESSES}
    for prefix in ROUTES[family]:
        for path in routes.get(prefix, []):
            session = path.get("peerId")
            if session in paths:
                paths[session][prefix] = path
    return paths


def _check_convergence():
    """Check r2 paths and r1 shared subgroups without changing router state."""
    for family in ROUTES:
        paths = _get_r2_paths(family)
        for session in R1_ADDRESSES:
            if len(paths[session]) != PREFIX_COUNT:
                return "r2: {} from {}: expected {} paths, got {}".format(
                    family, session, PREFIX_COUNT, len(paths[session])
                )
            if any(path.get("stale") for path in paths[session].values()):
                return "r2: {} from {} still has stale paths".format(family, session)
        if _find_shared_group(family) is None:
            return "r1: {} sessions do not share a subgroup".format(family)
    return None


@pytest.fixture(autouse=True)
def restore_topology_after_case():
    """Check initial r1/r2 state, then restore r1 and reset r2 sessions after the case."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    logger.info(
        "Setup: wait for r2 to learn 120 IPv4 and IPv6 paths from each r1 address"
    )
    _, result = topotest.run_and_expect(
        _check_convergence, None, count=POLL_COUNT, wait=POLL_INTERVAL
    )
    assert result is None, result
    try:
        yield
    finally:
        logger.info(
            "Cleanup: restore r1's advertisement-interval for both sessions to r2"
        )
        # Restore r1's default advertisement-interval for both sessions to r2.
        tgen.gears["r1"].vtysh_cmd(
            "configure terminal\nrouter bgp 65001\n"
            "no neighbor PAIR advertisement-interval"
        )
        # Reconnect r2's sessions to r1 to restore paths after a failed assertion.
        tgen.gears["r2"].vtysh_cmd("clear bgp *")
        _, result = topotest.run_and_expect(
            _check_convergence, None, count=POLL_COUNT, wait=POLL_INTERVAL
        )
        assert result is None, result


def _prepare_delayed_peer():
    """Let r1 send to r2 on the first session while delaying its second."""
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    # Configure r1's advertisement-interval for both BGP sessions to r2.
    # After the second session reconnects, r1 can hold its next refresh.
    logger.info(
        "Setup: configure r1's advertisement-interval=%ss for both sessions to r2",
        ADVERTISEMENT_INTERVAL,
    )
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\n"
        f"neighbor PAIR advertisement-interval {ADVERTISEMENT_INTERVAL}"
    )
    quiet_since = time.monotonic()
    previous_updates = None

    def check_first_session_idle():
        """Check r1's first session to r2 has been quiet for an interval."""
        nonlocal quiet_since, previous_updates
        updates = _get_neighbor_state(r1, R2_ADDRESSES[0])["messageStats"][
            "updatesSent"
        ]
        if updates != previous_updates:
            previous_updates = updates
            quiet_since = time.monotonic()
        # r1 records peer->last_update in whole seconds; allow one more second.
        if time.monotonic() - quiet_since <= ADVERTISEMENT_INTERVAL + 1:
            return "r1: first session has not been quiet for one advertisement interval"
        return None

    _, result = topotest.run_and_expect(
        check_first_session_idle, None, count=POLL_COUNT, wait=POLL_INTERVAL
    )
    assert result is None, result

    # Reconnect r2's second session so r1 sends it a fresh table and updates
    # that peer's last_update. bgp_adjust_routeadv() uses this send time and
    # r1's configured advertisement-interval to arm connection->t_routeadv
    # for the remaining interval before sending the refreshed UPDATEs.
    # r1's first session to r2 is already past that interval, so it can
    # consume shared packets while r1's second session waits.
    second_peer = R1_ADDRESSES[1]
    previous_connections = _get_neighbor_state(r2, second_peer)[
        "connectionsEstablished"
    ]
    logger.info("Setup: reconnect r2's second session to %s", second_peer)
    reset_started = time.monotonic()
    r2.vtysh_cmd(f"clear bgp {second_peer}")

    def check_second_session_rejoined():
        """Check r2 relearned r1 paths and both sessions share r1 subgroups."""
        connections = _get_neighbor_state(r2, second_peer).get(
            "connectionsEstablished", 0
        )
        if connections <= previous_connections:
            return "r2: second session has not re-established"
        return _check_convergence()

    _, result = topotest.run_and_expect(
        check_second_session_rejoined, None, count=POLL_COUNT, wait=POLL_INTERVAL
    )
    assert result is None, result
    elapsed_ms = (time.monotonic() - reset_started) * 1000
    window_ms = ADVERTISEMENT_INTERVAL * 1000 - elapsed_ms
    assert (
        window_ms >= MINIMUM_HOLD_MS
    ), f"r1: second session rejoined too late; advertisement window={window_ms} ms"
    return window_ms


def _shared_queue_is_blocked(family, previous_refreshes):
    """Check r1 combined r2 requests and filled its queue behind the second timer."""
    subgroup = _find_shared_group(family)
    if subgroup is None:
        return False
    refreshes = subgroup["statistics"]["peerRefreshEvents"]
    queued = subgroup["packetQueueInfo"]["qeueueLen"]
    r1 = get_topogen().gears["r1"]
    remaining_ms = _get_neighbor_state(r1, R2_ADDRESSES[1]).get(
        "mraiTimerExpireInMsecs", 0
    )
    if (
        refreshes > previous_refreshes
        and queued == SHARED_PACKET_CAPACITY
        and remaining_ms >= MINIMUM_HOLD_MS
    ):
        logger.info(
            "r1: combined r2 refreshes, queued_packets=%s timer_remaining_ms=%s",
            queued,
            remaining_ms,
        )
        return True
    return False


@pytest.mark.parametrize("family", ("ipv4", "ipv6"))
@pytest.mark.parametrize(
    "combined", (False, True), ids=("one-member", "shared-subgroup")
)
def test_refresh_retains_paths(family, combined):
    """Keep r2 paths while r1 refreshes its first session or both sessions to r2."""
    r2 = get_topogen().gears["r2"]

    # Prepare r1 to send to r2 immediately on its first session, but not its second.
    window_ms = _prepare_delayed_peer()

    # Save r1's shared subgroup and r2's counters before r2 requests a refresh.
    subgroup = _find_shared_group(family)
    previous_refreshes = subgroup["statistics"]["peerRefreshEvents"]
    peers_to_refresh = R1_ADDRESSES if combined else R1_ADDRESSES[:1]
    markers_before = {
        peer: _get_neighbor_state(r2, peer)["messageStats"]["routeRefreshRecv"]
        for peer in peers_to_refresh
    }
    logger.info(
        "Starting state on r2: paths from r1, family=%s paths_per_peer=%s advertisement_window_ms=%s "
        "subgroup_id=%s combined_refreshes=%s refresh_received=%s",
        family,
        {peer: len(paths) for peer, paths in _get_r2_paths(family).items()},
        window_ms,
        subgroup["subGroupId"],
        previous_refreshes,
        markers_before,
    )

    # Ask r1 to refresh both sessions to r2, or only the first for the control.
    target = "*" if combined else R1_ADDRESSES[0]
    logger.info(
        "Trigger: r2 requests %s refresh from r1 on %s", family, peers_to_refresh
    )
    r2.vtysh_cmd(f"clear bgp {family} unicast {target} soft in")
    shared_queue_observed = False

    def check_refresh_completion():
        """Check r2 retains r1 paths and has received both refresh markers."""
        nonlocal shared_queue_observed
        if combined and not shared_queue_observed:
            shared_queue_observed = _shared_queue_is_blocked(family, previous_refreshes)

        # Check r2 paths per r1 address so the other session cannot hide a loss.
        for peer, paths in _get_r2_paths(family).items():
            missing = sorted(set(ROUTES[family]) - paths.keys())
            assert not missing, (
                f"r2: {family} refresh removed {len(missing)} of {PREFIX_COUNT} "
                f"paths from {peer}; missing={missing}"
            )

        # r2 must receive BoRR and EoRR from each r1 address it requested.
        for peer in peers_to_refresh:
            received = _get_neighbor_state(r2, peer)["messageStats"]["routeRefreshRecv"]
            markers = received - markers_before[peer]
            if markers < 2:
                return f"r2: {peer}: received {markers} of 2 refresh markers"
        return _check_convergence()

    _, result = topotest.run_and_expect(
        check_refresh_completion, None, count=POLL_COUNT, wait=POLL_INTERVAL
    )
    assert result is None, result
    if combined:
        assert (
            shared_queue_observed
        ), "r1: shared queue was not observed full during refresh"
    logger.info(
        "Verified: r2 retained all %s %s paths from each r1 address through EoRR",
        PREFIX_COUNT,
        family,
    )
