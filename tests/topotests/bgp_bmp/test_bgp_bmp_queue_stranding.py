#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright 2026 RouteViews
# Authored by Anton Berezin <tobez@tobez.org>
#

"""
test_bgp_bmp_queue_stranding.py: BMP updates after a slow collector session
is removed from a target that has another session.

    +----------+
    | bmpfast  |---+
    |192.0.2.10|   |    +------------+              +------------+
    +----------+   +----|            |              |            |
                        | r1strand   |--------------| r2strand   |
    +----------+   +----|            |              |            |
    | bmpslow  |---+    +------------+              +------------+
    |192.0.2.20|
    +----------+

r1strand is the BMP client.  One ``bmp targets`` block connects to both
collectors and monitors IPv4 unicast pre-policy and Loc-RIB.  r2strand is
its only BGP peer.  bmpfast reads continuously; bmpslow is stopped with
SIGSTOP and its TCP buffers are shrunk, so its BMP session stalls in the
middle of the first batch of routes.

The sessions of a target share one update queue per monitoring kind.  Each
queued (peer, prefix) entry counts the sessions that still have to send it,
and each session keeps its own position in the queue.  Sequence:

* r2strand announces group A (a large batch); bmpslow stalls inside it.
* r2strand announces group B; B is queued behind bmpslow's position.
* r2strand withdraws all of A, which queues A's prefixes again, among them
  the entry bmpslow is positioned at.
* bmpslow's session is removed from the configuration.
* r2strand withdraws a prefix of B and then announces a fresh prefix C.

Checks, for pre-policy and for Loc-RIB separately:

* the collector that is left logs the withdrawal of the B prefix before the
  update for C.  C shows that the session works, so a missing withdrawal
  means that bgpd dropped it.
"""

import os
import re
import sys
import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join("../"))
sys.path.append(os.path.join("../lib/"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.bgp import verify_bgp_convergence_from_running_config
from .bgpbmp import BMPSequenceContext, bmp_update_seq, get_bmp_messages
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

FAST_IP = "192.0.2.10"
SLOW_IP = "192.0.2.20"
BMP_PORT = 1789

# Group A is large enough that bmpslow's session stalls inside it.
GROUP_A = ["10.{}.{}.0/24".format(i // 256, i % 256) for i in range(1000)]
GROUP_B = ["198.18.{}.0/24".format(i) for i in range(20)]
DROPPED_PREFIX = GROUP_B[0]
FRESH_PREFIX = "198.51.100.0/24"

# bmpslow's MonSent must stay this far below the size of group A.  MonSent
# counts the messages of both monitoring kinds, and each kind has all of group A
# in its queue, so within this bound the session is still inside group A in both
# queues.
STALL_MARGIN = 100
# Consecutive polls with an unchanged MonSent that count as stalled.
STALL_POLLS = 5

# How long to poll for an expected state, in seconds.
CONVERGENCE_TIMEOUT = 130

SMALL_TCP_BUFFER = "4096 4096 4096"

POLICIES = ["pre-policy", "loc-rib"]

bmp_seq_context = BMPSequenceContext()


def build_topo(tgen):
    tgen.add_router("r1strand")
    tgen.add_router("r2strand")
    tgen.add_bmp_server("bmpfast", ip=FAST_IP, defaultRoute="via 192.0.2.1")
    tgen.add_bmp_server("bmpslow", ip=SLOW_IP, defaultRoute="via 192.0.2.1")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1strand"])
    switch.add_link(tgen.gears["bmpfast"])
    switch.add_link(tgen.gears["bmpslow"])

    tgen.add_link(
        tgen.gears["r1strand"], tgen.gears["r2strand"], "r1strand-eth1", "r2strand-eth0"
    )


def _expect(predicate, failure):
    """
    Poll the predicate until it returns True.  Otherwise fail with the given
    message and the predicate's last result.
    """
    success, res = topotest.run_and_expect(
        predicate, True, count=CONVERGENCE_TIMEOUT, wait=1
    )
    assert success, "{}: {}".format(failure, res)


def _set_tcp_buffer(router, sysctl):
    router.run("sysctl -w {}='{}'".format(sysctl, SMALL_TCP_BUFFER))
    value = router.run("sysctl -n {}".format(sysctl)).split()
    assert value == SMALL_TCP_BUFFER.split(), "{} is {} on {}".format(
        sysctl, value, router.name
    )


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # The BMP sockets are created after these are set.
    _set_tcp_buffer(tgen.gears["r1strand"], "net.ipv4.tcp_wmem")
    _set_tcp_buffer(tgen.gears["bmpslow"], "net.ipv4.tcp_rmem")

    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
        )

    tgen.start_router()

    logger.info("starting BMP servers")
    for bmp_name, server in tgen.get_bmp_servers().items():
        server.start(log_file=os.path.join(tgen.logdir, bmp_name, "bmp.log"))


def teardown_module(_mod):
    tgen = get_topogen()
    # A stopped collector does not react to the termination signal.
    tgen.gears["bmpslow"].run("kill -CONT $(cat {})".format(_slow_pid_file()))
    tgen.stop_topology()


def _slow_pid_file():
    return get_topogen().gears["bmpslow"].pid_file


def _fast_log_file():
    tgen = get_topogen()
    return os.path.join(tgen.logdir, "bmpfast", "bmp.log")


def _new_fast_messages(policy):
    """
    Return the new BMP route-monitoring messages (seq beyond the recorded
    baseline) of the given policy logged by bmpfast, in log order.
    """
    tgen = get_topogen()
    baseline = bmp_seq_context.get_seq()
    messages = get_bmp_messages(tgen.gears["bmpfast"], _fast_log_file())
    return [
        m
        for m in messages
        if m.get("seq", 0) > baseline
        and m.get("policy") == policy
        and m.get("bmp_log_type") in ("update", "withdraw")
    ]


def _logged_prefixes(policy, bmp_log_type):
    return {
        m.get("ip_prefix")
        for m in _new_fast_messages(policy)
        if m.get("bmp_log_type") == bmp_log_type
    }


def _fast_logged_all(prefixes, bmp_log_type):
    """
    Predicate: bmpfast logged a message of the given type for every prefix,
    in both policies.
    """

    def _check():
        for policy in POLICIES:
            missing = set(prefixes) - _logged_prefixes(policy, bmp_log_type)
            if missing:
                return "{} of {} {} {}s not logged yet".format(
                    len(missing), len(prefixes), policy, bmp_log_type
                )
        return True

    return _check


def _r1_prefixes():
    tgen = get_topogen()
    out = tgen.gears["r1strand"].vtysh_cmd("show bgp ipv4 unicast json", isjson=True)
    return set(out.get("routes", {}))


def _r1_holds(prefixes, present=True):
    """
    Predicate: r1strand has all of the prefixes, or none of them if present
    is False.
    """
    expected = len(prefixes) if present else 0

    def _check():
        held = len(set(prefixes) & _r1_prefixes())
        if held == expected:
            return True
        return "r1strand holds {} of {} prefixes, expected {}".format(
            held, len(prefixes), expected
        )

    return _check


def _r2_network_statements(prefixes, announce):
    tgen = get_topogen()
    commands = [
        "router bgp 65502",
        " address-family ipv4 unicast",
    ]
    commands += [
        "  {}network {}".format("" if announce else "no ", p) for p in prefixes
    ]
    tgen.gears["r2strand"].vtysh_multicmd("\n".join(commands), pretty_output=False)


def _bmp_clients():
    """
    Parse the connected-client lines of "show bmp" on r1strand into
    {collector ip: MonSent}.
    """
    tgen = get_topogen()
    clients = {}
    for line in tgen.gears["r1strand"].vtysh_cmd("show bmp").splitlines():
        fields = line.split()
        # <ip>:<port> <uptime> <MonSent> <MirrSent> <MirrLost> <ByteSent> ...
        if len(fields) >= 8 and ":" in fields[0] and re.match(r"^\d+:\d+", fields[1]):
            clients[fields[0].rsplit(":", 1)[0]] = int(fields[2])
    return clients


def _assert_slow_session_inside_group_a():
    """
    bmpslow's session is connected and has not sent all of group A.
    """
    monsent = _bmp_clients().get(SLOW_IP)
    assert monsent is not None, "no BMP session to {} in show bmp".format(SLOW_IP)
    assert (
        monsent <= len(GROUP_A) - STALL_MARGIN
    ), "bmpslow's session is at MonSent {}, not inside group A of {} prefixes".format(
        monsent, len(GROUP_A)
    )


def test_bgp_convergence():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = verify_bgp_convergence_from_running_config(tgen, dut="r1strand")
    assert result is True, "BGP is not converging"


def test_bmp_sessions_up():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _both_up():
        clients = _bmp_clients()
        if set(clients) == {FAST_IP, SLOW_IP}:
            return True
        return "connected BMP clients: {}".format(sorted(clients))

    _expect(_both_up, "both BMP sessions are not up")


def test_slow_session_stalls_inside_group_a():
    """
    With bmpslow stopped, r2strand announces group A.  bmpfast logs all of A
    in both policies while bmpslow's session stalls with MonSent well below
    the size of A.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pid = tgen.gears["bmpslow"].run("cat {}".format(_slow_pid_file())).strip()
    tgen.gears["bmpslow"].run("kill -STOP {}".format(pid))

    def _slow_stopped():
        state = tgen.gears["bmpslow"].run("ps -o stat= -p {}".format(pid)).strip()
        return True if state.startswith("T") else "state {!r}".format(state)

    _expect(_slow_stopped, "bmpslow (pid {}) is not stopped".format(pid))

    bmp_update_seq(tgen.gears["bmpfast"], _fast_log_file(), bmp_seq_context)

    _r2_network_statements(GROUP_A, announce=True)

    _expect(_r1_holds(GROUP_A), "r2strand's group A did not reach r1strand")
    _expect(_fast_logged_all(GROUP_A, "update"), "group A did not reach bmpfast")

    readings = []

    def _slow_stalled():
        monsent = _bmp_clients().get(SLOW_IP)
        if monsent is None:
            return "no BMP session to {} in show bmp".format(SLOW_IP)
        readings.append(monsent)
        recent = readings[-STALL_POLLS:]
        if len(recent) < STALL_POLLS or len(set(recent)) != 1:
            return "MonSent of {} is still moving: {}".format(SLOW_IP, recent)
        return True

    _expect(_slow_stalled, "bmpslow's session did not stall")
    logger.info(
        "bmpslow's session stalled at MonSent {} of {} prefixes".format(
            readings[-1], len(GROUP_A)
        )
    )
    _assert_slow_session_inside_group_a()


def test_group_b_queued_behind_slow_session():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    bmp_update_seq(tgen.gears["bmpfast"], _fast_log_file(), bmp_seq_context)

    _r2_network_statements(GROUP_B, announce=True)

    _expect(_r1_holds(GROUP_B), "r2strand's group B did not reach r1strand")
    _expect(_fast_logged_all(GROUP_B, "update"), "group B did not reach bmpfast")
    _assert_slow_session_inside_group_a()


def test_group_a_withdrawn():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    bmp_update_seq(tgen.gears["bmpfast"], _fast_log_file(), bmp_seq_context)

    _r2_network_statements(GROUP_A, announce=False)

    _expect(_r1_holds(GROUP_A, present=False), "group A was not withdrawn on r1strand")
    _expect(
        _fast_logged_all(GROUP_A, "withdraw"),
        "withdrawals of group A did not reach bmpfast",
    )
    _assert_slow_session_inside_group_a()


def test_slow_session_removed():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.gears["r1strand"].vtysh_multicmd(
        "router bgp 65501\n"
        " bmp targets bt1\n"
        "  no bmp connect {} port {} min-retry 100 max-retry 10000\n".format(
            SLOW_IP, BMP_PORT
        ),
        pretty_output=False,
    )

    def _only_fast_connected():
        clients = _bmp_clients()
        if set(clients) == {FAST_IP}:
            return True
        return "connected BMP clients: {}".format(sorted(clients))

    _expect(_only_fast_connected, "bmpslow's session was not removed")


def test_fresh_prefix_reaches_remaining_collector():
    """
    r2strand withdraws one prefix of group B and then announces a fresh
    prefix.  The fresh prefix is logged by bmpfast in both policies.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    bmp_update_seq(tgen.gears["bmpfast"], _fast_log_file(), bmp_seq_context)

    _r2_network_statements([DROPPED_PREFIX], announce=False)

    _expect(
        _r1_holds([DROPPED_PREFIX], present=False),
        "{} was not withdrawn on r1strand".format(DROPPED_PREFIX),
    )

    _r2_network_statements([FRESH_PREFIX], announce=True)

    _expect(_r1_holds([FRESH_PREFIX]), "{} did not reach r1strand".format(FRESH_PREFIX))
    _expect(
        _fast_logged_all([FRESH_PREFIX], "update"),
        "{} did not reach bmpfast".format(FRESH_PREFIX),
    )


@pytest.mark.parametrize("policy", POLICIES)
def test_withdrawal_logged_before_fresh_update(policy):
    """
    The queue is first in, first out: the withdrawal of the group B prefix
    precedes the update for the fresh prefix in bmpfast's log.
    """
    # No routers_have_failure() check here: a failure for one policy would skip
    # the other one.
    messages = _new_fast_messages(policy)

    def _position(bmp_log_type, prefix):
        for index, m in enumerate(messages):
            if m.get("bmp_log_type") == bmp_log_type and m.get("ip_prefix") == prefix:
                return index
        return None

    fresh_update = _position("update", FRESH_PREFIX)
    assert (
        fresh_update is not None
    ), "test scenario broken: no {} update for {} logged by bmpfast".format(
        policy, FRESH_PREFIX
    )

    withdrawal = _position("withdraw", DROPPED_PREFIX)
    assert withdrawal is not None and withdrawal < fresh_update, (
        "the {} withdrawal of {} was dropped: bmpfast logged the update "
        "for {} (message {} of {}) but no earlier withdrawal of {}".format(
            policy,
            DROPPED_PREFIX,
            FRESH_PREFIX,
            fresh_update,
            len(messages),
            DROPPED_PREFIX,
        )
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
