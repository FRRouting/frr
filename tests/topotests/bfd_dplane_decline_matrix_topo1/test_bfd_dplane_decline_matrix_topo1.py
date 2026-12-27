#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bfd_dplane_decline_matrix_topo1.py
#
# Copyright (c) 2026 by Ruben Herold
#

"""
Test what bfdd does with a session the data plane declines, for every state the
session can have in the data plane, and what it does with an answer to a request
for counters that is cut at any byte.

r1's bfdd listens for data planes and has an active and a passive multihop
session towards peers that never answer, so that nothing but the data plane and
the configuration decides what state a session has. mock_data_plane.py is the
data plane, it sends the states and the declines and reads the state of the
sessions straight after bfdd has handled them, before a timer of bfdd can
change anything.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bfdd]

DPLANE_PORT = 50704
MOCK = os.path.join(CWD, "mock_data_plane.py")
FUZZ = os.path.join(CWD, "fuzz_data_plane.py")

# What a session is straight after the data plane declined it. A session that
# was up, initializing or AdminDown in the data plane is taken down, a session
# that is shut down stays so, with either kind of session.
AFTER_DECLINE = {
    "up": "down",
    "init": "down",
    "down": "down",
    "admin-down": "down",
    "shutdown": "shutdown",
    "shutdown-down": "shutdown",
}


def setup_module(mod):
    tgen = Topogen({"s1": ("r1",)}, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    # Both ends of each session are addresses of r1: what bfdd sends is
    # delivered, and nobody answers it, since there is no session in that
    # direction.
    for i in (1, 2):
        r1.run("ip addr add 10.1.0.{}/32 dev lo".format(i))
        r1.run("ip addr add 10.2.0.{}/32 dev lo".format(i))

    r1.load_frr_config(
        daemons=[
            (TopoRouter.RD_ZEBRA, None),
            (
                TopoRouter.RD_BFD,
                "--dplaneaddr ipv4:127.0.0.1:{}".format(DPLANE_PORT),
            ),
        ],
    )

    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def _run(mode, timeout):
    "Run the data plane in this mode and return what it found."
    r1 = get_topogen().gears["r1"]
    out = os.path.join(r1.gearlogdir, "mock_{}.json".format(mode))
    if os.path.exists(out):
        os.unlink(out)

    log = r1.run(
        "timeout {} python3 {} {} {} {} 2>&1".format(
            timeout, MOCK, mode, DPLANE_PORT, out
        )
    )
    assert os.path.exists(out), "the data plane did not finish ({}): {}".format(
        mode, log
    )
    with open(out) as f:
        return json.load(f)


def test_declined_session_in_every_state():
    "A declined session goes down unless it is shut down, active or passive."
    _skip_on_failure()

    cases = _run("matrix", 120)
    assert cases, "the data plane found nothing"
    for case in cases:
        state = case["state"]
        assert all(
            case["ready"].values()
        ), "the data plane could not put the sessions in {}: {}".format(
            state, case["ready"]
        )
        if not state.startswith("shutdown"):
            # and the remote discriminator of the data plane is not kept
            assert case["remote"] == {"active": 0, "passive": 0}, (
                "sessions that were {} in the data plane keep a remote "
                "discriminator: {}".format(state, case["remote"])
            )
        if state.startswith("shutdown"):
            assert case["later"] == case["after"], (
                "a shut down session changed state after the decline: "
                "{} then {}".format(case["after"], case["later"])
            )
            # (a passive session sends nothing before it hears from its peer)
            assert case["sent"]["active"], (
                "bfdd sent no AdminDown for a shut down session it took "
                "back: {}".format(case["sent"])
            )
        for role, after in case["after"].items():
            assert after == AFTER_DECLINE[state], (
                "{} session that was {} in the data plane is {} after the "
                "decline, expected {}".format(role, state, after, AFTER_DECLINE[state])
            )


def test_answer_cut_at_any_byte():
    "bfdd does not wait for an answer that does not come, wherever it is cut."
    _skip_on_failure()

    cases = _run("split", 150)
    assert cases, "the data plane found nothing"
    for case in cases:
        assert case[
            "output"
        ], "bfdd stopped answering with the answer cut at byte {}".format(case["cut"])
        assert (
            case["answered"] == 2
        ), "bfdd asked {} times with the answer cut at byte {}".format(
            case["answered"], case["cut"]
        )


def test_counters_and_a_decline_in_one_write():
    "A decline that follows the counters reply in the same write is not left unread."
    _skip_on_failure()

    cases = _run("pair", 60)
    assert cases, "the data plane found nothing"
    for case in cases:
        assert case[
            "output"
        ], "bfdd stopped answering: the decline after the counters reply was never read"
        assert case["declined"], "the session was not declined after the reply"
        assert not case[
            "asked_declined"
        ], "bfdd asked for the counters of a session that was declined"


def test_part_of_a_message():
    "bfdd answers while the rest of a message is still to come."
    _skip_on_failure()

    case = _run("partial", 60)
    assert case["answered"], "bfdd waited for the rest of a message"
    assert case["declined"], "the decline was not carried out when the rest came"


def test_decline_behind_the_last_reply():
    "A decline behind the last counters reply is handled although nothing else comes."
    _skip_on_failure()

    case = _run("last", 60)
    assert case["output"], "bfdd stopped answering"
    assert (
        case["status"] == "down"
    ), "the session was declined right behind the counters reply, and is {}".format(
        case["status"]
    )


def test_malformed_counters_reply():
    "A reply that is too short, or about another session, is not applied."
    _skip_on_failure()

    cases = _run("reply", 60)
    assert cases, "the data plane found nothing"
    for case in cases:
        assert case["output"], "bfdd stopped answering to a {} reply".format(
            case["case"]
        )
        assert not case["applied"], "bfdd applied a counters reply that was {}".format(
            "too short" if case["case"] == "short" else "about another session"
        )


def test_random_sequences():
    "Whatever the data plane does, bfdd keeps answering and keeps the sessions right."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]
    count = int(os.environ.get("BFD_DPLANE_FUZZ_SEEDS", "5"))
    first = int(os.environ.get("BFD_DPLANE_FUZZ_FIRST", "1"))
    out = os.path.join(r1.gearlogdir, "fuzz.json")
    if os.path.exists(out):
        os.unlink(out)

    log = r1.run(
        "timeout {} python3 {} {} {} {} {} 2>&1".format(
            60 + 25 * count, FUZZ, DPLANE_PORT, out, first, count
        )
    )
    assert os.path.exists(out), "the random sequences did not finish: {}".format(log)
    with open(out) as f:
        failures = json.load(f)
    assert not failures, "\n".join(failures)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
