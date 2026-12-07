#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bfd_dplane_session_decline_topo1.py
#
# Copyright (c) 2026 by Ruben Herold
#

"""
Test that a data plane can decline a single session with BFD_SESSION_DECLINE.

r1's bfdd listens for data planes (the server mode: the accepted sockets block,
unlike the ones bfdd opens itself). A data plane connects to it, declines the
session towards 192.168.1.2 and takes the multihop one towards 192.168.1.3. r2
runs plain bfdd.

The declined session has to run in bfdd and come up with r2, so bfdd has to
listen for it. A change of the session does not offer it to the data plane
again. When the data plane asks for it back, it is offloaded and bfdd stops
listening.

The listener stands in for the data plane. It runs no BFD state machine, it
records what it was sent and what it declined.
"""

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bfdd]

DPLANE_PORT = 50700

DECLINED_PEER = "192.168.1.2"
TAKEN_PEER = "192.168.1.3"
TAKEN_KEY = "{} multihop local-address 192.168.1.1".format(TAKEN_PEER)
# r2's view of the same two sessions
R2_SINGLE = "192.168.1.1"
R2_MULTI = "192.168.1.1 multihop local-address 192.168.1.3"


def setup_module(mod):
    topodef = {"s1": ("r1", "r2")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    dump_file = os.path.join(r1.gearlogdir, "bfd_dplane.data")

    # bfdd listens, the listener connects to it and tries until bfdd is there.
    r1.load_frr_config(
        daemons=[
            (
                TopoRouter.RD_BFD_DPLANE_LISTENER,
                "-C {} -D {} -Q -z {}".format(DPLANE_PORT, DECLINED_PEER, dump_file),
            ),
            (TopoRouter.RD_ZEBRA, None),
            (
                TopoRouter.RD_BFD,
                "--dplaneaddr ipv4:127.0.0.1:{}".format(DPLANE_PORT),
            ),
        ],
    )
    tgen.gears["r2"].load_frr_config(
        daemons=[(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BFD, None)]
    )

    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _listener_pid():
    router = get_topogen().gears["r1"]
    pid_file = os.path.join(router.gearlogdir, "bfd_dplane_listener.pid")
    try:
        with open(pid_file) as f:
            return f.read().strip()
    except FileNotFoundError:
        return None


def _listener_dump():
    """Ask the listener to write its state out, and return it.

    The old file is removed first and the new one is complete when it ends with
    the marker: waiting for the modification time to change is not enough, two
    dumps a few milliseconds apart can get the same one on some file systems.
    """
    router = get_topogen().gears["r1"]
    dump_file = os.path.join(router.gearlogdir, "bfd_dplane.data")

    pid = _listener_pid()
    if pid is None:
        return ""

    try:
        os.unlink(dump_file)
    except FileNotFoundError:
        pass

    router.run("kill -SIGUSR1 {}".format(pid))

    dump = []

    def complete():
        try:
            with open(dump_file) as f:
                dump[:] = [f.read()]
        except FileNotFoundError:
            return False
        return dump[0].rstrip().endswith("====")

    topotest.run_and_expect(complete, True)
    return dump[0] if dump else ""


def _offloaded():
    "The local discriminators of the sessions the listener holds."
    return {int(x) for x in re.findall(r"^  lid: (\d+)$", _listener_dump(), re.M)}


def _declined():
    "The local discriminators of the sessions the listener declined."
    return {
        int(x) for x in re.findall(r"^  declined lid: (\d+)$", _listener_dump(), re.M)
    }


def _peer(router, key):
    return json.loads(router.vtysh_cmd("show bfd peer {} json".format(key)))


def _lid(key):
    return _peer(get_topogen().gears["r1"], key).get("id")


def _status(router, key):
    return _peer(router, key).get("status")


def _input_messages():
    "How many messages bfdd has read from the data plane."
    out = get_topogen().gears["r1"].vtysh_cmd("show bfd distributed")
    m = re.search(r"Input messages:\s+(\d+)", out)
    return int(m.group(1)) if m else 0


# Run in r1's namespace: a UDP socket that cannot bind a BFD control port
# without SO_REUSEADDR/SO_REUSEPORT (bfdd sets both) has found it taken.
# connect() says nothing for UDP, it succeeds without a listener.
BFD_PORTS_PROBE = """
import socket
for family, wildcard in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
    for port in (3784, 4784):
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.bind((wildcard, port))
        except OSError:
            print(port)
        finally:
            sock.close()
"""


def _bfd_ports():
    "The BFD control ports that are taken in r1's namespace, by bfdd."
    out = get_topogen().gears["r1"].run("python3 -c '{}'".format(BFD_PORTS_PROBE))
    return sorted({int(port) for port in out.split()})


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def _counters():
    "`show bfd peers counters`, which fails the test and does not hang it if bfdd stops."
    out = get_topogen().gears["r1"].run("timeout 30 vtysh -c 'show bfd peers counters'")
    assert out.strip(), "bfdd did not answer the request for the counters"
    return out


def _expect(func, want, why):
    _, result = topotest.run_and_expect(func, want, count=30, wait=1)
    assert result == want, "{}: got {}, expected {}".format(why, result, want)


def _received(message):
    "How many messages of this type the listener received."
    m = re.search(r"^  {}: (\d+)$".format(message), _listener_dump(), re.M)
    return int(m.group(1)) if m else None


def test_declined_session_runs_in_bfdd():
    "The session the data plane declines comes up with r2 in bfdd."
    _skip_on_failure()

    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]

    _expect(_declined, {_lid(DECLINED_PEER)}, "sessions the data plane declined")
    _expect(_offloaded, {_lid(TAKEN_KEY)}, "sessions the data plane holds")
    _expect(lambda: _status(r1, DECLINED_PEER), "up", "r1's declined session")
    _expect(lambda: _status(r2, "192.168.1.1"), "up", "r2's session")
    assert 3784 in _bfd_ports(), "bfdd does not listen for its session"
    # The session keeps existing, the data plane just does not run it: bfdd
    # does not answer a decline with a deletion.
    assert _received("DP_DELETE_SESSION") == 0, "bfdd deleted the declined session"


def _adds():
    "How many DP_ADD_SESSION messages the listener received."
    m = re.search(r"^  DP_ADD_SESSION: (\d+)$", _listener_dump(), re.M)
    return int(m.group(1)) if m else None


def test_change_does_not_offer_again():
    "A change or new capabilities do not offer a declined session again."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]
    lid = _lid(DECLINED_PEER)
    adds = _adds()
    assert adds is not None, "the listener dump has no message counts"

    def bfd_peer(cmds):
        r1.vtysh_cmd(
            "configure terminal\n bfd\n  peer {}\n{}".format(DECLINED_PEER, cmds)
        )

    # A change of the session first.
    bfd_peer("   transmit-interval 400\n")
    _expect(
        lambda: _peer(r1, DECLINED_PEER).get("transmit-interval"),
        400,
        "the interval after the change",
    )
    # The data plane declaring its capabilities again makes bfdd offer it
    # every session that runs in bfdd.
    received = _input_messages()
    r1.run("kill -SIGUSR2 {}".format(_listener_pid()))
    _expect(
        lambda: _input_messages() > received,
        True,
        "bfdd reading the message with the capabilities",
    )
    assert _status(r1, DECLINED_PEER) == "up", "the declined session left bfdd"

    assert lid not in _offloaded(), "the session went to the data plane"
    assert _adds() == adds, "the data plane was offered the declined session again"


def test_asked_back_is_offloaded():
    "A session the data plane asks back for runs in the data plane."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]
    lid = _lid(DECLINED_PEER)

    r1.run("kill -WINCH {}".format(_listener_pid()))

    _expect(_offloaded, {lid, _lid(TAKEN_KEY)}, "sessions the data plane holds")
    _expect(_declined, set(), "sessions the data plane still has declined")
    _expect(_bfd_ports, [], "bfdd listening while the data plane runs everything")
    _expect(lambda: _status(r1, DECLINED_PEER), "up", "the session after the move")


def test_decline_while_counters_are_requested():
    "A decline in answer to a counters request does not stop bfdd."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]

    r2 = get_topogen().gears["r2"]

    # Both sessions are in the data plane, which sends no packets: r2 sees them
    # go down. Only a session that bfdd runs itself brings them up again.
    _expect(lambda: _status(r2, R2_SINGLE), "down", "r2's single hop session")
    _expect(lambda: _status(r2, R2_MULTI), "down", "r2's multihop session")

    # r2 holds its sessions down meanwhile: a session bfdd takes back would
    # otherwise be up with r2 again within milliseconds, and the check below
    # could not tell it from one that never went down.
    def r2_peers(cmd):
        r2.vtysh_cmd(
            "configure terminal\n bfd\n  peer {}\n   {}\n  exit\n"
            " peer {}\n   {}\n".format(R2_SINGLE, cmd, R2_MULTI, cmd)
        )

    r2_peers("shutdown")

    # Both sessions are in the data plane here. The listener answers the
    # request for the counters of the first with a decline without a message
    # ID. It answers the second with a decline that has the ID of the request,
    # which is read while bfdd waits for the counters, and asks for the session
    # back at once. On a blocking socket bfdd would wait for ever, either for
    # the counters or, after the session is back, for an answer that does not
    # come. A decline with the ID of the request must not be taken for the
    # counters.
    _counters()
    # Look at both sessions at once, the one bfdd runs is told apart below.
    status = {
        DECLINED_PEER: _status(r1, DECLINED_PEER),
        TAKEN_KEY: _status(r1, TAKEN_KEY),
    }

    # One session stays declined and runs in bfdd, the other is back in the
    # data plane. Which one depends on the order bfdd asks in.
    _expect(lambda: len(_offloaded()), 1, "sessions the data plane holds")
    # The data plane had both sessions up. The one bfdd took back is down at
    # once, it does not stay up on what the data plane reported until a timer
    # runs out. The other one is in the data plane again, which says it is up.
    held = _offloaded()
    for key, state in status.items():
        if _lid(key) not in held:
            assert (
                state != "up"
            ), "{} stayed up after the data plane declined it".format(key)
    # bfdd runs the session it took back: it comes up with r2 as soon as r2
    # lets it.
    r2_peers("no shutdown")
    _expect(
        lambda: sorted([_status(r2, R2_SINGLE) == "up", _status(r2, R2_MULTI) == "up"]),
        [False, True],
        "r2 sees the session bfdd runs up and the other down",
    )


def test_declined_session_that_is_shut_down_stays_so():
    "A session that is shut down does not come up when the data plane declines it."
    _skip_on_failure()

    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]

    # One session is in the data plane again, the one that was asked back.
    held = _offloaded()
    assert len(held) == 1, "sessions the data plane holds: {}".format(held)
    peer, r2_key = (
        (DECLINED_PEER, R2_SINGLE)
        if _lid(DECLINED_PEER) in held
        else (TAKEN_KEY, R2_MULTI)
    )

    # Shut it down while the data plane has it, then let the data plane decline
    # it by asking for its counters.
    r1.vtysh_cmd("configure terminal\n bfd\n  peer {}\n   shutdown\n".format(peer))
    _expect(lambda: _status(r1, peer), "shutdown", "the shut down session")

    _counters()

    _expect(_offloaded, set(), "sessions the data plane still holds")
    assert _status(r1, peer) == "shutdown", "the shut down session came up"
    assert _status(r2, r2_key) != "up", "r2 sees the shut down session up"


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
