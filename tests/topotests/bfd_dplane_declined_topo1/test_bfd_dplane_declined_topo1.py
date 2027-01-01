#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bfd_dplane_declined_topo1.py
#
# Copyright (c) 2026 by Abdul Wasey <w453y.me@gmail.com>
#

"""
Test that a session a data plane declines works in bfdd.

r1's bfdd is connected to a data plane that first declares that it
authenticates. r1 has two sessions with r2, which runs plain bfdd: an
authenticated single hop one and a multihop one without authentication.
Both are offloaded and bfdd listens on no BFD port.

The data plane then withdraws the declaration. The authenticated session
comes back to bfdd and has to come up with r2, so bfdd has to listen for
it. The other stays with the data plane, and r2's packets for it, which
now reach bfdd too, must leave it alone. When the data plane goes away,
bfdd stops listening again.

A data plane that comes back declaring authentication takes the session
again, with the interface bfdd learned from r2's packets since the
session has none configured. It keeps that interface when another
interface comes up.

The listener stands in for the data plane. It runs no BFD state machine,
it records what it was sent.

Last, a data plane declines a single session it was given. A new listener
declares authentication, so it is offered both sessions, and declines the
authenticated one with a reason. The declined session has to run in bfdd and
come up with r2, so bfdd has to listen for it. A change of the session does
not offer it to the data plane again. When the data plane asks for it back,
it is offloaded and bfdd stops listening. A decline that answers a request for
the counters does not stop bfdd, and a declined session that is shut down
stays so.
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

AUTH_PEER = "192.168.1.2"
PLAIN_PEER = "192.168.1.3"
PLAIN_KEY = "{} multihop local-address 192.168.1.1".format(PLAIN_PEER)
# r2's packets for the offloaded session reach bfdd for this long.
OFFLOADED_WATCH = 5

# What the listener declines in the last tests, and r2's view of the sessions.
DECLINED_PEER = AUTH_PEER
TAKEN_KEY = PLAIN_KEY
R2_SINGLE = "192.168.1.1"
R2_MULTI = "192.168.1.1 multihop local-address 192.168.1.3"
# The reason the listener gives (`-R`): no access to the interface.
DECLINE_REASON = 1


def setup_module(mod):
    topodef = {"s1": ("r1", "r2")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    dump_file = os.path.join(r1.gearlogdir, "bfd_dplane.data")

    # Keep bfdd from connecting to itself while the listener is stopped.
    topotest.sysctl_assure(
        r1.net, "net.ipv4.ip_local_reserved_ports", DPLANE_PORT, raises=True
    )

    # The listener has to be accepting before bfdd starts, since bfdd
    # connects to it as a client.
    r1.load_frr_config(
        daemons=[
            (
                TopoRouter.RD_BFD_DPLANE_LISTENER,
                "-c 0x1 -p {} -z {}".format(DPLANE_PORT, dump_file),
            ),
            (TopoRouter.RD_ZEBRA, None),
            (
                TopoRouter.RD_BFD,
                "--dplaneaddr ipv4c:127.0.0.1:{}".format(DPLANE_PORT),
            ),
        ],
    )
    tgen.gears["r2"].load_frr_config(
        daemons=[(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BFD, None)]
    )

    tgen.start_router()


def teardown_module(_mod):
    pid = _listener_pid()
    if pid is not None:
        get_topogen().gears["r1"].run("kill {}".format(pid))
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

    Remove the old file first and wait for the new one to be complete: two
    dumps a few milliseconds apart can get the same modification time.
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

    dump = ""
    for _ in range(50):
        try:
            with open(dump_file) as f:
                dump = f.read()
            if dump.rstrip().endswith("===="):
                return dump
        except FileNotFoundError:
            pass
        topotest.sleep(0.1)
    return dump


def _offloaded():
    "The local discriminators of the sessions the listener holds, None without a dump."
    dump = _listener_dump()
    if not dump:
        return None
    return {int(x) for x in re.findall(r"^  lid: (\d+)$", dump, re.M)}


def _peer(router, key):
    "The session as JSON, empty until bfdd has the configured session."
    out = router.vtysh_cmd("show bfd peer {} json".format(key))
    try:
        return json.loads(out)
    except ValueError:
        return {}


def _lid(key):
    return _peer(get_topogen().gears["r1"], key).get("id")


def _status(router, key):
    return _peer(router, key).get("status")


def _bfd_ports():
    "The BFD control ports that are taken in r1's namespace, by bfdd."
    r1 = get_topogen().gears["r1"]
    probe = os.path.join(CWD, "../lib/sysinfo.py")
    out = r1.run("python3 {} ports 3784 4784".format(probe))
    return sorted(int(port) for port in out.split())


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def _expect(func, want, why):
    _, result = topotest.run_and_expect(func, want, count=30, wait=1)
    assert result == want, "{}: got {}, expected {}".format(why, result, want)


def test_both_sessions_offloaded():
    "With authentication declared, both sessions go to the data plane."
    _skip_on_failure()

    _expect(
        lambda: None not in (_lid(AUTH_PEER), _lid(PLAIN_KEY)),
        True,
        "sessions bfdd has configured",
    )
    _expect(
        _offloaded,
        {_lid(AUTH_PEER), _lid(PLAIN_KEY)},
        "sessions the data plane holds",
    )
    _expect(_bfd_ports, [], "bfdd listening while the data plane runs everything")


def test_declined_session_comes_up():
    "A session the data plane gives back comes up with bfdd's peer."
    _skip_on_failure()

    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]
    r1.run("kill -SIGUSR2 {}".format(_listener_pid()))

    _expect(_offloaded, {_lid(PLAIN_KEY)}, "sessions the data plane holds")
    _expect(lambda: _status(r1, AUTH_PEER), "up", "r1's session in bfdd")
    _expect(lambda: _status(r2, "192.168.1.1"), "up", "r2's session")
    _expect(_bfd_ports, [3784, 4784], "bfdd listening for its session")


def test_offloaded_session_left_to_data_plane():
    "r2's packets for the offloaded session do not move it in bfdd."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]
    # The listener reports every session it holds as Up.
    _expect(lambda: _status(r1, PLAIN_KEY), "up", "the offloaded session")
    for _ in range(OFFLOADED_WATCH):
        topotest.sleep(1)
        assert _status(r1, PLAIN_KEY) == "up", "bfdd ran the offloaded session"
    assert _lid(PLAIN_KEY) in _offloaded(), "the data plane lost the session"


def test_no_data_plane_no_listening():
    "When the data plane goes away, bfdd leaves the ports free again."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]
    r1.run("kill {}".format(_listener_pid()))

    _expect(_bfd_ports, [], "bfdd listening with no data plane")


def _interfaces():
    "lid -> (ifindex, ifname) the listener holds."
    return {
        int(m.group(1)): (int(m.group(2)), m.group(3))
        for m in re.finditer(
            r"^  interface: lid (\d+) ifindex (\d+) ifname (\S+)$",
            _listener_dump(),
            re.M,
        )
    }


def test_learned_interface_kept():
    "A session without an interface keeps the one learned from its peer."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]
    dump_file = os.path.join(r1.gearlogdir, "bfd_dplane.data")
    # Redirect the daemon's output so the command does not wait on it.
    r1.cmd_raises(
        "{} -d -c 0x1 -p {} -z {} </dev/null >>{logdir}/bfd_dplane_listener.out"
        " 2>>{logdir}/bfd_dplane_listener.err".format(
            os.path.join(r1.net.daemondir, "bfd_dplane_listener"),
            DPLANE_PORT,
            dump_file,
            logdir=r1.gearlogdir,
        )
    )

    lid = _lid(AUTH_PEER)
    ifindex = int(r1.run("ip -o link show r1-eth0").split(":")[0])
    want = (ifindex, "r1-eth0")
    _expect(lambda: _interfaces().get(lid), want, "the session back in the data plane")

    r1.run("ip link add dum0 type dummy && ip link set dum0 up")
    r1.vtysh_cmd("configure terminal\ninterface dum0\nip address 10.0.5.1/24")
    # Give bfdd the interface and address events.
    topotest.sleep(2)
    assert _interfaces().get(lid) == want, "the session lost its interface"


def test_declining_data_plane():
    "A data plane that declares authentication declines the authenticated session."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]
    dump_file = os.path.join(r1.gearlogdir, "bfd_dplane.data")
    r1.run("kill {}".format(_listener_pid()))
    _expect(_bfd_ports, [], "bfdd listening with no data plane")

    # The daemon keeps no inherited output open, or run() waits on it.
    r1.run(
        "{} -d -c 0x1 -p {} -D {} -Q -R {} -z {} </dev/null >/dev/null 2>&1".format(
            os.path.join(r1.net.daemondir, "bfd_dplane_listener"),
            DPLANE_PORT,
            DECLINED_PEER,
            DECLINE_REASON,
            dump_file,
        )
    )

    _expect(_declined, {_lid(DECLINED_PEER)}, "sessions the data plane declined")
    _expect(_offloaded, {_lid(TAKEN_KEY)}, "sessions the data plane holds")


def _declined():
    "The local discriminators of the sessions the listener declined, None without a dump."
    dump = _listener_dump()
    if not dump:
        return None
    return {int(x) for x in re.findall(r"^  declined lid: (\d+)$", dump, re.M)}


def _input_messages():
    "How many messages bfdd has read from the data plane."
    out = get_topogen().gears["r1"].vtysh_cmd("show bfd distributed")
    m = re.search(r"Input messages:\s+(\d+)", out)
    return int(m.group(1)) if m else 0


def _counters():
    "`show bfd peers counters`, which fails the test and does not hang it if bfdd stops."
    out = get_topogen().gears["r1"].run("timeout 30 vtysh -c 'show bfd peers counters'")
    assert out.strip(), "bfdd did not answer the request for the counters"
    return out


def _received(message):
    "How many messages of this type the listener received."
    m = re.search(r"^  {}: (\d+)$".format(message), _listener_dump(), re.M)
    return int(m.group(1)) if m else None


def test_declined_session_runs_in_bfdd():
    "The session the data plane declines comes up with r2 in bfdd."
    _skip_on_failure()

    r1, r2 = get_topogen().gears["r1"], get_topogen().gears["r2"]

    _expect(lambda: _status(r1, DECLINED_PEER), "up", "r1's declined session")
    _expect(lambda: _status(r2, "192.168.1.1"), "up", "r2's session")
    assert 3784 in _bfd_ports(), "bfdd does not listen for its session"
    # The session keeps existing, the data plane just does not run it: bfdd
    # does not answer a decline with a deletion.
    assert _received("DP_DELETE_SESSION") == 0, "bfdd deleted the declined session"

    # The operator sees where each session runs, and why one was declined.
    declined = _peer(r1, DECLINED_PEER)
    assert declined.get("runs-in") == "bfdd", "the declined session runs in bfdd"
    assert declined.get("declined-by-data-plane") is True, "no decline shown"
    assert (
        declined.get("decline-reason") == "no access to the interface"
    ), "the reason shown is {}".format(declined.get("decline-reason"))
    taken = _peer(r1, TAKEN_KEY)
    assert taken.get("runs-in") == "data-plane", "the offloaded session is not shown"
    assert "declined-by-data-plane" not in taken, "a decline shown for it"
    text = r1.vtysh_cmd("show bfd peer {}".format(DECLINED_PEER))
    assert (
        "Runs in: bfdd (declined by the data plane: no access to the interface)" in text
    ), "the text output does not show the decline"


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
    # The first signal withdraws the capabilities, the second declares them.
    for _ in range(2):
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
    # back at once. bfdd must stop waiting when the session is declined, and
    # not wait for an answer after the session is back. A decline with the ID
    # of the request must not be taken for the counters.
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


def test_declined_session_is_forgotten_with_the_data_plane():
    "When the data plane goes away nothing is shown as declined by it."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]
    keys = (DECLINED_PEER, TAKEN_KEY)

    def declined():
        return [bool(_peer(r1, key).get("declined-by-data-plane")) for key in keys]

    assert any(declined()), "no session is declined before the data plane goes"
    r1.run("kill {}".format(_listener_pid()))
    _expect(declined, [False, False], "sessions shown as declined without a data plane")
    # bfdd still answers: an empty answer would look the same
    for key in keys:
        assert _peer(r1, key).get("status"), "bfdd does not know the session {}".format(
            key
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
