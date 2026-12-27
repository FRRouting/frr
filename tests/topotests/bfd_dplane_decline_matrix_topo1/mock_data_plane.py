#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# mock_data_plane.py
#
# Copyright (c) 2026 by Ruben Herold
#
"""
A data plane for test_bfd_dplane_decline_matrix_topo1.py, written by hand
so that it can send what the listener of the topotests does not: any state of a
session, a message cut at any byte.

    mock_data_plane.py matrix <port> <result file>
    mock_data_plane.py split <port> <result file>

It connects to bfdd, takes the two sessions bfdd offers (the one towards
10.2.0.1 is active, the one towards 10.2.0.2 is passive) and writes what it
found as JSON.
"""

import json
import socket
import struct
import subprocess
import sys
import threading
import time

VERSION = 1
ECHO_REQUEST, ECHO_REPLY, ADD_SESSION = 0, 1, 2
STATE_CHANGE, REQUEST_COUNTERS, COUNTERS, DECLINE = 4, 5, 6, 9
STATE = {"admin-down": 0, "down": 1, "init": 2, "up": 3}

PEERS = {
    "active": "10.2.0.1 multihop local-address 10.1.0.1",
    "passive": "10.2.0.2 multihop local-address 10.1.0.2",
}
ADDRESS = {bytes([10, 2, 0, 1]): "active", bytes([10, 2, 0, 2]): "passive"}


def header(kind, length, ident=0):
    return struct.pack("!BBHHH", VERSION, 0, kind, ident, length)


def decline(lid, flag, ident=0):
    return header(DECLINE, 16, ident) + struct.pack("!IB3x", lid, flag)


def counters(lid, ident):
    return header(COUNTERS, 80, ident) + struct.pack("!I4x8Q", lid, *([0] * 8))


def state_change(lid, state):
    # lid, rid, remote flags, desired tx, required rx, required echo rx,
    # state, diagnostics, detection multiplier, one byte of padding
    return header(STATE_CHANGE, 36) + struct.pack(
        "!IIIIIIBBBx", lid, 777, 0, 1000000, 1000000, 0, state, 0, 3
    )


class DataPlane:
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port))
        self.sock.settimeout(10)
        self.buf = b""
        self.lids = {}

    def message(self):
        "The next message from bfdd: (type, id, bytes)."
        while True:
            if len(self.buf) >= 8:
                _, _, kind, ident, length = struct.unpack("!BBHHH", self.buf[:8])
                if len(self.buf) >= length:
                    data, self.buf = self.buf[:length], self.buf[length:]
                    return kind, ident, data
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("bfdd closed the connection")
            self.buf += chunk

    def take(self, kind=None):
        "Read until a message of this type, note the sessions that are added."
        while True:
            got, ident, data = self.message()
            if got == ADD_SESSION:
                role = ADDRESS.get(data[28:32])
                self.lids[role] = struct.unpack("!I", data[44:48])[0]
            if got == kind or kind is None:
                return got, ident, data

    def sessions(self, count=2):
        "Wait until bfdd has offered both sessions."
        while len(self.lids) < count:
            self.take(ADD_SESSION)

    def barrier(self):
        "Everything sent before has been handled when bfdd answers this."
        self.sock.sendall(header(ECHO_REQUEST, 24) + struct.pack("!QQ", 1, 0))
        self.take(ECHO_REPLY)


def vtysh(*cmds):
    args = ["vtysh"]
    for cmd in cmds:
        args += ["-c", cmd]
    return subprocess.run(
        args, capture_output=True, text=True, timeout=10, check=False
    ).stdout


def peer(role):
    out = vtysh("show bfd peer {} json".format(PEERS[role]))
    try:
        return json.loads(out)
    except ValueError:
        return {}


def status(role):
    return peer(role).get("status")


def sent(role):
    "Control packets bfdd sent for the session (the data plane sends its own)."
    out = vtysh("show bfd peers counters json")
    try:
        for entry in json.loads(out):
            if entry.get("peer") == PEERS[role].split()[0]:
                return entry.get("control-packet-output")
    except ValueError:
        pass
    return None


def shutdown(role, on):
    vtysh(
        "configure terminal",
        "bfd",
        "peer {}".format(PEERS[role]),
        "{}shutdown".format("" if on else "no "),
    )


def wait_status(role, want):
    for _ in range(60):
        if status(role) == want:
            return True
        time.sleep(0.05)
    return False


def matrix(dp):
    "Every state a session can have in the data plane, then the decline."
    results = []
    for state in ("up", "init", "down", "admin-down", "shutdown", "shutdown-down"):
        dp.sessions()
        for role in PEERS:
            if state.startswith("shutdown"):
                shutdown(role, True)
            if state != "shutdown":
                # "shutdown-down": the data plane reports down for a session
                # that is shut down, which does not make it a session to run.
                reported = "down" if state == "shutdown-down" else state
                dp.sock.sendall(state_change(dp.lids[role], STATE[reported]))
        dp.barrier()
        # "admin-down": the data plane reports AdminDown for a session that is
        # not shut down, which bfdd shows as "shutdown".
        shown = {"shutdown-down": "down", "admin-down": "shutdown"}.get(state, state)
        ready = {role: wait_status(role, shown) for role in PEERS}

        # Both declines in one write, then ask bfdd to answer after them: the
        # state is read before any timer of bfdd has had the time to run.
        dp.sock.sendall(b"".join(decline(dp.lids[r], 1) for r in PEERS))
        dp.barrier()
        after = {role: status(role) for role in PEERS}
        remote = {role: peer(role).get("remote-id") for role in PEERS}
        case = {"state": state, "ready": ready, "after": after, "remote": remote}
        if state.startswith("shutdown"):
            # A shut down session keeps advertising AdminDown for a while and
            # stays shut down after bfdd's own timers have had time to run.
            time.sleep(4)
            case["later"] = {role: status(role) for role in PEERS}
            case["sent"] = {role: sent(role) for role in PEERS}
        results.append(case)

        # Ask for the sessions back, the data plane has them again for the
        # next state.
        if state.startswith("shutdown"):
            for role in PEERS:
                shutdown(role, False)
        asked = dict(dp.lids)
        dp.lids.clear()
        dp.sock.sendall(b"".join(decline(lid, 0) for lid in asked.values()))
    return results


def split(dp):
    """Answer a request for counters with a decline, an ask-back and a third
    message, cut at every byte that matters, the rest a moment later."""
    results = []
    dp.sessions()
    # Not inside the first eight bytes of a message: bfdd reads the length of
    # a message before it knows that it has the whole header (#24700, with a
    # fix of its own), which is not what this tests.
    for cut in (8, 9, 12, 15, 16, 24, 31, 32, 40, 47):

        def answer(lid, ident):
            whole = (
                decline(lid, 1, ident)
                + decline(lid, 0)
                + decline(0x7FFFFFF0, 1)  # a session bfdd does not know
            )
            dp.sock.sendall(whole[:cut])
            time.sleep(0.3)
            dp.sock.sendall(whole[cut:])

        # `show bfd peers counters` asks once for each session the data plane
        # has, so the answers are given while the command runs.
        done = []

        def run():
            try:
                done.append(vtysh("show bfd peers counters"))
            except subprocess.TimeoutExpired:
                done.append(None)

        thread = threading.Thread(target=run)
        thread.start()
        answered = 0
        while thread.is_alive() and answered < 2:
            dp.sock.settimeout(0.5)
            try:
                kind, ident, data = dp.take()
            except socket.timeout:
                continue
            if kind == REQUEST_COUNTERS:
                answer(struct.unpack("!I", data[8:12])[0], ident)
                answered += 1
        thread.join()
        dp.sock.settimeout(10)
        results.append(
            {"cut": cut, "answered": answered, "output": done[0] is not None}
        )
        if done[0] is None:
            break
    return results


def pair(dp):
    """Answer the request for one session with its counters and, in the same
    write, a decline for the other session. bfdd handles both together, so it
    does not ask for the session that was declined."""
    results = []
    dp.sessions()
    done = []

    def run():
        try:
            done.append(vtysh("show bfd peers counters"))
        except subprocess.TimeoutExpired:
            done.append(None)

    thread = threading.Thread(target=run)
    thread.start()
    asked = []
    while thread.is_alive():
        dp.sock.settimeout(0.5)
        try:
            kind, ident, data = dp.take()
        except socket.timeout:
            continue
        if kind != REQUEST_COUNTERS:
            continue
        lid = struct.unpack("!I", data[8:12])[0]
        asked.append(lid)
        if len(asked) == 1:
            other = [x for x in dp.lids.values() if x != lid][0]
            dp.sock.sendall(counters(lid, ident) + decline(other, 1))
        # a second request is not answered, the session was declined
    thread.join()
    role = [r for r, x in dp.lids.items() if x == other][0]
    results.append(
        {
            "asked": len(asked),
            "asked_declined": asked.count(other),
            "declined": peer(role).get("runs-in") == "bfdd",
            "output": done[0] is not None,
        }
    )
    return results


def partial(dp):
    """Send the start of a decline, and ask bfdd something before the rest
    follows. bfdd must answer, it may not wait on the socket for the rest."""
    dp.sessions()
    whole = decline(dp.lids["active"], 1)
    dp.sock.sendall(whole[:12])
    time.sleep(0.3)
    done = []

    def run():
        try:
            done.append(vtysh("show bfd peers"))
        except subprocess.TimeoutExpired:
            done.append(None)

    thread = threading.Thread(target=run)
    thread.start()
    thread.join(5)
    answered = bool(done) and done[0] is not None
    dp.sock.sendall(whole[12:])
    thread.join()
    dp.barrier()
    return {"answered": answered, "declined": peer("active").get("runs-in") == "bfdd"}


def last(dp):
    """The data plane has one session. It answers the request for the counters
    and, in the same write, declines that session, and then says nothing more.
    The decline is only read if bfdd looks at what it has in its buffer."""
    dp.sessions()
    for role in PEERS:
        dp.sock.sendall(state_change(dp.lids[role], STATE["up"]))
    dp.barrier()
    dp.sock.sendall(decline(dp.lids["passive"], 1))
    dp.barrier()
    done = []

    def run():
        try:
            done.append(vtysh("show bfd peers counters"))
        except subprocess.TimeoutExpired:
            done.append(None)

    thread = threading.Thread(target=run)
    thread.start()
    while thread.is_alive():
        dp.sock.settimeout(0.5)
        try:
            kind, ident, data = dp.take()
        except socket.timeout:
            continue
        if kind == REQUEST_COUNTERS:
            lid = struct.unpack("!I", data[8:12])[0]
            dp.sock.sendall(counters(lid, ident) + decline(lid, 1))
    thread.join()
    time.sleep(1)
    return {"output": done[0] is not None, "status": status("active")}


def reply(dp):
    """Answer the requests for counters with a message that is too short, then
    with the counters of another session. bfdd must not read past the first and
    must not apply the second to the session it asked for."""
    results = []
    dp.sessions()
    for role in PEERS:
        dp.sock.sendall(state_change(dp.lids[role], STATE["up"]))
    dp.barrier()
    for case in ("short", "other"):
        done = []

        def run():
            try:
                done.append(vtysh("show bfd peers counters json"))
            except subprocess.TimeoutExpired:
                done.append(None)

        thread = threading.Thread(target=run)
        thread.start()
        while thread.is_alive():
            dp.sock.settimeout(0.5)
            try:
                kind, ident, data = dp.take()
            except socket.timeout:
                continue
            if kind != REQUEST_COUNTERS:
                continue
            lid = struct.unpack("!I", data[8:12])[0]
            if case == "short":
                dp.sock.sendall(header(COUNTERS, 12, ident) + struct.pack("!I", lid))
            else:
                other = [x for x in dp.lids.values() if x != lid][0]
                dp.sock.sendall(
                    header(COUNTERS, 80, ident)
                    + struct.pack("!I4x8Q", other, 0, 987654321, *([0] * 6))
                )
        thread.join()
        out = done[0]
        results.append(
            {
                "case": case,
                "output": out is not None,
                "applied": out is not None and "987654321" in out,
            }
        )
    dp.sock.settimeout(10)
    return results


def main():
    mode, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    dp = DataPlane(port)
    result = {
        "matrix": matrix,
        "split": split,
        "pair": pair,
        "last": last,
        "partial": partial,
        "reply": reply,
    }[mode](dp)
    with open(out, "w") as f:
        json.dump(result, f)


if __name__ == "__main__":
    main()
