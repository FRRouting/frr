#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# fuzz_data_plane.py
#
# Copyright (c) 2026 by Ruben Herold
#
"""
Random sequences for test_bfd_dplane_decline_matrix_topo1.py.

    fuzz_data_plane.py <port> <result file> <first seed> <count>

A data plane connects to bfdd, takes the two sessions it offers and then does
what a seed says: report a state, decline, ask a session back, shut a session
down or bring it up, ask for the counters (and answer, or decline instead), with
every write cut at a random place. After each step it checks what has to be
true whatever happened before:

* bfdd answers and does not spin;
* a session the data plane declined is down or shut down, never up or
  initializing, and has no remote discriminator, since nobody answers it;
* a session the data plane has was never up unless the data plane said so;
* the sessions the data plane has are the ones the model says it has.

It writes the seeds that broke something with the steps that led there.
"""

import json
import os
import random
import socket
import struct
import subprocess
import sys
import threading
import time

from mock_data_plane import (
    COUNTERS,
    PEERS,
    REQUEST_COUNTERS,
    STATE,
    DataPlane,
    counters,
    decline,
    peer,
    shutdown,
    state_change,
)

ROLES = ("active", "passive")


def bfdd_pid():
    "The bfdd that listens for data planes."
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/{}/cmdline".format(pid), "rb") as f:
                cmd = f.read().split(b"\0")
        except OSError:
            continue
        if cmd and cmd[0].endswith(b"bfdd") and b"--dplaneaddr" in cmd:
            return int(pid)
    return None


def cpu_ticks(pid):
    with open("/proc/{}/stat".format(pid)) as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


class Sequence:
    def __init__(self, port, seed):
        self.rng = random.Random(seed)
        self.seed = seed
        self.steps = []
        self.dp = DataPlane(port)
        self.have = set()  # sessions the data plane has
        self.declined = set()  # declined and not asked back
        self.said_up = set()  # the data plane reported up since it got it
        self.shut = set()
        self.ever_shut = set()
        self.pid = bfdd_pid()

    def log(self, text):
        self.steps.append(text)

    def stack(self):
        "Where bfdd is, if gdb is there to tell: a hang is easier to find with it."
        if self.pid is None:
            return ""
        try:
            out = subprocess.run(
                ["gdb", "-p", str(self.pid), "-batch", "-ex", "bt 12"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            ).stdout
        except (OSError, subprocess.TimeoutExpired):
            return ""
        return " stack: " + " | ".join(
            line.strip()[:90] for line in out.splitlines() if line.startswith("#")
        )

    def fail(self, why):
        if "answer" in why or "return" in why:
            why += self.stack()
        raise AssertionError("{} (seed {}): {}".format(why, self.seed, self.steps))

    def send(self, data, boundaries):
        """Send whole messages, cut once at a place that is not inside the first
        eight bytes of a message (bfdd's older bug, FRR #24700)."""
        cuts = []
        start = 0
        for end in boundaries:
            cuts += range(start + 8, end + 1)
            start = end
        if cuts and self.rng.random() < 0.6:
            cut = self.rng.choice(cuts)
            self.dp.sock.sendall(data[:cut])
            time.sleep(self.rng.choice((0.0, 0.01, 0.05)))
            self.dp.sock.sendall(data[cut:])
        else:
            self.dp.sock.sendall(data)

    def settle(self):
        "Everything sent has been handled when bfdd answers, and it was offered."
        self.dp.sock.settimeout(8)
        try:
            self.dp.barrier()
        except socket.timeout:
            self.fail("bfdd did not answer the data plane")

    def check(self, quiet=False):
        """With `quiet` the data plane sends nothing and waits: everything it
        sent has to be handled by bfdd without further traffic, which a barrier
        would hide, since it wakes bfdd up."""
        if quiet:
            time.sleep(0.5)
        else:
            self.settle()
        pid = self.pid
        if pid is None or not os.path.exists("/proc/{}".format(pid)):
            self.fail("bfdd is gone")
        before = cpu_ticks(pid)
        time.sleep(0.3)
        busy = (cpu_ticks(pid) - before) / os.sysconf("SC_CLK_TCK") / 0.3
        if busy > 0.5:
            self.fail("bfdd uses {:.0%} of a cpu while nothing happens".format(busy))

        for role in ROLES:
            try:
                got = peer(role)
            except subprocess.TimeoutExpired:
                self.fail("bfdd did not answer vtysh")
            status, remote = got.get("status"), got.get("remote-id")
            if status is None:
                self.fail("bfdd did not answer vtysh about {}".format(role))
            if role in self.declined:
                if status not in ("down", "shutdown"):
                    self.fail("declined {} session is {}".format(role, status))
                # A session that was shut down keeps the discriminator the
                # data plane gave it, like one that is shut down and brought
                # up in bfdd does: AdminDown has to carry it to be accepted.
                if remote and role not in self.ever_shut:
                    self.fail(
                        "declined {} session keeps remote-id {}".format(role, remote)
                    )
            elif role in self.have and status == "up" and role not in self.said_up:
                self.fail(
                    "{} session is up and the data plane never said so".format(role)
                )
        missing = self.have - set(self.dp.lids)
        if missing and not quiet:
            self.fail("{} asked back, but bfdd did not offer it again".format(missing))

    def wait_offers(self):
        """The data plane has to know a session before it can name it: after an
        ask-back the offer comes a moment later, and under load that can be
        after the next step. (Not while a request for counters is waiting.)"""
        self.dp.sock.settimeout(8)
        while set(self.have) - set(self.dp.lids):
            try:
                self.dp.take()
            except socket.timeout:
                self.fail("bfdd did not offer a session that was asked back")

    # the steps

    def do_state(self):
        self.wait_offers()
        role = self.rng.choice(ROLES)
        if role not in self.have:
            return
        name = self.rng.choice(("up", "init", "down"))
        self.log("state {} {}".format(role, name))
        self.send(
            state_change(self.dp.lids[role], STATE[name]),
            [36],
        )
        if name == "up":
            self.said_up.add(role)

    def do_decline(self):
        self.wait_offers()
        role = self.rng.choice(ROLES)
        self.log("decline {}".format(role))
        self.send(decline(self.dp.lids.get(role, 0x7FFFFFF0), 1), [16])
        if role in self.have:
            self.have.discard(role)
            self.declined.add(role)
            self.said_up.discard(role)

    def do_askback(self):
        self.wait_offers()
        role = self.rng.choice(ROLES)
        self.log("askback {}".format(role))
        self.send(decline(self.dp.lids.get(role, 0x7FFFFFF0), 0), [16])
        if role in self.declined:
            self.declined.discard(role)
            self.dp.lids.pop(role, None)  # a new offer is coming
            self.have.add(role)

    def do_shutdown(self):
        role = self.rng.choice(ROLES)
        on = self.rng.random() < 0.5
        self.log("{} {}".format("shutdown" if on else "no shutdown", role))
        shutdown(role, on)
        (self.shut.add if on else self.shut.discard)(role)
        self.ever_shut.add(role)

    def do_counters(self):
        self.log("counters")
        done = []

        def run():
            try:
                done.append(
                    subprocess.run(
                        ["vtysh", "-c", "show bfd peers counters"],
                        capture_output=True,
                        text=True,
                        timeout=12,
                        check=False,
                    ).stdout
                )
            except subprocess.TimeoutExpired:
                done.append(None)

        thread = threading.Thread(target=run)
        thread.start()
        while thread.is_alive():
            self.dp.sock.settimeout(0.3)
            try:
                kind, ident, data = self.dp.take()
            except socket.timeout:
                continue
            if kind != REQUEST_COUNTERS:
                continue
            lid = struct.unpack("!I", data[8:12])[0]
            role = next((r for r, v in self.dp.lids.items() if v == lid), None)
            how = self.rng.choice(("answer", "decline", "askback", "other"))
            if (
                how == "other"
                and [r for r in ROLES if r != role][0] not in self.dp.lids
            ):
                how = "answer"  # the other session is not known yet
            self.log("  request for {}: {}".format(role, how))
            if role not in self.have:
                self.send(counters(lid, ident), [80])
                continue
            if how == "answer":
                self.send(counters(lid, ident), [80])
            elif how == "other":
                # the counters, and in the same write a decline for the other
                other = [r for r in ROLES if r != role][0]
                other_lid = self.dp.lids.get(other, 0x7FFFFFF0)
                self.send(counters(lid, ident) + decline(other_lid, 1), [80, 96])
                if other in self.have:
                    self.have.discard(other)
                    self.declined.add(other)
                    self.said_up.discard(other)
            else:
                data = decline(lid, 1, ident if how == "askback" else 0)
                bounds = [16]
                if how == "askback":
                    data += decline(lid, 0)
                    bounds = [16, 32]
                self.send(data, bounds)
                self.have.discard(role)
                self.said_up.discard(role)
                if how == "askback":
                    self.dp.lids.pop(role, None)
                    self.have.add(role)
                else:
                    self.declined.add(role)
        thread.join()
        if done[0] is None:
            self.fail("show bfd peers counters did not return")

    def run(self, length):
        for role in ROLES:
            shutdown(role, False)
        self.dp.sock.settimeout(8)
        self.dp.sessions()
        self.have = set(ROLES)
        steps = (
            self.do_state,
            self.do_state,
            self.do_decline,
            self.do_askback,
            self.do_shutdown,
            self.do_counters,
        )
        for _ in range(length):
            self.rng.choice(steps)()
            self.check(quiet=self.rng.random() < 0.3)
        self.dp.sock.close()


def main():
    port, out, first, count = (
        int(sys.argv[1]),
        sys.argv[2],
        int(sys.argv[3]),
        int(sys.argv[4]),
    )
    failures = []
    for seed in range(first, first + count):
        try:
            Sequence(port, seed).run(25)
        except (AssertionError, OSError, EOFError, socket.timeout) as err:
            failures.append(str(err))
            # a bfdd that is gone or stuck cannot go on
            if "bfdd" in str(err):
                break
        time.sleep(0.2)
    with open(out, "w") as f:
        json.dump(failures, f)


if __name__ == "__main__":
    main()
