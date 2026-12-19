# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

from contextlib import contextmanager
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys

NEIGH_ADD, NEIGH_DELETE = 28, 29
NUD_REACHABLE, NUD_PROBE, NUD_FAILED = 0x02, 0x10, 0x20
NUD_NOARP, NUD_PERMANENT = 0x40, 0x80
FDB_STATIC = NUD_NOARP | NUD_PERMANENT


def resolve_neighbor(leaf, entry):
    """Replay nbrmgrd's NTF_USE request through the leaf's netlink socket."""
    ip, _, vlan = entry
    leaf.cmd_raises(
        [sys.executable, str(Path(__file__).resolve()), "resolve", ip, f"vlan{vlan}"]
    )


def _resolve_neighbor(ip, interface):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    address = socket.inet_pton(family, ip)
    # ndmsg with NUD_DELAY, NTF_USE and RTN_UNICAST, followed by NDA_DST.
    body = struct.pack(
        "=BBHiHBB", family, 0, 0, socket.if_nametoindex(interface), 8, 1, 1
    )
    body += struct.pack("=HH", 4 + len(address), 1) + address
    # NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE.
    request = struct.pack("=IHHII", 16 + len(body), NEIGH_ADD, 0x505, 1, 0) + body
    with socket.socket(
        socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE
    ) as netlink:
        netlink.bind((0, 0))
        netlink.settimeout(5)
        netlink.sendto(request, (0, 0))
        reply = netlink.recv(65536)
    _, kind, _, sequence, _ = struct.unpack_from("=IHHII", reply)
    (error,) = struct.unpack_from("=i", reply, 16)
    assert (kind, sequence, error) == (2, 1, 0), (kind, sequence, error)


def _read_binding_events(interface, port, ip, mac, vlan, *awaited):
    svi = socket.if_nametoindex(interface)
    port = socket.if_nametoindex(port)
    address_family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    address = socket.inet_pton(address_family, ip)
    mac = bytes.fromhex(mac.replace(":", ""))
    tag = struct.pack("=H", int(vlan))
    awaited_event = tuple(map(int, awaited))
    with socket.socket(
        socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE
    ) as netlink:
        netlink.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        netlink.bind((0, 4))  # RTMGRP_NEIGH
        netlink.setblocking(False)
        print("ready", flush=True)
        sources = [netlink] if awaited_event else [netlink, sys.stdin]
        done = False
        while not done:
            ready, _, _ = select.select(sources, [], [])
            done = sys.stdin in ready
            # Drain notifications even if the stop signal arrived in the same poll.
            while True:
                try:
                    messages = netlink.recv(65536)
                except BlockingIOError:
                    break
                while len(messages) >= 28:
                    length, kind = struct.unpack_from("=IH", messages)
                    message, messages = messages[:length], messages[(length + 3) & ~3 :]
                    family, _, _, index, state = struct.unpack_from(
                        "=BBHiH", message, 16
                    )
                    if kind not in (28, 29):  # RTM_NEWNEIGH, RTM_DELNEIGH
                        continue
                    neighbor = family == address_family and index == svi
                    fdb = family == 7 and index == port  # AF_BRIDGE
                    if not (neighbor or fdb):
                        continue
                    attrs = message[28:]
                    values = {}
                    while len(attrs) >= 4:
                        size, key = struct.unpack_from("=HH", attrs)
                        assert size >= 4
                        values[key] = attrs[4:size]
                        attrs = attrs[(size + 3) & ~3 :]
                    if neighbor and values.get(1) == address:  # NDA_DST
                        is_fdb = 0
                    elif fdb and values.get(2) == mac and values.get(5) == tag:
                        is_fdb = 1
                    else:
                        continue
                    if not awaited_event:
                        print(is_fdb, kind, state)
                    elif awaited_event[:2] == (is_fdb, kind) and awaited_event[2] in (
                        -1,
                        state,
                    ):
                        return
        assert sys.stdin.readline()


@contextmanager
def watch_binding(leaf, entry, *, await_event=None):
    """Collect this binding's kernel IP neighbor and FDB events."""
    ip, mac, vid = entry
    args = [
        sys.executable,
        str(Path(__file__).resolve()),
        f"vlan{vid}",
        "hostbond1",
        ip,
        mac,
        str(vid),
    ]
    if await_event is not None:
        args.extend(map(str, await_event))
    with leaf.popen(
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as monitor:
        try:
            assert monitor.stdout.readline() == "ready\n"
            changes = []
            yield changes
            output, error = monitor.communicate(
                None if await_event else "done\n", timeout=10
            )
            assert monitor.returncode == 0, error
            changes.extend(
                tuple(map(int, line.split())) for line in output.splitlines()
            )
        finally:
            if monitor.poll() is None:
                monitor.terminate()


@contextmanager
def observe_probe(leaf, entry):
    """Observe the kernel probe started by the action in the context."""
    with watch_binding(leaf, entry, await_event=(0, NEIGH_ADD, NUD_PROBE)):
        yield


@contextmanager
def observe_reachable(leaf, entry):
    with watch_binding(leaf, entry, await_event=(0, NEIGH_ADD, NUD_REACHABLE)):
        yield


@contextmanager
def observe_fdb_delete(leaf, entry):
    with watch_binding(leaf, entry, await_event=(1, NEIGH_DELETE, -1)):
        yield


@contextmanager
def observe_failure(leaf, entry):
    """Check the failure notification even if the kernel collects the entry."""
    with watch_binding(leaf, entry) as changes:
        yield
    assert (0, NEIGH_ADD, NUD_FAILED) in changes, (entry, changes)


@contextmanager
def check_fdb_delete(leaf, entry, deleted=False):
    with watch_binding(leaf, entry) as changes:
        yield
    assert any(fdb and op == NEIGH_DELETE for fdb, op, _ in changes) is deleted, (
        leaf.name,
        entry,
        changes,
    )


@contextmanager
def check_static_fdb(leaf, entry, *, permanent_arp=False):
    with watch_binding(leaf, entry) as changes:
        yield
    for fdb, op, state in changes:
        if fdb:
            assert op == NEIGH_ADD and state & FDB_STATIC, (leaf.name, entry, changes)
        elif permanent_arp:
            assert op == NEIGH_ADD and state == NUD_PERMANENT, (
                leaf.name,
                entry,
                changes,
            )


@contextmanager
def check_probe(leaf, entry):
    # The fixture keeps retransmits beyond this event window. A new neighbor
    # notification would reveal a replacement or a restart of this probe.
    with watch_binding(leaf, entry) as changes:
        yield
    assert not changes, (leaf.name, entry, changes)


def has_dynamic_fdb(leaf, entry):
    from lib.linux import bridge_fdb_show

    _, mac, vid = entry
    lines = bridge_fdb_show(leaf, "hostbond1", vlan=vid).splitlines()
    return any(
        fields[0] == mac and not {"static", "permanent"}.intersection(fields)
        for fields in (line.split() for line in lines)
        if fields
    )


if __name__ == "__main__":
    if sys.argv[1] == "resolve":
        _resolve_neighbor(*sys.argv[2:])
    else:
        _read_binding_events(*sys.argv[1:])
