#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by
# Sakari Lukkari <slukkari@icloud.com>
#
"""Minimal raw BGP speaker that removes its only AFI/SAFI with a dynamic
capability (CAPABILITY message, MP, action unset)."""

import argparse
import socket
import struct
import sys
import threading
import time

MARKER = b"\xff" * 16
OPEN = 1
UPDATE = 2
NOTIFICATION = 3
KEEPALIVE = 4
CAPABILITY = 6
CAPABILITY_CODE_MP = 1
CAPABILITY_CODE_AS4 = 65
CAPABILITY_CODE_DYNAMIC = 67
CAPABILITY_ACTION_UNSET = 1
AFI_IPV4 = 1
SAFI_UNICAST = 1


def log(message):
    print(message, flush=True)


def packet(kind, body=b""):
    return MARKER + struct.pack("!HB", 19 + len(body), kind) + body


def capability(code, value=b""):
    return struct.pack("!BB", code, len(value)) + value


def open_packet(local_as, local_ip):
    # IPv4 unicast is the only AFI/SAFI, so removing it removes the last one.
    capabilities = (
        capability(CAPABILITY_CODE_MP, struct.pack("!HBB", AFI_IPV4, 0, SAFI_UNICAST))
        + capability(CAPABILITY_CODE_AS4, struct.pack("!I", local_as))
        + capability(CAPABILITY_CODE_DYNAMIC)
    )
    optional = struct.pack("!BB", 2, len(capabilities)) + capabilities
    bgp_id = struct.unpack("!I", socket.inet_aton(local_ip))[0]
    body = struct.pack("!BHHIB", 4, local_as, 30, bgp_id, len(optional))
    return packet(OPEN, body + optional)


def update_packet(local_as, local_ip, prefix):
    address, length = prefix.split("/")
    length = int(length)
    origin = struct.pack("!BBBB", 0x40, 1, 1, 0)
    # AS4 is negotiated: 4-octet AS_PATH with one AS_SEQUENCE segment.
    as_path = struct.pack("!BBBBBI", 0x40, 2, 6, 2, 1, local_as)
    next_hop = struct.pack("!BBB", 0x40, 3, 4) + socket.inet_aton(local_ip)
    attributes = origin + as_path + next_hop
    nlri = struct.pack("!B", length) + socket.inet_aton(address)[: (length + 7) // 8]
    body = struct.pack("!H", 0) + struct.pack("!H", len(attributes)) + attributes
    return packet(UPDATE, body + nlri)


def mp_unset_packet():
    # Action, capability code, capability length, then the MP value.
    value = struct.pack("!HBB", AFI_IPV4, 0, SAFI_UNICAST)
    body = struct.pack("!BBB", CAPABILITY_ACTION_UNSET, CAPABILITY_CODE_MP, len(value))
    return packet(CAPABILITY, body + value)


class Session:
    def __init__(self, args):
        self.args = args
        self.sock = None
        self.lock = threading.Lock()
        self.closed = threading.Event()

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def send(self, data):
        # The keepalive thread and the main thread share the socket.
        with self.lock:
            self.sock.sendall(data)

    def _read_exact(self, length):
        data = b""
        while len(data) < length:
            chunk = self.sock.recv(length - len(data))
            if not chunk:
                raise EOFError("peer closed TCP connection")
            data += chunk
        return data

    def recv_message(self):
        header = self._read_exact(19)
        if header[:16] != MARKER:
            raise RuntimeError("bad BGP marker")
        length, kind = struct.unpack("!HB", header[16:19])
        if length < 19 or length > 4096:
            raise RuntimeError("invalid BGP message length %d" % length)
        return kind, self._read_exact(length - 19)

    def establish_once(self):
        self.sock = socket.create_connection((self.args.peer_ip, 179), timeout=5)
        self.sock.settimeout(10)
        self.sock.sendall(open_packet(self.args.local_as, self.args.local_ip))
        kind, body = self.recv_message()
        if kind != OPEN:
            raise RuntimeError(
                "expected OPEN, got type=%d body=%s" % (kind, body.hex())
            )
        self.sock.sendall(packet(KEEPALIVE))
        while True:
            kind, body = self.recv_message()
            if kind == KEEPALIVE:
                return
            if kind == NOTIFICATION:
                raise RuntimeError("OPEN rejected: %s" % body.hex())

    def establish(self):
        deadline = time.time() + 90
        while True:
            try:
                self.establish_once()
                log("ESTABLISHED")
                return
            except (OSError, EOFError, RuntimeError) as error:
                self.close()
                if time.time() >= deadline:
                    raise
                log("handshake retry: %s" % error)
                time.sleep(1)

    def keepalive_forever(self):
        # Hold time is 30 seconds.  Keep the session up even while the main
        # thread is blocked waiting for the trigger on stdin.
        while not self.closed.wait(10):
            try:
                self.send(packet(KEEPALIVE))
            except OSError:
                return

    def wait_for_notification(self):
        # Log what r1 does after the unset: NOTIFICATION, TCP close, or nothing.
        while True:
            try:
                kind, body = self.recv_message()
            except socket.timeout:
                log("WAITING: no NOTIFICATION yet")
                continue
            except (OSError, EOFError) as error:
                log("CLOSED: %s" % error)
                return
            if kind == NOTIFICATION:
                log("NOTIFICATION=%d/%d" % (body[0], body[1]))
                return


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--local-ip", required=True)
    parser.add_argument("--peer-ip", default="10.0.0.1")
    parser.add_argument("--local-as", type=int, required=True)
    parser.add_argument("--prefix", required=True)
    args = parser.parse_args()

    session = Session(args)
    session.establish()
    threading.Thread(target=session.keepalive_forever, daemon=True).start()

    session.send(update_packet(args.local_as, args.local_ip, args.prefix))
    log("ANNOUNCED=%s" % args.prefix)

    # The topotest first checks that the route is installed, so that a
    # missing route afterwards is caused by the unset.
    command = sys.stdin.readline()
    if not command:
        raise RuntimeError("stdin closed before the unset trigger")
    session.send(mp_unset_packet())
    log("UNSET_SENT")
    session.wait_for_notification()
    session.closed.set()
    session.close()

    while True:
        time.sleep(3600)


if __name__ == "__main__":
    sys.exit(main())
