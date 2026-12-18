#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by
# Yufan Zhou <zyivon1019@gmail.com>
#
"""Minimal raw BGP speaker that sends Prefix ORF ADD and REMOVE entries."""

import argparse
import socket
import struct
import sys
import threading
import time

MARKER = b"\xff" * 16
OPEN = 1
KEEPALIVE = 4
ROUTE_REFRESH = 5
ORF_TYPE_PREFIX = 64
WHEN_IMMEDIATE = 1
ADD_PERMIT = 0x00
# RFC 5291 section 4: Action is the two most significant bits.
# ADD=0, REMOVE=1, REMOVE-ALL=2, hence REMOVE permits encode as 0x40.
REMOVE_PERMIT = 0x40
PREFIX1 = "10.10.10.1"
PREFIX2 = "10.10.10.2"


def log(message):
    print(message, flush=True)


def packet(kind, body=b""):
    return MARKER + struct.pack("!HB", 19 + len(body), kind) + body


def open_packet(local_as, local_ip):
    # Route Refresh, IPv4-unicast MP, and Prefix ORF in send mode.  Do not
    # advertise Enhanced Route Refresh: this test exercises only subtype 0.
    refresh_cap = struct.pack("!BB", 2, 0)
    mp_cap = struct.pack("!BBHBB", 1, 4, 1, 0, 1)
    orf_value = struct.pack("!HBBBBB", 1, 0, 1, 1, ORF_TYPE_PREFIX, 2)
    orf_cap = struct.pack("!BB", 3, len(orf_value)) + orf_value
    capabilities = refresh_cap + mp_cap + orf_cap
    optional = struct.pack("!BB", 2, len(capabilities)) + capabilities
    bgp_id = struct.unpack("!I", socket.inet_aton(local_ip))[0]
    body = struct.pack("!BHHIB", 4, local_as, 30, bgp_id, len(optional))
    return packet(OPEN, body + optional)


def orf_entry(common, sequence, address):
    # Address Prefix ORF (RFC 5292): sequence, minlen, maxlen, length, prefix.
    return struct.pack("!BIBBB", common, sequence, 0, 0, 32) + socket.inet_aton(address)


def orf_refresh(entries):
    payload = b"".join(entries)
    body = (
        struct.pack("!HBBBBH", 1, 0, 1, WHEN_IMMEDIATE, ORF_TYPE_PREFIX, len(payload))
        + payload
    )
    return packet(ROUTE_REFRESH, body)


class Session:
    def __init__(self, args):
        self.args = args
        self.sock = None
        self.lock = threading.Lock()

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
            if kind == 3:
                raise RuntimeError("OPEN rejected: %s" % body.hex())

    def establish(self):
        deadline = time.time() + 90
        while True:
            try:
                self.establish_once()
                log("ESTABLISHED=%s" % self.args.mode)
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
        while True:
            time.sleep(10)
            self.send(packet(KEEPALIVE))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["control", "remove"], required=True)
    parser.add_argument("--local-ip", required=True)
    parser.add_argument("--peer-ip", default="10.0.0.1")
    parser.add_argument("--local-as", type=int, required=True)
    args = parser.parse_args()

    session = Session(args)
    session.establish()
    threading.Thread(target=session.keepalive_forever, daemon=True).start()

    add = orf_refresh(
        [
            orf_entry(ADD_PERMIT, 10, PREFIX1),
            orf_entry(ADD_PERMIT, 20, PREFIX2),
        ]
    )
    log("ADD_HEX=" + add.hex())
    session.send(add)
    log("ADDED=%s" % args.mode)

    if args.mode == "remove":
        # The topotest first verifies that both entries are installed.  This
        # prevents a final empty list from being mistaken for REMOVE processing.
        command = sys.stdin.readline()
        if not command:
            raise RuntimeError("stdin closed before REMOVE trigger")
        remove = orf_refresh([orf_entry(REMOVE_PERMIT, 10, PREFIX1)])
        log("REMOVE_HEX=" + remove.hex())
        session.send(remove)
        log("REMOVED=standard-0x40")

    log("READY=%s" % args.mode)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    sys.exit(main())
