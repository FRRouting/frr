#!/usr/bin/env python3
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Lance Tuller

"""
Keep the second session open without sending End-of-RIB so r1 can
only remove the withdrawn route in response to the UPDATE.

usage: raw_peer.py first|restarted
"""

import signal
import socket
import struct
import sys
import time

OPEN, UPDATE, KEEPALIVE = 1, 2, 4
ROUTE_A = b"\x20" + socket.inet_aton("192.0.2.1")
ROUTE_B = b"\x20" + socket.inet_aton("192.0.2.2")
ROUTE_C = b"\x20" + socket.inet_aton("192.0.2.3")
# ORIGIN IGP, AS_PATH 65002, NEXT_HOP 10.0.0.2
ATTRS = bytes.fromhex("40010100 4002040201fdea 4003040a000002")


def send(sock, kind, body=b""):
    sock.sendall(b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body)


def send_open(sock, restarted):
    # Graceful Restart, 120 seconds, forwarding state kept for IPv4 unicast
    flags_time = (0x8000 if restarted else 0) | 120
    gr_cap = struct.pack("!BBHHBB", 64, 6, flags_time, 1, 1, 0x80)
    mp_cap = struct.pack("!BBHBB", 1, 4, 1, 0, 1)
    params = struct.pack("!BB", 2, len(mp_cap + gr_cap)) + mp_cap + gr_cap
    router_id = socket.inet_aton("10.0.0.2")
    send(
        sock,
        OPEN,
        struct.pack("!BHH4sB", 4, 65002, 180, router_id, len(params)) + params,
    )


def send_update(sock, withdrawn=b"", nlri=b""):
    attrs = ATTRS if nlri else b""
    send(
        sock,
        UPDATE,
        struct.pack("!H", len(withdrawn))
        + withdrawn
        + struct.pack("!H", len(attrs))
        + attrs
        + nlri,
    )


def establish(restarted):
    sock = socket.create_connection(("10.0.0.1", 179), timeout=10)
    send_open(sock, restarted)
    with sock.makefile("rb") as stream:
        while True:
            header = stream.read(19)
            if len(header) < 19:
                raise ConnectionError("r1 closed the connection")
            length, kind = struct.unpack("!16xHB", header)
            stream.read(length - 19)
            if kind == OPEN:
                send(sock, KEEPALIVE)
            elif kind == KEEPALIVE:
                return sock


def main():
    restarted = sys.argv[1] == "restarted"
    while True:
        try:
            sock = establish(restarted)
            break
        except OSError:
            # bgpd is not ready yet
            time.sleep(1)

    if restarted:
        send_update(sock, withdrawn=ROUTE_B)
        send_update(sock, nlri=ROUTE_A)
    else:
        send_update(sock, nlri=ROUTE_A + ROUTE_B + ROUTE_C)

    # The test stops the peer after checking r1's routes.
    signal.pause()


if __name__ == "__main__":
    main()
