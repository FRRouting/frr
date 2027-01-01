#!/usr/bin/env python3
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Lance Tuller

"""
Send one type-5 route from 10.0.0.2. At 10.0.0.3, read the NLRI that r1
reflects and the one it originates from vrf2. The ESI overlay index is not
visible in the BGP table output.
"""

import socket
import struct
import time

OPEN, UPDATE, KEEPALIVE = 1, 2, 4

NLRI = (
    b"\x05\x22"  # type-5, 34 bytes
    + struct.pack("!H4sH", 1, socket.inet_aton("10.0.0.2"), 1)  # RD
    + bytes.fromhex("00112233445566778899")  # ESI
    + struct.pack("!I", 0)  # Ethernet tag
    + b"\x18"  # prefix length
    + socket.inet_aton("192.0.2.0")
    + socket.inet_aton("0.0.0.0")  # gateway IP
    + b"\x00\x00\x65"  # label, VNI 101
)


def send(sock, kind, body=b""):
    sock.sendall(b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body)


def receive(stream):
    header = stream.read(19)
    if len(header) < 19:
        raise ConnectionError("r1 closed the connection")
    length, kind = struct.unpack("!16xHB", header)
    return kind, stream.read(length - 19)


def establish(address):
    sock = socket.create_connection(("10.0.0.1", 179), 10, (address, 0))
    # Multiprotocol capability, AFI 25 (L2VPN), SAFI 70 (EVPN)
    params = bytes.fromhex("0206 0104 0019 00 46")
    router_id = socket.inet_aton(address)
    send(
        sock,
        OPEN,
        struct.pack("!BHH4sB", 4, 65001, 180, router_id, len(params)) + params,
    )
    stream = sock.makefile("rb")
    while True:
        kind, _ = receive(stream)
        if kind == OPEN:
            send(sock, KEEPALIVE)
        elif kind == KEEPALIVE:
            return sock, stream


def establish_retry(address):
    deadline = time.monotonic() + 30
    while True:
        try:
            return establish(address)
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def evpn_nlri(body):
    """Find MP_REACH_NLRI in the UPDATE and skip its next hop."""
    withdrawn = int.from_bytes(body[:2], "big")
    pos = 2 + withdrawn
    end = pos + 2 + int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    while pos < end:
        flags, code = body[pos : pos + 2]
        pos += 2
        size = 2 if flags & 0x10 else 1
        length = int.from_bytes(body[pos : pos + size], "big")
        pos += size
        if code == 14 and body[pos : pos + 3] == b"\x00\x19\x46":
            return body[pos + 5 + body[pos + 3] : pos + length]
        pos += length


def main():
    receiver, stream = establish_retry("10.0.0.3")
    sender, _ = establish_retry("10.0.0.2")

    # ORIGIN IGP, empty AS_PATH, LOCAL_PREF 100
    attrs = bytes.fromhex("40010100 400200 40050400000064")
    # Route target 65001:1, Router's MAC 02:00:00:00:00:02, VXLAN encapsulation
    attrs += bytes.fromhex("c01018 0002fde900000001 0603020000000002 030c000000000008")
    # MP_REACH_NLRI, AFI 25, SAFI 70, next hop 10.0.0.2
    mp_reach = bytes.fromhex("0019 46 04 0a000002 00") + NLRI
    attrs += b"\x80\x0e" + bytes([len(mp_reach)]) + mp_reach
    send(sender, UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs)

    receiver.settimeout(60)
    received = {}
    while len(received) < 2:
        kind, body = receive(stream)
        nlri = evpn_nlri(body) if kind == UPDATE else None
        if nlri:
            received[socket.inet_ntoa(nlri[4:8])] = nlri.hex()  # by RD
    print(NLRI.hex(), received["10.0.0.2"], received["10.0.0.1"])


if __name__ == "__main__":
    main()
