#!/usr/bin/env python3
# SPDX-License-Identifier: ISC

"""Send IPv4 FlowSpec fixtures over one BGP session."""

import socket
import struct
import sys

MARKER = b"\xff" * 16
FLOW_FAMILY = struct.pack("!HB", 1, 133)


def message(kind, payload=b""):
    return MARKER + struct.pack("!HB", 19 + len(payload), kind) + payload


def attribute(flags, kind, payload):
    return struct.pack("!BBB", flags, kind, len(payload)) + payload


def read_exact(sock, size):
    value = bytearray()
    while len(value) < size:
        chunk = sock.recv(size - len(value))
        if not chunk:
            raise ConnectionError("FRR closed the BGP session")
        value.extend(chunk)
    return bytes(value)


def receive(sock):
    header = read_exact(sock, 19)
    length, kind = struct.unpack("!HB", header[16:])
    if header[:16] != MARKER or not 19 <= length <= 4096:
        raise ValueError("Invalid BGP message header")
    payload = read_exact(sock, length - 19)
    if kind == 3:
        raise RuntimeError(f"BGP NOTIFICATION: {payload.hex()}")
    return kind


def open_session(sock, router_id):
    capability = b"\x02\x06\x01\x04\x00\x01\x00\x85"
    payload = struct.pack(
        "!BHH4sB", 4, 100, 0, socket.inet_aton(router_id), len(capability)
    )
    sock.sendall(message(1, payload + capability))
    if receive(sock) != 1:
        raise RuntimeError("Expected BGP OPEN")
    sock.sendall(message(4))
    if receive(sock) != 4:
        raise RuntimeError("Expected BGP KEEPALIVE")


def update(nlri, community=None):
    framed = bytes([len(nlri)]) + nlri
    if community is None:
        attrs = attribute(0x80, 15, FLOW_FAMILY + framed)
    else:
        attrs = (
            attribute(0x40, 1, b"\x00")
            + attribute(0x40, 2, b"")
            + attribute(0x40, 5, struct.pack("!I", 100))
            + (attribute(0xC0, 16, community) if community else b"")
            + attribute(0x80, 14, FLOW_FAMILY + b"\x00\x00" + framed)
        )
    return message(2, struct.pack("!HH", 0, len(attrs)) + attrs)


def main(local_ip, peer_ip):
    with socket.create_connection(
        (peer_ip, 179), timeout=10, source_address=(local_ip, 0)
    ) as sock:
        open_session(sock, local_ip)
        for command in sys.stdin:
            fields = command.split()
            nlri = bytes.fromhex(fields[0])
            community = None
            if len(fields) > 1:
                # A dash announces the NLRI without extended communities.
                community = b"" if fields[1] == "-" else bytes.fromhex(fields[1])
            sock.sendall(update(nlri, community))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {sys.argv[0]} LOCAL_IP PEER_IP")
    main(sys.argv[1], sys.argv[2])
