#!/usr/bin/env python3
# SPDX-License-Identifier: ISC

"""Send IPv4 and IPv6 FlowSpec fixtures over one BGP session."""

import socket
import struct
import sys

MARKER = b"\xff" * 16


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


def open_session(sock, router_id, ipv6=False):
    families = [1, 2] if ipv6 else [1]
    capability = b"".join(
        b"\x02\x06\x01\x04" + struct.pack("!HBB", afi, 0, 133) for afi in families
    )
    payload = struct.pack(
        "!BHH4sB", 4, 100, 0, socket.inet_aton(router_id), len(capability)
    )
    sock.sendall(message(1, payload + capability))
    if receive(sock) != 1:
        raise RuntimeError("Expected BGP OPEN")
    sock.sendall(message(4))
    if receive(sock) != 4:
        raise RuntimeError("Expected BGP KEEPALIVE")


def update(nlris, community=None, afi=1):
    # Each NLRI has its own length, even in a single MP_REACH/UNREACH.
    if isinstance(nlris, bytes):
        nlris = (nlris,)
    framed = b"".join(bytes([len(nlri)]) + nlri for nlri in nlris)
    family = struct.pack("!HB", afi, 133)
    if community is None:
        attrs = attribute(0x80, 15, family + framed)
    else:
        attrs = (
            attribute(0x40, 1, b"\x00")
            + attribute(0x40, 2, b"")
            + attribute(0x40, 5, struct.pack("!I", 100))
            + (attribute(0xC0, 16, community) if community else b"")
            + attribute(0x80, 14, family + b"\x00\x00" + framed)
        )
    return message(2, struct.pack("!HH", 0, len(attrs)) + attrs)


def main(local_ip, peer_ip, ipv6=False):
    with socket.create_connection(
        (peer_ip, 179), timeout=10, source_address=(local_ip, 0)
    ) as sock:
        open_session(sock, local_ip, ipv6)
        for command in sys.stdin:
            fields = command.split()
            afi = 1
            field = fields[0]
            if field.startswith("6:"):
                if not ipv6:
                    raise ValueError("IPv6 FlowSpec was not requested")
                afi = 2
                field = field[2:]
            nlris = [bytes.fromhex(nlri) for nlri in field.split(",")]
            community = None
            if len(fields) > 1:
                # A dash announces the NLRI without extended communities.
                community = b"" if fields[1] == "-" else bytes.fromhex(fields[1])
            sock.sendall(update(nlris, community, afi))


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "--ipv6"):
        raise SystemExit(f"Usage: {sys.argv[0]} LOCAL_IP PEER_IP [--ipv6]")
    main(sys.argv[1], sys.argv[2], len(sys.argv) == 4)
