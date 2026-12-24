#!/usr/bin/env python3
# SPDX-License-Identifier: ISC

"""
A minimal BGP speaker that sends the UPDATEs of one of CASES, and then keeps
the session open until r1 closes it. CASES is also used by the test.

    rawpeer.py <case>
"""

import socket
import struct
import sys
import time

LOCAL_AS = 65001
LOCAL_IP = "10.0.0.2"
PEER_IP = "10.0.0.1"

OPEN = 1
UPDATE = 2
NOTIFICATION = 3
KEEPALIVE = 4

BGP_LS = struct.pack("!HB", 16388, 71)  # AFI, SAFI


def tlv(tlv_type, value):
    return struct.pack("!HH", tlv_type, len(value)) + value


def node_nlri(router_id, protocol=2, descriptor_length=None):
    """Node NLRI (type 1) of an IS-IS level 2 node, with a 6-byte System ID"""
    descriptor = tlv(515, router_id.to_bytes(6, "big"))
    if descriptor_length is not None:
        descriptor = struct.pack("!HH", 515, descriptor_length) + descriptor[4:]
    return tlv(1, struct.pack("!BQ", protocol, 0) + tlv(256, descriptor))


def attribute(flags, code, value):
    return struct.pack("!BBB", flags, code, len(value)) + value


def message(kind, body=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def update(attributes):
    return message(UPDATE, struct.pack("!HH", 0, len(attributes)) + attributes)


def reach(*nlris):
    next_hop = socket.inet_aton(LOCAL_IP)
    return update(
        attribute(0x40, 1, b"\x00")  # ORIGIN
        + attribute(0x40, 2, struct.pack("!BBI", 2, 1, LOCAL_AS))  # AS_PATH
        + attribute(0x80, 14, BGP_LS + b"\x04" + next_hop + b"\x00" + b"".join(nlris))
    )


def unreach(*nlris):
    return update(attribute(0x80, 15, BGP_LS + b"".join(nlris)))


# NLRIs that can't be decoded, but whose length is right
UNKNOWN_TYPE = tlv(0xFF00, b"\xaa\xbb\xcc")
RESERVED_PROTOCOL = node_nlri(9, protocol=0)
DESCRIPTOR_OVERRUN = node_nlri(9, descriptor_length=7)
# The length goes past the end of the attribute
LENGTH_OVERRUN = struct.pack("!HH", 0xFF00, 4) + b"\xaa\xbb\xcc"

# name: (UPDATEs, router IDs of the nodes that r1 must have at the end, or None
# if it must reset the session)
CASES = {
    "valid": ([reach(node_nlri(1), node_nlri(2))], [1, 2]),
    "unknown-type": ([reach(node_nlri(1), UNKNOWN_TYPE, node_nlri(2))], [1, 2]),
    "reserved-protocol": (
        [reach(node_nlri(1), RESERVED_PROTOCOL, node_nlri(2))],
        [1, 2],
    ),
    "descriptor-overrun": (
        [reach(node_nlri(1), DESCRIPTOR_OVERRUN, node_nlri(2))],
        [1, 2],
    ),
    "withdraw-unknown-type": (
        [reach(node_nlri(1), node_nlri(2)), unreach(UNKNOWN_TYPE, node_nlri(1))],
        [2],
    ),
    "length-overrun": ([reach(node_nlri(1), LENGTH_OVERRUN)], None),
}


def open_message():
    capabilities = b"\x01\x04" + struct.pack("!HBB", 16388, 0, 71)
    capabilities += b"\x41\x04" + struct.pack("!I", LOCAL_AS)
    parameters = struct.pack("!BB", 2, len(capabilities)) + capabilities
    # A hold time of 0 means that no keepalives are sent
    body = struct.pack("!BHH", 4, LOCAL_AS, 0) + socket.inet_aton(LOCAL_IP)
    return message(OPEN, body + bytes([len(parameters)]) + parameters)


def recv_exactly(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError("r1 closed the connection")
        data += chunk
    return data


def recv_message(sock):
    length, kind = struct.unpack("!16xHB", recv_exactly(sock, 19))
    body = recv_exactly(sock, length - 19)
    print("received message type {}: {}".format(kind, body.hex()), flush=True)
    if kind == NOTIFICATION:
        raise EOFError("r1 sent a NOTIFICATION")
    return kind


def establish():
    sock = socket.create_connection((PEER_IP, 179), timeout=10)
    try:
        sock.sendall(open_message() + message(KEEPALIVE))
        while recv_message(sock) != KEEPALIVE:
            pass
    except (OSError, EOFError):
        sock.close()
        raise
    sock.settimeout(None)
    return sock


def main():
    # r1 refuses connections until it has read its configuration, and for a
    # short time after a session was closed
    while True:
        try:
            sock = establish()
            break
        except (OSError, EOFError) as err:
            print("handshake failed: {}".format(err), flush=True)
            time.sleep(1)

    for msg in CASES[sys.argv[1]][0]:
        sock.sendall(msg)
    try:
        while True:
            recv_message(sock)
    except (OSError, EOFError) as err:
        print("session closed: {}".format(err), flush=True)


if __name__ == "__main__":
    main()
