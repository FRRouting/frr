#!/usr/bin/env python3
# SPDX-License-Identifier: ISC

"""
A minimal level-2 IS-IS neighbor of r1 on a point-to-point link, which can
advertise any SR-Capabilities sub-TLV.

    isis_peer.py hello <interface>
        send a hello every second, which keeps the adjacency with r1 up
    isis_peer.py lsp <interface> <sequence number> <hex sub-TLVs>
        send the LSP of the peer once, with these sub-TLVs in its Router
        Capability TLV
"""

import socket
import struct
import sys
import time

ALL_ISS = bytes.fromhex("09002b000005")
LLC = b"\xfe\xfe\x03"

PEER_ID = bytes.fromhex("000000000002")
R1_ID = bytes.fromhex("000000000001")
PEER_ADDRESS = socket.inet_aton("192.0.2.2")
PEER_LOOPBACK = socket.inet_aton("10.255.0.2")
PREFIX_SID_INDEX = 100


def tlv(tlv_type, value):
    return bytes([tlv_type, len(value)]) + value


# Area address 49.0001, IPv4 and the address of the interface
COMMON_TLVS = tlv(1, b"\x03\x49\x00\x01") + tlv(129, b"\xcc") + tlv(132, PEER_ADDRESS)


def header(pdu_type, length):
    return bytes([0x83, length, 1, 0, pdu_type, 1, 0, 0])


def checksum(data, offset):
    """The checksum (ISO 8473) of data, whose field at offset is zero"""
    c0 = c1 = 0
    for byte in data:
        c0 = (c0 + byte) % 255
        c1 = (c1 + c0) % 255
    x = ((len(data) - offset - 1) * c0 - c1) % 255 or 255
    y = (510 - c0 - x) % 255 or 255
    return bytes([x, y])


def hello():
    # Level 2 only, holding time of 30 seconds, local circuit ID 1
    pdu_len = 20 + len(COMMON_TLVS)
    fixed = b"\x02" + PEER_ID + struct.pack("!HHB", 30, pdu_len, 1)
    return header(17, 20) + fixed + COMMON_TLVS


def lsp(seqno, router_cap_subtlvs):
    # The link to r1, and the loopback with a no-PHP Prefix-SID so that r1
    # needs the SRGB of the peer to compute the label
    prefix_sid = tlv(3, struct.pack("!BBI", 0x60, 0, PREFIX_SID_INDEX))
    reach = struct.pack("!IB", 10, 0x40 | 32) + PEER_LOOPBACK
    tlvs = (
        COMMON_TLVS
        + tlv(22, R1_ID + b"\x00" + b"\x00\x00\x0a" + b"\x00")
        + tlv(135, reach + bytes([len(prefix_sid)]) + prefix_sid)
        + tlv(242, PEER_LOOPBACK + b"\x00" + router_cap_subtlvs)
    )

    # The checksum covers everything from the LSP ID on
    lsp_id = PEER_ID + b"\x00\x00"
    body = lsp_id + struct.pack("!IHB", seqno, 0, 0x03) + tlvs
    body = body[:12] + checksum(body, 12) + body[14:]
    return header(20, 27) + struct.pack("!HH", 27 + len(tlvs), 1200) + body


def send(ifname, pdu):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
        sock.bind((ifname, 0))
        mac = sock.getsockname()[4]
        sock.send(ALL_ISS + mac + struct.pack("!H", len(LLC + pdu)) + LLC + pdu)


if __name__ == "__main__":
    if sys.argv[1] == "lsp":
        send(sys.argv[2], lsp(int(sys.argv[3]), bytes.fromhex(sys.argv[4])))
    else:
        while True:
            send(sys.argv[2], hello())
            time.sleep(1)
