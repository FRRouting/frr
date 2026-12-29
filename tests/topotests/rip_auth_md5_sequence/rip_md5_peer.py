#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# rip_md5_peer.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026 by Ievgen Bondarenko
#

"""
A minimal RIPv2 speaker with MD5 authentication (RFC 2082).

ripd never sends a sequence number that is lower than its last one, so two
routers alone cannot show what happens to such a packet. "send" sends one
Response with the given sequence number, "listen" prints the sequence number of
the next packet of the other router.

Standard library only.
"""

import argparse
import hashlib
import socket
import struct
import sys

RIP_PORT = 520
RIP_GROUP = "224.0.0.9"
RESPONSE = 2
VERSION = 2
AF_AUTH = 0xFFFF
AUTH_MD5 = 3
AUTH_DATA = 1
DIGEST_LEN = 16


def response(args):
    "Build an authenticated Response with one route."
    network, length = args.prefix.split("/")
    mask = (0xFFFFFFFF << (32 - int(length))) & 0xFFFFFFFF
    header = struct.pack("!BBH", RESPONSE, VERSION, 0)
    route = struct.pack(
        "!HH4sI4sI",
        socket.AF_INET,
        0,
        socket.inet_aton(network),
        mask,
        bytes(4),
        args.metric,
    )
    auth_len = 20
    packet_len = len(header) + auth_len + len(route)
    auth = struct.pack(
        "!HHHBBIII",
        AF_AUTH,
        AUTH_MD5,
        packet_len,
        args.key_id,
        DIGEST_LEN,
        args.sequence,
        0,
        0,
    )
    packet = header + auth + route + struct.pack("!HH", AF_AUTH, AUTH_DATA)
    key = args.key.encode().ljust(DIGEST_LEN, b"\0")
    return packet + hashlib.md5(packet + key).digest()


def open_socket(args):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    return sock


def send(args):
    sock = open_socket(args)
    sock.bind((args.local, RIP_PORT))
    sock.setsockopt(
        socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(args.local)
    )
    sock.sendto(response(args), (RIP_GROUP, RIP_PORT))


def listen(args):
    sock = open_socket(args)
    sock.bind((RIP_GROUP, RIP_PORT))
    sock.setsockopt(
        socket.IPPROTO_IP,
        socket.IP_ADD_MEMBERSHIP,
        socket.inet_aton(RIP_GROUP) + socket.inet_aton(args.local),
    )
    sock.settimeout(args.timeout)
    while True:
        packet, source = sock.recvfrom(1024)
        if source[0] == args.local or len(packet) < 24:
            continue
        family, auth_type = struct.unpack("!HH", packet[4:8])
        if (family, auth_type) == (AF_AUTH, AUTH_MD5):
            print(struct.unpack("!I", packet[12:16])[0])
            return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", required=True)
    commands = parser.add_subparsers(dest="command", required=True)

    cmd = commands.add_parser("send")
    cmd.add_argument("--key-id", type=int, required=True)
    cmd.add_argument("--key", required=True)
    cmd.add_argument("--sequence", type=int, required=True)
    cmd.add_argument("--prefix", required=True)
    cmd.add_argument("--metric", type=int, required=True)

    cmd = commands.add_parser("listen")
    cmd.add_argument("--timeout", type=float, default=30)

    args = parser.parse_args()
    if args.command == "send":
        send(args)
    else:
        listen(args)


if __name__ == "__main__":
    sys.exit(main())
