#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Soumyadip Saha
#
"""
Send one RIPv1 response with a single route entry.

usage: send_ripv1.py <source> <destination> <prefix> <header-mbz> <mask>
"""

import socket
import struct
import sys

RIP_PORT = 520
RIP_RESPONSE = 2
RIP_V1 = 1

src, dst, prefix, mbz, mask = sys.argv[1:]

packet = struct.pack("!BBH", RIP_RESPONSE, RIP_V1, int(mbz))
packet += struct.pack(
    "!HH4s4s4sI",
    socket.AF_INET,
    0,
    socket.inet_aton(prefix),
    socket.inet_aton(mask),
    socket.inet_aton("0.0.0.0"),
    1,
)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((src, RIP_PORT))
sock.sendto(packet, (dst, RIP_PORT))
