#!/usr/bin/env python3
# SPDX-License-Identifier: ISC

"""
Print the Network Mask field of the first OSPF Hello received from the
given source address, or nothing on timeout.

Usage: ospf_hello_mask.py <source address> [timeout seconds]
"""

import socket
import sys
import time

OSPF_PROTO = 89
OSPF_HELLO = 1
OSPF_HEADER_LEN = 24


def main():
    source = sys.argv[1]
    deadline = time.monotonic() + (float(sys.argv[2]) if len(sys.argv) > 2 else 10)

    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, OSPF_PROTO)
    while time.monotonic() < deadline:
        sock.settimeout(max(deadline - time.monotonic(), 0.1))
        try:
            pkt, (addr, _) = sock.recvfrom(65535)
        except socket.timeout:
            break
        if addr != source:
            continue
        ospf = pkt[(pkt[0] & 0x0F) * 4 :]
        if len(ospf) < OSPF_HEADER_LEN + 4 or ospf[1] != OSPF_HELLO:
            continue
        print(socket.inet_ntoa(ospf[OSPF_HEADER_LEN : OSPF_HEADER_LEN + 4]))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
