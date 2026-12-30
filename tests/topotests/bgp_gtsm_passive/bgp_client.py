#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""
Minimal BGP speaker that sends its OPEN and KEEPALIVE right after connecting,
with a chosen TTL, and says whether bgpd answered with its own KEEPALIVE. With
"gr" it negotiates graceful restart, and an accepted connection stays open until
stdin is closed.
"""

import socket
import struct
import sys

OPEN = 1
KEEPALIVE = 4


def message(kind, body=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def main():
    source, target, ttl = sys.argv[1], sys.argv[2], int(sys.argv[3])
    graceful_restart = sys.argv[4:] == ["gr"]
    family = socket.AF_INET6 if ":" in source else socket.AF_INET

    sock = socket.socket(family, socket.SOCK_STREAM)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
    else:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
    sock.settimeout(10)
    sock.bind((source, 0))
    sock.connect((target, 179))

    router_id = socket.inet_aton("192.0.2.2")
    params = b""
    if graceful_restart:
        # Capabilities: IPv4 unicast, graceful restart for 120 s with it
        capabilities = struct.pack("!BBHBB", 1, 4, 1, 0, 1)
        capabilities += struct.pack("!BBHHBB", 64, 6, 120, 1, 1, 0x80)
        params = struct.pack("!BB", 2, len(capabilities)) + capabilities
    body = struct.pack("!BHH4sB", 4, 65002, 90, router_id, len(params)) + params
    sock.sendall(message(OPEN, body) + message(KEEPALIVE))
    print("sent", flush=True)

    data = b""
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            while len(data) >= 19:
                length, kind = struct.unpack("!HB", data[16:19])
                if len(data) < length:
                    break
                if kind == KEEPALIVE:
                    print("accepted", flush=True)
                    if graceful_restart:
                        sys.stdin.read()
                    return
                data = data[length:]
    except (ConnectionResetError, socket.timeout) as error:
        print(error)
    print("refused")


if __name__ == "__main__":
    main()
