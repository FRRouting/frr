#!/usr/bin/env python3
# SPDX-License-Identifier: ISC

"""Minimal BGP-4 confederation peer for testing enforce-first-as on r1.

Establishes a confederation eBGP session as member AS 65002 and advertises:
  - 10.10.1.0/24 with AS_CONFED_SEQUENCE (65002) (valid first AS)
  - 10.10.2.0/24 with AS_CONFED_SEQUENCE (65099) (mismatched first AS)

Re-advertises both prefixes upon receiving a ROUTE-REFRESH message.
"""

import argparse
import select
import signal
import socket
import struct
import sys
import time

MARKER = b"\xff" * 16
HEADER_LEN = 19

MSG_OPEN = 1
MSG_UPDATE = 2
MSG_NOTIFICATION = 3
MSG_KEEPALIVE = 4
MSG_ROUTE_REFRESH = 5

AS_CONFED_SEQUENCE = 3

RUNNING = True


def _handle_signal(_signum, _frame):
    global RUNNING
    RUNNING = False


def build_msg(msg_type, body=b""):
    return MARKER + struct.pack("!HB", HEADER_LEN + len(body), msg_type) + body


def build_open(local_as, router_id, hold_time=90):
    # Capabilities: MP IPv4 Unicast (1), Route Refresh (2), 4-Octet AS (65)
    cap_mp = struct.pack("!BBHBB", 1, 4, 1, 0, 1)
    cap_rr = struct.pack("!BB", 2, 0)
    cap_as4 = struct.pack("!BBI", 65, 4, local_as)
    caps = cap_mp + cap_rr + cap_as4
    opt_param = struct.pack("!BB", 2, len(caps)) + caps

    my_as_16 = local_as if local_as <= 65535 else 23456
    rid_bytes = socket.inet_aton(router_id)
    body = (
        struct.pack("!BHH4sB", 4, my_as_16, hold_time, rid_bytes, len(opt_param))
        + opt_param
    )
    return build_msg(MSG_OPEN, body)


def encode_prefix_v4(prefix_str):
    ip_str, plen_str = prefix_str.split("/")
    plen = int(plen_str)
    nbytes = (plen + 7) // 8
    raw = socket.inet_aton(ip_str)[:nbytes]
    return struct.pack("!B", plen) + raw


def build_confed_update(prefix_str, confed_asns, nexthop_str):
    # ORIGIN (well-known mandatory, flags=0x40, type=1, len=1, IGP=0)
    attr_origin = struct.pack("!BBBB", 0x40, 1, 1, 0)

    # AS_PATH (flags=0x40, type=2) with 4-byte AS_CONFED_SEQUENCE
    seg = struct.pack("!BB", AS_CONFED_SEQUENCE, len(confed_asns))
    for asn in confed_asns:
        seg += struct.pack("!I", asn)
    attr_aspath = struct.pack("!BBB", 0x40, 2, len(seg)) + seg

    # NEXT_HOP (flags=0x40, type=3, len=4)
    attr_nh = struct.pack("!BBB", 0x40, 3, 4) + socket.inet_aton(nexthop_str)

    # LOCAL_PREF (flags=0x40, type=5, len=4, value=100)
    attr_lp = struct.pack("!BBBI", 0x40, 5, 4, 100)

    attrs = attr_origin + attr_aspath + attr_nh + attr_lp
    nlri = encode_prefix_v4(prefix_str)
    body = struct.pack("!HH", 0, len(attrs)) + attrs + nlri
    return build_msg(MSG_UPDATE, body)


def build_eor():
    return build_msg(MSG_UPDATE, struct.pack("!HH", 0, 0))


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def recv_bgp_msg(sock):
    hdr = recv_exact(sock, HEADER_LEN)
    if hdr is None:
        return None, None
    length, msg_type = struct.unpack("!HB", hdr[16:19])
    body_len = length - HEADER_LEN
    body = recv_exact(sock, body_len) if body_len > 0 else b""
    if body is None:
        return None, None
    return msg_type, body


def send_routes(sock, nexthop, local_as, bad_as):
    sock.sendall(build_confed_update("10.10.1.0/24", [local_as], nexthop))
    sock.sendall(build_confed_update("10.10.2.0/24", [bad_as], nexthop))
    sock.sendall(build_eor())


def run_peer(peer_ip, peer_port, local_ip, local_as, bad_as, nexthop):
    while RUNNING:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            if local_ip:
                sock.bind((local_ip, 0))
            sock.settimeout(5.0)
            sock.connect((peer_ip, peer_port))
            sock.sendall(build_open(local_as, local_ip or "10.0.0.2"))

            msg_type, _ = recv_bgp_msg(sock)
            if msg_type != MSG_OPEN:
                sock.close()
                time.sleep(0.5)
                continue

            sock.sendall(build_msg(MSG_KEEPALIVE))
            msg_type, _ = recv_bgp_msg(sock)
            if msg_type != MSG_KEEPALIVE:
                sock.close()
                time.sleep(0.5)
                continue

            send_routes(sock, nexthop, local_as, bad_as)
            last_ka = time.monotonic()

            while RUNNING:
                rlist, _, _ = select.select([sock], [], [], 1.0)
                if rlist:
                    msg_type, _ = recv_bgp_msg(sock)
                    if msg_type is None or msg_type == MSG_NOTIFICATION:
                        break
                    if msg_type == MSG_KEEPALIVE:
                        sock.sendall(build_msg(MSG_KEEPALIVE))
                        last_ka = time.monotonic()
                    elif msg_type == MSG_ROUTE_REFRESH:
                        send_routes(sock, nexthop, local_as, bad_as)
                if time.monotonic() - last_ka >= 25.0:
                    sock.sendall(build_msg(MSG_KEEPALIVE))
                    last_ka = time.monotonic()
        except OSError:
            time.sleep(0.5)
        finally:
            try:
                sock.close()
            except OSError:
                pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--peer-ip", default="10.0.0.1")
    parser.add_argument("--peer-port", type=int, default=179)
    parser.add_argument("--local-ip", default="10.0.0.2")
    parser.add_argument("--local-as", type=int, default=65002)
    parser.add_argument("--bad-as", type=int, default=65099)
    parser.add_argument("--nexthop", default="10.0.0.2")
    args = parser.parse_args()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    run_peer(
        args.peer_ip,
        args.peer_port,
        args.local_ip,
        args.local_as,
        args.bad_as,
        args.nexthop,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
