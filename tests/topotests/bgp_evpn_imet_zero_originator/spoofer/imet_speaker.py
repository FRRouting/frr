#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Nexthop AI
#
"""
Scripted BGP speaker that sends EVPN Type-3 (IMET) routes FRR itself never
originates: one with originating router IP 0.0.0.0, next to a valid one.

It opens an eBGP session to the DUT with only the L2VPN EVPN capability, then
acts on command files the test drops into --ctl-dir, one at a time:

  announce        send the valid Type-3 and the zero-originator Type-3
  withdraw        withdraw the zero-originator Type-3 only
  withdraw-valid  withdraw the valid Type-3
  stop            close the session and exit

Each command is answered with "<command>.done" in the same directory. The
speaker exits on its own after --max-time seconds.
"""

import argparse
import os
import socket
import struct
import sys
import time

BGP_PORT = 179
MARKER = b"\xff" * 16
OPEN, UPDATE, NOTIFICATION, KEEPALIVE = 1, 2, 3, 4

AFI_L2VPN, SAFI_EVPN = 25, 70
EVPN_IMET = 3
PTA_INGRESS_REPLICATION = 6
VXLAN_TUNNEL_TYPE = 8


def log(msg):
    sys.stderr.write("[{}] {}\n".format(time.strftime("%H:%M:%S"), msg))
    sys.stderr.flush()


def bgp_msg(msg_type, body=b""):
    return MARKER + struct.pack("!HB", 19 + len(body), msg_type) + body


def bgp_open(my_as, hold_time, bgp_id):
    # Capability 1 (multiprotocol), AFI L2VPN / SAFI EVPN, in one optional
    # parameter of type 2.
    cap = struct.pack("!BBHBB", 1, 4, AFI_L2VPN, 0, SAFI_EVPN)
    opt = struct.pack("!BB", 2, len(cap)) + cap
    body = struct.pack(
        "!BHH4sB", 4, my_as, hold_time, socket.inet_aton(bgp_id), len(opt)
    )
    return bgp_msg(OPEN, body + opt)


def attr(flags, code, value):
    if len(value) > 255:
        return struct.pack("!BBH", flags | 0x10, code, len(value)) + value
    return struct.pack("!BBB", flags, code, len(value)) + value


def imet_nlri(rd_ip, rd_num, orig_ip):
    """Type-3 NLRI: RD type 1 (IP:num), Ethernet tag 0, a 32-bit originating IP."""
    rd = struct.pack("!H4sH", 1, socket.inet_aton(rd_ip), rd_num)
    route = rd + struct.pack("!IB", 0, 32) + socket.inet_aton(orig_ip)
    return struct.pack("!BB", EVPN_IMET, len(route)) + route


def imet_update(asn, nexthop, rt_asn, vni, routes):
    """One UPDATE carrying `routes` (list of (rd_ip, rd_num, orig_ip)), with the
    attributes a VXLAN PE sends: route-target, VXLAN encapsulation and a PMSI
    Tunnel attribute for ingress replication."""
    ext = struct.pack("!BBHI", 0x00, 0x02, rt_asn, vni)  # route-target AS:VNI
    ext += struct.pack("!BBIH", 0x03, 0x0C, 0, VXLAN_TUNNEL_TYPE)  # encap
    pmsi = struct.pack("!BB", 0, PTA_INGRESS_REPLICATION)
    pmsi += struct.pack("!I", vni)[1:] + socket.inet_aton(nexthop)
    nlri = b"".join(imet_nlri(*r) for r in routes)
    mp_reach = struct.pack("!HBB", AFI_L2VPN, SAFI_EVPN, 4)
    mp_reach += socket.inet_aton(nexthop) + b"\x00" + nlri

    attrs = attr(0x40, 1, b"\x00")  # ORIGIN IGP
    attrs += attr(0x40, 2, struct.pack("!BBH", 2, 1, asn))  # AS_PATH SEQ {asn}
    attrs += attr(0xC0, 16, ext)  # EXTENDED COMMUNITIES
    attrs += attr(0xC0, 22, pmsi)  # PMSI TUNNEL
    attrs += attr(0x80, 14, mp_reach)  # MP_REACH_NLRI
    return bgp_msg(UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs)


def imet_withdraw(routes):
    nlri = b"".join(imet_nlri(*r) for r in routes)
    attrs = attr(0x80, 15, struct.pack("!HB", AFI_L2VPN, SAFI_EVPN) + nlri)
    return bgp_msg(UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs)


class MsgReader:
    """Reads whole BGP messages. Bytes received before a socket timeout stay
    in the buffer, so a message split across recv() calls isn't lost."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _fill(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("closed")
            self.buf += chunk

    def read_msg(self):
        self._fill(19)
        length, msg_type = struct.unpack("!HB", self.buf[16:19])
        self._fill(length)
        body = self.buf[19:length]
        self.buf = self.buf[length:]
        return msg_type, body


def establish(args):
    """Connect to the DUT and exchange OPENs, retrying the whole exchange
    until --setup-time: bgpd may accept and close a connection while its
    neighbor configuration is still loading."""
    end = time.time() + args.setup_time
    while True:
        sock = None
        try:
            sock = socket.create_connection(
                (args.router, BGP_PORT), timeout=10, source_address=(args.local, 0)
            )
            reader = MsgReader(sock)
            sock.sendall(bgp_open(args.asn, args.hold_time, args.bgp_id))
            msg_type, body = reader.read_msg()
            if msg_type != OPEN:
                raise ConnectionError(
                    "expected OPEN, got type {} {}".format(msg_type, body.hex())
                )
            sock.sendall(bgp_msg(KEEPALIVE))
            return sock, reader
        except OSError as e:
            if sock:
                sock.close()
            if time.time() >= end:
                raise
            log("session to {} failed ({}), retrying".format(args.router, e))
            time.sleep(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--local", required=True)
    ap.add_argument("--router", required=True)
    ap.add_argument("--asn", type=int, required=True)
    ap.add_argument("--bgp-id", required=True)
    ap.add_argument("--rt-asn", type=int, required=True)
    ap.add_argument("--vni", type=int, required=True)
    ap.add_argument("--valid-orig", required=True)
    ap.add_argument("--ctl-dir", required=True)
    ap.add_argument("--hold-time", type=int, default=30)
    ap.add_argument("--max-time", type=int, default=600)
    ap.add_argument("--setup-time", type=int, default=120)
    args = ap.parse_args()

    valid = (args.local, 1, args.valid_orig)
    zero = (args.local, 2, "0.0.0.0")

    sock, reader = establish(args)
    log("OPEN exchanged with {}".format(args.router))

    sock.settimeout(1)
    next_ka = 0
    end = time.time() + args.max_time
    while time.time() < end:
        if time.time() >= next_ka:
            sock.sendall(bgp_msg(KEEPALIVE))
            next_ka = time.time() + args.hold_time / 3
        for cmd in ("announce", "withdraw", "withdraw-valid", "stop"):
            path = os.path.join(args.ctl_dir, cmd)
            if not os.path.exists(path):
                continue
            os.remove(path)
            if cmd == "announce":
                update = imet_update(
                    args.asn, args.local, args.rt_asn, args.vni, [valid, zero]
                )
                sock.sendall(update)
            elif cmd == "withdraw":
                sock.sendall(imet_withdraw([zero]))
            elif cmd == "withdraw-valid":
                sock.sendall(imet_withdraw([valid]))
            log("sent {}".format(cmd))
            open(path + ".done", "w").close()
            if cmd == "stop":
                sock.close()
                return
        try:
            msg_type, body = reader.read_msg()
            if msg_type == NOTIFICATION:
                raise SystemExit("NOTIFICATION from the DUT: {}".format(body.hex()))
        except socket.timeout:
            continue
    log("--max-time reached, exiting")
    sock.close()


if __name__ == "__main__":
    main()
