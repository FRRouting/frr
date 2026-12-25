#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright 2026 6WIND
#
# Minimal BGP speakers for the oversized-AS_PATH test.
#
#   sender  : negotiates Extended Message, announces a route whose AS_PATH is
#             an over-length AS_SEQUENCE (5 segments of 255 ASNs) plus a short
#             barrier route, then holds the session.
#   receiver: opens WITHOUT Extended Message, reads the UPDATEs the router
#             re-encodes towards it, and reports, as JSON on stdout, the
#             AS_PATH it received for each prefix.
#
# A real bgpd cannot originate a 1275-ASN AS_PATH, hence the hand-written peer.

import json
import socket
import struct
import sys
import time

MARKER = b"\xff" * 16
HEADER_LEN = 19

OPEN = 1
UPDATE = 2
NOTIFICATION = 3
KEEPALIVE = 4

AS_SEQUENCE = 2

ATTR_ORIGIN = 1
ATTR_AS_PATH = 2
ATTR_NEXT_HOP = 3

FLAG_TRANS = 0x40
FLAG_EXTLEN = 0x10

HOLD_TIME = 180

OVERSIZE_PREFIX = "203.0.113.50/32"
BARRIER_PREFIX = "198.51.100.1/32"


def message(kind, body=b""):
    return MARKER + struct.pack("!HB", HEADER_LEN + len(body), kind) + body


def capability(code, value=b""):
    return struct.pack("!BB", code, len(value)) + value


def open_message(local_as, router_id, extended):
    caps = capability(1, struct.pack("!HBB", 1, 0, 1))  # MP IPv4 unicast
    caps += capability(65, struct.pack("!I", local_as))  # 4-octet AS
    if extended:
        caps += capability(6)  # Extended Message
    opt = struct.pack("!BB", 2, len(caps)) + caps
    body = struct.pack("!BHH", 4, local_as % 65536, HOLD_TIME)
    body += socket.inet_aton(router_id)
    body += struct.pack("!B", len(opt)) + opt
    return message(OPEN, body)


def attribute(flag, type_code, value):
    if len(value) > 255:
        return struct.pack("!BBH", flag | FLAG_EXTLEN, type_code, len(value)) + value
    return struct.pack("!BBB", flag, type_code, len(value)) + value


def as_path(segments):
    out = b""
    for seg_type, asns in segments:
        out += struct.pack("!BB", seg_type, len(asns))
        out += b"".join(struct.pack("!I", a) for a in asns)
    return out


def nlri(prefix):
    addr, plen = prefix.split("/")
    plen = int(plen)
    octets = socket.inet_aton(addr)[: (plen + 7) // 8]
    return struct.pack("!B", plen) + octets


def update_message(segments, next_hop, prefix):
    attrs = attribute(FLAG_TRANS, ATTR_ORIGIN, b"\x00")  # IGP
    attrs += attribute(FLAG_TRANS, ATTR_AS_PATH, as_path(segments))
    attrs += attribute(FLAG_TRANS, ATTR_NEXT_HOP, socket.inet_aton(next_hop))
    body = struct.pack("!H", 0)  # withdrawn routes length
    body += struct.pack("!H", len(attrs)) + attrs
    body += nlri(prefix)
    return message(UPDATE, body)


def recv_exactly(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError("connection closed by the router")
        data += chunk
    return data


def recv_message(sock):
    header = recv_exactly(sock, HEADER_LEN)
    length, kind = struct.unpack("!HB", header[16:])
    return kind, recv_exactly(sock, length - HEADER_LEN)


def connect(local_ip, peer_ip):
    deadline = time.time() + 60
    while True:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind((local_ip, 0))
            sock.settimeout(20)
            sock.connect((peer_ip, 179))
            kind, body = recv_message(sock)
            if kind == OPEN:
                return sock
            raise RuntimeError("router sent type %d instead of OPEN" % kind)
        except (OSError, EOFError) as err:
            if sock is not None:
                sock.close()
            if time.time() >= deadline:
                raise
            time.sleep(1)


def establish(local_as, router_id, local_ip, peer_ip, extended):
    sock = connect(local_ip, peer_ip)
    sock.sendall(open_message(local_as, router_id, extended))
    while True:
        kind, _ = recv_message(sock)
        if kind == KEEPALIVE:
            break
    sock.sendall(message(KEEPALIVE))
    return sock


def parse_aspath_asn_count(attrs):
    """Return the number of ASNs in the AS_PATH attribute, or None if absent.
    4-byte ASNs are assumed (both sides advertise AS4)."""
    i = 0
    while i < len(attrs):
        flag, type_code = attrs[i], attrs[i + 1]
        i += 2
        if flag & FLAG_EXTLEN:
            alen = struct.unpack("!H", attrs[i : i + 2])[0]
            i += 2
        else:
            alen = attrs[i]
            i += 1
        value = attrs[i : i + alen]
        i += alen
        if type_code == ATTR_AS_PATH:
            count = 0
            j = 0
            while j < len(value):
                seg_len = value[j + 1]
                count += seg_len
                j += 2 + seg_len * 4
            return count
    return None


def parse_nlri(data):
    prefixes = []
    i = 0
    while i < len(data):
        plen = data[i]
        i += 1
        nbytes = (plen + 7) // 8
        octets = data[i : i + nbytes].ljust(4, b"\x00")
        i += nbytes
        prefixes.append("%s/%d" % (socket.inet_ntoa(octets), plen))
    return prefixes


def sender(args):
    sock = establish(65010, "10.0.0.2", "10.0.0.2", "10.0.0.1", extended=True)
    # over-length AS_SEQUENCE: leftmost ASN is our AS (enforce-first-as),
    # then 1274 more 4-byte ASNs across 5 segments of 255.
    asns = [65010] + list(range(70000, 70000 + 1274))
    segments = [(AS_SEQUENCE, asns[k * 255 : k * 255 + 255]) for k in range(5)]
    oversize = update_message(segments, "10.0.0.2", OVERSIZE_PREFIX)
    assert len(oversize) > 4096
    sock.sendall(oversize)
    # barrier: a short, always-forwardable route sent after the big one
    sock.sendall(
        update_message([(AS_SEQUENCE, [65010, 100])], "10.0.0.2", BARRIER_PREFIX)
    )
    # hold the session open
    while True:
        time.sleep(HOLD_TIME / 3.0)
        sock.sendall(message(KEEPALIVE))


def receiver(args):
    sock = establish(65020, "10.0.0.3", "10.0.0.3", "10.0.0.1", extended=False)
    seen = {}
    barrier_seen = False
    grace_deadline = None
    sock.settimeout(3)
    end = time.time() + 40
    while time.time() < end:
        try:
            kind, body = recv_message(sock)
        except socket.timeout:
            if barrier_seen:
                break
            continue
        if kind == KEEPALIVE:
            sock.sendall(message(KEEPALIVE))
            continue
        if kind != UPDATE:
            continue
        wlen = struct.unpack("!H", body[:2])[0]
        pos = 2 + wlen
        alen = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2
        attrs = body[pos : pos + alen]
        pos += alen
        prefixes = parse_nlri(body[pos:])
        if not prefixes:
            continue
        count = parse_aspath_asn_count(attrs)
        for p in prefixes:
            seen[p] = count
        if BARRIER_PREFIX in prefixes:
            barrier_seen = True
            grace_deadline = time.time() + 3
        if barrier_seen and grace_deadline and time.time() >= grace_deadline:
            break

    result = {
        "barrier_seen": barrier_seen,
        "oversize_present": OVERSIZE_PREFIX in seen,
        "oversize_aspath_count": seen.get(OVERSIZE_PREFIX),
    }
    print(json.dumps(result))


def main():
    role = sys.argv[1]
    if role == "sender":
        sender(sys.argv)
    elif role == "receiver":
        receiver(sys.argv)
    else:
        raise SystemExit("usage: rawpeer.py sender|receiver")


if __name__ == "__main__":
    main()
