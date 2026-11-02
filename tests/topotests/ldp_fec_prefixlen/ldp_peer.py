#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# LDP neighbor for the Prefix FEC length test.
# Speaks just enough of RFC 5036 to open a link session and send one
# Label Mapping. Field values are written as given.

import argparse
import json
import select
import socket
import struct
import sys
import time

LDP_PORT = 646
ALL_ROUTERS = "224.0.0.2"
HELLO = 0x0100
INITIALIZATION = 0x0200
KEEPALIVE = 0x0201
LABEL_MAPPING = 0x0400
NOTIFICATION = 0x0001
FEC_TLV = 0x0100
GENERIC_LABEL_TLV = 0x0200
STATUS_TLV = 0x0300
RETURNED_TLVS = 0x8304
COMMON_HELLO = 0x0400
IPV4_TRANSPORT = 0x0401
COMMON_SESSION = 0x0500
PREFIX_FEC = 2
AF_IPV4 = 1
AF_IPV6 = 2
# U bit clear, so a receiver that does not know this type sends it back.
UNKNOWN_TLV = 0x3E00
FATAL = 0x80000000
HELLO_HOLDTIME = 120
SESSION_WAIT = 25
REPLY_WAIT = 8
# Backstop if the test never releases stdin. Long enough for a vtysh poll.
HOLD_SECONDS = 90


def tlv(kind, value):
    return struct.pack(">HH", kind, len(value)) + value


def message(kind, *tlvs):
    body = struct.pack(">I", 1) + b"".join(tlvs)
    return struct.pack(">HH", kind, len(body)) + body


def pdu(lsr_id, content):
    body = socket.inet_aton(lsr_id) + struct.pack(">H", 0) + content
    return struct.pack(">HH", 1, len(body)) + body


def prefix_fec(family, prefixlen, prefix):
    "One Prefix FEC element, octets included exactly as given."
    element = struct.pack(">BHB", PREFIX_FEC, family, prefixlen) + prefix
    return tlv(FEC_TLV, element)


def generic_label(value):
    return tlv(GENERIC_LABEL_TLV, struct.pack(">I", value))


def hello_pdu(local):
    hold = struct.pack(">HH", HELLO_HOLDTIME, 0)
    transport = socket.inet_aton(local)
    return pdu(
        local,
        message(HELLO, tlv(COMMON_HELLO, hold), tlv(IPV4_TRANSPORT, transport)),
    )


def init_and_keepalive(local, router):
    "Initialization names the router as the receiver LSR-ID."
    params = struct.pack(">HHBBH", 1, 180, 0, 0, 0)
    params += socket.inet_aton(router) + struct.pack(">H", 0)
    init = pdu(local, message(INITIALIZATION, tlv(COMMON_SESSION, params)))
    keepalive = pdu(local, message(KEEPALIVE))
    # One segment, so the router processes Initialization before Keepalive.
    return init + keepalive


def mapping_for(mode, local):
    label = generic_label(100)
    if mode == "control":
        # /128 is the IPv6 maximum. The following unknown TLV is echoed.
        fec = prefix_fec(AF_IPV6, 128, socket.inet_pton(socket.AF_INET6, "2001:db8::1"))
        return pdu(
            local,
            message(LABEL_MAPPING, fec, label, tlv(UNKNOWN_TLV, b"8 octets")),
        )
    if mode == "ipv4-32":
        fec = prefix_fec(AF_IPV4, 32, socket.inet_aton("10.9.8.7"))
        return pdu(local, message(LABEL_MAPPING, fec, label))
    if mode == "ipv4-64":
        # Eight prefix octets. 64 is past the IPv4 maximum and within the
        # IPv6 maximum, which is the limit the old check applied to IPv4.
        fec = prefix_fec(AF_IPV4, 64, socket.inet_aton("10.9.8.7") + bytes(4))
        return pdu(local, message(LABEL_MAPPING, fec, label))
    if mode == "ipv6-255":
        # 32 prefix octets. Without the length check the 17th, 0xff, lands
        # on the stored length, so it stays 255 for ldp_applymask().
        fec = prefix_fec(AF_IPV6, 255, b"\xff" * 32)
        return pdu(local, message(LABEL_MAPPING, fec, label))
    if mode == "ipv6-136":
        # Prefix length 136 is 17 prefix octets. Without the length check
        # the 17th (144) lands on the stored length, and the element is then
        # counted one octet past its TLV. The pad is that extra octet. The
        # Label TLV has to be what the parser lands on next, and the unknown
        # TLV header claims 1000 octets that this PDU does not contain.
        fec = prefix_fec(AF_IPV6, 136, bytes(16) + bytes([144]))
        mapping = message(LABEL_MAPPING, fec)
        trailer = b"\x00" + label + struct.pack(">HH", UNKNOWN_TLV, 1000)
        return pdu(local, mapping + trailer)
    raise SystemExit(f"unknown mode {mode}")


def hello_socket(local, iface):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp.bind((local, LDP_PORT))
    udp.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    udp.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local))
    try:
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
    except OSError:
        pass
    return udp


def send_hello(udp, payload):
    udp.sendto(payload, (ALL_ROUTERS, LDP_PORT))


def parse_notifications(stream):
    "Status codes and returned-TLV lengths from every complete PDU."
    notes = []
    saw_keepalive = False
    off = 0
    while off + 4 <= len(stream):
        _version, pdu_len = struct.unpack_from(">HH", stream, off)
        if pdu_len < 6:
            break
        total = 4 + pdu_len
        if off + total > len(stream):
            break
        msg_off = off + 10
        pdu_end = off + total
        while msg_off + 8 <= pdu_end:
            mtype, mlen, _mid = struct.unpack_from(">HHI", stream, msg_off)
            mtotal = 4 + mlen
            if mtotal < 8 or msg_off + mtotal > pdu_end:
                break
            if mtype == KEEPALIVE:
                saw_keepalive = True
            if mtype == NOTIFICATION:
                notes.append(parse_notification(stream[msg_off : msg_off + mtotal]))
            msg_off += mtotal
        off = pdu_end
    return saw_keepalive, notes


def parse_notification(msg):
    body = msg[8:]
    status = None
    msg_type = None
    lengths = []
    texts = []
    at = 0
    while at + 4 <= len(body):
        kind, length = struct.unpack_from(">HH", body, at)
        if at + 4 + length > len(body):
            break
        value = body[at + 4 : at + 4 + length]
        if kind == STATUS_TLV and length >= 10:
            status, _msgid, msg_type = struct.unpack(">IIH", value[:10])
        if kind == RETURNED_TLVS and length >= 4:
            _inner_kind, inner_len = struct.unpack(">HH", value[:4])
            blob = value[4 : 4 + inner_len]
            lengths.append(len(blob))
            if len(blob) <= 32:
                try:
                    text = blob.decode("ascii")
                except UnicodeDecodeError:
                    text = None
                if text and text.isprintable():
                    texts.append(text)
        at += 4 + length
    return {
        "status": status,
        "msg_type": msg_type,
        "returned_lengths": lengths,
        "returned_text": texts,
    }


def max_returned(notes):
    best = 0
    for note in notes:
        for length in note["returned_lengths"]:
            if length > best:
                best = length
    return best


def read_until(tcp, seconds, quiet, stop):
    """Read until stop(buf) is true, the peer closes, or the deadline passes.

    `quiet` ends the read that long after the last byte once stop() is true.
    A peer that keeps sending is drained until the deadline so a full window
    cannot stall ldpe.
    """
    deadline = time.monotonic() + seconds
    last = None
    buf = b""
    closed = False
    tcp.settimeout(0.2)
    while time.monotonic() < deadline:
        if stop(buf) and last is not None and time.monotonic() - last >= quiet:
            break
        try:
            chunk = tcp.recv(65536)
        except socket.timeout:
            if stop(buf) and last is not None and time.monotonic() - last >= quiet:
                break
            continue
        except OSError:
            closed = True
            break
        if not chunk:
            closed = True
            break
        buf += chunk
        last = time.monotonic()
        if len(buf) > 2_000_000:
            break
    return buf, closed


def open_session(local, router, iface):
    hello = hello_pdu(local)
    setup = init_and_keepalive(local, router)
    udp = hello_socket(local, iface)
    deadline = time.monotonic() + SESSION_WAIT
    last_error = "timed out waiting for an LDP keepalive"
    try:
        while time.monotonic() < deadline:
            send_hello(udp, hello)
            tcp = socket.socket()
            tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                tcp.bind((local, 0))
                tcp.settimeout(3)
                tcp.connect((router, LDP_PORT))
            except OSError as exc:
                last_error = f"connect to {router}:{LDP_PORT} failed: {exc}"
                tcp.close()
                time.sleep(0.5)
                continue
            try:
                tcp.sendall(setup)
            except OSError as exc:
                last_error = f"session setup send failed: {exc}"
                tcp.close()
                time.sleep(0.5)
                continue
            remaining = max(1, deadline - time.monotonic())
            next_hello = [time.monotonic() + 1]

            def keepalive_seen(buf, _udp=udp, _hello=hello, _next=next_hello):
                now = time.monotonic()
                if now >= _next[0]:
                    try:
                        send_hello(_udp, _hello)
                    except OSError:
                        pass
                    _next[0] = now + 1
                saw, notes = parse_notifications(buf)
                if any(
                    isinstance(note["status"], int) and note["status"] & FATAL
                    for note in notes
                ):
                    return True
                return saw

            buf, closed = read_until(tcp, remaining, 0.3, keepalive_seen)
            saw, notes = parse_notifications(buf)
            fatal = [
                note
                for note in notes
                if isinstance(note["status"], int) and note["status"] & FATAL
            ]
            if saw and not fatal and not closed:
                return tcp, udp, None
            if fatal:
                last_error = f"fatal notification during setup: {fatal[0]['status']:#x}"
            elif closed:
                last_error = "session closed before keepalive"
            else:
                last_error = "timed out waiting for an LDP keepalive"
            tcp.close()
            time.sleep(0.5)
        return None, udp, last_error
    except Exception:
        udp.close()
        raise


def empty_result(error):
    return {
        "operational": False,
        "closed": False,
        "max_returned": 0,
        "notification_count": 0,
        "notifications": [],
        "error": error,
    }


def hold_open(udp, hello, seconds):
    "Keep the adjacency up until the test releases stdin."
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            send_hello(udp, hello)
        except OSError:
            pass
        left = end - time.monotonic()
        if left <= 0:
            break
        readable, _, _ = select.select([sys.stdin], [], [], min(5, left))
        if readable:
            break


def run(mode, local, router, iface):
    "Returns the result, the live sockets, and the hello to repeat while held."
    hello = hello_pdu(local)
    tcp, udp, error = open_session(local, router, iface)
    if tcp is None:
        if udp is not None:
            udp.close()
        return empty_result(error), None, None, None
    try:
        tcp.sendall(mapping_for(mode, local))
    except OSError as exc:
        tcp.close()
        udp.close()
        return empty_result(f"label mapping send failed: {exc}"), None, None, None

    def mapping_answered(buf):
        _saw, notes = parse_notifications(buf)
        if any(
            isinstance(note["status"], int) and note["status"] & FATAL for note in notes
        ):
            return True
        # 1000 octets means the length-136 element walked off the PDU.
        if max_returned(notes) > 32:
            return True
        if mode == "control" and max_returned(notes) >= 8:
            return True
        if mode == "ipv4-32":
            # A legal mapping draws no notification. Quiet time ends it.
            return True
        return False

    # /32 has nothing to wait for beyond a late fatal notification.
    reply_wait = 3 if mode == "ipv4-32" else REPLY_WAIT
    buf, closed = read_until(tcp, reply_wait, 1.0, mapping_answered)
    _saw, notes = parse_notifications(buf)
    result = {
        "operational": True,
        "closed": closed,
        "max_returned": max_returned(notes),
        "notification_count": len(notes),
        "notifications": notes[:8],
        "error": None,
    }
    return result, tcp, udp, hello


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iface", required=True)
    parser.add_argument("--local", required=True)
    parser.add_argument("--router", required=True)
    parser.add_argument(
        "--mode",
        required=True,
        choices=("control", "ipv6-136", "ipv6-255", "ipv4-64", "ipv4-32"),
    )
    args = parser.parse_args()
    tcp = None
    udp = None
    try:
        try:
            result, tcp, udp, hello = run(
                args.mode, args.local, args.router, args.iface
            )
        except Exception as exc:
            result = empty_result(str(exc))
            hello = None
        # Printed before the hold so the test can poll vtysh while the
        # TCP session is still up. show mpls ldp neighbor omits PRESENT.
        print("RESULT " + json.dumps(result), flush=True)
        if tcp is not None and udp is not None and hello is not None:
            hold_open(udp, hello, HOLD_SECONDS)
    finally:
        if tcp is not None:
            tcp.close()
        if udp is not None:
            udp.close()


if __name__ == "__main__":
    main()
