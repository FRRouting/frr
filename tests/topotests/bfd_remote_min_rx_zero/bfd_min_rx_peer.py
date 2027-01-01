#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# bfd_min_rx_peer.py
# Part of NetDEF Topology Tests
#

"""
Minimal RFC 5880 BFD peer able to advertise Required Min RX Interval = 0.

FRR's CLI and YANG enforce a non-zero lower bound on receive-interval, so a
second bfdd instance cannot trigger the RemoteMinRxInterval == 0 condition
from RFC 5880 Section 6.8.7. This standard-library-only peer brings one
session Up, toggles its advertised Required Min RX Interval, responds to
Poll packets with Final, and counts received packets by P/F flags.
"""

import argparse
import json
import os
import selectors
import socket
import struct
import sys
import time

VERSION = 1
STATE_ADMIN_DOWN, STATE_DOWN, STATE_INIT, STATE_UP = 0, 1, 2, 3

FLAG_POLL = 0x20
FLAG_FINAL = 0x10

BFD_PORT = 3784
BFD_SOURCE_PORT = 49152
BFD_PKT_LEN = 24


def build_packet(my_disc, your_disc, state, mult, tx_us, rx_us, pbit=0, fbit=0):
    """Pack a single RFC 5880 BFD Control packet."""
    flags = 0
    if pbit:
        flags |= FLAG_POLL
    if fbit:
        flags |= FLAG_FINAL
    return struct.pack(
        "!BBBBIIIII",
        VERSION << 5,
        (state << 6) | flags,
        mult,
        BFD_PKT_LEN,
        my_disc,
        your_disc,
        tx_us,
        rx_us,
        0,
    )


def parse_packet(buf):
    """Return (state, pbit, fbit, my_disc) for a valid Control packet."""
    if len(buf) < BFD_PKT_LEN:
        return None
    ver_diag, sta_flags, _, length, my_disc = struct.unpack("!BBBBI", buf[:8])
    if (ver_diag >> 5) != VERSION or length < BFD_PKT_LEN:
        return None
    return (
        sta_flags >> 6,
        bool(sta_flags & FLAG_POLL),
        bool(sta_flags & FLAG_FINAL),
        my_disc,
    )


def reply(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--local", required=True)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--interval", type=float, default=0.1)
    parser.add_argument("--detect-mult", type=int, default=3)
    parser.add_argument("--tx-us", type=int, default=100000)
    parser.add_argument("--rx-us", type=int, default=100000)
    parser.add_argument("--my-disc", type=int, default=0x22334455)
    args = parser.parse_args()

    # BFD single-hop packets are received on 3784 and sourced from
    # 49152-65535 with TTL=255 (RFC 5881).
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tx.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
    tx.bind((args.local, BFD_SOURCE_PORT))
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind((args.local, BFD_PORT))
    rx.setblocking(False)

    stdin_fd = sys.stdin.fileno()
    os.set_blocking(stdin_fd, False)

    sel = selectors.DefaultSelector()
    sel.register(rx, selectors.EVENT_READ, "rx")
    sel.register(stdin_fd, selectors.EVENT_READ, "stdin")

    my_disc = args.my_disc
    your_disc = 0
    state = STATE_DOWN
    remote_state = STATE_DOWN
    tx_us = args.tx_us
    rx_us = args.rx_us
    counts = {"periodic": 0, "poll": 0, "final": 0, "other": 0, "total": 0}
    buf = bytearray()
    pending = None
    next_tx = time.monotonic()

    def send_ctrl(pbit=0, fbit=0):
        pkt = build_packet(
            my_disc,
            your_disc,
            state,
            args.detect_mult,
            tx_us,
            rx_us,
            pbit=pbit,
            fbit=fbit,
        )
        tx.sendto(pkt, (args.peer, BFD_PORT))

    def snapshot():
        data = dict(counts)
        data.update(
            {
                "ok": True,
                "state": state,
                "remote_state": remote_state,
                "my_disc": my_disc,
                "your_disc": your_disc,
                "rx_us": rx_us,
            }
        )
        return data

    def maybe_finish_pending(now):
        nonlocal pending
        if pending is None:
            return
        kind, target, deadline = pending
        if (kind == "up" and state == STATE_UP and remote_state == STATE_UP) or (
            kind in ("poll", "final") and counts[kind] > target
        ):
            reply(snapshot())
            pending = None
        elif now >= deadline:
            data = snapshot()
            data["ok"] = False
            data["error"] = "timeout waiting for " + kind
            reply(data)
            pending = None

    def handle_command(line):
        nonlocal rx_us, pending
        parts = line.strip().split()
        if not parts:
            return True
        cmd = parts[0]
        now = time.monotonic()
        if cmd == "WAIT_UP":
            timeout = float(parts[1]) if len(parts) > 1 else 20.0
            pending = ("up", 0, now + timeout)
            maybe_finish_pending(now)
        elif cmd == "SET_MIN_RX":
            rx_us = int(parts[1])
            send_ctrl()
            reply(snapshot())
        elif cmd == "SEND_POLL":
            send_ctrl(pbit=1)
            reply(snapshot())
        elif cmd == "RESET_COUNTS":
            for key in counts:
                counts[key] = 0
            reply(snapshot())
        elif cmd == "GET_COUNTS":
            reply(snapshot())
        elif cmd == "WAIT_EVENT":
            kind = parts[1]
            if kind not in ("poll", "final"):
                reply({"ok": False, "error": "invalid event: " + kind})
            else:
                timeout = float(parts[2]) if len(parts) > 2 else 5.0
                target = int(parts[3]) if len(parts) > 3 else counts[kind]
                pending = (kind, target, now + timeout)
                maybe_finish_pending(now)
        elif cmd == "QUIT":
            reply({"ok": True})
            return False
        else:
            reply({"ok": False, "error": "unknown command: " + cmd})
        return True

    running = True
    try:
        while running:
            now = time.monotonic()
            if now >= next_tx:
                send_ctrl()
                next_tx = now + args.interval

            timeout = max(0.0, next_tx - now)
            if pending is not None:
                timeout = min(timeout, max(0.0, pending[2] - now))

            for key, _ in sel.select(timeout=timeout):
                if key.data == "rx":
                    while True:
                        try:
                            data, _ = rx.recvfrom(2048)
                        except BlockingIOError:
                            break
                        parsed = parse_packet(data)
                        if parsed is None:
                            continue
                        r_state, pbit, fbit, r_disc = parsed
                        your_disc = r_disc
                        remote_state = r_state

                        if r_state == STATE_ADMIN_DOWN:
                            state = STATE_DOWN
                        elif r_state == STATE_DOWN:
                            if state == STATE_DOWN:
                                state = STATE_INIT
                            elif state == STATE_UP:
                                state = STATE_DOWN
                        elif r_state in (STATE_INIT, STATE_UP):
                            state = STATE_UP

                        if pbit:
                            counts["poll"] += 1
                            send_ctrl(fbit=1)
                        elif fbit:
                            counts["final"] += 1
                        elif r_state == STATE_UP:
                            counts["periodic"] += 1
                        else:
                            counts["other"] += 1
                        counts["total"] += 1
                elif key.data == "stdin":
                    chunk = os.read(stdin_fd, 4096)
                    if not chunk:
                        running = False
                        break
                    buf.extend(chunk)
                    while b"\n" in buf:
                        raw, _, rest = buf.partition(b"\n")
                        buf = bytearray(rest)
                        if not handle_command(raw.decode("utf-8")):
                            running = False
                            break
                    if not running:
                        break

            maybe_finish_pending(time.monotonic())
    finally:
        sel.close()
        rx.close()
        tx.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
