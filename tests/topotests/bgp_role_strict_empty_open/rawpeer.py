#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by
# Yufan Zhou <zyivon1019@gmail.com>
#
"""Raw BGP speaker that sends an OPEN with or without optional parameters.

It records FRR's OPEN, NOTIFICATION and KEEPALIVE messages in a RESULT line
for the test to check.  It sends no UPDATEs.
"""

import argparse
import ipaddress
import json
import socket
import struct
import time

MARKER = b"\xff" * 16
OPEN = 1
NOTIFICATION = 3
KEEPALIVE = 4
LOCAL_AS = 65002
HOLD_TIME = 30
CONNECT_TIMEOUT = 90
OBSERVE_SECONDS = 3


class PreOpenConnectionError(Exception):
    """A retryable startup failure before any FRR message was received."""


# Three independent neighbors avoid reconnect/capability-state contamination.
# "strict-mp-open" is the nonempty-options control; it has a valid IPv4-unicast
# MP capability but no Role capability.
CASES = [
    {
        "name": "strict-empty-open",
        "host": "peer1",
        "local_ip": "10.0.0.2",
        "peer_ip": "10.0.0.1",
        "strict": True,
        "empty_options": True,
    },
    {
        "name": "strict-mp-open",
        "host": "peer2",
        "local_ip": "10.0.1.2",
        "peer_ip": "10.0.1.1",
        "strict": True,
        "empty_options": False,
    },
    {
        "name": "nonstrict-empty-open",
        "host": "peer3",
        "local_ip": "10.0.2.2",
        "peer_ip": "10.0.2.1",
        "strict": False,
        "empty_options": True,
    },
]
CASE_BY_NAME = {case["name"]: case for case in CASES}


def log(message):
    print(message, flush=True)


def packet(kind, body=b""):
    return MARKER + struct.pack("!HB", 19 + len(body), kind) + body


def open_packet(case):
    if case["empty_options"]:
        optional = b""
    else:
        # Optional Parameter Type=2, Length=6; Capability MP(1), Length=4;
        # AFI=IPv4(1), Reserved=0, SAFI=unicast(1).  No Role capability.
        optional = bytes.fromhex("0206010400010001")
    router_id = int(ipaddress.IPv4Address(case["local_ip"]))
    body = struct.pack("!BHHIB", 4, LOCAL_AS, HOLD_TIME, router_id, len(optional))
    wire = packet(OPEN, body + optional)
    assert len(wire) == (29 if case["empty_options"] else 37)
    return wire


def notification_fields(body):
    if len(body) < 2:
        return {"code": None, "subcode": None, "data_hex": body.hex()}
    return {"code": body[0], "subcode": body[1], "data_hex": body[2:].hex()}


def open_role_values(body):
    """Return (Role values, extended-options flag), validating OPEN lengths.

    Both classic RFC 4271 optional parameters and RFC 9072 extended optional
    parameters are accepted because FRR automatically selects the latter when
    its OPEN grows beyond 255 octets of options.
    """
    if len(body) < 10:
        raise RuntimeError("short OPEN body: %d" % len(body))
    optlen = body[9]
    if optlen == 0:
        if len(body) != 10:
            raise RuntimeError("zero-option OPEN has trailing data")
        return [], False
    if len(body) < 11:
        raise RuntimeError("truncated OPEN options")

    extended = body[10] == 255
    if extended:
        # RFC 9072 keeps Non-Ext OP Len=255, while the wire contains the
        # three-byte extended header followed by Extended Opt. Parm. Length
        # octets (not 255 octets).
        if optlen != 255 or len(body) < 13:
            raise RuntimeError("invalid extended OPEN options header")
        extended_len = struct.unpack("!H", body[11:13])[0]
        data = body[13:]
        if len(data) != extended_len:
            raise RuntimeError(
                "extended OPEN options mismatch: actual=%d declared=%d"
                % (len(data), extended_len)
            )
    else:
        if len(body) != 10 + optlen:
            raise RuntimeError(
                "OPEN length/options mismatch: body=%d optlen=%d" % (len(body), optlen)
            )
        data = body[10:]

    roles = []
    offset = 0
    length_width = 2 if extended else 1
    while offset < len(data):
        if offset + 1 + length_width > len(data):
            raise RuntimeError("truncated OPEN optional-parameter header")
        param_type = data[offset]
        offset += 1
        if extended:
            param_len = struct.unpack("!H", data[offset : offset + 2])[0]
        else:
            param_len = data[offset]
        offset += length_width
        if offset + param_len > len(data):
            raise RuntimeError("truncated OPEN optional parameter")
        param = data[offset : offset + param_len]
        offset += param_len
        if param_type != 2:
            continue

        cap_offset = 0
        while cap_offset < len(param):
            if cap_offset + 2 > len(param):
                raise RuntimeError("truncated capability header")
            code = param[cap_offset]
            cap_len = param[cap_offset + 1]
            cap_offset += 2
            if cap_offset + cap_len > len(param):
                raise RuntimeError("truncated capability value")
            value = param[cap_offset : cap_offset + cap_len]
            cap_offset += cap_len
            if code == 9:
                if cap_len != 1:
                    raise RuntimeError("FRR sent Role with length %d" % cap_len)
                roles.append(value[0])
    return roles, extended


def recv_exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError("peer closed TCP connection")
        data += chunk
    return data


def recv_message(sock):
    header = recv_exact(sock, 19)
    if header[:16] != MARKER:
        raise RuntimeError("bad BGP marker: %s" % header.hex())
    length, kind = struct.unpack("!HB", header[16:19])
    if length < 19:
        raise RuntimeError("bad BGP message length %d" % length)
    body = recv_exact(sock, length - 19)
    return kind, body, header + body


def connect(case):
    deadline = time.monotonic() + CONNECT_TIMEOUT
    attempt = 0
    while True:
        attempt += 1
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        try:
            sock.bind((case["local_ip"], 0))
            sock.connect((case["peer_ip"], 179))
            log("CONNECTED case=%s attempt=%d" % (case["name"], attempt))
            return sock
        except OSError as error:
            sock.close()
            if time.monotonic() >= deadline:
                raise
            if attempt == 1 or attempt % 10 == 0:
                log("CONNECT_RETRY case=%s error=%s" % (case["name"], error))
            time.sleep(1)


def run(case, emit_result=True):
    sock = connect(case)
    result = {
        "name": case["name"],
        "local_open_hex": open_packet(case).hex(),
        "frr_open_hex": "",
        "frr_open_extended_options": None,
        "frr_role_values": [],
        "received_types": [],
        "keepalive_count": 0,
        "notification": None,
        "eof": False,
    }
    try:
        try:
            # Wait for FRR's OPEN before sending ours.  bgpd wipes its output
            # queue before sending a NOTIFICATION, so an OPEN still queued at
            # that point would never reach us.
            sock.settimeout(5)
            kind, body, wire = recv_message(sock)
        except (EOFError, socket.timeout, ConnectionError) as error:
            raise PreOpenConnectionError(repr(error)) from error
        result["received_types"].append(kind)

        if kind == OPEN:
            result["frr_open_hex"] = wire.hex()
            roles, extended = open_role_values(body)
            result["frr_role_values"] = roles
            result["frr_open_extended_options"] = extended
            sock.sendall(bytes.fromhex(result["local_open_hex"]))
            sock.sendall(packet(KEEPALIVE))
        elif kind == NOTIFICATION:
            result["notification"] = notification_fields(body)
        else:
            raise RuntimeError("first FRR message was type %d, not OPEN" % kind)

        # Observe long enough for a missing Role rejection or a KEEPALIVE-driven
        # transition to Established.  Keep the socket open afterwards so pytest
        # can independently query FRR before teardown changes the state.
        if kind == OPEN and result["notification"] is None:
            deadline = time.monotonic() + OBSERVE_SECONDS
            sock.settimeout(1)
            while time.monotonic() < deadline:
                try:
                    kind, body, _ = recv_message(sock)
                except socket.timeout:
                    continue
                except (EOFError, ConnectionError):
                    result["eof"] = True
                    break
                result["received_types"].append(kind)
                if kind == NOTIFICATION:
                    result["notification"] = notification_fields(body)
                    break
                if kind == KEEPALIVE:
                    result["keepalive_count"] += 1
    except Exception:
        sock.close()
        raise
    finally:
        # A pre-OPEN startup retry must not leave a partial RESULT that pytest
        # could mistake for the result of the real session.
        if emit_result or result["received_types"]:
            log("RESULT=" + json.dumps(result, sort_keys=True))

    if result["frr_open_hex"] and result["notification"] is None and not result["eof"]:
        # Keep the session up until teardown terminates this process.
        while True:
            try:
                sock.sendall(packet(KEEPALIVE))
            except OSError:
                break
            time.sleep(1)
    sock.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("case", choices=sorted(CASE_BY_NAME))
    args = parser.parse_args()
    case = CASE_BY_NAME[args.case]

    # bgpd can accept TCP and then close it while the startup configuration is
    # still being read.  Retry only an exception before any FRR OPEN was decoded.
    # Once an OPEN, NOTIFICATION, KEEPALIVE, or post-OPEN EOF is observed, run()
    # returns normally and this loop cannot open another session.
    for attempt in range(1, 7):
        try:
            run(case, emit_result=(attempt == 6))
            return
        except PreOpenConnectionError as error:
            if attempt == 6:
                raise
            log(
                "PRE_OPEN_RETRY case=%s attempt=%d error=%r"
                % (case["name"], attempt, error)
            )
            time.sleep(1)


if __name__ == "__main__":
    main()
