#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Nvidia Inc,
#                    Donald Sharp
#

"""
Check that ldpd limits a Prefix FEC element's prefix length to the maximum
for its address family (RFC 5036 section 3.4.1).

h1 is a normal LDP neighbor on r1's LAN. It sends five Label Mappings:

  2001:db8::1/128 followed by an 8-octet unknown TLV
  an IPv4 prefix of length 64
  an IPv6 prefix of length 136 whose 17th octet makes the element longer
    than its TLV, then an unknown TLV header of length 1000
  an IPv6 prefix of length 255
  10.9.8.7/32

ldpd must return those 8 octets, reject the three overlong elements with a
fatal Malformed TLV Value notification (ldpd's S_BAD_TLV_VAL), stay up, and
install the /32.

ldpd used to compare the converted AF_INET/AF_INET6 family with the on-wire
AF_IPV4/AF_IPV6 values, so an IPv6 length was never checked and an IPv4
length was held to 128 bits. That ldpd installed 10.9.8.7/64, returned 1000
octets for the length-136 element, and died on the length-255 element in
ldp_applymask().
"""

import json
import os
import select
import subprocess
import sys
import time

import psutil
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.ldpd]

ROUTER = "10.0.0.100"
PEER = "10.0.0.200"
IFACE = "r1-eth0"
BAD_TLV = 0x80000008
HOST_PREFIX = "10.9.8.7/32"


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_host("h1", f"{PEER}/24", f"via {ROUTER}")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.load_frr_config("frr.conf", daemons=["zebra", "ldpd"])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def failed_exchange(error):
    return {
        "operational": False,
        "max_returned": 0,
        "notifications": [],
        "error": error,
    }


class LdpPeer:
    """h1's LDP speaker. The process holds the TCP session after RESULT.

    show mpls ldp neighbor skips PRESENT, and a session close withdraws
    remote bindings, so vtysh has to be read before this process exits.
    """

    def __init__(self, host):
        self.host = host
        self.proc = None

    def stop(self):
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.stdin.write("\n")
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                proc.kill()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()

    def exchange(self, mode):
        self.stop()
        cmd = [
            sys.executable,
            f"{CWD}/ldp_peer.py",
            "--iface",
            "h1-eth0",
            "--local",
            PEER,
            "--router",
            ROUTER,
            "--mode",
            mode,
        ]
        self.proc = self.host.popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        # Session setup is bounded by the script; this is only a backstop.
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            timeout = 0 if self.proc.poll() is not None else 1
            ready, _, _ = select.select([self.proc.stdout], [], [], timeout)
            if not ready:
                if self.proc.poll() is not None:
                    break
                continue
            line = self.proc.stdout.readline()
            if not line:
                break
            if line.startswith("RESULT "):
                try:
                    return json.loads(line[len("RESULT ") :])
                except ValueError as err:
                    return failed_exchange(f"unparseable RESULT ({err}): {line}")
        return failed_exchange("ldp_peer.py produced no RESULT")


def ldpd_process(router):
    "A psutil handle on the router's ldpd, found by the topotest pid helpers."
    pid = router.net.getDaemonPid("ldpd")
    if pid is None:
        return None
    try:
        return psutil.Process(pid)
    except psutil.NoSuchProcess:
        return None


def ldpd_alive(proc):
    "False once that ldpd has exited. psutil does not mistake a reused pid."
    if proc is None:
        return False
    try:
        return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


def neighbor_state(router):
    "OPERATIONAL, or None. This show command omits neighbors in PRESENT."
    data = router.vtysh_cmd("show mpls ldp neighbor json", isjson=True)
    if not isinstance(data, dict):
        return None
    for row in data.get("neighbors") or []:
        if isinstance(row, dict) and row.get("neighborId") == PEER:
            return row.get("state")
    return None


def peer_prefixes(router):
    data = router.vtysh_cmd("show mpls ldp ipv4 binding json", isjson=True)
    if not isinstance(data, dict):
        return []
    found = []
    for row in data.get("bindings") or []:
        if not isinstance(row, dict) or row.get("neighborId") != PEER:
            continue
        prefix = row.get("prefix")
        if prefix:
            found.append(prefix)
    return found


def returned_texts(result):
    texts = []
    for note in result.get("notifications") or []:
        texts.extend(note.get("returned_text") or [])
    return texts


def saw_bad_tlv(result):
    for note in result.get("notifications") or []:
        if note.get("status") == BAD_TLV:
            return True
    return False


def summarize(result):
    if not result:
        return "no exchange"
    fatal = [
        hex(note["status"])
        for note in result.get("notifications") or []
        if isinstance(note.get("status"), int) and note["status"] & 0x80000000
    ]
    return (
        f"operational={result.get('operational')} closed={result.get('closed')} "
        f"max_returned={result.get('max_returned')} fatal={fatal} "
        f"error={result.get('error')}"
    )


def reject_reason(name, result):
    "None when this mapping was refused with Bad TLV Value and nothing leaked."
    if result is None:
        return f"{name}: not sent"
    if not result.get("operational"):
        return f"{name}: session did not come up ({summarize(result)})"
    returned = result.get("max_returned") or 0
    if returned > 32:
        return (
            f"{name}: ldpd returned {returned} octets from past the PDU "
            f"({summarize(result)})"
        )
    if not saw_bad_tlv(result):
        return f"{name}: expected fatal Bad TLV Value ({summarize(result)})"
    return None


def test_prefix_fec_length_is_checked():
    "Overlong Prefix FEC elements are a fatal Bad TLV Value, and ldpd stays up."
    tgen = get_topogen()
    assert not tgen.routers_have_failure(), tgen.errors

    r1 = tgen.gears["r1"]
    ldpd = ldpd_process(r1)
    assert ldpd is not None, "ldpd is not running on r1"
    peer = LdpPeer(tgen.gears["h1"])

    def interface_active():
        if not ldpd_alive(ldpd):
            return "ldpd is not running"
        data = r1.vtysh_cmd("show mpls ldp interface json", isjson=True)
        row = data.get(f"{IFACE}: ipv4") if isinstance(data, dict) else None
        state = row.get("state") if isinstance(row, dict) else None
        if state != "ACTIVE":
            return f"{IFACE} state is {state}"
        return None

    logger.info("Wait until LDP is active on r1-eth0")
    success, result = topotest.run_and_expect(interface_active, None, count=30, wait=1)
    assert success, f"r1 LDP interface did not come up\nLast result: {result}"

    try:
        _run_prefix_fec_length_checks(r1, ldpd, peer)
    finally:
        peer.stop()


def _run_prefix_fec_length_checks(r1, ldpd, peer):
    logger.info("h1 sends a legal IPv6 /128 and an 8-octet unknown TLV")
    control = peer.exchange("control")
    assert control.get("operational"), f"session did not come up ({summarize(control)})"
    assert returned_texts(control) == [
        "8 octets"
    ], f"unknown TLV came back as {returned_texts(control)} ({summarize(control)})"
    assert (
        control.get("max_returned") or 0
    ) == 8, f"returned length is {control.get('max_returned')}, want 8"

    def control_up():
        if not ldpd_alive(ldpd):
            return "ldpd died on a legal /128 Prefix FEC"
        state = neighbor_state(r1)
        if state != "OPERATIONAL":
            return f"neighbor state is {state}"
        return None

    success, result = topotest.run_and_expect(control_up, None, count=30, wait=1)
    assert success, f"legal Prefix FEC was not accepted\nLast result: {result}"

    def session_clear():
        if not ldpd_alive(ldpd):
            return None
        if neighbor_state(r1) == "OPERATIONAL":
            return f"{PEER} still OPERATIONAL"
        return None

    logger.info("Release the control session before the next mapping")
    peer.stop()
    success, result = topotest.run_and_expect(session_clear, None, count=30, wait=1)
    assert success, f"control session did not close\nLast result: {result}"

    logger.info("h1 sends an IPv4 prefix of length 64")
    wide = peer.exchange("ipv4-64")
    wide_prefixes = []

    def wide_settled():
        nonlocal wide_prefixes
        wide_prefixes = peer_prefixes(r1)
        if not ldpd_alive(ldpd):
            return None
        bogus = [prefix for prefix in wide_prefixes if prefix.startswith("10.9.8.7/")]
        if bogus:
            return None
        if saw_bad_tlv(wide) and neighbor_state(r1) != "OPERATIONAL":
            return None
        return (
            f"waiting for IPv4 /64 to be rejected or installed "
            f"({summarize(wide)}; bindings {wide_prefixes})"
        )

    success, result = topotest.run_and_expect(wide_settled, None, count=30, wait=1)
    if not success:
        logger.info("IPv4 /64 did not settle: %s", result)

    logger.info("Release the IPv4 /64 session")
    peer.stop()
    success, result = topotest.run_and_expect(session_clear, None, count=30, wait=1)
    if not success:
        logger.info("IPv4 /64 session still up: %s", result)

    logger.info("h1 sends an IPv6 prefix of length 136")
    ipv6_136 = peer.exchange("ipv6-136")

    def ipv6_136_settled():
        if not ldpd_alive(ldpd):
            return None
        if (ipv6_136.get("max_returned") or 0) > 32:
            return None
        if saw_bad_tlv(ipv6_136) and neighbor_state(r1) != "OPERATIONAL":
            return None
        return f"waiting for PreLen 136 ({summarize(ipv6_136)})"

    success, result = topotest.run_and_expect(ipv6_136_settled, None, count=30, wait=1)
    if not success:
        logger.info("PreLen 136 did not settle: %s", result)

    logger.info("Release the PreLen 136 session")
    peer.stop()
    success, result = topotest.run_and_expect(session_clear, None, count=30, wait=1)
    if not success:
        logger.info("PreLen 136 session still up: %s", result)

    logger.info("h1 sends an IPv6 prefix of length 255")
    ipv6_255 = peer.exchange("ipv6-255")

    def ipv6_255_settled():
        if not ldpd_alive(ldpd):
            return None
        if saw_bad_tlv(ipv6_255) and neighbor_state(r1) != "OPERATIONAL":
            return None
        return f"waiting for PreLen 255 ({summarize(ipv6_255)})"

    success, result = topotest.run_and_expect(ipv6_255_settled, None, count=30, wait=1)
    if not success:
        logger.info("PreLen 255 did not settle: %s", result)

    host = None
    host_prefixes = []
    host_wait = None
    if ldpd_alive(ldpd):
        logger.info("Release the PreLen 255 session")
        peer.stop()
        success, result = topotest.run_and_expect(session_clear, None, count=30, wait=1)
        if not success:
            logger.info("PreLen 255 session still up: %s", result)

        logger.info("h1 sends 10.9.8.7/32, which is still a legal prefix length")
        host = peer.exchange("ipv4-32")

        def host_installed():
            nonlocal host_prefixes
            if not ldpd_alive(ldpd):
                return "ldpd died before 10.9.8.7/32 was installed"
            if not host.get("operational"):
                return f"session did not come up ({summarize(host)})"
            if saw_bad_tlv(host):
                return f"/32 was rejected ({summarize(host)})"
            state = neighbor_state(r1)
            if state != "OPERATIONAL":
                return f"neighbor state is {state}"
            host_prefixes = peer_prefixes(r1)
            if HOST_PREFIX not in host_prefixes:
                return f"waiting for {HOST_PREFIX}, have {host_prefixes}"
            return None

        success, host_wait = topotest.run_and_expect(
            host_installed, None, count=30, wait=1
        )
        if not success:
            logger.info("IPv4 /32 was not installed: %s", host_wait)

    problems = []
    if not ldpd_alive(ldpd):
        problems.append(
            "ldpd is not running after PreLen 255. That length is copied "
            "into the prefix and ldp_applymask() writes past its stack mask."
        )
    for name, outcome in (
        ("IPv4 /64", wide),
        ("PreLen 136", ipv6_136),
        ("PreLen 255", ipv6_255),
    ):
        reason = reject_reason(name, outcome)
        if reason:
            problems.append(reason)
    bogus = [prefix for prefix in wide_prefixes if prefix.startswith("10.9.8.7/")]
    if bogus:
        problems.append(
            f"ldpd installed {bogus}. An IPv4 prefix length is limited to 32."
        )
    if host is None:
        problems.append("10.9.8.7/32 was not sent because ldpd was already down")
    elif HOST_PREFIX not in host_prefixes:
        detail = f" ({host_wait})" if host_wait else ""
        problems.append(
            f"{HOST_PREFIX} was not installed, have {host_prefixes}{detail}"
        )

    assert not problems, "Prefix FEC length check failed:\n" + "\n".join(problems)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
