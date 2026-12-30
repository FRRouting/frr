#!/usr/bin/env python
# SPDX-License-Identifier: ISC
"""Exercise native BGP FlowSpec when Packet Content is not enabled."""

import ipaddress
import os
import select
import shlex
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

CWD = Path(__file__).resolve().parent
sys.path.append(str(CWD.parent))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]

CONTENT_DEST = "198.51.100.20"
ORDINARY_DESTS = ("198.51.100.21", "198.51.100.22")
IPV6_DEST = "2001:db8::20"
DISCARD = "8006000000000000"
CONTENT = "0e120000025858ffff"


def nlri(destination):
    address = ipaddress.ip_address(destination)
    prefix = "0120" if address.version == 4 else "018000"
    return prefix + address.packed.hex() + "03811105912328"


def build_topo(tgen):
    router = tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(router)
    switch.add_link(
        tgen.add_host("peer1", ip="10.0.1.101/24", defaultRoute="via 10.0.1.1")
    )
    switch = tgen.add_switch("s2")
    switch.add_link(router)
    switch.add_link(
        tgen.add_host(
            "receiver", ip=CONTENT_DEST + "/24", defaultRoute="via 198.51.100.1"
        )
    )


def setup_module(module):
    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()
    router = tgen.gears["r1"]
    router.load_config(TopoRouter.RD_ZEBRA, str(CWD / "r1/zebra.conf"))
    router.load_config(TopoRouter.RD_BGP, str(CWD / "r1/bgpd.conf"))
    # Exercise the default, not only an explicit value of zero.
    with patch.dict(os.environ):
        os.environ.pop("FRR_FLOWSPEC_PACKET_CONTENT", None)
        router.start()


def teardown_module(module):
    get_topogen().stop_topology()


def wait_for_routes(router, ipv4, ipv6, present=(), absent=()):
    def check():
        summary = router.vtysh_cmd("show bgp summary json", isjson=True)
        for family, count in (("ipv4Flowspec", ipv4), ("ipv6Flowspec", ipv6)):
            peer = summary.get(family, {}).get("peers", {}).get("10.0.1.101", {})
            if peer.get("state") != "Established" or peer.get("pfxRcd") != count:
                return summary
        for destination, expected in [(dst, True) for dst in present] + [
            (dst, False) for dst in absent
        ]:
            family = "ipv6" if ":" in destination else "ipv4"
            prefix = ipaddress.ip_address(destination).max_prefixlen
            output = router.vtysh_cmd(
                f"show bgp {family} flowspec {destination}/{prefix}", raises=True
            )
            if ("BGP flowspec entry:" in output) != expected:
                return output
        return None

    _, result = topotest.run_and_expect(check, None, count=40, wait=1)
    assert result is None, result


def assert_no_experimental_backend(router):
    rules = router.cmd_raises("iptables -w 5 -t mangle -S")
    assert "FRR-FSCONTENT" not in rules and "FRR-FSC-" not in rules, rules


def probe(sender, receiver):
    """Observe all three real UDP datagrams on the receiver's ingress path."""
    listener = """
import select
import socket
import sys

sockets = []
try:
    for port in (9000, 9001):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sockets.append(sock)
        sock.bind((sys.argv[1], port))
    print("ready", flush=True)
    received = []
    while len(received) < 3:
        ready, _, _ = select.select(sockets, [], [], 3)
        if not ready:
            break
        for sock in ready:
            received.append(f"{sock.getsockname()[1]}:{sock.recv(64).hex()}")
    for item in sorted(received):
        print(item)
finally:
    for sock in sockets:
        sock.close()
"""
    transmitter = """
import socket
import sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    for port, payload in ((9000, b"XX"), (9000, b"YY"), (9001, b"XX")):
        sock.sendto(payload, (sys.argv[1], port))
"""
    proc = receiver.popen(
        [sys.executable, "-c", listener, CONTENT_DEST],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        ready, _, _ = select.select([proc.stdout], [], [], 5)
        assert ready and proc.stdout.readline().strip() == "ready"
        sender.cmd_raises(shlex.join([sys.executable, "-c", transmitter, CONTENT_DEST]))
        output, _ = proc.communicate(timeout=10)
        assert proc.returncode == 0
        assert output.splitlines() == ["9000:5858", "9000:5959", "9001:5858"], output
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()


def test_disabled_mixed_updates_withdrawals_and_ipv6():
    """Keep native routes and forwarding intact across disabled content updates."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    sender = tgen.gears["peer1"]
    receiver = tgen.gears["receiver"]
    if not topotest.is_linux() or not router.net.get_exec_path("iptables"):
        pytest.skip("Linux iptables is required")

    router.cmd_raises("sysctl -w net.ipv4.ip_forward=1")
    router.cmd_raises("ip -4 address add 198.51.100.1/24 dev r1-eth1")
    sender.cmd_raises(f"ping -c 2 -W 2 {CONTENT_DEST}")
    probe(sender, receiver)

    peer = sender.popen(
        [
            sys.executable,
            str(CWD / "peer1/flowspec_sender.py"),
            "10.0.1.101",
            "10.0.1.1",
            "--ipv6",
        ],
        stdin=subprocess.PIPE,
        text=True,
    )

    def send(*rules, action=None, ipv6=False):
        assert peer.poll() is None
        line = ("6:" if ipv6 else "") + ",".join(rules)
        if action is not None:
            line += " " + action
        peer.stdin.write(line + "\n")
        peer.stdin.flush()

    content = nlri(CONTENT_DEST) + CONTENT
    first, last = map(nlri, ORDINARY_DESTS)
    v6 = nlri(IPV6_DEST)
    try:
        # One MP_REACH: ordinary entries before and after the experimental
        # entry must both survive. No fallback broad discard is allowed.
        send(first, content, last, action=DISCARD)
        wait_for_routes(router, 2, 0, ORDINARY_DESTS, (CONTENT_DEST,))
        assert_no_experimental_backend(router)
        probe(sender, receiver)

        # A native IPv6 announcement must still be accepted independently.
        send(v6, action=DISCARD, ipv6=True)
        wait_for_routes(router, 2, 1, (*ORDINARY_DESTS, IPV6_DEST), (CONTENT_DEST,))

        # A content-only MP_UNREACH is followed by an ordinary withdrawal
        # on the same TCP stream, so the latter is an observable barrier.
        send(content)
        send(first)
        wait_for_routes(
            router,
            1,
            1,
            (ORDINARY_DESTS[1], IPV6_DEST),
            (CONTENT_DEST, ORDINARY_DESTS[0]),
        )
        probe(sender, receiver)

        # One mixed MP_UNREACH also has to continue past the ignored entry.
        send(content, last)
        wait_for_routes(router, 0, 1, (IPV6_DEST,), (CONTENT_DEST, *ORDINARY_DESTS))
        send(v6, ipv6=True)
        wait_for_routes(router, 0, 0, absent=(CONTENT_DEST, *ORDINARY_DESTS, IPV6_DEST))
        assert_no_experimental_backend(router)
        probe(sender, receiver)
    finally:
        if peer.poll() is None:
            peer.terminate()
        peer.communicate(timeout=12)


def test_disabled_native_ipv6():
    """Exercise the native IPv6 PBR registry with no IPv4 FlowSpec routes."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    sender = tgen.gears["peer1"]
    if not topotest.is_linux() or not router.net.get_exec_path("iptables"):
        pytest.skip("Linux iptables is required")

    def table_ready():
        log = Path(router.gearlogdir) / "bgpd.log"
        return log.exists() and "Table Manager returns range" in log.read_text(
            errors="replace"
        )

    _, ready = topotest.run_and_expect(table_ready, True, count=40, wait=1)
    assert ready, "BGP Table Manager is not ready"

    def match_hash_count():
        output = router.vtysh_cmd("show debugging hashtable statistics", daemon="bgpd")
        assert "Showing hash table statistics" in output, output
        return output.count("Match Entry Hash")

    _, result = topotest.run_and_expect(match_hash_count, 0, count=40, wait=1)
    assert result == 0, result

    def disconnected():
        summary = router.vtysh_cmd("show bgp summary json", isjson=True)
        peer = summary.get("ipv4Flowspec", {}).get("peers", {}).get("10.0.1.101", {})
        return peer.get("state") != "Established"

    _, ready = topotest.run_and_expect(disconnected, True, count=20, wait=1)
    assert ready
    peer = sender.popen(
        [
            sys.executable,
            str(CWD / "peer1/flowspec_sender.py"),
            "10.0.1.101",
            "10.0.1.1",
            "--ipv6",
        ],
        stdin=subprocess.PIPE,
        text=True,
    )
    try:
        wait_for_routes(router, 0, 0)
        v6 = nlri(IPV6_DEST)
        peer.stdin.write(f"6:{v6} {DISCARD}\n")
        peer.stdin.flush()
        wait_for_routes(router, 0, 1, (IPV6_DEST,))
        _, result = topotest.run_and_expect(match_hash_count, 1, count=40, wait=1)
        assert result == 1, result
        assert_no_experimental_backend(router)
        peer.stdin.write(f"6:{v6}\n")
        peer.stdin.flush()
        wait_for_routes(router, 0, 0, absent=(IPV6_DEST,))
        _, result = topotest.run_and_expect(match_hash_count, 0, count=40, wait=1)
        assert result == 0, result
    finally:
        if peer.poll() is None:
            peer.terminate()
        peer.communicate(timeout=12)
