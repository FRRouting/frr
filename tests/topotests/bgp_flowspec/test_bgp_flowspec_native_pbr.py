#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Test native IPv4 FlowSpec PBR match hash lifecycle."""

import functools
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

CWD = Path(__file__).resolve().parent
sys.path.append(str(CWD.parent))

# pylint: disable=C0413
from lib import topotest
from bgp_flowspec.flowspec_test_helpers import (
    has_netfilter,
    require_netfilter,
    require_policy_json,
)
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]

STALE_MARK = "priority 100 fwmark 0x82000000/0xffff0000 table 12002 protocol zebra"
FOREIGN_MARK = "priority 100 fwmark 0x7a/0xff table 12001 protocol zebra"
EXTERNAL_MARK = "priority 100 fwmark 0xc0660000/0xffff0000 table 12003 protocol zebra"
STALE_ACTION = "FRR-FSC-0123456789abcdef0123"
FOREIGN_CHAIN = "FSC-UNRELATED"


def assert_disabled(router):
    # The OS name is set by FRR's frr_pthread wrapper.
    if topotest.is_linux():
        threads = router.cmd_raises(
            "cat /proc/$(cat /var/run/frr/zebra.pid)/task/*/comm"
        )
        assert "zebra_fspec" not in threads.splitlines(), threads
    if has_netfilter(router):
        output = router.cmd_raises("iptables -w 5 -t mangle -S")
        assert "FRR-FSCONTENT" not in output, output
        assert "FRR-FSC-" not in output, output
        assert f"-N {FOREIGN_CHAIN}" in output, output


def build_topo(tgen):
    router = tgen.add_router("r1")
    peer = tgen.add_host(
        "peer1",
        ip="10.0.1.101/24",
        defaultRoute="via 10.0.1.1",
    )

    switch = tgen.add_switch("s1")
    switch.add_link(router)
    switch.add_link(peer)


def setup_module(module):
    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()

    router = tgen.gears["r1"]

    router.load_config(
        TopoRouter.RD_ZEBRA,
        str(CWD / "r1" / "zebra.conf"),
    )
    router.load_config(
        TopoRouter.RD_BGP,
        str(CWD / "r1" / "bgpd.conf"),
    )

    if has_netfilter(router):
        # Simulate kernel state left behind by a previously enabled daemon.
        for chain in ("FRR-FSCONTENT", "FRR-FSC-INGRESS", STALE_ACTION, FOREIGN_CHAIN):
            router.cmd_raises(f"iptables -w 5 -t mangle -N {chain}")
        router.cmd_raises(f"iptables -w 5 -t mangle -A {STALE_ACTION} -j DROP")
        router.cmd_raises(f"iptables -w 5 -t mangle -A FRR-FSCONTENT -j {STALE_ACTION}")
        router.cmd_raises("iptables -w 5 -t mangle -A FRR-FSC-INGRESS -j FRR-FSCONTENT")
        router.cmd_raises("iptables -w 5 -t mangle -A PREROUTING -j FRR-FSC-INGRESS")
        router.cmd_raises("iptables -w 5 -t mangle -A PREROUTING -j FRR-FSCONTENT")
        for rule in (STALE_MARK, FOREIGN_MARK, EXTERNAL_MARK):
            router.cmd_raises(f"ip -4 rule add {rule}")

    with patch.dict(os.environ, {"FRR_FLOWSPEC_PACKET_CONTENT": "0"}):
        router.start()


def teardown_module(module):
    get_topogen().stop_topology()


def test_disabled_startup_cleanup():
    """Remove owned residual state without starting the experimental worker."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    require_netfilter(router)
    require_policy_json(router)

    def check_rules():
        rules = json.loads(router.cmd_raises("ip -j -4 rule show"))
        marks = {rule.get("fwmark") for rule in rules}
        if not {"0x7a", "0xc0660000"}.issubset(marks) or "0x82000000" in marks:
            return rules
        return None

    _, result = topotest.run_and_expect(check_rules, None, count=20, wait=1)
    assert result is None, result
    assert_disabled(router)


def test_flowspec_pbr_match_hash_lifecycle():
    """Release the native match hash after each route withdrawal."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    sender = tgen.gears["peer1"]

    destination = "198.51.100.20/32"

    # Destination prefix, UDP protocol and destination port 9000.
    nlri = "0120c633641403811105912328"

    # Redirect to the directly connected peer, 10.0.1.101.
    action = "010c0a0001650000"

    def table_manager_ready():
        log = Path(router.gearlogdir) / "bgpd.log"
        return log.exists() and (
            "Table Manager returns range" in log.read_text(errors="replace")
        )

    def check_state(expected):
        route = router.vtysh_cmd(
            f"show bgp ipv4 flowspec {destination}",
            daemon="bgpd",
            raises=True,
        )

        hashes = router.vtysh_cmd(
            "show debugging hashtable statistics",
            daemon="bgpd",
            raises=True,
        )

        assert "Showing hash table statistics" in hashes

        route_count = route.count("BGP flowspec entry:")
        hash_count = hashes.count("Match Entry Hash")

        if route_count != expected or hash_count != expected:
            return (
                f"Expected {expected} routes and match hashes, "
                f"found {route_count} routes and {hash_count} hashes\n"
                f"{route}\n{hashes}"
            )

        return None

    def wait_for_state(expected):
        _, result = topotest.run_and_expect(
            functools.partial(check_state, expected),
            None,
            count=40,
            wait=1,
        )
        assert result is None, result

    _, ready = topotest.run_and_expect(
        table_manager_ready,
        True,
        count=40,
        wait=1,
    )
    assert ready, "BGP Table Manager is not ready"

    wait_for_state(0)

    peer = sender.popen(
        [
            sys.executable,
            str(CWD / "peer1" / "flowspec_sender.py"),
            "10.0.1.101",
            "10.0.1.1",
        ],
        stdin=subprocess.PIPE,
        text=True,
    )

    try:
        for _ in range(3):
            assert peer.poll() is None

            # The following ordinary UPDATE is a barrier: TCP preserves order.
            # Both well-formed and opaque/truncated type-14 bodies must be skipped.
            peer.stdin.write(f"{nlri}0e120000025858ffff {action}\n")
            peer.stdin.write(f"{nlri}0e {action}\n")
            peer.stdin.write(f"{nlri} {action}\n")
            peer.stdin.flush()
            wait_for_state(1)
            if topotest.is_linux():
                assert_disabled(router)

            peer.stdin.write(f"{nlri}\n")
            peer.stdin.flush()
            wait_for_state(0)

    finally:
        if peer.poll() is None:
            peer.terminate()

        peer.communicate(timeout=12)


def test_disable_after_enabled_restart():
    """A real enabled classifier must not survive a disabled daemon restart."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    sender = tgen.gears["peer1"]
    require_netfilter(router, matches=("bpf", "u32", "multiport"))

    def restart(setting, expect_residual=False):
        # Stop Zebra first so bgpd's disconnect cannot retire the classifier.
        stopped = kill_router_daemons(tgen, "r1", ["zebra", "bgpd"])
        assert not stopped, stopped
        if expect_residual:
            rules = router.cmd_raises("iptables -w 5 -t mangle -S")
            assert "--bytecode" in rules, rules
        with patch.dict(os.environ, {"FRR_FLOWSPEC_PACKET_CONTENT": setting}):
            started = start_router_daemons(tgen, "r1", ["zebra", "bgpd"])
        assert not started, started

    restart("1")
    peer = None
    try:
        # bgpd may not yet be listening when the restart helper returns.
        def listening():
            return bool(router.cmd("ss -ltn 'sport = :179' | grep LISTEN").strip())

        _, ready = topotest.run_and_expect(listening, True, count=20, wait=1)
        assert ready
        peer = sender.popen(
            [
                sys.executable,
                str(CWD / "peer1" / "flowspec_sender.py"),
                "10.0.1.101",
                "10.0.1.1",
            ],
            stdin=subprocess.PIPE,
            text=True,
        )
        peer.stdin.write(
            "0120c6336414038111059123280e120000025858ffff 8006000000000000\n"
        )
        peer.stdin.flush()

        def installed():
            route = router.vtysh_cmd("show bgp ipv4 flowspec 198.51.100.20/32")
            rules = router.cmd_raises("iptables -w 5 -t mangle -S")
            return "installed in PBR (match0x" in route and "--bytecode" in rules

        _, ready = topotest.run_and_expect(installed, True, count=40, wait=1)
        assert ready
        # Kill both while the selected rule is still installed. No BGP
        # withdrawal or graceful backend shutdown cleans up this fixture.
        restart("0", expect_residual=True)
        assert_disabled(router)
    finally:
        if peer is not None:
            if peer.poll() is None:
                peer.terminate()
            peer.communicate(timeout=12)
