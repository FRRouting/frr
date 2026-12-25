#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Test native IPv4 FlowSpec PBR match hash lifecycle."""

import functools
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
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]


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

    with patch.dict(os.environ, {"FRR_FLOWSPEC_PACKET_CONTENT": "0"}):
        router.start()


def teardown_module(module):
    get_topogen().stop_topology()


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

            peer.stdin.write(f"{nlri} {action}\n")
            peer.stdin.flush()
            wait_for_state(1)

            peer.stdin.write(f"{nlri}\n")
            peer.stdin.flush()
            wait_for_state(0)

    finally:
        if peer.poll() is None:
            peer.terminate()

        peer.communicate(timeout=12)
