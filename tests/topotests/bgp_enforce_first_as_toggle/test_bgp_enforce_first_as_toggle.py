#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Verify that toggling router-wide `[no] bgp enforce-first-as` updates existing
standalone peers and peer-groups (including Route-Refresh reprocessing,
`show bgp neighbors`, and `show running-config`).
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

PEER_SCRIPT = os.path.join(CWD, "ebgp_peer.py")
PEER_PROCS = []


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    peer1 = tgen.add_host("peer1", "10.0.0.2/24", "via 10.0.0.1")
    peer2 = tgen.add_host("peer2", "10.0.0.3/24", "via 10.0.0.1")

    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(peer1)
    switch.add_link(peer2)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    r1.start()

    peer1 = tgen.gears["peer1"]
    PEER_PROCS.append(
        peer1.popen(
            [
                "python3",
                PEER_SCRIPT,
                "--peer-ip",
                "10.0.0.1",
                "--local-ip",
                "10.0.0.2",
                "--local-as",
                "65002",
                "--bad-as",
                "65099",
                "--nexthop",
                "10.0.0.2",
                "--good-prefix",
                "10.10.1.0/24",
                "--bad-prefix",
                "10.10.2.0/24",
            ]
        )
    )

    peer2 = tgen.gears["peer2"]
    PEER_PROCS.append(
        peer2.popen(
            [
                "python3",
                PEER_SCRIPT,
                "--peer-ip",
                "10.0.0.1",
                "--local-ip",
                "10.0.0.3",
                "--local-as",
                "65003",
                "--bad-as",
                "65099",
                "--nexthop",
                "10.0.0.3",
                "--good-prefix",
                "10.20.1.0/24",
                "--bad-prefix",
                "10.20.2.0/24",
            ]
        )
    )


def teardown_module(_mod):
    for proc in PEER_PROCS:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
    PEER_PROCS.clear()

    tgen = get_topogen()
    tgen.stop_topology()


def _routes_match(r1, present, absent):
    routes = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast json")).get("routes", {})
    return all(p in routes for p in present) and all(p not in routes for p in absent)


def _enforce_flag(r1, addr):
    data = json.loads(r1.vtysh_cmd(f"show bgp neighbors {addr} json"))
    return data[addr]["enforceFirstAs"]


def test_default_enforce_first_as():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _converged():
        return _routes_match(
            r1,
            present=["10.10.1.0/24", "10.20.1.0/24"],
            absent=["10.10.2.0/24", "10.20.2.0/24"],
        )

    _, ok = topotest.run_and_expect(_converged, True, count=60, wait=0.5)
    assert ok, "Expected only matching first-AS prefixes by default"

    assert _enforce_flag(r1, "10.0.0.2") is True
    assert _enforce_flag(r1, "10.0.0.3") is True
    assert _enforce_flag(r1, "10.0.0.4") is False


def test_disable_global_enforce_first_as():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
         no bgp enforce-first-as
        """
    )

    def _all_accepted():
        return _routes_match(
            r1,
            present=[
                "10.10.1.0/24",
                "10.10.2.0/24",
                "10.20.1.0/24",
                "10.20.2.0/24",
            ],
            absent=[],
        )

    _, ok = topotest.run_and_expect(_all_accepted, True, count=60, wait=0.5)
    assert ok, "Existing peers did not accept mismatched first-AS routes after global disable"

    assert _enforce_flag(r1, "10.0.0.2") is False
    assert _enforce_flag(r1, "10.0.0.3") is False
    assert _enforce_flag(r1, "10.0.0.4") is False

    running = r1.vtysh_cmd("show running-config")
    assert "no bgp enforce-first-as" in running
    assert "no neighbor PG_OFF enforce-first-as" not in running


def test_reenable_global_enforce_first_as():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
         bgp enforce-first-as
        """
    )

    def _mismatched_withdrawn():
        return _routes_match(
            r1,
            present=["10.10.1.0/24", "10.20.1.0/24"],
            absent=["10.10.2.0/24", "10.20.2.0/24"],
        )

    _, ok = topotest.run_and_expect(_mismatched_withdrawn, True, count=60, wait=0.5)
    assert ok, "Existing peers did not reject mismatched first-AS routes after global re-enable"

    assert _enforce_flag(r1, "10.0.0.2") is True
    assert _enforce_flag(r1, "10.0.0.3") is True


def test_per_neighbor_override_across_global_toggle():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
         no bgp enforce-first-as
         neighbor 10.0.0.2 enforce-first-as
        """
    )

    assert _enforce_flag(r1, "10.0.0.2") is True
    assert _enforce_flag(r1, "10.0.0.3") is False
    running = r1.vtysh_cmd("show running-config")
    assert "neighbor 10.0.0.2 enforce-first-as" in running

    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
         bgp enforce-first-as
        """
    )

    assert _enforce_flag(r1, "10.0.0.2") is True
    assert _enforce_flag(r1, "10.0.0.3") is True
    running = r1.vtysh_cmd("show running-config")
    assert "neighbor 10.0.0.2 enforce-first-as" not in running


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
