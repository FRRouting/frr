#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test bgp enforce-first-as for BGP confederation eBGP peers (BGP_PEER_CONFED).

peer1 (member AS 65002) advertises two IPv4 unicast prefixes to r1 (member AS
65001, confederation identifier 65000):
  - 10.10.1.0/24 with AS_CONFED_SEQUENCE (65002) (matches peer->as)
  - 10.10.2.0/24 with AS_CONFED_SEQUENCE (65099) (mismatched first AS)

With enforce-first-as enabled (default), r1 must accept 10.10.1.0/24 and reject
10.10.2.0/24 (absent from both Adj-RIB-In and Loc-RIB, with an
EC_BGP_ATTR_FIRST_AS log entry). After disabling enforce-first-as on the
neighbor, r1 must accept 10.10.2.0/24 in both Adj-RIB-In and Loc-RIB.
"""

import functools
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

PEER_SCRIPT = os.path.join(CWD, "confed_peer.py")
PEER_PROC = None


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    peer1 = tgen.add_host("peer1", "10.0.0.2/24", "via 10.0.0.1")

    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(peer1)


def setup_module(mod):
    global PEER_PROC
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    r1.start()

    peer1 = tgen.gears["peer1"]
    PEER_PROC = peer1.popen(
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
        ]
    )


def teardown_module(_mod):
    global PEER_PROC
    if PEER_PROC is not None:
        PEER_PROC.terminate()
        try:
            PEER_PROC.wait(timeout=5)
        except Exception:
            PEER_PROC.kill()
        PEER_PROC = None

    tgen = get_topogen()
    tgen.stop_topology()


def test_confed_enforce_first_as_default():
    """Verify mismatched AS_CONFED_SEQUENCE first AS is rejected by default."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _bgp_converge():
        output = json.loads(r1.vtysh_cmd("show bgp neighbors 10.0.0.2 json"))
        expected = {
            "10.0.0.2": {
                "bgpState": "Established",
                "addressFamilyInfo": {
                    "ipv4Unicast": {
                        "acceptedPrefixCounter": 1,
                    }
                },
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_converge)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "r1 did not converge with expected accepted prefix count"

    # Valid prefix must be present in both Adj-RIB-In and Loc-RIB.
    def _check_ribs_default():
        loc_rib = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast json"))
        adj_in = json.loads(
            r1.vtysh_cmd(
                "show bgp ipv4 unicast neighbors 10.0.0.2 received-routes json"
            )
        )
        loc_routes = loc_rib.get("routes", {})
        adj_routes = adj_in.get("receivedRoutes", {})
        if "10.10.1.0/24" not in loc_routes or "10.10.1.0/24" not in adj_routes:
            return False
        if "10.10.2.0/24" in loc_routes or "10.10.2.0/24" in adj_routes:
            return False
        return True

    _, ok = topotest.run_and_expect(_check_ribs_default, True, count=30, wait=0.5)
    assert ok, (
        "Expected 10.10.1.0/24 in Adj-RIB-In/Loc-RIB and 10.10.2.0/24 absent"
    )

    # Verify EC_BGP_ATTR_FIRST_AS error log was recorded.
    log_path = os.path.join(r1.gearlogdir, "bgpd.log")

    def _check_first_as_log():
        if not os.path.exists(log_path):
            return False
        with open(log_path, encoding="utf-8", errors="ignore") as f:
            return "incorrect first AS (must be 65002)" in f.read()

    _, logged = topotest.run_and_expect(_check_first_as_log, True, count=20, wait=0.5)
    assert logged, "Expected 'incorrect first AS (must be 65002)' in r1 bgpd.log"


def test_confed_enforce_first_as_disabled():
    """Verify disabling enforce-first-as accepts the mismatched confed route."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
         no neighbor 10.0.0.2 enforce-first-as
        """
    )
    r1.vtysh_cmd("clear bgp 10.0.0.2")

    def _check_ribs_disabled():
        loc_rib = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast json"))
        adj_in = json.loads(
            r1.vtysh_cmd(
                "show bgp ipv4 unicast neighbors 10.0.0.2 received-routes json"
            )
        )
        loc_routes = loc_rib.get("routes", {})
        adj_routes = adj_in.get("receivedRoutes", {})
        if "10.10.1.0/24" not in loc_routes or "10.10.2.0/24" not in loc_routes:
            return False
        if "10.10.1.0/24" not in adj_routes or "10.10.2.0/24" not in adj_routes:
            return False
        return True

    _, ok = topotest.run_and_expect(_check_ribs_disabled, True, count=60, wait=0.5)
    assert ok, (
        "Expected both 10.10.1.0/24 and 10.10.2.0/24 in Adj-RIB-In and Loc-RIB "
        "after disabling enforce-first-as"
    )


def test_memory_leak():
    """Run the memory leak test and report results."""
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
