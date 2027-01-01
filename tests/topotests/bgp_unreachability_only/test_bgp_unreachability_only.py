#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by
# Sakari Lukkari <slukkari@icloud.com>
#
"""Sessions where unreachability is the only, or the last, AFI/SAFI.

    192.168.1.0/24, 2001:db8:1::/64 (s1)
  +----+ ------------------------------ +----+
  | r1 |                                | r2 |
  +----+ ------------------------------ +----+
    192.168.2.0/24 (s2)

On s1, the IPv4 session has only ipv4 unreachability activated, and the
IPv6 session has only ipv6 unreachability activated.  Both must come up and
carry unreachability routes.

On s2, the session has ipv4 unicast and ipv4 unreachability activated, and
the dynamic capability.  When r1 deactivates ipv4 unicast, ipv4
unreachability is still negotiated, so the session must stay up, the
unicast route must be withdrawn and the unreachability route must be kept.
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
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

UNREACH_V4 = "10.99.0.1/32"
UNREACH_V6 = "2001:db8:99::1/128"
UNICAST_V4 = "10.10.10.1/32"


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, f"{rname}/frr.conf"))

    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _neighbor(router, neighbor):
    output = json.loads(router.vtysh_cmd(f"show bgp neighbors {neighbor} json"))
    return output.get(neighbor, {})


def _established(router, neighbor):
    peer = _neighbor(router, neighbor)
    if peer.get("bgpState") != "Established":
        return f"{router.name}: {neighbor} is {peer.get('bgpState')}"
    return None


def _unreach_received(router, afi, neighbor, count):
    output = json.loads(router.vtysh_cmd(f"show bgp {afi} unreachability summary json"))
    peer = output.get("peers", {}).get(neighbor, {})
    if peer.get("pfxRcd") != count:
        return f"{router.name}: {afi} unreachability from {neighbor}: {peer}"
    return None


def _unicast_route(router, prefix, present):
    output = json.loads(router.vtysh_cmd(f"show bgp ipv4 unicast {prefix} json"))
    if bool(output.get("paths")) != present:
        return f"{router.name}: {prefix} present is not {present}: {output}"
    return None


def test_unreach_only_sessions():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    sessions = [
        (r1, "192.168.1.2"),
        (r1, "2001:db8:1::2"),
        (r1, "192.168.2.2"),
        (r2, "192.168.1.1"),
        (r2, "2001:db8:1::1"),
        (r2, "192.168.2.1"),
    ]
    for router, neighbor in sessions:
        step(f"{router.name}: {neighbor} is Established")
        test_func = functools.partial(_established, router, neighbor)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, result


def test_unreach_only_routes():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    step("r1: inject unreachability routes")
    r1.vtysh_cmd(f"bgp inject unreachability ipv4 {UNREACH_V4}")
    r1.vtysh_cmd(f"bgp inject unreachability ipv6 {UNREACH_V6}")

    for afi, neighbor in [
        ("ipv4", "192.168.1.1"),
        ("ipv6", "2001:db8:1::1"),
        ("ipv4", "192.168.2.1"),
    ]:
        step(f"r2: {afi} unreachability route received from {neighbor}")
        test_func = functools.partial(_unreach_received, r2, afi, neighbor, 1)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, result

    step(f"r2: {UNICAST_V4} received from 192.168.2.1")
    test_func = functools.partial(_unicast_route, r2, UNICAST_V4, True)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, result


def test_deactivate_unicast_keeps_session():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    step("r2: 192.168.2.1 is Established with both routes")
    r1.vtysh_cmd(f"bgp inject unreachability ipv4 {UNREACH_V4}")
    for test_func in [
        functools.partial(_established, r2, "192.168.2.1"),
        functools.partial(_unicast_route, r2, UNICAST_V4, True),
        functools.partial(_unreach_received, r2, "ipv4", "192.168.2.1", 1),
    ]:
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, result

    established = _neighbor(r2, "192.168.2.1").get("connectionsEstablished")

    step("r1: deactivate ipv4 unicast for 192.168.2.2")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 65001
          address-family ipv4 unicast
           no neighbor 192.168.2.2 activate
        """
    )

    step(f"r2: {UNICAST_V4} is withdrawn")
    test_func = functools.partial(_unicast_route, r2, UNICAST_V4, False)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, result

    step("r1 and r2: the session is still up and was not reset")
    for router, neighbor in [(r1, "192.168.2.2"), (r2, "192.168.2.1")]:
        result = _established(router, neighbor)
        assert result is None, result
    peer = _neighbor(r2, "192.168.2.1")
    assert (
        peer.get("connectionsEstablished") == established
    ), f"r2: the session with 192.168.2.1 was reset: {peer}"

    step("r2: the ipv4 unreachability route from 192.168.2.1 is kept")
    result = _unreach_received(r2, "ipv4", "192.168.2.1", 1)
    assert result is None, result


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
