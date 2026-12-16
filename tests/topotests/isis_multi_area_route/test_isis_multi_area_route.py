#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test that withdrawing a prefix from one IS-IS area does not remove the route
another area of the same VRF has installed for that prefix. This is checked
for an IPv4 prefix and for an SRv6 locator.

         10.0.1.0/24 (ISIS_1)
    r1 -------------------------- r2   (10.255.0.1/32)
     \\                           /
      \\ 10.0.3.0/24 (ISIS_2)    / 10.0.2.0/24 (ISIS_2)
       \\                       /
        ------------ r3 -------

r2 advertises 10.255.0.1/32 in ISIS_1 (loopback) and into ISIS_2
(redistribute connected). It also advertises the SRv6 locator fc00:0:2::/48 in
both areas. r1 runs both areas, so both of its areas know both prefixes. All areas of a VRF install routes into zebra under the same key, so
zebra only holds one IS-IS route for the prefix. When ISIS_2 is disabled on
the r2-r3 link and r1's ISIS_2 withdraws the prefix, r1 must keep the route
learned through ISIS_1.
"""

import functools
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import create_interface_in_kernel
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.isisd]

PREFIX = "10.255.0.1/32"
LOCATOR = "fc00:0:2::/48"


def build_topo(tgen):
    """Build the r1 - r2 - r3 triangle."""
    for router in ("r1", "r2", "r3"):
        tgen.add_router(router)

    # r1-eth0 <-> r2-eth0 (ISIS_1)
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # r2-eth1 <-> r3-eth0 (ISIS_2)
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    # r1-eth1 <-> r3-eth1 (ISIS_2)
    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])

    # Dummy interface for the SRv6 SIDs of r2
    create_interface_in_kernel(
        tgen, "r2", "sr0", "2001:db8:ffff::2", netmask="128", create=True
    )


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def _route_cmd(prefix):
    family = "ipv6" if ":" in prefix else "ip"
    return "show {} route {} json".format(family, prefix)


def _route_via(prefix, nexthop_ip, interface):
    nexthop = {"interfaceName": interface, "active": True}
    if nexthop_ip:
        nexthop["ip"] = nexthop_ip
    return {prefix: [{"protocol": "isis", "installed": True, "nexthops": [nexthop]}]}


def _expect_route(router, prefix, expected, count=60, wait=1):
    test_func = functools.partial(
        topotest.router_json_cmp, router, _route_cmd(prefix), expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=count, wait=wait)
    return result


def _areas_with_route(router, prefix):
    """Return the IS-IS areas whose route table holds the prefix."""
    areas = []
    area = None
    for line in router.vtysh_cmd("show isis route").splitlines():
        if line.startswith("Area "):
            area = line.split()[1].rstrip(":")
        elif area and prefix in line:
            areas.append(area)
            area = None
    return sorted(areas)


def _both_areas_have_route(router, prefix):
    areas = _areas_with_route(router, prefix)
    if areas != ["ISIS_1", "ISIS_2"]:
        return "areas with a route to {}: {}".format(prefix, areas)
    return None


@pytest.mark.parametrize("prefix", [PREFIX, LOCATOR])
def test_route_installed_by_both_areas(prefix):
    """
    Both areas on r1 must hold a route to the prefix before ISIS_2 is
    disabled. Otherwise the next test would not exercise a withdrawal.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _, result = topotest.run_and_expect(
        functools.partial(_both_areas_have_route, r1, prefix),
        None,
        count=120,
        wait=1,
    )
    assert result is None, "r1 {}".format(result)

    result = _expect_route(
        r1, prefix, {prefix: [{"protocol": "isis", "installed": True}]}
    )
    assert result is None, "r1 has no installed IS-IS route to {}".format(prefix)


def test_route_survives_withdrawal_from_other_area():
    """
    Disable ISIS_2 on the r2-r3 link. r1's ISIS_2 later stops learning the
    prefixes and withdraws them. The routes r1 learned through ISIS_1 (via r2)
    must be installed afterwards and must stay installed.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r2.vtysh_cmd("""
        configure terminal
         interface r2-eth1
          no ip router isis ISIS_2
          no ipv6 router isis ISIS_2
        """)

    expected = {
        PREFIX: _route_via(PREFIX, "10.0.1.2", "r1-eth0"),
        LOCATOR: _route_via(LOCATOR, None, "r1-eth0"),
    }

    # r1 converges on the ISIS_1 path through r2.
    for prefix, route in expected.items():
        result = _expect_route(r1, prefix, route, count=120)
        assert result is None, "r1 did not move {} to ISIS_1: {}".format(prefix, result)

    # The ISIS_2 withdrawal arrives after the ISIS_1 routes are in place and
    # must not take them away. Check for longer than the ISIS_2 LSP lifetime of
    # r2's link needs to be seen as gone.
    deadline = time.time() + 120
    while time.time() < deadline:
        for prefix, route in expected.items():
            # A single sample: run_and_expect would retry and hide an outage.
            result = topotest.router_json_cmp(r1, _route_cmd(prefix), route)
            assert result is None, "route to {} was lost on r1: {}".format(
                prefix, result
            )
        time.sleep(5)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
