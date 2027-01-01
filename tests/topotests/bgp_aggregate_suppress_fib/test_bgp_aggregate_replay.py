#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by NVIDIA Corporation

"""Verify aggregate replay with bgp suppress-fib-pending."""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, ".."))

from bgp_aggregate_suppress_fib.test_bgp_aggregate_suppress_fib import build_topo
from lib import topotest
from lib.common_config import create_address_on_interface
from lib.kernel_routes import kernel_routes
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

IPV6_AGGREGATE = "fd00:aa::/48"
IPV6_AGGREGATE_MEMBER = "fd00:aa::1/128"
IPV6_UNAGGREGATED_PREFIX = "fd00:bb::1/128"
EXPECTED_IPV6_PEER_ROUTES = {
    "routes": {
        IPV6_AGGREGATE: [{"valid": True}],
        IPV6_UNAGGREGATED_PREFIX: [{"valid": True}],
        IPV6_AGGREGATE_MEMBER: None,
    }
}

IPV4_AGGREGATE = "10.44.0.0/24"
IPV4_AGGREGATE_MEMBER = "10.44.0.1/32"
IPV4_UNAGGREGATED_PREFIX = "10.45.0.1/32"
IPV4_AGGREGATE_WITHOUT_MEMBERS = "10.46.0.0/16"
EXPECTED_IPV4_PEER_ROUTES = {
    "routes": {
        IPV4_AGGREGATE: [{"valid": True}],
        IPV4_UNAGGREGATED_PREFIX: [{"valid": True}],
        IPV4_AGGREGATE_MEMBER: None,
        IPV4_AGGREGATE_WITHOUT_MEMBERS: None,
    }
}


@pytest.fixture(scope="module", autouse=True)
def replay_topology():
    """Reuse the topology with the dual-stack replay configuration."""
    tgen = Topogen(build_topo, __name__)
    try:
        tgen.start_topology()
        for router in tgen.routers().values():
            router.load_frr_config("frr-aggregate-replay.conf")
        tgen.start_router()
        yield tgen
    finally:
        tgen.stop_topology()


@pytest.fixture(autouse=True)
def check_router_health(replay_topology):
    if replay_topology.routers_have_failure():
        pytest.skip(replay_topology.errors)


def expect_json(router, command, expected):
    check = functools.partial(topotest.router_json_cmp, router, command, expected)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, f"{router.name}: {command}\n{result}"


def expect_ipv6_peer_routes():
    expect_json(
        get_topogen().gears["r2"],
        "show bgp ipv6 unicast json",
        EXPECTED_IPV6_PEER_ROUTES,
    )


def set_wait_for_install(enabled, scope="global"):
    """Wait for the peer to reestablish and receive the unaggregated prefix."""
    r1, r2 = (get_topogen().gears[name] for name in ("r1", "r2"))
    command = "show bgp neighbors r2-eth0 json"
    before = r2.vtysh_cmd(command, isjson=True)["r2-eth0"]["connectionsEstablished"]
    setting = "bgp suppress-fib-pending" if enabled else "no bgp suppress-fib-pending"
    context = "router bgp 65001\n" if scope == "instance" else ""
    logger.info("r1: %s (%s)", setting, scope)
    output = r1.vtysh_cmd(f"configure terminal\n{context}{setting}\nend")
    assert "%" not in output, output

    def reestablished():
        peer = r2.vtysh_cmd(command, isjson=True).get("r2-eth0", {})
        return (
            peer.get("bgpState") == "Established"
            and peer.get("connectionsEstablished", 0) > before
        )

    _, result = topotest.run_and_expect(reestablished, True, count=30, wait=1)
    assert result is True, f"BGP did not reestablish after applying {setting}"
    expect_json(
        r2,
        "show bgp ipv6 unicast json",
        {"routes": {IPV6_UNAGGREGATED_PREFIX: [{"valid": True}]}},
    )


def expect_local_summary(*, fib_installed):
    r1 = get_topogen().gears["r1"]
    expect_json(
        r1,
        f"show bgp ipv6 unicast {IPV6_AGGREGATE} json",
        {
            "flags": {"fibInstalled": fib_installed},
            "paths": [{"valid": True, "aggregated": True, "aggregateCount": 1}],
        },
    )
    expect_json(
        r1,
        f"show bgp ipv6 unicast {IPV6_AGGREGATE_MEMBER} json",
        {"paths": [{"valid": True, "suppressed": True}]},
    )
    expect_json(
        r1,
        f"show ipv6 route {IPV6_AGGREGATE} json",
        {IPV6_AGGREGATE: [{"protocol": "bgp", "installed": True}]},
    )

    def check_kernel_blackhole():
        routes = kernel_routes(r1, family="ipv6")
        matching = [route for route in routes if route.get("dst") == IPV6_AGGREGATE]
        return topotest.json_cmp(matching, [{"type": "blackhole"}])

    _, result = topotest.run_and_expect(check_kernel_blackhole, None, count=30, wait=1)
    assert (
        result is None
    ), f"r1: expected a kernel blackhole for {IPV6_AGGREGATE}\n{result}"


def test_summary_advertised_before_wait_for_install():
    r1, r2 = (get_topogen().gears[name] for name in ("r1", "r2"))
    recreate_aggregate(r1, r2, "ipv6", IPV6_AGGREGATE)
    expect_ipv6_peer_routes()
    expect_local_summary(fib_installed=False)


def test_summary_created_after_wait_for_install():
    """Check r2 learns an aggregate created with bgp suppress-fib-pending on."""
    r1, r2 = (get_topogen().gears[name] for name in ("r1", "r2"))
    config = "configure terminal\nrouter bgp 65001\naddress-family ipv6 unicast\n"
    expect_ipv6_peer_routes()
    try:
        r1.vtysh_cmd(
            f"{config}no aggregate-address {IPV6_AGGREGATE} summary-only\nend",
            raises=True,
        )
        expect_json(
            r2,
            "show bgp ipv6 unicast json",
            {
                "routes": {
                    IPV6_AGGREGATE: None,
                    IPV6_AGGREGATE_MEMBER: [{"valid": True}],
                }
            },
        )
        set_wait_for_install(True)
        r1.vtysh_cmd(
            f"{config}aggregate-address {IPV6_AGGREGATE} summary-only\nend",
            raises=True,
        )
        expect_local_summary(fib_installed=True)
        expect_ipv6_peer_routes()
    finally:
        r1.vtysh_cmd(
            f"{config}aggregate-address {IPV6_AGGREGATE} summary-only\nend",
            raises=True,
        )
        set_wait_for_install(False)


def test_enabling_wait_for_install_keeps_existing_summary():
    """A valid installed summary must survive the runtime toggle."""
    r1, r2 = (get_topogen().gears[name] for name in ("r1", "r2"))
    recreate_aggregate(r1, r2, "ipv6", IPV6_AGGREGATE)
    expect_ipv6_peer_routes()
    expect_local_summary(fib_installed=False)
    try:
        set_wait_for_install(True)
        expect_local_summary(fib_installed=True)
        expect_ipv6_peer_routes()
    finally:
        set_wait_for_install(False)
        expect_ipv6_peer_routes()


def recreate_aggregate(r1, r2, family, aggregate_prefix):
    """Wait for r2 to lose the aggregate before adding it back on r1."""
    address_family_config = (
        "configure terminal\n" "router bgp 65001\n" f"address-family {family} unicast\n"
    )
    aggregate_command = f"aggregate-address {aggregate_prefix} summary-only"

    r1.vtysh_cmd(f"{address_family_config}no {aggregate_command}\nend", raises=True)
    try:
        expect_json(
            r2,
            f"show bgp {family} unicast json",
            {"routes": {aggregate_prefix: None}},
        )
    finally:
        r1.vtysh_cmd(f"{address_family_config}{aggregate_command}\nend", raises=True)


@pytest.mark.parametrize("scope", ["global", "instance"])
@pytest.mark.parametrize(
    ("family", "aggregate_prefix", "expected_peer_routes"),
    [
        pytest.param("ipv4", IPV4_AGGREGATE, EXPECTED_IPV4_PEER_ROUTES, id="ipv4"),
        pytest.param("ipv6", IPV6_AGGREGATE, EXPECTED_IPV6_PEER_ROUTES, id="ipv6"),
    ],
)
def test_repeated_toggles(scope, family, aggregate_prefix, expected_peer_routes):
    """Both CLI paths must replay existing aggregates on every enable."""
    routers = get_topogen().gears
    r1, r2 = routers["r1"], routers["r2"]
    show_peer_routes = f"show bgp {family} unicast json"
    show_local_aggregate = f"show bgp {family} unicast {aggregate_prefix} json"
    installed_aggregate = {
        "flags": {"fibInstalled": True},
        "paths": [{"aggregateCount": 1}],
    }

    for cycle in range(1, 4):
        logger.info("%s %s toggle cycle %s", family, scope, cycle)
        # A fresh aggregate avoids reusing FIB state from the previous cycle.
        recreate_aggregate(r1, r2, family, aggregate_prefix)
        expect_json(r2, show_peer_routes, expected_peer_routes)

        try:
            set_wait_for_install(enabled=True, scope=scope)
            expect_json(r2, show_peer_routes, expected_peer_routes)
            expect_json(r1, show_local_aggregate, installed_aggregate)

            # Both address families share the BGP session that was reset.
            if family == "ipv4":
                expect_ipv6_peer_routes()
        finally:
            set_wait_for_install(enabled=False, scope=scope)


@pytest.fixture
def blue_vrf_aggregate(request):
    """Create an IPv4 aggregate in a second BGP instance on r1."""
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    request.addfinalizer(functools.partial(r1.net.del_iface, "blue"))
    r1.net.add_l3vrf("blue", 1001)
    request.addfinalizer(functools.partial(r1.net.del_iface, "blue-lo"))
    r1.net.add_loop("blue-lo")
    r1.net.attach_iface_to_l3vrf("blue-lo", "blue")
    create_address_on_interface(tgen, "r1", "blue-lo", "10.99.1.1/32")

    request.addfinalizer(
        functools.partial(
            r1.vtysh_cmd,
            "configure terminal\nno router bgp 65001 vrf blue\nend",
            raises=True,
        )
    )
    prefix = "10.99.0.0/16"
    r1.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65001 vrf blue\n"
        "bgp router-id 10.10.10.3\n"
        "address-family ipv4 unicast\n"
        "redistribute connected\n"
        f"aggregate-address {prefix} summary-only\n"
        "end",
        raises=True,
    )
    return prefix


def test_second_vrf_when_notifications_already_enabled(blue_vrf_aggregate):
    """Enable bgp suppress-fib-pending in the default instance, then in blue."""
    r1 = get_topogen().gears["r1"]
    prefix = blue_vrf_aggregate
    show_blue_aggregate = f"show bgp vrf blue ipv4 unicast {prefix} json"
    blue_bgp_config = "configure terminal\nrouter bgp 65001 vrf blue\n"
    no_fib_result = {"flags": {"fibInstalled": False}}

    expect_ipv6_peer_routes()

    # Zebra already installed the aggregate with bgp suppress-fib-pending off.
    expect_json(
        r1,
        f"show ip route vrf blue {prefix} json",
        {prefix: [{"installed": True, "protocol": "bgp"}]},
    )
    expect_json(r1, show_blue_aggregate, no_fib_result)

    try:
        # Enabling it in the default instance leaves blue's FIB state unchanged.
        set_wait_for_install(True, "instance")
        expect_json(r1, show_blue_aggregate, no_fib_result)

        r1.vtysh_cmd(blue_bgp_config + "bgp suppress-fib-pending\nend")
        expect_json(
            r1,
            show_blue_aggregate,
            {
                "flags": {"fibInstalled": True, "fibWaitForInstall": False},
                "paths": [{"valid": True, "aggregateCount": 1}],
            },
        )
    finally:
        r1.vtysh_cmd(blue_bgp_config + "no bgp suppress-fib-pending\nend")
        set_wait_for_install(False, "instance")


@pytest.fixture
def r1_with_bgp_no_rib():
    r1 = get_topogen().gears["r1"]
    expect_json(
        r1,
        f"show ipv6 route {IPV6_AGGREGATE} json",
        {IPV6_AGGREGATE: [{"protocol": "bgp", "installed": True}]},
    )

    r1.vtysh_cmd("configure terminal\nbgp no-rib\nend", raises=True)
    try:
        yield r1
    finally:
        r1.vtysh_cmd("configure terminal\nno bgp no-rib\nend", raises=True)


def test_no_rib_blocks_aggregate_replay(r1_with_bgp_no_rib):
    """Keep the aggregate out of Zebra when bgp no-rib is enabled."""
    r1 = r1_with_bgp_no_rib
    show_zebra_routes = "show ipv6 route bgp json"
    aggregate_absent = {IPV6_AGGREGATE: None}

    expect_ipv6_peer_routes()

    # bgp no-rib removes the route from Zebra and leaves it selected in bgpd.
    expect_json(r1, show_zebra_routes, aggregate_absent)
    expect_json(
        r1,
        f"show bgp ipv6 unicast {IPV6_AGGREGATE} json",
        {"flags": {"bestPathExists": True}, "paths": [{"aggregated": True}]},
    )

    try:
        set_wait_for_install(enabled=True)
        expect_json(r1, show_zebra_routes, aggregate_absent)
    finally:
        set_wait_for_install(enabled=False)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
