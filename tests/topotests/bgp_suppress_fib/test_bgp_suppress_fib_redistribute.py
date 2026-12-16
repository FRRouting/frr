#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 NVIDIA Corporation

"""Keep redistributed routes advertised after zebra removes a competing BGP route.

Reuse the linear r1--r2--r3 topology: r1 originates a competing path,
r2 redistributes its static route, and r3 observes advertisements.

Each case runs with suppress-fib-pending enabled on r2:

1. Learn a prefix from r1 and install its BGP route in table 100 on r2.
2. Add a static route for the same prefix in r2's main table and redistribute
   it into BGP. The static becomes best, so r2 removes its old BGP installation
   from table 100. Zebra's removal notification must preserve bgpd's installed
   flag for the selected redistributed path in the main table.
3. Reset r3's session and verify that r2 advertises the redistributed static
   again. An unaffected learned prefix confirms advertisements have resumed.
4. Also originate the prefix with a network statement on r2. A redistribution
   route-map gives the static weight 40000, above the network path's 32768.
   Verify that the unselected network path does not suppress the selected
   redistributed path after another session reset.
5. Remove the network statement and verify advertisement after reconnection.

The two parameterized cases cover IPv4 and IPv6. Checks use normal CLI/JSON
state, including bgpd's installed flag and the observer's session counter.
"""

import functools
import os

import pytest

from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]
CWD = os.path.dirname(os.path.realpath(__file__))


def build_topo(tgen):
    # Reuse the existing three-router topology and interface numbering.
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    for name, left, right in (("s1", "r1", "r2"), ("s2", "r2", "r3")):
        switch = tgen.add_switch(name)
        switch.add_link(tgen.gears[left])
        switch.add_link(tgen.gears[right])


def setup_module(mod):
    # Load separate configurations for the redistribution regression.
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, name, "frr-redistribute.conf"))
    tgen.start_router()


def teardown_module(_mod):
    # Release the routers and links owned by this module.
    get_topogen().stop_topology()


def configure(router, commands):
    # Apply one configuration transaction to the named router.
    get_topogen().gears[router].vtysh_cmd("configure terminal\n" + commands)


def expect_json(router, command, expected):
    # Wait for observable daemon state and print the actual answer on failure.
    gear = get_topogen().gears[router]
    check = functools.partial(topotest.router_json_cmp, gear, command, expected)
    _, result = topotest.run_and_expect(check, None)
    actual = gear.vtysh_cmd(command, isjson=True)
    assert result is None, "{}: {} expected {}, got {}: {}".format(
        router, command, expected, actual, result
    )
    return actual


@pytest.fixture
def clean_route_state(afi, prefix):
    # Restore the local route and originator after every parameter case.
    family = "ip" if afi == "ipv4" else "ipv6"
    withdraw_network = (
        f"router bgp 65001\naddress-family {afi} unicast\nno network {prefix}"
    )
    remove_static = f"no {family} route {prefix} Null0"
    withdraw_local_network = (
        f"router bgp 65002\naddress-family {afi} unicast\nno network {prefix}"
    )

    try:
        logger.info("Start %s with no test route on r1 or r2", prefix)
        configure("r1", withdraw_network)
        configure("r2", withdraw_local_network)
        configure("r2", remove_static)
        expect_json("r2", f"show bgp {afi} unicast {prefix} json", {"paths": None})
        yield
    finally:
        logger.info("Remove temporary static %s", prefix)
        configure("r1", withdraw_network)
        configure("r2", withdraw_local_network)
        configure("r2", remove_static)


def reset_observer_session(afi):
    # Reset the observer's session and wait for a new Established connection.
    peer = "10.0.23.2" if afi == "ipv4" else "fd00:23::2"
    command = f"show bgp neighbors {peer} json"
    neighbor = expect_json("r3", command, {peer: {"bgpState": "Established"}})
    connections_before = neighbor[peer]["connectionsEstablished"]
    logger.info(
        "r3: reset peer %s, connectionsEstablished=%s", peer, connections_before
    )
    get_topogen().gears["r3"].vtysh_cmd(f"clear bgp {peer}")

    # Require a new session before checking the routes advertised by r2.
    neighbor = expect_json(
        "r3",
        command,
        {
            peer: {
                "bgpState": "Established",
                "connectionsEstablished": connections_before + 1,
            }
        },
    )
    logger.info(
        "r3: peer %s established, connectionsEstablished=%s",
        peer,
        neighbor[peer]["connectionsEstablished"],
    )


@pytest.mark.parametrize(
    "afi,prefix,control_prefix",
    [
        ("ipv4", "10.10.10.0/24", "10.255.1.0/24"),
        ("ipv6", "fd00:10::/64", "fd00:ffff:1::/64"),
    ],
    ids=["ipv4", "ipv6"],
)
@pytest.mark.usefixtures("clean_route_state")
def test_redistributed_static(afi, prefix, control_prefix):
    # Reevaluate an installed redistributed path after the BGP route is removed.
    tgen = get_topogen()
    for name, router in tgen.routers().items():
        error = router.check_router_running()
        assert not error, f"{name}: {error}"

    family = "ip" if afi == "ipv4" else "ipv6"
    bgp_command = f"show bgp {afi} unicast {prefix} json"
    control_command = f"show bgp {afi} unicast {control_prefix} json"
    main_table_command = f"show {family} route {prefix} json"
    table_100_command = f"show {family} route table 100 {prefix} json"
    learned_advertisement = {"paths": [{"aspath": {"string": "65002 65001"}}]}
    installed_static = {
        prefix: [{"protocol": "static", "selected": True, "installed": True}]
    }
    selected_static = {
        "flags": {"fibInstalled": True, "fibSuppress": True},
        "paths": [{"sourced": True, "bestpath": {"overall": True}}],
    }

    # Install the learned path in a separate table before redistribution.
    logger.info(
        "Advertise %s from r1 and verify its BGP installation in table 100", prefix
    )
    configure("r1", f"router bgp 65001\naddress-family {afi} unicast\nnetwork {prefix}")
    expect_json(
        "r2",
        table_100_command,
        {prefix: [{"protocol": "bgp", "selected": True, "installed": True}]},
    )
    learned_route = expect_json(
        "r2",
        bgp_command,
        {
            "flags": {"fibInstalled": True},
            "paths": [{"aspath": {"string": "65001"}, "bestpath": {"overall": True}}],
        },
    )
    expect_json("r3", bgp_command, learned_advertisement)
    expect_json("r3", control_command, learned_advertisement)
    logger.info(
        "r2 %s before replacement: learned BGP path is best, fibInstalled=%s",
        prefix,
        learned_route["flags"]["fibInstalled"],
    )

    logger.info(
        "Add static %s on r2; the previous BGP installation must be removed", prefix
    )
    configure("r2", f"{family} route {prefix} Null0")
    expect_json("r2", main_table_command, installed_static)
    # The old BGP route's removal must preserve the redistributed path's flag.
    redistributed_route = expect_json("r2", bgp_command, selected_static)
    expect_json("r2", table_100_command, {prefix: None})
    logger.info(
        "r2 %s after replacement: redistributed static is best, fibInstalled=%s",
        prefix,
        redistributed_route["flags"]["fibInstalled"],
    )

    # Verify a new session receives the static while suppression stays enabled.
    logger.info("Reset the observer and verify %s is advertised again", prefix)
    reset_observer_session(afi)
    expect_json("r3", control_command, learned_advertisement)
    expect_json("r3", bgp_command, {"paths": [{"aspath": {"string": "65002"}}]})
    expect_json("r2", bgp_command, selected_static)
    expect_json("r2", main_table_command, installed_static)

    # Keep the redistributed path selected while a local network path coexists.
    logger.info("Originate a local network path for %s on r2", prefix)
    configure("r2", f"router bgp 65002\naddress-family {afi} unicast\nnetwork {prefix}")
    expect_json(
        "r2",
        bgp_command,
        {
            "pathCount": 3,
            "flags": {"fibSuppress": True},
            "paths": [
                {
                    "sourced": True,
                    "origin": "incomplete",
                    "weight": 40000,
                    "bestpath": {"overall": True},
                },
                {
                    "sourced": True,
                    "origin": "IGP",
                    "weight": 32768,
                    "bestpath": None,
                },
            ],
        },
    )
    logger.info(
        "r2 %s: redistributed static selected at weight 40000; network path unselected at weight 32768",
        prefix,
    )
    reset_observer_session(afi)
    expect_json("r3", control_command, learned_advertisement)
    expect_json("r3", bgp_command, {"paths": [{"aspath": {"string": "65002"}}]})
    expect_json("r2", main_table_command, installed_static)

    # Removing the unselected network path must preserve the static advertisement.
    logger.info("Remove the local network path for %s and verify recovery", prefix)
    configure(
        "r2", f"router bgp 65002\naddress-family {afi} unicast\nno network {prefix}"
    )
    expect_json("r2", bgp_command, {"pathCount": 2, **selected_static})
    reset_observer_session(afi)
    expect_json("r3", control_command, learned_advertisement)
    expect_json("r3", bgp_command, {"paths": [{"aspath": {"string": "65002"}}]})
    expect_json("r2", main_table_command, installed_static)
