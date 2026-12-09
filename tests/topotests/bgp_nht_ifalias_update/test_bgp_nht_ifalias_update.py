#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bgp_nht_ifalias_update.py
#
# Copyright (c) 2026 by NVIDIA Corporation
#

"""Exercise recursive BGP gateway nexthops across interface updates.

Two eBGP loopback peers advertise the same prefix over equal-cost OSPF paths.
Alias changes preserve both paths; link flaps withdraw and restore one path.
"""

import ipaddress
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.common_config import (
    get_interface_alias,
    set_interface_alias,
    shutdown_bringup_interface_in_kernel,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.ospfd, pytest.mark.staticd]

PREFIX = "10.100.0.0/24"
PEERS = {
    "10.0.0.2": ("10.10.1.2", "r1-eth0"),
    "10.0.0.3": ("10.10.2.2", "r1-eth1"),
}
EXPECTED_NEXTHOPS = sorted(PEERS.values())
IFACE = "r1-eth0"
ALIAS = "alias-trigger"


def build_topo(tgen):
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)

    for switch_name, left, right in (
        ("s1", "r1", "r2"),
        ("s2", "r1", "r3"),
    ):
        switch = tgen.add_switch(switch_name)
        switch.add_link(tgen.gears[left])
        switch.add_link(tgen.gears[right])


def setup_module(mod):
    # Create the two independent OSPF paths required to exercise BGP ECMP.
    logger.info("Setup: create three routers with two independent OSPF paths")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # Load loopback peering and equal-cost route advertisements.
    logger.info("Setup: load router configurations for recursive BGP nexthops")
    for router in tgen.routers().values():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(router.name)),
            [
                (TopoRouter.RD_ZEBRA, None),
                (TopoRouter.RD_MGMTD, None),
                (TopoRouter.RD_STATIC, None),
                (TopoRouter.RD_OSPF, None),
                (TopoRouter.RD_BGP, None),
            ],
        )

    # Start the routing daemons before waiting for convergence in each case.
    logger.info("Setup: start routing daemons")
    tgen.start_router()


def teardown_module(mod):
    # Stop this test topology; the enclosing container remains running.
    logger.info("Cleanup: stop test router topology")
    get_topogen().stop_topology()


def _nexthop_state(router, peer):
    """Return the cached metric, gateway and interface for a BGP nexthop."""
    output = router.vtysh_cmd(
        "show bgp nexthop {} detail json".format(peer), isjson=True
    )
    family = "ipv6" if ":" in peer else "ipv4"
    cache = output.get(family, {}).get(peer, {})
    nexthops = cache.get("nexthops", [])
    if not cache.get("valid") or len(nexthops) != 1:
        return None
    nexthop = nexthops[0]
    if "ip" not in nexthop or "interfaceName" not in nexthop:
        return None
    return cache.get("igpMetric"), nexthop["ip"], nexthop["interfaceName"]


def _ecmp_nexthops(router):
    """Return installed gateway/interface pairs for the BGP route."""
    output = router.vtysh_cmd("show ip route {} json".format(PREFIX), isjson=True)
    return [
        (nexthop["ip"], nexthop["interfaceName"])
        for route in output.get(PREFIX, [])
        if route.get("protocol") == "bgp"
        for nexthop in route.get("nexthops", [])
        if nexthop.get("fib")
        and "ip" in nexthop
        and "interfaceName" in nexthop
    ]


def _initial_state(router):
    """Wait for both loopback nexthops and the two-way ECMP route."""
    for peer, (gateway, iface) in PEERS.items():
        state = _nexthop_state(router, peer)
        if state is None:
            return "No gateway nexthop state for {}: {}".format(
                peer, router.vtysh_cmd("show bgp nexthop {} detail".format(peer))
            )
        if state[0] != 10 or state[1:] != (gateway, iface):
            return "Unexpected nexthop state for {}: {}".format(peer, state)

    nexthops = _ecmp_nexthops(router)
    if sorted(nexthops) != EXPECTED_NEXTHOPS:
        return "Expected two installed gateway nexthops {}, got {}".format(
            EXPECTED_NEXTHOPS, nexthops
        )
    return None


def _collect_failure_output(router, message=None):
    """Collect the text output used by assertions when a check fails."""
    commands = ["show bgp nexthop {} detail".format(peer) for peer in PEERS]
    commands += ["show ip route {}".format(PREFIX), "show ip route ospf"]
    output = [] if message is None else [message]
    for command in commands:
        output.append(f"{command}:")
        output.append(router.vtysh_cmd(command))
    output.append("Interfaces:")
    output.append(router.vtysh_cmd("show interface"))
    return "\n".join(output)


def _describe_nexthop(state):
    if state is None:
        return (
            "no complete gateway entry (IGP metric or gateway/interface pair missing)"
        )
    metric, gateway, iface = state
    return "IGP metric={}, gateway={}, outgoing interface={}".format(
        metric, gateway, iface
    )


def _log_state(router, message):
    for peer in PEERS:
        logger.info(
            "%s on %s: peer %s: %s",
            message,
            router.name,
            peer,
            _describe_nexthop(_nexthop_state(router, peer)),
        )
    logger.info(
        "%s on %s: installed paths=%s", message, router.name, _ecmp_nexthops(router)
    )


def _wait_for(router, check, message):
    _, result = topotest.run_and_expect(check, None, count=600, wait=0.1)
    assert result is None, _collect_failure_output(router, f"{message}: {result}")


def _router():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    # Establish a known starting state for each independent case.
    logger.info("Verify initial convergence: two resolved gateways and two ECMP paths")
    _wait_for(
        router, lambda: _initial_state(router), "Initial OSPF/BGP/ECMP convergence"
    )
    return router


def _gateway_state_error(router, before, trigger):
    """Describe any change to the recursive gateway caches or installed paths."""
    for peer, expected in before.items():
        actual = _nexthop_state(router, peer)
        if actual != expected:
            return "\n".join(
                [
                    f"{router.name}: {trigger} on {IFACE} changed recursive nexthop {peer}.",
                    f"Expected cached gateway: {_describe_nexthop(expected)}.",
                    f"Received: {_describe_nexthop(actual)}.",
                ]
            )
    nexthops = sorted(_ecmp_nexthops(router))
    if nexthops != EXPECTED_NEXTHOPS:
        return "Expected installed paths {}; received {}".format(
            EXPECTED_NEXTHOPS, nexthops
        )
    return None


def _expect_gateway_stability(router, before, trigger):
    success, result = topotest.run_and_expect_stable(
        lambda: _gateway_state_error(router, before, trigger),
        None,
        duration=10,
        wait=0.1,
    )
    assert success, _collect_failure_output(router, result)


def _unnumbered_peer(router):
    output = router.vtysh_cmd("show bgp neighbors {} json".format(IFACE), isjson=True)
    return output.get(IFACE, {})


def test_alias_change_preserves_gateway_nexthops():
    """An alias-only update must preserve cached gateways, metrics and ECMP."""
    r1 = _router()
    # Save the original cache and alias so the trigger can be undone.
    before = {peer: _nexthop_state(r1, peer) for peer in PEERS}
    original_alias = get_interface_alias(r1, IFACE)
    _log_state(r1, "Before alias update")
    try:
        # Trigger an interface update without changing connectivity.
        logger.info("Trigger: set %s alias to %s", IFACE, ALIAS)
        set_interface_alias(r1, IFACE, ALIAS)

        def zebra_saw_alias():
            output = r1.vtysh_cmd("show interface {}".format(IFACE))
            return None if "Description: {}".format(ALIAS) in output else output

        # Confirm zebra has observed the trigger before checking cache stability.
        logger.info("Verify: zebra reports the new interface alias")
        _wait_for(r1, zebra_saw_alias, "zebra did not process the alias update")
        # Observe every sample for ten seconds rather than accepting the first
        # unchanged sample. This integration check does not establish callback
        # ordering between bgpd interface events and zebra NHT notifications.
        logger.info("Verify: gateways, metrics and ECMP stay unchanged for 10 seconds")

        _expect_gateway_stability(r1, before, "alias update")
        _log_state(r1, "After alias observation window")
    finally:
        # Restore the alias even if an invariant failed.
        logger.info("Cleanup: restore %s alias to %r", IFACE, original_alias)
        set_interface_alias(r1, IFACE, original_alias)


def _unnumbered_established(router, after=0):
    peer = _unnumbered_peer(router)
    try:
        remote = ipaddress.ip_address(peer.get("hostForeign", "").split("%")[0])
        link_local = remote.version == 6 and remote.is_link_local
    except ValueError:
        link_local = False
    if (
        peer.get("bgpState") == "Established"
        and link_local
        and peer.get("connectionsEstablished", 0) > after
    ):
        return None
    return "Expected established IPv6 link-local peer with connection count > {}; received {}".format(
        after, json.dumps(peer)
    )


def _refresh_gateway_resolution(router):
    """Start the clear check with a known gateway, independently of startup."""
    # Connecting this peer is also a possible trigger. Refresh zebra's
    # resolution first to isolate the subsequent operator clear from startup.
    logger.info("After unnumbered connect, before resolution refresh:")
    logger.info("%s", router.vtysh_cmd("show bgp nexthop detail"))
    logger.info(
        "Setup: refresh OSPF resolution on %s with cost 11, then restore 10", IFACE
    )
    try:
        router.vtysh_cmd(
            f"""
            configure terminal
            interface {IFACE}
             ip ospf cost 11
            end
            """,
            raises=True,
        )

        def refreshed():
            state = _nexthop_state(router, "10.0.0.2")
            expected = (11,) + PEERS["10.0.0.2"]
            return (
                None
                if state == expected
                else "Expected {}; received {}".format(
                    _describe_nexthop(expected), _describe_nexthop(state)
                )
            )

        _wait_for(
            router, refreshed, "Zebra did not refresh the gateway and OSPF metric"
        )
    finally:
        # Keep subsequent tests independent even if refresh verification fails.
        logger.info("Cleanup: restore %s OSPF cost to 10", IFACE)
        router.vtysh_cmd(
            f"""
            configure terminal
            interface {IFACE}
             ip ospf cost 10
            end
            """,
            raises=True,
        )
    _wait_for(
        router,
        lambda: _initial_state(router),
        "Restoring gateways and ECMP before clear",
    )


@pytest.fixture
def unnumbered_link_peer():
    r1 = _router()
    # Keep this extra session inactive during the independent alias case.
    logger.info("Setup: enable the IPv6-only unnumbered peer on %s", IFACE)
    r1.vtysh_cmd(
        f"""
        configure terminal
        router bgp 65001
         no neighbor {IFACE} shutdown
        end
        """,
        raises=True,
    )
    try:
        logger.info("Verify: IPv6 link-local peer on %s is established", IFACE)
        _wait_for(r1, lambda: _unnumbered_established(r1), "Initial unnumbered session")
        _refresh_gateway_resolution(r1)
        yield r1
    finally:
        # Restore the original topology before the gateway link-flap controls.
        logger.info("Cleanup: shut down the auxiliary peer on %s", IFACE)
        r1.vtysh_cmd(
            f"""
            configure terminal
            router bgp 65001
             neighbor {IFACE} shutdown
            end
            """,
            raises=True,
        )


def test_unnumbered_clear_preserves_gateway_nexthops(unnumbered_link_peer):
    """Clearing the port's unnumbered peer must preserve recursive gateways."""
    r1 = unnumbered_link_peer

    # Snapshot healthy gateways after startup and before the operator clear.
    peer = _unnumbered_peer(r1)
    connections = peer["connectionsEstablished"]
    before = {address: _nexthop_state(r1, address) for address in PEERS}
    logger.info(
        "Before clear: remote=%s, connectionsEstablished=%s",
        peer["hostForeign"],
        connections,
    )
    _log_state(r1, "Before unnumbered neighbor clear")
    logger.info("Before clear: nexthop cache:")
    logger.info("%s", r1.vtysh_cmd("show bgp nexthop detail"))

    # Clear this interface peer while leaving both loopback sessions configured.
    logger.info("Trigger: clear bgp %s", IFACE)
    output = r1.vtysh_cmd("clear bgp {}".format(IFACE), raises=True)
    assert "%" not in output, output

    # Fail immediately if a cache changes while the cleared peer reconnects.
    logger.info("Verify: gateways remain intact while the unnumbered peer restarts")

    def reestablished():
        error = _gateway_state_error(r1, before, "unnumbered neighbor clear")
        assert error is None, _collect_failure_output(r1, error)
        return _unnumbered_established(r1, after=connections)

    _wait_for(r1, reestablished, "Unnumbered peer did not reestablish after clear")
    logger.info(
        "After clear: %s connectionsEstablished=%s",
        IFACE,
        _unnumbered_peer(r1)["connectionsEstablished"],
    )

    # Observe the full window after proof that the clear completed.
    logger.info(
        "Verify: gateway addresses, metrics and ECMP stay unchanged for 10 seconds"
    )
    _expect_gateway_stability(r1, before, "unnumbered neighbor clear")
    _log_state(r1, "After unnumbered neighbor clear")


@pytest.mark.parametrize("peer", PEERS, ids=["gateway-r2", "gateway-r3"])
def test_gateway_link_down_up(peer):
    """Withdraw a failed recursive gateway and restore its original metric/ECMP."""
    r1 = _router()
    iface = PEERS[peer][1]
    survivor = next(address for address in PEERS if address != peer)
    # Save both gateways to check failure isolation and exact recovery.
    before = {address: _nexthop_state(r1, address) for address in PEERS}
    _log_state(r1, "Before {} down".format(iface))
    try:
        # Remove one OSPF path while leaving the other gateway reachable.
        logger.info("Trigger: bring %s down for peer %s", iface, peer)
        shutdown_bringup_interface_in_kernel(
            get_topogen(), r1.name, iface, False, check=True
        )

        def withdrawn():
            if _nexthop_state(r1, peer) is not None:
                return "Failed gateway is still cached"
            if _nexthop_state(r1, survivor) != before[survivor]:
                return "Unaffected gateway or metric changed"
            nexthops = _ecmp_nexthops(r1)
            return None if nexthops == [PEERS[survivor]] else nexthops

        # Check both withdrawal and preservation of the independent path.
        logger.info(
            "Verify: %s withdraws; %s retains its gateway and metric", peer, survivor
        )
        _wait_for(r1, withdrawn, "Failed path was not withdrawn independently")
        _log_state(r1, "After {} withdrawal".format(iface))
    finally:
        # Restore connectivity even when a withdrawal assertion fails.
        logger.info("Cleanup: bring %s back up", iface)
        shutdown_bringup_interface_in_kernel(
            get_topogen(), r1.name, iface, True, check=True
        )

    # Zebra must resolve the restored gateway before full ECMP can return.
    logger.info("Verify recovery: both gateways, original metrics and two ECMP paths")
    _wait_for(r1, lambda: _initial_state(r1), "Gateway/ECMP recovery after link up")
    _log_state(r1, "After {} recovery".format(iface))
    after = {address: _nexthop_state(r1, address) for address in PEERS}
    assert after == before, _collect_failure_output(
        r1, f"Nexthop state did not recover: {after} != {before}"
    )


if __name__ == "__main__":
    sys.exit(pytest.main([__file__]))
