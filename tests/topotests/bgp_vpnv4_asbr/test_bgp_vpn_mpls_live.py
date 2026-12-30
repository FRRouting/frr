#!/usr/bin/env python
# SPDX-License-Identifier: ISC
# Copyright (c) 2026 by NVIDIA Corporation

"""Allocate VPN labels when MPLS switching is enabled after routes arrive."""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, ".."))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

CASES = [
    ("ipv4", "172.31.10.0/24", "10.0.0.2", "10.10.1.2", 100),
    ("ipv6", "fd00:10::/64", "fd00::2", "fd00:1::2", 101),
]


def build_topo(tgen):
    # Resolve loopback peers through one gateway on a single shared link.
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")
    tgen.add_link(r1, r2)


def setup_module(mod):
    # Start dual-stack VPN peers with interface MPLS switching disabled.
    logger.info("Setup: two VPN peers with recursive IPv4 and IPv6 gateways")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr-mpls-live.conf"),
            [
                (TopoRouter.RD_ZEBRA, None),
                (TopoRouter.RD_MGMTD, None),
                (TopoRouter.RD_STATIC, None),
                (TopoRouter.RD_BGP, None),
            ],
        )
    tgen.start_router()


def teardown_module(_mod):
    # Stop only the topology created by this module.
    get_topogen().stop_topology()


def _gateway_state(router, peer):
    # Read the metric and gateway that must survive MPLS policy changes.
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


def _check_route(router, afi, prefix, peer, label):
    # Wait until the existing VPN route and its remote label are present.
    output = router.vtysh_cmd(
        "show bgp {} vpn {} json".format(afi, prefix), isjson=True
    )
    expected = {
        "65002:1": {
            "paths": [
                {"valid": True, "remoteLabels": [label], "nexthops": [{"ip": peer}]}
            ]
        }
    }
    return topotest.json_cmp(output, expected)


def _check_label_mapping(router, gateway, label, present):
    # Check the local-to-remote label mapping in zebra's existing MPLS JSON.
    output = router.vtysh_cmd("show mpls table json", isjson=True)
    expected = {"type": "BGP", "outLabel": label, "nexthop": gateway}
    matches = []
    for entry in output.values():
        if topotest.json_cmp(entry, {"nexthops": [expected]}) is None:
            matches.append(entry)
    if present and len(matches) == 1:
        entry = matches[0]
        expected["interface"] = "r1-eth0"
        if 16 <= entry.get("inLabel", 0) <= 1048575:
            result = topotest.json_cmp(entry, {"nexthops": [expected]})
            if result is None:
                return None
    elif not present and not matches:
        return None
    return "r1: gateway {} remote label {}: expected MPLS mapping present={}; got:\n{}".format(
        gateway, label, present, output
    )


@pytest.mark.parametrize("afi,prefix,peer,gateway,label", CASES, ids=["ipv4", "ipv6"])
def test_enable_mpls_switching_with_existing_vpn_route(
    afi, prefix, peer, gateway, label
):
    # Enable switching after convergence, without changing routes or sessions.
    tgen = get_topogen()
    assert not tgen.routers_have_failure(), tgen.errors
    router = tgen.gears["r1"]

    # Step 1: wait for R1 to learn both VPN routes and their labels from R2.
    logger.info("Step 1: wait for VPN routes with remote labels 100 and 101")
    for route_afi, route_prefix, route_peer, _, route_label in CASES:
        _, result = topotest.run_and_expect(
            lambda: _check_route(
                router, route_afi, route_prefix, route_peer, route_label
            ),
            None,
            count=600,
            wait=0.1,
        )
        assert result is None, result

    # Step 2: save the resolved gateways and confirm no label mappings exist.
    logger.info("Step 2: verify resolved gateways and no local MPLS mappings")
    initial_states = {}
    for _, _, route_peer, route_gateway, route_label in CASES:
        expected_state = (0, route_gateway, "r1-eth0")
        _, state = topotest.run_and_expect(
            lambda: _gateway_state(router, route_peer),
            expected_state,
            count=600,
            wait=0.1,
        )
        assert state == expected_state, "r1: peer {}: expected {}, got {}".format(
            route_peer, expected_state, state
        )
        logger.info(
            "Before enable: peer=%s IGP metric=%s gateway=%s interface=%s",
            route_peer,
            *state
        )
        initial_states[route_peer] = state
        result = _check_label_mapping(router, route_gateway, route_label, False)
        assert result is None, result

    # Step 3: enable switching without changing routes, links or BGP sessions.
    logger.info("Step 3: enable MPLS multi-domain switching on r1-eth0")
    router.vtysh_cmd(
        "configure terminal\ninterface r1-eth0\nmpls bgp l3vpn-multi-domain-switching"
    )

    # Step 4: check local labels map to R2's labels without changing gateways.
    logger.info(
        "Step 4: verify the %s VPN route %s via peer %s gains a local label",
        afi,
        prefix,
        peer,
    )
    _, result = topotest.run_and_expect(
        lambda: _check_label_mapping(router, gateway, label, True),
        None,
        count=600,
        wait=0.1,
    )
    assert result is None, result
    # The interface setting affects both families; wait for both mappings.
    for _, _, route_peer, route_gateway, route_label in CASES:
        _, result = topotest.run_and_expect(
            lambda: _check_label_mapping(router, route_gateway, route_label, True),
            None,
            count=600,
            wait=0.1,
        )
        assert result is None, result
        actual = _gateway_state(router, route_peer)
        assert actual == initial_states[route_peer], (
            "r1: MPLS policy changed peer {} gateway state: expected {}, got {}"
        ).format(route_peer, initial_states[route_peer], actual)
        logger.info(
            "After enable: peer=%s IGP metric=%s gateway=%s interface=%s",
            route_peer,
            *actual
        )
    logger.info(
        "Allocated MPLS mappings on r1:\n%s",
        router.vtysh_cmd("show mpls table json", isjson=True),
    )

    # Step 5: disable switching and verify both label mappings disappear.
    logger.info("Step 5: disable switching and verify MPLS mappings are removed")
    router.vtysh_cmd(
        "configure terminal\ninterface r1-eth0\nno mpls bgp l3vpn-multi-domain-switching"
    )
    for _, _, _, route_gateway, route_label in CASES:
        _, result = topotest.run_and_expect(
            lambda: _check_label_mapping(router, route_gateway, route_label, False),
            None,
            count=600,
            wait=0.1,
        )
        assert result is None, result
