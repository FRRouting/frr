#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2025 by Carmine Scarpitta
#
r"""
Test BGP Link-State (RFC 9552) functionality:
- BGP-LS capability negotiation
- Producer mode: Export IGP topology to BGP-LS
- Consumer mode: Build TED from BGP-LS routes

Topology:

              +-----+
              | rr  | (Consumer)
              +-----+
                 |
                 | BGP-LS
                 |
    +-----+  +-----+  +-----+
    | r1  |--| r2  |--| r3  |
    +-----+  +-----+  +-----+
       \    (Producer)   /
        \               /
         \    ISIS     /
          \           /
           \         /
            \       /
             +-----+
             | r4  |
             +-----+

- r1, r2, r3, r4: Run ISIS L2 IGP
- r2: BGP-LS Producer (collects ISIS topology and exports via BGP-LS)
- rr: BGP-LS Consumer (receives BGP-LS routes and builds TED)
"""

import functools
import json
import os
import sys
import time

import pytest

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

# Required to instantiate the topology builder class.
pytestmark = [pytest.mark.bgpd, pytest.mark.isisd]


#
# Helper functions for BGP-LS validation
#


def extract_bgp_ls_routes(json_data):
    """
    Extract routes from BGP-LS JSON output.

    The actual output has format: {"routes": {"[key]": [{"nlri": {...}, ...}]}}

    Args:
        json_data: Parsed JSON dictionary from show bgp link-state command

    Returns:
        Array of route objects with nlri and path attributes
    """
    routes_array = []

    if isinstance(json_data, dict) and "routes" in json_data:
        routes_dict = json_data["routes"]
        for nlri_key, paths_list in routes_dict.items():
            if paths_list and isinstance(paths_list, list):
                for path in paths_list:
                    routes_array.append(path)
    elif isinstance(json_data, list):
        routes_array = json_data

    return routes_array


def get_bgp_ls_route_keys(router):
    output = router.vtysh_cmd("show bgp link-state link-state json")
    return sorted(json.loads(output).get("routes", {}).keys())


def check_bgp_ls_prefix(router, prefix, protocol_id=None, should_exist=True):
    """
    Check if a prefix exists in BGP-LS NLRI

    Args:
        router: Router instance
        prefix: IP prefix to check (e.g., "192.168.100.0/24")
        protocol_id: Optional protocol ID filter (e.g., 5 for static)
        should_exist: True to verify presence, False to verify absence

    Returns:
        None if check passes, error message otherwise
    """
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)
    data = extract_bgp_ls_routes(json_data)

    for entry in data:
        nlri = entry.get("nlri", {})
        # Filter for prefix NLRI types (ipv4Prefix or ipv6Prefix)
        nlri_type = nlri.get("nlriType")
        if nlri_type not in ["ipv4Prefix", "ipv6Prefix"]:
            continue

        if nlri.get("prefixDescriptors", {}).get("ipReachabilityInformation") == prefix:
            if protocol_id is not None and nlri.get("protocolId") != protocol_id:
                continue
            # Found the prefix
            if should_exist:
                return None
            else:
                return f"Prefix {prefix} still present in BGP-LS"

    # Prefix not found
    if should_exist:
        return f"Prefix {prefix} not found in BGP-LS"
    else:
        return None


def check_bgp_ls_link(router, local_id, remote_id, should_exist=True):
    """
    Check if a link exists in BGP-LS NLRI

    Args:
        router: Router instance
        local_id: Local node IGP Router ID (e.g., "0000.0000.0002.00")
        remote_id: Remote node IGP Router ID (e.g., "0000.0000.0001.00")
        should_exist: True to verify presence, False to verify absence

    Returns:
        None if check passes, error message otherwise
    """
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)
    data = extract_bgp_ls_routes(json_data)

    for entry in data:
        nlri = entry.get("nlri", {})
        # Filter for link NLRI type
        if nlri.get("nlriType") != "link":
            continue

        nlri_local_id = nlri.get("localNodeDescriptors", {}).get("igpRouterId")
        nlri_remote_id = nlri.get("remoteNodeDescriptors", {}).get("igpRouterId")
        if nlri_local_id == local_id and nlri_remote_id == remote_id:
            # Found the link
            if should_exist:
                return None
            else:
                return f"Link {local_id}->{remote_id} still present in BGP-LS"

    # Link not found
    if should_exist:
        return f"Link {local_id}->{remote_id} not found in BGP-LS"
    else:
        return None


def check_bgp_ls_link_attrs(router, expected_attrs):
    """Check selected attributes on links originating at r2."""
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)
    data = extract_bgp_ls_routes(json_data)
    observed = {remote_id: [] for remote_id in expected_attrs}

    for entry in data:
        nlri = entry.get("nlri", {})
        if nlri.get("nlriType") != "link":
            continue

        local_id = nlri.get("localNodeDescriptors", {}).get("igpRouterId")
        remote_id = nlri.get("remoteNodeDescriptors", {}).get("igpRouterId")
        if local_id != "0000.0000.0002.00" or remote_id not in expected_attrs:
            continue

        link_attrs = entry.get("linkStateAttrs", {})
        observed[remote_id].append(link_attrs)

    for remote_id, attrs in expected_attrs.items():
        if not observed[remote_id]:
            return f"Link from r2 to {remote_id} was not found"
        for link_attrs in observed[remote_id]:
            for name, value in attrs.items():
                if link_attrs.get(name) != value:
                    return (
                        f"Link from r2 to {remote_id} has {name}="
                        f"{link_attrs.get(name)!r}, expected {value!r}"
                    )

    return None


def check_bgp_ls_node(router, node_id, should_exist=True):
    """
    Check if a node exists in BGP-LS NLRI

    Args:
        router: Router instance
        node_id: Node IGP Router ID (e.g., "0000.0000.0001.00")
        should_exist: True to verify presence, False to verify absence

    Returns:
        None if check passes, error message otherwise
    """
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)
    data = extract_bgp_ls_routes(json_data)

    for entry in data:
        nlri = entry.get("nlri", {})
        # Filter for node NLRI type
        if nlri.get("nlriType") != "node":
            continue

        nlri_node_id = nlri.get("localNodeDescriptors", {}).get("igpRouterId")
        if nlri_node_id == node_id:
            # Found the node
            if should_exist:
                return None
            else:
                return f"Node {node_id} still present in BGP-LS"

    # Node not found
    if should_exist:
        return f"Node {node_id} not found in BGP-LS"
    else:
        return None


def get_bgp_ls_count(router):
    """
    Get the count of BGP-LS NLRIs

    Args:
        router: Router instance

    Returns:
        Count of BGP-LS routes
    """
    output = router.vtysh_cmd("show bgp link-state link-state json")
    json_data = json.loads(output)
    data = extract_bgp_ls_routes(json_data)
    return len(data)


def check_bgp_ls_empty(router):
    """
    Check that the BGP-LS routing table is empty.

    Args:
        router: Router instance

    Returns:
        None if table is empty, error message otherwise
    """
    count = get_bgp_ls_count(router)
    if count > 0:
        return f"BGP-LS table not empty: {count} route(s) still present"
    return None


def build_topo(tgen):
    """Build the test topology"""

    # Create routers
    for routern in [1, 2, 3, 4]:
        tgen.add_router("r{}".format(routern))
    tgen.add_router("rr")

    # Create switches
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["rr"])

    # r4 connections
    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r4"])

    switch = tgen.add_switch("s5")
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["r4"])


def setup_module(mod):
    """Setup module for the tests"""
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    # Initialize all routers
    for router in router_list.values():
        router.load_frr_config()

    # Start routers
    tgen.start_router()


def teardown_module(mod):
    """Teardown the pytest environment"""
    tgen = get_topogen()
    tgen.stop_topology()


def test_isis_convergence():
    """Test ISIS convergence"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking ISIS convergence")

    for rname in ["r1", "r2", "r3", "r4"]:
        router = tgen.gears[rname]

        # Check ISIS adjacencies
        reffile = os.path.join(CWD, "{}/isis_adj.json".format(rname))
        expected = json.loads(open(reffile).read())

        test_func = functools.partial(
            topotest.router_json_cmp,
            router,
            "show isis neighbor json",
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assertmsg = '"{}" JSON output mismatches'.format(rname)
        assert result is None, assertmsg


def test_bgp_convergence():
    """Test BGP convergence between r2 (producer) and rr (consumer)"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP convergence")

    # Check BGP neighbor status on r2 (producer)
    router = tgen.gears["r2"]
    reffile = os.path.join(CWD, "r2/bgp_neighbor.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp neighbor json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, '"r2" BGP neighbor not established'

    # Check BGP neighbor status on rr (consumer)
    router = tgen.gears["rr"]
    reffile = os.path.join(CWD, "rr/bgp_neighbor.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp neighbor json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, '"rr" BGP neighbor not established'


def test_bgp_ls_capability():
    """Test BGP-LS capability negotiation"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS capability negotiation")

    # Check r2 advertised and received BGP-LS capability
    router = tgen.gears["r2"]
    reffile = os.path.join(CWD, "r2/bgp_capability.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp neighbor 10.0.3.4 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS capability not negotiated'

    # Check rr advertised and received BGP-LS capability
    router = tgen.gears["rr"]
    reffile = os.path.join(CWD, "rr/bgp_capability.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp neighbor 10.0.3.2 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" BGP-LS capability not negotiated'


def test_bgp_ls_routes_producer():
    """Test BGP-LS routes on producer (r2)"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS routes on producer")

    router = tgen.gears["r2"]

    # Check BGP-LS routes are originated
    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = '"r2" BGP-LS routes not originated correctly'
    assert result is None, assertmsg


def test_bgp_ls_routes_consumer():
    """Test BGP-LS routes on consumer (rr)"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS routes on consumer")

    router = tgen.gears["rr"]

    # Check BGP-LS routes are received
    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = '"rr" BGP-LS routes not received correctly'
    assert result is None, assertmsg


def test_bgp_ls_attributes_consumer():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS prefix attributes on consumer")

    router = tgen.gears["rr"]

    # Check BGP-LS attributes are received for prefix
    reffile = os.path.join(CWD, "rr/bgp_ls_prefix4.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp link-state link-state [T][L2][I0x0][N[s0000.0000.0004.00]][P[p4.4.4.4/32]] json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = '"rr" BGP-LS prefix attributes not received correctly'
    assert result is None, assertmsg

    # Check BGP-LS attributes are received for node
    reffile = os.path.join(CWD, "rr/bgp_ls_attrs_node4.json")
    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp link-state link-state [V][L2][I0x0][N[s0000.0000.0004.00]] json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assertmsg = '"rr" BGP-LS node attributes not received correctly'
    assert result is None, assertmsg


def test_bgp_ls_static_route_add():
    """Test adding a static route and verifying BGP-LS update"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Adding static route on r1 and checking BGP-LS update")

    r2 = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    # Get initial route count
    initial_count_r2 = get_bgp_ls_count(r2)
    initial_count_rr = get_bgp_ls_count(consumer)

    router = tgen.gears["r1"]

    # Add static route on r1
    router.vtysh_cmd("configure terminal\nip route 192.168.100.0/24 Null0")

    # Wait for ISIS to propagate to r2, then BGP-LS to advertise the new prefix (protocol ID 2 = ISIS)
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "192.168.100.0/24", protocol_id=2, should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS static route not advertised'

    # Verify route count increased by 1
    new_count_r2 = get_bgp_ls_count(r2)
    assert (
        new_count_r2 == initial_count_r2 + 1
    ), f'"r2" route count should be {initial_count_r2 + 1}, got {new_count_r2}'

    # Verify consumer rr received the update
    test_func = functools.partial(
        check_bgp_ls_prefix,
        consumer,
        "192.168.100.0/24",
        protocol_id=2,
        should_exist=True,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS static route update'

    # Verify route count increased by 1
    new_count_rr = get_bgp_ls_count(consumer)
    assert (
        new_count_rr == initial_count_rr + 1
    ), f'"rr" route count should be {initial_count_rr + 1}, got {new_count_rr}'


def test_bgp_ls_static_route_remove():
    """Test removing static route and verifying BGP-LS withdrawal"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Removing static route on r1 and checking BGP-LS withdrawal")

    r2 = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    # Get current route count (should have the static route from previous test)
    initial_count_r2 = get_bgp_ls_count(r2)
    initial_count_rr = get_bgp_ls_count(consumer)

    router = tgen.gears["r1"]

    # Remove static route from r1
    router.vtysh_cmd("configure terminal\nno ip route 192.168.100.0/24 Null0")

    # Wait for ISIS to propagate to r2, then BGP-LS to withdraw the prefix
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "192.168.100.0/24", protocol_id=2, should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS static route not withdrawn'

    # Verify route count decreased by 1
    new_count_r2 = get_bgp_ls_count(r2)
    assert (
        new_count_r2 == initial_count_r2 - 1
    ), f'"r2" route count should be {initial_count_r2 - 1}, got {new_count_r2}'

    # Verify consumer rr received the withdrawal
    test_func = functools.partial(
        check_bgp_ls_prefix,
        consumer,
        "192.168.100.0/24",
        protocol_id=2,
        should_exist=False,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS static route withdrawal'

    # Verify route count decreased by 1
    new_count_rr = get_bgp_ls_count(consumer)
    assert (
        new_count_rr == initial_count_rr - 1
    ), f'"rr" route count should be {initial_count_rr - 1}, got {new_count_rr}'

    # Verify r2 routes match original reference file
    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        r2,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), '"r2" BGP-LS routes do not match expected after route removal'

    # Verify rr routes match original reference file
    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        consumer,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), '"rr" BGP-LS routes do not match expected after route removal'


def test_bgp_ls_interface_address_add():
    """Test adding interface address and verifying BGP-LS update"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Adding interface address on r1 and checking BGP-LS update")

    r2 = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    # Get initial route count
    initial_count_r2 = get_bgp_ls_count(r2)
    initial_count_rr = get_bgp_ls_count(consumer)

    router = tgen.gears["r1"]

    # Add secondary IP address to loopback on r1
    router.vtysh_cmd("configure terminal\ninterface lo\nip address 1.1.1.11/32")

    # Wait for ISIS to propagate to r2, then BGP-LS to advertise the new prefix
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "1.1.1.11/32", should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS secondary address not advertised'

    # Verify route count increased by 1
    new_count_r2 = get_bgp_ls_count(r2)
    assert (
        new_count_r2 == initial_count_r2 + 1
    ), f'"r2" route count should be {initial_count_r2 + 1}, got {new_count_r2}'

    # Verify consumer rr received the update
    test_func = functools.partial(
        check_bgp_ls_prefix, consumer, "1.1.1.11/32", should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS secondary address update'

    # Verify route count increased by 1
    new_count_rr = get_bgp_ls_count(consumer)
    assert (
        new_count_rr == initial_count_rr + 1
    ), f'"rr" route count should be {initial_count_rr + 1}, got {new_count_rr}'


def test_bgp_ls_interface_address_remove():
    """Test removing interface address and verifying BGP-LS withdrawal"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Removing interface address on r1 and checking BGP-LS withdrawal")

    r2 = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    # Get current route count
    initial_count_r2 = get_bgp_ls_count(r2)
    initial_count_rr = get_bgp_ls_count(consumer)

    router = tgen.gears["r1"]

    # Remove secondary IP address from r1
    router.vtysh_cmd("configure terminal\ninterface lo\nno ip address 1.1.1.11/32")

    # Wait for ISIS to propagate to r2, then BGP-LS to withdraw the prefix
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "1.1.1.11/32", should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS secondary address not withdrawn'

    # Verify route count decreased by 1
    new_count_r2 = get_bgp_ls_count(r2)
    assert (
        new_count_r2 == initial_count_r2 - 1
    ), f'"r2" route count should be {initial_count_r2 - 1}, got {new_count_r2}'

    # Verify consumer rr received the withdrawal
    test_func = functools.partial(
        check_bgp_ls_prefix, consumer, "1.1.1.11/32", should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS secondary address withdrawal'

    # Verify route count decreased by 1
    new_count_rr = get_bgp_ls_count(consumer)
    assert (
        new_count_rr == initial_count_rr - 1
    ), f'"rr" route count should be {initial_count_rr - 1}, got {new_count_rr}'

    # Verify routes match original reference files
    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        r2,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS routes do not match expected'

    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        consumer,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" BGP-LS routes do not match expected'


def test_bgp_ls_ipv6_address_add():
    """Test adding IPv6 interface address and verifying BGP-LS update"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Adding IPv6 interface address on r1 and checking BGP-LS update")

    router = tgen.gears["r1"]

    # Add secondary IPv6 address to loopback on r1
    router.vtysh_cmd("configure terminal\ninterface lo\nipv6 address fc00:0:1::11/128")

    # Wait for ISIS to propagate to r2, then BGP-LS to advertise the new prefix
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "fc00:0:1::11/128", should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS IPv6 secondary address not advertised'

    # Verify consumer rr received the update
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_prefix, consumer, "fc00:0:1::11/128", should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS IPv6 secondary address update'


def test_bgp_ls_ipv6_address_remove():
    """Test removing IPv6 interface address and verifying BGP-LS withdrawal"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Removing IPv6 interface address on r1 and checking BGP-LS withdrawal")

    router = tgen.gears["r1"]

    # Remove secondary IPv6 address from r1
    router.vtysh_cmd(
        "configure terminal\ninterface lo\nno ipv6 address fc00:0:1::11/128"
    )

    # Wait for ISIS to propagate to r2, then BGP-LS to withdraw the prefix
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "fc00:0:1::11/128", should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS IPv6 secondary address not withdrawn'

    # Verify consumer rr received the withdrawal
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_prefix, consumer, "fc00:0:1::11/128", should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), '"rr" did not receive BGP-LS IPv6 secondary address withdrawal'


def test_bgp_ls_ipv6_static_route_add():
    """Test adding a static IPv6 route and verifying BGP-LS update"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Adding static IPv6 route on r1 and checking BGP-LS update")

    router = tgen.gears["r1"]

    # Add static IPv6 route on r1
    router.vtysh_cmd("configure terminal\nipv6 route fc00:100::/64 Null0")

    # Wait for ISIS to propagate to r2, then BGP-LS to advertise the new prefix (protocol ID 2 = ISIS)
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "fc00:100::/64", protocol_id=2, should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS static IPv6 route not advertised'

    # Verify consumer rr received the update
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_prefix, consumer, "fc00:100::/64", protocol_id=2, should_exist=True
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS static IPv6 route update'


def test_bgp_ls_ipv6_static_route_remove():
    """Test removing static IPv6 route and verifying BGP-LS withdrawal"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Removing static IPv6 route on r1 and checking BGP-LS withdrawal")

    router = tgen.gears["r1"]

    # Remove static IPv6 route from r1
    router.vtysh_cmd("configure terminal\nno ipv6 route fc00:100::/64 Null0")

    # Wait for ISIS to propagate to r2, then BGP-LS to withdraw the prefix
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_prefix, r2, "fc00:100::/64", protocol_id=2, should_exist=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS static IPv6 route not withdrawn'

    # Verify consumer rr received the withdrawal
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_prefix,
        consumer,
        "fc00:100::/64",
        protocol_id=2,
        should_exist=False,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS static IPv6 route withdrawal'


def test_bgp_ls_r4_link_shutdown():
    """Test shutting down r4 link and verifying BGP-LS updates"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Shutting down link r4-eth0 (to r1) and checking BGP-LS update")

    router = tgen.gears["r4"]

    # Shutdown interface r4-eth0 (link to r1)
    router.vtysh_cmd("configure terminal\ninterface r4-eth0\nshutdown")

    # Wait for ISIS to detect the link down and propagate to r2, then BGP-LS to withdraw link NLRI
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_link,
        r2,
        "0000.0000.0004.00",
        "0000.0000.0001.00",
        should_exist=False,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS r4 link down not reflected'

    # Verify consumer rr received the update
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_link,
        consumer,
        "0000.0000.0004.00",
        "0000.0000.0001.00",
        should_exist=False,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS r4 link down update'


def test_bgp_ls_r4_link_no_shutdown():
    """Test bringing up r4 link and verifying BGP-LS updates"""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Bringing up link r4-eth0 and checking BGP-LS update")

    router = tgen.gears["r4"]

    # Bring up interface r4-eth0
    router.vtysh_cmd("configure terminal\ninterface r4-eth0\nno shutdown")

    # Wait for ISIS adjacency to re-establish and propagate to r2, then BGP-LS to advertise link NLRI
    r2 = tgen.gears["r2"]
    test_func = functools.partial(
        check_bgp_ls_link,
        r2,
        "0000.0000.0004.00",
        "0000.0000.0001.00",
        should_exist=True,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS r4 link up not reflected'

    # Verify consumer rr received the update
    consumer = tgen.gears["rr"]
    test_func = functools.partial(
        check_bgp_ls_link,
        consumer,
        "0000.0000.0004.00",
        "0000.0000.0001.00",
        should_exist=True,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" did not receive BGP-LS r4 link up update'


def test_bgp_ls_peer_deactivate():
    """
    Test that deactivating the last BGP-LS peer:
    - Withdraws all locally originated BGP-LS routes on the producer (r2)
    - Clears all received BGP-LS routes on the consumer (rr)
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info(
        "Deactivating BGP-LS peer on r2 and verifying route withdrawal on r2 and rr"
    )

    r2 = tgen.gears["r2"]

    # Deactivate the only BGP-LS peer on r2 (neighbor 10.0.3.4 = rr).
    r2.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        "address-family link-state\n"
        "no neighbor 10.0.3.4 activate"
    )

    # r2 must have withdrawn all its locally originated BGP-LS routes
    test_func = functools.partial(check_bgp_ls_empty, r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r2" BGP-LS routes not withdrawn after peer deactivation'

    # rr (consumer) must have no BGP-LS routes once r2's session goes down
    consumer = tgen.gears["rr"]
    test_func = functools.partial(check_bgp_ls_empty, consumer)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"rr" BGP-LS routes not cleared after r2 peer deactivation'


def test_bgp_ls_peer_reactivate():
    """
    Test that reactivating a BGP-LS peer after deactivation:
    - Triggers a fresh TED sync from the IGP
    - Re-originates all IGP topology as BGP-LS NLRIs
    - Re-advertises all routes to the consumer (rr)

    The previous test (test_bgp_ls_peer_deactivate) must run first.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info(
        "Reactivating BGP-LS peer on r2 and verifying route re-advertisement on r2 and rr"
    )

    r2 = tgen.gears["r2"]

    # Reactivate the BGP-LS peer.
    r2.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        "address-family link-state\n"
        "neighbor 10.0.3.4 activate"
    )

    # r2 must re-originate all BGP-LS NLRIs for the full ISIS topology
    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        r2,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert (
        result is None
    ), '"r2" did not re-originate BGP-LS routes after peer reactivation'

    # rr (consumer) must receive all BGP-LS routes again
    consumer = tgen.gears["rr"]
    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        consumer,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert (
        result is None
    ), '"rr" did not receive BGP-LS routes after r2 peer reactivation'


def test_bgp_ls_sync_on_isis_producer_registration():
    """Test that BGP syncs its TED when IS-IS export starts later."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS TED sync when IS-IS MPLS-TE export is enabled late")

    r2 = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    # Drop the existing BGP-LS consumer registration and clear its routes.
    r2.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        "address-family link-state link-state\n"
        "no neighbor 10.0.3.4 activate"
    )
    test_func = functools.partial(check_bgp_ls_empty, r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), '"r2" BGP-LS routes not cleared before producer notification test'

    test_func = functools.partial(check_bgp_ls_empty, consumer)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), '"rr" BGP-LS routes not cleared before producer notification test'

    # Reactivate the consumer while the IS-IS producer is unavailable. BGP
    # should request a sync when Zebra notifies it that IS-IS registers later.
    r2.vtysh_cmd(
        "configure terminal\n"
        "router isis 1\n"
        "no mpls-te export\n"
        "router bgp 65000\n"
        "address-family link-state link-state\n"
        "neighbor 10.0.3.4 activate"
    )

    test_func = functools.partial(check_bgp_ls_empty, r2)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, '"r2" unexpectedly received TED data without IS-IS export'

    # Give Zebra time to register BGP's producer notification request before
    # enabling the IS-IS producer below.
    time.sleep(7)
    test_func = functools.partial(check_bgp_ls_empty, r2)
    _, result = topotest.run_and_expect(test_func, None, count=5, wait=1)
    assert result is None, '"r2" received TED data before IS-IS export was enabled'

    r2.vtysh_cmd("configure terminal\n" "router isis 1\n" "mpls-te export")

    # The producer-registration notification must trigger a sync of the full
    # pre-existing IS-IS TED, not just later changes to it.
    reffile = os.path.join(CWD, "r2/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        r2,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert (
        result is None
    ), '"r2" did not receive the full IS-IS TED after export was enabled'

    reffile = os.path.join(CWD, "rr/bgp_ls_nlri.json")
    expected = json.loads(open(reffile).read())
    test_func = functools.partial(
        topotest.router_json_cmp,
        consumer,
        "show bgp link-state link-state json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert (
        result is None
    ), '"rr" did not receive the full IS-IS TED after export was enabled'


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_bgp_ls_prefix_nlri_lengths(family):
    """Check prefix lengths in detailed text and JSON output on both peers."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    route = {
        "ipv4": "ip route 198.18.0.0/17 Null0",
        "ipv6": "ipv6 route 2001:db8:1::/65 Null0",
    }[family]
    r1.vtysh_cmd(f"configure terminal\n{route}")
    # The IS-IS node descriptor is 14 bytes; IPv6 also has a 6-byte MT-ID TLV.
    prefixes = {
        "ipv4": [
            ("[p10.0.1.0/24]", 248),
            ("[p198.18.0.0/17]", 248),
            ("[p1.1.1.1/32]", 256),
        ],
        "ipv6": [
            ("[t0x0002][pfc00:10:0:1::/64]", 336),
            ("[t0x0002][p2001:db8:1::/65]", 344),
            ("[t0x0002][pfc00:0:1::1/128]", 400),
        ],
    }[family]
    try:
        for router in (tgen.gears["r2"], tgen.gears["rr"]):
            for descriptor, bits in prefixes:
                nlri = f"[T][L2][I0x0][N[s0000.0000.0001.00]][P{descriptor}]"
                command = f"show bgp link-state link-state {nlri}"
                expected = {
                    "nlriStr": f"{nlri}/{bits}",
                    "paths": [{"valid": True, "removed": None}],
                }

                def check():
                    result = topotest.router_json_cmp(
                        router, f"{command} json", expected
                    )
                    if result is not None:
                        return result
                    output = router.vtysh_cmd(command)
                    if not output.startswith(
                        f"BGP routing table entry for {nlri}/{bits}\n"
                    ):
                        return f"Unexpected detailed output: {output!r}"
                    return None

                _, result = topotest.run_and_expect(check, None, count=30, wait=1)
                assert result is None, f"{router.name}: {result}"
    finally:
        r1.vtysh_cmd(f"configure terminal\nno {route}")


def test_bgp_ls_remote_as_nlri_length():
    """Remote AS adds eight bytes to the displayed Link NLRI length."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    links = [
        (
            "[E][L2][I0x0][N[s0000.0000.0001.00]][R[s0000.0000.0002.00]]"
            "[L[i10.0.1.1][n10.0.1.2]]",
            488,
        ),
        (
            "[E][L2][I0x0][N[s0000.0000.0002.00]][R[s0000.0000.0001.00]]"
            "[L[i10.0.1.2][n10.0.1.1]]",
            424,
        ),
    ]
    for router in (tgen.gears["r2"], tgen.gears["rr"]):
        for nlri, bits in links:
            command = f"show bgp link-state link-state {nlri}"
            check = functools.partial(
                topotest.router_json_cmp,
                router,
                f"{command} json",
                {"nlriStr": f"{nlri}/{bits}"},
            )
            _, result = topotest.run_and_expect(check, None, count=30, wait=1)
            assert result is None, f"{router.name}: {result}"
            output = router.vtysh_cmd(command)
            assert output.startswith(
                f"BGP routing table entry for {nlri}/{bits}\n"
            ), output


def test_bgp_ls_link_attributes_are_not_shared():
    """Verify differing TE attributes survive BGP-LS attribute interning."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    producer = tgen.gears["r2"]
    consumer = tgen.gears["rr"]

    links = {
        "r2-eth0": "0000.0000.0001.00",
        "r2-eth1": "0000.0000.0003.00",
    }
    clear_commands = [
        "no delay",
        "no delay-variation",
        "no packet-loss",
        "no res-bw",
        "no ava-bw",
        "no use-bw",
    ]
    cases = [
        ("delay", "delay 1000", "delay 5000", {"delay": 1000}, {"delay": 5000}),
        (
            "min/max delay",
            "delay 2000 min 1000 max 3000",
            "delay 2000 min 1500 max 2500",
            {"delay": 2000, "minDelay": 1000, "maxDelay": 3000},
            {"delay": 2000, "minDelay": 1500, "maxDelay": 2500},
        ),
        (
            "delay variation",
            "delay-variation 100",
            "delay-variation 500",
            {"jitter": 100},
            {"jitter": 500},
        ),
        (
            "packet loss",
            "packet-loss 0.00003",
            "packet-loss 0.00006",
            {"loss": 0.00003},
            {"loss": 0.00006},
        ),
        (
            "residual bandwidth",
            "res-bw 100000",
            "res-bw 200000",
            {"residualBandwidth": 100000.0},
            {"residualBandwidth": 200000.0},
        ),
        (
            "available bandwidth",
            "ava-bw 100000",
            "ava-bw 200000",
            {"availableBandwidth": 100000.0},
            {"availableBandwidth": 200000.0},
        ),
        (
            "utilized bandwidth",
            "use-bw 100000",
            "use-bw 200000",
            {"utilizedBandwidth": 100000.0},
            {"utilizedBandwidth": 200000.0},
        ),
    ]

    # Each case changes one attribute at a time so it independently catches
    # that field being omitted from the BGP-LS attribute comparison.
    for name, eth0_cmd, eth1_cmd, eth0_attrs, eth1_attrs in cases:
        config = ["configure terminal"]
        for interface, command in zip(links, [eth0_cmd, eth1_cmd]):
            config.extend(
                [
                    f"interface {interface}",
                    "link-params",
                    *clear_commands,
                    command,
                    "exit-link-params",
                ]
            )
        producer.vtysh_cmd("\n".join(config))

        expected_attrs = {
            links["r2-eth0"]: eth0_attrs,
            links["r2-eth1"]: eth1_attrs,
        }
        for router in [producer, consumer]:
            test_func = functools.partial(
                check_bgp_ls_link_attrs, router, expected_attrs
            )
            _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
            assert (
                result is None
            ), f'"{router.name}" BGP-LS {name} attributes are incorrect: {result}'


def test_bgp_ls_other_area_disable_preserves_routes():
    """Disabling export in one area must preserve routes from another area."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    baseline = set(get_bgp_ls_route_keys(r2))
    area_created = False

    try:
        r2.vtysh_cmd(
            "configure terminal\n"
            "router isis 2\n"
            "net 49.0003.0000.0000.0005.00\n"
            "is-type level-2-only\n"
            "lsp-gen-interval 1\n"
            "redistribute ipv4 connected level-2\n"
            "redistribute ipv6 connected level-2\n"
            "mpls-te on\n"
            "mpls-te router-address 2.2.2.2\n"
            "mpls-te export\n"
            "exit\n"
            "interface r2-eth2\n"
            "ip router isis 2\n"
            "isis passive\n"
            "exit\n"
            "exit\n"
        )
        area_created = True

        def second_area_exported():
            routes = set(get_bgp_ls_route_keys(r2))
            return baseline.issubset(routes) and len(routes) > len(baseline)

        _, result = topotest.run_and_expect(
            second_area_exported, True, count=30, wait=1
        )
        assert result is True, "the second area did not export its topology"

        r2.vtysh_cmd(
            "configure terminal\n"
            "router isis 2\n"
            "no mpls-te export\n"
            "exit\n"
            "exit\n"
        )

        observation_end = time.monotonic() + 3.0
        while time.monotonic() < observation_end:
            routes = set(get_bgp_ls_route_keys(r2))
            assert baseline.issubset(routes), (
                "disabling export in the second area withdrew routes from "
                "the first area: {}".format(sorted(routes))
            )
            time.sleep(0.1)
    finally:
        if area_created:
            r2.vtysh_cmd("configure terminal\nno router isis 2")
        r2.vtysh_cmd(
            "configure terminal\n"
            "router isis 1\n"
            "no mpls-te export\n"
            "mpls-te export\n"
            "exit\n"
            "exit\n"
        )


def test_bgp_ls_non_exported_area_disable_preserves_ted():
    """Disabling an area that never exported must not withdraw shared nodes."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    baseline = get_bgp_ls_route_keys(r2)
    area_created = False

    try:
        r2.vtysh_cmd(
            "configure terminal\n"
            "router isis 2\n"
            "net 49.0003.0000.0000.0002.00\n"
            "is-type level-2-only\n"
            "lsp-gen-interval 1\n"
            "redistribute ipv4 connected level-2\n"
            "redistribute ipv6 connected level-2\n"
            "mpls-te on\n"
            "mpls-te router-address 2.2.2.2\n"
            "exit\n"
            "interface r2-eth2\n"
            "ip router isis 2\n"
            "isis passive\n"
            "exit\n"
            "exit\n"
        )
        area_created = True
        time.sleep(2)
        assert get_bgp_ls_route_keys(r2) == baseline

        r2.vtysh_cmd(
            "configure terminal\n"
            "router isis 2\n"
            "no mpls-te\n"
            "exit\n"
            "exit\n"
        )
        time.sleep(2)
        assert get_bgp_ls_route_keys(r2) == baseline, (
            "disabling a non-exporting area withdrew live BGP-LS routes"
        )
    finally:
        if area_created:
            r2.vtysh_cmd("configure terminal\nno router isis 2")


def test_bgp_ls_mpls_te_disable_clears_ted():
    """Objects lost while MPLS-TE is disabled must not reappear on re-enable."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r4 = tgen.gears["r4"]
    rr = tgen.gears["rr"]
    local_id = "0000.0000.0004.00"
    remote_id = "0000.0000.0001.00"
    mpls_te_reenabled = False

    try:
        r2.vtysh_cmd(
            "configure terminal\n"
            "router isis 1\n"
            "no mpls-te\n"
            "exit\n"
            "exit\n"
        )

        # Disabling MPLS-TE must withdraw all locally originated BGP-LS routes.
        _, result = topotest.run_and_expect(
            functools.partial(check_bgp_ls_empty, r2), None, count=60, wait=1
        )
        assert result is None, (
            '"r2" BGP-LS routes not withdrawn after mpls-te disable: %s'
            % get_bgp_ls_route_keys(r2)
        )

        # Remove a link while MPLS-TE is disabled.
        r4.vtysh_cmd(
            "configure terminal\n"
            "interface r4-eth0\n"
            "shutdown\n"
            "exit\n"
            "exit\n"
        )
        time.sleep(2)

        r2.vtysh_cmd(
            "configure terminal\n"
            "router isis 1\n"
            "mpls-te on\n"
            "mpls-te export\n"
            "exit\n"
            "exit\n"
        )
        mpls_te_reenabled = True

        # The rest of the topology must be synced again.
        _, result = topotest.run_and_expect(
            functools.partial(
                check_bgp_ls_link, rr, local_id, "0000.0000.0003.00", True
            ),
            None,
            count=90,
            wait=1,
        )
        assert result is None, '"rr" did not resync the remaining topology'

        # Check absence only after recovery, so an empty table cannot pass.
        _, result = topotest.run_and_expect(
            functools.partial(check_bgp_ls_link, rr, local_id, remote_id, False),
            None,
            count=1,
            wait=1,
        )
        assert result is None, '"rr" resurrected the link after mpls-te re-enable'
    finally:
        r4.vtysh_cmd(
            "configure terminal\n"
            "interface r4-eth0\n"
            "no shutdown\n"
            "exit\n"
            "exit\n"
        )
        if not mpls_te_reenabled:
            r2.vtysh_cmd(
                "configure terminal\n"
                "router isis 1\n"
                "mpls-te on\n"
                "mpls-te export\n"
                "exit\n"
                "exit\n"
            )

    _, result = topotest.run_and_expect(
        functools.partial(check_bgp_ls_link, rr, local_id, remote_id, True),
        None,
        count=60,
        wait=1,
    )
    assert result is None, '"rr" did not get the link back after r4 link restore'


def test_memory_leak():
    """Run the memory leak test and report results"""
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))


# Get current working directory
CWD = os.path.dirname(os.path.realpath(__file__))
