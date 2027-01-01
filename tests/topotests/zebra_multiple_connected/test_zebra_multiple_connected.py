#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_zebra_multiple_connected.py
#
# Copyright (c) 2022 by
# Nvidia Corporation
# Donald Sharp
#

"""
test_zebra_multiple_connected.py: Testing multiple connected

"""

import os
import sys
import pytest
import json
from functools import partial
from lib.common_config import (
    create_address_on_interface,
    create_interface_in_kernel,
    create_nexthop_in_kernel,
    create_route_in_kernel,
    delete_address_on_interface,
    delete_nexthop_in_kernel,
    delete_route_in_kernel,
    shutdown_bringup_interface_in_kernel,
    step,
)
from lib.topolog import logger

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, get_frrdir, get_topogen

# Required to instantiate the topology builder class.

#####################################################
##
##   Network Topology Definition
##
#####################################################


def build_topo(tgen):
    for routern in range(1, 4):
        tgen.add_router("r{}".format(routern))

    # On main router
    # First switch is for a dummy interface (for local network)
    switch = tgen.add_switch("sw1")
    switch.add_link(tgen.gears["r1"])

    # Switches for zebra
    # switch 2 switch is for connection to zebra router
    switch = tgen.add_switch("sw2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # switch 4 is stub on remote zebra router
    switch = tgen.add_switch("sw4")
    switch.add_link(tgen.gears["r3"])

    # switch 3 is between zebra routers
    switch = tgen.add_switch("sw3")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    # Create a p2p connection between r1 and r2
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"])


#####################################################
##
##   Tests starting
##
#####################################################


def setup_module(module):
    "Setup topology and load unified config (frr.conf)."
    dev_build = topotest.frr_configured_with("dev-build", get_frrdir())
    if dev_build is False:
        pytest.skip("FRR built without --enable-dev-build")
    if dev_build is None:
        pytest.skip("cannot confirm --enable-dev-build: configure args unknown")

    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for router in router_list.values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()

    # This function tears down the whole topology.
    tgen.stop_topology()


def test_zebra_connected_multiple():
    "Test multiple connected routes that have a kernel route pointing at one"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    router.run("ip route add 192.168.1.1/32 via 10.0.1.99 dev r1-eth1")
    create_interface_in_kernel(tgen, router.name, "dummy1")
    shutdown_bringup_interface_in_kernel(router.tgen, router.name, "dummy1", False)

    routes = "{}/{}/ip_route.json".format(CWD, router.name)
    expected = json.loads(open(routes).read())

    test_func = partial(
        topotest.router_json_cmp, router, "show ip route json", expected
    )

    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "Kernel route is missing from zebra"


def test_zebra_system_recursion():
    "Test a system route recursing through another system route"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    router.run("ip route add 10.0.1.30/32 dev r1-eth1")
    router.run("ip route add 10.9.9.0/24 via 10.0.1.30 dev r1-eth1")
    create_interface_in_kernel(tgen, router.name, "dummy2")
    shutdown_bringup_interface_in_kernel(router.tgen, router.name, "dummy2", False)

    routes = "{}/{}/ip_route2.json".format(CWD, router.name)
    expected = json.loads(open(routes).read())
    test_func = partial(
        topotest.router_json_cmp, router, "show ip route json", expected
    )

    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "Kernel route is missing from zebra"


def test_zebra_noprefix_connected():
    "Test that a noprefixroute created does not create a connected route"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    router.run("ip addr add 192.168.44.1/24 dev r1-eth1 noprefixroute")
    expected = "% Network not in table"
    test_func = partial(
        topotest.router_output_cmp, router, "show ip route 192.168.44.0/24", expected
    )
    result, _ = topotest.run_and_expect(test_func, "", count=20, wait=1)
    assert result, "Connected Route should not have been added"


def test_zebra_noprefix_connected_add():
    "Test that a noprefixroute created with a manual route works as expected, this is for NetworkManager"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    router.run("ip route add 192.168.44.0/24 dev r1-eth1")

    connected = "{}/{}/ip_route_connected.json".format(CWD, router.name)
    expected = json.loads(open(connected).read())

    test_func = partial(
        topotest.router_json_cmp, router, "show ip route 192.168.44.0/24 json", expected
    )
    result, _ = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result, "Connected Route should have been added\n{}".format(_)


def _routes(router, prefix):
    "Return (protocol, metric) of every zebra route for prefix, sorted."
    output = json.loads(router.vtysh_cmd("show ip route {} json".format(prefix)))
    return sorted((e["protocol"], e["metric"]) for e in output.get(prefix, []))


def _nexthops(router, prefix):
    "Return (protocol, nexthop gateways or interfaces) of every zebra route for prefix."
    output = json.loads(router.vtysh_cmd("show ip route {} json".format(prefix)))
    return [
        (e["protocol"], [n.get("ip", n.get("interfaceName")) for n in e["nexthops"]])
        for e in output.get(prefix, [])
    ]


def _expect(func, router, prefix, expected, msg):
    test_func = partial(func, router, prefix)
    success, result = topotest.run_and_expect(test_func, expected, count=20, wait=1)
    assert success, "{}: expected {}, got {}".format(msg, expected, result)


def test_zebra_noprefix_connected_kernel_route_del():
    "Test that a kernel route made connected for a noprefixroute goes with the kernel route"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    dut = "r1"
    router = tgen.gears[dut]
    ifname, other = "noprefix-del", "noprefix-del2"
    address, prefix = "192.168.45.1/24", "192.168.45.0/24"
    for name in (ifname, other):
        create_interface_in_kernel(tgen, dut, name)
    create_address_on_interface(tgen, dut, ifname, address, noprefixroute=True)

    step("Delete the kernel route")
    create_route_in_kernel(tgen, dut, prefix, ifname, metric=100)
    _expect(_routes, router, prefix, [("connected", 100)], "Should be connected")
    delete_route_in_kernel(tgen, dut, prefix, ifname, metric=100)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel route")

    step("Delete the last IPv4 address, the kernel flushes the route")
    create_route_in_kernel(tgen, dut, prefix, ifname, metric=100)
    _expect(_routes, router, prefix, [("connected", 100)], "Should be connected")
    delete_address_on_interface(tgen, dut, ifname, address)
    _expect(_routes, router, prefix, [], "Should be gone with the last address")
    create_address_on_interface(tgen, dut, ifname, address, noprefixroute=True)

    step("Delete a multipath kernel route")
    create_route_in_kernel(tgen, dut, prefix, [ifname, other], metric=100)
    expected = [("connected", [ifname, other])]
    _expect(_nexthops, router, prefix, expected, "Should be connected")
    delete_route_in_kernel(tgen, dut, prefix, metric=100)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel route")

    step("Kernel routes with different metrics stay two routes")
    create_route_in_kernel(tgen, dut, prefix, ifname, metric=100)
    create_route_in_kernel(tgen, dut, prefix, ifname, metric=200)
    expected = [("connected", 100), ("connected", 200)]
    _expect(_routes, router, prefix, expected, "Both should be connected")
    delete_route_in_kernel(tgen, dut, prefix, ifname, metric=100)
    _expect(_routes, router, prefix, [("connected", 200)], "Metric 200 should stay")
    delete_route_in_kernel(tgen, dut, prefix, ifname, metric=200)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel route")

    step("Interface down leaves the multipath kernel route that the kernel keeps")
    create_address_on_interface(tgen, dut, other, "192.168.145.1/24")
    create_route_in_kernel(tgen, dut, prefix, ifname, metric=100)
    create_route_in_kernel(tgen, dut, prefix, [ifname, other], metric=200)
    expected = [("connected", 100), ("connected", 200)]
    _expect(_routes, router, prefix, expected, "Both should be connected")
    shutdown_bringup_interface_in_kernel(tgen, dut, ifname, False)
    _expect(_routes, router, prefix, [("connected", 200)], "Multipath should stay")
    shutdown_bringup_interface_in_kernel(tgen, dut, ifname, True)
    delete_route_in_kernel(tgen, dut, prefix, metric=200)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel route")


def test_zebra_noprefix_connected_kernel_route_replace():
    "Test that a kernel route made connected for a noprefixroute follows a kernel replace"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    dut = "r1"
    router = tgen.gears[dut]
    ifname, other = "noprefix-rep", "noprefix-rep2"
    address, prefix = "192.168.47.1/24", "192.168.47.0/24"
    for name in (ifname, other):
        create_interface_in_kernel(tgen, dut, name)
    create_address_on_interface(tgen, dut, ifname, address, noprefixroute=True)

    step("Replace the route via an interface without the address")
    create_route_in_kernel(tgen, dut, prefix, ifname, metric=100)
    _expect(_nexthops, router, prefix, [("connected", [ifname])], "Should be connected")
    create_route_in_kernel(tgen, dut, prefix, other, metric=100, replace=True)
    _expect(_nexthops, router, prefix, [("kernel", [other])], "Should be replaced")

    step("Replace it back via the interface with the address")
    create_route_in_kernel(tgen, dut, prefix, ifname, metric=100, replace=True)
    _expect(_nexthops, router, prefix, [("connected", [ifname])], "Should be replaced")
    delete_route_in_kernel(tgen, dut, prefix, metric=100)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel route")

    step("A replace only takes the place of the route with its metric")
    create_route_in_kernel(tgen, dut, prefix, other, metric=200)
    create_route_in_kernel(tgen, dut, prefix, ifname, metric=100)
    expected = [("connected", 100), ("kernel", 200)]
    _expect(_routes, router, prefix, expected, "Kernel routes missing")
    create_route_in_kernel(tgen, dut, prefix, ifname, metric=200, replace=True)
    expected = [("connected", 100), ("connected", 200)]
    _expect(_routes, router, prefix, expected, "Only metric 200 should be replaced")
    delete_route_in_kernel(tgen, dut, prefix, metric=200)
    delete_route_in_kernel(tgen, dut, prefix, metric=100)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel routes")

    step("Same when the kernel route comes before the address")
    delete_address_on_interface(tgen, dut, ifname, address)
    create_route_in_kernel(tgen, dut, prefix, ifname, metric=100)
    _expect(_routes, router, prefix, [("kernel", 100)], "Kernel route missing")
    create_address_on_interface(tgen, dut, ifname, address, noprefixroute=True)
    _expect(_nexthops, router, prefix, [("connected", [ifname])], "Should be connected")
    create_route_in_kernel(tgen, dut, prefix, other, metric=100, replace=True)
    _expect(_nexthops, router, prefix, [("kernel", [other])], "Should be replaced")
    delete_route_in_kernel(tgen, dut, prefix, metric=100)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel route")


def _expect_early_route_metaq(router, count, at_least=False):
    def check():
        current = _get_early_route_metaq_current(router)
        if current == count or (at_least and current is not None and current > count):
            return None
        return "early route Q has {}".format(current)

    _, result = topotest.run_and_expect(check, None, count=20, wait=1)
    assert result is None, result


def _address_behind_queued_update(tgen, dut, ifname, address, kernel_update):
    "Add a noprefixroute address while kernel_update is still on the early route Q"
    router = tgen.gears[dut]
    _expect_early_route_metaq(router, 0)
    router.vtysh_cmd("zebra test metaq disable")
    kernel_update()
    _expect_early_route_metaq(router, 1)
    create_address_on_interface(tgen, dut, ifname, address, noprefixroute=True)
    # The update and the local routes (unicast and multicast) for the address
    _expect_early_route_metaq(router, 3, at_least=True)
    router.vtysh_cmd("no zebra test metaq disable")


def test_zebra_noprefix_connected_kernel_route_first():
    "Test a kernel route that comes before its noprefixroute address"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    dut = "r1"
    router = tgen.gears[dut]
    ifname = "noprefix-first"
    address, prefix = "192.168.46.1/24", "192.168.46.0/24"
    gateway, nhid = "192.168.46.254", 23725
    create_interface_in_kernel(tgen, dut, ifname)
    add_route = partial(create_route_in_kernel, tgen, dut, prefix, ifname)
    del_route = partial(delete_route_in_kernel, tgen, dut, prefix, ifname)

    step("Kernel route first, then the noprefixroute address")
    add_route(metric=100)
    _expect(_routes, router, prefix, [("kernel", 100)], "Kernel route missing")
    create_address_on_interface(tgen, dut, ifname, address, noprefixroute=True)
    _expect(_routes, router, prefix, [("connected", 100)], "Should be connected")
    del_route(metric=100)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel route")
    delete_address_on_interface(tgen, dut, ifname, address)

    step("Same, with the kernel route still on the early route Q")
    _address_behind_queued_update(
        tgen, dut, ifname, address, partial(add_route, metric=100)
    )
    _expect(_routes, router, prefix, [("connected", 100)], "Should be connected")

    step("Delete the last IPv4 address, the kernel flushes the route")
    delete_address_on_interface(tgen, dut, ifname, address)
    _expect(_routes, router, prefix, [], "Should be gone with the last address")

    step("A kernel route deleted just before the address arrives stays deleted")
    add_route(metric=100)
    _expect(_routes, router, prefix, [("kernel", 100)], "Kernel route missing")
    _address_behind_queued_update(
        tgen, dut, ifname, address, partial(del_route, metric=100)
    )
    _expect(_routes, router, prefix, [], "Deleted route should not come back")
    delete_address_on_interface(tgen, dut, ifname, address)

    step("Kernel routes with different metrics become two connected routes")
    add_route(metric=100)
    add_route(metric=200)
    expected = [("kernel", 100), ("kernel", 200)]
    _expect(_routes, router, prefix, expected, "Kernel routes missing")
    create_address_on_interface(tgen, dut, ifname, address, noprefixroute=True)
    expected = [("connected", 100), ("connected", 200)]
    _expect(_routes, router, prefix, expected, "Both should be connected")
    del_route(metric=100)
    _expect(_routes, router, prefix, [("connected", 200)], "Metric 200 should stay")
    delete_address_on_interface(tgen, dut, ifname, address)
    _expect(_routes, router, prefix, [], "Should be gone with the last address")

    step("A kernel route with a gateway keeps it when it becomes connected")
    add_route(gateway=gateway, metric=100)
    _expect(_nexthops, router, prefix, [("kernel", [gateway])], "Kernel route missing")
    create_address_on_interface(tgen, dut, ifname, address, noprefixroute=True)
    _expect(
        _nexthops, router, prefix, [("connected", [gateway])], "Gateway should stay"
    )
    del_route(gateway=gateway, metric=100)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel route")
    delete_address_on_interface(tgen, dut, ifname, address)

    step("A kernel route deleted next to one that becomes connected stays deleted")
    # The RIB lists the newest route first, so metric 200 comes after metric 100
    add_route(metric=200)
    add_route(metric=100)
    expected = [("kernel", 100), ("kernel", 200)]
    _expect(_routes, router, prefix, expected, "Kernel routes missing")
    _address_behind_queued_update(
        tgen, dut, ifname, address, partial(del_route, metric=200)
    )
    _expect(_routes, router, prefix, [("connected", 100)], "Only 100 should be left")
    del_route(metric=100)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel route")
    delete_address_on_interface(tgen, dut, ifname, address)

    step("A kernel route on a nexthop object stays kernel and follows the object")
    create_nexthop_in_kernel(tgen, dut, nhid, ifname)
    create_route_in_kernel(tgen, dut, prefix, nhid=nhid, metric=100)
    _expect(_nexthops, router, prefix, [("kernel", [ifname])], "Kernel route missing")
    create_address_on_interface(tgen, dut, ifname, address, noprefixroute=True)
    create_nexthop_in_kernel(tgen, dut, nhid, ifname, gateway, replace=True)
    _expect(_nexthops, router, prefix, [("kernel", [gateway])], "Should follow nhid")
    delete_route_in_kernel(tgen, dut, prefix, nhid=nhid, metric=100)
    _expect(_routes, router, prefix, [], "Should be gone with the kernel route")
    delete_nexthop_in_kernel(tgen, dut, nhid)


def test_zebra_kernel_route_add():
    "Test that a random kernel route is properly handled as expected"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    router.run("ip route add 4.5.6.7/32 dev r1-eth1")

    kernel = "{}/{}/ip_route_kernel.json".format(CWD, router.name)
    expected = json.loads(open(kernel).read())

    test_func = partial(
        topotest.router_json_cmp, router, "show ip route 4.5.6.7/32 json", expected
    )
    result, _ = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result, "Connected Route should have been added\n{}".format(_)


def test_zebra_kernel_route_blackhole_add():
    "Test that a blackhole route is not affected by interface's link change"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    router.run("ip route add blackhole default")
    shutdown_bringup_interface_in_kernel(router.tgen, router.name, "r1-eth1", False)

    kernel = "{}/{}/ip_route_kernel_blackhole.json".format(CWD, router.name)
    expected = json.loads(open(kernel).read())

    test_func = partial(
        topotest.router_json_cmp, router, "show ip route 0.0.0.0/0 json", expected
    )
    result, _ = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result, "Blackhole Route should have not been removed\n{}".format(_)


def test_zebra_kernel_route_interface_linkdown():
    "Test that a kernel routes should be affected by interface change"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    router.run("ip route add 5.5.6.7/32 via 10.0.1.66 dev r1-eth2")

    kernel = "{}/{}/ip_route_kernel_interface_up.json".format(CWD, router.name)
    expected = json.loads(open(kernel).read())

    test_func = partial(
        topotest.router_json_cmp, router, "show ip route 5.5.6.7/32 json", expected
    )
    result, _ = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result, "Kernel Route should be selected:\n{}".format(_)

    # link down
    router2 = tgen.gears["r2"]
    shutdown_bringup_interface_in_kernel(router2.tgen, router2.name, "r2-eth2", False)

    kernel = "{}/{}/ip_route_kernel_interface_down.json".format(CWD, router.name)
    expected = json.loads(open(kernel).read())

    test_func = partial(
        topotest.router_json_cmp, router, "show ip route 5.5.6.7/32 json", expected
    )
    result, _ = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result, "Kernel Route should not be selected:\n{}".format(_)

    # link up
    router2 = tgen.gears["r2"]
    shutdown_bringup_interface_in_kernel(router2.tgen, router2.name, "r2-eth2", True)

    kernel = "{}/{}/ip_route_kernel_interface_up.json".format(CWD, router.name)
    expected = json.loads(open(kernel).read())

    test_func = partial(
        topotest.router_json_cmp, router, "show ip route 5.5.6.7/32 json", expected
    )
    result, _ = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result, "Kernel Route should be selected:\n{}".format(_)


def test_zebra_mtu_single_local_route_per_address():
    "Set MTU to 6000 on r2-eth2 and ensure only one local route per address on the interface"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    ifname = "r2-eth2"

    # Set MTU to 6000 on r2-eth2 (via kernel; FRR has no mtu command)
    logger.info("Setting MTU 6000 on %s", ifname)
    r2.run("ip link set dev {} mtu 6000".format(ifname))

    def _check_one_local_per_address():
        # Get interface addresses (IPv4) on r2-eth2
        if_output = r2.vtysh_cmd("show interface {} json".format(ifname), isjson=True)
        if not if_output or ifname not in if_output:
            return "Interface {} not found in show interface output".format(ifname)
        ip_addresses = if_output[ifname].get("ipAddresses", [])
        # Collect IPv4 /32 prefixes (host routes) for each address
        local_prefixes = []
        for addr_obj in ip_addresses:
            addr = addr_obj.get("address", "")
            if not addr or "/" not in addr:
                continue
            prefix, plen = addr.split("/")
            plen = int(plen)
            if ":" in prefix:
                continue  # skip IPv6
            # Local route for this address is the host /32
            local_prefixes.append(prefix + "/32")

        if not local_prefixes:
            return "No IPv4 addresses found on {}".format(ifname)

        # Get route table
        route_output = r2.vtysh_cmd("show ip route json", isjson=True)
        if not route_output:
            return "No output from show ip route json"

        for prefix in local_prefixes:
            if prefix not in route_output:
                return "Prefix {} not in route table".format(prefix)
            entries = route_output[prefix]
            local_count = 0
            for entry in entries:
                if entry.get("protocol") != "local":
                    continue
                nexthops = entry.get("nexthops", [])
                for nh in nexthops:
                    if nh.get("interfaceName") == ifname:
                        local_count += 1  # one local route entry for this prefix
                        break
            if local_count != 1:
                return "Expected exactly one local route for {} on {}, found {}".format(
                    prefix, ifname, local_count
                )
        return None

    _, result = topotest.run_and_expect(
        _check_one_local_per_address, None, count=20, wait=1
    )
    assert result is None, "Local route check failed: {}".format(result)


def test_zebra_kernel_last_ipv4_address_deleted():
    "Test that when last IPv4 address is deleted on interface, kernel routes are deleted as well"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]

    ifname = "dummy0"

    def _get_routes_dict(val):
        return {
            "203.0.113.0/24": val,
            "10.0.170.0/24": val,
        }

    def _assert_kernel_routes(router, msg, val):
        routes = topotest.ip4_route(router)
        expected = _get_routes_dict(val)
        cmp = topotest.json_cmp(routes, expected)
        assert cmp is None, msg.format(cmp)

    def _assert_kernel_routes_up(router, msg):
        _assert_kernel_routes(router, msg, {})

    def _assert_kernel_routes_down(router, msg):
        _assert_kernel_routes(router, msg, None)

    def _assert_zebra_kernel_routes(router, msg, val):
        expected = _get_routes_dict(val)
        test_func = partial(
            topotest.router_json_cmp, router, "show ip route json", expected
        )
        result, _ = topotest.run_and_expect(test_func, None, count=20, wait=1)
        assert result, msg.format(_)

    def _assert_zebra_kernel_routes_up(router, msg):
        _assert_zebra_kernel_routes(router, msg, [])

    def _assert_zebra_kernel_routes_down(router, msg):
        _assert_zebra_kernel_routes(router, msg, None)

    # Prepare scene: create dummy interface
    # add two addresses, two routes
    create_interface_in_kernel(tgen, router.name, ifname)
    create_address_on_interface(tgen, router.name, ifname, "192.168.0.2/24")
    create_address_on_interface(tgen, router.name, ifname, "192.168.100.7/24")
    router.run(f"ip -4 route add 203.0.113.0/24 via 192.168.0.1")
    router.run(f"ip -4 route add 10.0.170.0/24 dev {ifname}")

    _assert_kernel_routes_up(
        router, "Unexpected kernel behaviour: routes should have been added:\n{}"
    )
    _assert_zebra_kernel_routes_up(router, "Expected zebra to add kernel routes:\n{}")

    # Delete one of two addresses, nothing should change
    router.run(f"ip -4 addr del 192.168.0.2/24 dev {ifname}")

    _assert_kernel_routes_up(
        router,
        "Unexpected kernel behaviour: routes should have been unchanged after not last address deletion:\n{}",
    )
    _assert_zebra_kernel_routes_up(
        router,
        "Expected zebra not to change kernel routes after not last address deletion:\n{}",
    )

    # Delete last address, all routes should be gone
    router.run(f"ip -4 addr del 192.168.100.7/24 dev {ifname}")
    _assert_kernel_routes_down(
        router,
        "Unexpected kernel behaviour: routes should have been deleted after last address deletion:\n{}",
    )
    _assert_zebra_kernel_routes_down(
        router,
        "Expected zebra to delete kernel routes after last address deletion:\n{}",
    )


def _get_early_route_metaq_current(router):
    """Return Early Route Processing count from 'show zebra metaq json'."""
    try:
        output = router.vtysh_cmd("show zebra metaq json")
        metaq = json.loads(output)
        for subqueue in metaq["subqueues"]:
            if subqueue["SubQ"] == "Early Route Processing":
                return subqueue["Current"]
    except (KeyError, json.JSONDecodeError, TypeError) as err:
        logger.info("Failed to parse metaq json: %s", err)
    return None


def test_zebra_metaq_early_route_table_discriminator():
    "Local route must not remove a same-prefix kernel route in another table"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    ifname = "dummy0"
    prefix = "192.0.2.99/32"
    table_id = 198

    step("Create dummy0")
    router.run(f"ip link del dev {ifname} >/dev/null 2>&1 || true")
    create_interface_in_kernel(tgen, router.name, ifname)

    step("Wait for zebra to finish handling dummy0 up")

    def _dummy0_up_handled():
        # IPv6 link-local install after link-up is asynchronous. Wait until zebra
        # has the connected route installed (early-route work for up is done) and
        # the early-route metaQ is empty before plugging it.
        try:
            routes = json.loads(router.vtysh_cmd("show ipv6 route connected json"))
        except (json.JSONDecodeError, TypeError) as err:
            return "failed to parse ipv6 connected routes: {}".format(err)

        found_ll = False
        for route_prefix, entries in routes.items():
            if not route_prefix.startswith("fe80:"):
                continue
            for entry in entries:
                for nh in entry.get("nexthops", []):
                    if nh.get("interfaceName") == ifname:
                        found_ll = True
                        break
                if found_ll:
                    break
            if found_ll:
                break
        if not found_ll:
            return "waiting for zebra IPv6 link-local connected route on {}".format(
                ifname
            )

        count = _get_early_route_metaq_current(router)
        if count is None:
            return "failed to read early-route metaq"
        if count != 0:
            return (
                "early-route metaq still draining after dummy0 up, current={}".format(
                    count
                )
            )
        return None

    _, result = topotest.run_and_expect(_dummy0_up_handled, None, count=20, wait=1)
    assert result is None, result

    step("Plug the meta queue so early routes remain visible")
    router.vtysh_cmd("zebra test metaq disable")

    step("Add the table-198 kernel route")
    router.run(f"ip route add {prefix} dev {ifname} table {table_id}")

    step("Wait for the kernel route to land on the early-route metaQ")

    def _kernel_on_early_metaq():
        count = _get_early_route_metaq_current(router)
        if count != 1:
            return "expected 1 early-route entry after kernel add, got {}".format(count)
        return None

    _, result = topotest.run_and_expect(_kernel_on_early_metaq, None, count=20, wait=1)
    assert result is None, result

    step("Immediately add the same /32 as a local address on dummy0")
    router.run(f"ip address add {prefix} dev {ifname}")

    step("Verify the table-198 kernel route stayed on the early-route metaQ")

    def _kernel_still_on_early_metaq():
        count = _get_early_route_metaq_current(router)
        # kernel(table 198) + connected(unicast+multicast) + local(unicast+multicast)
        if count != 5:
            return (
                "expected 5 early-route entries after local add "
                "(kernel + connected + local, each in unicast and multicast), got {}".format(
                    count
                )
            )
        return None

    _, result = topotest.run_and_expect(
        _kernel_still_on_early_metaq, None, count=20, wait=1
    )
    assert (
        result is None
    ), "connected_up removed the wrong kernel route from early-route metaQ: {}".format(
        result
    )

    step("Unplug the meta queue and verify both routes install")
    router.vtysh_cmd("no zebra test metaq disable")

    kernel = "{}/r1/ip_route_table198_kernel.json".format(CWD)
    expected = json.loads(open(kernel).read())
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show ip route table {} {} json".format(table_id, prefix),
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert (
        result is None
    ), "Kernel route missing from table {} after metaQ drain".format(table_id)

    def _check_local_installed():
        local_output = json.loads(
            router.vtysh_cmd("show ip route {} json".format(prefix))
        )
        if prefix not in local_output:
            return "local route {} missing from main table".format(prefix)
        if not any(e.get("protocol") == "local" for e in local_output[prefix]):
            return "expected local route for {} in main table".format(prefix)
        return None

    _, result = topotest.run_and_expect(_check_local_installed, None, count=20, wait=1)
    assert result is None, result


def test_zebra_kernel_last_ipv6_address_deleted():
    "Test that both kernel and FRR don't delete route when last address is deleted for IPv6"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]

    ifname = "dummy0"

    def _get_routes_dict(val):
        return {
            "2001:db8:c::/64": val,
            "2001:db8:d::/64": val,
        }

    def _assert_kernel_routes(router, msg, val):
        routes = topotest.ip6_route(router)
        expected = _get_routes_dict(val)
        cmp = topotest.json_cmp(routes, expected)
        assert cmp is None, msg.format(cmp)

    def _assert_kernel_routes_up(router, msg):
        _assert_kernel_routes(router, msg, {})

    def _assert_kernel_routes_down(router, msg):
        _assert_kernel_routes(router, msg, None)

    def _assert_zebra_kernel_routes(router, msg, val):
        expected = _get_routes_dict(val)
        test_func = partial(
            topotest.router_json_cmp, router, "show ipv6 route json", expected
        )
        result, _ = topotest.run_and_expect(test_func, None, count=20, wait=1)
        assert result, msg.format(_)

    def _assert_zebra_kernel_routes_up(router, msg):
        _assert_zebra_kernel_routes(router, msg, [])

    def _assert_zebra_kernel_routes_down(router, msg):
        _assert_zebra_kernel_routes(router, msg, None)

    # Prepare scene: create dummy interface
    # add two addresses, two routes
    create_interface_in_kernel(tgen, router.name, ifname)
    # clear scope link address
    router.run(f"ip -6 addr flush dev {ifname}")
    create_address_on_interface(tgen, router.name, ifname, "2001:db8:a::2/64")
    create_address_on_interface(tgen, router.name, ifname, "2001:db8:b::7/64")
    router.run(f"ip -6 route add 2001:db8:c::/64 via 2001:db8:a::1")
    router.run(f"ip -6 route add 2001:db8:d::/64 dev {ifname}")

    _assert_kernel_routes_up(
        router, "Unexpected kernel behaviour: routes should have been added:\n{}"
    )
    _assert_zebra_kernel_routes_up(router, "Expected zebra to add kernel routes:\n{}")

    # Delete one of two addresses, nothing should change
    router.run(f"ip -6 addr del 2001:db8:a::2/64 dev {ifname}")

    _assert_kernel_routes_up(
        router,
        "Unexpected kernel behaviour: routes should have been unchanged after first IPv6 address deletion:\n{}",
    )
    _assert_zebra_kernel_routes_up(
        router,
        "Expected zebra not to change kernel routes after first IPv6 address deletion:\n{}",
    )

    # Delete last address, but no route changes for IPv6
    router.run(f"ip -6 addr del 2001:db8:b::7/64 dev {ifname}")
    _assert_kernel_routes_up(
        router,
        "Unexpected kernel behaviour: routes should NOT have been deleted after last IPv6 address deletion:\n{}",
    )
    _assert_zebra_kernel_routes_up(
        router,
        "Expected zebra NOT to delete kernel routes after last IPv6 address deletion:\n{}",
    )

    # Delete IPv6 routes manually:
    router.run(f"ip -6 route del 2001:db8:c::/64 via 2001:db8:a::1")
    router.run(f"ip -6 route del 2001:db8:d::/64 dev {ifname}")
    _assert_kernel_routes_down(
        router,
        "Unexpected kernel behaviour: routes should have been deleted:\n{}",
    )
    _assert_zebra_kernel_routes_down(
        router,
        "Expected zebra to delete kernel routes after manual IPv6 routes deletion:\n{}",
    )


def test_zebra_ipv6_dad_kernel_route():
    "Test that a kernel route is deleted in favor of the connected one (IPv6 with DAD enabled)"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    router.run("sysctl -w net.ipv6.conf.r1-eth0.accept_dad=1")
    router.run("ip -6 address add 2001:db8:dead:beef::1/64 dev r1-eth0")

    def _check_duplicated_kernel_route():
        try:
            routes = json.loads(router.vtysh_cmd("show ipv6 route json"))
        except (json.JSONDecodeError, TypeError) as err:
            return "failed to parse ipv6 routes: {}".format(err)

        found_connected = False
        for route_prefix, entries in routes.items():
            if not route_prefix == "2001:db8:dead:beef::/64":
                continue
            for entry in entries:
                if entry.get("protocol") == "connected":
                    found_connected = True
                elif entry.get("protocol") == "kernel":
                    return "found ipv6 kernel route"

        if not found_connected:
            return "ipv6 connected route not found"
        return None

    step("IPv6 with DAD enabled: check for duplicated kernel route")
    _, result = topotest.run_and_expect(
        _check_duplicated_kernel_route, None, count=20, wait=1
    )
    assert result is None, result


def test_zebra_kernel_route_on_addressless_interface():
    """Kernel route on an interface that never had an IPv4 address must survive
    unrelated interface events.

    zebra emulates the kernel dropping IPv4 routes when an interface loses its
    last IPv4 address. That emulation runs as a walk over every kernel route in
    every VRF, so it must only reap routes on the interface that actually lost
    an address - not on an interface that never carried one. See issue #23164.
    """

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]

    # victim never gets an IPv4 address and carries the route under test;
    # other is unrelated and only exists to generate the trigger events.
    victim = "dummy23164a"
    other = "dummy23164b"
    prefix = "198.51.100.0/24"
    connected = "192.0.2.0/24"

    def _wait_zebra_route(pfx, present, msg):
        expected = {pfx: [] if present else None}
        test_func = partial(
            topotest.router_json_cmp, router, "show ip route json", expected
        )
        _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
        assert result is None, msg.format(result)

    def _assert_kernel_route(present, msg):
        routes = topotest.ip4_route(router)
        cmp = topotest.json_cmp(routes, {prefix: {} if present else None})
        assert cmp is None, msg.format(cmp)

    def _assert_zebra_keeps_route(msg):
        # The deletion this guards against is asynchronous, so a single
        # "still there" check could pass before zebra even processed the
        # trigger. The caller has already synchronised on an observable
        # effect of the trigger; give the walk a moment on top of that.
        topotest.sleep(2, "Waiting for zebra to finish the kernel route walk")
        _wait_zebra_route(prefix, True, msg)

    step("Create an addressless interface carrying a scope-link kernel route")
    router.run(f"ip link add {victim} type dummy")
    router.run(f"ip link set {victim} up")
    router.run(f"ip link add {other} type dummy")
    router.run(f"ip link set {other} up")
    router.run(f"ip -4 addr add 192.0.2.171/24 dev {other}")
    router.run(f"ip -4 route add {prefix} dev {victim} scope link proto static")

    _assert_kernel_route(
        True, "Unexpected kernel behaviour: route should have been added:\n{}"
    )
    _wait_zebra_route(prefix, True, "Expected zebra to learn the kernel route:\n{}")
    _wait_zebra_route(
        connected, True, "Expected zebra to learn the connected route:\n{}"
    )

    step("Take an unrelated interface down")
    router.run(f"ip link set {other} down")

    # Synchronise: once the connected route of "other" is gone, zebra has
    # processed the interface-down event that triggers the kernel route walk.
    _wait_zebra_route(
        connected, False, "Expected zebra to withdraw the connected route:\n{}"
    )
    _assert_kernel_route(
        True,
        "Unexpected kernel behaviour: route should have survived an unrelated interface going down:\n{}",
    )
    _assert_zebra_keeps_route(
        "zebra deleted a kernel route on an addressless interface after an unrelated interface went down:\n{}"
    )

    step("Delete the last IPv4 address of the unrelated interface")
    router.run(f"ip link set {other} up")
    _wait_zebra_route(
        connected, True, "Expected zebra to relearn the connected route:\n{}"
    )
    router.run(f"ip -4 addr del 192.0.2.171/24 dev {other}")

    # Same synchronisation, for the last-address-deleted trigger.
    _wait_zebra_route(
        connected,
        False,
        "Expected zebra to withdraw the connected route after address deletion:\n{}",
    )
    _assert_kernel_route(
        True,
        "Unexpected kernel behaviour: route should have survived an unrelated last address deletion:\n{}",
    )
    _assert_zebra_keeps_route(
        "zebra deleted a kernel route on an addressless interface after an unrelated interface lost its last IPv4 address:\n{}"
    )

    step("Take the route's own interface down - the route must now go away")
    router.run(f"ip link set {victim} down")

    _assert_kernel_route(
        False,
        "Unexpected kernel behaviour: route should have been deleted with its own interface:\n{}",
    )
    _wait_zebra_route(
        prefix,
        False,
        "Expected zebra to delete the kernel route when its own interface went down:\n{}",
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
