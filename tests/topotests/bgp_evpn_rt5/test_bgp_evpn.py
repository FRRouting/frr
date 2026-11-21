#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_evpn.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2019 by 6WIND
#

"""
test_bgp_evpn.py: Test the FRR BGP daemon with BGP IPv6 interface
with route advertisements on a separate netns.
"""

import json
from functools import partial
import os
import sys
import pytest
import platform
import re

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.checkping import check_ping
from lib.bgp import get_bgp_summary_json, verify_bgp_rib
from lib.common_config import (
    apply_raw_config,
    create_interface_in_kernel,
    required_iproute2_version,
    required_linux_kernel_version,
    shutdown_bringup_interface_in_kernel,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.kernel_interfaces import interface_add_metadata_tunnel, interface_delete
from lib.kernel_routes import (
    kernel_nexthop_add_tunnel,
    kernel_nexthop_delete,
    kernel_nexthop_group_add,
    kernel_route_add_nhid,
    kernel_route_add_tunnel,
    kernel_route_delete,
)
from lib.evpn import (
    check_mac_in_fdb,
    flush_bridge_fdb,
    get_l3vni_bridge_vlan,
    get_remote_macs,
    evpn_get_kernel_neigh,
)

# Required to instantiate the topology builder class.

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def build_topo(tgen):
    "Build function"

    def connect_routers(tgen, left, right):
        for rname in [left, right]:
            if rname not in tgen.routers().keys():
                tgen.add_router(rname)

        switch = tgen.add_switch("s-{}-{}".format(left, right))
        switch.add_link(tgen.gears[left], nodeif="eth-{}".format(right))
        switch.add_link(tgen.gears[right], nodeif="eth-{}".format(left))

    connect_routers(tgen, "rr", "r1")
    connect_routers(tgen, "rr", "r2")


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    krel = platform.release()
    if topotest.version_cmp(krel, "4.18") < 0:
        logger.info(
            'BGP EVPN RT5 NETNS tests will not run (have kernel "{}", but it requires 4.18)'.format(
                krel
            )
        )
        return pytest.skip("Skipping BGP EVPN RT5 NETNS Test. Kernel not supported")

    r1 = tgen.net["r1"]
    for vrf in (101, 102):
        ns = "vrf-{}".format(vrf)
        r1.add_netns(ns)
        create_interface_in_kernel(tgen, "r1", "loop{}".format(vrf))
        r1.cmd_raises(
            """
ip link add vxlan-{0} type vxlan id {0} dstport 4789 dev eth-rr local 192.168.1.1
""".format(
                vrf
            )
        )
        r1.set_intf_netns("loop{}".format(vrf), ns, up=True)
        r1.set_intf_netns("vxlan-{}".format(vrf), ns, up=True)
        r1.cmd_raises(
            """
ip -n vrf-{0} link set lo up
ip -n vrf-{0} link add bridge-{0} up address {1} type bridge stp_state 0
ip -n vrf-{0} link set dev vxlan-{0} master bridge-{0}
ip -n vrf-{0} link set bridge-{0} up
ip -n vrf-{0} link set vxlan-{0} up
""".format(
                vrf, _create_rmac(1, vrf)
            )
        )

        tgen.gears["r2"].cmd(
            "ip link add vrf-{0} type vrf table {0}".format(vrf)
        )
        shutdown_bringup_interface_in_kernel(
            tgen, "r2", "vrf-{}".format(vrf), True
        )
        create_interface_in_kernel(
            tgen, "r2", "loop{}".format(vrf), vrf="vrf-{}".format(vrf)
        )
        tgen.gears["r2"].cmd(
            """
ip link add bridge-{0} up address {1} type bridge stp_state 0
ip link set bridge-{0} master vrf-{0}
""".format(
                vrf, _create_rmac(2, vrf)
            )
        )
        shutdown_bringup_interface_in_kernel(
            tgen, "r2", "bridge-{}".format(vrf), True
        )
        tgen.gears["r2"].cmd(
            """
ip link add vxlan-{0} type vxlan id {0} dstport 4789 dev eth-rr local 192.168.2.2
ip link set dev vxlan-{0} master bridge-{0}
ip link set vxlan-{0} up type bridge_slave learning off flood off mcast_flood off
""".format(
                vrf
            )
        )

    for rname, router in tgen.routers().items():
        logger.info("Loading router %s" % rname)
        if rname == "r1":
            router.use_netns_vrf()
        router.load_frr_config()

    # Initialize all routers.
    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()

    tgen.net["r1"].delete_netns("vrf-101")
    tgen.net["r1"].delete_netns("vrf-102")
    tgen.stop_topology()


def _create_rmac(router, vrf):
    """
    Creates RMAC for a given router and vrf
    """
    return "52:54:00:00:{:02x}:{:02x}".format(router, vrf)


def _test_evpn_ping_router(
    pingrouter, dst_router, source_vrf, dst_vrf, ipv4_only=False, ipv6_only=False
):
    """
    internal function to check ping between r1 and r2
    """
    dst_router_id = dst_router.name[1:]
    dst_ips = []

    if not ipv6_only:
        dst_ips.append("10.0.{0}.{1}".format(dst_vrf, dst_router_id))
    if not ipv4_only:
        dst_ips.append("fd0{0}::{1}".format(dst_vrf - 100, dst_router_id))

    for ip in dst_ips:
        logger.info(
            "Check Ping from {0}(vrf-{2}) to {1}(vrf-{3}, {4})".format(
                pingrouter.name, dst_router.name, source_vrf, dst_vrf, ip
            )
        )
        # check_ping auto-detects whether vrf-X is a netns (r1) or a real
        # VRF device (r2) and retries until a ping succeeds.
        check_ping(
            pingrouter.name,
            ip,
            True,
            count=30,
            wait=3,
            vrf="vrf-{}".format(source_vrf),
        )
        logger.info(
            "Check Ping from {0}(vrf-{2}) to {1}(vrf-{3}, {4}) OK".format(
                pingrouter.name, dst_router.name, source_vrf, dst_vrf, ip
            )
        )


def test_protocols_convergence():
    """
    Assert that all protocols have converged
    statuses as they depend on it.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ("r1", "r2"):
        router = tgen.gears[rname]
        logger.info(
            "Checking BGP L2VPN EVPN routes for convergence on {}".format(router.name)
        )
        json_file = "{}/{}/bgp_l2vpn_evpn_routes.json".format(CWD, router.name)
        expected = json.loads(open(json_file).read())
        test_func = partial(
            topotest.router_json_cmp,
            router,
            "show bgp l2vpn evpn json",
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
        assertmsg = '"{}" JSON output mismatches'.format(router.name)
        assert result is None, assertmsg


def _print_evpn_nexthop_rmac(router):
    tgen = get_topogen()
    output = tgen.gears[router].vtysh_cmd("show evpn next-hops vni all", isjson=False)
    logger.info("==== result from {} show evpn next-hops vni all".format(router))
    logger.info(output)
    output = tgen.gears[router].vtysh_cmd("show evpn rmac vni all", isjson=False)
    logger.info("==== result from {}: show evpn rmac vni all".format(router))
    logger.info(output)


def test_protocols_dump_info():
    """
    Dump EVPN information
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    # Check IPv4/IPv6 routing tables.
    output = tgen.gears["r1"].vtysh_cmd("show bgp l2vpn evpn", isjson=False)
    logger.info("==== result from show bgp l2vpn evpn")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd(
        "show bgp l2vpn evpn route detail", isjson=False
    )
    logger.info("==== result from show bgp l2vpn evpn route detail")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show bgp vrf vrf-101 ipv4", isjson=False)
    logger.info("==== result from show bgp vrf vrf-101 ipv4")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show bgp vrf vrf-101 ipv6", isjson=False)
    logger.info("==== result from show bgp vrf vrf-101 ipv6")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show bgp vrf vrf-101", isjson=False)
    logger.info("==== result from show bgp vrf vrf-101")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show ip route vrf vrf-101", isjson=False)
    logger.info("==== result from show ip route vrf vrf-101")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show ipv6 route vrf vrf-101", isjson=False)
    logger.info("==== result from show ipv6 route vrf vrf-101")
    logger.info(output)
    output = tgen.gears["r1"].vtysh_cmd("show evpn vni detail", isjson=False)
    logger.info("==== result from show evpn vni detail")
    logger.info(output)
    _print_evpn_nexthop_rmac("r1")


def _test_bgp_vrf_routes(router, vrf, suffix=None):
    for af in ("ipv4", "ipv6"):
        logger.info(f"Check {af} routes on {router.name} vrf-{vrf}")

        json_file = "{}/{}/bgp_vrf_{}_{}_routes_detail{}.json".format(
            CWD, router.name, vrf, af, "_" + suffix if suffix else ""
        )
        expected = json.loads(open(json_file).read())
        test_func = partial(
            topotest.router_json_cmp,
            router,
            "show bgp vrf vrf-{} {} unicast detail json".format(vrf, af),
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
        assertmsg = '"{}" JSON output mismatches VRF: {} Suffix: {}'.format(
            router.name, vrf, suffix
        )
        assert result is None, assertmsg


def test_bgp_vrf_routes():
    """
    Check routes are correctly imported to VRF
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for vrf in (101, 102):
        for rname in ("r1", "r2"):
            router = tgen.gears[rname]
            _test_bgp_vrf_routes(router, vrf)


def test_router_check_ip():
    """
    Check routes are correctly installed
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expected = {
        "fd01::2/128": [
            {
                "prefix": "fd01::2/128",
                "vrfName": "vrf-101",
                "nexthops": [
                    {
                        "ip": "::ffff:192.168.2.2",
                    }
                ],
            }
        ]
    }
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears["r1"],
        "show ipv6 route vrf vrf-101 fd01::2/128 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "ipv6 route check failed"


def _test_router_check_evpn_next_hop(expected_paths=1):
    r2 = get_topogen().gears["r2"]

    # Check IPv4
    expected = {
        "ip": "192.168.1.1",
        "refCount": 1,
        "prefixList": [{"prefix": "10.0.101.1/32", "pathCount": expected_paths}],
    }
    test_func = partial(
        topotest.router_json_cmp,
        r2,
        "show evpn next-hops vni 101 ip 192.168.1.1 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "evpn ipv4 next-hops check failed"

    # Check IPv6
    expected = {
        "ip": "::ffff:192.168.1.1",
        "refCount": 1,
        "prefixList": [{"prefix": "fd01::1/128", "pathCount": expected_paths}],
    }
    test_func = partial(
        topotest.router_json_cmp,
        r2,
        "show evpn next-hops vni 101 ip ::ffff:192.168.1.1 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "evpn ipv6 next-hops check failed"


def _test_router_check_evpn_contexts(router, ipv4_only=False, ipv6_only=False):
    """
    Check EVPN nexthops and RMAC number  are correctly configured
    """
    if ipv4_only:
        expected = {
            "101": {
                "numNextHops": 1,
                "192.168.2.2": {
                    "nexthopIp": "192.168.2.2",
                },
            }
        }
    elif ipv6_only:
        expected = {
            "101": {
                "numNextHops": 1,
                "::ffff:192.168.2.2": {
                    "nexthopIp": "::ffff:192.168.2.2",
                },
            }
        }
    else:
        expected = {
            "101": {
                "numNextHops": 2,
                "192.168.2.2": {
                    "nexthopIp": "192.168.2.2",
                },
                "::ffff:192.168.2.2": {
                    "nexthopIp": "::ffff:192.168.2.2",
                },
            }
        }
    test_func = partial(
        topotest.router_json_cmp, router, "show evpn next-hops vni all json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "evpn next-hops check failed"

    expected = {"101": {"numRmacs": 1}}
    test_func = partial(
        topotest.router_json_cmp, router, "show evpn rmac vni all json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "evpn rmac number check failed"


def test_router_check_evpn_contexts():
    """
    Check EVPN nexthops and RMAC number  are correctly configured
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _test_router_check_evpn_contexts(tgen.gears["r1"])
    _test_router_check_evpn_next_hop()


@pytest.mark.parametrize(
    "device,remote,vni,multipath",
    [
        ("vxlan-meta", "198.51.100.254", 101, False),
        ("bridge-102", "198.51.100.254", 101, False),
        ("vxlan-meta", None, 101, False),
        ("bridge-102", None, 101, False),
        ("vxlan-meta", "198.51.100.254", 102, False),
        ("vxlan-meta", "198.51.100.254", 102, True),
    ],
    ids=[
        "remote-vxlan-meta",
        "remote-bridge-102",
        "unspecified-vxlan-meta",
        "unspecified-bridge-102",
        "same_vni_singlepath",
        "same_vni_multipath",
    ],
)
def test_kernel_route_without_router_mac(device, remote, vni, multipath):
    """Imported VXLAN routes retain labels without owning EVPN references."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r2"]
    prefix = "203.0.120.0/24"
    remotes = [remote]
    if multipath:
        remotes.append("198.51.100.253")
    commands = [
        "show evpn next-hops vni 102 ip {} json".format(vtep or "0.0.0.0")
        for vtep in remotes
    ]
    assert topotest.router_json_cmp_retry(
        router,
        "show evpn vni 102 json",
        {"vni": 102, "type": "L3", "state": "Up", "tenantVrf": "vrf-102"},
        False,
        30,
    ), "VRF 102's L3VNI must be operational before importing the route"
    if device == "vxlan-meta":
        interface_add_metadata_tunnel(router, device, master="vrf-102", dstport=4790)
    try:
        kernel_route_add_tunnel(
            router,
            prefix,
            [{"dev": device, "vni": vni, "remote": vtep} for vtep in remotes],
            table=102,
        )
        try:
            # Seeing the imported route ensures the notification was processed
            # before checking that an invalid tunnel did not create a reference.
            expected_nexthops = []
            valid = device == "vxlan-meta" and remote is not None
            for vtep in remotes:
                expected_nh = {"interfaceName": device}
                if valid:
                    expected_nh.update({"ip": vtep, "labels": [vni]})
                else:
                    expected_nh["labels"] = None
                expected_nexthops.append(expected_nh)
            expected_route = {
                prefix: [
                    {
                        "protocol": "kernel",
                        "selected": True,
                        "nexthops": expected_nexthops,
                    }
                ]
            }
            assert topotest.router_json_cmp_retry(
                router,
                "show ip route vrf vrf-102 {} json".format(prefix),
                expected_route,
                False,
                30,
            )
            for vtep, command in zip(remotes, commands):
                check = partial(
                    topotest.router_json_cmp, router, command, {}, exact=True
                )
                _, result = topotest.run_and_expect(check, None, count=30, wait=1)
                assert (
                    result is None
                ), "A kernel import acquired an EVPN programming reference"
            rmacs = router.vtysh_cmd("show evpn rmac vni 102 json", isjson=True)
            assert "00:00:00:00:00:00" not in rmacs, rmacs
        finally:
            kernel_route_delete(router, prefix, table=102)
        for command in commands:
            check = partial(topotest.router_json_cmp, router, command, {}, exact=True)
            _, result = topotest.run_and_expect(check, None, count=30, wait=1)
            assert result is None, "Deleted route retained its EVPN nexthop reference"
    finally:
        if device == "vxlan-meta":
            interface_delete(router, device)


@pytest.mark.parametrize("nexthop_kind", ["inline", "object", "group"])
def test_kernel_route_preserves_bgp_neighbor(nexthop_kind):
    """Kernel route replacement and deletion cannot release BGP's neighbor."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r2"]
    prefix = "10.0.101.1/32"
    remote = "192.168.1.1"
    command = "show evpn next-hops vni 101 ip {} json".format(remote)
    expected = {
        "ip": remote,
        "refCount": 1,
        "prefixList": [{"prefix": prefix, "pathCount": 1}],
    }
    assert topotest.router_json_cmp_retry(router, command, expected, False, 30)
    baseline = router.vtysh_cmd(command, isjson=True)
    neighbors = evpn_get_kernel_neigh(router, remote)
    assert neighbors, "The BGP-owned kernel neighbor must exist before the import"
    _test_evpn_ping_router(router, tgen.gears["r1"], 101, 101, ipv4_only=True)
    interface_add_metadata_tunnel(router, "vxlan-owner", master="vrf-101", dstport=4791)
    nhids = []
    installed = False
    try:
        if nexthop_kind != "inline":
            kernel_nexthop_add_tunnel(router, 42100, "vxlan-owner", 101, remote)
            nhids.append(42100)
            if nexthop_kind == "group":
                kernel_nexthop_group_add(router, 42101, [42100])
                nhids.append(42101)
        for _ in range(2):
            for vni in (101, 102) if nexthop_kind == "inline" else (101,):
                if nexthop_kind == "inline":
                    kernel_route_add_tunnel(
                        router,
                        prefix,
                        [{"dev": "vxlan-owner", "vni": vni, "remote": remote}],
                        table=101,
                    )
                else:
                    kernel_route_add_nhid(router, prefix, nhids[-1], table=101)
                installed = True
                assert topotest.router_json_cmp_retry(
                    router,
                    "show ip route vrf vrf-101 {} json".format(prefix),
                    {prefix: [{"protocol": "kernel", "selected": True}]},
                    False,
                    30,
                )
                assert router.vtysh_cmd(command, isjson=True) == baseline
            kernel_route_delete(router, prefix, table=101)
            installed = False
            assert topotest.router_json_cmp_retry(
                router,
                "show ip route vrf vrf-101 {} json".format(prefix),
                {prefix: [{"protocol": "bgp", "selected": True}]},
                False,
                30,
            )
            assert router.vtysh_cmd(command, isjson=True) == baseline
            assert evpn_get_kernel_neigh(router, remote) == neighbors
            _test_evpn_ping_router(router, tgen.gears["r1"], 101, 101, ipv4_only=True)
    finally:
        if installed:
            kernel_route_delete(router, prefix, table=101)
        for nhid in reversed(nhids):
            kernel_nexthop_delete(router, nhid)
        interface_delete(router, "vxlan-owner")


def test_evpn_ping():
    """
    Check ping between R1 and R2 is ok
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _test_evpn_ping_router(tgen.gears["r1"], tgen.gears["r2"], 101, 101)


def test_evpn_disable_routemap():
    """
    Check the removal of a route-map on R2. More EVPN Prefixes are expected
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.gears["r2"].vtysh_cmd(
        """
configure terminal
 router bgp 65000 vrf vrf-101
  address-family l2vpn evpn
   no advertise ipv4 unicast route-map rmap4
   no advertise ipv6 unicast route-map rmap6
        """
    )

    r1 = tgen.gears["r1"]
    json_file = "{}/{}/bgp_l2vpn_evpn_routes_all.json".format(CWD, r1.name)
    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp,
        r1,
        "show bgp l2vpn evpn json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(r1.name)
    assert result is None, assertmsg


def _check_evpn_routes(router, family, vrf, routes, expected=True):
    tgen = get_topogen()
    rib_routes = {
        "r1": {
            "static_routes": [
                {
                    "vrf": vrf,
                    "network": routes,
                }
            ]
        }
    }
    result = verify_bgp_rib(tgen, family, router, rib_routes, expected=expected)

    if expected:
        assert result, "expect routes {} present".format(routes)
    else:
        assert result is not True, "expect routes {} not present".format(routes)


def test_evpn_remove_ipv6():
    """
    Check the removal of an EVPN route is correctly handled
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    config_no_ipv6 = {
        "r2": {
            "raw_config": [
                "router bgp 65000 vrf vrf-101",
                "address-family ipv6 unicast",
                "no network fd01::12/128",
                "no network fd01::2/128",
            ]
        }
    }

    logger.info("==== Remove IPv6 network on R2")
    result = apply_raw_config(tgen, config_no_ipv6)
    assert result, "Failed to remove IPv6 network on R2, Error: {} ".format(result)
    _check_evpn_routes("r1", "ipv6", "vrf-101", ["fd01::2/128"], expected=False)
    _print_evpn_nexthop_rmac("r1")
    _test_router_check_evpn_next_hop()
    _test_evpn_ping_router(tgen.gears["r1"], tgen.gears["r2"], 101, 101, ipv4_only=True)
    _test_router_check_evpn_contexts(tgen.gears["r1"], ipv4_only=True)


def test_evpn_remove_ipv4():
    """
    Check the removal of an EVPN route is correctly handled
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    config_add_ipv6 = {
        "r2": {
            "raw_config": [
                "router bgp 65000 vrf vrf-101",
                "address-family ipv6 unicast",
                "network fd01::12/128",
                "network fd01::2/128",
            ]
        }
    }

    logger.info("==== Add IPv6 again network on R2")
    result = apply_raw_config(tgen, config_add_ipv6)
    assert result, "Failed to add IPv6 network on R2, Error: {} ".format(result)
    _check_evpn_routes("r1", "ipv6", "vrf-101", ["fd01::2/128"], expected=True)

    config_no_ipv4 = {
        "r2": {
            "raw_config": [
                "router bgp 65000 vrf vrf-101",
                "address-family ipv4 unicast",
                "no network 10.0.101.2/32",
                "no network 10.0.101.12/32",
            ]
        }
    }

    logger.info("==== Remove IPv4 network on R2")
    result = apply_raw_config(tgen, config_no_ipv4)
    assert result, "Failed to remove IPv4 network on R2, Error: {} ".format(result)

    _check_evpn_routes("r1", "ipv4", "vrf-101", ["10.0.101.2/32"], expected=False)
    _print_evpn_nexthop_rmac("r1")
    _test_router_check_evpn_next_hop()
    _test_evpn_ping_router(tgen.gears["r1"], tgen.gears["r2"], 101, 101, ipv6_only=True)
    _test_router_check_evpn_contexts(tgen.gears["r1"], ipv6_only=True)


def test_evpn_restore_ipv4():
    """
    Restore IPv4 network on R2
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    config_add_ipv4 = {
        "r2": {
            "raw_config": [
                "router bgp 65000 vrf vrf-101",
                "address-family ipv4 unicast",
                "network 10.0.101.2/32",
                "network 10.0.101.12/32",
            ]
        }
    }

    logger.info("==== Add IPv4 network again on R2")
    result = apply_raw_config(tgen, config_add_ipv4)
    assert result, "Failed to add IPv4 network again on R2, Error: {} ".format(result)

    _check_evpn_routes("r1", "ipv4", "vrf-101", ["10.0.101.2/32"], expected=True)
    _test_router_check_evpn_next_hop()
    _test_evpn_ping_router(tgen.gears["r1"], tgen.gears["r2"], 101, 101)
    _test_router_check_evpn_contexts(tgen.gears["r1"])


def _get_established_epoch(router, peer):
    """
    Get the established epoch for a peer
    """
    output = router.vtysh_cmd(f"show bgp neighbor {peer} json", isjson=True)
    assert peer in output, "peer not found"
    peer_info = output[peer]
    assert "bgpState" in peer_info, "peer state not found"
    assert peer_info["bgpState"] == "Established", "peer not in Established state"
    assert "bgpTimerUpEstablishedEpoch" in peer_info, "peer epoch not found"
    return peer_info["bgpTimerUpEstablishedEpoch"]


def _check_established_epoch_differ(router, peer, last_established_epoch):
    """
    Check that the established epoch has changed
    """
    output = router.vtysh_cmd(f"show bgp neighbor {peer} json", isjson=True)
    assert peer in output, "peer not found"
    peer_info = output[peer]
    assert "bgpState" in peer_info, "peer state not found"

    if peer_info["bgpState"] != "Established":
        return "peer not in Established state"

    assert "bgpTimerUpEstablishedEpoch" in peer_info, "peer epoch not found"

    if peer_info["bgpTimerUpEstablishedEpoch"] == last_established_epoch:
        return "peer epoch not changed"
    return None


def _test_epoch_after_clear(router, peer, last_established_epoch):
    """
    Checking that the established epoch has changed and the peer is in Established state again after clear
    Without this, the second session is cleared as well on slower systems (like CI)
    """
    test_func = partial(
        _check_established_epoch_differ,
        router,
        peer,
        last_established_epoch,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert (
        result is None
    ), "Established Epoch still the same after clear bgp for peer {}".format(peer)


def _test_wait_for_multipath_convergence(router, expected_paths=1):
    """
    Wait for multipath convergence on R2
    """
    expected = {
        "10.0.101.1/32": [{"nexthops": [{"ip": "192.168.1.1"}] * expected_paths}]
    }
    # Using router_json_cmp instead of verify_fib_routes, because we need to check for
    # two next-hops with the same IP address.
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show ip route vrf vrf-101 10.0.101.1/32 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert (
        result is None
    ), f"R2 does not have {expected_paths} next-hops for 10.0.101.1/32 JSON output mismatches"


def _test_rmac_present(router):
    """
    Check that the RMAC is present on R2
    """
    output = router.vtysh_cmd("show evpn rmac vni 101", isjson=False)
    logger.info("==== result from show evpn rmac vni 101")
    logger.info(output)

    expected = {"numRmacs": 1}
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show evpn rmac vni 101 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "evpn rmac is missing on router"


def test_evpn_multipath():
    """
    Configure a second path between R1 and R2, then flap it a couple times.
    As long as the route is present, the RMAC should be present at the same time.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    evpn_multipath = {
        "r1": {
            "raw_config": [
                "interface eth-rr",
                "ip address 192.168.101.1/24",
                "router bgp 65000",
                "neighbor 192.168.101.101 remote-as 65000",
                "neighbor 192.168.101.101 capability extended-nexthop",
                "neighbor 192.168.101.101 update-source 192.168.101.1",
                "address-family l2vpn evpn",
                "neighbor 192.168.101.101 activate",
                "neighbor 192.168.101.101 route-map rmap_r1 in",
            ]
        },
        "r2": {
            "raw_config": [
                "interface eth-rr",
                "ip address 192.168.102.2/24",
                "router bgp 65000",
                "neighbor 192.168.102.101 remote-as 65000",
                "neighbor 192.168.102.101 capability extended-nexthop",
                "neighbor 192.168.102.101 update-source 192.168.102.2",
                "address-family l2vpn evpn",
                "neighbor 192.168.102.101 activate",
            ]
        },
        "rr": {
            "raw_config": [
                "interface eth-r1",
                " ip address 192.168.101.101/24",
                "interface eth-r2",
                " ip address 192.168.102.101/24",
                "router bgp 65000",
                " neighbor 192.168.101.1 remote-as 65000",
                " neighbor 192.168.101.1 capability extended-nexthop",
                " neighbor 192.168.101.1 update-source 192.168.102.101",
                " neighbor 192.168.102.2 remote-as 65000",
                " neighbor 192.168.102.2 capability extended-nexthop",
                " neighbor 192.168.102.2 update-source 192.168.102.101",
                " address-family l2vpn evpn",
                "  neighbor 192.168.101.1 activate",
                "  neighbor 192.168.101.1 route-reflector-client",
                "  neighbor 192.168.102.2 activate",
                "  neighbor 192.168.102.2 route-reflector-client",
            ]
        },
    }

    logger.info("==== Configure second path between R1 and R2")
    result = apply_raw_config(tgen, evpn_multipath)
    assert (
        result
    ), "Failed to configure second path between R1 and R2, Error: {} ".format(result)

    rr = tgen.gears["rr"]
    r2 = tgen.gears["r2"]
    _test_wait_for_multipath_convergence(r2, expected_paths=2)
    _test_rmac_present(r2)

    # Enable dataplane logs in FRR
    r2.vtysh_cmd(
        """
configure terminal
 debug zebra dplane detailed
"""
    )

    for i in range(4):
        rr_addr = "192.168.2.101" if i % 2 == 0 else "192.168.102.101"
        r2_addr = "192.168.2.2" if i % 2 == 0 else "192.168.102.2"

        # Retrieving the last established epoch from the r2 to check against
        last_established_epoch = _get_established_epoch(r2, rr_addr)
        if last_established_epoch is None:
            assert False, "Failed to retrieve established epoch for peer {}".format(
                rr_addr
            )

        rr.vtysh_cmd("clear bgp {0}".format(r2_addr))

        _test_epoch_after_clear(r2, rr_addr, last_established_epoch)
        _test_wait_for_multipath_convergence(r2, expected_paths=2)
        _test_rmac_present(r2)
        _test_router_check_evpn_next_hop(expected_paths=2)

    # Check for MAC_DELETE or NEIGH_DELETE in zebra log
    log = r2.net.getLog("log", "zebra")
    if re.search(r"(MAC_DELETE|NEIGH_DELETE)", log):
        assert False, "MAC_DELETE or NEIGH_DELETE found in zebra log"

    r2.vtysh_cmd(
        """
configure terminal
 no debug zebra dplane detailed
"""
    )


def test_shutdown_multipath_check_next_hops():
    """
    Deconfigure a second path between R1 and R2, then check that pathCount decreases
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    shutdown_evpn_multipath = {
        "r1": {
            "raw_config": [
                "router bgp 65000",
                "neighbor 192.168.101.101 shutdown",
            ]
        },
        "r2": {
            "raw_config": [
                "router bgp 65000",
                "neighbor 192.168.102.101 shutdown",
            ]
        },
        "rr": {
            "raw_config": [
                "router bgp 65000",
                " neighbor 192.168.101.1 shutdown",
                " neighbor 192.168.102.2 shutdown",
            ]
        },
    }
    logger.info("==== Deconfigure second path between R1 and R2")
    result = apply_raw_config(tgen, shutdown_evpn_multipath)
    assert (
        result
    ), "Failed to deconfigure second path between R1 and R2, Error: {} ".format(result)
    _test_wait_for_multipath_convergence(tgen.gears["r2"])
    _test_router_check_evpn_next_hop()


def test_rmap_match_evpn_vni_105():
    """
    change input route-map from r2.
    match evpn vni value from 101 to 105
    expecting all prefixes are denied
    """

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    nb_prefix = 4
    expected = {"numPrefix": nb_prefix, "totalPrefix": nb_prefix}
    test_func = partial(
        topotest.router_json_cmp,
        r1,
        "show bgp l2vpn evpn rd 65000:2 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, f"r1 was expecting {nb_prefix} from r2"

    # change route-map and test
    cfg = {
        "r1": {
            "raw_config": [
                "route-map rmap_r1 permit 1",
                "match evpn vni 105",
            ]
        },
    }
    assert apply_raw_config(tgen, cfg), "Configuration failed"

    nb_prefix = 0
    expected = {"numPrefix": nb_prefix, "totalPrefix": nb_prefix}
    test_func = partial(
        topotest.router_json_cmp,
        r1,
        "show bgp l2vpn evpn rd 65000:2 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, f"r1 was expecting {nb_prefix} from r2"


def test_rmap_match_evpn_vni_101():
    """
    change input route-map from r2.
    re-apply match evpn vni value 101
    expecting all prefixes are received
    """

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # change route-map and test
    cfg = {
        "r1": {
            "raw_config": [
                "route-map rmap_r1 permit 1",
                "match evpn vni 101",
            ]
        },
    }
    assert apply_raw_config(tgen, cfg), "Configuration failed"

    r1 = tgen.gears["r1"]
    nb_prefix = 4
    expected = {"numPrefix": nb_prefix, "totalPrefix": nb_prefix}
    test_func = partial(
        topotest.router_json_cmp,
        r1,
        "show bgp l2vpn evpn rd 65000:2 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, f"r1 was expecting {nb_prefix} from r2"


def test_rmap_set_extcommunity_evpn_rmac():
    """
    Set EVPN Router-MAC per VNI through route-map entries and verify rewrite.
    """

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    rmac_101 = "02:11:22:33:44:55"
    rmac_102 = "02:11:22:33:44:66"

    cfg = {
        "r1": {
            "raw_config": [
                "route-map rmap_r1 permit 1",
                " match evpn vni 101",
                " set extcommunity evpn rmac {}".format(rmac_101),
                "route-map rmap_r1 permit 2",
                " match evpn vni 102",
                " set extcommunity evpn rmac {}".format(rmac_102),
            ]
        },
    }
    assert apply_raw_config(tgen, cfg), "Configuration failed"

    expected = {
        "101": {
            rmac_101: {
                "routerMac": rmac_101,
                "vtepIp": "192.168.2.2",
            }
        },
        "102": {
            rmac_102: {
                "routerMac": rmac_102,
                "vtepIp": "192.168.2.2",
            }
        },
    }
    test_func = partial(_validate_evpn_rmacs, r1, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1 RMAC rewrite via route-map did not converge"

    _assert_no_rmac_on_rt3_rt4_routes(r1, [rmac_101, rmac_102])

    cfg = {
        "r1": {
            "raw_config": [
                "route-map rmap_r1 permit 1",
                " no set extcommunity evpn rmac",
                "route-map rmap_r1 permit 2",
                " no set extcommunity evpn rmac",
            ]
        },
    }
    assert apply_raw_config(tgen, cfg), "Configuration failed"

    _test_evpn_rmac(tgen)


def _assert_no_rmac_on_rt3_rt4_routes(router, forbidden_rmacs):
    """
    Ensure route-map `set extcommunity evpn rmac` does not leak onto
    EVPN Type-3 and Type-4 routes. It applies to Type-2 and Type-5.
    """

    for route_type in (3, 4):
        output = router.vtysh_cmd(
            "show bgp l2vpn evpn route type {} detail".format(route_type),
            isjson=False,
        )
        low = output.lower()

        # Some topologies may not have all EVPN route types present.
        if "unknown" in low or "invalid" in low:
            continue

        for rmac in forbidden_rmacs:
            assert (
                rmac.lower() not in low
            ), "unexpected RMAC {} found in EVPN type-{} detail output".format(
                rmac, route_type
            )


def test_rmap_match_evpn_vni_101_deny():
    """
    change input route-map from r2.
    set deny action to vni 101
    expecting all prefixes are denied
    """

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # change route-map and test
    cfg = {
        "r1": {
            "raw_config": [
                "route-map rmap_r1 deny 1",
            ]
        },
    }
    assert apply_raw_config(tgen, cfg), "Configuration failed"

    r1 = tgen.gears["r1"]
    nb_prefix = 0
    expected = {"numPrefix": nb_prefix, "totalPrefix": nb_prefix}
    test_func = partial(
        topotest.router_json_cmp,
        r1,
        "show bgp l2vpn evpn rd 65000:2 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, f"r1 was expecting {nb_prefix} from r2"


def test_no_rmap_match_evpn_vni():
    """
    un-apply input route-map from r2
    expecting all prefixes are received
    """

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # change route-map and test
    cfg = {
        "r1": {
            "raw_config": [
                "router bgp 65000",
                " address-family l2vpn evpn",
                "  no neighbor 192.168.1.101 route-map rmap_r1 in",
                "  no neighbor 192.168.101.101 route-map rmap_r1 in",
            ]
        },
    }
    assert apply_raw_config(tgen, cfg), "Configuration failed"

    r1 = tgen.gears["r1"]
    nb_prefix = 4
    expected = {"numPrefix": nb_prefix, "totalPrefix": nb_prefix}
    test_func = partial(
        topotest.router_json_cmp,
        r1,
        "show bgp l2vpn evpn rd 65000:2 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, f"r1 was expecting {nb_prefix} from r2"


def _validate_evpn_rmacs(router, expected):
    """
    Internal function to check RMACs are matching the expected values
    and that VTEP IPs are unique for each VRF/VNI
    """
    data = router.vtysh_cmd("show evpn rmac vni all json", isjson=True)

    # Each object (vni) in expected should be in the output
    for vni in expected.keys():
        if vni not in data:
            return "Failed to find expected VNI {}".format(vni)

    # Build observed RMAC->detail maps and enforce VTEP uniqueness per VNI.
    observed = {}
    for vni, details in data.items():
        vtep_ips = set()
        observed[vni] = {}

        for key, detail in details.items():
            if key == "numRmacs":
                continue

            rmac = detail["routerMac"]
            vtep_ip = detail["vtepIp"]

            if vtep_ip in vtep_ips:
                # VTEP IP is occurring for more than one RMAC in the same VNI.
                return "Duplicate VTEP IP {} found in VNI {}".format(vtep_ip, vni)
            vtep_ips.add(vtep_ip)

            observed[vni][rmac] = detail

    # Ensure each expected RMAC exists and has expected VTEP in that VNI.
    for vni, expected_rmacs in expected.items():
        vni_data = observed.get(vni, {})
        for expected_rmac, expected_detail in expected_rmacs.items():
            if expected_rmac not in vni_data:
                return "Failed to find expected RMAC {} in VNI {}".format(
                    expected_rmac, vni
                )

            got_vtep = vni_data[expected_rmac]["vtepIp"]
            expected_vtep = expected_detail["vtepIp"]
            # Compare VTEP IPs - keep existing forgiving behavior.
            if got_vtep.find(expected_vtep) < 0:
                return "VTEP {} failed, not found in VNI {}".format(got_vtep, vni)

    return None


def _test_evpn_rmac(tgen):
    """
    Internal function to check RMACs for both VRFs from peers
    """
    for router, peer in {1: 2, 2: 1}.items():
        r = tgen.gears["r{}".format(router)]
        # Expecting the RMACs of the peer
        expected = {
            str(vrf): {
                _create_rmac(peer, vrf): {
                    "routerMac": _create_rmac(peer, vrf),
                    "vtepIp": "192.168.{}.{}".format(peer, peer),
                }
            }
            for vrf in (101, 102)
        }
        test_func = partial(
            _validate_evpn_rmacs,
            r,
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r{}".format(router) + " missing rmacs for vni"


def test_evpn_l3vpn_import():
    """
    Import vrf-102 to vrf-101 on r2 and vice versa on r3
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _test_evpn_rmac(tgen)

    # import r1 vrf 101 routes into vrf 102 and vice versa on r2
    # establishing connectivity for r1 between vrf 101 and vrf 102
    # over r2. Overwriting origin to allow re-export to iBGP peer.
    cfg = {
        "r2": {
            "raw_config": [
                "ip prefix-list vrf-101 seq 5 permit 10.0.102.1/32",
                "ipv6 prefix-list vrf-101 seq 5 permit fd02::1/128",
                "route-map vrf-import-to-101 permit 1",
                " match ip address prefix-list vrf-101",
                " set origin incomplete",
                " route-map vrf-import-to-101 permit 2",
                " match ipv6 address prefix-list vrf-101",
                " set origin incomplete",
                "ip prefix-list vrf-102 seq 5 permit 10.0.101.1/32",
                "ipv6 prefix-list vrf-102 seq 5 permit fd01::1/128",
                "route-map vrf-import-to-102 permit 1",
                " match ip address prefix-list vrf-102",
                " set origin incomplete",
                " route-map vrf-import-to-102 permit 2",
                " match ipv6 address prefix-list vrf-102",
                " set origin incomplete",
                "router bgp 65000 vrf vrf-101",
                " address-family ipv4 unicast",
                "  import vrf route-map vrf-import-to-101",
                "  import vrf vrf-102",
                " address-family ipv6 unicast",
                "  import vrf route-map vrf-import-to-101",
                "  import vrf vrf-102",
                "router bgp 65000 vrf vrf-102",
                " address-family ipv4 unicast",
                "  import vrf route-map vrf-import-to-102",
                "  import vrf vrf-101",
                " address-family ipv6 unicast",
                "  import vrf route-map vrf-import-to-102",
                "  import vrf vrf-101",
            ]
        },
    }
    assert apply_raw_config(tgen, cfg), "Configuration failed"

    for vrf in (101, 102):
        _test_bgp_vrf_routes(tgen.gears["r1"], vrf, suffix="import")

    _test_evpn_rmac(tgen)
    _test_evpn_ping_router(tgen.gears["r1"], tgen.gears["r1"], 101, 102)


def test_l3vni_rmac_reinstall_on_fdb_flush():
    """
    Per-VNI VXLAN devices: zebra restores remote router-MACs after
    `bridge fdb flush dev <l3vni bridge>`.

    The pass condition is that every MAC from `show evpn rmac vni <vni>`
    is programmed in the bridge FDB again. After that check,
    `no advertise-all-vni` / `advertise-all-vni` reimports remote EVPN
    routes so the other MAC rows are installed again.

    r2 has one vxlan device per L3VNI (vxlan-101 and vxlan-102). A bridge
    FDB delete on that device carries the device VNI. The shared VXLAN
    device path is covered by
    bgp_evpn_three_tier_clos_topo1/test_l3vni_rmac_reinstall_on_fdb_flush.
    Requires Linux kernel 6.5 or newer and iproute2 5.19 or newer.
    Ubuntu 22.04's iproute2 5.15.0 has no `bridge fdb flush`.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    result = required_linux_kernel_version("6.5")
    if result is not True:
        pytest.skip(result)
    result = required_iproute2_version("5.19")
    if result is not True:
        pytest.skip(result)

    dut = tgen.gears["r2"]
    l3vnis = [101, 102]
    learned = []
    for vni in l3vnis:

        def _have_rmacs(vni=vni):
            return bool(get_remote_macs(dut, vni))

        _, ready = topotest.run_and_expect(_have_rmacs, True, count=40, wait=1)
        assert ready is True, f"{dut.name}: VNI {vni} has no remote RMACs"
        macs = get_remote_macs(dut, vni)
        bridge, vxlan, vlan = get_l3vni_bridge_vlan(dut, vni)
        learned.append((vni, bridge, vxlan, vlan, macs))
        logger.info(
            f"{dut.name}: VNI {vni}: {len(macs)} remote router MACs "
            f"on {bridge} dev {vxlan} vlan {vlan}"
        )
        for mac in macs:
            _, present = topotest.run_and_expect(
                partial(check_mac_in_fdb, dut, mac, bridge, vxlan, vlan),
                True,
                count=40,
                wait=1,
            )
            assert present is True, (
                f"{dut.name}: VNI {vni} before flush: {mac} is not in the "
                f"bridge FDB on {bridge} dev {vxlan}"
            )

    for vni, bridge, vxlan, vlan, macs in learned:
        flush_bridge_fdb(dut, bridge)
        for mac in macs:
            _, present = topotest.run_and_expect(
                partial(check_mac_in_fdb, dut, mac, bridge, vxlan, vlan),
                True,
                count=40,
                wait=1,
            )
            assert present is True, (
                f"{dut.name}: VNI {vni} after bridge fdb flush dev {bridge}: "
                f"{mac} was not restored"
            )
        still_there = get_remote_macs(dut, vni)
        assert set(still_there) == set(macs), (
            f"{dut.name}: VNI {vni} RMAC set changed after "
            f"bridge fdb flush dev {bridge}: before {macs}, after {still_there}"
        )

    summary = get_bgp_summary_json(dut, "l2vpn", "evpn")
    asn = summary.get("as")
    assert asn, f"{dut.name}: L2VPN EVPN local AS missing: {summary}"
    asn = int(asn)
    logger.info(
        f"{dut.name}: no advertise-all-vni / advertise-all-vni "
        f"to reinstall remote MACs (AS {asn})"
    )
    dut.vtysh_cmd(
        "configure terminal\n"
        f"router bgp {asn}\n"
        " address-family l2vpn evpn\n"
        "  no advertise-all-vni\n"
        "  advertise-all-vni\n"
        " exit-address-family\n"
        "exit\n"
    )
    for vni, bridge, vxlan, vlan, macs in learned:
        for mac in macs:
            _, present = topotest.run_and_expect(
                partial(check_mac_in_fdb, dut, mac, bridge, vxlan, vlan),
                True,
                count=40,
                wait=1,
            )
            assert present is True, (
                f"{dut.name}: VNI {vni} after advertise-all-vni: "
                f"{mac} is not in the bridge FDB"
            )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
