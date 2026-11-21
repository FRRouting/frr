#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_zebra_netlink.py
#
# Copyright (c) 2020 by
#

"""
test_zebra_netlink.py: Test some basic interactions with kernel using Netlink

"""
# pylint: disable=C0413
import ipaddress
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen, TopoRouter
from lib.topolog import logger
from lib.kernel_interfaces import (
    KernelInterfaceUnsupportedError,
    interface_add_metadata_tunnel,
    interface_delete,
)
from lib.kernel_routes import (
    kernel_route_add_tunnel,
    kernel_route_delete,
    kernel_nexthop_add_tunnel,
    kernel_nexthop_delete,
)

pytestmark = [pytest.mark.sharpd]


#####################################################
##
##   Tests starting
##
#####################################################


@pytest.fixture(scope="module")
def tgen(request):
    "Sets up the pytest environment"

    topodef = {"s1": ("r1")}
    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    # Initialize all routers.
    router_list = tgen.routers()
    for router in router_list.values():
        router.load_config(TopoRouter.RD_ZEBRA, "zebra.conf")
        router.load_config(TopoRouter.RD_SHARP)

    interface_add_metadata_tunnel(tgen.gears["r1"], "vxlan-meta")
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip("skipped because of previous test failure")


def test_zebra_netlink_batching(tgen):
    "Test the situation where dataplane fills netlink send buffer entirely."
    logger.info(
        "Test the situation where dataplane fills netlink send buffer entirely."
    )
    r1 = tgen.gears["r1"]

    # Reduce the size of the buffer to hit the limit.
    r1.vtysh_cmd("conf t\nzebra kernel netlink batch-tx-buf 256 256")

    entry = {"r1-eth0": {"addresses": ["192.168.1.1/24"]}}
    ok = topotest.router_json_cmp_retry(r1, "show int brief json", entry, False, 30)
    assert ok, '"r1" Address not installed yet'

    count = 100
    r1.vtysh_cmd("sharp install routes 2.1.3.7 nexthop 192.168.1.1 " + str(count))

    # Generate expected results
    entry = {
        "protocol": "sharp",
        "distance": 150,
        "metric": 0,
        "installed": True,
        "table": 254,
        "nexthops": [
            {
                "fib": True,
                "ip": "192.168.1.1",
                "afi": "ipv4",
                "interfaceName": "r1-eth0",
                "active": True,
                "weight": 1,
            }
        ],
    }

    match = {}
    base = int(ipaddress.ip_address("2.1.3.7"))
    for i in range(base, base + count):
        pfx = str(ipaddress.ip_network((i, 32)))
        match[pfx] = [dict(entry, prefix=pfx)]

    ok = topotest.router_json_cmp_retry(r1, "show ip route json", match, False, 30)
    assert ok, '"r1" JSON output mismatches'

    r1.vtysh_cmd("sharp remove routes 2.1.3.7 " + str(count))


@pytest.mark.parametrize("multipath", [False, True], ids=["singlepath", "multipath"])
def test_zebra_netlink_rta_via(tgen, multipath):
    """IPv4 routes retain IPv6 gateways received in RTA_VIA."""
    r1 = tgen.gears["r1"]
    prefix = "198.51.100.0/24"
    gateways = ["fe80::2", "fe80::3"] if multipath else ["fe80::2"]
    nexthops = [
        {
            "ip": gateway,
            "afi": "ipv6",
            "interfaceName": "r1-eth0",
            "onLink": True,
            "source": "192.168.1.1",
        }
        for gateway in gateways
    ]

    r1.cmd_raises(
        "ip -4 route replace {} proto 99 src 192.168.1.1 {}".format(
            prefix,
            " ".join(
                "{}via inet6 {} dev r1-eth0 onlink".format(
                    "nexthop " if multipath else "", gateway
                )
                for gateway in gateways
            ),
        )
    )
    try:
        expected = {
            prefix: [
                {
                    "protocol": "kernel",
                    "nexthops": nexthops,
                }
            ]
        }
        ok = topotest.router_json_cmp_retry(
            r1, "show ip route {} json".format(prefix), expected, False, 30
        )
        assert ok, "IPv6 gateways from RTA_VIA were not retained"

        output = r1.vtysh_cmd("show ip route {}".format(prefix))
        assert output.count(", src 192.168.1.1") == len(gateways), output
        assert "c0a8:101::" not in output, output

        output = r1.vtysh_cmd("show ip zebra route dump")
        route_dump = output.split("Route: {}\n".format(prefix), 1)
        assert len(route_dump) == 2, output
        route_dump = route_dump[1].split("\nRoute:", 1)[0]
        assert route_dump.count("source: 192.168.1.1\n") == len(gateways), route_dump
        assert "c0a8:101::" not in route_dump, route_dump

        route = r1.vtysh_cmd("show ip route {} json".format(prefix), isjson=True)
        nhg_id = route[prefix][0]["nexthopGroupId"]
        groups = r1.vtysh_cmd(
            "show nexthop-group rib {} json".format(nhg_id), isjson=True
        )
        group = groups[str(nhg_id)]
        assert topotest.json_cmp(group, {"nexthops": nexthops}) is None
        output = r1.vtysh_cmd("show nexthop-group rib {}".format(nhg_id))
        assert output.count(", src 192.168.1.1") == len(gateways), output

        # Leaf entries also need the source family without a route node.
        for leaf_id in group.get("depends", []):
            leaf = r1.vtysh_cmd(
                "show nexthop-group rib {} json".format(leaf_id), isjson=True
            )[str(leaf_id)]
            assert leaf["nexthops"][0]["source"] == "192.168.1.1", leaf
            output = r1.vtysh_cmd("show nexthop-group rib {}".format(leaf_id))
            assert ", src 192.168.1.1" in output, output
    finally:
        r1.run("ip -4 route del {}".format(prefix))


@pytest.mark.parametrize(
    "route_family,multipath",
    [("ipv4", False), ("ipv4", True), ("ipv6", False)],
    ids=["ipv4-singlepath", "ipv4-multipath", "ipv6-singlepath"],
)
@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_zebra_netlink_vxlan_encap(tgen, multipath, family, route_family):
    """VXLAN routes retain each VNI and the remote VTEP in the expected family."""
    r1 = tgen.gears["r1"]
    ipv4 = family == "ipv4"
    prefix = "203.0.113.0/24" if route_family == "ipv4" else "2001:db8:100::/64"
    remotes = ["192.168.1.2", "192.168.1.3"] if ipv4 else ["2001:db8::2", "2001:db8::3"]
    if not multipath:
        remotes = remotes[:1]
    nexthops = [
        {"dev": "vxlan-meta", "vni": 101 + i, "remote": remote}
        for i, remote in enumerate(remotes)
    ]
    kernel_route_add_tunnel(
        r1, prefix, nexthops, family=route_family, encap_family=family
    )
    try:
        expected = {
            prefix: [
                {
                    "protocol": "kernel",
                    "selected": True,
                    "nexthops": [
                        {
                            "ip": (
                                "::ffff:" + remote
                                if route_family == "ipv6" and ipv4
                                else remote
                            ),
                            "afi": "ipv6" if route_family == "ipv6" else family,
                            "interfaceName": "vxlan-meta",
                            "labels": [101 + i],
                        }
                        for i, remote in enumerate(remotes)
                    ],
                }
            ]
        }
        command = "show {} route {} json".format(
            "ip" if route_family == "ipv4" else "ipv6", prefix
        )
        assert topotest.router_json_cmp_retry(r1, command, expected, False, 30)
    finally:
        kernel_route_delete(r1, prefix, family=route_family)


@pytest.mark.parametrize(
    "device,family",
    [
        ("r1-eth0", "ipv4"),
        ("gre-meta", "ipv4"),
        ("geneve-meta", "ipv4"),
        ("erspan-meta", "ipv4"),
        ("r1-eth0", "ipv6"),
    ],
)
@pytest.mark.parametrize("multipath", [False, True], ids=["singlepath", "multipath"])
def test_zebra_netlink_non_vxlan_encap(tgen, device, family, multipath):
    """Other interfaces must not acquire a gateway or EVPN label from encap."""
    r1 = tgen.gears["r1"]
    kinds = {"gre-meta": "gretap", "geneve-meta": "geneve", "erspan-meta": "erspan"}
    if device in kinds:
        try:
            interface_add_metadata_tunnel(r1, device, kinds[device])
        except KernelInterfaceUnsupportedError as exc:
            pytest.skip(str(exc))
    prefix = "203.0.114.0/24"
    remotes = (
        ["192.168.1.2", "192.168.1.3"]
        if family == "ipv4"
        else ["2001:db8::2", "2001:db8::3"]
    )
    if not multipath:
        remotes = remotes[:1]
    try:
        kernel_route_add_tunnel(
            r1,
            prefix,
            [
                {"dev": device, "vni": 101 + i, "remote": remote}
                for i, remote in enumerate(remotes)
            ],
            encap_family=family,
        )
        try:
            expected = {
                prefix: [
                    {
                        "protocol": "kernel",
                        "selected": True,
                        "nexthops": [
                            {"interfaceName": device, "ip": None, "labels": None}
                            for _ in remotes
                        ],
                    }
                ]
            }
            command = "show ip route {} json".format(prefix)
            assert topotest.router_json_cmp_retry(r1, command, expected, False, 30)
            actual = r1.vtysh_cmd(command, isjson=True)
            assert len(actual[prefix][0]["nexthops"]) == len(remotes), actual
            for nexthop in actual[prefix][0]["nexthops"]:
                assert "ip" not in nexthop and "labels" not in nexthop, actual
        finally:
            kernel_route_delete(r1, prefix)
    finally:
        if device in kinds:
            interface_delete(r1, device)


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
@pytest.mark.parametrize("mode", ["singlepath", "multipath", "mixed"])
def test_zebra_netlink_encap_explicit_gateway(tgen, family, mode):
    """Rejecting non-VXLAN encap must preserve each explicitly supplied gateway."""
    r1 = tgen.gears["r1"]
    prefix = "203.0.116.0/24"
    gateways = ["192.168.1.2", "192.168.1.3"]
    remote = "198.51.100.2" if family == "ipv4" else "2001:db8::2"
    if mode == "singlepath":
        gateways = gateways[:1]
    nexthops = [
        {"dev": "r1-eth0", "vni": 101, "remote": remote, "gateway": gateway}
        for gateway in gateways
    ]
    if mode == "mixed":
        del nexthops[1]["gateway"]
    kernel_route_add_tunnel(
        r1,
        prefix,
        nexthops,
        encap_family=family,
    )
    try:
        expected = {
            prefix: [
                {
                    "protocol": "kernel",
                    "selected": True,
                    "nexthops": [
                        {
                            "interfaceName": "r1-eth0",
                            "ip": nh.get("gateway"),
                            "labels": None,
                        }
                        for nh in nexthops
                    ],
                }
            ]
        }
        assert topotest.router_json_cmp_retry(
            r1, "show ip route {} json".format(prefix), expected, False, 30
        )
    finally:
        kernel_route_delete(r1, prefix)


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
@pytest.mark.parametrize("multipath", [False, True])
def test_zebra_netlink_unspecified_vtep(tgen, family, multipath):
    """A tunnel with no destination must stay an interface nexthop."""
    r1 = tgen.gears["r1"]
    prefix = "203.0.115.0/24"
    nexthops = [{"dev": "vxlan-meta", "vni": 101}]
    if multipath:
        nexthops.append({"dev": "vxlan-meta", "vni": 102})
    kernel_route_add_tunnel(r1, prefix, nexthops, encap_family=family)
    try:
        expected = {
            prefix: [
                {
                    "protocol": "kernel",
                    "selected": True,
                    "nexthops": [
                        {"interfaceName": nh["dev"], "ip": None, "labels": None}
                        for nh in nexthops
                    ],
                }
            ]
        }
        command = "show ip route {} json".format(prefix)
        assert topotest.router_json_cmp_retry(r1, command, expected, False, 30)
        route = r1.vtysh_cmd(command, isjson=True)
        actual_nexthops = route[prefix][0]["nexthops"]
        expected_nexthops = expected[prefix][0]["nexthops"]
        assert len(actual_nexthops) == len(expected_nexthops), route
        for actual_nh, expected_nh in zip(actual_nexthops, expected_nexthops):
            result = topotest.json_cmp(actual_nh, expected_nh)
            assert result is None, result
    finally:
        kernel_route_delete(r1, prefix)


@pytest.mark.parametrize("device", ["vxlan-meta", "r1-eth0"])
@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
@pytest.mark.parametrize("encap_family", ["ipv4", "ipv6"])
@pytest.mark.parametrize("remote_present", [True, False], ids=["remote", "unspecified"])
def test_zebra_netlink_vxlan_nexthop_object(
    tgen, device, family, encap_family, remote_present
):
    """Only VXLAN objects with a remote gateway retain EVPN labels."""
    r1 = tgen.gears["r1"]
    nexthop_id = 42000
    remote = (
        ("192.168.1.2" if encap_family == "ipv4" else "2001:db8::2")
        if remote_present
        else None
    )
    kernel_nexthop_add_tunnel(
        r1, nexthop_id, device, 101, remote, family=family, encap_family=encap_family
    )
    try:
        expected_nh = {
            "interfaceName": device,
            "labels": [101] if device == "vxlan-meta" and remote else None,
        }
        if remote and device == "vxlan-meta":
            expected_nh.update(
                {
                    "ip": (
                        "::ffff:" + remote
                        if family == "ipv6" and encap_family == "ipv4"
                        else remote
                    ),
                    "afi": "ipv6" if family == "ipv6" else encap_family,
                }
            )
        else:
            expected_nh["ip"] = None
        expected = {str(nexthop_id): {"nexthops": [expected_nh]}}
        assert topotest.router_json_cmp_retry(
            r1, "show nexthop-group rib {} json".format(nexthop_id), expected, False, 30
        )
    finally:
        kernel_nexthop_delete(r1, nexthop_id)


def test_zebra_netlink_nexthop_encap_explicit_gateway(tgen):
    """Non-VXLAN nexthop imports retain NHA_GATEWAY rather than the tunnel dst."""
    r1 = tgen.gears["r1"]
    nexthop_id = 42001
    kernel_nexthop_add_tunnel(
        r1, nexthop_id, "r1-eth0", 101, "198.51.100.2", gateway="192.168.1.2"
    )
    try:
        expected = {
            str(nexthop_id): {
                "nexthops": [
                    {"interfaceName": "r1-eth0", "ip": "192.168.1.2", "labels": None}
                ]
            }
        }
        assert topotest.router_json_cmp_retry(
            r1, "show nexthop-group rib {} json".format(nexthop_id), expected, False, 30
        )
    finally:
        kernel_nexthop_delete(r1, nexthop_id)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
