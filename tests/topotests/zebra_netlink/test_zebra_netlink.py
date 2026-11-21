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


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
