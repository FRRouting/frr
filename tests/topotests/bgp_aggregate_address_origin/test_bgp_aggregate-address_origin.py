#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# bgp_aggregate-address_origin.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2020 by
# Donatas Abraitis <donatas.abraitis@gmail.com>
#

"""
bgp_aggregate-address_origin.py:

Test if works the following commands:
router bgp 65031
  address-family ipv4 unicast
    aggregate-address 192.168.255.0/24 origin igp
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd, pytest.mark.freebsd]


def build_topo(tgen):
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_aggregate_address_origin():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r2"]

    def _bgp_converge(router):
        output = json.loads(router.vtysh_cmd("show ip bgp neighbor 192.168.255.1 json"))
        expected = {
            "192.168.255.1": {
                "bgpState": "Established",
                "addressFamilyInfo": {"ipv4Unicast": {"acceptedPrefixCounter": 3}},
            }
        }
        return topotest.json_cmp(output, expected)

    def _bgp_aggregate_address_has_metric(router):
        output = json.loads(router.vtysh_cmd("show ip bgp 172.16.255.0/24 json"))
        expected = {"paths": [{"origin": "IGP"}]}
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_converge, router)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)

    assert result is None, 'Failed to see bgp convergence in "{}"'.format(router)

    test_func = functools.partial(_bgp_aggregate_address_has_metric, router)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)

    assert (
        result is None
    ), 'Failed to see applied ORIGIN (igp) for aggregated prefix in "{}"'.format(router)


def test_bgp_show_aggregate_address():
    "Test the show bgp aggregate-address command."

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Wait for aggregate to be populated with routes and verify all fields
    def _check_aggregate_populated():
        output = json.loads(
            r1.vtysh_cmd("show bgp ipv4 unicast aggregate-address json")
        )
        expected = {
            "aggregates": {
                "172.16.255.0/24": {
                    "summaryOnly": False,
                    "asSet": False,
                    "origin": "igp",
                    "matchMed": False,
                    "matchingRouteCount": 1,
                },
            }
        }
        return topotest.json_cmp(output, expected)

    _, result = topotest.run_and_expect(
        _check_aggregate_populated, None, count=30, wait=1
    )
    assert result is None, "Aggregate 172.16.255.0/24 not populated as expected"

    # Test show specific aggregate prefix
    output = json.loads(
        r1.vtysh_cmd("show bgp ipv4 unicast aggregate-address 172.16.255.0/24 json")
    )
    expected = {
        "aggregates": {
            "172.16.255.0/24": {
                "summaryOnly": False,
                "origin": "igp",
            }
        }
    }
    result = topotest.json_cmp(output, expected)
    assert (
        result is None
    ), "show bgp aggregate-address prefix output mismatch: {}".format(result)

    # Test non-existent aggregate returns empty
    output = json.loads(
        r1.vtysh_cmd("show bgp ipv4 unicast aggregate-address 10.0.0.0/8 json")
    )
    expected = {"aggregates": {}}
    result = topotest.json_cmp(output, expected)
    assert result is None, "Non-existent aggregate should return empty aggregates"


def test_bgp_aggregate_address_router_id():
    "The aggregator and the VPN RD of the aggregate route use the new router-id."

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # r2 must have the aggregate route of r1, with this router-id as aggregator
    def _check_aggregator(router_id):
        expected = {
            "paths": [
                {
                    "valid": True,
                    "aggregatorAs": 65000,
                    "aggregatorId": router_id,
                    "peer": {"routerId": router_id},
                }
            ]
        }
        test_func = functools.partial(
            topotest.router_json_cmp,
            r2,
            "show bgp ipv4 unicast 172.16.255.0/24 json",
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "aggregator of 172.16.255.0/24 on r2 is not {}".format(
            router_id
        )

    # VRF RED imports the default VRF of r1, so r1 exports the aggregate route
    # to its VPN table. The RD comes from the router-id of r1. The VPN table
    # must have the route one time, with the RD of this router-id.
    def _check_vpn_rd(router_id):
        def _aggregate_in_vpn():
            output = r1.vtysh_cmd("show bgp ipv4 vpn json", isjson=True)
            rds = output.get("routes", {}).get("routeDistinguishers", {})
            found = {
                rd: len(routes["172.16.255.0/24"])
                for rd, routes in rds.items()
                if "172.16.255.0/24" in routes
            }
            if list(found.values()) == [1] and list(found)[0].startswith(
                router_id + ":"
            ):
                return None
            return "172.16.255.0/24 in the VPN table of r1, paths per RD: {}".format(
                found
            )

        _, result = topotest.run_and_expect(_aggregate_in_vpn, None, count=60, wait=1)
        assert result is None, result

    step("The aggregator and the RD use the router-id from zebra")
    _check_aggregator("172.16.255.254")
    _check_vpn_rd("172.16.255.254")

    step("Configure a router-id on r1: the aggregator and the RD must change")
    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65000
            bgp router-id 192.0.2.1
    """
    )
    _check_aggregator("192.0.2.1")
    _check_vpn_rd("192.0.2.1")

    step("Remove the router-id of r1: the aggregator and the RD must change back")
    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65000
            no bgp router-id
    """
    )
    _check_aggregator("172.16.255.254")
    _check_vpn_rd("172.16.255.254")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
