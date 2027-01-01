#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2025 by
# Donatas Abraitis <donatas@opensourcerouting.org>

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def setup_module(mod):
    topodef = {
        "s1": ("r1", "r2"),
        "s2": ("r2", "r3", "r4", "r5"),
        "s3": ("r1", "r6"),
        "s4": ("r6", "r7"),
        "s5": ("r6", "r8"),
    }
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_r6_peers():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r6 = tgen.gears["r6"]

    def _bgp_r6_peers_check():
        output = json.loads(r6.vtysh_cmd("show bgp ipv4 uni summ json"))
        expected = {
            "peers": {
                "10.255.16.1": {
                    "state": "Idle (Admin)",
                    "peerState": "Admin",
                },
                "10.255.67.7": {
                    "hostname": "r7",
                    "remoteAs": 65007,
                    "state": "Established",
                    "peerState": "OK",
                },
                "10.255.68.8": {
                    "hostname": "r8",
                    "remoteAs": 65008,
                    "state": "Established",
                    "peerState": "OK",
                },
            },
            "totalPeers": 3,
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_r6_peers_check)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r6 does not have expected peer states (r7/r8 Established, r1 Idle)"

    r6.vtysh_cmd(
        """
        configure terminal
        router bgp 65006
        no neighbor 10.255.16.1 shutdown
        """
    )

    def _bgp_r6_r1_established():
        output = json.loads(r6.vtysh_cmd("show bgp ipv4 uni summ json"))
        expected = {
            "peers": {
                "10.255.16.1": {
                    "hostname": "r1",
                    "remoteAs": 65001,
                    "state": "Established",
                    "peerState": "OK",
                },
            },
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_r6_r1_established)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1 did not reach Established state on r6"


def test_bgp_nhc():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _bgp_converge():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 json detail"))
        expected = {
            "routes": {
                "10.0.0.1/32": {
                    "pathCount": 2,
                    "paths": [
                        {
                            "nextNextHopNodes": [
                                "10.255.0.3",
                                "10.255.0.4",
                                "10.255.0.5",
                            ],
                        },
                        {
                            "nextNextHopNodes": ["10.255.0.7", "10.255.0.8"],
                        },
                    ],
                },
                "10.0.0.2/32": {
                    "pathCount": 1,
                    "paths": [
                        {
                            "bgpId": "10.255.0.2",
                            # local-as towards r1
                            "bgpIdAs": 65020,
                        }
                    ],
                },
                "10.0.0.3/32": {
                    "pathCount": 1,
                    "paths": [
                        {
                            "bgpId": "10.255.0.2",
                            "bgpIdAs": 65020,
                            "nextNextHopNodes": None,
                        }
                    ],
                },
            },
            "totalRoutes": 3,
            "totalPaths": 4,
        }

        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_converge,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't see NHC attributes as expected"

    def check_weighted_ecmp_with_nnhn():
        output = json.loads(r1.vtysh_cmd("show ip route 10.0.0.1/32 json"))
        expected = {
            "10.0.0.1/32": [
                {
                    "nexthops": [
                        {"ip": "10.255.16.6", "weight": 170},
                        {"ip": "10.255.0.2", "weight": 255},
                    ]
                }
            ]
        }

        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        check_weighted_ecmp_with_nnhn,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't see weighted ECMP with NNHN as expected"


def test_bgp_nhc_third_party_next_hop():
    "r3 stays the next hop on the network it shares with r2 and r4"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r4 = tgen.gears["r4"]

    def _bgp_check_bgpid():
        output = json.loads(r4.vtysh_cmd("show bgp ipv4 json detail"))
        expected = {
            "routes": {
                "10.0.0.2/32": {
                    "paths": [
                        {
                            "bgpId": "10.255.0.2",
                            "bgpIdAs": 65002,
                            "nexthops": [{"ip": "10.254.0.2"}],
                        }
                    ],
                },
                "10.0.0.3/32": {
                    "paths": [
                        {
                            "bgpId": "10.255.0.3",
                            "bgpIdAs": 65003,
                            "nexthops": [{"ip": "10.254.0.3"}],
                        }
                    ],
                },
            },
        }

        return topotest.json_cmp(output, expected)

    test_func = functools.partial(_bgp_check_bgpid)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "r2 does not send the NHC of the next hop to r4"


def _check_nnhn_of_r6(expected):
    output = json.loads(
        get_topogen().gears["r1"].vtysh_cmd("show bgp ipv4 10.0.0.1/32 json")
    )
    found = [
        path.get("nextNextHopNodes")
        for path in output.get("paths", [])
        if path["peer"]["peerId"] == "10.255.16.6"
    ]
    return None if found == [expected] else found


def _expect_nnhn_of_r6(expected):
    test_func = functools.partial(_check_nnhn_of_r6, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "NNHN {} from r6, expected {}".format(result, expected)


def _start_r6_r1():
    "The session is shut down in the configuration file"
    get_topogen().gears["r6"].vtysh_cmd(
        """
        configure terminal
        router bgp 65006
        no neighbor 10.255.16.1 shutdown
        """
    )
    _expect_nnhn_of_r6(["10.255.0.7", "10.255.0.8"])


def test_bgp_nhc_multipath_change():
    "r6 sends its NNHN again, also to the group of neighbors with r7 and r8"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r6 = tgen.gears["r6"]
    r8 = tgen.gears["r8"]

    _start_r6_r1()

    def _one_subgroup():
        output = json.loads(r6.vtysh_cmd("show bgp ipv4 update-groups json"))
        groups = [group for vrf in output.values() for group in vrf.values()]
        found = [
            [len(subgroup["peers"]) for subgroup in group["subGroup"]]
            for group in groups
        ]
        return None if found == [[3]] else found

    test_func = functools.partial(_one_subgroup)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1, r7 and r8 are not in one subgroup: {}".format(result)

    for command, expected in (
        ("no network 10.0.0.1/32", None),
        ("network 10.0.0.1/32", ["10.255.0.7", "10.255.0.8"]),
    ):
        r8.vtysh_cmd(
            """
            configure terminal
            router bgp 65008
            address-family ipv4 unicast
            {}
            """.format(command)
        )
        _expect_nnhn_of_r6(expected)


def test_bgp_nhc_command_without_clear():
    "send-nexthop-characteristics applies to the sessions that are up"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r6 = tgen.gears["r6"]

    _start_r6_r1()

    def _dropped():
        output = json.loads(r1.vtysh_cmd("show bgp neighbors 10.255.16.6 json"))
        return output["10.255.16.6"]["connectionsDropped"]

    dropped = _dropped()

    for command, expected in (
        ("no neighbor fabric send-nexthop-characteristics", None),
        ("neighbor fabric send-nexthop-characteristics", ["10.255.0.7", "10.255.0.8"]),
    ):
        r6.vtysh_cmd(
            """
            configure terminal
            router bgp 65006
            {}
            """.format(command)
        )
        _expect_nnhn_of_r6(expected)

    assert _dropped() == dropped, "the session of r1 and r6 was reset"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
