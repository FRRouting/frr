#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (c) 2026 6WIND

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger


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
        # ospfd prints the shared metric before bgpd supplies the full clause.
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            extra_daemons=["ospfd"] if rname == "r2" else None,
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_route_map_comm_list():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r1 = tgen.gears["r1"]

    def _bgp_converge():
        output = json.loads(r2.vtysh_cmd("show ip bgp neighbor 192.168.1.1 json"))

        expected = {
            "192.168.1.1": {
                "bgpState": "Established",
                "addressFamilyInfo": {
                    "ipv4Unicast": {
                        "acceptedPrefixCounter": 4,
                    }
                },
            }
        }
        return topotest.json_cmp(output, expected)

    # Function to verify BGP convergence and received communities
    def _verify_bgp_rib():
        output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast detail json"))

        # Case 1: test "set comm-list add" (10.1.1.0/24)
        expected = {
            "routes": {
                "10.1.1.0/24": [
                    {
                        "aspath": {"string": "65001"},
                        "community": {"list": ["65001:10", "65001:111"]},
                        "peer": {"peerId": "192.168.1.1", "hostname": "r1"},
                    }
                ]
            }
        }

        if topotest.json_cmp(output, expected) is not None:
            return "ADD case failed: expected communities no present for 10.1.1.0/24"

        # --- Case 2: test "set comm-list delete" (10.1.2.0/24) ---
        #  65001:99 must be removed and 65001:20 keep

        expected_1 = {
            "routes": {
                "10.1.2.0/24": [
                    {
                        "aspath": {"string": "65001"},
                        "community": {"list": ["65001:20"]},
                        "peer": {"peerId": "192.168.1.1", "hostname": "r1"},
                    }
                ]
            }
        }

        expected_2 = {
            "routes": {
                "10.1.2.0/24": [
                    {
                        "aspath": {"string": "65001"},
                        "community": {"list": ["65001:99"]},
                        "peer": {"peerId": "192.168.1.1", "hostname": "r1"},
                    }
                ]
            }
        }

        if (
            topotest.json_cmp(output, expected_1) is not None
            or topotest.json_cmp(output, expected_2) is None
        ):
            return "DELETE case failed: 65001:99 is not removed for 10.1.2.0/24"

        # --- Case 3: test "set comm-list replace" (10.1.3.0/24) ---
        #  65001:30 must be removed and only 65001:222 must be present

        expected_1 = {
            "routes": {
                "10.1.3.0/24": [
                    {
                        "aspath": {"string": "65001"},
                        "community": {"list": ["65001:222"]},
                        "peer": {"peerId": "192.168.1.1", "hostname": "r1"},
                    }
                ]
            }
        }

        expected_2 = {
            "routes": {
                "10.1.3.0/24": [
                    {
                        "aspath": {"string": "65001"},
                        "community": {"list": ["65001:30"]},
                        "peer": {"peerId": "192.168.1.1", "hostname": "r1"},
                    }
                ]
            }
        }

        # --- Case 4: test "set comm-list add + set comm-list del" (10.1.4.0/24) ---
        #  65001:99 must be removed and 65001:20 65001:30 65001:111 must be present

        expected_3 = {
            "routes": {
                "10.1.4.0/24": [
                    {
                        "aspath": {"string": "65001"},
                        "community": {"list": ["65001:20", "65001:30", "65001:111"]},
                        "peer": {"peerId": "192.168.1.1", "hostname": "r1"},
                    }
                ]
            }
        }

        expected_4 = {
            "routes": {
                "10.1.4.0/24": [
                    {
                        "aspath": {"string": "65001"},
                        "community": {"list": ["65001:99"]},
                        "peer": {"peerId": "192.168.1.1", "hostname": "r1"},
                    }
                ]
            }
        }

        if (
            topotest.json_cmp(output, expected_3) is not None
            or topotest.json_cmp(output, expected_4) is None
        ):
            return "ADD DEL case failed: 65001:30 is not replaced by 65001:222 for 10.1.3.0/24"

        return None

    test_func = functools.partial(_bgp_converge)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Can't converge initially"

    success, result = topotest.run_and_expect(_verify_bgp_rib, None, count=15, wait=1)
    assert result is None, "Failed"


def test_route_map_set_order():
    """Replay saved clauses and check the communities after replacing a rule."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    add = "set community 65001:99 65001:111 additive"
    delete = "set comm-list delete CL_DEL"
    r2.vtysh_cmd(
        f"""
        configure terminal
        route-map ADD_FIRST permit 10
         {add}
         {delete}
        exit
        route-map REPLACED permit 10
         set community 65001:99 additive
         {delete}
         {add}
        exit
        route-map SHARED permit 10
         set aigp-metric igp-metric
         set metric 100
        end
        """
    )

    running = r2.vtysh_cmd("show running-config")
    saved = []
    for name, expected in [
        ("ADD_FIRST", [add, delete]),
        ("REPLACED", [delete, add]),
        ("SHARED", ["set aigp-metric igp-metric", "set metric 100"]),
    ]:
        header = f"route-map {name} permit 10"
        clause = running.split(header + "\n", 1)[1].split("\nexit", 1)[0]
        actions = [
            line.strip() for line in clause.splitlines() if line.startswith(" set ")
        ]
        assert actions == expected, clause
        saved.append(f"{header}\n{clause}\nexit")

    # Delete the clauses first so that the original rules cannot mask a
    # different order in the saved configuration.
    r2.vtysh_cmd(
        """
        configure terminal
        no route-map ADD_FIRST
        no route-map REPLACED
        no route-map SHARED
        end
        """
    )
    r2.vtysh_cmd("configure terminal\n" + "\n".join(saved) + "\nend")
    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
         address-family ipv4 unicast
          network 192.0.2.0/24 route-map ADD_FIRST
          network 198.51.100.0/24 route-map REPLACED
        end
        """
    )

    def check_communities():
        for prefix, expected in [
            ("192.0.2.0/24", ["65001:111"]),
            ("198.51.100.0/24", ["65001:99", "65001:111"]),
        ]:
            route = r2.vtysh_cmd(f"show bgp ipv4 unicast {prefix} json", isjson=True)
            paths = route.get("paths", [])
            if not paths or paths[0].get("community", {}).get("list") != expected:
                return route
        return None

    success, result = topotest.run_and_expect(check_communities, None, count=15, wait=1)
    assert success, result



def test_bgp_route_map_comm_list_update():
    """
    Changing a community-list referenced only by a `set comm-list replace`
    action must re-evaluate existing routes through the route-map dependency
    path.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def _route_communities(expected):
        output = json.loads(
            r2.vtysh_cmd("show bgp ipv4 unicast 10.1.3.0/24 json")
        )
        paths = output.get("paths", [])
        if not paths:
            return "no paths in output"
        communities = paths[0].get("community", {}).get("list", [])
        if communities != expected:
            return "expected {}, got {}".format(expected, communities)
        return None

    def _wait_for(communities):
        def check():
            return _route_communities(communities)

        _, result = topotest.run_and_expect(check, None, count=60, wait=0.5)
        return result

    # Initial CL_REP={65001:222}.
    assert _wait_for(["65001:222"]) is None, "Initial communities did not converge"

    # CL_REP is referenced only by `set comm-list replace CL_REP`.
    r2.vtysh_cmd(
        "configure terminal\n"
        "bgp community-list standard CL_REP seq 10 permit 65001:223\n"
        "end\n"
    )
    assert (
        _wait_for(["65001:222", "65001:223"]) is None
    ), "Updating CL_REP did not re-evaluate the set comm-list route-map"

    r2.vtysh_cmd(
        "configure terminal\n"
        "no bgp community-list standard CL_REP seq 10 permit 65001:223\n"
        "end\n"
    )
    assert (
        _wait_for(["65001:222"]) is None
    ), "Removing the CL_REP entry did not re-evaluate the set comm-list route-map"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__]))
