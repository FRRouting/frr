#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright 2026 6WIND S.A.
#

"""
Check that an IS-IS router without any IPv4 address advertises its SRGB
when an MPLS-TE router-address is configured (RFC 7981 appendix A), with
the IPv6 TE Router ID sub-TLV when the Router ID is 0.0.0.0.

    lo: 2001:db8::1      lo: 2001:db8::2      lo: 2001:db8::3
       +-----+              +-----+              +-----+
       | pe1 +--------------+  p  +--------------+ pe2 |
       +-----+              +-----+              +-----+

pe1 needs the SRGB of its nexthop p to compute the label of 2001:db8::3/128.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    create_address_on_interface,
    get_interface_in_kernel,
    retry,
    set_interface_dad_transmits,
    set_interface_egress_drop,
    shutdown_bringup_interface_in_kernel,
    step,
)
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.isisd]


def build_topo(tgen):
    for router in ("pe1", "p", "pe2"):
        tgen.add_router(router)

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["pe1"])
    switch.add_link(tgen.gears["p"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["p"])
    switch.add_link(tgen.gears["pe2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


@retry(retry_timeout=60)
def check_pe1_router_cap_and_label(router_cap, labels):
    pe1 = get_topogen().gears["pe1"]

    output = pe1.vtysh_cmd("show isis database detail p.00-00 json", isjson=True)
    expected = {
        "areas": [
            {
                "levels": [
                    {
                        "id": 2,
                        "lsps": [
                            {"lsp": {"id": "p.00-00"}, "routerCapability": router_cap}
                        ],
                    }
                ]
            }
        ]
    }
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return "p LSP: {}".format(result)

    output = pe1.vtysh_cmd("show ipv6 route 2001:db8::3/128 json", isjson=True)
    expected = {
        "2001:db8::3/128": [
            {"protocol": "isis", "selected": True, "nexthops": [{"labels": labels}]}
        ]
    }
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return "pe1 route to pe2: {}".format(result)

    return True


def test_isis_no_router_id():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Without router-id, p sends no router capability: no label to pe2")
    result = check_pe1_router_cap_and_label(None, None)
    assert result is True, result


def test_isis_mpls_te_ipv6_router_address():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Set an IPv6 TE router-address on p: router capability with id 0.0.0.0")
    tgen.gears["p"].vtysh_cmd(
        """
        configure terminal
         router isis 1
          mpls-te on
          mpls-te router-address ipv6 2001:db8::2
        """
    )
    result = check_pe1_router_cap_and_label(
        {"id": "0.0.0.0", "ipv6TeRouterId": "2001:db8::2"}, [20003]
    )
    assert result is True, result


def test_isis_mpls_te_ipv4_router_address():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Set an IPv4 TE router-address on p: router capability with this id")
    tgen.gears["p"].vtysh_cmd(
        """
        configure terminal
         router isis 1
          mpls-te router-address 10.0.0.2
        """
    )
    result = check_pe1_router_cap_and_label(
        {"id": "10.0.0.2", "ipv6TeRouterId": "2001:db8::2"}, [20003]
    )
    assert result is True, result


def pe1_ipv6_adj_sid():
    pe1 = get_topogen().gears["pe1"]
    output = pe1.vtysh_cmd("show mpls table json", isjson=True)
    for label, entry in output.items():
        if not 15000 <= int(label) < 16000:
            continue
        for nexthop in entry.get("nexthops", []):
            if nexthop.get("nexthop", "").startswith("fe80"):
                return True
    return False


def pe1_neighbor_up():
    return " Up " in get_topogen().gears["pe1"].vtysh_cmd("show isis neighbor")


def pe1_link_local_tentative():
    link = get_interface_in_kernel(get_topogen(), "pe1", "pe1-eth0")
    return any(
        info["scope"] == "link" and info.get("tentative") for info in link["addr_info"]
    )


def test_isis_ipv6_adj_sid_after_dad():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1 = tgen.gears["pe1"]
    p = tgen.gears["p"]

    step("Run IS-IS over IPv4 too between pe1 and p")
    create_address_on_interface(tgen, "pe1", "pe1-eth0", "10.0.1.1/24")
    create_address_on_interface(tgen, "p", "p-eth0", "10.0.1.2/24")
    pe1.vtysh_cmd("configure terminal\ninterface pe1-eth0\n ip router isis 1")
    p.vtysh_cmd("configure terminal\ninterface p-eth0\n ip router isis 1")
    result, _ = topotest.run_and_expect(pe1_ipv6_adj_sid, True, count=60, wait=1)
    assert result, "pe1 has no IPv6 adjacency-SID"

    step("Flap pe1-eth0 with a slow DAD: the adjacency comes up over IPv4 first")
    set_interface_dad_transmits(pe1, "pe1-eth0", 15)
    shutdown_bringup_interface_in_kernel(tgen, "pe1", "pe1-eth0", False, check=True)
    result, _ = topotest.run_and_expect(pe1_neighbor_up, False, count=20, wait=0.5)
    assert result, "pe1 adjacency did not go down"
    shutdown_bringup_interface_in_kernel(tgen, "pe1", "pe1-eth0", True, check=True)
    result, _ = topotest.run_and_expect(pe1_neighbor_up, True, count=20, wait=0.5)
    assert result, "pe1 adjacency did not come up"
    assert pe1_link_local_tentative(), "pe1 link-local is not tentative"
    assert not pe1_ipv6_adj_sid(), "pe1 has an IPv6 adjacency-SID before DAD"

    step("pe1 adds the IPv6 adjacency-SID once DAD completes")
    result, _ = topotest.run_and_expect(pe1_ipv6_adj_sid, True, count=60, wait=1)
    set_interface_dad_transmits(pe1, "pe1-eth0", 1)
    assert result, "pe1 has no IPv6 adjacency-SID after DAD"


def pe1_neighbor_initializing():
    output = get_topogen().gears["pe1"].vtysh_cmd("show isis neighbor")
    return " Initializing " in output


def p_neighbor_up():
    output = get_topogen().gears["p"].vtysh_cmd("show isis neighbor")
    return any(" Up " in line for line in output.splitlines() if "p-eth0" in line)


def test_isis_ipv6_adj_sid_dad_before_up():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1 = tgen.gears["pe1"]
    p = tgen.gears["p"]

    step("Drop what pe1 sends so that p takes the adjacency down")
    set_interface_egress_drop(pe1, "pe1-eth0", True)
    result, _ = topotest.run_and_expect(p_neighbor_up, False, count=60, wait=1)
    assert result, "p adjacency did not go down"

    step("Flap pe1-eth0 with a slow DAD: the adjacency stays initializing")
    set_interface_dad_transmits(pe1, "pe1-eth0", 15)
    shutdown_bringup_interface_in_kernel(tgen, "pe1", "pe1-eth0", False, check=True)
    shutdown_bringup_interface_in_kernel(tgen, "pe1", "pe1-eth0", True, check=True)
    result, _ = topotest.run_and_expect(
        pe1_neighbor_initializing, True, count=20, wait=0.5
    )
    assert result, "pe1 adjacency is not initializing"
    assert pe1_link_local_tentative(), "pe1 link-local is not tentative"

    step("DAD completes while the adjacency is initializing")
    result, _ = topotest.run_and_expect(
        pe1_link_local_tentative, False, count=60, wait=1
    )
    assert result, "pe1 link-local is still tentative"
    assert pe1_neighbor_initializing(), "pe1 adjacency is not initializing"

    step("pe1 has the IPv6 adjacency-SID once the adjacency comes up")
    set_interface_egress_drop(pe1, "pe1-eth0", False)
    set_interface_dad_transmits(pe1, "pe1-eth0", 1)
    result, _ = topotest.run_and_expect(pe1_neighbor_up, True, count=40, wait=0.5)
    assert result, "pe1 adjacency did not come up"
    result, _ = topotest.run_and_expect(pe1_ipv6_adj_sid, True, count=30, wait=1)
    assert result, "pe1 has no IPv6 adjacency-SID after the adjacency came up"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
