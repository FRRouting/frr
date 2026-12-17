#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026, Palo Alto Networks, Inc.
# Enke Chen <enchen@paloaltonetworks.com>
#

"""
Test IBGP route-reflector link-local nexthop handling with nexthop-local unchanged.

Topology:

   r1 (AS 65000)      r3 (AS 65000)
   2001:db8:1::1      2001:db8:1::3
   lo: 2001:db8:f::1
          |                  |
          +--2001:db8:1::/64 (s1, r2-eth0: 2001:db8:1::2)--+
                         |
                        r2 (AS 65000, route-reflector)
                      eth1: 2001:db8:2::2
                         |
                   2001:db8:2::/64 (s2)
                         |
                        r4 (AS 65000)
                      eth0: 2001:db8:2::4

All sessions use link-local transport.  r2 is a route-reflector with
nexthop-local unchanged configured for r3 and r4.  r1 originates
2001:db8:f::1/128; its global nexthop is 2001:db8:1::1 (the connected
address on s1) and its link-local is the auto-assigned fe80:: address
on r1-eth0.

TC1 (test_bgp_ibgp_ll_nexthop_same_segment):
  r3 is on the same LAN (s1) as r1.  r2 must forward r1's original
  link-local to r3: the global nexthop (2001:db8:1::1) is on r2-eth0,
  which is also r3's peer interface, so the per-peer multiaccess check
  in bpacket_reformat_for_peer() succeeds and the LL is preserved.

TC2 (test_bgp_ibgp_ll_nexthop_different_segment):
  r4 is on a different segment (s2).  r2 must substitute its own
  link-local on eth1: 2001:db8:1::1 is not reachable via r2-eth1, so
  the multiaccess check fails and r2 uses its own link-local.

A separate topology is needed rather than extending bgp_ipv6_ebgp_nexthop
because that test uses EBGP sessions over global addresses.  This test
requires IBGP with a route-reflector, link-local transport sessions
(so bgp_multiaccess_check_v6() uses the interface-based fallback), and
nexthop-local unchanged (so the LL is carried in the shared attribute and
the per-peer decision is made in bpacket_reformat_for_peer()).  The BGP
sessions are configured dynamically after the routers start because the
link-local addresses are not known until the interfaces are up.
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    for rname in ["r1", "r2", "r3", "r4"]:
        tgen.add_router(rname)

    # Shared LAN: r1, r2, r3 on s1.
    s1 = tgen.add_switch("s1")
    s1.add_link(tgen.gears["r1"])
    s1.add_link(tgen.gears["r2"])
    s1.add_link(tgen.gears["r3"])

    # P2P: r2 -- r4 on s2.
    s2 = tgen.add_switch("s2")
    s2.add_link(tgen.gears["r2"])
    s2.add_link(tgen.gears["r4"])


def get_link_local(router, ifname):
    """Return the fe80 link-local address of router's interface."""
    out = router.vtysh_cmd("show interface %s json" % ifname, isjson=True)
    for address in out[ifname]["ipAddresses"]:
        if address["address"].startswith("fe80::"):
            return address["address"].split("/")[0]
    return None


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]
    r4 = tgen.gears["r4"]

    # Collect link-local addresses after interfaces are up.
    r1_ll = get_link_local(r1, "r1-eth0")
    r2_eth0_ll = get_link_local(r2, "r2-eth0")
    r2_eth1_ll = get_link_local(r2, "r2-eth1")
    r3_ll = get_link_local(r3, "r3-eth0")
    r4_ll = get_link_local(r4, "r4-eth0")

    # r1: peer with r2 via link-local.
    r1.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        " neighbor {} remote-as internal\n".format(r2_eth0_ll)
        + " neighbor {} interface r1-eth0\n".format(r2_eth0_ll)
        + " neighbor {} timers 1 3\n".format(r2_eth0_ll)
        + " neighbor {} timers connect 5\n".format(r2_eth0_ll)
        + " address-family ipv6 unicast\n"
        + "  neighbor {} activate\n".format(r2_eth0_ll)
        + " exit-address-family\n"
        "end"
    )

    # r2: route-reflector.  r3 and r4 are RR clients with nexthop-local
    # unchanged so that the LL is carried in the shared attribute and the
    # per-peer substitution decision is made in bpacket_reformat_for_peer().
    r2.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        " neighbor {} remote-as internal\n".format(r1_ll)
        + " neighbor {} interface r2-eth0\n".format(r1_ll)
        + " neighbor {} timers 1 3\n".format(r1_ll)
        + " neighbor {} timers connect 5\n".format(r1_ll)
        + " neighbor {} remote-as internal\n".format(r3_ll)
        + " neighbor {} interface r2-eth0\n".format(r3_ll)
        + " neighbor {} timers 1 3\n".format(r3_ll)
        + " neighbor {} timers connect 5\n".format(r3_ll)
        + " neighbor {} remote-as internal\n".format(r4_ll)
        + " neighbor {} interface r2-eth1\n".format(r4_ll)
        + " neighbor {} timers 1 3\n".format(r4_ll)
        + " neighbor {} timers connect 5\n".format(r4_ll)
        + " address-family ipv6 unicast\n"
        + "  neighbor {} activate\n".format(r1_ll)
        + "  neighbor {} activate\n".format(r3_ll)
        + "  neighbor {} route-reflector-client\n".format(r3_ll)
        + "  neighbor {} nexthop-local unchanged\n".format(r3_ll)
        + "  neighbor {} activate\n".format(r4_ll)
        + "  neighbor {} route-reflector-client\n".format(r4_ll)
        + "  neighbor {} nexthop-local unchanged\n".format(r4_ll)
        + " exit-address-family\n"
        "end"
    )

    # r3: peer with r2 via link-local.
    r3.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        " neighbor {} remote-as internal\n".format(r2_eth0_ll)
        + " neighbor {} interface r3-eth0\n".format(r2_eth0_ll)
        + " neighbor {} timers 1 3\n".format(r2_eth0_ll)
        + " neighbor {} timers connect 5\n".format(r2_eth0_ll)
        + " address-family ipv6 unicast\n"
        + "  neighbor {} activate\n".format(r2_eth0_ll)
        + " exit-address-family\n"
        "end"
    )

    # r4: peer with r2 via link-local.
    r4.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65000\n"
        " neighbor {} remote-as internal\n".format(r2_eth1_ll)
        + " neighbor {} interface r4-eth0\n".format(r2_eth1_ll)
        + " neighbor {} timers 1 3\n".format(r2_eth1_ll)
        + " neighbor {} timers connect 5\n".format(r2_eth1_ll)
        + " address-family ipv6 unicast\n"
        + "  neighbor {} activate\n".format(r2_eth1_ll)
        + " exit-address-family\n"
        "end"
    )


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_ibgp_ll_nexthop_same_segment():
    """r3 is on the same LAN (s1) as the route source r1.  r2 must reflect
    2001:db8:f::1/128 to r3 with r1's original link-local preserved.

    r1's global nexthop (2001:db8:1::1) is reachable via r2-eth0, which is
    also r3's peer interface, so bgp_multiaccess_check_v6() returns true and
    bpacket_reformat_for_peer() keeps the original LL unchanged."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    r1_ll = get_link_local(r1, "r1-eth0")

    def check_r3_same_segment():
        output = json.loads(
            r3.vtysh_cmd("show bgp ipv6 unicast 2001:db8:f::1/128 json")
        )
        expected = {
            "paths": [
                {
                    "nexthops": [
                        {
                            "ip": "2001:db8:1::1",
                            "afi": "ipv6",
                            "scope": "global",
                        },
                        {
                            "ip": r1_ll,
                            "afi": "ipv6",
                            "scope": "link-local",
                            "used": True,
                        },
                    ]
                }
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(check_r3_same_segment)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, (
        "r3 did not receive 2001:db8:f::1/128 with r1's original link-local"
    )


def test_bgp_ibgp_ll_nexthop_different_segment():
    """r4 is on a different segment (s2) from the route source r1.  r2 must
    reflect 2001:db8:f::1/128 to r4 with r2's own link-local on eth1.

    r1's global nexthop (2001:db8:1::1) is on s1 (r2-eth0), not on s2
    (r2-eth1), so bgp_multiaccess_check_v6() returns false and
    bpacket_reformat_for_peer() substitutes r2's own link-local on eth1."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r4 = tgen.gears["r4"]

    r2_eth1_ll = get_link_local(r2, "r2-eth1")

    def check_r4_different_segment():
        output = json.loads(
            r4.vtysh_cmd("show bgp ipv6 unicast 2001:db8:f::1/128 json")
        )
        expected = {
            "paths": [
                {
                    "nexthops": [
                        {
                            "ip": "2001:db8:1::1",
                            "afi": "ipv6",
                            "scope": "global",
                        },
                        {
                            "ip": r2_eth1_ll,
                            "afi": "ipv6",
                            "scope": "link-local",
                            "used": True,
                        },
                    ]
                }
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(check_r4_different_segment)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, (
        "r4 did not receive 2001:db8:f::1/128 with r2's own link-local on eth1"
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
