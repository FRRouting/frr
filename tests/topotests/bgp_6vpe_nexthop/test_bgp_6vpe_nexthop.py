#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Demetrius Cassidy
#

"""
Test the nexthop bgpd announces for 6VPE and 6PE routes.

        lo 192.0.2.1                        lo 192.0.2.2
           2001:db8:ff::1                      2001:db8:ff::2
   +-----+ 10.0.12.1          10.0.12.2 +-----+
   | r1  +------------------------------+ r2  |  AS 65000
   +--+--+ 2001:db8:12::1  2001:db8:12::2 +-----+
      |  |
      |  | 10.0.13.1          10.0.13.3 +-----+
      |  +------------------------------+ r3  |  AS 65001
      |    2001:db8:13::1  2001:db8:13::3 +-----+
      |                                 lo 192.0.2.3
    vrf1 2001:db8:1::/64, 2001:db8:2::/64

r1 first announces its VPNv6 routes to r2 over an iBGP session between
their IPv6 loopbacks, with r1's global IPv6 address as the nexthop.
Removing and restoring r1's source address must recover that nexthop
without resetting the session, even though there is no link-local fallback.

The test then replaces that session with one between their IPv4
loopbacks, carrying VPNv6 and IPv6 unicast. The VPNv6 routes ride IPv4
LSPs, so their nexthop must be the IPv4-mapped IPv6 address
::ffff:192.0.2.1 (RFC 4659) even though r1's loopback has a global IPv6
address. An outbound route-map that sets the global nexthop of
2001:db8:2::/64 overrides the IPv4-mapped one. The IPv6 unicast routes
keep r1's global IPv6 address.

Then the session carries IPv6 labeled-unicast instead of IPv6 unicast.
Those 6PE routes must also carry ::ffff:192.0.2.1 (RFC 4798).

Last, r1 opens an eBGP session to r3 between their IPv4 loopbacks,
carrying VPNv6 and IPv6 labeled-unicast. r3 must receive r1's VPNv6
routes, and the 6PE route r1 learned from r2, with ::ffff:192.0.2.1.

The checks look only at the nexthop each update carries. No LSPs are
signalled, so the test does not check whether the paths resolve.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]


def build_topo(tgen):
    for rname in ["r1", "r2", "r3"]:
        tgen.add_router(rname)

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # The stub links of r1's VRF.
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.net.add_l3vrf("vrf1", 10)
    r1.net.attach_iface_to_l3vrf("r1-eth1", "vrf1")
    r1.net.attach_iface_to_l3vrf("r1-eth2", "vrf1")

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def _check_json(router, cmd, expected):
    test_func = functools.partial(topotest.router_json_cmp, router, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "{}: unexpected '{}':\n{}".format(router.name, cmd, result)


def test_ipv6_session():
    "r2 establishes the IPv6 loopback session with r1."
    tgen = get_topogen()

    expected = {"2001:db8:ff::1": {"bgpState": "Established"}}
    _check_json(tgen.gears["r2"], "show bgp neighbors json", expected)


def _check_ipv6_vpn_nexthop(router):
    expected = {
        "routes": {
            "routeDistinguishers": {
                "65000:1": {
                    "2001:db8:1::/64": [
                        {
                            "peerId": "2001:db8:ff::1",
                            "nexthops": [{"ip": "2001:db8:ff::1"}],
                        }
                    ]
                }
            }
        }
    }
    _check_json(router, "show bgp ipv6 vpn json", expected)


def test_ipv6_session_vpnv6_nexthop():
    "VPNv6 over the IPv6 loopback session keeps r1's global nexthop."
    _check_ipv6_vpn_nexthop(get_topogen().gears["r2"])


def test_ipv6_session_source_recovery():
    "Restore the loopback source nexthop without resetting the IPv6 session."
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    _check_ipv6_vpn_nexthop(r2)

    command = "show bgp neighbors 2001:db8:ff::2 json"
    expected_neighbor = {
        "2001:db8:ff::2": {
            "bgpState": "Established",
            "nexthopGlobal": "2001:db8:ff::1",
            "nexthopLocal": "::",
        }
    }
    _check_json(r1, command, expected_neighbor)
    neighbor = r1.vtysh_cmd(command, isjson=True)["2001:db8:ff::2"]
    for key in ("connectionsEstablished", "connectionsDropped"):
        expected_neighbor["2001:db8:ff::2"][key] = neighbor[key]

    remote_command = "show bgp neighbors 2001:db8:ff::1 json"
    remote = r2.vtysh_cmd(remote_command, isjson=True)["2001:db8:ff::1"]
    expected_remote = {
        "2001:db8:ff::1": {
            "bgpState": "Established",
            "connectionsEstablished": remote["connectionsEstablished"],
            "connectionsDropped": remote["connectionsDropped"],
        }
    }

    def _check_withdrawn():
        output = r2.vtysh_cmd("show bgp ipv6 vpn json", isjson=True)
        routes = output.get("routes", {}).get("routeDistinguishers", {})
        return topotest.json_cmp(routes.get("65000:1", {}), {"2001:db8:1::/64": None})

    try:
        # Prevent UPDATE encoding from converting the unspecified fallback to
        # an IPv4-mapped address before the source-address recovery is checked.
        r1.vtysh_cmd(
            """
            configure terminal
             route-map LOOPBACK-RECOVERY deny 10
             exit
             router bgp 65000
              address-family ipv6 vpn
               neighbor 2001:db8:ff::2 route-map LOOPBACK-RECOVERY out
            """
        )
        _, result = topotest.run_and_expect(_check_withdrawn, None, count=30, wait=1)
        assert result is None, "VPNv6 route was not withdrawn: {}".format(result)

        r1.vtysh_cmd(
            """
            configure terminal
             interface lo
              no ipv6 address 2001:db8:ff::1/128
            """
        )
        expected_neighbor["2001:db8:ff::2"]["nexthopGlobal"] = "::"
        _check_json(r1, command, expected_neighbor)

        r1.vtysh_cmd(
            """
            configure terminal
             interface lo
              ipv6 address 2001:db8:ff::1/128
            """
        )
        expected_neighbor["2001:db8:ff::2"]["nexthopGlobal"] = "2001:db8:ff::1"
        _check_json(r1, command, expected_neighbor)
    finally:
        r1.vtysh_cmd(
            """
            configure terminal
             interface lo
              ipv6 address 2001:db8:ff::1/128
             exit
             router bgp 65000
              address-family ipv6 vpn
               no neighbor 2001:db8:ff::2 route-map LOOPBACK-RECOVERY out
             exit
            exit
            no route-map LOOPBACK-RECOVERY
            """
        )

    _check_ipv6_vpn_nexthop(r2)
    _check_json(r1, command, expected_neighbor)
    _check_json(r2, remote_command, expected_remote)


def test_ipv4_session():
    "Replace the IPv6 loopback session with an IPv4 one carrying VPNv6 and IPv6 unicast."
    tgen = get_topogen()

    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
        ipv6 prefix-list GLOBAL-NH seq 5 permit 2001:db8:2::/64
        route-map VPN-OUT permit 10
         match ipv6 address prefix-list GLOBAL-NH
         set ipv6 next-hop global 2001:db8:ff::1
        exit
        route-map VPN-OUT permit 20
        exit
        router bgp 65000
         no neighbor 2001:db8:ff::2
         neighbor 192.0.2.2 remote-as 65000
         neighbor 192.0.2.2 update-source lo
         address-family ipv6 unicast
          neighbor 192.0.2.2 activate
         exit-address-family
         address-family ipv6 vpn
          neighbor 192.0.2.2 activate
          neighbor 192.0.2.2 route-map VPN-OUT out
         exit-address-family
        """
    )
    tgen.gears["r2"].vtysh_cmd(
        """
        configure terminal
        router bgp 65000
         no neighbor 2001:db8:ff::1
         neighbor 192.0.2.1 remote-as 65000
         neighbor 192.0.2.1 update-source lo
         address-family ipv6 unicast
          neighbor 192.0.2.1 activate
         exit-address-family
         address-family ipv6 vpn
          neighbor 192.0.2.1 activate
         exit-address-family
        """
    )

    expected = {
        "192.0.2.1": {"bgpState": "Established"},
        "2001:db8:ff::1": None,
    }
    _check_json(tgen.gears["r2"], "show bgp neighbors json", expected)


def test_ipv4_session_vpnv6_nexthop():
    "VPNv6 over the IPv4 loopback session carries the IPv4-mapped nexthop."
    tgen = get_topogen()

    expected = {
        "routes": {
            "routeDistinguishers": {
                "65000:1": {
                    "2001:db8:1::/64": [
                        {
                            "peerId": "192.0.2.1",
                            "nexthops": [{"ip": "::ffff:192.0.2.1"}],
                        }
                    ]
                }
            }
        }
    }
    _check_json(tgen.gears["r2"], "show bgp ipv6 vpn json", expected)


def test_ipv4_session_vpnv6_route_map_nexthop():
    "Over the IPv4 loopback session, an outbound route-map's global nexthop is sent unchanged."
    tgen = get_topogen()

    expected = {
        "routes": {
            "routeDistinguishers": {
                "65000:1": {
                    "2001:db8:2::/64": [
                        {
                            "peerId": "192.0.2.1",
                            "nexthops": [{"ip": "2001:db8:ff::1"}],
                        }
                    ]
                }
            }
        }
    }
    _check_json(tgen.gears["r2"], "show bgp ipv6 vpn json", expected)


def test_ipv4_session_ipv6_unicast_nexthop():
    "IPv6 unicast over the IPv4 loopback session keeps r1's global nexthop."
    tgen = get_topogen()

    expected = {
        "prefix": "2001:db8:11::/64",
        "paths": [
            {"peer": {"peerId": "192.0.2.1"}, "nexthops": [{"ip": "2001:db8:ff::1"}]}
        ],
    }
    _check_json(
        tgen.gears["r2"], "show bgp ipv6 unicast 2001:db8:11::/64 json", expected
    )


def test_ipv4_session_6pe_nexthop():
    "IPv6 labeled-unicast over the IPv4 loopback session carries the IPv4-mapped nexthop."
    tgen = get_topogen()

    for rname, peer in (("r1", "192.0.2.2"), ("r2", "192.0.2.1")):
        tgen.gears[rname].vtysh_cmd(
            f"""
            configure terminal
            router bgp 65000
             address-family ipv6 unicast
              no neighbor {peer} activate
             exit-address-family
             address-family ipv6 labeled-unicast
              neighbor {peer} activate
             exit-address-family
            """
        )

    expected = {
        "prefix": "2001:db8:11::/64",
        "paths": [
            {"peer": {"peerId": "192.0.2.1"}, "nexthops": [{"ip": "::ffff:192.0.2.1"}]}
        ],
    }
    _check_json(
        tgen.gears["r2"],
        "show bgp ipv6 labeled-unicast 2001:db8:11::/64 json",
        expected,
    )


def test_ebgp_session():
    "r1 opens an eBGP session to r3 between their IPv4 loopbacks."
    tgen = get_topogen()

    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
        router bgp 65000
         no bgp ebgp-requires-policy
         neighbor 192.0.2.3 remote-as 65001
         neighbor 192.0.2.3 ebgp-multihop 2
         neighbor 192.0.2.3 update-source lo
         address-family ipv6 vpn
          neighbor 192.0.2.3 activate
         exit-address-family
         address-family ipv6 labeled-unicast
          neighbor 192.0.2.3 activate
         exit-address-family
        """
    )

    expected = {"192.0.2.1": {"bgpState": "Established"}}
    _check_json(tgen.gears["r3"], "show bgp neighbors json", expected)


def test_ebgp_session_vpnv6_nexthop():
    "VPNv6 over the eBGP IPv4 loopback session carries the IPv4-mapped nexthop."
    tgen = get_topogen()

    expected = {
        "routes": {
            "routeDistinguishers": {
                "65000:1": {
                    "2001:db8:1::/64": [
                        {
                            "peerId": "192.0.2.1",
                            "nexthops": [{"ip": "::ffff:192.0.2.1"}],
                        }
                    ]
                }
            }
        }
    }
    _check_json(tgen.gears["r3"], "show bgp ipv6 vpn json", expected)


def test_ebgp_session_6pe_nexthop():
    "r1 sends the 6PE route it learned from r2 to r3 with the IPv4-mapped nexthop."
    tgen = get_topogen()

    expected = {
        "prefix": "2001:db8:22::/64",
        "paths": [
            {"peer": {"peerId": "192.0.2.1"}, "nexthops": [{"ip": "::ffff:192.0.2.1"}]}
        ],
    }
    _check_json(
        tgen.gears["r3"],
        "show bgp ipv6 labeled-unicast 2001:db8:22::/64 json",
        expected,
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
