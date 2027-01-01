#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Demetrius Cassidy
#

"""
Test 6VPE and 6PE: IPv6 routes whose BGP nexthop is an IPv4-mapped IPv6
address are installed in the kernel and forward over IPv4 MPLS.

    vrf1                                               vrf1
  2001:db8:1::/64                                 2001:db8:3::/64
  172.16.1.0/24                                   172.16.3.0/24
      |                                                 |
   +--+--+   10.0.12.0/24   +-----+   10.0.23.0/24   +--+--+
   | r1  +------------------+ r2  +------------------+ r3  |
   |     +------------------+     |                  +-----+
   +--+--+  10.0.112.0/24   +-----+                 192.0.2.3
      |    192.0.2.1        192.0.2.2
      | 10.0.14.0/24
   +--+----+
   | peer1 | ExaBGP: 2001:db8:4::4/128 via ::ffff:10.0.14.4
   +-------+

IS-IS with segment routing carries the IPv4 loopbacks, over two equal-cost
links between r1 and r2. r1 and r3 peer over iBGP between their IPv4
loopbacks for VPNv4 and VPNv6. Their loopbacks have only an IPv4 address
configured, so bgpd advertises the VPNv6 routes with the IPv4-mapped
nexthop ::ffff:<loopback>, the form 6VPE peers send (RFC 4659), and each
PE starts zebra with --v6-with-v4-nexthops so that bgpd brings up the
IPv6 address families without a local IPv6 address.

peer1 is a directly connected 6PE router (RFC 4798) on another BGP
implementation. Over eBGP IPv6 labeled-unicast, it sends its link's
IPv4-mapped address as the nexthop, which resolves through a connected
route. FRR itself sends a link-local nexthop there instead. sharpd on r1
installs an unlabeled route over the same nexthop, which zebra must leave
out of the kernel.

test_zebra_6vpe_mapped_nexthop_inline.py runs the same checks with kernel
nexthop objects disabled, so that zebra installs the nexthops inline.
"""

from functools import partial
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.checkping import check_ping
from lib.kernel_routes import kernel_route, kernel_routes
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.isisd,
    pytest.mark.sharpd,
    pytest.mark.staticd,
]

# The SR transport label towards each PE loopback: SRGB base plus index.
R1_TRANSPORT_LABEL = 16001
R3_TRANSPORT_LABEL = 16003
PEER1_LABEL = 100
IPV6_EXPLICIT_NULL = 2

# A mapped gateway is only reachable by MPLS output, so the kernel checks
# require an MPLS encapsulation. They accept any label stack in it.
MPLS_ENCAP = {"encap_type": "mpls", "dst": "*"}

PE_DAEMONS = [("zebra", "--v6-with-v4-nexthops"), "isisd", "bgpd"]
R1_DAEMONS = PE_DAEMONS + ["sharpd", "staticd"]


def build_topo(tgen):
    for rname in ["r1", "r2", "r3"]:
        tgen.add_router(rname)

    # r1-eth0, r2-eth0
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # r2-eth1, r3-eth0
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    # One stub VRF link on each PE: r1-eth1, r3-eth1.
    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r3"])

    # The second, equal-cost r1-r2 link: r1-eth2, r2-eth2.
    switch = tgen.add_switch("s5")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # The 6PE link: r1-eth3.
    switch = tgen.add_switch("s6")
    switch.add_link(tgen.gears["r1"])
    peer1 = tgen.add_exabgp_peer(
        "peer1", ip="10.0.14.4/24", defaultRoute="via 10.0.14.1"
    )
    switch.add_link(peer1)


def setup_routers(mod, nexthop_objects):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    # Skip before start_topology(): teardown_module() does not run after a
    # skip in setup_module(), so a started topology would be left behind.
    if not tgen.hasmpls:
        pytest.skip("MPLS not supported or disabled")

    tgen.start_topology()

    tgen.nexthop_objects = nexthop_objects

    for rname in ["r1", "r3"]:
        net = tgen.gears[rname].net
        net.add_l3vrf("vrf1", 10)
        net.attach_iface_to_l3vrf(f"{rname}-eth1", "vrf1")
    for rname, interfaces in [
        ("r1", ["r1-eth0", "r1-eth2"]),
        ("r2", ["r2-eth0", "r2-eth1", "r2-eth2"]),
        ("r3", ["r3-eth0"]),
    ]:
        tgen.gears[rname].enable_mpls_input(interfaces, raises=True)

    for rname, router in tgen.routers().items():
        daemons = {"r1": R1_DAEMONS, "r3": PE_DAEMONS}.get(rname)
        config = os.path.join(CWD, f"{rname}/frr.conf")
        if not nexthop_objects:
            # Disable kernel nexthop objects ahead of the router's frr.conf.
            inline = os.path.join(tgen.logdir, f"{rname}-inline.conf")
            with open(config, encoding="utf-8") as src, open(
                inline, "w", encoding="utf-8"
            ) as dst:
                dst.write("no zebra nexthop kernel enable\n!\n")
                dst.write(src.read())
            config = inline
        router.load_frr_config(config, daemons=daemons)

    tgen.start_router()

    peer1 = tgen.gears["peer1"]
    peer1.start(os.path.join(CWD, "peer1"), os.path.join(CWD, "exabgp.env"))


def setup_module(mod):
    setup_routers(mod, nexthop_objects=True)


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def test_isis_sr_transport():
    "Each PE reaches the other PE's loopback through its SR label."
    tgen = get_topogen()

    for rname, peer, label in [
        ("r1", "192.0.2.3/32", R3_TRANSPORT_LABEL),
        ("r3", "192.0.2.1/32", R1_TRANSPORT_LABEL),
    ]:
        logger.info("Checking the IS-IS route to %s on %s", peer, rname)
        expected = {
            peer: [
                {
                    "protocol": "isis",
                    "installed": True,
                    "nexthops": [{"fib": True, "labels": [label]}],
                }
            ]
        }
        cmd = f"show ip route {peer} json"
        router = tgen.gears[rname]
        test_func = partial(topotest.router_json_cmp, router, cmd, expected)
        _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
        assert result is None, "{}: unexpected '{}':\n{}".format(rname, cmd, result)


def test_bgp_vpnv6_mapped_nexthop():
    "Each PE receives the remote VPNv6 prefix with an IPv4-mapped nexthop."
    tgen = get_topogen()

    for rname, prefix, nexthop in [
        ("r1", "2001:db8:3::/64", "::ffff:192.0.2.3"),
        ("r3", "2001:db8:1::/64", "::ffff:192.0.2.1"),
    ]:
        expected = {
            "prefix": prefix,
            "paths": [{"valid": True, "nexthops": [{"ip": nexthop}]}],
        }
        cmd = f"show bgp vrf vrf1 ipv6 unicast {prefix} json"
        router = tgen.gears[rname]
        test_func = partial(topotest.router_json_cmp, router, cmd, expected)
        _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
        assert result is None, "{}: unexpected '{}':\n{}".format(rname, cmd, result)


def test_zebra_6vpe_route_installed():
    "Zebra resolves the mapped nexthop to onlink IPv6 nexthops and installs it."
    tgen = get_topogen()

    for rname, prefix, nexthop, resolved in [
        (
            "r1",
            "2001:db8:3::/64",
            "::ffff:192.0.2.3",
            [("::ffff:10.0.12.2", "r1-eth0"), ("::ffff:10.0.112.2", "r1-eth2")],
        ),
        (
            "r3",
            "2001:db8:1::/64",
            "::ffff:192.0.2.1",
            [("::ffff:10.0.23.2", "r3-eth0")],
        ),
    ]:
        logger.info("Checking zebra's route to %s on %s", prefix, rname)
        nexthops = [{"ip": nexthop, "afi": "ipv6", "recursive": True}]
        for gateway, interface in resolved:
            nexthops.append(
                {
                    "fib": True,
                    "ip": gateway,
                    "afi": "ipv6",
                    "interfaceName": interface,
                    "onLink": True,
                }
            )
        expected = {
            prefix: [
                {
                    "protocol": "bgp",
                    "selected": True,
                    "installed": True,
                    "nexthops": nexthops,
                }
            ]
        }
        cmd = f"show ipv6 route vrf vrf1 {prefix} json"
        router = tgen.gears[rname]
        test_func = partial(topotest.router_json_cmp, router, cmd, expected)
        _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
        assert result is None, "{}: unexpected '{}':\n{}".format(rname, cmd, result)


def test_kernel_6vpe_route():
    "The VPNv6 route is in each PE's kernel VRF table, over every equal-cost link."
    tgen = get_topogen()

    # An IPv4-mapped gateway has no IPv6 route, so its nexthop must be onlink.
    prefix = "2001:db8:3::/64"
    expected = {
        "nexthop_object": tgen.nexthop_objects,
        "nexthops": [
            {
                "gateway": "::ffff:10.0.12.2",
                "dev": "r1-eth0",
                "encap": MPLS_ENCAP,
                "onlink": True,
            },
            {
                "gateway": "::ffff:10.0.112.2",
                "dev": "r1-eth2",
                "encap": MPLS_ENCAP,
                "onlink": True,
            },
        ],
    }
    topotest.router_compare_kernel_route(
        "r1", prefix, expected, 60, 1, vrf="vrf1", family="ipv6"
    )

    prefix = "2001:db8:1::/64"
    expected = {
        "nexthop_object": tgen.nexthop_objects,
        "nexthops": [
            {
                "gateway": "::ffff:10.0.23.2",
                "dev": "r3-eth0",
                "encap": MPLS_ENCAP,
                "onlink": True,
            }
        ],
    }
    topotest.router_compare_kernel_route(
        "r3", prefix, expected, 60, 1, vrf="vrf1", family="ipv6"
    )


def test_vpnv6_ping():
    "IPv6 traffic forwards VRF to VRF over the IPv4 SR-MPLS transport."

    # Kernels before 6.10 would pick a source outside the VRF.
    check_ping(
        "r1", "2001:db8:3::1", True, 30, 1, source_addr="2001:db8:1::1", vrf="vrf1"
    )


def test_vpnv4_ping():
    "VPNv4 over the same transport keeps forwarding."
    tgen = get_topogen()

    prefix = "172.16.3.0/24"
    expected = {
        "nexthop_object": tgen.nexthop_objects,
        "nexthops": [
            {
                "gateway": "10.0.12.2",
                "dev": "r1-eth0",
                "encap": MPLS_ENCAP,
                "onlink": False,
            },
            {
                "gateway": "10.0.112.2",
                "dev": "r1-eth2",
                "encap": MPLS_ENCAP,
                "onlink": False,
            },
        ],
    }
    topotest.router_compare_kernel_route(
        "r1", prefix, expected, 60, 1, vrf="vrf1", family="ipv4"
    )
    check_ping("r1", "172.16.3.1", True, 30, 1, source_addr="172.16.1.1", vrf="vrf1")


def test_6pe_connected_route():
    """
    A 6PE route whose mapped nexthop is directly connected is installed onlink.
    zebra's own nexthop must not be onlink, or zebra would stop resolving the
    gateway again when the connected route changes.
    """
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    prefix = "2001:db8:4::4/128"

    cmd = f"show bgp ipv6 unicast {prefix} json"
    expected = {
        "prefix": prefix,
        "paths": [{"valid": True, "nexthops": [{"ip": "::ffff:10.0.14.4"}]}],
    }
    test_func = partial(topotest.router_json_cmp, r1, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "{}: unexpected '{}':\n{}".format("r1", cmd, result)

    expected = {
        prefix: [
            {
                "protocol": "bgp",
                "selected": True,
                "installed": True,
                "nexthops": [
                    {
                        "fib": True,
                        "ip": "::ffff:10.0.14.4",
                        "afi": "ipv6",
                        "interfaceName": "r1-eth3",
                        "labels": [PEER1_LABEL],
                        "onLink": None,
                    }
                ],
            }
        ]
    }
    cmd = f"show ipv6 route {prefix} json"
    test_func = partial(topotest.router_json_cmp, r1, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "{}: unexpected '{}':\n{}".format("r1", cmd, result)

    expected = {
        "nexthop_object": tgen.nexthop_objects,
        "nexthops": [
            {
                "gateway": "::ffff:10.0.14.4",
                "dev": "r1-eth3",
                "encap": MPLS_ENCAP,
                "onlink": True,
            }
        ],
    }
    topotest.router_compare_kernel_route("r1", prefix, expected, 60, 1, family="ipv6")


def test_6pe_explicit_null():
    "Explicit-null must count as a label, or standard 6PE routes go inactive."
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    prefix = "2001:db8:4::2/128"

    cmd = f"show bgp ipv6 unicast {prefix} json"
    expected = {
        "prefix": prefix,
        "paths": [{"valid": True, "nexthops": [{"ip": "::ffff:10.0.14.4"}]}],
    }
    test_func = partial(topotest.router_json_cmp, r1, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "{}: unexpected '{}':\n{}".format("r1", cmd, result)

    expected = {
        prefix: [
            {
                "protocol": "bgp",
                "selected": True,
                "installed": True,
                "nexthops": [
                    {
                        "fib": True,
                        "ip": "::ffff:10.0.14.4",
                        "interfaceName": "r1-eth3",
                        "labels": [IPV6_EXPLICIT_NULL],
                    }
                ],
            }
        ]
    }
    cmd = f"show ipv6 route {prefix} json"
    test_func = partial(topotest.router_json_cmp, r1, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "{}: unexpected '{}':\n{}".format("r1", cmd, result)

    expected = {
        "nexthop_object": tgen.nexthop_objects,
        "nexthops": [
            {
                "gateway": "::ffff:10.0.14.4",
                "dev": "r1-eth3",
                "encap": MPLS_ENCAP,
                "onlink": True,
            }
        ],
    }
    topotest.router_compare_kernel_route("r1", prefix, expected, 60, 1, family="ipv6")


def test_6pe_label_swap():
    """
    r1 passes peer1's 6PE route on to r3 with its own label, and r3 installs it
    over the SR transport. r1's label swap must go to peer1's IPv4 address: a
    swap via the mapped IPv6 address would use neighbour discovery.
    """
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]
    prefix = "2001:db8:4::4/128"

    cmd = f"show bgp ipv6 unicast {prefix} json"
    expected = {
        "prefix": prefix,
        "paths": [{"valid": True, "nexthops": [{"ip": "::ffff:192.0.2.1"}]}],
    }
    test_func = partial(topotest.router_json_cmp, r3, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "{}: unexpected '{}':\n{}".format("r3", cmd, result)

    cmd = f"show bgp ipv6 labeled-unicast {prefix} json"
    _, label = topotest.run_and_expect_type(
        lambda: next(
            (
                path["remoteLabels"][0]
                for path in r3.vtysh_cmd(cmd, isjson=True).get("paths", [])
                if path.get("remoteLabels")
            ),
            None,
        ),
        int,
        count=60,
        wait=1,
    )
    assert isinstance(label, int), f"r3: no label from r1 for {prefix}"

    expected = {
        "inLabel": label,
        "installed": True,
        "nexthops": [
            {
                "outLabel": PEER1_LABEL,
                "installed": True,
                "nexthop": "10.0.14.4",
                "interface": "r1-eth3",
            }
        ],
    }
    cmd = f"show mpls table {label} json"
    test_func = partial(topotest.router_json_cmp, r1, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "{}: unexpected '{}':\n{}".format("r1", cmd, result)

    expected = {
        "dst": str(label),
        "via": {"family": "inet", "host": "10.0.14.4"},
        "dev": "r1-eth3",
    }
    _, result = topotest.run_and_expect(
        lambda: topotest.json_cmp(kernel_routes(r1, family="mpls"), [expected]),
        None,
        count=30,
        wait=1,
    )
    assert result is None, f"r1: kernel label swap is wrong: {result}"

    expected = {
        "nexthop_object": tgen.nexthop_objects,
        "nexthops": [
            {
                "gateway": "::ffff:10.0.23.2",
                "dev": "r3-eth0",
                "encap": MPLS_ENCAP,
                "onlink": True,
            }
        ],
    }
    topotest.router_compare_kernel_route("r3", prefix, expected, 60, 1, family="ipv6")


def test_6pe_unlabeled_route_inactive():
    "An unlabeled route over a mapped nexthop must stay out of the kernel, onlink or not."
    tgen = get_topogen()
    r1 = tgen.gears["r1"]

    r1.vtysh_cmd("sharp install routes 2001:db8:5::5 nexthop ::ffff:10.0.14.4 1")
    r1.vtysh_cmd(
        "configure terminal\nipv6 route 2001:db8:6::6/128 ::ffff:10.0.14.4 r1-eth3 onlink"
    )

    for protocol, prefix in [
        ("sharp", "2001:db8:5::5/128"),
        ("static", "2001:db8:6::6/128"),
    ]:
        expected = {
            prefix: [
                {
                    "protocol": protocol,
                    "installed": None,
                    "nexthops": [{"ip": "::ffff:10.0.14.4", "active": None}],
                }
            ]
        }
        cmd = f"show ipv6 route {prefix} json"
        test_func = partial(topotest.router_json_cmp, r1, cmd, expected)
        _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
        assert result is None, "{}: unexpected '{}':\n{}".format("r1", cmd, result)
        route = kernel_route(r1, prefix, family="ipv6")
        assert route is None, f"{r1.name}: {prefix} is in the kernel: {route}"


def test_6pe_unlabeled_longest_match_inactive():
    """
    A mapped nexthop must resolve through the IPv4 route the FIB uses for its
    address. When that route has no label, a covering labeled route must not
    take over, since it leads out another link.
    """
    tgen = get_topogen()
    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "configure terminal\n"
        f"ip route 198.51.100.0/24 10.0.12.2 label {R3_TRANSPORT_LABEL}\n"
        "ip route 198.51.100.7/32 10.0.112.2"
    )
    for prefix in ["198.51.100.0/24", "198.51.100.7/32"]:
        expected = {prefix: [{"protocol": "static", "installed": True}]}
        cmd = f"show ip route {prefix} json"
        test_func = partial(topotest.router_json_cmp, r1, cmd, expected)
        _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
        assert result is None, "{}: unexpected '{}':\n{}".format("r1", cmd, result)

    r1.vtysh_cmd("sharp install routes 2001:db8:7::7 nexthop ::ffff:198.51.100.7 1")

    prefix = "2001:db8:7::7/128"
    expected = {
        prefix: [
            {
                "protocol": "sharp",
                "installed": None,
                "nexthops": [{"ip": "::ffff:198.51.100.7", "active": None}],
            }
        ]
    }
    cmd = f"show ipv6 route {prefix} json"
    test_func = partial(topotest.router_json_cmp, r1, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "{}: unexpected '{}':\n{}".format("r1", cmd, result)
    route = kernel_route(r1, prefix, family="ipv6")
    assert route is None, f"{r1.name}: {prefix} is in the kernel: {route}"


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
