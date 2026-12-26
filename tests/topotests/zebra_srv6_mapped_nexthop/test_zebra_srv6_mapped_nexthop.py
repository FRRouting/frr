#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Demetrius Cassidy
#

"""
Test SRv6 L3VPN routes sent over IPv4 BGP sessions: that bgpd sends an
IPv6 loopback as the nexthop when it has one, and that zebra installs the
routes whose nexthop is an IPv4-mapped IPv6 address, and that they forward.

         ce2                                           ce3
          |  vrf1 2001:db8:2::/64                       |  vrf1 2001:db8:3::/64
        +-+---+  10.0.12.0/24       10.0.13.0/24     +--+--+
        | r2  +------------+     +-------------------+ r3  |
        +-----+ 2001:db8:12::/64 | 2001:db8:13::/64  +-----+
       192.0.2.2           |     |                  192.0.2.3
                         +-+-----+-+
                         |   r1    | 192.0.2.1, 2001:db8:ff::1
                         +-+-----+-+
     vrf1 2001:db8:1::/64  |     |  10.0.14.0/24
                          ce1    |  2001:db8:14::/64
                                 |                   +-----+
                                 +-------------------+ r4  | AS 65001
                                                     +--+--+
                                                    192.0.2.4
                                                        |  vrf1 2001:db8:4::/64
                                                       ce4

r1 peers with r2 and r3 over iBGP, and with r4 in AS 65001 over multihop
eBGP, between IPv4 loopbacks for VPNv6, and each PE exports its vrf1
with an SRv6 SID. The loopbacks of r2, r3 and r4 have no IPv6 address,
so bgpd sends their VPNv6 routes with the IPv4-mapped nexthops
::ffff:192.0.2.2, ::ffff:192.0.2.3 and ::ffff:192.0.2.4. r1 resolves
those nexthops through its IPv4 routes to the loopbacks. r2, r3 and r4
start zebra with --v6-with-v4-nexthops, which bgpd needs to bring up the
IPv6 address families without a local IPv6 address. A receiver needs no
option, so r1 runs without it.

r2's locator has a 16-bit function, so bgpd transposes the function into
the label field (RFC 9252 section 4). The locators of r3 and r4 have a
24-bit function, which a label cannot hold, so they send the whole SID
and the implicit-null label.

SRv6 encapsulation sends the packet to the SID, so these routes need no
MPLS label to forward. Each route must be installed with its SRv6
encapsulation, in zebra and in the kernel, and traffic must reach the
remote VRF. The PEs install End.DT6 SIDs in table mode, so traffic runs
between hosts behind the PEs, from ce1 to ce2, ce3 and ce4.

zebra activates a mapped nexthop on three paths: recursive resolution,
as for the BGP routes, resolution over a connected route, and onlink. r1
has an SRv6 route on each of the other two paths, to r2's link address
::ffff:10.0.12.2: one from sharpd, since FRR's BGP sends a link-local
nexthop over a direct session and staticd does not install a route to a
mapped gateway unless it is onlink, and a static onlink route.

r1's loopback has a global IPv6 address, so r1 sends its own SRv6 routes
with that address as the nexthop, not an IPv4-mapped one: an SRv6 route
rides no IPv4 LSP (RFC 9252). r2, r3 and r4 must receive r1's route with
the nexthop 2001:db8:ff::1.

test_zebra_srv6_mapped_nexthop_inline.py runs the same checks with kernel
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
from lib.common_config import required_linux_kernel_version
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.sharpd, pytest.mark.staticd]

PE_DAEMONS = [("zebra", "--v6-with-v4-nexthops"), "staticd", "bgpd"]
R1_DAEMONS = ["zebra", "staticd", "bgpd", "sharpd"]
CE_DAEMONS = ["zebra", "staticd"]

MPLS_LABEL_IMPLICIT_NULL = 3
# The label of r2's route: its 16-bit SID function, 1, transposed into the
# label field (RFC 9252 section 4).
R2_TRANSPOSED_LABEL = 16

# r1's VRF prefix and the nexthop it sends: its IPv6 loopback.
R1_PREFIX = "2001:db8:1::/64"
R1_NEXTHOP = "2001:db8:ff::1"

# SRv6 routes on r1 with r2's link address as a mapped nexthop, which zebra
# activates the two other ways: sharpd's route resolves over the connected
# route, and the static route in r1's frr.conf is onlink.
LOCAL_ROUTES = {"2001:db8:92::1/128": "sharp", "2001:db8:93::/64": "static"}

# Each remote PE: its mapped BGP nexthop, the interface r1 reaches it on,
# its VRF prefix, the address of the host behind it and the label of its
# route.
SENDERS = {
    "r2": {
        "nexthop": "::ffff:192.0.2.2",
        "dev": "r1-eth0",
        "prefix": "2001:db8:2::/64",
        "host": "2001:db8:2::2",
        "label": R2_TRANSPOSED_LABEL,
    },
    "r3": {
        "nexthop": "::ffff:192.0.2.3",
        "dev": "r1-eth1",
        "prefix": "2001:db8:3::/64",
        "host": "2001:db8:3::2",
        "label": MPLS_LABEL_IMPLICIT_NULL,
    },
    "r4": {
        "nexthop": "::ffff:192.0.2.4",
        "dev": "r1-eth3",
        "prefix": "2001:db8:4::/64",
        "host": "2001:db8:4::2",
        "label": MPLS_LABEL_IMPLICIT_NULL,
    },
}


def build_topo(tgen):
    for rname in ["r1", "r2", "r3", "r4", "ce1", "ce2", "ce3", "ce4"]:
        tgen.add_router(rname)

    # r1-eth0, r2-eth0
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # r1-eth1, r3-eth0
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])

    # One VRF link from each PE to its host: r1-eth2, r2-eth1, r3-eth1.
    for index, rname in enumerate(["r1", "r2", "r3"], start=1):
        switch = tgen.add_switch(f"s{index + 2}")
        switch.add_link(tgen.gears[rname])
        switch.add_link(tgen.gears[f"ce{index}"])

    # r1-eth3, r4-eth0
    switch = tgen.add_switch("s6")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r4"])

    # r4-eth1, ce4-eth0
    switch = tgen.add_switch("s7")
    switch.add_link(tgen.gears["r4"])
    switch.add_link(tgen.gears["ce4"])


def setup_routers(mod, nexthop_objects):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    # SRv6 End.DT6 into a VRF device.
    if required_linux_kernel_version("5.14") is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    tgen.nexthop_objects = nexthop_objects

    for rname, iface in [
        ("r1", "r1-eth2"),
        ("r2", "r2-eth1"),
        ("r3", "r3-eth1"),
        ("r4", "r4-eth1"),
    ]:
        net = tgen.gears[rname].net
        net.add_l3vrf("vrf1", 10)
        net.attach_iface_to_l3vrf(iface, "vrf1")

    for rname, router in tgen.routers().items():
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
        daemons = CE_DAEMONS if rname.startswith("ce") else PE_DAEMONS
        if rname == "r1":
            daemons = R1_DAEMONS
        router.load_frr_config(config, daemons=daemons)

    tgen.start_router()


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


def test_bgp_sessions():
    "r1 reaches each sender's IPv4 loopback and its VPNv6 sessions establish."
    router = get_topogen().gears["r1"]
    cmd = "show bgp summary json"
    for peer in ["192.0.2.2", "192.0.2.3", "192.0.2.4"]:
        expected = {"ipv6Vpn": {"peers": {peer: {"state": "Established"}}}}
        test_func = partial(topotest.router_json_cmp, router, cmd, expected)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "r1: unexpected '{}':\n{}".format(cmd, result)


@pytest.mark.parametrize("receiver", sorted(SENDERS))
def test_bgp_srv6_ipv6_nexthop(receiver):
    "r1 sends its SRv6 route over the IPv4 session with its IPv6 loopback as the nexthop."
    router = get_topogen().gears[receiver]
    cmd = f"show bgp vrf vrf1 ipv6 unicast {R1_PREFIX} json"
    expected = {"paths": [{"remoteSid": "*", "nexthops": [{"ip": R1_NEXTHOP}]}]}
    test_func = partial(topotest.router_json_cmp, router, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "{}: unexpected '{}':\n{}".format(receiver, cmd, result)


@pytest.mark.parametrize("sender", sorted(SENDERS))
def test_bgp_srv6_mapped_route(sender):
    "r1 imports each sender's route with an SRv6 SID, its label and the mapped nexthop."
    spec = SENDERS[sender]
    router = get_topogen().gears["r1"]
    cmd = f"show bgp vrf vrf1 ipv6 unicast {spec['prefix']} json"
    # The label decides whether zebra's nexthop has an MPLS label to push,
    # so each sender exercises one case.
    expected = {
        "paths": [
            {
                "valid": True,
                "bestpath": {"overall": True},
                "remoteSid": "*",
                "remoteLabels": [spec["label"]],
                "nexthops": [{"ip": spec["nexthop"]}],
            }
        ]
    }
    test_func = partial(topotest.router_json_cmp, router, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1: unexpected '{}':\n{}".format(cmd, result)


@pytest.mark.parametrize("sender", sorted(SENDERS))
def test_zebra_srv6_mapped_route_installed(sender):
    "zebra installs each sender's route with its SRv6 encapsulation."
    spec = SENDERS[sender]
    router = get_topogen().gears["r1"]
    cmd = f"show ipv6 route vrf vrf1 {spec['prefix']} json"
    expected = {
        spec["prefix"]: [
            {
                "protocol": "bgp",
                "selected": True,
                "installed": True,
                "nexthops": [
                    {
                        "active": True,
                        "fib": True,
                        "seg6": {"segs": "*"},
                    }
                ],
            }
        ]
    }
    test_func = partial(topotest.router_json_cmp, router, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1: unexpected '{}':\n{}".format(cmd, result)


@pytest.mark.parametrize("sender", sorted(SENDERS))
def test_kernel_srv6_mapped_route(sender):
    "Each sender's route is in r1's kernel VRF table with an SRv6 encapsulation."
    spec = SENDERS[sender]
    tgen = get_topogen()

    # SRv6 output routes by the outer SID, so any gateway form will do; the
    # route must leave through the interface the nexthop resolves on.
    expected = {
        "nexthop_object": tgen.nexthop_objects,
        "nexthops": [
            {
                "gateway": "*",
                "dev": spec["dev"],
                "encap": {"encap_type": "seg6", "mode": "encap", "segs": "*"},
                "onlink": "*",
            }
        ],
    }
    topotest.router_compare_kernel_route(
        "r1", spec["prefix"], expected, 60, 1, vrf="vrf1", family="ipv6"
    )


@pytest.mark.parametrize("prefix", sorted(LOCAL_ROUTES))
def test_zebra_srv6_local_mapped_route(prefix):
    "zebra installs an SRv6 route over r2's mapped link address."
    tgen = get_topogen()
    router = tgen.gears["r1"]
    protocol = LOCAL_ROUTES[prefix]
    if protocol == "sharp":
        router.vtysh_cmd(
            "sharp install seg6-routes 2001:db8:92::1 nexthop-seg6 ::ffff:10.0.12.2 "
            "encap 2001:db8:f2::100 1"
        )

    cmd = f"show ipv6 route {prefix} json"
    expected = {
        prefix: [
            {
                "protocol": protocol,
                "selected": True,
                "installed": True,
                "nexthops": [{"active": True, "fib": True, "seg6": {"segs": "*"}}],
            }
        ]
    }
    test_func = partial(topotest.router_json_cmp, router, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1: unexpected '{}':\n{}".format(cmd, result)

    expected = {
        "nexthop_object": tgen.nexthop_objects,
        "nexthops": [
            {
                "gateway": "*",
                "dev": "r1-eth0",
                "encap": {"encap_type": "seg6", "mode": "encap", "segs": "*"},
                "onlink": "*",
            }
        ],
    }
    topotest.router_compare_kernel_route("r1", prefix, expected, 60, 1, family="ipv6")


@pytest.mark.parametrize("sender", sorted(SENDERS))
def test_srv6_mapped_ping(sender):
    "IPv6 traffic forwards from ce1 to the host behind each sender over SRv6."
    address = SENDERS[sender]["host"]
    check_ping("ce1", address, True, 30, 1, source_addr="2001:db8:1::2")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
