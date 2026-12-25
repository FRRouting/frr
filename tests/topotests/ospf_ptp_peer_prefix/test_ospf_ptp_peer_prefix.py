#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
test_ospf_ptp_peer_prefix.py: OSPF on numbered point-to-point links that
use peer addresses.

    +----+  10.0.12.1 peer 10.0.12.2/30   +----+
    | r1 |--------------------------------| r2 |
    +----+  10.0.12.2 peer 10.0.12.1/30   +----+

The local address is a /32 and the subnet prefix length (/30) is on the
peer side. Such a link is numbered: zebra must not flag the address as
unnumbered, the router-LSA must describe a numbered point-to-point link
(interface address as link data, plus a stub network), and the OSPF Hello
must carry the /30 netmask.
"""

import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.ospfd]


def build_topo(tgen):
    "Build function"

    tgen.add_router("r1")
    tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module():
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def test_zebra_peer_address_numbered():
    "The peer-addressed /30 link must not be flagged unnumbered"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for n in (1, 2):
        router = tgen.gears["r{}".format(n)]
        ifname = "r{}-eth0".format(n)
        expected = {
            ifname: {
                "ipAddresses": [
                    {
                        "address": "10.0.12.{}/32".format(n),
                        "peer": "10.0.12.{}/30".format(3 - n),
                        "unnumbered": False,
                    }
                ]
            }
        }
        test_func = partial(
            topotest.router_json_cmp,
            router,
            "show interface {} json".format(ifname),
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "{}: {} flagged unnumbered or peer prefix lost".format(
            router.name, ifname
        )


def test_ospf_adjacency():
    "OSPF adjacency must reach Full"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for n in (1, 2):
        router = tgen.gears["r{}".format(n)]
        expected = {
            "neighbors": {"10.0.255.{}".format(3 - n): [{"nbrState": "Full/-"}]}
        }
        test_func = partial(
            topotest.router_json_cmp, router, "show ip ospf neighbor json", expected
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "{}: OSPF adjacency not Full".format(router.name)


def test_ospf_router_lsa_numbered():
    "The router-LSA must describe a numbered link (interface address, stub)"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    expected = {
        "routerLinkStates": {
            "areas": {
                "0.0.0.0": [
                    {
                        "linkStateId": "10.0.255.1",
                        "numOfLinks": 2,
                        "routerLinks": {
                            "link0": {
                                "linkType": "another Router (point-to-point)",
                                "neighborRouterId": "10.0.255.2",
                                "routerInterfaceAddress": "10.0.12.1",
                            },
                            "link1": {
                                "linkType": "Stub Network",
                                "networkAddress": "10.0.12.2",
                                "networkMask": "255.255.255.255",
                            },
                        },
                    }
                ]
            }
        }
    }
    test_func = partial(
        topotest.router_json_cmp,
        router,
        "show ip ospf database router self-originate json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1: router-LSA does not describe a numbered link"


def test_ospf_hello_netmask():
    "The OSPF Hello must carry the /30 netmask, not /32 or 0.0.0.0"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Capture on r2 the Hello that r1 sends
    router = tgen.gears["r2"]
    mask = router.cmd(
        "python3 {} 10.0.12.1 10".format(os.path.join(CWD, "ospf_hello_mask.py"))
    ).strip()
    assert mask == "255.255.255.252", "r1: Hello netmask sent: {!r}".format(mask)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
