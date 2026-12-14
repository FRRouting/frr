#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Nvidia Corporation
#

"""
Test that a change of "capability extended-nexthop" or "local-role" on a
peer-group, sent with the dynamic capability, reaches only the members that
take the setting from the group.

r1 has the peer-group PG with three members:
- r1-eth0 (r2): an interface neighbor, with its own extended-nexthop.
- 2001:db8:13::3 (r3): takes both settings from the group.
- 2001:db8:14::4 (r4): has its own extended-nexthop and local-role.

r2 ---- r1 ---- r3
        |
        r4
"""

import os
import sys
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

# router: (neighbor on r1, its neighbor r1, its interface to r1)
NEIGHBORS = {
    "r2": ("r1-eth0", "r2-eth0", "r2-eth0"),
    "r3": ("2001:db8:13::3", "2001:db8:13::1", "r3-eth0"),
    "r4": ("2001:db8:14::4", "2001:db8:14::1", "r4-eth0"),
}

ENHE_ON = {"neighborCapabilities": {"extendedNexthop": "advertisedAndReceived"}}
ROLE_OF_R4_ON_R1 = {"localRole": "customer"}
ROLE_OF_R1_ON_R4 = {"remoteRole": "customer"}


def build_topo(tgen):
    for routern in range(1, 5):
        tgen.add_router("r{}".format(routern))

    for routern in range(2, 5):
        switch = tgen.add_switch("s{}".format(routern))
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears["r{}".format(routern)])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def clear_message_stats(tgen):
    for rname in ("r2", "r3", "r4"):
        tgen.gears[rname].vtysh_cmd("clear bgp * message-stats")


def configure_r1(tgen, command):
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp
          {}
        """.format(
            command
        )
    )


def check_ipv4_route_from_r1(router, prefix, ifname):
    expected = {
        prefix: [
            {
                "protocol": "bgp",
                "selected": True,
                "installed": True,
                "nexthops": [
                    {
                        "fib": True,
                        "afi": "ipv6",
                        "interfaceName": ifname,
                        "active": True,
                    }
                ],
            }
        ]
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show ip route {} json".format(prefix),
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "{} cannot use {} of r1 with an IPv6 next hop".format(
        router.name, prefix
    )


def check_members_with_own_setting(tgen, marker, rnames, on_r1, on_member):
    """
    The members `rnames` must keep their setting, with no CAPABILITY message
    and no new session since the message statistics were cleared.

    A member that has the route `marker`, sent by r1 after its configuration
    change, has also read everything r1 sent before it.
    """
    r1 = tgen.gears["r1"]

    expected = {
        NEIGHBORS[rname][0]: {"bgpState": "Established", **on_r1} for rname in rnames
    }
    test_func = functools.partial(
        topotest.router_json_cmp, r1, "show bgp neighbors json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1 changed the setting of {}".format(rnames)

    r1.vtysh_cmd(
        """
        configure terminal
         interface lo
          ip address {}
        """.format(
            marker
        )
    )

    for rname in rnames:
        router = tgen.gears[rname]
        _, neighbor, ifname = NEIGHBORS[rname]

        test_func = functools.partial(
            topotest.router_json_cmp,
            router,
            "show bgp ipv4 unicast {} json".format(marker),
            {"prefix": marker},
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "{} did not get {} from r1".format(rname, marker)

        expected = {
            neighbor: {
                "bgpState": "Established",
                **on_member,
                "messageStats": {
                    "opensRecv": 0,
                    "notificationsRecv": 0,
                    "capabilityRecv": 0,
                },
            }
        }
        test_func = functools.partial(
            topotest.router_json_cmp,
            router,
            "show bgp neighbor {} json".format(neighbor),
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r1 changed its session with {}".format(rname)

        for prefix in ("10.0.0.1/32", marker):
            check_ipv4_route_from_r1(router, prefix, ifname)


def check_enhe_members_with_own_setting(tgen, marker):
    on_member = {
        "neighborCapabilities": {
            "dynamic": "advertisedAndReceived",
            "extendedNexthop": "advertisedAndReceived",
        }
    }
    check_members_with_own_setting(tgen, marker, ("r2", "r4"), ENHE_ON, on_member)


def check_member_of_group(tgen, rname, on_r1, on_member):
    """
    `rname` takes its settings from the group: a change must reach it in one
    CAPABILITY message, without a new session.
    """
    r1 = tgen.gears["r1"]
    router = tgen.gears[rname]
    neighbor_on_r1, neighbor, _ = NEIGHBORS[rname]

    expected = {neighbor_on_r1: {"bgpState": "Established", **on_r1}}
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        "show bgp neighbor {} json".format(neighbor_on_r1),
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1 did not change the setting of {}".format(rname)

    expected = {
        neighbor: {
            "bgpState": "Established",
            **on_member,
            "messageStats": {
                "opensRecv": 0,
                "notificationsRecv": 0,
                "capabilityRecv": 1,
            },
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        router,
        "show bgp neighbor {} json".format(neighbor),
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "{} did not get the change".format(rname)


def test_bgp_dynamic_capability_peer_group_converge():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Wait for the sessions of r1 with both capabilities")
    neighbor = {
        "bgpState": "Established",
        "neighborCapabilities": {
            "dynamic": "advertisedAndReceived",
            "extendedNexthop": "advertisedAndReceived",
        },
    }
    expected = {
        "r1-eth0": neighbor,
        "2001:db8:13::3": neighbor,
        "2001:db8:14::4": neighbor,
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        tgen.gears["r1"],
        "show bgp neighbors json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "The sessions of r1 did not come up as configured"

    step("Check that r2, r3 and r4 use the IPv4 route of r1 with an IPv6 next hop")
    for rname in ("r2", "r3", "r4"):
        check_ipv4_route_from_r1(
            tgen.gears[rname], "10.0.0.1/32", "{}-eth0".format(rname)
        )


def test_bgp_dynamic_capability_peer_group_enhe_unset():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    clear_message_stats(tgen)

    step("Unset extended-nexthop on the peer-group")
    configure_r1(tgen, "no neighbor PG capability extended-nexthop")

    step("Check that r3 loses extended-nexthop")
    check_member_of_group(
        tgen,
        "r3",
        {"neighborCapabilities": {"extendedNexthop": "received"}},
        {"neighborCapabilities": {"extendedNexthop": "advertised"}},
    )

    step("Check that r2 and r4 keep extended-nexthop")
    check_enhe_members_with_own_setting(tgen, "10.0.0.11/32")


def test_bgp_dynamic_capability_peer_group_enhe_set():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    clear_message_stats(tgen)

    step("Set extended-nexthop on the peer-group")
    configure_r1(tgen, "neighbor PG capability extended-nexthop")

    step("Check that r3 gets extended-nexthop")
    check_member_of_group(tgen, "r3", ENHE_ON, ENHE_ON)
    check_ipv4_route_from_r1(tgen.gears["r3"], "10.0.0.1/32", "r3-eth0")

    step("Check that nothing is sent to r2 and r4")
    check_enhe_members_with_own_setting(tgen, "10.0.0.12/32")


def test_bgp_dynamic_capability_peer_group_role_set():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    clear_message_stats(tgen)

    step("Set local-role on the peer-group")
    configure_r1(tgen, "neighbor PG local-role provider")

    step("Check that r3 gets the role of the group")
    check_member_of_group(
        tgen, "r3", {"localRole": "provider"}, {"remoteRole": "provider"}
    )

    step("Check that r4 keeps its own role")
    check_members_with_own_setting(
        tgen, "10.0.0.21/32", ("r4",), ROLE_OF_R4_ON_R1, ROLE_OF_R1_ON_R4
    )


def test_bgp_dynamic_capability_peer_group_role_unset():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    clear_message_stats(tgen)

    step("Unset local-role on the peer-group")
    configure_r1(tgen, "no neighbor PG local-role provider")

    step("Check that r3 loses the role")
    check_member_of_group(
        tgen, "r3", {"localRole": "undefined"}, {"remoteRole": "undefined"}
    )

    step("Check that r4 keeps its own role")
    check_members_with_own_setting(
        tgen, "10.0.0.22/32", ("r4",), ROLE_OF_R4_ON_R1, ROLE_OF_R1_ON_R4
    )


def test_bgp_dynamic_capability_peer_group_role_member_unset():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Set local-role on the peer-group again")
    configure_r1(tgen, "neighbor PG local-role provider")

    clear_message_stats(tgen)

    step("Remove the own local-role of r4")
    configure_r1(tgen, "no neighbor 2001:db8:14::4 local-role customer")

    step("Check that r4 takes the role of the group")
    check_member_of_group(
        tgen, "r4", {"localRole": "provider"}, {"remoteRole": "provider"}
    )


def test_bgp_dynamic_capability_peer_group_enhe_entered_again():
    """
    A configuration reload enters the "no" line of the group again, as the
    running configuration never shows it.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Remove r3, which follows the group, from r1")
    configure_r1(tgen, "no neighbor 2001:db8:13::3")

    clear_message_stats(tgen)

    step("Set extended-nexthop on the peer-group, which has it")
    configure_r1(tgen, "neighbor PG capability extended-nexthop")
    check_enhe_members_with_own_setting(tgen, "10.0.0.13/32")

    step("Unset extended-nexthop on the peer-group")
    configure_r1(tgen, "no neighbor PG capability extended-nexthop")
    check_enhe_members_with_own_setting(tgen, "10.0.0.14/32")

    step("Unset it again")
    configure_r1(tgen, "no neighbor PG capability extended-nexthop")
    check_enhe_members_with_own_setting(tgen, "10.0.0.15/32")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
