#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Nvidia Corporation
#

"""
Test that a change of "capability extended-nexthop" on a peer-group, sent on
the live sessions with the dynamic capability, reaches only the members that
take the setting from the group.

r1 has the peer-group PG with three members:
- r1-eth0 (r2): an interface (unnumbered) neighbor. It always has
  extended-nexthop, and its own command cannot turn it off.
- 2001:db8:13::3 (r3): takes extended-nexthop from the group.
- 2001:db8:14::4 (r4): has its own "capability extended-nexthop".

Every session has the dynamic capability.

Without the fix, "no neighbor PG capability extended-nexthop" on r1 was sent
to every member. r2 and r4 lost extended-nexthop on the live session while
their configuration still had it, and could not use the IPv4 routes of r1
any more. A set of the group sent them the capability a second time.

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

# The members of PG that do not take extended-nexthop from the group:
# router: (its neighbor r1, its interface to r1)
OWN_SETTING = {"r2": ("r2-eth0", "r2-eth0"), "r4": ("2001:db8:14::1", "r4-eth0")}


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


def check_members_with_own_setting(tgen, marker):
    """
    r2 and r4 must still have extended-nexthop, with no CAPABILITY message
    and no new session since the message statistics were cleared.

    r1 sends the route `marker` after its configuration change. A neighbor
    that has this route has also read everything r1 sent before it.
    """
    r1 = tgen.gears["r1"]

    expected = {
        "r1-eth0": {
            "bgpState": "Established",
            "neighborCapabilities": {"extendedNexthop": "advertisedAndReceived"},
        },
        "2001:db8:14::4": {
            "bgpState": "Established",
            "neighborCapabilities": {"extendedNexthop": "advertisedAndReceived"},
        },
    }
    test_func = functools.partial(
        topotest.router_json_cmp, r1, "show bgp neighbors json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1 does not advertise extended-nexthop to r2 and r4"

    r1.vtysh_cmd(
        """
        configure terminal
         interface lo
          ip address {}
        """.format(
            marker
        )
    )

    for rname, (neighbor, ifname) in OWN_SETTING.items():
        router = tgen.gears[rname]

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
                "neighborCapabilities": {
                    "dynamic": "advertisedAndReceived",
                    "extendedNexthop": "advertisedAndReceived",
                },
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
        assert (
            result is None
        ), "r1 changed extended-nexthop on its session with {}".format(rname)

        for prefix in ("10.0.0.1/32", marker):
            check_ipv4_route_from_r1(router, prefix, ifname)


def check_member_of_group(tgen, on_r1, on_r3):
    """
    r3 takes extended-nexthop from the group: a change of the group must
    reach it in one CAPABILITY message, without a new session.
    """
    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    expected = {
        "2001:db8:13::3": {
            "bgpState": "Established",
            "neighborCapabilities": {"extendedNexthop": on_r1},
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp, r1, "show bgp neighbor 2001:db8:13::3 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1 did not change extended-nexthop for r3"

    expected = {
        "2001:db8:13::1": {
            "bgpState": "Established",
            "neighborCapabilities": {"extendedNexthop": on_r3},
            "messageStats": {
                "opensRecv": 0,
                "notificationsRecv": 0,
                "capabilityRecv": 1,
            },
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp, r3, "show bgp neighbor 2001:db8:13::1 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r3 did not get the extended-nexthop change of the group"


def test_bgp_dynamic_capability_enhe_peer_group_converge():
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


def test_bgp_dynamic_capability_enhe_peer_group_unset():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    clear_message_stats(tgen)

    step("Unset extended-nexthop on the peer-group")
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp
          no neighbor PG capability extended-nexthop
        """
    )

    step("Check that r3 loses extended-nexthop")
    check_member_of_group(tgen, "received", "advertised")

    step("Check that r2 and r4 keep extended-nexthop")
    check_members_with_own_setting(tgen, "10.0.0.11/32")


def test_bgp_dynamic_capability_enhe_peer_group_set():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    clear_message_stats(tgen)

    step("Set extended-nexthop on the peer-group")
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp
          neighbor PG capability extended-nexthop
        """
    )

    step("Check that r3 gets extended-nexthop")
    check_member_of_group(tgen, "advertisedAndReceived", "advertisedAndReceived")
    check_ipv4_route_from_r1(tgen.gears["r3"], "10.0.0.1/32", "r3-eth0")

    step("Check that nothing is sent to r2 and r4")
    check_members_with_own_setting(tgen, "10.0.0.12/32")


def test_bgp_dynamic_capability_enhe_peer_group_entered_again():
    """
    A command that is entered a second time changes no setting. A
    configuration reload enters the "no" line of the group at every reload
    when the saved configuration has it, because the running configuration
    never shows that line.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # r3 leaves: what a member that follows the group gets for a command
    # that changes nothing is not what this test is about.
    step("Remove r3 from r1")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp
          no neighbor 2001:db8:13::3
        """
    )

    clear_message_stats(tgen)

    step("Set extended-nexthop on the peer-group, which has it")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp
          neighbor PG capability extended-nexthop
        """
    )
    check_members_with_own_setting(tgen, "10.0.0.13/32")

    step("Unset extended-nexthop on the peer-group")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp
          no neighbor PG capability extended-nexthop
        """
    )
    check_members_with_own_setting(tgen, "10.0.0.14/32")

    step("Unset it again")
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp
          no neighbor PG capability extended-nexthop
        """
    )
    check_members_with_own_setting(tgen, "10.0.0.15/32")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
