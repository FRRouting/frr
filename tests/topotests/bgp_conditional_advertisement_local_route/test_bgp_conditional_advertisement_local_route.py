#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 by NVIDIA Corporation
#                       Siddharth Kulkarni <sikulkarni@nvidia.com>
#

"""
Test if BGP conditional advertisement follows a route change that only the
router itself makes.

r1 advertises 10.1.1.0/24 to r2 and r4 (one peer-group) only while the
condition route 10.9.9.0/24 is in its BGP table (exist-map), and 10.1.3.0/24
to r3 only while it is not (non-exist-map). Over an IPv6 session r2 gets
2001:db8:1::/64 only while 2001:db8:99::/64 is in the IPv6 table of r1. r5 is
a neighbor in the VRF red of r1, which imports the routes of the default VRF:
it gets 10.5.1.0/24 only while 10.9.9.0/24 is in the table of the VRF. The
condition route is a route of r1 itself: a redistributed static or connected
route, a network statement or an aggregate, and in the VRF a route imported
from the default VRF.

The neighbors do not send a route back to the AS it came from, have no
routes of their own and send no End-of-RIB. So r1 never receives an UPDATE:
the conditional advertisement scanner has to learn about a change of the BGP
table from r1 itself. The test checks this after every change: r1 has
received no UPDATE and no session was reset.

Last, r1 shuts down its session to r3 and the condition route changes while
it is down: once back, r3 must get the right routes without sending any.
"""

import os
import sys
import json
import pytest
import functools

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

# The sessions of r1: r2 and r4 (peer-group with the exist-map), r3
# (non-exist-map), r2 over IPv6 (exist-map for IPv6 unicast), and r5 in the
# VRF red (exist-map).
NEIGHBORS = ["192.168.12.2", "192.168.14.4", "192.168.13.3", "2001:db8:12::2"]
VRF_NEIGHBORS = ["192.168.15.5"]
R3 = "192.168.13.3"


def setup_module(mod):
    # s3 has no other router: r1-eth2 carries the next hop of the static
    # route 10.9.9.0/24 and the connected route 2001:db8:99::/64.
    topodef = {
        "s1": ("r1", "r2"),
        "s2": ("r1", "r3"),
        "s3": ("r1",),
        "s4": ("r1", "r4"),
        "s5": ("r1", "r5"),
    }
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    # The VRF of r1 for the link to r5.
    r1 = tgen.gears["r1"]
    r1.net.add_l3vrf("red", 1001)
    r1.net.attach_iface_to_l3vrf("r1-eth4", "red")

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _check_no_update_received(r1, reconnected=()):
    """
    The premise of the test. An UPDATE from a neighbor or a session that
    goes down starts the scanner too: r1 must not have received any UPDATE,
    and no session may have been reset, but once for the neighbors in
    reconnected.
    """

    def quiet(neighbor):
        resets = 1 if neighbor in reconnected else 0
        return {
            "bgpState": "Established",
            "connectionsEstablished": 1 + resets,
            "connectionsDropped": resets,
            "messageStats": {"updatesRecv": 0},
        }

    output = json.loads(r1.vtysh_cmd("show bgp neighbors json"))
    expected = {neighbor: quiet(neighbor) for neighbor in NEIGHBORS}
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return result

    output = json.loads(r1.vtysh_cmd("show bgp vrf red neighbors json"))
    expected = {neighbor: quiet(neighbor) for neighbor in VRF_NEIGHBORS}
    return topotest.json_cmp(output, expected)


def _check_session_established(r1, neighbor):
    output = json.loads(r1.vtysh_cmd("show bgp neighbors {} json".format(neighbor)))
    return output.get(neighbor, {}).get("bgpState") == "Established"


def _check_condition_route(r1, present, ipv6_present):
    output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast 10.9.9.0/24 json"))
    expected = {"paths": [{"valid": True}] if present else None}
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return result

    output = json.loads(r1.vtysh_cmd("show bgp ipv6 unicast 2001:db8:99::/64 json"))
    expected = {"paths": [{"valid": True}] if ipv6_present else None}
    return topotest.json_cmp(output, expected)


def _check_conditional_advertisement(
    tgen, present, ipv6_present, vrf_present, check_r3=True
):
    """
    Condition route present: r2 and r4 have 10.1.1.0/24, r3 does not have
    10.1.3.0/24. Condition route not present: the other way round. The same
    for r2 and 2001:db8:1::/64 with the IPv6 condition route, and for r5 and
    10.5.1.0/24 with the condition route imported into the VRF.
    10.1.2.0/24, 2001:db8:2::/64 and 10.5.2.0/24 are not part of any
    advertise-map and are always there.
    """
    path = [{"valid": True}]

    for rname in ("r2", "r4"):
        output = json.loads(tgen.gears[rname].vtysh_cmd("show bgp ipv4 unicast json"))
        expected = {
            "routes": {
                "10.1.1.0/24": path if present else None,
                "10.1.2.0/24": path,
            }
        }
        result = topotest.json_cmp(output, expected)
        if result is not None:
            return "{} (exist-map, peer-group): {}".format(rname, result)

    if check_r3:
        output = json.loads(tgen.gears["r3"].vtysh_cmd("show bgp ipv4 unicast json"))
        expected = {
            "routes": {
                "10.1.3.0/24": None if present else path,
                "10.1.2.0/24": path,
            }
        }
        result = topotest.json_cmp(output, expected)
        if result is not None:
            return "r3 (non-exist-map): {}".format(result)

    output = json.loads(tgen.gears["r2"].vtysh_cmd("show bgp ipv6 unicast json"))
    expected = {
        "routes": {
            "2001:db8:1::/64": path if ipv6_present else None,
            "2001:db8:2::/64": path,
        }
    }
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return "r2 (exist-map, IPv6): {}".format(result)

    if vrf_present is None:
        return None

    output = json.loads(tgen.gears["r5"].vtysh_cmd("show bgp ipv4 unicast json"))
    expected = {
        "routes": {
            "10.5.1.0/24": path if vrf_present else None,
            "10.5.2.0/24": path,
        }
    }
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return "r5 (exist-map, VRF): {}".format(result)

    return None


def _expect(present, change, ipv6_present=True, check_vrf=True, reconnected=()):
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    vrf_present = present if check_vrf else None

    test_func = functools.partial(_check_condition_route, r1, present, ipv6_present)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "{}: the BGP table of r1 did not change: {}".format(
        change, result
    )

    # The scanner runs every 5 seconds.
    test_func = functools.partial(
        _check_conditional_advertisement, tgen, present, ipv6_present, vrf_present
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert (
        result is None
    ), "{}: the conditional advertisement did not follow: {}".format(change, result)

    result = _check_no_update_received(r1, reconnected)
    assert (
        result is None
    ), "{}: r1 received an UPDATE or a session was reset: {}".format(change, result)


def test_bgp_conditional_advertisement_local_route_converge():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _bgp_converge():
        output = json.loads(r1.vtysh_cmd("show bgp neighbors json"))
        exist = {
            "acceptedPrefixCounter": 0,
            "advertiseMap": {"condition": "EXIST", "advertiseStatus": "Advertise"},
        }
        non_exist = {
            "acceptedPrefixCounter": 0,
            "advertiseMap": {"condition": "NON_EXIST", "advertiseStatus": "Withdraw"},
        }
        expected = {
            "192.168.12.2": {
                "bgpState": "Established",
                "peerGroup": "exist",
                "addressFamilyInfo": {"ipv4Unicast": exist},
            },
            "192.168.14.4": {
                "bgpState": "Established",
                "peerGroup": "exist",
                "addressFamilyInfo": {"ipv4Unicast": exist},
            },
            "192.168.13.3": {
                "bgpState": "Established",
                "addressFamilyInfo": {"ipv4Unicast": non_exist},
            },
            "2001:db8:12::2": {
                "bgpState": "Established",
                "addressFamilyInfo": {"ipv6Unicast": exist},
            },
        }
        result = topotest.json_cmp(output, expected)
        if result is not None:
            return result

        output = json.loads(r1.vtysh_cmd("show bgp vrf red neighbors json"))
        expected = {
            "192.168.15.5": {
                "bgpState": "Established",
                "addressFamilyInfo": {"ipv4Unicast": exist},
            },
        }
        return topotest.json_cmp(output, expected)

    _, result = topotest.run_and_expect(_bgp_converge, None, count=60, wait=1)
    assert result is None, "Can't converge"

    _expect(True, "Initial state")


def test_bgp_conditional_advertisement_redistributed_static_route():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Shut down the interface of the condition routes: the routes are lost")

    r1.vtysh_cmd(
        """
    configure terminal
        interface r1-eth2
            shutdown
    """
    )
    _expect(
        False,
        "Redistributed static and connected route lost with their interface",
        ipv6_present=False,
    )

    step("Bring the interface back: the condition routes are back")

    r1.vtysh_cmd(
        """
    configure terminal
        interface r1-eth2
            no shutdown
    """
    )
    _expect(True, "Redistributed static and connected route back with their interface")


def test_bgp_conditional_advertisement_network_route():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Stop the redistribution of static routes")

    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            address-family ipv4 unicast
                no redistribute static
    """
    )
    _expect(False, "no redistribute static")

    step("Originate the condition route with a network statement")

    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            address-family ipv4 unicast
                network 10.9.9.0/24
    """
    )
    _expect(True, "network 10.9.9.0/24")

    step("Remove the network statement")

    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            address-family ipv4 unicast
                no network 10.9.9.0/24
    """
    )
    _expect(False, "no network 10.9.9.0/24")


def test_bgp_conditional_advertisement_aggregate_route():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Make sure that static routes are not redistributed")

    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            address-family ipv4 unicast
                no redistribute static
    """
    )
    _expect(False, "no redistribute static before the aggregate")

    step("Originate the condition route as an aggregate")

    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            address-family ipv4 unicast
                network 10.9.9.128/25
                aggregate-address 10.9.9.0/24
    """
    )
    # The aggregate is not imported into the VRF red: r5 is not looked at.
    _expect(True, "aggregate-address 10.9.9.0/24", check_vrf=False)

    step("Remove the aggregate")

    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            address-family ipv4 unicast
                no aggregate-address 10.9.9.0/24
    """
    )
    _expect(False, "no aggregate-address 10.9.9.0/24")

    step("Redistribute the static routes again")

    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            address-family ipv4 unicast
                redistribute static
    """
    )
    _expect(True, "redistribute static")


def test_bgp_conditional_advertisement_reconnect():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Shut down the session to r3 from r1")

    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            neighbor 192.168.13.3 shutdown
    """
    )
    test_func = functools.partial(_check_session_established, r1, R3)
    _, result = topotest.run_and_expect(test_func, False, count=30, wait=1)
    assert result is False, "The session to r3 did not go down"

    step("Lose the condition routes while r3 is down and let a scan run")

    r1.vtysh_cmd(
        """
    configure terminal
        interface r1-eth2
            shutdown
    """
    )
    test_func = functools.partial(_check_condition_route, r1, False, False)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "The condition routes are still there: {}".format(result)

    # r2, r4 and r5 follow only after a scan.
    test_func = functools.partial(
        _check_conditional_advertisement, tgen, False, False, False, check_r3=False
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert (
        result is None
    ), "No scan while r3 was down: the conditional advertisement did not follow: {}".format(
        result
    )

    step("Bring the session to r3 back: r3 must get 10.1.3.0/24")

    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            no neighbor 192.168.13.3 shutdown
    """
    )
    test_func = functools.partial(_check_session_established, r1, R3)
    _, result = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert result is True, "The session to r3 did not come back"

    _expect(
        False,
        "r3 back after the condition routes were lost while it was down",
        ipv6_present=False,
        reconnected=[R3],
    )

    step("Bring the interface back: the condition routes are back")

    r1.vtysh_cmd(
        """
    configure terminal
        interface r1-eth2
            no shutdown
    """
    )
    _expect(True, "Condition routes back after r3 reconnected", reconnected=[R3])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
