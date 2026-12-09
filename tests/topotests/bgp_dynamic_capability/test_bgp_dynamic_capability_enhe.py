#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2024 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

"""
Test if extended nexthop capability is exchanged dynamically.
"""

import os
import sys
import json
import pytest
import functools
import time

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step


def setup_module(mod):
    topodef = {"s1": ("r1", "r2")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_dynamic_capability_enhe():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def _bgp_converge():
        output = json.loads(r1.vtysh_cmd("show bgp neighbor 2001:db8::2 json"))
        expected = {
            "2001:db8::2": {
                "bgpState": "Established",
                "localRole": "undefined",
                "remoteRole": "undefined",
                "neighborCapabilities": {
                    "dynamic": "advertisedAndReceived",
                    "extendedNexthop": "received",
                },
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_converge,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't converge"

    def _bgp_check_nexthop():
        output = json.loads(r1.vtysh_cmd("show ip route 10.10.10.10/32 json"))
        expected = {
            "10.10.10.10/32": [
                {
                    "protocol": "bgp",
                    "selected": True,
                    "installed": True,
                    "nexthops": [
                        {
                            "fib": True,
                            "ip": "192.168.1.2",
                            "afi": "ipv4",
                            "interfaceName": "r1-eth0",
                            "active": True,
                        },
                        {
                            "duplicate": True,
                            "ip": "192.168.1.2",
                            "afi": "ipv4",
                            "interfaceName": "r1-eth0",
                            "active": True,
                        },
                    ],
                }
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_nexthop,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't see 10.10.10.10/32 with IPv4 only nexthops"

    step("Change ENHE capability when there is nothing to send")

    # Clear the message counters. They show if r2 sends a notification.
    r2.vtysh_cmd("clear bgp 192.168.1.1 message-stats")
    r2.vtysh_cmd("clear bgp 2001:db8::1 message-stats")

    # r1 has nothing to send to r2 for these commands:
    # - ENHE capability is not set for the IPv6 neighbor;
    # - ENHE capability is never sent on an IPv4 session.
    # r1 must not send an empty CAPABILITY message. r2 closes the session
    # when it receives one.
    r1.vtysh_cmd(
        """
    configure terminal
    router bgp
      no neighbor 2001:db8::2 capability extended-nexthop
      no neighbor 192.168.1.2 capability extended-nexthop
      neighbor 192.168.1.2 capability extended-nexthop
      no neighbor 192.168.1.2 capability extended-nexthop
    """
    )

    step("Enable ENHE capability")

    r1.vtysh_cmd(
        """
    configure terminal
    router bgp
      neighbor 2001:db8::2 capability extended-nexthop
    """
    )

    def _bgp_check_if_session_not_reset():
        output = json.loads(r2.vtysh_cmd("show bgp neighbor 2001:db8::1 json"))
        expected = {
            "2001:db8::1": {
                "bgpState": "Established",
                "neighborCapabilities": {
                    "dynamic": "advertisedAndReceived",
                    "extendedNexthop": "advertisedAndReceived",
                    "extendedNexthopFamililesByPeer": {
                        "ipv4Unicast": "recieved",
                    },
                },
                "messageStats": {
                    "notificationsSent": 0,
                    "notificationsRecv": 0,
                    "capabilityRecv": 1,
                },
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_if_session_not_reset,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Session was reset after setting ENHE capability"

    def _bgp_check_if_ipv4_session_not_reset():
        output = json.loads(r2.vtysh_cmd("show bgp neighbor 192.168.1.1 json"))
        expected = {
            "192.168.1.1": {
                "bgpState": "Established",
                "messageStats": {
                    "notificationsSent": 0,
                    "notificationsRecv": 0,
                    "capabilityRecv": 0,
                },
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_if_ipv4_session_not_reset,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "IPv4 session was reset, or it received a CAPABILITY message"

    def _bgp_check_nexthop_enhe():
        output = json.loads(r1.vtysh_cmd("show ip route 10.10.10.10/32 json"))
        expected = {
            "10.10.10.10/32": [
                {
                    "protocol": "bgp",
                    "selected": True,
                    "installed": True,
                    "nexthops": [
                        {
                            "fib": True,
                            "ip": "192.168.1.2",
                            "afi": "ipv4",
                            "interfaceName": "r1-eth0",
                            "active": True,
                        },
                        {
                            "fib": True,
                            "afi": "ipv6",
                            "interfaceName": "r1-eth0",
                            "active": True,
                        },
                    ],
                }
            ]
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_nexthop_enhe,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't see 10.10.10.10/32 with IPv4 only nexthops"

    step("Disable ENHE capability")

    r2.vtysh_cmd("clear bgp 2001:db8::1 message-stats")
    r1.vtysh_cmd(
        """
    configure terminal
    router bgp
      no neighbor 2001:db8::2 capability extended-nexthop
    """
    )

    def _bgp_check_if_enhe_removed():
        output = json.loads(r2.vtysh_cmd("show bgp neighbor 2001:db8::1 json"))
        expected = {
            "2001:db8::1": {
                "bgpState": "Established",
                "neighborCapabilities": {
                    "dynamic": "advertisedAndReceived",
                    "extendedNexthop": "advertised",
                },
                "messageStats": {
                    "notificationsSent": 0,
                    "notificationsRecv": 0,
                    "capabilityRecv": 1,
                },
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_if_enhe_removed,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "ENHE capability was not removed, or the session was reset"

    step("Enable ENHE capability when no IPv4 address family is active")

    # ENHE capability is sent only for an IPv4 address family. When IPv4
    # unicast is not active for the neighbor, r1 has nothing to send. r1
    # must not send an empty CAPABILITY message.
    # r1 sends the ENHE capability when IPv4 unicast is active again.
    r2.vtysh_cmd("clear bgp 2001:db8::1 message-stats")
    r1.vtysh_cmd(
        """
    configure terminal
    router bgp
      address-family ipv4 unicast
        no neighbor 2001:db8::2 activate
      exit-address-family
      neighbor 2001:db8::2 capability extended-nexthop
      address-family ipv4 unicast
        neighbor 2001:db8::2 activate
      exit-address-family
    """
    )

    def _bgp_check_if_enhe_sent_after_activate():
        output = json.loads(r2.vtysh_cmd("show bgp neighbor 2001:db8::1 json"))
        expected = {
            "2001:db8::1": {
                "bgpState": "Established",
                "neighborCapabilities": {
                    "dynamic": "advertisedAndReceived",
                    "extendedNexthop": "advertisedAndReceived",
                    "extendedNexthopFamililesByPeer": {
                        "ipv4Unicast": "recieved",
                    },
                },
                # r2 receives three CAPABILITY messages: IPv4 unicast is
                # removed, IPv4 unicast is added, ENHE is added.
                "messageStats": {
                    "notificationsSent": 0,
                    "notificationsRecv": 0,
                    "capabilityRecv": 3,
                },
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_if_enhe_sent_after_activate,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "ENHE capability was not received, or the session was reset"

    test_func = functools.partial(
        _bgp_check_nexthop_enhe,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't see 10.10.10.10/32 with IPv4 and IPv6 nexthops"

    step("Disable ENHE capability when no IPv4 address family is active")

    # ENHE capability was advertised for IPv4 unicast. IPv4 unicast is not
    # active when the capability is removed. r1 must still tell r2 that the
    # capability is removed. If not, r1 and r2 still use ENHE when IPv4
    # unicast is active again.
    r2.vtysh_cmd("clear bgp 2001:db8::1 message-stats")
    r1.vtysh_cmd(
        """
    configure terminal
    router bgp
      address-family ipv4 unicast
        no neighbor 2001:db8::2 activate
      exit-address-family
      no neighbor 2001:db8::2 capability extended-nexthop
      address-family ipv4 unicast
        neighbor 2001:db8::2 activate
      exit-address-family
    """
    )

    def _bgp_check_if_enhe_removed_after_activate():
        output = json.loads(r2.vtysh_cmd("show bgp neighbor 2001:db8::1 json"))
        expected = {
            "2001:db8::1": {
                "bgpState": "Established",
                "neighborCapabilities": {
                    "dynamic": "advertisedAndReceived",
                    "extendedNexthop": "advertised",
                },
                # r2 receives three CAPABILITY messages: IPv4 unicast is
                # removed, ENHE is removed, IPv4 unicast is added.
                "messageStats": {
                    "notificationsSent": 0,
                    "notificationsRecv": 0,
                    "capabilityRecv": 3,
                },
            }
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_check_if_enhe_removed_after_activate,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "ENHE capability was not removed, or the session was reset"

    test_func = functools.partial(
        _bgp_check_nexthop,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Can't see 10.10.10.10/32 with IPv4 only nexthops"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
