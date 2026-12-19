#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Lincoln Thurlow <lincoln@isi.edu>

"""
Test that 'maximum-prefix NUMBER force' tears the session down when every
prefix the peer sends is filtered.

r1 denies everything r2 sends with an inbound prefix-list, keeps it
(soft-reconfiguration inbound) and limits r2 to 2 prefixes with 'force'.
r2 starts with 2 prefixes, which is at the limit, then announces a third.

r3 sends routes whose AS path holds r1's AS, so r1 refuses them before
its inbound policy. r1 keeps them too and limits r3 the same way.

"show bgp neighbor" reports the refused prefixes r1 keeps for r2 and r3.

r1 accepts two of r4's routes, which is at the limit, without keeping
them, and refuses a third. Enabling soft-reconfiguration inbound on the
live session asks r4 to send its routes again: the refused one, kept
first, has to count with the accepted ones that are not kept yet.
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


def build_topo(tgen):
    for routern in range(1, 5):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["r4"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_maximum_prefix_force_filtered():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("Session is up and r1 has filtered both of r2's prefixes")

    expected = {
        "192.168.255.2": {
            "bgpState": "Established",
            "addressFamilyInfo": {
                "ipv4Unicast": {"acceptedPrefixCounter": 0, "refusedPrefixCounter": 2}
            },
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        "show bgp neighbor 192.168.255.2 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "session did not come up:\n{}".format(result)

    expected = {"totalPrefixCounter": 2, "filteredPrefixCounter": 2}
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        "show bgp ipv4 unicast neighbors 192.168.255.2 received-routes json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "r1 did not filter 2 prefixes:\n{}".format(result)

    step("A soft clear, a withdrawal and a new announcement keep r2 at the limit")

    r1.vtysh_cmd("clear bgp ipv4 unicast 192.168.255.2 soft in")

    for cmd, total in (("no network", 1), ("network", 2)):
        r2.vtysh_cmd(
            """
            configure terminal
            router bgp 65002
            address-family ipv4 unicast
            {} 10.10.10.1/32
            """.format(
                cmd
            )
        )
        expected = {"totalPrefixCounter": total, "filteredPrefixCounter": total}
        test_func = functools.partial(
            topotest.router_json_cmp,
            r1,
            "show bgp ipv4 unicast neighbors 192.168.255.2 received-routes json",
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r1 does not keep {} prefixes:\n{}".format(total, result)

        expected = {
            "192.168.255.2": {
                "addressFamilyInfo": {"ipv4Unicast": {"refusedPrefixCounter": total}}
            }
        }
        result = topotest.router_json_cmp(
            r1, "show bgp neighbor 192.168.255.2 json", expected
        )
        assert result is None, "r1 does not count {} refused:\n{}".format(total, result)

    expected = {"192.168.255.2": {"bgpState": "Established"}}
    result = topotest.router_json_cmp(
        r1, "show bgp neighbor 192.168.255.2 json", expected
    )
    assert result is None, "session went down:\n{}".format(result)

    step("r2 announces a third prefix, one over the limit")

    r2.vtysh_cmd(
        """
        configure terminal
        router bgp 65002
        address-family ipv4 unicast
        network 10.10.10.3/32
        """
    )

    step("r1 tears the session down for the prefix count")

    expected = {
        "192.168.255.2": {
            "bgpState": "Idle",
            "lastResetDueTo": "Reached received prefix count",
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        "show bgp neighbor 192.168.255.2 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "r1 did not tear the session down:\n{}".format(result)

    step("r2 was told why")

    expected = {
        "192.168.255.1": {
            "lastNotificationReason": "Cease/Maximum Number of Prefixes Reached",
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        r2,
        "show bgp neighbor 192.168.255.1 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "r2 did not get the notification:\n{}".format(result)


def test_bgp_maximum_prefix_force_as_loop():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    step("Session is up and r1 has refused both of r3's prefixes as AS loops")

    expected = {
        "192.168.255.3": {
            "bgpState": "Established",
            "addressFamilyInfo": {
                "ipv4Unicast": {"acceptedPrefixCounter": 0, "refusedPrefixCounter": 2}
            },
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        "show bgp neighbor 192.168.255.3 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "session did not come up:\n{}".format(result)

    expected = {"totalPrefixCounter": 2}
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        "show bgp ipv4 unicast neighbors 192.168.255.3 received-routes json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "r1 did not keep 2 prefixes:\n{}".format(result)

    step("r3 announces a third prefix, one over the limit")

    r3.vtysh_cmd(
        """
        configure terminal
        router bgp 65003
        address-family ipv4 unicast
        network 10.30.30.3/32
        """
    )

    step("r1 tears the session down for the prefix count")

    expected = {
        "192.168.255.3": {
            "bgpState": "Idle",
            "lastResetDueTo": "Reached received prefix count",
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        "show bgp neighbor 192.168.255.3 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "r1 did not tear the session down:\n{}".format(result)


def test_bgp_maximum_prefix_force_soft_reconfig_enabled():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r4 = tgen.gears["r4"]

    step("Session is up and r1 has accepted r4's 2 prefixes, without keeping them")

    expected = {
        "192.168.255.4": {
            "bgpState": "Established",
            "addressFamilyInfo": {
                "ipv4Unicast": {
                    "acceptedPrefixCounter": 2,
                    "refusedPrefixCounter": None,
                }
            },
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        "show bgp neighbor 192.168.255.4 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "session did not come up:\n{}".format(result)

    output = r1.vtysh_cmd("show bgp neighbor 192.168.255.4 json", isjson=True)
    updates = output["192.168.255.4"]["messageStats"]["updatesRecv"]

    step("r4 announces a prefix r1 refuses: nothing is kept, the session stays up")

    r4.vtysh_cmd(
        """
        configure terminal
        router bgp 65004
        address-family ipv4 unicast
        network 10.40.40.0/32
        """
    )

    def _r1_got_update():
        output = r1.vtysh_cmd("show bgp neighbor 192.168.255.4 json", isjson=True)
        return output["192.168.255.4"]["messageStats"]["updatesRecv"] > updates

    _, result = topotest.run_and_expect(_r1_got_update, True, count=30, wait=1)
    assert result, "r1 did not receive r4's third prefix"

    expected = {
        "192.168.255.4": {
            "bgpState": "Established",
            "addressFamilyInfo": {"ipv4Unicast": {"acceptedPrefixCounter": 2}},
        }
    }
    result = topotest.router_json_cmp(
        r1, "show bgp neighbor 192.168.255.4 json", expected
    )
    assert result is None, "session went down:\n{}".format(result)

    step("r1 enables soft-reconfiguration inbound on the live session")

    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        address-family ipv4 unicast
        neighbor 192.168.255.4 soft-reconfiguration inbound
        """
    )

    step("r1 tears the session down for the prefix count")

    expected = {
        "192.168.255.4": {
            "bgpState": "Idle",
            "lastResetDueTo": "Reached received prefix count",
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        "show bgp neighbor 192.168.255.4 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1 did not tear the session down:\n{}".format(result)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
