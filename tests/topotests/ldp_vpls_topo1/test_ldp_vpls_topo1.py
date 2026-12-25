#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_ldp_vpls_topo1.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2017 by
# Network Device Education Foundation, Inc. ("NetDEF")
#

"""
test_ldp_vpls_topo1.py:

                   +---------+                +---------+
                   |         |                |         |
                   |   CE1   |                |   CE2   |
                   |         |                |         |
                   +---------+                +---------+
ce1-eth0 (172.16.1.1/24)|                          |ce2-eth0 (172.16.1.2/24)
                        |                          |
                        |                          |
                rt1-eth0|                          |rt2-eth0
                   +---------+  10.0.1.0/24   +---------+
                   |         |rt1-eth1        |         |
                   |   RT1   +----------------+   RT2   |
                   | 1.1.1.1 |        rt2-eth1| 2.2.2.2 |
                   |         |                |         |
                   +---------+                +---------+
                rt1-eth2|                          |rt2-eth2
                        |                          |
                        |                          |
             10.0.2.0/24|        +---------+       |10.0.3.0/24
                        |        |         |       |
                        |        |   RT3   |       |
                        +--------+ 3.3.3.3 +-------+
                         rt3-eth2|         |rt3-eth1
                                 +---------+
                                      |rt3-eth0
                                      |
                                      |
              ce3-eth0 (172.16.1.3/24)|
                                 +---------+
                                 |         |
                                 |   CE3   |
                                 |         |
                                 +---------+
"""

import os
import sys
import pytest
import json
from functools import partial

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.common_config import retry
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

# Required to instantiate the topology builder class.

pytestmark = [pytest.mark.ldpd, pytest.mark.ospfd]


def build_topo(tgen):
    "Build function"

    #
    # Define FRR Routers
    #
    for router in ["ce1", "ce2", "ce3", "r1", "r2", "r3"]:
        tgen.add_router(router)

    #
    # Define connections
    #
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["ce1"])
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["ce2"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["ce3"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s5")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s6")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    # For all registered routers, load the zebra configuration file
    for rname, router in router_list.items():
        if router.name[0] == "r":
            router.load_frr_config(
                os.path.join(CWD, "{}/frr.conf".format(rname)),
                [
                    (TopoRouter.RD_ZEBRA, None),
                    (TopoRouter.RD_OSPF, None),
                    (TopoRouter.RD_LDP, None),
                ],
            )
        else:
            router.load_config(
                TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
            )

    tgen.start_router()


def teardown_module():
    "Teardown the pytest environment"
    tgen = get_topogen()

    # This function tears down the whole topology.
    tgen.stop_topology()


def router_compare_json_output(rname, command, reference, count=80, wait=1):
    return topotest.router_compare_json_output(
        rname, command, reference, count, wait, CWD
    )


def test_ospf_convergence():
    logger.info("Test: check OSPF adjacencies")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show ip ospf neighbor json", "show_ip_ospf_neighbor.json"
        )


def test_rib():
    logger.info("Test: verify RIB")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(rname, "show ip route json", "show_ip_route.ref")


def test_ldp_adjacencies():
    logger.info("Test: verify LDP adjacencies")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show mpls ldp discovery json", "show_ldp_discovery.ref"
        )


def test_ldp_neighbors():
    logger.info("Test: verify LDP neighbors")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show mpls ldp neighbor json", "show_ldp_neighbor.ref"
        )


def test_ldp_bindings():
    logger.info("Test: verify LDP bindings")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show mpls ldp binding json", "show_ldp_binding.ref"
        )


def test_ldp_pwid_bindings():
    logger.info("Test: verify LDP PW-ID bindings")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show l2vpn atom binding json", "show_l2vpn_binding.ref"
        )


def test_ldp_pseudowires():
    logger.info("Test: verify LDP pseudowires")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show l2vpn atom vc json", "show_l2vpn_vc.ref"
        )


def test_ldp_pseudowires_with_changed_configuration():
    logger.info("Test: verify LDP pseudowires with changed pw configuration")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Remove and restore the same pw
    tgen = get_topogen()
    rname = "r1"
    router = tgen.gears[rname]
    router.vtysh_cmd(
        """
        config
        l2vpn CUST_A type vpls
        member pseudowire r1-mpw0
        no pw-id 100
        """
    )
    router.vtysh_cmd(
        """
        config
        l2vpn CUST_A type vpls
        member pseudowire r1-mpw0
        pw-id 100
        """
    )

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show l2vpn atom vc json", "show_l2vpn_vc.ref", count=160, wait=1
        )


def test_ldp_pseudowires_control_word():
    logger.info("Test: verify the LDP pseudowire control word configuration")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]

    @retry(retry_timeout=60)
    def check_local_control_word(expected):
        output = router.vtysh_cmd("show l2vpn atom binding json", isjson=True)
        diff = topotest.json_cmp(
            output, {"2.2.2.2: 100": {"localControlWord": expected}}
        )
        if diff is not None:
            return "r1 local control word is not {}: {}".format(expected, diff)
        return True

    for command, expected in [
        ("control-word exclude", 0),
        ("control-word include", 1),
        ("control-word exclude", 0),
        ("no control-word include", 1),
    ]:
        router.vtysh_cmd(
            """
            configure terminal
             l2vpn CUST_A type vpls
              member pseudowire r1-mpw0
               {}
            """.format(
                command
            )
        )
        result = check_local_control_word(expected)
        assert result is True, result

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show l2vpn atom vc json", "show_l2vpn_vc.ref", count=160, wait=1
        )


def test_ldp_pseudowires_status_tlv():
    logger.info("Test: verify the LDP pseudowire status TLV configuration")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]

    @retry(retry_timeout=60)
    def check_local_status_tlv(expected):
        output = router.vtysh_cmd("show l2vpn atom binding json", isjson=True)
        diff = topotest.json_cmp(
            output, {"2.2.2.2: 100": {"localPwStatusTlv": expected}}
        )
        if diff is not None:
            return "r1 local PW status TLV is not {}: {}".format(expected, diff)
        return True

    for command, expected in [("pw-status disable", 0), ("no pw-status disable", 1)]:
        router.vtysh_cmd(
            """
            configure terminal
             l2vpn CUST_A type vpls
              member pseudowire r1-mpw0
               {}
            """.format(
                command
            )
        )
        result = check_local_status_tlv(expected)
        assert result is True, result

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show l2vpn atom vc json", "show_l2vpn_vc.ref", count=160, wait=1
        )


def test_ldp_l2vpn_instance_removal():
    logger.info("Test: verify LDP pseudowires after the l2vpn instance is re-created")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    router.vtysh_cmd(
        """
        configure terminal
         no l2vpn CUST_A type vpls
        """
    )

    def _check_no_pseudowire():
        output = router.vtysh_cmd("show l2vpn atom vc json", isjson=True)
        return topotest.json_cmp(output, {}, exact=True)

    _, result = topotest.run_and_expect(_check_no_pseudowire, None, count=60, wait=1)
    assert result is None, "r1 pseudowire still present: {}".format(result)

    router.vtysh_cmd(
        """
        configure terminal
         l2vpn CUST_A type vpls
          member interface r1-eth0
          member pseudowire r1-mpw0
           neighbor lsr-id 2.2.2.2
           pw-id 100
        """
    )

    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show l2vpn atom vc json", "show_l2vpn_vc.ref", count=160, wait=1
        )


def test_ldp_pseudowires_after_link_down():
    logger.info("Test: verify LDP pseudowires after r1-r2 link goes down")
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Shut down r1-r2 link */
    tgen = get_topogen()
    rname = "r1"
    tgen.gears[rname].peer_link_enable("r1-eth1", False)
    router_compare_json_output(
        rname,
        "show ip route json",
        "show_ip_route_after_link_down.ref",
        count=160,
        wait=1,
    )
    # check if the pseudowire is still up (using an alternate path
    # for nexthop resolution). Give some extra wait time.
    for rname in ["r1", "r2", "r3"]:
        router_compare_json_output(
            rname, "show l2vpn atom vc json", "show_l2vpn_vc.ref", count=160, wait=1
        )


# Memory leak test template
def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
