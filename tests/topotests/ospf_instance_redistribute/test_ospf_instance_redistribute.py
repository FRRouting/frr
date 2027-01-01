#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_ospf_instance_redistribute.py
#
# Copyright (c) 2022 by
# Nvidia, Inc.
# Donald Sharp
#

"""
test_ospf_instance_redistribute

"""

import os
import sys
import pytest
import json

pytestmark = [pytest.mark.ospfd, pytest.mark.sharpd]

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import create_route_in_kernel, delete_route_in_kernel
from functools import partial

# Required to instantiate the topology builder class.

#####################################################
##
##   Network Topology Definition
##
#####################################################


def build_topo(tgen):
    tgen.add_router("r1")

    # Connect r1 and r2 through the eth0 interface
    switch = tgen.add_switch("sw1")
    switch.add_link(tgen.gears["r1"])


#####################################################
##
##   Tests starting
##
#####################################################


def setup_module(module):
    "Setup topology"
    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()

    # This is a sample of configuration loading.
    r1 = tgen.gears["r1"]
    r1.load_frr_config()

    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()

    # This function tears down the whole topology.
    tgen.stop_topology()


def test_install_sharp_instance_routes():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    logger.info("Ensure that connected routes are actually installed")
    expected = {
        "192.168.100.0/24": [
            {
                "prefix": "192.168.100.0/24",
                "prefixLen": 24,
                "protocol": "connected",
                "vrfName": "default",
                "selected": True,
                "destSelected": True,
                "installed": True,
                "nexthops": [
                    {
                        "fib": True,
                        "directlyConnected": True,
                        "interfaceName": "lo",
                        "active": True,
                        "weight": 1,
                    }
                ],
            }
        ]
    }

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route connected json", expected
    )

    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    logger.info("Installing sharp routes")
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("sharp install route 4.5.6.7 nexthop 192.168.100.2 1")
    r1.vtysh_cmd("sharp install route 4.5.6.8 nexthop 192.168.100.2 1 instance 3")
    r1.vtysh_cmd("sharp install route 4.5.6.9 nexthop 192.168.100.3 1 instance 4")
    r1.vtysh_cmd("conf\nrouter ospf 3\nredistribute sharp")

    json_file = "{}/r1/sharp_installed.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route summ json", expected
    )

    logger.info("Ensuring that they exist in the rib/fib")
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assertmsg = '"r1" sharp routes are not installed'
    assert result is None, assertmsg


def test_ospf_instance_redistribute():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Testing that ospf instance 3 has the redistributed sharp route")
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("conf\nrouter ospf 3\nredistribute sharp")

    json_file = "{}/r1/ospf_instance_lsa.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip ospf 3 data json", expected
    )

    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assertmsg = '"r1" ospf instance 3 does not have the proper redistributed routes'
    assert result is None, assertmsg

    r1.vtysh_cmd("sharp install route 4.5.6.10 nexthop 192.168.100.2 1")
    r1.vtysh_cmd("sharp install route 4.5.6.11 nexthop 192.168.100.2 1 instance 3")
    r1.vtysh_cmd("sharp install route 4.5.6.12 nexthop 192.168.100.2 1 instance 4")

    logger.info("Added new sharp routes let's see if we pick up only the .10")
    json_file = "{}/r1/ospf_instance_lsa2.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip ospf 3 data json", expected
    )

    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assertmsg = '"r1" ospf instance 3 does not have the proper redistributed routes'
    assert result is None, assertmsg


def test_ospf_instance_default_information():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Testing the using default information originate")
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("conf\nrouter ospf 3\ndefault-information originate")

    r1.vtysh_cmd("conf\nip route 0.0.0.0/0 192.168.100.2")
    json_file = "{}/r1/ospf_default_information.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip ospf 3 data json", expected
    )

    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assertmsg = '"r1" ospf instance 3 does not properly redistribute the default route'
    assert result is None, assertmsg


@pytest.mark.parametrize(
    "gateway,expected_nexthop",
    [("fe80::2", "0.0.0.0"), ("192.0.2.2", "192.0.2.2")],
)
def test_ospf_kernel_gateway(gateway, expected_nexthop):
    """IPv4 next-hop policy must not match bytes from an IPv6 gateway."""
    if not sys.platform.startswith("linux"):
        pytest.skip("RTA_VIA kernel routes require Linux")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    prefix = "198.51.100.0/24"
    r1.vtysh_cmd(
        """
        configure terminal
        ip prefix-list KERNEL_PREFIX permit 198.51.100.0/24
        ip prefix-list KERNEL_NEXTHOP permit {}/32
        route-map KERNEL_GATEWAY permit 10
         match ip address prefix-list KERNEL_PREFIX
         match ip next-hop prefix-list KERNEL_NEXTHOP
         match interface r1-eth0
         set tag 1234
        exit
        router ospf 3
         redistribute kernel route-map KERNEL_GATEWAY
        """.format(
            expected_nexthop
        )
    )
    installed = False
    try:
        create_route_in_kernel(tgen, "r1", prefix, "r1-eth0", gateway)
        installed = True

        expected = {prefix: [{"protocol": "kernel", "nexthops": [{"ip": gateway}]}]}
        check = partial(
            topotest.router_json_cmp,
            r1,
            "show ip route {} json".format(prefix),
            expected,
        )
        _, result = topotest.run_and_expect(check, None, count=30, wait=1)
        assert result is None, result

        def advertised():
            output = r1.vtysh_cmd("show ip ospf 3 database json", isjson=True)
            live = [
                lsa
                for lsa in output.get("asExternalLinkStates", [])
                if lsa.get("lsaAge", 3600) < 3600
            ]
            return topotest.json_cmp(live, [{"route": prefix, "tag": 1234}])

        _, result = topotest.run_and_expect(advertised, None, count=30, wait=1)
        assert (
            result is None
        ), "Kernel route failed next-hop/interface policy: {}".format(result)

        delete_route_in_kernel(tgen, "r1", prefix)
        installed = False

        # A flushed LSA may remain in the database until MaxAge processing.
        def withdrawn():
            output = r1.vtysh_cmd("show ip ospf 3 database json", isjson=True)
            return all(
                lsa.get("route") != prefix or lsa.get("lsaAge") == 3600
                for lsa in output.get("asExternalLinkStates", [])
            )

        _, result = topotest.run_and_expect(withdrawn, True, count=30, wait=1)
        assert result is True, "Withdrawn kernel route remains advertised by OSPF"
    finally:
        if installed:
            delete_route_in_kernel(tgen, "r1", prefix)
        r1.vtysh_cmd(
            """
            configure terminal
            router ospf 3
             no redistribute kernel
            exit
            no route-map KERNEL_GATEWAY
            no ip prefix-list KERNEL_PREFIX
            no ip prefix-list KERNEL_NEXTHOP
            """
        )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
