#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Part of NetDEF Topology Tests
#
# Copyright (c) 2018, LabN Consulting, L.L.C.
# Authored by Lou Berger <lberger@labn.net>
#

import os
import sys
import json
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import (
    required_linux_kernel_version,
    shutdown_bringup_interface_in_kernel,
)
from lib.checkping import check_ping

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    r"""
      CE1     CE3      CE5
    (eth0)  (eth0)   (eth0)
      :2      :2      :2
       |       |       |
     2001:   2001:   2001:
     1::/64  3::/64  5::/64
       |       |       |
      :1      :1      :1
   +-(eth1)--(eth2)---(eth3)-+
   |     \   /          |    |
   |    (vrf10)     (vrf20)  |
   |             R1          |
   +----------(eth0)---------+
                :1
                |
            2001::/64
                |
                :2
              (eth0)
    +----------(eth0)--------------+
    |            R2                |
    |   (vrf10)       (vrf20)      |
    |     /           /     \      |
    +-(eth1)-----(eth2)-----(eth3)-+
        :1         :1          :1
         |          |           |
      +------+   +------+   +------+
     /  2001: \ /  2001: \ /  2001: \
     \ 2::/64 / \ 4::/64 / \ 6::/64 /
      +------+   +------+   +------+
         |           |          |
        :2          :2         :2
      (eth0)      (eth0)      (eth0)
        CE2         CE4         CE6
    """
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("ce1")
    tgen.add_router("ce2")
    tgen.add_router("ce3")
    tgen.add_router("ce4")
    tgen.add_router("ce5")
    tgen.add_router("ce6")

    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "eth0", "eth0")
    tgen.add_link(tgen.gears["ce1"], tgen.gears["r1"], "eth0", "eth1")
    tgen.add_link(tgen.gears["ce2"], tgen.gears["r2"], "eth0", "eth1")
    tgen.add_link(tgen.gears["ce3"], tgen.gears["r1"], "eth0", "eth2")
    tgen.add_link(tgen.gears["ce4"], tgen.gears["r2"], "eth0", "eth2")
    tgen.add_link(tgen.gears["ce5"], tgen.gears["r1"], "eth0", "eth3")
    tgen.add_link(tgen.gears["ce6"], tgen.gears["r2"], "eth0", "eth3")


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    result = required_linux_kernel_version("4.15")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    result = required_linux_kernel_version("6.0")
    if result is not True:
        logger.info("This test will skip header reduced tests (kernel < 6.0)")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    router_list = tgen.routers()
    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.gears["r1"].run("ip link add vrf10 type vrf table 10")
    shutdown_bringup_interface_in_kernel(
        tgen.gears['r1'].tgen,
        tgen.gears['r1'].name,
        "vrf10",
        True,
    )
    tgen.gears["r1"].run("ip link add vrf20 type vrf table 20")
    shutdown_bringup_interface_in_kernel(
        tgen.gears['r1'].tgen,
        tgen.gears['r1'].name,
        "vrf20",
        True,
    )
    tgen.gears["r1"].run("ip link set eth1 master vrf10")
    tgen.gears["r1"].run("ip link set eth2 master vrf10")
    tgen.gears["r1"].run("ip link set eth3 master vrf20")

    tgen.gears["r2"].run("ip link add vrf10 type vrf table 10")
    shutdown_bringup_interface_in_kernel(
        tgen.gears['r2'].tgen,
        tgen.gears['r2'].name,
        "vrf10",
        True,
    )
    tgen.gears["r2"].run("ip link add vrf20 type vrf table 20")
    shutdown_bringup_interface_in_kernel(
        tgen.gears['r2'].tgen,
        tgen.gears['r2'].name,
        "vrf20",
        True,
    )
    tgen.gears["r2"].run("ip link set eth1 master vrf10")
    tgen.gears["r2"].run("ip link set eth2 master vrf20")
    tgen.gears["r2"].run("ip link set eth3 master vrf20")
    tgen.start_router()

    # FOR DEVELOPER:
    # If you want to stop some specific line and start interactive shell,
    # please use tgen.mininet_cli() to start it.


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def open_json_file(filename):
    try:
        with open(filename, "r") as f:
            return json.load(f)
    except IOError:
        assert False, "Could not read file {}".format(filename)


def check_rib(name, cmd, expected_file):
    def _check(name, cmd, expected_file):
        logger.info("polling")
        tgen = get_topogen()
        router = tgen.gears[name]
        output = json.loads(router.vtysh_cmd(cmd))
        expected = open_json_file("{}/{}".format(CWD, expected_file))
        return topotest.json_cmp(output, expected)

    logger.info('[+] check {} "{}" {}'.format(name, cmd, expected_file))
    tgen = get_topogen()
    func = functools.partial(_check, name, cmd, expected_file)
    _, result = topotest.run_and_expect(func, None, count=30, wait=0.5)
    assert result is None, "Failed"


def test_rib():
    check_rib("r1", "show bgp ipv6 vpn json", "r1/vpnv6_rib.json")
    check_rib("r2", "show bgp ipv6 vpn json", "r2/vpnv6_rib.json")
    check_rib("r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_rib.json")
    check_rib("r1", "show ipv6 route vrf vrf20 json", "r1/vrf20_rib.json")
    check_rib("r2", "show ipv6 route vrf vrf10 json", "r2/vrf10_rib.json")
    check_rib("r2", "show ipv6 route vrf vrf20 json", "r2/vrf20_rib.json")
    check_rib("ce1", "show ipv6 route json", "ce1/ipv6_rib.json")
    check_rib("ce2", "show ipv6 route json", "ce2/ipv6_rib.json")
    check_rib("ce3", "show ipv6 route json", "ce3/ipv6_rib.json")
    check_rib("ce4", "show ipv6 route json", "ce4/ipv6_rib.json")
    check_rib("ce5", "show ipv6 route json", "ce5/ipv6_rib.json")
    check_rib("ce6", "show ipv6 route json", "ce6/ipv6_rib.json")


def test_ping():
    check_ping("ce1", "2001:2::2", True, 10, 1)
    check_ping("ce1", "2001:3::2", True, 10, 1)
    check_ping("ce1", "2001:4::2", False, 10, 1)
    check_ping("ce1", "2001:5::2", False, 10, 1)
    check_ping("ce1", "2001:6::2", False, 10, 1)
    check_ping("ce4", "2001:1::2", False, 10, 1)
    check_ping("ce4", "2001:2::2", False, 10, 1)
    check_ping("ce4", "2001:3::2", False, 10, 1)
    check_ping("ce4", "2001:5::2", True, 10, 1)
    check_ping("ce4", "2001:6::2", True, 10, 1)


def test_locator_delete():
    check_ping("ce1", "2001:2::2", True, 10, 1)
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         segment-routing
          srv6
           locators
            no locator loc1
        """
    )
    check_rib("r1", "show bgp ipv6 vpn json", "r1/vpnv6_rib_locator_deleted.json")
    check_rib("r2", "show bgp ipv6 vpn json", "r2/vpnv6_rib_locator_deleted.json")
    check_ping("ce1", "2001:2::2", False, 10, 1)


def test_locator_recreate():
    check_ping("ce1", "2001:2::2", False, 10, 1)
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         segment-routing
          srv6
           locators
            locator loc1
             prefix 2001:db8:1:1::/64
        """
    )
    check_rib("r1", "show bgp ipv6 vpn json", "r1/vpnv6_rib_locator_recreated.json")
    check_rib("r2", "show bgp ipv6 vpn json", "r2/vpnv6_rib_locator_recreated.json")
    check_ping("ce1", "2001:2::2", True, 10, 1)


def test_bgp_locator_unset():
    check_ping("ce1", "2001:2::2", True, 10, 1)
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 65500
          segment-routing srv6
           no locator loc1
        """
    )
    check_rib("r1", "show bgp ipv6 vpn json", "r1/vpnv6_rib_locator_deleted.json")
    check_rib("r2", "show bgp ipv6 vpn json", "r2/vpnv6_rib_locator_deleted.json")
    check_ping("ce1", "2001:2::2", False, 10, 1)


def test_bgp_locator_reset():
    check_ping("ce1", "2001:2::2", False, 10, 1)
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 65500
          segment-routing srv6
           locator loc1
        """
    )
    check_rib("r1", "show bgp ipv6 vpn json", "r1/vpnv6_rib_locator_recreated.json")
    check_rib("r2", "show bgp ipv6 vpn json", "r2/vpnv6_rib_locator_recreated.json")
    check_ping("ce1", "2001:2::2", True, 10, 1)


def test_bgp_srv6_unset():
    check_ping("ce1", "2001:2::2", True, 10, 1)
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 65500
          no segment-routing srv6
        """
    )
    check_rib("r1", "show bgp ipv6 vpn json", "r1/vpnv6_rib_locator_deleted.json")
    check_rib("r2", "show bgp ipv6 vpn json", "r2/vpnv6_rib_locator_deleted.json")
    check_ping("ce1", "2001:2::2", False, 10, 1)


def test_bgp_srv6_reset():
    check_ping("ce1", "2001:2::2", False, 10, 1)
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 65500
          segment-routing srv6
           locator loc1
        """
    )
    check_rib("r1", "show bgp ipv6 vpn json", "r1/vpnv6_rib_locator_recreated.json")
    check_rib("r2", "show bgp ipv6 vpn json", "r2/vpnv6_rib_locator_recreated.json")
    check_ping("ce1", "2001:2::2", True, 10, 1)


def test_bgp_h_encaps_reduced_added():
    tgen = get_topogen()

    result = required_linux_kernel_version("6.0")
    if result is not True:
        pytest.skip(tgen.errors)

    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 65500
          segment-routing srv6
           encap-behavior H_Encaps_Red
        """
    )
    check_rib(
        "r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_rib_h_encaps_reduced.json"
    )
    check_rib(
        "r1", "show ipv6 route vrf vrf20 json", "r1/vrf20_rib_h_encaps_reduced.json"
    )

    check_ping("ce1", "2001:2::2", True, 10, 1)


def test_bgp_h_encaps_reduced_reverted():
    tgen = get_topogen()

    result = required_linux_kernel_version("6.0")
    if result is not True:
        pytest.skip(tgen.errors)

    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 65500
          segment-routing srv6
           no encap-behavior H_Encaps_Red
        """
    )
    check_rib("r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_rib.json")
    check_rib("r1", "show ipv6 route vrf vrf20 json", "r1/vrf20_rib.json")

    check_ping("ce1", "2001:2::2", True, 10, 1)


def test_ce_global_nexthop_recovery():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    ce1 = tgen.gears["ce1"]
    command = "show bgp neighbors 2001:1::1 json"
    neighbor = ce1.vtysh_cmd(command, isjson=True)["2001:1::1"]
    expected = {
        "2001:1::1": {
            "bgpState": "Established",
            "connectionsEstablished": neighbor["connectionsEstablished"],
            "connectionsDropped": neighbor["connectionsDropped"],
            "nexthopGlobal": "2001:1::2",
        }
    }
    check_neighbor = functools.partial(topotest.router_json_cmp, ce1, command, expected)
    _, result = topotest.run_and_expect(check_neighbor, None, count=30, wait=1)
    assert result is None, result

    def _check_address_received(address):
        output = ce1.vtysh_cmd("show bgp martian next-hop")
        if "addr: {}, ".format(address) in output:
            return None
        return "CE1 BGP has not received address {}: {}".format(address, output)

    try:
        ce1.vtysh_cmd(
            """
            configure terminal
             interface eth0
              ipv6 address 2001:1::3/64
            """
        )
        check_address = functools.partial(_check_address_received, "2001:1::3")
        _, result = topotest.run_and_expect(check_address, None, count=30, wait=1)
        assert result is None, result

        ce1.vtysh_cmd(
            """
            configure terminal
             interface eth0
              no ipv6 address 2001:1::2/64
            """
        )
        expected["2001:1::1"]["nexthopGlobal"] = neighbor["nexthopLocal"]
        _, result = topotest.run_and_expect(check_neighbor, None, count=30, wait=1)
        assert (
            result is None
        ), "CE1 did not fall back to its link-local nexthop: {}".format(result)

        ce1.vtysh_cmd(
            """
            configure terminal
             interface eth0
              ipv6 address 2001:1::4/64
            """
        )
        check_address = functools.partial(_check_address_received, "2001:1::4")
        _, result = topotest.run_and_expect(check_address, None, count=30, wait=1)
        assert result is None, result
        _, result = topotest.run_and_expect(check_neighbor, None, count=30, wait=1)
        assert result is None, "An unrelated address replaced CE1's nexthop: {}".format(
            result
        )

        ce1.vtysh_cmd(
            """
            configure terminal
             interface eth0
              ipv6 address 2001:1::2/64
            """
        )
        expected["2001:1::1"]["nexthopGlobal"] = "2001:1::2"
        _, result = topotest.run_and_expect(check_neighbor, None, count=30, wait=1)
        assert result is None, "CE1 did not restore its global nexthop: {}".format(
            result
        )

        check_rib("r1", "show bgp ipv6 vpn json", "r1/vpnv6_rib.json")
        check_rib("r2", "show bgp ipv6 vpn json", "r2/vpnv6_rib.json")
    finally:
        ce1.vtysh_cmd(
            """
            configure terminal
             interface eth0
              ipv6 address 2001:1::2/64
              no ipv6 address 2001:1::3/64
              no ipv6 address 2001:1::4/64
            """
        )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
