#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright 2023 6WIND S.A.
# Authored by Dmytro Shytyi <dmytro.shytyi@6wind.com>
#
# Permission to use, copy, modify, and/or distribute this software
# for any purpose with or without fee is hereby granted, provided
# that the above copyright notice and this permission notice appear
# in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NETDEF DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NETDEF BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
# DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
# WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
# ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE
# OF THIS SOFTWARE.
#

import os
import sys
import json
import functools
import pytest

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.common_config import (
    kill_router_daemons,
    required_linux_kernel_version,
    retry,
    shutdown_bringup_interface_in_kernel,
    start_router_daemons,
)
from lib.checkping import check_ping


def build_topo(tgen):
    r"""
     CE1     CE3      CE5     CE7
    (eth0)  (eth0)   (eth0)  (eth0)
      :2      :2      :2      :2
       |       |       |       |
   192.168.1.0 |       |       |
      /24      |       |       |
      2001:   2001:   2001:   2001:
     1::/64  3::/64  5::/64  8::/64
       |       |       |       |
      :1      :1      :1      :1
   +-(eth1)--(eth2)---(eth3)--(eth4)-+
   |     \   /          |       |    |
   |    (vrf10)     (vrf20)  (vrf30) |
   |             R1                  |
   +----------(eth0)-----------------+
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
    /  2::/64  \ 4::/64  / \ 6::/64 /
   /192.168.2.0|        /   \      /
   \     /24  / \       |   |      |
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
    tgen.add_router("ce7")

    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "eth0", "eth0")
    tgen.add_link(tgen.gears["ce1"], tgen.gears["r1"], "eth0", "eth1")
    tgen.add_link(tgen.gears["ce2"], tgen.gears["r2"], "eth0", "eth1")
    tgen.add_link(tgen.gears["ce3"], tgen.gears["r1"], "eth0", "eth2")
    tgen.add_link(tgen.gears["ce4"], tgen.gears["r2"], "eth0", "eth2")
    tgen.add_link(tgen.gears["ce5"], tgen.gears["r1"], "eth0", "eth3")
    tgen.add_link(tgen.gears["ce6"], tgen.gears["r2"], "eth0", "eth3")
    tgen.add_link(tgen.gears["ce7"], tgen.gears["r1"], "eth0", "eth4")


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    result = required_linux_kernel_version("5.11")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    # This topotest sets net.vrf.strict_mode during setup. That sysctl is
    # available only after the VRF module is loaded; if the module is not loaded,
    # the strict_mode command may fail and the test can fail later.
    # Ensure the VRF module is present and loaded before setting strict_mode.
    if not topotest.module_present("vrf"):
        pytest.skip("VRF kernel module is not available")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    router_list = tgen.routers()
    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.gears["r1"].run("ip link add vrf10 type vrf table 10")
    shutdown_bringup_interface_in_kernel(
        tgen.gears["r1"].tgen,
        tgen.gears["r1"].name,
        "vrf10",
        True,
    )
    tgen.gears["r1"].run("ip link add vrf20 type vrf table 20")
    shutdown_bringup_interface_in_kernel(
        tgen.gears["r1"].tgen,
        tgen.gears["r1"].name,
        "vrf20",
        True,
    )
    tgen.gears["r1"].run("ip link add vrf30 type vrf table 30")
    shutdown_bringup_interface_in_kernel(
        tgen.gears["r1"].tgen,
        tgen.gears["r1"].name,
        "vrf30",
        True,
    )
    tgen.gears["r1"].run("ip link set eth1 master vrf10")
    tgen.gears["r1"].run("ip link set eth2 master vrf10")
    tgen.gears["r1"].run("ip link set eth3 master vrf20")
    tgen.gears["r1"].run("ip link set eth4 master vrf30")
    tgen.gears["r1"].run("ip link add dummy30 type dummy")
    tgen.gears["r1"].run("ip link set dummy30 master vrf30")
    tgen.gears["r1"].run("ip link set dummy30 up")
    tgen.gears["r1"].run("sysctl net.vrf.strict_mode=1")
    tgen.gears["r1"].run("sysctl net.ipv4.conf.default.rp_filter=0")
    tgen.gears["r1"].run("sysctl net.ipv4.conf.all.rp_filter=0")
    tgen.gears["r1"].run("sysctl net.ipv4.conf.lo.rp_filter=0")
    tgen.gears["r1"].run("sysctl net.ipv4.conf.eth0.rp_filter=0")
    tgen.gears["r1"].run("sysctl net.ipv4.conf.eth1.rp_filter=0")
    tgen.gears["r1"].run("sysctl net.ipv4.conf.vrf10.rp_filter=0")

    tgen.gears["r2"].run("ip link add vrf10 type vrf table 10")
    shutdown_bringup_interface_in_kernel(
        tgen.gears["r2"].tgen,
        tgen.gears["r2"].name,
        "vrf10",
        True,
    )
    tgen.gears["r2"].run("ip link add vrf20 type vrf table 20")
    shutdown_bringup_interface_in_kernel(
        tgen.gears["r2"].tgen,
        tgen.gears["r2"].name,
        "vrf20",
        True,
    )
    tgen.gears["r2"].run("ip link set eth1 master vrf10")
    tgen.gears["r2"].run("ip link set eth2 master vrf20")
    tgen.gears["r2"].run("ip link set eth3 master vrf20")
    tgen.gears["r2"].run("sysctl net.vrf.strict_mode=1")
    tgen.gears["r2"].run("sysctl net.ipv4.conf.default.rp_filter=0")
    tgen.gears["r2"].run("sysctl net.ipv4.conf.all.rp_filter=0")
    tgen.gears["r2"].run("sysctl net.ipv4.conf.lo.rp_filter=0")
    tgen.gears["r2"].run("sysctl net.ipv4.conf.eth0.rp_filter=0")
    tgen.gears["r2"].run("sysctl net.ipv4.conf.eth1.rp_filter=0")
    tgen.gears["r2"].run("sysctl net.ipv4.conf.vrf10.rp_filter=0")
    tgen.start_router()

    # FOR DEVELOPER:
    # If you want to stop some specific line and start interactive shell,
    # please use tgen.mininet_cli() to start it.
    # Example:
    # tgen=get_topogen()
    # tgen.mininet_cli()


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
    _, result = topotest.run_and_expect(func, None, count=15, wait=1)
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
    check_ping("ce1", "2001:2::2", True, 10, 0.5)
    check_ping("ce1", "2001:3::2", True, 10, 0.5)
    check_ping("ce1", "2001:4::2", False, 10, 0.5)
    check_ping("ce1", "2001:5::2", False, 10, 0.5)
    check_ping("ce1", "2001:6::2", False, 10, 0.5)
    check_ping("ce4", "2001:1::2", False, 10, 0.5)
    check_ping("ce4", "2001:2::2", False, 10, 0.5)
    check_ping("ce4", "2001:3::2", False, 10, 0.5)
    check_ping("ce4", "2001:5::2", True, 10, 0.5)
    check_ping("ce4", "2001:6::2", True, 10, 0.5)


def test_sid_per_afv6_auto():
    check_rib("r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_afv6_auto_sid_rib.json")
    check_ping("ce1", "2001:2::2", True, 10, 0.5)
    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          address-family ipv6 unicast
           no sid vpn export auto
        """
    )
    check_rib(
        "r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_afv6_auto_no_sid_rib.json"
    )
    check_ping("ce1", "2001:2::2", False, 10, 0.5)

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          address-family ipv6 unicast
           sid vpn export auto
        """
    )
    check_rib("r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_afv6_auto_sid_rib.json")
    check_ping("ce1", "2001:2::2", True, 10, 0.5)

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          address-family ipv6 unicast
           no sid vpn export auto
        """
    )
    check_rib(
        "r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_afv6_auto_no_sid_rib.json"
    )
    check_ping("ce1", "2001:2::2", False, 10, 0.5)


def test_sid_per_afv6_manual():
    check_rib(
        "r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_afv6_manual_no_sid_rib.json"
    )
    check_ping("ce1", "2001:2::2", False, 10, 0.5)

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          address-family ipv6 unicast
           sid vpn export 8
        """
    )

    check_rib(
        "r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_afv6_manual_sid_rib.json"
    )
    check_ping("ce1", "2001:2::2", True, 10, 0.5)

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          address-family ipv6 unicast
           no sid vpn export 8
        """
    )
    check_rib(
        "r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_afv6_manual_no_sid_rib.json"
    )
    check_ping("ce1", "2001:2::2", False, 10, 0.5)


def test_sid_per_afv4_auto():
    check_rib("r1", "show ip route vrf vrf10 json", "r1/vrf10_afv4_auto_sid_rib.json")
    check_ping("ce1", "192.168.2.2", True, 10, 0.5)
    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          address-family ipv4 unicast
           no sid vpn export auto
        """
    )

    check_rib(
        "r1", "show ip route vrf vrf10 json", "r1/vrf10_afv4_auto_no_sid_rib.json"
    )
    check_ping("ce1", "192.168.2.2", False, 10, 0.5)

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          address-family ipv4 unicast
           sid vpn export auto
        """
    )

    check_rib("r1", "show ip route vrf vrf10 json", "r1/vrf10_afv4_auto_sid_rib.json")
    check_ping("ce1", "192.168.2.2", True, 10, 0.5)

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          address-family ipv4 unicast
           no sid vpn export auto
        """
    )
    check_rib(
        "r1", "show ip route vrf vrf10 json", "r1/vrf10_afv4_auto_no_sid_rib.json"
    )
    check_ping("ce1", "192.168.2.2", False, 10, 0.5)


def test_sid_per_afv4_manual():
    check_rib(
        "r1", "show ip route vrf vrf10 json", "r1/vrf10_afv4_manual_no_sid_rib.json"
    )
    check_ping("ce1", "192.168.2.2", False, 10, 0.5)
    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          address-family ipv4 unicast
           sid vpn export 8
        """
    )

    check_rib("r1", "show ip route vrf vrf10 json", "r1/vrf10_afv4_manual_sid_rib.json")
    check_ping("ce1", "192.168.2.2", True, 10, 0.5)

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          address-family ipv4 unicast
           no sid vpn export 8
        """
    )
    check_ping("ce1", "192.168.2.2", False, 10, 0.5)
    check_rib(
        "r1", "show ip route vrf vrf10 json", "r1/vrf10_afv4_manual_no_sid_rib.json"
    )


def test_sid_per_vrf_auto():
    check_rib(
        "r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_pervrf_auto_no_sid_rib.json"
    )
    check_ping("ce1", "2001:2::2", False, 10, 0.5)
    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          sid vpn per-vrf export auto
        """
    )

    check_rib(
        "r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_pervrf6_auto_sid_rib.json"
    )
    check_ping("ce1", "2001:2::2", True, 10, 0.5)
    check_rib(
        "r1", "show ip route vrf vrf10 json", "r1/vrf10_pervrf4_auto_sid_rib.json"
    )
    check_ping("ce1", "192.168.2.2", True, 10, 0.5)

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
           no sid vpn per-vrf export auto
        """
    )

    check_rib(
        "r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_pervrf_auto_no_sid_rib.json"
    )
    check_ping("ce1", "2001:2::2", False, 10, 0.5)


def test_sid_per_vrf_manual():
    check_rib(
        "r1", "show ip route vrf vrf10 json", "r1/vrf10_pervrf_manual_no_sid_rib.json"
    )
    check_ping("ce1", "192.168.2.2", False, 10, 0.5)
    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
          sid vpn per-vrf export 8
        """
    )

    check_rib(
        "r1", "show ipv6 route vrf vrf10 json", "r1/vrf10_pervrf6_manual_sid_rib.json"
    )
    check_ping("ce1", "2001:2::2", True, 10, 0.5)
    check_rib(
        "r1", "show ip route vrf vrf10 json", "r1/vrf10_pervrf4_manual_sid_rib.json"
    )
    check_ping("ce1", "192.168.2.2", True, 10, 0.5)

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf10
           no sid vpn per-vrf export 8
        """
    )

    check_rib(
        "r1", "show ip route vrf vrf10 json", "r1/vrf10_pervrf_manual_no_sid_rib.json"
    )
    check_ping("ce1", "192.168.2.2", False, 10, 0.5)


def test_sid_move_to_locator3_vrf20():
    "Moving vrf20 from locator loc2 to locator loc3"
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf20
          segment-routing srv6
           no locator loc2
           locator loc3
        """
    )
    check_rib("r1", "show bgp ipv6 vpn 2001:5::/64 json", "r1/vrf20_2001_5.json")


def test_sid_move_back_to_locator2_vrf20():
    "Moving vrf20 from locator loc3 to locator loc2"
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf20
          segment-routing srv6
           no locator loc3
           locator loc2
        """
    )


def test_sid_suppress_locator_vrf20():
    check_rib("r2", "show ipv6 route vrf vrf20 json", "r2/vrf20_rib.json")
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf20
          no segment-routing srv6
        """
    )
    # 2001:5::/64 should be present with SID from vrf20
    check_rib("r2", "show ipv6 route vrf vrf20 json", "r2/vrf20_rib_one_locator.json")


def test_sid_suppress_locator_vrf_default():
    """
    Test that no IPv6 vpn prefixes from R1 can be advertised to R2
    """
    check_rib("r1", "show bgp ipv6 vpn json", "r1/vpnv6_rib_2.json")
    check_rib("r2", "show bgp ipv6 vpn json", "r2/vpnv6_rib_2.json")
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1
          no segment-routing srv6
        """
    )
    # r2 should have 3 entries
    check_rib("r2", "show bgp ipv6 vpn json", "r2/vpnv6_rib_unselected.json")

    # no vpn prefixes from r1 are exported
    check_rib("r1", "show bgp ipv6 vpn json", "r1/vpnv6_rib_unselected.json")


def test_sid_suppress_srv6_keeps_srv6_only_default():
    """
    Test that 'no segment-routing srv6' does not leave 'no srv6-only'
    in the BGP instances of R1
    """
    output = (
        get_topogen().gears["r1"].vtysh_cmd("show running-config bgpd", raises=True)
    )
    for instance in ("router bgp 1\n", "router bgp 1 vrf vrf20\n"):
        assert instance in output, "'{}' not found in r1 configuration:\n{}".format(
            instance.strip(), output
        )
    assert (
        "no srv6-only" not in output
    ), "'no srv6-only' found in r1 configuration:\n{}".format(output)


def test_sid_add_locator_vrf_10():
    """
    Test that IPv6 vpn prefixes for VRF10 can be advertised to R2 with SRv6 SID
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf10
          segment-routing srv6
           locator loc2
        """
    )
    # 2001:1::/64 and 2001:3::/64 should be present
    check_rib("r2", "show ipv6 route vrf vrf10 json", "r2/vrf10_rib_one_locator.json")


def test_sid_vrf_30_basic_config():
    """
    Test that VPN prefix is valid, after configuring the VRF with no label
    Test that the prefix of dummy30 and the prefix received from ce7 are
    exported
    """
    r1 = get_topogen().gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf30
          segment-routing srv6
           no srv6-only
          !
          bgp router-id 192.0.2.1
          no bgp ebgp-requires-policy
          no bgp default ipv4-unicast
          neighbor 2001:8::2 remote-as 7
          neighbor 2001:8::2 timers 3 10
          neighbor 2001:8::2 timers connect 1
          address-family ipv6 unicast
           neighbor 2001:8::2 activate
           rd vpn export 1:30
           rt vpn both 55:55
           import vpn
           export vpn
           redistribute connected
          exit-address-family
        """
    )
    # exported vpn prefix is exported and selected with MPLS label set to 3
    check_rib(
        "r1",
        "show bgp ipv6 vpn 2001:8::/64 json",
        "r1/vpnv6_rib_2001_8_valid_with_label_3.json",
    )

    @retry(retry_timeout=30)
    def check_vpn_prefixes_exported(prefixes):
        for prefix in prefixes:
            output = json.loads(r1.vtysh_cmd(f"show bgp ipv6 vpn {prefix} json"))
            if "1:30" not in output:
                return f"{prefix} not exported to VPN"
        return True

    result = check_vpn_prefixes_exported(["2001:88::/64", "2001:77::/64"])
    assert result is True, result


def test_sid_vrf_30_mpls():
    """
    Test that VPN prefix is valid, after configuring the MPLS
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf30
          address-family ipv6 unicast
           label vpn export auto
          exit-address-family
        """
    )
    # exported vpn prefix is exported and selected
    check_rib(
        "r1", "show bgp ipv6 vpn 2001:8::/64 json", "r1/vpnv6_rib_2001_8_mpls.json"
    )


def test_sid_add_vrf_30_no_mpls():
    """
    Test that VPN prefix is invalid, after unconfiguring the MPLS
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf30
          address-family ipv6 unicast
           no label vpn export auto
          exit-address-family
        """
    )
    # exported vpn prefix is exported and selected with MPLS label set to 3
    check_rib(
        "r1",
        "show bgp ipv6 vpn 2001:8::/64 json",
        "r1/vpnv6_rib_2001_8_valid_with_label_3.json",
    )


def test_sid_add_vrf_30_srv6():
    """
    Test that VPN prefix is valid, after configuring SRv6
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf30
          segment-routing srv6
           locator loc2
          exit
          address-family ipv6 unicast
           sid vpn export auto
          exit-address-family
        """
    )
    # exported vpn prefix is exported and selected
    # exported vpn prefix has srv6 options
    check_rib(
        "r1", "show bgp ipv6 vpn 2001:8::/64 json", "r1/vpnv6_rib_2001_8_srv6.json"
    )


@retry(retry_timeout=10)
def check_vpn_bestpath_dataplane(router, prefixes, dataplane):
    dataplanes = {}
    for prefix in prefixes:
        output = json.loads(router.vtysh_cmd(f"show bgp ipv6 vpn {prefix} json"))
        paths = output.get("1:30", {}).get("paths", [])
        if len(paths) != 2:
            return f"{prefix}: 2 paths expected, {len(paths)} found"
        for path in paths:
            if path.get("bestpath", {}).get("overall"):
                dataplanes[prefix] = "srv6" if "remoteSid" in path else "mpls"
        if prefix not in dataplanes:
            return f"{prefix}: no bestpath found"
    if set(dataplanes.values()) != {dataplane}:
        return f"{dataplane} bestpath expected: {dataplanes}"
    return True


def test_sid_add_vrf_30_srv6_and_mpls():
    """
    Test that 2 VPN prefixs are present on r1, after configuring SRv6, then MPLS
    Configure 'bgp bestpath prefer-mpls-over-srv6' on r1
    Test that MPLS and SRv6 are both present, only MPLS is bestpath
    Test that the prefix of dummy30 and the prefix received from ce7 select
    the MPLS bestpath
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1
          bgp bestpath prefer-mpls-over-srv6
         router bgp 1 vrf vrf30
          address-family ipv6 unicast
           label vpn export auto
          exit-address-family
        """
    )
    check_rib(
        "r1",
        "show bgp ipv6 vpn 2001:8::/64 json",
        "r1/vpnv6_rib_2001_8_srv6_and_mpls.json",
    )
    result = check_vpn_bestpath_dataplane(
        get_topogen().gears["r1"], ["2001:88::/64", "2001:77::/64"], "mpls"
    )
    assert result is True, result


def test_sid_add_vrf_30_remove_srv6_keep_mpls():
    """
    Test that unconfiguring SRv6 will trigger removal of VPN SRv6 prefix
    Test that VPN MPLS prefix is selected
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf30
          address-family ipv6 unicast
           no sid vpn export auto
          exit-address-family
        """
    )
    # exported vpn prefix is exported and selected
    # exported vpn prefix has no srv6 options, and mpls value
    check_rib(
        "r1", "show bgp ipv6 vpn 2001:8::/64 json", "r1/vpnv6_rib_2001_8_mpls.json"
    )


def test_sid_add_vrf_30_readd_srv6_keep_mpls():
    """
    Test that reconfiguring SRv6 will trigger add of VPN SRv6 prefix
    Test that VPN MPLS prefix remains selected
    Test that the prefix of dummy30 and the prefix received from ce7 select
    the MPLS bestpath
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf30
          address-family ipv6 unicast
           sid vpn export auto
          exit-address-family
        """
    )
    check_rib(
        "r1",
        "show bgp ipv6 vpn 2001:8::/64 json",
        "r1/vpnv6_rib_2001_8_srv6_and_mpls.json",
    )
    result = check_vpn_bestpath_dataplane(
        get_topogen().gears["r1"], ["2001:88::/64", "2001:77::/64"], "mpls"
    )
    assert result is True, result


def test_sid_add_peer_srv6_check_both_entries_received():
    """
    Configure peer 2001::2 with addpath
    Test that both SRv6 and MPLS prefixes are sent to r2
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1
          address-family ipv6 vpn
           neighbor 2001::2 addpath-tx-all-paths
          exit-address-family
        """
    )
    check_rib(
        "r2", "show bgp ipv6 vpn 2001:8::/64 json", "r2/vpnv6_rib_2001_8_mpls_srv6.json"
    )


def test_sid_r2_add_route_map_to_priorize_mpls_entry():
    """
    Configure a route-map on r2 so that bestpath in VPN is the MPLS VPN update
    Test that MPLS prefix is bestpath
    """
    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         bgp route-map delay-timer 5
         route-map rmap permit 10
          match vpn dataplane mpls
          set local-preference 250
         exit
         route-map rmap permit 20
         exit
         router bgp 2
          address-family ipv6 vpn
           neighbor 2001::1 route-map rmap in
          exit-address-family
        """
    )
    check_rib(
        "r2",
        "show bgp ipv6 vpn 2001:8::/64 json",
        "r2/vpnv6_rib_2001_8_mpls_srv6_localpref.json",
    )


def test_sid_add_peer_srv6_check_srv6_entry_selected_on_vrf():
    """
    Configure vrf20 so that 2001:8::/64 is imported.
    Test that on vrf20, only srv6 received prefix is selected.
    """

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf20
          address-family ipv6 unicast
           rt vpn both 88:88 55:55
          exit
        """
    )
    logger.info("On r2, check that the SRv6 prefix 2001:8::/64 is selected in vrf20")
    check_rib(
        "r2",
        "show bgp vrf vrf20 ipv6 2001:8::/64 json",
        "r2/vrf20_ipv6_2001_8_both_srv6_selected.json",
    )


def test_sid_add_peer_no_srv6_only():
    """
    Configure no srv6-only on r2 default VRF
    Test that on vrf20, that MPLS prefix 2001:8::/64 is imported
    """

    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2
          segment-routing srv6
           no srv6-only
          exit
         exit
        """
    )

    logger.info("On r2, check that the MPLS prefix 2001:8::/64 is selected in vrf20")
    check_rib(
        "r2",
        "show bgp vrf vrf20 ipv6 2001:8::/64 json",
        "r2/vrf20_ipv6_2001_8_both_mpls_selected.json",
    )


def test_sid_r2_del_route_map_to_depriorize_mpls_entry():
    """
    Unconfigure the r2 route-map initially used to priorize mpls entry
    Test that both SRv6 and MPLS VPN prefixes are received.
    """
    get_topogen().gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2
          address-family ipv6 vpn
           no neighbor 2001::1 route-map rmap in
          exit-address-family
         exit
         no route-map rmap
        """
    )
    check_rib(
        "r2", "show bgp ipv6 vpn 2001:8::/64 json", "r2/vpnv6_rib_2001_8_mpls_srv6.json"
    )


def test_sid_add_peer_srv6_filtered():
    """
    Configure peer 2001::2 with encapsulation-srv6
    Test that SRv6 prefixes only are sent to r2 (2001::8 will not be present)
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1
          address-family ipv6 vpn
           neighbor 2001::2 encapsulation-srv6
          exit-address-family
        """
    )
    check_rib(
        "r2", "show bgp ipv6 vpn 2001:8::/64 json", "r2/vpnv6_rib_2001_8_srv6.json"
    )


def test_sid_add_peer_srv6_not_filtered():
    """
    Unconfigure peer 2001::2 with encapsulation-srv6
    Test that SRv6 and MPLS prefixes are sent to r2 (2001::8 will be present)
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1
          address-family ipv6 vpn
           no neighbor 2001::2 encapsulation-srv6
          exit-address-family
        """
    )
    check_rib(
        "r2", "show bgp ipv6 vpn 2001:8::/64 json", "r2/vpnv6_rib_2001_8_mpls_srv6.json"
    )


def test_sid_add_peer_mpls_filtered():
    """
    configure peer 2001::2 with encapsulation-mpls
    Test that MPLS prefixes are sent to r2 (2001::1 and 2001::3 will not be present)
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1
          address-family ipv6 vpn
           neighbor 2001::2 encapsulation-mpls
          exit-address-family
        """
    )
    check_rib(
        "r2", "show bgp ipv6 vpn 2001:8::/64 json", "r2/vpnv6_rib_2001_8_mpls.json"
    )


def test_sid_add_peer_mpls_not_filtered():
    """
    Unconfigure peer 2001::2 with encapsulation-mpls
    Test that MPLS and SRv6 prefixes are sent to r2 (2001::1 2001::3 will be present)
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1
          address-family ipv6 vpn
           no neighbor 2001::2 encapsulation-mpls
          exit-address-family
        """
    )
    check_rib(
        "r2", "show bgp ipv6 vpn 2001:8::/64 json", "r2/vpnv6_rib_2001_8_mpls_srv6.json"
    )


def test_sid_add_vrf_30_srv6_only():
    """
    Test that VPN prefix is valid, after unconfiguring MPLS
    Test that SRv6 is the chosen dataplane
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf30
          address-family ipv6 unicast
           no label vpn export auto
          exit-address-family
        """
    )
    # exported vpn prefix is exported and selected
    # exported vpn prefix has srv6 options
    check_rib(
        "r1", "show bgp ipv6 vpn 2001:8::/64 json", "r1/vpnv6_rib_2001_8_srv6.json"
    )


def test_sid_reenable_both_srv6_and_mpls():
    """
    Reenable label vpn export auto to r1
    Test that SRv6 and MPLS prefixes are sent to r2 (2001::8 will be present)
    """
    get_topogen().gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf30
          address-family ipv6 unicast
           label vpn export auto
          exit-address-family
        """
    )
    check_rib(
        "r2", "show bgp ipv6 vpn 2001:8::/64 json", "r2/vpnv6_rib_2001_8_mpls_srv6.json"
    )


@retry(retry_timeout=10)
def _check_show_bgp_vrf_ipv6_prefix(router, vrf, prefix, mpls, srv6):
    output = json.loads(router.vtysh_cmd(f"show bgp vrf {vrf} ipv6 {prefix} json"))
    found_srv6 = False
    found_mpls = False
    if "paths" not in output.keys():
        if not mpls and not srv6:
            return True
        return "paths key not found"
    paths = output["paths"]
    for path in paths:
        if "remoteSid" in path.keys() and not srv6:
            return f"SRv6 path found for {prefix} unexpected"
        if "remoteSid" in path.keys():
            if not srv6:
                return f"SRv6 path found for {prefix} unexpected"
            valid = path.get("valid", False)
            if valid:
                found_srv6 = True
            else:
                return (
                    f"SRv6 path 'valid' value for {prefix} unexpected, expected {srv6}"
                )
        else:
            if not mpls:
                return f"MPLS path found for {prefix} unexpected"
            valid = path.get("valid", False)
            if valid:
                found_mpls = True
            else:
                return (
                    f"MPLS path 'valid' value for {prefix} unexpected, expected {mpls}"
                )
    if not found_srv6 and not srv6:
        found_srv6 = True
    if not found_mpls and not mpls:
        found_mpls = True
    if found_mpls and found_srv6:
        return True
    return f"only one path has been found : MPLS {found_mpls}, SRv6 {found_srv6}"


@retry(retry_timeout=10)
def _check_show_bgp_ipv6_vpn_selected(router, prefix, mpls, srv6):
    output = json.loads(router.vtysh_cmd(f"show bgp ipv6 vpn {prefix} json"))
    found_srv6 = False
    found_mpls = False
    if "1:30" not in output.keys() or "paths" not in output["1:30"].keys():
        return "RD 1:30 not found, or paths key not found"
    paths = output["1:30"]["paths"]
    for path in paths:
        if "remoteSid" in path.keys():
            valid = path.get("valid", False)
            if srv6 and valid:
                found_srv6 = True
            elif not srv6 and not valid:
                found_srv6 = True
            else:
                return (
                    f"SRv6 path 'valid' value for {prefix} unexpected, expected {srv6}"
                )
        else:
            valid = path.get("valid", False)
            if mpls and valid:
                found_mpls = True
            elif not mpls and not valid:
                found_mpls = True
            else:
                return (
                    f"MPLS path 'valid' value for {prefix} unexpected, expected {mpls}"
                )
    if found_mpls and found_srv6:
        return True
    return f"only one path has been found : MPLS {found_mpls}, SRv6 {found_srv6}"


@retry(retry_timeout=10)
def _check_show_bgp_ipv6_vpn_not_present(router, prefix):
    output = json.loads(router.vtysh_cmd(f"show bgp ipv6 vpn {prefix} json"))
    if "1:30" in output.keys():
        return f"show bgp ipv6 vpn {prefix} not empty"
    return True


def test_sid_disable_redistribute_on_r1_vrf30():
    """
    Disable redistribute connected on r1/vrf30
    Test that none of those prefixes are present on r2
    """
    tgen = get_topogen()
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf30
          address-family ipv6 unicast
           no redistribute connected
          exit-address-family
        """
    )

    success = _check_show_bgp_ipv6_vpn_not_present(
        tgen.gears["r2"],
        "2001:8::/64",
    )
    assert success is True, "network 2001:8::/64 not present on r2: still present"


def test_sid_reenable_redistribute_on_r1_vrf30():
    """
    Disable redistribute connected on r1/vrf30
    Test that none of those prefixes are present on r2
    """
    tgen = get_topogen()
    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf30
          address-family ipv6 unicast
           redistribute connected
          exit-address-family
        """
    )
    check_rib(
        "r2", "show bgp ipv6 vpn 2001:8::/64 json", "r2/vpnv6_rib_2001_8_mpls_srv6.json"
    )


def test_sid_configure_r2_listener_as_srv6():
    """
    Enable R2 as srv6 receiver
    Test that SRv6 and MPLS prefixes are received, and that r2 only selects SRv6
    """
    tgen = get_topogen()
    tgen.gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2
          address-family ipv6 vpn
           neighbor 2001::1 encapsulation-srv6
          exit-address-family
        """
    )

    success = _check_show_bgp_ipv6_vpn_selected(
        tgen.gears["r2"], "2001:8::/64", mpls=False, srv6=True
    )
    assert (
        success is True
    ), "network 2001:8::/64 selected for SRv6, unselected for MPLS: not found on r2"


def test_sid_configure_r2_listener_as_srv6_and_mpls():
    """
    Enable R2 as MPLS receiver
    Test that SRv6 and MPLS prefixes are received, and that r2 selects both SRv6 and MPLS
    """
    tgen = get_topogen()
    tgen.gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2
          address-family ipv6 vpn
           neighbor 2001::1 encapsulation-mpls
          exit-address-family
        """
    )

    success = _check_show_bgp_ipv6_vpn_selected(
        tgen.gears["r2"], "2001:8::/64", mpls=True, srv6=True
    )
    assert (
        success is True
    ), "network 2001:8::/64 selected for MPLS, selected for SRv6: not found on r2"


def test_sid_configure_r2_listener_as_mpls():
    """
    Disable R2 as SRv6 receiver
    Test that SRv6 and MPLS prefixes are received, and that r2 selects both SRv6 and MPLS
    """
    tgen = get_topogen()
    tgen.gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2
          address-family ipv6 vpn
           no neighbor 2001::1 encapsulation-srv6
          exit-address-family
        """
    )

    success = _check_show_bgp_ipv6_vpn_selected(
        tgen.gears["r2"], "2001:8::/64", mpls=True, srv6=False
    )
    assert (
        success is True
    ), "network 2001:8::/64 selected for MPLS, unselected for SRv6: not found on r2"


def test_sid_configure_r2_listener_as_srv6_and_mpls_again():
    """
    Enable R2 as both MPLS and SRv6 receiver
    Test that SRv6 and MPLS prefixes are received, and that r2 selects both SRv6 and MPLS
    - vrf20 is being added a RT to import the 2001:8:: entries
    - label vpn export auto is added to ensure nexthop validity
    """
    tgen = get_topogen()
    tgen.gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf20
          address-family ipv6 unicast
           label vpn export auto
          exit-address-family
         exit
         router bgp 2
          address-family ipv6 vpn
           neighbor 2001::1 encapsulation-srv6
          exit-address-family
        """
    )

    logger.info(
        "On r2, check that 2 VPN prefixes MPLS and SRv6 for 2001:8::/64 are received"
    )
    success = _check_show_bgp_ipv6_vpn_selected(
        tgen.gears["r2"], "2001:8::/64", mpls=True, srv6=True
    )
    assert (
        success is True
    ), "VPN path 2001:8::/64 present for MPLS, selected for SRv6: not found on r2"

    logger.info(
        "On r2, check that 2 prefixes MPLS and SRv6 for 2001:8::/64 are imported on vrf20"
    )
    success = _check_show_bgp_vrf_ipv6_prefix(
        tgen.gears["r2"], "vrf20", "2001:8::/64", mpls=True, srv6=True
    )
    assert (
        success is True
    ), "path 2001:8::/64 on vrf20 present for MPLS, present for SRv6: not found on r2"


def test_sid_configure_r2_listener_with_route_map_import_drop_mpls():
    """
    Add a route-map at vrf20 importation with the 'match vpn-dataplane srv6' command
    Test that when VPN prefixes are imported, one can import only the SRv6 prefix
    """
    tgen = get_topogen()
    tgen.gears["r2"].vtysh_cmd(
        """
        configure terminal
         router bgp 2 vrf vrf20
          address-family ipv6 unicast
           route-map vpn import rmap
          exit-address-family
         exit
         route-map rmap permit 1
           match vpn dataplane srv6
         exit
        """
    )
    logger.info(
        "On r2, check that with a route-map match vpn dataplane srv6, only SRv6 prefix is imported on vrf20"
    )
    success = _check_show_bgp_vrf_ipv6_prefix(
        tgen.gears["r2"], "vrf20", "2001:8::/64", mpls=False, srv6=True
    )
    assert (
        success is True
    ), "path 2001:8::/64 on vrf20 present for srv6, not present for MPLS: not found on r2"


def test_sid_configure_r2_listener_with_route_map_import_drop_srv6():
    """
    Use previous route-map at vrf20 importation with the 'match vpn-dataplane mpls' command
    Test that when VPN prefixes are imported, one can import only the MPLS prefix
    """
    tgen = get_topogen()
    tgen.gears["r2"].vtysh_cmd(
        """
        configure terminal
         route-map rmap permit 1
           match vpn dataplane mpls
         exit
        """
    )
    logger.info(
        "On r2, check that with a route-map match vpn dataplane mpls, only MPLS prefix is imported on vrf20"
    )
    success = _check_show_bgp_vrf_ipv6_prefix(
        tgen.gears["r2"], "vrf20", "2001:8::/64", mpls=True, srv6=False
    )
    assert (
        success is True
    ), "path 2001:8::/64 on vrf20 present for srv6, not present for MPLS: not found on r2"


def test_sid_configure_r2_listener_with_route_map_import_drop_srv6_and_mpls():
    """
    Use previous route-map at vrf20 importation with the 'match vpn-dataplane vxlan' command
    Test that when VPN prefixes are imported, one can import none of the prefixes
    """
    tgen = get_topogen()
    tgen.gears["r2"].vtysh_cmd(
        """
        configure terminal
         route-map rmap permit 1
           match vpn dataplane vxlan
         exit
        """
    )
    logger.info(
        "On r2, check that with a route-map match vpn dataplane vxlan, no prefix is imported on vrf20"
    )
    success = _check_show_bgp_vrf_ipv6_prefix(
        tgen.gears["r2"], "vrf20", "2001:8::/64", mpls=False, srv6=False
    )
    assert (
        success is True
    ), "path 2001:8::/64 on vrf20 present for srv6, not present for MPLS: not found on r2"


def test_sid_zebra_restart():
    """
    Restart zebra on r1 while bgpd keeps running. The stopped zebra has lost
    the SIDs allocated by bgp for the VRFs, and their local SIDs: bgp must
    withdraw the VPN paths exported with these SIDs while zebra is stopped,
    and allocate its SIDs again once zebra is started again. Check that r2
    has no VPN path with a SID from r1 while zebra is stopped, that zebra
    has again a SID allocated by bgp for each context that had one before
    the restart, and that its local SID is installed.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def get_bgp_sids_per_context():
        output = json.loads(r1.vtysh_cmd("show segment-routing srv6 sid json"))
        sids = {}
        for sid, sid_info in output.items():
            clients = [c.get("protocol") for c in sid_info.get("clients", [])]
            if "bgp" not in clients:
                continue
            context = (
                sid_info.get("context", {}).get("vrfName"),
                sid_info.get("behavior"),
            )
            sids[context] = sid
        return sids

    contexts = get_bgp_sids_per_context()
    assert contexts, "no SID allocated by bgp before the zebra restart"
    output = r1.vtysh_cmd("show segment-routing srv6 sid")
    logger.info(output)

    def get_r2_vpn_sids_from_r1():
        received = []
        for afi in ("ipv4", "ipv6"):
            output = json.loads(
                tgen.gears["r2"].vtysh_cmd(f"show bgp {afi} vpn detail json")
            )
            rds = output.get("routes", {}).get("routeDistinguishers", {})
            for rd, prefixes in rds.items():
                for prefix, paths in prefixes.items():
                    for path in paths:
                        if path.get("peer", {}).get("peerId") != "2001::1":
                            continue
                        sid = path.get("remoteTransposedSid", path.get("remoteSid"))
                        if sid:
                            received.append((rd, prefix, sid))
        return received

    kill_router_daemons(tgen, "r1", ["zebra"])

    @retry(retry_timeout=60)
    def check_r2_has_no_sid_from_r1():
        received = get_r2_vpn_sids_from_r1()
        if received:
            rd, prefix, sid = received[0]
            return f"r2 still uses SID {sid} from r1 for {rd} {prefix}"
        return True

    result = check_r2_has_no_sid_from_r1()
    output = tgen.gears["r2"].vtysh_cmd("show bgp ipv6 vpn")
    logger.info(output)
    assert result is True, result

    start_router_daemons(tgen, "r1", ["zebra"])

    @retry(retry_timeout=60)
    def check_bgp_sids_allocated_again():
        sids = get_bgp_sids_per_context()
        for context in contexts:
            if context not in sids:
                return f"no SID allocated by bgp for {context}"
            sid = sids[context]
            output = json.loads(r1.vtysh_cmd(f"show ipv6 route {sid}/128 json"))
            routes = output.get(f"{sid}/128", [])
            if not any(route.get("installed") for route in routes):
                return f"local SID {sid} of {context} not installed"
        return True

    result = check_bgp_sids_allocated_again()
    output = r1.vtysh_cmd("show segment-routing srv6 sid")
    logger.info(output)
    assert result is True, result

    @retry(retry_timeout=60)
    def check_r2_uses_sids_allocated_again():
        sids = set(get_bgp_sids_per_context().values())
        received = get_r2_vpn_sids_from_r1()
        if not received:
            return "r2 has no VPN path with a SID from r1"
        for rd, prefix, sid in received:
            if sid not in sids:
                return f"r2 uses SID {sid} for {rd} {prefix}, not allocated on r1"
        return True

    result = check_r2_uses_sids_allocated_again()
    output = tgen.gears["r2"].vtysh_cmd("show bgp ipv6 vpn")
    logger.info(output)
    assert result is True, result


def _check_vpn_paths_per_encapsulation(router, afi, prefix, rd, mpls, srv6):
    output = router.vtysh_cmd(f"show bgp {afi} vpn {prefix} json", isjson=True)
    if rd not in output:
        return f"{router.name}: RD {rd} not found for {prefix}"
    count = {"mpls": 0, "srv6": 0}
    for path in output[rd]["paths"]:
        if not path.get("valid", False):
            continue
        count["srv6" if "remoteSid" in path else "mpls"] += 1
    if count != {"mpls": mpls, "srv6": srv6}:
        return (
            f"{router.name}: {prefix} RD {rd} has {count['mpls']} MPLS and "
            f"{count['srv6']} SRv6 valid paths, expected {mpls} and {srv6}"
        )
    return None


def check_vpn_paths_per_encapsulation(router, afi, prefix, rd, mpls, srv6):
    test_func = functools.partial(
        _check_vpn_paths_per_encapsulation, router, afi, prefix, rd, mpls, srv6
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=2)
    assert result is None, result


def _check_encapsulation_selected(router, afi, prefix, rd, expected):
    output = router.vtysh_cmd(f"show bgp {afi} vpn {prefix} json", isjson=True)
    if rd not in output:
        return f"{router.name}: RD {rd} not found for {prefix}"
    selected = sorted(
        path["bestpath"]["bestpathFromEncapsulation"]
        for path in output[rd]["paths"]
        if "bestpathFromEncapsulation" in path.get("bestpath", {})
    )
    if selected != expected:
        return (
            f"{router.name}: {prefix} RD {rd} selected {selected}, expected {expected}"
        )
    return None


def check_encapsulation_selected(router, afi, prefix, rd, expected):
    test_func = functools.partial(
        _check_encapsulation_selected, router, afi, prefix, rd, expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=2)
    assert result is None, result


def test_addpath_encapsulation_ce1_ce3_ecmp():
    """
    Configure r1 vrf10 with MPLS and SRv6, and with iBGP peerings with ce1
    and ce3, which both advertise 2005:5::5/128. r1 exports the 2 ECMP paths
    with both encapsulations, and advertises the 4 VPN paths to r2 with
    addpath-tx-all-paths.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.gears["r1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1 vrf vrf10
          segment-routing srv6
           no srv6-only
          exit
          neighbor 2001:1::2 remote-as 1
          neighbor 2001:1::2 timers 3 10
          neighbor 2001:1::2 timers connect 1
          neighbor 2001:3::2 remote-as 1
          neighbor 2001:3::2 timers 3 10
          neighbor 2001:3::2 timers connect 1
          address-family ipv4 unicast
           no neighbor 2001:1::2 activate
           no neighbor 2001:3::2 activate
          exit-address-family
          address-family ipv6 unicast
           label vpn export auto
           neighbor 2001:1::2 activate
           neighbor 2001:3::2 activate
          exit-address-family
        """
    )
    for ce, address, peer in (
        ("ce1", "169.254.0.1", "2001:1::1"),
        ("ce3", "169.254.0.3", "2001:3::1"),
    ):
        tgen.gears[ce].vtysh_cmd(
            f"""
            configure terminal
             interface lo
              ip address {address}/32
             exit
             router bgp 1
              bgp router-id {address}
              no bgp network import-check
              neighbor {peer} remote-as 1
              neighbor {peer} timers 3 10
              neighbor {peer} timers connect 1
              address-family ipv4 unicast
               no neighbor {peer} activate
              exit-address-family
              address-family ipv6 unicast
               neighbor {peer} activate
               network 2005:5::5/128
              exit-address-family
            """
        )

    logger.info("On r2, check that 2 MPLS and 2 SRv6 paths are received")
    check_vpn_paths_per_encapsulation(
        tgen.gears["r2"], "ipv6", "2005:5::5/128", "1:10", 2, 2
    )
    check_encapsulation_selected(tgen.gears["r1"], "ipv6", "2005:5::5/128", "1:10", [])


def test_addpath_encapsulation_per_encapsulation():
    """
    Configure addpath-tx-bestpath-per-encapsulation towards r2: r2 receives
    one MPLS path and one SRv6 path. The neighbor command enables
    'bgp addpath-encapsulation-selection', which can not be removed while
    the neighbor uses it.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 1
          address-family ipv6 vpn
           no neighbor 2001::2 addpath-tx-all-paths
           neighbor 2001::2 addpath-tx-bestpath-per-encapsulation
          exit-address-family
        """
    )

    logger.info("On r2, check that 1 MPLS and 1 SRv6 paths are received")
    check_vpn_paths_per_encapsulation(
        tgen.gears["r2"], "ipv6", "2005:5::5/128", "1:10", 1, 1
    )
    check_encapsulation_selected(r1, "ipv6", "2005:5::5/128", "1:10", ["mpls", "srv6"])

    output = r1.vtysh_cmd("show running-config")
    assert (
        "\n bgp addpath-encapsulation-selection\n" in output
    ), "r1, bgp addpath-encapsulation-selection not enabled by the neighbor command"
    assert (
        "\n  neighbor 2001::2 addpath-tx-bestpath-per-encapsulation\n" in output
    ), "r1, neighbor 2001::2 addpath-tx-bestpath-per-encapsulation not displayed"

    output = r1.vtysh_cmd(
        """
        configure terminal
         router bgp 1
          no bgp addpath-encapsulation-selection
        """
    )
    assert (
        "cannot be disabled while addpath-tx-bestpath-per-encapsulation is in use"
        in output
    ), "r1, no bgp addpath-encapsulation-selection not refused"
    output = r1.vtysh_cmd("show running-config")
    assert (
        "\n bgp addpath-encapsulation-selection\n" in output
    ), "r1, bgp addpath-encapsulation-selection removed while in use"


def test_addpath_encapsulation_bestpath_change():
    """
    Withdraw 2005:5::5/128 from ce1, then from ce3, and advertise it again:
    at each step, r1 selects one path per encapsulation, and r2 receives one
    MPLS path and one SRv6 path.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def configure_ce_network(router, withdraw=False):
        no = "no " if withdraw else ""
        router.vtysh_cmd(
            f"""
            configure terminal
             router bgp 1
              address-family ipv6 unicast
               {no}network 2005:5::5/128
              exit-address-family
            """
        )

    for ce in ("ce1", "ce3"):
        try:
            configure_ce_network(tgen.gears[ce], withdraw=True)
            logger.info(f"On r2, check 1 MPLS and 1 SRv6 paths without {ce}")
            check_vpn_paths_per_encapsulation(r1, "ipv6", "2005:5::5/128", "1:10", 1, 1)
            check_vpn_paths_per_encapsulation(r2, "ipv6", "2005:5::5/128", "1:10", 1, 1)
            check_encapsulation_selected(
                r1, "ipv6", "2005:5::5/128", "1:10", ["mpls", "srv6"]
            )
        finally:
            configure_ce_network(tgen.gears[ce])

        logger.info(f"On r2, check 1 MPLS and 1 SRv6 paths with {ce} again")
        check_vpn_paths_per_encapsulation(r1, "ipv6", "2005:5::5/128", "1:10", 2, 2)
        check_vpn_paths_per_encapsulation(r2, "ipv6", "2005:5::5/128", "1:10", 1, 1)
        check_encapsulation_selected(
            r1, "ipv6", "2005:5::5/128", "1:10", ["mpls", "srv6"]
        )


def test_addpath_encapsulation_ipv4_vpn():
    """
    Export the vrf10 IPv4 prefixes with MPLS and SRv6, and configure
    addpath-tx-bestpath-per-encapsulation in the ipv4 vpn address family:
    r2 receives one MPLS path and one SRv6 path for 192.168.1.0/24.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    try:
        r1.vtysh_cmd(
            """
            configure terminal
             router bgp 1 vrf vrf10
              address-family ipv4 unicast
               label vpn export auto
              exit-address-family
             exit
             router bgp 1
              address-family ipv4 vpn
               neighbor 2001::2 addpath-tx-bestpath-per-encapsulation
              exit-address-family
            """
        )
        logger.info("On r2, check that 1 MPLS and 1 SRv6 IPv4 paths are received")
        check_vpn_paths_per_encapsulation(
            tgen.gears["r2"], "ipv4", "192.168.1.0/24", "11:10", 1, 1
        )
        check_encapsulation_selected(
            r1, "ipv4", "192.168.1.0/24", "11:10", ["mpls", "srv6"]
        )
    finally:
        r1.vtysh_cmd(
            """
            configure terminal
             router bgp 1
              address-family ipv4 vpn
               no neighbor 2001::2 addpath-tx-bestpath-per-encapsulation
              exit-address-family
             exit
             router bgp 1 vrf vrf10
              address-family ipv4 unicast
               no label vpn export auto
              exit-address-family
            """
        )


def test_addpath_encapsulation_peer_group():
    """
    Configure addpath-tx-bestpath-per-encapsulation on a peer-group without
    members, and addpath-tx-all-paths again towards r2:
    'no bgp addpath-encapsulation-selection' is refused while the peer-group
    uses the strategy, and accepted once the peer-group is removed. r2
    receives the 4 paths, and r1 selects no path any more.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
         router bgp 1
          neighbor PG peer-group
          address-family ipv6 vpn
           neighbor PG addpath-tx-bestpath-per-encapsulation
           no neighbor 2001::2 addpath-tx-bestpath-per-encapsulation
           neighbor 2001::2 addpath-tx-all-paths
          exit-address-family
        """
    )
    logger.info("On r2, check that 2 MPLS and 2 SRv6 paths are received")
    check_vpn_paths_per_encapsulation(
        tgen.gears["r2"], "ipv6", "2005:5::5/128", "1:10", 2, 2
    )

    try:
        output = r1.vtysh_cmd(
            """
            configure terminal
             router bgp 1
              no bgp addpath-encapsulation-selection
            """
        )
        assert (
            "cannot be disabled while addpath-tx-bestpath-per-encapsulation is in use"
            in output
        ), "r1, no bgp addpath-encapsulation-selection not refused with peer-group PG"
    finally:
        r1.vtysh_cmd(
            """
            configure terminal
             router bgp 1
              no neighbor PG peer-group
            """
        )

    output = r1.vtysh_cmd(
        """
        configure terminal
         router bgp 1
          no bgp addpath-encapsulation-selection
        """
    )
    assert "cannot be disabled" not in output, output
    output = r1.vtysh_cmd("show running-config")
    assert (
        "\n bgp addpath-encapsulation-selection\n" not in output
    ), "r1, bgp addpath-encapsulation-selection still configured"
    check_encapsulation_selected(r1, "ipv6", "2005:5::5/128", "1:10", [])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
