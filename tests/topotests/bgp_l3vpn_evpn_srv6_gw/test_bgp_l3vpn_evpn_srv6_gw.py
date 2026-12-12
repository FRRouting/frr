#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bgp_l3vpn_evpn_srv6_gw.py
#
# Copyright 2026 6WIND
#

"""
Check a BGP L3VPN MPLS / BGP EVPN SRv6 gateway.

     AS 65501                                          AS 65502
  +----+  MPLS  +----+  MPLS   +----+    EVPN SRv6      +----+
  | r1 |--------| r2 |---------| r3 |-------------------| r4 |
  +----+        +----+ vlan100 +----+      vlan200      +----+
    | vrf1                        vrf1                     | vrf1
  +----+                                                 +----+
  | h1 |                                                 | h4 |
  +----+                                                 +----+

r1, r2 and r3 exchange their loopbacks with iBGP labeled-unicast on the
physical interfaces; r2 reflects them with next-hop-self. r1 and r3 exchange
the vrf1 prefixes with an iBGP L3VPN session between their loopbacks. r3 and
r4 exchange the vrf1 prefixes with eBGP EVPN type-5 routes carrying an SRv6
SID ('advertise ipv4 vpn'); 'no srv6-only' lets r3 accept the L3VPN MPLS
routes while a SRv6 locator is configured. r2/r3 and r3/r4 use separate VLANs
on the same segment.

r3 re-originates the L3VPN routes of vrf1 as EVPN type-5 routes, and the
EVPN routes of vrf1 as L3VPN MPLS routes ('advertise ipv4 vpn reoriginate').
"""

import os
import sys
import pytest
from functools import partial

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.checkping import check_ping
from lib.common_config import required_linux_kernel_version, retry
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    for rname in ("r1", "r2", "r3", "r4"):
        tgen.add_router(rname)
    tgen.add_host("h1", "172.31.1.10/24", "via 172.31.1.1")
    tgen.add_host("h4", "172.31.4.10/24", "via 172.31.4.1")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # r2-eth1.100 / r3-eth0.100 and r3-eth0.200 / r4-eth0.200
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["r4"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r4"])
    switch.add_link(tgen.gears["h4"])


def setup_module(mod):
    result = required_linux_kernel_version("6.1")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    if not topotest.module_present("vrf"):
        pytest.skip("VRF kernel module is not available")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]
    r4 = tgen.gears["r4"]

    for router in (r1, r2, r3):
        router.cmd_raises("sysctl -w net.mpls.platform_labels=1048575")

    r1.cmd_raises(
        """
ip link add vrf1 type vrf table 10
ip link set vrf1 up
ip link set r1-eth1 master vrf1
sysctl -w net.mpls.conf.r1-eth0.input=1
"""
    )

    r2.cmd_raises(
        """
ip link add link r2-eth1 name r2-eth1.100 type vlan id 100
ip link set r2-eth1.100 up
sysctl -w net.mpls.conf.r2-eth0.input=1
echo 1 > /proc/sys/net/mpls/conf/r2-eth1.100/input
"""
    )

    r3.cmd_raises(
        """
sysctl -w net.vrf.strict_mode=1
ip link add link r3-eth0 name r3-eth0.100 type vlan id 100
ip link set r3-eth0.100 up
ip link add link r3-eth0 name r3-eth0.200 type vlan id 200
ip link set r3-eth0.200 up
echo 1 > /proc/sys/net/mpls/conf/r3-eth0.100/input
ip link add vrf1 type vrf table 10
ip link set vrf1 up
"""
    )

    r4.cmd_raises(
        """
sysctl -w net.vrf.strict_mode=1
ip link add link r4-eth0 name r4-eth0.200 type vlan id 200
ip link set r4-eth0.200 up
ip link add vrf1 type vrf table 10
ip link set vrf1 up
ip link set r4-eth1 master vrf1
"""
    )

    for router in (r1, r2, r3, r4):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(router.name)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


@retry(retry_timeout=60)
def check_route(router, prefix, vrf=None, labeled=False, srv6=False):
    cmd = "show ip route {}".format(prefix)
    if vrf:
        cmd = "show ip route vrf {} {}".format(vrf, prefix)
    output = router.vtysh_cmd(cmd + " json", isjson=True)
    for route in output.get(prefix, []):
        if route.get("protocol") != "bgp" or not route.get("installed"):
            continue
        if not labeled and not srv6:
            return True
        for nexthop in route.get("nexthops", []):
            if labeled and nexthop.get("labels"):
                return True
            if srv6 and nexthop.get("seg6"):
                return True
    return "{}: no {}BGP route installed for {}{}".format(
        router.name,
        "labeled " if labeled else "SRv6 " if srv6 else "",
        prefix,
        " in {}".format(vrf) if vrf else "",
    )


def test_bgp_sessions():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    @retry(retry_timeout=60)
    def check_bgp_peers_established(router, peers):
        output = router.vtysh_cmd("show bgp neighbors json", isjson=True)
        for peer in peers:
            state = output.get(peer, {}).get("bgpState")
            if state != "Established":
                return "{}: peer {} is {}".format(router.name, peer, state)
        return True

    for rname, peers in (
        ("r1", ["10.0.12.2", "192.0.2.3"]),
        ("r2", ["10.0.12.1", "10.0.23.3"]),
        ("r3", ["10.0.23.2", "192.0.2.1", "2001:db8:34::4"]),
        ("r4", ["2001:db8:34::3"]),
    ):
        result = check_bgp_peers_established(tgen.gears[rname], peers)
        assert result is True, result


def test_labeled_unicast_loopbacks():
    """
    Check that r1 and r3 reach each other's loopback with a labeled
    nexthop, learned with iBGP labeled-unicast through r2.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = check_route(tgen.gears["r1"], "192.0.2.3/32", labeled=True)
    assert result is True, result
    result = check_route(tgen.gears["r3"], "192.0.2.1/32", labeled=True)
    assert result is True, result


def test_l3vpn_route_h1():
    """
    Check that the prefix of h1 is imported in vrf1 of r3 from L3VPN, with
    a labeled nexthop.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = check_route(tgen.gears["r3"], "172.31.1.0/24", vrf="vrf1", labeled=True)
    assert result is True, result


def test_evpn_srv6_route_h4():
    """
    Check that the prefix of h4 is imported in vrf1 of r3 from EVPN, with an
    SRv6 nexthop.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = check_route(tgen.gears["r3"], "172.31.4.0/24", vrf="vrf1", srv6=True)
    assert result is True, result


def evpn_prefix_paths(router, rd, prefix):
    output = router.vtysh_cmd(
        "show bgp l2vpn evpn route rd {} type prefix json".format(rd), isjson=True
    )
    evpn_prefix = "[5]:[0]:[{}]:[{}]".format(prefix.split("/")[1], prefix.split("/")[0])
    rd_output = output.get(rd, {})
    if evpn_prefix not in rd_output:
        return None
    return [path for paths in rd_output[evpn_prefix].get("paths", []) for path in paths]


@retry(retry_timeout=60)
def check_reoriginated_route_h1(present):
    r4 = get_topogen().gears["r4"]
    paths = evpn_prefix_paths(r4, "65501:13", "172.31.1.0/24")
    if not present:
        if paths:
            return "r4: 172.31.1.0/24 of RD 65501:13 still received"
        return True
    if not paths:
        return "r4: 172.31.1.0/24 of RD 65501:13 not received"
    sids = [
        prefix_sid.get("remoteSid")
        for path in paths
        for prefix_sid in path.get("prefixSids", [])
    ]
    if "fcbb:bbbb:3::" not in sids:
        return "r4: 172.31.1.0/24 of RD 65501:13 received with SIDs {}".format(sids)
    return check_route(r4, "172.31.1.0/24", vrf="vrf1", srv6=True)


def test_evpn_reoriginated_route_h1():
    """
    Check that r3 re-originates the prefix of h1, learned with L3VPN MPLS, as
    an EVPN type-5 route with the RD and the SRv6 SID of its vrf1, and that
    r4 installs it in vrf1 with an SRv6 nexthop.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = check_reoriginated_route_h1(True)
    for rname in ("r3", "r4"):
        output = tgen.gears[rname].vtysh_cmd("show bgp l2vpn evpn route type prefix")
        logger.info("%s:\n%s", rname, output)
    assert result is True, result


def test_evpn_route_h4_not_reoriginated():
    """
    Check that r3 does not export back the prefix of h4, learned with EVPN,
    as a type-5 route: neither with the RD of r4, nor with the RD of its vrf1.
    The type-5 export of a vrf1 path is done before its installation in the
    vrf1 table of r3.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]

    result = check_route(r3, "172.31.4.0/24", vrf="vrf1", srv6=True)
    assert result is True, result

    paths = evpn_prefix_paths(r3, "65502:14", "172.31.4.0/24")
    assert paths, "r3: 172.31.4.0/24 of RD 65502:14 not received"
    assert not [
        path for path in paths if path.get("local")
    ], "r3: 172.31.4.0/24 of RD 65502:14 exported back to EVPN"

    paths = evpn_prefix_paths(r3, "65501:13", "172.31.4.0/24")
    assert not paths, "r3: 172.31.4.0/24 re-originated with RD 65501:13"


@retry(retry_timeout=60)
def check_reoriginated_route_h4(present):
    r1 = get_topogen().gears["r1"]
    output = r1.vtysh_cmd("show bgp ipv4 vpn 172.31.4.0/24 json", isjson=True)
    paths = output.get("65501:13", {}).get("paths", [])
    if "65502:14" in output:
        return "r1: 172.31.4.0/24 of RD 65502:14 received"
    if not present:
        if paths:
            return "r1: 172.31.4.0/24 of RD 65501:13 still received"
        return True
    if not paths:
        return "r1: 172.31.4.0/24 of RD 65501:13 not received"
    for path in paths:
        if "remoteSid" in path or "prefixSids" in path:
            return "r1: 172.31.4.0/24 of RD 65501:13 received with a SID"
        ecom = path.get("extendedCommunity", {}).get("string")
        if ecom != "RT:65501:1":
            return "r1: 172.31.4.0/24 of RD 65501:13 received with {}".format(ecom)
    return check_route(r1, "172.31.4.0/24", vrf="vrf1", labeled=True)


def test_l3vpn_reoriginated_route_h4():
    """
    Check that r3 re-originates the prefix of h4, learned with EVPN SRv6, as
    a L3VPN route with the RD, the route-target and the MPLS label of its
    vrf1, without the route-target of r4 and without SID; that r3 does not
    advertise the VPN route of r4; and that r1 installs the prefix in vrf1
    with a labeled nexthop.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = check_reoriginated_route_h4(True)
    logger.info(tgen.gears["r1"].vtysh_cmd("show bgp ipv4 vpn 172.31.4.0/24"))
    assert result is True, result


def test_ping_h1_h4():
    """
    Check the traffic between h1 and h4: MPLS between r1 and r3, SRv6
    between r3 and r4.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    check_ping("h1", "172.31.4.10", True, 10, 1)
    check_ping("h4", "172.31.1.10", True, 10, 1)


def test_evpn_reoriginate_disable():
    """
    Check that r4 loses the prefix of h1, and r1 the prefix of h4, when the
    re-origination is disabled on r3, and that h1 and h4 can not ping each
    other. Check that the prefixes and the traffic come back when the
    re-origination is enabled.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]

    r3.vtysh_cmd(
        """
configure terminal
router bgp 65501
 address-family l2vpn evpn
  no advertise ipv4 vpn reoriginate
"""
    )
    output = r3.vtysh_cmd("show running-config")
    assert "  advertise ipv4 vpn\n" in output, "r3: 'advertise ipv4 vpn' not found"
    result = check_reoriginated_route_h1(False)
    assert result is True, result
    result = check_reoriginated_route_h4(False)
    assert result is True, result
    check_ping("h1", "172.31.4.10", False, 10, 1)
    check_ping("h4", "172.31.1.10", False, 10, 1)

    r3.vtysh_cmd(
        """
configure terminal
router bgp 65501
 address-family l2vpn evpn
  advertise ipv4 vpn reoriginate
"""
    )
    output = r3.vtysh_cmd("show running-config")
    assert (
        "  advertise ipv4 vpn reoriginate\n" in output
    ), "r3: 'advertise ipv4 vpn reoriginate' not found"
    result = check_reoriginated_route_h1(True)
    assert result is True, result
    result = check_reoriginated_route_h4(True)
    assert result is True, result
    check_ping("h1", "172.31.4.10", True, 10, 1)
    check_ping("h4", "172.31.1.10", True, 10, 1)


def test_evpn_reoriginate_route_map():
    """
    Check that r3 does not re-originate the prefix of h1 as an EVPN type-5
    route when the route-map of 'advertise ipv4 vpn' denies it, and that the
    prefix comes back when the route-map permits it, then when the route-map
    is removed from the command.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]

    r3.vtysh_cmd(
        """
configure terminal
ip prefix-list h1 seq 5 permit 172.31.1.0/24
route-map FILTER deny 10
 match ip address prefix-list h1
route-map FILTER permit 20
router bgp 65501
 address-family l2vpn evpn
  advertise ipv4 vpn route-map FILTER
"""
    )
    result = check_reoriginated_route_h1(False)
    assert result is True, result

    r3.vtysh_cmd(
        """
configure terminal
no route-map FILTER deny 10
route-map FILTER permit 10
 match ip address prefix-list h1
"""
    )
    result = check_reoriginated_route_h1(True)
    assert result is True, result

    r3.vtysh_cmd(
        """
configure terminal
no route-map FILTER permit 10
route-map FILTER deny 10
 match ip address prefix-list h1
"""
    )
    result = check_reoriginated_route_h1(False)
    assert result is True, result

    r3.vtysh_cmd(
        """
configure terminal
router bgp 65501
 address-family l2vpn evpn
  no advertise ipv4 vpn route-map FILTER
"""
    )
    output = r3.vtysh_cmd("show running-config")
    assert (
        "  advertise ipv4 vpn reoriginate\n" in output
    ), "r3: 'advertise ipv4 vpn reoriginate' not found"
    result = check_reoriginated_route_h1(True)
    assert result is True, result


def test_evpn_reoriginate_label_change():
    """
    Check that r3 keeps re-originating the prefix of h1 as an EVPN type-5
    route when the VPN export label of vrf1 changes. The label change
    withdraws then re-advertises the route with the same attributes. The
    SRv6 SID function replaces the label in the VPN routes of r3: after the
    label change, r3 exports a new prefix of vrf1, and the route must stay
    advertised once r1 receives this prefix.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    def _check_vpn_prefix_after_label_change():
        output = r1.vtysh_cmd("show bgp ipv4 vpn 172.31.36.0/24 json", isjson=True)
        expected = {"65501:13": {"paths": [{"valid": True}]}}
        return topotest.json_cmp(output, expected)

    try:
        r3.vtysh_cmd(
            """
configure terminal
router bgp 65501 vrf vrf1
 no bgp network import-check
 address-family ipv4 unicast
  label vpn export 1111
  network 172.31.36.0/24
"""
        )
        _, result = topotest.run_and_expect(
            _check_vpn_prefix_after_label_change, None, count=30, wait=1
        )
        assert result is None, "r1: 172.31.36.0/24 not received: {}".format(result)
        assert evpn_prefix_paths(
            r3, "65501:13", "172.31.1.0/24"
        ), "r3: 172.31.1.0/24 of RD 65501:13 withdrawn"
    finally:
        r3.vtysh_cmd(
            """
configure terminal
router bgp 65501 vrf vrf1
 address-family ipv4 unicast
  label vpn export auto
  no network 172.31.36.0/24
 exit-address-family
 bgp network import-check
"""
        )
    result = check_reoriginated_route_h1(True)
    assert result is True, result


def test_evpn_reoriginate_sid_change():
    """
    Check that r3 re-originates the prefix of h1 as an EVPN type-5 route with
    the new SRv6 SID function when the SID of vrf1 changes.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]
    r4 = tgen.gears["r4"]

    @retry(retry_timeout=60)
    def check_reoriginated_route_h1_sid(explicit):
        paths = evpn_prefix_paths(r4, "65501:13", "172.31.1.0/24")
        if not paths:
            return "r4: 172.31.1.0/24 of RD 65501:13 not received"
        sids = [
            prefix_sid.get("remoteTransposedSid")
            for path in paths
            for prefix_sid in path.get("prefixSids", [])
        ]
        if not sids or ("fcbb:bbbb:3:fe10::" in sids) != explicit:
            return "r4: 172.31.1.0/24 of RD 65501:13 received with SIDs {}".format(sids)
        return True

    r3.vtysh_cmd(
        """
configure terminal
router bgp 65501 vrf vrf1
 no sid vpn per-vrf export
 sid vpn per-vrf export explicit fcbb:bbbb:3:fe10::
"""
    )
    result = check_reoriginated_route_h1_sid(True)
    assert result is True, result

    r3.vtysh_cmd(
        """
configure terminal
router bgp 65501 vrf vrf1
 no sid vpn per-vrf export
 sid vpn per-vrf export auto
"""
    )
    result = check_reoriginated_route_h1_sid(False)
    assert result is True, result
    result = check_reoriginated_route_h1(True)
    assert result is True, result


def test_evpn_advertise_unicast_without_l3vni():
    """
    Check that, without re-origination, removing the route-map or the
    gateway-ip option of 'advertise ipv4 unicast' in vrf1 of r3, which has no
    L3VNI, does not advertise any type-5 route: neither the local prefix of
    vrf1, nor the prefix of h1 imported from VPN.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]

    def evpn_prefix_rds(prefix):
        output = r3.vtysh_cmd("show bgp l2vpn evpn route type prefix json", isjson=True)
        evpn_prefix = "[5]:[0]:[{}]:[{}]".format(
            prefix.split("/")[1], prefix.split("/")[0]
        )
        return [
            rd
            for rd, rd_output in output.items()
            if isinstance(rd_output, dict) and evpn_prefix in rd_output
        ]

    def _check_vpn_prefix_advertised(prefix):
        if evpn_prefix_paths(r3, "65501:13", prefix):
            return None
        return "r3: {} of RD 65501:13 not advertised".format(prefix)

    r3.vtysh_cmd(
        """
configure terminal
router bgp 65501
 address-family l2vpn evpn
  no advertise ipv4 vpn reoriginate
"""
    )
    try:
        result = check_reoriginated_route_h1(False)
        assert result is True, result

        r3.vtysh_cmd(
            """
configure terminal
route-map EVPN_ADV permit 10
exit
router bgp 65501 vrf vrf1
 no bgp network import-check
 address-family ipv4 unicast
  network 172.31.33.0/24
"""
        )
        _, result = topotest.run_and_expect(
            partial(_check_vpn_prefix_advertised, "172.31.33.0/24"),
            None,
            count=30,
            wait=1,
        )
        assert result is None, result

        r3.vtysh_cmd(
            """
configure terminal
router bgp 65501 vrf vrf1
 address-family l2vpn evpn
  advertise ipv4 unicast route-map EVPN_ADV
  no advertise ipv4 unicast route-map EVPN_ADV
  advertise ipv4 unicast gateway-ip
  no advertise ipv4 unicast gateway-ip
 exit-address-family
 address-family ipv4 unicast
  network 172.31.34.0/24
"""
        )
        _, result = topotest.run_and_expect(
            partial(_check_vpn_prefix_advertised, "172.31.34.0/24"),
            None,
            count=30,
            wait=1,
        )
        assert result is None, result

        rds = evpn_prefix_rds("172.31.33.0/24")
        assert rds == ["65501:13"], "r3: 172.31.33.0/24 advertised with RDs {}".format(
            rds
        )
        rds = evpn_prefix_rds("172.31.1.0/24")
        assert not rds, "r3: 172.31.1.0/24 advertised with RDs {}".format(rds)
    finally:
        r3.vtysh_cmd(
            """
configure terminal
router bgp 65501 vrf vrf1
 address-family l2vpn evpn
  no advertise ipv4 unicast
 exit-address-family
 address-family ipv4 unicast
  no network 172.31.33.0/24
  no network 172.31.34.0/24
 exit-address-family
 bgp network import-check
exit
no route-map EVPN_ADV
router bgp 65501
 address-family l2vpn evpn
  advertise ipv4 vpn reoriginate
"""
        )
        result = check_reoriginated_route_h1(True)
        assert result is True, result


def test_evpn_reoriginate_advertise_unicast_without_l3vni():
    """
    Check that, with re-origination, configuring then removing the options of
    'advertise ipv4 unicast' in vrf1 of r3, which has no L3VNI, does not
    withdraw the re-originated prefix of h1.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]

    def _check_vpn_prefix_advertised(prefix):
        if evpn_prefix_paths(r3, "65501:13", prefix):
            return None
        return "r3: {} of RD 65501:13 not advertised".format(prefix)

    result = check_reoriginated_route_h1(True)
    assert result is True, result

    try:
        r3.vtysh_cmd(
            """
configure terminal
route-map EVPN_ADV permit 10
exit
router bgp 65501 vrf vrf1
 address-family l2vpn evpn
  advertise ipv4 unicast route-map EVPN_ADV
  no advertise ipv4 unicast route-map EVPN_ADV
  advertise ipv4 unicast gateway-ip
  no advertise ipv4 unicast gateway-ip
  no advertise ipv4 unicast reoriginate
  advertise ipv4 unicast reoriginate
  no advertise ipv4 unicast
 exit-address-family
 no bgp network import-check
 address-family ipv4 unicast
  network 172.31.35.0/24
"""
        )
        _, result = topotest.run_and_expect(
            partial(_check_vpn_prefix_advertised, "172.31.35.0/24"),
            None,
            count=30,
            wait=1,
        )
        assert result is None, result

        assert evpn_prefix_paths(
            r3, "65501:13", "172.31.1.0/24"
        ), "r3: 172.31.1.0/24 of RD 65501:13 withdrawn"
    finally:
        r3.vtysh_cmd(
            """
configure terminal
router bgp 65501 vrf vrf1
 address-family l2vpn evpn
  no advertise ipv4 unicast
 exit-address-family
 address-family ipv4 unicast
  no network 172.31.35.0/24
 exit-address-family
 bgp network import-check
exit
no route-map EVPN_ADV
"""
        )
    result = check_reoriginated_route_h1(True)
    assert result is True, result
    result = check_reoriginated_route_h4(True)
    assert result is True, result


def test_evpn_reoriginate_l3vni():
    """
    Check that r3 stops re-originating the prefix of h1 as an EVPN type-5
    route, and the prefix of h4 as a L3VPN route, when vrf1 gets an L3VNI,
    and that both prefixes come back when the L3VNI is removed.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]

    def _check_l3vni_up():
        output = r3.vtysh_cmd("show vrf vni json", isjson=True)
        expected = {"vrfs": [{"vrf": "vrf1", "vni": 1000, "state": "Up"}]}
        return topotest.json_cmp(output, expected)

    try:
        r3.cmd_raises(
            """
ip link add br1000 type bridge stp_state 0
ip link set br1000 master vrf1
ip link set br1000 up
ip link add vxlan1000 type vxlan id 1000 dstport 4789 local 192.0.2.3 nolearning
ip link set vxlan1000 master br1000
ip link set vxlan1000 type bridge_slave learning off
ip link set vxlan1000 up
"""
        )
        r3.vtysh_cmd(
            """
configure terminal
vrf vrf1
 vni 1000
exit-vrf
router bgp 65501
 address-family l2vpn evpn
  advertise-all-vni
"""
        )
        _, result = topotest.run_and_expect(_check_l3vni_up, None, count=30, wait=1)
        assert result is None, "r3: L3VNI 1000 of vrf1 not up: {}".format(result)
        result = check_reoriginated_route_h1(False)
        assert result is True, result
        result = check_reoriginated_route_h4(False)
        assert result is True, result

        r3.vtysh_cmd(
            """
configure terminal
vrf vrf1
 no vni 1000
exit-vrf
"""
        )
        result = check_reoriginated_route_h1(True)
        assert result is True, result
        result = check_reoriginated_route_h4(True)
        assert result is True, result
    finally:
        r3.vtysh_cmd(
            """
configure terminal
vrf vrf1
 no vni 1000
exit-vrf
router bgp 65501
 address-family l2vpn evpn
  no advertise-all-vni
"""
        )
        r3.cmd("ip link del vxlan1000")
        r3.cmd("ip link del br1000")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
