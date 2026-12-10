#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (C) 2026 Proxmox Server Solutions GmbH
#                    Gabriel Goller
#

"""
BFD for an interface BGP peer whose interface joins the VRF after bgpd
has read its configuration.

    r1 (AS 65010, vrf0)              r2 (AS 65020, default VRF)
      r1-eth0  -------- s1 --------  r2-eth0   192.0.2.0/31
      r1-eth1  -------- s2 --------  r2-eth1   192.0.2.2/31

Both sides use "neighbor <if> interface peer-group TUNNELS" with BFD
enabled on the peer-group, and IPv4 addresses on /31 links so the peer
address is derived from the connected prefix.

r1-eth1 is in vrf0 with its address before FRR starts (control).
r1-eth0 has 192.0.2.0/31 but stays outside vrf0 while bgpd reads its
config, like a wg-quick tunnel enslaved after FRR started. The peer is
created with an AF_UNSPEC address, so the BFD session is set up as IPv6
with an unspecified destination. Once the interface moves into vrf0, BGP
comes up over IPv4. The BFD session for r1-eth0 must then be registered
as IPv4 and come Up.
"""

import os
import sys
import json
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import create_address_on_interface, step

pytestmark = [pytest.mark.bfdd, pytest.mark.bgpd]


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.net.add_l3vrf("vrf0", 10)
    # Control link: in the VRF with its address before FRR starts.
    create_address_on_interface(tgen, "r1", "r1-eth1", "192.0.2.2/31", vrf="vrf0")
    # Late link: addressed, but outside the VRF until the test moves it.
    create_address_on_interface(tgen, "r1", "r1-eth0", "192.0.2.0/31")
    # Keep the kernel addresses: zebra does not configure r1's interfaces.
    r1.net.skip_remove_ips = True

    for router in tgen.routers().values():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(router.name)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _bgp_neighbor(router, ifname):
    output = router.vtysh_cmd(
        "show bgp vrf vrf0 neighbors {} json".format(ifname), isjson=True
    )
    return output.get(ifname, {})


def _check_bgp_established(router, ifname):
    nbr = _bgp_neighbor(router, ifname)
    if nbr.get("bgpState") != "Established":
        return "{} BGP state {}".format(ifname, nbr.get("bgpState"))
    return None


def _check_bfd_up(router, ifname, peer_addr):
    nbr = _bgp_neighbor(router, ifname)
    bfd = nbr.get("peerBfdInfo", {})
    if bfd.get("status") != "Up":
        return "{} BGP peerBfdInfo {}".format(ifname, json.dumps(bfd))

    peers = router.vtysh_cmd("show bfd vrf vrf0 peers json", isjson=True)
    for peer in peers if isinstance(peers, list) else []:
        if peer.get("peer") == peer_addr and peer.get("interface") == ifname:
            if peer.get("status") == "up":
                return None
            return "bfdd session {} on {} is {}".format(
                peer_addr, ifname, peer.get("status")
            )
    return "no bfdd session {} on {}: {}".format(peer_addr, ifname, json.dumps(peers))


def test_control_peer_bfd_up():
    "Peer whose interface was in the VRF at startup gets BFD."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("r1-eth1: BGP Established and BFD Up")
    test_func = functools.partial(_check_bgp_established, r1, "r1-eth1")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, result

    test_func = functools.partial(_check_bfd_up, r1, "r1-eth1", "192.0.2.3")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, result


def test_late_vrf_peer_bfd_up():
    "Peer whose interface joins the VRF after config load gets BFD."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("r1-eth0: not in vrf0 yet, peer is not established")
    result = _check_bgp_established(r1, "r1-eth0")
    assert result is not None, "r1-eth0 established before joining vrf0"

    step("r1-eth0: move into vrf0")
    r1.net.attach_iface_to_l3vrf("r1-eth0", "vrf0")

    step("r1-eth0: BGP Established over IPv4")
    test_func = functools.partial(_check_bgp_established, r1, "r1-eth0")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, result

    step("r1-eth0: BFD session registered and Up")
    test_func = functools.partial(_check_bfd_up, r1, "r1-eth0", "192.0.2.1")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, result


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
