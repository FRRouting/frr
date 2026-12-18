#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Cisco Systems, Inc.

"""
Check the IPv6 link-local nexthop sent to a peer when update-source is a
loopback-like (dummy) interface.

r1, r2, r3 and r4 share the 10.0.12.0/24 / 2001:db8:12::/64 link. r1 has dummy
interfaces (like SONiC LoopbackX), which get a kernel link-local address:
lo10 (IPv4 and global IPv6) and lo11 (IPv4 only).

- r1 <-> r2 peer multihop between r1 lo10 and r2's connected address, over
  IPv4 (192.168.1.1) and over IPv6 (2001:db8:1::1). r2 is on a subnet that is
  connected on r1, so the session is a "shared network", but lo10 is not the
  interface facing r2. r1 must not advertise lo10's link-local as the IPv6
  nexthop: r2 cannot reach it.
- r1 <-> r4 peer multihop over IPv4 from lo11, which has no global IPv6
  address; an outbound route-map sets the global nexthop. r1 must not
  advertise lo11's link-local either.
- r1 <-> r3 peer directly on the link. r1 must keep advertising its r1-eth0
  link-local as the IPv6 nexthop.
- r1 also has IPv4-unicast-only IPv6 sessions with extended nexthop to r3
  (direct) and r4 (from lo10). Only the direct one has a link-local nexthop,
  so they must not share an update-group.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

PREFIX = "2001:db8:99::/64"
ROUTERS = ("r1", "r2", "r3", "r4")


def build_topo(tgen):
    for rname in ROUTERS:
        tgen.add_router(rname)

    switch = tgen.add_switch("s1")
    for rname in ROUTERS:
        switch.add_link(tgen.gears[rname])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    for ifname in ("lo10", "lo11"):
        r1.cmd_raises("ip link add {} type dummy".format(ifname))
        r1.cmd_raises("ip link set {} up".format(ifname))

    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            [
                (TopoRouter.RD_ZEBRA, None),
                (TopoRouter.RD_STATIC, None),
                (TopoRouter.RD_BGP, None),
            ],
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _link_local(router, ifname):
    output = json.loads(
        router.cmd("ip -j -6 addr show dev {} scope link".format(ifname))
    )
    for intf in output:
        for addr in intf.get("addr_info", []):
            if "local" in addr:
                return addr["local"]
    return None


def _check_established(router, peers):
    output = json.loads(router.vtysh_cmd("show bgp neighbors json"))
    expected = {peer: {"bgpState": "Established"} for peer in peers}
    return topotest.json_cmp(output, expected)


def test_bgp_converge():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    test_func = functools.partial(
        _check_established,
        tgen.gears["r1"],
        [
            "10.0.12.2",
            "2001:db8:12::2",
            "10.0.12.3",
            "2001:db8:12::3",
            "10.0.12.4",
            "2001:db8:12::4",
        ],
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1 BGP sessions did not come up"


def test_bgp_peer_nexthop_local():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    lo10_ll = _link_local(r1, "lo10")
    lo11_ll = _link_local(r1, "lo11")
    eth0_ll = _link_local(r1, "r1-eth0")
    assert lo10_ll, "lo10 has no link-local address"
    assert lo11_ll, "lo11 has no link-local address"
    assert eth0_ll, "r1-eth0 has no link-local address"

    output = json.loads(r1.vtysh_cmd("show bgp neighbors json"))

    for peer, loopback_ll in (
        ("10.0.12.2", lo10_ll),
        ("2001:db8:12::2", lo10_ll),
        ("10.0.12.4", lo11_ll),
        ("2001:db8:12::4", lo10_ll),
    ):
        assert (
            output[peer]["nexthopLocal"] != loopback_ll
        ), "r1 uses loopback link-local {} as nexthop for {}".format(loopback_ll, peer)
        assert (
            output[peer]["nexthopLocal"] == "::"
        ), "unexpected nexthopLocal {} for {}".format(
            output[peer]["nexthopLocal"], peer
        )
        assert output[peer]["bgpConnection"] == "sharedNetwork"

    for peer in ("10.0.12.3", "2001:db8:12::3"):
        assert (
            output[peer]["nexthopLocal"] == eth0_ll
        ), "r1 nexthopLocal for {} is {}, expected {}".format(
            peer, output[peer]["nexthopLocal"], eth0_ll
        )
        assert output[peer]["bgpConnection"] == "sharedNetwork"


def _route_nexthops(router, prefix):
    output = json.loads(
        router.vtysh_cmd("show bgp ipv6 unicast {} json".format(prefix))
    )
    nexthops = []
    for path in output.get("paths", []):
        peer = path.get("peer", {}).get("peerId")
        for nh in path.get("nexthops", []):
            nexthops.append((peer, nh.get("ip"), nh.get("scope")))
    return nexthops


def test_bgp_received_nexthops():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    eth0_ll = _link_local(r1, "r1-eth0")

    def _no_ll(rname, peers):
        nexthops = _route_nexthops(tgen.gears[rname], PREFIX)
        if {peer for peer, _, _ in nexthops} != peers:
            return "{} paths not received yet: {}".format(rname, nexthops)
        lls = [nh for nh in nexthops if nh[2] == "link-local"]
        if lls:
            return "{} received link-local nexthops: {}".format(rname, lls)
        return None

    test_func = functools.partial(_no_ll, "r2", {"192.168.1.1", "2001:db8:1::1"})
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, result

    test_func = functools.partial(_no_ll, "r4", {"192.168.1.11"})
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, result
    assert ("192.168.1.11", "2001:db8:12::1", "global") in _route_nexthops(
        tgen.gears["r4"], PREFIX
    )

    def _r3_ll():
        nexthops = _route_nexthops(tgen.gears["r3"], PREFIX)
        if ("10.0.12.1", eth0_ll, "link-local") not in nexthops:
            return "r3 nexthops {}, expected link-local {}".format(nexthops, eth0_ll)
        return None

    _, result = topotest.run_and_expect(_r3_ll, None, count=30, wait=1)
    assert result is None, result


def _update_group_ids(output, ids=None, group=None):
    if ids is None:
        ids = {}
    if isinstance(output, dict):
        for key, value in output.items():
            if isinstance(value, dict) and "subGroup" in value:
                _update_group_ids(value, ids, key)
            elif key == "peers" and isinstance(value, list):
                for peer in value:
                    ids[peer] = group
            else:
                _update_group_ids(value, ids, group)
    elif isinstance(output, list):
        for value in output:
            _update_group_ids(value, ids, group)
    return ids


def test_bgp_enhe_update_groups():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _split():
        ids = _update_group_ids(
            json.loads(r1.vtysh_cmd("show bgp ipv4 unicast update-groups json"))
        )
        direct = ids.get("2001:db8:12::3")
        loopback = ids.get("2001:db8:12::4")
        if direct is None or loopback is None:
            return "peers not in update-groups yet: {}".format(ids)
        if direct == loopback:
            return "2001:db8:12::3 and 2001:db8:12::4 share update-group {}".format(
                direct
            )
        return None

    _, result = topotest.run_and_expect(_split, None, count=30, wait=1)
    assert result is None, result


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
