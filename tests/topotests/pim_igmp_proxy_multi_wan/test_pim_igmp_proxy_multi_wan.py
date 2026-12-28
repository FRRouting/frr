#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_pim_igmp_proxy_multi_wan.py
#
# Copyright (c) 2026 ATCorp
# Jafar Al-Gharaibeh
#

"""
IGMP proxy on several WAN interfaces that share one address, with 1:1 NAT.

                         r1-eth1 198.51.100.2 ---- u1 .1 --+
    h1 ---- LAN ---- r1                                    +-- source LAN
    192.168.1.10     |   r1-eth2 198.51.100.2 ---- u2 .1 --+   s1 203.0.113.10
                     |
                     r1-eth3 ---- d1 (downstream PIM router, receivers on d1-eth1)

Both WAN interfaces have the same address and subnet, are IGMP proxy
interfaces with PIM passive (no PIM neighbor), and map the LAN 1:1 to
100.64.1.0/24 (NETMAP).  r1 has an equal-cost route to the source over
each WAN, with the same gateway address.

1. Unicast from the LAN leaves with its 1:1 mapped address.
2. h1's (S,G) join is proxied out of both WANs; each upstream router
   learns it from r1's WAN address.
3. The RPF is the first WAN nexthop of the route to the source; the
   mroute uses it and the stream reaches h1.
4. r1 learns no membership from its own reports on either WAN, although
   each WAN carries the other's address, and forwards nothing out of a
   WAN.
5. When the RPF WAN's route goes away, the RPF moves to the other WAN and
   the stream keeps reaching h1.
6. An (S,G) joined only by d1 (PIM) has no RPF: neither WAN has a PIM
   neighbor and nothing would be requested on them.  h1's join moves the
   RPF onto a WAN and pulls the stream to h1 and d1; h1's leave moves it
   off again, while d1's join keeps the upstream.
7. When h1 leaves, the leave goes out of both WANs and both upstream
   routers drop the membership.
"""

import os
import sys
import json
import shutil
import subprocess
from functools import partial
import pytest

pytestmark = [pytest.mark.pimd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.pim import McastTesterHelper
from lib.checkping import check_ping

SRC = "203.0.113.10"
SRC_NET = "203.0.113.0/24"
GRP = "232.1.1.1"
GRP_PIM = "232.1.1.2"  # joined by d1 with PIM
WAN_ADDR = "198.51.100.2"
WANS = ["r1-eth1", "r1-eth2"]
UPLINK = {"r1-eth1": "u1", "r1-eth2": "u2"}
H1_MAPPED = "100.64.1.10"

app_helper = McastTesterHelper()


def build_topo(tgen):
    "Build function"

    for rname in ["r1", "h1", "u1", "u2", "s1", "d1"]:
        tgen.add_router(rname)

    tgen.add_link(tgen.gears["r1"], tgen.gears["h1"], "r1-eth0", "h1-eth0")
    tgen.add_link(tgen.gears["r1"], tgen.gears["u1"], "r1-eth1", "u1-eth0")
    tgen.add_link(tgen.gears["r1"], tgen.gears["u2"], "r1-eth2", "u2-eth0")
    tgen.add_link(tgen.gears["r1"], tgen.gears["d1"], "r1-eth3", "d1-eth0")

    # Source LAN shared by both upstream routers
    sw = tgen.add_switch("sw-src")
    sw.add_link(tgen.gears["u1"], nodeif="u1-eth1")
    sw.add_link(tgen.gears["u2"], nodeif="u2-eth1")
    sw.add_link(tgen.gears["s1"], nodeif="s1-eth0")

    # d1's receiver LAN
    sw = tgen.add_switch("sw-d1")
    sw.add_link(tgen.gears["d1"], nodeif="d1-eth1")


def setup_module(mod):
    "Sets up the pytest environment"
    missing = [tool for tool in ("iptables", "ping") if not shutil.which(tool)]
    if missing:
        pytest.skip(
            "multi-WAN proxy test needs {} in the test environment".format(
                ", ".join(missing)
            )
        )

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]

    try:
        # 1:1 NAT of the LAN on each WAN.  Replies may come back on either
        # WAN, so no strict reverse path filtering.
        for wan in WANS:
            r1.cmd_raises(
                "iptables -t nat -A POSTROUTING -o {} -s 192.168.1.0/24"
                " -j NETMAP --to 100.64.1.0/24".format(wan)
            )
            r1.cmd_raises(
                "iptables -t nat -A PREROUTING -i {} -d 100.64.1.0/24"
                " -j NETMAP --to 192.168.1.0/24".format(wan)
            )
        for conf in ["all", "default"] + WANS:
            r1.cmd_raises("sysctl -w net.ipv4.conf.{}.rp_filter=0".format(conf))

        # Count what reaches h1 and d1's LAN, the unicast seen by s1, and
        # on each upstream router the IGMP from r1 and any stream r1 sends.
        h1 = tgen.gears["h1"]
        for grp in [GRP, GRP_PIM]:
            h1.cmd_raises("iptables -A INPUT -d {} -p udp".format(grp))
        tgen.gears["s1"].cmd_raises("iptables -A INPUT -s {} -p icmp".format(H1_MAPPED))
        for uname in UPLINK.values():
            u = tgen.gears[uname]
            u.cmd_raises("iptables -A INPUT -s {} -p igmp".format(WAN_ADDR))
            u.cmd_raises(
                "iptables -t raw -A PREROUTING -i {}-eth0 -s {} -p udp".format(
                    uname, SRC
                )
            )
    except subprocess.CalledProcessError as err:
        tgen.stop_topology()
        pytest.skip("iptables NETMAP not usable in this environment: {}".format(err))

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()
    app_helper.init(tgen)


def teardown_module():
    "Teardown the pytest environment"
    app_helper.cleanup()
    tgen = get_topogen()
    tgen.stop_topology()


def rule_packets(router, match, chain="INPUT", table="filter"):
    "Packet count of the first rule in the chain whose text has match"
    output = router.cmd("iptables -t {} -L {} -v -n -x".format(table, chain))
    for line in output.splitlines():
        if match in line:
            return int(line.split()[0])
    return 0


def stream_out_of_r1(uname):
    "Packets of the stream that r1 sent to upstream router uname"
    return rule_packets(get_topogen().gears[uname], SRC, "PREROUTING", "raw")


def expect(func, what, count=60):
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def expect_json(router, cmd, expected, what, count=60):
    expect(partial(topotest.router_json_cmp, router, cmd, expected), what, count)


def expect_growing(counter, what):
    "Wait until counter() grows"
    last = {"pkts": None}

    def _growing():
        pkts = counter()
        ok = last["pkts"] is not None and pkts > last["pkts"]
        last["pkts"] = pkts
        return None if ok else "count {}".format(pkts)

    expect(_growing, what, count=30)


def h1_join(grp, no=False):
    get_topogen().gears["h1"].vtysh_cmd(
        "conf\ninterface h1-eth0\n{}ip igmp join-group {} {}\nend".format(
            "no " if no else "", grp, SRC
        )
    )


def proxied_on(grp):
    "WAN interfaces r1 proxies (SRC, grp) on"
    output = json.loads(get_topogen().gears["r1"].vtysh_cmd("show ip igmp proxy json"))
    wans = []
    for wan in WANS:
        for g in output.get(wan, {}).get("groups", []):
            if g.get("source") == SRC and g.get("group") == grp:
                wans.append(wan)
    return wans


def upstream_iif(grp):
    "RPF interface of r1's (SRC, grp) upstream, None if there is no upstream"
    output = json.loads(
        get_topogen().gears["r1"].vtysh_cmd("show ip pim upstream json")
    )
    entry = output.get(grp, {}).get(SRC)
    return entry.get("inboundInterface") if entry else None


def first_wan_nexthop():
    "WAN interface of the first nexthop of r1's route to the source"
    output = json.loads(
        get_topogen().gears["r1"].vtysh_cmd("show ip route {} json".format(SRC_NET))
    )
    for route in output.get(SRC_NET, []):
        if route.get("selected"):
            names = [nh.get("interfaceName") for nh in route.get("nexthops", [])]
            logger.info("route to the source: nexthops %s", names)
            return names[0] if names else None
    return None


def uplink_learned(uname, grp):
    "True when uplink router uname has (SRC, grp) membership toward r1"
    u = get_topogen().gears[uname]
    sources = json.loads(u.vtysh_cmd("show ip igmp sources json"))
    entries = sources.get("{}-eth0".format(uname), {}).get(grp, {}).get("sources", [])
    return any(s.get("source") == SRC for s in entries)


def test_nat_unicast():
    "LAN unicast leaves with its 1:1 mapped address"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expect_json(
        tgen.gears["r1"],
        "show ip route {} json".format(SRC_NET),
        {
            SRC_NET: [
                {
                    "selected": True,
                    "nexthops": [
                        {"fib": True, "interfaceName": "r1-eth1"},
                        {"fib": True, "interfaceName": "r1-eth2"},
                    ],
                }
            ]
        },
        "r1 has no route to the source over both WANs",
    )

    check_ping("h1", SRC, True, 20, 1)
    assert (
        rule_packets(tgen.gears["s1"], H1_MAPPED) > 0
    ), "s1 saw no ping from h1's mapped address {}".format(H1_MAPPED)


def test_join_proxied_on_every_wan():
    "h1's join is proxied out of both WANs, from r1's WAN address"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    app_helper.run_traffic("s1", [GRP, GRP_PIM], bind_intf="s1-eth0")
    h1_join(GRP)

    def _proxied():
        wans = proxied_on(GRP)
        return None if wans == WANS else "proxied on {}".format(wans)

    expect(_proxied, "r1 proxy joins")

    for uname in UPLINK.values():
        expect(
            lambda u=uname: None if uplink_learned(u, GRP) else "not learned",
            "{} did not learn ({},{})".format(uname, SRC, GRP),
        )
        assert (
            rule_packets(tgen.gears[uname], WAN_ADDR) > 0
        ), "{} got no IGMP from r1's WAN address".format(uname)


def test_rpf_first_wan():
    "The RPF is the first WAN nexthop and the stream reaches h1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    rpf = first_wan_nexthop()
    assert rpf in WANS, "first nexthop {} is not a WAN".format(rpf)

    expect(
        lambda: (
            None if upstream_iif(GRP) == rpf else "RPF {}".format(upstream_iif(GRP))
        ),
        "upstream RPF not {}".format(rpf),
    )
    expect_json(
        r1,
        "show ip mroute json",
        {GRP: {SRC: {"iif": rpf, "installed": 1, "oil": {"r1-eth0": {}}}}},
        "mroute not {} -> LAN".format(rpf),
    )
    expect_growing(
        lambda: rule_packets(tgen.gears["h1"], GRP), "stream not reaching h1"
    )


def test_no_membership_from_own_reports():
    "No membership is learned from our own reports on either WAN"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # The proxy joins are in place and the reports have looped back; give
    # them time to have been processed, then check nothing was learned.
    topotest.sleep(5)
    groups = json.loads(r1.vtysh_cmd("show ip igmp groups json"))
    for wan in WANS:
        learned = [g.get("group") for g in groups.get(wan, {}).get("groups", [])]
        assert not learned, "r1 learned {} on {}".format(learned, wan)

    mroutes = json.loads(r1.vtysh_cmd("show ip mroute json"))
    oil = mroutes.get(GRP, {}).get(SRC, {}).get("oil", {})
    assert set(oil) == {"r1-eth0"}, "mroute oil {}".format(sorted(oil))

    before = {u: stream_out_of_r1(u) for u in UPLINK.values()}
    topotest.sleep(3)
    for uname, count in before.items():
        assert stream_out_of_r1(uname) == count, "r1 forwards the stream to {}".format(
            uname
        )


def test_rpf_failover():
    "Losing the RPF WAN's route moves the RPF to the other WAN"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    h1 = tgen.gears["h1"]
    old = upstream_iif(GRP)
    assert old in WANS, "RPF {}".format(old)
    new = [wan for wan in WANS if wan != old][0]

    r1.vtysh_cmd("conf\nno ip route {} 198.51.100.1 {}\nend".format(SRC_NET, old))
    expect(
        lambda: (
            None if upstream_iif(GRP) == new else "RPF {}".format(upstream_iif(GRP))
        ),
        "RPF did not move to {}".format(new),
    )
    expect_json(
        r1,
        "show ip mroute json",
        {GRP: {SRC: {"iif": new, "installed": 1, "oil": {"r1-eth0": {}}}}},
        "mroute not {} -> LAN".format(new),
    )
    expect_growing(lambda: rule_packets(h1, GRP), "stream not reaching h1")

    r1.vtysh_cmd("conf\nip route {} 198.51.100.1 {}\nend".format(SRC_NET, old))
    expect_json(
        r1,
        "show ip route {} json".format(SRC_NET),
        {
            SRC_NET: [
                {
                    "selected": True,
                    "nexthops": [
                        {"fib": True, "interfaceName": "r1-eth1"},
                        {"fib": True, "interfaceName": "r1-eth2"},
                    ],
                }
            ]
        },
        "route over both WANs not back",
    )


def test_pim_joined_sg_rpf_follows_local_receiver():
    "A PIM-only (S,G) has no RPF; the first and last local receiver move it"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    d1 = tgen.gears["d1"]

    expect_json(
        d1,
        "show ip pim neighbor json",
        {"d1-eth0": {"10.0.16.1": {}}},
        "d1 has no PIM neighbor",
        count=120,
    )

    logger.info("d1 joins with PIM; r1 has no local receiver")
    d1.vtysh_cmd(
        "conf\ninterface d1-eth1\nip igmp static-group {} {}\nend".format(GRP_PIM, SRC)
    )

    def _pim_only():
        iif = upstream_iif(GRP_PIM)
        if iif is None:
            return "no upstream"
        if iif in WANS:
            return "RPF {} with no local receiver".format(iif)
        if proxied_on(GRP_PIM):
            return "proxied on {}".format(proxied_on(GRP_PIM))
        return None

    expect(_pim_only, "PIM-only (S,G)")
    topotest.sleep(3)
    assert _pim_only() is None, "after settling: {}".format(_pim_only())
    for uname in UPLINK.values():
        assert not uplink_learned(uname, GRP_PIM), "{} has the group".format(uname)

    logger.info("h1 joins: the RPF moves onto a WAN, the stream flows")
    h1_join(GRP_PIM)
    rpf = first_wan_nexthop()

    def _joined():
        iif = upstream_iif(GRP_PIM)
        if iif != rpf:
            return "RPF {}".format(iif)
        if proxied_on(GRP_PIM) != WANS:
            return "proxied on {}".format(proxied_on(GRP_PIM))
        return None

    expect(_joined, "after the first local join")
    expect_json(
        r1,
        "show ip mroute json",
        {
            GRP_PIM: {
                SRC: {
                    "iif": rpf,
                    "installed": 1,
                    "oil": {"r1-eth0": {}, "r1-eth3": {}},
                }
            }
        },
        "mroute not {} -> LAN and d1".format(rpf),
    )
    expect_growing(
        lambda: rule_packets(tgen.gears["h1"], GRP_PIM), "stream not reaching h1"
    )

    def _d1_packets():
        output = json.loads(d1.vtysh_cmd("show ip mroute count json"))
        return output.get(GRP_PIM, {}).get(SRC, {}).get("packets", 0)

    expect_growing(_d1_packets, "stream not reaching d1")

    logger.info("h1 leaves: the RPF moves off the WAN, d1 keeps the upstream")
    h1_join(GRP_PIM, no=True)

    def _left():
        iif = upstream_iif(GRP_PIM)
        if iif is None:
            return "upstream gone"
        if iif in WANS:
            return "RPF still {}".format(iif)
        if proxied_on(GRP_PIM):
            return "still proxied on {}".format(proxied_on(GRP_PIM))
        return None

    expect(_left, "after the last local leave")
    for uname in UPLINK.values():
        expect(
            lambda u=uname: "still learned" if uplink_learned(u, GRP_PIM) else None,
            "{} kept ({},{})".format(uname, SRC, GRP_PIM),
        )

    d1.vtysh_cmd(
        "conf\ninterface d1-eth1\nno ip igmp static-group {} {}\nend".format(
            GRP_PIM, SRC
        )
    )


def test_leave_on_every_wan():
    "h1's leave goes out of both WANs and both uplinks drop the membership"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    h1_join(GRP, no=True)

    def _gone():
        if proxied_on(GRP):
            return "r1 still proxies on {}".format(proxied_on(GRP))
        for uname in UPLINK.values():
            if uplink_learned(uname, GRP):
                return "{} still has the group".format(uname)
        return None

    expect(_gone, "after the leave")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
