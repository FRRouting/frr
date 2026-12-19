#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2022 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

"""
r7 sets aigp-metric for 10.0.0.71/32 to its MED (71), and 72 for
10.0.0.72/32.

r6 receives those routes with aigp-metric TLV.

r2 and r3 receives those routes with aigp-metric TLV increased by 20,
and 10 appropriately.

r1 receives routes with aigp-metric TLV 81, 91 and 82, 92 respectively.

r1 advertises MED from IGP protocol (set metric igp) to r8.

r1 advertises MED from AIGP (set metric aigp) to r8.

r8 does not receive the AIGP attribute, as r1 -> r8 is an eBGP session
without "neighbor PEER aigp".

r4 redistributes 10.0.6.6/32 from OSPF with "metric 70" and
"set aigp-metric igp-metric" in the redistribute route-map: the AIGP
metric is the OSPF metric (20), not the MED (70).

r1 originates the AIGP attribute towards its eBGP peer r9 (RFC 7311
section 3.4.1), with "set aigp-metric igp-metric" in its outbound
route-map, without increase by the OSPF distance to the nexthop:
- 192.168.24.0/24, received from r2 with a MED of 0: the OSPF distance
  to its nexthop 10.0.0.2 (10);
- 10.0.0.2/32, redistributed from OSPF with "metric 70", and exported
  to VPN with a per-nexthop label: the OSPF metric of the route (10),
  not its MED, nor the metric of its gateway.
r1 changes the nexthop of 10.0.0.71/32 towards r9, and increases its
AIGP metric by the OSPF distance to r2 (91 + 10, section 3.4.3).

r1 imports the routes it exports to VPN into vrf1, and advertises
192.168.24.0/24 and 10.0.0.2/32 to r10 with "set aigp-metric igp-metric"
and "set metric igp": the IGP metric is read on the route of the default
instance, and r10 receives AIGP metrics and MEDs of 10.

The OSPF cost of r1 towards r2 is then set to 20: r9 and r10 receive
AIGP metrics of 20, and r10 MEDs of 20, while the MED of 10.0.0.2/32 on
r9 stays 70. For 10.0.0.2/32, only the metric of the redistributed route
changes: r1 leaks it again to VPN and to vrf1.

peer1 and peer2 are eBGP peers of r7, and both advertise a prefix with
the AIGP attribute. r7 accepts it from peer1 ("neighbor PEER aigp"),
and ignores it from peer2.

The AIGP commands are displayed in the running configuration of r1
and r7.

r7 sets aigp-metric 0 for 10.0.0.72/32, and r6 receives the AIGP
attribute with a metric of 0.

r7 removes the aigp-metric action for 10.0.0.72/32, and r6 receives it
without the AIGP attribute.

r6 sets aigp-metric 100 in the outbound route-map that changes the
nexthop towards r4, and r4 receives 10.0.0.71/32 with this AIGP metric.

r6 sets aigp-metric none in this route-map, and r4 receives 10.0.0.71/32
without the AIGP attribute.
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.ospfd]


def build_topo(tgen):
    for routern in range(1, 11):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r4"])

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["r5"])

    switch = tgen.add_switch("s5")
    switch.add_link(tgen.gears["r4"])
    switch.add_link(tgen.gears["r6"])

    switch = tgen.add_switch("s6")
    switch.add_link(tgen.gears["r5"])
    switch.add_link(tgen.gears["r6"])

    switch = tgen.add_switch("s7")
    switch.add_link(tgen.gears["r6"])
    switch.add_link(tgen.gears["r7"])

    switch = tgen.add_switch("s8")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r8"])

    switch = tgen.add_switch("s10")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r9"])

    switch = tgen.add_switch("s11")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r10"])

    switch = tgen.add_switch("s9")
    switch.add_link(tgen.gears["r7"])
    for peern in range(1, 3):
        peer = tgen.add_exabgp_peer(
            "peer{}".format(peern),
            ip="192.168.7.10{}/24".format(peern),
            defaultRoute="via 192.168.7.7",
        )
        switch.add_link(peer)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.net.add_l3vrf("vrf1", 10)
    r1.net.attach_iface_to_l3vrf("r1-eth4", "vrf1")

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_OSPF, os.path.join(CWD, "{}/ospfd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    tgen.start_router()

    for peern in range(1, 3):
        peer = tgen.gears["peer{}".format(peern)]
        peer.start(os.path.join(CWD, peer.name), os.path.join(CWD, "exabgp.env"))


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


@retry(retry_timeout=60)
def check_aigp_metric(router, prefix, aigp):
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 unicast {} json".format(prefix))
    )
    expected = {"paths": [{"valid": True, "aigpMetric": aigp}]}
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return str(result)
    return True


def test_bgp_aigp():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]
    r4 = tgen.gears["r4"]
    r5 = tgen.gears["r5"]
    r8 = tgen.gears["r8"]

    def _bgp_converge():
        output = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast 10.0.0.71/32 json"))
        expected = {
            "paths": [
                {
                    "aigpMetric": 81,
                    "valid": True,
                    "nexthops": [
                        {
                            "ip": "10.0.0.3",
                            "hostname": "r3",
                            "metric": 30,
                            "accessible": True,
                        }
                    ],
                },
                {
                    "aigpMetric": 91,
                    "valid": True,
                    "bestpath": {"selectionReason": "IGP Metric"},
                    "nexthops": [
                        {
                            "ip": "10.0.0.2",
                            "hostname": "r2",
                            "metric": 10,
                            "accessible": True,
                        }
                    ],
                },
            ]
        }
        return topotest.json_cmp(output, expected)

    def _bgp_check_aigp_metric(router, prefix, aigp):
        output = json.loads(
            router.vtysh_cmd("show bgp ipv4 unicast {} json".format(prefix))
        )
        expected = {"paths": [{"aigpMetric": aigp, "valid": True}]}
        return topotest.json_cmp(output, expected)

    def _bgp_check_received_med():
        output = json.loads(
            r8.vtysh_cmd(
                "show bgp ipv4 unicast 10.0.0.64/28 longer-prefixes json detail"
            )
        )
        expected = {
            "routes": {
                "10.0.0.71/32": {
                    "paths": [{"valid": True, "metric": 10, "aigpMetric": None}]
                },
                "10.0.0.72/32": {
                    "paths": [{"valid": True, "metric": 92, "aigpMetric": None}]
                },
            }
        }
        return topotest.json_cmp(output, expected)

    def _bgp_check_aigp_metric_bestpath():
        output = json.loads(
            r1.vtysh_cmd(
                "show bgp ipv4 unicast 10.0.0.64/28 longer-prefixes json detail"
            )
        )
        expected = {
            "routes": {
                "10.0.0.71/32": {
                    "paths": [
                        {
                            "aigpMetric": 81,
                            "valid": True,
                            "nexthops": [
                                {
                                    "ip": "10.0.0.3",
                                    "hostname": "r3",
                                    "metric": 30,
                                    "accessible": True,
                                }
                            ],
                        },
                        {
                            "aigpMetric": 91,
                            "valid": True,
                            "bestpath": {"selectionReason": "AIGP"},
                            "nexthops": [
                                {
                                    "ip": "10.0.0.2",
                                    "hostname": "r2",
                                    "metric": 10,
                                    "accessible": True,
                                }
                            ],
                        },
                    ],
                },
                "10.0.0.72/32": {
                    "paths": [
                        {
                            "aigpMetric": 82,
                            "valid": True,
                            "nexthops": [
                                {
                                    "ip": "10.0.0.3",
                                    "hostname": "r3",
                                    "metric": 30,
                                    "accessible": True,
                                }
                            ],
                        },
                        {
                            "aigpMetric": 92,
                            "valid": True,
                            "bestpath": {"selectionReason": "AIGP"},
                            "nexthops": [
                                {
                                    "ip": "10.0.0.2",
                                    "hostname": "r2",
                                    "metric": 10,
                                    "accessible": True,
                                }
                            ],
                        },
                    ],
                },
            }
        }
        return topotest.json_cmp(output, expected)

    # Initial converge, AIGP is not involved in best-path selection process
    test_func = functools.partial(_bgp_converge)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "can't converge initially"

    # Enable `bgp bestpath aigp`
    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            bgp bestpath aigp
    """
    )

    # r4, 10.0.6.6/32 with aigp-metric 20
    test_func = functools.partial(_bgp_check_aigp_metric, r4, "10.0.6.6/32", 20)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "aigp-metric for 10.0.6.6/32 is not 20"

    # r4, 10.0.0.71/32 with aigp-metric 71
    test_func = functools.partial(_bgp_check_aigp_metric, r4, "10.0.0.71/32", 71)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "aigp-metric for 10.0.0.71/32 is not 71"

    # r4, 10.0.0.73/32 with aigp-metric 0
    test_func = functools.partial(_bgp_check_aigp_metric, r4, "10.0.0.73/32", 0)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "aigp-metric for 10.0.0.73/32 is not 0"

    # r5, 10.0.0.72/32 with aigp-metric 72
    test_func = functools.partial(_bgp_check_aigp_metric, r5, "10.0.0.72/32", 72)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "aigp-metric for 10.0.0.72/32 is not 72"

    # r2, 10.0.0.71/32 with aigp-metric 101 (71 + 20)
    test_func = functools.partial(_bgp_check_aigp_metric, r2, "10.0.0.71/32", 91)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "aigp-metric for 10.0.0.71/32 is not 91"

    # r3, 10.0.0.72/32 with aigp-metric 92 (72 + 10)
    test_func = functools.partial(_bgp_check_aigp_metric, r3, "10.0.0.72/32", 82)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "aigp-metric for 10.0.0.72/32 is not 82"

    # r1, check if AIGP is considered in best-path selection (lowest wins: aigp + nexthop-metric)
    test_func = functools.partial(_bgp_check_aigp_metric_bestpath)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "AIGP attribute is not considered in best-path selection"

    # r8, check if MED is set derived from `set metric igp`, and `set metric aigp`
    test_func = functools.partial(_bgp_check_received_med)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), "MED is not derived from `set metric [a]igp`, or AIGP is received"


def _check_aigp_and_med(router, routes):
    for prefix, aigp, med in routes:
        output = json.loads(
            router.vtysh_cmd("show bgp ipv4 unicast {} json".format(prefix))
        )
        path = {"valid": True, "aigpMetric": aigp}
        if med is not None:
            path["metric"] = med
        result = topotest.json_cmp(output, {"paths": [path]})
        if result is not None:
            return "{}: {}".format(prefix, result)
    return None


def check_aigp_and_med(router, routes):
    test_func = functools.partial(_check_aigp_and_med, router, routes)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "{}, {}".format(router.name, result)


def test_bgp_aigp_igp_metric():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    check_aigp_and_med(tgen.gears["r4"], (("10.0.6.6/32", 20, 70),))
    check_aigp_and_med(
        tgen.gears["r9"],
        (
            ("192.168.24.0/24", 10, None),
            ("10.0.0.2/32", 10, 70),
            ("10.0.0.71/32", 101, None),
        ),
    )
    check_aigp_and_med(
        tgen.gears["r10"], (("192.168.24.0/24", 10, 10), ("10.0.0.2/32", 10, 10))
    )


def test_bgp_aigp_igp_metric_ospf_cost_change():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r9 = tgen.gears["r9"]
    r10 = tgen.gears["r10"]

    r1.vtysh_cmd(
        """
    configure terminal
        interface r1-eth0
            ip ospf cost 20
    """
    )
    check_aigp_and_med(r9, (("192.168.24.0/24", 20, None), ("10.0.0.2/32", 20, 70)))
    check_aigp_and_med(r10, (("192.168.24.0/24", 20, 20), ("10.0.0.2/32", 20, 20)))

    r1.vtysh_cmd(
        """
    configure terminal
        interface r1-eth0
            ip ospf cost 10
    """
    )
    check_aigp_and_med(r9, (("192.168.24.0/24", 10, None), ("10.0.0.2/32", 10, 70)))
    check_aigp_and_med(r10, (("192.168.24.0/24", 10, 10), ("10.0.0.2/32", 10, 10)))


def test_bgp_aigp_ebgp_peer():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r7 = tgen.gears["r7"]

    # peer1 is configured with "neighbor PEER aigp"
    result = check_aigp_metric(r7, "10.0.7.101/32", 101)
    assert result is True, result

    # peer2 is not configured with "neighbor PEER aigp"
    result = check_aigp_metric(r7, "10.0.7.102/32", None)
    assert result is True, result


def test_bgp_aigp_running_config():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r7 = tgen.gears["r7"]

    output = r1.vtysh_cmd("show running-config")
    for line in (" bgp bestpath aigp\n", " set aigp-metric igp-metric\n"):
        assert line in output, "r1, {} not displayed".format(line.strip())

    output = r7.vtysh_cmd("show running-config")
    for line in (
        " neighbor 192.168.7.101 aigp\n",
        " set aigp-metric med\n",
        " set aigp-metric 72\n",
    ):
        assert line in output, "r7, {} not displayed".format(line.strip())
    assert (
        " neighbor 192.168.7.102 aigp\n" not in output
    ), "r7, neighbor 192.168.7.102 aigp displayed"


def test_bgp_aigp_metric_zero():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r6 = tgen.gears["r6"]
    r7 = tgen.gears["r7"]

    r7.vtysh_cmd(
        """
    configure terminal
        route-map rmap permit 20
            set aigp-metric 0
    """
    )

    result = check_aigp_metric(r6, "10.0.0.72/32", 0)
    assert result is True, result


def test_bgp_aigp_no_set_metric():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r6 = tgen.gears["r6"]
    r7 = tgen.gears["r7"]

    r7.vtysh_cmd(
        """
    configure terminal
        route-map rmap permit 20
            no set aigp-metric
    """
    )

    result = check_aigp_metric(r6, "10.0.0.72/32", None)
    assert result is True, result


def test_bgp_aigp_outbound_route_map():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r4 = tgen.gears["r4"]
    r6 = tgen.gears["r6"]

    r6.vtysh_cmd(
        """
    configure terminal
        route-map set-nexthop permit 10
            set aigp-metric 100
    """
    )

    result = check_aigp_metric(r4, "10.0.0.71/32", 100)
    assert result is True, result


def test_bgp_aigp_set_metric_none():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r4 = tgen.gears["r4"]
    r6 = tgen.gears["r6"]

    r6.vtysh_cmd(
        """
    configure terminal
        route-map set-nexthop permit 10
            set aigp-metric none
    """
    )

    result = check_aigp_metric(r4, "10.0.0.71/32", None)
    assert result is True, result
    result = check_aigp_metric(r6, "10.0.0.71/32", 71)
    assert result is True, result


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
