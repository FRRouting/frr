#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2025 by
# Kyrylo Yatsenko <hedrok@gmail.com>
#

"""
test_bgp_lu_multiple_labels.py: Test BGP-LU with multiple labels

    +--------+            +------+               +------+
    |        |            |      |               |      |
    | ExaBGP |------------|  R1  |---------------|  R2  |
    |        |            |      |               |      |
    +--------+            +------+               +------+

Setup two routers R1 and R2 and peer1 with ExaBGP.
ExaBGP sends three routes:
    route 2001:db8:100::/64 next-hop fc00::2 label [777 10006];
    route 2001:db8:101::/64 next-hop fc00::2 label [90];
    route 2001:db8:102::/64 next-hop fc00::2 label [11 22 33 44 55];
R1 receives these routes and sends to R2 with `attribute-unchanged next-hop`
activated so that multiple labels are not only received, but also sent.
Asserted that R2 receives same multiple labels.

ExaBGP doesn't send the Multiple Labels Capability (RFC 8277), so R1 accepts
its label stacks only with `accept-multiple-labels`.
R1 and R2 negotiate the capability by default; once R2 stops advertising it,
R1 must not send R2 the routes with more than one label. R1 and R2 also
negotiate the Dynamic Capability: the Multiple Labels Capability changes the
NLRI encoding, so changing it must still reset the session.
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
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")
    peer1 = tgen.add_exabgp_peer("peer1", ip="fc00::2/64", defaultRoute="via fc00::1")
    peer2 = tgen.add_exabgp_peer("peer2", ip="fc00::4/64", defaultRoute="via fc00::1")

    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(peer1)
    switch.add_link(peer2)

    switch = tgen.add_switch("s2")
    switch.add_link(r1)
    switch.add_link(r2)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()

    for name in ("peer1", "peer2"):
        peer = tgen.gears[name]
        peer.start(os.path.join(CWD, name), os.path.join(CWD, "exabgp.env"))


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_lu_multiple_labels():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def _bgp_converge(router, nexthop, prefix, labels):
        output = json.loads(router.vtysh_cmd(f"show bgp ipv6 {prefix} json"))
        expected = {
            "prefix": prefix,
            "paths": [
                {
                    "valid": True,
                    "nexthops": [{"afi": "ipv6"}],
                    "remoteLabels": labels,
                },
            ],
        }
        if nexthop:
            expected["paths"][0]["nexthops"][0]["ip"] = nexthop
        return topotest.json_cmp(output, expected)

    def _ip_route_converge(router, nexthop, prefix, labels):
        output = json.loads(router.vtysh_cmd(f"show ipv6 route {prefix} json"))
        expected = {
            prefix: [
                {
                    "prefix": prefix,
                    "protocol": "bgp",
                    "nexthops": [
                        {
                            "labels": labels,
                        },
                    ],
                },
            ],
        }
        if nexthop:
            expected[prefix][0]["nexthops"][0]["ip"] = nexthop
        return topotest.json_cmp(output, expected)

    def get_bgp_and_ip_results(router, nexthop, prefix, labels):
        test_func_bgp = functools.partial(
            _bgp_converge, router, nexthop, prefix, labels
        )
        _, result_bgp = topotest.run_and_expect(test_func_bgp, None, count=130, wait=1)

        test_func_ip = functools.partial(
            _ip_route_converge, router, nexthop, prefix, labels
        )
        _, result_ip = topotest.run_and_expect(test_func_ip, None, count=130, wait=1)

        return result_bgp, result_ip

    # Check that receiving multiple labels from exabgp works
    result_bgp, result_ip = get_bgp_and_ip_results(
        r1, "fc00::2", "2001:db8:100::/64", [777, 10006]
    )
    assert (
        result_bgp is None
    ), "2001:db8:100::/64 on r1 does not have expected labels (bgp)"
    assert (
        result_ip is None
    ), "2001:db8:100::/64 on r1 does not have expected labels (ip route)"

    result_bgp, result_ip = get_bgp_and_ip_results(
        r1, "fc00::2", "2001:db8:101::/64", [90]
    )
    assert (
        result_bgp is None
    ), "2001:db8:101::/64 on r1 does not have expected labels (bgp)"
    assert (
        result_ip is None
    ), "2001:db8:101::/64 on r1 does not have expected labels (ip route)"

    result_bgp, result_ip = get_bgp_and_ip_results(
        r1, "fc00::2", "2001:db8:102::/64", [11, 22, 33, 44, 55]
    )
    assert (
        result_bgp is None
    ), "2001:db8:102::/64 on r1 does not have expected labels (bgp)"
    assert (
        result_ip is None
    ), "2001:db8:102::/64 on r1 does not have expected labels (ip route)"

    # IPv4 explicit-null (label 0) without S, followed by another label
    test_func = functools.partial(
        _bgp_converge, r1, "fc00::2", "2001:db8:103::/64", [0, 80]
    )
    _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
    assert result is None, "2001:db8:103::/64 on r1 does not have labels [0, 80]"

    # Now checking that FRR can send multiple labels - 'attribute-unchanged next-hop' is used
    # nexthop is set to local IPv6 address of r1 in 'show ipv6 route' output,
    # but to 'fc00::2' in 'show bgp ipv6'. I don't know why
    result_bgp, result_ip = get_bgp_and_ip_results(
        r2, None, "2001:db8:100::/64", [777, 10006]
    )
    assert (
        result_bgp is None
    ), "2001:db8:100::/64 on r2 does not have expected labels (bgp)"
    assert (
        result_ip is None
    ), "2001:db8:100::/64 on r2 does not have expected labels (ip route)"

    result_bgp, result_ip = get_bgp_and_ip_results(r2, None, "2001:db8:101::/64", [90])
    assert (
        result_bgp is None
    ), "2001:db8:101::/64 on r2 does not have expected labels (bgp)"
    assert (
        result_ip is None
    ), "2001:db8:101::/64 on r2 does not have expected labels (ip route)"

    result_bgp, result_ip = get_bgp_and_ip_results(
        r2, None, "2001:db8:102::/64", [11, 22, 33, 44, 55]
    )
    assert (
        result_bgp is None
    ), "2001:db8:102::/64 on r2 does not have expected labels (bgp)"
    assert (
        result_ip is None
    ), "2001:db8:102::/64 on r2 does not have expected labels (ip route)"


def test_bgp_lu_multiple_labels_capability_disabled():
    "Without the Multiple Labels Capability only single labels are sent."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def _capability(router, neighbor, expected):
        output = json.loads(router.vtysh_cmd(f"show bgp neighbors {neighbor} json"))
        return topotest.json_cmp(
            output,
            {
                neighbor: {
                    "bgpState": "Established",
                    "neighborCapabilities": {
                        "multipleLabels": {"ipv6LabeledUnicast": expected}
                    },
                }
            },
        )

    def _labels(router, expected):
        """expected: {prefix: label stack, or None if it must be absent}"""
        errors = {}
        for prefix, labels in expected.items():
            output = json.loads(router.vtysh_cmd(f"show bgp ipv6 {prefix} json"))
            paths = output.get("paths", [])
            if labels is None:
                if paths:
                    errors[prefix] = f"present with {paths[0].get('remoteLabels')}"
            elif not paths:
                errors[prefix] = "missing"
            elif paths[0].get("remoteLabels") != labels:
                errors[
                    prefix
                ] = f"labels {paths[0].get('remoteLabels')}, expected {labels}"
        return errors or None

    def _expect_labels(router, expected, what):
        test_func = functools.partial(_labels, router, expected)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, f"{what}: {result}"

    def _configure_r2(cmd):
        r2.vtysh_cmd(
            f"""
            configure terminal
             router bgp 65003
              address-family ipv6 labeled-unicast
               {cmd}
            """
        )

    all_stacks = {
        "2001:db8:100::/64": [777, 10006],
        "2001:db8:101::/64": [90],
        "2001:db8:102::/64": [11, 22, 33, 44, 55],
    }

    test_func = functools.partial(
        _capability,
        r1,
        "fc01::3",
        {"advertisedAndReceived": True, "advertisedCount": 10, "receivedCount": 10},
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "Multiple Labels capability not negotiated r1 <-> r2"

    output = json.loads(r1.vtysh_cmd("show bgp neighbors fc01::3 json"))
    assert (
        output["fc01::3"]["neighborCapabilities"].get("dynamic")
        == "advertisedAndReceived"
    ), "Dynamic Capability not negotiated r1 <-> r2"

    _expect_labels(r2, all_stacks, "r2 didn't get the label stacks")

    _configure_r2("no neighbor fc01::1 capability multiple-labels")

    config = r2.vtysh_cmd("show running-config")
    assert (
        " no neighbor fc01::1 capability multiple-labels\n" in config
    ), "disabled Multiple Labels capability not in r2 running-config"

    test_func = functools.partial(
        _capability,
        r1,
        "fc01::3",
        {"advertised": True, "advertisedCount": 10, "receivedCount": None},
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2 still advertises the Multiple Labels capability"

    output = json.loads(r1.vtysh_cmd("show bgp neighbors fc01::3 json"))
    assert (
        output["fc01::3"]["connectionsEstablished"] >= 2
    ), "session not reset after changing the Multiple Labels capability"

    _expect_labels(
        r2,
        {
            "2001:db8:100::/64": None,
            "2001:db8:101::/64": [90],
            "2001:db8:102::/64": None,
        },
        "r2 got multiple labels without the capability",
    )

    # Limit the number of labels r2 can receive to 2
    _configure_r2("neighbor fc01::1 capability multiple-labels 2")

    config = r2.vtysh_cmd("show running-config")
    assert (
        " neighbor fc01::1 capability multiple-labels 2\n" in config
    ), "Multiple Labels capability count not in r2 running-config"

    test_func = functools.partial(
        _capability,
        r1,
        "fc01::3",
        {"advertisedAndReceived": True, "advertisedCount": 10, "receivedCount": 2},
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2 doesn't advertise the Multiple Labels count 2"

    _expect_labels(
        r2,
        {
            "2001:db8:100::/64": [777, 10006],
            "2001:db8:101::/64": [90],
            "2001:db8:102::/64": None,
        },
        "r2 got more labels than it can receive",
    )

    # Back to the default count
    _configure_r2("neighbor fc01::1 capability multiple-labels")

    config = r2.vtysh_cmd("show running-config")
    assert (
        "capability multiple-labels" not in config
    ), "default Multiple Labels capability shown in r2 running-config"

    test_func = functools.partial(
        _capability,
        r1,
        "fc01::3",
        {"advertisedAndReceived": True, "advertisedCount": 10, "receivedCount": 10},
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2 doesn't advertise the default Multiple Labels count"

    _expect_labels(r2, all_stacks, "r2 didn't get the label stacks back")


def test_bgp_lu_multiple_labels_peer_group():
    "A peer-group member can override the peer-group in both directions."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def _r1_received_count(count):
        output = json.loads(r1.vtysh_cmd("show bgp neighbors fc01::3 json"))
        ml = (
            output.get("fc01::3", {})
            .get("neighborCapabilities", {})
            .get("multipleLabels", {})
            .get("ipv6LabeledUnicast", {})
        )
        if output.get("fc01::3", {}).get("bgpState") != "Established":
            return "not established"
        if ml.get("receivedCount") != count:
            return f"receivedCount {ml.get('receivedCount')}, expected {count}"
        return None

    def _labels(expected):
        """expected: {prefix: label stack, or None if it must be absent}"""
        errors = {}
        for prefix, labels in expected.items():
            output = json.loads(r2.vtysh_cmd(f"show bgp ipv6 {prefix} json"))
            paths = output.get("paths", [])
            if labels is None:
                if paths:
                    errors[prefix] = f"present with {paths[0].get('remoteLabels')}"
            elif not paths:
                errors[prefix] = "missing"
            elif paths[0].get("remoteLabels") != labels:
                errors[
                    prefix
                ] = f"labels {paths[0].get('remoteLabels')}, expected {labels}"
        return errors or None

    def _notifications():
        output = json.loads(r2.vtysh_cmd("show bgp neighbors fc01::1 json"))
        return output["fc01::1"]["messageStats"]["notificationsSent"]

    def _configure(cmds, count, labels, what):
        before = _notifications()
        r2.vtysh_cmd(
            "configure terminal\n router bgp 65003\n"
            + "\n".join(f"  {cmd}" for cmd in cmds)
        )

        test_func = functools.partial(_r1_received_count, count)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, f"{what}: {result}"

        test_func = functools.partial(_labels, labels)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, f"{what}: {result}"

        # The capability changed, so the session is reset exactly once
        assert (
            _notifications() == before + 1
        ), f"{what}: {_notifications() - before} NOTIFICATIONs sent, expected 1"

    # Start from an established session with the default Count
    test_func = functools.partial(_r1_received_count, 10)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, f"r2 doesn't advertise the default Count: {result}"

    # The peer-group disables the capability, r2's neighbor inherits it
    _configure(
        [
            "neighbor PG peer-group",
            "address-family ipv6 labeled-unicast",
            " neighbor PG activate",
            " no neighbor PG capability multiple-labels",
            "exit-address-family",
            "neighbor fc01::1 peer-group PG",
        ],
        None,
        {
            "2001:db8:100::/64": None,
            "2001:db8:101::/64": [90],
            "2001:db8:102::/64": None,
        },
        "peer-group disables the capability",
    )

    # The member overrides it with a Count
    _configure(
        [
            "address-family ipv6 labeled-unicast",
            " neighbor fc01::1 capability multiple-labels 2",
        ],
        2,
        {
            "2001:db8:100::/64": [777, 10006],
            "2001:db8:101::/64": [90],
            "2001:db8:102::/64": None,
        },
        "member overrides with Count 2",
    )

    # The member overrides it with the default Count
    _configure(
        [
            "address-family ipv6 labeled-unicast",
            " neighbor fc01::1 capability multiple-labels",
        ],
        10,
        {
            "2001:db8:100::/64": [777, 10006],
            "2001:db8:101::/64": [90],
            "2001:db8:102::/64": [11, 22, 33, 44, 55],
        },
        "member overrides with the default Count",
    )

    config = r2.vtysh_cmd("show running-config")
    for line in (
        "  no neighbor PG capability multiple-labels\n",
        "  neighbor fc01::1 capability multiple-labels\n",
    ):
        assert line in config, f"{line.strip()} not in r2 running-config"

    # The member overrides it, so changing the peer-group doesn't matter
    before = _notifications()
    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65003
          address-family ipv6 labeled-unicast
           neighbor PG capability multiple-labels 5
        """
    )
    assert _r1_received_count(10) is None, "member doesn't keep its override"
    assert _notifications() == before, "member reset by a peer-group change"


def test_bgp_lu_accept_multiple_labels_toggle():
    "Changing accept-multiple-labels changes the NLRI parsing: reset the session."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    prefix = "2001:db8:200::/64"

    def _neighbor():
        output = json.loads(r1.vtysh_cmd("show bgp neighbors fc00::4 json"))
        return output.get("fc00::4", {})

    def _route(labels):
        """labels: the expected label stack, or None if it must be absent"""
        output = json.loads(r1.vtysh_cmd(f"show bgp ipv6 {prefix} json"))
        paths = output.get("paths", [])
        if _neighbor().get("bgpState") != "Established":
            return "session with peer2 not established"
        if labels is None:
            return f"present with {paths[0].get('remoteLabels')}" if paths else None
        if not paths:
            return "missing"
        if paths[0].get("remoteLabels") != labels:
            return f"labels {paths[0].get('remoteLabels')}, expected {labels}"
        return None

    def _toggle(enable, labels, what):
        before = _neighbor().get("connectionsEstablished", 0)
        r1.vtysh_cmd(
            f"""
            configure terminal
             router bgp 65001
              address-family ipv6 labeled-unicast
               {"" if enable else "no "}neighbor fc00::4 accept-multiple-labels
            """
        )

        test_func = functools.partial(_route, labels)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, f"{what}: {prefix} {result}"

        neighbor = _neighbor()
        assert (
            neighbor.get("connectionsEstablished", 0) > before
        ), f"{what}: session with peer2 not reset"
        # r1 itself must reset the session; a route refresh is not enough
        assert (
            neighbor.get("lastResetDueTo") == "Cease: other config change"
        ), f"{what}: session reset by {neighbor.get('lastResetDueTo')}"

    test_func = functools.partial(_route, [200, 201])
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, f"{prefix} from peer2: {result}"

    # Without the capability and the knob, only the first label is read and
    # the rest of the NLRI is a different prefix: the route learned with the
    # label stack must not stay installed.
    _toggle(False, None, "accept-multiple-labels disabled")
    _toggle(True, [200, 201], "accept-multiple-labels enabled")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
