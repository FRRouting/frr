#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Carmine Scarpitta
#
"""
Test BGP Link-State SRv6 Extensions (RFC 9514).

The test creates a five-router IS-IS L2 domain and verifies that all BGP-LS
NLRI types -- Node, IPv6 Prefix (SRv6 locators), SRv6 SID, and Link -- are
correctly originated by the producer (r1) and received by the consumer (rr),
together with their SRv6-specific BGP-LS attributes (RFC 9514).

SRv6 is enabled in IS-IS on r5 only once its adjacencies are up, to check that
the link attributes of the existing circuits are then advertised.

Topology
--------

                         +---------+
                         |   rr    | (BGP-LS Consumer)
                         +---------+
                              |eth-r1
                              |
                              |eth-rr
                         +---------+
                         |   r1    | (BGP-LS Producer)
                         +---------+
                         /         \
                    eth-r2         eth-r3
                       /             \
                      /               \
                     /                 \
                    /                   \
                eth-r1                 eth-r1
                  /                       \
         +---------+                     +---------+
         |         |                     |         |
         |   r2    |                     |   r3    |
         |         |                     |         |
         +---------+                     +---------+
     eth-r4-1|  |eth-r4-2            eth-r5-1|  |eth-r5-2
             |  |                            |  |
     eth-r2-1|  |eth-r2-2            eth-r3-1|  |eth-r3-2
         +---------+                     +---------+
         |         |                     |         |
         |   r4    |  eth-r5     eth-r4  |   r5    |
         |         +---------------------+         |
         +---------+                     +---------+
"""

import os
import sys
import json
import re
import pytest
import functools
import ipaddress

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import create_interface_in_kernel, required_linux_kernel_version

pytestmark = [pytest.mark.bgpd, pytest.mark.isisd]

CWD = os.path.dirname(os.path.realpath(__file__))


_ENDX_SID_FUNC_RE = re.compile(r":e[0-9a-f]{3}::", re.IGNORECASE)


def _normalize_dynamic_srv6_sid_fields(obj):
    """Normalize run-to-run dynamic SRv6 End.X/LAN-End.X SID function bits."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in ("srv6EndxSids", "srv6LanEndxSids") and isinstance(value, list):
                for sid_obj in value:
                    if isinstance(sid_obj, dict) and "sid" in sid_obj:
                        sid = sid_obj["sid"]
                        if isinstance(sid, str):
                            sid_obj["sid"] = _ENDX_SID_FUNC_RE.sub(":e000::", sid)
            else:
                _normalize_dynamic_srv6_sid_fields(value)
    elif isinstance(obj, list):
        for item in obj:
            _normalize_dynamic_srv6_sid_fields(item)


# ---------------------------------------------------------------------------
# Topology definition
# ---------------------------------------------------------------------------


def build_topo(tgen):
    """Instantiate the IS-IS topology (mirrors test_isis_srv6_topo1 without rt6/dst)."""
    for rname in ["r1", "r2", "r3", "r4", "r5"]:
        tgen.add_router(rname)
    tgen.add_router("rr")

    # r1/eth-r2 <-> r2/eth-r1  (10.0.1.0/24)
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "eth-r2", "eth-r1")

    # r1/eth-r3 <-> r3/eth-r1  (10.0.7.0/24)
    tgen.add_link(tgen.gears["r1"], tgen.gears["r3"], "eth-r3", "eth-r1")

    # r2/eth-r4-1 <-> r4/eth-r2-1  (10.0.2.0/24)
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"], nodeif="eth-r4-1")
    switch.add_link(tgen.gears["r4"], nodeif="eth-r2-1")

    # r2/eth-r4-2 <-> r4/eth-r2-2  (10.0.3.0/24)
    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"], nodeif="eth-r4-2")
    switch.add_link(tgen.gears["r4"], nodeif="eth-r2-2")

    # r3/eth-r5-1 <-> r5/eth-r3-1  (10.0.4.0/24)
    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r3"], nodeif="eth-r5-1")
    switch.add_link(tgen.gears["r5"], nodeif="eth-r3-1")
    # Configured only by the LAN reciprocity test.
    switch.add_link(tgen.gears["r4"], nodeif="eth-lan")

    # r3/eth-r5-2 <-> r5/eth-r3-2  (10.0.5.0/24)
    switch = tgen.add_switch("s5")
    switch.add_link(tgen.gears["r3"], nodeif="eth-r5-2")
    switch.add_link(tgen.gears["r5"], nodeif="eth-r3-2")

    # r4/eth-r5 <-> r5/eth-r4  (10.0.6.0/24)
    switch = tgen.add_switch("s6")
    switch.add_link(tgen.gears["r4"], nodeif="eth-r5")
    switch.add_link(tgen.gears["r5"], nodeif="eth-r4")

    # r1/eth-rr <-> rr/eth-r1  (BGP only, 10.0.0.0/24)
    switch = tgen.add_switch("s7")
    switch.add_link(tgen.gears["r1"], nodeif="eth-rr")
    switch.add_link(tgen.gears["rr"], nodeif="eth-r1")

    # Add dummy sr0 interface on each SRv6 router for uN SID installation
    for idx, rname in enumerate(["r1", "r2", "r3", "r4", "r5"], start=1):
        create_interface_in_kernel(
            tgen,
            rname,
            "sr0",
            "fcbb:bbbb:{}::1".format(idx),
            netmask="128",
            create=True,
        )


def setup_module(mod):
    """Build the topology, load FRR configs, and start all routers."""
    result = required_linux_kernel_version("4.10")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module(mod):
    """Stop all routers and tear down the topology."""
    get_topogen().stop_topology()


# ---------------------------------------------------------------------------
# Test functions
# ---------------------------------------------------------------------------


def test_isis_convergence():
    """All IS-IS L2 adjacencies converge on every router."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking IS-IS convergence on r1/r2/r3/r4/r5")

    for rname in ["r1", "r2", "r3", "r4", "r5"]:
        router = tgen.gears[rname]
        expected = json.loads(
            open(os.path.join(CWD, "{}/isis_adj.json".format(rname))).read()
        )
        test_func = functools.partial(
            topotest.router_json_cmp, router, "show isis neighbor json", expected
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, '"{}" IS-IS adj not established: {}'.format(
            rname, result
        )


def test_isis_srv6_enable():
    """Enable SRv6 on r5 once its IS-IS adjacencies are up."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Enabling SRv6 in IS-IS on r5")

    tgen.gears["r5"].vtysh_cmd(
        """
        configure terminal
         router isis 1
          segment-routing srv6
           locator MAIN
           node-msd
            max-segs-left 3
            max-end-pop 3
            max-h-encaps 2
            max-end-d 5
        """
    )


def test_bgp_convergence():
    """The BGP Link-State session between r1 and rr reaches Established."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS session: r1 <-> rr")

    for rname, reffile in [
        ("r1", "r1/bgp_neighbor.json"),
        ("rr", "rr/bgp_neighbor.json"),
    ]:
        router = tgen.gears[rname]
        expected = json.loads(open(os.path.join(CWD, reffile)).read())
        test_func = functools.partial(
            topotest.router_json_cmp, router, "show bgp neighbor json", expected
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, '"{}" BGP session not established: {}'.format(
            rname, result
        )


def test_bgp_ls_capability():
    """Both r1 and rr advertise and receive the BGP Link-State AFI/SAFI capability."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP-LS capability negotiation on r1 and rr")

    for rname, reffile in [
        ("r1", "r1/bgp_capability.json"),
        ("rr", "rr/bgp_capability.json"),
    ]:
        router = tgen.gears[rname]
        expected = json.loads(open(os.path.join(CWD, reffile)).read())
        test_func = functools.partial(
            topotest.router_json_cmp, router, "show bgp neighbor json", expected
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, '"{}" BGP-LS capability not negotiated: {}'.format(
            rname, result
        )


def _check_all_nlris(router, router_name):
    """Assert that *router* holds the expected SRv6-related BGP-LS NLRIs."""
    expected = json.loads(open(os.path.join(CWD, "bgp_ls_nlri_srv6.json")).read())
    _normalize_dynamic_srv6_sid_fields(expected)

    def _cmp_nlri_json():
        output = router.vtysh_cmd("show bgp link-state link-state json", isjson=True)
        _normalize_dynamic_srv6_sid_fields(output)
        return topotest.json_cmp(output, expected)

    test_func = _cmp_nlri_json
    _, result = topotest.run_and_expect(test_func, None, count=120, wait=2)
    assert result is None, "{}: BGP-LS NLRI/attribute mismatch: {}".format(
        router_name, result
    )


def test_bgp_ls_producer():
    """r1 originates the expected SRv6-related BGP-LS NLRIs and attributes."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    logger.info("Checking all BGP-LS NLRIs + SRv6 attributes on producer r1")
    _check_all_nlris(tgen.gears["r1"], "r1")


def test_bgp_ls_consumer():
    """rr receives the expected SRv6-related BGP-LS NLRIs and attributes."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    logger.info("Checking all BGP-LS NLRIs + SRv6 attributes on consumer rr")
    _check_all_nlris(tgen.gears["rr"], "rr")


def test_bgp_ls_link_local_address_update():
    """An updated local IPv6 address replaces both directional link NLRIs."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]
    old_links = (
        "[E][L2][I0x0][N[s0000.0000.0003.00]][R[s0000.0000.0005.00]]"
        "[L[ifc00:4::3][nfc00:4::5][t0x0002]]",
        "[E][L2][I0x0][N[s0000.0000.0005.00]][R[s0000.0000.0003.00]]"
        "[L[ifc00:4::5][nfc00:4::3][t0x0002]]",
    )
    new_links = (
        "[E][L2][I0x0][N[s0000.0000.0003.00]][R[s0000.0000.0005.00]]"
        "[L[ifc00:4::33][nfc00:4::5][t0x0002]]",
        "[E][L2][I0x0][N[s0000.0000.0005.00]][R[s0000.0000.0003.00]]"
        "[L[ifc00:4::5][nfc00:4::33][t0x0002]]",
    )

    def _check_links(routers, expected_present, expected_absent):
        for router in routers:
            routes = router.vtysh_cmd(
                "show bgp link-state link-state json", isjson=True
            ).get("routes", {})
            missing = [key for key in expected_present if key not in routes]
            stale = [key for key in expected_absent if key in routes]
            if missing or stale:
                return "{}: missing={}, stale={}".format(router.name, missing, stale)
        return None

    _, result = topotest.run_and_expect(
        functools.partial(_check_links, (r1, tgen.gears["rr"]), old_links, ()),
        None,
        count=60,
        wait=1,
    )
    assert result is None, "Initial BGP-LS links missing: {}".format(result)

    try:
        r3.vtysh_cmd(
            "configure terminal\ninterface eth-r5-1\n"
            "no ipv6 address fc00:4::3/64\n"
            "ipv6 address fc00:4::33/64"
        )
        tgen.gears["r5"].vtysh_cmd("clear isis neighbor 0000.0000.0003")

        _, result = topotest.run_and_expect(
            functools.partial(
                _check_links, (r1, tgen.gears["rr"]), new_links, old_links
            ),
            None,
            count=60,
            wait=1,
        )
        assert (
            result is None
        ), "BGP-LS links not updated after local address change: {}".format(result)
    finally:
        r3.vtysh_cmd(
            "configure terminal\ninterface eth-r5-1\n"
            "no ipv6 address fc00:4::33/64\n"
            "ipv6 address fc00:4::3/64"
        )
        tgen.gears["r5"].vtysh_cmd("clear isis neighbor 0000.0000.0003")
        _, result = topotest.run_and_expect(
            functools.partial(
                _check_links, (r1, tgen.gears["rr"]), old_links, new_links
            ),
            None,
            count=60,
            wait=1,
        )
        assert result is None, "BGP-LS links not restored: {}".format(result)


def test_bgp_ls_link_remote_node_update():
    """A changed endpoint replaces every incoming and outgoing Link NLRI."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r5 = tgen.gears["r5"]
    routers = (tgen.gears["r1"], tgen.gears["rr"])
    # Check both directions on all three links attached to the replaced node.
    with open(os.path.join(CWD, "bgp_ls_nlri_srv6.json")) as reference:
        routes = json.load(reference)["routes"]
    old_links = tuple(
        key for key in routes if key.startswith("[E]") and "[s0000.0000.0005.00]" in key
    )
    assert len(old_links) == 6
    new_links = tuple(
        key.replace("s0000.0000.0005.00", "s0000.0000.0055.00") for key in old_links
    )

    def _check_links(expected_present, expected_absent):
        for router in routers:
            routes = router.vtysh_cmd(
                "show bgp link-state link-state json", isjson=True
            ).get("routes", {})
            missing = [key for key in expected_present if key not in routes]
            stale = [key for key in expected_absent if key in routes]
            if missing or stale:
                return "{}: missing={}, stale={}".format(router.name, missing, stale)
        return None

    def _check_isis_adjacencies():
        for router_name in ("r3", "r5"):
            router = tgen.gears[router_name]
            expected = json.loads(
                open(os.path.join(CWD, "{}/isis_adj.json".format(router_name))).read()
            )
            result = topotest.router_json_cmp(
                router, "show isis neighbor json", expected
            )
            if result is not None:
                return "{}: {}".format(router_name, result)
        return None

    _, result = topotest.run_and_expect(
        functools.partial(_check_links, old_links, ()), None, count=60, wait=1
    )
    assert result is None, "Initial BGP-LS links missing: {}".format(result)

    try:
        r5.vtysh_cmd(
            "configure terminal\nrouter isis 1\n"
            "no net 49.0000.0000.0000.0005.00\n"
            "net 49.0000.0000.0000.0055.00"
        )
        r5.vtysh_cmd("clear isis neighbor 0000.0000.0003")
        _, result = topotest.run_and_expect(
            _check_isis_adjacencies, None, count=60, wait=1
        )
        assert result is None, "IS-IS adjacencies did not recover: {}".format(result)

        _, result = topotest.run_and_expect(
            functools.partial(_check_links, new_links, old_links),
            None,
            count=60,
            wait=1,
        )
        assert (
            result is None
        ), "BGP-LS links not updated after remote node change: {}".format(result)
    finally:
        r5.vtysh_cmd(
            "configure terminal\nrouter isis 1\n"
            "no net 49.0000.0000.0000.0055.00\n"
            "net 49.0000.0000.0000.0005.00"
        )
        r5.vtysh_cmd("clear isis neighbor 0000.0000.0003")
        _, result = topotest.run_and_expect(
            _check_isis_adjacencies, None, count=60, wait=1
        )
        assert result is None, "IS-IS adjacencies not restored: {}".format(result)
        _, result = topotest.run_and_expect(
            functools.partial(_check_links, old_links, new_links),
            None,
            count=60,
            wait=1,
        )
        assert result is None, "BGP-LS links not restored: {}".format(result)


def test_bgp_ls_remote_as_update():
    """Changing only Remote AS replaces the Link NLRI on both BGP speakers."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]
    routers = (tgen.gears["r1"], tgen.gears["rr"])
    key = (
        "[E][L2][I0x0][N[s0000.0000.0003.00]][R[s0000.0000.0005.00]]"
        "[L[ifc00:4::3][nfc00:4::5][t0x0002]]"
    )
    route_counts = {}
    for router in routers:
        _check_all_nlris(router, router.name)
        route_counts[router.name] = router.vtysh_cmd(
            "show bgp link-state link-state json", isjson=True
        )["numRoutes"]

    def check_remote_as(asn):
        for router in routers:
            expected = {
                "numRoutes": route_counts[router.name],
                "routes": {key: [{"nlri": {"linkDescriptors": {"remoteAs": asn}}}]},
            }
            result = topotest.router_json_cmp(
                router, "show bgp link-state link-state json", expected
            )
            if result is not None:
                return "{}: {}".format(router.name, result)
        return None

    try:
        for asn in (65001, 65002):
            r3.vtysh_cmd(
                "configure terminal\ninterface eth-r5-1\nlink-params\n"
                "neighbor 10.0.4.5 as {}".format(asn)
            )
            _, result = topotest.run_and_expect(
                functools.partial(check_remote_as, asn), None, count=60, wait=1
            )
            assert result is None, "Remote AS {} not applied: {}".format(asn, result)
    finally:
        r3.vtysh_cmd("configure terminal\ninterface eth-r5-1\nlink-params\nno neighbor")
        _, result = topotest.run_and_expect(
            functools.partial(check_remote_as, None), None, count=60, wait=1
        )
        assert result is None, "Remote AS not removed: {}".format(result)


def test_bgp_ls_lan_reciprocity():
    """LAN endpoint changes must preserve ownership and withdraw old keys."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3, r4, r5 = (tgen.gears[name] for name in ("r3", "r4", "r5"))
    routers = (tgen.gears["r1"], tgen.gears["rr"])

    owners = {"fc00:4::{}".format(n): "0000.0000.000{}.00".format(n) for n in (3, 4, 5)}
    lan = ipaddress.ip_network("fc00:4::/64")

    def check_adjacencies():
        for router, interface, peers in (
            (r3, "eth-r5-1", ("r4", "r5")),
            (r4, "eth-lan", ("r3", "r5")),
            (r5, "eth-r3-1", ("r3", "r4")),
        ):
            circuits = [
                {"adj": peer, "interface": interface, "state": "Up"} for peer in peers
            ]
            expected = {"areas": [{"circuits": circuits}]}
            result = topotest.router_json_cmp(
                router, "show isis neighbor json", expected
            )
            if result is not None:
                return "{}: {}".format(router.name, result)
        return None

    def check_advertised_neighbors():
        for local, remote in ((3, 5), (4, 5), (5, 3)):
            reach = {
                "localIfaceIpv6": "fc00:4::{}".format(local),
                "remoteIfaceIpv6": "fc00:4::{}".format(remote),
            }
            expected = {"areas": [{"levels": [{"lsps": [{"extReach": [reach]}]}]}]}
            result = topotest.router_json_cmp(
                tgen.gears["r1"],
                "show isis database detail r{}.00-00 json".format(local),
                expected,
            )
            if result is not None:
                return "r{} advertisement: {}".format(local, result)
        return None

    def check_links(metric):
        for router in routers:
            routes = router.vtysh_cmd(
                "show bgp link-state link-state json", isjson=True
            ).get("routes", {})
            r4_links = 0
            lan_sources = set()
            for key, paths in routes.items():
                if not key.startswith("[E]"):
                    continue
                for path in paths:
                    nlri = path.get("nlri", {})
                    desc = nlri.get("linkDescriptors", {})
                    local = desc.get("ipv6InterfaceAddress")
                    if local is None or ipaddress.ip_address(local) not in lan:
                        continue
                    lan_sources.add(local)
                    neighbor = desc.get("ipv6NeighborAddress")
                    source = nlri.get("localNodeDescriptors", {}).get("igpRouterId")
                    remote = nlri.get("remoteNodeDescriptors", {}).get("igpRouterId")
                    if source != owners.get(local):
                        return "{}: {} has obsolete local node {}".format(
                            router.name, key, source
                        )
                    if neighbor not in owners or remote != owners[neighbor]:
                        return "{}: {} names {}, which does not own {}".format(
                            router.name, key, remote, neighbor
                        )
                    if local == "fc00:4::4":
                        r4_links += 1
                        if path.get("linkStateAttrs", {}).get("igpMetric") != metric:
                            return "{}: r4 LAN metric not yet {}".format(
                                router.name, metric
                            )
            if not r4_links:
                return "{}: no LAN link from r4".format(router.name)
            if lan_sources != set(owners):
                return "{}: missing LAN sources {}".format(
                    router.name, set(owners) - lan_sources
                )
        return None

    try:
        for router, interface, priority in (
            (r3, "eth-r5-1", 127),
            (r5, "eth-r3-1", 64),
        ):
            router.vtysh_cmd(
                "configure terminal\ninterface {}\n"
                "no isis network point-to-point\nisis priority {}".format(
                    interface, priority
                )
            )
        r4.vtysh_cmd(
            "configure terminal\ninterface eth-lan\n"
            "ip address 10.0.4.4/24\nipv6 address fc00:4::4/64\n"
            "ip router isis 1\nipv6 router isis 1\n"
            "isis circuit-type level-2-only\nisis priority 0\n"
            "isis hello-interval 1\nisis hello-multiplier 3\n"
            "isis metric 31\nlink-params\nexit-link-params"
        )
        _, result = topotest.run_and_expect(check_adjacencies, None, count=60, wait=1)
        assert result is None, "LAN adjacencies not established: {}".format(result)
        # Establish r4->r5 and r5->r3, then refresh r3's original neighbor.
        for router, neighbor in ((r4, 5), (r5, 3), (r3, 5)):
            router.vtysh_cmd("clear isis neighbor 0000.0000.000{}".format(neighbor))
            _, result = topotest.run_and_expect(
                check_adjacencies, None, count=60, wait=1
            )
            assert result is None, "LAN adjacency did not recover: {}".format(result)
        _, result = topotest.run_and_expect(
            check_advertised_neighbors, None, count=60, wait=1
        )
        assert result is None, "Nonreciprocal LAN advertisements missing: {}".format(
            result
        )
        for metric in (32, 33):
            r4.vtysh_cmd(
                "configure terminal\ninterface eth-lan\nisis metric {}".format(metric)
            )
            _, result = topotest.run_and_expect(
                functools.partial(check_links, metric), None, count=60, wait=1
            )
            assert result is None, "LAN reverse endpoint changed: {}".format(result)

        r5.vtysh_cmd(
            "configure terminal\nrouter isis 1\n"
            "no net 49.0000.0000.0000.0005.00\n"
            "net 49.0000.0000.0000.0055.00"
        )
        owners["fc00:4::5"] = "0000.0000.0055.00"
        _, result = topotest.run_and_expect(check_adjacencies, None, count=60, wait=1)
        assert result is None, "LAN adjacencies did not recover: {}".format(result)
        for router, neighbor in ((r4, "0055"), (r5, "0003"), (r3, "0055")):
            router.vtysh_cmd("clear isis neighbor 0000.0000.{}".format(neighbor))
            _, result = topotest.run_and_expect(
                check_adjacencies, None, count=60, wait=1
            )
            assert result is None, "LAN adjacency did not recover: {}".format(result)
        _, result = topotest.run_and_expect(
            check_advertised_neighbors, None, count=60, wait=1
        )
        assert result is None, "LAN advertisements did not recover: {}".format(result)
        _, result = topotest.run_and_expect(
            functools.partial(check_links, 33), None, count=60, wait=1
        )
        assert result is None, "LAN endpoint keys not replaced: {}".format(result)
    finally:
        r5.vtysh_cmd(
            "configure terminal\nrouter isis 1\n"
            "no net 49.0000.0000.0000.0055.00\n"
            "net 49.0000.0000.0000.0005.00"
        )
        r4.vtysh_cmd(
            "configure terminal\ninterface eth-lan\n"
            "no ip router isis 1\nno ipv6 router isis 1\n"
            "no ip address 10.0.4.4/24\nno ipv6 address fc00:4::4/64\n"
            "no isis circuit-type\nno isis priority\nno isis hello-interval\n"
            "no isis hello-multiplier\nno isis metric\nno link-params"
        )
        for router, interface in ((r3, "eth-r5-1"), (r5, "eth-r3-1")):
            router.vtysh_cmd(
                "configure terminal\ninterface {}\n"
                "isis network point-to-point\nno isis priority".format(interface)
            )
        for router, neighbor in ((r3, 5), (r5, 3)):
            router.vtysh_cmd("clear isis neighbor 0000.0000.000{}".format(neighbor))
        for router in routers:
            _check_all_nlris(router, router.name)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
