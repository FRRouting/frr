#!/usr/bin/env python
# SPDX-License-Identifier: ISC
# Copyright (c) 2026 NVIDIA Corporation

"""Reproduce retained staticd state after deleting VRFs with static routes."""

import copy
import json
import os
import re

import pytest

from lib import topotest
from lib.topogen import Topogen, TopoRouter

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]
CWD = os.path.dirname(os.path.realpath(__file__))
VRF_ROUTE = "ipv6 route fd0d:5907:11::1/128 blackhole"
MEMORY_TYPES = (
    "Northbound Config Entry",
    "Route table",
    "Static Route Table Info",
)


@pytest.fixture
def router(request):
    tgen = Topogen({None: "r1"}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        [
            (TopoRouter.RD_ZEBRA, None),
            (TopoRouter.RD_STATIC, None),
            (TopoRouter.RD_MGMTD, None),
        ],
    )
    tgen.start_router()
    try:
        if tgen.routers_have_failure():
            pytest.skip(tgen.errors)
        yield r1
    finally:
        tgen.stop_topology()


def configure(router, commands):
    output = router.vtysh_cmd("configure terminal\n" + commands + "\nend")
    # Re-entering an existing VRF can emit an informational no-change note.
    output = output.replace("% Configuration applied with notes:", "")
    assert "%" not in output, output


def protocol_entries(router):
    # Include defaults so non-presence scaffolding has a stable representation.
    data = json.loads(
        router.vtysh_cmd(
            "show mgmt get-data /frr-routing:routing datastore running "
            "only-config with-defaults all json"
        )
    )
    protocols = data.get("frr-routing:routing", {}).get("control-plane-protocols", {})
    return {
        entry["vrf"]: entry
        for entry in protocols.get("control-plane-protocol", [])
        if entry["type"] == "frr-staticd:staticd"
    }


def memory_counts(router):
    output = router.vtysh_cmd("show memory staticd")
    counts = []
    for name in MEMORY_TYPES:
        match = re.search(r"^\s*" + re.escape(name) + r"\s*:\s*(\d+)\b", output, re.M)
        assert match, output
        counts.append(int(match.group(1)))
    return counts


def expect_clean(router, entries, counts):
    def check():
        current = protocol_entries(router)
        current_counts = memory_counts(router)
        if current != entries or current_counts != counts:
            return (
                f"staticd VRFs: {sorted(current)} != {sorted(entries)}; "
                f"allocations {MEMORY_TYPES}: {current_counts} != {counts}"
            )
        return None

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def expect_entries(router, entries):
    def check():
        return topotest.json_cmp(protocol_entries(router), entries, exact=True)

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def expect_route(router, prefix, vrf=None):
    def check():
        family = "ipv6" if ":" in prefix else "ip"
        vrf_arg = f" vrf {vrf}" if vrf else ""
        routes = json.loads(
            router.vtysh_cmd(f"show {family} route{vrf_arg} {prefix} json")
        )
        return topotest.json_cmp(
            routes, {prefix: [{"protocol": "static", "installed": True}]}
        )

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def test_static_vrf_delete_cleanup(router):
    """Preserve siblings while deleting routes, then free empty VRF state."""
    expect_route(router, "198.51.100.254/32")
    baseline = protocol_entries(router)
    counts = memory_counts(router)

    for number, name in enumerate(("T1", "T2", "T3"), 101):
        router.net.add_l3vrf(name, number)
        prefix = "fd0d:5907:11::1/128"
        sibling_prefix = "fd0d:5907:11::2/128"
        sibling_route = f"ipv6 route {sibling_prefix} blackhole"
        # A floating, unresolved path shares route-list with the installed
        # blackhole path; the other prefix shares the protocol entry.
        extra_path = f"ipv6 route {prefix} 2001:db8::1 10"
        configure(
            router,
            f"vrf {name}\n {VRF_ROUTE}\n {extra_path}\n {sibling_route}\nexit-vrf",
        )
        entries = protocol_entries(router)
        routes = entries[name]["frr-staticd:staticd"]["route-list"]
        route = next(route for route in routes if route["prefix"] == prefix)
        assert len(route["path-list"]) == 2, route
        expect_route(router, prefix, name)
        expect_route(router, sibling_prefix, name)

        # Removing one path must retain the other path and both routes.
        expected = copy.deepcopy(entries)
        expected_routes = expected[name]["frr-staticd:staticd"]["route-list"]
        expected_route = next(r for r in expected_routes if r["prefix"] == prefix)
        expected_route["path-list"] = [
            path
            for path in expected_route["path-list"]
            if path["gateway"] != "2001:db8::1"
        ]
        assert len(expected_route["path-list"]) == 1, expected_route
        configure(router, f"vrf {name}\n no {extra_path}\nexit-vrf")
        expect_entries(router, expected)
        expect_route(router, prefix, name)
        expect_route(router, sibling_prefix, name)

        # Removing the last path of one prefix must retain the other prefix.
        expected_routes.remove(expected_route)
        configure(router, f"vrf {name}\n no {VRF_ROUTE}\nexit-vrf")
        expect_entries(router, expected)
        expect_route(router, sibling_prefix, name)

        configure(
            router,
            f"vrf {name}\n no {sibling_route}\nexit-vrf\nno vrf {name}",
        )
        router.net.del_iface(name)
        expect_clean(router, baseline, counts)

    # SRv6 SIDs belong to the default protocol entry. Remove its last route
    # and verify the entire SID subtree survives unchanged.
    configure(
        router,
        "segment-routing\n srv6\n  static-sids\n"
        "   sid fcbb:bbbb:1::/48 locator MAIN behavior uN",
    )
    expected = protocol_entries(router)
    staticd = expected["default"]["frr-staticd:staticd"]
    sids = staticd["segment-routing"]["srv6"]["static-sids"]["sid"]
    assert any(sid["sid"] == "fcbb:bbbb:1::/48" for sid in sids), sids
    del staticd["route-list"]
    configure(router, "no ip route 198.51.100.254/32 blackhole")
    expect_entries(router, expected)

    configure(router, "ip route 198.51.100.254/32 blackhole")
    configure(
        router,
        "segment-routing\n srv6\n  static-sids\n no sid fcbb:bbbb:1::/48",
    )
    expect_route(router, "198.51.100.254/32")
    expect_clean(router, baseline, counts)
