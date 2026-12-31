#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Srinivasan Koona Lokabiraman <srinivasan@nexthop.ai>
#

"""
Test cumulative link-bandwidth with disable-link-bw-encoding-ieee on eBGP.

Same topology as bgp_link_bandwidth_cumulative, but r1 exports raw 32-bit LB
encoding to r4. Cumulative bandwidth exceeds UINT32_MAX and must be capped at
0xFFFFFFFF instead of silently truncating the lower 32 bits.

The same must hold when the link-bandwidth toward r4 is set by an outbound
route-map on r1 (set extcommunity bandwidth cumulative / <value>):
  - 10.10.10.11/32: cumulative of 30G + 100G, capped at 0xFFFFFFFF
  - 10.10.10.12/32: cumulative of 10G + 10G, below UINT32_MAX, sent as is
  - 10.10.10.13/32: fixed 100G value, capped at 0xFFFFFFFF
r4 also has disable-link-bw-encoding-ieee, so it decodes the raw value.
"""

import os
import re
import sys
import json
import struct
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

PREFIX = "10.10.10.10/32"
R4_NEIGHBOR = "192.168.14.4"

BW_MBPS_FROM_R2 = 30000
BW_MBPS_FROM_R3 = 100000

_LB_BYTES_RE = re.compile(r"LB:\d+:(\d+)")


def mbps_to_bytes_per_sec(mbps):
    return (mbps * 1_000_000) // 8


def ieee_float_bytes(bytes_per_sec):
    """Value after the IEEE float32 round-trip between r2/r3 and r1."""
    return int(struct.unpack("f", struct.pack("f", float(bytes_per_sec)))[0])


def lb_bytes_from_string(lb_string):
    match = _LB_BYTES_RE.search(lb_string or "")
    return int(match.group(1)) if match else None


BPS_FROM_R2 = mbps_to_bytes_per_sec(BW_MBPS_FROM_R2)
BPS_FROM_R3 = mbps_to_bytes_per_sec(BW_MBPS_FROM_R3)
LB_BYTES_CUMULATIVE_RAW_SUM = BPS_FROM_R2 + BPS_FROM_R3
LB_BYTES_CUMULATIVE_RAW_CLAMP = 0xFFFFFFFF
LB_BYTES_CUMULATIVE_RAW_TRUNCATED = LB_BYTES_CUMULATIVE_RAW_SUM & 0xFFFFFFFF

# Prefixes where r1's outbound route-map toward r4 sets the link-bandwidth.
# Values are what r1 advertises and r4 decodes (raw 32-bit, bytes/s).
RMAP_EXPECTED = {
    # 30G + 100G, IEEE-encoded by r2/r3: above UINT32_MAX, capped
    "10.10.10.11/32": 0xFFFFFFFF,
    # 10G + 10G: below UINT32_MAX, unchanged
    "10.10.10.12/32": 2 * ieee_float_bytes(mbps_to_bytes_per_sec(10000)),
    # set extcommunity bandwidth 100000: above UINT32_MAX, capped
    "10.10.10.13/32": 0xFFFFFFFF,
}


def setup_module(mod):
    topodef = {
        "s1": ("r1", "r2"),
        "s2": ("r1", "r3"),
        "s3": ("r1", "r4"),
    }
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _paths_for_prefix(output, prefix, key="routes"):
    entry = output.get(key, {}).get(prefix)
    if isinstance(entry, list):
        return entry
    if isinstance(entry, dict):
        return entry.get("paths", [])
    return []


def _any_path_lb_bytes_match(output, routes_key, expected_bytes):
    for path in _paths_for_prefix(output, PREFIX, key=routes_key):
        ec = path.get("extendedCommunity")
        if ec and lb_bytes_from_string(ec.get("string")) == expected_bytes:
            return True
    return False


def test_bgp_link_bandwidth_cumulative_disable_ieee():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    dut = tgen.gears["r1"]

    def _check_dut_advertised_raw_cumulative():
        output = json.loads(
            dut.vtysh_cmd(
                "show bgp ipv4 unicast neighbor %s advertised-routes detail json"
                % R4_NEIGHBOR
            )
        )
        if not _any_path_lb_bytes_match(
            output, "advertisedRoutes", LB_BYTES_CUMULATIVE_RAW_CLAMP
        ):
            paths = _paths_for_prefix(output, PREFIX, key="advertisedRoutes")
            got = [
                lb_bytes_from_string(p.get("extendedCommunity", {}).get("string"))
                for p in paths
            ]
            return (
                "r1 advertised raw cumulative LB bytes %u (not truncated %u), "
                "paths=%d got %s"
                % (
                    LB_BYTES_CUMULATIVE_RAW_CLAMP,
                    LB_BYTES_CUMULATIVE_RAW_TRUNCATED,
                    len(paths),
                    got,
                )
            )
        return None

    test_func = functools.partial(_check_dut_advertised_raw_cumulative)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, (
        "DUT should cap cumulative LB at %u for disable-link-bw-encoding-ieee"
        % LB_BYTES_CUMULATIVE_RAW_CLAMP
    )


def _lb_bytes_for(output, prefix, routes_key=None):
    if routes_key:
        paths = _paths_for_prefix(output, prefix, key=routes_key)
    else:
        paths = output.get("paths", [])
    return [
        lb_bytes_from_string((p.get("extendedCommunity") or {}).get("string"))
        for p in paths
    ]


def test_bgp_link_bandwidth_routemap_disable_ieee():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    dut = tgen.gears["r1"]
    ebgp = tgen.gears["r4"]

    def _check_dut_advertised():
        output = json.loads(
            dut.vtysh_cmd(
                "show bgp ipv4 unicast neighbor %s advertised-routes detail json"
                % R4_NEIGHBOR
            )
        )
        errors = []
        for prefix, expected in RMAP_EXPECTED.items():
            got = _lb_bytes_for(output, prefix, "advertisedRoutes")
            if not got or any(lb != expected for lb in got):
                errors.append("%s: expected %u, got %s" % (prefix, expected, got))
        return errors or None

    _, result = topotest.run_and_expect(_check_dut_advertised, None, count=30, wait=1)
    assert result is None, "r1 advertised wrong route-map LB to r4: %s" % result

    def _check_ebgp_received():
        errors = []
        for prefix, expected in RMAP_EXPECTED.items():
            output = json.loads(
                ebgp.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix)
            )
            got = _lb_bytes_for(output, prefix)
            if not got or any(lb != expected for lb in got):
                errors.append("%s: expected %u, got %s" % (prefix, expected, got))
        return errors or None

    _, result = topotest.run_and_expect(_check_ebgp_received, None, count=30, wait=1)
    assert result is None, "r4 received wrong route-map LB: %s" % result


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
