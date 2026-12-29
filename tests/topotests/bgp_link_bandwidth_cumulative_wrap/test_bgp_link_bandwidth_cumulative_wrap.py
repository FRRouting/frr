#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Sakari Lukkari <slukkari@icloud.com>
#

"""
Test cumulative link-bandwidth re-advertisement when the sum is near 2^64.

Topology
--------

          r2  (iBGP, set extcommunity bandwidth 30000)
         /
   DUT r1 ────── r4  (eBGP, receives the cumulative LB)
         \\
          peer1  (iBGP ExaBGP, extended link-bandwidth near 2^64)

Prefix: 10.10.10.20/32 (originated on both r2 and peer1)

peer1 sends an extended link-bandwidth (IPv6 extended community) of
2^64 - B + 125 bytes/s, where B is the link-bandwidth r2 sends. Summed in
uint64_t without saturation the cumulative bandwidth wraps to 125 bytes/s.

Checks:
  - r1 has both paths as multipaths
  - r1 advertises to r4 the largest IEEE float below 2^64 (0x5f7fffff)
  - r4 receives the same value
  - r1 installs the nexthops with weights 255 (peer1) and 1 (r2)
"""

import os
import re
import sys
import json
import struct
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

PREFIX = "10.10.10.20/32"
R4_NEIGHBOR = "192.168.14.4"

# Must match r2/frr.conf: set extcommunity bandwidth <Mbps>
BW_MBPS_FROM_R2 = 30000

_LB_BYTES_RE = re.compile(r"LB:\d+:(\d+)")


def frr_lb_display_bytes(bytes_per_sec):
    """Integer shown in 'LB:AS:<bytes>' after an IEEE float32 round-trip."""
    return int(struct.unpack("f", struct.pack("f", float(bytes_per_sec)))[0])


def lb_bytes_from_string(lb_string):
    """Parse the bytes field from LB:AS:<bytes> (...)."""
    match = _LB_BYTES_RE.search(lb_string or "")
    return int(match.group(1)) if match else None


LB_BYTES_FROM_R2 = frr_lb_display_bytes(BW_MBPS_FROM_R2 * 1_000_000 // 8)
# Must match peer1/exabgp.cfg: 2^64 - LB_BYTES_FROM_R2 + 125, so that an
# unsaturated sum would wrap to 125.
LB_BYTES_FROM_PEER1 = 2**64 - LB_BYTES_FROM_R2 + 125
# Largest IEEE float below 2^64 (0x5f7fffff)
LB_BYTES_MAX = 18446742974197923840


def build_topo(tgen):
    for rname in ["r1", "r2", "r4"]:
        tgen.add_router(rname)

    tgen.add_switch("s1").add_link(tgen.gears["r1"])
    tgen.gears["s1"].add_link(tgen.gears["r2"])
    tgen.add_switch("s2").add_link(tgen.gears["r1"])
    tgen.gears["s2"].add_link(tgen.gears["r4"])

    peer1 = tgen.add_exabgp_peer(
        "peer1", ip="192.168.15.5/24", defaultRoute="via 192.168.15.1"
    )
    tgen.add_switch("s3").add_link(tgen.gears["r1"])
    tgen.gears["s3"].add_link(peer1)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()

    peer = tgen.gears["peer1"]
    peer.start(os.path.join(CWD, "peer1"), os.path.join(CWD, "exabgp.env"))


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_link_bandwidth_cumulative_wrap():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    dut = tgen.gears["r1"]
    ebgp = tgen.gears["r4"]

    def _check_dut_multipath():
        output = json.loads(dut.vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX))
        paths = output.get("paths", [])
        if len(paths) != 2:
            return "expected two paths, got %d" % len(paths)
        if not all(path.get("multipath") for path in paths):
            return "not all paths are multipaths"
        ec = paths[0].get("extendedIpv6Community") or paths[1].get(
            "extendedIpv6Community"
        )
        if not ec or str(LB_BYTES_FROM_PEER1) not in ec.get("string", ""):
            return "peer1 path missing extended LB %u, got %s" % (
                LB_BYTES_FROM_PEER1,
                ec,
            )
        return None

    _, result = topotest.run_and_expect(_check_dut_multipath, None, count=30, wait=1)
    assert result is None, "r1 should have two multipaths for %s: %s" % (
        PREFIX,
        result,
    )

    def _check_dut_advertised():
        output = json.loads(
            dut.vtysh_cmd(
                "show bgp ipv4 unicast neighbor %s advertised-routes detail json"
                % R4_NEIGHBOR
            )
        )
        entry = output.get("advertisedRoutes", {}).get(PREFIX, {})
        paths = entry.get("paths", []) if isinstance(entry, dict) else entry
        got = [
            lb_bytes_from_string(p.get("extendedCommunity", {}).get("string"))
            for p in paths
        ]
        if LB_BYTES_MAX not in got:
            return "got %s" % got
        return None

    _, result = topotest.run_and_expect(_check_dut_advertised, None, count=30, wait=1)
    assert result is None, "r1 should advertise LB bytes %u to r4: %s" % (
        LB_BYTES_MAX,
        result,
    )

    def _check_ebgp_received():
        output = json.loads(ebgp.vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX))
        paths = output.get("paths", [])
        if len(paths) != 1:
            return "expected one eBGP path, got %d" % len(paths)
        ec = paths[0].get("extendedCommunity")
        if not ec or lb_bytes_from_string(ec.get("string")) != LB_BYTES_MAX:
            return "got %s" % (ec.get("string") if ec else None)
        return None

    _, result = topotest.run_and_expect(_check_ebgp_received, None, count=30, wait=1)
    assert result is None, "r4 should receive LB bytes %u: %s" % (LB_BYTES_MAX, result)

    def _check_dut_weights():
        output = json.loads(dut.vtysh_cmd("show ip route %s json" % PREFIX))
        expected = {
            PREFIX: [
                {
                    "protocol": "bgp",
                    "selected": True,
                    "nexthops": [
                        {"ip": "192.168.12.2", "active": True, "weight": 1},
                        {"ip": "192.168.15.5", "active": True, "weight": 255},
                    ],
                }
            ]
        }
        return topotest.json_cmp(output, expected)

    _, result = topotest.run_and_expect(_check_dut_weights, None, count=30, wait=1)
    assert result is None, "r1 should install weights 1 (r2) and 255 (peer1)"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
