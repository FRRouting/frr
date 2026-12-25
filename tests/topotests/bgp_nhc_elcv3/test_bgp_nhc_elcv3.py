#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Serge Krier <serge.krier@gmail.com>

"""
Entropy Label Characteristic (ELCv3) of the BGP NHC attribute. All sessions are
ipv4 labeled-unicast, except r2 - r6. r2, r3 and r5 also have ipv4 vpn.

    r1 (AS 65001) --- r2 (AS 65002) --- r3 (RR) --- r5
    r4 (AS 65004) ---/  |   \\
                        |    r6 (AS 65006, ipv4 unicast)
                 peer1 (AS 65007, ExaBGP)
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
from lib.bgp import verify_bgp_convergence_from_running_config
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

ANYCAST = "10.0.0.1/32"
R1_ONLY = "10.0.0.11/32"
R2_LOCAL = "10.0.0.2/32"
R2_VRF = "10.0.0.22/32"
R2_STATIC_VPN = "10.0.0.23/32"
R2_AGGREGATE = "10.0.0.0/27"
R6_ONLY = "10.0.0.66/32"
REPEATED = "10.0.0.71/32"
FIRST_MALFORMED = "10.0.0.72/32"


def build_topo(tgen):
    tgen.add_topology_from_dict(
        {
            "s1": ("r1", "r2"),
            "s2": ("r2", "r4"),
            "s3": ("r2", "r3"),
            "s4": ("r2", "r6"),
            "s5": ("r3", "r5"),
        }
    )

    peer1 = tgen.add_exabgp_peer("peer1", "10.255.27.7/24", "via 10.255.27.2")
    s6 = tgen.add_switch("s6")
    s6.add_link(tgen.gears["r2"])
    s6.add_link(peer1)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r2 = tgen.gears["r2"]
    r2.run("ip link add red type vrf table 1001")
    r2.run("ip link set red up")
    r2.run("ip addr add {} dev red".format(R2_VRF))

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()

    tgen.gears["peer1"].start(
        os.path.join(CWD, "peer1"), os.path.join(CWD, "exabgp.env")
    )


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _configure(router, asn, line):
    router.vtysh_cmd(
        "configure terminal\nrouter bgp {}\n{}\n".format(asn, line), isjson=False
    )


def _elcv3(router, prefix, safi="labeled-unicast"):
    """ELCv3 of each path of a prefix, None if the prefix is not there."""
    output = json.loads(
        router.vtysh_cmd("show bgp ipv4 {} {} json".format(safi, prefix))
    )
    if safi == "vpn":
        output = next(iter(output.values()), {})
    if not output.get("paths"):
        return None
    return sorted(path.get("entropyLabelCapable", False) for path in output["paths"])


def _expect(checks):
    """Wait until each (router, prefix[, safi]) has the ELCv3 values given."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _check():
        failed = {}
        for where, expected in checks.items():
            found = _elcv3(tgen.gears[where[0]], *where[1:])
            if found != expected:
                failed[where] = found
        return failed or None

    _, result = topotest.run_and_expect(_check, None, count=130, wait=1)
    assert result is None, "ELCv3 expected {}, but found {}".format(checks, result)


def test_bgp_convergence():
    "All sessions come up"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = verify_bgp_convergence_from_running_config(tgen)
    assert result is True, "BGP is not converged: {}".format(result)


def test_elcv3_originated():
    "Only a capable router sends ELCv3 for its own labeled routes"
    _expect({("r2", ANYCAST): [True], ("r2", R1_ONLY): [True]})


def test_elcv3_repeated():
    "Only the first ELCv3 of an NHC counts, even if it is malformed"
    _expect({("r2", REPEATED): [True], ("r2", FIRST_MALFORMED): [False]})

    r2 = get_topogen().gears["r2"]

    # The text output has a line for each ELCv3
    output = r2.vtysh_cmd("show bgp ipv4 labeled-unicast {}".format(REPEATED))
    found = output.count("Entropy Label Capable")
    assert found == 1, "r2 kept {} ELCv3, expected 1:\n{}".format(found, output)

    # The rest of the NHC is kept
    output = json.loads(
        r2.vtysh_cmd("show bgp ipv4 labeled-unicast {} json".format(FIRST_MALFORMED))
    )
    found = output["paths"][0].get("bgpId")
    assert found == "10.255.0.7", "r2 has BGPID {}, expected 10.255.0.7".format(found)


def test_elcv3_nexthop_self_not_capable():
    "r2 is the next hop, but it is not known to be capable"
    _expect(
        {
            ("r3", R1_ONLY): [False],
            ("r3", R2_LOCAL): [False],
            ("r3", R2_VRF, "vpn"): [False],
            ("r5", R1_ONLY): [False],
        }
    )


def test_elcv3_nexthop_self_capable():
    "r2 becomes capable, r3 is not but keeps the next hop"
    _configure(get_topogen().gears["r2"], 65002, "bgp entropy-label-capable")
    _expect(
        {
            ("r3", ANYCAST): [True],
            ("r3", R1_ONLY): [True],
            ("r3", R2_LOCAL): [True],
            ("r5", ANYCAST): [True],
            ("r5", R1_ONLY): [True],
            ("r5", R2_LOCAL): [True],
        }
    )


def test_elcv3_vpn():
    "The same for a VPN route: r2 is its egress, and r3 keeps the next hop"
    _expect({("r3", R2_VRF, "vpn"): [True], ("r5", R2_VRF, "vpn"): [True]})


def test_elcv3_static_vpn():
    "The label of this route is configured, so its egress is not known"
    _expect({("r3", R2_STATIC_VPN, "vpn"): [False]})


def test_elcv3_aggregate():
    "Not sent with an aggregate, because all its routes would need to qualify"
    _expect({("r3", R2_AGGREGATE): [False], ("r5", R2_AGGREGATE): [False]})


def test_elcv3_not_sent_unlabeled():
    "The same routes are sent to r6 without label, so without ELCv3"
    checks = {("r6", prefix, "unicast"): [False] for prefix in (ANYCAST, R1_ONLY)}
    _expect(checks)

    # Also if r2 keeps the next hop, and the NHC with it
    tgen = get_topogen()
    r6 = tgen.gears["r6"]
    line = "address-family ipv4 unicast\n{}neighbor 10.255.26.6 attribute-unchanged next-hop"

    def _nexthop():
        output = json.loads(
            r6.vtysh_cmd("show bgp ipv4 unicast {} json".format(R1_ONLY))
        )
        return [path["nexthops"][0]["ip"] for path in output.get("paths", [])]

    for command, expected in (("", "10.255.12.1"), ("no ", "10.255.26.2")):
        _configure(tgen.gears["r2"], 65002, line.format(command))
        _, result = topotest.run_and_expect(_nexthop, [expected], count=60, wait=1)
        assert result == [expected], "r6 has next hop {}, expected {}".format(
            result, expected
        )

    # r6 would ignore it, so look at the log
    with open(os.path.join(tgen.logdir, "r6", "bgpd.log"), encoding="utf-8") as log:
        output = log.read()
    assert R1_ONLY in output, "No UPDATE in the log of r6"
    assert "with unlabeled routes, ignoring TLV" not in output, "r2 sent ELCv3 to r6"


def test_elcv3_learned_unlabeled():
    "The label of a route learned from r6 without label ends at r2"
    _configure(
        get_topogen().gears["r6"],
        65006,
        "address-family ipv4 unicast\nnetwork 10.0.0.66/32",
    )
    _expect(
        {("r2", R6_ONLY): [False], ("r3", R6_ONLY): [True], ("r5", R6_ONLY): [True]}
    )


def test_elcv3_multipath():
    "All the multipaths have to be capable if the next hop is set to r2"
    tgen = get_topogen()
    r4 = tgen.gears["r4"]

    _configure(r4, 65004, "address-family ipv4 unicast\nnetwork 10.0.0.1/32")
    _expect(
        {
            ("r2", ANYCAST): [False, True],
            ("r3", ANYCAST): [False],
            ("r5", ANYCAST): [False],
            ("r5", R1_ONLY): [True],
        }
    )

    _configure(r4, 65004, "bgp entropy-label-capable")
    _expect({("r2", ANYCAST): [True, True], ("r5", ANYCAST): [True]})

    # Not the best path, and still a multipath
    _configure(r4, 65004, "no bgp entropy-label-capable")
    _expect({("r2", ANYCAST): [False, True], ("r5", ANYCAST): [False]})

    output = json.loads(
        tgen.gears["r2"].vtysh_cmd(
            "show bgp ipv4 labeled-unicast {} json".format(ANYCAST)
        )
    )
    found = {
        path["peer"]["peerId"]: ("bestpath" in path, path.get("multipath", False))
        for path in output["paths"]
    }
    expected = {"10.255.12.1": (True, True), "10.255.24.4": (False, True)}
    assert found == expected, "r2 has (best, multipath) {}, expected {}".format(
        found, expected
    )

    _configure(r4, 65004, "bgp entropy-label-capable")
    _expect({("r2", ANYCAST): [True, True], ("r5", ANYCAST): [True]})


def test_nnhn_multipath():
    "r2 sends its two next hops as NNHN, and r3 keeps them with the next hop"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _check(router, prefix, expected):
        output = json.loads(
            router.vtysh_cmd("show bgp ipv4 labeled-unicast {} json".format(prefix))
        )
        found = [path.get("nextNextHopNodes") for path in output.get("paths", [])]
        return None if found == [expected] else found

    for name in ("r3", "r5"):
        for prefix, expected in (
            (ANYCAST, ["10.255.0.1", "10.255.0.4"]),
            (R1_ONLY, None),
        ):
            test_func = functools.partial(_check, tgen.gears[name], prefix, expected)
            _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
            assert result is None, "{} has NNHN {} for {}, expected {}".format(
                name, result, prefix, expected
            )


def test_elcv3_egress_not_capable():
    "r2 is a transit LSR for these routes: it can not replace the egress"
    _configure(get_topogen().gears["r1"], 65001, "no bgp entropy-label-capable")
    _expect(
        {
            ("r2", ANYCAST): [False, True],
            ("r2", R1_ONLY): [False],
            ("r3", ANYCAST): [False],
            ("r3", R1_ONLY): [False],
            ("r3", R2_LOCAL): [True],
            ("r5", R1_ONLY): [False],
        }
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
