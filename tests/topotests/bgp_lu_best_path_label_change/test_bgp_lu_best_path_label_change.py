#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_lu_best_path_label_change.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026 by Subaru Fukuda
#

"""
test_bgp_lu_best_path_label_change.py: the labeled-unicast local label of a
prefix must follow the best path when the best path moves between a path that
carries a label and a path that carries none.

Topology:

          AS65003         AS65000         AS65002
    h1 ----- r3 ========== r1 ========== r2 ----- h2
  AS65100   ipv4 unicast   labeled-unicast   ipv4 unicast   AS65100

h1 and h2 both own 198.51.100.1/32. h1 announces it from the start, so r2
learns it over labeled-unicast from r1 and allocates a local label for it.
Then h2 announces it too, while the path via r1 stays. The shorter path from
h2 (ipv4 unicast, no label) becomes best on r2, so r2 must advertise the
implicit-null label for the prefix. Before the fix, r2 kept advertising the
label from the label pool, while zebra removed the LSP for it, so traffic
sent with that label was dropped. When the path from r1 is preferred again
while the path from h2 stays, r2 must go back to a label from the pool and
install the LSP for it. The same moves are then repeated with
"bgp labeled-unicast ipv4-explicit-null" on r2, where r2 must advertise
explicit-null for the unlabeled path and must not keep using explicit-null as
if it were a label from the pool when the labeled path is best again.
"""

import os
import sys
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

PREFIX = "198.51.100.1/32"
IPV4_EXPLICIT_NULL = 0
IPV6_EXPLICIT_NULL = 2
IMPLICIT_NULL = 3
NULL_LABELS = (IPV4_EXPLICIT_NULL, IPV6_EXPLICIT_NULL, IMPLICIT_NULL)


def build_topo(tgen):
    for rname in ["r1", "r2", "r3", "h1", "h2"]:
        tgen.add_router(rname)

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["h1"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["r1"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["h2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)

    if not tgen.hasmpls:
        pytest.skip("MPLS is not available, skipping")

    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _local_label(router):
    output = router.vtysh_cmd(
        "show bgp ipv4 labeled-unicast {} json".format(PREFIX), isjson=True
    )
    return output.get("localLabel")


def _check_best_path(router, nexthop, labeled):
    output = router.vtysh_cmd(
        "show bgp ipv4 labeled-unicast {} json".format(PREFIX), isjson=True
    )
    for path in output.get("paths", []):
        if not path.get("bestpath", {}).get("overall"):
            continue
        if path.get("nexthops", [{}])[0].get("ip") != nexthop:
            return "best path is not via {}".format(nexthop)
        if labeled != ("remoteLabels" in path):
            return "best path via {} labeled={}".format(nexthop, not labeled)
        return None
    return "no best path"


def _check_label_and_lsp(router, null_label=None):
    """
    With null_label set, the local label must be that null label. Otherwise it
    must be a label from the pool, with an LSP installed by zebra.
    """
    label = _local_label(router)
    if label is None:
        return "no local label"
    if null_label is not None:
        if label != null_label:
            return "local label is {}, expected {}".format(label, null_label)
        return None
    if label in NULL_LABELS:
        return "local label is {}, expected a label from the pool".format(label)
    lsp = router.vtysh_cmd("show mpls table {} json".format(label), isjson=True)
    if not lsp:
        return "local label {} has no LSP".format(label)
    if not lsp.get("installed"):
        return "LSP for local label {} is not installed".format(label)
    return None


def _set_r1_path_weight(router, weight):
    "Prefer the labeled path from r1 on r2, or stop preferring it."
    router.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          address-family ipv4 labeled-unicast
           {}neighbor 10.0.3.2 weight 100
        """.format(
            "" if weight else "no "
        )
    )


def _check_advertised_label(router, nexthop, expected):
    "The label r1 received from r2 for the prefix."
    output = router.vtysh_cmd(
        "show bgp ipv4 labeled-unicast {} json".format(PREFIX), isjson=True
    )
    for path in output.get("paths", []):
        if path.get("nexthops", [{}])[0].get("ip") != nexthop:
            continue
        labels = path.get("remoteLabels")
        if expected(labels):
            return None
        return "label from {} is {}".format(nexthop, labels)
    return "no path from {}".format(nexthop)


def test_bgp_converge():
    "r2 learns the prefix from r1 over labeled-unicast and allocates a label."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    test_func = functools.partial(_check_best_path, r2, "10.0.3.2", True)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2: {}".format(result)

    test_func = functools.partial(_check_label_and_lsp, r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2: {}".format(result)


def test_bgp_lu_best_path_to_unlabeled():
    "h2 announces the prefix: r2 must advertise implicit-null."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    tgen.gears["h2"].vtysh_cmd(
        """
        configure terminal
         router bgp 65100
          address-family ipv4 unicast
           network {}
        """.format(
            PREFIX
        )
    )

    test_func = functools.partial(_check_best_path, r2, "10.0.4.2", False)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2: {}".format(result)

    test_func = functools.partial(_check_label_and_lsp, r2, IMPLICIT_NULL)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2: {}".format(result)

    test_func = functools.partial(
        _check_advertised_label, r1, "10.0.3.1", lambda labels: labels == [3]
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1: {}".format(result)


def test_bgp_lu_best_path_to_labeled():
    "The path from r1 is preferred again: r2 must allocate a label and its LSP."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    # The path from h2 stays, so the best path moves from an unlabeled path
    # to a labeled one while both are present.
    _set_r1_path_weight(r2, True)

    test_func = functools.partial(_check_best_path, r2, "10.0.3.2", True)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2: {}".format(result)

    test_func = functools.partial(_check_label_and_lsp, r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2: {}".format(result)


def test_bgp_lu_explicit_null_best_path_to_unlabeled():
    "With ipv4-explicit-null, the unlabeled path is best: r2 must advertise 0."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r2.vtysh_cmd(
        """
        configure terminal
         router bgp 65002
          bgp labeled-unicast ipv4-explicit-null
        """
    )
    _set_r1_path_weight(r2, False)

    test_func = functools.partial(_check_best_path, r2, "10.0.4.2", False)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2: {}".format(result)

    test_func = functools.partial(_check_label_and_lsp, r2, IPV4_EXPLICIT_NULL)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2: {}".format(result)

    test_func = functools.partial(
        _check_advertised_label, r1, "10.0.3.1", lambda labels: labels == [0]
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1: {}".format(result)


def test_bgp_lu_explicit_null_best_path_to_labeled():
    "With ipv4-explicit-null, the labeled path is best again: r2 needs a pool label."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    _set_r1_path_weight(r2, True)

    test_func = functools.partial(_check_best_path, r2, "10.0.3.2", True)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2: {}".format(result)

    test_func = functools.partial(_check_label_and_lsp, r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2: {}".format(result)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
