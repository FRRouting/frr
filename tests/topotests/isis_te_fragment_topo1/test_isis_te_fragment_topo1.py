#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Sakari Lukkari
#
"""
test_isis_te_fragment_topo1.py

Deleting one LSP fragment must not delete the router's TED vertex.

    r2 ---- 10.0.1.0/24 (IS-IS) ---- r1 ---- 10.0.2.0/24 (BGP-LS) ---- rr

r1 builds its TED from r2's LSPs and exports it with BGP link-state to rr.
r2 uses a small lsp-mtu, so the static routes it redistributes need more
than one LSP fragment. When the routes are removed, r2's LSP shrinks and
r2 purges its extra fragments. r1 drops a purged fragment from its LSDB
ZERO_AGE_LIFETIME (60s) later, and lsp_destroy() sends LSP_DEL for it.

That LSP_DEL must only remove what the fragment carried. r2.00-00 is
still in the LSDB, so r2's vertex has to stay in r1's TED and in rr's
BGP-LS table. The refresh interval is long, so a periodic refresh of
r2.00-00 cannot restore the vertex while the test runs.
"""

import json
import os
import re
import sys
import time
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.isisd, pytest.mark.bgpd]

R2_ROUTER_ID = "2.2.2.2"
R2_IGP_ID = "0000.0000.0002.00"
STATIC_PREFIXES = ["10.200.0.{}/32".format(i) for i in range(1, 41)]
_shrink_time = {"value": None}


def build_topo(tgen):
    "Build function"

    for router in ["r1", "r2", "rr"]:
        tgen.add_router(router)

    s1 = tgen.add_switch("s1")
    s1.add_link(tgen.gears["r1"], nodeif="eth-r2")
    s1.add_link(tgen.gears["r2"], nodeif="eth-r1")

    s2 = tgen.add_switch("s2")
    s2.add_link(tgen.gears["r1"], nodeif="eth-rr")
    s2.add_link(tgen.gears["rr"], nodeif="eth-r1")


def setup_module(module):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module():
    "Teardown the pytest environment"
    get_topogen().stop_topology()


def vtysh_cfg(rname, lines):
    args = " ".join('-c "{}"'.format(line) for line in ["conf t"] + lines)
    get_topogen().net[rname].cmd("vtysh {}".format(args))


def router_out(rname, command):
    return get_topogen().gears[rname].vtysh_cmd(command, isjson=False)


def router_json(rname, command):
    return json.loads(get_topogen().gears[rname].vtysh_cmd(command, isjson=False))


def r2_fragments(rname):
    "Fragment numbers of r2.00-XX in rname's LSDB, purged ones included."
    db = router_out(rname, "show isis database")
    pattern = re.compile(r"^\s*r2\.00-([0-9A-Fa-f]{2})\s", re.M)
    return sorted(int(frag, 16) for frag in pattern.findall(db))


def ted_has_r2_vertex():
    vertices = router_json("r1", "show isis mpls-te database vertex json")
    return any(v.get("router-id") == R2_ROUTER_ID for v in vertices.get("vertices", []))


def ted_static_subnets():
    subnets = router_json("r1", "show isis mpls-te database subnet json")
    return [
        s["subnet-id"]
        for s in subnets.get("subnets", [])
        if s.get("subnet-id", "").startswith("10.200.0.")
    ]


def bgp_ls_nlris():
    out = router_json("rr", "show bgp link-state link-state json")
    nlris = []
    for paths in out.get("routes", {}).values():
        for path in paths or []:
            nlris.append(path.get("nlri", {}))
    return nlris


def bgp_ls_has_r2_node():
    return any(
        n.get("nlriType") == "node"
        and n.get("localNodeDescriptors", {}).get("igpRouterId") == R2_IGP_ID
        for n in bgp_ls_nlris()
    )


def bgp_ls_static_prefixes():
    return [
        n.get("prefixDescriptors", {}).get("ipReachabilityInformation")
        for n in bgp_ls_nlris()
        if n.get("nlriType") == "ipv4Prefix"
        and n.get("prefixDescriptors", {})
        .get("ipReachabilityInformation", "")
        .startswith("10.200.0.")
    ]


def check_r2_exported():
    "None once r2's vertex is in r1's TED and r2's node is in rr's BGP-LS."
    if not ted_has_r2_vertex():
        return router_out("r1", "show isis mpls-te database vertex")
    if not bgp_ls_has_r2_node():
        return "r2 node NLRI not in rr's BGP-LS table"
    return None


def check_r2_grown():
    "None once r2 uses several fragments and all its prefixes are exported."
    if len(r2_fragments("r1")) < 2:
        return router_out("r1", "show isis database")
    subnets = ted_static_subnets()
    if len(subnets) != len(STATIC_PREFIXES):
        return "r1 TED has {} of {} r2 prefixes".format(
            len(subnets), len(STATIC_PREFIXES)
        )
    prefixes = bgp_ls_static_prefixes()
    if len(prefixes) != len(STATIC_PREFIXES):
        return "rr BGP-LS has {} of {} r2 prefixes".format(
            len(prefixes), len(STATIC_PREFIXES)
        )
    return None


def check_r2_prefixes_gone():
    "None once r2's static prefixes are gone from r1's TED and rr's BGP-LS."
    if ted_static_subnets():
        return "r1 TED still has: {}".format(ted_static_subnets())
    if bgp_ls_static_prefixes():
        return "rr BGP-LS still has: {}".format(bgp_ls_static_prefixes())
    return None


def check_r2_fragments_gone():
    "None once only r2.00-00 is left in r1's LSDB."
    if r2_fragments("r1") == [0]:
        return None
    return router_out("r1", "show isis database")


def test_r2_exported():
    "r1 has r2 in its TED and exports it to rr."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _, result = topotest.run_and_expect(check_r2_exported, None, count=60, wait=1)
    assert result is None, "r2 not exported by r1: {}".format(result)


def test_r2_lsp_grows():
    "r2 redistributes enough static routes to need more than one fragment."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    vtysh_cfg("r2", ["ip route {} Null0".format(p) for p in STATIC_PREFIXES])

    _, result = topotest.run_and_expect(check_r2_grown, None, count=60, wait=1)
    assert result is None, "r2's LSP did not grow as expected: {}".format(result)
    logger.info("r2 fragments in r1's LSDB: %s", r2_fragments("r1"))


def test_r2_lsp_shrinks():
    "Removing the routes withdraws r2's prefixes but keeps r2's node."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    vtysh_cfg("r2", ["no ip route {} Null0".format(p) for p in STATIC_PREFIXES])
    _shrink_time["value"] = time.time()

    _, result = topotest.run_and_expect(check_r2_prefixes_gone, None, count=30, wait=1)
    assert result is None, "r2's prefixes were not withdrawn: {}".format(result)

    result = check_r2_exported()
    assert result is None, "r2's node removed when its LSP shrank: {}".format(result)


def test_r2_node_kept_after_fragment_deletion():
    """
    r1 deletes r2's purged fragments 60s after the purge. r2's vertex and
    BGP-LS node must stay, and r2's prefixes must not come back.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("waiting for r1 to delete r2's purged fragments")
    _, result = topotest.run_and_expect(
        check_r2_fragments_gone, None, count=120, wait=1
    )
    assert result is None, "r2's purged fragments never left r1's LSDB:\n{}".format(
        result
    )
    logger.info(
        "r2's purged fragments deleted %.0fs after the shrink",
        time.time() - _shrink_time["value"],
    )

    # Single-shot checks: polling would wait for the next refresh of
    # r2.00-00 to restore the vertex. Check for a few seconds, so that
    # the BGP-LS withdraw has time to reach rr.
    for _ in range(5):
        result = check_r2_exported()
        assert (
            result is None
        ), "r2's node removed when its purged fragments were deleted: {}".format(result)
        assert check_r2_prefixes_gone() is None, check_r2_prefixes_gone()
        time.sleep(1)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
