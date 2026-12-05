#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026, Palo Alto Networks, Inc.
# Enke Chen <enchen@paloaltonetworks.com>
#

"""
Verify that default-originate is withdrawn when a non-best path whose
attributes satisfied the route-map condition is changed or removed
(GitHub #24587).

Topology:
    r1 (AS 65001) --- EBGP --- r2 (AS 65002)

r1 advertises 192.168.13.0/24 with 'route-map SET_COMM' that stamps
community 65001:1.  r1 has no kernel route to 192.168.13.0/24, so the
path is in the BGP table but fails the import check and is never the best
path.  The default-originate 'route-map CHECK_COMM' still evaluates it
and matches via prefix-list and community, so r1 originates 0.0.0.0/0
to r2.

The re-evaluation timer is set to 1 second so the test converges quickly.

The bug: when the community is removed or the route-map entry is deleted,
the path's attributes change but bgp_process_main_one() always sees
old_select=NULL and new_select=NULL (the path is never selected).  The
re-evaluation timer was only armed inside 'if (old_select || new_select)',
so it never fired and r2 kept the default route indefinitely.

Tests:
  1. r2 receives 0.0.0.0/0 while the non-best path carries 65001:1.
  2. After removing 'set community 65001:1', r1 withdraws 0.0.0.0/0.
  3. After restoring the community, r2 receives 0.0.0.0/0 again.
  4. After removing the route-map entry entirely, r1 withdraws 0.0.0.0/0.
"""

import os
import sys
import json
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

R1_IPV4 = "192.168.1.1"
R2_IPV4 = "192.168.1.2"
COMMUNITY = "65001:1"


def build_topo(tgen):
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _r2_has_default(router):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast 0.0.0.0/0 json"))
    return None if output.get("paths") else "0.0.0.0/0 not in r2 BGP table"


def _r2_no_default(router):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast 0.0.0.0/0 json"))
    if output.get("paths"):
        return "0.0.0.0/0 still in r2 BGP table"
    return None


def test_bgp_default_originate_non_best_path():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # -------------------------------------------------------------------------
    # Step 1: verify r2 receives 0.0.0.0/0 while the path carries 65001:1.
    # -------------------------------------------------------------------------
    step("r2: wait for 0.0.0.0/0 from r1 (non-best path matches route-map)")
    _, result = topotest.run_and_expect(
        functools.partial(_r2_has_default, r2), None, count=60, wait=1
    )
    assert result is None, result

    # -------------------------------------------------------------------------
    # Step 2: remove 'set community 65001:1' — the path no longer carries the
    # community, the route-map condition fails, r1 must withdraw 0.0.0.0/0.
    # -------------------------------------------------------------------------
    step("r1: remove 'set community' from route-map SET_COMM")
    r1.vtysh_cmd(
        """
    configure terminal
      route-map SET_COMM permit 10
        no set community 65001:1
    """
    )

    step("r2: verify 0.0.0.0/0 is withdrawn from BGP table")
    _, result = topotest.run_and_expect(
        functools.partial(_r2_no_default, r2), None, count=30, wait=1
    )
    assert result is None, result

    # -------------------------------------------------------------------------
    # Step 3: restore the community — 0.0.0.0/0 should reappear.
    # -------------------------------------------------------------------------
    step("r1: restore 'set community 65001:1' in route-map SET_COMM")
    r1.vtysh_cmd(
        """
    configure terminal
      route-map SET_COMM permit 10
        set community 65001:1
    """
    )

    step("r2: verify 0.0.0.0/0 reappears in BGP table")
    _, result = topotest.run_and_expect(
        functools.partial(_r2_has_default, r2), None, count=30, wait=1
    )
    assert result is None, result

    # -------------------------------------------------------------------------
    # Step 4: remove the route-map entry entirely — 0.0.0.0/0 must be
    # withdrawn again.
    # -------------------------------------------------------------------------
    step("r1: remove route-map SET_COMM permit 10 entirely")
    r1.vtysh_cmd(
        """
    configure terminal
      no route-map SET_COMM permit 10
    """
    )

    step("r2: verify 0.0.0.0/0 is withdrawn from BGP table")
    _, result = topotest.run_and_expect(
        functools.partial(_r2_no_default, r2), None, count=30, wait=1
    )
    assert result is None, result


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
