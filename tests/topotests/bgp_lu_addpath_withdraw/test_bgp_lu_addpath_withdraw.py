#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Lance Tuller

"""
Check that r1 withdraws a labeled-unicast route from a neighbor without
addpath when the new best path may not be advertised. Another neighbor in
the same address family uses addpath.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def setup_module(mod):
    topodef = {"s1": ("r1", "r2", "r3", "r4", "r5")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def check_routes(router, expected):
    test_func = functools.partial(
        topotest.router_json_cmp,
        get_topogen().gears[router],
        "show bgp ipv4 labeled-unicast json",
        {"routes": expected},
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, result


def test_bgp_lu_addpath_withdraw():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    from_r2 = [{"valid": True, "path": "65001 65002"}]

    step("Check that r4 (addpath) and r5 (no addpath) have both routes of r2")
    for router in ("r4", "r5"):
        check_routes(router, {"192.0.2.1/32": from_r2, "192.0.2.2/32": from_r2})

    step("Announce the first prefix from r3, r1 prefers it with no-advertise")
    tgen.gears["r3"].vtysh_cmd(
        """
        configure terminal
         router bgp 65003
          address-family ipv4 unicast
           network 192.0.2.1/32
        """
    )
    check_routes("r1", {"192.0.2.1/32": [{"bestpath": True, "path": "65003"}]})

    step("Check that only r4 still has the path of r2")
    check_routes("r5", {"192.0.2.1/32": None, "192.0.2.2/32": from_r2})
    check_routes("r4", {"192.0.2.1/32": from_r2, "192.0.2.2/32": from_r2})


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
