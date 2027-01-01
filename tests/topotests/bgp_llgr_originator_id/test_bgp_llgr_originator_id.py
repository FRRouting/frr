#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Lance Tuller

"""Check ORIGINATOR_ID when a route reflector adds LLGR_STALE."""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def setup_module(mod):
    topodef = {"s1": ("r1", "r2", "r3")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def test_bgp_llgr_originator_id():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def check_path(expected):
        test_func = functools.partial(
            topotest.router_json_cmp,
            tgen.gears["r3"],
            "show bgp ipv4 unicast 203.0.113.1/32 json",
            {"paths": [expected]},
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
        assert result is None, result

    step("Check that r2 reflects r1's route to r3")
    check_path({"originatorId": "198.51.100.1"})

    step("Kill bgpd on r1 and check that r2 keeps ORIGINATOR_ID with LLGR_STALE")
    kill_router_daemons(tgen, "r1", ["bgpd"])
    check_path({"originatorId": "198.51.100.1", "community": {"string": "llgr-stale"}})


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
