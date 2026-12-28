#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Lance Tuller

"""
Check that r1 honors a withdrawal before End-of-RIB after a graceful
restart with soft-reconfiguration inbound.
"""

import functools
import os
import sys
from contextlib import contextmanager

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.add_router("r1"))
    switch.add_link(tgen.add_host("peer1", "10.0.0.2/24", "via 10.0.0.1"))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


@contextmanager
def run_peer(mode):
    script = os.path.join(CWD, "raw_peer.py")
    peer = get_topogen().gears["peer1"].popen(["python3", script, mode])
    try:
        yield
    finally:
        peer.kill()
        peer.wait()


def check_routes(expected):
    check = functools.partial(
        topotest.router_json_cmp,
        get_topogen().gears["r1"],
        "show bgp ipv4 unicast json",
        {"routes": expected},
    )
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def test_bgp_gr_withdraw_soft_reconfig():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    prefixes = ("192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32")
    fresh = [{"valid": True, "stale": None}]
    stale = [{"stale": True}]

    step("Learn three routes from the peer")
    with run_peer("first"):
        check_routes({prefix: fresh for prefix in prefixes})

    step("Check that r1 keeps all three routes as stale")
    check_routes({prefix: stale for prefix in prefixes})

    step("Withdraw the second route and refresh the first before End-of-RIB")
    with run_peer("restarted"):
        # The third route rules out a stale timer expiry or End-of-RIB.
        check_routes(
            {"192.0.2.1/32": fresh, "192.0.2.2/32": None, "192.0.2.3/32": stale}
        )


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
