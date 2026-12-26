#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Soumyadip Saha
#
# test_rip_v1_nonzero_mask.py
#

"""
Test RIPv1 responses with non-zero must-be-zero fields.

RIPv1 has no netmask: the field must be zero, and its value must not be used.
A default route has to be installed as 0.0.0.0/0 whatever the field holds, and
other routes have to be installed as if the field was zero.
"""

import os
import sys
import pytest
from functools import partial

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.ripd]


def build_topo(tgen):
    "r1 runs ripd, h1 sends hand-made RIPv1 packets."
    tgen.add_router("r1")
    tgen.add_host("h1", "10.20.0.2/24", "via 10.20.0.1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def send_and_check(prefix, mbz, mask, expected):
    """
    Send the route from h1 and check that `expected` is the only route for
    `prefix` on r1. Return None on success.

    The packet is sent on every try, because ripd ignores packets until it has
    enabled the interface.
    """
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    h1 = tgen.gears["h1"]

    h1.cmd_raises(
        "python3 {}/h1/send_ripv1.py 10.20.0.2 10.20.0.1 {} {} {}".format(
            CWD, prefix, mbz, mask
        )
    )
    output = r1.vtysh_cmd("show ip rip")
    routes = [
        word
        for line in output.splitlines()
        if line.startswith("R(n)")
        for word in line.split()
        if word.startswith(prefix + "/")
    ]
    if routes == [expected]:
        return None
    return "expected {}, found {}\n{}".format(expected, routes, output)


def check_route(prefix, mbz, mask, expected):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    test_func = partial(send_and_check, prefix, mbz, mask, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, result


def test_ripv1_default_route_nonzero_mask():
    "The mask of a RIPv1 default route is ignored."
    check_route("0.0.0.0", 0, "255.255.255.0", "0.0.0.0/0")


def test_ripv1_route_nonzero_fields():
    "A route with non-zero must-be-zero fields is still installed."
    check_route("10.20.4.0", 1, "255.255.0.0", "10.20.4.0/24")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
