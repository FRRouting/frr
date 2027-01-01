#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Andrew Luebke
#

"""
ospf6d must write a "summary-address X:X::X:X/M no-advertise" that it can read
again, whatever the summary's options were before.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.ospf6d]


def setup_module(mod):
    tgen = Topogen({"s1": ("r1",)}, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config()
    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


@pytest.mark.parametrize(
    "prefix,options",
    [
        ("2001:db8:100::/40", "tag 7"),
        ("2001:db8:200::/40", "metric 20"),
        ("2001:db8:300::/40", "metric-type 1"),
    ],
    ids=["tag", "metric", "metric-type"],
)
def test_no_advertise_after_options(prefix, options):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def configure(line):
        r1.vtysh_cmd(f"configure terminal\nrouter ospf6\n{line}")

    def written():
        output = r1.vtysh_cmd("show running-config ospf6d")
        return [line.strip() for line in output.splitlines() if summary in line]

    summary = f"summary-address {prefix}"
    configure(f"{summary} {options}")
    assert written() == [f"{summary} {options}"]

    configure(f"{summary} no-advertise")
    assert written() == [f"{summary} no-advertise"]


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", "-v", __file__]))
