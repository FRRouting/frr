#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test the isisd interface commands when vtysh loads them from a file.

vtysh -f sends the commands of a file as one transaction. An "isis" command on
an interface without "ip router isis" creates the IS-IS configuration of the
interface, and its default values used to be added only at the end of the
transaction. The purpose is robustness: avoid IS-IS crash.

Each case loads its commands on its own interface of r1, which has no IS-IS
configuration before.
"""

import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.isisd]

# name: (commands of the file, expected isisd configuration of the interface)
CASES = {
    "no_ip_router_isis": (
        ["isis passive", "no ip router isis 1"],
        [],
    ),
    "no_ipv6_router_isis": (
        ["isis metric 20", "no ipv6 router isis 1"],
        [],
    ),
    "enable_then_disable": (
        ["isis network point-to-point", "ip router isis 1", "no ip router isis 1"],
        [],
    ),
    "csnp_interval": (
        ["isis network point-to-point", "isis csnp-interval 5", "ip router isis 1"],
        ["ip router isis 1", "isis csnp-interval 5", "isis network point-to-point"],
    ),
    "no_periodic_csnp": (
        ["isis network point-to-point", "no isis periodic-csnp", "ip router isis 1"],
        ["ip router isis 1", "isis network point-to-point", "no isis periodic-csnp"],
    ),
    "no_network": (
        ["isis passive", "no isis network point-to-point", "ip router isis 1"],
        ["ip router isis 1", "isis passive"],
    ),
}


def build_topo(tgen):
    "Build r1 with one interface per case."
    r1 = tgen.add_router("r1")
    for num in range(len(CASES)):
        tgen.add_switch("s{}".format(num + 1)).add_link(r1)


def setup_module(mod):
    "Set up the topology."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config()
    tgen.start_router()


def teardown_module():
    "Tear down the topology."
    get_topogen().stop_topology()


def _isis_config(router, ifname):
    "Return the isisd configuration lines of an interface."
    config = router.vtysh_cmd("show running-config", daemon="isisd")
    match = re.search(
        r"^interface {}\r?\n(.*?)^exit".format(re.escape(ifname)), config, re.M | re.S
    )
    return [line.strip() for line in match.group(1).splitlines()] if match else []


@pytest.mark.parametrize("case", CASES)
def test_isis_iface_config_batch(case):
    "Load the commands of a case, then check isisd and its configuration."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    ifname = "r1-eth{}".format(list(CASES).index(case))
    commands, expected = CASES[case]

    # Without pretty_output, the commands are loaded with "vtysh -f".
    output = r1.vtysh_multicmd(
        ["interface {}".format(ifname)] + commands, pretty_output=False
    )

    assert r1.check_router_running() == "", "isisd died on: {}".format(commands)
    assert "Configuration failed" not in output, output

    config = _isis_config(r1, ifname)
    assert sorted(config) == sorted(expected), "{}: unexpected configuration".format(
        ifname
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
