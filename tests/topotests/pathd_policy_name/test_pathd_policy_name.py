#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_pathd_policy_name.py
#

"""
test_pathd_policy_name.py:

Verify that pathd accepts an SR policy name from frr.conf.

vtysh loads frr.conf as one transaction, so the policy and its name are
created in the same commit. RT1 runs alone, with one named SR policy.
"""

import os
import sys
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.pathd]


def build_topo(tgen):
    "Build function"

    tgen.add_router("rt1")


def setup_module(mod):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # pathd is not inferred from a policy without candidate paths
    tgen.gears["rt1"].load_frr_config(extra_daemons=[("pathd", "")])

    tgen.start_router()


def teardown_module():
    "Teardown the pytest environment"

    get_topogen().stop_topology()


def check_policy_name(name):
    "Check the name of the only SR policy in pathd's running config"

    output = get_topogen().gears["rt1"].vtysh_cmd("show running-config pathd")
    names = [
        line.split()[1] for line in output.splitlines() if line.startswith("   name ")
    ]
    if names != [name]:
        return "expected the policy name {}, got {}".format(name, names)
    return None


def test_name_from_startup_config():
    "pathd must start with a named policy in frr.conf"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _, result = topotest.run_and_expect(
        lambda: check_policy_name("POLICY1"), None, count=30, wait=1
    )
    assert result is None, result


def test_rename_refused():
    "The name of an existing policy must stay fixed"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    commands = """
        configure terminal
         segment-routing
          traffic-eng
           policy color 1 endpoint 192.0.2.1
            name POLICY2
    """
    tgen.gears["rt1"].vtysh_cmd(commands)
    result = check_policy_name("POLICY1")
    assert result is None, result


def test_memory_leak():
    "Run the memory leak test and report results"

    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
