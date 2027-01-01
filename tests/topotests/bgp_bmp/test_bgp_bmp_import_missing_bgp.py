#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""A BMP import must be removable when its BGP instance does not exist."""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join("../"))
sys.path.append(os.path.join("../lib/"))

# pylint: disable=C0413
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "bmp_import_missing_bgp/r1/frr.conf"),
        [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
    )
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _target_config(r1, name):
    lines = r1.vtysh_cmd("show running-config").splitlines()
    for index, line in enumerate(lines):
        if line.strip() != "bmp targets {}".format(name):
            continue
        block = []
        for subline in lines[index + 1 :]:
            if subline.strip() == "exit":
                break
            if subline.strip():
                block.append(subline.strip())
        return block
    return None


def test_remove_import_with_missing_bgp_instance():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 bmp targets bmp_ghost
  bmp monitor ipv4 unicast pre-policy
  bmp import-vrf-view ghostvrf
"""
    )
    block = _target_config(r1, "bmp_ghost")
    assert block is not None and "bmp import-vrf-view ghostvrf" in block, (
        "Failed to create the ghost import precondition: {}".format(block)
    )

    output = r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 bmp targets bmp_ghost
  no bmp import-vrf-view ghostvrf
"""
    )
    block = _target_config(r1, "bmp_ghost")
    assert block is not None and "bmp import-vrf-view ghostvrf" not in block, (
        "Ghost import remained after its removal command: {}".format(block)
    )
    assert "Unknown command" not in output and "% " not in output, output
    assert "bmp_ghost" in r1.vtysh_cmd("show bmp")

    status = r1.check_router_running()
    assert status == "", status


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
