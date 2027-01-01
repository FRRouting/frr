#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Lance Tuller

"""
Check that r1 reflects an EVPN type-5 route without changing its ESI. r1
also imports the route into vrf1, leaks it to vrf2 and originates a new
type-5 route there. That one must not have the ESI.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.add_router("r1"))
    switch.add_link(tgen.add_host("peers", "10.0.0.2/24", "via 10.0.0.1"))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for vrf, vni in (("vrf1", 101), ("vrf2", 102)):
        r1.cmd_raises(
            f"""
            ip link add {vrf} up type vrf table {vni}
            ip link add br{vni} up master {vrf} type bridge
            ip link add vxlan{vni} up master br{vni} type vxlan id {vni} \
                dstport 4789 local 10.0.0.1 nolearning
            """
        )
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def test_bgp_evpn_type5_esi():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    peers = tgen.gears["peers"]
    peers.cmd_raises("ip address add 10.0.0.3/24 dev peers-eth0")
    script = os.path.join(CWD, "raw_peers.py")
    output = peers.cmd_raises(["timeout", "90", "python3", script])
    sent, reflected, originated = output.split()

    step("Check that the reflected NLRI is the one that was sent")
    assert reflected == sent

    step("Check that the route from vrf2 has a zero ESI")
    assert bytes.fromhex(originated)[10:20] == bytes(10)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
