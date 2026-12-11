#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright 2026 Nexthop Systems Inc. All rights reserved.
#
r"""
bgpd sends the l2vpn evpn address-family advertise-svi-ip and
advertise-default-gw, and duplicate address detection, to zebra once, when
they are configured. If bgpd is not connected to zebra at that moment, or
zebra restarts later, zebra must still learn them when bgpd registers the
instance again.

r1 runs zebra and bgpd with advertise-all-vni, advertise-svi-ip,
advertise-default-gw and a non-default dup-addr-detection under
address-family l2vpn evpn. The test checks zebra's "show evpn" after
start-up, after a zebra restart, and after the knobs are set while zebra is
down.

The cases run in file order and build on each other: the restart case
expects the knobs from frr.conf, and the last case changes them.
"""

import os
import sys
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import kill_router_daemons, start_router_daemons

pytestmark = [pytest.mark.bgpd]

DAD_7 = {"isDuplicateAddrDetection": True, "maxMoves": 7, "detectionTime": 77}
DAD_9 = {"isDuplicateAddrDetection": True, "maxMoves": 9, "detectionTime": 99}
BOTH_ON = dict(DAD_7, advertiseGatewayMacip="Yes", advertiseSviMacip="Yes")
BOTH_OFF = dict(DAD_7, advertiseGatewayMacip="No", advertiseSviMacip="No")


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_switch("s1").add_link(tgen.gears["r1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        [
            (TopoRouter.RD_ZEBRA, None),
            (TopoRouter.RD_MGMTD, None),
            (TopoRouter.RD_BGP, None),
        ],
    )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _check_zebra(r1, expected):
    def check():
        out = r1.vtysh_cmd("show evpn json", isjson=True, daemon="zebra")
        return {key: out.get(key) for key in expected}

    _, result = topotest.run_and_expect(check, expected, count=30, wait=1)
    assert result == expected, "zebra show evpn: {}".format(result)


def _evpn_cmds(r1, cmds):
    out = r1.vtysh_cmd(
        "configure terminal\nrouter bgp 64496\naddress-family l2vpn evpn\n"
        + "\n".join(cmds),
        daemon="bgpd",
    )
    errors = [line for line in out.splitlines() if line.lstrip().startswith("%")]
    assert not errors, "{} rejected: {}".format(cmds, errors)


def _start_zebra(tgen):
    """
    Start zebra without re-applying frr.conf: a re-apply would also send the
    file's settings to bgpd, so bgpd would send them to zebra on its own.
    """
    tgen.gears["r1"].net.skip_unified_vtysh = True
    start_router_daemons(tgen, "r1", ["zebra"])


def _restart_zebra(tgen):
    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    _start_zebra(tgen)


def test_knobs_reach_zebra():
    _check_zebra(get_topogen().gears["r1"], BOTH_ON)


def test_knobs_survive_zebra_restart():
    """zebra restarts and loses the knobs. bgpd registers again and resends them."""
    tgen = get_topogen()
    _restart_zebra(tgen)
    _check_zebra(tgen.gears["r1"], BOTH_ON)


def test_knobs_set_while_zebra_down():
    """
    The knobs are cleared. While zebra is down, advertise-svi-ip is set again
    and the duplicate address detection values change, so bgpd cannot send
    them. zebra learns them when bgpd registers after zebra starts.
    advertise-default-gw stays off, so zebra must not turn it on.
    """
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    _evpn_cmds(r1, ["no advertise-svi-ip", "no advertise-default-gw"])
    _check_zebra(r1, BOTH_OFF)

    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    _evpn_cmds(r1, ["advertise-svi-ip", "dup-addr-detection max-moves 9 time 99"])
    _start_zebra(tgen)
    _check_zebra(r1, dict(DAD_9, advertiseGatewayMacip="No", advertiseSviMacip="Yes"))


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
