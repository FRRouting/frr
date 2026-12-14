#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Nexthop AI
#
r"""
bgpd turns next-hop-unchanged on for every l2vpn evpn peer by default. A
cleared flag must show in the running config, or a write and restart turn
the default back on.

r1 loads, under address-family l2vpn evpn:

* 192.0.2.2: activated, next-hop-unchanged cleared;
* 192.0.2.3: activated, the default kept;
* 192.0.2.4: activated with next-hop-self, which clears the flag itself;
* SPINES (peer group) with member 192.0.2.5: cleared on the group;
* LEAVES (peer group) with member 192.0.2.6: the default kept.

The test checks the flag in bgpd for each peer, and that the running config
writes the cleared flag once for 192.0.2.2 and SPINES and for no one else.
It then reloads bgpd from that running config and checks again.

A peer-group member is never written: on a member, the "no" form inherits
the group's flag, so it would load back as the group's value. The last case
clears 192.0.2.6's flag through route-server-client while LEAVES keeps the
default. No line is written for it, and a reload gives it LEAVES's flag.
That is a known gap: the live flag and the reload differ there.
"""

import os
import sys
import json
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]

NO_LINE = "no neighbor {} attribute-unchanged next-hop"
# peer -> whether next-hop-unchanged is set in l2vpn evpn
EXPECTED = {
    "192.0.2.2": False,
    "192.0.2.3": True,
    "192.0.2.4": False,
    "192.0.2.5": False,
    "192.0.2.6": True,
}
WRITES_NO_LINE = {"192.0.2.2", "SPINES"}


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


def _nh_unchanged(r1, peer):
    text = r1.vtysh_cmd("show bgp neighbors {} json".format(peer))
    try:
        info = json.loads(text)[peer]
    except (ValueError, KeyError):
        raise AssertionError("no JSON for {}: {}".format(peer, text[:200]))
    afs = info.get("addressFamilyInfo", {})
    assert "l2VpnEvpn" in afs, "{} not activated in l2vpn evpn: {}".format(
        peer, list(afs)
    )
    return bool(afs["l2VpnEvpn"].get("unchangedNextHopPropogatedToNbr"))


def _check_flags(r1):
    def check():
        return {peer: _nh_unchanged(r1, peer) for peer in EXPECTED}

    _, result = topotest.run_and_expect(check, EXPECTED, count=30, wait=1)
    assert result == EXPECTED, "next-hop-unchanged flags: {}".format(result)


def _check_running_config(r1):
    running = r1.vtysh_cmd("show running-config bgpd")
    lines = [line.strip() for line in running.splitlines()]
    assert "address-family l2vpn evpn" in lines, running
    for peer in [
        "192.0.2.2",
        "192.0.2.3",
        "192.0.2.4",
        "192.0.2.5",
        "192.0.2.6",
        "SPINES",
        "LEAVES",
    ]:
        count = lines.count(NO_LINE.format(peer))
        want = 1 if peer in WRITES_NO_LINE else 0
        assert count == want, "{} written {} times:\n{}".format(
            NO_LINE.format(peer), count, running
        )
    return running


def test_cleared_flag_written():
    r1 = get_topogen().gears["r1"]
    _check_flags(r1)
    _check_running_config(r1)


def _reload(r1):
    """Remove the router and load the running config back."""
    running = _check_running_config(r1)
    saved = [
        line
        for line in running.splitlines()
        if line and not line.startswith(("Building", "Current"))
    ]
    r1.vtysh_cmd("configure terminal\nno router bgp 64496")
    assert "router bgp" not in r1.vtysh_cmd(
        "show running-config bgpd"
    ), "router bgp not removed"
    r1.vtysh_multicmd("configure terminal\n" + "\n".join(saved))


def test_cleared_flag_survives_reload():
    """Reload from the running config: the flags come back the same."""
    r1 = get_topogen().gears["r1"]
    _reload(r1)
    _check_flags(r1)
    _check_running_config(r1)


def test_member_cleared_by_route_server_client_not_written():
    """
    Known gap, also on master: the live flag and the reload differ here.
    A member's own attribute-unchanged sets its override bit, and
    "no route-server-client" then clears its flag without touching that bit.
    The member's flag is off while LEAVES keeps it on. No line is written for
    the member, and a reload gives it LEAVES's flag.
    """
    r1 = get_topogen().gears["r1"]
    steps = [
        "neighbor 192.0.2.6 attribute-unchanged next-hop",
        "neighbor 192.0.2.6 route-server-client",
        "no neighbor 192.0.2.6 route-server-client",
    ]
    for step in steps:
        out = r1.vtysh_cmd(
            "configure terminal\nrouter bgp 64496\naddress-family l2vpn evpn\n" + step
        )
        assert "%" not in out, "'{}' rejected: {}".format(step, out)

    cleared = dict(EXPECTED, **{"192.0.2.6": False})
    _, result = topotest.run_and_expect(
        lambda: {peer: _nh_unchanged(r1, peer) for peer in cleared},
        cleared,
        count=30,
        wait=1,
    )
    assert result == cleared, "flags after the route-server-client steps: {}".format(
        result
    )
    _check_running_config(r1)

    _reload(r1)
    _check_flags(r1)
    _check_running_config(r1)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
