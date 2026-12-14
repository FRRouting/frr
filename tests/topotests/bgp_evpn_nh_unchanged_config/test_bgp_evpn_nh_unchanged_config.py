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
* SPINES (peer group) with members 192.0.2.5 and 192.0.2.7: cleared on
  the group;
* LEAVES (peer group) with member 192.0.2.6: the default kept;
* BORDER (peer group) with member 192.0.2.8: the default kept.

The test checks the flag in bgpd for each peer, and that the running config
writes the cleared flag once for 192.0.2.2 and SPINES and for no one else.
It then reloads bgpd from that running config and checks again.

A peer-group member is never written: on a member, the "no" form inherits
the group's flag, so it would load back as the group's value. One case
clears 192.0.2.6's flag through route-server-client while LEAVES keeps the
default. No line is written for it, and a reload gives it LEAVES's flag.
That is a known gap: the live flag and the reload differ there.

The test checks bgpd's flag and the running config, not the next hop a
peer receives: r1 has no established sessions. subgroup_announce_check()
reads this flag when it sends a route.

next-hop-self clears next-hop-unchanged, and "no next-hop-self" sets it
back. A peer-group member that does not set next-hop-unchanged itself
follows its group instead, the same as after a reload:

* next-hop-self set and removed on member 192.0.2.7 leaves it cleared,
  like SPINES;
* next-hop-self on BORDER clears 192.0.2.8's flag too, and removing it
  sets the flag back;
* next-hop-self removed while next-hop-self force stays keeps the flag
  cleared, on a single peer, a member and a group;
* a member bound to BORDER after its next-hop-self takes the cleared flag;
* a member that sets attribute-unchanged next-hop itself (its pin) keeps
  its flag under BORDER's next-hop-self and a "no neighbor BORDER
  attribute-unchanged" after it: the pin is written, after next-hop-self,
  so a reload keeps it too;
* a member's pin set after BORDER's next-hop-self is kept when BORDER's
  next-hop-self is entered again, as a reload gives;
* next-hop-self on the member itself clears its pin, with or without
  as-path or med, so the member follows its group once it is removed, with
  or without a reload in between;
* a member that sets route-server-client itself keeps its flag set under
  the group's next-hop-self, as a reload gives;
* members that inherit route-server-client from BORDER have their flag
  cleared by BORDER's next-hop-self, as a reload gives;
* a member that also sets route-server-client itself, under BORDER's
  route-server-client, follows BORDER when BORDER's next-hop-self is
  removed, as a reload gives;
* next-hop-self set and removed on SPINES sets the flag back on SPINES,
  as on a single peer, and on 192.0.2.5 and 192.0.2.7 with it;
* a member that sets attribute-unchanged as-path next-hop itself, with
  next-hop-self of its own or from BORDER, keeps its flag while BORDER's
  next-hop-self is entered and removed;
* "no next-hop-self" on a member that has next-hop-self only from BORDER
  keeps the member's pin;
* a member bound to BORDER after BORDER's next-hop-self and
  attribute-unchanged next-hop gets its flag cleared, like the members
  already there;
* a single peer with next-hop-self that joins BORDER keeps its flag
  cleared, live and after a reload;
* a member with its own next-hop-self whose own attribute-unchanged
  next-hop is removed has its flag cleared, not BORDER's value;
* a member that sets attribute-unchanged as-path itself and inherits
  next-hop-unchanged is written with as-path only, so BORDER's
  next-hop-self clears its flag with or without a reload in between;
* a member with its own next-hop-self keeps its flag cleared when BORDER's
  next-hop-self is removed and BORDER's attribute-unchanged next-hop is
  sent after it, and when attribute-unchanged next-hop is
  set on BORDER alone, as a reload gives.

After each case, pass or fail, r1's BGP config is reloaded from r1/frr.conf,
so every case starts from the same state.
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
    "192.0.2.7": False,
    "192.0.2.8": True,
}
WRITES_NO_LINE = {"192.0.2.2", "SPINES"}


def _errors(out):
    """vtysh error lines: those that start with %."""
    return [line for line in (out or "").splitlines() if line.lstrip().startswith("%")]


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


@pytest.fixture(autouse=True)
def restore_config():
    """After each case, even a failed one, load r1/frr.conf back."""
    yield
    r1 = get_topogen().gears["r1"]
    with open(os.path.join(CWD, "r1/frr.conf")) as f:
        conf = [
            line
            for line in f.read().splitlines()
            if line.strip() and line.strip() != "!"
        ]
    r1.vtysh_cmd("configure terminal\nno router bgp 64496")
    assert "router bgp" not in r1.vtysh_cmd(
        "show running-config bgpd"
    ), "router bgp not removed"
    out = r1.vtysh_multicmd("configure terminal\n" + "\n".join(conf))
    assert not _errors(out), "r1/frr.conf rejected: {}".format(out)
    _check_flags(r1)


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


def _check_flags(r1, expected=None):
    expected = expected or EXPECTED

    def check():
        return {peer: _nh_unchanged(r1, peer) for peer in expected}

    _, result = topotest.run_and_expect(check, expected, count=30, wait=1)
    assert result == expected, "next-hop-unchanged flags: {}".format(result)


def _check_running_config(r1, writes=None):
    writes = WRITES_NO_LINE if writes is None else writes
    running = r1.vtysh_cmd("show running-config bgpd")
    lines = [line.strip() for line in running.splitlines()]
    assert "address-family l2vpn evpn" in lines, running
    for peer in list(EXPECTED) + ["192.0.2.9", "SPINES", "LEAVES", "BORDER"]:
        count = lines.count(NO_LINE.format(peer))
        want = 1 if peer in writes else 0
        assert count == want, "{} written {} times:\n{}".format(
            NO_LINE.format(peer), count, running
        )
    return running


def _evpn_steps(r1, steps):
    for step in steps:
        out = r1.vtysh_cmd(
            "configure terminal\nrouter bgp 64496\naddress-family l2vpn evpn\n" + step
        )
        assert not _errors(out), "'{}' rejected: {}".format(step, out)


def _bgp_steps(r1, steps):
    for step in steps:
        out = r1.vtysh_cmd("configure terminal\nrouter bgp 64496\n" + step)
        assert not _errors(out), "'{}' rejected: {}".format(step, out)


def _check_after_reload(r1, expected, writes=None):
    _check_flags(r1, expected)
    _check_running_config(r1, writes)
    _reload(r1, writes)
    _check_flags(r1, expected)
    _check_running_config(r1, writes)


def test_cleared_flag_written():
    r1 = get_topogen().gears["r1"]
    _check_flags(r1)
    _check_running_config(r1)


def _reload(r1, writes=None):
    """Remove the router and load the running config back."""
    running = _check_running_config(r1, writes)
    saved = [
        line
        for line in running.splitlines()
        if line and not line.startswith(("Building", "Current"))
    ]
    r1.vtysh_cmd("configure terminal\nno router bgp 64496")
    assert "router bgp" not in r1.vtysh_cmd(
        "show running-config bgpd"
    ), "router bgp not removed"
    out = r1.vtysh_multicmd("configure terminal\n" + "\n".join(saved))
    assert not _errors(out), "running config rejected on reload: {}".format(out)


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
    _evpn_steps(r1, steps)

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


def test_member_next_hop_self_off_follows_group():
    """
    next-hop-self set and removed on 192.0.2.7 leaves its flag cleared, as
    SPINES has it, and a reload gives the same.
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(r1, ["neighbor 192.0.2.7 next-hop-self"])
    _check_flags(r1)
    _evpn_steps(r1, ["no neighbor 192.0.2.7 next-hop-self"])
    _check_after_reload(r1, EXPECTED)


def test_group_next_hop_self_reaches_members():
    """
    next-hop-self on BORDER clears 192.0.2.8's flag, so the member sends
    itself as next hop. Removing it sets the flag back. A reload gives the
    same each time.
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(r1, ["neighbor BORDER next-hop-self"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.8": False}))
    _evpn_steps(r1, ["no neighbor BORDER next-hop-self"])
    _check_after_reload(r1, EXPECTED)


def test_force_keeps_flag_cleared():
    """
    With next-hop-self force still set, removing next-hop-self keeps the flag
    cleared, on single peer 192.0.2.3, member 192.0.2.7 and group BORDER,
    and on 192.0.2.9 bound to BORDER afterwards. Removing force then gives
    each the value it had before.
    """
    r1 = get_topogen().gears["r1"]
    targets = ["192.0.2.3", "192.0.2.7", "BORDER"]
    for target in targets:
        _evpn_steps(
            r1,
            [
                "neighbor {} next-hop-self force".format(target),
                "neighbor {} next-hop-self".format(target),
                "no neighbor {} next-hop-self".format(target),
            ],
        )
    # A member bound now copies BORDER's own flag, which must be cleared
    # too. Bind before any reload, which would rebuild BORDER's flag.
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    _check_after_reload(
        r1,
        dict(EXPECTED, **{"192.0.2.3": False, "192.0.2.8": False, "192.0.2.9": False}),
    )

    for target in targets:
        _evpn_steps(r1, ["no neighbor {} next-hop-self force".format(target)])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.9": True}))


def test_member_bound_after_group_next_hop_self():
    """
    192.0.2.9 joins BORDER after BORDER's next-hop-self, so it takes the
    cleared flag, the same as after a reload.
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(r1, ["neighbor BORDER next-hop-self"])
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    bound = dict(EXPECTED, **{"192.0.2.8": False, "192.0.2.9": False})
    _check_after_reload(r1, bound)

    _evpn_steps(r1, ["no neighbor BORDER next-hop-self"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.9": True}))


@pytest.mark.parametrize("form", ["next-hop-self", "next-hop-self force"])
def test_group_no_next_hop_self_without_it_keeps_cleared_flag(form):
    """
    SPINES has its flag cleared and never had next-hop-self. Removing
    next-hop-self, or next-hop-self force, from it changes nothing: SPINES
    keeps its cleared flag and its line, and its members stay cleared,
    live and after a reload.
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(r1, ["no neighbor SPINES {}".format(form)])
    _check_after_reload(r1, EXPECTED)


def test_member_reactivated_keeps_own_next_hop_self():
    """
    192.0.2.8, a member of BORDER, sets next-hop-self itself, so its flag
    is cleared. Deactivating and activating it in l2vpn evpn copies
    BORDER's flag, which is set, over the member's. Its own next-hop-self
    still clears it, live and after a reload. A dynamic neighbor bound
    through a listen range goes through the same step and is not tested
    here.
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(r1, ["neighbor 192.0.2.8 next-hop-self"])
    own = dict(EXPECTED, **{"192.0.2.8": False})
    _check_flags(r1, own)

    _evpn_steps(
        r1,
        ["no neighbor 192.0.2.8 activate", "neighbor 192.0.2.8 activate"],
    )
    _check_after_reload(r1, own)


def test_group_next_hop_self_keeps_member_pin():
    """
    192.0.2.9 joins BORDER and sets attribute-unchanged next-hop itself.
    next-hop-self on BORDER, then "no neighbor BORDER attribute-unchanged",
    leave 192.0.2.9's flag set. The pin is written, after BORDER's
    next-hop-self, so a reload keeps it too, as does any config that
    gives the member's line after the group's. Removing BORDER's
    next-hop-self keeps it set.
    """
    r1 = get_topogen().gears["r1"]
    pin = "neighbor 192.0.2.9 attribute-unchanged next-hop"
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    _evpn_steps(
        r1,
        [
            pin,
            "neighbor BORDER next-hop-self",
            "no neighbor BORDER attribute-unchanged",
        ],
    )
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.8": False, "192.0.2.9": True}))
    running = r1.vtysh_cmd("show running-config bgpd")
    assert pin in [line.strip() for line in running.splitlines()], running

    _evpn_steps(r1, ["no neighbor BORDER next-hop-self"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.9": True}))


def test_group_next_hop_self_reentered_keeps_member_pin():
    """
    192.0.2.9 joins BORDER after BORDER's next-hop-self, then sets
    attribute-unchanged next-hop itself, which sets its flag while it still
    has next-hop-self from BORDER. Entering BORDER's next-hop-self again
    leaves the flag set, as a reload gives.
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(r1, ["neighbor BORDER next-hop-self"])
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    _evpn_steps(r1, ["neighbor 192.0.2.9 attribute-unchanged next-hop"])
    pinned = dict(EXPECTED, **{"192.0.2.8": False, "192.0.2.9": True})
    _check_flags(r1, pinned)
    _evpn_steps(r1, ["neighbor BORDER next-hop-self"])
    _check_after_reload(r1, pinned)


def test_member_pin_follows_group_after_own_next_hop_self():
    """
    192.0.2.9 joins SPINES, whose flag is cleared, and sets
    attribute-unchanged next-hop itself. next-hop-self set and removed on
    192.0.2.9 leaves its flag cleared like SPINES: next-hop-self clears the
    member's pin, which is then not written, so a reload gives the group's
    value too.
    """
    r1 = get_topogen().gears["r1"]
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group SPINES"])
    _evpn_steps(
        r1,
        [
            "neighbor 192.0.2.9 attribute-unchanged next-hop",
            "neighbor 192.0.2.9 next-hop-self",
            "no neighbor 192.0.2.9 next-hop-self",
        ],
    )
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.9": False}))


@pytest.mark.parametrize("reload_between", [False, True], ids=["live", "reload"])
@pytest.mark.parametrize("attr", ["as-path", "med"])
def test_member_pin_with_attr_follows_group_after_own_next_hop_self(
    attr, reload_between
):
    """
    192.0.2.9 joins SPINES, whose flag is cleared, and sets
    attribute-unchanged <attr> next-hop itself. next-hop-self on 192.0.2.9
    clears its pin, so its line is written with <attr> only. Removing
    next-hop-self leaves it following SPINES, the same with or without a
    reload in between.
    """
    r1 = get_topogen().gears["r1"]
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group SPINES"])
    _evpn_steps(
        r1,
        [
            "neighbor 192.0.2.9 attribute-unchanged {} next-hop".format(attr),
            "neighbor 192.0.2.9 next-hop-self",
        ],
    )
    _check_flags(r1, dict(EXPECTED, **{"192.0.2.9": False}))
    if reload_between:
        _reload(r1)
    _evpn_steps(r1, ["no neighbor 192.0.2.9 next-hop-self"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.9": False}))
    lines = [
        line.strip() for line in r1.vtysh_cmd("show running-config bgpd").splitlines()
    ]
    assert "neighbor 192.0.2.9 attribute-unchanged {}".format(attr) in lines, lines


def test_group_next_hop_self_keeps_route_server_client_member():
    """
    192.0.2.9 joins BORDER with route-server-client, which sets its flag.
    next-hop-self on BORDER leaves it set, as a reload gives: the member's
    route-server-client line is written after next-hop-self.
    """
    r1 = get_topogen().gears["r1"]
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    _evpn_steps(r1, ["neighbor 192.0.2.9 route-server-client"])
    _evpn_steps(r1, ["neighbor BORDER next-hop-self"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.8": False, "192.0.2.9": True}))

    _evpn_steps(r1, ["no neighbor BORDER next-hop-self"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.9": True}))


def test_group_next_hop_self_toggle_sets_members():
    """
    next-hop-self set and removed on SPINES sets the flag back on SPINES,
    as on a single peer, and on its members with it. A reload gives the
    same. This keeps upstream's single-peer behaviour on purpose: removing
    next-hop-self drops the group's "no attribute-unchanged next-hop".
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(r1, ["neighbor SPINES next-hop-self"])
    _check_flags(r1)
    _evpn_steps(r1, ["no neighbor SPINES next-hop-self"])
    _check_after_reload(
        r1, dict(EXPECTED, **{"192.0.2.5": True, "192.0.2.7": True}), {"192.0.2.2"}
    )


@pytest.mark.parametrize("nh_self", ["own", "from_group"])
def test_group_next_hop_self_keeps_member_pin_with_as_path(nh_self):
    """
    192.0.2.9 joins BORDER, has next-hop-self (its own, or from BORDER) and
    sets attribute-unchanged as-path next-hop itself, which sets its flag.
    next-hop-self entered on BORDER, then removed, leaves the flag set, live
    and after a reload: the member's own lines do not change, and its
    attribute-unchanged line is written after next-hop-self.
    """
    r1 = get_topogen().gears["r1"]
    pin = "neighbor 192.0.2.9 attribute-unchanged as-path next-hop"
    if nh_self == "own":
        _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
        _evpn_steps(r1, ["neighbor 192.0.2.9 next-hop-self", pin])
    else:
        _evpn_steps(r1, ["neighbor BORDER next-hop-self"])
        _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
        _evpn_steps(r1, [pin])
    border_nhs = dict(EXPECTED, **{"192.0.2.8": False, "192.0.2.9": True})
    _check_flags(
        r1,
        (
            border_nhs
            if nh_self == "from_group"
            else dict(EXPECTED, **{"192.0.2.9": True})
        ),
    )

    _evpn_steps(r1, ["neighbor BORDER next-hop-self"])
    _check_after_reload(r1, border_nhs)
    running = r1.vtysh_cmd("show running-config bgpd")
    assert pin in [line.strip() for line in running.splitlines()], running

    _evpn_steps(r1, ["no neighbor BORDER next-hop-self"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.9": True}))


def test_group_next_hop_self_clears_inherited_route_server_client_members():
    """
    route-server-client on BORDER reaches 192.0.2.8 as route-server-client
    only. next-hop-self on BORDER then clears 192.0.2.8's flag, as a reload
    gives: BORDER's next-hop-self line is written before its
    route-server-client line, which does not set the flag on members.
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(
        r1, ["neighbor BORDER route-server-client", "neighbor BORDER next-hop-self"]
    )
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.8": False}))


def test_member_route_server_client_follows_group_with_route_server_client():
    """
    BORDER has route-server-client and next-hop-self, so 192.0.2.8's flag is
    off. 192.0.2.8 then sets route-server-client itself. Removing BORDER's
    next-hop-self sets the flag back, as a reload gives: the member's own
    route-server-client line sets nothing when BORDER has it too.
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(
        r1, ["neighbor BORDER route-server-client", "neighbor BORDER next-hop-self"]
    )
    _evpn_steps(r1, ["neighbor 192.0.2.8 route-server-client"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.8": False}))

    _evpn_steps(r1, ["no neighbor BORDER next-hop-self"])
    _check_after_reload(r1, EXPECTED)


@pytest.mark.parametrize("reload_between", [False, True], ids=["live", "reload"])
def test_member_as_path_follows_group_next_hop_self(reload_between):
    """
    192.0.2.9 joins BORDER and sets attribute-unchanged as-path itself, and
    inherits next-hop-unchanged from BORDER. Its line is written with
    as-path only, so a reload does not turn the inherited flag into its own.
    BORDER's next-hop-self then clears its flag, the same with or without a
    reload in between.
    """
    r1 = get_topogen().gears["r1"]
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    _evpn_steps(r1, ["neighbor 192.0.2.9 attribute-unchanged as-path"])
    _check_flags(r1, dict(EXPECTED, **{"192.0.2.9": True}))
    lines = [
        line.strip() for line in r1.vtysh_cmd("show running-config bgpd").splitlines()
    ]
    assert "neighbor 192.0.2.9 attribute-unchanged as-path" in lines, lines
    if reload_between:
        _reload(r1)
    _evpn_steps(r1, ["neighbor BORDER next-hop-self"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.8": False, "192.0.2.9": False}))


def test_group_attribute_unchanged_keeps_member_next_hop_self():
    """
    192.0.2.9 joins BORDER with next-hop-self of its own. BORDER's
    next-hop-self is removed, then "neighbor BORDER attribute-unchanged
    next-hop" is sent, as a configuration tool that restates a group's
    attribute-unchanged after each next-hop-self change does. 192.0.2.9 keeps its
    flag cleared, live and after a reload, where its own next-hop-self line
    clears it. attribute-unchanged next-hop on BORDER alone does the same.
    """
    r1 = get_topogen().gears["r1"]
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    _evpn_steps(
        r1, ["neighbor 192.0.2.9 next-hop-self", "neighbor BORDER next-hop-self"]
    )
    _check_flags(r1, dict(EXPECTED, **{"192.0.2.8": False, "192.0.2.9": False}))
    _evpn_steps(
        r1,
        [
            "no neighbor BORDER next-hop-self",
            "neighbor BORDER attribute-unchanged next-hop",
        ],
    )
    own_nhs = dict(EXPECTED, **{"192.0.2.9": False})
    _check_after_reload(r1, own_nhs)

    _evpn_steps(r1, ["neighbor BORDER attribute-unchanged next-hop"])
    _check_after_reload(r1, own_nhs)


def test_member_no_next_hop_self_keeps_pin_under_group():
    """
    192.0.2.9 joins BORDER after BORDER's next-hop-self and sets
    attribute-unchanged next-hop itself. "no neighbor 192.0.2.9
    next-hop-self" changes none of its own lines, since next-hop-self comes
    from BORDER, so its pin stays, live and after a reload.
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(r1, ["neighbor BORDER next-hop-self"])
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    _evpn_steps(
        r1,
        [
            "neighbor 192.0.2.9 attribute-unchanged next-hop",
            "no neighbor 192.0.2.9 next-hop-self",
        ],
    )
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.8": False, "192.0.2.9": True}))


def test_member_bound_after_group_next_hop_self_and_next_hop_unchanged():
    """
    BORDER has next-hop-self and then attribute-unchanged next-hop. 192.0.2.8 has its flag
    cleared by next-hop-self. 192.0.2.9, bound to BORDER afterwards, gets
    the same, live and after a reload.
    """
    r1 = get_topogen().gears["r1"]
    _evpn_steps(
        r1,
        [
            "neighbor BORDER next-hop-self",
            "neighbor BORDER attribute-unchanged next-hop",
        ],
    )
    _check_flags(r1, dict(EXPECTED, **{"192.0.2.8": False}))
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.8": False, "192.0.2.9": False}))


def test_peer_with_next_hop_self_bound_to_group():
    """
    192.0.2.9 starts as a single peer with next-hop-self, then joins
    BORDER. Its own next-hop-self keeps its flag cleared after the bind,
    live and after a reload.
    """
    r1 = get_topogen().gears["r1"]
    _bgp_steps(r1, ["neighbor 192.0.2.9 remote-as 64499"])
    _evpn_steps(r1, ["neighbor 192.0.2.9 activate", "neighbor 192.0.2.9 next-hop-self"])
    _check_flags(r1, dict(EXPECTED, **{"192.0.2.9": False}))
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.9": False}))


@pytest.mark.parametrize("form", ["all", "next-hop", "as-path"])
def test_member_pin_removed_keeps_own_next_hop_self(form):
    """
    192.0.2.9 joins BORDER, which has no next-hop-self, and sets
    next-hop-self and attribute-unchanged next-hop itself, so its flag is
    set. Removing its next-hop-unchanged, with either "no" form or with
    "attribute-unchanged as-path" alone, leaves its own next-hop-self in
    force:
    the flag is cleared, live and after a reload.
    """
    r1 = get_topogen().gears["r1"]
    no_cmd = {
        "all": "no neighbor 192.0.2.9 attribute-unchanged",
        "next-hop": "no neighbor 192.0.2.9 attribute-unchanged next-hop",
        # Sets as-path and clears next-hop.
        "as-path": "neighbor 192.0.2.9 attribute-unchanged as-path",
    }[form]
    _bgp_steps(r1, ["neighbor 192.0.2.9 peer-group BORDER"])
    _evpn_steps(
        r1,
        [
            "neighbor 192.0.2.9 next-hop-self",
            "neighbor 192.0.2.9 attribute-unchanged next-hop",
        ],
    )
    _check_flags(r1, dict(EXPECTED, **{"192.0.2.9": True}))
    _evpn_steps(r1, [no_cmd])
    _check_after_reload(r1, dict(EXPECTED, **{"192.0.2.9": False}))


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
