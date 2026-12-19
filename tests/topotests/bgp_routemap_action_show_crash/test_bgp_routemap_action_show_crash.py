#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright 2026 6WIND S.A.
# Francois Dumontet <francois.dumontet@6wind.com>
#
"""
Set-action value leaves are not mandatory in YANG. When the CLI accepts a
value that the YANG type rejects, the value modify fails but the set-action
entry is still committed without its value. route_map_action_show() then
read the missing leaf and aborted bgpd on display/save.

For each such command, check that the dangling entry is committed, that
bgpd renders it without the set-action and survives, then that a valid
value is still displayed.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

RMAP = "RM_CRASH"

# (seq, set command, action identity, value leaf, value rejected by YANG,
# valid value). "1.2.3.00" passes the CLI A.B.C.D matcher, not
# inet:ipv4-address.
CASES = [
    (
        10,
        "set extcommunity color",
        "set-extcommunity-color",
        "extcommunity-color",
        "bogus",
        "00:100",
    ),
    (20, "set originator-id", "originator-id", "originator-id", "1.2.3.00", "1.2.3.4"),
    (30, "set ip next-hop", "ipv4-next-hop", "ipv4-address", "1.2.3.00", "1.2.3.4"),
    (
        40,
        "set ipv4 vpn next-hop",
        "ipv4-vpn-address",
        "ipv4-address",
        "1.2.3.00",
        "1.2.3.4",
    ),
]


def build_topo(tgen):
    tgen.add_router("r1")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _local(name):
    # drop the YANG module prefix of a JSON member or identity
    return name.split(":")[-1]


def _set_action(router, seq, command):
    # bgpd only: the checks below must target bgpd's own rendering
    return router.vtysh_multicmd(
        "configure terminal\nroute-map {} permit {}\n{}\n".format(RMAP, seq, command),
        daemon="bgpd",
    ).lower()


def _bgpd_config(router):
    return router.vtysh_cmd("show running-config", daemon="bgpd")


def _set_action_values(router, seq):
    """
    {action identity: value leaves} for RMAP seq in bgpd's running datastore.
    Printed by libyang, so it doesn't go through route_map_action_show().
    """
    data = router.vtysh_cmd("show configuration running json bgpd", isjson=True)
    for rmap in data.get("frr-route-map:lib", {}).get("route-map", []):
        if rmap.get("name") != RMAP:
            continue
        for entry in rmap.get("entry", []):
            if int(entry.get("sequence", -1)) != seq:
                continue
            return {
                _local(action["action"]): [
                    _local(leaf) for leaf in action.get("rmap-set-action", {})
                ]
                for action in entry.get("set-action", [])
            }
    return {}


def test_routemap_action_show_dangling_leaf_no_crash():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # cases are rendered one at a time, so a failure names the culprit
    for seq, command, action, leaf, bad, _ in CASES:
        what = "{} {}".format(command, bad)

        out = _set_action(r1, seq, what)
        assert (
            "failed to edit configuration" in out
        ), "{}: value modify not rejected: {}".format(what, out)
        # still commits despite the rejected leaf: not mandatory in YANG
        assert (
            "configuration failed" not in out
        ), "{}: commit rejected, no dangling entry: {}".format(what, out)

        values = _set_action_values(r1, seq)
        assert action in values, "{}: set-action not committed: {}".format(what, values)
        assert leaf not in values[action], "{}: value leaf present: {}".format(
            what, values
        )

        # before the fix, rendering the dangling entry aborts bgpd
        config = _bgpd_config(r1)
        assert (
            "route-map {} permit {}".format(RMAP, seq) in config
        ), "{}: route-map not rendered by bgpd: {}".format(what, config)
        assert (
            command + " " not in config
        ), "{}: dangling set-action rendered with a value: {}".format(what, config)

    r1.vtysh_cmd("write memory")

    output = r1.net.checkRouterCores()
    assert not output.strip(), "bgpd crashed: {}".format(output)
    assert "router bgp 65001" in _bgpd_config(r1), "bgpd no longer answers"

    # a present leaf must still be displayed
    for seq, command, _, _, _, good in CASES:
        what = "{} {}".format(command, good)

        out = _set_action(r1, seq, what)
        assert (
            "failed to edit configuration" not in out
            and "configuration failed" not in out
        ), "{}: valid value rejected: {}".format(what, out)

    config = _bgpd_config(r1)
    for _, command, _, _, _, good in CASES:
        line = "{} {}".format(command, good)
        assert line in config, "'{}' not rendered: {}".format(line, config)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__]))
