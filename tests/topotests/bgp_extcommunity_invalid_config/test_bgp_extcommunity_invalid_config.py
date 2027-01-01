#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

"""
Malformed extended community values must be rejected before they are
committed.

For route-map `set extcommunity rt|soo|nt|color` and for
`bgp extcommunity-list standard`, submit malformed values and check that:

- the command fails (non-zero vtysh exit status and an error message),
- the running configuration is unchanged,
- an existing rule of the same kind is not replaced, and no rule is
  added to an entry that had none (checked against the installed
  route-map rules, not just the configuration text).

Check also the valid "set extcommunity color" values. r1 originates
10.10.10.1/32 with the COLOR route-map. Valid colors ([CO:]COLOR, CO being
00, 01, 10 or 11 and COLOR being 1 to 4294967295) are applied to the route
in the BGP table. A color without CO bits is encoded with CO bits 00.
"""

import difflib
import functools
import json
import os
import shlex
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

# Installed rules for route-map rmap from r1/frr.conf (sorted, as
# _set_clauses() returns them).
EXPECTED_SET_CLAUSES = {
    10: [
        "extcommunity color 01:100",
        "extcommunity nt 192.168.1.1:0",
        "extcommunity rt 65001:1",
        "extcommunity soo 65001:2",
    ],
    20: [],
}

# The rt, soo, nt and color values are plain strings in the YANG model, so
# only the northbound validation callback can reject them.
MALFORMED_SET_VALUES = [
    ("rt", "1.2.3"),
    ("rt", "100"),
    ("rt", "65001:192.168.1.1"),
    ("rt", "100:100000010000010000101010"),
    ("soo", "1.2.3"),
    ("soo", "100"),
    ("soo", "65001:4294967296"),
    ("nt", "65001:100"),
    ("nt", "65001:192.168.1.1"),
    ("nt", "1.2:3"),
    ("nt", "4200000000:1"),
    ("nt", "192.168.1.1:4294967296"),
    ("nt", "192.168.1.1:5"),
    ("nt", "192.168.1.1"),
    ("color", "01:10001:5"),
    ("color", "abc"),
    ("color", "0"),
    ("color", "4294967296"),
    ("color", "02:100"),
    ("color", "65000:100"),
    ("color", "01:100 abc"),
    ("color", "1.2.3.4:100"),
    ("color", "1.2:100"),
    ("color", "0.1:100"),
    ("color", "1:100"),
    ("color", "011:100"),
    ("color", ":100"),
    ("color", "1.2"),
    ("color", "1.2.3.4"),
]

MALFORMED_EXTCOMMUNITY_LIST_VALUES = [
    "nt 65001:100",
    "nt 65001:192.168.1.1",
    "nt 1.2:3",
    "nt 192.168.1.1:5",
    "nt 192.168.1.1",
    "rt 100",
    "rt 100:100000010000010000101010",
    "soo 1.2.3",
    "color 1.2.3.4:100",
    "color 1.2:100",
    "color 0.1:100",
    "color 1:100",
    "color 011:100",
]


def build_topo(tgen):
    tgen.add_router("r1")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _vtysh_config(router, *commands):
    """
    Run configuration commands and return (exit status, stdout + stderr).

    TopoRouter.vtysh_cmd() drops both stderr and the exit status, which are
    exactly what is checked here, so call vtysh directly.
    """
    cmd = "vtysh -c 'configure terminal'"
    for command in commands:
        cmd += " -c {}".format(shlex.quote(command))

    rc, stdout, stderr = router.net.cmd_status(cmd, warn=False)

    return rc, stdout + stderr


def _running_config(router):
    return router.vtysh_cmd("show running-config")


def _set_clauses(router):
    output = router.vtysh_cmd("show route-map rmap json", daemon="bgpd")
    try:
        rules = json.loads(output)["bgpd"]["rmap"]["rules"]
    except (ValueError, KeyError):
        return {"unexpected output": output}

    return {rule["sequenceNumber"]: sorted(rule["setClauses"]) for rule in rules}


def _check_unchanged(router, baseline_config, what):
    config = _running_config(router)
    if config != baseline_config:
        diff = "\n".join(
            difflib.unified_diff(
                baseline_config.splitlines(),
                config.splitlines(),
                "before",
                "after",
                lineterm="",
            )
        )
        pytest.fail("{} changed the running configuration:\n{}".format(what, diff))

    set_clauses = _set_clauses(router)
    assert (
        set_clauses == EXPECTED_SET_CLAUSES
    ), "{} changed the installed route-map rules: {}".format(what, set_clauses)


def test_bgp_extcommunity_initial_config():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _check_loaded():
        set_clauses = _set_clauses(r1)
        if set_clauses != EXPECTED_SET_CLAUSES:
            return "route-map rules not installed yet: {}".format(set_clauses)

        config = _running_config(r1)
        if (
            "bgp extcommunity-list standard nt-list seq 5 permit nt 192.168.1.1:0"
            not in config
        ):
            return "extcommunity-list not configured yet"

        return None

    test_func = functools.partial(_check_loaded)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "Initial configuration not loaded: {}".format(result)


@pytest.mark.parametrize("seq", [10, 20], ids=["existing-rule", "no-rule"])
@pytest.mark.parametrize(
    "kind,value",
    MALFORMED_SET_VALUES,
    ids=["{}-{}".format(k, v) for k, v in MALFORMED_SET_VALUES],
)
def test_bgp_route_map_set_extcommunity_malformed(kind, value, seq):
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    baseline = _running_config(r1)
    what = "'set extcommunity {} {}' in route-map rmap permit {}".format(
        kind, value, seq
    )

    rc, output = _vtysh_config(
        r1,
        "route-map rmap permit {}".format(seq),
        "set extcommunity {} {}".format(kind, value),
    )

    assert rc != 0, "{} was accepted (exit status 0):\n{}".format(what, output)
    assert (
        "Malformed extcommunity {} value".format(kind) in output
    ), "{} was not rejected by validation:\n{}".format(what, output)

    _check_unchanged(r1, baseline, what)


@pytest.mark.parametrize("value", MALFORMED_EXTCOMMUNITY_LIST_VALUES)
def test_bgp_extcommunity_list_malformed(value):
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    baseline = _running_config(r1)
    what = "'bgp extcommunity-list standard nt-list permit {}'".format(value)

    rc, output = _vtysh_config(
        r1, "bgp extcommunity-list standard nt-list permit {}".format(value)
    )

    assert rc != 0, "{} was accepted (exit status 0):\n{}".format(what, output)
    assert (
        "Malformed community-list value" in output
    ), "{} was not rejected:\n{}".format(what, output)

    _check_unchanged(r1, baseline, what)


def test_bgp_extcommunity_valid_config_still_accepted():
    """
    Make sure the validation does not reject the well-formed values, which
    would make every negative test above pass trivially.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    rc, output = _vtysh_config(
        r1,
        "route-map rmap permit 20",
        "set extcommunity rt 192.168.1.1:100 192.168.100.100:100",
        "set extcommunity soo 65001:200",
        "set extcommunity nt 10.0.0.1:0 10.0.0.2:0",
        "set extcommunity color 00:300",
        "exit",
        "bgp extcommunity-list standard nt-list seq 10 permit nt 10.0.0.1:0",
    )
    assert rc == 0, "Valid configuration was rejected:\n{}".format(output)

    assert _set_clauses(r1)[20] == [
        "extcommunity color 00:300",
        "extcommunity nt 10.0.0.1:0 10.0.0.2:0",
        "extcommunity rt 192.168.1.1:100 192.168.100.100:100",
        "extcommunity soo 65001:200",
    ]
    assert (
        "bgp extcommunity-list standard nt-list seq 10 permit nt 10.0.0.1:0"
        in _running_config(r1)
    )


def check_r1_route(ext_community):
    tgen = get_topogen()
    r1 = tgen.gears["r1"]

    if ext_community is None:
        expected_ext_community = None
    else:
        expected_ext_community = {"string": ext_community}
    expected = {
        "prefix": "10.10.10.1/32",
        "paths": [
            {
                "valid": True,
                "extendedCommunity": expected_ext_community,
            }
        ],
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        "show bgp ipv4 unicast 10.10.10.1/32 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, '"r1" 10.10.10.1/32 has not the expected extended community'


def check_r1_route_map(rmap_name, set_clauses):
    tgen = get_topogen()
    r1 = tgen.gears["r1"]

    expected = {
        "bgpd": {
            rmap_name: {
                "rules": [
                    {
                        "sequenceNumber": 10,
                        "setClauses": ["__ordered__"] + set_clauses,
                    }
                ]
            }
        }
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        r1,
        f"show route-map {rmap_name} json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), f'"r1" route-map {rmap_name} has not the expected set clauses'


def test_bgp_color_converge():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("r1, check 10.10.10.1/32 is originated without extended community")
    check_r1_route(None)


def test_bgp_color_without_co_bits():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    logger.info("r1, set extcommunity color without CO bits")
    r1.vtysh_cmd(
        """
configure terminal
route-map COLOR permit 10
 set extcommunity color 100
"""
    )

    check_r1_route_map("COLOR", ["extcommunity color 100"])

    logger.info("r1, check the color is encoded with CO bits 00")
    check_r1_route("Color:00:100")


def test_bgp_color_with_co_bits():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    logger.info("r1, set extcommunity color with all the CO bits values")
    r1.vtysh_cmd(
        """
configure terminal
route-map COLOR permit 10
 set extcommunity color 00:200 01:300 10:400 11:4294967295
"""
    )

    check_r1_route_map(
        "COLOR", ["extcommunity color 00:200 01:300 10:400 11:4294967295"]
    )

    logger.info("r1, check the colors are encoded with their CO bits")
    check_r1_route("Color:00:200 Color:01:300 Color:10:400 Color:11:4294967295")


def test_bgp_color_mixed_co_bits():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    logger.info("r1, set extcommunity color with and without CO bits")
    r1.vtysh_cmd(
        """
configure terminal
route-map COLOR permit 10
 set extcommunity color 500 10:600
"""
    )

    check_r1_route_map("COLOR", ["extcommunity color 500 10:600"])

    logger.info("r1, check the colors are encoded")
    check_r1_route("Color:00:500 Color:10:600")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
