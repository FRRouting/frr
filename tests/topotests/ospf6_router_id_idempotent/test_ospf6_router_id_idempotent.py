#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Ensure OSPFv3 router-id configuration is non-disruptive if the
effective router-id does not change (FRR issue #24690).

r1 --- r2, with each router advertising a loopback /128.  r1 has a
zebra router-id equal to its initial explicitly configured OSPFv3 ID.
"""

import os
import re
import shlex
import sys
import time
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.ospf6d]

OLD_ID = "10.0.0.1"
NEW_ID = "10.0.0.11"
PEER_ID = "10.0.0.2"
HINT = 'clear ipv6 ospf6 process'
SET_OLD = "ospf6 router-id " + OLD_ID
SET_NEW = "ospf6 router-id " + NEW_ID
UNSET = "no ospf6 router-id"
SET_ZERO = "ospf6 router-id 0.0.0.0"


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.gears["r1"].add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _configure(router, command):
    return router.cmd_raises(
        "vtysh -c 'configure terminal' -c 'router ospf6' -c "
        + shlex.quote(command)
        + " -c 'end'"
    )


def _effective(router):
    return router.vtysh_cmd("show ipv6 ospf6 json", isjson=True).get("routerId")


def _configured(router):
    config = router.vtysh_cmd("show running-config")
    match = re.search(r"^\s*ospf6 router-id (\S+)\s*$", config, re.MULTILINE)
    return match.group(1) if match else None


def _full_age(router, router_id):
    data = router.vtysh_cmd("show ipv6 ospf6 neighbor json", isjson=True)
    for neighbor in data.get("neighbors", []):
        if neighbor.get("neighborId") == router_id and neighbor.get("state") == "Full":
            duration = neighbor["duration"]
            hours, minutes, seconds = map(int, duration.split(":"))
            return hours * 3600 + minutes * 60 + seconds
    return None


def _router_lsas(router, router_id):
    output = router.vtysh_cmd("show ipv6 ospf6 database router self-originate")
    lsas = {}
    for line in output.splitlines():
        fields = line.split()
        # Type, LSId, AdvRouter, Age, SeqNum, Payload
        if len(fields) >= 5 and fields[0] == "Rtr" and fields[2] == router_id:
            lsas[fields[1]] = (int(fields[3]), fields[4])
    return lsas


def _advertised_lsas(router, router_id):
    """Use the full LSDB dump, including LSAs with no summary payload."""
    data = router.vtysh_cmd("show ipv6 ospf6 database dump json", isjson=True)
    lsas = {}
    for scope in (
        "areaScopedLinkStateDb",
        "interfaceScopedLinkStateDb",
        "asScopedLinkStateDb",
    ):
        lsas[scope] = [
            lsa
            for database in data[scope]
            for lsa in database["lsa"]
            if lsa["advertisingRouter"] == router_id
        ]
    return lsas


def _assert_advertised_lsas(router, router_id):
    lsas = _advertised_lsas(router, router_id)
    assert lsas["areaScopedLinkStateDb"], lsas
    assert lsas["interfaceScopedLinkStateDb"], lsas


def _stale_lsas(router, old_id):
    stale = _advertised_lsas(router, old_id)
    return stale if any(stale.values()) else None


def _assert_old_lsas_flushed(r2, old_id, new_id):
    _assert_advertised_lsas(r2, new_id)
    _, stale = topotest.run_and_expect(
        partial(_stale_lsas, r2, old_id), None, count=60, wait=1
    )
    assert stale is None, "Stale LSAs for {} on neighbor: {}".format(old_id, stale)


def _configure_zebra(router, router_id):
    router.cmd_raises(
        "vtysh -c 'configure terminal' -c "
        + shlex.quote("ip router-id " + router_id)
        + " -c 'end'"
    )
    config = router.vtysh_cmd("show running-config")
    assert re.search(
        r"^ip router-id " + re.escape(router_id) + r"$", config, re.MULTILINE
    )


def _learned_route(router, address):
    output = router.cmd_raises("ip -6 route show proto ospf")
    return any(
        line.split()[0] in (address, address + "/128")
        for line in output.splitlines()
        if line.strip()
    )


def _snapshot(r1, r2, router_id):
    return {
        "effective": _effective(r1),
        "r1_full_age": _full_age(r1, PEER_ID),
        "r2_full_age": _full_age(r2, router_id),
        "lsas": _router_lsas(r1, router_id),
        "r1_route": _learned_route(r1, "2001:db8:2::1"),
        "r2_route": _learned_route(r2, "2001:db8:1::1"),
    }


def _ready(r1, r2, router_id, minimum_age=8):
    snap = _snapshot(r1, r2, router_id)
    if (
        snap["effective"] == router_id
        and snap["r1_full_age"] is not None
        and snap["r1_full_age"] >= minimum_age
        and snap["r2_full_age"] is not None
        and snap["r2_full_age"] >= minimum_age
        and snap["r1_route"]
        and snap["r2_route"]
        and snap["lsas"]
        and all(5 <= age < 3500 for age, _ in snap["lsas"].values())
    ):
        return None
    return snap


def _wait_ready(r1, r2, router_id):
    _, result = topotest.run_and_expect(
        partial(_ready, r1, r2, router_id), None, count=60, wait=1
    )
    assert result is None, "Lab did not converge: {}".format(result)


def _prepare(r1, r2, static):
    # Restore the same starting state independently, including after a failure.
    _configure(r1, SET_OLD if static else UNSET)
    if _effective(r1) != OLD_ID:
        r1.vtysh_cmd("clear ipv6 ospf6 process", raises=True)
    _wait_ready(r1, r2, OLD_ID)
    assert _configured(r1) == (OLD_ID if static else None)
    return _snapshot(r1, r2, OLD_ID)


def _assert_unchanged(r1, r2, before):
    # Sample immediately and across several Hello intervals; compare the
    # established adjacency uptime, not just eventual reconvergence.
    for _ in range(7):
        after = _snapshot(r1, r2, OLD_ID)
        assert after["effective"] == OLD_ID, after
        for key in ("r1_full_age", "r2_full_age"):
            assert after[key] is not None, "Adjacency lost: {}".format(after)
            assert after[key] >= before[key], "Adjacency restarted: {}".format(after)
        assert after["r1_route"] and after["r2_route"], "Route lost: {}".format(after)
        assert {k: v[1] for k, v in after["lsas"].items()} == {
            k: v[1] for k, v in before["lsas"].items()
        }, "Router-LSA changed: before={} after={}".format(before, after)
        time.sleep(0.5)


@pytest.mark.parametrize(
    "start_static, pending, command, expected_static",
    [
        (True, False, SET_OLD, OLD_ID),
        (False, False, UNSET, None),
        (False, False, SET_OLD, OLD_ID),
        (True, False, UNSET, None),
        (True, False, SET_ZERO, None),
        (True, True, SET_OLD, OLD_ID),
        (False, True, UNSET, None),
    ],
    ids=[
        "repeat-static",
        "repeat-no-router-id",
        "dynamic-to-static-same-id",
        "static-to-dynamic-same-id",
        "zero-router-id",
        "cancel-pending-static",
        "cancel-pending-dynamic",
    ],
)
def test_ospf6_router_id_idempotent(start_static, pending, command, expected_static):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = _prepare(r1, r2, start_static)
    if pending:
        output = _configure(r1, SET_NEW)
        assert HINT in output, output
        assert _configured(r1) == NEW_ID
        _assert_unchanged(r1, r2, before)
    output = _configure(r1, command)
    assert HINT not in output, output
    assert _configured(r1) == expected_static
    _assert_unchanged(r1, r2, before)


def test_real_router_id_change_requires_clear():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = _prepare(r1, r2, True)
    output = _configure(r1, SET_NEW)
    assert HINT in output, output
    assert _configured(r1) == NEW_ID
    _assert_unchanged(r1, r2, before)
    _assert_advertised_lsas(r2, OLD_ID)
    r1.vtysh_cmd("clear ipv6 ospf6 process", raises=True)
    _wait_ready(r1, r2, NEW_ID)
    assert _configured(r1) == NEW_ID
    _assert_old_lsas_flushed(r2, OLD_ID, NEW_ID)


def test_real_router_id_change_without_full_neighbor():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    _prepare(r1, r2, True)
    r2.link_enable("r2-eth0", False)
    try:
        _, result = topotest.run_and_expect(
            partial(_full_age, r1, PEER_ID), None, count=30, wait=1
        )
        assert result is None, "r1 still has a Full neighbor"
        output = _configure(r1, SET_NEW)
        assert HINT not in output, output
        assert _effective(r1) == NEW_ID
        assert _configured(r1) == NEW_ID
        output = _configure(r1, UNSET)
        assert HINT not in output, output
        assert _effective(r1) == OLD_ID
        assert _configured(r1) is None
    finally:
        r2.link_enable("r2-eth0", True)
    _wait_ready(r1, r2, OLD_ID)


def test_zebra_router_id_change_masked_by_static():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = _prepare(r1, r2, True)
    try:
        _configure_zebra(r1, NEW_ID)
        _assert_unchanged(r1, r2, before)
        # Unsetting the static ID exposes the zebra update, proving
        # that it was received even though it did not reset the process.
        output = _configure(r1, UNSET)
        assert HINT in output, output
        assert _configured(r1) is None
        _assert_unchanged(r1, r2, before)
        output = _configure(r1, SET_OLD)
        assert HINT not in output, output
        _assert_unchanged(r1, r2, before)
    finally:
        _configure_zebra(r1, OLD_ID)
        _prepare(r1, r2, True)


def test_zebra_router_id_change_requires_clear():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = _prepare(r1, r2, False)
    try:
        _configure_zebra(r1, NEW_ID)
        _assert_unchanged(r1, r2, before)
        _assert_advertised_lsas(r2, OLD_ID)
        r1.vtysh_cmd("clear ipv6 ospf6 process", raises=True)
        _wait_ready(r1, r2, NEW_ID)
        assert _configured(r1) is None
        _assert_old_lsas_flushed(r2, OLD_ID, NEW_ID)
    finally:
        _configure_zebra(r1, OLD_ID)
        _prepare(r1, r2, True)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
