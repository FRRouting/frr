# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

import time
from pathlib import Path

import pytest

from lib import linux

from bgp_evpn_l3mh import l3mh_topology as l3mh
from lib.l3mh_netlink import check_probe, observe_failure

from .support import HOLD_SECONDS, VID, events
from .support import start_topology as setup_module
from .support import stop_topology as teardown_module

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def test_peer_ready_and_peer_arriving_while_port_is_down(events):
    owner, peer, _ = events.leaves
    ready, late = (events.binding(i) for i in (101, 102))
    for entry in (ready, late):
        events.learn(owner, entry)
    events.settle()
    events.arp(peer, ready)
    l3mh._relearn_local_fdb(peer, ready[1], leaves=events.leaves)
    events.settle()
    assert events.route(owner, ready) and events.route(peer, ready)
    assert events.route(owner, late)

    log = Path(owner.logdir) / owner.name / "zebra.log"
    offset = log.stat().st_size
    owner.vtysh_cmd("configure terminal\ndebug zebra evpn mh l3vni-neigh", raises=True)
    before_down = time.monotonic()
    try:
        events.flap("down")
        with log.open(encoding="utf-8") as stream:
            stream.seek(offset)
            transitions = stream.read()
        assert (
            f"event down-peering-start next handoff-wait ip {late[0]} " in transitions
        )
        assert (
            f"event down-peering-start next handoff-wait ip {ready[0]} "
            not in transitions
        )
    finally:
        owner.vtysh_cmd(
            "configure terminal\nno debug zebra evpn mh l3vni-neigh", raises=True
        )
    detail = events.expect_status(ready, "PERMANENT", pinned=True)
    assert detail.get("l3mhState") == "peer-sync-protected", detail
    assert detail.get("timerState") == "inactive", detail
    assert not events.route(owner, ready)
    detail = events.expect_status(late, "PERMANENT", pinned=True)
    assert detail.get("timerState") == "down-peering", detail
    hours, minutes, seconds = (
        int(part) for part in detail["timerRemaining"].split(":")
    )
    remaining = 3600 * hours + 60 * minutes + seconds
    assert (
        HOLD_SECONDS - (time.monotonic() - before_down) - 1 <= remaining <= HOLD_SECONDS
    )
    assert events.route(owner, late)

    events.learn(peer, late)
    events.settle()
    detail = events.expect_status(late, "PERMANENT", pinned=True)
    assert detail.get("l3mhState") == "peer-sync-protected", detail
    assert detail.get("timerState") == "inactive", detail
    assert not events.route(owner, late)
    assert events.route(peer, late)


def test_retained_validation_with_pins_and_mobility(events):
    owner, peer, _ = events.leaves
    resolved, pending, shared, moved, failed, fallback = (
        events.binding(i) for i in range(103, 109)
    )
    moved_mac = events.binding(110)
    entries = (resolved, pending, shared, moved, failed, fallback, moved_mac)
    sibling = events.binding(109, shared[1])
    new_vlan = events.binding(106, moved[1], VID + 1)
    new_mac = events.binding(110, "02:00:00:00:01:ff")
    for entry in entries:
        events.learn(owner, entry)
    events.settle()

    events.flap("down")
    events.flap("up")
    for entry in entries:
        events.expect_status(entry, "PROBE", pinned=True)
        assert events.route(owner, entry)

    events.learn(peer, sibling)
    events.settle()
    events.expect_status(sibling, "PERMANENT", pinned=True)
    events.arp(owner, resolved)
    events.arp(owner, shared)
    events.arp(owner, new_vlan)
    events.arp(owner, new_mac)
    events.learn(peer, fallback)
    events.settle()
    assert events.status(resolved, "REACHABLE").get("l3mhState") == "local-dynamic"
    assert events.status(pending, "PROBE").get("l3mhState") == "validation-pending"
    assert events.pinned(resolved) and events.pinned(pending)
    assert events.route(owner, resolved) and events.route(owner, pending)
    assert events.status(shared, "REACHABLE").get("l3mhState") == "local-dynamic"
    assert events.pinned(shared) and events.route(owner, shared)
    assert not events.route(owner, moved) and not events.route(owner, new_vlan)
    assert not events.route(owner, moved_mac) and not events.route(owner, new_mac)
    assert events.route(peer, fallback)

    events.arp(owner, pending)
    events.fdb(owner, new_vlan)
    events.fdb(owner, new_mac)
    with observe_failure(owner, failed):
        events.arp(owner, failed, "failed")
        events.arp(owner, fallback, "failed")
        events.arp(owner, moved, "failed")
        events.settle()
    for entry in (resolved, pending, new_vlan, new_mac):
        assert events.status(entry, "REACHABLE").get("l3mhState") == "local-dynamic"
        assert events.route(owner, entry)
    assert events.pinned(resolved) and events.pinned(pending)
    assert not events.route(owner, moved)
    assert not events.route(owner, moved_mac)
    assert not events.pinned(moved)
    assert not events.pinned(moved_mac)
    failed_entry = linux.neighbor_show(owner, failed[0], f"vlan{VID}")
    assert not failed_entry or "FAILED" in failed_entry, failed_entry
    assert not events.pinned(failed)
    assert not events.route(owner, failed)
    events.expect_status(fallback, "PERMANENT", pinned=True)
    assert not events.route(owner, fallback)

    l3mh._es2_bond_add(owner)
    try:
        linux.bridge_fdb(
            owner, "replace", "l3mhes2", resolved[1], VID, flags=("dynamic",)
        )
        events.settle()
        assert events.route(owner, resolved)["esi"] == l3mh.ES2_ID
        assert events.status(resolved, "REACHABLE")["macOwnership"] != "sync-static"
        assert resolved[1] in linux.bridge_fdb_show(owner, "l3mhes2", vlan=VID)
    finally:
        l3mh._es2_bond_del(owner)


def test_peer_static_validation_shared_mac_and_fallback_changes(events):
    owner, peer, other = events.leaves
    shared, replacement, unbacked, deferred, timeout = (
        events.binding(i) for i in (111, 112, 113, 115, 165)
    )
    sibling = events.binding(114, shared[1])
    entries = (shared, replacement, unbacked, deferred, timeout)
    for entry in entries:
        events.learn(peer, entry)
    events.settle()
    for entry in entries:
        events.expect_status(entry, "PERMANENT")

    events.flap("down")
    events.flap("up")
    for entry in entries:
        events.status(entry, "PROBE")
        assert not events.route(owner, entry)

    events.learn(peer, sibling)
    with check_probe(owner, replacement), check_probe(owner, timeout):
        for entry in (replacement, timeout):
            events.arp(other, entry)
        events.settle()
        for entry in (replacement, timeout):
            events.fdb(other, entry)
        events.settle()
    for entry in (replacement, timeout):
        assert events.route(peer, entry, owner) and events.route(other, entry, owner)
        detail = events.status(entry, "PROBE")
        assert detail.get("peerOrigin") == l3mh.LEAF_LO[other.name], detail
    events.expect_status(sibling, "PERMANENT", pinned=True)
    events.arp(owner, shared)
    events.arp(owner, deferred)
    with check_probe(owner, replacement), check_probe(owner, timeout):
        for entry in (replacement, timeout):
            events.arp(other, entry, "failed")
        events.arp(peer, unbacked, "failed")
        events.settle()
    events.status(shared, "REACHABLE")
    assert events.route(owner, shared) and events.pinned(shared)
    for entry in (replacement, timeout):
        assert not events.route(other, entry, owner) and events.route(
            peer, entry, owner
        )
        detail = events.status(entry, "PROBE")
        assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
    detail = events.status(unbacked, "PROBE")
    assert not detail.get("peerPresent"), detail

    detail = events.status(deferred, "REACHABLE")
    assert detail.get("l3mhState") == "local-dynamic", detail
    assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
    assert events.route(owner, deferred) and events.pinned(deferred)
    events.arp(owner, timeout, "failed")
    events.settle()
    detail = events.expect_status(timeout, "PERMANENT", pinned=True)
    assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
    assert not events.route(owner, timeout)

    events.flap("down")
    events.expect_status(unbacked, pinned=False)
    assert not events.route(owner, unbacked)
    events.expect_status(replacement, "PERMANENT", pinned=True)
    assert not events.route(owner, replacement)
