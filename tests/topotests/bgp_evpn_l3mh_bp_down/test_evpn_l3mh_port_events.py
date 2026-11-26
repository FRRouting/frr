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
    detail = events.status(ready, "PERMANENT")
    assert detail.get("l3mhState") == "peer-sync-protected", detail
    assert detail.get("timerState") == "inactive", detail
    assert events.pinned(ready) and not events.route(owner, ready)
    detail = events.status(late, "PERMANENT")
    assert detail.get("timerState") == "down-peering", detail
    hours, minutes, seconds = (
        int(part) for part in detail["timerRemaining"].split(":")
    )
    remaining = 3600 * hours + 60 * minutes + seconds
    assert (
        HOLD_SECONDS - (time.monotonic() - before_down) - 1 <= remaining <= HOLD_SECONDS
    )
    assert events.pinned(late) and events.route(owner, late)

    events.learn(peer, late)
    events.settle()
    detail = events.status(late, "PERMANENT")
    assert detail.get("l3mhState") == "peer-sync-protected", detail
    assert detail.get("timerState") == "inactive", detail
    assert events.pinned(late) and not events.route(owner, late)
    assert events.route(peer, late)


def test_retained_validation_learning_orders_and_mobility(events):
    owner, peer, _ = events.leaves
    arp_first, mac_first, shared, moved, failed, fallback = (
        events.binding(i) for i in range(103, 109)
    )
    moved_mac = events.binding(110)
    entries = (arp_first, mac_first, shared, moved, failed, fallback, moved_mac)
    sibling = events.binding(109, shared[1])
    new_vlan = events.binding(106, moved[1], VID + 1)
    new_mac = events.binding(110, "02:00:00:00:01:ff")
    for entry in entries:
        events.learn(owner, entry)
    events.settle()

    events.flap("down")
    events.flap("up")
    for entry in entries:
        events.status(entry, "PROBE")
        assert events.route(owner, entry)
        assert not events.pinned(entry)

    events.learn(peer, sibling)
    events.settle()
    events.status(sibling, "PERMANENT")
    assert events.pinned(shared)
    events.arp(owner, arp_first)
    events.fdb(owner, mac_first)
    events.arp(owner, shared)
    events.arp(owner, new_vlan)
    events.arp(owner, new_mac)
    events.learn(peer, fallback)
    events.settle()
    for entry in (arp_first, mac_first):
        detail = events.status(entry, "REACHABLE" if entry == arp_first else "PROBE")
        assert detail.get("l3mhState") == "validation-pending", detail
        assert events.route(owner, entry)
    assert events.status(shared, "REACHABLE").get("l3mhState") == "local-dynamic"
    assert events.pinned(shared) and events.route(owner, shared)
    assert not events.route(owner, moved) and not events.route(owner, new_vlan)
    assert not events.route(owner, moved_mac) and not events.route(owner, new_mac)
    assert events.route(peer, fallback)

    events.fdb(owner, arp_first)
    events.arp(owner, mac_first)
    events.fdb(owner, new_vlan)
    events.fdb(owner, new_mac)
    with observe_failure(owner, failed):
        events.arp(owner, failed, "failed")
        events.arp(owner, fallback, "failed")
        events.arp(owner, moved, "failed")
        events.settle()
    for entry in (arp_first, mac_first, new_vlan, new_mac):
        assert events.status(entry, "REACHABLE").get("l3mhState") == "local-dynamic"
        assert events.route(owner, entry)
    assert not events.route(owner, moved)
    assert not events.route(owner, moved_mac)
    failed_entry = linux.neighbor_show(owner, failed[0], f"vlan{VID}")
    assert not failed_entry or "FAILED" in failed_entry, failed_entry
    assert not events.pinned(failed)
    assert not events.route(owner, failed)
    events.status(fallback, "PERMANENT")
    assert events.pinned(fallback) and not events.route(owner, fallback)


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
        events.status(entry, "PERMANENT")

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
    events.status(sibling, "PERMANENT")
    assert events.pinned(shared)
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
    assert detail.get("l3mhState") == "validation-pending", detail
    assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
    assert not events.route(owner, deferred)
    events.fdb(owner, deferred)
    events.arp(owner, timeout, "failed")
    events.settle()
    assert events.status(deferred, "REACHABLE").get("l3mhState") == "local-dynamic"
    assert events.route(owner, deferred)
    detail = events.status(timeout, "PERMANENT")
    assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
    assert events.pinned(timeout) and not events.route(owner, timeout)

    events.flap("down")
    events.status(unbacked)
    assert not events.pinned(unbacked) and not events.route(owner, unbacked)
    events.status(replacement, "PERMANENT")
    assert events.pinned(replacement) and not events.route(owner, replacement)
