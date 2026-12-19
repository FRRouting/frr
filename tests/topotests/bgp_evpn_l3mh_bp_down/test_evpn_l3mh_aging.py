# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

from contextlib import ExitStack, contextmanager, nullcontext

import pytest

from lib import evpn_packets, linux

from bgp_evpn_l3mh import l3mh_topology as l3mh
from lib.l3mh_netlink import (
    NEIGH_ADD,
    NEIGH_DELETE,
    NUD_FAILED,
    NUD_PROBE,
    check_fdb_delete,
    check_probe,
    check_static_fdb,
    observe_failure,
    observe_probe,
    watch_binding,
)
from .support import PORT, PROTECTION, VID, events, expect_kernel_binding, send_arp
from .support import start_topology as setup_module
from .support import stop_topology as teardown_module

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def test_port_events_probe_without_deleting_neighbor_or_pin(events):
    owner, peer, _ = events.leaves
    reaches, fails = (events.binding(number) for number in (171, 172))
    entries = (reaches, fails)
    for entry in entries:
        events.learn(owner, entry)
    events.settle()
    version = l3mh._local_rt2_version(owner, reaches[0])
    assert version is not None
    for entry in entries:
        expect_kernel_binding(peer, entry, "PERMANENT", extern_learn=True, pinned=True)

    with ExitStack() as trace:
        port_down = [trace.enter_context(watch_binding(peer, entry)) for entry in entries]
        events.flap("down")
        for entry in entries:
            expect_kernel_binding(peer, entry, "PROBE", extern_learn=False)
            expect_kernel_binding(owner, entry, "PERMANENT", extern_learn=True, pinned=True)

    with ExitStack() as trace:
        port_up = [trace.enter_context(watch_binding(owner, entry)) for entry in entries]
        events.flap("up")
        for entry in entries:
            expect_kernel_binding(owner, entry, "PROBE", extern_learn=False)
            assert events.status(entry, "PROBE")["l3mhState"] == "validation-pending"
            assert events.route(owner, entry)

    with check_static_fdb(owner, reaches):
        send_arp(owner, reaches, "host1-eth0")
        events.settle()
    assert events.status(reaches, "REACHABLE")["l3mhState"] == "local-dynamic"
    assert events.pinned(reaches)
    assert events.route(owner, reaches)
    assert l3mh._local_rt2_version(owner, reaches[0]) == version
    with check_static_fdb(owner, reaches):
        events.arp(owner, reaches, "stale")
        events.settle()
    assert events.pinned(reaches) and events.route(owner, reaches)

    with observe_failure(owner, fails), check_fdb_delete(owner, fails, deleted=True):
        events.arp(owner, fails, "failed")
        events.settle()
    assert not events.pinned(fails)
    assert not events.route(owner, fails)

    for changes in (*port_down, *port_up):
        neighbor_ops = [(op, state) for fdb, op, state in changes if not fdb]
        assert (NEIGH_ADD, NUD_PROBE) in neighbor_ops, changes
        assert (NEIGH_ADD, NUD_FAILED) not in neighbor_ops, changes
        assert all(op != NEIGH_DELETE for _, op, _ in changes), changes


@contextmanager
def answer_nd_probe(entry, member):
    host = l3mh.get_topogen().gears["host1"]
    ip, mac, _ = entry
    with evpn_packets.wait_for_probe_reply(host, member, ip, mac) as respond:
        yield
        respond()


@pytest.mark.parametrize("events", ("ipv6",), indirect=True)
@pytest.mark.parametrize("protected", (False, True), ids=("unprotected", "protected"))
def test_nd_unicast_handoff_and_port_up_validation(events, protected):
    owner, peer, other = events.leaves
    if not protected:
        owner.vtysh_cmd(
            f"configure terminal\ninterface {PORT}\n no {PROTECTION}", raises=True
        )
    entry = events.binding(168)
    events.learn(owner, entry)
    events.settle()
    assert events.route(owner, entry)
    for leaf in (peer, other):
        events.status(entry, "PERMANENT", leaf)
        assert l3mh._mac_static_pinned(leaf, entry[1], VID)

    with answer_nd_probe(entry, "host1-eth1"):
        events.flap("down")
        detail = events.status(entry, "PERMANENT")
        assert detail["l3mhState"] == "handoff-wait", detail
        assert detail["timerState"] == "down-peering", detail
        assert events.pinned(entry) and events.route(owner, entry)
        for leaf in (peer, other):
            events.status(entry, "PROBE", leaf)
            assert l3mh._mac_static_pinned(leaf, entry[1], VID)
            assert not events.route(leaf, entry, owner)
    events.settle()
    assert events.status(entry, "REACHABLE", peer)["l3mhState"] == "local-dynamic"
    assert l3mh._mac_static_pinned(peer, entry[1], VID)
    assert events.route(peer, entry, owner) and not events.route(owner, entry)
    for leaf in (owner, other):
        detail = events.status(entry, "PERMANENT", leaf)
        assert detail["l3mhState"] == "peer-sync-protected", detail
        assert detail["peerOrigin"] == l3mh.LEAF_LO[peer.name], detail
        assert detail["timerState"] == "inactive", detail
        assert l3mh._mac_static_pinned(leaf, entry[1], VID)
    assert not events.route(other, entry, peer)

    with answer_nd_probe(entry, "host1-eth0"):
        events.flap("up")
        detail = events.status(entry, "PROBE")
        assert detail["l3mhState"] == "validation-pending", detail
        assert events.pinned(entry) and not events.route(owner, entry)
    events.settle()
    assert events.status(entry, "REACHABLE")["l3mhState"] == "local-dynamic"
    assert events.route(owner, entry) and events.pinned(entry)


@pytest.mark.parametrize("shared", (False, True), ids=("sole-pin-user", "shared-pin"))
def test_real_unicast_reply_resolves_only_the_receiving_leaf(events, shared):
    owner, receiver, observer = events.leaves
    tgen = l3mh.get_topogen()
    host = tgen.gears["host1"]
    entry = events.binding(135)
    late = events.binding(139)
    sibling = events.binding(140, entry[1])
    companion = events.binding(156, entry[1])
    for binding in (entry, late):
        events.learn(owner, binding)
    events.settle()
    assert events.route(owner, entry)
    for leaf in (receiver, observer):
        events.status(entry, "PERMANENT", leaf)

    speaker = (
        l3mh._raw_evpn_peer(receiver, tgen.gears["leaf3"], sibling[1], sibling[0])
        if shared
        else nullcontext()
    )
    with speaker as send, evpn_packets.wait_for_probe_reply(
        host, "host1-eth1", entry[0], entry[1]
    ) as respond:
        if shared:
            send(f"announce 0 {l3mh.L3VNI}")
            events.settle()
            events.status(sibling, "PERMANENT", receiver)
        events.flap("down")
        for leaf in (receiver, observer):
            events.status(entry, "PROBE", leaf)
            assert not events.route(leaf, entry, owner)
        assert l3mh._mac_static_pinned(receiver, entry[1], VID)
        if not shared:
            events.arp(receiver, companion)
        with check_static_fdb(receiver, entry):
            respond()
            events.settle()
        assert events.route(receiver, entry)
        assert l3mh._mac_static_pinned(receiver, entry[1], VID)
        if shared:
            events.status(sibling, "PERMANENT", receiver)
        else:
            events.status(companion, "REACHABLE", receiver)
            assert events.route(receiver, companion)

    events.settle()
    assert events.route(receiver, entry)
    events.status(entry, "REACHABLE", receiver)
    detail = events.status(entry, "PERMANENT", observer)
    assert detail.get("peerOrigin") == l3mh.LEAF_LO[receiver.name], detail
    assert not events.route(observer, entry, receiver)

    # A late reply on the other leg cannot change an installed permanent ARP.
    send_arp(observer, entry, "host1-eth2", mac="02:00:00:00:01:ff")
    events.settle()
    events.status(entry, "PERMANENT", observer)
    assert l3mh._mac_static_pinned(observer, entry[1], VID)
    assert not events.route(observer, entry, receiver)

    # A late reply can still learn once a failed probe has left a dynamic slot.
    events.status(late, "PROBE", receiver)
    with observe_failure(receiver, late), check_fdb_delete(
        receiver, late, deleted=True
    ):
        events.arp(receiver, late, "failed")
        events.settle()
    assert not events.route(receiver, late)
    assert not l3mh._mac_static_pinned(receiver, late[1], VID)
    # A unicast reply needs an existing neighbor slot. Reopen the dynamic
    # probe slot explicitly so the kernel's garbage collector cannot pick
    # which receive path the packet takes.
    events.arp(receiver, late, "probe")
    send_arp(receiver, late, "host1-eth1")
    events.settle()
    events.status(late, "REACHABLE", receiver)
    assert events.route(receiver, late)


@pytest.mark.parametrize(
    "events,fdb_start,first",
    (
        pytest.param("ipv4", "existing-fdb", 180, id="existing-fdb"),
        pytest.param("ipv4", "missing-fdb", 184, id="missing-fdb"),
        pytest.param("ipv4", "shared-static", 188, id="shared-static"),
        ("ipv6", "existing-fdb", 192),
    ),
    indirect=("events",),
)
def test_kernel_aging_and_fallback_during_ordinary_probe(events, fdb_start, first):
    owner, peer, _ = events.leaves
    aging, idle, static, idle_with_peer = (
        events.binding(i) for i in range(first, first + 4)
    )
    svi = f"vlan{VID}"
    sysctl = f"net.{events.family}.neigh.{svi}"
    delay = f"{sysctl}.delay_first_probe_time"
    original = linux.sysctl_get(owner, delay)
    try:
        # Hold DELAY until the explicit PROBE update.
        linux.sysctl_set(owner, delay, "60")
        for entry in (aging, idle, idle_with_peer):
            events.learn(owner, entry)
        events.learn(peer, static)
        events.settle()
        events.status(aging, "REACHABLE")
        events.status(static, "PERMANENT")
        assert events.pinned(static)
        assert events.route(owner, aging) and events.route(owner, idle)
        assert aging[1] in linux.bridge_fdb_show(owner, PORT)

        for entry in (aging, idle, idle_with_peer):
            events.arp(owner, entry, "stale")
            events.status(entry, "STALE")
        # Drive neighbor aging directly and check the MAC is still usable.
        assert aging[1] in linux.bridge_fdb_show(owner, PORT)
        evpn_packets.use_neighbor(owner, l3mh.VRF, aging[0])
        events.status(aging, "DELAY")
        events.arp(owner, aging, "probe")
        events.status(aging, "PROBE")

        with check_probe(owner, aging):
            events.arp(peer, aging)
            events.arp(peer, idle_with_peer)
            l3mh._relearn_local_fdb(peer, aging[1], leaves=events.leaves)
            events.fdb(peer, idle_with_peer)
            events.settle()
        detail = events.status(aging, "PROBE")
        assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
        assert events.route(owner, aging) and events.route(peer, aging)
        detail = events.status(idle_with_peer, "STALE")
        assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
        assert events.route(owner, idle_with_peer)

        missing_fdb = fdb_start == "missing-fdb"
        if missing_fdb:
            for entry in (aging, idle_with_peer, idle):
                events.fdb(owner, entry, "del")
            events.settle()
            fdb = linux.bridge_fdb_show(owner, PORT)
            assert idle[1] not in fdb and not events.route(owner, idle)
            assert not events.status(idle, "STALE").get("peerActive")
            for entry, state in ((aging, "PROBE"), (idle_with_peer, "STALE")):
                assert entry[1] not in fdb
                assert not events.route(owner, entry)
                assert events.route(peer, entry, owner)
                detail = events.status(entry, state)
                assert detail.get("peerActive"), detail

        siblings = ()
        if fdb_start == "shared-static":
            siblings = (
                events.binding(170, aging[1]),
                events.binding(171, idle_with_peer[1]),
            )
            for sibling in siblings:
                events.arp(peer, sibling)
            events.settle()
            for sibling in siblings:
                events.status(sibling, "PERMANENT")
                assert events.pinned(sibling) and events.route(peer, sibling)
            events.status(aging, "PROBE")
            events.status(idle_with_peer, "STALE")

        with ExitStack() as observers:
            for sibling in siblings:
                observers.enter_context(
                    check_static_fdb(owner, sibling, permanent_arp=True)
                )
            if missing_fdb:
                idle_changes = observers.enter_context(watch_binding(owner, idle))
            events.status(idle, "STALE")
            events.arp(owner, aging, "failed")
            # A kernel delete reports the same event to Zebra as idle GC.
            for entry in (idle, idle_with_peer):
                events.delete_arp(owner, entry)
            events.settle()
        detail = events.status(aging, "PERMANENT")
        assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
        assert events.pinned(aging) and not events.route(owner, aging)
        if missing_fdb:
            assert not any(fdb for fdb, _, _ in idle_changes), idle_changes
        for sibling in siblings:
            events.status(sibling, "PERMANENT")
            assert events.pinned(sibling) and events.route(peer, sibling)
        events.status(idle)
        assert not events.route(owner, idle)
        assert (idle[1] in linux.bridge_fdb_show(owner, PORT)) is not missing_fdb
        detail = events.status(idle_with_peer, "PERMANENT")
        assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
        assert events.pinned(idle_with_peer) and not events.route(owner, idle_with_peer)
        events.status(static, "PERMANENT")
        assert events.pinned(static) and events.route(peer, static)
    finally:
        linux.sysctl_set(owner, delay, original)


@pytest.mark.parametrize(
    "trigger", ("rt1-withdrawal", "rt1-withdrawal-shared", "last-rt2-withdrawal")
)
def test_probe_failure_and_kernel_delete(events, trigger):
    owner, peer, _ = events.leaves
    retained = trigger != "last-rt2-withdrawal"
    shared = trigger == "rt1-withdrawal-shared"
    source, receiver = (owner, peer) if retained else (peer, owner)
    codes = {
        "rt1-withdrawal": 148,
        "rt1-withdrawal-shared": 157,
        "last-rt2-withdrawal": 141,
    }
    entry = events.binding(codes[trigger])
    sibling = events.binding(158, entry[1])
    events.learn(source, entry)
    events.settle()
    events.status(entry, "PERMANENT", receiver)
    # The sibling's RT-2 must stay usable independently of the failed link.
    speaker = (
        l3mh._raw_evpn_peer(
            receiver, l3mh.get_topogen().gears["leaf3"], sibling[1], sibling[0]
        )
        if shared
        else nullcontext()
    )
    with speaker as send:
        if shared:
            send(f"announce 0 {l3mh.L3VNI}")
            events.settle()
            events.status(sibling, "PERMANENT", receiver)
        with observe_probe(receiver, entry):
            if retained:
                linux.link_state(owner, PORT, "down")
            else:
                events.delete_arp(source, entry)
        events.status(entry, "PROBE", receiver)
        with observe_failure(receiver, entry):
            events.arp(receiver, entry, "failed")
            events.settle()
        if shared:
            events.status(sibling, "PERMANENT", receiver)
        assert l3mh._mac_static_pinned(receiver, entry[1], VID) is shared
        assert (entry[1] in linux.bridge_fdb_show(receiver, PORT)) is shared
        assert not events.route(receiver, entry)
        assert bool(events.route(source, entry, receiver)) is retained
        linux.neighbor_delete(receiver, entry[0], f"vlan{VID}", check=False)
        events.settle()
        events.status(entry, leaf=receiver)
        if shared:
            events.status(sibling, "PERMANENT", receiver)
            assert l3mh._mac_static_pinned(receiver, entry[1], VID)
        assert not events.route(receiver, entry)
        assert bool(events.route(source, entry, receiver)) is retained


def test_real_reply_during_ordinary_aging_keeps_or_restores_rt2(events):
    owner = events.owner
    keep, relearn = (events.binding(i) for i in (142, 143))
    for entry in (keep, relearn):
        events.learn(owner, entry)
    events.settle()
    version = l3mh._local_rt2_version(owner, keep[0])
    assert version is not None and events.route(owner, relearn)

    for entry in (keep, relearn):
        events.arp(owner, entry, "probe")
        events.status(entry, "PROBE")
    events.fdb(owner, relearn, "del")
    events.settle()
    assert not events.route(owner, relearn)
    assert l3mh._local_rt2_version(owner, keep[0]) == version

    for entry in (keep, relearn):
        send_arp(owner, entry, "host1-eth0")
    events.settle()
    for entry in (keep, relearn):
        events.status(entry, "REACHABLE")
        assert events.route(owner, entry)
    assert l3mh._local_rt2_version(owner, keep[0]) == version


@pytest.mark.parametrize("events", ("ipv4", "ipv6"), indirect=True)
def test_retained_port_up_probe_failure_and_kernel_delete(events):
    owner = events.owner
    entry = events.binding(162)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    events.status(entry, "PERMANENT")
    assert events.pinned(entry) and events.route(owner, entry)
    with observe_probe(owner, entry):
        linux.link_state(owner, PORT, "up")
    events.status(entry, "PROBE")
    assert events.route(owner, entry)
    with observe_failure(owner, entry):
        events.arp(owner, entry, "failed")
        events.settle()
    assert not events.route(owner, entry)
    assert entry[1] not in linux.bridge_fdb_show(owner, PORT)
    # The kernel may collect the failed entry before the readback.
    kernel = linux.neighbor_show(owner, entry[0], f"vlan{VID}").split()
    assert not kernel or "FAILED" in kernel, kernel
    linux.neighbor_delete(owner, entry[0], f"vlan{VID}", check=False)
    events.settle()
    assert not events.status(entry).get("ip")
    assert not events.route(owner, entry)


@pytest.mark.parametrize("source", ("retained", "peer-backed"))
def test_port_up_validation_with_wire_replies(events, source):
    owner, peer, _ = events.leaves
    retained = source == "retained"
    shared, solo = (events.binding(i) for i in (149, 150))
    sibling = events.binding(151, shared[1])
    companion = events.binding(152, solo[1])
    entries = (shared, solo)
    for entry in entries:
        events.learn(owner if retained else peer, entry)
    events.settle()
    versions = {entry: l3mh._local_rt2_version(owner, entry[0]) for entry in entries}
    assert all((version is not None) is retained for version in versions.values())

    events.flap("down")
    for entry in entries:
        events.status(entry, "PERMANENT")
        assert events.pinned(entry)
    events.flap("up")
    for entry in entries:
        detail = events.status(entry, "PROBE")
        assert detail.get("timerState") == "inactive", detail
        assert bool(events.route(owner, entry)) is retained
        assert events.pinned(entry)

    events.learn(peer, sibling)
    events.arp(owner, companion)
    events.settle()
    events.status(sibling, "PERMANENT")
    events.status(companion, "REACHABLE")
    assert events.pinned(shared) and events.route(owner, companion)

    with check_static_fdb(owner, shared), check_static_fdb(owner, solo):
        for entry in entries:
            send_arp(owner, entry, "host1-eth0")
        events.settle()
    for entry in entries:
        detail = events.status(entry, "REACHABLE")
        assert detail.get("l3mhState") == "local-dynamic", detail
        assert events.route(owner, entry)
        if retained:
            assert l3mh._local_rt2_version(owner, entry[0]) == versions[entry]
        else:
            assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
    assert events.pinned(shared) and events.pinned(solo)
    events.status(sibling, "PERMANENT")
    events.status(companion, "REACHABLE")
    assert events.route(owner, companion)
