# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

from pathlib import Path

import pytest

from bgp_evpn_l3mh import l3mh_topology as l3mh
from lib import linux, topotest
from lib.l3mh_netlink import (
    NEIGH_ADD,
    NUD_PERMANENT,
    NUD_PROBE,
    check_fdb_delete,
    check_probe,
    check_static_fdb,
    has_dynamic_fdb,
    observe_failure,
    observe_probe,
    resolve_neighbor,
    watch_binding,
)
from lib.topogen import get_frrdir

from .support import (
    PORT,
    PROTECTION,
    VID,
    es_rd,
    events,
    kernel_binding_mismatch,
    per_es_route_targets,
    send_arp,
    start_topology,
)
from .support import stop_topology as teardown_module

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def setup_module(module):
    topotest.require_frr_module("l3mh_test", "dev-build", get_frrdir())
    daemons = {name: [("zebra", "-M l3mh_test"), "bgpd"] for name in ("leaf1", "leaf2")}
    try:
        start_topology(module, daemons=daemons)
        for name in daemons:
            leaf = l3mh.get_topogen().gears[name]
            status = leaf.vtysh_cmd(
                "show l3mh-test status", daemon="zebra", raises=True
            )
            assert status.strip() == "L3MH test gates ready"
    except Exception:
        tgen = l3mh.get_topogen()
        if tgen is not None:
            teardown_module()
        raise


def control(leaf, command):
    return leaf.vtysh_cmd(f"test zebra l3mh {command}", daemon="zebra", raises=True)


@pytest.mark.parametrize(
    ("events", "ordering"),
    (
        ("ipv4", "hold"),
        ("ipv6", "hold"),
        ("ipv4", "port-up"),
        ("ipv4", "expiry"),
        ("ipv4", "peer-takeover"),
        ("ipv4", "probe-queued"),
        ("ipv4", "probe-queued-failed"),
    ),
    indirect=("events",),
)
def test_fdb_flush_resolution_during_l3mh_hold(events, ordering):
    owner, peer, _ = events.leaves
    owner.vtysh_cmd(
        f"configure terminal\ninterface {PORT}\n no {PROTECTION}", raises=True
    )
    entry = events.binding(170)
    events.learn(owner, entry)
    events.settle()
    version = l3mh._local_rt2_version(owner, entry[0])
    assert version is not None

    events.flap("down")
    assert not kernel_binding_mismatch(
        owner, entry, "PERMANENT", extern_learn=True, pinned=True
    )
    assert events.status(entry, "PERMANENT")["l3mhState"] == "handoff-wait"
    queued_probe = ordering.startswith("probe-queued")
    if queued_probe:
        control(owner, f"arm before-probe {entry[0]}")
        events.flap("up")
        control(owner, "held-existing-only before")
    elif ordering != "hold":
        control(owner, f"arm after-read {entry[0]}")

    with watch_binding(owner, entry) as changes:
        resolve_neighbor(owner, entry)
        events.settle()
    assert (0, NEIGH_ADD, 0) in changes, changes

    if ordering == "hold":
        assert (0, NEIGH_ADD, NUD_PERMANENT) in changes, changes
        assert not kernel_binding_mismatch(
            owner, entry, "PERMANENT", extern_learn=True, pinned=True
        )
        assert events.status(entry, "PERMANENT")["timerState"] == "down-peering"
        if events.family == "ipv4":
            with check_probe(owner, entry):
                control(owner, f"stale-failed {entry[0]}")
                events.settle()
    elif queued_probe:
        events.status(entry, "INCOMPLETE")
        if ordering == "probe-queued-failed":
            with observe_failure(owner, entry):
                events.arp(owner, entry, "failed")
                events.settle()
            assert l3mh._local_rt2_version(owner, entry[0]) == version
        control(owner, "release before")
        events.settle()
        assert not kernel_binding_mismatch(owner, entry, "PROBE", extern_learn=False)
        assert l3mh._local_rt2_version(owner, entry[0]) == version
        return
    else:
        control(owner, "held after")
        events.status(entry, "INCOMPLETE")
        if ordering == "expiry":
            control(owner, f"immediate-expiry {entry[0]}")
            events.settle()
            events.status(entry)
            assert not events.route(owner, entry)
            control(owner, "release after")
            events.settle()
            events.status(entry)
            assert not events.route(owner, entry)
            return
        if ordering == "peer-takeover":
            events.learn(peer, entry)
            events.settle()
            detail = events.status(entry, "PERMANENT")
            assert detail["l3mhState"] == "peer-sync-protected", detail
            with check_probe(owner, entry):
                control(owner, "release after")
                events.settle()
            assert not events.route(owner, entry)
            assert events.route(peer, entry, owner)
            return

    assert l3mh._local_rt2_version(owner, entry[0]) == version
    events.flap("up")
    if ordering == "port-up":
        detail = events.status(entry, "INCOMPLETE")
        assert detail["l3mhState"] == "validation-pending", detail
        assert detail["timerState"] == "inactive", detail
        assert l3mh._local_rt2_version(owner, entry[0]) == version
        control(owner, "release after")
        events.settle()
    assert not kernel_binding_mismatch(owner, entry, "PROBE", extern_learn=False)
    assert l3mh._local_rt2_version(owner, entry[0]) == version


@pytest.mark.parametrize("new_owner", ("local", "expired", "peer"))
def test_late_retained_repair_preserves_current_neighbor(events, new_owner):
    owner, peer, other = events.leaves
    owner.vtysh_cmd(
        f"configure terminal\ninterface {PORT}\n no {PROTECTION}", raises=True
    )
    entry = events.binding(172)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    assert events.status(entry, "PERMANENT")["l3mhState"] == "handoff-wait"

    control(owner, f"arm before-repair {entry[0]}")
    resolve_neighbor(owner, entry)
    events.settle()
    control(owner, "held before")
    events.status(entry, "INCOMPLETE")

    if new_owner == "local":
        for leaf in (peer, other):
            events.arp(leaf, entry, "failed")
        events.settle()
        control(owner, f"arm after-read {entry[0]}")
        with observe_failure(owner, entry):
            events.arp(owner, entry, "failed")
            events.settle()
        control(owner, "held after")

        with watch_binding(owner, entry) as changes:
            events.flap("up")
            assert events.status(entry, "FAILED")["l3mhState"] == "validation-pending"
            send_arp(owner, entry, "host1-eth0")
            events.settle()
            l3mh._relearn_local_fdb(owner, entry[1], leaves=events.leaves)
            assert events.status(entry, "REACHABLE")["l3mhState"] == "local-dynamic"
            control(owner, "release after")
            events.settle()
            for leaf in (peer, other):
                events.status(entry, "PERMANENT", leaf)
            assert events.route(owner, entry)
            version = l3mh._local_rt2_version(owner, entry[0])
            assert version is not None
            control(owner, "release before")
            events.settle()
        assert (0, NEIGH_ADD, NUD_PROBE) not in changes, changes
        assert not kernel_binding_mismatch(owner, entry, "STALE", extern_learn=False)
        assert l3mh._local_rt2_version(owner, entry[0]) == version
        return

    if new_owner == "expired":
        control(owner, f"immediate-expiry {entry[0]}")
        events.settle()
        events.status(entry)
    else:
        replacement = events.binding(172, "02:00:00:00:07:40")
        events.learn(peer, replacement)
        events.settle()
        detail = events.status(replacement, "PERMANENT")
        assert detail["l3mhState"] == "peer-sync-protected", detail

    control(owner, "release before")
    events.settle()
    assert not events.route(owner, entry)
    if new_owner == "expired":
        events.status(entry)
    else:
        events.status(replacement, "PERMANENT")
        assert events.route(peer, replacement, owner)


def test_failure_after_port_up_probe_execution_is_applied_on_completion(events):
    owner = events.owner
    entry = events.binding(171)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    control(owner, f"arm after-probe {entry[0]}")
    events.flap("up")
    control(owner, "held-existing-only after")
    events.status(entry, "PROBE")
    with observe_failure(owner, entry):
        events.arp(owner, entry, "failed")
        events.settle()
    assert events.route(owner, entry)
    control(owner, "release after")
    events.settle()
    assert not events.route(owner, entry)


@pytest.mark.parametrize("events", ("ipv4", "ipv6"), indirect=True)
def test_rt1_restore_recovers_retained_rt2_without_readvertisement(events):
    owner, peer, other = events.leaves
    retained, withdrawn = (events.binding(i) for i in (166, 167))
    for entry in (retained, withdrawn):
        events.learn(owner, entry)
    events.settle()
    version = l3mh._local_rt2_version(owner, retained[0])
    assert version is not None
    events.status(retained, "PERMANENT", leaf=peer)
    events.status(withdrawn, "PERMANENT", leaf=peer)

    events.flap("down")
    with observe_failure(peer, retained):
        events.arp(peer, retained, "failed")
        events.arp(peer, withdrawn, "failed")
        control(owner, f"immediate-expiry {withdrawn[0]}")
        events.settle()
    assert not events.route(owner, withdrawn)

    events.flap("up")
    assert events.status(retained, "PROBE")["l3mhState"] == "validation-pending"
    events.status(retained, "PERMANENT", leaf=peer)
    assert not events.status(retained, "PROBE", leaf=other).get("peerRt1Lost")
    events.arp(other, retained, "failed")
    events.settle()
    for leaf in (peer, other):
        detail = events.status(retained, "PERMANENT", leaf=leaf)
        assert detail["peerOrigin"] == l3mh.LEAF_LO[owner.name], detail
        assert l3mh._mac_static_pinned(leaf, retained[1], retained[2])
    assert l3mh._local_rt2_version(owner, retained[0]) == version
    assert not events.route(owner, withdrawn)
    assert "PERMANENT" not in linux.neighbor_show(
        peer, withdrawn[0], f"vlan{withdrawn[2]}"
    )
    events.learn(owner, retained)
    events.settle()
    assert events.status(retained, "REACHABLE")["l3mhState"] == "local-dynamic"
    assert l3mh._local_rt2_version(owner, retained[0]) == version


@pytest.mark.parametrize("events", ("ipv4", "ipv6"), indirect=True)
def test_restored_peer_rt1_completes_down_port_handoff(events):
    owner, peer, _ = events.leaves
    entry = events.binding(173)
    ip, mac, _ = entry
    origin = l3mh.LEAF_LO[peer.name]
    events.fdb(owner, entry)
    events.arp(owner, entry, "stale")
    events.settle()
    events.arp(peer, entry)
    l3mh._relearn_local_fdb(peer, mac, leaves=events.leaves)
    events.settle()
    version = l3mh._local_rt2_version(peer, ip)
    assert version is not None
    before = events.status(entry, "STALE")
    assert before["l3mhState"] == "local-dynamic", before
    assert before["peerOrigin"] == origin, before
    assert not before.get("peerRt1Lost"), before

    with l3mh._withdraw_rt1(peer, "192.168.2.1", "192.168.5.1"):
        events.settle()
        invalid = events.status(entry, "STALE")
        assert invalid.get("peerRt1Lost"), invalid
        assert events.route(peer, entry, owner)
        events.flap("down")
        retained = events.status(entry, "PERMANENT")
        assert retained["l3mhState"] == "handoff-wait", retained
        assert retained["timerState"] == "down-peering", retained
        assert events.pinned(entry) and events.route(owner, entry)

    events.settle()
    restored = events.status(entry, "PERMANENT")
    assert restored["peerOrigin"] == origin, restored
    assert not restored.get("peerRt1Lost"), restored
    assert l3mh._local_rt2_version(peer, ip) == version
    assert restored["l3mhState"] == "peer-sync-protected", restored
    assert restored["timerState"] == "inactive", restored
    assert events.pinned(entry)
    assert not events.route(owner, entry)
    assert events.route(peer, entry, owner)


def test_peer_rt2_installs_when_local_mac_missing(events):
    owner, peer, _ = events.leaves
    entry = events.binding(244)
    events.learn(owner, entry)
    events.settle()
    assert events.route(owner, entry)
    events.fdb(owner, entry, "del")
    events.settle()
    events.status(entry, "REACHABLE")
    assert not events.route(owner, entry) and not events.pinned(entry)
    events.learn(peer, entry)
    events.settle()
    assert events.route(peer, entry, owner)
    events.status(entry, "PERMANENT")
    assert events.pinned(entry)


def test_peer_rt2_is_cached_during_local_probe_without_mac(events):
    owner, peer, _ = events.leaves
    entry = events.binding(254)
    events.learn(owner, entry)
    events.settle()
    events.fdb(owner, entry, "del")
    events.arp(owner, entry, "probe")
    events.settle()
    assert not events.route(owner, entry)
    events.learn(peer, entry)
    events.settle()
    assert events.route(peer, entry, owner)
    assert events.status(entry, "PROBE")["type"] == "local"
    assert not events.pinned(entry)
    events.arp(owner, entry, "failed")
    events.settle()
    events.status(entry, "PERMANENT")
    assert events.pinned(entry)


@pytest.mark.parametrize("protected", (False, True), ids=("unprotected", "protected"))
def test_early_fdb_and_old_arp_notifications_during_hold(events, protected):
    owner = events.owner
    if not protected:
        owner.vtysh_cmd(
            f"configure terminal\ninterface {PORT}\n no {PROTECTION}", raises=True
        )
    early, alone = (events.binding(i) for i in (120, 121))
    for entry in (early, alone):
        events.learn(owner, entry)
    events.settle()
    assert events.route(owner, early) and events.route(owner, alone)

    events.fdb(owner, alone, "del")
    events.settle()
    assert not events.route(owner, alone)
    detail = events.status(alone, "REACHABLE")
    assert detail.get("l3mhState") != "handoff-wait", detail

    control(owner, f"early-fdb {early[0]}")
    events.settle()
    assert events.route(owner, early) and events.pinned(early)
    assert events.status(early, "PERMANENT").get("l3mhState") == "handoff-wait"

    control(owner, f"old-arp {early[0]}")
    control(owner, f"arm before-repair {early[0]}")
    linux.neighbor_delete(owner, early[0], f"vlan{VID}")
    events.settle()
    control(owner, "held-create-only before")
    events.status(early)
    control(owner, "release before")
    events.settle()
    entry = events.status(early, "PERMANENT")
    assert entry.get("timerState") == "down-peering", entry
    assert events.route(owner, early) and events.pinned(early)


def test_rt2_withdrawal_and_replacement_rt1_loss_during_queued_probe(events):
    owner, peer, other = events.leaves
    withdrawn, replaced = (events.binding(i) for i in (122, 123))
    failed = events.binding(131)
    events.learn(peer, withdrawn)
    events.learn(peer, failed)
    events.learn(other, replaced)
    events.settle()
    for entry in (withdrawn, replaced, failed):
        events.status(entry, "PERMANENT")

    control(owner, f"old-withdraw {withdrawn[0]}")
    control(owner, f"replacement-loss {replaced[0]} {l3mh.LEAF_LO[peer.name]}")
    events.settle()
    assert not events.status(withdrawn, "PROBE").get("peerPresent")
    detail = events.status(replaced, "PROBE")
    assert detail.get("peerRt1Lost"), detail
    assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
    assert events.pinned(withdrawn) and events.pinned(replaced)
    # The gate exercises Zebra directly. Withdraw the real RT-1 before
    # testing the BGP withdrawal so its surviving spine path is ineligible.
    peer_rd = es_rd(peer)
    with l3mh._withdraw_rt1(peer, "192.168.2.1", "192.168.5.1"):
        events.settle()
        routes = owner.vtysh_cmd("show bgp l2vpn evpn route type 1 json", isjson=True)
        assert not per_es_route_targets(routes, peer_rd)
        assert events.status(failed, "PROBE").get("peerRt1Lost")
        with observe_failure(owner, failed):
            events.arp(owner, failed, "failed")
            events.settle()
        detail = owner.vtysh_cmd(
            f"show evpn arp-cache vni {l3mh.L3VNI} ip {failed[0]} json", isjson=True
        )
        assert not detail.get("ip"), detail
        with watch_binding(owner, failed) as changes:
            linux.neighbor_delete(peer, failed[0], f"vlan{VID}")
            events.settle()
        assert (0, NEIGH_ADD, NUD_PROBE) not in changes, changes
        assert not events.route(peer, failed, owner)
        failure = linux.neighbor_show(owner, failed[0], f"vlan{VID}")
        assert not failure or "FAILED" in failure, failure
        assert not events.pinned(failed)


def test_recovered_neighbor_reprobes_after_in_place_result_is_released(events):
    owner = events.owner
    entry = events.binding(126)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    control(owner, f"arm after-probe {entry[0]}")
    events.flap("up")
    control(owner, "held-existing-only after")
    events.status(entry, "PROBE")

    events.flap("down")
    events.status(entry, "PERMANENT")
    events.flap("up")
    detail = events.status(entry, "PERMANENT")
    assert detail["l3mhState"] == "validation-pending", detail
    assert events.route(owner, entry)

    control(owner, "release after")
    events.settle()
    events.status(entry, "PROBE")
    assert events.route(owner, entry)


def test_peer_validation_keeps_static_arp_until_zebra_probes(events):
    owner, peer, _ = events.leaves
    entry = events.binding(154)
    events.learn(peer, entry)
    events.settle()
    events.status(entry, "PERMANENT")
    events.flap("down")
    control(owner, f"arm before-probe {entry[0]}")
    events.flap("up")
    control(owner, "held before")

    send_arp(owner, entry, "host1-eth0")
    events.settle()
    events.status(entry, "PERMANENT")
    assert events.pinned(entry) and not events.route(owner, entry)

    control(owner, "release before")
    events.settle()
    detail = events.status(entry, "PROBE")
    assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
    assert events.pinned(entry) and not events.route(owner, entry)


@pytest.mark.parametrize("backed", (True, False), ids=("fallback", "unbacked"))
def test_reflap_cancels_held_peer_validation_result(events, backed):
    owner, peer, _ = events.leaves
    entry = events.binding(166 if backed else 167)
    events.learn(peer, entry)
    events.settle()
    events.status(entry, "PERMANENT")
    events.flap("down")
    control(owner, f"arm after-probe {entry[0]}")
    events.flap("up")
    control(owner, "held-existing-only after")
    detail = events.status(entry, "PROBE")
    assert detail.get("l3mhState") == "validation-pending", detail
    assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
    if not backed:
        events.arp(peer, entry, "failed")
        events.settle()
        assert not events.status(entry, "PROBE").get("peerPresent")

    def check_canceled():
        detail = events.status(entry, "PERMANENT" if backed else None)
        if backed:
            assert detail.get("peerOrigin") == l3mh.LEAF_LO[peer.name], detail
        else:
            assert not detail.get("l3mhState"), detail
        assert events.pinned(entry) is backed
        assert bool(events.route(peer, entry, owner)) is backed
        assert not events.route(owner, entry)

    events.flap("down")
    check_canceled()
    with watch_binding(owner, entry) as changes:
        control(owner, "release after")
        events.settle()
    assert not changes, changes
    check_canceled()


def test_vlan_move_releases_only_its_old_validation_pin(events):
    owner = events.owner
    speaker = l3mh.get_topogen().gears["leaf3"]
    old = events.binding(168)
    moved = events.binding(168, old[1], VID + 1)
    sibling = events.binding(169, old[1])
    events.learn(owner, old)
    events.settle()
    events.flap("down")
    control(owner, f"arm before-probe {old[0]}")
    events.flap("up")
    control(owner, "held before")
    detail = events.status(old, "PERMANENT")
    assert detail.get("l3mhState") == "validation-pending", detail
    assert events.pinned(old) and events.route(owner, old)
    # Keep the sibling's advertisement independent of the moving IP's FDB
    # on the other leaf. They share the old VLAN pin on the receiver.
    with l3mh._raw_evpn_peer(owner, speaker, sibling[1], sibling[0]) as send:
        send(f"announce 0 {l3mh.L3VNI}")
        events.settle()
        events.status(sibling, "PERMANENT")

        with check_static_fdb(owner, old):
            events.arp(owner, moved)
            events.settle()
            assert not events.route(owner, old) and not events.route(owner, moved)
            events.fdb(owner, moved)
            events.settle()
            assert events.route(owner, moved) and has_dynamic_fdb(owner, moved)
            control(owner, "release before")
            events.settle()
        events.status(old)
        events.status(moved, "REACHABLE")
        events.status(sibling, "PERMANENT")
        assert events.pinned(sibling) and events.route(owner, moved)

        send("withdraw")
        events.settle()
        events.status(sibling, "PROBE")
        assert events.pinned(sibling)
        events.arp(owner, sibling, "failed")
        events.settle()
        assert not events.pinned(sibling)
        assert has_dynamic_fdb(owner, moved) and events.route(owner, moved)


def test_retained_probe_failure_keeps_pin_for_other_static_ip(events):
    owner, peer, _ = events.leaves
    entry = events.binding(163)
    sibling = events.binding(164, entry[1])
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    events.status(entry, "PERMANENT")
    assert events.pinned(entry) and events.route(owner, entry)

    control(owner, f"arm before-probe {entry[0]}")
    events.flap("up")
    control(owner, "held before")
    events.learn(peer, sibling)
    events.settle()
    events.status(sibling, "PERMANENT")
    assert events.pinned(sibling) and events.route(peer, sibling)
    detail = events.status(entry, "PERMANENT")
    assert detail.get("l3mhState") == "validation-pending", detail
    assert not detail.get("peerPresent") and events.route(owner, entry)

    with check_fdb_delete(owner, entry):
        with observe_probe(owner, entry):
            control(owner, "release before")
        events.status(entry, "PROBE")
        assert events.route(owner, entry)
        with observe_failure(owner, entry):
            events.arp(owner, entry, "failed")
            events.settle()
        assert not events.route(owner, entry)
        linux.neighbor_delete(owner, entry[0], f"vlan{VID}", check=False)
        events.settle()
        events.status(entry)
        assert not events.route(owner, entry)
    events.status(sibling, "PERMANENT")
    assert events.pinned(sibling) and events.route(peer, sibling)


@pytest.mark.parametrize("events", ("ipv4", "ipv6"), indirect=True)
def test_expiry_keeps_mac_pinned_for_other_retained_ip(events):
    owner, peer, _ = events.leaves
    expired = events.binding(159)
    retained = events.binding(160, expired[1], family="ipv4")
    events.learn(owner, expired)
    events.arp(owner, retained)
    events.settle()
    assert events.route(owner, expired) and events.route(owner, retained)

    events.flap("down")
    for entry in (expired, retained):
        detail = events.status(entry, "PERMANENT")
        assert detail.get("timerState") == "down-peering", detail
    assert events.pinned(expired)
    version = l3mh._local_rt2_version(owner, retained[0])
    assert version is not None

    assert events.route(owner, expired, peer)
    events.status(expired, "PROBE", peer)
    with check_fdb_delete(owner, retained), check_probe(peer, expired):
        control(owner, f"immediate-expiry {expired[0]}")
        events.settle()
    events.status(expired)
    assert not events.route(owner, expired)
    assert not events.route(owner, expired, peer)
    assert not events.status(expired, "PROBE", peer).get("peerPresent")
    detail = events.status(retained, "PERMANENT")
    assert detail.get("timerState") == "down-peering", detail
    assert events.pinned(retained) and events.route(owner, retained)
    assert l3mh._local_rt2_version(owner, retained[0]) == version

    with check_fdb_delete(owner, retained, deleted=True):
        control(owner, f"immediate-expiry {retained[0]}")
        events.settle()
    events.status(retained)
    assert not events.pinned(retained) and not events.route(owner, retained)

    with check_probe(peer, expired):
        events.flap("up")
    routes = peer.vtysh_cmd("show bgp l2vpn evpn route type 1 json", isjson=True)
    assert per_es_route_targets(routes, es_rd(owner))
    assert not events.status(expired, "PROBE", peer).get("peerPresent")


def test_expiry_fdb_delete_completion_preserves_fresh_dynamic_mac(events):
    owner = events.owner
    entry = events.binding(161)
    events.learn(owner, entry)
    events.settle()
    assert events.route(owner, entry)

    control(owner, "immediate-expiry")
    control(owner, f"arm after-mac {entry[1]}")
    events.flap("down")
    control(owner, "held after")
    events.status(entry)
    assert not events.route(owner, entry)
    assert entry[1] not in linux.bridge_fdb_show(owner, PORT)

    events.flap("up")
    send_arp(owner, entry, "host1-eth0", request=True)
    events.settle()
    assert events.status(entry, "STALE").get("l3mhState") == "local-dynamic"
    version = l3mh._local_rt2_version(owner, entry[0])
    assert version is not None and events.route(owner, entry)
    assert entry[1] in linux.bridge_fdb_show(owner, PORT)
    assert not events.pinned(entry)
    control(owner, "held after")

    control(owner, "release after")
    events.settle()
    assert events.status(entry, "STALE").get("l3mhState") == "local-dynamic"
    assert l3mh._local_rt2_version(owner, entry[0]) == version
    assert events.route(owner, entry) and not events.pinned(entry)
    assert entry[1] in linux.bridge_fdb_show(owner, PORT)


@pytest.mark.parametrize(
    "first_learn",
    ("local-first", "peer-first", "peer-first-timeout", "peer-first-while-down"),
)
def test_expiry_completion_after_fresh_binding(events, first_learn):
    owner, peer, _ = events.leaves
    local_first = first_learn == "local-first"
    first = owner if local_first else peer
    codes = {
        "local-first": 127,
        "peer-first": 128,
        "peer-first-timeout": 155,
        "peer-first-while-down": 144,
    }
    entry = events.binding(codes[first_learn])
    events.learn(owner, entry)
    events.settle()
    assert events.route(owner, entry)
    events.status(entry, "PERMANENT", peer)
    rd = es_rd(owner)

    def peer_rt1():
        routes = peer.vtysh_cmd("show bgp l2vpn evpn route type 1 json", isjson=True)
        return per_es_route_targets(routes, rd)

    control(owner, f"arm after-delete {entry[0]}")
    if local_first:
        control(peer, f"arm after-probe {entry[0]}")
    events.flap("down")
    assert not peer_rt1()
    if local_first:
        control(peer, "held after")
    control(owner, f"immediate-expiry {entry[0]}")
    events.settle()
    control(owner, "held after")
    assert not events.route(owner, entry)
    assert not peer_rt1()
    events.status(entry)

    if first_learn != "peer-first-while-down":
        events.flap("up")
        assert peer_rt1()
        events.status(entry)
        assert not events.route(owner, entry)
        if local_first:
            # The original RT-2 withdrew before RT-1 was restored. The
            # receiver still has a probe result waiting for Zebra.
            assert not events.route(owner, entry, peer)
            control(peer, "held after")
            events.status(entry, "PROBE", peer)
            control(peer, "release after")
            events.settle()
            events.status(entry, "PROBE", peer)
    if local_first:
        send_arp(owner, entry, "host1-eth0", request=True)
    else:
        events.learn(peer, entry)
    events.settle()
    state = "STALE" if local_first else "PERMANENT"
    events.status(entry, state)
    assert events.route(first, entry)
    control(owner, "release after")
    events.settle()
    events.status(entry, state)
    assert events.route(first, entry)
    assert events.pinned(entry) is not local_first

    if local_first:
        version = l3mh._local_rt2_version(owner, entry[0])
        events.arp(peer, entry)
        l3mh._relearn_local_fdb(peer, entry[1], leaves=events.leaves)
        events.settle()
        assert events.route(peer, entry)
        assert events.status(entry, state).get("l3mhState") == "local-dynamic"
        assert has_dynamic_fdb(owner, entry)
        assert l3mh._local_rt2_version(owner, entry[0]) == version
        return
    if first_learn == "peer-first":
        send_arp(owner, entry, "host1-eth0")
        events.settle()
        events.status(entry, "PERMANENT")
        assert events.pinned(entry) and not events.route(owner, entry)
    assert events.route(peer, entry) and not events.route(owner, entry)
    linux.neighbor_delete(peer, entry[0], f"vlan{VID}")
    events.settle()
    events.status(entry, "PROBE")
    assert events.pinned(entry) and not events.route(peer, entry)
    if first_learn in ("peer-first-timeout", "peer-first-while-down"):
        with observe_failure(owner, entry):
            events.arp(owner, entry, "failed")
            events.settle()
        failure = linux.neighbor_show(owner, entry[0], f"vlan{VID}")
        assert not failure or "FAILED" in failure.split(), failure
        assert not events.pinned(entry) and not events.route(owner, entry)
    else:
        send_arp(owner, entry, "host1-eth0")
        events.settle()
        events.status(entry, "REACHABLE")
        assert events.pinned(entry) and events.route(owner, entry)


@pytest.mark.parametrize("replace_local", (False, True), ids=("peer", "local"))
def test_old_probe_cleanup_preserves_new_binding(events, replace_local):
    owner, peer, other = events.leaves
    entry = events.binding(145 if replace_local else 146)
    new = owner if replace_local else other
    events.learn(peer, entry)
    events.settle()
    events.status(entry, "PERMANENT")
    control(owner, f"arm after-probe {entry[0]}")
    linux.neighbor_delete(peer, entry[0], f"vlan{VID}")
    events.settle()
    control(owner, "held-existing-only after")
    events.status(entry, "PROBE")
    if replace_local:
        # Resolve on the existing pin while the probe result is still held.
        events.arp(new, entry)
    else:
        events.learn(new, entry)
    events.settle()
    state = "REACHABLE" if replace_local else "PERMANENT"
    events.status(entry, state)
    assert events.route(new, entry, peer)
    control(owner, "release after")
    events.settle()
    events.status(entry, state)
    assert events.route(new, entry, peer)
    assert events.pinned(entry)
    if replace_local:
        assert entry[1] in linux.bridge_fdb_show(owner, PORT)
        return

    # This time the old probe has failed before the replacement arrives.
    linux.neighbor_delete(other, entry[0], f"vlan{VID}")
    events.settle()
    events.status(entry, "PROBE")
    with observe_failure(owner, entry):
        events.arp(owner, entry, "failed")
        events.settle()
    events.learn(other, entry)
    events.settle()
    events.status(entry, "PERMANENT")
    assert events.pinned(entry)
    for action in ("stale-failed", "stale-gc"):
        control(owner, f"{action} {entry[0]}")
        events.settle()
        assert (
            events.status(entry, "PERMANENT").get("peerOrigin")
            == l3mh.LEAF_LO[other.name]
        )
        assert events.pinned(entry) and events.route(other, entry, owner)
        assert not events.route(owner, entry)


def test_new_static_user_before_old_fdb_delete_completion(events):
    owner, peer, _ = events.leaves
    old = events.binding(129)
    new = events.binding(130, old[1])
    companion = events.binding(147, old[1])
    events.learn(peer, old)
    events.settle()
    events.status(old, "PERMANENT")
    assert events.pinned(old)
    events.arp(owner, companion, "stale")
    events.settle()
    assert events.route(owner, companion)

    control(owner, f"arm before-mac {old[1]}")
    control(owner, f"arm after-mac {old[1]}")
    linux.neighbor_delete(peer, old[0], f"vlan{VID}")
    events.settle()
    events.status(old, "PROBE")
    assert events.pinned(old)
    events.arp(owner, old, "failed")
    events.settle()
    control(owner, "held before")
    assert events.pinned(old)
    events.learn(peer, new)
    events.settle()
    events.status(new, "PERMANENT")
    events.status(companion, "STALE")
    control(owner, "held-install before")
    control(owner, "release before")
    events.settle()
    control(owner, "held after")
    assert events.pinned(new)
    control(owner, "release after")
    events.settle()
    events.status(new, "PERMANENT")
    assert events.route(peer, new) and events.pinned(new)
    events.status(companion, "STALE")
    assert events.route(owner, companion)


@pytest.mark.parametrize("operation", ("delete", "mac"))
def test_queued_expiry_delete_followed_by_fresh_local_binding(events, operation):
    owner = events.owner
    entry = events.binding(174 if operation == "delete" else 175)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    assert events.route(owner, entry) and events.pinned(entry)
    target = entry[0] if operation == "delete" else entry[1]
    control(owner, f"arm before-{operation} {target}")
    control(owner, f"immediate-expiry {entry[0]}")
    events.settle()
    control(owner, "held before")
    assert not events.route(owner, entry)

    events.flap("up")
    if operation == "delete":
        events.delete_arp(owner, entry)
    else:
        events.fdb(owner, entry, "del")
    send_arp(owner, entry, "host1-eth0", request=True)
    events.settle()
    events.status(entry, "STALE")
    assert events.route(owner, entry) and has_dynamic_fdb(owner, entry)

    control(owner, "release before")
    events.settle()
    assert not events.route(owner, entry)
    events.status(entry, "PROBE" if operation == "delete" else "STALE")
    send_arp(owner, entry, "host1-eth0")
    events.settle()
    events.status(entry, "REACHABLE")
    assert events.route(owner, entry) and has_dynamic_fdb(owner, entry)


def test_late_kernel_notification_preserves_current_local_arp(events):
    owner = events.owner
    entry = events.binding(176)
    events.learn(owner, entry)
    events.settle()
    version = l3mh._local_rt2_version(owner, entry[0])
    assert events.route(owner, entry) and version is not None

    for event in ("stale-failed", "stale-gc"):
        control(owner, f"{event} {entry[0]}")
        events.settle()
        events.status(entry, "REACHABLE")
        assert has_dynamic_fdb(owner, entry) and events.route(owner, entry), event
        assert l3mh._local_rt2_version(owner, entry[0]) == version

    events.arp(owner, entry, "failed")
    events.settle()
    assert not events.route(owner, entry)
    send_arp(owner, entry, "host1-eth0", request=True)
    events.settle()
    assert events.route(owner, entry) and has_dynamic_fdb(owner, entry)


@pytest.mark.parametrize("action", ("release", "fail"))
def test_shared_static_pin_must_be_installed_before_local_rt2(events, action):
    owner, peer, _ = events.leaves
    local = events.binding(177 if action == "release" else 179)
    remote = events.binding(178 if action == "release" else 180, local[1])
    events.arp(owner, local)
    events.settle()
    assert not events.route(owner, local) and not events.pinned(local)

    control(owner, f"arm before-pin {local[1]}")
    events.learn(peer, remote)
    events.settle()
    control(owner, "held before")
    assert not events.pinned(local)
    assert not events.route(owner, local)

    control(owner, f"{action} before")
    events.settle()
    assert events.pinned(local) is (action == "release")
    assert bool(events.route(owner, local)) is (action == "release")
    if action == "fail":
        events.fdb(owner, local)
        events.settle()
        events.status(remote, "PERMANENT")
        assert events.route(owner, local) and events.pinned(local)


@pytest.mark.parametrize(
    "withdraw_first", (False, True), ids=("failure-first", "withdraw-first")
)
def test_existing_same_key_survivor_backs_probe_after_rt1_loss(events, withdraw_first):
    owner, selected, survivor = events.leaves
    entry = events.binding(181)
    debug = "debug bgp evpn mh l3vni-neigh"
    log = Path(owner.logdir) / owner.name / "bgpd.log"
    origin = l3mh.LEAF_LO[selected.name]
    lookup_log = f"L3MH RT-1 fallback VNI {l3mh.L3VNI} origin {origin}: "
    owner.vtysh_cmd(debug, raises=True)
    try:
        events.learn(survivor, entry)
        events.settle()
        events.arp(selected, entry)
        l3mh._relearn_local_fdb(selected, entry[1], leaves=events.leaves)
        events.settle()
        detail = events.status(entry, "PERMANENT")
        assert detail.get("peerOrigin") == origin, detail
        for leaf in (selected, survivor):
            assert events.route(leaf, entry, owner)

        offset = log.stat().st_size
        with l3mh._withdraw_rt1(selected, "192.168.2.1", "192.168.5.1"):
            events.settle()
            with log.open() as stream:
                stream.seek(offset)
                lookups = [
                    line.split(lookup_log)[1].strip()
                    for line in stream
                    if lookup_log in line
                ]
            assert lookups == ["1 lookups"], lookups
            events.status(entry, "PROBE")
            assert events.route(selected, entry, owner)
            if withdraw_first:
                with check_probe(owner, entry):
                    events.delete_arp(selected, entry)
                    events.settle()
                assert not events.route(selected, entry, owner)
                events.status(entry, "PROBE")

            events.arp(owner, entry, "failed")
            events.settle()
            detail = events.status(entry, "PERMANENT")
            assert detail.get("peerOrigin") == l3mh.LEAF_LO[survivor.name], detail
            assert events.pinned(entry) and not events.route(owner, entry)
            if not withdraw_first:
                events.delete_arp(selected, entry)
                events.settle()
                assert (
                    events.status(entry, "PERMANENT").get("peerOrigin")
                    == l3mh.LEAF_LO[survivor.name]
                )
    finally:
        owner.vtysh_cmd("no " + debug, raises=True)


def test_retained_rt2_second_spine_copy_stays_ineligible(events):
    owner, receiver, _ = events.leaves
    entry = events.binding(182)
    spine = "192.168.5.1"
    rmap = "L3MH-HOLD-SPINE"
    address_family = "router bgp 65012\n address-family l2vpn evpn\n"

    def configure(commands):
        receiver.vtysh_cmd("configure terminal\n" + commands, raises=True)

    def spines():
        routes = receiver.vtysh_cmd(
            "show bgp l2vpn evpn route detail type macip json", isjson=True
        )
        rd = f"{l3mh.LEAF_LO[owner.name]}:"
        return {
            path["peer"]["peerId"]
            for key, table in routes.items()
            if key.startswith(rd)
            for route in table.values()
            if isinstance(route, dict) and route.get("ip") == entry[0]
            for paths in route["paths"]
            for path in paths
            if path.get("valid")
        }

    configure(
        f"route-map {rmap} deny 10\n match evpn route-type macip\n exit\n"
        f"route-map {rmap} permit 20\n exit\n"
        + address_family
        + f"  neighbor {spine} route-map {rmap} in"
    )
    remove = address_family + f"  no neighbor {spine} route-map {rmap} in"
    try:
        events.learn(owner, entry)
        events.settle()
        events.status(entry, "PERMANENT", receiver)
        assert spines() == {"192.168.2.1"}
        events.flap("down")
        events.status(entry, "PROBE", receiver)
        assert events.route(owner, entry, receiver)
        with check_probe(receiver, entry):
            configure(remove)
            receiver.vtysh_cmd(f"clear bgp l2vpn evpn {spine} soft in", raises=True)
            events.settle()
            assert spines() == {"192.168.2.1", spine}
        events.status(entry, "PROBE", receiver)
        assert l3mh._mac_static_pinned(receiver, entry[1], VID)

        control(owner, f"immediate-expiry {entry[0]}")
        events.settle()
        assert not spines()
        events.flap("up")
        events.learn(owner, entry)
        events.settle()
        events.status(entry, "PERMANENT", receiver)
    finally:
        configure(remove + f"\n exit-address-family\n exit\nno route-map {rmap}")


def test_in_place_probe_executes_after_replacement_is_static(events):
    owner, old, replacement = events.leaves
    entry = events.binding(233)
    events.learn(old, entry)
    events.settle()
    events.status(entry, "PERMANENT")
    control(owner, f"arm before-probe {entry[0]}")
    events.delete_arp(old, entry)
    events.settle()
    control(owner, "held before")
    events.learn(replacement, entry)
    events.settle()
    assert (
        events.status(entry, "PERMANENT").get("peerOrigin")
        == l3mh.LEAF_LO[replacement.name]
    )
    assert events.pinned(entry) and events.route(replacement, entry, owner)
    control(owner, "release before")
    events.settle()
    assert (
        events.status(entry, "PERMANENT").get("peerOrigin")
        == l3mh.LEAF_LO[replacement.name]
    )
    assert events.pinned(entry) and events.route(replacement, entry, owner)


def test_expiry_delete_executes_after_replacement_is_static(events):
    owner, peer, _ = events.leaves
    entry = events.binding(234)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    events.status(entry, "PERMANENT")
    control(owner, f"arm before-delete {entry[0]}")
    control(owner, f"immediate-expiry {entry[0]}")
    events.settle()
    control(owner, "held before")
    assert not events.route(owner, entry)
    events.learn(peer, entry)
    events.settle()
    assert (
        events.status(entry, "PERMANENT").get("peerOrigin") == l3mh.LEAF_LO[peer.name]
    )
    control(owner, "release before")
    events.settle()
    assert (
        events.status(entry, "PERMANENT").get("peerOrigin") == l3mh.LEAF_LO[peer.name]
    )
    assert events.pinned(entry) and events.route(peer, entry, owner)


def test_expiry_reject_with_new_binding_never_reissues_delete(events):
    owner = events.owner
    entry = events.binding(249)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    control(owner, f"arm before-delete {entry[0]}")
    control(owner, f"immediate-expiry {entry[0]}")
    events.settle()
    control(owner, "held before")
    assert not events.route(owner, entry)
    events.flap("up")
    events.delete_arp(owner, entry)
    send_arp(owner, entry, "host1-eth0", request=True)
    events.settle()
    events.status(entry, "STALE")
    version = l3mh._local_rt2_version(owner, entry[0])
    assert version is not None and events.route(owner, entry)
    with check_probe(owner, entry):
        control(owner, "fail before")
        events.settle()
    events.status(entry, "STALE")
    assert l3mh._local_rt2_version(owner, entry[0]) == version


def test_expiry_delete_rejected_then_port_relearns(events):
    owner = events.owner
    entry = events.binding(235)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    events.status(entry, "PERMANENT")
    control(owner, f"arm before-delete {entry[0]}")
    control(owner, f"immediate-expiry {entry[0]}")
    events.settle()
    control(owner, "held before")
    assert not events.route(owner, entry)
    control(owner, "fail before")
    events.settle()
    events.status(entry)
    events.flap("up")
    send_arp(owner, entry, "host1-eth0", request=True)
    events.settle()
    events.status(entry, "STALE")
    assert events.route(owner, entry)


@pytest.mark.parametrize("fallback", (False, True), ids=("unbacked", "fallback"))
def test_rejected_port_up_probe_update_ends_validation(events, fallback):
    owner, peer, _ = events.leaves
    entry = events.binding(246 if fallback else 245)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    events.status(entry, "PERMANENT")
    control(owner, f"arm before-probe {entry[0]}")
    events.flap("up")
    control(owner, "held-existing-only before")
    events.status(entry, "PERMANENT")
    assert events.route(owner, entry)
    if fallback:
        events.learn(peer, entry)
        events.settle()
        assert events.route(peer, entry, owner)
    control(owner, "fail before")
    events.settle()
    assert not events.route(owner, entry)
    if fallback:
        events.status(entry, "PERMANENT")
        assert events.pinned(entry)
    else:
        assert not events.status(entry) and not events.pinned(entry)


def test_rejected_single_peer_static_install_is_not_retried(events):
    _, owner, _ = events.leaves
    speaker = l3mh.get_topogen().gears["leaf3"]
    entry = events.binding(253)
    with l3mh._raw_evpn_peer(owner, speaker, entry[1], entry[0]) as send:
        control(owner, f"arm before-repair {entry[0]}")
        send(f"announce 0 {l3mh.L3VNI}")
        events.settle()
        control(owner, "held before")
        events.status(entry, leaf=owner)
        assert l3mh._pure_l3_rt2_path(owner, 65099, ip=entry[0], mac=entry[1])
        control(owner, "fail before")
        events.settle()
        assert l3mh._pure_l3_rt2_path(owner, 65099, ip=entry[0], mac=entry[1])
        events.status(entry, leaf=owner)


def test_rejected_last_pin_delete_is_not_retried(events):
    owner, peer, _ = events.leaves
    entry = events.binding(247)
    events.learn(peer, entry)
    events.settle()
    events.status(entry, "PERMANENT")
    assert events.pinned(entry)
    control(owner, f"arm before-mac {entry[1]}")
    events.delete_arp(peer, entry)
    events.settle()
    events.status(entry, "PROBE")
    assert events.pinned(entry)
    assert not events.route(peer, entry, owner)
    events.arp(owner, entry, "failed")
    events.settle()
    control(owner, "held before")
    control(owner, "fail before")
    events.settle()
    assert events.pinned(entry)


def test_late_probe_update_keeps_new_retention(events):
    owner = events.owner
    entry = events.binding(250)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    control(owner, f"arm before-probe {entry[0]}")
    events.flap("up")
    control(owner, "held-existing-only before")
    events.status(entry, "PERMANENT")
    events.flap("down")
    events.status(entry, "PERMANENT")
    assert events.pinned(entry) and events.route(owner, entry)
    control(owner, "release before")
    events.settle()
    events.status(entry, "PERMANENT")
    assert events.pinned(entry) and events.route(owner, entry)


def test_rejected_peer_static_install_preserves_new_local_binding(events):
    _, owner, observer = events.leaves
    speaker = l3mh.get_topogen().gears["leaf3"]
    entry = events.binding(239)
    with l3mh._raw_evpn_peer(owner, speaker, entry[1], entry[0]) as send:
        control(owner, f"arm before-repair {entry[0]}")
        send(f"announce 0 {l3mh.L3VNI}")
        events.settle()
        control(owner, "held before")
        events.status(entry, leaf=owner)
        events.arp(owner, entry)
        events.settle()
        # The local learn releases the old pin. Learn M1 after that cleanup.
        events.fdb(owner, entry)
        events.settle()
        events.status(entry, "REACHABLE", owner)
        assert events.route(owner, entry, observer)
        control(owner, "fail before")
        events.settle()
        events.status(entry, "REACHABLE", owner)
        assert events.route(owner, entry, observer)


def test_rejected_last_pin_delete_preserves_new_dynamic_mac(events):
    owner, peer, _ = events.leaves
    entry = events.binding(238)
    events.learn(peer, entry)
    events.settle()
    events.status(entry, "PERMANENT")
    assert events.pinned(entry)
    control(owner, f"arm before-mac {entry[1]}")
    events.delete_arp(peer, entry)
    events.settle()
    events.status(entry, "PROBE")
    assert events.pinned(entry)
    events.arp(owner, entry, "failed")
    events.settle()
    control(owner, "held before")
    events.fdb(owner, entry)
    events.settle()
    assert has_dynamic_fdb(owner, entry)
    control(owner, "fail before")
    events.settle()
    assert has_dynamic_fdb(owner, entry)


def test_old_static_repair_completion_after_expiry(events):
    owner = events.owner
    entry = events.binding(237)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    control(owner, f"arm after-repair {entry[0]}")
    events.delete_arp(owner, entry)
    events.settle()
    control(owner, "held-create-only after")
    events.status(entry, "PERMANENT")
    control(owner, f"immediate-expiry {entry[0]}")
    events.settle()
    assert not events.route(owner, entry)
    events.status(entry)
    control(owner, "release after")
    events.settle()
    assert not events.status(entry)
    assert not events.route(owner, entry) and not events.pinned(entry)


def test_empty_slot_probe_create_does_not_block_next_validation(events):
    owner = events.owner
    entry = events.binding(236)
    events.learn(owner, entry)
    events.settle()
    events.flap("down")
    control(owner, f"arm before-repair {entry[0]}")
    events.delete_arp(owner, entry)
    events.settle()
    control(owner, "held-create-only before")
    events.status(entry)
    events.flap("up")
    events.status(entry, "PROBE")
    assert events.route(owner, entry)
    control(owner, "fail before")
    events.settle()
    events.flap("down")
    events.status(entry, "PERMANENT")
    events.flap("up")
    events.status(entry, "PROBE")
    assert events.route(owner, entry)


def test_stale_pin_success_cannot_validate_deleted_mac(events):
    observer, owner, _ = events.leaves
    speaker = l3mh.get_topogen().gears["leaf3"]
    remote = events.binding(251)
    local = events.binding(252, remote[1])
    events.arp(owner, local)
    events.settle()
    with l3mh._raw_evpn_peer(owner, speaker, remote[1], remote[0]) as send:
        control(owner, f"arm after-pin {remote[1]}")
        send(f"announce 0 {l3mh.L3VNI}")
        events.settle()
        control(owner, "held after")
        assert l3mh._mac_static_pinned(owner, remote[1], remote[2])
        control(owner, f"arm before-pin {remote[1]}")
        events.fdb(owner, remote, "del")
        events.settle()
        control(owner, "held before")
        events.status(remote, "PERMANENT", owner)
        control(owner, "release after")
        events.settle()
        assert not events.route(owner, local, observer)
        assert not has_dynamic_fdb(owner, local)
        assert not l3mh._mac_static_pinned(owner, remote[1], remote[2])
        control(owner, "release before")
        events.settle()
        assert events.route(owner, local, observer)
        assert l3mh._mac_static_pinned(owner, remote[1], remote[2])


def test_loss_of_confirmed_pin_rechecks_dependent_local_rt2(events):
    observer, owner, _ = events.leaves
    speaker = l3mh.get_topogen().gears["leaf3"]
    remote = events.binding(237)
    local = events.binding(238, remote[1])
    events.arp(owner, local)
    events.settle()
    assert not events.route(owner, local, observer)

    # Keep the peer advertisement independent of the local RT-2 withdrawal.
    with l3mh._raw_evpn_peer(owner, speaker, remote[1], remote[0]) as send:
        send(f"announce 0 {l3mh.L3VNI}")
        events.settle()
        events.status(remote, "PERMANENT", owner)
        assert l3mh._mac_static_pinned(owner, remote[1], VID)
        assert events.route(owner, local, observer)
        control(owner, f"arm before-pin {remote[1]}")
        events.fdb(owner, remote, "del")
        events.settle()
        control(owner, "held before")
        events.status(remote, "PERMANENT", owner)
        events.status(local, "REACHABLE", owner)
        assert not l3mh._mac_static_pinned(owner, remote[1], VID)
        assert not has_dynamic_fdb(owner, local)
        assert not events.route(owner, local, observer)
        control(owner, "release before")
        events.settle()
        assert l3mh._mac_static_pinned(owner, remote[1], VID)
        assert events.route(owner, local, observer)


@pytest.mark.parametrize("stale", (True, False), ids=("stale", "genuine"))
def test_read_retries_after_failure(events, stale):
    owner = events.owner
    entry = events.binding(241 if stale else 243)
    events.learn(owner, entry)
    events.settle()
    events.status(entry, "REACHABLE")
    assert events.route(owner, entry)
    control(owner, f"arm before-read {entry[0]}")
    if stale:
        control(owner, f"stale-failed {entry[0]}")
        events.settle()
    else:
        with observe_failure(owner, entry):
            events.arp(owner, entry, "failed")
            events.settle()
    control(owner, "held before")
    assert events.route(owner, entry)
    control(owner, "fail before")
    events.settle()
    if stale:
        events.status(entry, "REACHABLE")
    else:
        failure = linux.neighbor_show(owner, entry[0], f"vlan{VID}").split()
        assert not failure or "FAILED" in failure, failure
    assert bool(events.route(owner, entry)) is stale


def test_held_negative_read_cannot_remove_fresh_arp(events):
    owner = events.owner
    entry = events.binding(242)
    events.learn(owner, entry)
    events.settle()
    version = l3mh._local_rt2_version(owner, entry[0])
    assert version is not None
    control(owner, f"arm after-read {entry[0]}")
    with observe_failure(owner, entry):
        events.arp(owner, entry, "failed")
        events.settle()
    control(owner, "held after")
    events.arp(owner, entry)
    events.settle()
    control(owner, "release after")
    events.settle()
    events.status(entry, "REACHABLE")
    assert events.route(owner, entry)
    assert l3mh._local_rt2_version(owner, entry[0]) == version
