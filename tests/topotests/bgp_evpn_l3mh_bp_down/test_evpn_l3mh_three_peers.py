#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Cisco Systems, Inc.

import re
from pathlib import Path

import pytest

from lib import linux

from bgp_evpn_l3mh import l3mh_topology as l3mh
from lib.l3mh_netlink import check_probe, check_static_fdb, observe_failure

from .support import (
    es_rd,
    expect_kernel_binding,
    kernel_binding_mismatch,
    per_es_route_targets,
    rt1_route_targets,
)
from .support import start_topology as setup_module
from .support import stop_topology as teardown_module

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

ES_PEERS = ("leaf1", "leaf2", "leaf4")


def test_three_es_peers_sync_neighbors():
    """Every ES leaf receives a peer binding and a static MAC pin."""
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    assert "leaf4" in tgen.gears, "host1's third ES peer is missing"
    peers = [tgen.gears[name] for name in ES_PEERS]
    non_peer = tgen.gears["leaf3"]
    leaves = [*peers, non_peer]
    l3mh._l3mh_knob(non_peer, 65013, True)
    l3mh._settle(leaves)

    for leaf in peers:
        result = l3mh.check_local_es_zebra(leaf, l3mh.ES1_ID)
        assert result is None, result

    # Drive one local learn on each of two peers. Distinct bindings allow
    # all three leaves to exercise receive-side sync in one event round.
    bindings = (
        ("leaf1", 65011, "45.0.0.201", "02:00:00:00:00:c9"),
        ("leaf4", 65014, "45.0.0.202", "02:00:00:00:00:ca"),
    )
    vid = l3mh.HOST_VID
    for owner, _, ip, mac in bindings:
        leaf = tgen.gears[owner]
        linux.bridge_fdb(leaf, "replace", "hostbond1", mac, vid, flags=("dynamic",))
        linux.neighbor_replace(leaf, ip, f"vlan{vid}", "reachable", mac=mac)

    l3mh._settle(leaves)

    for owner, asn, ip, mac in bindings:
        path = l3mh._pure_l3_rt2_path(non_peer, asn, ip=ip, mac=mac)
        assert path and path.get("esi") == l3mh.ES1_ID, (non_peer.name, ip, path)
        assert not linux.neighbor_show(non_peer, ip).strip(), ip
        for leaf in peers:
            if leaf.name == owner:
                continue
            expect_kernel_binding(
                leaf, (ip, mac, vid), "PERMANENT", extern_learn=True, pinned=True
            )


def test_pure_l3_per_evi_rt1_follows_vrf_router_id():
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    origin, peer, spine = (tgen.gears[name] for name in ("leaf1", "leaf2", "spine1"))
    command = f"show bgp l2vpn evpn vni {l3mh.L3VNI} json"
    targets = {frozenset((f"RT:65011:{l3mh.L3VNI}",))}

    def router_id(ip):
        origin.vtysh_cmd(
            f"configure terminal\nrouter bgp 65011 vrf {l3mh.VRF}\nbgp router-id {ip}",
            raises=True,
        )

    try:
        router_id("10.0.1.11")
        l3mh._barrier_round((origin, peer))
        old_rd = origin.vtysh_cmd(command, isjson=True)["rd"]
        router_id("10.0.2.11")
        l3mh._barrier_round((origin, peer))
        new_rd = origin.vtysh_cmd(command, isjson=True)["rd"]
        routes = spine.vtysh_cmd("show bgp l2vpn evpn route type 1 json", isjson=True)
        assert new_rd != old_rd, (new_rd, old_rd)
        assert rt1_route_targets(routes, new_rd, 0) == targets, (old_rd, new_rd)
        assert not rt1_route_targets(routes, old_rd, 0), old_rd
    finally:
        router_id(l3mh.LEAF_LO[origin.name])


def test_pure_l3_per_es_rt1_follows_port():
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    spines = [tgen.gears[name] for name in ("spine1", "spine2")]
    leaves = [tgen.gears[name] for name in (*ES_PEERS, "leaf3")]
    port = "hostbond1"

    def configure(leaf, command):
        leaf.vtysh_cmd(f"configure terminal\ninterface {port}\n {command}", raises=True)

    l3mh._settle(leaves)
    es_rds = tuple(es_rd(leaf) for leaf in (origin, peer))
    evi_rds = tuple(
        leaf.vtysh_cmd(f"show bgp l2vpn evpn vni {l3mh.L3VNI} json", isjson=True)["rd"]
        for leaf in (origin, peer)
    )
    targets = tuple(frozenset((f"RT:{asn}:{l3mh.L3VNI}",)) for asn in (65011, 65012))

    def check(origin_up, phase, origin_enabled=True):
        l3mh._barrier_round((origin, peer))
        for spine in spines:
            routes = spine.vtysh_cmd(
                "show bgp l2vpn evpn route type 1 json", isjson=True
            )
            for rd, target, up in zip(es_rds, targets, (origin_up, True)):
                actual = per_es_route_targets(routes, rd)
                assert actual == ({target} if up else set()), (
                    phase,
                    spine.name,
                    actual,
                )
            for rd, target, enabled in zip(evi_rds, targets, (origin_enabled, True)):
                actual = rt1_route_targets(routes, rd, 0)
                assert actual == ({target} if enabled else set()), (
                    phase,
                    spine.name,
                    rd,
                    actual,
                    {
                        key: tuple(value)
                        for key, value in routes.items()
                        if isinstance(value, dict)
                    },
                )

    def check_exports(protected):
        exports = origin.vtysh_cmd(
            "show evpn mh bridge-port-protection export json", isjson=True
        )["tables"]
        assert bool(exports["groups"]) == protected, exports
        assert bool(exports["members"]) == protected, exports
        assert bool(exports["bindings"]) == protected, exports

    try:
        check(True, "protection disabled")
        check_exports(False)
        linux.link_state(origin, port, "down")
        check(False, "unprotected port down")
        linux.link_state(origin, port, "up")
        check(True, "unprotected port restored")

        configure(origin, "evpn mh bridge-port-protection")
        check(True, "protection enabled on origin only")
        check_exports(True)

        linux.link_state(origin, port, "down")
        check(False, "protected port down")
        linux.link_state(origin, port, "up")
        check(True, "protected port restored")

        configure(origin, "evpn mh bypass")
        check(False, "bypass enabled")
        configure(origin, "no evpn mh bypass")
        configure(origin, "no evpn mh bridge-port-protection")
        check(True, "protection disabled again")
        check_exports(False)

        l3mh._l3mh_knob(origin, 65011, False)
        check(False, "L3MH disabled", origin_enabled=False)
        l3mh._l3mh_knob(origin, 65011, True)
        check(True, "L3MH re-enabled")
    finally:
        linux.link_state(origin, port, "up")
        configure(origin, "no evpn mh bypass")
        configure(origin, "no evpn mh bridge-port-protection")
        l3mh._l3mh_knob(origin, 65011, True)


@pytest.mark.parametrize("protected", (False, True), ids=("unprotected", "protected"))
def test_port_recovery(protected):
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    local, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    leaves = (local, peer)
    vid = l3mh.HOST_VID
    svi = f"vlan{vid}"
    port = "hostbond1"
    success, fallback, lost, lost_failure, retained, fresh = (
        (f"45.0.0.{240 + i}", f"02:00:00:00:00:{0xe0 + i:02x}") for i in range(6)
    )
    synced = (success, fallback, lost, lost_failure)
    bindings = (*synced, retained, fresh)

    def neigh(leaf, binding, state):
        ip, mac = binding
        linux.neighbor_replace(leaf, ip, svi, state, mac=mac)

    def learn(leaf, binding):
        linux.bridge_fdb(leaf, "replace", port, binding[1], vid, flags=("dynamic",))
        neigh(leaf, binding, "reachable")

    def check_nud(binding, expected):
        expect_kernel_binding(local, (*binding, vid), expected)

    def route(leaf, asn, binding):
        return l3mh._pure_l3_rt2_path(leaf, asn, ip=binding[0], mac=binding[1])

    def configure(command):
        local.vtysh_cmd(f"configure terminal\n{command}", raises=True)

    def set_port(state):
        linux.link_state(local, port, state)

    l3mh._settle(leaves)
    retrans = f"net.ipv4.neigh.{svi}.retrans_time_ms"
    original_retrans = linux.sysctl_get(local, retrans)
    try:
        if protected:
            configure(f"interface {port}\n evpn mh bridge-port-protection")
        configure("evpn mh l3-neigh-down-peering-time 60")
        linux.sysctl_set(local, retrans, "60000", quiet=False)
        for binding in synced:
            learn(peer, binding)
        learn(local, retained)
        l3mh._settle(leaves)
        for binding in synced:
            check_nud(binding, "PERMANENT")
        assert route(peer, 65011, retained)

        set_port("down")
        l3mh._settle(leaves)
        check_nud(retained, "PERMANENT")
        assert route(peer, 65011, retained)

        set_port("up")
        l3mh._settle(leaves)
        for binding in (*synced, retained):
            check_nud(binding, "PROBE")
        for binding in synced:
            assert route(local, 65012, binding)
            assert not route(peer, 65011, binding)
        assert route(peer, 65011, retained)

        set_port("down")
        l3mh._settle(leaves)
        for binding in (*synced, retained):
            check_nud(binding, "PERMANENT")
        set_port("up")
        l3mh._settle(leaves)
        for binding in (*synced, retained):
            check_nud(binding, "PROBE")

        learn(local, success)
        neigh(local, fallback, "failed")
        for binding in (lost, lost_failure):
            neigh(peer, binding, "failed")
        learn(peer, fresh)
        l3mh._settle(leaves)
        assert route(peer, 65011, success)
        check_nud(fallback, "PERMANENT")
        for binding in (lost, lost_failure):
            check_nud(binding, "PROBE")
            assert not route(local, 65012, binding)
        check_nud(fresh, "PERMANENT")
        assert not route(peer, 65011, fallback)
        assert not route(peer, 65011, fresh)

        neigh(peer, fresh, "failed")
        with observe_failure(local, (*lost_failure, vid)):
            neigh(local, lost_failure, "failed")
            l3mh._settle(leaves)
        check_nud(fresh, "PROBE")
        ip = lost_failure[0]
        failed = linux.neighbor_show(local, ip, svi).split()
        assert not failed or "FAILED" in failed, failed
        assert not route(peer, 65011, lost_failure)
        for binding in (lost, fresh):
            learn(local, binding)
        l3mh._settle(leaves)
        for binding in (lost, fresh):
            assert route(peer, 65011, binding)
    finally:
        set_port("up")
        configure(f"interface {port}\n no evpn mh bridge-port-protection")
        configure("no evpn mh l3-neigh-down-peering-time")
        linux.sysctl_set(local, retrans, original_retrans, quiet=False)
        for leaf in leaves:
            for ip, mac in bindings:
                linux.neighbor_delete(leaf, ip, svi, check=False)
                linux.bridge_fdb(leaf, "del", port, mac, vid, check=False)


@pytest.mark.parametrize("owner_name", ES_PEERS)
def test_l3mh_handoff_through_rt1_restoration(owner_name):
    """Rotate the original owner, the ARP reply recipient, and the sync leaf."""
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    index = ES_PEERS.index(owner_name)
    owner, responder, observer = (
        tgen.gears[ES_PEERS[(index + offset) % len(ES_PEERS)]] for offset in range(3)
    )
    leaves = (owner, responder, observer)
    vid, vni = l3mh.HOST_VID, l3mh.L3VNI
    ip, mac = f"45.0.0.{231 + index}", f"02:00:00:00:00:{0xb0 + index:02x}"
    port, svi = "hostbond1", f"vlan{vid}"
    protection = "evpn mh bridge-port-protection"
    retrans = f"net.ipv4.neigh.{svi}.retrans_time_ms"
    previous_retrans = {}

    def configure(leaf, command):
        leaf.vtysh_cmd(f"configure terminal\n{command}", raises=True)

    def learn(leaf):
        linux.bridge_fdb(leaf, "replace", port, mac, vid, flags=("dynamic",))
        linux.neighbor_replace(leaf, ip, svi, "reachable", mac=mac)

    def flap(state):
        linux.link_state(owner, port, state)
        l3mh._settle(leaves)

    def rt2(source, on=observer):
        return l3mh._pure_l3_rt2_path(on, 65010 + int(source.name[-1]), ip=ip, mac=mac)

    def check_rt1(present):
        for leaf in (responder, observer):
            routes = leaf.vtysh_cmd(
                "show bgp l2vpn evpn route type 1 json", isjson=True
            )
            assert bool(per_es_route_targets(routes, owner_rd)) == present, leaf.name

    def binding(leaf):
        return leaf.vtysh_cmd(
            f"show evpn arp-cache vni {vni} ip {ip} json", isjson=True
        )

    def check_nud(leaf, state):
        expect_kernel_binding(leaf, (ip, mac, vid), state)

    def check_sync(leaf, source):
        expect_kernel_binding(leaf, (ip, mac, vid), "PERMANENT", pinned=True)
        entry = binding(leaf)
        assert entry.get("l3mhState") == "peer-sync-protected", entry
        assert entry.get("peerOrigin") == l3mh.LEAF_LO[source.name], entry

    try:
        for leaf in leaves:
            previous_retrans[leaf.name] = linux.sysctl_get(leaf, retrans)
            linux.sysctl_set(leaf, retrans, "60000")
            configure(leaf, f"interface {port}\n {protection}")
        configure(owner, "evpn mh l3-neigh-down-peering-time 600")
        learn(owner)
        l3mh._settle(leaves)
        owner_rd = es_rd(owner)
        version = l3mh._local_rt2_version(owner, ip)
        assert version is not None
        check_rt1(True)
        for leaf in (responder, observer):
            assert rt2(owner, leaf)
            check_sync(leaf, owner)

        flap("down")
        check_rt1(False)
        check_nud(owner, "PERMANENT")
        entry = binding(owner)
        assert entry.get("l3mhState") == "handoff-wait", entry
        assert entry.get("timerState") == "down-peering", entry
        for leaf in (responder, observer):
            check_nud(leaf, "PROBE")
            assert rt2(owner, leaf)

        with check_probe(responder, (ip, mac, vid)), check_probe(
            observer, (ip, mac, vid)
        ):
            flap("up")
        check_rt1(True)
        for leaf in leaves:
            check_nud(leaf, "PROBE")
        assert rt2(owner) and l3mh._local_rt2_version(owner, ip) == version
        for leaf in (responder, observer):
            entry = binding(leaf)
            assert not entry.get("peerRt1Lost"), entry
            assert entry.get("peerOrigin") == l3mh.LEAF_LO[owner.name], entry

        with check_probe(owner, (ip, mac, vid)):
            learn(responder)
            l3mh._settle(leaves)
        assert rt2(responder) and rt2(owner)
        check_sync(observer, responder)
        check_nud(owner, "PROBE")
        entry = binding(owner)
        assert entry.get("l3mhState") == "validation-pending", entry
        assert entry.get("peerOrigin") == l3mh.LEAF_LO[responder.name], entry

        with check_probe(owner, (ip, mac, vid)):
            linux.neighbor_replace(responder, ip, svi, "failed", mac=mac)
            l3mh._settle(leaves)
        assert not rt2(responder) and rt2(owner)
        check_nud(owner, "PROBE")
        check_sync(responder, owner)
        check_sync(observer, owner)
        entry = binding(owner)
        assert entry.get("l3mhState") == "validation-pending", entry
        assert not entry.get("peerPresent"), entry

        flap("down")
        check_rt1(False)
        check_nud(responder, "PROBE")
        assert rt2(owner) and not rt2(responder)
        learn(responder)
        l3mh._settle(leaves)
        assert not rt2(owner) and rt2(responder)
        check_sync(owner, responder)
        check_sync(observer, responder)
        entry = binding(owner)
        assert entry.get("timerState") == "inactive", entry

        flap("up")
        check_rt1(True)
        assert not rt2(owner) and rt2(responder)
        check_nud(owner, "PROBE")
        check_sync(observer, responder)
        learn(owner)
        l3mh._settle(leaves)
        assert rt2(owner) and rt2(responder)
        entry = binding(owner)
        assert entry.get("l3mhState") == "local-dynamic", entry
    finally:
        linux.link_state(owner, port, "up")
        configure(owner, "no evpn mh l3-neigh-down-peering-time")
        for leaf in leaves:
            configure(leaf, f"interface {port}\n no {protection}")
            if leaf.name in previous_retrans:
                linux.sysctl_set(leaf, retrans, previous_retrans[leaf.name])
            linux.neighbor_delete(leaf, ip, svi, check=False)
            linux.bridge_fdb(leaf, "del", port, mac, vid, check=False)


def test_rt2_origin_survives_spine_path_loss_and_changes_on_withdrawal():
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    first, receiver, second = (tgen.gears[name] for name in ES_PEERS)
    leaves = (first, receiver, second)
    ip, mac = "45.0.0.205", "02:00:00:00:00:cd"
    vid = l3mh.HOST_VID
    spine1, spine2 = "192.168.2.1", "192.168.5.1"
    rmap = "RT2-ONE-SPINE"
    neighbor = f"show evpn arp-cache vni {l3mh.L3VNI} ip {ip} json"

    def learn(leaf):
        linux.neighbor_replace(leaf, ip, f"vlan{vid}", "reachable", mac=mac)
        l3mh._relearn_local_fdb(leaf, mac, leaves=leaves)

    def check_origin(leaf):
        entry = receiver.vtysh_cmd(neighbor, isjson=True)
        assert entry.get("peerOrigin") == l3mh.LEAF_LO[leaf.name], entry
        assert l3mh._neigh_synced(receiver, ip)
        assert l3mh._mac_static_pinned(receiver, mac, vid)

    def source_sessions(leaf):
        routes = receiver.vtysh_cmd(
            "show bgp l2vpn evpn route detail type macip json", isjson=True
        )
        rd = f"{l3mh.LEAF_LO[leaf.name]}:"
        return {
            path["peer"]["peerId"]
            for key, table in routes.items()
            if key.startswith(rd)
            for entry in table.values()
            if isinstance(entry, dict) and entry.get("ip") == ip
            for paths in entry["paths"]
            for path in paths
            if path.get("valid")
        }

    def configure(commands):
        receiver.vtysh_cmd(f"configure terminal\n{commands}", raises=True)

    l3mh._settle(leaves)
    learn(first)
    try:
        l3mh._settle(leaves)
        check_origin(first)
        assert {spine1, spine2} <= source_sessions(first)

        learn(second)
        l3mh._settle(leaves)
        check_origin(second)
        assert {spine1, spine2} <= source_sessions(second)

        configure(
            f"route-map {rmap} deny 10\n match evpn route-type macip\n exit\n"
            f"route-map {rmap} permit 20\n exit\n"
            f"router bgp 65012\n address-family l2vpn evpn\n"
            f"  neighbor {spine2} route-map {rmap} in"
        )
        receiver.vtysh_cmd(f"clear bgp l2vpn evpn {spine2} soft in", raises=True)
        l3mh._settle(leaves)
        assert source_sessions(second) == {spine1}
        check_origin(second)

        with check_static_fdb(receiver, (ip, mac, vid), permanent_arp=True):
            linux.neighbor_delete(second, ip, f"vlan{vid}")
            l3mh._settle(leaves)
        assert "PERMANENT" in linux.neighbor_show(receiver, ip, f"vlan{vid}").split()
        check_origin(first)

        l3mh._l3mh_knob(receiver, 65012, False)
        l3mh._l3mh_knob(receiver, 65012, True)
        l3mh._settle(leaves)
        check_origin(first)
    finally:
        configure(
            f"router bgp 65012\n address-family l2vpn evpn\n"
            f"  no neighbor {spine2} route-map {rmap} in\n exit-address-family\n exit\n"
            f"no route-map {rmap}"
        )
        for leaf in (first, second):
            linux.neighbor_delete(leaf, ip, f"vlan{vid}", check=False)
            linux.bridge_fdb(leaf, "del", "hostbond1", mac, vid, check=False)


def test_rt1_last_path_marks_only_its_origin():
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    first, receiver, second = (tgen.gears[name] for name in ES_PEERS)
    leaves = (first, receiver, second)
    vid, vni = l3mh.HOST_VID, l3mh.L3VNI
    bindings = (
        (first, "45.0.0.206", "02:00:00:00:00:ce"),
        (second, "45.0.0.207", "02:00:00:00:00:cf"),
        (first, "45.0.0.220", "02:00:00:00:00:d6"),
    )
    spine = "192.168.4.1"
    bgp = "router bgp 65011\n address-family l2vpn evpn"
    svi = f"vlan{vid}"
    timer = f"net.ipv4.neigh.{svi}.retrans_time_ms"
    original_timer = linux.sysctl_get(receiver, timer)
    log = Path(receiver.logdir) / receiver.name / "zebra.log"
    backing_command = "ZEBRA_EVPN_L3MH_PEER_BACKING_INVALIDATE"

    def configure(leaf, command):
        leaf.vtysh_cmd(f"configure terminal\n{command}", raises=True)

    def rt1_paths(rd):
        routes = receiver.vtysh_cmd(
            "show bgp l2vpn evpn route type 1 json", isjson=True
        )
        key = f"[4294967295]:[{l3mh.ES1_ID}]"
        return sum(
            bool(path.get("valid"))
            for prefix, route in routes.get(rd, {}).items()
            if key in prefix
            for paths in route["paths"]
            for path in (paths if isinstance(paths, list) else [paths])
        )

    def check(first_paths, *, first_probing=False, first_rt1_lost=False):
        l3mh._settle(leaves)

        def check_bindings():
            paths = (rt1_paths(first_rd), rt1_paths(second_rd))
            if paths != (first_paths, 2):
                return f"expected RT-1 path counts {(first_paths, 2)}, got {paths}"
            for leaf, ip, mac in bindings:
                asn = 65010 + int(leaf.name[-1])
                if not l3mh._pure_l3_rt2_path(receiver, asn, ip=ip, mac=mac):
                    return f"missing RT-2 for {ip} from {leaf.name}"
                entry = receiver.vtysh_cmd(
                    f"show evpn arp-cache vni {vni} ip {ip} json", isjson=True
                )
                lost = leaf is first and first_rt1_lost
                if (
                    entry.get("peerOrigin") != l3mh.LEAF_LO[leaf.name]
                    or entry.get("peerRt1Lost", False) != lost
                ):
                    return f"{ip}: expected backing from {leaf.name}, RT-1 lost={lost}, got {entry}"
                probing = leaf is first and first_probing
                mismatch = kernel_binding_mismatch(
                    receiver,
                    (ip, mac, vid),
                    "PROBE" if probing else "PERMANENT",
                    extern_learn=not probing,
                    pinned=not probing,
                )
                if mismatch:
                    return mismatch
            return None

        l3mh._expect_transition(check_bindings, "reconcile the affected peer bindings")

    def backing_messages():
        with log.open(encoding="utf-8") as stream:
            stream.seek(offset)
            return re.findall(
                rf"zebra message\[({backing_command}):{l3mh.VRF}:(\d+)\]",
                stream.read(),
            )

    l3mh._settle(leaves)
    first_rd, second_rd = es_rd(first), es_rd(second)
    configure(receiver, "debug zebra packet recv")
    try:
        linux.sysctl_set(receiver, timer, "60000")
        for leaf, ip, mac in bindings:
            linux.bridge_fdb(leaf, "replace", "hostbond1", mac, vid, flags=("dynamic",))
            linux.neighbor_replace(leaf, ip, f"vlan{vid}", "reachable", mac=mac)
        check(2)
        offset = log.stat().st_size

        configure(
            first,
            "route-map RT1-ONE-SPINE deny 10\n match evpn route-type ead\n exit\n"
            "route-map RT1-ONE-SPINE permit 20\n exit\n"
            f"{bgp}\n  neighbor {spine} route-map RT1-ONE-SPINE out",
        )
        first.vtysh_cmd(f"clear bgp l2vpn evpn {spine} soft out", raises=True)
        check(1)
        assert backing_messages() == []

        with l3mh._withdraw_rt1(first, "192.168.1.1"):
            check(0, first_probing=True, first_rt1_lost=True)
            withdrawn = backing_messages()
            assert len(withdrawn) == 1, withdrawn

        check(1, first_probing=True)
        assert backing_messages() == withdrawn
        assert withdrawn == [(backing_command, "30")]

        _, ip, mac = bindings[0]
        _, failed_ip, failed_mac = bindings[2]

        def expect_peer_sync(ip, mac, *, alternate):
            l3mh._settle(leaves)

            def check_sync():
                if not l3mh._pure_l3_rt2_path(receiver, 65011, ip=ip, mac=mac):
                    return f"missing original RT-2 for {ip}"
                alternate_path = l3mh._pure_l3_rt2_path(receiver, 65099, ip=ip, mac=mac)
                if bool(alternate_path) != alternate:
                    return f"{ip}: expected alternate RT-2 present={alternate}"
                return kernel_binding_mismatch(
                    receiver,
                    (ip, mac, vid),
                    "PERMANENT",
                    extern_learn=True,
                    pinned=True,
                )

            l3mh._expect_transition(check_sync, f"restore peer sync for {ip}")

        with l3mh._raw_evpn_peer(receiver, tgen.gears["leaf3"], mac, ip) as send:
            send(f"announce 0 {vni}")
            expect_peer_sync(ip, mac, alternate=True)

            # The original RT-2 backs the binding again after RT-1 is restored.
            send("withdraw")
            expect_peer_sync(ip, mac, alternate=False)

            linux.neighbor_replace(receiver, failed_ip, svi, "failed", mac=failed_mac)
            expect_peer_sync(failed_ip, failed_mac, alternate=False)

            send(f"announce 0 {vni} ip={failed_ip} mac={failed_mac}")
            expect_peer_sync(failed_ip, failed_mac, alternate=True)
            linux.neighbor_delete(receiver, failed_ip, svi)
            expect_peer_sync(failed_ip, failed_mac, alternate=True)
    finally:
        linux.sysctl_set(receiver, timer, original_timer)
        configure(receiver, "no debug zebra packet recv")
        configure(
            first,
            f"{bgp}\n  no neighbor {spine} route-map RT1-ONE-SPINE out\n"
            " exit-address-family\n exit\nno route-map RT1-ONE-SPINE",
        )
        for leaf, ip, mac in bindings:
            linux.neighbor_delete(leaf, ip, f"vlan{vid}", check=False)
            linux.bridge_fdb(leaf, "del", "hostbond1", mac, vid, check=False)


def test_rt1_loss_excludes_rt2_before_import():
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    owner, receiver, speaker = (
        tgen.gears[name] for name in ("leaf1", "leaf2", "leaf3")
    )
    leaves = (owner, receiver)
    ip, mac = "45.0.0.221", "02:00:00:00:00:d7"
    vni = l3mh.L3VNI
    origin = l3mh.LEAF_LO[owner.name]
    config = "configure terminal\ninterface hostbond1\n"
    bypass = "evpn mh bypass"
    svi = f"vlan{l3mh.HOST_VID}"
    retrans = f"net.ipv4.neigh.{svi}.retrans_time_ms"
    old_retrans = linux.sysctl_get(receiver, retrans)

    try:
        linux.sysctl_set(receiver, retrans, "60000")
        owner.vtysh_cmd(config + "no " + bypass, raises=True)
        l3mh._settle(leaves)
        with l3mh._raw_evpn_peer(receiver, speaker, mac, ip) as send:
            # Keep a pure-L3 path in the global RIB without a matching import RT.
            send(f"announce-nort 0 {vni} origin={origin}")
            l3mh._settle(leaves)
            assert ip in receiver.vtysh_cmd("show bgp l2vpn evpn route type macip")
            assert not l3mh._neigh_synced(receiver, ip)

            owner.vtysh_cmd(config + bypass, raises=True)
            l3mh._settle(leaves)
            send(f"announce 0 {vni} origin={origin}")
            l3mh._settle(leaves)
            assert l3mh._pure_l3_rt2_path(receiver, 65099, ip=ip, mac=mac)
            assert not l3mh._neigh_synced(receiver, ip)

            send("withdraw")
            l3mh._settle(leaves)
            send(f"announce 0 {vni} origin={origin}")
            l3mh._settle(leaves)
            expect_kernel_binding(
                receiver, (ip, mac, l3mh.HOST_VID), "PERMANENT", extern_learn=True
            )

            owner.vtysh_cmd(config + "no " + bypass, raises=True)
            l3mh._settle(leaves)
            owner.vtysh_cmd(config + bypass, raises=True)
            l3mh._settle(leaves)
            expect_kernel_binding(receiver, (ip, mac, l3mh.HOST_VID), "PROBE")
            with check_probe(receiver, (ip, mac, l3mh.HOST_VID)):
                send(f"announce-nort 0 {vni} origin={origin}")
                l3mh._settle(leaves)
                send(f"announce 0 {vni} origin={origin}")
                l3mh._settle(leaves)
            assert l3mh._pure_l3_rt2_path(receiver, 65099, ip=ip, mac=mac)
            expect_kernel_binding(
                receiver, (ip, mac, l3mh.HOST_VID), "PROBE", pinned=False
            )

            owner.vtysh_cmd(config + "no " + bypass, raises=True)
            l3mh._settle(leaves)
            linux.neighbor_replace(receiver, ip, svi, "failed", mac=mac)
            l3mh._settle(leaves)
            expect_kernel_binding(
                receiver, (ip, mac, l3mh.HOST_VID), "PERMANENT", extern_learn=True
            )
    finally:
        owner.vtysh_cmd(config + "no " + bypass, raises=True)
        linux.sysctl_set(receiver, retrans, old_retrans)
        linux.neighbor_delete(receiver, ip, svi, check=False)


def test_nud_transitions_do_not_learn_or_delete_l3mh_binding():
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    owner, receiver = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    leaves = (owner, receiver)
    ip, mac = "45.0.0.208", "02:00:00:00:00:d0"
    vid = l3mh.HOST_VID
    timer = f"net.ipv4.neigh.vlan{vid}.retrans_time_ms"
    original = linux.sysctl_get(owner, timer)

    def update(state, lladdr=None):
        linux.neighbor_replace(owner, ip, f"vlan{vid}", state, mac=lladdr)

    def advertised():
        l3mh._settle(leaves)
        return l3mh._pure_l3_rt2_path(receiver, 65011, ip=ip, mac=mac) is not None

    l3mh._settle(leaves)
    try:
        # Drive failure explicitly so kernel retries cannot race the assertions.
        linux.sysctl_set(owner, timer, "60000")
        linux.bridge_fdb(owner, "replace", "hostbond1", mac, vid, flags=("dynamic",))
        update("probe", mac)
        assert not advertised(), "NUD_PROBE originated an RT-2"
        l3mh._l3mh_knob(owner, 65011, False)
        l3mh._l3mh_knob(owner, 65011, True)
        assert not advertised(), "Replay treated NUD_PROBE as a learn"

        update("reachable", mac)
        assert advertised(), "NUD_REACHABLE did not originate the binding"

        update("incomplete")
        assert advertised(), "NUD_INCOMPLETE withdrew the existing RT-2"

        update("failed")
        assert not advertised(), "NUD_FAILED left the local RT-2 advertised"
    finally:
        linux.neighbor_delete(owner, ip, f"vlan{vid}", check=False)
        linux.bridge_fdb(owner, "del", "hostbond1", mac, vid, check=False)
        linux.sysctl_set(owner, timer, original)


def test_arp_failure_and_gc_require_a_usable_peer_fallback():
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    owner, receiver = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    leaves = (owner, receiver)
    fail, idle = "45.0.0.216", "45.0.0.217"
    ips = (fail, idle)
    mac, vid = "02:00:00:00:00:d3", l3mh.HOST_VID
    svi = f"vlan{vid}"

    def learn(leaf):
        for ip in ips:
            linux.neighbor_replace(leaf, ip, svi, "reachable", mac=mac)

    def age():
        linux.neighbor_replace(receiver, fail, svi, "failed", mac=mac)
        linux.neighbor_delete(receiver, idle, svi)
        l3mh._settle(leaves)
        assert all(not l3mh._pure_l3_rt2_path(receiver, 65012, ip=ip) for ip in ips)

    def check_peer_static():
        for ip in ips:
            expect_kernel_binding(
                receiver, (ip, mac, vid), "PERMANENT", extern_learn=True, pinned=True
            )

    try:
        linux.bridge_fdb(owner, "replace", "hostbond1", mac, vid, flags=("dynamic",))
        learn(owner)
        l3mh._settle(leaves)
        check_peer_static()

        learn(receiver)
        l3mh._relearn_local_fdb(receiver, mac, leaves=leaves)
        l3mh._settle(leaves)
        assert all(l3mh._pure_l3_rt2_path(receiver, 65012, ip=ip) for ip in ips)
        age()
        check_peer_static()

        learn(receiver)
        l3mh._relearn_local_fdb(receiver, mac, leaves=leaves)
        with l3mh._withdraw_rt1(owner, "192.168.1.1", "192.168.4.1"):
            l3mh._settle(leaves)
            for ip in ips:
                assert l3mh._pure_l3_rt2_path(receiver, 65011, ip=ip)
                entry = receiver.vtysh_cmd(
                    f"show evpn arp-cache vni {l3mh.L3VNI} ip {ip} json", isjson=True
                )
                assert entry.get("peerRt1Lost"), entry

            with observe_failure(receiver, (fail, mac, vid)):
                age()

            def check_cleanup():
                failed = linux.neighbor_show(receiver, fail, svi).split()
                if failed and ("FAILED" not in failed or "extern_learn" in failed):
                    return f"{fail}: expected FAILED or absent, got {failed}"
                return kernel_binding_mismatch(
                    receiver, (idle, mac, vid), None, pinned=False
                )

            l3mh._expect_transition(
                check_cleanup, "remove neighbors without peer backing"
            )
    finally:
        for leaf in leaves:
            for ip in ips:
                linux.neighbor_delete(leaf, ip, svi, check=False)
            linux.bridge_fdb(leaf, "del", "hostbond1", mac, vid, check=False)


def test_last_static_neighbor_releases_its_vlan_mac_pin():
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    owner, receiver = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    leaves = (owner, receiver)
    mac = "02:00:00:00:00:d1"
    vid, other_vid = l3mh.HOST_VID, l3mh.HOST_VID2
    bindings = (("45.0.0.209", vid), ("45.0.0.210", vid), ("45.0.1.209", other_vid))

    def learn(leaf, ip, vlan):
        linux.neighbor_replace(leaf, ip, f"vlan{vlan}", "reachable", mac=mac)

    def pin_present(vlan):
        return l3mh._mac_static_pinned(receiver, mac, vlan)

    l3mh._settle(leaves)
    try:
        for vlan in (vid, other_vid):
            linux.bridge_fdb(
                owner, "replace", "hostbond1", mac, vlan, flags=("dynamic",)
            )
        for ip, vlan in bindings:
            learn(owner, ip, vlan)
        l3mh._settle(leaves)

        def check_initial_pins():
            for vlan in (vid, other_vid):
                if not pin_present(vlan):
                    return f"missing initial FDB pin for {mac} on VLAN {vlan}"
            return None

        l3mh._expect_transition(check_initial_pins, "pin the shared MAC on both VLANs")

        learn(receiver, bindings[0][0], vid)
        l3mh._settle(leaves)
        assert pin_present(vid), "Release of one static ARP removed a shared MAC pin"

        learn(receiver, bindings[1][0], vid)
        l3mh._settle(leaves)

        def check_released():
            entries = linux.bridge_fdb_show(receiver, "hostbond1")
            if any(
                line.startswith(f"{mac} ") and f" vlan {vid} " in f"{line} "
                for line in entries.splitlines()
            ):
                return f"FDB still contains {mac} on VLAN {vid}: {entries}"
            for ip, _ in bindings[:2]:
                entry = linux.neighbor_show(receiver, ip, f"vlan{vid}").split()
                if mac not in entry or "extern_learn" in entry:
                    return (
                        f"{ip}: expected a local neighbor with MAC {mac}, got {entry}"
                    )
            return None

        l3mh._expect_transition(
            check_released, "release the last static neighbor's MAC"
        )
        assert pin_present(other_vid), "Release removed the same MAC on another VLAN"
    finally:
        for leaf in leaves:
            for ip, vlan in bindings:
                linux.neighbor_delete(leaf, ip, f"vlan{vlan}", check=False)
            for vlan in (vid, other_vid):
                linux.bridge_fdb(leaf, "del", "hostbond1", mac, vlan, check=False)
