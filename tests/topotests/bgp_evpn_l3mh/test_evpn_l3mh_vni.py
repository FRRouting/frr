# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

"""L3MH VNI role changes and L2VNI-to-L3MH handoff."""

import contextlib
import json

from functools import partial
from lib import linux, topotest
from lib.evpn import evpn_link_mac
from lib.topogen import get_topogen

from .l3mh_topology import (
    _assert_settled,
    _check_transition_binding,
    _evpn_vni_config,
    _expect_transition,
    _fallback_host1_to_peer_sync,
    _host1_synced,
    _host_bond_mac,
    _l2vni_present,
    _l2vni_rt2_path,
    _l3mh_knob,
    _learn_transition_binding,
    _mac_static_pinned,
    _neigh_synced,
    _ping,
    _pure_l3_mh_pair_ok,
    _pure_l3_rt2_path,
    _settle,
    _transition_neigh,
    _transition_vni,
    ANYCAST_GW,
    check_local_es,
    config_add_l2vni,
    config_del_l2vni,
    ES1_ID,
    HOST_IP,
    HOST_VID,
    HOST_VID2,
    L2VNI_100,
    L3VNI,
    LEAF_LO,
    VRF,
    WAIT_COUNT,
    WAIT_STEP,
)

import pytest

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def test_pure_l3_bd_gains_l2vni_transfers_ownership(l3mh_transition_binding):
    """An existing pure-L3 binding moves to L2 when its BD gains an L2VNI."""
    tgen = get_topogen()
    ip, mac = l3mh_transition_binding
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))

    _learn_transition_binding(origin, ip, mac)
    _expect_transition(
        partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True),
        "pure-L3 starting state",
    )
    for leaf in (origin, peer):
        config_add_l2vni(leaf, LEAF_LO[leaf.name], HOST_VID, L2VNI_100)
    _expect_transition(partial(_transition_vni, (origin, peer), True), "add L2VNI")
    _expect_transition(
        partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=False),
        "L2VNI owns the existing binding",
    )


@pytest.mark.parametrize(
    "origin_name,peer_name", [("leaf1", "leaf2"), ("leaf2", "leaf1")]
)
@pytest.mark.parametrize("unslave_first", [False, True], ids=["delete", "unslave"])
@pytest.mark.parametrize(
    "first", ["peer", "origin"], ids=["peer-first", "origin-first"]
)
def test_l2vni_bd_loses_l2vni_returns_to_pure_l3(
    request, l3mh_transition_binding, origin_name, peer_name, unslave_first, first
):
    """An active L2 binding hands off without a fresh ARP or an LACP hash."""
    tgen = get_topogen()
    ip, mac = l3mh_transition_binding
    origin, peer = tgen.gears[origin_name], tgen.gears[peer_name]

    # Fix the initial role of the receiver: it sees the L2 RT-2 in BGP,
    # but has no L2 neighbor to replay after detaching its VXLAN device.
    _evpn_vni_config(peer, "vni %d\n  route-target import 65000:1" % L2VNI_100)
    request.addfinalizer(partial(_evpn_vni_config, peer, "no vni %d" % L2VNI_100))
    for leaf in (origin, peer):
        config_add_l2vni(leaf, LEAF_LO[leaf.name], HOST_VID, L2VNI_100)
    _expect_transition(partial(_transition_vni, (origin, peer), True), "add L2VNI")
    _learn_transition_binding(origin, ip, mac)
    _expect_transition(
        partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=False),
        "active L2 starting state",
    )
    _settle()
    assert not _transition_neigh(peer, L2VNI_100, ip), "peer imported the L2 neighbor"
    assert not peer.cmd_raises(
        "ip neigh show %s dev vlan%d" % (ip, HOST_VID)
    ).strip(), "peer has a kernel neighbor before the handoff"

    def _remove_mapping(leaf):
        if unslave_first:
            leaf.cmd_raises("ip link set dev vni%d nomaster" % L2VNI_100)
        else:
            leaf.cmd_raises("ip link del vni%d" % L2VNI_100)
        _expect_transition(
            partial(_transition_vni, (leaf,), False), "remove L2 mapping"
        )

    removal_order = (peer, origin) if first == "peer" else (origin, peer)
    first_leaf, second_leaf = removal_order
    _remove_mapping(first_leaf)

    # Either the origin still advertises L2 or the peer still owns L2. In
    # both cases, the peer must leave pure-L3 sync inactive.
    if first == "origin":
        asn = 65010 + int(origin.name[-1])
        _expect_transition(
            lambda: (
                None
                if _pure_l3_rt2_path(peer, asn, ip=ip, mac=mac) is not None
                else "%s has not received the origin's pure-L3 RT-2" % peer.name
            ),
            "pure-L3 RT-2 while the peer still has an L2VNI",
        )
    _settle()
    assert _l2vni_present(second_leaf), (
        "%s lost its L2 mapping early" % second_leaf.name
    )
    assert _transition_neigh(peer, L3VNI, ip).get("state") != "active", (
        "%s active L3 sync while one leaf still owns L2" % peer.name
    )
    _remove_mapping(second_leaf)

    # The host never owns this address and no new ARP/FDB event is injected.
    _expect_transition(
        partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True),
        "pure-L3 handoff from the existing L2 neighbor",
    )

    if unslave_first:
        for leaf in removal_order:
            leaf.cmd_raises("ip link del vni%d" % L2VNI_100)
        _settle()
        result = _check_transition_binding(origin, peer, ip, mac, pure_l3=True)
        assert result is None, "delete after unmapping: %s" % result


def test_departing_l2_es_base_is_not_reused(l3mh_transition_binding):
    """Replacing a departing L2 ES base preserves the L3MH ES and neighbor."""
    origin, peer = (get_topogen().gears[name] for name in ("leaf1", "leaf2"))
    vni = L2VNI_100
    _l3mh_knob(origin, 65011, False)
    try:
        config_add_l2vni(origin, LEAF_LO[origin.name], HOST_VID, vni)
        _expect_transition(
            partial(_transition_vni, (origin,), True), "L2VNI available as the ES base"
        )
        _expect_transition(
            partial(check_local_es, origin, ES1_ID), "L2-sourced local ES"
        )
        _evpn_vni_config(origin, "no advertise-all-vni")

        def evpn_off():
            state = origin.vtysh_cmd("show evpn json", isjson=True)
            return None if state == {} else state

        _expect_transition(evpn_off, "bulk EVPN teardown")
        config_del_l2vni(origin, vni)
        _l3mh_knob(origin, 65011, True)
        _expect_transition(
            partial(check_local_es, origin, ES1_ID), "L3-sourced local ES"
        )
        ip, mac = l3mh_transition_binding
        _learn_transition_binding(origin, ip, mac)
        _expect_transition(
            partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True),
            "synced neighbor after replacing the L2 ES base",
        )
    finally:
        _l3mh_knob(origin, 65011, True)
        config_del_l2vni(origin, vni)


def test_l3mh_vni_role_round_trip(l3mh_transition_binding):
    """Convert the same live VXLAN VNI with active L3MH sync in both directions."""
    ip, mac = l3mh_transition_binding
    origin, peer = (get_topogen().gears[name] for name in ("leaf1", "leaf2"))
    synced = partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True)
    _learn_transition_binding(origin, ip, mac)
    _expect_transition(synced, "confirm the pure-L3 RT-2, neighbor and FDB pin")

    def _role_ready(role):
        zebra = peer.vtysh_cmd(f"show evpn vni {L3VNI} json", isjson=True)
        bgp = peer.vtysh_cmd(f"show bgp l2vpn evpn vni {L3VNI} json", isjson=True)
        if zebra.get("type") != role or bgp.get("type") != role:
            return f"expected {role} in Zebra and BGP: {zebra}, {bgp}"
        if role == "L2" and zebra.get("vxlanInterface") != f"vni{L3VNI}":
            return f"missing VXLAN interface: {zebra}"
        if role == "L3":
            return synced()
        if _neigh_synced(peer, ip) or _mac_static_pinned(peer, mac, HOST_VID):
            return "old pure-L3 kernel neighbor or FDB pin survived"
        return None

    try:
        peer.vtysh_cmd(
            f"configure terminal\nvrf {VRF}\n no vni {L3VNI}\nexit-vrf", raises=True
        )
        _expect_transition(partial(_role_ready, "L2"), "install the real L2VNI")
        link = json.loads(peer.cmd_raises(f"ip -j link show dev vni{L3VNI}"))[0]
        assert "UP" in link["flags"], link
    finally:
        peer.vtysh_cmd(
            f"configure terminal\nvrf {VRF}\n vni {L3VNI}\nexit-vrf", raises=True
        )
        _expect_transition(partial(_role_ready, "L3"), "restore the L3VNI and sync")


def test_l3mh_vni_inventory(l3mh_transition_binding):
    """An active L3MH neighbor is visible in ARP views without adding an L2VNI."""
    ip, mac = l3mh_transition_binding
    origin, peer = (get_topogen().gears[name] for name in ("leaf1", "leaf2"))
    _learn_transition_binding(origin, ip, mac)
    _expect_transition(
        partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True),
        "confirm the pure-L3 RT-2, neighbor and FDB pin",
    )

    counts = peer.vtysh_cmd("show evpn json", isjson=True)
    observed = {key: counts.get(key) for key in ("numVnis", "numL2Vnis", "numL3Vnis")}
    assert observed == {"numVnis": 1, "numL2Vnis": 0, "numL3Vnis": 1}, observed
    inventory = peer.vtysh_cmd("show evpn vni")
    rows = [line.split() for line in inventory.splitlines()]
    roles = [row[1] for row in rows if row[:1] == [str(L3VNI)]]
    assert roles == ["L3"], inventory

    for view in ("all", "all detail"):
        neighbors = peer.vtysh_cmd(f"show evpn arp-cache vni {view} json", isjson=True)
        assert neighbors.get(str(L3VNI), {}).get(ip, {}).get("mac") == mac, neighbors


@pytest.mark.parametrize("operation", ["down", "role-conversion"])
def test_l2vni_bulk_withdraws_rt2(l3mh_transition_binding, operation):
    """VNI deletion withdraws the local L2 route while L3MH is disabled."""
    ip, mac = l3mh_transition_binding
    origin, peer = (get_topogen().gears[name] for name in ("leaf1", "leaf2"))
    device = f"vni{L2VNI_100}"

    _l3mh_knob(origin, 65011, False)
    try:
        for leaf in (origin, peer):
            config_add_l2vni(leaf, LEAF_LO[leaf.name], HOST_VID, L2VNI_100)
        _expect_transition(partial(_transition_vni, (origin, peer), True), "map L2VNI")
        _learn_transition_binding(origin, ip, mac)
        _expect_transition(
            partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=False),
            "receive the local L2 MAC/IP RT-2",
        )

        if operation == "down":
            origin.cmd_raises(f"ip link set dev {device} down")
        else:
            origin.cmd_raises("ip link add vrf62 type vrf table 1062")
            origin.cmd_raises("ip link set dev vrf62 up")
            origin.vtysh_cmd(
                f"configure terminal\nvrf vrf62\n vni {L2VNI_100}\nexit-vrf",
                raises=True,
            )

        def _withdrawn():
            if operation == "role-conversion":
                state = origin.vtysh_cmd(f"show evpn vni {L2VNI_100} json", isjson=True)
                if state.get("type") != "L3":
                    return f"{origin.name}: VNI has not switched to L3: {state}"
            for leaf in (origin, peer):
                route = _l2vni_rt2_path(leaf, L2VNI_100, 65011, ip=ip)
                if route is not None:
                    return f"{leaf.name}: retained old L2 RT-2 for {ip}: {route}"
            return None

        _expect_transition(_withdrawn, "withdraw the L2 RT-2")
        _settle()
        assert (failure := _withdrawn()) is None, failure

        if operation == "down":
            link = json.loads(origin.cmd_raises(f"ip -j link show {device}"))[0]
            assert "UP" not in link["flags"], link
    finally:
        if operation == "role-conversion":
            origin.vtysh_cmd(
                f"configure terminal\nvrf vrf62\n no vni {L2VNI_100}\nexit-vrf"
            )
            origin.run("ip link del vrf62")
        config_del_l2vni(origin, L2VNI_100)
        config_del_l2vni(peer, L2VNI_100)
        _l3mh_knob(origin, 65011, True)


@pytest.mark.usefixtures("l2_peer_neigh_capability")
@pytest.mark.parametrize(
    "peer_first,local_learn",
    [(True, False), (False, False), (True, True)],
    ids=["peer-first", "origin-first", "genuine-local"],
)
def test_l2_sync_neighbor_handoff_to_pure_l3(
    l3mh_transition_binding, peer_first, local_learn
):
    """A former L2 peer copy must not take ownership of a pure-L3 binding."""
    tgen = get_topogen()
    ip, mac = l3mh_transition_binding
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    kernel_neigh = "ip neigh show %s dev vlan%d" % (ip, HOST_VID)

    for leaf in (origin, peer):
        config_add_l2vni(leaf, LEAF_LO[leaf.name], HOST_VID, L2VNI_100)
    _expect_transition(partial(_transition_vni, (origin, peer), True), "map L2VNI")
    _learn_transition_binding(origin, ip, mac)
    _expect_transition(
        partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=False),
        "receive the origin's L2 RT-2 before handoff",
    )

    def _l2_peer_sync():
        neighbor = _transition_neigh(peer, L2VNI_100, ip)
        kernel = peer.cmd_raises(kernel_neigh).split()
        if (
            not neighbor.get("localInactive")
            or not neighbor.get("peerActive")
            or neighbor.get("mac") != mac
            or mac not in kernel
        ):
            return f"missing installed L2 peer copy: Zebra={neighbor} kernel={kernel}"
        return None

    _expect_transition(_l2_peer_sync, "install L2 peer copy on receiver")
    if local_learn:
        _learn_transition_binding(peer, ip, mac)

        def _l2_local():
            neighbor = _transition_neigh(peer, L2VNI_100, ip)
            if neighbor.get("type") != "local" or neighbor.get("localInactive"):
                return "receiver did not confirm its local learn: %s" % neighbor
            return None

        _expect_transition(_l2_local, "confirm a genuine local learn on receiver")

    first, second = (peer, origin) if peer_first else (origin, peer)

    def _detach(leaf):
        leaf.cmd_raises("ip link set dev vni%d nomaster" % L2VNI_100)
        _expect_transition(partial(_transition_vni, (leaf,), False), "detach L2VNI")

    _detach(first)
    if peer_first and not local_learn:
        _settle()
        neighbor = _transition_neigh(peer, L3VNI, ip)
        assert neighbor.get("type") != "local", "old L2 peer copy became local: %s" % (
            neighbor,
        )
        assert _pure_l3_rt2_path(peer, 65012, ip=ip, mac=mac) is None
        assert not peer.cmd_raises(kernel_neigh).strip(), "old L2 peer copy in kernel"
    elif not peer_first:

        def _held():
            if _pure_l3_rt2_path(peer, 65011, ip=ip, mac=mac) is None:
                return "receiver has not received the origin's pure-L3 RT-2"
            neighbor = _transition_neigh(peer, L3VNI, ip)
            if neighbor.get("type") != "remote" or neighbor.get("state") != "inactive":
                return "receiver has not held the pure-L3 RT-2: %s" % neighbor
            return None

        _expect_transition(_held, "hold pure-L3 RT-2 while receiver owns L2")
    _detach(second)

    def _final():
        if local_learn:
            neighbor = _transition_neigh(peer, L3VNI, ip)
            if neighbor.get("type") != "local" or _neigh_synced(peer, ip):
                return "genuine local learn lost ownership: %s" % neighbor
            if _pure_l3_rt2_path(peer, 65012, ip=ip, mac=mac) is None:
                return "genuine local learn has no pure-L3 RT-2"
            return None
        return _check_transition_binding(origin, peer, ip, mac, pure_l3=True)

    _expect_transition(_final, "settle the pure-L3 binding")
    for leaf in (first, second):
        leaf.cmd_raises("ip link del vni%d" % L2VNI_100)
    _settle()
    result = _final()
    assert result is None, "old L2 cleanup changed the pure-L3 binding: %s" % result


@pytest.mark.parametrize(
    "receiver_learned_locally", [False, True], ids=["sync", "local-arp"]
)
def test_pure_l3_rolling_l2vni_holds_peer_sync(
    l3mh_transition_binding, receiver_learned_locally
):
    """An existing and a newly received RT-2 wait until the peer loses L2."""
    tgen = get_topogen()
    ip, mac = l3mh_transition_binding
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    pure_l3 = partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True)
    delete_neighbor = "ip neigh del %s dev vlan%d" % (ip, HOST_VID)

    _learn_transition_binding(origin, ip, mac)
    _expect_transition(pure_l3, "initial pure-L3 sync")

    if receiver_learned_locally:
        peer.cmd_raises(
            "ip neigh replace %s lladdr %s dev vlan%d nud reachable"
            % (ip, mac, HOST_VID)
        )
        _expect_transition(
            lambda: (
                None
                if _transition_neigh(peer, L3VNI, ip).get("type") == "local"
                else "peer did not take ownership of its local ARP"
            ),
            "receiver's local learn",
        )
        peer.cmd_raises(delete_neighbor)
        _expect_transition(pure_l3, "fallback to the existing peer RT-2")

    def _held():
        if _pure_l3_rt2_path(peer, 65011, ip=ip, mac=mac) is None:
            return "peer has not received the pure-L3 RT-2"
        if (
            _transition_neigh(peer, L3VNI, ip).get("state") == "active"
            or _transition_neigh(peer, L3VNI, ip).get("l3mhManaged")
            or _neigh_synced(peer, ip)
            or _mac_static_pinned(peer, mac, HOST_VID)
        ):
            return "peer installed pure-L3 sync on its L2VNI"
        return None

    config_add_l2vni(peer, LEAF_LO[peer.name], HOST_VID, L2VNI_100)
    _expect_transition(partial(_transition_vni, (peer,), True), "add peer L2VNI")
    _expect_transition(_held, "existing peer RT-2")
    origin.cmd_raises(delete_neighbor)
    _expect_transition(
        lambda: (
            None
            if _pure_l3_rt2_path(peer, 65011, ip=ip, mac=mac) is None
            else "peer still sees the original RT-2"
        ),
        "withdraw the existing RT-2",
    )

    _learn_transition_binding(origin, ip, mac)
    _expect_transition(_held, "new peer RT-2")
    _assert_settled(lambda: _held() is not None, _held)

    peer.cmd_raises("ip link del vni%d" % L2VNI_100)
    _expect_transition(partial(_transition_vni, (peer,), False), "remove peer L2VNI")
    _expect_transition(pure_l3, "install the held RT-2")
    assert _transition_neigh(peer, L3VNI, ip)["l3mhState"] == "peer-sync-protected"


def test_l2vni_low_vni_rt2_not_pure_l3(l3mh_transition_binding):
    """A low L2VNI label must not be decoded as an Explicit NULL label."""
    tgen = get_topogen()
    ip, mac = l3mh_transition_binding
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    vni = 5

    def _only_l2():
        if _l2vni_rt2_path(peer, vni, 65011, ip=ip) is None:
            return "peer is missing the VNI %d RT-2 for %s" % (vni, ip)
        if _transition_neigh(peer, L3VNI, ip).get("type") == "remote":
            return "peer treated the VNI %d RT-2 for %s as pure L3" % (vni, ip)
        return None

    try:
        for leaf in (origin, peer):
            config_add_l2vni(leaf, LEAF_LO[leaf.name], HOST_VID, vni)
        _expect_transition(
            lambda: (
                None
                if all(_l2vni_present(leaf, vni) for leaf in (origin, peer))
                else "low VNI %d has not mapped to VLAN %d" % (vni, HOST_VID)
            ),
            "map the low L2VNI",
        )
        _learn_transition_binding(origin, ip, mac)
        _expect_transition(_only_l2, "receive the low L2VNI RT-2")
        _assert_settled(lambda: _only_l2() is not None, _only_l2)
    finally:
        for leaf in (peer, origin):
            config_del_l2vni(leaf, vni)

    _expect_transition(
        partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True),
        "pure-L3 sync after the low L2VNI is gone",
    )


def test_pure_l3_rt2_not_replayed_into_l2vni_with_same_rt(l3mh_transition_binding):
    """An L2VNI sharing the IP-VRF RT must skip pure-L3 RT-2s on import."""
    tgen = get_topogen()
    ip, mac = l3mh_transition_binding
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    vni = 7

    def _in_l2vni():
        rt = peer.vtysh_cmd("show bgp l2vpn evpn route vni %d type macip" % vni)
        if ip in rt:
            return "pure-L3 RT-2 in peer's VNI %d table:\n%s" % (vni, rt)
        macs = peer.vtysh_cmd("show evpn mac vni %d" % vni)
        if mac.lower() in macs.lower():
            return "pure-L3 MAC in peer's Zebra VNI %d:\n%s" % (vni, macs)
        return None

    def _vni_up():
        out = peer.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni)
        if json.loads(out or "{}").get("inKernel") != "True":
            return "peer VNI %d is not up" % vni
        return None

    _learn_transition_binding(origin, ip, mac)
    pure_l3 = partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True)
    _expect_transition(pure_l3, "initial pure-L3 sync")
    try:
        _evpn_vni_config(peer, "vni %d\n  route-target import 65011:%d" % (vni, L3VNI))
        config_add_l2vni(peer, LEAF_LO[peer.name], HOST_VID2, vni)
        _expect_transition(_vni_up, "L2VNI ready for import")
        _assert_settled(lambda: _in_l2vni() is not None, _in_l2vni)
        assert pure_l3() is None, "pure-L3 sync lost on peer: %s" % pure_l3()
    finally:
        config_del_l2vni(peer, vni)
        _evpn_vni_config(peer, "no vni %d" % vni)


@contextlib.contextmanager
def _active_host(host, dst):
    """Keep a host's SVI ARP continuously reachable across a bridge reconfig by
    sending a steady ping stream, modelling a normally-active host. A one-shot
    ARP can be flushed by the bridge reconfig before the L2VNI is associated;
    a continuously-active host keeps the neighbor present for the handoff."""
    p = linux.ping_stream(host, dst, interval=0.3, deadline=70)
    try:
        yield
    finally:
        p.terminate()
        p.wait()


def test_pure_l3_bd_gains_l2vni_transfers_ownership_bp_down():
    """
    When a pure-L3 (no-L2VNI) BD gains an L2VNI, ownership of host1 moves from
    the pure-L3 singleton to the L2VNI EVI. Model: delete the old owner's state,
    then rebuild under the new owner. Asserted end-to-end: the pure-L3 RT-2
    (vni=0/L3VNI) is withdrawn, leaf2's pure-L3 synced extern_learn neighbor is
    cleaned up, the L2VNI becomes live/mapped to VLAN100, and the L2VNI MAC-IP
    RT-2 (vni=<L2VNI>) is originated for host1 -- so no host is left with zebra
    ownership but no BGP route.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    _ping(tgen.gears["host1"], ANYCAST_GW)
    host1_mac = evpn_link_mac(tgen.gears["host1"], "bond0")

    def _expect(fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, result

    # Baseline: the local learner owns the pure-L3 RT-2 and its peer syncs.
    _expect(lambda: _pure_l3_mh_pair_ok(leaf1, leaf2, host1_mac))

    # Refresh host1's ARP so it is REACHABLE (not stale) when the VXLAN device
    # is added: a stale SVI neighbor can be flushed by the bridge reconfig
    # before the L2VNI is associated, leaving nothing to hand off.
    _ping(tgen.gears["host1"], ANYCAST_GW)

    # Add an L2VNI to VLAN100 on both peers while host1 stays active so its ARP
    # survives the bridge reconfig and hands off to the L2VNI EVI.
    with _active_host(tgen.gears["host1"], ANYCAST_GW):
        for leaf, lo in ((leaf1, LEAF_LO["leaf1"]), (leaf2, LEAF_LO["leaf2"])):
            config_add_l2vni(leaf, lo, HOST_VID, L2VNI_100)
        try:
            # The pure-L3 owner relinquishes on both leaves, independent of
            # which side learned the host locally.
            for leaf, asn in ((leaf1, 65011), (leaf2, 65012)):
                _expect(
                    lambda leaf=leaf, asn=asn: (
                        None
                        if _pure_l3_rt2_path(leaf, asn) is None
                        else "%s pure-L3 RT-2 still present after L2VNI added"
                        % leaf.name
                    )
                )
                _expect(
                    lambda leaf=leaf: (
                        None
                        if not _host1_synced(leaf)
                        else "%s pure-L3 synced neighbor not cleaned after L2VNI added"
                        % leaf.name
                    )
                )
            # New owner (L2VNI) live/mapped to VLAN100 and originates host1's
            # MAC-IP (no host left with zebra ownership but no BGP route).
            for leaf in (leaf1, leaf2):
                _expect(
                    lambda leaf=leaf: (
                        None
                        if _l2vni_present(leaf)
                        else "L2VNI not live on %s VLAN100" % leaf.name
                    )
                )

            def _l2_rt2_present():
                if _l2vni_rt2_path(leaf1, L2VNI_100, 65011) is not None:
                    return None
                if _l2vni_rt2_path(leaf2, L2VNI_100, 65012) is not None:
                    return None
                return "L2VNI MAC-IP RT-2 missing on both leaves"

            _expect(_l2_rt2_present)
        finally:
            for leaf in (leaf1, leaf2):
                config_del_l2vni(leaf, L2VNI_100, unslave_first=True)

    # Sanity: pure-L3 ownership returns once the L2VNI is gone; the full
    # rebuild is asserted by test_l2vni_bd_loses_l2vni_returns_to_pure_l3.
    # The bridge reconfig can flush host1's ARP, so keep it active to re-learn.
    with _active_host(tgen.gears["host1"], ANYCAST_GW):
        _expect(lambda: _pure_l3_mh_pair_ok(leaf1, leaf2, host1_mac))


def test_l2vni_loss_handoffs_local_neigh_without_relearn():
    """
    L2VNI removal must re-originate host1's pure-L3 RT-2 from the L2 neighbor
    table. It must not depend on a kernel neighbor probe: NUD_INCOMPLETE drops
    the MAC, and with no ARP reply (host ARP disabled here; LACP-hash on a live
    host) the originator never re-learns. That is the netdef failure of
    test_l2vni_bd_loses_l2vni_returns_to_pure_l3.

    Do not use run_and_expect() for the post-delete check: its floor is 15s,
    which is long enough for a probe or bridge reconfig to invent a NEWNEIGH.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    host1 = tgen.gears["host1"]
    _ping(host1, ANYCAST_GW)

    def _expect(fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, result

    l2vni_on = False
    arp_off = False
    with _active_host(host1, ANYCAST_GW):
        for leaf, lo in ((leaf1, LEAF_LO["leaf1"]), (leaf2, LEAF_LO["leaf2"])):
            config_add_l2vni(leaf, lo, HOST_VID, L2VNI_100)
        l2vni_on = True
        for leaf, asn in ((leaf1, 65011), (leaf2, 65012)):
            # Make both leaves deterministic local learners. This covers the
            # ARM failure where leaf2 retained the final local kernel neighbor
            # while only leaf1's handoff had been tested.
            linux.neighbor_replace(
                leaf,
                HOST_IP["host1"],
                f"vlan{HOST_VID}",
                "reachable",
                mac=_host_bond_mac(host1),
                check=False,
            )
            _expect(
                lambda leaf=leaf, asn=asn: (
                    None
                    if _l2vni_rt2_path(leaf, L2VNI_100, asn) is not None
                    else "%s L2VNI MAC-IP RT-2 missing" % leaf.name
                )
            )
        # The leftover pure-L3 RT-2 from before the L2VNI was added must be
        # gone; otherwise the post-delete check would pass without a handoff.
        for leaf, asn in ((leaf1, 65011), (leaf2, 65012)):
            _expect(
                lambda leaf=leaf, asn=asn: (
                    None
                    if _pure_l3_rt2_path(leaf, asn) is None
                    else "%s pure-L3 RT-2 still present after L2VNI added" % leaf.name
                )
            )

    # Host stays on the ES but will not answer ARP, so a kernel probe cannot
    # re-learn it. The handoff must originate from zebra's L2 neighbor table.
    try:
        linux.link_arp(host1, "bond0", False, check=False)
        linux.sysctl_set(
            host1, "net.ipv4.conf.bond0.arp_ignore", "8", quiet=False, check=False
        )
        linux.sysctl_set(
            host1, "net.ipv4.conf.all.arp_ignore", "8", quiet=False, check=False
        )
        arp_off = True
        for leaf in (leaf1, leaf2):
            config_del_l2vni(leaf, L2VNI_100)
        l2vni_on = False

        # Drain zebra/bgpd queues from the VXLAN delete, then one observation:
        # both locally retained neighbors must already have RT-2s from the
        # in-memory handoff/reconciliation.
        _settle()
        result = _pure_l3_mh_pair_ok(leaf1, leaf2, _host_bond_mac(host1))
        assert result is None, result
    finally:
        if arp_off:
            linux.sysctl_set(
                host1, "net.ipv4.conf.bond0.arp_ignore", "0", quiet=False, check=False
            )
            linux.sysctl_set(
                host1, "net.ipv4.conf.all.arp_ignore", "0", quiet=False, check=False
            )
            linux.link_arp(host1, "bond0", True, check=False)
        if l2vni_on:
            for leaf in (leaf1, leaf2):
                config_del_l2vni(leaf, L2VNI_100)
        _ping(host1, ANYCAST_GW)
        _fallback_host1_to_peer_sync(leaf2)
