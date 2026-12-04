# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

"""L3MH VNI role changes and L2VNI-to-L3MH handoff."""

import json
from pathlib import Path

from functools import partial
from lib.topogen import get_topogen

from .l3mh_topology import (
    ES1_ID,
    HOST_VID,
    HOST_VID2,
    L2VNI_100,
    L3VNI,
    LEAF_LO,
    VRF,
    _assert_settled,
    _check_transition_binding,
    _evpn_vni_config,
    _expect_transition,
    _l2vni_present,
    _l2vni_rt2_path,
    _l3mh_knob,
    _learn_transition_binding,
    _mac_static_pinned,
    _neigh_synced,
    _pure_l3_rt2_path,
    _settle,
    _transition_neigh,
    _transition_vni,
    check_local_es,
    config_add_l2vni,
    config_del_l2vni,
)

import pytest

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


@pytest.mark.parametrize(
    "single_vxlan", [False, True], ids=["per-vni", "single-device"]
)
def test_pure_l3_bd_gains_l2vni_transfers_ownership(
    l3mh_transition_binding, single_vxlan
):
    """An existing pure-L3 binding moves to L2 when its BD gains an L2VNI."""
    tgen = get_topogen()
    ip, mac = l3mh_transition_binding
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))

    _learn_transition_binding(origin, ip, mac)
    _expect_transition(
        partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True),
        "pure-L3 starting state",
    )
    zebra_log = Path(origin.logdir) / origin.name / "zebra.log"
    origin.vtysh_cmd("debug zebra vxlan", raises=True)
    offset = zebra_log.stat().st_size
    try:
        for leaf in (origin, peer):
            if not single_vxlan:
                config_add_l2vni(leaf, LEAF_LO[leaf.name], HOST_VID, L2VNI_100)
                continue

            # Use a separate port from the existing L3VNI listener. Map the
            # VLAN after the device is up so Zebra creates the EVI on attach.
            dev = f"vni{L2VNI_100}"
            leaf.cmd_raises(
                f"ip link add {dev} type vxlan dstport 8472 "
                f"local {LEAF_LO[leaf.name]} nolearning external"
            )
            leaf.cmd_raises(f"ip link set dev {dev} master br_default")
            leaf.cmd_raises(f"bridge link set dev {dev} vlan_tunnel on")
            leaf.cmd_raises(f"bridge vlan del vid 1 dev {dev}")
            leaf.cmd_raises(f"bridge vlan add dev {dev} vid {HOST_VID}")
            leaf.cmd_raises(f"ip link set up dev {dev}")
            leaf.cmd_raises(
                f"bridge vlan add dev {dev} vid {HOST_VID} tunnel_info id {L2VNI_100}"
            )
        _expect_transition(partial(_transition_vni, (origin, peer), True), "add L2VNI")
        _expect_transition(
            partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=False),
            "L2VNI owns the existing binding",
        )

        with zebra_log.open("rb") as log:
            log.seek(offset)
            lines = log.read().decode(errors="replace").splitlines()

        def first_line(*fields):
            return next(
                (i for i, line in enumerate(lines) if all(f in line for f in fields)),
                -1,
            )

        vni_add = first_line(f"Send EVPN_ADD {L2VNI_100} ")
        l2_add = first_line(
            "Send MACIP Add", f"MAC {mac} IP {ip} ", f"L2-VNI {L2VNI_100} "
        )
        l3_del = first_line("Send MACIP Del", f"MAC {mac} IP {ip} ", f"L2-VNI {L3VNI} ")
        dump = first_line("Reading MAC FDB and Neighbors", f"VNI {L2VNI_100} ")
        assert 0 <= vni_add < l2_add < l3_del < dump, (vni_add, l2_add, l3_del, dump)
    finally:
        origin.vtysh_cmd("no debug zebra vxlan", raises=True)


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
    [(True, False), (False, False), (True, True), (False, True)],
    ids=["peer-first", "origin-first", "genuine-local", "origin-first-genuine-local"],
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
    if not peer_first and local_learn:
        observer = tgen.gears["leaf3"]

        def _observer():
            if _pure_l3_rt2_path(observer, 65011, ip=ip, mac=mac):
                return "leaf3 still sees the withdrawn origin path"
            if not _pure_l3_rt2_path(observer, 65012, ip=ip, mac=mac):
                return "leaf3 lost the receiver's genuine local path"
            return _final()

        origin.cmd_raises(f"ip neigh del {ip} dev vlan{HOST_VID}")
        _expect_transition(_observer, "preserve the receiver's RT-2 after withdrawal")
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


@pytest.mark.parametrize(
    "l3mh_transition_binding,withdraw_while_held",
    [
        (("45.0.0.182", "00:00:5e:00:53:b6", (HOST_VID,)), False),
        (("45.0.0.182", "00:00:5e:00:53:b6", (HOST_VID,)), True),
        (("fd00:45::1f2", "00:00:5e:00:53:f2", (HOST_VID,)), False),
    ],
    indirect=["l3mh_transition_binding"],
    ids=["ipv4", "peer-withdraws-while-held", "ipv6-router"],
)
def test_local_peer_copy_survives_l2vni_round_trip(
    l3mh_transition_binding, withdraw_while_held
):
    """Hold an existing peer RT-2 while a genuine local neighbor moves to L2."""
    tgen = get_topogen()
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    ip, mac = l3mh_transition_binding
    router = ":" in ip
    show_neighbor = f"ip neigh show {ip} dev vlan{HOST_VID}"
    delete_neighbor = f"ip neigh del {ip} dev vlan{HOST_VID}"

    def _path(leaf, asn):
        return _pure_l3_rt2_path(leaf, asn, ip=ip, mac=mac)

    def _local(peer_active):
        neighbor = _transition_neigh(peer, L3VNI, ip)
        if (
            neighbor.get("type") != "local"
            or bool(neighbor.get("peerActive")) != peer_active
            or not _path(peer, 65012)
            or _neigh_synced(peer, ip)
        ):
            return f"local with peerActive={peer_active} expected: {neighbor}"
        return None

    if router:
        origin.cmd_raises(
            f"bridge fdb replace {mac} dev hostbond1 master vlan {HOST_VID} dynamic"
        )
        origin.cmd_raises(
            f"ip -6 neigh replace {ip} lladdr {mac} dev vlan{HOST_VID} nud stale router"
        )
    else:
        _learn_transition_binding(origin, ip, mac)
    synced = partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True)
    _expect_transition(synced, "install the initial peer copy")
    _learn_transition_binding(peer, ip, mac)
    _expect_transition(partial(_local, True), "local learn keeps the peer copy")

    def _held():
        local = _transition_neigh(peer, L2VNI_100, ip)
        held = _transition_neigh(peer, L3VNI, ip)
        if (
            local.get("type") != "local"
            or local.get("localInactive")
            or held.get("type") != "remote"
            or held.get("state") != "inactive"
            or not _path(peer, 65011)
            or _path(peer, 65012)
            or _neigh_synced(peer, ip)
            or _mac_static_pinned(peer, mac, HOST_VID)
        ):
            return f"L2 local={local}, held L3 copy={held}"
        return None

    config_add_l2vni(peer, LEAF_LO[peer.name], HOST_VID, L2VNI_100)
    _expect_transition(_held, "L2 owns the neighbor while the pure-L3 peer copy is held")

    def _withdrawn():
        if _path(peer, 65011) or _transition_neigh(peer, L3VNI, ip):
            return "withdrawn pure-L3 RT-2 still has a held neighbor"
        return None

    if withdraw_while_held:
        origin.cmd_raises(delete_neighbor)
        _expect_transition(_withdrawn, "withdraw the held peer copy while L2 owns the BD")

    peer.cmd_raises(f"ip link del vni{L2VNI_100}")
    _expect_transition(
        partial(_local, not withdraw_while_held), "restore the local pure-L3 origin"
    )
    peer.cmd_raises(delete_neighbor)

    def _after_local_delete():
        if _path(peer, 65012):
            return "receiver still originates its deleted neighbor"
        kernel = peer.cmd_raises(show_neighbor).split()
        if withdraw_while_held:
            if _withdrawn() or kernel or _mac_static_pinned(peer, mac, HOST_VID):
                return f"withdrawn peer copy was restored: kernel={kernel}"
            return None
        error = synced()
        if error:
            return error
        if ("router" in kernel) != router:
            return f"wrong router flag on the restored peer copy: {kernel}"
        return None

    _expect_transition(_after_local_delete, "check fallback after local neighbor deletion")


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
