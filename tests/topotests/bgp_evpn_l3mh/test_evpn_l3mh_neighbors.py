# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

"""L3MH SVI lifecycle, neighbor ownership, FDB learns and mobility."""

import json
import os
import re

from functools import partial
from lib import evpn_packets, linux, topotest
from lib.l3mh_netlink import observe_reachable
from lib.topogen import get_topogen

from .l3mh_topology import (
    _assert_settled,
    _bridge_mac,
    _check_transition_binding,
    _expect_transition,
    _host1_local,
    _host1_mac,
    _host1_neigh_line,
    _host1_synced,
    _host_bond_mac,
    _l3mh_knob,
    _learn_transition_binding,
    _local_rt2_version,
    _mac_static_pinned,
    _neigh_synced,
    _ping,
    _pure_l3_rt2_path,
    _relearn_local_fdb,
    _settle,
    _synced_neigh_on_vlan_only,
    _transition_neigh,
    ANYCAST_GW,
    ANYCAST_GW2,
    config_access_port,
    config_add_l2vni,
    config_del_l2vni,
    ES1_ID,
    ES2_ID,
    HOST3_IP,
    HOST_IP,
    HOST_VID,
    HOST_VID2,
    HOST_VID3,
    L3VNI,
    LEAF_LO,
    VRF,
    WAIT_COUNT,
    WAIT_STEP,
)

import pytest

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def test_pure_l3_svi_vrf_move_flushes_sync():
    """
    Moving an SVI into a VRF with a different L3VNI singleton must flush the
    old L3VNI's neighbors for that SVI.  The leftover-ETAG test reimports
    after the move, so it does not prove the leftover; this test does not
    bounce the knob.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2 = tgen.gears["leaf2"]
    svi = "vlan%d" % HOST_VID2

    def _synced(ip, dev):
        for line in leaf2.run("ip neigh show dev %s" % dev).splitlines():
            if line.split()[:1] == [ip] and "extern_learn" in line:
                return True
        return False

    def _zebra_neigh(ip):
        out = leaf2.vtysh_cmd("show evpn arp-cache vni %d ip %s json" % (L3VNI, ip))
        try:
            return json.loads(out)
        except Exception:  # pragma: no cover - defensive
            return {}

    def _expect(fn, msg):
        _, result = topotest.run_and_expect(
            lambda: None if fn() else msg, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    def _reimport():
        leaf2.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65012\n"
            " address-family l2vpn evpn\n"
            "  advertise-all-vni\n"
        )
        leaf2.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65012\n"
            " address-family l2vpn evpn\n"
            "  advertise-all-vni l3vni-neigh\n"
        )

    tgen.gears["host1"].run("ping -c 2 -W 1 -I %s %s" % (HOST3_IP, ANYCAST_GW2))
    _expect(lambda: _synced(HOST3_IP, svi), "host3 not synced on leaf2 at baseline")
    _expect(
        lambda: _zebra_neigh(HOST3_IP).get("state") == "active",
        "host3 not active in L3VNI %d arp-cache at baseline" % L3VNI,
    )

    leaf2.run("ip link add vrf2 type vrf table 1002")
    leaf2.run("ip link set dev vrf2 up")
    try:
        leaf2.run("ip link set dev %s master vrf2" % svi)
        _assert_settled(
            lambda: _zebra_neigh(HOST3_IP).get("state") == "active",
            lambda: "host3 leftover active in L3VNI %d after VRF move: %s"
            % (L3VNI, _zebra_neigh(HOST3_IP)),
        )
        leaf2.run("ip link set dev %s master %s" % (svi, VRF))
        _expect(
            lambda: _synced(HOST3_IP, svi)
            and _zebra_neigh(HOST3_IP).get("state") == "active",
            "host3 not re-synced once %s is back in %s" % (svi, VRF),
        )
    finally:
        leaf2.run("ip link set dev %s master %s" % (svi, VRF))
        leaf2.run("ip link del vrf2")
        _reimport()
        tgen.gears["host1"].run("ping -c 2 -W 1 -I %s %s" % (HOST3_IP, ANYCAST_GW2))
        _expect(
            lambda: _synced(HOST3_IP, svi),
            "host3 not synced on leaf2 after VRF-move cleanup",
        )


def test_pure_l3_svi_vrf_move_falls_back_to_peer():
    """
    A LOCAL host with ES_PEER_ACTIVE must fall back to the peer copy when its
    SVI leaves the L3VNI's VRF. bgpd does not re-send the peer RT-2, so after
    the SVI returns the held remote must reinstall without a knob bounce.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2 = tgen.gears["leaf2"]
    svi = "vlan%d" % HOST_VID
    ip = HOST_IP["host1"]
    mac = _host_bond_mac(tgen.gears["host1"])
    _ping(tgen.gears["host1"], ANYCAST_GW)

    def _zebra_neigh():
        out = leaf2.vtysh_cmd("show evpn arp-cache vni %d ip %s json" % (L3VNI, ip))
        try:
            return json.loads(out)
        except Exception:  # pragma: no cover - defensive
            return {}

    def _expect(fn, msg):
        _, result = topotest.run_and_expect(
            lambda: None if fn() else msg, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    _expect(
        lambda: _host1_synced(leaf2) or _host1_local(leaf2), "host1 missing on leaf2"
    )
    leaf2.run("ip neigh replace %s lladdr %s dev %s nud reachable" % (ip, mac, svi))
    _relearn_local_fdb(leaf2, mac)
    _expect(
        lambda: _host1_local(leaf2) and _pure_l3_rt2_path(leaf2, 65012) is not None,
        "leaf2 did not take host1 as local before the VRF move",
    )
    _expect(
        lambda: _pure_l3_rt2_path(tgen.gears["leaf1"], 65011) is not None,
        "leaf1 is not advertising host1 (no peer copy to fall back to)",
    )

    leaf2.run("ip link add vrf2 type vrf table 1002")
    leaf2.run("ip link set dev vrf2 up")
    try:
        leaf2.run("ip link set dev %s master vrf2" % svi)
        _assert_settled(
            lambda: _host1_local(leaf2) or _zebra_neigh().get("type") == "local",
            lambda: "leaf2 still holds a LOCAL host1 after VRF move: %s"
            % _zebra_neigh(),
        )
        leaf2.run("ip link set dev %s master %s" % (svi, VRF))
        _expect(
            lambda: _host1_synced(leaf2) and _mac_static_pinned(leaf2, mac, HOST_VID),
            "host1 not restored from the peer copy once %s is back in %s: %s"
            % (svi, VRF, leaf2.run("ip neigh show dev %s" % svi)),
        )
    finally:
        leaf2.run("ip link set dev %s master %s" % (svi, VRF))
        leaf2.run("ip link del vrf2")
        if not _host1_synced(leaf2) and not _host1_local(leaf2):
            _l3mh_knob(leaf2, 65012, False)
            _l3mh_knob(leaf2, 65012, True)

    _ping(tgen.gears["host1"], ANYCAST_GW)
    _expect(
        lambda: _host1_synced(leaf2) or _host1_local(leaf2),
        "host1 missing on leaf2 after VRF-move peer-fallback cleanup",
    )


def test_pure_l3_svi_vrf_move_reconciles_mixed_neighbors():
    """Flush only the moved SVI and restore every surviving peer copy."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    fallback = tuple(
        (f"45.0.0.{i}", f"00:00:5e:00:53:{i:02x}", HOST_VID) for i in range(210, 213)
    )
    remote_only = ("45.0.0.213", "00:00:5e:00:53:d5", HOST_VID)
    local_only = ("45.0.0.214", "00:00:5e:00:53:d6", HOST_VID)
    other_svi = ("45.0.1.215", "00:00:5e:00:53:d7", HOST_VID2)
    moving = (*fallback, remote_only, local_only)
    all_bindings = (*moving, other_svi)
    svi = f"vlan{HOST_VID}"

    def _synced(binding):
        ip, mac, vid = binding
        return _check_transition_binding(origin, peer, ip, mac, pure_l3=True, vid=vid)

    def _local_ready():
        for ip, mac, vid in (*fallback, local_only):
            neighbor = _transition_neigh(peer, L3VNI, ip)
            route = _pure_l3_rt2_path(origin, 65012, ip=ip, mac=mac, eth_tag=vid)
            if (
                neighbor.get("type") != "local"
                or bool(neighbor.get("peerActive")) != ((ip, mac, vid) in fallback)
                or route is None
            ):
                return f"{ip}: local neighbor or peer backing not ready: {neighbor}, {route}"
        return None

    def _moved():
        for ip, mac, vid in moving:
            route = _pure_l3_rt2_path(origin, 65012, ip=ip, mac=mac, eth_tag=vid)
            neighbor = _transition_neigh(peer, L3VNI, ip)
            state = (neighbor.get("type"), neighbor.get("state"))
            expected = (
                (None, None) if (ip, mac, vid) == local_only else ("remote", "inactive")
            )
            kernel = peer.cmd_raises(f"ip neigh show {ip} dev vlan{vid}").strip()
            if (
                state != expected
                or route
                or kernel
                or _mac_static_pinned(peer, mac, vid)
            ):
                return f"{ip}: Zebra={neighbor}, old RT-2={route}, kernel={kernel!r}"
        return _synced(other_svi)

    vrf = "vrf-move"
    peer.cmd_raises(f"ip link add {vrf} type vrf table 1098")
    try:
        peer.cmd_raises(f"ip link set dev {vrf} up")
        for binding in (*fallback, remote_only, other_svi):
            _learn_transition_binding(origin, *binding)
            _expect_transition(partial(_synced, binding), f"sync {binding[0]}")
        for binding in fallback:
            _learn_transition_binding(peer, *binding, peer_static=True)
        _learn_transition_binding(peer, *local_only)
        _expect_transition(_local_ready, "confirm local origins and saved peer copies")

        peer.cmd_raises(f"ip link set dev {svi} master {vrf}")
        _expect_transition(_moved, "withdraw and flush the moved SVI")
        peer.cmd_raises(f"ip link set dev {svi} master {VRF}")
        for binding in (*fallback, remote_only, other_svi):
            _expect_transition(partial(_synced, binding), f"restore {binding[0]}")
        ip, mac, vid = local_only
        assert not _transition_neigh(peer, L3VNI, ip)
        assert _pure_l3_rt2_path(origin, 65012, ip=ip, mac=mac, eth_tag=vid) is None
    finally:
        peer.cmd_raises(f"ip link set dev {svi} master {VRF}")
        peer.cmd_raises(f"ip link del {vrf}")
        for leaf in (origin, peer):
            for ip, mac, vid in all_bindings:
                leaf.cmd_raises(
                    f"ip neigh replace {ip} lladdr {mac} dev vlan{vid} nud failed"
                )
                leaf.run(f"ip neigh del {ip} dev vlan{vid} 2>/dev/null")
                leaf.run(
                    f"bridge fdb del {mac} dev hostbond1 master vlan {vid} 2>/dev/null"
                )

        def _clean():
            for leaf in (origin, peer):
                for ip, mac, vid in all_bindings:
                    if _transition_neigh(leaf, L3VNI, ip) or _mac_static_pinned(
                        leaf, mac, vid
                    ):
                        return f"{leaf.name}: retained {ip} after cleanup"
            return None

        _expect_transition(_clean, "remove synthetic test bindings")


@pytest.mark.parametrize("late", ["svi", "bd_then_svi", "svi_then_bd"])
def test_pure_l3_sync_waits_for_svi(late):
    """
    leaf1 advertises a host on a VLAN that leaf2 is not yet set up for: either
    only the SVI is missing, or the whole access BD (bond VLAN membership and
    SVI) is configured afterwards, in either order. zebra must keep the RT-2 and
    install the synced neighbor and its static sync-MAC FDB entry once the VLAN
    is complete, with no new route update.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    vid = 104
    mac, ip = "00:00:5e:00:53:e3", "45.0.4.10"

    def _expect(step, fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, "%s: %s" % (step, result)

    def _bd_add(dut):
        dut.run("bridge vlan add vid %d dev br_default self" % vid)
        dut.run("bridge vlan add vid %d dev hostbond1" % vid)

    def _svi_add(dut):
        dut.run("ip link add link br_default name vlan%d type vlan id %d" % (vid, vid))
        dut.run("ip link set dev vlan%d master %s" % (vid, VRF))
        dut.run("ip link set dev vlan%d up" % vid)

    def _bd_del(dut):
        dut.run("ip link del vlan%d 2>/dev/null" % vid)
        dut.run("bridge vlan del vid %d dev hostbond1" % vid)
        dut.run("bridge vlan del vid %d dev br_default self" % vid)

    def _leaf2_synced():
        for line in leaf2.run("ip neigh show %s" % ip).splitlines():
            if "extern_learn" in line.split():
                return line
        return None

    _bd_add(leaf1)
    _svi_add(leaf1)
    if late == "svi":
        _bd_add(leaf2)
    try:
        leaf1.run("bridge fdb add %s dev hostbond1 master vlan %d dynamic" % (mac, vid))
        leaf1.run("ip neigh replace %s lladdr %s dev vlan%d nud stale" % (ip, mac, vid))
        _expect(
            "RT-2 on leaf2",
            lambda: (
                None
                if _pure_l3_rt2_path(leaf2, 65011, ip=ip, eth_tag=vid)
                else "leaf2 has no pure-L3 RT-2 for %s" % ip
            ),
        )
        _assert_settled(
            lambda: _leaf2_synced() is not None,
            lambda: "%s synced on leaf2 with no SVI: %s" % (ip, _leaf2_synced()),
        )

        if late == "svi_then_bd":
            _svi_add(leaf2)
            _bd_add(leaf2)
        else:
            if late == "bd_then_svi":
                _bd_add(leaf2)
            _svi_add(leaf2)
        _expect(
            "VLAN completed",
            lambda: (
                None
                if _leaf2_synced()
                and "vlan%d" % vid in _leaf2_synced()
                and _mac_static_pinned(leaf2, mac, vid)
                else "%s not synced on leaf2 vlan%d with its static sync-MAC"
                % (ip, vid)
            ),
        )
    finally:
        leaf1.run("ip neigh del %s dev vlan%d 2>/dev/null" % (ip, vid))
        leaf1.run(
            "bridge fdb del %s dev hostbond1 master vlan %d 2>/dev/null" % (mac, vid)
        )
        _expect(
            "cleanup",
            lambda: (
                None
                if _pure_l3_rt2_path(leaf2, 65011, ip=ip, eth_tag=vid) is None
                else "leaf2 still has the RT-2 for %s" % ip
            ),
        )
        _bd_del(leaf2)
        _bd_del(leaf1)


def test_pure_l3_local_learn_over_synced_keeps_neigh():
    """
    host1's synced (extern_learn) neighbor on leaf2 is replaced by a locally
    learned entry on the same SVI. zebra must keep that local entry and
    advertise it, not delete it as if it were the old synced copy.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2 = tgen.gears["leaf2"]
    svi = "vlan%d" % HOST_VID
    _ping(tgen.gears["host1"], ANYCAST_GW)
    host1_mac = tgen.gears["host1"].run("cat /sys/class/net/bond0/address").strip()

    def _knob(enable):
        leaf2.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65012\n"
            " address-family l2vpn evpn\n"
            "  advertise-all-vni%s\n" % (" l3vni-neigh" if enable else "")
        )

    def _expect(fn, msg):
        _, result = topotest.run_and_expect(
            lambda: None if fn() else msg, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    _expect(lambda: _host1_synced(leaf2), "host1 not synced on leaf2 at baseline")

    try:
        # Without extern_learn, the kernel reports it to zebra as a local learn.
        leaf2.run(
            "ip neigh replace %s lladdr %s dev %s nud reachable"
            % (HOST_IP["host1"], host1_mac, svi)
        )
        _relearn_local_fdb(leaf2, host1_mac)
        _expect(
            lambda: _pure_l3_rt2_path(leaf2, 65012) is not None,
            "leaf2 does not advertise host1 after the local learn",
        )
        _assert_settled(
            lambda: not _host1_local(leaf2),
            lambda: "local host1 entry deleted on leaf2: %s"
            % leaf2.run("ip neigh show dev %s" % svi),
        )
        assert (
            _pure_l3_rt2_path(leaf2, 65012) is not None
        ), "leaf2 withdrew host1's local RT-2"
    finally:
        leaf2.run("ip neigh del %s dev %s" % (HOST_IP["host1"], svi))
        _knob(False)
        _knob(True)

    _expect(lambda: _host1_synced(leaf2), "host1 not re-synced on leaf2")


@pytest.mark.parametrize(
    "l3mh_transition_binding,order",
    [
        (("45.0.0.188", "00:00:5e:00:53:bc", (HOST_VID,)), "peer-withdraw-first"),
        (("45.0.0.189", "00:00:5e:00:53:bd", (HOST_VID,)), "local-delete-first"),
        (("45.0.0.190", "00:00:5e:00:53:be", (HOST_VID,)), "late-peer"),
    ],
    indirect=["l3mh_transition_binding"],
    ids=["peer-withdraw-first", "local-delete-first", "late-peer"],
)
def test_pure_l3_local_and_peer_withdrawal_order(l3mh_transition_binding, order):
    """Drive local deletion before or after peer withdrawal or arrival."""
    tgen = get_topogen()
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    ip, mac = l3mh_transition_binding
    delete_neighbor = f"ip neigh del {ip} dev vlan{HOST_VID}"
    show_neighbor = f"ip neigh show {ip} dev vlan{HOST_VID}"
    to_peer = partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True)
    to_origin = partial(_check_transition_binding, peer, origin, ip, mac, pure_l3=True)

    def _both_local():
        for leaf, remote, asn in ((origin, peer, 65011), (peer, origin, 65012)):
            zebra = _transition_neigh(leaf, L3VNI, ip)
            kernel = leaf.cmd_raises(show_neighbor).split()
            path = _pure_l3_rt2_path(remote, asn, ip=ip, mac=mac)
            if (
                zebra.get("type") != "local"
                or not zebra.get("peerActive")
                or mac not in kernel
                or "extern_learn" in kernel
                or path is None
                or path.get("esi") != ES1_ID
            ):
                return f"{leaf.name}: Zebra={zebra} kernel={kernel} remote RT-2={path}"
        return None

    def _withdrawn(asn):
        for leaf in (origin, peer):
            path = _pure_l3_rt2_path(leaf, asn, ip=ip, mac=mac)
            if path:
                return f"{leaf.name} retained AS {asn}'s path: {path}"
        return None

    def _gone():
        for leaf in (origin, peer):
            zebra = _transition_neigh(leaf, L3VNI, ip)
            kernel = leaf.cmd_raises(show_neighbor).strip()
            pin = _mac_static_pinned(leaf, mac, HOST_VID)
            if zebra or pin or (kernel and "FAILED" not in kernel.split()):
                return f"{leaf.name}: Zebra={zebra} kernel={kernel!r} pin={pin}"
        return None

    if order == "late-peer":
        _learn_transition_binding(peer, ip, mac)
        _expect_transition(to_origin, "install the only initial origin")
        peer.cmd_raises(delete_neighbor)
        _expect_transition(partial(_withdrawn, 65012), "withdraw local path")
        _expect_transition(_gone, "confirm cleanup before the alternate path arrives")
        _learn_transition_binding(origin, ip, mac)
        _expect_transition(to_peer, "install the newly arriving alternate")
        return

    _learn_transition_binding(origin, ip, mac)
    _expect_transition(to_peer, "install the existing peer copy")
    _learn_transition_binding(peer, ip, mac, peer_static=True)
    _expect_transition(_both_local, "confirm both local owners and peer backing")
    if order == "local-delete-first":
        peer.cmd_raises(delete_neighbor)
        _expect_transition(partial(_withdrawn, 65012), "withdraw receiver's local RT-2")
        _expect_transition(to_peer, "fall back to the existing peer path")
    else:
        origin.cmd_raises(delete_neighbor)
        _expect_transition(partial(_withdrawn, 65011), "withdraw existing peer path")
        _expect_transition(to_origin, "preserve the genuine local owner")
        flags = _transition_neigh(peer, L3VNI, ip)
        assert not (
            flags.get("peerActive")
            or flags.get("peerProxy")
            or flags.get("peerActiveHold")
        ), flags


def test_pure_l3_local_delete_on_both_leaves_leaves_no_sync():
    """
    host1 is local on both leaves, so each one's entry is backed by the
    other's RT-2. Deleting both local entries can briefly sync both leaves.
    Both withdrawals must clear the peer backing and static MAC pin. A dynamic
    probe or failed kernel entry can remain while the kernel cleans up.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    host1 = tgen.gears["host1"]
    leaves = {"leaf1": 65011, "leaf2": 65012}
    svi = "vlan%d" % HOST_VID
    _ping(host1, ANYCAST_GW)
    host1_mac = _host_bond_mac(host1)
    gw_mac = tgen.gears["leaf1"].run("cat /sys/class/net/%s/address" % svi).strip()

    def _expect(fn, msg):
        _, result = topotest.run_and_expect(
            lambda: None if fn() else msg, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    def _sync_cleared():
        for name in leaves:
            leaf = tgen.gears[name]
            if any(_pure_l3_rt2_path(leaf, asn) for asn in leaves.values()):
                return f"{name} retained an RT-2 for host1"
            if _mac_static_pinned(leaf, host1_mac, HOST_VID):
                return f"{name} retained host1's static MAC pin"
            neighbor = _transition_neigh(leaf, L3VNI, HOST_IP["host1"])
            if neighbor.get("peerPresent") or neighbor.get("peerActive"):
                return f"{name} retained host1's peer backing: {neighbor}"
            kernel = _host1_neigh_line(leaf)
            fields = set(kernel.split()) if kernel else set()
            if fields and (
                "extern_learn" in fields or not fields.intersection({"PROBE", "FAILED"})
            ):
                return f"{name} retained host1's kernel neighbor: {kernel}"
        return None

    try:
        # A permanent gateway entry stops host1 from ARPing and being relearned.
        host1.run(
            "ip neigh replace %s lladdr %s dev bond0 nud permanent"
            % (ANYCAST_GW, gw_mac)
        )
        for name in leaves:
            tgen.gears[name].run(
                "ip neigh replace %s lladdr %s dev %s nud reachable"
                % (HOST_IP["host1"], host1_mac, svi)
            )
        for name, asn in leaves.items():
            _expect(
                lambda n=name, a=asn: _pure_l3_rt2_path(tgen.gears[n], a) is not None,
                "%s does not advertise host1" % name,
            )

        for name in leaves:
            tgen.gears[name].run("ip neigh del %s dev %s" % (HOST_IP["host1"], svi))

        _expect_transition(_sync_cleared, "both leaves release host1's peer state")
        _settle()
        assert (residual := _sync_cleared()) is None, residual
    finally:
        host1.run("ip neigh del %s dev bond0" % ANYCAST_GW)

    _ping(host1, ANYCAST_GW)
    _expect(
        lambda: _host1_synced(tgen.gears["leaf2"])
        or _host1_synced(tgen.gears["leaf1"]),
        "host1 not re-synced after the test",
    )


def test_pure_l3_import_rt_change_updates_sync_neigh():
    """
    The synced neighbor follows the VRF's import RTs, not only route updates.
    A manual import RT on leaf2's vrf1 replaces the auto RT, so host1's
    pure-L3 RT-2 is no longer imported: its synced neighbor and sync-MAC must
    be removed. Removing the manual RT restores the auto RT: host1 must be
    synced again, with no new advertisement from leaf1.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2 = tgen.gears["leaf2"]
    _ping(tgen.gears["host1"], ANYCAST_GW)
    host1_mac = tgen.gears["host1"].run("cat /sys/class/net/bond0/address").strip()

    def _import_rt(present):
        leaf2.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65012 vrf %s\n"
            " address-family l2vpn evpn\n"
            "  %sroute-target import 1:1\n" % (VRF, "" if present else "no ")
        )

    def _synced_state(want):
        has_neigh = _host1_synced(leaf2)
        has_pin = _mac_static_pinned(leaf2, host1_mac, HOST_VID)
        if want and not (has_neigh and has_pin):
            return "host1 not synced: neigh %s pin %s" % (has_neigh, has_pin)
        if not want and (has_neigh or has_pin):
            return "host1 still synced: neigh %s pin %s" % (has_neigh, has_pin)
        return None

    def _expect(want):
        _, result = topotest.run_and_expect(
            partial(_synced_state, want), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    _expect(True)
    try:
        _import_rt(True)
        _expect(False)
    finally:
        _import_rt(False)
    _expect(True)


def test_pure_l3_vrf_rd_and_export_rt_change_refresh():
    """
    leaf1's pure-L3 RT-2 for host1 uses vrf1's RD and export RTs. Changing
    either must re-originate it: the route moves to the new RD and the old-RD
    copy is withdrawn (also on the peer), and an export-RT change replaces the
    RT. Restoring the auto RD/RT moves it back; host1 stays synced on leaf2.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    new_rd = "%s:99" % LEAF_LO["leaf1"]
    auto_rt = "RT:65011:%d" % L3VNI
    new_rt = "RT:65011:%d" % (L3VNI + 1)
    _ping(tgen.gears["host1"], ANYCAST_GW)

    def _vrf_cfg(line):
        leaf1.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65011 vrf %s\n"
            " address-family l2vpn evpn\n"
            "  %s\n" % (VRF, line)
        )

    def _host1_rt2_ecs(dut, rd):
        """Ext-community string of host1's pure-L3 RT-2 under rd, or None."""
        js = json.loads(
            dut.vtysh_cmd("show bgp l2vpn evpn route detail type macip json")
        )
        rdval = js.get(rd)
        if not isinstance(rdval, dict):
            return None
        for entry in rdval.values():
            if not isinstance(entry, dict) or entry.get("ip") != HOST_IP["host1"]:
                continue
            for pathset in entry.get("paths", []):
                for path in pathset:
                    if path.get("vni") == "0/%d" % L3VNI:
                        return path.get("extendedCommunity", {}).get("string", "")
        return None

    def _expect(fn, msg):
        _, result = topotest.run_and_expect(
            lambda: None if fn() else msg, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    old_rd = json.loads(leaf1.vtysh_cmd("show bgp l2vpn evpn vni %d json" % L3VNI))[
        "rd"
    ]
    _expect(
        lambda: _host1_rt2_ecs(leaf1, old_rd) is not None, "no host1 RT-2 at baseline"
    )

    try:
        _vrf_cfg("rd %s" % new_rd)
        for dut in (leaf1, leaf2):
            _expect(
                lambda: _host1_rt2_ecs(dut, new_rd) is not None,
                "%s: host1 RT-2 not under new RD %s" % (dut.name, new_rd),
            )
            _expect(
                lambda: _host1_rt2_ecs(dut, old_rd) is None,
                "%s: host1 RT-2 still under old RD %s" % (dut.name, old_rd),
            )
        _expect(lambda: _host1_synced(leaf2), "host1 not synced after RD change")

        _vrf_cfg("route-target export %s" % new_rt[3:])
        _expect(
            lambda: new_rt in (_host1_rt2_ecs(leaf1, new_rd) or "")
            and auto_rt not in (_host1_rt2_ecs(leaf1, new_rd) or ""),
            "host1 RT-2 does not carry only the new export RT %s" % new_rt,
        )
    finally:
        _vrf_cfg("no route-target export %s" % new_rt[3:])
        _vrf_cfg("no rd %s" % new_rd)

    _expect(
        lambda: auto_rt in (_host1_rt2_ecs(leaf1, old_rd) or ""),
        "host1 RT-2 not back under %s with %s" % (old_rd, auto_rt),
    )
    _expect(
        lambda: _host1_rt2_ecs(leaf2, new_rd) is None, "RT-2 left under %s" % new_rd
    )
    _expect(lambda: _host1_synced(leaf2), "host1 not synced after restore")


def test_pure_l3_l3vni_down_withdraws_local_rt2():
    """
    When leaf1's L3VNI goes down, zebra sends the L3VNI delete before the
    per-host deletes, so bgpd must withdraw leaf1's local pure-L3 RT-2s itself.
    leaf2 must lose leaf1's host1 route and its synced neighbor, and get both
    back once the L3VNI is up again.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    _ping(tgen.gears["host1"], ANYCAST_GW)

    def _expect(fn, msg):
        _, result = topotest.run_and_expect(
            lambda: None if fn() else msg, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    _expect(
        lambda: _pure_l3_rt2_path(leaf2, 65011) is not None,
        "no leaf1 host1 RT-2 at baseline",
    )
    _expect(lambda: _host1_synced(leaf2), "host1 not synced at baseline")

    try:
        leaf1.run("ip link set dev vni%d down" % L3VNI)
        _expect(
            lambda: _pure_l3_rt2_path(leaf2, 65011) is None,
            "leaf2 still has leaf1's host1 RT-2 after leaf1's L3VNI went down",
        )
        _expect(lambda: not _host1_synced(leaf2), "host1 still synced on leaf2")
    finally:
        leaf1.run("ip link set dev vni%d up" % L3VNI)

    _ping(tgen.gears["host1"], ANYCAST_GW)
    _expect(
        lambda: _pure_l3_rt2_path(leaf2, 65011) is not None, "leaf1 host1 RT-2 not back"
    )
    _expect(lambda: _host1_synced(leaf2), "host1 not re-synced on leaf2")


def test_pure_l3_sync_esi_removed_on_peer_withdraws():
    """
    Removing the local ES from the sync-receiving peer (leaf2) means leaf2 is no
    longer an ES peer for host1, so the ESI-matched sync no longer applies: both
    the synced (extern_learn) neighbor AND its local-ES sync-MAC pin are removed.
    Restoring the ES re-establishes the sync.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _ping(tgen.gears["host1"], ANYCAST_GW)
    leaf2 = tgen.gears["leaf2"]

    def _synced(dut):
        out = dut.run("ip neigh show dev vlan%d" % HOST_VID)
        if HOST_IP["host1"] in out and "extern_learn" in out:
            return None
        return "host1 not synced on leaf2: %s" % out

    # Baseline: host1 synced, and its MAC pinned (static) to hostbond1.
    _, result = topotest.run_and_expect(
        partial(_synced, leaf2), None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result
    host1_mac = _host1_mac(leaf2)
    assert host1_mac is not None, "no host1 MAC on leaf2"
    assert _mac_static_pinned(leaf2, host1_mac, HOST_VID), (
        "baseline sync-MAC pin for %s missing on hostbond1" % host1_mac
    )

    # Remove the local ES from leaf2's access port -> leaf2 is no longer a peer.
    leaf2.vtysh_cmd(
        "configure terminal\n"
        "interface hostbond1\n"
        " no evpn mh es-id 1\n"
        " no evpn mh es-sys-mac 44:38:39:ff:ff:01\n"
    )
    try:
        # Both the synced neighbor and the static sync-MAC pin must be gone.
        def _withdrawn(dut):
            out = dut.run("ip neigh show dev vlan%d" % HOST_VID)
            if HOST_IP["host1"] in out and "extern_learn" in out:
                return "host1 still synced on leaf2 after ES removal: %s" % out
            if _mac_static_pinned(dut, host1_mac, HOST_VID):
                return "host1 sync-MAC still pinned to hostbond1 after ES removal"
            return None

        _, result = topotest.run_and_expect(
            partial(_withdrawn, leaf2), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result
    finally:
        # Restore the ES for subsequent tests.
        leaf2.vtysh_cmd(
            "configure terminal\n"
            "interface hostbond1\n"
            " evpn mh es-id 1\n"
            " evpn mh es-sys-mac 44:38:39:ff:ff:01\n"
        )

    # The sync -- neighbor AND static sync-MAC pin -- returns once leaf2 is an
    # ES peer again.
    def _synced_pinned(dut):
        err = _synced(dut)
        if err:
            return err
        mac = _host1_mac(dut)
        if mac is None or not _mac_static_pinned(dut, mac, HOST_VID):
            return "host1 sync-MAC pin not restored on hostbond1"
        return None

    _ping(tgen.gears["host1"], ANYCAST_GW)
    _, result = topotest.run_and_expect(
        partial(_synced_pinned, leaf2), None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result


def test_pure_l3_sync_esi_reprogrammed_reconciles():
    """
    Reprogramming the ES to a new ESI on both MH peers re-originates host1's
    pure-L3 RT-2 with the corrected ESI, and the peer's synced state reconciles.
    Because ES1 and ES2 use the same physical bond, the final kernel result
    would be indistinguishable from stale state, so this drives an explicit
    teardown in between: the ES is fully removed (RX must withdraw the neighbor
    and its static sync-MAC pin), then re-added as es-id 2 (RX must reinstall
    under the corrected ESI). NOTE: cross-port sync-MAC movement (the pin
    relocating to a *different* local ES bond) is NOT covered here -- the peer
    has a single ES bond (hostbond1); that case is deferred (would need a second
    local ES bond facing host1).
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    _ping(tgen.gears["host1"], ANYCAST_GW)

    def _rt2_esi(dut, want):
        path = _pure_l3_rt2_path(dut, 65011)
        if path is None:
            return "pure-L3 RT-2 missing"
        if path.get("esi") != want:
            return "esi is %s, want %s" % (path.get("esi"), want)
        return None

    def _synced_pinned(dut):
        out = dut.run("ip neigh show dev vlan%d" % HOST_VID)
        if not (HOST_IP["host1"] in out and "extern_learn" in out):
            return "host1 not synced on leaf2: %s" % out
        mac = _host1_mac(dut)
        if mac is None:
            return "no host1 MAC on leaf2"
        if not _mac_static_pinned(dut, mac, HOST_VID):
            return "host1 MAC %s not pinned (static) to hostbond1" % mac
        return None

    def _torn_down(dut):
        out = dut.run("ip neigh show dev vlan%d" % HOST_VID)
        if HOST_IP["host1"] in out and "extern_learn" in out:
            return "host1 still synced during ES teardown: %s" % out
        if host1_mac and _mac_static_pinned(dut, host1_mac, HOST_VID):
            return "host1 sync-MAC still pinned during ES teardown"
        return None

    # Baseline: ESI is ES1 and leaf2 has the synced neighbor + static pin.
    _, result = topotest.run_and_expect(
        partial(_rt2_esi, leaf1, ES1_ID), None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result
    _, result = topotest.run_and_expect(
        partial(_synced_pinned, leaf2), None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result
    host1_mac = _host1_mac(leaf2)

    # Fully remove the ES on both peers so RX must tear the synced state down.
    for leaf in (leaf1, leaf2):
        leaf.vtysh_cmd(
            "configure terminal\n"
            "interface hostbond1\n"
            " no evpn mh es-id 1\n"
            " no evpn mh es-sys-mac 44:38:39:ff:ff:01\n"
        )
    try:
        _, result = topotest.run_and_expect(
            partial(_torn_down, leaf2), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

        # Re-add as es-id 2 -> RX must reinstall under the corrected ESI.
        for leaf in (leaf1, leaf2):
            leaf.vtysh_cmd(
                "configure terminal\n"
                "interface hostbond1\n"
                " evpn mh es-id 2\n"
                " evpn mh es-sys-mac 44:38:39:ff:ff:01\n"
            )
        _ping(tgen.gears["host1"], ANYCAST_GW)
        _, result = topotest.run_and_expect(
            partial(_rt2_esi, leaf1, ES2_ID), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result
        _, result = topotest.run_and_expect(
            partial(_synced_pinned, leaf2), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result
    finally:
        # Restore es-id 1 on both peers.
        for leaf in (leaf1, leaf2):
            leaf.vtysh_cmd(
                "configure terminal\n"
                "interface hostbond1\n"
                " no evpn mh es-id 2\n"
                " evpn mh es-id 1\n"
                " evpn mh es-sys-mac 44:38:39:ff:ff:01\n"
            )

    # Original ESI restored, and leaf2's synced neighbor + pin return under ES1.
    _ping(tgen.gears["host1"], ANYCAST_GW)
    _, result = topotest.run_and_expect(
        partial(_rt2_esi, leaf1, ES1_ID), None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result
    _, result = topotest.run_and_expect(
        partial(_synced_pinned, leaf2), None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result


def test_pure_l3_arp_delete_withdraws_sync():
    """
    ARP delete / age-out withdraw. Removing the locally-learned ARP entry for
    host1 on its local owner (leaf1) -- as happens on neighbor delete or kernel
    age-out -- makes leaf1 withdraw the pure-L3 RT-2, and the ES peer (leaf2)
    removes both the synced extern_learn neighbor and the static sync-MAC pin.
    Re-learning host1 restores the full sync. An explicit `ip neigh del` drives
    the DELNEIGH -> withdraw -> peer-cleanup path deterministically (waiting for
    kernel aging would only add timing flakes to the same code path).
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

    ip = HOST_IP["host1"]
    host1_mac = _host_bond_mac(host1)

    def _synced_pinned(dut):
        if not _host1_synced(dut):
            return "host1 not synced on leaf2: %s" % dut.run(
                "ip neigh show dev vlan%d" % HOST_VID
            )
        if not _mac_static_pinned(dut, host1_mac, HOST_VID):
            return "host1 sync-MAC pin missing on hostbond1"
        return None

    # Baseline: leaf1 owns the local ARP + originates the RT-2; leaf2 syncs + pins.
    _expect(
        lambda: (
            None
            if _pure_l3_rt2_path(leaf1, 65011) is not None
            else "baseline pure-L3 RT-2 missing"
        )
    )
    _expect(lambda: _synced_pinned(leaf2))
    # host1's ARP must be a local (not synced) entry on leaf1 -- that is the
    # entry whose deletion drives the withdraw.
    _expect(
        lambda: (
            None
            if _host1_local(leaf1)
            else "host1 not learned locally on leaf1: %s"
            % leaf1.run("ip neigh show dev vlan%d" % HOST_VID)
        )
    )

    try:
        # host1's ARP probe for the gateway would let leaf1 re-learn it at once.
        gw_mac = leaf1.run("cat /sys/class/net/vlan%d/address" % HOST_VID).strip()
        host1.run(
            "ip neigh replace %s lladdr %s dev bond0 nud permanent"
            % (ANYCAST_GW, gw_mac)
        )

        # Delete host1's local ARP entry on leaf1 (models neighbor del/age-out).
        leaf1.run("ip neigh del %s dev vlan%d" % (ip, HOST_VID))

        # leaf1 withdraws its RT-2 ...
        _expect(
            lambda: (
                None
                if _pure_l3_rt2_path(leaf1, 65011) is None
                else "pure-L3 RT-2 not withdrawn after ARP delete"
            )
        )

        # ... and leaf2 clears both the synced neighbor and the static pin.
        def _cleaned(dut):
            if _host1_synced(dut):
                return "leaf2 synced neighbor still present after ARP delete"
            if _mac_static_pinned(dut, host1_mac, HOST_VID):
                return "leaf2 sync-MAC pin still present after ARP delete"
            return None

        _expect(lambda: _cleaned(leaf2))
    finally:
        # Re-learn host1 so the baseline is restored for later tests.
        host1.run("ip neigh del %s dev bond0 2>/dev/null" % ANYCAST_GW)
        _ping(host1, ANYCAST_GW)

    # Baseline restored: RT-2 re-originated and leaf2 re-syncs neighbor + pin.
    _expect(
        lambda: (
            None
            if _pure_l3_rt2_path(leaf1, 65011) is not None
            else "pure-L3 RT-2 did not return after re-learn"
        )
    )
    _expect(lambda: _synced_pinned(leaf2))


def test_pure_l3_synced_neigh_survives_kernel_flush():
    """Recover a peer-synced binding from the same RT-2 after kernel cleanup."""
    from lib.l3mh_netlink import NEIGH_ADD, NEIGH_DELETE, NUD_PERMANENT, watch_binding

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    ip, mac, vid = "45.0.0.234", "02:00:00:00:01:ea", HOST_VID
    svi = f"vlan{vid}"
    entry = (ip, mac, vid)
    vlan_removed = False

    def expect_kernel(step, *, synced=None, pinned=None):
        def check():
            if synced is not None and _neigh_synced(leaf2, ip) != synced:
                return f"expected synced neighbor={synced} for {ip} on {svi}"
            if pinned is not None and _mac_static_pinned(leaf2, mac, vid) != pinned:
                return f"expected FDB pin={pinned} for {mac} on VLAN {vid}"
            return None

        _expect_transition(check, step)

    linux.bridge_fdb(leaf1, "replace", "hostbond1", mac, vid, flags=("dynamic",))
    try:
        linux.neighbor_replace(leaf1, ip, svi, "stale", mac=mac)
        _settle()
        expect_kernel("initial peer sync", synced=True, pinned=True)
        version = _local_rt2_version(leaf1, ip)
        assert version is not None

        with watch_binding(leaf2, entry) as changes:
            linux.neighbor_delete(leaf2, ip, svi)
            _settle()
            expect_kernel("repair after kernel delete", synced=True, pinned=True)
        neigh_ops = [(op, state) for fdb, op, state in changes if not fdb]
        deleted = next(
            (index for index, (op, _) in enumerate(neigh_ops) if op == NEIGH_DELETE),
            None,
        )
        assert deleted is not None, changes
        assert (NEIGH_ADD, NUD_PERMANENT) in neigh_ops[deleted + 1 :], changes
        assert _local_rt2_version(leaf1, ip) == version

        linux.link_state(leaf2, svi, "down")
        _settle()
        expect_kernel("remove sync on SVI down", synced=False)
        linux.link_state(leaf2, svi, "up")
        _settle()
        expect_kernel("restore sync on SVI up", synced=True, pinned=True)
        assert _local_rt2_version(leaf1, ip) == version

        # Unlink the SVI before deleting the pin so Zebra cannot repair it
        # while the port is still a member and the kernel accepts FDB deletes.
        linux.link_state(leaf2, svi, "down")
        _settle()
        expect_kernel("unlink SVI before removing VLAN", synced=False)
        if _mac_static_pinned(leaf2, mac, vid):
            linux.bridge_fdb(leaf2, "del", "hostbond1", mac, vid)
        linux.bridge_vlan(leaf2, "del", "hostbond1", vid)
        vlan_removed = True
        linux.link_state(leaf2, svi, "up")
        _settle()
        expect_kernel("remove the pin without VLAN membership", pinned=False)
        assert _local_rt2_version(leaf1, ip) == version

        linux.bridge_vlan(leaf2, "add", "hostbond1", vid, flags=("pvid", "untagged"))
        vlan_removed = False
        _settle()
        expect_kernel(
            "restore sync after VLAN membership returns", synced=True, pinned=True
        )
        assert _local_rt2_version(leaf1, ip) == version
    finally:
        if vlan_removed:
            linux.bridge_vlan(
                leaf2, "add", "hostbond1", vid, flags=("pvid", "untagged"), check=False
            )
        linux.link_state(leaf2, svi, "up", check=False)
        linux.neighbor_delete(leaf1, ip, svi, check=False)
        linux.bridge_fdb(leaf1, "del", "hostbond1", mac, vid, check=False)


def test_pure_l3_esi_from_sync_mac():
    """
    The static sync-MAC FDB entry leaf2 installs for a synced host is never
    reported to zebra as an FDB learn, and it stops the bridge from learning
    the MAC dynamically. On a multi-member BD, a local IP of the same host must
    still resolve the ES from that entry rather than go out with a zero ESI.
    Synthetic hosts (kernel neighbors with made-up MACs) make the order of the
    sync and the local learn deterministic:
      A. IPv6 synced first, then IPv4 learned locally on leaf2.
      B. IPv4 learned locally on leaf2 first (no RT-2: port unknown), then
         IPv6 synced.
      C. Two synced IPs share one sync-MAC: withdrawing one keeps the entry.
      D. A synced IP becomes local on the same SVI: its RT-2 keeps the ESI.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]

    def _expect(fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, result

    def _neigh_add(dut, ip, mac):
        fam = "-6 " if ":" in ip else ""
        dut.run(
            "ip %sneigh replace %s lladdr %s dev vlan%d nud stale"
            % (fam, ip, mac, HOST_VID)
        )

    def _neigh_del(dut, ip):
        fam = "-6 " if ":" in ip else ""
        dut.run("ip %sneigh del %s dev vlan%d 2>/dev/null" % (fam, ip, HOST_VID))

    def _leaf2_rt2_esi(ip, want):
        path = _pure_l3_rt2_path(leaf2, 65012, ip=ip)
        if path is None:
            return "leaf2 has no pure-L3 RT-2 for %s" % ip
        if path.get("esi") != want:
            return "leaf2 RT-2 %s esi %s, want %s" % (ip, path.get("esi"), want)
        return None

    def _synced_with_sync_mac(dut, ip, mac):
        if not _neigh_synced(dut, ip):
            return "%s not synced on %s" % (ip, dut.name)
        if not _mac_static_pinned(dut, mac, HOST_VID):
            return "static sync-MAC %s missing on %s hostbond1" % (mac, dut.name)
        return None

    mac_a, ip4_a, ip6_a = "00:00:5e:00:53:a1", "45.0.0.161", "fd00:45::1a1"
    mac_b, ip4_b, ip6_b = "00:00:5e:00:53:b1", "45.0.0.162", "fd00:45::1b1"
    mac_c, ip4_c, ip6_c = "00:00:5e:00:53:c1", "45.0.0.163", "fd00:45::1c1"
    mac_d, ip4_d = "00:00:5e:00:53:d1", "45.0.0.164"
    added = [(leaf1, ip6_a), (leaf2, ip4_a), (leaf2, ip4_b), (leaf1, ip6_b)]
    added += [(leaf1, ip4_c), (leaf1, ip6_c), (leaf1, ip4_d), (leaf2, ip4_d)]
    leaf1_macs = (mac_a, mac_b, mac_c, mac_d)

    # A second bond on leaf2's BD: the ESI must come from the MAC's port.
    leaf2.run("ip link add l3mhbond type bond mode active-backup")
    leaf2.run("ip link set dev l3mhbond master br_default")
    leaf2.run("bridge vlan del vid 1 dev l3mhbond")
    leaf2.run("bridge vlan add vid %d dev l3mhbond pvid untagged" % HOST_VID)
    leaf2.run("ip link set dev l3mhbond up")
    # leaf1 originates these hosts with the ESI only if it knows their port.
    for mac in leaf1_macs:
        leaf1.run(
            "bridge fdb add %s dev hostbond1 master vlan %d dynamic" % (mac, HOST_VID)
        )
    try:
        # A: sync first, then local learn of another IP of the same host.
        _neigh_add(leaf1, ip6_a, mac_a)
        _expect(lambda: _synced_with_sync_mac(leaf2, ip6_a, mac_a))
        _neigh_add(leaf2, ip4_a, mac_a)
        _expect(lambda: _leaf2_rt2_esi(ip4_a, ES1_ID))
        _expect(
            lambda: (
                None if _neigh_synced(leaf1, ip4_a) else "leaf1 did not sync %s" % ip4_a
            )
        )

        # B: local learn first (port unknown, no RT-2), then the sync gives it
        # its port and ESI.
        _neigh_add(leaf2, ip4_b, mac_b)
        _assert_settled(
            lambda: _pure_l3_rt2_path(leaf2, 65012, ip=ip4_b) is not None,
            "leaf2 advertised %s with its port unknown" % ip4_b,
        )
        _neigh_add(leaf1, ip6_b, mac_b)
        _expect(lambda: _leaf2_rt2_esi(ip4_b, ES1_ID))
        _expect(
            lambda: (
                None if _neigh_synced(leaf1, ip4_b) else "leaf1 did not sync %s" % ip4_b
            )
        )

        # C: withdrawing one of two synced IPs keeps the shared sync-MAC.
        _neigh_add(leaf1, ip4_c, mac_c)
        _neigh_add(leaf1, ip6_c, mac_c)
        _expect(lambda: _synced_with_sync_mac(leaf2, ip4_c, mac_c))
        _expect(lambda: _synced_with_sync_mac(leaf2, ip6_c, mac_c))
        _neigh_del(leaf1, ip6_c)
        _expect(
            lambda: (
                None
                if not _neigh_synced(leaf2, ip6_c)
                else "leaf2 still has %s synced after withdraw" % ip6_c
            )
        )
        _assert_settled(
            lambda: _synced_with_sync_mac(leaf2, ip4_c, mac_c) is not None,
            "shared static sync-MAC or %s sync lost after %s withdraw" % (ip4_c, ip6_c),
        )

        # D: the synced IP itself is learned locally; removing its sync-MAC
        # must not lose the only MAC->port binding before the ESI is resolved.
        _neigh_add(leaf1, ip4_d, mac_d)
        _expect(lambda: _synced_with_sync_mac(leaf2, ip4_d, mac_d))
        _neigh_add(leaf2, ip4_d, mac_d)
        _expect(lambda: _leaf2_rt2_esi(ip4_d, ES1_ID))
    finally:
        for dut, ip in added:
            _neigh_del(dut, ip)
        for mac in leaf1_macs:
            leaf1.run(
                "bridge fdb del %s dev hostbond1 master vlan %d 2>/dev/null"
                % (mac, HOST_VID)
            )
        leaf2.run("ip link del l3mhbond")


@pytest.mark.parametrize("with_l2vni", [False, True])
def test_pure_l3_esi_from_fdb_learn(with_l2vni):
    """
    A bridge FDB learn on a VLAN without an L2VNI must reach the L3MH MAC->port
    cache, so a local neighbor on a multi-member BD is advertised with its ESI.
    Also run with an L2VNI on an unrelated VLAN, whose VXLAN device must not
    claim the L3MH VLAN's MACs.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    mac, ip = (
        ("00:00:5e:00:53:d3", "45.0.0.172")
        if with_l2vni
        else ("00:00:5e:00:53:d2", "45.0.0.171")
    )
    vid, vni = 103, 10103

    def _expect(fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, result

    def _leaf2_rt2_esi():
        path = _pure_l3_rt2_path(leaf2, 65012, ip=ip)
        if path is None:
            return "leaf2 has no pure-L3 RT-2 for %s" % ip
        if path.get("esi") != ES1_ID:
            return "leaf2 RT-2 %s esi %s, want %s" % (ip, path.get("esi"), ES1_ID)
        return None

    # A second bond on the BD: the ESI must come from the MAC's port.
    leaf2.run("ip link add l3mhbond type bond mode active-backup")
    leaf2.run("ip link set dev l3mhbond master br_default")
    leaf2.run("bridge vlan del vid 1 dev l3mhbond")
    leaf2.run("bridge vlan add vid %d dev l3mhbond pvid untagged" % HOST_VID)
    leaf2.run("ip link set dev l3mhbond up")
    if with_l2vni:
        config_add_l2vni(leaf2, LEAF_LO["leaf2"], vid, vni)
    try:
        leaf2.run(
            "bridge fdb add %s dev hostbond1 master vlan %d dynamic" % (mac, HOST_VID)
        )
        leaf2.run(
            "ip neigh replace %s lladdr %s dev vlan%d nud stale" % (ip, mac, HOST_VID)
        )
        _expect(_leaf2_rt2_esi)
        _expect(
            lambda: None if _neigh_synced(leaf1, ip) else "leaf1 did not sync %s" % ip
        )
    finally:
        leaf2.run("ip neigh del %s dev vlan%d 2>/dev/null" % (ip, HOST_VID))
        leaf2.run(
            "bridge fdb del %s dev hostbond1 master vlan %d 2>/dev/null"
            % (mac, HOST_VID)
        )
        if with_l2vni:
            config_del_l2vni(leaf2, vni)
        leaf2.run("ip link del l3mhbond")


def test_pure_l3_no_esi_without_mac_port():
    """
    zebra tracks BD membership on bonds only, so an ES bond plus a plain
    Ethernet port on the BD looks single-member. A host behind the plain port
    must never carry the bond's ESI, and a pure-L3 RT-2 needs a non-zero ESI:
    the host is not advertised with its port unknown (ARP before the FDB learn,
    or after the FDB entry is deleted) nor once its FDB entry names the plain
    port.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    mac, ip = "00:00:5e:00:53:e1", "45.0.0.181"

    def _expect(fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, result

    def _leaf2_rt2_absent():
        path = _pure_l3_rt2_path(leaf2, 65012, ip=ip)
        if path is None:
            return None
        return "leaf2 advertises %s (esi %s)" % (ip, path.get("esi"))

    def _check(when):
        _expect(_leaf2_rt2_absent)
        _assert_settled(
            lambda: _leaf2_rt2_absent() is not None or _neigh_synced(leaf1, ip),
            "%s: %s advertised or synced on leaf1" % (when, ip),
        )

    leaf2.run("ip link add l3mhport type dummy")
    config_access_port(leaf2, "l3mhport")
    leaf2.run("ip link set dev l3mhport up")
    try:
        leaf2.run(
            "ip neigh replace %s lladdr %s dev vlan%d nud stale" % (ip, mac, HOST_VID)
        )
        _check("no FDB entry")

        leaf2.run(
            "bridge fdb add %s dev l3mhport master vlan %d dynamic" % (mac, HOST_VID)
        )
        _check("FDB entry on the plain port")

        leaf2.run("bridge fdb del %s dev l3mhport master vlan %d" % (mac, HOST_VID))
        _check("FDB entry deleted")
    finally:
        leaf2.run("ip neigh del %s dev vlan%d 2>/dev/null" % (ip, HOST_VID))
        leaf2.run("ip link del l3mhport")


def test_pure_l3_fdb_ageout_withdraws_until_relearn():
    """
    A local host's FDB entry goes away while its ARP entry stays (the kernel
    probes it). With its port unknown, leaf1 must withdraw the pure-L3 RT-2
    rather than advertise it with no ESI, keep the neighbor, and originate it
    again once the FDB entry is relearned. The final ARP delete removes the
    neighbor and the RT-2 stays withdrawn.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    mac, ip = "00:00:5e:00:53:e5", "45.0.0.192"

    def _expect(step, fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, "%s: %s" % (step, result)

    fdb = f"{mac} dev hostbond1 master vlan {HOST_VID}"
    nei = f"{ip} dev vlan{HOST_VID}"

    def _zebra_type():
        out = leaf1.vtysh_cmd("show evpn arp-cache vni %d ip %s json" % (L3VNI, ip))
        try:
            return json.loads(out).get("type")
        except Exception:  # pragma: no cover - defensive
            return None

    def _rt2(want_esi):
        path = _pure_l3_rt2_path(leaf1, 65011, ip=ip)
        if want_esi is None:
            return None if path is None else "leaf1 still advertises %s" % ip
        if path is None:
            return "leaf1 has no pure-L3 RT-2 for %s" % ip
        if path.get("esi") != want_esi:
            return "leaf1 RT-2 %s esi %s, want %s" % (ip, path.get("esi"), want_esi)
        return None

    leaf1.cmd_raises(f"bridge fdb replace {fdb} dynamic")
    try:
        leaf1.cmd_raises(
            "ip neigh replace %s lladdr %s dev vlan%d nud stale" % (ip, mac, HOST_VID)
        )
        _expect("learned", lambda: _rt2(ES1_ID))

        leaf1.cmd_raises(f"bridge fdb del {fdb}")
        _expect("FDB gone", lambda: _rt2(None))
        _assert_settled(
            lambda: _rt2(None) is not None or _zebra_type() != "local",
            lambda: "FDB gone: %s re-advertised or dropped from zebra (type %s)"
            % (ip, _zebra_type()),
        )
        assert mac in leaf1.cmd_raises(f"ip neigh show {nei}").split()

        leaf1.cmd_raises(f"bridge fdb replace {fdb} dynamic")
        _expect("FDB relearned", lambda: _rt2(ES1_ID))

        leaf1.cmd_raises(f"bridge fdb del {fdb}")
        _expect("FDB gone again", lambda: _rt2(None))
        leaf1.cmd_raises(f"ip neigh del {nei}")
        _expect(
            "ARP deleted",
            lambda: None if _zebra_type() is None else "zebra still has %s" % ip,
        )
        _assert_settled(
            lambda: _rt2(None) is not None, "%s re-advertised after its delete" % ip
        )
    finally:
        leaf1.run(f"ip neigh del {nei} 2>/dev/null")
        leaf1.run(f"bridge fdb del {fdb} 2>/dev/null")


def test_pure_l3_reimport_with_l2vni_es_base():
    """
    On a leaf that also has an L2VNI, the ES base EVPN comes from that L2VNI,
    so turning l3vni-neigh off/on or bouncing the L3VNI does not change the
    local ES in bgpd. bgpd must still re-send the stored pure-L3 RT-2s to zebra
    so the synced neighbor and its static sync-MAC come back.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2 = tgen.gears["leaf2"]
    host1 = tgen.gears["host1"]
    _ping(host1, ANYCAST_GW)
    host1_mac = _host_bond_mac(host1)
    vid, vni = 103, 10103

    def _expect(fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, result

    def _knob(enable):
        leaf2.vtysh_cmd(
            "configure terminal\nrouter bgp 65012\n"
            " address-family l2vpn evpn\n  advertise-all-vni%s\n"
            % (" l3vni-neigh" if enable else "")
        )

    def _synced(present):
        has = _host1_synced(leaf2) and _mac_static_pinned(leaf2, host1_mac, HOST_VID)
        if has == present:
            return None
        return "leaf2 host1 sync %s: %s" % (
            "missing" if present else "still present",
            leaf2.run("ip neigh show dev vlan%d" % HOST_VID),
        )

    def _l2vni_up():
        try:
            js = json.loads(leaf2.vtysh_cmd("show evpn vni %d json" % vni))
        except ValueError:
            return "bad json"
        return None if js.get("type") == "L2" else "L2VNI %d not up: %s" % (vni, js)

    config_add_l2vni(leaf2, LEAF_LO["leaf2"], vid, vni)
    try:
        _expect(_l2vni_up)
        _expect(lambda: _synced(True))

        _knob(False)
        _expect(lambda: _synced(False))
        _knob(True)
        _expect(lambda: _synced(True))

        leaf2.run("ip link set dev vni%d down" % L3VNI)
        _expect(lambda: _synced(False))
        leaf2.run("ip link set dev vni%d up" % L3VNI)
        _expect(lambda: _synced(True))
    finally:
        _knob(True)
        leaf2.run("ip link set dev vni%d up" % L3VNI)
        config_del_l2vni(leaf2, vni)


@pytest.mark.parametrize(
    "l3mh_transition_binding,new_mac,new_vid,late_delete",
    [
        (
            ("45.0.0.183", "00:00:5e:00:53:b7", (HOST_VID, HOST_VID3)),
            None,
            HOST_VID3,
            False,
        ),
        (
            ("45.0.0.184", "00:00:5e:00:53:b8", (HOST_VID, HOST_VID3)),
            None,
            HOST_VID3,
            True,
        ),
        (
            ("45.0.0.185", "00:00:5e:00:53:b9", (HOST_VID,)),
            "02:00:00:00:0a:01",
            HOST_VID,
            False,
        ),
        (
            ("45.0.0.186", "00:00:5e:00:53:ba", (HOST_VID, HOST_VID3)),
            "02:00:00:00:0b:02",
            HOST_VID3,
            True,
        ),
    ],
    indirect=["l3mh_transition_binding"],
    ids=["etag-delete-first", "etag-learn-first", "mac", "mac-and-etag"],
)
def test_pure_l3_sync_etag_mobility_reoriginates(
    l3mh_transition_binding, new_mac, new_vid, late_delete
):
    """Move a local binding between keys with a controlled old-SVI DELNEIGH."""
    tgen = get_topogen()
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    ip, old_mac = l3mh_transition_binding
    new_mac = new_mac or old_mac

    def _binding(mac, vid):
        return _check_transition_binding(origin, peer, ip, mac, pure_l3=True, vid=vid)

    def _absent(mac, vid):
        for leaf in (origin, peer):
            path = _pure_l3_rt2_path(leaf, 65011, ip=ip, eth_tag=vid, mac=mac)
            neighbor = leaf.cmd_raises(f"ip neigh show {ip} dev vlan{vid}").split()
            pin = _mac_static_pinned(leaf, mac, vid)
            if path or mac in neighbor or pin:
                return (
                    f"{leaf.name} VLAN {vid}: path={path} neighbor={neighbor} pin={pin}"
                )
        return None

    def _pvid(vid):
        for leaf in (origin, peer):
            leaf.cmd_raises(f"bridge vlan add vid {vid} dev hostbond1 pvid untagged")
            entries = json.loads(leaf.cmd_raises("bridge -j vlan show dev hostbond1"))
            assert any(
                vlan["vlan"] == vid and "PVID" in vlan.get("flags", [])
                for entry in entries
                for vlan in entry["vlans"]
            ), f"{leaf.name}: expected PVID {vid}, have {entries}"

    def _move(old, new):
        from_mac, from_vid = old
        to_mac, to_vid = new
        if from_vid != to_vid:
            # Keep both memberships so the test controls when Linux reports
            # DELNEIGH. Removing the old membership can flush the entry.
            _pvid(to_vid)
        delete = f"ip neigh del {ip} dev vlan{from_vid}"
        gap = f"{from_vid}/{from_mac} -> {to_vid}/{to_mac}"
        if not late_delete:
            origin.cmd_raises(delete)
            _settle((origin, peer))
            svi = f"vlan{from_vid}"
            if "PROBE" in linux.neighbor_show(peer, ip, svi).split():
                linux.neighbor_replace(peer, ip, svi, "failed", mac=from_mac)
                _settle((origin, peer))
            linux.neighbor_delete(peer, ip, svi, check=False)
            _expect_transition(partial(_absent, *old), f"{gap}: delete old binding")
        _learn_transition_binding(origin, ip, *new)
        _expect_transition(partial(_binding, *new), f"{gap}: install new binding")
        if late_delete:
            origin.cmd_raises(delete)
        _expect_transition(partial(_absent, *old), f"{gap}: retire old binding")
        _settle()
        assert (failure := _binding(*new)) is None, failure
        assert (failure := _absent(*old)) is None, failure
        for mac in (from_mac, to_mac):
            assert (failure := _absent(mac, HOST_VID2)) is None, failure

    old = (old_mac, HOST_VID)
    new = (new_mac, new_vid)
    _learn_transition_binding(origin, ip, *old)
    _expect_transition(partial(_binding, *old), "initial VLAN 100")
    _expect_transition(partial(_absent, *new), "new key is initially absent")
    try:
        _move(old, new)
        _move(new, old)
    finally:
        if new_vid != HOST_VID:
            _pvid(HOST_VID)
            for leaf in (origin, peer):
                leaf.cmd_raises(f"bridge vlan add vid {new_vid} dev hostbond1")
        if new_mac != old_mac:
            for leaf in (origin, peer):
                leaf.run(
                    f"bridge fdb del {new_mac} dev hostbond1 master vlan {new_vid} 2>/dev/null"
                )


@pytest.mark.parametrize(
    "l3mh_transition_binding",
    [("45.0.0.187", "00:00:5e:00:53:bb", (HOST_VID, HOST_VID3))],
    indirect=True,
)
def test_pure_l3_local_on_es_peer_yields_to_etag_mobility(l3mh_transition_binding):
    """The new ETAG replaces a genuinely local neighbor on the receiving leaf."""
    tgen = get_topogen()
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    ip, mac = l3mh_transition_binding

    _learn_transition_binding(origin, ip, mac)
    _expect_transition(
        partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True),
        "install the initial peer copy",
    )
    _learn_transition_binding(peer, ip, mac, peer_static=True)

    def _local():
        zebra = _transition_neigh(peer, L3VNI, ip)
        path = _pure_l3_rt2_path(origin, 65012, ip=ip, mac=mac)
        kernel = peer.cmd_raises(f"ip neigh show {ip} dev vlan{HOST_VID}").split()
        if (
            zebra.get("type") != "local"
            or zebra.get("localInactive")
            or mac not in kernel
            or "extern_learn" in kernel
            or path is None
            or path.get("esi") != ES1_ID
        ):
            return f"peer did not take local ownership: Zebra={zebra} kernel={kernel} RT-2={path}"
        return None

    _expect_transition(_local, "learn the old ETAG locally on the peer")
    _learn_transition_binding(origin, ip, mac, HOST_VID3)
    moved = partial(
        _check_transition_binding, origin, peer, ip, mac, pure_l3=True, vid=HOST_VID3
    )
    _expect_transition(moved, "install the new ETAG over the old local neighbor")
    for leaf in (origin, peer):
        leaf.run(f"ip neigh del {ip} dev vlan{HOST_VID} 2>/dev/null")
    _settle()
    assert (failure := moved()) is None, failure
    for leaf in (origin, peer):
        for asn in (65011, 65012):
            assert _pure_l3_rt2_path(leaf, asn, ip=ip, mac=mac) is None
        assert not leaf.cmd_raises(f"ip neigh show {ip} dev vlan{HOST_VID}").strip()
        assert not _mac_static_pinned(leaf, mac, HOST_VID)


def test_l3mh_neighbor_transition_debug(l3mh_transition_binding):
    """A kernel neighbor update emits the stable L3MH transition fields."""
    tgen = get_topogen()
    local_leaf = tgen.gears["leaf1"]
    peer = tgen.gears["leaf2"]
    ip, mac = l3mh_transition_binding
    log_path = os.path.join(local_leaf.logdir, local_leaf.name, "zebra.log")
    log_offset = os.path.getsize(log_path)
    pattern = re.compile(
        r"L3MH-neigh transition state \S+ event nud-reachable "
        r"next local-dynamic ip %s mac %s interface \S+\(\d+\) "
        r"L3-VNI %d ETAG %d generation (\d+) reason none forwarding bridge "
        r"associated-neighbors \d+"
        % (
            re.escape(ip),
            re.escape(mac),
            L3VNI,
            HOST_VID,
        )
    )

    local_leaf.vtysh_cmd("configure terminal\ndebug zebra evpn mh l3vni-neigh")
    try:
        _learn_transition_binding(local_leaf, ip, mac)

        def _transition_logged():
            with open(log_path, "r", encoding="utf-8", errors="replace") as log_file:
                log_file.seek(log_offset)
                output = log_file.read()
            match = pattern.search(output)
            if match:
                assert int(match.group(1)) > 0, match.group(0)
                return None
            return "L3MH transition record not found in zebra log: %s" % output

        _, result = topotest.run_and_expect(
            _transition_logged, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result
        _expect_transition(
            partial(_check_transition_binding, local_leaf, peer, ip, mac, pure_l3=True),
            "complete the peer install before withdrawing the test binding",
        )
    finally:
        local_leaf.vtysh_cmd("configure terminal\nno debug zebra evpn mh l3vni-neigh")


def test_l3mh_neighbor_show_state():
    """Text and JSON detail expose recorded local and peer-sync state."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    ip = HOST_IP["host1"]
    command = "show evpn arp-cache vni %d ip %s" % (L3VNI, ip)

    _ping(tgen.gears["host1"], ANYCAST_GW)

    def _entry(dut):
        try:
            return json.loads(dut.vtysh_cmd("%s json" % command))
        except Exception:  # pragma: no cover - defensive
            return {}

    def _show_ready():
        local = _entry(leaf1)
        synced = _entry(leaf2)
        if local.get("l3mhState") != "local-dynamic":
            return "leaf1 local L3MH state not ready: %s" % local
        if synced.get("l3mhState") != "peer-sync-protected":
            return "leaf2 peer-sync L3MH state not ready: %s" % synced
        return None

    _, result = topotest.run_and_expect(
        _show_ready, None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result

    local = _entry(leaf1)
    assert local["l3mhManaged"] is True
    assert local["macOwnership"] == "local-dynamic"
    assert local["forwardingModel"] == "bridge"
    assert local["expectedInterface"] == "hostbond1"
    assert local["generation"] > 0
    assert local["lastRemovalReason"] == "none"
    assert local["associatedNeighborCount"] >= 1
    assert local["neighborAging"] == "platform-default"
    assert local["macAging"] == "platform-default"

    synced = _entry(leaf2)
    assert synced["l3mhManaged"] is True
    assert synced["peerPresent"] is True
    assert synced["macOwnership"] == "sync-static"
    assert synced["timerState"] == "inactive"
    assert synced["forwardingModel"] == "bridge"
    assert synced["expectedInterface"] == "hostbond1"
    assert synced["generation"] > 0
    assert synced["lastRemovalReason"] == "none"
    assert synced["associatedNeighborCount"] >= 1
    assert synced["neighborAging"] == "disabled"
    assert synced["macAging"] == "disabled"

    local_text = leaf1.vtysh_cmd(command)
    assert " L3MH state: local-dynamic" in local_text
    assert " MAC ownership: local-dynamic" in local_text

    synced_text = leaf2.vtysh_cmd(command)
    assert " L3MH state: peer-sync-protected" in synced_text
    assert " MAC ownership: sync-static" in synced_text
    assert " Expected interface: hostbond1" in synced_text


def test_pure_l3_peer_with_local_arp_handles_origin_withdraw():
    """A peer leaf's local ARP remains authoritative when the origin withdraws.

    leaf2 first installs leaf1's pure-L3 RT-2, then learns the same ARP entry
    locally and originates its own RT-2. When leaf1 loses its ARP and withdraws,
    leaf2 must keep its local neighbor and route, clear only the peer-active
    marker, and avoid peer-proxy or hold-timer behavior.
    """
    from lib.l3mh_netlink import has_dynamic_fdb

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    host1 = tgen.gears["host1"]
    svi = "vlan%d" % HOST_VID
    ip = HOST_IP["host1"]
    mac = _host_bond_mac(host1)
    _ping(host1, ANYCAST_GW)

    def _expect(fn, msg):
        _, result = topotest.run_and_expect(
            lambda: None if fn() else msg, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    def _leaf2_detail():
        out = leaf2.vtysh_cmd("show evpn arp-cache vni %d ip %s json" % (L3VNI, ip))
        try:
            return json.loads(out)
        except Exception:  # pragma: no cover - defensive
            return {}

    _expect(lambda: _host1_synced(leaf2), "leaf2 not synced at baseline")
    try:
        # Convert leaf2's synced entry into a local ARP entry. The origin's
        # still-present RT-2 is recorded as peer-active on that local entry.
        linux.neighbor_replace(leaf2, ip, svi, "reachable", mac=mac, check=False)
        _relearn_local_fdb(leaf2, mac)
        _expect(
            lambda: _host1_local(leaf2) and _pure_l3_rt2_path(leaf2, 65012) is not None,
            "leaf2 did not learn and advertise its local ARP",
        )
        _expect(
            lambda: bool(_leaf2_detail().get("peerActive")),
            "leaf2 did not record the origin's peer-active copy",
        )
        _settle()
        version = _local_rt2_version(leaf2, ip)
        assert version

        # The origin loses its ARP entry and withdraws. leaf2's own local ARP
        # and RT-2 must survive; the remote withdraw only clears peer-active.
        linux.neighbor_delete(leaf1, ip, svi, check=False)
        _expect(
            lambda: _pure_l3_rt2_path(leaf1, 65011) is None,
            "leaf1's local RT-2 was not withdrawn",
        )
        _expect(
            lambda: not _leaf2_detail().get("peerActive", False)
            and not _leaf2_detail().get("peerProxy", False)
            and not _leaf2_detail().get("peerActiveHold"),
            f"leaf2 did not clear its peer/proxy timer state: {_leaf2_detail()}",
        )
        entry = (_host1_neigh_line(leaf2) or "").split()
        assert mac in entry and "extern_learn" not in entry, entry
        assert {"REACHABLE", "STALE", "DELAY", "PROBE"}.intersection(entry), entry
        assert has_dynamic_fdb(leaf2, (ip, mac, HOST_VID))
        assert _local_rt2_version(leaf2, ip) == version
    finally:
        # Restore the shared-host baseline for later topotests.
        linux.neighbor_delete(leaf2, ip, svi, check=False)
        _ping(host1, ANYCAST_GW)

    _expect(
        lambda: _pure_l3_rt2_path(leaf1, 65011) is not None and _host1_synced(leaf2),
        "baseline pure-L3 route and peer sync were not restored",
    )


def test_pure_l3_local_delete_falls_back_to_peer_sync():
    """
    leaf2 learns host1 locally on top of leaf1's sync, then loses that local
    ARP entry while leaf1 still advertises host1. leaf2 must fall back to the
    synced neighbor and static sync-MAC FDB entry; bgpd sends no new ADD
    because leaf1's RT-2 did not change.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2 = tgen.gears["leaf2"]
    svi = "vlan%d" % HOST_VID
    _ping(tgen.gears["host1"], ANYCAST_GW)
    host1_mac = _host_bond_mac(tgen.gears["host1"])

    def _expect(fn, msg):
        _, result = topotest.run_and_expect(
            lambda: None if fn() else msg, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    _expect(lambda: _host1_synced(leaf2), "host1 not synced on leaf2 at baseline")

    try:
        linux.neighbor_replace(
            leaf2, HOST_IP["host1"], svi, "reachable", mac=host1_mac, check=False
        )
        _relearn_local_fdb(leaf2, host1_mac)
        _expect(
            lambda: _pure_l3_rt2_path(leaf2, 65012) is not None,
            "leaf2 does not advertise host1 after the local learn",
        )
        linux.neighbor_delete(leaf2, HOST_IP["host1"], svi, check=False)
        _expect(
            lambda: _pure_l3_rt2_path(leaf2, 65012) is None,
            "leaf2 still advertises host1 after the local delete",
        )
        _expect(
            lambda: _host1_synced(leaf2)
            and _mac_static_pinned(leaf2, host1_mac, HOST_VID),
            "leaf2 did not fall back to leaf1's sync: %s"
            % linux.neighbor_show(leaf2, interface=svi, check=False),
        )
    finally:
        if not _host1_synced(leaf2):
            _l3mh_knob(leaf2, 65012, False)
            _l3mh_knob(leaf2, 65012, True)

    _ping(tgen.gears["host1"], ANYCAST_GW)
    _expect(lambda: _host1_synced(leaf2), "host1 not re-synced on leaf2")


def test_pure_l3_last_pin_loss_rechecks_all_local_ips():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    owner, receiver = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    leaves = (owner, receiver)
    mac, svi = "02:00:00:00:00:d2", f"vlan{HOST_VID}"
    peer, keep, fail, pending, later = (f"45.0.0.{i}" for i in range(211, 216))
    local_ips = (keep, fail, pending, later)
    timer = f"net.ipv4.neigh.{svi}.retrans_time_ms"
    original = linux.sysctl_get(receiver, timer)

    def learn(leaf, ip, state="reachable"):
        linux.neighbor_replace(leaf, ip, svi, state, mac=mac)

    def advertised():
        _settle(leaves)
        return {
            ip
            for ip in local_ips
            if _pure_l3_rt2_path(receiver, 65012, ip=ip) is not None
        }

    try:
        linux.sysctl_set(receiver, timer, "60000")
        linux.bridge_fdb(
            owner, "replace", "hostbond1", mac, HOST_VID, flags=("dynamic",)
        )
        learn(owner, peer)
        _settle(leaves)
        assert _neigh_synced(receiver, peer)
        assert _mac_static_pinned(receiver, mac, HOST_VID)

        learn(receiver, keep)
        learn(receiver, fail)
        learn(receiver, pending)
        assert advertised() == {keep, fail, pending}

        linux.neighbor_delete(owner, peer, svi)
        assert advertised() == {keep, fail, pending}
        assert _mac_static_pinned(receiver, mac, HOST_VID)
        learn(receiver, peer, "failed")
        routes = advertised()
        assert mac not in linux.bridge_fdb_show(receiver, "hostbond1")
        assert not routes, f"RT-2s still advertised without the shared MAC: {routes}"
        assert mac in linux.neighbor_show(receiver, keep, svi)

        learn(receiver, fail, "failed")
        linux.neighbor_replace(receiver, pending, svi, "incomplete")
        assert not advertised()
        linux.bridge_fdb(
            receiver, "replace", "hostbond1", mac, HOST_VID, flags=("dynamic",)
        )
        assert advertised() == {keep}, "MAC relearn advertised an unresolved IP"

        entry = pending, mac, HOST_VID
        with observe_reachable(receiver, entry):
            evpn_packets.send_arp(
                tgen.gears["host1"],
                "host1-eth1",
                pending,
                mac,
                _bridge_mac(LEAF_LO[receiver.name]),
                ANYCAST_GW,
            )
        assert advertised() == {keep, pending}, "ARP reply did not restore the RT-2"
        learn(receiver, later)
        assert advertised() == {keep, pending, later}
    finally:
        linux.sysctl_set(receiver, timer, original)
        for leaf in leaves:
            for ip in (peer, *local_ips):
                linux.neighbor_delete(leaf, ip, svi, check=False)
            linux.bridge_fdb(leaf, "del", "hostbond1", mac, HOST_VID, check=False)


def leaf_move_host_bd(node, old_vid, new_vid, gw=ANYCAST_GW, plen=24):
    """Move host1's untagged access VLAN (the RT-2 ETAG) old_vid -> new_vid on a
    leaf, carrying the anycast-GW subnet to the new SVI so the same host IP still
    resolves under the new ETAG. Reverse with leaf_move_host_bd(new, old).

    The old vid is deleted from the ES bond (not left tagged). After reversing a
    move onto an extra BD, call leaf_trunk_extra_bd() so later tests still have
    that access BD — zebra frees it once the last member leaves, and a remote
    L3VNI-neigh ADD is then held instead of programmed.
    """
    linux.bridge_vlan(
        node, "add", "hostbond1", new_vid, flags=("pvid", "untagged"), check=False
    )
    linux.bridge_vlan(node, "del", "hostbond1", old_vid, check=False)
    linux.address_update(node, "del", f"vlan{old_vid}", f"{gw}/{plen}", check=False)
    # The subnet left this SVI; drop leftover ARP so a later extra-BD trunk
    # restore cannot re-originate the old ETAG from a stale kernel neighbor.
    linux.neighbor_flush(node, f"vlan{old_vid}", check=False)
    linux.address_update(node, "add", f"vlan{new_vid}", f"{gw}/{plen}", check=False)
    linux.sysctl_set(
        node, f"net.ipv4.conf.vlan{new_vid}.proxy_arp", "1", quiet=False, check=False
    )


def leaf_trunk_extra_bd(node, vid):
    """Re-add vid as a tagged extra BD on the ES bond after a PVID move."""
    linux.bridge_vlan(node, "add", "hostbond1", vid, check=False)


def test_pure_l3_local_on_es_peer_yields_to_etag_mobility_bp_down():
    """
    leaf2 has a local ARP for host1 (same IP/MAC/ETAG as the peer's RT-2) when
    the host's access VLAN moves. leaf1 withdraws ETAG-100 and originates
    ETAG-102. A peer RT-2 whose (MAC, ETAG) key differs from the local copy
    must supersede it: skipping that ADD leaves zebra LOCAL with no kernel
    neighbor once the old SVI's DELNEIGH arrives (Debian 12 ARM CI).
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

    ip = HOST_IP["host1"]
    host1_mac = _host_bond_mac(host1)
    old_vid = HOST_VID
    new_vid = HOST_VID3
    all_vids = [HOST_VID, HOST_VID2, HOST_VID3]
    svi100 = "vlan%d" % old_vid

    _expect(
        lambda: (
            None
            if _pure_l3_rt2_path(leaf1, 65011, eth_tag=old_vid) is not None
            else "baseline ETAG-100 RT-2 missing"
        )
    )
    _expect(lambda: _synced_neigh_on_vlan_only(leaf2, ip, old_vid, all_vids))

    try:
        # Local learn on leaf2 while still on ETAG 100. Do not move leaf2's
        # PVID: its local neigh must still be present when leaf1's ETAG-102
        # RT-2 arrives. Skipping that ADD is the CI failure. Keep VLAN 102
        # tagged on leaf2 so the access BD still exists for the remote install.
        leaf_trunk_extra_bd(leaf2, new_vid)
        linux.neighbor_replace(
            leaf2, ip, svi100, "reachable", mac=host1_mac, check=False
        )
        _relearn_local_fdb(leaf2, host1_mac, old_vid)
        _expect(
            lambda: (
                None
                if _pure_l3_rt2_path(leaf2, 65012, eth_tag=old_vid) is not None
                else "leaf2 did not originate a local ETAG-100 RT-2"
            )
        )
        _expect(
            lambda: (
                None
                if _host1_local(leaf2, old_vid)
                else "leaf2 lost the local ETAG-100 neighbor before the move"
            )
        )

        leaf_move_host_bd(leaf1, old_vid, new_vid)
        _ping(host1, ANYCAST_GW)

        _expect(
            lambda: (
                None
                if _pure_l3_rt2_path(leaf1, 65011, eth_tag=new_vid) is not None
                else "ETAG-102 RT-2 not originated after leaf1 VLAN move"
            )
        )
        # leaf2 is still on VLAN 100 and still local. The peer's new-key ADD
        # must install ETAG 102; a skip leaves vlan102 empty.
        _expect(lambda: _synced_neigh_on_vlan_only(leaf2, ip, new_vid, all_vids))
    finally:
        leaf_move_host_bd(leaf1, new_vid, old_vid)
        leaf_trunk_extra_bd(leaf1, new_vid)
        if not _host1_synced(leaf2) and not _host1_local(leaf2):
            _l3mh_knob(leaf2, 65012, False)
            _l3mh_knob(leaf2, 65012, True)
        _settle((leaf1, leaf2))
        # A successful ping can use cached L2 state after moving the SVI.
        evpn_packets.send_arp(
            host1,
            "host1-eth0",
            ip,
            host1_mac,
            "ff:ff:ff:ff:ff:ff",
            ANYCAST_GW,
            request=True,
        )

    _expect(
        lambda: (
            None
            if _pure_l3_rt2_path(leaf1, 65011, eth_tag=old_vid) is not None
            else "ETAG-100 RT-2 did not return after restore"
        )
    )
    _expect(lambda: _synced_neigh_on_vlan_only(leaf2, ip, old_vid, all_vids))


def test_pure_l3_local_delete_on_both_leaves_leaves_no_sync_bp_down():
    """Both withdrawals clear peer sync even if a dynamic probe follows."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaves = (tgen.gears["leaf1"], tgen.gears["leaf2"])
    peers = tuple(zip(leaves, (65011, 65012)))
    ip, mac = "45.0.0.219", "02:00:00:00:00:d5"
    svi = f"vlan{HOST_VID}"

    try:
        for leaf in leaves:
            linux.neighbor_replace(leaf, ip, svi, "reachable", mac=mac)
        _settle(leaves)
        for leaf in leaves:
            linux.bridge_fdb(
                leaf, "replace", "hostbond1", mac, HOST_VID, flags=("dynamic",)
            )
        _settle(leaves)
        assert all(_pure_l3_rt2_path(leaf, asn, ip=ip) for leaf, asn in peers)

        for leaf in leaves:
            linux.neighbor_delete(leaf, ip, svi)
        _settle(leaves)
        for leaf, asn in peers:
            assert _pure_l3_rt2_path(leaf, asn, ip=ip) is None
            assert not _neigh_synced(leaf, ip)
            state = linux.neighbor_show(leaf, ip, svi).split()
            if "PROBE" in state:
                linux.neighbor_replace(leaf, ip, svi, "failed", mac=mac)
        _settle(leaves)
        for leaf, _ in peers:
            assert not _mac_static_pinned(leaf, mac, HOST_VID)
    finally:
        for leaf in leaves:
            linux.neighbor_delete(leaf, ip, svi, check=False)
            linux.bridge_fdb(leaf, "del", "hostbond1", mac, HOST_VID, check=False)


def test_pure_l3_arp_delete_withdraws_sync_bp_down():
    """Losing the last RT-2 starts a dynamic probe with no peer fallback."""
    from lib.l3mh_netlink import observe_failure

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    owner, receiver = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    leaves = (owner, receiver)
    ip, mac = "45.0.0.218", "02:00:00:00:00:d4"
    svi = f"vlan{HOST_VID}"
    timer = f"net.ipv4.neigh.{svi}.retrans_time_ms"
    original = linux.sysctl_get(receiver, timer)

    def learn_owner():
        linux.neighbor_replace(owner, ip, svi, "reachable", mac=mac)
        _settle(leaves)
        assert _pure_l3_rt2_path(receiver, 65011, ip=ip, mac=mac)
        assert {"PERMANENT", "extern_learn"} <= set(entry().split()), entry()
        assert _mac_static_pinned(receiver, mac, HOST_VID)

    def entry():
        return linux.neighbor_show(receiver, ip, svi)

    try:
        # Drive failure explicitly while keeping the probe observable.
        linux.sysctl_set(receiver, timer, "60000")
        linux.bridge_fdb(
            owner, "replace", "hostbond1", mac, HOST_VID, flags=("dynamic",)
        )
        learn_owner()

        linux.neighbor_delete(owner, ip, svi)
        _settle(leaves)
        assert _pure_l3_rt2_path(receiver, 65011, ip=ip) is None
        probe = entry()
        assert {mac, "PROBE"} <= set(probe.split()), repr(probe)
        assert "extern_learn" not in probe
        assert _mac_static_pinned(receiver, mac, HOST_VID)
        detail = receiver.vtysh_cmd(
            f"show evpn arp-cache vni {L3VNI} ip {ip} json", isjson=True
        )
        assert detail.get("peerPresent") is False, detail

        with observe_failure(receiver, (ip, mac, HOST_VID)):
            linux.neighbor_replace(receiver, ip, svi, "failed", mac=mac)
            _settle(leaves)
        failed = entry().split()
        assert not failed or (
            "FAILED" in failed and "extern_learn" not in failed
        ), failed
        assert _pure_l3_rt2_path(receiver, 65012, ip=ip) is None
        assert not _mac_static_pinned(receiver, mac, HOST_VID)

        learn_owner()
    finally:
        for leaf in leaves:
            linux.neighbor_delete(leaf, ip, svi, check=False)
            linux.bridge_fdb(leaf, "del", "hostbond1", mac, HOST_VID, check=False)
        linux.sysctl_set(receiver, timer, original)
