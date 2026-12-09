# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

"""L3MH RT-2 updates, neighbor synchronization and recovery."""

import json
import os
import re

from functools import partial
from lib import topotest
from lib.evpn import evpn_attach_access_vxlan
from lib.topogen import get_topogen

from .l3mh_topology import (
    ANYCAST_GW,
    ANYCAST_GW6,
    ES1_ID,
    ES2_ID,
    HOST_IP,
    HOST_IP6,
    HOST_VID,
    L2VNI_100,
    L3VNI,
    LEAF_LO,
    VRF,
    WAIT_COUNT,
    WAIT_STEP,
    _assert_settled,
    _bridge_mac,
    _check_transition_binding,
    _es2_bond_add,
    _es2_bond_del,
    _expect_transition,
    _host1_synced,
    _host_bond_mac,
    _l3mh_knob,
    _leaf3_es2_add,
    _leaf3_es2_del,
    _learn_transition_binding,
    _local_rt2_version,
    _mac_static_pinned,
    _neigh_synced,
    _ping,
    _pure_l3_rt2_path,
    _raw_evpn_peer,
    _settle,
    _transition_neigh,
    config_add_l2vni,
    config_del_l2vni,
)

import pytest

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def test_pure_l3_label_only_update_reimports():
    """
    A peer re-sends a pure-L3 RT-2 with the same attributes and only its labels
    changed. leaf2 must re-evaluate the route: label-2 naming another L3VNI, or
    label-1 leaving Explicit NULL, removes the synced neighbor; changing back to
    0/L3VNI installs it again. An update that drops every extended community
    (so no RT) must remove it too. A raw speaker on leaf3's loopback sends the
    updates, since a FRR originator withdraws before re-announcing.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2 = tgen.gears["leaf2"]
    leaf3 = tgen.gears["leaf3"]
    mac, ip = "00:00:5e:00:53:e8", "45.0.0.195"

    def _expect(step, synced):
        _, result = topotest.run_and_expect(
            lambda: (
                None
                if _neigh_synced(leaf2, ip) == synced
                else "%s synced on leaf2: %s" % (ip, not synced)
            ),
            None,
            count=WAIT_COUNT,
            wait=WAIT_STEP,
        )
        assert result is None, "%s: %s" % (step, result)

    with _raw_evpn_peer(leaf2, leaf3, mac, ip) as _send:
        try:
            _send("announce 0 %d" % L3VNI)
            _expect("0/L3VNI", True)

            _send("announce 0 %d" % (L3VNI + 1))
            _expect("label-2 another L3VNI", False)

            _send("announce 0 %d" % L3VNI)
            _expect("0/L3VNI again", True)

            _send("announce-nort 0 %d" % L3VNI)
            _expect("no extended communities", False)

            _send("announce 0 %d" % L3VNI)
            _expect("RT back", True)

            _send("announce %d %d" % (HOST_VID, L3VNI))
            _expect("label-1 not Explicit NULL", False)
        finally:
            _send("withdraw")
    _expect("cleanup", False)


def test_l2vni_label_only_update_and_extcommunity_removal():
    """Replace one ordinary L2 MAC/IP NLRI without withdrawing it first."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2, leaf3 = tgen.gears["leaf2"], tgen.gears["leaf3"]
    mac, ip = "00:00:5e:00:53:e3", "45.0.0.220"
    vni = L2VNI_100
    zero_esi = "00:00:00:00:00:00:00:00:00:00"
    vtep = LEAF_LO["leaf3"]

    def _check(label, imported):
        route = leaf2.vtysh_cmd(
            "show bgp l2vpn evpn route detail type macip json", isjson=True
        )
        global_labels = [
            path.get("vni")
            for rd in route.values()
            if isinstance(rd, dict)
            for entry in rd.values()
            if isinstance(entry, dict) and entry.get("ip") == ip
            for pathset in entry.get("paths", [])
            for path in pathset
        ]
        if global_labels != [str(label)]:
            return f"expected global label {label}, got {global_labels}"
        entry = leaf2.vtysh_cmd(
            f"show bgp l2vpn evpn route vni {vni} mac {mac} ip {ip} json",
            isjson=True,
        )
        labels = [
            path.get("vni") for pathset in entry.get("paths", []) for path in pathset
        ]
        if labels != ([str(label)] if imported else []):
            return f"unexpected per-VNI labels {labels} in {entry}"
        mac_entry = leaf2.vtysh_cmd(
            f"show evpn mac vni {vni} mac {mac} json", isjson=True
        )
        if bool(mac_entry) != imported:
            return f"unexpected Zebra MAC state {mac_entry}"
        fdb = leaf2.cmd_raises(f"bridge fdb show dev vni{vni}")
        installed = any(
            line.startswith(mac + " ") and f"dst {vtep}" in line
            for line in fdb.splitlines()
        )
        if installed != imported:
            return f"kernel FDB {mac} via {vtep}: installed={installed}"
        return None

    config_add_l2vni(leaf2, LEAF_LO["leaf2"], HOST_VID, vni)
    try:
        with _raw_evpn_peer(
            leaf2, leaf3, mac, ip, esi=zero_esi, etag=0, rt=vni
        ) as send:
            for command, label, imported in (
                (f"announce {vni}", vni, True),
                (f"announce {vni + 1}", vni + 1, True),
                (f"announce-nort {vni + 1}", vni + 1, False),
                (f"announce {vni + 1}", vni + 1, True),
            ):
                send(command)
                _, result = topotest.run_and_expect(
                    partial(_check, label, imported),
                    None,
                    count=WAIT_COUNT,
                    wait=WAIT_STEP,
                )
                assert result is None, f"{command}: {result}"
    finally:
        config_del_l2vni(leaf2, vni)


def test_l2vni_access_bd_detach_and_reattach():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf = tgen.gears["leaf2"]
    vni, vid = L2VNI_100, HOST_VID
    vxlan = f"vni{vni}"

    def _check(attached):
        bd = leaf.vtysh_cmd(f"show evpn access-vlan br_default {vid} json", isjson=True)
        want = {"vlan": vid}
        if attached:
            want.update({"vni": vni, "vxlanIf": vxlan, "vniCount": 1})
        result = topotest.json_cmp(bd, want)
        if result is not None:
            return str(result)
        if not attached and ("vni" in bd or "vxlanIf" in bd):
            return f"detached BD still owns the L2VNI: {bd}"
        return None

    def _expect(attached):
        _, result = topotest.run_and_expect(
            partial(_check, attached), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    config_add_l2vni(leaf, LEAF_LO[leaf.name], vid, vni)
    try:
        _expect(True)
        leaf.cmd_raises(f"ip link set dev {vxlan} nomaster")
        _expect(False)
        evpn_attach_access_vxlan(leaf, "br_default", vid, vxlan)
        _expect(True)
    finally:
        config_del_l2vni(leaf, vni)


@pytest.mark.parametrize("first_change", ["withdraw", "label-change"])
@pytest.mark.parametrize("metadata", ["same", "esi", "router"])
def test_pure_l3_stale_key_withdraw_keeps_newer_key(first_change, metadata, request):
    """
    A host's IP moves to a new MAC while the old (MAC, IP, ETAG) route is still
    backed by two paths (e.g. one per spine). Withdrawing the first old path
    (or changing its L3VNI) must not re-send the old key to zebra: the
    surviving path can differ in ESI or the router flag. Refreshing the old
    key must leave the replacement installed through both withdrawals.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2 = tgen.gears["leaf2"]
    leaf3 = tgen.gears["leaf3"]
    ip, old_mac, new_mac = "45.0.0.196", "00:00:5e:00:53:e9", "00:00:5e:00:53:ea"
    markers = ("45.0.0.197", "45.0.0.198")
    marker_mac = "00:00:5e:00:53:eb"
    labels = "0 %d" % L3VNI
    survivor_key = ""
    survivor_attrs = ""
    old_bond = "hostbond1"
    old_router = False

    if metadata == "esi":
        _es2_bond_add(leaf2)
        request.addfinalizer(partial(_es2_bond_del, leaf2))
        survivor_key = f" esi={ES2_ID}"
        old_bond = "l3mhes2"
    elif metadata == "router":
        ip = "fd00:45::196"
        survivor_attrs = " router=1"
        old_router = True

    def _kernel_binding(addr):
        for line in leaf2.run("ip neigh show dev vlan%d" % HOST_VID).splitlines():
            words = line.split()
            if words[:1] == [addr] and "extern_learn" in words and "lladdr" in words:
                return words[words.index("lladdr") + 1], "router" in words
        return None

    def _installed(addr, mac, bond="hostbond1", router=False):
        kernel = _kernel_binding(addr)
        zebra = _transition_neigh(leaf2, L3VNI, addr)
        pin = _mac_static_pinned(leaf2, mac, HOST_VID, dev=bond)
        if (
            kernel != (mac, router)
            or zebra.get("type") != "remote"
            or zebra.get("mac") != mac
            or not pin
        ):
            return f"leaf2 {addr}: kernel={kernel} Zebra={zebra} pin={pin}, want {mac}"
        return None

    def _route(rd, mac, label_vni=L3VNI):
        path = _pure_l3_rt2_path(
            leaf2,
            65099,
            ip=ip,
            mac=mac,
            rd=f"{LEAF_LO['leaf3']}:{rd}",
            label_vni=label_vni,
        )
        # A withdrawn path can stay visible in JSON until BGP frees it.
        return path if path and path.get("valid") and not path.get("removed") else None

    def _old_paths(expected):
        actual = {rd for rd in (5, 6) if _route(rd, old_mac)}
        return None if actual == expected else f"old-key RDs {actual}, want {expected}"

    def _gone(addr, mac):
        zebra = _transition_neigh(leaf2, L3VNI, addr)
        kernel = _kernel_binding(addr)
        if zebra or kernel or _mac_static_pinned(leaf2, mac, HOST_VID):
            return f"leaf2 retained {addr}: Zebra={zebra} kernel={kernel}"
        return None

    with _raw_evpn_peer(leaf2, leaf3, old_mac, ip) as _send:
        try:
            _send("announce %s rd=5" % labels)
            _send(f"announce {labels} rd=6{survivor_key}{survivor_attrs}")
            _expect_transition(partial(_old_paths, {5, 6}), "receive both old RDs")
            _expect_transition(
                partial(_installed, ip, old_mac, old_bond, old_router),
                "install old key with the surviving path's metadata",
            )

            _send("announce %s rd=7 mac=%s" % (labels, new_mac))
            _expect_transition(partial(_installed, ip, new_mac), "install newer key")

            for rd, marker, remaining in zip((5, 6), markers, ({6}, set())):
                if first_change == "label-change" and rd == 5:
                    _send(f"announce 0 {L3VNI + 1} rd={rd}")
                else:
                    _send(f"withdraw rd={rd}" + (survivor_key if rd == 6 else ""))
                _send(f"announce {labels} rd=8 ip={marker} mac={marker_mac}")
                _expect_transition(
                    partial(_installed, marker, marker_mac), f"marker after RD {rd}"
                )
                assert (failure := _old_paths(remaining)) is None, failure
                if first_change == "label-change" and rd == 5:
                    assert _route(rd, old_mac, L3VNI + 1), "updated RD missing"
                assert _route(7, new_mac), f"new key withdrawn after old RD {rd}"
                assert (failure := _installed(ip, new_mac)) is None, failure

            _send(f"withdraw rd=7 mac={new_mac}")
            _expect_transition(partial(_gone, ip, new_mac), "withdraw final key")
            assert _route(7, new_mac) is None
        finally:
            for rd in (5, 6):
                _send(f"withdraw rd={rd}" + (survivor_key if rd == 6 else ""))
            _send("withdraw rd=7 mac=%s" % new_mac)
            for marker in markers:
                _send(f"withdraw rd=8 ip={marker} mac={marker_mac}")
            for marker in markers:
                _expect_transition(partial(_gone, marker, marker_mac), "remove marker")
    _expect_transition(partial(_gone, ip, new_mac), "clean stale-key test")


def test_pure_l3_unchanged_readvertise_not_resent(l3mh_transition_binding):
    """A replay with an unchanged ESI and flags preserves the RT-2 version."""
    tgen = get_topogen()
    ip, mac = l3mh_transition_binding
    leaf1, leaf2 = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    _learn_transition_binding(leaf1, ip, mac)
    _expect_transition(
        partial(_check_transition_binding, leaf1, leaf2, ip, mac, pure_l3=True),
        "initial pure-L3 RT-2",
    )
    _settle()
    before = _local_rt2_version(leaf1, ip)
    assert before is not None, "leaf1 has no local RT-2 version for %s" % ip

    _es2_bond_add(leaf1)
    try:
        _assert_settled(
            lambda: _local_rt2_version(leaf1, ip) != before,
            lambda: "leaf1 refreshed unchanged RT-2 for %s: version %s -> %s"
            % (ip, before, _local_rt2_version(leaf1, ip)),
        )
    finally:
        _es2_bond_del(leaf1)


def test_pure_l3_unchanged_kernel_refresh_skips_zapi(l3mh_transition_binding):
    """A kernel NUD change alone should not enqueue another L3 MAC/IP ADD."""
    ip, mac = l3mh_transition_binding
    leaf1, leaf2 = (get_topogen().gears[name] for name in ("leaf1", "leaf2"))
    _learn_transition_binding(leaf1, ip, mac)
    _expect_transition(
        partial(_check_transition_binding, leaf1, leaf2, ip, mac, pure_l3=True),
        "initial pure-L3 binding",
    )
    leaf1.vtysh_cmd("debug zebra vxlan", raises=True)
    leaf1.vtysh_cmd("debug zebra neigh", raises=True)
    logfile = os.path.join(leaf1.logdir, leaf1.name, "zebra.log")
    try:
        with open(logfile, encoding="utf-8") as log:
            log.seek(0, os.SEEK_END)
            offset = log.tell()
            leaf1.cmd_raises(
                f"ip neigh replace {ip} lladdr {mac} dev vlan{HOST_VID} nud stale"
            )

            def _received():
                log.seek(offset)
                return (
                    None
                    if any(f" {ip} {mac} STALE" in line for line in log)
                    else f"Zebra has not processed the NUD update for {ip}"
                )

            _expect_transition(_received, "observe the kernel refresh in Zebra")
            _settle()
            log.seek(offset)
            sends = [
                line
                for line in log
                if "Send MACIP Add" in line and f" IP {ip} " in line
            ]
            assert sends == [], sends
    finally:
        leaf1.vtysh_cmd("no debug zebra neigh", raises=True)
        leaf1.vtysh_cmd("no debug zebra vxlan", raises=True)


def test_pure_l3_fdb_learned_while_disabled(l3mh_transition_binding):
    """A host learned with L3MH off needs its original FDB binding on enable."""
    ip, mac = l3mh_transition_binding
    leaf1, leaf2 = (get_topogen().gears[name] for name in ("leaf1", "leaf2"))

    def cache_entries():
        groups = leaf1.vtysh_cmd("show memory zebra json", isjson=True)["zebra"]
        return sum(
            entry["currentAllocations"]
            for group in groups.values()
            for entry in group
            if entry["name"] == "L3VNI neigh-sync MAC/ES cache entry"
        )

    def disabled():
        evpn = leaf1.vtysh_cmd("show evpn json", isjson=True)
        return None if evpn.get("advertiseL3vniNeigh") == "No" else evpn

    _l3mh_knob(leaf1, 65011, False)
    try:
        _expect_transition(disabled, "disable L3MH in Zebra")
        _learn_transition_binding(leaf1, ip, mac)
        _settle()
        assert cache_entries() == 0, "L3MH MAC/ES cache allocated while disabled"
        assert _pure_l3_rt2_path(leaf1, 65011, ip=ip, mac=mac) is None
        _l3mh_knob(leaf1, 65011, True)
        _expect_transition(
            partial(_check_transition_binding, leaf1, leaf2, ip, mac, pure_l3=True),
            "seed the FDB and replay the existing host with its ESI",
        )
    finally:
        _l3mh_knob(leaf1, 65011, True)


def test_pure_l3_bridge_mac_change_resyncs(l3mh_transition_binding):
    """Replay the existing binding across bridge MAC and L3VNI RMAC changes."""
    tgen = get_topogen()
    ip, mac = l3mh_transition_binding
    leaf1, leaf2 = (tgen.gears[name] for name in ("leaf1", "leaf2"))

    def _set_mac(dut, alt):
        dut.cmd_raises(
            "ip link set dev br_default address %s"
            % _bridge_mac(LEAF_LO[dut.name], alt)
        )

    _learn_transition_binding(leaf1, ip, mac)
    synced = partial(_check_transition_binding, leaf1, leaf2, ip, mac, pure_l3=True)
    _expect_transition(synced, "before MAC changes")
    for dut in (leaf1, leaf2):
        try:
            for alt in (True, False):
                _set_mac(dut, alt)
                _settle()
                result = synced()
                assert result is None, "%s bridge MAC changed: %s" % (dut.name, result)
        finally:
            _set_mac(dut, False)

    lo_ip = LEAF_LO[leaf1.name]
    try:
        for rmac in (_bridge_mac(lo_ip, 2), _bridge_mac(lo_ip)):
            leaf1.cmd_raises("ip link set dev vlan%d address %s" % (L3VNI, rmac))
            _settle()
            path = _pure_l3_rt2_path(leaf1, 65011, ip=ip, mac=mac)
            communities = (
                path.get("extendedCommunity", {}).get("string", "") if path else ""
            )
            assert "Rmac:%s" % rmac in communities, "leaf1 RT-2 lacks Rmac %s" % rmac
            result = synced()
            assert result is None, "leaf1 router MAC changed: %s" % result
    finally:
        leaf1.cmd_raises(
            "ip link set dev vlan%d address %s" % (L3VNI, _bridge_mac(lo_ip))
        )


def test_pure_l3_non_peer_leaf_type5_route_no_sync_neigh():
    """
    leaf3 is a non-ES-peer of host1: it installs host1's subnet as a type-5
    route (so it can route toward host1 over the L3VNI) but never receives a
    re-originated pure-L3 synced neighbor for host1. Control-plane assertions
    only; the topotest dataplane forwarding path is not exercised.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Make host1 known so it is synced on the ES peers (leaf1/leaf2).
    _ping(tgen.gears["host1"], ANYCAST_GW)

    dut = tgen.gears["leaf3"]
    host1_net = "45.0.0.0/24"

    def _has_type5_route(dut):
        out = dut.vtysh_cmd("show ip route vrf %s %s json" % (VRF, host1_net))
        try:
            routes = json.loads(out)
        except ValueError:
            return "invalid json: %s" % out
        entry = routes.get(host1_net)
        if not entry or entry[0].get("protocol") != "bgp":
            return "leaf3 has no type-5 route to %s: %s" % (host1_net, out)
        return None

    test_fn = partial(_has_type5_route, dut)
    _, result = topotest.run_and_expect(test_fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
    assert result is None, result

    # leaf3 (non-peer) must never install a synced (extern_learn) neighbor for
    # host1; poll a short window to also rule out a delayed install.
    def _sync_neigh_present(dut):
        for line in dut.run("ip neigh show").splitlines():
            if HOST_IP["host1"] in line and "extern_learn" in line:
                return True
        return False

    _assert_settled(
        partial(_sync_neigh_present, dut),
        "leaf3 (non-peer) installed a synced neighbor for host1",
    )


def test_pure_l3_rt2_not_imported_into_vrf_on_l3vni_flap(l3mh_transition_binding):
    """A non-ES peer keeps a pure-L3 RT-2 out of its unicast VRF on replay."""
    tgen = get_topogen()
    origin, leaf3 = (tgen.gears[name] for name in ("leaf1", "leaf3"))
    ip, mac = l3mh_transition_binding
    host = f"{ip}/32"
    subnet = "45.0.0.0/24"

    def _received_rt2():
        for leaf in (origin, leaf3):
            path = _pure_l3_rt2_path(leaf, 65011, ip=ip, mac=mac)
            if (
                not path
                or not path.get("valid")
                or path.get("removed")
                or path.get("esi") != ES1_ID
            ):
                return f"{leaf.name}: expected leaf1's RT-2 for {ip} with ESI {ES1_ID}: {path}"
        return None

    def _vrf_host_route_present():
        bgp = leaf3.vtysh_cmd(
            f"show bgp vrf {VRF} ipv4 unicast {host} json", isjson=True
        )
        zebra = leaf3.vtysh_cmd(f"show ip route vrf {VRF} {host} json", isjson=True)
        kernel = leaf3.cmd_raises(f"ip route show vrf {VRF} exact {host}").strip()
        return bool(bgp.get("paths") or zebra.get(host) or kernel)

    def _type5(wanted):
        routes = leaf3.vtysh_cmd(f"show ip route vrf {VRF} {subnet} json", isjson=True)
        entry = routes.get(subnet, [])
        installed = any(route.get("protocol") == "bgp" for route in entry)
        if installed != wanted:
            return (
                f"leaf3 type-5 for {subnet}: installed={installed}, expected {wanted}"
            )
        return None

    _learn_transition_binding(origin, ip, mac)
    _expect_transition(_received_rt2, "receive the explicit RT-2 before the flap")
    _expect_transition(partial(_type5, True), "install type-5 before the flap")
    _assert_settled(_vrf_host_route_present, f"{host} in leaf3 VRF before the flap")

    try:
        leaf3.cmd_raises(f"ip link set dev vni{L3VNI} down")
        _expect_transition(partial(_type5, False), "withdraw type-5 with L3VNI down")
    finally:
        leaf3.cmd_raises(f"ip link set dev vni{L3VNI} up")

    _expect_transition(partial(_type5, True), "restore type-5 after the flap")
    _expect_transition(_received_rt2, "observe the same RT-2 after the flap")
    _assert_settled(
        _vrf_host_route_present,
        f"leaf3 imported {host} as a VRF host route",
    )


def test_pure_l3_nd_sync_smoke():
    """
    IPv6 ND sync smoke test. VLAN 100 is dual-stacked with an IPv6 anycast
    gateway, so host1 also has an IPv6 address on its bond. Repeated ping6
    during polling drives ND learning on leaf1, whose entry must originate as a
    pure-L3 RT-2 with the same family-agnostic marker (vni 0/L3VNI, ETAG = VLAN,
    local ESI), and leaf2 (the ES peer) must install it as an extern_learn
    neighbor on vlan100. Light coverage only -- the full IPv6 delete/aging/mixed
    matrix is a separate PR.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    host1 = tgen.gears["host1"]
    ip6 = HOST_IP6["host1"]

    def _expect(fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, result

    # leaf1 originates the IPv6 pure-L3 RT-2 (0/L3VNI marker, ETAG 100, ES1).
    # Re-trigger ND each poll: v6 origination is event-driven (NEWNEIGH), and a
    # single initial ping can resolve the neighbor as STALE without originating.
    def _v6_rt2():
        host1.run("ping -6 -c 1 -W 1 %s" % ANYCAST_GW6)
        path = _pure_l3_rt2_path(leaf1, 65011, ip=ip6)
        if path is None:
            return "no IPv6 pure-L3 RT-2 for %s" % ip6
        if path.get("esi") != ES1_ID:
            return "IPv6 pure-L3 RT-2 esi %s, want %s" % (path.get("esi"), ES1_ID)
        return None

    _expect(_v6_rt2)

    # leaf2 installs host1's IPv6 as an extern_learn (synced) neighbor on vlan100.
    def _v6_synced(dut):
        out = dut.run("ip -6 neigh show dev vlan%d" % HOST_VID)
        if ip6 in out and "extern_learn" in out:
            return None
        return "host1 IPv6 not synced on leaf2: %s" % out

    _expect(lambda: _v6_synced(leaf2))


def test_pure_l3_ipv6_router_flag_synced():
    """
    An IPv6 router neighbor's R-bit rides the pure-L3 RT-2 as the ND extended
    community, and the ES peer installs the synced neighbor as a router. Clearing
    the R-bit locally clears it on the route and on the peer.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    mac, ip6 = "00:00:5e:00:53:f1", "fd00:45::1f1"

    def _expect(fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, result

    def _neigh_add(router):
        leaf1.run(
            "ip -6 neigh replace %s lladdr %s dev vlan%d nud stale%s"
            % (ip6, mac, HOST_VID, " router" if router else "")
        )

    def _check(router):
        path = _pure_l3_rt2_path(leaf1, 65011, ip=ip6)
        if path is None:
            return "leaf1 has no pure-L3 RT-2 for %s" % ip6
        ec = path.get("extendedCommunity", {}).get("string", "")
        if ("ND:Router Flag" in ec) != router:
            return "leaf1 RT-2 %s extcomm %r, want router=%s" % (ip6, ec, router)
        for line in leaf2.run("ip -6 neigh show dev vlan%d" % HOST_VID).splitlines():
            words = line.split()
            if words[:1] == [ip6] and "extern_learn" in words:
                if ("router" in words) != router:
                    return "leaf2 synced %s: %r, want router=%s" % (ip6, line, router)
                return None
        return "%s not synced on leaf2" % ip6

    leaf1.run(
        "bridge fdb add %s dev hostbond1 master vlan %d dynamic" % (mac, HOST_VID)
    )
    try:
        _neigh_add(True)
        _expect(lambda: _check(True))
        _neigh_add(False)
        _expect(lambda: _check(False))
    finally:
        leaf1.run("ip -6 neigh del %s dev vlan%d 2>/dev/null" % (ip6, HOST_VID))
        leaf1.run(
            "bridge fdb del %s dev hostbond1 master vlan %d 2>/dev/null"
            % (mac, HOST_VID)
        )


def test_pure_l3_local_delete_fallback_keeps_peer_router():
    """
    When leaf2 overlays a local IPv6 neighbor on a peer-synced host that was
    originated with the router flag, deleting the local must restore the peer
    copy including NTF_ROUTER.  Sequence-only fallback would restore
    extern_learn without the router flag.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    mac, ip6 = "00:00:5e:00:53:f2", "fd00:45::1f2"

    def _expect(fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, result

    def _synced_router():
        for line in leaf2.run("ip -6 neigh show dev vlan%d" % HOST_VID).splitlines():
            words = line.split()
            if words[:1] == [ip6] and "extern_learn" in words:
                if "router" not in words:
                    return "leaf2 synced %s without router: %r" % (ip6, line)
                return None
        return "%s not synced on leaf2" % ip6

    def _local_no_router():
        out = leaf2.run("ip -6 neigh show %s dev vlan%d" % (ip6, HOST_VID))
        if ip6 not in out:
            return "%s missing on leaf2 after local replace" % ip6
        if "extern_learn" in out:
            return "%s still extern_learn after local replace: %r" % (ip6, out)
        if "router" in out.split():
            return "%s still has router after local replace: %r" % (ip6, out)
        return None

    leaf1.run(
        "bridge fdb add %s dev hostbond1 master vlan %d dynamic" % (mac, HOST_VID)
    )
    try:
        leaf1.run(
            "ip -6 neigh replace %s lladdr %s dev vlan%d nud stale router"
            % (ip6, mac, HOST_VID)
        )
        _expect(_synced_router)
        leaf2.run(
            "ip -6 neigh replace %s lladdr %s dev vlan%d nud reachable"
            % (ip6, mac, HOST_VID)
        )
        _expect(_local_no_router)
        leaf2.run("ip -6 neigh del %s dev vlan%d" % (ip6, HOST_VID))
        _expect(_synced_router)
    finally:
        leaf2.run("ip -6 neigh del %s dev vlan%d 2>/dev/null" % (ip6, HOST_VID))
        leaf1.run("ip -6 neigh del %s dev vlan%d 2>/dev/null" % (ip6, HOST_VID))
        leaf1.run(
            "bridge fdb del %s dev hostbond1 master vlan %d 2>/dev/null"
            % (mac, HOST_VID)
        )


def test_pure_l3_sync_falls_back_to_surviving_route():
    """
    leaf1 (ES1, router) and leaf3 (ES2, not a router) advertise the same host;
    leaf2 has both ESes. The last ADD wins, so leaf2 follows leaf3. When leaf3
    withdraws, leaf2 must switch to leaf1's route: static sync-MAC FDB entry back
    on hostbond1 and the neighbor flagged as a router again.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    leaf3 = tgen.gears["leaf3"]
    mac, ip6 = "00:00:5e:00:53:e2", "fd00:45::1e2"

    def _expect(step, fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, "%s: %s" % (step, result)

    def _neigh_add(dut, dev, router):
        dut.run(
            "bridge fdb replace %s dev %s master vlan %d dynamic" % (mac, dev, HOST_VID)
        )
        dut.run(
            "ip -6 neigh replace %s lladdr %s dev vlan%d nud stale%s"
            % (ip6, mac, HOST_VID, " router" if router else "")
        )

    def _neigh_del(dut, dev):
        dut.run("ip -6 neigh del %s dev vlan%d 2>/dev/null" % (ip6, HOST_VID))
        dut.run(
            "bridge fdb del %s dev %s master vlan %d 2>/dev/null" % (mac, dev, HOST_VID)
        )

    def _leaf2_follows(dev, router):
        if not _mac_static_pinned(leaf2, mac, HOST_VID, dev=dev):
            return "leaf2 static sync-MAC for %s not on %s" % (mac, dev)
        for line in leaf2.run("ip -6 neigh show dev vlan%d" % HOST_VID).splitlines():
            words = line.split()
            if words[:1] == [ip6] and "extern_learn" in words:
                if ("router" in words) != router:
                    return "leaf2 synced %s: %r, want router=%s" % (ip6, line, router)
                return None
        return "%s not synced on leaf2" % ip6

    _leaf3_es2_add(leaf3)
    _es2_bond_add(leaf2)
    try:
        _neigh_add(leaf1, "hostbond1", True)
        _expect("leaf1 only", lambda: _leaf2_follows("hostbond1", True))

        _neigh_add(leaf3, "l3mhes2", False)
        _expect("leaf3 added", lambda: _leaf2_follows("l3mhes2", False))

        _neigh_del(leaf3, "l3mhes2")
        _expect("leaf3 withdrawn", lambda: _leaf2_follows("hostbond1", True))
    finally:
        _neigh_del(leaf1, "hostbond1")
        _neigh_del(leaf3, "l3mhes2")
        _es2_bond_del(leaf2)
        _leaf3_es2_del(leaf3)


def test_pure_l3_shared_sync_mac_survives_other_address_move():
    """
    A host's IPv4 (from leaf1, ES1) and IPv6 (from leaf3, ES2) share one MAC, so
    leaf2 (which has both ESes) keeps a single static sync-MAC FDB entry for
    them; the last ADD moves it to l3mhes2. When the IPv6 route is withdrawn,
    or leaf2 learns the IPv6 address locally, the IPv4 neighbor still synced
    on leaf2 must get its static entry back on hostbond1 instead of being left
    with none or with a dynamic one.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    leaf3 = tgen.gears["leaf3"]
    mac, ip4, ip6 = "00:00:5e:00:53:e7", "45.0.0.194", "fd00:45::1e7"

    def _expect(step, fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, "%s: %s" % (step, result)

    def _host_add(dut, dev, ip):
        fam = "-6 " if ":" in ip else ""
        dut.run(
            "bridge fdb replace %s dev %s master vlan %d dynamic" % (mac, dev, HOST_VID)
        )
        dut.run(
            "ip %sneigh replace %s lladdr %s dev vlan%d nud stale"
            % (fam, ip, mac, HOST_VID)
        )

    def _host_del(dut, dev, ip):
        fam = "-6 " if ":" in ip else ""
        dut.run("ip %sneigh del %s dev vlan%d 2>/dev/null" % (fam, ip, HOST_VID))
        dut.run(
            "bridge fdb del %s dev %s master vlan %d 2>/dev/null" % (mac, dev, HOST_VID)
        )

    def _leaf2(synced, dev):
        for ip in synced:
            if not _neigh_synced(leaf2, ip):
                return "%s not synced on leaf2" % ip
        if not _mac_static_pinned(leaf2, mac, HOST_VID, dev=dev):
            return "leaf2 static sync-MAC for %s not on %s: %s" % (
                mac,
                dev,
                leaf2.run("bridge fdb show | grep -i %s" % mac),
            )
        return None

    _leaf3_es2_add(leaf3)
    _es2_bond_add(leaf2)
    try:
        _host_add(leaf1, "hostbond1", ip4)
        _expect("IPv4 on ES1", lambda: _leaf2([ip4], "hostbond1"))

        _host_add(leaf3, "l3mhes2", ip6)
        _expect("IPv6 on ES2", lambda: _leaf2([ip4, ip6], "l3mhes2"))

        _host_del(leaf3, "l3mhes2", ip6)
        _expect("IPv6 withdrawn", lambda: _leaf2([ip4], "hostbond1"))

        _host_add(leaf3, "l3mhes2", ip6)
        _expect("IPv6 back on ES2", lambda: _leaf2([ip4, ip6], "l3mhes2"))

        # Without extern_learn, the kernel reports it to zebra as a local learn.
        leaf2.run(
            "ip -6 neigh replace %s lladdr %s dev vlan%d nud reachable"
            % (ip6, mac, HOST_VID)
        )
        _expect("IPv6 learned on leaf2", lambda: _leaf2([ip4], "hostbond1"))
    finally:
        leaf2.run("ip -6 neigh del %s dev vlan%d 2>/dev/null" % (ip6, HOST_VID))
        _host_del(leaf1, "hostbond1", ip4)
        _host_del(leaf3, "l3mhes2", ip6)
        _es2_bond_del(leaf2)
        _leaf3_es2_del(leaf3)


def test_pure_l3_local_host_moves_between_es_bonds():
    """
    A host's MAC moves from hostbond1 (ES1) to another local ES bond (ES2) on
    leaf1 and back, with the same IP and MAC. leaf1's RT-2 must follow the MAC's
    port to the new ESI each time, and leaf2 (which has both ESes) must move its
    static sync-MAC FDB entry to the matching bond.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    mac, ip = "00:00:5e:00:53:e6", "45.0.0.193"

    def _expect(step, fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, "%s: %s" % (step, result)

    def _fdb_on(dev):
        leaf1.run(
            "bridge fdb replace %s dev %s master vlan %d dynamic" % (mac, dev, HOST_VID)
        )

    def _follows(esi, dev):
        path = _pure_l3_rt2_path(leaf1, 65011, ip=ip)
        if path is None:
            return "leaf1 has no pure-L3 RT-2 for %s" % ip
        if path.get("esi") != esi:
            return "leaf1 RT-2 %s esi %s, want %s" % (ip, path.get("esi"), esi)
        if not _neigh_synced(leaf2, ip):
            return "%s not synced on leaf2" % ip
        if not _mac_static_pinned(leaf2, mac, HOST_VID, dev=dev):
            return "leaf2 static sync-MAC for %s not on %s" % (mac, dev)
        return None

    _es2_bond_add(leaf1)
    _es2_bond_add(leaf2)
    try:
        _fdb_on("hostbond1")
        leaf1.run(
            "ip neigh replace %s lladdr %s dev vlan%d nud stale" % (ip, mac, HOST_VID)
        )
        _expect("on ES1", lambda: _follows(ES1_ID, "hostbond1"))

        _fdb_on("l3mhes2")
        _expect("moved to ES2", lambda: _follows(ES2_ID, "l3mhes2"))

        _fdb_on("hostbond1")
        _expect("back on ES1", lambda: _follows(ES1_ID, "hostbond1"))
    finally:
        leaf1.run("ip neigh del %s dev vlan%d 2>/dev/null" % (ip, HOST_VID))
        for dev in ("hostbond1", "l3mhes2"):
            leaf1.run(
                "bridge fdb del %s dev %s master vlan %d 2>/dev/null"
                % (mac, dev, HOST_VID)
            )
        _es2_bond_del(leaf2)
        _es2_bond_del(leaf1)


def test_pure_l3_local_delete_fallback_keeps_peer_esi():
    """
    leaf1 originates a host on ES1.  leaf2 overlays a local neighbor whose FDB
    is on ES2.  Deleting the local must restore the peer copy pinned on ES1,
    not re-resolve ESI from the leftover ES2 FDB.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    mac, ip = "00:00:5e:00:53:e7", "45.0.0.194"

    def _expect(step, fn):
        _, result = topotest.run_and_expect(fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
        assert result is None, "%s: %s" % (step, result)

    def _synced_on(dev):
        if not _neigh_synced(leaf2, ip):
            return "%s not synced on leaf2" % ip
        if not _mac_static_pinned(leaf2, mac, HOST_VID, dev=dev):
            return "leaf2 static sync-MAC for %s not on %s" % (mac, dev)
        return None

    def _local():
        out = leaf2.run("ip neigh show %s dev vlan%d" % (ip, HOST_VID))
        if ip not in out:
            return "%s missing on leaf2 after local replace" % ip
        if "extern_learn" in out:
            return "%s still extern_learn after local replace: %r" % (ip, out)
        return None

    _es2_bond_add(leaf1)
    _es2_bond_add(leaf2)
    try:
        leaf1.run(
            "bridge fdb replace %s dev hostbond1 master vlan %d dynamic"
            % (mac, HOST_VID)
        )
        leaf1.run(
            "ip neigh replace %s lladdr %s dev vlan%d nud stale" % (ip, mac, HOST_VID)
        )
        _expect("peer on ES1", lambda: _synced_on("hostbond1"))

        leaf2.run(
            "bridge fdb replace %s dev l3mhes2 master static vlan %d" % (mac, HOST_VID)
        )
        leaf2.run(
            "ip neigh replace %s lladdr %s dev vlan%d nud reachable"
            % (ip, mac, HOST_VID)
        )
        _expect("leaf2 local", _local)

        leaf2.run("ip neigh del %s dev vlan%d" % (ip, HOST_VID))
        _expect("fallback on ES1", lambda: _synced_on("hostbond1"))
    finally:
        leaf2.run("ip neigh del %s dev vlan%d 2>/dev/null" % (ip, HOST_VID))
        leaf1.run("ip neigh del %s dev vlan%d 2>/dev/null" % (ip, HOST_VID))
        for dut, dev in (
            (leaf1, "hostbond1"),
            (leaf2, "hostbond1"),
            (leaf2, "l3mhes2"),
        ):
            dut.run(
                "bridge fdb del %s dev %s master vlan %d 2>/dev/null"
                % (mac, dev, HOST_VID)
            )
        _es2_bond_del(leaf2)
        _es2_bond_del(leaf1)


@pytest.mark.parametrize("first_family", [4, 6], ids=["ipv4-first", "ipv6-first"])
def test_pure_l3_dual_stack_sync_mac_shared(l3mh_transition_binding, first_family):
    """Both address families share one MAC pin until the last withdrawal."""
    tgen = get_topogen()
    ip4, mac = l3mh_transition_binding
    ip6 = "fd00:45::182"
    origin, peer = (tgen.gears[name] for name in ("leaf1", "leaf2"))
    first, last = (ip4, ip6) if first_family == 4 else (ip6, ip4)

    def _withdraw(ip):
        family = "-6 " if ":" in ip else ""
        origin.cmd_raises("ip %sneigh del %s dev vlan%d" % (family, ip, HOST_VID))

    def _withdrawn(ip):
        for leaf in (origin, peer):
            if _pure_l3_rt2_path(leaf, 65011, ip=ip, mac=mac):
                return "%s still has the RT-2 for %s" % (leaf.name, ip)
        if _transition_neigh(peer, L3VNI, ip).get("type") or _neigh_synced(peer, ip):
            return "peer still has the synced neighbor for %s" % ip
        return None

    try:
        for ip in (ip4, ip6):
            _learn_transition_binding(origin, ip, mac)
            _expect_transition(
                partial(_check_transition_binding, origin, peer, ip, mac, pure_l3=True),
                "sync %s over the shared MAC" % ip,
            )

        _withdraw(first)
        _expect_transition(partial(_withdrawn, first), "withdraw %s" % first)
        _settle()
        result = _check_transition_binding(origin, peer, last, mac, pure_l3=True)
        assert result is None, "withdrawing %s removed the surviving binding: %s" % (
            first,
            result,
        )

        _withdraw(last)
        _expect_transition(partial(_withdrawn, last), "withdraw %s" % last)
        _assert_settled(
            lambda: _mac_static_pinned(peer, mac, HOST_VID),
            "shared MAC still pinned after both RT-2s were withdrawn",
        )
    finally:
        for leaf in (origin, peer):
            leaf.run("ip -6 neigh del %s dev vlan%d 2>/dev/null" % (ip6, HOST_VID))


def test_pure_l3_ipv6_link_local_not_synced():
    """
    An IPv6 link-local address is only unique per link, so the same fe80::
    address can sit on several no-L2VNI VLANs of the VRF. Like L2VNI, which
    adds no L3 attributes to link-local MAC/IP routes, pure-L3 sync skips it:
    a leaf that learns host1's link-local neighbor originates no pure-L3 RT-2
    for it, and the ES peer installs no synced neighbor.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaves = {"leaf1": 65011, "leaf2": 65012}
    host1 = tgen.gears["host1"]
    out = host1.run("ip -6 -o addr show dev bond0 scope link")
    m = re.search(r"inet6 (fe80::[0-9a-f:]+)/", out)
    assert m, "host1 has no IPv6 link-local address: %s" % out
    ll = m.group(1)

    def _ll_neighs(extern):
        found = []
        for name in leaves:
            out = tgen.gears[name].run("ip -6 neigh show dev vlan%d" % HOST_VID)
            for line in out.splitlines():
                if line.startswith(ll + " ") and ("extern_learn" in line) == extern:
                    found.append(name)
        return found

    def _learned():
        host1.run("ping -6 -c 1 -W 1 -I bond0 ff02::1")
        return None if _ll_neighs(False) else "no leaf learned host1 %s" % ll

    _, result = topotest.run_and_expect(
        _learned, None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result

    def _synced():
        host1.run("ping -6 -c 1 -W 1 -I bond0 ff02::1")
        for name in leaves:
            for asn in leaves.values():
                if _pure_l3_rt2_path(tgen.gears[name], asn, ip=ll) is not None:
                    return True
        return bool(_ll_neighs(True))

    _assert_settled(
        _synced, "host1 link-local %s was synced as a pure-L3 neighbor" % ll
    )


def test_pure_l3_fdb_sync_mac_delete_reconciles():
    """
    Out-of-band delete of the local-ES sync-MAC pin reconciles. The pin leaf2
    programs for a synced host (a static `master` FDB entry on the ES bond) is
    zebra-owned derived state: if zebra observes the delete it re-pins right
    away (DB still owns the synced neighbor), and any RX-side sync event
    (l3vni-neigh token reimport) re-resolves the ESI and restores it too.
    Either way the synced extern_learn neighbor is never disturbed and the pin
    ends up back in place. Deterministic kernel-state assertions; no aging waits.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2, leaf3 = tgen.gears["leaf2"], tgen.gears["leaf3"]
    mac, ip = "00:00:5e:00:53:ee", "45.0.0.222"

    def _synced_and_pinned():
        if not _neigh_synced(leaf2, ip):
            return f"{ip} is not synced on leaf2"
        if not _mac_static_pinned(leaf2, mac, HOST_VID):
            return f"{mac} is not pinned on leaf2"
        return None

    def _expect():
        _, result = topotest.run_and_expect(
            _synced_and_pinned, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    with _raw_evpn_peer(leaf2, leaf3, mac, ip) as send:
        send(f"announce 0 {L3VNI}")
        _expect()

        # Delete the pin, then drive an RX-side event so the test covers replay
        # even when the kernel does not report this delete back to Zebra.
        leaf2.cmd_raises(f"bridge fdb del {mac} dev hostbond1 master vlan {HOST_VID}")
        assert _neigh_synced(leaf2, ip), "synced neighbor lost after FDB pin delete"
        leaf2.vtysh_cmd(
            "configure terminal\nrouter bgp 65012\n"
            " address-family l2vpn evpn\n  advertise-all-vni\n"
        )
        leaf2.vtysh_cmd(
            "configure terminal\nrouter bgp 65012\n"
            " address-family l2vpn evpn\n  advertise-all-vni l3vni-neigh\n"
        )
        _expect()
