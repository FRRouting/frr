# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

"""L3MH topology convergence, configuration, origination and receive."""

import json

from functools import partial
from lib import topotest
from lib.topogen import get_topogen

from .l3mh_topology import (
    _assert_settled,
    _host_bond_mac,
    _mac_static_pinned,
    _ping,
    _pure_l3_mh_pair_ok,
    _pure_l3_rt2_path,
    _synced_neigh_on_vlan_only,
    ANYCAST_GW,
    ANYCAST_GW2,
    check_evpn_bgp,
    check_local_es,
    check_local_es_zebra,
    check_underlay_bgp,
    ES1_ID,
    HOST3_IP,
    HOST_IP,
    HOST_VID,
    HOST_VID2,
    HOST_VID3,
    L3VNI,
    VRF,
    WAIT_COUNT,
    WAIT_STEP,
)

import pytest

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def test_underlay_bgp_established():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    checks = {
        "leaf1": ["192.168.1.1", "192.168.4.1"],
        "leaf2": ["192.168.2.1", "192.168.5.1"],
        "leaf3": ["192.168.3.1", "192.168.6.1"],
    }
    for rname, neighbors in checks.items():
        dut = tgen.gears[rname]
        test_fn = partial(check_underlay_bgp, dut, neighbors)
        _, result = topotest.run_and_expect(
            test_fn, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result


def test_evpn_sessions_established():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    checks = {
        "leaf1": ["192.168.1.1", "192.168.4.1"],
        "leaf2": ["192.168.2.1", "192.168.5.1"],
        "leaf3": ["192.168.3.1", "192.168.6.1"],
    }
    for rname, neighbors in checks.items():
        dut = tgen.gears[rname]
        test_fn = partial(check_evpn_bgp, dut, neighbors)
        _, result = topotest.run_and_expect(
            test_fn, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result


def test_evpn_mh_local_es():
    """leaf1 and leaf2 recognise the shared ESI as a local Ethernet Segment.

    Checked at the zebra level (show evpn es), which reflects the bond/ESI
    substrate independent of any L2VNI.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ("leaf1", "leaf2"):
        dut = tgen.gears[rname]
        test_fn = partial(check_local_es_zebra, dut, ES1_ID)
        _, result = topotest.run_and_expect(
            test_fn, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result


def test_advertise_l3vni_neigh_cli():
    """The advertise-all-vni l3vni-neigh token is accepted, persists, and
    reaches zebra.

    Pure CLI + ZAPI plumbing; no dataplane behavior yet. We verify the bgpd
    running-config, that the flag propagated to zebra's per-VRF state inside
    ZEBRA_ADVERTISE_ALL_VNI (show evpn -> advertiseL3vniNeigh), and that the
    bgpd per-L3VNI view (show bgp l2vpn evpn vni <vni>) reflects the token.
    Re-entering advertise-all-vni without the token must clear the flag in
    both daemons while keeping EVPN enabled.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]

    def _set_token(enable):
        leaf1.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65011\n"
            " address-family l2vpn evpn\n"
            "  advertise-all-vni%s\n" % (" l3vni-neigh" if enable else "")
        )

    # The flag must reach zebra over ZAPI (bgpd -> zebra) and land in zvrf.
    def _zebra_flag_is(dut, want):
        out = dut.vtysh_cmd("show evpn json")
        try:
            js = json.loads(out)
        except Exception as exc:  # pragma: no cover - defensive
            return "cannot parse 'show evpn json': %s" % exc
        # 'show evpn json' is empty when EVPN itself is disabled.
        if "advertiseL3vniNeigh" not in js:
            return "zebra EVPN not enabled: %s" % js
        if js.get("advertiseL3vniNeigh") == want:
            return None
        return "zebra advertiseL3vniNeigh=%s (expected %s)" % (
            js.get("advertiseL3vniNeigh"),
            want,
        )

    # The bgpd per-L3VNI view must reflect the token as well.
    def _bgp_vni_flag_is(dut, want):
        out = dut.vtysh_cmd("show bgp l2vpn evpn vni %d json" % L3VNI)
        try:
            js = json.loads(out)
        except Exception as exc:  # pragma: no cover - defensive
            return "cannot parse 'show bgp l2vpn evpn vni' json: %s" % exc
        state = js.get("advertiseL3vniNeigh")
        if state == want:
            return None
        return "bgp vni %d advertiseL3vniNeigh=%s (expected %s)" % (
            L3VNI,
            state,
            want,
        )

    def _expect(fn, *args):
        _, result = topotest.run_and_expect(
            partial(fn, *args), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    try:
        _set_token(True)
        running = leaf1.vtysh_cmd("show running-config")
        assert (
            "advertise-all-vni l3vni-neigh" in running
        ), "advertise-all-vni l3vni-neigh not present in running-config"
        _expect(_zebra_flag_is, leaf1, "Yes")
        _expect(_bgp_vni_flag_is, leaf1, "Yes")

        # Token off: EVPN stays on, L3MH neighbor sync goes off in both daemons.
        _set_token(False)
        running = leaf1.vtysh_cmd("show running-config")
        assert (
            "advertise-all-vni l3vni-neigh" not in running
            and "advertise-all-vni" in running
        ), "expected plain advertise-all-vni in running-config"
        _expect(_zebra_flag_is, leaf1, "No")
        _expect(_bgp_vni_flag_is, leaf1, "No")

        # 'no advertise-all-vni l3vni-neigh' also drops only the token.
        _set_token(True)
        _expect(_zebra_flag_is, leaf1, "Yes")
        leaf1.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65011\n"
            " address-family l2vpn evpn\n"
            "  no advertise-all-vni l3vni-neigh\n"
        )
        running = leaf1.vtysh_cmd("show running-config")
        assert (
            "advertise-all-vni l3vni-neigh" not in running
            and "advertise-all-vni" in running
        ), "'no advertise-all-vni l3vni-neigh' must keep advertise-all-vni"
        _expect(_zebra_flag_is, leaf1, "No")
        _expect(_bgp_vni_flag_is, leaf1, "No")
    finally:
        _set_token(True)

    _expect(_zebra_flag_is, leaf1, "Yes")


def test_l3vni_neigh_debug_cli():
    """The l3vni-neigh debug selectors are accepted in bgpd and zebra.

    Both daemons expose the sync-neighbor tracing under the existing EVPN-MH
    debug tree: 'debug bgp evpn mh l3vni-neigh' and 'debug zebra evpn mh
    l3vni-neigh'. Enabling them from config mode must persist to running-config
    and be reflected in 'show debugging'.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]

    leaf1.vtysh_cmd(
        "configure terminal\n"
        "debug bgp evpn mh l3vni-neigh\n"
        "debug zebra evpn mh l3vni-neigh\n"
    )

    try:
        running = leaf1.vtysh_cmd("show running-config")
        assert (
            "debug bgp evpn mh l3vni-neigh" in running
        ), "bgp l3vni-neigh debug not persisted to running-config"
        assert (
            "debug zebra evpn mh l3vni-neigh" in running
        ), "zebra l3vni-neigh debug not persisted to running-config"

        dbg = leaf1.vtysh_cmd("show debugging")
        assert (
            "BGP EVPN-MH l3vni-neigh debugging is on" in dbg
        ), "bgp l3vni-neigh debug not shown in 'show debugging'"
        assert (
            "Zebra EVPN-MH l3vni-neigh debugging is on" in dbg
        ), "zebra l3vni-neigh debug not shown in 'show debugging'"
    finally:
        # Turn it back off so the debug state does not leak into later tests.
        leaf1.vtysh_cmd(
            "configure terminal\n"
            "no debug bgp evpn mh l3vni-neigh\n"
            "no debug zebra evpn mh l3vni-neigh\n"
        )


def test_evpn_mh_local_es_in_bgp():
    """The local ES reaches bgpd (BGP_EVPNES_LOCAL) so RX ESI-match can work.

    With no L2VNI, zebra has no L2VNI base EVPN to derive the ES originator IP.
    The feature sources the base EVPN / originator IP from the L3VNI (gated on
    advertise-all-vni l3vni-neigh), so the local ES is advertised to bgpd.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ("leaf1", "leaf2"):
        dut = tgen.gears[rname]
        test_fn = partial(check_local_es, dut, ES1_ID)
        _, result = topotest.run_and_expect(
            test_fn, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result


def test_pure_l3_rt2_origination():
    """
    With the knob on and no L2VNI, a local ARP entry for host1 is originated as
    a pure-L3 RT-2 in the global EVPN table under the VRF's RD, carrying the
    L3VNI route-target, ETAG = the access VLAN id, and label[0]=0 (Explicit
    NULL) / label[1]=L3VNI -- rendered "0/<L3VNI>" in the "vni" field.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf_asn = {"leaf1": 65011, "leaf2": 65012}
    for rname, asn in leaf_asn.items():
        tgen.gears[rname].vtysh_cmd(
            "configure terminal\n"
            "router bgp %d\n"
            " address-family l2vpn evpn\n"
            "  advertise-all-vni l3vni-neigh\n" % asn
        )

    # Trigger local ARP learning for host1 on the leaf SVIs.
    _ping(tgen.gears["host1"], ANYCAST_GW)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    host1_mac = _host_bond_mac(tgen.gears["host1"])
    _, result = topotest.run_and_expect(
        lambda: _pure_l3_mh_pair_ok(leaf1, leaf2, host1_mac),
        None,
        count=WAIT_COUNT,
        wait=WAIT_STEP,
    )
    assert result is None, result


def test_pure_l3_rt2_withdrawn_on_es_removal():
    """
    Removing the local ES from host1's access port withdraws its pure-L3 RT-2:
    the route needs a non-zero ESI and must NOT fall back to any other BD
    member's ES. Restoring the ES originates it again with the ESI. Exercises
    the per-port re-advertise on ES local-info clear/set and the MAC/ES cache
    membership check.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    _ping(tgen.gears["host1"], ANYCAST_GW)

    def _esi_is(want):
        path = _pure_l3_rt2_path(leaf1, 65011)
        if want is None:
            return None if path is None else "RT-2 still advertised: %s" % path
        if path is None:
            return "pure-L3 RT-2 missing"
        if path.get("esi") != want:
            return "esi is %s, want %s" % (path.get("esi"), want)
        return None

    # Baseline: the ESI is present.
    _, result = topotest.run_and_expect(
        partial(_esi_is, ES1_ID), None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result

    # Remove the local ES from the access port.
    leaf1.vtysh_cmd(
        "configure terminal\n"
        "interface hostbond1\n"
        " no evpn mh es-id 1\n"
        " no evpn mh es-sys-mac 44:38:39:ff:ff:01\n"
    )
    try:
        # No ES on the port: the RT-2 is withdrawn.
        _, result = topotest.run_and_expect(
            partial(_esi_is, None), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result
    finally:
        # Restore the ES for subsequent tests.
        leaf1.vtysh_cmd(
            "configure terminal\n"
            "interface hostbond1\n"
            " evpn mh es-id 1\n"
            " evpn mh es-sys-mac 44:38:39:ff:ff:01\n"
        )

    # The ESI returns once the local ES is back.
    _, result = topotest.run_and_expect(
        partial(_esi_is, ES1_ID), None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result


def test_pure_l3_knob_toggle_cleans_and_replays_local_and_remote():
    """
    Bidirectional l3vni-neigh lifecycle: toggling the token must clean
    up and replay the TX (origination) and RX (install) sides together.

      * leaf1 (TX) off -> withdraws its local pure-L3 RT-2, and the peer (leaf2)
        removes the synced neighbor + static sync-MAC pin.
      * leaf1 (TX) on  -> re-originates from zebra's existing in-memory L3
        neighbor DB (no new ARP), and leaf2 reinstalls neighbor + pin.
      * leaf2 (RX) off -> flushes only leaf2's RX-installed neighbor + pin;
        leaf1's local RT-2 stays advertised (the RX gate is local to the peer).
      * leaf2 (RX) on  -> reimports the still-present RT-2 from the BGP RIB and
        reinstalls neighbor + pin.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]
    _ping(tgen.gears["host1"], ANYCAST_GW)

    # host1's real (bond) MAC -- stable regardless of sync state, so the pin
    # check is robust even after the neighbor is withdrawn.
    host1_mac = tgen.gears["host1"].run("cat /sys/class/net/bond0/address").strip()

    def _knob(leaf, asn, enable):
        leaf.vtysh_cmd(
            "configure terminal\n"
            "router bgp %d\n"
            " address-family l2vpn evpn\n"
            "  advertise-all-vni%s\n" % (asn, " l3vni-neigh" if enable else "")
        )

    def _leaf1_rt2(present):
        path = _pure_l3_rt2_path(leaf1, 65011)
        if present and path is None:
            return "leaf1 pure-L3 RT-2 missing"
        if not present and path is not None:
            return "leaf1 pure-L3 RT-2 still present"
        return None

    def _leaf2_synced(present):
        out = leaf2.run("ip neigh show dev vlan%d" % HOST_VID)
        has_neigh = HOST_IP["host1"] in out and "extern_learn" in out
        has_pin = _mac_static_pinned(leaf2, host1_mac, HOST_VID)
        if present:
            if not has_neigh:
                return "leaf2 synced neighbor missing: %s" % out
            if not has_pin:
                return "leaf2 sync-MAC pin missing"
        else:
            if has_neigh:
                return "leaf2 synced neighbor still present: %s" % out
            if has_pin:
                return "leaf2 sync-MAC pin still present"
        return None

    def _expect(fn, *args):
        _, result = topotest.run_and_expect(
            partial(fn, *args), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    try:
        # 1) Baseline: leaf1 originates; leaf2 has the synced neighbor + pin.
        _expect(_leaf1_rt2, True)
        _expect(_leaf2_synced, True)

        # 2) leaf1 TX off -> RT-2 withdrawn -> leaf2 cleans up neighbor + pin.
        _knob(leaf1, 65011, False)
        _expect(_leaf1_rt2, False)
        _expect(_leaf2_synced, False)

        # 3) leaf1 TX on -> re-originates from existing zebra state (no new ARP);
        #    leaf2 reinstalls neighbor + pin.
        _knob(leaf1, 65011, True)
        _expect(_leaf1_rt2, True)
        _expect(_leaf2_synced, True)

        # 4) leaf2 RX off while leaf1 still advertises -> leaf2 flushes its
        #    install; leaf1's RT-2 stays (RX gate is local to the receiver).
        _knob(leaf2, 65012, False)
        _expect(_leaf2_synced, False)
        _expect(_leaf1_rt2, True)

        # 5) leaf2 RX on -> reimports the stored RT-2 and reinstalls.
        _knob(leaf2, 65012, True)
        _expect(_leaf2_synced, True)
    finally:
        # Ensure both knobs are back on for later tests.
        _knob(leaf1, 65011, True)
        _knob(leaf2, 65012, True)


def test_pure_l3_sync_neighbor_install():
    """
    The multihoming peer (leaf2) installs host1's ARP entry as a sync neighbor
    (NTF_EXT_LEARNED) learned from the ESI-matched pure-L3 RT-2. Because the ESI
    is local and the BD has no L2VNI, leaf2 also pins host1's MAC to the local
    ES bond (hostbond1) in the bridge FDB so routed delivery reaches the exact
    port instead of flooding the VLAN.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _ping(tgen.gears["host1"], ANYCAST_GW)

    dut = tgen.gears["leaf2"]

    def _has_sync_neigh(dut):
        out = dut.run("ip neigh show dev vlan%d" % HOST_VID)
        if HOST_IP["host1"] in out and "extern_learn" in out:
            return None
        return "no extern_learn neighbor for %s: %s" % (HOST_IP["host1"], out)

    test_fn = partial(_has_sync_neigh, dut)
    _, result = topotest.run_and_expect(test_fn, None, count=WAIT_COUNT, wait=WAIT_STEP)
    assert result is None, result

    # The neighbor's lladdr is host1's MAC; it must also be pinned to the local
    # ES bond (hostbond1) in the bridge FDB (the local-ES sync-MAC).
    neigh = dut.run("ip neigh show dev vlan%d" % HOST_VID)
    host1_mac = None
    for line in neigh.splitlines():
        if HOST_IP["host1"] in line and "lladdr" in line:
            host1_mac = line.split("lladdr")[1].split()[0]
            break
    assert host1_mac is not None, "could not find host1 MAC in: %s" % neigh

    def _has_sync_mac(dut):
        if _mac_static_pinned(dut, host1_mac, HOST_VID):
            return None
        return "host1 MAC %s not pinned (static) to hostbond1" % host1_mac

    _, result = topotest.run_and_expect(
        partial(_has_sync_mac, dut), None, count=WAIT_COUNT, wait=WAIT_STEP
    )
    assert result is None, result


@pytest.mark.parametrize("proxy_arp", [1, 0], ids=["proxy_arp_on", "proxy_arp_off"])
def test_pure_l3_sync_neigh_independent_of_proxy_arp(proxy_arp):
    """
    The synced-neighbor install is orthogonal to the SVI's ARP responder mode.
    With proxy_arp=1 the peer SVI answers ARP for the host subnet with its own
    MAC; with proxy_arp=0 it answers nothing and only routes toward the host.
    The responder mode is set first, then leaf2's RX knob is bounced so the sync
    neighbor is (re)installed under that mode -- proving install-time, not just
    survival, independence. leaf2 must install host1's sync neighbor
    (NTF_EXT_LEARNED) and pin its MAC to the local ES bond either way.
    Kernel-state assertions only.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _ping(tgen.gears["host1"], ANYCAST_GW)

    dut = tgen.gears["leaf2"]
    svi = "vlan%d" % HOST_VID

    try:
        # Set the responder mode BEFORE the sync neighbor is (re)installed.
        dut.run("sysctl -w net.ipv4.conf.%s.proxy_arp=%d" % (svi, proxy_arp))
        got = dut.run("sysctl -n net.ipv4.conf.%s.proxy_arp" % svi).strip()
        assert got == str(proxy_arp), "proxy_arp not %d on %s: %s" % (
            proxy_arp,
            svi,
            got,
        )

        # Bounce leaf2's RX knob so the sync neighbor is flushed and reinstalled
        # under the responder mode set above (deterministic control-plane replay).
        dut.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65012\n"
            " address-family l2vpn evpn\n"
            "  advertise-all-vni\n"
        )
        dut.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65012\n"
            " address-family l2vpn evpn\n"
            "  advertise-all-vni l3vni-neigh\n"
        )

        def _has_sync_neigh(dut):
            out = dut.run("ip neigh show dev %s" % svi)
            if HOST_IP["host1"] in out and "extern_learn" in out:
                return None
            return "no extern_learn neighbor for %s: %s" % (HOST_IP["host1"], out)

        _, result = topotest.run_and_expect(
            partial(_has_sync_neigh, dut), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

        host1_mac = None
        for line in dut.run("ip neigh show dev %s" % svi).splitlines():
            if HOST_IP["host1"] in line and "lladdr" in line:
                host1_mac = line.split("lladdr")[1].split()[0]
                break
        assert host1_mac is not None, "could not find host1 MAC on %s" % svi

        def _has_sync_mac(dut):
            if _mac_static_pinned(dut, host1_mac, HOST_VID):
                return None
            return "host1 MAC %s not pinned (static) to hostbond1" % host1_mac

        _, result = topotest.run_and_expect(
            partial(_has_sync_mac, dut), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result
    finally:
        # Restore the base-config responder mode for later tests.
        dut.run("sysctl -w net.ipv4.conf.%s.proxy_arp=1" % svi)


def test_pure_l3_sync_multiple_bds_same_vrf():
    """
    Three no-L2VNI BDs (VLANs 100/101/102) share one VRF/L3VNI on the MH pair.
    host1 (VLAN100) and host3 (VLAN101) are learned locally and synced to the
    peer; VLAN102 carries no host. leaf1 originates a distinct pure-L3 RT-2 per
    BD (ETAG 100 vs 101), and the peer installs each synced neighbor on ITS OWN
    SVI only. The key guard is per-ETAG isolation: a VRF-wide replay that
    programmed neighbors without ETAG filtering would leak host1 onto vlan101/
    vlan102 (and host3 onto vlan100/vlan102) -- asserted absent here.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    all_vids = [HOST_VID, HOST_VID2, HOST_VID3]

    # Learn both hosts: host1 on VLAN100, host3 on host1's tagged VLAN101 subif.
    _ping(tgen.gears["host1"], ANYCAST_GW)
    tgen.gears["host1"].run("ping -c 2 -W 1 -I %s %s" % (HOST3_IP, ANYCAST_GW2))

    leaf1 = tgen.gears["leaf1"]
    leaf2 = tgen.gears["leaf2"]

    # leaf1 originates a distinct pure-L3 RT-2 per BD (different ETAG).
    def _rt2(ip, etag):
        return partial(
            lambda dut, i, e: (
                None
                if _pure_l3_rt2_path(dut, 65011, ip=i, eth_tag=e) is not None
                else "no pure-L3 RT-2 for %s ETAG %d" % (i, e)
            ),
            leaf1,
            ip,
            etag,
        )

    for ip, etag in ((HOST_IP["host1"], HOST_VID), (HOST3_IP, HOST_VID2)):
        _, result = topotest.run_and_expect(
            _rt2(ip, etag), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    # leaf2 installs each synced neighbor on exactly its own SVI, nowhere else.
    for ip, want_vid in ((HOST_IP["host1"], HOST_VID), (HOST3_IP, HOST_VID2)):
        _, result = topotest.run_and_expect(
            partial(_synced_neigh_on_vlan_only, leaf2, ip, want_vid, all_vids),
            None,
            count=WAIT_COUNT,
            wait=WAIT_STEP,
        )
        assert result is None, result

    # The sync-MAC/FDB pin exists for each synced host's MAC (both on hostbond1).
    for ip, vid in ((HOST_IP["host1"], HOST_VID), (HOST3_IP, HOST_VID2)):
        mac = None
        for line in leaf2.run("ip neigh show dev vlan%d" % vid).splitlines():
            if ip in line and "lladdr" in line:
                mac = line.split("lladdr")[1].split()[0]
                break
        assert mac is not None, "no MAC for %s on vlan%d" % (ip, vid)

        def _pinned(dut, m, v):
            return (
                None
                if _mac_static_pinned(dut, m, v)
                else "MAC %s not pinned (static) on vlan%d" % (m, v)
            )

        _, result = topotest.run_and_expect(
            partial(_pinned, leaf2, mac, vid), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result


def test_pure_l3_etag_svi_in_other_vrf_not_installed():
    """
    The RT-2 ETAG is only the originator's VLAN number. If leaf2's SVI for that
    VLAN is in another VRF than the route's L3VNI (ES peers disagree on the
    VLAN->VRF mapping), the synced neighbor must not be installed on it. Once
    the SVI is back in the L3VNI's VRF, a re-import installs it again.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2 = tgen.gears["leaf2"]
    svi = "vlan%d" % HOST_VID2

    def _knob(enable):
        leaf2.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65012\n"
            " address-family l2vpn evpn\n"
            "  advertise-all-vni%s\n" % (" l3vni-neigh" if enable else "")
        )

    def _synced(ip, dev):
        for line in leaf2.run("ip neigh show dev %s" % dev).splitlines():
            if line.split()[:1] == [ip] and "extern_learn" in line:
                return True
        return False

    def _expect(fn, msg):
        _, result = topotest.run_and_expect(
            lambda: None if fn() else msg, None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

    def _reimport():
        _knob(False)
        _knob(True)

    _ping(tgen.gears["host1"], ANYCAST_GW)
    tgen.gears["host1"].run("ping -c 2 -W 1 -I %s %s" % (HOST3_IP, ANYCAST_GW2))
    _expect(
        lambda: _synced(HOST_IP["host1"], "vlan%d" % HOST_VID),
        "host1 not synced on leaf2 at baseline",
    )
    _expect(lambda: _synced(HOST3_IP, svi), "host3 not synced on leaf2 at baseline")

    leaf2.run("ip link add vrf2 type vrf table 1002")
    leaf2.run("ip link set dev vrf2 up")
    try:
        leaf2.run("ip link set dev %s master vrf2" % svi)
        # A re-import sends zebra a fresh ADD for host3 (ETAG 101, L3VNI 4000).
        _reimport()
        # host1's VLAN is consistent, so its re-install shows the ADDs were sent.
        _expect(
            lambda: _synced(HOST_IP["host1"], "vlan%d" % HOST_VID),
            "host1 not re-synced after the re-import",
        )
        _assert_settled(
            lambda: _synced(HOST3_IP, svi),
            lambda: "host3 installed on %s in vrf2: %s"
            % (svi, leaf2.run("ip neigh show dev %s" % svi)),
        )
    finally:
        leaf2.run("ip link set dev %s master %s" % (svi, VRF))
        leaf2.run("ip link del vrf2")
        _knob(True)

    _reimport()
    _expect(
        lambda: _synced(HOST3_IP, svi),
        "host3 not synced once %s is back in %s" % (svi, VRF),
    )


def test_l3_neigh_down_peering_time_cli():
    """The L3MH down-peering timer defaults to 60 seconds and is configurable."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf1 = tgen.gears["leaf1"]
    command = "evpn mh l3-neigh-down-peering-time"

    def _down_peering_time():
        status = json.loads(leaf1.vtysh_cmd("show evpn json"))
        value = status["l3NeighDownPeeringTime"]
        assert "l3NeighWaitTime" not in status
        return value

    running = leaf1.vtysh_cmd("show running-config")
    assert command not in running
    assert _down_peering_time() == 60

    leaf1.vtysh_cmd("configure terminal\n%s 45\n" % command)
    running = leaf1.vtysh_cmd("show running-config")
    assert "%s 45" % command in running
    assert _down_peering_time() == 45

    # The positive form requires a duration and the no form takes none.
    leaf1.vtysh_cmd(f"configure terminal\n{command}\nno {command} 30\n")
    assert _down_peering_time() == 45

    # Values outside the CLI range must not change the configured value.
    leaf1.vtysh_cmd("configure terminal\n%s 0\n%s 86401\n" % (command, command))
    assert _down_peering_time() == 45

    leaf1.vtysh_cmd("configure terminal\nno %s\n" % command)
    running = leaf1.vtysh_cmd("show running-config")
    assert command not in running
    assert _down_peering_time() == 60
