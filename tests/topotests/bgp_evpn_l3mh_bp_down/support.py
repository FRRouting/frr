# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

"""Shared fixtures and helpers for the L3MH port-event tests."""

import pytest

from bgp_evpn_l3mh import l3mh_topology as l3mh
from lib import evpn_packets, linux


VID = l3mh.HOST_VID
PORT = "hostbond1"
PROTECTION = "evpn mh bridge-port-protection"
HOLD_SECONDS = 600


def start_topology(module, *, daemons=None):
    l3mh.start_l3mh_topology(extra_es_peer=True, name=module.__name__, daemons=daemons)


def stop_topology():
    l3mh.get_topogen().stop_topology()


def kernel_binding_mismatch(leaf, entry, state, *, extern_learn=None, pinned=None):
    ip, mac, vid = entry
    svi = f"vlan{vid}"
    output = linux.neighbor_show(leaf, ip, svi).strip()
    words = output.split()
    if state:
        has_mac = state not in ("FAILED", "INCOMPLETE") or "lladdr" in words
        if state not in words or (has_mac and mac not in words):
            return f"{leaf.name} {ip} on {svi}: expected {mac} {state}, got {output!r}"
    elif words:
        return f"{leaf.name} {ip} on {svi}: expected no neighbor, got {output!r}"
    if extern_learn is not None and ("extern_learn" in words) != extern_learn:
        return f"{leaf.name} {ip}: expected extern_learn={extern_learn}, got {output!r}"
    if pinned is not None and l3mh._mac_static_pinned(leaf, mac, vid) != pinned:
        return f"{leaf.name} {mac} on VLAN {vid}: expected static FDB pin={pinned}"
    return None


def expect_kernel_binding(leaf, entry, state, *, extern_learn=None, pinned=None):
    l3mh._expect_transition(
        lambda: kernel_binding_mismatch(
            leaf, entry, state, extern_learn=extern_learn, pinned=pinned
        ),
        f"{leaf.name} binding {entry[0]} reaches {state or 'absent'}",
    )


class PortEvents:
    def __init__(self, leaves, family):
        self.leaves = leaves
        self.family = family
        self.owner, self.peer, self.other = leaves
        self.bindings = set()

    def binding(self, number, mac=None, vid=VID, *, family=None):
        family = family or self.family
        ip = f"fd00:45::{number}" if family == "ipv6" else f"45.0.0.{number}"
        entry = (ip, mac or f"02:00:00:00:01:{number:02x}", vid)
        self.bindings.add(entry)
        return entry

    def arp(self, leaf, entry, state="reachable"):
        ip, mac, vid = entry
        linux.neighbor_replace(leaf, ip, f"vlan{vid}", state, mac=mac)

    def delete_arp(self, leaf, entry):
        ip, _, vid = entry
        linux.neighbor_delete(leaf, ip, f"vlan{vid}")

    def fdb(self, leaf, entry, op="replace"):
        _, mac, vid = entry
        flags = ("dynamic",) if op == "replace" else ()
        linux.bridge_fdb(leaf, op, PORT, mac, vid, flags=flags)

    def learn(self, leaf, entry):
        self.fdb(leaf, entry)
        self.arp(leaf, entry)

    def flap(self, state):
        linux.link_state(self.owner, PORT, state)
        self.settle()

    def settle(self):
        l3mh._settle(self.leaves)

    def route(self, source, entry, receiver=None):
        ip, mac, vid = entry
        return l3mh._pure_l3_rt2_path(
            receiver or self.other, 65010 + int(source.name[-1]), ip, vid, mac
        )

    def status(self, entry, state=None, leaf=None):
        leaf = leaf or self.owner
        mismatch = kernel_binding_mismatch(leaf, entry, state)
        assert mismatch is None, mismatch
        return self._zebra_binding(leaf, entry[0])

    def expect_status(self, entry, state=None, *, pinned=None):
        expect_kernel_binding(self.owner, entry, state, pinned=pinned)
        return self._zebra_binding(self.owner, entry[0])

    def _zebra_binding(self, leaf, ip):
        return leaf.vtysh_cmd(
            f"show evpn arp-cache vni {l3mh.L3VNI} ip {ip} json", isjson=True
        )

    def pinned(self, entry):
        return l3mh._mac_static_pinned(self.owner, entry[1], entry[2])


@pytest.fixture
def events(request):
    tgen = l3mh.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    case = PortEvents(
        tuple(tgen.gears[name] for name in ("leaf1", "leaf2", "leaf4")),
        getattr(request, "param", "ipv4"),
    )
    owner = case.owner
    timers = [f"net.ipv4.neigh.vlan{vid}.retrans_time_ms" for vid in (VID, VID + 1)]
    if case.family == "ipv6":
        timers.append(f"net.ipv6.neigh.vlan{VID}.retrans_time_ms")
    original = {}
    try:
        for leaf in case.leaves:
            for timer in timers:
                value = linux.sysctl_get(leaf, timer)
                original[leaf.name, timer] = value
                linux.sysctl_set(leaf, timer, "60000")
        owner.vtysh_cmd(
            f"configure terminal\nevpn mh l3-neigh-down-peering-time {HOLD_SECONDS}\n"
            f"interface {PORT}\n {PROTECTION}",
            raises=True,
        )
        yield case
    finally:
        linux.link_state(owner, PORT, "up")
        owner.vtysh_cmd(
            f"configure terminal\nno evpn mh l3-neigh-down-peering-time\ninterface {PORT}\n"
            f" no {PROTECTION}",
            raises=True,
        )
        for leaf in case.leaves:
            for ip, mac, vid in case.bindings:
                linux.neighbor_delete(leaf, ip, f"vlan{vid}", check=False)
                linux.bridge_fdb(leaf, "del", PORT, mac, vid, check=False)
            for timer in timers:
                if (leaf.name, timer) in original:
                    linux.sysctl_set(leaf, timer, original[leaf.name, timer])


def send_arp(leaf, entry, member, mac=None, request=False):
    host = l3mh.get_topogen().gears["host1"]
    evpn_packets.send_arp(
        host,
        member,
        entry[0],
        mac or entry[1],
        "ff:ff:ff:ff:ff:ff" if request else l3mh._bridge_mac(l3mh.LEAF_LO[leaf.name]),
        l3mh.ANYCAST_GW,
        request=request,
    )


def es_rd(leaf):
    es = leaf.vtysh_cmd(f"show bgp l2vpn evpn es {l3mh.ES1_ID} json", isjson=True)
    return es["rd"]


def per_es_route_targets(routes, rd):
    return rt1_route_targets(routes, rd, 4294967295)


def rt1_route_targets(routes, rd, etag):
    prefix = f"[{etag}]:[{l3mh.ES1_ID}]"
    return {
        frozenset(
            token
            for token in path.get("extendedCommunity", {}).get("string", "").split()
            if token.startswith("RT:")
        )
        for key, route in routes.get(rd, {}).items()
        if prefix in key
        for paths in route["paths"]
        for path in (paths if isinstance(paths, list) else [paths])
        if path.get("valid")
    }
