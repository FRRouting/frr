#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (C) 2026 Nexthop Systems
#

"""
A MAC learned from a remote VTEP and then configured locally as sticky (static)
is advertised with a MAC Mobility sequence number above 0. The route must still
carry the sticky flag (RFC 7432 section 7.7), and the remote VTEP must install
the MAC as sticky.

A VTEP must also install a remote sticky MAC in place of a local, non-sticky one
if the sequence number of the sticky MAC is lower. Once the sticky MAC is
withdrawn, the VTEP must be able to learn and advertise the MAC again.
"""

import json
import os
import re
import sys
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

VNI = 100
R1_VTEP = "10.0.0.1"
R2_VTEP = "10.0.0.2"
FRESH_MAC = "00:00:5e:00:53:01"
MOVED_MAC = "00:00:5e:00:53:02"
LOW_SEQ_MAC = "00:00:5e:00:53:03"
NEIGH_MAC = "00:00:5e:00:53:04"
RESTART_MAC = "00:00:5e:00:53:05"
MOVED_MAC_IP = "192.0.2.1"
R1_NEIGH_IP = "192.0.2.2"
R2_NEIGH_IP = "192.0.2.3"
RESTART_MAC_IP = "192.0.2.4"
LOW_SEQ_MAC_IP = "192.0.2.5"


def setup_module(mod):
    topodef = {"s1": ("r1", "r2")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    for rname, vtep in (("r1", R1_VTEP), ("r2", R2_VTEP)):
        router = tgen.gears[rname]
        router.cmd_raises(f"/bin/bash {CWD}/setup.sh {vtep}")
        router.load_frr_config(os.path.join(CWD, f"{rname}/frr.conf"))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _check_mac(router, mac, expected):
    cmd = f"show evpn mac vni {VNI} mac {mac} json"
    return topotest.router_json_cmp(router, cmd, {mac: expected})


def _wait_mac(router, mac, expected, what):
    test_func = functools.partial(_check_mac, router, mac, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, f"{router.name}: {what}: {result}"


def _wait_remote_vteps(tgen):
    # bgpd raises the connect retry time up to 120 seconds while the session is down.
    for rname, peer in (("r1", R2_VTEP), ("r2", R1_VTEP)):
        router = tgen.gears[rname]
        expected = {"numRemoteVteps": 1, "remoteVteps": [{"ip": peer}]}
        test_func = functools.partial(
            topotest.router_json_cmp, router, f"show evpn vni {VNI} json", expected
        )
        _, result = topotest.run_and_expect(test_func, None, count=130, wait=1)
        assert result is None, f"{rname}: VNI {VNI} has no remote VTEP {peer}: {result}"


def _add_neigh(router, ip, mac):
    router.cmd_raises(f"ip neigh replace {ip} lladdr {mac} dev br100 nud reachable")


def _wait_neigh(router, ip, mac, neigh_type, state="active"):
    cmd = f"show evpn arp-cache vni {VNI} ip {ip} json"
    expected = {"type": neigh_type, "mac": mac, "state": state}
    test_func = functools.partial(topotest.router_json_cmp, router, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert (
        result is None
    ), f"{router.name}: {ip} is not an {state} {neigh_type} neigh: {result}"


def _wait_remote_fdb(router, mac, vtep, present, sticky=False):
    """
    Wait until the kernel forwards mac to vtep only, with an entry in the bridge
    and one in the VXLAN device that are both sticky or both not, or until it has
    no entry for mac.
    """

    def _check():
        fdb = json.loads(router.cmd_raises("bridge -j fdb show"))
        rows = [row for row in fdb if row["mac"] == mac]
        if not present:
            return rows or None

        in_bridge = any(row.get("master") == "br100" for row in rows)
        dsts = {row["dst"] for row in rows if "dst" in row}
        # An entry left on the access port has another ifname.
        all_match = all(
            row["ifname"] == "vxlan100" and ("sticky" in row.get("flags", [])) == sticky
            for row in rows
        )
        return None if in_bridge and dsts == {vtep} and all_match else rows

    _, result = topotest.run_and_expect(_check, None, count=30, wait=1)
    assert result is None, f"{router.name}: unexpected FDB for {mac}: {result}"


def _set_session(router, command):
    router.vtysh_cmd(f"configure terminal\nrouter bgp 65000\n{command}")


def _bgp_paths(output):
    if not isinstance(output, dict):
        return
    if "paths" in output:
        for path in output["paths"]:
            yield from path if isinstance(path, list) else [path]
        return
    for value in output.values():
        yield from _bgp_paths(value)


def _bgp_mac_mm(router, mac, nexthop):
    """
    MAC Mobility values of the global table paths for mac from nexthop, as
    (seq, sticky) tuples.
    """
    output = router.vtysh_cmd(
        f"show bgp l2vpn evpn route rd all mac {mac} json", isjson=True
    )
    mm = []
    for p in _bgp_paths(output):
        if not any(nh.get("ip") == nexthop for nh in p.get("nexthops", [])):
            continue
        ecomm = p.get("extendedCommunity", {}).get("string", "")
        match = re.search(r"MM:(\d+)(, sticky MAC)?", ecomm)
        mm.append((int(match.group(1)), bool(match.group(2))) if match else None)
    return mm


def _wait_bgp_mac_mm(router, mac, nexthop, seq, what):
    test_func = functools.partial(_bgp_mac_mm, router, mac, nexthop)
    _, result = topotest.run_and_expect(test_func, [(seq, True)], count=30, wait=1)
    assert result == [(seq, True)], (
        f"{router.name}: {what}: MAC Mobility (seq, sticky) from {nexthop} is {result}, "
        f"want [({seq}, True)]"
    )


def test_evpn_converge():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _wait_remote_vteps(tgen)


def test_evpn_sticky_mac_seq0():
    """A sticky MAC that was never remote is advertised with sequence 0."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r1.cmd_raises(f"bridge fdb add {FRESH_MAC} dev acc100 master static sticky")
    _wait_mac(
        r1,
        FRESH_MAC,
        {"type": "local", "stickyMac": True, "localSequence": 0},
        "sticky MAC is not local",
    )

    _wait_bgp_mac_mm(r2, FRESH_MAC, R1_VTEP, 0, "sticky MAC with sequence 0")
    _wait_mac(
        r2,
        FRESH_MAC,
        {
            "type": "remote",
            "remoteVtep": R1_VTEP,
            "stickyMac": True,
            "remoteSequence": 0,
        },
        "sticky MAC with sequence 0 is not remote sticky",
    )


def test_evpn_sticky_mac_after_move():
    """
    A MAC learned from r2, then configured on r1 as sticky, is advertised by r1
    with sequence 1 and the sticky flag.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r2.cmd_raises(f"bridge fdb add {MOVED_MAC} dev acc100 master dynamic")
    _wait_mac(
        r1,
        MOVED_MAC,
        {"type": "remote", "remoteVtep": R2_VTEP, "remoteSequence": 0},
        "MAC from r2 is not remote",
    )

    r1.cmd_raises(f"bridge fdb replace {MOVED_MAC} dev acc100 master static sticky")
    _wait_mac(
        r1,
        MOVED_MAC,
        {"type": "local", "stickyMac": True, "localSequence": 1},
        "MAC moved from r2 is not local sticky with sequence 1",
    )

    _wait_bgp_mac_mm(r2, MOVED_MAC, R1_VTEP, 1, "sticky MAC with sequence 1")
    _wait_mac(
        r2,
        MOVED_MAC,
        {
            "type": "remote",
            "remoteVtep": R1_VTEP,
            "stickyMac": True,
            "remoteSequence": 1,
        },
        "sticky MAC with sequence 1 is not remote sticky",
    )


def _relearn(router, mac, neigh_ip=None, kept_as="auto"):
    """
    Learn mac locally once its remote route is gone. neigh_ip is a local neighbor,
    which keeps the MAC in zebra as kept_as.
    """
    _wait_remote_fdb(router, mac, R1_VTEP, False)
    if neigh_ip:
        _wait_mac(
            router,
            mac,
            {"type": kept_as, "stickyMac": None},
            f"stale sticky flag on {kept_as} MAC",
        )

    router.cmd_raises(f"bridge fdb replace {mac} dev acc100 master dynamic")
    _wait_mac(
        router, mac, {"type": "local", "stickyMac": None}, "MAC is not local again"
    )
    if neigh_ip:
        _wait_neigh(router, neigh_ip, mac, "local")


def _wait_relearned(r1, mac, neigh_ip=None):
    _wait_mac(
        r1,
        mac,
        {"type": "remote", "remoteVtep": R2_VTEP, "stickyMac": None},
        "relearned MAC from r2 is not installed",
    )
    _wait_remote_fdb(r1, mac, R2_VTEP, True)
    if neigh_ip:
        _wait_neigh(r1, neigh_ip, mac, "remote")


def _withdraw_and_relearn(r1, r2, mac, neigh_ip=None):
    r1.cmd_raises(f"bridge fdb del {mac} dev acc100 master")
    test_func = functools.partial(_bgp_mac_mm, r2, mac, R1_VTEP)
    _, result = topotest.run_and_expect(test_func, [], count=30, wait=1)
    assert result == [], f"r2: sticky MAC is not withdrawn: {result}"
    _relearn(r2, mac, neigh_ip)
    _wait_relearned(r1, mac, neigh_ip)


def test_evpn_sticky_mac_withdrawn_with_neighbor():
    """
    A neighbor on r2 keeps the MAC in zebra after r1 withdraws it. The MAC must
    not stay sticky, or r2 cannot learn it again.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _add_neigh(r2, MOVED_MAC_IP, MOVED_MAC)
    _wait_neigh(r2, MOVED_MAC_IP, MOVED_MAC, "local", "inactive")

    _withdraw_and_relearn(r1, r2, MOVED_MAC, MOVED_MAC_IP)


def test_evpn_sticky_mac_lower_seq():
    """
    A MAC moves from r1 to r2 (sequence 1) and is then configured on r1 as sticky
    while the BGP session is down, so r1 advertises it with sequence 0. bgpd on
    r2 prefers the sticky route, so zebra must install it too.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r1.cmd_raises(f"bridge fdb add {LOW_SEQ_MAC} dev acc100 master dynamic")
    _wait_mac(
        r2,
        LOW_SEQ_MAC,
        {"type": "remote", "remoteVtep": R1_VTEP, "remoteSequence": 0},
        "MAC from r1 is not remote",
    )
    _wait_remote_fdb(r2, LOW_SEQ_MAC, R1_VTEP, True)

    r2.cmd_raises(f"bridge fdb replace {LOW_SEQ_MAC} dev acc100 master dynamic")
    _wait_mac(
        r2,
        LOW_SEQ_MAC,
        {"type": "local", "localSequence": 1},
        "MAC moved from r1 is not local with sequence 1",
    )
    _wait_remote_fdb(r1, LOW_SEQ_MAC, R2_VTEP, True)

    _set_session(r2, "neighbor 192.168.1.1 shutdown")
    _wait_mac(r1, LOW_SEQ_MAC, None, "MAC from r2 is not removed")
    _wait_remote_fdb(r1, LOW_SEQ_MAC, R2_VTEP, False)
    r1.cmd_raises(f"bridge fdb add {LOW_SEQ_MAC} dev acc100 master static sticky")
    _wait_mac(
        r1,
        LOW_SEQ_MAC,
        {"type": "local", "stickyMac": True, "localSequence": 0},
        "MAC is not local sticky with sequence 0",
    )
    _set_session(r2, "no neighbor 192.168.1.1 shutdown")
    _wait_remote_vteps(tgen)

    _wait_bgp_mac_mm(r2, LOW_SEQ_MAC, R1_VTEP, 0, "sticky MAC with a lower sequence")

    def _best_remote():
        cmd = f"show bgp l2vpn evpn route vni {VNI} mac {LOW_SEQ_MAC} json"
        paths = _bgp_paths(r2.vtysh_cmd(cmd, isjson=True))
        return any(
            p.get("bestpath", {}).get("overall")
            and any(nh.get("ip") == R1_VTEP for nh in p.get("nexthops", []))
            for p in paths
        )

    _, result = topotest.run_and_expect(_best_remote, True, count=30, wait=1)
    assert result, "r2: bgpd did not select the path from r1 in the VNI"
    _wait_mac(
        r2,
        LOW_SEQ_MAC,
        {
            "type": "remote",
            "remoteVtep": R1_VTEP,
            "stickyMac": True,
            "remoteSequence": 0,
        },
        "sticky MAC with a lower sequence is not remote sticky",
    )
    _wait_remote_fdb(r2, LOW_SEQ_MAC, R1_VTEP, True, sticky=True)


def test_evpn_sticky_mac_lower_seq_withdrawn():
    """
    Once r1 withdraws the sticky MAC, r2 can learn and advertise it again, although
    a neighbor on r2 keeps the MAC in zebra.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _add_neigh(r2, LOW_SEQ_MAC_IP, LOW_SEQ_MAC)
    _wait_neigh(r2, LOW_SEQ_MAC_IP, LOW_SEQ_MAC, "local", "inactive")

    _withdraw_and_relearn(r1, r2, LOW_SEQ_MAC, LOW_SEQ_MAC_IP)


def test_evpn_sticky_mac_session_flap_with_neighbors():
    """
    The session goes down and comes back while r1 keeps its sticky MAC. In between,
    r2 learns the MAC, with sequence 1 as it had learned a neighbor for the remote
    MAC. Once the session is up, r2 must use the route from r1 again, although its
    sequence is still 0. After r1 withdraws it, r2 must be able to learn the MAC.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    remote_sticky = {
        "type": "remote",
        "remoteVtep": R1_VTEP,
        "stickyMac": True,
        "remoteSequence": 0,
    }

    _add_neigh(r1, R1_NEIGH_IP, NEIGH_MAC)
    r1.cmd_raises(f"bridge fdb add {NEIGH_MAC} dev acc100 master static sticky")
    _wait_mac(r2, NEIGH_MAC, remote_sticky, "MAC from r1 is not remote sticky")
    _wait_neigh(r2, R1_NEIGH_IP, NEIGH_MAC, "remote")
    _add_neigh(r2, R2_NEIGH_IP, NEIGH_MAC)
    _wait_neigh(r2, R2_NEIGH_IP, NEIGH_MAC, "local", "inactive")

    _set_session(r2, "neighbor 192.168.1.1 shutdown")
    _relearn(r2, NEIGH_MAC, R2_NEIGH_IP)
    _wait_mac(r2, NEIGH_MAC, {"localSequence": 1}, "MAC is not local with sequence 1")

    _set_session(r2, "no neighbor 192.168.1.1 shutdown")
    _wait_remote_vteps(tgen)
    _wait_mac(r2, NEIGH_MAC, remote_sticky, "MAC is not remote sticky again")
    _wait_remote_fdb(r2, NEIGH_MAC, R1_VTEP, True, sticky=True)
    _wait_neigh(r2, R2_NEIGH_IP, NEIGH_MAC, "local", "inactive")

    _withdraw_and_relearn(r1, r2, NEIGH_MAC, R2_NEIGH_IP)


def test_evpn_sticky_mac_bgpd_restart_with_neighbor():
    """
    bgpd on r2 stops while r2 has a neighbor for the sticky MAC from r1, and r1
    removes the MAC before bgpd is back. r2 must be able to learn the MAC.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    r1.cmd_raises(f"bridge fdb add {RESTART_MAC} dev acc100 master static sticky")
    _wait_mac(
        r2,
        RESTART_MAC,
        {"type": "remote", "remoteVtep": R1_VTEP, "stickyMac": True},
        "MAC from r1 is not remote sticky",
    )
    _add_neigh(r2, RESTART_MAC_IP, RESTART_MAC)
    _wait_neigh(r2, RESTART_MAC_IP, RESTART_MAC, "local", "inactive")

    result = kill_router_daemons(tgen, "r2", ["bgpd"])
    assert not result, f"r2: bgpd did not stop: {result}"
    r1.cmd_raises(f"bridge fdb del {RESTART_MAC} dev acc100 master")
    _wait_mac(r1, RESTART_MAC, None, "MAC is not removed")
    result = start_router_daemons(tgen, "r2", ["bgpd"])
    assert not result, f"r2: bgpd did not start: {result}"
    _wait_remote_vteps(tgen)

    # Without a withdrawal, zebra still shows the MAC as remote.
    _relearn(r2, RESTART_MAC, RESTART_MAC_IP, kept_as="remote")
    _wait_relearned(r1, RESTART_MAC, RESTART_MAC_IP)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
