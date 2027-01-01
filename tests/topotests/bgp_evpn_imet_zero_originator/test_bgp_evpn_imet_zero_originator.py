#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Nexthop AI
#
r"""
An EVPN Type-3 (IMET) route with originating router IP 0.0.0.0 must not
take the real VTEPs out of the VNI's flood list.

Topology::

    leaf2 --- leaf1 --- spoofer
    192.0.2.12  192.0.2.11  198.51.100.3 (scripted BGP speaker, AS 64497)

leaf1 and leaf2 carry L2VNI 101 (br101/vxlan101) and run iBGP l2vpn evpn
between loopbacks in AS 64496, so leaf1 has leaf2 as a remote VTEP with a
flood entry (00:00:00:00:00:00 dst 192.0.2.12) on vxlan101. spoofer is a raw
BGP speaker (spoofer/imet_speaker.py) with an eBGP l2vpn evpn session to leaf1.
It sends a valid Type-3 for VNI 101 (originating IP 192.0.2.33) and one with
originating IP 0.0.0.0, then withdraws the second. No correctly working PE
sends the second one (RFC 7432 section 11.1), so FRR can't be used to
originate it.

Before the fix, bgpd accepted the zero-originator route and zebra added a
0.0.0.0 VTEP to VNI 101's flood list; on the withdraw, zebra deleted the
kernel flood entry with dst 0.0.0.0, which the kernel reads as "any" and
which removes every remote of the all-zeros entry, leaf2 included. zebra
puts them back once the kernel reports the deletes, so a later read of the
FDB looks normal; `bridge monitor fdb` records the deletes.

The test checks that bgpd ignores the zero-originator route, that zebra never
lists a 0.0.0.0 VTEP, and that the withdraw deletes no flood entry. As a
control, withdrawing the valid route deletes exactly its own flood entry. The
cases run in file order: each builds on the routes the previous one sent.
"""

import os
import sys
import json
import time
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

L2VNI = 101
VTEP = {"leaf1": "192.0.2.11", "leaf2": "192.0.2.12"}
SPOOFER_IP = "198.51.100.3"
SPOOFER_AS = 64497
SPOOFER_ORIG = "192.0.2.33"
ZERO_PREFIX = "[3]:[0]:[32]:[0.0.0.0]"
VALID_PREFIX = f"[3]:[0]:[32]:[{SPOOFER_ORIG}]"

# Background processes this module starts, by router: the routers share the
# host's PID namespace, so they are stopped by pid, never by a pattern.
PIDS = {}


def build_topo(tgen):
    for name in ("leaf1", "leaf2", "spoofer"):
        tgen.add_router(name)

    # leaf1-eth0 -- leaf2-eth0
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["leaf1"])
    switch.add_link(tgen.gears["leaf2"])

    # leaf1-eth1 -- spoofer-eth0
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["leaf1"])
    switch.add_link(tgen.gears["spoofer"])


def _ctl_dir():
    return os.path.join(get_topogen().logdir, "spoofer", "ctl")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for name in ("leaf1", "leaf2"):
        leaf = tgen.gears[name]
        leaf.cmd_raises("ip link add br101 type bridge stp_state 0")
        leaf.cmd_raises(
            f"ip link add vxlan101 type vxlan id {L2VNI} dstport 4789 "
            f"local {VTEP[name]} nolearning"
        )
        leaf.cmd_raises("ip link set vxlan101 master br101")
        for dev in ("br101", "vxlan101"):
            leaf.cmd_raises(f"ip link set {dev} up")

    for rname, router in tgen.routers().items():
        daemons = [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_MGMTD, None)]
        if rname != "spoofer":
            daemons += [(TopoRouter.RD_STATIC, None), (TopoRouter.RD_BGP, None)]
        router.load_frr_config(os.path.join(CWD, f"{rname}/frr.conf"), daemons)

    tgen.start_router()

    ctl = _ctl_dir()
    tgen.gears["spoofer"].cmd_raises(f"mkdir -p {ctl}")
    PIDS["spoofer"] = (
        tgen.net["spoofer"]
        .cmd(
            f"python3 {CWD}/spoofer/imet_speaker.py --local {SPOOFER_IP} "
            f"--router 198.51.100.2 --asn {SPOOFER_AS} --bgp-id {SPOOFER_ORIG} "
            f"--rt-asn 64496 --vni {L2VNI} --valid-orig {SPOOFER_ORIG} "
            f"--ctl-dir {ctl} --max-time 600 > {ctl}/../speaker.log 2>&1 & echo $!"
        )
        .strip()
    )


def teardown_module(mod):
    tgen = get_topogen()
    # Stop what setup_module and test_announce started, even after a failure.
    if "spoofer" in PIDS:
        open(os.path.join(_ctl_dir(), "stop"), "w").close()
        topotest.run_and_expect(
            lambda: os.path.exists(os.path.join(_ctl_dir(), "stop.done")),
            True,
            count=5,
            wait=1,
        )
    for name, pid in PIDS.items():
        if name == "spoofer" and os.path.exists(os.path.join(_ctl_dir(), "stop.done")):
            continue
        tgen.net[name].cmd(f"kill {pid}")
    tgen.stop_topology()


def _show(router, command):
    """JSON output of a show command; output that is not JSON fails the test
    instead of reading as empty."""
    text = router.vtysh_cmd(command)
    try:
        return json.loads(text)
    except ValueError:
        raise AssertionError(
            f"{router.name}: '{command}' returned no JSON: {text[:200]}"
        )


def _speaker_log():
    path = os.path.join(_ctl_dir(), "..", "speaker.log")
    try:
        with open(path) as f:
            return "speaker.log:\n" + f.read()[-4000:]
    except OSError as e:
        return "no speaker.log: {}".format(e)


def _expect(func, expected, msg, count=40, wait=1):
    _, result = topotest.run_and_expect(func, expected, count=count, wait=wait)
    assert result == expected, f"{msg}: {result}"


def _holds(func, expected, msg, seconds=5):
    """Require func() to keep returning `expected` for `seconds`."""
    for i in range(seconds):
        if i:
            time.sleep(1)
        result = func()
        assert result == expected, f"{msg}: {result}"


def _speaker(cmd):
    """Have the scripted speaker run `cmd` and wait until it has."""
    ctl = _ctl_dir()
    open(os.path.join(ctl, cmd), "w").close()
    _expect(
        lambda: os.path.exists(os.path.join(ctl, cmd + ".done")),
        True,
        f"the speaker did not run '{cmd}'",
    )


def _remote_vteps(router):
    output = _show(router, f"show evpn vni {L2VNI} json")
    # zebra prints {} for a VNI it doesn't know, which would read as no VTEPs
    assert output.get("vni") == L2VNI, f"{router.name}: zebra has no VNI {L2VNI}"
    return sorted(vtep["ip"] for vtep in output.get("remoteVteps", []))


def _flood_dsts(router):
    """Destinations of vxlan101's all-zeros (flood) FDB entry in the kernel."""
    text = router.run("bridge -j fdb show dev vxlan101")
    try:
        entries = json.loads(text)
    except ValueError:
        raise AssertionError(
            f"{router.name}: bridge fdb returned no JSON: {text[:200]}"
        )
    return sorted(
        e.get("dst", "") for e in entries if e.get("mac") == "00:00:00:00:00:00"
    )


def _imet_prefixes(router, peer):
    """Type-3 prefixes in the global EVPN table with a path from `peer`."""
    output = _show(router, "show bgp l2vpn evpn route type multicast json")
    found = set()
    for rd_val in output.values():
        if not isinstance(rd_val, dict):
            continue
        for pfx, pfx_val in rd_val.items():
            if not isinstance(pfx_val, dict) or "paths" not in pfx_val:
                continue
            for path in pfx_val["paths"]:
                for p in path if isinstance(path, list) else [path]:
                    if p.get("peerId") == peer:
                        found.add(pfx)
    return sorted(found)


def _fdb_log():
    return os.path.join(get_topogen().logdir, "leaf1", "fdb-monitor.log")


def _fdb_events():
    """Lines `bridge monitor fdb` printed for vxlan101's flood entry: an add
    starts with the all-zeros MAC, a delete with "Deleted" and then the MAC."""
    with open(_fdb_log(), errors="ignore") as f:
        lines = [l.split() for l in f]
    return [
        " ".join(w) for w in lines if "vxlan101" in w and "00:00:00:00:00:00" in w[:2]
    ]


def _updates_recv(router, peer):
    """UPDATE messages bgpd has received from `peer`."""
    output = _show(router, f"show bgp neighbors {peer} json")
    return output[peer]["messageStats"]["updatesRecv"]


def _bgpd_log(router):
    path = os.path.join(get_topogen().logdir, router.name, "bgpd.log")
    with open(path, errors="ignore") as f:
        return f.read()


def test_sessions_established():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    leaf1 = tgen.gears["leaf1"]

    def _states():
        peers = _show(leaf1, "show bgp l2vpn evpn summary json").get("peers", {})
        return {
            ip: peers.get(ip, {}).get("state") for ip in (VTEP["leaf2"], SPOOFER_IP)
        }

    want = {VTEP["leaf2"]: "Established", SPOOFER_IP: "Established"}
    _, result = topotest.run_and_expect(_states, want, count=150, wait=1)
    assert result == want, "leaf1's EVPN sessions did not establish: {}\n{}".format(
        result, _speaker_log()
    )
    # The flood entry the bad withdraw used to remove: without it the later
    # checks would prove nothing.
    _expect(lambda: _remote_vteps(leaf1), [VTEP["leaf2"]], "leaf1 lacks leaf2's VTEP")
    _expect(lambda: _flood_dsts(leaf1), [VTEP["leaf2"]], "no flood entry for leaf2")


def test_announce():
    """The speaker sends the valid and the zero-originator Type-3 in one
    UPDATE; leaf1 takes the valid one (the positive control)."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    leaf1 = tgen.gears["leaf1"]

    # Record every kernel change to vxlan101's flood entry from here on. A
    # delete that zebra puts back right away would not show in a later read.
    PIDS["leaf1"] = (
        tgen.net["leaf1"]
        .cmd(f"stdbuf -oL timeout 300 bridge monitor fdb > {_fdb_log()} 2>&1 & echo $!")
        .strip()
    )
    time.sleep(1)

    _speaker("announce")

    _expect(
        lambda: VALID_PREFIX in _imet_prefixes(leaf1, SPOOFER_IP),
        True,
        "leaf1 did not take the valid Type-3 from the speaker",
    )
    _expect(
        lambda: SPOOFER_ORIG in _remote_vteps(leaf1),
        True,
        "leaf1 did not add the speaker's valid VTEP",
    )
    # Positive control for the monitor: it saw the valid VTEP's flood entry.
    _expect(
        lambda: any(f"dst {SPOOFER_ORIG}" in l for l in _fdb_events()),
        True,
        "bridge monitor did not record the valid VTEP's flood entry",
    )


def test_zero_originator_is_ignored():
    """bgpd ignores the zero-originator Type-3, so zebra never lists a
    0.0.0.0 VTEP."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    leaf1 = tgen.gears["leaf1"]

    _holds(
        lambda: ZERO_PREFIX in _imet_prefixes(leaf1, SPOOFER_IP),
        False,
        "leaf1 accepted the zero-originator Type-3",
    )
    _holds(
        lambda: _remote_vteps(leaf1),
        sorted([VTEP["leaf2"], SPOOFER_ORIG]),
        "leaf1's flood list changed",
    )
    assert "zero originating router IP" in _bgpd_log(
        leaf1
    ), "bgpd did not log the ignored Type-3"


def test_withdraw_keeps_real_vteps():
    """Withdrawing the zero-originator route leaves leaf2 (and the speaker's
    valid VTEP) in zebra and in the kernel flood entry."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    leaf1 = tgen.gears["leaf1"]

    before = _updates_recv(leaf1, SPOOFER_IP)
    _speaker("withdraw")
    # The checks below look for nothing happening, so first make sure leaf1
    # has read the withdraw.
    _expect(
        lambda: _updates_recv(leaf1, SPOOFER_IP) > before,
        True,
        "leaf1 did not receive the withdraw",
    )

    expected = sorted([VTEP["leaf2"], SPOOFER_ORIG])
    _holds(lambda: _remote_vteps(leaf1), expected, "leaf1's zebra lost a VTEP")
    _holds(
        lambda: _flood_dsts(leaf1), expected, "leaf1's kernel flood entry lost a VTEP"
    )
    deleted = [l for l in _fdb_events() if l.startswith("Deleted")]
    assert not deleted, f"leaf1's kernel flood entry was deleted: {deleted}"
    # The session must survive: the route is well formed, only unusable.
    peers = _show(leaf1, "show bgp l2vpn evpn summary json").get("peers", {})
    state = peers.get(SPOOFER_IP, {}).get("state")
    assert state == "Established", f"the speaker's session dropped: {state}"


def test_valid_withdraw_deletes_one_flood_entry():
    """Control for the previous case's "no delete" check: withdrawing the
    speaker's valid Type-3 removes its VTEP, and the monitor records exactly
    that one delete."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    leaf1 = tgen.gears["leaf1"]

    before = _updates_recv(leaf1, SPOOFER_IP)
    _speaker("withdraw-valid")
    _expect(
        lambda: _updates_recv(leaf1, SPOOFER_IP) > before,
        True,
        "leaf1 did not receive the withdraw",
    )
    _expect(lambda: _remote_vteps(leaf1), [VTEP["leaf2"]], "zebra kept the VTEP")
    _expect(
        lambda: _flood_dsts(leaf1), [VTEP["leaf2"]], "the kernel kept the flood entry"
    )
    # Each change to one remote is printed twice: once with its dst, once
    # without any. Only the lines with a dst name the remote.
    want = f"Deleted 00:00:00:00:00:00 dev vxlan101 dst {SPOOFER_ORIG} self permanent"
    _expect(
        lambda: [l for l in _fdb_events() if l.startswith("Deleted") and " dst " in l],
        [want],
        "bridge monitor did not record exactly the valid VTEP's delete",
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
