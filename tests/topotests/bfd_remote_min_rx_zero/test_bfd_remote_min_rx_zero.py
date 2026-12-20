#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# test_bfd_remote_min_rx_zero.py
# Part of NetDEF Topology Tests
#

"""
test_bfd_remote_min_rx_zero.py: RFC 5880 Section 6.8.7.

Verify that bfdd stops transmitting ordinary periodic BFD Control packets
(Poll=0, Final=0) when the peer advertises Required Min RX Interval = 0,
still sends Final responses and local Poll Sequences while it is zero, and
resumes periodic transmission once the peer advertises a non-zero value.

        +----------+                        +----------+
        |          | eth-rt2        eth-rt1 |          |
        |   RT1    +------------------------+   RT2    |
        |192.0.2.1 |           s1           |192.0.2.2 |
        +----------+                        +----------+

RT1 runs bfdd. RT2 runs no BFD daemon; a scripted peer binds 192.0.2.2 and
sends valid BFD Control packets with Required Min RX Interval toggled
between 100000 us and 0 us.
"""

import json
import os
import subprocess
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bfdd]

RT1_ADDR = "192.0.2.1"
RT2_ADDR = "192.0.2.2"
RT1_IFACE = "eth-rt2"
RT2_IFACE = "eth-rt1"

PEER_SCRIPT = os.path.join(CWD, "bfd_min_rx_peer.py")
QUIET_SECS = 2.0
CONTROL_SECS = 1.0


def setup_module(mod):
    """Set up the two-node single-hop topology."""
    topodef = {
        "s1": (f"rt1:{RT1_IFACE}", f"rt2:{RT2_IFACE}"),
    }
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(_mod):
    """Tear down the topology."""
    get_topogen().stop_topology()


def _address_in_kernel(router, ifname, address):
    """Return True once `address` is usable on `ifname`."""
    output = router.run(f"ip -4 -j addr show dev {ifname}")
    try:
        interfaces = json.loads(output)
    except ValueError:
        return False
    if not interfaces:
        return False
    for info in interfaces[0].get("addr_info", []):
        if info.get("local") != address:
            continue
        # iproute2 reports this either as a boolean or in the flags list.
        flags = info.get("flags", [])
        return info.get("tentative") is not True and "tentative" not in flags
    return False


def _wait_peer_json(router, expected, count=20):
    """Wait until `show bfd peers json` matches `expected`."""

    def _check():
        output = router.vtysh_cmd("show bfd peers json", isjson=True)
        for entry in output:
            if entry.get("peer") == RT2_ADDR:
                return topotest.json_cmp(entry, expected)
        return f"peer {RT2_ADDR} not found on {router.name}"

    _, result = topotest.run_and_expect(_check, None, count=count, wait=0.5)
    assert result is None, f"unexpected BFD peer state: {result}"


def _send_cmd(proc, command):
    """Send one command line to the scripted peer and parse its JSON reply."""
    assert proc.poll() is None, f"peer exited early with rc={proc.returncode}"
    proc.stdin.write(command + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert line, f"peer closed stdout after command: {command}"
    return json.loads(line)


def _wait_no_poll_final(proc):
    """Wait until the initial Poll/Final exchange has settled."""
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        _send_cmd(proc, "RESET_COUNTS")
        time.sleep(0.3)
        counts = _send_cmd(proc, "GET_COUNTS")
        if counts["poll"] == 0 and counts["final"] == 0:
            return
    raise AssertionError("Timed out waiting for initial Poll/Final exchange to settle")


def test_remote_min_rx_zero_suppresses_periodic_tx():
    """Periodic TX stops at RemoteMinRx=0 while Poll/Final still transmit."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rt1 = tgen.gears["rt1"]
    rt2 = tgen.gears["rt2"]

    _, result = topotest.run_and_expect(
        lambda: _address_in_kernel(rt2, RT2_IFACE, RT2_ADDR),
        True,
        count=20,
        wait=1,
    )
    assert result is True, f"rt2 address {RT2_ADDR} did not appear"

    proc = rt2.popen(
        [
            "python3",
            PEER_SCRIPT,
            "--local",
            RT2_ADDR,
            "--peer",
            RT1_ADDR,
            "--interval",
            "0.1",
            "--detect-mult",
            "3",
            "--tx-us",
            "100000",
            "--rx-us",
            "100000",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        resp = _send_cmd(proc, "WAIT_UP 20")
        assert resp["ok"], resp
        _wait_peer_json(rt1, {"status": "up", "remote-receive-interval": 100})
        _wait_no_poll_final(proc)

        # Positive control: ordinary periodic Control packets flow when
        # Required Min RX Interval is non-zero.
        _send_cmd(proc, "RESET_COUNTS")
        time.sleep(CONTROL_SECS)
        baseline = _send_cmd(proc, "GET_COUNTS")
        assert baseline["periodic"] > 0, (
            f"expected periodic BFD packets before setting min_rx=0, got {baseline}"
        )

        # Advertise Required Min RX Interval = 0 while keeping valid peer
        # Control traffic flowing so the session remains Up.
        resp = _send_cmd(proc, "SET_MIN_RX 0")
        assert resp["ok"], resp
        _wait_peer_json(rt1, {"status": "up", "remote-receive-interval": 0})
        time.sleep(0.3)

        _send_cmd(proc, "RESET_COUNTS")
        time.sleep(QUIET_SECS)
        suppressed = _send_cmd(proc, "GET_COUNTS")
        assert suppressed["periodic"] == 0, (
            f"expected 0 periodic Control packets at remote min_rx=0, got {suppressed}"
        )
        _wait_peer_json(rt1, {"status": "up", "remote-receive-interval": 0}, count=4)

        # Final response to a remote Poll must still transmit immediately.
        _send_cmd(proc, "RESET_COUNTS")
        _send_cmd(proc, "SEND_POLL")
        final_resp = _send_cmd(proc, "WAIT_EVENT final 5 0")
        assert final_resp["ok"] and final_resp["final"] >= 1, final_resp
        time.sleep(0.2)
        _send_cmd(proc, "RESET_COUNTS")
        time.sleep(CONTROL_SECS)
        after_final = _send_cmd(proc, "GET_COUNTS")
        assert after_final["periodic"] == 0, (
            f"periodic TX resumed after Final at min_rx=0: {after_final}"
        )

        # A local Poll Sequence must still transmit while remote min_rx=0.
        _send_cmd(proc, "RESET_COUNTS")
        rt1.vtysh_cmd(
            "configure terminal\n"
            "bfd\n"
            f" peer {RT2_ADDR} local-address {RT1_ADDR} interface {RT1_IFACE}\n"
            "  transmit-interval 200\n"
            " exit\n"
            "exit\n"
        )
        poll_resp = _send_cmd(proc, "WAIT_EVENT poll 5 0")
        assert poll_resp["ok"] and poll_resp["poll"] >= 1, poll_resp
        time.sleep(0.3)
        _send_cmd(proc, "RESET_COUNTS")
        time.sleep(CONTROL_SECS)
        after_poll = _send_cmd(proc, "GET_COUNTS")
        assert after_poll["periodic"] == 0, (
            f"periodic TX resumed after local Poll at min_rx=0: {after_poll}"
        )
        _wait_peer_json(rt1, {"status": "up", "remote-receive-interval": 0}, count=4)

        # Restoring a non-zero Required Min RX Interval resumes periodic TX.
        resp = _send_cmd(proc, "SET_MIN_RX 100000")
        assert resp["ok"], resp
        _wait_peer_json(rt1, {"status": "up", "remote-receive-interval": 100})
        _send_cmd(proc, "RESET_COUNTS")
        time.sleep(1.5)
        resumed = _send_cmd(proc, "GET_COUNTS")
        assert resumed["periodic"] > 0, (
            f"expected periodic TX to resume after restoring min_rx, got {resumed}"
        )

        quit_resp = _send_cmd(proc, "QUIT")
        assert quit_resp["ok"], quit_resp
        proc.wait(timeout=5)
        assert proc.returncode == 0, proc.stderr.read()
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
