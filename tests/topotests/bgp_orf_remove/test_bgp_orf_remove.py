#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by
# Yufan Zhou <zyivon1019@gmail.com>
#
"""Prefix ORF REMOVE must delete only the specified entry.

Two raw peers install the same two Address Prefix ORF entries on r1.  One
of them then sends a standard REMOVE (Action=1, 0x40) for seq 10.  Only that
entry may be removed; seq 20 must stay.
"""

import json
import os
import subprocess
import sys

import pytest

from lib import topotest
from lib.topogen import Topogen, get_topogen

CWD = os.path.dirname(os.path.realpath(__file__))
PEERS = {
    "control": {"ip": "10.0.0.2", "asn": 65002},
    "remove": {"ip": "10.0.0.3", "asn": 65003},
}
PROCESSES = {}
LOGS = {}
PREFIX1 = "10.10.10.1/32"
PREFIX2 = "10.10.10.2/32"

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    for name, settings in PEERS.items():
        peer = tgen.add_host(name, "%s/24" % settings["ip"], "via 10.0.0.1")
        switch.add_link(peer)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    router = tgen.gears["r1"]
    router.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    router.start()

    for name, settings in PEERS.items():
        peer = tgen.gears[name]
        log_path = os.path.join(peer.logdir, name, "rawpeer.log")
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        LOGS[name] = log_path
        PROCESSES[name] = peer.popen(
            [
                "python3",
                os.path.join(CWD, "rawpeer.py"),
                "--mode",
                name,
                "--local-ip",
                settings["ip"],
                "--local-as",
                str(settings["asn"]),
            ],
            stdin=subprocess.PIPE,
            stdout=open(log_path, "w"),
            stderr=subprocess.STDOUT,
        )


def teardown_module(mod):
    for process in PROCESSES.values():
        if process.poll() is None:
            process.terminate()
            process.wait()
    get_topogen().stop_topology()


def wait_for_log(name, marker):
    def _check():
        if not os.path.exists(LOGS[name]):
            return "log does not exist"
        with open(LOGS[name], "r") as handle:
            text = handle.read()
        if marker in text:
            return None
        process = PROCESSES[name]
        if process.poll() is not None:
            return "raw peer exited with %s; log=%s" % (process.returncode, text)
        return "waiting for %s; log=%s" % (marker, text)

    _, result = topotest.run_and_expect(_check, None, count=120, wait=0.5)
    assert result is None, result


def orf_text(router, name):
    return router.vtysh_cmd(
        "show bgp ipv4 unicast neighbors %s orf-prefix-list" % PEERS[name]["ip"]
    )


def wait_for_entries(router, name, prefixes):
    def _check():
        output = orf_text(router, name)
        missing = [prefix for prefix in prefixes if prefix not in output]
        if not missing:
            return None
        return "missing %s; output=%s" % (missing, output)

    _, result = topotest.run_and_expect(_check, None, count=60, wait=0.5)
    assert result is None, result


def session_state(router, name):
    output = json.loads(
        router.vtysh_cmd("show bgp neighbors %s json" % PEERS[name]["ip"])
    )
    return output.get(PEERS[name]["ip"], {}).get("bgpState")


def trigger(name, command):
    PROCESSES[name].stdin.write(command + "\n")
    PROCESSES[name].stdin.flush()


def test_standard_remove_deletes_only_selected_entry():
    """Two-entry ORF must survive a standard REMOVE with its second entry."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    # Normal-retention control: the same two ADDs without a subsequent REMOVE.
    wait_for_log("control", "READY=control")
    wait_for_entries(router, "control", [PREFIX1, PREFIX2])
    initial_control = orf_text(router, "control")

    # Prove the experimental ORF contains both entries before triggering REMOVE.
    wait_for_log("remove", "ADDED=remove")
    wait_for_entries(router, "remove", [PREFIX1, PREFIX2])
    initial_remove = orf_text(router, "remove")
    print("ORF_BEFORE_REMOVE remove=%r control=%r" % (initial_remove, initial_control))
    trigger("remove", "remove")
    wait_for_log("remove", "REMOVED=standard-0x40")

    # Wait until seq 10 has actually been processed, then inspect the same
    # snapshot.  RFC 5291 section 6 requires only the specified entry to go.
    def _remove_processed():
        output = orf_text(router, "remove")
        if PREFIX1 in output:
            return "REMOVE has not taken effect; output=%s" % output
        return None

    _, result = topotest.run_and_expect(_remove_processed, None, count=60, wait=0.5)
    assert result is None, result
    observed = orf_text(router, "remove")
    control = orf_text(router, "control")
    state = session_state(router, "remove")
    print(
        "ORF_AFTER_REMOVE observed=%r control=%r session=%s "
        "removed_seq10_present=%s retained_seq20_present=%s"
        % (
            observed,
            control,
            state,
            PREFIX1 in observed,
            PREFIX2 in observed,
        )
    )

    # Establish all validity/control facts before the RFC assertion, so a real
    # implementation mismatch cannot hide the initial state or session health.
    assert PREFIX1 not in observed, observed
    assert PREFIX1 in control and PREFIX2 in control, control
    assert state == "Established", state
    assert PREFIX2 in observed, (
        "RFC5291 REMOVE(0x40) seq 10 must retain seq 20; FRR output=%s" % observed
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
