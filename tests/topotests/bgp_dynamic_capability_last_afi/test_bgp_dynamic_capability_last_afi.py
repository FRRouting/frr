#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by
# Sakari Lukkari <slukkari@icloud.com>
#
"""Removing the last AFI/SAFI with a dynamic capability must close the session.

A raw peer opens the session with only IPv4 unicast and the dynamic
capability, announces a route, and then sends a CAPABILITY message that
removes IPv4 unicast (MP, action unset).  No AFI/SAFI is left, so r1 must
send a Cease/Other Configuration Change NOTIFICATION, and the route must be
removed from BGP and from zebra.
"""

import json
import os
import subprocess
import sys

import pytest

from lib import topotest
from lib.topogen import Topogen, get_topogen

CWD = os.path.dirname(os.path.realpath(__file__))
PEER_IP = "10.0.0.2"
PEER_AS = 65002
PREFIX = "10.100.0.0/24"
PROCESSES = {}
LOGS = {}

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    peer = tgen.add_host("peer", "%s/24" % PEER_IP, "via 10.0.0.1")
    switch.add_link(peer)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    router = tgen.gears["r1"]
    router.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    router.start()

    peer = tgen.gears["peer"]
    log_path = os.path.join(peer.logdir, "peer", "dyncap_peer.log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    LOGS["peer"] = log_path
    PROCESSES["peer"] = peer.popen(
        [
            "python3",
            os.path.join(CWD, "dyncap_peer.py"),
            "--local-ip",
            PEER_IP,
            "--local-as",
            str(PEER_AS),
            "--prefix",
            PREFIX,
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


def peer_log():
    if not os.path.exists(LOGS["peer"]):
        return ""
    with open(LOGS["peer"], "r") as handle:
        return handle.read()


def wait_for_log(marker):
    def _check():
        text = peer_log()
        if marker in text:
            return None
        process = PROCESSES["peer"]
        if process.poll() is not None:
            return "raw peer exited with %s; log=%s" % (process.returncode, text)
        return "waiting for %s; log=%s" % (marker, text)

    _, result = topotest.run_and_expect(_check, None, count=120, wait=0.5)
    assert result is None, result


def neighbor(router):
    output = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % PEER_IP))
    return output.get(PEER_IP, {})


def in_bgp(router):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % PREFIX))
    return bool(output.get("paths"))


def in_zebra(router):
    output = json.loads(router.vtysh_cmd("show ip route %s json" % PREFIX))
    return any(entry.get("protocol") == "bgp" for entry in output.get(PREFIX, []))


def test_bgp_dynamic_capability_last_afi():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    wait_for_log("ANNOUNCED=%s" % PREFIX)

    def _route_installed():
        state = neighbor(router).get("bgpState")
        if state != "Established":
            return "session is %s" % state
        if not in_bgp(router):
            return "%s is not in BGP" % PREFIX
        if not in_zebra(router):
            return "%s is not in zebra" % PREFIX
        return None

    _, result = topotest.run_and_expect(_route_installed, None, count=60, wait=0.5)
    assert result is None, "Route not installed before the unset: %s" % result

    # Remove IPv4 unicast, the only AFI/SAFI of the session.
    PROCESSES["peer"].stdin.write("unset\n")
    PROCESSES["peer"].stdin.flush()
    wait_for_log("UNSET_SENT")

    def _session_closed():
        errors = []
        if "NOTIFICATION=6/6" not in peer_log():
            errors.append("no Cease/Other Configuration Change NOTIFICATION")
        state = neighbor(router).get("bgpState")
        if state == "Established":
            errors.append("session is still Established")
        if in_bgp(router):
            errors.append("%s is still in BGP" % PREFIX)
        if in_zebra(router):
            errors.append("%s is still in zebra" % PREFIX)
        return "; ".join(errors) or None

    _, result = topotest.run_and_expect(_session_closed, None, count=40, wait=0.5)
    assert result is None, "Last AFI/SAFI removed: %s; peer log=%s" % (
        result,
        peer_log(),
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
