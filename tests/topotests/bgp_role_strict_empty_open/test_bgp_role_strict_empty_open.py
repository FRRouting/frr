#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by
# Yufan Zhou <zyivon1019@gmail.com>
#
"""Role strict-mode must reject an OPEN without optional parameters.

r1 sends a Provider Role to three raw peers.  The first sends an OPEN with
no optional parameters to a strict-mode neighbor and must get a Role Mismatch
NOTIFICATION.  The other two are controls: an OPEN with only an MP capability
to a strict-mode neighbor, and the empty OPEN to a neighbor without
strict-mode.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, get_topogen
from bgp_role_strict_empty_open.rawpeer import CASES

pytestmark = [pytest.mark.bgpd]
PEER_PROCESSES = {}
PEER_LOG_HANDLES = {}
PEER_LOG_PATHS = {}


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    for index, case in enumerate(CASES, 1):
        switch = tgen.add_switch("s%d" % index)
        switch.add_link(r1)
        peer = tgen.add_host(
            case["host"],
            "%s/24" % case["local_ip"],
            "via %s" % case["peer_ip"],
        )
        switch.add_link(peer)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    router = tgen.gears["r1"]
    router.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    router.start()

    # bgpd can accept TCP briefly before it has consumed its startup config.
    # Wait for all three configured neighbors before any raw handshake; this
    # avoids retrying a valid Role-Mismatch response or reconnecting Established.
    def _config_ready():
        try:
            neighbors = json.loads(router.vtysh_cmd("show bgp neighbors json"))
        except (ValueError, RuntimeError) as error:
            return "bgpd neighbors JSON unavailable: %s" % error
        missing = [
            case["local_ip"] for case in CASES if case["local_ip"] not in neighbors
        ]
        if missing:
            return "bgpd startup config incomplete; missing=%s" % missing
        return None

    _, not_ready = topotest.run_and_expect(_config_ready, None, count=60, wait=1)
    assert not_ready is None, not_ready

    for case in CASES:
        name = case["name"]
        peer = tgen.gears[case["host"]]
        path = os.path.join(peer.logdir, case["host"], "rawpeer.log")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        handle = open(path, "w")
        PEER_LOG_PATHS[name] = path
        PEER_LOG_HANDLES[name] = handle
        PEER_PROCESSES[name] = peer.popen(
            ["python3", os.path.join(CWD, "rawpeer.py"), name],
            stdout=handle,
            stderr=subprocess.STDOUT,
        )


def teardown_module(mod):
    for name, process in PEER_PROCESSES.items():
        if process.poll() is None:
            process.terminate()
        process.wait()
    for handle in PEER_LOG_HANDLES.values():
        handle.close()
    get_topogen().stop_topology()


def _result_line(name):
    path = PEER_LOG_PATHS.get(name)
    if path is None or not os.path.exists(path):
        return None
    with open(path, "r") as handle:
        lines = [line for line in handle if line.startswith("RESULT=")]
    return lines[-1] if lines else None


@pytest.fixture(scope="module")
def results():
    def _complete():
        missing = [case["name"] for case in CASES if _result_line(case["name"]) is None]
        if not missing:
            return None
        failed = []
        for name in missing:
            process = PEER_PROCESSES[name]
            if process.poll() is not None:
                failed.append("%s exited %s" % (name, process.returncode))
        if failed:
            return "raw peers failed without RESULT: %s" % ", ".join(failed)
        return "waiting for RESULT from: %s" % ", ".join(missing)

    _, error = topotest.run_and_expect(_complete, None, count=150, wait=1)
    assert error is None, error

    decoded = {}
    for case in CASES:
        name = case["name"]
        process = PEER_PROCESSES[name]
        assert process.returncode in (None, 0), "raw peer %s exited %s; see %s" % (
            name,
            process.returncode,
            PEER_LOG_PATHS[name],
        )
        line = _result_line(name)
        decoded[name] = json.loads(line[len("RESULT=") :])
    return decoded


def _neighbor_snapshot(r1, case):
    output = json.loads(r1.vtysh_cmd("show bgp neighbors %s json" % case["local_ip"]))
    neighbor = output.get(case["local_ip"], {})
    return {
        "state": neighbor.get("bgpState"),
        "lastErrorCodeSubcode": neighbor.get("lastErrorCodeSubcode"),
        "lastNotificationReason": neighbor.get("lastNotificationReason"),
        "localRole": neighbor.get("localRole"),
        "remoteRole": neighbor.get("remoteRole"),
    }


def _print_observation(case, observed, frr):
    print(
        "OPEN_CAPABILITY_CASE=%s EXPECTED=%s OBSERVED=%s FRR=%s"
        % (
            case["name"],
            "NOTIFICATION/2,11" if case["strict"] else "Established",
            json.dumps(observed, sort_keys=True),
            json.dumps(frr, sort_keys=True),
        )
    )


def _case(results, name):
    case = next(item for item in CASES if item["name"] == name)
    observed = results[name]
    # Strict-mode only applies when r1 itself sent a Role: check that its OPEN
    # on this connection carried exactly one Provider Role (0).
    assert observed["frr_role_values"] == [0], (
        "FRR did not advertise exactly one Provider Role; see %s" % PEER_LOG_PATHS[name]
    )
    frr = _neighbor_snapshot(get_topogen().gears["r1"], case)
    _print_observation(case, observed, frr)
    return observed, frr


def test_strict_empty_options_requires_role_mismatch(results):
    """An OPEN without optional parameters must not bypass strict-mode."""
    observed, frr = _case(results, "strict-empty-open")
    notification = observed["notification"]
    assert notification is not None, (
        "strict-mode accepted an OPEN with no Role capability: %s" % observed
    )
    assert (notification["code"], notification["subcode"]) == (2, 11), notification
    assert frr["state"] != "Established", frr


def test_strict_nonempty_options_control(results):
    """An OPEN with capabilities but no Role is rejected by strict-mode."""
    observed, frr = _case(results, "strict-mp-open")
    notification = observed["notification"]
    assert notification is not None, observed
    assert (notification["code"], notification["subcode"]) == (2, 11), notification
    assert frr["state"] != "Established", frr


def test_nonstrict_empty_options_control(results):
    """Without strict-mode, a missing Role does not reject the session."""
    observed, frr = _case(results, "nonstrict-empty-open")
    assert observed["notification"] is None, observed
    assert frr["state"] == "Established", frr


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
