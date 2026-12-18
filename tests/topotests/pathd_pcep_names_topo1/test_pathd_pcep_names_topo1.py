#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_pathd_pcep_names_topo1.py
#

"""
test_pathd_pcep_names_topo1.py:

Verify how pathd handles the names of PCE-initiated SR policies and the
PCEP session timeout.

         +-------------+                       +-------------+
         |             |eth-rt2         eth-rt1|             |
         |     RT1     +-----------------------+     RT2     |
         | 192.0.2.1   |   203.0.113.0/24      | 192.0.2.2   |
         | 2001:db8::1 |  2001:db8:10:1::/64   | 2001:db8::2 |
         +-------------+                       +-------------+
                |
         mock PCE (127.0.0.1:4189, inside RT1's namespace)

RT1 runs pathd with the PCEP module. A scripted PCE (mock_pce.py) runs
inside RT1's network namespace and initiates two SR policies towards
RT2's loopbacks, one per address family, each with a single prefix-SID
label (IPv4: 16020, IPv6: 16021). The tests check that pathd refuses
duplicate, too long and reserved names, matches a PCRep without RP TLVs
to its request, reports a refused PCUpd in a PCRpt, lets the PCE add a
candidate path to a local policy and remove it alone, and removes or
hands over a PCE's paths at its session timeout.
"""

import os
import re
import sys
import json
import subprocess
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.isisd, pytest.mark.pathd]

ENDPOINT = "192.0.2.2"
LABEL = 16020

ENDPOINT6 = "2001:db8::2"
LABEL6 = 16021


def build_topo(tgen):
    "Build function"

    for router in ["rt1", "rt2"]:
        tgen.add_router(router)

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["rt1"], nodeif="eth-rt2")
    switch.add_link(tgen.gears["rt2"], nodeif="eth-rt1")


def setup_module(mod):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, mod.__name__)

    # The test depends on IS-IS SR labels and MPLS steering routes.
    if not tgen.hasmpls:
        logger.info("MPLS is not available, skipping test")
        pytest.skip("MPLS is not available, skipping")

    tgen.start_topology()

    # pathd is not inferred from frr.conf (there are no candidate paths,
    # the policies are PCE-initiated) and needs the PCEP module, so it
    # is named explicitly on rt1.
    for rname, router in tgen.routers().items():
        if rname == "rt1":
            router.load_frr_config(extra_daemons=[("pathd", " -M pathd_pcep")])
        else:
            router.load_frr_config()

    tgen.start_router()

    # Start the scripted PCE inside rt1's network namespace.  pathd
    # retries the PCEP connection, so starting it after the routers
    # is fine.  The command file drives the churn tests: the PCE polls
    # it for 'add'/'remove' lines.
    start_pce()


def teardown_module():
    "Teardown the pytest environment"

    tgen = get_topogen()
    for name in list(PCES):
        stop_mock_pce(name)
    tgen.stop_topology()


def print_pce_log():
    "Dump the mock PCE's session log to the test log for debugging"

    tgen = get_topogen()
    pce_log = os.path.join(tgen.logdir, "rt1", "mock_pce.log")
    try:
        with open(pce_log) as log:
            logger.info("mock PCE log:\n%s", log.read())
    except IOError:
        logger.info("mock PCE log %s not found", pce_log)


def check_label_installed():
    "Check that RT2's prefix-SID labels are in RT1's LFIB"

    tgen = get_topogen()
    output = json.loads(tgen.gears["rt1"].vtysh_cmd("show mpls table json"))
    for label in [LABEL, LABEL6]:
        if str(label) not in output:
            return "label {} not in LFIB".format(label)
    return None


def test_isis_sr_convergence():
    "Wait for IS-IS SR to install RT2's prefix-SID label on RT1"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("waiting for labels %u and %u in rt1's LFIB", LABEL, LABEL6)
    _, result = topotest.run_and_expect(check_label_installed, None, count=60, wait=1)
    assert result is None, "IS-IS SR did not install labels: {}".format(result)


# Bumped on every PCE restart so each PCE instance polls a fresh
# command file instead of replaying the previous instance's history.
PCE_GEN = [0]


def pce_command_file():
    "The current PCE instance's command file"

    tgen = get_topogen()
    suffix = "" if PCE_GEN[0] == 0 else "_{}".format(PCE_GEN[0])
    return os.path.join(tgen.logdir, "rt1", "pce_commands" + suffix)


# The running scripted PCEs, by log name
PCES = {}


def start_mock_pce(name, args):
    "Start a scripted PCE in rt1's namespace, logging to <name>.log and <name>.err"

    tgen = get_topogen()
    logdir = os.path.join(tgen.logdir, "rt1")
    command = [sys.executable, os.path.join(CWD, "mock_pce.py")] + args
    command += ["--log", os.path.join(logdir, name + ".log")]
    with open(os.path.join(logdir, name + ".err"), "a") as err:
        PCES[name] = tgen.gears["rt1"].popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err
        )


def stop_mock_pce(name):
    "Stop a scripted PCE and wait for it, so that its port is free again"

    proc = PCES.pop(name, None)
    if proc is not None and proc.poll() is None:
        proc.terminate()
        proc.wait()


def start_pce(extra_args=()):
    "Start PCE1, the scripted PCE on port 4189"

    start_mock_pce(
        "mock_pce",
        list(extra_args)
        + [
            "--policy",
            "{},{},test-steer".format(ENDPOINT, LABEL),
            "--policy",
            "{},{},test-steer-v6".format(ENDPOINT6, LABEL6),
            "--pcc-address",
            "192.0.2.1",
            "--pcc-address6",
            "2001:db8::1",
            "--command-file",
            pce_command_file(),
        ],
    )


def kill_pce():
    "Stop PCE1"

    stop_mock_pce("mock_pce")


def pce_command(line):
    "Append one command line for the mock PCE to act on"

    with open(pce_command_file(), "a") as cmds:
        cmds.write(line + "\n")


def check_policy_count(expected):
    "Check the number of Active SR-TE policies on RT1"

    tgen = get_topogen()
    active = tgen.gears["rt1"].vtysh_cmd("show sr-te policy").count("Active")
    if active != expected:
        return "expected {} Active policies, have {}".format(expected, active)
    return None


def mock_pce_log_text():
    "The mock PCE's log so far (empty when not yet written)"

    tgen = get_topogen()
    try:
        with open(os.path.join(tgen.logdir, "rt1", "mock_pce.log")) as log:
            return log.read()
    except IOError:
        return ""


def count_pce_errors(error_type, error_value):
    "Number of PCErr messages of the given type/value the PCE received"

    return mock_pce_log_text().count(
        "RECV-ERROR type=%d value=%d" % (error_type, error_value)
    )


def get_plsp_id(name):
    "The last PLSP-ID the PCC reported for the named policy"

    matches = re.findall(
        r"MAPPED name=%s plsp-id=(\d+)" % re.escape(name), mock_pce_log_text()
    )
    if not matches:
        return None
    return int(matches[-1])


def segment_list_of(name):
    "The segment list pathd made for the named PCEP path, <name>-<PLSP-ID>"

    output = (
        get_topogen()
        .gears["rt1"]
        .vtysh_cmd("show yang operational-data /frr-pathd:pathd with-config pathd")
    )
    names = sorted(set(re.findall(r'"(%s-\d+)"' % re.escape(name), output)))
    return names[0] if len(names) == 1 else None


def configure_segment_list(name, no=False):
    "Configure (or unconfigure) an empty segment list on RT1"

    tgen = get_topogen()
    return tgen.gears["rt1"].vtysh_cmd(
        """
        configure terminal
         segment-routing
          traffic-eng
           {}segment-list {}
        """.format(
            "no " if no else "", name
        )
    )


def test_duplicate_symbolic_name_rejected():
    "A PCInitiate reusing a live symbolic name must get PCErr 23/1"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    errors_before = count_pce_errors(23, 1)

    # test-steer has been alive since setup; a different color makes
    # this a create of a NEW LSP with an in-use name, not a
    # re-initiate of the existing one.
    logger.info("initiating a duplicate of test-steer (different color)")
    pce_command("add {},{},test-steer,4242".format(ENDPOINT, LABEL))

    check = lambda: (
        None if count_pce_errors(23, 1) > errors_before else "no PCErr 23/1 yet"
    )
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "duplicate name was not rejected: {}".format(result)

    # Nothing new may have come up, and the session must still work.
    result = check_policy_count(2)
    assert result is None, result

    logger.info("verifying the session still accepts a unique name")
    pce_command("add {},{},post-dup-check,4243".format(ENDPOINT, LABEL))
    check = lambda: check_policy_count(3)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, "session unusable after rejection: {}".format(result)

    pce_command("remove post-dup-check")
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "cleanup remove failed: {}".format(result)


def test_cli_rejected_on_pcep_name():
    "Configuring a segment list named like a PCEP one must be refused"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # A PCInitiate names the list "<name>-0" and a PCUpd renames it
    # "<name>-<PLSP-ID>", so ask pathd
    name = segment_list_of("test-steer")
    assert name is not None, "no single segment list for test-steer"

    logger.info("trying to configure segment list %s", name)
    output = configure_segment_list(name)
    assert "already exists" in output, "config of {} was not refused: {}".format(
        name, output
    )

    running = tgen.gears["rt1"].vtysh_cmd("show running-config")
    assert (
        "segment-list %s" % name not in running
    ), "refused segment list {} still appeared in the config".format(name)


def test_reserved_prefix_rejected():
    "Names starting with the reserved pcep-hash- prefix are refused"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    output = configure_segment_list("pcep-hash-cli")
    assert "reserved for PCEP" in output, "reserved name was configured: {}".format(
        output
    )

    errors_before = count_pce_errors(24, 1)
    pce_command("add {},{},pcep-hash-pce,4350".format(ENDPOINT, LABEL))
    check = lambda: (
        None if count_pce_errors(24, 1) > errors_before else "no PCErr 24/1 yet"
    )
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "reserved name was initiated: {}".format(result)
    result = check_policy_count(2)
    assert result is None, result


def test_pcep_rejected_on_cli_name():
    "A PCEP path whose segment list name is taken by config gets 24/1"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # A PCInitiate-created segment list is named "<name>-0" (see the
    # previous test), so taking that name in the configuration first
    # makes the collision deterministic.
    name = "cli-clash-0"
    logger.info("configuring segment list %s to squat the name", name)
    output = configure_segment_list(name)
    assert (
        "already exists" not in output
    ), "config of {} was unexpectedly refused: {}".format(name, output)

    errors_before = count_pce_errors(24, 1)
    logger.info("initiating cli-clash against the squatted name")
    pce_command("add {},{},cli-clash,4300".format(ENDPOINT, LABEL))
    check = lambda: (
        None if count_pce_errors(24, 1) > errors_before else "no PCErr 24/1 yet"
    )
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "colliding path was not rejected: {}".format(result)
    result = check_policy_count(2)
    assert result is None, result

    # Free the name: the same add must now succeed, and a remove
    # returns the topology to its baseline.
    logger.info("releasing %s and re-initiating", name)
    configure_segment_list(name, no=True)
    pce_command("add {},{},cli-clash,4300".format(ENDPOINT, LABEL))
    check = lambda: check_policy_count(3)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "path did not recover after name was freed: {}".format(
        result
    )

    pce_command("remove cli-clash")
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "final cleanup failed: {}".format(result)


def test_long_symbolic_names():
    "Names up to the supported length work; longer ones get PCErr 24/1"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # pathd's policy, candidate and segment list names are limited to 64
    # characters by its YANG model, and a PCEP path's segment list is
    # named "<name>-<plsp_id>" with a PLSP-ID of up to 7 digits, so 56 is
    # the longest symbolic name pathd accepts.  Both lengths below are
    # multiples of 4, so the SYMBOLIC-PATH-NAME TLV needs no padding.
    name_max = "L" * 56
    name_long = "L" * 60

    logger.info("initiating a policy with a %d-byte name", len(name_max))
    pce_command("add {},{},{},4501".format(ENDPOINT, LABEL, name_max))
    check = lambda: check_policy_count(3)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "longest supported name did not come up: {}".format(result)

    # The longest name must be readable back in full through the northbound
    output = tgen.gears["rt1"].vtysh_cmd(
        "show yang operational-data /frr-pathd:pathd with-config pathd"
    )
    assert name_max + "-0" in output, "pathd northbound data is not readable"

    errors_before = count_pce_errors(24, 1)
    logger.info("initiating a policy with a %d-byte name", len(name_long))
    pce_command("add {},{},{},4502".format(ENDPOINT, LABEL, name_long))
    check = lambda: (
        None if count_pce_errors(24, 1) > errors_before else "no PCErr 24/1 yet"
    )
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "over-long name was not rejected: {}".format(result)
    result = check_policy_count(3)
    assert result is None, result

    pce_command("remove {}".format(name_max))
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "long-name cleanup failed: {}".format(result)


def configure_dynamic_policy(name, color, no=False, preference=100):
    "Configure (or remove) a policy on RT1 whose candidate path the PCE computes"

    policy = "policy color {} endpoint {}".format(color, ENDPOINT)
    if no:
        body = "no " + policy
    else:
        body = "{}\n name {}\n candidate-path preference {} name dyn dynamic".format(
            policy, name, preference
        )
    get_topogen().gears["rt1"].vtysh_cmd(
        "configure terminal\nsegment-routing\ntraffic-eng\n" + body
    )


def test_long_local_names_hashed():
    "Configured paths whose segment list names do not fit get distinct hashes"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # "<policy>-dyn-<PLSP-ID>" is over 64 characters, and the names only
    # differ past the part a hashed segment list name keeps
    names = ["hash-" + "x" * 53 + "-" + suffix for suffix in ["aa", "bb"]]
    for color, name in enumerate(names, 4701):
        configure_dynamic_policy(name, color)

    # pathd asks the PCE to compute each path, and the mock answers
    def check_hashed():
        output = tgen.gears["rt1"].vtysh_cmd(
            "show yang operational-data /frr-pathd:pathd with-config pathd"
        )
        hashed = set(
            re.findall(r'"(pcep-hash-%s-[0-9a-f]{8}-\d+)"' % names[0][:34], output)
        )
        if len(hashed) != 2:
            return "hashed segment lists: {}".format(sorted(hashed))
        return None

    _, result = topotest.run_and_expect(check_hashed, None, count=60, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, result

    for color, name in enumerate(names, 4701):
        configure_dynamic_policy(name, color, no=True)
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, "hash test policies not removed: {}".format(result)


def wait_pce_replies(mode):
    "Switch the mock PCE's PCRep mode and wait until it has applied it"

    applied_before = mock_pce_log_text().count("REPLIES %s\n" % mode)
    pce_command("replies " + mode)
    applied = lambda: (
        None
        if mock_pce_log_text().count("REPLIES %s\n" % mode) > applied_before
        else "not yet"
    )
    _, result = topotest.run_and_expect(applied, None, count=30, wait=1)
    assert result is None, "mock PCE did not switch its replies to " + mode


def test_pcrep_rp_without_tlvs():
    "A PCRep whose RP object has no TLVs answers the request it names"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # The RP object's TLVs are optional (RFC 5440): pathd must still take
    # the request ID from it, not answer "unknown request" (PCErr 8)
    errors_before = count_pce_errors(8, 0)
    wait_pce_replies("notlv")
    configure_dynamic_policy("rp-no-tlvs", 4703)

    check = lambda: check_policy_count(3)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    refused = count_pce_errors(8, 0) - errors_before
    if result is not None or refused:
        print_pce_log()
    assert result is None, "computed path not installed: {}".format(result)
    assert refused == 0, "{} PCReps refused as unknown requests".format(refused)

    configure_dynamic_policy("rp-no-tlvs", 4703, no=True)
    wait_pce_replies("tlv")
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, "rp-no-tlvs policy not removed: {}".format(result)


def test_report_after_removed_request():
    "A removed path's pending request is cancelled and does not hide reports"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # A configured path asks the PCE for a computation that never comes.
    # PCE-initiated paths get preference 255, so the same color, endpoint
    # and preference make the key of a path the PCE initiates later.
    wait_pce_replies("none")
    try:
        unanswered = mock_pce_log_text().count("REQUEST-UNANSWERED")
        configure_dynamic_policy("stale-req", 4704, preference=255)
        sent = lambda: (
            None
            if mock_pce_log_text().count("REQUEST-UNANSWERED") > unanswered
            else "no PCReq yet"
        )
        _, result = topotest.run_and_expect(sent, None, count=30, wait=1)
        assert result is None, "no computation request for stale-req"

        # Removing the path cancels its request with a PCNtf (type 5).
        # PCE1's request timer is 120 s (rt1's configuration), longer than
        # any polling window here, so no timeout cancels the request.
        notified = mock_pce_log_text().count("RECV-TYPE-5\n")
        configure_dynamic_policy("stale-req", 4704, no=True)
        cancelled = lambda: (
            None
            if mock_pce_log_text().count("RECV-TYPE-5\n") > notified
            else "no PCNtf yet"
        )
        _, result = topotest.run_and_expect(cancelled, None, count=20, wait=3)
        if result is not None:
            print_pce_log()
        assert result is None, "stale-req's computation request not cancelled"
        wait_pce_replies("tlv")

        # The PCE initiates a path with the same key: it must be reported up
        pce_command("add {},{},stale-req-pce,4704".format(ENDPOINT, LABEL))

        def check_reported_active():
            plsp_id = get_plsp_id("stale-req-pce")
            if plsp_id is None:
                return "stale-req-pce never reported"
            if not re.search(
                r"REPORT plsp-id=%u flags=0x[0-9a-f]+ oper=2 " % plsp_id,
                mock_pce_log_text(),
            ):
                return "stale-req-pce (PLSP-ID %u) never reported active" % plsp_id
            return None

        _, result = topotest.run_and_expect(
            check_reported_active, None, count=30, wait=1
        )
        if result is not None:
            print_pce_log()
        assert result is None, result
    finally:
        configure_dynamic_policy("stale-req", 4704, no=True)
        wait_pce_replies("tlv")
        pce_command("remove stale-req-pce")
        check = lambda: check_policy_count(2)
        _, result = topotest.run_and_expect(check, None, count=30, wait=1)
        assert result is None, "stale-req-pce not removed: {}".format(result)


def configure_pcc_peer(no=False):
    "Add (or remove) PCE1 as RT1's PCC peer"

    get_topogen().gears["rt1"].vtysh_cmd(
        "configure terminal\nsegment-routing\ntraffic-eng\npcep\npcc\n"
        + ("no " if no else "")
        + "peer PCE1"
    )


def pathd_log_text():
    "RT1's pathd log so far"

    tgen = get_topogen()
    try:
        with open(os.path.join(tgen.logdir, "rt1", "pathd.log")) as log:
            return log.read()
    except IOError:
        return ""


def test_one_request_for_path_synced_before_creation():
    "A path the PCC syncs before its creation event gets one computation request"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rt1 = tgen.gears["rt1"]
    # A PCE1 instance that leaves computation requests unanswered, so the
    # path still has no segment list when its creation event comes
    configure_pcc_peer(no=True)
    kill_pce()
    try:
        check = lambda: check_policy_count(0)
        _, result = topotest.run_and_expect(check, None, count=30, wait=1)
        assert result is None, "PCE1's paths not removed: {}".format(result)
        PCE_GEN[0] += 1
        start_pce(["--replies", "none"])
        rt1.vtysh_cmd("debug pathd pcep basic")

        # pathd announces a new candidate path 3 s after its configuration
        # (HOOK_DELAY). A PCC that comes up meanwhile requests the path's
        # computation in its state sync; the creation event must find that
        # request rather than send a second one.
        # The candidate path's name is "<policy>-<candidate>"
        created = "Candidate path sync-req-dyn created"
        found = created + ", computation request already sent"
        unanswered = mock_pce_log_text().count("REQUEST-UNANSWERED")
        events_before = pathd_log_text().count(created)
        found_before = pathd_log_text().count(found)
        configure_dynamic_policy("sync-req", 4705)
        configure_pcc_peer()

        def check_creation_event():
            log = pathd_log_text()
            if log.count(created) == events_before:
                return "no creation event for sync-req yet"
            if log.count(found) == found_before:
                return "creation event of sync-req found no pending request"
            return None

        _, result = topotest.run_and_expect(
            check_creation_event, None, count=30, wait=1
        )
        sent = mock_pce_log_text().count("REQUEST-UNANSWERED") - unanswered
        if result is not None or sent != 1:
            print_pce_log()
        assert result is None, result
        assert sent == 1, "{} computation requests for sync-req".format(sent)
    finally:
        rt1.vtysh_cmd("no debug pathd pcep basic")
        configure_dynamic_policy("sync-req", 4705, no=True)
        configure_pcc_peer()
        kill_pce()
        restart_pce()
        check = lambda: check_policy_count(2)
        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, "base policies did not come back: {}".format(result)


def test_pcupd_rejected_in_report():
    "A refused PCUpd is reported in a PCRpt LSP-ERROR-CODE, not a PCErr"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    name = "upd-clash"
    pce_command("add {},{},{},4600".format(ENDPOINT, LABEL, name))
    check = lambda: None if get_plsp_id(name) else "no PLSP-ID for {} yet".format(name)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result
    check = lambda: check_policy_count(3)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result

    # The PCUpd renames "<name>-0" to "<name>-<plsp_id>": take that name first
    plsp_id = get_plsp_id(name)
    squat = "{}-{}".format(name, plsp_id)
    output = configure_segment_list(squat)
    assert "already exists" not in output, output

    errors_before = mock_pce_log_text().count("RECV-ERROR type=24")
    pce_command("update {},{}".format(name, LABEL))

    def check_report():
        sent = re.findall(
            r"UPDATE-SENT name=%s plsp-id=\d+ srp=(\d+)" % re.escape(name),
            mock_pce_log_text(),
        )
        if not sent:
            return "PCUpd not sent yet"
        expected = "REPORT plsp-id={} ".format(plsp_id)
        for line in mock_pce_log_text().splitlines():
            if expected in line and "srp={} lsp-error=4".format(sent[-1]) in line:
                return None
        return "no PCRpt with LSP-ERROR-CODE 4 for SRP {}".format(sent[-1])

    _, result = topotest.run_and_expect(check_report, None, count=30, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, result
    assert (
        mock_pce_log_text().count("RECV-ERROR type=24") == errors_before
    ), "a refused PCUpd must not be answered with PCErr type 24"
    result = check_policy_count(3)
    assert result is None, result

    configure_segment_list(squat, no=True)
    pce_command("remove {}".format(name))
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "cleanup remove failed: {}".format(result)


def restart_pce():
    "Start a new PCE instance and wait for it to initiate the base policies"

    initiated = mock_pce_log_text().count("INITIATE-SENT")
    PCE_GEN[0] += 1
    start_pce()

    def check_new_session():
        sent = mock_pce_log_text().count("INITIATE-SENT") - initiated
        return None if sent >= 2 else "new PCE sent {} of 2 base policies".format(sent)

    _, result = topotest.run_and_expect(check_new_session, None, count=120, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "PCE session did not re-establish: {}".format(result)


def sr_te_policies():
    return get_topogen().gears["rt1"].vtysh_cmd("show sr-te policy")


def test_orphans_removed_at_timeout():
    "PCE-initiated paths are removed at the session timeout, freeing names"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pce_command("add {},{},orphan-b,4800".format(ENDPOINT, LABEL))
    check = lambda: check_policy_count(3)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result

    kill_pce()

    # session-timeout-interval defaults to 30 seconds
    check = lambda: (
        None if "orphan-b" not in sr_te_policies() else "orphan-b still present"
    )
    _, result = topotest.run_and_expect(check, None, count=90, wait=1)
    assert result is None, result

    restart_pce()
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "base policies did not come back: {}".format(result)

    # The name is free again: a different color is a new LSP, not a 23/1
    errors_before = count_pce_errors(23, 1)
    pce_command("add {},{},orphan-b,4801".format(ENDPOINT, LABEL))
    check = lambda: check_policy_count(3)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "freed name was not reusable: {}".format(result)
    assert count_pce_errors(23, 1) == errors_before, "got PCErr 23/1"

    pce_command("remove orphan-b")
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "cleanup remove failed: {}".format(result)


def configure_pce2(no=False):
    "Add or remove a second PCE, PCE2, on port 4190"

    pce = "pce PCE2\n address ip 127.0.0.1 port 4190\n pce-initiated\n exit"
    peer = "pcc\n peer PCE2\n exit"
    # The PCE must exist before the PCC peers with it
    steps = ["pcc\n no peer PCE2\n exit", "no pce PCE2"] if no else [pce, peer]
    for step in steps:
        get_topogen().gears["rt1"].vtysh_cmd(
            "configure terminal\nsegment-routing\ntraffic-eng\npcep\n" + step
        )


def test_session_timeout_per_pce():
    "A PCE's session timeout removes its own paths, unless another PCE adopted them"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rt1 = tgen.gears["rt1"]
    pce2_log = os.path.join(tgen.logdir, "rt1", "mock_pce2.log")
    pce2_commands = os.path.join(tgen.logdir, "rt1", "pce2_commands")

    def pce2_command(line):
        with open(pce2_commands, "a") as cmds:
            cmds.write(line + "\n")

    def pce2_log_text():
        try:
            with open(pce2_log) as log:
                return log.read()
        except IOError:
            return ""

    def present(name, expected=True):
        if (name in sr_te_policies()) == expected:
            return None
        return "{} {}".format(name, "missing" if expected else "still present")

    def last_srp(kind, name):
        sent = re.findall(
            r"{}-SENT name={} plsp-id=\d+ srp=(\d+)".format(kind, name),
            pce2_log_text(),
        )
        return sent[-1] if sent else None

    def answered(srp):
        "'ok' for a PCRpt echoing srp, 'error' for a PCErr, else None"
        if "srp={} lsp-error=None".format(srp) in pce2_log_text():
            return "ok"
        if re.search(
            r"RECV-ERROR type=\d+ value=\d+ srp={} ".format(srp), pce2_log_text()
        ):
            return "error"
        return None

    # PCE1 initiates two paths: PCE2 adopts one and only updates the other
    pce_command("add {},{},taken-path,4901".format(ENDPOINT, LABEL))
    pce_command("add {},{},lost-path,4902".format(ENDPOINT, LABEL))
    for name in ["taken-path", "lost-path"]:
        _, result = topotest.run_and_expect(
            lambda: present(name), None, count=30, wait=1
        )
        assert result is None, result

    configure_pce2()
    start_mock_pce(
        "mock_pce2",
        [
            "--port",
            "4190",
            "--policy",
            "{},{},pce2-path,4900".format(ENDPOINT, LABEL),
            "--command-file",
            pce2_commands,
        ],
    )
    _, result = topotest.run_and_expect(
        lambda: present("pce2-path"), None, count=60, wait=1
    )
    assert result is None, result

    # PCE1 is up, so its paths are not orphans: 19/1 (RFC 8281 section 5.4)
    pce2_command("adopt test-steer")
    _, result = topotest.run_and_expect(
        lambda: (
            None
            if "RECV-ERROR type=19 value=1" in pce2_log_text()
            else "no PCErr 19/1 for adopting a path of a connected PCE"
        ),
        None,
        count=30,
        wait=1,
    )
    assert result is None, result

    # Only PCE1 goes away; its timeout must fire while PCE2 is connected
    kill_pce()

    def until_accepted(kind, name, command):
        "Resend command until pathd accepts it, as PCE1 may not be seen down yet"

        def check():
            srp = last_srp(kind, name)
            state = answered(srp) if srp else "error"
            if state == "ok":
                return None
            if state == "error":
                pce2_command(command)
            return "{} of {} not accepted yet".format(kind, name)

        _, result = topotest.run_and_expect(check, None, count=30, wait=1)
        assert result is None, result

    until_accepted("ADOPT", "taken-path", "adopt taken-path")
    until_accepted("UPDATE", "lost-path", "update lost-path,{}".format(LABEL))

    _, result = topotest.run_and_expect(
        lambda: present("test-steer", False), None, count=90, wait=1
    )
    assert result is None, result
    assert present("pce2-path") is None, "PCE1's session timeout removed pce2-path"
    assert present("taken-path") is None, "PCE1's session timeout removed taken-path"
    assert present("lost-path", False) is None, "lost-path survived without adoption"

    # Removing PCE2 from the configuration removes its paths right away,
    # well before a session timeout could
    configure_pce2(no=True)
    for name in ["pce2-path", "taken-path"]:
        _, result = topotest.run_and_expect(
            lambda: present(name, False), None, count=10, wait=1
        )
        assert result is None, result

    stop_mock_pce("mock_pce2")
    restart_pce()
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "base policies did not come back: {}".format(result)


def test_pce_candidate_path_in_local_policy():
    "A PCE candidate path in a local policy goes alone, removed or at the timeout"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rt1 = tgen.gears["rt1"]
    color = 4960

    def configure_local_policy(no=False):
        if no:
            rt1.vtysh_cmd(
                """
                configure terminal
                 segment-routing
                  traffic-eng
                   no policy color {} endpoint {}
                   no segment-list mixed-sl
                """.format(
                    color, ENDPOINT
                )
            )
            return
        rt1.vtysh_cmd(
            """
            configure terminal
             segment-routing
              traffic-eng
               segment-list mixed-sl
                index 10 mpls label {}
               exit
               policy color {} endpoint {}
                name mixed-pol
                candidate-path preference 50 name mixed-local explicit segment-list mixed-sl
            """.format(
                LABEL, color, ENDPOINT
            )
        )

    def check_candidate_paths(expected):
        "Check the candidate paths of the policy, the best one first"

        output = rt1.vtysh_cmd("show sr-te policy detail")
        policies = [
            block
            for block in output.split("Endpoint: ")
            if block.startswith("{}  Color: {}  ".format(ENDPOINT, color))
        ]
        if len(policies) != 1:
            return "{} policies of color {}:\n{}".format(len(policies), color, output)
        paths = re.findall(r"\n  ([ *]) Preference: (\d+)  Name: (\S+)", policies[0])
        paths = sorted(paths, key=lambda path: path[0] != "*")
        if paths != expected:
            return "candidate paths {}, not {}".format(paths, expected)
        return None

    def check_reported_name(name):
        "The PCC reports the PCE candidate path under its own name"

        if re.search(r"REPORT .* name={}$".format(name), mock_pce_log_text(), re.M):
            return None
        return "no report named {}".format(name)

    def check_local_reports():
        "The local candidate path is reported without the SRP of a PCE request"

        reports = re.findall(
            r"REPORT .* srp=(\S+) .* name=mixed-pol-mixed-local$",
            mock_pce_log_text(),
            re.M,
        )
        if not reports:
            return "no report of mixed-local"
        if set(reports) != {"0"}:
            return "mixed-local reported with the SRP-IDs {}".format(reports)
        return None

    configure_local_policy()
    _, result = topotest.run_and_expect(
        lambda: check_candidate_paths([("*", "50", "mixed-local")]),
        None,
        count=30,
        wait=1,
    )
    assert result is None, result

    # The candidate path of the PCE joins the local policy
    pce_command("add {},{},mixed-pce,{}".format(ENDPOINT, LABEL, color))
    _, result = topotest.run_and_expect(
        lambda: check_candidate_paths(
            [("*", "255", "mixed-pce"), (" ", "50", "mixed-local")]
        ),
        None,
        count=30,
        wait=1,
    )
    if result is not None:
        print_pce_log()
    assert result is None, result
    _, result = topotest.run_and_expect(
        lambda: check_reported_name("mixed-pce"), None, count=30, wait=1
    )
    if result is not None:
        print_pce_log()
    assert result is None, result

    def pce_reports():
        return re.findall(
            r"REPORT .* srp=(\S+) .* name=mixed-pce$", mock_pce_log_text(), re.M
        )

    # The PCInitiate response, then the delayed report of the new candidate path
    _, result = topotest.run_and_expect(
        lambda: (
            None
            if len([srp for srp in pce_reports() if srp != "0"]) >= 2
            else "mixed-pce not reported twice with the SRP-ID"
        ),
        None,
        count=30,
        wait=1,
    )
    if result is not None:
        print_pce_log()
    assert result is None, result
    # The delayed reports of both candidate paths left in the same run
    _, result = topotest.run_and_expect(check_local_reports, None, count=30, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, result

    # A later report of the PCE candidate path no longer carries the SRP-ID
    reported = len(pce_reports())
    rt1.vtysh_cmd(
        """
        configure terminal
         segment-routing
          traffic-eng
           policy color {} endpoint {}
            candidate-path preference 300 name mixed-high explicit segment-list mixed-sl
        """.format(
            color, ENDPOINT
        )
    )
    _, result = topotest.run_and_expect(
        lambda: None if len(pce_reports()) > reported else "mixed-pce not reported",
        None,
        count=30,
        wait=1,
    )
    if result is None and set(pce_reports()[reported:]) != {"0"}:
        result = "mixed-pce reported with the SRP-IDs {}".format(
            pce_reports()[reported:]
        )
    if result is not None:
        print_pce_log()
    assert result is None, result
    rt1.vtysh_cmd(
        """
        configure terminal
         segment-routing
          traffic-eng
           policy color {} endpoint {}
            no candidate-path preference 300
        """.format(
            color, ENDPOINT
        )
    )
    _, result = topotest.run_and_expect(
        lambda: check_candidate_paths(
            [("*", "255", "mixed-pce"), (" ", "50", "mixed-local")]
        ),
        None,
        count=30,
        wait=1,
    )
    assert result is None, result

    # Removing it keeps the policy and its local candidate path
    pce_command("remove mixed-pce")
    _, result = topotest.run_and_expect(
        lambda: check_candidate_paths([("*", "50", "mixed-local")]),
        None,
        count=30,
        wait=1,
    )
    if result is not None:
        print_pce_log()
    assert result is None, result

    # The session timeout keeps the local policy, even without candidate path
    pce_command("add {},{},mixed-pce,{}".format(ENDPOINT, LABEL, color))
    _, result = topotest.run_and_expect(
        lambda: check_candidate_paths(
            [("*", "255", "mixed-pce"), (" ", "50", "mixed-local")]
        ),
        None,
        count=30,
        wait=1,
    )
    if result is not None:
        print_pce_log()
    assert result is None, result
    rt1.vtysh_cmd(
        """
        configure terminal
         segment-routing
          traffic-eng
           policy color {} endpoint {}
            no candidate-path preference 50
        """.format(
            color, ENDPOINT
        )
    )
    _, result = topotest.run_and_expect(
        lambda: check_candidate_paths([("*", "255", "mixed-pce")]),
        None,
        count=30,
        wait=1,
    )
    assert result is None, result

    kill_pce()
    # session-timeout-interval defaults to 30 seconds
    _, result = topotest.run_and_expect(
        lambda: check_candidate_paths([]), None, count=90, wait=1
    )
    assert result is None, result
    restart_pce()

    # The policy is still the one of the configuration
    configure_local_policy()
    _, result = topotest.run_and_expect(
        lambda: check_candidate_paths([("*", "50", "mixed-local")]),
        None,
        count=30,
        wait=1,
    )
    assert result is None, result

    configure_local_policy(no=True)


def test_memory_leak():
    "Run the memory leak test and report results."

    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
