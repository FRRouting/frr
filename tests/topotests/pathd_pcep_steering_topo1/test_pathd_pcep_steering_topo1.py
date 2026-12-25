#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_pathd_pcep_steering_topo1.py
#

"""
test_pathd_pcep_steering_topo1.py:

Verify that pathd installs a per-destination steering route for a
PCE-initiated SR policy, withdraws it when the policy goes down, and
reinstalls it when the policy comes back up.

         +-------------+                       +-------------+
         |             |eth-rt2         eth-rt1|             |
         |     RT1     +-----------------------+     RT2     |
         | 192.0.2.1   |   203.0.113.0/24      | 192.0.2.2   |
         | 2001:db8::1 |  2001:db8:10:1::/64   | 2001:db8::2 |
         +-------------+                       +-------------+
                |
         mock PCE (127.0.0.1:4189, inside RT1's namespace)

RT1 is the SR-TE headend running pathd with the PCEP module.  A
scripted PCE (mock_pce.py) runs inside RT1's network namespace and
initiates two SR policies towards RT2's loopbacks, one per address
family, each with a single prefix-SID label (IPv4: 16020, IPv6:
16021).  Once IS-IS SR has installed the labels, the policies come up
and pathd is expected to install the steering routes:

    192.0.2.2/32     proto srte distance 10, resolving via SR-TE color
    2001:db8::2/128  proto srte distance 10, resolving via SR-TE color

The later tests check the route with hundreds of policies, at zebra's
multipath limit (the lowest colors steer), when zebra cannot replace a
policy, and when the PCE deletes the policies.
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
PREFIX = "192.0.2.2/32"
LABEL = 16020

ENDPOINT6 = "2001:db8::2"
PREFIX6 = "2001:db8::2/128"
LABEL6 = 16021

# Churn scale: policies created per address family beyond the two
# initial ones, colors well away from the initiated-policy default (1)
# and disjoint between the families.
CHURN_COUNT = 100
CHURN_COLOR_BASE = 1000
CHURN_COLOR_BASE6 = 2000
# Colors for the multipath cap and failed replace tests, clear of churn
CAP_COLOR_BASE = 5000
SIBLING_COLOR = 4000
# In the SRGB but no prefix-SID uses it, so a policy on it cannot resolve
UNUSED_LABEL = 16999
# The largest PLSP-ID, far above any pathd assigns here
UNKNOWN_PLSP_ID = 0xFFFFF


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
    kill_pce()
    tgen.stop_topology()


# The running mock PCE
PCE_PROC = [None]
# Bumped on every PCE restart so each PCE instance polls a fresh
# command file instead of replaying the previous instance's history.
PCE_GEN = [0]


def pce_command_file():
    "The current PCE instance's command file"

    tgen = get_topogen()
    suffix = "" if PCE_GEN[0] == 0 else "_{}".format(PCE_GEN[0])
    return os.path.join(tgen.logdir, "rt1", "pce_commands" + suffix)


def start_pce(port=4189, log="mock_pce.log"):
    "Start the scripted PCE inside rt1's network namespace"

    tgen = get_topogen()
    pce_log = os.path.join(tgen.logdir, "rt1", log)
    proc = tgen.gears["rt1"].popen(
        [
            sys.executable,
            os.path.join(CWD, "mock_pce.py"),
            "--port",
            str(port),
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
            "--log",
            pce_log,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if port == 4189:
        PCE_PROC[0] = proc
    return proc


def kill_pce():
    "Stop the scripted PCE"

    proc = PCE_PROC[0]
    PCE_PROC[0] = None
    if proc is not None and proc.poll() is None:
        proc.terminate()
        proc.wait()


def print_pce_log():
    "Dump the mock PCE's session log to the test log for debugging"

    tgen = get_topogen()
    pce_log = os.path.join(tgen.logdir, "rt1", "mock_pce.log")
    try:
        with open(pce_log) as log:
            logger.info("mock PCE log:\n%s", log.read())
    except IOError:
        logger.info("mock PCE log %s not found", pce_log)


def mock_pce_log_text():
    "The mock PCE's log so far (empty when not yet written)"

    tgen = get_topogen()
    try:
        with open(os.path.join(tgen.logdir, "rt1", "mock_pce.log")) as log:
            return log.read()
    except IOError:
        return ""


def check_label_installed():
    "Check that RT2's prefix-SID labels are in RT1's LFIB"

    tgen = get_topogen()
    output = json.loads(tgen.gears["rt1"].vtysh_cmd("show mpls table json"))
    for label in [LABEL, LABEL6]:
        if str(label) not in output:
            return "label {} not in LFIB".format(label)
    return None


def check_steering_route_af(present, prefix, show_cmd):
    "Check one address family's steering route on RT1"

    tgen = get_topogen()
    output = json.loads(
        tgen.gears["rt1"].vtysh_cmd("{} {} json".format(show_cmd, prefix))
    )
    routes = [
        route for route in output.get(prefix, []) if route.get("protocol") == "srte"
    ]

    if not present:
        if routes:
            return "steering route for {} still present".format(prefix)
        return None

    if not routes:
        return "no srte route for {}".format(prefix)

    route = routes[0]
    if route.get("distance") != 10:
        return "wrong distance for {}: {}".format(prefix, route.get("distance"))
    if not route.get("installed"):
        return "steering route for {} not installed".format(prefix)
    if not any(nh.get("active") for nh in route.get("nexthops", [])):
        return "no active nexthop for {}".format(prefix)

    return None


def check_steering_route(present):
    "Check the presence/absence of both steering routes on RT1"

    result = check_steering_route_af(present, PREFIX, "show ip route")
    if result is not None:
        return result

    return check_steering_route_af(present, PREFIX6, "show ipv6 route")


def test_isis_sr_convergence():
    "Wait for IS-IS SR to install RT2's prefix-SID label on RT1"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("waiting for labels %u and %u in rt1's LFIB", LABEL, LABEL6)
    _, result = topotest.run_and_expect(check_label_installed, None, count=60, wait=1)
    assert result is None, "IS-IS SR did not install labels: {}".format(result)


def test_steering_route_installed():
    "PCE initiates the policy; pathd must install the steering route"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("waiting for the PCEP session, PCInitiate and steering route")
    check = lambda: check_steering_route(True)
    _, result = topotest.run_and_expect(check, None, count=120, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "steering route missing: {}".format(result)

    # Each route carries its policy's SR-TE color
    for v6 in (False, True):
        result = check_steering_colors([base_color(v6)], v6)
        assert result is None, result


def test_steering_route_withdrawn_on_policy_down():
    "Take the policy down; pathd must withdraw the steering route"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("shutting down rt2's eth-rt1")
    tgen.gears["rt2"].vtysh_cmd(
        """
        configure terminal
         interface eth-rt1
          shutdown
        """
    )

    check = lambda: check_steering_route(False)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "steering route not withdrawn: {}".format(result)


def test_steering_route_reinstalled_on_policy_up():
    "Bring the policy back up; pathd must reinstall the steering route"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("bringing rt2's eth-rt1 back up")
    tgen.gears["rt2"].vtysh_cmd(
        """
        configure terminal
         interface eth-rt1
          no shutdown
        """
    )

    check = lambda: check_steering_route(True)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "steering route not reinstalled: {}".format(result)


def pce_command(line):
    "Append one command line for the mock PCE to act on"

    with open(pce_command_file(), "a") as cmds:
        cmds.write(line + "\n")


def churn_name(i, v6=False):
    return "churn6-{}".format(i) if v6 else "churn-{}".format(i)


def churn_add(i, v6=False):
    "Ask the PCE to initiate one churn policy for the family's endpoint"

    endpoint = ENDPOINT6 if v6 else ENDPOINT
    label = LABEL6 if v6 else LABEL
    color = (CHURN_COLOR_BASE6 if v6 else CHURN_COLOR_BASE) + i
    pce_command("add {},{},{},{}".format(endpoint, label, churn_name(i, v6), color))


def _diag_section(title, lines, empty="(no output)"):
    """One labelled block for failure_diagnostics(): a title line followed
    by its output indented four spaces, so the sections stay visually
    distinct in the CI console."""

    body = "\n".join("    " + line for line in lines) if lines else "    " + empty
    return "{}\n{}".format(title, body)


def failure_diagnostics():
    """A readable dump of the head-end's PCEP and policy state plus the
    mock PCE log, appended to the assertion message so that a CI failure
    explains itself without needing the archived logs."""

    tgen = get_topogen()
    rt1 = tgen.gears["rt1"]

    sections = [
        _diag_section("routers", [tgen.routers_have_failure() or "all running"])
    ]

    for cmd in [
        "show sr-te pcep session",
        "show sr-te policy",
        "show zebra client summary",
    ]:
        lines = rt1.vtysh_cmd(cmd).splitlines()
        if len(lines) > 30:
            lines = lines[:30] + ["... ({} more lines)".format(len(lines) - 30)]
        sections.append(_diag_section("vtysh -c '{}'".format(cmd), lines))

    sections.append(
        _diag_section(
            "mock PCE log (last 40 lines)",
            mock_pce_log_text().splitlines()[-40:],
            empty="(empty)",
        )
    )

    rule = "=" * 64
    return "\n\n{0}\nDIAGNOSTICS\n{0}\n\n{1}\n{0}".format(rule, "\n\n".join(sections))


def check_policy_count(expected):
    "Check the number of Active SR-TE policies on RT1"

    tgen = get_topogen()
    active = tgen.gears["rt1"].vtysh_cmd("show sr-te policy").count("Active")
    if active != expected:
        return "expected {} Active policies, have {}".format(expected, active)
    return None


def policy_colors():
    "Each SR-TE policy on RT1 by name: (color, is Active)"

    output = get_topogen().gears["rt1"].vtysh_cmd("show sr-te policy")
    policies = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 5 and fields[4] in ("Active", "Inactive"):
            if fields[1].isdigit():
                policies[fields[2]] = (int(fields[1]), fields[4] == "Active")
    return policies


def base_color(v6=False):
    "The color of the family's initial policy"

    return policy_colors()["test-steer-v6" if v6 else "test-steer"][0]


def steering_colors(v6=False):
    """The SR-TE colors of RT1's steering route for the family (None if
    absent).  The route's nexthops are recursive (endpoint via endpoint,
    resolved through the policy); zebra's JSON flattens each recursive
    parent and its resolved nexthop into the same array, so read only
    the parents."""

    prefix = PREFIX6 if v6 else PREFIX
    show_cmd = "show ipv6 route" if v6 else "show ip route"
    tgen = get_topogen()
    output = json.loads(
        tgen.gears["rt1"].vtysh_cmd("{} {} json".format(show_cmd, prefix))
    )
    routes = [
        route for route in output.get(prefix, []) if route.get("protocol") == "srte"
    ]
    if not routes:
        return None
    nexthops = routes[0].get("nexthops", [])
    return sorted(nh.get("srteColor") for nh in nexthops if nh.get("recursive"))


def ecmp_max():
    "zebra's runtime multipath limit, which caps the route's nexthops"

    tgen = get_topogen()
    output = tgen.gears["rt1"].vtysh_cmd("show zebra")
    match = re.search(r"ECMP Maximum\s*\|?\s*(\d+)", output)
    assert match is not None, "cannot read ECMP Maximum from 'show zebra'"
    return int(match.group(1))


def check_steering_colors(colors, v6=False):
    "Check the family's steering route carries the lowest colors, up to the cap"

    prefix = PREFIX6 if v6 else PREFIX
    expected = sorted(colors)[: ecmp_max()]
    have = steering_colors(v6)
    if have != expected:
        return "expected colors {} on {}, have {}".format(
            short_colors(expected), prefix, short_colors(have)
        )
    return None


def short_colors(colors):
    "A short form of a color list for failure messages"

    if colors is None or len(colors) <= 6:
        return colors
    return "{} colors {}..{}".format(len(colors), colors[:3], colors[-3:])


def churn_colors(count, v6=False):
    "The colors of the family's initial policy and its first count churn ones"

    churn_base = CHURN_COLOR_BASE6 if v6 else CHURN_COLOR_BASE
    return [base_color(v6)] + [churn_base + i for i in range(count)]


def check_churn_colors_both(count):
    "Check both families' steering routes after count churn policies each"

    result = check_steering_colors(churn_colors(count, v6=False), v6=False)
    if result is not None:
        return result

    return check_steering_colors(churn_colors(count, v6=True), v6=True)


def test_policy_churn_scale():
    "Initiate CHURN_COUNT extra policies per family for the endpoints"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info(
        "initiating %u churn policies each for %s and %s",
        CHURN_COUNT,
        ENDPOINT,
        ENDPOINT6,
    )
    for i in range(CHURN_COUNT):
        churn_add(i, v6=False)
        churn_add(i, v6=True)

    # 2 initial policies + CHURN_COUNT churn ones per family
    check = lambda: check_policy_count(2 + 2 * CHURN_COUNT)
    _, result = topotest.run_and_expect(check, None, count=180, wait=1)
    if result is not None:
        print_pce_log()
        result += failure_diagnostics()
    assert result is None, "churn policies never came up: {}".format(result)

    # Each endpoint now has 1 + CHURN_COUNT policies; its steering route
    # aggregates one colored nexthop per policy, capped at the multipath
    # limit (colors beyond it are logged and unrepresented).
    check = lambda: check_churn_colors_both(CHURN_COUNT)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "steering route wrong after churn add: {}".format(result)


def test_policy_churn_remove_readd():
    "Remove a subset, re-add some of it, then remove all churn policies"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Remove the first 40 churn policies of each family.
    logger.info("removing 40 churn policies per family")
    for i in range(40):
        pce_command("remove {}".format(churn_name(i, v6=False)))
        pce_command("remove {}".format(churn_name(i, v6=True)))

    check = lambda: check_policy_count(2 + 2 * (CHURN_COUNT - 40))
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "churn remove failed: {}".format(result)

    # Re-add 20 of them per family (same names, same colors): pathd
    # hands back the PLSP-IDs it retained for these keys.
    logger.info("re-adding 20 churn policies per family")
    for i in range(20):
        churn_add(i, v6=False)
        churn_add(i, v6=True)

    check = lambda: check_policy_count(2 + 2 * (CHURN_COUNT - 40 + 20))
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "churn re-add failed: {}".format(result)

    # Remove every churn policy; only the two initial ones remain, and
    # both steering routes must collapse back to a single nexthop.
    logger.info("removing all churn policies")
    for v6 in (False, True):
        for i in range(20):
            pce_command("remove {}".format(churn_name(i, v6)))
        for i in range(40, CHURN_COUNT):
            pce_command("remove {}".format(churn_name(i, v6)))

    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=120, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "churn teardown failed: {}".format(result)

    check = lambda: check_churn_colors_both(0)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "steering route wrong after churn teardown: {}".format(
        result
    )


def pathd_log_text():
    "RT1's pathd log so far"

    tgen = get_topogen()
    with open(os.path.join(tgen.logdir, "rt1", "pathd.log")) as log:
        return log.read()


def test_steering_route_multipath_cap():
    "One policy more than the multipath limit: the highest color waits"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    cap = ecmp_max()
    names = ["cap-{}".format(i) for i in range(cap)]
    colors = [base_color()] + [CAP_COLOR_BASE + i for i in range(cap)]

    logger.info(
        "initiating %u policies for %s (multipath limit %u)", cap, ENDPOINT, cap
    )
    for i, name in enumerate(names):
        pce_command("add {},{},{},{}".format(ENDPOINT, LABEL, name, CAP_COLOR_BASE + i))

    check = lambda: check_policy_count(2 + cap)
    _, result = topotest.run_and_expect(check, None, count=300, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "cap policies never came up: {}".format(result)

    # The route carries the lowest cap colors; pathd logs the one left out
    check = lambda: check_steering_colors(colors)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "steering route wrong at the cap: {}".format(result)
    left_out = "policy color {} (and higher) not represented".format(
        CAP_COLOR_BASE + cap - 1
    )
    assert left_out in pathd_log_text(), "pathd did not log the cap"

    # An included color goes: the color left out takes its place
    logger.info("removing an included color")
    pce_command("remove {}".format(names[0]))
    colors.remove(CAP_COLOR_BASE)
    check = lambda: check_steering_colors(colors)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "left out color not promoted: {}".format(result)

    logger.info("removing the cap policies")
    for name in names[1:]:
        pce_command("remove {}".format(name))
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=300, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "cap teardown failed: {}".format(result)

    check = lambda: check_steering_colors([base_color()])
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "steering route wrong after cap teardown: {}".format(result)


def test_steering_route_failed_replace():
    "A policy zebra cannot replace leaves the route; its sibling color stays"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    base = base_color()
    logger.info("initiating a sibling policy for %s", ENDPOINT)
    pce_command("add {},{},sibling,{}".format(ENDPOINT, LABEL, SIBLING_COLOR))
    check = lambda: check_steering_colors([base, SIBLING_COLOR])
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "sibling not in the steering route: {}".format(result)

    # zebra cannot resolve the new first label, so it reports the policy
    # down while pathd has it GOING_UP
    logger.info("replacing test-steer with unresolvable label %u", UNUSED_LABEL)
    pce_command("update test-steer,{}".format(UNUSED_LABEL))

    def check_replace_failed():
        if policy_colors()["test-steer"][1]:
            return "test-steer still Active"
        return check_steering_colors([SIBLING_COLOR])

    _, result = topotest.run_and_expect(check_replace_failed, None, count=60, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "failed replace not withdrawn: {}".format(result)

    logger.info("replacing test-steer with label %u again", LABEL)
    pce_command("update test-steer,{}".format(LABEL))

    def check_replace_ok():
        if not policy_colors()["test-steer"][1]:
            return "test-steer not Active"
        return check_steering_colors([base, SIBLING_COLOR])

    _, result = topotest.run_and_expect(check_replace_ok, None, count=60, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "valid replace not reinstalled: {}".format(result)

    pce_command("remove sibling")
    check = lambda: check_steering_colors([base])
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "sibling not removed: {}".format(result)


def test_pcupd_unknown_plsp_id():
    "A PCUpd for a PLSP-ID pathd never reported gets PCErr 19/3"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pce_command("update-plsp {},{}".format(UNKNOWN_PLSP_ID, LABEL))

    # RFC 8231 section 5.8.3, with the SRP-ID of the PCUpd
    def check_error():
        log = mock_pce_log_text()
        sent = re.findall(
            r"UPDATE-PLSP-SENT plsp-id={} srp=(\d+)".format(UNKNOWN_PLSP_ID), log
        )
        if not sent:
            return "mock PCE did not send the PCUpd"
        if "RECV-ERROR type=19 value=3 srp={}\n".format(sent[-1]) not in log:
            return "no PCErr 19/3 for SRP-ID {}".format(sent[-1])
        return None

    _, result = topotest.run_and_expect(check_error, None, count=30, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, result

    # The session and its policies are kept
    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, "policies changed: {}".format(result)
    check = lambda: check_steering_route(True)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, "steering route changed: {}".format(result)


def test_pce_restart():
    "Kill and restart the PCE; policies must re-establish"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for round_num in range(2):
        logger.info("killing the PCE (round %d)", round_num)
        kill_pce()

        # Flap the link while the session is down: the policy status
        # reports this fires have no session to be sent on, which is
        # exactly the path that used to leak the formatted messages.
        tgen.gears["rt2"].vtysh_cmd(
            """
            configure terminal
             interface eth-rt1
              shutdown
            """
        )
        check = lambda: check_steering_route(False)
        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, "policy did not go down: {}".format(result)

        tgen.gears["rt2"].vtysh_cmd(
            """
            configure terminal
             interface eth-rt1
              no shutdown
            """
        )
        _, result = topotest.run_and_expect(
            check_label_installed, None, count=60, wait=1
        )
        assert result is None, "link did not come back: {}".format(result)

        logger.info("restarting the PCE (round %d)", round_num)
        initiated = mock_pce_log_text().count("INITIATE-SENT")
        PCE_GEN[0] += 1
        start_pce()

        # The new instance only initiates its two base policies once
        # pathd has connected to it and completed state sync, so this
        # proves a fresh session rather than policies kept from the old.
        def check_new_session():
            sent = mock_pce_log_text().count("INITIATE-SENT") - initiated
            if sent < 2:
                return "new PCE sent {} of 2 base policies".format(sent)
            return None

        _, result = topotest.run_and_expect(check_new_session, None, count=120, wait=1)
        if result is not None:
            print_pce_log()
        assert result is None, "PCE session did not re-establish: {}".format(result)

        # Whether pathd kept or timed out the old policies, it must
        # converge back to exactly the two of them Active.
        check = lambda: check_policy_count(2)
        _, result = topotest.run_and_expect(check, None, count=90, wait=1)
        if result is not None:
            print_pce_log()
        assert result is None, "policies did not re-establish: {}".format(result)

    # The steering routes must have survived the whole exercise.
    check = lambda: check_steering_route(True)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "steering route missing after restarts: {}".format(result)


def move_pce(port):
    "Point PCE1 at another port of the scripted PCE host"

    get_topogen().gears["rt1"].vtysh_cmd(
        """
        configure terminal
         segment-routing
          traffic-eng
           pcep
            pce PCE1
             address ip 127.0.0.1 port {}
        """.format(
            port
        )
    )


def check_moved_session(log, port):
    "One PCE session, to the given port, that the PCE at log saw open"

    tgen = get_topogen()
    output = tgen.gears["rt1"].vtysh_cmd("show sr-te pcep session json", isjson=True)
    sessions = [
        s for s in output.get("pcepSessions", []) if s.get("sessionStatus") == "UP"
    ]
    if len(sessions) != 1 or sessions[0].get("pcePort") != port:
        return "expected one session to port {}: {}".format(port, sessions)
    try:
        with open(log) as text:
            if "RECV-OPEN" not in text.read():
                return "PCE on port {} saw no Open".format(port)
    except IOError:
        return "PCE on port {} has not started".format(port)
    return None


def test_pce_address_change():
    "Moving the PCE to a new port replaces its session"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    moved_log = os.path.join(tgen.logdir, "rt1", "mock_pce_moved.log")
    ended = mock_pce_log_text().count("SESSION-END")
    moved = start_pce(4190, "mock_pce_moved.log")
    try:
        move_pce(4190)
        check = lambda: check_moved_session(moved_log, 4190)
        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, result
        check = lambda: mock_pce_log_text().count("SESSION-END") > ended
        _, result = topotest.run_and_expect(check, True, count=30, wait=1)
        assert result, "the session to the old port is still open"
    finally:
        move_pce(4189)
        moved.terminate()
        moved.wait()

    check = lambda: check_policy_count(2)
    _, result = topotest.run_and_expect(check, None, count=90, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "policies did not return: {}".format(result)


def test_steering_route_withdrawn_on_policy_delete():
    "The PCE deletes the last policy per endpoint; the steering route goes"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # The churn teardown left only the initial policies, still steering
    check = lambda: check_steering_route(True)
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, "steering route missing before delete: {}".format(result)

    logger.info("removing test-steer and test-steer-v6")
    pce_command("remove test-steer")
    pce_command("remove test-steer-v6")

    check = lambda: check_policy_count(0)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    if result is not None:
        print_pce_log()
    assert result is None, "policies not deleted: {}".format(result)

    check = lambda: check_steering_route(False)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "steering route not withdrawn: {}".format(result)


def test_inflight_shutdown():
    "Leave PCInitiates in flight for the module teardown to race"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Deliberately no waiting: the module teardown races these
    # in-flight creations, and the teardown memory check is the
    # detector for anything they leak.
    logger.info("firing in-flight PCInitiates and ending immediately")
    for i in range(5):
        pce_command("add {},{},inflight-{},475{}".format(ENDPOINT, LABEL, i, i))

    # Wait only until the mock has put them on the wire, not until pathd
    # installs them, so the teardown still races their processing.
    def check_sent():
        sent = len(re.findall(r"ADD-SENT .*name=inflight-", mock_pce_log_text()))
        if sent < 5:
            return "mock PCE sent {} of 5 in-flight PCInitiates".format(sent)
        return None

    _, result = topotest.run_and_expect(check_sent, None, count=40, wait=0.25)
    assert result is None, result


def test_memory_leak():
    "Run the memory leak test and report results."

    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
