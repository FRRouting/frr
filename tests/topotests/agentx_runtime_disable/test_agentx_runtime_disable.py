#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (C) 2026 NVIDIA Corporation
#

"""
Test "no agentx" and "agentx" at runtime.

"no agentx" must close the AgentX session to snmpd in every daemon loaded
with the SNMP module, stop the AgentX pings and reconnect attempts, and stop
SNMP notifications. "agentx" must reconnect and register the MIBs again
without a restart. Both must work any number of times, whatever state snmpd
is in, and from frr-reload.py.

snmpd is paused with SIGSTOP to see whether a daemon still talks to it: a
daemon that pings a paused snmpd logs the ping failure and then its
reconnect attempts.

Turning AgentX off in one daemon, or stopping one, must leave the other
daemons' sessions and MIBs alone. Daemons without the SNMP module (r2)
must accept both commands, since vtysh sends them to every daemon.
"""

import datetime
import os
import re
import shlex
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import start_router_daemons
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.ospfd,
    pytest.mark.ospf6d,
    pytest.mark.snmp,
]

SNMP_DAEMONS = ["zebra", "bgpd", "ospfd", "ospf6d"]
PING_INTERVAL = 5
# Two pings, plus the 1 s granularity of the AgentX alarms.
QUIET_WAIT = 2 * PING_INTERVAL + 2
PEER = "192.0.2.2"
FRR_RELOAD = "/usr/lib/frr/frr-reload.py"

# Objects served only by the daemon's AgentX registration, never by snmpd.
DAEMON_OIDS = {
    "zebra": ("IP-FORWARD-MIB::ipForwardNumber.0", "Gauge32:"),
    "bgpd": ("BGP4-MIB::bgpVersion.0", "10"),
    "ospfd": ("OSPF-MIB::ospfVersionNumber.0", "version2(2)"),
    "ospf6d": ("OSPFV3-MIB::ospfv3VersionNumber.0", "version3(3)"),
}

# net-snmp warnings logged through FRR when the subagent talks to snmpd.
# Its debug messages are not used: some net-snmp builds do not print them.
PING_FAILED = "failed to respond to ping"
CONNECT_FAILED = "Failed to connect to the agentx master agent"
# Event loop timers the AgentX code arms: net-snmp alarms and the trap drain.
AGENTX_TIMERS = ("agentx_timeout", "agentx_trap_flush")
TRAP_MTYPE = "AgentX pending SNMP notification"
# Logged when the AgentX read handler works on a closed session fd.
FD_ERRORS = (
    "Failed to set snmp fd back to original settings",
    "Failed to set snmp fd non blocking",
    "Failed to get FD settings",
)
CRASH = re.compile(r"Received signal \d+ at|Backtrace for")
# A vty command in a daemon log ("log commands"): time, vty, command.
CMD_LOG = re.compile(
    r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6}) .*\b(vty\[\d+\])@\S*# (.*?)\s*$"
)
# Sent right after "no agentx" so its log line shows when that one ended.
END_MARK = "do show agentx status json"
# "no agentx" sends nothing to snmpd, so it takes milliseconds.
DISABLE_MAX = 0.5

# Filled by test_agentx_connected, compared after every later toggle.
baseline = {}


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    if not os.path.isfile("/usr/sbin/snmpd"):
        pytest.skip("SNMP not installed - skipping")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        [
            (TopoRouter.RD_ZEBRA, "-M snmp"),
            (TopoRouter.RD_BGP, "-M snmp"),
            (TopoRouter.RD_OSPF, "-M snmp"),
            (TopoRouter.RD_OSPF6, "-M snmp"),
        ],
    )
    r1.load_config(
        TopoRouter.RD_SNMP,
        os.path.join(CWD, "r1/snmpd.conf"),
        "-Le -Ivacm_conf,usmConf,iquery -V -DAgentX",
    )
    # Read by the daemons' net-snmp at "agentx", after load_config() wrote it.
    r1.cmd('echo "agentxPingInterval {}" >> /etc/snmp/frr.conf'.format(PING_INTERVAL))

    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "r2/frr.conf"),
        [(TopoRouter.RD_ZEBRA, ""), (TopoRouter.RD_BGP, "")],
    )

    tgen.start_router()


def teardown_module(mod):
    r1 = get_topogen().gears["r1"]
    # A paused snmpd would not exit on the teardown SIGTERM.
    _snmpd_signal(r1, "CONT")
    get_topogen().stop_topology()


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def _pid(router, daemon):
    return router.cmd("cat /var/run/frr/{}.pid 2>/dev/null".format(daemon)).strip()


def _running(router, pid):
    # An exited process stays a zombie until reaped; kill -0 still finds it.
    state = router.cmd("ps -o stat= -p {} 2>/dev/null".format(pid)).strip()
    return state != "" and not state.startswith("Z")


def _snmpd_signal(router, sig):
    pid = _pid(router, "snmpd")
    if pid:
        router.cmd("kill -{} {}".format(sig, pid))


def _snmpd_kill(router):
    pid = _pid(router, "snmpd")
    assert pid, "snmpd is not running"
    router.cmd("kill -CONT {0}; kill -TERM {0}".format(pid))

    def _gone():
        return "up" if _running(router, pid) else None

    _, result = topotest.run_and_expect(_gone, None, count=30, wait=0.5)
    assert result is None, "snmpd did not exit"


def _snmpd_start(router):
    # Starting a daemon re-applies frr.conf, which would run "agentx" again.
    skip = router.net.skip_unified_vtysh
    router.net.skip_unified_vtysh = True
    try:
        router.startDaemons(["snmpd"])
    finally:
        router.net.skip_unified_vtysh = skip
    assert _pid(router, "snmpd"), "snmpd did not start"


def _status(router):
    return router.vtysh_cmd("show agentx status json", isjson=True)


def _check_status(router, enabled, connected):
    output = _status(router)
    expected = {
        d: {"moduleLoaded": True, "enabled": enabled, "connected": connected}
        for d in SNMP_DAEMONS
    }
    return topotest.json_cmp(output, expected)


def _wait_status(router, enabled, connected, count=60):
    _, result = topotest.run_and_expect(
        lambda: _check_status(router, enabled, connected), None, count=count, wait=1
    )
    assert result is None, "AgentX status not enabled={} connected={}: {}".format(
        enabled, connected, result
    )


def _wait_one_off(router, daemon, others, count=15):
    "daemon is disabled and disconnected, every daemon in others connected."
    expected = {daemon: {"enabled": False, "connected": False}}
    expected.update({d: {"enabled": True, "connected": True} for d in others})
    _, result = topotest.run_and_expect(
        lambda: topotest.json_cmp(_status(router), expected), None, count=count, wait=1
    )
    assert result is None, "{} not alone disabled: {}".format(daemon, result)


def _socket_fds(router, daemons):
    status = _status(router)
    return {d: status[d]["socketFd"] for d in daemons}


def _vtysh_config(router, commands, daemon=None):
    """
    Run config commands in one vtysh call. Returns its exit code and
    output: vtysh exits non-zero when a command fails.
    """
    args = ["vtysh"]
    if daemon:
        args += ["-d", daemon]
    for cmd in ["configure terminal"] + commands:
        args += ["-c", cmd]
    rc, out, err = router.net.cmd_status(
        " ".join(shlex.quote(a) for a in args), warn=False
    )
    return rc, (out + err).strip()


def _sigterm(router, daemon):
    "Stop daemon the way systemd does and wait for it to exit."
    pid = _pid(router, daemon)
    assert pid, "{} is not running".format(daemon)
    router.cmd("kill -TERM {}".format(pid))

    def _gone():
        return "up" if _running(router, pid) else None

    _, result = topotest.run_and_expect(_gone, None, count=30, wait=0.5)
    assert result is None, "{} did not exit on SIGTERM".format(daemon)


def _snmpget(router, oid):
    return router.cmd("snmpget -v2c -c public -t 1 -r 1 127.0.0.1 {}".format(oid))


def _check_mibs(router, registered):
    "registered is a bool for every daemon, or the set of daemons served."
    for daemon, (oid, value) in DAEMON_OIDS.items():
        served = registered if isinstance(registered, bool) else daemon in registered
        out = _snmpget(router, oid)
        if served and value not in out:
            return "{} {} not served: {}".format(daemon, oid, out.strip())
        if not served and "No Such Object" not in out:
            return "{} {} still served: {}".format(daemon, oid, out.strip())
    return None


def _wait_mibs(router, registered, count=30):
    _, result = topotest.run_and_expect(
        lambda: _check_mibs(router, registered), None, count=count, wait=1
    )
    assert result is None, result


def _log_offsets(router):
    return {d: len(router.net.getLog("log", d)) for d in SNMP_DAEMONS}


def _new_log(router, offsets, daemon):
    return router.net.getLog("log", daemon)[offsets[daemon] :]


def _assert_quiet(router, offsets, daemons=SNMP_DAEMONS):
    "No daemon pinged snmpd or tried to reconnect since offsets."
    for daemon in daemons:
        log = _new_log(router, offsets, daemon)
        assert PING_FAILED not in log, "{} still pings snmpd".format(daemon)
        assert CONNECT_FAILED not in log, "{} still reconnects to snmpd".format(daemon)


def _wait_quiet(router, offsets, seconds, daemons=SNMP_DAEMONS):
    "For seconds, no daemon pings snmpd or tries to reconnect."

    def _noisy():
        for daemon in daemons:
            log = _new_log(router, offsets, daemon)
            if PING_FAILED in log or CONNECT_FAILED in log:
                return True
        return False

    _, noisy = topotest.run_and_expect(_noisy, True, count=seconds, wait=1)
    if noisy:
        _assert_quiet(router, offsets, daemons)


def _wait_stays_off(router, seconds):
    "For seconds, every SNMP daemon stays disabled and disconnected."
    _, changed = topotest.run_and_expect(
        lambda: _check_status(router, False, False) is not None,
        True,
        count=seconds,
        wait=1,
    )
    assert not changed, "AgentX came back: {}".format(
        _check_status(router, False, False)
    )


def _wait_ping_failed(router, offsets):
    "Every daemon pinged the paused snmpd and noticed it does not answer."

    def _ping_failed():
        for daemon in SNMP_DAEMONS:
            if PING_FAILED not in _new_log(router, offsets, daemon):
                return "{} has not failed a ping yet".format(daemon)
        return None

    _, result = topotest.run_and_expect(_ping_failed, None, count=15, wait=1)
    assert result is None, result


def _bgp_established():
    r1 = get_topogen().gears["r1"]
    output = r1.vtysh_cmd("show bgp summary json", isjson=True)
    expected = {"ipv4Unicast": {"peers": {PEER: {"state": "Established"}}}}
    return topotest.json_cmp(output, expected)


def _wait_bgp():
    _, result = topotest.run_and_expect(_bgp_established, None, count=60, wait=1)
    assert result is None, "BGP session to {} not established".format(PEER)


def _flap_peer(router):
    """Reset the peer and wait for it to come back: queues BGP traps."""
    router.vtysh_cmd("clear bgp {}".format(PEER))
    _wait_bgp()


def _assert_traps(router, sent):
    "Flap the peer; bgpd sends both traps to snmpd, or queues none at all."
    offsets = _log_offsets(router)
    _flap_peer(router)
    if not sent:
        log = _new_log(router, offsets, "bgpd")
        assert "AgentX: queue trap" not in log, "bgpd queued a trap while disabled"
        assert _status(router)["bgpd"]["pendingNotifications"] == 0
        return

    def _trap_sent():
        log = _new_log(router, offsets, "bgpd")
        for trap in ("bgpBackwardTransNotification", "bgpEstablishedNotification"):
            if not re.search("AgentX: send trap to snmpd BGP4-MIB::" + trap, log):
                return "bgpd did not send {} to snmpd".format(trap)
        return None

    _, result = topotest.run_and_expect(_trap_sent, None, count=20, wait=1)
    assert result is None, result


def _running_has_agentx(router, daemon):
    running = router.vtysh_cmd("show running-config {}".format(daemon))
    return "agentx" in [line.strip() for line in running.splitlines()]


def _set_agentx(router, enable):
    start = time.monotonic()
    router.vtysh_cmd("configure terminal\n{}agentx".format("" if enable else "no "))
    return time.monotonic() - start


def _disable_timed(router):
    """
    "no agentx" in each SNMP daemon. Returns how long each spent running
    it, from its command log: the "no agentx" line to the next command of
    the same vty. With snmpd paused, a daemon whose own AgentX ping was
    already waiting for snmpd reads the command only once net-snmp gives
    up; that wait is net-snmp's and is not counted.
    """
    took = {}
    for daemon in SNMP_DAEMONS:
        offsets = _log_offsets(router)
        rc, out = _vtysh_config(router, ["no agentx", END_MARK], daemon=daemon)
        assert rc == 0, "{} no agentx: rc {} {}".format(daemon, rc, out)
        start = vty = None
        for line in _new_log(router, offsets, daemon).splitlines():
            m = CMD_LOG.match(line)
            if not m:
                continue
            when = datetime.datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S.%f")
            if start is None:
                if m.group(3) == "no agentx":
                    start, vty = when, m.group(2)
            elif m.group(2) == vty and m.group(3).endswith(END_MARK[3:]):
                took[daemon] = (when - start).total_seconds()
                break
        assert daemon in took, "{}: no agentx and the next command not logged".format(
            daemon
        )
    return took


def _assert_disable_fast(router):
    for daemon, took in _disable_timed(router).items():
        logger.info("%s ran no agentx in %.6fs", daemon, took)
        assert (
            took < DISABLE_MAX
        ), "{}: no agentx took {:.3f}s with snmpd paused".format(daemon, took)


def _fd_count(router, daemon):
    pid = _pid(router, daemon)
    return int(router.cmd("ls /proc/{}/fd | wc -l".format(pid)).strip())


def _timers(router, daemon):
    out = router.vtysh_cmd("show event timers", daemon=daemon)
    return [t for t in AGENTX_TIMERS if t in out]


def _polled(router, daemon):
    "Number of fds the daemon polls for net-snmp."
    out = router.vtysh_cmd("show event poll", daemon=daemon)
    return out.count("agentx_read")


def _trap_mtype(router, daemon):
    "Allocated AgentX trap queue items, 0 when the MTYPE is not listed."
    out = router.vtysh_cmd("show memory", daemon=daemon)
    m = re.search(re.escape(TRAP_MTYPE) + r"\s*:\s*(\d+)", out)
    return int(m.group(1)) if m else 0


def _rss_kb(router, daemon):
    out = router.cmd("grep VmRSS /proc/{}/status".format(_pid(router, daemon)))
    return int(out.split()[1])


def _snapshot(router):
    return {
        d: {"fds": _fd_count(router, d), "polled": _polled(router, d)}
        for d in SNMP_DAEMONS
    }


def _assert_state(router, enabled):
    """
    Full check of one state, in every SNMP daemon: status, running-config,
    MIB registration in snmpd, event loop timers and polled fds, file
    descriptors and the trap queue memory, compared with the first time
    that state was seen.
    """
    _wait_status(router, enabled, enabled)
    _wait_mibs(router, enabled)
    _wait_bgp()
    key = "enabled" if enabled else "disabled"
    snap = _snapshot(router)
    baseline.setdefault(key, snap)

    for daemon in SNMP_DAEMONS:
        assert _running_has_agentx(router, daemon) == enabled, daemon
        status = _status(router)[daemon]
        assert ("socketFd" in status) == enabled, status
        assert status["pendingNotifications"] == 0, status
        assert _trap_mtype(router, daemon) == 0, daemon
        timers = _timers(router, daemon)
        if enabled:
            # The ping alarm keeps the net-snmp timer armed.
            assert "agentx_timeout" in timers, "{}: {}".format(daemon, timers)
        else:
            assert not timers, "{} still has {}".format(daemon, timers)
        assert snap[daemon] == baseline[key][daemon], "{} {}: {} != first {}".format(
            daemon, key, snap[daemon], baseline[key][daemon]
        )

    if "enabled" in baseline and "disabled" in baseline:
        for daemon in SNMP_DAEMONS:
            # Disabled closes the master socket: one fd fewer, not polled.
            on, off = baseline["enabled"][daemon], baseline["disabled"][daemon]
            assert on["fds"] == off["fds"] + 1, "{}: {} {}".format(daemon, on, off)
            assert on["polled"] == off["polled"] + 1, "{}: {} {}".format(
                daemon, on, off
            )


def test_agentx_connected():
    "Every SNMP daemon is connected, serves its MIB and sends traps."
    r1 = _skip_on_failure()
    _assert_state(r1, True)
    _assert_traps(r1, True)


def test_agentx_without_snmp_module():
    """
    r2's daemons run without the SNMP module. vtysh sends "agentx" and
    "no agentx" to all of them, so both must succeed quietly there, from
    vtysh and per daemon, in any order and repeated.
    """
    tgen = get_topogen()
    _skip_on_failure()
    r2 = tgen.gears["r2"]

    sequence = ["agentx", "no agentx", "no agentx", "agentx", "agentx", "no agentx"]
    for daemon in (None, "zebra", "bgpd"):
        for cmd in sequence:
            rc, out = _vtysh_config(r2, [cmd], daemon=daemon)
            assert rc == 0 and not out, "r2 {} '{}': rc {} {}".format(
                daemon or "vtysh", cmd, rc, out
            )
    _wait_bgp()


def test_no_agentx_with_snmpd_paused():
    """
    "no agentx" with the session up and snmpd paused does not wait for
    snmpd, closes the session, and leaves no ping or reconnect behind. Once
    snmpd runs again it has dropped the daemons' MIBs.
    """
    r1 = _skip_on_failure()

    _snmpd_signal(r1, "STOP")
    _assert_disable_fast(r1)
    _wait_status(r1, False, False, count=15)

    # A ping sent before "no agentx" may still have failed; none after it.
    offsets = _log_offsets(r1)
    _wait_quiet(r1, offsets, QUIET_WAIT)

    _snmpd_signal(r1, "CONT")
    _assert_state(r1, False)
    # Still disconnected after snmpd is back: nothing reconnects.
    _wait_stays_off(r1, PING_INTERVAL + 1)


def test_no_traps_while_disabled():
    "A BGP peer flap queues no notification while AgentX is disabled."
    r1 = _skip_on_failure()
    _assert_traps(r1, False)


def test_agentx_reenable():
    """
    "agentx" reconnects every daemon, registers the MIBs again, arms the
    ping again and delivers BGP notifications to snmpd.
    """
    r1 = _skip_on_failure()

    _set_agentx(r1, True)
    _assert_state(r1, True)
    _assert_traps(r1, True)


def test_no_agentx_one_daemon():
    """
    "no agentx" in one daemon closes that daemon's session only. The other
    daemons keep their session (same socket, no reconnect), their MIBs and
    their traps. A second "no agentx" does nothing. "agentx" in that daemon
    reconnects only it.
    """
    r1 = _skip_on_failure()
    _assert_state(r1, True)

    for daemon in SNMP_DAEMONS:
        logger.info("disable AgentX in %s only", daemon)
        others = [d for d in SNMP_DAEMONS if d != daemon]
        fds = _socket_fds(r1, others)
        offsets = _log_offsets(r1)

        for _ in range(2):
            rc, out = _vtysh_config(r1, ["no agentx"], daemon=daemon)
            assert rc == 0 and not out, "{} no agentx: rc {} {}".format(daemon, rc, out)
        _wait_one_off(r1, daemon, others)
        _wait_mibs(r1, set(others))
        assert not _running_has_agentx(r1, daemon), daemon

        # Let the others ping snmpd at least once on their old session.
        _wait_quiet(r1, offsets, PING_INTERVAL + 2)
        assert _socket_fds(r1, others) == fds, "{}: other sessions changed".format(
            daemon
        )
        for other in others:
            assert _running_has_agentx(r1, other), other
        assert _timers(r1, daemon) == [], daemon
        assert _check_mibs(r1, set(others)) is None
        _assert_traps(r1, daemon != "bgpd")

        rc, out = _vtysh_config(r1, ["agentx"], daemon=daemon)
        assert rc == 0 and not out, "{} agentx: rc {} {}".format(daemon, rc, out)
        _assert_state(r1, True)
        assert _socket_fds(r1, others) == fds, "{}: other sessions changed".format(
            daemon
        )
        _assert_traps(r1, True)


def test_no_agentx_discards_queued_traps():
    """
    With snmpd paused while enabled, the daemons fail the ping and keep
    trying to reconnect, and bgpd holds its notifications. "no agentx" then
    stops the reconnects and discards the held notifications without
    counting them as dropped.
    """
    r1 = _skip_on_failure()

    offsets = _log_offsets(r1)
    _snmpd_signal(r1, "STOP")
    _wait_ping_failed(r1, offsets)
    _wait_status(r1, True, False, count=15)

    _flap_peer(r1)

    def _held():
        if _status(r1)["bgpd"]["pendingNotifications"] == 0:
            return "bgpd holds no notification"
        return None

    _, result = topotest.run_and_expect(_held, None, count=15, wait=1)
    assert result is None, result
    assert _trap_mtype(r1, "bgpd") > 0
    dropped = _status(r1)["bgpd"]["droppedNotifications"]

    _assert_disable_fast(r1)
    _wait_status(r1, False, False, count=15)
    status = _status(r1)["bgpd"]
    assert status["pendingNotifications"] == 0, status
    assert status["droppedNotifications"] == dropped, status

    offsets = _log_offsets(r1)
    _wait_quiet(r1, offsets, QUIET_WAIT)

    _snmpd_signal(r1, "CONT")
    _assert_state(r1, False)


def test_agentx_toggle_loop():
    """
    Ten disable / enable cycles. Every state gets the full check, and the
    traps stop and come back every time.
    """
    r1 = _skip_on_failure()

    for i in range(10):
        logger.info("toggle cycle %d", i + 1)
        _set_agentx(r1, True)
        _assert_state(r1, True)
        _assert_traps(r1, True)
        _set_agentx(r1, False)
        _assert_state(r1, False)
        _assert_traps(r1, False)


def test_agentx_ping_toggle_loop():
    """
    Three cycles with snmpd paused in each state: disabled never pings,
    and every re-enable pings again.
    """
    r1 = _skip_on_failure()

    for i in range(3):
        logger.info("ping cycle %d", i + 1)
        _set_agentx(r1, False)
        _wait_status(r1, False, False, count=15)
        offsets = _log_offsets(r1)
        _snmpd_signal(r1, "STOP")
        _wait_quiet(r1, offsets, QUIET_WAIT)
        _snmpd_signal(r1, "CONT")

        _set_agentx(r1, True)
        _wait_status(r1, True, True)
        offsets = _log_offsets(r1)
        _snmpd_signal(r1, "STOP")
        _wait_ping_failed(r1, offsets)
        _snmpd_signal(r1, "CONT")
        _assert_state(r1, True)


def test_no_agentx_after_snmpd_exit():
    """
    snmpd exits while enabled: the daemons keep trying to reconnect until
    "no agentx", then stop. A new snmpd gets no session and no MIBs.
    """
    r1 = _skip_on_failure()

    offsets = _log_offsets(r1)
    _snmpd_kill(r1)
    _wait_status(r1, True, False, count=15)

    def _reconnecting():
        for daemon in SNMP_DAEMONS:
            if CONNECT_FAILED not in _new_log(r1, offsets, daemon):
                return "{} does not try to reconnect".format(daemon)
        return None

    _, result = topotest.run_and_expect(_reconnecting, None, count=15, wait=1)
    assert result is None, result

    _set_agentx(r1, False)
    _wait_status(r1, False, False, count=15)
    offsets = _log_offsets(r1)
    _wait_quiet(r1, offsets, QUIET_WAIT)

    _snmpd_start(r1)
    _wait_stays_off(r1, PING_INTERVAL + 1)
    _assert_state(r1, False)


def test_agentx_with_snmpd_down():
    """
    "agentx" while snmpd is down returns at once and retries every ping
    interval. Once snmpd starts, every daemon connects and serves its MIB.
    """
    r1 = _skip_on_failure()

    _snmpd_kill(r1)
    offsets = _log_offsets(r1)
    elapsed = _set_agentx(r1, True)
    assert elapsed < 2, "agentx took {:.1f}s with snmpd down".format(elapsed)
    _wait_status(r1, True, False, count=15)

    def _retrying():
        for daemon in SNMP_DAEMONS:
            # The first warning is from "agentx" itself, later ones are retries.
            if _new_log(r1, offsets, daemon).count(CONNECT_FAILED) < 2:
                return "{} does not retry".format(daemon)
        return None

    _, result = topotest.run_and_expect(_retrying, None, count=15, wait=1)
    assert result is None, result

    _snmpd_start(r1)
    _assert_state(r1, True)
    _assert_traps(r1, True)


def test_agentx_rapid_toggle():
    """
    Fifty disable / enable pairs back to back from one vtysh session. The
    daemons end connected with no fd, timer, poll or memory growth.
    """
    r1 = _skip_on_failure()

    rss = {d: _rss_kb(r1, d) for d in SNMP_DAEMONS}
    r1.vtysh_cmd("configure terminal\n" + "no agentx\nagentx\n" * 50)
    _assert_state(r1, True)
    _assert_traps(r1, True)
    # AddressSanitizer keeps freed memory in quarantine, so RSS grows anyway.
    asan = "asan" in r1.cmd("ldd /usr/lib/frr/zebra")
    for daemon in SNMP_DAEMONS:
        grown = _rss_kb(r1, daemon) - rss[daemon]
        logger.info("%s RSS grew %d kB over 50 toggles", daemon, grown)
        # A leak of the net-snmp session or registrations per toggle would
        # show here; allocator noise stays far below this.
        if not asan:
            assert grown < 1024, "{} RSS grew {} kB".format(daemon, grown)


def _reload(router, conf):
    path = os.path.join(router.gearlogdir, "reload.conf")
    with open(path, "w") as f:
        f.write(conf)
    test = router.cmd("{} --test --stdout {}".format(FRR_RELOAD, path))
    rc, out, err = router.net.cmd_status(
        "{} --reload --stdout {}".format(FRR_RELOAD, path), warn=False
    )
    assert rc == 0, "frr-reload.py failed: {}\n{}".format(out, err)
    return test


def test_frr_reload():
    """
    frr-reload.py removes "agentx" from a running config that no longer has
    it, and adds it back, as a management layer does when SNMP is turned
    off and on.
    """
    r1 = _skip_on_failure()

    with open(os.path.join(CWD, "r1/frr.conf")) as f:
        conf = f.read()
    assert "\nagentx\n" in conf

    test = _reload(r1, conf.replace("\nagentx\n", "\n"))
    assert "no agentx" in test, "frr-reload.py --test does not remove agentx"
    _assert_state(r1, False)

    test = _reload(r1, conf)
    assert re.search(r"^agentx$", test, re.M), "frr-reload.py --test adds no agentx"
    _assert_state(r1, True)
    _assert_traps(r1, True)


def test_no_fd_errors():
    """
    Over every toggle and snmpd stop above, no daemon logged an error for
    its AgentX socket fd: closing the session must not leave a read event
    on a closed fd.
    """
    r1 = _skip_on_failure()

    for daemon in SNMP_DAEMONS:
        log = r1.net.getLog("log", daemon)
        for error in FD_ERRORS:
            assert error not in log, "{} logged '{}'".format(daemon, error)
        assert not CRASH.search(log), "{} crashed".format(daemon)


def test_shutdown():
    """
    A daemon with AgentX disabled and a daemon with AgentX enabled both exit
    cleanly on SIGTERM. Neither exit touches the sessions or MIBs of the
    daemons still running: zebra and ospfd keep their socket and keep
    serving their MIBs. Both daemons come back connected after a restart.
    """
    tgen = get_topogen()
    r1 = _skip_on_failure()
    _assert_state(r1, True)

    stopped = ["ospf6d", "bgpd"]
    running = [d for d in SNMP_DAEMONS if d not in stopped]
    fds = _socket_fds(r1, running)

    rc, out = _vtysh_config(r1, ["no agentx"], daemon="ospf6d")
    assert rc == 0 and not out, out
    _wait_one_off(r1, "ospf6d", [d for d in SNMP_DAEMONS if d != "ospf6d"])

    offsets = _log_offsets(r1)
    for daemon in stopped:
        _sigterm(r1, daemon)
        log = _new_log(r1, offsets, daemon)
        assert "Terminating on signal" in log, daemon
        assert not CRASH.search(log), "{} crashed on exit".format(daemon)

    expected = {d: {"enabled": True, "connected": True} for d in running}
    status = _status(r1)
    assert topotest.json_cmp(status, expected) is None, status
    for daemon in stopped:
        assert daemon not in status, status
    _wait_quiet(r1, offsets, PING_INTERVAL + 2, running)
    assert _socket_fds(r1, running) == fds, "running daemons' sessions changed"
    _wait_mibs(r1, set(running))

    start_router_daemons(tgen, "r1", stopped)
    r1.cmd("vtysh -f {}".format(os.path.join(CWD, "r1/frr.conf")))
    _wait_status(r1, True, True)
    _wait_mibs(r1, True)
    _wait_bgp()
    assert _socket_fds(r1, running) == fds, "running daemons' sessions changed"
    _assert_traps(r1, True)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
