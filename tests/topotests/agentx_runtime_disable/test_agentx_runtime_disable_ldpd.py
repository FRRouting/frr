#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (C) 2026 NVIDIA Corporation
#

"""
Test "no agentx" and "agentx" at runtime in ldpd.

ldpd's AgentX sessions and its MPLS-LDP-STD-MIB registrations live in its
two child processes (lde and ldpe); the parent owns the command and
forwards it to them. vtysh does not send the agentx commands to ldpd, so
ldpd takes "agentx" from its own config file, and its runtime handler is
only reachable on its vty socket. "no agentx" there closes the children's
sessions so snmpd drops the MIB, "agentx" registers it again, and neither
restarts the children.
"""

import json
import os
import re
import shlex
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.ldpd, pytest.mark.snmp]

# mplsLdpLsrId.0, served by the ldpe child: the router-id 192.0.2.1.
LSR_ID_OID = "1.3.6.1.2.1.10.166.4.1.1.1.0"
LSR_ID = "C0 00 02 01"
CRASH = re.compile(r"Received signal \d+ at|Backtrace for")
DISABLE_LOG = "AgentX: disable subagent"
AGENTX_SOCKET = "/etc/frr/agentx"
LOAD_FAIL = "failed to load snmp"

# Talks to a daemon's vty socket the way vtysh does: each command ends with
# a NUL, each reply ends with three NULs and the command's return code.
VTY_CLIENT = r"""
import json, socket, sys

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(sys.argv[1])
replies = []
for cmd in sys.argv[2:]:
    sock.sendall(cmd.encode() + b"\0")
    data = b""
    while not (len(data) >= 4 and data[-4:-1] == b"\0\0\0"):
        chunk = sock.recv(65536)
        if not chunk:
            sys.exit("vty closed")
        data += chunk
    replies.append([data[-1], data[:-4].decode(errors="replace")])
print(json.dumps(replies))
"""


def build_topo(tgen):
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    if not os.path.isfile("/usr/sbin/snmpd"):
        pytest.skip("SNMP not installed - skipping")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "ldp/zebra.conf"))
    r1.load_config(TopoRouter.RD_LDP, os.path.join(CWD, "ldp/ldpd.conf"), "-M snmp")
    r1.load_config(
        TopoRouter.RD_SNMP,
        os.path.join(CWD, "r1/snmpd.conf"),
        "-Le -Ivacm_conf,usmConf,iquery -V -DAgentX",
    )

    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def _ldpd_vty(router, commands):
    "Run commands on ldpd's own vty. Returns [return code, output] per command."
    script = os.path.join(router.gearlogdir, "vty_client.py")
    with open(script, "w") as f:
        f.write(VTY_CLIENT)
    out = router.cmd(
        "python3 {} /var/run/frr/ldpd.vty {}".format(
            script, " ".join(shlex.quote(c) for c in commands)
        )
    )
    return json.loads(out)


def _ldpd_config(router, command):
    "Run one config command on ldpd's vty; return its code and output."
    replies = _ldpd_vty(router, ["enable", "configure terminal", command])
    for code, out in replies[:2]:
        assert code == 0, out
    return replies[2][0], replies[2][1].strip()


def _ldpd_has_agentx(router):
    code, running = _ldpd_vty(router, ["enable", "show running-config"])[1]
    assert code == 0, "show running-config: code {} {}".format(code, running)
    return "agentx" in [line.strip() for line in running.splitlines()]


def _ldpd_pids(router):
    """
    The parent pid and the sorted pids of the lde (-L) and ldpe (-E)
    children. They are forked before the parent daemonizes, so they are
    not its children by ppid.
    """
    parent = router.cmd("cat /var/run/frr/ldpd.pid 2>/dev/null").strip()
    children = sorted(router.cmd("pgrep -f 'ldpd -[LE] '").split())
    return parent, children


def _agentx_clients(router):
    "Inodes of the client sockets connected to snmpd's AgentX socket."
    out = router.cmd("ss -xn")
    return set(re.findall(re.escape(AGENTX_SOCKET) + r"\s+\d+\s+\*\s+(\d+)", out))


def _connected_pids(router, pids):
    "The pids among pids holding an AgentX connection to snmpd."
    clients = _agentx_clients(router)
    connected = set()
    for pid in pids:
        fds = router.cmd("ls -l /proc/{}/fd 2>/dev/null".format(pid))
        if any("socket:[{}]".format(inode) in fds for inode in clients):
            connected.add(pid)
    return connected


def _wait_connected(router, connected=True):
    "Wait until the parent, lde and ldpe all hold, or all lack, a session."
    parent, children = _ldpd_pids(router)
    pids = {parent, *children}

    def _check():
        have = _connected_pids(router, pids)
        want = pids if connected else set()
        return None if have == want else {"connected": sorted(have)}

    _, result = topotest.run_and_expect(_check, None, count=15, wait=1)
    assert result is None, "ldpd AgentX sessions (want {}): {}".format(
        "all" if connected else "none", result
    )


def _wait_lsr_id(router, served=True):
    def _check():
        out = router.cmd(
            "snmpget -v2c -c public -t 1 -r 1 127.0.0.1 {}".format(LSR_ID_OID)
        )
        if served:
            return None if LSR_ID in out else out.strip()
        return None if "No Such Object" in out else out.strip()

    _, result = topotest.run_and_expect(_check, None, count=30, wait=1)
    assert result is None, "mplsLdpLsrId {}: {}".format(
        "not served" if served else "still served", result
    )


def _ldpd_log(router):
    return router.net.getLog("log", "ldpd")


def test_ldpd_connected():
    "The ldpe child serves mplsLdpLsrId through AgentX."
    r1 = _skip_on_failure()
    _wait_lsr_id(r1)
    parent, children = _ldpd_pids(r1)
    assert parent and len(children) == 2, (parent, children)
    assert _ldpd_has_agentx(r1)
    _wait_connected(r1)


def test_vtysh_does_not_reach_ldpd():
    """
    vtysh sends "no agentx" to the daemons that list the command, which do
    not include ldpd: ldpd keeps "agentx" and its MIB.
    """
    r1 = _skip_on_failure()
    offset = len(_ldpd_log(r1))

    for dparam in ("", "-d ldpd "):
        rc, out, err = r1.net.cmd_status(
            "vtysh {}-c 'configure terminal' -c 'no agentx'".format(dparam),
            warn=False,
        )
        assert rc == 0, "vtysh {}no agentx: rc {} {} {}".format(dparam, rc, out, err)
    assert "no agentx" not in _ldpd_log(r1)[offset:]
    assert _ldpd_has_agentx(r1)
    _wait_lsr_id(r1)
    _wait_connected(r1)


def test_ldpd_no_agentx():
    """
    "no agentx" on ldpd's vty closes the parent's and the children's
    sessions: none of the three processes holds an AgentX socket any more,
    snmpd stops serving mplsLdpLsrId, and the children keep running. A
    second "no agentx" does nothing.
    """
    r1 = _skip_on_failure()
    pids = _ldpd_pids(r1)
    offset = len(_ldpd_log(r1))

    code, out = _ldpd_config(r1, "no agentx")
    assert code == 0 and not out, "no agentx: code {} {}".format(code, out)
    _wait_lsr_id(r1, served=False)
    _wait_connected(r1, False)
    disabled = _ldpd_log(r1)[offset:].count(DISABLE_LOG)
    assert disabled >= 1, "no disable logged"

    code, out = _ldpd_config(r1, "no agentx")
    assert code == 0 and not out, "second no agentx: code {} {}".format(code, out)
    assert _ldpd_log(r1)[offset:].count(DISABLE_LOG) == disabled
    assert not _ldpd_has_agentx(r1)
    assert _ldpd_pids(r1) == pids
    _wait_lsr_id(r1, served=False)


def test_ldpd_toggle():
    """
    Ten "agentx" / "no agentx" pairs: each "agentx" serves the MIB again and
    each "no agentx" removes it. Re-enabling must not load the SNMP module
    twice in the children, or restart them.
    """
    r1 = _skip_on_failure()
    pids = _ldpd_pids(r1)
    offset = len(_ldpd_log(r1))

    for _ in range(10):
        for cmd, served in (("agentx", True), ("no agentx", False)):
            code, out = _ldpd_config(r1, cmd)
            assert code == 0 and not out, "'{}': code {} {}".format(cmd, code, out)
            _wait_lsr_id(r1, served)
            _wait_connected(r1, served)
    code, out = _ldpd_config(r1, "agentx")
    assert code == 0 and not out, out
    assert _ldpd_has_agentx(r1)
    assert _ldpd_pids(r1) == pids
    _wait_lsr_id(r1)
    assert not CRASH.search(_ldpd_log(r1))
    assert LOAD_FAIL not in _ldpd_log(r1)[offset:]


def test_ldpd_shutdown():
    "ldpd exits cleanly on SIGTERM after the toggles, children included."
    r1 = _skip_on_failure()
    parent, children = _ldpd_pids(r1)

    code, out = _ldpd_config(r1, "no agentx")
    assert code == 0 and not out, out
    r1.cmd("kill -TERM {}".format(parent))

    def _gone():
        # An exited process stays a zombie until reaped; ps shows it as Z.
        alive = []
        for p in [parent] + children:
            state = r1.cmd("ps -o stat= -p {} 2>/dev/null".format(p)).strip()
            if state and not state.startswith("Z"):
                alive.append(p)
        return alive or None

    _, result = topotest.run_and_expect(_gone, None, count=30, wait=0.5)
    assert result is None, "ldpd processes still running: {}".format(result)
    assert not CRASH.search(_ldpd_log(r1)), "ldpd crashed on exit"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
