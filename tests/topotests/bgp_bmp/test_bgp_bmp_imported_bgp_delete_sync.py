#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Deleting an imported BGP view during BMP sync must not crash bgpd."""

import os
import re
import shlex
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join("../"))
sys.path.append(os.path.join("../lib/"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

PREFIX_COUNT = 2000
VIEW_NAME = "sync_delete"

COLLECTOR_SCRIPT = """
import argparse
import os
import socket

parser = argparse.ArgumentParser()
parser.add_argument("--port", type=int, default=1789)
parser.add_argument("--ready", required=True)
parser.add_argument("--pidfile", required=True)
parser.add_argument("--log", required=True)
args = parser.parse_args()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
srv.bind(("0.0.0.0", args.port))
srv.listen(1)
with open(args.ready + ".listening", "w") as fh:
    fh.write(str(os.getpid()))

conn, addr = srv.accept()
conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
with open(args.pidfile, "w") as fh:
    fh.write(str(os.getpid()))
with open(args.log, "w") as fh:
    fh.write("accepted {} pid={}\\n".format(addr, os.getpid()))

total = 0
while True:
    data = conn.recv(65536)
    if not data:
        break
    total += len(data)
with open(args.log, "a") as fh:
    fh.write("drained {} bytes\\n".format(total))
conn.close()
srv.close()
"""


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_host("h1", ip="192.0.2.10/24", defaultRoute="via 192.0.2.1")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "bmp_imported_bgp_delete_sync/r1/frr.conf"),
        [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
    )
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _wait_until(predicate, timeout=10.0, interval=0.1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(interval)
    return predicate()


def _read_pid(h1, pidfile):
    output = h1.run(
        "if [ -f {0} ]; then cat {0}; fi".format(shlex.quote(pidfile))
    )
    for token in output.split():
        if token.isdigit():
            return int(token)
    return None


def _bgpd_log(tgen):
    logdir = os.path.join(tgen.logdir, "r1")
    output = []
    try:
        names = sorted(
            name for name in os.listdir(logdir) if name.endswith(".log")
        )
    except OSError:
        return ""
    for name in names:
        try:
            with open(os.path.join(logdir, name), errors="replace") as fh:
                output.append(fh.read())
        except OSError:
            pass
    return "\n".join(output)


def _bmp_client(r1):
    output = r1.vtysh_cmd("show bmp")
    for line in output.splitlines():
        fields = line.split()
        if (
            len(fields) >= 8
            and fields[0].startswith("192.0.2.10:")
            and re.match(r"^\d+:\d+", fields[1])
        ):
            return {
                "monsent": int(fields[2]),
                "byteq": int(fields[6]),
                "byteq_kernel": int(fields[7]),
            }
    return None


def _check_no_asan(tgen):
    assert not topotest.checkAddressSanitizerError(
        "", "r1", "bgpd", tgen.logdir
    ), "bgpd reported an AddressSanitizer failure"


def _populate_view(r1):
    commands = [
        "configure terminal",
        "router bgp 65001 view {}".format(VIEW_NAME),
        "address-family ipv4 unicast",
    ]
    commands.extend(
        "network 10.{}.{}.0/24".format(index // 256, index % 256)
        for index in range(PREFIX_COUNT)
    )
    r1.vtysh_cmd("\n".join(commands))

    def routes_ready():
        output = r1.vtysh_cmd(
            "show bgp view {} ipv4 unicast json".format(VIEW_NAME),
            isjson=True,
        )
        count = len(output.get("routes", {}))
        logger.info("BGP view %s has %d routes", VIEW_NAME, count)
        return count == PREFIX_COUNT

    assert _wait_until(routes_ready, timeout=30.0, interval=0.5), (
        "BGP view did not populate {} routes".format(PREFIX_COUNT)
    )


def test_delete_imported_bgp_during_sync():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    h1 = tgen.gears["h1"]
    _populate_view(r1)

    base_dir = os.path.join(tgen.logdir, "imported_bgp_delete_sync")
    os.makedirs(base_dir, exist_ok=True)
    ready = os.path.join(base_dir, "ready")
    pidfile = os.path.join(base_dir, "collector.pid")
    collector_log = os.path.join(base_dir, "collector.log")
    collector_err = os.path.join(base_dir, "collector.err")
    script = topotest.get_file(COLLECTOR_SCRIPT)
    with open(collector_err, "w") as err_fh:
        h1.run(
            "python3 {script} --ready {ready} --pidfile {pidfile} "
            "--log {log} &".format(
                script=shlex.quote(script),
                ready=shlex.quote(ready),
                pidfile=shlex.quote(pidfile),
                log=shlex.quote(collector_log),
            ),
            stdout=None,
            stderr=err_fh,
        )

    pid = None
    try:
        assert _wait_until(
            lambda: os.path.exists(ready + ".listening")
        ), "BMP collector did not start listening"

        r1.vtysh_cmd(
            """
configure terminal
router bgp 65001
 bmp targets bt1
  bmp monitor ipv4 unicast loc-rib
  bmp connect 192.0.2.10 port 1789 min-retry 100 max-retry 10000
"""
        )
        assert _wait_until(lambda: os.path.exists(pidfile)), (
            "BMP collector did not accept the connection"
        )
        pid = _read_pid(h1, pidfile)
        assert pid is not None, "Could not read the collector PID"
        assert _wait_until(
            lambda: "table completed (EoR) (BGP VRF default)" in _bgpd_log(tgen)
        ), "Initial default-instance BMP sync did not complete"
        assert _wait_until(
            lambda: (client := _bmp_client(r1)) is not None
            and client["byteq"] + client["byteq_kernel"] == 0
        ), "Initial BMP output did not drain"

        h1.run("kill -STOP {}".format(pid))
        assert _wait_until(
            lambda: h1.run("ps -o stat= -p {}".format(pid)).strip().startswith("T")
        ), "BMP collector did not stop"

        r1.vtysh_cmd(
            """
configure terminal
router bgp 65001
 bmp targets bt1
  bmp import-vrf-view {}
""".format(VIEW_NAME)
        )
        assert _wait_until(
            lambda: "sending table (BGP VIEW {})".format(VIEW_NAME)
            in _bgpd_log(tgen)
        ), "Imported-view BMP sync did not start"

        def sync_is_blocked():
            client = _bmp_client(r1)
            return (
                client is not None
                and 0 < client["monsent"] < PREFIX_COUNT
                and client["byteq"] + client["byteq_kernel"] > 0
                and "table completed (EoR) (BGP VIEW {})".format(VIEW_NAME)
                not in _bgpd_log(tgen)
            )

        assert _wait_until(sync_is_blocked), (
            "Imported-view sync was not blocked in progress; log:\n{}".format(
                _bgpd_log(tgen)[-8000:]
            )
        )

        r1.vtysh_cmd(
            "configure terminal\nno router bgp 65001 view {}".format(VIEW_NAME)
        )
        h1.run("kill -CONT {}".format(pid))

        def healthy_and_drained():
            status = r1.check_router_running()
            assert status == "", "bgpd became unhealthy after view deletion: {}".format(
                status
            )
            _check_no_asan(tgen)
            client = _bmp_client(r1)
            return (
                client is not None
                and client["byteq"] + client["byteq_kernel"] == 0
            )

        assert _wait_until(healthy_and_drained, timeout=15.0), (
            "BMP session did not remain responsive and drain after deletion; "
            "log:\n{}".format(_bgpd_log(tgen)[-8000:])
        )
        assert "bt1" in r1.vtysh_cmd("show bmp")
        _check_no_asan(tgen)
    finally:
        if pid is None:
            pid = _read_pid(h1, pidfile)
        if pid is not None:
            h1.run("kill -CONT {} 2>/dev/null || true".format(pid))
            h1.run("kill {} 2>/dev/null || true".format(pid))


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
