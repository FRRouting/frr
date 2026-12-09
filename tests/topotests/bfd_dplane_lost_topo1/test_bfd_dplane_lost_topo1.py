#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bfd_dplane_lost_topo1.py
#
# Copyright (c) 2026 by Ruben Herold
#

"""
Test that bfdd survives a data plane connection that dies while bfdd sends.

The listener that stands in for the data plane sends bfdd a burst of
ECHO_REQUESTs, which bfdd answers inside the message handler, does not read the
answers, and closes the connection after a while. The send buffers are small, so
bfdd is sending when the connection dies. bfdd has to survive and connect
again.
"""

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bfdd]

DPLANE_PORT = 50700
# Seconds the first connection is not read before the listener closes it.
STALL = 8
WMEM = "/proc/sys/net/ipv4/tcp_wmem"


def setup_module(mod):
    topodef = {"s1": ("r1",)}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]

    # A small send buffer, in r1's namespace only, so that bfdd's output fills
    # up. Where the setting is not per namespace this must not touch the host.
    with open(WMEM) as f:
        before = f.read()
    r1.run("sysctl -w net.ipv4.tcp_wmem='4096 4096 8192'")
    with open(WMEM) as f:
        after = f.read()
    if before != after:
        with open(WMEM, "w") as f:
            f.write(before)
        tgen.stop_topology()
        pytest.skip("net.ipv4.tcp_wmem is not per network namespace here")

    # It has to be set in r1: with the usual large buffer the answers fit and
    # bfdd never gets stuck sending them.
    if r1.run("cat {}".format(WMEM)).split() != ["4096", "4096", "8192"]:
        tgen.stop_topology()
        pytest.skip("could not set net.ipv4.tcp_wmem in r1")

    dump_file = os.path.join(r1.gearlogdir, "bfd_dplane.data")

    # The listener has to be accepting before bfdd starts, since bfdd
    # connects to it as a client.
    r1.load_frr_config(
        daemons=[
            (
                TopoRouter.RD_BFD_DPLANE_LISTENER,
                "-p {} -S {} -z {}".format(DPLANE_PORT, STALL, dump_file),
            ),
            (TopoRouter.RD_ZEBRA, None),
            (
                TopoRouter.RD_BFD,
                "--dplaneaddr ipv4c:127.0.0.1:{}".format(DPLANE_PORT),
            ),
        ],
    )

    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _listener_pid():
    router = get_topogen().gears["r1"]
    pid_file = os.path.join(router.gearlogdir, "bfd_dplane_listener.pid")
    try:
        with open(pid_file) as f:
            return f.read().strip()
    except FileNotFoundError:
        return None


def _listener_dump():
    """Ask the listener to write its state out, and return it.

    The old file is removed first and the new one is complete when it ends with
    the marker: waiting for the modification time to change is not enough, two
    dumps a few milliseconds apart can get the same one on some file systems.
    """
    router = get_topogen().gears["r1"]
    dump_file = os.path.join(router.gearlogdir, "bfd_dplane.data")

    pid = _listener_pid()
    if pid is None:
        return ""

    try:
        os.unlink(dump_file)
    except FileNotFoundError:
        pass

    router.run("kill -SIGUSR1 {}".format(pid))

    dump = []

    def complete():
        try:
            with open(dump_file) as f:
                dump[:] = [f.read()]
        except FileNotFoundError:
            return False
        return dump[0].rstrip().endswith("====")

    topotest.run_and_expect(complete, True, count=50, wait=0.1)
    return dump[0] if dump else ""


def _connections():
    m = re.search(r"^Connections accepted: (\d+)$", _listener_dump(), re.M)
    return int(m.group(1)) if m else None


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def test_connection_comes_again():
    "After the data plane's connection died, bfdd connects again."
    _skip_on_failure()

    _, result = topotest.run_and_expect(_connections, 2, count=60, wait=1)
    assert result == 2, "connections the listener accepted: got {}".format(result)


def test_bfdd_alive():
    "bfdd runs and answers."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]

    def peers():
        return json.loads(r1.vtysh_cmd("show bfd peers brief json"))

    _, result = topotest.run_and_expect(peers, [], count=30, wait=1)
    assert result == [], "bfdd does not answer: {}".format(result)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
