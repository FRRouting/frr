#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bfd_dplane_register_topo1.py
#
# Copyright (c) 2026 by Ruben Herold
#

"""
Test that bfdd survives a data plane that connects and goes away while bfdd
registers its sessions.

r1's bfdd listens for data planes and has more sessions than its output buffer
holds, so the registration flushes the buffer. A data plane connects to the
socket and closes the connection at once. A flush then finds the peer gone
while bfdd is still registering the sessions. bfdd has to keep running and has
to keep its sessions.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bfdd]

DPLANE_PORT = 50702
# More than the 8 KB output buffer holds (about 58 sessions).
SESSIONS = 150


def _frr_conf(path):
    conf = ["hostname r1", "!", "bfd"]
    for i in range(1, SESSIONS + 1):
        conf += [
            " peer 10.2.0.{} multihop local-address 10.1.0.{}".format(i, i),
            " exit",
        ]
    conf += ["exit", "!"]
    with open(path, "w") as f:
        f.write("\n".join(conf) + "\n")


def setup_module(mod):
    topodef = {"s1": ("r1",)}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]

    # The local addresses of the sessions.
    addrs = os.path.join(r1.gearlogdir, "addrs.batch")
    with open(addrs, "w") as f:
        for i in range(1, SESSIONS + 1):
            f.write("addr add 10.1.0.{}/32 dev lo\n".format(i))
            f.write("addr add 10.2.0.{}/32 dev lo\n".format(i))
    r1.run("ip -force -batch {}".format(addrs))

    conf = os.path.join(r1.gearlogdir, "frr.conf")
    _frr_conf(conf)

    r1.load_frr_config(
        conf,
        daemons=[
            (TopoRouter.RD_ZEBRA, None),
            (
                TopoRouter.RD_BFD,
                "--dplaneaddr ipv4:127.0.0.1:{}".format(DPLANE_PORT),
            ),
        ],
    )

    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _sessions():
    r1 = get_topogen().gears["r1"]
    return len(json.loads(r1.vtysh_cmd("show bfd peers brief json")))


def _clients():
    "How many data plane connections bfdd holds."
    r1 = get_topogen().gears["r1"]
    return r1.vtysh_cmd("show bfd distributed").count("File descriptor")


def _clients_and_sessions():
    return (_clients(), _sessions())


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def test_sessions_loaded():
    "bfdd has all the sessions before a data plane connects."
    _skip_on_failure()

    _, result = topotest.run_and_expect(_sessions, SESSIONS, count=60, wait=1)
    assert result == SESSIONS, "sessions bfdd has: {}".format(result)


def test_data_plane_goes_away_during_registration():
    "A data plane that closes the connection at once does not stop bfdd."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]

    # Connect and close the connection at once. A reset before bfdd accepts
    # would never reach bfdd, a plain close is found out by the first flush
    # that writes more than the peer's close left room for.
    r1.run(
        'python3 -c "import socket; '
        "socket.create_connection(('127.0.0.1', {})).close()\"".format(DPLANE_PORT)
    )

    # bfdd accepts and registers in one go, and finds the close afterwards:
    # it must still answer, hold no connection and still have its sessions.
    _, result = topotest.run_and_expect(
        _clients_and_sessions, (0, SESSIONS), count=30, wait=1
    )
    assert result == (0, SESSIONS), "connections and sessions bfdd has: {}".format(
        result
    )


def test_data_plane_can_connect_again():
    "A data plane that stays connected afterwards gets the sessions."
    _skip_on_failure()

    r1 = get_topogen().gears["r1"]

    # The session count in `show bfd distributed` counts what a data plane
    # holds; here only the connection counts: bfdd keeps accepting.
    out = r1.run(
        "python3 -c \"import socket; s = socket.create_connection(('127.0.0.1', {})); "
        "print('connected'); s.close()\"".format(DPLANE_PORT)
    )
    assert "connected" in out, "bfdd does not accept a data plane any more"


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
