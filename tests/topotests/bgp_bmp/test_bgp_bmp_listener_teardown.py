#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Verify passive BMP listeners are stopped when their owner is deleted."""

import glob
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join("../"))
sys.path.append(os.path.join("../lib/"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]

LISTENER_ADDR = "192.0.2.1"
LISTENER_PORT = 1790
LISTENER = "{}:{}".format(LISTENER_ADDR, LISTENER_PORT)

TCP_PROBE_SCRIPT = """
import json
import socket

try:
    sock = socket.create_connection(("192.0.2.1", 1790), timeout=2)
    sock.settimeout(0.2)
    try:
        sock.recv(1)
    except OSError:
        pass
    sock.close()
    connected = True
except OSError:
    connected = False

print(json.dumps({"connected": connected}))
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

    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "bmp_listener_teardown/{}/frr.conf".format(rname)),
            [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
        )

    tgen.start_router()

    def interface_ready():
        return "192.0.2.1/24" in tgen.net["r1"].cmd(
            "ip -4 addr show dev r1-eth0"
        )

    success, _ = topotest.run_and_expect(interface_ready, True, count=30, wait=1)
    assert success, "r1-eth0 did not get its configured address"

    output = vtysh(
        tgen.gears["r1"],
        [
            "router bgp 65501",
            "bmp targets t1",
            "no bmp listener 192.0.2.1 port 1790",
            "bmp listener 192.0.2.1 port 1790",
        ],
    )
    assert_cli_ok(output)
    wait_listener(True)


def teardown_module(_mod):
    get_topogen().stop_topology()


def vtysh(router, commands):
    return router.vtysh_cmd("\n".join(["configure terminal"] + commands) + "\n")


def assert_cli_ok(output):
    assert "Unknown command" not in output and "% " not in output, output


def wait_listener(expected):
    tgen = get_topogen()

    def listener_matches():
        return (LISTENER in tgen.net["r1"].cmd("ss -ltn")) == expected

    success, _ = topotest.run_and_expect(listener_matches, True, count=30, wait=1)
    assert success, "listener {} did not reach expected state {}".format(
        LISTENER, expected
    )


def tcp_probe():
    tgen = get_topogen()
    script = topotest.get_file(TCP_PROBE_SCRIPT)
    output = tgen.gears["h1"].run("python3 {}".format(script))
    return json.loads(output.strip().splitlines()[-1])


def assert_bgpd_healthy():
    tgen = get_topogen()
    assert tgen.net["r1"].cmd("pgrep -x bgpd").strip(), "bgpd is not running"
    assert not glob.glob(os.path.join(tgen.logdir, "r1.asan.bgpd.*"))
    assert not tgen.routers_have_failure()


def check_listener_removed():
    assert tcp_probe().get("connected") is False
    assert_bgpd_healthy()
    wait_listener(False)


def test_bmp_listener_teardown():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    output = vtysh(r1, ["router bgp 65501", "no bmp targets t1"])
    assert_cli_ok(output)
    check_listener_removed()

    output = vtysh(
        r1,
        [
            "router bgp 65501",
            "bmp targets t1",
            "bmp listener 192.0.2.1 port 1790",
        ],
    )
    assert_cli_ok(output)
    wait_listener(True)

    output = vtysh(r1, ["no router bgp 65501"])
    assert_cli_ok(output)
    check_listener_removed()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
