#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_rip_auth_md5_sequence.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026 by Ievgen Bondarenko
#

"""
test_rip_auth_md5_sequence.py: sequence numbers of RIPv2 packets with MD5
authentication (RFC 2082, RFC 4822).

    +--------+                +--------+
    |   r1   +----------------+   r2   |
    |10.0.0.1|       s1       |10.0.0.2|
    +--------+                +--------+

r1 runs ripd. r2 runs no routing daemon, rip_md5_peer.py speaks from it.
"""

import functools
import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons, step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.ripd]

R2_ADDR = "10.0.0.2"
PREFIX = "192.0.2.0/24"
KEYS = {1: "firstkey", 2: "secondkey"}
INFINITY = 16


def build_topo(tgen):
    "Build function"
    r1 = tgen.add_router("r1")
    r2 = tgen.add_router("r2")
    switch = tgen.add_switch("s1")
    switch.add_link(r1)
    switch.add_link(r2)


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config()
    tgen.start_router()
    tgen.gears["r2"].cmd("ip addr add {}/24 dev r2-eth0".format(R2_ADDR))
    # Wait for the first authenticated packet of ripd.
    assert peer("listen").strip().isdigit(), "ripd does not speak on r1"


def teardown_module(mod):
    "Teardown the pytest environment"
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    "Skip if a previous test broke the topology"
    if get_topogen().routers_have_failure():
        pytest.skip(get_topogen().errors)


def peer(command, **kwargs):
    "Run the scripted peer on r2"
    cmd = "{} {}/rip_md5_peer.py --local {} {}".format(
        sys.executable, CWD, R2_ADDR, command
    )
    for name, value in kwargs.items():
        cmd += " --{} {}".format(name.replace("_", "-"), value)
    return get_topogen().gears["r2"].cmd(cmd)


def send(sequence, metric=1, key_id=1, key=None):
    output = peer(
        "send",
        sequence=sequence,
        metric=metric,
        prefix=PREFIX,
        key_id=key_id,
        key=key or KEYS[key_id],
    )
    assert output == "", "the peer failed: {}".format(output)


def bad_packets():
    "Packets of r2 that r1 refused"
    output = get_topogen().gears["r1"].vtysh_cmd("show ip rip status")
    match = re.search(r"{}\s+(\d+)".format(re.escape(R2_ADDR)), output)
    return int(match.group(1)) if match else 0


def has_route():
    output = get_topogen().gears["r1"].vtysh_cmd("show ip route rip json")
    return PREFIX in json.loads(output)


def expect_route(present):
    _, result = topotest.run_and_expect(has_route, present, count=20, wait=0.5)
    assert result is present, "{} is {} on r1".format(
        PREFIX, "missing" if present else "still there"
    )


def send_refused(**kwargs):
    "Send a packet and check that r1 counts it as a bad one"
    want = bad_packets() + 1
    send(**kwargs)
    _, result = topotest.run_and_expect(bad_packets, want, count=20, wait=0.5)
    assert result == want, "r1 did not refuse {}".format(kwargs)


def test_replayed_route():
    "An old update does not bring back a route that was withdrawn"
    step("r2 announces the route and withdraws it")
    send(sequence=100)
    expect_route(True)
    send(sequence=101, metric=INFINITY)
    expect_route(False)

    step("The first update is sent again")
    send_refused(sequence=100)
    assert not has_route(), "a replayed update brought the route back"


def test_replayed_withdrawal():
    "An old withdrawal does not remove a route"
    send(sequence=102)
    expect_route(True)
    send_refused(sequence=101, metric=INFINITY)
    assert has_route(), "a replayed withdrawal removed the route"


def test_equal_sequence():
    "One update may take several packets with the same number"
    send(sequence=102, metric=INFINITY)
    expect_route(False)
    send(sequence=102)
    expect_route(True)


def test_wrong_digest():
    "The number of a packet that is not authentic is not remembered"
    send_refused(sequence=0xFFFFFFFF, metric=INFINITY, key="wrongkey")
    send(sequence=103, metric=INFINITY)
    expect_route(False)


def test_key_change():
    "Each key has its own numbers"
    step("r2 changes to the second key and starts from a low number")
    send(sequence=5, key_id=2)
    expect_route(True)

    step("Old packets of both keys are refused")
    send_refused(sequence=102, metric=INFINITY, key_id=1)
    send_refused(sequence=4, metric=INFINITY, key_id=2)
    assert has_route(), "a replayed withdrawal removed the route"


def test_neighbor_lost_its_number():
    "A lower number is accepted when the routes of the neighbor have timed out"
    step("r2 starts from zero again, r1 refuses that at first")
    send_refused(sequence=0, key_id=2)

    step("The route times out")
    expect_route(False)
    send(sequence=1, key_id=2)
    expect_route(True)


def test_restart():
    "The numbers of ripd do not go back when it is started again"
    tgen = get_topogen()

    before = int(peer("listen"))
    kill_router_daemons(tgen, "r1", ["ripd"])
    start_router_daemons(tgen, "r1", ["ripd"])
    after = int(peer("listen"))
    assert after >= before, "the sequence number went from {} to {}".format(
        before, after
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
