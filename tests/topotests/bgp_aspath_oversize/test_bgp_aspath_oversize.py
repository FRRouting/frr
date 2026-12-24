#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright 2026 6WIND
#

"""
A route whose AS_PATH is an over-length AS_SEQUENCE (more than 4096 bytes once
our AS is prepended) must never be re-announced with an empty AS_PATH to a peer
that did not negotiate the Extended Message capability. Such a route is dropped
("attribute is too long"), not sent with AS_PATH length 0.

  peer1 (rawpeer.py sender, AS 65010, Extended Message) ---+--- r1 (AS 65000)
                                                           |
  peer2 (rawpeer.py receiver, AS 65020, no Extended Msg) --+

A real bgpd cannot originate a 1275-ASN AS_PATH, so both peers are hand-written.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

OVERSIZE_PREFIX = "203.0.113.50/32"


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.add_router("r1"))
    switch.add_link(tgen.add_host("peer1", "10.0.0.2/24", "via 10.0.0.1"))
    switch.add_link(tgen.add_host("peer2", "10.0.0.3/24", "via 10.0.0.1"))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def r1_received_oversize_route():
    """r1 has the over-length route in its BGP table (peer1 is up)."""
    output = json.loads(
        get_topogen()
        .gears["r1"]
        .vtysh_cmd("show bgp ipv4 unicast {} json".format(OVERSIZE_PREFIX))
    )
    return topotest.json_cmp(output, {"prefix": OVERSIZE_PREFIX})


def test_bgp_aspath_oversize():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    sender = tgen.gears["peer1"].popen(
        ["python3", os.path.join(CWD, "rawpeer.py"), "sender"]
    )

    _, result = topotest.run_and_expect(
        r1_received_oversize_route, None, count=60, wait=1
    )
    assert result is None, "r1 did not receive {} from peer1: {}".format(
        OVERSIZE_PREFIX, result
    )

    receiver = tgen.gears["peer2"].popen(
        ["python3", os.path.join(CWD, "rawpeer.py"), "receiver"]
    )
    out, err = receiver.communicate(timeout=120)
    logger.info("rawpeer.py receiver: %s%s", out, err)
    sender.kill()
    sender.communicate()

    assert receiver.returncode == 0, "peer2 failed to read from r1:\n{}".format(err)
    seen = json.loads(out)

    assert seen["barrier_seen"], (
        "peer2 never received the barrier route; cannot conclude on " + OVERSIZE_PREFIX
    )
    if seen["oversize_present"]:
        assert seen["oversize_aspath_count"] >= 1276, (
            "r1 announced {} to a non-Extended-Message peer with a truncated "
            "AS_PATH ({} ASNs)".format(OVERSIZE_PREFIX, seen["oversize_aspath_count"])
        )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
