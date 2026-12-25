#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""BMP statistics must be sent only by the target whose timer fired."""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join("../"))
sys.path.append(os.path.join("../lib/"))

# pylint: disable=C0413
from .bgpbmp import get_bmp_messages
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

EXPERIMENTAL_STAT_TYPE = str(65531)


def build_topo(tgen):
    tgen.add_router("r1stats")
    tgen.add_bmp_server("bmp1stats", ip="192.0.2.10", defaultRoute="via 192.0.2.1")
    tgen.add_bmp_server(
        "bmp2stats", ip="192.0.2.20", defaultRoute="via 192.0.2.1", port=1790
    )

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1stats"])
    switch.add_link(tgen.gears["bmp1stats"])
    switch.add_link(tgen.gears["bmp2stats"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1stats"].load_frr_config(
        os.path.join(CWD, "r1stats/frr.conf"),
        daemons=["zebra", ("bgpd", "-M bmp")],
    )
    tgen.start_router()

    for bmp_name, server in tgen.get_bmp_servers().items():
        server.start(log_file=os.path.join(tgen.logdir, bmp_name, "bmp.log"))


def teardown_module(_mod):
    get_topogen().stop_topology()


def _stats_messages(tgen, bmp_name):
    bmp_log_file = os.path.join(tgen.logdir, bmp_name, "bmp.log")
    return [
        message
        for message in get_bmp_messages(tgen.gears[bmp_name], bmp_log_file)
        if message.get("bmp_log_type") == "statistics"
    ]


def _wait_for_new_stats(tgen, bmp_name, previous_count, minimum_new=3):
    def check_stats():
        current_count = len(_stats_messages(tgen, bmp_name))
        if current_count >= previous_count + minimum_new:
            return None
        return "{} has {} statistics reports, expected at least {}".format(
            bmp_name, current_count, previous_count + minimum_new
        )

    _, result = topotest.run_and_expect(check_stats, None, count=30, wait=0.5)
    assert result is None, result


def _wait_for_bmp_session(router, remote):
    def check_session():
        for line in router.vtysh_cmd("show bmp").splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] == remote and fields[1] == "Up":
                return None
        return "BMP session {} is not Up".format(remote)

    _, result = topotest.run_and_expect(check_session, None, count=30, wait=0.5)
    assert result is None, result


def test_bmp_stats_are_isolated_to_target():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1stats"]
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 bmp targets stats_a
  bmp connect 192.0.2.10 port 1789 min-retry 100 max-retry 10000
  no bmp stats send-experimental
 bmp targets stats_b
  bmp connect 192.0.2.20 port 1790 min-retry 100 max-retry 10000
"""
    )
    _wait_for_bmp_session(r1, "192.0.2.10:1789")
    _wait_for_bmp_session(r1, "192.0.2.20:1790")

    a_count = len(_stats_messages(tgen, "bmp1stats"))
    b_count = len(_stats_messages(tgen, "bmp2stats"))
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 bmp targets stats_b
  bmp stats interval 100
"""
    )
    _wait_for_new_stats(tgen, "bmp2stats", b_count)
    assert len(_stats_messages(tgen, "bmp1stats")) == a_count

    a_count = len(_stats_messages(tgen, "bmp1stats"))
    b_count = len(_stats_messages(tgen, "bmp2stats"))
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 bmp targets stats_a
  bmp stats interval 86400000
"""
    )
    _wait_for_new_stats(tgen, "bmp2stats", b_count)
    assert len(_stats_messages(tgen, "bmp1stats")) == a_count

    a_count = len(_stats_messages(tgen, "bmp1stats"))
    b_count = len(_stats_messages(tgen, "bmp2stats"))
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001
 bmp targets stats_a
  bmp stats interval 100
"""
    )
    _wait_for_new_stats(tgen, "bmp1stats", a_count)
    _wait_for_new_stats(tgen, "bmp2stats", b_count)

    a_messages = _stats_messages(tgen, "bmp1stats")[a_count:]
    b_messages = _stats_messages(tgen, "bmp2stats")[b_count:]
    assert all(
        EXPERIMENTAL_STAT_TYPE not in message["counters"] for message in a_messages
    )
    assert all(EXPERIMENTAL_STAT_TYPE in message["counters"] for message in b_messages)

    status = r1.check_router_running()
    assert status == "", status


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
