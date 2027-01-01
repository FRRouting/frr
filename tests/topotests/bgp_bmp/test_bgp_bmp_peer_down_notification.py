#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright 2026 RouteViews
# Authored by Anton Berezin <tobez@tobez.org>
#

"""
test_bgp_bmp_peer_down_notification.py: the NOTIFICATION received from a
peer, as carried in the BMP Peer Down.

    +------------+
    | bmp1notif  |---+
    | 192.0.2.10 |   |    +------------+              +------------+
    +------------+   +----|            |              |            |
                          |  r1notif   |--------------|  r2notif   |
    +------------+   +----|            |              |            |
    | bmp2notif  |---+    +------------+              +------------+
    | 192.0.2.20 |
    +------------+

r1notif is the BMP client, r2notif its only BGP peer.  Both run graceful
restart, so r2notif can send a Hard Reset (RFC 8538).  r1notif is a passive
neighbor, so it starts no connection of its own after a session drops.
r1notif connects to bmp1notif from the start, and to bmp2notif only after the
session with r2notif is down.

A Peer Down with reason 3 carries the NOTIFICATION as it was received
(RFC 7854 section 4.9).  Checks:

* an Administrative Reset is logged as Cease/Administrative Reset;
* a Hard Reset is logged as Cease/Hard Reset with the wrapped NOTIFICATION as
  its data;
* a BMP session that connects while the peer is down gets the same Peer Down,
  even after the peer reconnected and sent another NOTIFICATION without
  reaching Established.
"""

import os
import sys
import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join("../"))
sys.path.append(os.path.join("../lib/"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.bgp import verify_bgp_convergence_from_running_config
from .bgpbmp import (
    BMPSequenceContext,
    bmp_check_for_peer_message,
    bmp_update_seq,
    get_bmp_messages,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

FIRST_COLLECTOR_IP = "192.0.2.10"
LATER_COLLECTOR_IP = "192.0.2.20"
BMP_PORT = 1789
PEER_IP = "192.168.0.2"
# An AS number that r1notif does not have.
WRONG_AS = 65599

# How long to poll for an expected state, in seconds.
CONVERGENCE_TIMEOUT = 130

# Peer Down contents as (reason, notify_code, notify_subcode, notify_data).
SHUTDOWN_MESSAGE = "maintenance"
# Cease/Administrative Shutdown with its length-prefixed message (RFC 9003),
# wrapped in a Cease/Hard Reset (RFC 8538).
HARD_RESET = (
    3,
    6,
    9,
    "0602{:02x}{}".format(len(SHUTDOWN_MESSAGE), SHUTDOWN_MESSAGE.encode().hex()),
)
ADMIN_RESET = (3, 6, 4, "")

bmp_seq_context = BMPSequenceContext()


def build_topo(tgen):
    tgen.add_router("r1notif")
    tgen.add_router("r2notif")
    tgen.add_bmp_server(
        "bmp1notif", ip=FIRST_COLLECTOR_IP, defaultRoute="via 192.0.2.1"
    )
    tgen.add_bmp_server(
        "bmp2notif", ip=LATER_COLLECTOR_IP, defaultRoute="via 192.0.2.1"
    )

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1notif"])
    switch.add_link(tgen.gears["bmp1notif"])
    switch.add_link(tgen.gears["bmp2notif"])

    tgen.add_link(
        tgen.gears["r1notif"], tgen.gears["r2notif"], "r1notif-eth1", "r2notif-eth0"
    )


def _expect(predicate, failure):
    """
    Poll the predicate until it returns True.  Otherwise fail with the given
    message and the predicate's last result.
    """
    success, res = topotest.run_and_expect(
        predicate, True, count=CONVERGENCE_TIMEOUT, wait=1
    )
    assert success, "{}: {}".format(failure, res)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
        )

    tgen.start_router()

    logger.info("starting BMP servers")
    for bmp_name, server in tgen.get_bmp_servers().items():
        server.start(log_file=os.path.join(tgen.logdir, bmp_name, "bmp.log"))


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _log_file(collector):
    tgen = get_topogen()
    return os.path.join(tgen.logdir, collector, "bmp.log")


def _peer_down_messages(collector, baseline):
    """
    Return the Peer Down messages for r2notif with seq beyond the baseline in
    the collector's log, as (reason, notify_code, notify_subcode, notify_data).
    """
    tgen = get_topogen()
    messages = get_bmp_messages(tgen.gears[collector], _log_file(collector))
    return [
        (
            m.get("reason"),
            m.get("notify_code"),
            m.get("notify_subcode"),
            m.get("notify_data"),
        )
        for m in messages
        if m.get("seq", 0) > baseline
        and m.get("bmp_log_type") == "peer down"
        and m.get("peer_ip") == PEER_IP
    ]


def _expect_peer_down(collector, baseline, expected):
    def _check():
        logged = _peer_down_messages(collector, baseline)
        if logged == [expected]:
            return True
        return "logged {}".format(logged)

    _expect(_check, "{} did not log the Peer Down {}".format(collector, expected))


def _expect_peer_up():
    tgen = get_topogen()

    def _check():
        if bmp_check_for_peer_message(
            [PEER_IP],
            "peer up",
            tgen.gears["bmp1notif"],
            _log_file("bmp1notif"),
            bmp_seq_context,
        ):
            return True
        return "no peer up for {}".format(PEER_IP)

    _expect(_check, "bmp1notif did not log the Peer Up")


def _r1_neighbor():
    tgen = get_topogen()
    out = tgen.gears["r1notif"].vtysh_cmd(
        "show bgp neighbors {} json".format(PEER_IP), isjson=True
    )
    return out.get(PEER_IP, {})


def _record_bmp_baseline():
    tgen = get_topogen()
    bmp_update_seq(tgen.gears["bmp1notif"], _log_file("bmp1notif"), bmp_seq_context)


def test_bgp_convergence():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = verify_bgp_convergence_from_running_config(tgen, dut="r1notif")
    assert result is True, "BGP is not converging"


def test_bmp_session_up():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _expect_peer_up()


def test_admin_reset_in_peer_down():
    """
    r2notif clears the session, which then comes back.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _record_bmp_baseline()
    epoch = _r1_neighbor()["bgpTimerUpEstablishedEpoch"]

    tgen.gears["r2notif"].vtysh_cmd("clear bgp 192.168.0.1")

    _expect_peer_down("bmp1notif", bmp_seq_context.get_seq(), ADMIN_RESET)

    def _established_again():
        neighbor = _r1_neighbor()
        state = neighbor.get("bgpState")
        if state == "Established" and neighbor["bgpTimerUpEstablishedEpoch"] != epoch:
            return True
        return "state {}, established at {}, before the clear at {}".format(
            state, neighbor.get("bgpTimerUpEstablishedEpoch"), epoch
        )

    _expect(_established_again, "the session did not come back")
    _expect_peer_up()


def test_hard_reset_in_peer_down():
    """
    r2notif shuts the session down, which sends a Hard Reset.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _record_bmp_baseline()

    tgen.gears["r2notif"].vtysh_multicmd(
        "router bgp 65502\n"
        " neighbor 192.168.0.1 shutdown message {}\n".format(SHUTDOWN_MESSAGE),
        pretty_output=False,
    )

    _expect_peer_down("bmp1notif", bmp_seq_context.get_seq(), HARD_RESET)


def test_failed_reconnect_after_hard_reset():
    """
    r2notif reconnects, expecting the wrong AS, and rejects r1notif's OPEN with
    a Bad Peer AS NOTIFICATION.  Then it shuts the session down again.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tgen.gears["r2notif"].vtysh_multicmd(
        "router bgp 65502\n"
        " neighbor 192.168.0.1 remote-as {}\n"
        " no neighbor 192.168.0.1 shutdown\n".format(WRONG_AS),
        pretty_output=False,
    )

    def _received_bad_peer_as():
        with open(os.path.join(tgen.logdir, "r1notif", "bgpd.log")) as log:
            if "received from neighbor {} 2/2".format(PEER_IP) in log.read():
                return True
        return "not in the log"

    _expect(_received_bad_peer_as, "r1notif did not receive the Bad Peer AS")

    tgen.gears["r2notif"].vtysh_multicmd(
        "router bgp 65502\n neighbor 192.168.0.1 shutdown\n", pretty_output=False
    )

    # r1notif has a temporary peer for as long as it has a connection from
    # r2notif, and a BMP session would get a Peer Down for that peer too.
    def _no_connection():
        out = tgen.gears["r1notif"].run("ss -Htn '( sport = :179 or dport = :179 )'")
        if not out.strip():
            return True
        return out

    _expect(_no_connection, "r1notif still has a connection from r2notif")


def test_hard_reset_for_later_bmp_session():
    """
    A BMP session that connects while the peer is down gets the Peer Down.
    """
    # No routers_have_failure() check here: a failure of an earlier test would
    # skip it.  It needs only what those tests did to r2notif.
    tgen = get_topogen()

    tgen.gears["r1notif"].vtysh_multicmd(
        "router bgp 65501\n"
        " bmp targets bt1\n"
        "  bmp connect {} port {} min-retry 100 max-retry 10000\n".format(
            LATER_COLLECTOR_IP, BMP_PORT
        ),
        pretty_output=False,
    )

    # The whole log of this collector: seq counts from 0.
    _expect_peer_down("bmp2notif", -1, HARD_RESET)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
