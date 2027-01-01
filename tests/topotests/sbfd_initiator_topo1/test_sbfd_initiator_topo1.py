#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_sbfd_initiator_topo1.py
#
# Copyright (c) 2026 by Abdul Wasey
#

"""
Test how an S-BFD initiator handles what a reflector answers.

r1 runs an initiator towards r2, where a scripted reflector answers as
each test sets it. Against RFC 7880, Section 7.3, and RFC 5880, Sections
6.8.3 and 6.8.7:

- while Down the initiator sends once a second; once Up it announces its
  configured Desired Min TX and sends at that rate;
- the next packet after the reflector's Poll carries the Final, and a
  reflector polling every answer does not hold back its own Poll;
- it sends no faster than the reflector's Required Min RX;
- the reflector's AdminDown takes it down, with the diagnostic saying so,
  and back to sending once a second;
- answers with the Demand bit, or a state other than Up and AdminDown,
  are discarded;
- shut, it sends nothing, and it comes back up when no longer shut,
  without a packet sent the way a BFD session sends them;
- on its own port it takes only its own replies, sent to its own address,
  and none on the shared BFD port (RFC 7881, Section 2).

A second initiator on r1, "other", gets no answer and stays Down.
"""

import functools
import os
import sys

import pytest
from scapy.contrib.bfd import BFD
from scapy.layers.inet import UDP
from scapy.utils import rdpcap

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.checkping import check_ping
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bfdd]

DISCR = 999
OTHER_DISCR = 998
LOCAL = "2001::10"
OTHER_LOCAL = "2001::11"
LOCALS = {"r2": LOCAL, "other": OTHER_LOCAL}
SENDPKT = os.path.join(CWD, "../lib/scapy_sendpkt.py")
# Jitter sends 75% to 100% of the interval apart (RFC 5880, Section 6.8.7).
# Loose bounds: 1 s while Down or slowed down, 300 ms once Up.
SLOW_GAP_MS = 700
FAST_GAP_MS = 500
# Detect Mult (3) times the transmit interval, in show bfd peers json.
FAST_DETECT = 900
SLOW_DETECT = 3000


def build_topo(tgen):
    "Build function"
    tgen.add_router("r1")
    tgen.add_router("r2")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def _modefile(r2):
    return os.path.join(r2.gearlogdir, "sbfd_mode")


def _mode(mode):
    r2 = get_topogen().gears["r2"]
    with open(_modefile(r2), "w") as f:
        f.write(mode)


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BFD, None)],
        )

    tgen.start_router()

    r2 = tgen.gears["r2"]
    _mode("off")
    pid_file = os.path.join(r2.gearlogdir, "sbfd_responder.pid")
    r2.run(
        "python3 {} r2-eth0 {} {} </dev/null >/dev/null 2>&1 & echo $! > {}".format(
            os.path.join(CWD, "sbfd_responder.py"), DISCR, _modefile(r2), pid_file
        )
    )


def teardown_module(_mod):
    tgen = get_topogen()
    r2 = tgen.gears["r2"]
    pid_file = os.path.join(r2.gearlogdir, "sbfd_responder.pid")
    if os.path.exists(pid_file):
        with open(pid_file) as f:
            r2.run("kill {}".format(f.read().strip()))
    tgen.stop_topology()


def _peer(name="r2", counters=False):
    "An initiator on r1, from show bfd peers [counters] json."
    r1 = get_topogen().gears["r1"]
    cmd = "show bfd peers counters json" if counters else "show bfd peers json"
    for peer in r1.vtysh_cmd(cmd, isjson=True):
        # The counters do not show the name.
        if peer.get("bfd-name", name) == name and peer.get("local") == LOCALS[name]:
            return peer
    return {}


def _expect(fields, name="r2"):
    "Wait for an initiator to show the given show bfd peers json fields."
    r1 = get_topogen().gears["r1"]
    want = [dict(fields, **{"bfd-name": name})]
    test_func = functools.partial(
        topotest.router_json_cmp, r1, "show bfd peers json", want
    )
    _, result = topotest.run_and_expect(test_func, None, count=40, wait=0.5)
    assert result is None, "initiator {} is not {}: {}".format(name, fields, result)


def _expect_counter(counter, value, name="r2"):
    "Wait for a counter of an initiator to reach value."
    _, result = topotest.run_and_expect(
        lambda: _peer(name, counters=True).get(counter, 0) >= value,
        True,
        count=40,
        wait=0.5,
    )
    assert result, "{} {} below {}: {}".format(
        name, counter, value, _peer(name, counters=True)
    )


def _capture(count, name="r2"):
    """
    r1's packets from initiator "r2" to the reflector while initiator `name`
    sends `count` more.
    """
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    pcap = os.path.join(tgen.logdir, "r1-sbfd.pcap")
    pid = start_capture(
        r1, "r1-eth0", pcap, "udp dst port 7784 and src host {}".format(LOCAL)
    )
    sent = _peer(name, counters=True)["control-packet-output"]
    try:
        _expect_counter("control-packet-output", sent + count, name)
    finally:
        stop_capture(r1, pid, pcap)
    pkts = []
    for p in rdpcap(pcap):
        if UDP not in p:
            continue
        bfd = BFD(bytes(p[UDP].payload))
        pkts.append(
            {
                "t": float(p.time),
                "sport": p[UDP].sport,
                "state": bfd.sta,
                "flags": int(bfd.flags),
                "desired_tx": bfd.min_tx_interval,
            }
        )
    return pkts


def _mean_gap_ms(pkts):
    assert len(pkts) >= 2, "{} packets captured".format(len(pkts))
    return 1000 * (pkts[-1]["t"] - pkts[0]["t"]) / (len(pkts) - 1)


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def _up():
    "Each test below starts from an Up session, sending at its own rate."
    _mode("up")
    _expect({"status": "up", "detection-timeout": FAST_DETECT})


def test_down_sends_slowly():
    "With no answer the initiator stays Down and sends once a second."
    _skip_on_failure()
    # Until r2's address is usable, the kernel holds r1's packets for
    # neighbor discovery and sends them in a burst.
    check_ping("r1", "2001::20", True, 30, 0.5)
    _expect({"status": "down"})
    pkts = _capture(4)
    assert all(p["state"] == 1 for p in pkts), pkts
    assert all(p["desired_tx"] == 1000000 for p in pkts), pkts
    gap = _mean_gap_ms(pkts)
    assert gap >= SLOW_GAP_MS, "Down, packets {:.0f} ms apart".format(gap)


def test_up_announces_configured_timers():
    "Up, the initiator announces and uses its configured interval."
    _skip_on_failure()
    _up()
    pkts = _capture(4)
    assert all(p["state"] == 3 for p in pkts), pkts
    assert all(p["desired_tx"] == 300000 for p in pkts), pkts
    gap = _mean_gap_ms(pkts)
    assert gap <= FAST_GAP_MS, "Up, packets {:.0f} ms apart".format(gap)


def test_poll_gets_final():
    "The packets after the reflector's Poll carry the Final, at the usual rate."
    _skip_on_failure()
    _up()
    _mode("poll")
    # The second answer after the switch is sure to carry the Poll.
    received = _peer(counters=True)["control-packet-input"]
    _expect_counter("control-packet-input", received + 2)
    pkts = _capture(4)
    _mode("up")
    assert pkts and all(p["flags"] & 0x10 for p in pkts), pkts
    gap = _mean_gap_ms(pkts)
    assert gap >= 200, "Finals {:.0f} ms apart".format(gap)


def test_poll_both_ways():
    """A reflector polling every answer does not hold back the initiator's Poll.

    The initiator polls on coming up while the reflector polls every answer:
    the two take turns, so its Poll ends and it can slow down when the
    reflector asks for 1 s.
    """
    _skip_on_failure()
    _mode("off")
    _expect({"status": "down"})
    _mode("poll")
    _expect({"status": "up"})
    _mode("slowpoll")
    # It slows down only once its own Poll is over.
    _expect({"status": "up", "detection-timeout": SLOW_DETECT})
    pkts = _capture(4)
    _mode("up")
    assert pkts and any(p["flags"] & 0x10 for p in pkts), pkts
    gap = _mean_gap_ms(pkts)
    assert gap >= SLOW_GAP_MS, "reflector asks 1 s, packets {:.0f} ms apart".format(gap)


def test_reflector_required_min_rx():
    "The initiator sends no faster than the reflector asks."
    _skip_on_failure()
    _up()
    _mode("slow")
    _expect({"status": "up", "remote-receive-interval": 1000})
    _expect({"status": "up", "detection-timeout": SLOW_DETECT})
    pkts = _capture(4)
    gap = _mean_gap_ms(pkts)
    assert gap >= SLOW_GAP_MS, "reflector asks 1 s, packets {:.0f} ms apart".format(gap)
    _expect({"status": "up"})

    _mode("up")
    _expect({"status": "up", "remote-receive-interval": 100})
    _expect({"status": "up", "detection-timeout": FAST_DETECT})
    gap = _mean_gap_ms(_capture(4))
    assert gap <= FAST_GAP_MS, "reflector asks 100 ms, packets {:.0f} ms apart".format(
        gap
    )


def test_admin_down():
    "The reflector's AdminDown takes the initiator down and slows it."
    _skip_on_failure()
    _up()
    _mode("admindown")
    _expect({"status": "down", "diagnostic": "neighbor signaled session down"})
    gap = _mean_gap_ms(_capture(4))
    assert gap >= SLOW_GAP_MS, "AdminDown, packets {:.0f} ms apart".format(gap)


@pytest.mark.parametrize("mode", ["demand", "down"])
def test_answer_discarded(mode):
    "Answers with the Demand bit or the Down state do not keep it up."
    _skip_on_failure()
    _up()
    _mode(mode)
    _expect({"status": "down"})


def _send_failures():
    "How many sends bfdd on r1 has logged as failed."
    r1 = get_topogen().gears["r1"]
    with open(os.path.join(r1.gearlogdir, "bfdd.log")) as f:
        return f.read().count("packet-send: send failure")


def _shutdown(shut):
    get_topogen().gears["r1"].vtysh_cmd("""
        configure terminal
        bfd
        peer 2001::20 bfd-mode sbfd-init bfd-name r2 multihop local-address 2001::10 remote-discr {}
        {}shutdown
        """.format(DISCR, "" if shut else "no "))


def test_shutdown():
    """
    Shut, the initiator sends nothing, and it comes back up after.

    It is watched while "other" sends three packets, a second apart.
    """
    _skip_on_failure()
    _up()
    failures = _send_failures()

    _shutdown(True)
    _expect({"status": "shutdown"})
    sent = _peer(counters=True)["control-packet-output"]
    pkts = _capture(3, name="other")
    assert pkts == [], "shut, it sent {} packets".format(len(pkts))
    assert _peer(counters=True)["control-packet-output"] == sent

    _shutdown(False)
    _expect({"status": "up"})
    assert _send_failures() == failures, "bfdd failed to send while shut or after"


def _reply(dst, dport, my_discr, your_discr):
    "Send r1 an Up reply from r2's reflector address."
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    mac = r1.run("cat /sys/class/net/r1-eth0/address").strip()
    bfd = BFD(
        sta=3,
        detect_mult=3,
        my_discriminator=my_discr,
        your_discriminator=your_discr,
        min_tx_interval=100000,
        min_rx_interval=100000,
        echo_rx_interval=0,
    )
    pktdef = (
        'Ether(dst="{}")/IPv6(src="2001::20", dst="{}", hlim=255)'
        '/UDP(sport=7784, dport={})/Raw(load=bytes.fromhex("{}"))'
    ).format(mac, dst, dport, bytes(bfd).hex())
    r2.run(
        "python3 {} -I Ether,IPv6,UDP,Raw -i r2-eth0 -t 0 '{}'".format(SENDPKT, pktdef)
    )


def _state(name):
    peer = _peer(name)
    return {
        "status": peer.get("status"),
        "remote-id": peer.get("remote-id"),
        "session-up": _peer(name, counters=True).get("session-up"),
    }


# Replies r1 has to drop, as (destination address, destination port,
# initiator whose discriminators they carry). "port" is initiator r2's.
REPLIES = {
    "other-initiator": (OTHER_LOCAL, "port", "other"),
    "other-address": (OTHER_LOCAL, "port", "r2"),
    "shared-port-3784": (LOCAL, 3784, "r2"),
    "shared-port-4784": (LOCAL, 4784, "r2"),
}


@pytest.mark.parametrize("case", sorted(REPLIES))
def test_reply_validation(case):
    """
    On its own port an initiator takes its own replies only, sent to its own
    address; replies on the shared BFD port are not for an initiator.

    Both initiators are Down, so a reply taken would bring one up.
    """
    _skip_on_failure()
    _up()
    port = _capture(2)[-1]["sport"]
    _mode("off")
    _expect({"status": "down"})

    dst, dport, target = REPLIES[case]
    if dport == "port":
        dport = port
    my_discr = OTHER_DISCR if target == "other" else DISCR
    your_discr = _peer(target)["id"]
    before = {name: _state(name) for name in ("r2", "other")}
    bad = _peer(counters=True)["controlPacketBadInput"]

    _reply(dst, dport, my_discr, your_discr)
    _expect_counter("controlPacketBadInput", bad + 1)
    after = {name: _state(name) for name in ("r2", "other")}
    assert after == before, "{}: {} became {}".format(case, before, after)

    _up()


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
