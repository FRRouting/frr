#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_sbfd_reflector_topo1.py
#
# Copyright (c) 2026 by Abdul Wasey
#

"""
Test what an S-BFD reflector answers, and what it does not.

r1 sends crafted S-BFD control packets to r2's reflector over IPv4 and
IPv6, to r2's first address and to a second one, and checks the answer
against RFC 7880, Section 7.2, and RFC 7881, Section 6:

- the reply comes from the address the packet was sent to, with TTL 255,
  from port 7784 to the packet's source port;
- state Up, Demand clear, Final for a Poll, diagnostic zero;
- Detect Mult and Desired Min TX as received, the discriminators swapped,
  a non-zero Required Min RX and a zero Required Min Echo RX;
- no answer to a packet that is not valid, comes from port 7784, lacks
  the Demand bit or names an unknown discriminator.
"""

import os
import sys

import pytest
from scapy.contrib.bfd import BFD
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import rdpcap

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bfdd]

SENDPKT = os.path.join(CWD, "../lib/scapy_sendpkt.py")
# r2's addresses, and r1's source towards each.
TARGETS = {
    "v4": ("10.0.1.20", "10.0.1.10"),
    "v4-second": ("10.0.1.21", "10.0.1.10"),
    "v6": ("2001::20", "2001::10"),
    "v6-second": ("2001::21", "2001::10"),
}
# Source port of a valid packet sent after the one under test.
MARKER_PORT = 50099


def build_topo(tgen):
    "Build function"
    tgen.add_router("r1")
    tgen.add_router("r2")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BFD, None)],
        )

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _packet(target, sport, my_discr=777, your_discr=456, mult=3, flags=0xC2, **kw):
    "A packet from r1 to r2's reflector, as a scapy_sendpkt.py definition."
    dst, src = TARGETS[target]
    # Simple password, key ID 1 (RFC 5880, Section 4.2.2).
    auth = bytes([1, 7, 1]) + b"pass" if kw.get("auth") else b""
    if auth:
        flags |= 0x04
    bfd = BFD(
        sta=flags >> 6,
        flags=flags & 0x3F,
        detect_mult=mult,
        my_discriminator=my_discr,
        your_discriminator=your_discr,
        min_tx_interval=kw.get("desired_tx", 300000),
        min_rx_interval=0,
        echo_rx_interval=0,
        len=24 + len(auth),
    )
    if ":" in dst:
        l3 = 'IPv6(src="{}", dst="{}", hlim=255)'.format(src, dst)
    else:
        l3 = 'IP(src="{}", dst="{}", ttl=255)'.format(src, dst)
    return '{}/UDP(sport={}, dport=7784)/Raw(load=bytes.fromhex("{}"))'.format(
        l3, sport, (bytes(bfd) + auth).hex()
    )


def _decode(pkt):
    ip = pkt[IPv6] if IPv6 in pkt else pkt[IP]
    bfd = BFD(bytes(pkt[UDP].payload))
    return {
        "src": ip.src,
        "dst": ip.dst,
        "ttl": ip.hlim if IPv6 in pkt else ip.ttl,
        "sport": pkt[UDP].sport,
        "dport": pkt[UDP].dport,
        "vers_diag": bfd.version << 5 | bfd.diag,
        "flags": bfd.sta << 6 | int(bfd.flags),
        "mult": bfd.detect_mult,
        "len": bfd.len,
        "my_discr": bfd.my_discriminator,
        "your_discr": bfd.your_discriminator,
        "desired_tx": bfd.min_tx_interval,
        "required_rx": bfd.min_rx_interval,
        "required_echo_rx": bfd.echo_rx_interval,
    }


def _answers(target, packets, until):
    """
    Send packets from r1 and return r2's answers, by destination port, once
    the one to port `until` is in. Packets are sent again until it is.
    """
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    mac = r2.run("cat /sys/class/net/r2-eth0/address").strip()
    pktdef = "[{}]".format(
        ", ".join('Ether(dst="{}")/{}'.format(mac, p) for p in packets)
    )
    pcap = os.path.join(tgen.logdir, "r1-answers.pcap")
    # Our own packets from port 7784 are not answers.
    bpf = "udp src port 7784 and not src host {}".format(TARGETS[target][1])

    def _send():
        pid = start_capture(r1, "r1-eth0", pcap, bpf)
        r1.run(
            "python3 {} -I Ether,IP,IPv6,UDP,Raw -i r1-eth0 -t 0 '{}'".format(
                SENDPKT, pktdef
            )
        )
        stop_capture(r1, pid, pcap)
        got = {}
        for pkt in rdpcap(pcap):
            if UDP in pkt:
                got.setdefault(pkt[UDP].dport, _decode(pkt))
        return got if until in got else None

    _, result = topotest.run_and_expect_type(_send, dict, count=5, wait=3)
    return result or {}


def _probe(target, sport=50000, **fields):
    "r2's answer to one packet from r1, or None."
    return _answers(target, [_packet(target, sport, **fields)], sport).get(sport)


@pytest.mark.parametrize("target", sorted(TARGETS))
def test_reply(target):
    "The reply's addresses, ports and fields."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reply = _probe(target, sport=50001, mult=4, desired_tx=250000)
    assert reply is not None, "no reply from {}".format(TARGETS[target][0])
    want = {
        "src": TARGETS[target][0],
        "dst": TARGETS[target][1],
        "ttl": 255,
        "sport": 7784,
        "dport": 50001,
        "vers_diag": 0x20,
        "flags": 0xC0,
        "mult": 4,
        "len": 24,
        "my_discr": 456,
        "your_discr": 777,
        "desired_tx": 250000,
        "required_echo_rx": 0,
    }
    got = {k: reply[k] for k in want}
    assert got == want, "reply from {}: {}".format(TARGETS[target][0], reply)
    assert reply["required_rx"] > 0, "zero Required Min RX: {}".format(reply)


@pytest.mark.parametrize("target", ["v4", "v6"])
def test_poll_gets_final(target):
    "A Poll is answered with a Final."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    reply = _probe(target, sport=50002, flags=0xE2)
    assert reply is not None, "no reply to a Poll"
    assert reply["flags"] == 0xD0, "reply to a Poll: {}".format(reply)


DROPPED = {
    "source-port-7784": {"sport": 7784},
    "demand-clear": {"flags": 0xC0},
    "unknown-discriminator": {"your_discr": 4242},
    "my-discriminator-zero": {"my_discr": 0},
    "detect-mult-zero": {"mult": 0},
    "multipoint": {"flags": 0xC3},
    "authentication": {"auth": 1},
}


@pytest.mark.parametrize("target", ["v4", "v6"])
@pytest.mark.parametrize("case", sorted(DROPPED))
def test_not_answered(target, case):
    """
    Packets a reflector has to discard get no answer.

    A valid packet follows the one under test: once r2 has answered it, it
    has handled the one before.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    fields = dict(DROPPED[case])
    sport = fields.pop("sport", 50003)
    packets = [
        _packet(target, sport, **fields),
        _packet(target, MARKER_PORT),
    ]
    answers = _answers(target, packets, MARKER_PORT)
    assert MARKER_PORT in answers, "no reply to the valid packet after it"
    assert sport not in answers, "{}: answered with {}".format(case, answers[sport])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
