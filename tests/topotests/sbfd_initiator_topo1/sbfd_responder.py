#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# sbfd_responder.py
#
# Copyright (c) 2026 by Abdul Wasey
#

"""
A scripted S-BFD reflector for one discriminator. It answers each initiator
packet the way the file MODEFILE says, read per packet:

  up         Up, Required Min RX 100 ms
  slow       Up, Required Min RX 1 s
  poll       Up with the Poll bit
  slowpoll   Up with the Poll bit, Required Min RX 1 s
  admindown  AdminDown
  down       Down, which a reflector never sends
  demand     Up with the Demand bit, which only an initiator sets
  off        no answer

sbfd_responder.py IFACE DISCRIMINATOR MODEFILE
"""

import sys

from scapy.all import IP, IPv6, UDP, Raw, conf, send, sniff
from scapy.contrib.bfd import BFD

conf.verb = 0

iface, discr, modefile = sys.argv[1], int(sys.argv[2]), sys.argv[3]


def mode():
    try:
        with open(modefile) as f:
            return f.read().strip()
    except OSError:
        return "off"


def answer(p):
    req = BFD(bytes(p[UDP].payload))
    m = mode()
    if req.your_discriminator != discr or m == "off":
        return

    flags = {"poll": "P", "slowpoll": "P", "demand": "D"}.get(m, "")
    if "P" in req.flags:
        flags = flags.replace("P", "") + "F"
    rep = BFD(
        sta={"admindown": 0, "down": 1}.get(m, 3),
        flags=flags,
        detect_mult=req.detect_mult,
        my_discriminator=req.your_discriminator,
        your_discriminator=req.my_discriminator,
        min_tx_interval=req.min_tx_interval,
        min_rx_interval=1000000 if m in ("slow", "slowpoll") else 100000,
        echo_rx_interval=0,
    )

    if IPv6 in p:
        l3 = IPv6(src=p[IPv6].dst, dst=p[IPv6].src, hlim=255)
    else:
        l3 = IP(src=p[IP].dst, dst=p[IP].src, ttl=255)
    send(l3 / UDP(sport=7784, dport=p[UDP].sport) / Raw(bytes(rep)))


sniff(iface=iface, filter="udp dst port 7784", prn=answer, store=0)
