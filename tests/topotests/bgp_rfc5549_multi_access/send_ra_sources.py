#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Send one Router Advertisement from each of COUNT link-local sources,
fe80::ff:FIRST onwards, to one router only.

Used by test_bgp_rfc5549_multi_access.py to fill a router's multi-access
neighbor list without touching the other routers on the segment.
usage: send_ra_sources.py IFNAME DST_MAC DST_IP COUNT FIRST
"""

import sys

from scapy.all import Ether, conf, sendp
from scapy.layers.inet6 import IPv6, ICMPv6ND_RA

conf.verb = 0

iface, dst_mac, dst_ip = sys.argv[1:4]
count, first = int(sys.argv[4]), int(sys.argv[5])
pkts = [
    Ether(dst=dst_mac)
    / IPv6(src="fe80::ff:{:x}".format(first + i), dst=dst_ip, hlim=255)
    / ICMPv6ND_RA(routerlifetime=0)
    for i in range(count)
]
sendp(pkts, iface=iface, inter=0.005, verbose=False)
