#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_sbfd_init_port_topo1.py
#
# Copyright (c) 2026 by Abdul Wasey
#

"""
Test the UDP source port of S-BFD initiators (RFC 7881, Section 2).

Each initiator sends all its packets from one port, held by no other
initiator and never 7784, and gets the reflected packets back there. r1
runs single hop and multihop initiators over IPv4 and IPv6 towards r2's
reflector. An initiator keeps its port while its VRF is gone, and binds
it again when the VRF is back.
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
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bfdd]

SESSIONS = ("v4", "v4-mhop", "v6", "v6-mhop")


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


def _sessions(router, names=SESSIONS):
    "Each initiator's state and local discriminator, by name."
    return {
        peer["bfd-name"]: (peer["status"], peer["id"])
        for peer in router.vtysh_cmd("show bfd peers json", isjson=True)
        if peer.get("bfd-name") in names
    }


def _sent(router):
    "Control packets each session has sent, by local discriminator."
    return {
        peer["id"]: peer["control-packet-output"]
        for peer in router.vtysh_cmd("show bfd peers counters json", isjson=True)
    }


def _ports(router, iface, discrs, count=3):
    """
    The source ports of the packets to port 7784 on iface, by My
    Discriminator, while each of discrs sends count more.
    """
    pcap = os.path.join(get_topogen().logdir, "{}-ports.pcap".format(iface))
    pid = start_capture(router, iface, pcap, "udp dst port 7784")
    start = _sent(router)

    def _enough():
        now = _sent(router)
        return all(now.get(d, 0) >= start.get(d, 0) + count for d in discrs)

    try:
        _, result = topotest.run_and_expect(_enough, True, count=40, wait=0.5)
    finally:
        stop_capture(router, pid, pcap)
    assert result, "initiators {} sent too little: {}".format(discrs, _sent(router))

    ports = {}
    for p in rdpcap(pcap):
        if UDP in p:
            discr = BFD(bytes(p[UDP].payload)).my_discriminator
            ports.setdefault(discr, set()).add(p[UDP].sport)
    return ports


def test_own_port():
    "Every initiator comes up, sending from a port of its own."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    want = [{"bfd-name": name, "status": "up"} for name in SESSIONS]
    test_func = functools.partial(
        topotest.router_json_cmp, r1, "show bfd peers json", want
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assert result is None, "initiators not up: {}".format(result)

    discrs = {v[1]: name for name, v in _sessions(r1).items()}
    ports = _ports(r1, "r1-eth0", discrs)

    used = {}
    for discr, name in discrs.items():
        got = sorted(ports.get(discr, ()))
        assert len(got) == 1, "{} sent from ports {}".format(name, got)
        assert got[0] not in (7784, 3784, 4784), "{} sent from port {}".format(
            name, got[0]
        )
        used[name] = got[0]
    assert len(set(used.values())) == len(used), "ports shared: {}".format(used)


def _vrf(router, up):
    "Create or delete VRF red, with dummy interface red0 in it."
    if up:
        router.run(
            "ip link add red type vrf table 10 && ip link set red up && "
            "ip link add red0 type dummy && ip link set red0 master red && "
            "ip address add 10.0.9.1/24 dev red0 && ip link set red0 up"
        )
    else:
        router.run("ip link del red0; ip link del red")


def _bound(router, port):
    "Whether r1 has a UDP socket bound to port."
    return ":{} ".format(port) in router.run("ss -uanH 'sport = :{}'".format(port))


def test_port_kept_across_vrf():
    """
    An initiator whose VRF goes away is disabled and closes its socket;
    when the VRF is back it sends from the port it had.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _vrf(r1, True)
    r1.vtysh_cmd("""
        configure terminal
        bfd
        peer 10.0.9.2 bfd-mode sbfd-init bfd-name red multihop local-address 10.0.9.1 vrf red remote-discr 456
        """)
    _, result = topotest.run_and_expect(
        lambda: "red" in _sessions(r1, ("red",)), True, count=30, wait=0.5
    )
    assert result, "no initiator red"
    discr = _sessions(r1, ("red",))["red"][1]

    ports = _ports(r1, "red0", [discr]).get(discr)
    assert ports and len(ports) == 1, "red sent from ports {}".format(ports)
    port = ports.pop()
    assert _bound(r1, port), "red sends from port {}, not bound".format(port)

    _vrf(r1, False)
    _, result = topotest.run_and_expect(
        lambda: _bound(r1, port), False, count=30, wait=0.5
    )
    assert result is False, "port {} still bound with VRF red gone".format(port)

    _vrf(r1, True)
    ports = _ports(r1, "red0", [discr]).get(discr)
    assert ports == {port}, "red sent from ports {}, before from {}".format(ports, port)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
