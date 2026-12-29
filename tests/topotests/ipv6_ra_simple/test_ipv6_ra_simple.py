#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# test_ipv6_ra_simple.py
#
# Copyright (c) 2026 by Nvidia Corporation
#                       Donald Sharp

"""
Test IPv6 RA default routes being properly handled by zebra.
Have an additional test that shows the old behavior still works
as well.

The topology is r1 ----- r2 ----- r3
Both r1 and r3 are sending the default route to
r2.

The last tests have r1 advertise prefixes to r2 as well, so that r2 forms
SLAAC addresses from them.  r1 then deprecates prefixes and suppresses RAs
right after, and the tests check the RAs r2 receives from then on.  The very
last one keeps prefixes out of the RAs of r1 with 'ipv6 nd prefix
no-advertise'.
"""

import ipaddress
import os
import re
import socket
import struct
import subprocess
import sys
import time
from contextlib import contextmanager
from functools import partial
import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    create_address_on_interface,
    delete_address_on_interface,
    get_interface_in_kernel,
    set_protocol_output_filter,
)
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

# The prefixes of the tests of a pending prefix flush.  r1 advertises all of
# them to r2 but the unadvertised one.
FLUSH_PREFIX = "2001:db8:a::/64"
FLUSH_MORE_PREFIXES = ("2001:db8:b::/64", "2001:db8:c::/64")
FLUSH_UNADVERTISED_PREFIX = "2001:db8:d::/64"
FLUSH_CLEARED_PREFIX = "2001:db8:e::/64"
FLUSH_REMOVED_PREFIX = "2001:db8:f::/64"
FLUSH_LATE_PREFIX = "2001:db8:1a::/64"
FLUSH_SHORTENED_PREFIX = "2001:db8:1b::/64"
FLUSH_UNUSED_PREFIX = "2001:db8:1d::/64"
FLUSH_RETRACT_PREFIX = "2001:db8:1c::/64"
TX_RA_FAILED = re.compile(r"r1-eth0\(\d+\): Tx RA failed")

# The link-local address r1 moves to in the last of these tests
NEW_LINK_LOCAL = "fe80::a:1"

# The prefixes of the test of 'ipv6 nd prefix no-advertise': one that only its
# 'ipv6 nd prefix' entry puts into the RAs of r1, and the one of the address of
# r1-eth0, which zebra advertises without an entry.
NOADV_PREFIX = "2001:db8:1e::/64"
NOADV_ADDRESS_PREFIX = "2001:db8:1::/64"

# The valid and preferred lifetimes and the flags (L and A) of a prefix that
# takes the defaults
DEFAULT_PREFIX_LIFETIMES = (2592000, 604800)
DEFAULT_PREFIX_FLAGS = 0xC0

# zebra sends the RAs of a flush MIN_DELAY_BETWEEN_RAS apart (RFC 4861 6.2.6).
# The margin is for the two receive times on r2 that a test compares, so the
# tests take RAs that are closer than 2.8 seconds as too close.  A busy host
# can make a timer late, so they set no upper limit.
FLUSH_PERIOD = 3.0
CLOCK_MARGIN = 0.2

# MAX_FINAL_RTR_ADVERTISEMENTS of RFC 4861 6.2.5
MAX_FINAL_RAS = 3

# The Prefix Information option and the Source Link-Layer Address option, in
# the order zebra puts them into an RA
FLUSH_RA_OPTIONS = [3, 1]

# What r1 is given before it suppresses RAs, so that the header and the prefix
# flags of the suppress RA differ from the defaults: the O flag, a hop limit,
# and the Router Address flag of the prefix whose flush is pending.
FLUSH_EARLY_SETTINGS = (
    "ipv6 nd other-config-flag",
    "ipv6 nd ra-hop-limit 77",
    "ipv6 nd prefix {} router-address".format(FLUSH_LATE_PREFIX),
)

# The hop limit, the flags, the reachable time and the retransmit timer of the
# suppress RA with these settings, and the flags of the prefix in it
FLUSH_EARLY_HEADER = (77, 0x40, 0, 0)
FLUSH_EARLY_PREFIX_FLAGS = 0xE0

# What r1 is given after it has suppressed RAs.  The first seven give an RA six
# options: MTU, Advertisement Interval, Home Agent Information (two settings,
# and the first of them sets the H flag as well), RDNSS, DNSSL and PREF64.  The
# next five change the RA header: the M flag, the router preference, the hop
# limit, the reachable time and the retransmit timer.  The last one takes the
# Autonomous flag and the Router Address flag from the prefix whose flush is
# pending.
FLUSH_LATE_SETTINGS = (
    "ipv6 nd mtu 1500",
    "ipv6 nd adv-interval-option",
    "ipv6 nd home-agent-config-flag",
    "ipv6 nd home-agent-preference 10",
    "ipv6 nd rdnss 2001:db8::53",
    "ipv6 nd dnssl example.com",
    "ipv6 nd nat64 64:ff9b::/96",
    "ipv6 nd managed-config-flag",
    "ipv6 nd router-preference high",
    "ipv6 nd ra-hop-limit 32",
    "ipv6 nd reachable-time 5000",
    "ipv6 nd ra-retrans-interval 2000",
    "ipv6 nd prefix {} no-autoconfig".format(FLUSH_LATE_PREFIX),
)
FLUSH_LATE_SETTINGS_OFF = (
    "no ipv6 nd mtu",
    "no ipv6 nd adv-interval-option",
    "no ipv6 nd home-agent-config-flag",
    "no ipv6 nd home-agent-preference",
    "no ipv6 nd rdnss 2001:db8::53",
    "no ipv6 nd dnssl example.com",
    "no ipv6 nd nat64 64:ff9b::/96",
    "no ipv6 nd managed-config-flag",
    "no ipv6 nd other-config-flag",
    "no ipv6 nd router-preference",
    "no ipv6 nd ra-hop-limit",
    "no ipv6 nd reachable-time",
    "no ipv6 nd ra-retrans-interval",
    "no ipv6 nd prefix {}".format(FLUSH_LATE_PREFIX),
)

# What r2 runs to record the RAs it receives on r2-eth0.  Each line has the
# time at which the kernel received the packet and the packet from its IPv6
# header on.  The kernel stamps a packet when SO_TIMESTAMPNS is set, so that a
# busy test host does not move the time.  Python may have no name for that
# option: Linux numbers it 35, but 0x21 on sparc and 0x4013 on parisc.  The
# time is two 64-bit fields, or two 32-bit ones in the old layout of a 32-bit
# system.  The receiver has no other clock: it stops with an error when the
# kernel gives it no receive time.  It ends once the stop file exists and the
# socket is idle.
RA_RECEIVER = """
import os, socket, struct, sys

ifname, stop = sys.argv[1:3]
numbers = {"sparc": 0x21, "sparc64": 0x21, "parisc": 0x4013, "parisc64": 0x4013}
stamp = getattr(socket, "SO_TIMESTAMPNS", numbers.get(os.uname().machine, 35))
sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x86DD))
sock.bind((ifname, 0x86DD))
sock.setsockopt(socket.SOL_SOCKET, stamp, 1)
sock.settimeout(0.2)
print("receiving on " + ifname, flush=True)
while True:
    try:
        packet, ancdata, _, address = sock.recvmsg(65535, 128)
    except socket.timeout:
        if os.path.exists(stop):
            break
        continue
    # Skip what r2 sends itself, and all but ICMPv6 Router Advertisements.
    if address[2] == 4 or len(packet) < 56 or packet[6] != 58 or packet[40] != 134:
        continue
    times = [
        struct.unpack("qq" if len(data) == 16 else "ii", data)
        for level, kind, data in ancdata
        if level == socket.SOL_SOCKET and kind == stamp and len(data) in (8, 16)
    ]
    if not times:
        sys.exit("the kernel gave no receive time for an RA")
    print("{}.{:09d} {}".format(times[0][0], times[0][1], packet.hex()), flush=True)
"""


def build_topo(tgen):
    "Build function"
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")

    sw1 = tgen.add_switch("s1")
    sw1.add_link(tgen.gears["r1"])
    sw1.add_link(tgen.gears["r2"])

    sw2 = tgen.add_switch("s2")
    sw2.add_link(tgen.gears["r2"])
    sw2.add_link(tgen.gears["r3"])


def setup_module(mod):
    "Sets up the pytest environment"
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for router in router_list.values():
        router.load_frr_config()

    # R2 is a router, so accept RA explicitly on both links.
    topotest.sysctl_assure(tgen.net["r2"], "net.ipv6.conf.all.accept_ra", 2)
    topotest.sysctl_assure(tgen.net["r2"], "net.ipv6.conf.default.accept_ra", 2)
    topotest.sysctl_assure(tgen.net["r2"], "net.ipv6.conf.r2-eth0.accept_ra", 2)
    topotest.sysctl_assure(tgen.net["r2"], "net.ipv6.conf.r2-eth1.accept_ra", 2)

    tgen.start_router()


def teardown_module(_mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def _kernel_default_routes_present(router):
    out = router.cmd("ip -6 route show default")
    found = {"r2-eth0": False, "r2-eth1": False}
    for line in out.splitlines():
        if "default" not in line or "proto ra" not in line:
            continue
        for dev in found:
            if "dev {}".format(dev) in line:
                found[dev] = True
    return all(found.values())


def _vtysh_default_routes_present(router):
    out = router.vtysh_cmd("show ipv6 route")
    found = {"r2-eth0": False, "r2-eth1": False}
    for line in out.splitlines():
        if "::/0" not in line:
            continue
        for dev in found:
            if ", {}".format(dev) in line:
                found[dev] = True
    return all(found.values())


def _vtysh_default_table_route_ok(router):
    out = router.vtysh_cmd("show ipv6 route")
    want = "K>* 3::2/128 [0/1034] via fe80::202:ff:fe00:12, r2-eth1"
    return want in out


def _kernel_default_route_missing(router, dev):
    out = router.cmd("ip -6 route show default dev {}".format(dev))
    return out.strip() == ""


def _vtysh_default_route_missing(router, dev):
    out = router.vtysh_cmd("show ipv6 route")
    for line in out.splitlines():
        if "::/0" in line and ", {}".format(dev) in line:
            return False
    return True


def test_ipv6_ra_default_routes():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    test_func = partial(_kernel_default_routes_present, r2)
    _, result = topotest.run_and_expect(test_func, True, count=40, wait=1)
    assert result is True, "Missing kernel RA default routes on r2"

    test_func = partial(_vtysh_default_routes_present, r2)
    _, result = topotest.run_and_expect(test_func, True, count=40, wait=1)
    assert result is True, "Missing vtysh default routes on r2"


def test_kernel_route_replace():
    tgen = get_topogen()
    # if tgen.routers_have_failure():
    #    pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    r2.cmd_raises(
        "ip -6 route add 3::2/128 via fe80::202:ff:fe00:11 dev r2-eth0 "
        "proto ra metric 1034 hoplimit 64 pref high"
    )
    r2.cmd_raises(
        "ip -6 route replace 3::2/128 via fe80::202:ff:fe00:12 dev r2-eth1 "
        "proto ra metric 1034 hoplimit 64 pref high"
    )

    test_func = partial(_vtysh_default_table_route_ok, r2)
    _, result = topotest.run_and_expect(test_func, True, count=20, wait=1)
    assert result is True, "FRR did not track route replacement in default table"


def test_stop_r3_ra_default_removed():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r3 = tgen.gears["r3"]

    r3.cmd_raises(
        'vtysh -c "conf t" -c "interface r3-eth0" -c "ipv6 nd suppress-ra" -c "exit" -c "exit"'
    )

    test_func = partial(_kernel_default_route_missing, r2, "r2-eth1")
    _, result = topotest.run_and_expect(test_func, True, count=40, wait=1)
    assert result is True, "Kernel default route via r2-eth1 not removed"

    test_func = partial(_vtysh_default_route_missing, r2, "r2-eth1")
    _, result = topotest.run_and_expect(test_func, True, count=40, wait=1)
    assert result is True, "Zebra default route via r2-eth1 not removed"


def _r2_slaac_addrs(r2, prefix):
    "The addresses r2 holds on r2-eth0 from a prefix r1 advertises"
    net = ipaddress.ip_network(prefix)
    link = get_interface_in_kernel(get_topogen(), r2.name, "r2-eth0")
    return [
        info for info in link["addr_info"] if ipaddress.ip_address(info["local"]) in net
    ]


def _r2_prefers_prefix(r2, prefix):
    "None once r2 holds a preferred address from the prefix"
    addrs = _r2_slaac_addrs(r2, prefix)
    if not addrs:
        return "r2 has no address from {}".format(prefix)
    if not any(info.get("preferred_life_time", 0) for info in addrs):
        return "r2 holds no preferred address from {}: {}".format(prefix, addrs)
    return None


def _r2_deprecated(r2, prefix):
    "None once r2 prefers none of its addresses from the prefix"
    addrs = _r2_slaac_addrs(r2, prefix)
    if not addrs:
        return "r2 has no address from {}".format(prefix)
    for info in addrs:
        if info.get("preferred_life_time") != 0:
            return "r2 still prefers {}".format(info)
    return None


def _r1_tx_ra_failed(tgen):
    "How many RAs the kernel has refused from zebra on r1-eth0"
    with open(os.path.join(tgen.logdir, "r1", "zebra.log"), encoding="utf-8") as log:
        return len(TX_RA_FAILED.findall(log.read()))


def _r1_tx_ra_failed_more_than(tgen, count):
    return _r1_tx_ra_failed(tgen) > count


def _r1_refuse_icmpv6(r1, refuse):
    "Have the kernel refuse the ICMPv6 packets r1 sends, RAs included, or stop that"
    set_protocol_output_filter(r1, socket.IPPROTO_ICMPV6, refuse, "ipv6")


def _r1_eth0(r1, *commands):
    "Apply interface commands to r1-eth0 in one vtysh call"
    lines = ("configure terminal", "interface r1-eth0") + commands + ("",)
    r1.vtysh_cmd("\n".join(lines))


def _r1_eth0_state(r1):
    "What 'show interface r1-eth0 json' says about r1-eth0"
    return r1.vtysh_cmd("show interface r1-eth0 json", isjson=True)["r1-eth0"]


def _r1_flush_done(r1, ra_enabled):
    "None once r1 holds no prefix flush for r1-eth0 and has RAs on or off as told"
    state = _r1_eth0_state(r1)
    if state.get("ndFlush"):
        return "r1 is still flushing on r1-eth0: {}".format(state["ndFlush"])
    # ndRouterAdvertisementsSent is shown only while RAs are enabled.
    if ("ndRouterAdvertisementsSent" in state) != ra_enabled:
        return "r1 has RAs {} on r1-eth0".format("off" if ra_enabled else "on")
    return None


def _r1_advertises(r1, r2, *prefixes):
    "r1 sends RAs with the prefixes and no flush pending, and r2 prefers each"
    _r1_eth0(r1, "no ipv6 nd suppress-ra")
    test_func = partial(_r1_flush_done, r1, True)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, result

    if prefixes:
        _r1_eth0(r1, *["ipv6 nd prefix {}".format(prefix) for prefix in prefixes])
    for prefix in prefixes:
        test_func = partial(_r2_prefers_prefix, r2, prefix)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, result


def _r1_flush_ends(r1):
    "Wait until r1 holds no prefix flush for r1-eth0 and has RAs switched off"
    test_func = partial(_r1_flush_done, r1, False)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    return result


def _r2_receiving(receiver, log):
    "True once the receiver on r2 has its socket, or has ended"
    return receiver.poll() is not None or "receiving on r2-eth0" in log.read_text(
        encoding="utf-8"
    )


@contextmanager
def _r2_ra_capture(r2, name):
    "Record each RA r2 receives on r2-eth0 in a file while the block runs"
    if not topotest.is_linux():
        pytest.skip("The RA receiver uses a Linux packet socket")

    log = r2.net.rundir / "{}.log".format(name)
    stop = r2.net.rundir / "{}.stop".format(name)
    with open(log, "w", encoding="utf-8") as out:
        receiver = r2.popen(
            [sys.executable, "-u", "-c", RA_RECEIVER, "r2-eth0", str(stop)],
            stdout=out,
            stderr=subprocess.STDOUT,
        )

    try:
        test_func = partial(_r2_receiving, receiver, log)
        _, result = topotest.run_and_expect(test_func, True, count=30, wait=0.5)
        assert (
            result is True and receiver.poll() is None
        ), "r2: the RA receiver did not start: {}".format(
            log.read_text(encoding="utf-8")
        )
        yield log
    finally:
        stop.touch()
        try:
            receiver.wait(timeout=10)
        except subprocess.TimeoutExpired:
            receiver.kill()
            raise

    assert receiver.returncode == 0, "r2: the RA receiver failed: {}".format(
        log.read_text(encoding="utf-8")
    )


def _ras_received(log):
    "The RAs of a capture, in the order r2 received them"
    ras = []
    text = log.read_text(encoding="utf-8")

    # The receiver may be in the middle of its last line.
    for line in text[: text.rfind("\n") + 1].splitlines():
        fields = line.split()
        if len(fields) != 2 or not re.fullmatch(r"\d+\.\d{9}", fields[0]):
            continue
        packet = bytes.fromhex(fields[1])

        # The RA follows the 40 bytes of the IPv6 header: type, code and
        # checksum, then the fields that zebra fills in.
        hop_limit, flags, lifetime, reachable, retransmit = struct.unpack(
            "!BBHII", packet[44:56]
        )

        options = []
        prefixes = {}
        prefix_flags = {}
        lladdr = None
        offset = 56
        while offset < len(packet):
            size = packet[offset + 1] * 8 if offset + 2 <= len(packet) else 0
            assert size and offset + size <= len(
                packet
            ), "r2 received an RA with a broken option: {}".format(line)
            options.append(packet[offset])
            # Source Link-Layer Address: the address at 2.
            if packet[offset] == 1:
                assert (
                    size == 8
                ), "r2 received an RA with a broken address option: {}".format(line)
                lladdr = packet[offset + 2 : offset + 8].hex(":")
            # Prefix Information: the prefix length at 2, the flags at 3, the
            # lifetimes at 4 and 8, the prefix at 16.
            if packet[offset] == 3:
                assert (
                    size == 32
                ), "r2 received an RA with a broken prefix option: {}".format(line)
                prefix = str(
                    ipaddress.ip_network(
                        (packet[offset + 16 : offset + 32], packet[offset + 2]),
                        strict=False,
                    )
                )
                assert (
                    prefix not in prefixes
                ), "r2 received an RA with two options for {}: {}".format(prefix, line)
                prefixes[prefix] = struct.unpack(
                    "!II", packet[offset + 4 : offset + 12]
                )
                prefix_flags[prefix] = packet[offset + 3]
            offset += size

        ras.append(
            {
                "time": float(fields[0]),
                "source": str(ipaddress.ip_address(packet[8:24])),
                "router_lifetime": lifetime,
                "header": (hop_limit, flags, reachable, retransmit),
                "options": options,
                "prefixes": prefixes,
                "prefix_flags": prefix_flags,
                "lladdr": lladdr,
            }
        )
    return ras


def _ras_text(ras):
    "One line for each RA, for the log and for a failed assert"
    lines = []
    for ra in ras:
        prefixes = [
            "{} {}/{} flags {:#04x}".format(
                prefix, valid, preferred, ra["prefix_flags"][prefix]
            )
            for prefix, (valid, preferred) in ra["prefixes"].items()
        ]
        lines.append(
            "{:.3f} from {} router lifetime {} hop limit {} flags {:#04x} "
            "reachable {} retransmit {} options {} prefixes [{}]".format(
                ra["time"],
                ra["source"],
                ra["router_lifetime"],
                ra["header"][0],
                ra["header"][1],
                ra["header"][2],
                ra["header"][3],
                ra["options"],
                ", ".join(prefixes),
            )
        )
    return "\n".join(lines) or "none"


def _final_ras(ras):
    "The RAs with a router lifetime of zero"
    return [ra for ra in ras if ra["router_lifetime"] == 0]


def _withdrawals(ras, prefix):
    "The RAs that carry the prefix with both lifetimes zero"
    return [ra for ra in ras if ra["prefixes"].get(prefix) == (0, 0)]


def _too_close(ras):
    "The RAs that follow the one before them by less than a flush period"
    return [
        later
        for earlier, later in zip(ras, ras[1:])
        if later["time"] - earlier["time"] < FLUSH_PERIOD - CLOCK_MARGIN
    ]


def _r1_suppresses(r1, *commands):
    """
    Give r1 the commands, and then 'ipv6 nd suppress-ra' in a vtysh call of
    its own.  Returns the time of time.time() before that call and after it.
    The test and the receiver on r2 are on one host, so these times and the
    receive times of the kernel are from one clock.
    """
    if commands:
        _r1_eth0(r1, *commands)
    before = time.time()
    _r1_eth0(r1, "ipv6 nd suppress-ra")
    return before, time.time()


def _flush_timer_came_round(started, suppressed):
    """
    The reason to skip a case on a host so slow that the flush timer, which
    starts with the first command of the case, may have sent an RA before r1
    was done with 'ipv6 nd suppress-ra'.  None on any other host.  No RA goes
    into this, so an RA that is missing fails its case.
    """
    taken = suppressed - started
    if taken < FLUSH_PERIOD - CLOCK_MARGIN:
        return None
    return (
        "r1 took {:.1f} seconds up to the end of 'ipv6 nd suppress-ra', "
        "the flush timer came round".format(taken)
    )


def _suppress_ra_missing(ras, before, after):
    """
    None when the first final RA r2 received is the one of 'ipv6 nd
    suppress-ra', and every RA r2 received after it is a final one too.
    """
    finals = _final_ras(ras)
    if not finals or not before <= finals[0]["time"] <= after + CLOCK_MARGIN:
        return "r2 heard no final RA while r1 suppressed RAs:\n{}".format(
            _ras_text(finals)
        )
    live = [
        ra for ra in ras if ra["time"] > finals[0]["time"] and ra["router_lifetime"]
    ]
    if live:
        return (
            "r2 heard an RA with a router lifetime after the suppress RA:\n{}".format(
                _ras_text(live)
            )
        )
    return None


def test_suppress_ra_keeps_refused_flush():
    "A deprecation whose RAs the kernel refused outlives 'ipv6 nd suppress-ra'"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _r1_advertises(r1, r2, FLUSH_PREFIX)

    with _r2_ra_capture(r2, "ra_refused") as log:
        before = _r1_tx_ra_failed(tgen)
        _r1_refuse_icmpv6(r1, True)

        try:
            # The periodic RA is the first to hit the filter.
            test_func = partial(_r1_tx_ra_failed_more_than, tgen, before)
            _, result = topotest.run_and_expect(test_func, True, count=30, wait=1)
            assert (
                result is True
            ), "r1: the filter did not make the RA send of zebra fail"

            # frr-reload removes the prefix and suppresses RAs as two commands.
            # Each sends an RA at once, and r1 is asked for its flush queue
            # after each.
            before = _r1_tx_ra_failed(tgen)
            _r1_eth0(r1, "no ipv6 nd prefix {}".format(FLUSH_PREFIX))
            removed = _r1_eth0_state(r1)
            _r1_eth0(r1, "ipv6 nd suppress-ra")

            # The kernel refused at least two more RAs of zebra from the
            # removal on.
            test_func = partial(_r1_tx_ra_failed_more_than, tgen, before + 1)
            _, result = topotest.run_and_expect(test_func, True, count=15, wait=1)
            assert result is True, "r1: the kernel did not refuse the zero-lifetime RAs"

            # A refused RA uses up nothing, so the queue holds the whole burst
            # for as long as the filter is in place, and r2 has heard no
            # withdrawal.
            state = _r1_eth0_state(r1)
            held = _r2_prefers_prefix(r2, FLUSH_PREFIX)
        finally:
            # The filter leaves with this test, whatever its result.
            freed = time.time()
            _r1_refuse_icmpv6(r1, False)

        logger.info("r1 flush queue with RAs refused: %s", state.get("ndFlush"))
        expected = [
            {
                "prefix": FLUSH_PREFIX,
                "validLifetime": 0,
                "preferredLifetime": 0,
                "raRemaining": MAX_FINAL_RAS,
            }
        ]

        # A sent RA of the removal would have left two RAs of the burst ...
        assert (
            removed.get("ndFlush") == expected
        ), "r1 does not hold the whole burst for {} after its removal: {}".format(
            FLUSH_PREFIX, removed.get("ndFlush")
        )

        # ... and so would a sent suppress RA.
        assert (
            "ndRouterAdvertisementsSent" not in state
        ), "r1 still has RAs on for r1-eth0 after 'ipv6 nd suppress-ra'"
        assert (
            state.get("ndFlush") == expected
        ), "r1 does not hold the whole burst for {} while its RAs are refused: {}".format(
            FLUSH_PREFIX, state.get("ndFlush")
        )
        assert held is None, held

        # Once the kernel takes RAs again the burst deprecates the address of r2.
        test_func = partial(_r2_deprecated, r2, FLUSH_PREFIX)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, result
        result = _r1_flush_ends(r1)

    assert result is None, result

    # r2 heard the burst once the filter was gone, and no other RA: three
    # final RAs with the withdrawal and the link-layer address option, each a
    # flush period behind the one before it.
    ras = _ras_received(log)
    finals = _final_ras(ras)
    logger.info("r2 heard:\n%s", _ras_text(ras))
    early = [
        ra for ra in _withdrawals(ras, FLUSH_PREFIX) + finals if ra["time"] < freed
    ]
    assert not early, "r2 heard an RA that the filter on r1 was to drop:\n{}".format(
        _ras_text(early)
    )
    live = [ra for ra in ras if ra["time"] >= freed and ra["router_lifetime"]]
    assert not live, "r2 heard an RA with a router lifetime from r1:\n{}".format(
        _ras_text(live)
    )
    assert [(ra["prefixes"], ra["options"]) for ra in finals] == [
        ({FLUSH_PREFIX: (0, 0)}, FLUSH_RA_OPTIONS)
    ] * MAX_FINAL_RAS, "r2 did not hear the withdrawal of {} in {} final RAs and no other:\n{}".format(
        FLUSH_PREFIX, MAX_FINAL_RAS, _ras_text(ras)
    )
    assert not _too_close(
        finals
    ), "r1 sent RAs of the burst less than {:.1f} seconds apart:\n{}".format(
        FLUSH_PERIOD - CLOCK_MARGIN, _ras_text(finals)
    )


def test_suppress_ra_limits_final_ras():
    "r2 hears two withdrawals in three final RAs, and no fourth final RA"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _r1_advertises(r1, r2, *FLUSH_MORE_PREFIXES)

    with _r2_ra_capture(r2, "ra_limit") as log:
        # The first removal sends one RA of its three at once and the second
        # waits for the flush timer, so the two bursts differ in what is left
        # when r1 suppresses RAs.
        removals = [
            "no ipv6 nd prefix {}".format(prefix) for prefix in FLUSH_MORE_PREFIXES
        ]
        started = time.time()
        before, after = _r1_suppresses(r1, *removals)

        # Nothing more leaves r1 once the queue is empty.
        result = _r1_flush_ends(r1)

    assert result is None, result

    ras = _ras_received(log)
    finals = _final_ras(ras)
    logger.info("r2 heard:\n%s", _ras_text(ras))
    skip = _flush_timer_came_round(started, after)
    if skip:
        pytest.skip(skip)
    result = _suppress_ra_missing(ras, before, after)
    assert result is None, result

    # The suppress RA carries both withdrawals without using up an RA of a
    # burst that has two or fewer left, and it holds each burst to two more.
    # So both withdrawals are in each of the two RAs behind it, and r1 sends
    # no fourth final RA for the burst that had three left.
    withdrawn = {prefix: (0, 0) for prefix in FLUSH_MORE_PREFIXES}
    assert (
        len(finals) == MAX_FINAL_RAS
    ), "r2 did not hear {} final RAs from r1:\n{}".format(
        MAX_FINAL_RAS, _ras_text(finals)
    )
    for prefix in FLUSH_MORE_PREFIXES:
        assert finals[0]["prefixes"].get(prefix) == (
            0,
            0,
        ), "the suppress RA does not withdraw {}:\n{}".format(prefix, _ras_text(finals))
    assert [ra["prefixes"] for ra in finals[1:]] == [
        withdrawn
    ] * 2, "the RAs behind the suppress RA do not carry the two withdrawals and no other prefix:\n{}".format(
        _ras_text(finals)
    )
    assert not _too_close(
        finals
    ), "r1 sent final RAs less than {:.1f} seconds apart:\n{}".format(
        FLUSH_PERIOD - CLOCK_MARGIN, _ras_text(finals)
    )
    for prefix in FLUSH_MORE_PREFIXES:
        result = _r2_deprecated(r2, prefix)
        assert result is None, result


def test_suppress_ra_spaces_last_ra():
    "The RA a flush still owes follows the suppress RA by a flush period"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # The clear sends its first RA at once only when no flush is running, and
    # it needs RAs switched on.
    _r1_advertises(r1, r2)

    # An operator who turns fast retransmission off asks for RAs that are
    # MIN_DELAY_BETWEEN_RAS apart.
    _r1_eth0(r1, "no ipv6 nd ra-fast-retrans")
    state = _r1_eth0_state(r1)
    try:
        assert (
            state.get("ndRouterAdvertisementsDoNotUseFastRetransmit") is True
        ), "r1 still has fast retransmission on for r1-eth0: {}".format(state)
        with _r2_ra_capture(r2, "ra_spaced") as log:
            clear = "clear ipv6 nd prefix {} interface r1-eth0 count 2"
            started = time.time()
            output = r1.vtysh_cmd(clear.format(FLUSH_UNADVERTISED_PREFIX))
            assert "%" not in output, "r1 refused the clear: {}".format(output)

            # The suppress RA leaves part way through the flush period.
            topotest.sleep(1, "r1 waits before it suppresses RAs")
            before, after = _r1_suppresses(r1)
            result = _r1_flush_ends(r1)
    finally:
        _r1_eth0(r1, "ipv6 nd ra-fast-retrans")

    assert result is None, result

    ras = _ras_received(log)
    finals = _final_ras(ras)
    logger.info("r2 heard:\n%s", _ras_text(ras))
    skip = _flush_timer_came_round(started, after)
    if skip:
        pytest.skip(skip)

    # The clear sent its first RA before r1 suppressed RAs, and that RA is no
    # final one: the window of the suppress RA starts after the wait.
    result = _suppress_ra_missing(ras, before, after)
    assert result is None, result
    first = [
        ra for ra in _withdrawals(ras, FLUSH_UNADVERTISED_PREFIX) if ra["time"] < before
    ]
    assert first, "r2 heard no withdrawal of {} from the clear itself:\n{}".format(
        FLUSH_UNADVERTISED_PREFIX, _ras_text(ras)
    )

    # The suppress RA carries the withdrawal a second time, and the RA the
    # flush still owes is the one that covers a drop.  It carries the
    # withdrawal and the link-layer address of r1.
    assert len(finals) == 2 and finals == _withdrawals(
        finals, FLUSH_UNADVERTISED_PREFIX
    ), "r2 did not hear the withdrawal of {} in two final RAs:\n{}".format(
        FLUSH_UNADVERTISED_PREFIX, _ras_text(ras)
    )
    assert (
        finals[1]["prefixes"] == {FLUSH_UNADVERTISED_PREFIX: (0, 0)}
        and finals[1]["options"] == FLUSH_RA_OPTIONS
    ), "the last RA of the flush carries more than the withdrawal:\n{}".format(
        _ras_text(finals)
    )
    assert not _too_close(
        finals
    ), "r1 sent the last RA of the flush less than {:.1f} seconds after the suppress RA:\n{}".format(
        FLUSH_PERIOD - CLOCK_MARGIN, _ras_text(finals)
    )


def test_suppress_ra_keeps_cleared_prefix_deprecated():
    "No RA of a pending flush renews a cleared prefix once RAs are suppressed"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _r1_advertises(r1, r2, FLUSH_CLEARED_PREFIX, FLUSH_REMOVED_PREFIX)

    with _r2_ra_capture(r2, "ra_cleared") as log:
        # The clear leaves its prefix configured and has one RA left when r1
        # suppresses RAs.  The removal still has its three then, and the
        # suppress RA brings them down to two, so its burst ends one RA later.
        clear = "clear ipv6 nd prefix {} interface r1-eth0 count 2"
        started = time.time()
        output = r1.vtysh_cmd(clear.format(FLUSH_CLEARED_PREFIX))
        assert "%" not in output, "r1 refused the clear: {}".format(output)
        before, after = _r1_suppresses(
            r1, "no ipv6 nd prefix {}".format(FLUSH_REMOVED_PREFIX)
        )
        result = _r1_flush_ends(r1)

    # The cleared prefix leaves r1 with this test.
    _r1_eth0(r1, "no ipv6 nd prefix {}".format(FLUSH_CLEARED_PREFIX))
    assert result is None, result

    ras = _ras_received(log)
    finals = _final_ras(ras)
    logger.info("r2 heard:\n%s", _ras_text(ras))
    skip = _flush_timer_came_round(started, after)
    if skip:
        pytest.skip(skip)
    result = _suppress_ra_missing(ras, before, after)
    assert result is None, result

    # The suppress RA withdraws both prefixes.  The RA behind it ends the burst
    # of the clear, and the last one carries the removed prefix alone: the
    # cleared prefix is still configured, and r1 does not announce it again.
    assert (
        len(finals) == MAX_FINAL_RAS
    ), "r2 did not hear {} final RAs from r1:\n{}".format(
        MAX_FINAL_RAS, _ras_text(finals)
    )
    for prefix in (FLUSH_CLEARED_PREFIX, FLUSH_REMOVED_PREFIX):
        assert finals[0]["prefixes"].get(prefix) == (
            0,
            0,
        ), "the suppress RA does not withdraw {}:\n{}".format(prefix, _ras_text(finals))
    assert [ra["prefixes"] for ra in finals[1:]] == [
        {FLUSH_CLEARED_PREFIX: (0, 0), FLUSH_REMOVED_PREFIX: (0, 0)},
        {FLUSH_REMOVED_PREFIX: (0, 0)},
    ], "the RAs behind the suppress RA carry more or less than the pending withdrawals:\n{}".format(
        _ras_text(finals)
    )
    assert not _too_close(
        finals
    ), "r1 sent final RAs less than {:.1f} seconds apart:\n{}".format(
        FLUSH_PERIOD - CLOCK_MARGIN, _ras_text(finals)
    )
    for prefix in (FLUSH_CLEARED_PREFIX, FLUSH_REMOVED_PREFIX):
        result = _r2_deprecated(r2, prefix)
        assert result is None, result


def test_suppress_ra_flush_ignores_later_settings():
    "A setting r1 is given after 'ipv6 nd suppress-ra' reaches no RA of a pending flush"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _r1_advertises(r1, r2, FLUSH_LATE_PREFIX)
    lladdr = get_interface_in_kernel(tgen, "r1", "r1-eth0")["address"]

    try:
        _r1_eth0(r1, *FLUSH_EARLY_SETTINGS)
        with _r2_ra_capture(r2, "ra_settings") as log:
            # The clear has two RAs left behind the suppress RA, the first of
            # them a flush period later.  r1 gets the settings before it.
            clear = "clear ipv6 nd prefix {} interface r1-eth0 count 3"
            started = time.time()
            output = r1.vtysh_cmd(clear.format(FLUSH_LATE_PREFIX))
            assert "%" not in output, "r1 refused the clear: {}".format(output)
            before, after = _r1_suppresses(r1)
            _r1_eth0(r1, *FLUSH_LATE_SETTINGS)
            configured = time.time()
            config = r1.vtysh_cmd("show running-config")
            result = _r1_flush_ends(r1)
    finally:
        _r1_eth0(r1, *FLUSH_LATE_SETTINGS_OFF)

    assert result is None, result
    missing = [setting for setting in FLUSH_LATE_SETTINGS if setting not in config]
    assert not missing, "r1 did not take {}:\n{}".format(missing, config)

    ras = _ras_received(log)
    finals = _final_ras(ras)
    logger.info("r2 heard:\n%s", _ras_text(ras))
    skip = _flush_timer_came_round(started, after)
    if skip:
        pytest.skip(skip)
    result = _suppress_ra_missing(ras, before, after)
    assert result is None, result
    assert (
        len(finals) == MAX_FINAL_RAS
    ), "r2 did not hear {} final RAs from r1:\n{}".format(
        MAX_FINAL_RAS, _ras_text(finals)
    )

    # The suppress RA left before r1 had the later settings, with the header
    # and the prefix flags of the earlier ones.  The two RAs behind it repeat
    # its header and the withdrawal with the flags it had there, next to the
    # link-layer address of r1-eth0, and they carry nothing else.
    suppress, retries = finals[0], finals[1:]
    assert suppress["prefixes"].get(FLUSH_LATE_PREFIX) == (
        0,
        0,
    ), "the suppress RA does not withdraw {}:\n{}".format(
        FLUSH_LATE_PREFIX, _ras_text(finals)
    )
    assert (suppress["header"], suppress["prefix_flags"][FLUSH_LATE_PREFIX]) == (
        FLUSH_EARLY_HEADER,
        FLUSH_EARLY_PREFIX_FLAGS,
    ), "the suppress RA does not have what r1 was given before it:\n{}".format(
        _ras_text(finals)
    )
    assert [ra["options"] for ra in retries] == [
        FLUSH_RA_OPTIONS
    ] * 2, "r1 announced an option it was given after 'ipv6 nd suppress-ra':\n{}".format(
        _ras_text(finals)
    )
    assert [ra["prefixes"] for ra in retries] == [
        {FLUSH_LATE_PREFIX: (0, 0)}
    ] * 2, "the RAs behind the suppress RA carry more or less than the withdrawal of {}:\n{}".format(
        FLUSH_LATE_PREFIX, _ras_text(finals)
    )
    assert [ra["header"] for ra in retries] == [
        suppress["header"]
    ] * 2, "r1 changed the RA header after 'ipv6 nd suppress-ra':\n{}".format(
        _ras_text(finals)
    )
    assert [ra["prefix_flags"] for ra in retries] == [
        {FLUSH_LATE_PREFIX: suppress["prefix_flags"][FLUSH_LATE_PREFIX]}
    ] * 2, "r1 changed the flags of {} after 'ipv6 nd suppress-ra':\n{}".format(
        FLUSH_LATE_PREFIX, _ras_text(finals)
    )
    assert [ra["lladdr"] for ra in retries] == [
        lladdr
    ] * 2, "an RA of the flush does not carry the link-layer address {}: {}".format(
        lladdr, [ra["lladdr"] for ra in retries]
    )
    assert not _too_close(
        finals
    ), "r1 sent final RAs less than {:.1f} seconds apart:\n{}".format(
        FLUSH_PERIOD - CLOCK_MARGIN, _ras_text(finals)
    )
    result = _r2_deprecated(r2, FLUSH_LATE_PREFIX)
    assert result is None, result

    # All of this proves the point only when an RA of the flush left after r1
    # had every setting.
    if retries[-1]["time"] <= configured:
        pytest.skip(
            "r1 had its settings {:.1f} seconds after the suppress RA, "
            "behind the last RA of the flush".format(configured - suppress["time"])
        )


def test_suppress_ra_withdraws_prefix_removed_later():
    "A prefix removed while its flush is pending is withdrawn in the RAs still owed"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _r1_advertises(r1, r2, FLUSH_SHORTENED_PREFIX)

    with _r2_ra_capture(r2, "ra_removed_later") as log:
        # The clear shortens the lifetimes of a prefix that stays configured,
        # and has two RAs left behind the suppress RA.  r1 loses the prefix
        # before the first of them.
        clear = (
            "clear ipv6 nd prefix {} interface r1-eth0 count 3 "
            "valid-lifetime 7300 preferred-lifetime 3600"
        )
        started = time.time()
        output = r1.vtysh_cmd(clear.format(FLUSH_SHORTENED_PREFIX))
        assert "%" not in output, "r1 refused the clear: {}".format(output)
        before, after = _r1_suppresses(r1)
        removing = time.time()
        _r1_eth0(r1, "no ipv6 nd prefix {}".format(FLUSH_SHORTENED_PREFIX))
        removed = time.time()
        result = _r1_flush_ends(r1)

    assert result is None, result

    ras = _ras_received(log)
    finals = _final_ras(ras)
    logger.info("r2 heard:\n%s", _ras_text(ras))
    skip = _flush_timer_came_round(started, after)
    if skip:
        pytest.skip(skip)
    result = _suppress_ra_missing(ras, before, after)
    assert result is None, result
    assert (
        len(finals) == MAX_FINAL_RAS
    ), "r2 did not hear {} final RAs from r1:\n{}".format(
        MAX_FINAL_RAS, _ras_text(finals)
    )

    # The suppress RA has the lifetimes of the clear.  r1 serves the prefix no
    # longer once the removal is done, so an RA that leaves after it withdraws
    # the prefix, with the flags it had in the suppress RA.  An RA that left
    # before r1 was told still has the lifetimes of the clear.
    kept = {FLUSH_SHORTENED_PREFIX: (7300, 3600)}
    withdrawn = {FLUSH_SHORTENED_PREFIX: (0, 0)}
    suppress, retries = finals[0], finals[1:]
    assert suppress["prefixes"].get(FLUSH_SHORTENED_PREFIX) == (
        7300,
        3600,
    ), "the suppress RA does not carry the lifetimes of the clear:\n{}".format(
        _ras_text(finals)
    )
    wrong = [
        ra
        for ra in retries
        if ra["prefixes"] != (kept if ra["time"] < removing else withdrawn)
        and not (removing <= ra["time"] <= removed and ra["prefixes"] == kept)
    ]
    assert not wrong, "r1 did not withdraw {} after its removal:\n{}".format(
        FLUSH_SHORTENED_PREFIX, _ras_text(finals)
    )
    assert [ra["prefix_flags"] for ra in retries] == [
        {FLUSH_SHORTENED_PREFIX: suppress["prefix_flags"][FLUSH_SHORTENED_PREFIX]}
    ] * 2, "r1 changed the flags of {} after 'ipv6 nd suppress-ra':\n{}".format(
        FLUSH_SHORTENED_PREFIX, _ras_text(finals)
    )
    assert not _too_close(
        finals
    ), "r1 sent final RAs less than {:.1f} seconds apart:\n{}".format(
        FLUSH_PERIOD - CLOCK_MARGIN, _ras_text(finals)
    )

    # This proves the point only when an RA of the flush left after r1 had
    # lost the prefix.  No RA withdraws the prefix otherwise, and r2 keeps
    # its address preferred.
    if retries[-1]["time"] <= removed:
        pytest.skip(
            "r1 lost the prefix {:.1f} seconds after the suppress RA, "
            "behind the last RA of the flush".format(removed - suppress["time"])
        )
    result = _r2_deprecated(r2, FLUSH_SHORTENED_PREFIX)
    assert result is None, result


def test_suppress_ra_withdraws_prefix_removed_before():
    "A cleared prefix that r1 loses before it suppresses RAs is withdrawn as well"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # Hosts form no address from this prefix, so its removal queues no
    # withdrawal of its own.
    _r1_advertises(r1, r2)
    _r1_eth0(r1, "ipv6 nd prefix {} no-autoconfig".format(FLUSH_UNUSED_PREFIX))

    with _r2_ra_capture(r2, "ra_removed_before") as log:
        # The clear announces the prefix with lifetimes above zero, and has two
        # RAs left when r1 loses the prefix and then suppresses RAs.
        clear = (
            "clear ipv6 nd prefix {} interface r1-eth0 count 3 "
            "valid-lifetime 7300 preferred-lifetime 3600"
        )
        started = time.time()
        output = r1.vtysh_cmd(clear.format(FLUSH_UNUSED_PREFIX))
        assert "%" not in output, "r1 refused the clear: {}".format(output)
        before, after = _r1_suppresses(
            r1, "no ipv6 nd prefix {}".format(FLUSH_UNUSED_PREFIX)
        )
        result = _r1_flush_ends(r1)

    assert result is None, result

    ras = _ras_received(log)
    finals = _final_ras(ras)
    logger.info("r2 heard:\n%s", _ras_text(ras))
    skip = _flush_timer_came_round(started, after)
    if skip:
        pytest.skip(skip)
    result = _suppress_ra_missing(ras, before, after)
    assert result is None, result

    # The clear itself announced the lifetimes it was given.  r1 serves the
    # prefix no longer when it suppresses RAs, so each of the three final RAs
    # withdraws it, and r2 forms no address from it.
    first = [
        ra
        for ra in ras
        if ra["time"] < before
        and ra["prefixes"].get(FLUSH_UNUSED_PREFIX) == (7300, 3600)
    ]
    assert first, "r2 heard no RA of the clear with its lifetimes for {}:\n{}".format(
        FLUSH_UNUSED_PREFIX, _ras_text(ras)
    )
    assert (
        len(finals) == MAX_FINAL_RAS
    ), "r2 did not hear {} final RAs from r1:\n{}".format(
        MAX_FINAL_RAS, _ras_text(finals)
    )
    assert finals[0]["prefixes"].get(FLUSH_UNUSED_PREFIX) == (
        0,
        0,
    ), "the suppress RA does not withdraw {}:\n{}".format(
        FLUSH_UNUSED_PREFIX, _ras_text(finals)
    )
    assert [ra["prefixes"] for ra in finals[1:]] == [
        {FLUSH_UNUSED_PREFIX: (0, 0)}
    ] * 2, "the RAs behind the suppress RA do not withdraw {} and nothing else:\n{}".format(
        FLUSH_UNUSED_PREFIX, _ras_text(finals)
    )
    assert not _too_close(
        finals
    ), "r1 sent final RAs less than {:.1f} seconds apart:\n{}".format(
        FLUSH_PERIOD - CLOCK_MARGIN, _ras_text(finals)
    )
    addrs = _r2_slaac_addrs(r2, FLUSH_UNUSED_PREFIX)
    assert not addrs, "r2 formed an address from {}: {}".format(
        FLUSH_UNUSED_PREFIX, addrs
    )


def _r1_link_locals(r1):
    "The link-local addresses of r1-eth0"
    link = get_interface_in_kernel(get_topogen(), r1.name, "r1-eth0")
    return [
        info["local"]
        for info in link["addr_info"]
        if ipaddress.ip_address(info["local"]).is_link_local
    ]


def _r1_zebra_has_address(r1, address):
    "Whether zebra has the address on r1-eth0"
    addresses = _r1_eth0_state(r1).get("ipAddresses", [])
    return any(entry["address"].split("/")[0] == address for entry in addresses)


def _r2_heard_final_ra_from(log, source):
    "True once r2 has received a final RA from the address"
    return any(ra["source"] == source for ra in _final_ras(_ras_received(log)))


def test_suppress_ra_flush_keeps_router_retraction():
    "An RA of a pending flush leaves a deferred retraction of an old address alone"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _r1_advertises(r1, r2, FLUSH_RETRACT_PREFIX)
    old = _r1_link_locals(r1)
    assert len(old) == 1, "r1-eth0 has not one link-local address: {}".format(old)
    old = old[0]

    with _r2_ra_capture(r2, "ra_retraction") as log:
        _r1_refuse_icmpv6(r1, True)

        try:
            # r1 moves to a new link-local address.  zebra withdraws the old
            # one as a default router with final RAs from that address.  The
            # kernel refuses them, so zebra keeps the address to try again
            # with its next RA.  zebra learns the new address once its
            # duplicate address detection is over, and the old one goes then.
            create_address_on_interface(
                tgen, "r1", "r1-eth0", "{}/64".format(NEW_LINK_LOCAL)
            )
            test_func = partial(_r1_zebra_has_address, r1, NEW_LINK_LOCAL)
            _, result = topotest.run_and_expect(test_func, True, count=30, wait=0.5)
            assert result is True, "zebra on r1 has no {} on r1-eth0".format(
                NEW_LINK_LOCAL
            )
            delete_address_on_interface(tgen, "r1", "r1-eth0", "{}/64".format(old))
            test_func = partial(_r1_zebra_has_address, r1, old)
            _, result = topotest.run_and_expect(test_func, False, count=30, wait=0.5)
            assert result is False, "zebra on r1 still has {} on r1-eth0".format(old)

            # The kernel refuses the RA of the removal and the suppress RA as
            # well, so r1 has RAs off with a whole burst and the retraction
            # pending.
            _r1_suppresses(r1, "no ipv6 nd prefix {}".format(FLUSH_RETRACT_PREFIX))
        finally:
            freed = time.time()
            _r1_refuse_icmpv6(r1, False)

        # The burst leaves with RAs off.  zebra sends a retraction only on an
        # interface that has RAs on, so the old address has to wait.
        result = _r1_flush_ends(r1)
        assert result is None, result
        enabled = time.time()

        # The first RA after RAs are on again retries the retraction.
        _r1_eth0(r1, "no ipv6 nd suppress-ra")
        test_func = partial(_r2_heard_final_ra_from, log, old)
        _, heard = topotest.run_and_expect(test_func, True, count=20, wait=0.5)

    ras = _ras_received(log)
    finals = _final_ras(ras)
    logger.info("r2 heard:\n%s", _ras_text(ras))
    early = [ra for ra in finals if ra["time"] < freed]
    assert not early, "r2 heard an RA that the filter on r1 was to drop:\n{}".format(
        _ras_text(early)
    )

    # The three RAs of the burst are from the new address of r1 ...
    burst = [ra for ra in finals if ra["time"] < enabled]
    assert [(ra["source"], ra["prefixes"], ra["options"]) for ra in burst] == [
        (NEW_LINK_LOCAL, {FLUSH_RETRACT_PREFIX: (0, 0)}, FLUSH_RA_OPTIONS)
    ] * MAX_FINAL_RAS, "r2 did not hear the withdrawal of {} in {} final RAs from {}:\n{}".format(
        FLUSH_RETRACT_PREFIX, MAX_FINAL_RAS, NEW_LINK_LOCAL, _ras_text(finals)
    )
    assert not _too_close(
        burst
    ), "r1 sent RAs of the burst less than {:.1f} seconds apart:\n{}".format(
        FLUSH_PERIOD - CLOCK_MARGIN, _ras_text(burst)
    )

    # ... and the retraction they left alone reaches r2 from the old one.
    assert (
        heard is True
    ), "r2 heard no final RA from {} once r1 had RAs on again:\n{}".format(
        old, _ras_text(ras)
    )
    late = [ra for ra in finals if ra["time"] >= enabled]
    assert [ra["source"] for ra in late] == [
        old
    ] * MAX_FINAL_RAS, "r2 did not hear {} final RAs from {} and from no other address once r1 had RAs on again:\n{}".format(
        MAX_FINAL_RAS, old, _ras_text(late)
    )


def _r1_nd_prefix_lines(r1, prefix):
    "The 'ipv6 nd prefix' lines of the running config of r1 for the prefix"
    return [
        line.strip()
        for line in r1.vtysh_cmd("show running-config").splitlines()
        if line.strip().startswith("ipv6 nd prefix {}".format(prefix))
    ]


def _r1_changes(r1, *commands):
    "Apply the commands to r1-eth0, and return the time once r1 has them"
    _r1_eth0(r1, *commands)
    return time.time()


def _ras_after(log, since):
    "The RAs of a capture that r2 received after the time"
    return [ra for ra in _ras_received(log) if ra["time"] > since]


def _r2_heard_ras_after(log, since, count):
    "True once r2 has received the number of RAs after the time"
    return len(_ras_after(log, since)) >= count


def _r2_next_ras(log, since, count=2):
    "Wait for the next RAs r2 receives after the time, and return them"
    test_func = partial(_r2_heard_ras_after, log, since, count)
    _, result = topotest.run_and_expect(test_func, True, count=40, wait=0.5)
    ras = _ras_after(log, since)
    assert result is True, "r2 heard fewer than {} RAs from r1:\n{}".format(
        count, _ras_text(ras)
    )
    return ras


def _r2_heard_withdrawal_after(log, since, prefix):
    "True once r2 has received an RA after the time that withdraws the prefix"
    return bool(_withdrawals(_ras_after(log, since), prefix))


def _advertised_with_defaults(ras, prefix):
    "The RAs that do not carry the prefix with the default lifetimes and flags"
    return [
        ra
        for ra in ras
        if ra["prefixes"].get(prefix) != DEFAULT_PREFIX_LIFETIMES
        or ra["prefix_flags"].get(prefix) != DEFAULT_PREFIX_FLAGS
    ]


def test_prefix_no_advertise():
    "'ipv6 nd prefix no-advertise' keeps a prefix out of the RAs of r1"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    no_advertise = "ipv6 nd prefix {} no-advertise".format(NOADV_PREFIX)
    _r1_advertises(r1, r2, NOADV_PREFIX)

    with _r2_ra_capture(r2, "ra_no_advertise") as log:
        # Both prefixes are in the RAs of r1 to begin with.
        ras = _r2_next_ras(log, time.time(), 1)
        for prefix in (NOADV_PREFIX, NOADV_ADDRESS_PREFIX):
            wrong = _advertised_with_defaults(ras, prefix)
            assert not wrong, "r1 does not advertise {}:\n{}".format(
                prefix, _ras_text(wrong)
            )

        # no-advertise takes the prefix of an entry out of the RAs, and the
        # address prefix stays in them.
        since = _r1_changes(r1, no_advertise)
        ras = _r2_next_ras(log, since)
        wrong = [ra for ra in ras if NOADV_PREFIX in ra["prefixes"]]
        assert not wrong, "r1 still advertises {}:\n{}".format(
            NOADV_PREFIX, _ras_text(wrong)
        )
        wrong = _advertised_with_defaults(ras, NOADV_ADDRESS_PREFIX)
        assert not wrong, "r1 stopped advertising {}:\n{}".format(
            NOADV_ADDRESS_PREFIX, _ras_text(wrong)
        )
        assert _r1_nd_prefix_lines(r1, NOADV_PREFIX) == [
            no_advertise
        ], "r1 does not show '{}' in its running config".format(no_advertise)

        # no-advertise goes with no lifetime and no flag, and r1 keeps the
        # entry it has when it rejects one.
        for command in (
            "ipv6 nd prefix {} no-advertise 3600 1800",
            "ipv6 nd prefix {} 3600 1800 no-advertise",
            "ipv6 nd prefix {} no-advertise router-address",
            "ipv6 nd prefix {} off-link no-advertise",
            "ipv6 nd prefix {} no-autoconfig no-advertise",
        ):
            command = command.format(NOADV_PREFIX)
            output = r1.vtysh_cmd(
                "\n".join(("configure terminal", "interface r1-eth0", command, ""))
            )
            assert "%" in output, "r1 accepted '{}': {}".format(command, output)
            assert _r1_nd_prefix_lines(r1, NOADV_PREFIX) == [
                no_advertise
            ], "r1 changed its entry for {} on '{}'".format(NOADV_PREFIX, command)

        # 'clear ipv6 nd prefix' does not advertise the prefix with a valid
        # lifetime, but withdraws it with zero lifetimes.
        clear = "clear ipv6 nd prefix {} interface r1-eth0".format(NOADV_PREFIX)
        since = time.time()
        output = r1.vtysh_cmd(
            "{} valid-lifetime 3600 preferred-lifetime 1800".format(clear)
        )
        assert "does not advertise" in output, "r1 accepted '{}': {}".format(
            clear, output
        )
        output = r1.vtysh_cmd(clear)
        assert not output.strip(), "r1 refused '{}': {}".format(clear, output)
        test_func = partial(_r2_heard_withdrawal_after, log, since, NOADV_PREFIX)
        _, result = topotest.run_and_expect(test_func, True, count=30, wait=0.5)
        assert result is True, "r2 did not hear r1 withdraw {}:\n{}".format(
            NOADV_PREFIX, _ras_text(_ras_after(log, since))
        )
        test_func = partial(_r1_flush_done, r1, True)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, result
        wrong = [
            ra
            for ra in _ras_after(log, since)
            if ra["prefixes"].get(NOADV_PREFIX, (0, 0)) != (0, 0)
        ]
        assert not wrong, "r1 advertised {} after '{}':\n{}".format(
            NOADV_PREFIX, clear, _ras_text(wrong)
        )

        # The line of the running config gives the entry back once it is
        # gone.  The removal may start a flush of the prefix, so the RAs are
        # taken once r1 is done with it.
        saved = _r1_nd_prefix_lines(r1, NOADV_PREFIX)
        _r1_eth0(r1, "no ipv6 nd prefix {}".format(NOADV_PREFIX))
        assert not _r1_nd_prefix_lines(
            r1, NOADV_PREFIX
        ), "r1 kept its entry for {} after 'no ipv6 nd prefix'".format(NOADV_PREFIX)
        test_func = partial(_r1_flush_done, r1, True)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, result
        since = _r1_changes(r1, *saved)
        ras = _r2_next_ras(log, since)
        wrong = [ra for ra in ras if NOADV_PREFIX in ra["prefixes"]]
        assert not wrong, "r1 advertises {} after its saved entry:\n{}".format(
            NOADV_PREFIX, _ras_text(wrong)
        )
        assert (
            _r1_nd_prefix_lines(r1, NOADV_PREFIX) == saved
        ), "r1 does not show its saved entry for {}".format(NOADV_PREFIX)

        # The entry without no-advertise puts the prefix back with the
        # defaults.
        since = _r1_changes(r1, "ipv6 nd prefix {}".format(NOADV_PREFIX))
        ras = _r2_next_ras(log, since)
        wrong = _advertised_with_defaults(ras, NOADV_PREFIX)
        assert not wrong, "r1 does not advertise {} with the defaults:\n{}".format(
            NOADV_PREFIX, _ras_text(wrong)
        )
        assert _r1_nd_prefix_lines(r1, NOADV_PREFIX) == [
            "ipv6 nd prefix {}".format(NOADV_PREFIX)
        ], "r1 still shows no-advertise for {}".format(NOADV_PREFIX)

        # no-advertise keeps the address prefix out as well, and removing the
        # entry gives it back the defaults.
        since = _r1_changes(
            r1, "ipv6 nd prefix {} no-advertise".format(NOADV_ADDRESS_PREFIX)
        )
        ras = _r2_next_ras(log, since)
        wrong = [ra for ra in ras if NOADV_ADDRESS_PREFIX in ra["prefixes"]]
        assert not wrong, "r1 still advertises {}:\n{}".format(
            NOADV_ADDRESS_PREFIX, _ras_text(wrong)
        )
        since = _r1_changes(r1, "no ipv6 nd prefix {}".format(NOADV_ADDRESS_PREFIX))
        ras = _r2_next_ras(log, since)
        wrong = _advertised_with_defaults(ras, NOADV_ADDRESS_PREFIX)
        assert not wrong, "r1 does not advertise {} with the defaults:\n{}".format(
            NOADV_ADDRESS_PREFIX, _ras_text(wrong)
        )
        assert not _r1_nd_prefix_lines(
            r1, NOADV_ADDRESS_PREFIX
        ), "r1 kept its entry for {}".format(NOADV_ADDRESS_PREFIX)

    logger.info("r2 heard:\n%s", _ras_text(_ras_received(log)))
    _r1_eth0(r1, "no ipv6 nd prefix {}".format(NOADV_PREFIX))
    test_func = partial(_r1_flush_done, r1, True)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, result


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
