#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_pim_southbound_topo1.py
#
# Copyright (c) 2026 by Network Device Education Foundation, Inc. ("NetDEF")
#

"""
test_pim_southbound_topo1.py: PIM-SM through the vendor southbound, emulated
by `pysbd` (lib/pysbd).

        +----+    10.0.12.0/24   +----+
  h1 ---| r1 |-------------------| r2 | (RP 10.254.0.2)
        +----+                   +----+
           \\                      /
 10.0.13.0/24 \\                  / 10.0.23.0/24
                \\    +----+     /
                 ----| r3 |-----
                     +----+
                        |
                       h2 (source 192.168.3.10)

h1 joins 224.100.0.1 and h2 sends to it. Every router runs `pysbd`, which owns
the kernel multicast routing table: `zebra` hands it multicast routes over
FPM and `pimd` (loaded with the `pim_southbound` module) exchanges IGMP/PIM
packets and data plane events with it.

Traffic first flows down the RPT (r3 -> r2 -> r1). Asking r1's data plane to
signal JOIN_SPT (the way a vendor data plane would) then moves it to the
shortest path tree (r3 -> r1). A DATA_START on the SPT interface sets the SPT
bit, so r1 prunes (S,G,rpt) and the RP stops forwarding the source to it.

Without its emulation (`-a`) `pysbd` only raises DATA_START on its own for
kernel cache misses (NOCACHE), so JOIN_SPT and the SPT DATA_START are sent as
commands.

Finally r1 gets IGMP `join-group` and `static-group` entries (ASM and SSM)
on h1's interface, without h1 joining those groups. The southbound turns a
`join-group` into IGMP reports injected into pimd; a `static-group` goes
straight into the TIB. Either way r1 must forward the groups onto h1's link
and stop once the entries are removed.

Then the data plane reports the traffic stopping (DATA_STOP): r3 must keep
the (S,G) r1 still joins, r1 must ignore it on an interface never multicast
enabled, and fall back to the RPT otherwise. An IGMPv2 `join-group` must send
its report to the group and its leave to all routers. An mtrace from r1 must
be answered by r3 (mtrace stays with the operating system sockets). Last,
pimd crashes on r1: zebra must withdraw its routes from the data plane, and
the restarted pimd must install them again.
"""

import math
import os
import select
import subprocess
import sys
from functools import partial

import pytest

pytestmark = [pytest.mark.pimd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.kernel_interfaces import interface_index, interface_mac
from lib.pim import McastTesterHelper
from lib.pysbd.helper import expect_kernel_mroute, kernel_mroutes
from lib.topogen import get_topogen
from .southbound_topo import setup_southbound, teardown_southbound
from lib.topolog import logger

GROUP = "224.100.0.1"
SOURCE = "192.168.3.10"
# IGMP static joins configured on r1's h1 interface: (kind, group, source).
# h1 itself never joins these groups.
STATIC_JOINS = [
    ("join-group", "224.100.0.2", None),
    ("static-group", "224.100.0.3", None),
    ("join-group", "232.1.1.2", SOURCE),
    ("static-group", "232.1.1.3", SOURCE),
]
# `McastTesterHelper.run_traffic()` sends one packet every 0.7 seconds.
SEND_INTERVAL = 0.7

# Captures what r1 sends on h1's link with scapy (tcpdump is often missing in
# CI images). See `r1_capture()` for the arguments and the output lines.
SNIFF_SCRIPT = """
import socket
import sys

from scapy.all import IP, UDP, Ether, sniff

# IGMP message types (queries are left out).
IGMP_TYPES = {0x12: "v1-report", 0x16: "v2-report", 0x17: "leave", 0x22: "v3-report"}

iface, mac, kind, dst, count, timeout = sys.argv[1:]


def describe(pkt):
    # Frames from r1's MAC address are the ones r1 sends (its egress).
    if Ether not in pkt or pkt[Ether].src.lower() != mac or IP not in pkt:
        return None
    if pkt[IP].dst != dst:
        return None
    if kind == "udp" and UDP in pkt:
        return "udp {} {}".format(pkt[IP].src, dst)
    if kind == "igmp" and pkt[IP].proto == 2:
        # Decoded by hand: scapy only knows IGMP with its contrib module.
        payload = bytes(pkt[IP].payload)
        if len(payload) >= 8 and payload[0] in IGMP_TYPES:
            group = socket.inet_ntoa(payload[4:8])
            return "igmp {} {} {}".format(IGMP_TYPES[payload[0]], dst, group)
    return None


# Filter in Python (lfilter): scapy compiles BPF filters with tcpdump.
sniff(
    iface=iface,
    count=int(count),
    timeout=float(timeout),
    store=False,
    lfilter=lambda pkt: describe(pkt) is not None,
    prn=lambda pkt: print(describe(pkt), flush=True),
    started_callback=lambda: print("ready", flush=True),
)
"""

# Sends one IGMPv3 report from h1 with a single record: `record_type` for
# `group` with `count` sources (10.200.X.Y), router alert included.
IGMP_REPORT_SCRIPT = """
import struct
import sys

from scapy.all import IP, IPOption_Router_Alert, Raw, checksum, send

record_type, group, count = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])

record = struct.pack("!BBH4s", record_type, 0, count, bytes(map(int, group.split("."))))
for index in range(count):
    record += bytes([10, 200, index // 250, index % 250 + 1])

report = bytearray(struct.pack("!BBHHH", 0x22, 0, 0, 0, 1) + record)
struct.pack_into("!H", report, 2, checksum(bytes(report)))

send(
    IP(dst="224.0.0.22", ttl=1, tos=0xC0, proto=2, options=[IPOption_Router_Alert()])
    / Raw(bytes(report)),
    verbose=False,
)
"""
# IGMPv3 record types.
IGMP_CHANGE_TO_INCLUDE = 3
IGMP_ALLOW_NEW_SOURCES = 5
# Group (and source count) of the report too big for the encapsulation: with
# the router alert option the packet takes 1480 bytes, so with the 28 bytes of
# encapsulation `pysbd` (MTU 1500) delivers it to pimd in two fragments.
ASSEMBLY_GROUP = "232.200.0.1"
ASSEMBLY_SOURCES = 360

pysbd = {}
app_helper = McastTesterHelper()


def pysbd_command(rname, command):
    "Send a data plane command to `pysbd`: fails if it can't be delivered."
    pysbd[rname].command(command)


def setup_module(mod):
    setup_southbound(mod, pysbd)
    app_helper.init(get_topogen())


def teardown_module(mod):
    app_helper.cleanup()
    teardown_southbound(pysbd)


def h1_receive(duration=5):
    "Count the packets h1 receives from the source during `duration` seconds."
    report = app_helper.collect_receiver_sources(
        "h1", GROUP, "h1-eth0", duration=duration
    )
    return report["sources"].get(SOURCE, 0)


def expect_h1_traffic(duration=5):
    "Wait for h1 to receive the source's traffic, and return how much it got."

    def _check():
        received = h1_receive(duration)
        if received == 0:
            return "h1 got no packets from {} in {}s".format(SOURCE, duration)
        return received

    _, result = topotest.run_and_expect_type(_check, int, count=12, wait=1)
    assert isinstance(result, int), result
    return result


def test_pim_neighbors():
    "Wait for PIM adjacencies formed over the pysbd encapsulation."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    neighbors = {
        "r1": {"r1-eth0": "10.0.12.2", "r1-eth1": "10.0.13.3"},
        "r2": {"r2-eth0": "10.0.12.1", "r2-eth1": "10.0.23.3"},
        "r3": {"r3-eth0": "10.0.13.1", "r3-eth1": "10.0.23.2"},
    }
    for rname, expected in neighbors.items():
        expected = {
            ifname: {address: {"interface": ifname, "neighbor": address}}
            for ifname, address in expected.items()
        }
        test_func = partial(
            topotest.router_json_cmp,
            tgen.gears[rname],
            "show ip pim neighbor json",
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "{}: PIM neighbors did not come up".format(rname)


def test_igmp_join():
    "h1 joins the group, r1 learns it through pysbd and joins the RPT."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    app_helper.run_join("h1", GROUP, join_intf="h1-eth0")

    expected = {
        "r1-eth2": {"name": "r1-eth2", "groups": [{"group": GROUP}]},
    }
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears["r1"],
        "show ip igmp groups json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1: IGMP group {} not learned".format(GROUP)

    # r2 is the RP: the (*,G) join from r1 must reach it.
    expected = {GROUP: {"*": {"inboundInterface": "lo"}}}
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears["r2"],
        "show ip pim upstream json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2: (*,{}) join from r1 not received".format(GROUP)


def test_rpt_traffic():
    "h2 starts sending: traffic registers at r2 and reaches h1 over the RPT."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    app_helper.run_traffic("h2", GROUP, bind_intf="h2-eth0")

    expect_h1_traffic()

    # RPT: r3 -> r2 -> r1 -> h1.
    expect_kernel_mroute(tgen.gears["r3"], SOURCE, GROUP, "r3-eth2", ["r3-eth1"])
    expect_kernel_mroute(tgen.gears["r2"], SOURCE, GROUP, "r2-eth1", ["r2-eth0"])
    expect_kernel_mroute(
        tgen.gears["r1"], "0.0.0.0", GROUP, "r1-eth0", ["r1-eth0", "r1-eth2"]
    )


def test_spt_switch():
    "r1's data plane signals JOIN_SPT: traffic moves to r3 -> r1 directly."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    rpt_ifindex = interface_index(r1, "r1-eth0")
    pysbd_command("r1", "mrt join-spt {} {} {}".format(SOURCE, GROUP, rpt_ifindex))

    # r1 joins (S,G) towards the source through r3.
    expected = {
        GROUP: {
            SOURCE: {
                "inboundInterface": "r1-eth1",
                "rpfAddress": SOURCE,
                "joinState": "Joined",
            }
        }
    }
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip pim upstream json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r1: (S,G) did not switch to the SPT"

    # SPT: r3 -> r1 -> h1.
    expect_kernel_mroute(r1, SOURCE, GROUP, "r1-eth1", ["r1-eth2"])

    def _spt_forwarding():
        count = kernel_mroutes(r1).get((SOURCE, GROUP), {}).get("packets", 0)
        if count < 10:
            return "r1 (S,G) forwarded {} packets over the SPT".format(count)
        return None

    _, result = topotest.run_and_expect(_spt_forwarding, None, count=30, wait=1)
    assert result is None, result

    expect_h1_traffic()


def test_spt_rpt_pruned():
    "Once on the SPT, r1 prunes (S,G,rpt) so the RP stops forwarding to it."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # The (S,G) route asks the data plane to watch the SPT interface
    # (notification interface): report the traffic arriving there, which a
    # vendor data plane does on its own (`pysbd` only does it with `-a`).
    r1 = tgen.gears["r1"]
    spt_ifindex = interface_index(r1, "r1-eth1")
    pysbd_command("r1", "mrt data-start {} {} {}".format(SOURCE, GROUP, spt_ifindex))

    expected = {GROUP: {SOURCE: {"sptBit": 1}}}
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip pim upstream json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1: (S,G) SPT bit not set"

    # r2 (RP) no longer forwards (S,G) down the RPT towards r1.
    expect_kernel_mroute(tgen.gears["r2"], SOURCE, GROUP, "r2-eth1", [])

    # r3 only feeds r1 directly.
    expect_kernel_mroute(tgen.gears["r3"], SOURCE, GROUP, "r3-eth2", ["r3-eth0"])

    # h1 still receives, and no more than the source sends: a copy arriving
    # over the RPT as well would double the count.
    duration = 5
    received = expect_h1_traffic(duration)
    sent = math.floor(duration / SEND_INTERVAL) + 1
    assert received <= sent, "h1 got {} packets in {}s, source sent at most {}".format(
        received, duration, sent
    )


def static_join_config(remove=False):
    "Configure (or remove) every entry of `STATIC_JOINS` on r1's h1 interface."
    no = "no " if remove else ""
    commands = ["configure terminal", "interface r1-eth2"]
    for kind, group, source in STATIC_JOINS:
        commands.append(
            "{}ip igmp {} {}{}".format(no, kind, group, " " + source if source else "")
        )
    get_topogen().gears["r1"].vtysh_multicmd(commands)


def read_ready(fd, timeout):
    """
    Wait up to `timeout` seconds for the "ready" line on `fd`. It is read byte
    by byte so no packet line gets buffered outside `communicate()`'s reach.
    """
    line = b""
    while not line.endswith(b"\n"):
        if not select.select([fd], [], [], timeout)[0]:
            return False
        byte = os.read(fd, 1)
        if not byte:
            return False
        line += byte
    return line.strip() == b"ready"


def r1_capture(kind, dst, commands=None, count=0, timeout=10):
    """
    Capture the packets r1 sends to `dst` on h1's link (r1-eth2) for
    `timeout` seconds, or until `count` packets (0: no limit). `commands` run
    on r1 once the capture listens. Return one line per packet:
    "udp <source> <dst>" (`kind` "udp") or "igmp <type> <dst> <group>"
    (`kind` "igmp", type: v1-report, v2-report, leave or v3-report).
    """
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    script = os.path.join(tgen.logdir, "r1", "sniff.py")
    with open(script, "w") as f:
        f.write(SNIFF_SCRIPT)
    mac = interface_mac(r1, "r1-eth2")
    python = tgen.net.get_exec_path(["python3", "python"])

    capture = r1.popen(
        [python, script, "r1-eth2", mac, kind, dst, str(count), str(timeout)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        started = read_ready(capture.stdout.fileno(), 60)
        if not started:
            capture.kill()
        elif commands:
            r1.vtysh_multicmd(commands)
        output, error = capture.communicate(timeout=timeout + 30)
    finally:
        if capture.poll() is None:
            capture.kill()
            capture.communicate()

    logger.info("r1 capture of %s to %s:\n%s%s", kind, dst, output, error)
    # A capture that can't run must fail rather than report no packets.
    assert started and capture.returncode == 0, "r1: capture failed (rc {}): {}".format(
        capture.returncode, error
    )
    return output.splitlines()


def r1_egress_capture(group, count=3, timeout=15):
    """
    Count the packets r1 sends to `group` on h1's link. The capture runs on
    r1-eth2 rather than on h1: h1 never joins the static groups, so the
    snooping bridge between them does not forward those packets to h1.
    """
    return len(r1_capture("udp", group, count=count, timeout=timeout))


def test_static_join_config():
    "Configure IGMP join-group and static-group (ASM and SSM) on r1."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    static_join_config()

    for kind in ["join-group", "static-group"]:
        groups = [
            {"source": source or "*", "group": group}
            for entry_kind, group, source in STATIC_JOINS
            if entry_kind == kind
        ]
        expected = {"r1-eth2": {"name": "r1-eth2", "groups": groups}}
        test_func = partial(
            topotest.router_json_cmp,
            r1,
            "show ip igmp {} json".format(kind),
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r1: IGMP {} entries missing".format(kind)

    # The southbound turns a join-group into IGMP reports injected into
    # pimd, so r1 learns those groups as if h1 had joined them.
    expected = {
        "r1-eth2": {
            "name": "r1-eth2",
            "groups": [
                {"group": group}
                for kind, group, _ in STATIC_JOINS
                if kind == "join-group"
            ],
        }
    }
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip igmp groups json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1: join-group memberships not learned"


def test_static_join_upstream():
    "Static joins pull the RPT (ASM) or the SPT towards r3 (SSM)."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    for kind, group, source in STATIC_JOINS:
        if source is None:
            expected = {group: {"*": {"inboundInterface": "lo"}}}
            router = tgen.gears["r2"]
        else:
            expected = {
                group: {source: {"inboundInterface": "r1-eth1", "joinState": "Joined"}}
            }
            router = r1
        test_func = partial(
            topotest.router_json_cmp, router, "show ip pim upstream json", expected
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "{}: no upstream for {} {} {}".format(
            router.name, kind, source or "*", group
        )


def test_static_join_traffic():
    "h2 sends to the static groups: r1 forwards them to h1's link."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    app_helper.run_traffic(
        "h2", [group for _, group, _ in STATIC_JOINS], bind_intf="h2-eth0"
    )

    r1 = tgen.gears["r1"]
    for kind, group, source in STATIC_JOINS:
        if source is None:
            # RPT: r3 -> r2 -> r1 -> h1 (no JOIN_SPT without emulation).
            expect_kernel_mroute(
                r1, "0.0.0.0", group, "r1-eth0", ["r1-eth0", "r1-eth2"]
            )
        else:
            # SSM: r3 -> r1 -> h1.
            expect_kernel_mroute(r1, source, group, "r1-eth1", ["r1-eth2"])
            expect_kernel_mroute(
                tgen.gears["r3"], source, group, "r3-eth2", ["r3-eth0"]
            )

        def _captured(group=group):
            if r1_egress_capture(group) == 0:
                return "r1 sent no packets for {} to r1-eth2".format(group)
            return None

        _, result = topotest.run_and_expect(_captured, None, count=4, wait=1)
        assert result is None, "{} {}: {}".format(kind, group, result)


def test_static_join_removal():
    "Removing the static joins stops r1 from forwarding to h1's link."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    static_join_config(remove=True)

    for kind in ["join-group", "static-group"]:
        test_func = partial(
            topotest.router_json_cmp,
            r1,
            "show ip igmp {} json".format(kind),
            {"r1-eth2": None},
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, "r1: IGMP {} entries not removed".format(kind)

    def _not_forwarded():
        routes = kernel_mroutes(r1)
        for _, group, source in STATIC_JOINS:
            route = routes.get((source or "0.0.0.0", group))
            if route and "r1-eth2" in route["oifs"]:
                return "r1 still forwards {} to r1-eth2: {}".format(group, route)
        return None

    _, result = topotest.run_and_expect(_not_forwarded, None, count=60, wait=1)
    assert result is None, result

    for _, group, _ in STATIC_JOINS:
        assert (
            r1_egress_capture(group, count=1, timeout=5) == 0
        ), "r1 still sends packets for {} to r1-eth2".format(group)

    # The original h1 membership is untouched.
    expect_h1_traffic()


def test_data_stop_fhr():
    "DATA_STOP on r3 (FHR) releases the traffic reference only: r1 still joins."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]
    ifindex = interface_index(r3, "r3-eth2")
    pysbd_command("r3", "mrt data-stop {} {} {}".format(SOURCE, GROUP, ifindex))

    # The (S,G) join from r1 keeps the entry (and its downstream state).
    expected = {GROUP: {SOURCE: {"joinState": "Joined", "sourceStream": False}}}
    test_func = partial(
        topotest.router_json_cmp, r3, "show ip pim upstream json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r3: (S,G) not kept after DATA_STOP"

    expect_h1_traffic()


def test_data_stop_unknown_interface():
    """
    DATA_STOP on an interface index never multicast enabled is ignored: its
    VRF is unknown, so it can't release the traffic reference of a flow.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    expected = {GROUP: {SOURCE: {"joinState": "Joined"}}}
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip pim upstream json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1: no (S,G) before DATA_STOP"

    # pimd logs where it drops the event: wait for that rather than a delay.
    ignored = "no PIM instance for ({},{}) interface 4000".format(SOURCE, GROUP)
    log_start = len(r1.net.getLog("log", "pimd"))
    r1.vtysh_cmd("debug mroute")
    try:
        pysbd_command("r1", "mrt data-stop {} {} 4000".format(SOURCE, GROUP))

        def _ignored():
            if ignored not in r1.net.getLog("log", "pimd")[log_start:]:
                return "r1: pimd did not log: {}".format(ignored)
            return None

        _, result = topotest.run_and_expect(_ignored, None, count=30, wait=1)
        assert result is None, result
    finally:
        r1.vtysh_cmd("no debug mroute")

    result = test_func()
    assert result is None, "r1: (S,G) released by DATA_STOP on interface 4000"


def test_data_stop_lhr():
    "DATA_STOP on r1's SPT releases SRC_LHR: the (S,G) is removed."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # DATA_STOP must describe an idle flow. Otherwise a packet still arriving
    # on the SPT can trigger NOCACHE/DATA_START and recreate the (S,G).
    app_helper.stop_traffic_senders()
    _, result = topotest.run_and_expect(
        partial(h1_receive, duration=1), 0, count=30, wait=1
    )
    assert result == 0, "h1: source traffic did not stop before DATA_STOP"

    r1 = tgen.gears["r1"]
    ifindex = interface_index(r1, "r1-eth1")
    pysbd_command("r1", "mrt data-stop {} {} {}".format(SOURCE, GROUP, ifindex))

    # Nothing else holds r1's (S,G): it goes away.
    expected = {GROUP: {SOURCE: None}}
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip pim upstream json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1: (S,G) not removed after DATA_STOP"

    # Check that h1 receives the source again when traffic resumes.
    app_helper.run_traffic("h2", GROUP, bind_intf="h2-eth0")
    expect_h1_traffic()


def test_igmpv2_static_join():
    "IGMPv2 join-group: the report goes to the group, the leave to all routers."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    group = "224.100.0.9"
    interface = ["configure terminal", "interface r1-eth2"]
    tgen.gears["r1"].vtysh_multicmd(interface + ["ip igmp version 2"])
    try:
        packets = r1_capture("igmp", group, interface + ["ip igmp join-group " + group])
        assert (
            "igmp v2-report {} {}".format(group, group) in packets
        ), "r1 sent no IGMPv2 report for {}: {}".format(group, packets)

        packets = r1_capture(
            "igmp", "224.0.0.2", interface + ["no ip igmp join-group " + group]
        )
        assert (
            "igmp leave 224.0.0.2 {}".format(group) in packets
        ), "r1 sent no IGMPv2 leave for {}: {}".format(group, packets)
    finally:
        tgen.gears["r1"].vtysh_multicmd(interface + ["ip igmp version 3"])


def h1_igmpv3_report(record_type, group, count):
    "Send one IGMPv3 report from h1 (see `IGMP_REPORT_SCRIPT`)."
    tgen = get_topogen()
    script = os.path.join(tgen.logdir, "h1", "igmp_report.py")
    with open(script, "w") as f:
        f.write(IGMP_REPORT_SCRIPT)
    python = tgen.net.get_exec_path(["python3", "python"])
    tgen.gears["h1"].cmd_raises([python, script, str(record_type), group, str(count)])


def r1_assembly():
    "r1's (parsed) `show ip assembly json` and `show ip-encap assembly json`."
    r1 = get_topogen().gears["r1"]
    return (
        r1.vtysh_cmd("show ip assembly json", isjson=True),
        r1.vtysh_cmd("show ip-encap assembly json", isjson=True),
    )


def test_assembly():
    """
    A report too big for the encapsulation reaches pimd in fragments: it is
    reassembled (`show ip assembly`) and all of its sources are learned.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # The PIM and IGMP packets so far came whole through the encapsulation.
    assembly, encap = r1_assembly()
    logger.info("r1 assembly %s, encapsulation %s", assembly, encap)
    assert assembly["wholePackets"] > 0, "r1: no whole packets: {}".format(assembly)
    assert encap["validPackets"] > 0, "r1: no encapsulated packets: {}".format(encap)
    assert "Assembled packets: " in r1.vtysh_cmd("show ip assembly")
    assert "Valid packets: " in r1.vtysh_cmd("show ip-encap assembly")

    h1_igmpv3_report(IGMP_ALLOW_NEW_SOURCES, ASSEMBLY_GROUP, ASSEMBLY_SOURCES)

    def _assembled():
        now, now_encap = r1_assembly()
        if now["assembledPackets"] <= assembly["assembledPackets"]:
            return "r1: report not reassembled: {}".format(now)
        if now_encap["validPackets"] < encap["validPackets"] + 2:
            return "r1: report fragments not received: {}".format(now_encap)
        return None

    _, result = topotest.run_and_expect(_assembled, None, count=30, wait=1)
    assert result is None, result

    def _sources(count):
        output = r1.vtysh_cmd("show ip igmp sources json", isjson=True)
        group = output.get("r1-eth2", {}).get(ASSEMBLY_GROUP, {})
        got = len(group.get("sources", []))
        if got != count:
            return "r1: {} has {} sources, expected {}".format(
                ASSEMBLY_GROUP, got, count
            )
        return None

    _, result = topotest.run_and_expect(
        partial(_sources, ASSEMBLY_SOURCES), None, count=30, wait=1
    )
    assert result is None, result

    # Leave: the sources expire after the last member queries.
    h1_igmpv3_report(IGMP_CHANGE_TO_INCLUDE, ASSEMBLY_GROUP, 0)
    _, result = topotest.run_and_expect(partial(_sources, 0), None, count=30, wait=1)
    assert result is None, result


def test_mtrace():
    """
    mtrace from r1 to the source: r3 receives the query on a data plane
    interface from the operating system (`pysbd`, like a vendor data plane,
    leaves mtrace out of the encapsulation) and answers it.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # mtracebis is optional (it is only installed in some builds).
    if not tgen.gears["r1"].run("command -v mtracebis").strip():
        pytest.skip("mtracebis is not installed")

    # The full trace goes unanswered: r3 takes the directly connected source
    # as the previous hop and forwards the request to it, so mtracebis
    # switches to hop by hop, where r3 answers the first hop. Without an
    # answer mtracebis keeps trying, so `timeout` ends it and it is only
    # retried once.
    for _ in range(2):
        output = tgen.gears["r1"].run("timeout 30 mtracebis {}".format(SOURCE))
        logger.info("mtracebis %s:\n%s", SOURCE, output)
        if "(10.0.13.3) PIM" in output and "Round trip time" in output:
            return

    assert False, "r1: mtrace to {} not answered by r3: {}".format(SOURCE, output)


def pysbd_routes(rname):
    "Return the (source, group) of the multicast routes zebra sent to `pysbd`."
    return sorted(
        (route["source"], route["group"]) for route in pysbd[rname].show("routes")
    )


def test_pimd_crash():
    """
    pimd crashes on r1 while zebra keeps running: zebra withdraws the routes
    pimd installed in the data plane, and the restarted pimd installs them
    again.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    assert pysbd_routes("r1"), "r1: no data plane routes before pimd crashed"

    # SIGKILL: pimd can't remove its routes.
    r1.killDaemons(["pimd"])

    def _check():
        return pysbd_routes("r1") or None

    _, result = topotest.run_and_expect(_check, None, count=30, wait=1)
    assert result is None, "r1: routes kept after pimd crashed: {}".format(result)

    r1.startDaemons(["pimd"])
    pysbd["r1"].wait_connected("pim")

    def _restored():
        return None if pysbd_routes("r1") else "no data plane routes"

    _, result = topotest.run_and_expect(_restored, None, count=60, wait=1)
    assert result is None, "r1: {} after pimd restarted".format(result)
    expect_h1_traffic()


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
