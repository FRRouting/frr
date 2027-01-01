#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_tcp_ao.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026 by
# Lincoln Thurlow
#

"""
Test BGP with the TCP Authentication Option (RFC 5925).

    r1 ----------- r2
      .1   s1    .2
   192.168.1.0/24
   2001:db8:1::/64

The IPv4 session uses HMAC-SHA-1-96 with key IDs 1 and 2, the IPv6 session
uses AES-128-CMAC-96 with key IDs 11 and 12, and one test swaps the two
algorithms. A kernel without hmac(sha1) skips the module, and one without
cmac(aes) runs both sessions with HMAC-SHA-1-96 and skips the tests that need
AES-128-CMAC. Each failure case checks the kernel's TCP-AO counters, so a
session that is down for another reason does not pass the test.
"""

import errno
import functools
import os
import socket
import struct
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

KEY_DIR = "/etc/frr/tcp-ao"
KEYS = {"ipv4.key": "tcp-ao-ipv4-topotest", "ipv6.key": "tcp-ao-ipv6-topotest"}

# Per router: the peer address, key IDs and algorithm of each session
SESSIONS = {
    "r1": {
        "192.168.1.2": (1, 2, "hmac-sha-1-96"),
        "2001:db8:1::2": (11, 12, "aes-128-cmac-96"),
    },
    "r2": {
        "192.168.1.1": (2, 1, "hmac-sha-1-96"),
        "2001:db8:1::1": (12, 11, "aes-128-cmac-96"),
    },
}
ASN = {"r1": 65001, "r2": 65002}


def tcp_ao_unavailable():
    """Return a skip reason when the running kernel lacks TCP-AO."""
    if sys.platform != "linux":
        return "TCP-AO requires Linux"
    # TCP_AO_INFO, with a zeroed tcp_ao_info_opt
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, 40, bytes(48))
        except OSError as error:
            if error.errno in (errno.ENOPROTOOPT, errno.EOPNOTSUPP):
                return "kernel built without CONFIG_TCP_AO"
            raise
    return None


def tcp_ao_algorithm_missing(name):
    """Return a skip reason when the kernel cannot load a TCP-AO MAC algorithm."""
    # A wildcard TCP_AO_ADD_KEY, as struct tcp_ao_add lays it out
    add = struct.pack(
        "=H126s64siIHBBBBBB80s",
        socket.AF_INET,
        b"",
        name.encode(),
        0,
        0,
        0,
        0,
        100,
        100,
        12,
        0,
        16,
        bytes(16),
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, 38, add)
        except OSError as error:
            if error.errno == errno.ENOENT:
                return "kernel cannot load {} for TCP-AO".format(name)
            raise
    return None


CMAC_MISSING = None


def skip_without_cmac():
    if CMAC_MISSING:
        pytest.skip(CMAC_MISSING)


def router_config(rname):
    """The router's frr.conf, using HMAC-SHA-1 when the kernel lacks cmac(aes)."""
    with open(os.path.join(CWD, rname, "frr.conf")) as source:
        text = source.read()
    if CMAC_MISSING:
        text = text.replace(" algorithm aes-128-cmac-96", "")
    return text


def build_topo(tgen):
    for rname in ("r1", "r2"):
        tgen.add_router(rname)
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def install_key(router, name, content, mode="0600"):
    path = "{}/{}".format(KEY_DIR, name)
    router.cmd_raises(
        "install -m {} -o frr -g frr /dev/null {} && printf %s {} > {}".format(
            mode, path, content, path
        )
    )
    return path


def setup_module(mod):
    global CMAC_MISSING

    reason = tcp_ao_unavailable() or tcp_ao_algorithm_missing("hmac(sha1)")
    if reason:
        pytest.skip(reason)
    CMAC_MISSING = tcp_ao_algorithm_missing("cmac(aes128)")
    if CMAC_MISSING:
        logger.warning("%s: both sessions use hmac-sha-1-96", CMAC_MISSING)
        for peers in SESSIONS.values():
            for peer, (send_id, recv_id, _) in peers.items():
                peers[peer] = (send_id, recv_id, "hmac-sha-1-96")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        # bgpd refuses keys below a directory that group or other can write
        router.cmd_raises("chmod 0755 /etc/frr")
        router.cmd_raises("install -d -o frr -g frr -m 0700 {}".format(KEY_DIR))
        for name, content in KEYS.items():
            install_key(router, name, content)
        config = os.path.join(CWD, router.name, "frr.conf")
        if CMAC_MISSING:
            config = os.path.join(tgen.logdir, router.name, "frr.conf")
            with open(config, "w") as copy:
                copy.write(router_config(router.name))
        router.load_frr_config(config)

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def configure(router, lines):
    """Apply BGP configuration and return vtysh's output."""
    rname = router.name
    return router.vtysh_cmd(
        "configure terminal\nrouter bgp {}\n{}".format(ASN[rname], "\n".join(lines))
    )


def ao_line(
    rname, peer, path=None, send_id=None, recv_id=None, exclude=False, algorithm=None
):
    """The neighbor's TCP-AO command, with any field replaced."""
    own_send, own_recv, own_algorithm = SESSIONS[rname][peer]
    algorithm = own_algorithm if algorithm is None else algorithm
    if path is None:
        path = "{}/{}".format(KEY_DIR, "ipv6.key" if ":" in peer else "ipv4.key")
    line = "neighbor {} tcp-ao key-file {} algorithm {} send-id {} recv-id {}".format(
        peer,
        path,
        algorithm,
        own_send if send_id is None else send_id,
        own_recv if recv_id is None else recv_id,
    )
    return line + " exclude-tcp-options" if exclude else line


def neighbor(router, peer):
    output = router.vtysh_cmd("show bgp neighbors {} json".format(peer), isjson=True)
    return output.get(peer, {})


def ao_key(ao, send_id):
    """The key with this send ID from a neighbor's tcpAo JSON."""
    for key in ao.get("keys", []):
        if key.get("sendId") == send_id:
            return key
    return {}


def expect_session(rname, peer, up=True, send_id=None, recv_id=None, algorithm=None):
    """Wait for a session to be authenticated and up, sending with the given key, or down."""
    router = get_topogen().gears[rname]
    own_send, own_recv, own_algorithm = SESSIONS[rname][peer]
    algorithm = own_algorithm if algorithm is None else algorithm
    send_id = own_send if send_id is None else send_id
    recv_id = own_recv if recv_id is None else recv_id

    def check():
        output = neighbor(router, peer)
        ao = output.get("tcpAo", {})
        if not up:
            return None if output.get("bgpState") != "Established" else output
        expected = {
            "bgpState": "Established",
            "tcpAo": {
                "ready": True,
                "authenticated": True,
                "socketSendId": send_id,
                "socketNextReceiveId": recv_id,
            },
        }
        key = ao_key(ao, send_id)
        if ao.get("packetsGood", 0) == 0 or not key.get("packetsGood", 0):
            return output
        if key.get("algorithm") != algorithm or key.get("receiveId") != recv_id:
            return output
        return topotest.json_cmp(output, expected)

    _, result = topotest.run_and_expect(check, None, count=60, wait=0.5)
    state = "up" if up else "down"
    assert result is None, "{} session to {} not {}: {}".format(
        rname, peer, state, result
    )


def expect_unauthenticated(rname, peer):
    """Wait for a session to be up without TCP-AO."""
    router = get_topogen().gears[rname]

    def check():
        output = neighbor(router, peer)
        if output.get("bgpState") != "Established" or "tcpAo" in output:
            return output
        return None

    _, result = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert result is None, "{} session to {} not up unauthenticated: {}".format(
        rname, peer, result
    )


def expect_held_down(rname, peer, reason):
    """Wait for a neighbor to be held down by a refused TCP-AO command."""
    router = get_topogen().gears[rname]
    expect_session(rname, peer, up=False)
    ao = neighbor(router, peer).get("tcpAo", {})
    assert not ao.get("ready", True) and reason in ao.get("error", ""), ao


def remove_ipv4_tcp_ao():
    """Remove TCP-AO from both ends of the IPv4 session."""
    tgen = get_topogen()
    configure(tgen.gears["r1"], ["no neighbor 192.168.1.2 tcp-ao"])
    configure(tgen.gears["r2"], ["no neighbor 192.168.1.1 tcp-ao"])
    expect_unauthenticated("r1", "192.168.1.2")
    expect_unauthenticated("r2", "192.168.1.1")


def restore_ipv4_tcp_ao():
    tgen = get_topogen()
    configure(tgen.gears["r1"], [ao_line("r1", "192.168.1.2")])
    configure(tgen.gears["r2"], [ao_line("r2", "192.168.1.1")])
    expect_all_sessions()


def expect_all_sessions():
    for rname, peers in SESSIONS.items():
        for peer in peers:
            expect_session(rname, peer)


def tcp_ao_counter(router, name):
    """Read a TCP-AO counter from the router's network namespace."""
    lines = router.cmd("cat /proc/net/netstat").splitlines()
    for header, values in zip(lines, lines[1:]):
        if header.startswith("TcpExt:") and values.startswith("TcpExt:"):
            fields = dict(zip(header.split()[1:], values.split()[1:]))
            return int(fields.get(name, 0))
    return 0


def listener_counter(router, address, name):
    """Read a TCP-AO counter of one listening socket from show bgp listeners."""
    lines = router.vtysh_cmd("show bgp listeners").splitlines()
    for line, counters in zip(lines, lines[1:]):
        fields = line.split()
        if len(fields) == 3 and fields[2] == address and "TCP-AO:" in counters:
            for item in counters.split(":", 1)[1].split(","):
                key, _, value = item.strip().rpartition(" ")
                if key == name:
                    return int(value)
    return 0


def expect_counter_increase(router, name, before):
    def check():
        return tcp_ao_counter(router, name) > before

    _, result = topotest.run_and_expect(check, True, count=40, wait=0.5)
    assert result, "{} {} did not increase from {}".format(router.name, name, before)


def test_bgp_tcp_ao_sessions_established():
    skip_on_failure()

    step("Check both routers authenticate the IPv4 and IPv6 sessions")
    expect_all_sessions()


def test_bgp_tcp_ao_routes_exchanged():
    tgen = skip_on_failure()

    step("Check routes are exchanged in both directions for both families")
    for rname, other in (("r1", 2), ("r2", 1)):
        router = tgen.gears[rname]
        for afi, prefix in (
            ("ipv4", "10.0.0.{}/32".format(other)),
            ("ipv6", "2001:db8:100::{}/128".format(other)),
        ):
            expected = {"routes": {prefix: [{"valid": True}]}}
            test_func = functools.partial(
                topotest.router_json_cmp,
                router,
                "show bgp {} unicast json".format(afi),
                expected,
            )
            _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
            assert result is None, "{} missing {}".format(rname, prefix)


def test_bgp_tcp_ao_algorithms_swapped():
    tgen = skip_on_failure()
    skip_without_cmac()
    swapped = {"ipv4": "aes-128-cmac-96", "ipv6": "hmac-sha-1-96"}

    step("Use AES-128-CMAC for IPv4 and HMAC-SHA-1 for IPv6 on both routers")
    for family, algorithm in swapped.items():
        for rname, peer in PEERS[family].items():
            configure(tgen.gears[rname], [ao_line(rname, peer, algorithm=algorithm)])
    for family, algorithm in swapped.items():
        for rname, peer in PEERS[family].items():
            expect_session(rname, peer, algorithm=algorithm)

    step("Restore the original algorithms")
    for family in swapped:
        for rname, peer in PEERS[family].items():
            configure(tgen.gears[rname], [ao_line(rname, peer)])
    expect_all_sessions()


def test_bgp_tcp_ao_key_mismatch():
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    step("Give r2 a different IPv4 key and check r1 drops its segments")
    before = tcp_ao_counter(r1, "TCPAOBad")
    path = install_key(r2, "ipv4-wrong.key", "a-different-key")
    configure(r2, [ao_line("r2", "192.168.1.1", path=path)])
    listener_before = listener_counter(r1, "0.0.0.0", "bad")
    expect_counter_increase(r1, "TCPAOBad", before)
    expect_session("r1", "192.168.1.2", up=False)
    expect_session("r2", "192.168.1.1", up=False)

    step("Check r1's IPv4 listener reports the discarded handshakes")
    _, result = topotest.run_and_expect(
        lambda: listener_counter(r1, "0.0.0.0", "bad") > listener_before,
        True,
        count=40,
        wait=0.5,
    )
    assert result, r1.vtysh_cmd("show bgp listeners")

    step("Check the IPv6 session is not affected")
    expect_session("r1", "2001:db8:1::2")

    step("Restore r2's IPv4 key")
    configure(r2, [ao_line("r2", "192.168.1.1")])
    expect_all_sessions()


def test_bgp_tcp_ao_key_id_mismatch():
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    step("Give r2 an IPv6 send ID that r1 has no key for")
    before = tcp_ao_counter(r1, "TCPAOKeyNotFound")
    configure(
        r2,
        [
            "no neighbor 2001:db8:1::1 tcp-ao",
            ao_line("r2", "2001:db8:1::1", send_id=99),
        ],
    )
    expect_counter_increase(r1, "TCPAOKeyNotFound", before)
    expect_session("r1", "2001:db8:1::2", up=False)

    step("Restore r2's IPv6 send ID")
    configure(r2, ["no neighbor 2001:db8:1::1 tcp-ao", ao_line("r2", "2001:db8:1::1")])
    expect_all_sessions()


def test_bgp_tcp_ao_unauthenticated_peer():
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    step("Remove TCP-AO from r2 and check r1 refuses unsigned segments")
    before = tcp_ao_counter(r1, "TCPAORequired")
    configure(r2, ["no neighbor 192.168.1.1 tcp-ao"])
    expect_counter_increase(r1, "TCPAORequired", before)
    expect_session("r1", "192.168.1.2", up=False)

    step("Restore TCP-AO on r2")
    configure(r2, [ao_line("r2", "192.168.1.1")])
    expect_all_sessions()


def test_bgp_tcp_ao_exclude_tcp_options():
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    step("Exclude TCP options on r1 only and check the MACs no longer match")
    before = tcp_ao_counter(r1, "TCPAOBad") + tcp_ao_counter(r2, "TCPAOBad")
    configure(r1, [ao_line("r1", "192.168.1.2", exclude=True)])

    def bad_increased():
        return tcp_ao_counter(r1, "TCPAOBad") + tcp_ao_counter(r2, "TCPAOBad") > before

    _, result = topotest.run_and_expect(bad_increased, True, count=40, wait=0.5)
    assert result, "TCPAOBad did not increase"
    expect_session("r1", "192.168.1.2", up=False)

    step("Exclude TCP options on r2 as well and check the session comes up")
    configure(r2, [ao_line("r2", "192.168.1.1", exclude=True)])
    expect_session("r1", "192.168.1.2")
    expect_session("r2", "192.168.1.1")
    for router, peer in ((r1, "192.168.1.2"), (r2, "192.168.1.1")):
        assert ao_key(neighbor(router, peer)["tcpAo"], SESSIONS[router.name][peer][0])[
            "excludeTcpOptions"
        ]
    assert "exclude-tcp-options" in r1.vtysh_cmd("show running-config bgpd")

    step("Include TCP options again on both routers")
    restore_ipv4_tcp_ao()
    assert not ao_key(neighbor(r1, "192.168.1.2")["tcpAo"], 1)["excludeTcpOptions"]


def established_counts(family="ipv4"):
    """How many times each router has brought up the session, to detect resets."""
    tgen = get_topogen()
    peers = PEERS[family]
    return (
        neighbor(tgen.gears["r1"], peers["r1"])["connectionsEstablished"],
        neighbor(tgen.gears["r2"], peers["r2"])["connectionsEstablished"],
    )


PEERS = {
    "ipv4": {"r1": "192.168.1.2", "r2": "192.168.1.1"},
    "ipv6": {"r1": "2001:db8:1::2", "r2": "2001:db8:1::1"},
}


def configure_both(lines):
    """Apply per-router configuration built by a function of (router name, peer)."""
    tgen = get_topogen()
    for rname, peer in PEERS["ipv4"].items():
        configure(tgen.gears[rname], lines(rname, peer))


def current_key_line(rname, peer, send_id=None):
    """Select (or with no send ID, clear) the current key."""
    if send_id is None:
        own = 3 if rname == "r1" else 4
        return "no neighbor {} tcp-ao current-key send-id {}".format(peer, own)
    return "neighbor {} tcp-ao current-key send-id {}".format(peer, send_id)


def expect_authenticated(rname, peer):
    """Wait for a session to be up and authenticated, whichever key it sends with."""
    router = get_topogen().gears[rname]
    expected = {
        "bgpState": "Established",
        "tcpAo": {"ready": True, "authenticated": True},
    }

    def check():
        return topotest.json_cmp(neighbor(router, peer), expected)

    _, result = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert result is None, "{} session to {} not authenticated: {}".format(
        rname, peer, result
    )


NEXT_KEY = "{}/ipv4-next.key".format(KEY_DIR)


def install_next_keys():
    """Give both routers the same second IPv4 key file."""
    for router in get_topogen().routers().values():
        install_key(router, "ipv4-next.key", "tcp-ao-ipv4-next-topotest")


def next_key_line(rname, peer):
    """The second IPv4 key, with IDs 3 and 4."""
    send_id, recv_id = (3, 4) if rname == "r1" else (4, 3)
    return ao_line(rname, peer, path=NEXT_KEY, send_id=send_id, recv_id=recv_id)


def test_bgp_tcp_ao_key_rollover():
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = established_counts()

    step("Add a second IPv4 key on both routers")
    install_next_keys()
    configure(r1, [next_key_line("r1", "192.168.1.2")])
    configure(r2, [next_key_line("r2", "192.168.1.1")])
    expect_session("r1", "192.168.1.2")
    for router, peer, send_id in ((r1, "192.168.1.2", 3), (r2, "192.168.1.1", 4)):
        assert ao_key(neighbor(router, peer)["tcpAo"], send_id).get(
            "installed"
        ), router.name

    step("Select the new key on both routers")
    configure(r1, ["neighbor 192.168.1.2 tcp-ao current-key send-id 3"])
    configure(r2, ["neighbor 192.168.1.1 tcp-ao current-key send-id 4"])
    expect_session("r1", "192.168.1.2", send_id=3, recv_id=4)
    expect_session("r2", "192.168.1.1", send_id=4, recv_id=3)

    step("Remove the old key on both routers")
    configure(r1, ["no " + ao_line("r1", "192.168.1.2")])
    configure(r2, ["no " + ao_line("r2", "192.168.1.1")])
    configure(r1, ["no neighbor 192.168.1.2 tcp-ao current-key send-id 3"])
    configure(r2, ["no neighbor 192.168.1.1 tcp-ao current-key send-id 4"])
    expect_session("r1", "192.168.1.2", send_id=3, recv_id=4)
    expect_session("r2", "192.168.1.1", send_id=4, recv_id=3)
    assert len(neighbor(r1, "192.168.1.2")["tcpAo"]["keys"]) == 1

    step("Check the session was never reset")
    assert established_counts() == before


def test_bgp_tcp_ao_key_rollover_by_removal():
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = established_counts()

    step("Add the original IPv4 key back on both routers")
    configure(r1, [ao_line("r1", "192.168.1.2")])
    configure(r2, [ao_line("r2", "192.168.1.1")])
    expect_session("r1", "192.168.1.2", send_id=3, recv_id=4)

    step("Remove the current key and check the session moves to the other key")
    configure(r1, ["no " + next_key_line("r1", "192.168.1.2")])
    configure(r2, ["no " + next_key_line("r2", "192.168.1.1")])
    expect_all_sessions()

    step("Check the session was never reset")
    assert established_counts() == before


def test_bgp_tcp_ao_rollover_ipv6_algorithm_change():
    tgen = skip_on_failure()
    skip_without_cmac()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = established_counts("ipv6")
    path = "{}/ipv6-next.key".format(KEY_DIR)
    ids = {"r1": (13, 14), "r2": (14, 13)}

    def new_key(rname, peer):
        send_id, recv_id = ids[rname]
        return ao_line(
            rname,
            peer,
            path=path,
            send_id=send_id,
            recv_id=recv_id,
            algorithm="hmac-sha-1-96",
        )

    step("Add an HMAC-SHA-1 key beside the AES-128-CMAC key on both routers")
    for rname, peer in PEERS["ipv6"].items():
        router = tgen.gears[rname]
        install_key(router, "ipv6-next.key", "tcp-ao-ipv6-next-topotest")
        configure(router, [new_key(rname, peer)])
    expect_session("r1", "2001:db8:1::2")

    step("Select the new key on both routers and remove the old one")
    for rname, peer in PEERS["ipv6"].items():
        configure(
            tgen.gears[rname],
            ["neighbor {} tcp-ao current-key send-id {}".format(peer, ids[rname][0])],
        )
    for rname, peer in PEERS["ipv6"].items():
        send_id, recv_id = ids[rname]
        expect_session(
            rname, peer, send_id=send_id, recv_id=recv_id, algorithm="hmac-sha-1-96"
        )
    for rname, peer in PEERS["ipv6"].items():
        configure(tgen.gears[rname], ["no " + ao_line(rname, peer)])
    expect_session(
        "r1", "2001:db8:1::2", send_id=13, recv_id=14, algorithm="hmac-sha-1-96"
    )

    step("Roll back to the AES-128-CMAC key, one step at a time on both routers")
    for build in (
        lambda rname, peer: ao_line(rname, peer),
        lambda rname, peer: "no neighbor {} tcp-ao current-key send-id {}".format(
            peer, ids[rname][0]
        ),
        lambda rname, peer: "no " + new_key(rname, peer),
    ):
        for rname, peer in PEERS["ipv6"].items():
            configure(tgen.gears[rname], [build(rname, peer)])
    expect_session("r1", "2001:db8:1::2")
    expect_session("r2", "2001:db8:1::1")

    step("Check the IPv6 session was never reset")
    assert established_counts("ipv6") == before


def test_bgp_tcp_ao_rollover_one_router_selects():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]
    before = established_counts()

    step("Add the second key on both routers and select it on r1 only")
    install_next_keys()
    configure_both(lambda rname, peer: [next_key_line(rname, peer)])
    configure(r1, [current_key_line("r1", "192.168.1.2", 3)])

    step("Check the session stays authenticated while the routers disagree")
    expect_authenticated("r1", "192.168.1.2")
    expect_authenticated("r2", "192.168.1.1")

    step("Select the second key on r2 as well")
    configure(tgen.gears["r2"], [current_key_line("r2", "192.168.1.1", 4)])
    expect_session("r1", "192.168.1.2", send_id=3, recv_id=4)
    expect_session("r2", "192.168.1.1", send_id=4, recv_id=3)

    step("Return to the first key and remove the second")
    configure_both(lambda rname, peer: [current_key_line(rname, peer)])
    expect_all_sessions()
    configure_both(lambda rname, peer: ["no " + next_key_line(rname, peer)])
    expect_all_sessions()
    assert established_counts() == before


def test_bgp_tcp_ao_rollover_unusable_current_key():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]
    before = established_counts()
    missing = ao_line(
        "r1", "192.168.1.2", path=KEY_DIR + "/ipv4-missing.key", send_id=5, recv_id=6
    )

    step("Check a second key with a missing file does not disturb the session")
    configure(r1, [missing])
    ao = neighbor(r1, "192.168.1.2")["tcpAo"]
    assert "No such file" in ao_key(ao, 5).get("error", ""), ao
    expect_session("r1", "192.168.1.2")
    assert established_counts() == before

    step("Check selecting the unusable key holds the neighbor down")
    configure(r1, [current_key_line("r1", "192.168.1.2", 5)])
    expect_session("r1", "192.168.1.2", up=False)
    assert not neighbor(r1, "192.168.1.2")["tcpAo"]["ready"]

    step("Return to the working key")
    configure(
        r1, ["no neighbor 192.168.1.2 tcp-ao current-key send-id 5", "no " + missing]
    )
    expect_all_sessions()


def test_bgp_tcp_ao_rollover_survives_reconnect():
    tgen = skip_on_failure()

    step("Select the second key on both routers")
    install_next_keys()
    configure_both(
        lambda rname, peer: [
            next_key_line(rname, peer),
            current_key_line(rname, peer, 3 if rname == "r1" else 4),
        ]
    )
    expect_session("r1", "192.168.1.2", send_id=3, recv_id=4)

    for rname, peer in PEERS["ipv4"].items():
        step(
            "Reset the session from {} and check the new connection uses the key".format(
                rname
            )
        )
        before = established_counts()
        tgen.gears[rname].vtysh_cmd("clear bgp {}".format(peer))
        expect_session("r1", "192.168.1.2", send_id=3, recv_id=4)
        expect_session("r2", "192.168.1.1", send_id=4, recv_id=3)
        assert established_counts() != before

    step("Return to the first key and remove the second")
    configure_both(lambda rname, peer: [current_key_line(rname, peer)])
    configure_both(lambda rname, peer: ["no " + next_key_line(rname, peer)])
    expect_all_sessions()


def test_bgp_tcp_ao_rollover_by_reload():
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    config = router_config("r1")
    old = " {}\n".format(
        ao_line("r1", "192.168.1.2").replace(" algorithm hmac-sha-1-96", "")
    )
    new = " {}\n".format(
        next_key_line("r1", "192.168.1.2").replace(" algorithm hmac-sha-1-96", "")
    )
    current = " {}\n".format(current_key_line("r1", "192.168.1.2", 3))
    assert old in config
    before = established_counts()

    step("Reload r1 with a second key while r2 adds it from vtysh")
    install_next_keys()
    configure(r2, [next_key_line("r2", "192.168.1.1")])
    frr_reload(tgen, r1, config.replace(old, old + new))
    expect_session("r1", "192.168.1.2")
    assert len(neighbor(r1, "192.168.1.2")["tcpAo"]["keys"]) == 2

    step("Refuse an implicit key order change before applying any configuration")
    description = " neighbor 2001:db8:1::2 description must-not-be-applied\n"
    output = frr_reload(
        tgen, r1, config.replace(old, new + old + description), expect_success=False
    )
    assert "reload would keep implicit TCP-AO send-id 1" in output, output
    assert "current-key send-id 3" in output, output
    assert "must-not-be-applied" not in r1.vtysh_cmd("show running-config bgpd")
    expect_session("r1", "192.168.1.2")
    assert established_counts() == before

    step("Reload r1 with only the new key, selected, after r2 selects it")
    configure(r2, [current_key_line("r2", "192.168.1.1", 4)])
    frr_reload(tgen, r1, config.replace(old, new + current))
    expect_session("r1", "192.168.1.2", send_id=3, recv_id=4)
    expect_session("r2", "192.168.1.1", send_id=4, recv_id=3)
    assert len(neighbor(r1, "192.168.1.2")["tcpAo"]["keys"]) == 1

    step("Reload back to the original key in two steps")
    configure(r2, [current_key_line("r2", "192.168.1.1")])
    frr_reload(tgen, r1, config.replace(old, new + old))
    frr_reload(tgen, r1, config)
    configure(r2, ["no " + next_key_line("r2", "192.168.1.1")])
    expect_all_sessions()
    assert len(neighbor(r1, "192.168.1.2")["tcpAo"]["keys"]) == 1

    step("Check the session was never reset")
    assert established_counts() == before


def test_bgp_tcp_ao_md5_conflict():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    step("Check TCP-MD5 is refused on a TCP-AO neighbor")
    before = neighbor(r1, "192.168.1.2")["connectionsEstablished"]
    output = configure(r1, ["neighbor 192.168.1.2 password not-used"])
    assert "TCP-AO and TCP-MD5 cannot be configured" in output, output
    assert "password" not in r1.vtysh_cmd("show running-config bgpd")

    step("Check the session was not reset")
    expect_session("r1", "192.168.1.2")
    assert neighbor(r1, "192.168.1.2")["connectionsEstablished"] == before


def test_bgp_tcp_ao_rejected_commands():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]
    before = neighbor(r1, "192.168.1.2")["connectionsEstablished"]

    step("Check a relative key path is refused and the working key is kept")
    output = configure(r1, [ao_line("r1", "192.168.1.2", path="tcp-ao/ipv4.key")])
    assert "must be an absolute path" in output, output

    step("Check a second key may not reuse a recv-id")
    output = configure(
        r1, [ao_line("r1", "192.168.1.2", path=KEY_DIR + "/ipv4-next.key", send_id=5)]
    )
    assert "already uses that recv-id" in output, output

    step("Check TCP-AO is refused on a peer-group")
    output = configure(
        r1,
        [
            "neighbor PG peer-group",
            "neighbor PG tcp-ao key-file {}/ipv4.key send-id 1 recv-id 2".format(
                KEY_DIR
            ),
        ],
    )
    assert "not on a peer-group" in output, output
    configure(r1, ["no neighbor PG peer-group"])

    step("Check the existing session was not reset")
    expect_session("r1", "192.168.1.2")
    assert neighbor(r1, "192.168.1.2")["connectionsEstablished"] == before


def test_bgp_tcp_ao_fail_closed_relative_path():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    step("Bring the IPv4 session up without TCP-AO")
    remove_ipv4_tcp_ao()

    step("Check a refused command keeps the neighbor down instead of unprotected")
    line = ao_line("r1", "192.168.1.2", path="tcp-ao/ipv4.key")
    output = configure(r1, [line])
    assert "held down until corrected" in output, output
    expect_held_down("r1", "192.168.1.2", "absolute path")
    assert "tcp-ao key-file tcp-ao/ipv4.key" in r1.vtysh_cmd("show running-config bgpd")

    step("Correct the command on both routers")
    restore_ipv4_tcp_ao()


def test_bgp_tcp_ao_fail_closed_md5_conflict():
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    step("Bring the IPv4 session up with TCP-MD5")
    remove_ipv4_tcp_ao()
    configure(r1, ["neighbor 192.168.1.2 password md5-topotest"])
    configure(r2, ["neighbor 192.168.1.1 password md5-topotest"])
    expect_unauthenticated("r1", "192.168.1.2")

    step("Check TCP-AO on the MD5 neighbor holds it down")
    output = configure(r1, [ao_line("r1", "192.168.1.2")])
    assert "held down until corrected" in output, output
    expect_held_down("r1", "192.168.1.2", "TCP-MD5")

    step("Replace TCP-MD5 with TCP-AO on both routers")
    configure(r1, ["no neighbor 192.168.1.2 password"])
    configure(r2, ["no neighbor 192.168.1.1 password"])
    restore_ipv4_tcp_ao()


def test_bgp_tcp_ao_refused_interface_neighbor_rejects_inbound():
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    receiver, sender = "r1-eth0", "r2-eth0"

    try:
        step("Establish a regular unnumbered adjacency")
        configure(
            r1, [f"neighbor {receiver} interface remote-as 65002", f"neighbor {receiver} passive"]
        )
        configure(
            r2, [f"neighbor {sender} interface remote-as 65001", f"neighbor {sender} timers connect 1"]
        )
        expect_unauthenticated("r1", receiver)
        before = neighbor(r1, receiver)["connectionsEstablished"]
        log_start = len(r1.net.getLog("log", "bgpd"))

        step("Check the refused AO declaration blocks a normal inbound reconnect")
        output = configure(
            r1, [f"neighbor {receiver} tcp-ao key-file {KEY_DIR}/ipv4.key send-id 1 recv-id 2"]
        )
        assert "held down until corrected" in output, output

        def check():
            peer = neighbor(r1, receiver)
            log = r1.net.getLog("log", "bgpd")[log_start:]
            return (
                f"{receiver}: TCP-AO rejected an inbound connection: key not installed" in log
                and peer.get("tcpAo", {}).get("ready") is False
                and peer.get("bgpState") != "Established"
                and peer.get("connectionsEstablished") == before
            )

        _, result = topotest.run_and_expect(check, True, count=60, wait=0.5)
        assert result, neighbor(r1, receiver)
        expect_all_sessions()

        step("Explicitly remove the policy and check ordinary peering recovers")
        configure(r1, [f"no neighbor {receiver} tcp-ao"])
        expect_unauthenticated("r1", receiver)
    finally:
        configure(r1, [f"no neighbor {receiver} interface"])
        configure(r2, [f"no neighbor {sender} interface"])


def test_bgp_tcp_ao_dryrun():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    step("Check bgpd --dryrun accepts a configuration with held-down neighbors")
    config = os.path.join(str(r1.net.rundir), "dryrun.conf")
    with open(config, "w") as fd:
        fd.write(
            "router bgp 65001\n"
            " neighbor 192.168.1.9 remote-as external\n"
            " neighbor 192.168.1.9 password md5-topotest\n"
            " {}\n"
            " neighbor 192.168.1.10 remote-as external\n"
            " neighbor 192.168.1.10 tcp-ao key-file relative.key send-id 1 recv-id 2\n"
            "!\n".format(
                ao_line("r1", "192.168.1.2").replace("192.168.1.2", "192.168.1.9")
            )
        )
    frrdir = tgen.config.get(tgen.CONFIG_SECTION, "frrdir")
    rc, out, err = r1.net.cmd_status(
        "{}/bgpd --dryrun -p 0 -f {} -i {}/dryrun.pid --log stdout".format(
            frrdir, config, r1.net.rundir
        ),
        warn=False,
    )
    assert rc == 0, out + err


def test_bgp_tcp_ao_missing_key_file():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]
    path = "{}/ipv4-late.key".format(KEY_DIR)

    step("Point r1 at a key file that does not exist")
    configure(r1, [ao_line("r1", "192.168.1.2", path=path)])
    expect_session("r1", "192.168.1.2", up=False)
    ao = neighbor(r1, "192.168.1.2")["tcpAo"]
    assert not ao["ready"] and "No such file" in ao_key(ao, 1).get("error", ""), ao

    step("Create the key file and reapply the command")
    install_key(r1, "ipv4-late.key", KEYS["ipv4.key"])
    configure(r1, [ao_line("r1", "192.168.1.2", path=path)])
    expect_session("r1", "192.168.1.2")

    step("Restore the original key file")
    configure(r1, [ao_line("r1", "192.168.1.2")])
    expect_all_sessions()


def test_bgp_tcp_ao_untrusted_key_file():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    step("Check a key file readable by other users is refused")
    path = install_key(r1, "ipv4-open.key", KEYS["ipv4.key"], mode="0644")
    configure(r1, [ao_line("r1", "192.168.1.2", path=path)])
    expect_session("r1", "192.168.1.2", up=False)
    ao = neighbor(r1, "192.168.1.2")["tcpAo"]
    assert not ao["ready"] and "Permission denied" in ao_key(ao, 1).get("error", ""), ao

    step("Check owner-only mode works for the daemon owner")
    path = install_key(r1, "ipv4-owner-only.key", KEYS["ipv4.key"], mode="0400")
    configure(r1, [ao_line("r1", "192.168.1.2", path=path)])
    expect_all_sessions()

    step("Check the same owner-only file is refused when it belongs to root")
    r1.cmd_raises(f"chown root:root {path}")
    configure(r1, [ao_line("r1", "192.168.1.2", path=path)])
    expect_session("r1", "192.168.1.2", up=False)
    ao = neighbor(r1, "192.168.1.2")["tcpAo"]
    assert not ao["ready"] and "Permission denied" in ao_key(ao, 1).get("error", ""), ao

    step("Restore the original key file")
    configure(r1, [ao_line("r1", "192.168.1.2")])
    expect_all_sessions()


def frr_reload(tgen, router, config, expect_success=True):
    reload_conf = os.path.join(str(router.net.rundir), "reload.conf")
    with open(reload_conf, "w") as fd:
        fd.write(config)
    frrdir = tgen.config.get(tgen.CONFIG_SECTION, "frrdir")
    rc, out, err = router.net.cmd_status(
        "{}/frr-reload.py --reload --stdout {}".format(frrdir, reload_conf), warn=False
    )
    assert (rc == 0) == expect_success, out + err
    return out + err


def test_bgp_tcp_ao_reload_unchanged():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    step("Check reloading the same configuration keeps the sessions up")
    before = neighbor(r1, "192.168.1.2")["connectionsEstablished"]
    frr_reload(tgen, r1, router_config("r1"))
    expect_all_sessions()
    assert neighbor(r1, "192.168.1.2")["connectionsEstablished"] == before


def test_bgp_tcp_ao_reload_key_change():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]
    config = router_config("r1")

    step("Reload a new key path and check the binding is replaced, not removed")
    install_key(r1, "ipv4-next.key", KEYS["ipv4.key"])
    output = frr_reload(
        tgen, r1, config.replace("tcp-ao/ipv4.key", "tcp-ao/ipv4-next.key")
    )
    assert "no neighbor 192.168.1.2 tcp-ao" not in output, output
    expect_all_sessions()
    assert "ipv4-next.key" in ao_key(neighbor(r1, "192.168.1.2")["tcpAo"], 1)["keyFile"]

    step("Reload the original configuration")
    frr_reload(tgen, r1, config)
    expect_all_sessions()


def test_bgp_tcp_ao_reload_recv_id_swap():
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    peer, back = "192.168.1.2", "192.168.1.1"
    ipv4 = "{}/ipv4.key".format(KEY_DIR)
    config = router_config("r1")
    old = " {}\n".format(ao_line("r1", peer).replace(" algorithm hmac-sha-1-96", ""))
    assert old in config

    step("Give both routers a second IPv4 key")
    install_next_keys()
    configure(r1, [next_key_line("r1", peer)])
    configure(r2, [next_key_line("r2", back)])
    expect_session("r1", peer)

    step("Reload r1 with the two keys' recv-ids swapped")
    swapped = "".join(
        " {}\n".format(line)
        for line in (
            ao_line("r1", peer, path=ipv4, send_id=1, recv_id=4),
            ao_line("r1", peer, path=NEXT_KEY, send_id=3, recv_id=2),
        )
    )
    frr_reload(tgen, r1, config.replace(old, swapped))
    keys = {
        key["sendId"]: key["receiveId"] for key in neighbor(r1, peer)["tcpAo"]["keys"]
    }
    assert keys == {1: 4, 3: 2}, keys

    step("Match the swap on r2 and check the session comes back")
    configure(
        r2,
        [
            "no " + next_key_line("r2", back),
            ao_line("r2", back, path=NEXT_KEY, send_id=2, recv_id=3),
            ao_line("r2", back, path=ipv4, send_id=4, recv_id=1),
        ],
    )
    expect_authenticated("r1", peer)
    expect_authenticated("r2", back)

    step("Restore the original key on both routers")
    frr_reload(tgen, r1, config)
    configure(
        r2,
        [
            "no " + ao_line("r2", back, path=ipv4, send_id=4, recv_id=1),
            ao_line("r2", back),
        ],
    )
    expect_all_sessions()
    assert len(neighbor(r1, peer)["tcpAo"]["keys"]) == 1


def test_bgp_tcp_ao_bgpd_restart_missing_key():
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    step("Restart bgpd on r1 with the IPv4 key missing")
    r1.cmd_raises("mv {0}/ipv4.key {0}/ipv4.key.saved".format(KEY_DIR))
    r1.killDaemons(["bgpd"])
    assert r1.startDaemons(["bgpd"]) == ""
    expect_session("r1", "2001:db8:1::2")
    expect_session("r1", "192.168.1.2", up=False)
    assert not neighbor(r1, "192.168.1.2")["tcpAo"]["ready"]

    step("Restore the key and reapply the command")
    r1.cmd_raises("mv {0}/ipv4.key.saved {0}/ipv4.key".format(KEY_DIR))
    configure(r1, [ao_line("r1", "192.168.1.2")])
    expect_all_sessions()


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
