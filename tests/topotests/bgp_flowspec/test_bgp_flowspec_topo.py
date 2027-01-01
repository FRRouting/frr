#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_flowspec_topo.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2019 by 6WIND
#

"""
test_bgp_flowspec_topo.py: Test BGP topology with Flowspec EBGP peering


                          +------+------+
                          |    peer1    |
                          | BGP peer 1  |
                          |192.168.0.161|
                          |             |
                          +------+------+
                        .2       | r1-eth0
                                 |
                           ~~~~~~~~~
                      +---~~    s1   ~~------+
                          ~~         ~~
                            ~~~~~~~~~
                                | 10.0.1.1 r1-eth0
                                | 1001::1  r1-eth0
                       +--------+--------+
                       |    r1           |
                       |BGP 192.168.0.162|
                       |                 |
                       |                 |
                       |                 |
                       +-----------------+

"""

import json
import functools
import os
import re
import select
import shlex
import subprocess
import sys
import time
from unittest.mock import patch

import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from bgp_flowspec.flowspec_test_helpers import require_netfilter, require_policy_json
from lib.common_config import (
    kill_router_daemons,
    shutdown_bringup_interface_in_kernel,
    start_router_daemons,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

# Required to instantiate the topology builder class.


pytestmark = [pytest.mark.bgpd]


#####################################################
##
##   Network Topology Definition
##
#####################################################


def build_topo(tgen):
    tgen.add_router("r1")

    # Setup Control Path Switch 1. r1-eth0
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])

    ## Add eBGP ExaBGP neighbors
    peer_ip = "10.0.1.101"  ## peer
    peer_route = "via 10.0.1.1"  ## router
    peer = tgen.add_exabgp_peer("peer1", ip=peer_ip, defaultRoute=peer_route)
    switch.add_link(peer)
    sender = tgen.add_host("peer2", ip="10.0.1.102/24", defaultRoute="via 10.0.1.1")
    switch.add_link(sender)

    # Keep the normal and redirected next hops on the same LAN.
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    for name, address in (("normal", "10.0.2.2/24"), ("redirect", "10.0.2.3/24")):
        switch.add_link(tgen.add_host(name, ip=address, defaultRoute="via 10.0.2.1"))

    # Independent ingress that can be moved between the default VRF and a VRF.
    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(
        tgen.add_host("vrfpeer", ip="10.0.3.2/24", defaultRoute="via 10.0.3.1")
    )


#####################################################
##
##   Tests starting
##
#####################################################


def setup_module(module):
    tgen = Topogen(build_topo, module.__name__)

    tgen.start_topology()
    # check for zebra capability
    router = tgen.gears["r1"]

    # Get r1 reference and run Daemons
    logger.info("Launching BGP and ZEBRA on r1")
    router = tgen.gears["r1"]
    router.load_config(
        TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format("r1"))
    )
    router.load_config(
        TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format("r1"))
    )
    with patch.dict(os.environ, {"FRR_FLOWSPEC_PACKET_CONTENT": "1"}):
        router.start()

    peer_list = tgen.exabgp_peers()
    for pname, peer in peer_list.items():
        peer_dir = os.path.join(CWD, pname)
        env_file = os.path.join(CWD, "exabgp.env")
        peer.cmd_raises("chown exabgp:exabgp /var/run/exabgp")
        peer.cmd_raises("chmod 755 /var/run/exabgp")
        peer.cmd_raises("mkfifo -m 600 /var/run/exabgp/flowspec.in")
        peer.cmd_raises("chown exabgp:exabgp /var/run/exabgp/flowspec.in")
        peer.start(peer_dir, env_file)
        logger.info(pname)


def teardown_module(module):
    tgen = get_topogen()
    tgen.stop_topology()


def send_exabgp_command(command):
    """Send a route announcement or withdrawal to the ExaBGP readpipe process."""
    peer = get_topogen().gears["peer1"]
    script = "printf '%s\\n' {} > /var/run/exabgp/flowspec.in".format(
        shlex.quote(command)
    )
    peer.cmd_raises("timeout 10 sh -c {}".format(shlex.quote(script)))


def check_flowspec_prefix_routes(router, expected_count, expect_packet_length):
    """Return CLI output on a route-count or packet-length component mismatch."""
    output = router.vtysh_cmd(
        "show bgp ipv4 flowspec 10.0.0.0/8", isjson=False, daemon="bgpd"
    )
    if output.count("BGP flowspec entry:") != expected_count:
        return output
    if ("Packet Length" in output) != expect_packet_length:
        return output
    return None


def wait_for_flowspec_prefix_routes(expected_count, expect_packet_length):
    """Wait for the expected FlowSpec routes after an announcement or withdrawal."""
    router = get_topogen().gears["r1"]
    test_func = functools.partial(
        check_flowspec_prefix_routes,
        router,
        expected_count,
        expect_packet_length,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result


def test_bgp_convergence():
    "Test for BGP topology convergence"
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("waiting for bgp convergence")

    # Expected result
    router = tgen.gears["r1"]
    reffile = os.path.join(CWD, "r1/summary.txt")

    expected = json.loads(open(reffile).read())

    test_func = functools.partial(
        topotest.router_json_cmp, router, "show bgp summary json", expected
    )
    _, res = topotest.run_and_expect(test_func, None, count=210, wait=1)
    assertmsg = "BGP router network did not converge"
    assert res is None, assertmsg


def test_bgp_flowspec():
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]

    logger.info("Check BGP FS entry for 3.3.3.3 with redirect IP")
    output = router.vtysh_cmd(
        "show bgp ipv4 flowspec 3.3.3.3", isjson=False, daemon="bgpd"
    )
    logger.info(output)
    if (
        "NH 50.0.0.2" not in output
        or "FS:redirect IP" not in output
        or "Packet Length < 200" not in output
    ):
        assertmsg = "traffic to 3.3.3.3 should have been detected as FS entry. NOK"
        assert 0, assertmsg
    else:
        logger.info("Check BGP FS entry for 3.3.3.3 with redirect IP OK")

    logger.info("Check BGP FS entry for 3::3 with redirect IP")
    output = router.vtysh_cmd(
        "show bgp ipv6 flowspec 3::3", isjson=False, daemon="bgpd"
    )
    logger.info(output)
    if (
        "NH 50::2" not in output
        or "FS:redirect IP" not in output
        or "Packet Length < 200" not in output
    ):
        assertmsg = "traffic to 3::3 should have been detected as FS entry. NOK"
        assert 0, assertmsg
    else:
        logger.info("Check BGP FS entry for 3::3 with redirect IP OK")


def test_bgp_flowspec_byte_prefix_routes():
    """Byte-prefix NLRIs must remain independent in either announcement order."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    short_announce = (
        "announce flow route { match { destination 10.0.0.0/8; } "
        "then { rate-limit 100; } }"
    )
    long_announce = (
        "announce flow route { match { destination 10.0.0.0/8; "
        "packet-length <200; } then { rate-limit 200; } }"
    )
    short_withdraw = "withdraw flow route { match { destination 10.0.0.0/8; } }"
    long_withdraw = (
        "withdraw flow route { match { destination 10.0.0.0/8; "
        "packet-length <200; } }"
    )

    send_exabgp_command(short_announce)
    wait_for_flowspec_prefix_routes(1, False)
    send_exabgp_command(long_announce)
    wait_for_flowspec_prefix_routes(2, True)

    send_exabgp_command(long_withdraw)
    wait_for_flowspec_prefix_routes(1, False)
    send_exabgp_command(short_withdraw)
    wait_for_flowspec_prefix_routes(0, False)

    send_exabgp_command(long_announce)
    wait_for_flowspec_prefix_routes(1, True)
    send_exabgp_command(short_announce)
    wait_for_flowspec_prefix_routes(2, True)

    send_exabgp_command(short_withdraw)
    wait_for_flowspec_prefix_routes(1, True)
    send_exabgp_command(long_withdraw)
    wait_for_flowspec_prefix_routes(0, False)


def test_ordered_ipv4_packet_content():
    """Install, replace, rescope, reject and withdraw through BGP and Zebra."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    sender = tgen.gears["peer2"]
    require_netfilter(router, matches=("bpf", "u32", "multiport", "hashlimit"))

    peer_ip = "10.0.1.102"
    destination = "198.51.100.20/32"
    ordinary = "0120c633641403811105912328"
    content = ordinary + "0e120000025858ffff"
    discard = "8006000000000000"
    packet_limit = "800c000041200000"
    traffic_action_only = "8007000000000001"

    def configure(*commands):
        router.vtysh_cmd("\n".join(("configure terminal", "router bgp 100", *commands)))

    def interfaces(command):
        configure("address-family ipv4 flowspec", command)

    def classifier_status(expected_actions, scoped, departed=(), uninstalled=None):
        output = router.cmd_raises("iptables -w 5 -t mangle -S")
        rules = [shlex.split(line) for line in output.splitlines()]
        classifier = [
            rule
            for rule in rules
            if rule[:2] == ["-A", "FRR-FSCONTENT"] and destination in rule
        ]
        if len(classifier) != len(expected_actions):
            return output
        if any(f"-N {chain}" in output for chain in departed):
            return output
        for index, (rule, limit) in enumerate(zip(classifier, expected_actions)):
            if ("-i" in rule) != scoped or (scoped and "r1-eth0" not in rule):
                return output
            if ("--bytecode" in rule) != (len(expected_actions) == 2 and index == 0):
                return output
            if "-g" not in rule:
                return output
            chain = rule[rule.index("-g") + 1]
            action = [a for a in rules if a[:2] == ["-A", chain]]
            if not action or not any(a[-2:] == ["-j", "DROP"] for a in action):
                return output
            if any("hashlimit" in a for a in action) != limit:
                return output

        bgp = router.vtysh_cmd(f"show bgp ipv4 flowspec {destination}")
        if bgp.count("installed in PBR (match0x") != len(expected_actions):
            return bgp
        if uninstalled and uninstalled not in bgp:
            return bgp
        if bgp.count("BGP flowspec entry:") != len(expected_actions) + bool(
            uninstalled
        ):
            return bgp
        return None

    def check(expected_actions, scoped, **kwargs):
        check_status = functools.partial(
            classifier_status, expected_actions, scoped, **kwargs
        )
        _, result = topotest.run_and_expect(check_status, None, count=120, wait=0.5)
        assert result is None, result

    def content_chain():
        rules = router.cmd_raises("iptables -w 5 -t mangle -S FRR-FSCONTENT")
        rule = next(
            shlex.split(line) for line in rules.splitlines() if "--bytecode" in line
        )
        return rule[rule.index("-g") + 1]

    configure(
        f"neighbor {peer_ip} remote-as 100",
        "address-family ipv4 flowspec",
        f"neighbor {peer_ip} activate",
    )
    peer = None
    try:
        peer = sender.popen(
            [
                sys.executable,
                os.path.join(CWD, "peer1", "flowspec_sender.py"),
                peer_ip,
                "10.0.1.1",
            ],
            stdin=subprocess.PIPE,
            text=True,
        )

        def send(nlri, action=None):
            data = f"{nlri} {action}" if action is not None else nlri
            peer.stdin.write(data + "\n")
            peer.stdin.flush()

        send(ordinary, discard)
        send(content, discard)
        check([False, False], True)

        routes = router.vtysh_cmd("show bgp ipv4 flowspec json", isjson=True)["routes"]
        keys = [key for key in routes if destination in key]
        assert len(keys) == 2 and sum(" content " in key for key in keys) == 1, keys
        for key in keys:
            assert ("@match0x" in key) == (" content " in key), keys

        interfaces("local-install overlong-interface-name")
        assert "overlong-interf" not in router.vtysh_cmd("show running-config")
        check([False, False], True)

        router.cmd_raises("iptables -w 5 -t mangle -D PREROUTING -j FRR-FSC-INGRESS")

        def hook_present():
            output = router.cmd_raises("iptables -w 5 -t mangle -S PREROUTING")
            return None if "-A PREROUTING -j FRR-FSC-INGRESS" in output else output

        _, result = topotest.run_and_expect(hook_present, None, count=20, wait=1)
        assert result is None, result
        check([False, False], True)
        old_drop = content_chain()

        send(content, packet_limit)
        check([True, False], True, departed=(old_drop,))
        old_rate = content_chain()

        interfaces("local-install any")
        check([True, False], False)
        interfaces("local-install r1-eth0")
        check([True, False], True)

        send(content, traffic_action_only)
        check(
            [False],
            True,
            departed=(old_rate,),
            uninstalled="Zebra rejected the rule",
        )

        send(content, discard)
        check([False, False], True)
        old_drop = content_chain()
        send(content, "-")
        check(
            [False],
            True,
            departed=(old_drop,),
            uninstalled="withdrawn from Zebra Netfilter",
        )
        send(content)
        send(ordinary)
        check([], True, departed=(old_drop, old_rate))
    finally:
        if peer is not None:
            if peer.poll() is None:
                peer.terminate()
            peer.communicate(timeout=12)
        interfaces("local-install r1-eth0")
        configure(f"no neighbor {peer_ip}")


def test_ipv4_flowspec_no_rib():
    """Configuration refreshes must not bypass bgp no-rib."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    sender = tgen.gears["peer2"]
    require_netfilter(router, matches=("bpf", "u32", "multiport"))

    peer_ip = "10.0.1.102"
    destination = "198.51.100.22/32"
    ordinary = "0120c633641603811105912328"
    content = ordinary + "0e120000025858ffff"
    discard = "8006000000000000"
    rt = "65000:122"

    def configure(*commands):
        router.vtysh_cmd("\n".join(("configure terminal", *commands)), raises=True)

    def bgp_state(*commands):
        configure("router bgp 100", *commands)

    def scope(command):
        bgp_state("address-family ipv4 flowspec", command)

    def rt_import(command):
        bgp_state("address-family ipv4 unicast", command)

    def state(installed):
        bgp = router.vtysh_cmd(f"show bgp ipv4 flowspec {destination}")
        if bgp.count("BGP flowspec entry:") != 2:
            return bgp
        expected = 2 if installed else 0
        if bgp.count("installed in PBR (match0x") != expected:
            return bgp
        output = router.cmd_raises("iptables -w 5 -t mangle -S")
        rules = [
            rule
            for rule in map(shlex.split, output.splitlines())
            if rule[:2] == ["-A", "FRR-FSCONTENT"] and destination in rule
        ]
        return None if len(rules) == expected else output

    def wait_for(installed):
        check = functools.partial(state, installed)
        _, result = topotest.run_and_expect(check, None, count=40, wait=0.5)
        assert result is None, result

    def remain_uninstalled():
        # Observe the asynchronous installation window, not just one snapshot.
        for _ in range(6):
            result = state(False)
            assert result is None, result
            time.sleep(0.5)

    peer = None
    try:
        bgp_state(
            f"neighbor {peer_ip} remote-as 100",
            "address-family ipv4 flowspec",
            f"neighbor {peer_ip} activate",
        )
        scope("local-install r1-eth0")
        peer = sender.popen(
            [
                sys.executable,
                os.path.join(CWD, "peer1", "flowspec_sender.py"),
                peer_ip,
                "10.0.1.1",
            ],
            stdin=subprocess.PIPE,
            text=True,
        )
        peer.stdin.write(f"{ordinary} {discard}\n{content} {discard}\n")
        peer.stdin.flush()
        wait_for(True)

        configure("bgp no-rib")
        wait_for(False)
        scope("local-install any")
        remain_uninstalled()
        scope("local-install r1-eth0")
        remain_uninstalled()

        rt_import(f"rt redirect import {rt}")
        assert f"rt redirect import {rt}" in router.vtysh_cmd("show running-config")
        remain_uninstalled()
        rt_import(f"no rt redirect import {rt}")
        remain_uninstalled()

        configure("no bgp no-rib")
        wait_for(True)
    finally:
        if peer is not None:
            if peer.poll() is None:
                peer.terminate()
            peer.communicate(timeout=12)
        bgp_state(f"no neighbor {peer_ip}")
        rt_import(f"no rt redirect import {rt}")
        scope("local-install r1-eth0")
        configure("no bgp no-rib")


def test_ipv4_packet_content_redirect():
    """Redirect matching UDP packets to a directly connected IPv4 next hop."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    sender = tgen.gears["peer2"]
    normal = tgen.gears["normal"]
    redirect = tgen.gears["redirect"]
    require_netfilter(router, matches=("bpf", "u32", "multiport", "hashlimit"))
    require_policy_json(router, routes=True)

    peer_ip = "10.0.1.102"
    destination = "198.51.100.21"
    gateway = "10.0.2.3"
    # Destination /32, UDP, port 9000, and a 0x5858 UDP payload prefix.
    nlri = "0120c6336415038111059123280e120000025858ffff"
    # IPv4 redirect-to-IP extended community for 10.0.2.3.
    action = "010c0a0002030000"

    def configure(*commands):
        router.vtysh_cmd("\n".join(("configure terminal", "router bgp 100", *commands)))

    def rules():
        return json.loads(router.cmd_raises("ip -j -4 rule show"))

    def routes():
        return json.loads(router.cmd_raises("ip -j -4 route show table all"))

    def bgp_entry():
        return router.vtysh_cmd(f"show bgp ipv4 flowspec {destination}/32")

    def redirect_installed():
        bgp = bgp_entry()
        if "installed in PBR (match0x" not in bgp:
            return bgp
        current_rules = rules()
        current_routes = routes()
        for rule in current_rules:
            if rule.get("fwmask") != "0xffff0000" or rule in original_rules:
                continue
            table = str(rule.get("table"))
            if any(
                str(route.get("table")) == table
                and route.get("dst") == "default"
                and route.get("gateway") == gateway
                and route.get("dev") == "r1-eth1"
                for route in current_routes
            ):
                installed_rule.update(rule)
                return None
        return {"rules": current_rules, "routes": current_routes}

    def redirect_withdrawn():
        bgp = bgp_entry()
        if "BGP flowspec entry:" in bgp:
            return bgp
        if installed_rule in rules():
            return rules()
        table = str(installed_rule["table"])
        return [r for r in routes() if str(r.get("table")) == table] or None

    def wait_for(check):
        _, result = topotest.run_and_expect(check, None, count=40, wait=0.5)
        assert result is None, result

    def probe(expected_normal, expected_redirect):
        receiver = """import socket
import sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind((sys.argv[1], 9000))
    sock.settimeout(3)
    print("ready", flush=True)
    try:
        while True:
            print(sock.recv(64).hex(), flush=True)
    except socket.timeout:
        pass
"""
        transmitter = """import socket
import sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    for payload in (b"XX", b"YY"):
        sock.sendto(payload, (sys.argv[1], 9000))
"""
        receivers = []
        try:
            for host in (normal, redirect):
                listener = host.popen(
                    [sys.executable, "-c", receiver, destination],
                    stdout=subprocess.PIPE,
                    text=True,
                )
                receivers.append(listener)
                ready, _, _ = select.select([listener.stdout], [], [], 5)
                assert (
                    ready and listener.stdout.readline().strip() == "ready"
                ), host.name
            sender.cmd_raises(
                shlex.join([sys.executable, "-c", transmitter, destination])
            )
            received = [
                listener.communicate(timeout=5)[0].splitlines()
                for listener in receivers
            ]
            assert all(listener.returncode == 0 for listener in receivers)
            assert sorted(received[0]) == expected_normal, received
            assert sorted(received[1]) == expected_redirect, received
        finally:
            for listener in receivers:
                if listener.poll() is None:
                    listener.kill()
                listener.wait()

    router.cmd_raises("sysctl -w net.ipv4.ip_forward=1")
    router.cmd_raises("ip -4 address add 10.0.2.1/24 dev r1-eth1")
    router.cmd_raises(f"ip -4 route add {destination}/32 via 10.0.2.2")
    for host in (normal, redirect):
        host.cmd_raises(f"ip -4 address add {destination}/32 dev lo")

    original_rules = rules()
    installed_rule = {}
    configure(
        f"neighbor {peer_ip} remote-as 100",
        "address-family ipv4 flowspec",
        f"neighbor {peer_ip} activate",
    )
    peer = None
    try:
        peer = sender.popen(
            [
                sys.executable,
                os.path.join(CWD, "peer1", "flowspec_sender.py"),
                peer_ip,
                "10.0.1.1",
            ],
            stdin=subprocess.PIPE,
            text=True,
        )
        rate = "8006000049800000"
        peer.stdin.write(f"{nlri} {action}{rate}\n")
        peer.stdin.flush()
        wait_for(redirect_installed)
        ruleset = router.cmd_raises("iptables -w 5 -t mangle -S")
        classifier = next(
            shlex.split(line)
            for line in ruleset.splitlines()
            if line.startswith("-A FRR-FSCONTENT ") and f"{destination}/32" in line
        )
        chain = classifier[classifier.index("-g") + 1]
        actions = router.cmd_raises(f"iptables -w 5 -t mangle -S {chain}")
        assert "--hashlimit-above" in actions and "-j MARK" in actions, actions
        # An independent iptables user writes the low bits before FlowSpec.
        ingress = f"-p udp -d {destination}/32 --dport 9000"
        seed = f"{ingress} -j MARK --set-xmark 0x1234/0xffff"
        witness = (
            f"{ingress} -m mark --mark 0x1234/0xffff "
            "-m comment --comment flowspec-low-bits -j RETURN"
        )
        iptables = "iptables -w 5 -t mangle"
        router.cmd_raises(f"{iptables} -I PREROUTING 1 {seed}")
        try:
            router.cmd_raises(f"{iptables} -A PREROUTING {witness}")
            try:
                probe(["5959"], ["5858"])
                listing = router.cmd_raises(f"{iptables} -nvxL PREROUTING")
                counter = next(
                    line for line in listing.splitlines() if "flowspec-low-bits" in line
                )
                assert int(counter.split()[0]) == 2, listing
            finally:
                router.cmd_raises(f"{iptables} -D PREROUTING {witness}")
        finally:
            router.cmd_raises(f"{iptables} -D PREROUTING {seed}")

        def redirect_pending():
            bgp = bgp_entry()
            if "Zebra retry pending" not in bgp:
                return bgp
            output = router.cmd_raises("iptables -w 5 -t mangle -S FRR-FSCONTENT")
            if f"{destination}/32" in output:
                return output
            current_rules = rules()
            return current_rules if installed_rule in current_rules else None

        shutdown_bringup_interface_in_kernel(tgen, "r1", "r1-eth1", False, check=True)
        try:
            wait_for(redirect_pending)
        finally:
            shutdown_bringup_interface_in_kernel(
                tgen, "r1", "r1-eth1", True, check=True
            )
            # Linux removes the fixture's main-table route at link-down.
            router.cmd_raises(f"ip -4 route replace {destination}/32 via 10.0.2.2")
        wait_for(redirect_installed)

        peer.stdin.write(f"{nlri}\n")
        peer.stdin.flush()
        wait_for(redirect_withdrawn)
        probe(["5858", "5959"], [])
    finally:
        if peer is not None:
            if peer.poll() is None:
                peer.terminate()
            peer.communicate(timeout=12)
        configure(f"no neighbor {peer_ip}")


def test_ipv4_flowspec_default_vrf_ingress():
    """Default-VRF discard must not affect traffic entering another VRF."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    sender = tgen.gears["peer2"]
    other = tgen.gears["vrfpeer"]
    require_netfilter(router, vrf=True)

    peer_ip = "10.0.1.102"
    destination = "10.0.0.0/8"
    # Destination /8 and IP protocol ICMP, with a zero traffic rate.
    nlri = "01080a038101"
    discard = "8006000000000000"
    interface = "r1-eth2"
    vrf = "vrf-fsc"

    def configure(*commands):
        router.vtysh_cmd("\n".join(("configure terminal", "router bgp 100", *commands)))

    def scope(command):
        configure("address-family ipv4 flowspec", command)

    def wait_for(check):
        _, result = topotest.run_and_expect(check, None, count=40, wait=0.5)
        assert result is None, result

    def check_state(in_default_vrf, configured_scope=None, withdrawn=False):
        bgp = router.vtysh_cmd(f"show bgp ipv4 flowspec {destination}")
        if withdrawn:
            if "BGP flowspec entry:" in bgp:
                return bgp
        elif "installed in PBR (match0x" not in bgp:
            return bgp
        output = router.cmd_raises("iptables -w 5 -t mangle -S FRR-FSC-INGRESS")
        rules = [shlex.split(line) for line in output.splitlines()]
        allowed = {
            rule[3]
            for rule in rules
            if rule[:3] == ["-A", "FRR-FSC-INGRESS", "-i"]
            and rule[4:] == ["-j", "FRR-FSCONTENT"]
        }
        if "r1-eth0" not in allowed or (interface in allowed) != in_default_vrf:
            return output
        output = router.cmd_raises("iptables -w 5 -t mangle -S FRR-FSCONTENT")
        matches = [
            rule
            for rule in map(shlex.split, output.splitlines())
            if rule[:2] == ["-A", "FRR-FSCONTENT"] and destination in rule
        ]
        if withdrawn:
            return matches or None
        if len(matches) != 1:
            return output
        rule = matches[0]
        if configured_scope is None:
            return output if "-i" in rule else None
        return (
            None
            if "-i" in rule and rule[rule.index("-i") + 1] == configured_scope
            else output
        )

    def ping(host, address, blocked=False):
        status, output, error = host.net.cmd_status(f"ping -c 2 -W 1 {address}")
        assert status == int(blocked), (host.name, status, output, error)

    def move(to_vrf):
        router.net.attach_iface_to_l3vrf(interface, vrf if to_vrf else None)
        router.cmd_raises(f"ip -4 address replace 10.0.3.1/24 dev {interface}")

    peer = None
    router.net.add_l3vrf(vrf, "12010")
    try:
        move(True)
        ping(sender, "10.0.1.1")
        ping(other, "10.0.3.1")
        configure(
            f"neighbor {peer_ip} remote-as 100",
            "address-family ipv4 flowspec",
            f"neighbor {peer_ip} activate",
            "local-install any",
        )
        peer = sender.popen(
            [
                sys.executable,
                os.path.join(CWD, "peer1", "flowspec_sender.py"),
                peer_ip,
                "10.0.1.1",
            ],
            stdin=subprocess.PIPE,
            text=True,
        )
        peer.stdin.write(f"{nlri} {discard}\n")
        peer.stdin.flush()
        wait_for(functools.partial(check_state, False))
        ping(sender, "10.0.1.1", blocked=True)
        ping(other, "10.0.3.1")

        # Query twice with new matching traffic between snapshots.
        output = router.cmd_raises("iptables -w 5 -t mangle -S FRR-FSCONTENT")
        rule = next(
            rule
            for rule in map(shlex.split, output.splitlines())
            if rule[:2] == ["-A", "FRR-FSCONTENT"] and destination in rule
        )
        name = rule[rule.index("--comment") + 1]
        samples = []

        def counter_advanced():
            pbr = router.vtysh_cmd(f"show pbr iptable {name}")
            match = re.search(r"pkts (\d+), bytes (\d+)", pbr)
            if not match:
                return pbr
            packets, octets = map(int, match.groups())
            if not packets or not octets:
                return pbr
            if samples and (packets <= samples[-1][0] or octets <= samples[-1][1]):
                return pbr
            samples.append((packets, octets))
            return None

        wait_for(counter_advanced)
        ping(sender, "10.0.1.1", blocked=True)
        wait_for(counter_advanced)

        # A named interface cannot override its VRF membership.
        scope(f"local-install {interface}")
        wait_for(functools.partial(check_state, False, interface))
        ping(sender, "10.0.1.1")
        ping(other, "10.0.3.1")
        scope("local-install any")
        wait_for(functools.partial(check_state, False))

        # Membership changes without any new BGP advertisement.
        move(False)
        route = router.cmd_raises("ip -4 route get 10.0.3.2 from 10.0.3.1")
        assert f"dev {interface}" in route, route
        wait_for(functools.partial(check_state, True))
        ping(other, "10.0.3.1", blocked=True)
        move(True)
        wait_for(functools.partial(check_state, False))
        ping(other, "10.0.3.1")

        peer.stdin.write(f"{nlri}\n")
        peer.stdin.flush()
        wait_for(functools.partial(check_state, False, withdrawn=True))
        ping(sender, "10.0.1.1")
        ping(other, "10.0.3.1")
    finally:
        if peer is not None:
            if peer.poll() is None:
                peer.terminate()
            peer.communicate(timeout=12)
        scope("local-install r1-eth0")
        configure(f"no neighbor {peer_ip}")
        router.net.attach_iface_to_l3vrf(interface, None)
        router.cmd(f"ip -4 address del 10.0.3.1/24 dev {interface}")
        router.net.del_iface(vrf)


def test_ipv4_flowspec_fib_install_result():
    """Complete FIB waiting for successful and permanently rejected rules."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    sender = tgen.gears["peer2"]
    require_netfilter(router, matches=("bpf", "u32", "multiport"))

    peer_ip = "10.0.1.102"
    destination = "198.51.100.23/32"
    content = "0120c6336417038111059123280e120000025858ffff"
    discard = "8006000000000000"
    traffic_action_only = "8007000000000001"
    # Redirect to an unreachable TEST-NET next hop.
    unreachable_redirect = "010cc00002fe0000"

    def configure(*commands):
        router.vtysh_cmd(
            "\n".join(("configure terminal", "router bgp 100", *commands)),
            raises=True,
        )

    def result_state(installed, pending=False):
        bgp = router.vtysh_cmd(f"show bgp ipv4 flowspec {destination}")
        if pending:
            status = "Zebra retry pending"
        elif installed:
            status = "installed in PBR (match0x"
        else:
            status = "Zebra rejected the rule"
        if status not in bgp:
            return bgp

        routes = router.vtysh_cmd("show bgp ipv4 flowspec json brief", isjson=True)
        entries = [
            entry
            for key, entry in routes.get("routes", {}).items()
            if destination in key
        ]
        if len(entries) != 1:
            return routes
        flags = entries[0]["flags"]
        expected = {
            "bestPathExists": True,
            "fibSuppress": True,
            "fibWaitForInstall": pending,
            "fibInstalled": installed,
            "fibInstallFailed": not installed and not pending,
        }
        if topotest.json_cmp(flags, expected) is not None:
            return flags

        output = router.cmd_raises("iptables -w 5 -t mangle -S")
        rules = [
            rule
            for rule in map(shlex.split, output.splitlines())
            if rule[:2] == ["-A", "FRR-FSCONTENT"] and destination in rule
        ]
        return None if len(rules) == int(installed) else output

    peer = None
    try:
        # Enabling suppression resets existing BGP sessions. Start this peer
        # afterwards so that all of its routes use the requested FIB policy.
        configure("bgp suppress-fib-pending")

        expected = {
            "ipv4Flowspec": {
                "peers": {
                    "10.0.1.101": {
                        "state": "Established",
                        "pfxRcd": 1,
                    }
                }
            },
            "ipv6Flowspec": {
                "peers": {
                    "10.0.1.101": {
                        "state": "Established",
                        "pfxRcd": 1,
                    }
                }
            },
        }
        check = functools.partial(
            topotest.router_json_cmp,
            router,
            "show bgp summary json",
            expected,
        )
        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, result

        configure(
            f"neighbor {peer_ip} remote-as 100",
            "address-family ipv4 flowspec",
            f"neighbor {peer_ip} activate",
        )
        peer = sender.popen(
            [
                sys.executable,
                os.path.join(CWD, "peer1", "flowspec_sender.py"),
                peer_ip,
                "10.0.1.1",
            ],
            stdin=subprocess.PIPE,
            text=True,
        )

        expected = {
            "ipv4Flowspec": {
                "peers": {
                    peer_ip: {
                        "state": "Established",
                    }
                }
            }
        }
        check = functools.partial(
            topotest.router_json_cmp,
            router,
            "show bgp summary json",
            expected,
        )
        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, result

        def send_and_check(action, installed, pending=False):
            peer.stdin.write(f"{content} {action}\n")
            peer.stdin.flush()
            check = functools.partial(result_state, installed, pending)
            _, result = topotest.run_and_expect(check, None, count=60, wait=1)
            assert result is None, result

        # Initial permanent rejection must not leave the route pending.
        send_and_check(traffic_action_only, False)
        # A retry is not a terminal notification and must retain pending.
        send_and_check(unreachable_redirect, False, pending=True)
        send_and_check(discard, True)
        # A permanently rejected replacement must also clear installed state.
        send_and_check(traffic_action_only, False)
        send_and_check(discard, True)
    finally:
        if peer is not None:
            if peer.poll() is None:
                peer.terminate()
            peer.communicate(timeout=12)
        configure(f"no neighbor {peer_ip}")
        configure("no bgp suppress-fib-pending")


def test_ipv4_flowspec_restart_preserves_unrelated_policy_rule():
    """Only the reserved, masked FlowSpec policy rule is retired at startup."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    require_netfilter(router)
    require_policy_json(router)

    unrelated = "priority 100 fwmark 0x7a/0xff table 12001 protocol zebra"
    stale = "priority 100 fwmark 0x82000000/0xffff0000 table 12002 protocol zebra"
    external = "priority 100 fwmark 0xc0660000/0xffff0000 table 12003 protocol zebra"
    stopped = kill_router_daemons(tgen, "r1", ["zebra"])
    assert not stopped, stopped
    try:
        router.cmd_raises(f"ip -4 rule add {unrelated}")
        router.cmd_raises(f"ip -4 rule add {stale}")
        router.cmd_raises(f"ip -4 rule add {external}")
    finally:
        with patch.dict(os.environ, {"FRR_FLOWSPEC_PACKET_CONTENT": "1"}):
            started = start_router_daemons(tgen, "r1", ["zebra"])
        assert not started, started

    def check_rules():
        rules = json.loads(router.cmd_raises("ip -j -4 rule show"))
        marks = {rule.get("fwmark") for rule in rules}
        if not {"0x7a", "0xc0660000"}.issubset(marks) or "0x82000000" in marks:
            return rules
        return None

    try:
        _, result = topotest.run_and_expect(check_rules, None, count=20, wait=1)
        assert result is None, result
    finally:
        router.cmd(f"ip -4 rule del {unrelated}")
        router.cmd(f"ip -4 rule del {stale}")
        router.cmd(f"ip -4 rule del {external}")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    ret = pytest.main(args)

    sys.exit(ret)
