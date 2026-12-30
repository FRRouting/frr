#!/usr/bin/env python
# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# test_rip_split_horizon.py:
# RIP Split Horizon Test
#
# Copyright (c) 2025 by Dustin Rosarius
#

r"""
test_rip_split_horizon.py: Test to verify that split-horizon and poisoned-reversed works correctly.
"""

import os
import sys
import pytest
import json
import functools

# Import topogen and required test moduless
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter
from lib.common_config import create_route_in_kernel, delete_route_in_kernel, step
from lib.scapy_capture import start_capture, stop_capture
from scapy.all import IP, rdpcap
from scapy.layers.rip import RIPEntry

pytestmark = [
    pytest.mark.ripd,
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1", "r2", "r3")}

    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    # For all routers arrange for:
    # - starting zebra using config file from <rtrname>/zebra.conf
    # - starting ripd using an empty config file.
    # - loading frr config file from <rtrname>/frr.conf
    for router in router_list.values():
        router.load_config(TopoRouter.RD_ZEBRA)
        router.load_config(TopoRouter.RD_RIP)
        router.load_frr_config()

    # Start and configure the router daemons
    tgen.start_router()

    # Provide tgen as argument to each test function
    yield tgen

    # Teardown after last test runs
    tgen.stop_topology()


# ===================
# The tests functions
# ===================


def test_rip_split_horizon(tgen):
    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    def check_output(router, command, expected=None, unexpected=None):
        output = json.loads(router.vtysh_cmd(command))

        if expected:
            result = topotest.json_cmp(output, expected)

            if result is not None:
                return result

        if unexpected:
            if unexpected in output:
                return (
                    f"Error: Route {unexpected} should be removed but is still present"
                )

        return None

    step("Verify r1 has rip route 100.100.100.100/32")
    expected = {
        "100.100.100.100/32": [{"protocol": "rip"}],
    }
    command = "show ip route rip json"
    test_func = functools.partial(check_output, r1, command, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    assert result is None, "Route 100.100.100.100/32 is not present in r1 routing table"

    step("Verify r3 does not have rip route 100.100.100.100/32")
    unexpected = "100.100.100.100/32"
    command = "show ip route rip json"
    test_func = functools.partial(check_output, r3, command, unexpected=unexpected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    assert result is None, "Route 100.100.100.100/32 is present in r3 routing table"

    step("Disable split-horizon on r1")
    r1.vtysh_cmd(
        """
        configure terminal
        interface r1-eth0
        no ip rip split-horizon
        exit
        """
    )

    step("Verify r3 has rip route 100.100.100.100/32")
    expected = {
        "100.100.100.100/32": [{"protocol": "rip"}],
    }
    command = "show ip route rip json"
    test_func = functools.partial(check_output, r3, command, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    assert result is None, "Route 100.100.100.100/32 is not present in r3 routing table"

    step("Enable split-hoizon poisoned-reverse on r1")
    r1.vtysh_cmd(
        """
        configure terminal
        interface r1-eth0
        ip rip split-horizon poisoned-reverse
        exit
        """
    )

    step("Verify r3 has rip entry 100.100.100.100/32 with metric of 16")
    expected = {
        "frr-ripd:route": [
            {
                "prefix": "100.100.100.100/32",
                "nexthops": {
                    "nexthop": [
                        {
                            "nh-type": "ip4",
                            "protocol": "rip",
                            "rip-type": "normal",
                            "gateway": "10.1.1.2",
                            "from": "10.1.1.1",
                        }
                    ]
                },
                "metric": 16,
                "next-hop": "10.1.1.2",
            }
        ]
    }
    command = "show mgmt get-data /frr-ripd:ripd/instance/state/routes/route[prefix='100.100.100.100/32'] exact"
    test_func = functools.partial(check_output, r3, command, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    assert (
        result is None
    ), "Route 100.100.100.100/32 is not present in r3 with a metric of 16"


@pytest.mark.parametrize(
    "gateway,expected_nexthop,prefix,denied_nexthop",
    [
        ("fe80::2", "0.0.0.0", "198.51.100.0/24", None),
        ("10.1.1.2", "10.1.1.2", "198.51.101.0/24", None),
        ("2001:db8:12::2", "0.0.0.0", "198.51.102.0/24", "32.1.13.184"),
    ],
)
def test_rip_kernel_gateway(tgen, gateway, expected_nexthop, prefix, denied_nexthop):
    """Redistribute cross-family gateways without leaking IPv6 bytes into RIP."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]
    pcap = os.path.join(tgen.logdir, "rip-kernel-{}.pcap".format(prefix.split("/")[0]))
    r1.vtysh_cmd("configure terminal\nrouter rip\nredistribute kernel")
    capture = start_capture(r3, "r3-eth0", pcap, bpf="udp port 520")
    installed = False
    try:
        if denied_nexthop is not None:
            r1.vtysh_cmd(
                """
                configure terminal
                ip prefix-list bad-nexthop permit {}/32
                route-map kernel-to-rip deny 10
                 match ip next-hop prefix-list bad-nexthop
                exit
                route-map kernel-to-rip permit 20
                exit
                router rip
                 redistribute kernel route-map kernel-to-rip
                end
                """.format(
                    denied_nexthop
                ),
                raises=True,
            )
        create_route_in_kernel(tgen, "r1", prefix, "r1-eth0", gateway)
        installed = True

        # Confirm zebra retains the original gateway for other consumers.
        expected = {prefix: [{"protocol": "kernel", "nexthops": [{"ip": gateway}]}]}
        check = functools.partial(
            topotest.router_json_cmp,
            r1,
            "show ip route {} json".format(prefix),
            expected,
        )
        _, result = topotest.run_and_expect(check, None, count=30, wait=1)
        assert result is None, result

        expected = {prefix: [{"protocol": "rip"}]}
        check = functools.partial(
            topotest.router_json_cmp,
            r3,
            "show ip route {} json".format(prefix),
            expected,
        )
        _, result = topotest.run_and_expect(check, None, count=30, wait=1)
        assert result is None, result

        stop_capture(r3, capture, pcap)
        capture = None
        nexthops = []
        for packet in rdpcap(pcap):
            if IP not in packet or packet[IP].src != "10.1.1.1":
                continue
            entry = packet.getlayer(RIPEntry)
            while isinstance(entry, RIPEntry):
                if entry.addr == prefix.split("/")[0] and entry.metric < 16:
                    nexthops.append(entry.nextHop)
                entry = entry.payload
        assert nexthops, "No redistributed route in RIP capture"
        assert set(nexthops) == {expected_nexthop}, nexthops

        delete_route_in_kernel(tgen, "r1", prefix)
        installed = False
        check = functools.partial(
            topotest.router_json_cmp,
            r3,
            "show ip route {} json".format(prefix),
            {prefix: None},
        )
        _, result = topotest.run_and_expect(check, None, count=30, wait=1)
        assert result is None, "Withdrawn kernel route remains in RIP: {}".format(
            result
        )
    finally:
        if capture is not None:
            stop_capture(r3, capture, pcap)
        if installed:
            delete_route_in_kernel(tgen, "r1", prefix)
        r1.vtysh_cmd("configure terminal\nrouter rip\nno redistribute kernel")
        if denied_nexthop is not None:
            r1.vtysh_cmd(
                """
                configure terminal
                no route-map kernel-to-rip
                no ip prefix-list bad-nexthop
                end
                """
            )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
