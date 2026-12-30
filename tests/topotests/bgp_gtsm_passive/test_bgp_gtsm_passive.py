#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test that 'neighbor PEER ttl-security hops N' is enforced on incoming
connections from their first packet, not only from the moment bgpd has accepted
the connection and set the minimum TTL on it.

r1 is stopped while the client connects and sends its OPEN and KEEPALIVE, so
everything the client sends is queued in the kernel before bgpd accepts.
"""

import os
import subprocess
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

R1_V4 = "192.0.2.1"
R1_V6 = "2001:db8::1"


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_host("h1", "192.0.2.2/24", "via 192.0.2.1")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()

    h1 = tgen.gears["h1"]
    for address in (
        "192.0.2.11",
        "192.0.2.12",
        "192.0.2.13",
        "192.0.2.130",
        "192.0.2.131",
    ):
        h1.cmd_raises("ip addr add {}/24 dev h1-eth0".format(address))
    for address in ("2001:db8::11", "2001:db8::12", "2001:db8::d:1"):
        h1.cmd_raises("ip addr add {}/64 dev h1-eth0 nodad".format(address))

    # bgpd refuses connections until it has read its whole configuration
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears["r1"],
        "show bgp neighbor 192.0.2.13 json",
        {"192.0.2.13": {"bgpState": "Active"}},
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "bgpd is not ready for connections"


def teardown_module(_mod):
    get_topogen().stop_topology()


def start_client(source, ttl, *options):
    """Connect from source with bgp_client.py and return its process."""
    tgen = get_topogen()
    r1, h1 = tgen.gears["r1"], tgen.gears["h1"]
    target = R1_V6 if ":" in source else R1_V4
    pid = r1.cmd_raises("cat /var/run/frr/bgpd.pid").strip()

    r1.cmd_raises("kill -STOP {}".format(pid))
    try:
        client = h1.popen(
            ["python3", os.path.join(CWD, "bgp_client.py"), source, target, str(ttl)]
            + list(options),
            stdin=subprocess.PIPE,
        )
        assert "sent" in client.stdout.readline()
    finally:
        r1.cmd_raises("kill -CONT {}".format(pid))
    return client


def connect(source, ttl):
    """Connect from source and return what bgp_client.py says about it."""
    return start_client(source, ttl).communicate(timeout=30)[0]


@pytest.mark.parametrize(
    "source, ttl, accepted",
    [
        # hops 1
        ("192.0.2.11", 254, False),
        ("192.0.2.11", 255, True),
        ("2001:db8::11", 254, False),
        ("2001:db8::11", 255, True),
        # hops 2
        ("192.0.2.12", 253, False),
        ("192.0.2.12", 254, True),
        ("2001:db8::12", 253, False),
        ("2001:db8::12", 254, True),
        # dynamic neighbors, hops 1
        ("192.0.2.130", 254, False),
        ("192.0.2.130", 255, True),
        ("2001:db8::d:1", 254, False),
        ("2001:db8::d:1", 255, True),
        # no ttl-security
        ("192.0.2.13", 1, True),
    ],
)
def test_bgp_gtsm_passive(source, ttl, accepted):
    output = connect(source, ttl)
    assert ("accepted" in output) == accepted, "{} with TTL {}: {}".format(
        source, ttl, output
    )


def expect_dynamic(state, established):
    """Wait until r1 has 192.0.2.131 in state, after that many sessions."""
    test_func = partial(
        topotest.router_json_cmp,
        get_topogen().gears["r1"],
        "show bgp neighbor 192.0.2.131 json",
        {"192.0.2.131": {"bgpState": state, "connectionsEstablished": established}},
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "192.0.2.131 is not {}: {}".format(state, result)


def test_bgp_gtsm_passive_graceful_restart():
    """
    A new connection closes the session of a dynamic neighbor with graceful
    restart, and a neighbor waiting to come back takes it: not with a low TTL.
    """
    first = start_client("192.0.2.131", 255, "gr")
    assert "accepted" in first.stdout.readline()
    expect_dynamic("Established", 1)

    output = connect("192.0.2.131", 254)
    assert "accepted" not in output, output
    expect_dynamic("Established", 1)

    # The session is closed for this connection, which is taken after that
    second = start_client("192.0.2.131", 255, "gr")
    assert "accepted" in second.stdout.readline()
    expect_dynamic("Established", 2)
    first.communicate(timeout=30)

    # The neighbor goes away without a NOTIFICATION, r1 waits for it
    second.communicate(timeout=30)
    expect_dynamic("Active", 2)
    output = connect("192.0.2.131", 254)
    assert "accepted" not in output, output
    expect_dynamic("Active", 2)

    third = start_client("192.0.2.131", 255, "gr")
    assert "accepted" in third.stdout.readline()
    expect_dynamic("Established", 3)
    third.communicate(timeout=30)


def test_bgp_gtsm_passive_syncookies():
    "With SYN cookies the TTL of the SYN is unknown, so queued data is refused"
    r1 = get_topogen().gears["r1"]
    r1.cmd_raises("sysctl -w net.ipv4.tcp_syncookies=2")
    for source in ("192.0.2.11", "2001:db8::11"):
        output = connect(source, 254)
        assert "accepted" not in output, "{}: {}".format(source, output)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
