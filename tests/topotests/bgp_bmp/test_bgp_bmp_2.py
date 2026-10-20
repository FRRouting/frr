#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright 2023 6WIND S.A.
# Authored by Farid Mihoub <farid.mihoub@6wind.com>
#

"""
test_bgp_bmp.py: Test BGP BMP functionalities

    +------+            +------+               +------+
    |      |            |      |               |      |
    | BMP1 |------------|  R1  |-----vrf1------|  R2  |
    |      |            |      |               |      |
    +------+            +------+               +------+

Setup two routers R1 and R2 with one link configured with IPv4 and
IPv6 addresses in VRF vrf1.
Configure BGP in R1 and R2 to exchange prefixes from
the latter to the first router.
Setup a link between R1 and the BMP server in the default VRF and ensure
the monitored BGP sessions are logged on the BMP server. Then move the
transport to management VRFs to check source selection, live VRF switching,
unavailable-VRF retries, and connection deletion.
"""

from functools import partial
import json
import os
import pytest
import sys

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join("../"))
sys.path.append(os.path.join("../lib/"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.bgp import verify_bgp_convergence_from_running_config
from lib.bgp import bgp_configure_prefixes
from .bgpbmp import (
    get_bmp_messages,
    bmp_check_for_prefixes,
    bmp_check_for_peer_message,
    bmp_update_seq,
    bmp_reset_seq,
    BMPSequenceContext,
)


from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.common_config import shutdown_bringup_interface_in_kernel

pytestmark = [pytest.mark.bgpd]

PRE_POLICY = "pre-policy"
POST_POLICY = "post-policy"
LOC_RIB = "loc-rib"

UPDATE_EXPECTED_JSON = False
DEBUG_PCAP = False

# Create a global BMP sequence context for this test module
bmp_seq_context = BMPSequenceContext()


def build_topo(tgen):
    tgen.add_router("r1vrf")
    tgen.add_router("r2vrf")
    tgen.add_bmp_server("bmp1vrf", ip="192.0.2.10", defaultRoute="via 192.0.2.1")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1vrf"])
    switch.add_link(tgen.gears["bmp1vrf"])

    tgen.add_link(tgen.gears["r1vrf"], tgen.gears["r2vrf"], "r1vrf-eth1", "r2vrf-eth0")


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router = tgen.net["r1vrf"]
    router.add_l3vrf("vrf1", 10)
    router.attach_iface_to_l3vrf("r1vrf-eth1", "vrf1")
    router.add_l3vrf("mgmt", 20)
    router.add_loop("bmp-src")
    router.attach_iface_to_l3vrf("bmp-src", "mgmt")
    bmp_reset_seq(bmp_seq_context)
    if DEBUG_PCAP:
        pcap_file = os.path.join(tgen.logdir, "r1vrf/bmp.pcap")
        tgen.gears["r1vrf"].run(
            "tcpdump -nni r1vrf-eth0 -s 0 -w {} &".format(pcap_file), stdout=None
        )

    for router in tgen.routers().values():
        router.load_frr_config(
            daemons=["zebra", ("bgpd", "-M bmp")],
        )

    tgen.start_router()

    logger.info("starting BMP servers")
    for bmp_name, server in tgen.get_bmp_servers().items():
        server.start(log_file=os.path.join(tgen.logdir, bmp_name, "bmp.log"))


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_convergence():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    result = verify_bgp_convergence_from_running_config(tgen, dut="r1vrf")
    assert result is True, "BGP is not converging"


def _bmp_configure(command):
    router = get_topogen().gears["r1vrf"]
    return router.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65501 vrf vrf1\n"
        "bmp targets bmp1\n" + command
    )


def _bmp_session_matches(vrf=None, state="Up", source=None, error=None):
    """Match all expected fields on one outbound connection row."""
    output = get_topogen().gears["r1vrf"].vtysh_cmd("show bmp")
    remote = ["192.0.2.10:1789"]
    if vrf:
        remote += ["vrf", vrf]
    for line in output.splitlines():
        fields = line.split()
        if fields[: len(remote) + 1] != remote + [state]:
            continue
        if source is not None and fields[-1] != source:
            continue
        if error is not None and error not in line:
            continue
        return True
    return output


def _assert_bmp_session(**expected):
    success, result = topotest.run_and_expect(
        partial(_bmp_session_matches, **expected), True, count=30, wait=1
    )
    assert success, "BMP session did not match {}:\n{}".format(expected, result)


def test_bmp_connect_default_vrf():
    """BGP in vrf1 can still monitor over default-VRF transport."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    output = tgen.gears["r1vrf"].vtysh_cmd("show running-config")
    lines = [line.strip() for line in output.splitlines()]
    assert (
        "bmp connect 192.0.2.10 port 1789 min-retry 100 max-retry 10000" in lines
    ), "Default-VRF BMP connection configuration changed"
    _assert_bmp_session()


def _test_prefixes(policy, step=1):
    """
    Setup the BMP  monitor policy, Add and withdraw ipv4/v6 prefixes.
    Check if the previous actions are logged in the BMP server with the right
    message type and the right policy.
    """
    tgen = get_topogen()

    prefixes = ["172.31.0.15/32", "2111::1111/128"]

    for type in ("update", "withdraw"):
        bmp_update_seq(
            tgen.gears["bmp1vrf"],
            os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
            bmp_seq_context,
        )

        # add prefixes
        bgp_configure_prefixes(
            tgen.gears["r2vrf"], 65502, "unicast", prefixes, update=(type == "update")
        )

        logger.info(f"checking for prefixes {type}")

        for ipver in [4, 6]:
            if UPDATE_EXPECTED_JSON:
                continue
            ref_file = "{}/r1vrf/show-bgp-ipv{}-{}-step{}.json".format(
                CWD, ipver, type, step
            )
            expected = json.loads(open(ref_file).read())

            test_func = partial(
                topotest.router_json_cmp,
                tgen.gears["r1vrf"],
                f"show bgp vrf vrf1 ipv{ipver} json",
                expected,
            )
            _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
            assertmsg = f"r1vrf: BGP IPv{ipver} convergence failed"
            assert res is None, assertmsg

        # check
        test_func = partial(
            bmp_check_for_prefixes,
            prefixes,
            type,
            policy,
            step,
            tgen.gears["bmp1vrf"],
            os.path.join(tgen.logdir, "bmp1vrf"),
            tgen.gears["r1vrf"],
            f"{CWD}/bmp1vrf",
            UPDATE_EXPECTED_JSON,
            LOC_RIB,
            bmp_seq_context,
        )
        success, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert success, "Checking the updated prefixes has failed ! %s" % res


def test_bmp_server_logging():
    """
    Assert the logging of the bmp server.
    """

    def check_for_log_file():
        tgen = get_topogen()
        output = tgen.gears["bmp1vrf"].run(
            "ls {}".format(os.path.join(tgen.logdir, "bmp1vrf"))
        )
        if "bmp.log" not in output:
            return False
        return True

    success, _ = topotest.run_and_expect(check_for_log_file, True, count=30, wait=1)
    assert success, "The BMP server is not logging"


def test_peer_up():
    """
    Checking for BMP peers up messages
    """

    tgen = get_topogen()
    peers = ["192.168.0.2", "192:168::2", "0.0.0.0"]

    logger.info("checking for BMP peers up messages")

    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer up",
        tgen.gears["bmp1vrf"],
        os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
        bmp_seq_context,
        is_rd_instance=True,
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert success, "Checking the updated prefixes has been failed !."


def test_locrib_peer_up_capabilities():
    """
    The fabricated OPENs of the Loc-RIB Peer Up carry no ADD-PATH or
    Paths-Limit capability: bgpd has no address family to list in them.
    The OPENs of the real peer still carry both.
    """
    tgen = get_topogen()
    messages = get_bmp_messages(
        tgen.gears["bmp1vrf"], os.path.join(tgen.logdir, "bmp1vrf", "bmp.log")
    )
    locrib_peer_ups = [
        m
        for m in messages
        if m.get("bmp_log_type") == "peer up" and m.get("policy") == LOC_RIB
    ]
    assert locrib_peer_ups, "No Loc-RIB peer up message in the BMP log"

    for m in locrib_peer_ups:
        for direction in ("open_tx", "open_rx"):
            codes = [c["code"] for c in m[direction]["capabilities"]]
            assert 65 in codes, f"{direction}: no 4-octet AS capability in {codes}"
            assert 69 not in codes, f"{direction}: ADD-PATH capability in {codes}"
            assert 76 not in codes, f"{direction}: Paths-Limit capability in {codes}"

    real_peer_ups = [
        m
        for m in messages
        if m.get("bmp_log_type") == "peer up" and m.get("peer_ip") == "192.168.0.2"
    ]
    assert real_peer_ups, "No peer up message for 192.168.0.2 in the BMP log"

    for m in real_peer_ups:
        for direction in ("open_tx", "open_rx"):
            codes = [c["code"] for c in m[direction]["capabilities"]]
            assert 69 in codes, f"{direction}: no ADD-PATH capability in {codes}"
            assert 76 in codes, f"{direction}: no Paths-Limit capability in {codes}"


def test_bmp_bgp_unicast():
    """
    Add/withdraw bgp unicast prefixes and check the bmp logs.
    """
    logger.info("*** Unicast prefixes pre-policy logging ***")
    _test_prefixes(PRE_POLICY)
    logger.info("*** Unicast prefixes post-policy logging ***")
    _test_prefixes(POST_POLICY)
    logger.info("*** Unicast prefixes loc-rib logging ***")
    _test_prefixes(LOC_RIB)


def test_peer_down():
    """
    Checking for BMP peers down messages
    """
    tgen = get_topogen()

    tgen.gears["r2vrf"].vtysh_cmd("clear bgp *")

    peers = ["192.168.0.2", "192:168::2"]

    logger.info("checking for BMP peers down messages")

    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer down",
        tgen.gears["bmp1vrf"],
        os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
        bmp_seq_context,
        is_rd_instance=True,
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert success, "Checking the updated prefixes has been failed !."


def test_bgp_instance_flapping():
    """
    Checking for BGP loc-rib up messages
    """
    tgen = get_topogen()

    # create flapping at BMP
    shutdown_bringup_interface_in_kernel(tgen, "r1vrf", "vrf1", False)

    peers = ["0.0.0.0"]
    logger.info("checking for BMP peer down LOC-RIB message.")
    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer down",
        tgen.gears["bmp1vrf"],
        os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
        bmp_seq_context,
        is_rd_instance=True,
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert success, "Checking the BMP peer down LOC-RIB message failed !."

    shutdown_bringup_interface_in_kernel(tgen, "r1vrf", "vrf1", True)

    logger.info("checking for BMP peer up LOC-RIB message.")
    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer up",
        tgen.gears["bmp1vrf"],
        os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
        bmp_seq_context,
        is_rd_instance=True,
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert success, "Checking the BMP peer up LOC-RIB message failed !."


def test_bgp_routerid_changed():
    """
    Checking for BGP loc-rib up messages with new router-id
    """
    tgen = get_topogen()

    tgen.gears["r1vrf"].vtysh_cmd(
        """
        configure terminal
        router bgp 65501 vrf vrf1
        bgp router-id 192.168.1.77
        """
    )

    peers = ["0.0.0.0"]

    logger.info(
        "checking for BMP peer down LOC-RIB message with router-id set to 192.168.0.1."
    )
    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer down",
        tgen.gears["bmp1vrf"],
        os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
        bmp_seq_context,
        is_rd_instance=True,
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert (
        success
    ), "Checking the BMP peer down LOC-RIB message with router-id set to 192.168.0.1 failed !."

    logger.info(
        "checking for BMP peer up LOC-RIB message with router-id set to 192.168.1.77."
    )
    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer up",
        tgen.gears["bmp1vrf"],
        os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
        bmp_seq_context,
        is_rd_instance=True,
        peer_bgp_id="192.168.1.77",
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert (
        success
    ), "Checking the BMP peer up LOC-RIB message with router-id set to 192.168.1.77 failed !."

    # The router-id change resets peers; RD peer-ups need them Established.
    result = verify_bgp_convergence_from_running_config(tgen, dut="r1vrf")
    assert result is True, "BGP is not converged after router-id change"


def test_reconfigure_route_distinguisher_vrf1():
    """
    Checking for BMP peers down messages
    """
    tgen = get_topogen()

    bmp_update_seq(
        tgen.gears["bmp1vrf"],
        os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
        bmp_seq_context,
    )
    peers = ["0.0.0.0"]

    tgen.gears["r1vrf"].vtysh_cmd(
        """
        configure terminal
        router bgp 65501 vrf vrf1
        address-family ipv4 unicast
        rd vpn export 666:22
        exit-address-family
        address-family ipv6 unicast
        rd vpn export 666:22
        """
    )
    logger.info(
        "checking for BMP peer down LOC-RIB message with route-distinguisher set to 444:1"
    )
    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer down",
        tgen.gears["bmp1vrf"],
        os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
        bmp_seq_context,
        is_rd_instance=True,
        peer_distinguisher="444:1",
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert (
        success
    ), "Checking the BMP peer down LOC-RIB message with route-distinguisher set to 444:1 failed !."

    logger.info(
        "checking for BMP peer up LOC-RIB messages with route-distinguisher set to 666:22"
    )
    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer up",
        tgen.gears["bmp1vrf"],
        os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
        bmp_seq_context,
        is_rd_instance=True,
        peer_bgp_id="192.168.1.77",
        peer_distinguisher="666:22",
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert (
        success
    ), "Checking the BMP peer up LOC-RIB message with route-distinguisher set to 666:22 failed !."

    logger.info(
        "checking for BMP peer up messages with route-distinguisher set to 666:22"
    )
    peers = ["192.168.0.2", "192:168::2"]
    test_func = partial(
        bmp_check_for_peer_message,
        peers,
        "peer up",
        tgen.gears["bmp1vrf"],
        os.path.join(tgen.logdir, "bmp1vrf", "bmp.log"),
        bmp_seq_context,
        is_rd_instance=True,
        peer_distinguisher="666:22",
    )
    success, _ = topotest.run_and_expect(test_func, True, count=30, wait=1)
    assert (
        success
    ), "Checking the BMP peer up messages with route-distinguisher set to 666:22 failed !."


def test_bmp_connect_vrf_config():
    """
    BMP collector is reached via the management VRF while stats are collected
    from vrf1. Verify the transport VRF is present in running config and the
    outbound session comes up using a dummy source interface and a separate
    uplink to the collector.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1vrf"]
    # Move the collector uplink only after default-VRF monitoring was tested.
    tgen.net["r1vrf"].attach_iface_to_l3vrf("r1vrf-eth0", "mgmt")
    router.vtysh_cmd(
        "configure terminal\n"
        "interface r1vrf-eth0 vrf mgmt\n"
        "ip address 192.0.2.1/24"
    )
    _bmp_configure("bmp connect 192.0.2.10 port 1789 source-interface bmp-src vrf mgmt")
    output = router.vtysh_cmd("show running-config")
    assert (
        "bmp connect 192.0.2.10 port 1789 min-retry 100 max-retry 10000 "
        "source-interface bmp-src vrf mgmt" in output
    ), "BMP connect transport VRF missing from running-config"

    # Updating retry timers must preserve both transport options.
    for options in ("", " source-interface bmp-src", " vrf mgmt"):
        router.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65501 vrf vrf1\n"
            "bmp targets bmp1\n"
            "bmp connect 192.0.2.10 port 1789 min-retry 200" + options
        )
        output = router.vtysh_cmd("show running-config")
        assert (
            "bmp connect 192.0.2.10 port 1789 min-retry 200 max-retry 10000 "
            "source-interface bmp-src vrf mgmt" in output
        ), "Updating BMP connection lost a transport option"

    _assert_bmp_session(vrf="mgmt", source="198.51.100.1")


def test_bmp_connect_vrf_switch_and_retry():
    """Switch a live session, wait for a missing VRF, then recover on retry."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _assert_bmp_session(vrf="mgmt", source="198.51.100.1")
    _bmp_configure(
        "bmp connect 192.0.2.10 port 1789 min-retry 100 max-retry 1000 vrf mgmt2"
    )
    _assert_bmp_session(vrf="mgmt2", state="RetryWait", error="VRF not available")

    # No further bmp connect command: the pending retry must discover the VRF.
    router = tgen.net["r1vrf"]
    router.add_l3vrf("mgmt2", 30)
    for interface in ("r1vrf-eth0", "bmp-src"):
        router.attach_iface_to_l3vrf(interface, "mgmt2")
    tgen.gears["r1vrf"].vtysh_cmd(
        "configure terminal\n"
        "vrf mgmt2\nexit-vrf\n"
        "interface r1vrf-eth0 vrf mgmt2\n"
        "ip address 192.0.2.1/24\nexit\n"
        "interface bmp-src vrf mgmt2\n"
        "ip address 198.51.100.1/32"
    )
    _assert_bmp_session(vrf="mgmt2", source="198.51.100.1")


def test_bmp_connect_vrf_delete():
    """Delete the connection using its source interface and transport VRF."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _assert_bmp_session(vrf="mgmt2", source="198.51.100.1")
    _bmp_configure(
        "no bmp connect 192.0.2.10 port 1789 source-interface bmp-src vrf mgmt2"
    )
    output = tgen.gears["r1vrf"].vtysh_cmd("show running-config")
    assert "bmp connect 192.0.2.10 port 1789" not in output, output
    output = tgen.gears["r1vrf"].vtysh_cmd("show bmp")
    assert "192.0.2.10:1789" not in output, output


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
