#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 by
# Sougata Barik <sougatab@nvidia.com>

"""Verify BFD Down handling while BGP is not yet Established."""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import set_protocol_output_filter, step
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bfdd, pytest.mark.bgpd]

PEERS = {"r1": "192.0.2.2", "r2": "192.0.2.1"}


def build_topo(tgen):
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
            os.path.join(CWD, rname, "frr.conf"),
            [
                (TopoRouter.RD_ZEBRA, None),
                (TopoRouter.RD_BFD, None),
                (TopoRouter.RD_BGP, None),
            ],
        )

    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def neighbor_json(router, peer):
    return router.vtysh_cmd(f"show ip bgp neighbor {peer} json", isjson=True)[peer]


def wait_for_bgp_bfd(router, peer, bgp_state, bfd_state, count=30):
    def _check():
        output = neighbor_json(router, peer)
        expected = {
            "bgpState": bgp_state,
            "peerBfdInfo": {"status": bfd_state},
        }
        return topotest.json_cmp(output, expected)

    _, result = topotest.run_and_expect(_check, None, count=count, wait=1)
    assert result is None, f"peer {peer} did not reach BGP {bgp_state}, BFD {bfd_state}"


def set_strict_mode(tgen, enabled):
    for rname, router in tgen.routers().items():
        command = (
            f"neighbor {PEERS[rname]} bfd strict"
            if enabled
            else f"no neighbor {PEERS[rname]} bfd strict"
        )
        router.vtysh_cmd(f"""
            configure terminal
             router bgp
              {command}
            """)


def set_packet_drop(tgen, protocol, enabled):
    """Drop all outgoing BGP (tcp) or BFD (udp) packets on both routers."""
    for router in tgen.routers().values():
        set_protocol_output_filter(router, protocol, enabled, "ipv4")


@pytest.mark.parametrize("strict", [False, True], ids=["non_strict", "strict"])
def test_bfd_down_before_bgp_established(strict):
    """A pre-Established BFD Down must be retained until it is resolved."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    tcp_blocked = False
    bfd_blocked = False

    set_strict_mode(tgen, strict)
    wait_for_bgp_bfd(r1, PEERS["r1"], "Established", "Up", count=60)

    try:
        step("Keep BGP pre-Established while the existing BFD session fails")
        set_packet_drop(tgen, "tcp", True)
        tcp_blocked = True
        for router in tgen.routers().values():
            router.vtysh_cmd("clear bgp *")

        def _bgp_not_established():
            return neighbor_json(r1, PEERS["r1"])["bgpState"] != "Established"

        _, result = topotest.run_and_expect(
            _bgp_not_established, True, count=30, wait=0.5
        )
        assert result is True, "BGP did not leave Established"

        set_packet_drop(tgen, "udp", True)
        bfd_blocked = True

        def _bfd_down_before_established():
            output = neighbor_json(r1, PEERS["r1"])
            if output["bgpState"] == "Established":
                return "BGP reached Established before BFD went Down"
            return topotest.json_cmp(output, {"peerBfdInfo": {"status": "Down"}})

        _, result = topotest.run_and_expect(
            _bfd_down_before_established, None, count=30, wait=1
        )
        assert result is None, "BFD did not go Down before BGP Established"

        step("Allow TCP while BFD remains Down")
        set_packet_drop(tgen, "tcp", False)
        tcp_blocked = False

        if strict:

            def _bgp_established_or_bfd_not_down():
                output = neighbor_json(r1, PEERS["r1"])
                return (
                    output["bgpState"] == "Established"
                    or output["peerBfdInfo"]["status"] != "Down"
                )

            _, result = topotest.run_and_expect(
                _bgp_established_or_bfd_not_down, True, count=15, wait=1
            )
            assert result is False, "strict mode let BGP establish while BFD is Down"
        else:

            def _deferred_down_processed():
                outputs = {
                    rname: neighbor_json(router, PEERS[rname])
                    for rname, router in tgen.routers().items()
                }
                if any(
                    output["peerBfdInfo"]["status"] != "Down"
                    or output["bgpState"] == "Established"
                    for output in outputs.values()
                ):
                    return outputs
                if not any(
                    output.get("lastResetDueTo") == "BFD down initiated"
                    for output in outputs.values()
                ):
                    return outputs
                return None

            _, result = topotest.run_and_expect(
                _deferred_down_processed, None, count=30, wait=1
            )
            assert result is None, "deferred BFD Down was not processed"

        step("Restore BFD and verify BGP recovery")
        set_packet_drop(tgen, "udp", False)
        bfd_blocked = False
        wait_for_bgp_bfd(r1, PEERS["r1"], "Established", "Up", count=60)
    finally:
        if tcp_blocked:
            set_packet_drop(tgen, "tcp", False)
        if bfd_blocked:
            set_packet_drop(tgen, "udp", False)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
