#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Check that a malformed SRGB received from a neighbor isn't used to compute
labels, and doesn't hide a valid one that follows.

    lo: 10.255.0.1       lo: 10.255.0.2, Prefix-SID index 100, no-PHP
       +----+               +------+
       | r1 +---------------+ peer |
       +----+ 192.0.2.0/30  +------+

isisd never sends a malformed SRGB, so peer is a host that runs isis_peer.py.
The output label of r1 for 10.255.0.2/32 is the lower bound of the SRGB of
peer plus 100.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import retry, step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.isisd]

PEER_SCRIPT = os.path.join(CWD, "isis_peer.py")
PREFIX = "10.255.0.2/32"

# SR-Capabilities sub-TLVs (RFC 8667 section 3.1): type, length, flags (IPv4
# and IPv6), range, then a SID/Label sub-TLV with the lower bound
VALID = "0209" + "c0" + "001f40" + "0103" + "003e80"  # 16000-23999
MALFORMED = {
    # 3 bytes follow, not 4
    "sid-label-length": "0209" + "c0" + "001f40" + "0104" + "003e80",
    # The upper bound is past the label space, and wraps around in 32 bits
    "upper-bound": "020a" + "c0" + "001f40" + "0104" + "fffff000",
}
SR_ALGORITHM = "130100"

SEQNO = 0


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_host("peer", "192.0.2.2/30", "via 192.0.2.1")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["peer"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    tgen.gears["r1"].load_frr_config()
    tgen.start_router()

    mod.hello = tgen.gears["peer"].popen(["python3", PEER_SCRIPT, "hello", "peer-eth0"])


def teardown_module(mod):
    if hasattr(mod, "hello"):
        mod.hello.terminate()
        mod.hello.wait()
    get_topogen().stop_topology()


def send_lsp(*srgbs):
    """Send a new LSP of peer with these SR-Capabilities sub-TLVs"""
    global SEQNO

    SEQNO += 1
    get_topogen().gears["peer"].cmd_raises(
        "python3 {} lsp peer-eth0 {} {}".format(
            PEER_SCRIPT, SEQNO, "".join(srgbs) + SR_ALGORITHM
        )
    )


@retry(retry_timeout=30)
def check_adjacency():
    output = get_topogen().gears["r1"].vtysh_cmd("show isis neighbor json", isjson=True)
    expected = {"areas": [{"circuits": [{"state": "Up"}]}]}
    result = topotest.json_cmp(output, expected)
    return True if result is None else result


@retry(retry_timeout=30)
def check_r1(srgb, labels):
    """r1 has the last LSP of peer, with this SRGB, and uses these labels"""
    r1 = get_topogen().gears["r1"]

    output = r1.vtysh_cmd("show isis database detail json", isjson=True)
    lsp = {
        "lsp": {"id": "0000.0000.0002.00-00"},
        "seqNumber": "0x{:08x}".format(SEQNO),
        "segmentRoutingGb": srgb,
    }
    expected = {"areas": [{"levels": [{"id": 2, "lsps": [lsp]}]}]}
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return "LSP of peer: {}".format(result)

    output = r1.vtysh_cmd("show ip route {} json".format(PREFIX), isjson=True)
    nexthop = {"ip": "192.0.2.2", "labels": labels}
    expected = {PREFIX: [{"protocol": "isis", "nexthops": [nexthop]}]}
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return "route to peer: {}".format(result)

    return True


def check_valid():
    result = check_r1({"globalBlockBase": 16000, "globalBlockRange": 8000}, [16100])
    assert result is True, result


def test_valid_srgb():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Wait for the adjacency with peer")
    result = check_adjacency()
    assert result is True, result

    step("The label is computed from the SRGB of peer")
    send_lsp(VALID)
    check_valid()


@pytest.mark.parametrize("srgb", MALFORMED.values(), ids=MALFORMED.keys())
def test_malformed_srgb(srgb):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Start from a valid SRGB")
    send_lsp(VALID)
    check_valid()

    step("A malformed SRGB isn't used, and the previous one isn't kept: no label")
    send_lsp(srgb)
    result = check_r1(None, None)
    assert result is True, result


@pytest.mark.parametrize("srgb", MALFORMED.values(), ids=MALFORMED.keys())
def test_valid_srgb_after_malformed(srgb):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("The malformed SRGB is skipped, and the valid one is used")
    send_lsp(srgb, VALID)
    check_valid()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
