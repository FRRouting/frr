#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Check that a BGP-LS NLRI that can't be decoded is discarded (RFC 9552 section
8.2.2): the session stays up, and the other NLRIs of the UPDATE are processed.
If the next NLRI can't be found, the session is still reset.

    +----+                 +-------+
    | r1 +-----------------+ peer1 |
    +----+   10.0.0.0/24   +-------+

bgpd never sends such NLRIs, so peer1 is a host that runs rawpeer.py. Each case
has its own session.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.common_config import retry, step
from lib.topogen import Topogen, get_topogen

from bgp_ls_nlri_discard.rawpeer import CASES, LOCAL_IP

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_host("peer1", LOCAL_IP + "/24", "via 10.0.0.1")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["peer1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    tgen.gears["r1"].load_frr_config()
    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def get_neighbor():
    output = get_topogen().gears["r1"].vtysh_cmd("show bgp neighbors json", isjson=True)
    return output[LOCAL_IP]


def get_nodes():
    """Router IDs of the nodes that r1 received"""
    output = (
        get_topogen()
        .gears["r1"]
        .vtysh_cmd("show bgp link-state link-state json", isjson=True)
    )
    return sorted(
        path["nlri"]["localNodeDescriptors"]["igpRouterId"]
        for paths in output.get("routes", {}).values()
        for path in paths
    )


@retry(retry_timeout=30)
def check_session(state, nodes):
    result = (get_neighbor()["bgpState"] == "Established", get_nodes())
    if result == (state, nodes):
        return True
    return "session up, nodes: expected {}, got {}".format((state, nodes), result)


@retry(retry_timeout=30)
def check_reset():
    # UPDATE Message Error, Optional Attribute Error
    result = get_neighbor().get("lastErrorCodeSubcode")
    return True if result == "0309" else "last error is {}".format(result)


@pytest.fixture(name="case", params=CASES)
def fixture_case(request):
    """Run rawpeer.py during the test"""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    peer1 = tgen.gears["peer1"]
    script = os.path.join(CWD, "rawpeer.py")
    logfile = os.path.join(tgen.logdir, "rawpeer-{}.log".format(request.param))
    with open(logfile, "w") as log:
        process = peer1.popen(
            ["python3", script, request.param], stdout=log, stderr=log
        )
    yield request.param

    process.terminate()
    process.wait()
    result = check_session(False, [])
    assert result is True, result


def test_nlri_discard(case):
    nodes = CASES[case][1]

    if nodes is None:
        step("The session is reset")
        result = check_reset()
    else:
        step("The session is up, and r1 has the nodes of the valid NLRIs")
        expected = ["0000.0000.{:04x}.00".format(node) for node in nodes]
        result = check_session(True, expected)
    assert result is True, result


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
