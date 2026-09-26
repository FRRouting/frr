#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

"""
Check that `neighbor X bfd strict` gates dynamic neighbors as well.

R1 starts without `neighbor X bfd`, so BFD cannot come up and the hold is
observable. BFD is enabled on R1 later in the test.
"""

import os
import sys
import json
import pytest
import functools
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bfdd, pytest.mark.bgpd, pytest.mark.freebsd]

# Allow for whole-second reset-age rounding and vtysh command latency.
DYNAMIC_NEIGHBOR_RECREATE_TOLERANCE_MS = 5000


def build_topo(tgen):
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        # r1 has no BFD session configured yet, force bfdd anyway.
        router.load_frr_config("frr.conf", extra_daemons=["bfdd"])

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _bgp_dynamic_neighbor_held(r2):
    output = json.loads(r2.vtysh_cmd("show bgp neighbor 192.0.2.1 json"))
    expected = {
        "192.0.2.1": {
            "bgpState": "Active",
            "bfdStrictHold": True,
        }
    }
    return topotest.json_cmp(output, expected)


def _bfd_session_source_resolved(r2):
    output = json.loads(r2.vtysh_cmd("show bfd peers json"))
    for session in output:
        if session.get("peer") != "192.0.2.1":
            continue
        if session.get("local") != "192.0.2.2" or not session.get("interface"):
            return "BFD session source is {} on {}".format(
                session.get("local"), session.get("interface")
            )
        return None
    return "no BFD session to 192.0.2.1"


def _bgp_dynamic_neighbor_creation_time(r2):
    now_ms = time.monotonic() * 1000
    raw_output = r2.vtysh_cmd("show bgp neighbors 192.0.2.1 json brief")
    try:
        output = json.loads(raw_output)
    except ValueError as error:
        assert False, "invalid JSON from neighbor query: {} ({})".format(
            raw_output.strip(), error
        )

    assert isinstance(output, dict), "unexpected neighbor query response: {}".format(
        output
    )
    if "bgpNoSuchNeighbor" in output:
        return None

    neighbor = output.get("192.0.2.1")
    assert isinstance(neighbor, dict), "unexpected neighbor query response: {}".format(
        output
    )

    reset_age_ms = neighbor.get("lastResetTimerMsecs")
    assert reset_age_ms is not None, "neighbor response is missing lastResetTimerMsecs"

    # While held, the unestablished dynamic peer's reset time is its creation time.
    return now_ms - reset_age_ms


def _bgp_dynamic_neighbor_gone(r2, original_creation_time):
    current_creation_time = _bgp_dynamic_neighbor_creation_time(r2)
    if current_creation_time is None:
        return None
    if (
        current_creation_time
        > original_creation_time + DYNAMIC_NEIGHBOR_RECREATE_TOLERANCE_MS
    ):
        return None

    return "dynamic neighbor 192.0.2.1 is still present"


def _bgp_established(router, neighbor):
    output = json.loads(router.vtysh_cmd("show bgp neighbor {} json".format(neighbor)))
    expected = {
        neighbor: {
            "bgpState": "Established",
            "peerBfdInfo": {"status": "Up"},
        }
    }
    return topotest.json_cmp(output, expected)


def test_bgp_bfd_strict_dynamic_neighbor_held():
    """The incoming connection must not be established before BFD is up."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # The first attempt may be bounced by the config-pending hold, R1 retries.
    step("Check that R2 holds the incoming connection while BFD is not up")
    test_func = functools.partial(_bgp_dynamic_neighbor_held, r2)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "R2 did not hold the dynamic neighbor connection"

    step("Check that the held BFD session already knows its source and interface")
    test_func = functools.partial(_bfd_session_source_resolved, r2)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "R2 holds a BFD session with an unresolved source"

    step("Check that neither side establishes the session while BFD is not up")
    test_func = functools.partial(_bgp_established, r2, "192.0.2.1")
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is not None, "R2 established the session before BFD came up"

    test_func = functools.partial(_bgp_established, r1, "192.0.2.2")
    _, result = topotest.run_and_expect(test_func, None, count=5, wait=1)
    assert result is not None, "R1 established the session before BFD came up"


def test_bgp_bfd_strict_dynamic_neighbor_hold_time():
    """A held connection whose BFD never comes up must be torn down."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("Wait for R2 to hold an incoming connection")
    test_func = functools.partial(_bgp_dynamic_neighbor_held, r2)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "R2 did not hold the dynamic neighbor connection"

    step("Check that R2 drops the held dynamic neighbor once the hold time expires")
    original_creation_time = _bgp_dynamic_neighbor_creation_time(r2)
    if original_creation_time is None:
        return

    test_func = functools.partial(
        _bgp_dynamic_neighbor_gone, r2, original_creation_time
    )
    _, result = topotest.run_and_expect(test_func, None, count=45, wait=1)
    assert (
        result is None
    ), "R2 did not drop or reset the held dynamic neighbor; last poll: {}".format(
        result
    )


def test_bgp_bfd_strict_dynamic_neighbor_established():
    """Once BFD comes up the held connection is released."""
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("Enable BFD on R1 to let the BFD session come up")
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
         neighbor 192.0.2.2 bfd
        exit
        """
    )

    step("Check that both sides establish the session once BFD is up")
    test_func = functools.partial(_bgp_established, r2, "192.0.2.1")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "R2 did not establish the session after BFD came up"

    test_func = functools.partial(_bgp_established, r1, "192.0.2.2")
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "R1 did not establish the session after BFD came up"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
