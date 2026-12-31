#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright 2023 6WIND S.A.

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.common_config import step
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    for routern in range(1, 4):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for i, (rname, router) in enumerate(router_list.items(), 1):
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_STATIC, os.path.join(CWD, "{}/staticd.conf".format(rname))
        )
        if rname == "r1":
            # use bgp_injector.py to inject BGP prefixes
            continue
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    tgen.start_router()

    r1_path = os.path.join(CWD, "r1")
    log_dir = os.path.join(tgen.logdir, "r1")
    tgen.gears["r1"].cmd("chmod u+x {}/bgp_injector.py".format(r1_path))
    tgen.gears["r1"].run("{}/bgp_injector.py {}".format(r1_path, log_dir))


def teardown_module(mod):
    tgen = get_topogen()

    log_dir = os.path.join(tgen.logdir, "r1")
    pid_file = os.path.join(log_dir, "bgp_injector.pid")

    logger.info("r1: sending SIGTERM to bgp_injector")
    tgen.gears["r1"].cmd("kill $(cat {})".format(pid_file))
    tgen.stop_topology()


def test_show_bgp_link_state():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _show_bgp_link_state_json(rname, expected):
        output = json.loads(
            tgen.gears[rname].vtysh_cmd("show bgp link-state link-state json")
        )

        return topotest.json_cmp(output, expected)

    step("Check BGP Link-State tables")
    for rname in ["r2", "r3"]:
        expected = open(os.path.join(CWD, "{}/linkstate.json".format(rname))).read()
        expected_json = json.loads(expected)
        test_func = functools.partial(_show_bgp_link_state_json, rname, expected_json)
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
        assert result is None, "Failed to see BGP prefixes on {}".format(rname)


def test_bgp_link_state_undecoded_tlvs():
    """
    RFC 9552 Section 5.1: the BGP-LS Attribute TLVs that are not recognized
    must be preserved and propagated. Check that r3 receives from r2 the
    Adjacency SID TLV (1099), which is not decoded by bgpd.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    nlri = (
        "[E][L1][I0x20][N[c65001][b0.0.0.0][s0000.0000.1001.00]]"
        "[R[c65001][b0.0.0.0][s0000.0000.1000.00]]"
        "[L[i10.1.0.1][n10.1.0.2][i2001::1][n2001::2][t0x0002]]"
    )
    expected = {
        "paths": [
            {
                "linkStateAttrs": {
                    "igpMetric": 10,
                    "1099": {"type": 1099, "length": 7},
                }
            }
        ]
    }

    step("Check the undecoded BGP-LS Attribute TLVs received by r3")
    test_func = functools.partial(
        topotest.router_json_cmp,
        tgen.gears["r3"],
        "show bgp link-state link-state {} json".format(nlri),
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "Undecoded BGP-LS Attribute TLVs not received by r3"


def test_show_bgp_all_json_detail():
    """
    "show bgp all json detail" displays the link-state table with the route
    header of each NLRI.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def _show_bgp_all_json_detail(expected):
        output = json.loads(r2.vtysh_cmd("show bgp all json detail"))

        return topotest.json_cmp(output, expected)

    expected = json.loads(
        open(os.path.join(CWD, "r2/show_bgp_all_json_detail.json")).read()
    )

    step("Check show bgp all json detail on r2")
    test_func = functools.partial(_show_bgp_all_json_detail, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assert result is None, "Unexpected link-state routes in show bgp all json detail"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
