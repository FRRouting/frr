#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (C) 2026 Mehmet Akcin

"""R2 advertises its own path and R3's path to R1 over one ADD-PATH session."""

import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from .bgpbmp import get_bmp_messages

pytestmark = [pytest.mark.bgpd]
PREFIX = "203.0.113.1/32"


def build_topo(tgen):
    for name in ("r1ap", "r2ap", "r3ap"):
        tgen.add_router(name)
    tgen.add_bmp_server("bmp1ap", ip="192.0.2.10", defaultRoute="via 192.0.2.1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1ap"])
    switch.add_link(tgen.gears["bmp1ap"])
    tgen.add_link(tgen.gears["r1ap"], tgen.gears["r2ap"], "r1ap-eth1", "r2ap-eth0")
    tgen.add_link(tgen.gears["r2ap"], tgen.gears["r3ap"], "r2ap-eth1", "r3ap-eth0")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, "-M bmp")],
        )
    tgen.start_router()
    tgen.gears["bmp1ap"].start(
        log_file=os.path.join(tgen.logdir, "bmp1ap", "bmp.log"), addpath=("ipv4",)
    )


def teardown_module(mod):
    get_topogen().stop_topology()


def test_bmp_addpath():
    """Check received IDs on initial sync and on live withdrawals."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1ap"]
    path_ids = set()

    def check_paths():
        route = r1.vtysh_cmd(f"show bgp ipv4 unicast {PREFIX} json", isjson=True)
        ids = {path.get("addpathRxId") for path in route.get("paths", [])}
        if None in ids or len(ids) != 2:
            return route
        path_ids.update(ids)
        return None

    _, result = topotest.run_and_expect(check_paths, None, count=60, wait=0.5)
    assert result is None, result

    # Connect only once both paths are available for the initial table dump.
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65501
         bmp targets bmp1ap
          bmp monitor ipv4 unicast pre-policy
          bmp monitor ipv4 unicast post-policy
          bmp connect 192.0.2.10 port 1789 min-retry 100 max-retry 10000
        end
        """
    )

    def check_ids(event):
        messages = get_bmp_messages(
            tgen.gears["bmp1ap"], os.path.join(tgen.logdir, "bmp1ap", "bmp.log")
        )
        for policy in ("pre-policy", "post-policy"):
            ids = {
                msg.get("path_id")
                for msg in messages
                if msg.get("ip_prefix") == PREFIX
                and msg.get("bmp_log_type") == event
                and msg.get("policy") == policy
            }
            if ids != path_ids:
                return f"{policy} {event}: expected {path_ids}, got {ids}"
        return None

    _, result = topotest.run_and_expect(
        partial(check_ids, "update"), None, count=60, wait=0.5
    )
    assert result is None, result

    for name, asn in (("r3ap", 65503), ("r2ap", 65502)):
        tgen.gears[name].vtysh_cmd(
            f"""
            configure terminal
            router bgp {asn}
             address-family ipv4 unicast
              no network {PREFIX}
            end
            """
        )
    _, result = topotest.run_and_expect(
        partial(check_ids, "withdraw"), None, count=60, wait=0.5
    )
    assert result is None, result
