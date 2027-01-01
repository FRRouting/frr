#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

"""
Test if neighbors from different ASes are not put into the same update-group
when the AS_PATH is modified depending on the neighbor's AS (as-override,
remove-private-AS).

    r2 (AS 64700) --- r1 (AS 65000) --- r3 (AS 64601)
                             |
                             +--------- r4 (AS 64602)

r2 sends 10.77.1.0/24 with r3's AS in the AS_PATH, 10.77.2.0/24 with r4's AS,
and 10.77.9.0/24 without any of them.
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    for routern in range(1, 5):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r4"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _bgp_check_paths(router, paths):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))
    expected = {
        "routes": {
            prefix: [{"valid": True, "path": path}] for prefix, path in paths.items()
        }
    }
    return topotest.json_cmp(output, expected)


def _bgp_check_update_groups(router, nbr1, nbr2):
    groups = []
    for nbr in [nbr1, nbr2]:
        output = json.loads(router.vtysh_cmd("show bgp neighbor {} json".format(nbr)))
        afi = output.get(nbr, {}).get("addressFamilyInfo", {}).get("ipv4Unicast", {})
        if "updateGroupId" not in afi:
            return "{} is not in any update-group".format(nbr)
        groups.append(afi["updateGroupId"])

    if groups[0] == groups[1]:
        return "{} and {} are in the same update-group {}".format(nbr1, nbr2, groups[0])

    return None


def _bgp_check(r1, r3, r4, r3_paths, r4_paths):
    step("Check if r3 and r4 are in different update-groups")
    test_func = functools.partial(
        _bgp_check_update_groups, r1, "192.168.13.3", "192.168.14.4"
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, result

    step("Check if r3 receives the AS_PATH modified for AS 64601")
    test_func = functools.partial(_bgp_check_paths, r3, r3_paths)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "r3 received unexpected AS_PATHs"

    step("Check if r4 receives the AS_PATH modified for AS 64602")
    test_func = functools.partial(_bgp_check_paths, r4, r4_paths)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, "r4 received unexpected AS_PATHs"


def test_bgp_updgrp_as_override():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]
    r4 = tgen.gears["r4"]

    _bgp_check(
        r1,
        r3,
        r4,
        {
            "10.77.1.0/24": "65000 64700 65000",
            "10.77.2.0/24": "65000 64700 64602",
            "10.77.9.0/24": "65000 64700",
        },
        {
            "10.77.1.0/24": "65000 64700 64601",
            "10.77.2.0/24": "65000 64700 65000",
            "10.77.9.0/24": "65000 64700",
        },
    )


def test_bgp_updgrp_remove_private_as():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]
    r4 = tgen.gears["r4"]

    r1.vtysh_cmd(
        """
    configure terminal
     router bgp 65000
      address-family ipv4 unicast
       no neighbor 192.168.13.3 as-override
       no neighbor 192.168.14.4 as-override
       neighbor 192.168.13.3 remove-private-AS all
       neighbor 192.168.14.4 remove-private-AS all
    """
    )

    _bgp_check(
        r1,
        r3,
        r4,
        {
            "10.77.1.0/24": "65000 64601",
            "10.77.2.0/24": "65000",
            "10.77.9.0/24": "65000",
        },
        {
            "10.77.1.0/24": "65000",
            "10.77.2.0/24": "65000 64602",
            "10.77.9.0/24": "65000",
        },
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
