#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright (c) 2026 by
# Khozema Miyaji <khozema.miyaji1@hpe.com>
#

"""
Test that 'neighbor PG default-originate' without a route-map also removes
the default-originate route-map from the members of peer-group PG.

Topology:
    r1 (AS 65001) --- EBGP --- r2 (AS 65002)

r2 (192.168.1.2) is a member of peer-group PG on r1. PG starts with
'default-originate route-map DEFAULT_RMAP', which sets metric 123 on the
default route. After 'neighbor PG default-originate', the member must not
use DEFAULT_RMAP anymore, so r2 gets the default route with metric 0.
"""

import os
import sys
import json
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.topogen import Topogen, get_topogen  # noqa: E402
from lib.common_config import step  # noqa: E402

pytestmark = [pytest.mark.bgpd]

R2_IPV4 = "192.168.1.2"


def build_topo(tgen):
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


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


def _member_default_originate(router, rmap):
    output = json.loads(router.vtysh_cmd("show bgp neighbors {} json".format(R2_IPV4)))
    expected = {
        R2_IPV4: {
            "bgpState": "Established",
            "addressFamilyInfo": {
                "ipv4Unicast": {"defaultRouteMap": rmap, "defaultSent": True}
            },
        }
    }
    return topotest.json_cmp(output, expected)


def _default_route_metric(router, metric):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast 0.0.0.0/0 json"))
    expected = {"paths": [{"metric": metric}]}
    return topotest.json_cmp(output, expected)


def test_bgp_default_originate_peer_group_rmap_removed():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    step("Check that the member uses the route-map of the peer-group")
    test_func = functools.partial(_member_default_originate, r1, "DEFAULT_RMAP")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1: member does not use DEFAULT_RMAP"

    step("Check that r2 gets the default route with metric 123")
    test_func = functools.partial(_default_route_metric, r2, 123)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2: no default route with metric 123"

    step("Configure default-originate without a route-map on the peer-group")
    r1.vtysh_cmd(
        """
    configure terminal
        router bgp 65001
            address-family ipv4 unicast
                neighbor PG default-originate
    """
    )

    step("Check that the member has no default-originate route-map anymore")
    test_func = functools.partial(_member_default_originate, r1, None)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r1: member still uses DEFAULT_RMAP"

    step("Check that r2 gets the default route without the route-map metric")
    test_func = functools.partial(_default_route_metric, r2, 0)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "r2: default route still has metric 123"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
