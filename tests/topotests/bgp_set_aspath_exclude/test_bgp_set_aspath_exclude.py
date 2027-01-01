#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bgp_set_aspath_exclude.py
#
# Copyright 2023 by 6WIND S.A.
#

"""
Test if `set as-path exclude` is working correctly for route-maps.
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
from lib.topogen import Topogen, TopoRouter, get_topogen


pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    for routern in range(1, 5):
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

    for _, (rname, router) in enumerate(router_list.items(), 1):
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


expected_1 = {
    "routes": {
        "172.16.255.30/32": [{"path": ""}],
        "172.16.255.31/32": [{"path": "65002"}],
        "172.16.255.32/32": [{"path": "65003"}],
    }
}

expected_2 = {
    "routes": {
        "172.16.255.30/32": [{"path": ""}],
        "172.16.255.31/32": [{"path": "65002"}],
        "172.16.255.32/32": [{"path": ""}],
    }
}

expected_3 = {
    "routes": {
        "172.16.255.30/32": [{"path": ""}],
        "172.16.255.31/32": [{"path": "65002"}],
        "172.16.255.32/32": [{"path": "65002 65003"}],
    }
}

expected_4 = {
    "routes": {
        "172.16.255.30/32": [{"path": ""}],
        "172.16.255.31/32": [{"path": "65002"}],
        "172.16.255.32/32": [{"path": "65002"}],
    }
}


def bgp_converge(router, expected):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))

    return topotest.json_cmp(output, expected)


def bgp_route_present(router, prefix):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 unicast json"))

    return None if prefix in output.get("routes", {}) else "missing"


def test_bgp_set_aspath_exclude():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_1)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed overriding incoming AS-PATH with route-map"


def test_bgp_set_aspath_exclude_access_list():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rname = "r1"
    r1 = tgen.gears[rname]
    # tgen.mininet_cli()

    r1.vtysh_cmd(
        """
conf
 bgp as-path access-list FIRST permit ^65 
 route-map r2 permit 6 
  set as-path exclude as-path-access-list FIRST
    """
    )
    # tgen.mininet_cli()
    r1.vtysh_cmd(
        """
clear bgp *
    """
    )

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_2)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed change of exclude rule in route map"
    r1.vtysh_cmd(
        """
conf
 route-map r2 permit 6
  set as-path exclude as-path-access-list SECOND
    """
    )

    # tgen.mininet_cli()
    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_1)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed reverting exclude rule in route map"


def test_no_bgp_set_aspath_exclude_access_list():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rname = "r1"
    r1 = tgen.gears[rname]

    r1.vtysh_cmd(
        """
conf
 no bgp as-path access-list SECOND permit 2$
    """
    )

    r1.vtysh_cmd(
        """
clear bgp *
    """
    )

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_3)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed to removing current accesslist"

    # tgen.mininet_cli()
    r1.vtysh_cmd(
        """
conf
 bgp as-path access-list SECOND permit 3$
    """
    )
    r1.vtysh_cmd(
        """
clear bgp *
    """
    )

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_4)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed to renegotiate with peers 2"

    r1.vtysh_cmd(
        """
conf
 route-map r2 permit 6
  set as-path exclude 65555
    """
    )

    r1.vtysh_cmd(
        """
clear bgp *
    """
    )

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_3)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed to renegotiate with peers 2"

    r1.vtysh_cmd(
        """
conf
 route-map r2 permit 6
  set as-path exclude as-path-access-list NON-EXISTING
    """
    )

    r1.vtysh_cmd(
        """
clear bgp *
    """
    )

    test_func = functools.partial(bgp_converge, tgen.gears["r1"], expected_3)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed to renegotiate with peers 2"


def bgp_path_is(router, prefix, path):
    # Do not wait for routes of a bgpd that crashed
    error = router.check_router_running()
    assert not error, error

    return bgp_converge(router, {"routes": {prefix: [{"path": path}]}})


def test_bgp_set_aspath_prepend_exclude_missing_access_list():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # The prepend has to run first: it gives the route a new AS path, which the
    # exclude must not free when it has nothing to exclude.
    r1.vtysh_cmd(
        """
conf
 route-map r2 permit 6
  no set as-path exclude
  set as-path prepend 64777
  set as-path exclude as-path-access-list NON-EXISTING
    """
    )
    r1.vtysh_cmd(
        """
clear bgp * soft in
    """
    )

    test_func = functools.partial(
        bgp_path_is, r1, "172.16.255.32/32", "64777 65002 65003"
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "Failed to keep the prepended AS path: {}".format(result)

    r1.vtysh_cmd(
        """
conf
 route-map r2 permit 6
  no set as-path prepend
    """
    )


def test_no_bgp_aspath_exclude_full_access_list_delete():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    rname = "r1"
    r1 = tgen.gears[rname]

    # Reference a dedicated ACL from the route-map, then delete the entire
    # ACL. The full-delete path must orphan the route-map reference instead
    # of leaving a dangling exclude_aspath_acl pointer behind.
    r1.vtysh_cmd(
        """
conf
 bgp as-path access-list FULL permit 2$
 route-map r2 permit 6
  set as-path exclude as-path-access-list FULL
    """
    )
    r1.vtysh_cmd(
        """
conf
 no bgp as-path access-list FULL
    """
    )

    # Trigger route-map evaluation. Without the fix, bgpd dereferences the
    # freed ACL and crashes.
    r1.vtysh_cmd(
        """
clear bgp *
    """
    )

    # The orphaned rule must not crash bgpd and the route must stay present.
    test_func = functools.partial(
        bgp_route_present, tgen.gears["r1"], "172.16.255.32/32"
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)

    assert result is None, "bgpd crashed or dropped the route after full ACL delete"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
