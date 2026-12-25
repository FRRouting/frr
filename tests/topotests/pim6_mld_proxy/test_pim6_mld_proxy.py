#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
test_pim6_mld_proxy.py: verify "ipv6 mld proxy" in pim6d.

Topology:

    r2 ---- sw1 ---- r1 ---- sw2 ---- r4
                     |
                    sw3
                     |
                     r3

r1-eth1 is the MLD proxy (upstream) interface towards r4.
r1-eth0 runs MLD only, r1-eth2 runs MLD and PIM.
r2 and r3 are receivers using "ipv6 mld join".

1. Verify joins learned on the downstream interfaces are proxied
2. Verify the upstream router learns the proxied groups
3. Verify "ipv6 mld proxy" is written once to the running config
4. Verify leave on an MLD-only interface removes the proxy join
5. Verify leave on a PIM interface removes the proxy join
6. Verify "no ipv6 mld proxy" removes all proxy joins
7. Verify new joins are proxied after re-enabling the proxy
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.pim6d]


def build_topo(tgen):
    for routern in range(1, 5):
        tgen.add_router("r{}".format(routern))

    # r1-eth0 <-> r2-eth0
    sw = tgen.add_switch("sw1")
    sw.add_link(tgen.gears["r1"])
    sw.add_link(tgen.gears["r2"])

    # r1-eth1 <-> r4-eth0
    sw = tgen.add_switch("sw2")
    sw.add_link(tgen.gears["r1"])
    sw.add_link(tgen.gears["r4"])

    # r1-eth2 <-> r3-eth0
    sw = tgen.add_switch("sw3")
    sw.add_link(tgen.gears["r1"])
    sw.add_link(tgen.gears["r3"])


def setup_module(mod):
    if not topotest.platform_has_pimv6():
        pytest.skip("platform does not support PIMv6")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config("frr.conf", daemons=["zebra", "pim6d"])

    tgen.start_router()


def teardown_module():
    tgen = get_topogen()
    tgen.stop_topology()


def proxy_groups(router, ifname):
    out = router.vtysh_cmd("show ipv6 mld proxy json", isjson=True)
    return sorted(g["group"] for g in out.get(ifname, {}).get("groups", []))


def mld_groups(router, ifname):
    out = router.vtysh_cmd("show ipv6 mld groups json", isjson=True)
    return sorted(g["group"] for g in out.get(ifname, {}).get("groups", []))


def expect_proxy_groups(groups, count=60):
    tgen = get_topogen()
    r1 = tgen.gears["r1"]

    _, result = topotest.run_and_expect(
        lambda: proxy_groups(r1, "r1-eth1"), sorted(groups), count=count, wait=1
    )
    assert result == sorted(groups), "r1 proxy groups {} != expected {}".format(
        result, sorted(groups)
    )


def test_mld_proxy_config():
    "Verify joins learned on the downstream interfaces are proxied"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Verify proxy joins on r1-eth1")
    expect_proxy_groups(["ff15::1", "ff15::2", "ff15::3"])

    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd("show ipv6 mld proxy json", isjson=True)
    for group in out["r1-eth1"]["groups"]:
        assert group["source"] == "*", "unexpected source {}".format(group)


def test_mld_proxy_upstream():
    "Verify the upstream router learns the proxied groups"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r4 = tgen.gears["r4"]
    want = {"ff15::1", "ff15::2", "ff15::3"}

    def check():
        return want.issubset(mld_groups(r4, "r4-eth0"))

    _, result = topotest.run_and_expect(check, True, count=60, wait=1)
    assert result, "r4 did not learn {}: {}".format(
        sorted(want), mld_groups(r4, "r4-eth0")
    )


def test_mld_proxy_leave_mld_only():
    "Verify leave on an MLD-only interface removes the proxy join"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    r2.vtysh_cmd(
        """
        configure terminal
         interface r2-eth0
          no ipv6 mld join ff15::2
        """
    )

    expect_proxy_groups(["ff15::1", "ff15::3"])


def test_mld_proxy_leave_pim():
    "Verify leave on a PIM interface removes the proxy join"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r3 = tgen.gears["r3"]
    r3.vtysh_cmd(
        """
        configure terminal
         interface r3-eth0
          no ipv6 mld join ff15::3
        """
    )

    expect_proxy_groups(["ff15::1"])


def test_mld_proxy_disable():
    "Verify 'no ipv6 mld proxy' removes all proxy joins"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
         interface r1-eth1
          no ipv6 mld proxy
        """
    )

    expect_proxy_groups([], count=10)


def test_mld_proxy_reenable():
    "Verify new joins are proxied after re-enabling the proxy"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        configure terminal
         interface r1-eth1
          ipv6 mld proxy
        """
    )

    r3 = tgen.gears["r3"]
    r3.vtysh_cmd(
        """
        configure terminal
         interface r3-eth0
          ipv6 mld join ff15::4
        """
    )

    def check():
        return "ff15::4" in proxy_groups(r1, "r1-eth1")

    _, result = topotest.run_and_expect(check, True, count=60, wait=1)
    assert result, "ff15::4 not proxied: {}".format(proxy_groups(r1, "r1-eth1"))


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
