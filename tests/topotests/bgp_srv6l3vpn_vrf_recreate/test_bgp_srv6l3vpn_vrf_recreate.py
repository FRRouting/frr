#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Check the SRv6 L3VPN SIDs when the VRF interface is deleted and created again
while its BGP instance stays configured:

- the SID of the deleted VRF is released in zebra, and forgotten by BGP
- the VRF gets a SID allocated by zebra again when it comes back
- a VRF created afterwards does not get the SID of another VRF

vrf10 uses a per-VRF SID (End.DT46), vrf20 a per address-family one (End.DT4).
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import required_linux_kernel_version
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def add_vrf(router, vrf_id):
    router.run(f"ip link add vrf{vrf_id} type vrf table {vrf_id}")
    router.run(f"ip link set vrf{vrf_id} up")
    router.run(f"ip link add dum{vrf_id} type dummy")
    router.run(f"ip link set dum{vrf_id} master vrf{vrf_id}")
    router.run(f"ip link set dum{vrf_id} up")
    router.run(f"ip address add 198.51.{vrf_id}.1/24 dev dum{vrf_id}")


def del_vrf(router, vrf_id):
    router.run(f"ip link del dum{vrf_id}")
    router.run(f"ip link del vrf{vrf_id}")


def setup_module(mod):
    result = required_linux_kernel_version("5.14")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = Topogen({"s1": ("r1",)}, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.run("modprobe vrf")
    r1.run("sysctl -w net.vrf.strict_mode=1")
    r1.run("ip link add sr0 type dummy")
    r1.run("ip link set sr0 up")
    add_vrf(r1, 10)
    add_vrf(r1, 20)
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()


def teardown_module():
    get_topogen().stop_topology()


def zebra_sids(router):
    output = json.loads(router.vtysh_cmd("show segment-routing srv6 sid json"))
    return sorted(
        (str(entry["context"].get("vrfName")), sid) for sid, entry in output.items()
    )


def kernel_sids(router):
    sids = []
    for line in router.run("ip -6 route show proto bgp").splitlines():
        words = line.split()
        if "seg6local" in words:
            sids.append((words[words.index("dev") + 1], words[0].split("/")[0]))
    return sorted(sids)


def vpn_rds(router):
    output = json.loads(router.vtysh_cmd("show bgp ipv4 vpn json"))
    rds = output.get("routes", {}).get("routeDistinguishers", {})
    # an RD without paths left is still listed
    return sorted(rd for rd, prefixes in rds.items() if prefixes)


def check_sids(router, vrfs):
    zebra, kernel = zebra_sids(router), kernel_sids(router)
    if [vrf for vrf, _ in zebra] != vrfs:
        return f"zebra SIDs: {zebra}, expected VRFs: {vrfs}"
    if zebra != kernel:
        return f"zebra SIDs: {zebra}, kernel SIDs: {kernel}"
    rds = [f"1:{vrf[3:]}" for vrf in vrfs]
    if vpn_rds(router) != rds:
        return f"exported RDs: {vpn_rds(router)}, expected: {rds}"
    return None


def expect_sids(vrfs, message):
    r1 = get_topogen().gears["r1"]
    test_func = functools.partial(check_sids, r1, vrfs)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assert result is None, f"{message}: {result}"


def test_initial_sids():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expect_sids(["vrf10", "vrf20"], "SIDs not allocated")


def test_vrf_deleted():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for vrf_id in (10, 20):
        del_vrf(tgen.gears["r1"], vrf_id)
    expect_sids([], "SIDs of the deleted VRFs not released")


def test_vrf_recreated():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for vrf_id in (10, 20):
        add_vrf(tgen.gears["r1"], vrf_id)
    expect_sids(["vrf10", "vrf20"], "SIDs not allocated again")


def test_new_vrf_gets_its_own_sid():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    add_vrf(r1, 30)
    r1.vtysh_cmd(
        """
configure terminal
router bgp 65001 vrf vrf30
 bgp router-id 192.0.2.1
 sid vpn per-vrf export auto
 address-family ipv4 unicast
  redistribute connected
  rd vpn export 1:30
  rt vpn both 65001:30
  export vpn
  import vpn
"""
    )
    expect_sids(["vrf10", "vrf20", "vrf30"], "SID shared between VRFs")


def test_vrf_flapping():
    """delete and create the VRF without waiting for BGP and zebra to settle"""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    for _ in range(10):
        del_vrf(r1, 10)
        add_vrf(r1, 10)
    expect_sids(["vrf10", "vrf20", "vrf30"], "SIDs leaked or shared")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
