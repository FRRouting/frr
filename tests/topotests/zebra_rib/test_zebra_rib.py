#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_zebra_rib.py
#
# Copyright (c) 2019 by
# Cumulus Networks, Inc
# Donald Sharp
#

"""
test_zebra_rib.py: Test some basic zebra <-> kernel interactions
"""

import os
import re
import sys
from functools import partial
import pytest
import json
import platform

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.common_config import (
    create_interface_in_kernel,
    delete_interface_in_kernel,
    shutdown_bringup_interface_in_kernel,
    step,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from time import sleep


pytestmark = [pytest.mark.sharpd, pytest.mark.staticd]
krel = platform.release()


def config_macvlan(tgen, r_str, device, macvlan):
    "Creates specified macvlan interace on physical device"

    if topotest.version_cmp(krel, "5.1") < 0:
        return

    router = tgen.gears[r_str]
    router.run(
        "ip link add {} link {} type macvlan mode bridge".format(macvlan, device)
    )
    shutdown_bringup_interface_in_kernel(router.tgen, router.name, macvlan, True)


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    # 8 links to 8 switches on r1
    topodef = {"s{}".format(x): ("r1",) for x in range(1, 9)}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    router_list = tgen.routers()
    for rname, router in router_list.items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_SHARP, os.path.join(CWD, "{}/sharpd.conf".format(rname))
        )
        router.load_config(TopoRouter.RD_STATIC, "/dev/null")

    # Macvlan interface for protodown func test */
    config_macvlan(tgen, "r1", "r1-eth0", "r1-eth0-macvlan")
    # Initialize all routers.
    tgen.start_router()


def teardown_module():
    "Teardown the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def check_routes_installed(expected, table=None):
    tgen = get_topogen()
    r1 = tgen.gears["r1"]

    cmd = "ip route show"
    if table:
        cmd += " table {}".format(table)
    actual = r1.run(cmd)
    actual = ("\n".join(actual.splitlines()) + "\n").rstrip()
    actual = re.sub(r" nhid [0-9][0-9]", "", actual)
    actual = re.sub(r" proto sharp", " proto XXXX", actual)
    actual = re.sub(r" proto static", " proto XXXX", actual)
    actual = re.sub(r" proto 194", " proto XXXX", actual)
    actual = re.sub(r" proto 196", " proto XXXX", actual)
    actual = re.sub(r" proto kernel", " proto XXXX", actual)
    actual = re.sub(r" proto 2", " proto XXXX", actual)
    # Some platforms have double spaces?  Why??????
    actual = re.sub(r"  proto XXXX  ", " proto XXXX ", actual)
    actual = re.sub(r"  metric", " metric", actual)
    actual = re.sub(r" link  ", " link ", actual)
    actual = actual.splitlines()
    actual = [
        line.rstrip()
        for line in actual
        if not line.startswith("broadcast") and not line.startswith("local")
    ]

    expected = ("\n".join(expected.splitlines()) + "\n").rstrip()
    expected = expected.splitlines()
    expected = [line.rstrip() for line in expected]

    return topotest.get_textdiff(
        actual,
        expected,
        title1="Actual ip route show",
        title2="Expected ip route show",
    )


def test_zebra_kernel_route_vrf():
    "Test kernel routes should be removed after interface changes vrf"
    logger.info("Test kernel routes should be removed after interface changes vrf")
    vrf = "RED"
    table_id = 1
    tgen = get_topogen()
    r1 = tgen.gears["r1"]

    step("Add kernel routes, the interface is initially in default vrf")
    r1.run("ip route add 3.5.1.0/24 via 192.168.210.1 dev r1-eth0")
    json_file = "{}/r1/v4_route_1_vrf_before.json".format(CWD)
    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route 3.5.1.0/24 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=5, wait=1)
    assert result is None, '"r1" JSON output mismatches'

    step("Add routes in table 1")
    r1.run("ip route add blackhole default table {}".format(table_id))

    r1.vtysh_cmd(
        """
configure terminal
 ip route 10.0.0.0/24 blackhole table {}
 ip route 10.1.0.0/24 192.168.211.254 nexthop-vrf default table {}
""".format(
            table_id, table_id
        )
    )

    json_file = "{}/r1/v4_route_table_1_no_vrf.json".format(CWD)
    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route table 1 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, '"r1" JSON output mismatches'

    ipfile = "{}/r1/v4_route_table_1_no_vrf.txt".format(CWD)
    expected = open(ipfile).read().rstrip()
    expected = ("\n".join(expected.splitlines()) + "\n").rstrip()

    test_func = partial(check_routes_installed, expected, table=1)
    ok, result = topotest.run_and_expect(test_func, "", count=60, wait=0.5)
    assert ok, result

    step("Add VRF {} and assign it r1-eth0 interface".format(vrf))
    r1.run("ip link add {} type vrf table {}".format(vrf, table_id))
    shutdown_bringup_interface_in_kernel(r1.tgen, r1.name, vrf, True)
    r1.run("ip link set dev r1-eth0 master {}".format(vrf))

    step("Add static routes to VRF {}".format(vrf))
    r1.vtysh_cmd(
        """
configure terminal
 vrf {}
  ip route 10.2.0.0/24 192.168.210.254
  ip route 10.3.0.0/24 192.168.212.254 nexthop-vrf default
""".format(
            vrf
        )
    )

    json_file = "{}/r1/v4_route_table_1_vrf_red.json".format(CWD)
    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route table 1 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, '"r1" JSON output mismatches'

    ipfile = "{}/r1/v4_route_table_1_vrf_red.txt".format(CWD)
    expected = open(ipfile).read().rstrip()
    expected = ("\n".join(expected.splitlines()) + "\n").rstrip()

    test_func = partial(check_routes_installed, expected, table=1)
    ok, result = topotest.run_and_expect(test_func, "", count=60, wait=0.5)
    assert ok, result

    step("check 3.5.1.0/24 absence on VRF default")
    expected = "{}"
    test_func = partial(
        topotest.router_output_cmp, r1, "show ip route 3.5.1.0/24 json", expected
    )
    result, diff = topotest.run_and_expect(test_func, "", count=5, wait=1)
    assertmsg = "{} should not have the kernel route.\n{}".format('"r1"', diff)
    assert result, assertmsg

    step("Remove VRF {}".format(vrf))
    r1.run("ip link set dev r1-eth0 nomaster")
    r1.run("ip link del dev {}".format(vrf))

    json_file = "{}/r1/v4_route_table_1_no_vrf.json".format(CWD)
    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route table 1 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=0.5)
    assert result is None, '"r1" JSON output mismatches'

    ipfile = "{}/r1/v4_route_table_1_no_vrf.txt".format(CWD)
    expected = open(ipfile).read().rstrip()
    expected = ("\n".join(expected.splitlines()) + "\n").rstrip()

    test_func = partial(check_routes_installed, expected, table=1)
    ok, result = topotest.run_and_expect(test_func, "", count=60, wait=0.5)
    assert ok, result


def test_zebra_stale_nhg_not_reinstalled_after_vrf_change():
    "Test stale old-VRF NHGs are not reinstalled after a VRF change."
    logger.info("Test stale old-VRF NHGs are not reinstalled")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("skipped because of router(s) failure")

    r1 = tgen.gears["r1"]
    vrf = "nhg-vrf"
    interface = "nhg-test0"
    connected_prefix = "192.0.2.0/24"
    gateway = "192.0.2.2"
    static_prefix = "203.0.113.0/24"
    route_command = "ip route {} {} {}".format(static_prefix, gateway, interface)
    nhg_id = 0

    try:
        r1.run("ip link add {} type vrf table 1001".format(vrf))
        r1.run("ip link set dev {} up".format(vrf))
        r1.run("ip link add {} type dummy".format(interface))
        r1.run("ip link set dev {} master {}".format(interface, vrf))
        r1.run("ip address add 192.0.2.1/24 dev {}".format(interface))
        r1.run("ip link set dev {} up".format(interface))

        r1.vtysh_cmd(
            """
configure terminal
 vrf {}
  {}
""".format(
                vrf, route_command
            )
        )

        def static_route_installed():
            output = json.loads(
                r1.vtysh_cmd("show ip route vrf {} {} json".format(vrf, static_prefix))
            )
            routes = output.get(static_prefix, [])
            if not routes:
                return False

            nonlocal nhg_id
            nhg_id = routes[0]["nexthopGroupId"]
            return (
                routes[0].get("protocol") == "static"
                and routes[0].get("installed", False)
                and nhg_id != 0
            )

        _, result = topotest.run_and_expect(
            static_route_installed, True, count=20, wait=0.5
        )
        assert result is True, "{} is not installed in {}".format(static_prefix, vrf)

        r1.vtysh_cmd(
            """
configure terminal
 vrf {}
  no {}
""".format(
                vrf, route_command
            )
        )

        r1.run("ip link set dev {} nomaster".format(interface))

        def stale_nhe_state():
            output = json.loads(
                r1.vtysh_cmd("show nexthop-group rib {} json".format(nhg_id))
            )
            nhe = output.get(str(nhg_id))
            return {
                "valid": bool(nhe and nhe.get("valid", False)),
                "installed": bool(nhe and nhe.get("installed", False)),
            }

        expected = {
            "valid": False,
            "installed": False,
        }
        _, result = topotest.run_and_expect(
            stale_nhe_state, expected, count=20, wait=0.5
        )
        assert result == expected, (
            "Stale NHE {} was reinstalled after interface {} moved out of {}: {}"
        ).format(nhg_id, interface, vrf, result)

    finally:
        r1.vtysh_cmd(
            """
configure terminal
 vrf {}
  no {}
""".format(
                vrf, route_command
            )
        )
        r1.run("ip link del dev {}".format(interface))
        r1.run("ip link del dev {}".format(vrf))


def test_zebra_kernel_admin_distance():
    "Test some basic kernel routes added that should be accepted"
    logger.info("Test some basic kernel routes that should be accepted")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("skipped because of router(s) failure")

    r1 = tgen.gears["r1"]

    # Route with 255/8192 metric

    distance = 255
    metric = 8192

    def makekmetric(dist, metric):
        return (dist << 24) + metric

    r1.run(
        "ip route add 4.5.1.0/24 via 192.168.210.2 dev r1-eth0 metric "
        + str(makekmetric(255, 8192))
    )
    # Route with 1/1 metric
    r1.run(
        "ip route add 4.5.2.0/24 via 192.168.211.2 dev r1-eth1 metric "
        + str(makekmetric(1, 1))
    )
    # Route with 10/1 metric
    r1.run(
        "ip route add 4.5.3.0/24 via 192.168.212.2 dev r1-eth2 metric "
        + str(makekmetric(10, 1))
    )
    # Same route with a 160/1 metric
    r1.run(
        "ip route add 4.5.3.0/24 via 192.168.213.2 dev r1-eth3 metric "
        + str(makekmetric(160, 1))
    )

    # Currently I believe we have a bug here with the same route and different
    # metric.  That needs to be properly resolved.  Making a note for
    # coming back around later and fixing this.
    # tgen.mininet_cli()
    for i in range(1, 3):
        json_file = "{}/r1/v4_route_{}.json".format(CWD, i)
        expected = json.loads(open(json_file).read())

        test_func = partial(
            topotest.router_json_cmp,
            r1,
            "show ip route 4.5.{}.0 json".format(i),
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=20, wait=0.5)
        assertmsg = '"r1" JSON output mismatches'
        assert result is None, assertmsg
    # tgen.mininet_cli()


def test_zebra_kernel_override():
    "Test that a FRR route with a lower admin distance takes over"
    logger.info("Test kernel override with a better admin distance")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("skipped because of previous test failure")

    r1 = tgen.gears["r1"]
    r1.vtysh_cmd(
        """
        conf
        ip route 4.5.1.0/24 192.168.216.3
        """
    )
    json_file = "{}/r1/v4_route_1_static_override.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route 4.5.1.0 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=0.5)
    assert result is None, '"r1" JSON output mismatches'

    logger.info(
        "Test that the removal of the static route allows the kernel to take back over"
    )
    r1.vtysh_cmd(
        """
        conf
        no ip route 4.5.1.0/24 192.168.216.3
        """
    )
    json_file = "{}/r1/v4_route_1.json".format(CWD)
    expected = json.loads(open(json_file).read())

    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route 4.5.1.0 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=0.5)
    assert result is None, '"r1" JSON output mismatches'


def test_route_map_usage():
    "Test that FRR only reruns over routes associated with the routemap"
    logger.info("Test that FRR runs on selected re's on route-map changes")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous test failure")

    thisDir = os.path.dirname(os.path.realpath(__file__))

    r1 = tgen.gears["r1"]
    # set the delay timer to 1 to improve test coverage (HA)
    r1.vtysh_cmd(
        """
        conf
        zebra route-map delay-timer 1
        """
    )
    r1.vtysh_cmd(
        """
        conf
        route-map static permit 10
          set src 192.168.215.1
        """
    )
    r1.vtysh_cmd(
        """
        conf
        access-list 5 seq 5 permit 10.0.0.44/32
        """
    )
    r1.vtysh_cmd(
        """
        conf
        access-list 10 seq 5 permit 10.0.1.0/24
        """
    )
    r1.vtysh_cmd(
        """
        conf
        route-map sharp permit 10
          match ip address 10
          set src 192.168.214.1
        """
    )
    r1.vtysh_cmd(
        """
        conf
        route-map sharp permit 20
          set src 192.168.213.1
        """
    )
    r1.vtysh_cmd(
        """
        conf
        ip protocol static route-map static
        """
    )
    r1.vtysh_cmd(
        """
        conf
        ip protocol sharp route-map sharp
        """
    )
    sleep(4)
    r1.vtysh_cmd(
        """
        conf
        ip route 10.100.100.100/32 192.168.216.3
        """
    )
    r1.vtysh_cmd(
        """
        conf
        ip route 10.100.100.101/32 10.0.0.44
        """
    )
    r1.vtysh_cmd(
        """
        sharp install route 10.0.0.0 nexthop 192.168.216.3 500
        """
    )

    def check_initial_routes_installed(router):
        output = json.loads(router.vtysh_cmd("show ip route summ json"))
        expected = {
            "routes": [{"type": "static", "rib": 2}, {"type": "sharp", "rib": 500}]
        }
        return topotest.json_cmp(output, expected)

    test_func = partial(check_initial_routes_installed, r1)
    _, result = topotest.run_and_expect(test_func, None, count=40, wait=1)

    static_rmapfile = "%s/r1/static_rmap.ref" % (thisDir)
    expected = open(static_rmapfile).read().rstrip()
    expected = ("\n".join(expected.splitlines()) + "\n").rstrip()
    logger.info(
        "Does the show route-map static command run the correct number of times"
    )

    def check_static_map_correct_runs():
        actual = r1.vtysh_cmd("show route-map static")
        actual = re.sub(r"\([0-9].* milli", "(X milli", actual)
        actual = ("\n".join(actual.splitlines()) + "\n").rstrip()
        return topotest.get_textdiff(
            actual,
            expected,
            title1="Actual Route-map output",
            title2="Expected Route-map output",
        )

    ok, result = topotest.run_and_expect(
        check_static_map_correct_runs, "", count=10, wait=1
    )
    assert ok, result

    sharp_rmapfile = "%s/r1/sharp_rmap.ref" % (thisDir)
    expected = open(sharp_rmapfile).read().rstrip()
    expected = ("\n".join(expected.splitlines()) + "\n").rstrip()
    logger.info("Does the show route-map sharp command run the correct number of times")

    def check_sharp_map_correct_runs():
        actual = r1.vtysh_cmd("show route-map sharp")
        actual = re.sub(r"\([0-9].* milli", "(X milli", actual)
        actual = ("\n".join(actual.splitlines()) + "\n").rstrip()
        return topotest.get_textdiff(
            actual,
            expected,
            title1="Actual Route-map output",
            title2="Expected Route-map output",
        )

    ok, result = topotest.run_and_expect(
        check_sharp_map_correct_runs, "", count=10, wait=1
    )
    assert ok, result

    logger.info(
        "Add a extension to the static route-map to see the static route go away"
        " and test that the routes installed are correct"
    )

    r1.vtysh_cmd(
        """
        conf
        route-map sharp deny 5
          match ip address 5
        """
    )
    # we are only checking the kernel here as that this will give us the implied
    # testing of both the route-map and staticd withdrawing the route
    # let's spot check that the routes were installed correctly
    # in the kernel
    sharp_ipfile = "%s/r1/iproute.ref" % (thisDir)
    expected = open(sharp_ipfile).read().rstrip()
    expected = ("\n".join(expected.splitlines()) + "\n").rstrip()

    test_func = partial(check_routes_installed, expected)
    ok, result = topotest.run_and_expect(test_func, "", count=60, wait=0.5)
    assert ok, result


def test_allow_external_route_update_kernel_delete_behavior():
    "Validate kernel delete handling with allow-external-route-update toggled"
    logger.info("Testing allow-external-route-update kernel delete behavior")
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous test failure")

    r1 = tgen.gears["r1"]
    prefix = "203.0.113.0/24"
    nexthop = "192.168.210.2"

    def check_route_in_zebra(expected_present, expected_installed):
        output = r1.vtysh_cmd("show ip route {} json".format(prefix), isjson=True)
        present = bool(output and output.get(prefix))
        if present != expected_present:
            return "zebra route presence mismatch for {} (expected_present={})".format(
                prefix, expected_present
            )

        if not present:
            return None

        route = output[prefix][0]
        installed = bool(route.get("installed", False))
        fib_installed_num = int(route.get("internalNextHopFibInstalledNum", 0))
        if installed != expected_installed:
            return (
                "zebra installed mismatch for {} "
                "(expected_installed={}, installed={}, fib_installed_num={})"
            ).format(prefix, expected_installed, installed, fib_installed_num)

        if expected_installed and fib_installed_num <= 0:
            return (
                "zebra fib install count mismatch for {} " "(expected > 0, got {})"
            ).format(prefix, fib_installed_num)

        if not expected_installed and fib_installed_num != 0:
            return (
                "zebra fib install count mismatch for {} " "(expected 0, got {})"
            ).format(prefix, fib_installed_num)

        return None

    def check_route_in_kernel(expected_present):
        output = r1.run("ip route show {}".format(prefix)).strip()
        present = bool(output)
        if present == expected_present:
            return None
        return "kernel route presence mismatch for {} (expected_present={})".format(
            prefix, expected_present
        )

    def check_allow_external_route_update_in_show_run(expected_present):
        output = r1.vtysh_cmd("show running")
        present = "allow-external-route-update" in output
        if present == expected_present:
            return None
        return (
            "show running allow-external-route-update mismatch "
            "(expected_present={})".format(expected_present)
        )

    # Make sure the test starts from a clean state.
    r1.vtysh_cmd(
        """
        conf
        no ip route {} {}
        """.format(
            prefix, nexthop
        )
    )

    #
    # a) enable allow-external-route-update:
    #    kernel delete should be accepted and FRR route should stay deleted.
    #
    step("Enable allow-external-route-update and install static route")
    r1.vtysh_cmd(
        """
        conf
        allow-external-route-update
        """
    )

    test_func = partial(check_allow_external_route_update_in_show_run, True)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    r1.vtysh_cmd(
        """
        conf
        ip route {} {}
        """.format(
            prefix, nexthop
        )
    )

    test_func = partial(check_route_in_zebra, True, True)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    test_func = partial(check_route_in_kernel, True)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    step("Delete route from kernel and verify FRR keeps it deleted")
    r1.run("ip route del {}".format(prefix))

    test_func = partial(check_route_in_zebra, True, False)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    test_func = partial(check_route_in_kernel, False)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    #
    # b) disable allow-external-route-update:
    #    external delete should not be accepted and zebra should restore route.
    #
    step("Disable allow-external-route-update")
    r1.vtysh_cmd(
        """
        conf
        no allow-external-route-update
        """
    )

    test_func = partial(check_allow_external_route_update_in_show_run, False)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    r1.vtysh_cmd(
        """
        conf
        no ip route {} {}
        """.format(
            prefix, nexthop
        )
    )
    r1.vtysh_cmd(
        """
        conf
        ip route {} {}
        """.format(
            prefix, nexthop
        )
    )

    test_func = partial(check_route_in_zebra, True, True)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    test_func = partial(check_route_in_kernel, True)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    step("Delete route from kernel and verify FRR reprograms it")
    r1.run("ip route del {}".format(prefix))

    test_func = partial(check_route_in_zebra, True, True)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    test_func = partial(check_route_in_kernel, True)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    r1.vtysh_cmd(
        """
        conf
        no allow-external-route-update
        """
    )
    r1.vtysh_cmd(
        """
        conf
        no ip route {} {}
        """.format(
            prefix, nexthop
        )
    )
    r1.run("ip route del {} via {} dev r1-eth0 || true".format(prefix, nexthop))


def test_route_map_src_nexthop_interface():
    "Test that route-map 'set src' applies to an interface-only nexthop"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous test failure")

    r1 = tgen.gears["r1"]

    def _check_fib_src_installed(router, cmd, expected):
        output = json.loads(router.cmd(cmd))
        return topotest.json_cmp(output, expected)

    r1.vtysh_cmd(
        """
        conf
        no ip protocol static route-map static
        ip route 10.10.10.1/32 r1-eth0
        ip route 10.10.10.2/32 r1-eth0
        """
    )

    # the routes must be installed without a source first, to spot the bug if present
    json_file = "{}/r1/fib_v4_no_src.json".format(CWD)
    expected = json.loads(open(json_file).read())
    test_func = partial(_check_fib_src_installed, r1, "ip -j route show", expected)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "Routes not installed without a source"

    r1.vtysh_cmd(
        """
        conf
        ip protocol static route-map static
        """
    )

    json_file = "{}/r1/fib_v4_rmap_set_src.json".format(CWD)
    expected = json.loads(open(json_file).read())
    test_func = partial(_check_fib_src_installed, r1, "ip -j route show", expected)

    logger.info("Test that route-map 'set src' applies to an interface-only nexthop")
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, "Failed"

    r1.vtysh_cmd(
        """
        conf
        no ip route 10.10.10.1/32 r1-eth0
        no ip route 10.10.10.2/32 r1-eth0
        """
    )


def test_kernel_route_src_replace_nexthop_interface():
    "Test that zebra sees a new 'src' on an interface-only kernel route"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("Skipped because of previous test failure")

    r1 = tgen.gears["r1"]

    def _check_same_nexthop_group(same):
        nhg_ids = []
        for prefix in ("10.10.20.1/32", "10.10.20.2/32"):
            output = json.loads(r1.vtysh_cmd("show ip route {} json".format(prefix)))
            if prefix not in output:
                return "{} not found".format(prefix)
            nhg_ids.append(output[prefix][0]["nexthopGroupId"])

        if (nhg_ids[0] == nhg_ids[1]) != same:
            return "unexpected nexthop groups {}".format(nhg_ids)
        return None

    logger.info("Different sources must use different nexthop groups")
    r1.run("ip route add 10.10.20.1/32 dev r1-eth0 src 192.168.210.1")
    r1.run("ip route add 10.10.20.2/32 dev r1-eth0 src 192.168.211.1")
    test_func = partial(_check_same_nexthop_group, False)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    logger.info("Once the sources are the same, so must be the nexthop groups")
    r1.run("ip route replace 10.10.20.1/32 dev r1-eth0 src 192.168.211.1")
    test_func = partial(_check_same_nexthop_group, True)
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=1)
    assert result is None, result

    r1.run("ip route del 10.10.20.1/32 dev r1-eth0")
    r1.run("ip route del 10.10.20.2/32 dev r1-eth0")


def test_protodown():
    "Run protodown basic functionality test and report results."
    pdown = False
    count = 0
    tgen = get_topogen()
    if topotest.version_cmp(krel, "5.1") < 0:
        tgen.errors = "kernel 5.1 needed for protodown tests"
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Set interface protodown on
    r1.vtysh_cmd("sharp interface r1-eth0-macvlan protodown")

    # Timeout to wait for dplane to handle it
    while count < 10:
        count += 1
        output = r1.vtysh_cmd("show interface r1-eth0-macvlan")
        if re.search(r"protodown reasons:.*sharp", output):
            pdown = True
            break
        sleep(1)

    assert pdown is True, "Interface r1-eth0-macvlan not set protodown"

    # Set interface protodown off
    r1.vtysh_cmd("no sharp interface r1-eth0-macvlan protodown")

    # Timeout to wait for dplane to handle it
    while count < 10:
        count += 1
        output = r1.vtysh_cmd("show interface r1-eth0-macvlan")
        if not re.search(r"protodown reasons:.*sharp", output):
            pdown = False
            break
        sleep(1)

    assert pdown is False, "Interface r1-eth0-macvlan not set protodown off"


def test_route_survives_nexthop_interface_flap():
    """
    A route out of an interface must stay in the zebra RIB and kernel FIB
    after a down/up flap of that interface.
    """

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip("skipped because of previous test failure")

    r1 = tgen.gears["r1"]

    func_zebra_present = partial(
        topotest.router_json_cmp,
        r1,
        "show ip route 172.16.20.0/24 json",
        {
            "172.16.20.0/24": [
                {
                    "prefix": "172.16.20.0/24",
                    "protocol": "static",
                    "selected": True,
                    "destSelected": True,
                    "installed": True,
                    "nexthops": [
                        {
                            "fib": True,
                            "directlyConnected": True,
                            "interfaceName": "dummy0",
                            "active": True,
                        }
                    ],
                }
            ]
        },
    )
    func_zebra_absent = partial(
        topotest.router_json_cmp,
        r1,
        "show ip route 172.16.20.0/24 json",
        {},
        exact=True,
    )

    def _kernel_route_cmp(expected):
        return topotest.json_cmp(topotest.ip4_route(r1), expected)

    func_kernel_present = partial(
        _kernel_route_cmp, {"172.16.20.0/24": {"dev": "dummy0"}}
    )
    func_kernel_absent = partial(_kernel_route_cmp, {"172.16.20.0/24": None})

    step("Create the nexthop interface and a static route out of it")
    create_interface_in_kernel(tgen, "r1", "dummy0", check=True)
    r1.vtysh_cmd(
        """
configure
ip route 172.16.20.0/24 dummy0
"""
    )

    _, result = topotest.run_and_expect(func_zebra_present, None, count=20, wait=1)
    assert result is None, '"r1" show ip route 172.16.20.0/24 json output mismatches'
    _, result = topotest.run_and_expect(func_kernel_present, None, count=20, wait=1)
    assert result is None, "172.16.20.0/24 is missing from the kernel FIB"

    step("Slowly flap dummy0")
    shutdown_bringup_interface_in_kernel(tgen, "r1", "dummy0", False, check=True)
    _, result = topotest.run_and_expect(func_zebra_absent, None, count=20, wait=1)
    assert result is None, '"r1" show ip route 172.16.20.0/24 json output mismatches'
    _, result = topotest.run_and_expect(func_kernel_absent, None, count=20, wait=1)
    assert result is None, "172.16.20.0/24 is present in the kernel FIB"

    shutdown_bringup_interface_in_kernel(tgen, "r1", "dummy0", True, check=True)
    _, result = topotest.run_and_expect(func_zebra_present, None, count=20, wait=1)
    assert result is None, '"r1" show ip route 172.16.20.0/24 json output mismatches'
    _, result = topotest.run_and_expect(func_kernel_present, None, count=20, wait=1)
    assert result is None, "172.16.20.0/24 is missing from the kernel FIB"

    step("Fastly flap dummy0")
    # A single ip process is needed for zebra to read both events at once
    r1.run(
        """
ip -batch - <<EOF
link set dummy0 down
link set dummy0 up
EOF
"""
    )

    _, result = topotest.run_and_expect(func_zebra_present, None, count=20, wait=1)
    assert result is None, '"r1" show ip route 172.16.20.0/24 json output mismatches'
    _, result = topotest.run_and_expect(func_kernel_present, None, count=20, wait=1)
    assert result is None, "172.16.20.0/24 is missing from the kernel FIB"

    r1.vtysh_cmd(
        """
configure
no ip route 172.16.20.0/24 dummy0
"""
    )
    delete_interface_in_kernel(tgen, "r1", "dummy0")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
