#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_static_srv6_sids_multiple_locators.py
#
# Copyright (c) 2025 by
# Carmine Scarpitta
#

"""
test_static_srv6_sids_multiple_locators.py:
Test for SRv6 static SIDs allocated from multiple locators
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
from lib.topolog import logger

pytestmark = [pytest.mark.staticd]


def open_json_file(filename):
    try:
        with open(filename, "r") as f:
            return json.load(f)
    except IOError:
        assert False, "Could not read file {}".format(filename)


def setup_module(mod):
    # This topotest sets net.vrf.strict_mode during setup. That sysctl is
    # available only after the VRF module is loaded; if the module is not loaded,
    # the strict_mode command may fail and the test can fail later.
    # Ensure the VRF module is present and loaded before setting strict_mode.
    if not topotest.module_present("vrf"):
        pytest.skip("VRF kernel module is not available")

    tgen = Topogen({None: "r1"}, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.run("/bin/bash {}/{}/setup.sh".format(CWD, rname))
        router.load_frr_config(extra_daemons=["sharpd"])
    tgen.start_router()


def teardown_module():
    tgen = get_topogen()
    tgen.stop_topology()


def _check_srv6_static_sids(router, expected_route_file):
    logger.info("checking zebra srv6 static sids")
    output = json.loads(router.vtysh_cmd("show ipv6 route static json"))
    expected = open_json_file("{}/{}".format(CWD, expected_route_file))
    return topotest.json_cmp(output, expected)


def check_srv6_static_sids(router, expected_file):
    func = functools.partial(_check_srv6_static_sids, router, expected_file)
    _, result = topotest.run_and_expect(func, None, count=15, wait=1)
    assert result is None, "Failed"


def test_srv6_static_sids():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    # FOR DEVELOPER:
    # If you want to stop some specific line and start interactive shell,
    # please use tgen.mininet_cli() to start it.

    logger.info("Test for srv6 sids configuration")
    check_srv6_static_sids(router, "expected_srv6_sids.json")


def _check_srv6_static_sids_vrf10(router, fe11_installed):
    sid_vrf10 = [
        {
            "installed": True,
            "nexthops": [
                {
                    "interfaceName": "Vrf10",
                    "seg6local": {"action": "uDT4"},
                }
            ],
        }
    ]
    expected = {
        "fcbb:bb01:1:fe10::/64": sid_vrf10,
        "fcbb:bb01:2:fe10::/64": sid_vrf10,
        "fcbb:bb01:2:fe11::/64": sid_vrf10 if fe11_installed else None,
    }

    output = json.loads(router.vtysh_cmd("show ipv6 route static json"))
    return topotest.json_cmp(output, expected)


def check_srv6_static_sids_vrf10(router, fe11_installed):
    func = functools.partial(_check_srv6_static_sids_vrf10, router, fe11_installed)
    _, result = topotest.run_and_expect(func, None, count=15, wait=1)
    assert result is None, result


def test_srv6_static_sids_same_context_other_function():
    """
    Add a uDT4 SID of Vrf10 with the fe11 function on LOC2, in the block of
    the uDT4 SID of Vrf10 with the fe10 function on LOC1. Both are installed,
    and the uDT4 SID of Vrf10 with the fe10 function on LOC2 stays installed.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    router.vtysh_cmd(
        """
        configure terminal
         segment-routing
          srv6
           static-sids
            sid fcbb:bb01:2:fe11::/64 locator LOC2 behavior uDT4 vrf Vrf10
        """
    )
    check_srv6_static_sids_vrf10(router, True)


def test_srv6_static_sids_same_context_other_function_removed():
    """
    Remove the uDT4 SID of Vrf10 with the fe11 function. The uDT4 SIDs of
    Vrf10 with the fe10 function on LOC1 and LOC2, and the other static SIDs,
    stay installed.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]

    router.vtysh_cmd(
        """
        configure terminal
         segment-routing
          srv6
           static-sids
            no sid fcbb:bb01:2:fe11::/64 locator LOC2 behavior uDT4 vrf Vrf10
        """
    )
    check_srv6_static_sids_vrf10(router, False)
    check_srv6_static_sids(router, "expected_srv6_sids.json")


def test_srv6_static_sids_same_sid_other_request():
    """
    Add LOC5 with the prefix of LOC1, and a uDT4 SID of Vrf10 on LOC5 with the
    address of the uDT4 SID of Vrf10 on LOC1, with another prefix length. A SID
    is not shared between two requests of staticd: zebra refuses the second
    one, and the uDT4 SID of Vrf10 on LOC1 stays installed, also after the
    removal of the second one.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    refused = "SID fcbb:bb01:1:fe10:: already used by another request of the client"

    def _check_sid_refused():
        if refused not in router.net.getLog("log", "zebra"):
            return "SID fcbb:bb01:1:fe10:: not refused"
        return None

    def _check_vrf10_routes():
        output = json.loads(router.vtysh_cmd("show ipv6 route static json"))
        expected = {
            "fcbb:bb01:1:fe10::/64": [
                {
                    "installed": True,
                    "nexthops": [
                        {
                            "interfaceName": "Vrf10",
                            "seg6local": {"action": "uDT4"},
                        }
                    ],
                }
            ],
            "fcbb:bb01:1:fe10::/80": None,
        }
        return topotest.json_cmp(output, expected)

    def _check_loc5_removed():
        output = json.loads(router.vtysh_cmd("show segment-routing srv6 locator json"))
        names = [locator["name"] for locator in output["locators"]]
        if "LOC5" in names:
            return "LOC5 still present"
        return None

    try:
        router.vtysh_cmd(
            """
            configure terminal
             segment-routing
              srv6
               locators
                locator LOC5
                 prefix fcbb:bb01:1::/48
                 format usid-f3216
               static-sids
                sid fcbb:bb01:1:fe10::/80 locator LOC5 behavior uDT4 vrf Vrf10
            """
        )
        _, result = topotest.run_and_expect(_check_sid_refused, None, count=15, wait=1)
        assert result is None, result
        _, result = topotest.run_and_expect(_check_vrf10_routes, None, count=15, wait=1)
        assert result is None, result
        check_srv6_static_sids(router, "expected_srv6_sids.json")
    finally:
        router.vtysh_cmd(
            """
            configure terminal
             segment-routing
              srv6
               static-sids
                no sid fcbb:bb01:1:fe10::/80 locator LOC5 behavior uDT4 vrf Vrf10
               locators
                no locator LOC5
            """
        )

    _, result = topotest.run_and_expect(_check_loc5_removed, None, count=15, wait=1)
    assert result is None, result
    _, result = topotest.run_and_expect(_check_vrf10_routes, None, count=15, wait=1)
    assert result is None, result
    check_srv6_static_sids(router, "expected_srv6_sids.json")


def test_srv6_sid_request_keeps_sid_when_refused():
    """
    sharpd requests the uDT4 SID of Vrf40 with the fe60 function on LOC1
    (request 1) and on LOC2 (request 2): both requests share one SID. Then
    request 1 asks for the fe20 function, used by a static SID of the block:
    zebra refuses it, and request 1 keeps its SID on LOC1.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    refused = (
        "SRv6 SID fcbb:bb01:1:fe20:: locator LOC1 request 1: ZAPI_SRV6_SID_FAIL_ALLOC"
    )

    def sharp_sid(command, request_id, locator, sid=None):
        cmd = "sharp srv6-manager {} request-id {} locator {} behavior uDT4 vrf Vrf40".format(
            command, request_id, locator
        )
        if sid:
            cmd += " sid {}".format(sid)
        router.vtysh_cmd(cmd)

    def _check_sharp_sids():
        output = json.loads(router.vtysh_cmd("show segment-routing srv6 sid json"))
        expected = {
            "fcbb:bb01:1:fe60::": {
                "locator": "LOC1",
                "context": {"vrfName": "Vrf40"},
                "clients": [{"protocol": "sharp"}],
            },
            "fcbb:bb01:2:fe60::": {
                "locator": "LOC2",
                "context": {"vrfName": "Vrf40"},
                "clients": [{"protocol": "sharp"}],
            },
        }
        return topotest.json_cmp(output, expected)

    def _check_sid_refused():
        if refused not in router.net.getLog("log", "sharpd"):
            return "SID fcbb:bb01:1:fe20:: not refused to request 1"
        return None

    def _check_sharp_sids_released():
        output = json.loads(router.vtysh_cmd("show segment-routing srv6 sid json"))
        expected = {"fcbb:bb01:1:fe60::": None, "fcbb:bb01:2:fe60::": None}
        return topotest.json_cmp(output, expected)

    try:
        sharp_sid("get-sid", 1, "LOC1", "fcbb:bb01:1:fe60::")
        sharp_sid("get-sid", 2, "LOC2", "fcbb:bb01:2:fe60::")
        _, result = topotest.run_and_expect(_check_sharp_sids, None, count=15, wait=1)
        assert result is None, result

        sharp_sid("get-sid", 1, "LOC1", "fcbb:bb01:1:fe20::")
        _, result = topotest.run_and_expect(_check_sid_refused, None, count=15, wait=1)
        assert result is None, result
        result = _check_sharp_sids()
        assert result is None, result
        output = json.loads(
            router.vtysh_cmd("show segment-routing srv6 sid fcbb:bb01:1:fe20:: json")
        )
        clients = [c["protocol"] for c in output["fcbb:bb01:1:fe20::"]["clients"]]
        assert clients == ["static"], clients
    finally:
        sharp_sid("release-sid", 1, "LOC1")
        sharp_sid("release-sid", 2, "LOC2")

    _, result = topotest.run_and_expect(
        _check_sharp_sids_released, None, count=15, wait=1
    )
    assert result is None, result
    check_srv6_static_sids(router, "expected_srv6_sids.json")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.loc1(args))
