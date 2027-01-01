#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Verify that a graceful restart waits for the nexthops of the received routes."""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

UNREACHABLE = "192.0.2.1"
PREFIX = "192.0.2.2"
DAEMONS = ["mgmtd", "zebra", "staticd", "bgpd"]


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()

    # r2 does not wait for a peer in its own startup window, which r1 opened
    # before it read restart-time: open it again.
    tgen.gears["r1"].vtysh_cmd(
        "configure terminal\nrouter bgp 64496\nbgp shutdown\nno bgp shutdown\nend"
    )


def teardown_module(_mod):
    get_topogen().stop_topology()


def _path_state(router):
    """Whether BGP has a valid path for each prefix, None without a path."""
    state = {}
    for prefix in (PREFIX, UNREACHABLE):
        output = router.vtysh_cmd(
            f"show bgp ipv4 unicast {prefix}/32 json", isjson=True
        )
        paths = output.get("paths", [])
        state[prefix] = paths[0].get("valid", False) if paths else None
    return state


def _synced(router):
    """Whether zebra has the update complete of BGP for IPv4 unicast."""
    clients = router.vtysh_cmd("show zebra client json", isjson=True)
    for client in clients.get("bgp", []):
        for info in client.get("gracefulRestartInfo", []):
            for item in info["afis"]:
                if item["afi"] == 1 and item["routeSync"]:
                    return True
    return False


def _in_kernel(router):
    return PREFIX in router.cmd("ip route show proto bgp")


def test_route_kept_over_restart():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    expected = {PREFIX: True, UNREACHABLE: False}

    check = functools.partial(_path_state, r2)
    _, result = topotest.run_and_expect(check, expected, count=130, wait=1)
    assert result == expected, f"wrong paths before the restart: {result}"
    check = functools.partial(_in_kernel, r2)
    _, result = topotest.run_and_expect(check, True, count=15, wait=1)
    assert result, f"{PREFIX} is not in the kernel before the restart"

    log = os.path.join(tgen.logdir, "r2", "ip-monitor.log")
    with open(log, "w", encoding="utf-8") as output:
        monitor = tgen.net["r2"].popen(["ip", "monitor", "route"], stdout=output)

        assert not kill_router_daemons(tgen, "r2", DAEMONS, save_config=False)
        assert _in_kernel(r2), f"{PREFIX} was removed without zebra"
        r2.load_frr_config(daemons=[("zebra", "-K180"), "staticd", "bgpd"])
        assert not start_router_daemons(tgen, "r2", DAEMONS)

        # The deferral timer is longer than this wait
        check = functools.partial(_synced, r2)
        _, synced = topotest.run_and_expect(check, True, count=130, wait=1)
        check = functools.partial(_path_state, r2)
        _, paths = topotest.run_and_expect(check, expected, count=130, wait=1)

        monitor.terminate()
        monitor.wait()

    assert synced, "BGP did not send the update complete"
    assert paths == expected, f"wrong paths after the restart: {paths}"

    with open(log, encoding="utf-8") as output:
        deleted = [line for line in output if line.startswith(f"Deleted {PREFIX} ")]
    assert not deleted, f"{PREFIX} was removed during the restart: {deleted}"
    assert _in_kernel(r2), f"{PREFIX} is not in the kernel after the restart"


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
