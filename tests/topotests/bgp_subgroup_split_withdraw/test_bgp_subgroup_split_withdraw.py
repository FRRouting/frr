#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Microsoft Corporation
#               Deepak Singhal
#

"""
Check that a peer split out of its update subgroup gets the withdraws that
were still queued on the old subgroup.

    r2 --+                 r2, r3: plain IPv4 eBGP peers (one subgroup)
    r3 --+-- r1            r4, r5: addpath-tx-all-paths   (one subgroup)
    r4 --+
    r5 --+

r1 originates 10.0.0.0/24 - 10.0.9.0/24. With UPDATEs plugged, r1 withdraws
half of them and "clear bgp X soft out" splits r2 and r4 from their
subgroups. Once UPDATEs are unplugged, every peer must hold only the
remaining prefixes.

A refresh received before the initial EOR is also deferred while a sibling
still needs two shared packets. With one packet per generation turn, EOR
starts the refresh before the sibling drains its last packet and merges the
subgroup. The refreshed peer must retain both routes after EoRR.

"bgp test updates disable" is only built with --enable-dev-build, so the
test is skipped otherwise.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    reset_config_on_routers,
    save_initial_config_on_routers,
    step,
)
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

PEERS = {
    "r2": "192.168.1.2",
    "r3": "192.168.1.3",
    "r4": "192.168.1.4",
    "r5": "192.168.1.5",
}
SPLIT = ["r2", "r4"]
PREFIXES = ["10.0.{}.0/24".format(i) for i in range(10)]
WITHDRAWN = PREFIXES[:5]
KEPT = PREFIXES[5:]


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for rname in ["r1", "r2", "r3", "r4", "r5"]:
        switch.add_link(tgen.add_router(rname))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _routes(router):
    output = router.vtysh_cmd("show bgp ipv4 unicast json", isjson=True)
    return sorted(output.get("routes", {}).keys())


def _check_routes(router, expected):
    routes = _routes(router)
    if routes != sorted(expected):
        return "{} has {}, want {}".format(router.name, routes, sorted(expected))
    return None


def _subgroup(r1, rname):
    nbr = PEERS[rname]
    output = r1.vtysh_cmd("show bgp neighbor {} json".format(nbr), isjson=True)
    return output[nbr]["addressFamilyInfo"]["ipv4Unicast"].get("subGroupId")


def _check_same_subgroup(r1, rname1, rname2):
    sub1, sub2 = _subgroup(r1, rname1), _subgroup(r1, rname2)
    if sub1 is None or sub1 != sub2:
        return "{} is in subgroup {}, {} in {}".format(rname1, sub1, rname2, sub2)
    return None


def _wait(func, *args):
    _, result = topotest.run_and_expect(
        functools.partial(func, *args), None, count=60, wait=1
    )
    assert result is None, result


def test_bgp_subgroup_split_withdraw():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    if "Unknown command" in r1.vtysh_cmd("no bgp test updates disable"):
        pytest.skip("bgpd built without --enable-dev-build")

    step("All peers get every prefix; r2/r3 and r4/r5 share a subgroup")
    for rname in PEERS:
        _wait(_check_routes, tgen.gears[rname], PREFIXES)
    _wait(_check_same_subgroup, r1, "r2", "r3")
    _wait(_check_same_subgroup, r1, "r4", "r5")

    step("Plug UPDATEs on r1 and withdraw {}".format(WITHDRAWN))
    r1.vtysh_cmd("bgp test updates disable")
    cmds = ["configure terminal", "router bgp 65001", "address-family ipv4 unicast"]
    cmds += ["no network {}".format(p) for p in WITHDRAWN]
    r1.vtysh_cmd("\n".join(cmds))
    _wait(_check_routes, r1, KEPT)
    for rname in PEERS:
        assert (
            _check_routes(tgen.gears[rname], PREFIXES) is None
        ), "{} got UPDATEs while plugged".format(rname)

    step("Split {} from their subgroups".format(SPLIT))
    before = {rname: _subgroup(r1, rname) for rname in SPLIT}
    for rname in SPLIT:
        r1.vtysh_cmd("clear bgp {} soft out".format(PEERS[rname]))

    def _check_split():
        for rname in SPLIT:
            if _subgroup(r1, rname) == before[rname]:
                return "{} still in subgroup {}".format(rname, before[rname])
        return None

    _wait(_check_split)

    step("Unplug UPDATEs; every peer must drop the withdrawn prefixes")
    r1.vtysh_cmd("no bgp test updates disable")

    def _check_all():
        errors = [_check_routes(tgen.gears[rname], KEPT) for rname in PEERS]
        return "; ".join(e for e in errors if e) or None

    _wait(_check_all)


def _neighbor(router, address):
    return router.vtysh_cmd(
        "show bgp neighbor {} json".format(address), isjson=True
    ).get(address, {})


def _subgroup_state(router, rname):
    output = router.vtysh_cmd("show bgp ipv4 unicast update-groups json", isjson=True)
    for group_id, group in output.get("default", {}).items():
        for subgroup in group.get("subGroup", []):
            if PEERS[rname] in subgroup.get("peers", []):
                return dict(subgroup, updateGroupId=group_id)
    return {}


def _configure_sender(router, commands):
    router.vtysh_cmd(
        "configure terminal\nlog commands\nrouter bgp 65001\n{}\nend".format(
            "\n".join(commands)
        )
    )


@pytest.mark.parametrize(
    "fast, slow, target, addpath",
    [("r2", "r3", "r4", False), ("r4", "r5", "r2", True)],
    ids=["plain", "addpath"],
)
def test_deferred_refresh_survives_subgroup_merge(fast, slow, target, addpath):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    receiver = tgen.gears[fast]
    peer = PEERS[fast]
    prefixes = PREFIXES[:2]
    if "Unknown command" in r1.vtysh_cmd("no bgp test updates disable"):
        pytest.skip("bgpd built without --enable-dev-build")

    save_initial_config_on_routers(tgen)
    with open(os.path.join(tgen.logdir, "r1/frr_json_initial.conf")) as config:
        initial_config = config.read().strip()
    initial_routes = _routes(r1)
    try:
        step("Create an empty sender RIB so the two peers join the same fresh subgroup")
        r1.vtysh_cmd("configure terminal\nno router bgp 65001\nend")
        for rname in PEERS:
            tgen.gears[rname].vtysh_cmd("clear bgp 192.168.1.1")
            _wait(_check_routes, tgen.gears[rname], [])
        _configure_sender(
            r1,
            [
                "bgp router-id 10.0.0.1",
                "no bgp ebgp-requires-policy",
                "no bgp network import-check",
                "coalesce-time 0",
                "write-quanta 1",
                "bgp graceful-restart disable-eor",
            ],
        )
        r1.vtysh_cmd("bgp test updates disable")
        r1.vtysh_cmd(
            "debug bgp neighbor-events\ndebug bgp update-groups\ndebug bgp updates out"
        )
        commands = []
        for rname, address in PEERS.items():
            commands += [
                "neighbor {} remote-as 6500{}".format(address, rname[1:]),
                "neighbor {} timers 3 10".format(address),
                "neighbor {} timers connect 1".format(address),
            ]
            if rname not in (fast, slow):
                commands.append("neighbor {} solo".format(address))
            if addpath:
                commands.append("neighbor {} addpath-tx-all-paths".format(address))
        _configure_sender(r1, commands)

        def connected():
            for address in PEERS.values():
                if _neighbor(r1, address).get("bgpState") != "Established":
                    return "{} not established".format(address)
            state = _subgroup_state(r1, fast)
            if set(state.get("peers", [])) != {peer, PEERS[slow]}:
                return "initial shared subgroup not formed"
            if state["version"] != 0:
                return "initial subgroup version is not zero"
            return None

        _wait(connected)
        _configure_sender(
            r1,
            [
                "network {} route-map REFRESH-METRIC".format(prefixes[0]),
                "network {}".format(prefixes[1]),
            ],
        )
        _wait(_check_routes, r1, prefixes)
        _configure_sender(r1, ["no neighbor {} solo".format(PEERS[target])])

        def staged():
            source = _subgroup_state(r1, fast)
            destination = _subgroup_state(r1, target)
            if not source or not destination:
                return "subgroups not created"
            if source["subGroupId"] == destination["subGroupId"]:
                return "target is not in its own subgroup"
            if source["updateGroupId"] != destination["updateGroupId"]:
                return "subgroups are not in the same update group"
            if any(
                group["needsRefresh"]
                or group["adjListCount"] != 2
                or group["version"] != 2
                for group in (source, destination)
            ):
                return "both subgroups have not queued the route"
            return None

        _wait(staged)
        source_id = _subgroup(r1, fast)
        target_id = _subgroup(r1, target)
        for rname in PEERS:
            if rname not in (fast, target):
                r1.vtysh_cmd(
                    "bgp test updates disable neighbor {}".format(PEERS[rname])
                )
        r1.vtysh_cmd("no bgp test updates disable")
        _wait(_check_routes, receiver, prefixes)
        _wait(_check_routes, tgen.gears[target], prefixes)
        assert _subgroup_state(r1, fast)["packetQueueInfo"]["qeueueLen"] == 2

        step(
            "Defer the fast peer's refresh until EOR, with both packets left for its sibling"
        )
        r1.vtysh_cmd("bgp test updates disable")
        for rname in (fast, slow):
            address = PEERS[rname]
            paused_start = len(r1.net.getLog("log", "bgpd"))
            command = "no bgp test updates disable neighbor {}".format(address)
            r1.vtysh_cmd(command)

            def generator_paused():
                lines = r1.net.getLog("log", "bgpd")[paused_start:].splitlines()
                markers = [i for i, line in enumerate(lines) if line.endswith(command)]
                if not markers or not any(
                    address in line and "UPDATEs are plugged, not building any" in line
                    for line in lines[markers[-1] + 1 :]
                ):
                    return "{} packet-generation event has not drained".format(address)
                if "mraiTimerExpireInMsecs" in _neighbor(r1, address):
                    return "{} still has an advertisement timer".format(address)
                return None

            _wait(generator_paused)
        _configure_sender(r1, ["no bgp graceful-restart disable-eor"])
        refresh_before = _neighbor(receiver, "192.168.1.1")["messageStats"][
            "routeRefreshRecv"
        ]
        log_start = len(r1.net.getLog("log", "bgpd"))
        receiver.vtysh_cmd("clear bgp ipv4 unicast 192.168.1.1 soft in")

        def deferred():
            lines = r1.net.getLog("log", "bgpd")[log_start:].splitlines()
            if not any(
                peer in line
                and "rcvd route-refresh (REQUEST)" in line
                and "before EoR" in line
                for line in lines
            ):
                return "refresh not deferred before EOR"
            return None

        _wait(deferred)
        step("Release the queued generators: EOR/BoRR, then merge, then refresh walk")
        r1.vtysh_cmd("no bgp test updates disable")

        def completed():
            received = _neighbor(receiver, "192.168.1.1")["messageStats"][
                "routeRefreshRecv"
            ]
            if received < refresh_before + 2:
                return "BoRR and EoRR not received"
            return None

        _wait(completed)
        lines = r1.net.getLog("log", "bgpd")[log_start:].splitlines()
        borr = next(
            (
                i
                for i, line in enumerate(lines)
                if peer in line and "sending route-refresh (BoRR)" in line
            ),
            None,
        )
        assert borr is not None, "{} BoRR not found in sender log".format(peer)
        merge = next(
            (
                i
                for i, line in enumerate(lines)
                if ":s{} (2 peers) merged into".format(source_id) in line
                and ":s{},".format(target_id) in line
            ),
            None,
        )
        assert (
            merge is not None
        ), "subgroup s{} merge into s{} not found in sender log".format(
            source_id, target_id
        )
        walk = next(
            (
                i
                for i, line in enumerate(lines)
                if " {} announcing routes".format(peer) in line
            ),
            None,
        )
        assert walk is not None, "{} refresh walk not found in sender log".format(peer)
        assert (
            borr < merge < walk
        ), "the merge did not precede the deferred refresh walk"
        _wait(_check_routes, receiver, prefixes)
    finally:
        _configure_sender(r1, ["no bgp graceful-restart disable-eor"])
        r1.vtysh_cmd("no bgp test updates disable")
        for address in PEERS.values():
            r1.vtysh_cmd("no bgp test updates disable neighbor {}".format(address))
        reset_config_on_routers(tgen, routerName="r1")
        assert (
            r1.vtysh_cmd("show running-config no-header").strip() == initial_config
        ), "r1 configuration was not restored"
        for router in tgen.routers().values():
            _wait(_check_routes, router, initial_routes)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
