#!/usr/bin/env python
# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Johan Linder

"""Check that the last multihop EOR ends tier-2 deferral, with and without -K.

r1 peers directly with r2, and over loopbacks with r3 and r4 through r2.
"""

import functools
import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest  # noqa: E402
from lib.checkping import check_ping  # noqa: E402
from lib.common_config import step  # noqa: E402
from lib.topogen import Topogen  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]
MULTIHOP = {"r3": "192.0.2.3", "r4": "192.0.2.4"}
PREFIXES = {"r3": "198.51.100.3/32", "r4": "198.51.100.4/32"}
TIER2_START = "Started tier-2 path-select deferral timer for IPv4 Unicast"
TIER2_END = "No multihop EORs pending for IPv4 Unicast"
TIER2_TIMEOUT = "Starting 2nd deferred path selection for IPv4 Unicast"


@pytest.fixture
def select_defer_time():
    return 60


@pytest.fixture
def startup_time():
    return 120


@pytest.fixture
def hold_direct_eor():
    return False


@pytest.fixture
def routers(request, select_defer_time, startup_time, hold_direct_eor):
    tgen = Topogen(build_topo, request.node.name)
    tgen.start_topology()
    try:
        for name, router in tgen.routers().items():
            path = os.path.join(CWD, name, "frr.conf")
            daemons = [
                "zebra",
                "staticd",
                ("bgpd", "-K" if request.param and name == "r1" else ""),
            ]
            router.load_frr_config(path, daemons=daemons)
        tgen.start_router()
        assert not tgen.routers_have_failure(), tgen.errors
        dut = tgen.gears["r1"]
        started = dut.vtysh_cmd("show bgp router json", isjson=True)
        assert started.get("bgpStartedGracefully") == request.param, started
        for router in tgen.routers().values():
            router.vtysh_cmd("debug bgp graceful-restart")
        debugging = dut.vtysh_cmd("show debugging")
        assert "BGP graceful-restart debugging is on" in debugging, debugging
        configure(
            dut,
            f"bgp graceful-restart select-defer-time {select_defer_time}\n"
            f"bgp graceful-restart restart-time {startup_time}",
        )
        if hold_direct_eor:
            configure(tgen.gears["r2"], "bgp graceful-restart disable-eor")
        # Peers must leave their startup window before r1 sees their OPENs.
        for name in ("r2", "r3", "r4"):
            peer_log = daemon_log(tgen, name)
            configure(tgen.gears[name], "no bgp shutdown")
            expect(lambda: "Startup timer expired" in peer_log(), True)
        log = daemon_log(tgen)
        enabled = time.monotonic()
        configure(tgen.gears["r1"], "no bgp shutdown")
        yield tgen, request.param, enabled, log
    finally:
        # Let a running deferral finish before teardown.
        if "log" in locals() and TIER2_START in log():
            topotest.run_and_expect(
                lambda: TIER2_END in log() or TIER2_TIMEOUT in log(),
                True,
                count=(select_defer_time + 5) * 5,
                wait=0.2,
            )
        tgen.stop_topology()


@pytest.mark.parametrize(
    "routers", [False, True], indirect=True, ids=["without-k", "with-k"]
)
def test_tier2_ends_on_last_multihop_eor(routers, select_defer_time):
    tgen, _, enabled, log = routers
    expect_tier2(tgen, log)
    release_eor(tgen, "r3")
    assert_pending(tgen, log)
    released = time.monotonic()
    release_eor(tgen, "r4")
    expect_complete(tgen, log)
    assert time.monotonic() - released < 15
    assert time.monotonic() - enabled < select_defer_time - 10
    assert TIER2_TIMEOUT not in log()
    for name in MULTIHOP:
        check_ping(
            "r1", PREFIXES[name].split("/")[0], True, 15, 1, source_addr="192.0.2.1"
        )
    check_withdrawal(tgen)


@pytest.mark.parametrize("select_defer_time", [25])
@pytest.mark.parametrize(
    "routers", [False, True], indirect=True, ids=["without-k", "with-k"]
)
def test_missing_multihop_eor_uses_timeout(routers, select_defer_time):
    tgen, _, enabled, log = routers
    expect_tier2(tgen, log)
    release_eor(tgen, "r3")
    assert_pending(tgen, log)
    withheld_opens = neighbor(tgen.gears["r1"], "192.0.2.4")["messageStats"][
        "opensRecv"
    ]
    expect(lambda: TIER2_TIMEOUT in log(), True, count=150, wait=0.2)
    elapsed = time.monotonic() - enabled
    assert elapsed >= select_defer_time - 2, elapsed
    assert TIER2_END not in log()
    withheld = neighbor(tgen.gears["r1"], "192.0.2.4")
    assert withheld["bgpState"] == "Established", withheld
    assert withheld["messageStats"]["opensRecv"] == withheld_opens, withheld
    assert not eor_received(tgen.gears["r1"], "192.0.2.4")
    for name in MULTIHOP:
        expect_route(tgen.gears["r1"], PREFIXES[name], selected=True)
        expect_installed(tgen.gears["r1"], PREFIXES[name], present=True)


@pytest.mark.parametrize("routers", [False], indirect=True, ids=["without-k"])
@pytest.mark.parametrize("startup_time", [20])
def test_multihop_eor_after_startup_window(routers, startup_time):
    tgen, _, enabled, log = routers
    expect_tier2(tgen, log)
    expect(
        lambda: "Startup timer expired" in log(),
        True,
        count=(startup_time + 5) * 5,
        wait=0.2,
    )
    assert time.monotonic() - enabled >= startup_time - 1
    assert_pending(tgen, log)
    release_eor(tgen, "r3")
    assert_pending(tgen, log)
    release_eor(tgen, "r4")
    expect_complete(tgen, log)
    assert time.monotonic() - enabled < 50
    assert TIER2_TIMEOUT not in log()


@pytest.mark.parametrize("routers", [False], indirect=True, ids=["without-k"])
@pytest.mark.parametrize("hold_direct_eor", [True])
def test_direct_eor_precedes_tier2(routers, hold_direct_eor):
    tgen, _, _, log = routers
    expect_peers(tgen)
    receiver = tgen.gears["r1"]
    assert not eor_received(receiver, "10.0.12.2")
    introduce_routes(tgen)
    for name in MULTIHOP:
        expect_route(receiver, PREFIXES[name], selected=False)
    release_eor(tgen, "r3")
    assert_pending(tgen, log)
    assert TIER2_START not in log()
    release_eor(tgen, "r2")
    expect(lambda: TIER2_START in log(), True)
    assert not eor_received(receiver, "192.0.2.4")
    # Tier 1 may select r3's route, but tier 2 waits for r4's EOR.
    assert TIER2_END not in log()
    assert TIER2_TIMEOUT not in log()
    release_eor(tgen, "r4")
    expect_complete(tgen, log)
    assert TIER2_TIMEOUT not in log()


def build_topo(tgen):
    for name in ("r1", "r2", "r3", "r4"):
        tgen.add_router(name)
    for index, name in enumerate(("r1", "r3", "r4"), start=1):
        switch = tgen.add_switch("s" + str(index))
        switch.add_link(tgen.gears["r2"])
        switch.add_link(tgen.gears[name])


def configure(router, commands):
    router.vtysh_cmd(
        f"configure terminal\nrouter bgp {65000 + int(router.name[1:])}\n{commands}\n"
    )


def neighbor(router, address):
    return json.loads(router.vtysh_cmd(f"show bgp neighbors {address} json")).get(
        address, {}
    )


def eor_received(router, address):
    return (
        neighbor(router, address)
        .get("gracefulRestartInfo", {})
        .get("endOfRibRecv", {})
        .get("ipv4Unicast", False)
    )


def expect(func, value, count=75, wait=0.2):
    success, result = topotest.run_and_expect(func, value, count=count, wait=wait)
    assert success, str(result)


def daemon_log(tgen, name="r1"):
    path = os.path.join(tgen.logdir, name, "bgpd.log")
    start = os.path.getsize(path)

    def read():
        with open(path, encoding="utf-8", errors="replace") as source:
            source.seek(start)
            return source.read()

    return read


def expect_peers(tgen):
    for address in ("10.0.12.2", "192.0.2.3", "192.0.2.4"):

        def check(address=address):
            output = neighbor(tgen.gears["r1"], address)
            return topotest.json_cmp(
                output,
                {
                    "bgpState": "Established",
                    "neighborCapabilities": {
                        "gracefulRestart": "advertisedAndReceived"
                    },
                    "gracefulRestartInfo": {"rBit": False},
                },
            )

        expect(check, None)
        output = neighbor(tgen.gears["r1"], address)
        assert "ipv4Unicast" in output.get("addressFamilyInfo", {}), output


def expect_tier2(tgen, log):
    step("Receive the direct EOR, then wait with two established multihop EORs missing")
    expect(lambda: TIER2_START in log(), True)
    expect_peers(tgen)
    expect(lambda: TIER2_START in log(), True)
    assert eor_received(tgen.gears["r1"], "10.0.12.2")
    assert log().index("rcvd End-of-RIB for IPv4 Unicast from 10.0.12.2") < log().index(
        TIER2_START
    )
    # Tier 1 may select routes that arrive before it ends.
    introduce_routes(tgen)
    for name, address in MULTIHOP.items():
        assert not eor_received(tgen.gears["r1"], address)
        expect_route(tgen.gears["r1"], PREFIXES[name], selected=False)
        expect_installed(tgen.gears["r1"], address + "/32", present=True)
    assert TIER2_END not in log()
    assert TIER2_TIMEOUT not in log()


def introduce_routes(tgen):
    for name, prefix in PREFIXES.items():
        configure(tgen.gears[name], "address-family ipv4 unicast\nnetwork " + prefix)


def release_eor(tgen, name):
    router = tgen.gears[name]
    receiver = tgen.gears["r1"]
    address = "10.0.12.2" if name == "r2" else MULTIHOP[name]
    remote = "10.0.12.1" if name == "r2" else "192.0.2.1"
    previous = neighbor(receiver, address)["messageStats"]["opensRecv"]
    configure(router, "no bgp graceful-restart disable-eor")
    router.vtysh_cmd(f"clear bgp {remote} soft out")
    expect(lambda: eor_received(receiver, address), True)
    assert neighbor(receiver, address)["messageStats"]["opensRecv"] == previous


def expect_route(router, prefix, selected):
    def check():
        paths = json.loads(
            router.vtysh_cmd(f"show bgp ipv4 unicast {prefix} json")
        ).get("paths", [])
        if not paths:
            return "No received path for " + prefix
        expected_peer = next(
            MULTIHOP[name] for name in MULTIHOP if PREFIXES[name] == prefix
        )
        if len(paths) != 1 or paths[0].get("peer", {}).get("peerId") != expected_peer:
            return paths
        if not any(
            hop.get("ip") == expected_peer for hop in paths[0].get("nexthops", [])
        ):
            return paths
        if not any(path.get("valid") for path in paths):
            return "No valid path for " + prefix
        best = any(
            path.get("valid") and path.get("bestpath", {}).get("overall")
            for path in paths
        )
        return None if bool(best) == selected else paths

    expect(check, None)


def expect_installed(router, prefix, present):
    route = {prefix: [{"installed": True}]} if present else {}
    expect(
        functools.partial(
            topotest.router_json_cmp,
            router,
            "show ip route " + prefix + " json",
            route,
            exact=not present,
        ),
        None,
    )


def assert_pending(tgen, log):
    # r1 handles an EOR before it reports it received, so tier 2 would
    # already have ended here.
    assert TIER2_END not in log()
    assert TIER2_TIMEOUT not in log()
    for name in MULTIHOP:
        paths = json.loads(
            tgen.gears["r1"].vtysh_cmd(
                "show bgp ipv4 unicast " + PREFIXES[name] + " json"
            )
        ).get("paths", [])
        assert paths and any(path.get("valid") for path in paths), paths
        assert not any(path.get("bestpath", {}).get("overall") for path in paths), paths


def expect_complete(tgen, log):
    for name in MULTIHOP:
        expect_route(tgen.gears["r1"], PREFIXES[name], selected=True)
        expect_installed(tgen.gears["r1"], PREFIXES[name], present=True)
    expect(lambda: TIER2_END in log(), True)


def check_withdrawal(tgen):
    step("A real withdrawal removes only its own selected and installed route")
    configure(
        tgen.gears["r3"], "address-family ipv4 unicast\nno network " + PREFIXES["r3"]
    )
    receiver = tgen.gears["r1"]

    def absent():
        return not json.loads(
            receiver.vtysh_cmd("show bgp ipv4 unicast " + PREFIXES["r3"] + " json")
        ).get("paths")

    expect(absent, True)
    expect_installed(receiver, PREFIXES["r3"], present=False)
    expect_route(receiver, PREFIXES["r4"], selected=True)
    expect_installed(receiver, PREFIXES["r4"], present=True)
