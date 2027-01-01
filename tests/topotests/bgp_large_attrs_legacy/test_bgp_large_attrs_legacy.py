#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""Reject unencodable replacements without aborting or retaining stale routes."""
import json
import sys
import time
from pathlib import Path

import pytest

CWD = Path(__file__).resolve().parent
sys.path.append(str(CWD.parent))
from lib import topotest
from lib.topogen import Topogen, TopoRouter

pytestmark = [pytest.mark.bgpd]
PREFIX = "10.150.0.0/24"


def build_topo(tgen):
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    first = tgen.add_switch("s1")
    first.add_link(tgen.gears["r1"])
    first.add_link(tgen.gears["r2"])
    second = tgen.add_switch("s2")
    second.add_link(tgen.gears["r2"])
    second.add_link(tgen.gears["r3"])


def wait_for(check, description):
    _, result = topotest.run_and_expect(check, None, count=60, wait=0.5)
    assert result is None, f"{description}: {result}"


def route(router):
    return json.loads(router.vtysh_cmd(f"show bgp ipv4 unicast {PREFIX} json"))


def attribute_counts(router):
    paths = route(router).get("paths", [])
    if not paths:
        return None
    return tuple(len(paths[0].get(key, {}).get("string", "").split())
                 for key in ("community", "largeCommunity", "extendedCommunity"))


def identity(router):
    result = router.cmd(
        'p=$(cat /var/run/frr/bgpd.pid); test -r /proc/$p/stat && '
        'printf "%s " "$p" && awk "{print \\$22}" /proc/$p/stat'
    ).strip()
    assert len(result.split()) == 2, "bgpd process is not running"
    return result


@pytest.fixture
def topology(request):
    extended = request.param
    mode = "extended" if extended else "legacy"
    tgen = Topogen(build_topo, __name__ + "_" + mode)
    tgen.start_topology()
    try:
        for name, router in tgen.routers().items():
            router.load_config(TopoRouter.RD_ZEBRA, str(CWD / name / "zebra.conf"))
            bgp_config = CWD / name / "bgpd.conf"
            if name == "r3" and not extended:
                # Disable capabilities before the first OPEN. Do not toggle an
                # established extended session into the legacy case.
                config = bgp_config.read_text().replace(
                    " neighbor 10.1.9.1 remote-as 65001",
                    " neighbor 10.1.9.1 remote-as 65001\n"
                    " neighbor 10.1.9.1 dont-capability-negotiate",
                )
                bgp_config = Path(tgen.logdir) / "r3-legacy-bgpd.conf"
                bgp_config.write_text(config)
            router.load_config(TopoRouter.RD_BGP, str(bgp_config))
        tgen.start_router()
        yield tgen, extended
    finally:
        tgen.stop_topology()


@pytest.mark.parametrize("topology", [True, False], indirect=True,
                         ids=["extended-control", "legacy-peer"])
def test_large_attribute_replacement(topology):
    tgen, extended = topology
    assert not tgen.routers_have_failure(), tgen.errors
    sender, dut, receiver = (tgen.gears[name] for name in ("r1", "r2", "r3"))

    def sessions():
        for address in ("10.1.1.2", "10.1.9.2"):
            text = dut.vtysh_cmd(f"show bgp neighbors {address}")
            if "BGP state = Established" not in text:
                return text
        return None

    wait_for(sessions, "both DUT sessions Established")
    assert "Extended Message: advertised and received" in dut.vtysh_cmd(
        "show bgp neighbors 10.1.1.2")
    assert ("Extended Message: advertised and received" in dut.vtysh_cmd(
        "show bgp neighbors 10.1.9.2")) == extended
    wait_for(lambda: None if route(receiver).get("paths") else "small route missing",
             "small route advertised before replacement")
    before = identity(dut)

    commands = [
        "set community " + " ".join(f"65101:{i}" for i in range(1, 241)),
        "set large-community " + " ".join(f"65101:1:{i}" for i in range(1, 241)),
        "set extcommunity rt " + " ".join(f"65101:{i}" for i in range(1, 201)),
    ]
    output = sender.vtysh_cmd("\n".join([
        "configure terminal", "route-map BIG_ATTRS permit 10", *commands,
        "exit", "router bgp 65101", "address-family ipv4 unicast",
        "neighbor 10.1.1.1 route-map BIG_ATTRS out", "end",
        "clear bgp 10.1.1.1 soft out",
    ]))
    assert "%" not in output, output
    expected = (240, 240, 200)
    wait_for(lambda: None if attribute_counts(dut) == expected else "attributes missing",
             "DUT receives all attributes over an extended session")
    if extended:
        wait_for(lambda: None if attribute_counts(receiver) == expected else "attributes missing",
                 "extended receiver receives complete attributes")
    else:
        wait_for(lambda: None if not route(receiver).get("paths") else "stale route",
                 "legacy receiver withdraws the previously advertised route")
    time.sleep(3)
    assert identity(dut) == before, "bgpd restarted while encoding the replacement"
    wait_for(sessions, "both DUT sessions remain Established")

    output = sender.vtysh_cmd("\n".join([
        "configure terminal", "router bgp 65101", "address-family ipv4 unicast",
        "no neighbor 10.1.1.1 route-map BIG_ATTRS out", "end",
        "clear bgp 10.1.1.1 soft out",
    ]))
    assert "%" not in output, output
    wait_for(lambda: None if attribute_counts(receiver) == (0, 0, 0) else "recovery missing",
             "receiver recovers after a smaller replacement")
    assert identity(dut) == before
