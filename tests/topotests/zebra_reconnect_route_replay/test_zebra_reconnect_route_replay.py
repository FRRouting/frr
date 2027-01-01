#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_zebra_reconnect_route_replay.py
#
# Copyright (c) 2026 by
# Evelyn0828
#

"""
test_zebra_reconnect_route_replay.py: when zebra restarts while a routing
daemon keeps running, the daemon must replay its already computed/selected
routes to zebra on reconnect, so they are reinstalled without waiting for a
topology change.

r1 originates one distinct prefix into each of OSPF, RIP, IS-IS and BGP and
advertises them to r2 over a shared link:

    [ r1 ] --- r1-eth0 --- sw0 --- r2-eth0 --- [ r2 ]

    r1 stubs:  OSPF 10.0.1.0/24, RIP 10.0.2.0/24, IS-IS 10.0.3.0/24
    r1 BGP network: 10.0.4.0/24

After r2 has installed all four, only zebra is restarted on r2 (the protocol
daemons keep running). The test verifies every prefix is reinstalled in r2's
RIB after zebra comes back, which only happens if each daemon replays its
routes on the zebra reconnect.
"""

import os
import sys
import pytest
from functools import partial

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import kill_router_daemons, start_router_daemons

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.ospfd,
    pytest.mark.ripd,
    pytest.mark.isisd,
]

# prefix -> protocol that should install it on r2
PREFIXES = {
    "10.0.1.0/24": "ospf",
    "10.0.2.0/24": "rip",
    "10.0.3.0/24": "isis",
    "10.0.4.0/24": "bgp",
}


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")

    # Shared link carrying every protocol adjacency.
    sw0 = tgen.add_switch("sw0")
    sw0.add_link(tgen.gears["r1"])
    sw0.add_link(tgen.gears["r2"])

    # r1 stub interfaces, one per IGP prefix (r1-eth1/2/3).
    for i in range(1, 4):
        sw = tgen.add_switch("sw{}".format(i))
        sw.add_link(tgen.gears["r1"])


def setup_module(module):
    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()

    daemons = [
        (TopoRouter.RD_ZEBRA, "zebra.conf"),
        (TopoRouter.RD_OSPF, "ospfd.conf"),
        (TopoRouter.RD_RIP, "ripd.conf"),
        (TopoRouter.RD_ISIS, "isisd.conf"),
        (TopoRouter.RD_BGP, "bgpd.conf"),
    ]
    for rname, router in tgen.routers().items():
        for daemon, fname in daemons:
            router.load_config(daemon, os.path.join(CWD, "{}/{}".format(rname, fname)))

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _route_installed(router, prefix, proto):
    """Return None when prefix is installed on router via proto with a nexthop."""
    output = router.vtysh_cmd("show ip route {} json".format(prefix), isjson=True)
    if not output or prefix not in output:
        return "{} missing from {} RIB".format(prefix, router.name)
    for entry in output[prefix]:
        if entry.get("protocol") != proto:
            continue
        if not entry.get("selected"):
            continue
        for nh in entry.get("nexthops", []):
            if nh.get("ip") and nh.get("active"):
                return None
    return "{} on {} not installed via {}".format(prefix, router.name, proto)


def _all_routes_installed(router):
    for prefix, proto in PREFIXES.items():
        err = _route_installed(router, prefix, proto)
        if err:
            return err
    return None


def _zebra_ifstate_delete_logged(router, ifname):
    """Return None when Zebra has logged an ifstate-induced ADDRESS_DELETE for ifname.

    With debug zebra events, Zebra logs:
      "MESSAGE: ZEBRA_INTERFACE_ADDRESS_DELETE ... on <ifname> (ifstate)"
    when if_uninstall_connected() triggers the update (ifstate=true).
    The '(ifstate)' suffix is added only for ifstate-induced deletes, so its
    presence confirms the new code path was exercised.
    """
    output = router.run(
        "grep -c 'ZEBRA_INTERFACE_ADDRESS_DELETE.*on {ifname} (ifstate)'"
        " /tmp/gearlogdir/zebra.log 2>/dev/null".format(ifname=ifname)
    )
    try:
        if int(output.strip()) > 0:
            return None
    except ValueError:
        pass
    return "No ifstate ADDRESS_DELETE found for {} in {}'s zebra log".format(
        ifname, router.name
    )


def _ospf_ifstate_delete_received(router, ifname):
    """Return None when ospfd has logged an ADDRESS_DELETE for ifname.

    With debug ospf zebra interface, ospfd logs:
      "Zebra: interface <ifname> address delete ..."
    when it receives ZEBRA_INTERFACE_ADDRESS_DELETE.  ospfd does not
    register ZEBRA_CLIENT_SUPPRESS_IFSTATE_ADDR so it must receive
    the notification even on interface DOWN.
    """
    output = router.run(
        "grep -c 'Zebra: interface {ifname} address delete'"
        " /tmp/gearlogdir/ospfd.log 2>/dev/null".format(ifname=ifname)
    )
    try:
        if int(output.strip()) > 0:
            return None
    except ValueError:
        pass
    return "ospfd did not log ADDRESS_DELETE for {} on {}".format(ifname, router.name)


def _bgp_ifstate_delete_not_received(router, ifaddr):
    """Return None when bgpd has NOT logged an ADDRESS_DELETE for ifaddr.

    With debug bgp zebra, bgpd logs "Rx Intf address del ... addr <ifaddr>"
    when it receives a ZEBRA_INTERFACE_ADDRESS_DELETE.  Absence of this line
    after an interface flap confirms the message was suppressed by the
    ZEBRA_CLIENT_SUPPRESS_IFSTATE_ADDR capability.
    """
    output = router.run(
        "grep -c 'Rx Intf address del.*addr {addr}'"
        " /tmp/gearlogdir/bgpd.log 2>/dev/null".format(addr=ifaddr)
    ).strip()
    if not output:
        return "bgpd log missing or unreadable on {}".format(router.name)
    try:
        count = int(output)
    except ValueError:
        return "unexpected grep output '{}' on {}".format(output, router.name)
    if count == 0:
        return None
    return "bgpd unexpectedly received ADDRESS_DELETE for {} on {}".format(
        ifaddr, router.name
    )


def test_converge():
    "All four prefixes must be installed on r2 via their protocols."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    _, result = topotest.run_and_expect(
        partial(_all_routes_installed, r2), None, count=120, wait=1
    )
    assert result is None, "r2 did not install all prefixes initially: {}".format(
        result
    )
    logger.info("r2 initial routes:\n{}".format(r2.vtysh_cmd("show ip route")))


def test_zebra_reconnect_replays_routes():
    "After only zebra restarts on r2, every protocol must replay its routes."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    # Make sure we start from a fully converged state.
    _, result = topotest.run_and_expect(
        partial(_all_routes_installed, r2), None, count=120, wait=1
    )
    assert result is None, "preconditions not met: {}".format(result)

    logger.info("Restarting only zebra on r2 (protocol daemons keep running)")
    kill_router_daemons(tgen, "r2", ["zebra"])
    start_router_daemons(tgen, "r2", ["zebra"])

    # On reconnect each daemon must replay its routes; they should reappear
    # without waiting for a topology change.
    _, result = topotest.run_and_expect(
        partial(_all_routes_installed, r2), None, count=60, wait=1
    )
    assert (
        result is None
    ), "r2 did not get routes replayed after zebra restart: {}".format(result)
    logger.info(
        "r2 routes after zebra restart:\n{}".format(r2.vtysh_cmd("show ip route"))
    )


def test_bgp_suppress_ifstate_addr_capability():
    """
    Verify that ZEBRA_CLIENT_SUPPRESS_IFSTATE_ADDR suppresses ADDRESS_DELETE
    notifications originating from if_uninstall_connected() (interface DOWN).

    When an interface goes DOWN, Zebra calls if_uninstall_connected() which
    sends ZEBRA_INTERFACE_ADDRESS_DELETE for every address.  With the
    capability registered, bgpd must not receive those notifications so that
    bgp->address_hash and bgp->connected_table are not transiently cleared.

    Two debug logs confirm the behavior:
    Two clients exercise the filter:
    - ospfd (not registered): must receive ADDRESS_DELETE — confirmed by
      "Zebra: interface r1-eth0 address delete" in ospfd's log.
    - bgpd (registered ZEBRA_CLIENT_SUPPRESS_IFSTATE_ADDR): must NOT receive
      it — confirmed by absence of "Rx Intf address del" in bgpd's log.
    Zebra's own log confirms the ifstate code path ran via the "(ifstate)"
    suffix on the ADDRESS_DELETE debug line.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Shut r1-eth0.  if_uninstall_connected() fires and calls
    # zebra_interface_address_delete_update(..., ifstate=true).
    logger.info("Shutting r1-eth0 to trigger ifstate ADDRESS_DELETE suppression")
    r1.vtysh_cmd("configure terminal\ninterface r1-eth0\n shutdown\n end")

    # Confirm Zebra logged the ifstate ADDRESS_DELETE — the "(ifstate)" suffix
    # is added only by the if_uninstall_connected() code path.
    _, result = topotest.run_and_expect(
        partial(_zebra_ifstate_delete_logged, r1, "r1-eth0"), None, count=30, wait=1
    )
    assert (
        result is None
    ), "Zebra did not log ifstate ADDRESS_DELETE for r1-eth0: {}".format(result)

    # ospfd does NOT register the capability, so it must receive the
    # ADDRESS_DELETE and log "Zebra: interface r1-eth0 address delete".
    _, result = topotest.run_and_expect(
        partial(_ospf_ifstate_delete_received, r1, "r1-eth0"), None, count=10, wait=1
    )
    assert (
        result is None
    ), "ospfd did not receive ADDRESS_DELETE for r1-eth0: {}".format(result)

    # bgpd registers ZEBRA_CLIENT_SUPPRESS_IFSTATE_ADDR, so it must NOT
    # receive the ADDRESS_DELETE — "Rx Intf address del" must be absent.
    result = _bgp_ifstate_delete_not_received(r1, "10.0.0.1")
    assert result is None, result

    # Restore the interface.
    r1.vtysh_cmd("configure terminal\ninterface r1-eth0\n no shutdown\n end")


def test_shutdown_check_stderr():
    if os.environ.get("TOPOTESTS_CHECK_STDERR") is None:
        pytest.skip("Skipping test for Stderr output and memory leaks")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for router in tgen.routers().values():
        router.stop()
        for daemon in ["zebra", "ospfd", "ripd", "isisd", "bgpd"]:
            log = tgen.net[router.name].getStdErr(daemon)
            if log:
                logger.error("{} {} StdErr Log:\n{}".format(router.name, daemon, log))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
