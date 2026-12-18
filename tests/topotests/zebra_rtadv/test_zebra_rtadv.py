#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""Test zebra router-advertisement interface lifecycle handling."""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import common_config, topotest
from lib.topogen import Topogen


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1")}, request.module.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.load_frr_config()
    tgen.start_router()

    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip("skipped because of previous test failure")


def _wait_interface_live(r1, ifname):
    expected = {ifname: {"pseudoInterface": False}}
    ok = topotest.router_json_cmp_retry(
        r1, "show interface {} json".format(ifname), expected, False, 30
    )
    assert ok, "zebra did not learn the test interface"


def _wait_interface_preconfigured(r1, ifname):
    expected = {ifname: {"pseudoInterface": True}}
    ok = topotest.router_json_cmp_retry(
        r1, "show interface {} json".format(ifname), expected, False, 30
    )
    assert ok, "pre-configured interface not present in zebra"


def _wait_interface_pseudo(r1, ifname):
    expected = {ifname: {"pseudoInterface": True}}
    ok = topotest.router_json_cmp_retry(
        r1, "show interface {} json".format(ifname), expected, False, 30
    )
    assert ok, "zebra did not clear the test interface's ifindex"


def _wait_interface_down(r1, ifname):
    expected = {ifname: {"administrativeStatus": "down"}}
    ok = topotest.router_json_cmp_retry(
        r1, "show interface {} json".format(ifname), expected, False, 30
    )
    assert ok, "test interface did not go administratively down"


def _enable_ra(r1, ifname, interval_msec=None):
    commands = ["configure terminal", "interface {}".format(ifname)]
    if interval_msec is not None:
        commands.append("ipv6 nd ra-interval msec {}".format(interval_msec))
    commands.append("no ipv6 nd suppress-ra")
    r1.vtysh_cmd("\n".join(commands))


def _ra_interface_listed(r1, ifname):
    output = r1.vtysh_cmd("show ipv6 nd ra-interfaces")
    return ifname in output


def _ra_events_active(r1, ifname):
    output = r1.vtysh_cmd("show ipv6 nd ra-interfaces")
    active_interfaces = output.split("  Interfaces(msec):", 1)[0]
    return any(line.strip() == ifname for line in active_interfaces.splitlines())


def _wait_ra_armed(r1, ifname):
    ok, _ = topotest.run_and_expect(
        lambda: _ra_events_active(r1, ifname),
        True,
        count=30,
        wait=1,
    )
    assert ok, "RA events did not start on {}".format(ifname)


def _wait_ra_stopped(r1, ifname):
    ok, _ = topotest.run_and_expect(
        lambda: not _ra_interface_listed(r1, ifname),
        True,
        count=30,
        wait=1,
    )
    assert ok, "interface {} still listed in ra-interfaces".format(ifname)


def _wait_ra_events_stopped(r1, ifname):
    ok, _ = topotest.run_and_expect(
        lambda: not _ra_events_active(r1, ifname),
        True,
        count=30,
        wait=1,
    )
    assert ok, "RA events still active on {}".format(ifname)


def _cleanup_inactive_interface(r1, ifname):
    output = r1.vtysh_cmd("configure terminal\nno interface {}".format(ifname))
    assert "%" not in output, "failed to remove the inactive test interface"


def test_rtadv_delete_up_interface_with_ra(tgen):
    """Delete an operative interface that is armed in the RA wheel."""
    r1 = tgen.gears["r1"]
    ifname = "ra-up-del"

    common_config.create_interface_in_kernel(tgen, "r1", ifname, check=True)
    _wait_interface_live(r1, ifname)

    _enable_ra(r1, ifname)
    _wait_ra_armed(r1, ifname)

    common_config.delete_interface_in_kernel(tgen, "r1", ifname)
    _wait_interface_pseudo(r1, ifname)
    _wait_ra_stopped(r1, ifname)
    _cleanup_inactive_interface(r1, ifname)


def test_rtadv_delete_down_interface_with_ra(tgen):
    """RTM_DELLINK on a down interface with RA armed and no if_down()."""
    r1 = tgen.gears["r1"]
    ifname = "ra-down-del"

    common_config.create_interface_in_kernel(tgen, "r1", ifname, up=False, check=True)
    _wait_interface_live(r1, ifname)

    _enable_ra(r1, ifname)
    _wait_ra_armed(r1, ifname)

    common_config.delete_interface_in_kernel(tgen, "r1", ifname)
    _wait_interface_pseudo(r1, ifname)
    _wait_ra_stopped(r1, ifname)
    _cleanup_inactive_interface(r1, ifname)


def test_rtadv_delete_after_admin_down(tgen):
    """Delete after if_down() already drained RA via rtadv_stop_ra()."""
    r1 = tgen.gears["r1"]
    ifname = "ra-ifdown-del"

    common_config.create_interface_in_kernel(tgen, "r1", ifname, check=True)
    _wait_interface_live(r1, ifname)

    _enable_ra(r1, ifname)
    _wait_ra_armed(r1, ifname)

    common_config.shutdown_bringup_interface_in_kernel(
        tgen, "r1", ifname, ifaceaction=False, check=True
    )
    _wait_ra_stopped(r1, ifname)

    common_config.delete_interface_in_kernel(tgen, "r1", ifname)
    _wait_interface_pseudo(r1, ifname)
    _wait_ra_stopped(r1, ifname)
    _cleanup_inactive_interface(r1, ifname)


def test_rtadv_delete_after_admin_down_with_msec_interval(tgen):
    """Verify RA stays stopped after deleting the interface."""
    r1 = tgen.gears["r1"]
    ifname = "ra-ms-down-del"

    common_config.create_interface_in_kernel(tgen, "r1", ifname, check=True)
    _wait_interface_live(r1, ifname)

    _enable_ra(r1, ifname, interval_msec=100)
    _wait_ra_armed(r1, ifname)

    common_config.shutdown_bringup_interface_in_kernel(
        tgen, "r1", ifname, ifaceaction=False, check=True
    )
    _wait_interface_down(r1, ifname)
    _wait_ra_events_stopped(r1, ifname)

    common_config.delete_interface_in_kernel(tgen, "r1", ifname)
    _wait_interface_pseudo(r1, ifname)
    _wait_ra_events_stopped(r1, ifname)
    _cleanup_inactive_interface(r1, ifname)


def test_rtadv_preconfigured_ifindex_promotion(tgen):
    """IFINDEX_INTERNAL promotion must not pre-start RA; if_up() arms the wheel."""
    r1 = tgen.gears["r1"]
    ifname = "ra-preconf"

    _enable_ra(r1, ifname)
    _wait_interface_preconfigured(r1, ifname)
    assert not _ra_interface_listed(
        r1, ifname
    ), "RA must not start before the kernel assigns an ifindex"

    common_config.create_interface_in_kernel(tgen, "r1", ifname, check=True)
    _wait_interface_live(r1, ifname)
    _wait_ra_armed(r1, ifname)

    common_config.delete_interface_in_kernel(tgen, "r1", ifname)
    _wait_interface_pseudo(r1, ifname)
    _wait_ra_stopped(r1, ifname)
    _cleanup_inactive_interface(r1, ifname)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
