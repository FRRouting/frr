#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Check that bgpd warns about local-as with a member of the confederation.

r1 is in the member AS 65001 of the confederation 65000. The member AS 65002
is a confederation peer, and 65100 is outside of the confederation.

The warning must not depend on the order of the commands, and the
configuration must be kept.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

WARNING = "local-as is not supported with {}, its AS {} is a member"


def build_topo(tgen):
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def configure(*commands):
    "Run the commands under router bgp, and return what vtysh shows."
    return (
        get_topogen()
        .gears["r1"]
        .vtysh_cmd("configure terminal\nrouter bgp 65001\n" + "\n".join(commands))
    )


def running_config():
    return get_topogen().gears["r1"].vtysh_cmd("show running-config bgpd")


@pytest.mark.parametrize(
    "options",
    ["", " no-prepend", " no-prepend replace-as", " no-prepend replace-as dual-as"],
)
def test_local_as_with_a_member(options):
    "Each form of local-as shows the warning, and is kept."
    command = "neighbor 192.168.1.2 local-as 65102" + options
    output = configure(command)
    assert WARNING.format("192.168.1.2", 65002) in output
    assert command + "\n" in running_config()

    configure("no neighbor 192.168.1.2 local-as")


def test_local_as_with_a_peer_outside():
    "A peer outside of the confederation has no warning."
    output = configure("neighbor 192.168.1.3 local-as 65102")
    assert "local-as is not supported" not in output
    assert "neighbor 192.168.1.3 local-as 65102" in running_config()

    configure("no neighbor 192.168.1.3 local-as")


def test_local_as_before_the_confederation():
    "The warning comes when the confederation is configured after local-as."
    output = configure(
        "no bgp confederation peers 65002",
        "neighbor 192.168.1.2 local-as 65102",
    )
    assert "local-as is not supported" not in output
    output = configure("bgp confederation peers 65002")
    assert WARNING.format("192.168.1.2", 65002) in output

    configure("no bgp confederation identifier")
    output = configure("bgp confederation identifier 65000")
    assert WARNING.format("192.168.1.2", 65002) in output

    configure("no neighbor 192.168.1.2 local-as")


def test_remote_as_after_local_as():
    "The warning comes when remote-as changes to a member AS."
    configure("neighbor 192.168.1.3 local-as 65102")
    output = configure("neighbor 192.168.1.3 remote-as 65002")
    assert WARNING.format("192.168.1.3", 65002) in output

    configure(
        "no neighbor 192.168.1.3 local-as", "neighbor 192.168.1.3 remote-as 65100"
    )


def test_local_as_from_a_peer_group():
    "The warning names the members, or the peer-group if it has the remote-as."
    configure("neighbor PG peer-group")
    output = configure("neighbor PG local-as 65102")
    assert "local-as is not supported" not in output

    output = configure("neighbor 192.168.1.2 peer-group PG")
    assert WARNING.format("192.168.1.2", 65002) in output

    configure("no neighbor PG local-as")
    output = configure("neighbor PG local-as 65102")
    assert WARNING.format("192.168.1.2", 65002) in output

    configure("neighbor PG2 peer-group", "neighbor PG2 remote-as 65002")
    output = configure("neighbor PG2 local-as 65102")
    assert WARNING.format("PG2", 65002) in output

    configure(
        "no neighbor PG2 peer-group",
        "no neighbor 192.168.1.2 peer-group PG",
        "no neighbor PG peer-group",
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
