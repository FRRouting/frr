#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_peer_group_multihop_unnumbered.py
#
# Copyright (c) 2026 by
# NVIDIA Corporation
#

"""
A neighbor on an IPv6 link-local address is never a multihop neighbor.

A peer-group's ebgp-multihop or ttl-security gives the group's TTL to its
members, interface (unnumbered) members included.  A member that peers over its
link-local address is on the link: its BFD session must stay a single-hop
session on the interface, whatever TTL the group gave it, and it must not make
its instance one with a multihop neighbor for graceful restart.  As a multihop
session to a link-local address its BFD session cannot come up.

r1 is the router under test:

   lo 10.0.0.1/32          lo 10.0.0.2/32            lo 10.0.0.3/32
   r1 (AS 65001) --------- r2 (AS 65002) ----------- r3 (AS 65003)
      r1-eth0      r2-eth0     r2-eth1      r3-eth0
      r1-eth1      r2-eth2
      r1-eth2      r2-eth3     192.168.14.0/31
      r1-eth3      r2-eth4     r1-eth3 is in vrf RED
      r1-eth4      r2-eth5

  - peer-group PG (ebgp-multihop, bfd): r1-eth0 (link-local) and 10.0.0.3
    (r3's loopback, two hops away, the numbered control)
  - peer-group PGS (ttl-security hops 1, bfd): r1-eth1 (link-local)
  - peer-group PG4 (ebgp-multihop, bfd): r1-eth2, an interface neighbor on a
    /31, which peers over the derived IPv4 address.  r2 has the same group for
    it: such a member is a multihop neighbor on both routers, as before.
  - vrf RED (bgp graceful-restart), peer-group PGV (ebgp-multihop, bfd):
    r1-eth3 (link-local), the only neighbor of that instance
  - r1-eth4 / r2-eth5: for a neighbor configured by link-local address

r1 starts with the group values in its configuration, so the members are bound
to groups that already have them, as after a restart.

The /31 pair is bound again by the setup, on both routers, once bgpd has the
IPv4 address.  At a start the address can reach bgpd after the neighbor line,
and bgpd keeps the BFD session of such a neighbor in the address family it was
created with and never installs it.  That order is not what this test is
about: test_interface_member_ipv4_address_after_bind has it, with only the
kind of the session checked.

One case binds neighbors on interfaces that do not exist (r1-eth7 to r1-eth9):
they have no session, and the kind of BFD session bgpd keeps for them is what
is checked.
"""

import os
import sys
import json
import time
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import (
    kill_router_daemons,
    required_linux_kernel_version,
    start_router_daemons,
    step,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.bfdd]

NUMBERED = "10.0.0.3"
LL = "r1-eth0"
LL_GTSM = "r1-eth1"
V4 = "r1-eth2"
V4_ADDRESS = "192.168.14.0/31"
V4_NEIGHBOR = "192.168.14.1"
LL_VRF = "r1-eth3"
VRF = "RED"
LLA = ("r1-eth4", "r2-eth5")
# r1 interface -> r2 interface on the same link
R2_IFNAME = {LL: "r2-eth0", LL_GTSM: "r2-eth2", V4: "r2-eth3", LL_VRF: "r2-eth4"}
# r1 interface -> prefix r2 sends over that link only
R2_PREFIX = {LL: "10.2.2.0/24", LL_GTSM: "10.2.3.0/24", LL_VRF: "10.2.5.0/24"}
FRR_RELOAD = "/usr/lib/frr/frr-reload.py"


def build_topo(tgen):
    for rname in ("r1", "r2", "r3"):
        tgen.add_router(rname)

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    for sw in ("s3", "s4", "s5", "s6"):
        switch = tgen.add_switch(sw)
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    result = required_linux_kernel_version("5.0")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for cmd in (
        "ip link add {} type vrf table 1001".format(VRF),
        "ip link set {} up".format(VRF),
        "ip link set {} master {}".format(LL_VRF, VRF),
    ):
        tgen.net["r1"].cmd(cmd)

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()
    _bind_ipv4_member_with_address_known()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _neighbor(router, peer, vrf=None):
    output = json.loads(
        router.vtysh_cmd(
            "show bgp{} neighbors {} json".format(" vrf " + vrf if vrf else "", peer)
        )
    )
    return output.get(peer, {})


def _neighbor_is(router, peer, hops=None, established=True, bfd=None, vrf=None):
    neighbor = _neighbor(router, peer, vrf)
    got = {"established": neighbor.get("bgpState") == "Established"}
    want = {"established": established}
    if hops is not None:
        got["hops"] = neighbor.get("externalBgpNbrMaxHopsAway")
        want["hops"] = hops
    if bfd:
        info = neighbor.get("peerBfdInfo", {})
        got["bfd"] = (info.get("type"), info.get("status"))
        want["bfd"] = (bfd, "Up")
    return None if got == want else "{}: {}, expected {}".format(peer, got, want)


def _bfd_type_is(router, peer, bfd):
    "The kind of BFD session bgpd has for a neighbor, up or not."
    got = _neighbor(router, peer).get("peerBfdInfo", {}).get("type")
    return None if got == bfd else "{}: BFD type {}, expected {}".format(peer, got, bfd)


def _bfd_sessions(address, r2_ifname, multihop, r1_ifname):
    """
    r1 has one BFD session towards this address and it is Up: a single-hop
    session on the interface, or a multihop session.  r2's end of it is Up too.
    """
    tgen = get_topogen()
    r1_sessions = json.loads(tgen.gears["r1"].vtysh_cmd("show bfd peers json"))
    r2_sessions = json.loads(tgen.gears["r2"].vtysh_cmd("show bfd peers json"))

    mine = [s for s in r1_sessions if s.get("peer") == address]
    if multihop:
        remote = [
            s for s in r2_sessions if s.get("multihop") and s.get("local") == address
        ]
    else:
        remote = [s for s in r2_sessions if s.get("interface") == r2_ifname]

    if (
        len(mine) == 1
        and bool(mine[0].get("multihop")) == multihop
        and (multihop or mine[0].get("interface") == r1_ifname)
        and mine[0].get("status") == "up"
        and len(remote) == 1
        and remote[0].get("status") == "up"
    ):
        return None

    def brief(sessions):
        return [
            (s.get("peer"), s.get("interface"), s.get("multihop"), s.get("status"))
            for s in sessions
        ]

    return "BFD towards {}: r1 {}, r2 {}".format(address, brief(mine), brief(remote))


def _bfd_session(ifname, multihop, vrf=None):
    "The BFD session of an interface neighbor of r1, on both routers."
    r1 = get_topogen().gears["r1"]
    address = _neighbor(r1, ifname, vrf).get("bgpNeighborAddr")
    return _bfd_sessions(address, R2_IFNAME[ifname], multihop, ifname)


def _route_from(ifname, vrf=None):
    "r1 has r2's prefix of this link, through this link."
    r1 = get_topogen().gears["r1"]
    prefix = R2_PREFIX[ifname]
    output = json.loads(
        r1.vtysh_cmd(
            "show ip route{} {} json".format(" vrf " + vrf if vrf else "", prefix)
        )
    )
    expected = {
        prefix: [
            {
                "protocol": "bgp",
                "installed": True,
                "nexthops": [{"interfaceName": ifname, "active": True}],
            }
        ]
    }
    return topotest.json_cmp(output, expected)


def _expect(func, message, count=60):
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(message, result)


def _expect_link_local(ifname, message, hops, vrf=None):
    """
    The link-local member is Established, its BFD session is a single-hop
    session on the interface and Up on both routers, and its route is there.
    hops is what 'show bgp neighbors' has for it: its TTL is the group's (the
    hops of ttl-security for such a group).
    """
    r1 = get_topogen().gears["r1"]
    _expect(
        functools.partial(
            _neighbor_is, r1, ifname, hops=hops, bfd="single hop", vrf=vrf
        ),
        "{}: {} is not Established with single-hop BFD Up".format(message, ifname),
    )
    _expect(
        functools.partial(_bfd_session, ifname, False, vrf),
        "{}: no single-hop BFD session Up for {}".format(message, ifname),
    )
    _expect(
        functools.partial(_route_from, ifname, vrf),
        "{}: r1 does not have the route learned on {}".format(message, ifname),
    )


def _expect_ipv4_member_multihop(message, hops):
    "The interface member on the /31 has a multihop BFD session Up on both routers."
    r1 = get_topogen().gears["r1"]
    _expect(
        functools.partial(_neighbor_is, r1, V4, hops=hops, bfd="multi hop"),
        "{}: {} is not Established with multihop BFD Up".format(message, V4),
    )
    assert _neighbor(r1, V4).get("bgpNeighborAddr") == V4_NEIGHBOR
    _expect(
        functools.partial(_bfd_session, V4, True),
        "{}: no multihop BFD session Up for {}".format(message, V4),
    )


def _configure(lines, router="r1", asn=65001):
    config = "configure terminal\nrouter bgp {}\n{}".format(asn, "\n".join(lines))
    return get_topogen().gears[router].vtysh_cmd(config)


def _bind_ipv4_member_with_address_known():
    "Bind the /31 pair again once bgpd has derived the IPv4 address on both routers."
    tgen = get_topogen()
    ends = (
        ("r1", 65001, V4, V4_NEIGHBOR),
        ("r2", 65002, R2_IFNAME[V4], V4_ADDRESS.split("/")[0]),
    )

    def _address_derived():
        for rname, _, ifname, address in ends:
            got = _neighbor(tgen.gears[rname], ifname).get("bgpNeighborAddr")
            if got != address:
                return "{} {}: neighbor address {}".format(rname, ifname, got)
        return None

    _expect(_address_derived, "the /31 neighbors did not get their IPv4 address")
    for action in ("no neighbor", "neighbor"):
        for rname, asn, ifname, _ in ends:
            _configure(
                ["{} {} interface peer-group PG4".format(action, ifname)],
                router=rname,
                asn=asn,
            )


def _refused(output):
    "The lines with which vtysh refused a command."
    return [line for line in output.splitlines() if line.startswith("%")]


def _established_count(router, peer):
    return _neighbor(router, peer).get("connectionsEstablished")


def _opens_sent(router, peer):
    return _neighbor(router, peer).get("messageStats", {}).get("opensSent")


def _expect_more(func, before, message):
    "A counter has grown: the event it counts has happened."

    def _grown():
        now = func()
        return None if now > before else "{} (was {})".format(now, before)

    _expect(_grown, message)


def _reset_session(router, peer, message):
    "Reset a session and wait until r1 has it Established again."
    r1 = get_topogen().gears["r1"]
    r1_peer = peer
    if router.name != "r1":
        r1_peer = {v: k for k, v in R2_IFNAME.items()}[peer]
    before = _established_count(r1, r1_peer)
    router.vtysh_cmd("clear bgp {}".format(peer))
    _expect_more(
        functools.partial(_established_count, r1, r1_peer),
        before,
        "{}: {} did not come up again".format(message, r1_peer),
    )


def _stays_down(router, peer, established_before, message, seconds=10):
    """
    For this long this end of the session is not Established and has not
    counted another establishment: the session is being kept down, not just
    reset.  It is the end with ttl-security that is asked.  The other end is
    not: it was seen Established on its own side while this one was not.
    """
    for _ in range(seconds):
        result = _neighbor_is(router, peer, established=False)
        assert result is None, "{}: {}".format(message, result)
        now = _established_count(router, peer)
        assert now == established_before, "{}: established {} -> {}".format(
            message, established_before, now
        )
        time.sleep(1)


def _set_group_multihop(hops):
    """
    Bring PG to this ebgp-multihop (None: no ebgp-multihop) and wait until the
    numbered member has followed.
    """
    r1 = get_topogen().gears["r1"]
    if hops is None:
        _configure(["no neighbor PG ebgp-multihop"])
        _expect(
            functools.partial(_neighbor_is, r1, NUMBERED, hops=1, established=False),
            "the numbered member did not lose the group's ebgp-multihop",
        )
    else:
        _configure(["neighbor PG ebgp-multihop {}".format(hops)])
        _expect(
            functools.partial(_neighbor_is, r1, NUMBERED, hops=hops, bfd="multi hop"),
            "the numbered member did not come up with ebgp-multihop {}".format(hops),
        )


def _running_config():
    "r1's running configuration as a file could hold it."
    lines = get_topogen().gears["r1"].vtysh_cmd("show running-config").splitlines()
    start = lines.index("Current configuration:") + 1
    return [line for line in lines[start:] if line != "end"]


def _frr_reload(lines, name):
    "Reload r1 to these configuration lines; the output of the tool."
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    path = os.path.join(tgen.logdir, "r1", "reload_{}.conf".format(name))
    with open(path, "w") as conf:
        conf.write("\n".join(lines) + "\n")

    vtysh = r1.net.cmd_nostatus("command -v vtysh").strip()
    rc, out, err = r1.net.cmd_status(
        "{} --reload --stdout --debug --bindir {} {}".format(
            FRR_RELOAD, os.path.dirname(vtysh), path
        ),
        warn=False,
    )
    output = (out or "") + (err or "")
    assert rc == 0 and "reload failed" not in output, "frr-reload {}: rc {}: {}".format(
        name, rc, output
    )
    assert "cannot be configured together" not in output, output
    return output


def _link_local_address(router, ifname):
    "The IPv6 link-local address of an interface."
    output = json.loads(router.vtysh_cmd("show interface {} json".format(ifname)))
    for address in output[ifname].get("ipAddresses", []):
        if address["address"].startswith("fe80:"):
            return address["address"].split("/")[0]
    return None


def test_link_local_member_of_multihop_group():
    "At start the group has ebgp-multihop 5 before its members are bound."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("The numbered member takes the group's ebgp-multihop")
    _expect(
        functools.partial(_neighbor_is, r1, NUMBERED, hops=5, bfd="multi hop"),
        "the numbered member did not come up with the group's ebgp-multihop",
    )

    step("The link-local member has the group's TTL and a single-hop BFD session")
    _expect_link_local(LL, "after the start", hops=5)


def test_link_local_member_of_ttl_security_group():
    "At start the group has ttl-security hops 1 before its member is bound."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("The link-local member of the ttl-security group has single-hop BFD Up")
    _expect_link_local(LL_GTSM, "after the start", hops=1)


def test_link_local_member_in_vrf():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("The link-local member of a multihop group in a VRF has single-hop BFD Up")
    _expect_link_local(LL_VRF, "after the start", hops=3, vrf=VRF)


def test_interface_member_on_ipv4_stays_multihop():
    "An interface neighbor on a /31 peers over IPv4: it takes the group's value."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("The interface member on the /31 is a multihop neighbor on both routers")
    _expect_ipv4_member_multihop("after the start", hops=3)

    step("The same after a reset of its session")
    _reset_session(r1, V4, "the /31 member")
    _expect_ipv4_member_multihop("after a reset of the session", hops=3)

    step("The same after the group's value changes on both routers")
    for hops in (4, 3):
        _configure(["neighbor PG4 ebgp-multihop {}".format(hops)])
        _configure(
            ["neighbor PG4 ebgp-multihop {}".format(hops)], router="r2", asn=65002
        )
        _expect_ipv4_member_multihop(
            "with ebgp-multihop {} on both routers".format(hops), hops=hops
        )


def test_interface_member_ipv4_address_after_bind():
    """
    The interface neighbor is bound while its port has no IPv4 address and the
    /31 is added afterwards: the kind of its BFD session follows the address
    it peers over.  (Whether that session comes up in this order is not
    checked: its address family is the one it was created with.)
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _expect_ipv4_member_multihop("before", hops=3)

    step("Bind the interface neighbor again while its port has no IPv4 address")
    _configure(["no neighbor {} interface peer-group PG4".format(V4)])
    r1.vtysh_cmd(
        "configure terminal\ninterface {}\nno ip address {}".format(V4, V4_ADDRESS)
    )
    _configure(["neighbor {} interface peer-group PG4".format(V4)])
    _expect(
        functools.partial(_bfd_type_is, r1, V4, "single hop"),
        "an interface neighbor without IPv4 address in a multihop group",
    )

    step("Add the /31: the neighbor peers over IPv4 and is a multihop neighbor")
    r1.vtysh_cmd(
        "configure terminal\ninterface {}\nip address {}".format(V4, V4_ADDRESS)
    )
    _expect(
        functools.partial(_neighbor_is, r1, V4, hops=3),
        "{} did not come up over IPv4".format(V4),
    )
    assert _neighbor(r1, V4).get("bgpNeighborAddr") == V4_NEIGHBOR
    _expect(
        functools.partial(_bfd_type_is, r1, V4, "multi hop"),
        "an interface neighbor whose IPv4 address came after the bind",
    )

    step("Bound with the address known, the multihop BFD session is Up again")
    _configure(["no neighbor {} interface peer-group PG4".format(V4)])
    _configure(["neighbor {} interface peer-group PG4".format(V4)])
    _expect_ipv4_member_multihop("bound with the /31 on the port", hops=3)


def test_group_multihop_unset():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _set_group_multihop(5)
    _expect_link_local(LL, "with ebgp-multihop 5 on the group", hops=5)

    step("Remove ebgp-multihop from the peer-group: the numbered member goes down")
    _set_group_multihop(None)

    step("The link-local member is up with single-hop BFD")
    _expect_link_local(LL, "after the unset", hops=1)


def test_group_multihop_set():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _set_group_multihop(None)
    _expect_link_local(LL, "without ebgp-multihop on the group", hops=1)

    step("Set ebgp-multihop 5 on the peer-group: the numbered member comes up")
    _set_group_multihop(5)

    step("The link-local member has the group's TTL and single-hop BFD Up")
    _expect_link_local(LL, "after the set", hops=5)


def test_group_multihop_change():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _set_group_multihop(5)
    before = _established_count(r1, NUMBERED)

    step("Change the group's ebgp-multihop from 5 to 4: the numbered member is reset")
    _set_group_multihop(4)
    after = _established_count(r1, NUMBERED)
    assert after > before, "the numbered member was not reset: {} -> {}".format(
        before, after
    )

    step("The link-local member has the group's TTL and single-hop BFD Up")
    _expect_link_local(LL, "after the change", hops=4)

    step("The running configuration has the value on the group only")
    running = _running_config()
    assert " neighbor PG ebgp-multihop 4" in running, running
    assert not [l for l in running if "{} ebgp-multihop".format(LL) in l], running


def test_link_local_member_session_flap():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _set_group_multihop(4)
    _expect_link_local(LL, "before the resets", hops=4)

    for rname, peer in (("r1", LL), ("r2", R2_IFNAME[LL])):
        step("Reset the session of the link-local member on {}".format(rname))
        _reset_session(tgen.gears[rname], peer, "the link-local member")
        _expect_link_local(LL, "after a reset on {}".format(rname), hops=4)


def test_link_local_member_own_multihop_commands():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _set_group_multihop(4)

    step("ebgp-multihop on the interface neighbor itself is refused as before")
    output = _configure(["neighbor {} ebgp-multihop 7".format(LL)])
    assert _refused(output), output

    step("'no neighbor <interface> ebgp-multihop' is no error and changes nothing")
    output = _configure(["no neighbor {} ebgp-multihop".format(LL)])
    assert not _refused(output), output
    _expect_link_local(LL, "after the member's own commands", hops=4)


def test_link_local_member_bound_at_run_time():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _set_group_multihop(4)

    step("Remove the link-local member from the peer-group")
    _configure(["no neighbor {} interface peer-group PG".format(LL)])

    def _gone():
        output = json.loads(r1.vtysh_cmd("show bgp neighbors {} json".format(LL)))
        return None if LL not in output else "still there"

    _expect(_gone, "{} was not removed".format(LL))

    step("Bind it again to the group, which has ebgp-multihop 4")
    _configure(["neighbor {} interface peer-group PG".format(LL)])
    _expect_link_local(LL, "after the bind at run time", hops=4)


def test_group_ttl_security_removed_and_set():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    r2_ifname = R2_IFNAME[LL_GTSM]
    _expect_link_local(LL_GTSM, "with ttl-security on the group", hops=1)

    step("Remove ttl-security from r1's group only: r2 still wants TTL 255")
    established = _established_count(r2, r2_ifname)
    opens = _opens_sent(r1, LL_GTSM)
    _configure(["no neighbor PGS ttl-security hops 1"])
    _expect(
        functools.partial(_neighbor_is, r2, r2_ifname, established=False),
        "{} is still Established without ttl-security on r1".format(r2_ifname),
    )
    _expect_more(
        functools.partial(_opens_sent, r1, LL_GTSM),
        opens,
        "r1 did not try to open a session without ttl-security",
    )
    _stays_down(r2, r2_ifname, established, "r1 without ttl-security, r2 with it")

    step("Set it again while the member is bound: the session comes back")
    _configure(["neighbor PGS ttl-security hops 1"])
    _expect_link_local(LL_GTSM, "after ttl-security was set at run time", hops=1)

    step("Remove ttl-security on r2 only: r1 must not accept its TTL 1")
    established = _established_count(r1, LL_GTSM)
    opens = _opens_sent(r2, r2_ifname)
    _configure(
        ["no neighbor {} ttl-security hops 1".format(r2_ifname)], router="r2", asn=65002
    )
    r2.vtysh_cmd("clear bgp {}".format(r2_ifname))
    _expect(
        functools.partial(_neighbor_is, r1, LL_GTSM, established=False),
        "{} is still Established after the reset on r2".format(LL_GTSM),
    )
    _expect_more(
        functools.partial(_opens_sent, r2, r2_ifname),
        opens,
        "r2 did not try to open a session without ttl-security",
    )
    _stays_down(r1, LL_GTSM, established, "r2 without ttl-security, r1 with it")

    step("With ttl-security on r2 again the session comes back")
    _configure(
        ["neighbor {} ttl-security hops 1".format(r2_ifname)], router="r2", asn=65002
    )
    r2.vtysh_cmd("clear bgp {}".format(r2_ifname))
    _expect_link_local(LL_GTSM, "after ttl-security was set on r2 again", hops=1)

    step("A numbered member of the ttl-security group is a multihop neighbor as before")
    _configure(["neighbor 192.0.2.99 peer-group PGS"])
    _expect(
        functools.partial(_bfd_type_is, r1, "192.0.2.99", "multi hop"),
        "a numbered member of the ttl-security group",
    )
    _configure(["no neighbor 192.0.2.99"])


def _bind_to_ttl_security_group_again():
    "A member bound after the group got ttl-security, whatever ran before."
    _configure(["no neighbor {} interface peer-group PGS".format(LL_GTSM)])
    _configure(["neighbor {} interface peer-group PGS".format(LL_GTSM)])
    _expect_link_local(LL_GTSM, "bound to the ttl-security group", hops=1)


def test_ttl_security_member_no_commands():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Bind the link-local member to the ttl-security group again")
    _bind_to_ttl_security_group_again()

    step("The 'no' forms of both commands on the member are no error")
    for line in ("ebgp-multihop", "ttl-security hops 1"):
        output = _configure(["no neighbor {} {}".format(LL_GTSM, line)])
        assert not _refused(output), output
    _expect_link_local(LL_GTSM, "after the 'no' commands", hops=1)


def test_ttl_security_member_reload():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    rc, _, _ = r1.net.cmd_status("test -f {}".format(FRR_RELOAD), warn=False)
    if rc != 0:
        pytest.skip("{} is not installed".format(FRR_RELOAD))

    step("Bind the link-local member to the ttl-security group again")
    _bind_to_ttl_security_group_again()

    step("Reload to the running configuration: no error")
    _frr_reload(_running_config(), "same")
    _expect_link_local(LL_GTSM, "after a reload to the running configuration", hops=1)

    step("The member's own ttl-security, other than the group's, is written")
    _configure(
        [
            "neighbor PGS ttl-security hops 2",
            "neighbor {} ttl-security hops 1".format(LL_GTSM),
        ]
    )
    member_line = " neighbor {} ttl-security hops 1".format(LL_GTSM)
    running = _running_config()
    assert member_line in running, running

    step("Reload to a configuration without that line: it is removed, no error")
    output = _frr_reload(
        [line for line in running if line != member_line], "no_member_line"
    )
    assert "no" + member_line in output, output
    assert member_line not in _running_config()
    _expect_link_local(
        LL_GTSM, "after the reload that removed the member's line", hops=2
    )

    _configure(["neighbor PGS ttl-security hops 1"])


def test_interface_member_bind_orders():
    "The neighbors of this case are on interfaces that do not exist: no session."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("An interface neighbor that was iBGP is bound to a group with another AS")
    _configure(
        [
            "neighbor PGA peer-group",
            "neighbor PGA remote-as 65099",
            "neighbor PGA ebgp-multihop 3",
            "neighbor PGA bfd",
            "neighbor r1-eth9 interface remote-as 65001",
            "neighbor r1-eth9 peer-group PGA",
        ]
    )
    _expect(
        functools.partial(_bfd_type_is, r1, "r1-eth9", "single hop"),
        "an interface neighbor that was iBGP before the bind",
    )

    step("An interface neighbor is bound to a group with an AS number")
    _configure(["neighbor r1-eth8 interface peer-group PGA"])
    _expect(
        functools.partial(_bfd_type_is, r1, "r1-eth8", "single hop"),
        "an interface member of a group with an AS number",
    )

    step("A group without remote-as: the member gets its remote-as after the bind")
    _configure(
        [
            "neighbor PGN peer-group",
            "neighbor PGN ebgp-multihop 3",
            "neighbor PGN bfd",
            "neighbor r1-eth7 interface peer-group PGN",
            "neighbor r1-eth7 interface remote-as external",
        ]
    )
    _expect(
        functools.partial(_bfd_type_is, r1, "r1-eth7", "single hop"),
        "an interface member of a group without remote-as",
    )

    _configure(
        [
            "no neighbor r1-eth7 interface",
            "no neighbor r1-eth8 interface",
            "no neighbor r1-eth9 interface",
            "no neighbor PGN peer-group",
            "no neighbor PGA peer-group",
        ]
    )


def test_link_local_address_neighbor():
    "A neighbor configured by link-local address with 'interface' is on the link."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    _set_group_multihop(4)
    r1_address = _link_local_address(r1, LLA[0])
    r2_address = _link_local_address(r2, LLA[1])
    assert r1_address and r2_address, (r1_address, r2_address)

    step("A neighbor by link-local address in the multihop group, r2 a plain neighbor")
    _configure(
        [
            "neighbor {} peer-group PG".format(r2_address),
            "neighbor {} interface {}".format(r2_address, LLA[0]),
        ]
    )
    _configure(
        [
            "neighbor {} remote-as external".format(r1_address),
            "neighbor {} interface {}".format(r1_address, LLA[1]),
            "neighbor {} timers 3 9".format(r1_address),
            "neighbor {} timers connect 1".format(r1_address),
            "neighbor {} bfd profile relaxed".format(r1_address),
            "address-family ipv4 unicast",
            "neighbor {} route-map NONE out".format(r1_address),
        ],
        router="r2",
        asn=65002,
    )
    _expect(
        functools.partial(_neighbor_is, r1, r2_address, hops=4, bfd="single hop"),
        "the neighbor by link-local address is not Established with single-hop BFD Up",
    )
    _expect(
        functools.partial(_bfd_sessions, r2_address, LLA[1], False, LLA[0]),
        "no single-hop BFD session Up for the neighbor by link-local address",
    )

    _configure(["no neighbor {}".format(r2_address)])
    _configure(["no neighbor {}".format(r1_address)], router="r2", asn=65002)
    _expect_link_local(
        LL, "after the neighbor by link-local address was removed", hops=4
    )


def test_ibgp_interface_member_takes_group_ttl():
    "An iBGP interface member is not concerned: it takes the group's TTL 255."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    ifname = "r1-eth9"

    step("Bind an interface neighbor to an iBGP peer-group")
    _configure(
        [
            "neighbor PGI peer-group",
            "neighbor PGI remote-as internal",
            "neighbor {} interface peer-group PGI".format(ifname),
        ]
    )

    def _hops():
        hops = _neighbor(r1, ifname).get("internalBgpNbrMaxHopsAway")
        return None if hops == 255 else "internalBgpNbrMaxHopsAway {}".format(hops)

    _expect(_hops, "the iBGP interface member does not have TTL 255")

    _configure(
        [
            "no neighbor {} interface peer-group PGI".format(ifname),
            "no neighbor PGI peer-group",
        ]
    )


def test_graceful_restart_tier_of_link_local_member():
    """
    bgpd of r1 restarts as a restarting speaker.  The instance of vrf RED has
    graceful restart and its only neighbor is the link-local member of a
    multihop group: the instance has no multihop neighbor, so no second tier
    of the select deferral.  The last case: r1 is on its start-up
    configuration again after it.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _expect(
        functools.partial(_neighbor_is, r1, LL_VRF, vrf=VRF),
        "{} is not Established".format(LL_VRF),
    )

    step("Restart bgpd on r1 gracefully")
    kill_router_daemons(tgen, "r1", ["bgpd"], save_config=False)
    saved_opts = r1.net.daemons_options.get("bgpd", "")
    r1.net.daemons_options["bgpd"] = "{} -K".format(saved_opts).strip()
    try:
        start_router_daemons(tgen, "r1", ["bgpd"])
    finally:
        r1.net.daemons_options["bgpd"] = saved_opts
    r1.cmd("vtysh -f {}".format(os.path.join(CWD, "r1/frr.conf")))

    def _started_gracefully():
        output = json.loads(r1.vtysh_cmd("show bgp router json"))
        return topotest.json_cmp(output, {"bgpStartedGracefully": True})

    _expect(_started_gracefully, "bgpd of r1 did not start gracefully")
    _expect(
        functools.partial(_neighbor_is, r1, LL_VRF, vrf=VRF),
        "{} is not Established after the graceful restart".format(LL_VRF),
    )

    step("The instance has no multihop neighbor for graceful restart")
    output = json.loads(
        r1.vtysh_cmd(
            "show bgp vrf {} neighbors {} graceful-restart json".format(VRF, LL_VRF)
        )
    )
    info = output[LL_VRF]["gracefulRestartInfo"]
    timers = info["ipv4Unicast"]["timers"]
    assert info["localGrMode"].startswith("Restart"), info
    assert "selectionDeferralTimer" in timers, info
    assert "selectionDeferralTier2Timer" not in timers, info

    _expect_link_local(LL_VRF, "after the graceful restart", hops=3, vrf=VRF)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
