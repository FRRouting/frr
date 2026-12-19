#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_yang_remote_as_change.py
#
# Copyright (c) 2026 by Nvidia Corporation
# Donald Sharp
#

"""
Remote-as changes and their side effects under whole-batch commits:

- A remote-as change that makes a peer eBGP drops route-reflector-client
  from the configuration, as classic peer_as_change() clears the flag, and
  the saved configuration loads again.
- Whether a remote-as overrides a peer-group's is kept in the candidate
  (remote-as-explicit). A rejected batch leaves nothing behind for a later
  commit.
- Group members created while a "bgp default ... capability" was on keep
  the capability when the default is turned off.
- "neighbor X ip-transparent" without update-source is refused.
- A peer-group remote-as command that changes nothing leaves members'
  own remote-as in place.
- route-reflector-client followed by a bind to an eBGP group, in one
  batch, drops the client flag so the batch loads.
- "no neighbor X capability dynamic" on a member created under the
  default clears that override. A member created before the default,
  with the default toggled in one batch, stays off.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    tgen.add_router("r1")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _r1():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def _batch(r1, lines, raises=True):
    "Apply one vtysh -f batch under router bgp 65000."
    return r1.vtysh_multicmd(
        "router bgp 65000\n" + "\n".join(lines) + "\n",
        pretty_output=False,
        raises=raises,
    )


def _rejected(r1, lines):
    with pytest.raises(subprocess.CalledProcessError):
        _batch(r1, lines)


def _bgp_block(r1):
    "The router bgp 65000 block of show running-config."
    out = []
    inside = False
    for line in r1.vtysh_cmd("show running-config").splitlines():
        if line == "router bgp 65000":
            inside = True
        if inside:
            out.append(line)
            if line == "exit":
                break
    return out


def _neighbor(r1, addr):
    output = json.loads(r1.vtysh_cmd("show bgp neighbors {} json".format(addr)))
    return output.get(addr, {})


def _remote_as(r1, addr):
    return _neighbor(r1, addr).get("remoteAs")


def test_rr_client_dropped_when_peer_turns_ebgp():
    "remote-as to eBGP drops route-reflector-client, for a neighbor and a group"
    r1 = _r1()

    _batch(
        r1,
        [
            " neighbor 10.0.2.1 remote-as 65000",
            " neighbor PGS peer-group",
            " neighbor PGS remote-as 65000",
            " neighbor 10.0.2.4 peer-group PGS",
            " address-family ipv4 unicast",
            "  neighbor 10.0.2.1 route-reflector-client",
            "  neighbor PGS route-reflector-client",
            " exit-address-family",
        ],
    )
    _batch(
        r1,
        [
            " neighbor 10.0.2.1 remote-as 65001",
            " neighbor PGS remote-as 65009",
        ],
    )

    block = _bgp_block(r1)
    assert not [l for l in block if "route-reflector-client" in l], block
    af = _neighbor(r1, "10.0.2.1").get("addressFamilyInfo", {}).get("ipv4Unicast", {})
    assert not af.get("routeReflectorClient"), af

    # The saved configuration loads again.
    _batch(r1, block[1:-1])


def test_rejected_batch_leaves_no_override():
    "A rejected batch does not make a later remote-as an override"
    r1 = _r1()

    _rejected(
        r1,
        [
            " neighbor 10.0.5.1 remote-as 1",
            " neighbor 10.0.5.1 remote-as 2",
            " neighbor 10.0.5.9 remote-as 65009",
            " neighbor 10.0.5.9 local-as 65000",
        ],
    )
    _batch(
        r1,
        [
            " neighbor PG5 peer-group",
            " neighbor PG5 remote-as 65009",
            " neighbor 10.0.5.1 remote-as 3",
            " neighbor 10.0.5.1 peer-group PG5",
        ],
    )
    assert _remote_as(r1, "10.0.5.1") == 65009
    assert " neighbor 10.0.5.1 remote-as 3" not in _bgp_block(r1)

    _batch(r1, [" neighbor 10.0.6.1 remote-as 6"])
    _rejected(
        r1,
        [
            " neighbor 10.0.6.1 remote-as 6",
            " neighbor 10.0.6.9 remote-as 65009",
            " neighbor 10.0.6.9 local-as 65000",
        ],
    )
    _batch(
        r1,
        [
            " neighbor PG6 peer-group",
            " neighbor PG6 remote-as 65009",
            " neighbor 10.0.6.1 peer-group PG6",
        ],
    )
    assert _remote_as(r1, "10.0.6.1") == 65009
    assert " neighbor 10.0.6.1 remote-as 6" not in _bgp_block(r1)


def test_explicit_remote_as_kept():
    "remote-as typed on an existing neighbor overrides the group, like classic"
    r1 = _r1()

    # Typed twice in one batch.
    _batch(
        r1,
        [
            " neighbor 10.0.7.1 remote-as 1",
            " neighbor 10.0.7.1 remote-as 2",
            " neighbor PG7 peer-group",
            " neighbor PG7 remote-as 65009",
            " neighbor 10.0.7.1 peer-group PG7",
        ],
    )
    assert _remote_as(r1, "10.0.7.1") == 2

    # Retyped, unchanged, on a running neighbor.
    _batch(r1, [" neighbor 10.0.7.2 remote-as 6"])
    _batch(r1, [" neighbor 10.0.7.2 remote-as 6"])
    _batch(r1, [" neighbor 10.0.7.2 peer-group PG7"])
    assert _remote_as(r1, "10.0.7.2") == 6

    # Created and bound without a retype: the group's AS wins.
    _batch(
        r1,
        [
            " neighbor 10.0.7.3 remote-as 3",
            " neighbor 10.0.7.3 peer-group PG7",
        ],
    )
    assert _remote_as(r1, "10.0.7.3") == 65009


def test_member_capability_kept_after_default_off():
    "A member created under a capability default keeps it once it is off"
    r1 = _r1()

    for line in [
        " neighbor PG8 peer-group",
        " neighbor PG8 remote-as 65001",
        " neighbor 10.0.8.4 peer-group PG8",
        " bgp default dynamic-capability",
        " neighbor 10.0.8.5 remote-as 65001",
        " neighbor 10.0.8.5 peer-group PG8",
        " no bgp default dynamic-capability",
    ]:
        _batch(r1, [line])

    block = _bgp_block(r1)
    assert " neighbor 10.0.8.5 capability dynamic" in block, block
    assert " neighbor 10.0.8.4 capability dynamic" not in block, block


def test_ip_transparent_needs_update_source():
    "ip-transparent typed again after update-source is removed is refused"
    r1 = _r1()

    _batch(
        r1,
        [
            " neighbor 10.0.9.1 remote-as 65001",
            " neighbor 10.0.9.1 update-source 192.0.2.1",
            " neighbor 10.0.9.1 ip-transparent",
        ],
    )
    _batch(r1, [" no neighbor 10.0.9.1 update-source"])
    _rejected(r1, [" neighbor 10.0.9.1 ip-transparent"])
    assert " neighbor 10.0.9.1 ip-transparent" not in _bgp_block(r1)


def test_group_remote_as_noop_keeps_member_as():
    "A group remote-as command that changes nothing leaves member AS alone"
    r1 = _r1()

    for line in [
        " neighbor PGN peer-group",
        " neighbor 10.4.0.1 remote-as 65001",
        " neighbor 10.4.0.1 peer-group PGN",
        " neighbor 10.4.0.2 remote-as 65002",
        " neighbor 10.4.0.2 peer-group PGN",
        " neighbor PGR peer-group",
        " neighbor 10.5.0.1 remote-as 65000",
        " neighbor 10.5.0.1 peer-group PGR",
    ]:
        _batch(r1, [line])

    _batch(
        r1,
        [
            " address-family ipv4 unicast",
            "  neighbor 10.5.0.1 route-reflector-client",
            " exit-address-family",
        ],
    )

    for line in [
        " neighbor PGX peer-group",
        " neighbor PGX remote-as external",
        " neighbor 10.7.0.1 remote-as 65001",
        " neighbor 10.7.0.1 peer-group PGX",
        " neighbor eth1 interface remote-as 65002",
        " neighbor eth1 interface peer-group PGX",
    ]:
        _batch(r1, [line])

    _batch(r1, [" no neighbor PGN remote-as 65001"])
    _batch(r1, [" no neighbor PGR remote-as 65000"])
    _batch(r1, [" neighbor PGX remote-as external"])

    block = _bgp_block(r1)
    assert " neighbor 10.4.0.1 remote-as 65001" in block, block
    assert " neighbor 10.4.0.2 remote-as 65002" in block, block
    assert " neighbor 10.5.0.1 remote-as 65000" in block, block
    assert "  neighbor 10.5.0.1 route-reflector-client" in block, block
    assert " neighbor 10.7.0.1 remote-as 65001" in block, block
    assert " neighbor eth1 remote-as 65002" in block, block
    assert _remote_as(r1, "10.4.0.1") == 65001
    assert _remote_as(r1, "10.4.0.2") == 65002
    assert _remote_as(r1, "10.7.0.1") == 65001

    # A real change still moves members that follow the group.
    _batch(r1, [" neighbor 10.4.0.3 remote-as 65003"])
    _batch(r1, [" neighbor 10.4.0.3 remote-as 65003"])
    _batch(r1, [" neighbor 10.4.0.3 peer-group PGN"])
    _batch(r1, [" neighbor PGN remote-as 65009"])
    block = _bgp_block(r1)
    assert " neighbor 10.4.0.1 remote-as 65001" not in block, block
    assert " neighbor 10.4.0.2 remote-as 65002" not in block, block
    assert " neighbor 10.4.0.3 remote-as 65003" in block, block
    assert _remote_as(r1, "10.4.0.1") == 65009
    assert _remote_as(r1, "10.4.0.2") == 65009
    assert _remote_as(r1, "10.4.0.3") == 65003

    _batch(r1, [" no neighbor PGN remote-as 65009"])
    assert _remote_as(r1, "10.4.0.1") == 0
    assert _remote_as(r1, "10.4.0.2") == 0
    assert _remote_as(r1, "10.4.0.3") == 65003


def test_rr_client_dropped_when_binding_ebgp_group():
    "route-reflector-client then a bind to an eBGP group loads in one batch"
    r1 = _r1()

    _batch(
        r1,
        [
            " neighbor 10.8.0.1 remote-as 65000",
            " neighbor PGE peer-group",
            " neighbor PGE remote-as 65009",
            " address-family ipv4 unicast",
            "  neighbor 10.8.0.1 route-reflector-client",
            " exit-address-family",
            " neighbor 10.8.0.1 peer-group PGE",
        ],
    )
    assert _remote_as(r1, "10.8.0.1") == 65009
    block = _bgp_block(r1)
    assert "10.8.0.1 route-reflector-client" not in "\n".join(block), block
    af = _neighbor(r1, "10.8.0.1").get("addressFamilyInfo", {}).get("ipv4Unicast", {})
    assert not af.get("routeReflectorClient"), af

    # Line by line drops it too. Classic keeps a flag that means nothing.
    _batch(r1, [" neighbor 10.8.0.2 remote-as 65000"])
    _batch(
        r1,
        [
            " address-family ipv4 unicast",
            "  neighbor 10.8.0.2 route-reflector-client",
            " exit-address-family",
        ],
    )
    _batch(r1, [" neighbor 10.8.0.2 peer-group PGE"])
    assert _remote_as(r1, "10.8.0.2") == 65009
    block = _bgp_block(r1)
    assert "10.8.0.2 route-reflector-client" not in "\n".join(block), block


def test_no_dynamic_capability_clears_member_override():
    "no capability dynamic on a member created under the default clears it"
    r1 = _r1()

    for line in [
        " bgp default dynamic-capability",
        " neighbor PGC peer-group",
        " neighbor PGC remote-as 65001",
        " neighbor 10.9.0.1 remote-as 65001",
        " neighbor 10.9.0.1 peer-group PGC",
        " no neighbor 10.9.0.1 capability dynamic",
    ]:
        _batch(r1, [line])
    block = _bgp_block(r1)
    assert " no neighbor 10.9.0.1 capability dynamic" in block, block

    _batch(r1, [" no bgp default dynamic-capability"])
    block = _bgp_block(r1)
    assert not [ln for ln in block if "10.9.0.1 capability dynamic" in ln], block


def test_member_created_before_default_toggle_stays_off():
    "Toggling the capability default in one batch does not pin an older member"
    r1 = _r1()

    _batch(
        r1,
        [
            " neighbor PGD peer-group",
            " neighbor PGD remote-as 65001",
            " neighbor 10.9.1.1 peer-group PGD",
            " bgp default dynamic-capability",
            " no bgp default dynamic-capability",
        ],
    )
    block = _bgp_block(r1)
    assert not [ln for ln in block if "10.9.1.1 capability dynamic" in ln], block


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
