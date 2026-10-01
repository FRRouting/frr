#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_evpn_pmsi_attr_intern.py
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Regression test: the PMSI Tunnel attribute of EVPN type-3 (IMET) routes
must survive attribute interning on the receiving side.

pmsi_tnl_type/tunn_id live in the lazily allocated attr->extra
("struct attr_extra", allocated by bgp_attr_extra_get() when
bgp_attr_pmsi_tunnel() stores the parsed PMSI).

The parent attr "struct attr attr" lives on the stack of bgp_update_receive(),
where it is filled by bgp_attr_parse() once per UPDATE message.
The EVPN NLRI parser gets this "parent attr" and passes it to bgp_update() once
per EVPN NLRI.
Unless the parser self-anchors that attr (attr->attr_intern_reuse.parsed_attr),
bgp_attr_owns_extra() treats it as transient and the intern path may
steal its attr->extra.

The trigger is "soft-reconfiguration inbound" on the EVPN session
(configured below - without it the bug does not manifest):

  bgp_update_receive()
    bgp_attr_parse(&attr, ...)  one "struct attr attr" per UPDATE (the
                                parent), the type-3 parse puts PMSI into
                                attr.extra, a heap-allocated
                                "struct attr_extra" (bgp_attr_pmsi_tunnel())
    bgp_nlri_parse(peer, NLRI_ATTR_ARG, &nlris[i], 0)
                                per-AFI/SAFI dispatcher switch
      bgp_nlri_parse_evpn(peer, attr, packet, withdraw)
                                loops over the NLRIs of this attribute
                                block. The fix self-anchors
                                attr->attr_intern_reuse.parsed_attr =
                                attr here for the loop's duration
        process_type3_route(..., attr, ...)
          bgp_update(..., attr, ...)
            bgp_adj_in_set(dest, peer, attr, ...)
                                only with soft-reconfig inbound
              adj->attr = bgp_attr_intern(attr)
                                first arrival: attrhash miss
                bgp_attr_hash_alloc(val)   val == attr (the parent)!
                                bgp_attr_owns_extra(val) is true for an
                                unanchored parent -> TRANSFERS val->extra
                                to the hashed copy, val->extra = NULL
            new_attr = *attr    RIB working copy: new_attr.extra == NULL
            attr_new = bgp_attr_intern(&new_attr)
                                RIB attr interned without PMSI
            evpn_zebra_install()
                                remote VTEP added with
                                flood_control = VXLAN_FLOOD_DISABLED

This bug is deterministic and not a memory error, so ASAN does not
report it.
A re-delivery of the same route heals it, because bgp_adj_in_set()
then finds the stored adj-in attr equal to the incoming one and skips
the intern).
This is the reason why this failure mode was noticed on clean restarts.

The receiver then holds the type-3 route without its
Ingress-Replication PMSI marker.
As a consequence, zebra installs the remote VTEP with flood control disabled
("flood": "-" instead of "HER"), no head-end replication FDB entries are
programmed and all BUM traffic in the VNI blackholes.

This bug is verifiable by inspecting zebra's per-VNI per-remote-VTEP
flood mode, which is directly derived from the PMSI value bgpd retained.
"""

import json
import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.evpn import evpn_set_vtep_sweep_test_interval
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.common_config import shutdown_bringup_interface_in_kernel

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

VNIS = list(range(101, 111))

ROUTERS = {
    "r1": {"vtep": "10.0.0.1", "peer": "10.0.0.2"},
    "r2": {"vtep": "10.0.0.2", "peer": "10.0.0.1"},
}


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    cmds_vxlan = [
        "ip link add name bridge-{vni} up type bridge stp_state 0",
        ("up", "bridge-{vni}"),
        "ip link add name vxlan-{vni} type vxlan id {vni} dstport 4789 "
        "dev {rname}-eth0 local {vtep}",
        "ip link set dev vxlan-{vni} master bridge-{vni}",
        "ip link set vxlan-{vni} up type bridge_slave "
        "learning off flood off mcast_flood off",
    ]

    for rname, params in ROUTERS.items():
        router = tgen.gears[rname]
        for vni in VNIS:
            for cmd in cmds_vxlan:
                if isinstance(cmd, tuple):
                    shutdown_bringup_interface_in_kernel(
                        tgen,
                        rname,
                        cmd[1].format(rname=rname, vni=vni, vtep=params["vtep"]),
                        cmd[0] == "up",
                    )
                    continue
                formatted = cmd.format(rname=rname, vni=vni, vtep=params["vtep"])
                logger.info("cmd to {}: {}".format(rname, formatted))
                router.cmd_raises(formatted)

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_convergence():
    "Assert the EVPN session comes up."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname, params in ROUTERS.items():
        router = tgen.gears[rname]
        expected = {"peers": {params["peer"]: {"state": "Established"}}}

        test_func = partial(
            topotest.router_json_cmp,
            router,
            "show bgp l2vpn evpn summary json",
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, '"{}" BGP EVPN session did not establish'.format(rname)


def _check_flood_her(rname):
    """
    Every VNI's remote VTEP must be installed with head-end replication
    ("HER"). With the PMSI attribute lost in interning, zebra reports
    "-" (flood disabled) instead.
    """
    tgen = get_topogen()
    router = tgen.gears[rname]
    peer = ROUTERS[rname]["peer"]

    for vni in VNIS:
        expected = {
            "vni": vni,
            "type": "L2",
            "numRemoteVteps": 1,
            "remoteVteps": [{"ip": peer, "flood": "HER"}],
        }

        test_func = partial(
            topotest.router_json_cmp,
            router,
            "show evpn vni {} json".format(vni),
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
        assert result is None, (
            '"{}" VNI {}: remote VTEP {} not installed with flood "HER" '
            "(PMSI Tunnel attribute lost?)".format(rname, vni, peer)
        )


def test_evpn_flood_her_initial():
    "Initial exchange: all VNIs must have HER flood entries on both VTEPs."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ROUTERS:
        _check_flood_her(rname)


def test_evpn_flood_her_after_soft_clear():
    """
    Re-parse all routes in one burst (this is the post-restart convergence
    pattern that most reliably trips the lost-attr->extra bug) and verify
    the PMSI marker still survives.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for rname in ROUTERS:
        tgen.gears[rname].vtysh_cmd("clear bgp l2vpn evpn * soft in")

    for rname in ROUTERS:
        _check_flood_her(rname)


def _imet_flood_mode(router, expected):
    output = router.vtysh_cmd("show evpn vni 101 json", isjson=True)
    for vtep in output.get("remoteVteps", []):
        if vtep.get("ip") == "10.0.0.2":
            return None if vtep.get("flood") == expected else vtep
    return f"Remote VTEP 10.0.0.2 missing: {output}"


def _remote_imet_routes(router):
    routes = router.vtysh_cmd(
        "show bgp l2vpn evpn route detail type multicast json", isjson=True
    )
    return {
        (rd, prefix): paths
        for rd, table in routes.items()
        if isinstance(table, dict)
        for prefix, paths in table.items()
        if prefix.startswith("[3]:") and "[10.0.0.2]" in prefix
    }


def _contains_pmsi(value):
    if isinstance(value, dict):
        return "pmsi" in value or any(_contains_pmsi(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_pmsi(v) for v in value)
    return False


def _imet_hrep_entry(router, present):
    output = router.run("bridge -j fdb show dev vxlan-101")
    try:
        entries = json.loads(output)
    except json.JSONDecodeError:
        return f"Invalid bridge FDB JSON: {output}"
    found = any(
        entry.get("mac") == "00:00:00:00:00:00" and entry.get("dst") == "10.0.0.2"
        for entry in entries
    )
    return None if found == present else f"HREP present={found}, expected={present}"


def test_same_imet_update_disables_her():
    "A same-route PMSI update must change flood mode and kernel HREP."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    _check_flood_her("r1")
    check = partial(_imet_hrep_entry, r1, True)
    _, result = topotest.run_and_expect(check, None, count=20, wait=1)
    assert result is None, f"Initial IMET did not install HREP: {result}"

    initial = _remote_imet_routes(r1)
    assert initial and all(_contains_pmsi(paths) for paths in initial.values())

    def same_routes_without_pmsi():
        routes = _remote_imet_routes(r1)
        if routes.keys() != initial.keys():
            return f"IMET RDs or NLRIs changed: {routes.keys()}"
        return (
            "PMSI is still present" if _contains_pmsi(list(routes.values())) else None
        )

    try:
        r1.vtysh_cmd(
            """
            configure terminal
             router bgp 65000
              neighbor 10.0.0.2 path-attribute discard 22
            end
            """
        )
        # Resend on the wire so discard applies even with soft-reconfig inbound.
        r2.vtysh_cmd("clear bgp l2vpn evpn 10.0.0.1 soft out")

        _, result = topotest.run_and_expect(
            same_routes_without_pmsi, None, count=30, wait=1
        )
        assert result is None, f"Same-route PMSI update was not received: {result}"

        check = partial(_imet_flood_mode, r1, "-")
        _, result = topotest.run_and_expect(check, None, count=30, wait=1)
        assert result is None, f"PMSI-only update did not disable flooding: {result}"

        check = partial(_imet_hrep_entry, r1, False)
        _, result = topotest.run_and_expect(check, None, count=20, wait=1)
        assert result is None, f"HREP entry survived PMSI removal: {result}"
    finally:
        r1.vtysh_cmd(
            """
            configure terminal
             router bgp 65000
              no neighbor 10.0.0.2 path-attribute discard 22
            end
            """
        )
        r2.vtysh_cmd("clear bgp l2vpn evpn 10.0.0.1 soft out")

    _check_flood_her("r1")
    check = partial(_imet_hrep_entry, r1, True)
    _, result = topotest.run_and_expect(check, None, count=20, wait=1)
    assert result is None, f"Restored PMSI did not reinstall HREP: {result}"


def test_live_flood_disabled_vtep_survives_sweep():
    "A live RT-3 with no usable PMSI must survive orphan reclamation."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    sweep_timeout = 30 if evpn_set_vtep_sweep_test_interval(r1) else 150
    r2 = tgen.gears["r2"]
    orphan_vnis = VNIS[1:]
    withdraw = "\n".join(f"vni {vni}\nflooding disable\nexit" for vni in orphan_vnis)
    restore = "\n".join(f"vni {vni}\nno flooding disable\nexit" for vni in orphan_vnis)

    try:
        r1.vtysh_cmd(
            "configure terminal\nrouter bgp 65000\n"
            "neighbor 10.0.0.2 path-attribute discard 22\nend"
        )
        r2.vtysh_cmd("clear bgp l2vpn evpn 10.0.0.1 soft out")
        check = partial(_imet_flood_mode, r1, "-")
        _, result = topotest.run_and_expect(check, None, count=30, wait=1)
        assert result is None, f"Live IMET did not disable flooding: {result}"

        # Withdraw the other VNIs to witness actual orphan cleanup without
        # sleeping for an assumed timer deadline. VNI 101 keeps its RT-3.
        r2.vtysh_cmd(
            "configure terminal\nrouter bgp 65000\n"
            f"address-family l2vpn evpn\n{withdraw}\nend"
        )

        def live_vtep_retained_and_orphans_gone():
            assert _imet_flood_mode(r1, "-") is None, "Sweeper deleted the live VTEP"
            for vni in orphan_vnis:
                output = r1.vtysh_cmd(f"show evpn vni {vni} json", isjson=True)
                if any(
                    vtep.get("ip") == "10.0.0.2"
                    for vtep in output.get("remoteVteps", [])
                    + output.get("internalVteps", [])
                ):
                    return f"VNI {vni} still has the withdrawn VTEP"
            return None

        _, result = topotest.run_and_expect(
            live_vtep_retained_and_orphans_gone, None, count=sweep_timeout, wait=1
        )
        assert result is None, result
        assert (
            _imet_flood_mode(r1, "-") is None
        ), "Sweeper deleted the live flood-disabled VTEP after reclaiming the orphans"
        assert _remote_imet_routes(r1), "The live IMET route disappeared from BGP"
    finally:
        r1.vtysh_cmd(
            "configure terminal\nrouter bgp 65000\n"
            "no neighbor 10.0.0.2 path-attribute discard 22\nend"
        )
        r2.vtysh_cmd(
            "configure terminal\nrouter bgp 65000\n"
            f"address-family l2vpn evpn\n{restore}\nend"
        )
        r2.vtysh_cmd("clear bgp l2vpn evpn 10.0.0.1 soft out")

    _check_flood_her("r1")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
