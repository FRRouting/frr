#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_bgp_yang_cli_values.py
#
# Copyright (c) 2026 by Nvidia Corporation
# Donald Sharp
#

"""
Consolidated single-router BGP YANG northbound CLI, validation, round-trip,
VNC, RPKI, and BMP tests.
"""

import glob
import json
import os
import subprocess
import sys
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd]

_HAS_BMP = False
_HAS_RPKI = False


def _has_bgpd_module(so_name):
    for pattern in (
        f"/usr/lib/*/frr/modules/{so_name}",
        f"/usr/lib/frr/modules/{so_name}",
        f"/usr/lib64/*/frr/modules/{so_name}",
        f"/usr/lib64/frr/modules/{so_name}",
        f"/usr/local/lib/*/frr/modules/{so_name}",
        f"/usr/local/lib/frr/modules/{so_name}",
    ):
        if glob.glob(pattern):
            return True
    return False


def build_topo(tgen):
    r1 = tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(r1)


def setup_module(mod):
    global _HAS_BMP, _HAS_RPKI

    _HAS_BMP = _has_bgpd_module("bgpd_bmp.so")
    _HAS_RPKI = _has_bgpd_module("bgpd_rpki.so")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    bgp_opts = []
    if _HAS_BMP:
        bgp_opts.append("-M bmp")
    if _HAS_RPKI:
        bgp_opts.append("-M bgpd_rpki")

    daemons = ["zebra", ("bgpd", " ".join(bgp_opts)) if bgp_opts else "bgpd"]
    for router in tgen.routers().values():
        router.load_frr_config(daemons=daemons)

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _running_config_has(router, text):
    output = router.vtysh_cmd("show running-config")
    return text in output


def _vtysh_text(err):
    output = getattr(err.value, "output", b"") or b""
    if isinstance(output, bytes):
        output = output.decode(errors="replace")
    stderr = getattr(err.value, "stderr", b"") or b""
    if isinstance(stderr, bytes):
        stderr = stderr.decode(errors="replace")
    return output + stderr


def _reject(router, commands):
    with pytest.raises(subprocess.CalledProcessError) as err:
        router.vtysh_multicmd(commands, pretty_output=False, raises=True)
    return _vtysh_text(err)


def _accept(router, commands):
    router.vtysh_multicmd(commands, pretty_output=False, raises=True)


def _bgp_config_block(run_cfg):
    lines = run_cfg.splitlines()
    start = next(
        (i for i, line in enumerate(lines) if line.startswith("router bgp")), None
    )
    assert start is not None, f"No router bgp block in:\n{run_cfg}"
    return "\n".join(lines[start:])


def _peer_summary_fields(nbrs_json):
    data = json.loads(nbrs_json)
    out = {}
    for key, val in data.items():
        if not isinstance(val, dict):
            continue
        out[key] = {
            "remoteAs": val.get("remoteAs"),
            "peerGroup": val.get("peerGroup"),
            "bgpNeighborAddr": val.get("bgpNeighborAddr"),
            "nbrExternalLink": val.get("nbrExternalLink"),
        }
    return out


def _reload_bgpd_with_config(router, cfg_text, tag):
    cfg_path = os.path.join(router.logdir, router.name, f"{tag}.conf")
    os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
    with open(cfg_path, "w") as f:
        f.write(cfg_text)

    router.killDaemons(["bgpd"])
    router.load_config(TopoRouter.RD_FRR, cfg_path)
    router.startDaemons(["bgpd"])


def test_dampening_and_maximum_prefix_keep_each_number():
    "Dampening and maximum-prefix store every number, not the last one"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 65000
 address-family ipv4 unicast
  bgp dampening 10 750 2000 60
  neighbor 192.0.2.2 maximum-prefix 1000 80 restart 12
 exit-address-family
""",
        pretty_output=False,
        raises=True,
    )

    running = r1.vtysh_cmd("show running-config")
    assert "bgp dampening 10 750 2000 60" in running
    assert "neighbor 192.0.2.2 maximum-prefix 1000 80 restart 12" in running

    # Default threshold (75) is omitted from running-config.
    r1.vtysh_multicmd(
        """
router bgp 65000
 address-family ipv4 unicast
  neighbor 192.0.2.2 maximum-prefix 1000 75 restart 12
 exit-address-family
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "neighbor 192.0.2.2 maximum-prefix 1000 restart 12" in running


def test_hidden_neighbor_af_emits_address_family():
    """Hidden BGP_NODE neighbor AF commands must emit address-family block."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 65000
 neighbor PG_AF peer-group
 neighbor PG_AF remote-as 65002
 neighbor PG_AF route-map PG_RM in
 neighbor 192.0.2.20 remote-as 65002
 neighbor 192.0.2.20 route-map FOO in
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert " address-family ipv4 unicast\n" in running
    assert "  neighbor PG_AF route-map PG_RM in\n" in running
    assert "  neighbor 192.0.2.20 route-map FOO in\n" in running
    assert running.index("neighbor PG_AF route-map PG_RM in") < running.index(
        "neighbor 192.0.2.20 route-map FOO in"
    )


def test_max_med_administrative_default_and_explicit():
    """bgp max-med administrative must set default maxmed value before update."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 65000
 bgp max-med administrative
""",
        pretty_output=False,
        raises=True,
    )
    assert " bgp max-med administrative\n" in r1.vtysh_cmd("show running-config")

    r1.vtysh_multicmd(
        """
router bgp 65000
 bgp max-med administrative 100
""",
        pretty_output=False,
        raises=True,
    )
    assert " bgp max-med administrative 100\n" in r1.vtysh_cmd("show running-config")

    r1.vtysh_multicmd(
        """
router bgp 65000
 no bgp max-med administrative
""",
        pretty_output=False,
        raises=True,
    )
    assert "max-med administrative" not in r1.vtysh_cmd("show running-config")


def test_no_multipath_relax_when_off():
    """no bgp bestpath as-path multipath-relax must succeed when already off."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 65000
 no bgp bestpath as-path multipath-relax
""",
        pretty_output=False,
        raises=True,
    )
    r1.vtysh_multicmd(
        """
router bgp 65000
 bgp bestpath as-path multipath-relax as-set
""",
        pretty_output=False,
        raises=True,
    )
    assert " bgp bestpath as-path multipath-relax as-set\n" in r1.vtysh_cmd(
        "show running-config"
    )
    r1.vtysh_multicmd(
        """
router bgp 65000
 no bgp bestpath as-path multipath-relax
 no bgp bestpath as-path multipath-relax
""",
        pretty_output=False,
        raises=True,
    )
    assert "multipath-relax" not in r1.vtysh_cmd("show running-config")


def test_confederation_identifier_and_peers_pretty():
    """Confederation identifier and peers preserve original text on one line."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 65000
 bgp confederation identifier 1.0
 bgp confederation peers 1.1 65002
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert " bgp confederation identifier 1.0\n" in running
    assert " bgp confederation peers 1.1 65002\n" in running

    r1.vtysh_multicmd(
        """
router bgp 65000
 no bgp confederation peers 1.1 65002
 no bgp confederation identifier
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "bgp confederation" not in running


def test_destroy_callbacks_use_candidate():
    "Destroy callbacks must apply from the candidate tree, not running"
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # Dampening off must disable runtime dampening, not re-enable it from
    # deleted parameter leaves.
    r1.vtysh_multicmd(
        """
router bgp 65000
 address-family ipv4 unicast
  no bgp dampening
 exit-address-family
""",
        pretty_output=False,
        raises=True,
    )
    assert "bgp dampening" not in r1.vtysh_cmd("show running-config")
    damp = r1.vtysh_cmd("show bgp ipv4 unicast dampening parameters")
    assert "dampening not enabled" in damp.lower()

    # Distance route ACL removal must clear the ACL.
    r1.vtysh_multicmd(
        """
router bgp 65000
 address-family ipv4 unicast
  distance 50 10.0.0.0/24 MYACL
 exit-address-family
""",
        pretty_output=False,
        raises=True,
    )
    assert "distance 50 10.0.0.0/24 MYACL" in r1.vtysh_cmd("show running-config")

    r1.vtysh_multicmd(
        """
router bgp 65000
 address-family ipv4 unicast
  distance 50 10.0.0.0/24
 exit-address-family
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "distance 50 10.0.0.0/24\n" in running
    assert "MYACL" not in running

    # TCP keepalive and update-delay unset must clear runtime timers.
    r1.vtysh_multicmd(
        """
router bgp 65000
 bgp tcp-keepalive 10 10 3
 update-delay 60 10
""",
        pretty_output=False,
        raises=True,
    )
    r1.vtysh_multicmd(
        """
router bgp 65000
 no bgp tcp-keepalive
 no update-delay
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "tcp-keepalive" not in running
    assert "update-delay" not in running

    # EVPN DAD freeze + disable must leave both DAD and freeze off.
    r1.vtysh_multicmd(
        """
router bgp 65000
 address-family l2vpn evpn
  advertise-all-vni
  dup-addr-detection freeze 60
 exit-address-family
""",
        pretty_output=False,
        raises=True,
    )
    r1.vtysh_multicmd(
        """
router bgp 65000
 address-family l2vpn evpn
  no dup-addr-detection
 exit-address-family
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "freeze" not in running
    assert "no dup-addr-detection" in running


def test_profile_and_inherited_defaults():
    """Verify profile/inherited defaults are not masked by YANG defaults."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # coalesce-time 1000 must stay explicit; no coalesce-time restores heuristic.
    r1.vtysh_multicmd(
        """
router bgp 65000
 coalesce-time 1000
""",
        pretty_output=False,
        raises=True,
    )
    assert " coalesce-time 1000" in r1.vtysh_cmd("show running-config")

    r1.vtysh_multicmd(
        """
router bgp 65000
 no coalesce-time
""",
        pretty_output=False,
        raises=True,
    )
    assert "coalesce-time" not in r1.vtysh_cmd("show running-config")

    # Positive defaults matching SAVE_* / daemon defaults must stay suppressed,
    # while per-instance ipv6-auto-ra overrides global no bgp ipv6-auto-ra.
    r1.vtysh_multicmd(
        """
no bgp ipv6-auto-ra
bgp session-dscp 48
bgp input-queue-limit 10000
bgp output-queue-limit 10000
router bgp 65000
 bgp enforce-first-as
 bgp hard-administrative-reset
 bgp graceful-restart notification
 bgp ipv6-auto-ra
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    for suppressed in (
        "bgp session-dscp 48",
        "bgp input-queue-limit 10000",
        "bgp output-queue-limit 10000",
        "bgp enforce-first-as",
        "bgp hard-administrative-reset",
        "bgp graceful-restart notification",
    ):
        assert suppressed not in running
    assert "no bgp ipv6-auto-ra\n" in running
    assert " bgp ipv6-auto-ra\n" in running

    # Per-neighbor overrides against global capability/enforce-first-as defaults.
    r1.vtysh_multicmd(
        """
router bgp 65000
 bgp default dynamic-capability
 bgp default link-local-capability
 no bgp enforce-first-as
 neighbor 192.0.2.10 remote-as 65002
 no neighbor 192.0.2.10 capability dynamic
 no neighbor 192.0.2.10 capability link-local
 neighbor 192.0.2.10 enforce-first-as
 neighbor 192.0.2.10 timers 60 180
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert " no neighbor 192.0.2.10 capability dynamic" in running
    assert " no neighbor 192.0.2.10 capability link-local" in running
    assert " neighbor 192.0.2.10 enforce-first-as" in running
    assert " neighbor 192.0.2.10 timers 60 180" in running

    r1.vtysh_multicmd(
        """
router bgp 65000
 no neighbor 192.0.2.10 timers
""",
        pretty_output=False,
        raises=True,
    )
    assert "neighbor 192.0.2.10 timers" not in r1.vtysh_cmd("show running-config")


def test_timers_clamping_and_minimum_holdtime():
    """timers bgp clamps keepalive to holdtime/3 and minimum-holdtime suppresses default."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    out = r1.vtysh_multicmd(
        """
router bgp 65000
 timers bgp 20 30
""",
        pretty_output=False,
        raises=True,
    )
    assert "larger than 1/3 of the holdtime, setting to 10" in out
    assert " timers bgp 10 30\n" in r1.vtysh_cmd("show running-config")

    r1.vtysh_multicmd(
        """
router bgp 65000
 bgp minimum-holdtime 180
""",
        pretty_output=False,
        raises=True,
    )
    assert "minimum-holdtime" not in r1.vtysh_cmd("show running-config")

    r1.vtysh_multicmd(
        """
router bgp 65000
 no timers bgp
 no bgp minimum-holdtime
""",
        pretty_output=False,
        raises=True,
    )


def test_no_neighbor_activate_saved():
    """no neighbor activate must be saved for default-af and active peer-group."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 65000
 neighbor 192.0.2.21 remote-as 65002
 neighbor 192.0.2.22 remote-as 65002
 neighbor PG_ACT peer-group
 neighbor PG_ACT remote-as 65002
 neighbor 192.0.2.23 peer-group PG_ACT
 neighbor 192.0.2.24 peer-group PG_ACT
 address-family ipv4 unicast
  no neighbor 192.0.2.21 activate
  neighbor 192.0.2.22 activate
 exit-address-family
 address-family ipv6 unicast
  neighbor PG_ACT activate
  no neighbor 192.0.2.23 activate
  neighbor 192.0.2.24 activate
 exit-address-family
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "  no neighbor 192.0.2.21 activate\n" in running
    assert "  neighbor 192.0.2.22 activate\n" not in running
    assert "  neighbor PG_ACT activate\n" in running
    assert "  no neighbor 192.0.2.23 activate\n" in running
    assert "  neighbor 192.0.2.24 activate\n" not in running


def test_default_af_change_pins_existing_peers():
    """Changing bgp default must not change existing peers on save/reload."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 65000
 neighbor 192.0.2.31 remote-as 65000
 neighbor PG_DEF peer-group
 neighbor PG_DEF remote-as 65020
 neighbor 192.0.2.32 peer-group PG_DEF
 no bgp default ipv4-unicast
 bgp default ipv6-unicast
 bgp default ipv6-unicast
 neighbor 192.0.2.33 remote-as 65000
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    v4 = running.split(" address-family ipv4 unicast\n", 1)
    v6 = running.split(" address-family ipv6 unicast\n", 1)
    assert len(v4) == 2 and len(v6) == 2, running
    v4 = v4[1].split(" exit-address-family\n", 1)[0]
    v6 = v6[1].split(" exit-address-family\n", 1)[0]

    assert "  neighbor 192.0.2.31 activate\n" in v4
    assert "  neighbor PG_DEF activate\n" in v4
    assert "  no neighbor 192.0.2.31 activate\n" in v6
    assert "  no neighbor PG_DEF activate\n" in v6
    # Members follow their group; peers created after the change follow the default.
    assert "192.0.2.32" not in v4 and "192.0.2.32" not in v6
    assert "192.0.2.33" not in v4 and "192.0.2.33" not in v6

    r1.vtysh_multicmd(
        """
router bgp 65000
 no neighbor 192.0.2.31
 no neighbor 192.0.2.32
 no neighbor 192.0.2.33
 no neighbor PG_DEF
 no bgp default ipv6-unicast
 bgp default ipv4-unicast
""",
        pretty_output=False,
        raises=True,
    )


def test_llgr_stale_time_and_gr_restart_time_unset():
    """no bgp long-lived-graceful-restart stale-time and GR restart-time must destroy cleanly."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 65000
 bgp long-lived-graceful-restart stale-time 100
 bgp graceful-restart restart-time 60
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert " bgp long-lived-graceful-restart stale-time 100\n" in running
    assert " bgp graceful-restart restart-time 60\n" in running

    r1.vtysh_multicmd(
        """
router bgp 65000
 no bgp long-lived-graceful-restart stale-time
 no bgp graceful-restart restart-time
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "long-lived-graceful-restart stale-time" not in running
    assert "graceful-restart restart-time" not in running


def test_update_delay_zero_and_global_guard():
    """update-delay 0 must succeed and no update-delay must fail when global is set."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 65000
 update-delay 0
""",
        pretty_output=False,
        raises=True,
    )
    assert "update-delay" not in r1.vtysh_cmd("show running-config")

    r1.vtysh_multicmd(
        """
router bgp 65000
 update-delay 30 10
""",
        pretty_output=False,
        raises=True,
    )
    assert " update-delay 30 10\n" in r1.vtysh_cmd("show running-config")

    r1.vtysh_multicmd(
        """
router bgp 65000
 no update-delay
""",
        pretty_output=False,
        raises=True,
    )
    assert "update-delay" not in r1.vtysh_cmd("show running-config")

    r1.vtysh_multicmd("bgp update-delay 30\n", pretty_output=False, raises=True)
    out = r1.vtysh_multicmd(
        """
router bgp 65000
 no update-delay
""",
        pretty_output=False,
        raises=False,
    )
    assert "configured globally" in out
    r1.vtysh_multicmd("no bgp update-delay\n", pretty_output=False, raises=True)


def test_router_bgp_identity_view_default_and_as_notation():
    """Verify bgp-view identity (view default, vrf named 'view', mismatch, as-notation)."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 1 view default
 bgp router-id 2.2.2.2
exit
router bgp 65536 view v_dot as-notation dot
exit
router bgp 0.65001 view v_dp
exit
router bgp 1.0 view v_plain as-notation plain
exit
router bgp 65005 vrf view
 bgp router-id 3.3.3.3
exit
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "\nrouter bgp 1 view default\n" in running
    assert "\nrouter bgp 65536 view v_dot as-notation dot\n" in running
    assert "\nrouter bgp 0.65001 view v_dp\n" in running
    assert "\nrouter bgp 1.0 view v_plain as-notation plain\n" in running
    assert "\nrouter bgp 65005 vrf view\n" in running

    # Entering existing view as VRF must fail
    out = r1.vtysh_multicmd("router bgp 65536 vrf v_dot\n", pretty_output=False, raises=False)
    assert "mismatch" in out

    # Re-entering existing view with different as-notation must ignore it
    r1.vtysh_multicmd(
        "router bgp 65536 view v_dot as-notation plain\n",
        pretty_output=False,
        raises=True,
    )
    assert "\nrouter bgp 65536 view v_dot as-notation dot\n" in r1.vtysh_cmd(
        "show running-config"
    )

    # Deleting view default and VRF 'view' must keep default instance intact
    r1.vtysh_multicmd(
        """
no router bgp 1 view default
no router bgp 65536 view v_dot
no router bgp 0.65001 view v_dp
no router bgp 1.0 view v_plain
no router bgp 65005 vrf view
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "view default" not in running
    assert "vrf view" not in running
    assert "\nrouter bgp 65000\n" in running


def test_vnc_cli_destroy_and_label_zero():
    """Verify VNC NB create/modify/destroy callbacks and l2-group label 0 safety."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    probe = r1.vtysh_multicmd(
        """
router bgp 65000
 vnc defaults
  response-lifetime 300
  rd 65000:10
  l2rd 10
  rt both 65000:100
 exit-vnc
 vnc nve-group nveg1
  prefix vn 10.1.0.0/16
  prefix un 192.0.2.0/24
  rd 65000:20
  rt both 65000:200
  response-lifetime 600
 exit-vnc
 vnc l2-group l2g1
  logical-network-id 100
  labels 0 10
  rt both 65000:300
 exit-vnc
 vnc export bgp mode group-nve
 vnc export bgp group-nve group nveg1
 vnc redistribute mode plain
 vnc redistribute ipv4 connected
""",
        pretty_output=False,
        raises=False,
    )
    if "Unknown command" in probe:
        pytest.skip("VNC not enabled in this build")

    running = r1.vtysh_cmd("show running-config")
    assert "vnc defaults" in running
    assert "l2rd 10" in running
    assert "vnc nve-group nveg1" in running
    assert "vnc l2-group l2g1" in running
    assert "labels 0" in running
    assert "vnc export bgp mode group-nve" in running
    assert "vnc redistribute ipv4 connected" in running

    # Negate VNC objects and verify .destroy callbacks clear them cleanly.
    r1.vtysh_multicmd(
        """
router bgp 65000
 no vnc redistribute ipv4 connected
 no vnc export bgp group-nve group nveg1
 vnc export bgp mode none
 vnc l2-group l2g1
  no labels 0 10
 exit-vnc
 no vnc l2-group l2g1
 no vnc nve-group nveg1
 vnc defaults
  no l2rd
 exit-vnc
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "vnc nve-group nveg1" not in running
    assert "vnc l2-group l2g1" not in running
    assert "vnc redistribute ipv4 connected" not in running
    assert "vnc export bgp group-nve" not in running
    assert "l2rd 10" not in running


def test_bmp_initiation_and_monitor_validation():
    """Verify BMP initiation sysDescr/sysName and monitors with no routing identity."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if not _HAS_BMP:
        pytest.skip("bgpd_bmp.so not installed")

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
router bgp 65000
 bmp targets bmpt1
  bmp initiation sysDescr test-descr
  bmp initiation sysName test-router
  bmp monitor ipv4 unicast pre-policy
  bmp monitor l2vpn evpn post-policy
 exit
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "bmp initiation sysDescr test-descr" in running
    assert "bmp initiation sysName test-router" in running
    assert "bmp monitor ipv4 unicast pre-policy" in running
    assert "bmp monitor l2vpn evpn post-policy" in running

    # ipv4 evpn and l2vpn unicast have no routing identity. BMP still
    # monitors them; the CLI tokens are stored on monitor-extra.
    r1.vtysh_multicmd(
        """
router bgp 65000
 bmp targets bmpt1
  bmp monitor ipv4 evpn pre-policy
  bmp monitor l2vpn unicast pre-policy
 exit
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "bmp monitor ipv4 evpn pre-policy" in running
    assert "bmp monitor l2vpn unicast pre-policy" in running

    r1.vtysh_multicmd(
        """
router bgp 65000
 no bmp targets bmpt1
""",
        pretty_output=False,
        raises=True,
    )
    assert "bmp targets bmpt1" not in r1.vtysh_cmd("show running-config")


def test_rpki_timers_and_container_teardown():
    """Verify RPKI timer config, expire_interval unset, and no rpki teardown."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if not _HAS_RPKI:
        pytest.skip("bgpd_rpki.so not installed")

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
rpki
 rpki polling_period 120
 rpki retry_interval 60
 rpki expire_interval 600
exit
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "rpki polling_period 120" in running
    assert "rpki retry_interval 60" in running
    assert "rpki expire_interval 600" in running

    # Unset expire_interval and polling_period cleanly, then tear down rpki.
    r1.vtysh_multicmd(
        """
rpki
 no rpki expire_interval
 no rpki polling_period
 no rpki retry_interval
exit
no rpki
""",
        pretty_output=False,
        raises=True,
    )
    running = r1.vtysh_cmd("show running-config")
    assert "rpki polling_period" not in running
    assert "rpki expire_interval" not in running
    assert "\nrpki\n" not in running


def test_commit_failure_and_pending_error_reporting():
    """Pending YANG commit acceptance, rejection, and post-rejection recovery."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    r1.vtysh_multicmd(
        """
router bgp 65000
 neighbor 192.0.2.52 remote-as 65002
 neighbor 192.0.2.52 local-as 65003
exit
""",
        pretty_output=False,
        raises=True,
    )
    _, result = topotest.run_and_expect(
        lambda: _running_config_has(r1, "neighbor 192.0.2.52 local-as 65003"),
        True,
        count=30,
        wait=1,
    )
    assert result, "Accepted local-as is not in the running configuration"

    # local-as equal to the BGP ASN is refused by northbound validation.
    with pytest.raises(subprocess.CalledProcessError):
        r1.vtysh_multicmd(
            """
router bgp 65000
 neighbor 192.0.2.53 remote-as 65002
 neighbor 192.0.2.53 local-as 65000
exit
""",
            pretty_output=False,
            raises=True,
        )
    assert not _running_config_has(
        r1, "neighbor 192.0.2.53"
    ), "Rejected transaction was applied to the running configuration"

    # Overlong password must be rejected without wedging subsequent commits.
    long_pw = "a" * 81
    with pytest.raises(subprocess.CalledProcessError):
        r1.vtysh_multicmd(
            f"""
router bgp 65000
 neighbor 192.0.2.54 remote-as 65002
 neighbor 192.0.2.54 password {long_pw}
exit
""",
            pretty_output=False,
            raises=True,
        )
    assert not _running_config_has(
        r1, long_pw
    ), "Overlong password was committed to running configuration"

    r1.vtysh_multicmd(
        """
router bgp 65000
 bgp router-id 1.2.3.4
exit
""",
        pretty_output=False,
        raises=True,
    )
    assert _running_config_has(
        r1, "bgp router-id 1.2.3.4"
    ), "Commit failed after a rejected validation"


def test_ttl_security_and_ebgp_multihop_are_exclusive():
    "both knobs in one candidate are rejected; replacing one is kept"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    for cmds in (
        """
router bgp 65000
 neighbor 192.0.2.62 remote-as 65001
 neighbor 192.0.2.62 ttl-security hops 1
 neighbor 192.0.2.62 ebgp-multihop
""",
        """
router bgp 65000
 neighbor 192.0.2.63 remote-as 65001
 neighbor 192.0.2.63 ebgp-multihop
 neighbor 192.0.2.63 ttl-security hops 1
""",
        """
router bgp 65000
 neighbor 192.0.2.64 remote-as 65001
 neighbor 192.0.2.64 ebgp-multihop 5
 neighbor 192.0.2.64 ttl-security hops 1
""",
    ):
        text = _reject(r1, cmds)
        assert (
            "mutually exclusive" in text
            or "Cannot configure both ttl-security hops and ebgp-multihop" in text
        )

    running = r1.vtysh_cmd("show running-config")
    assert "neighbor 192.0.2.62" not in running
    assert "neighbor 192.0.2.63" not in running
    assert "neighbor 192.0.2.64" not in running

    _accept(
        r1,
        """
router bgp 65000
 neighbor 192.0.2.62 remote-as 65001
 neighbor 192.0.2.62 ttl-security hops 1
""",
    )
    assert "mutually exclusive" in _reject(
        r1, "router bgp 65000\n neighbor 192.0.2.62 ebgp-multihop\n"
    )

    _accept(
        r1,
        """
router bgp 65000
 neighbor 192.0.2.63 remote-as 65001
 neighbor 192.0.2.63 ebgp-multihop
""",
    )
    assert "Cannot configure both ttl-security hops and ebgp-multihop" in _reject(
        r1, "router bgp 65000\n neighbor 192.0.2.63 ttl-security hops 1\n"
    )

    _accept(
        r1,
        """
router bgp 65000
 no neighbor 192.0.2.63 ebgp-multihop
 neighbor 192.0.2.63 ttl-security hops 1
""",
    )
    running = r1.vtysh_cmd("show running-config")
    assert "neighbor 192.0.2.63 ttl-security hops 1" in running
    assert "neighbor 192.0.2.63 ebgp-multihop" not in running

    text = _reject(
        r1,
        """
router bgp 65000
 neighbor PG_TTL peer-group
 neighbor PG_TTL remote-as 65001
 neighbor PG_TTL ttl-security hops 1
 neighbor 192.0.2.70 remote-as 65001
 neighbor 192.0.2.70 ebgp-multihop
 neighbor 192.0.2.70 peer-group PG_TTL
""",
    )
    assert (
        "mutually exclusive" in text
        or "Cannot configure both ttl-security hops and ebgp-multihop" in text
    )
    running = r1.vtysh_cmd("show running-config")
    assert "neighbor PG_TTL peer-group" not in running
    assert "neighbor 192.0.2.70" not in running

    _accept(
        r1,
        """
router bgp 65000
 neighbor PG_TTL2 peer-group
 neighbor PG_TTL2 remote-as 65001
 neighbor PG_TTL2 ttl-security hops 1
 neighbor 192.0.2.71 remote-as 65001
 neighbor 192.0.2.71 peer-group PG_TTL2
""",
    )
    _accept(
        r1,
        """
router bgp 65000
 neighbor PG_MIX peer-group
 neighbor PG_MIX remote-as 65001
 neighbor 192.0.2.76 remote-as 65001
 neighbor 192.0.2.76 peer-group PG_MIX
 neighbor 192.0.2.76 ttl-security hops 2
""",
    )
    assert "mutually exclusive" in _reject(
        r1, "router bgp 65000\n neighbor PG_MIX ebgp-multihop\n"
    )

    _accept(
        r1,
        """
router bgp 65000
 neighbor PG_INH peer-group
 neighbor PG_INH remote-as 65001
 neighbor PG_INH ebgp-multihop 5
 neighbor 192.0.2.77 remote-as 65001
 neighbor 192.0.2.77 peer-group PG_INH
 no neighbor 192.0.2.77 ebgp-multihop
""",
    )
    assert "Cannot configure both ttl-security hops and ebgp-multihop" in _reject(
        r1, "router bgp 65000\n neighbor 192.0.2.77 ttl-security hops 2\n"
    )

    assert "ebgp-multihop not valid for interface peer" in _reject(
        r1,
        """
router bgp 65000
 neighbor eth0 interface remote-as external
 neighbor eth0 ebgp-multihop
""",
    )
    assert "interface peer hops cannot exceed 1" in _reject(
        r1,
        """
router bgp 65000
 neighbor eth0 interface remote-as external
 neighbor eth0 ttl-security hops 2
""",
    )
    _accept(
        r1,
        """
router bgp 65000
 neighbor eth0 interface remote-as external
 neighbor eth0 ttl-security hops 1
""",
    )
    running = r1.vtysh_cmd("show running-config")
    assert "neighbor eth0 interface" in running
    assert "neighbor eth0 ttl-security hops 1" in running
    assert "neighbor eth0 ebgp-multihop" not in running


def test_multiblock_batch_no_stale_context_and_table_direct_vrf_rejected():
    """Multi-block vtysh -f batches must not leak stale VTY context across VRFs."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _reload_bgpd_with_config(
        r1,
        """!
int r1-eth0
 ip address 192.0.2.1/24
!
router bgp 65001
 bgp router-id 192.0.2.1
 segment-routing srv6
  locator LOC1
 exit
!
""",
        "batch_context_base",
    )

    r1.vtysh_multicmd(
        """
router bgp 65001
!
router bgp 65002 vrf vrf1
 no bgp log-neighbor-changes
 segment-routing srv6
  no locator LOC1
 exit
 address-family ipv4 unicast
  import vrf default
 exit-address-family
 address-family l2vpn evpn
  rd 65002:1
  no rd 65002:1
  rd 65002:2
 exit-address-family
!
router bgp 65003 vrf vrf2
 address-family ipv4 unicast
  import vrf vrf1
 exit-address-family
!
""",
        pretty_output=False,
        raises=True,
    )
    run = r1.vtysh_cmd("show running-config")
    assert "import vrf default" in run
    assert "import vrf vrf1" in run
    assert "rd 65002:2" in run

    with pytest.raises(subprocess.CalledProcessError):
        r1.vtysh_multicmd(
            """
router bgp 65001
!
router bgp 65004 vrf vrf3
 address-family ipv6 unicast
  redistribute table-direct 100
 exit-address-family
!
""",
            pretty_output=False,
            raises=True,
        )


def test_default_shutdown_boot_and_new_neighbors():
    """bgp default shutdown must not shut down boot neighbors defined before it."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _reload_bgpd_with_config(
        r1,
        """!
int r1-eth0
 ip address 192.0.2.1/24
!
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor 192.0.2.2 remote-as 65002
 bgp default shutdown
!
""",
        "default_shutdown_base",
    )

    summary = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast summary json"))
    peers = summary.get("peers", {})
    assert "192.0.2.2" in peers
    assert not peers["192.0.2.2"].get("adminShutDown", False), (
        "Boot neighbor defined before bgp default shutdown was shut down"
    )
    assert peers["192.0.2.2"].get("state") != "Idle (Admin)"
    run = r1.vtysh_cmd("show running-config")
    assert "neighbor 192.0.2.2 shutdown" not in run
    assert "bgp default shutdown" in run

    r1.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65001\n"
        "neighbor 192.0.2.3 remote-as 65002\n"
        "exit\n"
    )
    summary = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast summary json"))
    peers = summary.get("peers", {})
    assert "192.0.2.3" in peers
    assert peers["192.0.2.3"].get("state") == "Idle (Admin)", (
        "Neighbor added after bgp default shutdown was not shut down"
    )
    assert "neighbor 192.0.2.3 shutdown" in r1.vtysh_cmd("show running-config")


def test_roundtrip_all_peer_shapes():
    """Every peer shape must survive save -> bgpd restart identically."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _reload_bgpd_with_config(
        r1,
        """!
int r1-eth0
 ip address 192.0.2.1/24
!
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor PG_UNTYPED peer-group
 neighbor PG_EXT peer-group
 neighbor PG_EXT remote-as external
 neighbor PG_ASN peer-group
 neighbor PG_ASN remote-as 65002
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.3 peer-group PG_EXT
 neighbor 192.0.2.4 peer-group PG_ASN
 neighbor 192.0.2.4 remote-as 65003
 neighbor 192.0.2.5 peer-group PG_UNTYPED
 neighbor 192.0.2.5 remote-as 65004
 neighbor fe80::2 remote-as external
 neighbor fe80::2 interface r1-eth0
 neighbor fe80::3 peer-group PG_EXT
 neighbor fe80::3 interface r1-eth0
 neighbor swp1 interface remote-as external
 neighbor swp2 interface v6only remote-as 65005
 neighbor swp3 interface peer-group PG_UNTYPED
 neighbor swp3 remote-as external
 neighbor swp4 interface v6only peer-group PG_ASN
 neighbor swp4 remote-as 65006
 neighbor swp5 interface peer-group PG_EXT
!
 address-family ipv4 unicast
  network 10.0.0.0/24
  neighbor PG_EXT soft-reconfiguration inbound
 exit-address-family
!
 address-family ipv6 unicast
  neighbor fe80::2 activate
  neighbor swp2 activate
 exit-address-family
!
""",
        "roundtrip_initial",
    )

    run_before = r1.vtysh_cmd("show running-config")
    bgp_before = _bgp_config_block(run_before)
    nbrs_before = _peer_summary_fields(r1.vtysh_cmd("show bgp neighbors json"))

    assert "neighbor fe80::2 remote-as external" in bgp_before
    assert bgp_before.index("neighbor fe80::2 remote-as external") < bgp_before.index(
        "neighbor fe80::2 interface r1-eth0"
    )
    assert (
        "neighbor swp3 interface peer-group PG_UNTYPED\n neighbor swp3 remote-as external"
        in bgp_before
    )
    assert (
        "neighbor swp4 interface v6only peer-group PG_ASN\n neighbor swp4 remote-as 65006"
        in bgp_before
    )

    saved_cfg = (
        "\n".join(
            line
            for line in run_before.splitlines()
            if not line.startswith(("Building configuration", "Current configuration"))
        )
        + "\n"
    )
    _reload_bgpd_with_config(r1, saved_cfg, "roundtrip_saved")

    run_after = r1.vtysh_cmd("show running-config")
    bgp_after = _bgp_config_block(run_after)
    nbrs_after = _peer_summary_fields(r1.vtysh_cmd("show bgp neighbors json"))

    assert bgp_before == bgp_after, (
        f"Running-config changed after round-trip!\n"
        f"--- BEFORE ---\n{bgp_before}\n--- AFTER ---\n{bgp_after}"
    )
    assert nbrs_before == nbrs_after, (
        f"Neighbor state changed after round-trip!\n"
        f"--- BEFORE ---\n{nbrs_before}\n--- AFTER ---\n{nbrs_after}"
    )


def _reset_and_reload(router, setup_cmds, mut_cmds, expect_reject=False):
    router.vtysh_cmd("configure terminal\nno router bgp 65001\n")
    out = router.vtysh_cmd("configure terminal\n" + setup_cmds)
    assert "Configuration failed" not in out, out

    out = router.vtysh_cmd("configure terminal\n" + mut_cmds)
    if expect_reject:
        # The CLI rejects some dependencies itself with the classic text.
        assert (
            "Configuration failed" in out
            or "validation" in out.lower()
            or "% Missing update-source" in out
        ), out
    else:
        assert "Configuration failed" not in out, out

    saved = router.vtysh_cmd("show running-config")
    saved_cfg = (
        "\n".join(
            line
            for line in saved.splitlines()
            if not line.startswith(("Building configuration", "Current configuration"))
        )
        + "\n"
    )
    _reload_bgpd_with_config(router, saved_cfg, "sort_validate_reload")

    reloaded = router.vtysh_cmd("show running-config")
    assert "router bgp 65001" in reloaded, reloaded
    return saved, reloaded


def test_sort_and_update_source_validate_on_reload():
    """Sort-dependent peer attrs survive reload.

    Removing update-source while ip-transparent stays set is accepted.
    Running-config omits that ip-transparent line so the saved file still
    loads. Enabling ip-transparent with no update-source is still rejected.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    saved, _ = _reset_and_reload(
        r1,
        """
router bgp 65001
 neighbor PG peer-group
 neighbor PG remote-as external
 neighbor 192.0.2.2 peer-group PG
 neighbor 192.0.2.2 local-role customer
""",
        """
router bgp 65001
 neighbor PG remote-as internal
""",
        expect_reject=False,
    )
    assert "local-role" not in saved

    _reset_and_reload(
        r1,
        """
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 oad
""",
        """
router bgp 65001
 neighbor 192.0.2.2 remote-as 65001
""",
        expect_reject=False,
    )

    _reset_and_reload(
        r1,
        """
router bgp 65001
 bgp confederation identifier 65000
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 local-role customer
""",
        """
router bgp 65001
 bgp confederation peers 65002
""",
        expect_reject=True,
    )

    _reset_and_reload(
        r1,
        """
router bgp 65001
 neighbor PG peer-group
 neighbor PG local-role customer
 neighbor 192.0.2.2 remote-as internal
""",
        """
router bgp 65001
 neighbor 192.0.2.2 peer-group PG
""",
        expect_reject=True,
    )

    saved, reloaded = _reset_and_reload(
        r1,
        """
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 update-source 192.0.2.10
 neighbor 192.0.2.2 ip-transparent
""",
        """
router bgp 65001
 no neighbor 192.0.2.2 update-source 192.0.2.10
""",
        expect_reject=False,
    )
    assert "neighbor 192.0.2.2 ip-transparent" not in saved
    assert "update-source 192.0.2.10" not in saved
    assert "neighbor 192.0.2.2 remote-as 65002" in saved
    assert "neighbor 192.0.2.2 remote-as 65002" in reloaded
    assert "neighbor 192.0.2.2 ip-transparent" not in reloaded

    _reset_and_reload(
        r1,
        """
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
""",
        """
router bgp 65001
 neighbor 192.0.2.2 ip-transparent
""",
        expect_reject=True,
    )

    saved, _ = _reset_and_reload(
        r1,
        """
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 local-role customer
""",
        """
router bgp 65001
 neighbor 192.0.2.2 remote-as auto
""",
        expect_reject=False,
    )
    assert "neighbor 192.0.2.2 local-role customer" in saved


def test_allowas_in_vpn_and_vrf_import():
    """'allowas-in vpn import' and 'import vrf allowas-in' keep their count, exclude
    each other, and are refused next to the opposite kind of leaking."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _reload_bgpd_with_config(
        r1,
        """!
int r1-eth0
 ip address 192.0.2.1/24
!
router bgp 65001
 bgp router-id 192.0.2.1
!
router bgp 65002 vrf vrf1
 bgp router-id 192.0.2.1
!
""",
        "allowas_in_import_base",
    )

    def vrf1_af(*lines):
        return (
            ["router bgp 65002 vrf vrf1", "address-family ipv4 unicast"]
            + list(lines)
            + ["exit-address-family"]
        )

    def vrf1_block():
        run = r1.vtysh_cmd("show running-config")
        start = run.index("router bgp 65002 vrf vrf1")
        return run[start:]

    # The VPN to VRF form keeps a non-default count and renders it.
    _accept(r1, vrf1_af("allowas-in vpn import 5"))
    block = vrf1_block()
    assert "allowas-in vpn import 5" in block, block
    assert "import vrf allowas-in" not in block, block

    # The default count (3) is not rendered, as for neighbor allowas-in.
    _accept(r1, vrf1_af("allowas-in vpn import 3"))
    block = vrf1_block()
    assert "allowas-in vpn import\n" in block, block
    assert "allowas-in vpn import 3" not in block, block

    # The VRF to VRF form replaces it instead of coexisting.
    _accept(r1, vrf1_af("import vrf allowas-in 2"))
    block = vrf1_block()
    assert "import vrf allowas-in 2" in block, block
    assert "allowas-in vpn import" not in block, block

    _accept(r1, vrf1_af("no import vrf allowas-in"))
    block = vrf1_block()
    assert "import vrf allowas-in" not in block, block
    assert "allowas-in vpn import" not in block, block

    # VPN leaking is refused while a VRF import is configured.
    _accept(r1, vrf1_af("import vrf default"))
    out = _reject(r1, vrf1_af("allowas-in vpn import"))
    assert "import vrf" in out, out
    assert "allowas-in vpn import" not in vrf1_block()
    _accept(r1, vrf1_af("no import vrf default"))

    # The same check applies when the VRF is created by the same file.
    r1.vtysh_cmd("configure terminal\nno router bgp 65003 vrf vrf2\n")
    _reject(
        r1,
        """
router bgp 65003 vrf vrf2
 address-family ipv4 unicast
  import vrf default
  allowas-in vpn import
 exit-address-family
!
""",
    )
    # vtysh applies each command of the file as its own commit, so the VRF and
    # "import vrf default" are kept and only the conflicting command is refused.
    # The single-transaction case is covered by test_bgp_nb_candidate.
    run = r1.vtysh_cmd("show running-config")
    start = run.index("router bgp 65003 vrf vrf2")
    assert "import vrf default" in run[start:], run
    assert "allowas-in vpn import" not in run[start:], run


def _saved_running_config(router):
    saved = router.vtysh_cmd("show running-config")
    return (
        "\n".join(
            line
            for line in saved.splitlines()
            if not line.startswith(("Building configuration", "Current configuration"))
        )
        + "\n"
    )


def _nbr_send_community(router, addr):
    raw = router.vtysh_cmd(f"show bgp neighbors {addr} json")
    data = json.loads(raw)
    if addr not in data:
        raise AssertionError(raw)
    afi = data[addr].get("addressFamilyInfo", {}).get("ipv4Unicast", {})
    return afi.get("commAttriSentToNbr", "")


def _reload_router_bgp_65000(router, tag):
    """Earlier tests replace the default instance with another AS."""
    _reload_bgpd_with_config(
        router,
        """!
int r1-eth0
 ip address 192.0.2.1/24
!
router bgp 65000
 bgp router-id 192.0.2.1
 no bgp ebgp-requires-policy
!
""",
        tag,
    )


def test_no_neighbor_peer_group_deletes_member():
    """Classic "no neighbor X peer-group" deletes the neighbor and keeps the group."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _reload_router_bgp_65000(r1, "unbind_default_flags_base")
    _accept(
        r1,
        """
router bgp 65000
 neighbor PG_UNB peer-group
 neighbor PG_UNB remote-as 65002
 no neighbor PG_UNB capability fqdn
 no neighbor PG_UNB enforce-first-as
 address-family ipv4 unicast
  no neighbor PG_UNB send-community
 exit-address-family
 neighbor 192.0.2.80 peer-group PG_UNB
 neighbor 192.0.2.81 peer-group PG_UNB
 no neighbor 192.0.2.81 capability fqdn
 no neighbor 192.0.2.81 enforce-first-as
""",
    )

    assert "standard" not in _nbr_send_community(r1, "192.0.2.80")

    _accept(
        r1,
        """
router bgp 65000
 no neighbor 192.0.2.80 peer-group PG_UNB
 no neighbor 192.0.2.81 peer-group PG_UNB
""",
    )

    for addr in ("192.0.2.80", "192.0.2.81"):
        text = r1.vtysh_cmd(f"show bgp neighbors {addr}")
        data = json.loads(r1.vtysh_cmd(f"show bgp neighbors {addr} json"))
        assert "No such neighbor" in text, text
        assert data.get("bgpNoSuchNeighbor") is True, data

    running = r1.vtysh_cmd("show running-config")
    assert "\n neighbor PG_UNB peer-group\n" in running
    assert "\n no neighbor PG_UNB capability fqdn\n" in running
    assert "\n no neighbor PG_UNB enforce-first-as\n" in running
    assert "\n  no neighbor PG_UNB send-community\n" in running
    assert "192.0.2.80" not in running
    assert "192.0.2.81" not in running


def test_peer_group_member_capability_override_survives_save():
    """A member capability that differs from the group is saved when it matches the global default."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    _reload_router_bgp_65000(r1, "member_cap_override_base")
    _accept(
        r1,
        """
router bgp 65000
 no bgp default dynamic-capability
 neighbor PG_DYN peer-group
 neighbor PG_DYN capability dynamic
 neighbor 192.0.2.90 remote-as 65002
 neighbor 192.0.2.90 peer-group PG_DYN
 neighbor 192.0.2.90 capability dynamic
""",
    )
    running = r1.vtysh_cmd("show running-config")
    assert "\n neighbor PG_DYN capability dynamic\n" in running
    assert "\n neighbor 192.0.2.90 capability dynamic\n" in running
    assert "no neighbor 192.0.2.90 capability dynamic" not in running

    _accept(
        r1,
        """
router bgp 65000
 bgp default dynamic-capability
 bgp default link-local-capability
 bgp default software-version-capability
 bgp default software-version-capability latest-encoding
 neighbor PG_CAP peer-group
 no neighbor PG_CAP capability dynamic
 no neighbor PG_CAP capability link-local
 no neighbor PG_CAP capability software-version
 no neighbor PG_CAP capability software-version latest-encoding
 neighbor 192.0.2.91 remote-as 65002
 neighbor 192.0.2.91 peer-group PG_CAP
 neighbor 192.0.2.91 capability dynamic
 neighbor 192.0.2.91 capability link-local
 neighbor 192.0.2.91 capability software-version
 neighbor 192.0.2.91 capability software-version latest-encoding
""",
    )
    saved = _saved_running_config(r1)
    for line in (
        "\n no neighbor PG_CAP capability dynamic\n",
        "\n no neighbor PG_CAP capability link-local\n",
        "\n no neighbor PG_CAP capability software-version\n",
        "\n no neighbor PG_CAP capability software-version latest-encoding\n",
        "\n neighbor 192.0.2.91 capability dynamic\n",
        "\n neighbor 192.0.2.91 capability link-local\n",
        "\n neighbor 192.0.2.91 capability software-version\n",
        "\n neighbor 192.0.2.91 capability software-version latest-encoding\n",
    ):
        assert line in saved, saved

    _reload_bgpd_with_config(r1, saved, "member_cap_override")
    reloaded = r1.vtysh_cmd("show running-config")
    for line in (
        "\n neighbor 192.0.2.91 capability dynamic\n",
        "\n neighbor 192.0.2.91 capability link-local\n",
        "\n neighbor 192.0.2.91 capability software-version\n",
        "\n neighbor 192.0.2.91 capability software-version latest-encoding\n",
    ):
        assert line in reloaded, reloaded


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
