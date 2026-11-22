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


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
