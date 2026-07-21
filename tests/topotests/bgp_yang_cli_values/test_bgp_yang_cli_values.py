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


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
