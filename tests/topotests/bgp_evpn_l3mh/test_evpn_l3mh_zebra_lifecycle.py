# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

"""L3MH configuration reload and Zebra shutdown."""

import json
import os
import re

from functools import partial
from lib import topotest
from lib.topogen import get_topogen

from .l3mh_topology import (
    HOST_VID,
    L3VNI,
    WAIT_COUNT,
    WAIT_STEP,
    _mac_static_pinned,
    _neigh_synced,
    _raw_evpn_peer,
)

import pytest

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def test_frr_reload_l3vni_neigh_token_in_place():
    """
    frr-reload.py applies a token-only change of 'advertise-all-vni
    [l3vni-neigh]' in place: it must not emit 'no advertise-all-vni' (which
    would bounce EVPN), only the new 'advertise-all-vni[ l3vni-neigh]' line.
    Both directions are driven through a real --reload on leaf2 (RX side), and
    the resulting zebra flag and synced neighbor are checked. Removing the
    line entirely must plan the bare 'no advertise-all-vni', since the token
    form of the 'no' command keeps EVPN enabled.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2, leaf3 = tgen.gears["leaf2"], tgen.gears["leaf3"]
    mac, ip = "00:00:5e:00:53:ef", "45.0.0.223"
    with _raw_evpn_peer(leaf2, leaf3, mac, ip) as send:
        send(f"announce 0 {L3VNI}")
        frrreload = os.path.join(
            tgen.config.get(tgen.CONFIG_SECTION, "frrdir"), "frr-reload.py"
        )
        # FRR 10.7.1 defaults to /usr/bin even when the test uses a custom build.
        vtysh = leaf2.cmd_raises("command -v vtysh").strip()
        reload_command = [frrreload, "--bindir", os.path.dirname(vtysh)]
        rundir = os.path.join(tgen.logdir, "leaf2")
        conf_on = os.path.join(rundir, "l3mh-token-on.conf")
        conf_off = os.path.join(rundir, "l3mh-token-off.conf")
        conf_none = os.path.join(rundir, "l3mh-evpn-off.conf")

        leaf2.cmd_raises("vtysh -c 'write terminal no-header' > %s" % conf_on)
        with open(conf_on) as f:
            running = f.read()
        assert (
            "advertise-all-vni l3vni-neigh" in running
        ), "baseline running-config lacks advertise-all-vni l3vni-neigh"
        with open(conf_off, "w") as f:
            f.write(
                running.replace("advertise-all-vni l3vni-neigh", "advertise-all-vni")
            )
        with open(conf_none, "w") as f:
            f.write(running.replace("  advertise-all-vni l3vni-neigh\n", ""))

        def _zebra_flag_is(want):
            try:
                js = json.loads(leaf2.vtysh_cmd("show evpn json"))
            except Exception as exc:  # pragma: no cover - defensive
                return "cannot parse 'show evpn json': %s" % exc
            if "advertiseL3vniNeigh" not in js:
                return "zebra EVPN not enabled: %s" % js
            if js["advertiseL3vniNeigh"] != want:
                return "zebra advertiseL3vniNeigh=%s (expected %s)" % (
                    js["advertiseL3vniNeigh"],
                    want,
                )
            return None

        def _synced_is(want):
            if _neigh_synced(leaf2, ip) == want:
                return None
            return f"{ip} synced on leaf2: {not want} (expected {want})"

        def _expect(fn, *args):
            _, result = topotest.run_and_expect(
                partial(fn, *args), None, count=WAIT_COUNT, wait=WAIT_STEP
            )
            assert result is None, result

        def _check_plan(conf, want_add):
            out = leaf2.cmd_raises([*reload_command, "--test", conf])
            lines = [l.strip() for l in out.splitlines()]
            assert not any(l.startswith("no advertise-all-vni") for l in lines), (
                "frr-reload would bounce EVPN:\n%s" % out
            )
            assert want_add in lines, "frr-reload does not add '%s':\n%s" % (
                want_add,
                out,
            )

        _expect(_synced_is, True)

        # Whole-line removal (plan only; applying it would tear EVPN down).
        out = leaf2.cmd_raises([*reload_command, "--test", conf_none])
        lines = [l.strip() for l in out.splitlines()]
        assert "no advertise-all-vni" in lines and not any(
            "advertise-all-vni l3vni-neigh" in l for l in lines
        ), ("frr-reload must remove EVPN with bare 'no advertise-all-vni':\n%s" % out)

        try:
            _check_plan(conf_off, "advertise-all-vni")
            leaf2.cmd_raises([*reload_command, "--reload", conf_off])
            _expect(_zebra_flag_is, "No")
            _expect(_synced_is, False)

            _check_plan(conf_on, "advertise-all-vni l3vni-neigh")
            leaf2.cmd_raises([*reload_command, "--reload", conf_on])
            _expect(_zebra_flag_is, "Yes")
            _expect(_synced_is, True)
        finally:
            leaf2.vtysh_cmd(
                "configure terminal\nrouter bgp 65012\n"
                " address-family l2vpn evpn\n  advertise-all-vni l3vni-neigh\n"
            )


def test_evpn_owner_shutdown_flushes_l3_sync():
    """Graceful Zebra shutdown removes synced kernel state before process exit."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf2, leaf3 = tgen.gears["leaf2"], tgen.gears["leaf3"]
    mac, ip = "00:00:5e:00:53:e4", "45.0.0.221"

    def _check(installed):
        if _neigh_synced(leaf2, ip) != installed:
            return f"synced neighbor {ip}, expected installed={installed}"
        if _mac_static_pinned(leaf2, mac, HOST_VID) != installed:
            return f"sync-MAC pin {mac}, expected installed={installed}"
        return None

    with _raw_evpn_peer(leaf2, leaf3, mac, ip) as send:
        send(f"announce 0 {L3VNI}")
        _, result = topotest.run_and_expect(
            partial(_check, True), None, count=WAIT_COUNT, wait=WAIT_STEP
        )
        assert result is None, result

        def _exited(status):
            try:
                status.seek(0)
                state = status.read()
            except ProcessLookupError:
                return True
            # A terminated daemon may still have a PID until its parent reaps it.
            return re.search(r"^State:\s+[XZ]\b", state, re.MULTILINE) is not None

        pid = int(leaf2.cmd_raises("cat /var/run/frr/zebra.pid"))
        # Open before sending SIGTERM so a reused PID cannot satisfy the check.
        with open(f"/proc/{pid}/status", encoding="utf-8") as status:
            leaf2.cmd_raises(f"kill -TERM {pid}")
            try:
                _, result = topotest.run_and_expect(
                    partial(_exited, status), True, count=WAIT_COUNT, wait=WAIT_STEP
                )
                assert result is True, "Zebra did not complete shutdown"
                result = _check(False)
                assert result is None, result
            finally:
                assert not leaf2.startDaemons(["zebra"])
