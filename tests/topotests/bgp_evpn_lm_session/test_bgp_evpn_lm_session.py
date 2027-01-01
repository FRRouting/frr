#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026, Cisco Systems, Inc.
# Nageswara Soma <nsoma@cisco.com>

"""
EVPN config must survive a client disconnect, and be replayed afterwards.

bgpd keeps a second, synchronous zserv session (session_id 1) for the
label manager. That session does not own advertise-all-vni,
advertise-default-gw, or advertise-svi-ip. On bgpd exit both sessions
close: the primary close retains those knobs for graceful restart, and
the label-manager close used to take the same cleanup path and zero
them again.

Retaining that config means a reconnecting client re-sends a value zebra
already holds, so there is no transition for zebra to act on. Zebra has
to replay what it kept instead: the VNIs, and the BUM flooding mode the
same message carries. These tests restart bgpd with graceful restart
configured, which is the case where the config is retained, and check
each of those comes back.

The label-manager test itself opens a BGP zserv session with the
label-manager identity, waits until zebra has accepted the hello, then
closes it. The knobs must stay set. A following close of a session_id 0
BGP client must still clear them. The mutating tests restore configuration
and reconnect bgpd afterwards so they can run independently.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import (
    create_address_on_interface,
    get_interface_in_kernel,
    kill_router_daemons,
    start_router_daemons,
)
from lib.evpn import (
    evpn_fdb_monitor_adds,
    evpn_kernel_vxlan_fdb_entry,
    evpn_plumb_vni,
    evpn_start_fdb_monitor,
    evpn_stop_fdb_monitor,
    evpn_verify_bgp_vrf_l3vni,
    evpn_verify_type5_prefix,
    evpn_zebra_mac_entry,
)
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

HELPER = os.path.join(CWD, "zserv_bgp_session.py")


L2VNI = 100
L3VNI = 1000
VTEP_IP = {"r1": "10.100.0.1", "r2": "10.100.0.2"}
PEER_IP = {"r1": "10.0.1.2", "r2": "10.0.1.1"}
SVI_IP = {"r1": "192.168.50.1/24", "r2": "192.168.50.2/24"}


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth0", "r2-eth0")


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF/EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # L2VNI 100 on a bridge that doubles as the SVI, plus L3VNI 1000 in
    # vrf-blue. That covers the EVPN config a reconnecting client has to
    # be told about again: VNIs, SVI MAC-IPs and the BUM flooding mode.
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        router.net.add_l3vrf("vrf-blue", 10)
        for vni in (L2VNI, L3VNI):
            evpn_plumb_vni(
                router, vni, VTEP_IP[name], vrf="vrf-blue", learning=True, flooding=True
            )
        create_address_on_interface(tgen, name, "br%d" % L2VNI, SVI_IP[name])
        topotest.sysctl_assure(router.net, "net.ipv4.ip_forward", 1, raises=True)

    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _bgp_zserv_count(router, session_id):
    output = router.vtysh_cmd("show zebra client")
    if session_id:
        return output.count("Client: bgp [%d]" % session_id)
    return len(re.findall(r"(?m)^Client: bgp$", output))


def _evpn_knobs(router):
    data = router.vtysh_cmd("show evpn json", isjson=True)
    if not isinstance(data, dict):
        return "show evpn json returned %r" % (data,)
    gateway = data.get("advertiseGatewayMacip")
    svi = data.get("advertiseSviMacip")
    if gateway != "Yes" or svi != "Yes":
        return "advertiseGatewayMacip=%s advertiseSviMacip=%s" % (gateway, svi)
    return None


def _evpn_knobs_cleared(router):
    data = router.vtysh_cmd("show evpn json", isjson=True)
    if not isinstance(data, dict):
        return "show evpn json returned %r" % (data,)
    gateway = data.get("advertiseGatewayMacip")
    svi = data.get("advertiseSviMacip")
    if gateway == "Yes" or svi == "Yes":
        return "advertiseGatewayMacip=%s advertiseSviMacip=%s" % (gateway, svi)
    return None


def _count_is(router, session_id, expected):
    count = _bgp_zserv_count(router, session_id)
    if count != expected:
        return "bgp session_id %s count %s, want %s" % (session_id, count, expected)
    return None


class _ZservHold:
    """BGP zserv session that stays up until release()."""

    def __init__(self, router, session_id):
        self.router = router
        self.session_id = session_id
        tag = "evpn-lm-%s-%s" % (router.name, session_id)
        self.ready = os.path.join(router.logdir, "%s.ready" % tag)
        self.release_path = os.path.join(router.logdir, "%s.release" % tag)
        self.log_path = os.path.join(router.logdir, "%s.log" % tag)
        self.proc = None
        self.logf = None

    def start(self):
        for path in (self.ready, self.release_path):
            Path(path).unlink(missing_ok=True)
        self.logf = open(self.log_path, "w", encoding="utf-8")
        self.proc = self.router.popen(
            [
                sys.executable,
                HELPER,
                "/var/run/%s/zserv.api" % self.router.routertype,
                str(self.session_id),
                self.ready,
                self.release_path,
            ],
            stdout=self.logf,
            stderr=subprocess.STDOUT,
        )

    def wait_until_accepted(self, baseline):
        """Wait until zebra shows this session in addition to baseline."""
        want = baseline + 1

        def check():
            if self.proc.poll() is not None:
                return "helper exited %s before zebra accepted the hello: %s" % (
                    self.proc.returncode,
                    _log_tail(self.log_path),
                )
            return _count_is(self.router, self.session_id, want)

        _, result = topotest.run_and_expect(check, None)
        assert result is None, result

    def release(self):
        if self.proc is None:
            return
        Path(self.release_path).touch()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        if self.logf is not None:
            self.logf.close()
            self.logf = None
        self.proc = None


def _log_tail(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as logf:
            return logf.read()[-500:]
    except OSError as error:
        return str(error)


def _evpn_peer_established(router):
    data = router.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    if not isinstance(data, dict):
        return "show bgp l2vpn evpn summary json returned %r" % (data,)
    peer = data.get("peers", {}).get(PEER_IP[router.name], {})
    if peer.get("state") != "Established":
        return "peer %s state %s" % (PEER_IP[router.name], peer.get("state"))
    return None


def _bgp_knows_vnis(router, vnis):
    """bgpd learns its VNIs from zebra, so this is the replay seen by BGP."""
    data = router.vtysh_cmd("show bgp l2vpn evpn vni json", isjson=True)
    if not isinstance(data, dict):
        return "show bgp l2vpn evpn vni json returned %r" % (data,)
    missing = [vni for vni in vnis if str(vni) not in data]
    if missing:
        return "bgpd is missing VNIs %s, has %s" % (
            missing,
            sorted(key for key in data if key.isdigit()),
        )
    return None


def _bgp_has_macip_route(router, ip):
    """Gateway and SVI MAC-IPs reach bgpd as type-2 routes carrying the IP.

    The MAC replay skips ZEBRA_MAC_DEF_GW entries, so these only come back
    from the explicit gateway MAC-IP walk the replay does.
    """
    data = router.vtysh_cmd("show bgp l2vpn evpn route type macip json", isjson=True)
    if not isinstance(data, dict):
        return "show bgp l2vpn evpn route type macip json returned %r" % (data,)
    seen = []
    for routes in data.values():
        if not isinstance(routes, dict):
            continue
        for prefix in routes:
            if not isinstance(prefix, str) or not prefix.startswith("["):
                continue
            seen.append(prefix)
            if ip in prefix:
                return None
    return "no MAC-IP route for %s, have %s" % (ip, seen)


def _hrep_installed(router, vtep_ip):
    """HREP shows up as an all-zero MAC pointing at the remote VTEP."""
    entry = evpn_kernel_vxlan_fdb_entry(
        router, "00:00:00:00:00:00", None, vxlan="vxlan%d" % L2VNI, vtep=vtep_ip
    )
    if entry is not None:
        return None
    return "no HREP entry for %s on vxlan%d" % (vtep_ip, L2VNI)


def _remote_mac_state(router, mac, present):
    """Check the remote MAC in both zebra and the per-VNI VXLAN FDB."""
    entry = evpn_zebra_mac_entry(router, L2VNI, mac)
    fdb = evpn_kernel_vxlan_fdb_entry(router, mac, None, vxlan="vxlan%d" % L2VNI)
    if present:
        # MAC cleanup uses a strict comparison of second-resolution timestamps.
        # Ensure this entry predates the disconnect even on a fresh topology.
        if entry and entry.get("uptime") == "00:00:00":
            return "remote MAC %s is still in its first timestamp second" % mac
        expected = {"type": "remote", "remoteVtep": VTEP_IP["r2"]}
        if topotest.json_cmp(entry, expected) is None and fdb:
            if fdb["dst"] == VTEP_IP["r2"]:
                return None
    elif entry is None and fdb is None:
        return None
    return "remote MAC %s present=%s: zebra=%s FDB=%s" % (mac, present, entry, fdb)


def _restart_bgpd(tgen, name):
    """Restart bgpd without rewriting the config it will be given back."""
    kill_router_daemons(tgen, name, ["bgpd"], save_config=False)
    start_router_daemons(tgen, name, ["bgpd"])

    router = tgen.gears[name]
    _, result = topotest.run_and_expect(
        lambda: _evpn_peer_established(router), None, count=40, wait=2
    )
    assert result is None, "EVPN session did not come back on %s: %s" % (
        name,
        result,
    )


@pytest.fixture
def restore_evpn_config():
    """Restore the flooding config and recover from a synthetic client close."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    yield

    router = tgen.gears["r1"]
    if router.net.getDaemonPid("bgpd") is None:
        start_router_daemons(tgen, "r1", ["bgpd"])
    tgen.gears["r2"].vtysh_cmd(
        "configure terminal\n"
        "router bgp 65002\n"
        "address-family l2vpn evpn\n"
        "advertise-all-vni\n"
        "end",
        raises=True,
    )
    router.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65001\n"
        "address-family l2vpn evpn\n"
        "vni 100\n"
        "no flooding disable\n"
        "exit-vni\n"
        "flooding disable\n"
        "end\n"
        "write memory",
        raises=True,
    )
    _restart_bgpd(tgen, "r1")
    _, result = topotest.run_and_expect(lambda: _evpn_knobs(router), None)
    assert result is None, "EVPN config was not restored: %s" % result


def test_evpn_state_replayed_after_bgpd_restart():
    """Zebra must re-send its VNIs and MAC-IPs to a bgpd that reconnects.

    With graceful restart the EVPN config survives the disconnect, so the
    returning bgpd re-sends an unchanged advertise-all-vni. Zebra has to
    replay the VNIs anyway, or bgpd comes back believing it has none. The
    gateway and SVI MAC-IPs ride a separate walk and are checked too, so
    dropping either half of the replay fails this test.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]
    svi_ip = SVI_IP["r1"].split("/")[0]

    _, result = topotest.run_and_expect(
        lambda: _bgp_knows_vnis(router, (L2VNI, L3VNI)), None, count=40, wait=2
    )
    assert result is None, "VNIs were not learned before the restart: %s" % result

    _, result = topotest.run_and_expect(
        lambda: _bgp_has_macip_route(router, svi_ip), None, count=40, wait=2
    )
    assert result is None, "MAC-IP was not advertised before the restart: %s" % result

    _, result = topotest.run_and_expect(
        lambda: evpn_verify_bgp_vrf_l3vni(router, "vrf-blue", L3VNI),
        None,
        count=40,
        wait=2,
    )
    assert result is None, "Tenant VRF was not ready before restart: %s" % result

    # advertise-subnet rejects the command until its tenant BGP instance exists.
    # Enable it after VNI discovery and save it for the daemon restart.
    router.vtysh_cmd(
        "configure terminal\n"
        "router bgp 65001\n"
        "address-family l2vpn evpn\n"
        "vni 100\n"
        "advertise-subnet\n"
        "end\n"
        "write memory",
        raises=True,
    )

    _, result = topotest.run_and_expect(
        lambda: evpn_verify_type5_prefix(router, "192.168.50.0/24"),
        None,
        count=40,
        wait=2,
    )
    assert result is None, "SVI subnet was not advertised before restart: %s" % result

    logger.info("Restarting bgpd on r1 with its EVPN config retained")
    _restart_bgpd(tgen, "r1")

    _, result = topotest.run_and_expect(
        lambda: _bgp_knows_vnis(router, (L2VNI, L3VNI)), None, count=40, wait=2
    )
    assert result is None, "VNIs were not replayed after the restart: %s" % result

    _, result = topotest.run_and_expect(
        lambda: _bgp_has_macip_route(router, svi_ip), None, count=40, wait=2
    )
    assert result is None, "MAC-IP was not replayed after the restart: %s" % result

    _, result = topotest.run_and_expect(
        lambda: evpn_verify_type5_prefix(router, "192.168.50.0/24"),
        None,
        count=40,
        wait=2,
    )
    assert result is None, "SVI subnet was not replayed after restart: %s" % result


def _prepare_flood_restart(router, per_vni=False):
    """Save HREP for startup while leaving the running flood mode disabled."""
    _, result = topotest.run_and_expect(
        lambda: _evpn_peer_established(router), None, count=40, wait=2
    )
    assert result is None, "EVPN session is not up: %s" % result

    _, result = topotest.run_and_expect(
        lambda: topotest.router_json_cmp(
            router,
            "show evpn vni %d json" % L2VNI,
            {"remoteVteps": [{"ip": VTEP_IP["r2"], "flood": "HER"}]},
        ),
        None,
        count=40,
        wait=2,
    )
    assert result is None, "remote VTEP was not cached before restart: %s" % result

    # Save HREP for the restart, then disable flooding only in the running
    # config so zebra retains a different mode while bgpd is down.
    evpn_config = "configure terminal\nrouter bgp 65001\naddress-family l2vpn evpn\n"
    if per_vni:
        evpn_config += "vni %d\n" % L2VNI
    hrep_config = "flooding head-end-replication" if per_vni else "no flooding disable"
    router.vtysh_cmd(evpn_config + hrep_config + "\nend\nwrite memory")
    _, result = topotest.run_and_expect(
        lambda: _hrep_installed(router, VTEP_IP["r2"]), None, count=40, wait=2
    )
    assert result is None, "HREP entry was not installed: %s" % result

    router.vtysh_cmd(evpn_config + "flooding disable\nend")
    _, result = topotest.run_and_expect(
        lambda: _hrep_installed(router, VTEP_IP["r2"]) is not None,
        True,
        count=40,
        wait=2,
    )
    assert result is True, "HREP entry is present while flooding is disabled"


@pytest.mark.parametrize("per_vni", [False, True], ids=["global", "per-vni"])
def test_bum_flood_mode_restored_after_bgpd_restart(restore_evpn_config, per_vni):
    """Restore HREP for a refreshed VTEP with an unchanged remote mode."""
    tgen = get_topogen()
    router = tgen.gears["r1"]
    _prepare_flood_restart(router, per_vni=per_vni)

    logger.info("Restarting bgpd on r1 without 'flooding disable'")
    kill_router_daemons(tgen, "r1", ["bgpd"], save_config=False)
    start_router_daemons(tgen, "r1", ["bgpd"])

    _, result = topotest.run_and_expect(
        lambda: _hrep_installed(router, VTEP_IP["r2"]), None, count=40, wait=2
    )
    assert result is None, "retained VTEP was not reinstalled: %s" % result


def test_stale_entries_swept_after_bgpd_restart(restore_evpn_config):
    """Sweep withdrawn VTEPs and MACs without even transient stale HREP installs."""
    tgen = get_topogen()
    router = tgen.gears["r1"]
    _prepare_flood_restart(router)

    r2 = tgen.gears["r2"]
    remote_mac = get_interface_in_kernel(tgen, "r2", "br%d" % L2VNI)["address"]
    _, result = topotest.run_and_expect(
        lambda: _remote_mac_state(router, remote_mac, True), None, count=40, wait=2
    )
    assert result is None, "remote SVI MAC was not installed: %s" % result

    monitor = evpn_start_fdb_monitor(router)
    try:
        logger.info("Stopping bgpd on r1 before withdrawing r2's VNI")
        kill_router_daemons(tgen, "r1", ["bgpd"], save_config=False)
        r2.vtysh_cmd(
            "configure terminal\n"
            "router bgp 65002\n"
            "address-family l2vpn evpn\n"
            "no advertise-all-vni\n"
            "end"
        )
        assert (
            _remote_mac_state(router, remote_mac, True) is None
        ), "remote SVI MAC was not retained while bgpd was down"
        start_router_daemons(tgen, "r1", ["bgpd"])

        _, result = topotest.run_and_expect(
            lambda: _bgp_knows_vnis(router, (L2VNI, L3VNI)), None, count=40, wait=2
        )
        assert result is None, "VNIs were not replayed: %s" % result
        _, result = topotest.run_and_expect(
            lambda: _evpn_peer_established(router), None, count=40, wait=2
        )
        assert result is None, "EVPN session did not come back: %s" % result
        _, result = topotest.run_and_expect(
            lambda: topotest.router_json_cmp(
                router, "show evpn vni %d json" % L2VNI, {"numRemoteVteps": 0}
            ),
            None,
            count=40,
            wait=2,
        )
        assert result is None, "stale VTEP was not swept after route sync: %s" % result
        _, result = topotest.run_and_expect(
            lambda: _remote_mac_state(router, remote_mac, False), None, count=40, wait=2
        )
        assert result is None, "stale remote MAC was not swept: %s" % result
        assert monitor.poll() is None, "FDB monitor exited before reconnect completed"
    finally:
        events = evpn_stop_fdb_monitor(monitor)

    stale_adds = evpn_fdb_monitor_adds(
        events, "00:00:00:00:00:00", VTEP_IP["r2"], "vxlan%d" % L2VNI
    )
    assert not stale_adds, (
        "stale HREP entry was installed before GR sweep: %s" % stale_adds
    )

    assert (
        _hrep_installed(router, VTEP_IP["r2"]) is not None
    ), "stale HREP entry was installed for withdrawn VTEP"


def test_evpn_config_survives_label_manager_close(restore_evpn_config):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    router = tgen.gears["r1"]

    _, result = topotest.run_and_expect(lambda: _evpn_knobs(router), None)
    assert result is None, "EVPN knobs were not installed: %s" % result

    _, result = topotest.run_and_expect(lambda: _count_is(router, 1, 1), None)
    assert result is None, "label-manager session did not connect: %s" % result

    logger.info("Closing a BGP zserv session with session_id 1")
    label_sessions = _bgp_zserv_count(router, 1)
    hold = _ZservHold(router, 1)
    hold.start()
    try:
        hold.wait_until_accepted(label_sessions)
    finally:
        hold.release()

    _, result = topotest.run_and_expect(lambda: _count_is(router, 1, 1), None)
    assert result is None, "label-manager session did not remain: %s" % result
    assert _bgp_zserv_count(router, 0) == 1, "primary BGP zserv session dropped"
    assert _evpn_knobs(router) is None, _evpn_knobs(router)

    logger.info("Closing a BGP zserv session with session_id 0")
    primary_sessions = _bgp_zserv_count(router, 0)
    hold = _ZservHold(router, 0)
    hold.start()
    try:
        hold.wait_until_accepted(primary_sessions)
    finally:
        hold.release()

    _, result = topotest.run_and_expect(
        lambda: _count_is(router, 0, primary_sessions), None
    )
    assert result is None, "primary BGP session count did not settle: %s" % result
    _, result = topotest.run_and_expect(lambda: _evpn_knobs_cleared(router), None)
    assert result is None, result
