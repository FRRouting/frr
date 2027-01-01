#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bgp_evpn_mac_move_back.py
#
# A MAC that moves to the other PE and back: VLAN-unaware bridges.
#
# The MAC moves make-before-break to PE2 and back (see
# common_bgp_evpn_mac_move_back.py for the topology and why), with a
# VLAN-unaware bridge and a vxlan device per VNI; the vxlan ports have
# learning off and neigh_suppress on.
#
# 1. After the move back, PE1 holds the MAC as local and the vxlan device holds
#    no entry for it to PE2.
# 2. An FDB re-read on PE1 (advertise-all-vni off/on) keeps the MAC local and
#    PE2 keeps the route to PE1.
# 3. A leftover planted by hand (the state a zebra without the fix leaves
#    behind) is removed as soon as zebra sees it, and the MAC stays local.
# 4. The same leftover in the kernel when zebra and bgpd start: the MAC is
#    local after the restart and PE2 reaches it through PE1.
# 5. Enabling DAD freeze clears existing warn-only MAC and neighbor
#    duplicate state.
# 6. A frozen duplicate survives a bgpd restart with integrated or split config.
#
# The move back (1) and the two leftover steps (3, 4) also watch the FDB and
# check that the bridge's local entry on PE1's access port is never deleted.
# Every step checks that the same MAC in VNI 200 keeps its vxlan entry to PE2.
#

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.common_config import (  # noqa: E402
    add_static_neighbor,
    apply_raw_config,
    cleanup_steps,
    delete_static_neighbor,
    kill_router_daemons,
    start_router_daemons,
)
from lib.evpn import (  # noqa: E402
    evpn_get_kernel_neigh,
    evpn_kernel_vxlan_fdb_entry,
    evpn_verify_evpn_peer_established,
    evpn_zebra_mac_entry,
)
from lib.topogen import TopoRouter, get_topogen  # noqa: E402

from .common_bgp_evpn_mac_move_back import (  # noqa: E402
    MAC,
    VTEP,
    mac_is,
    assert_vni200_intact,
    setup,
    step_fdb_reread_keeps_local_mac,
    step_leftover_across_restart,
    step_leftover_seen_live_is_removed,
    step_mac_home_on_pe1,
    step_move_to_pe2_and_back,
    talk,
    teardown,
    wait,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]


def setup_module(mod):
    setup(mod, "unaware", CWD)


def teardown_module(mod):
    teardown(mod)


def test_mac_home_on_pe1():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    step_mac_home_on_pe1()


def test_move_to_pe2_and_back():
    step_move_to_pe2_and_back()


def test_leftover_seen_live_is_removed():
    step_leftover_seen_live_is_removed()


# The FDB reread rebuilds EVPN state and can queue remote MAC updates.
# Run the live cleanup check before that rebuild to isolate its FDB events.
def test_fdb_reread_keeps_local_mac():
    step_fdb_reread_keeps_local_mac()


def test_leftover_across_restart():
    step_leftover_across_restart()


@pytest.mark.parametrize("freeze", ["permanent", "30"])
def test_freeze_after_warn_only_detection(freeze):
    """Enabling freeze clears existing warn-only MAC and neighbor duplicate state."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1, pe2 = tgen.gears["PE1"], tgen.gears["PE2"]
    step_mac_home_on_pe1()
    ip = "192.168.101.22"

    def configure_dad(*commands):
        result = apply_raw_config(
            tgen,
            {
                "PE1": {
                    "raw_config": [
                        "router bgp 101",
                        "address-family l2vpn evpn",
                        *commands,
                    ]
                }
            },
        )
        assert result is True, result

    def check_entry(command, expected):
        wait(
            lambda: topotest.router_json_cmp(pe1, command, expected),
            command,
        )

    mac_command = f"show evpn mac vni 100 mac {MAC} json"
    neigh_command = f"show evpn arp-cache vni 100 ip {ip} json"
    try:
        configure_dad("dup-addr-detection max-moves 2 time 1800")
        pe1.vtysh_cmd("clear evpn dup-addr vni all")
        check_entry("show evpn json", {"isDetectionFreeze": False, "maxMoves": 2})

        # Make-before-break moves leave the last owner remote on PE1.
        for owner, old_owner, host in (
            (pe2, pe1, "host2"),
            (pe1, pe2, "host1"),
            (pe2, pe1, "host2"),
        ):
            owner.link_enable(f"{owner.name}-eth1", True)
            talk(host)
            old_owner.link_enable(f"{old_owner.name}-eth1", False)
            wait(
                lambda: mac_is(old_owner.name, 100, "remote", VTEP[owner.name]),
                f"MAC moved to {owner.name}",
            )

        check_entry(mac_command, {MAC: {"type": "remote", "isDuplicate": True}})
        # The remote neighbor inherits the MAC's warn-only duplicate flag.
        assert not add_static_neighbor(pe2, ip, MAC, "br100")
        check_entry(
            neigh_command, {"type": "remote", "isDuplicate": True, "state": "active"}
        )
        assert evpn_kernel_vxlan_fdb_entry(pe1, MAC, None, "vxlan100")
        wait(
            lambda: None if evpn_get_kernel_neigh(pe1, ip) else "absent",
            "Installed neighbor",
        )
        assert MAC in pe1.vtysh_cmd("show evpn mac vni all duplicate")

        configure_dad(f"dup-addr-detection freeze {freeze}")
        check_entry("show evpn json", {"isDetectionFreeze": True})
        check_entry(mac_command, {MAC: {"type": "remote", "isDuplicate": False}})
        check_entry(
            neigh_command, {"type": "remote", "isDuplicate": False, "state": "active"}
        )
        assert MAC not in pe1.vtysh_cmd("show evpn mac vni all duplicate")
        assert evpn_kernel_vxlan_fdb_entry(pe1, MAC, None, "vxlan100")
        assert evpn_get_kernel_neigh(pe1, ip)

        assert_vni200_intact()
    finally:
        with cleanup_steps("DAD freeze") as cleanup:
            cleanup(
                "Disable freeze",
                configure_dad,
                f"no dup-addr-detection freeze {freeze}",
            )
            cleanup(
                "Restore DAD thresholds",
                configure_dad,
                "dup-addr-detection max-moves 5 time 180",
            )
            cleanup("Remove test neighbor", delete_static_neighbor, pe2, ip, "br100")
            cleanup("Restore PE1 access port", pe1.link_enable, "PE1-eth1", True)
            cleanup("Disable PE2 access port", pe2.link_enable, "PE2-eth1", False)
            cleanup("Learn host on PE1", talk, "host1")


@pytest.mark.parametrize("config_mode", ["integrated", "split"])
def test_frozen_duplicate_survives_bgpd_restart(config_mode):
    """Replaying freeze configuration must preserve an already frozen MAC."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1, pe2 = tgen.gears["PE1"], tgen.gears["PE2"]
    step_mac_home_on_pe1()
    skip_unified_vtysh = pe1.net.skip_unified_vtysh
    bgpd_options = pe1.net.daemons_options.get("bgpd", "")

    def configure(*commands):
        result = apply_raw_config(tgen, {"PE1": {"raw_config": list(commands)}})
        assert result is True, result

    def check_mac():
        return topotest.router_json_cmp(
            pe1,
            f"show evpn mac vni 100 mac {MAC} json",
            {MAC: {"type": "local", "isDuplicate": True}},
        )

    try:
        configure(
            "router bgp 101",
            "bgp graceful-restart",
            "bgp graceful-restart preserve-fw-state",
            "bgp graceful-restart select-defer-time 0",
            "address-family l2vpn evpn",
            "dup-addr-detection max-moves 1000 time 1800",
            "dup-addr-detection freeze permanent",
        )
        wait(
            lambda: topotest.router_json_cmp(
                pe1, "show evpn json", {"isDetectionFreeze": True, "maxMoves": 1000}
            ),
            "Freeze policy applied before MAC moves",
        )
        pe1.vtysh_cmd("clear evpn dup-addr vni all")
        pe1.vtysh_cmd("clear bgp *")
        wait(
            lambda: evpn_verify_evpn_peer_established(pe1, "10.0.1.2"),
            "EVPN session after enabling GR",
        )
        # Let the EVPN session replay settle before moving the MAC.
        for router, peer in ((pe1, "10.0.1.2"), (pe2, "10.0.1.1")):
            wait(
                lambda router=router, peer=peer: topotest.router_json_cmp(
                    router,
                    f"show bgp neighbors {peer} json",
                    {
                        peer: {
                            "gracefulRestartInfo": {"endOfRibRecv": {"l2VpnEvpn": True}}
                        }
                    },
                ),
                f"{router.name} received EVPN End-of-RIB",
            )
        wait(
            lambda: mac_is("PE2", 100, "remote", VTEP["PE1"]),
            "PE2 remote MAC restored after EVPN replay",
        )
        moves = [(pe2, pe1, "host2"), (pe1, pe2, "host1"), (pe2, pe1, "host2")]
        for owner, old_owner, host in moves:
            owner.link_enable(f"{owner.name}-eth1", True)
            talk(host)
            wait(lambda: mac_is(owner.name, 100, "local"), "New local owner")
            wait(
                lambda: mac_is(old_owner.name, 100, "remote", VTEP[owner.name]),
                "Remote move received",
            )
            old_owner.link_enable(f"{old_owner.name}-eth1", False)

        # Freeze on the next local move, regardless of extra updates received
        # while the BGP session and the preceding moves converged.
        max_moves = max(2, evpn_zebra_mac_entry(pe1, 100, MAC)["detectionCount"] + 1)
        configure(
            "router bgp 101",
            "address-family l2vpn evpn",
            f"dup-addr-detection max-moves {max_moves} time 1800",
        )
        wait(
            lambda: topotest.router_json_cmp(
                pe1, "show evpn json", {"maxMoves": max_moves}
            ),
            "Threshold for the next local move",
        )
        pe1.link_enable("PE1-eth1", True)
        talk("host1")
        wait(check_mac, "Local move freezes the MAC")
        pe2.link_enable("PE2-eth1", False)

        wait(check_mac, "MAC frozen before bgpd restart")
        assert MAC in pe1.vtysh_cmd("show evpn mac vni all duplicate")
        if config_mode == "split":
            config = pe1.vtysh_cmd("show running-config no-header", daemon="bgpd")
            # vtysh includes its own setting in the daemon's output.
            config = config.replace("service integrated-vtysh-config\n", "")
            assert "dup-addr-detection freeze permanent" in config
            config_path = os.path.join(pe1.logdir, pe1.name, "bgpd-split.conf")
            with open(config_path, "w") as config_file:
                config_file.write(config)
            # Explicitly select split config while frr.conf is still present.
            pe1.load_config(
                TopoRouter.RD_BGP,
                config_path,
                param=f"{bgpd_options} -f /etc/frr/bgpd.conf".strip(),
            )
            pe1.net.skip_unified_vtysh = True
        result = kill_router_daemons(tgen, "PE1", ["bgpd"])
        assert not result, result
        result = start_router_daemons(tgen, "PE1", ["bgpd"])
        assert not result, result
        wait(
            lambda: evpn_verify_evpn_peer_established(pe1, "10.0.1.2"),
            "EVPN session restored after bgpd restart",
        )
        wait(
            lambda: topotest.router_json_cmp(
                pe1,
                "show evpn json",
                {"isDetectionFreeze": True, "maxMoves": max_moves},
            ),
            "Freeze configuration replayed",
        )
        wait(check_mac, "Frozen duplicate survives bgpd restart")
        assert MAC in pe1.vtysh_cmd("show evpn mac vni all duplicate")
    finally:
        pe1.net.skip_unified_vtysh = skip_unified_vtysh
        pe1.net.daemons_options["bgpd"] = bgpd_options
        with cleanup_steps("Frozen duplicate restart") as cleanup:
            if config_mode == "split":
                cleanup(
                    "Remove split bgpd configuration",
                    pe1.cmd_raises,
                    "rm -f /etc/frr/bgpd.conf",
                )
            cleanup(
                "Restore DAD configuration",
                configure,
                "router bgp 101",
                "address-family l2vpn evpn",
                "no dup-addr-detection freeze permanent",
                "dup-addr-detection max-moves 5 time 180",
            )
            cleanup("Clear duplicates", pe1.vtysh_cmd, "clear evpn dup-addr vni all")
            cleanup("Restore PE1 access port", pe1.link_enable, "PE1-eth1", True)
            cleanup("Disable PE2 access port", pe2.link_enable, "PE2-eth1", False)
            cleanup("Learn host on PE1", talk, "host1")
            cleanup(
                "Disable GR",
                configure,
                "router bgp 101",
                "no bgp graceful-restart preserve-fw-state",
                "no bgp graceful-restart select-defer-time",
                "no bgp graceful-restart",
            )


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
