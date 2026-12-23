#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bgp_evpn_mac_move_back_vlan_aware.py
#
# A MAC that moves to the other PE and back: a VLAN-aware bridge.
#
# The MAC moves make-before-break to PE2 and back (see
# common_bgp_evpn_mac_move_back.py for the topology and why), with one
# VLAN-aware bridge and a vxlan device per VNI, each vxlan port untagged in
# its access VLAN.
#
# 1. After the move back, PE1 holds the MAC as local and the vxlan device holds
#    no entry for it to PE2.
# 2. An FDB re-read on PE1 (advertise-all-vni off/on) keeps the MAC local and
#    PE2 keeps the route to PE1.
# 3. A leftover planted by hand (the state a zebra without the fix leaves
#    behind) is removed as soon as zebra sees it, and the MAC stays local.
# 4. The same leftover in the kernel when zebra and bgpd start: the MAC is
#    local after the restart and PE2 reaches it through PE1.
# 5. A warn-only duplicate moves to the new access VLAN in the bridge FDB
#    after freeze is enabled, leaving no entry on the old VLAN.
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
from lib.common_config import apply_raw_config, cleanup_steps  # noqa: E402
from lib.evpn import check_mac_in_fdb, set_vxlan_access_vlan  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402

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
    setup(mod, "aware", CWD)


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
def test_warn_only_duplicate_moves_vlan_after_freeze(freeze):
    """Freeze must not strand an installed warn-only MAC on its old VLAN."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1, pe2 = tgen.gears["PE1"], tgen.gears["PE2"]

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

    def check_json(command, expected):
        wait(lambda: topotest.router_json_cmp(pe1, command, expected), command)

    def check_vlan_move():
        old = check_mac_in_fdb(pe1, MAC, "br0", "vxlan100", 10)
        new = check_mac_in_fdb(pe1, MAC, "br0", "vxlan100", 30)
        return None if not old and new else {"old_vlan": old, "new_vlan": new}

    step_mac_home_on_pe1()
    try:
        configure_dad("dup-addr-detection max-moves 2 time 1800")
        check_json("show evpn json", {"isDetectionFreeze": False, "maxMoves": 2})
        pe1.vtysh_cmd("clear evpn dup-addr vni all")
        for owner, old_owner, host in (
            (pe2, pe1, "host2"),
            (pe1, pe2, "host1"),
            (pe2, pe1, "host2"),
        ):
            owner.link_enable(f"{owner.name}-eth1", True)
            talk(host)
            wait(
                lambda: mac_is(old_owner.name, 100, "remote", VTEP[owner.name]),
                f"MAC moved to {owner.name}",
            )
            old_owner.link_enable(f"{old_owner.name}-eth1", False)

        check_json(
            f"show evpn mac vni 100 mac {MAC} json",
            {MAC: {"type": "remote", "isDuplicate": True}},
        )
        wait(
            lambda: None
            if check_mac_in_fdb(pe1, MAC, "br0", "vxlan100", 10)
            else "absent",
            "Warn-only MAC installed on VLAN 10",
        )
        configure_dad(f"dup-addr-detection freeze {freeze}")
        check_json("show evpn json", {"isDetectionFreeze": True})

        # Retain VLAN 10 membership so the kernel cannot flush that VLAN's
        # FDB entry for us. No post-freeze duplicate-flag assertion precedes
        # the dataplane check: the old entry must be removed by zebra.
        set_vxlan_access_vlan(pe1, "vxlan100", 30)
        check_json("show evpn vni 100 json", {"vni": 100, "vlan": 30})
        wait(check_vlan_move, "MAC moved from VLAN 10 to VLAN 30")
        check_json(
            f"show evpn mac vni 100 mac {MAC} json",
            {MAC: {"type": "remote", "isDuplicate": False}},
        )
        assert_vni200_intact()
        assert check_mac_in_fdb(pe1, MAC, "br0", "vxlan200", 20)
    finally:
        with cleanup_steps("DAD freeze VLAN move") as cleanup:
            cleanup(
                "Disable freeze",
                configure_dad,
                f"no dup-addr-detection freeze {freeze}",
            )
            cleanup(
                "Clear duplicate state", pe1.vtysh_cmd, "clear evpn dup-addr vni all"
            )
            cleanup(
                "Restore access VLAN",
                set_vxlan_access_vlan,
                pe1,
                "vxlan100",
                10,
                remove_vlan=30,
            )
            cleanup(
                "Restore DAD thresholds",
                configure_dad,
                "dup-addr-detection max-moves 5 time 180",
            )
            cleanup("Restore PE1 access port", pe1.link_enable, "PE1-eth1", True)
            cleanup("Disable PE2 access port", pe2.link_enable, "PE2-eth1", False)
            cleanup("Learn host on PE1", talk, "host1")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
