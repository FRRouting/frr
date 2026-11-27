#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by 6WIND S.A.
#

"""
Functional test of "bgp route-refresh resync" on a VPNv4 route reflector.

    src (AS 65100) .2 ---+
    rr  (AS 65000) .1 ---+--- s1 (192.0.2.0/24)
    vpe1..vpe4     .11.. +

* src originates 60 static VPNv4 routes: 198.51.100.<16 * rd + n>/32,
  rd 65100:<rd>, label 100 + <rd>, for rd 1..6 and n 0..9, and 10 VPNv6
  routes 2001:db8:1::<n>/128, rd 65100:1, reflected to vpe1..vpe3.
* rr reflects them to vpe1..vpe3 (peer-group VPE, one update subgroup) and
  to vpe4 (other outbound policy, so another update group).

With resync, a plain ROUTE-REFRESH from a VPE is answered without moving the
peer out of its subgroup: only that peer gets the routes again, between BoRR
and EoRR. The tests check the resync counters and subgroups on the rr, and
the BoRR/EoRR, UPDATEs and routes received by the VPEs, for: one refresh, a
refresh restoring routes dropped by an inbound filter, two refreshes in a
row, route changes during a refresh, the combine of the resyncs into one
shared walk, ipv6 vpn, combine-threshold 0, a pending announce counted for
the combine, the addpath-tx fallback, a refresh received before the EoR of
the rr (deferred until it), resync disabled right after a refresh, and the
split of the peer once resync is disabled. The fallback during a graceful
restart of the rr is not covered.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

RR_ADDR = "192.0.2.1"
SRC_ADDR = "192.0.2.2"
VPES = {
    "vpe1": "192.0.2.11",
    "vpe2": "192.0.2.12",
    "vpe3": "192.0.2.13",
    "vpe4": "192.0.2.14",
}
# peers of the VPE peer-group: one update group and subgroup on the rr
SHARED = ("vpe1", "vpe2", "vpe3")
RDS = 6
ROUTES = RDS * 10
ROUTES6 = 10


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ("rr", "src") + tuple(VPES):
        switch.add_link(tgen.add_router(name))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


## Helpers
def vpe_pfx_rcd(vpe, af="ipv4 vpn"):
    """(state, prefixes received from the rr) of a VPE."""
    output = vpe.vtysh_cmd("show bgp {} summary json".format(af), isjson=True) or {}
    peer = output.get("peers", {}).get(RR_ADDR, {})
    return peer.get("state"), peer.get("pfxRcd")


def check_converged(tgen, expected=None):
    """None once the rr has the routes of src and each VPE its expected count."""
    expected = expected or {}
    output = tgen.gears["rr"].vtysh_cmd("show bgp ipv4 vpn summary json", isjson=True)
    peer = (output or {}).get("peers", {}).get(SRC_ADDR, {})
    if peer.get("state") != "Established" or peer.get("pfxRcd") != ROUTES:
        return "rr from src: {} {}".format(peer.get("state"), peer.get("pfxRcd"))
    for name in VPES:
        state, pfx = vpe_pfx_rcd(tgen.gears[name])
        if state != "Established" or pfx != expected.get(name, ROUTES):
            return "{}: {} {}/{}".format(name, state, pfx, expected.get(name, ROUTES))
    return None


def wait_for(check, what, count=60):
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def rr_subgroups(tgen, af="ipv4 vpn"):
    """{VPE name: (update group, subgroup, statistics)} on the rr."""
    output = tgen.gears["rr"].vtysh_cmd(
        "show bgp {} update-groups json".format(af), isjson=True
    )
    addrs = {addr: name for name, addr in VPES.items()}
    groups = {}
    for updgrp, data in (output or {}).get("default", {}).items():
        for subgrp in data.get("subGroup", []):
            for addr in subgrp.get("peers", []):
                if addr in addrs:
                    groups[addrs[addr]] = (
                        updgrp,
                        subgrp.get("subGroupId"),
                        subgrp.get("statistics", {}),
                    )
    return groups


def vpe_stats(tgen, name):
    """(ROUTE-REFRESH, UPDATE) messages received by a VPE from the rr."""
    output = tgen.gears[name].vtysh_cmd(
        "show bgp neighbors {} json".format(RR_ADDR), isjson=True
    )
    stats = (output or {}).get(RR_ADDR, {}).get("messageStats", {})
    return stats.get("routeRefreshRecv", 0), stats.get("updatesRecv", 0)


def snapshot(tgen):
    return {name: vpe_stats(tgen, name) for name in VPES}


def resync_in_progress(tgen, name, afi_key="ipv4Vpn"):
    output = tgen.gears["rr"].vtysh_cmd(
        "show bgp neighbors {} json".format(VPES[name]), isjson=True
    )
    afi = (output or {}).get(VPES[name], {}).get("addressFamilyInfo", {})
    return afi.get(afi_key, {}).get("resyncInProgress", False)


def vpe_connections(tgen, name):
    """(state, sessions established) of a VPE with the rr."""
    output = tgen.gears[name].vtysh_cmd(
        "show bgp neighbors {} json".format(RR_ADDR), isjson=True
    )
    peer = (output or {}).get(RR_ADDR, {})
    return peer.get("bgpState"), peer.get("connectionsEstablished", 0)


def check_refreshed(tgen, before, names, expected=None):
    """
    None once each VPE of ``names`` got BoRR, EoRR and an UPDATE since
    ``before`` (the routes share their attributes: one UPDATE carries them),
    the rr ended its resync, and all converged.
    """
    for name in names:
        refresh, updates = vpe_stats(tgen, name)
        if refresh - before[name][0] < 2:
            return "{}: {}/2 BoRR/EoRR".format(name, refresh - before[name][0])
        if updates - before[name][1] < 1:
            return "{}: no UPDATE resent".format(name)
        if resync_in_progress(tgen, name):
            return "{}: resync in progress".format(name)
    return check_converged(tgen, expected)


def clear_soft_in(tgen, name, af="ipv4 vpn"):
    """Plain ROUTE-REFRESH from a VPE to the rr (no soft-reconfiguration)."""
    tgen.gears[name].vtysh_cmd("clear bgp {} {} soft in".format(af, RR_ADDR))


def rr_config(tgen, *lines, af="ipv4 vpn"):
    """Configure the rr in an address-family, or at router level if af is None."""
    context = ["configure terminal", "router bgp 65000"]
    if af:
        context.append("address-family {}".format(af))
    tgen.gears["rr"].vtysh_cmd("\n".join(context + list(lines)))


def rr_stats(tgen):
    """Update-group counters of the rr bgp instance (kept when subgroups go)."""
    stats = {}
    output = tgen.gears["rr"].vtysh_cmd("show bgp update-groups statistics")
    for line in output.splitlines():
        key, _, value = line.rpartition(":")
        if value.strip().isdigit():
            stats[key.strip()] = int(value)
    return stats


def stat_delta(stats_before, stats_after, key):
    return stats_after.get(key, 0) - stats_before.get(key, 0)


def check_one_subgroup(tgen, af="ipv4 vpn"):
    groups = rr_subgroups(tgen, af)
    shared = {groups.get(name, (None, None))[:2] for name in SHARED}
    if len(shared) != 1 or (None, None) in shared:
        return "VPE {} subgroups: {}".format(af, sorted(map(str, shared)))
    if af != "ipv4 vpn":
        return None
    if "vpe4" not in groups or groups["vpe4"][0] == groups["vpe1"][0]:
        return "vpe4 not in its own update group"
    return None


def check_converged6(tgen):
    """None once vpe1..vpe3 have the VPNv6 routes of src."""
    for name in SHARED:
        state, pfx = vpe_pfx_rcd(tgen.gears[name], "ipv6 vpn")
        if state != "Established" or pfx != ROUTES6:
            return "{} ipv6 vpn: {} {}/{}".format(name, state, pfx, ROUTES6)
    return None


def vpe_has_route(tgen, name, rd, prefix):
    output = tgen.gears[name].vtysh_cmd("show bgp ipv4 vpn json", isjson=True)
    rds = (output or {}).get("routes", {}).get("routeDistinguishers", {})
    return prefix in rds.get(rd, {})


def deferred_requests(tgen, name):
    """REQUESTs from a VPE that the rr deferred until its EoR (bgpd log)."""
    # %pBP prints the peer as "address(hostname)"
    peer = "{}(".format(VPES[name])
    path = os.path.join(tgen.logdir, "rr", "bgpd.log")
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8", errors="replace") as logfile:
        return sum(
            1
            for line in logfile
            if peer in line
            and "rcvd route-refresh (REQUEST)" in line
            and "before EoR" in line
        )


def run_refresh(tgen, names, expected=None, action=None):
    """
    Send a plain ROUTE-REFRESH from each VPE of ``names``, run ``action``
    right after, and wait until all of them are answered. Returns the rr
    subgroups and counters, and the VPE counters, before and after.
    """
    wait_for(functools.partial(check_one_subgroup, tgen), "subgroups")
    groups_before, before = rr_subgroups(tgen), snapshot(tgen)
    stats_before = rr_stats(tgen)
    for name in names:
        clear_soft_in(tgen, name)
    if action:
        action()
    wait_for(
        functools.partial(check_refreshed, tgen, before, names, expected),
        "refresh of {}".format(", ".join(names)),
    )
    wait_for(functools.partial(check_one_subgroup, tgen), "subgroups merged back")
    return {
        "groups": (groups_before, rr_subgroups(tgen)),
        "stats": (stats_before, rr_stats(tgen)),
        "vpes": (before, snapshot(tgen)),
    }


def assert_resync(result, count):
    """``count`` refreshes answered by resync, without split nor new subgroup."""
    groups_before, groups_after = result["groups"]
    assert groups_after["vpe1"][:2] == groups_before["vpe1"][:2], "subgroup changed"
    resyncs = stat_delta(*result["stats"], "Peer route refreshes resync")
    assert resyncs == count, "{} resyncs, {} expected".format(resyncs, count)
    splits = stat_delta(*result["stats"], "Split events")
    assert splits == 0, "{} subgroup splits".format(splits)


def assert_untouched(result, names):
    """The VPEs of ``names`` got no UPDATE nor ROUTE-REFRESH."""
    before, after = result["vpes"]
    for name in names:
        assert after[name] == before[name], "{} got messages: {} -> {}".format(
            name, before[name], after[name]
        )


## Tests
def test_bgp_convergence():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("The rr and the 4 VPEs get the {} VPNv4 routes".format(ROUTES))
    wait_for(functools.partial(check_converged, tgen), "convergence")


def test_update_groups():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("vpe1..vpe3 share one subgroup, vpe4 is in another update group")
    wait_for(functools.partial(check_one_subgroup, tgen), "subgroups")
    config = tgen.gears["rr"].vtysh_cmd("show running-config bgpd")
    assert "  bgp route-refresh resync\n" in config, "resync not configured"


def test_resync_one_refresh():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("A ROUTE-REFRESH from vpe1 is answered by a resync to vpe1 alone")
    result = run_refresh(tgen, ["vpe1"])
    assert_resync(result, 1)
    assert_untouched(result, ["vpe2", "vpe3", "vpe4"])


def test_resync_restores_filtered_routes():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    vpe1 = tgen.gears["vpe1"]

    def set_filter(on):
        vpe1.vtysh_cmd(
            "\n".join(
                [
                    "configure terminal",
                    "router bgp 65201",
                    "address-family ipv4 vpn",
                    "{}neighbor {} route-map FILTER-RD1 in".format(
                        "" if on else "no ", RR_ADDR
                    ),
                ]
            )
        )

    step("An inbound filter on vpe1 drops RD 65100:1: the refresh leaves 50 routes")
    result = run_refresh(
        tgen, [], {"vpe1": ROUTES - 10}, functools.partial(set_filter, True)
    )
    wait_for(functools.partial(check_converged, tgen, {"vpe1": ROUTES - 10}), "filter")

    step("Removing the filter: the resync sends the 10 routes back to vpe1")
    before = snapshot(tgen)
    set_filter(False)
    wait_for(
        functools.partial(check_refreshed, tgen, before, ["vpe1"]), "routes restored"
    )
    assert vpe_has_route(tgen, "vpe1", "65100:1", "198.51.100.21/32"), "route missing"
    wait_for(functools.partial(check_one_subgroup, tgen), "subgroups")
    result["groups"] = (result["groups"][0], rr_subgroups(tgen))
    result["stats"] = (result["stats"][0], rr_stats(tgen))
    assert_resync(result, 2)


def test_resync_two_refreshes():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("ROUTE-REFRESH from vpe1 and vpe2 in a row: two resyncs, no split")
    result = run_refresh(tgen, ["vpe1", "vpe2"])
    assert_resync(result, 2)
    assert_untouched(result, ["vpe3", "vpe4"])


def test_resync_with_route_changes():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    src = tgen.gears["src"]

    def src_network(on, prefix, rd, label):
        src.vtysh_cmd(
            "\n".join(
                [
                    "configure terminal",
                    "router bgp 65100",
                    "address-family ipv4 vpn",
                    "{}network {} rd 65100:{} label {}".format(
                        "" if on else "no ", prefix, rd, label
                    ),
                ]
            )
        )

    def change():
        src_network(False, "198.51.100.105/32", 6, 106)
        src_network(True, "198.51.100.112/32", 7, 107)

    step("Routes withdrawn and added during the resync of vpe1 reach every VPE")
    run_refresh(tgen, ["vpe1"], None, change)
    for name in VPES:
        assert vpe_has_route(tgen, name, "65100:7", "198.51.100.112/32"), name
        assert not vpe_has_route(tgen, name, "65100:6", "198.51.100.105/32"), name

    step("Restore the routes of src")
    src_network(True, "198.51.100.105/32", 6, 106)
    src_network(False, "198.51.100.112/32", 7, 107)
    wait_for(functools.partial(check_converged, tgen), "routes restored")


def test_resync_combine():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("combine-threshold 30: one refresh is replaced by a shared walk")
    rr_config(tgen, "bgp route-refresh resync combine-threshold 30")
    result = run_refresh(tgen, ["vpe1"])
    assert_resync(result, 0)
    before, after = result["vpes"]
    for name in ("vpe2", "vpe3"):
        assert after[name][1] > before[name][1], "{}: no shared walk".format(name)
    assert_untouched(result, ["vpe4"])
    rr_config(tgen, "bgp route-refresh resync")


def test_resync_ipv6_vpn():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("ipv6 vpn: a plain ROUTE-REFRESH from vpe1 is answered by a resync")
    wait_for(functools.partial(check_converged6, tgen), "ipv6 vpn routes")
    wait_for(functools.partial(check_one_subgroup, tgen, "ipv6 vpn"), "subgroups")
    stats_before, before = rr_stats(tgen), snapshot(tgen)
    clear_soft_in(tgen, "vpe1", "ipv6 vpn")

    def refreshed():
        refresh, _ = vpe_stats(tgen, "vpe1")
        if refresh - before["vpe1"][0] < 2:
            return "vpe1: {}/2 BoRR/EoRR".format(refresh - before["vpe1"][0])
        if resync_in_progress(tgen, "vpe1", "ipv6Vpn"):
            return "vpe1: resync in progress"
        return check_converged6(tgen)

    wait_for(refreshed, "ipv6 vpn refresh of vpe1")
    stats_after = rr_stats(tgen)
    resyncs = stat_delta(stats_before, stats_after, "Peer route refreshes resync")
    assert resyncs == 1, "{} resyncs, 1 expected".format(resyncs)
    splits = stat_delta(stats_before, stats_after, "Split events")
    assert splits == 0, "{} subgroup splits".format(splits)
    after = snapshot(tgen)
    for name in ("vpe2", "vpe3", "vpe4"):
        assert after[name] == before[name], "{} got messages".format(name)


def test_resync_combine_threshold_zero():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("combine-threshold 0: refreshes from the whole subgroup, no combine")
    rr_config(tgen, "bgp route-refresh resync combine-threshold 0")
    result = run_refresh(tgen, ["vpe1", "vpe2", "vpe3"])
    assert_resync(result, 3)
    assert_untouched(result, ["vpe4"])
    rr_config(tgen, "bgp route-refresh resync")


def test_resync_pending_announce_combined():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    rr = tgen.gears["rr"]

    step("A pending announce counts for the combine: 2/3 of the subgroup")
    # vpe1 alone is 1/3 < 50%: only the announce pending for vpe2 (forced,
    # 500 ms timer) can make it 2/3 and combine. Retried if the refresh
    # misses the timer.
    rr_config(tgen, "bgp route-refresh resync combine-threshold 50")
    combined = resyncs = 0
    for _ in range(3):
        wait_for(functools.partial(check_one_subgroup, tgen), "subgroups")
        wait_for(functools.partial(check_converged, tgen), "converged")
        stats_before, before = rr_stats(tgen), snapshot(tgen)
        rr.vtysh_cmd("clear bgp ipv4 vpn {} soft out".format(VPES["vpe2"]))
        clear_soft_in(tgen, "vpe1")
        wait_for(
            functools.partial(check_refreshed, tgen, before, ["vpe1"]),
            "refresh of vpe1",
        )
        stats_after = rr_stats(tgen)
        combined = stat_delta(
            stats_before, stats_after, "Peer route refreshes combined"
        )
        resyncs = stat_delta(stats_before, stats_after, "Peer route refreshes resync")
        if combined:
            break
    assert combined >= 1, "refresh of vpe1 not combined"
    assert resyncs == 0, "{} resyncs with the combine".format(resyncs)
    rr_config(tgen, "bgp route-refresh resync")


def test_resync_addpath_fallback():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("With addpath-tx, the refresh falls back to the split")
    rr_config(tgen, "neighbor VPE addpath-tx-all-paths")
    wait_for(functools.partial(check_converged, tgen), "converged with addpath")
    result = run_refresh(tgen, ["vpe1"])
    resyncs = stat_delta(*result["stats"], "Peer route refreshes resync")
    assert resyncs == 0, "{} resyncs with addpath-tx".format(resyncs)
    assert stat_delta(*result["stats"], "Split events") >= 1, "vpe1 not split"
    assert_untouched(result, ["vpe2", "vpe3", "vpe4"])
    rr_config(tgen, "no neighbor VPE addpath-tx-all-paths")
    wait_for(functools.partial(check_converged, tgen), "converged without addpath")
    wait_for(functools.partial(check_one_subgroup, tgen), "subgroups")


def test_resync_deferred_until_eor():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    rr = tgen.gears["rr"]

    step("A refresh received before the EoR of the rr is deferred until it")
    # The coalesce time holds the first announce of the new subgroup of
    # vpe1, so its EoR, for 30 s.
    rr_config(tgen, "coalesce-time 30000", af=None)
    _, sessions = vpe_connections(tgen, "vpe1")
    rr.vtysh_cmd("clear bgp ipv4 vpn {}".format(VPES["vpe1"]))

    def new_session():
        state, count = vpe_connections(tgen, "vpe1")
        if state != "Established" or count != sessions + 1:
            return "vpe1: {} after {} sessions".format(state, count)
        return None

    wait_for(new_session, "new session of vpe1")
    rr.vtysh_cmd("debug bgp neighbor-events")
    refresh_before, _ = vpe_stats(tgen, "vpe1")
    deferred_before = deferred_requests(tgen, "vpe1")
    clear_soft_in(tgen, "vpe1")

    def deferred():
        if deferred_requests(tgen, "vpe1") <= deferred_before:
            return "REQUEST of vpe1 not deferred by the rr"
        return None

    # Once the rr has deferred the REQUEST, nothing can come before its
    # EoR, held by the coalesce time: no BoRR, no route
    wait_for(deferred, "deferred REQUEST")
    refresh, _ = vpe_stats(tgen, "vpe1")
    assert refresh == refresh_before, "BoRR or EoRR sent before the EoR"
    _, pfx = vpe_pfx_rcd(tgen.gears["vpe1"])
    assert not pfx, "{} routes sent before the EoR".format(pfx)

    def answered():
        refresh, _ = vpe_stats(tgen, "vpe1")
        if refresh - refresh_before < 2:
            return "vpe1: {}/2 BoRR/EoRR".format(refresh - refresh_before)
        return check_converged(tgen)

    wait_for(answered, "deferred refresh of vpe1")
    rr.vtysh_cmd("no debug bgp neighbor-events")
    rr_config(tgen, "no coalesce-time 30000", af=None)
    wait_for(functools.partial(check_one_subgroup, tgen), "subgroups")


def test_resync_disabled_during_refresh():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Resync disabled right after a refresh: the refresh is still answered")
    # A running resync is replaced by a forced walk; if it already ended,
    # nothing changes. Either way vpe1 gets BoRR, the routes and EoRR, and
    # no resync is left in progress.
    wait_for(functools.partial(check_one_subgroup, tgen), "subgroups")
    before = snapshot(tgen)
    clear_soft_in(tgen, "vpe1")
    rr_config(tgen, "no bgp route-refresh resync")
    wait_for(
        functools.partial(check_refreshed, tgen, before, ["vpe1"]),
        "refresh of vpe1 with resync disabled",
    )
    rr_config(tgen, "bgp route-refresh resync")
    wait_for(functools.partial(check_one_subgroup, tgen), "subgroups merged back")


def test_split_without_resync():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("Without resync, the refresh splits vpe1 out of its subgroup")
    rr_config(tgen, "no bgp route-refresh resync")
    result = run_refresh(tgen, ["vpe1"])
    resyncs = stat_delta(*result["stats"], "Peer route refreshes resync")
    assert resyncs == 0, "{} resyncs without resync".format(resyncs)
    assert stat_delta(*result["stats"], "Split events") >= 1, "vpe1 not split"
    assert_untouched(result, ["vpe2", "vpe3", "vpe4"])
    rr_config(tgen, "bgp route-refresh resync")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main([os.path.basename(__file__)] + sys.argv[1:]))
