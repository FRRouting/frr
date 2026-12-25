#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test BGP PIC backup paths with a recursively-resolved backup nexthop.

Topology (R1, R4 and R5 in AS 65001, with iBGP):

                    +--- R4 (lo: 10.255.255.4) --- 10.99.99.0/24
                    |    network, MED 100  (PRIMARY)
                    |
                  R2 (transit, AS 65002: eBGP with R1, advertises nothing
                    |  until a test makes it the primary)
                    |
                    | 10.0.12/24
                    |
   R1 (lo: 10.255.255.1) +
    |
    | 10.0.13/24
    |
                  R3 (transit, no BGP)
                    |
                    +--- R5 (lo: 10.255.255.5) --- 10.99.99.0/24
                         network, MED 200  (BACKUP)

R1 has iBGP loopback-to-loopback sessions with R4 and R5.
R4 advertises 10.99.99.0/24 with MED 100, next-hop-self -> 10.255.255.4.
R5 advertises 10.99.99.0/24 with MED 200, next-hop-self -> 10.255.255.5.

R1 reaches 10.255.255.4 only via R2 (static route 10.255.255.4/32 -> 10.0.12.2).
R1 reaches 10.255.255.5 only via R3 (static route 10.255.255.5/32 -> 10.0.13.3).

So both the primary BGP nexthop (10.255.255.4) and the backup BGP nexthop
(10.255.255.5) require recursive resolution through a static route.

This test exercises the case that the existing bgp_backup and
bgp_backup_ecmp topotests do NOT cover: the backup path computed
by BGP has a non-directly-connected nexthop that zebra must resolve
recursively before installing it as a backup nexthop in the FIB.
"""

import json
import os
import sys

import pytest

from lib import topotest
from lib.common_config import step
from lib.topogen import Topogen, get_topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))


pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    for routern in range(1, 6):
        tgen.add_router("r{}".format(routern))

    # R1 <-> R2 (10.0.12.0/24)
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # R1 <-> R3 (10.0.13.0/24)
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])

    # R2 <-> R4 (10.0.24.0/24)
    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r4"])

    # R3 <-> R5 (10.0.35.0/24)
    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["r5"])

    # R4's connected prefix (10.99.99.0/24)
    switch = tgen.add_switch("s5")
    switch.add_link(tgen.gears["r4"])

    # R5's connected prefix (10.99.99.0/24)
    switch = tgen.add_switch("s6")
    switch.add_link(tgen.gears["r5"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for _, (rname, router) in enumerate(tgen.routers().items(), 1):
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            extra_daemons=["sharpd"] if rname == "r1" else [],
        )

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _vj(router, cmd):
    """vtysh_cmd + json.loads that tolerates a transient empty response
    (returns {} so run_and_expect retries instead of raising)."""
    out = router.vtysh_cmd(cmd)
    if not out or not out.strip():
        return {}
    try:
        return json.loads(out)
    except ValueError:
        return {}


def test_bgp_backup_recursive_nexthop():
    """
    Verify BGP PIC backup-path computation when the backup nexthop
    needs recursive resolution through an underlay route.
    """
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Wait for iBGP sessions to R4 (10.255.255.4) and R5 (10.255.255.5) to come up")

    def _check_bgp_convergence():
        output = _vj(r1, "show bgp ipv4 unicast summary json")
        peers = output.get("peers", {})
        for peer in ("10.255.255.4", "10.255.255.5"):
            if peer not in peers:
                return f"peer {peer} missing"
            if peers[peer].get("state") != "Established":
                return f"peer {peer} not Established: {peers[peer].get('state')}"
        return None

    _, result = topotest.run_and_expect(_check_bgp_convergence, None, count=60, wait=1)
    assert result is None, f"BGP convergence failed: {result}"

    step("Wait for R1 to receive both paths for 10.99.99.0/24")

    def _check_paths_count():
        output = _vj(r1, "show bgp ipv4 unicast 10.99.99.0/24 json")
        if output.get("pathCount") != 2:
            return f"expected 2 paths, got {output.get('pathCount')}"
        return None

    _, result = topotest.run_and_expect(_check_paths_count, None, count=60, wait=1)
    assert result is None, f"path count check failed: {result}"

    step("Verify primary best path is via R4 (nexthop 10.255.255.4, MED 100)")

    def _check_best_is_r4():
        output = _vj(r1, "show bgp ipv4 unicast 10.99.99.0/24 json")
        for path in output.get("paths", []):
            if path.get("bestpath", {}).get("overall"):
                nh = path.get("nexthops", [{}])[0].get("ip")
                med = path.get("metric")
                if nh != "10.255.255.4":
                    return f"best path nexthop {nh} != 10.255.255.4"
                if med != 100:
                    return f"best path MED {med} != 100"
                return None
        return "no best path marked"

    _, result = topotest.run_and_expect(_check_best_is_r4, None, count=30, wait=1)
    assert result is None, f"best path check failed: {result}"

    step("Verify FIB primary nexthop is recursively resolved through R2 (10.0.12.2)")

    def _check_fib_recursive_primary():
        output = _vj(r1, "show ip route 10.99.99.0/24 json")
        routes = output.get("10.99.99.0/24")
        if not routes:
            return "10.99.99.0/24 not in route table"
        entry = routes[0]
        nexthops = entry.get("nexthops", [])
        if not nexthops:
            return "no primary nexthops"
        # We expect the resolved underlay address (R2's 10.0.12.2) to appear
        # somewhere in the nexthop chain — either directly as "ip" or
        # via a "resolver"/"resolved" record, depending on how zebra
        # renders recursion in this build.
        flat = json.dumps(nexthops)
        if "10.0.12.2" not in flat:
            return f"primary nexthop chain does not reference 10.0.12.2: {flat}"
        return None

    _, result = topotest.run_and_expect(
        _check_fib_recursive_primary, None, count=30, wait=1
    )
    assert result is None, f"primary recursive nexthop check failed: {result}"

    step("Before enabling install backup-path: verify no backup is selected")

    def _check_no_backup_in_bgp():
        output = _vj(r1, "show bgp ipv4 unicast 10.99.99.0/24 json")
        for path in output.get("paths", []):
            if path.get("backup"):
                nh = path.get("nexthops", [{}])[0].get("ip")
                return f"unexpected backup path before feature enabled: {nh}"
        return None

    _, result = topotest.run_and_expect(_check_no_backup_in_bgp, None, count=15, wait=15)
    assert result is None, f"pre-enable BGP backup check failed: {result}"

    def _check_no_backup_in_fib():
        output = _vj(r1, "show ip route 10.99.99.0/24 json")
        routes = output.get("10.99.99.0/24")
        if not routes:
            return "10.99.99.0/24 not in route table"
        backups = routes[0].get("backupNexthops", [])
        if backups:
            return f"unexpected backupNexthops before feature enabled: {backups}"
        return None

    _, result = topotest.run_and_expect(_check_no_backup_in_fib, None, count=15, wait=15)
    assert result is None, f"pre-enable FIB backup check failed: {result}"

    step("Enable 'install backup-path' on R1")
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        address-family ipv4 unicast
        install backup-path
        end
    """
    )

    step("Verify R5 (10.255.255.5) is selected as the BGP backup path")

    def _check_backup_is_r5():
        output = _vj(r1, "show bgp ipv4 unicast 10.99.99.0/24 json")
        backups = []
        for path in output.get("paths", []):
            if path.get("backup"):
                backups.append(path.get("nexthops", [{}])[0].get("ip"))
        if len(backups) != 1:
            return f"expected 1 backup path, got {len(backups)}: {backups}"
        if backups[0] != "10.255.255.5":
            return f"backup BGP nexthop is {backups[0]}, expected 10.255.255.5"
        return None

    _, result = topotest.run_and_expect(_check_backup_is_r5, None, count=30, wait=1)
    assert result is None, f"BGP backup selection failed: {result}"

    step(
        "Verify FIB backupNexthops contains a recursively-resolved entry "
        "pointing at R3 (10.0.35.5 / 10.0.13.3 chain via 10.255.255.5)"
    )

    def _check_fib_recursive_backup():
        output = _vj(r1, "show ip route 10.99.99.0/24 json")
        routes = output.get("10.99.99.0/24")
        if not routes:
            return "10.99.99.0/24 not in route table"
        entry = routes[0]
        backups = entry.get("backupNexthops", [])
        if not backups:
            return "no backupNexthops installed"
        flat = json.dumps(backups)
        # The backup BGP nexthop is 10.255.255.5; zebra should record it,
        # and the underlay resolution should reference R3's interface
        # address 10.0.13.3 (the static route's gateway on R1).
        if "10.255.255.5" not in flat:
            return f"backup nexthop chain missing BGP nexthop 10.255.255.5: {flat}"
        if "10.0.13.3" not in flat:
            return (
                "backup nexthop chain does not reference recursively-resolved "
                f"underlay 10.0.13.3: {flat}"
            )
        return None

    _, result = topotest.run_and_expect(
        _check_fib_recursive_backup, None, count=30, wait=1
    )
    assert result is None, f"backup recursive nexthop check failed: {result}"

    step("Disable 'install backup-path' and verify cleanup")
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        address-family ipv4 unicast
        no install backup-path
        end
    """
    )

    _, result = topotest.run_and_expect(_check_no_backup_in_bgp, None, count=30, wait=1)
    assert result is None, f"BGP backup not cleared after disable: {result}"

    _, result = topotest.run_and_expect(_check_no_backup_in_fib, None, count=30, wait=1)
    assert result is None, f"FIB backup not cleared after disable: {result}"

    step("Re-enable 'install backup-path' to confirm toggle works")
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        address-family ipv4 unicast
        install backup-path
        end
    """
    )

    _, result = topotest.run_and_expect(_check_backup_is_r5, None, count=30, wait=1)
    assert result is None, f"backup not restored after re-enable: {result}"

    _, result = topotest.run_and_expect(
        _check_fib_recursive_backup, None, count=30, wait=1
    )
    assert result is None, f"FIB recursive backup not restored: {result}"


def _expect_active_backup(r1, primary, backup, resolved, msg):
    """The only primary and backup are active, the backup recursively."""

    def _check():
        route = _vj(r1, "show ip route 10.99.99.0/24 json").get("10.99.99.0/24", [{}])[0]
        primaries = [nh for nh in route.get("nexthops", []) if not nh.get("resolver")]
        if [nh.get("ip") for nh in primaries] != [primary]:
            return f"unexpected primaries: {primaries}"
        backups = route.get("backupNexthops", [])
        active = [nh.get("ip") for nh in backups if nh.get("active")]
        if active != [backup, resolved]:
            return f"active backups {active} != {[backup, resolved]}: {backups}"
        return None

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, f"{msg}: {result}"


def test_bgp_backup_ebgp_primary_ibgp_backup():
    """A backup from an iBGP loopback peer is active under an eBGP primary."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Make R2 the primary (directly connected eBGP) and R5 the only backup")
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\nneighbor 10.255.255.4 shutdown\nend"
    )
    tgen.gears["r2"].vtysh_cmd(
        "configure terminal\nrouter bgp 65002\naddress-family ipv4 unicast\n"
        "network 10.99.99.0/24\nend"
    )
    _expect_active_backup(
        r1, "10.0.12.2", "10.255.255.5", "10.0.13.3", "iBGP backup not active"
    )


def test_bgp_backup_ebgp_multihop_backup():
    """Likewise for a backup from a multihop eBGP peer."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r5 = tgen.gears["r5"]

    step("Turn the R5 session into multihop eBGP")
    r5.vtysh_cmd(
        """
        configure terminal
        no router bgp 65001
        router bgp 65005
        timers bgp 1 10
        no bgp ebgp-requires-policy
        neighbor 10.255.255.1 remote-as 65001
        neighbor 10.255.255.1 update-source lo
        neighbor 10.255.255.1 ebgp-multihop 3
        address-family ipv4 unicast
        network 10.99.99.0/24
        end
    """
    )
    r1.vtysh_cmd(
        """
        configure terminal
        router bgp 65001
        no neighbor 10.255.255.5
        neighbor 10.255.255.5 remote-as 65005
        neighbor 10.255.255.5 update-source lo
        neighbor 10.255.255.5 ebgp-multihop 3
        end
    """
    )

    def _check_as_path():
        output = _vj(r1, "show bgp ipv4 unicast 10.99.99.0/24 json")
        for path in output.get("paths", []):
            if path.get("backup"):
                return path.get("aspath", {}).get("string")
        return None

    _, result = topotest.run_and_expect(_check_as_path, "65005", count=60, wait=1)
    assert result == "65005", f"eBGP multihop path is not the backup: {result}"
    _expect_active_backup(
        r1, "10.0.12.2", "10.255.255.5", "10.0.13.3", "eBGP backup not active"
    )


def test_bgp_backup_resolved_over_protected_route():
    """
    The backup nexthop resolves over a route that has a per-nexthop backup of
    its own, which zebra must not try to merge into the backup nexthops.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Replace the route to R5 with a sharpd route that has a backup nexthop")
    r1.vtysh_cmd(
        """
        configure terminal
        ip route 10.255.255.5/32 10.0.13.3 200
        no ip route 10.255.255.5/32 10.0.13.3
        end
        sharp install routes 10.255.255.5 nexthop 10.0.13.3 backup 10.0.12.2 1
    """
    )

    def _check_protected():
        routes = _vj(r1, "show ip route 10.255.255.5/32 json").get("10.255.255.5/32", [])
        for route in routes:
            if route.get("protocol") == "sharp" and route.get("selected"):
                return bool(route.get("backupNexthops"))
        return routes

    _, result = topotest.run_and_expect(_check_protected, True, count=30, wait=1)
    assert result is True, f"no protected route to R5: {result}"

    step("Send the route again, so that the backup resolves over the new route")

    def _install_backup_path(no=""):
        r1.vtysh_cmd(
            "configure terminal\nrouter bgp 65001\naddress-family ipv4 unicast\n"
            f"{no} install backup-path\nend"
        )

    def _check_backup_count():
        routes = _vj(r1, "show ip route 10.99.99.0/24 json").get("10.99.99.0/24")
        return len(routes[0].get("backupNexthops", [])) if routes else None

    _install_backup_path("no")
    _, result = topotest.run_and_expect(_check_backup_count, 0, count=30, wait=1)
    assert result == 0, f"backup not removed: {result}"

    _install_backup_path()
    _expect_active_backup(
        r1, "10.0.12.2", "10.255.255.5", "10.0.13.3", "backup not active"
    )
    assert not tgen.routers_have_failure(), tgen.errors


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
