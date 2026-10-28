#!/usr/bin/env python
# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Aviz Networks
#
# SRv6 L2 EVPN topotest - multi-VLAN-to-EVI mapping.
#
# Two VLAN-aware bridges, each bound to its own EVI via the zebra
# 'segment-routing srv6 l2-evpn' config (no 'sid vpn export'):
#   EVI 10 <-> br10 (VLAN 10, eth1)   host1  <-> host2   (192.0.2.0/24)
#   EVI 20 <-> br20 (VLAN 20, eth3)   host1c <-> host2c  (198.51.100.0/24)
# plus one VPWS End.DX2 cross-connect on eth2 (host1b <-> host2b).
# Per-EVI End.DT2U/End.DT2M SIDs are allocated by zebra and reported to bgpd.
#
# All RIB/kernel assertions are behaviour- and locator-prefix-based (robust to
# the zebra-assigned per-EVI SID function values); only r{1,2}/evpn_summary.json
# (BGP peer state, topology-independent) is compared as exact JSON.

import os, sys, json, functools, pytest
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.common_config import required_linux_kernel_version
from lib.checkping import check_ping
from lib.srv6_l2evpn import (
    srv6_l2evpn_build_enabled,
    sr6_kernel_supported,
    sr6_reprogram_supported,
    ipv6_routes,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.zebra]

# SRv6 sr6 dataplane capability, probed once inside a router namespace from
# setup_module() (never in the host root namespace at pytest-collection time).
# The @sr6_required / @sr6_reprogram_required collection-time skipif marks are
# replaced by the runtime require_sr6()/require_sr6_reprogram() guards below.
_SR6 = {"supported": False, "reprogram": False}


def require_sr6():
    """Skip at runtime if the kernel lacks sr6 netdev support."""
    if not _SR6["supported"]:
        pytest.skip("kernel lacks SRv6 sr6 netdev support (End.DT2U/DT2M dataplane)")


def require_sr6_reprogram():
    """Skip at runtime if the sr6 driver cannot rewrite segs in place."""
    require_sr6()
    if not _SR6["reprogram"]:
        pytest.skip(
            "sr6 driver lacks in-place segs reprogram (RTM_SETLINK IFLA_SR6_SRH); "
            "operator-owned sr6 encap needs the sr6 kernel patch"
        )

# EVI id -> (bridge, member AC ifname, VLAN id) mapping applied on both PEs.
EVIS = ((10, "br10", "eth1", 10), (20, "br20", "eth3", 20))

# vlan-bundle EVI (folded in from the former bgp_srv6_l2_evpn_vlan_bundle suite).
# Three C-VLANs collapse into ONE flat bridge-domain on a VLAN-UNAWARE bridge
# (br-bundle), Ethernet Tag ID 0, C-tags transported transparently (RFC 7432
# sec 6.2).  Its SIDs are drawn from the PER-EVI locator LOC1 (distinct from the
# BGP-instance locator MAIN), exercising the per-EVI locator metadata zebra
# ships in ZEBRA_VNI_ADD.  The customer side lives IN the PE namespace: a veth
# trunk cust2(bridge AC) <-> cust2p(customer) with a C-VLAN sub-if per VLAN.
# Each C-VLAN gets its own /24 (10.0.VID.0/24 - deliberately NOT the RFC 5737
# ranges used by eth0/EVI 10/20/VPWS, which would collide inside the PE netns);
# an in-subnet ping only succeeds if the C-tag is preserved across the bundle.
BUNDLE_EVI = 50001
BUNDLE_BR = "br-bundle"
BUNDLE_VLANS = (11, 12, 13)
BUNDLE_NET = {11: "10.0.11", 12: "10.0.12", 13: "10.0.13"}
# r1's LOC1 block / r2's LOC1 block (peer-side), for per-EVI-locator assertions.
BUNDLE_LOC_BLOCK = {"r1": "fcbb:bbbb:11:", "r2": "fcbb:bbbb:22:"}

def build_topo(tgen):
    for r in ("r1", "r2", "host1", "host2", "host1b", "host2b", "host1c", "host2c"):
        tgen.add_router(r)
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "eth0", "eth0")        # SRv6 core
    tgen.add_link(tgen.gears["host1"],  tgen.gears["r1"], "eth0", "eth1")    # EVI 10 AC (br10/vlan10)
    tgen.add_link(tgen.gears["host2"],  tgen.gears["r2"], "eth0", "eth1")
    tgen.add_link(tgen.gears["host1b"], tgen.gears["r1"], "eth0", "eth2")    # VPWS AC (DX2)
    tgen.add_link(tgen.gears["host2b"], tgen.gears["r2"], "eth0", "eth2")
    tgen.add_link(tgen.gears["host1c"], tgen.gears["r1"], "eth0", "eth3")    # EVI 20 AC (br20/vlan20)
    tgen.add_link(tgen.gears["host2c"], tgen.gears["r2"], "eth0", "eth3")


# Operator-owned sr6 model: zebra no longer creates/enslaves/brings up the
# sr6 (sr6) tunnel netdevs.  The operator pre-creates them, enslaves them to
# the EVI/VPWS bridge and brings them up; zebra discovers them by name prefix
# (sr6-* unicast / bum-sr6-* BUM / vpws-sr6-<inst>), programs the
# zebra-assigned End.DT2U/DT2M/DX2 SID in place, and (for a VLAN-aware EVI
# bridge) adds the EVI VLAN.  The segs below is a placeholder zebra overwrites.
_SR6_DUMMY_SID = "2001:db8:5262::1"

def _add_sr6(pe, name, br, is_bum, brport=True, vid=None):
    # Create the sr6 (sr6) netdev: `mode` is mandatory and `segs` takes a
    # comma-separated SID list; the SID here is a placeholder that zebra
    # overwrites in place with the zebra-assigned End.DT2U/DT2M/DX2 SID.  The
    # rest is exactly what zebra used to program in its interface-add hook.
    pe.run("ip link add name %s type sr6 mode full segs %s" % (name, _SR6_DUMMY_SID))
    pe.run("ip link set %s addrgenmode none" % name)
    pe.run("ip link set %s master %s" % (name, br))
    if vid:
        # VLAN-aware EVI bridge: the decapped/flooded inner frame is VLAN-tagged,
        # so the sr6 AND bum-sr6 overlay ports must be members of the EVI VLAN
        # (tagged) or the bridge won't flood BUM to them.  In the operator-owned
        # model FRR no longer adds this per-sr6 (it did in the auto-create
        # if-add hook), so the operator provisions it here.
        pe.run("bridge vlan add dev %s vid %d" % (name, vid))
    if brport:
        # EVPN split-horizon + flood policy (was dplane_sr6_brport_flags):
        # learning off; unknown-unicast/mcast/bcast flood only on the BUM port;
        # isolated on both (a frame from one overlay port is never re-flooded to
        # another - no PE-to-PE loop).
        fl = "on" if is_bum else "off"
        pe.run("bridge link set dev %s learning off flood %s mcast_flood %s "
               "bcast_flood %s isolated on" % (name, fl, fl, fl))
    pe.run("ip link set %s up" % name)


def _pe_kernel(pe, vpws_inst):
    # SRv6 L2 EVPN: one VLAN-aware bridge per EVI, bound to the EVI purely via
    # 'segment-routing srv6 l2-evpn'.  Operator-owned model: the operator
    # pre-creates the sr6 (unicast) / bum-sr6 (BUM) decap netdevs and enslaves
    # them to the EVI bridge; zebra discovers them and programs the per-EVI SID.
    for evi, br, ac, vid in EVIS:
        pe.run("ip link add %s type bridge vlan_filtering 1" % br)
        pe.run("ip link set %s up" % br)
        pe.run("ip link set %s master %s" % (ac, br))
        pe.run("bridge vlan add dev %s vid %d self" % (br, vid))
        pe.run("bridge vlan add dev %s vid %d pvid untagged" % (ac, vid))
        pe.run("ip link set %s up" % ac)
        _add_sr6(pe, "sr6-%d" % evi, br, is_bum=False, vid=vid)
        _add_sr6(pe, "bum-sr6-%d" % evi, br, is_bum=True, vid=vid)

    # Operator-created VPWS bridge + sr6.  The VPWS instance binds the bridge
    # with `interface eth2 sid auto bridge br-vpws`; the operator provisions the
    # (empty, dedicated) bridge, enslaves the AC (eth2) and the vpws-sr6 encap
    # netdev, and zebra programs the peer SID into it.  Point-to-point, so no
    # VLAN filtering and no brport isolation.
    #
    # The encap netdev MUST be named vpws-sr6-<instance> for the instance this
    # PE actually configures (r1 runs V2, r2 runs V1): zebra discovers it by
    # that exact name, so a mismatch leaves the peer SID unprogrammed and the
    # DX2 return path never establishes.
    pe.run("ip link add br-vpws type bridge")
    pe.run("ip link set br-vpws up")
    pe.run("ip link set eth2 master br-vpws")
    pe.run("ip link set eth2 up")
    _add_sr6(pe, "vpws-sr6-%s" % vpws_inst, "br-vpws", is_bum=False, brport=False)


# Comment-5 coverage: a SECOND EVI on r1 (br30) whose import RT OVERLAPS EVI
# 10's (65000:10), so r1 imports the remote PE's EVI-10 SID into TWO bridges
# (br10 and br30).  The sr6 entry is keyed by (sid, bridge, role); a SID-only
# key made EVI 30 reuse EVI 10's entry and install the remote MAC on br10's
# port (wrong bridge).  br30 carries no host/AC - the remote MAC is imported
# purely via the overlapping RT, and we only assert which bridge its sr6 port
# is slaved to.  Only one remote PE here, so one unicast + one BUM port suffice.
OVERLAP_EVI, OVERLAP_BR, OVERLAP_VID = 30, "br30", 30

def _add_overlap_evi(pe):
    pe.run("ip link add %s type bridge vlan_filtering 1" % OVERLAP_BR)
    pe.run("ip link set %s up" % OVERLAP_BR)
    pe.run("bridge vlan add dev %s vid %d self" % (OVERLAP_BR, OVERLAP_VID))
    _add_sr6(pe, "sr6-%d" % OVERLAP_EVI, OVERLAP_BR, is_bum=False, vid=OVERLAP_VID)
    _add_sr6(pe, "bum-sr6-%d" % OVERLAP_EVI, OVERLAP_BR, is_bum=True, vid=OVERLAP_VID)


def _add_bundle_evi(pe, last):
    # vlan-bundle EVI 50001 (folded from bgp_srv6_l2_evpn_vlan_bundle).  The
    # VLAN-UNAWARE bundle bridge is essential: a vlan-bundle transports the C-tag
    # as opaque payload (single FDB, vid 0), so the overlay ports sit at vid 0
    # and need NO bridge-vlan programming (vid=None).  A vlan_filtering bridge
    # would drop the tagged frame.  The customer side lives IN the PE namespace:
    # a veth trunk cust2(bridge AC) <-> cust2p(customer) with a C-VLAN sub-if per
    # VLAN, each in its own /24 so an in-subnet ping only succeeds if the C-tag is
    # preserved across the single bundle EVI.
    pe.run("ip link add %s type bridge" % BUNDLE_BR)
    pe.run("ip link set %s up" % BUNDLE_BR)
    pe.run("ip link add cust2 type veth peer name cust2p")
    pe.run("ip link set cust2 master %s up" % BUNDLE_BR)
    pe.run("ip link set cust2p up")
    for vid in BUNDLE_VLANS:
        pe.run("ip link add link cust2p name cust2p.%d type vlan id %d" % (vid, vid))
        pe.run("ip addr add %s.%d/24 dev cust2p.%d" % (BUNDLE_NET[vid], last, vid))
        pe.run("ip link set cust2p.%d up" % vid)
    _add_sr6(pe, "sr6-bundle", BUNDLE_BR, is_bum=False)
    _add_sr6(pe, "bum-sr6-bundle", BUNDLE_BR, is_bum=True)

def setup_module(mod):
    if required_linux_kernel_version("5.14") is not True:
        pytest.skip("Kernel requirements are not met")
    # SRv6 L2 EVPN is an opt-in build (--enable-srv6-l2evpn, default OFF): a
    # feature-disabled FRR has no SRv6 L2 EVPN CLI, so skip before building the
    # topology rather than failing on an frr.conf full of unknown commands.
    if not srv6_l2evpn_build_enabled():
        pytest.skip("FRR built without --enable-srv6-l2evpn (SRv6 L2 EVPN compiled out)")
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    # Probe sr6 capability inside a router namespace (never the host).
    _SR6["supported"] = sr6_kernel_supported(tgen.gears["r1"])
    _SR6["reprogram"] = sr6_reprogram_supported(tgen.gears["r1"])
    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % rname))
    _pe_kernel(tgen.gears["r1"], "V2")   # r1 runs vpws-instance V2
    _pe_kernel(tgen.gears["r2"], "V1")   # r2 runs vpws-instance V1
    _add_overlap_evi(tgen.gears["r1"])   # comment-5: overlapping-RT 2nd EVI on r1
    _add_bundle_evi(tgen.gears["r1"], 1)  # vlan-bundle EVI 50001, customer side in netns
    _add_bundle_evi(tgen.gears["r2"], 2)
    tgen.start_router()

    # Build the l2-evpn re-apply block (all EVIs) once.
    evi_block = "configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
    for evi, br, _ac, vid in EVIS:
        evi_block += ("   evi %d locator MAIN bridge %s\n"
                      "    service-type vlan-based\n     vlan %d\n   exit\n"
                      % (evi, br, vid))

    # The vlan-bundle EVI binding (per-EVI locator LOC1, VLAN-UNAWARE bridge).
    bundle_block = ("configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
                    "   evi %d locator LOC1 bridge %s\n    service-type vlan-bundle\n%s"
                    "   exit\n"
                    % (BUNDLE_EVI, BUNDLE_BR,
                       "".join("    vlan %d\n" % v for v in BUNDLE_VLANS)))

    for r in ("r1", "r2"):
        # The SRv6 locator is already instantiated by the unified frr.conf load
        # (via mgmtd), so only (re)assert the VLAN->EVI bindings here -- there is
        # no need to re-create the locator.  (A locator delete/re-apply does
        # correctly rebuild the per-EVI DT2U/DT2M decap; that transition is
        # exercised explicitly by test_locator_reapply_rebuilds_dt2m_bum.)
        tgen.gears[r].vtysh_cmd(evi_block)
        tgen.gears[r].vtysh_cmd(bundle_block)

    # Comment-5: (re)assert the overlapping-RT EVI 30 on r1 only.
    tgen.gears["r1"].vtysh_cmd(
        "configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
        "   evi %d locator MAIN bridge %s\n    service-type vlan-based\n"
        "     vlan %d\n   exit\n" % (OVERLAP_EVI, OVERLAP_BR, OVERLAP_VID))

    # Gate on FULL convergence before any test: BGP Established AND the remote
    # SRv6 underlay /128s installed both ways.  Front-loads settling so no
    # per-test poll races on a slow (CI) run.
    last = {"reason": "not evaluated"}

    def _converged():
        try:
            s1 = json.loads(tgen.gears["r1"].vtysh_cmd("show bgp l2vpn evpn summary json"))
            s2 = json.loads(tgen.gears["r2"].vtysh_cmd("show bgp l2vpn evpn summary json"))
            st1 = s1.get("peers", {}).get("2001:db8:20::2", {}).get("state")
            st2 = s2.get("peers", {}).get("2001:db8:20::1", {}).get("state")
            if st1 != "Established" or st2 != "Established":
                last["reason"] = "BGP not Established (r1->r2=%s, r2->r1=%s)" % (st1, st2)
                return False
            # remote underlay must be installed both directions: at least one
            # /128 under the peer's locator block (per-EVI SID function values
            # are zebra-assigned, so match the locator prefix, not an exact SID)
            # MAIN blocks carry EVIs 10/20/30; LOC1 blocks (fcbb:bbbb:11/22)
            # carry the per-EVI vlan-bundle EVI 50001 - wait for both so no
            # bundle test races on a slow run.
            r1r = ipv6_routes(tgen.gears["r1"])
            r2r = ipv6_routes(tgen.gears["r2"])
            have = ("fcbb:bbbb:2:" in r1r, "fcbb:bbbb:1:" in r2r,
                    "fcbb:bbbb:22:" in r1r, "fcbb:bbbb:11:" in r2r)
            if not all(have):
                last["reason"] = ("underlay missing (r1 MAIN=%s LOC1=%s, r2 MAIN=%s LOC1=%s)"
                                  % have)
                return False
            return True
        except (KeyError, ValueError, TypeError) as e:
            last["reason"] = "exception: %r" % e
            return False

    reapplied = [False]

    def _converged_or_retry():
        if _converged():
            return True
        if not reapplied[0] and "underlay missing" in last["reason"]:
            for r in ("r1", "r2"):
                tgen.gears[r].vtysh_cmd(evi_block)
                tgen.gears[r].vtysh_cmd(bundle_block)
            reapplied[0] = True
        return False

    _, ok = topotest.run_and_expect(_converged_or_retry, True, count=180, wait=1)
    assert ok is True, "topology did not converge (BGP + underlay) within 180s: %s" % last["reason"]


def teardown_module(mod):
    get_topogen().stop_topology()

def _expect(name, cmd, expected_file, count=30, wait=1):
    def _c(r, c, e): return topotest.json_cmp(json.loads(r.vtysh_cmd(c)), e)
    tgen = get_topogen()
    with open(os.path.join(CWD, expected_file)) as f:
        expected = json.load(f)
    func = functools.partial(_c, tgen.gears[name], cmd, expected)
    _, res = topotest.run_and_expect(func, None, count, wait)
    assert res is None, "%s: %s != %s" % (name, cmd, expected_file)

def _expect_text(router, cmd, needles, count=30, wait=1):
    """Poll a (non-JSON) vtysh command until all needle substrings appear."""
    def _missing():
        out = get_topogen().gears[router].vtysh_cmd(cmd)
        miss = [n for n in needles if n not in out]
        return miss if miss else None  # None => success (all needles present)
    _, res = topotest.run_and_expect(_missing, None, count=count, wait=wait)
    assert res is None, "%s: missing %s in '%s'" % (router, res, cmd)

# (1) BGP neighborship
def test_bgp_evpn_neighborship():
    _expect("r1", "show bgp l2vpn evpn summary json", "r1/evpn_summary.json")
    _expect("r2", "show bgp l2vpn evpn summary json", "r2/evpn_summary.json")

# (2) SID allocation: per-EVI DT2U / DT2M (both EVIs) + VPWS DX2.
#     Per-EVI SID function values are zebra-assigned, so match the endpoint
#     behaviours + locator prefix rather than exact SID addresses.
def test_srv6_sid_allocation():
    _expect_text("r1", "show bgp segment-routing srv6 evpn",
                 ["fcbb:bbbb:1:", "End.DT2U", "End.DT2M", "uDX2", "oif=eth2"])
    _expect_text("r2", "show bgp segment-routing srv6 evpn",
                 ["fcbb:bbbb:2:", "End.DT2U", "End.DT2M", "uDX2"])

# (3) underlay + steady-state per-EVI L2 decap.  The remote underlay /128s (peer
#     locator block) land in the zebra RIB; each EVI's local L2 service SIDs
#     decap in the kernel as End.DT2U onto that EVI's OWN sr6-N bridge-slave, so
#     the number of distinct unicast sr6-N l2dev devices == number of EVIs.
#     Behaviour/prefix-based, so no per-SID expected-JSON is needed.
def test_underlay_and_dt2m_routes():
    require_sr6()

    def _check(r, remote):
        gear = get_topogen().gears[r]
        if remote not in gear.vtysh_cmd("show ipv6 route"):
            return "remote underlay %s not in RIB" % remote
        kern = ipv6_routes(gear)
        sr6 = set()
        for ln in kern.splitlines():
            toks = ln.split()
            if "l2dev" in toks:
                dev = toks[toks.index("l2dev") + 1]
                if dev.startswith("sr6-"):   # per-EVI unicast sr6 (not bum-/vpws-)
                    sr6.add(dev)
        if len(sr6) < 2:
            return ("expected >=2 per-EVI L2 (End.DT2U) sr6 decap devices, got %s:\n%s"
                    % (sorted(sr6), kern))
        return None

    for r, remote in (("r1", "fcbb:bbbb:2:"), ("r2", "fcbb:bbbb:1:")):
        _, res = topotest.run_and_expect(
            lambda rr=r, rem=remote: _check(rr, rem), None, count=20, wait=1)
        assert res is None, "%s: %s" % (r, res)

# (3b) DX2 decap, kernel only (netlink-direct, never in RIB). VPWS DX2 SID
#      value is zebra-assigned, so match the behaviour + oif in the full table.
def test_decap_dx2_kernel():
    require_sr6()
    r1 = get_topogen().gears["r1"]

    def _missing_dx2():
        out = ipv6_routes(r1)
        dx2 = [ln for ln in out.splitlines() if "End.DX2" in ln and "oif eth2" in ln]
        return None if dx2 else (out or "<no route>")

    _, res = topotest.run_and_expect(_missing_dx2, None, count=30, wait=1)
    assert res is None, "DX2 decap (End.DX2 oif eth2) not in kernel:\n%s" % res

# (4) interfaces - steady-state VPWS sr6 + a per-EVI bum-sr6 for each EVI.
def test_sr6_interfaces():
    require_sr6()
    r1 = get_topogen().gears["r1"]

    def _check():
        links = r1.run("ip -o link show")
        if "vpws-sr6-V2" not in links:
            return "missing vpws-sr6-V2 on r1:\n%s" % links
        # Operator-bridge model: zebra enslaves the AC (eth2) and the sr6
        # encap netdev to the operator-created br-vpws (never creates a bridge).
        for dev in ("eth2", "vpws-sr6-V2"):
            if not any(dev in ln and "master br-vpws" in ln
                       for ln in links.splitlines()):
                return "%s not enslaved to br-vpws on r1:\n%s" % (dev, links)
        n_bum = sum(1 for ln in links.splitlines() if "bum-sr6-" in ln)
        if n_bum < 2:
            return ("expected >=2 bum-sr6 (one DT2M netdev per EVI) on r1, "
                    "got %d:\n%s" % (n_bum, links))
        return None

    _, res = topotest.run_and_expect(_check, None, count=30, wait=1)
    assert res is None, res

# (5) E2E ping over each EVI - proves both VLAN->EVI bridges forward.
#     Each learns the remote MAC => triggers that EVI's unicast DT2U + sr6.
def test_ping_evi10():
    require_sr6_reprogram()
    check_ping("host1", "192.0.2.2", True, 20, 1)

def test_ping_evi20():
    require_sr6_reprogram()
    check_ping("host1c", "198.51.100.2", True, 20, 1)

# (5a) E2E ping over the VPWS End.DX2 cross-connect: host1b <-> host2b on the
#      eth2 AC.  This exercises BOTH directions of the pseudowire, so it fails
#      if either PE's vpws-sr6-<instance> encap netdev is misnamed (r1 runs V2,
#      r2 runs V1) and the peer SID is left unprogrammed - the gap that let a
#      broken return-path topology pass before.
def test_ping_vpws():
    require_sr6_reprogram()
    check_ping("host1b", "203.0.113.2", True, 20, 1)

# (5b) DT2U unicast decap, asserted RIGHT AFTER the pings. The unicast per-EVI
#      DT2U decap SID appears in the kernel with a per-MAC sr6 netdev (sr6-*,
#      distinct from the bum-sr6 BUM netdev).
def test_decap_dt2u_after_traffic():
    require_sr6()
    r1 = get_topogen().gears["r1"]

    def _missing_dt2u():
        out = ipv6_routes(r1)
        dt2u = [ln for ln in out.splitlines()
                if "End.DT2U" in ln and "sr6-" in ln and "bum-sr6-" not in ln]
        return None if dt2u else (out or "<no route>")

    _, res = topotest.run_and_expect(_missing_dt2u, None, count=30, wait=1)
    assert res is None, "DT2U unicast decap not installed after traffic:\n%s" % res

# (5c) REMOTE MAC via Type-2 -- the assertion this suite was missing.  The pings
#      above pass on BUM flooding (End.DT2M) alone, so a GREEN ping does NOT
#      prove per-MAC Type-2 origination works: if zebra_evpn_map_vlan()
#      short-circuits on a vlan-aware bridge (returns NULL before the SRv6 EVI
#      lookup) the peer's host MAC is never originated as a Type-2 yet the ping
#      still succeeds, flooded.  Assert the remote host MAC is both (a) received
#      as a Type-2 in BGP and (b) programmed into this PE's bridge FDB on the
#      per-EVI unicast sr6 netdev.  Fails fast if that short-circuit returns.
def test_remote_mac_type2_originated():
    require_sr6()
    tgen = get_topogen()

    def _mac(host):
        return tgen.gears[host].run(
            "cat /sys/class/net/eth0/address").strip().lower()

    # (peer PE that must learn it, its per-EVI unicast sr6 netdev, remote host,
    #  remote host IP).  host2* sit behind r2, host1* behind r1.
    remotes = (
        ("r1", "sr6-10", "host2",  "192.0.2.2"),
        ("r2", "sr6-10", "host1",  "192.0.2.1"),
        ("r1", "sr6-20", "host2c", "198.51.100.2"),
        ("r2", "sr6-20", "host1c", "198.51.100.1"),
    )

    # Nudge each host so its LOCAL PE learns the host MAC and originates a
    # Type-2.  The echo request alone triggers local learning (no reply
    # needed), so this holds even where the sr6 encap dataplane is unavailable.
    for _pe, _dev, host, ip in remotes:
        tgen.gears[host].run("ping -c2 -W1 %s" % ip)

    def _missing():
        miss = []
        for pe, dev, host, _ip in remotes:
            mac = _mac(host)
            # (a) control plane: Type-2 for the remote MAC received by the peer
            if mac not in tgen.gears[pe].vtysh_cmd("show bgp l2vpn evpn").lower():
                miss.append("%s: no Type-2 for remote %s (%s) in BGP"
                            % (pe, host, mac))
            # (b) data plane: remote MAC programmed on the per-EVI unicast sr6
            fdb = tgen.gears[pe].run("bridge fdb show dev %s" % dev)
            if mac not in fdb.lower():
                miss.append("%s: remote MAC %s (%s) not programmed on %s"
                            % (pe, host, mac, dev))
        return miss or None

    _, res = topotest.run_and_expect(_missing, None, count=30, wait=1)
    assert res is None, ("remote MAC not learned via Type-2 (possible "
                         "zebra_evpn_map_vlan vlan-aware short-circuit):\n%s"
                         % res)

# (5d) SAME remote SID in TWO EVIs (comment-5): r1's EVI 10 (br10) and the
#      overlapping-RT EVI 30 (br30) both import the remote PE's EVI-10 SID.
#      The sr6 entry is keyed by (sid, bridge, role), so each bridge gets its
#      OWN port: the remote MAC must be programmed on an sr6 port slaved to
#      br10 AND on a DISTINCT sr6 port slaved to br30.  Pre-fix, the SID-only
#      key made EVI 30 reuse EVI 10's entry, so the MAC landed only on br10's
#      port (br30's port missing) -> this fails.
def test_same_sid_distinct_bridge():
    require_sr6()
    tgen = get_topogen()
    r1 = tgen.gears["r1"]

    # Nudge so r1 learns host2's MAC (imported into EVI 10 and overlap EVI 30).
    tgen.gears["host1"].run("ping -c2 -W1 192.0.2.2")
    tgen.gears["host2"].run("ping -c2 -W1 192.0.2.1")
    mac2 = tgen.gears["host2"].run("cat /sys/class/net/eth0/address").strip().lower()

    def _master(dev):
        toks = r1.run("ip -o link show %s" % dev).split()
        return toks[toks.index("master") + 1] if "master" in toks else None

    def _bad():
        # map each unicast sr6 port the remote MAC sits on -> its master bridge
        devs = {}
        for ln in r1.run("bridge fdb show").splitlines():
            t = ln.split()
            if not t or t[0].lower() != mac2 or "dev" not in t:
                continue
            d = t[t.index("dev") + 1]
            if d.startswith("sr6-"):        # bum-sr6-* excluded (starts "bum")
                devs[d] = _master(d)
        bridges = set(devs.values())
        problems = []
        if "br10" not in bridges:
            problems.append("remote MAC not on any br10 sr6 port: %s" % devs)
        if OVERLAP_BR not in bridges:
            problems.append("remote MAC not on a %s sr6 port - EVI %d reused "
                            "EVI 10's SID-keyed entry: %s"
                            % (OVERLAP_BR, OVERLAP_EVI, devs))
        if len(devs) < 2:
            problems.append("remote MAC on <2 distinct sr6 ports %s "
                            "(same-SID cross-bridge reuse)" % devs)
        return problems or None

    _, res = topotest.run_and_expect(_bad, None, count=30, wait=1)
    assert res is None, "same-SID distinct-bridge (comment-5) failed:\n%s" % res

# ---------------------------------------------------------------------------
# Control-plane / CLI coverage (reviewer Blocker 5).  These exercise the new
# CLI knobs and transitions WITHOUT the sr6 dataplane (SID allocation and route
# advertisement need only the bridge + zebra/bgpd, not the out-of-tree sr6
# netdev), so unlike the @sr6-gated dataplane tests above they RUN on mainline
# CI kernels.  Each is self-contained and restores any state it mutates.  They
# sit after the dataplane tests and before the final (destructive) unbind test.
# ---------------------------------------------------------------------------

# (CP1) service-type vlan-aware-bundle is not implemented and MUST be rejected
#       at the CLI, not silently accepted (would fall back to the first member
#       VLAN).  Use a throwaway locator-only EVI so no bridge/dataplane is hit.
def test_cli_reject_vlan_aware_bundle():
    r1 = get_topogen().gears["r1"]
    out = r1.vtysh_cmd(
        "configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
        "   evi 99 locator MAIN\n    service-type vlan-aware-bundle\n")
    # Clean up the throwaway EVI regardless of the assertion outcome.
    r1.vtysh_cmd("configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
                 "   no evi 99\n")
    assert "not implemented" in out, \
        "service-type vlan-aware-bundle was not rejected:\n%s" % out

# (CP2) `show evpn evi [detail] json` must emit valid JSON keyed by the EVIs.
def test_show_evpn_evi_json():
    r1 = get_topogen().gears["r1"]

    def _bad():
        try:
            j = json.loads(r1.vtysh_cmd("show evpn evi json"))
            jd = json.loads(r1.vtysh_cmd("show evpn evi detail json"))
        except ValueError as e:
            return "unparsable json: %r" % e
        # `show evpn evi json` is a VNI-keyed object; the `detail` form is a
        # top-level JSON array of per-EVI objects.
        if not isinstance(j, dict):
            return "show evpn evi json is not a JSON object: %r" % j
        if not isinstance(jd, list):
            return "show evpn evi detail json is not a JSON array: %r" % jd
        miss = [v for v in ("10", "20") if v not in j]
        return "EVIs %s absent from `show evpn evi json` keys %s" % (
            miss, sorted(j.keys())) if miss else None

    _, res = topotest.run_and_expect(_bad, None, count=30, wait=1)
    assert res is None, res

# (CP2b) The three SRv6 BGP show commands must emit valid JSON, and
#        `show bgp l2vpn evpn vpws json` (no instance) must parse `json` as the
#        format token -- not as the optional `[WORD]` instance name. If the
#        DEFPY grammar mis-bound it, the daemon would print a text error
#        ("% No such VPWS instance: json") and json.loads() below would fail.
def test_show_srv6_bgp_json():
    r1 = get_topogen().gears["r1"]

    scalar_cmds = (
        "show bgp l2vpn evpn srv6 json",
        "show bgp l2vpn evpn srv6 detail json",
        "show bgp segment-routing srv6 evpn json",
    )

    def _bad():
        for c in scalar_cmds:
            out = r1.vtysh_cmd(c)
            try:
                j = json.loads(out)
            except ValueError:
                return "`%s` did not emit valid JSON:\n%s" % (c, out)
            if not isinstance(j, (dict, list)):
                return "`%s` JSON is not an object/array: %r" % (c, j)
        # All-instances form: `json` must be the format token, so the result is
        # the instance-keyed object (r1 runs vpws-instance V2 locally).
        allc = "show bgp l2vpn evpn vpws json"
        out = r1.vtysh_cmd(allc)
        try:
            allv = json.loads(out)
        except ValueError:
            return "`%s` did not emit valid JSON (json mis-bound as instance name?):\n%s" % (allc, out)
        if not isinstance(allv, dict):
            return "`%s` is not a JSON object: %r" % (allc, allv)
        if "V2" not in allv:
            return "local VPWS instance V2 absent from `%s` keys %s" % (allc, sorted(allv.keys()))
        # Named form must round-trip to the same instance.
        onec = "show bgp l2vpn evpn vpws V2 json"
        try:
            one = json.loads(r1.vtysh_cmd(onec))
        except ValueError:
            return "`%s` did not emit valid JSON" % onec
        if "V2" not in one:
            return "`%s` missing V2: %r" % (onec, one)
        return None

    _, res = topotest.run_and_expect(_bad, None, count=30, wait=1)
    assert res is None, res

# (CP3) per-EVI `l2-encap-mode reduced` is accepted and reflected in the
#       running-config (zebra only persists it when not the default `full`).
def test_evi_l2_encap_mode_config():
    r1 = get_topogen().gears["r1"]
    r1.vtysh_cmd(
        "configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
        "   evi 99 locator MAIN\n    l2-encap-mode reduced\n")
    rc = r1.vtysh_cmd("show running-config")
    r1.vtysh_cmd("configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
                 "   no evi 99\n")
    assert "l2-encap-mode reduced" in rc, \
        "per-EVI l2-encap-mode reduced not reflected in running-config:\n%s" % rc

# (CP4) device-wide `l2-mtu` is accepted, reflected in the running-config, and
#       emitted (as an int) in `show segment-routing srv6 manager json`.
def test_l2_mtu_config():
    r1 = get_topogen().gears["r1"]
    r1.vtysh_cmd("configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
                 "   l2-mtu 9000\n")
    rc = r1.vtysh_cmd("show running-config")
    mgr = r1.vtysh_cmd("show segment-routing srv6 manager json")
    r1.vtysh_cmd("configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
                 "   no l2-mtu\n")
    assert "l2-mtu 9000" in rc, "l2-mtu 9000 not in running-config:\n%s" % rc
    try:
        mj = json.dumps(json.loads(mgr))
    except ValueError:
        mj = ""
    assert '"l2Mtu"' in mj and "9000" in mj, \
        "l2Mtu 9000 (int) not in manager json:\n%s" % mgr

# (CP5) VPWS `l2-encap-mode reduced` is accepted and persisted by bgpd.
def test_vpws_l2_encap_mode_config():
    r1 = get_topogen().gears["r1"]
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\n address-family l2vpn evpn\n"
        "  vpws-instance V2\n   l2-encap-mode reduced\n")
    rc = r1.vtysh_cmd("show running-config")
    r1.vtysh_cmd(
        "configure terminal\nrouter bgp 65001\n address-family l2vpn evpn\n"
        "  vpws-instance V2\n   no l2-encap-mode\n")
    assert "l2-encap-mode reduced" in rc, \
        "VPWS l2-encap-mode reduced not reflected in running-config:\n%s" % rc

# (CP6) `no advertise-srv6-evpn` withdraws this PE's SRv6 EVPN routes from the
#       peer, and re-enabling re-advertises them.  Observed on the peer via
#       `show bgp l2vpn evpn srv6` (which renders only routes carrying an SRv6
#       L2 Service SID), so it needs no dataplane.  Self-restoring.
def test_advertise_srv6_evpn_toggle():
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    def _r2_sees_r1_sid():
        return "fcbb:bbbb:1:" in r2.vtysh_cmd("show bgp l2vpn evpn srv6")

    _, ok = topotest.run_and_expect(_r2_sees_r1_sid, True, count=30, wait=1)
    assert ok is True, "precondition: r2 does not see r1's SRv6 EVPN SIDs"

    r1.vtysh_cmd("configure terminal\nrouter bgp 65001\n"
                 " address-family l2vpn evpn\n  no advertise-srv6-evpn\n")
    _, gone = topotest.run_and_expect(
        lambda: not _r2_sees_r1_sid(), True, count=30, wait=1)

    # Restore regardless of the outcome, then assert.
    r1.vtysh_cmd("configure terminal\nrouter bgp 65001\n"
                 " address-family l2vpn evpn\n  advertise-srv6-evpn\n")
    assert gone is True, \
        "r2 still saw r1's SRv6 EVPN SIDs after 'no advertise-srv6-evpn'"

    _, back = topotest.run_and_expect(_r2_sees_r1_sid, True, count=60, wait=1)
    assert back is True, \
        "r1's SRv6 EVPN SIDs not re-advertised after re-enabling advertise-srv6-evpn"

# (CP7 / Blocker 5) Locator delete + re-apply with EVIs still bound MUST rebuild
#     the per-EVI DT2M/BUM (Type-3) setup, not tear it down and leave it dead.
#     `no prefix` fires zebra_srv6_evi_on_locator_delete() (unrealize every EVI
#     on this locator); re-adding prefix+format fires
#     zebra_srv6_evi_on_locator_update() (realize/rebuild).  This guards the
#     transition the setup_module note warns about: an earlier state tore the
#     DT2M/BUM setup down without rebuilding -- bum-sr6 lost, BUM flooding dead,
#     inter-host ping failed.  Re-applying the SAME prefix WITHOUT the `no` is a
#     no-op (the apply path short-circuits on an unchanged prefix), so the
#     explicit `no prefix` is what forces the reallocation under test.  Needs the
#     sr6 dataplane + in-place segs reprogram for the end-to-end flood proof.
#     Runs before the destructive unbind; it restores the locator it churns.
def test_locator_reapply_rebuilds_dt2m_bum():
    require_sr6_reprogram()
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    # Warm up EVI 10 so the BUM/Type-3 path is fully established before churn.
    check_ping("host1", "192.0.2.2", True, 20, 1)

    # Transition: tear the locator prefix down, then re-apply prefix+format.
    r1.vtysh_cmd("configure terminal\nsegment-routing\n srv6\n  locators\n"
                 "   locator MAIN\n    no prefix\n")
    r1.vtysh_cmd("configure terminal\nsegment-routing\n srv6\n  locators\n"
                 "   locator MAIN\n    prefix fcbb:bbbb:1::/48\n"
                 "    format usid-f3216\n")

    # (a) r1 data plane rebuilt: the BUM egress netdev is back and the EVI's BUM
    #     decap is reinstalled in the kernel.  EVI 10's unicast (DT2U) AND BUM
    #     (DT2M) service SIDs BOTH decap on the EVI's local sr6-10, and the kernel
    #     installs BOTH with the End.DT2U seg6local action (there is no distinct
    #     End.DT2M action - the BUM SID is programmed as End.DT2U l2dev and the
    #     bridge floods; see bgp_evpn_srv6_install_local_decap()).  So a rebuilt
    #     BUM decap shows up as a SECOND End.DT2U route on l2dev sr6-10.
    def _dp_rebuilt():
        links = r1.run("ip -o link show")
        if not any("bum-sr6-10" in ln for ln in links.splitlines()):
            return "bum-sr6-10 missing after locator re-apply:\n%s" % links
        n = sum(1 for l in ipv6_routes(r1).splitlines()
                if "End.DT2U" in l and "l2dev sr6-10" in l)
        if n < 2:
            return ("EVI 10 has %d local decap route(s) on sr6-10, expected 2 "
                    "(unicast DT2U + BUM DT2M); BUM decap not rebuilt" % n)
        return None

    _, res = topotest.run_and_expect(_dp_rebuilt, None, count=60, wait=1)
    if res is not None:
        # Capture decisive state before the topology is torn down.
        dt2 = "\n".join(l for l in ipv6_routes(r1).splitlines() if "End.DT2" in l)
        res = ("%s\n--- r1 kernel End.DT2 routes ---\n%s\n"
               "--- r1 show bgp segment-routing srv6 evpn ---\n%s"
               % (res, dt2 or "<none>",
                  r1.vtysh_cmd("show bgp segment-routing srv6 evpn")))
    assert res is None, "DT2M/BUM dataplane not rebuilt after locator re-apply:\n%s" % res

    # (b) control plane rebuilt: r1 re-advertises DT2U+DT2M and r2 re-learns r1's
    #     locator SIDs (Type-2/Type-3 with the re-allocated SIDs).
    _expect_text("r1", "show bgp segment-routing srv6 evpn",
                 ["fcbb:bbbb:1:", "End.DT2U", "End.DT2M"], count=60)

    def _r2_has_r1():
        return "fcbb:bbbb:1:" in r2.vtysh_cmd("show bgp l2vpn evpn srv6")

    _, ok = topotest.run_and_expect(_r2_has_r1, True, count=60, wait=1)
    assert ok is True, "r2 did not re-learn r1's SRv6 EVPN SIDs after locator re-apply"

    # (c) end-to-end BUM proof: the unrealize wiped r1's EVI MAC/neigh tables, so
    #     flush the hosts' neighbor caches to force a fresh ARP, which floods via
    #     the rebuilt End.DT2M / bum-sr6.  A dead BUM path fails this.
    for h in ("host1", "host2"):
        tgen.gears[h].run("ip neigh flush all")
    check_ping("host1", "192.0.2.2", True, 30, 1)

# ---------------------------------------------------------------------------
# vlan-bundle EVI 50001 (folded from the former bgp_srv6_l2_evpn_vlan_bundle
# suite).  Coverage unique to the bundle: (1) three C-VLANs collapse onto ONE
# unicast decap sr6; (2) the C-tag is carried transparently (per-VLAN in-subnet
# ping); (3) the SID is advertised purely from the PER-EVI locator LOC1 metadata
# while the BGP instance locator is MAIN - exercising the per-EVI locator path.

def test_bundle_srv6_sid_allocation():
    # The bundle EVI must have End.DT2U + End.DT2M SIDs drawn from its per-EVI
    # locator LOC1, even though the instance bgp locator is MAIN.
    tgen = get_topogen()

    def _has_sids(r):
        try:
            sids = json.loads(tgen.gears[r].vtysh_cmd("show segment-routing srv6 sid json"))
        except ValueError:
            return "unparsable sid json"
        blob = json.dumps(sids)
        if "DT2U" not in blob or "DT2M" not in blob:
            return "DT2U/DT2M not both present on %s" % r
        return None

    for r in ("r1", "r2"):
        def _probe(rr=r):
            return _has_sids(rr)
        _, res = topotest.run_and_expect(_probe, None, count=20, wait=1)
        assert res is None, "%s: %s" % (r, res)


def test_bundle_per_evi_locator_advertised():
    # With the BGP instance locator = MAIN, the bundle EVI 50001 draws its SID
    # from the PER-EVI locator LOC1.  Each PE must still advertise the L2 Service
    # TLV from that per-EVI locator metadata, so the peer receives+decodes a SID
    # in the LOC1 block (distinct from MAIN).  `show bgp l2vpn evpn srv6` renders
    # only routes that actually carry attr.srv6_l2service, including the remote
    # routes imported from the peer - presence of the peer's LOC1 block there is
    # proof the peer advertised the TLV from its per-EVI locator and this PE
    # decoded it (the enabler the former vlan_bundle suite was named for).
    tgen = get_topogen()

    def _received(r, peer_loc_block):
        def _probe():
            out = tgen.gears[r].vtysh_cmd("show bgp l2vpn evpn srv6")
            if peer_loc_block in out:
                return None
            return ("peer per-EVI locator SID (%s) not in `show bgp l2vpn evpn "
                    "srv6` - bundle L2 Service TLV missing or not decoded:\n%s"
                    % (peer_loc_block, out))
        return _probe

    for r, peer_loc_block in (("r1", "fcbb:bbbb:22:"), ("r2", "fcbb:bbbb:11:")):
        _, res = topotest.run_and_expect(_received(r, peer_loc_block), None, count=20, wait=1)
        assert res is None, "%s: %s" % (r, res)


def test_bundle_single_sr6():
    require_sr6()
    # Single-FDB collapse: the 3 C-VLANs share ONE EVI, so there is exactly ONE
    # unicast sr6 decap netdev for the bundle (not one per C-VLAN).
    tgen = get_topogen()

    # kick learning on all C-VLANs first
    for vid in BUNDLE_VLANS:
        tgen.gears["r1"].run("ping -c1 -W1 -I %s.1 %s.2" % (BUNDLE_NET[vid], BUNDLE_NET[vid]))

    def _count(r):
        def _probe():
            kern = ipv6_routes(tgen.gears[r])
            sr6 = set()
            for ln in kern.splitlines():
                toks = ln.split()
                if "l2dev" in toks:
                    dev = toks[toks.index("l2dev") + 1]
                    if dev == "sr6-bundle":  # unicast bundle decap (not bum-)
                        sr6.add(dev)
            if len(sr6) != 1:
                return ("expected exactly 1 unicast sr6 for the bundle, got %s:\n%s"
                        % (sorted(sr6), kern))
            return None
        return _probe

    for r in ("r1", "r2"):
        _, res = topotest.run_and_expect(_count(r), None, count=30, wait=1)
        assert res is None, "%s: %s" % (r, res)


def test_bundle_transparent_ping():
    require_sr6_reprogram()
    tgen = get_topogen()
    # Ping within EACH customer VLAN's /24: success proves the C-tag is carried
    # transparently across the single bundle EVI (10.0.VID.1 on r1 -> .2 on r2).
    for vid in BUNDLE_VLANS:
        check_ping("r1", "%s.2" % BUNDLE_NET[vid], True, 20, 1,
                   source_addr="%s.1" % BUNDLE_NET[vid])


# ---------------------------------------------------------------------------

# (5e) Reachability of the originating PE.  The BGP session to r2 runs over the
#      connected link, but r2's SRv6 locator is reached through a static route.
#      Withdrawing that route leaves the session up and the BGP nexthop
#      reachable, yet the remote SIDs unreachable: the remote paths must become
#      invalid and the remote MAC must leave the bridge FDB, and both must come
#      back when the locator route returns.
def test_remote_locator_unreachable_withdraws_paths():
    require_sr6()
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    mac = tgen.gears["host2"].run("cat /sys/class/net/eth0/address").strip().lower()
    route = "ipv6 route fcbb:bbbb:2::/48 2001:db8:20::2"

    def _in_fdb():
        return mac in r1.run("bridge fdb show dev sr6-10").lower()

    def _expect_fdb(present, what):
        def _chk():
            return None if _in_fdb() == present else what
        _, res = topotest.run_and_expect(_chk, None, count=30, wait=1)
        return res

    def _session_up():
        out = json.loads(r1.vtysh_cmd("show bgp l2vpn evpn summary json"))
        return out["peers"]["2001:db8:20::2"]["state"] == "Established"

    # Make sure the remote MAC is known first (r2 originates it as a Type-2).
    tgen.gears["host2"].run("ping -c2 -W1 192.0.2.1")
    res = _expect_fdb(True, "remote MAC %s not in the FDB before the test" % mac)
    assert res is None, res

    try:
        r1.vtysh_cmd("configure terminal\nno %s\n" % route)
        assert _session_up(), "the BGP session must stay up in this test"
        res = _expect_fdb(False, "remote MAC %s still in the FDB although the "
                          "remote locator is unreachable" % mac)
        assert res is None, res
        assert _session_up(), "the BGP session dropped"
    finally:
        r1.vtysh_cmd("configure terminal\n%s\n" % route)

    tgen.gears["host2"].run("ping -c2 -W1 192.0.2.1")
    res = _expect_fdb(True, "remote MAC %s did not return after the locator "
                      "route was restored" % mac)
    assert res is None, res


# (5f) A bridge named in an EVI before it exists must be bound when it appears:
#      the configured name is kept (and written back to the running config), and
#      creating the bridge later brings the EVI up with its own SIDs.
LATE_EVI = 99
LATE_BR = "br-late"
LATE_VID = 99

def _evi_row(r1, evi):
    """The EVI's row in 'show bgp segment-routing srv6 evpn' (None if absent)."""
    for ln in r1.vtysh_cmd("show bgp segment-routing srv6 evpn").splitlines():
        toks = ln.split()
        if toks and toks[0] == str(evi):
            return ln
    return None

def test_evi_late_bridge_binds():
    r1 = get_topogen().gears["r1"]
    r1.run("ip link del %s" % LATE_BR)

    r1.vtysh_cmd("configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
                 "   evi %d locator MAIN bridge %s\n"
                 "    service-type vlan-based\n     vlan %d\n   exit\n"
                 % (LATE_EVI, LATE_BR, LATE_VID))

    # The bridge does not exist yet: its name must still be remembered.
    cfg = r1.vtysh_cmd("show running-config")
    assert "evi %d locator MAIN bridge %s" % (LATE_EVI, LATE_BR) in cfg, \
        "configured bridge name lost while the bridge does not exist:\n%s" % cfg
    assert _evi_row(r1, LATE_EVI) is None, "EVI got SIDs without its bridge"

    # Create the bridge: the EVI must come up and allocate its SIDs.
    r1.run("ip link add %s type bridge vlan_filtering 1" % LATE_BR)
    r1.run("ip link set %s up" % LATE_BR)
    r1.run("bridge vlan add dev %s vid %d self" % (LATE_BR, LATE_VID))

    def _bound():
        row = _evi_row(r1, LATE_EVI)
        if row is None:
            return "EVI %d not listed" % LATE_EVI
        if "fcbb:bbbb:1:" not in row or "<unallocated>" in row:
            return "EVI %d has no SIDs yet: %s" % (LATE_EVI, row)
        return None

    _, res = topotest.run_and_expect(_bound, None, count=30, wait=1)

    # Clean up first, so a failure above does not leak into the teardown test.
    r1.vtysh_cmd("configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
                 "   no evi %d\n" % LATE_EVI)
    r1.run("ip link del %s" % LATE_BR)
    assert res is None, "EVI did not come up after its bridge appeared: %s" % res

# (6) teardown, stays LAST: removing the VLAN->EVI bindings releases the per-EVI
#     End.DT2U / End.DT2M service SIDs (replaces the old 'no sid vpn export').
def test_evi_unbind_releases_l2_sids():
    r1 = get_topogen().gears["r1"]
    r1.vtysh_cmd("configure terminal\nsegment-routing\n srv6\n  l2-evpn\n"
                 "   no evi 10\n   no evi 20\n   no evi 30\n"
                 "   no evi %d\n" % BUNDLE_EVI)

    def _not_released():
        out = ipv6_routes(r1)
        released = ("End.DT2U" not in out and "End.DT2M" not in out)
        return None if released else out

    _, res = topotest.run_and_expect(_not_released, None, count=30, wait=1)
    assert res is None, "per-EVI DT2U/DT2M not released after unbinding all EVIs:\n%s" % res

if __name__ == "__main__":
    sys.exit(pytest.main([os.path.basename(__file__)] + sys.argv[1:]))
