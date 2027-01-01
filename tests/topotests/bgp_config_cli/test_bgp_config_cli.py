#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Nvidia Inc.
# Donald Sharp
#

"""
BGP configuration CLI round trip.

The integrated config exercises persistent BGP commands that can be configured
together. `show running-config` must contain the expected lines in their own
instances and address families, and the saved file must replay into a fresh
bgpd. Later tests remove commands and swap mutually exclusive ones.
"""

import difflib
import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]


def build_topo(tgen):
    "One router. r1-eth0 exists so interface and unnumbered peers can be configured."
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    "Create the VRF, then start FRR from the integrated config."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    topotest.create_vrf(r1, "vrf1", 10)
    # vrf2 is the import-vrf source. vrf1 keeps its own vpn export policy;
    # importing vrf1 would mark it as a vrf-to-vrf exporter and hide that policy.
    topotest.create_vrf(r1, "vrf2", 20)
    r1.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"),
        extra_daemons=[("bgpd", "-M bgpd_rpki -M bgpd_snmp -M bgpd_bmp")],
    )
    tgen.start_router()


def teardown_module(mod):
    "Stop the topology."
    tgen = get_topogen()
    tgen.stop_topology()


def _router():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        return None
    return tgen.gears["r1"]


def _config(text):
    router = _router()
    assert router is not None
    return router.vtysh_cmd("configure\n" + text)


def _config_each(header, *commands):
    """Apply each command in its own vtysh call under header.

    vtysh stops at the first rejected command, so a cleanup that may start with
    a no form for something that is not configured must not share a call with
    the commands that restore the baseline.
    """
    for command in commands:
        _config(f"{header}\n{command}")


def _config_af(af, *commands, vrf=None):
    instance = f"router bgp 65001 vrf {vrf}" if vrf else "router bgp 65001"
    return _config("\n".join([instance, af, *("  " + cmd for cmd in commands)]))


_DEFAULT = "router bgp 65001 as-notation dot"
_VRF1 = "router bgp 65001 vrf vrf1"
_VRF2 = "router bgp 65001 vrf vrf2"
_IPV4 = " address-family ipv4 unicast"
_IPV4_LU = " address-family ipv4 labeled-unicast"
_IPV6 = " address-family ipv6 unicast"
_EVPN = " address-family l2vpn evpn"


def _config_sections(lines):
    """Group exact lines by BGP instance and address-family header."""
    sections = {(): []}
    router = af = None
    for line in lines:
        stripped = line.strip()
        if (
            not stripped
            or stripped.startswith(
                ("!", "Building configuration", "Current configuration")
            )
            or stripped == "end"
        ):
            continue
        if line.startswith("router bgp "):
            router, af = line, None
        elif not line.startswith(" "):
            if line == "exit" and router is not None:
                router = af = None
                continue
            router = af = None
        elif router is not None and line.startswith(" address-family "):
            af = line

        scope = ()
        if router is not None:
            scope = (router, af) if af else (router,)
        sections.setdefault(scope, []).append(line)
        if line == " exit-address-family":
            af = None
    return sections


def _run_expect(check):
    _, result = topotest.run_and_expect(check, None, count=20, wait=1)
    assert result is None, result


def _check_running(checks):
    """Check (scope, present, absent) triples against one config dump.

    A None scope searches the entire config; () selects non-BGP config.
    An explicit scope must exist, even when checking only for absent lines.
    """
    router = _router()
    if router is None:
        return "router failed"
    running = router.vtysh_cmd("show running-config").splitlines()
    sections = _config_sections(running)
    errors = []
    for scope, present, absent in checks:
        if scope is not None and scope not in sections:
            errors.append(f"{' / '.join(scope)}: section missing")
            continue
        have = set(running if scope is None else sections[scope])
        missing = [line for line in present if line not in have]
        stale = [line for line in absent if line in have]
        if missing or stale:
            section = " / ".join(scope) if scope else "running config"
            errors.append("\n".join((section, "missing:", *missing, "stale:", *stale)))
    return "\n".join(errors) or None


def _expect_sections(*checks):
    _run_expect(partial(_check_running, checks))


def _expect(present, absent=(), *, scope=None):
    _expect_sections((scope, present, absent))


# Neighbors that are their own config nodes. A peer-group member is not listed:
# it prints an activate line only when its activation differs from the group.
_STANDALONE = (
    "PEER",
    "192.0.2.2",
    "198.51.100.2",
    "2001:db8:1::2",
    "r1-eth0",
)


def expected_lines():
    "Every line the integrated config must produce in show running-config."
    lines = [
        "bgp route-map delay-timer 10",
        "bgp session-dscp 40",
        "bgp input-queue-limit 1000",
        "bgp output-queue-limit 2000",
        "bgp no-rib",
        "bgp send-extra-data zebra",
        "no bgp snmp traps rfc4273",
        "bgp snmp traps bgp4-mibv2",
        "no bgp snmp traps rfc4382",
        "debug bgp as4",
        "debug bgp as4 segment",
        "debug bgp bestpath 10.1.0.0/24",
        "debug bgp keepalives 192.0.2.2",
        "debug bgp neighbor-events",
        "debug bgp neighbor-events detail",
        "debug bgp nht",
        "debug bgp update-groups",
        "debug bgp updates prefix 10.1.0.0/24",
        "debug bgp updates in 192.0.2.2",
        "debug bgp updates out 192.0.2.2",
        "debug bgp updates detail",
        "debug bgp zebra prefix 10.1.0.0/24",
        "debug bgp vpn leak-from-vrf",
        "debug bgp vpn leak-to-vrf",
        "debug bgp vpn rmap-event",
        "debug bgp vpn label",
        "debug bgp flowspec",
        "debug bgp labelpool",
        "debug bgp pbr",
        "debug bgp pbr error",
        "debug bgp graceful-restart",
        "debug bgp evpn mh es",
        "debug bgp evpn mh route",
        "debug bgp bfd",
        "debug bgp conditional-advertisement",
        "debug bgp unreachability",
        "debug bgp link-state",
        "debug bgp aggregate prefix 10.10.0.0/16",
        "debug bgp upa",
        "debug rpki",
        "dump bgp all-et /tmp/bgp-dump-all 30",
        "dump bgp updates-et /tmp/bgp-dump-updates 30",
        "dump bgp routes-mrt /tmp/bgp-dump-routes 30",
        "rpki",
        " rpki polling_period 300",
        " rpki retry_interval 120",
        " rpki expire_interval 900",
        " rpki cache tcp 192.0.2.50 3323 source 192.0.2.1 preference 1",
        "bgp as-path access-list ASPATH seq 5 permit ^$",
        "bgp community-list 10 seq 5 permit 65001:2",
        "bgp community-list 100 seq 5 permit 65001:.*",
        "bgp community-list standard COMM seq 5 permit 65001:1",
        "bgp community-list expanded ECOMM seq 5 permit 65001:.*",
        "bgp large-community-list standard LCOMM seq 5 permit 65001:1:1",
        "bgp large-community-list expanded ELCOMM seq 5 permit 65001:1:.*",
        "bgp extcommunity-list 10 seq 5 permit rt 65001:3",
        "bgp extcommunity-list standard RTCOMM seq 5 permit rt 65001:1",
        "bgp extcommunity-list expanded ERTCOMM seq 5 permit rt 65001:.*",
        "bgp community alias 65001:1 MYCOMM",
        " mpls bgp forwarding",
        " mpls bgp l3vpn-multi-domain-switching",
        _VRF1,
        " bgp router-id 10.0.0.2",
        " no bgp ebgp-requires-policy",
        " segment-routing srv6",
        "  locator LOC",
        "  no srv6-only",
        _IPV4,
        "  rd vpn export 10.0.0.2:1",
        "  label vpn export auto",
        "  label vpn export allocation-mode per-nexthop",
        "  sid vpn export auto",
        "  nexthop vpn export 192.0.2.1",
        "  rt vpn both 65001:100",
        "  route-map vpn import RMAP",
        "  route-map vpn export RMAP",
        "  rt redirect import 65001:101",
        "  export vpn",
        "  import vpn",
        " exit-address-family",
        _IPV6,
        "  rd vpn export 10.0.0.2:2",
        "  rt vpn import 65001:110",
        "  rt vpn export 65001:111",
        "  nexthop vpn export 2001:db8::1",
        "  sid vpn export explicit 2001:db8:aaaa::1",
        "  rt6 redirect import 2001:db8::1:100",
        " exit-address-family",
        "router bgp 65001 vrf vrf2",
        " bgp router-id 10.0.0.3",
        " no bgp ebgp-requires-policy",
        "router bgp 65001 view VIEW1",
        " bgp router-id 10.255.0.1",
        " neighbor 203.0.113.2 remote-as external",
        " neighbor 203.0.113.2 shutdown",
        _DEFAULT,
        " no bgp fast-external-failover",
        " bgp router-id 10.0.0.1",
        " bgp suppress-fib-pending 30",
        " bgp log-neighbor-changes",
        " bgp always-compare-med",
        " no bgp ebgp-requires-policy",
        " no bgp enforce-first-as",
        " bgp labeled-unicast explicit-null",
        " no bgp reject-as-sets",
        " no bgp suppress-duplicates",
        " no bgp hard-administrative-reset",
        " no bgp default ipv4-unicast",
        " bgp default ipv4-multicast",
        " bgp default ipv4-vpn",
        " bgp default ipv4-flowspec",
        " bgp default ipv6-unicast",
        " bgp default ipv6-multicast",
        " bgp default ipv6-vpn",
        " bgp default ipv6-flowspec",
        " bgp default l2vpn-evpn",
        " bgp default local-preference 200",
        " bgp default show-hostname",
        " bgp default show-nexthop-hostname",
        " bgp default subgroup-pkt-queue-max 80",
        " no bgp client-to-client reflection",
        " bgp cluster-id 10.0.0.1",
        " bgp disable-ebgp-connected-route-check",
        " bgp confederation identifier 65000",
        " bgp confederation peers 65002 65003",
        " bgp deterministic-med",
        " bgp default-originate set-only-unconditional",
        " update-delay 20 10",
        " advertisement-delay 15",
        " bgp max-med on-startup 20 300",
        " bgp max-med administrative 250",
        " write-quanta 8",
        " read-quanta 4",
        " coalesce-time 2500",
        " bgp long-lived-graceful-restart stale-time 200",
        " bgp graceful-restart stalepath-time 400",
        " bgp graceful-restart restart-time 200",
        " no bgp graceful-restart notification",
        " bgp graceful-restart select-defer-time 400",
        " bgp graceful-restart",
        " bgp graceful-restart preserve-fw-state",
        " bgp graceful-restart disable-eor",
        " bgp tcp-keepalive 10 3 3",
        " bgp graceful-restart rib-stale-time 600",
        " bgp bestpath as-path ignore",
        " bgp bestpath as-path confed",
        " bgp bestpath as-path multipath-relax",
        " bgp route-reflector allow-outbound-policy",
        " bgp bestpath compare-routerid",
        " bgp bestpath use-imported-attributes",
        " bgp bestpath aigp",
        " bgp bestpath med confed missing-as-worst",
        " bgp bestpath peer-type multipath-relax",
        " bgp bestpath bandwidth ignore",
        " no bgp network import-check",
        " timers bgp 10 30",
        " bgp minimum-holdtime 10",
        " bgp conditional-advertisement timer 10",
        " bgp default-originate timer 30",
        " neighbor PEER peer-group",
        " neighbor PEER remote-as internal",
        " neighbor PEER description ibgp-group",
        " neighbor PEER shutdown message maintenance",
        " neighbor PEER bfd",
        " neighbor PEER bfd profile BFDPROF",
        " neighbor PEER bfd check-control-plane-failure",
        " neighbor PEER bfd strict",
        " neighbor PEER password frrtest",
        " neighbor PEER solo",
        " neighbor PEER passive",
        " neighbor PEER ebgp-multihop 5",
        " neighbor PEER aigp",
        " neighbor PEER graceful-shutdown",
        " neighbor PEER update-source lo",
        " neighbor PEER advertisement-interval 1",
        " neighbor PEER timers 5 15",
        " neighbor PEER timers connect 7",
        " neighbor PEER timers delayopen 10",
        " neighbor 192.0.2.2 remote-as 65004",
        " neighbor 192.0.2.2 local-as 65100 no-prepend replace-as dual-as",
        " neighbor 192.0.2.2 description external-peer",
        " neighbor 192.0.2.2 password frrtest",
        " neighbor 192.0.2.2 port 1790",
        " neighbor 192.0.2.2 tcp-mss 1200",
        " neighbor 192.0.2.2 passive",
        " neighbor 192.0.2.2 aigp",
        " neighbor 192.0.2.2 graceful-shutdown",
        " neighbor 192.0.2.2 local-role peer strict-mode",
        " neighbor 192.0.2.2 oad",
        " neighbor 192.0.2.2 disable-link-bw-encoding-ieee",
        " neighbor 192.0.2.2 extended-link-bandwidth",
        " neighbor 192.0.2.2 extended-optional-parameters",
        " neighbor 192.0.2.2 enforce-first-as",
        " neighbor 192.0.2.2 update-source 192.0.2.1",
        " neighbor 192.0.2.2 interface r1-eth0",
        " neighbor 192.0.2.2 advertisement-interval 1",
        " neighbor 192.0.2.2 timers 5 15",
        " neighbor 192.0.2.2 timers connect 7",
        " neighbor 192.0.2.2 timers delayopen 10",
        " neighbor 192.0.2.2 capability dynamic",
        " neighbor 192.0.2.2 capability extended-nexthop",
        " neighbor 192.0.2.2 capability software-version",
        " neighbor 192.0.2.2 capability software-version latest-encoding",
        " neighbor 192.0.2.2 capability link-local",
        " no neighbor 192.0.2.2 capability fqdn",
        " neighbor 192.0.2.2 override-capability",
        " neighbor 192.0.2.2 sender-as-path-loop-detection",
        " neighbor 192.0.2.2 path-attribute discard 255",
        " neighbor 192.0.2.2 path-attribute treat-as-withdraw 254",
        " neighbor 192.0.2.2 graceful-restart",
        " neighbor 192.0.2.2 send-nexthop-characteristics",
        " neighbor 192.0.2.2 rpki strict",
        " neighbor 192.0.2.2 ip-transparent",
        " neighbor 192.0.2.2 local-link-id 10",
        " neighbor 192.0.2.2 remote-link-id 20",
        " neighbor 192.0.2.3 peer-group PEER",
        " neighbor 192.0.2.3 description member",
        " neighbor 198.51.100.2 remote-as external",
        " neighbor 198.51.100.2 ebgp-multihop 3",
        " neighbor 198.51.100.2 disable-connected-check",
        " neighbor 198.51.100.2 update-source lo",
        " neighbor 198.51.100.2 shutdown",
        " neighbor 198.51.100.2 shutdown rtt 50 count 3",
        " neighbor 198.51.100.2 solo",
        " neighbor 2001:db8:1::2 remote-as 65002",
        " neighbor 2001:db8:1::2 description v6-peer",
        " neighbor 2001:db8:1::2 shutdown",
        " neighbor r1-eth0 interface v6only remote-as external",
        " neighbor r1-eth0 description unnumbered",
        " neighbor r1-eth0 dont-capability-negotiate",
        " bgp listen limit 50",
        " bgp listen range 198.51.100.0/24 peer-group PEER",
        " bgp listen range 2001:db8:100::/64 peer-group PEER",
        " bgp default shutdown",
        " no bgp ipv6-auto-ra",
        " bgp allow-martian-nexthop",
        " use-underlays-nexthop-weight",
        " bgp fast-convergence",
        " bgp graceful-shutdown",
        " bgp shutdown",
        " segment-routing srv6",
        "  locator LOC",
        "  encap-behavior H_Encaps_Red",
        "  no srv6-only",
        " sid vpn per-vrf export auto",
        _IPV4,
        *(f"  neighbor {name} activate" for name in _STANDALONE),
        "  distance bgp 30 40 50",
        "  distance 90 10.0.0.0/8 ACL",
        "  network 10.1.0.0/24 label-index 10 route-map RMAP backdoor",
        "  network 10.2.0.0/24",
        "  aggregate-address 10.10.0.0/16 as-set summary-only route-map RMAP origin igp matching-MED-only upa drop max-routes 5",
        "  aggregate-address 10.11.0.0/16 suppress-map RMAP2",
        "  redistribute connected metric 10 route-map RMAP",
        "  redistribute kernel",
        "  redistribute static metric 7 route-map RMAP",
        "  bgp dampening 20 750 2000 60",
        " upa originate-all",
        " upa drop",
        " upa max-routes 100",
        "  neighbor PEER addpath-tx-all-paths",
        "  neighbor PEER disable-addpath-rx",
        "  neighbor PEER addpath-rx-paths-limit 10",
        "  neighbor PEER next-hop-self force",
        "  neighbor PEER next-hop-self",
        "  neighbor PEER route-reflector-client",
        "  neighbor PEER soft-reconfiguration inbound",
        "  neighbor PEER dampening 20 750 2000 60",
        "  neighbor 192.0.2.2 capability orf prefix-list both",
        "  neighbor 192.0.2.2 remove-private-AS all replace-AS",
        "  neighbor 192.0.2.2 as-override",
        "  no neighbor 192.0.2.2 send-community",
        "  neighbor 192.0.2.2 send-community extended rpki",
        "  neighbor 192.0.2.2 default-originate route-map RMAP",
        "  neighbor 192.0.2.2 maximum-prefix 1000 80 restart 5 force",
        "  neighbor 192.0.2.2 maximum-prefix-out 500",
        "  neighbor 192.0.2.2 allowas-in route-map RMAP 4",
        "  neighbor 192.0.2.2 weight 100",
        "  neighbor 192.0.2.2 soo 65001:50",
        "  neighbor 192.0.2.2 encapsulation-srv6",
        "  neighbor 192.0.2.2 upa",
        "  neighbor 192.0.2.2 distribute-list ACL in",
        "  neighbor 192.0.2.2 distribute-list ACL out",
        "  neighbor 198.51.100.2 prefix-list PLIST in",
        "  neighbor 198.51.100.2 prefix-list PLIST out",
        "  neighbor 192.0.2.2 route-map RMAP in",
        "  neighbor 192.0.2.2 route-map RMAP out",
        "  neighbor 192.0.2.2 unsuppress-map RMAP",
        "  neighbor 192.0.2.2 advertise-map RMAP exist-map RMAP2",
        "  neighbor 192.0.2.2 filter-list ASPATH in",
        "  neighbor 192.0.2.2 filter-list ASPATH out",
        "  neighbor 192.0.2.2 attribute-unchanged as-path next-hop med",
        "  neighbor 192.0.2.2 route-server-client",
        "  maximum-paths 8",
        "  maximum-paths ibgp 8 equal-cluster-length",
        "  table-map RMAP",
        "  import vrf vrf2",
        "  import vrf route-map RMAP",
        " exit-address-family",
        _IPV4_LU,
        "  network 10.4.0.0/24",
        " exit-address-family",
        " address-family ipv4 vpn",
        "  neighbor 192.0.2.2 accept-own",
        "  neighbor 192.0.2.2 encapsulation-mpls",
        "  no bgp retain route-target all",
        " exit-address-family",
        " address-family ipv4 flowspec",
        "  local-install r1-eth0",
        " exit-address-family",
        " address-family ipv4 unreachability",
        "  neighbor 192.0.2.2 activate",
        " exit-address-family",
        _IPV6,
        "  distance bgp 31 41 51",
        "  distance 91 2001:db8::/32 ACL6",
        "  network 2001:db8:10::/64 route-map RMAP",
        "  aggregate-address 2001:db8:20::/48 summary-only",
        "  redistribute connected route-map RMAP",
        "  redistribute table-direct 10 metric 5 route-map RMAP",
        "  nexthop prefer-global",
        "  neighbor 2001:db8:1::2 prefix-list PLIST6 in",
        "  neighbor 2001:db8:1::2 prefix-list PLIST6 out",
        "  neighbor 2001:db8:1::2 nexthop-local unchanged",
        "  neighbor 2001:db8:1::2 route-map RMAP in",
        " exit-address-family",
        " address-family ipv6 vpn",
        "  no bgp retain route-target all",
        " exit-address-family",
        " address-family ipv6 flowspec",
        "  local-install r1-eth0",
        " exit-address-family",
        " address-family ipv6 unreachability",
        "  neighbor 2001:db8:1::2 activate",
        " exit-address-family",
        _EVPN,
        "  advertise-all-vni",
        "  advertise-default-gw",
        "  advertise-svi-ip",
        "  mac-vrf soo 65001:1",
        "  enable-resolve-overlay-index",
        "  ead-es-frag evi-limit 10",
        "  no use-es-l3nhg",
        "  disable-ead-evi-rx",
        "  disable-ead-evi-tx",
        "  dup-addr-detection max-moves 10 time 60",
        "  dup-addr-detection freeze 120",
        "  flooding disable",
        "  advertise ipv4 unicast gateway-ip route-map RMAP skip-evpn-imported",
        "  advertise ipv6 unicast gateway-ip route-map RMAP skip-evpn-imported",
        "  advertise ipv4 vpn route-map RMAP",
        "  advertise ipv6 vpn route-map RMAP",
        "  ead-es-route-target export 65001:99",
        "  default-originate ipv4",
        "  default-originate ipv6",
        " exit-address-family",
        " address-family link-state link-state",
        "  distribute bgp-fabric-link-state instance-id 7",
        "  neighbor 192.0.2.2 activate",
        " exit-address-family",
        " bmp mirror buffer-limit 1000000",
        " bmp targets BMP1",
        "  ip access-list ACL",
        "  ipv6 access-list ACL6",
        "  bmp initiation sysDescr test-descr",
        "  bmp initiation sysName test-name",
        "  no bmp stats send-experimental",
        "  bmp stats interval 1000",
        "  bmp mirror",
        "  bmp monitor ipv4 unicast pre-policy",
        "  bmp monitor ipv4 unicast post-policy",
        "  bmp monitor ipv4 unicast loc-rib",
        "  bmp import-vrf-view vrf1",
        "   bmp listener 192.0.2.1 port 5000",
        "  bmp connect 192.0.2.10 port 1100 min-retry 100 max-retry 1000 source-interface lo",
        " vnc redistribute mode resolve-nve",
        " vnc defaults",
        "  rd auto:vn:123",
        "  response-lifetime 45",
        "  rt both 1000:1 1000:2",
        " exit-vnc",
        " vnc nve-group red",
        "  prefix vn 10.0.0.0/8",
        "  rd auto:vn:10",
        "  rt both 1000:10",
    ]
    return lines


def test_show_run_has_every_configured_line():
    "Every command in the integrated config is present in show running-config."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    step("Integrated config is reflected by show running-config")
    expected = _config_sections(expected_lines())
    _expect_sections(*((scope, lines, ()) for scope, lines in expected.items()))


# Lines bgpd writes that the integrated config did not ask for. Each is a
# known quirk of the writers. Anything else in a router bgp block is a bug.
_KNOWN_EXTRA_LINES = {
    # Global (bm) distance and EVPN multihoming knobs are printed in every
    # instance, not only the default one.
    "  distance 90 10.0.0.0/8 ACL",
    "  distance 91 2001:db8::/32 ACL6",
    "  ead-es-frag evi-limit 10",
    "  no use-es-l3nhg",
    "  disable-ead-evi-rx",
    "  disable-ead-evi-tx",
    # The member 192.0.2.3 inherits disable-addpath-rx from its peer-group but
    # the flag is printed for the member as well.
    "  neighbor 192.0.2.3 disable-addpath-rx",
}


def _structural(line):
    return (
        line in (" exit", " exit-address-family")
        or line.startswith(" address-family ")
        or line.startswith("router bgp ")
    )


def _check_no_unexpected_lines():
    router = _router()
    if router is None:
        return "router failed"
    have = _config_sections(router.vtysh_cmd("show running-config").splitlines())
    expected = _config_sections(expected_lines())
    errors = []
    for scope, lines in have.items():
        if not scope or not scope[0].startswith("router bgp "):
            continue
        wanted = set(expected.get(scope, ()))
        extra = [
            line
            for line in lines
            if line not in wanted
            and line not in _KNOWN_EXTRA_LINES
            and not _structural(line)
        ]
        if extra:
            errors.append("\n".join((" / ".join(scope), *(f"+ {l}" for l in extra))))
    return "\n".join(errors) or None


def test_running_config_has_no_unexpected_lines():
    "show running-config prints nothing in a router bgp block that the config did not ask for."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    step("Look for extra lines, which the presence checks cannot see")
    _run_expect(_check_no_unexpected_lines)


def _bgpd_config(router):
    return _config_sections(
        router.vtysh_cmd("show running-config", daemon="bgpd", raises=True).splitlines()
    )


def _check_replayed_config(router, before):
    """Compare each section line for line. Order matters: a reordered replay
    changes which command wins when two of them interact."""
    after = _bgpd_config(router)
    changes = []
    for scope in sorted(before.keys() | after.keys()):
        expected = before.get(scope, [])
        actual = after.get(scope, [])
        if expected != actual:
            changes.append(" / ".join(scope) or "global bgpd configuration")
            changes.extend(
                line
                for line in difflib.unified_diff(expected, actual, lineterm="", n=0)
                if not line.startswith(("---", "+++", "@@"))
            )
    return "\n".join(changes) or None


def _restart_bgpd_without_config(router):
    running = router.net.stopRouterDaemons(["bgpd"])
    assert not running, f"Daemons still running: {running}"
    # Topogen ordinarily applies the integrated file itself, without checking
    # vtysh's return code. Leave loading to the test and keep zebra, VRFs, etc.
    skip_unified_vtysh = router.net.skip_unified_vtysh
    router.net.skip_unified_vtysh = True
    try:
        error = router.startDaemons(["bgpd"])
        assert not error, error
    finally:
        router.net.skip_unified_vtysh = skip_unified_vtysh

    # Starting bgpd alone waits for its VTY, but not for zebra registration.
    # The replay references VRFs and interfaces that bgpd learns from zebra.
    def check_zebra():
        clients = router.vtysh_cmd(
            "show zebra client json", daemon="zebra", isjson=True
        )
        if clients.get("bgp"):
            return None
        return "bgpd has not connected to zebra"

    _run_expect(check_zebra)


# Running config of bgpd as it was after the integrated config loaded.
_BASELINE = {}


def _replay_saved_config(router, before, passes):
    """Save the running config, restart bgpd, replay the file, and compare.

    The second pass saves what the first replay produced, so a command that is
    written differently than it is parsed shows up as drift.
    """
    replay = ["vtysh", "-d", "bgpd", "--no-fork", "-f"]
    passed = False
    try:
        for number in range(1, passes + 1):
            step(f"Pass {number}: save the running config")
            router.vtysh_cmd("write memory", raises=True)
            step(f"Pass {number}: restart only bgpd and replay the saved file")
            _restart_bgpd_without_config(router)
            clean = _bgpd_config(router)
            assert set(clean) == {()}, "bgpd still has configured instances"
            status, stdout, stderr = router.net.cmd_status(
                [*replay, "/etc/frr/frr.conf"]
            )
            assert status == 0, f"vtysh replay exited {status}:\n{stdout}\n{stderr}"
            _run_expect(partial(_check_replayed_config, router, before))
        passed = True
    finally:
        # A bad saved file must not leave partial config for the mutation tests.
        if not passed:
            _restart_bgpd_without_config(router)
            router.cmd_raises([*replay, os.path.join(CWD, "r1/frr.conf")])


def test_saved_bgp_config_replays():
    "Write the integrated config and load it into a fresh bgpd, twice, line for line."
    router = _router()
    if router is None:
        pytest.skip(get_topogen().errors)

    before = _bgpd_config(router)
    assert (_DEFAULT,) in before, before
    _BASELINE["config"] = before
    _replay_saved_config(router, before, passes=2)


def test_labeled_unicast_explicit_null_combines():
    "IPv4 and IPv6 explicit-null together are written as one explicit-null line."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    both = " bgp labeled-unicast explicit-null"
    v4 = " bgp labeled-unicast ipv4-explicit-null"
    v6 = " bgp labeled-unicast ipv6-explicit-null"
    try:
        step("Clear both flags, then set only IPv4")
        _config(
            """
            router bgp 65001
             no bgp labeled-unicast explicit-null
             bgp labeled-unicast ipv4-explicit-null
            """
        )
        _expect([v4], [both, v6])

        step("Adding IPv6 explicit-null collapses the two flags")
        _config(
            """
            router bgp 65001
             bgp labeled-unicast ipv6-explicit-null
            """
        )
        _expect([both], [v4, v6])

        step("Removing explicit-null clears both flags")
        _config(
            """
            router bgp 65001
             no bgp labeled-unicast explicit-null
            """
        )
        _expect([], [both, v4, v6])

        step("IPv6 alone stays IPv6")
        _config(
            """
            router bgp 65001
             bgp labeled-unicast ipv6-explicit-null
            """
        )
        _expect([v6], [both, v4])
    finally:
        _config(
            """
            router bgp 65001
             no bgp labeled-unicast ipv6-explicit-null
             bgp labeled-unicast explicit-null
            """
        )


def test_bestpath_bandwidth_replaces():
    "bgp bestpath bandwidth keeps only the latest mode."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    modes = (
        " bgp bestpath bandwidth ignore",
        " bgp bestpath bandwidth skip-missing",
        " bgp bestpath bandwidth default-weight-for-missing",
    )
    try:
        for mode in modes:
            step("Set {}".format(mode.strip()))
            _config("router bgp 65001\n {}\n".format(mode.strip()))
            _expect([mode], [other for other in modes if other != mode])

        step("no bgp bestpath bandwidth removes the line")
        _config("router bgp 65001\n no bgp bestpath bandwidth\n")
        _expect([], modes)
    finally:
        _config("router bgp 65001\n bgp bestpath bandwidth ignore\n")


def test_multipath_relax_as_set_replaces():
    "as-set is part of the multipath-relax line, not a second command."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    plain = " bgp bestpath as-path multipath-relax"
    with_set = " bgp bestpath as-path multipath-relax as-set"
    try:
        step("as-set replaces the plain multipath-relax line")
        _config(
            """
            router bgp 65001
             bgp bestpath as-path multipath-relax as-set
            """
        )
        _expect([with_set], [plain])

        step("Removing multipath-relax removes as-set with it")
        _config(
            """
            router bgp 65001
             no bgp bestpath as-path multipath-relax
            """
        )
        _expect([], [plain, with_set])
    finally:
        _config(
            """
            router bgp 65001
             bgp bestpath as-path multipath-relax
            """
        )


def test_graceful_restart_modes_replace():
    "Instance graceful-restart and graceful-restart-disable replace each other. The global form waits until every instance is back to helper."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    restart = " bgp graceful-restart"
    disabled = " bgp graceful-restart-disable"
    try:
        step("graceful-restart-disable replaces graceful-restart")
        _config(
            """
            router bgp 65001
             bgp graceful-restart-disable
            """
        )
        _expect([disabled], [restart])

        step("graceful-restart replaces graceful-restart-disable")
        _config(
            """
            router bgp 65001
             bgp graceful-restart
            """
        )
        _expect([restart], [disabled])

        step("The global form is rejected while an instance has a mode")
        _config("bgp graceful-restart\n")
        _expect([restart], ["bgp graceful-restart", disabled])

        step("Clear the instance mode, then the global form is stored")
        _config(
            """
            router bgp 65001
             no bgp graceful-restart
            """
        )
        _config("bgp graceful-restart\n")
        _expect(["bgp graceful-restart"], [restart, disabled])

        step("Removing the global command leaves neither form")
        _config("no bgp graceful-restart\n")
        _expect([], ["bgp graceful-restart", restart, disabled])
    finally:
        _config("no bgp graceful-restart\n")
        _config_each(
            "router bgp 65001",
            "no bgp graceful-restart-disable",
            "bgp graceful-restart",
        )


def test_graceful_shutdown_global_requires_removal():
    "Global graceful-shutdown is rejected while an instance still has it."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    instance = " bgp graceful-shutdown"
    try:
        step("Global graceful-shutdown does not stick while the instance has it")
        _config("bgp graceful-shutdown\n")
        _expect([instance], ["bgp graceful-shutdown"])

        step("Remove the instance command, then the global one is stored")
        _config(
            """
            router bgp 65001
             no bgp graceful-shutdown
            """
        )
        _config("bgp graceful-shutdown\n")
        _expect(["bgp graceful-shutdown"], [instance])

        step("Removing the global command leaves neither form")
        _config("no bgp graceful-shutdown\n")
        _expect([], ["bgp graceful-shutdown", instance])
    finally:
        _config("no bgp graceful-shutdown\n")
        _config(
            """
            router bgp 65001
             bgp graceful-shutdown
            """
        )


def test_graceful_restart_timer_global_overwrites_instance():
    "A global GR timer is what show running-config keeps, and removing it clears the instance too."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    instance = " bgp graceful-restart stalepath-time 400"
    glob = "bgp graceful-restart stalepath-time 300"
    try:
        step("Global stalepath-time hides and replaces the instance value")
        _config("bgp graceful-restart stalepath-time 300\n")
        _expect([glob], [instance])

        step("Removing the global timer clears the instance value as well")
        _config("no bgp graceful-restart stalepath-time\n")
        _expect([], [glob, instance])
    finally:
        _config("no bgp graceful-restart stalepath-time\n")
        _config(
            """
            router bgp 65001
             bgp graceful-restart stalepath-time 400
            """
        )


def test_bgp_shutdown_forms():
    "shutdown and shutdown no-notify replace each other only after removal. The message is not stored."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    plain = " bgp shutdown"
    no_notify = " bgp shutdown no-notify"
    try:
        step("no-notify is a no-op while shutdown is already set")
        _config(
            """
            router bgp 65001
             bgp shutdown no-notify
            """
        )
        _expect([plain], [no_notify])

        step("Remove shutdown, then no-notify is the stored line")
        _config(
            """
            router bgp 65001
             no bgp shutdown
             bgp shutdown no-notify
            """
        )
        _expect([no_notify], [plain])

        step("A shutdown message is not written back; the instance is simply shut")
        _config(
            """
            router bgp 65001
             no bgp shutdown
             bgp shutdown message planned
            """
        )
        _expect([plain], [no_notify])
    finally:
        _config(
            """
            router bgp 65001
             no bgp shutdown
             bgp shutdown
            """
        )


def test_ebgp_multihop_and_ttl_security():
    "ebgp-multihop and ttl-security cannot be configured together."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    multihop = " neighbor 198.51.100.2 ebgp-multihop 3"
    ttl = " neighbor 198.51.100.2 ttl-security hops 2"
    try:
        step("ttl-security is rejected while ebgp-multihop is set")
        _config(
            """
            router bgp 65001
             neighbor 198.51.100.2 ttl-security hops 2
            """
        )
        _expect([multihop], [ttl])

        step("Remove ebgp-multihop, then ttl-security is stored")
        _config(
            """
            router bgp 65001
             no neighbor 198.51.100.2 ebgp-multihop
             neighbor 198.51.100.2 ttl-security hops 2
            """
        )
        _expect([ttl], [multihop])

        step("Remove ttl-security and the neighbor has neither")
        _config(
            """
            router bgp 65001
             no neighbor 198.51.100.2 ttl-security hops 2
            """
        )
        _expect([], [multihop, ttl])
    finally:
        _config(
            """
            router bgp 65001
             no neighbor 198.51.100.2 ttl-security hops 2
             neighbor 198.51.100.2 ebgp-multihop 3
            """
        )


def test_addpath_tx_replaces():
    "Only one addpath-tx mode is written."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    all_paths = "  neighbor PEER addpath-tx-all-paths"
    per_as = "  neighbor PEER addpath-tx-bestpath-per-AS"
    selected = "  neighbor PEER addpath-tx-best-selected 2"
    try:
        step("bestpath-per-AS replaces all-paths")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor PEER addpath-tx-bestpath-per-AS
            """
        )
        _expect([per_as], [all_paths, selected], scope=(_DEFAULT, _IPV4))

        step("best-selected replaces bestpath-per-AS")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor PEER addpath-tx-best-selected 2
            """
        )
        _expect([selected], [all_paths, per_as], scope=(_DEFAULT, _IPV4))

        step("Removing best-selected leaves no addpath-tx line")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor PEER addpath-tx-best-selected
            """
        )
        _expect([], [all_paths, per_as, selected], scope=(_DEFAULT, _IPV4))
    finally:
        _config_each(
            "router bgp 65001\n address-family ipv4 unicast",
            "no neighbor PEER addpath-tx-best-selected",
            "no neighbor PEER addpath-tx-bestpath-per-AS",
            "neighbor PEER addpath-tx-all-paths",
        )


def test_remove_private_as_needs_removal():
    "Each remove-private-AS variant is its own flag, so the previous form must be removed."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    forms = (
        "  neighbor 192.0.2.2 remove-private-AS all replace-AS",
        "  neighbor 192.0.2.2 remove-private-AS replace-AS",
        "  neighbor 192.0.2.2 remove-private-AS all",
        "  neighbor 192.0.2.2 remove-private-AS",
    )
    steps = (
        (
            "no neighbor 192.0.2.2 remove-private-AS all replace-AS",
            "neighbor 192.0.2.2 remove-private-AS replace-AS",
            forms[1],
        ),
        (
            "no neighbor 192.0.2.2 remove-private-AS replace-AS",
            "neighbor 192.0.2.2 remove-private-AS all",
            forms[2],
        ),
        (
            "no neighbor 192.0.2.2 remove-private-AS all",
            "neighbor 192.0.2.2 remove-private-AS",
            forms[3],
        ),
    )
    try:
        for remove, command, form in steps:
            step(command)
            _config(
                """
                router bgp 65001
                 address-family ipv4 unicast
                  {}
                  {}
                """.format(
                    remove, command
                )
            )
            _expect(
                [form],
                [other for other in forms if other != form],
                scope=(_DEFAULT, _IPV4),
            )

        step("no remove-private-AS clears the line")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 remove-private-AS
            """
        )
        _expect([], forms, scope=(_DEFAULT, _IPV4))
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 remove-private-AS all replace-AS
              no neighbor 192.0.2.2 remove-private-AS replace-AS
              no neighbor 192.0.2.2 remove-private-AS all
              no neighbor 192.0.2.2 remove-private-AS
              neighbor 192.0.2.2 remove-private-AS all replace-AS
            """
        )


def test_allowas_in_replaces():
    "allowas-in keeps a single form."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    rmap = "  neighbor 192.0.2.2 allowas-in route-map RMAP 4"
    origin = "  neighbor 192.0.2.2 allowas-in origin"
    plain = "  neighbor 192.0.2.2 allowas-in"
    try:
        step("origin replaces the route-map form")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 allowas-in origin
            """
        )
        _expect([origin], [rmap, plain], scope=(_DEFAULT, _IPV4))

        step("The plain form replaces origin")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 allowas-in
            """
        )
        _expect([plain], [rmap, origin], scope=(_DEFAULT, _IPV4))

        step("no allowas-in removes it")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 allowas-in
            """
        )
        _expect([], [rmap, origin, plain], scope=(_DEFAULT, _IPV4))
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 allowas-in route-map RMAP 4
            """
        )


def test_advertise_map_condition_replaces():
    "exist-map and non-exist-map are one advertise-map line."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    exist = "  neighbor 192.0.2.2 advertise-map RMAP exist-map RMAP2"
    missing = "  neighbor 192.0.2.2 advertise-map RMAP non-exist-map RMAP2"
    try:
        step("non-exist-map replaces exist-map")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 advertise-map RMAP non-exist-map RMAP2
            """
        )
        _expect([missing], [exist], scope=(_DEFAULT, _IPV4))

        step("Removing advertise-map removes the condition with it")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 advertise-map RMAP non-exist-map RMAP2
            """
        )
        _expect([], [exist, missing], scope=(_DEFAULT, _IPV4))
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 advertise-map RMAP exist-map RMAP2
            """
        )


def test_encapsulation_srv6_needs_removal():
    "encapsulation-srv6-relax is rejected until encapsulation-srv6 is removed."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    srv6 = "  neighbor 192.0.2.2 encapsulation-srv6"
    relax = "  neighbor 192.0.2.2 encapsulation-srv6-relax"
    try:
        step("relax is rejected while encapsulation-srv6 is set")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 encapsulation-srv6-relax
            """
        )
        _expect([srv6], [relax], scope=(_DEFAULT, _IPV4))

        step("Remove encapsulation-srv6, then relax is stored")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 encapsulation-srv6
              neighbor 192.0.2.2 encapsulation-srv6-relax
            """
        )
        _expect([relax], [srv6], scope=(_DEFAULT, _IPV4))

        step("Removing relax leaves neither encapsulation line")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 encapsulation-srv6-relax
            """
        )
        _expect([], [srv6, relax], scope=(_DEFAULT, _IPV4))
    finally:
        _config_each(
            "router bgp 65001\n address-family ipv4 unicast",
            "no neighbor 192.0.2.2 encapsulation-srv6-relax",
            "neighbor 192.0.2.2 encapsulation-srv6",
        )


def test_neighbor_graceful_restart_modes():
    "A neighbor has one of graceful-restart, helper, or disable."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    restart = " neighbor 192.0.2.2 graceful-restart"
    helper = " neighbor 192.0.2.2 graceful-restart-helper"
    disabled = " neighbor 192.0.2.2 graceful-restart-disable"
    try:
        step("helper replaces graceful-restart")
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.2 graceful-restart-helper
            """
        )
        _expect([helper], [restart, disabled])

        step("disable replaces helper")
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.2 graceful-restart-disable
            """
        )
        _expect([disabled], [restart, helper])

        step("no graceful-restart-disable returns the neighbor to the inherited mode")
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 graceful-restart-disable
            """
        )
        _expect([], [restart, helper, disabled])
    finally:
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 graceful-restart-helper
             no neighbor 192.0.2.2 graceful-restart-disable
             neighbor 192.0.2.2 graceful-restart
            """
        )


def test_orf_prefix_list_needs_removal():
    "ORF send and receive are separate flags, so the previous form must be removed."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    both = "  neighbor 192.0.2.2 capability orf prefix-list both"
    send = "  neighbor 192.0.2.2 capability orf prefix-list send"
    receive = "  neighbor 192.0.2.2 capability orf prefix-list receive"
    steps = (
        (
            "no neighbor 192.0.2.2 capability orf prefix-list both",
            "neighbor 192.0.2.2 capability orf prefix-list send",
            send,
        ),
        (
            "no neighbor 192.0.2.2 capability orf prefix-list send",
            "neighbor 192.0.2.2 capability orf prefix-list receive",
            receive,
        ),
    )
    try:
        for remove, command, line in steps:
            step(command)
            _config(
                """
                router bgp 65001
                 address-family ipv4 unicast
                  {}
                  {}
                """.format(
                    remove, command
                )
            )
            _expect(
                [line],
                [item for item in (both, send, receive) if item != line],
                scope=(_DEFAULT, _IPV4),
            )

        step("no capability orf prefix-list removes it")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 capability orf prefix-list receive
            """
        )
        _expect([], [both, send, receive], scope=(_DEFAULT, _IPV4))
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 capability orf prefix-list both
              no neighbor 192.0.2.2 capability orf prefix-list send
              no neighbor 192.0.2.2 capability orf prefix-list receive
              neighbor 192.0.2.2 capability orf prefix-list both
            """
        )


def test_local_role_replaces():
    "local-role keeps one role, and strict-mode is part of that line."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    strict = " neighbor 192.0.2.2 local-role peer strict-mode"
    customer = " neighbor 192.0.2.2 local-role customer"
    try:
        step("customer replaces peer strict-mode")
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.2 local-role customer
            """
        )
        _expect([customer], [strict])

        step("no local-role removes the line")
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 local-role customer
            """
        )
        _expect([], [strict, customer])
    finally:
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.2 local-role peer strict-mode
            """
        )


def test_override_and_strict_capability_conflict():
    "override-capability and strict-capability-match cannot both be set."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    override = " neighbor 192.0.2.2 override-capability"
    strict = " neighbor 192.0.2.2 strict-capability-match"
    try:
        step("strict-capability-match is rejected while override-capability is set")
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.2 strict-capability-match
            """
        )
        _expect([override], [strict])

        step("Remove override-capability, then strict-capability-match is stored")
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 override-capability
             neighbor 192.0.2.2 strict-capability-match
            """
        )
        _expect([strict], [override])
    finally:
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 strict-capability-match
             neighbor 192.0.2.2 override-capability
            """
        )


def test_capability_follows_instance_default():
    "A neighbor capability line is omitted when it matches the instance default, and inverted when it does not."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    positive = " neighbor 192.0.2.2 capability dynamic"
    negative = " no neighbor 192.0.2.2 capability dynamic"
    instance = " bgp default dynamic-capability"
    try:
        step("Turning the instance default on hides the matching neighbor line")
        _config(
            """
            router bgp 65001
             bgp default dynamic-capability
            """
        )
        _expect([instance], [positive])

        step(
            "An explicit no on the neighbor is written while the instance default is on"
        )
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 capability dynamic
            """
        )
        _expect([instance, negative], [positive])

        step("Removing the instance default restores the positive neighbor line")
        _config(
            """
            router bgp 65001
             no bgp default dynamic-capability
             neighbor 192.0.2.2 capability dynamic
            """
        )
        _expect([positive], [instance, negative])
    finally:
        _config(
            """
            router bgp 65001
             no bgp default dynamic-capability
             neighbor 192.0.2.2 capability dynamic
            """
        )


def test_cluster_id_integer_is_written_as_an_address():
    "A numeric cluster-id is stored and displayed as an IPv4 address."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    original = " bgp cluster-id 10.0.0.1"
    numeric = " bgp cluster-id 1.1.1.1"
    try:
        step("cluster-id 16843009 is 1.1.1.1 in show running-config")
        _config(
            """
            router bgp 65001
             bgp cluster-id 16843009
            """
        )
        _expect([numeric], [original])

        step("no bgp cluster-id removes it")
        _config(
            """
            router bgp 65001
             no bgp cluster-id
            """
        )
        _expect([], [original, numeric])
    finally:
        _config(
            """
            router bgp 65001
             bgp cluster-id 10.0.0.1
            """
        )


def test_sid_export_forms_replace():
    "sid export auto, explicit, and index are one line."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    per_vrf = " sid vpn per-vrf export auto"
    index = "  sid export 10 behavior dt46 route-map RMAP"
    auto = "  sid export auto behavior dt46 route-map RMAP"
    explicit = "  sid export explicit 2001:db8:aaaa::3 behavior dt46 route-map RMAP"
    try:
        step("sid export requires sid vpn per-vrf to be removed first")
        _config(
            """
            router bgp 65001
             no sid vpn per-vrf export
             address-family ipv4 unicast
              sid export 10 behavior dt46 route-map RMAP
            """
        )
        _expect_sections(
            ((_DEFAULT,), (), [per_vrf]),
            ((_DEFAULT, _IPV4), [index], [auto, explicit]),
        )

        step("Changing mode requires no sid export with the configured mode")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no sid export 10
              sid export auto behavior dt46 route-map RMAP
            """
        )
        _expect([auto], [index, explicit], scope=(_DEFAULT, _IPV4))

        step("explicit replaces auto the same way")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no sid export auto
              sid export explicit 2001:db8:aaaa::3 behavior dt46 route-map RMAP
            """
        )
        _expect([explicit], [index, auto], scope=(_DEFAULT, _IPV4))

        step("no sid export explicit removes the line")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no sid export explicit 2001:db8:aaaa::3
            """
        )
        _expect([], [index, auto, explicit], scope=(_DEFAULT, _IPV4))
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no sid export 10
              no sid export auto
              no sid export explicit 2001:db8:aaaa::3
             exit-address-family
             sid vpn per-vrf export auto
            """
        )


def test_per_vrf_sid_needs_removal():
    "A sid vpn per-vrf export mode change is rejected until the current form is removed."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    auto = " sid vpn per-vrf export auto"
    explicit = " sid vpn per-vrf export explicit 2001:db8:aaaa::5"
    index = " sid vpn per-vrf export 9"
    try:
        for command, line in (
            ("sid vpn per-vrf export explicit 2001:db8:aaaa::5", explicit),
            ("sid vpn per-vrf export 9", index),
            ("sid vpn per-vrf export auto", auto),
        ):
            step(command)
            _config(
                """
                router bgp 65001
                 no sid vpn per-vrf export
                 {}
                """.format(
                    command
                )
            )
            _expect([line], [item for item in (auto, explicit, index) if item != line])

        step("no sid vpn per-vrf export removes it")
        _config(
            """
            router bgp 65001
             no sid vpn per-vrf export
            """
        )
        _expect([], [auto, explicit, index])
    finally:
        _config(
            """
            router bgp 65001
             no sid vpn per-vrf export
             sid vpn per-vrf export auto
            """
        )


def test_use_es_l3nhg_inverted_default():
    "use-es-l3nhg is on by default, so only the disabled form is written."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    disabled = "  no use-es-l3nhg"
    enabled = "  use-es-l3nhg"
    try:
        step("Enabling the default removes the line")
        _config(
            """
            router bgp 65001
             address-family l2vpn evpn
              use-es-l3nhg
            """
        )
        _expect([], [disabled, enabled], scope=(_DEFAULT, _EVPN))

        step("Disabling it writes the no form")
        _config(
            """
            router bgp 65001
             address-family l2vpn evpn
              no use-es-l3nhg
            """
        )
        _expect([disabled], [enabled], scope=(_DEFAULT, _EVPN))
    finally:
        _config(
            """
            router bgp 65001
             address-family l2vpn evpn
              no use-es-l3nhg
            """
        )


def test_remove_individual_commands():
    "Removing one command drops that line and leaves the rest of the neighbor."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    step("Remove description, local-as, and a network")
    _config(
        """
        router bgp 65001
         no neighbor 192.0.2.2 description
         no neighbor 192.0.2.2 local-as
         address-family ipv4 unicast
          no network 10.2.0.0/24
          no neighbor 192.0.2.2 weight
        """
    )
    _expect(
        [
            " neighbor 192.0.2.2 remote-as 65004",
            "  network 10.1.0.0/24 label-index 10 route-map RMAP backdoor",
        ],
        [
            " neighbor 192.0.2.2 description external-peer",
            " neighbor 192.0.2.2 local-as 65100 no-prepend replace-as dual-as",
            "  network 10.2.0.0/24",
            "  neighbor 192.0.2.2 weight 100",
        ],
    )

    step("Restoring those commands brings the same lines back")
    _config(
        """
        router bgp 65001
         neighbor 192.0.2.2 description external-peer
         neighbor 192.0.2.2 local-as 65100 no-prepend replace-as dual-as
         address-family ipv4 unicast
          network 10.2.0.0/24
          neighbor 192.0.2.2 weight 100
        """
    )
    _expect(
        [
            " neighbor 192.0.2.2 description external-peer",
            " neighbor 192.0.2.2 local-as 65100 no-prepend replace-as dual-as",
            "  network 10.2.0.0/24",
            "  neighbor 192.0.2.2 weight 100",
        ]
    )


def test_sid_vpn_export_per_af_needs_removal():
    "Per-AF sid vpn export keeps its mode until that mode is removed, and per-vrf blocks it."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    auto = "  sid vpn export auto"
    explicit = "  sid vpn export explicit 2001:db8:aaaa::4"
    per_vrf = " sid vpn per-vrf export auto"
    try:
        step("explicit is rejected while sid vpn export auto is set")
        _config(
            """
            router bgp 65001 vrf vrf1
             address-family ipv4 unicast
              sid vpn export explicit 2001:db8:aaaa::4
            """
        )
        _expect([auto], [explicit], scope=(_VRF1, _IPV4))

        step("Remove auto, then explicit is stored")
        _config(
            """
            router bgp 65001 vrf vrf1
             address-family ipv4 unicast
              no sid vpn export auto
              sid vpn export explicit 2001:db8:aaaa::4
            """
        )
        _expect([explicit], [auto], scope=(_VRF1, _IPV4))

        step("sid vpn export on the default instance is rejected while per-vrf is set")
        _config(
            """
            router bgp 65001 vrf vrf1
             address-family ipv4 unicast
              no sid vpn export explicit 2001:db8:aaaa::4
            router bgp 65001
             address-family ipv4 unicast
              sid vpn export auto
            """
        )
        _expect_sections(
            ((_DEFAULT,), [per_vrf], ()),
            ((_DEFAULT, _IPV4), (), [auto, explicit]),
            ((_VRF1, _IPV4), (), [auto, explicit]),
        )
    finally:
        _config(
            """
            router bgp 65001 vrf vrf1
             address-family ipv4 unicast
              no sid vpn export explicit 2001:db8:aaaa::4
              sid vpn export auto
            """
        )


def test_label_vpn_export_mode_must_match_removal():
    "label vpn export auto and a numeric label replace each other. The no form has to name the configured mode."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    auto = "  label vpn export auto"
    value = "  label vpn export 100"
    allocation = "  label vpn export allocation-mode per-nexthop"
    try:
        step("no label vpn export 100 does not clear auto")
        _config(
            """
            router bgp 65001 vrf vrf1
             address-family ipv4 unicast
              no label vpn export 100
            """
        )
        _expect([auto, allocation], [value], scope=(_VRF1, _IPV4))

        step("A numeric label replaces auto and leaves allocation-mode")
        _config(
            """
            router bgp 65001 vrf vrf1
             address-family ipv4 unicast
              label vpn export 100
            """
        )
        _expect([value, allocation], [auto], scope=(_VRF1, _IPV4))

        step("no label vpn export auto does not clear the numeric label")
        _config(
            """
            router bgp 65001 vrf vrf1
             address-family ipv4 unicast
              no label vpn export auto
            """
        )
        _expect([value, allocation], [auto], scope=(_VRF1, _IPV4))

        step("no label vpn export 100 clears the label and leaves allocation-mode")
        _config(
            """
            router bgp 65001 vrf vrf1
             address-family ipv4 unicast
              no label vpn export 100
            """
        )
        _expect([allocation], [auto, value], scope=(_VRF1, _IPV4))
    finally:
        _config_each(
            "router bgp 65001 vrf vrf1\n address-family ipv4 unicast",
            "no label vpn export 100",
            "label vpn export auto",
        )


def test_software_version_encodings_are_separate():
    "capability software-version and latest-encoding are separate flags."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    plain = " neighbor 192.0.2.2 capability software-version"
    latest = " neighbor 192.0.2.2 capability software-version latest-encoding"
    try:
        step("no software-version clears only the original encoding")
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 capability software-version
            """
        )
        _expect([latest], [plain])

        step("latest-encoding has its own no form")
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 capability software-version latest-encoding
            """
        )
        _expect([], [plain, latest])
    finally:
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.2 capability software-version
             neighbor 192.0.2.2 capability software-version latest-encoding
            """
        )


def test_send_community_types_collapse():
    "Disabling standard, extended, and large send-community collapses to one no send-community all line."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    standard = "  no neighbor 192.0.2.2 send-community"
    extended = "  no neighbor 192.0.2.2 send-community extended"
    large = "  no neighbor 192.0.2.2 send-community large"
    all_off = "  no neighbor 192.0.2.2 send-community all"
    rpki = "  neighbor 192.0.2.2 send-community extended rpki"
    try:
        step("Disabling the remaining types replaces the separate lines")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 send-community extended
              no neighbor 192.0.2.2 send-community large
            """
        )
        _expect([all_off], [standard, extended, large, rpki], scope=(_DEFAULT, _IPV4))

        step("Enabling every type brings the rpki line back")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 send-community all
              no neighbor 192.0.2.2 send-community
            """
        )
        _expect([standard, rpki], [all_off, extended, large], scope=(_DEFAULT, _IPV4))
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 send-community all
              no neighbor 192.0.2.2 send-community
              neighbor 192.0.2.2 send-community extended rpki
            """
        )


def test_shutdown_rtt_is_separate_from_shutdown():
    "no neighbor shutdown leaves shutdown rtt in place."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    plain = " neighbor 198.51.100.2 shutdown"
    rtt = " neighbor 198.51.100.2 shutdown rtt 50 count 3"
    try:
        step("Remove administrative shutdown")
        _config(
            """
            router bgp 65001
             no neighbor 198.51.100.2 shutdown
            """
        )
        _expect([rtt], [plain])
    finally:
        _config(
            """
            router bgp 65001
             neighbor 198.51.100.2 shutdown
            """
        )


def test_path_attribute_withdraw_requires_the_number():
    "no path-attribute treat-as-withdraw requires the attribute number. discard does not."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    discard = " neighbor 192.0.2.2 path-attribute discard 255"
    withdraw = " neighbor 192.0.2.2 path-attribute treat-as-withdraw 254"
    try:
        step("treat-as-withdraw without a number does not match")
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 path-attribute treat-as-withdraw
            """
        )
        _expect([discard, withdraw], [])

        step("discard without a number clears every discarded attribute")
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 path-attribute discard
            """
        )
        _expect([withdraw], [discard])

        step("treat-as-withdraw 254 clears that line")
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.2 path-attribute treat-as-withdraw 254
            """
        )
        _expect([], [discard, withdraw])
    finally:
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.2 path-attribute discard 255
             neighbor 192.0.2.2 path-attribute treat-as-withdraw 254
            """
        )


def test_bfd_profile_is_removed_on_its_own():
    "no neighbor bfd profile drops only the profile line. no neighbor bfd drops the block."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    bfd = " neighbor PEER bfd"
    profile = " neighbor PEER bfd profile BFDPROF"
    cbit = " neighbor PEER bfd check-control-plane-failure"
    strict = " neighbor PEER bfd strict"
    try:
        step("Remove the BFD profile")
        _config(
            """
            router bgp 65001
             no neighbor PEER bfd profile
            """
        )
        _expect([bfd, cbit, strict], [profile])

        step("no neighbor bfd removes the remaining BFD lines")
        _config(
            """
            router bgp 65001
             no neighbor PEER bfd
            """
        )
        _expect([], [bfd, profile, cbit, strict])
    finally:
        _config(
            """
            router bgp 65001
             neighbor PEER bfd
             neighbor PEER bfd profile BFDPROF
             neighbor PEER bfd check-control-plane-failure
             neighbor PEER bfd strict
            """
        )


def test_local_as_options_replace():
    "A later local-as command replaces the previous option set."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    full = " neighbor 192.0.2.2 local-as 65100 no-prepend replace-as dual-as"
    plain = " neighbor 192.0.2.2 local-as 65100"
    try:
        step("local-as without options drops no-prepend, replace-as, and dual-as")
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.2 local-as 65100
            """
        )
        _expect([plain], [full])
    finally:
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.2 local-as 65100 no-prepend replace-as dual-as
            """
        )


def test_maximum_prefix_warning_only_replaces_restart():
    "maximum-prefix warning-only replaces the restart form."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    restart = "  neighbor 192.0.2.2 maximum-prefix 1000 80 restart 5 force"
    warning = "  neighbor 192.0.2.2 maximum-prefix 1000 warning-only"
    try:
        step("warning-only replaces restart, threshold, and force")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 maximum-prefix 1000 warning-only
            """
        )
        _expect([warning], [restart], scope=(_DEFAULT, _IPV4))
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 maximum-prefix 1000 80 restart 5 force
            """
        )


def test_allowas_in_default_count_is_omitted():
    "allowas-in count 3 is the default and is left off the running-config line."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    counted = "  neighbor 192.0.2.2 allowas-in route-map RMAP 4"
    plain = "  neighbor 192.0.2.2 allowas-in route-map RMAP"
    try:
        step("Count 3 is stored without a number")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 allowas-in route-map RMAP 3
            """
        )
        _expect([plain], [counted], scope=(_DEFAULT, _IPV4))
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 allowas-in route-map RMAP 4
            """
        )


def test_listen_range_removal_names_the_prefix():
    "no bgp listen range removes the named prefix and leaves the other range."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    v4 = " bgp listen range 198.51.100.0/24 peer-group PEER"
    v6 = " bgp listen range 2001:db8:100::/64 peer-group PEER"
    try:
        step("Remove the IPv4 listen range")
        _config(
            """
            router bgp 65001
             no bgp listen range 198.51.100.0/24 peer-group PEER
            """
        )
        _expect([v6], [v4])
    finally:
        _config(
            """
            router bgp 65001
             bgp listen range 198.51.100.0/24 peer-group PEER
            """
        )


def test_confederation_peer_removal_names_the_as():
    "no bgp confederation peers removes the named AS and leaves the rest of the line."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    both = " bgp confederation peers 65002 65003"
    remaining = " bgp confederation peers 65003"
    try:
        step("Remove confederation peer 65002")
        _config(
            """
            router bgp 65001
             no bgp confederation peers 65002
            """
        )
        _expect([remaining], [both])
    finally:
        _config(
            """
            router bgp 65001
             no bgp confederation peers 65002
             no bgp confederation peers 65003
             bgp confederation peers 65002 65003
            """
        )


def test_peer_group_member_is_not_a_copy_of_the_group():
    "A peer-group member shows its membership and its own description. Removing the membership deletes the neighbor."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    member = " neighbor 192.0.2.3 peer-group PEER"
    description = " neighbor 192.0.2.3 description member"
    group_bfd = " neighbor PEER bfd"
    try:
        step("The member does not repeat the group's BFD line")
        _expect([member, description, group_bfd], [" neighbor 192.0.2.3 bfd"])

        step("no neighbor peer-group deletes the member")
        _config(
            """
            router bgp 65001
             no neighbor 192.0.2.3 peer-group PEER
            """
        )
        _expect([group_bfd], [member, description])
    finally:
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.3 peer-group PEER
             neighbor 192.0.2.3 description member
             no neighbor 192.0.2.3 shutdown
            """
        )


def test_oad_on_ibgp_is_not_stored():
    "neighbor oad on an iBGP peer-group returns success and does not appear in show running-config."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    internal = " neighbor PEER remote-as internal"
    oad = " neighbor PEER oad"
    try:
        step("Configure oad on the internal peer-group")
        _config(
            """
            router bgp 65001
             neighbor PEER oad
            """
        )
        _expect([internal], [oad])
    finally:
        _config(
            """
            router bgp 65001
             no neighbor PEER oad
            """
        )


def test_import_vrf_hides_source_vpn_policy():
    "import vrf vrf1 hides vrf1's IPv4 VPN policy lines. IPv6 policy and export vpn stay."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    hidden = [
        "  rd vpn export 10.0.0.2:1",
        "  label vpn export auto",
        "  label vpn export allocation-mode per-nexthop",
        "  sid vpn export auto",
        "  nexthop vpn export 192.0.2.1",
        "  rt vpn both 65001:100",
        "  route-map vpn export RMAP",
        "  rt redirect import 65001:101",
    ]
    kept = ["  route-map vpn import RMAP", "  export vpn", "  import vpn"]
    try:
        step("Import vrf1 into the default instance")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              import vrf vrf1
            """
        )
        _expect_sections(
            ((_VRF1, _IPV4), kept, hidden),
            ((_VRF1, _IPV6), ["  rd vpn export 10.0.0.2:2"], ()),
            ((_DEFAULT, _IPV4), ["  import vrf vrf1", "  import vrf vrf2"], ()),
        )
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no import vrf vrf1
            """
        )


def test_labeled_unicast_default_conflicts_with_unicast():
    "bgp default labeled-unicast is not stored while that AFI's unicast default is on. The error text says ipv4 for IPv6 too."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    v6_unicast = " bgp default ipv6-unicast"
    v6_labeled = " bgp default ipv6-labeled-unicast"
    v4_off = " no bgp default ipv4-unicast"
    v4_labeled = " bgp default ipv4-labeled-unicast"
    try:
        step("IPv6 labeled-unicast is rejected while ipv6-unicast is the default")
        output = _config(
            """
            router bgp 65001
             bgp default ipv6-labeled-unicast
            """
        )
        assert "ipv4 unicast" in output and "ipv4 labeled-unicast" in output, output
        _expect([v6_unicast, v4_off], [v6_labeled, v4_labeled])

        step("Turn IPv4 unicast back on, then labeled-unicast is rejected")
        _config(
            """
            router bgp 65001
             bgp default ipv4-unicast
             bgp default ipv4-labeled-unicast
            """
        )
        _expect([v6_unicast], [v4_off, v4_labeled, v6_labeled])
    finally:
        _config(
            """
            router bgp 65001
             no bgp default ipv4-unicast
             no bgp default ipv4-labeled-unicast
             no bgp default ipv6-labeled-unicast
            """
        )


def test_aggregate_summary_only_and_suppress_map_are_rejected():
    "summary-only and suppress-map together match the grammar and are not stored."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    existing = (
        "  aggregate-address 10.10.0.0/16 as-set summary-only route-map RMAP "
        "origin igp matching-MED-only upa drop max-routes 5"
    )
    rejected = "  aggregate-address 10.12.0.0/16 summary-only suppress-map RMAP2"
    try:
        step("Configure summary-only and suppress-map on one aggregate")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              aggregate-address 10.12.0.0/16 summary-only suppress-map RMAP2
            """
        )
        _expect([existing], [rejected], scope=(_DEFAULT, _IPV4))
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no aggregate-address 10.12.0.0/16
            """
        )


def test_prefix_list_and_distribute_list_conflict():
    "A prefix-list and a distribute-list cannot both filter the same direction."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    distribute = "  neighbor 192.0.2.2 distribute-list ACL in"
    prefix = "  neighbor 192.0.2.2 prefix-list PLIST in"
    distribute_out = "  neighbor 192.0.2.2 distribute-list ACL out"
    try:
        step("prefix-list in is rejected while distribute-list in is set")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 prefix-list PLIST in
            """
        )
        _expect([distribute, distribute_out], [prefix], scope=(_DEFAULT, _IPV4))

        step("Remove distribute-list in, then the prefix-list is stored")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 distribute-list ACL in
              neighbor 192.0.2.2 prefix-list PLIST in
            """
        )
        _expect([prefix, distribute_out], [distribute], scope=(_DEFAULT, _IPV4))

        step("distribute-list in is rejected while the prefix-list is set")
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              neighbor 192.0.2.2 distribute-list ACL in
            """
        )
        _expect([prefix, distribute_out], [distribute], scope=(_DEFAULT, _IPV4))
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 unicast
              no neighbor 192.0.2.2 prefix-list PLIST in
              neighbor 192.0.2.2 distribute-list ACL in
            """
        )


def test_peer_group_activation_writes_member_override():
    "A member writes its activation only when it differs from the group."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    scope = (_DEFAULT, _IPV4)
    group = "  neighbor PEER activate"
    member = "neighbor 192.0.2.3 activate"
    disabled = "  no " + member
    _expect([group], ["  " + member, disabled], scope=scope)
    try:
        step("Deactivate just the member and check the explicit override")
        _config_af(_IPV4, "no " + member)
        _expect_sections(
            (scope, [group, disabled], ["  " + member]),
            ((_DEFAULT,), [" neighbor 192.0.2.3 peer-group PEER"], ()),
        )
    finally:
        _config_af(_IPV4, member)
    step("Reactivate the member so its activation again matches the group")
    _expect([group], ["  " + member, disabled], scope=scope)


def test_peer_unicast_and_labeled_unicast_conflict():
    "An individual neighbor must leave unicast before joining labeled-unicast."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    activate = "neighbor 192.0.2.4 activate"
    line = "  " + activate
    unicast = (_DEFAULT, _IPV4)
    labeled = (_DEFAULT, _IPV4_LU)
    try:
        step("Activate a temporary neighbor in IPv4 unicast")
        _config("router bgp 65001\n neighbor 192.0.2.4 remote-as 65004")
        _config_af(_IPV4, activate)
        _expect_sections((unicast, [line], ()), (labeled, (), [line]))

        step("Reject labeled-unicast activation without changing unicast")
        output = _config_af(_IPV4_LU, activate)
        assert (
            "Cannot activate peer for both 'ipv4 unicast' and 'ipv4 labeled-unicast'"
            in output
        ), output
        _expect_sections((unicast, [line], ()), (labeled, (), [line]))

        step("Move the neighbor to labeled-unicast after deactivating unicast")
        _config_af(_IPV4, "no " + activate)
        _config_af(_IPV4_LU, activate)
        _expect_sections((unicast, (), [line]), (labeled, [line], ()))
    finally:
        _config("router bgp 65001\n no neighbor 192.0.2.4")
    _expect([], [" neighbor 192.0.2.4 remote-as 65004", line])


def test_vpn_route_targets_merge_and_clear_by_direction():
    "Matching import/export RTs write as both; removing import keeps export."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    ipv6 = (_VRF1, _IPV6)
    ipv4 = ((_VRF1, _IPV4), ["  rt vpn both 65001:100"], ())
    rd = "  rd vpn export 10.0.0.2:2"
    imported = "  rt vpn import 65001:110"
    exported = "  rt vpn export 65001:111"
    both = "  rt vpn both 65001:111"
    try:
        step("Set the import RT to the export RT through the long alias")
        _config_af(_IPV6, "route-target vpn import 65001:111", vrf="vrf1")
        _expect_sections(
            (ipv6, [rd, both], [imported, "  rt vpn import 65001:111", exported]),
            ipv4,
        )

        step("Remove only the import direction")
        # The bare no-form alias fails the generated CLI's RTLIST check.
        _config_af(_IPV6, "no rt vpn import 65001:111", vrf="vrf1")
        _expect_sections(
            (ipv6, [rd, exported], [both, imported, "  rt vpn import 65001:111"]),
            ipv4,
        )
    finally:
        _config_af(_IPV6, "rt vpn import 65001:110", vrf="vrf1")
    _expect_sections((ipv6, [rd, imported, exported], [both]), ipv4)


def test_evpn_duplicate_address_detection_freeze():
    "The freeze mode changes independently of duplicate-detection thresholds."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    scope = (_DEFAULT, _EVPN)
    thresholds = "  dup-addr-detection max-moves 10 time 60"
    timed = "  dup-addr-detection freeze 120"
    permanent = "  dup-addr-detection freeze permanent"
    disabled = "  no dup-addr-detection"
    try:
        step("Reject removal of a freeze time that does not match")
        output = _config_af(_EVPN, "no dup-addr-detection freeze 121")
        assert "Value does not match with config" in output, output
        _expect([thresholds, timed], [permanent, disabled], scope=scope)

        step("Replace the timed freeze with a permanent freeze")
        _config_af(_EVPN, permanent.strip())
        _expect([thresholds, permanent], [timed, disabled], scope=scope)

        step("Remove only the permanent freeze")
        _config_af(_EVPN, "no " + permanent.strip())
        _expect([thresholds], [timed, permanent, disabled], scope=scope)

        step("Disable detection, then re-enable it at its implicit defaults")
        _config_af(_EVPN, disabled.strip())
        _expect([disabled], [thresholds, timed, permanent], scope=scope)
        _config_af(_EVPN, "dup-addr-detection")
        _expect(
            [],
            [
                disabled,
                thresholds,
                timed,
                permanent,
                "  dup-addr-detection",
                "  dup-addr-detection max-moves 5 time 180",
            ],
            scope=scope,
        )
    finally:
        _config_af(_EVPN, thresholds.strip(), timed.strip())
    _expect([thresholds, timed], [permanent, disabled], scope=scope)


# BEGIN ADDED EDGE CASE TESTS
def _forms(forms, *, scope=None, af=None, vrf=None, header=None):
    """Apply each command in turn; only its own line may then be written.

    forms is a list of (command, line). A command that is accepted but stored
    as another form is listed with the line that is expected.
    """
    lines = {line for _, line in forms}
    for command, line in forms:
        if af:
            _config_af(af, command, vrf=vrf)
        else:
            _config(f"{header or 'router bgp 65001'}\n {command}")
        _expect([line], sorted(lines - {line}), scope=scope)


def test_dampening_write_forms():
    "Dampening is written in the shortest form that parses back to the same values."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    scope = (_DEFAULT, _IPV4)
    try:
        step("Address-family dampening: bare, half-life only, and every value")
        _forms(
            [
                ("bgp dampening", "  bgp dampening"),
                ("bgp dampening 30", "  bgp dampening 30"),
                ("bgp dampening 30 700 2000 120", "  bgp dampening 30 700 2000 120"),
                ("bgp dampening 30 750 2000 60", "  bgp dampening 30 750 2000 60"),
                ("bgp dampening 30 750 2000 120", "  bgp dampening 30"),
            ],
            scope=scope,
            af=_IPV4,
        )

        step("Peer dampening is written per peer in the same shortest forms")
        _forms(
            [
                ("neighbor 192.0.2.2 dampening", "  neighbor 192.0.2.2 dampening"),
                (
                    "neighbor 192.0.2.2 dampening 30",
                    "  neighbor 192.0.2.2 dampening 30",
                ),
                (
                    "neighbor 192.0.2.2 dampening 30 700 2000 120",
                    "  neighbor 192.0.2.2 dampening 30 700 2000 120",
                ),
            ],
            scope=scope,
            af=_IPV4,
        )

        step("IPv6 has its own dampening")
        _forms(
            [("bgp dampening 30 750 2000 60", "  bgp dampening 30 750 2000 60")],
            scope=(_DEFAULT, _IPV6),
            af=_IPV6,
        )
        _expect(["  bgp dampening 30"], ["  bgp dampening 30 750 2000 60"], scope=scope)
    finally:
        _config_each(
            "router bgp 65001\n address-family ipv6 unicast", "no bgp dampening"
        )
        _config_each(
            "router bgp 65001\n address-family ipv4 unicast",
            "no neighbor 192.0.2.2 dampening",
            "bgp dampening 20 750 2000 60",
        )


def test_distance_without_acl_and_redistribute_protocols():
    "A distance without an ACL is stored. Every redistribute source is written under its own AF."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    v4 = [
        "  redistribute ospf",
        "  redistribute ospf 5 metric 0 route-map RMAP",
        "  redistribute ospf 6",
        "  redistribute isis",
        "  redistribute rip",
        "  redistribute babel metric 3",
        "  redistribute eigrp",
        "  redistribute sharp",
        "  redistribute openfabric",
        "  redistribute nhrp",
        "  redistribute vnc",
        "  redistribute vnc-direct",
        "  redistribute table 100",
    ]
    v6 = [
        "  redistribute ospf6",
        "  redistribute ripng",
        "  redistribute isis",
        "  redistribute babel metric 0",
        "  redistribute table-direct 200",
    ]
    commands4 = [line.strip() for line in v4]
    commands6 = [line.strip().replace("table-direct", "table") for line in v6]
    try:
        step("Redistribute every source in IPv4 and IPv6")
        _config_af(_IPV4, *commands4)
        _config_af(_IPV6, *commands6)
        _expect(v4, scope=(_DEFAULT, _IPV4))
        _expect(v6, scope=(_DEFAULT, _IPV6))
        _expect([], [line for line in v6 if line not in v4], scope=(_DEFAULT, _IPV4))

        step("A distance without an ACL is written with a trailing space")
        _config_af(_IPV4, "distance 80 10.1.0.0/16")
        # The writer formats the ACL name unconditionally.
        _expect(["  distance 80 10.1.0.0/16 "], scope=(_DEFAULT, _IPV4))
    finally:
        _config_each(
            "router bgp 65001\n address-family ipv4 unicast",
            "no distance 80 10.1.0.0/16",
            *("no " + c for c in commands4),
        )
        _config_each(
            "router bgp 65001\n address-family ipv6 unicast",
            *("no " + c for c in commands6),
        )


def test_aggregate_address_forms():
    "Each aggregate-address option is written back, and the UPA options are independent."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    forms = [
        ("10.30.0.0/16", "10.30.0.0/16"),
        ("10.31.0.0/16 as-set", "10.31.0.0/16 as-set"),
        ("10.32.0.0/16 summary-only", "10.32.0.0/16 summary-only"),
        ("10.33.0.0/16 origin egp", "10.33.0.0/16 origin egp"),
        ("10.34.0.0/16 origin incomplete", "10.34.0.0/16 origin incomplete"),
        ("10.35.0.0/16 suppress-map RMAP", "10.35.0.0/16 suppress-map RMAP"),
        ("10.36.0.0/16 route-map RMAP", "10.36.0.0/16 route-map RMAP"),
        ("10.37.0.0/16 matching-MED-only", "10.37.0.0/16 matching-MED-only"),
        (
            "10.38.0.0/16 as-set summary-only origin egp route-map RMAP2",
            "10.38.0.0/16 as-set summary-only route-map RMAP2 origin egp",
        ),
        ("10.39.0.0/16 upa", "10.39.0.0/16 upa"),
        ("10.39.1.0/24 upa drop", "10.39.1.0/24 upa drop"),
        ("10.39.2.0/24 upa max-routes 5", "10.39.2.0/24 upa max-routes 5"),
        ("10.39.3.0/24 upa drop max-routes 5", "10.39.3.0/24 upa drop max-routes 5"),
    ]
    try:
        _config_af(_IPV4, *("aggregate-address " + given for given, _ in forms))
        _expect(
            ["  aggregate-address " + written for _, written in forms],
            scope=(_DEFAULT, _IPV4),
        )
    finally:
        _config_each(
            "router bgp 65001\n address-family ipv4 unicast",
            *("no aggregate-address " + given.split()[0] for given, _ in forms),
        )
    _expect([], ["  aggregate-address 10.30.0.0/16"], scope=(_DEFAULT, _IPV4))


def test_multicast_and_ipv6_labeled_unicast_blocks():
    "Multicast and IPv6 labeled-unicast blocks appear when used, and disappear when empty."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    v4m = (_DEFAULT, " address-family ipv4 multicast")
    v6m = (_DEFAULT, " address-family ipv6 multicast")
    v6lu = (_DEFAULT, " address-family ipv6 labeled-unicast")
    try:
        step("IPv4 multicast keeps its own network, aggregate and policy")
        _config(
            """
            router bgp 65001
             address-family ipv4 multicast
              network 10.20.0.0/16
              aggregate-address 10.21.0.0/16 as-set
              neighbor 192.0.2.2 route-map RMAP in
            """
        )
        _expect(
            [
                "  network 10.20.0.0/16",
                "  aggregate-address 10.21.0.0/16 as-set",
                "  neighbor 192.0.2.2 route-map RMAP in",
            ],
            scope=v4m,
        )
        _expect([], ["  network 10.20.0.0/16"], scope=(_DEFAULT, _IPV4))

        step("The multicast default is on, so only a deactivation is written")
        _config(
            """
            router bgp 65001
             address-family ipv4 multicast
              no neighbor 192.0.2.2 activate
            """
        )
        _expect(["  no neighbor 192.0.2.2 activate"], scope=v4m)

        step("IPv6 multicast and IPv6 labeled-unicast")
        _config(
            """
            router bgp 65001
             address-family ipv6 multicast
              network 2001:db8:20::/48
            """
        )
        _config(
            """
            router bgp 65001
             address-family ipv6 labeled-unicast
              network 2001:db8:30::/48
            """
        )
        _expect(["  network 2001:db8:20::/48"], scope=v6m)
        _expect(["  network 2001:db8:30::/48"], scope=v6lu)
    finally:
        _config(
            """
            router bgp 65001
             address-family ipv4 multicast
              no neighbor 192.0.2.2 route-map RMAP in
              neighbor 192.0.2.2 activate
              no network 10.20.0.0/16
              no aggregate-address 10.21.0.0/16
            """
        )
        _config_each(
            "router bgp 65001\n address-family ipv6 multicast",
            "no network 2001:db8:20::/48",
        )
        _config_each(
            "router bgp 65001\n address-family ipv6 labeled-unicast",
            "no network 2001:db8:30::/48",
        )

    step("Emptied blocks are not written")
    _expect_sections(
        *(
            (None, [], [f" address-family {af}"])
            for af in (
                "ipv4 multicast",
                "ipv6 multicast",
                "ipv6 labeled-unicast",
            )
        )
    )


def test_legacy_router_level_commands_land_in_ipv4_unicast():
    "Hidden router-level forms configure IPv4 unicast, and are written there."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    scope = (_DEFAULT, _IPV4)
    lines = [
        "  network 10.9.0.0/16",
        "  aggregate-address 10.8.0.0/16 summary-only",
        "  redistribute ospf 9",
        "  neighbor 203.0.113.9 activate",
        "  neighbor 203.0.113.9 soft-reconfiguration inbound",
        "  neighbor 203.0.113.9 route-map RMAP2 out",
    ]
    try:
        _config(
            """
            router bgp 65001
             neighbor 203.0.113.9 remote-as 65009
             network 10.9.0.0/16
             aggregate-address 10.8.0.0/16 summary-only
             redistribute ospf 9
             neighbor 203.0.113.9 activate
             neighbor 203.0.113.9 soft-reconfiguration inbound
             neighbor 203.0.113.9 route-map RMAP2 out
            """
        )
        _expect(lines, scope=scope)
        _expect(
            [" neighbor 203.0.113.9 remote-as 65009"],
            [line.replace("  ", " ", 1) for line in lines],
            scope=(_DEFAULT,),
        )
    finally:
        _config(
            """
            router bgp 65001
             no neighbor 203.0.113.9
             no network 10.9.0.0/16
             no aggregate-address 10.8.0.0/16
             no redistribute ospf 9
            """
        )
    _expect([], lines, scope=scope)


def test_global_graceful_restart_knobs_hide_instance_values():
    "A global GR knob replaces the instance value, and removing it leaves neither."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    knobs = (
        ("restart-time 111", "restart-time 200"),
        ("select-defer-time 222", "select-defer-time 400"),
        ("preserve-fw-state", "preserve-fw-state"),
    )
    try:
        for global_value, instance_value in knobs:
            step(f"global {global_value}")
            _config(f"bgp graceful-restart {global_value}\n")
            _expect(
                [f"bgp graceful-restart {global_value}"],
                [f" bgp graceful-restart {instance_value}"],
            )
            _config(f"no bgp graceful-restart {global_value.split()[0]}\n")
            _expect([], [f"bgp graceful-restart {global_value}"])
            _expect([], [f" bgp graceful-restart {instance_value}"], scope=(_DEFAULT,))
    finally:
        for global_value, instance_value in knobs:
            _config(f"no bgp graceful-restart {global_value.split()[0]}\n")
        _config_each(
            "router bgp 65001",
            *(f"bgp graceful-restart {instance}" for _, instance in knobs),
        )


def test_global_advertisement_delay_and_suppress_fib_pending():
    "bgp advertisement-delay is global and hides the instance value. suppress-fib-pending prints both."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    try:
        step("Global advertisement-delay replaces the instance form")
        _config("bgp advertisement-delay 66\n")
        _expect(["bgp advertisement-delay 66"], [" advertisement-delay 15"])

        step("Global suppress-fib-pending is printed next to the instance value")
        _config("bgp suppress-fib-pending 55\n")
        _expect(["bgp suppress-fib-pending 55", " bgp suppress-fib-pending 30"])
    finally:
        _config("no bgp advertisement-delay\n")
        _config("no bgp suppress-fib-pending\n")
        _config_each("router bgp 65001", "advertisement-delay 15")


def test_peer_group_member_overrides_are_written():
    "A member's own setting is written even when it equals the group's, and its removal is not inherited."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    member = "192.0.2.3"
    router_level = [
        f" neighbor {member} ebgp-multihop 5",
        f" neighbor {member} timers 5 15",
        f" neighbor {member} passive",
        f" neighbor {member} bfd",
        f" neighbor {member} update-source lo",
        f" neighbor {member} password other",
        f" neighbor {member} advertisement-interval 3",
    ]
    af_level = [
        f"  neighbor {member} next-hop-self",
        f"  neighbor {member} soft-reconfiguration inbound",
        f"  no neighbor {member} activate",
    ]
    try:
        step("The member repeats group values, so they count as overrides")
        _config("router bgp 65001\n" + "\n".join(router_level))
        _expect(router_level, scope=(_DEFAULT,))

        step("Address-family overrides, including a deactivation")
        _config_af(_IPV4, *(line.strip() for line in af_level))
        _expect(af_level, scope=(_DEFAULT, _IPV4))
        _expect([], [f"  neighbor {member} activate"], scope=(_DEFAULT, _IPV4))
    finally:
        _config_each(
            "router bgp 65001",
            *(
                "no " + line.strip().replace(" 5 15", "").replace(" 5", "")
                for line in router_level
                if "other" not in line and "update-source" not in line
            ),
            f"no neighbor {member} password",
            f"no neighbor {member} update-source",
        )
        _config_each(
            "router bgp 65001\n address-family ipv4 unicast",
            f"no neighbor {member} next-hop-self",
            f"no neighbor {member} soft-reconfiguration inbound",
            f"neighbor {member} activate",
        )
    _expect(
        [f" neighbor {member} peer-group PEER"],
        [line for line in router_level + af_level],
        scope=None,
    )


def test_peer_group_member_remote_as_override():
    "A member with its own remote-as is written after its peer-group line, and removing remote-as deletes the neighbor."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    member = " neighbor 192.0.2.3 peer-group PEER"
    remote = " neighbor 192.0.2.3 remote-as 65100"
    try:
        _config("router bgp 65001\n neighbor 192.0.2.3 remote-as 65100")
        _expect([member, remote], scope=(_DEFAULT,))
        running = _router().vtysh_cmd("show running-config").splitlines()
        assert running.index(member) < running.index(
            remote
        ), "remote-as is written after peer-group, so the member exists on replay"

        _config("router bgp 65001\n no neighbor 192.0.2.3 remote-as 65100")
        _expect([], [member, remote], scope=(_DEFAULT,))
    finally:
        _config(
            """
            router bgp 65001
             neighbor 192.0.2.3 peer-group PEER
             neighbor 192.0.2.3 description member
             no neighbor 192.0.2.3 shutdown
            """
        )


def test_new_peer_router_level_forms():
    "Peer settings with spaces, special characters or optional words are written back verbatim."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    peer = "203.0.113.9"
    lines = [
        f" neighbor {peer} remote-as auto",
        f" neighbor {peer} ebgp-multihop",
        f" neighbor {peer} description multi word description here",
        f" neighbor {peer} shutdown message planned work window",
        f" neighbor {peer} password p@ss!#w0rd",
        f" neighbor {peer} timers connect 11",
        f" neighbor {peer} bfd",
        f" neighbor {peer} bfd profile BFDPROF",
        f" neighbor {peer} bfd strict hold-time 20",
        f" neighbor {peer} local-as 65500 no-prepend replace-as dual-as",
    ]
    try:
        _config_each("router bgp 65001", f"neighbor {peer} remote-as 65009")
        _config("router bgp 65001\n" + "\n".join(line.strip() for line in lines[1:]))
        _config(f"router bgp 65001\n neighbor {peer} remote-as auto")
        _expect(lines, scope=(_DEFAULT,))

        step("ttl-security replaces ebgp-multihop")
        _config(f"router bgp 65001\n no neighbor {peer} ebgp-multihop")
        _config(f"router bgp 65001\n neighbor {peer} ttl-security hops 3")
        _expect(
            [f" neighbor {peer} ttl-security hops 3"],
            [f" neighbor {peer} ebgp-multihop"],
            scope=(_DEFAULT,),
        )
    finally:
        _config(f"router bgp 65001\n no neighbor {peer}")
    _expect([], lines, scope=(_DEFAULT,))


def test_neighbor_address_family_option_forms():
    "Optional words on allowas-in, attribute-unchanged, maximum-prefix and friends are all written."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    peer = "203.0.113.9"
    scope = (_DEFAULT, _IPV4)
    try:
        _config_each(
            "router bgp 65001",
            f"neighbor {peer} remote-as 65009",
            f"neighbor {peer} activate",
        )

        step("allowas-in")
        _forms(
            [
                (f"neighbor {peer} allowas-in", f"  neighbor {peer} allowas-in"),
                (f"neighbor {peer} allowas-in 2", f"  neighbor {peer} allowas-in 2"),
                (
                    f"neighbor {peer} allowas-in origin",
                    f"  neighbor {peer} allowas-in origin",
                ),
                (
                    f"neighbor {peer} allowas-in route-map RMAP origin",
                    f"  neighbor {peer} allowas-in route-map RMAP origin",
                ),
            ],
            scope=scope,
            af=_IPV4,
        )

        step(
            "attribute-unchanged replaces its words. They are written in a fixed order"
        )
        _forms(
            [
                (
                    f"neighbor {peer} attribute-unchanged as-path",
                    f"  neighbor {peer} attribute-unchanged as-path",
                ),
                (
                    f"neighbor {peer} attribute-unchanged med",
                    f"  neighbor {peer} attribute-unchanged med",
                ),
                (
                    f"neighbor {peer} attribute-unchanged next-hop",
                    f"  neighbor {peer} attribute-unchanged next-hop",
                ),
                (
                    f"neighbor {peer} attribute-unchanged med as-path",
                    f"  neighbor {peer} attribute-unchanged as-path med",
                ),
                (
                    f"neighbor {peer} attribute-unchanged",
                    f"  neighbor {peer} attribute-unchanged as-path next-hop med",
                ),
            ],
            scope=scope,
            af=_IPV4,
        )
        _config_af(_IPV4, f"no neighbor {peer} attribute-unchanged")
        _expect(
            [],
            [f"  neighbor {peer} attribute-unchanged as-path next-hop med"],
            scope=scope,
        )

        step("maximum-prefix")
        _forms(
            [
                (
                    f"neighbor {peer} maximum-prefix 500",
                    f"  neighbor {peer} maximum-prefix 500",
                ),
                (
                    f"neighbor {peer} maximum-prefix 500 warning-only",
                    f"  neighbor {peer} maximum-prefix 500 warning-only",
                ),
                (
                    f"neighbor {peer} maximum-prefix 500 90 restart 10",
                    f"  neighbor {peer} maximum-prefix 500 90 restart 10",
                ),
                (
                    f"neighbor {peer} maximum-prefix 500 90",
                    f"  neighbor {peer} maximum-prefix 500 90",
                ),
            ],
            scope=scope,
            af=_IPV4,
        )

        step("default-originate and next-hop-self all")
        _config_af(
            _IPV4,
            f"neighbor {peer} default-originate",
            f"neighbor {peer} next-hop-self all",
        )
        _expect(
            [
                f"  neighbor {peer} default-originate",
                f"  neighbor {peer} next-hop-self force",
            ],
            [f"  neighbor {peer} next-hop-self all"],
            scope=scope,
        )
    finally:
        _config(f"router bgp 65001\n no neighbor {peer}")
    _expect([], [f"  neighbor {peer} activate"], scope=scope)


def _run_each(header, commands):
    "Apply commands one at a time under header, so one rejected line cannot hide the rest."
    _config_each(header, *commands)


def test_route_map_match_and_set_round_trip():
    "bgpd's route-map match and set clauses are written back as configured."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    entries = {
        "route-map RMT permit 10": [
            "match as-path ASP",
            "match community CL1 exact-match",
            "match evpn default-route",
            "match evpn route-type macip",
            "match evpn vni 100",
            "match extcommunity ECL",
            "match interface r1-eth0",
            "match ip address prefix-list PLIST",
            "match ip next-hop prefix-list PLIST",
            "match ip route-source prefix-list PLIST",
            "match ipv6 address prefix-list PLIST6",
            "match large-community LCL",
            "match local-preference 200",
            "match mac address ACL",
            "match metric 100",
            "match origin igp",
            "match probability 50",
            "match rpki valid",
            "match source-protocol bgp",
            "match tag 5",
            "set aggregator as 65001 10.0.0.1",
            "set aigp-metric 10",
            "set as-path exclude 65002",
            "set as-path prepend 65001 65001",
            "set atomic-aggregate",
            "set comm-list CL1 delete",
            "set community 65001:10 no-export additive",
            "set distance 10",
            "set evpn gateway-ip ipv4 10.0.0.3",
            "set extcommunity bandwidth 100",
            "set extcommunity rt 65001:100",
            "set extcommunity soo 65001:5",
            "set ip next-hop 10.0.0.1",
            "set ipv6 next-hop global 2001:db8::1",
            "set ipv6 next-hop prefer-global",
            "set l3vpn next-hop encapsulation gre",
            "set label-index 10",
            "set large-comm-list LCL delete",
            "set large-community 65001:1:2 additive",
            "set local-preference 150",
            "set metric 50",
            "set origin egp",
            "set originator-id 10.0.0.9",
            "set sr-te color 7",
            "set table 5",
            "set tag 7",
            "set weight 9",
        ],
        "route-map RMT permit 20": ["match peer 192.0.2.2", "set metric +10"],
        "route-map RMT permit 30": [
            "match peer local",
            "set metric -5",
            "set local-preference +5",
            "set as-path prepend last-as 2",
            "set as-path replace any",
            "set community none",
            "set extcommunity none",
            "set ip next-hop peer-address",
        ],
        "route-map RMT permit 40": [
            "set ip next-hop unchanged",
            "set ipv6 next-hop peer-address",
        ],
        "route-map RMT deny 50": ["match peer r1-eth0"],
    }
    # Three entries are rewritten by the writer: the order inside an entry is
    # alphabetical, and "set comm-list" is printed as "set comm-list delete NAME".
    renamed = {
        "set comm-list CL1 delete": "set comm-list delete CL1",
        "set large-comm-list LCL delete": "set large-comm-list delete LCL",
    }
    try:
        step("Create the entries and apply every clause on its own")
        for header, commands in entries.items():
            _config(header)
            _run_each(header, commands)

        expected = []
        for header, commands in entries.items():
            expected.append(header)
            expected.extend(" " + renamed.get(cmd, cmd) for cmd in commands)
        _expect(expected, scope=())

        step("Clauses within an entry are written alphabetically")
        running = _router().vtysh_cmd("show running-config").splitlines()
        start = running.index("route-map RMT permit 10") + 1
        body = []
        for line in running[start:]:
            if not line.startswith(" "):
                break
            body.append(line)
        assert body == sorted(body), "\n".join(body)
    finally:
        for header in entries:
            action, seq = header.split()[2:]
            _config(f"no route-map RMT {action} {seq}")
    _expect([], ["route-map RMT permit 10"], scope=())


def test_community_list_variants():
    "Community, large-community, extcommunity and as-path lists are numbered, sorted and keep well-known names."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    commands = [
        "bgp community-list standard CL3 permit local-AS",
        "bgp community-list standard CL3 permit blackhole",
        "bgp community-list standard CL3 permit no-advertise no-peer",
        "bgp community-list standard CL2 seq 20 permit 1:1",
        "bgp community-list standard CL2 seq 10 permit 2:2",
        "bgp community-list expanded CLX permit _65001:.*_",
        "bgp community-list 5 permit 100:1",
        "bgp large-community-list standard LCL permit 65001:1:2",
        "bgp large-community-list expanded LCLX deny 65001:.*",
        "bgp extcommunity-list standard ECL permit rt 65001:100 soo 65001:200",
        "bgp extcommunity-list expanded ECLX permit _65001_",
        "bgp as-path access-list ASP permit ^65001_",
        "bgp as-path access-list ASP deny _65002$",
    ]
    expected = [
        "bgp community-list standard CL3 seq 5 permit local-AS",
        "bgp community-list standard CL3 seq 10 permit blackhole",
        "bgp community-list standard CL3 seq 15 permit no-advertise no-peer",
        "bgp community-list standard CL2 seq 10 permit 2:2",
        "bgp community-list standard CL2 seq 20 permit 1:1",
        "bgp community-list expanded CLX seq 5 permit _65001:.*_",
        "bgp community-list 5 seq 5 permit 100:1",
        "bgp large-community-list standard LCL seq 5 permit 65001:1:2",
        "bgp large-community-list expanded LCLX seq 5 deny 65001:.*",
        "bgp extcommunity-list standard ECL seq 5 permit rt 65001:100 soo 65001:200",
        "bgp extcommunity-list expanded ECLX seq 5 permit _65001_",
        "bgp as-path access-list ASP seq 5 permit ^65001_",
        "bgp as-path access-list ASP seq 10 deny _65002$",
    ]
    try:
        _run_each("", commands)
        _expect(expected, scope=())

        step("Lists are written in sequence order, not creation order")
        running = _router().vtysh_cmd("show running-config").splitlines()
        assert running.index(expected[3]) < running.index(expected[4])
    finally:
        _run_each(
            "",
            [
                "no bgp community-list standard CL2",
                "no bgp community-list expanded CLX",
                "no bgp community-list 5",
                "no bgp large-community-list standard LCL",
                "no bgp large-community-list expanded LCLX",
                "no bgp extcommunity-list standard ECL",
                "no bgp extcommunity-list expanded ECLX",
                "no bgp as-path access-list ASP",
                "no bgp community-list standard CL3",
            ],
        )
    _expect([], expected, scope=())


def test_vpn_policy_value_forms():
    "RD, RT and label values keep their order and notation, and the import/export split follows the values."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    scope = (_VRF1, _IPV4)
    try:
        step("RD in IPv4-address and four-byte AS notation")
        for rd in ("4200000001:1", "192.0.2.9:7"):
            _config_af(_IPV4, f"rd vpn export {rd}", vrf="vrf1")
            _expect([f"  rd vpn export {rd}"], scope=scope)

        step("RT lists keep the order they were entered in")
        for rts in (
            "65001:5 4200000001:6 192.0.2.9:7",
            "192.0.2.9:7 65001:5 4200000001:6",
        ):
            _config_af(_IPV4, f"rt vpn both {rts}", vrf="vrf1")
            _expect(
                [f"  rt vpn both {rts}"], ["  rt vpn import 65001:100"], scope=scope
            )

        step("Different import and export lists are written as two lines")
        _config_af(_IPV4, "rt vpn import 65001:9 65001:3 65001:7", vrf="vrf1")
        _expect(
            [
                "  rt vpn import 65001:9 65001:3 65001:7",
                "  rt vpn export 192.0.2.9:7 65001:5 4200000001:6",
            ],
            ["  rt vpn both 192.0.2.9:7 65001:5 4200000001:6"],
            scope=scope,
        )
        _config_af(_IPV4, "route-target vpn both 7:7", vrf="vrf1")
        _expect(
            ["  rt vpn both 7:7"],
            ["  rt vpn import 65001:9 65001:3 65001:7"],
            scope=scope,
        )

        step("rt redirect import takes several values")
        _config_af(_IPV4, "rt redirect import 65001:101 4200000001:5", vrf="vrf1")
        _expect(["  rt redirect import 65001:101 4200000001:5"], scope=scope)

        step("Only per-nexthop allocation is written. per-vrf is the default")
        _config_af(_IPV4, "label vpn export allocation-mode per-vrf", vrf="vrf1")
        _expect([], ["  label vpn export allocation-mode per-nexthop"], scope=scope)
        _config_af(_IPV4, "label vpn export allocation-mode per-nexthop", vrf="vrf1")
        _expect(["  label vpn export allocation-mode per-nexthop"], scope=scope)

        step("An IPv6 nexthop is accepted under IPv4")
        _config_af(_IPV4, "nexthop vpn export 2001:db8::9", vrf="vrf1")
        _expect(
            ["  nexthop vpn export 2001:db8::9"],
            ["  nexthop vpn export 192.0.2.1"],
            scope=scope,
        )
    finally:
        _config_each(
            "router bgp 65001 vrf vrf1\n address-family ipv4 unicast",
            "rd vpn export 10.0.0.2:1",
            "nexthop vpn export 192.0.2.1",
            "rt vpn both 65001:100",
            "rt redirect import 65001:101",
            "label vpn export allocation-mode per-nexthop",
        )


def test_bgp_default_address_family_toggles_with_existing_peers():
    "Changing a bgp default AF does not touch existing peers, but changes what is written for them."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    multicast = (_DEFAULT, " address-family ipv4 multicast")
    labeled = (_DEFAULT, " address-family ipv4 labeled-unicast")
    try:
        step("Without the multicast default, every active peer is activated explicitly")
        _config("router bgp 65001\n no bgp default ipv4-multicast")
        _expect([], [" bgp default ipv4-multicast"], scope=(_DEFAULT,))
        _expect(
            ["  neighbor 192.0.2.2 activate", "  neighbor 198.51.100.2 activate"],
            scope=multicast,
        )
        _config("router bgp 65001\n bgp default ipv4-multicast")
        _expect_sections(
            ((_DEFAULT,), [" bgp default ipv4-multicast"], []),
            (None, [], [" address-family ipv4 multicast"]),
        )

        step(
            "With a labeled-unicast default, peers that are not in it are written as deactivated"
        )
        _config("router bgp 65001\n bgp default ipv4-labeled-unicast")
        _expect([" bgp default ipv4-labeled-unicast"], scope=(_DEFAULT,))
        _expect(
            ["  no neighbor 192.0.2.2 activate", "  no neighbor PEER activate"],
            scope=labeled,
        )
        _config("router bgp 65001\n no bgp default ipv4-labeled-unicast")
        _expect([], [" bgp default ipv4-labeled-unicast"], scope=(_DEFAULT,))
        _expect([], ["  no neighbor 192.0.2.2 activate"], scope=labeled)

        step("Turning the IPv4 unicast default on makes the activate lines implicit")
        _config("router bgp 65001\n bgp default ipv4-unicast")
        _expect([], [" no bgp default ipv4-unicast"], scope=(_DEFAULT,))
        _expect([], ["  neighbor 192.0.2.2 activate"], scope=(_DEFAULT, _IPV4))
    finally:
        _config_each(
            "router bgp 65001",
            "bgp default ipv4-multicast",
            "no bgp default ipv4-labeled-unicast",
            "no bgp default ipv4-unicast",
        )


def test_debug_lists_hold_several_entries():
    "Debug commands that take a peer or prefix are written once per entry, and a peer entry replaces the bare form."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    try:
        step("A second prefix and peer are written as separate lines")
        for command in (
            "debug bgp keepalives 192.0.2.3",
            "debug bgp keepalives 2001:db8:1::2",
            "debug bgp bestpath 2001:db8:5::/48",
            "debug bgp zebra prefix 2001:db8::/32",
            "debug bgp updates prefix 10.1.0.0/16",
        ):
            _config(command + "\n")
        _expect(
            [
                "debug bgp keepalives 192.0.2.2",
                "debug bgp keepalives 192.0.2.3",
                "debug bgp keepalives 2001:db8:1::2",
                "debug bgp bestpath 10.1.0.0/24",
                "debug bgp bestpath 2001:db8:5::/48",
                "debug bgp zebra prefix 10.1.0.0/24",
                "debug bgp zebra prefix 2001:db8::/32",
                "debug bgp updates prefix 10.1.0.0/24",
                "debug bgp updates prefix 10.1.0.0/16",
            ],
            scope=(),
        )

        step("Removing one entry keeps the others")
        _config("no debug bgp keepalives 192.0.2.3\n")
        _expect(
            ["debug bgp keepalives 192.0.2.2", "debug bgp keepalives 2001:db8:1::2"],
            ["debug bgp keepalives 192.0.2.3"],
            scope=(),
        )

        step("A peer entry replaces the bare neighbor-events line")
        _config("debug bgp neighbor-events r1-eth0\n")
        _expect(
            ["debug bgp neighbor-events r1-eth0"],
            ["debug bgp neighbor-events"],
            scope=(),
        )

        step("A prefix-list is part of the updates out line")
        _config("debug bgp updates out 198.51.100.2 prefix-list PLIST\n")
        _expect(
            [
                "debug bgp updates out 192.0.2.2",
                "debug bgp updates out 198.51.100.2 prefix-list PLIST",
            ],
            scope=(),
        )
    finally:
        _config_each(
            "",
            "no debug bgp keepalives 2001:db8:1::2",
            "no debug bgp keepalives 192.0.2.3",
            "no debug bgp bestpath 2001:db8:5::/48",
            "no debug bgp zebra prefix 2001:db8::/32",
            "no debug bgp updates prefix 10.1.0.0/16",
            "no debug bgp neighbor-events r1-eth0",
            "no debug bgp updates out 198.51.100.2",
            "debug bgp neighbor-events",
        )


def test_evpn_vni_blocks_and_vrf_route_targets():
    "VNI blocks are written with their own route-targets, and VRF EVPN route-targets split into import and export."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    evpn = (_DEFAULT, _EVPN)
    vni100 = [
        "  vni 100",
        "   rd 65001:100",
        "   route-target import 65001:100",
        "   route-target import 65001:102",
        "   route-target export 65001:101",
        "   route-target export 65001:102",
        "   advertise-default-gw",
        "   advertise-svi-ip",
        "   advertise-subnet",
        "  exit-vni",
    ]
    vni101 = ["  vni 101", "   flooding head-end-replication", "  exit-vni"]
    vrf = (_VRF2, _EVPN)
    try:
        step("VNI blocks")
        _config_af(
            _EVPN,
            "vni 100",
            " rd 65001:100",
            " route-target import 65001:100",
            " route-target export 65001:101",
            " route-target both 65001:102",
            " advertise-default-gw",
            " advertise-svi-ip",
            " advertise-subnet",
            " exit-vni",
            "vni 101",
            " flooding head-end-replication",
            " exit-vni",
        )
        _expect(vni100 + vni101, scope=evpn)

        step(
            "Default-on knobs can be switched on, and extra ES route-targets are added"
        )
        _config_af(
            _EVPN,
            "no disable-ead-evi-rx",
            "no flooding disable",
            "ead-es-route-target export 65001:98",
        )
        _expect(
            [
                "  ead-es-route-target export 65001:98",
                "  ead-es-route-target export 65001:99",
            ],
            ["  disable-ead-evi-rx", "  flooding disable"],
            scope=evpn,
        )
        _expect(["  disable-ead-evi-tx"], scope=evpn)

        step("VRF-level rd and route-targets, and bare advertise lines")
        _config_af(
            _EVPN,
            "rd 65001:9",
            "route-target import 65001:9",
            "route-target export 65001:8",
            "route-target both 65001:7",
            "advertise ipv4 unicast",
            "advertise ipv6 unicast",
            "default-originate ipv4",
            vrf="vrf2",
        )
        _expect(
            [
                "  rd 65001:9",
                "  route-target import 65001:7",
                "  route-target import 65001:9",
                "  route-target export 65001:7",
                "  route-target export 65001:8",
                "  advertise ipv4 unicast",
                "  advertise ipv6 unicast",
                "  default-originate ipv4",
            ],
            ["  route-target both 65001:7"],
            scope=vrf,
        )
    finally:
        _config_af(_EVPN, "no vni 100", "no vni 101")
        _config_each(
            "router bgp 65001\n address-family l2vpn evpn",
            "no ead-es-route-target export 65001:98",
            "disable-ead-evi-rx",
            "flooding disable",
        )
        _config_each(
            "router bgp 65001 vrf vrf2\n address-family l2vpn evpn",
            "no rd 65001:9",
            "no route-target import 65001:9",
            "no route-target import 65001:7",
            "no route-target export 65001:8",
            "no route-target export 65001:7",
            "no advertise ipv4 unicast",
            "no advertise ipv6 unicast",
            "no default-originate ipv4",
        )
    _expect([], vni100 + vni101, scope=evpn)


def test_state_is_restored_and_replays_again():
    "After the edge-case tests the config is back to the snapshot, and it still replays."
    router = _router()
    if router is None:
        pytest.skip(get_topogen().errors)
    if "config" not in _BASELINE:
        pytest.skip("the replay test did not record a snapshot")

    step("Every test cleaned up after itself")
    _run_expect(partial(_check_replayed_config, router, _BASELINE["config"]))

    step("The cleaned-up config replays as well")
    _replay_saved_config(router, _BASELINE["config"], passes=1)


# END ADDED EDGE CASE TESTS


def test_remove_default_on_commands():
    "Putting a default-on knob back removes its `no` line and does not write the positive form."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    step("Restore defaults that were configured off")
    _config(
        """
        router bgp 65001 vrf vrf1
         bgp ebgp-requires-policy
        router bgp 65001 vrf vrf2
         bgp ebgp-requires-policy
        router bgp 65001
         bgp ebgp-requires-policy
         bgp enforce-first-as
         bgp reject-as-sets
         bgp suppress-duplicates
         bgp hard-administrative-reset
         bgp network import-check
         bgp client-to-client reflection
         bgp graceful-restart notification
         bgp fast-external-failover
         bgp ipv6-auto-ra
        """
    )
    _expect(
        [],
        [
            " no bgp ebgp-requires-policy",
            " no bgp enforce-first-as",
            " no bgp reject-as-sets",
            " no bgp suppress-duplicates",
            " no bgp hard-administrative-reset",
            " no bgp network import-check",
            " no bgp client-to-client reflection",
            " no bgp graceful-restart notification",
            " no bgp fast-external-failover",
            " no bgp ipv6-auto-ra",
            " bgp ebgp-requires-policy",
            " bgp enforce-first-as",
            " bgp reject-as-sets",
            " bgp suppress-duplicates",
            " bgp hard-administrative-reset",
            " bgp network import-check",
            " bgp client-to-client reflection",
            " bgp graceful-restart notification",
            " bgp fast-external-failover",
            " bgp ipv6-auto-ra",
        ],
    )


def test_delete_bgp_instances_and_global_commands():
    "Deleting the instances and the global commands leaves show running-config without them."
    if _router() is None:
        pytest.skip(get_topogen().errors)

    step("The default instance stays while a VRF still imports or exports VPN routes")
    _config(
        """
        no router bgp 65001
        """
    )
    _expect(
        ["router bgp 65001 as-notation dot", "router bgp 65001 vrf vrf1"],
        [],
    )

    step("Delete every BGP instance")
    _config(
        """
        no router bgp 65001 vrf vrf1
        no router bgp 65001 vrf vrf2
        no router bgp 65001 view VIEW1
        no router bgp 65001
        """
    )
    _expect(
        ["hostname r1"],
        [
            "router bgp 65001 as-notation dot",
            "router bgp 65001 vrf vrf1",
            "router bgp 65001 vrf vrf2",
            "router bgp 65001 view VIEW1",
            " bgp router-id 10.0.0.1",
            " neighbor 192.0.2.2 remote-as 65004",
        ],
    )

    step("Remove the remaining global BGP commands")
    _config(
        """
        no bgp route-map delay-timer
        no bgp session-dscp
        no bgp input-queue-limit
        no bgp output-queue-limit
        no bgp no-rib
        no bgp send-extra-data zebra
        bgp snmp traps rfc4273
        no bgp snmp traps bgp4-mibv2
        bgp snmp traps rfc4382
        no debug bgp as4
        no debug bgp as4 segment
        no debug bgp bestpath
        no debug bgp keepalives
        no debug bgp neighbor-events
        no debug bgp nht
        no debug bgp update-groups
        no debug bgp updates
        no debug bgp updates detail
        no debug bgp zebra
        no debug bgp vpn leak-from-vrf
        no debug bgp vpn leak-to-vrf
        no debug bgp vpn rmap-event
        no debug bgp vpn label
        no debug bgp flowspec
        no debug bgp labelpool
        no debug bgp pbr
        no debug bgp pbr error
        no debug bgp graceful-restart
        no debug bgp evpn mh es
        no debug bgp evpn mh route
        no debug bgp bfd
        no debug bgp conditional-advertisement
        no debug bgp unreachability
        no debug bgp link-state
        no debug bgp aggregate
        no debug bgp upa
        no debug rpki
        no dump bgp all-et
        no dump bgp updates-et
        no dump bgp routes-mrt
        no rpki
        no bgp as-path access-list ASPATH
        no bgp community-list 10
        no bgp community-list 100
        no bgp community-list standard COMM
        no bgp community-list expanded ECOMM
        no bgp large-community-list standard LCOMM
        no bgp large-community-list expanded ELCOMM
        no bgp extcommunity-list 10
        no bgp extcommunity-list standard RTCOMM
        no bgp extcommunity-list expanded ERTCOMM
        no bgp community alias 65001:1 MYCOMM
        interface r1-eth0
         no mpls bgp forwarding
         no mpls bgp l3vpn-multi-domain-switching
        """
    )
    _expect(
        ["hostname r1"],
        [
            "bgp route-map delay-timer 10",
            "bgp session-dscp 40",
            "bgp input-queue-limit 1000",
            "bgp output-queue-limit 2000",
            "bgp no-rib",
            "bgp send-extra-data zebra",
            "no bgp snmp traps rfc4273",
            "bgp snmp traps bgp4-mibv2",
            "no bgp snmp traps rfc4382",
            "debug bgp as4",
            "debug bgp as4 segment",
            "debug bgp bestpath 10.1.0.0/24",
            "debug bgp keepalives 192.0.2.2",
            "debug bgp neighbor-events",
            "debug bgp neighbor-events detail",
            "debug bgp nht",
            "debug bgp update-groups",
            "debug bgp updates prefix 10.1.0.0/24",
            "debug bgp updates in 192.0.2.2",
            "debug bgp updates out 192.0.2.2",
            "debug bgp updates detail",
            "debug bgp zebra prefix 10.1.0.0/24",
            "debug bgp vpn leak-from-vrf",
            "debug bgp vpn leak-to-vrf",
            "debug bgp vpn rmap-event",
            "debug bgp vpn label",
            "debug bgp flowspec",
            "debug bgp labelpool",
            "debug bgp pbr",
            "debug bgp pbr error",
            "debug bgp graceful-restart",
            "debug bgp evpn mh es",
            "debug bgp evpn mh route",
            "debug bgp bfd",
            "debug bgp conditional-advertisement",
            "debug bgp unreachability",
            "debug bgp link-state",
            "debug bgp aggregate prefix 10.10.0.0/16",
            "debug bgp upa",
            "debug rpki",
            "dump bgp all-et /tmp/bgp-dump-all 30",
            "dump bgp updates-et /tmp/bgp-dump-updates 30",
            "dump bgp routes-mrt /tmp/bgp-dump-routes 30",
            "rpki",
            " rpki polling_period 300",
            " rpki retry_interval 120",
            " rpki expire_interval 900",
            " rpki cache tcp 192.0.2.50 3323 source 192.0.2.1 preference 1",
            "bgp as-path access-list ASPATH seq 5 permit ^$",
            "bgp community-list 10 seq 5 permit 65001:2",
            "bgp community-list 100 seq 5 permit 65001:.*",
            "bgp community-list standard COMM seq 5 permit 65001:1",
            "bgp community-list expanded ECOMM seq 5 permit 65001:.*",
            "bgp large-community-list standard LCOMM seq 5 permit 65001:1:1",
            "bgp large-community-list expanded ELCOMM seq 5 permit 65001:1:.*",
            "bgp extcommunity-list 10 seq 5 permit rt 65001:3",
            "bgp extcommunity-list standard RTCOMM seq 5 permit rt 65001:1",
            "bgp extcommunity-list expanded ERTCOMM seq 5 permit rt 65001:.*",
            "bgp community alias 65001:1 MYCOMM",
            " mpls bgp forwarding",
            " mpls bgp l3vpn-multi-domain-switching",
            "router bgp 65001 as-notation dot",
        ],
    )
