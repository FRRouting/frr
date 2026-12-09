#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bgp_vpn_network_route_map.py
#
# Copyright (c) 2026 by Nvidia Inc.
#

"""
test_bgp_vpn_network_route_map.py: a VPNv4 / VPNv6 network statement with a
route-map ("network P rd RD label L route-map RM") follows its route-map.

bgpd keeps a pointer to the route-map in every network statement.  When a
route-map is created, changed or deleted, the pointers are set again and the
routes are updated once the route-map delay timer (5 s) has run.  This was
done for the network statements of the unicast address families only.  A VPN
network statement kept the pointer it got when it was entered:

- a change of the route-map did not reach the route,
- a route-map created after the statement was never used,
- after "no route-map RM" the pointer went to freed memory, and whatever
  went through the network statements next used it: "bgp graceful-shutdown"
  on and off, "bgp network import-check", the statement entered again, "no
  router bgp".

r1 is alone.  Every test has a unicast network statement with the same
route-map as the VPN ones.  It is the reference: once the delay timer has
run, the VPN routes must be in the state of the unicast route.

"no router bgp" keeps the default instance, hidden, while its VPN table has
routes.  bgpd freed the per-RD tables of the network statements there and
left the RD nodes pointing at them: the next walk of all instances, or the
same RD used again, read a freed table.  The last two tests go there.

On a bgpd without the fix each route-map test fails at its first check of
the VPN routes after the delay timer (with delay-timer 0: after the first
walk), before anything uses freed memory.
"""

import os
import sys
import json
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

pytestmark = [pytest.mark.bgpd]

ROUTER_BGP = "router bgp 65000\n"

# Everything that makes bgpd go through its network statements again.
WALKS = [
    (
        "bgp graceful-shutdown",
        "configure terminal\n" + ROUTER_BGP + "bgp graceful-shutdown\n",
    ),
    (
        "no bgp graceful-shutdown",
        "configure terminal\n" + ROUTER_BGP + "no bgp graceful-shutdown\n",
    ),
    (
        "bgp graceful-shutdown, all instances",
        "configure terminal\nbgp graceful-shutdown\n",
    ),
    (
        "no bgp graceful-shutdown, all instances",
        "configure terminal\nno bgp graceful-shutdown\n",
    ),
    (
        "bgp network import-check",
        "configure terminal\n" + ROUTER_BGP + "bgp network import-check\n",
    ),
    (
        "no bgp network import-check",
        "configure terminal\n" + ROUTER_BGP + "no bgp network import-check\n",
    ),
]


# The walks that go through every instance, also one that "no router bgp" keeps.
WALKS_ALL_INSTANCES = [walk for walk in WALKS if ROUTER_BGP not in walk[1]]


class Network:
    "A network statement and the route it makes."

    def __init__(self, afi, prefix, rd=None, label=None):
        self.afi = afi
        self.prefix = prefix
        self.rd = rd
        self.label = label

    def __str__(self):
        if self.rd:
            return "{} rd {}".format(self.prefix, self.rd)
        return "{} (unicast)".format(self.prefix)

    def line(self, rmap):
        if self.rd:
            return "network {} rd {} label {} route-map {}".format(
                self.prefix, self.rd, self.label, rmap
            )
        return "network {} route-map {}".format(self.prefix, rmap)

    def config(self, rmap):
        return (
            ROUTER_BGP
            + "address-family {} {}\n{}\nexit-address-family\nexit\n".format(
                self.afi, "vpn" if self.rd else "unicast", self.line(rmap)
            )
        )

    def communities(self, router):
        """
        The communities of the route; None when there is no route (bgpd
        answers "{}" then); a text when the answer is not JSON.
        """
        if self.rd:
            cmd = "show bgp {} vpn rd {} {} json".format(self.afi, self.rd, self.prefix)
        else:
            cmd = "show bgp {} unicast {} json".format(self.afi, self.prefix)
        answer = router.vtysh_cmd(cmd)
        try:
            output = json.loads(answer)
        except ValueError:
            return "no JSON from '{}': {!r}".format(cmd, answer[:80])
        if self.rd:
            output = output.get(self.rd, {})
        paths = output.get("paths", [])
        if not paths:
            return None
        return paths[0].get("community", {}).get("list", [])


def networks(prefix4, prefix6, rd, label):
    "A unicast network statement (the reference) and a VPNv4 and a VPNv6 one."
    control = Network("ipv4", prefix4)
    vpn = [Network("ipv4", prefix4, rd, label), Network("ipv6", prefix6, rd, label + 1)]
    return control, vpn


def setup_module(mod):
    tgen = Topogen({"s1": ("r1",)}, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module():
    tgen = get_topogen()
    tgen.stop_topology()


def bgpd_pid(router):
    "The pid of this router's bgpd, from its own pid file; empty when it is gone."
    pid = router.cmd("cat /var/run/frr/bgpd.pid").strip()
    if not pid.isdigit():
        return ""
    if router.cmd("cat /proc/{}/comm".format(pid)).strip() != "bgpd":
        return ""
    return pid


def configure(router, lines):
    router.vtysh_cmd("configure terminal\n" + lines)


def route_map(name, seq, community):
    return "route-map {} permit {}\nset community {}\nexit\n".format(
        name, seq, community
    )


def network_config(nets, rmap):
    return "".join(net.config(rmap) for net in nets)


def expect_routes(router, nets, community, when):
    """
    Wait until the route of every network statement is as wanted: no route
    when community is None, else a route with that community and no other.
    The community that graceful-shutdown adds is not looked at.  A route
    counts whether it is valid or not: with "bgp network import-check" the
    unicast route of a prefix that has no other route stays in the table,
    invalid, with its community.  An answer that is not JSON is never "no
    route".
    """
    want = None if community is None else [community]

    def _routes():
        for net in nets:
            got = net.communities(router)
            if isinstance(got, str):
                return "{}: {}".format(net, got)
            if got is not None:
                got = [c for c in got if c != "gracefulShutdown"]
            if got != want:
                return "{}: {} instead of {}".format(
                    net,
                    "no route" if got is None else "a route with {}".format(got),
                    "no route" if want is None else "a route with {}".format(want),
                )
        return None

    _, result = topotest.run_and_expect(_routes, None, count=30, wait=1)
    assert result is None, "{}: {}".format(when, result)


def walk_network_statements(router, nets, community, walks=None):
    "bgpd goes through its network statements: it stays up, the routes stay."
    pid = bgpd_pid(router)
    assert pid, "bgpd is not running"

    for name, command in walks or WALKS:
        step(name)
        router.vtysh_cmd(command)
        assert bgpd_pid(router) == pid, "bgpd is gone after '{}'".format(name)
        expect_routes(router, nets, community, "after '{}'".format(name))


def unused_route_maps(router):
    "The route-maps that bgpd counts as used by nothing."
    output = router.vtysh_cmd("show route-map-unused json", daemon="bgpd")
    try:
        return set(json.loads(output).get("bgpd", {}))
    except ValueError:
        return set()


def expect_route_map_processed(router, name):
    "Wait until the route-map delay timer has run for this route-map."

    def _processed():
        output = router.vtysh_cmd("show route-map {} json".format(name), daemon="bgpd")
        try:
            rmap = json.loads(output).get("bgpd", {}).get(name)
        except ValueError:
            return "no answer"
        if rmap is None:
            return "no route-map {}".format(name)
        if rmap.get("processedChange"):
            return "the change of route-map {} is still waiting".format(name)
        return None

    _, result = topotest.run_and_expect(_processed, None, count=30, wait=1)
    assert result is None, result


def test_vpn_network_route_map_deleted():
    "The route-map of a VPN network statement is deleted."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    control, vpn = networks("10.10.3.4/32", "2001:db8:3::4/128", "65000:4", 100)
    nets = [control] + vpn

    step("network statements with route-map RM2")
    configure(r1, route_map("RM2", 1, "99:9") + network_config(nets, "RM2"))
    expect_routes(r1, nets, "99:9", "with route-map RM2")
    pid = bgpd_pid(r1)

    step("no route-map RM2: the routes go when the delay timer has run")
    configure(r1, "no route-map RM2\n")
    expect_routes(r1, [control], None, "after 'no route-map RM2'")
    expect_routes(r1, vpn, None, "after 'no route-map RM2' and the delay timer")

    running = r1.vtysh_cmd("show running-config")
    for net in nets:
        assert net.line("RM2") in running, "'{}' left the configuration".format(
            net.line("RM2")
        )

    step("bgpd goes through the network statements, the route-map is gone")
    walk_network_statements(r1, nets, None)

    step("the network statements are entered again, the route-map is gone")
    configure(r1, network_config(nets, "RM2"))
    assert (
        bgpd_pid(r1) == pid
    ), "bgpd is gone after the network statements were entered again"
    expect_routes(
        r1, nets, None, "network statements entered again without route-map RM2"
    )

    step("route-map RM2 again, with another community: the routes are back")
    configure(r1, route_map("RM2", 1, "99:10"))
    expect_routes(r1, [control], "99:10", "route-map RM2 created again")
    expect_routes(
        r1, vpn, "99:10", "route-map RM2 created again, after the delay timer"
    )
    assert bgpd_pid(r1) == pid, "bgpd was restarted"


def test_vpn_network_route_map_changed():
    "The route-map of a VPN network statement is changed; its only entry is deleted."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    control, vpn = networks("10.20.0.1/32", "2001:db8:20::1/128", "65000:20", 200)
    nets = [control] + vpn

    step("network statements with route-map RM_CHANGED")
    configure(
        r1, route_map("RM_CHANGED", 10, "65000:21") + network_config(nets, "RM_CHANGED")
    )
    expect_routes(r1, nets, "65000:21", "with route-map RM_CHANGED")

    step("another community in the route-map")
    configure(r1, route_map("RM_CHANGED", 10, "65000:22"))
    expect_routes(r1, [control], "65000:22", "route-map RM_CHANGED changed")
    expect_routes(
        r1, vpn, "65000:22", "route-map RM_CHANGED changed, after the delay timer"
    )

    step("the only entry of the route-map is deleted (what frr-reload sends)")
    configure(r1, "no route-map RM_CHANGED permit 10\n")
    expect_routes(r1, [control], None, "entry of route-map RM_CHANGED deleted")
    expect_routes(
        r1, vpn, None, "entry of route-map RM_CHANGED deleted, after the delay timer"
    )
    walk_network_statements(r1, nets, None)

    step("the entry again")
    configure(r1, route_map("RM_CHANGED", 10, "65000:23"))
    expect_routes(
        r1, [control], "65000:23", "entry of route-map RM_CHANGED added again"
    )
    expect_routes(
        r1,
        vpn,
        "65000:23",
        "entry of route-map RM_CHANGED added again, after the delay timer",
    )
    walk_network_statements(r1, nets, "65000:23")


def test_vpn_network_route_map_deleted_and_created_at_once():
    "The route-map is deleted and created again before the delay timer has run."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    control, vpn = networks("10.30.0.1/32", "2001:db8:30::1/128", "65000:30", 300)
    nets = [control] + vpn

    step("network statements with route-map RM_AT_ONCE")
    configure(
        r1, route_map("RM_AT_ONCE", 10, "65000:31") + network_config(nets, "RM_AT_ONCE")
    )
    expect_routes(r1, nets, "65000:31", "with route-map RM_AT_ONCE")

    step("no route-map RM_AT_ONCE and the route-map again, in one go")
    configure(r1, "no route-map RM_AT_ONCE\n" + route_map("RM_AT_ONCE", 10, "65000:32"))
    expect_routes(r1, [control], "65000:32", "route-map RM_AT_ONCE deleted and created")
    expect_routes(
        r1,
        vpn,
        "65000:32",
        "route-map RM_AT_ONCE deleted and created, after the delay timer",
    )
    walk_network_statements(r1, nets, "65000:32")


def test_vpn_network_route_map_created_later():
    "The route-map is created after the network statements; its uses are counted."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    control, vpn = networks("10.40.0.1/32", "2001:db8:40::1/128", "65000:40", 400)
    nets = [control] + vpn

    step("network statements with a route-map that does not exist")
    configure(r1, network_config(nets, "RM_LATER"))
    expect_routes(r1, nets, None, "without route-map RM_LATER")

    step("the route-map is created: the routes come")
    configure(r1, route_map("RM_LATER", 10, "65000:41"))
    expect_routes(r1, [control], "65000:41", "route-map RM_LATER created")
    expect_routes(
        r1, vpn, "65000:41", "route-map RM_LATER created, after the delay timer"
    )

    step("a change of the route-map is not counted as one more use")
    configure(r1, route_map("RM_LATER", 10, "65000:42"))
    expect_routes(r1, nets, "65000:42", "route-map RM_LATER changed")

    step("each network statement that leaves the route-map gives back one use")
    configure(r1, route_map("RM_OTHER", 10, "65000:43"))
    for net in nets:
        assert "RM_LATER" not in unused_route_maps(
            r1
        ), "route-map RM_LATER is counted as unused before '{}' has left it".format(net)
        configure(r1, net.config("RM_OTHER"))
        expect_routes(r1, [net], "65000:43", "'{}' with route-map RM_OTHER".format(net))

    unused = unused_route_maps(r1)
    assert "RM_LATER" in unused, "route-map RM_LATER is still counted as used"
    assert "RM_OTHER" not in unused, "route-map RM_OTHER is counted as unused"


def test_vpn_network_route_map_prefix_list_changed():
    "The route-map changes through the prefix-list that it matches on."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    control = Network("ipv4", "10.60.0.1/32")
    vpn = [Network("ipv4", "10.60.0.1/32", "65000:60", 600)]
    nets = [control] + vpn

    step("network statements with route-map RM_PLIST, which matches prefix-list PL_VPN")
    configure(
        r1,
        "ip prefix-list PL_VPN seq 5 permit 10.60.0.1/32\n"
        + "route-map RM_PLIST permit 10\nmatch ip address prefix-list PL_VPN\n"
        + "set community 65000:61\nexit\n"
        + network_config(nets, "RM_PLIST"),
    )
    expect_routes(r1, nets, "65000:61", "with route-map RM_PLIST")

    step("the prefix-list no longer permits the prefix: the routes go")
    configure(
        r1,
        "ip prefix-list PL_VPN seq 10 permit 10.99.0.0/16\n"
        + "no ip prefix-list PL_VPN seq 5 permit 10.60.0.1/32\n",
    )
    expect_routes(r1, [control], None, "prefix-list PL_VPN changed")
    expect_routes(r1, vpn, None, "prefix-list PL_VPN changed, after the delay timer")

    step("the prefix-list permits the prefix again: the routes are back")
    configure(r1, "ip prefix-list PL_VPN seq 5 permit 10.60.0.1/32\n")
    expect_routes(r1, [control], "65000:61", "prefix-list PL_VPN permits again")
    expect_routes(
        r1, vpn, "65000:61", "prefix-list PL_VPN permits again, after the delay timer"
    )


def test_vpn_network_route_map_delay_timer_0():
    "delay-timer 0: the route-map is taken at once, the route follows at the next walk."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    control, vpn = networks("10.70.0.1/32", "2001:db8:70::1/128", "65000:70", 700)
    nets = [control] + vpn

    step("delay-timer 0; network statements with a route-map that does not exist")
    configure(r1, "bgp route-map delay-timer 0\n" + network_config(nets, "RM_TIMER0"))
    expect_routes(r1, nets, None, "without route-map RM_TIMER0")

    step("the route-map is created: the first walk brings the routes")
    configure(r1, route_map("RM_TIMER0", 10, "65000:71"))
    walk_network_statements(r1, nets, "65000:71")

    step("no route-map: the first walk takes the routes away")
    configure(r1, "no route-map RM_TIMER0\n")
    walk_network_statements(r1, nets, None)

    step("the route-map again: the first walk brings the routes back")
    configure(r1, route_map("RM_TIMER0", 10, "65000:72"))
    walk_network_statements(r1, nets, "65000:72")

    step("the default delay timer again")
    configure(r1, "no bgp route-map delay-timer\n")


def test_vpn_network_instance_deleted_and_back():
    "'no router bgp' with VPN network statements: walks, then the statements again."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    control, vpn = networks("10.80.0.1/32", "2001:db8:80::1/128", "65000:80", 800)
    nets = [control] + vpn

    step("network statements with route-map RM_BACK")
    configure(
        r1, route_map("RM_BACK", 10, "65000:81") + network_config(nets, "RM_BACK")
    )
    expect_routes(r1, nets, "65000:81", "with route-map RM_BACK")
    pid = bgpd_pid(r1)

    step("no router bgp, then the walks that go through every instance")
    configure(r1, "no router bgp 65000\n")
    assert bgpd_pid(r1) == pid, "bgpd is gone after 'no router bgp'"
    walk_network_statements(r1, [], None, WALKS_ALL_INSTANCES)

    step("the instance and its statements again, under the RD that they had")
    configure(
        r1,
        ROUTER_BGP
        + "no bgp ebgp-requires-policy\nno bgp network import-check\nexit\n"
        + network_config(nets, "RM_BACK"),
    )
    assert bgpd_pid(r1) == pid, "bgpd is gone after the statements were entered again"
    expect_routes(
        r1, nets, "65000:81", "statements entered again after 'no router bgp'"
    )
    walk_network_statements(r1, nets, "65000:81")


def test_vpn_network_route_map_instance_deleted():
    "The BGP instance is deleted with VPN network statements, then a route-map changes."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    control_gone, vpn_gone = networks(
        "10.50.0.1/32", "2001:db8:50::1/128", "65000:50", 500
    )
    control_kept, vpn_kept = networks(
        "10.51.0.1/32", "2001:db8:51::1/128", "65000:51", 510
    )
    gone = [control_gone] + vpn_gone
    kept = [control_kept] + vpn_kept

    step("network statements with route-map RM_GONE and with route-map RM_KEPT")
    configure(
        r1,
        route_map("RM_GONE", 10, "65000:50")
        + route_map("RM_KEPT", 10, "65000:51")
        + network_config(gone, "RM_GONE")
        + network_config(kept, "RM_KEPT"),
    )
    expect_routes(r1, gone, "65000:50", "with route-map RM_GONE")
    expect_routes(r1, kept, "65000:51", "with route-map RM_KEPT")

    step("no route-map RM_GONE")
    configure(r1, "no route-map RM_GONE\n")
    expect_routes(r1, [control_gone], None, "after 'no route-map RM_GONE'")
    expect_routes(
        r1, vpn_gone, None, "after 'no route-map RM_GONE' and the delay timer"
    )
    expect_routes(r1, kept, "65000:51", "with route-map RM_KEPT")
    pid = bgpd_pid(r1)

    step("no router bgp: the network statements give their route-maps back")
    configure(r1, "no router bgp 65000\n")
    assert bgpd_pid(r1) == pid, "bgpd is gone after 'no router bgp'"
    assert "RM_KEPT" in unused_route_maps(
        r1
    ), "route-map RM_KEPT is still counted as used"

    step("a route-map changes while the instance is gone, then the walks")
    configure(r1, route_map("RM_KEPT", 10, "65000:52"))
    expect_route_map_processed(r1, "RM_KEPT")
    assert (
        bgpd_pid(r1) == pid
    ), "bgpd is gone after a route-map change without the instance"
    walk_network_statements(r1, [], None, WALKS_ALL_INSTANCES)

    step("the instance again, and a statement under an RD that it had before")
    again = vpn_gone[:1]
    configure(
        r1,
        ROUTER_BGP
        + "no bgp ebgp-requires-policy\nno bgp network import-check\nexit\n"
        + network_config(again, "RM_KEPT"),
    )
    assert bgpd_pid(r1) == pid, "bgpd is gone after a statement under the old RD"
    expect_routes(r1, again, "65000:52", "statement under the RD of before")
    walk_network_statements(r1, again, "65000:52")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
