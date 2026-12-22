#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_zebra_metaq.py
#
# Test that with the meta queue plugged, NHG updates are deduplicated in the
# meta queue (one entry per nexthop-group id), and that after unplugging
# both groups are processed and created.
#
# Test that when a client goes away, only its own routes are purged from
# the early route queue: the queued routes of another client, of another
# type but with the same instance, are kept and installed.
#
# Test the early route cleanup run for each new address: a queued kernel
# route add for the prefix of the address is removed, other queued routes
# are kept, and the count of queued route adds per type ("earlyRouteAdds")
# goes back to 0 when the queue empties. While that count shows no kernel
# route add, zebra skips the walk of the early route queue: check it in
# the log for a burst of new addresses, for an interface coming up with
# many addresses, and for a tentative IPv6 address.
#

import json
import os
import re
import sys
from functools import partial

import pytest

pytestmark = [pytest.mark.sharpd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons, step
from lib.topogen import Topogen, TopoRouter, get_frrdir, get_topogen
from lib.topolog import logger

EARLY_ROUTE_SUBQ = "Early Route Processing"
DUMMY = "dummy0"
# A new IPv4 /32 or IPv6 address queues 4 early route adds: connected and
# local, each for unicast and multicast.
ADDS_PER_ADDRESS = 4
# connected_up() runs the early route cleanup once for the connected and
# once for the local route of a new address.
CLEANUPS_PER_ADDRESS = 2
BURST = 200
BURST_NET = "198.51.100."
# The mixed burst: 60% IPv4 /32 addresses, 40% IPv6 addresses each in
# its own /64 of MIXED_NET6
MIXED_BURST = 500
MIXED_NET4 = ("198.51.100.", "203.0.113.")
MIXED_NET6 = "2001:db8:10:"
OTHER_TABLE = 198
VRF = "vrf-k"
VRF_TABLE = 1001
VRF_DUMMY = "dummy-k"
WAIT = 30
# zebra logs these with "debug zebra rib detailed"
WALK_SKIPPED = re.compile(
    r"Route ([^(\s]+)\([^:)]*:([^)]*)\) type kernel\(\d+\) table \d+: "
    r"no add of this type queued, early route queue walk skipped"
)
WALK_REMOVED = re.compile(
    r"Route \([^)]*\)(\S+) safi (\S+) type kernel\(\d+\) "
    r"removed from early route queue"
)
ADD_QUEUED = re.compile(
    r"Route \([^)]*\)(\S+) safi \S+ \(add\) queued for processing "
    r"into sub-queue Early Route Processing"
)
# and this with "debug zebra kernel"
NOT_INSTALLED = re.compile(
    r"interface \S+ \([^)]*\)(\S+) is in (\S+) state, "
    r"not installing connected route"
)


def build_topo(tgen):
    "Build single router topology"
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    "Set up the pytest environment"
    # "zebra test metaq" is only built with --enable-dev-build.
    dev_build = topotest.frr_configured_with("dev-build", get_frrdir())
    if dev_build is False:
        pytest.skip("FRR built without --enable-dev-build")
    if dev_build is None:
        pytest.skip("cannot confirm --enable-dev-build: configure args unknown")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=["sharpd", "staticd"])

    tgen.start_router()


def teardown_module():
    "Tear down the pytest environment"
    tgen = get_topogen()
    tgen.stop_topology()


def _get_nhg_current(router):
    """Return current NHG Objects count from 'show zebra metaq json', or None on error."""
    try:
        output = router.vtysh_cmd("show zebra metaq json")
        j = json.loads(output)
        # subqueues[0] is NHG Objects
        return j["subqueues"][0]["Current"]
    except (KeyError, json.JSONDecodeError) as e:
        logger.info("Failed to parse metaq json: %s", e)
        return None


def _metaq(router):
    try:
        return json.loads(router.vtysh_cmd("show zebra metaq json"))
    except json.JSONDecodeError as err:
        logger.info("Failed to parse metaq json: %s", err)
        return {}


def _snapshot(router):
    "(early route queue length, queued route adds per type) right now"
    metaq = _metaq(router)
    current = None
    for subq in metaq.get("subqueues", []):
        if subq["SubQ"] == EARLY_ROUTE_SUBQ:
            current = subq["Current"]
    return current, metaq.get("earlyRouteAdds")


def _add(adds, more):
    "Sum two {type: count} maps, dropping types whose count is 0"
    total = dict(adds or {})
    for rtype, count in more.items():
        total[rtype] = total.get(rtype, 0) + count
    return {rtype: count for rtype, count in total.items() if count}


def _check_adds(router, want):
    "None when the count of each type in `want` is as given (0: absent)"
    expected = {rtype: count or None for rtype, count in want.items()}
    return topotest.router_json_cmp(
        router, "show zebra metaq json", {"earlyRouteAdds": expected}
    )


def _check_queue(router, base, current_delta, adds_delta):
    """
    None when the counts are those of `base` plus `adds_delta`, and the
    early route queue holds at least `base` plus `current_delta` entries.
    The queue length is only a lower bound: the teardown of an earlier
    test can still queue a delete, which the counts leave out.
    """
    want_current = base[0] + current_delta
    want_adds = _add(base[1], adds_delta)
    current, adds = _snapshot(router)
    if current is None or current < want_current or adds != want_adds:
        return "queue {} adds {}, expected queue >= {} adds {}".format(
            current, adds, want_current, want_adds
        )
    return None


def _check_drained(router):
    "None when the meta queue is empty and every count is back to 0"
    metaq = _metaq(router)
    if metaq.get("currentSize") != 0 or metaq.get("earlyRouteAdds") != {}:
        return "metaq size {} adds {}".format(
            metaq.get("currentSize"), metaq.get("earlyRouteAdds")
        )
    return None


def _expect(func, what):
    _, result = topotest.run_and_expect(func, None, count=WAIT, wait=1)
    assert result is None, "r1: {}: {}".format(what, result)


def _plug(router):
    "Wait for an empty meta queue, plug it, return the starting snapshot"
    _expect(partial(_check_drained, router), "meta queue not empty before plug")
    router.vtysh_cmd("zebra test metaq disable")
    return _snapshot(router)


def _unplug_and_drain(router):
    router.vtysh_cmd("no zebra test metaq disable")
    _expect(partial(_check_drained, router), "meta queue did not drain")


def _log_offset(router):
    "The length of zebra.log now, so that later checks read only new lines"
    return len(router.net.getLog("log", "zebra"))


def _log_since(router, offset):
    return router.net.getLog("log", "zebra")[offset:]


def _check_walks_skipped(router, offset, net, addresses, skipped):
    """
    None when zebra.log shows, after `offset`, the early route adds of
    `addresses` addresses whose prefix starts with `net` (a string, or a
    tuple of them), and `skipped` skipped walks for them, all for unicast.
    zebra logs a skipped walk before the adds that follow it, so once all
    the adds are in the log, all the skipped walks are too.
    """
    text = _log_since(router, offset)
    adds = [p for p in ADD_QUEUED.findall(text) if p.startswith(net)]
    if len(adds) < ADDS_PER_ADDRESS * addresses:
        return "{} early route adds logged, expected {}".format(
            len(adds), ADDS_PER_ADDRESS * addresses
        )
    skips = [(p, safi) for p, safi in WALK_SKIPPED.findall(text) if p.startswith(net)]
    if len(skips) != skipped:
        return "{} early route walks skipped, expected {}".format(len(skips), skipped)
    other = [skip for skip in skips if skip[1] != "unicast"]
    if other:
        return "walks other than unicast: {}".format(other)
    return None


def _check_walks_removed(router, offset, net, removed):
    """
    None when zebra.log shows, after `offset`, `removed` queued kernel
    route adds for prefixes that start with `net` removed by a walk, all
    for unicast. Call it once _check_walks_skipped() has seen all the adds
    that follow these walks.
    """
    found = [
        (p, safi)
        for p, safi in WALK_REMOVED.findall(_log_since(router, offset))
        if p.startswith(net)
    ]
    if len(found) != removed:
        return "{} kernel route adds removed by a walk, expected {}".format(
            len(found), removed
        )
    other = [walk for walk in found if walk[1] != "unicast"]
    if other:
        return "walks other than unicast: {}".format(other)
    return None


def _protocols(router, prefix, table=None, ipv6=False):
    cmd = "show {} route {}{} json".format(
        "ipv6" if ipv6 else "ip", "table {} ".format(table) if table else "", prefix
    )
    output = json.loads(router.vtysh_cmd(cmd))
    return sorted(entry["protocol"] for entry in output.get(prefix, []))


def _check_protocol(router, prefix, protocol, table=None, ipv6=False):
    protocols = _protocols(router, prefix, table, ipv6)
    if protocol not in protocols:
        return "{} has {}, no {} route".format(prefix, protocols, protocol)
    return None


def _check_addresses(router, ifname, count):
    "None when zebra has `count` addresses of BURST_NET on `ifname`"
    output = router.vtysh_cmd("show interface {} json".format(ifname), isjson=True)
    addresses = [
        entry["address"]
        for entry in output.get(ifname, {}).get("ipAddresses", [])
        if entry.get("address", "").startswith(BURST_NET)
    ]
    if len(addresses) != count:
        return "{} has {} addresses, expected {}".format(ifname, len(addresses), count)
    return None


def _check_interface_gone(router, ifname):
    "None when zebra no longer has `ifname`, or keeps it without an ifindex"
    output = router.vtysh_cmd("show interface {} json".format(ifname), isjson=True)
    if output.get(ifname, {}).get("index", 0) != 0:
        return "zebra still has {}".format(ifname)
    return None


def _add_dummy(router, ifname, vrf=None, up=True):
    "A dummy interface with no IPv6 link-local address, so no stray adds"
    _del_dummy(router, ifname)
    router.cmd_raises("ip link add {} type dummy".format(ifname))
    router.cmd_raises("ip link set {} addrgenmode none".format(ifname))
    if vrf:
        router.cmd_raises("ip link set {} master {}".format(ifname, vrf))
    if up:
        router.cmd_raises("ip link set {} up".format(ifname))


def _del_dummy(router, ifname):
    "Delete a dummy interface, and wait until zebra has seen it go"
    router.run("ip link del dev {} >/dev/null 2>&1 || true".format(ifname))
    _expect(partial(_check_interface_gone, router, ifname), "interface not gone")


def _skip_unless_linux():
    "The early route tests drive the kernel with iproute2 and dummy links"
    if not topotest.is_linux():
        pytest.skip("needs Linux: the test uses iproute2 and dummy links")


def test_zebra_metaq_plug_dedup():
    "Plug metaq, create NHGs, verify dedup in queue, unplug and verify both groups"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    # a) Plug the meta queue
    step("Plug the meta queue")
    r1.vtysh_cmd("zebra test metaq disable")

    # b) Create nexthop-group A
    step("Create nexthop-group A")
    r1.vtysh_cmd(
        """
        configure terminal
        nexthop-group A
        """
    )

    # c) Add first nexthop to A
    step("Add nexthop 10.1.1.1 to nexthop-group A")
    r1.vtysh_cmd(
        """
        configure terminal
        nexthop-group A
        nexthop 10.1.1.1 r1-eth0
        """
    )

    # d) Show metaq has one NHG entry
    step("Verify metaq has 1 entry in NHG Objects")
    nhg_current = _get_nhg_current(r1)
    assert nhg_current == 1, "Expected NHG Objects current 1, got {}".format(
        nhg_current
    )

    # e) Add second nexthop to A, metaq should still have 1 entry
    step("Add second nexthop to A, verify metaq still 1")
    r1.vtysh_cmd(
        """
        configure terminal
        nexthop-group A
        nexthop 10.1.1.2 r1-eth0
        """
    )
    nhg_current = _get_nhg_current(r1)
    assert (
        nhg_current == 1
    ), "Expected NHG Objects current 1 after 2nd nexthop, got {}".format(nhg_current)

    # f) Add 3–4 more nexthops to A, each time metaq should still have 1 entry
    for i in range(3, 7):
        step("Add nexthop 10.1.1.{} to A, verify metaq still 1".format(i))
        r1.vtysh_cmd(
            """
            configure terminal
            nexthop-group A
            nexthop 10.1.1.{i} r1-eth0
            """
        )
        nhg_current = _get_nhg_current(r1)
        assert nhg_current == 1, (
            "Expected NHG Objects current 1 after nexthop 10.1.1.{}, got {}"
        ).format(i, nhg_current)

    # g) Create nexthop-group B, add one nexthop, metaq should have 2 NHG entries
    step("Create nexthop-group B and add one nexthop")
    r1.vtysh_cmd(
        """
        configure terminal
        nexthop-group B
        nexthop 10.1.2.1 r1-eth0
        """
    )
    step("Verify metaq has 2 entries in NHG Objects")
    nhg_current = _get_nhg_current(r1)
    assert nhg_current == 2, "Expected NHG Objects current 2, got {}".format(
        nhg_current
    )

    # h) Add another nexthop to A, metaq should still have 2 NHG entries
    step("Add another nexthop to A, verify metaq still 2")
    r1.vtysh_cmd(
        """
        configure terminal
        nexthop-group A
        nexthop 10.1.1.7 r1-eth0
        """
    )
    nhg_current = _get_nhg_current(r1)
    assert nhg_current == 2, (
        "Expected NHG Objects current 2 after adding nexthop to A, got {}"
    ).format(nhg_current)

    # Unplug the meta queue
    step("Unplug the meta queue")
    r1.vtysh_cmd("no zebra test metaq disable")

    # Wait for meta queue to drain and verify 2 sharp non-singleton NHGs (A and B)
    step("Wait for 2 sharp non-singleton nexthop groups")

    def _two_sharp_nonsingleton_nhgs():
        output = r1.vtysh_cmd("show nexthop-group rib sharp json", isjson=True)
        if not output or "default" not in output:
            return False
        vrf = output["default"]
        if not isinstance(vrf, dict):
            return False
        # Non-singleton = sharp NHG with more than one nexthop, or has "depends"
        # (group that references other NHGs). We expect 2: group A (multi-nh) and B.
        count = 0
        for g in vrf.values():
            if g.get("type") != "sharp":
                continue
            if g.get("nexthopCount", 0) > 1:
                count += 1
            elif "depends" in g:
                count += 1
        return count == 2

    _, result = topotest.run_and_expect(
        _two_sharp_nonsingleton_nhgs, True, count=30, wait=1
    )
    assert (
        result
    ), "Expected 2 sharp non-singleton nexthop groups (A and B) after unplug"


def test_zebra_metaq_client_close():
    "Plug metaq, queue routes of sharpd and staticd, kill staticd, unplug"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    sharp_routes = 10

    def _get_early_route_current():
        output = json.loads(r1.vtysh_cmd("show zebra metaq json"))
        for subq in output["subqueues"]:
            if subq["SubQ"] == "Early Route Processing":
                return subq["Current"]
        return None

    def _check_early_route_queued(base, expected):
        # Routes of other sources (e.g. an address still coming up) may be
        # queued too: only check that ours are.
        current = _get_early_route_current()
        if current is None or current < base + expected:
            return "Expected at least {} Early Route Processing entries, got {}".format(
                base + expected, current
            )
        return None

    def _check_connected(prefix):
        output = json.loads(r1.vtysh_cmd("show ip route {} json".format(prefix)))
        for entry in output.get(prefix, []):
            if entry.get("protocol") == "connected" and entry.get("selected"):
                return None
        return "Expected connected route {} installed".format(prefix)

    def _check_client_gone(name):
        output = r1.vtysh_cmd("show zebra client summary")
        for line in output.splitlines():
            if line.split() and line.split()[0] == name:
                return "Expected client {} gone: {}".format(name, line)
        return None

    def _check_route_count(proto, expected):
        output = json.loads(r1.vtysh_cmd("show ip route {} json".format(proto)))
        if len(output) != expected:
            return "Expected {} {} routes, got {}: {}".format(
                expected, proto, len(output), sorted(output)
            )
        return None

    # Before plugging, the address of r1-eth0 (the nexthop of the routes of
    # the test) must be up, not queued along with the routes of the test.
    step("Wait for the connected route of r1-eth0")
    _, result = topotest.run_and_expect(
        partial(_check_connected, "10.1.1.0/24"), None, count=30, wait=1
    )
    assert result is None, result

    step("Plug the meta queue")
    r1.vtysh_cmd("zebra test metaq disable")

    try:
        step("Queue {} sharpd routes and 1 static route".format(sharp_routes))
        base = _get_early_route_current()
        r1.vtysh_cmd(
            "sharp install routes 10.10.0.0 nexthop 10.1.1.1 {}".format(sharp_routes)
        )
        r1.vtysh_cmd(
            """
            configure terminal
            ip route 10.20.0.0/24 10.1.1.1
            """
        )
        _, result = topotest.run_and_expect(
            partial(_check_early_route_queued, base, sharp_routes + 1),
            None,
            count=30,
            wait=1,
        )
        assert result is None, result

        step("Verify the counts of queued sharpd and static route adds")
        _expect(
            partial(_check_adds, r1, {"sharp": sharp_routes, "static": 1}),
            "route adds not counted",
        )

        # The routes of staticd and sharpd both have instance 0: only the
        # one of staticd must be purged, checked once the meta queue is
        # unplugged (the routes of sharpd installed, not the one of staticd).
        step("Kill staticd, wait for zebra to see it gone")
        kill_router_daemons(tgen, "r1", ["staticd"])
        _, result = topotest.run_and_expect(
            partial(_check_client_gone, "static"), None, count=30, wait=1
        )
        assert result is None, result

        step("Verify only the count of static route adds went")
        _expect(
            partial(_check_adds, r1, {"sharp": sharp_routes, "static": 0}),
            "client close left a count behind",
        )
    finally:
        step("Unplug the meta queue")
        r1.vtysh_cmd("no zebra test metaq disable")

    step("Verify the sharpd routes are installed")
    _, result = topotest.run_and_expect(
        partial(_check_route_count, "sharp", sharp_routes),
        None,
        count=30,
        wait=1,
    )
    assert result is None, result

    step("Verify the static route is not installed")
    result = _check_route_count("static", 0)
    assert result is None, result

    step("Verify the counts are back to 0")
    _expect(partial(_check_drained, r1), "meta queue did not drain")

    # mgmtd gives staticd its route back when staticd starts again. Wait
    # for it here, so that it is not queued while a later test holds the
    # meta queue.
    step("Start staticd again, wait for its route and an empty meta queue")
    start_router_daemons(tgen, "r1", ["staticd"])
    _expect(partial(_check_route_count, "static", 1), "static route not back")
    _expect(partial(_check_drained, r1), "meta queue did not drain")


def test_zebra_metaq_early_route_kernel_removed():
    "A queued kernel route for the prefix of a new address is removed"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _skip_unless_linux()

    router = tgen.gears["r1"]
    prefix = "192.0.2.99/32"

    _add_dummy(router, DUMMY)
    base = _plug(router)
    try:
        step("Queue a kernel route for {}".format(prefix))
        router.cmd_raises("ip route add {} dev {}".format(prefix, DUMMY))
        _expect(
            partial(_check_queue, router, base, 1, {"kernel": 1}),
            "kernel route not queued",
        )
        output = router.vtysh_cmd("show zebra metaq")
        assert re.search(
            r"^Early Route Adds \(kernel\)\s*: 1$", output, re.M
        ), "r1: no kernel count in show zebra metaq: {}".format(output)

        step("Add {} as an address: the queued kernel route goes".format(prefix))
        router.cmd_raises("ip address add {} dev {}".format(prefix, DUMMY))
        _expect(
            partial(
                _check_queue,
                router,
                base,
                ADDS_PER_ADDRESS,
                {"connected": 2, "local": 2},
            ),
            "kernel route not removed from the early route queue",
        )
    finally:
        _unplug_and_drain(router)

    step("No kernel route in the RIB for {}".format(prefix))
    _expect(partial(_check_protocol, router, prefix, "connected"), "no connected route")
    protocols = _protocols(router, prefix)
    assert "kernel" not in protocols, "r1: kernel route installed: {}".format(protocols)

    _del_dummy(router, DUMMY)


def test_zebra_metaq_early_route_ipv6_prefix_route():
    "The kernel prefix route queued just before a new IPv6 address is removed"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _skip_unless_linux()

    router = tgen.gears["r1"]
    address = "2001:db8:5::1/64"
    prefix = "2001:db8:5::/64"

    _add_dummy(router, DUMMY)
    router.vtysh_cmd("debug zebra rib detailed")
    base = _plug(router)
    try:
        # The kernel sends the prefix route (proto kernel) before the
        # address, so zebra queues it as a kernel route add, then the walk
        # for the address removes it from the queue.
        step("Add {} with nodad".format(address))
        offset = _log_offset(router)
        router.cmd_raises("ip -6 address add {} dev {} nodad".format(address, DUMMY))
        _expect(
            partial(
                _check_queue,
                router,
                base,
                ADDS_PER_ADDRESS,
                {"connected": 2, "local": 2},
            ),
            "kernel prefix route left in the early route queue",
        )

        def _check_removed():
            removed = WALK_REMOVED.findall(_log_since(router, offset))
            if (prefix, "unicast") not in removed:
                return "no walk removed {}: {}".format(prefix, removed)
            return None

        _expect(_check_removed, "kernel prefix route not removed by a walk")
    finally:
        _unplug_and_drain(router)
        router.vtysh_cmd("no debug zebra rib detailed")

    _expect(
        partial(_check_protocol, router, prefix, "connected", ipv6=True),
        "no connected route",
    )
    protocols = _protocols(router, prefix, ipv6=True)
    assert "kernel" not in protocols, "r1: kernel route installed: {}".format(protocols)

    _del_dummy(router, DUMMY)


def test_zebra_metaq_early_route_ipv6_tentative():
    "A tentative IPv6 address walks the early route queue for unicast only"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _skip_unless_linux()

    router = tgen.gears["r1"]
    address = "2001:db8:6::1/64"
    prefix = "2001:db8:6::/64"
    net = "2001:db8:6::"

    _add_dummy(router, DUMMY)
    router.vtysh_cmd("debug zebra kernel")
    router.vtysh_cmd("debug zebra rib detailed")
    base = _plug(router)
    try:
        # Without nodad the kernel sends the prefix route, then the address
        # as tentative, then the address again once DAD is done. The
        # tentative address removes the queued prefix route and skips the
        # walk for its local route; the final address skips both walks.
        step("Add {} without nodad".format(address))
        offset = _log_offset(router)
        router.cmd_raises("ip -6 address add {} dev {}".format(address, DUMMY))
        _expect(
            partial(
                _check_queue,
                router,
                base,
                ADDS_PER_ADDRESS,
                {"connected": 2, "local": 2},
            ),
            "routes of the address not queued",
        )

        def _check_tentative():
            text = _log_since(router, offset)
            if (prefix, "tentative") not in NOT_INSTALLED.findall(text):
                return "{} never seen as tentative".format(prefix)
            if (prefix, "unicast") not in WALK_REMOVED.findall(text):
                return "no walk removed {}".format(prefix)
            return None

        _expect(_check_tentative, "tentative address")
        _expect(
            partial(_check_walks_skipped, router, offset, net, 1, 3),
            "tentative address",
        )
    finally:
        _unplug_and_drain(router)
        router.vtysh_cmd("no debug zebra rib detailed")
        router.vtysh_cmd("no debug zebra kernel")

    _expect(
        partial(_check_protocol, router, prefix, "connected", ipv6=True),
        "no connected route",
    )

    _del_dummy(router, DUMMY)


def test_zebra_metaq_early_route_kernel_delete_not_counted():
    "A queued kernel route delete is not counted, so the walks are skipped"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _skip_unless_linux()

    router = tgen.gears["r1"]
    prefix = "192.0.2.97/32"

    _add_dummy(router, DUMMY)
    step("Install a kernel route for {}".format(prefix))
    router.cmd_raises("ip route add {} dev {}".format(prefix, DUMMY))
    _expect(partial(_check_protocol, router, prefix, "kernel"), "no kernel route")

    router.vtysh_cmd("debug zebra rib detailed")
    base = _plug(router)
    try:
        step("Queue the delete of the kernel route")
        router.cmd_raises("ip route del {} dev {}".format(prefix, DUMMY))
        _expect(
            partial(_check_queue, router, base, 1, {}),
            "kernel route delete not queued, or counted",
        )

        step("Add {} as an address: both walks are skipped".format(prefix))
        offset = _log_offset(router)
        router.cmd_raises("ip address add {} dev {}".format(prefix, DUMMY))
        _expect(
            partial(
                _check_queue,
                router,
                base,
                1 + ADDS_PER_ADDRESS,
                {"connected": 2, "local": 2},
            ),
            "routes of the address not queued",
        )
        _expect(
            partial(
                _check_walks_skipped,
                router,
                offset,
                prefix.split("/")[0] + "/",
                1,
                CLEANUPS_PER_ADDRESS,
            ),
            "queued kernel route delete",
        )
    finally:
        _unplug_and_drain(router)
        router.vtysh_cmd("no debug zebra rib detailed")

    _expect(partial(_check_protocol, router, prefix, "connected"), "no connected route")
    protocols = _protocols(router, prefix)
    assert "kernel" not in protocols, "r1: kernel route left: {}".format(protocols)

    _del_dummy(router, DUMMY)


def test_zebra_metaq_early_route_burst_skips_walks():
    "A burst of new addresses skips its walks unless a kernel add is queued"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _skip_unless_linux()

    router = tgen.gears["r1"]
    # The unreachable default that the kernel VRF documentation puts in a
    # VRF table, with a high metric so that any other default wins. Only
    # its prefix length matters here: default routes are not counted.
    default = "unreachable default metric 4278198272"
    other = "203.0.113.0/24"
    burst = ("seq 1 {} | sed 's|.*|address add {}&/32 dev {}|' | ip -batch -").format(
        BURST, BURST_NET, DUMMY
    )

    # (queued before the burst, its commands, extra queue entries, extra
    # counts, walks the burst skips)
    cases = (
        ("nothing", [], 0, {}, CLEANUPS_PER_ADDRESS * BURST),
        # A default route is not counted, so every walk is still skipped.
        (
            "a kernel default route",
            ["ip route add {}".format(default)],
            1,
            {},
            CLEANUPS_PER_ADDRESS * BURST,
        ),
        # A kernel route for another prefix is counted, so every walk runs,
        # and the route is kept.
        (
            "a kernel route for another prefix",
            ["ip route add {} dev {}".format(other, DUMMY)],
            1,
            {"kernel": 1},
            0,
        ),
    )
    router.vtysh_cmd("debug zebra rib detailed")
    try:
        for name, cmds, current, adds, skipped in cases:
            _add_dummy(router, DUMMY)
            base = _plug(router)
            try:
                step("Queue {}".format(name))
                for cmd in cmds:
                    router.cmd_raises(cmd)
                _expect(
                    partial(_check_queue, router, base, current, adds),
                    "{} not queued".format(name),
                )

                step("Add {} addresses with {} queued".format(BURST, name))
                offset = _log_offset(router)
                router.cmd_raises(burst)
                _expect(
                    partial(
                        _check_queue,
                        router,
                        base,
                        current + ADDS_PER_ADDRESS * BURST,
                        _add(adds, {"connected": 2 * BURST, "local": 2 * BURST}),
                    ),
                    "burst with {} queued".format(name),
                )

                step("Verify {} early route walks were skipped".format(skipped))
                _expect(
                    partial(
                        _check_walks_skipped,
                        router,
                        offset,
                        BURST_NET,
                        BURST,
                        skipped,
                    ),
                    "burst with {} queued".format(name),
                )
            finally:
                _unplug_and_drain(router)

            router.run("ip route del {} >/dev/null 2>&1 || true".format(default))
            _del_dummy(router, DUMMY)
    finally:
        router.run("ip route del {} >/dev/null 2>&1 || true".format(default))
        router.vtysh_cmd("no debug zebra rib detailed")


def test_zebra_metaq_early_route_mixed_burst():
    "A burst of 60% IPv4 and 40% IPv6 addresses skips all walks it can"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _skip_unless_linux()

    router = tgen.gears["r1"]

    # Of every 5 addresses, 3 are IPv4 /32 and 2 are IPv6 /64, each IPv6
    # address in its own /64.
    lines = []
    ipv4 = ipv6 = 0
    for i in range(1, MIXED_BURST + 1):
        if i % 5 < 3:
            net = MIXED_NET4[ipv4 // 254]
            host = ipv4 % 254 + 1
            lines.append("address add {}{}/32 dev {}".format(net, host, DUMMY))
            ipv4 += 1
        else:
            lines.append("address add {}{:x}::1/64 dev {}".format(MIXED_NET6, i, DUMMY))
            ipv6 += 1
    batch = os.path.join(tgen.logdir, router.name, "mixed_burst.batch")
    with open(batch, "w") as batchfile:
        batchfile.write("\n".join(lines) + "\n")

    _add_dummy(router, DUMMY)
    router.vtysh_cmd("debug zebra rib detailed")
    base = _plug(router)
    try:
        # For an IPv6 address the kernel sends its /64 prefix route, then
        # the address as tentative, and the address again once DAD is done.
        # The prefix route is queued as a kernel route add, and the first
        # walk of the tentative address removes it at once, so no other
        # address ever finds a kernel route add queued. The tentative
        # address skips the walk for its local route, and the final address
        # skips both walks: 3 skipped walks per IPv6 address. An IPv4 /32
        # address has no prefix route, so both its walks are skipped.
        step("Add {} IPv4 and {} IPv6 addresses".format(ipv4, ipv6))
        offset = _log_offset(router)
        router.cmd_raises("ip -batch {}".format(batch))
        _expect(
            partial(
                _check_queue,
                router,
                base,
                ADDS_PER_ADDRESS * MIXED_BURST,
                {"connected": 2 * MIXED_BURST, "local": 2 * MIXED_BURST},
            ),
            "routes of the mixed burst not queued",
        )

        step("Verify {} walks were skipped".format(2 * ipv4 + 3 * ipv6))
        _expect(
            partial(
                _check_walks_skipped,
                router,
                offset,
                MIXED_NET4 + (MIXED_NET6,),
                MIXED_BURST,
                2 * ipv4 + 3 * ipv6,
            ),
            "mixed burst",
        )

        step("Verify {} walks removed an IPv6 prefix route".format(ipv6))
        _expect(
            partial(_check_walks_removed, router, offset, MIXED_NET6, ipv6),
            "mixed burst",
        )
    finally:
        router.vtysh_cmd("no debug zebra rib detailed")
        _unplug_and_drain(router)

    for prefix in ("{}1/32".format(net) for net in MIXED_NET4):
        _expect(
            partial(_check_protocol, router, prefix, "connected"),
            "no connected IPv4 route",
        )
    prefix = "{}4::/64".format(MIXED_NET6)
    _expect(
        partial(_check_protocol, router, prefix, "connected", ipv6=True),
        "no connected IPv6 route",
    )
    protocols = _protocols(router, prefix, ipv6=True)
    assert "kernel" not in protocols, "r1: kernel route installed: {}".format(protocols)

    _del_dummy(router, DUMMY)


def test_zebra_metaq_early_route_interface_up_skips_walks():
    "An interface coming up with many addresses skips their walks"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _skip_unless_linux()

    router = tgen.gears["r1"]
    addresses = 100
    batch = ("seq 1 {} | sed 's|.*|address add {}&/32 dev {}|' | ip -batch -").format(
        addresses, BURST_NET, DUMMY
    )

    step("Add {} addresses to {} while it is down".format(addresses, DUMMY))
    _add_dummy(router, DUMMY, up=False)
    router.cmd_raises(batch)
    _expect(
        partial(_check_addresses, router, DUMMY, addresses),
        "addresses not seen",
    )

    router.vtysh_cmd("debug zebra rib detailed")
    base = _plug(router)
    try:
        # if_up() adds the routes of all the addresses of the interface in
        # one go, so the early route queue grows by 4 entries per address
        # and nothing can drain it in between.
        step("Bring {} up".format(DUMMY))
        offset = _log_offset(router)
        router.cmd_raises("ip link set {} up".format(DUMMY))
        _expect(
            partial(
                _check_queue,
                router,
                base,
                ADDS_PER_ADDRESS * addresses,
                {"connected": 2 * addresses, "local": 2 * addresses},
            ),
            "routes of the addresses not queued",
        )

        step("Verify the early route walks of all addresses were skipped")
        _expect(
            partial(
                _check_walks_skipped,
                router,
                offset,
                BURST_NET,
                addresses,
                CLEANUPS_PER_ADDRESS * addresses,
            ),
            "interface up",
        )
    finally:
        router.vtysh_cmd("no debug zebra rib detailed")
        _unplug_and_drain(router)

    _expect(
        partial(_check_protocol, router, "{}1/32".format(BURST_NET), "connected"),
        "no connected route",
    )

    _del_dummy(router, DUMMY)


def test_zebra_metaq_early_route_other_table_kept():
    "A queued kernel route in another table is kept"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _skip_unless_linux()

    router = tgen.gears["r1"]
    prefix = "192.0.2.98/32"

    _add_dummy(router, DUMMY)
    base = _plug(router)
    try:
        step("Queue a kernel route for {} in table {}".format(prefix, OTHER_TABLE))
        router.cmd_raises(
            "ip route add {} dev {} table {}".format(prefix, DUMMY, OTHER_TABLE)
        )
        _expect(
            partial(_check_queue, router, base, 1, {"kernel": 1}),
            "kernel route not queued",
        )

        step("Add {} as an address in the main table".format(prefix))
        router.cmd_raises("ip address add {} dev {}".format(prefix, DUMMY))
        _expect(
            partial(
                _check_queue,
                router,
                base,
                1 + ADDS_PER_ADDRESS,
                {"kernel": 1, "connected": 2, "local": 2},
            ),
            "kernel route of table {} removed".format(OTHER_TABLE),
        )
    finally:
        _unplug_and_drain(router)

    _expect(
        partial(_check_protocol, router, prefix, "kernel", OTHER_TABLE),
        "kernel route missing",
    )

    _del_dummy(router, DUMMY)


def test_zebra_metaq_early_route_vrf_delete_frees_counts():
    "Deleting a VRF frees its queued kernel route adds and their count"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    _skip_unless_linux()
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    router = tgen.gears["r1"]
    prefix = "192.0.2.77/32"

    step("Create VRF {} with {}".format(VRF, VRF_DUMMY))
    router.cmd_raises("ip link add {} type vrf table {}".format(VRF, VRF_TABLE))
    router.cmd_raises("ip link set {} addrgenmode none".format(VRF))
    router.cmd_raises("ip link set {} up".format(VRF))
    _add_dummy(router, VRF_DUMMY, VRF)

    def _vrf_active():
        # zebra prints "vrf <name> id <id> table <table>" for an active VRF
        for line in router.vtysh_cmd("show vrf").splitlines():
            words = line.split()
            if words[:2] == ["vrf", VRF] and "id" in words:
                return None
        return "zebra has no active {}".format(VRF)

    _expect(_vrf_active, "VRF not seen")

    base = _plug(router)
    try:
        step("Queue a kernel route in {}".format(VRF))
        router.cmd_raises(
            "ip route add {} dev {} table {}".format(prefix, VRF_DUMMY, VRF_TABLE)
        )
        _expect(
            partial(_check_queue, router, base, 1, {"kernel": 1}),
            "kernel route of the VRF not queued",
        )

        step("Delete {} with the meta queue still plugged".format(VRF))
        router.cmd_raises("ip link del {}".format(VRF))
        _expect(
            partial(_check_adds, router, {"kernel": 0}),
            "VRF delete left a count behind",
        )
    finally:
        _unplug_and_drain(router)

    _del_dummy(router, VRF_DUMMY)
