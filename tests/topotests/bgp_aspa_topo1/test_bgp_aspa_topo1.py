#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Donatas Abraitis <donatas@opensourcerouting.org>

"""
Test ASPA AS_PATH verification and the "set local-role" route-map command.

r1 (AS 65001) runs an RTR cache serving the ASPA records in r1/aspa.csv and
announces three prefixes with hand-built AS_PATHs.  r2 (AS 65500) validates
them and maps each ASPA state onto a distinct local-preference:

    prefix          AS_PATH at r2        upstream    downstream
    172.16.1.0/24   65001 65002 65003    valid       valid
    172.16.2.0/24   65001 65004          invalid     valid
    172.16.3.0/24   65001 65100          unknown     valid

The expected verdicts were taken from librtr itself rather than from the
draft, so this test pins FRR's plumbing, not our reading of the algorithm.

The verification algorithm is selected by the RFC 9234 local role: either
"set local-role" in the inbound route-map or "neighbor PEER local-role".
172.16.2.0/24 is the interesting one: it is invalid when r1 is our customer
and valid when r1 is our provider.

"set local-role" has the same meaning as "neighbor PEER local-role" for
the routes received, so it also drives the Only-To-Customer (OTC) ingress
procedure.  It is ignored in outbound route-maps.

r3 (AS 65010) is a transparent route server (r2 is its RS-client, runs with
no enforce-first-as towards it and with no reject-as-sets) and sends:

    prefix          AS_PATH at r2        result
    172.16.4.0/24   (empty)              invalid, step 1
    172.16.5.0/24   65030                valid as an RS-client, else invalid,
                                         step 2
    172.16.8.0/23   {65020,65021}        invalid, step 3

r2 also originates 172.16.20.0/24 itself.  ASPA is not applied to it.

ASPA is applied on ingress only, so "match aspa" never matches in r2's
outbound route-map towards r1.

r2 keeps no Adj-RIB-In for r3, so re-evaluating r3's routes after an ASPA
change relies on route refresh.

r4 (AS 65500) is an iBGP neighbor of r2 sharing r1's inbound route-map, and
announces 172.16.40.0/24.  Roles only exist for eBGP neighbors, so neither
"set local-role" nor ASPA applies to it.
"""

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_frrdir, get_topogen
from lib.common_config import step
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

PREFIX_VALID = "172.16.1.0/24"
PREFIX_INVALID = "172.16.2.0/24"
PREFIX_UNKNOWN = "172.16.3.0/24"
PREFIX_EMPTY = "172.16.4.0/24"
PREFIX_RS = "172.16.5.0/24"
PREFIX_AS_SET = "172.16.8.0/23"
PREFIX_LOCAL = "172.16.20.0/24"
PREFIX_IBGP = "172.16.40.0/24"

LOCPRF_VALID = 300
LOCPRF_INVALID = 100
LOCPRF_UNKNOWN = 200


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_router("r3")
    tgen.add_router("r4")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["r4"])


def setup_module(mod):
    # r2 runs bgpd with -M bgpd_rpki.
    topotest.require_frr_module("bgpd_rpki", "rpki", get_frrdir())

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        # r2 is the only router that needs the RPKI module.
        daemons = (
            ["zebra", ("bgpd", "-M bgpd_rpki")]
            if rname == "r2"
            else ["zebra", "staticd", "bgpd"]
        )
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)), daemons=daemons
        )

    # Start the RTR cache before the routers.  If bgpd's first connect
    # attempt fails, rtrlib sleeps for retry_interval before trying again,
    # which would otherwise stall the test.
    global rtrd_process
    rtr_path = os.path.join(CWD, "r1")
    log_dir = os.path.join(tgen.logdir, "r1")
    log_file = os.path.join(log_dir, "rtrd.log")

    tgen.gears["r1"].cmd("chmod u+x {}/rtrd.py".format(rtr_path))
    rtrd_process = tgen.gears["r1"].popen("{}/rtrd.py {}".format(rtr_path, log_file))

    tgen.start_router()

    # ASPA is a build-time capability: it exists only when FRR was built
    # against a librtr that provides it.  Without it the rpki module registers
    # neither "show rpki aspa" nor "match aspa", so there is nothing to test.
    probe = tgen.gears["r2"].vtysh_cmd("show rpki aspa")
    if "Unknown command" in probe:
        rtrd_process.kill()
        tgen.stop_topology()
        pytest.skip(
            "FRR was built against a librtr without ASPA support",
            allow_module_level=True,
        )


def teardown_module(mod):
    tgen = get_topogen()

    logger.info("r1: sending SIGTERM to rtrd RPKI server")
    rtrd_process.kill()

    tgen.stop_topology()


def _aspath(rname, prefix):
    tgen = get_topogen()
    output = json.loads(
        tgen.gears[rname].vtysh_cmd("show bgp ipv4 unicast {} json".format(prefix))
    )
    paths = output.get("paths")
    if not paths:
        return None
    return paths[0].get("aspath", {}).get("string")


def test_rpki_cache_connected():
    """The RTR session must come up; ASPA needs RTR protocol version 2."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _connected():
        output = json.loads(
            tgen.gears["r2"].vtysh_cmd("show rpki cache-connection json")
        )
        for server in output.get("rpkiCacheServer", []):
            if server.get("serverPrefix") == "10.0.0.1":
                return True
        return output != {}

    _, result = topotest.run_and_expect(_connected, True, count=60, wait=1)
    assert result is True, "r2 did not connect to the RTR cache on r1"


def test_as_paths_as_expected():
    """Guard the fixture: if r1's prepending changes, the ASPA assertions
    below would be testing something other than what they claim."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expected = {
        PREFIX_VALID: "65001 65002 65003",
        PREFIX_INVALID: "65001 65004",
        PREFIX_UNKNOWN: "65001 65100",
        # An empty AS_PATH is rendered as "Local".
        PREFIX_EMPTY: "Local",
        PREFIX_RS: "65030",
        PREFIX_AS_SET: "{65020,65021}",
    }

    for prefix, aspath in expected.items():
        test_func = functools.partial(_aspath, "r2", prefix)
        _, result = topotest.run_and_expect(test_func, aspath, count=60, wait=1)
        assert result == aspath, "{}: AS_PATH is {}, expected {}".format(
            prefix, result, aspath
        )


def _path(rname, prefix):
    """First path for prefix, or {}."""
    tgen = get_topogen()
    output = json.loads(
        tgen.gears[rname].vtysh_cmd("show bgp ipv4 unicast {} json".format(prefix))
    )
    paths = output.get("paths")
    if not paths:
        return {}
    return paths[0]


def _expect_paths(expected):
    """expected: {prefix: {json key: value}}, a value of None means the key
    must be absent."""
    tgen = get_topogen()

    def _check():
        for prefix, want in expected.items():
            path = _path("r2", prefix)
            for key, value in want.items():
                if path.get(key) != value:
                    return "{}: {} is {}, expected {}".format(
                        prefix, key, path.get(key), value
                    )
        return None

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, result


def _expect_advertised_to_r1(expected):
    """expected: {prefix: bool}, whether r2 advertises prefix to r1 after
    re-running its outbound policy."""
    tgen = get_topogen()

    tgen.gears["r2"].vtysh_cmd("clear bgp 10.0.0.1 soft out")

    def _advertised():
        output = json.loads(
            tgen.gears["r2"].vtysh_cmd(
                "show bgp ipv4 unicast neighbors 10.0.0.1 advertised-routes json"
            )
        )
        routes = output.get("advertisedRoutes", {})
        return {prefix: prefix in routes for prefix in expected}

    _, result = topotest.run_and_expect(_advertised, expected, count=60, wait=1)
    assert result == expected, "r2 advertises to r1 {}, expected {}".format(
        result, expected
    )


def _r2_config(cmds):
    tgen = get_topogen()
    tgen.gears["r2"].vtysh_cmd("configure terminal\n" + cmds)
    tgen.gears["r2"].vtysh_cmd("clear bgp * soft in")


def test_aspa_role_provider():
    """'set local-role provider': r1 is our customer, so its routes are
    verified upstream."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("r1 is our customer: every path is verified upstream")

    _expect_paths(
        {
            PREFIX_VALID: {
                "locPrf": LOCPRF_VALID,
                "localRole": "provider",
                "aspaValidationState": "valid",
                "otc": None,
            },
            PREFIX_INVALID: {
                "locPrf": LOCPRF_INVALID,
                "localRole": "provider",
                "aspaValidationState": "invalid",
                "otc": None,
            },
            PREFIX_UNKNOWN: {
                "locPrf": LOCPRF_UNKNOWN,
                "localRole": "provider",
                "aspaValidationState": "unknown",
                "otc": None,
            },
        }
    )


def test_set_local_role_table_map():
    """A table-map runs on a copy of the stored route, so 'set local-role'
    there must not change the role the route was received with."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("a table-map setting local-role customer leaves the routes alone")

    _r2_config(
        """
        route-map TM permit 10
         set metric 123
         set local-role customer
        exit
        router bgp 65500
         address-family ipv4 unicast
          table-map TM
        """
    )

    def _metric():
        output = json.loads(
            tgen.gears["r2"].vtysh_cmd("show ip route {} json".format(PREFIX_INVALID))
        )
        routes = output.get(PREFIX_INVALID, [])
        return routes[0].get("metric") if routes else None

    _, result = topotest.run_and_expect(_metric, 123, count=60, wait=1)
    assert result == 123, "table-map was not applied to {}".format(PREFIX_INVALID)

    _expect_paths(
        {
            PREFIX_INVALID: {
                "localRole": "provider",
                "aspaValidationState": "invalid",
            },
        }
    )

    _r2_config(
        """
        router bgp 65500
         address-family ipv4 unicast
          no table-map TM
        exit
        exit
        no route-map TM
        """
    )


def test_aspa_rs_client():
    """r3 is a transparent route server and r2 its RS-client.  The empty
    AS_PATH and the AS_SET are invalid (steps 1 and 3), and the path not
    starting with r3's AS is not checked against it (step 2)."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("routes from the route server are verified upstream as an RS-client")

    _expect_paths(
        {
            PREFIX_EMPTY: {
                "locPrf": LOCPRF_INVALID,
                "localRole": None,
                "aspaValidationState": "invalid",
            },
            PREFIX_RS: {
                "locPrf": LOCPRF_VALID,
                "localRole": None,
                "aspaValidationState": "valid",
            },
            PREFIX_AS_SET: {
                "locPrf": LOCPRF_INVALID,
                "localRole": None,
                "aspaValidationState": "invalid",
            },
        }
    )


def test_show_bgp_aspa_filter():
    """'show bgp ... aspa <state>' must list exactly the prefixes in that
    state.  The locally originated 172.16.20.0/24 is not verified at all."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _prefixes(state):
        output = json.loads(
            tgen.gears["r2"].vtysh_cmd(
                "show bgp ipv4 unicast aspa {} json".format(state)
            )
        )
        return sorted(output.get("routes", {}).keys())

    expected = {
        "valid": sorted([PREFIX_VALID, PREFIX_RS]),
        "invalid": sorted([PREFIX_INVALID, PREFIX_EMPTY, PREFIX_AS_SET]),
        "unknown": [PREFIX_UNKNOWN],
    }

    for state, want in expected.items():
        test_func = functools.partial(_prefixes, state)
        _, result = topotest.run_and_expect(test_func, want, count=60, wait=1)
        assert (
            result == want
        ), "'show bgp ipv4 unicast aspa {}' listed {}, expected {}".format(
            state, result, want
        )


def test_match_aspa_inbound_only():
    """ASPA is an ingress check, so 'match aspa invalid' in r2's outbound
    route-map never matches and the invalid routes are still advertised."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("ASPA-OUT denies 'match aspa invalid', which never matches outbound")

    _expect_advertised_to_r1(
        {
            PREFIX_INVALID: True,
            PREFIX_EMPTY: True,
            PREFIX_AS_SET: True,
            PREFIX_LOCAL: True,
        }
    )


def test_aspa_revalidation_without_soft_reconfiguration():
    """An ASPA table change re-evaluates the routes of r3 although r2 keeps
    no Adj-RIB-In for it, by sending a route refresh (Section 5.8)."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _refresh_sent():
        output = json.loads(
            tgen.gears["r2"].vtysh_cmd("show bgp neighbors 10.0.0.3 json")
        )
        return output["10.0.0.3"]["messageStats"]["routeRefreshSent"]

    before = _refresh_sent()

    step("restart RPKI: the resync re-evaluates the routes from r3")

    tgen.gears["r2"].vtysh_cmd("rpki stop")
    tgen.gears["r2"].vtysh_cmd("rpki start")

    _, result = topotest.run_and_expect(
        lambda: _refresh_sent() > before, True, count=60, wait=1
    )
    assert result is True, "r2 did not send a route refresh to r3"

    _expect_paths(
        {
            PREFIX_EMPTY: {"aspaValidationState": "invalid"},
            PREFIX_RS: {"aspaValidationState": "valid"},
            PREFIX_AS_SET: {"aspaValidationState": "invalid"},
        }
    )


def test_aspa_neighbor_as_check():
    """As a lateral peer of r3 instead of its RS-client, the most recently
    added AS must be r3's own (step 2), so 172.16.5.0/24 becomes invalid."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("treat r3 as a lateral peer: its AS must be the leftmost one")

    _r2_config(
        """
        route-map RS-IN permit 5
         set local-role peer
         on-match next
        """
    )

    _expect_paths(
        {
            PREFIX_RS: {
                "locPrf": LOCPRF_INVALID,
                "localRole": "peer",
                "aspaValidationState": "invalid",
            },
        }
    )

    step("back to RS-client")

    _r2_config("no route-map RS-IN permit 5")

    _expect_paths(
        {
            PREFIX_RS: {
                "locPrf": LOCPRF_VALID,
                "localRole": None,
                "aspaValidationState": "valid",
            },
        }
    )


def test_aspa_role_customer():
    """'set local-role customer': r1 is our provider, so the same paths are
    verified downstream, and r1's routes get OTC on ingress."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("r1 is our provider: every path is verified downstream")

    _r2_config(
        """
        route-map ASPA-IN permit 5
         set local-role customer
        """
    )

    _expect_paths(
        {
            prefix: {
                "locPrf": LOCPRF_VALID,
                "localRole": "customer",
                "aspaValidationState": "valid",
                "otc": 65001,
            }
            for prefix in (PREFIX_VALID, PREFIX_INVALID, PREFIX_UNKNOWN)
        }
    )

    step("the iBGP route sharing the route-map gets no role, OTC or ASPA state")

    _expect_paths(
        {
            PREFIX_IBGP: {
                "locPrf": 50,
                "localRole": None,
                "otc": None,
                "aspaValidationState": None,
            },
        }
    )


def test_set_local_role_survives_config_write():
    """'match aspa' and 'set local-role' must render back into
    running-config, or they are silently lost on save/restore."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    output = tgen.gears["r2"].vtysh_cmd("show running-config")
    for line in ("match aspa valid", "set local-role customer"):
        assert line in output, "'{}' missing from running-config:\n{}".format(
            line, output
        )


def test_aspa_neighbor_role_with_per_prefix_override():
    """Without 'set local-role' the neighbor's local-role is used, and a
    route-map can still override it for some prefixes (a complex
    relationship over a single session)."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("neighbor local-role provider, but r1 is our provider for 172.16.2.0/24")

    _r2_config(
        """
        no route-map ASPA-IN permit 5
        route-map ASPA-IN permit 6
         match ip address prefix-list P2
         set local-role customer
         on-match next
        exit
        router bgp 65500
         neighbor 10.0.0.1 local-role provider
        """
    )

    _expect_paths(
        {
            PREFIX_VALID: {
                "locPrf": LOCPRF_VALID,
                "localRole": None,
                "aspaValidationState": "valid",
                "otc": None,
            },
            PREFIX_INVALID: {
                "locPrf": LOCPRF_VALID,
                "localRole": "customer",
                "aspaValidationState": "valid",
                "otc": 65001,
            },
            PREFIX_UNKNOWN: {
                "locPrf": LOCPRF_UNKNOWN,
                "localRole": None,
                "aspaValidationState": "unknown",
                "otc": None,
            },
        }
    )


def test_aspa_without_role():
    """With no role at all there is no algorithm to choose, so ASPA is not
    applied and 'match aspa' never matches."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("remove every role: no prefix matches any ASPA state")

    _r2_config(
        """
        no route-map ASPA-IN permit 6
        router bgp 65500
         no neighbor 10.0.0.1 local-role provider
        """
    )

    _expect_paths(
        {
            prefix: {
                "locPrf": 50,
                "localRole": None,
                "aspaValidationState": None,
            }
            for prefix in (PREFIX_VALID, PREFIX_INVALID, PREFIX_UNKNOWN)
        }
    )


def test_show_rpki_aspa():
    """The ASPA records served by the cache must be visible in the shadow
    table that backs 'show rpki aspa'."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    expected = {
        "65002": {"providerAsns": ["65001"]},
        "65003": {"providerAsns": ["65002"]},
        "65004": {"providerAsns": ["65009"]},
    }

    def _aspa():
        return json.loads(tgen.gears["r2"].vtysh_cmd("show rpki aspa json"))

    test_func = functools.partial(lambda: topotest.json_cmp(_aspa(), expected))
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "'show rpki aspa' does not list the served records"


def test_show_rpki_aspa_by_asn():
    """Filtering by customer ASN returns only that record."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    output = json.loads(tgen.gears["r2"].vtysh_cmd("show rpki aspa 65003 json"))

    assert list(output.keys()) == [
        "65003"
    ], "expected only customer ASN 65003, got {}".format(list(output.keys()))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
