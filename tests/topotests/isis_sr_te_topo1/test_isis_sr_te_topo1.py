#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_isis_sr_topo1.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2019 by
# Network Device Education Foundation, Inc. ("NetDEF")
#

"""
test_isis_sr_te_topo1.py:

                         +---------+
                         |         |
                         |   RT1   |
                         | 1.1.1.1 |
                         |         |
                         +---------+
                              |eth-sw1
                              |
                              |
                              |
         +---------+          |          +---------+
         |         |          |          |         |
         |   RT2   |eth-sw1   |   eth-sw1|   RT3   |
         | 2.2.2.2 +----------+----------+ 3.3.3.3 |
         |         |     10.0.1.0/24     |         |
         +---------+                     +---------+
    eth-rt4-1|  |eth-rt4-2          eth-rt5-1|  |eth-rt5-2
             |  |                            |  |
  10.0.2.0/24|  |10.0.3.0/24      10.0.4.0/24|  |10.0.5.0/24
             |  |                            |  |
    eth-rt2-1|  |eth-rt2-2          eth-rt3-1|  |eth-rt3-2
         +---------+                     +---------+
         |         |                     |         |
         |   RT4   |     10.0.6.0/24     |   RT5   |
         | 4.4.4.4 +---------------------+ 5.5.5.5 |
         |         |eth-rt5       eth-rt4|         |
         +---------+                     +---------+
       eth-rt6|                                |eth-rt6
              |                                |
   10.0.7.0/24|                                |10.0.8.0/24
              |          +---------+           |
              |          |         |           |
              |          |   RT6   |           |
              +----------+ 6.6.6.6 +-----------+
                  eth-rt4|         |eth-rt5
                         +---------+
                              |eth-dst (.1)
                              |
                              |10.0.11.0/24
                              |
                              |eth-rt6 (.2)
                         +---------+
                         |         |
                         |   DST   |
                         | 9.9.9.2 |
                         |         |
                         +---------+

"""

import os
import sys
import pytest
import json
from functools import partial

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import retry

# Required to instantiate the topology builder class.

pytestmark = [pytest.mark.bgpd, pytest.mark.isisd, pytest.mark.pathd]


def build_topo(tgen):
    "Build function"

    #
    # Define FRR Routers
    #
    for router in ["rt1", "rt2", "rt3", "rt4", "rt5", "rt6", "dst"]:
        tgen.add_router(router)

    #
    # Define connections
    #
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["rt1"], nodeif="eth-sw1")
    switch.add_link(tgen.gears["rt2"], nodeif="eth-sw1")
    switch.add_link(tgen.gears["rt3"], nodeif="eth-sw1")

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["rt2"], nodeif="eth-rt4-1")
    switch.add_link(tgen.gears["rt4"], nodeif="eth-rt2-1")

    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["rt2"], nodeif="eth-rt4-2")
    switch.add_link(tgen.gears["rt4"], nodeif="eth-rt2-2")

    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["rt3"], nodeif="eth-rt5-1")
    switch.add_link(tgen.gears["rt5"], nodeif="eth-rt3-1")

    switch = tgen.add_switch("s5")
    switch.add_link(tgen.gears["rt3"], nodeif="eth-rt5-2")
    switch.add_link(tgen.gears["rt5"], nodeif="eth-rt3-2")

    switch = tgen.add_switch("s6")
    switch.add_link(tgen.gears["rt4"], nodeif="eth-rt5")
    switch.add_link(tgen.gears["rt5"], nodeif="eth-rt4")

    switch = tgen.add_switch("s7")
    switch.add_link(tgen.gears["rt4"], nodeif="eth-rt6")
    switch.add_link(tgen.gears["rt6"], nodeif="eth-rt4")

    switch = tgen.add_switch("s8")
    switch.add_link(tgen.gears["rt5"], nodeif="eth-rt6")
    switch.add_link(tgen.gears["rt6"], nodeif="eth-rt5")

    switch = tgen.add_switch("s9")
    switch.add_link(tgen.gears["rt6"], nodeif="eth-dst")
    switch.add_link(tgen.gears["dst"], nodeif="eth-rt6")


def setup_module(mod):
    "Sets up the pytest environment"

    tgen = Topogen(build_topo, mod.__name__)

    frrdir = tgen.config.get(tgen.CONFIG_SECTION, "frrdir")
    if not os.path.isfile(os.path.join(frrdir, "pathd")):
        pytest.skip("pathd daemon wasn't built")

    tgen.start_topology()

    router_list = tgen.routers()

    # For all registered routers, load the zebra configuration file
    for rname, router in router_list.items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_ISIS, os.path.join(CWD, "{}/isisd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_PATH, os.path.join(CWD, "{}/pathd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    tgen.start_router()


def teardown_module():
    "Teardown the pytest environment"
    tgen = get_topogen()

    # This function tears down the whole topology.
    tgen.stop_topology()


def setup_testcase(msg):
    logger.info(msg)
    tgen = get_topogen()

    # Skip if previous fatal error condition is raised
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    return tgen


def print_cmd_result(rname, command):
    print(get_topogen().gears[rname].vtysh_cmd(command, isjson=False))


def compare_json_test(router, command, reference, exact):
    output = router.vtysh_cmd(command, isjson=True)
    result = topotest.json_cmp(output, reference)

    # Note: topotest.json_cmp() just checks on inclusion of keys.
    # For exact matching also compare the other way around.
    if not result and exact:
        return topotest.json_cmp(reference, output)
    else:
        return result


def cmp_json_output(rname, command, reference, exact=False):
    "Compare router JSON output"

    logger.info('Comparing router "%s" "%s" output', rname, command)

    tgen = get_topogen()
    filename = "{}/{}/{}".format(CWD, rname, reference)
    expected = json.loads(open(filename).read())

    # Run test function until we get an result. Wait at most 60 seconds.
    test_func = partial(compare_json_test, tgen.gears[rname], command, expected, exact)
    _, diff = topotest.run_and_expect(test_func, None, count=120, wait=0.5)
    assertmsg = '"{}" JSON output mismatches the expected result'.format(rname)
    assert diff is None, assertmsg


def cmp_json_output_exact(rname, command, reference):
    return cmp_json_output(rname, command, reference, True)


def compare_json_test_inverted(router, command, reference, exact):
    "logically inverts result of compare_json_test"

    # None vs something else
    result = compare_json_test(router, command, reference, exact)
    if result is None:
        return "Some"
    return None


def cmp_json_output_doesnt(rname, command, reference):
    "Compare router JSON output, shouldn't include reference"

    logger.info('Comparing (anti) router "%s" "%s" output', rname, command)

    tgen = get_topogen()
    filename = "{}/{}/{}".format(CWD, rname, reference)
    expected = json.loads(open(filename).read())

    # Run test function until we get an result. Wait at most 60 seconds.
    test_func = partial(
        compare_json_test_inverted, tgen.gears[rname], command, expected, exact=False
    )
    _, diff = topotest.run_and_expect(test_func, None, count=120, wait=0.5)
    assertmsg = '"{}" JSON output mismatches the expected result'.format(rname)
    assert diff is None, assertmsg


def dump_json(v):
    if isinstance(v, (dict, list)):
        return "\t" + "\t".join(
            json.dumps(v, indent=4, separators=(",", ": ")).splitlines(True)
        )
    else:
        return "'{}'".format(v)


def add_candidate_path(rname, endpoint, pref, name, segment_list="default", color=1):
    get_topogen().net[rname].cmd(
        """ \
        vtysh -c "conf t" \
              -c "segment-routing" \
              -c "traffic-eng" \
              -c "policy color """
        + str(color)
        + " endpoint "
        + endpoint
        + """" \
              -c "candidate-path preference """
        + str(pref)
        + """ name """
        + name
        + """ explicit segment-list """
        + segment_list
        + '''"'''
    )


def delete_candidate_path(rname, endpoint, pref, color=1):
    get_topogen().net[rname].cmd(
        """ \
        vtysh -c "conf t" \
              -c "segment-routing" \
              -c "traffic-eng" \
              -c "policy color """
        + str(color)
        + " endpoint "
        + endpoint
        + """" \
              -c "no candidate-path preference """
        + str(pref)
        + '''"'''
    )


def add_segment(rname, name, index, label):
    get_topogen().net[rname].cmd(
        """ \
        vtysh -c "conf t" \
              -c "segment-routing" \
              -c "traffic-eng" \
              -c "segment-list """
        + name
        + """" \
              -c "index """
        + str(index)
        + """ mpls label """
        + str(label)
        + '''"'''
    )


def delete_segment(rname, name, index):
    get_topogen().net[rname].cmd(
        """ \
        vtysh -c "conf t" \
              -c "segment-routing" \
              -c "traffic-eng" \
              -c "segment-list """
        + name
        + """" \
              -c "no index """
        + str(index)
        + '''"'''
    )


def add_segment_adj(rname, name, index, src, dst):
    get_topogen().net[rname].cmd(
        """ \
        vtysh -c "conf t" \
              -c "segment-routing" \
              -c "traffic-eng" \
              -c "segment-list """
        + name
        + """" \
              -c "index """
        + str(index)
        + """ nai adjacency """
        + str(src)
        + """ """
        + str(dst)
        + '''"'''
    )


def set_ted_import(rname, enable):
    """
    pathd can't apply its "mpls-te" traffic-eng configuration from a
    configuration file at start up, so it has to be toggled with live vtysh
    commands instead (mirrors ospf_sr_te_topo1's setup_pathd_traffic_eng()).
    """
    get_topogen().net[rname].cmd(
        """ \
        vtysh -c "conf t" \
              -c "segment-routing" \
              -c "traffic-eng" \
              -c \""""
        + ("" if enable else "no ")
        + """mpls-te on" \
              -c \""""
        + ("" if enable else "no ")
        + '''mpls-te import isis"'''
    )


def create_sr_policy(rname, endpoint, bsid=None, color=1, name="default"):
    bsid_cmd = "" if bsid is None else '-c "binding-sid {}"'.format(bsid)
    router = get_topogen().net[rname]
    return router.cmd(
        """ \
        vtysh -c "conf t" \
              -c "segment-routing" \
              -c "traffic-eng" \
              -c "policy color """
        + str(color)
        + " endpoint "
        + endpoint
        + """" \
              -c "name """
        + name
        + '" '
        + bsid_cmd
    )


def delete_sr_policy(rname, endpoint, color=1):
    get_topogen().net[rname].cmd(
        """ \
        vtysh -c "conf t" \
              -c "segment-routing" \
              -c "traffic-eng" \
              -c "no policy color """
        + str(color)
        + " endpoint "
        + endpoint
        + '''"'''
    )


def create_prefix_sid(rname, prefix, sid):
    get_topogen().net[rname].cmd(
        """ \
        vtysh -c "conf t" \
              -c "router isis 1" \
              -c "segment-routing prefix """
        + prefix
        + " index "
        + str(sid)
        + '''"'''
    )


def delete_prefix_sid(rname, prefix):
    get_topogen().net[rname].cmd(
        ''' \
        vtysh -c "conf t" \
              -c "router isis 1" \
              -c "no segment-routing prefix "'''
        + prefix
    )


def set_route_map_color(rname, color):
    get_topogen().net[rname].cmd(
        ''' \
        vtysh -c "conf t" \
              -c "route-map SET_SR_POLICY permit 10" \
              -c "set sr-te color  "'''
        + str(color)
    )


def router_bgp_shutdown_neighbor(rname, neighbor):
    get_topogen().net[rname].cmd(
        """ \
        vtysh -c "conf t" \
              -c "router bgp 1" \
              -c " neighbor """
        + neighbor
        + ' shutdown"'
    )


def router_bgp_no_shutdown_neighbor(rname, neighbor):
    get_topogen().net[rname].cmd(
        """ \
        vtysh -c "conf t" \
              -c "router bgp 1" \
              -c " no neighbor """
        + neighbor
        + ' shutdown"'
    )


def show_running_cfg(rname):
    output = (
        get_topogen()
        .net[rname]
        .cmd(
            """ \
        vtysh -c "show run" """
        )
    )
    logger.info(output)


#
# Step 1
#
# Checking the MPLS table using a single SR Policy and a single Candidate Path
#
def test_srte_init_step1():
    setup_testcase("Test (step 1): wait for IS-IS convergence / label distribution")

    for rname in ["rt1", "rt6"]:
        cmp_json_output(
            rname, "show mpls table json", "step1/show_mpls_table_without_candidate.ref"
        )


def test_srte_add_candidate_check_mpls_table_step1():
    setup_testcase("Test (step 1): check MPLS table regarding the added Candidate Path")

    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        add_candidate_path(rname, endpoint, 100, "default")
        cmp_json_output(
            rname, "show mpls table json", "step1/show_mpls_table_with_candidate.ref"
        )
        delete_candidate_path(rname, endpoint, 100)


def test_srte_reinstall_sr_policy_check_mpls_table_step1():
    setup_testcase(
        "Test (step 1): check MPLS table after the SR Policy was removed and reinstalled"
    )

    for rname, endpoint, bsid in [("rt1", "6.6.6.6", 1111), ("rt6", "1.1.1.1", 6666)]:
        add_candidate_path(rname, endpoint, 100, "default")
        delete_sr_policy(rname, endpoint)
        cmp_json_output(
            rname, "show mpls table json", "step1/show_mpls_table_without_candidate.ref"
        )
        create_sr_policy(rname, endpoint, bsid)
        add_candidate_path(rname, endpoint, 100, "default")
        cmp_json_output(
            rname, "show mpls table json", "step1/show_mpls_table_with_candidate.ref"
        )
        delete_candidate_path(rname, endpoint, 100)


#
# Step 2
#
# Checking pathd operational data using a single SR Policy and a single Candidate Path
#
def test_srte_bare_policy_step2():
    setup_testcase("Test (step 2): bare SR Policy should not be operational")

    for rname in ["rt1", "rt6"]:
        cmp_json_output_exact(
            rname,
            "show yang operational-data /frr-pathd:pathd pathd",
            "step2/show_operational_data.ref",
        )


def test_srte_add_candidate_check_operational_data_step2():
    setup_testcase(
        "Test (step 2): add single Candidate Path, SR Policy should be operational"
    )

    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        add_candidate_path(rname, endpoint, 100, "default")
        cmp_json_output(
            rname,
            "show yang operational-data /frr-pathd:pathd pathd",
            "step2/show_operational_data_with_candidate.ref",
        )


def test_srte_config_remove_candidate_check_operational_data_step2():
    setup_testcase(
        "Test (step 2): remove single Candidate Path, SR Policy should not be operational anymore"
    )

    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        delete_candidate_path(rname, endpoint, 100)
        cmp_json_output_exact(
            rname,
            "show yang operational-data /frr-pathd:pathd pathd",
            "step2/show_operational_data.ref",
        )


#
# Step 3
#
# Testing the Candidate Path selection
#
def test_srte_add_two_candidates_step3():
    setup_testcase("Test (step 3): second Candidate Path has higher Priority")

    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        for pref, cand_name in [("100", "first"), ("200", "second")]:
            add_candidate_path(rname, endpoint, pref, cand_name)
        cmp_json_output(
            rname,
            "show yang operational-data /frr-pathd:pathd pathd",
            "step3/show_operational_data_with_two_candidates.ref",
        )

    # cleanup
    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        for pref in ["100", "200"]:
            delete_candidate_path(rname, endpoint, pref)


def test_srte_add_two_candidates_with_reverse_priority_step3():
    setup_testcase("Test (step 3): second Candidate Path has lower Priority")

    # Use reversed priorities here
    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        for pref, cand_name in [("200", "first"), ("100", "second")]:
            add_candidate_path(rname, endpoint, pref, cand_name)
        cmp_json_output(
            rname,
            "show yang operational-data /frr-pathd:pathd pathd",
            "step3/show_operational_data_with_two_candidates.ref",
        )

    # cleanup
    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        for pref in ["100", "200"]:
            delete_candidate_path(rname, endpoint, pref)


def test_srte_remove_best_candidate_step3():
    setup_testcase("Test (step 3): delete the Candidate Path with higher priority")

    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        for pref, cand_name in [("100", "first"), ("200", "second")]:
            add_candidate_path(rname, endpoint, pref, cand_name)

    # Delete candidate with higher priority
    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        delete_candidate_path(rname, endpoint, 200)

    # Candidate with lower priority should get active now
    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        cmp_json_output(
            rname,
            "show yang operational-data /frr-pathd:pathd pathd",
            "step3/show_operational_data_with_single_candidate.ref",
        )
        # cleanup
        delete_candidate_path(rname, endpoint, 100)


#
# Step 4
#
# Checking MPLS table with a single SR Policy and a Candidate Path with different Segment Lists and other modifications
#
def test_srte_change_segment_list_check_mpls_table_step4():
    setup_testcase("Test (step 4): check MPLS table for changed Segment List")

    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        add_candidate_path(rname, endpoint, 100, "default")
        # now change the segment list name
        add_candidate_path(rname, endpoint, 100, "default", "test")
        cmp_json_output(rname, "show mpls table json", "step4/show_mpls_table.ref")
        delete_candidate_path(rname, endpoint, 100)


def test_srte_segment_list_add_segment_check_mpls_table_step4():
    setup_testcase(
        "Test (step 4): check MPLS table for added (then changed and finally deleted) segment"
    )

    add_candidate_path("rt1", "6.6.6.6", 100, "default", "test")

    # first add a new segment
    add_segment("rt1", "test", 25, 16050)
    cmp_json_output(
        "rt1", "show mpls table json", "step4/show_mpls_table_add_segment.ref"
    )

    # ... then change it ...
    add_segment("rt1", "test", 25, 16030)
    cmp_json_output(
        "rt1", "show mpls table json", "step4/show_mpls_table_change_segment.ref"
    )

    # ... and finally delete it
    delete_segment("rt1", "test", 25)
    cmp_json_output("rt1", "show mpls table json", "step4/show_mpls_table.ref")
    delete_candidate_path("rt1", "6.6.6.6", 100)


def test_srte_change_sl_priority_error_ted_check_mpls_table_step4():
    setup_testcase(
        "Test (step 4): check MPLS table keeps low prio segment list active when "
        "a higher prio segment list can't be resolved by the TED"
    )

    # "test"'s middle hop (index 20), replaced below with a real adjacency-SID
    # (NAI) segment resolved live against the TED. rt1's and rt6's own local
    # circuit is the eth-sw1 LAN, and IS-IS only emits the Local/Remote IP
    # Address TE sub-TLVs used for "nai adjacency" lookups on point-to-point
    # circuits (RFC 6119 SS3.2.3; see isis_mpls_te_circuit_ip_update() in
    # isisd/isis_te.c), so the adjacency segment instead targets an interior
    # point-to-point hop that's actually on each router's SPF path: rt2->rt4
    # for rt1's "test" list (rt1 -[node-SID]-> rt2 -[adjacency-SID]-> rt4
    # -[node-SID]-> rt6), and rt5->rt3 for rt6's.
    adjacency = {
        "rt1": ("10.0.2.2", "10.0.2.4"),
        "rt6": ("10.0.4.5", "10.0.4.3"),
    }

    for rname, endpoint in [("rt1", "6.6.6.6"), ("rt6", "1.1.1.1")]:
        # pathd can't validate a segment list against the TED unless the
        # TED is actually enabled and fed from IS-IS; isis_sr_te_topo1
        # otherwise never turns this on, since every other test in this
        # file only uses plain "mpls label" segments, which pathd never
        # checks against the TED at all (see SRTE_SEGMENT_NAI_TYPE_NONE
        # in srte_policy_update_ted_sid()).
        set_ted_import(rname, True)

        # Low priority candidate using the "default" segment list, which is
        # always resolvable since it stacks two real node-SID labels.
        add_candidate_path(rname, endpoint, 100, "default")
        # Higher priority candidate using the "test" segment list, whose
        # middle hop is about to become a TED-resolved adjacency-SID, so it
        # should be the one selected and programmed into the MPLS table.
        add_candidate_path(rname, endpoint, 200, "test", "test")

        src, dst = adjacency[rname]
        delete_segment(rname, "test", 20)
        add_segment_adj(rname, "test", 20, src, dst)

        cmp_json_output(rname, "show mpls table json", "step4/show_mpls_table_ted.ref")

        # Re-point the adjacency segment at addresses nobody in the topology
        # owns. pathd's TED lookup for a NAI adjacency segment can't find a
        # matching link, unlike a plain "mpls label" segment (which pathd
        # never validates against the TED at all), so this actually sets
        # F_SEGMENT_LIST_SID_CONFLICT on the "test" segment list.
        delete_segment(rname, "test", 20)
        add_segment_adj(rname, "test", 20, "10.0.99.1", "10.0.99.2")

        # The higher priority candidate can no longer resolve, so the policy
        # must fall back to keeping the lower priority "default" candidate
        # programmed instead of leaving the BSID unprogrammed (blackholed).
        cmp_json_output(
            rname, "show mpls table json", "step1/show_mpls_table_with_candidate.ref"
        )

        # Restore "test"'s original all-label form for any later test.
        delete_segment(rname, "test", 20)
        add_segment(rname, "test", 20, 16040 if rname == "rt1" else 16030)

        delete_candidate_path(rname, endpoint, 100)
        delete_candidate_path(rname, endpoint, 200)
        set_ted_import(rname, False)


def save_rt(routername, filename):
    save_filename = routername + "/" + filename
    tgen = get_topogen()
    router = tgen.gears[routername]

    config_output = router.vtysh_cmd("sh run")

    route_output_json = json.loads(router.vtysh_cmd("show ip route bgp json"))
    route_output = dump_json(route_output_json)

    f = open(save_filename, "w")
    f.write(config_output)
    f.write(route_output)
    f.close()


#
# Step 5
#
# Checking the nexthop using a single SR Policy and a Candidate Path with configured route-map
#
def test_srte_route_map_with_sr_policy_check_nextop_step5():
    setup_testcase(
        "Test (step 5): recursive nexthop learned through BGP neighbour should be aligned with SR Policy from route-map"
    )

    # (re-)build the SR Policy two times to ensure that reinstalling still works
    for _ in [1, 2]:
        cmp_json_output(
            "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_inactive_srte.ref"
        )

        delete_sr_policy("rt1", "6.6.6.6")
        cmp_json_output(
            "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_inactive_srte.ref"
        )

        create_sr_policy("rt1", "6.6.6.6", 1111)
        cmp_json_output(
            "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_inactive_srte.ref"
        )

        add_candidate_path("rt1", "6.6.6.6", 100, "default")
        cmp_json_output(
            "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_active_srte.ref"
        )

        delete_candidate_path("rt1", "6.6.6.6", 100)


def test_srte_route_map_sr_policy_vs_route_order_step5():
    setup_testcase(
        "Test (step 5): Config policy first, add route after and check route validity"
    )

    #
    # BGP route and route-map are already configured.
    # route-map sets color 1 on BGP routes

    # Developer: to force pause here
    # tgen = get_topogen()
    # tgen.mininet_cli()

    #
    # Configure policy/path
    #
    add_candidate_path("rt1", "6.6.6.6", 100, "default", "default", 1)

    #
    # Route should be valid
    #
    logger.info(
        "BGP route and route-map are already configured, SR candidate path added after. Route should be valid"
    )
    cmp_json_output(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_active_srte.ref"
    )

    #
    # shutdown/no-shutdown on BGP neighbor to delete/re-add BGP route
    #
    router_bgp_shutdown_neighbor("rt1", "6.6.6.6")
    router_bgp_no_shutdown_neighbor("rt1", "6.6.6.6")

    #
    # Route should be valid (but isn't)
    #
    logger.info(
        "After shutdown + no-shutdown neighbor. Route should be valid, but isn't"
    )
    cmp_json_output(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_active_srte.ref"
    )

    #
    # delete and re-add policy/path
    #
    delete_candidate_path("rt1", "6.6.6.6", 100, 1)
    add_candidate_path("rt1", "6.6.6.6", 100, "default", "default", 1)

    #
    # Route should be valid
    #
    logger.info("After re-add candidate path. Route should be valid")
    cmp_json_output(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_active_srte.ref"
    )

    # Developer: to force pause here
    # tgen = get_topogen()
    # tgen.mininet_cli()

    # clean up
    delete_candidate_path("rt1", "6.6.6.6", 100, 2)


def test_srte_route_map_sr_policy_vs_routemap_order_step5():
    setup_testcase(
        "Test (step 5): Config policy first, set route-map after and check route validity"
    )

    #
    # BGP route and route-map are already configured.
    # route-map sets color 1 on BGP routes
    #

    #
    # Configure policy/path
    #
    add_candidate_path("rt1", "6.6.6.6", 100, "default", "default", 1)

    #
    # Route should be valid
    #
    logger.info("After add candidate path. Route should be valid")
    cmp_json_output(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_active_srte.ref"
    )

    # Developer: to force pause here
    # tgen = get_topogen()
    # tgen.mininet_cli()

    #
    # change route-map color to someting else and back again
    #
    set_route_map_color("rt1", 2)
    logger.info("route-map color was set to 2")
    # show_running_cfg("rt1")
    # 220625 nexthop no longer becomes empty. Colored routes without
    # matching SR policies now fall back to their non-colored equivalent
    # nexthops. So the route to 9.9.9.9/32 will now be valid, but with
    # different nexthop values.
    logger.info("now route table will lose policy-mapped route")
    cmp_json_output_doesnt(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_active_srte.ref"
    )
    set_route_map_color("rt1", 1)
    logger.info("route-map color was set to 1")
    # show_running_cfg("rt1")

    #
    # Route should be valid (but isn't)
    #
    logger.info("After change route-map color. Route should be valid, but isn't")
    cmp_json_output(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_active_srte.ref"
    )

    #
    # delete and re-add policy/path
    #
    delete_candidate_path("rt1", "6.6.6.6", 100, 1)
    add_candidate_path("rt1", "6.6.6.6", 100, "default", "default", 1)

    #
    # Route should be valid
    #
    logger.info("After delete/re-add candidate path. Route should be valid")
    cmp_json_output(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_active_srte.ref"
    )

    # Developer: force pause
    # tgen = get_topogen()
    # tgen.mininet_cli()

    # clean up
    delete_candidate_path("rt1", "6.6.6.6", 100, 2)


def test_srte_route_map_with_sr_policy_reinstall_prefix_sid_check_nextop_step5():
    setup_testcase(
        "Test (step 5): remove and re-install prefix SID on fist path element and check SR Policy activity"
    )

    # first add a candidate path so the SR Policy is active
    add_candidate_path("rt1", "6.6.6.6", 100, "default")
    cmp_json_output(
        "rt1",
        "show yang operational-data /frr-pathd:pathd pathd",
        "step5/show_operational_data_active.ref",
    )

    # delete prefix SID from first element of the configured path and check
    # if the SR Policy is inactive since the label can't be resolved anymore
    delete_prefix_sid("rt5", "5.5.5.5/32")
    cmp_json_output(
        "rt1",
        "show yang operational-data /frr-pathd:pathd pathd",
        "step5/show_operational_data_inactive.ref",
    )
    cmp_json_output(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_inactive_srte.ref"
    )
    # zebra freed the LSP of the first label: the binding SID is withdrawn
    cmp_json_output_doesnt(
        "rt1", "show mpls table json", "step5/show_mpls_table_bsid.ref"
    )

    # re-create the prefix SID and check if the SR Policy is active
    create_prefix_sid("rt5", "5.5.5.5/32", 50)
    cmp_json_output(
        "rt1",
        "show yang operational-data /frr-pathd:pathd pathd",
        "step5/show_operational_data_active.ref",
    )
    cmp_json_output(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_active_srte.ref"
    )
    cmp_json_output("rt1", "show mpls table json", "step5/show_mpls_table_bsid.ref")


#
# Step 6
#
# Checking the color received in a color extended community
#
def test_srte_color_extended_community_step6():
    setup_testcase(
        "Test (step 6): color received in a color extended community steers the route"
    )

    tgen = get_topogen()
    delete_candidate_path("rt1", "6.6.6.6", 100)

    tgen.gears["rt1"].vtysh_cmd(
        """
        configure terminal
         route-map SET_SR_POLICY permit 10
          no set sr-te color
        """
    )
    logger.info("Without any color, the route should have no color")
    cmp_json_output_doesnt(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_inactive_srte.ref"
    )

    tgen.gears["rt6"].vtysh_cmd(
        """
        configure terminal
         route-map COLOR permit 10
          set extcommunity color 00:1
         exit
         router bgp 1
          address-family ipv4 unicast
           neighbor 1.1.1.1 route-map COLOR out
        """
    )

    logger.info("Without SR policy, the route should have the received color")
    cmp_json_output(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_inactive_srte.ref"
    )

    add_candidate_path("rt1", "6.6.6.6", 100, "default")
    logger.info("With an SR policy of this color, the route should be steered")
    cmp_json_output(
        "rt1", "show ip route bgp json", "step5/show_ip_route_bgp_active_srte.ref"
    )

    delete_candidate_path("rt1", "6.6.6.6", 100)
    tgen.gears["rt6"].vtysh_cmd(
        """
        configure terminal
         router bgp 1
          address-family ipv4 unicast
           no neighbor 1.1.1.1 route-map COLOR out
          exit-address-family
         exit
         no route-map COLOR
        """
    )
    set_route_map_color("rt1", 1)


#
# Step 7
#
# Checking a colored L3VPN route imported in a VRF, when the SR Policy
# of its color comes up and goes down after the route is installed
#
def test_srte_l3vpn_vrf_route_follows_sr_policy_step7():
    setup_testcase(
        "Test (step 7): colored L3VPN route imported in a VRF follows the SR Policy state"
    )

    tgen = get_topogen()

    @retry(retry_timeout=60)
    def check_vrf_route_labels(expected_labels):
        output = tgen.gears["rt1"].vtysh_cmd(
            "show ip route vrf vrf1 10.200.0.0/24 json", isjson=True
        )
        routes = output.get("10.200.0.0/24")
        if not routes:
            return "10.200.0.0/24 not found in vrf1"
        nexthops = routes[0].get("nexthops", [])
        if not any(nh.get("srteColor") == 1 for nh in nexthops):
            return "no nexthop with SR-TE color 1: {}".format(nexthops)
        # the last label is the VPN label, allocated by rt6
        labels = [nh["labels"][:-1] for nh in nexthops if nh.get("fib")]
        if not labels or any(label != expected_labels for label in labels):
            return "expected labels {} before the VPN label, got {}".format(
                expected_labels, labels
            )
        return True

    for rname in ["rt1", "rt6"]:
        tgen.net[rname].cmd("ip link add vrf1 type vrf table 1001")
        tgen.net[rname].cmd("ip link set vrf1 up")

    tgen.gears["rt6"].vtysh_cmd(
        """
        configure terminal
         router bgp 1
          address-family ipv4 vpn
           neighbor 1.1.1.1 activate
          exit-address-family
         exit
         router bgp 1 vrf vrf1
          no bgp network import-check
          address-family ipv4 unicast
           network 10.200.0.0/24
           label vpn export auto
           rd vpn export 6:1
           rt vpn both 52:100
           export vpn
           import vpn
          exit-address-family
        """
    )
    tgen.gears["rt1"].vtysh_cmd(
        """
        configure terminal
         router bgp 1
          address-family ipv4 vpn
           neighbor 6.6.6.6 activate
           neighbor 6.6.6.6 route-map SET_SR_POLICY in
          exit-address-family
         exit
         router bgp 1 vrf vrf1
          address-family ipv4 unicast
           rd vpn export 1:1
           rt vpn both 52:100
           export vpn
           import vpn
          exit-address-family
        """
    )

    logger.info("Without SR Policy, the VRF route should use the IGP path")
    result = check_vrf_route_labels([16060])
    assert result is True, result

    add_candidate_path("rt1", "6.6.6.6", 100, "default")
    logger.info("With the SR Policy up, the VRF route should use its segment list")
    result = check_vrf_route_labels([16050, 16060])
    assert result is True, result

    delete_candidate_path("rt1", "6.6.6.6", 100)
    logger.info("With the SR Policy down, the VRF route should use the IGP path")
    result = check_vrf_route_labels([16060])
    assert result is True, result

    tgen.gears["rt1"].vtysh_cmd(
        """
        configure terminal
         no router bgp 1 vrf vrf1
         router bgp 1
          address-family ipv4 vpn
           no neighbor 6.6.6.6 route-map SET_SR_POLICY in
           no neighbor 6.6.6.6 activate
        """
    )
    tgen.gears["rt6"].vtysh_cmd(
        """
        configure terminal
         no router bgp 1 vrf vrf1
         router bgp 1
          address-family ipv4 vpn
           no neighbor 1.1.1.1 activate
        """
    )
    for rname in ["rt1", "rt6"]:
        tgen.net[rname].cmd("ip link del vrf1")


#
# Step 8
#
# Checking the MPLS table with segments given by a prefix and an interface
# ID, which pathd resolves in the TED to the Adj-SID of the link: an IPv4
# prefix (type E) gives the IPv4 Adj-SID of the IPv4 edge, an IPv6 prefix
# (type G) the IPv6 Adj-SID of the IPv6 unicast topology edge. The rt4-rt6
# link has no global IPv6 address, so the latter edge is only known by its
# Link Local/Remote Identifiers, its node and its topology
#
def test_srte_prefix_iface_segment_check_mpls_table_step8():
    tgen = setup_testcase(
        "Test (step 8): check MPLS table for prefix and interface ID segments"
    )

    def _get_rt4_eth_rt6_link_identifier_and_adj_sid():
        output = tgen.gears["rt1"].vtysh_cmd(
            "show isis mpls-te database edge 10.0.7.4 json", isjson=True
        )
        iface_id = output.get("edge-attributes", {}).get("local-identifier")
        adj_sids = output.get("segment-routing", [])
        if iface_id is None or not adj_sids:
            return None
        return iface_id, adj_sids[0]["adj-sid"]

    def _get_rt4_eth_rt6_ipv6_adj_sid():
        output = tgen.gears["rt4"].vtysh_cmd("show mpls table json", isjson=True)
        for label, entry in output.items():
            nexthops = entry.get("nexthops", [])
            # skip the Prefix-SIDs of the SRGB
            if 16000 <= int(label) <= 23999 or len(nexthops) != 1:
                continue
            nexthop = nexthops[0]
            if (
                nexthop.get("type") == "SR (IS-IS)"
                and nexthop.get("interface") == "eth-rt6"
                and nexthop.get("outLabel") == 3
                and ":" in nexthop.get("nexthop", "")
            ):
                return int(label)
        return None

    def _check_rt1_bsid_label_stack(expected):
        output = tgen.gears["rt1"].vtysh_cmd("show mpls table json", isjson=True)
        nexthops = output.get("1111", {}).get("nexthops", [])
        stacks = [nexthop.get("outLabelStack") for nexthop in nexthops]
        if expected not in stacks:
            return "binding SID 1111 label stacks {}, expected {}".format(
                stacks, expected
            )
        return None

    def configure_iface_segment(prefix, iface_id):
        tgen.gears["rt1"].vtysh_cmd(
            """
            configure terminal
             segment-routing
              traffic-eng
               segment-list iface
                index 10 mpls label 16040
                index 20 nai prefix {} iface {}
            """.format(
                prefix, iface_id
            )
        )

    tgen.gears["rt4"].vtysh_cmd(
        """
        configure terminal
         interface eth-rt6
          isis mpls-te link-identifiers
        """
    )
    set_ted_import("rt1", True)
    try:
        _, result = topotest.run_and_expect_type(
            _get_rt4_eth_rt6_link_identifier_and_adj_sid, tuple, count=30, wait=2
        )
        assert isinstance(
            result, tuple
        ), "rt4 eth-rt6 edge has no local identifier or Adj-SID"
        iface_id, adj_sid = result

        _, adj_sid6 = topotest.run_and_expect_type(
            _get_rt4_eth_rt6_ipv6_adj_sid, int, count=30, wait=2
        )
        assert isinstance(adj_sid6, int), "rt4 has no IPv6 Adj-SID on eth-rt6"

        # rt1 -[node-SID]-> rt4 -[IPv4 Adj-SID of eth-rt6]-> rt6
        configure_iface_segment("4.4.4.4/32", iface_id)
        add_candidate_path("rt1", "6.6.6.6", 100, "iface", "iface")

        test_func = partial(_check_rt1_bsid_label_stack, [16040, adj_sid])
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=2)
        assert result is None, result

        # rt1 -[node-SID]-> rt4 -[IPv6 Adj-SID of eth-rt6]-> rt6
        configure_iface_segment("2001:db8:1000::4/128", iface_id)

        test_func = partial(_check_rt1_bsid_label_stack, [16040, adj_sid6])
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=2)
        assert result is None, result
    finally:
        delete_candidate_path("rt1", "6.6.6.6", 100)
        tgen.gears["rt1"].vtysh_cmd(
            """
            configure terminal
             segment-routing
              traffic-eng
               no segment-list iface
            """
        )
        set_ted_import("rt1", False)
        tgen.gears["rt4"].vtysh_cmd(
            """
            configure terminal
             interface eth-rt6
              no isis mpls-te link-identifiers
            """
        )


#
# Step 9
#
# Checking the MPLS table with segments given by a prefix and an algorithm,
# which pathd resolves in the TED to the Prefix-SID of the prefix: the index
# advertised by IS-IS is converted to a label with the SRGB of its node
#
def test_srte_prefix_segment_check_mpls_table_step9():
    tgen = setup_testcase("Test (step 9): check MPLS table for prefix segments")

    def _check_rt1_bsid_label_stack(bsid, expected):
        output = tgen.gears["rt1"].vtysh_cmd("show mpls table json", isjson=True)
        nexthops = output.get(str(bsid), {}).get("nexthops", [])
        stacks = [nexthop.get("outLabelStack") for nexthop in nexthops]
        if expected not in stacks:
            return "binding SID {} label stacks {}, expected {}".format(
                bsid, stacks, expected
            )
        return None

    def _check_rt1_bsid_not_installed(bsid):
        output = tgen.gears["rt1"].vtysh_cmd("show mpls table json", isjson=True)
        if str(bsid) in output:
            return "binding SID {} installed: {}".format(bsid, output[str(bsid)])
        return None

    def configure_rt6_srgb(lower_bound, upper_bound):
        tgen.gears["rt6"].vtysh_cmd(
            """
            configure terminal
             router isis 1
              segment-routing global-block {} {}
            """.format(
                lower_bound, upper_bound
            )
        )

    def configure_prefix_segments(rt4_prefix, rt6_prefix):
        tgen.gears["rt1"].vtysh_cmd(
            """
            configure terminal
             segment-routing
              traffic-eng
               segment-list prefix_sid
                index 10 nai prefix {} algorithm 0
                index 20 nai prefix {} algorithm 0
            """.format(
                rt4_prefix, rt6_prefix
            )
        )

    set_ted_import("rt1", True)
    try:
        # rt1 -[node-SID index 40]-> rt4 -[node-SID index 60]-> rt6
        configure_prefix_segments("4.4.4.4/32", "6.6.6.6/32")
        add_candidate_path("rt1", "6.6.6.6", 100, "prefix_sid", "prefix_sid")

        test_func = partial(_check_rt1_bsid_label_stack, 1111, [16040, 16060])
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=2)
        assert result is None, result

        # zebra resolves a binding SID only with a first label of the
        # family of the endpoint: the IPv6 segments go to an IPv6 endpoint
        delete_candidate_path("rt1", "6.6.6.6", 100)
        # rt1 -[node-SID index 41]-> rt4 -[node-SID index 61]-> rt6
        configure_prefix_segments("2001:db8:1000::4/128", "2001:db8:1000::6/128")
        tgen.gears["rt1"].vtysh_cmd(
            """
            configure terminal
             segment-routing
              traffic-eng
               policy color 1 endpoint 2001:db8:1000::6
                name prefix_sid_ipv6
                binding-sid 2222
            """
        )
        add_candidate_path("rt1", "2001:db8:1000::6", 100, "prefix_sid", "prefix_sid")

        test_func = partial(_check_rt1_bsid_label_stack, 2222, [16041, 16061])
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=2)
        assert result is None, result

        # The label of an index depends on the SRGB of the node that looks
        # it up, which pathd does not know: with another SRGB on rt6, the
        # indexes are not converted
        configure_rt6_srgb(24000, 31999)

        test_func = partial(_check_rt1_bsid_not_installed, 2222)
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=2)
        assert result is None, result

        configure_rt6_srgb(16000, 23999)

        test_func = partial(_check_rt1_bsid_label_stack, 2222, [16041, 16061])
        _, result = topotest.run_and_expect(test_func, None, count=30, wait=2)
        assert result is None, result
    finally:
        configure_rt6_srgb(16000, 23999)
        delete_candidate_path("rt1", "6.6.6.6", 100)
        delete_sr_policy("rt1", "2001:db8:1000::6")
        tgen.gears["rt1"].vtysh_cmd(
            """
            configure terminal
             segment-routing
              traffic-eng
               no segment-list prefix_sid
            """
        )
        set_ted_import("rt1", False)


# Step 10: the binding SID labels pathd reserves in zebra's label manager
def pathd_label_chunks(rname):
    "The label chunks zebra's label manager holds for pathd"
    router = get_topogen().gears[rname]
    output = router.vtysh_cmd("show debugging label-table json", isjson=True)
    return sorted(
        (chunk["start"], chunk["end"])
        for chunk in output["chunks"]
        if chunk["protocol"] == "srte"
    )


def log_count(rname, daemon, text):
    "How many times a daemon's log has the given text"
    path = os.path.join(get_topogen().logdir, rname, daemon + ".log")
    with open(path) as log:
        return log.read().count(text)


def test_srte_binding_sid_label_step10():
    setup_testcase("Test (step 10): binding SID labels are reserved and released")

    rname = "rt1"
    endpoint = "6.6.6.6"
    bsid = 2222
    chunks = pathd_label_chunks(rname)
    zebra_errors = log_count(rname, "zebra", "Label chunk not released")
    pathd_errors = log_count(rname, "pathd", "error releasing label range")

    create_sr_policy(rname, endpoint, color=2, name="no-bsid")
    delete_sr_policy(rname, endpoint, color=2)

    create_sr_policy(rname, endpoint, bsid, color=2, name="bsid")
    expected = sorted(chunks + [(bsid, bsid)])
    test_func = partial(pathd_label_chunks, rname)
    _, result = topotest.run_and_expect(test_func, expected, count=120, wait=0.5)
    assert result == expected, "binding SID label not reserved: {}".format(result)

    delete_sr_policy(rname, endpoint, color=2)
    _, result = topotest.run_and_expect(test_func, chunks, count=120, wait=0.5)
    assert result == chunks, "binding SID label not released: {}".format(result)

    assert log_count(rname, "zebra", "Label chunk not released") == zebra_errors
    assert log_count(rname, "pathd", "error releasing label range") == pathd_errors

    create_sr_policy(rname, endpoint, bsid, color=2, name="bsid")
    output = create_sr_policy(rname, endpoint, bsid, color=3, name="bsid-taken")
    delete_sr_policy(rname, endpoint, color=3)
    delete_sr_policy(rname, endpoint, color=2)
    assert "Failed to allocate label for {}.".format(bsid) in output, output


# Memory leak test template
def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
