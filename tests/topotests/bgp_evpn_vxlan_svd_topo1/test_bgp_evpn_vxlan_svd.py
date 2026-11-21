#!/usr/bin/env python

#
# test_bgp_evpn_vxlan_svd.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2020 NVIDIA Corporation
#
# Permission to use, copy, modify, and/or distribute this software
# for any purpose with or without fee is hereby granted, provided
# that the above copyright notice and this permission notice appear
# in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NETDEF DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NETDEF BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
# DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
# WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
# ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE
# OF THIS SOFTWARE.
#

"""
test_bgp_evpn_vxlan.py: Test VXLAN EVPN MAC and route signalling over BGP
using Single Vxlan Device Configurtion
"""

import os
import sys
import json
from functools import partial
from time import sleep
import pytest

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.checkping import check_ping, generate_neighbor
from lib.kernel_interfaces import (
    interface_add_address,
    interface_add_metadata_tunnel,
    interface_delete,
    interface_delete_address,
    interface_index,
    interface_set_up,
)
from lib.kernel_routes import (
    kernel_nexthop_add_tunnel,
    kernel_nexthop_delete,
    kernel_nexthop_group_add,
    kernel_nexthops,
    kernel_route_add_nhid,
    kernel_route_add_tunnel,
    kernel_route_delete,
    kernel_routes_for_prefix,
)
from lib.evpn import (
    add_svd_vlan_vni_mapping,
    del_svd_vlan_vni_mapping,
    evpn_add_svd_svi,
    evpn_del_svd_svi,
    evpn_check_vni_macs_present,
    evpn_get_kernel_neigh,
    evpn_ip_learn_test,
    evpn_mac_learn_test,
    evpn_mac_test_local_remote,
    evpn_plumb_svd_l3vni,
    evpn_show_vni_json_elide_ifindex,
    evpn_verify_bgp_vrf_absent,
    evpn_verify_bgp_vrf_l3vni,
    evpn_verify_l3vni_nexthops,
    evpn_verify_l3vni_rmacs,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import (
    apply_raw_config,
    add_static_neighbor,
    cleanup_steps,
    create_address_on_interface,
    create_debug_log_config,
    configure_vxlan,
    delete_static_neighbor,
    reset_config_on_routers,
    required_linux_kernel_version,
    save_initial_config_on_routers,
    shutdown_bringup_interface_in_kernel,
)

# Required to instantiate the topology builder class.

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.ospfd]


def build_topo(tgen):
    "Build function"

    # This function only purpose is to define allocation and relationship
    # between routers, switches and hosts.
    #
    #
    # Create routers
    tgen.add_router("P1")
    tgen.add_router("PE1")
    tgen.add_router("PE2")
    tgen.add_router("host1")
    tgen.add_router("host2")

    # Host1-PE1
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["host1"])
    switch.add_link(tgen.gears["PE1"])

    # PE1-P1
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["PE1"])
    switch.add_link(tgen.gears["P1"])

    # P1-PE2
    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["P1"])
    switch.add_link(tgen.gears["PE2"])

    # PE2-host2
    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["PE2"])
    switch.add_link(tgen.gears["host2"])


def setup_pe_router(tgen, pe_name, tunnel_local_ip, svi_ip, intf):
    pe = tgen.gears[pe_name]

    # configure vlan aware bridge
    pe.run("ip link add name bridge type bridge stp_state 0")
    pe.run("ip link set dev bridge type bridge vlan_filtering 1")
    pe.run("bridge vlan add vid 1 dev bridge self")
    if pe_name == "PE1":
        pe.run("ip link set dev bridge address 44:00:00:ff:ff:01")
    if pe_name == "PE2":
        pe.run("ip link set dev bridge address 44:20:00:ff:ff:01")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, "bridge", True)

    # setup svi
    pe.run("ip link add link bridge name vlan1 type vlan id 1 protocol 802.1q")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, "vlan1", True)
    create_address_on_interface(tgen, pe_name, "vlan1", svi_ip)
    pe.run("/sbin/sysctl net.ipv4.conf.vlan1.arp_accept=1")

    # setup single vxlan device
    pe.run(
        "ip link add dev vxlan0 type vxlan dstport 4789 local {0} nolearning external".format(
            tunnel_local_ip
        )
    )
    pe.run("ip link set dev vxlan0 master bridge")
    pe.run("bridge link set dev vxlan0 vlan_tunnel on")
    pe.run("bridge link set dev vxlan0 neigh_suppress on")
    pe.run("bridge link set dev vxlan0 learning off")
    pe.run("bridge vlan add dev vxlan0 vid 1")
    pe.run("bridge vlan add dev vxlan0 vid 1 tunnel_info id 101")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, "vxlan0", True)

    # VRF creation
    pe.run("ip link add vrf-purple type vrf table 1003")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, "vrf-purple", True)
    if pe_name == "PE1":
        pe.run("ip link add vrf-blue type vrf table 1002")
        shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, "vrf-blue", True)
        create_address_on_interface(tgen, pe_name, "vrf-blue", "27.2.0.85/32")
        create_address_on_interface(tgen, pe_name, "vrf-purple", "27.3.0.85/32")
    if pe_name == "PE2":
        pe.run("ip link add vrf-blue type vrf table 2400")
        shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, "vrf-blue", True)

    # setup PE interface
    pe.run("ip link set dev {0}-{1} master bridge".format(pe_name, intf))
    pe.run("bridge vlan del vid 1 dev {0}-{1}".format(pe_name, intf))
    pe.run("bridge vlan del vid 1 untagged pvid dev {0}-{1}".format(pe_name, intf))
    pe.run("bridge vlan add vid 1 dev {0}-{1}".format(pe_name, intf))
    pe.run("bridge vlan add vid 1 pvid untagged dev {0}-{1}".format(pe_name, intf))

    # L3VNI 100
    pe.run("ip link add vrf-red type vrf table 1400")
    pe.run("ip link add link bridge name vlan100 type vlan id 100 protocol 802.1q")
    pe.run("ip link set dev vlan100 master vrf-blue")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, "vlan100", True)
    pe.run("bridge vlan add vid 100 dev bridge self")
    pe.run("bridge vlan add dev vxlan0 vid 100")
    pe.run("bridge vlan add dev vxlan0 vid 100 tunnel_info id 100")

    # L3VNI 4000
    pe.run("ip link add link bridge name vlan400 type vlan id 400 protocol 802.1q")
    pe.run("ip link set dev vlan400 master vrf-purple")
    shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, "vlan400", True)
    pe.run("bridge vlan add vid 400 dev bridge self")
    pe.run("bridge vlan add dev vxlan0 vid 400")
    pe.run("bridge vlan add dev vxlan0 vid 400 tunnel_info id 4000")

    # add a vrf for testing DVNI
    if pe_name == "PE2":
        pe.run("ip link add link bridge name vlan300 type vlan id 300 protocol 802.1q")
        pe.run("ip link set dev vlan300 master vrf-blue")
        shutdown_bringup_interface_in_kernel(pe.tgen, pe.name, "vlan300", True)
        pe.run("bridge vlan add vid 300 dev bridge self")
        pe.run("bridge vlan add dev vxlan0 vid 300")
        pe.run("bridge vlan add dev vxlan0 vid 300 tunnel_info id 300")


def setup_p_router(tgen, p_name):
    p1 = tgen.gears[p_name]
    p1.run("sysctl -w net.ipv4.ip_forward=1")


def setup_module(mod):
    "Sets up the pytest environment"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    result = required_linux_kernel_version("5.7")
    if result is not True:
        pytest.skip("Kernel requirements are not met, kernel version should be >= 5.7")

    # This function initiates the topology build with Topogen...
    tgen = Topogen(build_topo, mod.__name__)

    # ... and here it calls Mininet initialization functions.
    tgen.start_topology()

    setup_pe_router(tgen, "PE1", "10.10.10.10", "10.10.1.1/24", "eth0")
    setup_pe_router(tgen, "PE2", "10.30.30.30", "10.10.1.3/24", "eth1")
    setup_p_router(tgen, "P1")

    # This is a sample of configuration loading.
    router_list = tgen.routers()

    # For all registred routers, load the zebra configuration file
    for rname, router in router_list.items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "{}/zebra.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_OSPF, os.path.join(CWD, "{}/ospfd.conf".format(rname))
        )
        router.load_config(
            TopoRouter.RD_BGP, os.path.join(CWD, "{}/bgpd.conf".format(rname))
        )

    # After loading the configurations, this function loads configured daemons.
    tgen.start_router()


def teardown_module(mod):
    "Teardown the pytest environment"
    tgen = get_topogen()

    # tgen.mininet_cli()
    # This function tears down the whole topology.
    tgen.stop_topology()


def show_bgp_l2vpn_evpn_route_type_prefix_json(pe, expected):
    output_json = pe.vtysh_cmd(
        "show bgp l2vpn evpn route type prefix json", isjson=True
    )

    return topotest.json_cmp(output_json, expected)


def check_flood_entry_present(pe, vni, vtep):
    if not topotest.iproute2_is_fdb_get_capable():
        return None

    output = pe.run(
        "bridge fdb get 00:00:00:00:00:00 dev vxlan0 vni {} self".format(vni)
    )

    if str(vtep) not in output:
        return output

    return None


def test_pe1_converge_evpn():
    "Wait for protocol convergence"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["PE1"]
    json_file = "{}/{}/evpn.vni.json".format(CWD, pe1.name)
    expected = json.loads(open(json_file).read())

    test_func = partial(evpn_show_vni_json_elide_ifindex, pe1, 101, expected)
    _, result = topotest.run_and_expect(test_func, None, count=45, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(pe1.name)

    # Let's ensure that the hosts have actually tried talking to
    # each other.  Otherwise under certain startup conditions
    # they may not actually do any l2 arp'ing and as such
    # the bridges won't know about the hosts on their networks
    generate_neighbor("host1", "10.10.1.56")
    generate_neighbor("host2", "10.10.1.55")

    test_func = partial(
        evpn_check_vni_macs_present,
        tgen,
        pe1,
        101,
        (("host1", "host1-eth0"), ("host2", "host2-eth0")),
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    if result:
        logger.warning("%s", result)
        assert None, '"{}" missing expected MACs'.format(pe1.name)

    vtep = "10.30.30.30"
    test_func = partial(check_flood_entry_present, pe1, 101, vtep)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = '"{}" Flood FDB Entry for VTEP {} not found'.format(pe1.name, vtep)
    assert result is None, assertmsg


def test_pe2_converge_evpn():
    "Wait for protocol convergence"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe2 = tgen.gears["PE2"]
    json_file = "{}/{}/evpn.vni.json".format(CWD, pe2.name)
    expected = json.loads(open(json_file).read())

    test_func = partial(evpn_show_vni_json_elide_ifindex, pe2, 101, expected)
    _, result = topotest.run_and_expect(test_func, None, count=45, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(pe2.name)
    assert result is None, assertmsg

    test_func = partial(
        evpn_check_vni_macs_present,
        tgen,
        pe2,
        101,
        (("host1", "host1-eth0"), ("host2", "host2-eth0")),
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    if result:
        logger.warning("%s", result)
        assert None, '"{}" missing expected MACs'.format(pe2.name)

    vtep = "10.10.10.10"
    test_func = partial(check_flood_entry_present, pe2, 101, vtep)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = '"{}" Flood FDB Entry for VTEP {} not found'.format(pe2.name, vtep)
    assert result is None, assertmsg


def show_interface_vxlan0_json(pe, expected):
    output_json = pe.vtysh_cmd("show interface vxlan0 json", isjson=True)
    return topotest.json_cmp(output_json, expected)


def test_svd_vxlan_interface_json():
    "Verify SVD vxlan0 JSON output on PE1 contains vxlanId with per-VNI entries"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["PE1"]
    json_file = "{}/{}/show_intf_vxlan0.json".format(CWD, pe1.name)
    expected = json.loads(open(json_file).read())

    test_func = partial(show_interface_vxlan0_json, pe1, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)

    output_json = pe1.vtysh_cmd("show interface vxlan0 json", isjson=True)
    logger.info(
        "PE1 show interface vxlan0 json:\n%s", json.dumps(output_json, indent=2)
    )

    assertmsg = '"{}" show interface vxlan0 json output mismatch'.format(pe1.name)
    assert result is None, assertmsg


def test_svd_vxlan_interface_vty():
    "Verify SVD vxlan0 VTY output on PE1 shows VTEP IP and per-VNI info"

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["PE1"]
    output = pe1.vtysh_cmd("show interface vxlan0")
    logger.info("PE1 show interface vxlan0:\n%s", output)

    expected_strings = [
        "VTEP IP: 10.10.10.10",
        "VxLAN Id 101",
        "Access VLAN Id 1",
        "VxLAN Id 100",
        "Access VLAN Id 100",
        "VxLAN Id 4000",
        "Access VLAN Id 400",
        "Master interface: bridge",
    ]

    for s in expected_strings:
        assert (
            s in output
        ), '"{}" show interface vxlan0 missing "{}"\nFull output:\n{}'.format(
            pe1.name, s, output
        )


def test_learning_pe1():
    "test MAC learning on PE1"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    host1 = tgen.gears["host1"]
    pe1 = tgen.gears["PE1"]
    evpn_mac_learn_test(host1, pe1)


def test_learning_pe2():
    "test MAC learning on PE2"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    host2 = tgen.gears["host2"]
    pe2 = tgen.gears["PE2"]
    evpn_mac_learn_test(host2, pe2)


def test_local_remote_mac_pe1():
    "Test MAC transfer PE1 local and PE2 remote"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["PE1"]
    pe2 = tgen.gears["PE2"]
    evpn_mac_test_local_remote(pe1, pe2, skip_missing_remote_vni=True)


def test_local_remote_mac_pe2():
    "Test MAC transfer PE2 local and PE1 remote"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["PE1"]
    pe2 = tgen.gears["PE2"]
    evpn_mac_test_local_remote(pe2, pe1, skip_missing_remote_vni=True)


def test_ip_pe1_learn():
    "run the IP learn test for PE1"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    host1 = tgen.gears["host1"]
    pe1 = tgen.gears["PE1"]
    pe2 = tgen.gears["PE2"]
    # pe2.vtysh_cmd("debug zebra vxlan")
    # pe2.vtysh_cmd("debug zebra kernel")
    # lets populate that arp cache
    generate_neighbor("host1", "10.10.1.1")
    evpn_ip_learn_test(tgen, host1, pe1, pe2, "10.10.1.55")
    # tgen.mininet_cli()


def test_ip_pe2_learn():
    "run the IP learn test for PE2"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    host2 = tgen.gears["host2"]
    pe1 = tgen.gears["PE1"]
    pe2 = tgen.gears["PE2"]
    # pe1.vtysh_cmd("debug zebra vxlan")
    # pe1.vtysh_cmd("debug zebra kernel")
    # lets populate that arp cache
    generate_neighbor("host2", "10.10.1.3")
    evpn_ip_learn_test(tgen, host2, pe2, pe1, "10.10.1.56")
    # tgen.mininet_cli()


def show_dvni_route(pe, vni, prefix, vrf):
    output = pe.vtysh_cmd("show ip route vrf {} {}".format(vrf, prefix))

    if str(vni) not in output:
        return output

    output = pe.run("ip route show vrf {} {}".format(vrf, prefix))

    if str(vni) not in output:
        return output

    return None


def test_dvni():
    "test Downstream VNI works as expected importing into PE1"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["PE1"]

    prefix = "4.4.4.1/32"
    test_func = partial(show_dvni_route, pe1, 300, prefix, "vrf-red")
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assertmsg = '"{}" DVNI route {} not found'.format(pe1.name, prefix)
    assert result is None, assertmsg
    # tgen.mininet_cli()


def test_pe_advertise_aggr_evpn_route():
    "BGP advertise aggregated Type-5 prefix route"

    tgen = get_topogen()
    # Don't run this test if we have any failure.
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Checking BGP EVPN route contains non-aggregate prefixes")
    pe1 = tgen.gears["PE1"]
    json_file = "{}/{}/bgp.evpn.route.prefix.before.json".format(CWD, pe1.name)
    expected = json.loads(open(json_file).read())

    test_func = partial(show_bgp_l2vpn_evpn_route_type_prefix_json, pe1, expected)
    _, result = topotest.run_and_expect(test_func, None, count=45, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(pe1.name)
    assert result is None, assertmsg

    logger.info("Configure BGP aggregate-address summary-only under ipv4-unicast")
    pe1.cmd(
        'vtysh -c "config t" -c "router bgp 65000 vrf vrf-purple" '
        + ' -c "address-family ipv4 unicast" '
        + ' -c "aggregate-address 10.27.0.0/16 summary-only" '
    )

    logger.info("Checking BGP EVPN route contains aggregated prefix")
    pe1 = tgen.gears["PE1"]
    json_file = "{}/{}/bgp.evpn.route.prefix.after.json".format(CWD, pe1.name)
    expected = json.loads(open(json_file).read())

    test_func = partial(show_bgp_l2vpn_evpn_route_type_prefix_json, pe1, expected)
    _, result = topotest.run_and_expect(test_func, None, count=45, wait=1)
    assertmsg = '"{}" JSON output mismatches'.format(pe1.name)
    assert result is None, assertmsg


def test_unchanged_svd_l3_mapping_keeps_state():
    """An unrelated SVD mapping must not bounce an operational L3VNI."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1 = tgen.gears["PE1"]
    result = create_debug_log_config(
        tgen, {"PE1": {"debug": {"enable": {"zebra": ["debug zebra vxlan"]}}}}
    )
    assert result is True, result
    mapping_added = False
    try:
        # Both PEs already have vlan400 on their SVD and in vrf-purple.
        # Originate a peer type-5 route so PE1 has an RMAC and next hop
        # whose state must survive the mapping-table refresh.
        result = apply_raw_config(
            tgen,
            {
                "PE2": {
                    "raw_config": [
                        "vrf vrf-purple",
                        "vni 4000",
                        "exit-vrf",
                        "router bgp 65000 vrf vrf-purple",
                        "bgp router-id 10.30.30.30",
                        "no bgp network import-check",
                        "address-family ipv4 unicast",
                        "network 203.0.113.2/32",
                        "exit-address-family",
                        "address-family l2vpn evpn",
                        "advertise ipv4 unicast",
                        "exit-address-family",
                    ]
                }
            },
        )
        assert result is True, result

        def l3_state():
            checks = (
                partial(
                    evpn_show_vni_json_elide_ifindex,
                    pe1,
                    4000,
                    {
                        "vni": 4000,
                        "type": "L3",
                        "state": "Up",
                        "tenantVrf": "vrf-purple",
                    },
                ),
                partial(evpn_verify_l3vni_nexthops, pe1, [4000], ["10.30.30.30"]),
                partial(evpn_verify_l3vni_rmacs, pe1, [4000], ["10.30.30.30"]),
            )
            for check in checks:
                result = check()
                if result is not None:
                    return result
            return None

        _, result = topotest.run_and_expect(l3_state, None, count=30, wait=1)
        assert result is None, f"Initial L3VNI state: {result}"
        mark = len(pe1.net.getLog("log", "zebra"))
        add_svd_vlan_vni_mapping(pe1, 600, 600)
        mapping_added = True
        _, result = topotest.run_and_expect(
            partial(evpn_show_vni_json_elide_ifindex, pe1, 600, {"vni": 600}),
            None,
            count=30,
            wait=1,
        )
        assert result is None, f"New VNI 600 not processed: {result}"
        _, result = topotest.run_and_expect(l3_state, None, count=30, wait=1)
        assert result is None, f"L3VNI state after mapping refresh: {result}"
        log = pe1.net.getLog("log", "zebra")[mark:]
        down = [line for line in log.splitlines() if "Send L3VNI DEL 4000 " in line]
        assert not down, f"Unchanged L3VNI sent down to BGP: {down}"
    finally:
        with cleanup_steps("L3VNI mapping") as cleanup:
            cleanup(
                "Clear PE2 VNI 4000",
                apply_raw_config,
                tgen,
                {
                    "PE2": {
                        "raw_config": [
                            "vrf vrf-purple",
                            "no vni 4000",
                            "exit-vrf",
                        ]
                    }
                },
                check=lambda result: result is True,
            )
            cleanup(
                "Wait for PE2 L3VNI removal",
                topotest.run_and_expect,
                partial(evpn_verify_bgp_vrf_l3vni, tgen.gears["PE2"], "vrf-purple", 0),
                None,
                count=30,
                wait=1,
                check=lambda result: result[1] is None,
            )
            cleanup(
                "Delete PE2 VRF BGP instance",
                apply_raw_config,
                tgen,
                {"PE2": {"raw_config": ["no router bgp 65000 vrf vrf-purple"]}},
                check=lambda result: result is True,
            )
            cleanup(
                "Disable VXLAN debug",
                create_debug_log_config,
                tgen,
                {"PE1": {"debug": {"disable": {"zebra": ["debug zebra vxlan"]}}}},
                check=lambda result: result is True,
            )
            if mapping_added:
                cleanup("Delete VLAN 600 mapping", del_svd_vlan_vni_mapping, pe1, 600)


SVD_DEVICES = ("vxlan0", "svd5000")
SVD_NEIGHBORS = (("10.30.30.30", "vxlan0", 4000), ("10.30.30.31", "svd5000", 5000))
# External VXLAN devices in one namespace require distinct UDP ports.
SVD_DSTPORT = 4790


def _wait_svd(check, message):
    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, f"{message}: {result}"


def _check_svd_l3vni_detached(router, vrf):
    if evpn_verify_bgp_vrf_absent(router, vrf) is None:
        return None
    return evpn_verify_bgp_vrf_l3vni(router, vrf, 0)


def _check_svd_state(up_devices, rmacs, neighbors=SVD_NEIGHBORS):
    pe1 = get_topogen().gears["PE1"]
    for address, device, _ in neighbors:
        info = pe1.vtysh_cmd(f"show evpn next-hops svd ip {address} json", isjson=True)
        if not info.get("refCount"):
            return f"{address}: shared SVD entry was not retained: {info}"
        if address in rmacs and info.get("routerMac") != rmacs[address]:
            return f"{address}: RMAC changed during recovery: {info}"
        entries = evpn_get_kernel_neigh(pe1, address)
        installed = [entry for entry in entries if entry.get("dev") in SVD_DEVICES]
        expected = [device] if device in up_devices else []
        if sorted(entry["dev"] for entry in installed) != expected:
            return f"{address}: expected SVDs {expected}, got {entries}"
        if installed and installed[0].get("lladdr") != info["routerMac"]:
            return f"{address}: kernel RMAC differs: {entries}, {info}"
    return None


def _check_svd_kernel_neighbor(router, address, rmac):
    entries = [
        entry
        for entry in evpn_get_kernel_neigh(router, address)
        if entry.get("dev") in SVD_DEVICES
    ]
    if len(entries) != 1 or entries[0].get("lladdr") != rmac:
        return f"{address}: expected one SVD neighbor with RMAC {rmac}, got {entries}"
    return None


@pytest.fixture
def two_svd_l3vnis():
    """Extend the existing topology with a second SVD on each PE."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1 = tgen.gears["PE1"]
    save_initial_config_on_routers(tgen)
    try:
        # Each SVD needs a distinct remote VTEP.
        for name, local_vtep in (("PE1", "10.10.10.11"), ("PE2", "10.30.30.31")):
            router = tgen.gears[name]
            router.net.add_l3vrf("vrf-svd", 1500)
            evpn_plumb_svd_l3vni(
                router, 5000, 500, local_vtep, "vrf-svd", dstport=SVD_DSTPORT
            )
            config = [
                "interface lo",
                f"ip address {local_vtep}/32",
                "exit",
                "router ospf",
                f"network {local_vtep}/32 area 0",
                "exit",
            ]
            for vrf, vni in (("vrf-purple", 4000), ("vrf-svd", 5000)):
                config += [
                    f"vrf {vrf}",
                    f"vni {vni}",
                    "exit-vrf",
                    f"router bgp 65000 vrf {vrf}",
                    "no bgp network import-check",
                    "address-family ipv4 unicast",
                ]
                if name == "PE2":
                    config.append(f"network 203.0.{vni // 1000}.2/32")
                config += [
                    "exit-address-family",
                    "address-family l2vpn evpn",
                    "advertise ipv4 unicast",
                    "exit-address-family",
                    "exit",
                ]
            result = apply_raw_config(tgen, {name: {"raw_config": config}})
            assert result is True, result

        rmacs = {}
        _wait_svd(
            partial(_check_svd_state, SVD_DEVICES, rmacs), "Initial two-SVD state"
        )
        for address, _, _ in SVD_NEIGHBORS:
            rmacs[address] = pe1.vtysh_cmd(
                f"show evpn next-hops svd ip {address} json", isjson=True
            )["routerMac"]

        yield rmacs
    finally:
        with cleanup_steps("Two-SVD topology") as cleanup:
            # Restore routes, route targets, OSPF and loopback addresses
            # before removing the temporary kernel interfaces.
            # BGP instance deletion requires its L3VNI to be detached first.
            for name, vrfs in (
                ("PE1", ("vrf-purple", "vrf-svd")),
                ("PE2", ("vrf-purple", "vrf-svd")),
            ):
                config = []
                for vrf in vrfs:
                    vni = 4000 if vrf == "vrf-purple" else 5000
                    config += [f"vrf {vrf}", f"no vni {vni}", "exit-vrf"]
                cleanup(
                    f"Detach {name} L3VNIs",
                    apply_raw_config,
                    tgen,
                    {name: {"raw_config": config}},
                    check=lambda result: result is True,
                )
                for vrf in vrfs:
                    cleanup(
                        f"Wait for {name} {vrf} L3VNI removal",
                        _wait_svd,
                        partial(_check_svd_l3vni_detached, tgen.gears[name], vrf),
                        f"{name} {vrf} L3VNI removal",
                    )
            for name in ("PE1", "PE2"):
                cleanup(
                    f"Restore {name} configuration",
                    reset_config_on_routers,
                    tgen,
                    routerName=name,
                )
            for name in ("PE1", "PE2"):
                router = tgen.gears[name]
                interfaces = ["svi5000", "svd5000", "br5000", "vrf-svd"]
                for interface in interfaces:
                    cleanup(
                        f"Delete {name} {interface}",
                        router.net.del_iface,
                        interface,
                    )


@pytest.fixture(params=[True, False], ids=["valid-rmac-first", "zero-rmac-first"])
def zero_rmac_svd_neighbor(request, two_svd_l3vnis):
    """Share a VTEP between zero-RMAC A and valid-RMAC B in either order."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1 = tgen.gears["PE1"]
    devices = SVD_DEVICES
    check_state = partial(_check_svd_state, rmacs=two_svd_l3vnis)
    _wait_svd(partial(check_state, devices), "Initial two-SVD state")
    valid_first = request.param
    if not valid_first:
        result = apply_raw_config(
            tgen,
            {
                "PE2": {
                    "raw_config": [
                        "router bgp 65000 vrf vrf-svd",
                        "address-family ipv4 unicast",
                        "no network 203.0.5.2/32",
                    ]
                }
            },
        )
        assert result is True, result
        _wait_svd(
            lambda: pe1.vtysh_cmd(
                "show evpn next-hops svd ip 10.30.30.31 json", isjson=True
            )
            or None,
            "Second VTEP removed before zero-RMAC creation",
        )
    pe2 = tgen.gears["PE2"]
    zero_svi_started = False
    try:
        pe1.net.add_l3vrf("vrf-zero", 1601)
        zero_svi_started = True
        # Match the Type-2 VNI to the importing L3VNI, avoiding DVNI resolution.
        evpn_add_svd_svi(pe1, 6001, 601, "bridge", "vxlan0", "vrf-zero")
        evpn_add_svd_svi(pe2, 6001, 601, "br5000", "svd5000")
        create_address_on_interface(tgen, "PE2", "svi6001", "192.0.2.31/24")
        result = apply_raw_config(
            tgen,
            {
                "PE1": {
                    "raw_config": [
                        "vrf vrf-zero",
                        "vni 6001",
                        "exit-vrf",
                        "router bgp 65000 vrf vrf-zero",
                        "address-family l2vpn evpn",
                        "route-target import 65000:6001",
                        # Keep a manual RT after withdrawing 6001 so its
                        # implicit auto RT is not restored.
                        "route-target import 65000:6002",
                    ]
                }
            },
        )
        assert result is True, result
        _wait_svd(
            lambda: topotest.json_cmp(
                pe1.vtysh_cmd(
                    "show evpn next-hops vni 6001 ip 10.30.30.31 json", isjson=True
                ),
                {
                    "routerMac": "00:00:00:00:00:00",
                    "prefixList": [{"prefix": "192.0.2.31/32"}],
                },
            ),
            "SVD A imported the zero-RMAC Type-2 route",
        )
        _wait_svd(
            lambda: topotest.json_cmp(
                pe1.vtysh_cmd(
                    "show evpn next-hops svd ip 10.30.30.31 json", isjson=True
                ),
                {
                    "routerMac": two_svd_l3vnis["10.30.30.31"]
                    if valid_first
                    else "00:00:00:00:00:00",
                    "refCount": 2 if valid_first else 1,
                },
            ),
            "A holds a reference without replacing B's valid RMAC",
        )
        if not valid_first:
            _wait_svd(
                lambda: evpn_get_kernel_neigh(pe1, "10.30.30.31") or None,
                "Zero-RMAC entry remains uninstalled",
            )
            result = apply_raw_config(
                tgen,
                {
                    "PE2": {
                        "raw_config": [
                            "router bgp 65000 vrf vrf-svd",
                            "address-family ipv4 unicast",
                            "network 203.0.5.2/32",
                        ]
                    }
                },
            )
            assert result is True, result
        _wait_svd(
            partial(check_state, devices), "Valid RMAC installs the entry on SVD B"
        )
        yield two_svd_l3vnis, valid_first
    finally:
        with cleanup_steps("Zero-RMAC L3VNI") as cleanup:
            cleanup(
                "Detach PE1 zero-RMAC L3VNI",
                apply_raw_config,
                tgen,
                {"PE1": {"raw_config": ["vrf vrf-zero", "no vni 6001", "exit-vrf"]}},
                check=lambda result: result is True,
            )
            cleanup(
                "Wait for PE1 zero-RMAC L3VNI removal",
                _wait_svd,
                partial(_check_svd_l3vni_detached, pe1, "vrf-zero"),
                "PE1 zero-RMAC L3VNI detached",
            )
            cleanup(
                "Remove PE1 zero-RMAC configuration",
                apply_raw_config,
                tgen,
                {
                    "PE1": {
                        "raw_config": [
                            "no router bgp 65000 vrf vrf-zero",
                            "no vrf vrf-zero",
                        ]
                    }
                },
                check=lambda result: result is True,
            )
            if zero_svi_started:
                cleanup(
                    "Delete PE1 zero-RMAC SVI",
                    evpn_del_svd_svi,
                    pe1,
                    6001,
                    601,
                    "bridge",
                    "vxlan0",
                )
            cleanup("Delete PE1 vrf-zero", pe1.net.del_iface, "vrf-zero")
            cleanup("Delete PE2 svi6001", pe2.net.del_iface, "svi6001")


def test_svd_reference_release_after_device_delete(two_svd_l3vnis):
    """Deleting an SVD must release its next-hop references after unlinking it."""
    pe1 = get_topogen().gears["PE1"]
    _wait_svd(
        lambda: topotest.json_cmp(
            pe1.vtysh_cmd("show evpn next-hops svd ip 10.30.30.31 json", isjson=True),
            {"refCount": 1},
        ),
        "The second L3VNI holds the VTEP's only shared reference",
    )
    pe1.net.del_iface("svd5000")
    _wait_svd(
        partial(
            evpn_show_vni_json_elide_ifindex,
            pe1,
            5000,
            {"vni": 5000, "type": "L3", "state": "Down"},
        ),
        "L3VNI 5000 is down after its VXLAN device is deleted",
    )
    _wait_svd(
        lambda: pe1.vtysh_cmd(
            "show evpn next-hops vni 5000 ip 10.30.30.31 json", isjson=True
        )
        or None,
        "L3VNI next hop deleted after its VXLAN device is gone",
    )
    _wait_svd(
        lambda: pe1.vtysh_cmd(
            "show evpn next-hops svd ip 10.30.30.31 json", isjson=True
        )
        or None,
        "Deleting the L3VNI next hop releases the final shared reference",
    )
    _wait_svd(
        lambda: evpn_get_kernel_neigh(pe1, "10.30.30.31") or None,
        "The deleted device's VTEP has no remaining kernel neighbors",
    )
    _wait_svd(
        partial(
            _check_svd_state,
            ("vxlan0",),
            two_svd_l3vnis,
            neighbors=(SVD_NEIGHBORS[0],),
        ),
        "The other L3VNI retains its shared next hop and kernel neighbor",
    )


def test_zero_rmac_svd_reference_lifetime(zero_rmac_svd_neighbor):
    """Either holder can withdraw first without deleting the shared next hop."""
    tgen = get_topogen()
    pe1 = tgen.gears["PE1"]
    rmacs, valid_first = zero_rmac_svd_neighbor
    check_state = partial(_check_svd_state, rmacs=rmacs)
    _wait_svd(
        lambda: topotest.json_cmp(
            pe1.vtysh_cmd("show evpn next-hops svd ip 10.30.30.31 json", isjson=True),
            {"refCount": 2},
        ),
        "Both L3VNIs hold a shared SVD reference",
    )
    if valid_first:
        result = apply_raw_config(
            tgen,
            {
                "PE2": {
                    "raw_config": [
                        "router bgp 65000 vrf vrf-svd",
                        "address-family ipv4 unicast",
                        "no network 203.0.5.2/32",
                    ]
                }
            },
        )
        assert result is True, result
        _wait_svd(
            lambda: pe1.vtysh_cmd(
                "show evpn next-hops vni 5000 ip 10.30.30.31 json", isjson=True
            )
            or None,
            "B's valid-RMAC next hop withdrawn first",
        )
        _wait_svd(
            lambda: topotest.json_cmp(
                pe1.vtysh_cmd(
                    "show evpn next-hops svd ip 10.30.30.31 json", isjson=True
                ),
                {"refCount": 1, "routerMac": rmacs["10.30.30.31"]},
            ),
            "A retains the shared entry after B withdraws",
        )
        _wait_svd(
            lambda: topotest.json_cmp(
                pe1.vtysh_cmd(
                    "show evpn next-hops vni 6001 ip 10.30.30.31 json", isjson=True
                ),
                {
                    "routerMac": "00:00:00:00:00:00",
                    "prefixList": [{"prefix": "192.0.2.31/32"}],
                },
            ),
            "A's zero-RMAC next hop survives B's withdrawal",
        )
        _wait_svd(
            partial(
                _check_svd_kernel_neighbor, pe1, "10.30.30.31", rmacs["10.30.30.31"]
            ),
            "A retains a kernel neighbor after B withdraws",
        )

    result = apply_raw_config(
        tgen,
        {
            "PE1": {
                "raw_config": [
                    "router bgp 65000 vrf vrf-zero",
                    "address-family l2vpn evpn",
                    "no route-target import 65000:6001",
                ]
            }
        },
    )
    assert result is True, result
    _wait_svd(
        lambda: pe1.vtysh_cmd(
            "show evpn next-hops vni 6001 ip 10.30.30.31 json", isjson=True
        )
        or None,
        "A's zero-RMAC next hop withdrawn",
    )

    if not valid_first:

        def reference_count():
            return topotest.json_cmp(
                pe1.vtysh_cmd(
                    "show evpn next-hops svd ip 10.30.30.31 json", isjson=True
                ),
                {"refCount": 1},
            )

        _wait_svd(reference_count, "B still holds the shared next hop")
        _wait_svd(
            partial(check_state, SVD_DEVICES), "B remains installed after A withdraws"
        )

        # Multiple prefixes through B share its one next-hop reference.
        result = apply_raw_config(
            tgen,
            {
                "PE2": {
                    "raw_config": [
                        "router bgp 65000 vrf vrf-svd",
                        "address-family ipv4 unicast",
                        "network 203.0.5.3/32",
                    ]
                }
            },
        )
        assert result is True, result
        _wait_svd(
            lambda: topotest.json_cmp(
                pe1.vtysh_cmd(
                    "show evpn next-hops vni 5000 ip 10.30.30.31 json", isjson=True
                ),
                {"refCount": 2, "prefixList": [{"prefix": "203.0.5.3/32"}]},
            ),
            "B's second prefix uses the existing next hop",
        )
        _wait_svd(reference_count, "A second prefix does not duplicate B's reference")
        for prefix in ("203.0.5.2/32", "203.0.5.3/32"):
            result = apply_raw_config(
                tgen,
                {
                    "PE2": {
                        "raw_config": [
                            "router bgp 65000 vrf vrf-svd",
                            "address-family ipv4 unicast",
                            f"no network {prefix}",
                        ]
                    }
                },
            )
            assert result is True, result
            if prefix == "203.0.5.2/32":
                _wait_svd(
                    lambda: topotest.json_cmp(
                        pe1.vtysh_cmd(
                            "show evpn next-hops vni 5000 ip 10.30.30.31 json",
                            isjson=True,
                        ),
                        {"refCount": 1, "prefixList": [{"prefix": "203.0.5.3/32"}]},
                    ),
                    "B's last prefix still holds the next hop",
                )
                _wait_svd(
                    reference_count, "B's reference survives its first withdrawal"
                )
                _wait_svd(
                    partial(check_state, SVD_DEVICES),
                    "B remains installed for its last prefix",
                )
    _wait_svd(
        lambda: pe1.vtysh_cmd(
            "show evpn next-hops svd ip 10.30.30.31 json", isjson=True
        )
        or None,
        "Shared next hop removed after the final holder withdraws",
    )
    _wait_svd(
        lambda: any(
            entry.get("dev") in SVD_DEVICES
            for entry in evpn_get_kernel_neigh(pe1, "10.30.30.31")
        )
        or None,
        "Kernel next hop removed after the last reference",
    )
    _wait_svd(
        partial(check_state, SVD_DEVICES, neighbors=(SVD_NEIGHBORS[0],)),
        "The unrelated VTEP remains installed",
    )


@pytest.fixture
def kernel_import_svd(request):
    """Use the existing SVD and iBGP peers for kernel import consumers."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    local_vni = getattr(request, "param", 4000)
    save_initial_config_on_routers(tgen)
    pe1, pe2 = (tgen.gears[name] for name in ("PE1", "PE2"))
    interface_add_address(pe2, "vrf-purple", "27.3.0.86/32")
    interface_add_address(pe2, "vrf-purple", "27.3.0.87/32")
    mapping_changed = False
    try:
        if local_vni != 4000:
            result = apply_raw_config(
                tgen,
                {"PE1": {"raw_config": ["vrf vrf-purple", "no vni 4000", "exit-vrf"]}},
            )
            assert result is True, result
            _wait_svd(
                partial(_check_svd_l3vni_detached, pe1, "vrf-purple"),
                "Detach the original local L3VNI",
            )
            del_svd_vlan_vni_mapping(pe1, 400)
            add_svd_vlan_vni_mapping(pe1, 400, local_vni)
            mapping_changed = True
        for router, peer, endpoint in (
            (pe1, "10.30.30.30", "27.3.0.85/32"),
            (pe2, "10.10.10.10", "27.3.0.86/32"),
        ):
            config = [
                "vrf vrf-purple",
                f"vni {local_vni if router == pe1 else 4000}",
                "exit-vrf",
                "router bgp 65000",
                "address-family ipv4 unicast",
                f"neighbor {peer} activate",
                "redistribute kernel",
                "exit-address-family",
                "exit",
                "router bgp 65000 vrf vrf-purple",
                "no bgp network import-check",
                "address-family ipv4 unicast",
                f"network {endpoint}",
                "redistribute kernel",
                "exit-address-family",
                "address-family l2vpn evpn",
                "route-target both 65000:4000",
                "advertise ipv4 unicast",
                "exit-address-family",
            ]
            result = apply_raw_config(tgen, {router.name: {"raw_config": config}})
            assert result is True, result
        _wait_svd(
            partial(
                topotest.router_json_cmp,
                pe1,
                "show ip route vrf vrf-purple 27.3.0.86/32 json",
                {"27.3.0.86/32": [{"protocol": "bgp", "selected": True}]},
            ),
            "The peer's EVPN route is selected before kernel imports",
        )
        _wait_svd(
            partial(evpn_verify_l3vni_nexthops, pe1, [local_vni], ["10.30.30.30"]),
            "The BGP-owned SVD neighbor exists before kernel imports",
        )
        check_ping(
            "PE1", "27.3.0.86", True, 20, 1, source_addr="27.3.0.85", vrf="vrf-purple"
        )
        yield pe1, pe2, local_vni
    finally:
        with cleanup_steps("Kernel import SVD") as cleanup:
            for router, vni in ((pe1, local_vni), (pe2, 4000)):
                cleanup(
                    f"Detach {router.name} L3VNI",
                    apply_raw_config,
                    tgen,
                    {
                        router.name: {
                            "raw_config": [
                                "vrf vrf-purple",
                                f"no vni {vni}",
                                "exit-vrf",
                            ]
                        }
                    },
                    check=lambda result: result is True,
                )
                cleanup(
                    f"Wait for {router.name} L3VNI removal",
                    _wait_svd,
                    partial(_check_svd_l3vni_detached, router, "vrf-purple"),
                    f"{router.name} L3VNI detached",
                )
            if mapping_changed:
                cleanup("Remove DVNI mapping", del_svd_vlan_vni_mapping, pe1, 400)
                cleanup(
                    "Restore VNI 4000 mapping", add_svd_vlan_vni_mapping, pe1, 400, 4000
                )
            for name in ("PE1", "PE2"):
                cleanup(
                    f"Restore {name} configuration",
                    reset_config_on_routers,
                    tgen,
                    routerName=name,
                )
            for address in ("27.3.0.86/32", "27.3.0.87/32"):
                cleanup(
                    f"Remove {address}",
                    interface_delete_address,
                    pe2,
                    "vrf-purple",
                    address,
                )


@pytest.mark.parametrize(
    "nexthop_kind,explicit_gateway",
    [("inline", False), ("inline", True), ("object", False), ("group", False)],
    ids=["inline-inferred", "inline-onlink", "object", "group"],
)
def test_kernel_svd_cross_vrf(kernel_import_svd, nexthop_kind, explicit_gateway):
    """A default-VRF VXLAN interface must not deactivate a tenant route."""
    pe1, _, local_vni = kernel_import_svd
    prefix = "27.3.0.87/32"
    command = "show ip route vrf vrf-purple {} json".format(prefix)
    reference_command = f"show evpn next-hops vni {local_vni} ip 10.30.30.30 json"
    baseline = pe1.vtysh_cmd(reference_command, isjson=True)
    assert baseline.get("refCount"), baseline
    add_static_neighbor(
        pe1, "27.3.0.87", baseline["routerMac"], "vxlan0", nud="permanent"
    )
    nhids = []
    installed = False
    try:
        if nexthop_kind != "inline":
            kernel_nexthop_add_tunnel(pe1, 42200, "vxlan0", 4000, "10.30.30.30")
            nhids.append(42200)
            if nexthop_kind == "group":
                kernel_nexthop_group_add(pe1, 42201, [42200])
                nhids.append(42201)
        for _ in range(2):
            if nexthop_kind == "inline":
                nh = {"dev": "vxlan0", "vni": 4000, "remote": "10.30.30.30"}
                if explicit_gateway:
                    nh.update({"gateway": "10.30.30.30", "onlink": True})
                kernel_route_add_tunnel(
                    pe1,
                    prefix,
                    [nh],
                    table=1003,
                )
            else:
                kernel_route_add_nhid(pe1, prefix, nhids[-1], table=1003)
            installed = True
            _wait_svd(
                partial(
                    topotest.router_json_cmp,
                    pe1,
                    command,
                    {
                        prefix: [
                            {
                                "protocol": "kernel",
                                "selected": True,
                                "nexthops": [
                                    {
                                        "interfaceName": "vxlan0",
                                        "interfaceIndex": interface_index(
                                            pe1, "vxlan0"
                                        ),
                                        "vrf": "default",
                                        "active": True,
                                        "labels": [4000],
                                    }
                                ],
                            }
                        ]
                    },
                ),
                "The cross-VRF kernel route remains selected and active",
            )
            _wait_svd(
                partial(
                    topotest.router_json_cmp,
                    pe1,
                    f"show bgp vrf vrf-purple ipv4 unicast {prefix} json",
                    {
                        "paths": [
                            {
                                "nexthops": [
                                    {
                                        "ip": "10.30.30.30"
                                        if explicit_gateway
                                        else "0.0.0.0"
                                    }
                                ]
                            }
                        ]
                    },
                ),
                "The tenant route is redistributed with its original gateway semantics",
            )
        check_ping(
            "PE1", "27.3.0.87", True, 20, 1, source_addr="27.3.0.85", vrf="vrf-purple"
        )
        kernel_route_delete(pe1, prefix, table=1003)
        installed = False
        _wait_svd(
            partial(
                topotest.router_json_cmp,
                pe1,
                command,
                {},
                exact=True,
            ),
            "The kernel route is removed after deletion",
        )
        assert pe1.vtysh_cmd(reference_command, isjson=True) == baseline
        check_ping(
            "PE1", "27.3.0.86", True, 20, 1, source_addr="27.3.0.85", vrf="vrf-purple"
        )
    finally:
        if installed:
            kernel_route_delete(pe1, prefix, table=1003)
        for nhid in reversed(nhids):
            kernel_nexthop_delete(pe1, nhid)
        delete_static_neighbor(pe1, "27.3.0.87", "vxlan0", check=True)


@pytest.mark.parametrize(
    "metadata,has_l3vni",
    [(False, False), (False, True), (True, True)],
    ids=["fixed-vni-no-l3vni", "fixed-vni-other-svd", "metadata-other-svd"],
)
def test_kernel_onlink_vxlan_egress(kernel_import_svd, metadata, has_l3vni):
    """An explicit onlink kernel gateway retains its original VXLAN device."""
    pe1, _, _ = kernel_import_svd
    prefix = "203.0.126.0/24"
    device = "vxlan-onlink"
    vrf = "vrf-purple" if has_l3vni else "vrf-onlink"
    table = 1003 if has_l3vni else 1900
    created = False
    installed = False
    vrf_created = False
    try:
        if not has_l3vni:
            pe1.net.add_l3vrf(vrf, table)
            vrf_created = True

        def vrf_ready():
            output = pe1.vtysh_cmd("show vrf")
            for line in output.splitlines():
                fields = line.split()
                if fields[:3] == ["vrf", vrf, "id"] and fields[4:6] == [
                    "table",
                    str(table),
                ]:
                    return None
            return f"VRF {vrf} table {table} is not active: {output}"

        _wait_svd(vrf_ready, "Zebra recognizes the route's active VRF and table")
        if metadata:
            interface_add_metadata_tunnel(pe1, device, dstport=4793)
        else:
            result = configure_vxlan(
                get_topogen(),
                {
                    "PE1": {
                        "vxlan": [
                            {
                                "vxlan_name": [device],
                                "vxlan_id": [4242],
                                "dstport": 4793,
                                "local_addr": "10.10.10.10",
                                "assign_local_addr": False,
                                "learning": "no",
                            }
                        ]
                    }
                },
            )
            assert result is True, result
        created = True
        if not metadata:
            interface_set_up(pe1, device)
        ifindex = interface_index(pe1, device)
        _wait_svd(
            partial(
                topotest.router_json_cmp,
                pe1,
                f"show interface {device} json",
                {
                    device: {
                        "index": ifindex,
                        "pseudoInterface": False,
                        "vrfName": "default",
                    }
                },
            ),
            "Zebra recognizes the kernel VXLAN interface in the default VRF",
        )
        kernel_route_add_tunnel(
            pe1,
            prefix,
            [
                {
                    "dev": device,
                    "vni": 4242,
                    "remote": "10.30.30.30",
                    "gateway": "10.30.30.30",
                    "onlink": True,
                }
            ],
            table=table,
        )
        installed = True
        _wait_svd(
            partial(
                topotest.router_json_cmp,
                pe1,
                f"show ip route vrf {vrf} {prefix} json",
                {
                    prefix: [
                        {
                            "protocol": "kernel",
                            "selected": True,
                            "nexthops": [
                                {
                                    "ip": "10.30.30.30",
                                    "interfaceName": device,
                                    "interfaceIndex": ifindex,
                                    "vrf": "default",
                                    "onLink": True,
                                    "active": True,
                                    "labels": [4242],
                                }
                            ],
                        }
                    ]
                },
            ),
            "The kernel's onlink gateway remains active on its original VXLAN device",
        )
    finally:
        if installed:
            kernel_route_delete(pe1, prefix, table=table)
        if created:
            interface_delete(pe1, device)
        if vrf_created:
            pe1.net.del_iface(vrf)


@pytest.mark.parametrize("nexthop_kind", ["inline", "object", "group"])
@pytest.mark.parametrize(
    "explicit_first", [False, True], ids=["implicit-first", "explicit-first"]
)
def test_kernel_tunnel_redistribution(kernel_import_svd, nexthop_kind, explicit_first):
    """iBGP receives original kernel gateways, never an inferred tunnel dst."""
    pe1, pe2, _ = kernel_import_svd
    prefixes = ["203.0.122.0/24", "203.0.123.0/24"]
    interface_add_metadata_tunnel(pe1, "vxlan-export", dstport=4792)
    interface_add_address(pe1, "vxlan-export", "192.0.2.1/24")
    installed = []
    nhids = []
    try:
        for explicit in [True, False] if explicit_first else [False, True]:
            prefix = prefixes[int(explicit)]
            gateway = "192.0.2.2" if explicit else None
            if nexthop_kind == "inline":
                kernel_route_add_tunnel(
                    pe1,
                    prefix,
                    [
                        {
                            "dev": "vxlan-export",
                            "vni": 4000,
                            "remote": "192.0.2.2",
                            "gateway": gateway,
                        }
                    ],
                )
            else:
                nhid = 42300 + int(explicit) * 2
                kernel_nexthop_add_tunnel(
                    pe1,
                    nhid,
                    "vxlan-export",
                    4000,
                    "192.0.2.2",
                    gateway=gateway,
                )
                nhids.append(nhid)
                if nexthop_kind == "group":
                    kernel_nexthop_group_add(pe1, nhid + 1, [nhid])
                    nhids.append(nhid + 1)
                kernel_route_add_nhid(pe1, prefix, nhids[-1])
            installed.append(prefix)
        for prefix, gateway in zip(prefixes, ["10.10.10.10", "192.0.2.2"]):
            _wait_svd(
                partial(
                    topotest.router_json_cmp,
                    pe2,
                    f"show bgp ipv4 unicast {prefix} json",
                    {"paths": [{"nexthops": [{"ip": gateway}]}]},
                ),
                "The iBGP peer receives the correct next hop",
            )
        _wait_svd(
            partial(
                topotest.router_json_cmp,
                pe2,
                f"show ip route {prefixes[0]} json",
                {
                    prefixes[0]: [
                        {
                            "protocol": "bgp",
                            "selected": True,
                            "nexthops": [{"ip": "10.10.10.10"}],
                        }
                    ]
                },
            ),
            "The redistributed interface-only route is usable at the peer",
        )
        if nexthop_kind == "inline":
            routes = [
                pe1.vtysh_cmd(f"show ip route {prefix} json", isjson=True)[prefix][0]
                for prefix in prefixes
            ]
            assert routes[0]["nexthopGroupId"] == routes[1]["nexthopGroupId"], routes
    finally:
        for prefix in reversed(installed):
            kernel_route_delete(pe1, prefix)
        for nhid in reversed(nhids):
            kernel_nexthop_delete(pe1, nhid)
        interface_delete(pe1, "vxlan-export")


@pytest.mark.parametrize("kernel_import_svd", [5000], indirect=True, ids=["dvni"])
def test_kernel_svd_restart(kernel_import_svd):
    """Restart imports retain VXLAN identity without owning neighbor references."""
    pe1, _, local_vni = kernel_import_svd
    prefix = "27.3.0.86/32"
    command = f"show ip route vrf vrf-purple {prefix} json"
    before = pe1.vtysh_cmd(command, isjson=True)[prefix][0]
    routes = kernel_routes_for_prefix(pe1, prefix, table=1003)
    assert len(routes) == 1, routes
    kernel_before = routes[0]
    nhid = kernel_before["nhid"]
    reference_command = f"show evpn next-hops vni {local_vni} ip 10.30.30.30 json"
    baseline = pe1.vtysh_cmd(reference_command, isjson=True)
    assert baseline.get("refCount"), baseline
    assert evpn_get_kernel_neigh(pe1, "10.30.30.30")
    assert any(entry["id"] == nhid for entry in kernel_nexthops(pe1))
    options = pe1.net.daemons_options.get("zebra", "")
    stale_prefixes = ["203.0.124.0/24", "203.0.125.0/24"]
    stopped = []
    try:
        pe1.vtysh_cmd("write memory")
        kernel_route_add_tunnel(
            pe1,
            stale_prefixes[0],
            [{"dev": "vxlan0", "vni": 4000, "remote": "10.30.30.30"}],
            table=1003,
            protocol=186,
        )
        kernel_route_add_nhid(pe1, stale_prefixes[1], nhid, table=1003, protocol=186)
        assert pe1.killDaemons(["zebra"]) == ""
        stopped.append("zebra")
        assert pe1.killDaemons(["bgpd"]) == ""
        stopped.append("bgpd")
        pe1.net.daemons_options["zebra"] = "-K60"
        assert pe1.startDaemons(["zebra"]) == ""
        stopped.remove("zebra")
        _wait_svd(
            partial(
                topotest.router_json_cmp,
                pe1,
                command,
                {
                    prefix: [
                        {
                            "protocol": "bgp",
                            "selected": True,
                            "nexthops": [
                                {
                                    "interfaceName": "vxlan0",
                                    "active": True,
                                    "labels": [4000],
                                }
                            ],
                        }
                    ]
                },
            ),
            "The retained route was imported before BGP replay",
        )
        for stale in stale_prefixes:
            assert topotest.router_json_cmp_retry(
                pe1,
                f"show ip route vrf vrf-purple {stale} json",
                {stale: [{"nexthops": [{"labels": [4000]}]}]},
                False,
                10,
            )
        assert "RIB sweep happened at" not in pe1.vtysh_cmd("show zebra")
        assert pe1.startDaemons(["bgpd"]) == ""
        stopped.remove("bgpd")
        _wait_svd(
            partial(
                topotest.router_json_cmp,
                pe1,
                command,
                {
                    prefix: [
                        {
                            "protocol": "bgp",
                            "selected": True,
                            "nexthopGroupId": before["nexthopGroupId"],
                            "nexthops": [{"labels": [4000]}],
                        }
                    ]
                },
            ),
            "BGP reuses the retained VXLAN nexthop group",
        )
        _wait_svd(
            lambda: topotest.json_cmp(
                pe1.vtysh_cmd(reference_command, isjson=True), baseline
            ),
            "BGP owns the neighbor before stale routes are swept",
        )
        assert "RIB sweep happened at" not in pe1.vtysh_cmd("show zebra")
        _, result = topotest.run_and_expect(
            lambda: "RIB sweep happened at" in pe1.vtysh_cmd("show zebra"),
            True,
            count=90,
            wait=1,
        )
        assert result is True, "Restart stale cleanup did not finish"
        for stale in stale_prefixes:
            assert (
                pe1.vtysh_cmd(f"show ip route vrf vrf-purple {stale} json", isjson=True)
                == {}
            )
        _wait_svd(
            lambda: topotest.json_cmp(
                pe1.vtysh_cmd(reference_command, isjson=True), baseline
            ),
            "BGP owns the same references after replay and stale cleanup",
        )
        routes = kernel_routes_for_prefix(pe1, prefix, table=1003)
        assert len(routes) == 1, routes
        kernel_after = routes[0]
        assert kernel_after["nhid"] == nhid, (kernel_before, kernel_after)
        check_ping(
            "PE1", "27.3.0.86", True, 20, 1, source_addr="27.3.0.85", vrf="vrf-purple"
        )
    finally:
        pe1.net.daemons_options["zebra"] = options
        if stopped:
            assert pe1.startDaemons(stopped) == ""
        for stale in stale_prefixes:
            if kernel_routes_for_prefix(pe1, stale, table=1003):
                kernel_route_delete(pe1, stale, table=1003)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
