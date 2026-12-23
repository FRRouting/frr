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
from lib.checkping import generate_neighbor
from lib.evpn import (
    add_svd_vlan_vni_mapping,
    del_svd_vlan_vni_mapping,
    evpn_add_svd_svi,
    evpn_check_vni_macs_present,
    evpn_create_svd,
    evpn_del_svd_svi,
    evpn_get_kernel_neigh,
    evpn_ip_learn_test,
    evpn_mac_learn_test,
    evpn_mac_test_local_remote,
    evpn_plumb_svd_l3vni,
    evpn_show_vni_json_elide_ifindex,
    evpn_verify_bgp_vrf_absent,
    evpn_verify_bgp_vrf_l3vni,
    evpn_verify_evpn_peer_established,
    evpn_verify_l3vni_nexthops,
    evpn_verify_l3vni_rmacs,
)
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.common_config import (
    apply_raw_config,
    cleanup_steps,
    create_address_on_interface,
    create_debug_log_config,
    delete_interface_in_kernel,
    get_interface_in_kernel,
    kill_router_daemons,
    reset_config_on_routers,
    required_linux_kernel_version,
    save_initial_config_on_routers,
    shutdown_bringup_interface_in_kernel,
    start_router_daemons,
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


def _restore_svd5000(pe1):
    evpn_create_svd(pe1, "svd5000", "br5000", "10.10.10.11", dstport=SVD_DSTPORT)
    add_svd_vlan_vni_mapping(pe1, 500, 5000, vxlan="svd5000")
    shutdown_bringup_interface_in_kernel(pe1.tgen, pe1.name, "svd5000", True)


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
                "router bgp 65000",
                "bgp graceful-restart",
                "bgp graceful-restart rib-stale-time 600",
                "exit",
            ]
            for vrf, vni in (("vrf-purple", 4000), ("vrf-svd", 5000)):
                config += [
                    f"vrf {vrf}",
                    f"vni {vni}",
                    "exit-vrf",
                    f"router bgp 65000 vrf {vrf}",
                    "bgp graceful-restart",
                    "bgp graceful-restart rib-stale-time 600",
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

        # Runtime GR changes require a peer reset to take effect.
        for name, peer in (("PE1", "10.30.30.30"), ("PE2", "10.10.10.10")):
            router = tgen.gears[name]
            router.vtysh_cmd("clear bgp *")
            _wait_svd(
                partial(evpn_verify_evpn_peer_established, router, peer),
                f"{name} EVPN peer with GR configured",
            )
            _wait_svd(
                lambda router=router: topotest.json_cmp(
                    router.vtysh_cmd("show zebra client json", isjson=True),
                    {
                        "bgp": [
                            {
                                "asynchronous": True,
                                "gracefulRestartInfo": [
                                    {
                                        "vrf": "default",
                                        "capabilities": "gracefulRestart",
                                    }
                                ],
                            }
                        ]
                    },
                ),
                f"{name} BGP GR capability registered with zebra",
            )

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
            # Restore routes, route targets, GR, OSPF and loopback addresses
            # before removing the temporary kernel interfaces.
            # Detach both test L3VNIs to clear GR-retained next hops, including
            # entries recovered through the surviving L3VNI. BGP instance
            # deletion also requires its L3VNI to be detached first.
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
                if name == "PE2":
                    interfaces.insert(0, "svi6001")
                for interface in interfaces:
                    cleanup(
                        f"Delete {name} {interface}",
                        router.net.del_iface,
                        interface,
                    )
            cleanup(
                "Wait for the temporary VTEP's shared next hop to be withdrawn",
                _wait_svd,
                lambda: pe1.vtysh_cmd(
                    "show evpn next-hops svd ip 10.30.30.31 json", isjson=True
                )
                or None,
                "Temporary VTEP withdrawn after configuration restore",
            )
            # Reset GR runtime state on the restarting router and its helper
            # after restoring their original, non-GR configuration.
            for name in ("PE1", "PE2"):
                cleanup(
                    f"Stop {name} bgpd after restoring the baseline",
                    kill_router_daemons,
                    tgen,
                    name,
                    ["bgpd"],
                    check=lambda result: result == "",
                )
            for name in ("PE1", "PE2"):
                cleanup(
                    f"Start {name} bgpd with the baseline configuration",
                    start_router_daemons,
                    tgen,
                    name,
                    ["bgpd"],
                    check=lambda result: result == "",
                )
            for name, peer in (("PE1", "10.30.30.30"), ("PE2", "10.10.10.10")):
                cleanup(
                    f"Wait for {name}'s baseline EVPN session",
                    _wait_svd,
                    partial(evpn_verify_evpn_peer_established, tgen.gears[name], peer),
                    f"{name} baseline EVPN session after GR runtime reset",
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


def test_two_svd_gr_recovery(two_svd_l3vnis):
    """Retained next hops recover only on their SVD, in either recovery order."""
    tgen = get_topogen()
    pe1 = tgen.gears["PE1"]
    devices = SVD_DEVICES
    check_state = partial(_check_svd_state, rmacs=two_svd_l3vnis)
    for order in (devices, devices[::-1]):
        stopped = False
        try:
            result = kill_router_daemons(tgen, "PE1", ["bgpd"])
            stopped = True
            assert result == "", result
            # Zebra must process the client disconnect before link flaps.
            _wait_svd(
                lambda: "bgp" in pe1.vtysh_cmd("show zebra client json", isjson=True)
                or None,
                "bgpd ZAPI disconnect",
            )
            for device in devices:
                shutdown_bringup_interface_in_kernel(tgen, "PE1", device, False)
            for _, _, vni in SVD_NEIGHBORS:
                _wait_svd(
                    partial(
                        evpn_show_vni_json_elide_ifindex, pe1, vni, {"state": "Down"}
                    ),
                    f"L3VNI {vni} down",
                )
            _wait_svd(
                partial(check_state, ()), "GR retained entries with both SVDs down"
            )
            for index, device in enumerate(order):
                shutdown_bringup_interface_in_kernel(tgen, "PE1", device, True)
                _wait_svd(
                    partial(check_state, order[: index + 1]),
                    f"Recovery order {order}, after {device}",
                )
            result = start_router_daemons(tgen, "PE1", ["bgpd"])
            assert result == "", result
            stopped = False
            _wait_svd(
                partial(evpn_verify_evpn_peer_established, pe1, "10.30.30.30"),
                "EVPN session after bgpd restart",
            )
            for address, _, vni in SVD_NEIGHBORS:
                vrf = "vrf-purple" if vni == 4000 else "vrf-svd"
                _wait_svd(
                    lambda vrf=vrf, vni=vni: topotest.json_cmp(
                        pe1.vtysh_cmd(
                            f"show bgp vrf {vrf} ipv4 unicast json", isjson=True
                        ),
                        {"routes": {f"203.0.{vni // 1000}.2/32": [{"valid": True}]}},
                    ),
                    f"Refreshed BGP route in {vrf}",
                )
                _wait_svd(
                    partial(evpn_verify_l3vni_nexthops, pe1, [vni], [address]),
                    f"L3VNI {vni} next hop after bgpd restart",
                )
            _wait_svd(partial(check_state, devices), "SVD neighbors after bgpd restart")
        finally:
            with cleanup_steps("Two-SVD recovery") as cleanup:
                for device in devices:
                    cleanup(
                        f"Bring {device} up",
                        shutdown_bringup_interface_in_kernel,
                        tgen,
                        "PE1",
                        device,
                        True,
                    )
                if stopped:
                    cleanup(
                        "Restart bgpd",
                        start_router_daemons,
                        tgen,
                        "PE1",
                        ["bgpd"],
                        check=lambda result: result == "",
                    )


def test_recreated_svd_gr_recovery(two_svd_l3vnis):
    """An SVD recreated with a new ifindex recovers before bgpd returns."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1 = tgen.gears["PE1"]
    check_state = partial(_check_svd_state, rmacs=two_svd_l3vnis)
    _wait_svd(partial(check_state, SVD_DEVICES), "Initial two-SVD state")
    old_index = get_interface_in_kernel(tgen, "PE1", "svd5000")["ifindex"]
    stopped = False
    try:
        result = kill_router_daemons(tgen, "PE1", ["bgpd"])
        stopped = True
        assert result == "", result
        _wait_svd(
            lambda: "bgp" in pe1.vtysh_cmd("show zebra client json", isjson=True)
            or None,
            "bgpd ZAPI disconnect before device deletion",
        )
        shutdown_bringup_interface_in_kernel(tgen, "PE1", "svd5000", False)
        delete_interface_in_kernel(tgen, "PE1", "svd5000")
        _wait_svd(
            partial(evpn_show_vni_json_elide_ifindex, pe1, 5000, {"state": "Down"}),
            "L3VNI remains down after SVD deletion",
        )
        _wait_svd(
            partial(check_state, ("vxlan0",)), "SVD entries retained after deletion"
        )
        _restore_svd5000(pe1)
        new_index = get_interface_in_kernel(tgen, "PE1", "svd5000")["ifindex"]
        assert new_index != old_index, "SVD recreation must change the interface index"
        _wait_svd(
            partial(evpn_show_vni_json_elide_ifindex, pe1, 5000, {"state": "Up"}),
            "Recreated SVD is operational",
        )
        _wait_svd(partial(check_state, SVD_DEVICES), "Recreated SVD recovers during GR")
    finally:
        with cleanup_steps("Recreated SVD recovery") as cleanup:
            if stopped:
                cleanup(
                    "Restart bgpd",
                    start_router_daemons,
                    tgen,
                    "PE1",
                    ["bgpd"],
                    check=lambda result: result == "",
                )
    _wait_svd(
        partial(evpn_verify_evpn_peer_established, pe1, "10.30.30.30"),
        "EVPN session after SVD recreation",
    )
    _wait_svd(partial(check_state, SVD_DEVICES), "Recreated SVD after bgpd restart")


@pytest.fixture
def zero_rmac_svd_recovery_neighbor(two_svd_l3vnis):
    """Create a zero-RMAC reference on A, then a valid-RMAC reference on B."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1 = tgen.gears["PE1"]
    devices = SVD_DEVICES
    check_state = partial(_check_svd_state, rmacs=two_svd_l3vnis)
    _wait_svd(partial(check_state, devices), "Initial two-SVD state")
    # Recreate the second VTEP's shared entry through SVD A with no RMAC.
    # A Type-2 import from an L2-only SVI supplies the zero-RMAC route.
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
    evpn_add_svd_svi(pe2, 6001, 601, "br5000", "svd5000")
    create_address_on_interface(tgen, "PE2", "svi6001", "192.0.2.31/24")
    result = apply_raw_config(
        tgen,
        {
            "PE1": {
                "raw_config": [
                    "router bgp 65000 vrf vrf-purple",
                    "address-family l2vpn evpn",
                    "route-target import 65000:4000",
                    "route-target import 65000:6001",
                ]
            }
        },
    )
    assert result is True, result
    _wait_svd(
        lambda: topotest.json_cmp(
            pe1.vtysh_cmd(
                "show evpn next-hops vni 4000 ip 10.30.30.31 json", isjson=True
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
            pe1.vtysh_cmd("show evpn next-hops svd ip 10.30.30.31 json", isjson=True),
            {"routerMac": "00:00:00:00:00:00", "refCount": 1},
        ),
        "Zero-RMAC shared entry created through SVD A",
    )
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
    _wait_svd(partial(check_state, devices), "Valid RMAC installs the entry on SVD B")
    return two_svd_l3vnis


def test_zero_rmac_svd_owner_recovery(zero_rmac_svd_recovery_neighbor):
    """A zero-RMAC entry created via SVD A is later installed and recovers on B."""
    tgen = get_topogen()
    pe1 = tgen.gears["PE1"]
    devices = SVD_DEVICES
    check_state = partial(_check_svd_state, rmacs=zero_rmac_svd_recovery_neighbor)
    stopped = False
    try:
        result = kill_router_daemons(tgen, "PE1", ["bgpd"])
        stopped = True
        assert result == "", result
        _wait_svd(
            lambda: "bgp" in pe1.vtysh_cmd("show zebra client json", isjson=True)
            or None,
            "bgpd ZAPI disconnect after RMAC transition",
        )
        for device in devices:
            shutdown_bringup_interface_in_kernel(tgen, "PE1", device, False)
        for _, _, vni in SVD_NEIGHBORS:
            _wait_svd(
                partial(evpn_show_vni_json_elide_ifindex, pe1, vni, {"state": "Down"}),
                f"L3VNI {vni} down after RMAC transition",
            )
        _wait_svd(partial(check_state, ()), "Both SVDs' entries retained during GR")
        shutdown_bringup_interface_in_kernel(tgen, "PE1", "vxlan0", True)
        _wait_svd(
            partial(check_state, ("vxlan0",)),
            "SVD A recovers only its own entry after the RMAC transition",
        )
        shutdown_bringup_interface_in_kernel(tgen, "PE1", "svd5000", True)
        _wait_svd(
            partial(check_state, devices), "SVD B recovers its reassigned neighbor"
        )
    finally:
        with cleanup_steps("Zero-RMAC SVD recovery") as cleanup:
            for device in devices:
                cleanup(
                    f"Bring {device} up",
                    shutdown_bringup_interface_in_kernel,
                    tgen,
                    "PE1",
                    device,
                    True,
                )
            if stopped:
                cleanup(
                    "Restart bgpd",
                    start_router_daemons,
                    tgen,
                    "PE1",
                    ["bgpd"],
                    check=lambda result: result == "",
                )
    _wait_svd(
        partial(evpn_verify_evpn_peer_established, pe1, "10.30.30.30"),
        "EVPN session after reassigned neighbor recovery",
    )
    _wait_svd(partial(check_state, devices), "Reassigned neighbor after bgpd restart")


@pytest.fixture
def shared_svd_neighbor(two_svd_l3vnis):
    """Both L3VNIs use the second VTEP, installed on the second SVD."""
    tgen = get_topogen()
    pe1 = tgen.gears["PE1"]
    check_state = partial(_check_svd_state, rmacs=two_svd_l3vnis)
    _wait_svd(partial(check_state, SVD_DEVICES), "Initial two-SVD state")
    # The shared entry remains installed on SVD B when SVD A imports
    # another route to the same VTEP with the same RMAC.
    result = apply_raw_config(
        tgen,
        {
            "PE1": {
                "raw_config": [
                    "router bgp 65000 vrf vrf-purple",
                    "address-family l2vpn evpn",
                    "route-target import 65000:4000",
                    "route-target import 65000:5000",
                ]
            }
        },
    )
    assert result is True, result
    _wait_svd(
        partial(evpn_verify_l3vni_nexthops, pe1, [4000], ["10.30.30.31"]),
        "Surviving SVD also uses the second VTEP",
    )
    _wait_svd(partial(check_state, SVD_DEVICES), "Active shared entry stays on SVD B")
    return two_svd_l3vnis


@pytest.mark.parametrize(
    "recovery",
    (
        "refresh",
        "refresh-owner-down",
        "oper-up-no-owner",
        "oper-up-no-device",
    ),
)
def test_svd_recovery_with_unavailable_owner(shared_svd_neighbor, recovery):
    """Keep a retained owner, but recover after its reference or device is gone."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    pe1 = tgen.gears["PE1"]
    check_state = partial(_check_svd_state, rmacs=shared_svd_neighbor)
    surviving_neighbors = (
        ("10.30.30.30", "vxlan0", 4000),
        ("10.30.30.31", "vxlan0", 4000),
    )
    retained_owner = recovery == "refresh-owner-down"
    stopped = False
    owner_removed = False
    try:
        if retained_owner:
            # Hold GR open through P1 while PE2 refreshes routes without GR.
            # Otherwise End-of-RIB sweeps the down owner's next hop before
            # the refresh can exercise the ownership check.
            result = apply_raw_config(
                tgen,
                {
                    "P1": {
                        "raw_config": [
                            "router bgp 65000",
                            "bgp router-id 10.20.20.20",
                            "no bgp default ipv4-unicast",
                            "bgp graceful-restart",
                            "bgp graceful-restart disable-eor",
                            "neighbor 10.10.10.10 remote-as 65000",
                            "neighbor 10.10.10.10 update-source lo",
                            "address-family l2vpn evpn",
                            "neighbor 10.10.10.10 activate",
                        ]
                    },
                    "PE1": {
                        "raw_config": [
                            "router bgp 65000",
                            "bgp graceful-restart select-defer-time 600",
                            "neighbor 10.30.30.30 graceful-restart-disable",
                            "neighbor 10.20.20.20 remote-as 65000",
                            "neighbor 10.20.20.20 update-source lo",
                            "address-family l2vpn evpn",
                            "neighbor 10.20.20.20 activate",
                        ]
                    },
                },
            )
            assert result is True, result
            pe1.vtysh_cmd("clear bgp 10.30.30.30")
            for peer in ("10.20.20.20", "10.30.30.30"):
                _wait_svd(
                    partial(evpn_verify_evpn_peer_established, pe1, peer),
                    f"EVPN peer {peer} before the retained-owner refresh",
                )
            _wait_svd(
                lambda: (
                    pe1.vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
                    .get("peers", {})
                    .get("10.30.30.30", {})
                    .get("pfxRcd", 0)
                    == 0
                )
                or None,
                "PE2 routes received after the peer reset",
            )
            _wait_svd(
                partial(
                    evpn_verify_l3vni_nexthops,
                    pe1,
                    [4000, 5000],
                    ["10.30.30.31"],
                ),
                "Both L3VNIs installed the shared next hop after the peer reset",
            )
            _wait_svd(
                lambda: topotest.json_cmp(
                    pe1.vtysh_cmd(
                        "show evpn next-hops svd ip 10.30.30.31 json", isjson=True
                    ),
                    {"refCount": 2},
                ),
                "Both L3VNIs hold a shared reference before bgpd stops",
            )
            _wait_svd(
                partial(check_state, SVD_DEVICES),
                "Initial shared entry after configuring the GR hold",
            )
        result = kill_router_daemons(tgen, "PE1", ["bgpd"])
        stopped = True
        assert result == "", result
        _wait_svd(
            lambda: "bgp" in pe1.vtysh_cmd("show zebra client json", isjson=True)
            or None,
            "bgpd ZAPI disconnect before owner deletion",
        )
        shutdown_bringup_interface_in_kernel(tgen, "PE1", "svd5000", False)
        if not retained_owner:
            delete_interface_in_kernel(tgen, "PE1", "svd5000")
        owner_device = "svd5000" if retained_owner else "None"
        _wait_svd(
            partial(
                evpn_show_vni_json_elide_ifindex,
                pe1,
                5000,
                {"type": "L3", "state": "Down", "vxlanIntf": owner_device},
            ),
            "Original owner's L3VNI down with the expected device association",
        )
        _wait_svd(
            partial(check_state, ("vxlan0",)),
            "Shared entry retained while its owning device is unavailable",
        )
        if retained_owner:
            _wait_svd(
                partial(evpn_verify_l3vni_nexthops, pe1, [5000], ["10.30.30.31"]),
                "GR retained the down owner's next hop",
            )
            result = start_router_daemons(tgen, "PE1", ["bgpd"])
            assert result == "", result
            stopped = False
            _wait_svd(
                partial(evpn_verify_evpn_peer_established, pe1, "10.30.30.30"),
                "EVPN session after bgpd restarts with the owning SVD down",
            )
            _wait_svd(
                partial(evpn_verify_evpn_peer_established, pe1, "10.20.20.20"),
                "GR helper connected while withholding End-of-RIB",
            )
            _wait_svd(
                lambda: topotest.json_cmp(
                    pe1.vtysh_cmd(
                        "show bgp vrf vrf-purple ipv4 unicast json", isjson=True
                    ),
                    {"routes": {"203.0.5.2/32": [{"valid": True}]}},
                ),
                "Surviving VRF's route refreshed while the owner stays down",
            )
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
                        "show evpn next-hops vni 4000 ip 10.30.30.31 json",
                        isjson=True,
                    ),
                    {"prefixList": [{"prefix": "203.0.5.3/32"}]},
                ),
                "Surviving L3VNI's existing next hop refreshed with the same RMAC",
            )
            _wait_svd(
                partial(evpn_verify_l3vni_nexthops, pe1, [5000], ["10.30.30.31"]),
                "Original L3VNI still owns a next hop after the refresh",
            )
            _wait_svd(
                partial(check_state, ("vxlan0",)),
                "Refresh leaves the retained owner's entry off vxlan0",
            )
            shutdown_bringup_interface_in_kernel(tgen, "PE1", "svd5000", True)
            _wait_svd(
                partial(check_state, SVD_DEVICES),
                "Retained next hop recovers on svd5000 when its owner returns",
            )
        elif recovery != "refresh":
            if recovery == "oper-up-no-owner":
                owner_removed = True
                result = apply_raw_config(
                    tgen,
                    {"PE1": {"raw_config": ["vrf vrf-svd", "no vni 5000"]}},
                )
                assert result is True, result
                _wait_svd(
                    lambda: pe1.vtysh_cmd("show evpn vni 5000 json", isjson=True)
                    or None,
                    "Owning L3VNI deleted",
                )
            shutdown_bringup_interface_in_kernel(tgen, "PE1", "vxlan0", False)
            _wait_svd(
                partial(evpn_show_vni_json_elide_ifindex, pe1, 4000, {"state": "Down"}),
                "Surviving SVD down",
            )
            _wait_svd(
                partial(check_state, (), neighbors=surviving_neighbors),
                "Both next hops retained while the surviving SVD is down",
            )
            shutdown_bringup_interface_in_kernel(tgen, "PE1", "vxlan0", True)
            _wait_svd(
                partial(check_state, ("vxlan0",), neighbors=surviving_neighbors),
                "Oper-up recovers the retained next hop before bgpd restarts",
            )
            assert "bgp" not in pe1.vtysh_cmd("show zebra client json", isjson=True)
    finally:
        with cleanup_steps("Unavailable SVD owner") as cleanup:
            cleanup(
                "Bring surviving SVD up",
                shutdown_bringup_interface_in_kernel,
                tgen,
                "PE1",
                "vxlan0",
                True,
            )
            if retained_owner:
                cleanup(
                    "Bring owning SVD up",
                    shutdown_bringup_interface_in_kernel,
                    tgen,
                    "PE1",
                    "svd5000",
                    True,
                )
            if owner_removed:
                cleanup(
                    "Restore owning L3VNI configuration",
                    apply_raw_config,
                    tgen,
                    {"PE1": {"raw_config": ["vrf vrf-svd", "vni 5000"]}},
                    check=lambda result: result is True,
                )
            if stopped:
                cleanup(
                    "Restart bgpd",
                    start_router_daemons,
                    tgen,
                    "PE1",
                    ["bgpd"],
                    check=lambda result: result == "",
                )
            if retained_owner:
                cleanup(
                    "Allow the GR helper to send End-of-RIB",
                    apply_raw_config,
                    tgen,
                    {
                        "P1": {
                            "raw_config": [
                                "router bgp 65000",
                                "no bgp graceful-restart disable-eor",
                            ]
                        }
                    },
                    check=lambda result: result is True,
                )
                cleanup(
                    "Reconnect the GR helper to finish synchronization",
                    tgen.gears["P1"].vtysh_cmd,
                    "clear bgp 10.10.10.10",
                )
                cleanup(
                    "Wait for zebra's EVPN route synchronization",
                    _wait_svd,
                    lambda: topotest.json_cmp(
                        pe1.vtysh_cmd("show zebra client json", isjson=True),
                        {
                            "bgp": [
                                {
                                    "asynchronous": True,
                                    "gracefulRestartInfo": [
                                        {
                                            "vrf": "default",
                                            "afis": [{"afi": 3, "routeSync": True}],
                                        }
                                    ],
                                }
                            ]
                        },
                    ),
                    "EVPN GR cycle completed before restoring configuration",
                )
                cleanup(
                    "Restore P1 configuration after the GR hold",
                    reset_config_on_routers,
                    tgen,
                    routerName="P1",
                )
    _wait_svd(
        partial(evpn_verify_evpn_peer_established, pe1, "10.30.30.30"),
        "EVPN session after SVD recovery",
    )
    _wait_svd(
        lambda: topotest.json_cmp(
            pe1.vtysh_cmd("show bgp vrf vrf-purple ipv4 unicast json", isjson=True),
            {"routes": {"203.0.5.2/32": [{"valid": True}]}},
        ),
        "Surviving SVD's route remains valid",
    )
    _wait_svd(
        partial(
            check_state,
            SVD_DEVICES,
            neighbors=SVD_NEIGHBORS if retained_owner else surviving_neighbors,
        ),
        "Retained next hops stay on the expected SVDs after recovery",
    )


@pytest.mark.parametrize("recovery", ("refresh", "oper-up"))
def test_svd_recovery_after_owner_withdrawal(shared_svd_neighbor, recovery):
    """An owner that withdrew its last route must not block another SVD."""
    tgen = get_topogen()
    pe1 = tgen.gears["PE1"]
    check_state = partial(_check_svd_state, rmacs=shared_svd_neighbor)
    surviving_neighbors = (
        ("10.30.30.30", "vxlan0", 4000),
        ("10.30.30.31", "vxlan0", 4000),
    )
    # Replace B's implicit import RT, leaving A's import of the route intact.
    result = apply_raw_config(
        tgen,
        {
            "PE1": {
                "raw_config": [
                    "router bgp 65000 vrf vrf-svd",
                    "address-family l2vpn evpn",
                    "route-target import 65000:5999",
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
        "Original owner withdrew its last route to the shared VTEP",
    )
    _wait_svd(
        partial(evpn_verify_l3vni_nexthops, pe1, [4000], ["10.30.30.31"]),
        "Surviving L3VNI still uses the shared VTEP",
    )
    _wait_svd(partial(check_state, SVD_DEVICES), "Shared entry stays installed on B")
    stopped = False
    try:
        if recovery == "oper-up":
            result = kill_router_daemons(tgen, "PE1", ["bgpd"])
            stopped = True
            assert result == "", result
            _wait_svd(
                lambda: "bgp" in pe1.vtysh_cmd("show zebra client json", isjson=True)
                or None,
                "bgpd ZAPI disconnect after owner withdrawal",
            )
        shutdown_bringup_interface_in_kernel(tgen, "PE1", "svd5000", False)
        _wait_svd(
            partial(evpn_show_vni_json_elide_ifindex, pe1, 5000, {"state": "Down"}),
            "Original owner's SVD down",
        )
        _wait_svd(
            partial(check_state, ("vxlan0",)), "Unused owner's next hop is inactive"
        )
        if recovery == "refresh":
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
                        "show evpn next-hops vni 4000 ip 10.30.30.31 json",
                        isjson=True,
                    ),
                    {"prefixList": [{"prefix": "203.0.5.3/32"}]},
                ),
                "Surviving L3VNI refreshed the retained next hop",
            )
        else:
            shutdown_bringup_interface_in_kernel(tgen, "PE1", "vxlan0", False)
            _wait_svd(
                partial(evpn_show_vni_json_elide_ifindex, pe1, 4000, {"state": "Down"}),
                "Surviving L3VNI down",
            )
            _wait_svd(
                partial(check_state, (), neighbors=surviving_neighbors),
                "Both SVDs' next hops retained while down",
            )
            shutdown_bringup_interface_in_kernel(tgen, "PE1", "svd5000", True)
            _wait_svd(
                partial(evpn_show_vni_json_elide_ifindex, pe1, 5000, {"state": "Up"}),
                "Original owner's SVD returns without a route to the VTEP",
            )
            _wait_svd(
                partial(check_state, ("svd5000",), neighbors=surviving_neighbors),
                "Original owner leaves the withdrawn next hop uninstalled",
            )
            shutdown_bringup_interface_in_kernel(tgen, "PE1", "vxlan0", True)
        _wait_svd(
            partial(check_state, ("vxlan0",), neighbors=surviving_neighbors),
            "Surviving SVD recovers the entry after its owner withdrew",
        )
    finally:
        with cleanup_steps("Withdrawn SVD owner") as cleanup:
            for device in SVD_DEVICES:
                cleanup(
                    f"Bring {device} up",
                    shutdown_bringup_interface_in_kernel,
                    tgen,
                    "PE1",
                    device,
                    True,
                )
            if stopped:
                cleanup(
                    "Restart bgpd",
                    start_router_daemons,
                    tgen,
                    "PE1",
                    ["bgpd"],
                    check=lambda result: result == "",
                )
    _wait_svd(
        partial(check_state, SVD_DEVICES, neighbors=surviving_neighbors),
        "Recovered next hop stays on the surviving SVD",
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
