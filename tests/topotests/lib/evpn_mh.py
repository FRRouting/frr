# SPDX-License-Identifier: ISC

"""Reusable Linux setup and inspection helpers for EVPN-MH topotests."""

import os
import subprocess

from lib import topotest
from lib.common_config import (
    configure_interface_mac,
    create_address_on_interface,
    create_interface_in_kernel,
    shutdown_bringup_interface_in_kernel,
)


def config_bond(node, bond_name, bond_members, bond_ad_sys_mac, bridge=None):
    """Configure an LACP bond and optionally attach it to a bridge."""
    node.run("ip link add dev %s type bond mode 802.3ad" % bond_name)
    node.run("ip link set dev %s type bond lacp_rate 1" % bond_name)
    node.run("ip link set dev %s type bond miimon 100" % bond_name)
    node.run("ip link set dev %s type bond xmit_hash_policy layer3+4" % bond_name)
    node.run("ip link set dev %s type bond min_links 1" % bond_name)
    node.run(
        "ip link set dev %s type bond ad_actor_system %s" % (bond_name, bond_ad_sys_mac)
    )

    for bond_member in bond_members:
        shutdown_bringup_interface_in_kernel(node.tgen, node.name, bond_member, False)
        node.run("ip link set dev %s master %s" % (bond_member, bond_name))
        shutdown_bringup_interface_in_kernel(node.tgen, node.name, bond_member, True)

    shutdown_bringup_interface_in_kernel(node.tgen, node.name, bond_name, True)

    if bridge:
        node.run("ip link set dev %s master %s" % (bond_name, bridge))
        node.run("/sbin/bridge link set dev %s priority 8" % bond_name)
        node.run("/sbin/bridge vlan del vid 1 dev %s" % bond_name)
        node.run("/sbin/bridge vlan del vid 1 untagged pvid dev %s" % bond_name)
        node.run("/sbin/bridge vlan add vid 1000 dev %s" % bond_name)
        node.run("/sbin/bridge vlan add vid 1000 untagged pvid dev %s" % bond_name)


def config_mcast_tunnel_termination_device(node):
    """Create the dummy device used for EVPN-PIM VXLAN termination."""
    create_interface_in_kernel(node.tgen, node.name, "ipmr-lo", up=False)
    node.run("ip link set dev ipmr-lo mtu 16000")
    node.run("ip link set dev ipmr-lo mode dormant")
    shutdown_bringup_interface_in_kernel(node.tgen, node.name, "ipmr-lo", True)


def config_bridge(node):
    """Create the VLAN-aware bridge used by the EVPN-MH topology."""
    node.run("ip link add dev bridge type bridge stp_state 0")
    node.run("ip link set dev bridge type bridge vlan_filtering 1")
    node.run("ip link set dev bridge mtu 9216")
    node.run("ip link set dev bridge type bridge ageing_time 1800")
    node.run("ip link set dev bridge type bridge mcast_snooping 0")
    node.run("ip link set dev bridge type bridge vlan_stats_enabled 1")
    shutdown_bringup_interface_in_kernel(node.tgen, node.name, "bridge", True)
    node.run("/sbin/bridge vlan add vid 1000 dev bridge self")


def config_vxlan(node, node_ip):
    """Create the VNI 1000 VXLAN device and attach it to the bridge."""
    node.run("ip link add dev vx-1000 type vxlan id 1000 dstport 4789")
    node.run("ip link set dev vx-1000 type vxlan nolearning")
    node.run("ip link set dev vx-1000 type vxlan local %s" % node_ip)
    node.run("ip link set dev vx-1000 type vxlan ttl 64")
    node.run("ip link set dev vx-1000 mtu 9152")
    node.run("ip link set dev vx-1000 type vxlan dev ipmr-lo group 239.1.1.100")
    shutdown_bringup_interface_in_kernel(node.tgen, node.name, "vx-1000", True)

    node.run("ip link set dev vx-1000 master bridge")
    node.run("/sbin/bridge link set dev vx-1000 neigh_suppress on")
    node.run("/sbin/bridge link set dev vx-1000 learning off")
    node.run("/sbin/bridge link set dev vx-1000 priority 8")
    node.run("/sbin/bridge vlan del vid 1 dev vx-1000")
    node.run("/sbin/bridge vlan del vid 1 untagged pvid dev vx-1000")
    node.run("/sbin/bridge vlan add vid 1000 dev vx-1000")
    node.run("/sbin/bridge vlan add vid 1000 untagged pvid dev vx-1000")


def config_svi(node, svi_pip):
    """Create the VLAN 1000 SVI and its anycast macvlan."""
    node.run("ip link add link bridge name vlan1000 type vlan id 1000 protocol 802.1q")
    create_address_on_interface(node.tgen, node.name, "vlan1000", "%s/24" % svi_pip)
    shutdown_bringup_interface_in_kernel(node.tgen, node.name, "vlan1000", True)
    topotest.sysctl_assure(
        node.net, "net.ipv4.conf.vlan1000.arp_accept", 1, raises=True
    )
    node.run("ip link add link vlan1000 name vlan1000-v0 type macvlan mode private")
    topotest.sysctl_assure(
        node.net, "net.ipv6.conf.vlan1000-v0.accept_dad", 0, raises=True
    )
    topotest.sysctl_assure(
        node.net, "net.ipv6.conf.vlan1000-v0.dad_transmits", 0, raises=True
    )
    configure_interface_mac(
        node.tgen, {node.name: {"vlan1000-v0": "00:00:5e:00:01:01"}}
    )
    shutdown_bringup_interface_in_kernel(node.tgen, node.name, "vlan1000-v0", True)
    create_address_on_interface(node.tgen, node.name, "vlan1000-v0", "45.0.0.1/24")


def config_host(host_name, host, host_ip, host_mac):
    """Configure a dual-attached host bond and its address/MAC."""
    bond_members = [host_name + "-eth0", host_name + "-eth1"]
    config_bond(host, "torbond", bond_members, "00:00:00:00:00:00")
    create_address_on_interface(host.tgen, host.name, "torbond", host_ip)
    configure_interface_mac(host.tgen, {host.name: {"torbond": host_mac}})


def ping_anycast_gw(tgen, host_names):
    """Send an ARP request for the anycast gateway from each host."""
    python3_path = tgen.net.get_exec_path(["python3", "python"])
    script_path = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "scapy_sendpkt.py")
    )
    ping_cmd = [
        python3_path,
        script_path,
        "--imports=Ether,ARP",
        "--interface=torbond",
        'Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst="45.0.0.1")',
    ]
    for host_name in host_names:
        host = tgen.net.hosts[host_name]
        host.cmd_status(ping_cmd, warn=False, stderr=subprocess.STDOUT)


def check_mac_on_dev(dut, dev, mac, expect_present):
    """Check whether a MAC is present in a device's kernel FDB."""
    out = dut.run("bridge fdb show dev %s" % dev)
    present = mac.lower() in out.lower()
    if expect_present and not present:
        return "MAC %s missing on %s" % (mac, dev)
    if not expect_present and present:
        return "MAC %s unexpectedly present on %s: %s" % (mac, dev, out)
    return None
