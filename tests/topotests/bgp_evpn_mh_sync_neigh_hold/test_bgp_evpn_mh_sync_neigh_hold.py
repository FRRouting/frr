#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
When an ES peer withdraws the MAC-IP route of a neighbor synced to this
ToR, zebra starts the hold timer that ages out the neighbor's peer-active
flag, but only while the neighbor's SVI is operative. With the SVI down the
flag must stay until the SVI comes back and BGP refreshes the neighbor.

              spine1
             /      \\
          tora      torb      (ES 1 on hostbond1, VNI 1000, SVI vlan1000)
             \\      /
                h1

h1 is only reachable through tora, so tora learns its neighbor locally and
torb has it through the sync route only (peer-active, local-inactive).
"""

import os
import re
import sys
import time
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

VNI = 1000
ESI = "03:44:38:39:ff:ff:01:00:00:01"
ES_SYS_MAC = "44:38:39:ff:ff:01"
HOST_IP = "45.0.0.10"
HOST_MAC = "00:00:00:00:00:10"
TOR_IPS = {"tora": "10.0.0.1", "torb": "10.0.0.2"}
SVI_IPS = {"tora": "45.0.0.2", "torb": "45.0.0.3"}
NEIGH_HOLDTIME = 5


def build_topo(tgen):
    tgen.add_router("spine1")
    tgen.add_router("tora")
    tgen.add_router("torb")
    tgen.add_host("h1", "{}/24".format(HOST_IP), "via {}".format(SVI_IPS["tora"]))

    tgen.add_link(tgen.gears["spine1"], tgen.gears["tora"], "spine1-eth0", "tora-eth0")
    tgen.add_link(tgen.gears["spine1"], tgen.gears["torb"], "spine1-eth1", "torb-eth0")
    tgen.add_link(tgen.gears["h1"], tgen.gears["tora"], "h1-eth0", "tora-eth1")
    tgen.add_link(tgen.gears["h1"], tgen.gears["torb"], "h1-eth1", "torb-eth1")


def config_tor(tor):
    name = tor.name
    cmds = [
        "ip link add dev bridge type bridge stp_state 0 vlan_filtering 1",
        "ip link set dev bridge up",
        "bridge vlan add vid {} dev bridge self".format(VNI),
        "ip link add dev vx-{0} type vxlan id {0} dstport 4789 local {1} "
        "nolearning".format(VNI, TOR_IPS[name]),
        "ip link set dev vx-{} master bridge".format(VNI),
        "bridge link set dev vx-{} neigh_suppress on learning off".format(VNI),
        "bridge vlan del vid 1 dev vx-{}".format(VNI),
        "bridge vlan add vid {0} pvid untagged dev vx-{0}".format(VNI),
        "ip link set dev vx-{} up".format(VNI),
        "ip link add dev hostbond1 type bond mode 802.3ad lacp_rate 1 "
        "miimon 100 min_links 1 ad_actor_system {}".format(ES_SYS_MAC),
        "ip link set dev {}-eth1 down".format(name),
        "ip link set dev {}-eth1 master hostbond1".format(name),
        "ip link set dev {}-eth1 up".format(name),
        "ip link set dev hostbond1 master bridge",
        "bridge vlan del vid 1 dev hostbond1",
        "bridge vlan add vid {} pvid untagged dev hostbond1".format(VNI),
        "ip link set dev hostbond1 up",
        "ip link add link bridge name vlan{0} type vlan id {0}".format(VNI),
        "ip addr add {}/24 dev vlan{}".format(SVI_IPS[name], VNI),
        "ip link set dev vlan{} up".format(VNI),
    ]
    for cmd in cmds:
        tor.cmd_raises(cmd)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("EVPN support is required")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # Keep h1 silent towards torb: no IPv6 traffic on any link.
    h1 = tgen.gears["h1"]
    h1.cmd_raises("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
    h1.cmd_raises("sysctl -w net.ipv6.conf.default.disable_ipv6=1")
    for intf in ("h1-eth0", "h1-eth1"):
        h1.cmd_raises("sysctl -w net.ipv6.conf.{}.disable_ipv6=1".format(intf))
    h1.cmd_raises("ip link set dev h1-eth0 down")
    h1.cmd_raises("ip link set dev h1-eth0 address {}".format(HOST_MAC))
    h1.cmd_raises("ip link set dev h1-eth0 up")
    h1.cmd_raises("ip link set dev h1-eth1 up")

    for name in ("tora", "torb"):
        config_tor(tgen.gears[name])

    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(name)),
            [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_BGP, None)],
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def neigh_cmp(router, expected):
    output = router.vtysh_cmd(
        "show evpn arp-cache vni {} ip {} json".format(VNI, HOST_IP), isjson=True
    )
    return topotest.json_cmp(output, expected)


def zebra_log(router):
    with open(os.path.join(router.gearlogdir, "zebra.log"), encoding="utf-8") as f:
        return f.read()


def test_es_peers_converged():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for name, peer in (("tora", "torb"), ("torb", "tora")):
        router = tgen.gears[name]
        expected = {"esi": ESI, "vteps": [{"vtep_ip": TOR_IPS[peer]}]}
        test_func = partial(
            topotest.router_json_cmp,
            router,
            "show bgp l2vpn evpn es {} json".format(ESI),
            expected,
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "{} does not see {} on ES {}".format(name, peer, ESI)


def test_neigh_synced_to_es_peer():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tora = tgen.gears["tora"]
    torb = tgen.gears["torb"]
    h1 = tgen.gears["h1"]

    def _learn():
        h1.cmd("ping -c 1 -W 1 {}".format(SVI_IPS["tora"]))
        return neigh_cmp(
            tora,
            {
                "type": "local",
                "state": "active",
                "mac": HOST_MAC,
                "localInactive": None,
            },
        )

    _, result = topotest.run_and_expect(_learn, None, count=30, wait=1)
    assert result is None, "tora did not learn {} locally".format(HOST_IP)

    expected = {
        "type": "local",
        "mac": HOST_MAC,
        "localInactive": True,
        "peerActive": True,
        "peerActiveHold": None,
    }
    test_func = partial(neigh_cmp, torb, expected)
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "torb has no peer-active {}: {}".format(HOST_IP, result)


def test_sync_neigh_del_with_svi_down():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    tora = tgen.gears["tora"]
    torb = tgen.gears["torb"]
    expected = {
        "type": "local",
        "mac": HOST_MAC,
        "peerActive": True,
        "peerActiveHold": None,
    }

    # The neighbor's SVI goes down on torb; the kernel flushes the entry and
    # zebra keeps it as it is still synced from tora.
    torb.cmd_raises("ip link set dev vlan{} down".format(VNI))
    test_func = partial(neigh_cmp, torb, expected)
    _, result = topotest.run_and_expect(test_func, None, count=10, wait=1)
    assert result is None, "torb lost {} on SVI down: {}".format(HOST_IP, result)

    # tora goes away and withdraws the sync route.
    tora.vtysh_cmd("""
        configure terminal
         router bgp 65001
          neighbor 10.1.1.1 shutdown
        """)

    pattern = re.compile(
        r"sync-neigh vni {} ip {} DEL: .* is not operative, "
        r"not starting hold_timer".format(VNI, re.escape(HOST_IP))
    )

    def _sync_neigh_deleted():
        return pattern.search(zebra_log(torb)) is not None

    _, result = topotest.run_and_expect(_sync_neigh_deleted, True, count=30, wait=1)
    assert result, "torb did not handle the sync neighbor delete"

    # Let a hold timer expire, had one been started.
    first_diff = None
    for _ in range(NEIGH_HOLDTIME + 2):
        time.sleep(1)
        diff = neigh_cmp(torb, expected)
        if diff and first_diff is None:
            first_diff = diff
    last_diff = neigh_cmp(torb, expected)

    hold_lines = [
        line
        for line in zebra_log(torb).splitlines()
        if HOST_IP in line and re.search(r"hold (start|expired)", line)
    ]
    assert first_diff is None and last_diff is None, (
        "torb aged out peer-active on {} with its SVI down.\n"
        "first change: {}\nafter {}s hold time: {}\nzebra: {}".format(
            HOST_IP, first_diff, NEIGH_HOLDTIME, last_diff, hold_lines
        )
    )


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
