#!/usr/bin/env python
# SPDX-License-Identifier: ISC
"""EVPN external MAC learning through Zebra's dataplane provider API."""

import json
import re
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

CWD = Path(__file__).resolve().parent
sys.path.append(str(CWD.parent))

from lib import evpn, topotest
from lib.common_config import (
    attach_linux_bridge_port,
    create_address_on_interface,
    delete_linux_interface,
    detach_linux_bridge_port,
    get_interface_in_kernel,
    set_linux_interface_mtu,
    shutdown_bringup_interface_in_kernel,
)
from lib.topogen import Topogen, get_frrdir

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
    pytest.mark.skipif(
        not topotest.platform_has_evpn(),
        reason="requires Linux EVPN",
    ),
]

VNI = 1000
VTEPS = {"r1": "192.0.2.1", "r2": "192.0.2.2", "r3": "192.0.2.3"}
ESI = "03:44:38:39:ff:ff:01:00:00:01"
LEARN = "learn"
AGE = "age"


def setup_module():
    topotest.require_frr_module("dplane_test_mac", "dev-build", get_frrdir())


def _expect(check, expected, description):
    reached, result = topotest.run_and_expect(check, expected, count=30, wait=0.5)
    assert reached, f"{description}. Expected {expected!r}, got {result!r}"


def _show(router, daemon, command):
    return json.loads(router.vtysh_cmd(f"{command} json", daemon=daemon, raises=True))


def _configure(router, *commands, daemon=None):
    router.vtysh_cmd(
        "\n".join(("configure terminal", *commands, "end", "")),
        daemon=daemon,
        raises=True,
    )


def _zebra_mac(router, mac):
    return _show(router, "zebra", f"show evpn mac vni {VNI} mac {mac}").get(mac, {})


def _bgp_mac(router, mac):
    routes = _show(router, "bgpd", "show bgp l2vpn evpn route type macip")
    return mac in json.dumps(routes)


def _bgp_neighbor_mac(router, neighbor, mac, direction):
    routes = _show(
        router, "bgpd", f"show bgp l2vpn evpn neighbors {neighbor} {direction}"
    )
    return mac in json.dumps(routes)


def _block_remote_mac_import(router, neighbor):
    _configure(
        router,
        "route-map NO-REMOTE-MACS deny 10",
        "match evpn route-type macip",
        "exit",
        "route-map NO-REMOTE-MACS permit 20",
        "exit",
        "router bgp 65000",
        "address-family l2vpn evpn",
        f"neighbor {neighbor} route-map NO-REMOTE-MACS in",
        daemon="bgpd",
    )


def _test_command(router, command):
    output = router.vtysh_cmd(command, daemon="zebra", raises=True)
    assert not output.strip(), output


@contextmanager
def _hold_kernel_writes(router):
    _test_command(router, "test asic hold")
    try:
        yield
    finally:
        _test_command(router, "test asic release")


class Asic:
    def __init__(self, router):
        self.router = router
        self.sequence = 0

    def updates(self):
        return _show(self.router, "zebra", "show test asic updates")

    def wait_for_update(self, mac, action, *, remote=True, static=None):
        def find_update():
            for row in self.updates():
                if row["sequence"] < self.sequence:
                    continue
                if row["mac"] != mac or row["remote"] != remote:
                    continue
                if static is not None and row["static"] != static:
                    continue
                self.sequence = row["sequence"] + 1
                assert row["install"] == (action == LEARN), row
                return row
            return None

        reached, result = topotest.run_and_expect_type(
            find_update, dict, count=30, wait=0.5
        )
        assert reached, f"No completed {action} for {mac}. Updates: {self.updates()}"
        return result


def _kernel_mac(router, mac, dev):
    return next(iter(evpn.bridge_fdb_entries(router, dev, mac)), {})


def _bgp_state(router, neighbor):
    return _show(router, "bgpd", f"show bgp neighbors {neighbor}")[neighbor]["bgpState"]


def _create_vxlan(router):
    evpn.add_vxlan_bridge_port(
        router, "vxlan0", "br0", VNI, VTEPS[router.name], access_vlan=VNI
    )


def _delete_kernel_mac(router, mac, port):
    evpn.delete_bridge_fdb_entry(router, mac, port, vlan=VNI)


def _send(peer, router, action, mac, port="access0", sticky=False):
    assert peer.router is router
    suffix = " sticky" if sticky else ""
    _test_command(router, f"test asic mac {action} {port} {VNI} {mac}{suffix}")


def _learn_mac(router, mac, port, provider):
    if provider is not None:
        _send(provider, router, LEARN, mac, port)
    else:
        evpn.program_dynamic_bridge_fdb_entry(router, mac, port, VNI, replace=True)


def _assert_local(r1, r2, mac, port="access0", sticky=False):
    def learned():
        entry = _zebra_mac(r1, mac)
        remote = _zebra_mac(r2, mac)
        fdb = _kernel_mac(r1, mac, port)
        return (
            entry.get("type") == "local"
            and entry.get("intf") == port
            and not entry.get("localInactive")
            and entry.get("stickyMac", False) == sticky
            and remote.get("type") == "remote"
            and remote.get("stickyMac", False) == sticky
            and _bgp_mac(r1, mac)
            and _bgp_mac(r2, mac)
            and "extern_learn" in fdb.get("flags", [])
        )

    _expect(learned, True, f"{mac} active on {port} and advertised to the peer")


def _assert_withdrawn(r1, mac, port, r2=None):
    _expect(
        lambda: (
            not _zebra_mac(r1, mac)
            and not _kernel_mac(r1, mac, port)
            and not _bgp_mac(r1, mac)
            and (r2 is None or not _bgp_mac(r2, mac))
        ),
        True,
        f"{mac} removed from kernel, Zebra and BGP",
    )


@contextmanager
def _topology(
    request, tmp_path, *, third_peer=False, external_learn=True, redirect_off=False
):
    names = ("r1", "r2", "r3") if third_peer else ("r1", "r2")
    tgen = Topogen({"s1": tuple(f"{name}:uplink" for name in names)}, request.node.name)
    options = "-M dplane_test_mac"
    if external_learn:
        options += " --kernel-mac-ext-learn"
    peers = {}
    try:
        tgen.start_topology()
        r1, r2 = (tgen.gears[name] for name in names[:2])
        for name in names:
            router = tgen.gears[name]
            neighbor_names = names[1:] if router is r1 else ("r1",)
            neighbors = tuple(VTEPS[peer] for peer in neighbor_names)
            shutdown_bringup_interface_in_kernel(tgen, name, "uplink", True)
            evpn.setup_evpn_access_bridge(router, "br0", VNI, ("access0", "access1"))
            _create_vxlan(router)

            peers[name] = Asic(router)
            config = tmp_path / f"{name}.conf"
            config.write_text(
                "evpn mh mac-holdtime 0\n"
                + ("evpn mh redirect-off\n" if redirect_off and name == "r1" else "")
                + "interface uplink\n"
                f" ip address {VTEPS[name]}/{29 if third_peer else 30}\n"
                "exit\n"
                f"router bgp 65000\n"
                f" bgp router-id {VTEPS[name]}\n"
                + "".join(
                    f" neighbor {address} remote-as 65000\n" for address in neighbors
                )
                + " address-family l2vpn evpn\n"
                + "".join(f"  neighbor {address} activate\n" for address in neighbors)
                + "  advertise-all-vni\n exit-address-family\n"
            )
            router.load_frr_config(str(config), daemons=[("zebra", options), "bgpd"])

        tgen.start_router()
        assert not tgen.routers_have_failure(), tgen.errors
        _expect(lambda: _bgp_state(r1, VTEPS["r2"]), "Established", "EVPN BGP session")
        _expect(
            lambda: VTEPS["r2"]
            in json.dumps(_show(r1, "zebra", f"show evpn vni {VNI}")),
            True,
            "remote VTEP discovered",
        )
        yield r1, r2, peers
    finally:
        tgen.stop_topology()


@pytest.fixture
def topology(request, tmp_path):
    with _topology(request, tmp_path) as (r1, r2, peers):
        yield r1, r2, peers["r1"], peers["r2"]


def test_external_provider_requires_opt_in(request, tmp_path):
    with _topology(request, tmp_path, external_learn=False) as (r1, r2, peers):
        mac = "02:00:00:40:00:02"
        _send(peers["r1"], r1, LEARN, mac)
        assert not _zebra_mac(r1, mac)
        assert not _kernel_mac(r1, mac, "access0")
        assert not _bgp_mac(r1, mac)
        assert not _bgp_mac(r2, mac)


@pytest.mark.parametrize("external_learn", [False, True], ids=["kernel", "external"])
def test_kernel_can_restore_router_mac(request, tmp_path, external_learn):
    with _topology(request, tmp_path, external_learn=external_learn) as (r1, r2, peers):
        provider = peers["r1"]
        l3vni = 2000
        rmac = "02:00:00:00:39:02"
        kernel_only_mac = "02:00:00:00:39:03"
        prefix = "198.51.100.2/32"
        for router, mac in ((r1, "02:00:00:00:39:01"), (r2, rmac)):
            evpn.setup_evpn_l3vni(
                router,
                "tenant",
                "br-l3",
                "vxlan-l3",
                vni=l3vni,
                local_ip=VTEPS[router.name],
                router_mac=mac,
            )
            _configure(router, "vrf tenant", f"vni {l3vni}")

        create_address_on_interface(r2.tgen, r2.name, "br-l3", prefix)
        _configure(
            r2,
            "router bgp 65000 vrf tenant",
            "address-family ipv4 unicast",
            f"network {prefix}",
            "exit-address-family",
            "address-family l2vpn evpn",
            "advertise ipv4 unicast",
            daemon="bgpd",
        )

        def bridge_row_present():
            return any(
                row.get("master") == "br-l3"
                for row in evpn.bridge_fdb_entries(r1, "vxlan-l3", rmac)
            )

        def route_and_rmac_present():
            route = _show(r1, "bgpd", f"show bgp vrf tenant ipv4 unicast {prefix}")
            rmacs = _show(r1, "zebra", f"show evpn rmac vni {l3vni}")
            return bool(route.get("paths")) and rmac in json.dumps(rmacs)

        installed = provider.wait_for_update(rmac, LEARN)
        assert installed["vtep"] == VTEPS["r2"]
        assert bridge_row_present()
        assert route_and_rmac_present()

        with _hold_kernel_writes(r1):
            evpn.program_dynamic_bridge_fdb_entry(r1, kernel_only_mac, "access0", VNI)
            evpn.delete_bridge_fdb_entry(r1, rmac, "vxlan-l3")
            set_linux_interface_mtu(r1, "access0", 1400)
            _expect(
                lambda: _show(r1, "zebra", "show interface access0")["access0"]["mtu"],
                1400,
                "Zebra handled the link notification after the FDB notifications",
            )
            assert _kernel_mac(r1, kernel_only_mac, "access0")
            assert bool(_zebra_mac(r1, kernel_only_mac)) is (not external_learn)
            _expect(
                lambda: _bgp_mac(r1, kernel_only_mac),
                not external_learn,
                "only kernel mode advertises the kernel-learned host MAC",
            )
            assert not bridge_row_present()
            assert route_and_rmac_present()

        restored = provider.wait_for_update(rmac, LEARN)
        assert restored["ifindex"] == installed["ifindex"]
        assert restored["vtep"] == installed["vtep"]
        assert restored["errno"] == 0
        assert bridge_row_present()
        assert route_and_rmac_present()


@pytest.fixture(scope="class")
def shared_topology(request, tmp_path_factory):
    # Topogen has one active topology per process. Class scope keeps the
    # shared topology from overlapping with the isolated scenarios.
    with _topology(request, tmp_path_factory.mktemp("mac-topology")) as (r1, r2, peers):
        yield r1, r2, peers["r1"], peers["r2"]


class TestMacUpdates:
    def test_kernel_can_restore_flood_entry(self, shared_topology):
        r1, *_ = shared_topology

        def flood_entry():
            fdb = evpn.bridge_fdb_entries(r1, "vxlan0")
            return any(
                row["mac"] == "00:00:00:00:00:00" and row.get("dst") == VTEPS["r2"]
                for row in fdb
            )

        _expect(flood_entry, True, "remote IMET route programmed a VXLAN flood entry")
        evpn.delete_bridge_fdb_entry(
            r1, "00:00:00:00:00:00", "vxlan0", vtep=VTEPS["r2"]
        )
        _expect(
            flood_entry, True, "kernel flood-list delete caused Zebra to restore it"
        )

    def test_local_learn_move_and_age(self, shared_topology):
        r1, r2, peer, _ = shared_topology
        mac = "02:00:00:00:01:01"

        _send(peer, r1, LEARN, mac)
        _assert_local(r1, r2, mac)

        _send(peer, r1, LEARN, mac)
        _send(peer, r1, LEARN, mac, "access1")
        _assert_local(r1, r2, mac, "access1")
        assert not _kernel_mac(r1, mac, "access0")

        # A direct kernel delete is visible in the FDB, but the ASIC still owns
        # the route. The later provider delete must also work with the FDB already gone.
        _delete_kernel_mac(r1, mac, "access1")

        def access_mtu():
            return _show(r1, "zebra", "show interface access1")["access1"]["mtu"]

        original_mtu = access_mtu()
        set_linux_interface_mtu(r1, "access1", 1400)
        _expect(
            access_mtu,
            1400,
            "link notification following the kernel delete",
        )
        assert _zebra_mac(r1, mac)["intf"] == "access1"
        assert _bgp_mac(r2, mac)
        assert not _kernel_mac(r1, mac, "access1")
        _send(peer, r1, AGE, mac, "access1")
        _assert_withdrawn(r1, mac, "access1", r2)
        _assert_withdrawn(r2, mac, "vxlan0", r1)
        set_linux_interface_mtu(r1, "access1", original_mtu)
        _expect(access_mtu, original_mtu, "shared access port MTU restored")

    def test_remote_type2_update_and_withdraw(self, shared_topology):
        r1, r2, peer, other_peer = shared_topology
        mac = "02:00:00:00:02:01"

        _send(other_peer, r2, LEARN, mac)
        update = peer.wait_for_update(mac, LEARN)
        vxlan = get_interface_in_kernel(r1.tgen, r1.name, "vxlan0")
        assert update["ifindex"] == vxlan["ifindex"]
        assert update["vtep"] == VTEPS["r2"]
        assert update["vlan"] == VNI
        assert update["vni"] == VNI
        assert update["nhg"] == 0
        assert _zebra_mac(r1, mac)["remoteVtep"] == VTEPS["r2"]
        assert _bgp_mac(r1, mac)
        fdb = evpn.bridge_fdb_entries(r1, "vxlan0", mac)
        assert any(entry.get("master") == "br0" for entry in fdb), fdb
        assert any(entry.get("dst") == VTEPS["r2"] for entry in fdb), fdb

        _send(other_peer, r2, AGE, mac)
        withdrawal = peer.wait_for_update(mac, AGE)
        assert withdrawal["vtep"] == update["vtep"]
        _assert_withdrawn(r1, mac, "vxlan0", r2)
        _assert_withdrawn(r2, mac, "access0", r1)


@pytest.fixture(scope="class")
def remote_withdraw_topology(shared_topology):
    # Keep R2's source independent of R1's advertisements for this class.
    _block_remote_mac_import(shared_topology[1], VTEPS["r1"])
    return shared_topology


class TestRemoteWithdrawRaces:
    @pytest.mark.parametrize("remote_fdb", ["installed", "queued", "missing-self"])
    @pytest.mark.parametrize(
        "local_first", [True, False], ids=["learn-first", "withdraw-first"]
    )
    def test_remote_withdraw_races_local_learn(
        self, remote_withdraw_topology, remote_fdb, local_first
    ):
        r1, r2, peer, other_peer = remote_withdraw_topology
        case = 2 * ("installed", "queued", "missing-self").index(remote_fdb) + int(
            local_first
        )
        mac = f"02:00:00:00:0a:{2 * case + 1:02x}"
        marker = f"02:00:00:00:0a:{2 * case + 2:02x}"
        r2_addr = VTEPS["r2"]

        def advertise_remote():
            _send(other_peer, r2, LEARN, mac)
            _expect(
                lambda: _zebra_mac(r1, mac).get("remoteVtep"),
                r2_addr,
                "Zebra selected the remote VTEP",
            )

        def withdraw_remote():
            _send(other_peer, r2, AGE, mac)
            _expect(
                lambda: _bgp_neighbor_mac(r1, r2_addr, mac, "routes"),
                False,
                "BGP removed the remote path",
            )

        def learn_local():
            _send(peer, r1, LEARN, mac, "access1")
            _expect(
                lambda: _zebra_mac(r1, mac).get("intf") == "access1"
                and _bgp_neighbor_mac(r1, r2_addr, mac, "advertised-routes"),
                True,
                "Zebra selected the ASIC learn and BGP advertised the local route",
            )

        if remote_fdb != "queued":
            advertise_remote()
            peer.wait_for_update(mac, LEARN)
            assert any(
                row.get("dst") == r2_addr
                for row in evpn.bridge_fdb_entries(r1, "vxlan0", mac)
            )

        with _hold_kernel_writes(r1):
            if remote_fdb == "queued":
                advertise_remote()
            if remote_fdb == "missing-self":
                evpn.delete_bridge_fdb_entry(r1, mac, "vxlan0", vtep=r2_addr)
                fdb = evpn.bridge_fdb_entries(r1, "vxlan0", mac)
                assert any(row.get("master") == "br0" for row in fdb), fdb
                assert all("dst" not in row for row in fdb), fdb
            if local_first:
                learn_local()
                withdraw_remote()
            else:
                withdraw_remote()
                _expect(
                    lambda: _zebra_mac(r1, mac), {}, "Zebra removed the remote path"
                )
                learn_local()

            # Main-thread and BGP state have changed. Previously queued writes
            # still have to run and must leave no stale VXLAN/VTEP entry behind.
            assert not _kernel_mac(r1, mac, "access1")
            assert bool(_kernel_mac(r1, mac, "vxlan0")) == (remote_fdb != "queued")
            _send(other_peer, r2, LEARN, marker)
            _expect(
                lambda: _zebra_mac(r1, marker).get("remoteVtep"),
                r2_addr,
                "Zebra queued the dataplane marker after the race",
            )

        peer.wait_for_update(marker, LEARN)
        remote_updates = [
            message["install"]
            for message in peer.updates()
            if message["mac"] == mac and "vtep" in message
        ]
        assert remote_updates and remote_updates[0] is True, remote_updates
        assert remote_updates[-1] is False, remote_updates
        assert not evpn.bridge_fdb_entries(r1, "vxlan0", mac)
        assert "extern_learn" in _kernel_mac(r1, mac, "access1").get("flags", [])
        assert _zebra_mac(r1, mac).get("intf") == "access1"
        assert _bgp_neighbor_mac(r1, r2_addr, mac, "advertised-routes")

        _send(peer, r1, AGE, mac, "access1")
        _assert_withdrawn(r1, mac, "access1", r2)
        assert not evpn.bridge_fdb_entries(r1, "vxlan0", mac)
        _send(other_peer, r2, AGE, marker)
        peer.wait_for_update(marker, AGE)
        _assert_withdrawn(r1, marker, "vxlan0", r2)


@pytest.mark.parametrize("order", ["add-first", "age-first", "existing-path"])
def test_local_age_races_remote_mac_add(topology, order):
    r1, r2, peer, other_peer = topology
    mac = "02:00:00:00:0c:01"
    marker = "02:00:00:00:0c:02"
    r2_addr = VTEPS["r2"]

    def advertise_remote():
        _send(other_peer, r2, LEARN, mac)
        _expect(
            lambda: _zebra_mac(r1, mac).get("remoteVtep"),
            r2_addr,
            "Zebra selected the BGP mobility update",
        )

    if order == "existing-path":
        _block_remote_mac_import(r2, VTEPS["r1"])
        advertise_remote()
        peer.wait_for_update(mac, LEARN)
        _send(peer, r1, LEARN, mac)
        _expect(
            lambda: _bgp_neighbor_mac(r1, r2_addr, mac, "advertised-routes"),
            True,
            "BGP selected and advertised the local MAC over the existing remote path",
        )
        peer.wait_for_update(mac, AGE)
        assert _bgp_neighbor_mac(r1, r2_addr, mac, "routes")
        assert _kernel_mac(r1, mac, "access0")
    else:
        _send(peer, r1, LEARN, mac)
        _assert_local(r1, r2, mac)

    with _hold_kernel_writes(r1):
        if order == "add-first":
            advertise_remote()
            _send(peer, r1, AGE, mac)
        else:
            _send(peer, r1, AGE, mac)
            if order == "age-first":
                _expect(
                    lambda: not _zebra_mac(r1, mac) and not _bgp_mac(r2, mac),
                    True,
                    "BGP withdrew the local path before the remote MAC appeared",
                )
                advertise_remote()
            else:
                _expect(
                    lambda: _zebra_mac(r1, mac).get("remoteVtep"),
                    r2_addr,
                    "Zebra selected the existing remote path without a new BGP update",
                )

        # Send a duplicate age-out and then a witness through the provider.
        _send(peer, r1, AGE, mac)
        _send(peer, r1, LEARN, marker)
        _expect(
            lambda: _zebra_mac(r1, marker).get("intf"),
            "access0",
            "Zebra processed the ASIC age-outs before the witness learn",
        )
        assert _kernel_mac(r1, mac, "access0")
        assert not evpn.bridge_fdb_entries(r1, "vxlan0", mac)

    peer.wait_for_update(mac, LEARN)
    _expect(
        lambda: bool(_kernel_mac(r1, marker, "access0")),
        True,
        "the kernel processed the writes queued after the ASIC age-outs",
    )
    fdb = evpn.bridge_fdb_entries(r1, "vxlan0", mac)
    assert any(row.get("dst") == r2_addr for row in fdb), fdb
    assert any(row.get("master") == "br0" for row in fdb), fdb
    assert not _kernel_mac(r1, mac, "access0")
    assert _zebra_mac(r1, mac).get("remoteVtep") == r2_addr
    assert _bgp_neighbor_mac(r1, r2_addr, mac, "routes")
    assert not _bgp_neighbor_mac(r1, r2_addr, mac, "advertised-routes")

    _send(other_peer, r2, AGE, mac)
    peer.wait_for_update(mac, AGE)
    _assert_withdrawn(r1, mac, "vxlan0", r2)


def test_static_replay_on_port_up_and_flush_on_detach(topology):
    r1, r2, peer, _ = topology
    static = "02:00:00:00:03:01"
    dynamic = "02:00:00:00:03:02"
    marker = "02:00:00:00:03:09"

    shutdown_bringup_interface_in_kernel(r1.tgen, r1.name, "access0", False)
    _expect(
        lambda: "access0 is down"
        in r1.vtysh_cmd("show interface access0", daemon="zebra", raises=True).lower(),
        True,
        "Zebra observed the port going down",
    )
    _send(peer, r1, LEARN, static, sticky=True)
    _send(peer, r1, LEARN, dynamic)
    # Send a live-port learn after both down-port events. Wait for its Type-2
    # route at the BGP peer before checking the down-port MACs.
    _send(peer, r1, LEARN, marker, "access1")
    _assert_local(r1, r2, marker, "access1")
    for mac in (static, dynamic):
        assert not _zebra_mac(r1, mac)
        assert not _bgp_mac(r2, mac)
        assert not _kernel_mac(r1, mac, "access0")

    shutdown_bringup_interface_in_kernel(r1.tgen, r1.name, "access0", True)
    _assert_local(r1, r2, static, sticky=True)
    assert not _zebra_mac(r1, dynamic)
    assert not _kernel_mac(r1, dynamic, "access0")
    assert not _bgp_mac(r2, dynamic)

    detach_linux_bridge_port(r1, "access0")
    _assert_withdrawn(r1, static, "access0", r2)
    _assert_local(r1, r2, marker, "access1")


@pytest.mark.parametrize("transition", ["bridge-delete", "direct-move"])
def test_flush_port_before_old_bridge_mapping_is_lost(topology, transition):
    r1, r2, peer, _ = topology
    mac = "02:00:00:00:4c:01"

    if transition == "direct-move":
        evpn.setup_evpn_access_bridge(r1, "br1", VNI, ())
        _expect(
            lambda: bool(_show(r1, "zebra", "show interface br1").get("br1")),
            True,
            "Zebra discovered the new bridge",
        )

    _send(peer, r1, LEARN, mac)
    _assert_local(r1, r2, mac)

    # Linux sends a slave detach before both operations on the test kernel.
    # Exercise the handlers with the alternate notification orders first.
    if transition == "bridge-delete":
        _test_command(r1, "test asic bridge delete br0")
    else:
        _test_command(r1, "test asic bridge move access0 br1")

    assert _kernel_mac(r1, mac, "access0"), "the kernel still has the old FDB entry"
    stale_mac = _zebra_mac(r1, mac)
    if not stale_mac:
        _expect(
            lambda: _bgp_mac(r2, mac),
            False,
            "BGP processed the withdrawal before the real kernel event",
        )

    if transition == "bridge-delete":
        delete_linux_interface(r1, "br0")
    else:
        attach_linux_bridge_port(r1, "access0", "br1")
    _assert_withdrawn(r1, mac, "access0", r2)
    assert not stale_mac, f"Zebra retained the old MAC after {transition}: {stale_mac}"


def test_replay_asic_mac_when_vni_is_created(topology):
    r1, r2, peer, _ = topology
    mac = "02:00:00:00:04:01"

    delete_linux_interface(r1, "vxlan0")
    _expect(
        lambda: _show(r1, "zebra", f"show evpn vni {VNI}").get("vni"),
        None,
        "VNI removed",
    )
    _send(peer, r1, LEARN, mac)
    _expect(
        lambda: "extern_learn" in _kernel_mac(r1, mac, "access0").get("flags", []),
        True,
        "ASIC learn reached the kernel while the VNI was absent",
    )
    assert not _bgp_mac(r2, mac)

    # The dataplane read hook must restore the reported MAC without a
    # second ASIC learn.
    _create_vxlan(r1)
    _assert_local(r1, r2, mac)


def _configure_ethernet_segment(router, port, member, es_id):
    evpn.add_evpn_access_bond(router, port, member, "br0", VNI)
    _configure(
        router,
        f"interface {port}",
        f"evpn mh es-id {es_id}",
        "evpn mh es-sys-mac 44:38:39:ff:ff:01",
    )


def _set_up_ethernet_segment(r1, *peers):
    for router in (r1, *peers):
        _configure_ethernet_segment(router, "es0", "esmember", 1)

    def established():
        output = r1.vtysh_cmd("show evpn es", daemon="zebra", raises=True)
        return all(
            any(
                ESI in line and " up " in line and VTEPS[peer.name] in line
                for line in output.splitlines()
            )
            for peer in peers
        )

    _expect(established, True, "local Ethernet Segment has an operational peer")


@pytest.fixture
def ethernet_segment(topology):
    r1, r2, _, _ = topology
    _set_up_ethernet_segment(r1, r2)
    return topology


def _es_mac(router, mac, *, inactive, peer_active):
    entry = _zebra_mac(router, mac)
    return (
        entry.get("type") == "local"
        and entry.get("intf") == "es0"
        and entry.get("esi") == ESI
        and entry.get("localInactive", False) == inactive
        and entry.get("peerActive", False) == peer_active
    )


def _withdraw_peer(r1, remote):
    _configure(
        remote,
        "router bgp 65000",
        f"neighbor {VTEPS[r1.name]} shutdown",
        daemon="bgpd",
    )
    _expect(
        lambda: _bgp_state(r1, VTEPS[remote.name]) != "Established",
        True,
        "peer BGP session withdrawn",
    )


def _connect_evpn_peers(r2, r3):
    for router, neighbor in ((r2, r3), (r3, r2)):
        address = VTEPS[neighbor.name]
        _configure(
            router,
            "router bgp 65000",
            f"neighbor {address} remote-as 65000",
            "address-family l2vpn evpn",
            f"neighbor {address} activate",
            daemon="bgpd",
        )
    _expect(lambda: _bgp_state(r3, VTEPS[r2.name]), "Established", "R3-R2 EVPN session")


def _drain_three_peer_es(r1, r2, r3):
    # Drain received ES routes while the local segments still exist.
    for router, neighbor in ((r1, r2), (r1, r3), (r2, r3)):
        _withdraw_peer(router, neighbor)
    for router in (r1, r2, r3):
        _expect(
            lambda: not _show(router, "bgpd", f"show bgp l2vpn evpn es {ESI}").get(
                "vteps"
            ),
            True,
            f"{router.name} removed the remote ES VTEPs",
        )


def test_frr_restart_resynchronizes_local_and_remote_macs(topology):
    r1, r2, peer, other_peer = topology
    local = "02:00:00:00:09:01"
    remote = "02:00:00:00:09:02"

    _send(peer, r1, LEARN, local)
    _assert_local(r1, r2, local)
    _send(other_peer, r2, LEARN, remote)
    peer.wait_for_update(remote, LEARN)

    # Keep BGP down during startup to order its replay after the provider starts.
    _withdraw_peer(r1, r2)
    peer.wait_for_update(remote, AGE)
    r1.stop()
    r1.start()
    assert not r1.check_router_running()
    peer.sequence = 0
    _expect(
        lambda: _show(r1, "zebra", f"show evpn vni {VNI}").get("vni"),
        VNI,
        "VNI was rebuilt after the restart",
    )
    assert not _zebra_mac(r1, local)
    assert not _bgp_mac(r1, local)

    # Replay the ASIC's retained entry after the restart.
    _send(peer, r1, LEARN, local)
    _configure(
        r2,
        "router bgp 65000",
        f"no neighbor {VTEPS['r1']} shutdown",
        daemon="bgpd",
    )
    _assert_local(r1, r2, local)
    replay = peer.wait_for_update(remote, LEARN)
    assert replay["vtep"] == VTEPS["r2"]
    assert _zebra_mac(r1, remote)["type"] == "remote"
    assert _bgp_mac(r1, remote)


def test_frr_shutdown_with_held_mac_updates(topology):
    r1, r2, _, _ = topology
    _test_command(r1, "debug memstats-at-exit")
    _block_remote_mac_import(r2, VTEPS["r1"])

    def provider_queue():
        output = r1.vtysh_cmd(
            "show zebra dplane providers", daemon="zebra", raises=True
        )
        match = re.search(r"test-mac-hold .*?: in: (\d+), q: (\d+)", output)
        assert match, output
        return tuple(map(int, match.groups()))

    initial, _ = provider_queue()
    _test_command(r1, "test asic hold")
    macs = [f"02:00:00:4d:00:{index:02x}" for index in range(256)]
    r1.vtysh_cmd(
        "\n".join(f"test asic mac learn access0 {VNI} {mac}" for mac in macs) + "\n",
        daemon="zebra",
        raises=True,
    )

    def held_work_left_public_queue():
        received, queued = provider_queue()
        return received >= initial + len(macs) and queued == 0

    _expect(
        held_work_left_public_queue,
        True,
        "the held updates reached the provider before shutdown",
    )
    assert _zebra_mac(r1, macs[-1])
    assert not _kernel_mac(r1, macs[-1], "access0")

    r1.stop()
    assert "Zebra final shutdown" in r1.net.getLog("log", "zebra")
    stderr = r1.net.getStdErr("zebra")
    assert "Zebra DPlane Ctx" not in stderr, stderr


@pytest.mark.parametrize("first", ["asic-age", "peer-withdraw"])
@pytest.mark.parametrize("learned_first", ["peer", "asic"])
def test_two_source_withdrawal_orders(ethernet_segment, first, learned_first):
    r1, r2, peer, other_peer = ethernet_segment
    mac = "02:00:00:00:05:01"

    if learned_first == "peer":
        _send(other_peer, r2, LEARN, mac, "es0")
        _expect(
            lambda: _es_mac(r1, mac, inactive=True, peer_active=True),
            True,
            "only the ES peer owns the MAC",
        )
        _send(peer, r1, LEARN, mac, "es0")
    else:
        _send(peer, r1, LEARN, mac, "es0")
        _expect(
            lambda: _es_mac(r1, mac, inactive=False, peer_active=False)
            and _es_mac(r2, mac, inactive=True, peer_active=True)
            and bool(_kernel_mac(r1, mac, "es0"))
            and _bgp_mac(r1, mac),
            True,
            "only the ASIC owns the MAC, and the ES peer sees its advertisement",
        )
        _send(other_peer, r2, LEARN, mac, "es0")
    _expect(
        lambda: _es_mac(r1, mac, inactive=False, peer_active=True)
        and bool(_kernel_mac(r1, mac, "es0"))
        and _bgp_mac(r1, mac),
        True,
        "both sources own the MAC",
    )

    if first == "asic-age":
        _send(peer, r1, AGE, mac, "es0")
        _expect(
            lambda: _es_mac(r1, mac, inactive=True, peer_active=True),
            True,
            "peer-backed entry survives ASIC age-out",
        )
        _withdraw_peer(r1, r2)
    else:
        _withdraw_peer(r1, r2)
        _expect(
            lambda: _es_mac(r1, mac, inactive=False, peer_active=False)
            and bool(_kernel_mac(r1, mac, "es0"))
            and _bgp_mac(r1, mac),
            True,
            "ASIC-backed entry stays active and advertised after peer withdrawal",
        )
        _send(peer, r1, AGE, mac, "es0")

    _assert_withdrawn(r1, mac, "es0")


@pytest.mark.parametrize("departing", ["peer", "asic"])
@pytest.mark.parametrize("add_first", [True, False], ids=["add-first", "delete-first"])
def test_es_mac_handoff_with_kernel_writes_pending(
    ethernet_segment, departing, add_first
):
    r1, r2, peer, other_peer = ethernet_segment
    mac = "02:00:00:00:0b:01"
    marker = "02:00:00:00:0b:02"
    r2_addr = VTEPS["r2"]
    sources = {"asic": (r1, peer), "peer": (r2, other_peer)}
    arriving = "asic" if departing == "peer" else "peer"

    def send(source, op):
        router, provider = sources[source]
        _send(provider, router, op, mac, "es0")

    def expect_owner(asic, es_peer):
        _expect(
            lambda: _es_mac(r1, mac, inactive=not asic, peer_active=es_peer)
            and _bgp_neighbor_mac(r1, r2_addr, mac, "advertised-routes"),
            True,
            f"Zebra and BGP reflect ASIC={asic}, ES peer={es_peer}",
        )

    send(departing, LEARN)
    expect_owner(departing == "asic", departing == "peer")
    _expect(
        lambda: "extern_learn" in _kernel_mac(r1, mac, "es0").get("flags", []),
        True,
        "the initial owner's bridge FDB entry is installed",
    )

    with _hold_kernel_writes(r1):
        if add_first:
            send(arriving, LEARN)
            expect_owner(True, True)
            send(departing, AGE)
        else:
            send(departing, AGE)
            _expect(
                lambda: not _zebra_mac(r1, mac)
                and not _bgp_neighbor_mac(r1, r2_addr, mac, "advertised-routes"),
                True,
                "Zebra and BGP clear the MAC while neither source is present",
            )
            send(arriving, LEARN)
        expect_owner(arriving == "asic", arriving == "peer")

        # The old FDB entry still exists while the control-plane changes are
        # processed. A later dataplane completion will order the checks
        # after those writes.
        assert _kernel_mac(r1, mac, "es0")
        _send(other_peer, r2, LEARN, marker)
        _expect(
            lambda: _zebra_mac(r1, marker).get("remoteVtep"),
            r2_addr,
            "Zebra queued the dataplane marker after the handoff",
        )

    peer.wait_for_update(marker, LEARN)
    expect_owner(arriving == "asic", arriving == "peer")
    assert "extern_learn" in _kernel_mac(r1, mac, "es0").get("flags", [])
    assert not evpn.bridge_fdb_entries(r1, "vxlan0", mac)

    send(arriving, AGE)
    _assert_withdrawn(r1, mac, "es0", r2)
    _send(other_peer, r2, AGE, marker)
    peer.wait_for_update(marker, AGE)
    _withdraw_peer(r1, r2)


@pytest.mark.parametrize("first_peer", ["r2", "r3"])
def test_asic_age_with_two_es_peer_paths(request, tmp_path, first_peer):
    with _topology(request, tmp_path, third_peer=True) as (r1, r2, peers):
        r3 = r1.tgen.gears["r3"]
        _set_up_ethernet_segment(r1, r2, r3)
        mac = "02:00:00:00:0d:01"

        _send(peers["r1"], r1, LEARN, mac, "es0")
        _expect(
            lambda: _es_mac(r1, mac, inactive=False, peer_active=False)
            and bool(_kernel_mac(r1, mac, "es0")),
            True,
            "the ASIC owns the MAC before either peer advertises it",
        )
        for remote in (r2, r3):
            _send(peers[remote.name], remote, LEARN, mac, "es0")
            _expect(
                lambda: _bgp_neighbor_mac(r1, VTEPS[remote.name], mac, "routes"),
                True,
                f"{remote.name} advertised its independent Type-2 path",
            )
        _expect(
            lambda: _es_mac(r1, mac, inactive=False, peer_active=True),
            True,
            "the ASIC MAC is backed by ES peer paths",
        )

        first, last = (r2, r3) if first_peer == "r2" else (r3, r2)
        with _hold_kernel_writes(r1):
            _send(peers["r1"], r1, AGE, mac, "es0")
            _expect(
                lambda: _es_mac(r1, mac, inactive=True, peer_active=True),
                True,
                "the ASIC aged out and the local MAC is peer-backed",
            )
            _withdraw_peer(r1, first)
            _expect(
                lambda: _bgp_neighbor_mac(r1, VTEPS[last.name], mac, "routes")
                and _bgp_neighbor_mac(r1, VTEPS[last.name], mac, "advertised-routes")
                and _es_mac(r1, mac, inactive=True, peer_active=True),
                True,
                "the remaining peer path still backs the local MAC",
            )

        pin = peers["r1"].wait_for_update(mac, LEARN, remote=False, static=True)
        es_link = get_interface_in_kernel(r1.tgen, r1.name, "es0")
        assert pin["ifindex"] == es_link["ifindex"]
        assert "extern_learn" in _kernel_mac(r1, mac, "es0").get("flags", [])
        assert not evpn.bridge_fdb_entries(r1, "vxlan0", mac)

        _withdraw_peer(r1, last)
        _assert_withdrawn(r1, mac, "es0")
        assert not evpn.bridge_fdb_entries(r1, "vxlan0", mac)


def test_peer_proxy_pin_survives_mac_hold_expiry(request, tmp_path):
    with _topology(request, tmp_path, third_peer=True) as (r1, r2, peers):
        r3 = r1.tgen.gears["r3"]
        _set_up_ethernet_segment(r1, r2, r3)

        # R3 must keep receiving R2's active path after R1 stops importing it.
        _connect_evpn_peers(r2, r3)

        # Prefer the active path until the test denies Type-2 imports from R2
        # on R1. Leave the session and the ES routes up.
        for router in (r1, r3):
            _configure(
                router,
                "route-map FROM-R2 permit 10",
                "set weight 200",
                "exit",
                "router bgp 65000",
                "address-family l2vpn evpn",
                f"neighbor {VTEPS['r2']} route-map FROM-R2 in",
                daemon="bgpd",
            )

        mac = "02:00:00:00:38:01"
        marker = "02:00:00:00:38:02"
        _send(peers["r2"], r2, LEARN, mac, "es0")
        _expect(
            lambda: _es_mac(r1, mac, inactive=True, peer_active=True)
            and _es_mac(r3, mac, inactive=True, peer_active=True)
            and _bgp_neighbor_mac(r1, VTEPS["r3"], mac, "routes")
            and _bgp_neighbor_mac(r1, VTEPS["r3"], mac, "advertised-routes"),
            True,
            "R1 has an active route from R2 and a proxy fallback from R3",
        )
        provider = peers["r1"]
        pin = provider.wait_for_update(mac, LEARN, remote=False, static=True)
        assert "extern_learn" in _kernel_mac(r1, mac, "es0")["flags"]

        with _hold_kernel_writes(r1):
            _configure(
                r1,
                "route-map FROM-R2 deny 5",
                "match evpn route-type macip",
                daemon="bgpd",
            )
            r1.vtysh_cmd(
                f"clear bgp l2vpn evpn {VTEPS['r2']} soft in",
                daemon="bgpd",
                raises=True,
            )
            _expect(
                lambda: not _bgp_neighbor_mac(r1, VTEPS["r2"], mac, "routes")
                and not _zebra_mac(r1, mac).get("peerActive", False)
                and not _bgp_neighbor_mac(r1, VTEPS["r3"], mac, "advertised-routes"),
                True,
                "the hold expired and R1 withdrew its own Type-2 advertisement",
            )
            assert _kernel_mac(r1, mac, "es0")
            # A later completed pin lets us check the journal for intervening
            # writes even if a delete and reinstall leave the final FDB intact.
            _send(peers["r3"], r3, LEARN, marker, "es0")
            _expect(
                lambda: _es_mac(r1, marker, inactive=True, peer_active=True),
                True,
                "the later marker reached Zebra",
            )

        barrier = provider.wait_for_update(marker, LEARN, remote=False, static=True)
        writes = [
            update
            for update in provider.updates()
            if update["mac"] == mac
            and pin["sequence"] < update["sequence"] < barrier["sequence"]
        ]
        assert _es_mac(r1, mac, inactive=True, peer_active=False)
        assert _zebra_mac(r1, mac)["peerProxy"]
        assert "extern_learn" in _kernel_mac(r1, mac, "es0")["flags"]
        assert _bgp_neighbor_mac(r1, VTEPS["r3"], mac, "routes")

        _send(peers["r2"], r2, AGE, mac, "es0")
        provider.wait_for_update(mac, AGE, remote=False)
        _assert_withdrawn(r1, mac, "es0")

        _drain_three_peer_es(r1, r2, r3)

    assert not writes, f"unexpected FDB writes for the surviving proxy: {writes}"


@pytest.mark.parametrize("external_learn", [False, True], ids=["kernel", "external"])
def test_peer_proxy_advances_local_mac_sequence(request, tmp_path, external_learn):
    with _topology(
        request, tmp_path, third_peer=True, external_learn=external_learn
    ) as (r1, r2, peers):
        r3 = r1.tgen.gears["r3"]
        _set_up_ethernet_segment(r1, r2, r3)
        _connect_evpn_peers(r2, r3)
        # R1 gets the sequence from R3's proxy. Keep R2's learn independent
        # and make R3 proxy R2's route instead of R1's local advertisement.
        for router, neighbor in ((r1, r2), (r2, r1), (r3, r1)):
            _block_remote_mac_import(router, VTEPS[neighbor.name])

        mac = "02:00:00:00:3a:01"
        marker = "02:00:00:00:3a:09"

        def learn(router, address, port):
            _learn_mac(
                router, address, port, peers[router.name] if external_learn else None
            )

        def communities(origin):
            output = r1.vtysh_cmd(
                f"show bgp l2vpn evpn route rd all mac {mac}",
                daemon="bgpd",
                raises=True,
            )
            for rd in output.split("Route Distinguisher: "):
                if rd.startswith(f"{VTEPS[origin]}:"):
                    for line in rd.splitlines():
                        if line.lstrip().startswith("Extended Community: "):
                            return line.split()[2:]
            return []

        learn(r1, mac, "es0")
        _expect(
            lambda: _es_mac(r1, mac, inactive=False, peer_active=False)
            and _bgp_neighbor_mac(r1, VTEPS["r2"], mac, "advertised-routes"),
            True,
            "R1 advertised its local Type-2 at sequence zero",
        )
        assert _zebra_mac(r1, mac)["localSequence"] == 0
        assert not any(value.startswith("MM:") for value in communities("r1"))

        learn(r2, mac, "access0")
        _expect(
            lambda: _zebra_mac(r3, mac).get("remoteVtep"),
            VTEPS["r2"],
            "R3 installed R2's path outside the Ethernet Segment",
        )
        learn(r2, mac, "es0")
        _expect(
            lambda: _es_mac(r1, mac, inactive=False, peer_active=False)
            and _zebra_mac(r1, mac).get("peerProxy")
            and _zebra_mac(r1, mac).get("localSequence") == 1,
            True,
            "R1 accepted the higher proxy sequence and kept local ownership",
        )
        assert not _bgp_neighbor_mac(r1, VTEPS["r2"], mac, "routes")
        assert {"MM:1", "ND:Proxy"} <= set(communities("r3"))
        assert _kernel_mac(r1, mac, "es0")

        learn(r3, marker, "access1")
        _expect(
            lambda: _zebra_mac(r1, marker).get("remoteVtep"),
            VTEPS["r3"],
            "a later Type-2 update passed through R1 BGP and Zebra",
        )
        assert _bgp_neighbor_mac(r1, VTEPS["r2"], mac, "advertised-routes")
        refreshed, _ = topotest.run_and_expect(
            lambda: "MM:1" in communities("r1"), True, count=30, wait=0.5
        )
        advertised = communities("r1")
        _drain_three_peer_es(r1, r2, r3)

    assert refreshed, f"Zebra sequence is 1, BGP advertises {advertised}"


@pytest.mark.parametrize("external_learn", [False, True], ids=["kernel", "external"])
def test_same_sequence_proxy_changes_esi(
    request, tmp_path, monkeypatch, external_learn
):
    # At equal mobility sequence, the lower VTEP wins across distinct ESIs.
    monkeypatch.setitem(VTEPS, "r1", "192.0.2.3")
    monkeypatch.setitem(VTEPS, "r3", "192.0.2.1")
    with _topology(
        request, tmp_path, third_peer=True, external_learn=external_learn
    ) as (r1, r2, peers):
        r3 = r1.tgen.gears["r3"]
        _set_up_ethernet_segment(r1, r2, r3)
        _connect_evpn_peers(r2, r3)
        for router, neighbor in ((r1, r2), (r2, r1), (r3, r1)):
            _block_remote_mac_import(router, VTEPS[neighbor.name])
        _configure_ethernet_segment(r1, "es1", "esmem1", 2)

        mac = "02:00:00:00:4b:01"
        marker = "02:00:00:00:4b:09"
        old_esi = "03:44:38:39:ff:ff:01:00:00:02"

        def learn(router, address, port):
            _learn_mac(
                router, address, port, peers[router.name] if external_learn else None
            )

        def local_path():
            output = r1.vtysh_cmd(
                f"show bgp l2vpn evpn route rd all mac {mac}",
                daemon="bgpd",
                raises=True,
            )
            return next(
                (
                    rd
                    for rd in output.split("Route Distinguisher: ")
                    if rd.startswith(f"{VTEPS['r1']}:")
                ),
                "",
            )

        def advertised_new_esi():
            path = local_path()
            return "Advertised to peers" in path and ESI in path

        learn(r1, mac, "es1")
        _expect(
            lambda: old_esi in local_path()
            and _bgp_neighbor_mac(r1, VTEPS["r2"], mac, "advertised-routes")
            and bool(_kernel_mac(r1, mac, "es1")),
            True,
            "R1 installed and advertised the MAC on the original ES",
        )
        assert _zebra_mac(r1, mac)["localSequence"] == 0

        with _hold_kernel_writes(r1):
            learn(r2, mac, "es0")
            _expect(
                lambda: _es_mac(r1, mac, inactive=False, peer_active=False)
                and _zebra_mac(r1, mac).get("peerProxy")
                and _zebra_mac(r1, mac).get("localSequence") == 0,
                True,
                "R1 accepted the same-sequence proxy on its other ES",
            )
            assert _kernel_mac(r1, mac, "es1")
            learn(r3, marker, "access1")
            _expect(
                lambda: _zebra_mac(r1, marker).get("remoteVtep"),
                VTEPS["r3"],
                "a later Type-2 update passed through R1 BGP and Zebra",
            )
            refreshed, _ = topotest.run_and_expect(
                advertised_new_esi, True, count=30, wait=0.5
            )
            path = local_path()
        _drain_three_peer_es(r1, r2, r3)

    assert refreshed, f"R1 did not advertise the new ESI: {path}"


@pytest.mark.parametrize("port_state", ["detached", "down"])
@pytest.mark.parametrize("peer_active", [True, False], ids=["active", "proxy"])
def test_last_es_path_withdraws_after_port_change(
    request, tmp_path, port_state, peer_active
):
    with _topology(
        request, tmp_path, third_peer=True, redirect_off=port_state == "down"
    ) as (r1, r2, peers):
        r3 = r1.tgen.gears["r3"]
        provider = peers["r1"]
        _set_up_ethernet_segment(r1, r2, r3)
        _connect_evpn_peers(r2, r3)
        for router, neighbor in ((r2, r1), (r3, r1)):
            _block_remote_mac_import(router, VTEPS[neighbor.name])
        if peer_active:
            _block_remote_mac_import(r3, VTEPS["r2"])
            source = r2
        else:
            _block_remote_mac_import(r1, VTEPS["r2"])
            source = r3
        mac = "02:00:00:00:4a:01"
        _send(peers["r2"], r2, LEARN, mac, "es0")
        pin = provider.wait_for_update(mac, LEARN, remote=False, static=True)
        _expect(
            lambda: _es_mac(r1, mac, inactive=True, peer_active=peer_active)
            and bool(_zebra_mac(r1, mac).get("peerProxy")) is (not peer_active)
            and _bgp_neighbor_mac(r1, VTEPS[source.name], mac, "routes")
            and _bgp_neighbor_mac(r1, VTEPS["r3"], mac, "advertised-routes")
            == peer_active,
            True,
            "R1 selected the last peer path and only advertised an active pin",
        )
        assert "extern_learn" in _kernel_mac(r1, mac, "es0")["flags"]
        if port_state == "down":

            def es_status():
                return _show(r1, "zebra", f"show evpn es {ESI}")

            def fallback_nexthop_group():
                es = es_status()
                if "nexthopGroupActive" not in es.get("flags", []):
                    return False
                group = evpn.evpn_kernel_nexthop_group(r1, es["nexthopGroup"])
                return (
                    group is not None
                    and VTEPS[source.name] in group["member_vteps"].values()
                )

            _expect(
                fallback_nexthop_group,
                True,
                f"kernel FDB nexthop group contains the ES peer {source.name}",
            )
            shutdown_bringup_interface_in_kernel(
                r1.tgen, r1.name, "es0", False, check=True
            )
            _expect(
                lambda: set(es_status().get("flags", [])) & {"local", "operUp"},
                {"local"},
                "Zebra processed the ES port-down event",
            )
            pin = provider.wait_for_update(mac, LEARN)
            fdb = evpn.bridge_fdb_entries(r1, "vxlan0", mac)
            assert pin["nhg"] and pin["errno"] == 0, pin
            assert any(row.get("master") == "br0" for row in fdb), fdb
            assert any(row.get("nhid") == pin["nhg"] for row in fdb), fdb
        else:
            detach_linux_bridge_port(r1, "es0")
            set_linux_interface_mtu(r1, "access0", 1400)
            _expect(
                lambda: _show(r1, "zebra", "show interface access0")["access0"]["mtu"],
                1400,
                "Zebra handled the link notification after the ES detached",
            )
            assert not evpn.bridge_fdb_entries(r1, "es0", mac)

        _send(peers["r2"], r2, AGE, mac, "es0")
        _expect(
            lambda: not _bgp_neighbor_mac(r1, VTEPS[source.name], mac, "routes")
            and not _zebra_mac(r1, mac).get("peerActive"),
            True,
            "R1 processed the final withdrawal and cleared any hold",
        )
        marker = "02:00:00:00:4a:09"
        _send(peers["r3"], r3, LEARN, marker, "access1")
        barrier = provider.wait_for_update(marker, LEARN)
        remaining = {
            "zebra": _zebra_mac(r1, mac),
            "bgp": _bgp_mac(r1, mac),
            "access": evpn.bridge_fdb_entries(r1, "es0", mac),
            "vxlan": evpn.bridge_fdb_entries(r1, "vxlan0", mac),
        }
        deletes = [
            update
            for update in provider.updates()
            if update["mac"] == mac
            and pin["sequence"] < update["sequence"] < barrier["sequence"]
            and update["remote"]
            and not update["install"]
        ]
        _drain_three_peer_es(r1, r2, r3)

    assert not any(remaining.values()), remaining
    if port_state == "down":
        assert len(deletes) == 1 and deletes[0]["errno"] == 0, deletes


def test_es_pin_withdraw_when_kernel_entry_is_missing(ethernet_segment):
    r1, r2, peer, other_peer = ethernet_segment
    mac = "02:00:00:00:06:01"
    port_index = get_interface_in_kernel(r1.tgen, r1.name, "es0")["ifindex"]

    _send(other_peer, r2, LEARN, mac, "es0")
    pin = peer.wait_for_update(mac, LEARN, remote=False, static=True)
    assert pin["ifindex"] == port_index
    assert pin["vlan"] == VNI
    assert "vtep" not in pin and pin["nhg"] == 0
    assert _es_mac(r1, mac, inactive=True, peer_active=True)
    assert _kernel_mac(r1, mac, "es0")

    # The kernel entry is already absent by the time Zebra submits the
    # local delete. The post-kernel provider must still receive the delete context.
    _delete_kernel_mac(r1, mac, "es0")
    assert not _kernel_mac(r1, mac, "es0")
    _withdraw_peer(r1, r2)
    removal = peer.wait_for_update(mac, AGE, remote=False)
    assert removal["ifindex"] == port_index
    assert removal["vlan"] == pin["vlan"]
    _assert_withdrawn(r1, mac, "es0")
