#!/usr/bin/env python
# SPDX-License-Identifier: ISC

import ipaddress
import json
import os
import struct
import sys

import pytest

sys.path.append(os.path.join(os.path.dirname(os.path.realpath(__file__)), "../"))

from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

PREFIXES = {
    "ipv4": ("198.51.100.1/32", "192.0.2.2", "192.0.2.3"),
    "ipv6": ("2001:db8:ffff::1/128", "2001:db8:1::2", "2001:db8:1::3"),
}


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2", "r3")}, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def read_mrt(data):
    """Return target RIB entries keyed by prefix and peer address."""
    peers = []
    routes = {prefix: [] for prefix, _, _ in PREFIXES.values()}
    offset = 0
    while offset < len(data):
        if len(data) - offset < 12:
            return None
        _, record_type, subtype, length = struct.unpack_from("!IHHI", data, offset)
        offset += 12
        if offset + length > len(data):
            return None
        record = data[offset : offset + length]
        offset += length
        if record_type != 13:
            continue
        if subtype == 1:
            view_length = struct.unpack_from("!H", record, 4)[0]
            pos = 6 + view_length
            peer_count = struct.unpack_from("!H", record, pos)[0]
            pos += 2
            for _ in range(peer_count):
                peer_type = record[pos]
                pos += 5  # type and BGP identifier
                address_length = 16 if peer_type & 1 else 4
                peers.append(str(ipaddress.ip_address(record[pos : pos + address_length])))
                pos += address_length + (4 if peer_type & 2 else 2)
            assert pos == len(record), "Invalid MRT peer index table"
        elif subtype in (2, 4, 8, 10):
            is_ipv6 = subtype in (4, 10)
            has_addpath = subtype in (8, 10)
            prefix_length = record[4]
            prefix_bytes = (prefix_length + 7) // 8
            address_length = 16 if is_ipv6 else 4
            address = record[5 : 5 + prefix_bytes].ljust(address_length, b"\0")
            prefix = str(ipaddress.ip_network((ipaddress.ip_address(address), prefix_length)))
            pos = 5 + prefix_bytes
            entry_count = struct.unpack_from("!H", record, pos)[0]
            pos += 2
            for _ in range(entry_count):
                peer_index = struct.unpack_from("!H", record, pos)[0]
                pos += 6  # peer index and originated time
                path_id = None
                if has_addpath:
                    path_id = struct.unpack_from("!I", record, pos)[0]
                    pos += 4
                attr_length = struct.unpack_from("!H", record, pos)[0]
                pos += 2 + attr_length
                assert pos <= len(record), "MRT attributes exceed record length"
                if prefix in routes:
                    routes[prefix].append((peers[peer_index], path_id))
            assert pos == len(record), "Invalid MRT RIB entry layout"
    return routes


def test_dump_mixed_addpath_peers():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    expected = {}

    def converged():
        for afi, (prefix, addpath_peer, ordinary_peer) in PREFIXES.items():
            output = json.loads(r1.vtysh_cmd(f"show bgp {afi} unicast {prefix} json"))
            paths = {path["peer"]["peerId"]: path for path in output.get("paths", [])}
            if set(paths) != {addpath_peer, ordinary_peer}:
                return f"{prefix}: waiting for both peers: {list(paths)}"
            path_id = paths[addpath_peer].get("addpathRxId", 0)
            if not path_id:
                return f"{prefix}: waiting for an Add-Path identifier"
            expected[prefix] = [(addpath_peer, path_id), (ordinary_peer, None)]
        return None

    _, result = topotest.run_and_expect(converged, None, count=60, wait=1)
    assert result is None, result

    r1.vtysh_cmd("configure terminal\ndump bgp routes-mrt mixed-addpath.mrt")
    dump_file = os.path.join(tgen.logdir, "r1", "mixed-addpath.mrt")

    def check_dump():
        if not os.path.exists(dump_file):
            return "MRT dump has not been created"
        with open(dump_file, "rb") as dump:
            routes = read_mrt(dump.read())
        if routes is None:
            return "MRT dump is incomplete"
        for prefix, entries in expected.items():
            if sorted(routes[prefix]) != sorted(entries):
                return f"{prefix}: expected {entries}, got {routes[prefix]}"
        return None

    _, result = topotest.run_and_expect(check_dump, None, count=30, wait=1)
    assert result is None, result


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
