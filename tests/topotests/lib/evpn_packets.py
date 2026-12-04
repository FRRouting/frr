# SPDX-License-Identifier: ISC
# Copyright (c) 2026 Cisco Systems, Inc.

"""Host packet stimuli and gated probe replies for EVPN topology tests."""

from contextlib import contextmanager
from pathlib import Path
import socket
import struct
import subprocess
import sys


def _arp(iface, address, host_mac, target_mac, destination_ip, opcode="2"):
    host_mac = bytes.fromhex(host_mac.replace(":", ""))
    address = socket.inet_aton(address)
    eth_arp = 0x0806
    operation = int(opcode)
    header = struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation)
    with socket.socket(
        socket.AF_PACKET, socket.SOCK_RAW, socket.htons(eth_arp)
    ) as wire:
        wire.bind((iface, eth_arp))
        if target_mac:
            target = bytes.fromhex(target_mac.replace(":", ""))
            target_ip = socket.inet_aton(destination_ip)
        else:
            # Observe a unicast request for the synthetic MAC on this bond member.
            membership = struct.pack("=IHH8s", socket.if_nametoindex(iface), 1, 0, b"")
            wire.setsockopt(263, 1, membership)  # SOL_PACKET, PACKET_ADD_MEMBERSHIP
            wire.settimeout(20)
            print("ready", flush=True)
            while True:
                frame = wire.recv(2048)
                if (
                    frame[:6] == host_mac
                    and frame[20:22] == b"\0\1"
                    and frame[38:42] == address
                ):
                    target, target_ip = frame[22:28], frame[28:32]
                    break
            assert sys.stdin.buffer.read(1) == b"y"
        target_hw = bytes(6) if operation == 1 else target
        wire.send(
            target
            + host_mac
            + struct.pack("!H", eth_arp)
            + header
            + host_mac
            + address
            + target_hw
            + target_ip
        )


def _use_neighbor(vrf, address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as traffic:
        traffic.setsockopt(
            socket.SOL_SOCKET, socket.SO_BINDTODEVICE, vrf.encode() + b"\0"
        )
        traffic.sendto(b"neighbor use", (address, 9))


def _nd(member, ip, mac):
    from scapy.layers.inet6 import IPv6, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6NDOptDstLLAddr
    from scapy.layers.l2 import Ether

    eth_ipv6 = 0x86DD
    with socket.socket(
        socket.AF_PACKET, socket.SOCK_RAW, socket.htons(eth_ipv6)
    ) as wire:
        wire.bind((member, eth_ipv6))
        membership = struct.pack("=IHH8s", socket.if_nametoindex(member), 1, 0, b"")
        wire.setsockopt(263, 1, membership)  # SOL_PACKET, PACKET_ADD_MEMBERSHIP
        wire.settimeout(20)
        print("ready", flush=True)
        while True:
            frame = Ether(wire.recv(2048))
            if (
                frame.dst == mac
                and ICMPv6ND_NS in frame
                and frame[ICMPv6ND_NS].tgt == ip
            ):
                break
        assert sys.stdin.buffer.read(1) == b"y"
        reply = (
            Ether(src=mac, dst=frame.src)
            / IPv6(src=ip, dst=frame[IPv6].src, hlim=255)
            / ICMPv6ND_NA(tgt=ip, R=0, S=1, O=1)
            / ICMPv6NDOptDstLLAddr(lladdr=mac)
        )
        wire.send(bytes(reply))


def _command(operation, *args):
    return [sys.executable, str(Path(__file__).resolve()), operation, *args]


def send_arp(
    host, interface, ip, mac, destination_mac, destination_ip, *, request=False
):
    host.cmd_raises(
        _command(
            "arp",
            interface,
            ip,
            mac,
            destination_mac,
            destination_ip,
            "1" if request else "2",
        )
    )


def use_neighbor(node, vrf, ip):
    node.cmd_raises(_command("use-neighbor", vrf, ip))


@contextmanager
def wait_for_probe_reply(host, interface, ip, mac):
    """Wait for a unicast probe, then let the caller release its reply."""
    command = (
        _command("nd", interface, ip, mac)
        if ":" in ip
        else _command("arp", interface, ip, mac, "", "")
    )
    with host.popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as wire:

        def respond():
            _, error = wire.communicate("y", timeout=25)
            assert wire.returncode == 0, error

        try:
            assert wire.stdout.readline() == "ready\n"
            yield respond
        finally:
            if wire.poll() is None:
                wire.terminate()


if __name__ == "__main__":
    operations = {"arp": _arp, "nd": _nd, "use-neighbor": _use_neighbor}
    operations[sys.argv[1]](*sys.argv[2:])
