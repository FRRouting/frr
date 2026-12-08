#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""Probe the L2 peer-neighbor netlink flag in an isolated network namespace."""

import errno
import socket
import struct
import subprocess


def _attribute(kind, value):
    length = len(value) + 4
    return struct.pack("=HH", length, kind) + value + bytes(-length % 4)


def _install(sock, interface, ip, mac, ext_flags):
    # struct ndmsg: AF_INET, NUD_STALE, no ndm_flags, RTN_UNICAST.
    body = struct.pack("=BBHiHBB", socket.AF_INET, 0, 0, interface, 4, 0, 1)
    body += _attribute(1, socket.inet_aton(ip))  # NDA_DST
    body += _attribute(2, bytes.fromhex(mac.replace(":", "")))  # NDA_LLADDR
    body += _attribute(12, b"\x0b")  # NDA_PROTOCOL = RTPROT_ZEBRA
    body += _attribute(15, struct.pack("=I", ext_flags))  # NDA_FLAGS_EXT
    # RTM_NEWNEIGH with NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE.
    header = struct.pack("=IHHII", 16 + len(body), 28, 0x505, 1, 0)
    sock.sendto(header + body, (0, 0))
    response = sock.recv(4096)
    _, kind, _, sequence, _ = struct.unpack_from("=IHHII", response)
    if kind != 2 or sequence != 1:  # NLMSG_ERROR also carries successful ACKs.
        raise RuntimeError("unexpected neighbor ACK %r" % response)
    error = -struct.unpack_from("=i", response, 16)[0]
    if not error:
        output = subprocess.check_output(
            ["ip", "neigh", "show", ip, "dev", "l3mhprobe"], text=True
        )
        if mac not in output.split():
            raise RuntimeError(
                "ACK without the installed neighbor %s: %r" % (ip, output)
            )
    return error, response


def main():
    """Print the capability result. Unexpected failures exit nonzero."""
    subprocess.run(
        ["ip", "link", "add", "l3mhprobe", "type", "veth", "peer", "name", "l3mhother"],
        check=True,
    )
    for name in ("l3mhprobe", "l3mhother"):
        subprocess.run(["ip", "link", "set", name, "up"], check=True)
    interface = socket.if_nametoindex("l3mhprobe")
    mac = "00:00:5e:00:53:01"
    with socket.socket(
        socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE
    ) as sock:
        sock.bind((0, 0))
        sock.settimeout(5)
        sock.setsockopt(270, 11, 1)  # SOL_NETLINK, NETLINK_EXT_ACK
        error, response = _install(sock, interface, "192.0.2.1", mac, 0)
        if error:
            raise RuntimeError("ordinary neighbor install failed: %r" % response)
        error, response = _install(sock, interface, "192.0.2.2", mac, 4)
    if error == errno.EINVAL and b"reserved bit set\x00" in response:
        print("kernel rejects L2 peer neighbor NDA_FLAGS_EXT=0x04 (reserved bit set)")
    elif error:
        raise RuntimeError("L2 peer neighbor install failed: %r" % response)
    else:
        print("supported")


if __name__ == "__main__":
    main()
