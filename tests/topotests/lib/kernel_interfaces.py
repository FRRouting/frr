# SPDX-License-Identifier: ISC
#
# Copyright (C) 2026 by
# Network Device Education Foundation, Inc. ("NetDEF")

"""Kernel interface state and set up for topotests.

These helpers keep the system commands that read or change the router's
kernel interfaces out of the test scripts:

    from lib.kernel_interfaces import interface_index, interface_link_local

    ifindex = interface_index(router, "r1-eth0")
    address = interface_link_local(router, "r1-eth0")

They use iproute2 (``ip -j``), so they only run on Linux:
``KernelInterfacesError`` is raised on other platforms.
"""

import json
import shlex
import subprocess
import sys


class KernelInterfacesError(ValueError):
    """The interface state could not be read or changed."""


class KernelInterfaceUnsupportedError(KernelInterfacesError):
    """The kernel or iproute2 cannot create the requested interface type."""


def _run(node, argv):
    """Run `argv` inside the router and return its output, failing on error."""
    if not sys.platform.startswith("linux"):
        raise KernelInterfacesError(
            "%s: not supported on %s" % (" ".join(argv), sys.platform)
        )
    if hasattr(node, "cmd_raises"):
        return node.cmd_raises(argv)
    return node.run(" ".join(shlex.quote(str(arg)) for arg in argv))


def _link(node, ifname):
    """The `ip -j link show` object of the interface `ifname`."""
    argv = ["ip", "-j", "link", "show", "dev", ifname]
    try:
        links = json.loads(_run(node, argv))
    except json.JSONDecodeError as exc:
        raise KernelInterfacesError("invalid JSON from %s" % " ".join(argv)) from exc
    if not links:
        raise KernelInterfacesError("%s: interface not found" % ifname)
    return links[0]


def interface_index(node, ifname):
    """Return the kernel index of the interface `ifname`."""
    return int(_link(node, ifname)["ifindex"])


def interface_mac(node, ifname):
    """Return the MAC address (lower case) of the interface `ifname`."""
    return _link(node, ifname)["address"].lower()


def interface_addresses(node, ifname, family="ipv4", scope=None):
    """
    Return the addresses (without prefix length) of the interface `ifname`.

    ``family`` is ``ipv4`` or ``ipv6``. ``scope`` keeps only the addresses
    of that scope (e.g. ``link`` or ``global``).
    """
    if family not in ("ipv4", "ipv6"):
        raise KernelInterfacesError(
            "family must be 'ipv4' or 'ipv6', not %r" % (family,)
        )
    argv = [
        "ip",
        "-j",
        "-4" if family == "ipv4" else "-6",
        "address",
        "show",
        "dev",
        ifname,
    ]
    try:
        links = json.loads(_run(node, argv))
    except json.JSONDecodeError as exc:
        raise KernelInterfacesError("invalid JSON from %s" % " ".join(argv)) from exc

    addresses = []
    for link in links:
        for address in link.get("addr_info", []):
            if scope is None or address.get("scope") == scope:
                addresses.append(address["local"])
    return addresses


def interface_link_local(node, ifname):
    """Return the IPv6 link-local address of `ifname`, or `None`."""
    addresses = interface_addresses(node, ifname, "ipv6", scope="link")
    return addresses[0] if addresses else None


def interface_add_address(node, ifname, address, nodad=False):
    """
    Add `address` (with prefix length) to the interface `ifname`. With
    `nodad` an IPv6 address skips duplicate address detection, so it is
    usable at once.
    """
    argv = ["ip", "address", "add", address, "dev", ifname]
    if nodad:
        argv.append("nodad")
    _run(node, argv)


def interface_add_dummy(node, ifname, addresses=(), up=True):
    """
    Create the dummy interface `ifname` with `addresses` and, unless `up`
    is false, bring it up.
    """
    _run(node, ["ip", "link", "add", ifname, "type", "dummy"])
    for address in addresses:
        interface_add_address(node, ifname, address)
    if up:
        interface_set_up(node, ifname)


def interface_delete_address(node, ifname, address):
    """Delete an address (with prefix length) from an interface."""
    _run(node, ["ip", "address", "del", address, "dev", ifname])


def interface_set_up(node, ifname):
    """Bring the interface `ifname` up."""
    _run(node, ["ip", "link", "set", ifname, "up"])


def interface_delete(node, ifname):
    """Delete the interface `ifname`."""
    _run(node, ["ip", "link", "del", ifname])


def interface_add_metadata_tunnel(
    node, ifname, kind="vxlan", master=None, dstport=4789
):
    """Create and bring up a Linux tunnel that takes per-route metadata."""
    argv = ["ip", "link", "add", ifname, "type", kind, "external"]
    if kind == "vxlan":
        argv.extend(["dstport", str(dstport), "nolearning"])
    try:
        _run(node, argv)
    except subprocess.CalledProcessError as exc:
        if exc.returncode == 2 and (exc.stderr or "").strip() in (
            "Error: Unknown device type.",
            "RTNETLINK answers: Operation not supported",
        ):
            raise KernelInterfaceUnsupportedError(
                "{} metadata tunnel is not supported: {}".format(
                    kind, exc.stderr.strip()
                )
            ) from exc
        raise
    if master:
        _run(node, ["ip", "link", "set", ifname, "master", master])
    _run(node, ["ip", "link", "set", ifname, "up"])
