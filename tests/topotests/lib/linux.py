# SPDX-License-Identifier: ISC

"""Linux network operations executed in a Topogen node's namespace."""


def _run(node, args, check):
    if check:
        return node.cmd_raises(args)
    _, output, _ = node.net.cmd_status(args, warn=False)
    return output


def neighbor_show(node, ip=None, interface=None, *, check=True, match_to=True):
    args = ["ip", "neigh", "show"]
    if ip is not None:
        if match_to:
            args.append("to")
        args.append(ip)
    if interface is not None:
        args.extend(("dev", interface))
    return _run(node, args, check)


def neighbor_replace(node, ip, interface, state, *, mac=None, check=True):
    args = ["ip", "neigh", "replace", ip]
    if mac is not None:
        args.extend(("lladdr", mac))
    args.extend(("dev", interface, "nud", state))
    _run(node, args, check)


def neighbor_delete(node, ip, interface, *, check=True):
    _run(
        node,
        ["ip", "neigh", "del", ip, "dev", interface],
        check,
    )


def neighbor_flush(node, interface, *, check=True):
    _run(node, ["ip", "neigh", "flush", "dev", interface], check)


def link_state(node, interface, state, *, check=True):
    _run(node, ["ip", "link", "set", "dev", interface, state], check)


def link_arp(node, interface, enabled, *, check=True):
    _run(
        node,
        ["ip", "link", "set", "dev", interface, "arp", "on" if enabled else "off"],
        check,
    )


def address_update(node, operation, interface, address, *, check=True):
    _run(node, ["ip", "addr", operation, address, "dev", interface], check)


def bridge_vlan(node, operation, interface, vlan, *, flags=(), check=True):
    _run(
        node,
        ["bridge", "vlan", operation, "vid", str(vlan), "dev", interface, *flags],
        check,
    )


def bridge_fdb_show(node, interface, *, vlan=None, check=True):
    args = ["bridge", "fdb", "show", "dev", interface]
    if vlan is not None:
        args.extend(("vlan", str(vlan)))
    return _run(node, args, check)


def bridge_fdb(node, operation, interface, mac, vlan, *, flags=(), check=True):
    _run(
        node,
        [
            "bridge",
            "fdb",
            operation,
            mac,
            "dev",
            interface,
            "master",
            "vlan",
            str(vlan),
            *flags,
        ],
        check,
    )


def sysctl_get(node, key):
    return node.cmd_raises(["sysctl", "-n", key]).strip()


def sysctl_set(node, key, value, *, quiet=True, check=True):
    _run(node, ["sysctl", "-qw" if quiet else "-w", f"{key}={value}"], check)


def ping_stream(node, destination, *, interval, deadline):
    return node.popen(
        ["ping", "-i", str(interval), "-w", str(deadline), str(destination)]
    )
