#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright 2026 6WIND S.A.
# Francois Dumontet <francois.dumontet@6wind.com>
#
"""
Some route-map commands accept a value that the YANG type rejects. Such a
command first creates the match condition or the set action and then sets its
value leaf. The value leaf is not mandatory, so committing what was edited left
an entry without its value, and bgpd could abort when it displayed or saved the
configuration.

Check that such a command fails, that nothing of it reaches the running
datastore, that bgpd survives show and write, that a value configured before is
not affected, and that a valid value is still accepted.
"""

import os
import re
import shlex
import socket
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

RMAP = "RM_CRASH"


def _accepts_leading_zero():
    """
    "1.2.3.00" passes the CLI A.B.C.D matcher. Whether the IPv4 address type
    rejects it depends on the platform: ask inet_pton(), which doesn't involve
    FRR.
    """
    try:
        socket.inet_pton(socket.AF_INET, "1.2.3.00")
    except OSError:
        return False
    return True


needs_strict_ipv4 = pytest.mark.skipif(
    _accepts_leading_zero(), reason="the platform accepts 1.2.3.00 as an address"
)


def case(seq, command, bad, good, *marks):
    return pytest.param(
        seq, command, bad, good, id=command.replace(" ", "-"), marks=marks
    )


# (seq, command, value rejected by the YANG type, valid value)
CASES = [
    case(10, "match evpn rd", "X1", "65000:1"),
    case(20, "set extcommunity color", "bogus", "00:100"),
    case(30, "set originator-id", "1.2.3.00", "1.2.3.4", needs_strict_ipv4),
    case(40, "set ip next-hop", "1.2.3.00", "1.2.3.4", needs_strict_ipv4),
    case(50, "set ipv4 vpn next-hop", "1.2.3.00", "1.2.3.4", needs_strict_ipv4),
    case(60, "match ip next-hop address", "1.2.3.00", "1.2.3.4", needs_strict_ipv4),
    case(70, "match src-peer", "1.2.3.00", "1.2.3.4", needs_strict_ipv4),
    case(80, "match peer", "1.2.3.00", "1.2.3.4", needs_strict_ipv4),
]


def build_topo(tgen):
    tgen.add_router("r1")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _router():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    return tgen.gears["r1"]


def _vtysh(router, options):
    "Run vtysh and return (exit status, output), vtysh_cmd() drops the former"
    rc, stdout, stderr = router.net.cmd_status("vtysh " + options, warn=False)

    return rc, stdout + stderr


def _configure(router, seq, command):
    "Run command in entry seq of RMAP on bgpd"
    options = "-d bgpd -c 'configure terminal'"
    for line in ("route-map {} permit {}".format(RMAP, seq), command):
        options += " -c {}".format(shlex.quote(line))

    return _vtysh(router, options)


def _show_and_write(router):
    """
    Display and save the configuration, both of which can abort bgpd on a
    broken entry. Return the configuration bgpd displayed.
    """
    rc, config = _vtysh(router, "-d bgpd -c 'show running-config'")
    assert rc == 0, "show running-config failed: {}".format(config)
    assert "router bgp 65001" in config, "bgpd did not answer: {}".format(config)

    rc, out = _vtysh(router, "-c 'write memory'")
    assert rc == 0, "write memory failed: {}".format(out)

    output = router.net.checkRouterCores()
    assert not output.strip(), "bgpd crashed: {}".format(output)

    return config


def _entry_text(config, name, seq):
    "The lines of entry seq of route-map name in a displayed configuration"
    entry = re.search(
        r"^route-map {} permit {}\n(.*?)^exit$".format(name, seq),
        config,
        re.MULTILINE | re.DOTALL,
    )
    assert entry, "route-map {} permit {} not displayed: {}".format(name, seq, config)

    return entry.group(1)


def _entry_clauses(router, name, seq):
    """
    Match conditions and set actions of entry seq of route-map name in bgpd's
    running datastore. Printed by libyang, not by the route-map show callbacks.
    """
    data = router.vtysh_cmd("show configuration running json bgpd", isjson=True)
    for rmap in data.get("frr-route-map:lib", {}).get("route-map", []):
        if rmap.get("name") != name:
            continue
        for entry in rmap.get("entry", []):
            if int(entry.get("sequence", -1)) == seq:
                return entry.get("match-condition", []) + entry.get("set-action", [])

    pytest.fail("route-map {} permit {} is not configured".format(name, seq))


def _values(clauses):
    "The values of the clauses, without the leaf names"
    values = []
    for clause in clauses:
        for container in ("rmap-match-condition", "rmap-set-action"):
            values += [str(value) for value in clause.get(container, {}).values()]

    return values


@pytest.mark.parametrize("seq,command,bad,good", CASES)
def test_routemap_rejected_value(seq, command, bad, good):
    r1 = _router()
    rejected = "{} {}".format(command, bad)
    accepted = "{} {}".format(command, good)

    # the entry is created by its own command, the clause is not added
    rc, out = _configure(r1, seq, rejected)
    assert rc != 0, "{}: exit status 0: {}".format(rejected, out)
    # refused before the edit, or by the validation of the commit
    errors = ("% Failed to edit configuration", "% Configuration failed")
    assert any(e in out for e in errors), "{}: {}".format(rejected, out)
    clauses = _entry_clauses(r1, RMAP, seq)
    assert not clauses, "{}: committed: {}".format(rejected, clauses)
    text = _entry_text(_show_and_write(r1), RMAP, seq)
    assert command not in text, "{}: displayed: {}".format(rejected, text)

    rc, out = _configure(r1, seq, accepted)
    assert rc == 0, "{}: valid value rejected: {}".format(accepted, out)
    clauses = _entry_clauses(r1, RMAP, seq)
    assert good in _values(clauses), "{}: not committed: {}".format(accepted, clauses)
    text = _entry_text(_show_and_write(r1), RMAP, seq)
    assert accepted in text, "'{}' not displayed: {}".format(accepted, text)

    # a rejected value must not damage the configured one
    rc, out = _configure(r1, seq, rejected)
    assert rc != 0, "{}: exit status 0: {}".format(rejected, out)
    assert (
        _entry_clauses(r1, RMAP, seq) == clauses
    ), "{}: configured value changed".format(rejected)
    text = _entry_text(_show_and_write(r1), RMAP, seq)
    assert accepted in text, "{}: '{}' lost: {}".format(rejected, accepted, text)


def test_routemap_rejected_value_keeps_grouped_commands():
    """
    The lines of a file loaded with "vtysh -f" are applied as one group. A
    rejected line must not take the lines around it with it.
    """
    r1 = _router()
    name = "RM_GROUP"
    values = {10: "65000:1", 20: "X1", 30: "65000:3"}

    path = os.path.join(get_topogen().logdir, "r1", "grouped.conf")
    with open(path, "w") as config_file:
        for seq, value in values.items():
            config_file.write(
                "route-map {} permit {}\n match evpn rd {}\n".format(name, seq, value)
            )

    rc, out = _vtysh(r1, "-d bgpd -f {}".format(shlex.quote(path)))
    assert rc != 0, "rejected line: exit status 0: {}".format(out)
    assert "Failed to edit configuration" in out, out

    assert _values(_entry_clauses(r1, name, 10)) == [values[10]]
    assert _entry_clauses(r1, name, 20) == []
    assert _values(_entry_clauses(r1, name, 30)) == [values[30]]
    _show_and_write(r1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
