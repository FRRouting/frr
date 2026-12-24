# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# July 13 2023, Christian Hopps <chopps@labn.net>
#
# Copyright (c) 2023, LabN Consulting, L.L.C.
#
"""
Test mgmtd regressions

"""
import socket

import pytest
from lib.topogen import Topogen

pytestmark = [pytest.mark.staticd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    topodef = {"s1": ("r1",)}
    tgen = Topogen(topodef, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def test_regression_issue_13920(tgen):
    """Issue #13920

    ubuntu2204# conf t
    ubuntu2204(config)# ip route 3.2.4.0/24 6.5.5.11 loop3
    ubuntu2204(config)# nexthop-group nh2
    ubuntu2204(config-nh-group)# nexthop 6.5.5.12
    ubuntu2204(config-nh-group)# exi
    ubuntu2204(config)# ip route 3.22.4.0/24 6.5.5.12
    crash
    """

    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
    conf t
    nexthop-group nh2
    exit
    ip route 3.22.4.0/24 6.5.5.12
    """
    )
    output = r1.net.checkRouterCores()
    assert not output.strip()


def test_regression_pullreq_15423(tgen):
    r1 = tgen.gears["r1"]
    r1.vtysh_multicmd(
        """
    conf t
    access-list test seq 1 permit ip any 10.10.10.0 0.0.0.255
    """
    )

    output = r1.vtysh_multicmd(
        """
    conf terminal file-lock
    mgmt delete-config /frr-filter:lib/access-list[name='test'][type='ipv4']/entry[sequence='1']/destination-network
    mgmt commit apply
    end
    """
    )
    assert "No changes found" not in output


def _accepts_leading_zero():
    "Whether the platform takes 1.2.3.00 for an IPv4 address, without FRR"
    try:
        socket.inet_pton(socket.AF_INET, "1.2.3.00")
    except OSError:
        return False
    return True


@pytest.mark.skipif(
    _accepts_leading_zero(), reason="the platform accepts 1.2.3.00 as an address"
)
def test_regression_bad_value_leaves_candidate_unchanged(tgen):
    """
    A command whose value the YANG type rejects must not leave a half-built
    entry in the candidate configuration, where it made later commits fail.
    """
    r1 = tgen.gears["r1"]

    def link_params(interface, command=""):
        cmd = "vtysh -d mgmtd -c 'configure terminal' -c 'interface {}' ".format(
            interface
        )
        cmd += "-c 'link-params'"
        if command:
            cmd += " -c '{}'".format(command)
        rc, stdout, stderr = r1.net.cmd_status(cmd, warn=False)
        return rc, stdout + stderr

    def candidate():
        return r1.vtysh_cmd(
            "show mgmt datastore-contents candidate "
            "xpath /frr-interface:lib/interface[name='dum0'] json",
            daemon="mgmtd",
        )

    rc, out = link_params("dum0")
    assert rc == 0, out
    before = candidate()
    assert "dum0" in before, before

    rc, out = link_params("dum0", "neighbor 1.2.3.00 as 65000")
    assert rc != 0, out
    assert "Failed to edit configuration" in out, out
    assert candidate() == before

    # an unrelated commit goes through
    rc, out = link_params("dum1", "neighbor 1.2.3.4 as 65001")
    assert rc == 0, out
    output = r1.vtysh_cmd("show running-config", daemon="mgmtd")
    assert "neighbor 1.2.3.4 as 65001" in output
