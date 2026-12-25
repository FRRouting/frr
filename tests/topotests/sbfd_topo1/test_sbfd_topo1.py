#!/usr/bin/env python

#
# test_sbfd_topo1.py
# basic test cases for sbfd initiator and reflector
#
# Copyright (c) 2025 by Alibaba, Inc.
#
# Permission to use, copy, modify, and/or distribute this software
# for any purpose with or without fee is hereby granted, provided
# that the above copyright notice and this permission notice appear
# in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NETDEF DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NETDEF BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
# DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
# WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
# ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE
# OF THIS SOFTWARE.
#

"""
<template>.py: Test <template>.
"""

import os
import shlex
import sys
import pytest
import json
import re
import time
from functools import partial

# Save the Current Working Directory to find configuration files.
CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
# Import topogen and topotest helpers
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.common_config import required_linux_kernel_version, step
from lib.checkping import check_ping

"""
test_sbfd_topo1.py: test simple sbfd with IPv6 encap. RT1 is sbfd Initiator, RT2 is sbfd Reflector

 +----+----+        +----+----+
 |         |        |         |
 |   RT1   |   1    |   RT2   |
 |         +--------+         |
 | 2001::10|        | 2001::20|
 +----+----+        +----+----+

"""
pytestmark = [pytest.mark.bfdd]


def show_bfd_check(router, status, type="echo", encap=None):
    output = router.cmd("vtysh -c 'show bfd peers'")
    if encap:
        # check encap data if any
        pattern1 = re.compile(r"encap-data {}".format(encap))
        ret = pattern1.findall(output)
        if len(ret) <= 0:
            logger.info("encap-data not match")
            return False

    # check  status
    pattern2 = re.compile(r"Status: {}".format(status))
    ret = pattern2.findall(output)
    if len(ret) <= 0:
        logger.info("Status not match")
        return False

    # check type
    pattern3 = re.compile(r"Peer Type: {}".format(type))
    ret = pattern3.findall(output)
    if len(ret) <= 0:
        logger.info("Peer Type not match")
        return False

    logger.info("all check passed")
    return True


def build_topo(tgen):
    "Test topology builder"

    # This function only purpose is to define allocation and relationship
    # between routers, switches and hosts.
    #
    # Example
    #
    # Create 2 routers
    for routern in range(1, 3):
        tgen.add_router("r{}".format(routern))

    # Create a switch with just one router connected to it to simulate a
    # empty network.
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    "Sets up the pytest environment"
    # This function initiates the topology build with Topogen...
    tgen = Topogen(build_topo, mod.__name__)
    # ... and here it calls Mininet initialization functions.
    tgen.start_topology()

    # This is a sample of configuration loading.
    router_list = tgen.routers()

    for router in router_list.values():
        router.load_frr_config(extra_daemons=["bfdd"])

    # After loading the configurations, this function loads configured daemons.
    tgen.start_router()

    # Verify that we are using the proper version and that the BFD
    # daemon exists.
    for router in router_list.values():
        # Check for Version
        if router.has_version("<", "5.1"):
            tgen.set_error("Unsupported FRR version")
            break


def teardown_module(mod):
    "Teardown the pytest environment"
    tgen = get_topogen()
    # This function tears down the whole topology.
    tgen.stop_topology()


# step 1 : config sbfd Initiator and reflector
def test_sbfd_config_check():
    "Assert that config sbfd and check sbfd status."
    # Required linux kernel version for this suite to run.
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # config sbfd
    r1 = tgen.net["r1"]
    check_ping("r1", "2001::20", True, 10, 1)
    r1.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'peer 2001::20 bfd-mode sbfd-init bfd-name 2-44 local-address 2001::10 remote-discr 1234'"
    )

    r2 = tgen.net["r2"]
    r2.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'sbfd reflector source-address 2001::20 discriminator 1234'"
    )

    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd not up in 15 seconds"


# step 2: shutdown if and no shutdown if then check sbfd status
def test_sbfd_updown_interface():
    "Assert that updown interface then check sbfd status."
    # Required linux kernel version for this suite to run.
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net["r1"]
    r2 = tgen.net["r2"]

    # shutdown interface
    r2.cmd("vtysh -c 'config t' -c 'interface r2-eth0' -c 'shutdown'")

    check_func = partial(show_bfd_check, r1, "down", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd not down in 15 seconds after shut"

    # up interface
    r2.cmd("vtysh -c 'config t' -c 'interface r2-eth0' -c 'no shutdown'")
    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd not up in 15 seconds after no shut"


# step 3: change transmit-interval and check sbfd status according to the interval time
def test_sbfd_change_transmit_interval():
    "Assert that sbfd status changes align with transmit-interval."
    # Required linux kernel version for this suite to run.
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net["r1"]
    r2 = tgen.net["r2"]

    r1.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'peer 2001::20 bfd-mode sbfd-init bfd-name 2-44 local-address 2001::10 remote-discr 1234' -c 'transmit-interval 3000'"
    )
    # wait sometime for polling finish
    time.sleep(1)

    # shutdown interface
    r2.cmd("vtysh -c 'config t' -c 'interface r2-eth0' -c 'shutdown'")

    # wait enough time for timeout
    check_func = partial(show_bfd_check, r1, "down", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=5, wait=3)
    assert success is True, "sbfd not down as expected"

    r2.cmd("vtysh -c 'config t' -c 'interface r2-eth0' -c 'no shutdown'")
    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd not up in 15 seconds after no shut"

    r1.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'no peer 2001::20 bfd-mode sbfd-init bfd-name 2-44 local-address 2001::10 remote-discr 1234'"
    )
    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, False, count=15, wait=1)
    assert success is True, "sbfd not deleted as unexpected"


# step 4: an sbfd echo back with the hop limit it was sent with stays up
def test_sbfd_echo_returned_with_hop_limit_255():
    """
    Assert that an sbfd echo that comes back with hop limit 255 still counts.

    r2 decapsulates r1's echo (End.DT6) and routes it back; with the hop limit
    set back to 255, as on a router that decapsulates (USD) without decrementing
    it, the echo must not be taken for a peer's echo to reflect.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net["r1"]
    r2 = tgen.net["r2"]
    dt6 = "fc00:20::/128 encap seg6local action End.DT6 table 254 dev r2-eth0"
    if r2.cmd("ip -6 route add {} && echo ok".format(dt6)).strip() != "ok":
        pytest.skip("seg6local End.DT6 not supported by the kernel")
    r1.cmd("ip -6 route add fc00:20::/128 via 2001::20")
    r1.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'peer 2001::10 bfd-mode sbfd-echo bfd-name echo-r2 local-address 2001::10 srv6-source-ipv6 2001::10 srv6-encap-data fc00:20::'"
    )
    check_func = partial(show_bfd_check, r1, "up", type="echo", encap="fc00:20::")
    success, _ = topotest.run_and_expect(check_func, True, count=15, wait=1)
    assert success is True, "sbfd echo not up in 15 seconds"

    rule = "POSTROUTING -o r2-eth0 -p udp --dport 3785 -j HL --hl-set 255"
    if r2.cmd("ip6tables -t mangle -A {} && echo ok".format(rule)).strip() != "ok":
        pytest.skip("ip6tables HL target not available")
    # up at every sample: a session that went down or is gone fails
    check_func = partial(show_bfd_check, r1, "up", type="echo", encap="fc00:20::")
    for sample in range(20):
        assert (
            check_func()
        ), "sbfd echo not up {}s after its echo came back with hop limit 255".format(
            sample
        )
        time.sleep(1)

    r2.cmd("ip6tables -t mangle -D {}".format(rule))
    r1.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'no peer 2001::10 bfd-mode sbfd-echo bfd-name echo-r2 local-address 2001::10 srv6-source-ipv6 2001::10 srv6-encap-data fc00:20::'"
    )


# A command that never returns would hang vtysh, and the test, forever.
VTYSH_TIMEOUT = 15


def bfdd_vtysh(router, *commands):
    "Run commands in one vtysh call with a time limit. Return its exit code and output."
    output = router.cmd(
        "timeout {} vtysh {}; echo rc=$?".format(
            VTYSH_TIMEOUT, " ".join("-c {}".format(shlex.quote(c)) for c in commands)
        )
    )
    output, _, rc = output.rstrip().rpartition("rc=")
    rc = int(rc)
    if rc == 124:
        # Kill the stuck bfdd. The vtysh calls that topotest makes after the
        # test have no time limit and would wait for it forever.
        router.cmd("kill -KILL $(cat /var/run/frr/bfdd.pid)")
    assert rc != 124, "bfdd did not answer '{}' in {} seconds".format(
        commands[-1], VTYSH_TIMEOUT
    )
    return rc, output


def sbfd_reflector_config(router, command):
    "Run command in the bfd node. Return vtysh's exit code and output."
    return bfdd_vtysh(router, "configure terminal", "bfd", command)


def sbfd_reflector_addrs(router):
    "Return {discriminator: source address} from 'show sbfd reflector'."
    _, output = bfdd_vtysh(router, "show sbfd reflector")
    addrs = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0].isdigit():
            addrs[int(fields[0])] = fields[1]
    return addrs


def sbfd_reflector_discrs(router):
    "Return the set of reflector discriminators in 'show sbfd reflector'."
    return set(sbfd_reflector_addrs(router))


def sbfd_reflector_yang(router, start, end, srcip, operation="create"):
    "Edit one reflector range through the YANG model. Return vtysh's rc and output."
    if operation == "create":
        xpath = "/frr-bfdd:bfdd/bfd/sbfd-reflectors"
        payload = {
            "frr-bfdd:sbfd-reflector": [
                {
                    "discriminator-start": start,
                    "discriminator-end": end,
                    "source-address": srcip,
                }
            ]
        }
    else:
        xpath = (
            "/frr-bfdd:bfdd/bfd/sbfd-reflectors/sbfd-reflector"
            "[discriminator-start='{}'][discriminator-end='{}']/source-address".format(
                start, end
            )
        )
        payload = {"frr-bfdd:source-address": srcip}
    return bfdd_vtysh(
        router,
        "configure terminal",
        "mgmt edit {} {} lock commit {}".format(
            operation, xpath, json.dumps(payload, separators=(",", ":"))
        ),
    )


def sbfd_reflector_yang_delete(router, start, end):
    "Delete one reflector list entry. Return vtysh's rc and output."
    xpath = (
        "/frr-bfdd:bfdd/bfd/sbfd-reflectors/sbfd-reflector"
        "[discriminator-start='{}'][discriminator-end='{}']".format(start, end)
    )
    return bfdd_vtysh(
        router,
        "configure terminal",
        "mgmt edit remove {} lock commit".format(xpath),
    )


# step 5: discriminator ranges and limits
def test_sbfd_reflector_discriminator_range():
    "Assert that discriminator ranges up to 4294967295 add and delete what they cover."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.net["r2"]
    before = sbfd_reflector_discrs(r2)
    top = {4294967293, 4294967294, 4294967295}

    step("Add a range that ends at 4294967295")
    rc, output = sbfd_reflector_config(
        r2, "sbfd reflector source-address 2001::20 discriminator 4294967293-4294967295"
    )
    assert rc == 0, "range 4294967293-4294967295 rejected: {}".format(output)
    assert sbfd_reflector_discrs(r2) == before | top

    step("Reject illegal discriminators without adding any reflector")
    for discr, error in [
        ("4294967295-4294967295", "is illegal"),
        ("200-100", "is illegal"),
        ("0", "is illegal"),
        ("4294967296", "is illegal"),
        ("100-102 -50", "is illegal"),
        ("7 abc", "is illegal"),
        ("1-65536 4294967290", "Too many discriminators (65537)"),
    ]:
        rc, output = sbfd_reflector_config(
            r2, "sbfd reflector source-address 2001::20 discriminator " + discr
        )
        assert rc != 0, "discriminator {} accepted".format(discr)
        assert error in output, "discriminator {}: expected '{}' in: {}".format(
            discr, error, output
        )
        assert sbfd_reflector_discrs(r2) == before | top, "discriminator {}".format(
            discr
        )

    step("Add and delete the largest range one command allows")
    many = set(range(1000001, 1065537))
    rc, output = sbfd_reflector_config(
        r2, "sbfd reflector source-address 2001::20 discriminator 1000001-1065536"
    )
    assert rc == 0, "range 1000001-1065536 rejected: {}".format(output)
    assert sbfd_reflector_discrs(r2) == before | top | many
    rc, output = sbfd_reflector_config(r2, "no sbfd reflector 1000001 1065536")
    assert rc == 0, "no sbfd reflector 1000001 1065536 failed: {}".format(output)
    assert sbfd_reflector_discrs(r2) == before | top

    step("Delete a range that ends at 4294967295")
    rc, output = sbfd_reflector_config(r2, "no sbfd reflector 4294967293 4294967295")
    assert rc == 0, "no sbfd reflector 4294967293 4294967295 failed: {}".format(output)
    assert sbfd_reflector_discrs(r2) == before


# step 6: verify reflector running-config is generated via YANG cli_show
def test_sbfd_reflector_running_config():
    "Assert reflector appears in running-config (YANG cli_show validation)."
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.net["r2"]

    # The reflector created in step 1 should still be present
    output = r2.cmd("vtysh -c 'show running-config'")
    assert (
        "sbfd reflector source-address 2001::20 discriminator 1234" in output
    ), "reflector not found in running-config: {}".format(output)


# step 7: create additional reflectors, verify, then delete
def test_sbfd_reflector_create_delete():
    "Assert creating, splitting, and deleting reflectors works via YANG."
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.net["r2"]

    # Create a second reflector
    r2.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'sbfd reflector source-address 2001::20 discriminator 5678'"
    )

    def check_both_reflectors(router):
        output = router.cmd("vtysh -c 'show running-config'")
        return "discriminator 1234" in output and "discriminator 5678" in output

    success, _ = topotest.run_and_expect(
        partial(check_both_reflectors, r2), True, count=20, wait=1
    )
    assert success is True, "reflectors 1234 and 5678 not both in running-config"

    # Delete reflector 5678
    r2.cmd("vtysh -c 'config t' -c 'bfd' -c 'no sbfd reflector 5678'")

    def check_only_1234(router):
        output = router.cmd("vtysh -c 'show running-config'")
        return "discriminator 1234" in output and "discriminator 5678" not in output

    success, _ = topotest.run_and_expect(
        partial(check_only_1234, r2), True, count=20, wait=1
    )
    assert success is True, "reflector 5678 should be gone, 1234 should remain"

    # Create a range, split it by deleting a middle discriminator, then remove it
    r2.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'sbfd reflector source-address 2001::20 discriminator 100-110'"
    )

    def check_range_present(router):
        output = router.cmd("vtysh -c 'show running-config'")
        return "sbfd reflector source-address 2001::20 discriminator 100-110" in output

    success, _ = topotest.run_and_expect(
        partial(check_range_present, r2), True, count=20, wait=1
    )
    assert success is True, "reflector range 100-110 not in running-config"

    r2.cmd("vtysh -c 'config t' -c 'bfd' -c 'no sbfd reflector 105'")

    def check_range_split(router):
        output = router.cmd("vtysh -c 'show running-config'")
        return (
            "discriminator 100-104" in output
            and "discriminator 106-110" in output
            and "discriminator 100-110" not in output
        )

    success, _ = topotest.run_and_expect(
        partial(check_range_split, r2), True, count=20, wait=1
    )
    assert success is True, "reflector range 100-110 was not split around 105"
    assert sbfd_reflector_discrs(r2) == {1234} | set(range(100, 105)) | set(
        range(106, 111)
    )

    r2.cmd("vtysh -c 'config t' -c 'bfd' -c 'no sbfd reflector 100 110'")
    assert sbfd_reflector_discrs(r2) == {1234}


def test_sbfd_reflector_overlapping_ranges():
    "Reject overlapping YANG ranges that do not share a source address."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.net["r2"]
    before = sbfd_reflector_addrs(r2)

    step("Allow two overlapping ranges that use the same source address")
    rc, output = sbfd_reflector_config(
        r2, "sbfd reflector source-address 2001::20 discriminator 100-110"
    )
    assert rc == 0, output
    rc, output = sbfd_reflector_yang(r2, 105, 115, "2001::20")
    assert rc == 0, output
    addrs = sbfd_reflector_addrs(r2)
    for discr in range(100, 116):
        assert addrs.get(discr) == "2001::20", "discriminator {}".format(discr)

    step("Reject changing one overlapping range to a different source address")
    rc, output = sbfd_reflector_yang(r2, 105, 115, "2001::21", operation="merge")
    assert rc != 0, "overlapping address change accepted: {}".format(output)
    assert "different source address" in output, output
    addrs = sbfd_reflector_addrs(r2)
    for discr in range(100, 116):
        assert addrs.get(discr) == "2001::20", "discriminator {}".format(discr)

    step("Reject a new overlapping range with a different source address")
    rc, output = sbfd_reflector_yang(r2, 110, 120, "2001::21")
    assert rc != 0, "overlapping range accepted: {}".format(output)
    assert "different source address" in output, output
    assert 120 not in sbfd_reflector_addrs(r2)

    step("Deleting one owner leaves the shared discriminators on the remaining address")
    rc, output = sbfd_reflector_yang_delete(r2, 105, 115)
    assert rc == 0, output
    addrs = sbfd_reflector_addrs(r2)
    for discr in range(100, 111):
        assert addrs.get(discr) == "2001::20", "discriminator {}".format(discr)
    for discr in range(111, 116):
        assert discr not in addrs

    step("The CLI still replaces an overlapped span with the new address")
    rc, output = sbfd_reflector_config(
        r2, "sbfd reflector source-address 2001::21 discriminator 108-112"
    )
    assert rc == 0, output
    addrs = sbfd_reflector_addrs(r2)
    for discr in range(100, 108):
        assert addrs.get(discr) == "2001::20", "discriminator {}".format(discr)
    for discr in range(108, 113):
        assert addrs.get(discr) == "2001::21", "discriminator {}".format(discr)

    rc, output = sbfd_reflector_config(r2, "no sbfd reflector 100 112")
    assert rc == 0, output
    assert sbfd_reflector_addrs(r2) == before


# step 8: delete all reflectors, verify SBFD session goes down
def test_sbfd_reflector_delete_all():
    "Assert 'no sbfd reflector' removes all reflectors."
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.net["r1"]
    r2 = tgen.net["r2"]

    # Re-create initiator so we can observe it going down
    r1.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'peer 2001::20 bfd-mode sbfd-init bfd-name 2-44 local-address 2001::10 remote-discr 1234'"
    )
    check_func = partial(show_bfd_check, r1, "up", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=20, wait=1)
    assert success is True, "sbfd not up before reflector delete-all test"

    # Delete all reflectors on r2
    r2.cmd("vtysh -c 'config t' -c 'bfd' -c 'no sbfd reflector'")

    def check_no_reflectors(router):
        output = router.cmd("vtysh -c 'show running-config'")
        return "sbfd reflector" not in output

    success, _ = topotest.run_and_expect(
        partial(check_no_reflectors, r2), True, count=20, wait=1
    )
    assert success is True, "reflectors should be gone after 'no sbfd reflector'"

    # Initiator should go down since reflector is gone
    check_func = partial(show_bfd_check, r1, "down", type="sbfd initiator")
    success, _ = topotest.run_and_expect(check_func, True, count=20, wait=1)
    assert success is True, "sbfd should be down after all reflectors removed"

    # Cleanup: remove initiator
    r1.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'no peer 2001::20 bfd-mode sbfd-init bfd-name 2-44 local-address 2001::10 remote-discr 1234'"
    )


# step 9: verify show sbfd reflector command
def test_sbfd_show_reflector():
    "Assert 'show sbfd reflector' displays reflector info."
    result = required_linux_kernel_version("4.5")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.net["r2"]

    # Create a reflector
    r2.cmd(
        "vtysh -c 'config t' -c 'bfd' -c 'sbfd reflector source-address 2001::20 discriminator 9999'"
    )

    def check_reflector_present(router):
        output = router.cmd("vtysh -c 'show sbfd reflector'")
        return "9999" in output and "2001::20" in output

    success, _ = topotest.run_and_expect(
        partial(check_reflector_present, r2), True, count=20, wait=1
    )
    assert success is True, "discriminator 9999 not found in 'show sbfd reflector'"

    # Cleanup
    r2.cmd("vtysh -c 'config t' -c 'bfd' -c 'no sbfd reflector 9999'")

    def check_reflector_gone(router):
        output = router.cmd("vtysh -c 'show sbfd reflector'")
        return "9999" not in output

    success, _ = topotest.run_and_expect(
        partial(check_reflector_gone, r2), True, count=20, wait=1
    )
    assert (
        success is True
    ), "discriminator 9999 should be gone from 'show sbfd reflector'"


def sbfd_reflector_ranges(router):
    "Return the sorted (source address, range) reflector entries in running-config."
    _, output = bfdd_vtysh(router, "show running-config")
    return sorted(
        re.findall(
            r"^\s*sbfd reflector source-address (\S+) discriminator (\S+)\s*$",
            output,
            re.MULTILINE,
        ),
        key=lambda entry: (entry[1], entry[0]),
    )


def test_sbfd_reflector_overlapping_ranges_split():
    "Cutting a hole in overlapping ranges must not build duplicate list keys."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.net["r2"]
    before = sbfd_reflector_ranges(r2)
    before_addrs = sbfd_reflector_addrs(r2)

    def add_overlap(start, end):
        rc, output = sbfd_reflector_config(
            r2, "sbfd reflector source-address 2001::20 discriminator 100-110"
        )
        assert rc == 0, output
        rc, output = sbfd_reflector_yang(r2, start, end, "2001::20")
        assert rc == 0, output
        assert sbfd_reflector_ranges(r2) == sorted(
            before
            + [("2001::20", "100-110"), ("2001::20", "{}-{}".format(start, end))],
            key=lambda entry: (entry[1], entry[0]),
        )

    def expect(ranges):
        expected = dict(before_addrs)
        for start, end in ranges:
            for discr in range(start, end + 1):
                expected[discr] = "2001::20"
        assert sbfd_reflector_addrs(r2) == expected
        assert sbfd_reflector_ranges(r2) == sorted(
            before
            + [
                ("2001::20", str(s) if s == e else "{}-{}".format(s, e))
                for s, e in ranges
            ],
            key=lambda entry: (entry[1], entry[0]),
        )

    step("Delete across 100-110 and 105-110: both leave 108-110")
    add_overlap(105, 110)
    rc, output = sbfd_reflector_config(r2, "no sbfd reflector 100 107")
    assert rc == 0, "no sbfd reflector 100 107 rejected: {}".format(output)
    expect([(108, 110)])
    rc, output = sbfd_reflector_config(r2, "no sbfd reflector 108 110")
    assert rc == 0, output
    expect([])

    step("Add inside 100-110 and 105-110: both leave 108-110")
    add_overlap(105, 110)
    rc, output = sbfd_reflector_config(
        r2, "sbfd reflector source-address 2001::20 discriminator 107"
    )
    assert rc == 0, "adding 107 rejected: {}".format(output)
    expect([(100, 106), (105, 106), (107, 107), (108, 110)])
    rc, output = sbfd_reflector_config(r2, "no sbfd reflector 100 110")
    assert rc == 0, output
    expect([])

    step("Trim 100-120 down to 100-110 next to an existing 100-110")
    add_overlap(100, 120)
    rc, output = sbfd_reflector_config(r2, "no sbfd reflector 111 120")
    assert rc == 0, "no sbfd reflector 111 120 rejected: {}".format(output)
    expect([(100, 110)])
    rc, output = sbfd_reflector_config(r2, "no sbfd reflector 100 110")
    assert rc == 0, output
    expect([])


def mgmt_candidate_locked(router):
    "Return whether mgmtd reports the candidate datastore as locked."
    _, output = bfdd_vtysh(router, "show mgmt datastore candidate")
    return re.search(r"Locked:\s+True", output) is not None


def test_sbfd_reflector_candidate_locked():
    "A reflector change refused by a held candidate lock must leave mgmtd running."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.net["r2"]
    before = sbfd_reflector_ranges(r2)
    mgmtd_log = os.path.join(r2.logdir, r2.name, "mgmtd.log")
    rundir = r2.cmd("mktemp -d").strip()
    go = os.path.join(rundir, "go")
    hold = os.path.join(rundir, "hold")
    change_out = os.path.join(rundir, "change.out")
    change_rc = os.path.join(rundir, "change.rc")
    hold_out = os.path.join(rundir, "hold.out")
    marker = "sbfd-lock-test-in-bfd-node-" + os.path.basename(rundir)
    profile = "sbfd-lock-test"

    def file_exists(path):
        return r2.cmd("test -e {} && echo yes".format(path)).strip() == "yes"

    def in_mgmtd_log(text):
        return r2.cmd("grep -c -F -- {} {}".format(text, mgmtd_log)).strip() != "0"

    def mgmtd_running():
        rc = r2.cmd("kill -0 $(cat /var/run/frr/mgmtd.pid) 2>/dev/null; echo $?")
        return rc.strip() == "0"

    # Both sessions read their commands from a pipe that waits on files in
    # rundir. Redirect each whole pipeline: an inherited stdout or stderr
    # would keep cmd() waiting for the background job.
    step("Enter the bfd node while the candidate is free")
    # Entering the bfd node commits too, so it must come before the lock.
    r2.cmd(
        "((echo 'configure terminal'; echo bfd; "
        "echo 'do send log level info {marker}'; "
        "while [ ! -e {go} ]; do sleep 0.1; done; "
        "echo 'sbfd reflector source-address 2001::20 discriminator 7777') "
        "| vtysh; echo $? > {rc}) < /dev/null > {out} 2>&1 &".format(
            marker=marker, go=go, rc=change_rc, out=change_out
        )
    )
    try:
        success, _ = topotest.run_and_expect(
            partial(in_mgmtd_log, marker), True, count=30, wait=0.5
        )
        assert success, "session never reached the bfd node: {}".format(
            r2.cmd("cat " + change_out)
        )

        step("Hold the candidate lock from another vtysh session")
        # Once released, the locking session commits a change of its own.
        # That commits the whole candidate, with anything left in it.
        r2.cmd(
            "touch {hold}; "
            "((echo 'configure terminal file-lock'; "
            "while [ -e {hold} ]; do sleep 0.1; done; "
            "echo bfd; echo 'profile {profile}'; echo exit; echo exit; "
            "echo 'mgmt commit apply') | vtysh) "
            "< /dev/null > {out} 2>&1 &".format(
                hold=hold, profile=profile, out=hold_out
            )
        )
        success, _ = topotest.run_and_expect(
            partial(mgmt_candidate_locked, r2), True, count=30, wait=0.5
        )
        assert success, "candidate never locked: {}".format(r2.cmd("cat " + hold_out))

        step("A reflector change fails without crashing mgmtd")
        r2.cmd("touch " + go)
        success, _ = topotest.run_and_expect(
            partial(file_exists, change_rc), True, count=30, wait=0.5
        )
        output = r2.cmd("cat " + change_out)
        assert success, "reflector change did not finish: {}".format(output)
        assert "could not lock candidate" in output, output
        assert mgmtd_running(), "mgmtd stopped: {}".format(output)
        assert mgmt_candidate_locked(r2)
        assert sbfd_reflector_ranges(r2) == before
    finally:
        r2.cmd("touch {}; rm -f {}".format(go, hold))

    step("The rejected change does not leak into the locking session's commit")
    success, _ = topotest.run_and_expect(
        partial(mgmt_candidate_locked, r2), False, count=30, wait=0.5
    )
    hold_output = r2.cmd("cat " + hold_out)
    assert success, "candidate lock was not released: {}".format(hold_output)
    r2.cmd("rm -rf " + rundir)
    _, output = bfdd_vtysh(r2, "show running-config")
    assert re.search(
        r"^\s*profile {}\s*$".format(profile), output, re.MULTILINE
    ), "locking session did not commit: {}".format(hold_output)
    assert sbfd_reflector_ranges(r2) == before
    rc, output = sbfd_reflector_config(r2, "no profile " + profile)
    assert rc == 0, output

    step("The same change works once the lock is released")
    rc, output = sbfd_reflector_config(
        r2, "sbfd reflector source-address 2001::20 discriminator 7777"
    )
    assert rc == 0, output
    assert ("2001::20", "7777") in sbfd_reflector_ranges(r2)
    rc, output = sbfd_reflector_config(r2, "no sbfd reflector 7777")
    assert rc == 0, output
    assert sbfd_reflector_ranges(r2) == before


# Memory leak test template
def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
