# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright 2023 Quentin Young

import functools
import re
from lib.topogen import get_topogen
from lib.topolog import logger
from lib import topotest


def _ping_command(gear, dest_addr, source_addr=None, vrf=None, ipv6=False):
    """
    Build a ping command for gear.

    A VRF that `ip vrf show` knows is entered with `ip vrf exec`. Anything
    else is treated as a netns, matching check_ping. ipv6 selects `ping -6`.
    source_addr is passed to ping -I and may be an address or an interface.
    """
    ping = "ping -6" if ipv6 else "ping"
    if vrf:
        vrf_check = gear.run("ip vrf show {}".format(vrf))
        if vrf in vrf_check:
            cmd = "ip vrf exec {} {} {}".format(vrf, ping, dest_addr)
        else:
            cmd = "ip netns exec {} {} {}".format(vrf, ping, dest_addr)
    else:
        cmd = "{} {}".format(ping, dest_addr)
    if source_addr:
        cmd += " -I {}".format(source_addr)
    return cmd


def generate_neighbor(name, dest_addr, source_addr=None, vrf=None, count=1):
    """
    Send echo requests so the kernel installs a neighbor entry for dest_addr.

    An on-link destination is resolved with ARP or Neighbor Discovery before
    any reply arrives, so the ping does not have to succeed. Use this to
    populate a neighbor cache or to trigger MAC learning. Use check_ping to
    test reachability.

    * 'name': the router or host to send from
    * 'dest_addr': address to resolve. An address containing ':' is IPv6
    * 'source_addr': source address or interface name passed to ping -I
    * 'vrf': VRF or netns name, or None for the default
    * 'count': number of echo requests to send
    """
    tgen = get_topogen()
    gear = tgen.gears[name]
    cmd = _ping_command(gear, dest_addr, source_addr, vrf, ipv6=":" in str(dest_addr))
    cmd += " -c {} -W 1".format(count)
    if count > 1:
        cmd += " -i 0.2"
    logger.info("[+] generate neighbor {} -> {}".format(name, dest_addr))
    output = gear.run(cmd)
    logger.info(output)
    return output


def check_ping(
    name, dest_addr, expect_connected, count, wait, source_addr=None, vrf=None
):
    """
    Assert that ping to dest_addr is expected
    * 'name': the router to set the ping from
    * 'dest_addr': The destination ip address to ping
    * 'expect_connected': True if ping is expected to pass
    * 'count': how many echos to send
    * 'wait': how long ping should wait to receive all replies
    * 'vrf': VRF or netns name to run ping in (auto-detected), or None for default
    """

    def _check(name, dest_addr, source_addr, vrf, expect_connected):
        tgen = get_topogen()
        gear = tgen.gears[name]
        cmd = _ping_command(gear, dest_addr, source_addr, vrf)
        cmd += " -c 1 -w 1"
        output = gear.run(cmd)
        logger.info(output)

        # Extract packet loss percentage from ping output
        match = re.search(r", (\d+)% packet loss", output)
        if not match:
            return "ping fail - no packet loss info found"

        packet_loss = int(match.group(1))

        if expect_connected:
            # For expected connection, allow up to 90% packet loss
            if packet_loss > 90:
                return "ping fail - {}% packet loss exceeds 90% threshold".format(
                    packet_loss
                )
        else:
            # For expected disconnection, require 100% packet loss
            if packet_loss < 100:
                return "ping fail - {}% packet loss, expected 100%".format(packet_loss)

        return None

    logger.info(
        "[+] check {} {} (expect_connected: {})".format(
            name, dest_addr, expect_connected
        )
    )
    tgen = get_topogen()
    func = functools.partial(
        _check, name, dest_addr, source_addr, vrf, expect_connected
    )
    _, result = topotest.run_and_expect(func, None, count=count, wait=wait)
    assert result is None, "Failed"
