#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# test_nhrp_gre_reconnect.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026 by Zoran Peričić <zpericic@netst.org>
#

"""
test_nhrp_gre_reconnect.py:

Verify NHRP tunnels re-establish after the GRE source interface is
deleted and recreated, simulating a PPPoE disconnect/reconnect cycle.

The spoke (r1) uses a macvlan interface (r1-ppp0) on top of r1-eth0 as the
GRE tunnel source.  Deleting r1-ppp0 simulates a PPPoE disconnect; recreating
it simulates a reconnect.
"""

import glob
import os
import shutil
import sys
import json
import time
from functools import partial
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger
from lib.checkping import check_ping
from lib.common_config import (
    create_address_on_interface,
    required_linux_kernel_version,
    shutdown_bringup_interface_in_kernel,
    start_router_daemons,
)

pytestmark = [pytest.mark.nhrpd]

TOPOLOGY = """
    r1 (spoke/NHC) ---[s1 10.1.1.0/24]--- r2 (hub/NHS)

    r1-eth0: L2 only (macvlan parent)
    r1-ppp0: macvlan on r1-eth0, 10.1.1.100/24  (GRE source, deletable)
    r2-eth0: 10.1.1.2/24

    r1-gre0: 10.255.255.1/32  (mode gre, key 42, ttl 64, dev r1-ppp0)
    r2-gre0: 10.255.255.2/32  (mode gre, key 42, ttl 64, dev r2-eth0)

    test_nhrp_vrf_*: r1-ppp0 is a member of VRF r1-wan (table 10),
    r1-gre0 stays in the default VRF
"""

# VRF that holds the GRE source in the test_nhrp_vrf_* tests
SRC_VRF = "r1-wan"

# VRF the tunnel is moved into in test_nhrp_vrf_tunnel_source_deleted
TUN_VRF = "r1-tun"

# r2's cache once the registration of r1 has expired
R2_CACHE_WITHOUT_R1 = {
    "attr": {"entriesCount": 1},
    "table": [
        {
            "interface": "r2-gre0",
            "type": "local",
            "protocol": "10.255.255.2",
        }
    ],
}


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def _create_source(ip, vrf=None, first_name="r1-ppp0"):
    """Create the macvlan r1-ppp0 on top of r1-eth0 (simulates PPPoE interface).

    With vrf, the macvlan joins that VRF before it gets its address.  With
    first_name it is created under that name and renamed to r1-ppp0 once it
    is in the VRF, so r1-ppp0 never shows up in the default VRF.
    """
    tgen = get_topogen()
    r1 = tgen.net["r1"]

    shutdown_bringup_interface_in_kernel(tgen, "r1", "r1-eth0", True)
    r1.cmd("ip link add {} link r1-eth0 type macvlan mode bridge".format(first_name))
    if vrf:
        r1.attach_iface_to_l3vrf(first_name, vrf)
    if first_name != "r1-ppp0":
        r1.cmd("ip link set {} name r1-ppp0".format(first_name))
    create_address_on_interface(tgen, "r1", "r1-ppp0", "{}/24".format(ip))
    shutdown_bringup_interface_in_kernel(tgen, "r1", "r1-ppp0", True)


def _populate_iface():
    """Create macvlan source interface on r1 and GRE tunnels on both routers."""
    tgen = get_topogen()

    # r1: macvlan source, then the GRE tunnel bound to it
    _create_source("10.1.1.100")
    tgen.net["r1"].cmd(
        "ip tunnel add r1-gre0 mode gre ttl 64 key 42"
        " dev r1-ppp0 local 10.1.1.100 remote 0.0.0.0"
    )
    shutdown_bringup_interface_in_kernel(tgen, "r1", "r1-gre0", True)
    for cmd in [
        "echo 0 > /proc/sys/net/ipv4/ip_forward_use_pmtu",
        "echo 1 > /proc/sys/net/ipv6/conf/r1-eth0/disable_ipv6",
        "echo 1 > /proc/sys/net/ipv6/conf/r1-gre0/disable_ipv6",
    ]:
        logger.info("r1: %s", cmd)
        tgen.net["r1"].cmd(cmd)

    # r2: standard GRE setup (hub)
    tgen.net["r2"].cmd(
        "ip tunnel add r2-gre0 mode gre ttl 64 key 42"
        " dev r2-eth0 local 10.1.1.2 remote 0.0.0.0"
    )
    shutdown_bringup_interface_in_kernel(tgen, "r2", "r2-gre0", True)
    for cmd in [
        "echo 0 > /proc/sys/net/ipv4/ip_forward_use_pmtu",
        "echo 1 > /proc/sys/net/ipv6/conf/r2-eth0/disable_ipv6",
        "echo 1 > /proc/sys/net/ipv6/conf/r2-gre0/disable_ipv6",
        "iptables -A FORWARD -i r2-gre0 -o r2-gre0"
        " -m hashlimit --hashlimit-upto 4/minute --hashlimit-burst 1"
        " --hashlimit-mode srcip,dstip --hashlimit-srcmask 24"
        " --hashlimit-dstmask 24 --hashlimit-name loglimit-0"
        " -j NFLOG --nflog-group 1 --nflog-range 128",
    ]:
        logger.info("r2: %s", cmd)
        tgen.net["r2"].cmd(cmd)


def _delete_source():
    """Delete the spoke's macvlan source interface (simulates PPPoE disconnect)."""
    tgen = get_topogen()
    logger.info("Deleting r1-ppp0 (simulating PPPoE disconnect)")
    tgen.net["r1"].cmd("ip link del r1-ppp0")


def _recreate_source(ip="10.1.1.100", vrf=None):
    """Recreate the spoke's macvlan source + GRE tunnel (simulates PPPoE reconnect)."""
    tgen = get_topogen()
    logger.info("Recreating r1-ppp0 with IP %s (simulating PPPoE reconnect)", ip)

    _create_source(ip, vrf=vrf)

    # Always recreate the GRE tunnel: even if the kernel kept it alive after
    # the macvlan deletion, its local address and dev binding are stale.
    tgen.net["r1"].cmd("ip tunnel del r1-gre0 2>/dev/null; true")
    tgen.net["r1"].cmd(
        "ip tunnel add r1-gre0 mode gre ttl 64 key 42"
        " dev r1-ppp0 local {} remote 0.0.0.0".format(ip)
    )
    shutdown_bringup_interface_in_kernel(tgen, "r1", "r1-gre0", True)


def _recreate_source_only(ip="10.1.1.100", vrf=None, first_name="r1-ppp0"):
    """Recreate only the macvlan source, leaving the GRE tunnel intact."""
    logger.info("Recreating r1-ppp0 with IP %s (GRE tunnel kept alive)", ip)

    _create_source(ip, vrf=vrf, first_name=first_name)


def _check_nhrp_cache(router, json_file, count=40, wait=0.5):
    """Poll NHRP cache until it matches the expected JSON."""
    expected = json.loads(open(json_file).read())
    test_func = partial(
        topotest.router_json_cmp, router, "show ip nhrp cache json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=count, wait=wait)

    output = router.vtysh_cmd("show ip nhrp cache")
    logger.info("%s NHRP cache:\n%s", router.name, output)

    return result


def _check_nhrp_cache_inline(router, expected, count=40, wait=0.5):
    """Poll NHRP cache until it matches an inline expected dict."""
    test_func = partial(
        topotest.router_json_cmp, router, "show ip nhrp cache json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=count, wait=wait)

    output = router.vtysh_cmd("show ip nhrp cache")
    logger.info("%s NHRP cache:\n%s", router.name, output)

    return result


def _check_converged(step):
    """Both caches as after the initial convergence, and the data path."""
    tgen = get_topogen()

    result = _check_nhrp_cache(
        tgen.gears["r1"], "{}/r1/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r1" NHRP cache mismatch {}'.format(step)

    result = _check_nhrp_cache(
        tgen.gears["r2"], "{}/r2/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r2" NHRP cache mismatch {}'.format(step)

    check_ping("r1", "10.255.255.2", True, 15, 1)


def _nhrpd_pid(rname):
    """PID of nhrpd on the router, 0 if there is no PID file."""
    out = get_topogen().net[rname].cmd("cat /var/run/frr/nhrpd.pid 2>/dev/null")
    out = out.strip()
    return int(out) if out.isdigit() else 0


def _nhrpd_log_offsets(rname):
    """Current sizes of the router's nhrpd log files, for _nhrpd_log_since()."""
    rundir = os.path.join(get_topogen().logdir, rname)
    offsets = {}
    for name in ("nhrpd.log", "nhrpd.out"):
        logfile = os.path.join(rundir, name)
        offsets[logfile] = os.path.getsize(logfile) if os.path.exists(logfile) else 0
    return offsets


def _nhrpd_log_since(offsets):
    """What nhrpd logged since _nhrpd_log_offsets() returned offsets."""
    log = ""
    for logfile, offset in offsets.items():
        if os.path.exists(logfile):
            with open(logfile, errors="replace") as f:
                f.seek(offset)
                log += f.read()
    return log


def _restart_nhrpd(rname, tag):
    """Stop nhrpd on the router with SIGTERM and start it again.

    kill_router_daemons() of lib sends SIGKILL, which skips the shutdown code
    of the daemon.  SIGTERM runs it.

    nhrpd.out and nhrpd.err are truncated when the daemon starts again, so
    everything is collected between the exit and the start.  nhrpd.err is
    kept as nhrpd-<tag>.err.

    Returns (log, problems): what nhrpd logged while it shut down, with
    "debug nhrp common" on, and a list of problems found (empty if none).
    nhrpd runs again when this returns, also if there were problems.
    """
    tgen = get_topogen()
    net = tgen.net[rname]
    rundir = os.path.join(tgen.logdir, rname)
    problems = []

    tgen.gears[rname].vtysh_cmd("debug nhrp common", daemon="nhrpd")

    offsets = _nhrpd_log_offsets(rname)

    pid = _nhrpd_pid(rname)
    assert pid, "{}: nhrpd is not running".format(rname)

    logger.info("%s: stopping nhrpd (pid %d) with SIGTERM", rname, pid)
    net.cmd("kill -TERM {}".format(pid))
    _, gone = topotest.run_and_expect(
        lambda: not net.pid_exists(pid), True, count=60, wait=0.5
    )
    if not gone:
        problems.append("nhrpd (pid {}) did not exit after SIGTERM".format(pid))
        net.cmd("kill -KILL {}".format(pid))

    log = _nhrpd_log_since(offsets)

    errfile = os.path.join(rundir, "nhrpd.err")
    err = ""
    if os.path.exists(errfile):
        with open(errfile, errors="replace") as f:
            err = f.read()
        shutil.copyfile(errfile, os.path.join(rundir, "nhrpd-{}.err".format(tag)))
    if "memstats:" in err or "memstats:" in log:
        problems.append("nhrpd left memory allocated at exit:\n{}".format(err))

    asan = glob.glob(os.path.join(tgen.logdir, "{}.asan.nhrpd.{}*".format(rname, pid)))
    if asan:
        problems.append("sanitizer report(s) of nhrpd: {}".format(" ".join(asan)))

    logger.info("%s: starting nhrpd again", rname)
    start_router_daemons(tgen, rname, ["nhrpd"])
    _, started = topotest.run_and_expect(
        lambda: _nhrpd_pid(rname) not in (0, pid), True, count=40, wait=0.5
    )
    if not started:
        problems.append("nhrpd did not start again")

    return log, problems


def setup_module(mod):
    logger.info("NHRP GRE Reconnect Topology:\n%s", TOPOLOGY)
    result = required_linux_kernel_version("4.18")
    if result is not True:
        pytest.skip("Kernel requirements are not met")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    _populate_iface()

    router_list = tgen.routers()
    for rname, router in router_list.items():
        router.load_config(
            TopoRouter.RD_ZEBRA,
            os.path.join(CWD, "{}/zebra.conf".format(rname)),
        )
        router.load_config(
            TopoRouter.RD_NHRP,
            os.path.join(CWD, "{}/nhrpd.conf".format(rname)),
        )

    logger.info("Launching NHRP")
    for name in router_list:
        tgen.gears[name].start()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_nhrp_initial():
    """Verify NHRP converges: spoke registers with hub, cache entries correct."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    result = _check_nhrp_cache(
        r1, "{}/r1/nhrp4_cache.json".format(CWD), count=40, wait=0.5
    )
    assert result is None, '"r1" NHRP cache mismatch on initial convergence'

    result = _check_nhrp_cache(
        r2, "{}/r2/nhrp4_cache.json".format(CWD), count=40, wait=0.5
    )
    assert result is None, '"r2" NHRP cache mismatch on initial convergence'

    check_ping("r1", "10.255.255.2", True, 15, 1)


def test_nhrp_source_disconnect():
    """Delete the source interface and verify NHRP detects the loss."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    _delete_source()

    # r2's dynamic entry for r1 should eventually expire (holdtime=10s)
    expected_down = {
        "attr": {"entriesCount": 1},
        "table": [
            {
                "interface": "r2-gre0",
                "type": "local",
                "protocol": "10.255.255.2",
            }
        ],
    }
    result = _check_nhrp_cache_inline(r2, expected_down, count=60, wait=1)
    assert result is None, '"r2" NHRP cache still has r1 after source disconnect'


def test_nhrp_source_reconnect():
    """Recreate the source interface and verify NHRP re-establishes."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _recreate_source(ip="10.1.1.100")

    result = _check_nhrp_cache(
        r1, "{}/r1/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r1" NHRP cache mismatch after source reconnect'

    result = _check_nhrp_cache(
        r2, "{}/r2/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r2" NHRP cache mismatch after source reconnect'

    check_ping("r1", "10.255.255.2", True, 15, 1)


def test_nhrp_source_survives_reconnect():
    """Recreate only the source interface, keeping the GRE tunnel alive.

    This forces nhrpd to trigger ZEBRA_GRE_SOURCE_SET on the existing GRE
    tunnel (rather than a freshly created one), so zebra re-binds it to the
    new source with dplane_gre_set().
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _delete_source()

    expected_down = {
        "attr": {"entriesCount": 1},
        "table": [
            {
                "interface": "r2-gre0",
                "type": "local",
                "protocol": "10.255.255.2",
            }
        ],
    }
    result = _check_nhrp_cache_inline(r2, expected_down, count=60, wait=1)
    assert result is None, '"r2" cache still has r1 before source-only reconnect'

    _recreate_source_only(ip="10.1.1.100")

    result = _check_nhrp_cache(
        r1, "{}/r1/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r1" NHRP cache mismatch after source-only reconnect'

    result = _check_nhrp_cache(
        r2, "{}/r2/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r2" NHRP cache mismatch after source-only reconnect'

    check_ping("r1", "10.255.255.2", True, 15, 1)


def test_nhrp_gre_params_preserved():
    """Verify GRE tunnel parameters (key, TTL, flags) after dplane_gre_set on existing tunnel.

    Runs after test_nhrp_source_survives_reconnect where the GRE tunnel was NOT
    recreated, so these params were set by zebra's GRE encoder.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    def _gre_params_ok():
        out = tgen.net["r1"].cmd("ip tunnel show r1-gre0")
        if "key 42" in out and "ttl 64" in out:
            return None
        return out

    # dplane_gre_set commits asynchronously; poll instead of one snapshot
    _, result = topotest.run_and_expect(_gre_params_ok, None, count=20, wait=0.5)

    output = tgen.net["r1"].cmd("ip tunnel show r1-gre0")
    logger.info("GRE tunnel params after source-only reconnect:\n%s", output)
    assert (
        result is None
    ), "GRE key/TTL not preserved after source-only reconnect: " + str(result)


def test_nhrp_gre_stays_up():
    """Verify the GRE interface has UP flag after dplane_gre_set on existing tunnel.

    Runs after test_nhrp_source_survives_reconnect: the GRE encoder must not
    clear IFF_UP (ifi_change) when it updates the tunnel.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    expected = {
        "r1-gre0": {
            "flags": "<UP,LOWER_UP,RUNNING>",
        }
    }
    test_func = partial(
        topotest.router_json_cmp,
        r1,
        "show interface r1-gre0 json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)

    assert result is None, "r1-gre0 interface flags incorrect (missing UP?)"


def test_nhrp_gre_bounce_reconnect():
    """Delete source, recreate source, then bounce GRE (down+up).

    Models the original bug scenario: ppp0 dies unexpectedly, ppp0 comes
    back, and the GRE tunnel is bounced (down then up) on reconnect.
    FRR would never reconnect NHRP after this sequence.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _delete_source()

    expected_down = {
        "attr": {"entriesCount": 1},
        "table": [
            {
                "interface": "r2-gre0",
                "type": "local",
                "protocol": "10.255.255.2",
            }
        ],
    }
    result = _check_nhrp_cache_inline(r2, expected_down, count=60, wait=1)
    assert result is None, '"r2" cache still has r1 before GRE bounce reconnect'

    _recreate_source_only(ip="10.1.1.100")

    logger.info("Bouncing r1-gre0 (down + up)")
    shutdown_bringup_interface_in_kernel(tgen, "r1", "r1-gre0", False)
    shutdown_bringup_interface_in_kernel(tgen, "r1", "r1-gre0", True)

    # Verify NHRP reconnects — this is where FRR originally failed
    result = _check_nhrp_cache(
        r1, "{}/r1/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r1" NHRP cache mismatch after GRE bounce reconnect'

    result = _check_nhrp_cache(
        r2, "{}/r2/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r2" NHRP cache mismatch after GRE bounce reconnect'

    check_ping("r1", "10.255.255.2", True, 15, 1)


def test_nhrp_reconnect_new_ip():
    """Reconnect with a different source IP and verify NHRP updates NBMA address."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _delete_source()

    expected_down = {
        "attr": {"entriesCount": 1},
        "table": [
            {
                "interface": "r2-gre0",
                "type": "local",
                "protocol": "10.255.255.2",
            }
        ],
    }
    result = _check_nhrp_cache_inline(r2, expected_down, count=60, wait=1)
    assert result is None, '"r2" cache still has r1 before new-IP reconnect'

    _recreate_source(ip="10.1.1.200")

    expected_r1 = {
        "table": [
            {
                "interface": "r1-gre0",
                "type": "local",
                "nbma": "10.1.1.200",
            }
        ],
    }
    result = _check_nhrp_cache_inline(r1, expected_r1, count=60, wait=1)
    assert result is None, '"r1" local NBMA not updated to 10.1.1.200'

    expected_r2 = {
        "table": [
            {
                "interface": "r2-gre0",
                "type": "dynamic",
                "protocol": "10.255.255.1",
                "nbma": "10.1.1.200",
            }
        ],
    }
    result = _check_nhrp_cache_inline(r2, expected_r2, count=60, wait=1)
    assert result is None, '"r2" dynamic NBMA not updated to 10.1.1.200'

    check_ping("r1", "10.255.255.2", True, 15, 1)


def test_nhrp_rapid_flap():
    """Rapidly flap the source interface and verify NHRP converges."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    for i in range(3):
        logger.info("Rapid flap iteration %d", i + 1)
        _delete_source()
        time.sleep(1)
        _recreate_source(ip="10.1.1.100")
        time.sleep(1)

    expected_r1 = {
        "attr": {"entriesCount": 2},
        "table": [
            {
                "interface": "r1-gre0",
                "type": "nhs",
                "protocol": "10.255.255.2",
                "nbma": "10.1.1.2",
            },
            {
                "interface": "r1-gre0",
                "type": "local",
                "protocol": "10.255.255.1",
                "nbma": "10.1.1.100",
            },
        ],
    }
    result = _check_nhrp_cache_inline(r1, expected_r1, count=60, wait=1)
    assert result is None, '"r1" NHRP cache mismatch after rapid flap'

    expected_r2 = {
        "attr": {"entriesCount": 2},
        "table": [
            {
                "interface": "r2-gre0",
                "type": "local",
                "protocol": "10.255.255.2",
                "nbma": "10.1.1.2",
            },
            {
                "interface": "r2-gre0",
                "type": "dynamic",
                "protocol": "10.255.255.1",
                "nbma": "10.1.1.100",
            },
        ],
    }
    result = _check_nhrp_cache_inline(r2, expected_r2, count=60, wait=1)
    assert result is None, '"r2" NHRP cache mismatch after rapid flap'

    check_ping("r1", "10.255.255.2", True, 15, 1)


def test_nhrp_vrf_source_reconnect():
    """Bring the source interface back in another VRF than the tunnel.

    r1-gre0 stays in the default VRF, r1-ppp0 becomes a member of VRF
    r1-wan.  Source and GRE tunnel are both recreated, so the kernel tunnel
    is bound to the new source from the start; NHRP has to register again
    over an underlay that lives in the other VRF.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _delete_source()

    result = _check_nhrp_cache_inline(r2, R2_CACHE_WITHOUT_R1, count=60, wait=1)
    assert result is None, '"r2" cache still has r1 before the move to the VRF'

    logger.info("Creating VRF %s on r1", SRC_VRF)
    tgen.net["r1"].add_l3vrf(SRC_VRF, 10)

    _recreate_source(ip="10.1.1.100", vrf=SRC_VRF)

    expected = {
        "r1-ppp0": {"vrfName": SRC_VRF},
        "r1-gre0": {"vrfName": "default"},
    }
    test_func = partial(
        topotest.router_json_cmp, r1, "show interface vrf all json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, "r1-ppp0 is not in VRF {} / r1-gre0 not in default".format(
        SRC_VRF
    )

    result = _check_nhrp_cache(
        r1, "{}/r1/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r1" NHRP cache mismatch with the source in a VRF'

    result = _check_nhrp_cache(
        r2, "{}/r2/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r2" NHRP cache mismatch with the source in a VRF'

    check_ping("r1", "10.255.255.2", True, 15, 1)


def test_nhrp_vrf_source_survives_reconnect():
    """Recreate only the source inside the VRF, keeping the GRE tunnel alive.

    The kernel tunnel stays bound to the ifindex of the deleted source, so
    NHRP recovers only if nhrpd finds the new r1-ppp0 in VRF r1-wan and has
    zebra re-bind the tunnel (ZEBRA_GRE_SOURCE_SET with the VRF of the link).

    The new macvlan joins the VRF under another name and is renamed
    afterwards, so r1-ppp0 never exists in the default VRF.  A source lookup
    limited to the VRF of the tunnel cannot find it.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _delete_source()

    result = _check_nhrp_cache_inline(r2, R2_CACHE_WITHOUT_R1, count=60, wait=1)
    assert result is None, '"r2" cache still has r1 before source-only reconnect'

    # GRE tunnel is NOT recreated
    _recreate_source_only(ip="10.1.1.100", vrf=SRC_VRF, first_name="r1-ppp0-new")

    def _gre_rebound():
        out = tgen.net["r1"].cmd("ip tunnel show r1-gre0")
        if "dev r1-ppp0" in out and "key 42" in out and "ttl 64" in out:
            return None
        return out

    _, result = topotest.run_and_expect(_gre_rebound, None, count=30, wait=1)
    assert result is None, "r1-gre0 not re-bound to r1-ppp0 in VRF {}: {}".format(
        SRC_VRF, result
    )

    result = _check_nhrp_cache(
        r1, "{}/r1/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r1" NHRP cache mismatch after reconnect in the VRF'

    result = _check_nhrp_cache(
        r2, "{}/r2/nhrp4_cache.json".format(CWD), count=60, wait=1
    )
    assert result is None, '"r2" NHRP cache mismatch after reconnect in the VRF'

    check_ping("r1", "10.255.255.2", True, 15, 1)


def test_nhrp_vrf_tunnel_source_deleted():
    """Delete the source of a tunnel that was moved out of the default VRF.

    nhrpd handles GRE tunnels in the default VRF only, but it has the
    interfaces of all VRFs, and r1-gre0 stays bound to r1-ppp0 when the
    tunnel is moved into a VRF.  When r1-ppp0 is deleted after that, nhrpd
    frees the source and has to detach the tunnel from it, in whatever VRF
    the tunnel is.  A tunnel that is not detached keeps a pointer to the
    freed source.  nhrpd reads it when the tunnel itself is freed, here when
    nhrpd is stopped.

    Only a build with a sanitizer detects that read.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    net = tgen.net["r1"]

    # r1-gre0 was bound to r1-ppp0 by test_nhrp_vrf_source_survives_reconnect:
    # nhrpd asks zebra to re-bind the kernel tunnel only for a bound source.
    out = net.cmd("ip tunnel show r1-gre0")
    assert "dev r1-ppp0" in out, "r1-gre0 is not bound to r1-ppp0: {}".format(out)

    # "if-add", "Deleted interface" and the notifier lines of nhrpd
    r1.vtysh_cmd("debug nhrp interface", daemon="nhrpd")
    offsets = _nhrpd_log_offsets("r1")

    logger.info("Moving r1-gre0 into VRF %s", TUN_VRF)
    net.add_l3vrf(TUN_VRF, 20)
    net.attach_iface_to_l3vrf("r1-gre0", TUN_VRF)

    expected = {
        "r1-ppp0": {"vrfName": SRC_VRF},
        "r1-gre0": {"vrfName": TUN_VRF},
    }
    test_func = partial(
        topotest.router_json_cmp, r1, "show interface vrf all json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=15, wait=1)
    assert result is None, "r1-gre0 is not in VRF {}".format(TUN_VRF)

    # zebra announces a VRF change as a delete and an add in the new VRF
    _, result = topotest.run_and_expect(
        lambda: "if-add: r1-gre0," in _nhrpd_log_since(offsets),
        True,
        count=20,
        wait=0.5,
    )
    assert result, "nhrpd did not see r1-gre0 in VRF {}".format(TUN_VRF)

    _delete_source()

    _, result = topotest.run_and_expect(
        lambda: "Deleted interface (r1-ppp0)" in _nhrpd_log_since(offsets),
        True,
        count=20,
        wait=0.5,
    )
    assert result, "nhrpd did not free r1-ppp0"

    # For the reader of the log: "r1-gre0: NBMA change" shows the binding
    seen = [
        line
        for line in _nhrpd_log_since(offsets).splitlines()
        if "r1-gre0" in line or "r1-ppp0" in line
    ]
    logger.info("nhrpd on r1 while r1-gre0 was in %s:\n%s", TUN_VRF, "\n".join(seen))

    # Frees r1-gre0, which reads the pointer to its source
    _, problems = _restart_nhrpd("r1", "vrf-tunnel-source-deleted")

    # Back to the state before: source in its VRF, new tunnel in the default
    # VRF.  Done before the check, so the topology stays usable if it fails.
    _recreate_source(ip="10.1.1.100", vrf=SRC_VRF)

    assert not problems, "\n".join(problems)

    _check_converged("after r1-gre0 was recreated in the default VRF")


def test_memory_leak():
    """Run the memory leak test and report results."""
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
