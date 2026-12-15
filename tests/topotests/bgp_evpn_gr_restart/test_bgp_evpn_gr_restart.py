#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by
# Cisco Systems, Inc. <abramamu@cisco.com>
#

"""
test_bgp_evpn_gr_restart.py: restarting every FRR daemon of an EVPN leaf that
runs BGP graceful restart must not disturb forwarding.

The leaf runs mgmtd, zebra, staticd and bgpd together (as in a router
container) and all of them are restarted at once. The forwarding state (the
kernel here, an ASIC on a real router) outlives the restart, so zebra runs with
"-r" and is started with "-K": it must not sweep the dataplane while bgpd is
away.

Two restart patterns are checked, both must be hitless:

  single
      One restart. zebra is killed hard first (SIGKILL), then bgpd, staticd and
      mgmtd get SIGTERM. Then everything is started again.

  back_to_back
      Two restarts inside one graceful restart window, with the second one
      hitting the daemons right after they came back up. A router container
      that is restarted behind the init system's back does this: the container
      restarts, then the init system notices the unit died, stops the new
      instance and starts it once more. The sequence is
        1. stop: bgpd, zebra, staticd and mgmtd all get SIGTERM, in that order;
        2. start;
        3. stop again right away, this time with zebra killed first (SIGKILL);
        4. wait a few seconds with every daemon down;
        5. start.
      The first stop is a clean shutdown of zebra while the helper still holds
      the leaf's routes, which is the part "single" never exercises.

Topology:

    h0 --- leaf0 ===(two links)=== leaf1 --- h1

    leaf0  AS 65101  VTEP 10.0.0.1     leaf1  AS 65102  VTEP 10.0.0.2

The underlay is eBGP over the two links, EVPN runs over the loopbacks, both
sides run "bgp graceful-restart" and "preserve-fw-state". VNI 100 is a plain
L2VNI bridged to a host on each leaf. h0 pings h1 throughout.

leaf0 is the leaf that restarts. While it does:
  - leaf1 (helper) must keep leaf0's EVPN MAC route and underlay path (stale is
    fine, absent is not) and must not delete any FDB or route entry in the
    kernel that points at leaf0;
  - leaf0 must not delete the FDB entries that point at leaf1 either;
  - the h0 to h1 flow must not lose a packet;
  - afterwards everything converges and no stale path is left.

leaf1 must be a long-running helper. A bgpd advertises the R-bit in its OPEN
for the first "restart-time" seconds after it started, and a restarting
speaker does not wait for the EOR of such a peer. Without waiting that window
out first, leaf0 would end its path selection deferral before leaf1 sent its
EVPN routes and zebra would sweep the remote MACs as stale.

Environment variables:
    GR_RESTART_STOP_WAIT        seconds a daemon gets to exit on SIGTERM before
                                it is SIGKILLed (5)
    GR_RESTART_B2B_DELAY        seconds between the first start and the second
                                stop for "back_to_back" (1)
    GR_RESTART_B2B_GAP          seconds between the second stop and the last
                                start for "back_to_back" (10)
    GR_RESTART_MAX_LOSS         packets the flow may lose (0)
"""

import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.checkping import check_ping, generate_neighbor
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

VNI = 100
LEAF_VTEP = {"leaf0": "10.0.0.1", "leaf1": "10.0.0.2"}
HOST_MAC = {"h0": "02:00:00:00:00:01", "h1": "02:00:00:00:00:02"}
HOST_IP = {"h0": "10.100.0.1", "h1": "10.100.0.2"}
UNDERLAY_PEERS = {
    "leaf0": ["192.168.1.2", "192.168.2.2"],
    "leaf1": ["192.168.1.1", "192.168.2.1"],
}
OVERLAY_PEER = {"leaf0": "10.0.0.2", "leaf1": "10.0.0.1"}

STOP_WAIT = int(os.environ.get("GR_RESTART_STOP_WAIT", "5"))
B2B_DELAY = float(os.environ.get("GR_RESTART_B2B_DELAY", "1"))
B2B_GAP = float(os.environ.get("GR_RESTART_B2B_GAP", "10"))
MAX_LOSS = int(os.environ.get("GR_RESTART_MAX_LOSS", "0"))

# The order in which the daemons are stopped.
STOP_ORDER = ("bgpd", "zebra", "staticd", "mgmtd")
START_DAEMONS = ["mgmtd", "zebra", "staticd", "bgpd"]

RECOVERY_TIMEOUT = 120
SAMPLE_PAUSE = 0.2
ZEBRA_GR_SWEEP = 60
# bgpd advertises the R-bit until its startup timer (restart-time, 120s by
# default) expires.
STARTUP_SETTLE = 120
# -r: zebra must not flush the kernel on exit. The kernel stands in for the ASIC
# here, which keeps forwarding while the daemons restart.
ZEBRA_OPTIONS = "-r"


def build_topo(tgen):
    for name in ("leaf0", "leaf1", "h0", "h1"):
        tgen.add_router(name)
    tgen.add_link(tgen.gears["leaf0"], tgen.gears["leaf1"], "eth-l1-0", "eth-l0-0")
    tgen.add_link(tgen.gears["leaf0"], tgen.gears["leaf1"], "eth-l1-1", "eth-l0-1")
    tgen.add_link(tgen.gears["leaf0"], tgen.gears["h0"], "eth-h", "eth0")
    tgen.add_link(tgen.gears["leaf1"], tgen.gears["h1"], "eth-h", "eth0")


def _run(router, *commands):
    for command in commands:
        router.cmd_raises(command)


def _prepare_kernel(tgen):
    for name in ("leaf0", "leaf1"):
        router = tgen.gears[name]
        _run(
            router,
            "sysctl -w net.ipv4.ip_forward=1",
            "ip link add br{0} type bridge stp_state 0".format(VNI),
            "ip link set dev br{0} up".format(VNI),
            "ip link add vni{0} type vxlan id {0} dstport 4789 local {1} "
            "nolearning".format(VNI, LEAF_VTEP[name]),
            "ip link set dev vni{0} master br{0}".format(VNI),
            "ip link set dev vni{0} up".format(VNI),
            "ip link set dev eth-h master br{0}".format(VNI),
            "ip link set dev eth-h up",
        )


def _prepare_hosts(tgen):
    # start_router strips every address, so the hosts are set up afterwards.
    for name in ("h0", "h1"):
        router = tgen.gears[name]
        _run(
            router,
            "ip link set dev eth0 address {}".format(HOST_MAC[name]),
            "ip link set dev eth0 up",
            "ip addr add {}/24 dev eth0".format(HOST_IP[name]),
        )
    # Install the host MACs as externally learned entries, as an FDB sync
    # daemon would. The kernel does not age those out.
    for leaf, host in (("leaf0", "h0"), ("leaf1", "h1")):
        tgen.gears[leaf].cmd_raises(
            "bridge fdb replace {} dev eth-h master dynamic extern_learn".format(
                HOST_MAC[host]
            )
        )


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    _prepare_kernel(tgen)
    for name in ("leaf0", "leaf1"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            [
                (TopoRouter.RD_ZEBRA, ZEBRA_OPTIONS),
                (TopoRouter.RD_BGP, None),
            ],
        )
    tgen.start_router()
    _prepare_hosts(tgen)

    # Let leaf1's startup timer expire so that it acts as a long-running
    # helper and no longer advertises the R-bit.
    time.sleep(STARTUP_SETTLE)


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


# ---------------------------------------------------------------------------
# Restart triggers
# ---------------------------------------------------------------------------


def stop_daemons(router, zebra_first):
    """
    Stop every FRR daemon of the router.

    zebra_first: kill zebra hard (SIGKILL) before anything else is stopped, so
    it gets no chance to clean up. Otherwise zebra gets SIGTERM in turn.
    Returns {daemon: seconds it took to exit on SIGTERM, or None if it had to
    be SIGKILLed}.
    """
    net = router.net
    running = [d for d in STOP_ORDER if net.getDaemonPid(d) is not None]
    result = {}

    if zebra_first and "zebra" in running:
        router.killDaemons(["zebra"])
        running.remove("zebra")
        result["zebra"] = 0.0

    for name in running:
        began = time.monotonic()
        left = net.stopRouterDaemons([name], timeout=STOP_WAIT)
        if left:
            logger.warning(
                "%s: %s ignored SIGTERM for %ds", router.name, name, STOP_WAIT
            )
            router.killDaemons(left)
            result[name] = None
        else:
            result[name] = time.monotonic() - began

    logger.info("%s: stopping the daemons took %s", router.name, result)
    return result


def start_daemons(router):
    """Start the daemons in order and load the configuration."""
    # The forwarding state outlives the restart (the kernel here, an ASIC on a
    # real router), so zebra must not sweep it at startup: start it with -K.
    router.net.daemons_options["zebra"] = "{} -K{}".format(
        ZEBRA_OPTIONS, ZEBRA_GR_SWEEP
    )
    # startDaemons() consumes the list it is given, so pass a copy.
    router.startDaemons(list(START_DAEMONS))
    router.run("vtysh -f /etc/frr/frr.conf")


def restart_single(router):
    """One restart, zebra killed first."""
    stops = [stop_daemons(router, zebra_first=True)]
    start_daemons(router)
    return stops


def restart_back_to_back(router):
    """
    Two restarts in one graceful restart window.

    The first stop is a clean shutdown (zebra gets SIGTERM), the daemons are
    started again, and a moment later they are stopped for the second time, with
    zebra killed first, and started once more after a pause.
    """
    stops = [stop_daemons(router, zebra_first=False)]
    start_daemons(router)
    time.sleep(B2B_DELAY)
    stops.append(stop_daemons(router, zebra_first=True))
    time.sleep(B2B_GAP)
    start_daemons(router)
    return stops


TRIGGERS = {"single": restart_single, "back_to_back": restart_back_to_back}


# ---------------------------------------------------------------------------
# Observers
# ---------------------------------------------------------------------------


def _stamp():
    now = time.time()
    return time.strftime("%H:%M:%S", time.localtime(now)) + ".{:03d}".format(
        int((now % 1) * 1000)
    )


class KernelMonitor:
    """Record the kernel deletes seen by "bridge monitor fdb" and "ip monitor route"."""

    def __init__(self, router, patterns):
        self.router = router
        self.patterns = [re.compile(p) for p in patterns]
        self.lock = threading.Lock()
        self.lines = []
        self.hits = []
        self.procs = []

    def start(self):
        for command in (["bridge", "monitor", "fdb"], ["ip", "monitor", "route"]):
            proc = self.router.popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            self.procs.append(proc)
            threading.Thread(target=self._read, args=(proc,), daemon=True).start()
        time.sleep(0.5)

    def _read(self, proc):
        for line in iter(proc.stdout.readline, ""):
            line = line.rstrip("\n")
            stamped = "{} {}".format(_stamp(), line)
            with self.lock:
                self.lines.append(stamped)
                if line.startswith("Deleted") and any(
                    p.search(line) for p in self.patterns
                ):
                    self.hits.append(stamped)

    def stop(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.terminate()

    def deletes(self):
        with self.lock:
            return list(self.hits)

    def dump(self):
        with self.lock:
            return list(self.lines)


class BgpSampler:
    """
    Poll a router's view of the restarting neighbor.

    Every sample records whether leaf0's host MAC route and leaf0's loopback
    underlay path are present and whether they are marked stale.
    """

    def __init__(self, router, mac, vtep):
        self.router = router
        self.mac = mac
        self.vtep = vtep
        self.samples = []
        self.running = False
        self.thread = None

    def _vtysh(self, command):
        proc = self.router.popen(
            ["vtysh", "-c", command],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        out, _ = proc.communicate()
        try:
            return json.loads(out)
        except ValueError:
            return None

    @staticmethod
    def _paths(node):
        """Yield every path dict under a bgp json node."""
        if isinstance(node, dict):
            if "valid" in node and ("peer" in node or "pathFrom" in node):
                yield node
            for value in node.values():
                for path in BgpSampler._paths(value):
                    yield path
        elif isinstance(node, list):
            for value in node:
                for path in BgpSampler._paths(value):
                    yield path

    def sample(self):
        evpn = self._vtysh("show bgp l2vpn evpn route type macip json")
        underlay = self._vtysh("show bgp ipv4 unicast {}/32 json".format(self.vtep))
        mac_paths = []
        if evpn:
            for rd, rd_node in evpn.items():
                if not isinstance(rd_node, dict):
                    continue
                for prefix, node in rd_node.items():
                    if self.mac in prefix.lower():
                        mac_paths.extend(self._paths(node))
        underlay_paths = list(self._paths(underlay)) if underlay else []
        return {
            "at": _stamp(),
            "valid": evpn is not None and underlay is not None,
            "mac": len(mac_paths),
            "mac_stale": sum(1 for p in mac_paths if p.get("stale")),
            "underlay": len(underlay_paths),
            "underlay_stale": sum(1 for p in underlay_paths if p.get("stale")),
        }

    def _loop(self):
        while self.running:
            self.samples.append(self.sample())
            time.sleep(SAMPLE_PAUSE)

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        self.thread.join(timeout=30)


class Flow:
    """A ping from one host to the other.

    Nothing reads the output until stop(), so keep only the summary: a ping
    that fills the pipe blocks and stops sending, and would miss an outage.
    """

    def __init__(self, src, dst_ip):
        self.proc = src.popen(
            ["ping", "-q", "-n", "-i", "0.05", "-W", "1", dst_ip],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

    def stop(self):
        self.proc.send_signal(signal.SIGINT)
        out, _ = self.proc.communicate(timeout=30)
        match = re.search(
            r"(\d+) packets transmitted, (\d+) (?:packets )?received", out
        )
        assert match, "no ping summary:\n{}".format(out)
        sent, received = int(match.group(1)), int(match.group(2))
        return sent, received, out


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def _bgp_json(router, command):
    out = router.vtysh_cmd(command)
    try:
        return json.loads(out)
    except ValueError:
        return {}


def sessions_up(router, name):
    """None when every session of the leaf is Established, else why not."""
    want = set(UNDERLAY_PEERS[name]) | {OVERLAY_PEER[name]}
    summary = _bgp_json(router, "show bgp vrf default summary json")
    state = {}
    for afi in summary.values():
        for peer, info in afi.get("peers", {}).items():
            state[peer] = info.get("state")
    missing = {p: state.get(p) for p in want if state.get(p) != "Established"}
    return missing or None


def evpn_converged(router, remote_host):
    out = router.vtysh_cmd("show bgp l2vpn evpn route type macip")
    if HOST_MAC[remote_host] not in out.lower():
        return "no EVPN route for {}".format(remote_host)
    return None


def stale_paths(router):
    """Count stale paths in the default VRF, per address family."""
    count = {}
    for command in (
        "show bgp ipv4 unicast json",
        "show bgp l2vpn evpn route json",
    ):
        count[command] = sum(
            1 for p in BgpSampler._paths(_bgp_json(router, command)) if p.get("stale")
        )
    return {k: v for k, v in count.items() if v}


def remote_fdb(router, mac, vtep):
    out = router.cmd("bridge fdb show dev vni{} | grep -i {}".format(VNI, mac))
    return vtep in out


def flood_fdb(router, vtep):
    out = router.cmd("bridge fdb show dev vni{} | grep 00:00:00:00:00:00".format(VNI))
    return vtep in out


def converged(tgen):
    leaf0, leaf1 = tgen.gears["leaf0"], tgen.gears["leaf1"]
    for name, router, remote in (("leaf0", leaf0, "h1"), ("leaf1", leaf1, "h0")):
        reason = sessions_up(router, name)
        if reason:
            return "{}: sessions not up: {}".format(name, reason)
        reason = evpn_converged(router, remote)
        if reason:
            return "{}: {}".format(name, reason)
        stale = stale_paths(router)
        if stale:
            return "{}: stale paths left: {}".format(name, stale)
    if not remote_fdb(leaf0, HOST_MAC["h1"], LEAF_VTEP["leaf1"]):
        return "leaf0 has no remote MAC entry for h1"
    if not remote_fdb(leaf1, HOST_MAC["h0"], LEAF_VTEP["leaf0"]):
        return "leaf1 has no remote MAC entry for h0"
    if not flood_fdb(leaf0, LEAF_VTEP["leaf1"]) or not flood_fdb(
        leaf1, LEAF_VTEP["leaf0"]
    ):
        return "flood list entry is missing"
    return None


def wait_converged(tgen, timeout=RECOVERY_TIMEOUT):
    deadline = time.monotonic() + timeout
    reason = "never checked"
    while time.monotonic() < deadline:
        reason = converged(tgen)
        if reason is None:
            return None
        time.sleep(1)
    return reason


def dump_state(tgen):
    for name in ("leaf0", "leaf1"):
        router = tgen.gears[name]
        logger.info("%s: bgp summary\n%s", name, router.vtysh_cmd("show bgp summary"))
        logger.info(
            "%s: evpn routes\n%s", name, router.vtysh_cmd("show bgp l2vpn evpn route")
        )
        logger.info(
            "%s: fdb\n%s", name, router.cmd("bridge fdb show dev vni{}".format(VNI))
        )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_baseline():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    # Learn the host MACs and resolve ARP.
    for name, peer in (("h0", "h1"), ("h1", "h0")):
        generate_neighbor(name, HOST_IP[peer], count=3)

    reason = wait_converged(tgen, 90)
    if reason:
        dump_state(tgen)
    assert reason is None, "no initial convergence: {}".format(reason)

    try:
        check_ping("h0", HOST_IP["h1"], True, 10, 1)
    except AssertionError:
        for name in ("h0", "h1"):
            logger.info("%s: %s", name, tgen.gears[name].cmd("ip -br addr; ip route"))
        raise


@pytest.mark.parametrize("trigger", ["single", "back_to_back"])
def test_gr_restart_is_hitless(trigger):
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaf0, leaf1 = tgen.gears["leaf0"], tgen.gears["leaf1"]
    h0 = tgen.gears["h0"]

    reason = wait_converged(tgen, 60)
    assert reason is None, "not converged before the trigger: {}".format(reason)

    flow = Flow(h0, HOST_IP["h1"])
    leaf0_kernel = KernelMonitor(
        leaf0, [r"\bdst " + re.escape(LEAF_VTEP["leaf1"]) + r"\b"]
    )
    leaf1_kernel = KernelMonitor(
        leaf1,
        [
            r"\bdst " + re.escape(LEAF_VTEP["leaf0"]) + r"\b",
            r"^Deleted " + re.escape(LEAF_VTEP["leaf0"]) + r"\b",
        ],
    )
    sampler = BgpSampler(leaf1, HOST_MAC["h0"], LEAF_VTEP["leaf0"])
    leaf0_kernel.start()
    leaf1_kernel.start()
    sampler.start()
    try:
        _trigger_and_collect(tgen, trigger, flow, sampler, leaf0_kernel, leaf1_kernel)
    finally:
        sampler.running = False
        leaf0_kernel.stop()
        leaf1_kernel.stop()
        if flow.proc.poll() is None:
            flow.proc.kill()


def _trigger_and_collect(tgen, trigger, flow, sampler, leaf0_kernel, leaf1_kernel):
    leaf0, leaf1 = tgen.gears["leaf0"], tgen.gears["leaf1"]
    time.sleep(2)

    dropped_before = _bgp_json(
        leaf1, "show bgp neighbor {} json".format(LEAF_VTEP["leaf0"])
    )
    dropped_before = dropped_before.get(LEAF_VTEP["leaf0"], {}).get(
        "connectionsDropped"
    )

    logger.info("trigger: %s restart bgp", trigger)
    stops = TRIGGERS[trigger](leaf0)
    logger.info("daemon stop results: %s", stops)

    reason = wait_converged(tgen)
    time.sleep(5)

    sampler.stop()
    leaf0_kernel.stop()
    leaf1_kernel.stop()
    sent, received, ping_out = flow.stop()

    dropped_after = _bgp_json(
        leaf1, "show bgp neighbor {} json".format(LEAF_VTEP["leaf0"])
    )
    dropped_after = dropped_after.get(LEAF_VTEP["leaf0"], {}).get("connectionsDropped")

    samples = [s for s in sampler.samples if s["valid"]]
    logger.info(
        "%s: %d samples, ping sent=%d received=%d",
        trigger,
        len(samples),
        sent,
        received,
    )
    logger.info("leaf1 saw connectionsDropped %s -> %s", dropped_before, dropped_after)
    stale_seen = any(s["mac_stale"] or s["underlay_stale"] for s in samples)
    logger.info("leaf1 saw stale paths: %s", stale_seen)

    failures = []
    if reason:
        dump_state(tgen)
        failures.append("did not converge after restart: {}".format(reason))

    # GR must have been used: the session dropped and the paths went stale.
    if (
        dropped_before is not None
        and dropped_after is not None
        and dropped_after <= dropped_before
    ):
        failures.append("leaf1 never saw the session to leaf0 drop")
    if not stale_seen:
        failures.append("leaf1 never marked leaf0's paths stale: GR was not used")

    # The helper must never have lost leaf0's routes.
    gone = [s for s in samples if not s["mac"] or not s["underlay"]]
    if gone:
        failures.append(
            "[helper] leaf1 lost leaf0's routes in {} of {} samples, first at {}: {}".format(
                len(gone), len(samples), gone[0]["at"], gone[0]
            )
        )

    # No kernel state may be removed on either side.
    for name, monitor in (("leaf0", leaf0_kernel), ("leaf1", leaf1_kernel)):
        deletes = monitor.deletes()
        if deletes:
            failures.append(
                "[{}] {} deleted {} kernel entries towards its peer, first: {}".format(
                    "helper" if name == "leaf1" else "restarter",
                    name,
                    len(deletes),
                    deletes[0],
                )
            )
            logger.info("%s kernel deletes:\n%s", name, "\n".join(deletes))

    # A daemon that has not exited on SIGTERM after STOP_WAIT gets SIGKILLed,
    # which is not a clean shutdown.
    for index, stop in enumerate(stops or []):
        if not stop:
            continue
        killed = [d for d, took in stop.items() if took is None]
        if killed:
            failures.append(
                "stop #{}: {} had to be SIGKILLed after {}s".format(
                    index + 1, killed, STOP_WAIT
                )
            )

    lost = sent - received
    if lost > MAX_LOSS:
        failures.append("[traffic] h0 to h1 lost {} of {} packets".format(lost, sent))
        for name, monitor in (("leaf0", leaf0_kernel), ("leaf1", leaf1_kernel)):
            logger.info("%s kernel events:\n%s", name, "\n".join(monitor.dump()))
        logger.info(
            "leaf1 evpn macip:\n%s",
            leaf1.vtysh_cmd("show bgp l2vpn evpn route type macip json"),
        )

    assert not failures, "\n".join(failures)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
