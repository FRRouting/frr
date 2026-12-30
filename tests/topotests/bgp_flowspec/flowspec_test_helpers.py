# SPDX-License-Identifier: ISC
"""Capabilities needed by the Linux FlowSpec tests, not by all Topotests."""

import json
import uuid

import pytest

from lib import topotest


def has_netfilter(router):
    if not topotest.is_linux():
        return False
    iptables = router.net.get_exec_path("iptables")
    if not iptables:
        return False
    status, output, error = router.net.cmd_status(
        [iptables, "-w", "5", "-t", "mangle", "-S"]
    )
    if not status:
        return True
    # Only an explicit lack of kernel support is grounds for skipping.
    # Permission, lock, syntax and other unexpected errors must fail.
    if "table does not exist" in error.lower() or (
        "can't initialize iptables table" in error.lower()
        and "not supported" in error.lower()
    ):
        return False
    pytest.fail(f"Cannot inspect Netfilter: {status}: {output} {error}")


def require_netfilter(router, *, vrf=False, matches=()):
    if not has_netfilter(router):
        pytest.skip("Linux Netfilter mangle table is required")
    if vrf:
        require_vrf(router)
    if matches:
        require_matches(router, matches)


def require_vrf(router):
    """Check VRF creation in the test namespace, not just the OS name."""
    if not topotest.platform_has_vrf():
        pytest.skip("Platform VRF support is required")
    ip = router.net.get_exec_path("ip")
    if not ip:
        pytest.skip("iproute2 is required")
    # Probe only link creation: do not bring the device up or attach interfaces.
    # Use an independent name and table, not the actual test VRF.
    name = "fscv" + uuid.uuid4().hex[:10]
    command = [ip, "link", "add", name, "type", "vrf", "table", "12011"]
    status, output, error = router.net.cmd_status(command)
    if status:
        reason = error.lower()
        if "operation not supported" in reason or "unknown device type" in reason:
            pytest.skip(f"Kernel/iproute2 VRF support unavailable: {error}")
        pytest.fail(f"{command}: {status}: {output} {error}")
    router.net.del_iface(name)


def require_matches(router, matches):
    """Probe matches independently of FRR in an unhooked temporary chain."""
    iptables = router.net.get_exec_path("iptables")
    prefix = [iptables, "-w", "5", "-t", "mangle"]
    chain = "FSC-TEST-CAP"
    arguments = {
        "bpf": ["-m", "bpf", "--bytecode", "1,6 0 0 4294967295"],
        "u32": ["-m", "u32", "--u32", "0=0"],
        "multiport": ["-p", "udp", "-m", "multiport", "--dports", "9000,9001"],
        "hashlimit": [
            "-m",
            "hashlimit",
            "--hashlimit-above",
            "10/second",
            "--hashlimit-mode",
            "srcip",
            "--hashlimit-name",
            "fsc-test-probe",
        ],
    }
    status, output, error = router.net.cmd_status(prefix + ["-N", chain])
    assert not status, (output, error)
    try:
        for match in matches:
            command = prefix + ["-A", chain] + arguments[match] + ["-j", "RETURN"]
            status, output, error = router.net.cmd_status(command)
            if not status:
                continue
            reason = error.lower()
            if "not supported" in reason or (
                "couldn't load match" in reason
                and "no such file or directory" in reason
            ):
                pytest.skip(f"Kernel/iptables match {match} unavailable: {error}")
            pytest.fail(f"{command}: {status}: {output} {error}")
    finally:
        for operation in ("-F", "-X"):
            status, output, error = router.net.cmd_status(prefix + [operation, chain])
            assert not status, (output, error)


def require_policy_json(router, *, routes=False):
    ip = router.net.get_exec_path("ip")
    if not ip:
        pytest.skip("iproute2 is required")
    commands = [[ip, "-j", "-4", "rule", "show"]]
    if routes:
        commands.append([ip, "-j", "-4", "route", "show", "table", "all"])
    for command in commands:
        status, output, error = router.net.cmd_status(command)
        if status:
            if ("unknown" in error.lower() or "invalid option" in error.lower()) and (
                "-j" in error or "json" in error.lower()
            ):
                pytest.skip("iproute2 JSON policy output is unavailable")
            pytest.fail(f"{command}: {status}: {output} {error}")
        assert isinstance(json.loads(output), list), output
