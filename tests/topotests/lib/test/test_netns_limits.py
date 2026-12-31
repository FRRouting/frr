# SPDX-License-Identifier: ISC
"""Tests for named-namespace router sysctl initialization."""

import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402


@pytest.fixture
def sysctl_helpers(monkeypatch):
    assure, atleast = Mock(), Mock()
    monkeypatch.setattr(topotest, "sysctl_assure", assure)
    monkeypatch.setattr(topotest, "sysctl_atleast", atleast)
    return assure, atleast


@pytest.mark.parametrize(
    "proc_path,unet,expected_path",
    [
        (Path("/owner-proc"), SimpleNamespace(proc_path="/munet-proc"), "/owner-proc"),
        (None, SimpleNamespace(proc_path=Path("/munet-proc")), "/munet-proc"),
        (None, None, "/proc"),
    ],
)
def test_named_namespace_proc_path(
    monkeypatch, sysctl_helpers, proc_path, unet, expected_path
):
    owner = SimpleNamespace(pid=42, unet=unet)
    if proc_path is not None:
        owner.proc_path = proc_path
    namespace = Mock()
    factory = Mock(return_value=namespace)
    monkeypatch.setattr(topotest.micronet, "SharedNamespace", factory)

    topotest.fix_netns_limits(owner, netns_name="blue")

    factory.assert_called_once_with(
        "blue", nsflags=[f"--net={expected_path}/42/root/run/netns/blue"]
    )
    namespace.cmd_raises.assert_called_once_with("true")
    assure, _ = sysctl_helpers
    assure.assert_any_call(namespace, "net.ipv4.conf.all.forwarding", 1)


def test_named_namespace_entry_failure(monkeypatch, sysctl_helpers):
    owner = SimpleNamespace(pid=42, unet=None)
    namespace = Mock()
    error = subprocess.CalledProcessError(1, "nsenter", stderr="Invalid namespace path")
    namespace.cmd_raises.side_effect = error
    monkeypatch.setattr(topotest.micronet, "SharedNamespace", lambda *a, **k: namespace)

    with pytest.raises(subprocess.CalledProcessError) as caught:
        topotest.fix_netns_limits(owner, netns_name="missing")

    assert caught.value is error
    for helper in sysctl_helpers:
        helper.assert_not_called()


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="Linux network namespaces"
)
def test_invalid_named_namespace_raises(tmp_path):
    owner = SimpleNamespace(pid=os.getpid(), proc_path=tmp_path)

    with pytest.raises(subprocess.CalledProcessError):
        topotest.fix_netns_limits(owner, netns_name="missing")


def test_default_namespace_uses_original_commander(monkeypatch, sysctl_helpers):
    owner = Mock()
    factory = Mock()
    monkeypatch.setattr(topotest.micronet, "SharedNamespace", factory)

    topotest.fix_netns_limits(owner)

    factory.assert_not_called()
    owner.cmd_raises.assert_not_called()
    assure, _ = sysctl_helpers
    assure.assert_any_call(owner, "net.ipv4.conf.all.forwarding", 1)
