# SPDX-License-Identifier: ISC
"""Check that shutdown diagnostics retain blocked threads and missing data."""

import os
import sys
from types import SimpleNamespace

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

from lib.process_diagnostics import process_diagnostics  # noqa: E402
from lib import topotest  # noqa: E402


def test_blocked_thread_and_filesystem(tmp_path):
    root = tmp_path / "123"
    task = root / "task" / "124"
    task.mkdir(parents=True)
    (root / "status").write_text("Name:\tmgmtd\nState:\tS (sleeping)\n")
    (root / "mountinfo").write_text("7 1 0:3 / /var/tmp rw - tmpfs tmpfs rw\n")
    (task / "status").write_text("State:\tD (disk sleep)\n")
    (task / "stack").write_text("[<0>] wait_on_page_bit_common+0x1/0x2\n")
    (task / "wchan").write_text("wait_on_page_bit_common")
    (task / "syscall").write_text("263 0x3 0x1234 0x0\n")
    (root / "fd").mkdir()
    (root / "fd" / "3").symlink_to("/var/tmp/frr/mgmtd.122")
    (root / "fdinfo").mkdir()
    (root / "fdinfo" / "3").write_text("mnt_id:\t7\n")

    result = process_diagnostics(123, tmp_path)

    assert result["pid"] == 123
    assert "tmpfs" in result["mountinfo"]
    assert result["threads"]["124"]["wchan"] == "wait_on_page_bit_common"
    assert result["threads"]["124"]["syscall"].startswith("263 0x3")
    assert "wait_on_page_bit_common" in result["threads"]["124"]["stack"]
    assert result["fds"]["3"]["target"] == "/var/tmp/frr/mgmtd.122"
    assert result["fds"]["3"]["info"] == "mnt_id:\t7\n"
    assert result["threads"]["124"]["schedstat"].startswith("unavailable:")


def test_process_exits_during_collection(tmp_path):
    result = process_diagnostics(123, tmp_path)

    assert result["status"].startswith("unavailable:")
    assert result["mountinfo"].startswith("unavailable:")
    assert result["threads"] == {}
    assert result["fds"] == {}


@pytest.mark.parametrize("can_write", [True, False])
def test_capture_before_forced_signal(tmp_path, monkeypatch, can_write):
    calls = []
    monkeypatch.setattr(topotest.sys, "platform", "linux")
    monkeypatch.setattr(topotest.time, "time_ns", lambda: 99)
    monkeypatch.setattr(topotest, "sleep", lambda *args: None)
    monkeypatch.setattr(topotest.os, "kill", lambda *args: None)

    def collect(pid):
        calls.append(("snapshot", pid))
        return {"pid": pid}

    monkeypatch.setattr(topotest, "process_diagnostics", collect)
    if can_write:
        (tmp_path / "r1").mkdir()
    router = SimpleNamespace(
        name="r1",
        logdir=str(tmp_path),
        routertype="frr",
        listDaemons=lambda: [("mgmtd", 123)],
        cmd=lambda command: calls.append(("signal", command)),
        checkRouterCores=lambda **kwargs: "",
    )

    assert topotest.Router.stopRouter(router) == ""

    assert calls[0] == ("snapshot", 123)
    assert calls[1] == ("signal", "kill -SIGXCPU 123")
    if can_write:
        assert (tmp_path / "r1" / "shutdown-timeout-99.json").read_text() == (
            '{\n  "mgmtd": {\n    "pid": 123\n  }\n}\n'
        )
