# SPDX-License-Identifier: ISC
"""Best-effort Linux process diagnostics for daemons that fail to stop."""

import os
from pathlib import Path
import time


def _read(path):
    try:
        with path.open(errors="replace") as stream:
            return stream.read(1024 * 1024)
    except OSError as error:
        return "unavailable: %s" % error


def _entries(path):
    try:
        return sorted(path.iterdir(), key=lambda entry: int(entry.name))
    except OSError:
        return []


def process_diagnostics(pid, proc_path="/proc"):
    """Read kernel wait state without signalling or attaching to the process.

    Read failures are retained in the result: a daemon may exit during the
    snapshot, and procfs access restrictions can hide individual fields.
    Use the target's mountinfo and FD targets to identify the filesystem of
    a blocked operation; the collector may have a different mount namespace.
    """
    root = Path(proc_path) / str(pid)
    result = {
        "pid": pid,
        "time_ns": time.time_ns(),
        "monotonic_ns": time.monotonic_ns(),
        "status": _read(root / "status"),
        "mountinfo": _read(root / "mountinfo"),
        "io": _read(root / "io"),
        "threads": {},
        "fds": {},
    }
    for task in _entries(root / "task"):
        result["threads"][task.name] = {
            name: _read(task / name)
            for name in ("status", "stack", "wchan", "syscall", "schedstat")
        }
    for fd in _entries(root / "fd"):
        try:
            target = os.readlink(fd)
        except OSError as error:
            target = "unavailable: %s" % error
        result["fds"][fd.name] = {
            "target": target,
            "info": _read(root / "fdinfo" / fd.name),
        }
    return result
