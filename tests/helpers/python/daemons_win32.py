# SPDX-License-Identifier: GPL-2.0-or-later
#
# Starts the daemons of a Windows build and asks each of them for its
# version through vtysh, for ctest
#
#     daemons_win32.py <build dir> <state dir> <daemon>...
#
# Exits with 77, skipped for ctest, without the rights of an administrator,
# which the raw sockets of the daemons need.
#
# Copyright (C) 2026 Vincent Jardin <vjardin@free.fr>

import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import time

PATHSPACE = "ctest"


def answers(bld, name):
    vtysh = os.path.join(bld, "vtysh.exe")
    cmd = [vtysh, "-N", PATHSPACE, "-d", name, "-c", "show version"]
    end = time.time() + 30
    while time.time() < end:
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode == 0 and "FRRouting" in res.stdout:
            return True
        time.sleep(1)
    return False


def report(name, proc, out, tmp):
    code = proc.poll()
    state = "still running" if code is None else "exit code %d" % code
    print("%s: no answer, %s" % (name, state))
    for path in (out, os.path.join(tmp, "crashlog")):
        if os.path.exists(path):
            with open(path, errors="replace") as f:
                sys.stdout.write("".join(f.readlines()[-60:]))


def main():
    if len(sys.argv) < 4:
        sys.exit("usage: %s <build dir> <state dir> <daemon>..." % sys.argv[0])
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("skipped: not an administrator")
        sys.exit(77)

    bld, state, daemons = sys.argv[1], sys.argv[2], sys.argv[3:]
    logs = tempfile.mkdtemp()
    procs = {}
    tmp = {}
    ok = {}
    failed = []
    try:
        for name in daemons:
            exe = os.path.join(bld, name + ".exe")
            cmd = [exe, "-N", PATHSPACE, "-A", "127.0.0.1", "--log", "stdout"]
            with open(os.path.join(logs, name), "w") as out:
                proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)
            procs[name] = proc
            tmp[name] = os.path.join(state, "tmp", "%s.%d" % (name, proc.pid))
            if name in ("mgmtd", "zebra"):
                ok[name] = answers(bld, name)
        for name in daemons:
            if name not in ok:
                ok[name] = answers(bld, name)
            if ok[name]:
                print("%s: ok" % name)
            else:
                failed.append(name)
                report(name, procs[name], os.path.join(logs, name), tmp[name])
    finally:
        for name in reversed(daemons):
            if name in procs:
                procs[name].kill()
                procs[name].wait()
                shutil.rmtree(tmp[name], ignore_errors=True)
        for sub in ("run", "lib"):
            shutil.rmtree(os.path.join(state, sub, PATHSPACE), ignore_errors=True)
        shutil.rmtree(logs, ignore_errors=True)

    if failed:
        sys.exit("no answer from: %s" % " ".join(failed))


main()
