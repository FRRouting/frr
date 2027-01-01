#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""After a full FRR build, exercise the actual queue/libfrr and backend adapter.
No root or real iptables changes. Test-only command substitution stays in a temp dir.
"""

import os
import pathlib
import shlex
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TEST = ROOT / "tests/flowspec-content"


def run(args, **kw):
    subprocess.run(args, check=True, **kw)


def main():
    if sys.platform != "linux":
        print("Packet Content backend tests require Linux")
        return
    flags = [
        "-std=gnu11",
        "-fms-extensions",
        "-DHAVE_CONFIG_H",
        "-I" + str(ROOT),
        "-I" + str(ROOT / "lib"),
    ]
    flags += shlex.split(os.environ.get("CPPFLAGS", ""))
    flags += shlex.split(
        subprocess.check_output(
            ["pkg-config", "--cflags", "libyang", "json-c"], text=True
        )
    )
    links = [
        "-L" + str(ROOT / "lib/.libs"),
        "-Wl,-rpath," + str(ROOT / "lib/.libs"),
        "-lfrr",
        "-ljson-c",
        "-lpthread",
        "-ldl",
        "-lm",
        "-latomic",
    ]
    links += shlex.split(os.environ.get("LDFLAGS", ""))
    cc = shlex.split(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory(prefix="fsc-tests-") as directory:
        tmp = pathlib.Path(directory)
        exe = tmp / "queue"
        engine = ROOT / "zebra/zebra_flowspec_queue.o"
        if os.environ.get("FSC_SANITIZE"):
            flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
            engine = ROOT / "zebra/zebra_flowspec_queue.c"
        run(
            cc
            + flags
            + [str(TEST / "test_async_queue.c"), str(engine)]
            + links
            + ["-o", str(exe)]
        )
        for mode in range(1, 17):
            run([str(exe), str(mode)], timeout=12)

    if sys.platform == "linux":
        target = "tests/zebra/test_zebra_flowspec_backend"
        run(["make", target], cwd=ROOT)
        run([str(ROOT / target)], timeout=12)


if __name__ == "__main__":
    main()
