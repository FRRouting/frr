# SPDX-License-Identifier: ISC
"""System-level checks for topotests that run on Linux and FreeBSD.

They run in the namespace of the router: `router.run("python3 sysinfo.py ...")`
for a test, or imported by a helper script that runs there. They read no
`/proc` and parse no `ss`, so they behave the same on both.

    sysinfo.py ports PORT...    the UDP ports that cannot be bound, one per line
"""

import os
import socket
import subprocess
import sys


def udp_ports_taken(ports):
    """The UDP ports of `ports` that something has bound, for IPv4 and IPv6.

    A socket without SO_REUSEADDR and SO_REUSEPORT cannot bind a port that a
    socket with them holds, which is what the daemons set. `connect()` does
    not tell: on a UDP socket it succeeds without a listener.
    """
    taken = set()
    for family, wildcard in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        for port in ports:
            try:
                sock = socket.socket(family, socket.SOCK_DGRAM)
            except OSError:
                # no IPv6 on this system
                break
            try:
                sock.bind((wildcard, port))
            except OSError:
                taken.add(port)
            finally:
                sock.close()
    return sorted(taken)


def daemon_pid(name, rundir="/var/run/frr"):
    "The pid in the pid file of a daemon of this router, None if there is none."
    try:
        with open("{}/{}.pid".format(rundir, name)) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def is_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def cpu_seconds(pid):
    "The CPU time the process has used so far, in whole seconds."
    out = subprocess.run(
        ["ps", "-o", "time=", "-p", str(pid)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    days, _, clock = out.rpartition("-")
    seconds = 0
    for part in clock.split(":"):
        seconds = seconds * 60 + int(float(part))
    return seconds + (int(days) * 86400 if days else 0)


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "ports":
        for port in udp_ports_taken([int(p) for p in sys.argv[2:]]):
            print(port)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
