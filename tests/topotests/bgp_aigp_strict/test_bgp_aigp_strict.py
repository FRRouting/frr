#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# Copyright 2026 6WIND
#

"""
r2 (AS 65001) ---- r1 (AS 65001) ---- r3 (AS 65001)
             iBGP                iBGP

r1 receives 172.16.0.0/24 from r2 with an AIGP metric of 10 and a MED of
100, and from r3 without the AIGP attribute and with a MED of 0. r1 has
"bgp bestpath aigp".

With "bgp bestpath aigp", the AIGP attribute is not compared, and r1
selects the path from r3 because of its MED. With
"bgp bestpath aigp strict", r1 selects the path from r2, which has the
AIGP attribute (RFC 7311 section 4.1). "bgp bestpath aigp" replaces
"bgp bestpath aigp strict": r1 selects the path from r3 again. After
"bgp bestpath aigp strict" again, "no bgp bestpath aigp" disables both:
r1 selects the path from r3. The running configuration of r1 displays
only the last of these commands.
"""

import os
import sys
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]


def setup_module(mod):
    topodef = {"s1": ("r1", "r2"), "s2": ("r1", "r3")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_bgp_aigp_strict():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def check_bestpath(nexthop, reason):
        def _check_bestpath():
            output = r1.vtysh_cmd(
                "show bgp ipv4 unicast 172.16.0.0/24 json", isjson=True
            )
            expected = {
                "paths": [
                    {
                        "valid": True,
                        "nexthops": [{"ip": nexthop}],
                        "bestpath": {"overall": True, "selectionReason": reason},
                    }
                ]
            }
            return topotest.json_cmp(output, expected)

        _, result = topotest.run_and_expect(_check_bestpath, None, count=60, wait=1)
        assert result is None, "r1, {}".format(result)

    def configure(command):
        r1.vtysh_cmd(
            """
        configure terminal
            router bgp
                {}
        """.format(
                command
            )
        )

    def check_running_config(displayed):
        output = r1.vtysh_cmd("show running-config")
        lines = [
            line
            for line in (" bgp bestpath aigp\n", " bgp bestpath aigp strict\n")
            if line in output
        ]
        assert lines == displayed, "r1, running-config displays {}".format(lines)

    check_bestpath("192.168.13.3", "MED")

    configure("bgp bestpath aigp strict")
    check_bestpath("192.168.12.2", "AIGP")
    check_running_config([" bgp bestpath aigp strict\n"])

    configure("bgp bestpath aigp")
    check_bestpath("192.168.13.3", "MED")
    check_running_config([" bgp bestpath aigp\n"])

    configure("bgp bestpath aigp strict")
    check_bestpath("192.168.12.2", "AIGP")
    configure("no bgp bestpath aigp")
    check_bestpath("192.168.13.3", "MED")
    check_running_config([])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
