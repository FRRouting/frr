#!/usr/bin/env python
# SPDX-License-Identifier: ISC

#
# southbound_topo.py
#
# Copyright (c) 2026 by Network Device Education Foundation, Inc. ("NetDEF")
#

"""
Topology and setup shared by the tests of this directory: the 3 routers and 2
hosts drawn in test_pim_southbound_topo1.py, configured by r1/r2/r3/frr.conf,
with `pysbd` as every router's data plane. The tests only differ in the
`pysbd` options (emulation or not) and in what they check.
"""

import os

from lib.pysbd.helper import Pysbd
from lib.topogen import Topogen, get_topogen

CWD = os.path.dirname(os.path.realpath(__file__))

# `pysbd` options every test uses: PIM and FPM connections.
PYSBD_ARGS = ["-p", "ipv4:127.0.0.1", "-f", "ipv4:127.0.0.1"]
DAEMONS = [
    ("zebra", "-M dplane_fpm_nl"),
    "mgmtd",
    "staticd",
    ("pimd", "-M southbound:ipv4c:127.0.0.1"),
]


def build_topo(tgen):
    for rname in ["r1", "r2", "r3"]:
        tgen.add_router(rname)

    tgen.add_host("h1", "192.168.1.10/24", "via 192.168.1.1")
    tgen.add_host("h2", "192.168.3.10/24", "via 192.168.3.1")

    # r1-eth0 <-> r2-eth0
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    # r1-eth1 <-> r3-eth0
    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])

    # r2-eth1 <-> r3-eth1
    switch = tgen.add_switch("s3")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["r3"])

    # r1-eth2 <-> h1-eth0
    switch = tgen.add_switch("s4")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])

    # r3-eth2 <-> h2-eth0
    switch = tgen.add_switch("s5")
    switch.add_link(tgen.gears["r3"])
    switch.add_link(tgen.gears["h2"])


def setup_southbound(mod, pysbd, pysbd_args=()):
    """
    Start the topology for test module `mod`: `pysbd` (with the extra options
    `pysbd_args`) on every router, then FRR. `pysbd` gets each router's
    `Pysbd`, by router name. Returns the `Topogen`.
    """
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    # The data plane runs before FRR: it follows the interfaces and the
    # addresses zebra configures.
    for router in tgen.routers().values():
        pysbd[router.name] = Pysbd(router, list(pysbd_args) + PYSBD_ARGS)
        pysbd[router.name].start()

    for router in tgen.routers().values():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(router.name)), daemons=DAEMONS
        )

    tgen.start_router()

    for sbd in pysbd.values():
        sbd.wait_connected("pim")
        sbd.wait_connected("fpm")

    return tgen


def teardown_southbound(pysbd):
    "Stop the topology, then every `pysbd`."
    get_topogen().stop_topology()

    for sbd in pysbd.values():
        sbd.stop()
