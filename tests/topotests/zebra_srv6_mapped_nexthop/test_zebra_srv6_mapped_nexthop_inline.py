#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Demetrius Cassidy
#

"""
Run the checks of test_zebra_srv6_mapped_nexthop.py with kernel nexthop
objects disabled ('no zebra nexthop kernel enable'), so zebra encodes the
nexthops inline in each route.
"""

import sys

import pytest

# The tests run in the order they are imported.
# pylint: disable=C0413,W0611
from .test_zebra_srv6_mapped_nexthop import (
    setup_routers,
    skip_on_failure,
    teardown_module,
    test_bgp_sessions,
    test_bgp_srv6_ipv6_nexthop,
    test_bgp_srv6_mapped_route,
    test_zebra_srv6_mapped_route_installed,
    test_kernel_srv6_mapped_route,
    test_zebra_srv6_local_mapped_route,
    test_srv6_mapped_ping,
    test_memory_leak,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.sharpd, pytest.mark.staticd]


def setup_module(mod):
    setup_routers(mod, nexthop_objects=False)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
