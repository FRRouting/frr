# SPDX-License-Identifier: ISC
"""Share the L3MH topology across the scenario modules."""

import pytest

from .l3mh_topology import (
    l2_peer_neigh_capability,
    l3mh_transition_binding,
    start_l3mh_topology,
)


@pytest.fixture(scope="package", autouse=True)
def l3mh_topology():
    tgen = start_l3mh_topology()
    yield tgen
    tgen.stop_topology()
