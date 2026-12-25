# SPDX-License-Identifier: ISC
"""Tests for test nexthop-group ID allocation."""

import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from lib.nhg_id import (  # noqa: E402
    NHG_ID_FALLBACK_GAP,
    get_unused_nhg_ids,
    select_seed_nhg_ids,
)


def test_seed_nhg_ids_with_sparse_used_ids():
    "Verify sparse IDs are scanned and the temporary IDs stay available"
    upper_bound = 30
    zebra_ids = {upper_bound}
    used_ids = {1, 4, 7, 11, 16, 20, 23, 27} | zebra_ids

    seed_ids, used_fallback = select_seed_nhg_ids(used_ids, zebra_ids)

    assert not used_fallback
    assert seed_ids == [22, 24, 25, 26, 28, 29]
    assert len(seed_ids) == 6
    temp_ids = get_unused_nhg_ids(2, min(seed_ids), used_ids | set(seed_ids))
    assert temp_ids == [19, 21]


def test_seed_nhg_ids_with_exactly_eight_free_lower_ids():
    "Verify six seeds and two temporary IDs at the lower-ID threshold"
    upper_bound = 20
    free_lower_ids = {1, 4, 6, 9, 12, 14, 17, 19}
    zebra_ids = {upper_bound}
    used_ids = (set(range(1, upper_bound)) - free_lower_ids) | zebra_ids

    seed_ids, used_fallback = select_seed_nhg_ids(used_ids, zebra_ids)

    assert not used_fallback
    assert set(seed_ids) == free_lower_ids - {1, 4}
    assert len(seed_ids) == 6
    temp_ids = get_unused_nhg_ids(2, min(seed_ids), used_ids | set(seed_ids))
    assert temp_ids == [1, 4]


def test_seed_nhg_ids_fall_back_with_seven_free_lower_ids():
    "Verify seven free lower IDs take the fallback and leave temp IDs"
    upper_bound = 20
    free_lower_ids = {2, 4, 6, 8, 10, 12, 14}
    zebra_ids = {upper_bound}
    used_ids = (set(range(1, upper_bound)) - free_lower_ids) | zebra_ids

    seed_ids, used_fallback = select_seed_nhg_ids(used_ids, zebra_ids)

    assert used_fallback
    assert len(seed_ids) == 6
    assert seed_ids == list(
        range(
            upper_bound + NHG_ID_FALLBACK_GAP,
            upper_bound + NHG_ID_FALLBACK_GAP + 6,
        )
    )
    temp_ids = get_unused_nhg_ids(2, min(seed_ids), used_ids | set(seed_ids))
    assert temp_ids == [seed_ids[0] - 2, seed_ids[0] - 1]
