# SPDX-License-Identifier: ISC
"""Nexthop-group ID selection helpers for topotests."""

NHG_ID_FALLBACK_GAP = 10000


def get_unused_nhg_ids(count, upper_bound, used_ids):
    """Return the highest available IDs below upper_bound, sorted ascending."""
    unused_ids = []
    for candidate in range(upper_bound - 1, 0, -1):
        if candidate not in used_ids:
            unused_ids.append(candidate)
            if len(unused_ids) == count:
                return sorted(unused_ids)
    raise AssertionError(
        f"Need {count} unused NHG IDs below {upper_bound}, found {len(unused_ids)}"
    )


def select_seed_nhg_ids(used_ids, zebra_ids):
    """Select six seed IDs while preserving two IDs below the seeds."""
    if not zebra_ids:
        raise AssertionError("No zebra nexthop-group IDs found after startup")

    try:
        seed_candidates = get_unused_nhg_ids(8, max(zebra_ids), used_ids)
    except AssertionError:
        # The fallback assumes zebra learns seeds before its allocator advances
        # across the full gap.
        first_seed_id = max(used_ids | zebra_ids) + NHG_ID_FALLBACK_GAP
        return list(range(first_seed_id, first_seed_id + 6)), True

    return seed_candidates[2:], False
