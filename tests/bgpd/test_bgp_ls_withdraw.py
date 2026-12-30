# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBgpLsWithdraw(frrtest.TestMultiOut):
    program = "./test_bgp_ls_withdraw"


TestBgpLsWithdraw.okfail(
    "withdraw-unknown: withdrawing NLRIs that were never installed leaves nothing behind"
)
TestBgpLsWithdraw.okfail(
    "withdraw-repeated: withdrawing the same unknown NLRI again leaves nothing behind"
)
TestBgpLsWithdraw.okfail(
    "update-known: advertising the same NLRI repeatedly keeps a single entry"
)
TestBgpLsWithdraw.okfail(
    "withdraw-known: withdrawing an installed NLRI still removes its path"
)
