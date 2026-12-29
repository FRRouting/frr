# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBgpLsOutbound(frrtest.TestMultiOut):
    program = "./test_bgp_ls_outbound"


for name in (
    "BGP-LS partial rollback",
    "BGP-LS extended control",
    "BGP-LS extended growth",
    "BGP-LS legacy discard",
    "BGP-LS exact fit",
    "BGP-LS one byte over",
    "BGP-LS working buffer discard",
    "BGP-LS withdrawals after growth",
    "BGP-LS advertised replacement",
    "BGP-LS irreducible new route",
    "BGP-LS irreducible replacement",
):
    TestBgpLsOutbound.okfail(name)
