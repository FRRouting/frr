# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBgpLsTed(frrtest.TestMultiOut):
    program = "./test_bgp_ls_ted"


TestBgpLsTed.okfail("reverse-edge UPDATE originates both links")
