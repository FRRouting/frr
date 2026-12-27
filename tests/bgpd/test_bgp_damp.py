# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBgpDamp(frrtest.TestMultiOut):
    program = "./test_bgp_damp"


TestBgpDamp.exit_cleanly()
