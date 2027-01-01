# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBgpConnected(frrtest.TestMultiOut):
    program = "./test_bgp_connected"


TestBgpConnected.onesimple("PASS: test_add_delete")
TestBgpConnected.onesimple("PASS: test_down_preserves")
TestBgpConnected.onesimple("PASS: test_same_subnet_node")
