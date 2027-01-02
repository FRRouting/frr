# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestRd(frrtest.TestMultiOut):
    program = "./test_rd"


TestRd.okfail("rd 65000:100:")
TestRd.okfail("rd 65000:4294967295:")
TestRd.okfail("rd 65000:4294967296:")
TestRd.okfail("rd 65000:99999999999999999999:")
TestRd.okfail("rd 70000:65535:")
TestRd.okfail("rd 70000:65536:")
TestRd.okfail("rd 192.0.2.1:65535:")
TestRd.okfail("rd 192.0.2.1:65536:")
TestRd.okfail("rd 0:65000:100:")
TestRd.okfail("rd 0:65000:7:")
TestRd.okfail("rd 1:192.0.2.1:55:")
TestRd.okfail("rd 2:70000:12:")
TestRd.okfail("rd 0:192.0.2.1:55:")
TestRd.okfail("rd 65000:")
TestRd.okfail("rd 65000:1a:")
