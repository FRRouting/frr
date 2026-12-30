# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestLcommunity(frrtest.TestMultiOut):
    program = "./test_lcommunity"


TestLcommunity.okfail("65001:2:3:")
TestLcommunity.okfail("0:0:4294967295:")
TestLcommunity.okfail("4294967296:2:3:")
TestLcommunity.okfail("-1:2:3:")
TestLcommunity.okfail("+1:2:3:")
TestLcommunity.okfail("1:+2:3:")
TestLcommunity.okfail("1:2:+3:")
TestLcommunity.okfail("1:2:3a:")
TestLcommunity.okfail("1:2::")
TestLcommunity.okfail("1:2:")
