# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestYangAntipattern(frrtest.TestMultiOut):
    program = "./test_yang_antipattern"


TestYangAntipattern.okfail("yang_antipattern")
