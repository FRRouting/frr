# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (C) 2027 Vincent Jardin <vjardin@free.fr>, Free SAS

import frrtest


class TestIsisSPFRandom(frrtest.TestMultiOut):
    program = "./test_isis_spf_random"


TestIsisSPFRandom.okfail("Chain of equal-cost paths")
TestIsisSPFRandom.okfail("Ring")
TestIsisSPFRandom.okfail("Random networks")
TestIsisSPFRandom.okfail("Flapping routers")
