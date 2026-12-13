# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBmpAddpath(frrtest.TestMultiOut):
    program = "./test_bmp_addpath"


TestBmpAddpath.okfail("BMP ADD-PATH")
