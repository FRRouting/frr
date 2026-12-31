# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBabelMetric(frrtest.TestMultiOut):
    program = "./test_babel_metric"


TestBabelMetric.exit_cleanly()
