# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestIsisSrBlock(frrtest.TestMultiOut):
    program = "./test_isis_sr_block"


TestIsisSrBlock.exit_cleanly()
