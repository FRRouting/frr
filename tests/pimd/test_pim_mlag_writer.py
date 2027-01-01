# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestPimMlagWriter(frrtest.TestMultiOut):
    program = "./test_pim_mlag_writer"


TestPimMlagWriter.exit_cleanly()
