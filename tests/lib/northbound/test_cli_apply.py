# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (C) 2026  Vasilii Volkov
#
import frrtest


class TestNbCliApply(frrtest.TestMultiOut):
    program = "./test_cli_apply"


for case in (
    "classic, refused value",
    "classic, refused key",
    "grouped, refused value",
    "grouped, refused key",
    "grouped, modify key",
    "transactional, refused value",
    "transactional, refused key",
    "transactional, modify key",
    "deletion and default",
    "classic, failed edit",
    "grouped, failed edit",
    "transactional, failed edit",
):
    TestNbCliApply.onesimple(case + ": OK")
