# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest
import pytest


@pytest.mark.skipif(
    'S["BGP_BMP_TRUE"]=""\n' not in open("../config.status").readlines(),
    reason="BMP not enabled",
)
class TestBmpQueue(frrtest.TestMultiOut):
    program = "./test_bmp_queue"


TestBmpQueue.okfail("BMP queue progress after encoding skip:")
