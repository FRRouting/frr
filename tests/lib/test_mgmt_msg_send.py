# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Vadim Petrov
import frrtest


class TestMgmtMsgSend(frrtest.TestMultiOut):
    program = "./test_mgmt_msg_send"


TestMgmtMsgSend.onesimple("unaligned-appends: OK")
TestMgmtMsgSend.onesimple("exact-bytes: OK")
TestMgmtMsgSend.onesimple("pack-callback: OK")
TestMgmtMsgSend.onesimple("stream-rotation: OK")
TestMgmtMsgSend.onesimple("capacity-edges: OK")
