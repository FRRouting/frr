# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (C) 2026  Vasilii Volkov
#
import frrtest


class TestRmapActionShow(frrtest.TestMultiOut):
    program = "./test_rmap_action_show"


for identity in (
    "set-extcommunity-color",
    "originator-id",
    "ipv4-next-hop",
    "ipv4-vpn-address",
):
    TestRmapActionShow.onesimple(identity + ": OK")
