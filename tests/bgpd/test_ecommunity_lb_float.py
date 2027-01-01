# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestEcommunityLbFloat(frrtest.TestMultiOut):
    program = "./test_ecommunity_lb_float"


TestEcommunityLbFloat.okfail("1.5 Gbps (187500000.0)")
TestEcommunityLbFloat.okfail("2.5 Mbps (312500.0)")
TestEcommunityLbFloat.okfail("1.0 byte/s")
TestEcommunityLbFloat.okfail("-1.0 gives 0")
TestEcommunityLbFloat.okfail("-inf gives 0")
TestEcommunityLbFloat.okfail("quiet NaN gives 0")
TestEcommunityLbFloat.okfail("negative NaN gives 0")
TestEcommunityLbFloat.okfail("0.0")
TestEcommunityLbFloat.okfail("0.5 truncates to 0")
TestEcommunityLbFloat.okfail("2^63 is shown in full")
TestEcommunityLbFloat.okfail("largest float below 2^64")
TestEcommunityLbFloat.okfail("2^64 saturates")
TestEcommunityLbFloat.okfail("FLT_MAX saturates")
TestEcommunityLbFloat.okfail("+inf saturates")
TestEcommunityLbFloat.okfail("-0.0 gives 0")
TestEcommunityLbFloat.okfail("smallest denormal gives 0")
TestEcommunityLbFloat.okfail("extended LB at UINT64_MAX is shown in full")
TestEcommunityLbFloat.okfail("encode 0")
TestEcommunityLbFloat.okfail("encode 125")
TestEcommunityLbFloat.okfail("encode 10 Gbps")
TestEcommunityLbFloat.okfail("encode 2^63")
TestEcommunityLbFloat.okfail("encode largest float below 2^64")
TestEcommunityLbFloat.okfail("encode 2^64 - 2^39 does not round to 2^64")
TestEcommunityLbFloat.okfail("encode UINT64_MAX does not round to 2^64")
TestEcommunityLbFloat.okfail("raw encode 30 Gbps")
TestEcommunityLbFloat.okfail("raw encode UINT32_MAX")
TestEcommunityLbFloat.okfail("raw encode 2^32 is capped")
TestEcommunityLbFloat.okfail("raw encode 130 Gbps is capped")
TestEcommunityLbFloat.okfail("raw encode UINT64_MAX is capped")
