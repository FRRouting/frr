# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestIsisTeShow(frrtest.TestMultiOut):
    program = "./test_isis_te_show"


TestIsisTeShow.okfail("the whole TED with json is shown")
TestIsisTeShow.okfail("vertex self with json is shown")
TestIsisTeShow.okfail("vertex with an unknown name with json does not leak")
TestIsisTeShow.okfail("vertex with an unknown system-id with json does not leak")
TestIsisTeShow.okfail("invalid IPv4 edge id with json does not leak")
TestIsisTeShow.okfail("unknown IPv4 edge with json does not leak")
TestIsisTeShow.okfail("invalid IPv6 edge id with json does not leak")
TestIsisTeShow.okfail("unknown IPv6 edge with json does not leak")
TestIsisTeShow.okfail("invalid IPv4 subnet prefix with json does not leak")
TestIsisTeShow.okfail("unknown IPv4 subnet with json does not leak")
TestIsisTeShow.okfail("invalid IPv6 subnet prefix with json does not leak")
TestIsisTeShow.okfail("unknown IPv6 subnet with json does not leak")
TestIsisTeShow.okfail("vertex without an id with json is shown")
TestIsisTeShow.okfail("edge without an id with json is shown")
TestIsisTeShow.okfail("subnet without an id with json is shown")
