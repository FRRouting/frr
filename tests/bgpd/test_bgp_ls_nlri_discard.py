# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBgpLsNlriDiscard(frrtest.TestMultiOut):
    program = "./test_bgp_ls_nlri_discard"


TestBgpLsNlriDiscard.okfail("valid: two Node NLRIs are processed")
TestBgpLsNlriDiscard.okfail("unknown-type: an unknown NLRI type is skipped")
TestBgpLsNlriDiscard.okfail("unknown-type-last: an unknown NLRI type at the end is skipped")
TestBgpLsNlriDiscard.okfail(
    "bad-protocol: a Node NLRI with a reserved Protocol-ID is skipped"
)
TestBgpLsNlriDiscard.okfail(
    "bad-descriptor: a Node NLRI whose descriptor overruns it is skipped"
)
TestBgpLsNlriDiscard.okfail("truncated-header: a truncated NLRI header is an error")
TestBgpLsNlriDiscard.okfail("length-overrun: an NLRI length past the end is an error")
