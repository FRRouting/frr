# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBgpLsNlri(frrtest.TestMultiOut):
    program = "./test_bgp_ls_nlri"


TestBgpLsNlri.okfail(
    "link-no-desc: Link NLRI without Link Descriptor TLVs is decoded and encoded back"
)
TestBgpLsNlri.okfail(
    "link-pseudonode: Pseudonode Link NLRI without Link Descriptor TLVs is decoded and encoded back"
)
TestBgpLsNlri.okfail(
    "link-ipv4-desc: Link NLRI with IPv4 Link Descriptor TLVs is decoded and encoded back"
)
TestBgpLsNlri.okfail(
    "link-mt-only: Link NLRI whose only Link Descriptor TLV is MT-ID is decoded and encoded back"
)
TestBgpLsNlri.okfail(
    "link-no-desc-then-node: Link NLRI without descriptors ends where its length says, before the next NLRI"
)
TestBgpLsNlri.okfail(
    "link-overrun: Link Descriptor TLV running past the end of its NLRI is refused"
)
TestBgpLsNlri.okfail(
    "link-no-desc-identity: Link NLRI without descriptors is one link, apart from one with IPv4 descriptors"
)
