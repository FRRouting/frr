# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestLsaPrefix(frrtest.TestMultiOut):
    program = "./test_lsa_prefix"


TestLsaPrefix.okfail("lsa-prefix: the address of a 128 bit prefix is read whole")
TestLsaPrefix.okfail("lsa-prefix: a shorter prefix leaves the rest of the address zero")
TestLsaPrefix.okfail("lsa-prefix: a PrefixLength over 128 bits stays inside the address")
TestLsaPrefix.okfail("lsa-prefix: show an Inter-Area-Prefix-LSA of an unknown type")
