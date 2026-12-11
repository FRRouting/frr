# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestAttrParse(frrtest.TestMultiOut):
    program = "./test_attr_parse"


TestAttrParse.okfail("baseline-ebgp: well-formed ORIGIN + AS_PATH + NEXT_HOP, eBGP")
TestAttrParse.okfail(
    "short-attr-header-ebgp: two trailing octets, too few for an attribute header, eBGP"
)
TestAttrParse.okfail(
    "short-attr-header-ibgp: two trailing octets, too few for an attribute header, iBGP"
)
TestAttrParse.okfail(
    "extlen-underflow-ebgp: three trailing octets with Extended Length set, eBGP"
)
TestAttrParse.okfail(
    "extlen-underflow-ibgp: three trailing octets with Extended Length set, iBGP"
)
TestAttrParse.okfail("repeated-attr-ebgp: MULTI_EXIT_DISC twice, eBGP")
TestAttrParse.okfail("repeated-attr-ibgp: MULTI_EXIT_DISC twice, iBGP")
TestAttrParse.okfail(
    "repeated-mp-reach-ibgp: MP_REACH_NLRI twice must still notify, iBGP"
)
TestAttrParse.okfail(
    "prefix-sid-bad-label-index-ebgp: PREFIX_SID with a malformed Label-Index TLV, eBGP"
)
TestAttrParse.okfail("aigp-bad-flags-ibgp: AIGP with the transitive bit set, iBGP")
TestAttrParse.okfail(
    "community-partial-ebgp: COMMUNITIES received with Partial is re-advertised with Partial, eBGP"
)
TestAttrParse.okfail(
    "community-complete-ebgp: COMMUNITIES received without Partial is re-advertised without it, eBGP"
)
TestAttrParse.okfail(
    "as4-aggregator-partial-ebgp: partial AS4_AGGREGATOR re-advertised as a partial AGGREGATOR, eBGP"
)
TestAttrParse.okfail("nexthop-flag-optional-ebgp: NEXT_HOP with the optional bit set, eBGP")
TestAttrParse.okfail("nexthop-len-3-ebgp: NEXT_HOP with length 3, eBGP")
TestAttrParse.okfail("nexthop-len-5-ebgp: NEXT_HOP with length 5, eBGP")
TestAttrParse.okfail("nexthop-len-0-ebgp: NEXT_HOP with length 0, eBGP")
TestAttrParse.okfail(
    "local-pref-len-3-ebgp: LOCAL_PREF length 3 from a plain eBGP peer is discarded"
)
TestAttrParse.okfail(
    "local-pref-len-3-ebgp-oad: LOCAL_PREF length 3 over an OAD session is treat-as-withdraw"
)
TestAttrParse.okfail(
    "local-pref-len-0-ebgp-oad: LOCAL_PREF length 0 over an OAD session is treat-as-withdraw"
)
TestAttrParse.okfail(
    "local-pref-treat-as-withdraw-ebgp: LOCAL_PREF with treat-as-withdraw 5, eBGP"
)
TestAttrParse.okfail(
    "local-pref-treat-as-withdraw-ebgp-oad: LOCAL_PREF with treat-as-withdraw 5, eBGP-OAD"
)
TestAttrParse.okfail(
    "originator-id-treat-as-withdraw-ebgp: ORIGINATOR_ID with treat-as-withdraw 9, eBGP"
)
TestAttrParse.okfail(
    "cluster-list-treat-as-withdraw-ebgp: CLUSTER_LIST with treat-as-withdraw 10, eBGP"
)
TestAttrParse.okfail("originator-id-discard-ebgp: ORIGINATOR_ID with discard 9, eBGP")
TestAttrParse.okfail(
    "local-pref-len-3-discard-ebgp-oad: LOCAL_PREF length 3 with discard 5, eBGP-OAD"
)
TestAttrParse.okfail(
    "atomic-aggregate-len-1-treat-as-withdraw-ebgp: ATOMIC_AGGREGATE length 1 with treat-as-withdraw 6, eBGP"
)
TestAttrParse.okfail(
    "aggregator-len-5-treat-as-withdraw-ebgp: AGGREGATOR length 5 with treat-as-withdraw 7, eBGP"
)
TestAttrParse.okfail("community-len-0-discard-ebgp: COMMUNITIES length 0 with discard 8, eBGP")
TestAttrParse.okfail(
    "large-community-len-0-discard-ebgp: LARGE_COMMUNITIES length 0 with discard 32, eBGP"
)
TestAttrParse.okfail(
    "ipv6-ext-community-len-0-discard-ebgp: IPV6_EXT_COMMUNITIES length 0 with discard 25, eBGP"
)
TestAttrParse.okfail(
    "mp-reach-treat-as-withdraw-ebgp: MP_REACH_NLRI with treat-as-withdraw 14 is not withdrawn, eBGP"
)
TestAttrParse.okfail(
    "originator-id-treat-as-withdraw-ibgp: ORIGINATOR_ID with treat-as-withdraw 9 is not withdrawn, iBGP"
)
TestAttrParse.okfail("local-pref-discard-ibgp: LOCAL_PREF with discard 5 is not discarded, iBGP")
TestAttrParse.okfail("otc-zero-discard-ebgp: OTC 0 with discard 35 is still treat-as-withdraw, eBGP")
TestAttrParse.okfail(
    "community-treat-as-withdraw-then-mp-reach-ebgp: COMMUNITIES with treat-as-withdraw 8 before MP_REACH_NLRI still parses its NLRI, eBGP"
)
TestAttrParse.okfail(
    "originator-id-len-3-treat-as-withdraw-mp-unreach-ibgp: malformed ORIGINATOR_ID with treat-as-withdraw 9, MP_UNREACH_NLRI only, iBGP"
)
