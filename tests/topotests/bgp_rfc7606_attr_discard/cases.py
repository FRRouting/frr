# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Donatas Abraitis <donatas@opensourcerouting.org>

"""Attribute-discard cases for the RFC 7606 conformance suite.

"Attribute discard" means the UPDATE is accepted, the NLRI installed, and only
the offending attribute thrown away. Proving the second half of that -- that
the attribute is not passed along -- needs a downstream router, which is why
this directory carries an extra FRR router r2 behind r1.
"""

from bgp_rfc7606 import (
    DISCARD,
    EBGP,
    EBGP_OAD,
    IBGP,
    WITHDRAW,
    Case,
    number_variants,
)

# Entropy Label Capability attribute
ELC = 28

# Unknown NHC characteristics of the eBGP and of the iBGP peer
NHC_MUST_NOT_REACH_R2 = 200
NHC_MUST_REACH_R2 = 201

CASES = number_variants(
    [
        # -- ATOMIC_AGGREGATE (6), RFC 7606 section 7.6 ---------------------
        Case(
            "atomic-aggregate-len-1",
            6,
            0x40,
            "00",
            outcome=DISCARD,
            json_key="atomicAggregate",
            spec="RFC 7606 section 7.6",
        ),
        # -- AGGREGATOR (7), RFC 7606 section 7.7 ---------------------------
        # Peers negotiate 4-octet AS, so bgp_attr_aggregator() wants length 8.
        Case(
            "aggregator-len-5",
            7,
            0xC0,
            "0000fde90a",
            outcome=DISCARD,
            json_key="aggregatorAs",
            spec="RFC 7606 section 7.7",
        ),
        Case(
            "aggregator-len-7",
            7,
            0xC0,
            "0000fde90a0000",
            outcome=DISCARD,
            json_key="aggregatorAs",
            spec="RFC 7606 section 7.7",
        ),
        Case(
            "aggregator-len-9",
            7,
            0xC0,
            "0000fde90a00000200",
            outcome=DISCARD,
            json_key="aggregatorAs",
            spec="RFC 7606 section 7.7",
        ),
        Case(
            "aggregator-as-zero",
            7,
            0xC0,
            "000000000a000002",
            outcome=DISCARD,
            json_key="aggregatorAs",
            spec="RFC 7607 section 2",
        ),
        # -- AS4_PATH (17), RFC 6793 section 4.1 ----------------------------
        Case(
            "as4path-seg-type-0",
            17,
            0xC0,
            "000100010001",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 6793 section 4.1",
        ),
        # -- AS4_AGGREGATOR (18), RFC 6793 section 4.1 ----------------------
        Case(
            "as4-aggregator-len-7",
            18,
            0xC0,
            "0000fde90a0000",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 6793 section 4.1",
        ),
        Case(
            "as4-aggregator-len-9",
            18,
            0xC0,
            "0000fde90a00000200",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 6793 section 4.1",
        ),
        # -- ORIGINATOR_ID (9) / CLUSTER_LIST (10) from external peers ------
        # RFC 7606 sections 7.9/7.10: attribute discard from an external
        # neighbour, treat-as-withdraw from an internal one. Only the two
        # external sorts belong in this directory.
        Case(
            "originator-id-len-3",
            9,
            0x80,
            "0a0000",
            outcome_ebgp=DISCARD,
            outcome_ebgp_oad=DISCARD,
            outcome_ibgp=WITHDRAW,
            json_key="originatorId",
            spec="RFC 7606 section 7.9; draft-uttaro-idr-bgp-oad",
        ),
        Case(
            "originator-id-len-5",
            9,
            0x80,
            "0a00000200",
            outcome_ebgp=DISCARD,
            outcome_ebgp_oad=DISCARD,
            outcome_ibgp=WITHDRAW,
            json_key="originatorId",
            spec="RFC 7606 section 7.9; draft-uttaro-idr-bgp-oad",
        ),
        Case(
            "cluster-list-len-0",
            10,
            0x80,
            "",
            outcome_ebgp=DISCARD,
            outcome_ebgp_oad=DISCARD,
            outcome_ibgp=WITHDRAW,
            json_key="clusterList",
            spec="RFC 7606 section 7.10; draft-uttaro-idr-bgp-oad",
        ),
        Case(
            "cluster-list-len-5",
            10,
            0x80,
            "0a00000200",
            outcome_ebgp=DISCARD,
            outcome_ebgp_oad=DISCARD,
            outcome_ibgp=WITHDRAW,
            json_key="clusterList",
            spec="RFC 7606 section 7.10; draft-uttaro-idr-bgp-oad",
        ),
        # -- AIGP (26), RFC 7311 section 4 ----------------------------------
        # AIGP_TRANSMIT_ALLOWED() (bgp_attr.h:694) ignores AIGP before any
        # validation for a BGP_PEER_EBGP peer without `neighbor X aigp`, so
        # length and value cases are meaningful only from iBGP and from the
        # OAD peer (which has `neighbor 10.0.0.4 aigp`). The flag case is
        # caught by bgp_attr_flag_invalid() before the handler, so it applies
        # to every sort.
        Case(
            "aigp-flag-trans",
            26,
            0xC0,
            "01000b0000000000000000000a",
            outcome=DISCARD,
            json_key="aigpMetric",
            spec="RFC 7311 section 4",
        ),
        Case(
            "aigp-tlv-unknown-type",
            26,
            0x80,
            "09000b0000000000000000000a",
            outcome=DISCARD,
            json_key="aigpMetric",
            spec="RFC 7311 section 4",
            skip_sorts=(EBGP,),
        ),
        Case(
            "aigp-tlv-len-not-11",
            26,
            0x80,
            "0100050000000000000000000a",
            outcome=DISCARD,
            json_key="aigpMetric",
            spec="RFC 7311 section 4",
            skip_sorts=(EBGP,),
        ),
        Case(
            "aigp-len-0",
            26,
            0x80,
            "",
            outcome=DISCARD,
            json_key="aigpMetric",
            spec="RFC 7311 section 4",
            skip_sorts=(EBGP,),
        ),
        # -- PREFIX_SID (40), RFC 8669 section 6 ----------------------------
        # "MUST ignore the received BGP Prefix-SID attribute and not advertise
        # it to other BGP peers ... equivalent to the 'Attribute discard'
        # action specified in [RFC7606]."
        Case(
            "prefix-sid-flag-nontrans",
            40,
            0x80,
            "010007000000000001",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 7606 section 3(c)",
        ),
        Case(
            "prefix-sid-tlv-overrun",
            40,
            0xC0,
            "0100ff000000",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 8669 section 6",
        ),
        Case(
            "prefix-sid-truncated-header",
            40,
            0xC0,
            "0100",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 8669 section 6",
        ),
        Case(
            "prefix-sid-bad-label-index",
            40,
            0xC0,
            "010000",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 8669 section 6",
        ),
        # -- ELC (28), draft-ietf-idr-elc section 3 -------------------------
        # See test_elc_propagation_to_r2()
        Case(
            "elc-len-0",
            ELC,
            0xC0,
            "",
            outcome=DISCARD,
            json_key=None,
            spec="draft-ietf-idr-elc section 3",
        ),
        Case(
            "elc-len-4-partial",
            ELC,
            0xE0,
            "00000001",
            outcome=DISCARD,
            json_key=None,
            spec="draft-ietf-idr-elc section 3",
        ),
        # -- LINK_STATE (29), RFC 9552 section 6.3.2 ------------------------
        Case(
            "link-state-flag-trans",
            29,
            0xC0,
            "0400000100",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 9552 section 6.3.2",
        ),
        Case(
            "link-state-tlv-overrun",
            29,
            0x80,
            "040000ff00",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 9552 section 6.3.2",
        ),
        Case(
            "link-state-truncated-tlv",
            29,
            0x80,
            "0400",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 9552 section 6.3.2",
        ),
        # -- NHC (39) -------------------------------------------------------
        Case(
            "nhc-bad-afi-safi",
            39,
            0xC0,
            "00ff010001000100",
            outcome=DISCARD,
            json_key=None,
            spec="FRR behaviour; draft, no RFC",
        ),
        Case(
            "nhc-tlv-overrun",
            39,
            0xC0,
            "0001010001ff00",
            outcome=DISCARD,
            json_key=None,
            spec="FRR behaviour; draft, no RFC",
        ),
        # Malformed NHC with the Partial bit
        Case(
            "nhc-bad-afi-partial",
            39,
            0xE0,
            "00ff01040a0000020002000c0a0000020a0000650a000066",
            outcome=DISCARD,
            json_key="nextNextHopNodes",
            spec="RFC 10093 section 2.4",
        ),
        Case(
            "nhc-tlv-overrun-partial",
            39,
            0xE0,
            "000101040a0000020002000c0a0000020a000065",
            outcome=DISCARD,
            json_key="nextNextHopNodes",
            spec="RFC 10093 section 2.4",
        ),
        # BGPID
        Case(
            "nhc-bgpid-len-4",
            39,
            0xC0,
            "000101040a000002000300040a000002",
            outcome=DISCARD,
            json_key="bgpId",
            spec="RFC 10093 section 3.4",
        ),
        Case(
            "nhc-bgpid-zero-id",
            39,
            0xC0,
            "000101040a00000200030008000000000000fde9",
            outcome=DISCARD,
            json_key="bgpId",
            spec="RFC 10093 section 3.4",
        ),
        # Malformed BGPID next to a valid NNHN
        Case(
            "nhc-bgpid-len-4-before-nnhn",
            39,
            0xC0,
            "000101040a000002000300040a0000020002000c0a0000020a0000650a000066",
            outcome=DISCARD,
            json_key="bgpId",
            json_kept={"nextNextHopNodes": ["10.0.0.101", "10.0.0.102"]},
            spec="RFC 10093 section 3.4",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        Case(
            "nhc-bgpid-len-4-after-nnhn",
            39,
            0xC0,
            "000101040a0000020002000c0a0000020a0000650a000066000300040a000002",
            outcome=DISCARD,
            json_key="bgpId",
            json_kept={"nextNextHopNodes": ["10.0.0.101", "10.0.0.102"]},
            spec="RFC 10093 section 3.4",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        Case(
            "nhc-bgpid-zero-id-before-nnhn",
            39,
            0xC0,
            "000101040a00000200030008000000000000fde9"
            "0002000c0a0000020a0000650a000066",
            outcome=DISCARD,
            json_key="bgpId",
            json_kept={"nextNextHopNodes": ["10.0.0.101", "10.0.0.102"]},
            spec="RFC 10093 section 3.4",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        # The same with the Partial bit
        Case(
            "nhc-bgpid-len-4-partial",
            39,
            0xE0,
            "000101040a000002000300040a0000020002000c0a0000020a0000650a000066",
            outcome=DISCARD,
            json_key="bgpId",
            json_kept={"nextNextHopNodes": ["10.0.0.101", "10.0.0.102"]},
            spec="RFC 10093 section 3.4",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        # Link-local next hop without a valid BGPID
        Case(
            "nhc-link-local-no-bgpid-partial",
            39,
            0xE0,
            "00010110fe800000000000000000000000000002"
            "0002000c0a0000020a0000650a000066",
            outcome=DISCARD,
            json_key="nextNextHopNodes",
            spec="RFC 10093 section 3.3.1",
        ),
        Case(
            "nhc-link-local-bgpid-len-4-partial",
            39,
            0xE0,
            "00010110fe800000000000000000000000000002"
            "000300040a0000020002000c0a0000020a0000650a000066",
            outcome=DISCARD,
            json_key="nextNextHopNodes",
            spec="RFC 10093 sections 3.3.1 and 3.4",
        ),
        # Only the first instance counts
        Case(
            "nhc-bgpid-len-4-then-valid",
            39,
            0xC0,
            "000101040a000002000300040a000002000300080a0000020000fde9",
            outcome=DISCARD,
            json_key="bgpId",
            spec="RFC 10093 section 3.4",
        ),
        # NNHN
        Case(
            "nhc-nnhn-len-4-before-bgpid",
            39,
            0xC0,
            "000101040a000002000200040a000002000300080a0000020000fde9",
            outcome=DISCARD,
            json_key="nextNextHopNodes",
            json_kept={"bgpId": "10.0.0.2", "bgpIdAs": 65001},
            spec="draft-ietf-idr-next-next-hop-nodes section 2.4",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        Case(
            "nhc-nnhn-len-10-before-bgpid",
            39,
            0xC0,
            "000101040a0000020002000a0a0000020a0000650a00000300080a0000020000fde9",
            outcome=DISCARD,
            json_key="nextNextHopNodes",
            json_kept={"bgpId": "10.0.0.2", "bgpIdAs": 65001},
            spec="draft-ietf-idr-next-next-hop-nodes section 2.4",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        Case(
            "nhc-nnhn-not-from-ebgp-peer",
            39,
            0xC0,
            "000101040a000002000200080a0000630a000065000300080a0000020000fde9",
            outcome=DISCARD,
            json_key="nextNextHopNodes",
            json_kept={"bgpId": "10.0.0.2", "bgpIdAs": 65001},
            spec="draft-ietf-idr-next-next-hop-nodes section 2.4",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        Case(
            "nhc-nnhn-duplicate",
            39,
            0xC0,
            "000101040a000002000200100a0000020a0000660a0000650a000066",
            outcome=DISCARD,
            json_key=None,
            json_kept={"nextNextHopNodes": ["10.0.0.101", "10.0.0.102"]},
            spec="draft-ietf-idr-next-next-hop-nodes section 2.4",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        # Next hop in the header
        Case(
            "nhc-other-next-hop",
            39,
            0xC0,
            "000101040a0000630002000c0a0000020a0000650a000066",
            outcome=DISCARD,
            json_key="nextNextHopNodes",
            spec="RFC 10093 section 2.3",
        ),
        Case(
            "nhc-unset-next-hop",
            39,
            0xC0,
            "00010104000000000002000c0a0000020a0000650a000066"
            "000300080a0000020000fde9",
            outcome=DISCARD,
            json_key="bgpId",
            json_kept={"nextNextHopNodes": ["10.0.0.101", "10.0.0.102"]},
            spec="RFC 10093 section 2.3",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        Case(
            "nhc-unset-next-hop-not-from-peer",
            39,
            0xC0,
            "00010104000000000002000c0a0000020a0000650a000066",
            outcome=DISCARD,
            json_key="nextNextHopNodes",
            spec="RFC 10093 section 2.3",
            skip_sorts=(EBGP, EBGP_OAD),
        ),
        # See test_unknown_characteristic_propagation_to_r2()
        Case(
            "nhc-unknown-tlv-ebgp",
            39,
            0xC0,
            "000101040a000002" + "{:04x}".format(NHC_MUST_NOT_REACH_R2) + "0001ff",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 10093 section 2.2",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        Case(
            "nhc-unknown-tlv-ibgp",
            39,
            0xC0,
            "000101040a000003" + "{:04x}".format(NHC_MUST_REACH_R2) + "0001ff",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 10093 section 2.2",
            skip_sorts=(EBGP, EBGP_OAD),
        ),
        # See test_partial_bit_sent_to_r2()
        Case(
            "nhc-bgpid-partial-ebgp",
            39,
            0xE0,
            "000101040a000002000300080a0000020000fde9",
            outcome=DISCARD,
            json_key=None,
            json_kept={"bgpId": "10.0.0.2", "bgpIdAs": 65001},
            spec="RFC 4271 section 5",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        Case(
            "nhc-bgpid-partial-ibgp",
            39,
            0xE0,
            "000101040a000003000300080a0000030000fde8",
            outcome=DISCARD,
            json_key=None,
            json_kept={"bgpId": "10.0.0.3", "bgpIdAs": 65000},
            spec="RFC 4271 section 5",
            skip_sorts=(EBGP, EBGP_OAD),
        ),
        # ELCv3
        Case(
            "nhc-elcv3-unlabeled",
            39,
            0xC0,
            "000101040a00000200010000",
            outcome=DISCARD,
            json_key="entropyLabelCapable",
            spec="draft-ietf-idr-elc section 2.3",
        ),
        Case(
            "nhc-elcv3-unlabeled-before-nnhn",
            39,
            0xC0,
            "000101040a000002000100000002000c0a0000020a0000650a000066",
            outcome=DISCARD,
            json_key="entropyLabelCapable",
            json_kept={"nextNextHopNodes": ["10.0.0.101", "10.0.0.102"]},
            spec="draft-ietf-idr-elc section 2.3",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        Case(
            "nhc-elcv3-len-1-before-nnhn",
            39,
            0xC0,
            "000101040a00000200010001000002000c0a0000020a0000650a000066",
            outcome=DISCARD,
            json_key="entropyLabelCapable",
            json_kept={"nextNextHopNodes": ["10.0.0.101", "10.0.0.102"]},
            spec="draft-ietf-idr-elc section 2.4",
            skip_sorts=(EBGP_OAD, IBGP),
        ),
        # -- Unknown attributes, RFC 7606 section 5.2 / RFC 4271 section 5 --
        Case(
            "unknown-fd-nontransitive",
            0xFD,
            0x80,
            "deadbeef",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 7606 section 5.2",
        ),
        Case(
            "unknown-fe-transitive",
            0xFE,
            0xC0,
            "deadbeef",
            outcome=DISCARD,
            json_key=None,
            spec="RFC 4271 section 5, optional transitive",
        ),
    ]
)

# Unknown non-transitive optional attributes must not be passed along.
MUST_NOT_REACH_R2 = ("unknown-fd-nontransitive",)

# Unknown transitive optional attributes MUST be passed along (RFC 4271
# section 5). Used as the positive control for the log-based check that backs
# MUST_NOT_REACH_R2: without it, "the attribute never showed up on r2" could
# equally mean "we are not looking at a working log".
MUST_REACH_R2 = ("unknown-fe-transitive",)
