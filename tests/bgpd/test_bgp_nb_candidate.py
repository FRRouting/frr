# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestBgpNbCandidate(frrtest.TestMultiOut):
    program = "./test_bgp_nb_candidate"


TestBgpNbCandidate.okfail("instance_key")
TestBgpNbCandidate.okfail("each_instance & evpn_underlay")
TestBgpNbCandidate.okfail("group_members & peer_sort")
TestBgpNbCandidate.okfail("enabled_afs")
TestBgpNbCandidate.okfail("assert_applied")
TestBgpNbCandidate.okfail("nb_transaction candidate_vs_running_and_swap")
TestBgpNbCandidate.okfail("af_presence")
TestBgpNbCandidate.okfail("when_gated")
