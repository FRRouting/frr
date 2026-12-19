// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Unit tests for bgpd/bgp_nb_candidate.c helpers.
 * Exercises each helper with:
 *  (a) object only in candidate
 *  (b) object only in running
 *  (c) both candidate and running
 *  (d) same-transaction swap
 */

#include <zebra.h>
#include <assert.h>
#include <stdio.h>

#include "lib/command.h"
#include "lib/debug.h"
#include "lib/filter.h"
#include "lib/frrevent.h"
#include "lib/if.h"
#include "lib/log.h"
#include "lib/northbound.h"
#include "lib/routemap.h"
#include "lib/routing_nb.h"
#include "lib/vrf.h"
#include "lib/yang.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_dump.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_nb.h"
#include "bgpd/bgp_nb_candidate.h"
#include "bgpd/bgp_network.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_filter_nb.h"
#include "bgpd/bgp_routemap_nb.h"
#include "bgpd/bgp_rpki_nb.h"
#include "bgpd/bgp_bmp_nb.h"
#ifdef ENABLE_BGP_VNC
#include "bgpd/bgp_vnc_nb.h"
#endif

struct event_loop *master;
struct zebra_privs_t bgpd_privs = {};

static const struct frr_yang_module_info *const test_yang_modules[] = {
	&frr_filter_info,	 &frr_interface_info,  &frr_route_map_info,
	&frr_vrf_info,		 &frr_routing_info,    &frr_bgp_info,
	&frr_bgp_route_map_info, &frr_bgp_filter_info, &frr_bgp_rpki_info,
#ifdef ENABLE_BGP_VNC
	&frr_bgp_vnc_info,
#endif
};

static int failed;

static bool check_cond(bool cond, const char *func, int line, const char *fmt, ...)
	__attribute__((format(printf, 4, 5)));

static bool check_cond(bool cond, const char *func, int line, const char *fmt, ...)
{
	va_list ap;

	if (cond)
		return true;

	fprintf(stderr, "FAIL (%s:%d): ", func, line);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	failed++;
	return false;
}

#define CHECK(cond, fmt, ...) check_cond((cond), __func__, __LINE__, fmt, ##__VA_ARGS__)

static struct lyd_node *new_tree(void)
{
	struct lyd_node *root = NULL;
	LY_ERR err;

	err = lyd_new_path(NULL, ly_native_ctx, "/frr-routing:routing", NULL, 0, &root);
	assert(err == LY_SUCCESS && root != NULL);
	return root;
}

static void add_path(struct lyd_node *root, const char *path, const char *val)
{
	LY_ERR err;

	err = lyd_new_path(root, ly_native_ctx, path, val, LYD_NEW_PATH_UPDATE, NULL);
	if (err != LY_SUCCESS) {
		fprintf(stderr, "lyd_new_path failed for %s = %s (err %d)\n", path,
			val ? val : "<null>", err);
		assert(err == LY_SUCCESS);
	}
}

static const char *bgp_path_typed(char *buf, size_t len, const char *type, const char *name,
				  const char *vrf, const char *suffix)
{
	snprintfrr(buf, len,
		   "/frr-routing:routing/control-plane-protocols/control-plane-protocol[type='%s'][name='%s'][vrf='%s']/frr-bgp:bgp%s",
		   type, name, vrf, suffix ? suffix : "");
	return buf;
}

static const char *bgp_path(char *buf, size_t len, const char *name, const char *vrf,
			    const char *suffix)
{
	return bgp_path_typed(buf, len, "frr-bgp:bgp", name, vrf, suffix);
}

static void add_bgp_instance(struct lyd_node *root, const char *name, const char *vrf,
			     const char *as, bool is_view)
{
	char p[XPATH_MAXLEN];
	const char *type = is_view ? "frr-bgp:bgp-view" : "frr-bgp:bgp";

	add_path(root, bgp_path_typed(p, sizeof(p), type, name, vrf, "/global/local-as"), as);
	if (is_view)
		add_path(root,
			 bgp_path_typed(p, sizeof(p), type, name, vrf,
					"/global/instance-type-view"),
			 "true");
}

/* --- instance key resolution --- */
static void test_instance_key(void)
{
	struct lyd_node *tree = new_tree();
	char p[XPATH_MAXLEN];
	const struct lyd_node *n;
	enum bgp_instance_type itype;
	const char *iname = NULL, *vrf = NULL;

	add_bgp_instance(tree, "default", "default", "65001", false);
	add_bgp_instance(tree, "vrf1", "vrf1", "65002", false);
	add_bgp_instance(tree, "myview", "default", "65003", true);
	add_bgp_instance(tree, "default", "default", "65004", true);
	add_bgp_instance(tree, "view", "view", "65005", false);

	/* Query from deep leaf under default */
	n = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default", "/global/local-as"));
	CHECK(bgp_nb_cand_instance_key(n, &itype, &iname, &vrf), "default key lookup failed");
	CHECK(itype == BGP_INSTANCE_TYPE_DEFAULT && iname == NULL && strmatch(vrf, "default"),
	      "default key mismatch");

	/* Query from VRF bgp node */
	n = yang_dnode_get(tree, bgp_path(p, sizeof(p), "vrf1", "vrf1", ""));
	CHECK(bgp_nb_cand_instance_key(n, &itype, &iname, &vrf), "vrf key lookup failed");
	CHECK(itype == BGP_INSTANCE_TYPE_VRF && strmatch(iname, "vrf1") && strmatch(vrf, "vrf1"),
	      "vrf key mismatch");

	/* Query from VIEW bgp node (type=frr-bgp:bgp-view, vrf=default) */
	n = yang_dnode_get(tree, bgp_path_typed(p, sizeof(p), "frr-bgp:bgp-view", "myview",
						"default", ""));
	CHECK(bgp_nb_cand_instance_key(n, &itype, &iname, &vrf), "view key lookup failed");
	CHECK(itype == BGP_INSTANCE_TYPE_VIEW && strmatch(iname, "myview") &&
		      strmatch(vrf, "default"),
	      "view key mismatch");

	/* Coexistence: "view default" uses bgp-view in default VRF alongside default BGP */
	n = yang_dnode_get(tree, bgp_path_typed(p, sizeof(p), "frr-bgp:bgp-view", "default",
						"default", ""));
	CHECK(bgp_nb_cand_instance_key(n, &itype, &iname, &vrf), "view default lookup failed");
	CHECK(itype == BGP_INSTANCE_TYPE_VIEW && strmatch(iname, "default") &&
		      strmatch(vrf, "default"),
	      "view default mismatch");

	/* Coexistence: a VRF literally named "view" does not collide with views */
	n = yang_dnode_get(tree, bgp_path(p, sizeof(p), "view", "view", ""));
	CHECK(bgp_nb_cand_instance_key(n, &itype, &iname, &vrf), "vrf 'view' lookup failed");
	CHECK(itype == BGP_INSTANCE_TYPE_VRF && strmatch(iname, "view") && strmatch(vrf, "view"),
	      "vrf 'view' mismatch");

	/* NULL safety */
	CHECK(!bgp_nb_cand_instance_key(NULL, &itype, &iname, &vrf), "NULL should fail");

	lyd_free_all(tree);
	printf("instance_key: OK\n");
}

/* --- each_instance & evpn_underlay --- */
struct count_ctx {
	int count;
	bool has_default;
	bool has_vrf1;
	bool has_vrf2;
};

static bool count_inst_cb(const struct lyd_node *bgp_dnode, void *arg)
{
	struct count_ctx *ctx = arg;
	enum bgp_instance_type itype;
	const char *iname = NULL;

	ctx->count++;
	if (bgp_nb_cand_instance_key(bgp_dnode, &itype, &iname, NULL)) {
		if (itype == BGP_INSTANCE_TYPE_DEFAULT)
			ctx->has_default = true;
		else if (iname && strmatch(iname, "vrf1"))
			ctx->has_vrf1 = true;
		else if (iname && strmatch(iname, "vrf2"))
			ctx->has_vrf2 = true;
	}
	return true;
}

static bool stop_after_one_cb(const struct lyd_node *bgp_dnode, void *arg)
{
	int *n = arg;

	(*n)++;
	return false;
}

static void test_each_and_evpn_underlay(void)
{
	struct lyd_node *tree = new_tree();
	char p[XPATH_MAXLEN];
	struct count_ctx cctx = {};
	int stop_n = 0;
	const struct lyd_node *underlay;
	enum bgp_instance_type itype;
	const char *iname = NULL;

	/* (a) Only in candidate tree (running_config empty) */
	add_bgp_instance(tree, "default", "default", "65001", false);
	add_bgp_instance(tree, "vrf1", "vrf1", "65002", false);
	CHECK(bgp_nb_cand_each_instance_in_tree(tree, count_inst_cb, &cctx),
	      "each_instance returned false");
	CHECK(cctx.count == 2 && cctx.has_default && cctx.has_vrf1, "expected 2 instances, got %d",
	      cctx.count);

	CHECK(!bgp_nb_cand_each_instance_in_tree(tree, stop_after_one_cb, &stop_n) && stop_n == 1,
	      "early stop failed");

	/* Without advertise-all-vni, underlay falls back to default */
	underlay = bgp_nb_cand_evpn_underlay(tree);
	CHECK(underlay != NULL && bgp_nb_cand_instance_key(underlay, &itype, &iname, NULL) &&
		      itype == BGP_INSTANCE_TYPE_DEFAULT,
	      "expected default as fallback EVPN underlay");
	CHECK(!bgp_nb_cand_evpn_enabled(underlay), "evpn should not be enabled");

	/* Enable advertise-all-vni on vrf1 -> vrf1 becomes underlay */
	add_path(tree,
		 bgp_path(p, sizeof(p), "vrf1", "vrf1",
			  "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:l2vpn-evpn']/l2vpn-evpn/advertise-all-vni"),
		 "true");
	underlay = bgp_nb_cand_evpn_underlay(tree);
	CHECK(underlay != NULL && bgp_nb_cand_instance_key(underlay, &itype, &iname, NULL) &&
		      itype == BGP_INSTANCE_TYPE_VRF && strmatch(iname, "vrf1"),
	      "expected vrf1 as EVPN underlay");
	CHECK(bgp_nb_cand_evpn_enabled(underlay), "vrf1 evpn should be enabled");

	/* (d) Swap: move advertise-all-vni to vrf2 and disable on vrf1 */
	add_bgp_instance(tree, "vrf2", "vrf2", "65003", false);
	add_path(tree,
		 bgp_path(p, sizeof(p), "vrf1", "vrf1",
			  "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:l2vpn-evpn']/l2vpn-evpn/advertise-all-vni"),
		 "false");
	add_path(tree,
		 bgp_path(p, sizeof(p), "vrf2", "vrf2",
			  "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:l2vpn-evpn']/l2vpn-evpn/advertise-all-vni"),
		 "true");
	underlay = bgp_nb_cand_evpn_underlay(tree);
	CHECK(underlay != NULL && bgp_nb_cand_instance_key(underlay, &itype, &iname, NULL) &&
		      itype == BGP_INSTANCE_TYPE_VRF && strmatch(iname, "vrf2"),
	      "expected vrf2 after swap");

	/* (b) Only in running_config when no transaction is active */
	struct nb_config *saved_running = running_config;
	struct nb_config fake_running = { .dnode = tree };

	running_config = &fake_running;
	memset(&cctx, 0, sizeof(cctx));
	CHECK(bgp_nb_cand_each_instance(count_inst_cb, &cctx) && cctx.count == 3 && cctx.has_vrf2,
	      "running fallback failed (count=%d)", cctx.count);
	underlay = bgp_nb_cand_evpn_underlay(NULL);
	CHECK(underlay != NULL && bgp_nb_cand_instance_key(underlay, &itype, &iname, NULL) &&
		      strmatch(iname, "vrf2"),
	      "running underlay fallback failed");
	running_config = saved_running;

	lyd_free_all(tree);
	printf("each_instance & evpn_underlay: OK\n");
}

/* --- group_members, peer_group, peer_sort --- */
static bool count_members_cb(const struct lyd_node *member, void *arg)
{
	int *cnt = arg;

	(*cnt)++;
	return true;
}

static void test_group_and_sort(void)
{
	struct lyd_node *tree = new_tree();
	char p[XPATH_MAXLEN];
	const struct lyd_node *g1, *g2, *n1, *n2, *n3, *n4, *n5;
	int cnt = 0;

	add_bgp_instance(tree, "default", "default", "65001", false);
	/* Confederation setup */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default", "/global/confederation/identifier"),
		 "100");
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default", "/global/confederation/member-as"),
		 "65002");

	/* Peer-group G1: remote-as external */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/peer-groups/peer-group[peer-group-name='G1']/neighbor-remote-as/remote-as-type"),
		 "external");
	/* Peer-group G2: untyped */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/peer-groups/peer-group[peer-group-name='G2']"),
		 NULL);

	/* n1: member of G1 inheriting external */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/neighbor[remote-address='10.0.0.1']/peer-group"),
		 "G1");
	/* n2: unnumbered member of G1 overriding to iBGP */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/unnumbered-neighbor[interface='eth0']/peer-group"),
		 "G1");
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/unnumbered-neighbor[interface='eth0']/neighbor-remote-as/remote-as-type"),
		 "internal");
	/* n3: confederation member-AS peer */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/neighbor[remote-address='10.0.0.3']/neighbor-remote-as/remote-as-type"),
		 "as-specified");
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/neighbor[remote-address='10.0.0.3']/neighbor-remote-as/remote-as"),
		 "65002");
	/* n4: remote-as auto in G2 */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/neighbor[remote-address='10.0.0.4']/peer-group"),
		 "G2");
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/neighbor[remote-address='10.0.0.4']/neighbor-remote-as/remote-as-type"),
		 "auto");
	/* n5: standalone iBGP via as-specified == local-as */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/neighbor[remote-address='10.0.0.5']/neighbor-remote-as/remote-as-type"),
		 "as-specified");
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/neighbor[remote-address='10.0.0.5']/neighbor-remote-as/remote-as"),
		 "65001");

	g1 = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default",
					   "/peer-groups/peer-group[peer-group-name='G1']"));
	g2 = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default",
					   "/peer-groups/peer-group[peer-group-name='G2']"));
	n1 = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default",
					   "/neighbors/neighbor[remote-address='10.0.0.1']"));
	n2 = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default",
					   "/neighbors/unnumbered-neighbor[interface='eth0']"));
	n3 = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default",
					   "/neighbors/neighbor[remote-address='10.0.0.3']"));
	n4 = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default",
					   "/neighbors/neighbor[remote-address='10.0.0.4']"));
	n5 = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default",
					   "/neighbors/neighbor[remote-address='10.0.0.5']"));

	CHECK(bgp_nb_cand_peer_group(n1) == g1, "n1 group mismatch");
	CHECK(bgp_nb_cand_peer_group(n2) == g1, "n2 group mismatch");
	CHECK(bgp_nb_cand_peer_group(n3) == NULL, "n3 should have no group");

	bgp_nb_cand_group_members(g1, count_members_cb, &cnt);
	CHECK(cnt == 2, "G1 should have 2 members, got %d", cnt);

	/* Sorts */
	CHECK(bgp_nb_cand_peer_sort(g1) == BGP_PEER_EBGP, "G1 sort");
	CHECK(bgp_nb_cand_peer_sort(n1) == BGP_PEER_EBGP, "n1 inherited sort");
	CHECK(bgp_nb_cand_peer_sort(n2) == BGP_PEER_IBGP, "n2 override sort");
	CHECK(bgp_nb_cand_peer_sort(n3) == BGP_PEER_CONFED, "n3 confed sort");
	CHECK(bgp_nb_cand_peer_sort(n4) == BGP_PEER_EBGP, "n4 auto sort");
	CHECK(bgp_nb_cand_peer_sort(g2) == BGP_PEER_INTERNAL, "G2 untyped w/ auto member sort");
	CHECK(bgp_nb_cand_peer_sort(n5) == BGP_PEER_IBGP, "n5 iBGP sort");

	/* Sorts with a proposed remote-as in place of the candidate's */
	{
		struct bgp_nb_cand_remote_as ras = { "as-specified", 65003 };

		CHECK(bgp_nb_cand_peer_sort_with(n5, &ras) == BGP_PEER_EBGP, "n5 to 65003");
		ras.as = 65002;
		CHECK(bgp_nb_cand_peer_sort_with(n5, &ras) == BGP_PEER_CONFED,
		      "n5 to confed member 65002");
		ras.as = 65001;
		CHECK(bgp_nb_cand_peer_sort_with(n1, &ras) == BGP_PEER_IBGP,
		      "n1 to its own local AS");
		CHECK(bgp_nb_cand_peer_sort_with(g1, &ras) == BGP_PEER_IBGP, "G1 to local AS");
		ras.type = "external";
		CHECK(bgp_nb_cand_peer_sort_with(n2, &ras) == BGP_PEER_EBGP, "n2 to external");
		ras.type = "internal";
		CHECK(bgp_nb_cand_peer_sort_with(n3, &ras) == BGP_PEER_IBGP, "n3 to internal");
		CHECK(bgp_nb_cand_peer_sort(n3) == BGP_PEER_CONFED, "n3 candidate unchanged");
	}

	/* Group member sort checks: G1 has one EBGP and one IBGP */
	CHECK(!bgp_nb_cand_group_members_match_sort(g1, BGP_PEER_EBGP, true),
	      "G1 members are not all EBGP");
	CHECK(!bgp_nb_cand_group_members_match_sort(g1, BGP_PEER_IBGP, false),
	      "G1 has an IBGP member");

	/* (d) Same-transaction swap: move n2 from G1 to G2 */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/unnumbered-neighbor[interface='eth0']/peer-group"),
		 "G2");
	CHECK(bgp_nb_cand_peer_group(n2) == g2, "n2 swap to G2 failed");
	CHECK(bgp_nb_cand_group_members_match_sort(g1, BGP_PEER_EBGP, true),
	      "G1 members should now all be EBGP");

	lyd_free_all(tree);
	printf("group_members & peer_sort: OK\n");
}

/* --- enabled_afs --- */
static void test_enabled_afs(void)
{
	struct lyd_node *tree = new_tree();
	char p[XPATH_MAXLEN];
	const struct lyd_node *n1, *n2, *g1;
	bool afs[AFI_MAX][SAFI_MAX];

	add_bgp_instance(tree, "default", "default", "65001", false);
	add_path(tree, bgp_path(p, sizeof(p), "default", "default", "/global/default-afi-safi"),
		 "ipv4-unicast");
	add_path(tree, bgp_path(p, sizeof(p), "default", "default", "/global/default-afi-safi"),
		 "ipv6-unicast");

	/* G1: explicitly disables ipv4-unicast, enables l2vpn-evpn */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/peer-groups/peer-group[peer-group-name='G1']/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']/enabled"),
		 "false");
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/peer-groups/peer-group[peer-group-name='G1']/afi-safis/afi-safi[afi-safi-name='frr-routing:l2vpn-evpn']/enabled"),
		 "true");

	/* n1: standalone neighbor (inherits defaults only) */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/neighbor[remote-address='10.0.0.1']/neighbor-remote-as/remote-as-type"),
		 "external");

	/* n2: member of G1, explicitly overrides ipv4-unicast back to true */
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/neighbor[remote-address='10.0.0.2']/peer-group"),
		 "G1");
	add_path(tree,
		 bgp_path(p, sizeof(p), "default", "default",
			  "/neighbors/neighbor[remote-address='10.0.0.2']/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']/enabled"),
		 "true");

	g1 = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default",
					   "/peer-groups/peer-group[peer-group-name='G1']"));
	n1 = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default",
					   "/neighbors/neighbor[remote-address='10.0.0.1']"));
	n2 = yang_dnode_get(tree, bgp_path(p, sizeof(p), "default", "default",
					   "/neighbors/neighbor[remote-address='10.0.0.2']"));

	bgp_nb_cand_enabled_afs(n1, afs);
	CHECK(afs[AFI_IP][SAFI_UNICAST] && afs[AFI_IP6][SAFI_UNICAST] && !afs[AFI_L2VPN][SAFI_EVPN],
	      "n1 default AFs mismatch");

	CHECK(!bgp_nb_cand_peer_af_enabled(g1, AFI_IP, SAFI_UNICAST), "G1 v4 should be disabled");
	CHECK(bgp_nb_cand_peer_af_enabled(g1, AFI_IP6, SAFI_UNICAST),
	      "G1 v6 should inherit default");
	CHECK(bgp_nb_cand_peer_af_enabled(g1, AFI_L2VPN, SAFI_EVPN), "G1 evpn should be enabled");

	bgp_nb_cand_enabled_afs(n2, afs);
	CHECK(afs[AFI_IP][SAFI_UNICAST] && afs[AFI_IP6][SAFI_UNICAST] && afs[AFI_L2VPN][SAFI_EVPN],
	      "n2 effective AFs mismatch");

	lyd_free_all(tree);
	printf("enabled_afs: OK\n");
}

/* --- bgp_nb_assert_applied --- */
static void test_assert_applied(void)
{
	int dummy = 1;

	CHECK(bgp_nb_assert_applied(&dummy, "dummy"), "non-NULL should pass");
	CHECK(!bgp_nb_assert_applied(NULL, "missing-obj"), "NULL should return false");
	printf("assert_applied: OK\n");
}

/* --- (c)/(d) Real NB transaction: candidate vs running & same-tx swap --- */
static void test_nb_transaction_candidate_vs_running(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	struct nb_config_cbs changes;
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	int ret;

	/* Commit default instance into running */
	add_bgp_instance(cand->dnode, "default", "default", "65001", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "default", "default", "/global/default-afi-safi"),
		 "ipv4-unicast");
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "seed default", NULL, errmsg, sizeof(errmsg));
	CHECK(ret == NB_OK, "commit default failed: %s", errmsg);

	/* Both candidate and running have default; add vrf1 only in candidate */
	add_bgp_instance(cand->dnode, "vrf1", "vrf1", "65002", false);
	struct count_ctx rctx = {}, cctx = {};

	bgp_nb_cand_each_instance(count_inst_cb, &rctx);
	bgp_nb_cand_each_instance_in_tree(cand->dnode, count_inst_cb, &cctx);
	CHECK(rctx.count == 1 && rctx.has_default && !rctx.has_vrf1,
	      "running should have 1 instance, got %d", rctx.count);
	CHECK(cctx.count == 2 && cctx.has_default && cctx.has_vrf1,
	      "candidate should have 2 instances, got %d", cctx.count);

	/* Same-transaction swap: delete default, commit vrf1 */
	struct lyd_node *dflt_cpp = yang_dnode_get(
		cand->dnode,
		"/frr-routing:routing/control-plane-protocols/control-plane-protocol[type='frr-bgp:bgp'][name='default'][vrf='default']");
	CHECK(dflt_cpp != NULL, "default cpp not found");
	if (dflt_cpp)
		lyd_free_tree(dflt_cpp);

	RB_INIT(nb_config_cbs, &changes);
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "swap default -> vrf1", NULL, errmsg, sizeof(errmsg));
	CHECK(ret == NB_OK, "swap commit failed: %s", errmsg);

	memset(&rctx, 0, sizeof(rctx));
	bgp_nb_cand_each_instance(count_inst_cb, &rctx);
	CHECK(rctx.count == 1 && !rctx.has_default && rctx.has_vrf1,
	      "after swap expected only vrf1, got count=%d", rctx.count);

	nb_config_free(cand);
	printf("nb_transaction candidate_vs_running_and_swap: OK\n");
}

/* --- presence AFI-SAFI containers --- */
#define AF_NBR "/neighbors/neighbor[remote-address='192.0.2.1']"
#define AF_ENTRY AF_NBR "/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']"
#define AF_CONT AF_ENTRY "/ipv4-unicast"
#define AF_RR AF_CONT "/route-reflector/route-reflector-client"
#define AF_PMAX AF_CONT "/prefix-limit/direction-list[direction='in']/max-prefixes"
#define AF_OPTS AF_CONT "/prefix-limit/direction-list[direction='in']/options"

static const char *const af_container_names[] = {
	"ipv4-unicast",
	"ipv6-unicast",
	"ipv4-labeled-unicast",
	"ipv6-labeled-unicast",
	"l3vpn-ipv4-unicast",
	"l3vpn-ipv6-unicast",
	"l3vpn-ipv4-multicast",
	"l3vpn-ipv6-multicast",
	"l2vpn-vpls",
	"l2vpn-evpn",
	"link-state",
	"ipv4-multicast",
	"ipv6-multicast",
	"ipv4-flowspec",
	"ipv6-flowspec",
	"ipv4-unreachability",
	"ipv6-unreachability",
};

static const char *aftest_rel(char *buf, size_t len, const char *suffix)
{
	return bgp_path(buf, len, "aftest", "aftest", suffix);
}

static struct peer *af_test_peer(void)
{
	struct bgp *bgp;
	union sockunion su;

	bgp = bgp_lookup_by_name("aftest");
	if (!bgp || str2sockunion("192.0.2.1", &su) < 0)
		return NULL;
	return peer_lookup(bgp, &su);
}

static char af_diff_op_node(const struct lyd_node *dnode, const char *name)
{
	const struct lyd_node *child;
	const struct lyd_meta *meta;
	char op;

	if (dnode->schema && strmatch(dnode->schema->name, name)) {
		LY_LIST_FOR (dnode->meta, meta) {
			if (strcmp(meta->name, "operation") || !meta->annotation ||
			    !meta->annotation->module ||
			    strcmp(meta->annotation->module->name, "yang"))
				continue;
			return lyd_get_meta_value(meta)[0];
		}
	}

	LY_LIST_FOR (lyd_child(dnode), child) {
		op = af_diff_op_node(child, name);
		if (op)
			return op;
	}
	return 0;
}

static char af_diff_op(struct nb_config *cand, const char *name)
{
	struct lyd_node *diff = NULL;
	struct lyd_node *root;
	char op = 0;

	if (lyd_diff_siblings(running_config->dnode, cand->dnode, LYD_DIFF_DEFAULTS, &diff))
		return 0;
	LY_LIST_FOR (diff, root) {
		op = af_diff_op_node(root, name);
		if (op)
			break;
	}
	lyd_free_all(diff);
	return op;
}

static bool af_rr_set(const struct peer *peer)
{
	return peer && CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_REFLECTOR_CLIENT);
}

static int af_commit(struct nb_config *cand, const char *comment)
{
	char errmsg[BUFSIZ] = {};
	int ret;

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  comment, NULL, errmsg, sizeof(errmsg));
	if (ret != NB_OK)
		fprintf(stderr, "commit '%s' failed: %s\n", comment, errmsg);
	return ret;
}

static void test_af_presence(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	struct peer *peer;
	struct lyd_node *leaf;
	char p[XPATH_MAXLEN];
	char errmsg[BUFSIZ] = {};
	char schema[XPATH_MAXLEN];
	unsigned int i;
	const char *base = "/frr-routing:routing/control-plane-protocols/"
			    "control-plane-protocol/frr-bgp:bgp/neighbors/neighbor/afi-safis/afi-safi/";

	for (i = 0; i < array_size(af_container_names); i++) {
		const struct lysc_node *snode;

		snprintfrr(schema, sizeof(schema), "%s%s", base, af_container_names[i]);
		snode = lys_find_path(ly_native_ctx, NULL, schema, 0);
		if (!CHECK(snode && CHECK_FLAG(snode->flags, LYS_PRESENCE),
			   "%s is not a presence container", af_container_names[i]))
			goto out;
	}

	add_bgp_instance(cand->dnode, "aftest", "aftest", "65010", false);
	add_path(cand->dnode, aftest_rel(p, sizeof(p), AF_NBR "/neighbor-remote-as/remote-as-type"),
		 "internal");
	add_path(cand->dnode, aftest_rel(p, sizeof(p), AF_ENTRY "/enabled"), "true");
	if (!CHECK(nb_candidate_validate_yang(cand, true, errmsg, sizeof(errmsg)) == NB_OK,
		   "validate without AF child failed: %s", errmsg))
		goto out;
	if (!CHECK(!yang_dnode_exists(cand->dnode, aftest_rel(p, sizeof(p), AF_CONT)),
		   "ipv4-unicast was created without a configured child"))
		goto out;

	add_path(cand->dnode, aftest_rel(p, sizeof(p), AF_RR), "true");
	add_path(cand->dnode, aftest_rel(p, sizeof(p), AF_PMAX), "50");
	if (!CHECK(af_commit(cand, "set route-reflector-client") == NB_OK, "initial commit failed"))
		goto out;

	peer = af_test_peer();
	if (!CHECK(af_rr_set(peer), "route-reflector-client was not set"))
		goto out;
	if (!CHECK(peer->pmax[AFI_IP][SAFI_UNICAST] == 50, "prefix limit was not set"))
		goto out;
	if (!CHECK(peer->afc[AFI_IP][SAFI_UNICAST], "family was not activated"))
		goto out;
	if (!CHECK(!yang_dnode_exists(running_config->dnode, aftest_rel(p, sizeof(p), AF_OPTS)),
		   "inbound prefix-limit materialized options"))
		goto out;

	/* Modify to the schema default. Diff stays a leaf replace. */
	leaf = yang_dnode_get(cand->dnode, aftest_rel(p, sizeof(p), AF_RR));
	if (!CHECK(leaf != NULL, "rr leaf missing before modify"))
		goto out;
	yang_dnode_change_leaf(leaf, "false");
	if (!CHECK(nb_candidate_validate_yang(cand, true, errmsg, sizeof(errmsg)) == NB_OK,
		   "validate modify failed: %s", errmsg))
		goto out;
	if (!CHECK(af_diff_op(cand, "route-reflector-client") == 'r',
		   "modify-to-false diff is not a leaf replace"))
		goto out;
	if (!CHECK(af_diff_op(cand, "ipv4-unicast") != 'd',
		   "modify-to-false deleted the presence container"))
		goto out;
	if (!CHECK(af_commit(cand, "clear route-reflector-client") == NB_OK, "clear commit failed"))
		goto out;
	peer = af_test_peer();
	if (!CHECK(peer && !af_rr_set(peer), "modify to false left the flag set"))
		goto out;
	if (!CHECK(peer->pmax[AFI_IP][SAFI_UNICAST] == 50, "modify to false cleared prefix limit"))
		goto out;

	leaf = yang_dnode_get(cand->dnode, aftest_rel(p, sizeof(p), AF_RR));
	if (!CHECK(leaf != NULL, "rr leaf missing before re-set"))
		goto out;
	yang_dnode_change_leaf(leaf, "true");
	if (!CHECK(af_commit(cand, "set route-reflector-client again") == NB_OK, "re-set failed"))
		goto out;
	if (!CHECK(af_rr_set(af_test_peer()), "re-set did not set the flag"))
		goto out;

	/* NB_OP_DESTROY of the leaf recreates the default and clears the flag. */
	leaf = yang_dnode_get(cand->dnode, aftest_rel(p, sizeof(p), AF_RR));
	if (!CHECK(leaf != NULL, "rr leaf missing before destroy"))
		goto out;
	lyd_free_tree(leaf);
	if (!CHECK(nb_candidate_validate_yang(cand, true, errmsg, sizeof(errmsg)) == NB_OK,
		   "validate leaf destroy failed: %s", errmsg))
		goto out;
	if (!CHECK(af_diff_op(cand, "route-reflector-client") == 'r',
		   "leaf destroy diff is not a replace"))
		goto out;
	if (!CHECK(af_commit(cand, "destroy route-reflector-client") == NB_OK,
		   "leaf destroy commit failed"))
		goto out;
	peer = af_test_peer();
	if (!CHECK(peer && !af_rr_set(peer), "leaf destroy left the flag set"))
		goto out;

	leaf = yang_dnode_get(cand->dnode, aftest_rel(p, sizeof(p), AF_RR));
	if (!CHECK(leaf != NULL, "rr leaf missing after implicit default"))
		goto out;
	yang_dnode_change_leaf(leaf, "true");
	if (!CHECK(af_commit(cand, "set route-reflector-client for container delete") == NB_OK,
		   "pre-container-delete commit failed"))
		goto out;

	/* Delete the container. The afi-safi entry, and the prefix limit, stay. */
	leaf = yang_dnode_get(cand->dnode, aftest_rel(p, sizeof(p), AF_CONT));
	if (!CHECK(leaf != NULL, "ipv4-unicast container missing"))
		goto out;
	lyd_free_tree(leaf);
	if (!CHECK(af_diff_op(cand, "ipv4-unicast") == 'd', "container delete diff is not a delete"))
		goto out;
	if (!CHECK(af_commit(cand, "delete ipv4-unicast") == NB_OK, "container delete failed"))
		goto out;
	peer = af_test_peer();
	if (!CHECK(peer && !af_rr_set(peer), "container delete left the flag set"))
		goto out;
	if (!CHECK(peer->pmax[AFI_IP][SAFI_UNICAST] == 0, "container delete left the prefix limit"))
		goto out;
	if (!CHECK(peer->afc[AFI_IP][SAFI_UNICAST], "container delete deactivated the family"))
		goto out;
	if (!CHECK(yang_dnode_exists(running_config->dnode, aftest_rel(p, sizeof(p), AF_ENTRY)),
		   "afi-safi entry was removed with the container"))
		goto out;
	if (!CHECK(!yang_dnode_exists(running_config->dnode, aftest_rel(p, sizeof(p), AF_CONT)),
		   "presence container survived deletion"))
		goto out;

	/* Deleting the neighbor deactivates the family by removing the peer. */
	add_path(cand->dnode, aftest_rel(p, sizeof(p), AF_RR), "true");
	add_path(cand->dnode, aftest_rel(p, sizeof(p), AF_PMAX), "50");
	if (!CHECK(af_commit(cand, "restore knobs before neighbor delete") == NB_OK,
		   "restore commit failed"))
		goto out;
	if (!CHECK(af_rr_set(af_test_peer()), "restore did not set the flag"))
		goto out;
	leaf = yang_dnode_get(cand->dnode, aftest_rel(p, sizeof(p), AF_NBR));
	if (!CHECK(leaf != NULL, "neighbor missing"))
		goto out;
	lyd_free_tree(leaf);
	if (!CHECK(af_commit(cand, "delete neighbor") == NB_OK, "neighbor delete failed"))
		goto out;
	if (!CHECK(af_test_peer() == NULL, "neighbor delete left the peer"))
		goto out;

	printf("af_presence: OK\n");
out:
	nb_config_free(cand);
}

#undef AF_NBR
#undef AF_ENTRY
#undef AF_CONT
#undef AF_RR
#undef AF_PMAX
#undef AF_OPTS

/* when-gated leaves keep their effective value in code, not in a schema default. */
static void test_when_gated(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	struct bgp *bgp;
	struct lyd_node *leaf;
	bool relax, as_set_on;
	const struct lysc_node *snode;
	char p[XPATH_MAXLEN];
	char errmsg[BUFSIZ] = {};
	const char *opt =
		"/frr-routing:routing/control-plane-protocols/control-plane-protocol/"
		"frr-bgp:bgp/neighbors/neighbor/afi-safis/afi-safi/ipv4-unicast/"
		"prefix-limit/direction-list/options";
	const char *tcp =
		"/frr-vrf:lib/vrf/frr-bgp-rpki:bgp-rpki/rpki-cache-server/cache-list/transport/tcp";
	const char *ssh =
		"/frr-vrf:lib/vrf/frr-bgp-rpki:bgp-rpki/rpki-cache-server/cache-list/transport/ssh";
	const char *as_set = "/global/route-selection-options/multi-path-as-set";

	snode = lys_find_path(ly_native_ctx, NULL, opt, 0);
	if (!CHECK(snode && CHECK_FLAG(snode->flags, LYS_PRESENCE),
		   "prefix-limit options is not presence"))
		goto out;
	snode = lys_find_path(ly_native_ctx, NULL, tcp, 0);
	if (!CHECK(snode && CHECK_FLAG(snode->flags, LYS_PRESENCE), "rpki tcp is not presence"))
		goto out;
	snode = lys_find_path(ly_native_ctx, NULL, ssh, 0);
	if (!CHECK(snode && CHECK_FLAG(snode->flags, LYS_PRESENCE), "rpki ssh is not presence"))
		goto out;

	add_bgp_instance(cand->dnode, "whentest", "whentest", "65011", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "whentest", "whentest",
			  "/global/route-selection-options/allow-multiple-as"),
		 "true");
	if (!CHECK(nb_candidate_validate_yang(cand, true, errmsg, sizeof(errmsg)) == NB_OK,
		   "validate allow-multiple-as failed: %s", errmsg))
		goto out;
	if (!CHECK(!yang_dnode_exists(cand->dnode, bgp_path(p, sizeof(p), "whentest", "whentest",
							   as_set)),
		   "multi-path-as-set was materialized"))
		goto out;
	if (!CHECK(af_commit(cand, "allow-multiple-as") == NB_OK, "allow-multiple-as commit failed"))
		goto out;

	bgp = bgp_lookup_by_name("whentest");
	relax = bgp && CHECK_FLAG(bgp->flags, BGP_FLAG_ASPATH_MULTIPATH_RELAX);
	as_set_on = bgp && CHECK_FLAG(bgp->flags, BGP_FLAG_MULTIPATH_RELAX_AS_SET);
	if (!CHECK(relax && !as_set_on, "allow-multiple-as did not leave as-set clear"))
		goto out;

	add_path(cand->dnode, bgp_path(p, sizeof(p), "whentest", "whentest", as_set), "true");
	if (!CHECK(af_commit(cand, "multi-path-as-set") == NB_OK, "as-set commit failed"))
		goto out;
	bgp = bgp_lookup_by_name("whentest");
	as_set_on = bgp && CHECK_FLAG(bgp->flags, BGP_FLAG_MULTIPATH_RELAX_AS_SET);
	if (!CHECK(as_set_on, "as-set was not set"))
		goto out;

	leaf = yang_dnode_get(cand->dnode, bgp_path(p, sizeof(p), "whentest", "whentest", as_set));
	if (!CHECK(leaf != NULL, "as-set leaf missing"))
		goto out;
	lyd_free_tree(leaf);
	if (!CHECK(af_commit(cand, "destroy multi-path-as-set") == NB_OK, "as-set destroy failed"))
		goto out;
	bgp = bgp_lookup_by_name("whentest");
	relax = bgp && CHECK_FLAG(bgp->flags, BGP_FLAG_ASPATH_MULTIPATH_RELAX);
	as_set_on = bgp && CHECK_FLAG(bgp->flags, BGP_FLAG_MULTIPATH_RELAX_AS_SET);
	if (!CHECK(relax && !as_set_on, "destroying as-set left the flag set"))
		goto out;

	printf("when_gated: OK\n");
out:
	nb_config_free(cand);
}

/* Deleting a global afi-safi entry has to reset the settings it carried. */
static void test_global_afi_safi_delete(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	struct bgp *bgp;
	struct lyd_node *node;
	char p[XPATH_MAXLEN];
	const char *af = "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv6-unicast']";
	char sfx[XPATH_MAXLEN];

	add_bgp_instance(cand->dnode, "gafdel", "gafdel", "65020", false);
	snprintfrr(sfx, sizeof(sfx), "%s/ipv6-unicast/prefer-global", af);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "gafdel", "gafdel", sfx), "true");
	if (!CHECK(af_commit(cand, "set global prefer-global") == NB_OK, "set commit failed"))
		goto out;

	bgp = bgp_lookup_by_name("gafdel");
	if (!CHECK(bgp && bgp->nexthop_prefer_global[AFI_IP6][SAFI_UNICAST],
		   "prefer-global was not applied"))
		goto out;

	snprintfrr(sfx, sizeof(sfx), "%s", af);
	node = yang_dnode_get(cand->dnode, bgp_path(p, sizeof(p), "gafdel", "gafdel", sfx));
	if (!CHECK(node != NULL, "global afi-safi entry missing"))
		goto out;
	lyd_free_tree(node);
	if (!CHECK(af_commit(cand, "delete global afi-safi") == NB_OK, "delete commit failed"))
		goto out;

	bgp = bgp_lookup_by_name("gafdel");
	if (!CHECK(bgp && !bgp->nexthop_prefer_global[AFI_IP6][SAFI_UNICAST],
		   "deleting the global afi-safi left prefer-global set"))
		goto out;

	printf("global_afi_safi_delete: OK\n");
out:
	nb_config_free(cand);
}

/* Deleting a peer AF container with an ORF setting clears it and stays safe. */
static void test_af_container_orf_delete(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	struct bgp *bgp;
	struct peer *peer;
	struct lyd_node *node;
	union sockunion su;
	char p[XPATH_MAXLEN];
	const char *nbr = "/neighbors/neighbor[remote-address='192.0.2.9']";
	const char *af = "/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']";
	char sfx[XPATH_MAXLEN];

	add_bgp_instance(cand->dnode, "orftest", "orftest", "65021", false);
	snprintfrr(sfx, sizeof(sfx), "%s/neighbor-remote-as/remote-as-type", nbr);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "orftest", "orftest", sfx), "internal");
	snprintfrr(sfx, sizeof(sfx), "%s%s/enabled", nbr, af);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "orftest", "orftest", sfx), "true");
	snprintfrr(sfx, sizeof(sfx), "%s%s/ipv4-unicast/orf-capability/orf-send", nbr, af);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "orftest", "orftest", sfx), "true");
	if (!CHECK(af_commit(cand, "set orf-send") == NB_OK, "orf-send commit failed"))
		goto out;

	bgp = bgp_lookup_by_name("orftest");
	if (!CHECK(bgp && str2sockunion("192.0.2.9", &su) == 0, "orftest lookup failed"))
		goto out;
	peer = peer_lookup(bgp, &su);
	if (!CHECK(peer && CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST], PEER_FLAG_ORF_PREFIX_SM),
		   "orf-send was not applied"))
		goto out;

	snprintfrr(sfx, sizeof(sfx), "%s%s/ipv4-unicast", nbr, af);
	node = yang_dnode_get(cand->dnode, bgp_path(p, sizeof(p), "orftest", "orftest", sfx));
	if (!CHECK(node != NULL, "ipv4-unicast container missing"))
		goto out;
	lyd_free_tree(node);
	if (!CHECK(af_commit(cand, "delete ipv4-unicast with orf") == NB_OK,
		   "container delete failed"))
		goto out;

	peer = peer_lookup(bgp, &su);
	if (!CHECK(peer && !CHECK_FLAG(peer->af_flags[AFI_IP][SAFI_UNICAST],
				       PEER_FLAG_ORF_PREFIX_SM),
		   "container delete left orf-send set"))
		goto out;

	printf("af_container_orf_delete: OK\n");
out:
	nb_config_free(cand);
}

/* Removing the FIB-pending delay while the knob stays on restores 1000 ms. */
static void test_suppress_fib_delay_destroy(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	struct bgp *bgp;
	struct lyd_node *node;
	char p[XPATH_MAXLEN];

	add_bgp_instance(cand->dnode, "sfptest", "sfptest", "65022", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "sfptest", "sfptest", "/global/suppress-fib-pending"),
		 "true");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "sfptest", "sfptest", "/global/suppress-fib-pending-delay"),
		 "500");
	if (!CHECK(af_commit(cand, "suppress-fib-pending 500") == NB_OK, "set commit failed"))
		goto out;

	bgp = bgp_lookup_by_name("sfptest");
	if (!CHECK(bgp && bgp->suppress_fib_adv_delay == 500, "delay 500 was not applied"))
		goto out;

	node = yang_dnode_get(cand->dnode, bgp_path(p, sizeof(p), "sfptest", "sfptest",
						    "/global/suppress-fib-pending-delay"));
	if (!CHECK(node != NULL, "delay leaf missing"))
		goto out;
	lyd_free_tree(node);
	if (!CHECK(af_commit(cand, "drop delay") == NB_OK, "delay destroy commit failed"))
		goto out;

	bgp = bgp_lookup_by_name("sfptest");
	if (!CHECK(bgp && CHECK_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_FIB_PENDING),
		   "dropping the delay cleared suppress-fib-pending"))
		goto out;
	if (!CHECK(bgp->suppress_fib_adv_delay == BGP_DEFAULT_SUPPRESS_FIB_ADV_DELAY,
		   "delay stayed at %u after destroy", bgp->suppress_fib_adv_delay))
		goto out;

	printf("suppress_fib_delay_destroy: OK\n");
out:
	nb_config_free(cand);
}

/* A new instance with conflicting VPN and VRF-to-VRF allowas-in is rejected. */
static void test_allowas_in_import_conflict(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	char sfx[XPATH_MAXLEN];
	const char *vpn = "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']"
			  "/ipv4-unicast/vpn-config";
	int ret;

	add_bgp_instance(cand->dnode, "aitest", "aitest", "65023", false);
	snprintfrr(sfx, sizeof(sfx), "%s/allowas-in-import", vpn);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "aitest", "aitest", sfx), "true");
	snprintfrr(sfx, sizeof(sfx), "%s/vrf-allowas-in-import", vpn);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "aitest", "aitest", sfx), "true");

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "conflicting allowas-in", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret != NB_OK, "conflicting allowas-in was accepted on a new instance"))
		goto out;
	if (!CHECK(bgp_lookup_by_name("aitest") == NULL, "rejected commit created the instance"))
		goto out;

	printf("allowas_in_import_conflict: OK\n");
out:
	nb_config_free(cand);
}

/*
 * Classic "neighbor IFNAME interface" creates the peer before remote-as or a
 * peer-group follows, and saved configs rely on it, so an unnumbered neighbor
 * must validate without either.
 */
static void test_unnumbered_bare_interface(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];

	add_bgp_instance(cand->dnode, "unntest", "unntest", "65024", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "unntest", "unntest",
			  "/neighbors/unnumbered-neighbor[interface='eth9']/v6only"),
		 "true");
	if (!CHECK(nb_candidate_validate_yang(cand, true, errmsg, sizeof(errmsg)) == NB_OK,
		   "bare unnumbered-neighbor failed validation: %s", errmsg))
		goto out;

	printf("unnumbered_bare_interface: OK\n");
out:
	nb_config_free(cand);
}

static const char *v4_vpn = "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']"
			    "/ipv4-unicast/vpn-config";

static const char *v4_net = "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']"
			    "/ipv4-unicast/network-config[prefix='10.1.0.0/16']";

/* export vpn on blue while red imports blue is a valid candidate. */
static void test_v2v_cross_instance_ok(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	char sfx[XPATH_MAXLEN];
	int ret;

	add_bgp_instance(cand->dnode, "blue", "blue", "65000", false);
	add_bgp_instance(cand->dnode, "red", "red", "65000", false);
	snprintfrr(sfx, sizeof(sfx), "%s/rd", v4_vpn);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "blue", "blue", sfx), "65000:2");
	snprintfrr(sfx, sizeof(sfx), "%s/export-rt-list", v4_vpn);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "blue", "blue", sfx), "65000:2");
	snprintfrr(sfx, sizeof(sfx), "%s/import-rt-list", v4_vpn);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "blue", "blue", sfx), "65000:2");
	snprintfrr(sfx, sizeof(sfx), "%s/export-vpn", v4_vpn);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "blue", "blue", sfx), "true");
	snprintfrr(sfx, sizeof(sfx), "%s/import-vrf-list[vrf='blue']/vrf", v4_vpn);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "red", "red", sfx), "blue");

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "v2v cross instance", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "export vpn plus import vrf from another VRF failed: %s", errmsg))
		goto out;

	printf("v2v_cross_instance: OK\n");
out:
	nb_config_free(cand);
}

/* import vrf and export vpn on the same address-family stay illegal. */
static void test_v2v_same_instance_rejected(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	char sfx[XPATH_MAXLEN];
	int ret;

	add_bgp_instance(cand->dnode, "sametest", "sametest", "65011", false);
	snprintfrr(sfx, sizeof(sfx), "%s/export-vpn", v4_vpn);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "sametest", "sametest", sfx), "true");
	snprintfrr(sfx, sizeof(sfx), "%s/import-vrf-list[vrf='other']/vrf", v4_vpn);
	add_path(cand->dnode, bgp_path(p, sizeof(p), "sametest", "sametest", sfx), "other");

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "v2v same instance", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_ERR_VALIDATION, "same-instance import vrf and export vpn returned %d (%s)",
		   ret, errmsg))
		goto out;
	if (!CHECK(bgp_lookup_by_name("sametest") == NULL, "rejected commit created sametest"))
		goto out;

	printf("v2v_same_instance: OK\n");
out:
	nb_config_free(cand);
}

static void test_batched_peer_group_and_label(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	const struct lyd_node *leaf;
	struct lyd_node *gone;
	int ret;

	add_bgp_instance(cand->dnode, "pgtest", "pgtest", "65100", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "pgtest", "pgtest",
			  "/peer-groups/peer-group[peer-group-name='PGA']/neighbor-remote-as/remote-as-type"),
		 "external");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "pgtest", "pgtest",
			  "/peer-groups/peer-group[peer-group-name='PGB']/neighbor-remote-as/remote-as-type"),
		 "external");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "pgtest", "pgtest",
			  "/neighbors/neighbor[remote-address='10.0.0.2']/peer-group"),
		 "PGA");
	add_path(cand->dnode, bgp_path(p, sizeof(p), "pgtest", "pgtest", v4_net), NULL);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "pgtest", "pgtest", "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']/ipv4-unicast/network-config[prefix='10.1.0.0/16']/label-index"),
		 "5");

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "seed pg and label", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "seed peer-group and label-index failed: %s", errmsg))
		goto out;

	/* Delete and recreate in one candidate: the diff is a value replace. */
	gone = yang_dnode_get(cand->dnode,
			      bgp_path(p, sizeof(p), "pgtest", "pgtest",
				       "/neighbors/neighbor[remote-address='10.0.0.2']"));
	if (!CHECK(gone != NULL, "seeded neighbor missing"))
		goto out;
	lyd_free_tree(gone);
	gone = yang_dnode_get(cand->dnode, bgp_path(p, sizeof(p), "pgtest", "pgtest", v4_net));
	if (!CHECK(gone != NULL, "seeded network missing"))
		goto out;
	lyd_free_tree(gone);

	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "pgtest", "pgtest",
			  "/neighbors/neighbor[remote-address='10.0.0.2']/peer-group"),
		 "PGB");
	add_path(cand->dnode, bgp_path(p, sizeof(p), "pgtest", "pgtest", v4_net), NULL);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "pgtest", "pgtest", "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']/ipv4-unicast/network-config[prefix='10.1.0.0/16']/label-index"),
		 "7");

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "replace pg and label", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "batched peer-group and label-index replace failed: %s", errmsg))
		goto out;

	leaf = yang_dnode_get(running_config->dnode,
			      bgp_path(p, sizeof(p), "pgtest", "pgtest",
				       "/neighbors/neighbor[remote-address='10.0.0.2']/peer-group"));
	if (!CHECK(leaf && strmatch(yang_dnode_get_string(leaf, NULL), "PGB"),
		   "running peer-group is not PGB"))
		goto out;
	leaf = yang_dnode_get(running_config->dnode,
			      bgp_path(p, sizeof(p), "pgtest", "pgtest",
				       "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']/ipv4-unicast/network-config[prefix='10.1.0.0/16']/label-index"));
	if (!CHECK(leaf && yang_dnode_get_uint32(leaf, NULL) == 7, "running label-index is not 7"))
		goto out;
	{
		struct bgp *bgp = bgp_lookup_by_name("pgtest");
		union sockunion su;
		struct peer *peer;
		struct prefix pfx;
		struct bgp_dest *dest;
		struct bgp_static *bgp_static;

		if (!CHECK(bgp != NULL, "pgtest instance missing after replace"))
			goto out;
		str2sockunion("10.0.0.2", &su);
		peer = peer_lookup(bgp, &su);
		if (!CHECK(peer && peer->group && strmatch(peer->group->name, "PGB"),
			   "peer runtime group is not PGB"))
			goto out;
		str2prefix("10.1.0.0/16", &pfx);
		dest = bgp_node_lookup(bgp->static_routes[AFI_IP][SAFI_UNICAST], &pfx);
		bgp_static = dest ? bgp_dest_get_bgp_static_info(dest) : NULL;
		if (!CHECK(bgp_static && bgp_static->label_index == 7,
			   "runtime label-index is not 7")) {
			if (dest)
				bgp_dest_unlock_node(dest);
			goto out;
		}
		bgp_dest_unlock_node(dest);
	}

	/* Leaf edit only, no delete. The validator must accept this too. */
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "pgtest", "pgtest",
			  "/neighbors/neighbor[remote-address='10.0.0.2']/peer-group"),
		 "PGA");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "pgtest", "pgtest", "/global/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']/ipv4-unicast/network-config[prefix='10.1.0.0/16']/label-index"),
		 "9");
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "leaf replace pg and label", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "in-place peer-group and label-index change failed: %s", errmsg))
		goto out;
	{
		struct bgp *bgp = bgp_lookup_by_name("pgtest");
		union sockunion su;
		struct peer *peer;
		struct prefix pfx;
		struct bgp_dest *dest;
		struct bgp_static *bgp_static;

		str2sockunion("10.0.0.2", &su);
		peer = bgp ? peer_lookup(bgp, &su) : NULL;
		if (!CHECK(peer && peer->group && strmatch(peer->group->name, "PGA"),
			   "in-place peer-group change did not apply"))
			goto out;
		str2prefix("10.1.0.0/16", &pfx);
		dest = bgp ? bgp_node_lookup(bgp->static_routes[AFI_IP][SAFI_UNICAST], &pfx) : NULL;
		bgp_static = dest ? bgp_dest_get_bgp_static_info(dest) : NULL;
		if (!CHECK(bgp_static && bgp_static->label_index == 9,
			   "in-place label-index change did not apply")) {
			if (dest)
				bgp_dest_unlock_node(dest);
			goto out;
		}
		bgp_dest_unlock_node(dest);
	}

	printf("batched_peer_group_and_label: OK\n");
out:
	nb_config_free(cand);
}

static struct peer *test_lookup_peer(const char *inst, const char *addr)
{
	struct bgp *bgp = bgp_lookup_by_name(inst);
	union sockunion su;

	if (!bgp || str2sockunion(addr, &su) < 0)
		return NULL;
	return peer_lookup(bgp, &su);
}

/* ip-transparent may stay set after update-source is removed. */
static void test_update_source_destroy_keeps_transparent(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	struct nb_config *bad;
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	struct lyd_node *gone;
	const struct lyd_node *leaf;
	int ret;

	add_bgp_instance(cand->dnode, "ustest", "ustest", "65200", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "ustest", "ustest",
			  "/neighbors/neighbor[remote-address='10.4.0.1']/neighbor-remote-as/remote-as-type"),
		 "external");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "ustest", "ustest",
			  "/neighbors/neighbor[remote-address='10.4.0.1']/update-source/ip"),
		 "10.4.0.2");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "ustest", "ustest",
			  "/neighbors/neighbor[remote-address='10.4.0.1']/ip-transparent"),
		 "true");

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "seed update-source", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "update-source plus ip-transparent failed: %s", errmsg))
		goto out;

	gone = yang_dnode_get(cand->dnode,
			      bgp_path(p, sizeof(p), "ustest", "ustest",
				       "/neighbors/neighbor[remote-address='10.4.0.1']/update-source/ip"));
	if (!CHECK(gone != NULL, "seeded update-source missing"))
		goto out;
	lyd_free_tree(gone);

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "drop update-source", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "destroying update-source failed: %s", errmsg))
		goto out;
	leaf = yang_dnode_get(running_config->dnode,
			      bgp_path(p, sizeof(p), "ustest", "ustest",
				       "/neighbors/neighbor[remote-address='10.4.0.1']/ip-transparent"));
	if (!CHECK(leaf && yang_dnode_get_bool(leaf, NULL),
		   "ip-transparent was cleared with update-source"))
		goto out;

	bad = nb_config_dup(running_config);
	add_bgp_instance(bad->dnode, "usbad", "usbad", "65201", false);
	add_path(bad->dnode,
		 bgp_path(p, sizeof(p), "usbad", "usbad",
			  "/neighbors/neighbor[remote-address='10.4.0.3']/neighbor-remote-as/remote-as-type"),
		 "external");
	add_path(bad->dnode,
		 bgp_path(p, sizeof(p), "usbad", "usbad",
			  "/neighbors/neighbor[remote-address='10.4.0.3']/ip-transparent"),
		 "true");
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, bad, true,
				  "ip-transparent without update-source", NULL, errmsg, sizeof(errmsg));
	CHECK(ret == NB_ERR_VALIDATION, "ip-transparent without update-source returned %d (%s)", ret,
	      errmsg);
	nb_config_free(bad);

	printf("update_source_transparent: OK\n");
out:
	nb_config_free(cand);
}

static void test_cap_conflict_same_peer_only(void)
{
	struct nb_config *bad = nb_config_dup(running_config);
	struct nb_config *cand;
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	int ret;

	add_bgp_instance(bad->dnode, "capbad", "capbad", "65210", false);
	add_path(bad->dnode,
		 bgp_path(p, sizeof(p), "capbad", "capbad",
			  "/neighbors/neighbor[remote-address='10.5.0.1']/neighbor-remote-as/remote-as-type"),
		 "external");
	add_path(bad->dnode,
		 bgp_path(p, sizeof(p), "capbad", "capbad",
			  "/neighbors/neighbor[remote-address='10.5.0.1']/capability-options/override-capability"),
		 "true");
	add_path(bad->dnode,
		 bgp_path(p, sizeof(p), "capbad", "capbad",
			  "/neighbors/neighbor[remote-address='10.5.0.1']/capability-options/strict-capability"),
		 "true");
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, bad, true,
				  "same peer cap conflict", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_ERR_VALIDATION, "same-peer capability conflict returned %d (%s)", ret,
		   errmsg)) {
		nb_config_free(bad);
		return;
	}
	nb_config_free(bad);

	cand = nb_config_dup(running_config);
	add_bgp_instance(cand->dnode, "capok", "capok", "65211", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "capok", "capok",
			  "/peer-groups/peer-group[peer-group-name='CAPG']/neighbor-remote-as/remote-as-type"),
		 "external");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "capok", "capok",
			  "/peer-groups/peer-group[peer-group-name='CAPG']/capability-options/strict-capability"),
		 "true");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "capok", "capok",
			  "/neighbors/neighbor[remote-address='10.5.0.2']/peer-group"),
		 "CAPG");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "capok", "capok",
			  "/neighbors/neighbor[remote-address='10.5.0.2']/capability-options/override-capability"),
		 "true");
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "group and member caps", NULL, errmsg, sizeof(errmsg));
	CHECK(ret == NB_OK, "group flag plus member flag failed: %s", errmsg);
	nb_config_free(cand);
	if (ret == NB_OK)
		printf("cap_conflict_scope: OK\n");
}

static void test_first_bind_inherits_remote_as(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	struct lyd_node *gone;
	struct peer *peer;
	int ret;

	add_bgp_instance(cand->dnode, "asinh", "asinh", "65000", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asinh", "asinh",
			  "/peer-groups/peer-group[peer-group-name='PG']/neighbor-remote-as/remote-as-type"),
		 "as-specified");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asinh", "asinh",
			  "/peer-groups/peer-group[peer-group-name='PG']/neighbor-remote-as/remote-as"),
		 "65001");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asinh", "asinh",
			  "/neighbors/neighbor[remote-address='10.6.0.1']/neighbor-remote-as/remote-as-type"),
		 "as-specified");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asinh", "asinh",
			  "/neighbors/neighbor[remote-address='10.6.0.1']/neighbor-remote-as/remote-as"),
		 "65002");

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "seed member remote-as", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "seed member remote-as failed: %s", errmsg))
		goto out;
	peer = test_lookup_peer("asinh", "10.6.0.1");
	if (!CHECK(peer && peer->as == 65002 &&
			   !CHECK_FLAG(peer->flags_override, PEER_FLAG_REMOTE_AS),
		   "initial remote-as was stored as an override"))
		goto out;

	gone = yang_dnode_get(cand->dnode,
			      bgp_path(p, sizeof(p), "asinh", "asinh",
				       "/neighbors/neighbor[remote-address='10.6.0.1']/neighbor-remote-as"));
	if (!CHECK(gone != NULL, "member remote-as container missing"))
		goto out;
	lyd_free_tree(gone);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asinh", "asinh",
			  "/neighbors/neighbor[remote-address='10.6.0.1']/peer-group"),
		 "PG");
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "first bind inherits", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "first bind failed: %s", errmsg))
		goto out;
	peer = test_lookup_peer("asinh", "10.6.0.1");
	if (!CHECK(peer && peer->as == 65001 &&
			   !CHECK_FLAG(peer->flags_override, PEER_FLAG_REMOTE_AS),
		   "first bind did not inherit the group AS"))
		goto out;
	if (!CHECK(!yang_dnode_exists(running_config->dnode,
				      bgp_path(p, sizeof(p), "asinh", "asinh",
					       "/neighbors/neighbor[remote-address='10.6.0.1']/neighbor-remote-as/remote-as-type")) &&
			   !yang_dnode_exists(running_config->dnode,
					      bgp_path(p, sizeof(p), "asinh", "asinh",
						       "/neighbors/neighbor[remote-address='10.6.0.1']/neighbor-remote-as/remote-as")),
		   "member remote-as survived the first bind"))
		goto out;

	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asinh", "asinh",
			  "/neighbors/neighbor[remote-address='10.6.0.1']/neighbor-remote-as/remote-as-type"),
		 "as-specified");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asinh", "asinh",
			  "/neighbors/neighbor[remote-address='10.6.0.1']/neighbor-remote-as/remote-as"),
		 "65003");
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "later member remote-as", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "later member remote-as failed: %s", errmsg))
		goto out;
	peer = test_lookup_peer("asinh", "10.6.0.1");
	if (!CHECK(peer && peer->as == 65003 && CHECK_FLAG(peer->flags_override, PEER_FLAG_REMOTE_AS),
		   "later member remote-as did not override the group"))
		goto out;

	printf("bind_inherit_as: OK\n");
out:
	nb_config_free(cand);
}

/*
 * remote-as-explicit keeps a member's own AS through a bind and a later
 * group remote-as, the way classic PEER_FLAG_REMOTE_AS does.
 */
static void test_explicit_remote_as_kept(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	struct peer *peer;
	int ret;

	add_bgp_instance(cand->dnode, "asexp", "asexp", "65000", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asexp", "asexp",
			  "/neighbors/neighbor[remote-address='10.6.1.1']/neighbor-remote-as/remote-as-type"),
		 "as-specified");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asexp", "asexp",
			  "/neighbors/neighbor[remote-address='10.6.1.1']/neighbor-remote-as/remote-as"),
		 "65002");
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "seed neighbor", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "seed neighbor failed: %s", errmsg))
		goto out;
	peer = test_lookup_peer("asexp", "10.6.1.1");
	if (!CHECK(peer && !CHECK_FLAG(peer->flags_override, PEER_FLAG_REMOTE_AS),
		   "remote-as at creation was stored as an override"))
		goto out;

	/* Retyped on the running neighbor: only the explicit leaf changes. */
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asexp", "asexp",
			  "/neighbors/neighbor[remote-address='10.6.1.1']/neighbor-remote-as/remote-as-explicit"),
		 NULL);
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "explicit remote-as", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "explicit remote-as failed: %s", errmsg))
		goto out;
	peer = test_lookup_peer("asexp", "10.6.1.1");
	if (!CHECK(peer && CHECK_FLAG(peer->flags_override, PEER_FLAG_REMOTE_AS),
		   "explicit remote-as did not set the override"))
		goto out;

	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asexp", "asexp",
			  "/peer-groups/peer-group[peer-group-name='PG']/neighbor-remote-as/remote-as-type"),
		 "as-specified");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asexp", "asexp",
			  "/peer-groups/peer-group[peer-group-name='PG']/neighbor-remote-as/remote-as"),
		 "65001");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asexp", "asexp",
			  "/neighbors/neighbor[remote-address='10.6.1.1']/peer-group"),
		 "PG");
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "bind explicit", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "bind explicit failed: %s", errmsg))
		goto out;
	peer = test_lookup_peer("asexp", "10.6.1.1");
	if (!CHECK(peer && peer->as == 65002, "bind replaced an explicit remote-as"))
		goto out;

	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "asexp", "asexp",
			  "/peer-groups/peer-group[peer-group-name='PG']/neighbor-remote-as/remote-as"),
		 "65003");
	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "group remote-as", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "group remote-as failed: %s", errmsg))
		goto out;
	peer = test_lookup_peer("asexp", "10.6.1.1");
	if (!CHECK(peer && peer->as == 65002, "group remote-as replaced an explicit remote-as"))
		goto out;

	printf("explicit_remote_as: OK\n");
out:
	nb_config_free(cand);
}

static void test_ibgp_remove_private_as_rejected(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	struct lyd_node *gone;
	int ret;
	const char *leaf_path =
		"/neighbors/neighbor[remote-address='10.7.0.1']/afi-safis/afi-safi[afi-safi-name='frr-routing:ipv4-unicast']/ipv4-unicast/private-as/remove-private-as";

	add_bgp_instance(cand->dnode, "ibgpra", "ibgpra", "65220", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "ibgpra", "ibgpra",
			  "/neighbors/neighbor[remote-address='10.7.0.1']/neighbor-remote-as/remote-as-type"),
		 "internal");
	add_path(cand->dnode, bgp_path(p, sizeof(p), "ibgpra", "ibgpra", leaf_path), "true");

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "ibgp remove-private-as", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_ERR_VALIDATION, "iBGP remove-private-as returned %d (%s)", ret, errmsg))
		goto out;

	gone = yang_dnode_get(cand->dnode, bgp_path(p, sizeof(p), "ibgpra", "ibgpra", leaf_path));
	if (!CHECK(gone != NULL, "remove-private-as leaf missing after rejected commit"))
		goto out;
	lyd_free_tree(gone);

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "ibgp without remove-private-as", NULL, errmsg, sizeof(errmsg));
	CHECK(ret == NB_OK, "iBGP neighbor without remove-private-as failed: %s", errmsg);
	if (ret == NB_OK)
		printf("ibgp_remove_private_as: OK\n");
out:
	nb_config_free(cand);
}

struct bmp_test_hit {
	afi_t afi;
	safi_t safi;
	bool enable;
	char policy[32];
};

static struct bmp_test_hit bmp_hits[8];
static int bmp_hit_n;
static int bmp_test_token;

static void *bmp_test_target_get(struct bgp *bgp, const char *name)
{
	(void)bgp;
	(void)name;
	return &bmp_test_token;
}

static void bmp_test_target_put(void *bt)
{
	(void)bt;
}

static void bmp_test_monitor_set(void *bt, afi_t afi, safi_t safi, const char *policy, bool enable)
{
	(void)bt;
	if (bmp_hit_n >= (int)array_size(bmp_hits))
		return;
	bmp_hits[bmp_hit_n].afi = afi;
	bmp_hits[bmp_hit_n].safi = safi;
	bmp_hits[bmp_hit_n].enable = enable;
	strlcpy(bmp_hits[bmp_hit_n].policy, policy ? policy : "", sizeof(bmp_hits[bmp_hit_n].policy));
	bmp_hit_n++;
}

static bool bmp_test_saw(afi_t afi, safi_t safi, const char *policy)
{
	int i;

	for (i = 0; i < bmp_hit_n; i++) {
		if (bmp_hits[i].afi == afi && bmp_hits[i].safi == safi && bmp_hits[i].enable &&
		    strmatch(bmp_hits[i].policy, policy))
			return true;
	}
	return false;
}

static void test_bmp_monitor_extra(void)
{
	struct nb_config *cand = nb_config_dup(running_config);
	struct bmp_nb_ops ops = {
		.target_get = bmp_test_target_get,
		.target_put = bmp_test_target_put,
		.monitor_set = bmp_test_monitor_set,
	};
	char errmsg[BUFSIZ] = {};
	char p[XPATH_MAXLEN];
	int ret;

	bmp_hit_n = 0;
	bmp_nb_cb = &ops;

	add_bgp_instance(cand->dnode, "bmptest", "bmptest", "65230", false);
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "bmptest", "bmptest",
			  "/global/bmp-config/target-list[target-name='T1']/monitor-extra[afi='ipv4'][safi='evpn']/pre-policy"),
		 "true");
	add_path(cand->dnode,
		 bgp_path(p, sizeof(p), "bmptest", "bmptest",
			  "/global/bmp-config/target-list[target-name='T1']/monitor-extra[afi='l2vpn'][safi='unicast']/loc-rib"),
		 "true");

	ret = nb_candidate_commit((struct nb_context){ .client = NB_CLIENT_NONE }, cand, true,
				  "bmp monitor extra", NULL, errmsg, sizeof(errmsg));
	if (!CHECK(ret == NB_OK, "bmp monitor extra failed: %s", errmsg))
		goto out;
	if (!CHECK(bmp_test_saw(AFI_IP, SAFI_EVPN, "pre-policy"),
		   "ipv4 evpn pre-policy was not applied"))
		goto out;
	if (!CHECK(bmp_test_saw(AFI_L2VPN, SAFI_UNICAST, "loc-rib"),
		   "l2vpn unicast loc-rib was not applied"))
		goto out;

	printf("bmp_monitor_extra: OK\n");
out:
	bmp_nb_cb = NULL;
	nb_config_free(cand);
}

int main(int argc, char **argv)
{
	struct bgp *bgp;
	struct listnode *node, *nnode;

	cmd_init(1);
	debug_init();
	zlog_aux_init("NONE: ", LOG_DEBUG);
	zprivs_preinit(&bgpd_privs);
	zprivs_init(&bgpd_privs);

	master = event_master_create(NULL);
	nb_init(master, test_yang_modules, array_size(test_yang_modules), false, false);
	bgp_master_init(master, BGP_SOCKET_SNDBUF_SIZE, list_new());
	hook_register(routing_destroy, bgp_nb_routing_destroy);
	hook_register(routing_destroy_validate, bgp_nb_routing_destroy);
	bgp_option_set(BGP_OPT_NO_LISTEN);
	vrf_init(NULL, NULL, NULL, NULL);
	frr_pthread_init();
	bgp_init(0);
	bgp_pthreads_run();

	test_instance_key();
	test_each_and_evpn_underlay();
	test_group_and_sort();
	test_enabled_afs();
	test_assert_applied();
	test_nb_transaction_candidate_vs_running();
	test_af_presence();
	test_when_gated();
	test_global_afi_safi_delete();
	test_af_container_orf_delete();
	test_suppress_fib_delay_destroy();
	test_allowas_in_import_conflict();
	test_unnumbered_bare_interface();
	test_v2v_cross_instance_ok();
	test_v2v_same_instance_rejected();
	test_batched_peer_group_and_label();
	test_update_source_destroy_keeps_transparent();
	test_cap_conflict_same_peer_only();
	test_first_bind_inherits_remote_as();
	test_explicit_remote_as_kept();
	test_ibgp_remove_private_as_rejected();
	test_bmp_monitor_extra();

	bgp_terminate();
	bgp_close();
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		bgp_delete(bgp);
	bgp_dump_finish();
	bgp_route_finish();
	bgp_route_map_terminate();
	bgp_attr_finish();
	bgp_labels_finish();
	bgp_lp_finish();
	bgp_evpn_mh_finish();
	bgp_pthreads_finish();

	return failed ? 1 : 0;
}
