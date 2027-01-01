// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>
#include "privs.h"
#include "zclient.h"
#include "zapi_flowspec.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_flowspec.h"
#include "bgpd/bgp_flowspec_util.h"
#include "bgpd/bgp_pbr.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_zebra.h"

struct zebra_privs_t bgpd_privs = {};

static void check_rate_display(void)
{
	uint8_t values[] = {
		0x80, 0x06, 0, 0, 0x49, 0x98, 0x96, 0x80, 0x80, 0x0c, 0, 0, 0x41, 0x20, 0, 0,
	};
	struct ecommunity communities = { .size = 2, .unit_size = 8, .val = values };
	char *display = ecommunity_ecom2str(&communities, ECOMMUNITY_FORMAT_ROUTE_MAP, 0);

#ifdef __linux__
	assert(strstr(display, "FS:rate 1250000 B/s"));
	assert(strstr(display, "FS:rate 10 pps"));
#else
	assert(strstr(display, "FS:rate 1250000.000000"));
#endif
	XFREE(MTYPE_ECOMMUNITY_STR, display);
	unsetenv("FRR_FLOWSPEC_PACKET_CONTENT");
	display = ecommunity_ecom2str(&communities, ECOMMUNITY_FORMAT_ROUTE_MAP, 0);
	assert(strstr(display, "FS:rate 1250000.000000"));
	assert(!strstr(display, "FS:rate 10 pps"));
	XFREE(MTYPE_ECOMMUNITY_STR, display);
}

static void check_bounded_display(uint8_t *nlri, size_t len)
{
	struct {
		char display[8];
		char guard;
	} output = { .guard = 'X' };
	char full[128];

	bgp_fs_nlri_get_string(nlri, len, full, sizeof(full), NLRI_STRING_FORMAT_DEBUG, NULL,
			       AFI_IP);
	bgp_fs_nlri_get_string(nlri, len, output.display, sizeof(output.display),
			       NLRI_STRING_FORMAT_DEBUG, NULL, AFI_IP);
	assert(strlen(full) >= sizeof(output.display));
	assert(output.display[sizeof(output.display) - 1] == '\0');
	assert(!strncmp(output.display, full, sizeof(output.display) - 1));
	assert(output.guard == 'X');
}

static void check_status_display(void)
{
	struct zclient client = { .sock = 1 };
	struct bgp_path_info_extra_fs fs = {
		.content_request = 1,
		.content_id = "0123456789abcdef0123",
	};
	struct bgp_path_info_extra extra = { .flowspec = &fs };
	struct bgp_path_info path = { .extra = &extra, .flags = BGP_PATH_SELECTED };

	bgp_zclient = &client;
	fs.content_status = FSC_OK;
	assert(strmatch(bgp_zebra_flowspec_installed_id(&path), fs.content_id));
	assert(strmatch(bgp_zebra_flowspec_status(&path), "installed in PBR"));
	fs.content_status = FSC_RETRY;
	assert(!bgp_zebra_flowspec_installed_id(&path));
	assert(strmatch(bgp_zebra_flowspec_status(&path), "Zebra retry pending"));
	fs.content_status = FSC_PERMANENT;
	assert(strmatch(bgp_zebra_flowspec_status(&path), "Zebra rejected the rule"));
	client.sock = -1;
	assert(strmatch(bgp_zebra_flowspec_status(&path), "Zebra disconnected"));
	bgp_zclient = NULL;
}

#ifdef __linux__
static void check_mixed_rule_dispatch(const uint8_t *nlri, size_t len)
{
	struct bgp bgp = { .vrf_id = VRF_DEFAULT };
	struct bgp_path_info_extra_fs fs = {};
	struct bgp_path_info_extra extra = { .flowspec = &fs };
	struct bgp_path_info path = { .extra = &extra };
	struct prefix prefix = { .family = AF_FLOWSPEC };

	prefix.u.prefix_flowspec.family = AF_INET;
	prefix.u.prefix_flowspec.ptr = (uintptr_t)nlri;
	prefix.u.prefix_flowspec.prefixlen = len;

	/* A disconnected Zebra still records the attempted dispatch. */
	assert(!bgp_zclient);
	bgp_pbr_update_entry(&bgp, &prefix, &path, AFI_IP, SAFI_FLOWSPEC, true);
	assert(fs.content_request != 0);

	uint64_t install_request = fs.content_request;

	assert(!bgp_option_set(BGP_OPT_NO_FIB));
	/* Refresh and queued installs must not dispatch an update. Withdrawals
	 * must remain possible when the operator disables FIB installation.
	 */
	bgp_zebra_flowspec_announce_table(&bgp, AFI_IP);
	bgp_pbr_update_entry(&bgp, &prefix, &path, AFI_IP, SAFI_FLOWSPEC, true);
	assert(fs.content_request == install_request);
	bgp_pbr_update_entry(&bgp, &prefix, &path, AFI_IP, SAFI_FLOWSPEC, false);
	assert(fs.content_request > install_request);
	assert(!bgp_option_unset(BGP_OPT_NO_FIB));

	uint64_t withdraw_request = fs.content_request;

	bgp_pbr_update_entry(&bgp, &prefix, &path, AFI_IP, SAFI_FLOWSPEC, true);
	assert(fs.content_request > withdraw_request);
}
#endif

int main(void)
{
	static struct bgp_master master;
	uint8_t standard[] = { 1, 8, 10, 3, 0x81, 14 };
	uint8_t content[] = { 1, 8, 10, 14, 0x10, 0, 0, 1, 0x41, 0xff };

	bm = &master;
	assert(!bgp_flowspec_has_content(standard, sizeof(standard), AFI_IP));
	assert(bgp_flowspec_has_content(content, sizeof(content), AFI_IP));
	assert(!bgp_flowspec_has_content(content, sizeof(content) - 1, AFI_IP));
	assert(!bgp_flowspec_has_content(content, sizeof(content), AFI_IP6));
	content[sizeof(content) - 1] = 0;
	assert(!bgp_flowspec_has_content(content, sizeof(content), AFI_IP));
	content[sizeof(content) - 1] = 0xff;

	unsetenv("FRR_FLOWSPEC_PACKET_CONTENT");
	assert(!bgp_flowspec_content_enabled());
	assert(!bgp_flowspec_ordered_backend_enabled(VRF_DEFAULT, AFI_IP));
	{
		uint8_t wire[sizeof(content) + 1] = { sizeof(content) };
		struct bgp bgp = { .vrf_id = VRF_DEFAULT };
		struct peer peer = { .bgp = &bgp };
		struct bgp_nlri packet = {
			.afi = AFI_IP,
			.safi = SAFI_FLOWSPEC,
			.nlri = wire,
			.length = sizeof(wire),
		};

		memcpy(wire + 1, content, sizeof(content));
		assert(bgp_nlri_parse_flowspec(&peer, NULL, &packet, true) == BGP_NLRI_PARSE_OK);
		/* Outer NLRI framing is intact, but the experimental body is not. */
		wire[0] = 1;
		wire[1] = 14;
		packet.length = 2;
		assert(bgp_nlri_parse_flowspec(&peer, NULL, &packet, true) == BGP_NLRI_PARSE_OK);
		/* The skipped experimental withdrawal must not hide bad framing
		 * in the next NLRI in the same MP_UNREACH.
		 */
		wire[2] = 2;
		wire[3] = 14;
		packet.length = 4;
		assert(bgp_nlri_parse_flowspec(&peer, NULL, &packet, true) ==
		       BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW);
		wire[2] = 1;
		packet.length = 4;
		assert(bgp_nlri_parse_flowspec(&peer, NULL, &packet, true) == BGP_NLRI_PARSE_OK);
		packet.length = 2;
#ifdef __linux__
		setenv("FRR_FLOWSPEC_PACKET_CONTENT", "1", 1);
		assert(bgp_nlri_parse_flowspec(&peer, NULL, &packet, true) ==
		       BGP_NLRI_PARSE_ERROR_FLOWSPEC_BAD_FORMAT);
		unsetenv("FRR_FLOWSPEC_PACKET_CONTENT");
#endif
	}
	setenv("FRR_FLOWSPEC_PACKET_CONTENT", "invalid", 1);
	assert(!bgp_flowspec_content_enabled());
	setenv("FRR_FLOWSPEC_PACKET_CONTENT", "0", 1);
	assert(!bgp_flowspec_content_enabled());
	assert(!bgp_flowspec_ordered_backend_enabled(VRF_DEFAULT, AFI_IP));
	setenv("FRR_FLOWSPEC_PACKET_CONTENT", "1", 1);
#ifdef __linux__
	assert(bgp_flowspec_content_enabled());
	assert(bgp_flowspec_ordered_backend_enabled(VRF_DEFAULT, AFI_IP));
	check_mixed_rule_dispatch(standard, sizeof(standard));
	check_mixed_rule_dispatch(content, sizeof(content));
#else
	assert(!bgp_flowspec_content_enabled());
	assert(!bgp_flowspec_ordered_backend_enabled(VRF_DEFAULT, AFI_IP));
#endif
	assert(!bgp_flowspec_ordered_backend_enabled(VRF_DEFAULT, AFI_IP6));
	assert(!bgp_flowspec_ordered_backend_enabled(1, AFI_IP));
	{
		uint8_t first_and[] = { 0xc1, 17 };
		int error;

		bgp_flowspec_op_decode(BGP_FLOWSPEC_VALIDATE_ONLY, first_and, sizeof(first_and),
				       NULL, &error);
		assert(error < 0);
		bgp_flowspec_op_decode(BGP_FLOWSPEC_VALIDATE_ORDERED, first_and, sizeof(first_and),
				       NULL, &error);
		assert(error == 1);
	}
	check_rate_display();
	check_bounded_display(content, sizeof(content));
	check_status_display();
	return 0;
}
