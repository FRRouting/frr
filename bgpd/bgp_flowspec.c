// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP FlowSpec for packet handling
 * Portions:
 *     Copyright (C) 2017 ChinaTelecom SDN Group
 *     Copyright (C) 2018 6WIND
 */

#include <zebra.h>
#include <math.h>

#include "prefix.h"
#include "lib_errors.h"
#include "zapi_flowspec.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_flowspec.h"
#include "bgpd/bgp_flowspec_util.h"
#include "bgpd/bgp_flowspec_private.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"

static int bgp_fs_nlri_validate(uint8_t *nlri_content, uint32_t len, afi_t afi, bool *has_content,
				bool ordered)
{
	uint32_t offset = 0;
	int type, previous_type = 0;
	int ret = 0, error = 0;
	enum bgp_flowspec_util_nlri_t validate = ordered ? BGP_FLOWSPEC_VALIDATE_ORDERED
							 : BGP_FLOWSPEC_VALIDATE_ONLY;

	while (offset < len) {
		type = nlri_content[offset];
		offset++;
		/* CONTENT-FLOWSPEC MODIFICATION: FSv1 components are unique and
		 * strictly increasing.  This also prevents an otherwise-valid prefix
		 * followed by one unparsed trailing type octet from being accepted.
		 */
		if (type <= previous_type)
			return -1;
		previous_type = type;
		switch (type) {
		case FLOWSPEC_DEST_PREFIX:
		case FLOWSPEC_SRC_PREFIX:
			ret = bgp_flowspec_ip_address(
						BGP_FLOWSPEC_VALIDATE_ONLY,
						nlri_content + offset,
						len - offset, NULL, &error,
						afi, NULL);
			break;
		case FLOWSPEC_FLOW_LABEL:
			if (afi == AFI_IP)
				return -1;
			ret = bgp_flowspec_op_decode(validate, nlri_content + offset, len - offset,
						     NULL, &error);
			break;
		case FLOWSPEC_IP_PROTOCOL:
			if (ordered)
				ret = fsc_operator_list_size(nlri_content + offset, len - offset,
							     type);
			else
				ret = bgp_flowspec_op_decode(validate, nlri_content + offset,
							     len - offset, NULL, &error);
			break;
		case FLOWSPEC_TCP_FLAGS:
		case FLOWSPEC_FRAGMENT:
			if (ordered)
				ret = fsc_operator_list_size(nlri_content + offset, len - offset,
							     type);
			else
				ret = bgp_flowspec_bitmask_decode(validate, nlri_content + offset,
								  len - offset, NULL, &error);
			break;
		case FLOWSPEC_PORT:
		case FLOWSPEC_DEST_PORT:
		case FLOWSPEC_SRC_PORT:
		case FLOWSPEC_ICMP_TYPE:
		case FLOWSPEC_ICMP_CODE:
			ret = bgp_flowspec_op_decode(validate, nlri_content + offset, len - offset,
						     NULL, &error);
			break;
		case FLOWSPEC_PKT_LEN:
		case FLOWSPEC_DSCP:
			ret = bgp_flowspec_op_decode(validate, nlri_content + offset, len - offset,
						     NULL, &error);
			break;
		case FLOWSPEC_PACKET_CONTENT:
			*has_content = true;
			/* The outer NLRI length has already been checked. Ignore the
			 * entire unsupported NLRI, without decoding its payload.
			 */
			if (!ordered)
				return 0;
			/* CONTENT-FLOWSPEC MODIFICATION: accept only structurally
			 * valid components whose ptype agrees with the NLRI AFI.
			 */
			ret = bgp_flowspec_packet_content_decode(BGP_FLOWSPEC_VALIDATE_ONLY,
								 nlri_content + offset,
								 len - offset, NULL, &error, afi);
			break;
		default:
			error = -1;
			break;
		}
		if (ret <= 0 || (uint32_t)ret > len - offset)
			return -1;
		offset += ret;
		if (error < 0)
			break;
	}
	return error;
}

bool bgp_flowspec_content_enabled(void)
{
	return fsc_experimental_enabled();
}

/*
 * One classifier must own all installed IPv4 FlowSpec rules in this VRF
 * so that a match with or without Packet Content can precede the other.
 */
bool bgp_flowspec_ordered_backend_enabled(vrf_id_t vrf_id, afi_t afi)
{
	return afi == AFI_IP && vrf_id == VRF_DEFAULT && bgp_flowspec_content_enabled();
}

bool bgp_flowspec_has_content(uint8_t *nlri, uint32_t len, afi_t afi)
{
	bool has_content = false;

	return bgp_fs_nlri_validate(nlri, len, afi, &has_content, true) == 0 && has_content;
}

int bgp_nlri_parse_flowspec(struct peer *peer, struct attr *attr,
			    struct bgp_nlri *packet, bool withdraw)
{
	uint8_t *pnt;
	uint8_t *lim;
	afi_t afi;
	safi_t safi;
	bool ordered_backend;
	int psize = 0;
	struct prefix p;

	/* Start processing the NLRI - there may be multiple in the MP_REACH */
	pnt = packet->nlri;
	lim = pnt + packet->length;
	afi = packet->afi;
	safi = packet->safi;
	ordered_backend = bgp_flowspec_ordered_backend_enabled(peer->bgp->vrf_id, afi);

	/*
	 * All other AFI/SAFI's treat no attribute as a implicit
	 * withdraw.  Flowspec should as well.
	 */
	if (!attr)
		withdraw = true;

	for (; pnt < lim; pnt += psize) {
		/* Clear prefix structure. */
		memset(&p, 0, sizeof(p));

		/* All FlowSpec NLRI begin with length. */
		if (pnt + 1 > lim)
			return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;

		psize = *pnt++;
		if (psize >= FLOWSPEC_NLRI_SIZELIMIT) {
			/* We're going to look at next octet */
			if (pnt + 1 > lim)
				return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;

			psize &= 0x0f;
			psize = psize << 8;
			psize |= *pnt++;
		}
		/* When packet overflow occur return immediately. */
		if (pnt + psize > lim) {
			flog_err(
				EC_BGP_FLOWSPEC_PACKET,
				"Flowspec NLRI length inconsistent ( size %u seen)",
				psize);
			return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;
		}

		if (psize == 0) {
			flog_err(EC_BGP_FLOWSPEC_PACKET,
				 "Flowspec NLRI length 0 which makes no sense");
			return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;
		}

		bool has_content = false;

		if (bgp_fs_nlri_validate(pnt, psize, afi, &has_content, ordered_backend) < 0) {
			flog_err(
				EC_BGP_FLOWSPEC_PACKET,
				"Bad flowspec format or NLRI options not supported");
			return BGP_NLRI_PARSE_ERROR_FLOWSPEC_BAD_FORMAT;
		}
		if (has_content && !ordered_backend)
			continue;
		p.family = AF_FLOWSPEC;
		p.prefixlen = 0;
		/* Flowspec encoding is in bytes */
		p.u.prefix_flowspec.prefixlen = psize;
		p.u.prefix_flowspec.family = afi2family(afi);
		p.u.prefix_flowspec.ptr = (uintptr_t)pnt;

		if (BGP_DEBUG(flowspec, FLOWSPEC)) {
			char return_string[BGP_FLOWSPEC_NLRI_STRING_MAX];
			char local_string[BGP_FLOWSPEC_NLRI_STRING_MAX*2+16];
			char ec_string[BGP_FLOWSPEC_NLRI_STRING_MAX];
			char *s = NULL;

			bgp_fs_nlri_get_string((unsigned char *)p.u.prefix_flowspec.ptr,
					       p.u.prefix_flowspec.prefixlen, return_string,
					       sizeof(return_string), NLRI_STRING_FORMAT_MIN, NULL,
					       afi);
			snprintf(ec_string, sizeof(ec_string),
				 "EC{none}");
			if (attr && bgp_attr_get_ecommunity(attr)) {
				s = ecommunity_ecom2str(
					bgp_attr_get_ecommunity(attr),
					ECOMMUNITY_FORMAT_ROUTE_MAP, 0);
				snprintf(ec_string, sizeof(ec_string),
					 "EC{%s}",
					s == NULL ? "none" : s);

				if (s)
					ecommunity_strfree(&s);
			}
			snprintf(local_string, sizeof(local_string),
				 "FS Rx %s %s %s %s", withdraw ?
				 "Withdraw":"Update",
				 afi2str(afi), return_string,
				 attr != NULL ? ec_string : "");
			zlog_info("%s", local_string);
		}
		/* Process the route. */
		if (!withdraw) {
			bgp_update(peer, &p, 0, attr, afi, safi,
				   ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, NULL,
				   NULL, 0, 0, NULL, NULL);
		} else {
			bgp_withdraw(peer, &p, 0, afi, safi, ZEBRA_ROUTE_BGP,
				     BGP_ROUTE_NORMAL, NULL, NULL, 0);
		}
	}
	return BGP_NLRI_PARSE_OK;
}
