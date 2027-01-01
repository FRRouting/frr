// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * This is an implementation of Segment Routing over IPv6 (SRv6) for IS-IS
 * as per RFC 9352
 * https://datatracker.ietf.org/doc/html/rfc9352
 *
 * Copyright (C) 2023 Carmine Scarpitta - University of Rome Tor Vergata
 */

#include <zebra.h>

#include "srv6.h"
#include "lib/command.h"
#include "termtable.h"
#include "lib/lib_errors.h"

#include "isisd/isisd.h"
#include "isisd/isis_adjacency.h"
#include "isisd/isis_misc.h"
#include "isisd/isis_route.h"
#include "isisd/isis_srv6.h"
#include "isisd/isis_zebra.h"

/* Local variables and functions */
DEFINE_MTYPE_STATIC(ISISD, ISIS_SRV6_SID, "ISIS SRv6 Segment ID");
DEFINE_MTYPE_STATIC(ISISD, ISIS_SRV6_INFO, "ISIS SRv6 information");

static void isis_srv6_sid_structure_init(struct isis_srv6_sid_structure *structure,
					 const struct srv6_locator *locator,
					 enum srv6_endpoint_behavior_codepoint behavior)
{
	structure->loc_block_len = locator->block_bits_length;
	structure->loc_node_len = locator->node_bits_length;
	structure->func_len = locator->function_bits_length;
	structure->arg_len = locator->argument_bits_length;

	switch (behavior) {
	/*
	 * uN (End with NEXT-CSID) variants use no Function field (FL=0).
	 * See RFC 9800, Section 5.3.
	 */
	case SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID:
	case SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID_PSP:
	case SRV6_ENDPOINT_BEHAVIOR_END_NEXT_CSID_PSP_USD:
		structure->func_len = 0;
		break;

	case SRV6_ENDPOINT_BEHAVIOR_RESERVED:
	case SRV6_ENDPOINT_BEHAVIOR_END:
	case SRV6_ENDPOINT_BEHAVIOR_END_PSP:
	case SRV6_ENDPOINT_BEHAVIOR_END_X:
	case SRV6_ENDPOINT_BEHAVIOR_END_X_PSP:
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS:
	case SRV6_ENDPOINT_BEHAVIOR_END_DT6:
	case SRV6_ENDPOINT_BEHAVIOR_END_DT4:
	case SRV6_ENDPOINT_BEHAVIOR_END_DT46:
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS_RED:
	case SRV6_ENDPOINT_BEHAVIOR_END_PSP_USD:
	case SRV6_ENDPOINT_BEHAVIOR_END_X_PSP_USD:
	case SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID:
	case SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID_PSP:
	case SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID_PSP_USD:
	case SRV6_ENDPOINT_BEHAVIOR_END_DT6_USID:
	case SRV6_ENDPOINT_BEHAVIOR_END_DT4_USID:
	case SRV6_ENDPOINT_BEHAVIOR_END_DT46_USID:
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS_NEXT_CSID:
	case SRV6_ENDPOINT_BEHAVIOR_END_B6_ENCAPS_RED_NEXT_CSID:
	case SRV6_ENDPOINT_BEHAVIOR_END_DX2:
	case SRV6_ENDPOINT_BEHAVIOR_END_DX2V:
	case SRV6_ENDPOINT_BEHAVIOR_END_DT2U:
	case SRV6_ENDPOINT_BEHAVIOR_END_DT2M:
	case SRV6_ENDPOINT_BEHAVIOR_UDX2:
	case SRV6_ENDPOINT_BEHAVIOR_UDX2V:
	case SRV6_ENDPOINT_BEHAVIOR_UDT2U:
	case SRV6_ENDPOINT_BEHAVIOR_UDT2M:
	case SRV6_ENDPOINT_BEHAVIOR_OPAQUE:
		break;
	}
}

/**
 * Fill in SRv6 SID Structure Sub-Sub-TLV with information from an SRv6 SID.
 *
 * @param sid				    SRv6 SID configuration
 * @param structure_subsubtlv	SRv6 SID Structure Sub-Sub-TLV to be updated
 */
void isis_srv6_sid_structure2subsubtlv(const struct isis_srv6_sid *sid,
				       struct isis_srv6_sid_structure_subsubtlv *structure_subsubtlv)
{
	/* Set Locator Block length */
	structure_subsubtlv->loc_block_len = sid->structure.loc_block_len;

	/* Set Locator Node length */
	structure_subsubtlv->loc_node_len = sid->structure.loc_node_len;

	/* Set Function length */
	structure_subsubtlv->func_len = sid->structure.func_len;

	/* Set Argument length */
	structure_subsubtlv->arg_len = sid->structure.arg_len;
}

/**
 * Fill in SRv6 End SID Sub-TLV with information from an SRv6 SID.
 *
 * @param sid	      SRv6 SID configuration
 * @param sid_subtlv  SRv6 End SID Sub-TLV to be updated
 */
void isis_srv6_end_sid2subtlv(const struct isis_srv6_sid *sid,
			      struct isis_srv6_end_sid_subtlv *sid_subtlv)
{
	/* Set SRv6 SID flags */
	sid_subtlv->flags = sid->flags;

	/* Set SRv6 SID behavior */
	sid_subtlv->behavior = sid->behavior;

	/* Set SRv6 SID value */
	sid_subtlv->sid = sid->sid;
}

/**
 * Fill in SRv6 Locator TLV with information from an SRv6 locator.
 *
 * @param loc	     SRv6 Locator configuration
 * @param loc_tlv    SRv6 Locator TLV to be updated
 */
void isis_srv6_locator2tlv(const struct isis_srv6_locator *loc,
			   struct isis_srv6_locator_tlv *loc_tlv)
{
	/* Set SRv6 Locator metric */
	loc_tlv->metric = loc->metric;

	/* Set SRv6 Locator flags */
	loc_tlv->flags = loc->flags;

	/* Set SRv6 Locator algorithm */
	loc_tlv->algorithm = loc->algorithm;

	/* Set SRv6 Locator prefix */
	loc_tlv->prefix = loc->prefix;
}

/**
 * Unset the SRv6 locator for a given IS-IS area.
 *
 * @param area	IS-IS area
 *
 * @result True on success, False otherwise
 */
bool isis_srv6_locator_unset(struct isis_area *area)
{
	int ret;
	struct listnode *node, *nnode;
	struct srv6_locator_chunk *chunk;
	struct isis_srv6_sid *sid;
	struct srv6_adjacency *sra;
	struct srv6_sid_ctx ctx = {};

	if (strncmp(area->srv6db.config.srv6_locator_name, "",
		    sizeof(area->srv6db.config.srv6_locator_name)) == 0) {
		sr_debug("SRv6 locator not set");
		return true;
	}

	/* Delete SRv6 SIDs */
	for (ALL_LIST_ELEMENTS(area->srv6db.srv6_sids, node, nnode, sid)) {
		sr_debug("Deleting SRv6 SID (locator %s, sid %pI6) from IS-IS area %s",
			 area->srv6db.config.srv6_locator_name, &sid->sid, area->area_tag);

		/* Uninstall the SRv6 SID from the forwarding plane through
		 * Zebra */
		isis_zebra_srv6_sid_uninstall(area, sid);

		/*
		 * Inform the SID Manager that IS-IS will no longer use the SID, so
		 * that the SID Manager can remove the SID context ownership from IS-IS
		 * and release/free the SID context if it is not yes by other protocols.
		 */
		ctx.behavior = ZEBRA_SEG6_LOCAL_ACTION_END;
		isis_zebra_release_srv6_sid(&ctx, area->srv6db.config.srv6_locator_name, false);

		listnode_delete(area->srv6db.srv6_sids, sid);
		isis_srv6_sid_free(sid);
	}

	/* Uninstall all local Adjacency-SIDs. */
	for (ALL_LIST_ELEMENTS(area->srv6db.srv6_endx_sids, node, nnode, sra))
		srv6_endx_sid_del(sra, true);

	/* Inform Zebra that we are releasing the SRv6 locator */
	ret = isis_zebra_srv6_manager_release_locator_chunk(area->srv6db.config.srv6_locator_name);
	if (ret < 0)
		return false;

	/* Delete chunks */
	for (ALL_LIST_ELEMENTS(area->srv6db.srv6_locator_chunks, node, nnode, chunk)) {
		sr_debug("Releasing chunk of locator %s (prefix (%s:%u:%u)%pFX) for IS-IS area %s",
			 area->srv6db.config.srv6_locator_name, ISIS_DEBUG_VRF(area->isis),
			 &chunk->prefix, area->area_tag);

		listnode_delete(area->srv6db.srv6_locator_chunks, chunk);
		srv6_locator_chunk_free(&chunk);
	}

	/* Clear locator */
	srv6_locator_free(area->srv6db.srv6_locator);
	area->srv6db.srv6_locator = NULL;

	/* Clear locator name */
	memset(area->srv6db.config.srv6_locator_name, 0,
	       sizeof(area->srv6db.config.srv6_locator_name));

	/* Regenerate LSPs to advertise that the SRv6 locator no longer exists
	 */
	lsp_regenerate_schedule(area, area->is_type, 0);

	return true;
}

/**
 * Set the interface used to install SRv6 SIDs into the data plane.
 *
 * @param area	IS-IS area
 */
void isis_srv6_interface_set(struct isis_area *area, const char *ifname)
{
	struct listnode *node;
	struct isis_srv6_sid *sid;

	if (!ifname)
		return;

	if (!strncmp(ifname, area->srv6db.config.srv6_ifname, IF_NAMESIZE)) {
		/* The interface has not changed, nothing to do */
		return;
	}

	sr_debug("SRv6 interface for IS-IS area %s changed (old interface: %s, new interface: %s)",
		 area->area_tag, area->srv6db.config.srv6_ifname, ifname);

	/* Walk through all SIDs and uninstall them from the data plane */
	for (ALL_LIST_ELEMENTS_RO(area->srv6db.srv6_sids, node, sid)) {
		sr_debug("Uninstalling SID %pI6 from the data plane", &sid->sid);
		isis_zebra_srv6_sid_uninstall(area, sid);
	}

	strlcpy(area->srv6db.config.srv6_ifname, ifname, sizeof(area->srv6db.config.srv6_ifname));

	if (!if_lookup_by_name(area->srv6db.config.srv6_ifname, VRF_DEFAULT)) {
		sr_debug("Interface %s not yet exist in data plane, deferring SIDs installation until it's created",
			 area->srv6db.config.srv6_ifname);
		return;
	}

	/* Walk through all SIDs and re-install them into the data plane with the newly configured interface */
	for (ALL_LIST_ELEMENTS_RO(area->srv6db.srv6_sids, node, sid)) {
		sr_debug("Installing SID %pI6 from the data plane", &sid->sid);
		isis_zebra_srv6_sid_install(area, sid);
	}
}

/**
 * Allocate an SRv6 SID from an SRv6 locator.
 *
 * @param area		IS-IS area
 * @param locator	SRv6 locator
 * @param behavior	SRv6 Endpoint Behavior bound to the SID
 * @param sid_value	SRv6 SID value
 *
 * @result the allocated SID on success, NULL otherwise
 */
struct isis_srv6_sid *isis_srv6_sid_alloc(struct isis_area *area, struct srv6_locator *locator,
					  enum srv6_endpoint_behavior_codepoint behavior,
					  struct in6_addr *sid_value)
{
	struct isis_srv6_sid *sid = NULL;

	if (!area || !locator || !sid_value)
		return NULL;

	sid = XCALLOC(MTYPE_ISIS_SRV6_SID, sizeof(struct isis_srv6_sid));

	sid->sid = *sid_value;

	sid->behavior = behavior;
	isis_srv6_sid_structure_init(&sid->structure, locator, behavior);
	sid->locator = locator;
	sid->area = area;

	return sid;
}

void isis_srv6_sid_free(struct isis_srv6_sid *sid)
{
	XFREE(MTYPE_ISIS_SRV6_SID, sid);
}

/**
 * Delete all backup SRv6 End.X SIDs.
 *
 * @param area	IS-IS area
 * @param level	IS-IS level
 */
void isis_area_delete_backup_srv6_endx_sids(struct isis_area *area, int level)
{
	struct srv6_adjacency *sra;
	struct listnode *node, *nnode;

	for (ALL_LIST_ELEMENTS(area->srv6db.srv6_endx_sids, node, nnode, sra))
		if (sra->type == ISIS_SRV6_ADJ_BACKUP && (sra->adj->level & level))
			srv6_endx_sid_del(sra, true);
}

/* --- SRv6 End.X SID management functions ------------------- */

/**
 * Create the logical adjacency before requesting its SID representations.
 *
 * @param adj	   IS-IS Adjacency
 * @param backup   True to initialize backup Adjacency SID
 * @param nexthops List of backup nexthops (for backup End.X SIDs only)
 */
struct srv6_adjacency *srv6_endx_sid_alloc(struct isis_adjacency *adj, bool backup,
					   struct list *nexthops)
{
	struct isis_circuit *circuit = adj->circuit;
	struct isis_area *area = circuit->area;
	struct srv6_adjacency *sra;
	struct in6_addr nexthop;
	struct srv6_locator *locator;
	uint32_t behavior;

	if (!area || !area->srv6db.srv6_locator)
		return NULL;

	sr_debug("ISIS-SRv6 (%s): Add %s End.X SID", area->area_tag, backup ? "Backup" : "Primary");

	/* Determine nexthop IP address */
	if (!circuit->ipv6_router || !adj->ll_ipv6_count)
		return NULL;

	locator = area->srv6db.srv6_locator;

	nexthop = adj->ll_ipv6_addrs[0];

	behavior = (CHECK_FLAG(locator->flags, SRV6_LOCATOR_USID))
			   ? SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID
			   : SRV6_ENDPOINT_BEHAVIOR_END_X;

	sra = XCALLOC(MTYPE_ISIS_SRV6_INFO, sizeof(*sra));
	sra->type = backup ? ISIS_SRV6_ADJ_BACKUP : ISIS_SRV6_ADJ_NORMAL;
	sra->behavior = behavior;
	sra->locator = locator;
	isis_srv6_sid_structure_init(&sra->structure, locator, behavior);
	sra->nexthop = nexthop;
	sra->ifindex = circuit->interface->ifindex;
	sra->backup_nexthops = nexthops;
	sra->adj = adj;
	if (backup)
		SET_FLAG(sra->flags, EXT_SUBTLV_LINK_SRV6_ENDX_SID_BFLG);

	listnode_add(area->srv6db.srv6_endx_sids, sra);
	listnode_add(adj->srv6_endx_sids, sra);
	return sra;
}

static void srv6_endx_sid_unadvertise(struct srv6_adjacency *sra)
{
	struct isis_circuit *circuit = sra->adj->circuit;
	struct srv6_adjacency *other;
	struct listnode *node;

	if (!sra->u.endx_sid)
		return;
	for (ALL_LIST_ELEMENTS_RO(circuit->area->srv6db.srv6_endx_sids, node, other)) {
		if (other != sra && other->u.endx_sid == sra->u.endx_sid) {
			sra->u.endx_sid = NULL;
			return;
		}
	}

	if (circuit->circ_type == CIRCUIT_T_BROADCAST)
		isis_tlvs_del_srv6_lan_endx_sid(circuit->ext, sra->u.lendx_sid);
	else
		isis_tlvs_del_srv6_endx_sid(circuit->ext, sra->u.endx_sid);
	sra->u.endx_sid = NULL;
}

/* Return true only when the advertised (combined) SID changes. */
bool srv6_endx_sid_update(struct srv6_adjacency *sra, const struct in6_addr *sid_value,
			  bool is_localonly)
{
	struct srv6_adjacency_sid *state = is_localonly ? &sra->localonly : &sra->combined;
	struct isis_circuit *circuit = sra->adj->circuit;
	struct isis_srv6_endx_sid_subtlv *adj_sid;
	struct isis_srv6_lan_endx_sid_subtlv *ladj_sid;
	struct srv6_adjacency *other;
	struct listnode *node;
	uint8_t arg_len = sra->structure.arg_len;

	if (state->allocated && IPV6_ADDR_SAME(&state->sid, sid_value)) {
		isis_zebra_srv6_adj_sid_install(sra, is_localonly);
		if (is_localonly || sra->u.endx_sid)
			return false;
	} else {
		isis_zebra_srv6_adj_sid_uninstall(sra, is_localonly);
		state->sid = *sid_value;
		state->allocated = true;
		isis_zebra_srv6_adj_sid_install(sra, is_localonly);
	}
	if (is_localonly)
		return false;

	srv6_endx_sid_unadvertise(sra);
	/* The circuit's sub-TLV list is shared by its L1 and L2 adjacencies. */
	for (ALL_LIST_ELEMENTS_RO(circuit->area->srv6db.srv6_endx_sids, node, other)) {
		if (other != sra && other->adj->circuit == circuit && other->type == sra->type &&
		    other->u.endx_sid && IPV6_ADDR_SAME(&other->combined.sid, sid_value) &&
		    memcmp(other->adj->sysid, sra->adj->sysid, ISIS_SYS_ID_LEN) == 0) {
			sra->u = other->u;
			return false;
		}
	}
	if (!circuit->ext)
		circuit->ext = isis_alloc_ext_subtlvs();

	/* RFC 9800: NEXT-CSID arguments occupy the remaining SID bits. */
	if (sra->behavior == SRV6_ENDPOINT_BEHAVIOR_END_X_NEXT_CSID)
		arg_len = IPV6_MAX_BITLEN - sra->structure.loc_block_len -
			  sra->structure.loc_node_len - sra->structure.func_len;

	switch (circuit->circ_type) {
	/* SRv6 LAN End.X SID for Broadcast interface section #8.2 */
	case CIRCUIT_T_BROADCAST:
		ladj_sid = XCALLOC(MTYPE_ISIS_SUBTLV, sizeof(*ladj_sid));
		memcpy(ladj_sid->neighbor_id, sra->adj->sysid, sizeof(ladj_sid->neighbor_id));
		ladj_sid->flags = sra->flags;
		ladj_sid->algorithm = SR_ALGORITHM_SPF;
		ladj_sid->weight = 0;
		ladj_sid->behavior = sra->behavior;
		ladj_sid->sid = state->sid;
		ladj_sid->subsubtlvs =
			isis_alloc_subsubtlvs(ISIS_CONTEXT_SUBSUBTLV_SRV6_LAN_ENDX_SID);
		ladj_sid->subsubtlvs->srv6_sid_structure =
			XCALLOC(MTYPE_ISIS_SUBSUBTLV,
				sizeof(*ladj_sid->subsubtlvs->srv6_sid_structure));
		ladj_sid->subsubtlvs->srv6_sid_structure->loc_block_len =
			sra->structure.loc_block_len;
		ladj_sid->subsubtlvs->srv6_sid_structure->loc_node_len =
			sra->structure.loc_node_len;
		ladj_sid->subsubtlvs->srv6_sid_structure->func_len = sra->structure.func_len;
		ladj_sid->subsubtlvs->srv6_sid_structure->arg_len = arg_len;
		isis_tlvs_add_srv6_lan_endx_sid(circuit->ext, ladj_sid);
		sra->u.lendx_sid = ladj_sid;
		break;
	/* SRv6 End.X SID for Point to Point interface section #8.1 */
	case CIRCUIT_T_P2P:
		adj_sid = XCALLOC(MTYPE_ISIS_SUBTLV, sizeof(*adj_sid));
		adj_sid->flags = sra->flags;
		adj_sid->algorithm = SR_ALGORITHM_SPF;
		adj_sid->weight = 0;
		adj_sid->behavior = sra->behavior;
		adj_sid->sid = state->sid;
		adj_sid->subsubtlvs = isis_alloc_subsubtlvs(ISIS_CONTEXT_SUBSUBTLV_SRV6_ENDX_SID);
		adj_sid->subsubtlvs->srv6_sid_structure =
			XCALLOC(MTYPE_ISIS_SUBSUBTLV,
				sizeof(*adj_sid->subsubtlvs->srv6_sid_structure));
		adj_sid->subsubtlvs->srv6_sid_structure->loc_block_len =
			sra->structure.loc_block_len;
		adj_sid->subsubtlvs->srv6_sid_structure->loc_node_len = sra->structure.loc_node_len;
		adj_sid->subsubtlvs->srv6_sid_structure->func_len = sra->structure.func_len;
		adj_sid->subsubtlvs->srv6_sid_structure->arg_len = arg_len;
		isis_tlvs_add_srv6_endx_sid(circuit->ext, adj_sid);
		sra->u.endx_sid = adj_sid;
		break;
	default:
		flog_err(EC_LIB_DEVELOPMENT, "%s: unexpected circuit type: %u", __func__,
			 circuit->circ_type);
		exit(1);
	}

	return true;
}

/* L1/L2 LAN adjacencies can share a single SID Manager context. */
static bool srv6_endx_sid_shared(struct srv6_adjacency *sra, bool is_localonly)
{
	struct srv6_adjacency *other;
	struct listnode *node;
	struct srv6_adjacency_sid *state = is_localonly ? &sra->localonly : &sra->combined;
	struct srv6_adjacency_sid *other_state;

	for (ALL_LIST_ELEMENTS_RO(sra->adj->circuit->area->srv6db.srv6_endx_sids, node, other)) {
		if (other == sra || other->ifindex != sra->ifindex ||
		    !IPV6_ADDR_SAME(&other->nexthop, &sra->nexthop) ||
		    strcmp(other->locator->name, sra->locator->name) != 0)
			continue;
		other_state = is_localonly ? &other->localonly : &other->combined;
		if (!other_state->requested && !other_state->allocated)
			continue;
		/* Preserve FIB ownership even if the other allocation reply is pending. */
		if (!other_state->allocated && state->allocated) {
			other_state->sid = state->sid;
			other_state->allocated = true;
		}
		other_state->installed |= state->installed;
		return true;
	}
	return false;
}

static void srv6_endx_sid_cleanup(struct srv6_adjacency *sra, bool is_localonly, bool release)
{
	struct srv6_adjacency_sid *state = is_localonly ? &sra->localonly : &sra->combined;
	struct srv6_sid_ctx ctx = {};

	if (srv6_endx_sid_shared(sra, is_localonly))
		return;
	if (release && (state->requested || state->allocated)) {
		ctx.behavior = ZEBRA_SEG6_LOCAL_ACTION_END_X;
		ctx.nh6 = sra->nexthop;
		ctx.ifindex = sra->ifindex;
		isis_zebra_release_srv6_sid(&ctx, sra->locator->name, is_localonly);
	}
	isis_zebra_srv6_adj_sid_uninstall(sra, is_localonly);
}

void srv6_endx_sid_del(struct srv6_adjacency *sra, bool release)
{
	struct isis_area *area = sra->adj->circuit->area;

	sr_debug("ISIS-SRv6 (%s): Delete SRv6 End.X SID", area->area_tag);
	srv6_endx_sid_cleanup(sra, false, release);
	srv6_endx_sid_cleanup(sra, true, release);
	srv6_endx_sid_unadvertise(sra);

	if (sra->type == ISIS_SRV6_ADJ_BACKUP && sra->backup_nexthops) {
		sra->backup_nexthops->del = (void (*)(void *))isis_nexthop_delete;
		list_delete(&sra->backup_nexthops);
	}

	/* Remove Adjacency-SID from the SRDB */
	listnode_delete(area->srv6db.srv6_endx_sids, sra);
	listnode_delete(sra->adj->srv6_endx_sids, sra);
	XFREE(MTYPE_ISIS_SRV6_INFO, sra);
}

/**
 * Lookup SRv6 End.X SID by type.
 *
 * @param adj	  IS-IS Adjacency
 * @param type    SRv6 End.X SID type
 */
struct srv6_adjacency *isis_srv6_endx_sid_find(struct isis_adjacency *adj, enum srv6_adj_type type)
{
	struct srv6_adjacency *sra;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(adj->srv6_endx_sids, node, sra))
		if (sra->type == type)
			return sra;

	return NULL;
}

/**
 * Remove all SRv6 End.X SIDs associated to an adjacency that is going down.
 *
 * @param adj	IS-IS Adjacency
 *
 * @return	0
 */
static int srv6_adj_state_change(struct isis_adjacency *adj)
{
	struct srv6_adjacency *sra;
	struct listnode *node, *nnode;

	if (!adj->circuit->area->srv6db.config.enabled)
		return 0;

	if (adj->adj_state == ISIS_ADJ_UP) {
		isis_zebra_request_srv6_sid_endx(adj);
		return 0;
	}

	for (ALL_LIST_ELEMENTS(adj->srv6_endx_sids, node, nnode, sra))
		srv6_endx_sid_del(sra, true);

	return 0;
}

/**
 * When IS-IS Adjacency got one or more IPv6 addresses, add new
 * IPv6 address to corresponding SRv6 End.X SID accordingly.
 *
 * @param adj	  IS-IS Adjacency
 * @param family  Inet Family (IPv4 or IPv6)
 * @param global  Indicate if it concerns the Local or Global IPv6 addresses
 *
 * @return	  0
 */
static int srv6_adj_ip_enabled(struct isis_adjacency *adj, int family, bool global)
{
	if (!adj->circuit->area->srv6db.config.enabled || global || family != AF_INET6)
		return 0;

	isis_zebra_request_srv6_sid_endx(adj);

	return 0;
}

/**
 * When IS-IS Adjacency doesn't have any IPv6 addresses anymore,
 * delete the corresponding SRv6 End.X SID(s) accordingly.
 *
 * @param adj	  IS-IS Adjacency
 * @param family  Inet Family (IPv4 or IPv6)
 * @param global  Indicate if it concerns the Local or Global IPv6 addresses
 *
 * @return	  0
 */
static int srv6_adj_ip_disabled(struct isis_adjacency *adj, int family, bool global)
{
	struct srv6_adjacency *sra;
	struct listnode *node, *nnode;

	if (!adj->circuit->area->srv6db.config.enabled || global || family != AF_INET6)
		return 0;

	for (ALL_LIST_ELEMENTS(adj->srv6_endx_sids, node, nnode, sra))
		srv6_endx_sid_del(sra, true);

	return 0;
}

/**
 * Show Segment Routing over IPv6 (SRv6) Node.
 *
 * @param vty	VTY output
 * @param area	IS-IS area
 * @param level	IS-IS level
 */
static void show_node(struct vty *vty, struct isis_area *area, int level)
{
	struct isis_lsp *lsp;
	struct ttable *tt;

	vty_out(vty, " IS-IS %s SRv6-Nodes:\n\n", circuit_t2string(level));

	/* Prepare table. */
	tt = ttable_new(&ttable_styles[TTSTYLE_BLANK]);
	ttable_add_row(tt,
		       "System ID|Algorithm|SRH Max SL|SRH Max End Pop|SRH Max H.encaps|SRH Max End D");
	tt->style.cell.rpad = 2;
	tt->style.corner = '+';
	ttable_restyle(tt);
	ttable_rowseps(tt, 0, BOTTOM, true, '-');

	frr_each (lspdb, &area->lspdb[level - 1], lsp) {
		struct isis_router_cap *cap;

		if (!lsp->tlvs)
			continue;
		cap = lsp->tlvs->router_cap;
		if (!cap)
			continue;

		ttable_add_row(tt, "%pSY|%s|%u|%u|%u|%u", lsp->hdr.lsp_id,
			       cap->algo[0] == SR_ALGORITHM_SPF ? "SPF" : "S-SPF",
			       cap->srv6_msd.max_seg_left_msd, cap->srv6_msd.max_end_pop_msd,
			       cap->srv6_msd.max_h_encaps_msd, cap->srv6_msd.max_end_d_msd);
	}

	/* Dump the generated table. */
	if (tt->nrows > 1) {
		char *table;

		table = ttable_dump(tt, "\n");
		vty_out(vty, "%s\n", table);
		XFREE(MTYPE_TMP_TTABLE, table);
	}
	ttable_del(tt);
}

DEFUN(show_srv6_node, show_srv6_node_cmd,
      "show " PROTO_NAME " segment-routing srv6 node",
      SHOW_STR
      PROTO_HELP
      "Segment-Routing\n"
      "Segment-Routing over IPv6 (SRv6)\n"
      "SRv6 node\n")
{
	struct isis_area *area;
	struct isis *isis;

	frr_each (isis_instance_list, &im->isis, isis) {
		frr_each (isis_area_list, &isis->area_list, area) {
			vty_out(vty, "Area %s:\n", area->area_tag ? area->area_tag : "null");
			if (!area->srv6db.config.enabled) {
				vty_out(vty, " SRv6 is disabled\n");
				continue;
			}
			for (int level = ISIS_LEVEL1; level <= ISIS_LEVELS; level++)
				show_node(vty, area, level);
		}
	}

	return CMD_SUCCESS;
}

int isis_srv6_ifp_up_notify(struct interface *ifp)
{
	struct isis *isis = isis_lookup_by_vrfid(VRF_DEFAULT);
	struct listnode *node2;
	struct isis_area *area;
	struct isis_srv6_sid *sid;

	if (!isis)
		return 0;

	/* Walk through all areas of the ISIS instance */
	frr_each (isis_area_list, &isis->area_list, area) {
		/* Skip area, if SRv6 is not enabled */
		if (!area->srv6db.config.enabled)
			continue;

		/* Skip area if the interface is not the one configured for SRv6 */
		if (strncmp(area->srv6db.config.srv6_ifname, ifp->name, IF_NAMESIZE))
			continue;

		sr_debug("Interface %s went up. Installing SIDs for area %s in data plane",
			 ifp->name, area->area_tag);

		/* Walk through all SIDs and re-install them into the data plane with the newly configured interface */
		for (ALL_LIST_ELEMENTS_RO(area->srv6db.srv6_sids, node2, sid)) {
			sr_debug("Installing SID %pI6 from the data plane", &sid->sid);
			isis_zebra_srv6_sid_install(area, sid);
		}
	}

	return 0;
}

/* Discard local state without releasing SID Manager ownership. */
void isis_srv6_locator_reset(struct isis_area *area, bool retain_locator)
{
	struct listnode *node, *nnode;
	struct isis_srv6_sid *sid;
	struct srv6_adjacency *sra;
	struct srv6_locator_chunk *chunk;

	for (ALL_LIST_ELEMENTS(area->srv6db.srv6_sids, node, nnode, sid)) {
		isis_zebra_srv6_sid_uninstall(area, sid);
		listnode_delete(area->srv6db.srv6_sids, sid);
		isis_srv6_sid_free(sid);
	}
	for (ALL_LIST_ELEMENTS(area->srv6db.srv6_endx_sids, node, nnode, sra))
		srv6_endx_sid_del(sra, false);
	for (ALL_LIST_ELEMENTS(area->srv6db.srv6_locator_chunks, node, nnode, chunk)) {
		listnode_delete(area->srv6db.srv6_locator_chunks, chunk);
		srv6_locator_chunk_free(&chunk);
	}
	if (!retain_locator) {
		srv6_locator_free(area->srv6db.srv6_locator);
		area->srv6db.srv6_locator = NULL;
	}
	lsp_regenerate_schedule(area, area->is_type, 0);
}

/* Rebuild SRv6 state whenever the connection with Zebra is established. */
void isis_srv6_locators_request(void)
{
	struct isis *isis = isis_lookup_by_vrfid(VRF_DEFAULT);
	struct isis_area *area;

	if (!isis)
		return;

	frr_each (isis_area_list, &isis->area_list, area)
		if (area->srv6db.config.enabled &&
		    area->srv6db.config.srv6_locator_name[0] != '\0') {
			isis_srv6_locator_reset(area, false);
			isis_zebra_srv6_manager_get_locator(area->srv6db.config.srv6_locator_name);
		}
}

/**
 * IS-IS SRv6 initialization for given area.
 *
 * @param area	IS-IS area
 */
void isis_srv6_area_init(struct isis_area *area)
{
	struct isis_srv6_db *srv6db;

	if (!area)
		return;

	srv6db = &area->srv6db;

	sr_debug("ISIS-SRv6 (%s): Initialize Segment Routing SRv6 DB", area->area_tag);

	/* Initialize SRv6 Data Base */
	memset(srv6db, 0, sizeof(*srv6db));
	srv6db->srv6_endx_sids = list_new();

	/* Pull defaults from the YANG module */
#ifndef FABRICD
	srv6db->config.enabled = yang_get_default_bool("%s/enabled", ISIS_SRV6);
	srv6db->config.max_seg_left_msd = yang_get_default_uint8("%s/msd/node-msd/max-segs-left",
								 ISIS_SRV6);
	srv6db->config.max_end_pop_msd = yang_get_default_uint8("%s/msd/node-msd/max-end-pop",
								ISIS_SRV6);
	srv6db->config.max_h_encaps_msd = yang_get_default_uint8("%s/msd/node-msd/max-h-encaps",
								 ISIS_SRV6);
	srv6db->config.max_end_d_msd = yang_get_default_uint8("%s/msd/node-msd/max-end-d",
							      ISIS_SRV6);
	strlcpy(srv6db->config.srv6_ifname, yang_get_default_string("%s/interface", ISIS_SRV6),
		sizeof(srv6db->config.srv6_ifname));
#else
	srv6db->config.enabled = false;
	srv6db->config.max_seg_left_msd = ISIS_DEFAULT_SRV6_MAX_SEG_LEFT_MSD;
	srv6db->config.max_end_pop_msd = ISIS_DEFAULT_SRV6_MAX_END_POP_MSD;
	srv6db->config.max_h_encaps_msd = ISIS_DEFAULT_SRV6_MAX_H_ENCAPS_MSD;
	srv6db->config.max_end_d_msd = ISIS_DEFAULT_SRV6_MAX_END_D_MSD;
	strlcpy(srv6db->config.srv6_ifname, DEFAULT_SRV6_IFNAME,
		sizeof(srv6db->config.srv6_ifname));
#endif

	/* Initialize SRv6 Locator chunks list */
	srv6db->srv6_locator_chunks = list_new();

	/* Initialize SRv6 SIDs list */
	srv6db->srv6_sids = list_new();
	srv6db->srv6_sids->del = (void (*)(void *))isis_srv6_sid_free;
}

/**
 * Terminate IS-IS SRv6 for the given area.
 *
 * @param area	IS-IS area
 */
void isis_srv6_area_term(struct isis_area *area)
{
	struct isis_srv6_db *srv6db = &area->srv6db;
	struct srv6_adjacency *sra;
	struct listnode *node, *nnode;
	struct srv6_locator_chunk *chunk;

	sr_debug("ISIS-SRv6 (%s): Terminate SRv6", area->area_tag);

	/* Uninstall all local SRv6 End.X SIDs */
	if (area->srv6db.config.enabled)
		for (ALL_LIST_ELEMENTS(area->srv6db.srv6_endx_sids, node, nnode, sra))
			srv6_endx_sid_del(sra, true);

	/* Free SRv6 Locator chunks list */
	for (ALL_LIST_ELEMENTS(srv6db->srv6_locator_chunks, node, nnode, chunk))
		srv6_locator_chunk_free(&chunk);
	list_delete(&srv6db->srv6_locator_chunks);

	srv6_locator_free(area->srv6db.srv6_locator);
	area->srv6db.srv6_locator = NULL;

	/* Free SRv6 SIDs list */
	list_delete(&srv6db->srv6_sids);
	list_delete(&srv6db->srv6_endx_sids);
}

/**
 * IS-IS SRv6 global initialization.
 */
void isis_srv6_init(void)
{
	install_element(VIEW_NODE, &show_srv6_node_cmd);

	/* Register hooks. */
	hook_register(isis_adj_state_change_hook, srv6_adj_state_change);
	hook_register(isis_adj_ip_enabled_hook, srv6_adj_ip_enabled);
	hook_register(isis_adj_ip_disabled_hook, srv6_adj_ip_disabled);
}

/**
 * IS-IS SRv6 global terminate.
 */
void isis_srv6_term(void)
{
	/* Unregister hooks. */
	hook_unregister(isis_adj_state_change_hook, srv6_adj_state_change);
	hook_unregister(isis_adj_ip_enabled_hook, srv6_adj_ip_enabled);
	hook_unregister(isis_adj_ip_disabled_hook, srv6_adj_ip_disabled);
}
