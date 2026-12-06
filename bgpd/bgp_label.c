// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP carrying label information
 * Copyright (C) 2013 Cumulus Networks, Inc.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "prefix.h"
#include "zclient.h"
#include "stream.h"
#include "network.h"
#include "log.h"
#include "memory.h"
#include "nexthop.h"
#include "mpls.h"
#include "jhash.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"

extern struct zclient *bgp_zclient;


/* MPLS Labels hash routines. */
static struct hash *labels_hash;

static void *bgp_labels_hash_alloc(void *p)
{
	const struct bgp_labels *labels = p;
	struct bgp_labels *new;
	uint8_t i;

	new = XCALLOC(MTYPE_BGP_LABELS, sizeof(struct bgp_labels));

	new->num_labels = labels->num_labels;
	for (i = 0; i < labels->num_labels; i++)
		new->label[i] = labels->label[i];

	return new;
}

static uint32_t bgp_labels_hash_key_make(const void *p)
{
	const struct bgp_labels *labels = p;
	uint32_t key = 0;

	if (labels->num_labels)
		key = jhash(&labels->label,
			    labels->num_labels * sizeof(mpls_label_t), key);

	return key;
}

static bool bgp_labels_hash_cmp(const void *p1, const void *p2)
{
	return bgp_labels_cmp(p1, p2);
}

void bgp_labels_init(void)
{
	labels_hash = hash_create(bgp_labels_hash_key_make, bgp_labels_hash_cmp,
				  "BGP Labels hash");
}

/*
 * special for hash_clean below
 */
static void bgp_labels_free(void *labels)
{
	XFREE(MTYPE_BGP_LABELS, labels);
}

void bgp_labels_finish(void)
{
	hash_clean_and_free(&labels_hash, bgp_labels_free);
}

struct bgp_labels *bgp_labels_intern(struct bgp_labels *labels)
{
	struct bgp_labels *find;

	if (!labels)
		return NULL;

	if (!labels->num_labels)
		/* do not intern void labels structure */
		return NULL;

	find = (struct bgp_labels *)hash_get(labels_hash, labels,
					     bgp_labels_hash_alloc);
	find->refcnt++;

	return find;
}

void bgp_labels_unintern(struct bgp_labels **plabels)
{
	struct bgp_labels *labels = *plabels;
	struct bgp_labels *ret;

	if (!*plabels)
		return;

	/* Decrement labels reference. */
	labels->refcnt--;

	/* If reference becomes zero then free labels object. */
	if (labels->refcnt == 0) {
		ret = hash_release(labels_hash, labels);
		assert(ret != NULL);
		bgp_labels_free(labels);
		*plabels = NULL;
	}
}

bool bgp_labels_cmp(const struct bgp_labels *labels1,
		    const struct bgp_labels *labels2)
{
	uint8_t i;

	if (!labels1 && !labels2)
		return true;

	if (!labels1 && labels2)
		return false;

	if (labels1 && !labels2)
		return false;

	if (labels1->num_labels != labels2->num_labels)
		return false;

	for (i = 0; i < labels1->num_labels; i++) {
		if (labels1->label[i] != labels2->label[i])
			return false;
	}

	return true;
}

int bgp_parse_fec_update(void)
{
	struct stream *s;
	struct bgp_dest *dest;
	struct bgp *bgp;
	struct bgp_table *table;
	struct prefix p;
	uint32_t label;
	afi_t afi;
	safi_t safi;

	s = bgp_zclient->ibuf;

	memset(&p, 0, sizeof(p));
	p.family = stream_getw(s);
	p.prefixlen = stream_getc(s);
	stream_get(p.u.val, s, PSIZE(p.prefixlen));
	label = stream_getl(s);

	/* hack for the bgp instance & SAFI = have to send/receive it */
	afi = family2afi(p.family);
	safi = SAFI_UNICAST;
	bgp = bgp_get_default();
	if (!bgp) {
		zlog_debug("no default bgp instance");
		return -1;
	}

	table = bgp->rib[afi][safi];
	if (!table) {
		zlog_debug("no %u unicast table", p.family);
		return -1;
	}
	dest = bgp_node_lookup(table, &p);
	if (!dest) {
		zlog_debug("no node for the prefix");
		return -1;
	}

	/* treat it as implicit withdraw - the label is invalid */
	if (label == MPLS_INVALID_LABEL)
		bgp_unset_valid_label(&dest->local_label);
	else {
		dest->local_label = mpls_lse_encode(label, 0, 0, 1);
		bgp_set_valid_label(&dest->local_label);
	}
	SET_FLAG(dest->flags, BGP_NODE_LABEL_CHANGED);
	bgp_process(bgp, dest, NULL, afi, safi);
	bgp_dest_unlock_node(dest);
	return 1;
}

void bgp_adv_label(struct bgp_dest *dest, struct bgp_path_info *pi, struct peer *to, afi_t afi,
		   safi_t safi, mpls_label_t *labels, uint8_t *num_labels)
{
	struct peer *from;
	int reflect;
	uint8_t i;
	bool use_local_label = true;

	labels[0] = MPLS_INVALID_LABEL;
	if (!dest || !pi || !to) {
		*num_labels = 0;
		return;
	}

	from = pi->peer;
	reflect =
		((from->sort == BGP_PEER_IBGP) && (to->sort == BGP_PEER_IBGP));

	if (reflect
	    && !CHECK_FLAG(to->af_flags[afi][safi],
			   PEER_FLAG_FORCE_NEXTHOP_SELF))
		use_local_label = false;

	if (CHECK_FLAG(to->af_flags[afi][safi], PEER_FLAG_NEXTHOP_UNCHANGED))
		use_local_label = false;

	if (use_local_label) {
		*num_labels = 1;
		labels[0] = dest->local_label;
	} else {
		*num_labels = BGP_PATH_INFO_NUM_LABELS(pi);
		for (i = 0; i < *num_labels; i++)
			labels[i] = pi->extra->labels->label[i];
	}
}

static void bgp_send_fec_register_label_msg(struct bgp_dest *dest, bool reg,
					    uint32_t label_index)
{
	struct stream *s;
	int command;
	const struct prefix *p;
	uint16_t flags = 0;
	size_t flags_pos = 0;
	mpls_label_t *local_label = &(dest->local_label);
	uint32_t ttl = 0;
	uint32_t bos = 0;
	uint32_t exp = 0;
	mpls_label_t label = MPLS_INVALID_LABEL;
	bool have_label_to_reg;

	mpls_lse_decode(*local_label, &label, &ttl, &exp, &bos);

	have_label_to_reg = bgp_is_valid_label(local_label) &&
			    label != MPLS_LABEL_IMPLICIT_NULL;

	p = bgp_dest_get_prefix(dest);

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return;

	if (BGP_DEBUG(labelpool, LABELPOOL)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

		zlog_debug("%s: FEC %sregister (%s:%u:%u)%pBD label_index=%u label=%u", __func__,
			   reg ? "" : "un", dv.name, dv.id, dv.table_id, dest, label_index,
			   label);
	}
	/* If the route node has a local_label assigned or the
	 * path node has an MPLS SR label index allowing zebra to
	 * derive the label, proceed with registration. */
	s = bgp_zclient->obuf;
	stream_reset(s);
	command = (reg) ? ZEBRA_FEC_REGISTER : ZEBRA_FEC_UNREGISTER;
	zclient_create_header(s, command, VRF_DEFAULT);
	flags_pos = stream_get_endp(s); /* save position of 'flags' */
	stream_putw(s, flags);		/* initial flags */
	stream_putw(s, PREFIX_FAMILY(p));
	stream_put_prefix(s, p);
	if (reg) {
		/* label index takes precedence over auto-assigned label. */
		if (label_index != 0) {
			SET_FLAG(flags, ZEBRA_FEC_REGISTER_LABEL_INDEX);
			stream_putl(s, label_index);
		} else if (have_label_to_reg) {
			SET_FLAG(flags, ZEBRA_FEC_REGISTER_LABEL);
			stream_putl(s, label);
		}
		SET_FLAG(dest->flags, BGP_NODE_REGISTERED_FOR_LABEL);
	} else
		UNSET_FLAG(dest->flags, BGP_NODE_REGISTERED_FOR_LABEL);

	/* Set length and flags */
	stream_putw_at(s, 0, stream_get_endp(s));

	/*
	 * We only need to write new flags if this is a register
	 */
	if (reg)
		stream_putw_at(s, flags_pos, flags);

	zclient_send_message(bgp_zclient);
}

/**
 * This is passed as the callback function to bgp_labelpool.c:bgp_lp_get()
 * by bgp_reg_dereg_for_label() when a label needs to be obtained from
 * label pool.
 * Note that it will reject the allocated label if a label index is found,
 * because the label index supposes predictable labels
 */
int bgp_reg_for_label_callback(mpls_label_t new_label, void *labelid,
			       bool allocated)
{
	struct bgp_dest *dest;

	dest = labelid;

	/*
	 * if the route had been removed or the request has gone then reject
	 * the allocated label. The requesting code will have done what is
	 * required to allocate the correct label
	 */
	if (!CHECK_FLAG(dest->flags, BGP_NODE_LABEL_REQUESTED)) {
		bgp_dest_unlock_node(dest);
		return -1;
	}

	dest = bgp_dest_unlock_node(dest);
	assert(dest);

	if (BGP_DEBUG(labelpool, LABELPOOL)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

		zlog_debug("%s: FEC (%s:%u:%u)%pBD label=%u, allocated=%d", __func__, dv.name,
			   dv.id, dv.table_id, dest, new_label, allocated);
	}

	if (!allocated) {
		/*
		 * previously-allocated label is now invalid, set to implicit
		 * null until new label arrives
		 */
		if (CHECK_FLAG(dest->flags, BGP_NODE_REGISTERED_FOR_LABEL)) {
			UNSET_FLAG(dest->flags, BGP_NODE_LABEL_REQUESTED);
			dest->local_label = mpls_lse_encode(
				MPLS_LABEL_IMPLICIT_NULL, 0, 0, 1);
			bgp_set_valid_label(&dest->local_label);
		}
	}

	dest->local_label = mpls_lse_encode(new_label, 0, 0, 1);
	bgp_set_valid_label(&dest->local_label);

	/*
	 * Get back to registering the FEC
	 */
	bgp_send_fec_register_label_msg(dest, true, 0);

	return 0;
}

void bgp_reg_dereg_for_label(struct bgp_dest *dest, struct bgp_path_info *pi,
			     bool reg)
{
	bool with_label_index = false;
	const struct prefix *p;
	bool have_label_to_reg;
	uint32_t ttl = 0;
	uint32_t bos = 0;
	uint32_t exp = 0;
	mpls_label_t label = MPLS_INVALID_LABEL;

	mpls_lse_decode(dest->local_label, &label, &ttl, &exp, &bos);

	have_label_to_reg = bgp_is_valid_label(&dest->local_label) &&
			    label != MPLS_LABEL_IMPLICIT_NULL;

	p = bgp_dest_get_prefix(dest);

	if (BGP_DEBUG(labelpool, LABELPOOL))
		zlog_debug("%s: %pFX: %s ", __func__, p,
			   (reg ? "reg" : "dereg"));

	if (reg) {
		assert(pi);
		/*
		 * Determine if we will let zebra should derive label from
		 * label index instead of bgpd requesting from label pool
		 */
		if (bgp_attr_exists(pi->attr, BGP_ATTR_PREFIX_SID) &&
		    pi->attr->label_index != BGP_INVALID_LABEL_INDEX) {
			with_label_index = true;
			UNSET_FLAG(dest->flags, BGP_NODE_LABEL_REQUESTED);
		} else {
			/*
			 * If no label has been registered -- assume any label
			 * from label pool will do. This means that label index
			 * always takes precedence over auto-assigned labels.
			 */
			if (!have_label_to_reg) {
				SET_FLAG(dest->flags, BGP_NODE_LABEL_REQUESTED);
				struct bgp_table *table;

				if (BGP_DEBUG(labelpool, LABELPOOL))
					zlog_debug(
						"%s: Requesting label from LP for %pFX",
						__func__, p);
				/* bgp_reg_for_label_callback() will deal with
				 * fec registration when it gets a label from
				 * the pool. This means we'll never register
				 * FECs withoutvalid labels.
				 */
				table = bgp_dest_table(dest);

				bgp_lp_get(LP_TYPE_BGP_LU, dest, table->bgp->vrf_id,
					   bgp_reg_for_label_callback);
				return;
			}
		}
	} else {
		UNSET_FLAG(dest->flags, BGP_NODE_LABEL_REQUESTED);
		bgp_lu_lp_release(dest, label);
	}

	bgp_send_fec_register_label_msg(
		dest, reg, with_label_index ? pi->attr->label_index : 0);
}

/* How the label field of a received labeled-unicast NLRI is encoded. */
enum bgp_nlri_labels_mode {
	/* RFC 8277 2.2: Multiple Labels Capability not negotiated, exactly
	 * one label, the S bit is ignored.
	 */
	BGP_NLRI_LABELS_SINGLE,
	/* RFC 8277 2.3: Multiple Labels Capability negotiated, the label
	 * stack ends with the label that has the S bit set.
	 */
	BGP_NLRI_LABELS_STACK,
	/* Not negotiated, but configured to accept a label stack anyway
	 * (pre-RFC 8277 behavior). Withdrawals may carry the label stack too.
	 */
	BGP_NLRI_LABELS_LEGACY,
};

/*
 * Fetch the label(s) from a labeled-unicast NLRI.
 *
 * Labels must have BGP_MAX_LABELS elements. The number of labels found in
 * the NLRI is returned in depth_pnt, only the first BGP_MAX_LABELS of them
 * are stored.
 *
 * Returns the number of octets taken by the label(s), or 0 if the label
 * field can't be parsed.
 */
static int bgp_nlri_get_labels(struct peer *peer, uint8_t *pnt, uint8_t plen, bool withdraw,
			       enum bgp_nlri_labels_mode mode, mpls_label_t *labels,
			       uint8_t *num_labels_pnt, uint8_t *depth_pnt)
{
	uint8_t *data = pnt;
	uint8_t *lim = pnt + plen;
	uint8_t llen = 0;
	uint8_t label_depth = 0;
	uint8_t num_labels = 0;
	mpls_label_t label = MPLS_INVALID_LABEL;
	mpls_label_t *label_pnt = &label;

	*num_labels_pnt = 0;
	*depth_pnt = 0;

	if (plen < BGP_LABEL_BYTES)
		return 0;

	/* RFC 8277 2.4: a withdrawal carries a 3-octet Compatibility field
	 * in place of the label(s). Its value MUST be ignored on reception,
	 * and it is never followed by further labels.
	 */
	if (withdraw && mode != BGP_NLRI_LABELS_LEGACY)
		return BGP_LABEL_BYTES;

	/* RFC 8277 2.2: without the Multiple Labels Capability only one
	 * label is bound to the prefix, and the S bit MUST be ignored.
	 */
	if (mode == BGP_NLRI_LABELS_SINGLE) {
		bgp_nlri_label_decode(&labels[0], data);
		label_set_bos(&labels[0]);
		*num_labels_pnt = 1;
		*depth_pnt = 1;
		return BGP_LABEL_BYTES;
	}

	for (; (data + BGP_LABEL_BYTES) <= lim; data += BGP_LABEL_BYTES) {
		/*
		 * Support only BGP_MAX_LABELS, read rest to local variable and
		 * discard, shouldn't be possible - see comment to BGP_MAX_LABELS
		 */
		if (num_labels < BGP_MAX_LABELS)
			label_pnt = &labels[num_labels++];
		else
			label_pnt = &label;

		bgp_nlri_label_decode(label_pnt, data);
		llen += BGP_LABEL_BYTES;

		label_depth += 1;

		/* Only the S bit ends the stack. A label value of 0 is IPv4
		 * explicit-null and may be followed by more labels.
		 */
		if (label_bos(label_pnt))
			break;

		/* Pre-RFC 8277 peers may set the Compatibility field of a
		 * withdrawal to 0x800000 or 0x000000, without S.
		 */
		if (withdraw && bgp_is_withdraw_label(label_pnt))
			break;
	}

	if (!label_bos(label_pnt) && !(withdraw && bgp_is_withdraw_label(label_pnt))) {
		flog_err(EC_BGP_INVALID_LABEL_STACK,
			 "%pBP rcvd UPDATE with invalid label stack - no bottom of stack", peer);
		return 0;
	}

	if (withdraw)
		return llen;

	*num_labels_pnt = num_labels;
	*depth_pnt = label_depth;

	return llen;
}

/*
 * Parse all NLRIs of a labeled-unicast MP_REACH/MP_UNREACH_NLRI.
 *
 * With dry_run, only validate the NLRIs and report in too_many whether any
 * of them binds more than max_labels labels, without touching the RIB.
 */
static int bgp_nlri_parse_label_nlris(struct peer *peer, struct attr *attr, struct bgp_nlri *packet,
				      bool mp_withdraw, enum bgp_nlri_labels_mode mode,
				      uint8_t max_labels, bool dry_run, bool *too_many)
{
	uint8_t *pnt;
	uint8_t *lim;
	struct prefix p;
	int psize = 0;
	int prefixlen;
	afi_t afi;
	safi_t safi;
	bool addpath_capable;
	uint32_t addpath_id;
	mpls_label_t labels[MPLS_MAX_LABELS] = { MPLS_INVALID_LABEL };
	uint8_t num_labels = 0;
	uint8_t label_depth = 0;
	uint8_t llen;

	pnt = packet->nlri;
	lim = pnt + packet->length;
	afi = packet->afi;
	safi = packet->safi;
	addpath_id = 0;

	addpath_capable = bgp_addpath_encode_rx(peer, afi, safi);

	for (; pnt < lim; pnt += psize) {
		/* Clear prefix structure. */
		memset(&p, 0, sizeof(p));

		if (addpath_capable) {

			/* When packet overflow occurs return immediately. */
			if (pnt + BGP_ADDPATH_ID_LEN > lim)
				return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;

			memcpy(&addpath_id, pnt, BGP_ADDPATH_ID_LEN);
			addpath_id = ntohl(addpath_id);
			pnt += BGP_ADDPATH_ID_LEN;

			if (pnt >= lim)
				return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;
		}

		/* Fetch prefix length. */
		prefixlen = *pnt++;
		p.family = afi2family(packet->afi);
		psize = PSIZE(prefixlen);

		/* sanity check against packet data */
		if ((pnt + psize) > lim) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error / L-U (prefix length %d exceeds packet size %u)",
				peer->host, prefixlen, (uint)(lim - pnt));
			return BGP_NLRI_PARSE_ERROR_PACKET_OVERFLOW;
		}

		/* Fill in the labels */
		llen = bgp_nlri_get_labels(peer, pnt, psize, mp_withdraw, mode, labels,
					   &num_labels, &label_depth);
		if (llen == 0) {
			flog_err(
				EC_BGP_UPDATE_RCV,
				"%s [Error] Update packet error (wrong label length 0)",
				peer->host);
			return BGP_NLRI_PARSE_ERROR_LABEL_LENGTH;
		}

		/* There needs to be at least one label */
		if (prefixlen < 24) {
			flog_err(EC_BGP_UPDATE_RCV,
				 "%s [Error] Update packet error (wrong label length %d)",
				 peer->host, prefixlen);
			return BGP_NLRI_PARSE_ERROR_LABEL_LENGTH;
		}

		p.prefixlen = prefixlen - BSIZE(llen);

		if ((afi == AFI_IP && p.prefixlen > IPV4_MAX_BITLEN)
		    || (afi == AFI_IP6 && p.prefixlen > IPV6_MAX_BITLEN))
			return BGP_NLRI_PARSE_ERROR_PREFIX_LENGTH;

		if (dry_run) {
			if (label_depth > max_labels)
				*too_many = true;
			continue;
		}

		/* Fetch prefix from NLRI packet */
		memcpy(&p.u.prefix, pnt + llen, psize - llen);

		/* Check address. */
		if (afi == AFI_IP && safi == SAFI_LABELED_UNICAST) {
			if (IN_CLASSD(ntohl(p.u.prefix4.s_addr))) {
				/* From RFC4271 Section 6.3:
				 *
				 * If a prefix in the NLRI field is semantically
				 * incorrect
				 * (e.g., an unexpected multicast IP address),
				 * an error SHOULD
				 * be logged locally, and the prefix SHOULD be
				 * ignored.
				  */
				flog_err(
					EC_BGP_UPDATE_RCV,
					"%s: IPv4 labeled-unicast NLRI is multicast address %pI4, ignoring",
					peer->host, &p.u.prefix4);
				continue;
			}
		}

		/* Check address. */
		if (afi == AFI_IP6 && safi == SAFI_LABELED_UNICAST) {
			if (IN6_IS_ADDR_LINKLOCAL(&p.u.prefix6)) {
				flog_err(
					EC_BGP_UPDATE_RCV,
					"%s: IPv6 labeled-unicast NLRI is link-local address %pI6, ignoring",
					peer->host, &p.u.prefix6);

				continue;
			}

			if (IN6_IS_ADDR_MULTICAST(&p.u.prefix6)) {
				flog_err(
					EC_BGP_UPDATE_RCV,
					"%s: IPv6 unicast NLRI is multicast address %pI6, ignoring",
					peer->host, &p.u.prefix6);

				continue;
			}
		}

		if (attr) {
			bgp_update(peer, &p, addpath_id, attr, packet->afi, safi, ZEBRA_ROUTE_BGP,
				   BGP_ROUTE_NORMAL, NULL, labels, num_labels, 0, NULL, NULL);
		} else {
			bgp_withdraw(peer, &p, addpath_id, packet->afi, SAFI_UNICAST,
				     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, NULL, labels, num_labels);
		}

		/* Do not send BGP notification twice when maximum-prefix count
		 * overflow.
		 */
		if (CHECK_FLAG(peer->sflags, PEER_STATUS_PREFIX_OVERFLOW))
			return BGP_NLRI_PARSE_ERROR_PREFIX_OVERFLOW;
	}

	/* Packet length consistency check. */
	if (pnt != lim) {
		flog_err(
			EC_BGP_UPDATE_RCV,
			"%s [Error] Update packet error / L-U (%td data remaining after parsing)",
			peer->host, lim - pnt);
		return BGP_NLRI_PARSE_ERROR_PACKET_LENGTH;
	}

	return BGP_NLRI_PARSE_OK;
}

/* The maximum number of labels we accept bound to a prefix from this peer. */
uint8_t bgp_multiple_labels_recv_max(const struct peer *peer, afi_t afi, safi_t safi)
{
	if (bgp_multiple_labels_negotiated(peer, afi, safi))
		return peer->multiple_labels[afi][safi].adv;

	if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_ACCEPT_MULTIPLE_LABELS))
		return BGP_MAX_LABELS;

	return 1;
}

static enum bgp_nlri_labels_mode bgp_nlri_labels_mode_get(const struct peer *peer, afi_t afi,
							  safi_t safi)
{
	if (bgp_multiple_labels_negotiated(peer, afi, safi))
		return BGP_NLRI_LABELS_STACK;

	if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_ACCEPT_MULTIPLE_LABELS))
		return BGP_NLRI_LABELS_LEGACY;

	return BGP_NLRI_LABELS_SINGLE;
}

/*
 * RFC 8277 2.1: an UPDATE that binds more labels to a prefix than we
 * announced we are prepared to receive MUST be treat-as-withdraw
 * (RFC 7606), i.e. every route it announces is withdrawn, also those in
 * other NLRI fields. So this is checked by the UPDATE handler before any
 * NLRI is applied.
 *
 * NLRIs which can't be parsed are left to bgp_nlri_parse_label().
 */
bool bgp_nlri_label_too_many(struct peer *peer, struct bgp_nlri *packet)
{
	afi_t afi = packet->afi;
	safi_t safi = packet->safi;
	enum bgp_nlri_labels_mode mode = bgp_nlri_labels_mode_get(peer, afi, safi);
	uint8_t max_labels = bgp_multiple_labels_recv_max(peer, afi, safi);
	bool too_many = false;

	/* No more than BGP_MAX_LABELS fit in an NLRI */
	if (mode != BGP_NLRI_LABELS_STACK || max_labels >= BGP_MAX_LABELS)
		return false;

	if (bgp_nlri_parse_label_nlris(peer, NULL, packet, false, mode, max_labels, true,
				       &too_many) != BGP_NLRI_PARSE_OK)
		return false;

	if (too_many)
		flog_warn(EC_BGP_INVALID_LABEL_STACK,
			  "%pBP rcvd UPDATE binding more than %u labels to a prefix (%s/%s), treat-as-withdraw",
			  peer, max_labels, afi2str(afi), safi2str(safi));

	return too_many;
}

int bgp_nlri_parse_label(struct peer *peer, struct attr *attr, struct bgp_nlri *packet,
			 bool mp_withdraw)
{
	afi_t afi = packet->afi;
	safi_t safi = packet->safi;

	return bgp_nlri_parse_label_nlris(peer, attr, packet, mp_withdraw,
					  bgp_nlri_labels_mode_get(peer, afi, safi),
					  bgp_multiple_labels_recv_max(peer, afi, safi), false,
					  NULL);
}

uint32_t decode_label(mpls_label_t *label_pnt)
{
	uint32_t l;
	uint8_t *pnt = (uint8_t *)label_pnt;

	l = ((uint32_t)*pnt++ << 12);
	l |= (uint32_t)*pnt++ << 4;
	l |= (uint32_t)((*pnt & 0xf0) >> 4);
	return l;
}

void encode_label_bos(mpls_label_t label, mpls_label_t *label_pnt, bool bos)
{
	uint8_t *pnt = (uint8_t *)label_pnt;

	if (pnt == NULL)
		return;
	if (label == BGP_PREVENT_VRF_2_VRF_LEAK) {
		*label_pnt = label;
		return;
	}
	*pnt++ = (label >> 12) & 0xff;
	*pnt++ = (label >> 4) & 0xff;
	*pnt++ = ((label << 4) + (bos ? 1 : 0)) & 0xff;
}

void encode_label(mpls_label_t label, mpls_label_t *label_pnt)
{
	encode_label_bos(label, label_pnt, true);
}

bool bgp_labels_same(const mpls_label_t *tbl_a, const uint8_t num_labels_a,
		     const mpls_label_t *tbl_b, const uint8_t num_labels_b)
{
	uint32_t i;

	if (num_labels_a != num_labels_b)
		return false;
	if (num_labels_a == 0)
		return true;

	for (i = 0; i < num_labels_a; i++) {
		if (tbl_a[i] != tbl_b[i])
			return false;
	}
	return true;
}

/*
 * RFC 8277 2.1: the Count to advertise in the Multiple Labels Capability
 * for this AFI/SAFI, or 0 if no triple is sent for it.
 *
 * FRR binds more than one label only to labeled-unicast prefixes.
 */
uint8_t bgp_multiple_labels_count(const struct peer *peer, afi_t afi, safi_t safi)
{
	if (safi != SAFI_LABELED_UNICAST || !peer->afc[afi][safi])
		return 0;

	if (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_MULTIPLE_LABELS_CONFIG))
		return BGP_MAX_LABELS;

	/* 0: disabled. Count 1 MUST NOT be sent, the CLI doesn't allow it. */
	if (peer->multiple_labels[afi][safi].config < 2)
		return 0;

	return MIN(peer->multiple_labels[afi][safi].config, BGP_MAX_LABELS);
}

/*
 * RFC 8277 2.1: the Multiple Labels Capability is in use for an AFI/SAFI
 * only if both speakers sent it with a triple for that AFI/SAFI.
 */
bool bgp_multiple_labels_negotiated(const struct peer *peer, afi_t afi, safi_t safi)
{
	return CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_MULTIPLE_LABELS_AF_ADV) &&
	       CHECK_FLAG(peer->af_cap[afi][safi], PEER_CAP_MULTIPLE_LABELS_AF_RCV);
}

/* The maximum number of labels we may bind to a prefix sent to this peer. */
uint8_t bgp_multiple_labels_send_max(const struct peer *peer, afi_t afi, safi_t safi)
{
	if (!bgp_multiple_labels_negotiated(peer, afi, safi))
		return 1;

	return MIN(peer->multiple_labels[afi][safi].rcv, BGP_MAX_LABELS);
}

bool bgp_labels_is_implicit_null(struct bgp_path_info *pi)
{
	if (BGP_PATH_INFO_NUM_LABELS(pi) != 1)
		return false;
	if (decode_label(&pi->extra->labels->label[0]) == MPLS_LABEL_IMPLICIT_NULL)
		return true;
	return false;
}

char *mpls_labels2str(mpls_label_t *labels, uint8_t num_labels, const char *prefix, char *buf,
		      int size)
{
	uint32_t label_value;
	int len = 0;
	int ret;
	uint8_t i;

	if (size <= 0)
		return buf;

	buf[0] = '\0';
	if (!num_labels)
		return buf;

	if (prefix) {
		strlcat(buf, prefix, size);
		len = strlen(buf);
		if (len >= size - 1)
			return buf;
	}

	for (i = 0; i < num_labels; i++) {
		label_value = decode_label(&labels[i]);
		ret = snprintf(buf + len, size - len, "%s%u", i == 0 ? "" : "/", label_value);
		if (ret < 0 || ret >= size - len)
			return buf;
		len += ret;
	}

	return buf;
}
