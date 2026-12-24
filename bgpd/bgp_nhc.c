// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright 2025, Donatas Abraitis <donatas@opensourcerouting.org>
 */

#include "bgp_nhc.h"

void bgp_nhc_tlv_add(struct bgp_nhc *nhc, struct bgp_nhc_tlv *tlv)
{
	struct bgp_nhc_tlv *last;

	if (!tlv)
		return;

	for (last = nhc->tlvs; last && last->next; last = last->next)
		;

	if (last)
		last->next = tlv;
	else
		nhc->tlvs = tlv;

	nhc->tlvs_length += tlv->length + BGP_NHC_TLV_MIN_LEN;
}

struct bgp_nhc_tlv *bgp_nhc_tlv_new(uint16_t code, uint16_t length, const void *value)
{
	struct bgp_nhc_tlv *tlv;

	tlv = XCALLOC(MTYPE_BGP_NHC_TLV, sizeof(struct bgp_nhc_tlv));
	tlv->code = code;
	tlv->length = length;
	tlv->value = XCALLOC(MTYPE_BGP_NHC_TLV_VAL, length);

	memcpy(tlv->value, value, length);

	return tlv;
}

struct bgp_nhc_tlv *bgp_nhc_tlv_find(struct bgp_nhc *nhc, uint16_t code)
{
	struct bgp_nhc_tlv *tlv = NULL;

	if (!nhc)
		return tlv;

	for (tlv = nhc->tlvs; tlv; tlv = tlv->next) {
		if (tlv->code == code)
			return tlv;
	}

	return NULL;
}

void bgp_nhc_tlv_free(struct bgp_nhc_tlv *tlv)
{
	if (!tlv)
		return;

	if (tlv->value)
		XFREE(MTYPE_BGP_NHC_TLV_VAL, tlv->value);

	XFREE(MTYPE_BGP_NHC_TLV, tlv);
}

void bgp_nhc_tlvs_free(struct bgp_nhc_tlv *tlv)
{
	struct bgp_nhc_tlv *next;

	while (tlv) {
		next = tlv->next;
		bgp_nhc_tlv_free(tlv);
		tlv = next;
	}
}

void bgp_nhc_free(struct bgp_nhc *nhc)
{
	if (!nhc)
		return;

	bgp_nhc_tlvs_free(nhc->tlvs);
	XFREE(MTYPE_BGP_NHC, nhc);
}

uint64_t bgp_nhc_nnhn_count(struct bgp_nhc *nhc)
{
	uint64_t count = 0;
	struct bgp_nhc_tlv *tlv;

	for (tlv = nhc->tlvs; tlv; tlv = tlv->next) {
		if (tlv->code == BGP_ATTR_NHC_TLV_NNHN) {
			/* BGP Identifier is always 4-bytes (yet...) */
			count = tlv->length / IPV4_MAX_BYTELEN;
			if (count <= 1)
				return 0;

			/* -1 is to exclude the next-hop BGP ID.
			 * We care only about Next-next hops here.
			 */
			return count - 1;
		}
	}

	return 0;
}

static int bgp_nhc_id_cmp(const void *id1, const void *id2)
{
	return memcmp(id1, id2, sizeof(struct in_addr));
}

/* Sort the next-next hops and remove duplicates */
void bgp_nhc_nnhn_sort(struct bgp_nhc_tlv *tlv)
{
	struct in_addr *ids = (struct in_addr *)tlv->value;
	uint16_t count = tlv->length / sizeof(*ids);
	uint16_t i, num;

	/* The first BGP Identifier is the one of the next hop */
	qsort(&ids[1], count - 1, sizeof(*ids), bgp_nhc_id_cmp);

	for (i = num = 2; i < count; i++)
		if (!IPV4_ADDR_SAME(&ids[i], &ids[num - 1]))
			ids[num++] = ids[i];

	tlv->length = num * sizeof(*ids);
}

void bgp_nhc_bgpid_encode(uint8_t *value, const struct in_addr *router_id, as_t as)
{
	uint32_t as_net = htonl(as);

	memcpy(value, router_id, IPV4_MAX_BYTELEN);
	memcpy(value + IPV4_MAX_BYTELEN, &as_net, sizeof(as_net));
}

void bgp_nhc_add_bgpid_tlv(struct bgp *bgp, struct attr *attr, afi_t afi, safi_t safi,
			   uint8_t nh_length)
{
	struct bgp_nhc *nhc;
	struct bgp_nhc_tlv *tlv;
	uint8_t value[BGP_NHC_TLV_BGPID_LEN];

	nhc = XCALLOC(MTYPE_BGP_NHC, sizeof(struct bgp_nhc));
	nhc->afi = afi;
	nhc->safi = safi;
	nhc->nh_length = nh_length;

	/* The AS Number is set per peer when the attribute is sent. */
	bgp_nhc_bgpid_encode(value, &bgp->router_id, bgp->as);
	tlv = bgp_nhc_tlv_new(BGP_ATTR_NHC_TLV_BGPID, BGP_NHC_TLV_BGPID_LEN, value);
	bgp_nhc_tlv_add(nhc, tlv);
	bgp_attr_set_nhc(attr, nhc);
}
