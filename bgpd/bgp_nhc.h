// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright 2025, Donatas Abraitis <donatas@opensourcerouting.org>
 */

#ifndef _FRR_BGP_NHC_H
#define _FRR_BGP_NHC_H

#include "zebra.h"
#include <bgpd/bgpd.h>
#include <bgpd/bgp_attr.h>

struct bgp_nhc_tlv {
	struct bgp_nhc_tlv *next;
	uint16_t code;
	uint16_t length;
	uint8_t *value;
};

struct bgp_nhc {
	unsigned long refcnt;
	uint16_t afi;
	uint8_t safi;
	uint8_t nh_length;
	struct in_addr nh_ipv4;
	struct in6_addr nh_ipv6;
	uint16_t tlvs_length;
	struct bgp_nhc_tlv *tlvs;
};

/* 4 => Characteristic Code + Characteristic Length */
#define BGP_NHC_TLV_MIN_LEN sizeof(uint16_t) + sizeof(uint16_t)
/*
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |   Address Family Identifier   |     SAFI      | Next Hop Len  |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * ~             Network Address of Next Hop (variable)            ~
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |      Characteristic Code      |      Characteristic Length    |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * ~                Characteristic Value (variable)                ~
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
/* AFI(2) + SAFI(1) + Next Hop Len(1) */
#define BGP_NHC_HDR_LEN 4

/* TLV values: */
/* draft-ietf-idr-elc, no value */
#define BGP_ATTR_NHC_TLV_ELCV3 1
/* draft-ietf-idr-next-next-hop-nodes-00 */
#define BGP_ATTR_NHC_TLV_NNHN 2
/* RFC 10093, section 3 */
#define BGP_ATTR_NHC_TLV_BGPID 3
/* BGP Identifier (4 octets) + AS Number (4 octets) */
#define BGP_NHC_TLV_BGPID_LEN 8

extern void bgp_nhc_tlv_add(struct bgp_nhc *nhc, struct bgp_nhc_tlv *tlv);
extern struct bgp_nhc_tlv *bgp_nhc_tlv_find(const struct bgp_nhc *nhc, uint16_t code);
extern void bgp_nhc_tlv_free(struct bgp_nhc_tlv *tlv);
extern void bgp_nhc_tlvs_free(struct bgp_nhc_tlv *tlv);
extern void bgp_nhc_free(struct bgp_nhc *bnc);
extern struct bgp_nhc_tlv *bgp_nhc_tlv_new(uint16_t code, uint16_t length, const void *value);
extern uint64_t bgp_nhc_nnhn_count(struct bgp_nhc *nhc);
extern void bgp_nhc_nnhn_sort(struct bgp_nhc_tlv *tlv);
extern struct bgp_nhc *bgp_nhc_dup(const struct bgp_nhc *nhc, uint16_t code, bool only);
extern bool bgp_nhc_elcv3_present(const struct attr *attr);
extern bool bgp_nhc_safi_labeled(safi_t safi);
extern bool bgp_nhc_nexthop_unset(const struct bgp_nhc *nhc);
extern bool bgp_nhc_nexthop_match(struct peer *peer, const struct bgp_nhc *nhc,
				  const struct attr *attr, bool mp_reach);
extern afi_t bgp_nhc_nexthop_afi(struct peer *peer, afi_t afi, safi_t safi,
				 const struct attr *attr);
extern void bgp_nhc_announce(struct bgp_dest *dest, struct bgp_path_info *pi,
			     struct update_subgroup *subgrp, struct attr *attr);
extern void bgp_nhc_bgpid_encode(uint8_t *value, const struct in_addr *router_id, as_t as);
extern void bgp_nhc_add_bgpid_tlv(struct bgp *bgp, struct attr *attr, afi_t afi, safi_t safi,
				  uint8_t nh_length);

#endif /* _FRR_BGP_NHC_H */
