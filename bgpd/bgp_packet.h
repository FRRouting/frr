// SPDX-License-Identifier: GPL-2.0-or-later
/* BGP packet management header.
 * Copyright (C) 1999 Kunihiro Ishiguro
 */

#ifndef _QUAGGA_BGP_PACKET_H
#define _QUAGGA_BGP_PACKET_H

#include "hook.h"

struct bgp_enhe_capability {
	uint16_t afi;
	uint16_t safi;
	uint16_t nh_afi;
};

DECLARE_HOOK(bgp_packet_dump,
	     (struct peer_connection *connection, uint8_t type, bgp_size_t size, struct stream *s),
	     (connection, type, size, s));

DECLARE_HOOK(bgp_packet_send,
	     (struct peer_connection *connection, uint8_t type, bgp_size_t size, struct stream *s),
	     (connection, type, size, s));

#define BGP_NLRI_LENGTH       1U
#define BGP_TOTAL_ATTR_LEN    2U
#define BGP_UNFEASIBLE_LEN    2U

/* When to refresh */
#define REFRESH_IMMEDIATE 1
#define REFRESH_DEFER     2

/*
 * ORF entry common part (RFC 5291 Section 4): Action is the two most
 * significant bits, Match the next one. Action 3 is not defined.
 */
#define ORF_ACTION_MASK	      0xC0
#define ORF_ACTION(c)	      ((c) & ORF_ACTION_MASK)
#define ORF_ACTION_ADD	      0x00
#define ORF_ACTION_REMOVE     0x40
#define ORF_ACTION_REMOVE_ALL 0x80
#define ORF_ACTION_RESERVED   0xC0 /* Action 3, undefined */

#define ORF_COMMON_PART_PERMIT	    0x00
#define ORF_COMMON_PART_DENY	    0x20

#define BGP_UPDATE_EOR_PKT(_peer, _afi, _safi, _s)                                                \
	do {                                                                                      \
		_s = bgp_update_packet_eor(_peer, _afi, _safi);                                   \
		if (_s) {                                                                         \
			bgp_packet_add(_peer->connection, _s);                                    \
		}                                                                                 \
	} while (0)

/* Packet send and receive function prototypes. */
extern void bgp_keepalive_send(struct peer_connection *connection);
extern struct stream *bgp_open_make(struct peer_connection *connection, uint16_t send_holdtime,
				    as_t local_as, struct in_addr *id);
extern void bgp_open_send(struct peer_connection *connection);
extern void bgp_notify_send(struct peer_connection *connection, uint8_t code,
			    uint8_t sub_code);
extern void bgp_notify_send_with_data(struct peer_connection *connection,
				      uint8_t code, uint8_t sub_code,
				      uint8_t *data, size_t datalen);
extern void bgp_notify_send_fsm_error(struct peer_connection *connection, uint8_t type);
void bgp_notify_io_invalid(struct peer_connection *connection, uint8_t code, uint8_t sub_code,
			   uint8_t *data, size_t datalen);
extern void bgp_route_refresh_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				   uint8_t orf_type, uint8_t when_to_refresh, int remove,
				   uint8_t subtype);
extern void bgp_capability_send(struct peer_connection *connection, afi_t afi, safi_t safi,
				int capabilty_code, int action);

extern int bgp_capability_receive(struct peer_connection *connection, bgp_size_t length);
extern int bgp_nlri_parse(struct peer *peer, struct attr *attr,
			  struct bgp_nlri *nlri, bool mp_withdraw);

extern void bgp_update_restarted_peers(struct peer_connection *connection);
extern void bgp_check_update_delay(struct bgp *peer);

extern int bgp_packet_set_marker(struct stream *s, uint8_t type);
extern void bgp_packet_set_size(struct stream *s);

extern void bgp_generate_updgrp_packets(struct event *event);
#ifdef DEV_BUILD
extern void bgp_updates_plug(struct bgp *bgp, struct peer *peer);
extern void bgp_updates_unplug(struct bgp *bgp, struct peer *peer);
#endif
extern void bgp_process_packet(struct event *event);
extern void bgp_close_after_ibuf(struct peer_connection *connection, size_t queued);

extern void bgp_send_delayed_eor(struct bgp *bgp);

extern struct bgp_notify
bgp_notify_decapsulate_hard_reset(struct bgp_notify *notify);
extern bool bgp_has_graceful_restart_notification(struct peer *peer);
extern bool bgp_notify_send_hard_reset(struct peer *peer, uint8_t code,
				       uint8_t subcode);
extern bool bgp_notify_received_hard_reset(struct peer *peer, uint8_t code,
					   uint8_t subcode);

#endif /* _QUAGGA_BGP_PACKET_H */
