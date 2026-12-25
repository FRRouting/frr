// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP TCP Authentication Option (RFC 5925)
 * Copyright (C) 2026 Lincoln Thurlow
 */

#ifndef _FRR_BGP_TCP_AO_H
#define _FRR_BGP_TCP_AO_H

#include "json.h"
#include "sockopt.h"

struct bgp;
struct bgp_listener;
struct peer;
struct peer_connection;
struct vty;

extern const char *bgp_tcp_ao_error_str(int code);
extern int bgp_tcp_ao_peer_set(struct peer *peer, const char *path,
			       enum sockopt_tcp_ao_algorithm algorithm, uint8_t send_id,
			       uint8_t recv_id, bool exclude_options);
extern int bgp_tcp_ao_peer_unset(struct peer *peer);
extern int bgp_tcp_ao_key_unset(struct peer *peer, uint8_t send_id);
/* Select the key to send with; a negative send ID returns to the first key */
extern int bgp_tcp_ao_current_set(struct peer *peer, int send_id);
extern void bgp_tcp_ao_peer_delete(struct peer *peer);
extern int bgp_tcp_ao_connect(struct peer_connection *connection);
extern bool bgp_tcp_ao_accept(struct peer *peer, const struct bgp_listener *listener, int sock,
			      const union sockunion *address);
extern void bgp_tcp_ao_listener_replay(struct bgp *bgp, struct bgp_listener *listener);
extern void bgp_tcp_ao_inherit_socket(struct peer_connection *incoming, const struct peer *peer);
extern void bgp_tcp_ao_peer_write(struct vty *vty, const struct peer *peer);
extern void bgp_tcp_ao_show(struct vty *vty, struct peer *peer, json_object *json);
extern void bgp_tcp_ao_listener_show(struct vty *vty, const struct bgp_listener *listener);

#endif /* _FRR_BGP_TCP_AO_H */
