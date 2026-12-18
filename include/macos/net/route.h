// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * <net/route.h> for macOS
 * Copyright (C) 2026 Vincent Jardin <vjardin@free.fr>
 *
 * FreeBSD's <net/route.h> provides SA_SIZE(): the room that a sockaddr
 * takes in a routing message, padding included.
 *
 * macOS does not.
 */

#ifndef _FRR_MACOS_NET_ROUTE_H
#define _FRR_MACOS_NET_ROUTE_H

#include_next <net/route.h>

#ifndef SA_SIZE
#define SA_SIZE(sa)                                                                               \
	(((const struct sockaddr *)(sa))->sa_len == 0                                             \
		 ? sizeof(uint32_t)                                                               \
		 : 1 + ((((const struct sockaddr *)(sa))->sa_len - 1) | (sizeof(uint32_t) - 1)))
#endif

#endif /* _FRR_MACOS_NET_ROUTE_H */
