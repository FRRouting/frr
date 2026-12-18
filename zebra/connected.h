// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Interface's address and mask.
 * Copyright (C) 1997 Kunihiro Ishiguro
 */

#ifndef _ZEBRA_CONNECTED_H
#define _ZEBRA_CONNECTED_H

#include <zebra.h>
#include <stdint.h>

#include "lib/if.h"
#include "lib/prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

DECLARE_MTYPE(CONNECTED_LABEL);

/*
 * Zebra specific data for a struct connected, kept in ifc->info.
 * It is allocated and freed by zebra's connected_new and
 * connected_free hooks, so every connected in zebra has one.
 */
struct zebra_connected {
	/* back pointer to the connected */
	struct connected *ifc;

	/*
	 * Used for setting the connected route's cost. If the metric
	 * here is set to METRIC_MAX the connected route falls back to
	 * "struct interface"
	 */
	uint32_t metric;

	/* Label for Linux 2.2.X and upper. */
	char *label;
};

static inline struct zebra_connected *zebra_connected_get(const struct connected *ifc)
{
	return ifc->info;
}

extern void zebra_connected_init(void);

extern struct connected *connected_check(struct interface *ifp,
					 union prefixconstptr p);
extern struct connected *connected_check_ptp(struct interface *ifp,
					     union prefixconstptr p,
					     union prefixconstptr d);

extern void connected_add_ipv4(struct interface *ifp, int flags,
			       const struct in_addr *addr, uint16_t prefixlen,
			       const struct in_addr *dest, const char *label,
			       uint32_t metric);

extern void connected_delete_ipv4(struct interface *ifp, int flags,
				  const struct in_addr *addr,
				  uint16_t prefixlen,
				  const struct in_addr *dest);

extern void connected_delete_ipv4_unnumbered(struct connected *ifc);

extern void connected_up(struct interface *ifp, struct connected *ifc);
extern void connected_down(struct interface *ifp, struct connected *ifc);

extern void connected_add_ipv6(struct interface *ifp, int flags,
			       const struct in6_addr *address,
			       const struct in6_addr *dest, uint16_t prefixlen,
			       const char *label, uint32_t metric);
extern void connected_delete_ipv6(struct interface *ifp,
				  const struct in6_addr *address,
				  const struct in6_addr *dest,
				  uint16_t prefixlen);

extern int connected_is_unnumbered(struct interface *ifp);

#ifdef __cplusplus
}
#endif
#endif /*_ZEBRA_CONNECTED_H */
