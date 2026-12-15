// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Kernel routing table read by sysctl function.
 * Copyright (C) 1997, 98 Kunihiro Ishiguro
 */

#include <zebra.h>

#include <net/route.h>

#if !defined(GNU_LINUX)

#include <sys/sysctl.h>

#include "memory.h"
#include "log.h"
#include "vrf.h"

#include "zebra/rt.h"
#include "zebra/kernel_socket.h"
#include "zebra/zebra_pbr.h"
#include "zebra/zebra_tc.h"
#include "zebra/zebra_errors.h"

void nexthop_read(struct zebra_ns *zns)
{
	zebra_dplane_startup_stage(zns->ns_id, ZEBRA_DPLANE_NEXTHOPS_READ);
}

/* Kernel routing table read up by sysctl function. */
void route_read(struct zebra_ns *zns)
{
	caddr_t buf, end, ref;
	size_t bufsiz;
	struct rt_msghdr *rtm;

#define MIBSIZ 6
	int mib[MIBSIZ] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_DUMP, 0};

	if (zns->ns_id != NS_DEFAULT)
		return;

	/* Get buffer size. */
	if (sysctl(mib, MIBSIZ, NULL, &bufsiz, NULL, 0) < 0) {
		flog_warn(EC_ZEBRA_SYSCTL_FAILED, "sysctl fail: %s",
			  safe_strerror(errno));
		return;
	}

	/* Allocate buffer. */
	ref = buf = XMALLOC(MTYPE_TMP, bufsiz);

	/* Read routing table information by calling sysctl(). */
	if (sysctl(mib, MIBSIZ, buf, &bufsiz, NULL, 0) < 0) {
		flog_warn(EC_ZEBRA_SYSCTL_FAILED, "sysctl() fail by %s",
			  safe_strerror(errno));
		XFREE(MTYPE_TMP, ref);
		return;
	}

	for (end = buf + bufsiz; buf < end; buf += rtm->rtm_msglen) {
		rtm = (struct rt_msghdr *)buf;
		/* We must set RTF_DONE here, so rtm_read() doesn't ignore the
		 * message. */
		SET_FLAG(rtm->rtm_flags, RTF_DONE);
		rtm_read(rtm);
	}

	/* Free buffer. */
	XFREE(MTYPE_TMP, ref);

	return;
}

void kernel_read_macfdb(struct zebra_dplane_ctx *ctx)
{
}

void kernel_read_neigh(struct zebra_dplane_ctx *ctx)
{
}

/* The interfaces are read with `interface_list()`. */
bool kernel_read_intf(struct zebra_dplane_ctx *ctx)
{
	return true;
}

bool kernel_read_tunnels(struct zebra_dplane_ctx *ctx)
{
	return true;
}

bool kernel_read_intf_addrs(struct zebra_dplane_ctx *ctx)
{
	return true;
}

/* The next hops are read with `nexthop_read()`. */
bool kernel_read_nexthops(struct zebra_dplane_ctx *ctx)
{
	return true;
}

/* The routes are read with `route_read()`. */
bool kernel_read_routes(struct zebra_dplane_ctx *ctx)
{
	return true;
}

bool kernel_read_vlans(struct zebra_dplane_ctx *ctx)
{
	return true;
}

bool kernel_read_rules(struct zebra_dplane_ctx *ctx)
{
	return true;
}

void kernel_read_pbr_rules(struct zebra_ns *zns)
{
}

void kernel_read_tc_qdisc(struct zebra_dplane_ctx *ctx)
{
	/*
	 * Non-Linux platforms do not currently read any TC state, but they
	 * must still signal that all startup reads are finished so zebra
	 * can advance to ZEBRA_DPLANE_FINISHED_READING. Any new
	 * implementation must keep this final signal at the end after all
	 * TC data has been read.
	 */
	zebra_dplane_startup_stage(dplane_ctx_get_ns_id(ctx),
				   ZEBRA_DPLANE_FINISHED_READING);
}

void vlan_read(struct zebra_ns *zns)
{
}

#endif /* !defined(GNU_LINUX) */
