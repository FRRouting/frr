// SPDX-License-Identifier: GPL-2.0-or-later
/* Declarations and definitions for kernel interaction over netlink
 * Copyright (C) 2016 Cumulus Networks, Inc.
 */

#ifndef _ZEBRA_KERNEL_NETLINK_H
#define _ZEBRA_KERNEL_NETLINK_H

#ifdef HAVE_NETLINK

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include <linux/netlink.h>

#include "lib/ns.h"

#ifdef __cplusplus
extern "C" {
#endif

struct nlsock;
struct rtattr;
struct rtnexthop;
struct vty;
struct zebra_dplane_ctx;
struct zebra_dplane_info;
struct zebra_ns;

#define NL_RCV_PKT_BUF_SIZE     (34 * 1024)
#define NL_PKT_BUF_SIZE         8192

/* FPM Attributes */

/* FPM Attributes for the nexthop/nexthop-group messages.
 * We pick a starting value well beyond the current OS/netlink values.
 */
enum fpm_nha_attrs {
	/* Resolved-via nexthop group id; uint32 */
	NHA_FPM_RESOLVED_VIA = 30,
	/* Resolved-via prefix family (AF_INET or AF_INET6); uint8 */
	NHA_FPM_RESOLVED_PREFIX_FAM = 31,
	/* Resolved-via prefix; bytes */
	NHA_FPM_RESOLVED_PREFIX = 32,
	/* Resolved-via prefix-len; uint8 */
	NHA_FPM_RESOLVED_PREFIX_LEN = 33,

	NHA_FPM_MAX
};

extern void netlink_parse_rtattr_flags(struct rtattr **tb, int max,
				 struct rtattr *rta, int len,
				 unsigned short flags);

/* Parse attributes carried in a message. */
void netlink_parse_rtattr_msg(struct rtattr **tb, int max,
			      const struct nlmsghdr *msg);
extern const char *nl_msg_type_to_str(uint16_t msg_type);
extern const char *nl_msg_type_to_str_sock(uint16_t msg_type, int proto);
extern const char *nl_rtproto_to_str(uint8_t rtproto);
extern const char *nl_family_to_str(uint8_t family);
extern const char *nl_rttype_to_str(uint8_t rttype);

typedef int (*netlink_parse_filter_t)(struct nlmsghdr *h, ns_id_t ns_id, int startup, void *arg);

extern int netlink_parse_info(netlink_parse_filter_t filter, struct nlsock *nl,
			      const struct zebra_dplane_info *dp_info, int count, bool startup,
			      void *arg, int *nl_err);

/*
 * Sends the dump request number `step` of a data plane state read (see
 * `netlink_read_dumps()`).
 *
 * Returns 1 when it was sent, 0 when the read has no such dump (the read
 * is complete) or -1 on failure.
 */
typedef int (*netlink_dump_request_t)(struct nlsock *nl, struct zebra_dplane_ctx *ctx,
				      uint32_t step);

extern bool netlink_read_dumps(struct zebra_dplane_ctx *ctx, netlink_dump_request_t request,
			       netlink_parse_filter_t filter, void *arg);
extern int netlink_talk_filter(struct nlmsghdr *h, ns_id_t ns, int startup, void *arg);
extern int netlink_talk(netlink_parse_filter_t filter, struct nlmsghdr *n, struct nlsock *nl,
			struct zebra_ns *zns, bool startup, void *arg, int *nl_err);
extern int ge_netlink_talk(netlink_parse_filter_t filter, struct nlmsghdr *n, struct zebra_ns *zns,
			   bool startup, void *arg, int *nl_err);
extern int ge_netlink_talk_nl(netlink_parse_filter_t filter, struct nlmsghdr *n, struct nlsock *nl,
			      ns_id_t ns_id, bool startup, void *arg, int *nl_err);
extern int netlink_request(struct nlsock *nl, void *req);
extern int netlink_request_seq(struct nlsock *nl, void *req, uint32_t seq);

enum netlink_msg_status {
	FRR_NETLINK_SUCCESS,
	FRR_NETLINK_ERROR,
	FRR_NETLINK_QUEUED,
};

struct nl_batch;

/*
 * netlink_batch_add_msg - add message to the netlink batch using dplane
 * context object.
 *
 * @ctx:         Dataplane context
 * @msg_encoder: A function that encodes dplane context object into
 *               netlink message. Should take dplane context object,
 *               pointer to a buffer and buffer's length as parameters
 *               and should return -1 on error, 0 on buffer overflow or
 *               size of the encoded message.
 * @ignore_res:  Whether the result of this message should be ignored.
 *               This should be used in some 'update' cases where we
 *               need to send two messages for one context object.
 *
 * Return:		Status of the message.
 */
extern enum netlink_msg_status netlink_batch_add_msg(
	struct nl_batch *bth, struct zebra_dplane_ctx *ctx,
	ssize_t (*msg_encoder)(struct zebra_dplane_ctx *, void *, size_t),
	bool ignore_res);

/*
 * Vty/cli apis
 */
extern int netlink_config_write_helper(struct vty *vty);

/*
 * Configure size of the batch buffer and sending threshold. If 'unset', reset
 * to default value.
 */
extern void netlink_set_batch_buffer_size(uint32_t size, uint32_t threshold,
					  bool set);

extern struct nlsock *kernel_netlink_nlsock_lookup(int sock);

#ifdef __cplusplus
}
#endif

#endif /* HAVE_NETLINK */

#endif /* _ZEBRA_KERNEL_NETLINK_H */
