// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef FRR_ZEBRA_FLOWSPEC_QUEUE_H
#define FRR_ZEBRA_FLOWSPEC_QUEUE_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "zapi_flowspec.h"

struct zserv;
struct stream;
struct zebra_pbr_iptable;

/* Internal owner of FlowSpec policy rules in the Zebra dataplane. */

#define ZEBRA_FLOWSPEC_RULE_SOCK     (-1)
#define ZEBRA_FLOWSPEC_CLEANUP_SOCK  (-2)
#define ZEBRA_FLOWSPEC_RULE_PRIORITY 100

/* Reserved for the opt-in Linux backend. Other users retain the low 16 bits. */
#define FSC_MARK_MASK	      UINT32_C(0xffff0000)
#define FSC_MARK_TAG_MASK     UINT32_C(0xc0000000)
#define FSC_MARK_TAG	      UINT32_C(0x80000000)
#define FSC_MARK_EXTERNAL_TAG UINT32_C(0xc0000000)
#define FSC_MARK_MAX	      UINT32_C(0x3fff)
/* RIB construction accepts an 8-bit route instance. */
#define FSC_ROUTE_INSTANCE UINT8_MAX
#define FSC_PURGE_INSTANCE (UINT16_MAX - 1)

static inline uint32_t fsc_packet_mark(uint32_t id)
{
	return id && id <= FSC_MARK_MAX ? FSC_MARK_TAG | (id << 16) : 0;
}

static inline uint32_t fsc_mark_id(uint32_t mark)
{
	return (mark & (FSC_MARK_TAG_MASK | ~FSC_MARK_MASK)) == FSC_MARK_TAG
		       ? (mark >> 16) & FSC_MARK_MAX
		       : 0;
}

static inline bool fsc_mapping_mark_valid(uint32_t mark)
{
	return (mark & (FSC_MARK_TAG_MASK | ~FSC_MARK_MASK)) == FSC_MARK_EXTERNAL_TAG;
}

static inline bool fsc_policy_mark_owned(uint32_t mark, uint32_t mask)
{
	return mask == FSC_MARK_MASK && fsc_mark_id(mark) != 0;
}

struct fsc_scope {
	uint16_t count;
	char names[FSC_IFACE_MAX][FSC_IFACE_LEN];
};

/* Snapshot of kernel interfaces owned by the default VRF. Unlike the
 * configured per-rule scope, an empty ingress snapshot means no access.
 */
struct fsc_ingress {
	size_t count;
	char (*names)[FSC_IFACE_LEN];
};

struct fsc_job {
	struct fsc_ingress ingress;
	struct fsc_scope scope;
	uint64_t generation;
	uint16_t nlri_len, ecommunity_len;
	uint32_t redirect_mark, target_vrf_table;
	bool redirect_ready;
	bool suspend;
	uint8_t operation;
	int result;
	uint8_t data[FSC_NLRI_MAX + FSC_ECOM_MAX];
};
/* Main-thread routing resources for the ordered Netfilter backend. */
uint32_t zebra_flowspec_route_reserve(struct in_addr gateway);
bool zebra_flowspec_route_ready(uint32_t table, struct in_addr gateway);
bool zebra_flowspec_route_remove(uint32_t table);
bool zebra_flowspec_route_in_rib(uint32_t table);
void zebra_flowspec_table_release(uint32_t table);
void zebra_flowspec_rib_removed(uint32_t table);
void zebra_flowspec_route_delete_result(uint32_t table, bool success);
bool zebra_flowspec_rule_update(uint32_t mark, uint32_t table, bool install);
void zebra_flowspec_rule_result(uint32_t mark, bool install, bool success);

bool zebra_flowspec_backend_available(void);
bool zebra_flowspec_backend_cleanup_stale(void);
void zebra_flowspec_backend_init(void);
/* Only execute/close run on the dedicated FRR worker; they own backend state. */
int zebra_flowspec_backend_execute(struct fsc_job *job);
void zebra_flowspec_backend_close(void);
/* Read an add or withdraw body and update desired state on the main thread. */
void zebra_flowspec_read(struct zserv *client, struct stream *msg, bool withdraw);
void zebra_flowspec_vrf_disabled(vrf_id_t vrf_id);
bool zebra_flowspec_vrf_ready(vrf_id_t vrf_id, uint32_t table);
/* Called by Zebra PBR's client teardown hook. */
void zebra_flowspec_client_close(struct zserv *client);
/* Drain the worker and release the rules owned by this Zebra instance. */
void zebra_flowspec_finish(void);
void zebra_flowspec_start(void);
struct fsc_counter {
	char name[sizeof(FSC_ID_PREFIX) + FSC_ID_LEN - 1];
	uint64_t generation, packets, bytes;
	bool valid;
};

void zebra_flowspec_request_counters(void);
bool zebra_flowspec_backend_counters(struct fsc_counter *samples, size_t count);
#endif
