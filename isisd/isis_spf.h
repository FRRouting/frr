// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IS-IS Rout(e)ing protocol - isis_spf.h
 *                             IS-IS Shortest Path First algorithm
 *
 * Copyright (C) 2001,2002   Sampo Saaristo
 *                           Tampere University of Technology
 *                           Institute of Communications Engineering
 * Copyright (C) 2003        Ofer Wald, Hannes Gredler
 */

#ifndef _ZEBRA_ISIS_SPF_H
#define _ZEBRA_ISIS_SPF_H

#include "isisd/isis_lfa.h"
#include "lib/json.h"

struct isis_spftree;

enum spf_type {
	SPF_TYPE_FORWARD = 1,
	SPF_TYPE_REVERSE,
	SPF_TYPE_RLFA,
	SPF_TYPE_TI_LFA,
};

struct isis_spf_adj {
	uint8_t id[ISIS_SYS_ID_LEN + 1];
	struct isis_adjacency *adj;
	uint32_t metric;
	struct isis_ext_subtlvs *subtlvs;
	struct isis_lsp *lsp;
	struct {
		uint8_t desig_is_id[ISIS_SYS_ID_LEN + 1];
	} lan;
	uint8_t flags;
#define F_ISIS_SPF_ADJ_BROADCAST 0x01
#define F_ISIS_SPF_ADJ_OLDMETRIC 0x02
#define F_ISIS_SPF_ADJ_METRIC_INFINITY 0x04
};

struct isis_spftree *
isis_spftree_new(struct isis_area *area, struct lspdb_head *lspdb,
		 const uint8_t *sysid, int level, enum spf_tree_id tree_id,
		 enum spf_type type, uint8_t flags, uint8_t algorithm);
struct isis_vertex *isis_spf_prefix_sid_lookup(struct isis_spftree *spftree,
					       struct isis_prefix_sid *psid);
void isis_spf_invalidate_routes(struct isis_spftree *tree);
/* A prefix that a level-1-2 router advertises into level-2 */
struct isis_spf_leaked_prefix {
	uint32_t metric;
	bool external;
	/* All Prefix-SIDs advertised with the prefix, whether usable here or not */
	uint16_t sid_count;
	struct isis_prefix_sid *sids;
	/* The SRv6 Locator TLV of the prefix, if it is an SRv6 locator */
	struct isis_srv6_locator_tlv *locator;
};

void isis_spf_leak_table_fill(struct isis_spftree *spftree, struct route_table *table);
void isis_spf_leak_table_free(struct route_table *table);
void isis_spf_verify_routes(struct isis_area *area, struct isis_spftree **trees,
			    int tree);
void isis_spf_switchover_routes(struct isis_area *area,
				struct isis_spftree **trees, int family,
				union g_addr *nexthop_ip, ifindex_t ifindex,
				int level);
void isis_spftree_del(struct isis_spftree *spftree);
void spftree_area_init(struct isis_area *area);
void spftree_area_del(struct isis_area *area);
struct isis_lsp *isis_root_system_lsp(struct lspdb_head *lspdb,
				      const uint8_t *sysid);
/* Number of SPF runs kept per level, and of triggers kept per run */
#define ISIS_SPF_LOG_SIZE     100
#define ISIS_SPF_LOG_TRIGGERS 8

struct isis_spf_log_entry {
	time_t timestamp; /* wall clock time the run started */
	uint64_t run;	  /* number of the run, as counted for the level */
	uint64_t wait_usec;
	uint64_t duration_usec;
	uint8_t trigger_count;
	bool trigger_overflow; /* more triggers than are kept */
	const char *triggers[ISIS_SPF_LOG_TRIGGERS];
};

/* The last SPF runs of a level, and what asked for the next one */
struct isis_spf_log {
	struct isis_spf_log_entry entries[ISIS_SPF_LOG_SIZE];
	unsigned int next; /* index the next run is stored at */
	unsigned int count;

	const char *pending[ISIS_SPF_LOG_TRIGGERS];
	uint8_t pending_count;
	bool pending_overflow;
	uint64_t pending_since_usec; /* monotonic time of the first one */
};

#define isis_spf_schedule(area, level) \
	_isis_spf_schedule((area), (level), __func__, \
			   __FILE__, __LINE__)
int _isis_spf_schedule(struct isis_area *area, int level,
		       const char *func, const char *file, int line);
void isis_print_spftree(struct vty *vty, struct isis_spftree *spftree,
			struct json_object **json);
void isis_print_routes(struct vty *vty, struct isis_spftree *spftree,
		       json_object **json, bool prefix_sid, bool backup);
void isis_spf_init(void);
void isis_spf_print(struct isis_spftree *spftree, struct vty *vty);
void isis_spf_print_json(struct isis_spftree *spftree,
			 struct json_object *json);
void isis_run_spf(struct isis_spftree *spftree);
struct isis_spftree *isis_run_hopcount_spf(struct isis_area *area,
					   uint8_t *sysid,
					   struct isis_spftree *spftree);

void isis_spf_timer_free(void *run);
void isis_spf_log_cancel(struct isis_area *area, int level);
#endif /* _ZEBRA_ISIS_SPF_H */
