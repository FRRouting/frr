// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IS-IS Rout(e)ing protocol - isis_dynhn.c
 *                             Dynamic hostname cache
 * Copyright (C) 2001,2002   Sampo Saaristo
 *                           Tampere University of Technology
 *                           Institute of Communications Engineering
 * Copyright (C) 2003        Ofer Wald, Hannes Gredler
 */

#include <zebra.h>

#include "vty.h"
#include "linklist.h"
#include "memory.h"
#include "log.h"
#include "stream.h"
#include "command.h"
#include "if.h"
#include "frrevent.h"

#include "isisd/isis_constants.h"
#include "isisd/isis_common.h"
#include "isisd/isis_flags.h"
#include "isisd/isis_circuit.h"
#include "isisd/isisd.h"
#include "isisd/isis_dynhn.h"
#include "isisd/isis_misc.h"
#include "isisd/isis_constants.h"

DEFINE_MTYPE_STATIC(ISISD, ISIS_DYNHN, "ISIS dyn hostname");

static int isis_dynhn_cmp(const struct isis_dynhn *a, const struct isis_dynhn *b)
{
	return memcmp(a->id, b->id, ISIS_SYS_ID_LEN);
}

DECLARE_RBTREE_UNIQ(isis_dynhn_cache, struct isis_dynhn, item, isis_dynhn_cmp);

static void dyn_cache_cleanup(struct event *);

static void isis_dynhn_free(struct isis_dynhn *dyn)
{
	XFREE(MTYPE_ISIS_DYNHN, dyn->hostname);
	XFREE(MTYPE_ISIS_DYNHN, dyn);
}

void dyn_cache_init(struct isis *isis)
{
	isis_dynhn_cache_init(&isis->dyn_cache);
	if (!CHECK_FLAG(im->options, F_ISIS_UNIT_TEST))
		event_add_timer(master, dyn_cache_cleanup, isis, 120,
				&isis->t_dync_clean);
}

void dyn_cache_finish(struct isis *isis)
{
	struct isis_dynhn *dyn;

	event_cancel(&isis->t_dync_clean);

	while ((dyn = isis_dynhn_cache_pop(&isis->dyn_cache)))
		isis_dynhn_free(dyn);

	isis_dynhn_cache_fini(&isis->dyn_cache);
}

static void dyn_cache_cleanup(struct event *event)
{
	struct isis_dynhn *dyn;
	time_t now = time(NULL);
	struct isis *isis = NULL;

	isis = EVENT_ARG(event);

	frr_each_safe (isis_dynhn_cache, &isis->dyn_cache, dyn) {
		if ((now - dyn->refresh) < MAX_LSP_LIFETIME)
			continue;
		isis_dynhn_cache_del(&isis->dyn_cache, dyn);
		isis_dynhn_free(dyn);
	}

	event_add_timer(master, dyn_cache_cleanup, isis, 120,
			&isis->t_dync_clean);
}

struct isis_dynhn *dynhn_find_by_id(struct isis *isis, const uint8_t *id)
{
	struct isis_dynhn ref;

	memcpy(ref.id, id, ISIS_SYS_ID_LEN);
	return isis_dynhn_cache_find(&isis->dyn_cache, &ref);
}

struct isis_dynhn *dynhn_find_by_name(struct isis *isis, const char *hostname)
{
	struct isis_dynhn *dyn;

	frr_each (isis_dynhn_cache, &isis->dyn_cache, dyn)
		if (strncmp(dyn->hostname, hostname, 255) == 0)
			return dyn;

	return NULL;
}

void isis_dynhn_insert(struct isis *isis, const uint8_t *id,
		       const char *hostname, int level)
{
	struct isis_dynhn *dyn;

	dyn = dynhn_find_by_id(isis, id);
	if (!dyn) {
		dyn = XCALLOC(MTYPE_ISIS_DYNHN, sizeof(struct isis_dynhn));
		memcpy(dyn->id, id, ISIS_SYS_ID_LEN);
		dyn->level = level;
		isis_dynhn_cache_add(&isis->dyn_cache, dyn);
	}

	XFREE(MTYPE_ISIS_DYNHN, dyn->hostname);
	dyn->hostname = XSTRDUP(MTYPE_ISIS_DYNHN, hostname);
	dyn->refresh = time(NULL);
}

void isis_dynhn_remove(struct isis *isis, const uint8_t *id)
{
	struct isis_dynhn *dyn;

	dyn = dynhn_find_by_id(isis, id);
	if (!dyn)
		return;
	isis_dynhn_cache_del(&isis->dyn_cache, dyn);
	isis_dynhn_free(dyn);
}

/*
 * Level  System ID      Dynamic Hostname  (notag)
 *  2     0000.0000.0001 foo-gw
 *  2     0000.0000.0002 bar-gw
 *      * 0000.0000.0004 this-gw
 */
void dynhn_print_all(struct vty *vty, struct isis *isis)
{
	struct isis_dynhn *dyn;

	vty_out(vty, "vrf     : %s\n", isis->name);
	if (!isis->sysid_set)
		return;
	vty_out(vty, "Level  System ID      Dynamic Hostname\n");
	frr_each (isis_dynhn_cache, &isis->dyn_cache, dyn) {
		vty_out(vty, "%-7d", dyn->level);
		vty_out(vty, "%pSY %-15s\n", dyn->id, dyn->hostname);
	}

	vty_out(vty, "     * %pSY %s\n", isis->sysid, cmd_hostname_get());
	return;
}

struct isis_dynhn *dynhn_snmp_next(struct isis *isis, const uint8_t *id,
				   int level)
{
	struct isis_dynhn *dyn, ref;

	memcpy(ref.id, id, ISIS_SYS_ID_LEN);
	dyn = isis_dynhn_cache_find_gteq(&isis->dyn_cache, &ref);
	if (dyn && !isis_dynhn_cmp(dyn, &ref) && dyn->level <= level)
		dyn = isis_dynhn_cache_next(&isis->dyn_cache, dyn);

	return dyn;
}
