// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * net-snmp subagent internals used by lib/agentx.c.
 *
 * libnetsnmpagent exports these, but they are declared only in its
 * uninstalled agent/mibgroup/agentx/subagent.h.
 */

#ifndef _FRR_AGENTX_SUBAGENT_H
#define _FRR_AGENTX_SUBAGENT_H

#ifdef __cplusplus
extern "C" {
#endif

extern struct snmp_session *main_session;
extern int subagent_startup(int majorID, int minorID, void *serverarg, void *clientarg);
extern void agentx_unregister_callbacks(struct snmp_session *ss);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_AGENTX_SUBAGENT_H */
