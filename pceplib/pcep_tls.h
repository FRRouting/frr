// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * PCEPS TLS sessions (RFC 8253)
 * Copyright (C) 2026 Lincoln Thurlow
 */

#ifndef PCEP_TLS_H
#define PCEP_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct pcep_tls_session;
struct pcep_tls_options;
struct pcep_tls_status;

/* fd must be connected and nonblocking; the caller keeps and closes it */
int pcep_tls_client_create(struct pcep_tls_session **result, int fd,
			   const struct pcep_tls_options *options, uint64_t now_ms);
void pcep_tls_session_destroy(struct pcep_tls_session *session);

/* Run StartTLS and the handshake: 0 once authenticated, GNUTLS_E_AGAIN to wait */
int pcep_tls_client_step(struct pcep_tls_session *session, uint64_t now_ms);
bool pcep_tls_authenticated(const struct pcep_tls_session *session);
bool pcep_tls_waits_for_write(const struct pcep_tls_session *session);
/* When the current phase times out; 0 once authenticated */
uint64_t pcep_tls_deadline_ms(const struct pcep_tls_session *session);
uint64_t pcep_tls_monotime_ms(void);
/* Decrypted data is buffered even if the socket is not readable */
bool pcep_tls_data_pending(struct pcep_tls_session *session);
void pcep_tls_describe(const struct pcep_tls_session *session, struct pcep_tls_status *status);
void pcep_tls_describe_failure(const struct pcep_tls_session *session, int error,
			       struct pcep_tls_status *status);

/* Answer a StartTLS received over TLS with PCErr, then fail the session */
void pcep_tls_reject_late_start_tls(struct pcep_tls_session *session, bool mid_frame,
				    uint64_t now_ms);

/* Application data after authentication; GNUTLS_E_AGAIN means wait */
ssize_t pcep_tls_read(struct pcep_tls_session *session, void *buffer, size_t length);
ssize_t pcep_tls_write(struct pcep_tls_session *session, const void *buffer, size_t length);

#endif /* PCEP_TLS_H */
