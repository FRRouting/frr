// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * PCEPS TLS sessions (RFC 8253)
 * Copyright (C) 2026 Lincoln Thurlow
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "pcep_msg_encoding.h"
#include "pcep_msg_object_error_types.h"
#include "pcep_msg_tools.h"
#include "pcep_socket_comm.h"
#include "pcep_tls.h"
#include "pcep_utils_memory.h"

/* Set a timeout to prevent stalling the handshake with the PCE */
#define TLS_HANDSHAKE_WAIT_MS 60000
/* Longest wait to finish writing a PCErr before closing */
#define PCEP_ERROR_DRAIN_MS   1000

/* Prefer TLS 1.3 (RFC 9916, 3); AEAD and ephemeral key exchange only (RFC 9325, 4.2) */
#define PCEPS_PRIORITY                                                                            \
	"NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-RSA:-CIPHER-ALL:+AES-256-GCM:"               \
	"+AES-128-GCM:+CHACHA20-POLY1305"

/* Client progress: StartTLS exchange, handshake, then PCEP over TLS */
enum pcep_tls_phase {
	PCEP_TLS_START_TLS,
	PCEP_TLS_HANDSHAKE,
	PCEP_TLS_AUTHENTICATED,
	PCEP_TLS_DRAIN_ERROR,
	PCEP_TLS_FAILED,
};

struct pcep_tls_session {
	gnutls_session_t tls;
	gnutls_certificate_credentials_t credentials;
	char *peer_name;
	/* GnuTLS keeps a pointer to these checks until the session ends */
	gnutls_typed_vdata_st checks[2];
	uint8_t fingerprints[PCEP_TLS_MAX_FINGERPRINTS][PCEP_TLS_FINGERPRINT_SIZE];
	uint8_t fingerprint_count;
	bool pin_verified;
	bool pin_mismatch;
	int fd;
	enum pcep_tls_phase phase;
	int failure;
	uint64_t deadline_ms;
	bool waits_for_write;
	bool write_pending;
	size_t start_tls_sent;
	size_t start_tls_received;
	uint8_t peer_start_tls[MESSAGE_HEADER_LENGTH];
	uint16_t rejected_body_remaining;
	struct pcep_message *error;
	size_t error_sent;
	bool encrypt_error;
};

/* The socket stays with the caller */
void pcep_tls_session_destroy(struct pcep_tls_session *session)
{
	if (!session)
		return;
	if (session->tls)
		gnutls_deinit(session->tls);
	if (session->credentials)
		gnutls_certificate_free_credentials(session->credentials);
	if (session->error)
		pcep_msg_free_message(session->error);
	if (session->peer_name)
		pceplib_free(PCEPLIB_INFRA, session->peer_name);
	pceplib_free(PCEPLIB_INFRA, session);
}

/* True if the digest matches one of the configured fingerprints */
static bool fingerprint_pinned(const struct pcep_tls_session *session, const uint8_t *digest)
{
	for (size_t i = 0; i < session->fingerprint_count; i++) {
		if (memcmp(session->fingerprints[i], digest, PCEP_TLS_FINGERPRINT_SIZE) == 0)
			return true;
	}
	return false;
}

/* Trust only the pinned leaf, so GnuTLS still checks its dates and purpose */
static int verify_leaf_alone(const gnutls_datum_t *der)
{
	gnutls_typed_vdata_st purpose = {
		.type = GNUTLS_DT_KEY_PURPOSE_OID,
		.data = (unsigned char *)GNUTLS_KP_TLS_WWW_SERVER,
	};
	gnutls_x509_trust_list_t trust;
	gnutls_x509_crt_t leaf;
	unsigned int status = 0;
	int ret;

	ret = gnutls_x509_crt_init(&leaf);
	if (ret < 0)
		return ret;
	ret = gnutls_x509_crt_import(leaf, der, GNUTLS_X509_FMT_DER);
	if (ret < 0)
		goto free_leaf;
	ret = gnutls_x509_trust_list_init(&trust, 0);
	if (ret < 0)
		goto free_leaf;
	ret = gnutls_x509_trust_list_add_cas(trust, &leaf, 1, 0);
	if (ret == 1)
		ret = gnutls_x509_trust_list_verify_crt2(trust, &leaf, 1, &purpose, 1, 0, &status,
							 NULL);
	else
		ret = GNUTLS_E_CERTIFICATE_ERROR;
	gnutls_x509_trust_list_deinit(trust, 0);
	if (ret == 0 && status)
		ret = GNUTLS_E_CERTIFICATE_ERROR;
free_leaf:
	gnutls_x509_crt_deinit(leaf);
	return ret;
}

/* RFC 8253, 3.4: identify the PCE by the SHA-256 of its DER certificate */
static int verify_pinned_certificate(gnutls_session_t tls)
{
	struct pcep_tls_session *session = gnutls_session_get_ptr(tls);
	unsigned char digest[PCEP_TLS_FINGERPRINT_SIZE];
	size_t size = sizeof(digest);
	const gnutls_datum_t *chain;
	unsigned int count = 0;
	int ret;

	if (gnutls_certificate_type_get(tls) != GNUTLS_CRT_X509)
		return GNUTLS_E_CERTIFICATE_ERROR;
	chain = gnutls_certificate_get_peers(tls, &count);
	if (!chain || count == 0)
		return GNUTLS_E_CERTIFICATE_ERROR;
	ret = gnutls_fingerprint(GNUTLS_DIG_SHA256, &chain[0], digest, &size);
	if (ret < 0)
		return ret;
	if (!fingerprint_pinned(session, digest)) {
		session->pin_mismatch = true;
		return GNUTLS_E_CERTIFICATE_ERROR;
	}
	ret = verify_leaf_alone(&chain[0]);
	session->pin_verified = ret == 0;
	return ret;
}

/* Each trust mode needs its own files; both need the PCC credentials */
static bool tls_options_valid(const struct pcep_tls_options *options)
{
	if (!options->cert_file[0] || !options->key_file[0])
		return false;
	if (options->start_tls_wait_seconds == 0)
		return false;
	switch (options->mode) {
	case PCEP_TLS_CA:
		return options->ca_file[0] && options->peer_name[0];
	case PCEP_TLS_FINGERPRINT:
		return options->fingerprint_count > 0 &&
		       options->fingerprint_count <= PCEP_TLS_MAX_FINGERPRINTS;
	case PCEP_TLS_NONE:
		break;
	}
	return false;
}

/* RFC 8253, 3.4: optional revocation checking against the CRL bundle */
static int load_crls(struct pcep_tls_session *session, const char *crl_file)
{
	gnutls_x509_trust_list_t trust;
	int ret;

	gnutls_certificate_get_trust_list(session->credentials, &trust);
	ret = gnutls_x509_trust_list_add_trust_file(trust, NULL, crl_file, GNUTLS_X509_FMT_PEM,
						    GNUTLS_TL_VERIFY_CRL |
							    GNUTLS_TL_FAIL_ON_INVALID_CRL,
						    0);
	return ret == 0 ? GNUTLS_E_CERTIFICATE_ERROR : ret;
}

/* RFC 8253, 3.4: validate the PCE chain and name (RFC 5280, RFC 6125) */
static int set_ca_verification(struct pcep_tls_session *session,
			       const struct pcep_tls_options *options)
{
	const char *name = options->peer_name;
	gnutls_typed_vdata_st *checks = session->checks;
	struct in6_addr address;
	int ret;

	ret = gnutls_certificate_set_x509_trust_file(session->credentials, options->ca_file,
						     GNUTLS_X509_FMT_PEM);
	if (ret == 0)
		return GNUTLS_E_NO_CERTIFICATE_FOUND;
	if (ret < 0)
		return ret;
	if (options->crl_file[0]) {
		ret = load_crls(session, options->crl_file);
		if (ret < 0)
			return ret;
	}
	session->peer_name = pceplib_strdup(PCEPLIB_INFRA, name);
	if (!session->peer_name)
		return GNUTLS_E_MEMORY_ERROR;
	/* Check the name, and that the PCE certificate is for a TLS server */
	checks[0].type = GNUTLS_DT_DNS_HOSTNAME;
	checks[0].data = (unsigned char *)session->peer_name;
	checks[1].type = GNUTLS_DT_KEY_PURPOSE_OID;
	checks[1].data = (unsigned char *)GNUTLS_KP_TLS_WWW_SERVER;
	gnutls_session_set_verify_cert2(session->tls, checks, 2, 0);

	/* RFC 6066, 3: no server name indication for an address */
	if (inet_pton(AF_INET, name, &address) == 1)
		return 0;
	if (inet_pton(AF_INET6, name, &address) == 1)
		return 0;
	return gnutls_server_name_set(session->tls, GNUTLS_NAME_DNS, name, strlen(name));
}

/* Replace chain validation with the fingerprint check */
static int set_pinned_verification(struct pcep_tls_session *session,
				   const struct pcep_tls_options *options)
{
	session->fingerprint_count = options->fingerprint_count;
	memcpy(session->fingerprints, options->fingerprints, sizeof(session->fingerprints));
	gnutls_session_set_ptr(session->tls, session);
	gnutls_session_set_verify_function(session->tls, verify_pinned_certificate);
	return 0;
}

int pcep_tls_client_create(struct pcep_tls_session **result, int fd,
			   const struct pcep_tls_options *options, uint64_t now_ms)
{
	struct pcep_tls_session *session;
	int ret;

	*result = NULL;
	if (!tls_options_valid(options))
		return GNUTLS_E_INVALID_REQUEST;
	ret = fcntl(fd, F_GETFL);
	if (ret < 0 || !(ret & O_NONBLOCK))
		return GNUTLS_E_INVALID_REQUEST;

	session = pceplib_calloc(PCEPLIB_INFRA, sizeof(*session));
	if (!session)
		return GNUTLS_E_MEMORY_ERROR;
	session->fd = fd;
	session->phase = PCEP_TLS_START_TLS;
	session->waits_for_write = true;
	/* RFC 8253, 3.3: the StartTLSWait timer starts with the TCP connection */
	session->deadline_ms = now_ms + 1000ULL * options->start_tls_wait_seconds;

	ret = gnutls_certificate_allocate_credentials(&session->credentials);
	if (ret < 0)
		goto fail;
	ret = gnutls_certificate_set_x509_key_file(session->credentials, options->cert_file,
						   options->key_file, GNUTLS_X509_FMT_PEM);
	if (ret < 0)
		goto fail;
	/* No session tickets, so no resumption or early data (RFC 9916, 3) */
	ret = gnutls_init(&session->tls,
			  GNUTLS_CLIENT | GNUTLS_NONBLOCK | GNUTLS_NO_SIGNAL | GNUTLS_NO_TICKETS);
	if (ret < 0)
		goto fail;
	ret = gnutls_priority_set_direct(session->tls, PCEPS_PRIORITY, NULL);
	if (ret < 0)
		goto fail;
	ret = gnutls_credentials_set(session->tls, GNUTLS_CRD_CERTIFICATE, session->credentials);
	if (ret < 0)
		goto fail;
	if (options->mode == PCEP_TLS_CA)
		ret = set_ca_verification(session, options);
	else
		ret = set_pinned_verification(session, options);
	if (ret < 0)
		goto fail;
	gnutls_transport_set_int(session->tls, fd);
	*result = session;
	return 0;

fail:
	pcep_tls_session_destroy(session);
	return ret;
}

/* Map socket errors onto the retry contract used by the TLS library */
static ssize_t clear_write(int fd, const void *buffer, size_t length)
{
	ssize_t count;

	do {
		count = send(fd, buffer, length, MSG_NOSIGNAL);
	} while (count < 0 && errno == EINTR);
	if (count > 0)
		return count;
	if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
		return GNUTLS_E_AGAIN;
	return GNUTLS_E_PUSH_ERROR;
}

/* Read in the clear, before TLS takes over the socket */
static ssize_t clear_read(int fd, void *buffer, size_t length)
{
	ssize_t count;

	do {
		count = recv(fd, buffer, length, 0);
	} while (count < 0 && errno == EINTR);
	if (count > 0)
		return count;
	if (count == 0)
		return GNUTLS_E_PREMATURE_TERMINATION;
	if (errno == EAGAIN || errno == EWOULDBLOCK)
		return GNUTLS_E_AGAIN;
	return GNUTLS_E_PULL_ERROR;
}

/* Bytes after the header of a valid PCEP message sent instead of StartTLS */
static uint16_t rejected_body_length(const uint8_t *header)
{
	int32_t length = pcep_decode_validate_msg_header(header);

	if (length <= MESSAGE_HEADER_LENGTH)
		return 0;
	return length - MESSAGE_HEADER_LENGTH;
}

/* RFC 8253, 3.2: TLS starts once StartTLS is both sent and received */
static int exchange_start_tls(struct pcep_tls_session *session)
{
	/* RFC 8253, 3.3: StartTLS is a common header with message type 13 */
	static const uint8_t start_tls[] = {
		PCEP_MESSAGE_HEADER_VERSION << 5,
		PCEP_TYPE_START_TLS,
		0,
		MESSAGE_HEADER_LENGTH,
	};
	uint8_t *header = session->peer_start_tls;
	ssize_t count;

	session->waits_for_write = true;
	while (session->start_tls_sent < sizeof(start_tls)) {
		count = clear_write(session->fd, start_tls + session->start_tls_sent,
				    sizeof(start_tls) - session->start_tls_sent);
		if (count < 0)
			return count;
		session->start_tls_sent += count;
	}

	session->waits_for_write = false;
	/* Read only the common header: the TLS library owns the bytes after it */
	while (session->start_tls_received < MESSAGE_HEADER_LENGTH) {
		count = clear_read(session->fd, header + session->start_tls_received,
				   MESSAGE_HEADER_LENGTH - session->start_tls_received);
		if (count < 0)
			return count;
		session->start_tls_received += count;
		if (session->start_tls_received == MESSAGE_HEADER_LENGTH)
			session->rejected_body_remaining = rejected_body_length(header);
	}

	/* Drain a rejected frame, so closing does not reset the connection */
	while (session->rejected_body_remaining) {
		uint8_t discard[256];
		size_t length = session->rejected_body_remaining;

		if (length > sizeof(discard))
			length = sizeof(discard);
		count = clear_read(session->fd, discard, length);
		if (count < 0)
			return count;
		session->rejected_body_remaining -= count;
	}
	return 0;
}

/* The caller closes the socket */
static int fail_session(struct pcep_tls_session *session, int error)
{
	session->phase = PCEP_TLS_FAILED;
	session->failure = error;
	session->deadline_ms = 0;
	return error;
}

/* A PCErr is in the clear before the handshake, and encrypted after it */
static ssize_t send_error_bytes(struct pcep_tls_session *session, const uint8_t *buf, size_t length)
{
	ssize_t count;

	if (!session->encrypt_error)
		return clear_write(session->fd, buf, length);
	do {
		count = gnutls_record_send(session->tls, buf, length);
	} while (count == GNUTLS_E_INTERRUPTED);
	if (count == GNUTLS_E_AGAIN)
		session->waits_for_write = gnutls_record_get_direction(session->tls) != 0;
	return count;
}

/* Write the pending PCErr until it is sent or its deadline passes */
static int drain_error(struct pcep_tls_session *session, uint64_t now_ms)
{
	struct pcep_message *error = session->error;
	ssize_t count;

	if (now_ms >= session->deadline_ms)
		return fail_session(session, session->failure);
	session->waits_for_write = true;
	while (session->error_sent < error->encoded_message_length) {
		count = send_error_bytes(session, error->encoded_message + session->error_sent,
					 error->encoded_message_length - session->error_sent);
		if (count == GNUTLS_E_AGAIN)
			return count;
		if (count <= 0)
			break;
		session->error_sent += count;
	}
	return fail_session(session, session->failure);
}

/* Queue a PCErr, then fail the session once it is written */
static int send_error_and_close(struct pcep_tls_session *session, uint64_t now_ms,
				enum pcep_error_type type, enum pcep_error_value value, int failure)
{
	/* A PCErr cannot follow a partly sent StartTLS header */
	if (session->start_tls_sent > 0 && session->start_tls_sent < MESSAGE_HEADER_LENGTH)
		return fail_session(session, failure);
	session->encrypt_error = session->phase == PCEP_TLS_AUTHENTICATED;
	session->phase = PCEP_TLS_DRAIN_ERROR;
	session->failure = failure;
	session->error = pcep_msg_create_error(type, value);
	pcep_encode_message(session->error, NULL);
	session->deadline_ms = now_ms + PCEP_ERROR_DRAIN_MS;
	return drain_error(session, now_ms);
}

/* RFC 8253, 3.2: answer a peer that did not send StartTLS, then close */
static int reject_peer_message(struct pcep_tls_session *session, uint64_t now_ms)
{
	uint8_t type = session->peer_start_tls[1];

	/* A PCErr means the PCE will not use TLS; strict PCEPS does not fall back */
	if (type == PCEP_TYPE_ERROR)
		return fail_session(session, GNUTLS_E_UNEXPECTED_PACKET);
	/* RFC 8253, 3.2: a TLS-only speaker treats an Open as invalid */
	if (type == PCEP_TYPE_OPEN)
		return send_error_and_close(session, now_ms, PCEP_ERRT_SESSION_FAILURE,
					    PCEP_ERRV_RECVD_INVALID_OPEN_MSG,
					    GNUTLS_E_UNEXPECTED_PACKET);
	return send_error_and_close(session, now_ms, PCEP_ERRT_START_TLS_FAILURE,
				    PCEP_ERRV_MSG_NOT_START_TLS_OPEN_ERROR,
				    GNUTLS_E_UNEXPECTED_PACKET);
}

static int step_handshake(struct pcep_tls_session *session, uint64_t now_ms)
{
	int ret;

	if (now_ms >= session->deadline_ms)
		return fail_session(session, GNUTLS_E_TIMEDOUT);
	do {
		ret = gnutls_handshake(session->tls);
	} while (ret == GNUTLS_E_INTERRUPTED);
	if (ret == GNUTLS_E_AGAIN) {
		session->waits_for_write = gnutls_record_get_direction(session->tls) != 0;
		return ret;
	}
	/* RFC 8253, 3.2: a failed negotiation closes without a PCErr */
	if (ret < 0)
		return fail_session(session, ret);
	if (session->fingerprint_count && !session->pin_verified)
		return fail_session(session, GNUTLS_E_CERTIFICATE_ERROR);
	/* RFC 8253, 3.4: the PCC must have authenticated itself too */
	if (!gnutls_certificate_get_ours(session->tls))
		return fail_session(session, GNUTLS_E_NO_CERTIFICATE_FOUND);
	session->phase = PCEP_TLS_AUTHENTICATED;
	session->deadline_ms = 0;
	session->waits_for_write = false;
	return 0;
}

static int step_start_tls(struct pcep_tls_session *session, uint64_t now_ms)
{
	int ret;

	/* RFC 8253, 3.3: StartTLSWait expired */
	if (now_ms >= session->deadline_ms)
		return send_error_and_close(session, now_ms, PCEP_ERRT_START_TLS_FAILURE,
					    PCEP_ERRV_NO_START_TLS_BEFORE_START_TLS_WAIT_TIMER,
					    GNUTLS_E_TIMEDOUT);
	ret = exchange_start_tls(session);
	if (ret == GNUTLS_E_AGAIN)
		return ret;
	if (ret < 0)
		return fail_session(session, ret);
	if (!pcep_start_tls_header_valid(session->peer_start_tls))
		return reject_peer_message(session, now_ms);
	session->phase = PCEP_TLS_HANDSHAKE;
	session->deadline_ms = now_ms + TLS_HANDSHAKE_WAIT_MS;
	return step_handshake(session, now_ms);
}

/* Advance the session one phase as far as the socket allows */
int pcep_tls_client_step(struct pcep_tls_session *session, uint64_t now_ms)
{
	switch (session->phase) {
	case PCEP_TLS_START_TLS:
		return step_start_tls(session, now_ms);
	case PCEP_TLS_HANDSHAKE:
		return step_handshake(session, now_ms);
	case PCEP_TLS_DRAIN_ERROR:
		return drain_error(session, now_ms);
	case PCEP_TLS_AUTHENTICATED:
		return 0;
	case PCEP_TLS_FAILED:
		break;
	}
	return session->failure;
}

void pcep_tls_reject_late_start_tls(struct pcep_tls_session *session, bool mid_frame,
				    uint64_t now_ms)
{
	if (session->phase != PCEP_TLS_AUTHENTICATED)
		return;
	/* A PCErr inside an unfinished PCEP message would be unreadable */
	if (mid_frame || session->write_pending) {
		fail_session(session, GNUTLS_E_UNEXPECTED_PACKET);
		return;
	}
	send_error_and_close(session, now_ms, PCEP_ERRT_START_TLS_FAILURE,
			     PCEP_ERRV_START_TLS_AFTER_PCEP_EXCHANGE, GNUTLS_E_UNEXPECTED_PACKET);
}

bool pcep_tls_authenticated(const struct pcep_tls_session *session)
{
	return session->phase == PCEP_TLS_AUTHENTICATED;
}

bool pcep_tls_waits_for_write(const struct pcep_tls_session *session)
{
	return session->waits_for_write;
}

uint64_t pcep_tls_deadline_ms(const struct pcep_tls_session *session)
{
	return session->deadline_ms;
}

uint64_t pcep_tls_monotime_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Decrypted bytes the library holds that select() cannot see */
bool pcep_tls_data_pending(struct pcep_tls_session *session)
{
	if (session->phase != PCEP_TLS_AUTHENTICATED)
		return false;
	return gnutls_record_check_pending(session->tls) != 0;
}

static void copy_tls_text(char *dest, size_t capacity, const char *source)
{
	size_t size = source ? strnlen(source, capacity - 1) : 0;

	if (size)
		memcpy(dest, source, size);
	dest[size] = '\0';
}

/* Record the negotiated version and cipher for show commands */
void pcep_tls_describe(const struct pcep_tls_session *session, struct pcep_tls_status *status)
{
	const char *version = gnutls_protocol_get_name(gnutls_protocol_get_version(session->tls));
#if GNUTLS_VERSION_NUMBER >= 0x030704
	const char *cipher = gnutls_ciphersuite_get(session->tls);
#else
	const char *cipher = gnutls_cipher_get_name(gnutls_cipher_get(session->tls));
#endif

	copy_tls_text(status->version, sizeof(status->version), version);
	copy_tls_text(status->cipher, sizeof(status->cipher), cipher);
}

/* Record why the session failed, naming the certificate check */
void pcep_tls_describe_failure(const struct pcep_tls_session *session, int error,
			       struct pcep_tls_status *status)
{
	gnutls_datum_t detail = {};
	const char *reason = gnutls_strerror(error);
	unsigned int verify;

	if (session->pin_mismatch) {
		reason = "PCE certificate fingerprint did not match";
	} else if (error == GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR) {
		verify = gnutls_session_get_verify_cert_status(session->tls);
		if (gnutls_certificate_verification_status_print(verify, GNUTLS_CRT_X509, &detail,
								 0) == 0)
			reason = (const char *)detail.data;
	}
	copy_tls_text(status->failure, sizeof(status->failure), reason);
	gnutls_free(detail.data);
}

/* Report results that are not fatal, such as a warning alert, as a retry */
static ssize_t record_result(struct pcep_tls_session *session, ssize_t ret)
{
	if (ret >= 0 || gnutls_error_is_fatal(ret)) {
		session->waits_for_write = false;
		return ret;
	}
	session->waits_for_write = gnutls_record_get_direction(session->tls) != 0;
	return GNUTLS_E_AGAIN;
}

ssize_t pcep_tls_read(struct pcep_tls_session *session, void *buffer, size_t length)
{
	if (session->phase != PCEP_TLS_AUTHENTICATED)
		return GNUTLS_E_INVALID_REQUEST;
	return record_result(session, gnutls_record_recv(session->tls, buffer, length));
}

ssize_t pcep_tls_write(struct pcep_tls_session *session, const void *buffer, size_t length)
{
	ssize_t ret;

	if (session->phase != PCEP_TLS_AUTHENTICATED)
		return GNUTLS_E_INVALID_REQUEST;
	ret = record_result(session, gnutls_record_send(session->tls, buffer, length));
	session->write_pending = ret == GNUTLS_E_AGAIN;
	return ret;
}
