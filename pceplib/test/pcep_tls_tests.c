// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * PCEPS TLS unit tests
 * Copyright (C) 2026 Lincoln Thurlow
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <fcntl.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <CUnit/Basic.h>
#include <CUnit/CUnit.h>

#include "pcep_msg_encoding.h"
#include "pcep_msg_messages.h"
#include "pcep_msg_objects.h"
#include "pcep_msg_tools.h"
#include "pcep_socket_comm.h"
#include "pcep_tls.h"

#define NOW_MS	     1000000
#define WAIT_SECONDS 60

static const uint8_t start_tls[] = { 0x20, PCEP_TYPE_START_TLS, 0, MESSAGE_HEADER_LENGTH };
static struct pcep_tls_session *session;
static int pcc_fd = -1;
static int pce_fd = -1;
static char cert_dir[PATH_MAX];

static void cert_path(char *path, size_t size, const char *name)
{
	strlcpy(path, cert_dir, size);
	strlcat(path, name, size);
}

static bool write_pem(const char *name, const gnutls_datum_t *pem)
{
	char path[PATH_MAX];
	FILE *file;
	bool written;

	cert_path(path, sizeof(path), name);
	file = fopen(path, "w");
	if (!file)
		return false;
	written = fwrite(pem->data, 1, pem->size, file) == pem->size;
	return fclose(file) == 0 && written;
}

static int self_sign(gnutls_x509_crt_t crt, gnutls_x509_privkey_t key)
{
	unsigned int bits = GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1);
	time_t now = time(NULL);
	int ret;

	ret = gnutls_x509_privkey_generate(key, GNUTLS_PK_ECDSA, bits, 0);
	if (ret < 0)
		return ret;
	ret = gnutls_x509_crt_set_key(crt, key);
	if (ret < 0)
		return ret;
	ret = gnutls_x509_crt_set_serial(crt, "\x01", 1);
	if (ret < 0)
		return ret;
	ret = gnutls_x509_crt_set_dn_by_oid(crt, GNUTLS_OID_X520_COMMON_NAME, 0, "pcc.test", 8);
	if (ret < 0)
		return ret;
	ret = gnutls_x509_crt_set_activation_time(crt, now);
	if (ret < 0)
		return ret;
	ret = gnutls_x509_crt_set_expiration_time(crt, now + 3600);
	if (ret < 0)
		return ret;
	return gnutls_x509_crt_sign2(crt, crt, key, GNUTLS_DIG_SHA256, 0);
}

/* One self-signed certificate is both the trusted CA and the PCC certificate */
static bool write_credentials(gnutls_x509_crt_t crt, gnutls_x509_privkey_t key)
{
	gnutls_datum_t pem = {};
	bool written;

	if (gnutls_x509_crt_export2(crt, GNUTLS_X509_FMT_PEM, &pem) < 0)
		return false;
	written = write_pem("/ca.pem", &pem) && write_pem("/pcc.pem", &pem);
	gnutls_free(pem.data);
	if (!written || gnutls_x509_privkey_export2(key, GNUTLS_X509_FMT_PEM, &pem) < 0)
		return false;
	written = write_pem("/pcc.key", &pem);
	gnutls_free(pem.data);
	return written;
}

static bool make_credentials(void)
{
	gnutls_x509_privkey_t key;
	gnutls_x509_crt_t crt;
	bool made;

	strlcpy(cert_dir, "/tmp/pcep_tls_tests.XXXXXX", sizeof(cert_dir));
	if (!mkdtemp(cert_dir))
		return false;
	if (gnutls_x509_privkey_init(&key) < 0)
		return false;
	if (gnutls_x509_crt_init(&crt) < 0) {
		gnutls_x509_privkey_deinit(key);
		return false;
	}
	made = self_sign(crt, key) >= 0 && write_credentials(crt, key);
	gnutls_x509_crt_deinit(crt);
	gnutls_x509_privkey_deinit(key);
	return made;
}

static void remove_credentials(void)
{
	static const char *const names[] = { "/ca.pem", "/pcc.pem", "/pcc.key" };
	char path[PATH_MAX];

	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		cert_path(path, sizeof(path), names[i]);
		unlink(path);
	}
	rmdir(cert_dir);
}

static void ca_options(struct pcep_tls_options *options)
{
	memset(options, 0, sizeof(*options));
	options->mode = PCEP_TLS_CA;
	options->start_tls_wait_seconds = WAIT_SECONDS;
	cert_path(options->ca_file, sizeof(options->ca_file), "/ca.pem");
	cert_path(options->cert_file, sizeof(options->cert_file), "/pcc.pem");
	cert_path(options->key_file, sizeof(options->key_file), "/pcc.key");
	strlcpy(options->peer_name, "pce.test", sizeof(options->peer_name));
}

static void setup(void)
{
	struct pcep_tls_options options;
	int fds[2];

	session = NULL;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0)
		return;
	pcc_fd = fds[0];
	pce_fd = fds[1];
	fcntl(pcc_fd, F_SETFL, O_NONBLOCK);
	fcntl(pce_fd, F_SETFL, O_NONBLOCK);
	ca_options(&options);
	pcep_tls_client_create(&session, pcc_fd, &options, NOW_MS);
}

static void teardown(void)
{
	pcep_tls_session_destroy(session);
	close(pcc_fd);
	close(pce_fd);
}

static void pce_send(const void *data, size_t length)
{
	CU_ASSERT_EQUAL(write(pce_fd, data, length), (ssize_t)length);
}

static void pce_send_message(struct pcep_message *message)
{
	pcep_encode_message(message, NULL);
	pce_send(message->encoded_message, message->encoded_message_length);
	pcep_msg_free_message(message);
}

/* Read the PCC's StartTLS, then return the PCErr after it, if any */
static struct pcep_message *pce_read_after_start_tls(void)
{
	uint8_t buf[256];
	ssize_t count = read(pce_fd, buf, sizeof(buf));

	CU_ASSERT_TRUE_FATAL(count >= (ssize_t)sizeof(start_tls));
	CU_ASSERT_EQUAL(memcmp(buf, start_tls, sizeof(start_tls)), 0);
	if (count == sizeof(start_tls))
		return NULL;
	return pcep_decode_message(buf + sizeof(start_tls));
}

static void check_pcerr(enum pcep_error_type type, enum pcep_error_value value)
{
	struct pcep_message *message = pce_read_after_start_tls();
	struct pcep_object_error *error;

	CU_ASSERT_PTR_NOT_NULL_FATAL(message);
	CU_ASSERT_EQUAL(message->msg_header->type, PCEP_TYPE_ERROR);
	error = message->obj_list->head->data;
	CU_ASSERT_EQUAL(error->error_type, type);
	CU_ASSERT_EQUAL(error->error_value, value);
	pcep_msg_free_message(message);
}

static void test_start_tls_partial_header(void)
{
	uint8_t record;

	CU_ASSERT_PTR_NOT_NULL_FATAL(session);
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, NOW_MS), GNUTLS_E_AGAIN);
	CU_ASSERT_PTR_NULL(pce_read_after_start_tls());
	pce_send(start_tls, 2);
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, NOW_MS), GNUTLS_E_AGAIN);
	CU_ASSERT_EQUAL(read(pce_fd, &record, 1), -1);
	pce_send(start_tls + 2, 2);
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, NOW_MS), GNUTLS_E_AGAIN);
	/* A TLS handshake record (22) follows the StartTLS exchange */
	CU_ASSERT_EQUAL(read(pce_fd, &record, 1), 1);
	CU_ASSERT_EQUAL(record, 22);
	CU_ASSERT_FALSE(pcep_tls_waits_for_write(session));
	CU_ASSERT_FALSE(pcep_tls_authenticated(session));
}

static void test_start_tls_open_rejected(void)
{
	CU_ASSERT_PTR_NOT_NULL_FATAL(session);
	pce_send_message(pcep_msg_create_open(30, 120, 1));
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, NOW_MS), GNUTLS_E_UNEXPECTED_PACKET);
	check_pcerr(PCEP_ERRT_SESSION_FAILURE, PCEP_ERRV_RECVD_INVALID_OPEN_MSG);
}

static void test_start_tls_other_message_rejected(void)
{
	CU_ASSERT_PTR_NOT_NULL_FATAL(session);
	pce_send_message(pcep_msg_create_keepalive());
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, NOW_MS), GNUTLS_E_UNEXPECTED_PACKET);
	check_pcerr(PCEP_ERRT_START_TLS_FAILURE, PCEP_ERRV_MSG_NOT_START_TLS_OPEN_ERROR);
}

static void test_start_tls_refused_by_pcerr(void)
{
	CU_ASSERT_PTR_NOT_NULL_FATAL(session);
	pce_send_message(pcep_msg_create_error(PCEP_ERRT_START_TLS_FAILURE,
					       PCEP_ERRV_CONNECTION_WO_TLS_NOT_POSSIBLE));
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, NOW_MS), GNUTLS_E_UNEXPECTED_PACKET);
	CU_ASSERT_PTR_NULL(pce_read_after_start_tls());
}

static void test_start_tls_wait_expiry(void)
{
	uint64_t expiry = NOW_MS + WAIT_SECONDS * 1000;

	CU_ASSERT_PTR_NOT_NULL_FATAL(session);
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, NOW_MS), GNUTLS_E_AGAIN);
	CU_ASSERT_EQUAL(pcep_tls_deadline_ms(session), expiry);
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, expiry - 1), GNUTLS_E_AGAIN);
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, expiry), GNUTLS_E_TIMEDOUT);
	check_pcerr(PCEP_ERRT_START_TLS_FAILURE,
		    PCEP_ERRV_NO_START_TLS_BEFORE_START_TLS_WAIT_TIMER);
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, expiry), GNUTLS_E_TIMEDOUT);
}

static void test_no_data_before_authentication(void)
{
	uint8_t buf[4] = {};

	CU_ASSERT_PTR_NOT_NULL_FATAL(session);
	CU_ASSERT_EQUAL(pcep_tls_write(session, buf, sizeof(buf)), GNUTLS_E_INVALID_REQUEST);
	CU_ASSERT_EQUAL(pcep_tls_read(session, buf, sizeof(buf)), GNUTLS_E_INVALID_REQUEST);
	pcep_tls_reject_late_start_tls(session, false, NOW_MS);
	CU_ASSERT_EQUAL(pcep_tls_client_step(session, NOW_MS), GNUTLS_E_AGAIN);
	CU_ASSERT_PTR_NULL(pce_read_after_start_tls());
}

static void test_create_rejects_invalid_options(void)
{
	struct pcep_tls_session *other = (void *)1;
	struct pcep_tls_options options;
	int fds[2];

	CU_ASSERT_EQUAL_FATAL(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
	ca_options(&options);
	CU_ASSERT_EQUAL(pcep_tls_client_create(&other, fds[0], &options, NOW_MS),
			GNUTLS_E_INVALID_REQUEST);
	CU_ASSERT_PTR_NULL(other);
	fcntl(fds[0], F_SETFL, O_NONBLOCK);

	options.mode = PCEP_TLS_NONE;
	CU_ASSERT_EQUAL(pcep_tls_client_create(&other, fds[0], &options, NOW_MS),
			GNUTLS_E_INVALID_REQUEST);
	ca_options(&options);
	options.peer_name[0] = '\0';
	CU_ASSERT_EQUAL(pcep_tls_client_create(&other, fds[0], &options, NOW_MS),
			GNUTLS_E_INVALID_REQUEST);
	ca_options(&options);
	options.start_tls_wait_seconds = 0;
	CU_ASSERT_EQUAL(pcep_tls_client_create(&other, fds[0], &options, NOW_MS),
			GNUTLS_E_INVALID_REQUEST);
	ca_options(&options);
	options.mode = PCEP_TLS_FINGERPRINT;
	CU_ASSERT_EQUAL(pcep_tls_client_create(&other, fds[0], &options, NOW_MS),
			GNUTLS_E_INVALID_REQUEST);
	options.fingerprint_count = PCEP_TLS_MAX_FINGERPRINTS + 1;
	CU_ASSERT_EQUAL(pcep_tls_client_create(&other, fds[0], &options, NOW_MS),
			GNUTLS_E_INVALID_REQUEST);
	ca_options(&options);
	cert_path(options.key_file, sizeof(options.key_file), "/missing.key");
	CU_ASSERT_TRUE(pcep_tls_client_create(&other, fds[0], &options, NOW_MS) < 0);
	CU_ASSERT_PTR_NULL(other);
	close(fds[0]);
	close(fds[1]);
}

int main(int argc, char **argv)
{
	CU_pSuite suite;
	int result;

	(void)argc;
	(void)argv;
	if (!make_credentials()) {
		fprintf(stderr, "could not create test credentials in %s\n", cert_dir);
		remove_credentials();
		return 1;
	}
	CU_initialize_registry();
	suite = CU_add_suite_with_setup_and_teardown("PCEPS StartTLS Test Suite", NULL, NULL,
						     setup, teardown);
	CU_add_test(suite, "test_start_tls_partial_header", test_start_tls_partial_header);
	CU_add_test(suite, "test_start_tls_open_rejected", test_start_tls_open_rejected);
	CU_add_test(suite, "test_start_tls_other_message_rejected",
		    test_start_tls_other_message_rejected);
	CU_add_test(suite, "test_start_tls_refused_by_pcerr", test_start_tls_refused_by_pcerr);
	CU_add_test(suite, "test_start_tls_wait_expiry", test_start_tls_wait_expiry);
	CU_add_test(suite, "test_no_data_before_authentication",
		    test_no_data_before_authentication);
	CU_add_test(suite, "test_create_rejects_invalid_options",
		    test_create_rejects_invalid_options);

	CU_basic_set_mode(CU_BRM_VERBOSE);
	CU_basic_run_tests();
	result = CU_get_number_of_failures() ? 1 : 0;
	CU_cleanup_registry();
	remove_credentials();
	return result;
}
