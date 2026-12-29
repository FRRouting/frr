// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * PCEPS socket I/O (RFC 8253)
 * Copyright (C) 2026 Lincoln Thurlow
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <gnutls/gnutls.h>
#include <unistd.h>

#include "pcep_socket_comm_internals.h"
#include "pcep_tls.h"
#include "pcep_utils_logging.h"
#include "pcep_utils_memory.h"

enum socket_tls_event {
	SOCKET_TLS_IDLE,
	SOCKET_TLS_READY,
	SOCKET_TLS_RECEIVED,
	SOCKET_TLS_SENT,
	SOCKET_TLS_CLOSED,
};

/* All TLS I/O on a session runs with the socket mutex held */
void socket_comm_tls_set_fds(pcep_socket_comm_handle *handle, pcep_socket_comm_session *session)
{
	int fd = session->socket_fd;
	bool wants_write = pcep_tls_waits_for_write(session->tls);

	if (!pcep_tls_authenticated(session->tls)) {
		FD_SET(fd, wants_write ? &handle->write_master_set : &handle->read_master_set);
		return;
	}
	FD_SET(fd, &handle->read_master_set);
	if (wants_write || session->message_queue->head)
		FD_SET(fd, &handle->write_master_set);
}

/* Run StartTLS and the handshake when the socket is ready or a timer is due */
static enum socket_tls_event tls_negotiate(pcep_socket_comm_session *session, bool ready,
					   uint64_t now)
{
	int ret;

	if (!ready && now < pcep_tls_deadline_ms(session->tls))
		return SOCKET_TLS_IDLE;
	ret = pcep_tls_client_step(session->tls, now);
	if (ret == GNUTLS_E_AGAIN)
		return SOCKET_TLS_IDLE;
	if (ret < 0) {
		pcep_tls_describe_failure(session->tls, ret, &session->tls_status);
		pcep_log(LOG_WARNING, "%s: PCEPS session failed: %s", __func__,
			 session->tls_status.failure);
		return SOCKET_TLS_CLOSED;
	}
	pcep_tls_describe(session->tls, &session->tls_status);
	return SOCKET_TLS_READY;
}

/* True once part of the oldest queued PCEP message is written */
bool socket_comm_tls_mid_frame(pcep_socket_comm_session *session)
{
	pcep_socket_comm_queued_message *message;

	if (!session->message_queue->head)
		return false;
	message = session->message_queue->head->data;
	return message->sent > 0;
}

/* Encrypt the oldest queued message, resuming a partial write */
static enum socket_tls_event tls_send_queued(pcep_socket_comm_session *session)
{
	pcep_socket_comm_queued_message *message = session->message_queue->head->data;
	ssize_t count;

	count = pcep_tls_write(session->tls, message->encoded_message + message->sent,
			       message->msg_length - message->sent);
	if (count == GNUTLS_E_AGAIN)
		return SOCKET_TLS_IDLE;
	if (count < 0)
		return SOCKET_TLS_CLOSED;
	message->sent += count;
	if (message->sent < (size_t)message->msg_length)
		return SOCKET_TLS_IDLE;

	queue_dequeue(session->message_queue);
	if (message->free_after_send)
		pceplib_free(PCEPLIB_MESSAGES, (void *)message->encoded_message);
	pceplib_free(PCEPLIB_MESSAGES, message);
	return SOCKET_TLS_SENT;
}

/* Append decrypted bytes to the receive buffer for the PCEP decoder */
static enum socket_tls_event tls_recv_record(pcep_socket_comm_session *session)
{
	struct pcep_socket_comm_rx_buffer *buffer = &session->rx_buffer;
	ssize_t count;

	if (buffer->len >= sizeof(buffer->data))
		return SOCKET_TLS_CLOSED;
	count = pcep_tls_read(session->tls, buffer->data + buffer->len,
			      sizeof(buffer->data) - buffer->len);
	if (count == GNUTLS_E_AGAIN)
		return SOCKET_TLS_IDLE;
	if (count <= 0)
		return SOCKET_TLS_CLOSED;
	buffer->len += count;
	buffer->tls = true;
	return SOCKET_TLS_RECEIVED;
}

/* Flush queued writes, closing after the last if asked, then read */
static enum socket_tls_event tls_step(pcep_socket_comm_session *session, bool readable,
				      bool writable, uint64_t now)
{
	bool ready = readable || writable;
	enum socket_tls_event event;

	if (!pcep_tls_authenticated(session->tls))
		return tls_negotiate(session, ready, now);

	if (session->message_queue->head) {
		event = tls_send_queued(session);
		if (event != SOCKET_TLS_IDLE)
			return event;
	} else if (session->close_after_write) {
		return SOCKET_TLS_CLOSED;
	}
	/* The TLS library may hold decrypted records the socket no longer shows */
	if (ready || pcep_tls_data_pending(session->tls))
		return tls_recv_record(session);
	return SOCKET_TLS_IDLE;
}

/* Service TLS sessions after select(), calling handlers without the mutex */
void socket_comm_handle_tls(pcep_socket_comm_handle *handle)
{
	ordered_list_node *node;

	pthread_mutex_lock(&handle->socket_comm_mutex);
	node = handle->read_list->head;
	while (node) {
		pcep_socket_comm_session *session = node->data;
		enum socket_tls_event result;
		message_sent_notifier notify = NULL;
		message_ready_to_read_handler received = NULL;
		void *data;
		int fd;

		node = node->next_node;
		if (!session->tls)
			continue;
		fd = session->socket_fd;
		result = tls_step(session, FD_ISSET(fd, &handle->read_master_set),
				  FD_ISSET(fd, &handle->write_master_set), pcep_tls_monotime_ms());
		FD_CLR(fd, &handle->read_master_set);
		FD_CLR(fd, &handle->write_master_set);
		if (result == SOCKET_TLS_IDLE)
			continue;

		data = session->session_data;
		if (result == SOCKET_TLS_CLOSED) {
			ordered_list_remove_first_node_equals(handle->read_list, session);
			socket_comm_session_close_fd(handle, session);
			notify = session->conn_except_notifier;
		} else if (result == SOCKET_TLS_READY) {
			notify = session->transport_ready_handler;
		} else if (result == SOCKET_TLS_SENT) {
			notify = session->message_sent_handler;
		} else {
			received = session->message_ready_to_read_handler;
			handle->reading_session = session;
			handle->reading_session_torn_down = false;
			handle->reading_session_fd_to_close = -1;
		}

		pthread_mutex_unlock(&handle->socket_comm_mutex);
		if (received)
			received(data, fd, &session->rx_buffer);
		if (notify)
			notify(data, fd);
		pthread_mutex_lock(&handle->socket_comm_mutex);

		/* The handler may have torn the session down while unlocked */
		if (result == SOCKET_TLS_RECEIVED) {
			handle->reading_session = NULL;
			if (handle->reading_session_fd_to_close >= 0)
				close(handle->reading_session_fd_to_close);
			if (handle->reading_session_torn_down)
				socket_comm_session_free(session);
		}
		/* The list may have changed while unlocked, so start over */
		node = handle->read_list->head;
	}
	pthread_mutex_unlock(&handle->socket_comm_mutex);
}
