// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of the PCEPlib, a PCEP protocol library.
 *
 * Copyright (C) 2020 Volta Networks https://voltanet.io/
 *
 * Author : Brady Johnson <brady@voltanet.io>
 *
 */


#ifndef SRC_PCEPSOCKETCOMMINTERNALS_H_
#define SRC_PCEPSOCKETCOMMINTERNALS_H_

#include <pthread.h>
#include <stdbool.h>

#include "pcep_utils_ordered_list.h"
#include "pcep_socket_comm.h"


typedef struct pcep_socket_comm_handle_ {
	bool active;
	/* The socket comm thread has been joined */
	bool thread_stopped;
	pthread_t socket_comm_thread;
	pthread_mutex_t socket_comm_mutex;
	fd_set read_master_set;
	fd_set write_master_set;
	fd_set except_master_set;
	/* ordered_list of socket_descriptors to read from */
	ordered_list_handle *read_list;
	/* ordered_list of socket_descriptors to write to */
	ordered_list_handle *write_list;
	ordered_list_handle *session_list;
	/* handle_reads() closes and frees this session if needed once read */
	pcep_socket_comm_session *reading_session;
	bool reading_session_torn_down;
	int reading_session_fd_to_close;
	int num_active_sessions;
	void *external_infra_data;
	ext_socket_write socket_write_func;
	ext_socket_read socket_read_func;

} pcep_socket_comm_handle;

extern pcep_socket_comm_handle *socket_comm_handle_;


typedef struct pcep_socket_comm_queued_message_ {
	const char *encoded_message;
	int msg_length;
	bool free_after_send;
	size_t sent;

} pcep_socket_comm_queued_message;


/* Functions implemented in pcep_socket_comm_loop.c */
void *socket_comm_loop(void *data);
void socket_comm_session_close_fd(pcep_socket_comm_handle *socket_comm_handle,
				  pcep_socket_comm_session *socket_comm_session);
void socket_comm_session_free(pcep_socket_comm_session *session);
bool comm_session_exists(pcep_socket_comm_handle *socket_comm_handle,
			 pcep_socket_comm_session *socket_comm_session);
bool comm_session_exists_locking(pcep_socket_comm_handle *socket_comm_handle,
				 pcep_socket_comm_session *socket_comm_session);
#ifdef HAVE_PCEP_GNUTLS
void socket_comm_tls_set_fds(pcep_socket_comm_handle *handle, pcep_socket_comm_session *session);
void socket_comm_handle_tls(pcep_socket_comm_handle *handle);
bool socket_comm_tls_mid_frame(pcep_socket_comm_session *session);
#endif

#endif /* SRC_PCEPSOCKETCOMMINTERNALS_H_ */
