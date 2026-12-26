#!/usr/bin/env python
# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026, Vincent Jardin <vjardin@free.fr>
#

"""
test_ospfclient_retry.py: ospfclient.py connects from the next pair of
ports when its connect() finds the first one in use.
"""

import asyncio
import errno
import os
import socket
import sys
from contextlib import ExitStack
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
CLIENTDIR = os.path.abspath(os.path.join(CWD, "../../../ospfclient"))
if not os.path.exists(CLIENTDIR):
    CLIENTDIR = "/usr/lib/frr"
sys.path[0:0] = [CLIENTDIR]

import ospfclient  # noqa: E402

pytestmark = [pytest.mark.ospfd]


async def _connect_after_eaddrinuse():
    loop = asyncio.get_running_loop()
    listened = []
    real_listen = socket.socket.listen

    def listen(sock, *args):
        listened.append(sock.getsockname()[1])
        return real_listen(sock, *args)

    with patch.object(socket.socket, "listen", listen):
        client = ospfclient.OspfApiClient("127.0.0.1")
        first_port, first_s, first_ls = client._port, client._s, client._ls
        attempts = []

        async def sock_connect(sock, address):
            port = client._ls.getsockname()[1]
            attempts.append((sock, client._port, client._ls, port in listened))
            if len(attempts) == 1:
                raise OSError(errno.EADDRINUSE, os.strerror(errno.EADDRINUSE))

        async def sock_accept(sock):
            accepted = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            return accepted, ("127.0.0.1", 2607)

        async def open_connection(sock=None):
            writer = MagicMock()
            writer.wait_closed = AsyncMock()
            return MagicMock(), writer

        try:
            with ExitStack() as stack:
                stack.enter_context(patch.object(loop, "sock_connect", sock_connect))
                stack.enter_context(patch.object(loop, "sock_accept", sock_accept))
                stack.enter_context(
                    patch.object(asyncio, "open_connection", open_connection)
                )
                await asyncio.wait_for(client.connect(), 10)

            assert len(attempts) == 2
            assert attempts[0] == (first_s, first_port, first_ls, True)
            assert first_s.fileno() == -1 and first_ls.fileno() == -1
            assert client._port > first_port
            assert attempts[1] == (client._s, client._port, client._ls, True)
            assert client._ls.getsockname()[1] == client._port + 1
            assert not client.closed
        finally:
            sync = client._s
            await client.close()
            if sync:
                sync.close()


def test_connect_retries_the_next_ports_when_in_use():
    asyncio.run(_connect_after_eaddrinuse())
