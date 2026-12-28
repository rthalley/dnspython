# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import asyncio
import ssl
import sys
import unittest.mock

import pytest

import dns._features
import dns.asyncbackend
import dns.asyncquery
import dns.message
import dns.query
import dns.quic
import dns.rcode

from .util import have_ipv4, have_ipv6, here

have_quic = dns._features.have("doq")
try:
    from dns.quic._common import UnexpectedEOF

    from .nanonameserver import Server
except ImportError:
    pass

if not have_quic:

    class Server(object):
        pass

    class UnexpectedEOF(Exception):
        pass


addresses = []
if have_ipv4():
    addresses.append("127.0.0.1")
if have_ipv6():
    addresses.append("::1")
if len(addresses) == 0:
    # no networking
    have_quic = False


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_basic_sync():
    q = dns.message.make_query("www.example.", "A")
    for address in addresses:
        with Server(address=address) as server:
            port = server.doq_address[1]
            r = dns.query.quic(q, address, port=port, verify=here("tls/ca.crt"))
            assert r.rcode() == dns.rcode.REFUSED


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_sync_close_releases_sockets():
    q = dns.message.make_query("www.example.", "A")
    address = addresses[0]
    with Server(address=address) as server:
        port = server.doq_address[1]
        with dns.quic.SyncQuicManager(verify_mode=here("tls/ca.crt")) as manager:
            connection = manager.connect(address, port)
            r = dns.query.quic(q, address, port=port, connection=connection)
            assert r.rcode() == dns.rcode.REFUSED
    assert connection._socket.fileno() == -1
    assert connection._send_wakeup.fileno() == -1
    assert connection._receive_wakeup.fileno() == -1


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_sync_close_without_worker_releases_sockets():
    import aioquic.quic.configuration
    import aioquic.quic.connection

    from dns.quic._sync import SyncQuicConnection

    quic = aioquic.quic.connection.QuicConnection(
        configuration=aioquic.quic.configuration.QuicConfiguration(is_client=True)
    )
    connection = SyncQuicConnection(quic, "127.0.0.1", 853, None, 0, None)
    connection.close()
    connection.close()
    # A send after close must not fail on the closed wake-up socket.
    connection._wake_worker()
    assert connection._socket.fileno() == -1
    assert connection._send_wakeup.fileno() == -1
    assert connection._receive_wakeup.fileno() == -1


async def amain(address, port):
    q = dns.message.make_query("www.example.", "A")
    r = await dns.asyncquery.quic(q, address, port=port, verify=here("tls/ca.crt"))
    assert r.rcode() == dns.rcode.REFUSED


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_basic_asyncio():
    dns.asyncbackend.set_default_backend("asyncio")
    for address in addresses:
        with Server(address=address) as server:
            port = server.doq_address[1]
            asyncio.run(amain(address, port))


try:
    import trio

    @pytest.mark.skipif(not have_quic, reason="requires aioquic")
    def test_basic_trio():
        dns.asyncbackend.set_default_backend("trio")
        for address in addresses:
            with Server(address=address) as server:
                port = server.doq_address[1]
                trio.run(amain, address, port)

except ImportError:
    pass


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_hostname_sync():
    q = dns.message.make_query("www.example.", "A")
    for address in addresses:
        with Server(address=address) as server:
            port = server.doq_address[1]
            r = dns.query.quic(
                q, address, port=port, verify=here("tls/ca.crt"), hostname="localhost"
            )
            assert r.rcode() == dns.rcode.REFUSED
            with pytest.raises(UnexpectedEOF):
                dns.query.quic(
                    q,
                    address,
                    port=port,
                    verify=here("tls/ca.crt"),
                    hostname="wrong.example",
                )


async def ahostname(address, port):
    q = dns.message.make_query("www.example.", "A")
    r = await dns.asyncquery.quic(
        q, address, port=port, verify=here("tls/ca.crt"), hostname="localhost"
    )
    assert r.rcode() == dns.rcode.REFUSED
    rejected = False
    try:
        await dns.asyncquery.quic(
            q, address, port=port, verify=here("tls/ca.crt"), hostname="wrong.example"
        )
    except* UnexpectedEOF:
        # except* as trio wraps the error in an ExceptionGroup
        rejected = True
    assert rejected


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_hostname_asyncio():
    dns.asyncbackend.set_default_backend("asyncio")
    for address in addresses:
        with Server(address=address) as server:
            port = server.doq_address[1]
            asyncio.run(ahostname(address, port))


try:
    import trio

    @pytest.mark.skipif(not have_quic, reason="requires aioquic")
    def test_hostname_trio():
        dns.asyncbackend.set_default_backend("trio")
        for address in addresses:
            with Server(address=address) as server:
                port = server.doq_address[1]
                trio.run(ahostname, address, port)

except ImportError:
    pass


class H3Manager:
    def is_h3(self):
        return True


@pytest.mark.skipif(not dns._features.have("doq"), reason="requires aioquic")
@pytest.mark.parametrize("backend", ["Sync", "Asyncio", "Trio"])
def test_h3_stream_reset(backend):
    if backend == "Trio":
        trio = pytest.importorskip("trio")
    import importlib

    import aioquic.quic.configuration
    import aioquic.quic.connection
    from aioquic.quic.events import StreamReset

    module = importlib.import_module(f"dns.quic._{backend.lower()}")
    reset = StreamReset(error_code=0x10C, stream_id=0)

    def setup():
        quic = aioquic.quic.connection.QuicConnection(
            configuration=aioquic.quic.configuration.QuicConfiguration(
                alpn_protocols=["h3"], is_client=True
            )
        )
        connection = getattr(module, f"{backend}QuicConnection")(
            quic, "127.0.0.1", 853, None, 0, H3Manager()
        )
        connection._connection = unittest.mock.Mock(
            next_event=unittest.mock.Mock(side_effect=[reset, None])
        )
        connection._h3_conn = unittest.mock.Mock(wraps=connection._h3_conn)
        connection._streams[0] = getattr(module, f"{backend}QuicStream")(connection, 0)
        return connection

    def close(connection):
        for name in ("_socket", "_send_wakeup", "_receive_wakeup"):
            sock = getattr(connection, name, None)
            if sock is not None:
                sock.close()

    async def run():
        # trio requires its objects to be created and closed in its event loop.
        connection = setup()
        await connection._handle_events()
        close(connection)
        return connection

    if backend == "Sync":
        connection = setup()
        connection._handle_events()
        close(connection)
    elif backend == "Asyncio":
        connection = asyncio.run(run())
    else:
        connection = trio.run(run)

    # The reset reaches the H3 connection, and ends the stream.
    connection._h3_conn.handle_event.assert_called_once_with(reset)
    assert connection._streams[0]._buffer.seen_end()


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_ssl_context_rejected():
    # aioquic cannot use an SSLContext, and ignoring it would mean trusting the
    # default CAs instead of those of the context.
    context = ssl.create_default_context(cafile=here("tls/ca.crt"))
    q = dns.message.make_query("www.example.", "A")
    url = "https://127.0.0.1/dns-query"
    h3 = dns.query.HTTPVersion.H3
    with pytest.raises(ValueError, match="SSLContext"):
        dns.query.https(q, url, verify=context, http_version=h3)
    with pytest.raises(ValueError, match="SSLContext"):
        dns.query.quic(q, "127.0.0.1", verify=context)  # type: ignore

    async def async_https():
        await dns.asyncquery.https(q, url, verify=context, http_version=h3)

    dns.asyncbackend.set_default_backend("asyncio")
    with pytest.raises(ValueError, match="SSLContext"):
        asyncio.run(async_https())


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
@pytest.mark.parametrize(
    "path, post, expected",
    [
        # A ";" in the last segment of the path is part of the path.
        ("/a;b/dns;v=1", True, b"/a;b/dns;v=1"),
        ("/a;b/dns;v=1", False, b"/a;b/dns;v=1?dns=AAE"),
        # An empty path is sent as "/".
        ("", True, b"/"),
        ("", False, b"/?dns=AAE"),
    ],
)
def test_h3_path(path, post, expected):
    from dns.quic._common import BaseQuicStream

    connection = unittest.mock.Mock()
    stream = BaseQuicStream(connection, 0)
    stream.send_h3(f"https://dns.example{path}", b"\x00\x01", post)
    headers = dict(connection.send_headers.call_args.args[1])
    assert headers[b":path"] == expected


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
@pytest.mark.parametrize("post", [True, False])
def test_h3_url_with_query_rejected(post):
    q = dns.message.make_query("www.example.", "A")
    url = "https://127.0.0.1/dns-query?key=abc"
    h3 = dns.query.HTTPVersion.H3
    with pytest.raises(ValueError, match="has a query"):
        dns.query.https(q, url, post=post, http_version=h3)

    async def async_https():
        await dns.asyncquery.https(q, url, post=post, http_version=h3)

    dns.asyncbackend.set_default_backend("asyncio")
    with pytest.raises(ValueError, match="has a query"):
        asyncio.run(async_https())
