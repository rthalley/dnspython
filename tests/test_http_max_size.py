# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Responses to DNS-over-HTTPS queries (over HTTP/2 with httpx2 and over HTTP/3
# with dnspython's QUIC code) must not be larger than the maximum DNS message
# size, and must not be buffered without limit.

import asyncio

try:
    import ssl

    have_ssl = True
except ImportError:
    import dns._no_ssl as ssl  # pyright: ignore

    have_ssl = False

import pytest

import dns._features
import dns.asyncbackend
import dns.asyncquery
import dns.exception
import dns.message
import dns.query

from .util import here

try:
    from .nanonameserver import ConnectionType, Server, have_doh, have_doq

    _nanonameserver_available = True
except ImportError:
    _nanonameserver_available = False
    have_doh = False
    have_doq = False

    class Server:  # type: ignore
        pass


have_quic = dns._features.have("doq")
have_trio = dns._features.have("trio")

MAX = 65535

ca = here("tls/ca.crt")
ca_context = ssl.create_default_context(cafile=ca)


class BigServer(Server):
    """A server whose DoH responses are bigger than any DNS message."""

    def handle_wire(self, wire, peer, local, connection_type):
        yield b"\x00" * (MAX + 1000)


def doh(server):
    port = server.get_address(ConnectionType.DOH)[1]
    q = dns.message.make_query("www.example.", "A")
    return dns.query.https(q, f"https://127.0.0.1:{port}/dns-query", verify=ca_context)


def async_doh(server):
    port = server.get_address(ConnectionType.DOH)[1]
    q = dns.message.make_query("www.example.", "A")
    dns.asyncbackend.set_default_backend("asyncio")
    return asyncio.run(
        dns.asyncquery.https(
            q, f"https://127.0.0.1:{port}/dns-query", verify=ca_context
        )
    )


def doh3(server, post=True):
    port = server.get_address(ConnectionType.DOH3)[1]
    q = dns.message.make_query("www.example.", "A")
    return dns.query.https(
        q,
        f"https://127.0.0.1:{port}/dns-query",
        verify=ca,
        post=post,
        http_version=dns.query.HTTPVersion.H3,
    )


def async_doh3(server, post=True):
    port = server.get_address(ConnectionType.DOH3)[1]
    q = dns.message.make_query("www.example.", "A")
    dns.asyncbackend.set_default_backend("asyncio")
    return asyncio.run(
        dns.asyncquery.https(
            q,
            f"https://127.0.0.1:{port}/dns-query",
            verify=ca,
            post=post,
            http_version=dns.asyncquery.HTTPVersion.H3,
        )
    )


def trio_doh3(server):
    import trio

    port = server.get_address(ConnectionType.DOH3)[1]
    q = dns.message.make_query("www.example.", "A")

    async def run():
        return await dns.asyncquery.https(
            q,
            f"https://127.0.0.1:{port}/dns-query",
            verify=ca,
            http_version=dns.asyncquery.HTTPVersion.H3,
        )

    dns.asyncbackend.set_default_backend("trio")
    try:
        return trio.run(run)
    except Exception as e:
        # Trio's nursery in the QUIC context wraps the exception in a group.
        exceptions = getattr(e, "exceptions", None)
        if exceptions is not None and len(exceptions) == 1:
            raise exceptions[0]
        raise
    finally:
        dns.asyncbackend.set_default_backend("asyncio")


requires_doh = pytest.mark.skipif(not have_doh, reason="requires DoH")
requires_doh3 = pytest.mark.skipif(not (have_doh and have_doq), reason="requires DoH3")

transports = [
    pytest.param(doh, marks=requires_doh),
    pytest.param(async_doh, marks=requires_doh),
    pytest.param(doh3, marks=requires_doh3),
    pytest.param(lambda server: doh3(server, False), marks=requires_doh3),
    pytest.param(async_doh3, marks=requires_doh3),
    pytest.param(lambda server: async_doh3(server, False), marks=requires_doh3),
    pytest.param(
        trio_doh3,
        marks=[
            requires_doh3,
            pytest.mark.skipif(not have_trio, reason="requires trio"),
        ],
    ),
]


@pytest.mark.skipif(
    not _nanonameserver_available or not have_ssl,
    reason="requires nanonameserver and ssl",
)
@pytest.mark.parametrize("query_function", transports)
def test_too_big_response(query_function):
    with BigServer() as server:
        with pytest.raises(dns.exception.TooBig):
            query_function(server)


#
# httpx2 content reading
#


class FakeResponse:
    def __init__(self, chunks):
        self.chunks = chunks
        self.consumed = 0

    def iter_bytes(self):
        for chunk in self.chunks:
            self.consumed += 1
            yield chunk

    async def aiter_bytes(self):
        for chunk in self.chunks:
            self.consumed += 1
            yield chunk


def test_read_https_content():
    chunks = [b"a" * 30000, b"b" * 30000, b"c" * (MAX - 60000)]
    content = dns.query._read_https_content(FakeResponse(chunks))
    assert content == b"".join(chunks)
    content = asyncio.run(dns.asyncquery._read_https_content(FakeResponse(chunks)))
    assert content == b"".join(chunks)


def test_read_https_content_too_big():
    # We must stop reading as soon as the limit is exceeded.
    chunks = [b"a" * 60000, b"b" * 6000, b"c" * 1000]
    response = FakeResponse(chunks)
    with pytest.raises(dns.exception.TooBig):
        dns.query._read_https_content(response)
    assert response.consumed == 2
    response = FakeResponse(chunks)
    with pytest.raises(dns.exception.TooBig):
        asyncio.run(dns.asyncquery._read_https_content(response))
    assert response.consumed == 2


def test_read_https_content_custom_max_size():
    with pytest.raises(dns.exception.TooBig):
        dns.query._read_https_content(FakeResponse([b"abc"]), 2)
    assert dns.query._read_https_content(FakeResponse([b"ab"]), 2) == b"ab"


#
# QUIC buffering
#


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_quic_buffer_limit():
    from dns.quic._common import Buffer

    b = Buffer(10)
    b.put(b"0123456789", False)
    assert not b.too_big()
    b.put(b"a", False)
    assert b.too_big()
    assert b.seen_end()
    with pytest.raises(dns.exception.TooBig):
        b.have(1)
    with pytest.raises(dns.exception.TooBig):
        b.get_all()
    # Nothing more is buffered once too big.
    b.put(b"more", True)
    assert len(b._buffer) == 0


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_quic_buffer_set_max_size():
    from dns.quic._common import Buffer

    b = Buffer()
    b.put(b"0123456789", True)
    b.set_max_size(10)
    assert not b.too_big()
    assert b.get_all() == b"0123456789"

    b = Buffer()
    b.put(b"0123456789", False)
    b.set_max_size(9)
    assert b.too_big()
    assert b.seen_end()

    b = Buffer(10)
    b.set_max_size(None)
    b.put(b"x" * 100, True)
    assert b.get_all() == b"x" * 100


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_quic_buffer_get():
    from dns.quic._common import Buffer, UnexpectedEOF

    b = Buffer(10)
    b.put(b"0123", False)
    assert b.get(2) == b"01"
    b.put(b"456789ab", True)
    assert b.get(8) == b"23456789"
    assert b.get_all() == b"ab"
    with pytest.raises(UnexpectedEOF):
        b.have(1)


@pytest.mark.skipif(not have_quic, reason="requires aioquic")
def test_quic_stream_too_big_wakes_up():
    from dns.quic._common import MAX_MESSAGE_SIZE, BaseQuicStream

    class FakeConnection:
        def is_h3(self):
            return False

    # A DoQ reader waiting for a length prefix is woken up when the buffer
    # overflows, and then gets TooBig.
    stream = BaseQuicStream(FakeConnection(), 0)
    stream._expecting = 2
    assert stream._common_add_input(b"x" * (MAX_MESSAGE_SIZE + 3), False)
    with pytest.raises(dns.exception.TooBig):
        stream._buffer.have(2)
    with pytest.raises(dns.exception.TooBig):
        stream._check_end(MAX_MESSAGE_SIZE)
