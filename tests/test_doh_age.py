# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# RFC 8484 5.1 requires a DoH client to account for the Age response header
# field when calculating the TTL of a response: an RRset received with a TTL
# of 600 that a shared HTTP cache has held for 250 seconds has 350 seconds of
# lifetime left.  These tests run a real HTTP/1.1 DoH server over TLS, and a
# real HTTP/3 one, so the Age header travels the same path a cache would put
# it on.

import asyncio
import base64
import contextlib
import functools
import http.server
import ssl
import threading
import urllib.parse

import pytest

import dns.asyncquery
import dns.message
import dns.query
import dns.quic
import dns.rrset

from .util import here

if dns.quic.have_quic:
    from aioquic.asyncio import QuicConnectionProtocol
    from aioquic.asyncio.server import QuicServer
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ProtocolNegotiated
else:

    class QuicConnectionProtocol:  # type: ignore
        pass


ca_context = ssl.create_default_context(cafile=here("tls/ca.crt"))


class _Handler(http.server.BaseHTTPRequestHandler):
    ttl = 600
    age = None

    def do_GET(self):  # noqa: N802
        self._respond(self._get_wire())

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("content-length", 0))
        self._respond(self.rfile.read(length))

    def _get_wire(self):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        encoded = query["dns"][0]
        return base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))

    def _respond(self, query_wire):
        q = dns.message.from_wire(query_wire)
        r = dns.message.make_response(q)
        r.answer.append(
            dns.rrset.from_text("www.example.", self.ttl, "IN", "A", "192.0.2.1")
        )
        wire = r.to_wire()
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(wire)))
        if self.age is not None:
            self.send_header("Age", str(self.age))
        self.end_headers()
        self.wfile.write(wire)

    def log_message(self, *args):
        pass


@contextlib.contextmanager
def _doh_server(*, ttl=600, age=None):
    handler = type("Handler", (_Handler,), {"ttl": ttl, "age": age})
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(here("tls/public.crt"), here("tls/private.pem"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _query(port):
    q = dns.message.make_query("www.example.", "A")
    return dns.query.https(q, f"https://127.0.0.1:{port}/dns-query", verify=ca_context)


@pytest.mark.skipif(not dns.query.have_doh, reason="httpx2 is not installed")
def test_age_reduces_the_ttl():
    with _doh_server(ttl=600, age=250) as port:
        r = _query(port)
    assert r.answer[0].ttl == 350


@pytest.mark.skipif(not dns.query.have_doh, reason="httpx2 is not installed")
def test_no_age_header_leaves_the_ttl_alone():
    with _doh_server(ttl=600, age=None) as port:
        r = _query(port)
    assert r.answer[0].ttl == 600


@pytest.mark.skipif(not dns.query.have_doh, reason="httpx2 is not installed")
def test_age_longer_than_the_ttl_floors_at_zero():
    with _doh_server(ttl=30, age=250) as port:
        r = _query(port)
    assert r.answer[0].ttl == 0


def _async_query(port):
    q = dns.message.make_query("www.example.", "A")
    url = f"https://127.0.0.1:{port}/dns-query"
    return asyncio.run(dns.asyncquery.https(q, url, verify=ca_context))


@pytest.mark.skipif(not dns.query.have_doh, reason="httpx2 is not installed")
def test_async_age_reduces_the_ttl():
    with _doh_server(ttl=600, age=250) as port:
        r = _async_query(port)
    assert r.answer[0].ttl == 350


@pytest.mark.skipif(not dns.query.have_doh, reason="httpx2 is not installed")
def test_async_no_age_header_leaves_the_ttl_alone():
    with _doh_server(ttl=600, age=None) as port:
        r = _async_query(port)
    assert r.answer[0].ttl == 600


@pytest.mark.skipif(not dns.query.have_doh, reason="httpx2 is not installed")
def test_async_age_longer_than_the_ttl_floors_at_zero():
    with _doh_server(ttl=30, age=250) as port:
        r = _async_query(port)
    assert r.answer[0].ttl == 0


class _HTTP3Protocol(QuicConnectionProtocol):
    def __init__(self, *args, ttl, age, **kwargs):
        super().__init__(*args, **kwargs)
        self._ttl = ttl
        self._age = age
        self._http = None
        self._body = b""

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self._http = H3Connection(self._quic)
        if self._http is None:
            return
        for h3_event in self._http.handle_event(event):
            if isinstance(h3_event, DataReceived):
                self._body += h3_event.data
                if h3_event.stream_ended:
                    self._respond(h3_event.stream_id)

    def _respond(self, stream_id):
        r = dns.message.make_response(dns.message.from_wire(self._body))
        r.answer.append(
            dns.rrset.from_text("www.example.", self._ttl, "IN", "A", "192.0.2.1")
        )
        headers = [
            (b":status", b"200"),
            (b"content-type", b"application/dns-message"),
        ]
        if self._age is not None:
            headers.append((b"age", str(self._age).encode()))
        self._http.send_headers(stream_id, headers)
        self._http.send_data(stream_id, r.to_wire(), end_stream=True)
        self.transmit()


@contextlib.contextmanager
def _doh3_server(*, ttl=600, age=None):
    configuration = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    configuration.load_cert_chain(here("tls/public.crt"), here("tls/private.pem"))
    protocol = functools.partial(_HTTP3Protocol, ttl=ttl, age=age)
    loop = asyncio.new_event_loop()
    transport, server = loop.run_until_complete(
        loop.create_datagram_endpoint(
            lambda: QuicServer(configuration=configuration, create_protocol=protocol),
            local_addr=("127.0.0.1", 0),
        )
    )
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    try:
        yield transport.get_extra_info("sockname")[1]
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join()
        server.close()
        loop.run_until_complete(asyncio.sleep(0))
        loop.close()


def _http3_query(port):
    q = dns.message.make_query("www.example.", "A")
    return dns.query.https(
        q,
        f"https://127.0.0.1:{port}/dns-query",
        timeout=10,
        verify=here("tls/ca.crt"),
        http_version=dns.query.HTTPVersion.H3,
    )


def _async_http3_query(port):
    q = dns.message.make_query("www.example.", "A")
    return asyncio.run(
        dns.asyncquery.https(
            q,
            f"https://127.0.0.1:{port}/dns-query",
            timeout=10,
            verify=here("tls/ca.crt"),
            http_version=dns.query.HTTPVersion.H3,
        )
    )


@pytest.mark.skipif(not dns.quic.have_quic, reason="aioquic is not installed")
@pytest.mark.parametrize("query", [_http3_query, _async_http3_query])
@pytest.mark.parametrize(
    "ttl,age,expected", [(600, 250, 350), (600, None, 600), (30, 250, 0)]
)
def test_http3_age(query, ttl, age, expected):
    with _doh3_server(ttl=ttl, age=age) as port:
        r = query(port)
    assert r.answer[0].ttl == expected
