# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# The timeout of a DNS-over-HTTPS query limits the whole query, not just each
# network operation.  The server in these tests sends (part of) its response one
# octet at a time, so no single read ever times out.

import asyncio
import contextlib
import http.server
import ssl
import threading
import time
import types

import pytest

import dns.asyncquery
import dns.exception
import dns.message
import dns.nameserver
import dns.query
import dns.resolver
import dns.rrset

from .util import here

if dns.query.have_doh:
    import httpcore2
    import httpx2

requires_doh = pytest.mark.skipif(
    not dns.query.have_doh, reason="httpx2 is not installed"
)

TIMEOUT = 0.5
INTERVAL = 0.05
# Sending 80 octets takes the server 4 seconds.
HEADERS = b"HTTP/1.1 200 OK\r\nconnection: close\r\nx-padding: " + b"a" * 80
BODY = b"\x00" * 80

ca_context = ssl.create_default_context(cafile=here("tls/ca.crt"))


@contextlib.contextmanager
def slow_server(respond):
    """Serve one DoH query.  *respond* returns the bytes to send at once and the
    bytes to send one octet at a time."""
    stop = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            query = self.rfile.read(int(self.headers["content-length"]))
            fast, slow = respond(query)
            # The client is expected to hang up.
            with contextlib.suppress(OSError):
                self.wfile.write(fast)
                for i in range(len(slow)):
                    if stop.wait(INTERVAL):
                        break
                    self.wfile.write(slow[i : i + 1])

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    server.timeout = 10
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(here("tls/public.crt"), here("tls/private.pem"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{server.server_address[1]}/dns-query"
    finally:
        stop.set()
        thread.join()
        server.server_close()


def slow_headers(_):
    return b"", HEADERS


def slow_body(_):
    return HEADERS + b"\r\n\r\n", BODY


@contextlib.contextmanager
def expect_timeout(exception):
    start = time.monotonic()
    with pytest.raises(exception) as excinfo:
        yield excinfo
    assert time.monotonic() - start < 2


def make_query():
    return dns.message.make_query("www.example.", "A")


@requires_doh
@pytest.mark.parametrize("respond", [slow_headers, slow_body])
def test_timeout_limits_the_whole_query(respond):
    with slow_server(respond) as url:
        with expect_timeout(httpx2.TimeoutException):
            dns.query.https(make_query(), url, timeout=TIMEOUT, verify=ca_context)


@requires_doh
@pytest.mark.parametrize("respond", [slow_headers, slow_body])
def test_async_timeout_limits_the_whole_query(respond):
    with slow_server(respond) as url:
        query = dns.asyncquery.https(
            make_query(), url, timeout=TIMEOUT, verify=ca_context
        )
        with expect_timeout(dns.exception.Timeout):
            asyncio.run(query)


@requires_doh
def test_timeout_limits_the_body_with_a_session():
    with slow_server(slow_body) as url:
        with httpx2.Client(verify=ca_context) as session:
            with expect_timeout(httpx2.TimeoutException) as excinfo:
                dns.query.https(make_query(), url, timeout=TIMEOUT, session=session)
    assert excinfo.value.request.url == url


@requires_doh
@pytest.mark.parametrize("respond", [slow_headers, slow_body])
def test_resolver_lifetime_limits_a_slow_doh_server(respond):
    with slow_server(respond) as url:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [dns.nameserver.DoHNameserver(url, verify=ca_context)]
        with expect_timeout(dns.resolver.LifetimeTimeout):
            resolver.resolve("www.example.", "A", lifetime=TIMEOUT)


@requires_doh
@pytest.mark.parametrize("timeout", [None, 30])
def test_slow_response_within_the_timeout(timeout):
    def respond(query):
        r = dns.message.make_response(dns.message.from_wire(query))
        r.answer.append(dns.rrset.from_text("www.example.", 5, "IN", "A", "192.0.2.1"))
        wire = r.to_wire()
        head = f"HTTP/1.1 200 OK\r\ncontent-length: {len(wire)}\r\n\r\n".encode()
        return head + wire[:-10], wire[-10:]

    with slow_server(respond) as url:
        q = make_query()
        r = dns.query.https(q, url, timeout=timeout, verify=ca_context)
    assert r.answer[0][0].address == "192.0.2.1"


class FakeStream:
    """A network stream which only records the timeouts of its operations."""

    def __init__(self):
        self.timeouts = []
        self.closed = False

    def read(self, max_bytes, timeout=None):
        self.timeouts.append(timeout)

    def write(self, buffer, timeout=None):
        self.timeouts.append(timeout)

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        self.timeouts.append(timeout)
        return self

    def close(self):
        self.closed = True

    def get_extra_info(self, info):
        return info


@requires_doh
@pytest.mark.parametrize("timeout, limit", [(None, 30), (60, 30), (5, 5)])
def test_no_operation_waits_past_the_expiration(timeout, limit):
    fake = FakeStream()
    stream = dns.query._ExpiringStream(fake, time.time() + 30)
    stream.write(b"x", timeout)
    stream = stream.start_tls(None, None, timeout)
    stream.read(1, timeout)
    assert len(fake.timeouts) == 3
    assert all(0 < t <= limit for t in fake.timeouts)
    # httpcore2 needs this to find out that the server chose HTTP/2.
    assert stream.get_extra_info("ssl_object") == "ssl_object"


@requires_doh
def test_no_operation_starts_after_the_expiration():
    fake = FakeStream()
    stream = dns.query._ExpiringStream(fake, time.time() - 1)
    with pytest.raises(httpcore2.ReadTimeout):
        stream.read(1, 5)
    with pytest.raises(httpcore2.WriteTimeout):
        stream.write(b"x", 5)
    with pytest.raises(httpcore2.ConnectTimeout):
        stream.start_tls(None, None, 5)
    assert fake.closed
    assert fake.timeouts == []


class SlowResolver:
    """A resolver which takes 0.2 seconds to find an address."""

    def resolve_name(self, name, family, lifetime=None):
        self.lifetime = lifetime
        time.sleep(0.2)
        return types.SimpleNamespace(addresses=lambda: ["127.0.0.1"])


class AsyncSlowResolver(SlowResolver):
    async def resolve_name(self, name, family, lifetime=None):
        return super().resolve_name(name, family, lifetime)


@pytest.mark.parametrize("is_async", [False, True])
def test_http3_name_lookup_counts_against_the_timeout(is_async, monkeypatch):
    timeouts = []

    def http3(q, where, url, timeout, *args, **kwargs):
        timeouts.append(timeout)

    async def async_http3(*args, **kwargs):
        http3(*args, **kwargs)

    monkeypatch.setattr(dns.query, "_http3", http3)
    monkeypatch.setattr(dns.asyncquery, "_http3", async_http3)
    resolver = AsyncSlowResolver() if is_async else SlowResolver()
    function = dns.asyncquery.https if is_async else dns.query.https
    result = function(
        make_query(),
        "https://dns.example/dns-query",
        timeout=5,
        resolver=resolver,
        http_version=dns.query.HTTPVersion.H3,
    )
    if is_async:
        asyncio.run(result)
    assert resolver.lifetime is not None and resolver.lifetime <= 5
    assert timeouts[0] <= 4.9
