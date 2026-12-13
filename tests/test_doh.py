# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2003-2007, 2009-2011 Nominum, Inc.
#
# Permission to use, copy, modify, and distribute this software and its
# documentation for any purpose with or without fee is hereby granted,
# provided that the above copyright notice and this permission notice
# appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
# OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
import asyncio
import random
import socket
import unittest

import dns.exception

try:
    import ssl

    _have_ssl = True
except Exception:
    _have_ssl = False

import dns.asyncquery
import dns.edns
import dns.message
import dns.nameserver
import dns.query
import dns.quic
import dns.rdatatype
import dns.resolver

if dns.query._have_httpx2:
    import httpx2

import tests.util

resolver_v4_addresses = []
resolver_v6_addresses = []
family = socket.AF_UNSPEC
if tests.util.have_ipv4():
    resolver_v4_addresses = [
        "1.1.1.1",
        "8.8.8.8",
        # '9.9.9.9',
    ]
    family = socket.AF_INET
if tests.util.have_ipv6():
    resolver_v6_addresses = [
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        # '2620:fe::fe',
    ]
    if family == socket.AF_INET:
        # we have both working, go back to UNSPEC
        family = socket.AF_UNSPEC
    else:
        # v6 only
        family = socket.AF_INET6

KNOWN_ANYCAST_DOH_RESOLVER_URLS = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
    # 'https://dns11.quad9.net/dns-query',
]

KNOWN_ANYCAST_DOH3_RESOLVER_URLS = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
]

KNOWN_PAD_AWARE_DOH_RESOLVER_URLS = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
]


@unittest.skipUnless(
    dns.query._have_httpx2 and tests.util.is_internet_reachable() and _have_ssl,
    "Python httpx2 cannot be imported; no DNS over HTTPS (DOH)",
)
class DNSOverHTTPSTestCasehttpx2(unittest.TestCase):
    def setUp(self):
        self.session = httpx2.Client(http1=True, http2=True, verify=True)

    def tearDown(self):
        self.session.close()

    @tests.util.retry_on_timeout
    def test_get_request(self):
        nameserver_url = random.choice(KNOWN_ANYCAST_DOH_RESOLVER_URLS)
        q = dns.message.make_query("example.com.", dns.rdatatype.A)
        r = dns.query.https(
            q,
            nameserver_url,
            session=self.session,
            post=False,
            timeout=4,
            family=family,
        )
        self.assertTrue(q.is_response(r))

    @tests.util.retry_on_timeout
    def test_post_request(self):
        nameserver_url = random.choice(KNOWN_ANYCAST_DOH_RESOLVER_URLS)
        q = dns.message.make_query("example.com.", dns.rdatatype.A)
        r = dns.query.https(
            q,
            nameserver_url,
            session=self.session,
            post=True,
            timeout=4,
            family=family,
        )
        self.assertTrue(q.is_response(r))

    @tests.util.retry_on_timeout
    def test_build_url_from_ip(self):
        self.assertTrue(resolver_v4_addresses or resolver_v6_addresses)
        if resolver_v4_addresses:
            nameserver_ip = random.choice(resolver_v4_addresses)
            q = dns.message.make_query("example.com.", dns.rdatatype.A)
            # For some reason Google's DNS over HTTPS fails when you POST to
            # https://8.8.8.8/dns-query
            # So we're just going to do GET requests here
            r = dns.query.https(
                q, nameserver_ip, session=self.session, post=False, timeout=4
            )

            self.assertTrue(q.is_response(r))
        if resolver_v6_addresses:
            nameserver_ip = random.choice(resolver_v6_addresses)
            q = dns.message.make_query("example.com.", dns.rdatatype.A)
            r = dns.query.https(
                q, nameserver_ip, session=self.session, post=False, timeout=4
            )
            self.assertTrue(q.is_response(r))

    # This test is temporarily disabled as there's an expired certificate issue on one
    # of the servers, so it fails on the part that is supposed to succeed (2023-07-15).

    # def test_bootstrap_address_fails(self):
    #     # We test this to see if v4 is available
    #     if resolver_v4_addresses:
    #         ip = "185.228.168.168"
    #         invalid_tls_url = "https://{}/doh/family-filter/".format(ip)
    #         valid_tls_url = "https://doh.cleanbrowsing.org/doh/family-filter/"
    #         q = dns.message.make_query("example.com.", dns.rdatatype.A)
    #         # make sure CleanBrowsing's IP address will fail TLS certificate
    #         # check.
    #         with self.assertRaises(httpx2.ConnectError):
    #             dns.query.https(q, invalid_tls_url, session=self.session, timeout=4)
    #         # And if we don't mangle the URL, it should work.
    #         r = dns.query.https(
    #             q,
    #             valid_tls_url,
    #             session=self.session,
    #             bootstrap_address=ip,
    #             timeout=4,
    #         )
    #         self.assertTrue(q.is_response(r))

    @tests.util.retry_on_timeout
    def test_new_session(self):
        nameserver_url = random.choice(KNOWN_ANYCAST_DOH_RESOLVER_URLS)
        q = dns.message.make_query("example.com.", dns.rdatatype.A)
        r = dns.query.https(q, nameserver_url, timeout=4)
        self.assertTrue(q.is_response(r))

    @tests.util.retry_on_timeout
    def test_resolver(self):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = ["https://dns.google/dns-query"]
        answer = res.resolve("dns.google", "A")
        seen = set([rdata.address for rdata in answer])
        self.assertTrue("8.8.8.8" in seen)
        self.assertTrue("8.8.4.4" in seen)

    @tests.util.retry_on_timeout
    def test_padded_get(self):
        nameserver_url = random.choice(KNOWN_PAD_AWARE_DOH_RESOLVER_URLS)
        q = dns.message.make_query("example.com.", dns.rdatatype.A, use_edns=0, pad=128)
        r = dns.query.https(
            q, nameserver_url, session=self.session, post=False, timeout=4
        )
        self.assertTrue(q.is_response(r))
        # the response should have a padding option
        self.assertIsNotNone(r.opt)
        has_pad = False
        for o in r.opt[0].options:
            if o.otype == dns.edns.OptionType.PADDING:
                has_pad = True
        self.assertTrue(has_pad)


class DoHURLValidationTestCase(unittest.TestCase):
    """Non-HTTPS DoH URLs must be rejected, not sent in plaintext.

    These tests use a mock transport and need no Internet access.
    """

    bad_urls = [
        "http://127.0.0.1:8053/dns-query",
        "ftp://127.0.0.1:8053/dns-query",
        "127.0.0.1:8053/dns-query",
        "https:///dns-query",
    ]

    def setUp(self):
        self.seen = []

        def handler(request):
            self.seen.append(str(request.url))
            q = dns.message.from_wire(request.content)
            r = dns.message.make_response(q)
            return httpx2.Response(
                200,
                content=r.to_wire(),
                headers={"content-type": "application/dns-message"},
            )

        self.handler = handler

    def make_query(self):
        return dns.message.make_query("example.com.", dns.rdatatype.A)

    @unittest.skipUnless(dns.query._have_httpx2, "httpx2 not available")
    def test_query_https_rejects_non_https(self):
        for url in self.bad_urls:
            with self.subTest(url=url):
                client = httpx2.Client(transport=httpx2.MockTransport(self.handler))
                try:
                    with self.assertRaises(ValueError):
                        dns.query.https(self.make_query(), url, session=client)
                finally:
                    client.close()
        self.assertEqual(self.seen, [])

    @unittest.skipUnless(dns.query._have_httpx2, "httpx2 not available")
    def test_query_https_accepts_https(self):
        for url in [
            "https://127.0.0.1:8053/dns-query",
            "HTTPS://127.0.0.1:8053/dns-query",
            "127.0.0.1",
        ]:
            with self.subTest(url=url):
                client = httpx2.Client(transport=httpx2.MockTransport(self.handler))
                try:
                    q = self.make_query()
                    r = dns.query.https(q, url, session=client)
                    self.assertTrue(q.is_response(r))
                finally:
                    client.close()
        self.assertTrue(all(u.startswith("https://") for u in self.seen))

    @unittest.skipUnless(dns.query._have_httpx2, "httpx2 not available")
    def test_asyncquery_https_rejects_non_https(self):
        async def run():
            for url in self.bad_urls:
                client = httpx2.AsyncClient(
                    transport=httpx2.MockTransport(self.handler)
                )
                try:
                    with self.assertRaises(ValueError):
                        await dns.asyncquery.https(
                            self.make_query(), url, client=client
                        )
                finally:
                    await client.aclose()
            client = httpx2.AsyncClient(transport=httpx2.MockTransport(self.handler))
            try:
                q = self.make_query()
                r = await dns.asyncquery.https(
                    q, "https://127.0.0.1:8053/dns-query", client=client
                )
                self.assertTrue(q.is_response(r))
            finally:
                await client.aclose()

        asyncio.run(run())
        self.assertEqual(self.seen, ["https://127.0.0.1:8053/dns-query"])

    def test_doh_nameserver_rejects_non_https(self):
        for url in self.bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    dns.nameserver.DoHNameserver(url)
        ns = dns.nameserver.DoHNameserver("HTTPS://127.0.0.1:8053/dns-query")
        self.assertEqual(ns.url, "HTTPS://127.0.0.1:8053/dns-query")

    def test_resolver_rejects_non_https(self):
        resolver = dns.resolver.Resolver(configure=False)
        with self.assertRaises(ValueError):
            resolver.nameservers = ["http://127.0.0.1:8053/dns-query"]


@unittest.skipUnless(
    dns.quic.have_quic and tests.util.is_internet_reachable() and _have_ssl,
    "Aioquic cannot be imported; no DNS over HTTP3 (DOH3)",
)
class DNSOverHTTP3TestCase(unittest.TestCase):
    @tests.util.retry_on_timeout
    def testDoH3GetRequest(self):
        nameserver_url = random.choice(KNOWN_ANYCAST_DOH3_RESOLVER_URLS)
        q = dns.message.make_query("dns.google.", dns.rdatatype.A)
        r = dns.query.https(
            q,
            nameserver_url,
            post=False,
            timeout=4,
            family=family,
            http_version=dns.query.HTTPVersion.H3,
        )
        self.assertTrue(q.is_response(r))

    @tests.util.retry_on_timeout
    def testDoH3PostRequest(self):
        nameserver_url = random.choice(KNOWN_ANYCAST_DOH3_RESOLVER_URLS)
        q = dns.message.make_query("dns.google.", dns.rdatatype.A)
        r = dns.query.https(
            q,
            nameserver_url,
            post=True,
            timeout=4,
            family=family,
            http_version=dns.query.HTTPVersion.H3,
        )
        self.assertTrue(q.is_response(r))

    @tests.util.retry_on_timeout
    def test_build_url_from_ip(self):
        self.assertTrue(resolver_v4_addresses or resolver_v6_addresses)
        if resolver_v4_addresses:
            nameserver_ip = random.choice(resolver_v4_addresses)
            q = dns.message.make_query("example.com.", dns.rdatatype.A)
            # For some reason Google's DNS over HTTPS fails when you POST to
            # https://8.8.8.8/dns-query
            # So we're just going to do GET requests here
            r = dns.query.https(
                q,
                nameserver_ip,
                post=False,
                timeout=4,
                http_version=dns.query.HTTPVersion.H3,
            )
            self.assertTrue(q.is_response(r))
        if resolver_v6_addresses:
            nameserver_ip = random.choice(resolver_v6_addresses)
            q = dns.message.make_query("example.com.", dns.rdatatype.A)
            r = dns.query.https(
                q,
                nameserver_ip,
                post=False,
                timeout=4,
                http_version=dns.query.HTTPVersion.H3,
            )
            self.assertTrue(q.is_response(r))


if __name__ == "__main__":
    unittest.main()
