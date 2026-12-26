# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2003-2017 Nominum, Inc.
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
import ctypes
import pathlib
import selectors
import socket
import sys
import time
import unittest
from io import StringIO
from unittest.mock import patch

import pytest

import dns.asyncbackend
import dns.asyncresolver
import dns.e164
import dns.inet
import dns.message
import dns.name
import dns.nameserver
import dns.quic
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.reversename
import dns.rrset
import dns.tsig
import dns.tsigkeyring
import dns.win32util
import tests.util

# Some tests use a "nano nameserver" for testing.  It requires trio
# and threading, so try to import it and if it doesn't work, skip
# those tests.
try:
    from .nanonameserver import Server

    _nanonameserver_available = True
except ImportError:
    _nanonameserver_available = False

    class Server(object):
        pass


# Look for systemd-resolved, as it does dangling CNAME responses incorrectly.
#
# Currently we simply check if the nameserver is 127.0.0.53.
_systemd_resolved_present = False
try:
    _resolver = dns.resolver.Resolver()
    if _resolver.nameservers == ["127.0.0.53"]:
        _systemd_resolved_present = True
except Exception:
    pass

# Docker too!  It not only has problems with dangling CNAME, but also says NXDOMAIN when
# it should say no error no data.
_is_docker = tests.util.is_docker()


resolv_conf_options1 = """
nameserver 10.0.0.1
nameserver 10.0.0.2
search search1 search2
options rotate timeout:1 edns0 ndots:2
"""

bad_timeout_1 = """
nameserver 10.0.0.1
nameserver 10.0.0.2
options rotate timeout
"""

bad_timeout_2 = """
nameserver 10.0.0.1
nameserver 10.0.0.2
options rotate timeout:bogus
"""

bad_ndots_1 = """
nameserver 10.0.0.1
nameserver 10.0.0.2
options rotate ndots
"""

bad_ndots_2 = """
nameserver 10.0.0.1
nameserver 10.0.0.2
options rotate ndots:bogus
"""

no_nameservers = """
options rotate
"""

unknown_and_bad_directives = """
nameserver 10.0.0.1
foo bar
bad
"""

unknown_option = """
nameserver 10.0.0.1
option foobar
"""

message_text = """id 1234
opcode QUERY
rcode NOERROR
flags QR AA RD
;QUESTION
example. IN A
;ANSWER
example. 1 IN A 10.0.0.1
;AUTHORITY
;ADDITIONAL
"""

message_text_mx = """id 1234
opcode QUERY
rcode NOERROR
flags QR AA RD
;QUESTION
example. IN MX
;ANSWER
example. 1 IN A 10.0.0.1
;AUTHORITY
;ADDITIONAL
"""

dangling_cname_0_message_text = """id 10000
opcode QUERY
rcode NOERROR
flags QR AA RD RA
;QUESTION
91.11.17.172.in-addr.arpa.none. IN PTR
;ANSWER
;AUTHORITY
;ADDITIONAL
"""

dangling_cname_1_message_text = """id 10001
opcode QUERY
rcode NOERROR
flags QR AA RD RA
;QUESTION
91.11.17.172.in-addr.arpa. IN PTR
;ANSWER
11.17.172.in-addr.arpa. 86400 IN DNAME 11.8-22.17.172.in-addr.arpa.
91.11.17.172.in-addr.arpa. 86400 IN CNAME 91.11.8-22.17.172.in-addr.arpa.
;AUTHORITY
;ADDITIONAL
"""

dangling_cname_2_message_text = """id 10002
opcode QUERY
rcode NOERROR
flags QR AA RD RA
;QUESTION
91.11.17.172.in-addr.arpa.example. IN PTR
;ANSWER
91.11.17.172.in-addr.arpa.example. 86400 IN CNAME 91.11.17.172.in-addr.arpa.base.
91.11.17.172.in-addr.arpa.base. 86400 IN CNAME 91.11.17.172.clients.example.
91.11.17.172.clients.example. 86400 IN CNAME 91-11-17-172.dynamic.example.
;AUTHORITY
;ADDITIONAL
"""


class FakeAnswer(object):
    def __init__(self, expiration):
        self.expiration = expiration


class FakeTime:
    # Mock the clock!
    def __init__(self, now=None, want_fake=True):
        if now is None:
            now = time.time()
        self.now = now
        self.saved_time = time.time
        self.want_fake = want_fake

    def __enter__(self):
        if self.want_fake:
            time.time = self.time
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if self.want_fake:
            time.time = self.saved_time
        return False

    def time(self):
        if self.want_fake:
            return self.now
        else:
            return time.time()

    def sleep(self, offset):
        if self.want_fake:
            self.now += offset
        else:
            time.sleep(offset)


class BaseResolverTests(unittest.TestCase):
    def testRead(self):
        r = dns.resolver.Resolver(configure=False)
        with open(tests.util.here("resolv.conf")) as f:
            r.read_resolv_conf(f)
        self.assertEqual(r.nameservers, ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(r.domain, dns.name.from_text("foo"))

    def testReadPath(self):
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(pathlib.Path(tests.util.here("resolv.conf")))
        self.assertEqual(r.nameservers, ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(r.domain, dns.name.from_text("foo"))
        with self.assertRaises(dns.resolver.NoResolverConfiguration):
            r.read_resolv_conf(pathlib.Path(tests.util.here("nonexistent.conf")))

    def testReadOptions(self):
        f = StringIO(resolv_conf_options1)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        self.assertEqual(r.nameservers, ["10.0.0.1", "10.0.0.2"])
        self.assertTrue(r.rotate)
        self.assertEqual(r.timeout, 1)
        self.assertEqual(r.ndots, 2)
        self.assertEqual(r.edns, 0)
        self.assertEqual(r.payload, dns.message.DEFAULT_EDNS_PAYLOAD)

    def testReadOptionsBadTimeouts(self):
        f = StringIO(bad_timeout_1)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        # timeout should still be default
        self.assertEqual(r.timeout, 2.0)
        f = StringIO(bad_timeout_2)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        # timeout should still be default
        self.assertEqual(r.timeout, 2.0)

    def testReadOptionsBadNdots(self):
        f = StringIO(bad_ndots_1)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        # ndots should still be default
        self.assertEqual(r.ndots, None)
        f = StringIO(bad_ndots_2)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        # ndots should still be default
        self.assertEqual(r.ndots, None)

    def testReadNoNameservers(self):
        f = StringIO(no_nameservers)
        r = dns.resolver.Resolver(configure=False)
        with self.assertRaises(dns.resolver.NoResolverConfiguration):
            r.read_resolv_conf(f)

    def testReadUnknownDirective(self):
        # The real test here is ignoring the unknown directive and the bad
        # directive.
        f = StringIO(unknown_and_bad_directives)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        self.assertEqual(r.nameservers, ["10.0.0.1"])

    def testReadUnknownOption(self):
        # The real test here is ignoring the unknown option
        f = StringIO(unknown_option)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        self.assertEqual(r.nameservers, ["10.0.0.1"])

    def testCacheExpiration(self):
        with FakeTime() as fake_time:
            message = dns.message.from_text(message_text)
            name = dns.name.from_text("example.")
            answer = dns.resolver.Answer(
                name, dns.rdatatype.A, dns.rdataclass.IN, message
            )
            cache = dns.resolver.Cache()
            cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
            fake_time.sleep(2)
            self.assertTrue(
                cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
            )

    def testCacheNegativeWithoutSOA(self):
        # A negative answer with no SOA is cached for the default negative
        # TTL, not for the initial maximum TTL.
        with FakeTime() as fake_time:
            message = dns.message.from_text("""id 1
flags QR RA
rcode NXDOMAIN
;QUESTION
www.example. IN A
""")
            name = dns.name.from_text("www.example.")
            key = (name, dns.rdatatype.ANY, dns.rdataclass.IN)
            answer = dns.resolver.Answer(
                name, dns.rdatatype.ANY, dns.rdataclass.IN, message
            )
            self.assertEqual(answer.expiration, fake_time.time() + 300)
            cache = dns.resolver.Cache()
            cache.put(key, answer)
            self.assertIs(cache.get(key), answer)
            fake_time.sleep(301)
            self.assertIsNone(cache.get(key))

    def testCacheCleaning(self):
        with FakeTime() as fake_time:
            message = dns.message.from_text(message_text)
            name = dns.name.from_text("example.")
            answer = dns.resolver.Answer(
                name, dns.rdatatype.A, dns.rdataclass.IN, message
            )
            cache = dns.resolver.Cache(cleaning_interval=1.0)
            cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
            fake_time.sleep(2)
            cache._maybe_clean()
            self.assertTrue(
                cache.data.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
            )

    def testCacheNonCleaning(self):
        with FakeTime() as fake_time:
            message = dns.message.from_text(message_text)
            name = dns.name.from_text("example.")
            answer = dns.resolver.Answer(
                name, dns.rdatatype.A, dns.rdataclass.IN, message
            )
            # override TTL as we're testing non-cleaning
            answer.expiration = fake_time.time() + 100
            cache = dns.resolver.Cache(cleaning_interval=1.0)
            cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
            fake_time.sleep(1.1)
            self.assertEqual(
                cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)), answer
            )

    def testIndexErrorOnEmptyRRsetAccess(self):
        def bad():
            message = dns.message.from_text(message_text_mx)
            name = dns.name.from_text("example.")
            answer = dns.resolver.Answer(
                name, dns.rdatatype.MX, dns.rdataclass.IN, message
            )
            return answer[0]

        self.assertRaises(IndexError, bad)

    def testIndexErrorOnEmptyRRsetDelete(self):
        def bad():
            message = dns.message.from_text(message_text_mx)
            name = dns.name.from_text("example.")
            answer = dns.resolver.Answer(
                name, dns.rdatatype.MX, dns.rdataclass.IN, message
            )
            del answer[0]

        self.assertRaises(IndexError, bad)

    def testRRsetDelete(self):
        message = dns.message.from_text(message_text)
        name = dns.name.from_text("example.")
        answer = dns.resolver.Answer(name, dns.rdatatype.A, dns.rdataclass.IN, message)
        del answer[0]
        self.assertEqual(len(answer), 0)

    def testAnswerNegativeIndex(self):
        query = dns.message.make_query("example.", "A")
        response = dns.message.make_response(query)
        rrset = dns.rrset.from_text(
            "example.", 300, "IN", "A", "192.0.2.1", "192.0.2.2"
        )
        response.answer.append(rrset)
        response = dns.message.from_wire(response.to_wire(want_shuffle=False))
        answer = dns.resolver.Answer(
            query.question[0].name, dns.rdatatype.A, dns.rdataclass.IN, response
        )
        self.assertEqual(answer[-1].address, "192.0.2.2")
        self.assertEqual(answer[-2].address, "192.0.2.1")
        for i in (-3, 2):
            with self.subTest(index=i):
                with self.assertRaises(IndexError):
                    answer[i]
        del answer[-1]
        self.assertEqual([rd.address for rd in answer], ["192.0.2.1"])

    def testAnswerSlices(self):
        for index in (
            slice(-2, None),
            slice(None, -1),
            slice(None, None, -1),
            slice(None, None, -2),
        ):
            with self.subTest(index=index):
                query = dns.message.make_query("example.", "A")
                response = dns.message.make_response(query)
                response.answer.append(
                    dns.rrset.from_text(
                        "example.",
                        300,
                        "IN",
                        "A",
                        "192.0.2.1",
                        "192.0.2.2",
                        "192.0.2.3",
                    )
                )
                response = dns.message.from_wire(response.to_wire(want_shuffle=False))
                answer = dns.resolver.Answer(
                    query.question[0].name, dns.rdatatype.A, dns.rdataclass.IN, response
                )
                items = list(answer)
                self.assertEqual(response.answer[0][index], items[index])
                self.assertEqual(answer[index], items[index])
                del items[index]
                del answer[index]
                self.assertEqual(list(answer), items)

    def testLRUReplace(self):
        cache = dns.resolver.LRUCache(4)
        for i in range(0, 5):
            name = dns.name.from_text("example%d." % i)
            answer = FakeAnswer(time.time() + 1)
            cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
        for i in range(0, 5):
            name = dns.name.from_text("example%d." % i)
            if i == 0:
                self.assertTrue(
                    cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
                )
            else:
                self.assertTrue(
                    not cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
                )

    def testLRUDoesLRU(self):
        cache = dns.resolver.LRUCache(4)
        for i in range(0, 4):
            name = dns.name.from_text("example%d." % i)
            answer = FakeAnswer(time.time() + 1)
            cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
        name = dns.name.from_text("example0.")
        cache.get((name, dns.rdatatype.A, dns.rdataclass.IN))
        # The LRU is now example1.
        name = dns.name.from_text("example4.")
        answer = FakeAnswer(time.time() + 1)
        cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
        for i in range(0, 5):
            name = dns.name.from_text("example%d." % i)
            if i == 1:
                self.assertTrue(
                    cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
                )
            else:
                self.assertTrue(
                    not cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
                )

    def testLRUExpiration(self):
        with FakeTime() as fake_time:
            cache = dns.resolver.LRUCache(4)
            for i in range(0, 4):
                name = dns.name.from_text("example%d." % i)
                answer = FakeAnswer(time.time() + 1)
                cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
            fake_time.sleep(2)
            for i in range(0, 4):
                name = dns.name.from_text("example%d." % i)
                self.assertTrue(
                    cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
                )

    def test_cache_flush(self):
        name1 = dns.name.from_text("name1")
        name2 = dns.name.from_text("name2")
        name3 = dns.name.from_text("name3")
        basic_cache = dns.resolver.Cache()
        lru_cache = dns.resolver.LRUCache(100)
        for cache in [basic_cache, lru_cache]:
            answer1 = FakeAnswer(time.time() + 10)
            answer2 = FakeAnswer(time.time() + 10)
            cache.put((name1, dns.rdatatype.A, dns.rdataclass.IN), answer1)
            cache.put((name2, dns.rdatatype.A, dns.rdataclass.IN), answer2)
            canswer = cache.get((name1, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is answer1)
            canswer = cache.get((name2, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is answer2)
            # explicit flush of nonexistent key, just to exercise the branch
            cache.flush((name3, dns.rdatatype.A, dns.rdataclass.IN))
            canswer = cache.get((name1, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is answer1)
            canswer = cache.get((name2, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is answer2)
            # explicit flush
            cache.flush((name1, dns.rdatatype.A, dns.rdataclass.IN))
            canswer = cache.get((name1, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is None)
            canswer = cache.get((name2, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is answer2)
            # flush all
            cache.flush()
            canswer = cache.get((name1, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is None)
            canswer = cache.get((name2, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is None)

    def test_LRUCache_set_max_size(self):
        cache = dns.resolver.LRUCache(4)
        self.assertEqual(cache.max_size, 4)
        cache.set_max_size(0)
        self.assertEqual(cache.max_size, 1)

    def test_LRUCache_overwrite(self):
        def on_lru_list(cache, key, value):
            cnode = cache.sentinel.next
            while cnode != cache.sentinel:
                if cnode.key == key and cnode.value is value:
                    return True
                cnode = cnode.next
            return False

        cache = dns.resolver.LRUCache(4)
        answer1 = FakeAnswer(time.time() + 10)
        answer2 = FakeAnswer(time.time() + 10)
        key = (dns.name.from_text("key."), dns.rdatatype.A, dns.rdataclass.IN)
        cache.put(key, answer1)
        canswer = cache.get(key)
        self.assertTrue(canswer is answer1)
        self.assertTrue(on_lru_list(cache, key, answer1))
        cache.put(key, answer2)
        canswer = cache.get(key)
        self.assertTrue(canswer is answer2)
        self.assertFalse(on_lru_list(cache, key, answer1))
        self.assertTrue(on_lru_list(cache, key, answer2))

    def test_cache_stats(self):
        caches = [dns.resolver.Cache(), dns.resolver.LRUCache(4)]
        key1 = (dns.name.from_text("key1."), dns.rdatatype.A, dns.rdataclass.IN)
        key2 = (dns.name.from_text("key2."), dns.rdatatype.A, dns.rdataclass.IN)
        for cache in caches:
            answer1 = FakeAnswer(time.time() + 10)
            answer2 = FakeAnswer(10)  # expired!
            a = cache.get(key1)
            self.assertIsNone(a)
            self.assertEqual(cache.hits(), 0)
            self.assertEqual(cache.misses(), 1)
            if isinstance(cache, dns.resolver.LRUCache):
                self.assertEqual(cache.get_hits_for_key(key1), 0)
            cache.put(key1, answer1)
            a = cache.get(key1)
            self.assertIs(a, answer1)
            self.assertEqual(cache.hits(), 1)
            self.assertEqual(cache.misses(), 1)
            if isinstance(cache, dns.resolver.LRUCache):
                self.assertEqual(cache.get_hits_for_key(key1), 1)
            cache.put(key2, answer2)
            a = cache.get(key2)
            self.assertIsNone(a)
            self.assertEqual(cache.hits(), 1)
            self.assertEqual(cache.misses(), 2)
            if isinstance(cache, dns.resolver.LRUCache):
                self.assertEqual(cache.get_hits_for_key(key2), 0)
            stats = cache.get_statistics_snapshot()
            self.assertEqual(stats.hits, 1)
            self.assertEqual(stats.misses, 2)
            cache.reset_statistics()
            stats = cache.get_statistics_snapshot()
            self.assertEqual(stats.hits, 0)
            self.assertEqual(stats.misses, 0)

    def testEmptyAnswerSection(self):
        # TODO: dangling_cname_0_message_text was the only sample message
        #       with an empty answer section. Other than that it doesn't
        #       apply.
        message = dns.message.from_text(dangling_cname_0_message_text)
        name = dns.name.from_text("example.")
        answer = dns.resolver.Answer(name, dns.rdatatype.A, dns.rdataclass.IN, message)

        def test_python_internal_truth(answer):
            if answer:
                return True
            else:
                return False

        self.assertFalse(test_python_internal_truth(answer))
        for a in answer:
            pass

    def testSearchListsRelative(self):
        res = dns.resolver.Resolver(configure=False)
        res.domain = dns.name.from_text("example")
        res.search = [dns.name.from_text(x) for x in ["dnspython.org", "dnspython.net"]]
        qname = dns.name.from_text("www", None)
        qnames = res._get_qnames_to_try(qname, True)
        self.assertEqual(
            qnames,
            [
                dns.name.from_text(x)
                for x in ["www.dnspython.org", "www.dnspython.net", "www."]
            ],
        )
        qnames = res._get_qnames_to_try(qname, False)
        self.assertEqual(qnames, [dns.name.from_text("www.")])
        qnames = res._get_qnames_to_try(qname, None)
        self.assertEqual(qnames, [dns.name.from_text("www.")])
        #
        # Now change search default on resolver to True
        #
        res.use_search_by_default = True
        qnames = res._get_qnames_to_try(qname, None)
        self.assertEqual(
            qnames,
            [
                dns.name.from_text(x)
                for x in ["www.dnspython.org", "www.dnspython.net", "www."]
            ],
        )
        #
        # Now test ndots
        #
        qname = dns.name.from_text("a.b", None)
        res.ndots = 1
        qnames = res._get_qnames_to_try(qname, True)
        self.assertEqual(
            qnames,
            [
                dns.name.from_text(x)
                for x in ["a.b", "a.b.dnspython.org", "a.b.dnspython.net"]
            ],
        )
        res.ndots = 2
        qnames = res._get_qnames_to_try(qname, True)
        self.assertEqual(
            qnames,
            [
                dns.name.from_text(x)
                for x in ["a.b.dnspython.org", "a.b.dnspython.net", "a.b"]
            ],
        )
        qname = dns.name.from_text("a.b.c", None)
        qnames = res._get_qnames_to_try(qname, True)
        self.assertEqual(
            qnames,
            [
                dns.name.from_text(x)
                for x in ["a.b.c", "a.b.c.dnspython.org", "a.b.c.dnspython.net"]
            ],
        )

    def testSearchListsNoDuplicates(self):
        def names(*texts):
            return [dns.name.from_text(x) for x in texts]

        www = dns.name.from_text("www", None)
        ab = dns.name.from_text("a.b", None)
        res = dns.resolver.Resolver(configure=False)
        # systemd-resolved writes "search ." if there are no search domains.
        res.read_resolv_conf(StringIO("nameserver 127.0.0.53\nsearch .\n"))
        self.assertEqual(res._get_qnames_to_try(www, True), names("www"))
        self.assertEqual(res._get_qnames_to_try(ab, True), names("a.b"))
        # The root keeps its place in the search list.
        res.search = names(".", "example")
        self.assertEqual(res._get_qnames_to_try(www, True), names("www", "www.example"))
        self.assertEqual(res._get_qnames_to_try(ab, True), names("a.b", "a.b.example"))
        # A repeated search domain is only tried once.
        res.search = names("example", "Example")
        self.assertEqual(res._get_qnames_to_try(www, True), names("www.example", "www"))

    def testSearchListsAbsolute(self):
        res = dns.resolver.Resolver(configure=False)
        qname = dns.name.from_text("absolute")
        qnames = res._get_qnames_to_try(qname, True)
        self.assertEqual(qnames, [qname])
        qnames = res._get_qnames_to_try(qname, False)
        self.assertEqual(qnames, [qname])
        qnames = res._get_qnames_to_try(qname, None)
        self.assertEqual(qnames, [qname])

    def testUseEDNS(self):
        r = dns.resolver.Resolver(configure=False)
        r.use_edns(None)
        self.assertEqual(r.edns, -1)
        r.use_edns(False)
        self.assertEqual(r.edns, -1)
        r.use_edns(True)
        self.assertEqual(r.edns, 0)

    def testSetFlags(self):
        flags = dns.flags.CD | dns.flags.RD
        r = dns.resolver.Resolver(configure=False)
        r.set_flags(flags)
        self.assertEqual(r.flags, flags)

    def testUseTSIG(self):
        keyring = dns.tsigkeyring.from_text({"keyname.": "NjHwPsMKjdN++dOfE5iAiQ=="})
        r = dns.resolver.Resolver(configure=False)
        r.use_tsig(keyring)
        self.assertEqual(r.keyring, keyring)
        self.assertEqual(r.keyname, None)
        self.assertEqual(r.keyalgorithm, dns.tsig.default_algorithm)


keyname = dns.name.from_text("keyname")


@unittest.skipIf(not tests.util.is_internet_reachable(), "Internet not reachable")
class LiveResolverTests(unittest.TestCase):
    @tests.util.retry_on_timeout
    def testZoneForName1(self):
        name = dns.name.from_text("www.dnspython.org.")
        ezname = dns.name.from_text("dnspython.org.")
        zname = dns.resolver.zone_for_name(name)
        self.assertEqual(zname, ezname)

    @tests.util.retry_on_timeout
    def testZoneForName2(self):
        name = dns.name.from_text("a.b.www.dnspython.org.")
        ezname = dns.name.from_text("dnspython.org.")
        zname = dns.resolver.zone_for_name(name)
        self.assertEqual(zname, ezname)

    @tests.util.retry_on_timeout
    def testZoneForName3(self):
        ezname = dns.name.from_text("dnspython.org.")
        zname = dns.resolver.zone_for_name("dnspython.org.")
        self.assertEqual(zname, ezname)

    def testZoneForName4(self):
        def bad():
            name = dns.name.from_text("dnspython.org", None)
            dns.resolver.zone_for_name(name)

        self.assertRaises(dns.resolver.NotAbsolute, bad)

    @tests.util.retry_on_timeout
    def testResolve(self):
        answer = dns.resolver.resolve("dns.google.", "A")
        seen = set([rdata.address for rdata in answer])
        self.assertTrue("8.8.8.8" in seen)
        self.assertTrue("8.8.4.4" in seen)

    @tests.util.retry_on_timeout
    def testResolveTCP(self):
        answer = dns.resolver.resolve("dns.google.", "A", tcp=True)
        seen = set([rdata.address for rdata in answer])
        self.assertTrue("8.8.8.8" in seen)
        self.assertTrue("8.8.4.4" in seen)

    @tests.util.retry_on_timeout
    def testResolveAddress(self):
        answer = dns.resolver.resolve_address("8.8.8.8")
        dnsgoogle = dns.name.from_text("dns.google.")
        self.assertEqual(answer[0].target, dnsgoogle)

    @tests.util.retry_on_timeout
    def testResolveName(self):
        answers = dns.resolver.resolve_name("dns.google.")
        seen = set(answers.addresses())
        self.assertEqual(len(seen), 4)
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)
        self.assertIn("2001:4860:4860::8844", seen)
        self.assertIn("2001:4860:4860::8888", seen)

        answers = dns.resolver.resolve_name("dns.google.", socket.AF_INET)
        seen = set(answers.addresses())
        self.assertEqual(len(seen), 2)
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)

        answers = dns.resolver.resolve_name("dns.google.", socket.AF_INET6)
        seen = set(answers.addresses())
        self.assertEqual(len(seen), 2)
        self.assertIn("2001:4860:4860::8844", seen)
        self.assertIn("2001:4860:4860::8888", seen)

        with self.assertRaises(dns.resolver.NXDOMAIN):
            dns.resolver.resolve_name("nxdomain.dnspython.org")

        if not _is_docker:
            # We skip docker as it says NXDOMAIN!
            with self.assertRaises(dns.resolver.NoAnswer):
                dns.resolver.resolve_name(dns.reversename.from_address("8.8.8.8"))

    @tests.util.retry_on_timeout
    @patch.object(dns.message.Message, "use_edns")
    def testResolveEdnsOptions(self, message_use_edns_mock):
        resolver = dns.resolver.Resolver()
        options = [dns.edns.ECSOption("1.1.1.1")]
        resolver.use_edns(True, options=options)
        resolver.resolve("dns.google.", "A")
        assert {"options": options} in message_use_edns_mock.call_args

    @tests.util.retry_on_timeout
    def testResolveNodataException(self):
        def bad():
            dns.resolver.resolve("dnspython.org.", "SRV")

        self.assertRaises(dns.resolver.NoAnswer, bad)

    @tests.util.retry_on_timeout
    def testResolveNodataAnswer(self):
        qname = dns.name.from_text("dnspython.org")
        qclass = dns.rdataclass.from_text("IN")
        qtype = dns.rdatatype.from_text("SRV")
        answer = dns.resolver.resolve(qname, qtype, raise_on_no_answer=False)
        self.assertRaises(
            KeyError,
            lambda: answer.response.find_rrset(
                answer.response.answer, qname, qclass, qtype
            ),
        )

    @tests.util.retry_on_timeout
    def testResolveNXDOMAIN(self):
        qname = dns.name.from_text("nxdomain.dnspython.org")
        qclass = dns.rdataclass.from_text("IN")
        qtype = dns.rdatatype.from_text("A")

        def bad():
            answer = dns.resolver.resolve(qname, qtype)

        try:
            dns.resolver.resolve(qname, qtype)
            self.assertTrue(False)  # should not happen!
        except dns.resolver.NXDOMAIN as nx:
            self.assertIn(qname, nx.qnames())
            self.assertGreaterEqual(len(nx.responses()), 1)

    @unittest.skipIf(not tests.util.have_ipv4(), "IPv4 not reachable")
    @tests.util.retry_on_timeout
    def testResolveCacheHit(self):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = ["8.8.8.8"]
        res.cache = dns.resolver.Cache()
        answer1 = res.resolve("dns.google.", "A")
        seen = set([rdata.address for rdata in answer1])
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)
        answer2 = res.resolve("dns.google.", "A")
        self.assertIs(answer2, answer1)

    @unittest.skipIf(not tests.util.have_ipv4(), "IPv4 not reachable")
    @tests.util.retry_on_timeout
    def testTLSNameserver(self):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [dns.nameserver.DoTNameserver("8.8.8.8", 853)]
        answer = res.resolve("dns.google.", "A")
        seen = set([rdata.address for rdata in answer])
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)

    @unittest.skipIf(
        not (tests.util.have_ipv4() and dns.quic.have_quic),
        "IPv4 not reachable or QUIC not available",
    )
    @tests.util.retry_on_timeout
    def testQuicNameserver(self):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [dns.nameserver.DoQNameserver("94.140.14.14", 784)]
        answer = res.resolve("dns.adguard.com.", "A")
        seen = set([rdata.address for rdata in answer])
        self.assertIn("94.140.14.14", seen)
        self.assertIn("94.140.15.15", seen)

    @unittest.skipIf(not tests.util.have_ipv4(), "IPv4 not reachable")
    @tests.util.retry_on_timeout
    def testResolveAtAddress(self):
        answer = dns.resolver.resolve_at("8.8.8.8", "dns.google.", "A")
        seen = set([rdata.address for rdata in answer])
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)

    @unittest.skipIf(not tests.util.have_ipv4(), "IPv4 not reachable")
    @tests.util.retry_on_timeout
    def testResolveAtName(self):
        answer = dns.resolver.resolve_at(
            "dns.google", "dns.google.", "A", family=socket.AF_INET
        )
        seen = set([rdata.address for rdata in answer])
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)

    @tests.util.retry_on_timeout
    def testCanonicalNameNoCNAME(self):
        cname = dns.name.from_text("www.google.com")
        self.assertEqual(dns.resolver.canonical_name("www.google.com"), cname)

    @tests.util.retry_on_timeout
    def testCanonicalNameCNAME(self):
        name = dns.name.from_text("www.dnspython.org")
        cname = dns.name.from_text("dmfrjf4ips8xa.cloudfront.net")
        self.assertEqual(dns.resolver.canonical_name(name), cname)

    @unittest.skipIf(
        _systemd_resolved_present or _is_docker, "systemd-resolved or docker in use"
    )
    @tests.util.retry_on_timeout
    def testCanonicalNameDangling(self):
        name = dns.name.from_text("dangling-cname.dnspython.org")
        cname = dns.name.from_text("dangling-target.dnspython.org")
        self.assertEqual(dns.resolver.canonical_name(name), cname)

    def testNameserverSetting(self):
        res = dns.resolver.Resolver(configure=False)
        ns = ["1.2.3.4", "::1", "https://ns.example"]
        res.nameservers = ns[:]
        self.assertEqual(res.nameservers, ns)
        for ns in ["999.999.999.999", "ns.example.", "bogus://ns.example"]:
            with self.assertRaises(ValueError):
                res.nameservers = [ns]


class NXDOMAINExceptionTestCase(unittest.TestCase):
    # pylint: disable=broad-except

    def test_nxdomain_compatible(self):
        n1 = dns.name.Name(("a", "b", ""))
        n2 = dns.name.Name(("a", "b", "s", ""))

        try:
            raise dns.resolver.NXDOMAIN
        except dns.exception.DNSException as e:
            self.assertEqual(e.args, (e.__doc__,))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), e.__doc__, str(e))
            self.assertTrue(("qnames" not in e.kwargs))
            self.assertTrue(("responses" not in e.kwargs))

        try:
            raise dns.resolver.NXDOMAIN("errmsg")
        except dns.exception.DNSException as e:
            self.assertEqual(e.args, ("errmsg",))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), "errmsg", str(e))
            self.assertTrue(("qnames" not in e.kwargs))
            self.assertTrue(("responses" not in e.kwargs))

        try:
            raise dns.resolver.NXDOMAIN("errmsg", -1)
        except dns.exception.DNSException as e:
            self.assertEqual(e.args, ("errmsg", -1))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), "('errmsg', -1)", str(e))
            self.assertTrue(("qnames" not in e.kwargs))
            self.assertTrue(("responses" not in e.kwargs))

        try:
            raise dns.resolver.NXDOMAIN(qnames=None)
        except Exception as e:
            self.assertTrue((isinstance(e, AttributeError)))

        try:
            raise dns.resolver.NXDOMAIN(qnames=n1)
        except Exception as e:
            self.assertTrue((isinstance(e, AttributeError)))

        try:
            raise dns.resolver.NXDOMAIN(qnames=[])
        except Exception as e:
            self.assertTrue((isinstance(e, AttributeError)))

        try:
            raise dns.resolver.NXDOMAIN(qnames=[n1])
        except dns.exception.DNSException as e:
            MSG = "The DNS query name does not exist: a.b."
            self.assertEqual(e.args, (MSG,), repr(e.args))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), MSG, str(e))
            self.assertTrue(("qnames" in e.kwargs))
            self.assertEqual(e.kwargs["qnames"], [n1])
            self.assertTrue(("responses" in e.kwargs))
            self.assertEqual(e.kwargs["responses"], {})

        try:
            raise dns.resolver.NXDOMAIN(qnames=[n2, n1])
        except dns.resolver.NXDOMAIN as e:
            e0 = dns.resolver.NXDOMAIN("errmsg")
            e = e0 + e
            MSG = "None of DNS query names exist: a.b.s., a.b."
            self.assertEqual(e.args, (MSG,), repr(e.args))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), MSG, str(e))
            self.assertTrue(("qnames" in e.kwargs))
            self.assertEqual(e.kwargs["qnames"], [n2, n1])
            self.assertTrue(("responses" in e.kwargs))
            self.assertEqual(e.kwargs["responses"], {})

        try:
            raise dns.resolver.NXDOMAIN(qnames=[n1], responses=["r1.1"])
        except Exception as e:
            self.assertTrue((isinstance(e, AttributeError)))

        try:
            raise dns.resolver.NXDOMAIN(qnames=[n1], responses={n1: "r1.1"})
        except dns.resolver.NXDOMAIN as e:
            MSG = "The DNS query name does not exist: a.b."
            self.assertEqual(e.args, (MSG,), repr(e.args))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), MSG, str(e))
            self.assertTrue(("qnames" in e.kwargs))
            self.assertEqual(e.kwargs["qnames"], [n1])
            self.assertTrue(("responses" in e.kwargs))
            self.assertEqual(e.kwargs["responses"], {n1: "r1.1"})

    def test_nxdomain_merge(self):
        n1 = dns.name.Name(("a", "b", ""))
        n2 = dns.name.Name(("a", "b", ""))
        n3 = dns.name.Name(("a", "b", "c", ""))
        n4 = dns.name.Name(("a", "b", "d", ""))
        responses1 = {n1: "r1.1", n2: "r1.2", n4: "r1.4"}
        qnames1 = [n1, n4]  # n2 == n1
        responses2 = {n2: "r2.2", n3: "r2.3"}
        qnames2 = [n2, n3]
        e0 = dns.resolver.NXDOMAIN()
        e1 = dns.resolver.NXDOMAIN(qnames=qnames1, responses=responses1)
        e2 = dns.resolver.NXDOMAIN(qnames=qnames2, responses=responses2)
        e = e1 + e0 + e2
        self.assertRaises(AttributeError, lambda: e0 + e0)
        self.assertEqual(e.kwargs["qnames"], [n1, n4, n3], repr(e.kwargs["qnames"]))
        self.assertTrue(e.kwargs["responses"][n1].startswith("r2."))
        self.assertTrue(e.kwargs["responses"][n2].startswith("r2."))
        self.assertTrue(e.kwargs["responses"][n3].startswith("r2."))
        self.assertTrue(e.kwargs["responses"][n4].startswith("r1."))

    def test_nxdomain_canonical_name(self):
        cname1 = "91.11.8-22.17.172.in-addr.arpa."
        cname2 = "91-11-17-172.dynamic.example."
        message0 = dns.message.from_text(dangling_cname_0_message_text)
        message1 = dns.message.from_text(dangling_cname_1_message_text)
        message2 = dns.message.from_text(dangling_cname_2_message_text)
        qname0 = message0.question[0].name
        qname1 = message1.question[0].name
        qname2 = message2.question[0].name
        responses = {qname0: message0, qname1: message1, qname2: message2}
        eX = dns.resolver.NXDOMAIN()
        e0 = dns.resolver.NXDOMAIN(qnames=[qname0], responses=responses)
        e1 = dns.resolver.NXDOMAIN(qnames=[qname0, qname1, qname2], responses=responses)
        e2 = dns.resolver.NXDOMAIN(qnames=[qname0, qname2, qname1], responses=responses)
        self.assertRaises(TypeError, lambda: eX.canonical_name)
        self.assertEqual(e0.canonical_name, qname0)
        self.assertEqual(e1.canonical_name, dns.name.from_text(cname1))
        self.assertEqual(e2.canonical_name, dns.name.from_text(cname2))


class ResolverMiscTestCase(unittest.TestCase):
    if sys.platform != "win32":

        def test_read_nonexistent_config(self):
            res = dns.resolver.Resolver(configure=False)
            pathname = "/etc/nonexistent-resolv.conf"
            self.assertRaises(
                dns.resolver.NoResolverConfiguration,
                lambda: res.read_resolv_conf(pathname),
            )

    def test_compute_timeout(self):
        res = dns.resolver.Resolver(configure=False)
        now = time.time()
        self.assertRaises(
            dns.resolver.Timeout, lambda: res._compute_timeout(now + 10000)
        )
        self.assertRaises(dns.resolver.Timeout, lambda: res._compute_timeout(0))
        # not raising is the test
        res._compute_timeout(now + 0.5)

    if sys.platform == "win32":

        def test_configure_win32_domain(self):
            n = dns.name.from_text("home.")
            self.assertEqual(n, dns.win32util._config_domain("home"))
            self.assertEqual(n, dns.win32util._config_domain(".home"))

        def test_set_config_method(self):
            from dns.win32util import ConfigMethod, set_config_method

            self.assertNotEqual(
                dns.win32util._config_method, dns.win32util.ConfigMethod.Win32
            )
            dns.win32util.set_config_method(dns.win32util.ConfigMethod.Win32)
            self.assertEqual(
                dns.win32util._config_method, dns.win32util.ConfigMethod.Win32
            )

        def test_win32_getter(self):
            # A fake GetAdaptersAddresses(), with the fields win32util reads.
            class SockAddr(ctypes.Structure):
                _fields_ = [
                    ("family", ctypes.c_ushort),
                    ("data", ctypes.c_ubyte * 26),
                ]

            class Server(ctypes.Structure):
                _fields_ = [
                    ("Length", ctypes.c_uint32),
                    ("Reserved", ctypes.c_uint32),
                    ("Next", ctypes.c_void_p),
                    ("lpSockaddr", ctypes.c_void_p),
                    ("iSockaddrLength", ctypes.c_int),
                ]

            class Adapter(ctypes.Structure):
                _fields_ = [
                    ("Length", ctypes.c_uint32),
                    ("IfIndex", ctypes.c_uint32),
                    ("Next", ctypes.c_void_p),
                    ("AdapterName", ctypes.c_void_p),
                    ("FirstUnicastAddress", ctypes.c_void_p),
                    ("FirstAnycastAddress", ctypes.c_void_p),
                    ("FirstMulticastAddress", ctypes.c_void_p),
                    ("FirstDnsServerAddress", ctypes.c_void_p),
                    ("DnsSuffix", ctypes.c_wchar_p),
                    ("Description", ctypes.c_wchar_p),
                    ("FriendlyName", ctypes.c_wchar_p),
                    ("PhysicalAddress", ctypes.c_ubyte * 8),
                    ("PhysicalAddressLength", ctypes.c_uint32),
                    ("Flags", ctypes.c_uint32),
                    ("Mtu", ctypes.c_uint32),
                    ("IfType", ctypes.c_uint32),
                    ("OperStatus", ctypes.c_uint),
                ]

            addresses = [
                "fec0:0:0:ffff::1",
                "fec0:0:0:ffff::2",
                "fec0:0:0:ffff::3",
                "2001:db8::53",
                "192.0.2.53",
            ]
            keep = []
            next_server = None
            for address in reversed(addresses):
                af = dns.inet.af_for_address(address)
                packed = dns.inet.inet_pton(af, address)
                sockaddr = SockAddr(af)
                offset = 6 if af == socket.AF_INET6 else 2
                sockaddr.data[offset : offset + len(packed)] = packed
                server = Server(Next=next_server, lpSockaddr=ctypes.addressof(sockaddr))
                next_server = ctypes.addressof(server)
                keep.extend([sockaddr, server])
            adapter = Adapter(
                FirstDnsServerAddress=next_server,
                DnsSuffix=".example",
                IfType=6,  # Ethernet
                OperStatus=1,  # up
            )

            def get_adapters_addresses(family, flags, reserved, buffer, size):
                ctypes.memmove(buffer, ctypes.byref(adapter), ctypes.sizeof(adapter))
                return 0

            saved = dns.win32util._config_method
            dns.win32util.set_config_method(dns.win32util.ConfigMethod.Win32)
            try:
                with patch.object(ctypes, "WinDLL") as windll:
                    windll.return_value.GetAdaptersAddresses = get_adapters_addresses
                    info = dns.win32util.get_dns_info()
            finally:
                dns.win32util.set_config_method(saved)
            self.assertEqual(
                info.nameservers,
                ["2001:0db8:0000:0000:0000:0000:0000:0053", "192.0.2.53"],
            )
            self.assertEqual(info.domain, dns.name.from_text("example"))


class ResolverNameserverValidTypeTestCase(unittest.TestCase):
    def test_set_nameservers_to_list(self):
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["1.2.3.4"]
        self.assertEqual(resolver.nameservers, ["1.2.3.4"])

    def test_set_namservers_to_empty_list(self):
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = []
        self.assertEqual(resolver.nameservers, [])

    def test_set_nameservers_invalid_type(self):
        resolver = dns.resolver.Resolver(configure=False)
        invalid_nameservers = [
            None,
            "1.2.3.4",
            1234,
            (1, 2, 3, 4),
            {"invalid": "nameserver"},
        ]
        for invalid_nameserver in invalid_nameservers:
            with self.assertRaises(ValueError):
                resolver.nameservers = invalid_nameserver


class NaptrNanoNameserver(Server):
    def handle(self, request):
        response = dns.message.make_response(request.message)
        response.set_rcode(dns.rcode.REFUSED)
        response.flags |= dns.flags.RA
        try:
            zero_subdomain = dns.e164.from_e164("0")
            if request.qname.is_subdomain(zero_subdomain):
                response.set_rcode(dns.rcode.NXDOMAIN)
                response.flags |= dns.flags.AA
            elif (
                request.qtype == dns.rdatatype.NAPTR
                and request.qclass == dns.rdataclass.IN
            ):
                rrs = dns.rrset.from_text(
                    request.qname, 300, "IN", "NAPTR", '0 0 "" "" "" .'
                )
                response.answer.append(rrs)
                response.set_rcode(dns.rcode.NOERROR)
                response.flags |= dns.flags.AA
        except Exception:
            pass
        return response


@unittest.skipIf(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    "Internet and NanoAuth required",
)
class NanoTests(unittest.TestCase):
    def testE164Query(self):
        with NaptrNanoNameserver() as na:
            res = dns.resolver.Resolver(configure=False)
            res.port = na.udp_address[1]
            res.nameservers = [na.udp_address[0]]
            answer = dns.e164.query("1650551212", ["e164.arpa"], res)
            self.assertEqual(answer[0].order, 0)
            self.assertEqual(answer[0].preference, 0)
            self.assertEqual(answer[0].flags, b"")
            self.assertEqual(answer[0].service, b"")
            self.assertEqual(answer[0].regexp, b"")
            self.assertEqual(answer[0].replacement, dns.name.root)
            with self.assertRaises(dns.resolver.NXDOMAIN):
                dns.e164.query("0123456789", ["e164.arpa"], res)

    def testNXDOMAINWithoutSOACachedBriefly(self):
        with AlwaysType3NXDOMAINNanoNameserver() as na:
            res = dns.resolver.Resolver(configure=False)
            res.port = na.udp_address[1]
            res.nameservers = [na.udp_address[0]]
            res.cache = dns.resolver.Cache()
            qname = dns.name.from_text("www.example.")
            with self.assertRaises(dns.resolver.NXDOMAIN):
                res.resolve(qname, "A")
            answer = res.cache.get((qname, dns.rdatatype.ANY, dns.rdataclass.IN))
            self.assertIsNotNone(answer)
            self.assertLessEqual(answer.expiration, time.time() + 300)


class AlwaysType3NXDOMAINNanoNameserver(Server):
    def handle(self, request):
        response = dns.message.make_response(request.message)
        response.set_rcode(dns.rcode.NXDOMAIN)
        response.flags |= dns.flags.RA
        return response


class AlwaysNXDOMAINNanoNameserver(Server):
    def handle(self, request):
        response = dns.message.make_response(request.message)
        response.set_rcode(dns.rcode.NXDOMAIN)
        response.flags |= dns.flags.RA
        origin = dns.name.from_text("example.")
        soa_rrset = response.find_rrset(
            response.authority,
            origin,
            dns.rdataclass.IN,
            dns.rdatatype.SOA,
            create=True,
        )
        rdata = dns.rdata.from_text("IN", "SOA", "ns.example. root.example. 1 2 3 4 5")
        soa_rrset.add(rdata)
        soa_rrset.update_ttl(300)
        return response


class AlwaysNoErrorNoDataNanoNameserver(Server):
    def handle(self, request):
        response = dns.message.make_response(request.message)
        response.set_rcode(dns.rcode.NOERROR)
        response.flags |= dns.flags.RA
        origin = dns.name.from_text("example.")
        soa_rrset = response.find_rrset(
            response.authority,
            origin,
            dns.rdataclass.IN,
            dns.rdatatype.SOA,
            create=True,
        )
        rdata = dns.rdata.from_text("IN", "SOA", "ns.example. root.example. 1 2 3 4 5")
        soa_rrset.add(rdata)
        soa_rrset.update_ttl(300)
        return response


@unittest.skipIf(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    "Internet and NanoAuth required",
)
class ZoneForNameTests(unittest.TestCase):
    def testNoRootSOA(self):
        with AlwaysType3NXDOMAINNanoNameserver() as na:
            res = dns.resolver.Resolver(configure=False)
            res.port = na.udp_address[1]
            res.nameservers = [na.udp_address[0]]
            with self.assertRaises(dns.resolver.NoRootSOA):
                dns.resolver.zone_for_name("www.foo.bar.", resolver=res)

    def testHelpfulNXDOMAIN(self):
        with AlwaysNXDOMAINNanoNameserver() as na:
            res = dns.resolver.Resolver(configure=False)
            res.port = na.udp_address[1]
            res.nameservers = [na.udp_address[0]]
            expected = dns.name.from_text("example.")
            name = dns.resolver.zone_for_name(
                "1.2.3.4.5.6.7.8.9.10.example.", resolver=res
            )
            self.assertEqual(name, expected)

    def testHelpfulNoErrorNoData(self):
        with AlwaysNoErrorNoDataNanoNameserver() as na:
            res = dns.resolver.Resolver(configure=False)
            res.port = na.udp_address[1]
            res.nameservers = [na.udp_address[0]]
            expected = dns.name.from_text("example.")
            name = dns.resolver.zone_for_name(
                "1.2.3.4.5.6.7.8.9.10.example.", resolver=res
            )
            self.assertEqual(name, expected)


class DroppingNanoNameserver(Server):
    def handle(self, request):
        return None


class FormErrNanoNameserver(Server):
    def handle(self, request):
        r = dns.message.make_response(request.message)
        r.set_rcode(dns.rcode.FORMERR)
        return r


# we use pytest for these so we can have a "slow" mark later if we want to
# (right now it's still fast enough we don't really need it)


@pytest.mark.skipif(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    reason="Internet and NanoAuth required",
)
def testResolverTimeout():
    with DroppingNanoNameserver() as na:
        res = dns.resolver.Resolver(configure=False)
        res.port = na.udp_address[1]
        res.nameservers = [na.udp_address[0]]
        res.timeout = 0.2
        try:
            lifetime = 1.0
            a = res.resolve("www.dnspython.org", lifetime=lifetime)
            assert False  # should never happen
        except dns.resolver.LifetimeTimeout as e:
            assert e.kwargs["timeout"] >= lifetime
            # The length of errors can vary based on how slow things are,
            # but it ought to be > 1, so we assert that.
            errors = e.kwargs["errors"]
            assert len(errors) > 1
            for error in errors:
                assert str(error[0]) == f"Do53:{na.udp_address[0]}@{na.udp_address[1]}"
                assert not error[1]  # not TCP
                assert error[2] == na.udp_address[1]  # port
                assert isinstance(error[3], dns.exception.Timeout)  # exception


@pytest.mark.skipif(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    reason="Internet and NanoAuth required",
)
def testResolverNoNameservers():
    with FormErrNanoNameserver() as na:
        res = dns.resolver.Resolver(configure=False)
        res.port = na.udp_address[1]
        res.nameservers = [na.udp_address[0]]
        try:
            a = res.resolve("www.dnspython.org")
            assert False  # should never happen
        except dns.resolver.NoNameservers as e:
            errors = e.kwargs["errors"]
            assert len(errors) == 1
            for error in errors:
                assert error[0] == f"Do53:{na.udp_address[0]}@{na.udp_address[1]}"
                assert not error[1]  # not TCP
                assert error[2] == na.udp_address[1]  # port
                assert error[3] == "FORMERR"


class SlowAlwaysType3NXDOMAINNanoNameserver(Server):
    def handle(self, request):
        response = dns.message.make_response(request.message)
        response.set_rcode(dns.rcode.NXDOMAIN)
        response.flags |= dns.flags.RA
        time.sleep(0.2)
        return response


@pytest.mark.skipif(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    reason="Internet and NanoAuth required",
)
def testZoneForNameLifetimeTimeout():
    with SlowAlwaysType3NXDOMAINNanoNameserver() as na:
        res = dns.resolver.Resolver(configure=False)
        res.port = na.udp_address[1]
        res.nameservers = [na.udp_address[0]]
        with pytest.raises(dns.resolver.LifetimeTimeout):
            dns.resolver.zone_for_name(
                "1.2.3.4.5.6.7.8.9.10.example.", resolver=res, lifetime=1.0
            )


@pytest.mark.skipif(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    reason="Internet and NanoAuth required",
)
def testAsyncZoneForNameLifetimeTimeout():
    with SlowAlwaysType3NXDOMAINNanoNameserver() as na:
        res = dns.asyncresolver.Resolver(configure=False)
        res.port = na.udp_address[1]
        res.nameservers = [na.udp_address[0]]

        async def run():
            return await dns.asyncresolver.zone_for_name(
                "1.2.3.4.5.6.7.8.9.10.example.", resolver=res, lifetime=1.0
            )

        with pytest.raises(dns.resolver.LifetimeTimeout):
            dns.asyncbackend.set_default_backend("asyncio")
            asyncio.run(run())


@pytest.mark.skipif(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    reason="Internet and NanoAuth required",
)
def testAsyncHelpfulNXDOMAIN():
    # the SOA in the authority section should short-circuit the walk up the tree
    with AlwaysNXDOMAINNanoNameserver() as na:
        res = dns.asyncresolver.Resolver(configure=False)
        res.port = na.udp_address[1]
        res.nameservers = [na.udp_address[0]]

        async def run():
            return await dns.asyncresolver.zone_for_name(
                "1.2.3.4.5.6.7.8.9.10.example.", resolver=res
            )

        dns.asyncbackend.set_default_backend("asyncio")
        assert asyncio.run(run()) == dns.name.from_text("example.")


class FastServfailNameserver(dns.nameserver.Nameserver):
    # Answers SERVFAIL after a 10ms round trip on a FakeTime clock.
    def __init__(self, clock):
        super().__init__()
        self.clock = clock

    def __str__(self):
        return "FastServfail"

    def kind(self):
        return "FastServfail"

    def is_always_max_size(self):
        return False

    def answer_nameserver(self):
        return "192.0.2.1"

    def answer_port(self):
        return 53

    def _servfail(self, request):
        self.clock.sleep(0.01)
        response = dns.message.make_response(request)
        response.set_rcode(dns.rcode.SERVFAIL)
        return response

    def query(
        self,
        request,
        timeout,
        source,
        source_port,
        max_size,
        one_rr_per_rrset=False,
        ignore_trailing=False,
    ):
        return self._servfail(request)

    async def async_query(
        self,
        request,
        timeout,
        source,
        source_port,
        max_size,
        backend,
        one_rr_per_rrset=False,
        ignore_trailing=False,
    ):
        return self._servfail(request)


# With retry_servfail, the resolver backs off 0.1, 0.2, 0.4 and 0.8 seconds
# between rounds; a 0.8 second sleep started at 0.74 would end at 1.54,
# past a lifetime of 1 second.


def testResolverBackoffStaysWithinLifetime(monkeypatch):
    clock = FakeTime(now=0.0)
    wakeups = []

    def sleep(seconds):
        clock.sleep(seconds)
        wakeups.append(clock.now)

    monkeypatch.setattr(time, "sleep", sleep)
    with clock:
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [FastServfailNameserver(clock)]
        res.retry_servfail = True
        with pytest.raises(dns.resolver.LifetimeTimeout):
            res.resolve("www.dnspython.org.", lifetime=1.0)
    assert len(wakeups) >= 3
    assert max(wakeups) <= 1.0 + 1e-9


def testAsyncResolverBackoffStaysWithinLifetime(monkeypatch):
    clock = FakeTime(now=0.0)
    wakeups = []
    backend = dns.asyncbackend.get_backend("asyncio")

    async def sleep(seconds):
        clock.sleep(seconds)
        wakeups.append(clock.now)

    monkeypatch.setattr(backend, "sleep", sleep)
    res = dns.asyncresolver.Resolver(configure=False)
    res.nameservers = [FastServfailNameserver(clock)]
    res.retry_servfail = True

    async def run():
        return await res.resolve("www.dnspython.org.", lifetime=1.0, backend=backend)

    with clock:
        with pytest.raises(dns.resolver.LifetimeTimeout):
            asyncio.run(run())
    assert len(wakeups) >= 3
    assert max(wakeups) <= 1.0 + 1e-9


@pytest.mark.parametrize(
    "nameserver, function",
    [(dns.nameserver.DoTNameserver, "tls"), (dns.nameserver.DoQNameserver, "quic")],
)
def testEncryptedNameserverPassesSource(nameserver, function):
    request = dns.message.make_query("example.", "A")
    ns = nameserver("127.0.0.1")
    args = (request, 1.0, "127.0.0.2", 5353, True)
    with patch(f"dns.query.{function}") as query:
        ns.query(*args)
    with patch(f"dns.asyncquery.{function}") as async_query:
        backend = dns.asyncbackend.get_backend("asyncio")
        asyncio.run(ns.async_query(*args, backend))
    for mock in (query, async_query):
        assert mock.call_args.kwargs["source"] == "127.0.0.2"
        assert mock.call_args.kwargs["source_port"] == 5353

class UnresponsiveNameserver(FastServfailNameserver):
    # Uses up the whole timeout on a FakeTime clock.
    def query(self, request, timeout, *args, **kwargs):
        self.clock.sleep(timeout)
        raise dns.exception.Timeout(timeout=timeout)

    async def async_query(self, request, timeout, *args, **kwargs):
        return self.query(request, timeout)


class AddressNameserver(FastServfailNameserver):
    # Answers A and AAAA queries.
    def query(self, request, *args, **kwargs):
        question = request.question[0]
        address = {
            dns.rdatatype.A: "192.0.2.53",
            dns.rdatatype.AAAA: "2001:db8::53",
        }[question.rdtype]
        response = dns.message.make_response(request)
        rrset = response.find_rrset(
            response.answer,
            question.name,
            question.rdclass,
            question.rdtype,
            create=True,
        )
        rrset.add(dns.rdata.from_text(question.rdclass, question.rdtype, address), 300)
        return response

    async def async_query(self, request, *args, **kwargs):
        return self.query(request)


# With a timeout of 2 seconds and a lifetime of 5, each of the two lookups
# resolve_name() makes has time to give up on the first nameserver and ask the
# second one.


def testResolveNameTriesNextNameserver():
    clock = FakeTime(now=0.0)
    with clock:
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [UnresponsiveNameserver(clock), AddressNameserver(clock)]
        answers = res.resolve_name("www.dnspython.org.")
    assert list(answers.addresses()) == ["2001:db8::53", "192.0.2.53"]


def testAsyncResolveNameTriesNextNameserver():
    clock = FakeTime(now=0.0)
    res = dns.asyncresolver.Resolver(configure=False)
    res.nameservers = [UnresponsiveNameserver(clock), AddressNameserver(clock)]

    async def run():
        return await res.resolve_name("www.dnspython.org.")

    with clock:
        answers = asyncio.run(run())
    assert list(answers.addresses()) == ["2001:db8::53", "192.0.2.53"]


def testResolveNameStaysWithinLifetime(monkeypatch):
    clock = FakeTime(now=0.0)
    monkeypatch.setattr(time, "sleep", clock.sleep)
    with clock:
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [UnresponsiveNameserver(clock)]
        with pytest.raises(dns.resolver.LifetimeTimeout):
            res.resolve_name("www.dnspython.org.", lifetime=3.0)
    assert clock.now == pytest.approx(3.0)
