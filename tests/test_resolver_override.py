# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import socket
import sys
import unittest
from unittest.mock import patch

import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import tests.util


@unittest.skipIf(not tests.util.is_internet_reachable(), "Internet not reachable")
class OverrideSystemResolverTestCase(unittest.TestCase):
    def setUp(self):
        self.res = dns.resolver.Resolver(configure=False)
        self.res.nameservers = ["8.8.8.8"]
        self.res.cache = dns.resolver.LRUCache()
        dns.resolver.override_system_resolver(self.res)

    def tearDown(self):
        dns.resolver.restore_system_resolver()
        self.res = None

    def test_override(self):
        self.assertTrue(socket.getaddrinfo is dns.resolver._getaddrinfo)
        socket.gethostbyname("www.dnspython.org")
        answer = self.res.cache.get(
            (
                dns.name.from_text("www.dnspython.org."),
                dns.rdatatype.A,
                dns.rdataclass.IN,
            )
        )
        self.assertTrue(answer is not None)
        self.res.cache.flush()
        socket.gethostbyname_ex("www.dnspython.org")
        answer = self.res.cache.get(
            (
                dns.name.from_text("www.dnspython.org."),
                dns.rdatatype.A,
                dns.rdataclass.IN,
            )
        )
        self.assertTrue(answer is not None)
        self.res.cache.flush()
        socket.getfqdn("8.8.8.8")
        answer = self.res.cache.get(
            (
                dns.name.from_text("8.8.8.8.in-addr.arpa."),
                dns.rdatatype.PTR,
                dns.rdataclass.IN,
            )
        )
        self.assertTrue(answer is not None)
        self.res.cache.flush()
        socket.gethostbyaddr("8.8.8.8")
        answer = self.res.cache.get(
            (
                dns.name.from_text("8.8.8.8.in-addr.arpa."),
                dns.rdatatype.PTR,
                dns.rdataclass.IN,
            )
        )
        self.assertTrue(answer is not None)
        # restoring twice is harmless, so we restore now instead of
        # waiting for tearDown so we can assert that it worked
        dns.resolver.restore_system_resolver()
        self.assertTrue(socket.getaddrinfo is dns.resolver._original_getaddrinfo)

    def equivalent_info(self, a, b, q):
        if len(a) != len(b):
            return False
        for x in a:
            if x not in b:
                # Windows does not set the protocol to non-zero, so try
                # looking for a zero protocol.
                y = (x[0], x[1], 0, x[3], x[4])
                if y not in b:
                    # musl libc insists on always providing a canonical name, so
                    # accept that too.
                    y = (x[0], x[1], x[2], q, x[4])
                    if y not in b:
                        print("NOT EQUIVALENT")
                        print(a)
                        print(b)
                        return False
        return True

    def equivalent(self, *args, **kwargs):
        q = args[0]
        a = socket.getaddrinfo(*args, **kwargs)
        b = dns.resolver._original_getaddrinfo(*args, **kwargs)
        return self.equivalent_info(a, b, q)

    @unittest.skipIf(
        sys.platform == "win32", "avoid windows original getaddrinfo issues"
    )
    def test_basic_getaddrinfo(self):
        self.assertTrue(
            self.equivalent("dns.google", 53, socket.AF_INET, socket.SOCK_DGRAM)
        )
        self.assertTrue(
            self.equivalent("dns.google", 53, socket.AF_INET6, socket.SOCK_DGRAM)
        )
        self.assertTrue(
            self.equivalent("dns.google", None, socket.AF_UNSPEC, socket.SOCK_DGRAM)
        )
        self.assertTrue(
            self.equivalent("8.8.8.8", 53, socket.AF_INET, socket.SOCK_DGRAM)
        )
        self.assertTrue(
            self.equivalent(
                "2001:4860:4860::8888", 53, socket.AF_INET6, socket.SOCK_DGRAM
            )
        )
        self.assertTrue(
            self.equivalent(
                "8.8.8.8",
                53,
                socket.AF_INET,
                socket.SOCK_DGRAM,
                flags=socket.AI_NUMERICHOST,
            )
        )
        self.assertTrue(
            self.equivalent(
                "2001:4860:4860::8888",
                53,
                socket.AF_INET6,
                socket.SOCK_DGRAM,
                flags=socket.AI_NUMERICHOST,
            )
        )

    def test_getaddrinfo_nxdomain(self):
        try:
            socket.getaddrinfo("nxdomain.dnspython.org.", 53)
            self.assertTrue(False)  # should not happen!
        except socket.gaierror as e:
            self.assertEqual(e.errno, socket.EAI_NONAME)

    def test_getaddrinfo_service(self):
        a = socket.getaddrinfo("dns.google", "domain")
        b = socket.getaddrinfo("dns.google", 53)
        self.assertTrue(self.equivalent_info(a, b, "dns.google"))
        try:
            socket.getaddrinfo("dns.google", "domain", flags=socket.AI_NUMERICSERV)
            self.assertTrue(False)  # should not happen!
        except socket.gaierror as e:
            self.assertEqual(e.errno, socket.EAI_NONAME)

    def test_getaddrinfo_only_service(self):
        infos = socket.getaddrinfo(
            service=53,
            family=socket.AF_INET,
            type=socket.SOCK_DGRAM,
            proto=socket.IPPROTO_UDP,
        )
        self.assertEqual(len(infos), 1)
        info = infos[0]
        self.assertEqual(info[0], socket.AF_INET)
        self.assertEqual(info[1], socket.SOCK_DGRAM)
        self.assertEqual(info[2], socket.IPPROTO_UDP)
        self.assertEqual(info[4], ("127.0.0.1", 53))

    def test_unknown_service_fails(self):
        with self.assertRaises(socket.gaierror):
            socket.getaddrinfo("dns.google.", "bogus-service")

    def test_getnameinfo_tcp(self):
        info = socket.getnameinfo(("8.8.8.8", 53))
        self.assertEqual(info, ("dns.google", "domain"))

    def test_getnameinfo_udp(self):
        info = socket.getnameinfo(("8.8.8.8", 53), socket.NI_DGRAM)
        self.assertEqual(info, ("dns.google", "domain"))

    # Give up on testing this for now as all of the names I've considered
    # using for testing are part of CDNs and there is deep magic in
    # gethostbyaddr() that python's getfqdn() is using.  At any rate,
    # the problem is that dnspython just gives up whereas the native python
    # code is looking up www.dnspython.org, picking a CDN IPv4 address
    # (sometimes) and returning the reverse lookup of that address (i.e.
    # the domain name of the CDN server).  This isn't what I'd consider the
    # FQDN of www.dnspython.org to be!
    #
    #    def test_getfqdn(self):
    #        b = socket.getfqdn('www.dnspython.org')
    #        # we do this now because python's original getfqdn calls
    #        # gethostbyaddr() and we don't want it to call us!
    #        dns.resolver.restore_system_resolver()
    #        a = dns.resolver._original_getfqdn('www.dnspython.org')
    #        self.assertEqual(dns.name.from_text(a), dns.name.from_text(b))

    def test_gethostbyaddr(self):
        a = dns.resolver._original_gethostbyaddr("8.8.8.8")
        b = socket.gethostbyaddr("8.8.8.8")
        # We only test elements 0 and 2 as we don't set aliases currently!
        self.assertEqual(a[0], b[0])
        self.assertEqual(a[2], b[2])
        a = dns.resolver._original_gethostbyaddr("2001:4860:4860::8888")
        b = socket.gethostbyaddr("2001:4860:4860::8888")
        self.assertEqual(a[0], b[0])
        self.assertEqual(a[2], b[2])


class FakeResolver:
    def resolve(self, *args, **kwargs):
        raise dns.exception.Timeout


class FakeNXDOMAINResolver:
    def resolve(self, *args, **kwargs):
        raise dns.resolver.NXDOMAIN


class OverrideSystemResolverUsingFakeResolverTestCase(unittest.TestCase):
    def setUp(self):
        self.res = FakeResolver()
        dns.resolver.override_system_resolver(self.res)

    def tearDown(self):
        dns.resolver.restore_system_resolver()
        self.res = None

    def test_temporary_failure(self):
        with self.assertRaises(socket.gaierror):
            socket.getaddrinfo("dns.google")

    # We don't need the fake resolver for the following tests, but we
    # don't need the live network either, so we're testing here.

    def test_no_host_or_service_fails(self):
        with self.assertRaises(socket.gaierror):
            socket.getaddrinfo()

    def test_AI_ADDRCONFIG_fails(self):
        with self.assertRaises(socket.gaierror):
            socket.getaddrinfo("dns.google", flags=socket.AI_ADDRCONFIG)

    def test_gethostbyaddr_of_name_fails(self):
        with self.assertRaises(socket.gaierror):
            socket.gethostbyaddr("bogus")

    def test_getnameinfo_port_without_service_name(self):
        # A port with no service name is returned as a number, as the
        # system's getnameinfo() does.
        with patch("socket.getservbyport", side_effect=OSError("not found")):
            info = socket.getnameinfo(("192.0.2.1", 61000), socket.NI_NUMERICHOST)
            self.assertEqual(info, ("192.0.2.1", "61000"))
            info = socket.getnameinfo(
                ("192.0.2.1", 61000), socket.NI_NUMERICHOST | socket.NI_DGRAM
            )
            self.assertEqual(info, ("192.0.2.1", "61000"))

    def test_getnameinfo_scope_id(self):
        # A scope id of zero means the address has no scope.
        numeric = socket.NI_NUMERICHOST | socket.NI_NUMERICSERV
        info = socket.getnameinfo(("2001:db8::1", 53, 0, 0), numeric)
        self.assertEqual(info, ("2001:db8::1", "53"))
        info = socket.getnameinfo(("fe80::1", 53, 0, 7), numeric)
        self.assertEqual(info, ("fe80::1%7", "53"))

    def test_getnameinfo_scope_id_without_ptr(self):
        dns.resolver.override_system_resolver(FakeNXDOMAINResolver())
        info = socket.getnameinfo(("2001:db8::1", 53, 0, 0), socket.NI_NUMERICSERV)
        self.assertEqual(info, ("2001:db8::1", "53"))
        info = socket.getnameinfo(("fe80::1", 53, 0, 7), socket.NI_NUMERICSERV)
        self.assertEqual(info, ("fe80::1%7", "53"))


class OverrideSystemResolverUsingCachedAnswersTestCase(unittest.TestCase):
    def setUp(self):
        self.res = dns.resolver.Resolver(configure=False)
        self.res.cache = dns.resolver.Cache()
        qname = dns.name.from_text("www.example.")
        for rdtype, address in (("A", "192.0.2.1"), ("AAAA", "2001:db8::1")):
            response = dns.message.from_text(f"""id 1
opcode QUERY
rcode NOERROR
flags QR RD RA
;QUESTION
www.example. IN {rdtype}
;ANSWER
www.example. 300 IN {rdtype} {address}
""")
            answer = dns.resolver.Answer(
                qname, dns.rdatatype.from_text(rdtype), dns.rdataclass.IN, response
            )
            self.res.cache.put((qname, answer.rdtype, answer.rdclass), answer)
        dns.resolver.override_system_resolver(self.res)

    def tearDown(self):
        dns.resolver.restore_system_resolver()
        self.res = None

    def test_bytes_host(self):
        infos = socket.getaddrinfo(b"www.example", 443, type=socket.SOCK_STREAM)
        self.assertEqual({info[4][0] for info in infos}, {"192.0.2.1", "2001:db8::1"})
        self.assertEqual(
            infos, socket.getaddrinfo("www.example", 443, type=socket.SOCK_STREAM)
        )
        self.assertEqual(socket.gethostbyname(b"www.example"), "192.0.2.1")

    def test_bytes_service(self):
        infos = socket.getaddrinfo("www.example", b"http", type=socket.SOCK_STREAM)
        self.assertEqual(
            {info[4] for info in infos},
            {("192.0.2.1", 80), ("2001:db8::1", 80, 0, 0)},
        )
        self.assertEqual(
            infos, socket.getaddrinfo("www.example", "http", type=socket.SOCK_STREAM)
        )
        with self.assertRaises(socket.gaierror):
            socket.getaddrinfo("www.example", b"http", flags=socket.AI_NUMERICSERV)
        with self.assertRaises(socket.gaierror):
            socket.getaddrinfo("www.example", b"\xff")

    def test_proto(self):
        infos = socket.getaddrinfo("www.example", 53, proto=socket.IPPROTO_TCP)
        self.assertEqual({info[1] for info in infos}, {socket.SOCK_STREAM})
        self.assertEqual({info[2] for info in infos}, {socket.IPPROTO_TCP})
        infos = socket.getaddrinfo("www.example", 53, proto=socket.IPPROTO_UDP)
        self.assertEqual({info[1] for info in infos}, {socket.SOCK_DGRAM})
        self.assertEqual({info[2] for info in infos}, {socket.IPPROTO_UDP})
        # A socktype/protocol mismatch, an unsupported protocol, and an
        # unsupported socktype all raise gaierror, as the system's
        # getaddrinfo() does, rather than being ignored or raising KeyError.
        for kwargs in (
            {"type": socket.SOCK_STREAM, "proto": socket.IPPROTO_UDP},
            {"type": socket.SOCK_DGRAM, "proto": socket.IPPROTO_TCP},
            {"proto": socket.IPPROTO_ICMP},
            {"type": socket.SOCK_RAW},
        ):
            with self.assertRaises(socket.gaierror):
                socket.getaddrinfo("www.example", 53, **kwargs)

    def test_non_ascii_bytes_host(self):
        # The system's getaddrinfo() does not know such a name either.
        for host in (b"b\xc3\xbccher.example", b"www\xff.example"):
            with self.assertRaises(socket.gaierror) as cm:
                socket.getaddrinfo(host, 443)
            self.assertEqual(cm.exception.errno, socket.EAI_NONAME)


@unittest.skipIf(not tests.util.is_internet_reachable(), "Internet not reachable")
class OverrideSystemResolverUsingDefaultResolverTestCase(unittest.TestCase):
    def setUp(self):
        self.res = FakeResolver()
        dns.resolver.override_system_resolver()

    def tearDown(self):
        dns.resolver.restore_system_resolver()
        self.res = None

    def test_override(self):
        self.assertEqual(dns.resolver._resolver, dns.resolver.default_resolver)
