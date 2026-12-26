# -*- coding: utf-8
# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2006, 2007, 2009-2011 Nominum, Inc.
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

import copy
import io
import ipaddress
import operator
import pickle
import struct
import unittest

import dns.exception
import dns.message
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rdtypes.ANY.RRSIG
import dns.rdtypes.IN.A
import dns.rdtypes.IN.AAAA
import dns.rdtypes.IN.APL
import dns.rdtypes.util
import dns.tokenizer
import dns.ttl
import dns.wire
import dns.zone
import tests.md_module
import tests.stxt_module
import tests.ttxt_module
from dns.rdtypes.ANY.CAA import CAA
from dns.rdtypes.ANY.GPOS import GPOS
from dns.rdtypes.ANY.LOC import LOC
from dns.rdtypes.ANY.OPT import OPT
from dns.rdtypes.IN.WKS import WKS
from tests.util import here


class RdataTestCase(unittest.TestCase):
    def test_str(self):
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "1.2.3.4")
        self.assertEqual(rdata.address, "1.2.3.4")

    def test_unicode(self):
        rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "1.2.3.4")
        self.assertEqual(rdata.address, "1.2.3.4")

    def test_module_registration(self):
        TTXT = 64001
        dns.rdata.register_type(tests.ttxt_module, TTXT, "TTXT")
        rdata = dns.rdata.from_text(dns.rdataclass.IN, TTXT, "hello world")
        self.assertEqual(rdata.strings, (b"hello", b"world"))
        self.assertEqual(dns.rdatatype.to_text(TTXT), "TTXT")
        self.assertEqual(dns.rdatatype.from_text("TTXT"), TTXT)
        self.assertEqual(dns.rdatatype.RdataType.make("TTXT"), TTXT)
        self.assertEqual(dns.rdatatype.from_text("ttxt"), TTXT)
        self.assertEqual(dns.rdatatype.RdataType.make("ttxt"), TTXT)

    def test_class_registration(self):
        CTXT = 64003

        class CTXTImp(dns.rdtypes.txtbase.TXTBase):
            """Test TXT-like record"""

        dns.rdata.register_type(CTXTImp, CTXT, "CTXT")
        rdata = dns.rdata.from_text(dns.rdataclass.IN, CTXT, "hello world")
        self.assertEqual(rdata.strings, (b"hello", b"world"))
        self.assertEqual(dns.rdatatype.to_text(CTXT), "CTXT")
        self.assertEqual(dns.rdatatype.from_text("CTXT"), CTXT)
        self.assertEqual(dns.rdatatype.RdataType.make("CTXT"), CTXT)
        self.assertEqual(dns.rdatatype.from_text("ctxt"), CTXT)
        self.assertEqual(dns.rdatatype.RdataType.make("ctxt"), CTXT)

    def test_registered_types_are_not_purged(self):
        PTXT1 = 64004
        PTXT2 = 64005

        class PTXTImp(dns.rdtypes.txtbase.TXTBase):
            """Test TXT-like record"""

        # PTXT2 is already cached as an unknown type when it is registered.
        dns.rdata.get_rdata_class(dns.rdataclass.IN, PTXT2)
        dns.rdata.register_type(PTXTImp, PTXT1, "PTXT1")
        dns.rdata.register_type(PTXTImp, PTXT2, "PTXT2")
        # Fill the class cache with other unknown types.
        for rdtype in range(60000, 60000 + dns.rdata.MAX_CACHED_CLASSES):
            dns.rdata.get_rdata_class(dns.rdataclass.IN, rdtype)
        for rdtype in (PTXT1, PTXT2):
            with self.subTest(rdtype=rdtype):
                rdata = dns.rdata.from_text(dns.rdataclass.IN, rdtype, "hello world")
                self.assertEqual(rdata.strings, (b"hello", b"world"))

    def test_module_reregistration(self):
        def bad():
            TTXTTWO = dns.rdatatype.TXT
            dns.rdata.register_type(tests.ttxt_module, TTXTTWO, "TTXTTWO")

        self.assertRaises(dns.rdata.RdatatypeExists, bad)

    def test_module_registration_singleton(self):
        STXT = 64002
        dns.rdata.register_type(tests.stxt_module, STXT, "STXT", is_singleton=True)
        rdata1 = dns.rdata.from_text(dns.rdataclass.IN, STXT, "hello")
        rdata2 = dns.rdata.from_text(dns.rdataclass.IN, STXT, "world")
        rdataset = dns.rdataset.from_rdata(3600, rdata1, rdata2)
        self.assertEqual(len(rdataset), 1)
        self.assertEqual(rdataset[0].strings, (b"world",))

    def test_replace(self):
        a1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "1.2.3.4")
        a2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "2.3.4.5")
        self.assertEqual(a1.replace(address="2.3.4.5"), a2)

        mx = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.MX, "10 foo.example")
        name = dns.name.from_text("bar.example")
        self.assertEqual(mx.replace(preference=20).preference, 20)
        self.assertEqual(mx.replace(preference=20).exchange, mx.exchange)
        self.assertEqual(mx.replace(exchange=name).exchange, name)
        self.assertEqual(mx.replace(exchange=name).preference, mx.preference)

        for invalid_parameter in ("rdclass", "rdtype", "foo", "__class__"):
            with self.assertRaises(AttributeError):
                mx.replace(invalid_parameter=1)

    def test_invalid_replace(self):
        a1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "1.2.3.4")
        with self.assertRaises(dns.exception.SyntaxError):
            a1.replace(address="bogus")

    def test_replace_comment(self):
        a1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "1.2.3.4 ;foo")
        self.assertEqual(a1.rdcomment, "foo")
        a2 = a1.replace(rdcomment="bar")
        self.assertEqual(a1, a2)
        self.assertEqual(a1.rdcomment, "foo")
        self.assertEqual(a2.rdcomment, "bar")

    def test_no_replace_class_or_type(self):
        a1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "1.2.3.4")
        with self.assertRaises(AttributeError):
            a1.replace(rdclass=255)
        with self.assertRaises(AttributeError):
            a1.replace(rdtype=2)

    def test_to_generic(self):
        a = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "1.2.3.4")
        self.assertEqual(str(a.to_generic()), r"\# 4 01020304")

        mx = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.MX, "10 foo.")
        self.assertEqual(str(mx.to_generic()), r"\# 7 000a03666f6f00")

        origin = dns.name.from_text("example")
        ns = dns.rdata.from_text(
            dns.rdataclass.IN, dns.rdatatype.NS, "foo.example.", relativize_to=origin
        )
        self.assertEqual(
            str(ns.to_generic(origin=origin)), r"\# 13 03666f6f076578616d706c6500"
        )

        generic = dns.rdata.from_text("in", "type45678", "\\# 4 00010203")
        assert generic.to_generic() is generic

    def test_txt_unicode(self):
        # TXT records are not defined for Unicode, but if we get
        # Unicode we should convert it to UTF-8 to preserve meaning as
        # best we can.  Note that it when the TXT record is sent
        # to_text(), it does NOT convert embedded UTF-8 back to
        # Unicode; it's just treated as binary TXT data.  Probably
        # there should be a TXT-like record with an encoding field.
        rdata = dns.rdata.from_text(
            dns.rdataclass.IN, dns.rdatatype.TXT, '"foo\u200bbar"'
        )
        self.assertEqual(str(rdata), '"foo\\226\\128\\139bar"')
        # We used to encode UTF-8 in UTF-8 because we processed
        # escapes in quoted strings immediately.  This meant that the
        # \\226 below would be inserted as Unicode code point 226, and
        # then when we did to_text, we would UTF-8 encode that code
        # point, emitting \\195\\162 instead of \\226, and thus
        # from_text followed by to_text was not the equal to the
        # original input like it ought to be.
        rdata = dns.rdata.from_text(
            dns.rdataclass.IN, dns.rdatatype.TXT, '"foo\\226\\128\\139bar"'
        )
        self.assertEqual(str(rdata), '"foo\\226\\128\\139bar"')
        # Our fix for TXT-like records uses a new tokenizer method,
        # unescape_to_bytes(), which converts Unicode to UTF-8 only
        # once.
        rdata = dns.rdata.from_text(
            dns.rdataclass.IN, dns.rdatatype.TXT, '"foo\u200b\\123bar"'
        )
        self.assertEqual(str(rdata), '"foo\\226\\128\\139{bar"')

    def test_uri_to_text_escapes_target(self):
        # A URI target from the wire may contain arbitrary octets, so
        # to_text() must escape them rather than raise UnicodeDecodeError.
        wire = bytes.fromhex("000a000168747470ff")
        rdata = dns.rdata.from_wire("in", "uri", wire, 0, len(wire))
        self.assertEqual(rdata.target, b"http\xff")
        self.assertEqual(rdata.to_text(), '10 1 "http\\255"')

    def test_uri_escape_roundtrip(self):
        # from_text() unescapes the target, so to_text() must escape it,
        # or backslashes and quotes are corrupted on a round trip.
        text = '10 1 "http://example/a\\\\b\\"c\\255"'
        rdata = dns.rdata.from_text("in", "uri", text)
        self.assertEqual(rdata.target, b'http://example/a\\b"c\xff')
        self.assertEqual(rdata.to_text(), text)

    def test_uri_escape_not_double_encoded(self):
        # \255 is the single octet 0xff on the wire, not UTF-8 0xc3 0xbf.
        rdata = dns.rdata.from_text("in", "uri", '10 1 "http://x/\\255"')
        self.assertEqual(rdata.to_wire()[4:], b"http://x/\xff")

    def test_character_string_escape_roundtrip_all_octets(self):
        # For rdtypes with free-form string fields, \DDD parses to octet
        # DDD (RFC 1035 5.1) and from_text(to_text()) is the identity.
        cases = [
            ("uri", '10 1 "x{}"', lambda r: r.target),
            ("hinfo", '"x{}" "os"', lambda r: r.cpu),
            ("x25", '"x{}"', lambda r: r.address),
            ("isdn", '"x{}" "004"', lambda r: r.address),
            ("naptr", '10 10 "x{}" "s" "r" .', lambda r: r.flags),
            ("caa", '0 issue "x{}"', lambda r: r.value),
            ("txt", '"x{}"', lambda r: r.strings[0]),
        ]
        for value in range(256):
            expected = b"x" + bytes([value])
            for rdtype, template, field in cases:
                text = template.format(f"\\{value:03d}")
                rdata = dns.rdata.from_text("in", rdtype, text)
                self.assertEqual(field(rdata), expected)
                again = dns.rdata.from_text("in", rdtype, rdata.to_text())
                self.assertEqual(again, rdata)

    def test_isdn_subaddress_escape(self):
        rdata = dns.rdata.from_text("in", "isdn", '"150862028003217" "\\255"')
        self.assertEqual(rdata.subaddress, b"\xff")
        self.assertEqual(rdata, dns.rdata.from_text("in", "isdn", rdata.to_text()))

    def test_bad_HINFO_text(self):
        # string too long
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "hinfo", '"' + "a" * 256 + '" "os"')

    def test_unicode_idna2003_in_rdata(self):
        rdata = dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.NS,
            "Königsgäßchen",
            idna_codec=dns.name.IDNA_2003,
        )
        self.assertEqual(str(rdata.target), "xn--knigsgsschen-lcb0w")

    @unittest.skipUnless(
        dns.name.have_idna_2008, "Python idna cannot be imported; no IDNA2008"
    )
    def test_unicode_idna2008_in_rdata(self):
        rdata = dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.NS,
            "Königsgäßchen",
            idna_codec=dns.name.IDNA_2008,
        )
        self.assertEqual(str(rdata.target), "xn--knigsgchen-b4a3dun")

    def test_digestable_downcasing(self):
        # Make sure all the types listed in RFC 4034 section 6.2 are
        # downcased properly, except for:
        #
        #   types we don't implement:  MD, MF, MB, MG, MR, MINFO, SIG,
        #                              NXT, A6
        #
        #   types that don't have names: HINFO
        #
        #   NSEC3, whose downcasing was removed by RFC 6840 section 5.1
        #
        cases = [
            ("SOA", "NAME NAME 1 2 3 4 5"),
            ("AFSDB", "0 NAME"),
            ("CNAME", "NAME"),
            ("DNAME", "NAME"),
            ("KX", "10 NAME"),
            ("MX", "10 NAME"),
            ("NS", "NAME"),
            ("NAPTR", "0 0 a B c NAME"),
            ("PTR", "NAME"),
            ("PX", "65535 NAME NAME"),
            ("RP", "NAME NAME"),
            ("RT", "0 NAME"),
            ("SRV", "0 0 0 NAME"),
            ("RRSIG", "A 1 3 3600 20200701000000 20200601000000 1 NAME Ym9ndXM="),
        ]
        for rdtype, text in cases:
            upper_origin = dns.name.from_text("EXAMPLE")
            lower_origin = dns.name.from_text("example")
            canonical_text = text.replace("NAME", "name")
            rdata = dns.rdata.from_text(
                dns.rdataclass.IN, rdtype, text, origin=upper_origin, relativize=False
            )
            canonical_rdata = dns.rdata.from_text(
                dns.rdataclass.IN,
                rdtype,
                canonical_text,
                origin=lower_origin,
                relativize=False,
            )
            digestable_wire = rdata.to_digestable()
            f = io.BytesIO()
            canonical_rdata.to_wire(f)
            expected_wire = f.getvalue()
            self.assertEqual(digestable_wire, expected_wire)

    def test_digestable_no_downcasing(self):
        # Make sure that currently known types with domain names that
        # are NOT supposed to be downcased when canonicalized are
        # handled properly.
        #
        cases = [
            ("HIP", "2 200100107B1A74DF365639CC39F1D578 Ym9ndXM= NAME name"),
            ("IPSECKEY", "10 3 2 NAME Ym9ndXM="),
            ("NSEC", "NAME A"),
        ]
        for rdtype, text in cases:
            origin = dns.name.from_text("example")
            rdata = dns.rdata.from_text(
                dns.rdataclass.IN, rdtype, text, origin=origin, relativize=False
            )
            digestable_wire = rdata.to_digestable(origin)
            expected_wire = rdata.to_wire(origin=origin)
            self.assertEqual(digestable_wire, expected_wire)

    def test_basic_relations(self):
        r1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "10.0.0.1")
        r2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "10.0.0.2")
        self.assertTrue(r1 == r1)
        self.assertTrue(r1 != r2)
        self.assertTrue(r1 < r2)
        self.assertTrue(r1 <= r2)
        self.assertTrue(r2 > r1)
        self.assertTrue(r2 >= r1)

    def test_incompatible_relations(self):
        r1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "10.0.0.1")
        r2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.AAAA, "::1")
        for oper in [operator.lt, operator.le, operator.ge, operator.gt]:
            self.assertRaises(TypeError, lambda: oper(r1, r2))
        self.assertFalse(r1 == r2)
        self.assertTrue(r1 != r2)

    def test_immutability(self):
        def bad1():
            r = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "10.0.0.1")
            r.address = "10.0.0.2"

        self.assertRaises(TypeError, bad1)

        def bad2():
            r = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "10.0.0.1")
            del r.address

        self.assertRaises(TypeError, bad2)

    def test_pickle(self):
        r1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, "10.0.0.1")
        p = pickle.dumps(r1)
        r2 = pickle.loads(p)
        self.assertEqual(r1, r2)
        # Pickle something with a longer inheritance chain
        r3 = dns.rdata.from_text(
            dns.rdataclass.IN, dns.rdatatype.MX, "10 mail.example."
        )
        p = pickle.dumps(r3)
        r4 = pickle.loads(p)
        self.assertEqual(r3, r4)

    def test_pickle_and_copy_keep_fields(self):
        for rdtype, text in [
            ("OPENPGPKEY", "mQENBEteQDsB"),
            ("HHIT", "gwppM2Zm"),
            ("BRID", "owAAAYIE"),
        ]:
            r1 = dns.rdata.from_text("IN", rdtype, text)
            for r2 in (
                pickle.loads(pickle.dumps(r1)),
                copy.copy(r1),
                copy.deepcopy(r1),
            ):
                self.assertEqual(r1, r2)

    def test_pickle_and_copy_APL(self):
        r1 = dns.rdata.from_text(
            "IN", "APL", "1:192.168.32.0/21 !2:2001:db8::/32 3:0102/8"
        )
        for r2 in (
            pickle.loads(pickle.dumps(r1)),
            copy.copy(r1),
            copy.deepcopy(r1),
        ):
            self.assertEqual(r1, r2)
            with self.assertRaises(TypeError):
                r2.items[0].prefix = 8

    def test_AFSDB_properties(self):
        rd = dns.rdata.from_text(
            dns.rdataclass.IN, dns.rdatatype.AFSDB, "0 afsdb.example."
        )
        self.assertEqual(rd.preference, rd.subtype)
        self.assertEqual(rd.exchange, rd.hostname)

    def equal_loc(self, a, b):
        rda = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.LOC, a)
        rdb = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.LOC, b)
        self.assertEqual(rda, rdb)

    def test_misc_good_LOC_text(self):
        # test just degrees
        self.equal_loc(
            "60 N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "60 0 0 N 24 39 0.000 E 10.00m 20m 2000m 20m",
        )
        self.equal_loc(
            "60 0 0 N 24 E 10.00m 20m 2000m 20m",
            "60 0 0 N 24 0 0 E 10.00m 20m 2000m 20m",
        )
        # test variable length latitude
        self.equal_loc(
            "60 9 0.510 N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "60 9 0.51 N 24 39 0.000 E 10.00m 20m 2000m 20m",
        )
        self.equal_loc(
            "60 9 0.500 N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "60 9 0.5 N 24 39 0.000 E 10.00m 20m 2000m 20m",
        )
        self.equal_loc(
            "60 9 1.000 N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "60 9 1 N 24 39 0.000 E 10.00m 20m 2000m 20m",
        )
        # test variable length longtitude
        self.equal_loc(
            "60 9 0.000 N 24 39 0.510 E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.51 E 10.00m 20m 2000m 20m",
        )
        self.equal_loc(
            "60 9 0.000 N 24 39 0.500 E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.5 E 10.00m 20m 2000m 20m",
        )
        self.equal_loc(
            "60 9 0.000 N 24 39 1.000 E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 24 39 1 E 10.00m 20m 2000m 20m",
        )
        # test siz, hp, vp defaults
        self.equal_loc(
            "60 9 0.510 N 24 39 0.000 E 10.00m",
            "60 9 0.51 N 24 39 0.000 E 10.00m 1m 10000m 10m",
        )
        self.equal_loc(
            "60 9 0.510 N 24 39 0.000 E 10.00m 2m",
            "60 9 0.51 N 24 39 0.000 E 10.00m 2m 10000m 10m",
        )
        self.equal_loc(
            "60 9 0.510 N 24 39 0.000 E 10.00m 2m 2000m",
            "60 9 0.51 N 24 39 0.000 E 10.00m 2m 2000m 10m",
        )
        # test siz, hp, vp optional units
        self.equal_loc(
            "60 9 0.510 N 24 39 0.000 E 1m 20m 2000m 20m",
            "60 9 0.51 N 24 39 0.000 E 1 20 2000 20",
        )

    def test_LOC_to_text_SW_hemispheres(self):
        # As an extra, we test int->float conversion in the constructor
        loc = LOC(dns.rdataclass.IN, dns.rdatatype.LOC, -60, -24, 1)
        text = "60 0 0.000 S 24 0 0.000 W 0.01m"
        self.assertEqual(loc.to_text(), text)

    def test_zero_size(self):
        # This is to exercise the 0 path in _exponent_of.
        loc = dns.rdata.from_text("in", "loc", "60 S 24 W 1 0")
        self.assertEqual(loc.size, 0.0)

    def test_bad_LOC_text(self):
        bad_locs = [
            "60 9 a.000 N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "60 9 60.000 N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "60 9 0.00a N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "60 9 0.0001 N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "60 9 0.000 Z 24 39 0.000 E 10.00m 20m 2000m 20m",
            "91 9 0.000 N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "90 0 0.001 N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "90 1 S 24 39 0.000 E 10.00m 20m 2000m 20m",
            "60 60 0.000 N 24 39 0.000 E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 24 39 a.000 E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 24 39 60.000 E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.00a E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.0001 E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 Z 10.00m 20m 2000m 20m",
            "60 9 0.000 N 181 39 0.000 E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 180 0 0.001 E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 180 0 1 W 10.00m 20m 2000m 20m",
            "60 9 0.000 N 24 60 0.000 E 10.00m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E 10.00m 100000000m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E 10.00m 20m 100000000m 20m",
            "60 9 0.000 N 24 39 0.000 E 10.00m 20m 20m 100000000m",
            # altitude, size, and precisions are decimal meters with at most
            # two fractional digits (RFC 1876 section 3)
            "60 9 0.000 N 24 39 0.000 E nanm 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E infm 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E 1e3m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E 1_000m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E +10m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E 10.001m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E 42849672.96m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E -100000.01m 20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E 10.00m 2.001m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E 10.00m -20m 2000m 20m",
            "60 9 0.000 N 24 39 0.000 E 10.00m 20m 2e3m 20m",
            "60 9 0.000 N 24 39 0.000 E 10.00m 20m 2000m 2_0m",
        ]
        for loc in bad_locs:
            with self.assertRaises(dns.exception.SyntaxError):
                dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.LOC, loc)

    def test_LOC_coordinate_limits(self):
        # 90 degrees of latitude and 180 degrees of longitude are the limits,
        # which from_wire() enforces, so nothing beyond them may be created.
        loc = dns.rdata.from_text("in", "loc", "90 0 0.000 S 180 0 0.000 W 0m")
        wire = loc.to_wire()
        self.assertEqual(dns.rdata.from_wire("in", "loc", wire, 0, len(wire)), loc)
        for latitude, longitude in [(90.5, 0), (-90.5, 0), (0, 180.5), (0, -180.5)]:
            with self.assertRaises(ValueError):
                LOC(dns.rdataclass.IN, dns.rdatatype.LOC, latitude, longitude, 0)

    def test_LOC_text_meters_are_exact(self):
        # float("9.29") * 100 is 928.99..., which used to be truncated to 928
        # cm, so the text form and the wire form disagreed by a centimeter.
        for text, cm in [
            ("9.29m", 929),
            ("-655.31m", -65531),
            ("0.07", 7),
            ("5.m", 500),
            (".5m", 50),
            ("-100000.00m", -10000000),
            ("42849672.95m", 4284967295),
        ]:
            loc = dns.rdata.from_text("in", "loc", f"60 S 24 W {text}")
            wire = loc.to_wire()
            (altitude,) = struct.unpack("!I", wire[12:16])
            self.assertEqual(altitude - 10000000, cm)
            self.assertEqual(dns.rdata.from_wire("in", "loc", wire, 0, len(wire)), loc)
        # 0.29m is 29 cm, which the wire form can only carry as 20 cm.
        loc = dns.rdata.from_text("in", "loc", "60 S 24 W 1m 0.29m 20.m .2m")
        self.assertEqual(
            (loc.size, loc.horizontal_precision, loc.vertical_precision),
            (20.0, 2000.0, 20.0),
        )

    def test_LOC_size_and_precisions_are_representable(self):
        # The wire form of the size and precisions is a single digit times a
        # power of ten (RFC 1876 Section 2), so 123m, 456m, and 789m are sent
        # as 100m, 400m, and 700m.  The text form and the attributes must say
        # the same, or two equal rdatas would print differently.
        loc = dns.rdata.from_text("in", "loc", "60 S 24 W 1m 123m 456m 789m")
        self.assertEqual(
            loc.to_text(), "60 0 0.000 S 24 0 0.000 W 1.00m 100.00m 400.00m 700.00m"
        )
        self.assertEqual(
            (loc.size, loc.horizontal_precision, loc.vertical_precision),
            (10000.0, 40000.0, 70000.0),
        )
        wire = loc.to_wire()
        self.assertEqual(wire[1:4], b"\x14\x44\x74")
        from_wire = dns.rdata.from_wire("in", "loc", wire, 0, len(wire))
        self.assertEqual(from_wire.to_text(), loc.to_text())
        # 1.5m is sent as 1m, the default size, so it is not printed.
        loc = dns.rdata.from_text("in", "loc", "60 S 24 W 1m 1.5m")
        self.assertEqual(loc.to_text(), "60 0 0.000 S 24 0 0.000 W 1.00m")
        # The constructor rounds down in the same way, and rejects values
        # that cannot be sent at all.
        loc = LOC(dns.rdataclass.IN, dns.rdatatype.LOC, 60, 24, 0, 12345.0, 99.0, 0.5)
        self.assertEqual(
            (loc.size, loc.horizontal_precision, loc.vertical_precision),
            (10000.0, 90.0, 0.0),
        )
        for size in (-1.0, 1e10):
            with self.assertRaises(ValueError):
                LOC(dns.rdataclass.IN, dns.rdatatype.LOC, 60, 24, 0, size)

    def test_bad_LOC_wire(self):
        bad_locs = [
            (0, 0, 0, 0x934FD901, 0x80000000, 100),
            (0, 0, 0, 0x6CB026FF, 0x80000000, 100),
            (0, 0, 0, 0x80000000, 0xA69FB201, 100),
            (0, 0, 0, 0x80000000, 0x59604DFF, 100),
            (0xA0, 0, 0, 0x80000000, 0x80000000, 100),
            (0x0A, 0, 0, 0x80000000, 0x80000000, 100),
            (0, 0xA0, 0, 0x80000000, 0x80000000, 100),
            (0, 0x0A, 0, 0x80000000, 0x80000000, 100),
            (0, 0, 0xA0, 0x80000000, 0x80000000, 100),
            (0, 0, 0x0A, 0x80000000, 0x80000000, 100),
        ]
        for t in bad_locs:
            with self.assertRaises(dns.exception.FormError):
                wire = struct.pack("!BBBBIII", 0, t[0], t[1], t[2], t[3], t[4], t[5])
                dns.rdata.from_wire(
                    dns.rdataclass.IN, dns.rdatatype.LOC, wire, 0, len(wire)
                )
            with self.assertRaises(dns.exception.FormError):
                wire = struct.pack("!BBBBIII", 1, 0, 0, 0, 0, 0, 0)
                dns.rdata.from_wire(
                    dns.rdataclass.IN, dns.rdatatype.LOC, wire, 0, len(wire)
                )

    def equal_wks(self, a, b):
        rda = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.WKS, a)
        rdb = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.WKS, b)
        self.assertEqual(rda, rdb)

    def test_misc_good_WKS_text(self):
        self.equal_wks("10.0.0.1 tcp ( http )", "10.0.0.1 6 ( 80 )")
        self.equal_wks("10.0.0.1 udp ( domain )", "10.0.0.1 17 ( 53 )")

    def test_misc_bad_WKS_text(self):
        try:
            dns.rdata.from_text(
                dns.rdataclass.IN, dns.rdatatype.WKS, "10.0.0.1 132 ( domain )"
            )
            self.assertTrue(False)  # should not happen
        except dns.exception.SyntaxError as e:
            self.assertIsInstance(e.__cause__, NotImplementedError)

    def test_wks_bounds(self):
        rd = dns.rdata.from_text("IN", "WKS", "10.0.0.1 udp 0")
        self.assertEqual(rd.bitmap, b"\x80")
        rd = dns.rdata.from_text("IN", "WKS", "10.0.0.1 udp 65535")
        self.assertEqual(len(rd.bitmap), 8192)
        self.assertEqual(rd.bitmap[-1], 1)
        with self.assertRaises(dns.exception.SyntaxError):
            rd = dns.rdata.from_text("IN", "WKS", "10.0.0.1 udp -1")
        with self.assertRaises(dns.exception.SyntaxError):
            rd = dns.rdata.from_text("IN", "WKS", "10.0.0.1 udp 65536")
        # test direct invocation of the constructor too
        rd = WKS(dns.rdataclass.IN, dns.rdatatype.WKS, "10.0.0.1", 1, bytes())
        rd = WKS(dns.rdataclass.IN, dns.rdatatype.WKS, "10.0.0.1", 1, bytes(8192))
        with self.assertRaises(ValueError):
            WKS(dns.rdataclass.IN, dns.rdatatype.WKS, "10.0.0.1", 1, bytes(8193))

    def test_WKS_trailing_zero_octet_wire(self):
        # The text form lists the services whose bits are set, so a trailing
        # zero octet in the bitmap is not written, and from_text() does not
        # produce one.  The wire parser used to accept it, so two WKS records
        # with the same text had different rdata: writing such an RRset with
        # to_text() and reading it back lost one of its records.
        wire = bytes.fromhex("0a000001" "06" "0800")
        with self.assertRaises(dns.exception.FormError):
            dns.rdata.from_wire(
                dns.rdataclass.IN, dns.rdatatype.WKS, wire, 0, len(wire)
            )
        # A bitmap whose last octet is non-zero, or no bitmap at all, still
        # round-trips over the wire and the text.
        for hex in ("0a00000106" "08", "0a00000106"):
            wire = bytes.fromhex(hex)
            rd = dns.rdata.from_wire(
                dns.rdataclass.IN, dns.rdatatype.WKS, wire, 0, len(wire)
            )
            self.assertEqual(rd.to_wire(), wire)
            self.assertEqual(
                dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.WKS, rd.to_text()),
                rd,
            )

    def test_ISDN_empty_subaddress_wire(self):
        # The subaddress is optional, and both from_text() and to_wire() treat
        # an empty one as absent, so to_wire() does not write a zero-length
        # subaddress.  The wire parser used to accept one, so from_wire()
        # followed by to_wire() rewrote the rdata.
        wire = bytes.fromhex("0430313233" "00")
        with self.assertRaises(dns.exception.FormError):
            dns.rdata.from_wire(
                dns.rdataclass.IN, dns.rdatatype.ISDN, wire, 0, len(wire)
            )
        # An absent or non-empty subaddress still round-trips over the wire and
        # the text.
        for hex in ("0430313233", "0430313233" "023435"):
            wire = bytes.fromhex(hex)
            rd = dns.rdata.from_wire(
                dns.rdataclass.IN, dns.rdatatype.ISDN, wire, 0, len(wire)
            )
            self.assertEqual(rd.to_wire(), wire)
            self.assertEqual(
                dns.rdata.from_text(
                    dns.rdataclass.IN, dns.rdatatype.ISDN, rd.to_text()
                ),
                rd,
            )

    def test_GPOS_float_converters(self):
        rd = dns.rdata.from_text("in", "gpos", "49 0 0")
        self.assertEqual(rd.float_latitude, 49.0)
        self.assertEqual(rd.float_longitude, 0.0)
        self.assertEqual(rd.float_altitude, 0.0)

    def test_GPOS_constructor_conversion(self):
        rd = GPOS(dns.rdataclass.IN, dns.rdatatype.GPOS, 49.0, 0.0, 0.0)
        self.assertEqual(rd.float_latitude, 49.0)
        self.assertEqual(rd.float_longitude, 0.0)
        self.assertEqual(rd.float_altitude, 0.0)
        rd = GPOS(dns.rdataclass.IN, dns.rdatatype.GPOS, 49, 0, 0)
        self.assertEqual(rd.float_latitude, 49.0)
        self.assertEqual(rd.float_longitude, 0.0)
        self.assertEqual(rd.float_altitude, 0.0)

    def test_GPOS_constructor_float_without_exponent(self):
        # str() of these floats uses exponent notation, which is not a valid
        # GPOS string, so the constructor must write them out positionally.
        rd = GPOS(dns.rdataclass.IN, dns.rdatatype.GPOS, 1e-05, -2.5e-07, 1e16)
        self.assertEqual(rd.latitude, b"0.00001")
        self.assertEqual(rd.longitude, b"-0.00000025")
        self.assertEqual(rd.altitude, b"10000000000000000")
        self.assertEqual(rd.float_latitude, 1e-05)
        self.assertEqual(rd.float_longitude, -2.5e-07)
        self.assertEqual(rd.float_altitude, 1e16)
        self.assertEqual(
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.GPOS, rd.to_text()),
            rd,
        )

    def test_bad_GPOS_text(self):
        bad_gpos = [
            '"-" "116.8652" "250"',
            '"+" "116.8652" "250"',
            '"" "116.8652" "250"',
            '"." "116.8652" "250"',
            '".a" "116.8652" "250"',
            '"a." "116.8652" "250"',
            '"a.a" "116.8652" "250"',
            # We don't need to test all the bad permutations again
            # but we do want to test that badness is detected
            # in the other strings
            '"0" "a" "250"',
            '"0" "0" "a"',
            # finally test bounds
            '"90.1" "0" "0"',
            '"-90.1" "0" "0"',
            '"0" "180.1" "0"',
            '"0" "-180.1" "0"',
        ]
        for gpos in bad_gpos:
            with self.assertRaises(dns.exception.SyntaxError):
                dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.GPOS, gpos)

    def test_bad_GPOS_wire(self):
        bad_gpos = [
            b"\x01",
            b"\x01\x31\x01",
            b"\x01\x31\x01\x31\x01",
        ]
        for wire in bad_gpos:
            self.assertRaises(
                dns.exception.FormError,
                lambda: dns.rdata.from_wire(
                    dns.rdataclass.IN, dns.rdatatype.GPOS, wire, 0, len(wire)
                ),
            )

    def test_chaos(self):
        # avoid red spot on our coverage :)
        r1 = dns.rdata.from_text(dns.rdataclass.CH, dns.rdatatype.A, "chaos. 12345")
        w = r1.to_wire()
        r2 = dns.rdata.from_wire(dns.rdataclass.CH, dns.rdatatype.A, w, 0, len(w))
        self.assertEqual(r1, r2)
        self.assertEqual(r1.domain, dns.name.from_text("chaos"))
        # the address input is octal
        self.assertEqual(r1.address, 0o12345)
        self.assertEqual(r1.to_text(), "chaos. 12345")

    def test_opt_repr(self):
        opt = OPT(4096, dns.rdatatype.OPT, ())
        self.assertEqual(repr(opt), "<DNS CLASS4096 OPT rdata: >")

    def test_opt_short_lengths(self):
        with self.assertRaises(dns.exception.FormError):
            parser = dns.wire.Parser(bytes.fromhex("f00102"))
            OPT.from_wire_parser(4096, dns.rdatatype.OPT, parser)
        with self.assertRaises(dns.exception.FormError):
            parser = dns.wire.Parser(bytes.fromhex("f00100030000"))
            OPT.from_wire_parser(4096, dns.rdatatype.OPT, parser)

    def test_from_wire_parser(self):
        wire = bytes.fromhex("01020304")
        rdata = dns.rdata.from_wire("in", "a", wire, 0, 4)
        self.assertEqual(rdata, dns.rdata.from_text("in", "a", "1.2.3.4"))

    def test_unpickle(self):
        expected_mx = dns.rdata.from_text("in", "mx", "10 mx.example.")
        with open(here("mx-2-0.pickle"), "rb") as f:
            mx = pickle.load(f)
        self.assertEqual(mx, expected_mx)
        self.assertIsNone(mx.rdcomment)

    def test_escaped_newline_in_quoted_string(self):
        rd = dns.rdata.from_text("in", "txt", '"foo\\\nbar"')
        self.assertEqual(rd.strings, (b"foo\nbar",))
        self.assertEqual(rd.to_text(), '"foo\\010bar"')

    def test_escaped_newline_in_nonquoted_string(self):
        with self.assertRaises(dns.exception.UnexpectedEnd):
            dns.rdata.from_text("in", "txt", "foo\\\nbar")

    def test_wordbreak(self):
        text = b"abcdefgh"
        self.assertEqual(dns.rdata._wordbreak(text, 4), "abcd efgh")
        self.assertEqual(dns.rdata._wordbreak(text, 0), "abcdefgh")

    def test_escapify(self):
        self.assertEqual(dns.rdata._escapify("abc"), "abc")
        self.assertEqual(dns.rdata._escapify(b"abc"), "abc")
        self.assertEqual(dns.rdata._escapify(bytearray(b"abc")), "abc")
        self.assertEqual(dns.rdata._escapify(b'ab"c'), 'ab\\"c')
        self.assertEqual(dns.rdata._escapify(b"ab\\c"), "ab\\\\c")
        self.assertEqual(dns.rdata._escapify(b"ab\x01c"), "ab\\001c")

    def test_escapify_unicode(self):
        self.assertEqual(dns.rdata._escapify_unicode("abc"), "abc")
        self.assertEqual(dns.rdata._escapify_unicode('ab"c'), 'ab\\"c')
        self.assertEqual(dns.rdata._escapify_unicode("ab\\c"), "ab\\\\c")
        self.assertEqual(dns.rdata._escapify_unicode("ab\x01c"), "ab\\001c")
        self.assertEqual(dns.rdata._escapify_unicode("élèves"), "élèves")
        # DEL and the C1 controls are escaped too, as the bytes of their UTF-8
        # encoding, since \DDD is a byte value in a TXT string.
        self.assertEqual(
            dns.rdata._escapify_unicode("a\x7fb\x85c\x9bd\xa0e"),
            "a\\127b\\194\\133c\\194\\155d\xa0e",
        )

    def test_txt_utf8_style_escapes_control_characters(self):
        style = dns.rdata.RdataStyle(txt_is_utf8=True)
        wire = b"\x06a\xc2\x85b\n\x7f"
        rd = dns.rdata.from_wire("in", "txt", wire, 0, len(wire))
        text = rd.to_styled_text(style)
        self.assertEqual(text, '"a\\194\\133b\\010\\127"')
        self.assertEqual(dns.rdata.from_text("in", "txt", text), rd)

    def test_truncate_bitmap(self):
        self.assertEqual(dns.rdata._truncate_bitmap(b"\x00\x01\x00\x00"), b"\x00\x01")
        self.assertEqual(
            dns.rdata._truncate_bitmap(b"\x00\x01\x00\x01"), b"\x00\x01\x00\x01"
        )
        self.assertEqual(dns.rdata._truncate_bitmap(b"\x00\x00\x00\x00"), b"\x00")

    def test_covers_and_extended_rdatatype(self):
        rd = dns.rdata.from_text("in", "a", "10.0.0.1")
        self.assertEqual(rd.covers(), dns.rdatatype.NONE)
        self.assertEqual(rd.extended_rdatatype(), 0x00000001)
        rd = dns.rdata.from_text(
            "in",
            "rrsig",
            "NSEC 1 3 3600 " + "20200101000000 20030101000000 " + "2143 foo Ym9ndXM=",
        )
        self.assertEqual(rd.covers(), dns.rdatatype.NSEC)
        self.assertEqual(rd.extended_rdatatype(), 0x002F002E)

    def test_uncomparable(self):
        rd = dns.rdata.from_text("in", "a", "10.0.0.1")
        self.assertFalse(rd == "a")
        self.assertTrue(rd != "a")

    def test_bad_generic(self):
        # does not start with \#
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "type45678", "# 7 000a03666f6f00")
        # wrong length
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "type45678", "\\# 6 000a03666f6f00")

    def test_generic_known_type_with_origin(self):
        example = dns.name.from_text("example.")
        for name in ("foo.example.", "foo.other."):
            wire = dns.name.from_text(name).to_wire()
            generic = f"\\# {len(wire)} {wire.hex()}"
            for kwargs in (
                {},
                {"origin": example},
                {"origin": example, "relativize": False},
                {"origin": dns.name.root},
                {"origin": dns.name.root, "relativize": False},
                {"origin": example, "relativize_to": dns.name.root},
            ):
                with self.subTest(name=name, **kwargs):
                    rd = dns.rdata.from_text("in", "ns", generic, **kwargs)
                    expected = dns.rdata.from_text("in", "ns", name, **kwargs)
                    self.assertEqual(rd, expected)
                    self.assertEqual(rd.target, expected.target)

    def test_generic_known_type_in_zone(self):
        text = (
            "@ 300 SOA ns. h. 1 2 3 4 5\n@ 300 NS \\# 13 03666f6f076578616d706c6500\n"
        )
        for relativize in (True, False):
            zone = dns.zone.from_text(text, "example.", relativize=relativize)
            rds = zone.find_rdataset("@", "NS")
            expected = dns.name.from_text("foo.example.")
            if relativize:
                expected = expected.relativize(zone.origin)
            self.assertEqual(rds[0].target, expected)

    def test_empty_generic(self):
        dns.rdata.from_text("in", "type45678", r"\# 0")

    def test_covered_repr(self):
        text = "NSEC 1 3 3600 20190101000000 20030101000000 " + "2143 foo Ym9ndXM="
        rd = dns.rdata.from_text("in", "rrsig", text)
        self.assertEqual(repr(rd), "<DNS IN RRSIG(NSEC) rdata: " + text + ">")

    def test_registration_implementing_known_and_implemented_type(self):
        # Try to register an implementation at the A codepoint.
        with self.assertRaises(dns.rdata.RdatatypeExists):
            dns.rdata.register_type(None, dns.rdatatype.A, "ANYTHING")

    def test_registration_of_known_but_unimplmented_type(self):
        # Try to register an implementation at the MD codepoint
        dns.rdata.register_type(tests.md_module, dns.rdatatype.MD, "MD")
        rd = dns.rdata.from_text("in", "md", "foo.")
        self.assertEqual(rd.target, dns.name.from_text("foo."))

    def test_CERT_with_string_type(self):
        rd = dns.rdata.from_text("in", "cert", "SPKI 1 PRIVATEOID Ym9ndXM=")
        self.assertEqual(rd.to_text(), "SPKI 1 PRIVATEOID Ym9ndXM=")

    def test_CERT_algorithm(self):
        rd = dns.rdata.from_text("in", "cert", "SPKI 1 0 Ym9ndXM=")
        self.assertEqual(rd.algorithm, 0)
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "cert", "SPKI 1 -1 Ym9ndXM=")
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "cert", "SPKI 1 256 Ym9ndXM=")
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "cert", "SPKI 1 BOGUS Ym9ndXM=")

    def test_bad_URI_text(self):
        # empty target
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "uri", '10 1 ""')
        # no target
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "uri", "10 1")

    def test_bad_URI_wire(self):
        wire = bytes.fromhex("000a0001")
        with self.assertRaises(dns.exception.FormError):
            dns.rdata.from_wire("in", "uri", wire, 0, 4)

    def test_bad_NSAP_text(self):
        # does not start with 0x
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "nsap", "0y4700")
        # odd hex string length
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "nsap", "0x470")

    def test_bad_CAA_text(self):
        # tag too long
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "caa", "0 " + "a" * 256 + ' "ca.example.net"')
        # tag not alphanumeric
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "caa", '0 a-b "ca.example.net"')

    def test_CAA_constructor_invalid_tag(self):
        for tag in ("", "a-b", "é", "１２", "١", "issueé"):
            for value in (tag, tag.encode()):
                with self.subTest(tag=value):
                    with self.assertRaisesRegex(ValueError, "tag is not alphanumeric"):
                        CAA(
                            dns.rdataclass.IN,
                            dns.rdatatype.CAA,
                            0,
                            value,
                            b"ca.example",
                        )

    def test_CAA_constructor_ascii_tag_roundtrip(self):
        value = b"\x00\xffca.example"
        for tag in ("issue", "ISSUE", "i1", "123"):
            with self.subTest(tag=tag):
                record = CAA(dns.rdataclass.IN, dns.rdatatype.CAA, 0, tag, value)
                binary = CAA(
                    dns.rdataclass.IN, dns.rdatatype.CAA, 0, tag.encode(), value
                )
                wire = record.to_wire()
                self.assertEqual(wire, binary.to_wire())
                self.assertEqual(record.value, value)
                restored = dns.rdata.from_wire("in", "caa", wire, 0, len(wire))
                self.assertEqual(restored, record)

    def test_bad_HIP_text(self):
        # hit too long
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "hip", "2 " + "00" * 256 + " Ym9ndXM=")
        # empty HIT or public key
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "hip", '2 "" Ym9ndXM=')
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "hip", '2 00 ""')

    def test_empty_HIP_fields_wire(self):
        # The presentation format has no way to write an empty HIT or public
        # key.  An empty HIT read from the wire used to be written out as
        # "2  AAAA aaaa", which reads back as a different record with HIT
        # AAAA, public key aaaa, and no rendezvous server.
        server = dns.name.from_text("aaaa.example.").to_wire()
        wire = struct.pack("!BBH", 0, 2, 3) + b"\x00\x00\x00" + server
        with self.assertRaises(dns.exception.FormError):
            dns.rdata.from_wire(
                dns.rdataclass.IN, dns.rdatatype.HIP, wire, 0, len(wire)
            )
        wire = struct.pack("!BBH", 1, 2, 0) + b"\x00" + server
        with self.assertRaises(dns.exception.FormError):
            dns.rdata.from_wire(
                dns.rdataclass.IN, dns.rdatatype.HIP, wire, 0, len(wire)
            )

    def test_bad_sigtime(self):
        try:
            dns.rdata.from_text(
                "in",
                "rrsig",
                "NSEC 1 3 3600 "
                + "202001010000000 20030101000000 "
                + "2143 foo Ym9ndXM=",
            )
            self.assertTrue(False)  # should not happen
        except dns.exception.SyntaxError as e:
            self.assertIsInstance(e.__cause__, dns.rdtypes.ANY.RRSIG.BadSigTime)
        try:
            dns.rdata.from_text(
                "in",
                "rrsig",
                "NSEC 1 3 3600 "
                + "20200101000000 2003010100000 "
                + "2143 foo Ym9ndXM=",
            )
            self.assertTrue(False)  # should not happen
        except dns.exception.SyntaxError as e:
            self.assertIsInstance(e.__cause__, dns.rdtypes.ANY.RRSIG.BadSigTime)

    def test_invalid_signature_calendar_time(self):
        invalid = (
            "20260001000000",
            "20260100000000",
            "20260229000000",
            "20260231000000",
            "20260431000000",
            "20260101240000",
            "20260101006000",
            "20260101000060",
        )
        for value in invalid:
            for rdtype in ("SIG", "RRSIG"):
                for field in (0, 1):
                    with self.subTest(value=value, rdtype=rdtype, field=field):
                        times = ["20270101000000", "20260101000000"]
                        times[field] = value
                        text = f"A 8 1 3600 {times[0]} {times[1]} 1234 example. YQ=="
                        with self.assertRaises(dns.exception.SyntaxError) as cm:
                            dns.rdata.from_text("IN", rdtype, text)
                        self.assertIsInstance(
                            cm.exception.__cause__, dns.rdtypes.ANY.RRSIG.BadSigTime
                        )

    def test_valid_signature_calendar_time(self):
        for value, timestamp in (
            ("19700101000000", 0),
            ("20240229000000", 1709164800),
            ("21060207062815", 4294967295),
        ):
            with self.subTest(value=value):
                self.assertEqual(
                    dns.rdtypes.ANY.RRSIG.sigtime_to_posixtime(value), timestamp
                )
                self.assertEqual(
                    dns.rdtypes.ANY.RRSIG.posixtime_to_sigtime(timestamp), value
                )
        for value in ("0", "1709164800", "4294967295"):
            with self.subTest(value=value):
                self.assertEqual(
                    dns.rdtypes.ANY.RRSIG.sigtime_to_posixtime(value), int(value)
                )

    def test_empty_TXT(self):
        # hit too long
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "txt", "")

    def test_empty_TXT_wire(self):
        with self.assertRaises(dns.exception.FormError):
            dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.TXT, b"", 0, 0)

    def test_empty_base64_rdata_wire(self):
        # The presentation format of these types is a single base64 block, so
        # there is no way to write an empty value: to_text() returns the empty
        # string, which from_text() rejects.  The wire parser used to accept a
        # zero-length rdata, so a message read from the network could be written
        # out with to_text() and then could not be read back in.
        for rdtype in (
            dns.rdatatype.DHCID,
            dns.rdatatype.HHIT,
            dns.rdatatype.BRID,
            dns.rdatatype.OPENPGPKEY,
        ):
            with self.assertRaises(dns.exception.FormError):
                dns.rdata.from_wire(dns.rdataclass.IN, rdtype, b"", 0, 0)
            # A non-empty value still round-trips over the wire and the text.
            rd = dns.rdata.from_text(dns.rdataclass.IN, rdtype, "AAAB")
            wire = rd.to_wire()
            self.assertEqual(
                dns.rdata.from_wire(dns.rdataclass.IN, rdtype, wire, 0, len(wire)), rd
            )
            self.assertEqual(
                dns.rdata.from_text(dns.rdataclass.IN, rdtype, rd.to_text()), rd
            )

    def test_empty_base64_rdata_in_message(self):
        # A response with a single answer whose OPENPGPKEY rdata is zero length.
        # Before the fix from_wire() accepted it, and then from_text() could not
        # read the message's own to_text() output.
        wire = bytes.fromhex(
            "123481800001000100000000076578616d706c650000010001c00c003d00010000012c0000"
        )
        with self.assertRaises(dns.exception.FormError):
            dns.message.from_wire(wire)

    def test_empty_trailing_field_wire(self):
        # In these types the digest, key, certificate, or signature is the last
        # field and has no way to be written empty in the presentation format,
        # so to_text() of an empty one ended with a space and from_text() could
        # not read it back.  The types with an unknown digest, matching, or
        # fingerprint type (and every CERT, DNSKEY, RRSIG, and SIG) have no length
        # check, so the wire parser used to accept the empty field.
        for rdtype, header in (
            (dns.rdatatype.DS, "00010dfe"),
            (dns.rdatatype.CDS, "00010dfe"),
            (dns.rdatatype.DLV, "00010dfe"),
            (dns.rdatatype.DNSKEY, "0100030d"),
            (dns.rdatatype.CDNSKEY, "0100030d"),
            (dns.rdatatype.CERT, "00010001" "0d"),
            (dns.rdatatype.TLSA, "030100"),
            (dns.rdatatype.SMIMEA, "030100"),
            (dns.rdatatype.SSHFP, "04fe"),
            (
                dns.rdatatype.RRSIG,
                "0001" "0d" "02" "00000e10" "5f5e1000" "5f5e0000" "0001" "00",
            ),
            (
                dns.rdatatype.SIG,
                "0001" "0d" "02" "00000e10" "5f5e1000" "5f5e0000" "0001" "00",
            ),
        ):
            wire = bytes.fromhex(header)
            with self.assertRaises(dns.exception.FormError):
                dns.rdata.from_wire(dns.rdataclass.IN, rdtype, wire, 0, len(wire))
            # A non-empty value still round-trips over the wire and the text.
            wire += b""
            rd = dns.rdata.from_wire(dns.rdataclass.IN, rdtype, wire, 0, len(wire))
            self.assertEqual(rd.to_wire(), wire)
            self.assertEqual(
                dns.rdata.from_text(dns.rdataclass.IN, rdtype, rd.to_text()), rd
            )
        # KEY may have no key (RFC 2535 section 3.1.2).
        wire = bytes.fromhex("c000030d")
        rd = dns.rdata.from_wire(dns.rdataclass.IN, dns.rdatatype.KEY, wire, 0, 4)
        self.assertEqual(
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.KEY, rd.to_text()), rd
        )

    def test_ipseckey_without_public_key(self):
        # RFC 4025 section 3.1: the public key is optional in the presentation
        # format, and when it is not present, the public key field is zero octets
        # long, e.g. with algorithm 0, which means that no key is present.
        for text in ("10 1 0 192.0.2.38", "10 0 0 ."):
            rd = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.IPSECKEY, text)
            self.assertEqual(rd.key, b"")
            self.assertEqual(rd.to_text(), text)
            wire = rd.to_wire()
            rd2 = dns.rdata.from_wire(
                dns.rdataclass.IN, dns.rdatatype.IPSECKEY, wire, 0, len(wire)
            )
            self.assertEqual(rd2, rd)
            self.assertEqual(rd2.to_text(), text)

    def test_too_long_TXT(self):
        # hit too long
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("in", "txt", "a" * 256)

    def equal_smimea(self, a, b):
        a = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.SMIMEA, a)
        b = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.SMIMEA, b)
        self.assertEqual(a, b)

    def test_good_SMIMEA(self):
        # matching type 1 is SHA-256, so the cert field must be 32 octets.
        lower = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
        self.equal_smimea(f"3 0 1 {lower}", f"3 0 01 {lower.upper()}")

    def test_bad_SMIMEA(self):
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text(
                dns.rdataclass.IN, dns.rdatatype.SMIMEA, "1 1 1 aGVsbG8gd29ybGQh"
            )

    def test_TLSA_cert_length_by_mtype(self):
        # RFC 6698 Section 2.1.3: matching type 1 is SHA-256 (32 octets) and
        # type 2 is SHA-512 (64 octets).  A wrong length is malformed, and the
        # wire parser accepted it even though the sibling DS family rejects a
        # digest of the wrong length.
        sha256 = "00" * 32
        sha512 = "00" * 64
        for rdtype in (dns.rdatatype.TLSA, dns.rdatatype.SMIMEA):
            # Correct lengths are accepted and round-trip over the wire.
            for text in (f"3 0 1 {sha256}", f"3 0 2 {sha512}", "3 0 0 aabbcc"):
                rd = dns.rdata.from_text(dns.rdataclass.IN, rdtype, text)
                wire = rd.to_wire()
                assert (
                    dns.rdata.from_wire(dns.rdataclass.IN, rdtype, wire, 0, len(wire))
                    == rd
                )
            # Wrong lengths are rejected from text and from wire.
            for text in (
                f"3 0 1 {sha512}",
                f"3 0 2 {sha256}",
                "3 0 1 ",
                "3 0 1 aabbcc",
            ):
                with self.assertRaises(dns.exception.SyntaxError):
                    dns.rdata.from_text(dns.rdataclass.IN, rdtype, text)
            # mtype 1 with a 4-octet value, straight from the wire.
            wire = bytes([3, 0, 1]) + b"\x00\x00\x00\x00"
            with self.assertRaises(dns.exception.FormError):
                dns.rdata.from_wire(dns.rdataclass.IN, rdtype, wire, 0, len(wire))

    def test_SSHFP_fingerprint_length_by_type(self):
        # fp_type 1 is SHA-1 (20 octets, RFC 4255) and type 2 is SHA-256
        # (32 octets, RFC 6594); a wrong length is malformed.
        sha1 = "00" * 20
        sha256 = "00" * 32
        for text in (f"1 1 {sha1}", f"1 2 {sha256}"):
            rd = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.SSHFP, text)
            wire = rd.to_wire()
            assert (
                dns.rdata.from_wire(
                    dns.rdataclass.IN, dns.rdatatype.SSHFP, wire, 0, len(wire)
                )
                == rd
            )
        for text in (f"1 1 {sha256}", f"1 2 {sha1}", "1 1 ", "1 1 aabbcc"):
            with self.assertRaises(dns.exception.SyntaxError):
                dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.SSHFP, text)
        wire = bytes([1, 1]) + b"\x00\x00\x00\x00"
        with self.assertRaises(dns.exception.FormError):
            dns.rdata.from_wire(
                dns.rdataclass.IN, dns.rdatatype.SSHFP, wire, 0, len(wire)
            )

    def test_bad_APLItem_address_length(self):
        with self.assertRaises(ValueError):
            # 9999 is used in as an "unknown" address family.  In the unlikely
            # event it is ever defined, we should switch the test to another
            # value.
            dns.rdtypes.IN.APL.APLItem(9999, False, b"0xff" * 128, 255)

    def test_APL_generator_items(self):
        expected = dns.rdata.from_text("IN", "APL", "1:192.0.2.0/24 !2:2001:db8::/32")
        actual = dns.rdtypes.IN.APL.APL(
            dns.rdataclass.IN, dns.rdatatype.APL, (item for item in expected.items)
        )
        self.assertEqual(actual.items, expected.items)
        self.assertEqual(actual.to_text(), expected.to_text())
        self.assertEqual(actual.to_wire(), expected.to_wire())

    def test_APL_generator_rejects_invalid_item(self):
        with self.assertRaises(ValueError):
            dns.rdtypes.IN.APL.APL(
                dns.rdataclass.IN, dns.rdatatype.APL, (item for item in [object()])
            )

    def test_APL_unknown_family_text_round_trip(self):
        # 9999 is an "unknown" address family, whose address is shown in hex.
        wire = b"\x27\x0f\x08\x82\xab\xcd" + b"\x27\x0f\x00\x40" + b"\xef" * 64
        rd = dns.rdata.from_wire(
            dns.rdataclass.IN, dns.rdatatype.APL, wire, 0, len(wire)
        )
        text = rd.to_text()
        self.assertEqual(text, "!9999:abcd/8 9999:" + "ef" * 64 + "/0")
        rd2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.APL, text)
        self.assertEqual(rd2, rd)
        self.assertEqual(rd2.to_wire(), wire)
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.APL, "9999:abc/8")

    def test_DNSKEY_chunking(self):
        inputs = (  # each with chunking as given by dig, unusual chunking, and no chunking
            # example 1
            (
                "257 3 13 aCoEWYBBVsP9Fek2oC8yqU8ocKmnS1iDSFZNORnQuHKtJ9Wpyz+kNryq uB78Pyk/NTEoai5bxoipVQQXzHlzyg==",
                "257 3 13 aCoEWYBBVsP9Fek2oC8yqU8ocK mnS1iDSFZNORnQuHKtJ9Wpyz+kNryquB78Pyk/   NTEoai5bxoipVQQXzHlzyg==",
                "257 3 13 aCoEWYBBVsP9Fek2oC8yqU8ocKmnS1iDSFZNORnQuHKtJ9Wpyz+kNryquB78Pyk/NTEoai5bxoipVQQXzHlzyg==",
            ),
            # example 2
            (
                "257 3 8 AwEAAcw5QLr0IjC0wKbGoBPQv4qmeqHy9mvL5qGQTuaG5TSrNqEAR6b/ qvxDx6my4JmEmjUPA1JeEI9YfTUieMr2UZflu7aIbZFLw0vqiYrywCGr CHXLalOrEOmrvAxLvq4vHtuTlH7JIszzYBSes8g1vle6KG7xXiP3U5Ll 96Qiu6bZ31rlMQSPB20xbqJJh6psNSrQs41QvdcXAej+K2Hl1Wd8kPri ec4AgiBEh8sk5Pp8W9ROLQ7PcbqqttFaW2m7N/Wy4qcFU13roWKDEAst bxH5CHPoBfZSbIwK4KM6BK/uDHpSPIbiOvOCW+lvu9TAiZPc0oysY6as lO7jXv16Gws=",
                "257 3 8 AwEAAcw5QLr0IjC0wKbGoBPQv4qmeq Hy9mvL5qGQTuaG5TSrNqEA R6b/qvxDx6my4JmEmjUPA1JeEI9Y  fTUieMr2UZflu7aIbZFLw0vqiYrywCGrC HXLalOrEOmrvAxLvq4vHtuTlH7JIszzYBSes8g1vle6KG7 xXiP3U5Ll 96Qiu6bZ31rlMQSPB20xbqJJh6psNSrQs41QvdcXAej+K2Hl1Wd8kPriec4AgiBEh8sk5Pp8W9ROLQ7PcbqqttFaW2m7N/Wy4qcFU13roWKDEAst bxH5CHPoBfZSbIwK4KM6BK/uDHpSPIbiOvOCW+lvu9TAiZPc0oysY6as lO7jXv16Gws=",
                "257 3 8 AwEAAcw5QLr0IjC0wKbGoBPQv4qmeqHy9mvL5qGQTuaG5TSrNqEAR6b/qvxDx6my4JmEmjUPA1JeEI9YfTUieMr2UZflu7aIbZFLw0vqiYrywCGrCHXLalOrEOmrvAxLvq4vHtuTlH7JIszzYBSes8g1vle6KG7xXiP3U5Ll96Qiu6bZ31rlMQSPB20xbqJJh6psNSrQs41QvdcXAej+K2Hl1Wd8kPriec4AgiBEh8sk5Pp8W9ROLQ7PcbqqttFaW2m7N/Wy4qcFU13roWKDEAstbxH5CHPoBfZSbIwK4KM6BK/uDHpSPIbiOvOCW+lvu9TAiZPc0oysY6aslO7jXv16Gws=",
            ),
            # example 3
            (
                "256 3 8 AwEAAday3UX323uVzQqtOMQ7EHQYfD5Ofv4akjQGN2zY5AgB/2jmdR/+ 1PvXFqzKCAGJv4wjABEBNWLLFm7ew1hHMDZEKVL17aml0EBKI6Dsz6Mx t6n7ScvLtHaFRKaxT4i2JxiuVhKdQR9XGMiWAPQKrRM5SLG0P+2F+TLK l3D0L/cD",
                "256 3 8 AwEAAday3UX323uVzQqtOMQ7EHQYfD5Ofv4akjQGN2zY5    AgB/2jmdR/+1PvXFqzKCAGJv4wjABEBNWLLFm7ew1hHMDZEKVL17aml0EBKI6Dsz6Mxt6n7ScvLtHaFRKaxT4i2JxiuVhKdQR9XGMiWAPQKrRM5SLG0P+2F+ TLKl3D0L/cD",
                "256 3 8 AwEAAday3UX323uVzQqtOMQ7EHQYfD5Ofv4akjQGN2zY5AgB/2jmdR/+1PvXFqzKCAGJv4wjABEBNWLLFm7ew1hHMDZEKVL17aml0EBKI6Dsz6Mxt6n7ScvLtHaFRKaxT4i2JxiuVhKdQR9XGMiWAPQKrRM5SLG0P+2F+TLKl3D0L/cD",
            ),
        )
        output_map = {
            32: (
                "257 3 13 aCoEWYBBVsP9Fek2oC8yqU8ocKmnS1iD SFZNORnQuHKtJ9Wpyz+kNryquB78Pyk/ NTEoai5bxoipVQQXzHlzyg==",
                "257 3 8 AwEAAcw5QLr0IjC0wKbGoBPQv4qmeqHy 9mvL5qGQTuaG5TSrNqEAR6b/qvxDx6my 4JmEmjUPA1JeEI9YfTUieMr2UZflu7aI bZFLw0vqiYrywCGrCHXLalOrEOmrvAxL vq4vHtuTlH7JIszzYBSes8g1vle6KG7x XiP3U5Ll96Qiu6bZ31rlMQSPB20xbqJJ h6psNSrQs41QvdcXAej+K2Hl1Wd8kPri ec4AgiBEh8sk5Pp8W9ROLQ7PcbqqttFa W2m7N/Wy4qcFU13roWKDEAstbxH5CHPo BfZSbIwK4KM6BK/uDHpSPIbiOvOCW+lv u9TAiZPc0oysY6aslO7jXv16Gws=",
                "256 3 8 AwEAAday3UX323uVzQqtOMQ7EHQYfD5O fv4akjQGN2zY5AgB/2jmdR/+1PvXFqzK CAGJv4wjABEBNWLLFm7ew1hHMDZEKVL1 7aml0EBKI6Dsz6Mxt6n7ScvLtHaFRKax T4i2JxiuVhKdQR9XGMiWAPQKrRM5SLG0 P+2F+TLKl3D0L/cD",
            ),
            56: (t[0] for t in inputs),
            0: (t[0][:12] + t[0][12:].replace(" ", "") for t in inputs),
        }

        for chunksize, outputs in output_map.items():
            for input, output in zip(inputs, outputs):
                for input_variation in input:
                    rr = dns.rdata.from_text("IN", "DNSKEY", input_variation)
                    new_text = rr.to_text(chunksize=chunksize)
                    self.assertEqual(output, new_text)

    def test_to_text_separator(self):
        ds = dns.rdata.from_text("IN", "DS", "12345 13 2 " + "ab" * 32)
        key = dns.rdata.from_text(
            "IN",
            "DNSKEY",
            "257 3 13 aCoEWYBBVsP9Fek2oC8yqU8ocKmnS1iDSFZNORnQuHKtJ9Wpyz+k"
            "NryquB78Pyk/NTEoai5bxoipVQQXzHlzyg==",
        )
        ds_text = "12345 13 2 " + ":".join(["ab" * 8] * 4)
        key_text = (
            "257 3 13 aCoEWYBBVsP9Fek2:oC8yqU8ocKmnS1iD:SFZNORnQuHKtJ9Wp:"
            "yz+kNryquB78Pyk/:NTEoai5bxoipVQQX:zHlzyg=="
        )
        for separator in (":", b":"):
            self.assertEqual(ds.to_text(chunksize=16, separator=separator), ds_text)
            self.assertEqual(key.to_text(chunksize=16, separator=separator), key_text)

    def test_simple_ordered_compare_when_equal(self):
        r1 = dns.rdata.from_text("IN", "AAAA", "::1")
        r2 = dns.rdata.from_text("IN", "AAAA", "0000:0000::1")
        self.assertFalse(r1 < r2)

    def test_relative_vs_absolute_compare_unstrict(self):
        try:
            saved = dns.rdata._allow_relative_comparisons
            dns.rdata._allow_relative_comparisons = True
            r1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "www.")
            r2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "www")
            self.assertFalse(r1 == r2)
            self.assertTrue(r1 != r2)
            self.assertFalse(r1 < r2)
            self.assertFalse(r1 <= r2)
            self.assertTrue(r1 > r2)
            self.assertTrue(r1 >= r2)
            self.assertTrue(r2 < r1)
            self.assertTrue(r2 <= r1)
            self.assertFalse(r2 > r1)
            self.assertFalse(r2 >= r1)
        finally:
            dns.rdata._allow_relative_comparisons = saved

    def test_relative_vs_absolute_compare_strict(self):
        try:
            saved = dns.rdata._allow_relative_comparisons
            dns.rdata._allow_relative_comparisons = False
            r1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "www.")
            r2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "www")
            self.assertFalse(r1 == r2)
            self.assertTrue(r1 != r2)

            def bad1():
                r1 < r2

            def bad2():
                r1 <= r2

            def bad3():
                r1 > r2

            def bad4():
                r1 >= r2

            self.assertRaises(dns.rdata.NoRelativeRdataOrdering, bad1)
            self.assertRaises(dns.rdata.NoRelativeRdataOrdering, bad2)
            self.assertRaises(dns.rdata.NoRelativeRdataOrdering, bad3)
            self.assertRaises(dns.rdata.NoRelativeRdataOrdering, bad4)
        finally:
            dns.rdata._allow_relative_comparisons = saved

    def test_absolute_vs_absolute_compare_unstrict(self):
        try:
            saved = dns.rdata._allow_relative_comparisons
            dns.rdata._allow_relative_comparisons = True
            r1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "www.")
            r2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "xxx.")
            self.assertFalse(r1 == r2)
            self.assertTrue(r1 != r2)
            self.assertTrue(r1 < r2)
            self.assertTrue(r1 <= r2)
            self.assertFalse(r1 > r2)
            self.assertFalse(r1 >= r2)
        finally:
            dns.rdata._allow_relative_comparisons = saved

    def test_absolute_vs_absolute_compare_strict(self):
        try:
            saved = dns.rdata._allow_relative_comparisons
            dns.rdata._allow_relative_comparisons = False
            r1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "www.")
            r2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "xxx.")
            self.assertFalse(r1 == r2)
            self.assertTrue(r1 != r2)
            self.assertTrue(r1 < r2)
            self.assertTrue(r1 <= r2)
            self.assertFalse(r1 > r2)
            self.assertFalse(r1 >= r2)
        finally:
            dns.rdata._allow_relative_comparisons = saved

    def test_relative_vs_relative_compare_unstrict(self):
        try:
            saved = dns.rdata._allow_relative_comparisons
            dns.rdata._allow_relative_comparisons = True
            r1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "www")
            r2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "xxx")
            self.assertFalse(r1 == r2)
            self.assertTrue(r1 != r2)
            self.assertTrue(r1 < r2)
            self.assertTrue(r1 <= r2)
            self.assertFalse(r1 > r2)
            self.assertFalse(r1 >= r2)
        finally:
            dns.rdata._allow_relative_comparisons = saved

    def test_relative_vs_relative_compare_strict(self):
        try:
            saved = dns.rdata._allow_relative_comparisons
            dns.rdata._allow_relative_comparisons = False
            r1 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "www")
            r2 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NS, "xxx")
            self.assertFalse(r1 == r2)
            self.assertTrue(r1 != r2)

            def bad1():
                r1 < r2

            def bad2():
                r1 <= r2

            def bad3():
                r1 > r2

            def bad4():
                r1 >= r2

            self.assertRaises(dns.rdata.NoRelativeRdataOrdering, bad1)
            self.assertRaises(dns.rdata.NoRelativeRdataOrdering, bad2)
            self.assertRaises(dns.rdata.NoRelativeRdataOrdering, bad3)
            self.assertRaises(dns.rdata.NoRelativeRdataOrdering, bad4)
        finally:
            dns.rdata._allow_relative_comparisons = saved

    def test_nsec3_next_name(self):
        rdata = dns.rdata.from_text(
            "in",
            "nsec3",
            "1 1 0 - CK0Q2D6NI4I7EQH8NA30NS61O48UL8G5 NS SOA RRSIG DNSKEY NSEC3PARAM",
        )
        origin = dns.name.from_text("com")
        expected_rel = dns.name.from_text(
            "ck0q2d6ni4i7eqh8na30ns61o48ul8g5", origin=None
        )
        expected_abs = dns.name.from_text("ck0q2d6ni4i7eqh8na30ns61o48ul8g5.com.")
        self.assertEqual(rdata.next_name(), expected_rel)
        self.assertEqual(rdata.next_name(origin), expected_abs)

    def test_a_rdata_made_multiple_ways(self):
        r1 = dns.rdtypes.IN.A.A(dns.rdataclass.IN, dns.rdatatype.A, "1.2.3.4")
        r2 = dns.rdtypes.IN.A.A(dns.rdataclass.IN, dns.rdatatype.A, b"\x01\x02\x03\x04")
        r3 = dns.rdtypes.IN.A.A(
            dns.rdataclass.IN, dns.rdatatype.A, ipaddress.ip_address("1.2.3.4")
        )
        self.assertEqual(r1, r2)
        self.assertEqual(r1, r3)

    def test_aaaa_rdata_made_multiple_ways(self):
        r1 = dns.rdtypes.IN.AAAA.AAAA(dns.rdataclass.IN, dns.rdatatype.AAAA, "::1")
        r2 = dns.rdtypes.IN.AAAA.AAAA(
            dns.rdataclass.IN,
            dns.rdatatype.AAAA,
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
        )
        r3 = dns.rdtypes.IN.AAAA.AAAA(
            dns.rdataclass.IN, dns.rdatatype.AAAA, ipaddress.ip_address("::1")
        )
        self.assertEqual(r1, r2)
        self.assertEqual(r1, r3)

    def test_dnssec_comments(self):
        style = dns.rdata.RdataStyle(dnssec_comments=True)
        zsk_keydata = "256 3 8 AwEAAcorNxNc9t0ue1ZenPjVMRujlQ2YLBJ0pR/4XMjHby9vr03cRxFS KnWpxeg5PL384D9VeqdS1bjrGyTsHtoagzI3NiXFd8sjHMOnZxu5pp/+ UBIg7tasYgVMMdUiM1Yu/c+t30d1Qw/v6NYLNnOnywTu6HuUh7Y1sZRq /GZcrxLENXHQoyKpOrOr8R3+qd6wK69IKB80ZBZtkX9rdEqKJk+yYXjE ZzZ0zkAFthmNgCreAoU9PVlU66dyOsaLjf3wKUlUm9SNOKs+tK6LuSmR bK6+1T/tPaRaMBSEuv2G6vXfnJ1uyMbGvtpRn/YDcvTjrp6DzE6XyF44 QdwJ3oKx4ek="
        ksk_keydata = "257 3 8 AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/c idltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHb GiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+s iFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqp dVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ 1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUe ayffKC73PYc="
        revoked_ksk_keydata = "385 3 8 AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/c idltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHb GiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+s iFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqp dVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ 1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUe ayffKC73PYc="
        rrsig_keydata = "DNSKEY 8 0 172800 20261121000000 20261031000000 38696 . UFkJYhexq5ZgfvP+oIz2WUJQgF8bhW8s t3LnXtIBP0eRcSQXrYg7+luxwQYg+3ii ZV2+BJPcNmf/pDu+uNPaplkHPJLXh9WS 0oEVZKUNk/0wk3A0XL5UOSTdPWn/IoTW WxyGxun+udV7eRQqVpRvSdlBFaqPWSDI DkX0QQIfye72TB4tsPBnA2iWDye6U157 EcPBdNeKv4cfh1cAOlePIaxLs1NoNHIu /ZrqEY5zM+GNJ4Z72Tba09jYjz3ayBSP VinI64OYOORqZsYtuLXUrBdD6UWfV8Lj f3b0MGfBs7BoZYAJxVyNr5CQF13CLw+4 xrbMsmQWdTBqzp5iEtB9VA=="

        zsk = dns.rdata.from_text("IN", "DNSKEY", zsk_keydata)
        base = zsk.to_text()
        text = zsk.to_styled_text(style)
        id = zsk.key_id()
        assert f'{base} ; ZSK ; alg = RSASHA256 ; key id = {id}' == text

        ksk = dns.rdata.from_text("IN", "DNSKEY", ksk_keydata)
        base = ksk.to_text()
        text = ksk.to_styled_text(style)
        id = ksk.key_id()
        assert f'{base} ; KSK ; alg = RSASHA256 ; key id = {id}' == text

        revoked_ksk = dns.rdata.from_text("IN", "DNSKEY", revoked_ksk_keydata)
        base = revoked_ksk.to_text()
        text = revoked_ksk.to_styled_text(style)
        id = revoked_ksk.key_id()
        assert f'{base} ; revoked KSK ; alg = RSASHA256 ; key id = {id}' == text

        cdnskey = dns.rdata.from_text("IN", "CDNSKEY", zsk_keydata)
        base = cdnskey.to_text()
        text = cdnskey.to_styled_text(style)
        id = cdnskey.key_id()
        assert f'{base} ; ZSK ; alg = RSASHA256 ; key id = {id}' == text

        key = dns.rdata.from_text("IN", "KEY", zsk_keydata)
        base = key.to_text()
        text = key.to_styled_text(style)
        id = key.key_id()
        assert f'{base} ; alg = RSASHA256 ; key id = {id}' == text

        rrsig = dns.rdata.from_text("IN", "RRSIG", rrsig_keydata)
        base = rrsig.to_text()
        text = rrsig.to_styled_text(style)
        assert f'{base} ; alg = RSASHA256' == text


class UtilTestCase(unittest.TestCase):
    def test_Gateway_bad_type0(self):
        with self.assertRaises(SyntaxError):
            dns.rdtypes.util.Gateway(0, "bad.")

    def test_Gateway_bad_type3(self):
        with self.assertRaises(SyntaxError):
            dns.rdtypes.util.Gateway(3, "bad.")

    def test_Gateway_type4(self):
        with self.assertRaises(SyntaxError):
            dns.rdtypes.util.Gateway(4)
        with self.assertRaises(dns.exception.FormError):
            dns.rdtypes.util.Gateway.from_wire_parser(4, None)

    def test_Bitmap(self):
        b = dns.rdtypes.util.Bitmap
        tok = dns.tokenizer.Tokenizer("A MX")
        windows = b.from_text(tok).windows
        ba = bytearray()
        ba.append(0x40)  # bit 1, for A
        ba.append(0x01)  # bit 15, for MX
        self.assertEqual(windows, [(0, bytes(ba))])

    def test_Bitmap_generator_windows(self):
        windows = [(0, b"@"), (1, b"\x80")]
        bitmap = dns.rdtypes.util.Bitmap(window for window in windows)
        output = io.BytesIO()
        bitmap.to_wire(output)
        self.assertEqual(output.getvalue(), b"\x00\x01@\x01\x01\x80")
        self.assertEqual(bitmap.to_text(), " A URI")

    def test_Bitmap_generator_windows_in_rdata(self):
        cases = [
            ("NSEC", "next. A URI"),
            ("NSEC3", "1 0 0 - 00 A URI"),
            ("CSYNC", "1 0 A URI"),
        ]
        for rdtype, text in cases:
            with self.subTest(rdtype=rdtype):
                expected = dns.rdata.from_text("IN", rdtype, text)
                actual = expected.replace(windows=(w for w in expected.windows))
                self.assertEqual(actual.to_wire(), expected.to_wire())
                self.assertEqual(actual.to_text(), expected.to_text())

    def test_Bitmap_generator_stops_at_invalid_window(self):
        remaining = (1, b"\x80")
        windows = iter([(0, b"@"), (0, b"@"), remaining])
        with self.assertRaises(ValueError):
            dns.rdtypes.util.Bitmap(windows)
        self.assertEqual(next(windows), remaining)

    def test_Bitmap_with_duplicate_types(self):
        b = dns.rdtypes.util.Bitmap
        tok = dns.tokenizer.Tokenizer("A MX A A MX")
        windows = b.from_text(tok).windows
        ba = bytearray()
        ba.append(0x40)  # bit 1, for A
        ba.append(0x01)  # bit 15, for MX
        self.assertEqual(windows, [(0, bytes(ba))])

    def test_Bitmap_with_type_0(self):
        b = dns.rdtypes.util.Bitmap
        tok = dns.tokenizer.Tokenizer("TYPE0 A MX TYPE0")
        windows = b.from_text(tok).windows
        ba = bytearray()
        ba.append(0xC0)  # bits 0 and 1, for TYPE0 and A
        ba.append(0x01)  # bit 15, for MX
        self.assertEqual(windows, [(0, bytes(ba))])
        self.assertEqual(b.from_rdtypes([0]).windows, [(0, b"\x80")])

    def test_Bitmap_with_type_0_round_trips(self):
        cases = [
            ("NSEC", b"\x00"),
            ("NSEC3", b"\x01\x00\x00\x00\x00\x01\x00"),
            ("CSYNC", b"\x00\x00\x00\x01\x00\x00"),
        ]
        for rdtype, prefix in cases:
            with self.subTest(rdtype=rdtype):
                wire = prefix + b"\x00\x01\xe0"  # TYPE0 A NS
                rd = dns.rdata.from_wire("IN", rdtype, wire, 0, len(wire))
                self.assertTrue(rd.to_text().endswith(" TYPE0 A NS"))
                rd2 = dns.rdata.from_text("IN", rdtype, rd.to_text())
                self.assertEqual(rd2.to_wire(), wire)

    def test_Bitmap_window_256_is_invalid(self):
        with self.assertRaises(ValueError):
            dns.rdtypes.util.Bitmap([(256, b"\x80")])

    def test_Bitmap_window_255_is_valid(self):
        bitmap = dns.rdtypes.util.Bitmap([(255, b"\x80")])
        output = io.BytesIO()
        bitmap.to_wire(output)
        self.assertEqual(output.getvalue(), b"\xff\x01\x80")
        parsed = dns.rdtypes.util.Bitmap.from_wire_parser(
            dns.wire.Parser(output.getvalue())
        )
        self.assertEqual(parsed.windows, bitmap.windows)

    def test_Bitmap_with_out_of_order_types(self):
        b = dns.rdtypes.util.Bitmap
        tok = dns.tokenizer.Tokenizer("MX A")
        windows = b.from_text(tok).windows
        ba = bytearray()
        ba.append(0x40)  # bit 1, for A
        ba.append(0x01)  # bit 15, for MX
        self.assertEqual(windows, [(0, bytes(ba))])

    def test_Bitmap_zero_padding_works(self):
        b = dns.rdtypes.util.Bitmap
        tok = dns.tokenizer.Tokenizer("SRV")
        windows = b.from_text(tok).windows
        ba = bytearray()
        ba.append(0)
        ba.append(0)
        ba.append(0)
        ba.append(0)
        ba.append(0x40)  # bit 33, for SRV
        self.assertEqual(windows, [(0, bytes(ba))])

    def test_Bitmap_empty_window_not_written(self):
        b = dns.rdtypes.util.Bitmap
        tok = dns.tokenizer.Tokenizer("URI CAA")  # types 256 and 257
        windows = b.from_text(tok).windows
        ba = bytearray()
        ba.append(0xC0)  # bits 0 and 1 in window 1
        self.assertEqual(windows, [(1, bytes(ba))])

    def test_Bitmap_ok_parse(self):
        parser = dns.wire.Parser(b"\x00\x01\x40")
        b = dns.rdtypes.util.Bitmap([])
        windows = b.from_wire_parser(parser).windows
        self.assertEqual(windows, [(0, b"@")])

    def test_Bitmap_0_length_window_parse(self):
        parser = dns.wire.Parser(b"\x00\x00")
        with self.assertRaises(ValueError):
            b = dns.rdtypes.util.Bitmap([])
            b.from_wire_parser(parser)

    def test_Bitmap_too_long_parse(self):
        parser = dns.wire.Parser(b"\x00\x21" + b"\x01" * 33)
        with self.assertRaises(ValueError):
            b = dns.rdtypes.util.Bitmap([])
            b.from_wire_parser(parser)

    def test_compressed_in_generic_is_bad(self):
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.MX, r"\# 4 000aC000")

    def test_rdataset_ttl_conversion(self):
        rds1 = dns.rdataset.from_text("in", "a", 300, "10.0.0.1")
        self.assertEqual(rds1.ttl, 300)
        rds2 = dns.rdataset.from_text("in", "a", "5m", "10.0.0.1")
        self.assertEqual(rds2.ttl, 300)
        with self.assertRaises(ValueError):
            dns.rdataset.from_text("in", "a", 1.6, "10.0.0.1")
        with self.assertRaises(dns.ttl.BadTTL):
            dns.rdataset.from_text("in", "a", "10.0.0.1", "10.0.0.2")

    def test_nsap_ptr_type(self):
        # The NSAP-PTR type is special because it contains a dash, which means
        # that its enum value is not the same as its string value.
        self.assertEqual(dns.rdatatype.from_text("NSAP-PTR"), dns.rdatatype.NSAP_PTR)
        self.assertEqual(
            dns.rdatatype.RdataType.make("NSAP-PTR"), dns.rdatatype.NSAP_PTR
        )

    def test_bad_DSYNC_text(self):
        bad_dsync = [
            "DSYNC CDS NOTIFY 5300 notify-endpoint.parent.net."
            "DSYNC CDS 256 5300 notify-endpoint.parent.net."
        ]
        for text in bad_dsync:
            with self.assertRaises(dns.exception.SyntaxError):
                dns.rdata.from_text("in", "dsync", text)


Rdata = dns.rdata.Rdata


class RdataConvertersTestCase(unittest.TestCase):
    def test_as_name(self):
        n = dns.name.from_text("hi")
        self.assertEqual(Rdata._as_name(n), n)
        self.assertEqual(Rdata._as_name("hi"), n)
        with self.assertRaises(ValueError):
            Rdata._as_name(100)

    def test_as_uint8(self):
        self.assertEqual(Rdata._as_uint8(0), 0)
        with self.assertRaises(ValueError):
            Rdata._as_uint8("hi")
        with self.assertRaises(ValueError):
            Rdata._as_uint8(-1)
        with self.assertRaises(ValueError):
            Rdata._as_uint8(256)

    def test_as_uint16(self):
        self.assertEqual(Rdata._as_uint16(0), 0)
        with self.assertRaises(ValueError):
            Rdata._as_uint16("hi")
        with self.assertRaises(ValueError):
            Rdata._as_uint16(-1)
        with self.assertRaises(ValueError):
            Rdata._as_uint16(65536)

    def test_as_uint32(self):
        self.assertEqual(Rdata._as_uint32(0), 0)
        with self.assertRaises(ValueError):
            Rdata._as_uint32("hi")
        with self.assertRaises(ValueError):
            Rdata._as_uint32(-1)
        with self.assertRaises(ValueError):
            Rdata._as_uint32(2**32)

    def test_as_uint48(self):
        self.assertEqual(Rdata._as_uint48(0), 0)
        with self.assertRaises(ValueError):
            Rdata._as_uint48("hi")
        with self.assertRaises(ValueError):
            Rdata._as_uint48(-1)
        with self.assertRaises(ValueError):
            Rdata._as_uint48(2**48)

    def test_as_int(self):
        self.assertEqual(Rdata._as_int(0, 0, 10), 0)
        with self.assertRaises(ValueError):
            Rdata._as_int("hi", 0, 10)
        with self.assertRaises(ValueError):
            Rdata._as_int(-1, 0, 10)
        with self.assertRaises(ValueError):
            Rdata._as_int(11, 0, 10)

    def test_as_bool(self):
        self.assertEqual(Rdata._as_bool(True), True)
        self.assertEqual(Rdata._as_bool(False), False)
        with self.assertRaises(ValueError):
            Rdata._as_bool("hi")

    def test_as_ttl(self):
        self.assertEqual(Rdata._as_ttl(300), 300)
        self.assertEqual(Rdata._as_ttl("5m"), 300)
        self.assertEqual(Rdata._as_ttl(dns.ttl.MAX_TTL), dns.ttl.MAX_TTL)
        with self.assertRaises(dns.ttl.BadTTL):
            Rdata._as_ttl("hi")
        with self.assertRaises(ValueError):
            Rdata._as_ttl(1.9)
        with self.assertRaises(ValueError):
            Rdata._as_ttl(dns.ttl.MAX_TTL + 1)


if __name__ == "__main__":
    unittest.main()
