# -*- coding: utf-8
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

import binascii
import io
import pathlib
import unittest

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.OPT
import dns.rdtypes.ANY.TSIG
import dns.rrset
import dns.tsig
import dns.tsigkeyring
import dns.update
import dns.xfr
import dns.zone
from tests.util import here

query_text = """id 1234
opcode QUERY
rcode NOERROR
flags RD
edns 0
eflags DO
payload 4096
;QUESTION
wwww.dnspython.org. IN A
;ANSWER
;AUTHORITY
;ADDITIONAL"""

goodhex = (
    b"04d201000001000000000001047777777709646e73707974686f6e"
    b"036f726700000100010000291000000080000000"
)

goodwire = binascii.unhexlify(goodhex)

answer_text = """id 1234
opcode QUERY
rcode NOERROR
flags QR AA RD
;QUESTION
dnspython.org. IN SOA
;ANSWER
dnspython.org. 3600 IN SOA woof.dnspython.org. hostmaster.dnspython.org. 2003052700 3600 1800 604800 3600
;AUTHORITY
dnspython.org. 3600 IN NS ns1.staff.nominum.org.
dnspython.org. 3600 IN NS ns2.staff.nominum.org.
dnspython.org. 3600 IN NS woof.play-bow.org.
;ADDITIONAL
woof.play-bow.org. 3600 IN A 204.152.186.150
"""

goodhex2 = (
    "04d2 8500 0001 0001 0003 0001"
    "09646e73707974686f6e036f726700 0006 0001"
    "c00c 0006 0001 00000e10 0028 "
    "04776f6f66c00c 0a686f73746d6173746572c00c"
    "7764289c 00000e10 00000708 00093a80 00000e10"
    "c00c 0002 0001 00000e10 0014"
    "036e7331057374616666076e6f6d696e756dc016"
    "c00c 0002 0001 00000e10 0006 036e7332c063"
    "c00c 0002 0001 00000e10 0010 04776f6f6608706c61792d626f77c016"
    "c091 0001 0001 00000e10 0004 cc98ba96"
)

answer_text_ttls = """id 1234
opcode QUERY
rcode NOERROR
flags QR AA RD
;QUESTION
dnspython.org. IN SOA
;ANSWER
dnspython.org. 3600 IN SOA woof.dnspython.org. hostmaster.dnspython.org. 2003052700 3600 1800 604800 3600
;AUTHORITY
dnspython.org. 1h IN NS ns1.staff.nominum.org.
dnspython.org. 3600s IN NS ns2.staff.nominum.org.
dnspython.org. 60m IN NS woof.play-bow.org.
;ADDITIONAL
woof.play-bow.org. 3600 IN A 204.152.186.150
"""


goodwire2 = binascii.unhexlify(goodhex2.replace(" ", "").encode())

query_text_2 = """id 1234
opcode QUERY
rcode 4095
flags RD
edns 0
eflags DO
payload 4096
;QUESTION
wwww.dnspython.org. IN A
;ANSWER
;AUTHORITY
;ADDITIONAL"""

goodhex3 = (
    b"04d2010f0001000000000001047777777709646e73707974686f6e"
    b"036f726700000100010000291000ff0080000000"
)

goodwire3 = binascii.unhexlify(goodhex3)

idna_text = """id 1234
opcode QUERY
rcode NOERROR
flags QR AA RD
;QUESTION
Königsgäßchen. IN NS
;ANSWER
Königsgäßchen. 3600 IN NS Königsgäßchen.
"""


class MessageTestCase(unittest.TestCase):
    def test_class(self):
        m = dns.message.from_text(query_text)
        self.assertTrue(isinstance(m, dns.message.QueryMessage))

    def test_comparison_eq1(self):
        q1 = dns.message.from_text(query_text)
        q2 = dns.message.from_text(query_text)
        self.assertEqual(q1, q2)

    def test_comparison_ne1(self):
        q1 = dns.message.from_text(query_text)
        q2 = dns.message.from_text(query_text)
        q2.id = 10
        self.assertNotEqual(q1, q2)

    def test_comparison_ne2(self):
        q1 = dns.message.from_text(query_text)
        q2 = dns.message.from_text(query_text)
        q2.question = []
        self.assertNotEqual(q1, q2)

    def test_comparison_ne3(self):
        q1 = dns.message.from_text(query_text)
        self.assertNotEqual(q1, 1)

    def test_EDNS_to_wire1(self):
        q = dns.message.from_text(query_text)
        w = q.to_wire()
        self.assertEqual(w, goodwire)

    def test_EDNS_from_wire1(self):
        m = dns.message.from_wire(goodwire)
        self.assertEqual(str(m), query_text)

    def test_EDNS_to_wire2(self):
        q = dns.message.from_text(query_text_2)
        w = q.to_wire()
        self.assertEqual(w, goodwire3)

    def test_EDNS_from_wire2(self):
        m = dns.message.from_wire(goodwire3)
        self.assertEqual(str(m), query_text_2)

    def test_EDNS_options_wire(self):
        m = dns.message.make_query("foo", "A")
        opt = dns.edns.GenericOption(3, b"data")
        m.use_edns(options=[opt])
        m2 = dns.message.from_wire(m.to_wire())
        self.assertEqual(m2.edns, 0)
        self.assertEqual(len(m2.options), 1)
        self.assertEqual(m2.options[0], opt)

    def test_keeping_wire(self):
        m = dns.message.from_wire(goodwire)
        self.assertEqual(m.wire, goodwire)
        m = dns.message.make_query("example", "A")
        self.assertEqual(m.wire, None)

    def test_recording_wire(self):
        m = dns.message.from_wire(goodwire)
        self.assertEqual(m.wire, goodwire)
        m.wire = None
        wire = m.to_wire()
        self.assertEqual(wire, goodwire)
        self.assertEqual(m.wire, goodwire)

    def test_TooBig(self):
        def bad():
            q = dns.message.from_text(query_text)
            for i in range(0, 25):
                rrset = dns.rrset.from_text(
                    "foo%d." % i,
                    3600,
                    dns.rdataclass.IN,
                    dns.rdatatype.A,
                    "10.0.0.%d" % i,
                )
                q.additional.append(rrset)
            q.to_wire(max_size=512)

        self.assertRaises(dns.exception.TooBig, bad)

    def test_answer1(self):
        a = dns.message.from_text(answer_text)
        wire = a.to_wire(want_shuffle=False)
        self.assertEqual(wire, goodwire2)

    def test_answer_with_ttl_variations(self):
        a = dns.message.from_text(answer_text_ttls)
        wire = a.to_wire(want_shuffle=False)
        self.assertEqual(wire, goodwire2)

    def test_TrailingJunk(self):
        def bad():
            badwire = goodwire + b"\x00"
            dns.message.from_wire(badwire)

        self.assertRaises(dns.message.TrailingJunk, bad)

    def test_pointer_does_not_hide_the_following_rr(self):
        # The answer owner name is a pointer to offset 18, the low byte of
        # QCLASS.  The labels found there run over the pointer and the
        # A 1.2.3.4 record after it, up to a zero byte that is followed by
        # an A 6.6.6.6 record.  The true record after the pointer is 1.2.3.4.
        # We should get a FORMERR when we try to go above the pointer
        # we are following.
        badwire = (
            bytes.fromhex("123481800001000100000000")
            + b"\x01a\x00\x00\x01\x00\x01"
            + b"\xc0\x12"
            + bytes.fromhex("000100010000012c000401020304")
            + b"ZZZZ\x00"
            + bytes.fromhex("000100010000012c000406060606")
        )
        with self.assertRaises(dns.exception.FormError):
            dns.message.from_wire(badwire)

    def test_ShortHeader(self):
        def bad():
            badwire = b"\x00" * 11
            dns.message.from_wire(badwire)

        self.assertRaises(dns.message.ShortHeader, bad)

    def test_RespondingToResponse(self):
        def bad():
            q = dns.message.make_query("foo", "A")
            r1 = dns.message.make_response(q)
            dns.message.make_response(r1)

        self.assertRaises(dns.exception.FormError, bad)

    def test_RespondingToEDNSRequestAndSettingRA(self):
        q = dns.message.make_query("foo", "A", use_edns=0)
        r = dns.message.make_response(q, True)
        self.assertTrue(r.flags & dns.flags.RA != 0)
        self.assertEqual(r.edns, 0)

    def _make_copy_query(self):
        q = dns.message.make_query("foo", "A")
        # These are nonsensical, but all we care about is they get copied.
        q.answer.append(dns.rrset.from_text("foo", 300, "IN", "A", "10.0.0.1"))
        q.authority.append(dns.rrset.from_text("foo2", 300, "IN", "A", "10.0.0.2"))
        q.additional.append(dns.rrset.from_text("foo3", 300, "IN", "A", "10.0.0.3"))
        return q

    def test_MakeResponseCopyNothing(self):
        q = self._make_copy_query()
        r = dns.message.make_response(q, copy_mode=dns.message.CopyMode.NOTHING)
        self.assertEqual(len(r.question), 0)
        self.assertEqual(len(r.answer), 0)
        self.assertEqual(len(r.authority), 0)
        self.assertEqual(len(r.additional), 0)

    def test_MakeResponseCopyDefault(self):
        q = self._make_copy_query()
        r = dns.message.make_response(q)
        self.assertTrue(len(r.question) == 1 and q.question[0] == r.question[0])
        self.assertEqual(len(r.answer), 0)
        self.assertEqual(len(r.authority), 0)
        self.assertEqual(len(r.additional), 0)

    def test_MakeResponseCopyQuestion(self):
        q = self._make_copy_query()
        r = dns.message.make_response(q, copy_mode=dns.message.CopyMode.QUESTION)
        self.assertTrue(len(r.question) == 1 and q.question[0] == r.question[0])
        self.assertEqual(len(r.answer), 0)
        self.assertEqual(len(r.authority), 0)
        self.assertEqual(len(r.additional), 0)

    def test_MakeResponseCopyEverything(self):
        q = self._make_copy_query()
        r = dns.message.make_response(q, copy_mode=dns.message.CopyMode.EVERYTHING)
        self.assertTrue(len(r.question) == 1 and q.question == r.question)
        self.assertTrue(len(r.answer) == 1 and q.answer == r.answer)
        self.assertTrue(len(r.authority) == 1 and q.authority == r.authority)
        self.assertTrue(len(r.additional) == 1 and q.additional == r.additional)

    def test_MakeResponseCopiesCD(self):
        q = dns.message.make_query("foo", "A", flags=dns.flags.RD | dns.flags.CD)
        r = dns.message.make_response(q)
        self.assertTrue(r.flags & dns.flags.CD != 0)
        self.assertTrue(r.flags & dns.flags.RD != 0)
        self.assertTrue(r.flags & dns.flags.QR != 0)
        # The AD bit is the name server's to set, so it is not copied.
        q = dns.message.make_query("foo", "A", flags=dns.flags.AD | dns.flags.CD)
        r = dns.message.make_response(q)
        self.assertTrue(r.flags & dns.flags.CD != 0)
        self.assertTrue(r.flags & dns.flags.AD == 0)

    def test_ExtendedRcodeSetting(self):
        m = dns.message.make_query("foo", "A")
        m.set_rcode(4095)
        self.assertEqual(m.rcode(), 4095)
        self.assertEqual(m.edns, 0)
        m.set_rcode(2)
        self.assertEqual(m.rcode(), 2)

    def test_EDNSVersionCoherence(self):
        m = dns.message.make_query("foo", "A")
        m.use_edns(1)
        self.assertEqual((m.ednsflags >> 16) & 0xFF, 1)

    def test_EDNSVersionCoherenceWithDNSSEC(self):
        m = dns.message.make_query("foo", "A")
        m.use_edns(1)
        m.want_dnssec(True)
        self.assertEqual((m.ednsflags >> 16) & 0xFF, 1)

    def test_EDNSVersionCoherenceWithoutDNSSEC(self):
        m = dns.message.make_query("foo", "A")
        m.use_edns(1)
        m.want_dnssec(False)
        self.assertEqual((m.ednsflags >> 16) & 0xFF, 1)

    def test_SettingNoEDNSOptionsImpliesNoEDNS(self):
        m = dns.message.make_query("foo", "A")
        self.assertEqual(m.edns, -1)

    def test_SettingEDNSFlagsImpliesEDNS(self):
        m = dns.message.make_query("foo", "A", ednsflags=dns.flags.DO)
        self.assertEqual(m.edns, 0)

    def test_SettingEDNSPayloadImpliesEDNS(self):
        m = dns.message.make_query("foo", "A", payload=4096)
        self.assertEqual(m.edns, 0)

    def test_SettingEDNSRequestPayloadImpliesEDNS(self):
        m = dns.message.make_query("foo", "A", request_payload=4096)
        self.assertEqual(m.edns, 0)

    def test_SettingOptionsImpliesEDNS(self):
        m = dns.message.make_query("foo", "A", options=[])
        self.assertEqual(m.edns, 0)

    def test_FindRRset(self):
        a = dns.message.from_text(answer_text)
        n = dns.name.from_text("dnspython.org.")
        rrs1 = a.find_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        rrs2 = a.find_rrset(dns.message.ANSWER, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        self.assertEqual(rrs1, rrs2)

    def test_FindRRsetUnindexed(self):
        a = dns.message.from_text(answer_text)
        a.index = None
        n = dns.name.from_text("dnspython.org.")
        rrs1 = a.find_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        rrs2 = a.find_rrset(dns.message.ANSWER, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        self.assertEqual(rrs1, rrs2)

    def test_GetRRset(self):
        a = dns.message.from_text(answer_text)
        a.index = None
        n = dns.name.from_text("dnspython.org.")
        rrs1 = a.get_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        rrs2 = a.get_rrset(dns.message.ANSWER, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        self.assertEqual(rrs1, rrs2)

    def test_GetNonexistentRRset(self):
        a = dns.message.from_text(answer_text)
        a.index = None
        n = dns.name.from_text("dnspython.org.")
        rrs1 = a.get_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.TXT)
        rrs2 = a.get_rrset(dns.message.ANSWER, n, dns.rdataclass.IN, dns.rdatatype.TXT)
        self.assertTrue(rrs1 is None)
        self.assertEqual(rrs1, rrs2)

    def test_GetRRsetStrings(self):
        a = dns.message.from_text(answer_text)
        a.index = None
        n = dns.name.from_text("dnspython.org.")
        rrs1 = a.get_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        rrs2 = a.get_rrset("ANSWER", "dnspython.org.", "IN", "SOA")
        self.assertEqual(rrs1, rrs2)

    def test_RemoveRRset(self):
        a = dns.message.from_text(answer_text)
        n = dns.name.from_text("dnspython.org.")
        rrs = a.find_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        lrrs = a.remove_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        self.assertEqual(len(lrrs), 1)
        self.assertEqual(rrs, lrrs[0])

    def test_RemoveRRsetUnindexed(self):
        a = dns.message.from_text(answer_text)
        a.index = None
        n = dns.name.from_text("dnspython.org.")
        rrs = a.find_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        lrrs = a.remove_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.SOA)
        self.assertEqual(len(lrrs), 1)
        self.assertEqual(rrs, lrrs[0])

    def test_RemoveNonexistentRRset(self):
        a = dns.message.from_text(answer_text)
        a.index = None
        n = dns.name.from_text("dnspython.org.")
        lrrs = a.remove_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.TXT)
        grrs = a.get_rrset(a.answer, n, dns.rdataclass.IN, dns.rdatatype.TXT)
        self.assertEqual(len(lrrs), 0)
        self.assertEqual(grrs, None)

    def test_OneRRPerRRsetAndIndexing(self):
        a = dns.message.from_text(answer_text)
        self.assertIsNotNone(a.index)
        a = dns.message.from_text(answer_text, one_rr_per_rrset=True)
        self.assertIsNone(a.index)
        a = dns.message.from_wire(goodwire2)
        self.assertIsNotNone(a.index)
        a = dns.message.from_wire(goodwire2, one_rr_per_rrset=True)
        self.assertIsNone(a.index)

    def test_CleanTruncated(self):
        def bad():
            a = dns.message.from_text(answer_text)
            a.flags |= dns.flags.TC
            wire = a.to_wire(want_shuffle=False)
            dns.message.from_wire(wire, raise_on_truncation=True)

        self.assertRaises(dns.message.Truncated, bad)

    def test_MessyTruncated(self):
        def bad():
            a = dns.message.from_text(answer_text)
            a.flags |= dns.flags.TC
            wire = a.to_wire(want_shuffle=False)
            dns.message.from_wire(wire[:-3], raise_on_truncation=True)

        self.assertRaises(dns.message.Truncated, bad)

    def test_IDNA_2003(self):
        a = dns.message.from_text(idna_text, idna_codec=dns.name.IDNA_2003)
        rrs = dns.rrset.from_text_list(
            "xn--knigsgsschen-lcb0w.",
            30,
            "in",
            "ns",
            ["xn--knigsgsschen-lcb0w."],
            idna_codec=dns.name.IDNA_2003,
        )
        self.assertEqual(a.answer[0], rrs)

    @unittest.skipUnless(
        dns.name.have_idna_2008, "Python idna cannot be imported; no IDNA2008"
    )
    def test_IDNA_2008(self):
        a = dns.message.from_text(idna_text, idna_codec=dns.name.IDNA_2008)
        rrs = dns.rrset.from_text_list(
            "xn--knigsgchen-b4a3dun.",
            30,
            "in",
            "ns",
            ["xn--knigsgchen-b4a3dun."],
            idna_codec=dns.name.IDNA_2008,
        )
        self.assertEqual(a.answer[0], rrs)

    def test_bad_section_number(self):
        m = dns.message.make_query("foo", "A")
        self.assertRaises(ValueError, lambda: m.section_number(123))

    def test_section_from_number(self):
        m = dns.message.make_query("foo", "A")
        self.assertEqual(m.section_from_number(dns.message.QUESTION), m.question)
        self.assertEqual(m.section_from_number(dns.message.ANSWER), m.answer)
        self.assertEqual(m.section_from_number(dns.message.AUTHORITY), m.authority)
        self.assertEqual(m.section_from_number(dns.message.ADDITIONAL), m.additional)
        self.assertRaises(ValueError, lambda: m.section_from_number(999))

    def test_wanting_EDNS_true_is_EDNS0(self):
        m = dns.message.make_query("foo", "A")
        self.assertEqual(m.edns, -1)
        m.use_edns(True)
        self.assertEqual(m.edns, 0)

    def test_wanting_DNSSEC_turns_on_EDNS(self):
        m = dns.message.make_query("foo", "A")
        self.assertEqual(m.edns, -1)
        m.want_dnssec()
        self.assertEqual(m.edns, 0)
        self.assertTrue(m.ednsflags & dns.flags.DO)

    def test_EDNS_default_payload_is_1232(self):
        m = dns.message.make_query("foo", "A")
        m.use_edns()
        self.assertEqual(m.payload, dns.message.DEFAULT_EDNS_PAYLOAD)

    def test_from_file(self):
        m = dns.message.from_file(here("query"))
        expected = dns.message.from_text(query_text)
        self.assertEqual(m, expected)

    def test_from_file_with_path(self):
        m = dns.message.from_file(pathlib.Path(here("query")))
        expected = dns.message.from_text(query_text)
        self.assertEqual(m, expected)

    def test_explicit_header_comment(self):
        m = dns.message.from_text(";HEADER\n" + query_text)
        expected = dns.message.from_text(query_text)
        self.assertEqual(m, expected)

    def test_repr(self):
        q = dns.message.from_text(query_text)
        self.assertEqual(repr(q), "<DNS message, ID 1234>")

    def test_non_question_setters(self):
        rrset = dns.rrset.from_text("foo", 300, "in", "a", "10.0.0.1")
        q = dns.message.QueryMessage(id=1)
        q.answer = [rrset]
        self.assertEqual(q.sections[1], [rrset])
        self.assertEqual(q.sections[2], [])
        self.assertEqual(q.sections[3], [])
        q.authority = [rrset]
        self.assertEqual(q.sections[2], [rrset])
        self.assertEqual(q.sections[3], [])
        q.additional = [rrset]
        self.assertEqual(q.sections[3], [rrset])

    def test_is_a_response_empty_question(self):
        q = dns.message.make_query("www.dnspython.org.", "a")
        r = dns.message.make_response(q)
        r.question = []
        r.set_rcode(dns.rcode.FORMERR)
        self.assertTrue(q.is_response(r))

    def test_xfr_continuation_empty_question(self):
        for rdtype in ("AXFR", "IXFR"):
            q = dns.message.make_query("example.", rdtype)
            r = dns.message.make_response(q)
            r.question = []
            self.assertFalse(q.is_response(r))
            self.assertTrue(q.is_response(r, xfr_continuation=True))
            r.flags &= ~dns.flags.QR
            self.assertFalse(q.is_response(r, xfr_continuation=True))
        # Only an empty question is allowed, not a different one.
        q = dns.message.make_query("example.", "AXFR")
        r = dns.message.make_response(dns.message.make_query("other.", "AXFR"))
        r.id = q.id
        self.assertFalse(q.is_response(r, xfr_continuation=True))
        # Not an xfr query, so no effect.
        q = dns.message.make_query("example.", "A")
        r = dns.message.make_response(q)
        r.question = []
        self.assertFalse(q.is_response(r, xfr_continuation=True))

    def test_not_a_response(self):
        q = dns.message.QueryMessage(id=1)
        self.assertFalse(q.is_response(q))
        r = dns.message.QueryMessage(id=2)
        r.flags = dns.flags.QR
        self.assertFalse(q.is_response(r))
        r = dns.update.UpdateMessage(id=1)
        self.assertFalse(q.is_response(r))
        q1 = dns.message.make_query("www.dnspython.org.", "a")
        q2 = dns.message.make_query("www.google.com.", "a")
        # Give them the same id, as we want to test if responses for
        # differing questions are rejected.
        q1.id = 1
        q2.id = 1
        r = dns.message.make_response(q2)
        self.assertFalse(q1.is_response(r))
        # Now set rcode to FORMERR and check again.  It should still
        # not be a response as we check the question section for FORMERR
        # if it is present.
        r.set_rcode(dns.rcode.FORMERR)
        self.assertFalse(q1.is_response(r))
        # Test the other case of differing questions, where there is
        # something in the response's question section that is not in
        # the question's.  We have to do multiple questions to test
        # this :)
        r = dns.message.make_query("www.dnspython.org.", "a")
        r.flags |= dns.flags.QR
        r.id = 1
        r.find_rrset(
            r.question,
            dns.name.from_text("example"),
            dns.rdataclass.IN,
            dns.rdatatype.A,
            create=True,
            force_unique=True,
        )
        self.assertFalse(q1.is_response(r))

    def test_more_not_equal_cases(self):
        q1 = dns.message.make_query("www.dnspython.org.", "a")
        q2 = dns.message.make_query("www.dnspython.org.", "a")
        # ensure ids are same
        q1.id = 1
        q2.id = 1
        # and flags are different
        q2.flags |= dns.flags.QR
        self.assertFalse(q1 == q2)
        q2.flags = q1.flags
        q2.find_rrset(
            q2.question,
            dns.name.from_text("example"),
            dns.rdataclass.IN,
            dns.rdatatype.A,
            create=True,
            force_unique=True,
        )
        self.assertFalse(q1 == q2)

    def test_edns_properties(self):
        q = dns.message.make_query("www.dnspython.org.", "a")
        self.assertEqual(q.edns, -1)
        self.assertEqual(q.payload, 0)
        self.assertEqual(q.options, ())
        q = dns.message.make_query("www.dnspython.org.", "a", use_edns=0, payload=4096)
        self.assertEqual(q.edns, 0)
        self.assertEqual(q.payload, 4096)
        self.assertEqual(q.options, ())

    def test_setting_id(self):
        q = dns.message.make_query("www.dnspython.org.", "a", id=12345)
        self.assertEqual(q.id, 12345)

    def test_setting_flags(self):
        q = dns.message.make_query(
            "www.dnspython.org.", "a", flags=dns.flags.RD | dns.flags.CD
        )
        self.assertEqual(q.flags, dns.flags.RD | dns.flags.CD)
        self.assertEqual(q.flags, 0x0110)

    def test_generic_message_class(self):
        q1 = dns.message.Message(id=1)
        q1.set_opcode(dns.opcode.NOTIFY)
        q1.flags |= dns.flags.AA
        q1.find_rrset(
            q1.question,
            dns.name.from_text("example"),
            dns.rdataclass.IN,
            dns.rdatatype.SOA,
            create=True,
            force_unique=True,
        )
        w = q1.to_wire()
        q2 = dns.message.from_wire(w)
        self.assertTrue(isinstance(q2, dns.message.Message))
        self.assertFalse(isinstance(q2, dns.message.QueryMessage))
        self.assertFalse(isinstance(q2, dns.update.UpdateMessage))
        self.assertEqual(q1, q2)

    def test_truncated_exception_message(self):
        q = dns.message.Message(id=1)
        q.flags |= dns.flags.TC
        te = dns.message.Truncated(message=q)
        self.assertEqual(te.message(), q)

    def test_bad_opt(self):
        # Not in additional
        q = dns.message.Message(id=1)
        opt = dns.rdtypes.ANY.OPT.OPT(1200, dns.rdatatype.OPT, ())
        rrs = dns.rrset.from_rdata(dns.name.root, 0, opt)
        q.answer.append(rrs)
        wire = q.to_wire()
        with self.assertRaises(dns.message.BadEDNS):
            dns.message.from_wire(wire)
        # Owner name not root name
        q = dns.message.Message(id=1)
        rrs = dns.rrset.from_rdata("foo.", 0, opt)
        q.additional.append(rrs)
        wire = q.to_wire()
        with self.assertRaises(dns.message.BadEDNS):
            dns.message.from_wire(wire)
        # Multiple opts
        q = dns.message.Message(id=1)
        rrs = dns.rrset.from_rdata(dns.name.root, 0, opt)
        q.additional.append(rrs)
        q.additional.append(rrs)
        wire = q.to_wire()
        with self.assertRaises(dns.message.BadEDNS):
            dns.message.from_wire(wire)

    def test_opt_with_root_origin(self):
        # RFC 6891 section 6.1.2: an OPT record's owner name is always the root
        # domain and must not be relativized against origin=dns.name.root.
        nsid = dns.edns.NSIDOption(b"root")
        q = dns.message.make_query("www.example.", "A", use_edns=0, options=[nsid])
        wire = q.to_wire()
        m = dns.message.from_wire(wire, origin=dns.name.root)
        self.assertEqual(m.edns, 0)
        self.assertIsNotNone(m.opt)
        self.assertEqual(m.opt.name, dns.name.root)
        self.assertEqual(list(m.options), [nsid])
        self.assertEqual(m.question[0].name, dns.name.from_text("www.example", None))
        # The OPT RRset keeps an absolute owner name, so serializing it without
        # an origin succeeds and round-trips cleanly.
        m.opt.to_wire(io.BytesIO())
        m2 = dns.message.from_wire(m.to_wire())
        self.assertEqual(m2.edns, 0)
        self.assertEqual(m2.opt.name, dns.name.root)
        self.assertEqual(list(m2.options), [nsid])

        # A malformed OPT record with a non-root owner name is still rejected.
        bad = dns.message.Message(id=1)
        opt = dns.rdtypes.ANY.OPT.OPT(1200, dns.rdatatype.OPT, ())
        bad.additional.append(dns.rrset.from_rdata("foo.", 0, opt))
        with self.assertRaises(dns.message.BadEDNS):
            dns.message.from_wire(bad.to_wire(), origin=dns.name.root)

        # Relativized root-zone AXFR response carrying an EDNS0 OPT record.
        zone = dns.zone.Zone(dns.name.root, relativize=True)
        xfr_q, _ = dns.xfr.make_query(zone, serial=None, use_edns=0)
        xfr_r = dns.message.make_response(xfr_q)
        soa = dns.rrset.from_text(".", 86400, "IN", "SOA", "ns. . 1 3600 600 86400 300")
        ns = dns.rrset.from_text(".", 86400, "IN", "NS", "ns.")
        xfr_r.answer.extend([soa, ns, soa])
        parsed = dns.message.from_wire(
            xfr_r.to_wire(), xfr=True, origin=zone.from_wire_origin()
        )
        self.assertEqual(parsed.edns, 0)
        self.assertIsNotNone(parsed.opt)
        self.assertEqual(parsed.opt.name, dns.name.root)
        self.assertTrue(xfr_q.is_response(parsed))
        with dns.xfr.Inbound(zone) as inbound:
            self.assertTrue(inbound.process_message(parsed))
        self.assertEqual(zone.get_soa().serial, 1)

    def test_bad_tsig(self):
        keyname = dns.name.from_text("key.")
        # Not in additional
        q = dns.message.Message(id=1)
        tsig = dns.rdtypes.ANY.TSIG.TSIG(
            dns.rdataclass.ANY,
            dns.rdatatype.TSIG,
            dns.tsig.HMAC_SHA256,
            0,
            300,
            b"1234",
            0,
            0,
            b"",
        )
        rrs = dns.rrset.from_rdata(keyname, 0, tsig)
        q.answer.append(rrs)
        wire = q.to_wire()
        with self.assertRaises(dns.message.BadTSIG):
            dns.message.from_wire(wire)
        # Multiple tsigs
        q = dns.message.Message(id=1)
        q.additional.append(rrs)
        q.additional.append(rrs)
        wire = q.to_wire()
        with self.assertRaises(dns.message.BadTSIG):
            dns.message.from_wire(wire)
        # Class not ANY
        tsig = dns.rdtypes.ANY.TSIG.TSIG(
            dns.rdataclass.IN,
            dns.rdatatype.TSIG,
            dns.tsig.HMAC_SHA256,
            0,
            300,
            b"1234",
            0,
            0,
            b"",
        )
        rrs = dns.rrset.from_rdata(keyname, 0, tsig)
        wire = q.to_wire()
        with self.assertRaises(dns.message.BadTSIG):
            dns.message.from_wire(wire)

    def test_read_no_content_message(self):
        m = dns.message.from_text(";comment")
        self.assertIsInstance(m, dns.message.QueryMessage)

    def test_eflags_turns_on_edns(self):
        m = dns.message.from_text("eflags DO")
        self.assertIsInstance(m, dns.message.QueryMessage)
        self.assertEqual(m.edns, 0)

    def test_payload_turns_on_edns(self):
        m = dns.message.from_text("payload 1200")
        self.assertIsInstance(m, dns.message.QueryMessage)
        self.assertEqual(m.payload, 1200)

    def test_bogus_header(self):
        with self.assertRaises(dns.message.UnknownHeaderField):
            dns.message.from_text("bogus foo")

    def test_option_header_round_trip(self):
        options = [
            dns.edns.ECSOption("192.0.2.0", 24),
            dns.edns.EDEOption(17, "blocked; (x)"),
            dns.edns.NSIDOption(b"testing"),
            dns.edns.GenericOption(65001, b"\x00\xff"),
        ]
        q = dns.message.make_query(
            "example.com", "A", use_edns=0, options=options, payload=1232
        )
        text = q.to_text()
        m = dns.message.from_text(text)
        self.assertEqual(m.to_text(), text)
        self.assertEqual(list(m.options), options)

    def test_option_header_turns_on_edns(self):
        m = dns.message.from_text(
            "option ECS 192.0.2.0/24 scope/0\n" ";QUESTION\n" "example.com. IN A\n"
        )
        self.assertEqual(m.edns, 0)
        self.assertEqual(list(m.options), [dns.edns.ECSOption("192.0.2.0", 24)])

    def test_bogus_option_header(self):
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("option BOGUS 1\n")

    def test_question_only(self):
        m = dns.message.from_text(answer_text)
        w = m.to_wire()
        r = dns.message.from_wire(w, question_only=True)
        self.assertEqual(r.id, m.id)
        self.assertEqual(r.question[0], m.question[0])
        self.assertEqual(len(r.answer), 0)
        self.assertEqual(len(r.authority), 0)
        self.assertEqual(len(r.additional), 0)

    def test_bad_resolve_chaining(self):
        r = dns.message.make_query("www.dnspython.org.", "a")
        with self.assertRaises(dns.message.NotQueryResponse):
            r.resolve_chaining()
        r.flags |= dns.flags.QR
        r.id = 1
        r.find_rrset(
            r.question,
            dns.name.from_text("example"),
            dns.rdataclass.IN,
            dns.rdatatype.A,
            create=True,
            force_unique=True,
        )
        with self.assertRaises(dns.exception.FormError):
            r.resolve_chaining()

    def test_resolve_chaining_no_infinite_loop(self):
        r = dns.message.from_text("""id 1
flags QR
;QUESTION
www.example. IN CNAME
;AUTHORITY
example. 300 IN SOA . . 1 2 3 4 5
""")
        # passing is not going into an infinite loop in this call
        result = r.resolve_chaining()
        self.assertEqual(result.canonical_name, dns.name.from_text("www.example."))
        self.assertEqual(result.minimum_ttl, 5)
        self.assertIsNone(result.answer)

    def test_resolve_chaining_negative_without_soa(self):
        # With no SOA there is no negative TTL, so a short default is used
        # instead of the initial maximum.
        r = dns.message.from_text("""id 1
flags QR
rcode NXDOMAIN
;QUESTION
www.example. IN A
""")
        result = r.resolve_chaining()
        self.assertIsNone(result.answer)
        self.assertEqual(result.minimum_ttl, dns.message.NEGATIVE_TTL_WITHOUT_SOA)
        self.assertEqual(result.minimum_ttl, 300)
        # NODATA after a CNAME, with no SOA for the canonical name.
        r = dns.message.from_text("""id 1
flags QR
;QUESTION
www.example. IN A
;ANSWER
www.example. 600 IN CNAME www2.example.
""")
        result = r.resolve_chaining()
        self.assertIsNone(result.answer)
        self.assertEqual(result.canonical_name, dns.name.from_text("www2.example."))
        self.assertEqual(result.minimum_ttl, 300)
        # A smaller CNAME TTL still wins.
        r = dns.message.from_text("""id 1
flags QR
;QUESTION
www.example. IN A
;ANSWER
www.example. 60 IN CNAME www2.example.
""")
        result = r.resolve_chaining()
        self.assertIsNone(result.answer)
        self.assertEqual(result.minimum_ttl, 60)

    def test_bad_text_questions(self):
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("""id 1
;QUESTION
example.
""")
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("""id 1
;QUESTION
example. IN
""")
        with self.assertRaises(dns.rdatatype.UnknownRdatatype):
            dns.message.from_text("""id 1
;QUESTION
example. INA
""")
        with self.assertRaises(dns.rdatatype.UnknownRdatatype):
            dns.message.from_text("""id 1
;QUESTION
example. IN BOGUS
""")

    def test_bad_text_rrs(self):
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("""id 1
flags QR
;QUESTION
example. IN A
;ANSWER
example.
""")
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("""id 1
flags QR
;QUESTION
example. IN A
;ANSWER
example. IN
""")
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("""id 1
flags QR
;QUESTION
example. IN A
;ANSWER
example. 300
""")
        with self.assertRaises(dns.rdatatype.UnknownRdatatype):
            dns.message.from_text("""id 1
flags QR
;QUESTION
example. IN A
;ANSWER
example. 30a IN A
""")
        with self.assertRaises(dns.rdatatype.UnknownRdatatype):
            dns.message.from_text("""id 1
flags QR
;QUESTION
example. IN A
;ANSWER
example. 300 INA A
""")
        with self.assertRaises(dns.exception.UnexpectedEnd):
            dns.message.from_text("""id 1
flags QR
;QUESTION
example. IN A
;ANSWER
example. 300 IN A
""")
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("""id 1
flags QR
opcode UPDATE
;ZONE
example. IN SOA
;UPDATE
example. 300 IN A
""")
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("""id 1
flags QR
opcode UPDATE
;ZONE
example. IN SOA
;UPDATE
example. 300 NONE A
""")
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("""id 1
flags QR
opcode UPDATE
;ZONE
example. IN SOA
;PREREQ
example. 300 NONE A 10.0.0.1
""")
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("""id 1
flags QR
;ANSWER
            300 IN A 10.0.0.1
""")
        with self.assertRaises(dns.exception.SyntaxError):
            dns.message.from_text("""id 1
flags QR
;QUESTION
            IN SOA
""")

    def test_from_wire_makes_Flag(self):
        m = dns.message.from_wire(goodwire)
        self.assertIsInstance(m.flags, dns.flags.Flag)
        self.assertEqual(m.flags, dns.flags.Flag.RD)

    def test_continue_on_error(self):
        good_message = dns.message.from_text("""id 1234
opcode QUERY
rcode NOERROR
flags QR AA RD
;QUESTION
www.dnspython.org. IN SOA
;ANSWER
www.dnspython.org. 300 IN SOA . . 1 2 3 4 4294967295
www.dnspython.org. 300 IN A 1.2.3.4
www.dnspython.org. 300 IN AAAA ::1
""")
        wire = good_message.to_wire()
        # change ANCOUNT to 255
        bad_wire = wire[:6] + b"\x00\xff" + wire[8:]
        # change AAAA into rdata with rdlen 0
        bad_wire = bad_wire[:-18] + b"\x00" * 2
        m = dns.message.from_wire(bad_wire, continue_on_error=True)
        self.assertEqual(len(m.errors), 2)
        print(m.errors)
        self.assertEqual(str(m.errors[0].exception), "IPv6 addresses are 16 bytes long")
        self.assertEqual(str(m.errors[1].exception), "DNS message is malformed.")
        expected_message = dns.message.from_text("""id 1234
opcode QUERY
rcode NOERROR
flags QR AA RD
;QUESTION
www.dnspython.org. IN SOA
;ANSWER
www.dnspython.org. 300 IN SOA . . 1 2 3 4 4294967295
www.dnspython.org. 300 IN A 1.2.3.4
""")
        self.assertEqual(m, expected_message)

    def test_padding_basic(self):
        q = dns.message.make_query("www.example", "a", use_edns=0, pad=0)
        w = q.to_wire()
        self.assertEqual(len(w), 40)
        q = dns.message.make_query("www.example", "a", use_edns=0, pad=128)
        w = q.to_wire()
        self.assertEqual(len(w), 128)
        q2 = dns.message.from_wire(w)
        self.assertEqual(q, q2)

    def test_padding_various(self):
        q = dns.message.make_query("www.example", "a", use_edns=0, pad=1)
        w = q.to_wire()
        self.assertEqual(len(w), 44)
        q = dns.message.make_query("www.example", "a", use_edns=0, pad=2)
        w = q.to_wire()
        self.assertEqual(len(w), 44)
        q = dns.message.make_query("www.example", "a", use_edns=0, pad=3)
        w = q.to_wire()
        self.assertEqual(len(w), 45)
        q = dns.message.make_query("www.example", "a", use_edns=0, pad=44)
        w = q.to_wire()
        self.assertEqual(len(w), 44)
        q = dns.message.make_query("www.example", "a", use_edns=0, pad=67)
        w = q.to_wire()
        self.assertEqual(len(w), 67)

    def test_padding_with_option(self):
        options = [dns.edns.ECSOption("1.2.3.0", 24)]
        q = dns.message.make_query(
            "www.example", "a", use_edns=0, pad=128, options=options
        )
        w = q.to_wire()
        self.assertEqual(len(w), 128)
        q2 = dns.message.from_wire(w)
        self.assertEqual(q, q2)

    def test_padding_with_tsig_and_option(self):
        keyring = dns.tsigkeyring.from_text({"keyname.": "NjHwPsMKjdN++dOfE5iAiQ=="})
        options = [dns.edns.ECSOption("1.2.3.0", 24)]
        q = dns.message.make_query(
            "www.example", "a", use_edns=0, options=options, pad=128
        )
        q.use_tsig(keyring)
        w = q.to_wire()
        self.assertEqual(len(w), 256)
        q2 = dns.message.from_wire(w, keyring=keyring)
        self.assertIsNotNone(q2.tsig)
        self.assertEqual(q, q2)

    def test_padding_with_compressible_tsig_keyname(self):
        # The TSIG owner name shares a suffix with the question name, so it is
        # a candidate for name compression, but the padding was computed from
        # its uncompressed size.
        keyring = dns.tsigkeyring.from_text(
            {"keyname.www.example.": "NjHwPsMKjdN++dOfE5iAiQ=="}
        )
        q = dns.message.make_query("www.example", "a", use_edns=0, pad=128)
        q.use_tsig(keyring)
        w = q.to_wire()
        self.assertEqual(len(w), 256)
        q2 = dns.message.from_wire(w, keyring=keyring)
        self.assertIsNotNone(q2.tsig)
        self.assertEqual(q, q2)

    def test_response_padding(self):
        q = dns.message.make_query("www.example", "a", use_edns=0, pad=128)
        w = q.to_wire()
        self.assertEqual(len(w), 128)
        # We need to go read the wire as the padding isn't instantiated in q.
        pq = dns.message.from_wire(w)
        r = dns.message.make_response(pq)
        assert r.pad == 468
        r = dns.message.make_response(pq, pad=0)
        assert r.pad == 0
        r = dns.message.make_response(pq, pad=40)
        assert r.pad == 40
        q = dns.message.make_query("www.example", "a", use_edns=0, pad=0)
        w = q.to_wire()
        pq = dns.message.from_wire(w)
        r = dns.message.make_response(pq)
        assert r.pad == 0

    def test_padding_implies_edns(self):
        # A pad argument alone must enable EDNS; padding must not be
        # silently dropped.
        q = dns.message.make_query("www.example", "a", pad=128)
        assert q.edns == 0
        assert q.pad == 128
        self.assertEqual(len(q.to_wire()), 128)

    def test_response_padding_in_memory_query(self):
        # The query has not been serialized, so no PADDING option has been
        # instantiated; make_response must look at query.pad.
        q = dns.message.make_query("www.example", "a", pad=128)
        r = dns.message.make_response(q)
        assert r.pad == 468
        self.assertEqual(len(r.to_wire()), 468)

    def test_response_padding_capped_at_request_payload(self):
        # RFC 7830 section 4: a response is padded only as far as the
        # requester's maximum UDP payload size allows.  Unpadded, this response
        # is 1004 bytes; the next 468-byte block would be 1404, past 1232.
        q = dns.message.make_query(
            "www.example", "a", use_edns=0, payload=1232, pad=128
        )
        r = dns.message.make_response(q)
        r.answer.append(
            dns.rrset.from_text_list(
                "www.example.", 3600, "in", "a", [f"10.0.0.{n}" for n in range(60)]
            )
        )
        w = r.to_wire()
        self.assertEqual(len(w), 1232)
        r2 = dns.message.from_wire(w)
        self.assertEqual(r2.answer, r.answer)

    def test_response_copies_do_bit(self):
        # RFC 3225 section 3: the DO bit of the query is copied in the response.
        q = dns.message.make_query("www.example", "a", want_dnssec=True)
        pq = dns.message.from_wire(q.to_wire())
        r = dns.message.make_response(pq)
        self.assertEqual(r.edns, 0)
        self.assertTrue(r.ednsflags & dns.flags.DO)
        rr = dns.message.from_wire(r.to_wire())
        self.assertTrue(rr.ednsflags & dns.flags.DO)
        q = dns.message.make_query("www.example", "a", use_edns=0)
        pq = dns.message.from_wire(q.to_wire())
        r = dns.message.make_response(pq)
        self.assertEqual(r.edns, 0)
        self.assertFalse(r.ednsflags & dns.flags.DO)

    def test_prefer_truncation_answer(self):
        q = dns.message.make_query("www.example", "a")
        rrs = [
            dns.rrset.from_text("www.example.", 3600, "in", "a", f"1.2.3.{n}")
            for n in range(32)
        ]
        r = dns.message.make_response(q)
        r.answer.extend(rrs)

        # Normally, we get an exception
        with self.assertRaises(dns.exception.TooBig):
            w1 = r.to_wire(max_size=512)

        # With prefer_truncation, we get a truncated response where 1 record
        # doesn't fit, and TC is set.
        w2 = r.to_wire(max_size=512, prefer_truncation=True)
        r2 = dns.message.from_wire(w2, one_rr_per_rrset=True)
        self.assertNotEqual(r2.flags & dns.flags.TC, 0)
        self.assertEqual(len(r2.answer), 30)

    def test_prefer_truncation_edns(self):
        q = dns.message.make_query("www.example", "a", payload=512)
        rrs = [
            dns.rrset.from_text("www.example.", 3600, "in", "a", f"1.2.3.{n}")
            for n in range(32)
        ]
        r = dns.message.make_response(q)
        r.answer.extend(rrs)

        # Normally, we get an exception
        with self.assertRaises(dns.exception.TooBig):
            w1 = r.to_wire(max_size=512)

        # With prefer_truncation, we get a truncated response where 2 records
        # don't fit, and TC is set.
        w2 = r.to_wire(max_size=512, prefer_truncation=True)
        r2 = dns.message.from_wire(w2, one_rr_per_rrset=True)
        self.assertNotEqual(r2.flags & dns.flags.TC, 0)
        self.assertEqual(len(r2.answer), 29)

    def test_prefer_truncation_additional(self):
        q = dns.message.make_query("www.example", "a")
        rrs = [
            dns.rrset.from_text("www.example.", 3600, "in", "a", f"1.2.3.{n}")
            for n in range(32)
        ]
        r = dns.message.make_response(q)
        r.additional.extend(rrs)

        # Normally, we get an exception
        with self.assertRaises(dns.exception.TooBig):
            w1 = r.to_wire(max_size=512)

        # With prefer_truncation, we get a truncated response where 1 record
        # doesn't fit, and TC is not set.
        w2 = r.to_wire(max_size=512, prefer_truncation=True)
        r2 = dns.message.from_wire(w2, one_rr_per_rrset=True)
        self.assertEqual(r2.flags & dns.flags.TC, 0)
        self.assertEqual(len(r2.additional), 30)

    def test_section_count(self):
        a = dns.message.from_text(answer_text)
        self.assertEqual(a.section_count(a.question), 1)
        self.assertEqual(a.section_count(a.answer), 1)
        self.assertEqual(a.section_count("authority"), 3)
        self.assertEqual(a.section_count(dns.message.MessageSection.ADDITIONAL), 1)

        a.use_edns()
        a.use_tsig(dns.tsig.Key("foo.", b"abcd"))
        self.assertEqual(a.section_count(dns.message.MessageSection.ADDITIONAL), 3)

    def test_section_count_update(self):
        update = dns.update.Update("example")
        update.id = 1
        # These each add 1 record to the prereq section
        update.present("foo")
        update.present("foo", "a")
        update.present("bar", "a", "10.0.0.5")
        update.absent("blaz2")
        update.absent("blaz2", "a")
        # This adds 3 records to the update section
        update.replace("foo", 300, "a", "10.0.0.1", "10.0.0.2")
        # These each add 1 record to the update section
        update.add("bar", dns.rdataset.from_text(1, 1, 300, "10.0.0.3"))
        update.delete("bar", "a", "10.0.0.4")
        update.delete("blaz", "a")
        update.delete("blaz2")

        self.assertEqual(update.section_count(dns.update.UpdateSection.ZONE), 1)
        self.assertEqual(update.section_count(dns.update.UpdateSection.PREREQ), 5)
        self.assertEqual(update.section_count(dns.update.UpdateSection.UPDATE), 7)

    def test_extended_errors(self):
        options = [
            dns.edns.EDEOption(dns.edns.EDECode.NETWORK_ERROR, "tubes not tubing"),
            dns.edns.EDEOption(dns.edns.EDECode.RATE_LIMITED, "don't ddos me"),
            dns.edns.EDEOption(dns.edns.EDECode.OTHER, "catch all code"),
        ]
        r = dns.message.make_query("example", "A", use_edns=0, options=options)
        r.flags |= dns.flags.QR
        self.assertEqual(r.extended_errors(), options)


if __name__ == "__main__":
    unittest.main()
