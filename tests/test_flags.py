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

import unittest

import dns.flags
import dns.opcode
import dns.rcode


class FlagsTestCase(unittest.TestCase):
    def test_rcode1(self):
        self.assertEqual(dns.rcode.from_text("FORMERR"), dns.rcode.FORMERR)

    def test_rcode2(self):
        self.assertEqual(dns.rcode.to_text(dns.rcode.FORMERR), "FORMERR")

    def test_rcode3(self):
        self.assertEqual(dns.rcode.to_flags(dns.rcode.FORMERR), (1, 0))

    def test_rcode4(self):
        self.assertEqual(dns.rcode.to_flags(dns.rcode.BADVERS), (0, 0x01000000))

    def test_rcode6(self):
        self.assertEqual(dns.rcode.from_flags(0, 0x01000000), dns.rcode.BADVERS)

    def test_rcode7(self):
        self.assertEqual(dns.rcode.from_flags(5, 0), dns.rcode.REFUSED)

    def test_rcode8(self):
        def bad():
            dns.rcode.to_flags(4096)

        self.assertRaises(ValueError, bad)

    def test_flags1(self):
        self.assertEqual(
            dns.flags.from_text("RA RD AA QR"),
            dns.flags.QR | dns.flags.AA | dns.flags.RD | dns.flags.RA,
        )

    def test_flags2(self):
        flags = dns.flags.QR | dns.flags.AA | dns.flags.RD | dns.flags.RA
        self.assertEqual(dns.flags.to_text(flags), "QR AA RD RA")

    def test_to_text_unknown_flag(self):
        # An unknown flag bit must not be silently dropped (issue #1264).
        self.assertEqual(dns.flags.to_text(0x8000 | 0x0040), "QR FLAG6")

    def test_edns_to_text_unknown_flag(self):
        # EDNS flags behave the same: the unnamed 0x2000 bit is rendered.
        self.assertEqual(dns.flags.edns_to_text(0x0003), "FLAG0 FLAG1")
        self.assertEqual(dns.flags.edns_to_text(0x8000 | 0x0001), "DO FLAG0")

    def test_unknown_flag_roundtrip(self):
        for value in [0x0040, 0x8000 | 0x0040]:
            self.assertEqual(dns.flags.from_text(dns.flags.to_text(value)), value)
        for value in [0x0003, 0x8000 | 0x0003]:
            self.assertEqual(
                dns.flags.edns_from_text(dns.flags.edns_to_text(value)), value
            )

    def test_flag_bit_in_range(self):
        self.assertEqual(dns.flags.from_text("FLAG0"), 0x0001)
        self.assertEqual(dns.flags.from_text("FLAG15"), 0x8000)
        self.assertEqual(dns.flags.from_text("FLAG0006"), 0x0040)
        self.assertEqual(dns.flags.edns_from_text("FLAG15"), 0x8000)

    def test_flag_bit_out_of_range(self):
        # The header flags and EDNS flags fields are 16 bits wide, so a
        # FLAGn token naming a bit above 15 cannot be represented. It
        # used to be accepted, producing a flags value that failed to
        # pack into the wire format (and, for a huge n, a giant int).
        for text in ["FLAG16", "FLAG100", "QR FLAG16"]:
            with self.assertRaisesRegex(ValueError, "flag bit out of range"):
                dns.flags.from_text(text)
        with self.assertRaises(ValueError):
            dns.flags.from_text("FLAG" + "9" * 5000)
        with self.assertRaisesRegex(ValueError, "flag bit out of range"):
            dns.flags.edns_from_text("FLAG16")

    def test_rcode_badvers(self):
        rcode = dns.rcode.BADVERS
        self.assertEqual(rcode.value, 16)
        self.assertEqual(rcode.name, "BADVERS")
        self.assertEqual(dns.rcode.to_text(rcode), "BADVERS")

    def test_rcode_badsig(self):
        rcode = dns.rcode.BADSIG
        self.assertEqual(rcode.value, 16)
        # Yes, we mean BADVERS on the next line.  BADSIG and BADVERS have
        # the same code.
        self.assertEqual(rcode.name, "BADVERS")
        self.assertEqual(dns.rcode.to_text(rcode), "BADVERS")
        # In TSIG text mode, it should be BADSIG
        self.assertEqual(dns.rcode.to_text(rcode, True), "BADSIG")

    def test_unknown_flag(self):
        # An unknown flag used to leak the enum lookup's bare KeyError,
        # e.g. out of dns.message.from_text("flags BOGUS").  It now
        # raises UnknownFlag, which is still a KeyError so existing
        # handlers keep working.
        with self.assertRaises(dns.flags.UnknownFlag):
            dns.flags.from_text("BOGUS")
        with self.assertRaises(dns.flags.UnknownFlag):
            dns.flags.from_text("QR BOGUS")
        with self.assertRaises(dns.flags.UnknownFlag):
            dns.flags.edns_from_text("BOGUS")
        with self.assertRaises(KeyError):
            dns.flags.from_text("BOGUS")

    def test_unknown_rcode(self):
        with self.assertRaises(dns.rcode.UnknownRcode):
            dns.rcode.Rcode.make("BOGUS")


if __name__ == "__main__":
    unittest.main()
