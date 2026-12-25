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

import dns.exception
import dns.tokenizer

Token = dns.tokenizer.Token


class TokenizerTestCase(unittest.TestCase):
    def testStr(self):
        tok = dns.tokenizer.Tokenizer("foo")
        token = tok.get()
        self.assertEqual(token, Token(dns.tokenizer.IDENTIFIER, "foo"))

    def testQuotedString1(self):
        tok = dns.tokenizer.Tokenizer(r'"foo"')
        token = tok.get()
        self.assertEqual(token, Token(dns.tokenizer.QUOTED_STRING, "foo"))

    def testQuotedString2(self):
        tok = dns.tokenizer.Tokenizer(r'""')
        token = tok.get()
        self.assertEqual(token, Token(dns.tokenizer.QUOTED_STRING, ""))

    def testQuotedString3(self):
        tok = dns.tokenizer.Tokenizer(r'"\"foo\""')
        token = tok.get()
        self.assertEqual(token, Token(dns.tokenizer.QUOTED_STRING, '\\"foo\\"'))

    def testQuotedString4(self):
        tok = dns.tokenizer.Tokenizer(r'"foo\010bar"')
        token = tok.get()
        self.assertEqual(token, Token(dns.tokenizer.QUOTED_STRING, "foo\\010bar"))

    def testQuotedString5(self):
        with self.assertRaises(dns.exception.UnexpectedEnd):
            tok = dns.tokenizer.Tokenizer(r'"foo')
            tok.get()

    def testQuotedString6(self):
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer(r'"foo\01')
            tok.get()

    def testQuotedString7(self):
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer('"foo\nbar"')
            tok.get()

    def testEmpty1(self):
        tok = dns.tokenizer.Tokenizer("")
        token = tok.get()
        self.assertTrue(token.is_eof())

    def testEmpty2(self):
        tok = dns.tokenizer.Tokenizer("")
        token1 = tok.get()
        token2 = tok.get()
        self.assertTrue(token1.is_eof() and token2.is_eof())

    def testEOL(self):
        tok = dns.tokenizer.Tokenizer("\n")
        token1 = tok.get()
        token2 = tok.get()
        self.assertTrue(token1.is_eol() and token2.is_eof())

    def testCRLF(self):
        def read_all(text):
            tok = dns.tokenizer.Tokenizer(text)
            tokens = []
            while True:
                token = tok.get(want_leading=True, want_comment=True)
                tokens.append((token.ttype, token.value))
                if token.is_eof():
                    return tokens, tok.line_number

        # CRLF reads as LF does, in the cases where the CR could be kept:
        # at the end of a token, of a comment, and of a blank line.
        text = "a b ; c\nd (\n e ; f\n g)\n\n  \nh\n"
        expected = read_all(text)
        self.assertEqual(read_all(text.replace("\n", "\r\n")), expected)
        self.assertEqual(read_all(text.replace("\n", "\r\n").encode()), expected)
        # A CR alone also ends the line.
        self.assertEqual(read_all(text.replace("\n", "\r")), expected)
        # A CR alone does not skip a later LF.
        self.assertEqual(read_all("a\rb\n"), read_all("a\nb\n"))
        # A CR in a quoted string is data.
        tok = dns.tokenizer.Tokenizer('"a\rb"\r\n')
        self.assertEqual(tok.get(), Token(dns.tokenizer.QUOTED_STRING, "a\rb"))
        self.assertTrue(tok.get().is_eol())
        self.assertTrue(tok.get().is_eof())
        tok = dns.tokenizer.Tokenizer('"a\r\nb"')
        with self.assertRaises(dns.exception.SyntaxError):
            tok.get()

    def testWS1(self):
        tok = dns.tokenizer.Tokenizer(" \n")
        token1 = tok.get()
        self.assertTrue(token1.is_eol())

    def testWS2(self):
        tok = dns.tokenizer.Tokenizer(" \n")
        token1 = tok.get(want_leading=True)
        self.assertTrue(token1.is_whitespace())

    def testComment1(self):
        tok = dns.tokenizer.Tokenizer(" ;foo\n")
        token1 = tok.get()
        self.assertTrue(token1.is_eol())

    def testComment2(self):
        tok = dns.tokenizer.Tokenizer(" ;foo\n")
        token1 = tok.get(want_comment=True)
        token2 = tok.get()
        self.assertEqual(token1, Token(dns.tokenizer.COMMENT, "foo"))
        self.assertTrue(token2.is_eol())

    def testComment3(self):
        tok = dns.tokenizer.Tokenizer(" ;foo bar\n")
        token1 = tok.get(want_comment=True)
        token2 = tok.get()
        self.assertEqual(token1, Token(dns.tokenizer.COMMENT, "foo bar"))
        self.assertTrue(token2.is_eol())

    def testMultiline1(self):
        tok = dns.tokenizer.Tokenizer("( foo\n\n bar\n)")
        tokens = list(iter(tok))
        self.assertEqual(
            tokens,
            [
                Token(dns.tokenizer.IDENTIFIER, "foo"),
                Token(dns.tokenizer.IDENTIFIER, "bar"),
            ],
        )

    def testMultiline2(self):
        tok = dns.tokenizer.Tokenizer("( foo\n\n bar\n)\n")
        tokens = list(iter(tok))
        self.assertEqual(
            tokens,
            [
                Token(dns.tokenizer.IDENTIFIER, "foo"),
                Token(dns.tokenizer.IDENTIFIER, "bar"),
                Token(dns.tokenizer.EOL, "\n"),
            ],
        )

    def testMultiline3(self):
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("foo)")
            list(iter(tok))

    def testMultiline4(self):
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("((foo)")
            list(iter(tok))

    def testUnget1(self):
        tok = dns.tokenizer.Tokenizer("foo")
        t1 = tok.get()
        tok.unget(t1)
        t2 = tok.get()
        self.assertEqual(t1, t2)
        self.assertEqual(t1.ttype, dns.tokenizer.IDENTIFIER)
        self.assertEqual(t1.value, "foo")

    def testUnget2(self):
        with self.assertRaises(dns.tokenizer.UngetBufferFull):
            tok = dns.tokenizer.Tokenizer("foo")
            t1 = tok.get()
            tok.unget(t1)
            tok.unget(t1)

    def testGetEOL1(self):
        tok = dns.tokenizer.Tokenizer("\n")
        t = tok.get_eol()
        self.assertEqual(t, "\n")

    def testGetEOL2(self):
        tok = dns.tokenizer.Tokenizer("")
        t = tok.get_eol()
        self.assertEqual(t, "")

    def testEscapedDelimiter1(self):
        tok = dns.tokenizer.Tokenizer(r"ch\ ld")
        t = tok.get()
        self.assertEqual(t.ttype, dns.tokenizer.IDENTIFIER)
        self.assertEqual(t.value, r"ch\ ld")

    def testEscapedDelimiter2(self):
        tok = dns.tokenizer.Tokenizer(r"ch\032ld")
        t = tok.get()
        self.assertEqual(t.ttype, dns.tokenizer.IDENTIFIER)
        self.assertEqual(t.value, r"ch\032ld")

    def testEscapedDelimiter3(self):
        tok = dns.tokenizer.Tokenizer(r"ch\ild")
        t = tok.get()
        self.assertEqual(t.ttype, dns.tokenizer.IDENTIFIER)
        self.assertEqual(t.value, r"ch\ild")

    def testEscapedDelimiter1u(self):
        tok = dns.tokenizer.Tokenizer(r"ch\ ld")
        t = tok.get().unescape()
        self.assertEqual(t.ttype, dns.tokenizer.IDENTIFIER)
        self.assertEqual(t.value, r"ch ld")

    def testEscapedDelimiter2u(self):
        tok = dns.tokenizer.Tokenizer(r"ch\032ld")
        t = tok.get().unescape()
        self.assertEqual(t.ttype, dns.tokenizer.IDENTIFIER)
        self.assertEqual(t.value, "ch ld")

    def testEscapedDelimiter3u(self):
        tok = dns.tokenizer.Tokenizer(r"ch\ild")
        t = tok.get().unescape()
        self.assertEqual(t.ttype, dns.tokenizer.IDENTIFIER)
        self.assertEqual(t.value, r"child")

    def testNonASCIIDigits(self):
        digits = "\u0967\u0968\u0969"
        t = dns.tokenizer.Tokenizer("a\\" + digits + "b").get().unescape()
        self.assertEqual(t.value, "a" + digits + "b")
        t = dns.tokenizer.Tokenizer("a\\" + digits + "b").get().unescape_to_bytes()
        self.assertEqual(t.value, b"a" + digits.encode() + b"b")
        self.assertEqual(
            dns.tokenizer.Tokenizer("a\\065b").get().unescape().value, "aAb"
        )
        with self.assertRaises(dns.exception.SyntaxError):
            dns.tokenizer.Tokenizer("a\\12" + digits).get().unescape()
        with self.assertRaises(dns.exception.SyntaxError):
            dns.tokenizer.Tokenizer("a\\12" + digits).get().unescape_to_bytes()

    def testGetUInt(self):
        tok = dns.tokenizer.Tokenizer("1234")
        v = tok.get_int()
        self.assertEqual(v, 1234)
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer('"1234"')
            tok.get_int()
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("q1234")
            tok.get_int()
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("281474976710656")
            tok.get_uint48()
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("4294967296")
            tok.get_uint32()
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("65536")
            tok.get_uint16()
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("256")
            tok.get_uint8()
        # Even though it is badly named get_int(), it's really get_unit!
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("-1234")
            tok.get_int()
        # get_uint16 can do other bases too, and has a custom error
        # for base 8.
        tok = dns.tokenizer.Tokenizer("177777")
        self.assertEqual(tok.get_uint16(base=8), 65535)
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("200000")
            tok.get_uint16(base=8)
        tok = dns.tokenizer.Tokenizer("ff")
        v = tok.get_int(16)
        self.assertEqual(v, 255)

    def testGetUIntHugeDigitCount(self):
        # int() refuses strings with more than 4300 digits, counting
        # leading zeros, and raises ValueError.  That must not leak:
        # valid values with many leading zeros parse, and out-of-range
        # values raise dns.exception.SyntaxError.
        tok = dns.tokenizer.Tokenizer("0" * 5000 + "1")
        self.assertEqual(tok.get_uint8(), 1)
        tok = dns.tokenizer.Tokenizer("0" * 5000)
        self.assertEqual(tok.get_int(), 0)
        tok = dns.tokenizer.Tokenizer("0" * 5000 + "ff")
        self.assertEqual(tok.get_uint16(base=16), 255)
        with self.assertRaises(dns.exception.SyntaxError):
            dns.tokenizer.Tokenizer("9" * 5000).get_int()
        with self.assertRaises(dns.exception.SyntaxError):
            dns.tokenizer.Tokenizer("9" * 5000).get_uint8()
        with self.assertRaises(dns.exception.SyntaxError):
            dns.tokenizer.Tokenizer("9" * 100).get_uint8()
        # Bases like 16 are exempt from the input digit limit, so a
        # huge hex token reaches the range check; formatting it into
        # the error message must not leak ValueError either.
        with self.assertRaises(dns.exception.SyntaxError):
            dns.tokenizer.Tokenizer("f" * 5000).get_uint16(base=16)
        with self.assertRaises(dns.exception.SyntaxError):
            dns.tokenizer.Tokenizer("f" * 5000).get_uint32(base=16)
        with self.assertRaises(dns.exception.SyntaxError):
            dns.tokenizer.Tokenizer("f" * 5000).get_uint48(base=16)

    def testGetString(self):
        tok = dns.tokenizer.Tokenizer("foo")
        v = tok.get_string()
        self.assertEqual(v, "foo")
        tok = dns.tokenizer.Tokenizer('"foo"')
        v = tok.get_string()
        self.assertEqual(v, "foo")
        tok = dns.tokenizer.Tokenizer("abcdefghij")
        v = tok.get_string(max_length=10)
        self.assertEqual(v, "abcdefghij")
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("abcdefghij")
            tok.get_string(max_length=9)
        tok = dns.tokenizer.Tokenizer("")
        with self.assertRaises(dns.exception.SyntaxError):
            tok.get_string()

    def testGetBytes(self):
        tok = dns.tokenizer.Tokenizer("foo")
        v = tok.get_bytes()
        self.assertEqual(v, b"foo")
        tok = dns.tokenizer.Tokenizer('"foo\\255"')
        v = tok.get_bytes()
        self.assertEqual(v, b"foo\xff")
        tok = dns.tokenizer.Tokenizer('"foo\u200bbar"')
        v = tok.get_bytes()
        self.assertEqual(v, b"foo\xe2\x80\x8bbar")
        tok = dns.tokenizer.Tokenizer("abcdefghij")
        v = tok.get_bytes(max_length=10)
        self.assertEqual(v, b"abcdefghij")
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("abcdefghij")
            tok.get_bytes(max_length=9)
        with self.assertRaises(dns.exception.SyntaxError):
            # the limit is on the byte length, not the character length
            tok = dns.tokenizer.Tokenizer('"\u200b"')
            tok.get_bytes(max_length=2)
        tok = dns.tokenizer.Tokenizer("")
        with self.assertRaises(dns.exception.SyntaxError):
            tok.get_bytes()

    def testMultiLineWithComment(self):
        tok = dns.tokenizer.Tokenizer("( ; abc\n)")
        tok.get_eol()
        # Nothing to assert here, as we're testing tok.get_eol() does NOT
        # raise.

    def testEOLAfterComment(self):
        tok = dns.tokenizer.Tokenizer("; abc\n")
        t = tok.get()
        self.assertTrue(t.is_eol())

    def testEOFAfterComment(self):
        tok = dns.tokenizer.Tokenizer("; abc")
        t = tok.get()
        self.assertTrue(t.is_eof())

    def testMultiLineWithEOFAfterComment(self):
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("( ; abc")
            tok.get_eol()

    def testEscapeUnexpectedEnd(self):
        with self.assertRaises(dns.exception.UnexpectedEnd):
            tok = dns.tokenizer.Tokenizer("\\")
            tok.get()

    def testEscapeBounds(self):
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("\\256")
            tok.get().unescape()
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer("\\256")
            tok.get().unescape_to_bytes()

    def testGetUngetRegetComment(self):
        tok = dns.tokenizer.Tokenizer(";comment")
        t1 = tok.get(want_comment=True)
        tok.unget(t1)
        t2 = tok.get(want_comment=True)
        self.assertEqual(t1, t2)

    def testBadAsName(self):
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer('"not an identifier"')
            t = tok.get()
            tok.as_name(t)

    def testBadGetTTL(self):
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer('"not an identifier"')
            tok.get_ttl()

    def testBadGetEOL(self):
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer('"not an identifier"')
            tok.get_eol_as_token()

    def testDanglingEscapes(self):
        for text in ['"\\"', '"\\0"', '"\\00"', '"\\00a"']:
            with self.assertRaises(dns.exception.SyntaxError):
                tok = dns.tokenizer.Tokenizer(text)
                tok.get().unescape()
            with self.assertRaises(dns.exception.SyntaxError):
                tok = dns.tokenizer.Tokenizer(text)
                tok.get().unescape_to_bytes()

    def testTokenMisc(self):
        t1 = dns.tokenizer.Token(dns.tokenizer.IDENTIFIER, "hi")
        t2 = dns.tokenizer.Token(dns.tokenizer.IDENTIFIER, "hi")
        t3 = dns.tokenizer.Token(dns.tokenizer.IDENTIFIER, "there")
        self.assertEqual(t1, t2)
        self.assertFalse(t1 == "hi")  # not NotEqual because we want to use ==
        self.assertNotEqual(t1, "hi")
        self.assertNotEqual(t1, t3)
        self.assertEqual(str(t1), '3 "hi"')

    def testBadConcatenateRemaining(self):
        with self.assertRaises(dns.exception.SyntaxError):
            tok = dns.tokenizer.Tokenizer('a b "not an identifier" c')
            tok.concatenate_remaining_identifiers()

    def testStdinFilename(self):
        tok = dns.tokenizer.Tokenizer()
        self.assertEqual(tok.filename, "<stdin>")

    def testBytesLiteral(self):
        tok = dns.tokenizer.Tokenizer(b"this is input")
        self.assertEqual(tok.get().value, "this")
        self.assertEqual(tok.filename, "<string>")
        tok = dns.tokenizer.Tokenizer(b"this is input", "myfilename")
        self.assertEqual(tok.filename, "myfilename")

    def testUngetBranches(self):
        tok = dns.tokenizer.Tokenizer(b"    this is input")
        t = tok.get(want_leading=True)
        tok.unget(t)
        t = tok.get(want_leading=True)
        self.assertEqual(t.ttype, dns.tokenizer.WHITESPACE)
        tok.unget(t)
        t = tok.get()
        self.assertEqual(t.ttype, dns.tokenizer.IDENTIFIER)
        self.assertEqual(t.value, "this")
        tok = dns.tokenizer.Tokenizer(b";    this is input\n")
        t = tok.get(want_comment=True)
        tok.unget(t)
        t = tok.get(want_comment=True)
        self.assertEqual(t.ttype, dns.tokenizer.COMMENT)
        tok.unget(t)
        t = tok.get()
        self.assertEqual(t.ttype, dns.tokenizer.EOL)


if __name__ == "__main__":
    unittest.main()
