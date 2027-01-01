# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import base64
import pathlib
import tempfile
import unittest
import os
import dns.tsig
import dns.tsigkeyring
import pytest

text_keyring = {"keyname.": ("hmac-sha256.", "NjHwPsMKjdN++dOfE5iAiQ==")}

alt_text_keyring = {"keyname.": (dns.tsig.HMAC_SHA256, "NjHwPsMKjdN++dOfE5iAiQ==")}

old_text_keyring = {"keyname.": "NjHwPsMKjdN++dOfE5iAiQ=="}

key = dns.tsig.Key("keyname.", "NjHwPsMKjdN++dOfE5iAiQ==")

rich_keyring = {key.name: key}

old_rich_keyring = {key.name: key.secret}

keyring_file_1 = {
    dns.name.from_text("aaa-test"): dns.tsig.Key(
        dns.name.from_text("aaa-test"),
        "WklIGweRJDBzgYJAfFAt3ln7NJAyz66W56/fpoeepVn5yqs3i3iiXFIS6GXpuFw0TyRfADBcnap8Vvl7TokfYA==",
        "hmac-sha512",
    )
}

keyring_file_2 = {
    dns.name.from_text("b-key"): dns.tsig.Key(
        dns.name.from_text("b-key"),
        "KykTutSQNZYc+o8rqfMPH7ce2a9SruvKgPAqfn8EER8=",
        "hmac-sha256",
    )
}

keyring_file_3 = {
    dns.name.from_text("example.com"): dns.tsig.Key(
        dns.name.from_text("example.com"),
        "WklIGweRJDBzgYJAfFAt3ln7NJAyz66W56/fpoeepVn5yqs3i3iiXFIS6GXpuFw0TyRfADBcnap8Vvl7TokfYA==",
    ).secret
}

keyring_file_4 = {
    dns.name.from_text("bh-"): dns.tsig.Key(
        dns.name.from_text("bh-"),
        "WklIGweRJDBzgYJAfFAt3ln7NJAyz66W56/fpoeepVn5yqs3i3iiXFIS6GXpuFw0TyRfADBcnap8Vvl7TokfYA==",
        "hmac-sha512",
    )
}

# A 64 octet secret, the size tsig-keygen generates for hmac-sha512.  Its base64
# form is 88 characters, which is more than one MIME base64 line holds.
long_text_keyring = {
    "keyname.": (
        "hmac-sha512.",
        "WklIGweRJDBzgYJAfFAt3ln7NJAyz66W56/fpoeepVn5yqs3i3iiXFIS6GXpuFw0TyRfADBcnap8Vvl7TokfYA==",
    )
}

old_long_text_keyring = {
    "keyname.": "WklIGweRJDBzgYJAfFAt3ln7NJAyz66W56/fpoeepVn5yqs3i3iiXFIS6GXpuFw0TyRfADBcnap8Vvl7TokfYA=="
}

TEST_DIR = os.path.dirname(os.path.abspath(__file__))


class TSIGKeyRingTestCase(unittest.TestCase):
    def test_from_text(self):
        """text keyring -> rich keyring"""
        rkeyring = dns.tsigkeyring.from_text(text_keyring)
        self.assertEqual(rkeyring, rich_keyring)

    def test_from_alt_text(self):
        """alternate format text keyring -> rich keyring"""
        rkeyring = dns.tsigkeyring.from_text(alt_text_keyring)
        self.assertEqual(rkeyring, rich_keyring)

    def test_from_old_text(self):
        """old format text keyring -> rich keyring"""
        rkeyring = dns.tsigkeyring.from_text(old_text_keyring)
        self.assertEqual(rkeyring, old_rich_keyring)

    def test_to_text(self):
        """text keyring -> rich keyring -> text keyring"""
        tkeyring = dns.tsigkeyring.to_text(rich_keyring)
        self.assertEqual(tkeyring, text_keyring)

    def test_old_to_text(self):
        """text keyring -> rich keyring -> text keyring"""
        tkeyring = dns.tsigkeyring.to_text(old_rich_keyring)
        self.assertEqual(tkeyring, old_text_keyring)

    def test_from_and_to_text(self):
        """text keyring -> rich keyring -> text keyring"""
        rkeyring = dns.tsigkeyring.from_text(text_keyring)
        tkeyring = dns.tsigkeyring.to_text(rkeyring)
        self.assertEqual(tkeyring, text_keyring)

    def test_old_from_and_to_text(self):
        """text keyring -> rich keyring -> text keyring"""
        rkeyring = dns.tsigkeyring.from_text(old_text_keyring)
        tkeyring = dns.tsigkeyring.to_text(rkeyring)
        self.assertEqual(tkeyring, old_text_keyring)

    def test_from_file_1(self):
        """test to parse key file 1.key"""
        keyring = dns.tsigkeyring.from_file(os.path.join(TEST_DIR, "./tsigkeys/1.key"))
        self.assertEqual(keyring, keyring_file_1)

    def test_from_file_with_path(self):
        """test to parse key file 1.key named by a pathlib.Path"""
        keyring = dns.tsigkeyring.from_file(
            pathlib.Path(TEST_DIR) / "tsigkeys" / "1.key"
        )
        self.assertEqual(keyring, keyring_file_1)

    def test_from_file_2(self):
        """test to parse key file 2.key"""
        keyring = dns.tsigkeyring.from_file(os.path.join(TEST_DIR, "./tsigkeys/2.key"))
        self.assertEqual(keyring, keyring_file_2)

    def test_from_file_3(self):
        """test to parse key file 3.key"""
        keyring = dns.tsigkeyring.from_file(os.path.join(TEST_DIR, "./tsigkeys/3.key"))
        self.assertEqual(keyring, keyring_file_3)

    def test_from_file_4(self):
        """test to parse key file 4.key"""
        keyring = dns.tsigkeyring.from_file(os.path.join(TEST_DIR, "./tsigkeys/4.key"))
        self.assertEqual(keyring, keyring_file_4)

    def test_from_file_error(self):
        """test to parse key file 5.key"""
        with pytest.raises(Exception):
            keyring = dns.tsigkeyring.from_file(
                os.path.join(TEST_DIR, "./tsigkeys/5.key")
            )

    def test_from_file_secret_before_algorithm(self):
        """parse a key file where secret appears before algorithm"""
        secret = "KykTutSQNZYc+o8rqfMPH7ce2a9SruvKgPAqfn8EER8="
        expected = {
            dns.name.from_text("b-key"): dns.tsig.Key(
                dns.name.from_text("b-key"),
                secret,
                "hmac-sha256",
            )
        }
        content = (
            f'key "b-key" {{\n    secret "{secret}";\n    algorithm hmac-sha256;\n}};\n'
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = pathlib.Path(tmpdir) / "secret_first.key"
            key_path.write_text(content)
            keyring = dns.tsigkeyring.from_file(key_path)
        self.assertEqual(keyring, expected)

    def test_from_file_secret_before_quoted_algorithm(self):
        """parse a key file where secret appears before a quoted algorithm"""
        secret = "KykTutSQNZYc+o8rqfMPH7ce2a9SruvKgPAqfn8EER8="
        expected = {
            dns.name.from_text("b-key"): dns.tsig.Key(
                dns.name.from_text("b-key"),
                secret,
                "hmac-sha256",
            )
        }
        content = f'key "b-key" {{\n    secret "{secret}";\n    algorithm "hmac-sha256";\n}};\n'
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = pathlib.Path(tmpdir) / "secret_first_quoted.key"
            key_path.write_text(content)
            keyring = dns.tsigkeyring.from_file(key_path)
        self.assertEqual(keyring, expected)

    def test_from_file_duplicate_algorithm(self):
        """reject a key file that specifies algorithm both before and after secret"""
        secret = "KykTutSQNZYc+o8rqfMPH7ce2a9SruvKgPAqfn8EER8="
        content = (
            f'key "b-key" {{\n'
            f"    algorithm hmac-sha256;\n"
            f'    secret "{secret}";\n'
            f"    algorithm hmac-sha512;\n"
            f"}};\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = pathlib.Path(tmpdir) / "dup_algo.key"
            key_path.write_text(content)
            with pytest.raises(Exception):
                dns.tsigkeyring.from_file(key_path)

    def test_to_text_long_secret(self):
        """a secret longer than one base64 line stays a single base64 token"""
        tkeyring = dns.tsigkeyring.to_text(dns.tsigkeyring.from_text(long_text_keyring))
        self.assertEqual(tkeyring, long_text_keyring)
        secret = tkeyring["keyname."][1]
        self.assertNotIn("\n", secret)
        base64.b64decode(secret.encode(), validate=True)

    def test_old_to_text_long_secret(self):
        """the same, for the old keyring format whose values are the secrets"""
        tkeyring = dns.tsigkeyring.to_text(
            dns.tsigkeyring.from_text(old_long_text_keyring)
        )
        self.assertEqual(tkeyring, old_long_text_keyring)
        secret = tkeyring["keyname."]
        self.assertNotIn("\n", secret)
        base64.b64decode(secret.encode(), validate=True)
