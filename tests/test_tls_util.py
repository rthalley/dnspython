# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import pathlib
import ssl

import pytest

import dns._tls_util
import dns.query
from tests.util import here


def test_convert_verify_bool():
    assert dns._tls_util.convert_verify_to_cafile_and_capath(True) == (None, None)
    assert dns._tls_util.convert_verify_to_cafile_and_capath(False) == (None, None)


def test_convert_verify_str():
    cafile = here("tls/ca.crt")
    assert dns._tls_util.convert_verify_to_cafile_and_capath(cafile) == (cafile, None)
    capath = here("tls")
    assert dns._tls_util.convert_verify_to_cafile_and_capath(capath) == (None, capath)


def test_convert_verify_pathlike():
    cafile = pathlib.Path(here("tls/ca.crt"))
    assert dns._tls_util.convert_verify_to_cafile_and_capath(cafile) == (
        str(cafile),
        None,
    )
    capath = pathlib.Path(here("tls"))
    assert dns._tls_util.convert_verify_to_cafile_and_capath(capath) == (
        None,
        str(capath),
    )


def test_convert_verify_invalid():
    for bad in [here("tls/nonexistent"), pathlib.Path(here("tls/nonexistent"))]:
        with pytest.raises(ValueError):
            dns._tls_util.convert_verify_to_cafile_and_capath(bad)


def test_make_ssl_context_with_pathlike_verify():
    ctx = dns.query.make_ssl_context(verify=pathlib.Path(here("tls/ca.crt")))
    assert isinstance(ctx, ssl.SSLContext)


def test_server_identity():
    identity = dns._tls_util.server_identity
    # A hostname is used as is.
    assert identity("192.0.2.1", "dns.example", True) == "dns.example"
    assert identity("192.0.2.1", "dns.example", False) == "dns.example"
    # Otherwise it's the address, unless we are not verifying.
    assert identity("192.0.2.1", None, True) == "192.0.2.1"
    assert identity("2001:db8::1", None, here("tls/ca.crt")) == "2001:db8::1"
    assert identity("fe80::1%lo0", None, True) == "fe80::1"
    assert identity("192.0.2.1", None, False) is None
