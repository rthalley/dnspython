# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# DoT and DoQ queries made without a hostname must check the server's
# certificate against the address they connect to.

import asyncio
import contextlib
import datetime
import functools
import ssl

import pytest

import dns.asyncbackend
import dns.asyncquery
import dns.message
import dns.nameserver
import dns.query
import dns.rcode

from .util import here

try:
    import trio

    from .nanonameserver import ConnectionType, Server, have_doq

    _nanonameserver_available = True
except ImportError:
    _nanonameserver_available = False
    have_doq = False

try:
    from dns.quic._common import UnexpectedEOF
except ImportError:

    class UnexpectedEOF(Exception):  # type: ignore
        pass


pytestmark = pytest.mark.skipif(
    not _nanonameserver_available, reason="nanonameserver required"
)

ADDRESS = "127.0.0.1"
OTHER_NAME = "other.example"


def run_sync(function, *args, **kwargs):
    return getattr(dns.query, function)(*args, **kwargs)


def run_asyncio(function, *args, **kwargs):
    backend = dns.asyncbackend.get_backend("asyncio")
    query = getattr(dns.asyncquery, function)
    return asyncio.run(query(*args, backend=backend, **kwargs))


def run_trio(function, *args, **kwargs):
    backend = dns.asyncbackend.get_backend("trio")
    query = getattr(dns.asyncquery, function)
    return trio.run(functools.partial(query, *args, backend=backend, **kwargs))


functions = pytest.mark.parametrize(
    "function",
    [
        "tls",
        pytest.param(
            "quic", marks=pytest.mark.skipif(not have_doq, reason="requires aioquic")
        ),
    ],
)
runners = pytest.mark.parametrize("run", [run_sync, run_asyncio, run_trio])


@contextlib.contextmanager
def serving(function, **kwargs):
    """Run a server for the transport *function* uses, and yield its port."""
    connection_type = {"tls": ConnectionType.DOT, "quic": ConnectionType.DOQ}[function]
    with Server(address=ADDRESS, protocols=[connection_type], **kwargs) as server:
        yield server.get_address(connection_type)[1]


def rejected(query, **kwargs):
    """Does the query fail because the certificate is not acceptable?"""
    with pytest.raises(Exception) as info:
        query(**kwargs)
    e = info.value
    # trio wraps a QUIC error in an ExceptionGroup, and reports a TLS error as
    # the cause of a BrokenResourceError.
    while isinstance(e, ExceptionGroup):
        e = e.exceptions[0]
    if isinstance(e, trio.BrokenResourceError):
        e = e.__cause__
    return isinstance(e, (ssl.SSLCertVerificationError, UnexpectedEOF))


@pytest.fixture(scope="module")
def other_tls(tmp_path_factory):
    """A CA and a certificate it issued for OTHER_NAME, which is not valid for
    ADDRESS.  Returns the paths of the CA, the certificate, and its key."""
    x509 = pytest.importorskip("cryptography.x509")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    def name(common_name):
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name)])

    def builder(subject, issuer, public_key):
        now = datetime.datetime.now(datetime.timezone.utc)
        return (
            x509.CertificateBuilder()
            .subject_name(name(subject))
            .issuer_name(name(issuer))
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
        )

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_key_id = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca = (
        builder("dnspython test root", "dnspython test root", ca_key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ca_key_id, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = (
        builder(OTHER_NAME, "dnspython test root", key.public_key())
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(OTHER_NAME)]), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_key_id),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    directory = tmp_path_factory.mktemp("tls")
    ca_path = directory / "ca.crt"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    certificate_path = directory / "public.crt"
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path = directory / "private.pem"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(ca_path), str(certificate_path), str(key_path)


@functions
@runners
def test_certificate_for_address(function, run):
    # The certificate in tests/tls is valid for 127.0.0.1.
    q = dns.message.make_query("www.example.", "A")
    with serving(function) as port:
        r = run(function, q, ADDRESS, port=port, timeout=2, verify=here("tls/ca.crt"))
        assert r.rcode() == dns.rcode.REFUSED


@functions
@runners
def test_certificate_for_other_server(function, run, other_tls):
    ca, certificate, key = other_tls
    q = dns.message.make_query("www.example.", "A")
    with serving(function, tls_chain=certificate, tls_key=key) as port:
        query = functools.partial(run, function, q, ADDRESS, port=port, timeout=2)
        assert rejected(query, verify=ca)
        # The ways to say that some other identity, or none, is wanted still work.
        r = query(verify=ca, server_hostname=OTHER_NAME)
        assert r.rcode() == dns.rcode.REFUSED
        assert rejected(query, verify=ca, server_hostname="wrong.example")
        r = query(verify=False)
        assert r.rcode() == dns.rcode.REFUSED


@runners
def test_ssl_context_decides(run, other_tls):
    ca, certificate, key = other_tls
    q = dns.message.make_query("www.example.", "A")
    ssl_context = dns.query.make_ssl_context(ca, False, ["dot"])
    with serving("tls", tls_chain=certificate, tls_key=key) as port:
        r = run("tls", q, ADDRESS, port=port, timeout=2, ssl_context=ssl_context)
        assert r.rcode() == dns.rcode.REFUSED


@pytest.mark.parametrize(
    "function, nameserver",
    [
        ("tls", dns.nameserver.DoTNameserver),
        pytest.param(
            "quic",
            dns.nameserver.DoQNameserver,
            marks=pytest.mark.skipif(not have_doq, reason="requires aioquic"),
        ),
    ],
)
def test_nameserver(function, nameserver, other_tls):
    ca, certificate, key = other_tls
    q = dns.message.make_query("www.example.", "A")
    backend = dns.asyncbackend.get_backend("asyncio")
    with serving(function, tls_chain=certificate, tls_key=key) as port:
        ns = nameserver(ADDRESS, port, verify=ca)
        assert rejected(ns.query, request=q, timeout=2, source=None, source_port=0)
        assert rejected(
            lambda: asyncio.run(ns.async_query(q, 2, None, 0, False, backend))
        )
