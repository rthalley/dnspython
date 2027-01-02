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

"""Common DNSSEC-related functions and constants."""

# pylint: disable=unused-import

import base64
import contextlib
import functools
import hashlib
import math
import struct
import time
from collections.abc import Callable
from datetime import datetime
from typing import Union, cast

import dns._features
import dns.name
import dns.node
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset
import dns.serial
import dns.transaction
import dns.zone
from dns.dnssectypes import Algorithm, DSDigest, NSEC3Hash
from dns.exception import AlgorithmKeyMismatch as AlgorithmKeyMismatch
from dns.exception import DeniedByPolicy, UnsupportedAlgorithm, ValidationFailure
from dns.rdtypes.ANY.CDNSKEY import CDNSKEY
from dns.rdtypes.ANY.CDS import CDS
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.DS import DS
from dns.rdtypes.ANY.NSEC import NSEC, Bitmap
from dns.rdtypes.ANY.NSEC3PARAM import NSEC3PARAM
from dns.rdtypes.ANY.RRSIG import RRSIG, sigtime_to_posixtime
from dns.rdtypes.ANY.ZONEMD import ZONEMD
from dns.rdtypes.dnskeybase import Flag
from dns.zonetypes import DigestHashAlgorithm, DigestScheme

PublicKey = Union[
    "GenericPublicKey",
    "rsa.RSAPublicKey",
    "ec.EllipticCurvePublicKey",
    "ed25519.Ed25519PublicKey",
    "ed448.Ed448PublicKey",
    "mldsa.MLDSA44PublicKey",
]

PrivateKey = Union[
    "GenericPrivateKey",
    "rsa.RSAPrivateKey",
    "ec.EllipticCurvePrivateKey",
    "ed25519.Ed25519PrivateKey",
    "ed448.Ed448PrivateKey",
    "mldsa.MLDSA44PrivateKey",
]

RRsetSigner = Callable[[dns.transaction.Transaction, dns.rrset.RRset], None]


def algorithm_from_text(text: str) -> Algorithm:
    """Convert text into a DNSSEC algorithm value.

    :param text: The text to convert into an algorithm value.
    :type text: str
    :rtype: int
    """

    return Algorithm.from_text(text)


def algorithm_to_text(value: Algorithm | int) -> str:
    """Convert a DNSSEC algorithm value to text

    :param value: The algorithm value.
    :type value: :py:class:`dns.dnssectypes.Algorithm`
    :rtype: str
    """

    return Algorithm.to_text(value)


def to_timestamp(value: datetime | str | float | int) -> int:
    """Convert various format to a timestamp"""
    if isinstance(value, datetime):
        return int(value.timestamp())
    elif isinstance(value, str):
        return sigtime_to_posixtime(value)
    elif isinstance(value, float):
        return int(value)
    elif isinstance(value, int):
        return value
    else:
        raise TypeError("Unsupported timestamp type")


def key_id(key: DNSKEY | CDNSKEY) -> int:
    """Return the key id (a 16-bit number) for the specified key.

    :param key: The DNSKEY or CDNSKEY rdata.
    :type key: :py:class:`dns.rdtypes.ANY.DNSKEY.DNSKEY`
    :rtype: int
    """

    return key.key_id()


class Policy:
    def __init__(self):
        pass

    def ok_to_sign(self, key: DNSKEY) -> bool:  # pragma: no cover
        return False

    def ok_to_validate(self, key: DNSKEY) -> bool:  # pragma: no cover
        return False

    def ok_to_create_ds(self, algorithm: DSDigest) -> bool:  # pragma: no cover
        return False

    def ok_to_validate_ds(self, algorithm: DSDigest) -> bool:  # pragma: no cover
        return False


class SimpleDeny(Policy):
    def __init__(self, deny_sign, deny_validate, deny_create_ds, deny_validate_ds):
        super().__init__()
        self._deny_sign = deny_sign
        self._deny_validate = deny_validate
        self._deny_create_ds = deny_create_ds
        self._deny_validate_ds = deny_validate_ds

    def ok_to_sign(self, key: DNSKEY) -> bool:
        return key.algorithm not in self._deny_sign

    def ok_to_validate(self, key: DNSKEY) -> bool:
        return key.algorithm not in self._deny_validate

    def ok_to_create_ds(self, algorithm: DSDigest) -> bool:
        return algorithm not in self._deny_create_ds

    def ok_to_validate_ds(self, algorithm: DSDigest) -> bool:
        return algorithm not in self._deny_validate_ds


rfc_8624_policy = SimpleDeny(
    {Algorithm.RSAMD5, Algorithm.DSA, Algorithm.DSANSEC3SHA1, Algorithm.ECCGOST},
    {Algorithm.RSAMD5, Algorithm.DSA, Algorithm.DSANSEC3SHA1},
    {DSDigest.NULL, DSDigest.SHA1, DSDigest.GOST},
    {DSDigest.NULL},
)

rfc_9904_policy = rfc_8624_policy

allow_all_policy = SimpleDeny(set(), set(), set(), set())


default_policy = rfc_9904_policy


def make_ds(
    name: dns.name.Name | str,
    key: dns.rdata.Rdata,
    algorithm: DSDigest | str,
    origin: dns.name.Name | None = None,
    policy: Policy | None = None,
    validating: bool = False,
) -> DS:
    """Create a DS record for a DNSSEC key.

    :param name: The owner name of the DS record.
    :type name: :py:class:`dns.name.Name` or str
    :param key: The key the DS is about.
    :type key: :py:class:`dns.rdtypes.ANY.DNSKEY.DNSKEY` or
        :py:class:`dns.rdtypes.ANY.CDNSKEY.CDNSKEY`
    :param algorithm: The hash algorithm. Currently supported: ``"SHA1"``,
        ``"SHA256"``, ``"SHA384"`` (case-insensitive).
    :type algorithm: str or int
    :param origin: If *key* is a relative name, it will be made absolute
        using this origin.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param policy: The policy to use. If ``None``, ``dns.dnssec.default_policy``
        is used (defaults to RFC 9904 policy).
    :type policy: :py:class:`dns.dnssec.Policy` or ``None``
    :param validating: If ``True``, policy is checked in validating mode ("Is it
        ok to validate using this digest algorithm?"). Otherwise checked in
        creating mode.
    :type validating: bool
    :raises UnsupportedAlgorithm: If the algorithm is unknown.
    :raises DeniedByPolicy: If the algorithm is denied by policy.
    :rtype: :py:class:`dns.rdtypes.ANY.DS.DS`
    """

    if policy is None:
        policy = default_policy
    try:
        if isinstance(algorithm, str):
            algorithm = DSDigest[algorithm.upper()]
    except Exception:
        raise UnsupportedAlgorithm(f'unsupported algorithm "{algorithm}"')
    if validating:
        check = policy.ok_to_validate_ds
    else:
        check = policy.ok_to_create_ds
    if not check(algorithm):
        raise DeniedByPolicy
    if not isinstance(key, DNSKEY | CDNSKEY):
        raise ValueError("key is not a DNSKEY | CDNSKEY")
    if algorithm == DSDigest.SHA1:
        dshash = hashlib.sha1()
    elif algorithm == DSDigest.SHA256:
        dshash = hashlib.sha256()
    elif algorithm == DSDigest.SHA384:
        dshash = hashlib.sha384()
    else:
        raise UnsupportedAlgorithm(f'unsupported algorithm "{algorithm}"')

    if isinstance(name, str):
        name = dns.name.from_text(name, origin)
    wire = name.canonicalize().to_wire()
    kwire = key.to_wire(origin=origin)
    assert wire is not None and kwire is not None  # for mypy
    dshash.update(wire)
    dshash.update(kwire)
    digest = dshash.digest()

    dsrdata = struct.pack("!HBB", key_id(key), key.algorithm, algorithm) + digest
    ds = dns.rdata.from_wire(
        dns.rdataclass.IN, dns.rdatatype.DS, dsrdata, 0, len(dsrdata)
    )
    return cast(DS, ds)


def make_cds(
    name: dns.name.Name | str,
    key: dns.rdata.Rdata,
    algorithm: DSDigest | str,
    origin: dns.name.Name | None = None,
) -> CDS:
    """Create a CDS record for a DNSSEC key.

    :param name: The owner name of the DS record.
    :type name: :py:class:`dns.name.Name` or str
    :param key: The key the DS is about.
    :type key: :py:class:`dns.rdtypes.ANY.DNSKEY.DNSKEY` or
        :py:class:`dns.rdtypes.ANY.CDNSKEY.CDNSKEY`
    :param algorithm: The hash algorithm. Currently supported: ``"SHA1"``,
        ``"SHA256"``, ``"SHA384"`` (case-insensitive).
    :type algorithm: str or int
    :param origin: If *key* is a relative name, it will be made absolute
        using this origin.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :raises UnsupportedAlgorithm: If the algorithm is unknown.
    :rtype: :py:class:`dns.rdtypes.ANY.CDS.CDS`
    """

    ds = make_ds(name, key, algorithm, origin)
    return CDS(
        rdclass=ds.rdclass,
        rdtype=dns.rdatatype.CDS,
        key_tag=ds.key_tag,
        algorithm=ds.algorithm,
        digest_type=ds.digest_type,
        digest=ds.digest,
    )


def _find_candidate_keys(
    keys: dict[dns.name.Name, dns.rdataset.Rdataset | dns.node.Node], rrsig: RRSIG
) -> list[DNSKEY] | None:
    value = keys.get(rrsig.signer)
    if isinstance(value, dns.node.Node):
        rdataset = value.get_rdataset(dns.rdataclass.IN, dns.rdatatype.DNSKEY)
    else:
        rdataset = value
    if rdataset is None:
        return None
    return [
        cast(DNSKEY, rd)
        for rd in rdataset
        if rd.algorithm == rrsig.algorithm
        and key_id(rd) == rrsig.key_tag
        and (rd.flags & Flag.ZONE) == Flag.ZONE  # RFC 4034 2.1.1
        and rd.protocol == 3  # RFC 4034 2.1.2
        # A revoked key may only validate the DNSKEY RRset (RFC 5011 2.1)
        and (
            (rd.flags & Flag.REVOKE) == 0 or rrsig.type_covered == dns.rdatatype.DNSKEY
        )
    ]


def _get_rrname_rdataset(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
) -> tuple[dns.name.Name, dns.rdataset.Rdataset]:
    if isinstance(rrset, tuple):
        return rrset[0], rrset[1]
    else:
        return rrset.name, rrset


def _validate_signature(sig: bytes, data: bytes, key: DNSKEY) -> None:
    # pylint: disable=possibly-used-before-assignment
    public_cls = get_algorithm_cls_from_dnskey(key).public_cls
    try:
        public_key = public_cls.from_dnskey(key)
    except ValueError:
        raise ValidationFailure("invalid public key")
    public_key.verify(sig, data)


def _validate_rrsig(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    rrsig: RRSIG,
    keys: dict[dns.name.Name, dns.node.Node | dns.rdataset.Rdataset],
    origin: dns.name.Name | None = None,
    now: float | None = None,
    policy: Policy | None = None,
) -> None:
    """Validate an RRset against a single signature rdata, throwing an
    exception if validation is not successful.

    *rrset*, the RRset to validate.  This can be a
    ``dns.rrset.RRset`` or a (``dns.name.Name``, ``dns.rdataset.Rdataset``)
    tuple.

    :param rrsig: The signature to validate.
    :type rrsig: :py:class:`dns.rdata.Rdata`
    :param keys: The key dictionary, keyed by :py:class:`dns.name.Name`, with
        :py:class:`dns.node.Node` or :py:class:`dns.rdataset.Rdataset` values.
    :param origin: The origin to use for relative names.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param now: The current time in seconds since the epoch. If ``None``,
        the actual current time is used.
    :type now: float or ``None``
    :param policy: The policy to use. If ``None``, ``dns.dnssec.default_policy``
        is used (defaults to RFC 9904 policy).
    :type policy: :py:class:`dns.dnssec.Policy` or ``None``
    :raises ValidationFailure: If the signature is expired, not yet valid, the
        public key is invalid, the algorithm is unknown, verification fails, etc.
    :raises UnsupportedAlgorithm: If the algorithm is recognized but not
        implemented.
    """

    if policy is None:
        policy = default_policy

    # RFC 4035 section 5.3.1: the RRSIG must cover the RRset's type and class.
    _, rdataset = _get_rrname_rdataset(rrset)
    if rrsig.type_covered != rdataset.rdtype or rrsig.rdclass != rdataset.rdclass:
        raise ValidationFailure("RRSIG does not cover the RRset")

    candidate_keys = _find_candidate_keys(keys, rrsig)
    if not candidate_keys:
        raise ValidationFailure("unknown key")

    if now is None:
        now = time.time()
    try:
        now_seconds = math.floor(now)
    except (OverflowError, ValueError) as exc:
        raise ValidationFailure("invalid validation time") from exc

    # RFC 4034 section 3.1.5: compare RRSIG times as 32-bit serial numbers.
    current = dns.serial.Serial(now_seconds)
    expiration = dns.serial.Serial(rrsig.expiration)
    # The exact expiration instant is inclusive, even when now is fractional.
    if not (current <= expiration) or (current == expiration and now > now_seconds):
        raise ValidationFailure("expired")
    if not (dns.serial.Serial(rrsig.inception) <= current):
        raise ValidationFailure("not yet valid")

    data = _make_rrsig_signature_data(rrset, rrsig, origin)

    # pylint: disable=possibly-used-before-assignment
    for candidate_key in candidate_keys:
        if not policy.ok_to_validate(candidate_key):
            continue
        try:
            _validate_signature(rrsig.signature, data, candidate_key)
            return
        except (InvalidSignature, ValidationFailure):
            # this happens on an individual validation failure
            continue
    # nothing verified -- raise failure:
    raise ValidationFailure("verify failure")


def _validate(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    rrsigset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    keys: dict[dns.name.Name, dns.node.Node | dns.rdataset.Rdataset],
    origin: dns.name.Name | None = None,
    now: float | None = None,
    policy: Policy | None = None,
) -> None:
    """Validate an RRset against a signature RRset, throwing an exception
    if none of the signatures validate.

    :param rrset: The RRset to validate — a :py:class:`dns.rrset.RRset` or a
        (:py:class:`dns.name.Name`, :py:class:`dns.rdataset.Rdataset`) tuple.
    :param rrsigset: The signature RRset — a :py:class:`dns.rrset.RRset` or a
        (:py:class:`dns.name.Name`, :py:class:`dns.rdataset.Rdataset`) tuple.
    :param keys: The key dictionary, keyed by :py:class:`dns.name.Name`, with
        :py:class:`dns.node.Node` or :py:class:`dns.rdataset.Rdataset` values.
    :param origin: The origin to use for relative names. Defaults to ``None``.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param now: The current time in seconds since the epoch. If ``None``,
        the actual current time is used.
    :type now: int or ``None``
    :param policy: The policy to use. If ``None``, ``dns.dnssec.default_policy``
        is used (defaults to RFC 9904 policy).
    :type policy: :py:class:`dns.dnssec.Policy` or ``None``
    :raises ValidationFailure: If the signature is expired, not yet valid, the
        public key is invalid, the algorithm is unknown, verification fails, etc.
    """

    if policy is None:
        policy = default_policy

    if isinstance(origin, str):
        origin = dns.name.from_text(origin, dns.name.root)

    if isinstance(rrset, tuple):
        rrname = rrset[0]
    else:
        rrname = rrset.name

    if isinstance(rrsigset, tuple):
        rrsigname = rrsigset[0]
        rrsigrdataset = rrsigset[1]
    else:
        rrsigname = rrsigset.name
        rrsigrdataset = rrsigset

    rrname = rrname.choose_relativity(origin)
    rrsigname = rrsigname.choose_relativity(origin)
    if rrname != rrsigname:
        raise ValidationFailure("owner names do not match")

    for rrsig in rrsigrdataset:
        if not isinstance(rrsig, RRSIG):
            raise ValidationFailure("expected an RRSIG")
        try:
            _validate_rrsig(rrset, rrsig, keys, origin, now, policy)
            return
        except (ValidationFailure, UnsupportedAlgorithm):
            pass
    raise ValidationFailure("no RRSIGs validated")


def _sign(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    private_key: PrivateKey,
    signer: dns.name.Name,
    dnskey: DNSKEY,
    inception: datetime | str | int | float | None = None,
    expiration: datetime | str | int | float | None = None,
    lifetime: int | None = None,
    verify: bool = False,
    policy: Policy | None = None,
    origin: dns.name.Name | None = None,
    deterministic: bool = True,
) -> RRSIG:
    """Sign RRset using private key.

    :param rrset: The RRset to sign — a :py:class:`dns.rrset.RRset` or a
        (:py:class:`dns.name.Name`, :py:class:`dns.rdataset.Rdataset`) tuple.
    :param private_key: The private key to use for signing.
    :param signer: The signer's name.
    :type signer: :py:class:`dns.name.Name`
    :param dnskey: A DNSKEY matching *private_key*.
    :param inception: The signature inception time. If ``None``, the current
        time is used. If a ``str``, the format is ``"YYYYMMDDHHMMSS"`` or the
        number of seconds since the UNIX epoch. ``int`` and ``float`` values
        are interpreted as seconds since the UNIX epoch.
    :type inception: datetime, str, int, float, or ``None``
    :param expiration: The signature expiration time. If ``None``, the
        expiration is *inception* plus *lifetime*. Interpreted the same as
        *inception*.
    :type expiration: datetime, str, int, float, or ``None``
    :param lifetime: The signature lifetime in seconds. Only meaningful if
        *expiration* is ``None``.
    :type lifetime: int or ``None``
    :param verify: If ``True``, signatures will be verified after creation.
        Default is ``False``.
    :type verify: bool
    :param policy: The policy to use. If ``None``, ``dns.dnssec.default_policy``
        is used (defaults to RFC 9904 policy).
    :type policy: :py:class:`dns.dnssec.Policy` or ``None``
    :param origin: If ``None`` (the default), all names must be absolute.
        Otherwise, this origin is used to make names absolute when signing.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param deterministic: If ``True`` (the default), use deterministic
        (reproducible) signatures when supported. Currently affects ECDSA.
    :type deterministic: bool
    :raises DeniedByPolicy: If the signature is denied by policy.
    """

    if policy is None:
        policy = default_policy
    if not policy.ok_to_sign(dnskey):
        raise DeniedByPolicy

    if isinstance(rrset, tuple):
        rdclass = rrset[1].rdclass
        rdtype = rrset[1].rdtype
        rrname = rrset[0]
        original_ttl = rrset[1].ttl
    else:
        rdclass = rrset.rdclass
        rdtype = rrset.rdtype
        rrname = rrset.name
        original_ttl = rrset.ttl

    if inception is not None:
        rrsig_inception = to_timestamp(inception)
    else:
        rrsig_inception = int(time.time())

    if expiration is not None:
        rrsig_expiration = to_timestamp(expiration)
    elif lifetime is not None:
        rrsig_expiration = rrsig_inception + lifetime
    else:
        raise ValueError("expiration or lifetime must be specified")

    # Derelativize now because we need a correct labels length for the
    # rrsig_template.
    if origin is not None:
        rrname = rrname.derelativize(origin)
    labels = len(rrname) - 1

    # Adjust labels appropriately for wildcards.
    if rrname.is_wild():
        labels -= 1

    rrsig_template = RRSIG(
        rdclass=rdclass,
        rdtype=dns.rdatatype.RRSIG,
        type_covered=rdtype,
        algorithm=dnskey.algorithm,
        labels=labels,
        original_ttl=original_ttl,
        expiration=rrsig_expiration,
        inception=rrsig_inception,
        key_tag=key_id(dnskey),
        signer=signer,
        signature=b"",
    )

    data = _make_rrsig_signature_data(rrset, rrsig_template, origin)

    # pylint: disable=possibly-used-before-assignment
    if isinstance(private_key, GenericPrivateKey):
        signing_key = private_key
    else:
        try:
            private_cls = get_algorithm_cls_from_dnskey(dnskey)
            signing_key = private_cls(key=private_key)
        except UnsupportedAlgorithm:
            raise TypeError("Unsupported key algorithm")

    signature = signing_key.sign(data, verify, deterministic)

    return rrsig_template.replace(signature=signature)


def _make_rrsig_signature_data(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    rrsig: RRSIG,
    origin: dns.name.Name | None = None,
) -> bytes:
    """Create signature rdata.

    :param rrset: The RRset to sign/validate — a :py:class:`dns.rrset.RRset`
        or a (:py:class:`dns.name.Name`, :py:class:`dns.rdataset.Rdataset`)
        tuple.
    :param rrsig: The signature to validate, or the signature template used
        when signing.
    :type rrsig: :py:class:`dns.rdata.Rdata`
    :param origin: The origin to use for relative names.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :raises UnsupportedAlgorithm: If the algorithm is recognized but not
        implemented.
    """

    if isinstance(origin, str):
        origin = dns.name.from_text(origin, dns.name.root)

    signer = rrsig.signer
    if not signer.is_absolute():
        if origin is None:
            raise ValidationFailure("relative RR name without an origin specified")
        signer = signer.derelativize(origin)

    # For convenience, allow the rrset to be specified as a (name,
    # rdataset) tuple as well as a proper rrset
    rrname, rdataset = _get_rrname_rdataset(rrset)

    wire = rrsig.to_wire(origin=origin)
    assert wire is not None  # for mypy
    # We collect the parts in a list as repeatedly extending a bytes object takes
    # quadratic time, and the RRset may be large and from an untrusted source.
    parts = [wire[:18], signer.to_digestable()]

    # Derelativize the name before considering labels.
    if not rrname.is_absolute():
        if origin is None:
            raise ValidationFailure("relative RR name without an origin specified")
        rrname = rrname.derelativize(origin)

    # RFC 4035 section 5.3.1: the RRSIG's Signer's Name MUST be the name of
    # the zone that contains the RRset.
    if not rrname.is_subdomain(signer):
        raise ValidationFailure("owner name is not a subdomain of signer")

    name_len = len(rrname)
    if rrname.is_wild() and rrsig.labels != name_len - 2:
        raise ValidationFailure("wild owner name has wrong label length")
    if name_len - 1 < rrsig.labels:
        raise ValidationFailure("owner name longer than RRSIG labels")
    elif rrsig.labels < name_len - 1:
        suffix = rrname.split(rrsig.labels + 1)[1]
        rrname = dns.name.from_text("*", suffix)
        if not rrname.is_subdomain(signer):
            raise ValidationFailure("wildcard owner name is not a subdomain of signer")
    rrnamebuf = rrname.to_digestable()
    rrfixed = struct.pack("!HHI", rdataset.rdtype, rdataset.rdclass, rrsig.original_ttl)
    rdatas = [rdata.to_digestable(origin) for rdata in rdataset]
    for rdata in sorted(rdatas):
        rrlen = struct.pack("!H", len(rdata))
        parts.extend((rrnamebuf, rrfixed, rrlen, rdata))

    return b"".join(parts)


def _make_dnskey(
    public_key: PublicKey,
    algorithm: int | str,
    flags: int = Flag.ZONE,
    protocol: int = 3,
) -> DNSKEY:
    """Convert a public key to DNSKEY Rdata

    :param public_key: The public key to convert (a ``GenericPublicKey`` or
        ``cryptography.hazmat.primitives.asymmetric`` key).
    :param algorithm: The DNSKEY algorithm.
    :type algorithm: str or int
    :param flags: DNSKEY flags field.
    :type flags: int
    :param protocol: DNSKEY protocol field.
    :type protocol: int
    :raises ValueError: If the key algorithm parameters are unsupported.
    :raises TypeError: If the key type is unsupported.
    :raises UnsupportedAlgorithm: If the algorithm is unknown.
    :raises AlgorithmKeyMismatch: If the algorithm does not match the key type.
    :rtype: :py:class:`dns.rdtypes.ANY.DNSKEY.DNSKEY`
    """

    algorithm = Algorithm.make(algorithm)

    # pylint: disable=possibly-used-before-assignment
    if isinstance(public_key, GenericPublicKey):
        return public_key.to_dnskey(flags=flags, protocol=protocol)
    else:
        public_cls = get_algorithm_cls(algorithm).public_cls
        return public_cls(key=public_key).to_dnskey(flags=flags, protocol=protocol)


def _make_cdnskey(
    public_key: PublicKey,
    algorithm: int | str,
    flags: int = Flag.ZONE,
    protocol: int = 3,
) -> CDNSKEY:
    """Convert a public key to CDNSKEY Rdata

    :param public_key: The public key to convert
        (``cryptography.hazmat.primitives.asymmetric`` key for DNSSEC).
    :param algorithm: The DNSKEY algorithm.
    :type algorithm: str or int
    :param flags: DNSKEY flags field.
    :type flags: int
    :param protocol: DNSKEY protocol field.
    :type protocol: int
    :raises ValueError: If the key algorithm parameters are unsupported.
    :raises TypeError: If the key type is unsupported.
    :raises UnsupportedAlgorithm: If the algorithm is unknown.
    :raises AlgorithmKeyMismatch: If the algorithm does not match the key type.
    :rtype: :py:class:`dns.rdtypes.ANY.CDNSKEY.CDNSKEY`
    """

    dnskey = _make_dnskey(public_key, algorithm, flags, protocol)

    return CDNSKEY(
        rdclass=dnskey.rdclass,
        rdtype=dns.rdatatype.CDNSKEY,
        flags=dnskey.flags,
        protocol=dnskey.protocol,
        algorithm=dnskey.algorithm,
        key=dnskey.key,
    )


def nsec3_hash(
    domain: dns.name.Name | str,
    salt: str | bytes | None,
    iterations: int,
    algorithm: int | str,
) -> str:
    """
    Calculate the NSEC3 hash, according to
    https://tools.ietf.org/html/rfc5155#section-5

    :param domain: The name to hash.
    :type domain: :py:class:`dns.name.Name` or str
    :param salt: The hash salt. If a string, it is decoded as a hex string.
    :type salt: str, bytes, or ``None``
    :param iterations: The number of iterations.
    :type iterations: int
    :param algorithm: The hash algorithm. The only defined algorithm is SHA1.
    :type algorithm: str or int
    :rtype: str
    """

    try:
        if isinstance(algorithm, str):
            algorithm = NSEC3Hash[algorithm.upper()]
    except Exception:
        raise ValueError("Wrong hash algorithm (only SHA1 is supported)")

    if algorithm != NSEC3Hash.SHA1:
        raise ValueError("Wrong hash algorithm (only SHA1 is supported)")

    if salt is None:
        salt_encoded = b""
    elif isinstance(salt, str):
        if len(salt) % 2 == 0:
            salt_encoded = bytes.fromhex(salt)
        else:
            raise ValueError("Invalid salt length")
    else:
        salt_encoded = salt

    if not isinstance(domain, dns.name.Name):
        domain = dns.name.from_text(domain)
    domain_encoded = domain.canonicalize().to_wire()
    assert domain_encoded is not None

    digest = hashlib.sha1(domain_encoded + salt_encoded).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + salt_encoded).digest()

    return base64.b32hexencode(digest).decode("utf-8")


def make_ds_rdataset(
    rrset: dns.rrset.RRset | tuple[dns.name.Name, dns.rdataset.Rdataset],
    algorithms: set[DSDigest | str],
    origin: dns.name.Name | None = None,
) -> dns.rdataset.Rdataset:
    """Create a DS record from DNSKEY/CDNSKEY/CDS.

    :param rrset: The RRset — a :py:class:`dns.rrset.RRset` or a
        (:py:class:`dns.name.Name`, :py:class:`dns.rdataset.Rdataset`) tuple.
    :param algorithms: A set of hash algorithms. Currently supported:
        ``"SHA1"``, ``"SHA256"``, ``"SHA384"`` (case-insensitive). If the
        RRset is a CDS, only digest algorithms matching *algorithms* are
        accepted.
    :type algorithms: set of str or int
    :param origin: If the key name is relative, it will be made absolute
        using this origin.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :raises UnsupportedAlgorithm: If any algorithm is unknown.
    :raises ValueError: If the given RRset is not usable.
    :rtype: :py:class:`dns.rdataset.Rdataset`
    """

    rrname, rdataset = _get_rrname_rdataset(rrset)

    if rdataset.rdtype not in (
        dns.rdatatype.DNSKEY,
        dns.rdatatype.CDNSKEY,
        dns.rdatatype.CDS,
    ):
        raise ValueError("rrset not a DNSKEY/CDNSKEY/CDS")

    _algorithms = set()
    for algorithm in algorithms:
        try:
            if isinstance(algorithm, str):
                algorithm = DSDigest[algorithm.upper()]
        except Exception:
            raise UnsupportedAlgorithm(f'unsupported algorithm "{algorithm}"')
        _algorithms.add(algorithm)

    if rdataset.rdtype == dns.rdatatype.CDS:
        res = []
        for rdata in cds_rdataset_to_ds_rdataset(rdataset):
            if rdata.digest_type in _algorithms:
                res.append(rdata)
        if len(res) == 0:
            raise ValueError("no acceptable CDS rdata found")
        return dns.rdataset.from_rdata_list(rdataset.ttl, res)

    res = []
    for algorithm in _algorithms:
        res.extend(dnskey_rdataset_to_cds_rdataset(rrname, rdataset, algorithm, origin))
    return dns.rdataset.from_rdata_list(rdataset.ttl, res)


def cds_rdataset_to_ds_rdataset(
    rdataset: dns.rdataset.Rdataset,
) -> dns.rdataset.Rdataset:
    """Convert a CDS rdataset into a DS rdataset.

    :param rdataset: The CDS rdataset to convert to DS.
    :type rdataset: :py:class:`dns.rdataset.Rdataset`
    :raises ValueError: If the rdataset is not CDS.
    :rtype: :py:class:`dns.rdataset.Rdataset`
    """

    if rdataset.rdtype != dns.rdatatype.CDS:
        raise ValueError("rdataset not a CDS")
    res = []
    for rdata in rdataset:
        res.append(
            DS(
                rdclass=rdata.rdclass,
                rdtype=dns.rdatatype.DS,
                key_tag=rdata.key_tag,
                algorithm=rdata.algorithm,
                digest_type=rdata.digest_type,
                digest=rdata.digest,
            )
        )
    return dns.rdataset.from_rdata_list(rdataset.ttl, res)


def dnskey_rdataset_to_cds_rdataset(
    name: dns.name.Name | str,
    rdataset: dns.rdataset.Rdataset,
    algorithm: DSDigest | str,
    origin: dns.name.Name | None = None,
) -> dns.rdataset.Rdataset:
    """Create a CDS record from DNSKEY/CDNSKEY.

    :param name: The owner name of the CDS record.
    :type name: :py:class:`dns.name.Name` or str
    :param rdataset: The DNSKEY/CDNSKEY rdataset to create CDS for.
    :type rdataset: :py:class:`dns.rdataset.Rdataset`
    :param algorithm: The hash algorithm. Currently supported: ``"SHA1"``,
        ``"SHA256"``, ``"SHA384"`` (case-insensitive).
    :type algorithm: str or int
    :param origin: If the key name is relative, it will be made absolute
        using this origin.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :raises UnsupportedAlgorithm: If the algorithm is unknown.
    :raises ValueError: If the rdataset is not DNSKEY/CDNSKEY.
    :rtype: :py:class:`dns.rdataset.Rdataset`
    """

    if rdataset.rdtype not in (dns.rdatatype.DNSKEY, dns.rdatatype.CDNSKEY):
        raise ValueError("rdataset not a DNSKEY/CDNSKEY")
    res = []
    for rdata in rdataset:
        res.append(make_cds(name, rdata, algorithm, origin))
    return dns.rdataset.from_rdata_list(rdataset.ttl, res)


def dnskey_rdataset_to_cdnskey_rdataset(
    rdataset: dns.rdataset.Rdataset,
) -> dns.rdataset.Rdataset:
    """Create a CDNSKEY record from DNSKEY.

    :param rdataset: The DNSKEY rdataset to convert to CDNSKEY.
    :type rdataset: :py:class:`dns.rdataset.Rdataset`
    :rtype: :py:class:`dns.rdataset.Rdataset`
    """

    if rdataset.rdtype != dns.rdatatype.DNSKEY:
        raise ValueError("rdataset not a DNSKEY")
    res = []
    for rdata in rdataset:
        res.append(
            CDNSKEY(
                rdclass=rdataset.rdclass,
                rdtype=dns.rdatatype.CDNSKEY,
                flags=rdata.flags,
                protocol=rdata.protocol,
                algorithm=rdata.algorithm,
                key=rdata.key,
            )
        )
    return dns.rdataset.from_rdata_list(rdataset.ttl, res)


def default_rrset_signer(
    txn: dns.transaction.Transaction,
    rrset: dns.rrset.RRset,
    signer: dns.name.Name,
    ksks: list[tuple[PrivateKey, DNSKEY]],
    zsks: list[tuple[PrivateKey, DNSKEY]],
    inception: datetime | str | int | float | None = None,
    expiration: datetime | str | int | float | None = None,
    lifetime: int | None = None,
    policy: Policy | None = None,
    origin: dns.name.Name | None = None,
    deterministic: bool = True,
) -> None:
    """Default RRset signer"""

    if rrset.rdtype in set(
        [
            dns.rdatatype.RdataType.DNSKEY,
            dns.rdatatype.RdataType.CDS,
            dns.rdatatype.RdataType.CDNSKEY,
        ]
    ):
        keys = ksks
    else:
        keys = zsks

    for private_key, dnskey in keys:
        rrsig = sign(
            rrset=rrset,
            private_key=private_key,
            dnskey=dnskey,
            inception=inception,
            expiration=expiration,
            lifetime=lifetime,
            signer=signer,
            policy=policy,
            origin=origin,
            deterministic=deterministic,
        )
        txn.add(rrset.name, rrset.ttl, rrsig)


def _apex_name(zone: dns.zone.Zone) -> dns.name.Name:
    """The zone's origin, with the relativity of the names in the zone.

    Rdata added to a relativized zone has to be relativized too, and the names
    a transaction iterates are relative, so comparisons against the apex need
    the same relativity.
    """
    assert zone.origin is not None  # the callers check this
    return zone.origin.choose_relativity(zone.origin, zone.relativize)


def sign_zone(
    zone: dns.zone.Zone,
    txn: dns.transaction.Transaction | None = None,
    keys: list[tuple[PrivateKey, DNSKEY]] | None = None,
    add_dnskey: bool = True,
    dnskey_ttl: int | None = None,
    inception: datetime | str | int | float | None = None,
    expiration: datetime | str | int | float | None = None,
    lifetime: int | None = None,
    nsec3: NSEC3PARAM | None = None,
    rrset_signer: RRsetSigner | None = None,
    policy: Policy | None = None,
    deterministic: bool = True,
    digest: bool = False,
    digest_scheme: DigestScheme = DigestScheme.SIMPLE,
    digest_hash_algorithm: DigestHashAlgorithm = DigestHashAlgorithm.SHA384,
) -> None:
    """Sign zone.

    :param zone: The zone to sign.
    :type zone: :py:class:`dns.zone.Zone`
    :param txn: An optional transaction to use for signing.
    :type txn: :py:class:`dns.transaction.Transaction` or ``None``
    :param keys: A list of (``PrivateKey``, ``DNSKEY``) tuples to use for
        signing. KSK/ZSK roles are assigned automatically if the SEP flag is
        used; otherwise all RRsets are signed by all keys.
    :param add_dnskey: If ``True`` (the default), all specified DNSKEYs are
        automatically added to the zone on signing.
    :type add_dnskey: bool
    :param dnskey_ttl: The TTL for DNSKEY RRs. If not specified, uses the TTL
        of the existing DNSKEY RRset or the SOA RRset.
    :type dnskey_ttl: int or ``None``
    :param inception: The signature inception time. If ``None``, the current
        time is used. If a ``str``, the format is ``"YYYYMMDDHHMMSS"`` or
        seconds since UNIX epoch. ``int`` and ``float`` are seconds since epoch.
    :type inception: datetime, str, int, float, or ``None``
    :param expiration: The signature expiration time. If ``None``, the
        expiration is *inception* plus *lifetime*. Interpreted the same as
        *inception*.
    :type expiration: datetime, str, int, float, or ``None``
    :param lifetime: The signature lifetime in seconds. Only meaningful if
        *expiration* is ``None``.
    :type lifetime: int or ``None``
    :param nsec3: If specified, configures signing using NSEC3. Not yet
        implemented.
    :param rrset_signer: An optional function for signing RRsets, accepting
        two arguments: transaction and RRset. If not specified,
        ``dns.dnssec.default_rrset_signer`` is used.
    :param deterministic: If ``True`` (the default), use deterministic
        (reproducible) signatures when supported. Currently affects ECDSA.
    :type deterministic: bool
    :param digest: If ``True``, add a ZONEMD record with the digest of the
        signed zone (RFC 8976), and sign it.  An existing apex ZONEMD record
        with the same scheme and hash algorithm is replaced; ZONEMD records
        with other schemes or hash algorithms are kept as they are.
    :type digest: bool
    :param digest_scheme: The digest scheme to use if *digest* is ``True``.
        Defaults to ``DigestScheme.SIMPLE``.
    :type digest_scheme: :py:class:`dns.zonetypes.DigestScheme`
    :param digest_hash_algorithm: The digest hash algorithm to use if *digest*
        is ``True``.  Defaults to ``DigestHashAlgorithm.SHA384``.
    :type digest_hash_algorithm: :py:class:`dns.zonetypes.DigestHashAlgorithm`
    :raises dns.zone.UnsupportedDigestScheme: if *digest* is ``True`` and the
        scheme is not supported.  The zone is not changed.
    :raises dns.zone.UnsupportedDigestHashAlgorithm: if *digest* is ``True``
        and the hash algorithm is not supported.  The zone is not changed.
    """

    ksks = []
    zsks = []

    # if we have both KSKs and ZSKs, split by SEP flag. if not, sign all
    # records with all keys
    if keys:
        for key in keys:
            if key[1].flags & Flag.SEP:
                ksks.append(key)
            else:
                zsks.append(key)
        if not ksks:
            ksks = keys
        if not zsks:
            zsks = keys
    else:
        keys = []

    if txn:
        cm: contextlib.AbstractContextManager = contextlib.nullcontext(txn)
    else:
        cm = zone.writer()

    if zone.origin is None:
        raise ValueError("no zone origin")

    with cm as _txn:
        if add_dnskey:
            if dnskey_ttl is None:
                dnskey = _txn.get(zone.origin, dns.rdatatype.DNSKEY)
                if dnskey:
                    dnskey_ttl = dnskey.ttl
                else:
                    soa = _txn.get(zone.origin, dns.rdatatype.SOA)
                    if soa is None:
                        raise ValueError("zone does not have an SOA at the origin")
                    dnskey_ttl = soa.ttl
            for _, dnskey in keys:
                _txn.add(zone.origin, dnskey_ttl, dnskey)

        if nsec3:
            raise NotImplementedError("Signing with NSEC3 not yet implemented")

        zonemd_ttl: int | None = None
        if digest:
            # RFC 8976 section 3: add a placeholder ZONEMD before signing, so
            # that it is listed in the apex NSEC type bitmap.  Computing it
            # now also rejects an unsupported scheme or hash algorithm before
            # the zone is changed, and gives the placeholder the right serial
            # and digest length.
            placeholder = zone.compute_digest(
                digest_hash_algorithm, digest_scheme, txn=_txn
            )
            zonemd_ttl = _remove_zonemd(zone, _txn, placeholder)
            _txn.add(zone.origin, zonemd_ttl, placeholder)

        _rrset_signer = rrset_signer or functools.partial(
            default_rrset_signer,
            signer=_apex_name(zone),
            ksks=ksks,
            zsks=zsks,
            inception=inception,
            expiration=expiration,
            lifetime=lifetime,
            policy=policy,
            origin=zone.origin,
            deterministic=deterministic,
        )
        _sign_zone_nsec(zone, _txn, _rrset_signer)

        if digest:
            # The apex ZONEMD RRset and its RRSIGs are not part of the digest,
            # so the digest of the signed zone can now be computed, and only
            # the ZONEMD RRset needs to be signed again.
            zonemd = zone.compute_digest(digest_hash_algorithm, digest_scheme, txn=_txn)
            _remove_zonemd(zone, _txn, zonemd)
            _txn.add(zone.origin, zonemd_ttl, zonemd)
            _txn.delete(zone.origin, dns.rdatatype.RRSIG, dns.rdatatype.ZONEMD)
            zonemd_rdataset = _txn.get(zone.origin, dns.rdatatype.ZONEMD)
            assert zonemd_rdataset is not None
            _rrset_signer(
                _txn,
                dns.rrset.from_rdata(
                    _apex_name(zone), zonemd_rdataset.ttl, *zonemd_rdataset
                ),
            )


def _remove_zonemd(
    zone: dns.zone.Zone,
    txn: dns.transaction.Transaction,
    zonemd: ZONEMD,
) -> int:
    """Remove the apex ZONEMD records with the scheme and hash algorithm of
    *zonemd*, keeping any others, and return the TTL to use for *zonemd*.

    The TTL is that of the existing ZONEMD RRset, or the SOA TTL if there is
    none.
    """
    assert zone.origin is not None
    rdataset = txn.get(zone.origin, dns.rdatatype.ZONEMD)
    if rdataset is None:
        soa_rdataset = txn.get(zone.origin, dns.rdatatype.SOA)
        assert soa_rdataset is not None  # compute_digest() raised NoSOA otherwise
        return soa_rdataset.ttl
    for rdata in rdataset:
        if (rdata.scheme, rdata.hash_algorithm) == (
            zonemd.scheme,
            zonemd.hash_algorithm,
        ):
            txn.delete(zone.origin, rdata)
    return rdataset.ttl


def _sign_zone_nsec(
    zone: dns.zone.Zone,
    txn: dns.transaction.Transaction,
    rrset_signer: RRsetSigner | None = None,
) -> None:
    """NSEC zone signer"""

    def _txn_add_nsec(
        txn: dns.transaction.Transaction,
        name: dns.name.Name,
        next_secure: dns.name.Name | None,
        rdclass: dns.rdataclass.RdataClass,
        ttl: int,
        rrset_signer: RRsetSigner | None = None,
    ) -> None:
        """NSEC zone signer helper"""
        mandatory_types = set(
            [dns.rdatatype.RdataType.RRSIG, dns.rdatatype.RdataType.NSEC]
        )
        node = txn.get_node(name)
        # "is not None" because the empty name is False: its length is 0.
        if node and next_secure is not None:
            types = set([rdataset.rdtype for rdataset in node.rdatasets])
            if dns.rdatatype.NS in types and name != apex:
                # RFC 4035 section 2.3: glue at a delegation is not listed.
                types &= {dns.rdatatype.NS, dns.rdatatype.DS}
            types |= mandatory_types
            windows = Bitmap.from_rdtypes(list(types))
            rrset = dns.rrset.from_rdata(
                name,
                ttl,
                NSEC(
                    rdclass=rdclass,
                    rdtype=dns.rdatatype.RdataType.NSEC,
                    next=next_secure,
                    windows=windows,
                ),
            )
            txn.add(rrset)
            if rrset_signer:
                rrset_signer(txn, rrset)

    # RFC 9077 section 3: the NSEC TTL is the lesser of the SOA MINIMUM field
    # and the TTL of the SOA itself.
    soa = zone.get_soa(txn)
    soa_rdataset = txn.get(zone.origin, dns.rdatatype.SOA)
    assert soa_rdataset is not None  # get_soa() raised NoSOA otherwise
    rrsig_ttl = min(soa.minimum, soa_rdataset.ttl)
    apex = _apex_name(zone)
    delegation = None
    last_secure = None

    for name in sorted(txn.iterate_names()):
        if delegation and name.is_subdomain(delegation):
            # names below delegations are not secure
            continue
        elif txn.get(name, dns.rdatatype.NS) and name != apex:
            # inside delegation
            delegation = name
        else:
            # outside delegation
            delegation = None

        if rrset_signer:
            node = txn.get_node(name)
            if node:
                for rdataset in node.rdatasets:
                    if rdataset.rdtype == dns.rdatatype.RRSIG:
                        # do not sign RRSIGs
                        continue
                    elif delegation and rdataset.rdtype != dns.rdatatype.DS:
                        # do not sign delegations except DS records
                        continue
                    else:
                        rrset = dns.rrset.from_rdata(name, rdataset.ttl, *rdataset)
                        rrset_signer(txn, rrset)

        # We need "is not None" as the empty name is False because its length is 0.
        if last_secure is not None:
            _txn_add_nsec(txn, last_secure, name, zone.rdclass, rrsig_ttl, rrset_signer)
        last_secure = name

    if last_secure is not None:
        _txn_add_nsec(txn, last_secure, apex, zone.rdclass, rrsig_ttl, rrset_signer)


def _need_pyca(*args, **kwargs):
    raise ImportError(
        "DNSSEC validation requires python cryptography"
    )  # pragma: no cover


if dns._features.have("dnssec"):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import (  # pylint: disable=W0611
        ec,  # pylint: disable=W0611
        ed448,  # pylint: disable=W0611
        ed25519,
        mldsa,  # pylint: disable=W0611
        rsa,  # pylint: disable=W0611  # pylint: disable=W0611
    )

    from dns.dnssecalgs import (  # pylint: disable=C0412
        get_algorithm_cls,
        get_algorithm_cls_from_dnskey,
    )
    from dns.dnssecalgs.base import GenericPrivateKey, GenericPublicKey

    validate = _validate  # pyright: ignore
    validate_rrsig = _validate_rrsig  # pyright: ignore
    sign = _sign
    make_dnskey = _make_dnskey
    make_cdnskey = _make_cdnskey
    _have_pyca = True
else:  # pragma: no cover
    validate = _need_pyca
    validate_rrsig = _need_pyca
    sign = _need_pyca
    make_dnskey = _need_pyca
    make_cdnskey = _need_pyca
    _have_pyca = False

### BEGIN generated Algorithm constants

RSAMD5 = Algorithm.RSAMD5
DH = Algorithm.DH
DSA = Algorithm.DSA
ECC = Algorithm.ECC
RSASHA1 = Algorithm.RSASHA1
DSANSEC3SHA1 = Algorithm.DSANSEC3SHA1
RSASHA1NSEC3SHA1 = Algorithm.RSASHA1NSEC3SHA1
RSASHA256 = Algorithm.RSASHA256
RSASHA512 = Algorithm.RSASHA512
ECCGOST = Algorithm.ECCGOST
ECDSAP256SHA256 = Algorithm.ECDSAP256SHA256
ECDSAP384SHA384 = Algorithm.ECDSAP384SHA384
ED25519 = Algorithm.ED25519
ED448 = Algorithm.ED448
MLDSA44 = Algorithm.MLDSA44
INDIRECT = Algorithm.INDIRECT
PRIVATEDNS = Algorithm.PRIVATEDNS
PRIVATEOID = Algorithm.PRIVATEOID

### END generated Algorithm constants
