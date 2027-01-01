# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2001-2017 Nominum, Inc.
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

"""DNS Names."""

import copy
import dataclasses
import encodings.idna  # pyright: ignore
import functools
import struct
from collections.abc import Callable, Iterable
from typing import Any

import dns._features
import dns._text_util
import dns.enum
import dns.exception
import dns.immutable
import dns.wirebase
from dns.style import BaseStyle

# Dnspython will never access idna if the import fails, but pyright can't figure
# that out, so...
#
# pyright: reportAttributeAccessIssue = false, reportPossiblyUnboundVariable = false

if dns._features.have("idna"):
    import idna  # pyright: ignore

    have_idna_2008 = True
else:  # pragma: no cover
    have_idna_2008 = False


CompressType = dict["Name", int]


class NameRelation(dns.enum.IntEnum):
    """Name relation result from fullcompare()."""

    # This is an IntEnum for backwards compatibility in case anyone
    # has hardwired the constants.

    #: The compared names have no relationship to each other.
    NONE = 0
    #: the first name is a superdomain of the second.
    SUPERDOMAIN = 1
    #: The first name is a subdomain of the second.
    SUBDOMAIN = 2
    #: The compared names are equal.
    EQUAL = 3
    #: The compared names have a common ancestor.
    COMMONANCESTOR = 4

    @classmethod
    def _maximum(cls):
        return cls.COMMONANCESTOR  # pragma: no cover

    @classmethod
    def _short_name(cls):
        return cls.__name__  # pragma: no cover


# Backwards compatibility
NAMERELN_NONE = NameRelation.NONE
NAMERELN_SUPERDOMAIN = NameRelation.SUPERDOMAIN
NAMERELN_SUBDOMAIN = NameRelation.SUBDOMAIN
NAMERELN_EQUAL = NameRelation.EQUAL
NAMERELN_COMMONANCESTOR = NameRelation.COMMONANCESTOR


class EmptyLabel(dns.exception.SyntaxError):
    """A DNS label is empty."""


class BadEscape(dns.exception.SyntaxError):
    """An escaped code in a text format of DNS name is invalid."""


class BadPointer(dns.exception.FormError):
    """A DNS compression pointer points forward instead of backward."""


class PointerChainTooLong(dns.exception.FormError):
    """A DNS compression pointer chain was too long."""


class BadLabelType(dns.exception.FormError):
    """The label type in DNS name wire format is unknown."""


class DecompressionForbidden(dns.exception.FormError):
    """A name has a compression pointer but decompression is forbidden."""


class NeedAbsoluteNameOrOrigin(dns.exception.DNSException):
    """An attempt was made to convert a non-absolute name to
    wire when there was also a non-absolute (or missing) origin."""


class NameTooLong(dns.exception.FormError):
    """A DNS name is > 255 octets long."""


class LabelTooLong(dns.exception.SyntaxError):
    """A DNS label is > 63 octets long."""


class AbsoluteConcatenation(dns.exception.DNSException):
    """An attempt was made to append anything other than the
    empty name to an absolute DNS name."""


class NoParent(dns.exception.DNSException):
    """An attempt was made to get the parent of the root name
    or the empty name."""


class NoIDNA2008(dns.exception.DNSException):
    """IDNA 2008 processing was requested but the idna module is not
    available."""


class IDNAException(dns.exception.DNSException):
    """IDNA processing raised an exception."""

    supp_kwargs = {"idna_exception"}
    fmt = "IDNA processing exception: {idna_exception}"

    # We do this as otherwise mypy complains about unexpected keyword argument
    # idna_exception
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)


class NeedSubdomainOfOrigin(dns.exception.DNSException):
    """An absolute name was provided that is not a subdomain of the specified origin."""


_escaped = b'"().;\\@$'
# The Unicode full stops are escaped too, as from_unicode() treats them as label
# separators.
_escaped_text = '"().;\\@$。．｡'
# The octets that _escapify() emits as they are: printable ASCII that is not
# in _escaped.
_unescaped = bytes(c for c in range(0x21, 0x7F) if c not in _escaped)

# Octet values used by from_text().
_PERIOD_VALUE = ord(".")
_BACKSLASH_VALUE = ord("\\")
_ZERO_VALUE = ord("0")
_NINE_VALUE = ord("9")


def _escapify(label: bytes | str) -> str:
    """Escape the characters in label which need it.

    :returns: the escaped string
    :rtype: str
    """
    if isinstance(label, bytes):
        # Ordinary DNS label mode.  Escape special characters and values
        # < 0x20 or > 0x7f.
        text = ""
        for c in label:
            if c in _escaped:
                text += "\\" + chr(c)
            elif c > 0x20 and c < 0x7F:
                text += chr(c)
            else:
                text += f"\\{c:03d}"
        return text

    # Unicode label mode.  Escape only special characters and control
    # characters, i.e. values <= 0x20 and the DEL and C1 range 0x7f-0x9f.
    text = ""
    for uc in label:
        if uc in _escaped_text:
            text += "\\" + uc
        elif uc <= "\x20" or "\x7f" <= uc <= "\x9f":
            text += f"\\{ord(uc):03d}"
        else:
            text += uc
    return text


class IDNACodec:
    """Abstract base class for IDNA encoder/decoders."""

    def __init__(self):
        pass

    def is_idna(self, label: bytes) -> bool:
        return label.lower().startswith(b"xn--")

    def encode(self, label: str) -> bytes:
        raise NotImplementedError  # pragma: no cover

    def decode(self, label: bytes) -> str:
        # We do not apply any IDNA policy on decode.
        if self.is_idna(label):
            # A-labels are case-insensitive, and RFC 3490 section 4.2 step 2
            # lowercases before decoding.  The punycode decoder preserves the
            # case of the basic code points, so decoding the label as received
            # would make "xn--Mnchen-3ya" and "xn--mnchen-3ya", which are the
            # same name, decode to "MüNCHEN" and "münchen".
            try:
                alabel = label[4:].lower()
                slabel = alabel.decode("punycode")
                canonical = slabel.encode("punycode")
            except Exception as e:
                raise IDNAException(idna_exception=e)
            # An A-label encodes a U-label, which has at least one non-ASCII
            # character.  Otherwise e.g. "xn--www-" would decode to "www" and
            # the name would display as a different one.
            if is_all_ascii(slabel):
                raise IDNAException(
                    idna_exception=f"{label!r} does not decode to a U-label"
                )
            # RFC 3492 section 3.1 only puts the delimiter in the encoding when
            # the basic code point string is non-empty, but the decoder splits
            # at the last delimiter, so "xn---8ru" decodes to the same U-label
            # as "xn--8ru" and the two names display identically.  Require the
            # canonical Punycode, as the strict codecs already do.
            if canonical != alabel:
                raise IDNAException(
                    idna_exception=f"{label!r} is not the canonical A-label of "
                    f"{slabel!r}"
                )
            return _escapify(slabel)
        else:
            return _escapify(label)


class IDNA2003Codec(IDNACodec):
    """IDNA 2003 encoder/decoder."""

    def __init__(self, strict_decode: bool = False):
        """Initialize the IDNA 2003 encoder/decoder.

        :param bool strict_decode: If ``True``, then IDNA2003 checking
            is done when decoding.  This can cause failures if the name
            was encoded with IDNA2008.  The default is ``False``.
        """

        super().__init__()
        self.strict_decode = strict_decode

    def encode(self, label: str) -> bytes:
        """Encode *label*."""

        if label == "":
            return b""
        try:
            encoded = encodings.idna.ToASCII(label)
        except UnicodeError:
            raise LabelTooLong
        # Nameprep's NFKC step maps some code points to text containing a
        # full stop, e.g. U+2024 (ONE DOT LEADER), U+FE52 (SMALL FULL STOP),
        # and U+2026 (HORIZONTAL ELLIPSIS), so a single label would come out
        # with label separators embedded in it.  Only full stops which were in
        # *label* itself, i.e. escaped ones, are passed through.
        if encoded.count(b".") != label.count(".") + label.count("\uff0e"):
            raise IDNAException(
                idna_exception=f"{label!r} maps to text containing a label separator"
            )
        return encoded

    def decode(self, label: bytes) -> str:
        """Decode *label*."""
        if not self.strict_decode:
            return super().decode(label)
        if label == b"":
            return ""
        if self.is_idna(label):
            # encodings.idna.ToUnicode() has the same case sensitivity in its
            # punycode step; see the comment in IDNACodec.decode().  Non-ACE
            # labels are left alone, as ToUnicode() returns them unchanged.
            label = label.lower()
        try:
            return _escapify(encodings.idna.ToUnicode(label))
        except Exception as e:
            raise IDNAException(idna_exception=e)


class IDNA2008Codec(IDNACodec):
    """IDNA 2008 encoder/decoder."""

    def __init__(
        self,
        uts_46: bool = False,
        transitional: bool = False,
        allow_pure_ascii: bool = False,
        strict_decode: bool = False,
    ):
        """Initialize the IDNA 2008 encoder/decoder.

        :param bool uts_46: If ``True``, apply Unicode IDNA compatibility
            processing as described in Unicode Technical Standard #46
            (https://unicode.org/reports/tr46/).  If ``False``, do not
            apply the mapping.  The default is ``False``.
        :param bool transitional: If ``True``, use the "transitional" mode
            described in Unicode Technical Standard #46.  The default is
            ``False``.  This setting has no effect in idna 3.11 and later
            as transitional support has been removed.
        :param bool allow_pure_ascii: If ``True``, then a label which
            consists of only ASCII characters is allowed.  This is less
            strict than regular IDNA 2008, but is also necessary for mixed
            names, e.g. a name starting with ``_sip._tcp.`` and ending
            in an IDN suffix which would otherwise be disallowed.  The
            default is ``False``.
        :param bool strict_decode: If ``True``, then IDNA2008 checking
            is done when decoding.  This can cause failures if the name
            was encoded with IDNA2003.  The default is ``False``.
        """
        super().__init__()
        self.uts_46 = uts_46
        self.transitional = transitional
        self.allow_pure_ascii = allow_pure_ascii
        self.strict_decode = strict_decode

    def encode(self, label: str) -> bytes:
        if label == "":
            return b""
        if self.allow_pure_ascii and is_all_ascii(label):
            encoded = label.encode("ascii")
            if len(encoded) > 63:
                raise LabelTooLong
            return encoded
        if not have_idna_2008:
            raise NoIDNA2008
        try:
            if self.uts_46:
                # pylint: disable=possibly-used-before-assignment
                label = idna.uts46_remap(label, False, self.transitional)
            return idna.alabel(label)
        except idna.IDNAError as e:
            if e.args[0] == "Label too long":
                raise LabelTooLong
            else:
                raise IDNAException(idna_exception=e)

    def decode(self, label: bytes) -> str:
        if not self.strict_decode:
            return super().decode(label)
        if label == b"":
            return ""
        if not have_idna_2008:
            raise NoIDNA2008
        try:
            ulabel = idna.ulabel(label)
            if self.uts_46:
                ulabel = idna.uts46_remap(ulabel, False, self.transitional)
            return _escapify(ulabel)
        except (idna.IDNAError, UnicodeError) as e:
            raise IDNAException(idna_exception=e)


IDNA_2003_Practical = IDNA2003Codec(False)
IDNA_2003_Strict = IDNA2003Codec(True)
IDNA_2003 = IDNA_2003_Practical
IDNA_2008_Practical = IDNA2008Codec(True, False, True, False)
IDNA_2008_UTS_46 = IDNA2008Codec(True, False, False, False)
IDNA_2008_Strict = IDNA2008Codec(False, False, False, True)
IDNA_2008_Transitional = IDNA2008Codec(True, True, False, False)
IDNA_2008 = IDNA_2008_Practical
if have_idna_2008:
    IDNA_DEFAULT = IDNA_2008_Practical
else:
    IDNA_DEFAULT = IDNA_2003_Practical


def set_default_idna_codec(idna_codec: IDNACodec):
    """Set the default IDNA codec."""
    global IDNA_DEFAULT
    IDNA_DEFAULT = idna_codec


def _validate_labels(labels: tuple[bytes, ...]) -> None:
    """Check for empty labels in the middle of a label sequence,
    labels that are too long, and for too many labels.

    :raises dns.name.NameTooLong: if the name as a whole is too long.
    :raises dns.name.EmptyLabel: if a label is empty (i.e. the root
        label) and appears in a position other than the end of the label
        sequence.
    """

    l = len(labels)
    total = 0
    i = -1
    j = 0
    for label in labels:
        ll = len(label)
        total += ll + 1
        if ll > 63:
            raise LabelTooLong
        if i < 0 and label == b"":
            i = j
        j += 1
    if total > 255:
        raise NameTooLong
    if i >= 0 and i != l - 1:
        raise EmptyLabel


def _maybe_convert_to_binary(label: bytes | str) -> bytes:
    """If label is ``str``, convert it to ``bytes``.  If it is already
    ``bytes`` just return it.

    """

    if isinstance(label, bytes):
        return label
    else:
        return label.encode()


@dataclasses.dataclass(frozen=True)
class NameStyle(BaseStyle):
    """Name text styles.

    :param bool omit_final_dot: If ``True``, don't emit the final dot
        (denoting the root label) for absolute names.  The default is
        ``False``.
    :param idna_codec: The IDNA decoder to use.  The default is ``None``,
        which means all text is in the standard DNS zonefile format, i.e.
        punycode will not be decoded.
    :type idna_codec: :py:class:`dns.name.IDNACodec` or ``None``
    :param origin: If ``None`` (the default), the name's relativity is not
        altered before conversion to text.  Otherwise, if *relativize* is
        ``True`` the name is relativized, and if *relativize* is ``False``
        the name is derelativized.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param bool relativize: Controls the direction of relativization when
        *origin* is set.
    """

    omit_final_dot: bool = False
    idna_codec: IDNACodec | None = None
    origin: "Name | None" = None
    relativize: bool = False


@dns.immutable.immutable
class Name:
    """A DNS name.

    The dns.name.Name class represents a DNS name as a tuple of
    labels.  Each label is a ``bytes`` in DNS wire format.  Instances
    of the class are immutable.
    """

    __slots__ = ["labels"]

    def __init__(self, labels: Iterable[bytes | str]):
        """Initialize a DNS name.

        :param labels: An iterable whose values are ``str`` or ``bytes``.
        """

        blabels = [_maybe_convert_to_binary(x) for x in labels]
        self.labels = tuple(blabels)
        _validate_labels(self.labels)

    def __copy__(self):
        return Name(self.labels)

    def __deepcopy__(self, memo):
        return Name(copy.deepcopy(self.labels, memo))

    def __getstate__(self):
        # Names can be pickled
        return {"labels": self.labels}

    def __setstate__(self, state):
        super().__setattr__("labels", state["labels"])
        _validate_labels(self.labels)

    def is_absolute(self) -> bool:
        """Is the most significant label of this name the root label?

        :rtype: bool
        """

        return len(self.labels) > 0 and self.labels[-1] == b""

    def is_wild(self) -> bool:
        """Is this name wild?  (I.e. Is the least significant label ``'*'``?)

        :rtype: bool
        """

        return len(self.labels) > 0 and self.labels[0] == b"*"

    def __hash__(self) -> int:
        """Return a case-insensitive hash of the name.

        :rtype: int
        """

        # Hash the labels as a tuple so the label boundaries are part of the
        # hash and names like "a.bc" and "ab.c" do not collide.  The old hash
        # folded every label byte into one accumulator with no separators, so
        # any two names with the same concatenated (lowercased) label bytes
        # shared a hash value, which is trivial to force in bulk and turns any
        # dict/set keyed by Name (the message index, zone nodes, the resolver
        # cache) into O(n) lookups on crafted input.
        return hash(tuple(label.lower() for label in self.labels))

    def fullcompare(self, other: "Name") -> tuple[NameRelation, int, int]:
        """Compare two names, returning a 3-tuple
        ``(relation, order, nlabels)``.

        *relation* describes the relationship between the names, and is one
        of: :py:attr:`dns.name.NameRelation.NONE`,
        :py:attr:`dns.name.NameRelation.SUPERDOMAIN`,
        :py:attr:`dns.name.NameRelation.SUBDOMAIN`,
        :py:attr:`dns.name.NameRelation.EQUAL`, or
        :py:attr:`dns.name.NameRelation.COMMONANCESTOR`.

        *order* is < 0 if *self* < *other*, > 0 if *self* > *other*, and ==
        0 if *self* == *other*.  A relative name is always less than an
        absolute name.  If both names have the same relativity, then
        the DNSSEC order relation is used to order them.

        *nlabels* is the number of significant labels that the two names
        have in common.

        Here are some examples.  Names ending in "." are absolute names,
        those not ending in "." are relative names.

        =============  =============  ===========  =====  =======
        self           other          relation     order  nlabels
        =============  =============  ===========  =====  =======
        www.example.   www.example.   equal        0      3
        www.example.   example.       subdomain    > 0    2
        example.       www.example.   superdomain  < 0    2
        example1.com.  example2.com.  common anc.  < 0    2
        example1       example2.      none         < 0    0
        example1.      example2       none         > 0    0
        =============  =============  ===========  =====  =======

        :param other: The name to compare with.
        :type other: :py:class:`dns.name.Name`
        :returns: A 3-tuple ``(relation, order, nlabels)``.
        :rtype: tuple[:py:class:`dns.name.NameRelation`, int, int]
        """

        sabs = self.is_absolute()
        oabs = other.is_absolute()
        if sabs != oabs:
            if sabs:
                return (NameRelation.NONE, 1, 0)
            else:
                return (NameRelation.NONE, -1, 0)
        l1 = len(self.labels)
        l2 = len(other.labels)
        ldiff = l1 - l2
        if ldiff < 0:
            l = l1
        else:
            l = l2

        order = 0
        nlabels = 0
        namereln = NameRelation.NONE
        while l > 0:
            l -= 1
            l1 -= 1
            l2 -= 1
            label1 = self.labels[l1].lower()
            label2 = other.labels[l2].lower()
            if label1 < label2:
                order = -1
                if nlabels > 0:
                    namereln = NameRelation.COMMONANCESTOR
                return (namereln, order, nlabels)
            elif label1 > label2:
                order = 1
                if nlabels > 0:
                    namereln = NameRelation.COMMONANCESTOR
                return (namereln, order, nlabels)
            nlabels += 1
        order = ldiff
        if ldiff < 0:
            namereln = NameRelation.SUPERDOMAIN
        elif ldiff > 0:
            namereln = NameRelation.SUBDOMAIN
        else:
            namereln = NameRelation.EQUAL
        return (namereln, order, nlabels)

    def is_subdomain(self, other: "Name") -> bool:
        """Is self a subdomain of other?

        Note that the notion of subdomain includes equality, e.g.
        ``dnspython.org`` is a subdomain of itself.

        :rtype: bool
        """

        nr, _, _ = self.fullcompare(other)
        if nr == NameRelation.SUBDOMAIN or nr == NameRelation.EQUAL:
            return True
        return False

    def is_superdomain(self, other: "Name") -> bool:
        """Is self a superdomain of other?

        Note that the notion of superdomain includes equality, e.g.
        ``dnspython.org`` is a superdomain of itself.

        :rtype: bool
        """

        nr, _, _ = self.fullcompare(other)
        if nr == NameRelation.SUPERDOMAIN or nr == NameRelation.EQUAL:
            return True
        return False

    def canonicalize(self) -> "Name":
        """Return a name which is equal to the current name, but is in
        DNSSEC canonical form.

        :rtype: :py:class:`dns.name.Name`
        """

        return Name([x.lower() for x in self.labels])

    def __eq__(self, other):
        if isinstance(other, Name):
            return self.fullcompare(other)[1] == 0
        else:
            return False

    def __ne__(self, other):
        if isinstance(other, Name):
            return self.fullcompare(other)[1] != 0
        else:
            return True

    def __lt__(self, other):
        if isinstance(other, Name):
            return self.fullcompare(other)[1] < 0
        else:
            return NotImplemented

    def __le__(self, other):
        if isinstance(other, Name):
            return self.fullcompare(other)[1] <= 0
        else:
            return NotImplemented

    def __ge__(self, other):
        if isinstance(other, Name):
            return self.fullcompare(other)[1] >= 0
        else:
            return NotImplemented

    def __gt__(self, other):
        if isinstance(other, Name):
            return self.fullcompare(other)[1] > 0
        else:
            return NotImplemented

    def __repr__(self):
        return "<DNS name " + self.__str__() + ">"

    def __str__(self):
        return self.to_text(False)

    def to_text(
        self, omit_final_dot: bool = False, style: NameStyle | None = None
    ) -> str:
        """Convert name to DNS text format.

        :param bool omit_final_dot: If ``True``, don't emit the final dot
            (denoting the root label) for absolute names.  The default is
            ``False``.
        :param style: If specified, the style overrides the other parameters.
        :type style: :py:class:`dns.name.NameStyle` or ``None``
        :rtype: str
        """
        if style is None:
            style = NameStyle(omit_final_dot=omit_final_dot)
        return self.to_styled_text(style)

    def to_unicode(
        self,
        omit_final_dot: bool = False,
        idna_codec: IDNACodec | None = None,
        style: NameStyle | None = None,
    ) -> str:
        """Convert name to DNS text format.

        IDN ACE labels are converted to Unicode using the specified codec.

        :param bool omit_final_dot: If ``True``, don't emit the final dot
            (denoting the root label) for absolute names.  The default is
            ``False``.
        :param idna_codec: The IDNA codec to use for decoding ACE labels.
            If ``None``, the default IDNA codec is used.
        :type idna_codec: :py:class:`dns.name.IDNACodec` or ``None``
        :param style: If specified, the style overrides the other parameters.
        :type style: :py:class:`dns.name.NameStyle` or ``None``
        :rtype: str
        """
        if idna_codec is None:
            idna_codec = IDNA_DEFAULT
        if style is None:
            style = NameStyle(omit_final_dot=omit_final_dot, idna_codec=idna_codec)
        return self.to_styled_text(style)

    def to_styled_text(self, style: NameStyle) -> str:
        """Convert name to text format, applying the style.

        See the documentation for :py:class:`dns.name.NameStyle` for a description
        of the style parameters.

        :param style: The style to apply.
        :type style: :py:class:`dns.name.NameStyle`
        :rtype: str
        """

        name = self.choose_relativity(style.origin, style.relativize)
        if len(name.labels) == 0:
            return "@"
        if len(name.labels) == 1 and name.labels[0] == b"":
            return "."
        if style.omit_final_dot and name.is_absolute():
            l = name.labels[:-1]
        else:
            l = name.labels
        if style.idna_codec is None:
            if not b"".join(l).translate(None, _unescaped):
                # No label has anything to escape (which also means no label
                # has a "."), so this is the same as escaping each label.
                return b".".join(l).decode("ascii")
            return ".".join(map(_escapify, l))
        else:
            return ".".join([style.idna_codec.decode(x) for x in l])

    def to_digestable(self, origin: "Name | None" = None) -> bytes:
        """Convert name to a format suitable for digesting in hashes.

        The name is canonicalized and converted to uncompressed wire
        format.  All names in wire format are absolute.  If the name
        is a relative name, then an origin must be supplied.

        :param origin: If the name is relative and *origin* is not ``None``,
            then *origin* will be appended to the name.
        :type origin: :py:class:`dns.name.Name` or ``None``
        :raises dns.name.NeedAbsoluteNameOrOrigin: if the name is relative
            and no origin was provided.
        :rtype: bytes
        """

        digest = self.to_wire(origin=origin, canonicalize=True)
        assert digest is not None
        return digest

    def to_wire(
        self,
        file: Any | None = None,
        compress: CompressType | None = None,
        origin: "Name | None" = None,
        canonicalize: bool = False,
    ) -> bytes | None:
        """Convert name to wire format, possibly compressing it.

        :param file: The file where the name is emitted (typically an
            ``io.BytesIO`` file).  If ``None`` (the default), a ``bytes``
            containing the wire name will be returned.
        :param compress: The compression table to use.  If ``None`` (the
            default), names will not be compressed.  Note that the compression
            code assumes that compression offset 0 is the start of *file*,
            and thus compression will not be correct if this is not the case.
        :type compress: dict or ``None``
        :param origin: If the name is relative and *origin* is not ``None``,
            then *origin* will be appended to it.
        :type origin: :py:class:`dns.name.Name` or ``None``
        :param bool canonicalize: Whether the name should be canonicalized;
            that is, converted to a format suitable for digesting in hashes.
        :raises dns.name.NeedAbsoluteNameOrOrigin: if the name is relative
            and no origin was provided.
        :returns: ``None`` if *file* is provided, otherwise the wire format
            as ``bytes``.
        :rtype: bytes or ``None``
        """

        if file is None:
            out = bytearray()
            for label in self.labels:
                out.append(len(label))
                if canonicalize:
                    out += label.lower()
                else:
                    out += label
            if not self.is_absolute():
                if origin is None or not origin.is_absolute():
                    raise NeedAbsoluteNameOrOrigin
                for label in origin.labels:
                    out.append(len(label))
                    if canonicalize:
                        out += label.lower()
                    else:
                        out += label
            return bytes(out)

        labels: Iterable[bytes]
        if not self.is_absolute():
            if origin is None or not origin.is_absolute():
                raise NeedAbsoluteNameOrOrigin
            labels = list(self.labels)
            labels.extend(list(origin.labels))
        else:
            labels = self.labels
        i = 0
        for label in labels:
            if compress is not None:
                n = Name(labels[i:])
                i += 1
                pos = compress.get(n)
            else:
                pos = None
            if pos is not None:
                value = 0xC000 + pos
                s = struct.pack("!H", value)
                file.write(s)
                break
            else:
                if compress is not None and len(n) > 1:
                    pos = file.tell()
                    if pos <= 0x3FFF:
                        compress[n] = pos
                l = len(label)
                file.write(struct.pack("!B", l))
                if l > 0:
                    if canonicalize:
                        file.write(label.lower())
                    else:
                        file.write(label)
        return None

    def __len__(self) -> int:
        """The length of the name (in labels).

        :rtype: int
        """

        return len(self.labels)

    def __getitem__(self, index: Any) -> Any:
        return self.labels[index]

    def __add__(self, other):
        return self.concatenate(other)

    def __sub__(self, other):
        return self.relativize(other)

    def split(self, depth: int) -> tuple["Name", "Name"]:
        """Split a name into a prefix and suffix names at the specified depth.

        :param int depth: The number of labels in the suffix.
        :raises ValueError: if *depth* is not >= 0 and <= the length of the
            name.
        :returns: A ``(prefix, suffix)`` tuple.
        :rtype: tuple[:py:class:`dns.name.Name`, :py:class:`dns.name.Name`]
        """

        l = len(self.labels)
        if depth == 0:
            return (self, empty)
        elif depth == l:
            return (empty, self)
        elif depth < 0 or depth > l:
            raise ValueError("depth must be >= 0 and <= the length of the name")
        return (Name(self[:-depth]), Name(self[-depth:]))

    def concatenate(self, other: "Name") -> "Name":
        """Return a new name which is the concatenation of self and other.

        :param other: The name to concatenate.
        :type other: :py:class:`dns.name.Name`
        :raises dns.name.AbsoluteConcatenation: if the name is absolute and
            *other* is not the empty name.
        :rtype: :py:class:`dns.name.Name`
        """

        if self.is_absolute() and len(other) > 0:
            raise AbsoluteConcatenation
        labels = list(self.labels)
        labels.extend(list(other.labels))
        return Name(labels)

    def relativize(self, origin: "Name") -> "Name":
        """If the name is a subdomain of *origin*, return a new name which is
        the name relative to origin.  Otherwise return the name.

        For example, relativizing ``www.dnspython.org.`` to origin
        ``dnspython.org.`` returns the name ``www``.  Relativizing ``example.``
        to origin ``dnspython.org.`` returns ``example.``.

        :param origin: The origin to relativize against.
        :type origin: :py:class:`dns.name.Name`
        :rtype: :py:class:`dns.name.Name`
        """

        if self.is_subdomain(origin) and origin != empty:
            return Name(self[: -len(origin)])
        else:
            return self

    def derelativize(self, origin: "Name") -> "Name":
        """If the name is a relative name, return a new name which is the
        concatenation of the name and origin.  Otherwise return the name.

        For example, derelativizing ``www`` to origin ``dnspython.org.``
        returns the name ``www.dnspython.org.``.  Derelativizing ``example.``
        to origin ``dnspython.org.`` returns ``example.``.

        :param origin: The origin to append.
        :type origin: :py:class:`dns.name.Name`
        :rtype: :py:class:`dns.name.Name`
        """

        if not self.is_absolute():
            return self.concatenate(origin)
        else:
            return self

    def choose_relativity(
        self, origin: "Name | None" = None, relativize: bool = True
    ) -> "Name":
        """Return a name with the relativity desired by the caller.

        If *origin* is ``None``, then the name is returned.
        Otherwise, if *relativize* is ``True`` the name is
        relativized, and if *relativize* is ``False`` the name is
        derelativized.

        :param origin: If not ``None``, controls relativization.
        :type origin: :py:class:`dns.name.Name` or ``None``
        :param bool relativize: If ``True``, relativize; if ``False``,
            derelativize.
        :rtype: :py:class:`dns.name.Name`
        """

        if origin:
            if relativize:
                return self.relativize(origin)
            else:
                return self.derelativize(origin)
        else:
            return self

    def parent(self) -> "Name":
        """Return the parent of the name.

        For example, the parent of ``www.dnspython.org.`` is ``dnspython.org.``.

        :raises dns.name.NoParent: if the name is either the root name or the
            empty name, and thus has no parent.
        :rtype: :py:class:`dns.name.Name`
        """

        if self == root or self == empty:
            raise NoParent
        return Name(self.labels[1:])

    def predecessor(self, origin: "Name", prefix_ok: bool = True) -> "Name":
        """Return the maximal predecessor of the name in the DNSSEC ordering.

        Returns the maximal predecessor in the zone whose origin is *origin*,
        or returns the longest name under *origin* if the name is *origin*
        (i.e. wraps around to the longest name, which may still be *origin*
        due to length considerations).

        The relativity of the name is preserved, so if this name is relative
        then the method will return a relative name, and likewise if this name
        is absolute then the predecessor will be absolute.

        :param origin: The zone origin.
        :type origin: :py:class:`dns.name.Name`
        :param bool prefix_ok: If ``True`` (the default), prefixing labels is
            allowed.  Specify ``False`` when computing a maximal predecessor
            at a zone cut point.
        :rtype: :py:class:`dns.name.Name`
        """
        return _handle_relativity_and_call(
            _absolute_predecessor, self, origin, prefix_ok
        )

    def successor(self, origin: "Name", prefix_ok: bool = True) -> "Name":
        """Return the minimal successor of the name in the DNSSEC ordering.

        Returns the minimal successor in the zone whose origin is *origin*,
        or returns *origin* if the successor cannot be computed due to name
        length limitations.

        Note that *origin* is returned in the "too long" cases because wrapping
        around to the origin is how NSEC records express "end of the zone".

        The relativity of the name is preserved, so if this name is relative
        then the method will return a relative name, and likewise if this name
        is absolute then the successor will be absolute.

        :param origin: The zone origin.
        :type origin: :py:class:`dns.name.Name`
        :param bool prefix_ok: If ``True`` (the default), prefixing a new
            minimal label is allowed.  Specify ``False`` when computing a
            minimal successor at a zone cut point.
        :rtype: :py:class:`dns.name.Name`
        """
        return _handle_relativity_and_call(_absolute_successor, self, origin, prefix_ok)


#: The root name, '.'
root = Name([b""])

#: The empty name.
empty = Name([])


def from_unicode(
    text: str, origin: Name | None = root, idna_codec: IDNACodec | None = None
) -> Name:
    """Convert unicode text into a :py:class:`dns.name.Name` object.

    Labels are encoded in IDN ACE form according to rules specified by
    the IDNA codec.

    :param str text: The text to convert into a name.
    :param origin: The origin to append to non-absolute names.  The
        default is the root name.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param idna_codec: The IDNA encoder/decoder.  If ``None``, the default
        IDNA encoder/decoder is used.
    :type idna_codec: :py:class:`dns.name.IDNACodec` or ``None``
    :rtype: :py:class:`dns.name.Name`
    """

    labels = []
    label = ""
    escaping = False
    edigits = 0
    total = 0
    if idna_codec is None:
        idna_codec = IDNA_DEFAULT
    if text == "@":
        text = ""
    if text:
        if text in [".", "\u3002", "\uff0e", "\uff61"]:
            return Name([b""])  # no Unicode "u" on this constant!
        for c in text:
            if escaping:
                if edigits == 0:
                    if dns._text_util.is_ascii_digit(c):
                        total = int(c)
                        edigits += 1
                    else:
                        label += c
                        escaping = False
                else:
                    if not dns._text_util.is_ascii_digit(c):
                        raise BadEscape
                    total *= 10
                    total += int(c)
                    edigits += 1
                    if edigits == 3:
                        if total > 255:
                            raise BadEscape
                        escaping = False
                        label += chr(total)
            elif c in [".", "\u3002", "\uff0e", "\uff61"]:
                if len(label) == 0:
                    raise EmptyLabel
                labels.append(idna_codec.encode(label))
                label = ""
            elif c == "\\":
                escaping = True
                edigits = 0
                total = 0
            else:
                label += c
        if escaping:
            raise BadEscape
        if len(label) > 0:
            labels.append(idna_codec.encode(label))
        else:
            labels.append(b"")

    if (len(labels) == 0 or labels[-1] != b"") and origin is not None:
        labels.extend(list(origin.labels))
    return Name(labels)


def is_all_ascii(text: str) -> bool:
    for c in text:
        if ord(c) > 0x7F:
            return False
    return True


def from_text(
    text: bytes | str,
    origin: Name | None = root,
    idna_codec: IDNACodec | None = None,
) -> Name:
    """Convert text into a :py:class:`dns.name.Name` object.

    :param text: The text to convert into a name.
    :type text: bytes or str
    :param origin: The origin to append to non-absolute names.  The
        default is the root name.
    :type origin: :py:class:`dns.name.Name` or ``None``
    :param idna_codec: The IDNA encoder/decoder.  If ``None``, the default
        IDNA encoder/decoder is used.
    :type idna_codec: :py:class:`dns.name.IDNACodec` or ``None``
    :rtype: :py:class:`dns.name.Name`
    """

    if isinstance(text, str):
        if not is_all_ascii(text):
            # Some codepoint in the input text is > 127, so IDNA applies.
            return from_unicode(text, origin, idna_codec)
        # The input is all ASCII, so treat this like an ordinary non-IDNA
        # domain name.  Note that "all ASCII" is about the input text,
        # not the codepoints in the domain name.  E.g. if text has value
        #
        # r'\150\151\152\153\154\155\156\157\158\159'
        #
        # then it's still "all ASCII" even though the domain name has
        # codepoints > 127.
        text = text.encode("ascii")
    labels = []
    # A bytearray, as appending to bytes copies the label each time.
    label = bytearray()
    escaping = False
    edigits = 0
    total = 0
    if text == b"@":
        text = b""
    if text:
        if text == b".":
            return Name([b""])
        if isinstance(text, bytes) and b"\\" not in text:
            # No escapes, so the labels are just the text split at the dots.
            labels = text.split(b".")
            if b"" in labels[:-1]:
                raise EmptyLabel
            if labels[-1] != b"" and origin is not None:
                labels.extend(origin.labels)
            return Name(labels)
        for c in text:
            if escaping:
                if edigits == 0:
                    if _ZERO_VALUE <= c <= _NINE_VALUE:
                        total = c - _ZERO_VALUE
                        edigits += 1
                    else:
                        label.append(c)
                        escaping = False
                else:
                    if not _ZERO_VALUE <= c <= _NINE_VALUE:
                        raise BadEscape
                    total *= 10
                    total += c - _ZERO_VALUE
                    edigits += 1
                    if edigits == 3:
                        if total > 255:
                            raise BadEscape
                        escaping = False
                        label.append(total)
            elif c == _PERIOD_VALUE:
                if len(label) == 0:
                    raise EmptyLabel
                labels.append(bytes(label))
                label = bytearray()
            elif c == _BACKSLASH_VALUE:
                escaping = True
                edigits = 0
                total = 0
            else:
                label.append(c)
        if escaping:
            raise BadEscape
        if len(label) > 0:
            labels.append(bytes(label))
        else:
            labels.append(b"")
    if (len(labels) == 0 or labels[-1] != b"") and origin is not None:
        labels.extend(list(origin.labels))
    return Name(labels)


MAX_COMPRESSION_POINTER_CHAIN = 16

# A Note on Decompressability
#
# Dnspython used to be generous about decompression, being willing to decompress
# any name.  To reduce algorithmic complexity attacks, dnspython now is strict about
# where compression is permissible.  This policy is applied in the individual
# rdata parsers, and by having dns.wire.Parser.get_name() disallow compression by
# default (a breaking change for code which directly calls get_name()).
#
# For the record, here are the rules enforced in the library, which is the policy
# specified in RFC 3597:
#
#     All owner names may be compressed and decompressed.
#
#     Names in the original types that are not obsolete, namely CNAME, MX, NS, PTR,
#     and SOA are compressed in wire format and thus may be decompressed too.
#
#     Names in types RP, AFSDB, RT, SIG, PX, NXT, NAPTR, and SRV will not be
#     compressed by dnspython, but MAY be compressed when decoding wire format.
#
#     Names in all other types will not be compressed by dnspython, and MUST NOT
#     be compressed when decoding wire format.


def from_wire_parser(parser: dns.wirebase.Parser, decompress: bool = True) -> Name:
    """Convert possibly compressed wire format into a :py:class:`dns.name.Name`.

    :param parser: The wire format parser.
    :type parser: :py:class:`dns.wirebase.Parser`
    :param decompress: Is decompression allowed?
    :type decompress: bool
    :raises dns.name.BadPointer: if a compression pointer did not
        point backwards in the message.
    :raises dns.name.BadLabelType: if an invalid label type was encountered.
    :raises dns.name.DecompressionForbidden: if a name needs decompression but it is
        not allowed.
    :rtype: :py:class:`dns.name.Name`
    """

    # This is the hot spot of parsing a message, so the wire data is read
    # directly instead of with the parser's methods.
    labels = []
    wire = parser.wire
    end = parser.end
    start = current = biggest_pointer = parser.current
    hops = 0
    try:
        while True:
            if current >= end:
                raise dns.exception.FormError
            count = wire[current]
            current += 1
            if count == 0:
                break
            elif count < 64:
                label_end = current + count
                if label_end > end:
                    raise dns.exception.FormError
                labels.append(wire[current:label_end])
                current = label_end
            elif count >= 192:
                # Are compressed names allowed at all?
                if not decompress:
                    raise DecompressionForbidden
                if current >= end:
                    raise dns.exception.FormError
                pointer = (count & 0x3F) * 256 + wire[current]
                current += 1
                # For sanity, compression pointers must point backwards.
                if pointer >= biggest_pointer:
                    raise BadPointer
                biggest_pointer = pointer
                hops += 1
                if hops > MAX_COMPRESSION_POINTER_CHAIN:
                    raise PointerChainTooLong
                # The rest of the name was read already, so the parser resumes
                # after the first pointer.
                parser.furthest = max(parser.furthest, current)
                # For sanity, the entire compression target must not overlap
                # with any part of this name.
                end = start
                start = current = pointer
            else:
                raise BadLabelType
        labels.append(b"")
    finally:
        parser.furthest = max(parser.furthest, current)
        parser.current = parser.furthest
    return Name(labels)


def from_wire(message: bytes, current: int) -> tuple[Name, int]:
    """Convert possibly compressed wire format into a :py:class:`dns.name.Name`.

    :param bytes message: A ``bytes`` containing an entire DNS message in DNS
        wire form.
    :param int current: The offset of the beginning of the name from the
        start of the message.
    :raises dns.name.BadPointer: if a compression pointer did not
        point backwards in the message.
    :raises dns.name.BadLabelType: if an invalid label type was encountered.
    :returns: A tuple of the name that was read and the number of bytes of
        the wire format message which were consumed reading it.
    :rtype: tuple[:py:class:`dns.name.Name`, int]
    """

    parser = dns.wirebase.Parser(message, current)
    name = from_wire_parser(parser)
    return (name, parser.current - current)


# RFC 4471 Support

_MINIMAL_OCTET = b"\x00"
_MINIMAL_OCTET_VALUE = ord(_MINIMAL_OCTET)
_SUCCESSOR_PREFIX = Name([_MINIMAL_OCTET])
_MAXIMAL_OCTET = b"\xff"
_MAXIMAL_OCTET_VALUE = ord(_MAXIMAL_OCTET)
_AT_SIGN_VALUE = ord("@")
_LEFT_SQUARE_BRACKET_VALUE = ord("[")
_A_VALUE = ord("A")
_Z_VALUE = ord("Z")
_BACKTICK_VALUE = ord("`")
_LEFT_BRACE_VALUE = ord("{")


def _wire_length(labels):
    return functools.reduce(lambda v, x: v + len(x) + 1, labels, 0)


def _pad_to_max_name(name):
    needed = 255 - _wire_length(name.labels)
    new_labels = []
    while needed > 64:
        new_labels.append(_MAXIMAL_OCTET * 63)
        needed -= 64
    if needed >= 2:
        new_labels.append(_MAXIMAL_OCTET * (needed - 1))
    # Note we're already maximal in the needed == 1 case as while we'd like
    # to add one more byte as a new label, we can't, as adding a new non-empty
    # label requires at least 2 bytes.
    new_labels = list(reversed(new_labels))
    new_labels.extend(name.labels)
    return Name(new_labels)


def _pad_to_max_label(label, suffix_labels):
    length = len(label)
    # We have to subtract one here to account for the length byte of label.
    remaining = 255 - _wire_length(suffix_labels) - length - 1
    if remaining <= 0:
        # Shouldn't happen!
        return label
    needed = min(63 - length, remaining)
    return label + _MAXIMAL_OCTET * needed


def _absolute_predecessor(name: Name, origin: Name, prefix_ok: bool) -> Name:
    # This is the RFC 4471 predecessor algorithm using the "absolute method" of section
    # 3.1.1.
    #
    # Our caller must ensure that the name and origin are absolute, and that name is a
    # subdomain of origin.
    if name == origin:
        return _pad_to_max_name(name)
    least_significant_label = name[0]
    if least_significant_label == _MINIMAL_OCTET:
        return name.parent()
    least_octet = least_significant_label[-1]
    suffix_labels = name.labels[1:]
    if least_octet == _MINIMAL_OCTET_VALUE:
        new_labels = [least_significant_label[:-1]]
    else:
        octets = bytearray(least_significant_label)
        octet = octets[-1]
        # Decrementing needs special rules at the edges of the uppercase
        # letters, as RFC 4034 6.1 says that when comparing names,
        # uppercase letters compare as if they were their lower-case
        # equivalents.  Decrementing "[" to "@" skips nothing, as the
        # bytes between them are the uppercase letters, which compare
        # after "`", and decrementing "A", which compares as "a", must
        # go to "`" rather than "@" for the same reason.
        if octet == _LEFT_SQUARE_BRACKET_VALUE:
            octet = _AT_SIGN_VALUE
        elif octet == _A_VALUE:
            octet = _BACKTICK_VALUE
        else:
            octet -= 1
        octets[-1] = octet
        least_significant_label = bytes(octets)
        new_labels = [_pad_to_max_label(least_significant_label, suffix_labels)]
    new_labels.extend(suffix_labels)
    name = Name(new_labels)
    if prefix_ok:
        return _pad_to_max_name(name)
    else:
        return name


def _absolute_successor(name: Name, origin: Name, prefix_ok: bool) -> Name:
    # This is the RFC 4471 successor algorithm using the "absolute method" of section
    # 3.1.2.
    #
    # Our caller must ensure that the name and origin are absolute, and that name is a
    # subdomain of origin.
    if prefix_ok:
        # Try prefixing \000 as new label
        try:
            return _SUCCESSOR_PREFIX.concatenate(name)
        except NameTooLong:
            pass
    while name != origin:
        # Try extending the least significant label.
        least_significant_label = name[0]
        if len(least_significant_label) < 63:
            # We may be able to extend the least label with a minimal additional byte.
            # This is only "may" because we could have a maximal length name even though
            # the least significant label isn't maximally long.
            new_labels = [least_significant_label + _MINIMAL_OCTET]
            new_labels.extend(name.labels[1:])
            try:
                return Name(new_labels)
            except NameTooLong:
                pass
        # We can't extend the label either, so we'll try to increment the least
        # signficant non-maximal byte in it.
        octets = bytearray(least_significant_label)
        # We do this reversed iteration with an explicit indexing variable because
        # if we find something to increment, we're going to want to truncate everything
        # to the right of it.
        for i in range(len(octets) - 1, -1, -1):
            octet = octets[i]
            if octet == _MAXIMAL_OCTET_VALUE:
                # We can't increment this, so keep looking.
                continue
            # Finally, something we can increment.  We have to apply special rules
            # for incrementing "@" and "Z", sending them to "[" and "{"
            # respectively, because RFC 4034 6.1 says that when comparing names,
            # uppercase letters compare as if they were their lower-case
            # equivalents. If we increment "@" to "A", then it would compare
            # as "a", which is after "[", "\", "]", "^", "_", and "`", so we would have
            # skipped the most minimal successor, namely "[".  Incrementing "Z",
            # which compares as "z", to "[" would give a name that compares
            # before the original name.
            if octet == _AT_SIGN_VALUE:
                octet = _LEFT_SQUARE_BRACKET_VALUE
            elif octet == _Z_VALUE:
                octet = _LEFT_BRACE_VALUE
            else:
                octet += 1
            octets[i] = octet
            # We can now truncate all of the maximal values we skipped (if any)
            new_labels = [bytes(octets[: i + 1])]
            new_labels.extend(name.labels[1:])
            # We haven't changed the length of the name, so the Name constructor will
            # always work.
            return Name(new_labels)
        # We couldn't increment, so chop off the least significant label and try
        # again.
        name = name.parent()

    # We couldn't increment at all, so return the origin, as wrapping around is the
    # DNSSEC way.
    return origin


def _handle_relativity_and_call(
    function: Callable[[Name, Name, bool], Name],
    name: Name,
    origin: Name,
    prefix_ok: bool,
) -> Name:
    # Make "name" absolute if needed, ensure that the origin is absolute,
    # call function(), and then relativize the result if needed.
    if not origin.is_absolute():
        raise NeedAbsoluteNameOrOrigin
    relative = not name.is_absolute()
    if relative:
        name = name.derelativize(origin)
    elif not name.is_subdomain(origin):
        raise NeedSubdomainOfOrigin
    result_name = function(name, origin, prefix_ok)
    if relative:
        result_name = result_name.relativize(origin)
    return result_name
