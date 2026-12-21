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

import collections
import random
import struct
from collections.abc import Iterable
from typing import Any, Self

import dns._text_util
import dns.exception
import dns.ipv4
import dns.ipv6
import dns.name
import dns.rdata
import dns.rdatatype
import dns.tokenizer
import dns.wire


class Gateway:
    """A helper class for the IPSECKEY gateway and AMTRELAY relay fields"""

    name = ""

    def __init__(self, type: Any, gateway: str | dns.name.Name | None = None):
        self.type: int = dns.rdata.Rdata._as_uint8(type)
        self.gateway: str | dns.name.Name | None = gateway
        self._check()

    @classmethod
    def _invalid_type(cls, gateway_type):
        return f"invalid {cls.name} type: {gateway_type}"

    def _check(self):
        if self.type == 0:
            if self.gateway not in (".", None):
                raise SyntaxError(f"invalid {self.name} for type 0")
            self.gateway = None
        elif self.type == 1:
            # check that it's OK
            assert isinstance(self.gateway, str)
            dns.ipv4.inet_aton(self.gateway)
        elif self.type == 2:
            # check that it's OK
            assert isinstance(self.gateway, str)
            dns.ipv6.inet_aton(self.gateway)
        elif self.type == 3:
            if not isinstance(self.gateway, dns.name.Name):
                raise SyntaxError(f"invalid {self.name}; not a name")
        else:
            raise SyntaxError(self._invalid_type(self.type))

    def to_text(self, origin=None, relativize=True) -> str:
        return self.to_styled_text(
            dns.rdata.RdataStyle(origin=origin, relativize=relativize)
        )

    def to_styled_text(self, style: dns.rdata.RdataStyle) -> str:
        if self.type == 0:
            return "."
        elif self.type in (1, 2):
            assert isinstance(self.gateway, str)
            return self.gateway
        elif self.type == 3:
            assert isinstance(self.gateway, dns.name.Name)
            return self.gateway.to_styled_text(style)
        else:
            raise ValueError(self._invalid_type(self.type))  # pragma: no cover

    @classmethod
    def from_text(
        cls, gateway_type, tok, origin=None, relativize=True, relativize_to=None
    ):
        if gateway_type in (0, 1, 2):
            gateway = tok.get_string()
        elif gateway_type == 3:
            gateway = tok.get_name(origin, relativize, relativize_to)
        else:
            raise dns.exception.SyntaxError(
                cls._invalid_type(gateway_type)
            )  # pragma: no cover
        return cls(gateway_type, gateway)

    # pylint: disable=unused-argument
    def to_wire(self, file, compress=None, origin=None, canonicalize=False):
        if self.type == 0:
            pass
        elif self.type == 1:
            assert isinstance(self.gateway, str)
            file.write(dns.ipv4.inet_aton(self.gateway))
        elif self.type == 2:
            assert isinstance(self.gateway, str)
            file.write(dns.ipv6.inet_aton(self.gateway))
        elif self.type == 3:
            assert isinstance(self.gateway, dns.name.Name)
            self.gateway.to_wire(file, None, origin, False)
        else:
            raise ValueError(self._invalid_type(self.type))  # pragma: no cover

    # pylint: enable=unused-argument

    @classmethod
    def from_wire_parser(cls, gateway_type, parser, origin=None):
        if gateway_type == 0:
            gateway = None
        elif gateway_type == 1:
            gateway = dns.ipv4.inet_ntoa(parser.get_bytes(4))
        elif gateway_type == 2:
            gateway = dns.ipv6.inet_ntoa(parser.get_bytes(16))
        elif gateway_type == 3:
            gateway = parser.get_name(origin)
        else:
            raise dns.exception.FormError(cls._invalid_type(gateway_type))
        return cls(gateway_type, gateway)


class Bitmap:
    """A helper class for the NSEC/NSEC3/CSYNC type bitmaps"""

    type_name = ""

    def __init__(self, windows: Iterable[tuple[int, bytes]] | None = None):
        last_window = -1
        if windows is None:
            windows = []
        self.windows: list[tuple[int, bytes]] = []
        for window, bitmap in windows:
            if not isinstance(window, int):
                raise ValueError(f"bad {self.type_name} window type")
            if window <= last_window:
                raise ValueError(f"bad {self.type_name} window order")
            if window > 255:
                raise ValueError(f"bad {self.type_name} window number")
            last_window = window
            if not isinstance(bitmap, bytes):
                raise ValueError(f"bad {self.type_name} octets type")
            if len(bitmap) == 0 or len(bitmap) > 32:
                raise ValueError(f"bad {self.type_name} octets")
            if bitmap[-1] == 0:
                # RFC 4034 section 4.1.2: blocks with no types present must not
                # be included and trailing zero octets must be omitted, so the
                # last octet of a window's bitmap is always non-zero.
                raise ValueError(f"bad {self.type_name} octets: trailing zero octet")
            self.windows.append((window, bitmap))

    def to_text(self) -> str:
        text = ""
        for window, bitmap in self.windows:
            bits = []
            for i, byte in enumerate(bitmap):
                for j in range(0, 8):
                    if byte & (0x80 >> j):
                        rdtype = dns.rdatatype.RdataType.make(window * 256 + i * 8 + j)
                        bits.append(dns.rdatatype.to_text(rdtype))
            text += " " + " ".join(bits)
        return text

    @classmethod
    def from_text(cls, tok: "dns.tokenizer.Tokenizer") -> Self:
        rdtypes = []
        for token in tok.get_remaining():
            rdtype = dns.rdatatype.from_text(token.unescape().value)
            # RFC 4035 says you MUST NOT send "pseudo-types" like TYPE0, AXFR, etc.
            # but also says you MUST ignore them if you see them.  We used to
            # ban TYPE0 here, but this means TYPE0 doesn't "round trip" if we
            # get one in an AXFR, for example, and write it to a zonefile.  So,
            # to promote round-tripping, we no longer object to it.
            rdtypes.append(rdtype)
        return cls.from_rdtypes(rdtypes)

    @classmethod
    def from_rdtypes(cls, rdtypes: list[dns.rdatatype.RdataType]) -> Self:
        rdtypes = sorted(rdtypes)
        window = 0
        octets = 0
        prior_rdtype = None
        bitmap = bytearray(b"\0" * 32)
        windows = []
        for rdtype in rdtypes:
            if rdtype == prior_rdtype:
                continue
            prior_rdtype = rdtype
            new_window = rdtype // 256
            if new_window != window:
                if octets != 0:
                    windows.append((window, bytes(bitmap[0:octets])))
                bitmap = bytearray(b"\0" * 32)
                window = new_window
            offset = rdtype % 256
            byte = offset // 8
            bit = offset % 8
            octets = byte + 1
            bitmap[byte] = bitmap[byte] | (0x80 >> bit)
        if octets != 0:
            windows.append((window, bytes(bitmap[0:octets])))
        return cls(windows)

    def to_wire(self, file: Any) -> None:
        for window, bitmap in self.windows:
            file.write(struct.pack("!BB", window, len(bitmap)))
            file.write(bitmap)

    @classmethod
    def from_wire_parser(cls, parser: "dns.wire.Parser") -> Self:
        windows = []
        while parser.remaining() > 0:
            window = parser.get_uint8()
            bitmap = parser.get_counted_bytes()
            windows.append((window, bitmap))
        return cls(windows)


def _priority_table(items):
    by_priority = collections.defaultdict(list)
    for rdata in items:
        by_priority[rdata._processing_priority()].append(rdata)
    return by_priority


def priority_processing_order(iterable):
    items = list(iterable)
    if len(items) == 1:
        return items
    by_priority = _priority_table(items)
    ordered = []
    for k in sorted(by_priority.keys()):
        rdatas = by_priority[k]
        random.shuffle(rdatas)
        ordered.extend(rdatas)
    return ordered


_no_weight = 0.1


def _weighted_shuffle(rdatas):
    # Pick the rdatas one at a time, each with probability proportional to
    # its weight among those remaining.  The weights are kept in a segment
    # tree -- a binary tree whose leaves are the weights and whose internal
    # nodes are the sums of the weights below them, stored in an array with
    # the root at index 1 and the leaves starting at index size -- so that
    # finding the rdata a draw falls on, and removing it, each take
    # O(log n) time.  Scanning the remaining rdatas for every pick, as this
    # used to do, takes O(n^2) time in all.
    #
    # The draws are the ones the scan made: one random.uniform(0, total)
    # per pick while more than one rdata remains, with total reduced by the
    # weight of each rdata picked, and a draw landing exactly on a boundary
    # between two rdatas picks the later one.  A seeded random module thus
    # gives the order it gave before, apart from any difference in how the
    # tree's sums and the scan's subtractions round when a weight is
    # _no_weight.
    weights = [rdata._processing_weight() or _no_weight for rdata in rdatas]
    size = 1
    while size < len(rdatas):
        size <<= 1
    tree: list[float] = [0] * (2 * size)
    tree[size : size + len(weights)] = weights
    for node in range(size - 1, 0, -1):
        tree[node] = tree[2 * node] + tree[2 * node + 1]
    total = sum(weights)
    ordered = []
    for remaining in range(len(rdatas), 0, -1):
        # The last rdata needs no draw; 0 falls on it wherever it is.
        r = random.uniform(0, total) if remaining > 1 else 0
        node = 1
        while node < size:
            left = 2 * node
            # Go left if the draw falls there, or if nothing is left on the
            # right -- which also makes a draw of total itself, which
            # random.uniform() may return, fall on the last rdata
            # remaining, as the scan did when no weight exceeded it.
            if r < tree[left] or not tree[left + 1]:
                node = left
            else:
                r -= tree[left]
                node = left + 1
        index = node - size
        ordered.append(rdatas[index])
        total -= weights[index]
        tree[node] = 0
        node //= 2
        while node:
            tree[node] = tree[2 * node] + tree[2 * node + 1]
            node //= 2
    return ordered


def weighted_processing_order(iterable):
    items = list(iterable)
    if len(items) == 1:
        return items
    by_priority = _priority_table(items)
    ordered = []
    for k in sorted(by_priority.keys()):
        rdatas = by_priority[k]
        if len(rdatas) == 1:
            ordered.extend(rdatas)
        else:
            ordered.extend(_weighted_shuffle(rdatas))
    return ordered


def parse_formatted_hex(formatted, num_chunks, chunk_size, separator):
    chunks = formatted.split(separator)
    if len(chunks) != num_chunks:
        raise ValueError("invalid formatted hex string")
    value = b""
    for chunk in chunks:
        # As in IPv6 addresses, leading zeros in a chunk may be omitted.
        #
        # int() would also accept a sign, underscores, or surrounding
        # whitespace; the presentation format is hex digits only.
        if len(chunk) > chunk_size or not dns._text_util.is_ascii_digits(chunk, 16):
            raise ValueError("invalid formatted hex string")
        value += int(chunk, 16).to_bytes(chunk_size // 2, "big")
    return value
