# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2004-2007, 2009-2011 Nominum, Inc.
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

import dns.exception
import dns.immutable
import dns.rdtypes.rrsigbase  # lgtm[py/import-and-import-from]

# pylint: disable=unused-import
from dns.rdtypes.rrsigbase import (  # noqa: F401  lgtm[py/unused-import]
    BadSigTime,
    posixtime_to_sigtime,
    sigtime_to_posixtime,
)

# pylint: enable=unused-import


@dns.immutable.immutable
class SIG(dns.rdtypes.rrsigbase.RRSIGBase):
    """SIG record"""

    @classmethod
    def from_wire_parser(cls, rdclass, rdtype, parser, origin=None) -> "SIG":
        header = parser.get_struct("!HBBIIIH")
        signer = parser.get_name(origin, True)  # allow decompression
        signature = parser.get_remaining()
        # Not checked in __init__(), as dns.dnssec signs with an empty template.
        if len(signature) == 0:
            raise dns.exception.FormError("the signature must not be empty")
        return cls(rdclass, rdtype, *header, signer, signature)  # pyright: ignore
