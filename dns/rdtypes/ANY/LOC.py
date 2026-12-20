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

import struct

import dns._text_util
import dns.exception
import dns.immutable
import dns.rdata

_pows = tuple(10**i for i in range(0, 11))

# default values are in centimeters
_default_size = 100.0
_default_hprec = 1000000.0
_default_vprec = 1000.0

# for use by from_wire()
_MAX_LATITUDE = 0x80000000 + 90 * 3600000
_MIN_LATITUDE = 0x80000000 - 90 * 3600000
_MAX_LONGITUDE = 0x80000000 + 180 * 3600000
_MIN_LONGITUDE = 0x80000000 - 180 * 3600000

# altitude range in centimeters; the wire form is an unsigned 32-bit count of
# centimeters from a base 100,000 meters below sea level (RFC 1876 section 2)
_MIN_ALTITUDE = -10000000
_MAX_ALTITUDE = 0xFFFFFFFF - 10000000


def _exponent_of(what, desc):
    if what == 0:
        return 0
    exp = None
    for i, pow in enumerate(_pows):
        if what < pow:
            exp = i - 1
            break
    if exp is None or exp < 0:
        raise dns.exception.SyntaxError(f"{desc} value out of bounds")
    return exp


def _float_to_tuple(what):
    if what < 0:
        sign = -1
        what *= -1
    else:
        sign = 1
    what = round(what * 3600000)
    degrees = int(what // 3600000)
    what -= degrees * 3600000
    minutes = int(what // 60000)
    what -= minutes * 60000
    seconds = int(what // 1000)
    what -= int(seconds * 1000)
    what = int(what)
    return (degrees, minutes, seconds, what, sign)


def _tuple_to_float(what):
    value = float(what[0])
    value += float(what[1]) / 60.0
    value += float(what[2]) / 3600.0
    value += float(what[3]) / 3600000.0
    return float(what[4]) * value


def _encode_size(what, desc):
    what = int(what)
    exponent = _exponent_of(what, desc) & 0xF
    base = what // pow(10, exponent) & 0xF
    return base * 16 + exponent


def _decode_size(what, desc):
    exponent = what & 0x0F
    if exponent > 9:
        raise dns.exception.FormError(f"bad {desc} exponent")
    base = (what & 0xF0) >> 4
    if base > 9:
        raise dns.exception.FormError(f"bad {desc} base")
    if base == 0 and exponent != 0:
        # The octet encodes base * 10^exponent (RFC 1876 Section 2); a zero
        # base is the value 0 regardless of the exponent, but _encode_size()
        # always writes 0x00 for 0, so a non-zero exponent here is a second,
        # non-canonical encoding of 0 that would be silently rewritten and
        # would not round-trip.
        raise dns.exception.FormError(f"bad {desc}: non-canonical zero")
    return base * pow(10, exponent)


def _canonicalize_size(what, desc):
    # A size or precision is sent as a single digit times a power of ten
    # (RFC 1876 Section 2), so e.g. 123m goes on the wire as 100m.  Keep the
    # value that is actually sent, so that the attribute, the text form, and
    # the wire form of the rdata agree.
    try:
        return float(_decode_size(_encode_size(float(what), desc), desc))
    except dns.exception.SyntaxError as e:
        raise ValueError(str(e))


def _text_to_cm(what, desc, negative_ok=False):
    # RFC 1876 section 3: a value in meters with at most two decimal places,
    # optionally followed by "m", e.g. "42849672.95m".  Convert it to an integer
    # number of centimeters exactly rather than via float(), which accepts forms
    # the presentation format does not have (an exponent, "inf", "nan", "1_000",
    # a leading "+") and does not represent decimal fractions exactly, e.g.
    # float("9.29") * 100 is 928.99..., which truncates to 928.
    text = what
    if text.endswith("m"):
        text = text[:-1]
    negative = False
    if negative_ok and text.startswith("-"):
        negative = True
        text = text[1:]
    whole, _, fraction = text.partition(".")
    if (
        (whole == "" and fraction == "")
        or (whole != "" and not dns._text_util.is_ascii_digits(whole))
        or (
            fraction != ""
            and (len(fraction) > 2 or not dns._text_util.is_ascii_digits(fraction))
        )
    ):
        raise dns.exception.SyntaxError(f"bad {desc} value")
    value = int(whole or "0") * 100 + int(fraction.ljust(2, "0"))
    if negative:
        value = -value
    return value


def _check_coordinate_list(value, high):
    if len(value) != 5:
        raise ValueError("a coordinate tuple must have five elements")
    if value[0] < 0:
        raise ValueError(
            "the degrees value must be positive, use the sign field to specify a hemisphere"
        )
    if value[0] > high:
        raise ValueError(f"degrees not in range [0, {high}]")
    if value[1] < 0 or value[1] > 59:
        raise ValueError("bad minutes value")
    if value[2] < 0 or value[2] > 59:
        raise ValueError("bad seconds value")
    if value[3] < 0 or value[3] > 999:
        raise ValueError("bad milliseconds value")
    if value[4] != 1 and value[4] != -1:
        raise ValueError("bad hemisphere value")
    if value[0] == high and (value[1] != 0 or value[2] != 0 or value[3] != 0):
        raise ValueError(f"coordinate not in range [-{high}, {high}] degrees")


@dns.immutable.immutable
class LOC(dns.rdata.Rdata):
    """LOC record"""

    # see: RFC 1876

    __slots__ = [
        "latitude",
        "longitude",
        "altitude",
        "size",
        "horizontal_precision",
        "vertical_precision",
    ]

    def __init__(
        self,
        rdclass,
        rdtype,
        latitude,
        longitude,
        altitude,
        size=_default_size,
        hprec=_default_hprec,
        vprec=_default_vprec,
    ):
        """Initialize a LOC record instance.

        The parameters I{latitude} and I{longitude} may be either a 5-tuple
        of integers specifying (degrees, minutes, seconds, milliseconds, sign),
        or they may be floating point values specifying the number of
        degrees. The other parameters are floats. Size, horizontal precision,
        and vertical precision are specified in centimeters, and are rounded
        down to a value the wire format can represent (a single digit times a
        power of ten)."""

        super().__init__(rdclass, rdtype)
        if isinstance(latitude, int):
            latitude = float(latitude)
        if isinstance(latitude, float):
            latitude = _float_to_tuple(latitude)
        _check_coordinate_list(latitude, 90)
        self.latitude = tuple(latitude)  # pyright: ignore
        if isinstance(longitude, int):
            longitude = float(longitude)
        if isinstance(longitude, float):
            longitude = _float_to_tuple(longitude)
        _check_coordinate_list(longitude, 180)
        self.longitude = tuple(longitude)  # pyright: ignore
        self.altitude = float(altitude)
        self.size = _canonicalize_size(size, "size")
        self.horizontal_precision = _canonicalize_size(hprec, "horizontal precision")
        self.vertical_precision = _canonicalize_size(vprec, "vertical precision")

    def to_styled_text(self, style: dns.rdata.RdataStyle):
        if self.latitude[4] > 0:
            lat_hemisphere = "N"
        else:
            lat_hemisphere = "S"
        if self.longitude[4] > 0:
            long_hemisphere = "E"
        else:
            long_hemisphere = "W"
        text = (
            f"{self.latitude[0]} {self.latitude[1]} "
            f"{self.latitude[2]}.{self.latitude[3]:03d} {lat_hemisphere} "
            f"{self.longitude[0]} {self.longitude[1]} "
            f"{self.longitude[2]}.{self.longitude[3]:03d} {long_hemisphere} "
            f"{(self.altitude / 100.0):0.2f}m"
        )

        # do not print default values
        if (
            self.size != _default_size
            or self.horizontal_precision != _default_hprec
            or self.vertical_precision != _default_vprec
        ):
            text += (
                f" {self.size / 100.0:0.2f}m {self.horizontal_precision / 100.0:0.2f}m"
                f" {self.vertical_precision / 100.0:0.2f}m"
            )
        return text

    @classmethod
    def from_text(
        cls, rdclass, rdtype, tok, origin=None, relativize=True, relativize_to=None
    ):
        latitude = [0, 0, 0, 0, 1]
        longitude = [0, 0, 0, 0, 1]
        size = _default_size
        hprec = _default_hprec
        vprec = _default_vprec

        latitude[0] = tok.get_int()
        t = tok.get_string()
        if dns._text_util.is_ascii_digits(t):
            latitude[1] = int(t)
            t = tok.get_string()
            if "." in t:
                seconds, milliseconds = t.split(".")
                if not dns._text_util.is_ascii_digits(seconds):
                    raise dns.exception.SyntaxError("bad latitude seconds value")
                latitude[2] = int(seconds)
                l = len(milliseconds)
                if l == 0 or l > 3 or not dns._text_util.is_ascii_digits(milliseconds):
                    raise dns.exception.SyntaxError("bad latitude milliseconds value")
                if l == 1:
                    m = 100
                elif l == 2:
                    m = 10
                else:
                    m = 1
                latitude[3] = m * int(milliseconds)
                t = tok.get_string()
            elif dns._text_util.is_ascii_digits(t):
                latitude[2] = int(t)
                t = tok.get_string()
        if t == "S":
            latitude[4] = -1
        elif t != "N":
            raise dns.exception.SyntaxError("bad latitude hemisphere value")

        longitude[0] = tok.get_int()
        t = tok.get_string()
        if dns._text_util.is_ascii_digits(t):
            longitude[1] = int(t)
            t = tok.get_string()
            if "." in t:
                seconds, milliseconds = t.split(".")
                if not dns._text_util.is_ascii_digits(seconds):
                    raise dns.exception.SyntaxError("bad longitude seconds value")
                longitude[2] = int(seconds)
                l = len(milliseconds)
                if l == 0 or l > 3 or not dns._text_util.is_ascii_digits(milliseconds):
                    raise dns.exception.SyntaxError("bad longitude milliseconds value")
                if l == 1:
                    m = 100
                elif l == 2:
                    m = 10
                else:
                    m = 1
                longitude[3] = m * int(milliseconds)
                t = tok.get_string()
            elif dns._text_util.is_ascii_digits(t):
                longitude[2] = int(t)
                t = tok.get_string()
        if t == "W":
            longitude[4] = -1
        elif t != "E":
            raise dns.exception.SyntaxError("bad longitude hemisphere value")

        altitude = _text_to_cm(tok.get_string(), "altitude", True)
        if altitude < _MIN_ALTITUDE or altitude > _MAX_ALTITUDE:
            raise dns.exception.SyntaxError("altitude value out of bounds")

        tokens = tok.get_remaining(max_tokens=3)
        if len(tokens) >= 1:
            size = _text_to_cm(tokens[0].unescape().value, "size")
            if len(tokens) >= 2:
                hprec = _text_to_cm(tokens[1].unescape().value, "horizontal precision")
                if len(tokens) >= 3:
                    vprec = _text_to_cm(
                        tokens[2].unescape().value, "vertical precision"
                    )

        # Try encoding these now so we raise if they are bad
        _encode_size(size, "size")
        _encode_size(hprec, "horizontal precision")
        _encode_size(vprec, "vertical precision")

        return cls(rdclass, rdtype, latitude, longitude, altitude, size, hprec, vprec)

    def _to_wire(self, file, compress=None, origin=None, canonicalize=False):
        milliseconds = (
            self.latitude[0] * 3600000
            + self.latitude[1] * 60000
            + self.latitude[2] * 1000
            + self.latitude[3]
        ) * self.latitude[4]
        latitude = 0x80000000 + milliseconds
        milliseconds = (
            self.longitude[0] * 3600000
            + self.longitude[1] * 60000
            + self.longitude[2] * 1000
            + self.longitude[3]
        ) * self.longitude[4]
        longitude = 0x80000000 + milliseconds
        altitude = int(self.altitude) + 10000000
        size = _encode_size(self.size, "size")
        hprec = _encode_size(self.horizontal_precision, "horizontal precision")
        vprec = _encode_size(self.vertical_precision, "vertical precision")
        wire = struct.pack(
            "!BBBBIII", 0, size, hprec, vprec, latitude, longitude, altitude
        )
        file.write(wire)

    @classmethod
    def from_wire_parser(cls, rdclass, rdtype, parser, origin=None):
        (
            version,
            size,
            hprec,
            vprec,
            latitude,
            longitude,
            altitude,
        ) = parser.get_struct("!BBBBIII")
        if version != 0:
            raise dns.exception.FormError("LOC version not zero")
        if latitude < _MIN_LATITUDE or latitude > _MAX_LATITUDE:
            raise dns.exception.FormError("bad latitude")
        if latitude > 0x80000000:
            latitude = (latitude - 0x80000000) / 3600000
        else:
            latitude = -1 * (0x80000000 - latitude) / 3600000
        if longitude < _MIN_LONGITUDE or longitude > _MAX_LONGITUDE:
            raise dns.exception.FormError("bad longitude")
        if longitude > 0x80000000:
            longitude = (longitude - 0x80000000) / 3600000
        else:
            longitude = -1 * (0x80000000 - longitude) / 3600000
        altitude = float(altitude) - 10000000.0
        size = _decode_size(size, "size")
        hprec = _decode_size(hprec, "horizontal precision")
        vprec = _decode_size(vprec, "vertical precision")
        return cls(rdclass, rdtype, latitude, longitude, altitude, size, hprec, vprec)

    @property
    def float_latitude(self):
        "latitude as a floating point value"
        return _tuple_to_float(self.latitude)

    @property
    def float_longitude(self):
        "longitude as a floating point value"
        return _tuple_to_float(self.longitude)

    # replace() reads fields back under their constructor parameter names.
    @property
    def hprec(self):
        "horizontal precision in centimeters"
        return self.horizontal_precision

    @property
    def vprec(self):
        "vertical precision in centimeters"
        return self.vertical_precision
