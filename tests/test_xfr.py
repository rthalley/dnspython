# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import asyncio
import socket
import struct
import sys
import threading
import time

import pytest

import dns.asyncbackend
import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.opcode
import dns.query
import dns.transaction
import dns.tsigkeyring
import dns.versioned
import dns.xfr
import tests.util

# Some tests use a "nano nameserver" for testing.  It requires trio
# and threading, so try to import it and if it doesn't work, skip
# those tests.
try:
    from .nanonameserver import Server

    _nanonameserver_available = True
except ImportError:
    _nanonameserver_available = False

    class Server(object):
        pass


axfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN AXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 1 2 3 4 5
"""

axfr1 = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN AXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
"""
axfr2 = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;ANSWER
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 1 2 3 4 5
"""

base = """@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
"""

axfr_unexpected_origin = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN AXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN SOA foo bar 1 2 3 4 7
"""

axfr_with_nonsubdomain_glue = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN AXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
sub 300 IN NS ns1.other.
ns1.other. 300 IN A 1.2.3.4
@ 3600 IN SOA foo bar 1 2 3 4 5
"""

ixfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN SOA foo bar 1 2 3 4 5
bar.foo 300 IN MX 0 blaz.foo
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 2 2 3 4 5
ns2 3600 IN A 10.0.0.4
@ 3600 IN SOA foo bar 2 2 3 4 5
@ 3600 IN SOA foo bar 3 2 3 4 5
ns3 3600 IN A 10.0.0.3
@ 3600 IN SOA foo bar 3 2 3 4 5
@ 3600 IN NS ns2
@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN SOA foo bar 4 2 3 4 5
"""

compressed_ixfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN SOA foo bar 1 2 3 4 5
bar.foo 300 IN MX 0 blaz.foo
ns2 3600 IN A 10.0.0.2
@ 3600 IN NS ns2
@ 3600 IN SOA foo bar 4 2 3 4 5
ns2 3600 IN A 10.0.0.4
ns3 3600 IN A 10.0.0.3
@ 3600 IN SOA foo bar 4 2 3 4 5
"""

ixfr_expected = """@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN NS ns1
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.4
ns3 3600 IN A 10.0.0.3
"""

ixfr_first_message = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 4 2 3 4 5
"""

ixfr_header = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;ANSWER
"""

ixfr_body = [
    "@ 3600 IN SOA foo bar 1 2 3 4 5",
    "bar.foo 300 IN MX 0 blaz.foo",
    "ns2 3600 IN A 10.0.0.2",
    "@ 3600 IN SOA foo bar 2 2 3 4 5",
    "ns2 3600 IN A 10.0.0.4",
    "@ 3600 IN SOA foo bar 2 2 3 4 5",
    "@ 3600 IN SOA foo bar 3 2 3 4 5",
    "ns3 3600 IN A 10.0.0.3",
    "@ 3600 IN SOA foo bar 3 2 3 4 5",
    "@ 3600 IN NS ns2",
    "@ 3600 IN SOA foo bar 4 2 3 4 5",
    "@ 3600 IN SOA foo bar 4 2 3 4 5",
]

ixfrs = [ixfr_first_message]
ixfrs.extend([ixfr_header + l for l in ixfr_body])

good_empty_ixfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
"""

retry_tcp_ixfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 5 2 3 4 5
"""

# Responses with TC set, which are to be ignored whatever is in the answer section.
tc_empty_ixfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA TC
;QUESTION
example. IN IXFR
"""

tc_partial_ixfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA TC
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 5 2 3 4 5
@ 3600 IN SOA foo bar 1 2 3 4 5
"""

retry_tcp_responses = pytest.mark.parametrize(
    "response",
    [retry_tcp_ixfr, tc_empty_ixfr, tc_partial_ixfr],
    ids=["soa-only", "tc-empty", "tc-partial"],
)

bad_empty_ixfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN SOA foo bar 4 2 3 4 5
"""

unexpected_end_ixfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN SOA foo bar 1 2 3 4 5
bar.foo 300 IN MX 0 blaz.foo
ns2 3600 IN A 10.0.0.2
@ 3600 IN NS ns2
@ 3600 IN SOA foo bar 3 2 3 4 5
ns2 3600 IN A 10.0.0.4
ns3 3600 IN A 10.0.0.3
@ 3600 IN SOA foo bar 4 2 3 4 5
"""

unexpected_end_ixfr_2 = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN SOA foo bar 1 2 3 4 5
bar.foo 300 IN MX 0 blaz.foo
ns2 3600 IN A 10.0.0.2
@ 3600 IN NS ns2
"""

bad_serial_ixfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN SOA foo bar 2 2 3 4 5
bar.foo 300 IN MX 0 blaz.foo
ns2 3600 IN A 10.0.0.2
@ 3600 IN NS ns2
@ 3600 IN SOA foo bar 4 2 3 4 5
ns2 3600 IN A 10.0.0.4
ns3 3600 IN A 10.0.0.3
@ 3600 IN SOA foo bar 4 2 3 4 5
"""

ixfr_axfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 1 2 3 4 5
"""

ixfr_axfr1 = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
"""

ixfr_axfr2 = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 1 2 3 4 5
"""


def test_basic_axfr():
    z = dns.versioned.Zone("example.")
    m = dns.message.from_text(axfr, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.AXFR) as xfr:
        done = xfr.process_message(m)
        assert done
    ez = dns.zone.from_text(base, "example.")
    assert z == ez


def test_basic_axfr_unversioned():
    z = dns.zone.Zone("example.")
    m = dns.message.from_text(axfr, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.AXFR) as xfr:
        done = xfr.process_message(m)
        assert done
    ez = dns.zone.from_text(base, "example.")
    assert z == ez


def test_basic_axfr_two_parts():
    z = dns.versioned.Zone("example.")
    m1 = dns.message.from_text(axfr1, origin=z.origin, one_rr_per_rrset=True)
    m2 = dns.message.from_text(axfr2, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.AXFR) as xfr:
        done = xfr.process_message(m1)
        assert not done
        done = xfr.process_message(m2)
        assert done
    ez = dns.zone.from_text(base, "example.")
    assert z == ez


@pytest.mark.parametrize("zone_factory", [dns.zone.Zone, dns.versioned.Zone])
def test_axfr_many_types_at_one_name_is_linear(zone_factory):
    # Applying a transfer with many rdatasets at one owner name must not look
    # at every rdataset already at the node for each one added.
    count = 2000
    origin = dns.name.from_text("example.")
    big = dns.name.from_text("big", None)
    soa = dns.rrset.from_text("@", 300, "IN", "SOA", "ns h 1 2 3 4 5")
    rrsets = [soa]
    for rdtype in range(1000, 1000 + count):
        rrsets.append(dns.rrset.from_text(big, 300, "IN", f"TYPE{rdtype}", "\\# 1 00"))
    rrsets.append(soa)
    messages = []
    for i in range(0, len(rrsets), 500):
        q = dns.message.make_query(origin, "AXFR")
        m = dns.message.make_response(q)
        m.answer = rrsets[i : i + 500]
        wire = m.to_wire(origin=origin)
        assert len(wire) < 65536
        messages.append(dns.message.from_wire(wire, xfr=True, origin=origin))
    z = zone_factory("example.")
    with tests.util.count_node_work() as work:
        with dns.xfr.Inbound(z, dns.rdatatype.AXFR) as xfr:
            for m in messages:
                done = xfr.process_message(m)
        assert done
    with z.reader() as txn:
        node = txn.get_node(big)
        assert [rds.rdtype for rds in node.rdatasets] == list(range(1000, 1000 + count))
    # Before the fix these were each more than count * count / 2, i.e.
    # two million.
    assert work["match"] < 20 * count, work
    assert work["classify"] < 20 * count, work


def test_axfr_unexpected_origin():
    z = dns.versioned.Zone("example.")
    m = dns.message.from_text(
        axfr_unexpected_origin, origin=z.origin, one_rr_per_rrset=True
    )
    with dns.xfr.Inbound(z, dns.rdatatype.AXFR) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)


def test_axfr_with_non_subdomain_glue():
    z = dns.versioned.Zone("example.")
    m = dns.message.from_text(
        axfr_with_nonsubdomain_glue, origin=z.origin, one_rr_per_rrset=True
    )
    with dns.xfr.Inbound(z, dns.rdatatype.AXFR) as xfr:
        xfr.process_message(m)


def test_basic_ixfr():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(ixfr, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        done = xfr.process_message(m)
        assert done
    ez = dns.zone.from_text(ixfr_expected, "example.")
    assert z == ez


def test_basic_ixfr_unversioned():
    z = dns.zone.from_text(base, "example.")
    m = dns.message.from_text(ixfr, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        done = xfr.process_message(m)
        assert done
    ez = dns.zone.from_text(ixfr_expected, "example.")
    assert z == ez


def test_compressed_ixfr():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(compressed_ixfr, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        done = xfr.process_message(m)
        assert done
    ez = dns.zone.from_text(ixfr_expected, "example.")
    assert z == ez


def test_basic_ixfr_many_parts():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        done = False
        for text in ixfrs:
            assert not done
            m = dns.message.from_text(text, origin=z.origin, one_rr_per_rrset=True)
            done = xfr.process_message(m)
        assert done
    ez = dns.zone.from_text(ixfr_expected, "example.")
    assert z == ez


def test_good_empty_ixfr():
    z = dns.zone.from_text(ixfr_expected, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(good_empty_ixfr, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        done = xfr.process_message(m)
        assert done
    ez = dns.zone.from_text(ixfr_expected, "example.")
    assert z == ez


@retry_tcp_responses
def test_retry_tcp_ixfr(response):
    z = dns.zone.from_text(ixfr_expected, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(response, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1, is_udp=True) as xfr:
        with pytest.raises(dns.xfr.UseTCP):
            xfr.process_message(m)


def test_bad_empty_ixfr():
    z = dns.zone.from_text(ixfr_expected, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(bad_empty_ixfr, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=3) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)


def test_serial_went_backwards_ixfr():
    z = dns.zone.from_text(ixfr_expected, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(bad_empty_ixfr, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=5) as xfr:
        with pytest.raises(dns.xfr.SerialWentBackwards):
            xfr.process_message(m)


def test_ixfr_is_axfr():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(ixfr_axfr, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=0xFFFFFFFF) as xfr:
        done = xfr.process_message(m)
        assert done
    ez = dns.zone.from_text(base, "example.")
    assert z == ez


def test_ixfr_is_axfr_two_parts():
    z = dns.versioned.Zone("example.")
    m1 = dns.message.from_text(ixfr_axfr1, origin=z.origin, one_rr_per_rrset=True)
    m2 = dns.message.from_text(ixfr_axfr2, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=0xFFFFFFFF) as xfr:
        done = xfr.process_message(m1)
        assert not done
        done = xfr.process_message(m2)
        assert done
    ez = dns.zone.from_text(base, "example.")
    assert z == ez


def test_ixfr_requires_serial():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    with pytest.raises(ValueError):
        dns.xfr.Inbound(z, dns.rdatatype.IXFR)


def test_ixfr_unexpected_end_bad_diff_sequence():
    # This is where we get the end serial, but haven't seen all of
    # the expected diffs
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(
        unexpected_end_ixfr, origin=z.origin, one_rr_per_rrset=True
    )
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)


def test_udp_ixfr_unexpected_end_just_stops():
    # This is where everything looks good, but the IXFR just stops
    # in the middle.
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(
        unexpected_end_ixfr_2, origin=z.origin, one_rr_per_rrset=True
    )
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1, is_udp=True) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)


def test_ixfr_bad_serial():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(bad_serial_ixfr, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)


def test_no_udp_with_axfr():
    z = dns.versioned.Zone("example.")
    with pytest.raises(ValueError):
        with dns.xfr.Inbound(z, dns.rdatatype.AXFR, is_udp=True) as xfr:
            pass


refused = """id 1
opcode QUERY
rcode REFUSED
flags QR AA
;QUESTION
example. IN AXFR
"""

bad_qname = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
not-example. IN IXFR
"""

bad_qtype = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN AXFR
"""

soa_not_first = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
bar.foo 300 IN MX 0 blaz.foo
"""

soa_not_first_2 = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 300 IN MX 0 blaz.foo
"""

no_answer = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ADDITIONAL
bar.foo 300 IN MX 0 blaz.foo
"""

axfr_answers_after_final_soa = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN AXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 1 2 3 4 5
ns3 3600 IN A 10.0.0.3
"""


def test_refused():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(refused, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        with pytest.raises(dns.xfr.TransferError):
            xfr.process_message(m)


def test_bad_qname():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(bad_qname, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)


def test_bad_qtype():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(bad_qtype, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)


def test_soa_not_first():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(soa_not_first, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)
    m = dns.message.from_text(soa_not_first_2, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)


def test_no_answer():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(no_answer, origin=z.origin, one_rr_per_rrset=True)
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)


def test_axfr_answers_after_final_soa():
    z = dns.versioned.Zone("example.")
    m = dns.message.from_text(
        axfr_answers_after_final_soa, origin=z.origin, one_rr_per_rrset=True
    )
    with dns.xfr.Inbound(z, dns.rdatatype.AXFR) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)
    # The refusal has to leave the zone untouched; the final SOA must
    # not commit before the answers after it have been checked.
    assert z == dns.versioned.Zone("example.")


def test_ixfr_answers_after_final_soa():
    z = dns.zone.from_text(base, "example.", zone_factory=dns.versioned.Zone)
    m = dns.message.from_text(
        ixfr + "ns9 3600 IN A 10.0.0.9\n", origin=z.origin, one_rr_per_rrset=True
    )
    with dns.xfr.Inbound(z, dns.rdatatype.IXFR, serial=1) as xfr:
        with pytest.raises(dns.exception.FormError):
            xfr.process_message(m)
    assert z == dns.zone.from_text(base, "example.")


keyring = dns.tsigkeyring.from_text({"keyname.": "NjHwPsMKjdN++dOfE5iAiQ=="})

keyname = dns.name.from_text("keyname")


def test_make_query_basic():
    z = dns.versioned.Zone("example.")
    q, s = dns.xfr.make_query(z)
    assert q.question[0].rdtype == dns.rdatatype.AXFR
    assert s is None
    q, s = dns.xfr.make_query(z, serial=None)
    assert q.question[0].rdtype == dns.rdatatype.AXFR
    assert s is None
    q, s = dns.xfr.make_query(z, serial=10)
    assert q.question[0].rdtype == dns.rdatatype.IXFR
    assert q.authority[0].rdtype == dns.rdatatype.SOA
    assert q.authority[0][0].serial == 10
    assert s == 10
    with z.writer() as txn:
        txn.add("@", 300, dns.rdata.from_text("in", "soa", ". . 1 2 3 4 5"))
    q, s = dns.xfr.make_query(z)
    assert q.question[0].rdtype == dns.rdatatype.IXFR
    assert q.authority[0].rdtype == dns.rdatatype.SOA
    assert q.authority[0][0].serial == 1
    assert s == 1
    q, s = dns.xfr.make_query(z, keyring=keyring, keyname=keyname)
    assert q.question[0].rdtype == dns.rdatatype.IXFR
    assert q.authority[0].rdtype == dns.rdatatype.SOA
    assert q.authority[0][0].serial == 1
    assert s == 1
    assert q.keyname == keyname


def test_make_query_bad_serial():
    z = dns.versioned.Zone("example.")
    with pytest.raises(ValueError):
        dns.xfr.make_query(z, serial="hi")
    with pytest.raises(ValueError):
        dns.xfr.make_query(z, serial=-1)
    with pytest.raises(ValueError):
        dns.xfr.make_query(z, serial=4294967296)


def test_extract_serial_from_query():
    z = dns.versioned.Zone("example.")
    q, s = dns.xfr.make_query(z)
    xs = dns.xfr.extract_serial_from_query(q)
    assert s is None
    assert s == xs
    q, s = dns.xfr.make_query(z, serial=10)
    xs = dns.xfr.extract_serial_from_query(q)
    assert s == 10
    assert s == xs
    q = dns.message.make_query("example", "a")
    with pytest.raises(ValueError):
        dns.xfr.extract_serial_from_query(q)


class XFRNanoNameserver(Server):
    def __init__(self):
        super().__init__(origin=dns.name.from_text("example"))

    def handle(self, request):
        try:
            if request.message.question[0].rdtype == dns.rdatatype.IXFR:
                text = ixfr
            else:
                text = axfr
            r = dns.message.from_text(text, one_rr_per_rrset=True, origin=self.origin)
            r.id = request.message.id
            return r
        except Exception:
            pass


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
def test_sync_inbound_xfr():
    with XFRNanoNameserver() as ns:
        zone = dns.versioned.Zone("example")
        dns.query.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
        )
        dns.query.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
        )
        expected = dns.zone.from_text(ixfr_expected, "example")
        assert zone == expected


async def async_inbound_xfr():
    with XFRNanoNameserver() as ns:
        zone = dns.versioned.Zone("example")
        await dns.asyncquery.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
        )
        await dns.asyncquery.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
        )
        expected = dns.zone.from_text(ixfr_expected, "example")
        assert zone == expected


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
def test_asyncio_inbound_xfr():
    dns.asyncbackend.set_default_backend("asyncio")

    async def run():
        await async_inbound_xfr()

    asyncio.run(run())


#
# We don't need to do this as it's all generic code, but
# just for extra caution we do it for each backend.
#

try:
    import trio

    @pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
    def test_trio_inbound_xfr():
        dns.asyncbackend.set_default_backend("trio")

        async def run():
            await async_inbound_xfr()

        trio.run(run)

except ImportError:
    pass


class _SendTimeoutRecorded(Exception):
    pass


class _RecordingStreamSocket:
    type = socket.SOCK_STREAM

    def __init__(self):
        self.send_timeout = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def sendall(self, what, timeout):
        self.send_timeout = timeout
        raise _SendTimeoutRecorded


class _RecordingBackend:
    def __init__(self):
        self.sock = _RecordingStreamSocket()

    async def make_socket(self, *args):
        return self.sock


def test_async_inbound_xfr_tcp_send_timeout_is_relative():
    backend = _RecordingBackend()
    zone = dns.versioned.Zone("example")

    async def run():
        with pytest.raises(_SendTimeoutRecorded):
            await dns.asyncquery.inbound_xfr(
                "127.0.0.1", zone, lifetime=5, backend=backend
            )

    asyncio.run(run())
    assert 0 <= backend.sock.send_timeout <= 5


class UDPXFRNanoNameserver(Server):
    def __init__(self, response):
        super().__init__(origin=dns.name.from_text("example"))
        self.response = response
        self.did_truncation = False

    def handle(self, request):
        try:
            if request.message.question[0].rdtype == dns.rdatatype.IXFR:
                if self.did_truncation:
                    text = ixfr
                else:
                    text = self.response
                    self.did_truncation = True
            else:
                text = axfr
            r = dns.message.from_text(text, one_rr_per_rrset=True, origin=self.origin)
            r.id = request.message.id
            return r
        except Exception:
            pass


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
@retry_tcp_responses
def test_sync_retry_tcp_inbound_xfr(response):
    with UDPXFRNanoNameserver(response) as ns:
        zone = dns.versioned.Zone("example")
        dns.query.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
        )
        dns.query.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
        )
        expected = dns.zone.from_text(ixfr_expected, "example")
        assert zone == expected


async def udp_async_inbound_xfr(response):
    with UDPXFRNanoNameserver(response) as ns:
        zone = dns.versioned.Zone("example")
        await dns.asyncquery.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
        )
        await dns.asyncquery.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
        )
        expected = dns.zone.from_text(ixfr_expected, "example")
        assert zone == expected


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
@retry_tcp_responses
def test_asyncio_retry_tcp_inbound_xfr(response):
    dns.asyncbackend.set_default_backend("asyncio")

    async def run():
        await udp_async_inbound_xfr(response)

    try:
        runner = asyncio.run
    except AttributeError:

        def old_runner(awaitable):
            loop = asyncio.get_event_loop()
            return loop.run_until_complete(awaitable)

        runner = old_runner
    runner(run())


#
# The master's serial is older than ours, in a single-message IXFR response.
#
went_backwards_ixfr = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 5 2 3 4 5
"""

# Newer than what went_backwards_ixfr offers, so an IXFR from it goes backwards.
went_backwards_base = """@ 3600 IN SOA foo bar 6 2 3 4 5
@ 3600 IN NS ns1
"""


class WentBackwardsNanoNameserver(Server):
    def __init__(self):
        super().__init__(origin=dns.name.from_text("example"))

    def handle(self, request):
        try:
            r = dns.message.from_text(
                went_backwards_ixfr, one_rr_per_rrset=True, origin=self.origin
            )
            r.id = request.message.id
            return r
        except Exception:
            pass


def went_backwards_zone():
    return dns.zone.from_text(
        went_backwards_base, "example", zone_factory=dns.versioned.Zone
    )


def check_went_backwards_zone(zone):
    # Declining to raise ends the transfer without applying anything, so the
    # zone must be untouched.
    assert zone == dns.zone.from_text(went_backwards_base, "example")


#
# raise_on_serial_went_backwards has to reach dns.xfr.Inbound on both the UDP
# and the TCP path.  UDPMode.NEVER is TCP only; TRY_FIRST sends the IXFR over
# UDP first.
#
udp_modes = [dns.query.UDPMode.NEVER, dns.query.UDPMode.TRY_FIRST]


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
@pytest.mark.parametrize("udp_mode", udp_modes)
def test_sync_inbound_xfr_serial_went_backwards(udp_mode):
    with WentBackwardsNanoNameserver() as ns:
        where, port = ns.tcp_address
        with pytest.raises(dns.xfr.SerialWentBackwards):
            dns.query.inbound_xfr(
                where, went_backwards_zone(), port=port, udp_mode=udp_mode
            )
        zone = went_backwards_zone()
        dns.query.inbound_xfr(
            where,
            zone,
            port=port,
            udp_mode=udp_mode,
            raise_on_serial_went_backwards=False,
        )
        check_went_backwards_zone(zone)


async def async_inbound_xfr_serial_went_backwards(udp_mode):
    with WentBackwardsNanoNameserver() as ns:
        where, port = ns.tcp_address
        with pytest.raises(dns.xfr.SerialWentBackwards):
            await dns.asyncquery.inbound_xfr(
                where, went_backwards_zone(), port=port, udp_mode=udp_mode
            )
        zone = went_backwards_zone()
        await dns.asyncquery.inbound_xfr(
            where,
            zone,
            port=port,
            udp_mode=udp_mode,
            raise_on_serial_went_backwards=False,
        )
        check_went_backwards_zone(zone)


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
@pytest.mark.parametrize("udp_mode", udp_modes)
def test_asyncio_inbound_xfr_serial_went_backwards(udp_mode):
    dns.asyncbackend.set_default_backend("asyncio")

    async def run():
        await async_inbound_xfr_serial_went_backwards(udp_mode)

    asyncio.run(run())


try:
    import trio

    @pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
    @pytest.mark.parametrize("udp_mode", udp_modes)
    def test_trio_inbound_xfr_serial_went_backwards(udp_mode):
        dns.asyncbackend.set_default_backend("trio")

        async def run():
            await async_inbound_xfr_serial_went_backwards(udp_mode)

        trio.run(run)

except ImportError:
    pass


#
# If the request is TSIG-signed, the first and the last message of the response
# must be signed too (RFC 8945 section 5.3.1), and a transfer which is not must
# be rejected before anything is committed to the zone.
#
class TSIGXFRNanoNameserver(Server):
    def __init__(self, signed):
        super().__init__(origin=dns.name.from_text("example"), keyring=keyring)
        # Whether to sign each of the two messages of the response.
        self.signed = signed

    def handle(self, request):
        try:
            items = []
            for text, signed in zip((axfr1, axfr2), self.signed):
                r = dns.message.from_text(
                    text, one_rr_per_rrset=True, origin=self.origin
                )
                r.id = request.message.id
                if signed:
                    r.use_tsig(keyring, keyname)
                    r.request_mac = request.message.mac
                items.append(r)
            return items
        except Exception:
            pass


tsig_xfr_signed = [(True, True), (False, False), (False, True), (True, False)]


def tsig_xfr_zone_and_query():
    zone = dns.versioned.Zone("example")
    query, _ = dns.xfr.make_query(zone, keyring=keyring, keyname=keyname)
    return zone, query


def check_tsig_xfr_zone(zone, signed):
    if all(signed):
        assert zone == dns.zone.from_text(base, "example")
    else:
        # The zone must be untouched.
        assert zone == dns.versioned.Zone("example")


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
@pytest.mark.parametrize("signed", tsig_xfr_signed)
def test_sync_inbound_xfr_tsig(signed):
    with TSIGXFRNanoNameserver(signed) as ns:
        where, port = ns.tcp_address
        zone, query = tsig_xfr_zone_and_query()
        if all(signed):
            dns.query.inbound_xfr(where, zone, query, port=port)
        else:
            with pytest.raises(dns.exception.FormError):
                dns.query.inbound_xfr(where, zone, query, port=port)
        check_tsig_xfr_zone(zone, signed)


async def async_inbound_xfr_tsig(signed):
    with TSIGXFRNanoNameserver(signed) as ns:
        where, port = ns.tcp_address
        zone, query = tsig_xfr_zone_and_query()
        if all(signed):
            await dns.asyncquery.inbound_xfr(where, zone, query, port=port)
        else:
            with pytest.raises(dns.exception.FormError):
                await dns.asyncquery.inbound_xfr(where, zone, query, port=port)
        check_tsig_xfr_zone(zone, signed)


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
@pytest.mark.parametrize("signed", tsig_xfr_signed)
def test_asyncio_inbound_xfr_tsig(signed):
    dns.asyncbackend.set_default_backend("asyncio")

    async def run():
        await async_inbound_xfr_tsig(signed)

    asyncio.run(run())


try:
    import trio

    @pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
    @pytest.mark.parametrize("signed", tsig_xfr_signed)
    def test_trio_inbound_xfr_tsig(signed):
        dns.asyncbackend.set_default_backend("trio")

        async def run():
            await async_inbound_xfr_tsig(signed)

        trio.run(run)

except ImportError:
    pass


#
# Every message of the response must pass is_response() against the request
# (RFC 5936 section 2.2.1), otherwise a spoofed UDP IXFR response only has to
# hit the source port to be applied to the zone.
#
def _wrong_id(r):
    r.id ^= 1


def _no_qr(r):
    r.flags &= ~dns.flags.QR


def _wrong_opcode(r):
    r.set_opcode(dns.opcode.NOTIFY)


bad_responses = [_wrong_id, _no_qr, _wrong_opcode]


class BadResponseXFRNanoNameserver(Server):
    def __init__(self, mutate):
        super().__init__(origin=dns.name.from_text("example"))
        self.mutate = mutate

    def handle(self, request):
        try:
            r = dns.message.from_text(ixfr, one_rr_per_rrset=True, origin=self.origin)
            r.id = request.message.id
            self.mutate(r)
            return r
        except Exception:
            pass


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
@pytest.mark.parametrize("udp_mode", udp_modes)
@pytest.mark.parametrize("mutate", bad_responses)
def test_sync_inbound_xfr_bad_response(udp_mode, mutate):
    with BadResponseXFRNanoNameserver(mutate) as ns:
        where, port = ns.tcp_address
        zone = dns.zone.from_text(base, "example", zone_factory=dns.versioned.Zone)
        with pytest.raises(dns.query.BadResponse):
            dns.query.inbound_xfr(where, zone, port=port, udp_mode=udp_mode)
        assert zone == dns.zone.from_text(base, "example")


async def async_inbound_xfr_bad_response(udp_mode, mutate):
    with BadResponseXFRNanoNameserver(mutate) as ns:
        where, port = ns.tcp_address
        zone = dns.zone.from_text(base, "example", zone_factory=dns.versioned.Zone)
        with pytest.raises(dns.query.BadResponse):
            await dns.asyncquery.inbound_xfr(where, zone, port=port, udp_mode=udp_mode)
        assert zone == dns.zone.from_text(base, "example")


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
@pytest.mark.parametrize("udp_mode", udp_modes)
@pytest.mark.parametrize("mutate", bad_responses)
def test_asyncio_inbound_xfr_bad_response(udp_mode, mutate):
    dns.asyncbackend.set_default_backend("asyncio")

    async def run():
        await async_inbound_xfr_bad_response(udp_mode, mutate)

    asyncio.run(run())


try:
    import trio

    @pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
    @pytest.mark.parametrize("udp_mode", udp_modes)
    @pytest.mark.parametrize("mutate", bad_responses)
    def test_trio_inbound_xfr_bad_response(udp_mode, mutate):
        dns.asyncbackend.set_default_backend("trio")

        async def run():
            await async_inbound_xfr_bad_response(udp_mode, mutate)

        trio.run(run)

except ImportError:
    pass


#
# Messages after the first one may have an empty question section (RFC 5936
# section 2.2.1), and that is still accepted.
#
axfr_part1 = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;QUESTION
example. IN AXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
"""

axfr_part2 = """id 1
opcode QUERY
rcode NOERROR
flags QR AA
;ANSWER
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 1 2 3 4 5
"""


class EmptyQuestionXFRNanoNameserver(Server):
    def __init__(self, first_empty=False):
        super().__init__(origin=dns.name.from_text("example"))
        self.first_empty = first_empty

    def handle(self, request):
        try:
            messages = [
                dns.message.from_text(text, one_rr_per_rrset=True, origin=self.origin)
                for text in (axfr_part1, axfr_part2)
            ]
            for r in messages:
                r.id = request.message.id
            if self.first_empty:
                messages[0].question = []
            return messages
        except Exception:
            pass


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
def test_sync_inbound_xfr_empty_question():
    with EmptyQuestionXFRNanoNameserver() as ns:
        where, port = ns.tcp_address
        zone = dns.versioned.Zone("example")
        dns.query.inbound_xfr(where, zone, port=port)
        assert zone == dns.zone.from_text(base, "example")
    with EmptyQuestionXFRNanoNameserver(first_empty=True) as ns:
        where, port = ns.tcp_address
        zone = dns.versioned.Zone("example")
        with pytest.raises(dns.query.BadResponse):
            dns.query.inbound_xfr(where, zone, port=port)


@pytest.mark.skipif(not _nanonameserver_available, reason="requires nanonameserver")
def test_asyncio_inbound_xfr_empty_question():
    dns.asyncbackend.set_default_backend("asyncio")

    async def run():
        with EmptyQuestionXFRNanoNameserver() as ns:
            where, port = ns.tcp_address
            zone = dns.versioned.Zone("example")
            await dns.asyncquery.inbound_xfr(where, zone, port=port)
            assert zone == dns.zone.from_text(base, "example")
        with EmptyQuestionXFRNanoNameserver(first_empty=True) as ns:
            where, port = ns.tcp_address
            zone = dns.versioned.Zone("example")
            with pytest.raises(dns.query.BadResponse):
                await dns.asyncquery.inbound_xfr(where, zone, port=port)

    asyncio.run(run())


class _StreamingPrimary:
    """A plain TCP server which answers one AXFR for "example."

    If *records* is ``None`` it streams answer messages without ever sending
    the closing SOA, as fast as the client reads them, until *duration* seconds
    have passed; then it closes the connection.  Otherwise it sends *records*
    A records and ends the transfer properly.
    """

    def __init__(self, records=None, duration=3.0):
        self.records = records
        self.duration = duration
        self.origin = dns.name.from_text("example")
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.address = self.listener.getsockname()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.listener.close()
        self.thread.join(self.duration + 5)

    def _message(self, id, text):
        r = dns.message.from_text(text, one_rr_per_rrset=True, origin=self.origin)
        r.id = id
        wire = r.to_wire(origin=self.origin)
        return struct.pack("!H", len(wire)) + wire

    def _read_exactly(self, conn, count):
        data = b""
        while len(data) < count:
            chunk = conn.recv(count - len(data))
            if chunk == b"":
                raise EOFError
            data += chunk
        return data

    def _run(self):
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        soa = "@ 300 IN SOA ns hostmaster 1 7200 900 1209600 86400\n"
        header = "id 1\nopcode QUERY\nrcode NOERROR\nflags AA QR\n"
        with conn:
            try:
                (l,) = struct.unpack("!H", self._read_exactly(conn, 2))
                q = dns.message.from_wire(self._read_exactly(conn, l))
                first = self._message(
                    q.id,
                    header + ";QUESTION\nexample. IN AXFR\n;ANSWER\n" + soa,
                )
                conn.sendall(first)
                if self.records is None:
                    more = self._message(
                        q.id, header + ";ANSWER\nfiller 300 IN A 10.0.0.1\n"
                    )
                    # Send many messages per call so that the client always
                    # has data waiting and its reads never block.
                    more = more * 4096
                    deadline = time.time() + self.duration
                    while time.time() < deadline:
                        conn.sendall(more)
                else:
                    rrs = "".join(
                        f"n{i} 300 IN A 10.0.0.1\n" for i in range(self.records)
                    )
                    conn.sendall(self._message(q.id, header + ";ANSWER\n" + rrs + soa))
            except (OSError, EOFError):
                pass


def test_sync_inbound_xfr_lifetime_bounds_streaming_peer():
    # The peer never makes the socket block, so the expiration checks in the
    # socket helpers never run; the lifetime must still end the transfer.
    with _StreamingPrimary() as primary:
        zone = dns.versioned.Zone("example")
        start = time.time()
        with pytest.raises(dns.exception.Timeout):
            dns.query.inbound_xfr(
                primary.address[0], zone, port=primary.address[1], lifetime=0.5
            )
        assert time.time() - start < 2.0


def test_sync_xfr_lifetime_bounds_streaming_peer():
    with _StreamingPrimary() as primary:
        start = time.time()
        with pytest.raises(dns.exception.Timeout):
            for _ in dns.query.xfr(
                primary.address[0], "example", port=primary.address[1], lifetime=0.5
            ):
                pass
        assert time.time() - start < 2.0


@pytest.mark.parametrize("backend", ["asyncio", "trio"])
def test_async_inbound_xfr_lifetime_bounds_streaming_peer(backend):
    if backend == "trio":
        trio = pytest.importorskip("trio")
    dns.asyncbackend.set_default_backend(backend)

    async def run(primary):
        zone = dns.versioned.Zone("example")
        start = time.time()
        with pytest.raises(dns.exception.Timeout):
            await dns.asyncquery.inbound_xfr(
                primary.address[0], zone, port=primary.address[1], lifetime=0.5
            )
        assert time.time() - start < 2.0

    with _StreamingPrimary() as primary:
        if backend == "trio":
            trio.run(run, primary)
        else:
            asyncio.run(run(primary))


def test_sync_inbound_xfr_transaction_setup():
    with _StreamingPrimary(records=200) as primary:
        zone = dns.versioned.Zone("example")
        limiter = dns.transaction.TransactionLimiter(100)
        with pytest.raises(dns.transaction.TooManyChanges):
            dns.query.inbound_xfr(
                primary.address[0],
                zone,
                port=primary.address[1],
                lifetime=10,
                transaction_setup=limiter,
            )
        # nothing was committed
        assert zone.get_rdataset("@", "SOA") is None
    with _StreamingPrimary(records=200) as primary:
        zone = dns.versioned.Zone("example")
        limiter = dns.transaction.TransactionLimiter(1000)
        dns.query.inbound_xfr(
            primary.address[0],
            zone,
            port=primary.address[1],
            lifetime=10,
            transaction_setup=limiter,
        )
        assert zone.get_rdataset("n199", "A") is not None
        assert limiter.changes == 201


def test_asyncio_inbound_xfr_transaction_setup():
    dns.asyncbackend.set_default_backend("asyncio")

    async def run(primary, limit):
        zone = dns.versioned.Zone("example")
        await dns.asyncquery.inbound_xfr(
            primary.address[0],
            zone,
            port=primary.address[1],
            lifetime=10,
            transaction_setup=dns.transaction.TransactionLimiter(limit),
        )
        return zone

    with _StreamingPrimary(records=200) as primary:
        with pytest.raises(dns.transaction.TooManyChanges):
            asyncio.run(run(primary, 100))
    with _StreamingPrimary(records=200) as primary:
        zone = asyncio.run(run(primary, 1000))
        assert zone.get_rdataset("n199", "A") is not None
