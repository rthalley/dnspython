import pytest

import dns.name
import dns.rdata
import dns.rdatatype
import dns.rrset
import dns.zonefile
from dns.zonefile import read_rrsets

expected_mx_1 = dns.rrset.from_text("name.", 300, "in", "mx", "10 a.", "20 b.")
expected_mx_2 = dns.rrset.from_text("name.", 10, "in", "mx", "10 a.", "20 b.")
expected_mx_3 = dns.rrset.from_text("foo.", 10, "in", "mx", "10 a.")
expected_mx_4 = dns.rrset.from_text("bar.", 10, "in", "mx", "20 b.")
expected_mx_5 = dns.rrset.from_text("foo.example.", 10, "in", "mx", "10 a.example.")
expected_mx_6 = dns.rrset.from_text("bar.example.", 10, "in", "mx", "20 b.")
expected_mx_7 = dns.rrset.from_text("foo", 10, "in", "mx", "10 a")
expected_mx_8 = dns.rrset.from_text("bar", 10, "in", "mx", "20 b.")
expected_ns_1 = dns.rrset.from_text("name.", 300, "in", "ns", "hi.")
expected_ns_2 = dns.rrset.from_text("name.", 300, "ch", "ns", "hi.")


def equal_rrsets(a, b):
    # return True iff. a and b have the same rrsets regardless of order
    if len(a) != len(b):
        return False
    for rrset in a:
        if not rrset in b:
            return False
    return True


def test_name_ttl_rdclass_forced():
    input = """;
mx 10 a
mx 20 b.
ns hi"""
    rrsets = read_rrsets(input, name="name", ttl=300)
    assert equal_rrsets(rrsets, [expected_mx_1, expected_ns_1])
    assert rrsets[0].ttl == 300
    assert rrsets[1].ttl == 300


def test_name_ttl_rdclass_forced_rdata_split():
    input = """;
mx 10 a
ns hi
mx 20 b."""
    rrsets = read_rrsets(input, name="name", ttl=300)
    assert equal_rrsets(rrsets, [expected_mx_1, expected_ns_1])


def test_name_ttl_rdclass_rdtype_forced():
    input = """;
10 a
20 b."""
    rrsets = read_rrsets(input, name="name", ttl=300, rdtype="mx")
    assert equal_rrsets(rrsets, [expected_mx_1])


def test_name_rdclass_forced():
    input = """30 mx 10 a
10 mx 20 b.
"""
    rrsets = read_rrsets(input, name="name")
    assert equal_rrsets(rrsets, [expected_mx_2])
    assert rrsets[0].ttl == 10


def test_rdclass_forced():
    input = """;
foo 20 mx 10 a
bar 30 mx 20 b.
"""
    rrsets = read_rrsets(input)
    assert equal_rrsets(rrsets, [expected_mx_3, expected_mx_4])


def test_rdclass_forced_with_origin():
    input = """;
foo 20 mx 10 a
bar.example. 30 mx 20 b.
"""
    rrsets = read_rrsets(input, origin="example")
    assert equal_rrsets(rrsets, [expected_mx_5, expected_mx_6])


def test_rdclass_forced_with_origin_relativized():
    input = """;
foo 20 mx 10 a.example.
bar.example. 30 mx 20 b.
"""
    rrsets = read_rrsets(input, origin="example", relativize=True)
    assert equal_rrsets(rrsets, [expected_mx_7, expected_mx_8])


def test_rdclass_matching_default_tolerated():
    input = """;
foo 20 mx 10 a.example.
bar.example. 30 in mx 20 b.
"""
    rrsets = read_rrsets(input, origin="example", relativize=True, rdclass=None)
    assert equal_rrsets(rrsets, [expected_mx_7, expected_mx_8])


def test_rdclass_not_matching_default_rejected():
    input = """;
foo 20 mx 10 a.example.
bar.example. 30 ch mx 20 b.
"""
    with pytest.raises(dns.exception.SyntaxError):
        rrsets = read_rrsets(input, origin="example", relativize=True, rdclass=None)


def test_default_rdclass_is_none():
    input = ""
    with pytest.raises(TypeError):
        rrsets = read_rrsets(
            input, default_rdclass=None, origin="example", relativize=True
        )


def test_name_rdclass_rdtype_force():
    # No real-world usage should do this, but it can be specified so we test it.
    input = """;
30 10 a
10 20 b.
"""
    rrsets = read_rrsets(input, name="name", rdtype="mx")
    assert equal_rrsets(rrsets, [expected_mx_1])
    assert rrsets[0].ttl == 10


def test_rdclass_rdtype_force():
    # No real-world usage should do this, but it can be specified so we test it.
    input = """;
foo 30 10 a
bar 30 20 b.
"""
    rrsets = read_rrsets(input, rdtype="mx")
    assert equal_rrsets(rrsets, [expected_mx_3, expected_mx_4])


def test_soa_minimum_is_default_ttl():
    input = """;
example. 300 soa a. b. 1 2 3 4 5
bar mx 10 a.
"""
    rrsets = read_rrsets(input, origin="example", rfc2308_ttl=False)
    assert rrsets[0].ttl == 300
    assert rrsets[1].ttl == 5


def test_rfc2308_ttl_prefers_last_ttl():
    input = """;
example. 300 soa a. b. 1 2 3 4 5
bar mx 10 a.
"""
    rrsets = read_rrsets(input, origin="example", rfc2308_ttl=True)
    assert rrsets[0].ttl == 300
    assert rrsets[1].ttl == 300


soa_text = "300 soa a. b. 1 2 3 4 5"


@pytest.mark.parametrize(
    "input, kwargs, names",
    [
        (f"example. {soa_text}", {}, ["example."]),
        (f"a. {soa_text}\nb. {soa_text}", {}, ["a.", "b."]),
        (
            "a. b. 1 2 3 4 5",
            {"name": "example.", "ttl": 300, "rdtype": "soa"},
            ["example."],
        ),
        (f"foo {soa_text}", {"origin": "example."}, ["foo.example."]),
        (f"foo {soa_text}", {"origin": "example.", "relativize": True}, ["foo"]),
    ],
)
def test_soa_not_at_origin(input, kwargs, names):
    # The rrsets are not a zone, so an SOA need not be at the origin.
    expected = [
        dns.rrset.from_text(name, 300, "in", "soa", "a. b. 1 2 3 4 5") for name in names
    ]
    rrsets = read_rrsets(input, **kwargs)
    assert rrsets == expected
    assert all(rrset.ttl == 300 for rrset in rrsets)


# also weird but legal
# input5 = '''foo 30 10 a
# bar 10 20 foo.
#'''


def _reader_txn():
    manager = dns.zonefile.RRSetsReaderManager()
    return manager, manager.writer(True)


def test_many_owner_names_do_not_rescan_all_rdatasets(monkeypatch):
    # Reading n records with distinct owner names used to compare every new
    # owner name with every name already read (n^2 / 2 comparisons).  Count
    # the comparisons instead of measuring time so the test is deterministic.
    calls = 0
    orig_eq = dns.name.Name.__eq__

    def counting_eq(self, other):
        nonlocal calls
        calls += 1
        return orig_eq(self, other)

    n = 2000
    input = "".join(f"h{i}. 300 a 192.0.2.1\n" for i in range(n))
    monkeypatch.setattr(dns.name.Name, "__eq__", counting_eq)
    rrsets = read_rrsets(input)
    monkeypatch.undo()
    assert len(rrsets) == n
    assert rrsets[0].name == dns.name.from_text("h0.")
    assert rrsets[-1].name == dns.name.from_text(f"h{n - 1}.")
    # The quadratic scan needs about n * n / 2 = 2,000,000 comparisons.
    assert calls < 50 * n


def test_cname_and_other_data_still_detected_across_many_names():
    input = "".join(f"h{i}. 300 a 192.0.2.1\n" for i in range(50))
    assert len(read_rrsets(input + "h50. 300 cname target.\n")) == 51
    with pytest.raises(dns.zonefile.CNAMEAndOtherData):
        read_rrsets(input + "h7. 300 cname target.\n")
    with pytest.raises(dns.zonefile.CNAMEAndOtherData):
        read_rrsets("h7. 300 cname target.\n" + input)


def test_reader_transaction_name_index():
    manager, txn = _reader_txn()
    foo = dns.name.from_text("foo.")
    bar = dns.name.from_text("bar.")
    with txn:
        txn.add(foo, 300, dns.rdata.from_text("in", "a", "192.0.2.1"))
        txn.add(bar, 300, dns.rdata.from_text("in", "a", "192.0.2.2"))
        txn.add(foo, 300, dns.rdata.from_text("in", "mx", "10 a."))
        txn.add(foo, 300, dns.rdata.from_text("in", "a", "192.0.2.3"))
        assert txn.name_exists(foo)
        assert [rds.rdtype for rds in txn.get_node(foo)] == [
            dns.rdatatype.A,
            dns.rdatatype.MX,
        ]
        assert len(txn.get(foo, "a")) == 2
        # deleting an rdataset that is not there changes nothing
        txn.delete(foo, "txt")
        txn.delete(dns.name.from_text("absent."), "a")
        assert len(txn.get_node(foo).rdatasets) == 2
        # deleting one rdataset keeps the name while others remain
        txn.delete(foo, "a")
        assert txn.name_exists(foo)
        assert [rds.rdtype for rds in txn.get_node(foo)] == [dns.rdatatype.MX]
        # deleting the last rdataset removes the name
        txn.delete(foo, "mx")
        assert not txn.name_exists(foo)
        assert txn.get_node(foo) is None
        # a deleted name can be added again and ends up after the others
        txn.add(foo, 300, dns.rdata.from_text("in", "a", "192.0.2.4"))
        txn.add(foo, 300, dns.rdata.from_text("in", "mx", "20 b."))
        txn.add(bar, 300, dns.rdata.from_text("in", "mx", "30 c."))
        # deleting a whole name removes all of its rdatasets and nothing else
        txn.delete(bar)
        assert not txn.name_exists(bar)
        assert txn.get_node(bar) is None
        assert txn.get(bar, "a") is None
        txn.delete(bar)
        assert txn.name_exists(foo)
    assert manager.rrsets == [
        dns.rrset.from_text("foo.", 300, "in", "a", "192.0.2.4"),
        dns.rrset.from_text("foo.", 300, "in", "mx", "20 b."),
    ]
