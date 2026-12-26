# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import time

import pytest

import dns.btreezone
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset
import dns.transaction
import dns.versioned
import dns.zone
import dns.zonefile


class DB(dns.transaction.TransactionManager):
    def __init__(self):
        self.rdatasets = {}

    def reader(self):
        return Transaction(self, False, True)

    def writer(self, replacement=False):
        return Transaction(self, replacement, False)

    def origin_information(self):
        return (dns.name.from_text("example"), True, dns.name.empty)

    def get_class(self):
        return dns.rdataclass.IN


class Transaction(dns.transaction.Transaction):
    def __init__(self, db, replacement, read_only):
        super().__init__(db, replacement, read_only)
        self.rdatasets = {}
        if not replacement:
            self.rdatasets.update(db.rdatasets)

    @property
    def db(self):
        return self.manager

    def _get_rdataset(self, name, rdtype, covers):
        return self.rdatasets.get((name, rdtype, covers))

    def _put_rdataset(self, name, rdataset):
        self.rdatasets[(name, rdataset.rdtype, rdataset.covers)] = rdataset

    def _delete_name(self, name):
        remove = []
        for key in self.rdatasets.keys():
            if key[0] == name:
                remove.append(key)
        if len(remove) > 0:
            for key in remove:
                del self.rdatasets[key]

    def _delete_rdataset(self, name, rdtype, covers):
        del self.rdatasets[(name, rdtype, covers)]

    def _name_exists(self, name):
        for key in self.rdatasets.keys():
            if key[0] == name:
                return True
        return False

    def _changed(self):
        if self.read_only:
            return False
        else:
            return len(self.rdatasets) > 0

    def _end_transaction(self, commit):
        if commit:
            self.db.rdatasets = self.rdatasets

    def _set_origin(self, origin):
        pass


@pytest.fixture
def db():
    db = DB()
    rrset = dns.rrset.from_text("content", 300, "in", "txt", "content")
    db.rdatasets[(rrset.name, rrset.rdtype, 0)] = rrset
    return db


def test_basic(db):
    # successful txn
    with db.writer() as txn:
        rrset = dns.rrset.from_text("foo", 300, "in", "a", "10.0.0.1", "10.0.0.2")
        txn.add(rrset)
        assert txn.name_exists(rrset.name)
    assert db.rdatasets[(rrset.name, rrset.rdtype, 0)] == rrset
    # rollback
    with pytest.raises(Exception):
        with db.writer() as txn:
            rrset2 = dns.rrset.from_text("foo", 300, "in", "a", "10.0.0.3", "10.0.0.4")
            txn.add(rrset2)
            raise Exception()
    assert db.rdatasets[(rrset.name, rrset.rdtype, 0)] == rrset
    with db.writer() as txn:
        txn.delete(rrset.name)
    assert db.rdatasets.get((rrset.name, rrset.rdtype, 0)) is None


def test_get(db):
    with db.writer() as txn:
        content = dns.name.from_text("content", None)
        rdataset = txn.get(content, dns.rdatatype.TXT)
        assert rdataset is not None
        assert rdataset[0].strings == (b"content",)
        assert isinstance(rdataset, dns.rdataset.ImmutableRdataset)


def test_add(db):
    with db.writer() as txn:
        rrset = dns.rrset.from_text("foo", 300, "in", "a", "10.0.0.1", "10.0.0.2")
        txn.add(rrset)
        rrset2 = dns.rrset.from_text("foo", 300, "in", "a", "10.0.0.3", "10.0.0.4")
        txn.add(rrset2)
    expected = dns.rrset.from_text(
        "foo", 300, "in", "a", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"
    )
    assert db.rdatasets[(rrset.name, rrset.rdtype, 0)] == expected


def test_replacement(db):
    with db.writer() as txn:
        rrset = dns.rrset.from_text("foo", 300, "in", "a", "10.0.0.1", "10.0.0.2")
        txn.add(rrset)
        rrset2 = dns.rrset.from_text("foo", 300, "in", "a", "10.0.0.3", "10.0.0.4")
        txn.replace(rrset2)
    assert db.rdatasets[(rrset.name, rrset.rdtype, 0)] == rrset2


def test_delete(db):
    with db.writer() as txn:
        txn.delete(dns.name.from_text("nonexistent", None))
        content = dns.name.from_text("content", None)
        content2 = dns.name.from_text("content2", None)
        txn.delete(content)
        assert not txn.name_exists(content)
        txn.delete(content2, dns.rdatatype.TXT)
        rrset = dns.rrset.from_text("content", 300, "in", "txt", "new-content")
        txn.add(rrset)
        assert txn.name_exists(content)
        txn.delete(content, dns.rdatatype.TXT)
        assert not txn.name_exists(content)
        rrset = dns.rrset.from_text("content2", 300, "in", "txt", "new-content")
        txn.delete(rrset)
    content_keys = [k for k in db.rdatasets if k[0] == content]
    assert len(content_keys) == 0


def test_delete_exact(db):
    with db.writer() as txn:
        rrset = dns.rrset.from_text("content", 300, "in", "txt", "bad-content")
        with pytest.raises(dns.transaction.DeleteNotExact):
            txn.delete_exact(rrset)
        rrset = dns.rrset.from_text("content2", 300, "in", "txt", "bad-content")
        with pytest.raises(dns.transaction.DeleteNotExact):
            txn.delete_exact(rrset)
        with pytest.raises(dns.transaction.DeleteNotExact):
            txn.delete_exact(rrset.name)
        with pytest.raises(dns.transaction.DeleteNotExact):
            txn.delete_exact(rrset.name, dns.rdatatype.TXT)
        rrset = dns.rrset.from_text("content", 300, "in", "txt", "content")
        txn.delete_exact(rrset)
    assert db.rdatasets.get((rrset.name, rrset.rdtype, 0)) is None


def test_parameter_forms(db):
    with db.writer() as txn:
        foo = dns.name.from_text("foo", None)
        rdataset = dns.rdataset.from_text("in", "a", 300, "10.0.0.1", "10.0.0.2")
        rdata1 = dns.rdata.from_text("in", "a", "10.0.0.3")
        rdata2 = dns.rdata.from_text("in", "a", "10.0.0.4")
        txn.add(foo, rdataset)
        txn.add(foo, 100, rdata1)
        txn.add(foo, 30, rdata2)
    expected = dns.rrset.from_text(
        "foo", 30, "in", "a", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"
    )
    assert db.rdatasets[(foo, rdataset.rdtype, 0)] == expected
    with db.writer() as txn:
        txn.delete(foo, rdataset)
        txn.delete(foo, rdata1)
        txn.delete(foo, rdata2)
    assert db.rdatasets.get((foo, rdataset.rdtype, 0)) is None


def test_bad_parameters(db):
    with db.writer() as txn:
        with pytest.raises(TypeError):
            txn.add(1)
        with pytest.raises(TypeError):
            rrset = dns.rrset.from_text("bar", 300, "in", "txt", "bar")
            txn.add(rrset, 1)
        with pytest.raises(ValueError):
            foo = dns.name.from_text("foo", None)
            rdata = dns.rdata.from_text("in", "a", "10.0.0.3")
            txn.add(foo, 0x100000000, rdata)
        with pytest.raises(TypeError):
            txn.add(foo)
        with pytest.raises(TypeError):
            txn.add()
        with pytest.raises(TypeError):
            txn.add(foo, 300)
        with pytest.raises(TypeError):
            txn.add(foo, 300, "hi")
        with pytest.raises(TypeError):
            txn.add(foo, "hi")
        with pytest.raises(TypeError):
            txn.delete()
        with pytest.raises(TypeError):
            txn.delete(1)


def test_cannot_store_non_origin_soa(db):
    with pytest.raises(ValueError):
        with db.writer() as txn:
            rrset = dns.rrset.from_text("foo", 300, "in", "SOA", ". . 1 2 3 4 5")
            txn.add(rrset)


def test_checks(db):
    called = set()
    with db.writer() as txn:
        txn.check_put_rdataset(lambda t, n, r: called.add("put_rdataset"))
        txn.check_delete_rdataset(lambda t, n, r, c: called.add("delete_rdataset"))
        txn.check_delete_name(lambda t, n: called.add("delete_name"))
        rrset = dns.rrset.from_text("foo", 300, "in", "A", "10.0.0.1", "10.0.0.2")
        txn.add(rrset)
        rrset = dns.rrset.from_text("foo", 300, "in", "AAAA", "::1")
        txn.add(rrset)
        assert "put_rdataset" in called
        rrset = dns.rrset.from_text("foo", 300, "in", "txt", "foo")
        txn.add(rrset)
        called.clear()
        txn.delete("foo", "txt")
        assert "delete_rdataset" in called
        called.clear()
        rdata = dns.rdata.from_text("in", "a", "10.0.0.2")
        txn.delete("foo", rdata)
        # we get put here as we're storing an updated rrset, not deleting it
        assert "put_rdataset" in called
        called.clear()
        rdata = dns.rdata.from_text("in", "a", "10.0.0.1")
        # now we are deleting
        txn.delete("foo", rdata)
        assert "delete_rdataset" in called
        # non-match calls nothing
        called.clear()
        txn.delete("foo", "rrsig", "a")
        assert len(called) == 0
        # delete the name
        txn.delete("foo")
        assert "delete_name" in called


example_text = """$TTL 3600
$ORIGIN example.
@ soa foo bar 1 2 3 4 5
@ ns ns1
@ ns ns2
ns1 a 10.0.0.1
ns2 a 10.0.0.2
$TTL 300
$ORIGIN foo.example.
bar mx 0 blaz
"""

example_text_output = """@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
@ 3600 IN NS ns3
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
ns3 3600 IN A 10.0.0.3
"""


@pytest.fixture(params=[dns.zone.Zone, dns.versioned.Zone])
def zone(request):
    return dns.zone.from_text(example_text, zone_factory=request.param)


def test_zone_basic(zone):
    with zone.writer() as txn:
        txn.delete(dns.name.from_text("bar.foo", None))
        rd = dns.rdata.from_text("in", "ns", "ns3")
        txn.add(dns.name.empty, 3600, rd)
        rd = dns.rdata.from_text("in", "a", "10.0.0.3")
        txn.add(dns.name.from_text("ns3", None), 3600, rd)
    output = zone.to_text()
    assert output == example_text_output


def test_explicit_rollback_and_commit(zone):
    with zone.writer() as txn:
        assert not txn.changed()
        txn.delete(dns.name.from_text("bar.foo", None))
        txn.rollback()
    assert zone.get_node("bar.foo") is not None
    with zone.writer() as txn:
        assert not txn.changed()
        txn.delete(dns.name.from_text("bar.foo", None))
        txn.commit()
    assert zone.get_node("bar.foo") is None
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.writer() as txn:
            txn.rollback()
            txn.delete(dns.name.from_text("bar.foo", None))
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.writer() as txn:
            txn.rollback()
            txn.add("bar.foo", 300, dns.rdata.from_text("in", "txt", "hi"))
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.writer() as txn:
            txn.rollback()
            txn.replace("bar.foo", 300, dns.rdata.from_text("in", "txt", "hi"))
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.reader() as txn:
            txn.rollback()
            txn.get("bar.foo", "in", "mx")
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.writer() as txn:
            txn.rollback()
            txn.delete_exact("bar.foo")
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.writer() as txn:
            txn.rollback()
            txn.name_exists("bar.foo")
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.writer() as txn:
            txn.rollback()
            txn.update_serial()
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.writer() as txn:
            txn.rollback()
            txn.changed()
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.writer() as txn:
            txn.rollback()
            txn.rollback()
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.writer() as txn:
            txn.rollback()
            txn.commit()
    with pytest.raises(dns.transaction.AlreadyEnded):
        with zone.writer() as txn:
            txn.rollback()
            for rdataset in txn:
                pass


def test_zone_changed(zone):
    # Read-only is not changed!
    with zone.reader() as txn:
        assert not txn.changed()
    # delete an existing name
    with zone.writer() as txn:
        assert not txn.changed()
        txn.delete(dns.name.from_text("bar.foo", None))
        assert txn.changed()
    # delete a nonexistent name
    with zone.writer() as txn:
        assert not txn.changed()
        txn.delete(dns.name.from_text("unknown.bar.foo", None))
        assert not txn.changed()
    # delete a nonexistent rdataset from an extant node
    with zone.writer() as txn:
        assert not txn.changed()
        txn.delete(dns.name.from_text("bar.foo", None), "txt")
        assert not txn.changed()
    # add an rdataset to an extant Node
    with zone.writer() as txn:
        assert not txn.changed()
        txn.add("bar.foo", 300, dns.rdata.from_text("in", "txt", "hi"))
        assert txn.changed()
    # add an rdataset to a nonexistent Node
    with zone.writer() as txn:
        assert not txn.changed()
        txn.add("foo.foo", 300, dns.rdata.from_text("in", "txt", "hi"))
        assert txn.changed()


def test_zone_base_layer(zone):
    with zone.writer() as txn:
        # Get a set from the zone layer
        rdataset = txn.get(dns.name.empty, dns.rdatatype.NS, dns.rdatatype.NONE)
        expected = dns.rdataset.from_text("in", "ns", 300, "ns1", "ns2")
        assert rdataset == expected


def test_zone_transaction_layer(zone):
    with zone.writer() as txn:
        # Make a change
        rd = dns.rdata.from_text("in", "ns", "ns3")
        txn.add(dns.name.empty, 3600, rd)
        # Get a set from the transaction layer
        expected = dns.rdataset.from_text("in", "ns", 300, "ns1", "ns2", "ns3")
        rdataset = txn.get(dns.name.empty, dns.rdatatype.NS, dns.rdatatype.NONE)
        assert rdataset == expected
        assert txn.name_exists(dns.name.empty)
        ns1 = dns.name.from_text("ns1", None)
        assert txn.name_exists(ns1)
        ns99 = dns.name.from_text("ns99", None)
        assert not txn.name_exists(ns99)


def test_zone_add_and_delete(zone):
    with zone.writer() as txn:
        a99 = dns.name.from_text("a99", None)
        a100 = dns.name.from_text("a100", None)
        a101 = dns.name.from_text("a101", None)
        rds = dns.rdataset.from_text("in", "a", 300, "10.0.0.99")
        txn.add(a99, rds)
        txn.delete(a99, dns.rdatatype.A)
        txn.delete(a100, dns.rdatatype.A)
        txn.delete(a101)
        assert not txn.name_exists(a99)
        assert not txn.name_exists(a100)
        assert not txn.name_exists(a101)
        ns1 = dns.name.from_text("ns1", None)
        txn.delete(ns1, dns.rdatatype.A)
        assert not txn.name_exists(ns1)
    with zone.writer() as txn:
        txn.add(a99, rds)
        txn.delete(a99)
        assert not txn.name_exists(a99)
    with zone.writer() as txn:
        txn.add(a100, rds)
        txn.delete(a99)
        assert not txn.name_exists(a99)
        assert txn.name_exists(a100)


def test_write_after_rollback(zone):
    with pytest.raises(ExpectedException):
        with zone.writer() as txn:
            a99 = dns.name.from_text("a99", None)
            rds = dns.rdataset.from_text("in", "a", 300, "10.0.0.99")
            txn.add(a99, rds)
            raise ExpectedException
    with zone.writer() as txn:
        a99 = dns.name.from_text("a99", None)
        rds = dns.rdataset.from_text("in", "a", 300, "10.99.99.99")
        txn.add(a99, rds)
    assert zone.get_rdataset("a99", "a") == rds


@pytest.mark.parametrize("zone_factory", [dns.zone.Zone, dns.versioned.Zone])
@pytest.mark.parametrize("relativize", [True, False])
@pytest.mark.parametrize("absolute", [True, False])
@pytest.mark.parametrize("method", ["delete", "delete_exact"])
def test_zone_delete_rdataset_relativity(zone_factory, relativize, absolute, method):
    zone = zone_factory("example.", relativize=relativize)
    rrset = dns.rrset.from_text("host.example.", 300, "IN", "A", "192.0.2.1")
    with zone.writer() as txn:
        txn.add(rrset)
    name = "host.example." if absolute else "host"
    with zone.writer() as txn:
        getattr(txn, method)(name, "A")
        assert not txn.name_exists(name)
    assert zone.get_node(name) is None


@pytest.mark.parametrize("zone_factory", [dns.zone.Zone, dns.versioned.Zone])
@pytest.mark.parametrize("relativize", [True, False])
def test_zone_delete_last_rdata_relativity(zone_factory, relativize):
    zone = zone_factory("example.", relativize=relativize)
    name = dns.name.from_text("host.example." if relativize else "host", None)
    rrset = dns.rrset.from_text(name, 300, "IN", "A", "192.0.2.1")
    with zone.writer() as txn:
        txn.add(rrset)
    with zone.writer() as txn:
        txn.delete(rrset)
        assert not txn.name_exists(name)
    assert zone.get_node(name) is None


def test_zone_get_deleted(zone):
    with zone.writer() as txn:
        ns1 = dns.name.from_text("ns1", None)
        assert txn.get(ns1, dns.rdatatype.A) is not None
        txn.delete(ns1)
        assert txn.get(ns1, dns.rdatatype.A) is None
        ns2 = dns.name.from_text("ns2", None)
        txn.delete(ns2, dns.rdatatype.A)
        assert txn.get(ns2, dns.rdatatype.A) is None


@pytest.mark.parametrize("method", ["delete", "delete_exact"])
@pytest.mark.parametrize("rdtype", [dns.rdatatype.A, dns.rdatatype.TXT])
@pytest.mark.parametrize("as_rrset", [False, True])
def test_zone_delete_no_records(zone, method, rdtype, as_rrset):
    # Deleting an empty set of records is not a request to delete the name.
    ns1 = dns.name.from_text("ns1", None)
    if as_rrset:
        args = (dns.rrset.RRset(ns1, dns.rdataclass.IN, rdtype),)
    else:
        args = (ns1, dns.rdataset.Rdataset(dns.rdataclass.IN, rdtype))
    before = zone.to_text()
    with zone.writer() as txn:
        getattr(txn, method)(*args)
        assert txn.name_exists(ns1)
        assert not txn.changed()
    assert zone.to_text() == before


def test_zone_delete_no_records_bad_class(zone):
    with zone.writer() as txn:
        rds = dns.rdataset.Rdataset(dns.rdataclass.CH, dns.rdatatype.NS)
        with pytest.raises(ValueError):
            txn.delete(dns.name.empty, rds)


def test_zone_bad_class(zone):
    with zone.writer() as txn:
        rds = dns.rdataset.from_text("ch", "ns", 300, "ns1", "ns2")
        with pytest.raises(ValueError):
            txn.add(dns.name.empty, rds)
        with pytest.raises(ValueError):
            txn.replace(dns.name.empty, rds)
        with pytest.raises(ValueError):
            txn.delete(dns.name.empty, rds)


def test_update_serial(zone):
    # basic
    with zone.writer() as txn:
        txn.update_serial()
    rdataset = zone.find_rdataset("@", "soa")
    assert rdataset[0].serial == 2
    # max
    with zone.writer() as txn:
        txn.update_serial(0xFFFFFFFF, False)
    rdataset = zone.find_rdataset("@", "soa")
    assert rdataset[0].serial == 0xFFFFFFFF
    # wraparound to 1
    with zone.writer() as txn:
        txn.update_serial()
    rdataset = zone.find_rdataset("@", "soa")
    assert rdataset[0].serial == 1
    # trying to set to zero sets to 1
    with zone.writer() as txn:
        txn.update_serial(0, False)
    rdataset = zone.find_rdataset("@", "soa")
    assert rdataset[0].serial == 1
    # specifying the name explicitly works
    with zone.writer() as txn:
        txn.update_serial(1, True, "@")
    rdataset = zone.find_rdataset("@", "soa")
    assert rdataset[0].serial == 2
    with pytest.raises(KeyError):
        with zone.writer() as txn:
            txn.update_serial(name=dns.name.from_text("unknown", None))
    with pytest.raises(ValueError):
        with zone.writer() as txn:
            txn.update_serial(-1)
    with pytest.raises(ValueError):
        with zone.writer() as txn:
            txn.update_serial(2**31)


@pytest.mark.parametrize("zone_factory", [dns.zone.Zone, dns.versioned.Zone])
@pytest.mark.parametrize("relativize", [True, False])
def test_soa_at_either_form_of_origin(zone_factory, relativize):
    zone = dns.zone.from_text(
        example_text, relativize=relativize, zone_factory=zone_factory
    )
    origin = dns.name.from_text("example.")
    with zone.writer() as txn:
        txn.update_serial()
    assert zone.get_soa().serial == 2
    with zone.writer() as txn:
        txn.update_serial(name=origin)
    assert zone.get_soa().serial == 3
    assert len(list(zone.iterate_rdatasets("SOA"))) == 1
    # any other name is still refused
    rdataset = zone.find_rdataset(origin, "SOA")
    for name in ("ns1", "ns1.example.", "."):
        with pytest.raises(ValueError):
            with zone.writer() as txn:
                txn.replace(name, rdataset)


class ExpectedException(Exception):
    pass


def test_zone_rollback(zone):
    a99 = dns.name.from_text("a99.example.")
    try:
        with zone.writer() as txn:
            rds = dns.rdataset.from_text("in", "a", 300, "10.0.0.99")
            txn.add(a99, rds)
            assert txn.name_exists(a99)
            raise ExpectedException
    except ExpectedException:
        pass
    assert not zone.get_node(a99)


def test_zone_ooz_name(zone):
    with zone.writer() as txn:
        with pytest.raises(KeyError):
            a99 = dns.name.from_text("a99.not-example.")
            txn.name_exists(a99)


def test_zone_iteration(zone):
    expected = {}
    for name, rdataset in zone.iterate_rdatasets():
        expected[(name, rdataset.rdtype, rdataset.covers)] = rdataset
    with zone.writer() as txn:
        actual1 = {}
        for name, rdataset in txn:
            actual1[(name, rdataset.rdtype, rdataset.covers)] = rdataset
        actual2 = {}
        for name, rdataset in txn.iterate_rdatasets():
            actual2[(name, rdataset.rdtype, rdataset.covers)] = rdataset
    assert actual1 == expected
    assert actual2 == expected


def test_zone_name_iteration(zone):
    expected = list(zone.keys())
    with zone.writer() as txn:
        actual = list(txn.iterate_names())
    assert actual == expected


def test_iteration_in_replacement_txn(zone):
    rds = dns.rdataset.from_text("in", "a", 300, "1.2.3.4", "5.6.7.8")
    expected = {}
    expected[(dns.name.empty, rds.rdtype, rds.covers)] = rds
    with zone.writer(True) as txn:
        txn.replace(dns.name.empty, rds)
        actual = {}
        for name, rdataset in txn:
            actual[(name, rdataset.rdtype, rdataset.covers)] = rdataset
    assert actual == expected


def test_replacement_commit(zone):
    rds = dns.rdataset.from_text("in", "a", 300, "1.2.3.4", "5.6.7.8")
    expected = {}
    expected[(dns.name.empty, rds.rdtype, rds.covers)] = rds
    with zone.writer(True) as txn:
        txn.replace(dns.name.empty, rds)
    with zone.reader() as txn:
        actual = {}
        for name, rdataset in txn:
            actual[(name, rdataset.rdtype, rdataset.covers)] = rdataset
    assert actual == expected


def test_replacement_get(zone):
    with zone.writer(True) as txn:
        rds = txn.get(dns.name.empty, "soa")
        assert rds is None


@pytest.fixture
def vzone():
    return dns.zone.from_text(example_text, zone_factory=dns.versioned.Zone)


def test_vzone_read_only(vzone):
    with vzone.reader() as txn:
        rdataset = txn.get(dns.name.empty, dns.rdatatype.NS, dns.rdatatype.NONE)
        expected = dns.rdataset.from_text("in", "ns", 300, "ns1", "ns2")
        assert rdataset == expected
        with pytest.raises(dns.transaction.ReadOnly):
            txn.replace(dns.name.empty, expected)


def test_vzone_multiple_versions(vzone):
    assert len(vzone._versions) == 1
    vzone.set_max_versions(None)  # unlimited!
    with vzone.writer() as txn:
        txn.update_serial()
    with vzone.writer() as txn:
        txn.update_serial()
    with vzone.writer() as txn:
        txn.update_serial(1000, False)
    rdataset = vzone.find_rdataset("@", "soa")
    assert rdataset[0].serial == 1000
    assert len(vzone._versions) == 4
    with vzone.reader(id=5) as txn:
        assert txn.version.id == 5
        rdataset = txn.get("@", "soa")
        assert rdataset[0].serial == 1000
    with vzone.reader(serial=1000) as txn:
        assert txn.version.id == 5
        rdataset = txn.get("@", "soa")
        assert rdataset[0].serial == 1000
    vzone.set_max_versions(2)
    assert len(vzone._versions) == 2
    # The ones that survived should be 3 and 1000
    rdataset = vzone._versions[0].get_rdataset(
        dns.name.empty, dns.rdatatype.SOA, dns.rdatatype.NONE
    )
    assert rdataset[0].serial == 3
    rdataset = vzone._versions[1].get_rdataset(
        dns.name.empty, dns.rdatatype.SOA, dns.rdatatype.NONE
    )
    assert rdataset[0].serial == 1000
    with pytest.raises(ValueError):
        vzone.set_max_versions(0)


# for debugging if needed
def _dump(zone):
    for v in zone._versions:
        print("VERSION", v.id)
        for name, n in v.nodes.items():
            for rdataset in n:
                print(rdataset.to_text(name))


def test_vzone_open_txn_pins_versions(vzone):
    assert len(vzone._versions) == 1
    vzone.set_max_versions(None)  # unlimited!
    with vzone.writer() as txn:
        txn.update_serial()
    with vzone.writer() as txn:
        txn.update_serial()
    with vzone.writer() as txn:
        txn.update_serial()
    with vzone.reader(id=2) as txn:
        vzone.set_max_versions(1)
        with vzone.reader(id=3) as txn:
            rdataset = txn.get("@", "soa")
            assert rdataset[0].serial == 2
            assert len(vzone._versions) == 4
    assert len(vzone._versions) == 1
    rdataset = vzone.find_rdataset("@", "soa")
    assert vzone._versions[0].id == 5
    assert rdataset[0].serial == 4


try:
    import threading

    one_got_lock = threading.Event()

    def run_one(zone):
        with zone.writer() as txn:
            one_got_lock.set()
            # wait until two blocks
            while len(zone._write_waiters) == 0:
                time.sleep(0.01)
            rds = dns.rdataset.from_text("in", "a", 300, "10.0.0.98")
            txn.add("a98", rds)

    def run_two(zone):
        # wait until one has the lock so we know we will block if we
        # get the call done before the sleep in one completes
        one_got_lock.wait()
        with zone.writer() as txn:
            rds = dns.rdataset.from_text("in", "a", 300, "10.0.0.99")
            txn.add("a99", rds)

    def test_vzone_concurrency(vzone):
        t1 = threading.Thread(target=run_one, args=(vzone,))
        t1.start()
        t2 = threading.Thread(target=run_two, args=(vzone,))
        t2.start()
        t1.join()
        t2.join()
        with vzone.reader() as txn:
            assert txn.name_exists("a98")
            assert txn.name_exists("a99")

except ImportError:  # pragma: no cover
    pass


@pytest.mark.parametrize(
    "zone_factory", [dns.zone.Zone, dns.versioned.Zone, dns.btreezone.Zone]
)
@pytest.mark.parametrize("relativize", [True, False])
@pytest.mark.parametrize("commit", [True, False])
def test_empty_replacement(zone_factory, relativize, commit):
    zone = dns.zone.from_text(
        example_text, zone_factory=zone_factory, relativize=relativize
    )
    with zone.reader() as original:
        names = list(original.iterate_names())
        with zone.writer(replacement=True) as txn:
            assert list(txn.iterate_names()) == []
            assert txn.changed()
            if not commit:
                txn.rollback()
        with zone.reader() as current:
            assert list(current.iterate_names()) == ([] if commit else names)
        assert list(original.iterate_names()) == names
    with zone.writer() as txn:
        assert not txn.changed()


@pytest.mark.parametrize(
    "zone_factory", [dns.zone.Zone, dns.versioned.Zone, dns.btreezone.Zone]
)
def test_empty_replacement_of_empty_zone(zone_factory):
    zone = zone_factory("example.")
    with zone.writer(replacement=True) as txn:
        assert not txn.changed()
    assert not zone.nodes


# Adding many records to one rdataset must not copy the rdataset for every
# record, as that makes building an N record rdataset cost O(N^2).


class _CopyCounter:
    """Count the rdatas copied by rdataset clones and immutable conversions,
    and the rdata comparisons made (a linear scan of an rdataset compares)."""

    def __init__(self, monkeypatch):
        self.copied = 0
        self.compared = 0
        rdata_eq = dns.rdata.Rdata.__eq__
        clone = dns.rdataset.Rdataset._clone
        immutable_init = dns.rdataset.ImmutableRdataset.__init__
        counter = self

        def counting_clone(self):
            counter.copied += len(self)
            return clone(self)

        def counting_immutable_init(self, rdataset):
            counter.copied += len(rdataset)
            immutable_init(self, rdataset)

        def counting_eq(self, other):
            counter.compared += 1
            return rdata_eq(self, other)

        monkeypatch.setattr(dns.rdata.Rdata, "__eq__", counting_eq)
        monkeypatch.setattr(dns.rdataset.Rdataset, "_clone", counting_clone)
        monkeypatch.setattr(
            dns.rdataset.ImmutableRdataset, "__init__", counting_immutable_init
        )


big_rrset_count = 400


@pytest.mark.parametrize(
    "zone_factory", [dns.zone.Zone, dns.versioned.Zone, dns.btreezone.Zone]
)
def test_zone_text_big_rrset_is_not_quadratic(zone_factory, monkeypatch):
    text = "$ORIGIN example.\n$TTL 300\n@ SOA ns hostmaster 1 2 3 4 5\n@ NS ns\n"
    text += "".join(f"big TXT {i}\n" for i in range(big_rrset_count))
    counter = _CopyCounter(monkeypatch)
    zone = dns.zone.from_text(text, zone_factory=zone_factory)
    # Copying per record costs about N^2 (80000 here for each of the two
    # copies that used to be made); a few copies of the finished rdataset is
    # all that is needed.
    assert counter.copied <= 4 * big_rrset_count
    assert counter.compared <= 4 * big_rrset_count
    rds = zone.find_rdataset("big", "TXT")
    assert len(rds) == big_rrset_count
    assert rds.ttl == 300


@pytest.mark.parametrize(
    "zone_factory", [dns.zone.Zone, dns.versioned.Zone, dns.btreezone.Zone]
)
def test_txn_add_big_rrset_is_not_quadratic(zone_factory, monkeypatch):
    zone = dns.zone.from_text(example_text, zone_factory=zone_factory)
    counter = _CopyCounter(monkeypatch)
    with zone.writer() as txn:
        for i in range(big_rrset_count):
            txn.add("big", 300, dns.rdata.from_text("in", "txt", f'"{i}"'))
    assert counter.copied <= 4 * big_rrset_count
    assert counter.compared <= 4 * big_rrset_count
    assert len(zone.find_rdataset("big", "TXT")) == big_rrset_count


def test_read_rrsets_big_rrset_is_not_quadratic(monkeypatch):
    text = "".join(f"big 300 TXT {i}\n" for i in range(big_rrset_count))
    counter = _CopyCounter(monkeypatch)
    rrsets = dns.zonefile.read_rrsets(text, origin="example.")
    assert counter.copied <= 4 * big_rrset_count
    assert counter.compared <= 4 * big_rrset_count
    assert len(rrsets) == 1
    assert len(rrsets[0]) == big_rrset_count


@pytest.fixture(params=[0, dns.transaction._MERGE_IN_PLACE_THRESHOLD])
def merge_threshold(request, monkeypatch):
    # Small rdatasets are copied rather than merged into in place; run the
    # small tests both ways.
    monkeypatch.setattr(dns.transaction, "_MERGE_IN_PLACE_THRESHOLD", request.param)
    return request.param


def test_add_merges_like_union(db, merge_threshold):
    with db.writer() as txn:
        txn.add("foo", 300, dns.rdata.from_text("in", "txt", '"a"'))
        txn.add("foo", 200, dns.rdata.from_text("in", "txt", '"b"'))
        # a duplicate, a new rdata and a lower TTL, merged in place
        rds = dns.rdataset.from_text("in", "txt", 100, '"b"', '"c"')
        txn.add("foo", rds)
        txn.add("foo", 400, dns.rdata.from_text("in", "txt", '"d"'))
        expected = dns.rdataset.from_text("in", "txt", 100, '"a"', '"b"', '"c"', '"d"')
        got = txn.get("foo", "txt")
        assert got == expected
        assert got.ttl == 100
        assert [rd.to_text() for rd in got] == ['"a"', '"b"', '"c"', '"d"']
        # the caller's rdataset was not changed by the merge
        assert rds == dns.rdataset.from_text("in", "txt", 100, '"b"', '"c"')


def test_add_does_not_change_callers_rdataset(db, merge_threshold):
    mine = dns.rdataset.from_text("in", "txt", 300, '"a"')
    with db.writer() as txn:
        txn.add("foo", mine)
        for i in range(5):
            txn.add("foo", 300, dns.rdata.from_text("in", "txt", f'"{i}"'))
        assert len(txn.get("foo", "txt")) == 6
    assert mine == dns.rdataset.from_text("in", "txt", 300, '"a"')
    assert len(mine) == 1


def test_add_singleton_still_replaces(db, merge_threshold):
    with db.writer() as txn:
        for target in ("a.", "b.", "c.", "d."):
            txn.add("foo", 300, dns.rdata.from_text("in", "cname", target))
        assert txn.get("foo", "cname") == dns.rdataset.from_text(
            "in", "cname", 300, "d."
        )


def test_refused_add_leaves_rdataset_unchanged(db, merge_threshold):
    class Refused(Exception):
        pass

    def no_more_than_three(txn, name, rdataset):
        if len(rdataset) > 3:
            raise Refused

    with db.writer() as txn:
        txn.check_put_rdataset(no_more_than_three)
        for i in range(3):
            txn.add("foo", 300, dns.rdata.from_text("in", "txt", f'"{i}"'))
        with pytest.raises(Refused):
            # also has a lower TTL and an rdata that is already there
            txn.add("foo", dns.rdataset.from_text("in", "txt", 100, '"2"', '"3"'))
        expected = dns.rdataset.from_text("in", "txt", 300, '"0"', '"1"', '"2"')
        got = txn.get("foo", "txt")
        assert got == expected
        assert got.ttl == 300
    with db.reader() as txn:
        assert txn.get("foo", "txt") == expected


def test_limiter_counts_every_add_to_one_rrset(db, merge_threshold):
    with pytest.raises(dns.transaction.TooManyChanges):
        with db.writer() as txn:
            dns.transaction.TransactionLimiter(10)(txn)
            for i in range(11):
                txn.add("foo", 300, dns.rdata.from_text("in", "txt", f'"{i}"'))


def test_get_and_iteration_results_are_not_changed_by_later_adds(zone, merge_threshold):
    with zone.writer() as txn:
        for i in range(3):
            txn.add("foo", 300, dns.rdata.from_text("in", "txt", f'"{i}"'))
        got = txn.get("foo", "txt")
        iterated = [rds for _, rds in txn.iterate_rdatasets() if len(rds) == 3]
        assert len(iterated) == 1
        iterated += [rds for _, rds in txn if len(rds) == 3]
        assert iterated[0] is iterated[1]
        for i in range(3, 6):
            txn.add("foo", 300, dns.rdata.from_text("in", "txt", f'"{i}"'))
        assert len(got) == 3
        assert len(iterated[0]) == 3
        assert len(txn.get("foo", "txt")) == 6


@pytest.mark.parametrize("zone_factory", [dns.versioned.Zone, dns.btreezone.Zone])
def test_big_rrset_adds_do_not_change_earlier_versions(zone_factory, merge_threshold):
    zone = dns.zone.from_text(example_text, zone_factory=zone_factory)
    with zone.writer() as txn:
        txn.add("big", 300, dns.rdata.from_text("in", "txt", '"0"'))
        txn.add("big", 300, dns.rdata.from_text("in", "txt", '"1"'))
    with zone.reader() as old:
        with zone.writer() as txn:
            for i in range(2, 6):
                txn.add("big", 300, dns.rdata.from_text("in", "txt", f'"{i}"'))
                assert len(old.get("big", "txt")) == 2
        assert len(old.get("big", "txt")) == 2
    with zone.reader() as new:
        assert len(new.get("big", "txt")) == 6
    # and a rolled back transaction leaves the committed rdataset alone
    with zone.writer() as txn:
        for i in range(6, 9):
            txn.add("big", 300, dns.rdata.from_text("in", "txt", f'"{i}"'))
        txn.rollback()
    with zone.reader() as new:
        assert len(new.get("big", "txt")) == 6


def test_small_rdatasets_are_not_remembered(db):
    with db.writer() as txn:
        for i in range(dns.transaction._MERGE_IN_PLACE_THRESHOLD - 1):
            txn.add("foo", 300, dns.rdata.from_text("in", "txt", f'"{i}"'))
        assert not txn._merged_rdatasets
        txn.add("foo", 300, dns.rdata.from_text("in", "txt", '"last"'))
        assert len(txn._merged_rdatasets) == 1
