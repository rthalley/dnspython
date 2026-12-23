# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import copy
import cProfile
import pickle
import pstats
import random
import struct

import pytest

import dns.btreezone
import dns.message
import dns.name
import dns.node
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.versioned
import dns.xfr
import dns.zone

IN = dns.rdataclass.IN
NONE = dns.rdatatype.NONE
RRSIG = dns.rdatatype.RRSIG

# Types which are not assigned, so they can only be in generic syntax.
FIRST_UNASSIGNED_TYPE = 1000


def call_count(f):
    profile = cProfile.Profile()
    profile.enable()
    try:
        f()
    finally:
        profile.disable()
    return pstats.Stats(profile).total_calls  # type: ignore


def assert_linear(work, n=300):
    # Doubling the input must about double the number of function calls made.
    # If the work is quadratic in the number of rdatasets at a node then it is
    # about four times.  We count calls instead of measuring time so the test
    # does not depend on the speed of the machine.
    # Warm up, so one-time costs like looking for the class implementing a
    # type are not counted.
    work(2 * n)
    small = call_count(lambda: work(n))
    large = call_count(lambda: work(2 * n))
    assert large < 3 * small, f"{small} calls for {n}, {large} for {2 * n}"


def many_types_zone_text(n):
    lines = ["@ 300 IN SOA ns hostmaster 1 2 3 4 5", "@ 300 IN NS ns"]
    for i in range(n):
        lines.append(f"big 300 IN TYPE{FIRST_UNASSIGNED_TYPE + i} \\# 1 00")
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize(
    "zone_factory", [dns.zone.Zone, dns.versioned.Zone, dns.btreezone.Zone]
)
def test_many_types_at_one_name_from_text_is_linear(zone_factory):
    def work(n):
        z = dns.zone.from_text(
            many_types_zone_text(n), "example.", zone_factory=zone_factory
        )
        node = z.find_node("big")
        assert len(node.rdatasets) == n

    assert_linear(work)


def many_types_xfr_message(n):
    def name_wire(text):
        return dns.name.from_text(text).to_wire()

    def rr(owner, rdtype, rdata):
        return owner + struct.pack("!HHIH", rdtype, 1, 300, len(rdata)) + rdata

    origin = name_wire("example.")
    soa = rr(
        origin,
        dns.rdatatype.SOA,
        name_wire("ns.example.")
        + name_wire("hostmaster.example.")
        + struct.pack("!IIIII", 1, 2, 3, 4, 5),
    )
    big = name_wire("big.example.")
    rrs = [soa, rr(origin, dns.rdatatype.NS, name_wire("ns.example."))]
    for i in range(n):
        rrs.append(rr(big, FIRST_UNASSIGNED_TYPE + i, b"\x00"))
    rrs.append(soa)
    wire = struct.pack("!HHHHHH", 1, 0x8400, 0, len(rrs), 0, 0) + b"".join(rrs)
    return dns.message.from_wire(
        wire, xfr=True, origin=dns.name.from_text("example."), multi=True
    )


def test_many_types_at_one_name_from_xfr_is_linear():
    def work(n):
        message = many_types_xfr_message(n)
        z = dns.zone.from_xfr([message])
        assert len(z.find_node("big").rdatasets) == n

    assert_linear(work)


def test_many_types_at_one_name_inbound_xfr_is_linear():
    def work(n):
        message = many_types_xfr_message(n)
        z = dns.zone.Zone("example.")
        with dns.xfr.Inbound(z, dns.rdatatype.AXFR) as inbound:
            assert inbound.process_message(message)
        assert len(z.find_node("big").rdatasets) == n

    assert_linear(work)


def test_many_types_with_many_records_from_text_is_linear():
    def work(n):
        lines = [many_types_zone_text(n)]
        for i in range(2 * n):
            rdtype = FIRST_UNASSIGNED_TYPE + n // 2 + i % (n // 2)
            lines.append(f"big 300 IN TYPE{rdtype} \\# 2 {i:04x}\n")
        z = dns.zone.from_text("".join(lines), "example.")
        node = z.find_node("big")
        assert len(node.rdatasets) == n
        assert sum(len(rds) for rds in node.rdatasets) == 3 * n

    assert_linear(work, 200)


def test_many_types_at_one_node_is_linear():
    def work(n):
        node = dns.node.Node()
        for i in range(n):
            node.find_rdataset(IN, FIRST_UNASSIGNED_TYPE + i, create=True)
        for i in range(n):
            rds = dns.rdataset.Rdataset(IN, FIRST_UNASSIGNED_TYPE + i)
            node.replace_rdataset(rds)
            assert node.get_rdataset(IN, FIRST_UNASSIGNED_TYPE + i) is rds
        # Replace the rdatasets in the second half of the list again and
        # again; each one is then far from both ends of the list.
        for _ in range(2):
            for i in range(n // 2, n):
                rds = dns.rdataset.Rdataset(IN, FIRST_UNASSIGNED_TYPE + i)
                node.replace_rdataset(rds)
                assert node.rdatasets[-1] is rds
        for i in range(n // 2, n):
            node.delete_rdataset(IN, FIRST_UNASSIGNED_TYPE + i)
        assert len(node) == n // 2

    assert_linear(work)


# The rest of the tests check that the index a node keeps of its rdatasets
# never changes what a node does.


class ReferenceNode:
    """The node algorithms as they were before nodes had an index."""

    def __init__(self):
        self.rdatasets = []

    def _append_rdataset(self, rdataset):
        if len(self.rdatasets) > 0:
            kind = dns.node.NodeKind.classify_rdataset(rdataset)
            if kind == dns.node.NodeKind.CNAME:
                self.rdatasets = [
                    rds
                    for rds in self.rdatasets
                    if dns.node.NodeKind.classify_rdataset(rds)
                    != dns.node.NodeKind.REGULAR
                ]
            elif kind == dns.node.NodeKind.REGULAR:
                self.rdatasets = [
                    rds
                    for rds in self.rdatasets
                    if dns.node.NodeKind.classify_rdataset(rds)
                    != dns.node.NodeKind.CNAME
                ]
        self.rdatasets.append(rdataset)

    def get_rdataset(self, rdclass, rdtype, covers=NONE, create=False):
        for rds in self.rdatasets:
            if rds.match(rdclass, rdtype, covers):
                return rds
        if not create:
            return None
        rds = dns.rdataset.Rdataset(rdclass, rdtype, covers)
        self._append_rdataset(rds)
        return rds

    def delete_rdataset(self, rdclass, rdtype, covers=NONE):
        rds = self.get_rdataset(rdclass, rdtype, covers)
        if rds is not None:
            self.rdatasets.remove(rds)

    def replace_rdataset(self, replacement):
        self.delete_rdataset(
            replacement.rdclass, replacement.rdtype, replacement.covers
        )
        self._append_rdataset(replacement)


def rrsig_rdata(covers):
    return dns.rdata.from_text(
        IN,
        RRSIG,
        f"{dns.rdatatype.to_text(covers)} 8 2 300 20300101000000 20200101000000 "
        "1 example. AAAA",
    )


TYPES = [
    dns.rdatatype.A,
    dns.rdatatype.AAAA,
    dns.rdatatype.MX,
    dns.rdatatype.TXT,
    dns.rdatatype.CNAME,
    dns.rdatatype.NSEC,
    dns.rdatatype.KEY,
    dns.rdatatype.NSEC3,
    dns.rdatatype.RdataType.make(FIRST_UNASSIGNED_TYPE),
]
COVERS = [NONE, dns.rdatatype.A, dns.rdatatype.CNAME, dns.rdatatype.NSEC]


def same(node, reference, mapping):
    # mapping is from the id of a real rdataset to its reference twin
    assert [mapping[id(rds)] for rds in node.rdatasets] == [
        id(rds) for rds in reference.rdatasets
    ]
    for rds, ref in zip(node.rdatasets, reference.rdatasets):
        assert (rds.rdclass, rds.rdtype, rds.covers) == (
            ref.rdclass,
            ref.rdtype,
            ref.covers,
        )


@pytest.fixture(params=[0, dns.node._INDEX_THRESHOLD])
def index_threshold(request, monkeypatch):
    # Nodes this small are normally not indexed; run the tests both ways.
    monkeypatch.setattr(dns.node, "_INDEX_THRESHOLD", request.param)
    return request.param


@pytest.mark.parametrize("seed", range(20))
def test_node_behaves_as_before(seed, index_threshold):
    r = random.Random(seed)
    node = dns.node.Node()
    reference = ReferenceNode()
    mapping = {}
    keep = []  # keeps rdatasets alive so ids are not reused

    def pick():
        if r.random() < 0.4:
            return (RRSIG, r.choice(COVERS))
        return (r.choice(TYPES), NONE)

    def twin(rdtype, covers):
        a = dns.rdataset.Rdataset(IN, rdtype, covers)
        b = dns.rdataset.Rdataset(IN, rdtype, covers)
        mapping[id(a)] = id(b)
        keep.extend((a, b))
        return (a, b)

    def check_found(a, b):
        if a is None or b is None:
            assert a is None and b is None
        else:
            if id(a) not in mapping:
                # created by get_rdataset()
                mapping[id(a)] = id(b)
                keep.extend((a, b))
            assert mapping[id(a)] == id(b)

    for _ in range(400):
        op = r.randrange(12)
        rdtype, covers = pick()
        if op <= 2:
            create = r.random() < 0.6
            a = node.get_rdataset(IN, rdtype, covers, create)
            b = reference.get_rdataset(IN, rdtype, covers, create)
            check_found(a, b)
            if a is not None and rdtype == RRSIG and r.random() < 0.5:
                # Adding to an empty signature rdataset sets what it covers.
                rd = rrsig_rdata(r.choice(COVERS[1:]))
                for rds in (a, b):
                    try:
                        rds.add(rd)
                    except dns.rdataset.DifferingCovers:
                        pass
        elif op <= 4:
            a, b = twin(rdtype, covers)
            node.replace_rdataset(a)
            reference.replace_rdataset(b)
        elif op == 5:
            node.delete_rdataset(IN, rdtype, covers)
            reference.delete_rdataset(IN, rdtype, covers)
        elif op == 6:
            # direct changes to the list, which are allowed
            a, b = twin(rdtype, covers)
            where = r.randrange(len(reference.rdatasets) + 1)
            how = r.randrange(4)
            if how == 0:
                node.rdatasets.append(a)
                reference.rdatasets.append(b)
            elif how == 1:
                node.rdatasets.insert(where, a)
                reference.rdatasets.insert(where, b)
            elif how == 2:
                node.rdatasets.extend([a])
                reference.rdatasets.extend([b])
            else:
                node.rdatasets += [a]
                reference.rdatasets += [b]
        elif op == 7 and len(reference.rdatasets) > 0:
            where = r.randrange(len(reference.rdatasets))
            how = r.randrange(5)
            if how == 0:
                del node.rdatasets[where]
                del reference.rdatasets[where]
            elif how == 1:
                node.rdatasets.pop(where)
                reference.rdatasets.pop(where)
            elif how == 2:
                a, b = twin(rdtype, covers)
                node.rdatasets[where] = a
                reference.rdatasets[where] = b
            elif how == 3:
                node.rdatasets.remove(node.rdatasets[where])
                reference.rdatasets.remove(reference.rdatasets[where])
            else:
                node.rdatasets.reverse()
                reference.rdatasets.reverse()
        elif op == 8 and r.random() < 0.2:
            how = r.randrange(4)
            if how == 0:
                node.rdatasets.clear()
                reference.rdatasets.clear()
            elif how == 1:
                # assigning a plain list
                node.rdatasets = list(node.rdatasets)
            elif how == 2:
                node = pickle.loads(pickle.dumps(node))
                for a, b in zip(node.rdatasets, reference.rdatasets):
                    mapping[id(a)] = id(b)
                keep.extend(node.rdatasets)
            else:
                node.rdatasets[:] = node.rdatasets[::-1]
                reference.rdatasets[:] = reference.rdatasets[::-1]
        else:
            a = node.get_rdataset(IN, rdtype, covers)
            b = reference.get_rdataset(IN, rdtype, covers)
            check_found(a, b)
        same(node, reference, mapping)
        for rdtype in TYPES:
            check_found(
                node.get_rdataset(IN, rdtype), reference.get_rdataset(IN, rdtype)
            )
        for covers in COVERS:
            check_found(
                node.get_rdataset(IN, RRSIG, covers),
                reference.get_rdataset(IN, RRSIG, covers),
            )


def test_cname_and_other_data_with_many_rdatasets():
    node = dns.node.Node()
    for i in range(50):
        node.find_rdataset(IN, FIRST_UNASSIGNED_TYPE + i, create=True)
    nsec = node.find_rdataset(IN, dns.rdatatype.NSEC, create=True)
    assert len(node) == 51
    assert node.classify() == dns.node.NodeKind.REGULAR
    cname = node.find_rdataset(IN, dns.rdatatype.CNAME, create=True)
    assert node.rdatasets == [nsec, cname]
    assert node.classify() == dns.node.NodeKind.CNAME
    sig = dns.rdataset.Rdataset(IN, RRSIG, dns.rdatatype.CNAME)
    node.replace_rdataset(sig)
    assert node.rdatasets == [nsec, cname, sig]
    a = node.find_rdataset(IN, dns.rdatatype.A, create=True)
    assert node.rdatasets == [nsec, a]
    assert node.get_rdataset(IN, dns.rdatatype.CNAME) is None
    assert node.get_rdataset(IN, RRSIG, dns.rdatatype.CNAME) is None


def test_signature_rdataset_which_learns_what_it_covers(index_threshold):
    node = dns.node.Node()
    node.find_rdataset(IN, dns.rdatatype.A, create=True)
    sig = node.find_rdataset(IN, RRSIG, create=True)
    assert node.find_rdataset(IN, RRSIG) is sig
    sig.add(rrsig_rdata(dns.rdatatype.A))
    assert sig.covers == dns.rdatatype.A
    assert node.get_rdataset(IN, RRSIG) is None
    assert node.find_rdataset(IN, RRSIG, dns.rdatatype.A) is sig
    assert node.find_rdataset(IN, RRSIG, dns.rdatatype.A, create=True) is sig
    assert len(node) == 2
    node.delete_rdataset(IN, RRSIG, dns.rdatatype.A)
    assert len(node) == 1


def test_node_rdatasets_is_still_a_list(index_threshold):
    node = dns.node.Node()
    assert isinstance(node.rdatasets, list)
    assert node.rdatasets == []
    a = dns.rdataset.Rdataset(IN, dns.rdatatype.A)
    mx = dns.rdataset.Rdataset(IN, dns.rdatatype.MX)
    node.rdatasets.append(a)
    assert node.find_rdataset(IN, dns.rdatatype.A) is a
    node.rdatasets[0] = mx
    assert node.get_rdataset(IN, dns.rdatatype.A) is None
    assert node.find_rdataset(IN, dns.rdatatype.MX) is mx
    node.rdatasets.extend(node.rdatasets)
    assert node.rdatasets == [mx, mx]
    assert repr(node.rdatasets) == repr([mx, mx])
    # a sequence of the caller's own
    node.rdatasets = (a, mx)
    assert node.find_rdataset(IN, dns.rdatatype.MX) is mx
    with pytest.raises(KeyError):
        node.find_rdataset(IN, dns.rdatatype.TXT)


@pytest.mark.parametrize(
    "duplicate",
    [lambda node: pickle.loads(pickle.dumps(node)), copy.copy, copy.deepcopy],
)
def test_node_pickle_and_copy(duplicate, index_threshold):
    node = dns.node.Node()
    node.find_rdataset(IN, dns.rdatatype.A, create=True)
    mx = node.find_rdataset(IN, dns.rdatatype.MX, create=True)
    other = duplicate(node)
    assert other == node
    assert isinstance(other.rdatasets, list)
    assert other.find_rdataset(IN, dns.rdatatype.MX) == mx
    txt = other.find_rdataset(IN, dns.rdatatype.TXT, create=True)
    assert other.find_rdataset(IN, dns.rdatatype.TXT) is txt
    assert len(other) == 3


def test_node_pickles_as_a_plain_list(index_threshold):
    # so a pickle can be read by versions without the index
    node = dns.node.Node()
    node.find_rdataset(IN, dns.rdatatype.A, create=True)
    assert b"_RdatasetList" not in pickle.dumps(node)
    assert type(pickle.loads(pickle.dumps(node)).rdatasets) is list


def test_small_nodes_are_not_indexed():
    node = dns.node.Node()
    for i in range(dns.node._INDEX_THRESHOLD - 1):
        node.find_rdataset(IN, FIRST_UNASSIGNED_TYPE + i, create=True)
    assert node.rdatasets._rdataset_index is None
    node.find_rdataset(IN, dns.rdatatype.A, create=True)
    node.find_rdataset(IN, dns.rdatatype.A)
    assert node.rdatasets._rdataset_index is not None
    # once indexed, shrinking keeps the index
    node.delete_rdataset(IN, dns.rdatatype.A)
    assert node.rdatasets._rdataset_index is not None
    assert node.get_rdataset(IN, FIRST_UNASSIGNED_TYPE) is node.rdatasets[0]


def test_unusual_list_changes(monkeypatch):
    monkeypatch.setattr(dns.node, "_INDEX_THRESHOLD", 0)
    node = dns.node.Node()
    a = node.find_rdataset(IN, dns.rdatatype.A, create=True)
    mx = node.find_rdataset(IN, dns.rdatatype.MX, create=True)
    # something which is not an rdataset discards the index
    node.rdatasets.append("junk")  # type: ignore
    assert node.rdatasets._rdataset_index is None
    node.rdatasets.remove("junk")  # type: ignore
    # an equal rdataset which is not the indexed one
    node.find_rdataset(IN, dns.rdatatype.A)
    other_a = dns.rdataset.Rdataset(IN, dns.rdatatype.A)
    node.rdatasets.remove(other_a)
    assert node.rdatasets == [mx]
    node.rdatasets.append(a)
    node.find_rdataset(IN, dns.rdatatype.A)
    node.rdatasets.sort(key=lambda rds: rds.rdtype)
    assert node.rdatasets == [a, mx]
    assert node.find_rdataset(IN, dns.rdatatype.A) is a
    node.rdatasets *= 1
    assert node.find_rdataset(IN, dns.rdatatype.MX) is mx
    with pytest.raises(ValueError):
        node.rdatasets.remove("junk")  # type: ignore


def test_to_text_relativizes_by_default():
    origin = dns.name.from_text("example.")
    name = dns.name.from_text("w", None)
    rdataset = dns.rdataset.from_text("IN", "MX", 60, "10 mx.example.")
    node = dns.node.Node()
    node.replace_rdataset(rdataset)
    expected = "w 60 IN MX 10 mx"
    assert node.to_text(name, origin=origin) == expected
    assert rdataset.to_text(name, origin=origin) == expected
    absolute = "w.example. 60 IN MX 10 mx.example."
    assert node.to_text(name, origin=origin, relativize=False) == absolute
