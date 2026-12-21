import random

import dns.rdata
import dns.rdataset
import dns.rdtypes.IN.SRV


def test_processing_order_shuffle():
    rds = dns.rdataset.from_text("in", "a", 300, "10.0.0.1", "10.0.0.2", "10.0.0.3")
    seen = set()
    for i in range(100):
        po = rds.processing_order()
        assert len(po) == 3
        for j in range(3):
            assert rds[j] in po
        seen.add(tuple(po))
    assert len(seen) == 6


def test_processing_order_priority_mx():
    rds = dns.rdataset.from_text("in", "mx", 300, "10 a", "20 b", "20 c")
    seen = set()
    for i in range(100):
        po = rds.processing_order()
        assert len(po) == 3
        for j in range(3):
            assert rds[j] in po
        assert rds[0] == po[0]
        seen.add(tuple(po))
    assert len(seen) == 2


def test_processing_order_priority_weighted():
    rds = dns.rdataset.from_text(
        "in", "srv", 300, "1 10 1234 a", "2 90 1234 b", "2 10 1234 c"
    )
    seen = set()
    weight_90_count = 0
    weight_10_count = 0
    for i in range(100):
        po = rds.processing_order()
        assert len(po) == 3
        for j in range(3):
            assert rds[j] in po
        assert rds[0] == po[0]
        assert isinstance(po[1], dns.rdtypes.IN.SRV.SRV)
        if po[1].weight == 90:
            weight_90_count += 1
        else:
            assert po[1].weight == 10
            weight_10_count += 1
        seen.add(tuple(po))
    assert len(seen) == 2
    # We can't assert anything with certainty given these are random
    # draws, but it's super likely that weight_90_count > weight_10_count,
    # so we just assert that.
    assert weight_90_count > weight_10_count


def test_processing_order_priority_naptr():
    rds = dns.rdataset.from_text(
        "in",
        "naptr",
        300,
        "1 10 a b c foo.",
        "1 20 a b c foo.",
        "2 10 a b c foo.",
        "2 10 d e f bar.",
    )
    seen = set()
    for i in range(100):
        po = rds.processing_order()
        assert len(po) == 4
        for j in range(4):
            assert rds[j] in po
        assert rds[0] == po[0]
        assert rds[1] == po[1]
        seen.add(tuple(po))
    assert len(seen) == 2


def test_processing_order_empty():
    rds = dns.rdataset.from_text("in", "naptr", 300)
    po = rds.processing_order()
    assert po == []


def test_processing_singleton_priority():
    rds = dns.rdataset.from_text("in", "mx", 300, "10 a")
    po = rds.processing_order()
    assert po == [rds[0]]


def test_processing_singleton_weighted():
    rds = dns.rdataset.from_text("in", "srv", 300, "1 10 1234 a")
    po = rds.processing_order()
    assert po == [rds[0]]


def test_processing_all_zero_weight_srv():
    rds = dns.rdataset.from_text(
        "in", "srv", 300, "1 0 1234 a", "1 0 1234 b", "1 0 1234 c"
    )
    seen = set()
    for i in range(100):
        po = rds.processing_order()
        assert len(po) == 3
        for j in range(3):
            assert rds[j] in po
        seen.add(tuple(po))
    assert len(seen) == 6


def test_processing_order_uri():
    # We're testing here just to provide coverage for URI methods; the
    # testing of the weighting algorithm is done above in tests with
    # SRV.
    rds = dns.rdataset.from_text(
        "in",
        "uri",
        300,
        '1 1 "ftp://ftp1.example.com/public"',
        '2 2 "ftp://ftp2.example.com/public"',
        '3 3 "ftp://ftp3.example.com/public"',
    )
    po = rds.processing_order()
    assert len(po) == 3
    for i in range(3):
        assert po[i] == rds[i]


def test_processing_order_svcb():
    # We're testing here just to provide coverage for SVCB methods; the
    # testing of the priority algorithm is done above in tests with
    # MX and NAPTR.
    rds = dns.rdataset.from_text(
        "in",
        "svcb",
        300,
        "1 . mandatory=alpn alpn=h2",
        "2 . mandatory=alpn alpn=h2",
        "3 . mandatory=alpn alpn=h2",
    )
    po = rds.processing_order()
    assert len(po) == 3
    for i in range(3):
        assert po[i] == rds[i]


def _fake_uniform(monkeypatch, draws):
    # Replace random.uniform() with the given draws, recording the ranges
    # it was called with, so that a weighted order can be checked exactly
    # without depending on what a seeded random module happens to give.
    calls = []
    draws = iter(draws)

    def uniform(a, b):
        calls.append((a, b))
        return next(draws)

    monkeypatch.setattr(random, "uniform", uniform)
    return calls


def test_processing_order_weighted_draws(monkeypatch):
    rds = dns.rdataset.from_text(
        "in", "srv", 300, "1 10 1234 a", "1 10 1234 b", "1 10 1234 c"
    )
    # A draw landing exactly on the boundary between a and b picks b, and
    # a draw of the total itself, which random.uniform() may return, picks
    # the last rdata remaining.  The last rdata needs no draw.
    calls = _fake_uniform(monkeypatch, [10, 20])
    assert rds.processing_order() == [rds[1], rds[2], rds[0]]
    assert calls == [(0, 30), (0, 20)]


def test_processing_order_zero_weight_still_counts(monkeypatch):
    # A weight of 0 still counts for a little, so a zero-weight rdata can
    # be picked first, but only by a draw in its small interval.
    rds = dns.rdataset.from_text("in", "srv", 300, "1 0 1234 a", "1 10 1234 b")
    calls = _fake_uniform(monkeypatch, [0.05, 0.1])
    assert rds.processing_order() == [rds[0], rds[1]]
    assert rds.processing_order() == [rds[1], rds[0]]
    assert calls == [(0, 10.1), (0, 10.1)]


def test_processing_order_weighted_priorities_and_singletons(monkeypatch):
    rds = dns.rdataset.from_text(
        "in",
        "srv",
        300,
        "3 0 1234 d",
        "2 10 1234 b",
        "1 10 1234 a",
        "2 10 1234 c",
    )
    # Priorities stay in order however the draw falls, and a priority with
    # a single rdata makes no draw, so the one draw is for priority 2.
    calls = _fake_uniform(monkeypatch, [15])
    po = rds.processing_order()
    assert [str(rdata.target) for rdata in po] == ["a", "c", "b", "d"]
    assert calls == [(0, 20)]


def test_processing_order_weighted_distribution():
    rds = dns.rdataset.from_text("in", "srv", 300, "1 10 1234 a", "1 30 1234 b")
    first = 0
    trials = 4000
    for i in range(trials):
        if rds.processing_order()[0] == rds[0]:
            first += 1
    # a should come first a quarter of the time, 1000 times in 4000 with a
    # standard deviation of about 27, so these bounds are very wide.
    assert 800 < first < 1200


def test_processing_order_many_weighted_is_not_quadratic(monkeypatch):
    # Ordering n rdatas of one priority used to scan the rdatas remaining
    # for every pick, reading about n^2 / 4 weights on average.  Count the weights
    # read instead of measuring time so the test is deterministic.
    calls = 0
    orig_weight = dns.rdtypes.IN.SRV.SRV._processing_weight

    def counting_weight(self):
        nonlocal calls
        calls += 1
        return orig_weight(self)

    n = 2000
    rds = dns.rdataset.from_text(
        "in", "srv", 300, *(f"10 10 443 h{i}" for i in range(n))
    )
    monkeypatch.setattr(dns.rdtypes.IN.SRV.SRV, "_processing_weight", counting_weight)
    po = rds.processing_order()
    monkeypatch.undo()
    assert len(po) == n
    assert set(po) == set(rds)
    assert calls <= 2 * n
