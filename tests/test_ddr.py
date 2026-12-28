# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import asyncio
import time
import types

import pytest

import dns._ddr
import dns.asyncbackend
import dns.asyncresolver
import dns.nameserver
import dns.resolver
import dns.rrset
import tests.util


def _svcb_nameserver_kinds(svcb_text):
    rrset = dns.rrset.from_text("_dns.resolver.arpa.", 7200, "IN", "SVCB", svcb_text)
    answer = types.SimpleNamespace(nameserver="192.0.2.1", rrset=rrset)
    infos = dns._ddr._extract_nameservers_from_svcb(answer)
    return [ns.kind() for info in infos for ns in info.nameservers]


def test_svcb_dot_kept_when_h2_has_no_dohpath():
    # A record advertising both dot and h2 but no (valid) dohpath must still
    # yield the dot designated resolver; the missing dohpath only rules out
    # the DoH nameserver.
    kinds = _svcb_nameserver_kinds('1 dot1.example.net. alpn="dot,h2" port=8530')
    assert kinds == ["DoT"]
    kinds = _svcb_nameserver_kinds('1 dot1.example.net. alpn="h2,dot" port=8530')
    assert kinds == ["DoT"]


def test_svcb_all_transports_extracted():
    kinds = _svcb_nameserver_kinds(
        '1 r.example.net. alpn="dot,h2,doq" dohpath="/dns-query{?dns}"'
    )
    assert set(kinds) == {"DoH", "DoT", "DoQ"}


def test_svcb_default_port_per_transport():
    # Without a port key, each transport in the record uses its own default
    # port (RFC 9461): 443 for DoH, 853 for DoT and DoQ.
    rrset = dns.rrset.from_text(
        "_dns.resolver.arpa.",
        7200,
        "IN",
        "SVCB",
        '1 r.example.net. alpn="dot,h2,doq" dohpath="/dns-query{?dns}"',
    )
    answer = types.SimpleNamespace(nameserver="192.0.2.1", rrset=rrset)
    infos = dns._ddr._extract_nameservers_from_svcb(answer)
    by_kind = {ns.kind(): ns for info in infos for ns in info.nameservers}
    assert by_kind["DoH"].url == "https://r.example.net:443/dns-query"
    assert by_kind["DoT"].port == 853
    assert by_kind["DoQ"].port == 853
    # The TLS check still connects to the first resolver's port.
    assert infos[0].port == 443


def test_svcb_dot_default_port_when_h2_has_no_dohpath():
    rrset = dns.rrset.from_text(
        "_dns.resolver.arpa.", 7200, "IN", "SVCB", '1 r.example.net. alpn="h2,dot"'
    )
    answer = types.SimpleNamespace(nameserver="192.0.2.1", rrset=rrset)
    infos = dns._ddr._extract_nameservers_from_svcb(answer)
    assert [ns.kind() for ns in infos[0].nameservers] == ["DoT"]
    assert infos[0].nameservers[0].port == 853
    assert infos[0].port == 853


@pytest.mark.parametrize(
    "svcb",
    [
        # An unknown mandatory key cannot be understood.
        '1 r.example.net. mandatory=key123 alpn="dot" key123=abc',
        # ech is not implemented by DDR processing.
        '1 r.example.net. mandatory=ech alpn="dot" ech="AAT+DQAA"',
        # Address hints are ignored in favor of the bootstrap address, so a
        # record which makes them mandatory is not honored either.
        '1 r.example.net. mandatory=ipv4hint alpn="dot" ipv4hint=192.0.2.1',
    ],
)
def test_svcb_unsupported_mandatory_key_ignored(svcb):
    # RFC 9462 section 3: a record with a mandatory parameter the client
    # does not understand MUST NOT be used to discover a designated
    # resolver.
    assert _svcb_nameserver_kinds(svcb) == []


def test_svcb_supported_mandatory_keys_kept():
    kinds = _svcb_nameserver_kinds(
        '1 r.example.net. mandatory=alpn,port alpn="dot" port=8530'
    )
    assert kinds == ["DoT"]
    # An unknown key which is not mandatory is simply ignored.
    kinds = _svcb_nameserver_kinds('1 r.example.net. alpn="dot" key123=abc')
    assert kinds == ["DoT"]


def test_svcb_unsupported_mandatory_does_not_block_other_records():
    rrset = dns.rrset.from_text(
        "_dns.resolver.arpa.",
        7200,
        "IN",
        "SVCB",
        '1 bad.example.net. mandatory=key123 alpn="dot" key123=abc',
        '2 good.example.net. alpn="dot"',
    )
    answer = types.SimpleNamespace(nameserver="192.0.2.1", rrset=rrset)
    infos = dns._ddr._extract_nameservers_from_svcb(answer)
    assert [info.hostname for info in infos] == ["good.example.net"]


@pytest.mark.parametrize("priority, kinds", [(0, []), (1, ["DoH", "DoT", "DoQ"])])
def test_svcb_alias_mode_params_ignored(priority, kinds):
    # RFC 9460 section 2.4.2: the parameters of an AliasMode record MUST be
    # ignored, so they must not designate a resolver.
    svcb = f'{priority} r.example.net. alpn="dot,h2,doq" dohpath="/dns-query{{?dns}}"'
    assert _svcb_nameserver_kinds(svcb) == kinds


def _svcb_doh_url(svcb_text):
    rrset = dns.rrset.from_text("_dns.resolver.arpa.", 7200, "IN", "SVCB", svcb_text)
    answer = types.SimpleNamespace(nameserver="192.0.2.1", rrset=rrset)
    infos = dns._ddr._extract_nameservers_from_svcb(answer)
    urls = [ns.url for info in infos for ns in info.nameservers if ns.kind() == "DoH"]
    return urls[0] if urls else None


def test_svcb_dohpath_used():
    assert (
        _svcb_doh_url('1 r.example.net. alpn="h2" dohpath="/dns-query{?dns}"')
        == "https://r.example.net:443/dns-query"
    )
    # A dohpath which is not rooted is made relative to the root.
    assert (
        _svcb_doh_url('1 r.example.net. alpn="h2" dohpath="dns-query{?dns}"')
        == "https://r.example.net:443/dns-query"
    )


@pytest.mark.parametrize(
    "dohpath",
    [
        # Not encoded in UTF-8 (RFC 9461 section 5).
        "/dns-query\\255{?dns}",
        # Characters RFC 6570 section 2.1 does not allow in a template literal.
        "/dns'query{?dns}",
        "/dns-query\\194\\133{?dns}",
        "/dns query{?dns}",
        "/dns-query\\010{?dns}",
        "/dns-query\\127{?dns}",
        "/dns<query>{?dns}",
        # Characters RFC 3986 section 3.3 does not allow in a path.
        "/dns[query]{?dns}",
        # Not a valid percent-encoding.
        "/dns%query{?dns}",
        "/dns-query%2{?dns}",
        # An expression we do not know how to expand.
        "/{version}/dns-query{?dns}",
        # "{?dns}" would not start the query.
        "/dns-query#frag{?dns}",
        "/dns-query?extra=1{?dns}",
        # No "dns" variable at all.
        "/dns-query",
    ],
)
def test_svcb_unusable_dohpath_ignored(dohpath):
    # A dohpath we cannot turn into a URL only rules out the DoH nameserver;
    # the dot resolver advertised by the same record is still usable.
    svcb = f'1 r.example.net. alpn="h2,dot" dohpath="{dohpath}"'
    assert _svcb_doh_url(svcb) is None
    assert _svcb_nameserver_kinds(svcb) == ["DoT"]


@pytest.mark.parametrize(
    "target",
    [
        "\\[r.example.net.",
        "r.example.net:8443#.",
        "r.example.net/evil#.",
        "r.example.net?evil.",
        "token\\@r.example.net.",
        "r%2eexample.net.",
        "r\\.example.net.",
        "r\\010.example.net.",
        ".",
    ],
)
def test_svcb_target_not_usable_as_url_host_ignored(target):
    # A target name which is not a plain host name could change the meaning of
    # the DoH URL, which again only rules out the DoH nameserver.
    svcb = f'1 {target} alpn="h2,dot" dohpath="/dns-query{{?dns}}"'
    assert _svcb_doh_url(svcb) is None
    assert _svcb_nameserver_kinds(svcb) == ["DoT"]


@pytest.mark.parametrize(
    "dohpath, path",
    [
        ("/dns;v=1", "/dns;v=1"),
        ("/A-z_0.9~/!$&()*+,=:@", "/A-z_0.9~/!$&()*+,=:@"),
        # Existing escapes are not encoded again.
        ("/dns%20query%2f", "/dns%20query%2f"),
        # Characters which are not ASCII are percent-encoded.
        ("/caf\\195\\169", "/caf%C3%A9"),
        ("", "/"),
    ],
)
def test_svcb_dohpath_characters(dohpath, path):
    svcb = f'1 r_1.example.net. alpn="h2" dohpath="{dohpath}{{?dns}}"'
    assert _svcb_doh_url(svcb) == f"https://r_1.example.net:443{path}"


def test_svcb_port_zero_ignored():
    svcb = '1 r.example.net. alpn="h2,dot,doq" port=0 dohpath="/dns-query{?dns}"'
    assert _svcb_nameserver_kinds(svcb) == []


def _ddr_check_certificate(bootstrap_address, san_ip):
    info = dns._ddr._SVCBInfo(bootstrap_address, 853, "dns.example", [])
    cert = {"subjectAltName": (("DNS", "dns.example"), ("IP Address", san_ip))}
    return info.ddr_check_certificate(cert)


def test_ddr_check_certificate_ipv6():
    # ssl.SSLSocket.getpeercert() renders IPv6 SAN entries uncompressed and in
    # upper case, so the check must compare addresses, not text.
    assert _ddr_check_certificate("2001:4860:4860::8888", "2001:4860:4860:0:0:0:0:8888")
    assert _ddr_check_certificate("2620:fe::fe", "2620:FE:0:0:0:0:0:FE")
    assert _ddr_check_certificate("::1", "0:0:0:0:0:0:0:1")
    assert not _ddr_check_certificate(
        "2001:4860:4860::8844", "2001:4860:4860:0:0:0:0:8888"
    )


def test_ddr_check_certificate_ipv4():
    assert _ddr_check_certificate("8.8.8.8", "8.8.8.8")
    assert not _ddr_check_certificate("8.8.8.8", "8.8.4.4")
    # A SAN entry of the other family is skipped, not an error.
    assert not _ddr_check_certificate("8.8.8.8", "0:0:0:0:0:FFFF:808:808")
    assert not _ddr_check_certificate("2001:4860:4860::8888", "8.8.8.8")


@pytest.mark.skipif(
    not tests.util.is_internet_reachable(), reason="Internet not reachable"
)
@tests.util.retry_on_timeout
def test_basic_ddr_sync():
    for nameserver in ["1.1.1.1", "8.8.8.8"]:
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [nameserver]
        res.try_ddr()
        for nameserver in res.nameservers:
            assert isinstance(nameserver, dns.nameserver.Nameserver)
            assert nameserver.kind() != "Do53"


@pytest.mark.skipif(
    not tests.util.is_internet_reachable(), reason="Internet not reachable"
)
@tests.util.retry_on_timeout
def test_basic_ddr_async():
    async def run():
        dns.asyncbackend._default_backend = None
        for nameserver in ["1.1.1.1", "8.8.8.8"]:
            res = dns.asyncresolver.Resolver(configure=False)
            res.nameservers = [nameserver]
            await res.try_ddr()
            for nameserver in res.nameservers:
                assert isinstance(nameserver, dns.nameserver.Nameserver)
                assert nameserver.kind() != "Do53"

    asyncio.run(run())


def _stale_svcb_answer():
    # A minimal stand-in for a previously cached SVCB answer that belongs to a
    # nameserver the resolver is no longer configured to use.  ``expiration`` in
    # the future keeps Cache.get() from treating it as expired, so a resolver
    # that reuses the cache would serve it.
    return types.SimpleNamespace(
        rrset=None, response=None, expiration=time.time() + 3600
    )


def test_try_ddr_does_not_reuse_cached_svcb(monkeypatch):
    # RFC 9462 section 4.1 forbids reusing a designation discovered through one
    # unencrypted resolver for another, so try_ddr() must not serve its
    # _dns.resolver.arpa lookup from the answer cache.
    res = dns.resolver.Resolver(configure=False)
    res.cache = dns.resolver.Cache()
    res.cache.put(dns._ddr._svcb_cache_key, _stale_svcb_answer())

    fresh = types.SimpleNamespace()
    observed = {}

    def fake_resolve(qname, rdtype, lifetime=None):
        assert qname == dns._ddr._local_resolver_name
        observed["cached_during_lookup"] = res.cache.get(dns._ddr._svcb_cache_key)
        return fresh

    monkeypatch.setattr(res, "resolve", fake_resolve)
    monkeypatch.setattr(
        dns._ddr,
        "_get_nameservers_sync",
        lambda answer, timeout: (
            [dns.nameserver.Do53Nameserver("192.0.2.9")] if answer is fresh else []
        ),
    )

    res.try_ddr()

    # The stale cached answer was dropped before the lookup, so the lookup did
    # not reuse it, and nothing is left cached under the DDR key afterwards.
    assert observed["cached_during_lookup"] is None
    assert res.cache.get(dns._ddr._svcb_cache_key) is None
    # The nameservers come from the freshly resolved answer.
    assert [ns.kind() for ns in res.nameservers] == ["Do53"]


def test_try_ddr_async_does_not_reuse_cached_svcb(monkeypatch):
    async def run():
        res = dns.asyncresolver.Resolver(configure=False)
        res.cache = dns.resolver.Cache()
        res.cache.put(dns._ddr._svcb_cache_key, _stale_svcb_answer())

        fresh = types.SimpleNamespace()
        observed = {}

        async def fake_resolve(qname, rdtype, lifetime=None):
            assert qname == dns._ddr._local_resolver_name
            observed["cached_during_lookup"] = res.cache.get(dns._ddr._svcb_cache_key)
            return fresh

        async def fake_get_nameservers_async(answer, timeout):
            return (
                [dns.nameserver.Do53Nameserver("192.0.2.9")] if answer is fresh else []
            )

        monkeypatch.setattr(res, "resolve", fake_resolve)
        monkeypatch.setattr(
            dns._ddr, "_get_nameservers_async", fake_get_nameservers_async
        )

        await res.try_ddr()

        assert observed["cached_during_lookup"] is None
        assert res.cache.get(dns._ddr._svcb_cache_key) is None
        assert [ns.kind() for ns in res.nameservers] == ["Do53"]

    asyncio.run(run())
