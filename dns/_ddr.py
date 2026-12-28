# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license
#
# Support for Discovery of Designated Resolvers

import re
import socket
import time
import urllib.parse

import dns.asyncbackend
import dns.exception
import dns.inet
import dns.name
import dns.nameserver
import dns.query
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.svcbbase

# The special name of the local resolver when using DDR
_local_resolver_name = dns.name.from_text("_dns.resolver.arpa")

# The cache key that Resolver.resolve() uses for the DDR SVCB lookup.  A
# designated resolver is only valid for the nameserver that returned it, so
# try_ddr() must not serve or keep this lookup in the answer cache (RFC 9462
# section 4.1).
_svcb_cache_key = (
    _local_resolver_name,
    dns.rdatatype.SVCB,
    dns.rdataclass.IN,
)


#
# Processing is split up into I/O independent and I/O dependent parts to
# make supporting sync and async versions easy.
#

# RFC 9461 section 5: a dohpath is a URI template (RFC 6570) in relative form,
# encoded in UTF-8.  What precedes the "{?dns}" we expand must be a URI path (RFC
# 3986 section 3.3) made of characters allowed in a template literal (RFC 6570
# section 2.1), which excludes "'".  Characters which are not ASCII are allowed in
# a literal, and are percent-encoded when it is expanded.
_dohpath_safe = "/:@!$&()*+,;=-._~"
_dohpath_path = re.compile(
    rf"(?:[A-Za-z0-9{re.escape(_dohpath_safe)}\xa0-\U0010ffff]|%[0-9A-Fa-f]{{2}})*"
)

# A DNS name may contain any octet, but the SVCB TargetName is only usable as the
# host of a URL if it cannot be mistaken for any other part of the URL.
_doh_host = re.compile(r"[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*")


def _doh_url_from_dohpath(param, host, port):
    """Return the DoH URL designated by the *param* dohpath, or ``None`` if the
    parameter is absent or is not a dohpath we can use."""
    if param is None:
        return None
    if not _doh_host.fullmatch(host):
        return None
    # The "dns" variable is only understood in its "{?dns}" form.
    if not param.value.endswith(b"{?dns}"):
        return None
    try:
        path = param.value[:-6].decode()
    except UnicodeDecodeError:
        return None
    if not _dohpath_path.fullmatch(path):
        return None
    if not path.startswith("/"):
        path = "/" + path
    # Any "%" is part of a valid escape, so it must be kept as is.
    path = urllib.parse.quote(path, safe=_dohpath_safe + "%")
    return f"https://{host}:{port}{path}"


class _SVCBInfo:
    def __init__(self, bootstrap_address, port, hostname, nameservers):
        self.bootstrap_address = bootstrap_address
        self.port = port
        self.hostname = hostname
        self.nameservers = nameservers

    def ddr_check_certificate(self, cert):
        """Verify that the _SVCBInfo's address is in the cert's subjectAltName (SAN)"""
        # ssl renders IPv6 SAN entries uncompressed and in upper case (e.g.
        # 2001:DB8:0:0:0:0:0:1), so compare addresses in binary form, not as text.
        af = dns.inet.af_for_address(self.bootstrap_address)
        address = dns.inet.inet_pton(af, self.bootstrap_address)
        for name, value in cert["subjectAltName"]:
            if name != "IP Address":
                continue
            try:
                if dns.inet.inet_pton(af, value) == address:
                    return True
            except dns.exception.SyntaxError:
                # An address of the other family, or one we cannot parse.
                pass
        return False

    def make_tls_context(self):
        ssl = dns.query.ssl
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # type: ignore
        return ctx

    def ddr_tls_check_sync(self, lifetime):
        ctx = self.make_tls_context()
        expiration = time.time() + lifetime
        with socket.create_connection(
            (self.bootstrap_address, self.port), lifetime
        ) as s:
            with ctx.wrap_socket(s, server_hostname=self.hostname) as ts:
                ts.settimeout(dns.query._remaining(expiration))
                ts.do_handshake()
                cert = ts.getpeercert()
                return self.ddr_check_certificate(cert)

    async def ddr_tls_check_async(self, lifetime, backend=None):
        if backend is None:
            backend = dns.asyncbackend.get_default_backend()
        ctx = self.make_tls_context()
        expiration = time.time() + lifetime
        async with await backend.make_socket(
            dns.inet.af_for_address(self.bootstrap_address),
            socket.SOCK_STREAM,
            0,
            None,
            (self.bootstrap_address, self.port),
            lifetime,
            ctx,
            self.hostname,
        ) as ts:
            cert = await ts.getpeercert(dns.query._remaining(expiration))
            return self.ddr_check_certificate(cert)


# The SVCB parameter keys DDR processing actually honors.  A record which
# declares any other key mandatory is incompatible and must not be used to
# discover a designated resolver (RFC 9462 section 3, RFC 9460 section 8):
# keys such as ech, ohttp, and docpath are not implemented here, address
# hints are ignored in favor of the bootstrap address, and an unknown key
# cannot be understood at all.
_supported_mandatory_keys = frozenset(
    {
        dns.rdtypes.svcbbase.ParamKey.ALPN,
        dns.rdtypes.svcbbase.ParamKey.NO_DEFAULT_ALPN,
        dns.rdtypes.svcbbase.ParamKey.PORT,
        dns.rdtypes.svcbbase.ParamKey.DOHPATH,
    }
)


def _extract_nameservers_from_svcb(answer):
    bootstrap_address = answer.nameserver
    if not dns.inet.is_address(bootstrap_address):
        return []
    infos = []
    for rr in answer.rrset.processing_order():
        if rr.priority == 0:
            # Any parameters of an AliasMode record must be ignored (RFC 9460
            # section 2.4.2), so it cannot designate a resolver itself.
            continue
        mandatory = rr.params.get(dns.rdtypes.svcbbase.ParamKey.MANDATORY)
        if mandatory is not None and not set(mandatory.keys).issubset(
            _supported_mandatory_keys
        ):
            continue
        nameservers = []
        param = rr.params.get(dns.rdtypes.svcbbase.ParamKey.ALPN)
        if param is None:
            continue
        alpns = set(param.ids)
        host = rr.target.to_text(omit_final_dot=True)
        port = None
        param = rr.params.get(dns.rdtypes.svcbbase.ParamKey.PORT)
        if param is not None:
            port = param.port
            if port == 0:
                # Nothing can be reached at port 0.
                continue
        # Without a port key, each transport uses its own default port (RFC 9461).
        doh_port = 443 if port is None else port
        tls_port = 853 if port is None else port
        # For now we ignore address hints and address resolution and always use the
        # bootstrap address
        if b"h2" in alpns:
            # A missing or malformed dohpath only rules out the DoH nameserver;
            # any dot/doq resolver advertised by the same record is still valid.
            url = _doh_url_from_dohpath(
                rr.params.get(dns.rdtypes.svcbbase.ParamKey.DOHPATH), host, doh_port
            )
            if url is not None:
                nameservers.append(dns.nameserver.DoHNameserver(url, bootstrap_address))
        if b"dot" in alpns:
            nameservers.append(
                dns.nameserver.DoTNameserver(bootstrap_address, tls_port, host)
            )
        if b"doq" in alpns:
            nameservers.append(
                dns.nameserver.DoQNameserver(bootstrap_address, tls_port, True, host)
            )
        if len(nameservers) > 0:
            # The TLS check connects to the first designated resolver's port.
            check_port = doh_port if nameservers[0].kind() == "DoH" else tls_port
            infos.append(_SVCBInfo(bootstrap_address, check_port, host, nameservers))
    return infos


def _get_nameservers_sync(answer, lifetime):
    """Return a list of TLS-validated resolver nameservers extracted from an SVCB
    answer."""
    nameservers = []
    infos = _extract_nameservers_from_svcb(answer)
    for info in infos:
        try:
            if info.ddr_tls_check_sync(lifetime):
                nameservers.extend(info.nameservers)
        except Exception:
            pass
    return nameservers


async def _get_nameservers_async(answer, lifetime):
    """Return a list of TLS-validated resolver nameservers extracted from an SVCB
    answer."""
    nameservers = []
    infos = _extract_nameservers_from_svcb(answer)
    for info in infos:
        try:
            if await info.ddr_tls_check_async(lifetime):
                nameservers.extend(info.nameservers)
        except Exception:
            pass
    return nameservers
