# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import os

import dns._file_util


def convert_verify_to_cafile_and_capath(
    verify: bool | str | os.PathLike,
) -> tuple[str | None, str | None]:
    cafile: str | None = None
    capath: str | None = None
    filename = dns._file_util.as_filename(verify)
    if filename is not None:
        if os.path.isfile(filename):
            cafile = filename
        elif os.path.isdir(filename):
            capath = filename
        else:
            raise ValueError("invalid verify string")
    return cafile, capath


def server_identity(
    where: str, hostname: str | None, verify: bool | str | os.PathLike
) -> str | None:
    """Return the name or address to check a server's certificate against.

    This is *hostname* if there is one.  Otherwise, if certificates are being
    verified, it is the address of the server, *where*, so that a certificate
    issued for some other server is not accepted.
    """
    if hostname is None and verify is not False:
        # An IPv6 scope is not part of the address in a certificate.
        return where.partition("%")[0]
    return hostname
