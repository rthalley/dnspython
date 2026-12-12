.. _installation:

Installation
============

Requirements
------------

Python 3.11 or newer.

Installation
------------

The easiest option is to use ``pip``::

        pip install dnspython

or ``uv`` if working in a Python venv::

        uv add dnspython

Source Builds
-------------

If you obtain the source from PyPI or github, you can build it by using the standard
Python "build" process:

    pip install build
    python3 -m build

If you use ``uv``, you can simply Requirements

    uv build

Either of these will build a wheel in the "dist" directory, which you can then install
with pip, uv, hatch, or other Python tools.

Optional Modules
----------------

The following modules are optional, but recommended for full functionality.

If ``httpx2`` is installed, then DNS-over-HTTPS will be available.

If ``cryptography`` is installed, then dnspython will be
able to do low-level DNSSEC signature generation and validation.

If ``idna`` is installed, then IDNA 2008 will be available.

If ``aioquic`` is installed, the DNS-over-QUIC will be available.

If ``trio`` is installed, the Trio asynchronous I/O system may be used.

If ``jwcrypto`` is installed, then DNSSEC support for working with JWK keys
will be available.
