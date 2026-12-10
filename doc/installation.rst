.. _installation:

Installation
============

Requirements
------------

Python 3.11 or newer.

Installation
------------

Many free operating system distributions have dnspython packaged for
you, so you should check there first.

The recommended way to install is using ``pip``::

        pip install dnspython

For optional features, install with extras, for example::

        pip install dnspython[doh]
        pip install dnspython[dnssec]
        pip install dnspython[idna]
        pip install dnspython[doq]
        pip install dnspython[jwk]

If you prefer to install from source, clone the repository::

        git clone https://github.com/rthalley/dnspython.git
        cd dnspython
        pip install .

Please be aware that the main branch of dnspython on github is under
active development and may not always be stable.


Optional Modules
----------------

The following modules are optional, but recommended for full functionality.

If ``httpx2`` or ``httpx`` is installed, then DNS-over-HTTPS will be available.

If ``cryptography`` is installed, then dnspython will be
able to do low-level DNSSEC signature generation and validation.

If ``idna`` is installed, then IDNA 2008 will be available.

If ``aioquic`` is installed, the DNS-over-QUIC will be available.

If ``jwcrypto`` is installed, JWK support will be available.
