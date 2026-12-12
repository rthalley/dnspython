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

The next easiest option is to use ``pip``::

        pip install dnspython

To install from source, clone the repository and use the build tools::

        git clone https://github.com/rthalley/dnspython.git
        cd dnspython
        pip install --upgrade pip build
        python -m build
        pip install dist/*.whl

Please be aware that the main branch of dnspython on github is under
active development and may not always be stable.


Optional Modules
----------------

The following modules are optional, but recommended for full functionality.

If ``httpx2`` is installed, then DNS-over-HTTPS will be available.

If ``cryptography`` is installed, then dnspython will be
able to do low-level DNSSEC signature generation and validation.

If ``idna`` is installed, then IDNA 2008 will be available.

If ``aioquic`` is installed, the DNS-over-QUIC will be available.
