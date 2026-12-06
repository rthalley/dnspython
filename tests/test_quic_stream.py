# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Tests of QUIC stream receiving, using a fake connection.

import asyncio
import struct
import threading

import pytest

import dns._features
import dns.exception

have_quic = dns._features.have("doq")
have_trio = dns._features.have("trio")

pytestmark = pytest.mark.skipif(not have_quic, reason="requires aioquic")

MESSAGE = b"\x01\x02\x03\x04"


class FakeConnection:
    def __init__(self, h3):
        self.h3 = h3

    def is_h3(self):
        return self.h3

    def close_stream(self, stream_id):
        pass


def wire_for(h3):
    if h3:
        return MESSAGE
    return struct.pack("!H", len(MESSAGE)) + MESSAGE


class HookedLock:
    """A lock that calls *hook* after the first release by the given thread,
    to deliver input in the window between a waiter's check and its wait.
    """

    def __init__(self, hook):
        self.lock = threading.Lock()
        self.hook = hook
        self.thread = threading.get_ident()

    def __enter__(self):
        self.lock.acquire()

    def __exit__(self, *args):
        self.lock.release()
        hook = self.hook
        if hook is not None and threading.get_ident() == self.thread:
            self.hook = None
            hook()


@pytest.mark.parametrize("h3", [True, False])
def test_sync_no_lost_wake_up(h3):
    from dns.quic._sync import SyncQuicStream

    stream = SyncQuicStream(FakeConnection(h3), 0)
    wire = wire_for(h3)
    # Deliver all the input (on another thread, as the connection's worker
    # would) right after the receiver has checked the buffer and released the
    # lock, but before it waits.  The wake-up must not be lost.
    hook_lock = HookedLock(lambda: _deliver_in_thread(stream, wire))
    stream._lock = hook_lock  # type: ignore
    assert stream.receive(2.0) == MESSAGE


def _deliver_in_thread(stream, wire):
    t = threading.Thread(target=stream._add_input, args=(wire, True))
    t.start()
    t.join()


@pytest.mark.parametrize("h3", [True, False])
def test_sync_receive_from_thread(h3):
    from dns.quic._sync import SyncQuicStream

    stream = SyncQuicStream(FakeConnection(h3), 0)
    wire = wire_for(h3)

    def deliver():
        for i in range(len(wire)):
            stream._add_input(wire[i : i + 1], i == len(wire) - 1)

    t = threading.Timer(0.1, deliver)
    t.start()
    try:
        assert stream.receive(2.0) == MESSAGE
    finally:
        t.join()


@pytest.mark.parametrize("h3", [True, False])
def test_sync_timeout(h3):
    from dns.quic._sync import SyncQuicStream

    with SyncQuicStream(FakeConnection(h3), 0) as stream:
        with pytest.raises(dns.exception.Timeout):
            stream.receive(0.05)


@pytest.mark.parametrize("h3", [True, False])
def test_asyncio_receive(h3):
    from dns.quic._asyncio import AsyncioQuicStream

    async def run():
        stream = AsyncioQuicStream(FakeConnection(h3), 0)
        wire = wire_for(h3)

        async def deliver():
            for i in range(len(wire)):
                await asyncio.sleep(0)
                await stream._add_input(wire[i : i + 1], i == len(wire) - 1)

        async with stream:
            task = asyncio.create_task(deliver())
            result = await stream.receive(2.0)
            await task
        return result

    assert asyncio.run(run()) == MESSAGE


@pytest.mark.parametrize("h3", [True, False])
def test_asyncio_timeout(h3):
    from dns.quic._asyncio import AsyncioQuicStream

    async def run():
        async with AsyncioQuicStream(FakeConnection(h3), 0) as stream:
            await stream.receive(0.05)

    with pytest.raises(dns.exception.Timeout):
        asyncio.run(run())


@pytest.mark.skipif(not have_trio, reason="requires trio")
@pytest.mark.parametrize("h3", [True, False])
def test_trio_receive(h3):
    import trio

    from dns.quic._trio import TrioQuicStream

    async def run():
        stream = TrioQuicStream(FakeConnection(h3), 0)
        wire = wire_for(h3)
        result = None

        async def deliver():
            for i in range(len(wire)):
                await trio.lowlevel.checkpoint()
                await stream._add_input(wire[i : i + 1], i == len(wire) - 1)

        async def receive():
            nonlocal result
            result = await stream.receive(2.0)

        async with stream:
            async with trio.open_nursery() as nursery:
                nursery.start_soon(receive)
                nursery.start_soon(deliver)
        return result

    assert trio.run(run) == MESSAGE


@pytest.mark.skipif(not have_trio, reason="requires trio")
@pytest.mark.parametrize("h3", [True, False])
def test_trio_timeout(h3):
    import trio

    from dns.quic._trio import TrioQuicStream

    async def run():
        async with TrioQuicStream(FakeConnection(h3), 0) as stream:
            await stream.receive(0.05)

    with pytest.raises(dns.exception.Timeout):
        trio.run(run)
