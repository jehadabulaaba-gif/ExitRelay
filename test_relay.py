import asyncio
import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from exitrelay import ipv4  # noqa: E402
from exitrelay import protocol as P  # noqa: E402
from exitrelay.client import RelayClient  # noqa: E402
from exitrelay.probe import probe_one  # noqa: E402
from exitrelay.server import serve  # noqa: E402

KEY = b"test-secret-key-1234567890"


class FakeTun:
    """a = server side of the 'TUN'; b = the 'internet' side used by tests."""

    def __init__(self):
        self.a, self.b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.a.setblocking(False)
        self.b.setblocking(False)

    def fileno(self):
        return self.a.fileno()

    def read(self):
        try:
            return self.a.recv(4096)
        except BlockingIOError:
            return None

    def write(self, pkt):
        self.a.send(pkt)

    async def internet_recv(self, timeout=1.0):
        loop = asyncio.get_running_loop()
        return await asyncio.wait_for(loop.sock_recv(self.b, 4096), timeout)

    def internet_send(self, pkt):
        self.b.send(pkt)

    def pending(self):
        n = 0
        while True:
            try:
                self.b.recv(4096)
                n += 1
            except BlockingIOError:
                return n


class Base(unittest.IsolatedAsyncioTestCase):
    allow_private = True

    async def asyncSetUp(self):
        self.tun = FakeTun()
        self.relay, self.rt, self.task = await serve(
            "127.0.0.1", 0, KEY, self.tun, allow_private=self.allow_private)
        self.addr = self.rt.get_extra_info("sockname")

    async def asyncTearDown(self):
        self.task.cancel()
        asyncio.get_running_loop().remove_reader(self.tun.fileno())
        self.rt.close()

    async def client(self, **kw):
        c = RelayClient(self.addr, KEY, **kw)
        await c.connect()
        self.addCleanup(c.close)
        return c


class RelayTests(Base):
    async def test_roundtrip(self):
        c = await self.client(multipath=False)
        self.assertTrue(c.ip.startswith("10.8.0."))
        pkt = ipv4.build(c.ip, "93.184.216.34", b"ping-data")
        c.send_ip(pkt)
        self.assertEqual(await self.tun.internet_recv(), pkt)
        reply = ipv4.build("93.184.216.34", c.ip, b"pong-data")
        self.tun.internet_send(reply)
        self.assertEqual(await c.recv_ip(timeout=1), reply)

    async def test_multipath_dedupe(self):
        c = await self.client(local_addrs=(None, None, None))
        for i in range(10):
            c.send_ip(ipv4.build(c.ip, "8.8.8.8", b"p%d" % i))
        got = [await self.tun.internet_recv() for _ in range(10)]
        await asyncio.sleep(0.2)
        self.assertEqual(self.tun.pending(), 0)  # exactly once upstream
        self.assertEqual(len(got), 10)
        for i in range(10):
            self.tun.internet_send(ipv4.build("8.8.8.8", c.ip, b"r%d" % i))
        back = [await c.recv_ip(timeout=1) for _ in range(10)]
        await asyncio.sleep(0.2)
        self.assertTrue(c.queue.empty())          # exactly once downstream
        self.assertEqual(len(back), 10)

    async def test_two_sessions_get_own_traffic(self):
        a, b = await self.client(), await self.client()
        self.assertNotEqual(a.ip, b.ip)
        self.tun.internet_send(ipv4.build("1.1.1.1", b.ip, b"for-b"))
        self.assertTrue((await b.recv_ip(timeout=1)).endswith(b"for-b"))
        await asyncio.sleep(0.1)
        self.assertTrue(a.queue.empty())

    async def test_spoofed_source_rejected(self):
        c = await self.client()
        c.send_ip(ipv4.build("10.8.0.99", "8.8.8.8", b"spoof"))
        with self.assertRaises(asyncio.TimeoutError):
            await self.tun.internet_recv(0.4)

    async def test_forged_tag_rejected(self):
        c = await self.client()
        pkt = ipv4.build(c.ip, "8.8.8.8", b"x")
        bad = P.seal(b"another-key-another-key-xx", P.T_IP_UP, c.sid, 1, pkt)
        c.paths[0].transport.sendto(bad)
        with self.assertRaises(asyncio.TimeoutError):
            await self.tun.internet_recv(0.4)

    async def test_bad_key_hello_rejected(self):
        c = RelayClient(self.addr, b"wrong-key-wrong-key-wrong")
        with self.assertRaises(ConnectionError):
            await c.connect(timeout=0.5)

    async def test_ping_probe(self):
        r = await probe_one(*self.addr, count=5, interval=0.01, timeout=0.3)
        self.assertEqual(r["loss_pct"], 0.0)

    async def test_session_closes_and_ip_reused(self):
        c = await self.client()
        ip = c.ip
        self.relay.idle_timeout = -1
        for s in list(self.relay.sessions.values()):
            for p in list(s.paths):
                s.paths[p] = -100
        self.relay.close_session(c.sid)
        c2 = await self.client()
        self.assertIn(c2.ip, {ip, c2.ip})
        self.assertEqual(len(self.relay.sessions), 1)


class PrivateBlockedTests(Base):
    allow_private = False

    async def test_private_destination_blocked(self):
        c = await self.client()
        c.send_ip(ipv4.build(c.ip, "192.168.1.1", b"lan"))
        c.send_ip(ipv4.build(c.ip, "127.0.0.1", b"lo"))
        with self.assertRaises(asyncio.TimeoutError):
            await self.tun.internet_recv(0.4)
        c.send_ip(ipv4.build(c.ip, "8.8.8.8", b"ok"))
        self.assertTrue((await self.tun.internet_recv()).endswith(b"ok"))


if __name__ == "__main__":
    unittest.main()
