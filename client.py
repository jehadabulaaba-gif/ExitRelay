"""Reference client for the relay protocol (blueprint for the Android app).

A "path" is a UDP socket; on Android each path is bound to a different
network (Wi-Fi / mobile data).
"""
import asyncio
import collections
import ipaddress
import os
import socket

from . import protocol as P

DEDUPE_WINDOW = 4096


class _PathProto(asyncio.DatagramProtocol):
    def __init__(self, client):
        self.client = client
        self.transport = None
        self.acked = asyncio.Event()

    def connection_made(self, t):
        self.transport = t

    def datagram_received(self, data, addr):
        c = self.client
        if len(data) < P.HDR_LEN or data[:2] != P.MAGIC:
            return
        if data[3] == P.T_ACK:
            pkt = P.unpack(data)
            if pkt and pkt[1] == c.sid and len(pkt[3]) == P.ACK_BODY.size:
                ip, srv, mtu = P.ACK_BODY.unpack(pkt[3])
                c.ip, c.server_ip, c.mtu = str(ipaddress.ip_address(ip)), str(ipaddress.ip_address(srv)), mtu
                self.acked.set()
        elif data[3] == P.T_IP_DOWN:
            pkt = P.open_sealed(c.key, data)
            if pkt and pkt[1] == c.sid:
                c._on_down(pkt[2], pkt[3])


class RelayClient:
    def __init__(self, relay, key, local_addrs=(None,), multipath=True):
        self.relay = relay
        self.key = key if isinstance(key, bytes) else key.encode()
        self.local_addrs = local_addrs
        self.multipath = multipath
        self.sid = int.from_bytes(os.urandom(4), "big")
        self.seq = 0
        self.ip = self.server_ip = None
        self.mtu = 1280
        self.paths = []
        self.queue = asyncio.Queue()
        self._seen, self._order = set(), collections.deque()

    async def connect(self, timeout=3.0):
        loop = asyncio.get_running_loop()
        flags = P.F_MULTIPATH if self.multipath else 0
        for la in self.local_addrs:
            proto = _PathProto(self)
            await loop.create_datagram_endpoint(
                lambda p=proto: p, local_addr=(la or "0.0.0.0", 0),
                remote_addr=self.relay, family=socket.AF_INET)
            self.paths.append(proto)
            proto.transport.sendto(P.make_hello(self.key, self.sid, flags))
        done, pending = await asyncio.wait(
            [asyncio.ensure_future(p.acked.wait()) for p in self.paths],
            timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        if not done:
            raise ConnectionError("relay did not answer HELLO")

    def send_ip(self, ip_packet: bytes):
        """Send one raw IPv4 packet through every path."""
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        dg = P.seal(self.key, P.T_IP_UP, self.sid, self.seq, ip_packet)
        for p in self.paths:
            p.transport.sendto(dg)

    async def recv_ip(self, timeout=None):
        return await asyncio.wait_for(self.queue.get(), timeout)

    def _on_down(self, seq, ip):
        if seq in self._seen:
            return
        self._seen.add(seq)
        self._order.append(seq)
        if len(self._order) > DEDUPE_WINDOW:
            self._seen.discard(self._order.popleft())
        self.queue.put_nowait(ip)

    def close(self):
        for p in self.paths:
            p.transport.close()
