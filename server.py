"""ExitRelay server (v2): authenticated UDP tunnel carrying raw IPv4 packets.

Run on a Linux VPS near the game servers (root needed for the TUN device):
    sudo RELAY_KEY=... python3 -m exitrelay.server --port 4000
and run deploy/setup_server.sh once (IP forwarding + NAT).

Because whole IP packets are tunnelled, TCP, UDP and ICMP all work; the kernel
does the NAT. The server never parses game traffic.

Features
  * HMAC-authenticated HELLO + per-packet HMAC tag (no spoofing/injection)
  * MultiPath: the same packet may arrive on several paths (Wi-Fi + mobile
    data); duplicates are dropped by sequence number, and downstream packets
    are sent on every path
  * Source-IP pinning per session, private/loopback destinations blocked
  * Per-session rate limit, idle timeout, session cap
  * Unauthenticated PING/PONG for latency probing (reply never larger)
"""
import argparse
import asyncio
import collections
import ipaddress
import logging
import os
import time

from . import ipv4
from . import protocol as P

log = logging.getLogger("exitrelay")
DEDUPE_WINDOW = 4096


class TokenBucket:
    __slots__ = ("rate", "cap", "tokens", "t")

    def __init__(self, rate, cap):
        self.rate, self.cap, self.tokens, self.t = rate, cap, cap, time.monotonic()

    def take(self):
        now = time.monotonic()
        self.tokens = min(self.cap, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


class Session:
    def __init__(self, sid, flags, ip: bytes, rate):
        self.sid, self.ip = sid, ip
        self.multipath = bool(flags & P.F_MULTIPATH)
        self.paths = {}                 # client addr -> last_seen
        self.last_active_path = None
        self.seen, self.order = set(), collections.deque()
        self.down_seq = 0
        self.bucket = TokenBucket(rate, rate * 2)
        self.last_active = time.monotonic()
        self.up = self.down = self.dups = self.rejected = 0

    def is_dup(self, seq):
        if seq in self.seen:
            return True
        self.seen.add(seq)
        self.order.append(seq)
        if len(self.order) > DEDUPE_WINDOW:
            self.seen.discard(self.order.popleft())
        return False


class Relay(asyncio.DatagramProtocol):
    def __init__(self, key, tun, subnet="10.8.0.0/24", mtu=1280,
                 allow_private=False, max_sessions=250, idle_timeout=60, rate=6000):
        self.key, self.tun, self.mtu = key, tun, mtu
        self.allow_private = allow_private
        self.max_sessions, self.idle_timeout, self.rate = max_sessions, idle_timeout, rate
        net = ipaddress.ip_network(subnet)
        hosts = list(net.hosts())
        self.server_ip = hosts[0].packed
        self.free_ips = collections.deque(h.packed for h in hosts[1:])
        self.sessions, self.by_ip = {}, {}
        self.transport = None

    # ---- asyncio hooks -------------------------------------------------
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(data) < P.HDR_LEN:
            return
        ptype = data[3] if data[:2] == P.MAGIC else None
        if ptype == P.T_IP_UP:
            self.on_ip_up(data, addr)
        elif ptype == P.T_PING:
            pkt = P.unpack(data)
            if pkt:
                self.transport.sendto(
                    P.pack(P.T_PONG, pkt[1], pkt[2], pkt[3][:P.MAX_PING]), addr)
        elif ptype == P.T_HELLO:
            pkt = P.unpack(data)
            if pkt:
                self.on_hello(pkt[1], pkt[3], addr)
        # T_BYE is unauthenticated and therefore ignored: the idle timeout
        # in janitor() reclaims sessions.

    # ---- control -------------------------------------------------------
    def on_hello(self, sid, payload, addr):
        flags = P.check_hello(self.key, sid, payload)
        if flags is None:
            return
        s = self.sessions.get(sid)
        if s is None:
            if len(self.sessions) >= self.max_sessions or not self.free_ips:
                return
            ip = self.free_ips.popleft()
            s = Session(sid, flags, ip, self.rate)
            self.sessions[sid] = s
            self.by_ip[ip] = s
            log.info("session %08x -> %s from %s", sid, ipaddress.ip_address(ip), addr)
        now = time.monotonic()
        s.paths[addr] = s.last_active = now
        s.last_active_path = addr
        ack = P.ACK_BODY.pack(s.ip, self.server_ip, self.mtu)
        self.transport.sendto(P.pack(P.T_ACK, sid, 0, ack), addr)

    # ---- data path: client -> internet ----------------------------------
    def dest_ok(self, dst: bytes):
        a = ipaddress.IPv4Address(dst)
        if a.is_multicast or a.is_unspecified or a.is_reserved:
            return False
        return True if self.allow_private else a.is_global

    def on_ip_up(self, data, addr):
        pkt = P.open_sealed(self.key, data)
        if pkt is None or pkt[0] != P.T_IP_UP:
            return
        _, sid, seq, ip = pkt
        s = self.sessions.get(sid)
        if s is None or addr not in s.paths:
            return
        now = time.monotonic()
        s.paths[addr] = s.last_active = now
        s.last_active_path = addr
        if s.is_dup(seq):
            s.dups += 1
            return
        if len(ip) > self.mtu + 40 or not s.bucket.take():
            s.rejected += 1
            return
        info = ipv4.parse(ip)
        if info is None or info[0] != s.ip or not self.dest_ok(info[1]):
            s.rejected += 1
            return
        s.up += 1
        self.tun.write(ip)

    # ---- data path: internet -> client ----------------------------------
    def on_tun_readable(self):
        for _ in range(128):
            pkt = self.tun.read()
            if not pkt:
                break
            if len(pkt) < 20 or pkt[0] >> 4 != 4:
                continue
            s = self.by_ip.get(pkt[16:20])
            if s:
                self.send_down(s, pkt)

    def send_down(self, s, ip):
        s.down_seq = (s.down_seq + 1) & 0xFFFFFFFF
        dg = P.seal(self.key, P.T_IP_DOWN, s.sid, s.down_seq, ip)
        s.down += 1
        targets = list(s.paths) if s.multipath else [s.last_active_path]
        for p in targets:
            self.transport.sendto(dg, p)

    # ---- housekeeping --------------------------------------------------
    def close_session(self, sid):
        s = self.sessions.pop(sid, None)
        if not s:
            return
        self.by_ip.pop(s.ip, None)
        self.free_ips.append(s.ip)
        log.info("session %08x closed up=%d down=%d dups=%d rejected=%d",
                 sid, s.up, s.down, s.dups, s.rejected)

    async def janitor(self):
        while True:
            await asyncio.sleep(5)
            now = time.monotonic()
            for sid, s in list(self.sessions.items()):
                for p, t in list(s.paths.items()):
                    if now - t > self.idle_timeout:
                        del s.paths[p]
                if not s.paths:
                    self.close_session(sid)


async def serve(host, port, key, tun, **kw):
    loop = asyncio.get_running_loop()
    relay = Relay(key, tun, **kw)
    transport, _ = await loop.create_datagram_endpoint(
        lambda: relay, local_addr=(host, port))
    loop.add_reader(tun.fileno(), relay.on_tun_readable)
    task = asyncio.ensure_future(relay.janitor())
    return relay, transport, task


def main():
    from .tun import TunDevice
    ap = argparse.ArgumentParser(description="ExitRelay server")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=4000)
    ap.add_argument("--key", default=os.environ.get("RELAY_KEY"),
                    help="shared secret (or env RELAY_KEY), >= 16 chars")
    ap.add_argument("--subnet", default="10.8.0.0/24")
    ap.add_argument("--mtu", type=int, default=1280)
    ap.add_argument("--tun-name", default="xl0")
    ap.add_argument("--allow-private", action="store_true", help="testing only")
    ap.add_argument("--max-sessions", type=int, default=250)
    ap.add_argument("--rate", type=int, default=6000, help="packets/sec per session")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    if not a.key or len(a.key) < 16:
        ap.error("a --key (or RELAY_KEY) of at least 16 characters is required")
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(message)s")
    net = ipaddress.ip_network(a.subnet)
    tun = TunDevice(a.tun_name, str(next(net.hosts())), net.prefixlen, a.mtu)

    async def run():
        await serve(a.bind, a.port, a.key.encode(), tun, subnet=a.subnet,
                    mtu=a.mtu, allow_private=a.allow_private,
                    max_sessions=a.max_sessions, rate=a.rate)
        log.info("relay listening on %s:%d (tun %s)", a.bind, a.port, a.tun_name)
        await asyncio.Event().wait()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
