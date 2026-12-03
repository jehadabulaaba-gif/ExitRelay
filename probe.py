"""Measure latency / jitter / loss to several relays and rank them.

    python3 -m exitrelay.probe 1.2.3.4:4000 5.6.7.8:4000 --count 20
    python3 -m exitrelay.probe --file servers.txt --json
"""
import argparse
import asyncio
import json
import os
import statistics
import time

from . import protocol as P


class _Probe(asyncio.DatagramProtocol):
    def __init__(self):
        self.pending = {}   # seq -> send time
        self.rtts = []

    def datagram_received(self, data, addr):
        pkt = P.unpack(data)
        if pkt and pkt[0] == P.T_PONG and pkt[2] in self.pending:
            self.rtts.append((time.perf_counter() - self.pending.pop(pkt[2])) * 1000)


async def probe_one(host, port, count=10, interval=0.05, timeout=1.0):
    loop = asyncio.get_running_loop()
    proto = _Probe()
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: proto, remote_addr=(host, port))
    except OSError as e:
        return {"server": f"{host}:{port}", "error": str(e)}
    sid = int.from_bytes(os.urandom(4), "big")
    for seq in range(1, count + 1):
        proto.pending[seq] = time.perf_counter()
        transport.sendto(P.pack(P.T_PING, sid, seq, b"probe"))
        await asyncio.sleep(interval)
    await asyncio.sleep(timeout)
    transport.close()
    r = proto.rtts
    if not r:
        return {"server": f"{host}:{port}", "loss_pct": 100.0, "score": 9999}
    jitter = statistics.pstdev(r) if len(r) > 1 else 0.0
    loss = 100.0 * (count - len(r)) / count
    return {
        "server": f"{host}:{port}",
        "min_ms": round(min(r), 1),
        "avg_ms": round(statistics.mean(r), 1),
        "jitter_ms": round(jitter, 1),
        "loss_pct": round(loss, 1),
        # lower is better: latency + variance penalty + heavy loss penalty
        "score": round(statistics.mean(r) + 2 * jitter + 20 * loss, 1),
    }


def parse(s):
    host, _, port = s.rpartition(":")
    return host, int(port)


async def probe_all(servers, **kw):
    res = await asyncio.gather(*(probe_one(*parse(s), **kw) for s in servers))
    return sorted(res, key=lambda r: r.get("score", 1e9))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("servers", nargs="*", help="host:port ...")
    ap.add_argument("--file", help="text file with one host:port per line")
    ap.add_argument("--count", type=int, default=10)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    servers = list(a.servers)
    if a.file:
        with open(a.file) as f:
            servers += [l.strip() for l in f if l.strip() and not l.startswith("#")]
    if not servers:
        ap.error("no servers given")
    ranked = asyncio.run(probe_all(servers, count=a.count))
    if a.json:
        print(json.dumps(ranked, indent=2))
        return
    for i, r in enumerate(ranked, 1):
        if "error" in r:
            print(f"{i}. {r['server']}  ERROR {r['error']}")
        elif "avg_ms" not in r:
            print(f"{i}. {r['server']}  no response")
        else:
            print(f"{i}. {r['server']}  avg {r['avg_ms']}ms  min {r['min_ms']}ms  "
                  f"jitter {r['jitter_ms']}ms  loss {r['loss_pct']}%")


if __name__ == "__main__":
    main()
