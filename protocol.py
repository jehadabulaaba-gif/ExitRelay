"""Wire protocol shared by the relay server and clients (v2: full IP tunnel).

Datagram layout (big-endian):
    magic(2)="XL" ver(1) type(1) session_id(4) seq(4) | payload | [tag(8)]

* HELLO / ACK / PING / PONG / BYE : no tag (HELLO carries its own HMAC)
* IP_UP / IP_DOWN                 : payload = one raw IPv4 packet,
                                    followed by an 8-byte HMAC-SHA256 tag over
                                    header+payload (so packets can't be forged
                                    or injected by third parties)
"""
import hashlib
import hmac
import struct
import time

MAGIC = b"XL"
VER = 2
HDR = struct.Struct("!2sBBII")
HDR_LEN = HDR.size
TAG_LEN = 8

T_HELLO = 1
T_ACK = 2
T_IP_UP = 3     # client -> relay
T_IP_DOWN = 4   # relay -> client
T_PING = 5
T_PONG = 6
T_BYE = 7

F_MULTIPATH = 0x01  # relay duplicates downstream packets on every path

HELLO_BODY = struct.Struct("!QB16s")   # ts_ms, flags, mac
ACK_BODY = struct.Struct("!4s4sH")     # assigned_ip, server_ip, mtu
MAX_PING = 64
HELLO_MAX_SKEW_MS = 30_000


def pack(ptype: int, sid: int, seq: int, payload: bytes = b"") -> bytes:
    return HDR.pack(MAGIC, VER, ptype, sid, seq) + payload


def unpack(data: bytes):
    """Return (type, sid, seq, payload) or None. Does NOT verify tags."""
    if len(data) < HDR_LEN:
        return None
    magic, ver, ptype, sid, seq = HDR.unpack_from(data)
    if magic != MAGIC or ver != VER:
        return None
    return ptype, sid, seq, data[HDR_LEN:]


def tag(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()[:TAG_LEN]


def seal(key: bytes, ptype: int, sid: int, seq: int, ip_packet: bytes) -> bytes:
    body = pack(ptype, sid, seq, ip_packet)
    return body + tag(key, body)


def open_sealed(key: bytes, data: bytes):
    """Verify tag of an IP_UP/IP_DOWN datagram -> (type, sid, seq, ip_packet) or None."""
    if len(data) < HDR_LEN + TAG_LEN + 20:
        return None
    body, t = data[:-TAG_LEN], data[-TAG_LEN:]
    if not hmac.compare_digest(t, tag(key, body)):
        return None
    pkt = unpack(body)
    if pkt is None or pkt[0] not in (T_IP_UP, T_IP_DOWN):
        return None
    return pkt


def _hello_mac(key: bytes, sid: int, ts_ms: int, flags: int) -> bytes:
    msg = b"hello" + struct.pack("!IQB", sid, ts_ms, flags)
    return hmac.new(key, msg, hashlib.sha256).digest()[:16]


def make_hello(key: bytes, sid: int, flags: int = 0) -> bytes:
    ts = int(time.time() * 1000)
    body = HELLO_BODY.pack(ts, flags, _hello_mac(key, sid, ts, flags))
    return pack(T_HELLO, sid, 0, body)


def check_hello(key: bytes, sid: int, payload: bytes):
    """Return flags if the HELLO is authentic and fresh, else None."""
    if len(payload) != HELLO_BODY.size:
        return None
    ts, flags, mac = HELLO_BODY.unpack(payload)
    if abs(int(time.time() * 1000) - ts) > HELLO_MAX_SKEW_MS:
        return None
    if not hmac.compare_digest(mac, _hello_mac(key, sid, ts, flags)):
        return None
    return flags
