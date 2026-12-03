"""Linux TUN device wrapper (needs root / CAP_NET_ADMIN)."""
import fcntl
import os
import struct
import subprocess

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


class TunDevice:
    def __init__(self, name="xl0", addr="10.8.0.1", prefix=24, mtu=1280):
        self.fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(self.fd, TUNSETIFF,
                    struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI))
        subprocess.run(["ip", "addr", "add", f"{addr}/{prefix}", "dev", name], check=True)
        subprocess.run(["ip", "link", "set", name, "mtu", str(mtu), "up"], check=True)
        self.name = name

    def fileno(self):
        return self.fd

    def read(self):
        try:
            return os.read(self.fd, 4096)
        except BlockingIOError:
            return None

    def write(self, pkt: bytes):
        try:
            os.write(self.fd, pkt)
        except (BlockingIOError, OSError):
            pass

    def close(self):
        os.close(self.fd)
