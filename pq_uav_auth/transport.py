"""Transports: length-prefixed TCP (Wi-Fi), and serial link (XBee).

Each message is framed as: 4-byte length (big-endian) || data.
On the serial link (XBee in transparent mode, or any serial port), a sync
word and a CRC32 are added to detect corrupted frames.
There is no default address or serial port: everything comes from the
command line or the configuration file.
"""

from __future__ import annotations

import socket
import struct
import time
import zlib

MAX_MESSAGE = 16 * 1024 * 1024


class TransportError(Exception):
    pass


class TcpTransport:
    def __init__(self, sock: socket.socket):
        self.sock = sock
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:  # pragma: no cover (socketpair AF_UNIX)
            pass
        self.bytes_sent = 0
        self.bytes_received = 0

    @classmethod
    def listen(cls, host: str, port: int, timeout: float = None) -> "TcpTransport":
        srv = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(1)
        srv.settimeout(timeout)
        try:
            conn, _ = srv.accept()
        finally:
            srv.close()
        conn.settimeout(None)
        return cls(conn)

    @classmethod
    def connect(cls, host: str, port: int, retries: int = 30, delay: float = 1.0) -> "TcpTransport":
        last = None
        for _ in range(max(1, retries)):
            try:
                return cls(socket.create_connection((host, port), timeout=10))
            except OSError as exc:
                last = exc
                time.sleep(delay)
        raise TransportError(f"cannot connect to {host}:{port}: {last}")

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise TransportError("connection closed by peer")
            buf += chunk
        return bytes(buf)

    def send(self, data: bytes) -> None:
        if len(data) > MAX_MESSAGE:
            raise TransportError("message too long")
        self.sock.sendall(struct.pack(">I", len(data)) + data)
        self.bytes_sent += len(data) + 4

    def recv(self) -> bytes:
        (n,) = struct.unpack(">I", self._recv_exact(4))
        if n > MAX_MESSAGE:
            raise TransportError("announced length too large")
        data = self._recv_exact(n)
        self.bytes_received += n + 4
        return data

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:  # pragma: no cover
            pass


class SerialTransport:
    """Serial link (e.g. an XBee module in transparent mode). Requires pyserial."""

    SYNC = b"\xa5\x5a"

    def __init__(self, device: str, baudrate: int = 115200, timeout: float = 30.0):
        try:
            import serial  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise TransportError("pyserial is required: pip install pyserial") from exc
        self.port = serial.Serial(device, baudrate=baudrate, timeout=timeout)
        self.bytes_sent = 0
        self.bytes_received = 0

    def _read_exact(self, n: int) -> bytes:
        data = self.port.read(n)
        if len(data) != n:
            raise TransportError("timeout on the serial link")
        return data

    def send(self, data: bytes) -> None:
        frame = self.SYNC + struct.pack(">I", len(data)) + data + struct.pack(">I", zlib.crc32(data))
        self.port.write(frame)
        self.port.flush()
        self.bytes_sent += len(frame)

    def recv(self) -> bytes:
        window = b""
        while window != self.SYNC:                     # resynchronisation
            window = (window + self._read_exact(1))[-2:]
        (n,) = struct.unpack(">I", self._read_exact(4))
        if n > MAX_MESSAGE:
            raise TransportError("announced length too large")
        data = self._read_exact(n)
        (crc,) = struct.unpack(">I", self._read_exact(4))
        if zlib.crc32(data) != crc:
            raise TransportError("invalid CRC on the serial link")
        self.bytes_received += n + 10
        return data

    def close(self) -> None:
        self.port.close()
