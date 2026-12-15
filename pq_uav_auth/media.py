"""Data protection after authentication (Section 6.3 of the article).

- Video / images: stage 1 Arnold (spatial confusion), stage 2 XOR with the
  next segment of the chaotic keystream (diffusion). Each frame carries a
  counter; the receiver requires the expected counter, so no segment is ever
  reused. A lost frame can be skipped (the stream advances accordingly), never
  replayed.
- GPS / IMU: AES-GCM (confidentiality + integrity), AES-CBC (confidentiality)
  or chaotic XOR (fast, no integrity).

Key separation: each use gets its own subkey derived from K_ses with
HKDF-Expand (see ``SessionContext``), so that no two streams ever share the
same keystream.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Tuple

import numpy as np

from . import primitives as P
from .arnold import ArnoldParams, scramble, unscramble
from .chaos import ChaoticKeystream

SUBKEY_LABELS = {
    "chan_gs2uav": b"channel GS->UAV (AES-GCM)",
    "chan_uav2gs": b"channel UAV->GS (AES-GCM)",
    "telemetry_cbc": b"telemetry AES-CBC",
    "chaos_video": b"chaos video keystream",
    "chaos_telemetry": b"chaos telemetry keystream",
    "arnold": b"arnold parameters",
}


class SessionContext:
    """Subkeys of a session, all derived from K_ses."""

    def __init__(self, k_ses: bytes, video_system: str = "unified", telemetry_system: str = "lorenz"):
        if len(k_ses) != P.KEY_LEN:
            raise ValueError("K_ses must be 256 bits long")
        self.k_ses = k_ses
        self.keys = {name: P.hkdf_expand(k_ses, b"pq-uav-auth/v1|" + label)
                     for name, label in SUBKEY_LABELS.items()}
        self.video_system = video_system
        self.telemetry_system = telemetry_system
        self.arnold = ArnoldParams.from_key(self.keys["arnold"])


class KeystreamSyncError(Exception):
    """Unexpected frame counter (replay or desynchronisation)."""


class _ChaosStream:
    def __init__(self, key: bytes, system: str):
        self.ks = ChaoticKeystream(key, system)
        self.counter = 0

    def _sync(self, counter: int, size: int) -> None:
        if counter < self.counter:
            raise KeystreamSyncError(f"counter {counter} already used (expected {self.counter})")
        while self.counter < counter:          # lost frames: skip their segment
            self.ks.skip(size)
            self.counter += 1


class FrameEncryptor(_ChaosStream):
    """UAV side: encrypts video frames (Arnold, then chaotic XOR)."""

    def __init__(self, ctx: SessionContext):
        super().__init__(ctx.keys["chaos_video"], ctx.video_system)
        self.arnold = ctx.arnold

    def encrypt(self, frame: np.ndarray) -> Tuple[int, bytes]:
        if frame.dtype != np.uint8:
            raise ValueError("frame must be uint8")
        scr = np.ascontiguousarray(scramble(frame, self.arnold))
        ks = np.frombuffer(self.ks.next(scr.nbytes), dtype=np.uint8)
        ct = np.bitwise_xor(scr.reshape(-1), ks).tobytes()
        c = self.counter
        self.counter += 1
        return c, ct


class FrameDecryptor(_ChaosStream):
    """GS side: decrypts frames in counter order."""

    def __init__(self, ctx: SessionContext):
        super().__init__(ctx.keys["chaos_video"], ctx.video_system)
        self.arnold = ctx.arnold

    def decrypt(self, counter: int, data: bytes, shape: Tuple[int, ...]) -> np.ndarray:
        size = int(np.prod(shape))
        if len(data) != size:
            raise ValueError("inconsistent frame size")
        self._sync(counter, size)
        ks = np.frombuffer(self.ks.next(size), dtype=np.uint8)
        scr = np.bitwise_xor(np.frombuffer(data, dtype=np.uint8), ks).reshape(shape)
        self.counter += 1
        return unscramble(scr, self.arnold)


# --------------------------------------------------------------------------
# GPS / IMU
# --------------------------------------------------------------------------

TELEMETRY_FMT = ">Q9d"     # timestamp ms, lat, lon, alt, ax, ay, az, gx, gy, gz
TELEMETRY_LEN = struct.calcsize(TELEMETRY_FMT)


@dataclass
class Telemetry:
    t_ms: int
    lat: float
    lon: float
    alt: float
    ax: float
    ay: float
    az: float
    gx: float
    gy: float
    gz: float

    def pack(self) -> bytes:
        return struct.pack(TELEMETRY_FMT, self.t_ms, self.lat, self.lon, self.alt,
                           self.ax, self.ay, self.az, self.gx, self.gy, self.gz)

    @classmethod
    def unpack(cls, b: bytes) -> "Telemetry":
        return cls(*struct.unpack(TELEMETRY_FMT, b))


class TelemetryChaos(_ChaosStream):
    """Chaotic XOR of GPS/IMU packets (fixed size, one counter per packet)."""

    def __init__(self, ctx: SessionContext):
        super().__init__(ctx.keys["chaos_telemetry"], ctx.telemetry_system)

    def encrypt(self, packet: bytes) -> Tuple[int, bytes]:
        ks = self.ks.next(len(packet))
        c = self.counter
        self.counter += 1
        return c, bytes(a ^ b for a, b in zip(packet, ks))

    def decrypt(self, counter: int, data: bytes) -> bytes:
        self._sync(counter, len(data))
        ks = self.ks.next(len(data))
        self.counter += 1
        return bytes(a ^ b for a, b in zip(data, ks))


class SecureChannel:
    """AES-GCM channel under the session subkeys, with IV = counter.

    Used for control messages (key renewal) and for AES-GCM telemetry.
    IV = 4 direction bytes || 64-bit counter: the same IV is never used twice
    under the same key; an unexpected counter (replay) is rejected.
    """

    def __init__(self, ctx: SessionContext, role: str):
        if role not in ("gs", "uav"):
            raise ValueError("role = 'gs' or 'uav'")
        send, recv = ("chan_gs2uav", "chan_uav2gs") if role == "gs" else ("chan_uav2gs", "chan_gs2uav")
        self._ks, self._kr = ctx.keys[send], ctx.keys[recv]
        self._ps = b"G2U\x00" if role == "gs" else b"U2G\x00"
        self._pr = b"U2G\x00" if role == "gs" else b"G2U\x00"
        self.tx = 0
        self.rx = 0

    def seal(self, kind: int, payload: bytes) -> bytes:
        iv = self._ps + struct.pack(">Q", self.tx)
        self.tx += 1
        return P.aes_gcm_encrypt(self._ks, payload, aad=bytes([kind]), iv=iv)

    def open(self, kind: int, blob: bytes) -> bytes:
        expected = self._pr + struct.pack(">Q", self.rx)
        if blob[:P.GCM_IV_LEN] != expected:
            raise KeystreamSyncError("unexpected secure channel counter (replay?)")
        pt = P.aes_gcm_decrypt(self._kr, blob, aad=bytes([kind]))
        self.rx += 1
        return pt
