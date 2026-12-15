"""Exchanges after authentication: telemetry, video, key renewal.

Records sent over the transport (1 type byte || body):
  0x01 AES-GCM channel : kind (1) || IV || ciphertext || tag
  0x02 CBC telemetry   : IV || ciphertext
  0x03 XOR telemetry   : counter (8) || data
  0x04 video frame     : counter (8) || height (2) || width (2) || channels (1) || data

Renewal of the UAV's Kyber key pair (Section 5, "Perfect forward secrecy"):
every N sessions, the UAV generates (PK'_UAV, SK'_UAV) and sends PK'_UAV to the GS
over the AES-GCM channel protected by the current session; the GS replaces PK_UAV
and acknowledges; the UAV then replaces SK_UAV (the old key is no longer kept).
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, List, Optional

import numpy as np

from . import keys as K
from . import primitives as P
from .media import (FrameDecryptor, FrameEncryptor, SecureChannel, SessionContext,
                    Telemetry, TelemetryChaos, TELEMETRY_LEN)

REC_CHANNEL, REC_TEL_CBC, REC_TEL_CHAOS, REC_VIDEO = 0x01, 0x02, 0x03, 0x04
KIND_TELEMETRY, KIND_REKEY, KIND_REKEY_ACK, KIND_CLOSE = 0x10, 0x20, 0x21, 0x7F
TELEMETRY_MODES = ("aes-gcm", "aes-cbc", "chaos")


@dataclass
class SessionStats:
    telemetry: List[Telemetry] = field(default_factory=list)
    frames: int = 0
    frame_ms: List[float] = field(default_factory=list)
    rekeyed: bool = False


def _channel_record(ch: SecureChannel, kind: int, payload: bytes) -> bytes:
    return bytes([REC_CHANNEL, kind]) + ch.seal(kind, payload)


def synthetic_frames(size: int, count: int) -> Iterable[np.ndarray]:
    """Test frames (moving gradients), with no camera or OpenCV."""
    yy, xx = np.mgrid[0:size, 0:size]
    for i in range(count):
        r = (xx + 3 * i) % 256
        g = (yy + 5 * i) % 256
        b = ((xx + yy) // 2 + 7 * i) % 256
        yield np.dstack([r, g, b]).astype(np.uint8)


def uav_session(transport, session, uav_keys: K.UAVKeys, *, telemetry: Iterable[Telemetry] = (),
                telemetry_mode: str = "aes-gcm", frames: Iterable[np.ndarray] = (),
                renew_every: int = 0, video_system: str = "unified",
                telemetry_system: str = "lorenz", on_rekeyed: Optional[Callable[[], None]] = None,
                save_keys: bool = True) -> SessionStats:
    if telemetry_mode not in TELEMETRY_MODES:
        raise ValueError(f"unknown telemetry mode: {telemetry_mode}")
    ctx = SessionContext(session.k_ses, video_system, telemetry_system)
    ch = SecureChannel(ctx, "uav")
    stats = SessionStats()
    chaos_tel = TelemetryChaos(ctx)
    for t in telemetry:
        pkt = t.pack()
        if telemetry_mode == "aes-gcm":
            transport.send(_channel_record(ch, KIND_TELEMETRY, pkt))
        elif telemetry_mode == "aes-cbc":
            transport.send(bytes([REC_TEL_CBC]) + P.aes_cbc_encrypt(ctx.keys["telemetry_cbc"], pkt))
        else:
            c, data = chaos_tel.encrypt(pkt)
            transport.send(bytes([REC_TEL_CHAOS]) + struct.pack(">Q", c) + data)
        stats.telemetry.append(t)

    enc = FrameEncryptor(ctx)
    for frame in frames:
        if frame.ndim == 2:
            frame = frame[:, :, None]
        t0 = time.perf_counter()
        c, data = enc.encrypt(frame)
        stats.frame_ms.append((time.perf_counter() - t0) * 1000)
        h, w, nc = frame.shape
        transport.send(bytes([REC_VIDEO]) + struct.pack(">QHHB", c, h, w, nc) + data)
        stats.frames += 1

    uav_keys.sessions_since_renewal += 1
    if renew_every and uav_keys.sessions_since_renewal >= renew_every:
        kem = P.MLKEM512()
        new_pk, new_sk = kem.keygen()
        transport.send(_channel_record(ch, KIND_REKEY, new_pk))
        rec = transport.recv()
        if rec[0] != REC_CHANNEL or rec[1] != KIND_REKEY_ACK:
            raise P.CryptoError("key renewal acknowledgement expected")
        if ch.open(KIND_REKEY_ACK, rec[2:]) != P.sha256(new_pk):
            raise P.CryptoError("invalid key renewal acknowledgement")
        uav_keys.kem_pk, uav_keys.kem_sk = new_pk, new_sk   # the old SK_UAV is discarded
        uav_keys.sessions_since_renewal = 0
        stats.rekeyed = True
        if on_rekeyed:
            on_rekeyed()
    if save_keys and uav_keys.path:
        K.save(uav_keys, uav_keys.path)
    transport.send(_channel_record(ch, KIND_CLOSE, b""))
    return stats


def gs_session(transport, session, gs_keys: K.GSKeys, *, video_system: str = "unified",
               telemetry_system: str = "lorenz", on_frame: Optional[Callable[[int, np.ndarray], None]] = None,
               on_telemetry: Optional[Callable[[Telemetry], None]] = None,
               save_keys: bool = True) -> SessionStats:
    ctx = SessionContext(session.k_ses, video_system, telemetry_system)
    ch = SecureChannel(ctx, "gs")
    dec = FrameDecryptor(ctx)
    chaos_tel = TelemetryChaos(ctx)
    stats = SessionStats()
    while True:
        rec = transport.recv()
        rtype, body = rec[0], rec[1:]
        if rtype == REC_CHANNEL:
            kind, payload = body[0], ch.open(body[0], body[1:])
            if kind == KIND_TELEMETRY:
                t = Telemetry.unpack(payload)
            elif kind == KIND_REKEY:
                if len(payload) != P.MLKEM512().pk_len:
                    raise P.CryptoError("new Kyber public key has an invalid size")
                gs_keys.peer_kem_pk = payload                     # PK_UAV <- PK'_UAV
                if save_keys and gs_keys.path:
                    K.save(gs_keys, gs_keys.path)
                transport.send(_channel_record(ch, KIND_REKEY_ACK, P.sha256(payload)))
                stats.rekeyed = True
                continue
            elif kind == KIND_CLOSE:
                return stats
            else:
                raise P.CryptoError(f"unknown message kind {kind}")
        elif rtype == REC_TEL_CBC:
            t = Telemetry.unpack(P.aes_cbc_decrypt(ctx.keys["telemetry_cbc"], body))
        elif rtype == REC_TEL_CHAOS:
            (c,) = struct.unpack(">Q", body[:8])
            t = Telemetry.unpack(chaos_tel.decrypt(c, body[8:8 + TELEMETRY_LEN]))
        elif rtype == REC_VIDEO:
            c, h, w, nc = struct.unpack(">QHHB", body[:13])
            t0 = time.perf_counter()
            frame = dec.decrypt(c, body[13:], (h, w, nc))
            stats.frame_ms.append((time.perf_counter() - t0) * 1000)
            stats.frames += 1
            if on_frame:
                on_frame(c, frame)
            continue
        else:
            raise P.CryptoError(f"unknown record type {rtype}")
        stats.telemetry.append(t)
        if on_telemetry:
            on_telemetry(t)
