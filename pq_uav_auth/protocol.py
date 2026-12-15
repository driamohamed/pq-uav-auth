"""Authentication protocol (Section 4 of the article).

Message 1 (GS -> UAV): T_GS || C_K || C_GS
    (C_K, K) = Kyber.Encap(PK_UAV)
    C_GS = AES.Enc(K, N_GS || T_GS [|| sigma_GS])
    sigma_GS = Sign(SK_GS^sig, N_GS || T_GS)                     (variants 1 to 3)

Message 2 (UAV -> GS): T_UAV || C_UAV
    C_UAV = AES.Enc(K, N_GS || N_UAV || T_UAV [|| sigma_UAV])
    sigma_UAV = Sign(SK_UAV^sig, N_GS || N_UAV || T_UAV)          (variants 1 to 3)

Phase 2: K_ses = KDF({S}_x || N_GS || N_UAV || K), S = d_GS.Q_UAV = d_UAV.Q_GS

Implementation choices (see README, "Implementation notes"):
- KDF = HKDF-SHA256; the input keying material (IKM) is exactly {S}_x || N_GS || N_UAV || K;
  the ``info`` field contains a protocol label, the variant and
  SHA-256(M1 || M2) (transcript binding).
- AES.Enc = AES-256-GCM with a random 12-byte IV; the associated data (AAD)
  contain the message label, the variant and the cleartext timestamp.
  The article's equality check T_clear == T_decrypted is also performed.
- Freshness window Delta_T = 5 s by default; replay cache on the UAV side.
"""

from __future__ import annotations

import hmac
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional, Tuple

from . import VARIANTS
from . import primitives as P
from .keys import GSKeys, UAVKeys

PROTO_LABEL = b"pq-uav-auth/v1"
DEFAULT_WINDOW_S = 5.0


class ProtocolError(Exception):
    """Message rejected (freshness, integrity, signature, nonce...)."""


@dataclass
class SessionKeys:
    k_ses: bytes
    variant: str
    n_gs: bytes
    n_uav: bytes
    transcript_hash: bytes
    timings_ms: Dict[str, float] = field(default_factory=dict)


def _aad(msg: bytes, variant: str, ts: bytes) -> bytes:
    return PROTO_LABEL + b"|" + msg + b"|" + variant.encode() + b"|" + ts


def derive_session_key(sx: bytes, n_gs: bytes, n_uav: bytes, k: bytes,
                       variant: str, m1: bytes, m2: bytes) -> Tuple[bytes, bytes]:
    """Eq. (kdf_core): K_ses = KDF({S}_x || N_GS || N_UAV || K). Returns (K_ses, H(M1||M2))."""
    th = P.sha256(m1 + m2)
    info = PROTO_LABEL + b"|K_ses|" + variant.encode() + b"|" + th
    return P.hkdf(sx + n_gs + n_uav + k, info), th


def _check_variant(variant: str) -> None:
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant {variant!r}; choices: {VARIANTS}")


class _Party:
    def __init__(self, variant: str, window_s: float, clock: Callable[[], float]):
        _check_variant(variant)
        self.variant = variant
        self.window_ms = int(window_s * 1000)
        self.clock = clock
        self.kem = P.MLKEM512()
        sig_name = P.VARIANT_SIG[variant]
        self.sig = P.signature_scheme(sig_name) if sig_name else None
        self.sig_len = self.sig.sig_len if self.sig else 0

    def _fresh(self, ts: bytes, who: str) -> None:
        delta = abs(P.now_ms(self.clock) - P.decode_ts(ts))
        if delta > self.window_ms:
            raise ProtocolError(f"timestamp {who} outside the freshness window ({delta} ms > {self.window_ms} ms)")

    @property
    def m1_len(self) -> int:
        return P.TS_LEN + self.kem.ct_len + P.GCM_IV_LEN + P.NONCE_LEN + P.TS_LEN + self.sig_len + P.GCM_TAG_LEN

    @property
    def m2_len(self) -> int:
        return P.TS_LEN + P.GCM_IV_LEN + 2 * P.NONCE_LEN + P.TS_LEN + self.sig_len + P.GCM_TAG_LEN


class GroundStation(_Party):
    """Protocol initiator (sends Message 1)."""

    def __init__(self, keys: GSKeys, variant: str = "ed25519",
                 window_s: float = DEFAULT_WINDOW_S, clock: Callable[[], float] = time.time):
        super().__init__(variant, window_s, clock)
        self.keys = keys
        self._ecdh_priv = P.ecdh_load_private(keys.ecdh_d)
        self._peer_q = P.ecdh_load_public(keys.peer_ecdh_q)
        if self.sig:
            self._sig_priv = self.sig.load_private(keys.sig_sk[self.sig.name])
            self._peer_sig = self.sig.load_public(keys.peer_sig_pk[self.sig.name])
        self._pending: Optional[tuple] = None

    def message1(self) -> bytes:
        t0 = time.perf_counter()
        n_gs = P.new_nonce()
        ts = P.encode_ts(P.now_ms(self.clock))
        c_k, k = self.kem.encap(self.keys.peer_kem_pk)                 # Eq. (kyber_enc)
        plaintext = n_gs + ts
        if self.sig:
            plaintext += self.sig.sign(self._sig_priv, n_gs + ts)      # sigma_GS
        c_gs = P.aes_gcm_encrypt(k, plaintext, _aad(b"M1", self.variant, ts))  # Eq. (aes_m1)
        m1 = ts + c_k + c_gs
        self._pending = (n_gs, ts, k, m1, (time.perf_counter() - t0) * 1000)
        return m1

    def process_message2(self, m2: bytes) -> SessionKeys:
        if self._pending is None:
            raise ProtocolError("no pending Message 1")
        n_gs, ts_gs, k, m1, t_m1 = self._pending
        self._pending = None          # a single attempt per Message 1
        t0 = time.perf_counter()
        if len(m2) != self.m2_len:
            raise ProtocolError(f"Message 2: size {len(m2)} != {self.m2_len}")
        ts_clear = m2[:P.TS_LEN]
        self._fresh(ts_clear, "T_UAV")
        try:
            pt = P.aes_gcm_decrypt(k, m2[P.TS_LEN:], _aad(b"M2", self.variant, ts_clear))
        except P.CryptoError as exc:
            raise ProtocolError("Message 2: AES-GCM decryption failed") from exc
        n_gs_echo = pt[:16]
        n_uav = pt[16:32]
        ts_in = pt[32:40]
        if not hmac.compare_digest(n_gs_echo, n_gs):
            raise ProtocolError("Message 2: echoed N_GS is incorrect")
        if not hmac.compare_digest(ts_in, ts_clear):
            raise ProtocolError("Message 2: cleartext T_UAV differs from encrypted T_UAV")
        if self.sig:
            sigma = pt[40:]
            if not self.sig.verify(self._peer_sig, n_gs + n_uav + ts_in, sigma):
                raise ProtocolError("Message 2: invalid UAV signature")
        sx = P.ecdh_shared_x(self._ecdh_priv, self._peer_q)
        k_ses, th = derive_session_key(sx, n_gs, n_uav, k, self.variant, m1, m2)
        t_m2 = (time.perf_counter() - t0) * 1000
        return SessionKeys(k_ses, self.variant, n_gs, n_uav, th,
                           {"gs_message1": t_m1, "gs_message2": t_m2, "gs_total": t_m1 + t_m2})


class ReplayCache:
    """Remembers the Messages 1 already accepted during the freshness window."""

    def __init__(self) -> None:
        self._seen: Dict[bytes, int] = {}

    def check_and_add(self, digest: bytes, now: int, ttl: int) -> None:
        for d in [d for d, exp in self._seen.items() if exp < now]:
            del self._seen[d]
        if digest in self._seen:
            raise ProtocolError("Message 1 replayed")
        self._seen[digest] = now + ttl


class Uav(_Party):
    """Protocol responder (receives Message 1, sends Message 2)."""

    def __init__(self, keys: UAVKeys, variant: str = "ed25519",
                 window_s: float = DEFAULT_WINDOW_S, clock: Callable[[], float] = time.time,
                 replay_cache: Optional[ReplayCache] = None):
        super().__init__(variant, window_s, clock)
        self.keys = keys
        self._decap = self.kem.decapsulator(keys.kem_sk)
        self._ecdh_priv = P.ecdh_load_private(keys.ecdh_d)
        self._peer_q = P.ecdh_load_public(keys.peer_ecdh_q)
        if self.sig:
            self._sig_priv = self.sig.load_private(keys.sig_sk[self.sig.name])
            self._peer_sig = self.sig.load_public(keys.peer_sig_pk[self.sig.name])
        self.replay = replay_cache if replay_cache is not None else ReplayCache()

    def reload_kem_key(self) -> None:
        """Call after a renewal of (PK_UAV, SK_UAV)."""
        self._decap.free()
        self._decap = self.kem.decapsulator(self.keys.kem_sk)

    def process_message1(self, m1: bytes) -> Tuple[bytes, SessionKeys]:
        t0 = time.perf_counter()
        if len(m1) != self.m1_len:
            raise ProtocolError(f"Message 1: size {len(m1)} != {self.m1_len}")
        ts_clear = m1[:P.TS_LEN]
        self._fresh(ts_clear, "T_GS")                   # before decapsulation (article)
        c_k = m1[P.TS_LEN:P.TS_LEN + self.kem.ct_len]
        c_gs = m1[P.TS_LEN + self.kem.ct_len:]
        k = self._decap.decap(c_k)                      # Eq. (kyber_dec)
        try:
            pt = P.aes_gcm_decrypt(k, c_gs, _aad(b"M1", self.variant, ts_clear))
        except P.CryptoError as exc:
            raise ProtocolError("Message 1: AES-GCM decryption failed") from exc
        n_gs, ts_in = pt[:16], pt[16:24]
        if not hmac.compare_digest(ts_in, ts_clear):
            raise ProtocolError("Message 1: cleartext T_GS differs from encrypted T_GS")
        if self.sig and not self.sig.verify(self._peer_sig, n_gs + ts_in, pt[24:]):
            raise ProtocolError("Message 1: invalid GS signature")
        now = P.now_ms(self.clock)
        self.replay.check_and_add(P.sha256(m1), now, 2 * self.window_ms)

        n_uav = P.new_nonce()
        ts_uav = P.encode_ts(now)
        plaintext = n_gs + n_uav + ts_uav
        if self.sig:
            plaintext += self.sig.sign(self._sig_priv, n_gs + n_uav + ts_uav)   # sigma_UAV
        c_uav = P.aes_gcm_encrypt(k, plaintext, _aad(b"M2", self.variant, ts_uav))  # Eq. (aes_m2)
        m2 = ts_uav + c_uav
        sx = P.ecdh_shared_x(self._ecdh_priv, self._peer_q)
        k_ses, th = derive_session_key(sx, n_gs, n_uav, k, self.variant, m1, m2)
        t = (time.perf_counter() - t0) * 1000
        return m2, SessionKeys(k_ses, self.variant, n_gs, n_uav, th, {"uav_total": t})


# --------------------------------------------------------------------------
# Running over a transport (TCP, serial...)
# --------------------------------------------------------------------------

def gs_handshake(transport, gs: GroundStation) -> SessionKeys:
    t0 = time.perf_counter()
    transport.send(gs.message1())
    session = gs.process_message2(transport.recv())
    session.timings_ms["gs_wall_clock"] = (time.perf_counter() - t0) * 1000
    return session


def uav_handshake(transport, uav: Uav) -> SessionKeys:
    m1 = transport.recv()
    m2, session = uav.process_message1(m1)
    transport.send(m2)
    return session
