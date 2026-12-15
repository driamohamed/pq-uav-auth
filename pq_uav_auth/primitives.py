"""Cryptographic primitives used by the protocol.

- Post-quantum KEM: ML-KEM-512 (Kyber-512) via liboqs-python (``oqs`` module).
- Signatures: ML-DSA-44 (Dilithium-2) via liboqs-python; ECDSA P-256 (secp256r1)
  and Ed25519 via the ``cryptography`` library.
- Static ECDH P-256 via ``cryptography``; {S}_x = x coordinate of the shared point.
- AES-GCM (and AES-CBC for telemetry) via ``cryptography``.
- KDF: HKDF-SHA256 (RFC 5869).
- All randomness comes from ``os.urandom`` / ``secrets`` (the system CSPRNG).
"""

from __future__ import annotations

import hashlib
import os
import secrets
import struct
import time
from typing import Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

try:  # liboqs-python
    import oqs  # type: ignore
except Exception as exc:  # pragma: no cover - depends on the installation
    oqs = None
    _OQS_IMPORT_ERROR: Optional[BaseException] = exc
else:
    _OQS_IMPORT_ERROR = None

# Sizes fixed by the article (Table "Field sizes")
NONCE_LEN = 16       # N_GS, N_UAV: 128 bits
TS_LEN = 8           # T_GS, T_UAV: uint64 big-endian, Unix milliseconds
GCM_IV_LEN = 12
GCM_TAG_LEN = 16
KEY_LEN = 32         # K (ML-KEM) and K_ses: 256 bits

# liboqs names: the final version (FIPS 203/204), then the older names.
KEM_ALG_CANDIDATES = ("ML-KEM-512", "ML-KEM-512-ipd", "Kyber512")
SIG_ALG_CANDIDATES = ("ML-DSA-44", "ML-DSA-44-ipd", "Dilithium2")


class CryptoError(Exception):
    """Cryptographic verification error (tag, signature, ...)."""


def require_oqs() -> None:
    if oqs is None:
        raise RuntimeError(
            "liboqs-python ('oqs' module) was not found or could not load liboqs: "
            f"{_OQS_IMPORT_ERROR!r}. See README, Installation section."
        )


def _pick_alg(candidates, enabled) -> str:
    for name in candidates:
        if name in enabled:
            return name
    raise RuntimeError(f"None of the algorithms {candidates} is enabled in liboqs")


def kem_alg_name() -> str:
    require_oqs()
    return _pick_alg(KEM_ALG_CANDIDATES, oqs.get_enabled_kem_mechanisms())


def sig_alg_name() -> str:
    require_oqs()
    return _pick_alg(SIG_ALG_CANDIDATES, oqs.get_enabled_sig_mechanisms())


def library_versions() -> Dict[str, str]:
    import cryptography

    info = {"cryptography": cryptography.__version__}
    if oqs is not None:
        try:
            info["liboqs"] = oqs.oqs_version()
            info["liboqs-python"] = oqs.oqs_python_version() or "?"
        except Exception:  # pragma: no cover
            pass
    return info


# --------------------------------------------------------------------------
# Randomness, nonces, timestamps
# --------------------------------------------------------------------------

def random_bytes(n: int) -> bytes:
    return secrets.token_bytes(n)


def new_nonce() -> bytes:
    return secrets.token_bytes(NONCE_LEN)


def now_ms(clock=time.time) -> int:
    return int(clock() * 1000)


def encode_ts(ms: int) -> bytes:
    return struct.pack(">Q", ms)


def decode_ts(b: bytes) -> int:
    return struct.unpack(">Q", b)[0]


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# --------------------------------------------------------------------------
# KEM: ML-KEM-512
# --------------------------------------------------------------------------

class MLKEM512:
    """Kyber.Encap / Kyber.Decap of the article, with ML-KEM-512 (liboqs)."""

    def __init__(self) -> None:
        self.alg = kem_alg_name()
        with oqs.KeyEncapsulation(self.alg) as k:
            d = k.details
        self.pk_len = d["length_public_key"]
        self.sk_len = d["length_secret_key"]
        self.ct_len = d["length_ciphertext"]
        self.ss_len = d["length_shared_secret"]

    def keygen(self) -> Tuple[bytes, bytes]:
        with oqs.KeyEncapsulation(self.alg) as k:
            pk = k.generate_keypair()
            sk = k.export_secret_key()
        return bytes(pk), bytes(sk)

    def encap(self, pk: bytes) -> Tuple[bytes, bytes]:
        """Returns (C_K, K)."""
        with oqs.KeyEncapsulation(self.alg) as k:
            ct, ss = k.encap_secret(pk)
        return bytes(ct), bytes(ss)

    def decapsulator(self, sk: bytes) -> "KemDecapsulator":
        return KemDecapsulator(self.alg, sk)


class KemDecapsulator:
    """Keeps the secret key loaded in liboqs (avoids reloading it for every session)."""

    def __init__(self, alg: str, sk: bytes) -> None:
        self._k = oqs.KeyEncapsulation(alg, secret_key=sk)

    def decap(self, ct: bytes) -> bytes:
        return bytes(self._k.decap_secret(ct))

    def free(self) -> None:
        try:
            self._k.free()
        except Exception:  # pragma: no cover
            pass


# --------------------------------------------------------------------------
# Signatures: ML-DSA-44, ECDSA P-256, Ed25519
# --------------------------------------------------------------------------

class SignatureScheme:
    name = "abstract"
    sig_len = 0

    def keygen(self) -> Tuple[bytes, bytes]:
        raise NotImplementedError

    def load_private(self, sk: bytes):
        raise NotImplementedError

    def load_public(self, pk: bytes):
        raise NotImplementedError

    def sign(self, priv, msg: bytes) -> bytes:
        raise NotImplementedError

    def verify(self, pub, msg: bytes, sig: bytes) -> bool:
        raise NotImplementedError


class MLDSA44(SignatureScheme):
    """Dili.Sign / Dili.Verify of the article, with ML-DSA-44 (liboqs)."""

    name = "ml-dsa-44"

    def __init__(self) -> None:
        self.alg = sig_alg_name()
        with oqs.Signature(self.alg) as s:
            self.sig_len = s.details["length_signature"]
            self.pk_len = s.details["length_public_key"]

    def keygen(self):
        with oqs.Signature(self.alg) as s:
            pk = s.generate_keypair()
            sk = s.export_secret_key()
        return bytes(pk), bytes(sk)

    def load_private(self, sk):
        return oqs.Signature(self.alg, secret_key=sk)

    def load_public(self, pk):
        return (oqs.Signature(self.alg), bytes(pk))

    def sign(self, priv, msg):
        sig = bytes(priv.sign(msg))
        if len(sig) != self.sig_len:  # ML-DSA has a fixed size; safeguard
            raise CryptoError("unexpected ML-DSA signature size")
        return sig

    def verify(self, pub, msg, sig):
        verifier, pk = pub
        try:
            return bool(verifier.verify(msg, sig, pk))
        except Exception:
            return False


class ECDSAP256(SignatureScheme):
    """ECDSA on secp256r1 with SHA-256. Signature encoded as r||s (64 bytes)."""

    name = "ecdsa-p256"
    sig_len = 64

    def keygen(self):
        sk = ec.generate_private_key(ec.SECP256R1())
        pk = sk.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return pk, sk.private_numbers().private_value.to_bytes(32, "big")

    def load_private(self, sk):
        return ec.derive_private_key(int.from_bytes(sk, "big"), ec.SECP256R1())

    def load_public(self, pk):
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk)

    def sign(self, priv, msg):
        der = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify(self, pub, msg, sig):
        if len(sig) != 64:
            return False
        der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
        try:
            pub.verify(der, msg, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False


class Ed25519(SignatureScheme):
    name = "ed25519"
    sig_len = 64

    def keygen(self):
        sk = ed25519.Ed25519PrivateKey.generate()
        pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        skb = sk.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        return pk, skb

    def load_private(self, sk):
        return ed25519.Ed25519PrivateKey.from_private_bytes(sk)

    def load_public(self, pk):
        return ed25519.Ed25519PublicKey.from_public_bytes(pk)

    def sign(self, priv, msg):
        return priv.sign(msg)

    def verify(self, pub, msg, sig):
        try:
            pub.verify(sig, msg)
            return True
        except InvalidSignature:
            return False


# protocol variant -> signature scheme (None for the core protocol)
VARIANT_SIG = {"core": None, "dilithium": "ml-dsa-44", "ecdsa": "ecdsa-p256", "ed25519": "ed25519"}


def signature_scheme(name: str) -> SignatureScheme:
    if name == "ml-dsa-44":
        return MLDSA44()
    if name == "ecdsa-p256":
        return ECDSAP256()
    if name == "ed25519":
        return Ed25519()
    raise ValueError(f"unknown signature scheme: {name}")


# --------------------------------------------------------------------------
# Static ECDH P-256
# --------------------------------------------------------------------------

def ecdh_keygen() -> Tuple[bytes, bytes]:
    """Returns (Q, d): Q uncompressed point (65 B), d scalar (32 B)."""
    sk = ec.generate_private_key(ec.SECP256R1())
    q = sk.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return q, sk.private_numbers().private_value.to_bytes(32, "big")


def ecdh_load_private(d: bytes):
    return ec.derive_private_key(int.from_bytes(d, "big"), ec.SECP256R1())


def ecdh_load_public(q: bytes):
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), q)


def ecdh_shared_x(priv, pub) -> bytes:
    """{S}_x: x coordinate of S = d * Q (32 bytes)."""
    return priv.exchange(ec.ECDH(), pub)


# --------------------------------------------------------------------------
# AES-GCM / AES-CBC
# --------------------------------------------------------------------------

def aes_gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"", iv: Optional[bytes] = None) -> bytes:
    """AES.Enc of the article: IV (12 B) || ciphertext || tag (16 B)."""
    iv = iv if iv is not None else os.urandom(GCM_IV_LEN)
    return iv + AESGCM(key).encrypt(iv, plaintext, aad or None)


def aes_gcm_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < GCM_IV_LEN + GCM_TAG_LEN:
        raise CryptoError("AES-GCM ciphertext too short")
    try:
        return AESGCM(key).decrypt(blob[:GCM_IV_LEN], blob[GCM_IV_LEN:], aad or None)
    except InvalidTag as exc:
        raise CryptoError("invalid AES-GCM tag") from exc


def aes_cbc_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """AES-CBC + PKCS#7 (confidentiality only, no integrity). Random IV (16 B) prepended."""
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    data = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return iv + enc.update(data) + enc.finalize()


def aes_cbc_decrypt(key: bytes, blob: bytes) -> bytes:
    if len(blob) < 32 or len(blob) % 16:
        raise CryptoError("AES-CBC ciphertext has an invalid size")
    dec = Cipher(algorithms.AES(key), modes.CBC(blob[:16])).decryptor()
    data = dec.update(blob[16:]) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    try:
        return unpadder.update(data) + unpadder.finalize()
    except ValueError as exc:
        raise CryptoError("invalid CBC padding") from exc


# --------------------------------------------------------------------------
# KDF
# --------------------------------------------------------------------------

def hkdf(ikm: bytes, info: bytes, length: int = KEY_LEN, salt: Optional[bytes] = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(prk)
