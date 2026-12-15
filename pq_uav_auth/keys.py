"""Phase 0 (pre-deployment): generation and storage of the long-term keys.

The GS generates (Q_GS, d_GS); the UAV generates (PK_UAV, SK_UAV) and (Q_UAV, d_UAV).
For the signed variants, each entity also generates a signature key pair
(PK^sig, SK^sig). Public keys are exchanged over a physically secure
channel; here, the ``provision`` tool writes both files directly.

Format: one JSON file per entity, values in hexadecimal.
WARNING: private keys are stored unencrypted (research prototype).
Protect these files (0600 permissions, encrypted storage).
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from typing import Dict, Optional

from . import primitives as P

SIG_SCHEMES = ("ml-dsa-44", "ecdsa-p256", "ed25519")


def _h(b: bytes) -> str:
    return b.hex()


def _b(s: str) -> bytes:
    return bytes.fromhex(s)


@dataclass
class GSKeys:
    ecdh_q: bytes                      # Q_GS
    ecdh_d: bytes                      # d_GS
    sig_pk: Dict[str, bytes]           # PK_GS^sig per scheme
    sig_sk: Dict[str, bytes]           # SK_GS^sig per scheme
    peer_kem_pk: bytes                 # PK_UAV
    peer_ecdh_q: bytes                 # Q_UAV
    peer_sig_pk: Dict[str, bytes]      # PK_UAV^sig per scheme
    path: Optional[str] = field(default=None, compare=False)

    def to_json(self) -> dict:
        return {
            "role": "gs",
            "ecdh": {"Q": _h(self.ecdh_q), "d": _h(self.ecdh_d)},
            "sig": {n: {"pk": _h(self.sig_pk[n]), "sk": _h(self.sig_sk[n])} for n in self.sig_pk},
            "peer_uav": {
                "kem_pk": _h(self.peer_kem_pk),
                "ecdh_Q": _h(self.peer_ecdh_q),
                "sig_pk": {n: _h(v) for n, v in self.peer_sig_pk.items()},
            },
        }

    @classmethod
    def from_json(cls, d: dict, path: Optional[str] = None) -> "GSKeys":
        if d.get("role") != "gs":
            raise ValueError("this file is not a GS key file")
        return cls(
            ecdh_q=_b(d["ecdh"]["Q"]),
            ecdh_d=_b(d["ecdh"]["d"]),
            sig_pk={n: _b(v["pk"]) for n, v in d["sig"].items()},
            sig_sk={n: _b(v["sk"]) for n, v in d["sig"].items()},
            peer_kem_pk=_b(d["peer_uav"]["kem_pk"]),
            peer_ecdh_q=_b(d["peer_uav"]["ecdh_Q"]),
            peer_sig_pk={n: _b(v) for n, v in d["peer_uav"]["sig_pk"].items()},
            path=path,
        )


@dataclass
class UAVKeys:
    kem_pk: bytes                      # PK_UAV
    kem_sk: bytes                      # SK_UAV
    ecdh_q: bytes                      # Q_UAV
    ecdh_d: bytes                      # d_UAV
    sig_pk: Dict[str, bytes]
    sig_sk: Dict[str, bytes]
    peer_ecdh_q: bytes                 # Q_GS
    peer_sig_pk: Dict[str, bytes]      # PK_GS^sig
    sessions_since_renewal: int = 0
    path: Optional[str] = field(default=None, compare=False)

    def to_json(self) -> dict:
        return {
            "role": "uav",
            "kem": {"pk": _h(self.kem_pk), "sk": _h(self.kem_sk)},
            "ecdh": {"Q": _h(self.ecdh_q), "d": _h(self.ecdh_d)},
            "sig": {n: {"pk": _h(self.sig_pk[n]), "sk": _h(self.sig_sk[n])} for n in self.sig_pk},
            "peer_gs": {
                "ecdh_Q": _h(self.peer_ecdh_q),
                "sig_pk": {n: _h(v) for n, v in self.peer_sig_pk.items()},
            },
            "sessions_since_renewal": self.sessions_since_renewal,
        }

    @classmethod
    def from_json(cls, d: dict, path: Optional[str] = None) -> "UAVKeys":
        if d.get("role") != "uav":
            raise ValueError("this file is not a UAV key file")
        return cls(
            kem_pk=_b(d["kem"]["pk"]),
            kem_sk=_b(d["kem"]["sk"]),
            ecdh_q=_b(d["ecdh"]["Q"]),
            ecdh_d=_b(d["ecdh"]["d"]),
            sig_pk={n: _b(v["pk"]) for n, v in d["sig"].items()},
            sig_sk={n: _b(v["sk"]) for n, v in d["sig"].items()},
            peer_ecdh_q=_b(d["peer_gs"]["ecdh_Q"]),
            peer_sig_pk={n: _b(v) for n, v in d["peer_gs"]["sig_pk"].items()},
            sessions_since_renewal=int(d.get("sessions_since_renewal", 0)),
            path=path,
        )


def provision(schemes=SIG_SCHEMES):
    """Generate all keys of both entities. Returns (GSKeys, UAVKeys)."""
    kem = P.MLKEM512()
    kem_pk, kem_sk = kem.keygen()
    q_gs, d_gs = P.ecdh_keygen()
    q_uav, d_uav = P.ecdh_keygen()
    gs_pk, gs_sk, uav_pk, uav_sk = {}, {}, {}, {}
    for name in schemes:
        sch = P.signature_scheme(name)
        gs_pk[name], gs_sk[name] = sch.keygen()
        uav_pk[name], uav_sk[name] = sch.keygen()
    gs = GSKeys(q_gs, d_gs, gs_pk, gs_sk, kem_pk, q_uav, dict(uav_pk))
    uav = UAVKeys(kem_pk, kem_sk, q_uav, d_uav, uav_pk, uav_sk, q_gs, dict(gs_pk))
    return gs, uav


def save(keys, path: str) -> None:
    """Atomic write, 0600 permissions."""
    path = os.path.abspath(path)
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".keys-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(keys.to_json(), f, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:  # pragma: no cover (Windows)
            pass
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    keys.path = path


def load_gs(path: str) -> GSKeys:
    with open(path, encoding="utf-8") as f:
        return GSKeys.from_json(json.load(f), path=path)


def load_uav(path: str) -> UAVKeys:
    with open(path, encoding="utf-8") as f:
        return UAVKeys.from_json(json.load(f), path=path)
