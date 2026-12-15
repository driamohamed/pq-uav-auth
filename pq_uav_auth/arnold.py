"""Arnold transform (Arnold's cat map), Eq. (arnold) of the article:

    [x', y'] = [[1, a], [b, ab+1]] . [x, y]  mod N

The matrix has determinant 1, so the transform is a permutation of the
pixels of a square N x N image. The permutation is computed once
(vectorised with numpy) and then applied by indexing.

Parameters (Eq. arnold_params), from a 256-bit key:
    a = floor(K[0:84] / 2^80), b = floor(K[84:168] / 2^80), r = floor(K[168:256] / 2^81)
i.e. a, b in [0, 15] and r in [0, 127]. Added safeguards:
- a, b, r >= 1 (with a = b = 0 the matrix is the identity, and r = 0 scrambles nothing);
- the transform is periodic (period P, sometimes very short: 6 for
  N = 300 and some (a, b)). If r is a multiple of P, the image comes out
  unchanged (about 2% of keys for N = 300). We therefore apply
  r_eff = r mod P, with r_eff = 1 if the remainder is zero.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

import numpy as np

from .chaos import key_bits


@dataclass(frozen=True)
class ArnoldParams:
    a: int
    b: int
    rounds: int

    @classmethod
    def from_key(cls, key: bytes) -> "ArnoldParams":
        a = key_bits(key, 0, 84) >> 80
        b = key_bits(key, 84, 168) >> 80
        r = key_bits(key, 168, 256) >> 81
        return cls(max(a, 1), max(b, 1), max(r, 1))


@lru_cache(maxsize=64)
def period(n: int, a: int, b: int) -> int:
    """Smallest P > 0 such that M^P = I (mod n), M = [[1, a], [b, ab+1]]."""
    m = (1 % n, a % n, b % n, (a * b + 1) % n)
    p00, p01, p10, p11 = m
    k = 1
    while (p00, p01, p10, p11) != (1 % n, 0, 0, 1 % n):
        p00, p01, p10, p11 = ((p00 * m[0] + p01 * m[2]) % n, (p00 * m[1] + p01 * m[3]) % n,
                              (p10 * m[0] + p11 * m[2]) % n, (p10 * m[1] + p11 * m[3]) % n)
        k += 1
    return k


def effective_rounds(n: int, p: "ArnoldParams") -> int:
    r = p.rounds % period(n, p.a, p.b)
    return r if r else 1


@lru_cache(maxsize=16)
def _permutation(n: int, a: int, b: int, rounds: int) -> np.ndarray:
    """dest[i] = flat index where pixel i ends up after `rounds` iterations."""
    idx = np.arange(n * n, dtype=np.int64)
    x, y = idx // n, idx % n
    for _ in range(rounds):
        x, y = (x + a * y) % n, (b * x + (a * b + 1) * y) % n
    dest = x * n + y
    dest.setflags(write=False)
    return dest


def _check(img: np.ndarray) -> int:
    if img.ndim not in (2, 3) or img.shape[0] != img.shape[1]:
        raise ValueError("the Arnold transform requires a square N x N image (resize it first)")
    return img.shape[0]


def scramble(img: np.ndarray, p: ArnoldParams) -> np.ndarray:
    n = _check(img)
    dest = _permutation(n, p.a, p.b, effective_rounds(n, p))
    flat = img.reshape(n * n, -1)
    out = np.empty_like(flat)
    out[dest] = flat
    return out.reshape(img.shape)


def unscramble(img: np.ndarray, p: ArnoldParams) -> np.ndarray:
    n = _check(img)
    dest = _permutation(n, p.a, p.b, effective_rounds(n, p))
    flat = img.reshape(n * n, -1)
    return flat[dest].reshape(img.shape)
