"""Chaotic generators (Section 6.3.1 of the article).

Generator 1: Lorenz system (sigma=10, rho=28, beta=8/3).
Generator 2: unified Lorenz-Lu-Chen system, parameter a in {0, 0.8, 1}
    dx = (25a+10)(y-x); dy = (28-35a)x - xz + (29a-1)y; dz = xy - (a+8)z/3

Initial conditions (Eq. lorenz_ic) from a 256-bit key:
    x0 = 10 (int(K[0:21]) + 1) / 2^21, y0 = ... K[21:42] ..., z0 = ... K[42:63] ...
(K[i:j] = bits i to j-1, bit 0 = most significant bit of the first byte.)
Choice of a from x0: a=0 if x0 <= 4, a=0.8 if 4 < x0 <= 7, a=1 if x0 > 7.

Single-use keystream: one generator per use, initialised once per session;
its state keeps evolving and each byte it produces is used only once
(no ``seq[i % len]``).

Implementation choices (not specified in the article):
- fourth-order Runge-Kutta integration, step h = 0.01, 3000 warm-up steps;
- 6 bytes per step: the 16 bits of weight 2^-25 to 2^-40 of |x|, |y| and |z|.
Integration uses Python floats (IEEE 754 double, no FMA) so that the GS
(x86-64) and the UAV (ARM) produce exactly the same stream.
Any change in the order of operations breaks synchronisation: the GS and
the UAV must run the same version of this file.
"""

from __future__ import annotations

from typing import Tuple

DT = 0.01
WARMUP_STEPS = 3000
BYTES_PER_STEP = 6
_SCALE = float(2 ** 40)

SYSTEMS = ("lorenz", "unified")


def key_bits(key: bytes, i: int, j: int) -> int:
    """Bits i..j-1 of the key (bit 0 = most significant)."""
    n = len(key) * 8
    if not 0 <= i < j <= n:
        raise ValueError("invalid bit indices")
    return (int.from_bytes(key, "big") >> (n - j)) & ((1 << (j - i)) - 1)


def initial_conditions(key: bytes) -> Tuple[float, float, float]:
    """Eq. (lorenz_ic): each 21-bit block is mapped into (0, 10]."""
    if len(key) != 32:
        raise ValueError("the key must be 256 bits long")
    return tuple(10.0 * (key_bits(key, 21 * k, 21 * (k + 1)) + 1) / 2 ** 21 for k in range(3))


def unified_parameter(x0: float) -> float:
    """Choice of a. The article covers [0,4], (4,7], (7,9]; x0 can reach 10,
    so (7,10] -> a = 1."""
    if x0 <= 4.0:
        return 0.0
    if x0 <= 7.0:
        return 0.8
    return 1.0


def system_coefficients(system: str, x0: float) -> Tuple[float, float, float, float]:
    """Common form dx=p1(y-x), dy=p2 x - x z + p3 y, dz=x y - p4 z."""
    if system == "lorenz":
        return 10.0, 28.0, -1.0, 8.0 / 3.0
    if system == "unified":
        a = unified_parameter(x0)
        return 25.0 * a + 10.0, 28.0 - 35.0 * a, 29.0 * a - 1.0, (a + 8.0) / 3.0
    raise ValueError(f"unknown system: {system!r}; choices: {SYSTEMS}")


class ChaoticKeystream:
    """Chaotic keystream, consumed sequentially and never replayed."""

    def __init__(self, key: bytes, system: str = "unified", warmup: int = WARMUP_STEPS):
        self.system = system
        self.x, self.y, self.z = initial_conditions(key)
        self.x0 = self.x
        self.coeffs = system_coefficients(system, self.x0)
        self._buf = bytearray()
        self.produced = 0            # bytes already delivered (position in the stream)
        self._integrate(warmup, emit=False)

    def _integrate(self, steps: int, emit: bool = True) -> bytearray:
        p1, p2, p3, p4 = self.coeffs
        h = DT
        h2 = h / 2.0
        h6 = h / 6.0
        S = _SCALE
        x, y, z = self.x, self.y, self.z
        out = bytearray(steps * BYTES_PER_STEP if emit else 0)
        j = 0
        for _ in range(steps):
            k1x = p1 * (y - x)
            k1y = p2 * x - x * z + p3 * y
            k1z = x * y - p4 * z
            xa = x + h2 * k1x
            ya = y + h2 * k1y
            za = z + h2 * k1z
            k2x = p1 * (ya - xa)
            k2y = p2 * xa - xa * za + p3 * ya
            k2z = xa * ya - p4 * za
            xb = x + h2 * k2x
            yb = y + h2 * k2y
            zb = z + h2 * k2z
            k3x = p1 * (yb - xb)
            k3y = p2 * xb - xb * zb + p3 * yb
            k3z = xb * yb - p4 * zb
            xc = x + h * k3x
            yc = y + h * k3y
            zc = z + h * k3z
            k4x = p1 * (yc - xc)
            k4y = p2 * xc - xc * zc + p3 * yc
            k4z = xc * yc - p4 * zc
            x = x + h6 * (k1x + 2.0 * k2x + 2.0 * k3x + k4x)
            y = y + h6 * (k1y + 2.0 * k2y + 2.0 * k3y + k4y)
            z = z + h6 * (k1z + 2.0 * k2z + 2.0 * k3z + k4z)
            if emit:
                vx = int(abs(x) * S) & 0xFFFF
                vy = int(abs(y) * S) & 0xFFFF
                vz = int(abs(z) * S) & 0xFFFF
                out[j] = vx >> 8
                out[j + 1] = vx & 0xFF
                out[j + 2] = vy >> 8
                out[j + 3] = vy & 0xFF
                out[j + 4] = vz >> 8
                out[j + 5] = vz & 0xFF
                j += 6
        if not (abs(x) < 1e6 and abs(y) < 1e6 and abs(z) < 1e6):  # numerical safeguard
            raise ArithmeticError("chaotic trajectory diverged")
        self.x, self.y, self.z = x, y, z
        return out

    def next(self, n: int) -> bytes:
        """The next n bytes of the stream (single-use segment)."""
        if n < 0:
            raise ValueError("n must be non-negative")
        if len(self._buf) < n:
            missing = n - len(self._buf)
            self._buf += self._integrate(-(-missing // BYTES_PER_STEP))
        seg = bytes(self._buf[:n])
        del self._buf[:n]
        self.produced += n
        return seg

    def skip(self, n: int) -> None:
        """Advance the stream by n bytes without using them (lost frame)."""
        self.next(n)
