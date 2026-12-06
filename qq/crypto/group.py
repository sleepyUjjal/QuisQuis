"""Prime-order Ed25519 subgroup arithmetic for Quisquis.

Provides ``Scalar`` (elements of F_p) and ``Point`` (elements of the prime-order
Ed25519 subgroup G of order p = 2^252 + 27742317777372353535851937790883648493)
with Extended Twisted Edwards (X, Y, Z, T) arithmetic, optional PyNaCl
acceleration, subgroup torsion verification, and deterministic hash-to-point.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Iterable, Optional, Sequence, Tuple, Union

try:
    from nacl import bindings as _nacl_bindings  # type: ignore

    HAS_NACL = hasattr(_nacl_bindings, "crypto_core_ed25519_add")
except ImportError:
    _nacl_bindings = None
    HAS_NACL = False

FIELD_PRIME: int = (1 << 255) - 19
GROUP_ORDER: int = (1 << 252) + 27742317777372353535851937790883648493
COFACTOR: int = 8

_D_CONST: int = (-121665 * pow(121666, FIELD_PRIME - 2, FIELD_PRIME)) % FIELD_PRIME
_K_CONST: int = (2 * _D_CONST) % FIELD_PRIME
_SQRT_M1: int = pow(2, (FIELD_PRIME - 1) // 4, FIELD_PRIME)

_BASE_Y: int = (4 * pow(5, FIELD_PRIME - 2, FIELD_PRIME)) % FIELD_PRIME


def _recover_x(y: int, sign_bit: int) -> Optional[int]:
    """Recover the Ed25519 x-coordinate from y and sign bit, or None if invalid."""
    if y >= FIELD_PRIME:
        return None
    y2 = (y * y) % FIELD_PRIME
    u = (y2 - 1) % FIELD_PRIME
    v = (_D_CONST * y2 + 1) % FIELD_PRIME
    v3 = (v * v * v) % FIELD_PRIME
    v7 = (v3 * v3 * v) % FIELD_PRIME
    x = (u * v3 * pow((u * v7) % FIELD_PRIME, (FIELD_PRIME - 5) // 8, FIELD_PRIME)) % FIELD_PRIME
    vx2 = (v * x * x) % FIELD_PRIME
    if vx2 != u:
        if vx2 == (-u) % FIELD_PRIME:
            x = (x * _SQRT_M1) % FIELD_PRIME
        else:
            return None
    if x == 0 and sign_bit == 1:
        return None
    if (x & 1) != sign_bit:
        x = FIELD_PRIME - x
    return x


_BASE_X: int = _recover_x(_BASE_Y, 0)  # type: ignore[assignment]
assert _BASE_X is not None

_IDENTITY_BYTES: bytes = (1).to_bytes(32, "little")


class Scalar:
    """Element of the scalar field F_p modulo the Ed25519 prime subgroup order."""

    __slots__ = ("value",)

    def __init__(self, value: Union[int, "Scalar"]) -> None:
        if isinstance(value, Scalar):
            self.value = value.value
        else:
            self.value = int(value) % GROUP_ORDER

    @classmethod
    def zero(cls) -> "Scalar":
        return cls(0)

    @classmethod
    def one(cls) -> "Scalar":
        return cls(1)

    @classmethod
    def random(cls, non_zero: bool = False) -> "Scalar":
        if non_zero:
            return cls(secrets.randbelow(GROUP_ORDER - 1) + 1)
        return cls(secrets.randbelow(GROUP_ORDER))

    @classmethod
    def from_bytes(cls, data: bytes) -> "Scalar":
        if len(data) != 32:
            raise ValueError(f"Expected 32 bytes for Scalar, got {len(data)}")
        val = int.from_bytes(data, "little")
        if val >= GROUP_ORDER:
            raise ValueError("Non-canonical scalar encoding (>= GROUP_ORDER)")
        return cls(val)

    @classmethod
    def from_bytes_mod_order(cls, data: bytes) -> "Scalar":
        return cls(int.from_bytes(data, "little") % GROUP_ORDER)

    @classmethod
    def from_hash(cls, data: bytes) -> "Scalar":
        digest = hashlib.sha512(data).digest()
        return cls(int.from_bytes(digest, "little") % GROUP_ORDER)

    def to_bytes(self) -> bytes:
        return self.value.to_bytes(32, "little")

    def is_zero(self) -> bool:
        return self.value == 0

    def inv(self) -> "Scalar":
        if self.value == 0:
            raise ZeroDivisionError("Cannot invert zero scalar in F_p")
        return Scalar(pow(self.value, GROUP_ORDER - 2, GROUP_ORDER))

    def __int__(self) -> int:
        return self.value

    def __bool__(self) -> bool:
        return self.value != 0

    def __neg__(self) -> "Scalar":
        return Scalar(-self.value)

    def __add__(self, other: Union["Scalar", int]) -> "Scalar":
        val = other.value if isinstance(other, Scalar) else int(other)
        return Scalar(self.value + val)

    def __radd__(self, other: int) -> "Scalar":
        return Scalar(int(other) + self.value)

    def __sub__(self, other: Union["Scalar", int]) -> "Scalar":
        val = other.value if isinstance(other, Scalar) else int(other)
        return Scalar(self.value - val)

    def __rsub__(self, other: int) -> "Scalar":
        return Scalar(int(other) - self.value)

    def __mul__(self, other: object) -> Union["Scalar", "Point"]:
        if isinstance(other, Point):
            return other * self
        if isinstance(other, Scalar):
            return Scalar(self.value * other.value)
        if isinstance(other, int):
            return Scalar(self.value * other)
        return NotImplemented

    def __rmul__(self, other: int) -> "Scalar":
        return Scalar(int(other) * self.value)

    def __truediv__(self, other: Union["Scalar", int]) -> "Scalar":
        divisor = other if isinstance(other, Scalar) else Scalar(other)
        return self * divisor.inv()

    def __pow__(self, exp: int) -> "Scalar":
        return Scalar(pow(self.value, exp, GROUP_ORDER))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Scalar):
            return self.value == other.value
        if isinstance(other, int):
            return self.value == (other % GROUP_ORDER)
        return False

    def __hash__(self) -> int:
        return hash(self.value)

    def __repr__(self) -> str:
        return f"Scalar(0x{self.value:064x})"


class Point:
    """Element of the prime-order Ed25519 subgroup G in Extended Twisted Edwards coordinates."""

    __slots__ = ("_coords", "_bytes_cache")

    def __init__(
        self,
        X: int,
        Y: int,
        Z: int,
        T: int,
        _bytes_cache: Optional[bytes] = None,
    ) -> None:
        self._coords: Tuple[int, int, int, int] = (
            X % FIELD_PRIME,
            Y % FIELD_PRIME,
            Z % FIELD_PRIME,
            T % FIELD_PRIME,
        )
        self._bytes_cache: Optional[bytes] = _bytes_cache

    @classmethod
    def identity(cls) -> "Point":
        return cls(0, 1, 1, 0, _bytes_cache=_IDENTITY_BYTES)

    @classmethod
    def generator(cls) -> "Point":
        return _BASE_POINT

    @classmethod
    def _from_affine(cls, x: int, y: int) -> "Point":
        return cls(x, y, 1, (x * y) % FIELD_PRIME)

    def is_identity(self) -> bool:
        x, y, z, _ = self._coords
        return (x % FIELD_PRIME) == 0 and (y % FIELD_PRIME) == (z % FIELD_PRIME)

    def _double(self) -> "Point":
        x1, y1, z1, _ = self._coords
        a = (x1 * x1) % FIELD_PRIME
        b = (y1 * y1) % FIELD_PRIME
        c = (2 * z1 * z1) % FIELD_PRIME
        d = (-a) % FIELD_PRIME
        xy = (x1 + y1) % FIELD_PRIME
        e = (xy * xy - a - b) % FIELD_PRIME
        g = (d + b) % FIELD_PRIME
        f = (g - c) % FIELD_PRIME
        h = (d - b) % FIELD_PRIME
        return Point(e * f, g * h, f * g, e * h)

    def __add__(self, other: "Point") -> "Point":
        if not isinstance(other, Point):
            return NotImplemented
        if self.is_identity():
            return other
        if other.is_identity():
            return self
        x1, y1, z1, t1 = self._coords
        x2, y2, z2, t2 = other._coords
        a = ((y1 - x1) * (y2 - x2)) % FIELD_PRIME
        b = ((y1 + x1) * (y2 + x2)) % FIELD_PRIME
        c = (t1 * _K_CONST * t2) % FIELD_PRIME
        d = (2 * z1 * z2) % FIELD_PRIME
        e = (b - a) % FIELD_PRIME
        f = (d - c) % FIELD_PRIME
        g = (d + c) % FIELD_PRIME
        h = (b + a) % FIELD_PRIME
        return Point(e * f, g * h, f * g, e * h)

    def __neg__(self) -> "Point":
        x, y, z, t = self._coords
        return Point(-x, y, z, -t)

    def __sub__(self, other: "Point") -> "Point":
        if not isinstance(other, Point):
            return NotImplemented
        return self + (-other)

    def _scalar_mul_raw(self, scalar_int: int) -> "Point":
        """Scalar multiplication without subgroup order reduction (used for cofactor & order checks)."""
        if scalar_int == 0 or self.is_identity():
            return Point.identity()
        if scalar_int < 0:
            return (-self)._scalar_mul_raw(-scalar_int)
        # 4-bit windowed double-and-add
        table = [Point.identity(), self]
        for _ in range(2, 16):
            table.append(table[-1] + self)

        acc = Point.identity()
        nibble_count = (scalar_int.bit_length() + 3) // 4
        for idx in range(nibble_count - 1, -1, -1):
            acc = acc._double()._double()._double()._double()
            nib = (scalar_int >> (idx * 4)) & 0xF
            if nib:
                acc = acc + table[nib]
        return acc

    def __mul__(self, other: Union[Scalar, int]) -> "Point":
        if isinstance(other, Scalar):
            k = other.value
        elif isinstance(other, int):
            k = other % GROUP_ORDER
        else:
            return NotImplemented

        if k == 0 or self.is_identity():
            return Point.identity()
        if k == 1:
            return self

        if HAS_NACL and _nacl_bindings is not None:
            k_bytes = k.to_bytes(32, "little")
            p_bytes = self.to_bytes()
            if p_bytes == _BASE_POINT_BYTES:
                res = _nacl_bindings.crypto_scalarmult_ed25519_base_noclamp(k_bytes)
                return Point.from_bytes(res, check_subgroup=False)
            res = _nacl_bindings.crypto_scalarmult_ed25519_noclamp(k_bytes, p_bytes)
            return Point.from_bytes(res, check_subgroup=False)

        if self is _BASE_POINT:
            return _mul_base(k)
        return self._scalar_mul_raw(k)

    def __rmul__(self, other: Union[Scalar, int]) -> "Point":
        return self.__mul__(other)

    @classmethod
    def multi_scalar_mul(
        cls,
        points: Sequence["Point"],
        scalars: Sequence[Union[Scalar, int]],
    ) -> "Point":
        """Compute sum(s_i * P_i) efficiently using Shamir's trick / w-NAF-style simultaneous doubling."""
        if len(points) != len(scalars):
            raise ValueError("points and scalars must have the same length")
        if not points:
            return cls.identity()

        terms = []
        for p, s in zip(points, scalars):
            sv = s.value if isinstance(s, Scalar) else (int(s) % GROUP_ORDER)
            if sv != 0 and not p.is_identity():
                terms.append((p, sv))
        if not terms:
            return cls.identity()
        if len(terms) == 1:
            return terms[0][0] * terms[0][1]

        # Simultaneous 2-bit bucketed evaluation in chunks of 4 points
        acc = cls.identity()
        max_bits = max(sv.bit_length() for _, sv in terms)
        for bit in range(max_bits - 1, -1, -1):
            acc = acc._double()
            for p, sv in terms:
                if (sv >> bit) & 1:
                    acc = acc + p
        return acc

    def to_affine(self) -> Tuple[int, int]:
        x, y, z, _ = self._coords
        z_inv = pow(z, FIELD_PRIME - 2, FIELD_PRIME)
        return (x * z_inv) % FIELD_PRIME, (y * z_inv) % FIELD_PRIME

    def to_bytes(self) -> bytes:
        if self._bytes_cache is not None:
            return self._bytes_cache
        x, y = self.to_affine()
        enc = bytearray(y.to_bytes(32, "little"))
        enc[31] |= (x & 1) << 7
        raw = bytes(enc)
        self._bytes_cache = raw
        return raw

    @classmethod
    def from_bytes(cls, data: bytes, check_subgroup: bool = True) -> "Point":
        if len(data) != 32:
            raise ValueError(f"Expected 32 bytes for Point, got {len(data)}")
        if data == _IDENTITY_BYTES:
            return cls.identity()

        if check_subgroup and HAS_NACL and _nacl_bindings is not None:
            if not _nacl_bindings.crypto_core_ed25519_is_valid_point(data):
                raise ValueError("Invalid Ed25519 prime-order subgroup point")

        raw = bytearray(data)
        sign_bit = (raw[31] >> 7) & 1
        raw[31] &= 0x7F
        y = int.from_bytes(raw, "little")
        x = _recover_x(y, sign_bit)
        if x is None:
            raise ValueError("Invalid compressed Ed25519 point encoding")

        pt = cls(x, y, 1, (x * y) % FIELD_PRIME, _bytes_cache=bytes(data))
        if check_subgroup and not HAS_NACL:
            if not pt._scalar_mul_raw(GROUP_ORDER).is_identity():
                raise ValueError("Point has non-trivial torsion (not in prime-order subgroup)")
        return pt

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Point):
            return False
        x1, y1, z1, _ = self._coords
        x2, y2, z2, _ = other._coords
        return ((x1 * z2 - x2 * z1) % FIELD_PRIME == 0) and (
            (y1 * z2 - y2 * z1) % FIELD_PRIME == 0
        )

    def __hash__(self) -> int:
        return hash(self.to_bytes())

    def __repr__(self) -> str:
        return f"Point({self.to_bytes().hex()[:16]}...)"


_BASE_POINT: Point = Point._from_affine(_BASE_X, _BASE_Y)
_BASE_POINT_BYTES: bytes = _BASE_POINT.to_bytes()

# Precomputed 4-bit radix table for fast basepoint multiplication: 64 nibbles x 16 entries
_BASE_RADIX_TABLE: list[list[Point]] = []


def _init_base_table() -> None:
    cur = _BASE_POINT
    for _ in range(64):
        row = [Point.identity()]
        for _ in range(1, 16):
            row.append(row[-1] + cur)
        _BASE_RADIX_TABLE.append(row)
        cur = row[8]._double()  # 16 * cur


def _mul_base(k: int) -> Point:
    if not _BASE_RADIX_TABLE:
        _init_base_table()
    acc = Point.identity()
    idx = 0
    while k:
        nib = k & 0xF
        if nib:
            acc = acc + _BASE_RADIX_TABLE[idx][nib]
        k >>= 4
        idx += 1
    return acc


def hash_to_point(label: Union[bytes, str]) -> Point:
    """Deterministically derive a prime-order subgroup point via 'nothing up my sleeves' hashing.

    Hashes ``QQ_H2P:`` || label || counter until a valid curve point Q is found,
    then clears the cofactor by returning P = 8 * Q (rejecting identity).
    """
    label_bytes = label.encode("utf-8") if isinstance(label, str) else label
    counter = 0
    while True:
        digest = bytearray(
            hashlib.sha256(b"QQ_H2P:" + label_bytes + counter.to_bytes(4, "little")).digest()
        )
        sign_bit = (digest[31] >> 7) & 1
        digest[31] &= 0x7F
        y = int.from_bytes(digest, "little")
        x = _recover_x(y, sign_bit)
        if x is not None:
            q_pt = Point._from_affine(x, y)
            p_pt = q_pt._scalar_mul_raw(COFACTOR)
            if not p_pt.is_identity():
                return p_pt
        counter += 1


def sum_points(points: Iterable[Point]) -> Point:
    """Return the sum of an iterable of points."""
    acc = Point.identity()
    for pt in points:
        acc = acc + pt
    return acc
