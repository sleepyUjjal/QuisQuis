"""ElGamal-in-the-exponent commitments and Extended Pedersen vector commitments."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence, Union

from qq.crypto.group import Point, Scalar, hash_to_point


@dataclass(frozen=True)
class ElGamalCommitment:
    """Additively homomorphic ElGamal-in-the-exponent commitment under pk = (g_i, h_i).

    Commit_pk(v; r) = (c, d) = (g_i^r, g^v * h_i^r).
    """

    c: Point
    d: Point

    @classmethod
    def identity(cls) -> "ElGamalCommitment":
        return cls(Point.identity(), Point.identity())

    @classmethod
    def commit(
        cls,
        g_pk: Point,
        h_pk: Point,
        value: Union[int, Scalar],
        randomness: Optional[Scalar] = None,
        g_base: Optional[Point] = None,
    ) -> tuple["ElGamalCommitment", Scalar]:
        if g_base is None:
            g_base = Point.generator()
        if randomness is None:
            randomness = Scalar.random()
        v_scalar = value if isinstance(value, Scalar) else Scalar(value)
        c = g_pk * randomness
        d = (g_base * v_scalar) + (h_pk * randomness)
        return cls(c, d), randomness

    def is_identity(self) -> bool:
        return self.c.is_identity() and self.d.is_identity()

    def __add__(self, other: "ElGamalCommitment") -> "ElGamalCommitment":
        return ElGamalCommitment(self.c + other.c, self.d + other.d)

    def __sub__(self, other: "ElGamalCommitment") -> "ElGamalCommitment":
        return ElGamalCommitment(self.c - other.c, self.d - other.d)

    def __neg__(self) -> "ElGamalCommitment":
        return ElGamalCommitment(-self.c, -self.d)

    def __mul__(self, scalar: Union[Scalar, int]) -> "ElGamalCommitment":
        return ElGamalCommitment(self.c * scalar, self.d * scalar)

    def __rmul__(self, scalar: Union[Scalar, int]) -> "ElGamalCommitment":
        return self.__mul__(scalar)

    def to_bytes(self) -> bytes:
        return self.c.to_bytes() + self.d.to_bytes()

    @classmethod
    def from_bytes(cls, data: bytes) -> "ElGamalCommitment":
        if len(data) != 64:
            raise ValueError(f"Expected 64 bytes for ElGamalCommitment, got {len(data)}")
        return cls(
            Point.from_bytes(data[:32]),
            Point.from_bytes(data[32:]),
        )


@dataclass(frozen=True)
class ExtendedPedersenKey:
    """Commitment key ck = (g_bar, g_bar_1, ..., g_bar_n) for XCom."""

    g_bar: Point
    g_vec: tuple[Point, ...]

    @classmethod
    def generate(cls, size: int, domain: str = "QQ_XCOM") -> "ExtendedPedersenKey":
        g_bar = hash_to_point(f"{domain}/g_bar")
        g_vec = tuple(hash_to_point(f"{domain}/g_{i}") for i in range(size))
        return cls(g_bar=g_bar, g_vec=g_vec)

    def commit(self, values: Sequence[Union[Scalar, int]], randomness: Optional[Scalar] = None) -> tuple[Point, Scalar]:
        """Compute XCom(a; r) = g_bar^r * prod_i g_bar_i^{a_i}."""
        if len(values) > len(self.g_vec):
            raise ValueError(
                f"Vector length {len(values)} exceeds commitment key size {len(self.g_vec)}"
            )
        if randomness is None:
            randomness = Scalar.random()
        points = [self.g_bar] + list(self.g_vec[: len(values)])
        scalars = [randomness] + [v if isinstance(v, Scalar) else Scalar(v) for v in values]
        return Point.multi_scalar_mul(points, scalars), randomness
