"""Updatable Public Keys (UPK) under DDH (Section 3.2 of Fauzi et al., 2019)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from qq.crypto.group import Point, Scalar


@dataclass(frozen=True)
class PublicKey:
    """Updatable Public Key: pk = (g_i, h_i) = (g^r, g^{r * sk}).

    Under secret key sk, h_i = g_i^sk.
    """

    g_i: Point
    h_i: Point

    def update(self, tau: Optional[Scalar] = None) -> Tuple["PublicKey", Scalar]:
        """Publicly randomize pk to pk' = (g_i^tau, h_i^tau) without knowing sk."""
        if tau is None:
            tau = Scalar.random(non_zero=True)
        if tau.is_zero():
            raise ValueError("UPK update randomness tau must be non-zero")
        return PublicKey(self.g_i * tau, self.h_i * tau), tau

    def verify_update(self, pk_prime: "PublicKey", tau: Scalar) -> bool:
        """VerifyUpdate(pk', pk, tau): check that pk' == pk^tau with non-zero tau."""
        if tau.is_zero() or self.g_i.is_identity():
            return False
        return (self.g_i * tau == pk_prime.g_i) and (self.h_i * tau == pk_prime.h_i)

    def verify_key_pair(self, sk: Scalar) -> bool:
        """VerifyKP(pk, sk): check g_i != identity and g_i^sk == h_i."""
        if self.g_i.is_identity():
            return False
        return (self.g_i * sk) == self.h_i

    def to_bytes(self) -> bytes:
        return self.g_i.to_bytes() + self.h_i.to_bytes()

    @classmethod
    def from_bytes(cls, data: bytes) -> "PublicKey":
        if len(data) != 64:
            raise ValueError(f"Expected 64 bytes for PublicKey, got {len(data)}")
        return cls(
            Point.from_bytes(data[:32]),
            Point.from_bytes(data[32:]),
        )


@dataclass(frozen=True)
class KeyPair:
    """Pair of updatable public key and its underlying secret key."""

    pk: PublicKey
    sk: Scalar

    @classmethod
    def generate(cls, g_base: Optional[Point] = None) -> "KeyPair":
        """Gen(1^kappa): sample r, sk <- F_p^* and output pk = (g^r, g^{r * sk})."""
        if g_base is None:
            g_base = Point.generator()
        r = Scalar.random(non_zero=True)
        sk = Scalar.random(non_zero=True)
        pk = PublicKey(g_base * r, g_base * (r * sk))
        return cls(pk=pk, sk=sk)

    def update(self, tau: Optional[Scalar] = None) -> Tuple["KeyPair", Scalar]:
        pk_prime, tau_used = self.pk.update(tau)
        return KeyPair(pk=pk_prime, sk=self.sk), tau_used


def verify_key_pair(pk: PublicKey, sk: Scalar) -> bool:
    return pk.verify_key_pair(sk)


def verify_update(pk_prime: PublicKey, pk: PublicKey, tau: Scalar) -> bool:
    return pk.verify_update(pk_prime, tau)
