"""Sigma_vu: NIZK proof of valid update pk' = pk^w (Appendix B.1)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from qq.crypto.group import Point, Scalar
from qq.crypto.transcript import Transcript
from qq.upk import PublicKey


@dataclass(frozen=True)
class SigmaVUProof:
    """Proof of knowledge of w such that pk' = (g_i^w, h_i^w)."""

    a_g: Point
    a_h: Point
    z: Scalar

    def to_bytes(self) -> bytes:
        return self.a_g.to_bytes() + self.a_h.to_bytes() + self.z.to_bytes()


def prove_sigma_vu(
    pk: PublicKey,
    pk_prime: PublicKey,
    w: Scalar,
    transcript: Optional[Transcript] = None,
) -> SigmaVUProof:
    """Prove knowledge of w such that pk' = pk^w."""
    tr = transcript if transcript is not None else Transcript("Quisquis-SigmaVU")
    s = Scalar.random()
    a_g = pk.g_i * s
    a_h = pk.h_i * s

    tr.append_bytes(b"sigma_vu_pk", pk.to_bytes())
    tr.append_bytes(b"sigma_vu_pk_prime", pk_prime.to_bytes())
    tr.append_point(b"sigma_vu_a_g", a_g)
    tr.append_point(b"sigma_vu_a_h", a_h)
    c = tr.challenge_scalar(b"sigma_vu_c")

    z = (c * w) + s
    return SigmaVUProof(a_g=a_g, a_h=a_h, z=z)


def verify_sigma_vu(
    pk: PublicKey,
    pk_prime: PublicKey,
    proof: SigmaVUProof,
    transcript: Optional[Transcript] = None,
) -> bool:
    """Verify Sigma_vu proof against (pk, pk')."""
    if pk.g_i.is_identity():
        return False
    tr = transcript if transcript is not None else Transcript("Quisquis-SigmaVU")
    tr.append_bytes(b"sigma_vu_pk", pk.to_bytes())
    tr.append_bytes(b"sigma_vu_pk_prime", pk_prime.to_bytes())
    tr.append_point(b"sigma_vu_a_g", proof.a_g)
    tr.append_point(b"sigma_vu_a_h", proof.a_h)
    c = tr.challenge_scalar(b"sigma_vu_c")

    ok_g = (pk.g_i * proof.z) == (pk_prime.g_i * c + proof.a_g)
    ok_h = (pk.h_i * proof.z) == (pk_prime.h_i * c + proof.a_h)
    return ok_g and ok_h
