"""Sigma_Com: NIZK proof of same committed value under two public keys (Appendix B.2)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence

from qq.account import Account
from qq.crypto.group import Point, Scalar
from qq.crypto.transcript import Transcript


@dataclass(frozen=True)
class SigmaComItemProof:
    """Single-account equality proof between acct_delta[i] and acct_epsilon[i]."""

    e1: Point
    f1: Point
    e2: Point
    f2: Point
    z_v: Scalar
    z_r1: Scalar
    z_r2: Scalar

    def to_bytes(self) -> bytes:
        return (
            self.e1.to_bytes()
            + self.f1.to_bytes()
            + self.e2.to_bytes()
            + self.f2.to_bytes()
            + self.z_v.to_bytes()
            + self.z_r1.to_bytes()
            + self.z_r2.to_bytes()
        )


@dataclass(frozen=True)
class SigmaComProof:
    """Conjunction of Sigma_Com^i across all n accounts."""

    items: tuple[SigmaComItemProof, ...]

    def to_bytes(self) -> bytes:
        return b"".join(item.to_bytes() for item in self.items)


def _prove_item(
    acct1: Account,
    acct2: Account,
    v: Scalar,
    r1: Scalar,
    r2: Scalar,
    g_base: Point,
    transcript: Transcript,
) -> SigmaComItemProof:
    v_p = Scalar.random()
    r1_p = Scalar.random()
    r2_p = Scalar.random()

    e1 = acct1.pk.g_i * r1_p
    f1 = (g_base * v_p) + (acct1.pk.h_i * r1_p)
    e2 = acct2.pk.g_i * r2_p
    f2 = (g_base * v_p) + (acct2.pk.h_i * r2_p)

    transcript.append_bytes(b"sc_a1", acct1.to_bytes())
    transcript.append_bytes(b"sc_a2", acct2.to_bytes())
    transcript.append_point(b"sc_e1", e1)
    transcript.append_point(b"sc_f1", f1)
    transcript.append_point(b"sc_e2", e2)
    transcript.append_point(b"sc_f2", f2)
    x = transcript.challenge_scalar(b"sc_x")

    return SigmaComItemProof(
        e1=e1,
        f1=f1,
        e2=e2,
        f2=f2,
        z_v=x * v + v_p,
        z_r1=x * r1 + r1_p,
        z_r2=x * r2 + r2_p,
    )


def _verify_item(
    acct1: Account,
    acct2: Account,
    proof: SigmaComItemProof,
    g_base: Point,
    transcript: Transcript,
) -> bool:
    transcript.append_bytes(b"sc_a1", acct1.to_bytes())
    transcript.append_bytes(b"sc_a2", acct2.to_bytes())
    transcript.append_point(b"sc_e1", proof.e1)
    transcript.append_point(b"sc_f1", proof.f1)
    transcript.append_point(b"sc_e2", proof.e2)
    transcript.append_point(b"sc_f2", proof.f2)
    x = transcript.challenge_scalar(b"sc_x")

    ok1 = (acct1.pk.g_i * proof.z_r1) == (acct1.com.c * x + proof.e1)
    ok2 = ((g_base * proof.z_v) + (acct1.pk.h_i * proof.z_r1)) == (acct1.com.d * x + proof.f1)
    ok3 = (acct2.pk.g_i * proof.z_r2) == (acct2.com.c * x + proof.e2)
    ok4 = ((g_base * proof.z_v) + (acct2.pk.h_i * proof.z_r2)) == (acct2.com.d * x + proof.f2)
    return ok1 and ok2 and ok3 and ok4


def prove_sigma_com(
    acct_delta: Sequence[Account],
    acct_epsilon: Sequence[Account],
    deltas: Sequence[int],
    r_vec: Sequence[Scalar],
    g_base: Optional[Point] = None,
    transcript: Optional[Transcript] = None,
) -> SigmaComProof:
    """Prove Sigma_Com for VerifyDelta(acct_delta, acct_epsilon, v', r)."""
    if not (len(acct_delta) == len(acct_epsilon) == len(deltas) == len(r_vec)):
        raise ValueError("Mismatched input lengths for Sigma_Com")
    if g_base is None:
        g_base = Point.generator()
    tr = transcript if transcript is not None else Transcript("Quisquis-SigmaCom")
    items: List[SigmaComItemProof] = []
    for ad, ae, v, r in zip(acct_delta, acct_epsilon, deltas, r_vec):
        v_sc = Scalar(v) if v >= 0 else -Scalar(-v)
        items.append(_prove_item(ad, ae, v_sc, r, r, g_base, tr))
    return SigmaComProof(items=tuple(items))


def verify_sigma_com(
    acct_delta: Sequence[Account],
    acct_epsilon: Sequence[Account],
    proof: SigmaComProof,
    g_base: Point,
    h_pub: Point,
    fee: int = 0,
    transcript: Optional[Transcript] = None,
) -> bool:
    """Verify Sigma_Com and value conservation prod com_epsilon == (1, g^{-fee})."""
    n = len(acct_delta)
    if n == 0 or len(acct_epsilon) != n or len(proof.items) != n:
        return False

    sum_c = Point.identity()
    sum_d = Point.identity()
    for ae in acct_epsilon:
        if ae.pk.g_i != g_base or ae.pk.h_i != h_pub:
            return False
        sum_c = sum_c + ae.com.c
        sum_d = sum_d + ae.com.d

    if not sum_c.is_identity():
        return False
    expected_d = -(g_base * Scalar(fee)) if fee > 0 else Point.identity()
    if sum_d != expected_d:
        return False

    tr = transcript if transcript is not None else Transcript("Quisquis-SigmaCom")
    for ad, ae, item in zip(acct_delta, acct_epsilon, proof.items):
        if not _verify_item(ad, ae, item, g_base, tr):
            return False
    return True
