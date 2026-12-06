"""Sigma_Com,sk: NIZK proof of secret key ownership & same committed value (Appendix B.4)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from qq.account import Account
from qq.crypto.group import Point, Scalar
from qq.crypto.transcript import Transcript


@dataclass(frozen=True)
class SigmaComSKProof:
    """Proof of knowledge of (v, sk, r) linking acct_s to global-key acct_eps."""

    e1: Point
    f1: Point
    e2: Point
    f2: Point
    z_v: Scalar
    z_sk: Scalar
    z_r: Scalar

    def to_bytes(self) -> bytes:
        return (
            self.e1.to_bytes()
            + self.f1.to_bytes()
            + self.e2.to_bytes()
            + self.f2.to_bytes()
            + self.z_v.to_bytes()
            + self.z_sk.to_bytes()
            + self.z_r.to_bytes()
        )


def prove_sigma_com_sk(
    acct_s: Account,
    acct_eps: Account,
    v: int,
    sk: Scalar,
    r: Scalar,
    g_base: Optional[Point] = None,
    h_pub: Optional[Point] = None,
    transcript: Optional[Transcript] = None,
) -> SigmaComSKProof:
    """Prove h1 = g1^sk, d1 = g^v * c1^sk, and (c2, d2) = (g^r, g^v * h^r)."""
    if g_base is None:
        g_base = Point.generator()
    if h_pub is None:
        raise ValueError("h_pub must be provided")
    if acct_eps.pk.g_i != g_base or acct_eps.pk.h_i != h_pub:
        raise ValueError("acct_eps must use global public key (g_base, h_pub)")

    v_sc = Scalar(v) if v >= 0 else -Scalar(-v)
    r_v = Scalar.random()
    r_sk = Scalar.random()
    r_p = Scalar.random()

    e1 = acct_s.pk.g_i * r_sk
    f1 = (g_base * r_v) + (acct_s.com.c * r_sk)
    e2 = g_base * r_p
    f2 = (g_base * r_v) + (h_pub * r_p)

    tr = transcript if transcript is not None else Transcript("Quisquis-SigmaComSK")
    tr.append_bytes(b"scsk_as", acct_s.to_bytes())
    tr.append_bytes(b"scsk_ae", acct_eps.to_bytes())
    tr.append_point(b"scsk_e1", e1)
    tr.append_point(b"scsk_f1", f1)
    tr.append_point(b"scsk_e2", e2)
    tr.append_point(b"scsk_f2", f2)
    x = tr.challenge_scalar(b"scsk_x")

    return SigmaComSKProof(
        e1=e1,
        f1=f1,
        e2=e2,
        f2=f2,
        z_v=x * v_sc + r_v,
        z_sk=x * sk + r_sk,
        z_r=x * r + r_p,
    )


def verify_sigma_com_sk(
    acct_s: Account,
    acct_eps: Account,
    proof: SigmaComSKProof,
    g_base: Point,
    h_pub: Point,
    transcript: Optional[Transcript] = None,
) -> bool:
    """Verify Sigma_Com,sk proof."""
    if acct_s.pk.g_i.is_identity():
        return False
    if acct_eps.pk.g_i != g_base or acct_eps.pk.h_i != h_pub:
        return False

    tr = transcript if transcript is not None else Transcript("Quisquis-SigmaComSK")
    tr.append_bytes(b"scsk_as", acct_s.to_bytes())
    tr.append_bytes(b"scsk_ae", acct_eps.to_bytes())
    tr.append_point(b"scsk_e1", proof.e1)
    tr.append_point(b"scsk_f1", proof.f1)
    tr.append_point(b"scsk_e2", proof.e2)
    tr.append_point(b"scsk_f2", proof.f2)
    x = tr.challenge_scalar(b"scsk_x")

    ok1 = (acct_s.pk.g_i * proof.z_sk) == (acct_s.pk.h_i * x + proof.e1)
    ok2 = ((g_base * proof.z_v) + (acct_s.com.c * proof.z_sk)) == (acct_s.com.d * x + proof.f1)
    ok3 = (g_base * proof.z_r) == (acct_eps.com.c * x + proof.e2)
    ok4 = ((g_base * proof.z_v) + (h_pub * proof.z_r)) == (acct_eps.com.d * x + proof.f2)
    return ok1 and ok2 and ok3 and ok4
