"""Five-round Bayer-Groth shuffle argument Sigma_sh adapted for Quisquis accounts (Section 6.2.1, Fig. 1)."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import List, Optional, Sequence, Tuple

from qq.account import Account
from qq.crypto.commitment import ExtendedPedersenKey
from qq.crypto.group import Point, Scalar
from qq.crypto.transcript import Transcript
from qq.proofs.sigma_vu import SigmaVUProof, prove_sigma_vu, verify_sigma_vu
from qq.upk import PublicKey


@lru_cache(maxsize=16)
def _shuffle_xcom_key(n: int) -> ExtendedPedersenKey:
    return ExtendedPedersenKey.generate(n, domain="QQ_SHUFFLE_XCOM")


@dataclass(frozen=True)
class HadamardProof:
    """Zero-knowledge proof that openings (a, b, c) of (A, B, C) satisfy a o b = c."""

    D_A: Point
    D_B: Point
    M_1: Point
    M_0: Point
    z_a: tuple[Scalar, ...]
    z_ra: Scalar
    z_b: tuple[Scalar, ...]
    z_rb: Scalar
    z_rc: Scalar

    def to_bytes(self) -> bytes:
        parts = [
            self.D_A.to_bytes(),
            self.D_B.to_bytes(),
            self.M_1.to_bytes(),
            self.M_0.to_bytes(),
            self.z_ra.to_bytes(),
            self.z_rb.to_bytes(),
            self.z_rc.to_bytes(),
        ]
        parts.extend(s.to_bytes() for s in self.z_a)
        parts.extend(s.to_bytes() for s in self.z_b)
        return b"".join(parts)


def _prove_hadamard(
    ck: ExtendedPedersenKey,
    A: Point,
    B: Point,
    C: Point,
    a: Sequence[Scalar],
    r_a: Scalar,
    b: Sequence[Scalar],
    r_b: Scalar,
    c: Sequence[Scalar],
    r_c: Scalar,
    tr: Transcript,
) -> HadamardProof:
    n = len(a)
    d_a = [Scalar.random() for _ in range(n)]
    d_b = [Scalar.random() for _ in range(n)]
    m_1 = [(a[i] * d_b[i]) + (b[i] * d_a[i]) for i in range(n)]
    m_0 = [d_a[i] * d_b[i] for i in range(n)]

    D_A, r_da = ck.commit(d_a)
    D_B, r_db = ck.commit(d_b)
    M_1, r_1 = ck.commit(m_1)
    M_0, r_0 = ck.commit(m_0)

    tr.append_point(b"had_A", A)
    tr.append_point(b"had_B", B)
    tr.append_point(b"had_C", C)
    tr.append_point(b"had_DA", D_A)
    tr.append_point(b"had_DB", D_B)
    tr.append_point(b"had_M1", M_1)
    tr.append_point(b"had_M0", M_0)
    w = tr.challenge_scalar(b"had_w")

    z_a = tuple((w * a[i]) + d_a[i] for i in range(n))
    z_b = tuple((w * b[i]) + d_b[i] for i in range(n))
    z_ra = (w * r_a) + r_da
    z_rb = (w * r_b) + r_db
    z_rc = (w * w * r_c) + (w * r_1) + r_0

    return HadamardProof(
        D_A=D_A,
        D_B=D_B,
        M_1=M_1,
        M_0=M_0,
        z_a=z_a,
        z_ra=z_ra,
        z_b=z_b,
        z_rb=z_rb,
        z_rc=z_rc,
    )


def _verify_hadamard(
    ck: ExtendedPedersenKey,
    A: Point,
    B: Point,
    C: Point,
    proof: HadamardProof,
    n: int,
    tr: Transcript,
) -> bool:
    if len(proof.z_a) != n or len(proof.z_b) != n:
        return False
    tr.append_point(b"had_A", A)
    tr.append_point(b"had_B", B)
    tr.append_point(b"had_C", C)
    tr.append_point(b"had_DA", proof.D_A)
    tr.append_point(b"had_DB", proof.D_B)
    tr.append_point(b"had_M1", proof.M_1)
    tr.append_point(b"had_M0", proof.M_0)
    w = tr.challenge_scalar(b"had_w")

    lhs_a, _ = ck.commit(proof.z_a, proof.z_ra)
    if lhs_a != (A * w) + proof.D_A:
        return False
    lhs_b, _ = ck.commit(proof.z_b, proof.z_rb)
    if lhs_b != (B * w) + proof.D_B:
        return False

    z_ab = [proof.z_a[i] * proof.z_b[i] for i in range(n)]
    lhs_c, _ = ck.commit(z_ab, proof.z_rc)
    rhs_c = (C * (w * w)) + (proof.M_1 * w) + proof.M_0
    return lhs_c == rhs_c


@dataclass(frozen=True)
class ProductProof:
    """Zero-knowledge proof that committed vector e in C_E satisfies prod e_i = target."""

    C_B: Point
    C_d: Point
    C_delta: Point
    C_1: Point
    C_0: Point
    z_e: tuple[Scalar, ...]
    z_t: Scalar
    z_b: tuple[Scalar, ...]
    z_rb: Scalar
    z_r01: Scalar

    def to_bytes(self) -> bytes:
        parts = [
            self.C_B.to_bytes(),
            self.C_d.to_bytes(),
            self.C_delta.to_bytes(),
            self.C_1.to_bytes(),
            self.C_0.to_bytes(),
            self.z_t.to_bytes(),
            self.z_rb.to_bytes(),
            self.z_r01.to_bytes(),
        ]
        parts.extend(s.to_bytes() for s in self.z_e)
        parts.extend(s.to_bytes() for s in self.z_b)
        return b"".join(parts)


def _prove_product(
    ck: ExtendedPedersenKey,
    C_E: Point,
    e: Sequence[Scalar],
    t: Scalar,
    target: Scalar,
    tr: Transcript,
) -> ProductProof:
    n = len(e)
    b: List[Scalar] = [e[0]]
    for i in range(1, n):
        b.append(b[-1] * e[i])

    d = [Scalar.random() for _ in range(n)]
    delta = [d[0]] + [Scalar.random() for _ in range(max(0, n - 2))]
    if n >= 2:
        delta.append(Scalar.zero())

    C_B, r_b = ck.commit(b)
    C_d, r_d = ck.commit(d)
    C_delta, r_delta = ck.commit(delta)

    if n >= 2:
        p1 = [
            delta[i + 1] - (b[i] * d[i + 1]) - (delta[i] * e[i + 1])
            for i in range(n - 1)
        ]
        p0 = [-(delta[i] * d[i + 1]) for i in range(n - 1)]
        C_1, r_1 = ck.commit(p1)
        C_0, r_0 = ck.commit(p0)
    else:
        C_1, r_1 = Point.identity(), Scalar.zero()
        C_0, r_0 = Point.identity(), Scalar.zero()

    tr.append_point(b"prod_CE", C_E)
    tr.append_scalar(b"prod_target", target)
    tr.append_point(b"prod_CB", C_B)
    tr.append_point(b"prod_Cd", C_d)
    tr.append_point(b"prod_Cdelta", C_delta)
    tr.append_point(b"prod_C1", C_1)
    tr.append_point(b"prod_C0", C_0)
    w = tr.challenge_scalar(b"prod_w")

    z_e = tuple((w * e[i]) + d[i] for i in range(n))
    z_t = (w * t) + r_d
    z_b = tuple((w * b[i]) + delta[i] for i in range(n))
    z_rb = (w * r_b) + r_delta
    z_r01 = (w * r_1) + r_0

    return ProductProof(
        C_B=C_B,
        C_d=C_d,
        C_delta=C_delta,
        C_1=C_1,
        C_0=C_0,
        z_e=z_e,
        z_t=z_t,
        z_b=z_b,
        z_rb=z_rb,
        z_r01=z_r01,
    )


def _verify_product(
    ck: ExtendedPedersenKey,
    C_E: Point,
    target: Scalar,
    proof: ProductProof,
    n: int,
    tr: Transcript,
) -> bool:
    if len(proof.z_e) != n or len(proof.z_b) != n:
        return False

    tr.append_point(b"prod_CE", C_E)
    tr.append_scalar(b"prod_target", target)
    tr.append_point(b"prod_CB", proof.C_B)
    tr.append_point(b"prod_Cd", proof.C_d)
    tr.append_point(b"prod_Cdelta", proof.C_delta)
    tr.append_point(b"prod_C1", proof.C_1)
    tr.append_point(b"prod_C0", proof.C_0)
    w = tr.challenge_scalar(b"prod_w")

    if proof.z_b[0] != proof.z_e[0]:
        return False
    if proof.z_b[-1] != (w * target):
        return False

    lhs_e, _ = ck.commit(proof.z_e, proof.z_t)
    if lhs_e != (C_E * w) + proof.C_d:
        return False

    lhs_b, _ = ck.commit(proof.z_b, proof.z_rb)
    if lhs_b != (proof.C_B * w) + proof.C_delta:
        return False

    if n >= 2:
        quad_terms = [
            (w * proof.z_b[i + 1]) - (proof.z_b[i] * proof.z_e[i + 1])
            for i in range(n - 1)
        ]
        lhs_q, _ = ck.commit(quad_terms, proof.z_r01)
        if lhs_q != (proof.C_1 * w) + proof.C_0:
            return False

    return True


@dataclass(frozen=True)
class MultiExpProof:
    """Zero-knowledge proof that sum b_i * (L_i, R_i) == (T_L, T_R) for C_B = XCom(b; r_B)."""

    A_B: Point
    A_L: Point
    A_R: Point
    z_b: tuple[Scalar, ...]
    z_r: Scalar

    def to_bytes(self) -> bytes:
        parts = [
            self.A_B.to_bytes(),
            self.A_L.to_bytes(),
            self.A_R.to_bytes(),
            self.z_r.to_bytes(),
        ]
        parts.extend(s.to_bytes() for s in self.z_b)
        return b"".join(parts)


def _prove_multi_exp(
    ck: ExtendedPedersenKey,
    pts_left: Sequence[Point],
    pts_right: Sequence[Point],
    C_B: Point,
    b: Sequence[Scalar],
    r_B: Scalar,
    T_left: Point,
    T_right: Point,
    tr: Transcript,
) -> MultiExpProof:
    n = len(b)
    beta = [Scalar.random() for _ in range(n)]
    A_B, r_beta = ck.commit(beta)
    A_L = Point.multi_scalar_mul(pts_left, beta)
    A_R = Point.multi_scalar_mul(pts_right, beta)

    tr.append_point(b"mexp_CB", C_B)
    tr.append_point(b"mexp_TL", T_left)
    tr.append_point(b"mexp_TR", T_right)
    tr.append_point(b"mexp_AB", A_B)
    tr.append_point(b"mexp_AL", A_L)
    tr.append_point(b"mexp_AR", A_R)
    u = tr.challenge_scalar(b"mexp_u")

    z_b = tuple((u * b[i]) + beta[i] for i in range(n))
    z_r = (u * r_B) + r_beta
    return MultiExpProof(A_B=A_B, A_L=A_L, A_R=A_R, z_b=z_b, z_r=z_r)


def _verify_multi_exp(
    ck: ExtendedPedersenKey,
    pts_left: Sequence[Point],
    pts_right: Sequence[Point],
    C_B: Point,
    T_left: Point,
    T_right: Point,
    proof: MultiExpProof,
    n: int,
    tr: Transcript,
) -> bool:
    if len(proof.z_b) != n:
        return False

    tr.append_point(b"mexp_CB", C_B)
    tr.append_point(b"mexp_TL", T_left)
    tr.append_point(b"mexp_TR", T_right)
    tr.append_point(b"mexp_AB", proof.A_B)
    tr.append_point(b"mexp_AL", proof.A_L)
    tr.append_point(b"mexp_AR", proof.A_R)
    u = tr.challenge_scalar(b"mexp_u")

    lhs_b, _ = ck.commit(proof.z_b, proof.z_r)
    if lhs_b != (C_B * u) + proof.A_B:
        return False

    if Point.multi_scalar_mul(pts_left, proof.z_b) != (T_left * u) + proof.A_L:
        return False
    if Point.multi_scalar_mul(pts_right, proof.z_b) != (T_right * u) + proof.A_R:
        return False
    return True


@dataclass(frozen=True)
class ShuffleProof:
    """Complete five-round Bayer-Groth shuffle proof Sigma_sh."""

    C_A: Point
    C_tau: Point
    C_B: Point
    C_B_prime: Point
    G_prime: Point
    H_prime: Point
    pi_had: HadamardProof
    pi_prod: ProductProof
    pi_vu: SigmaVUProof
    pi_mexp1: MultiExpProof
    pi_mexp2: MultiExpProof

    def to_bytes(self) -> bytes:
        return (
            self.C_A.to_bytes()
            + self.C_tau.to_bytes()
            + self.C_B.to_bytes()
            + self.C_B_prime.to_bytes()
            + self.G_prime.to_bytes()
            + self.H_prime.to_bytes()
            + self.pi_had.to_bytes()
            + self.pi_prod.to_bytes()
            + self.pi_vu.to_bytes()
            + self.pi_mexp1.to_bytes()
            + self.pi_mexp2.to_bytes()
        )


def prove_shuffle(
    inputs: Sequence[Account],
    outputs: Sequence[Account],
    perm: Sequence[int],
    taus: Sequence[Scalar],
    rho: Scalar,
    transcript: Optional[Transcript] = None,
) -> ShuffleProof:
    """Prove that outputs[i] = UpdateAcct(inputs[perm[i]], 0; taus[i], rho) for all i."""
    n = len(inputs)
    if n == 0 or len(outputs) != n or len(perm) != n or len(taus) != n:
        raise ValueError("Shuffle inputs, outputs, perm, and taus must have equal non-zero length")
    if sorted(perm) != list(range(n)):
        raise ValueError("perm must be a permutation of 0..n-1")

    ck = _shuffle_xcom_key(n)
    tr = transcript if transcript is not None else Transcript("Quisquis-Shuffle")
    for acct in inputs:
        tr.append_bytes(b"sh_in", acct.to_bytes())
    for acct in outputs:
        tr.append_bytes(b"sh_out", acct.to_bytes())

    # Round 1: Commit to permutation (1-based) and tau
    a = [Scalar(perm[i] + 1) for i in range(n)]
    C_A, r_A = ck.commit(a)
    C_tau, r_tau = ck.commit(taus)
    tr.append_point(b"sh_CA", C_A)
    tr.append_point(b"sh_Ctau", C_tau)
    x = tr.challenge_scalar(b"sh_x")

    # Precompute powers x^1 .. x^n
    x_pows: List[Scalar] = []
    cur = x
    for _ in range(n):
        x_pows.append(cur)
        cur = cur * x

    # Round 3: Commit to b = x^{psi(i)} and b' = b / tau_i, prove Hadamard b' o tau = b
    b = [x_pows[perm[i]] for i in range(n)]
    b_prime = [b[i] * taus[i].inv() for i in range(n)]
    C_B, r_B = ck.commit(b)
    C_B_prime, r_Bp = ck.commit(b_prime)

    tr.append_point(b"sh_CB", C_B)
    tr.append_point(b"sh_CBp", C_B_prime)
    pi_had = _prove_hadamard(
        ck, C_B_prime, C_tau, C_B, b_prime, r_Bp, taus, r_tau, b, r_B, tr
    )

    y = tr.challenge_scalar(b"sh_y")
    z = tr.challenge_scalar(b"sh_z")

    # Round 5: Product, SigmaVU on (G, H, G', H'), MultiExp1 (pk), MultiExp2 (com)
    e = [(y * a[i]) + b[i] - z for i in range(n)]
    t_E = (y * r_A) + r_B
    C_F = (C_A * y) + C_B
    C_mz, _ = ck.commit([-z] * n, Scalar.zero())
    C_E = C_F + C_mz

    prod_target = Scalar.one()
    for i in range(n):
        prod_target = prod_target * ((y * Scalar(i + 1)) + x_pows[i] - z)
    pi_prod = _prove_product(ck, C_E, e, t_E, prod_target, tr)

    in_g = [acct.pk.g_i for acct in inputs]
    in_h = [acct.pk.h_i for acct in inputs]
    G = Point.multi_scalar_mul(in_g, x_pows)
    H = Point.multi_scalar_mul(in_h, x_pows)
    G_prime = G * rho
    H_prime = H * rho
    tr.append_point(b"sh_Gp", G_prime)
    tr.append_point(b"sh_Hp", H_prime)
    pi_vu = prove_sigma_vu(PublicKey(G, H), PublicKey(G_prime, H_prime), rho, transcript=tr)

    out_g = [acct.pk.g_i for acct in outputs]
    out_h = [acct.pk.h_i for acct in outputs]
    pi_mexp1 = _prove_multi_exp(ck, out_g, out_h, C_B_prime, b_prime, r_Bp, G, H, tr)

    in_c = [acct.com.c for acct in inputs]
    in_d = [acct.com.d for acct in inputs]
    T_com_c = Point.multi_scalar_mul(in_c, x_pows) + G_prime
    T_com_d = Point.multi_scalar_mul(in_d, x_pows) + H_prime
    out_c = [acct.com.c for acct in outputs]
    out_d = [acct.com.d for acct in outputs]
    pi_mexp2 = _prove_multi_exp(ck, out_c, out_d, C_B, b, r_B, T_com_c, T_com_d, tr)

    return ShuffleProof(
        C_A=C_A,
        C_tau=C_tau,
        C_B=C_B,
        C_B_prime=C_B_prime,
        G_prime=G_prime,
        H_prime=H_prime,
        pi_had=pi_had,
        pi_prod=pi_prod,
        pi_vu=pi_vu,
        pi_mexp1=pi_mexp1,
        pi_mexp2=pi_mexp2,
    )


def verify_shuffle(
    inputs: Sequence[Account],
    outputs: Sequence[Account],
    proof: ShuffleProof,
    transcript: Optional[Transcript] = None,
) -> bool:
    """Verify five-round Bayer-Groth shuffle proof Sigma_sh."""
    n = len(inputs)
    if n == 0 or len(outputs) != n:
        return False

    ck = _shuffle_xcom_key(n)
    tr = transcript if transcript is not None else Transcript("Quisquis-Shuffle")
    for acct in inputs:
        tr.append_bytes(b"sh_in", acct.to_bytes())
    for acct in outputs:
        tr.append_bytes(b"sh_out", acct.to_bytes())

    tr.append_point(b"sh_CA", proof.C_A)
    tr.append_point(b"sh_Ctau", proof.C_tau)
    x = tr.challenge_scalar(b"sh_x")

    x_pows: List[Scalar] = []
    cur = x
    for _ in range(n):
        x_pows.append(cur)
        cur = cur * x

    tr.append_point(b"sh_CB", proof.C_B)
    tr.append_point(b"sh_CBp", proof.C_B_prime)
    if not _verify_hadamard(
        ck, proof.C_B_prime, proof.C_tau, proof.C_B, proof.pi_had, n, tr
    ):
        return False

    y = tr.challenge_scalar(b"sh_y")
    z = tr.challenge_scalar(b"sh_z")

    C_F = (proof.C_A * y) + proof.C_B
    C_mz, _ = ck.commit([-z] * n, Scalar.zero())
    C_E = C_F + C_mz

    prod_target = Scalar.one()
    for i in range(n):
        prod_target = prod_target * ((y * Scalar(i + 1)) + x_pows[i] - z)
    if not _verify_product(ck, C_E, prod_target, proof.pi_prod, n, tr):
        return False

    in_g = [acct.pk.g_i for acct in inputs]
    in_h = [acct.pk.h_i for acct in inputs]
    G = Point.multi_scalar_mul(in_g, x_pows)
    H = Point.multi_scalar_mul(in_h, x_pows)
    tr.append_point(b"sh_Gp", proof.G_prime)
    tr.append_point(b"sh_Hp", proof.H_prime)
    if not verify_sigma_vu(
        PublicKey(G, H), PublicKey(proof.G_prime, proof.H_prime), proof.pi_vu, transcript=tr
    ):
        return False

    out_g = [acct.pk.g_i for acct in outputs]
    out_h = [acct.pk.h_i for acct in outputs]
    if not _verify_multi_exp(
        ck, out_g, out_h, proof.C_B_prime, G, H, proof.pi_mexp1, n, tr
    ):
        return False

    in_c = [acct.com.c for acct in inputs]
    in_d = [acct.com.d for acct in inputs]
    T_com_c = Point.multi_scalar_mul(in_c, x_pows) + proof.G_prime
    T_com_d = Point.multi_scalar_mul(in_d, x_pows) + proof.H_prime
    out_c = [acct.com.c for acct in outputs]
    out_d = [acct.com.d for acct in outputs]
    return _verify_multi_exp(
        ck, out_c, out_d, proof.C_B, T_com_c, T_com_d, proof.pi_mexp2, n, tr
    )
