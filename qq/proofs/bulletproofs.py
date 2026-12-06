"""Bünz et al. (2018) Bulletproofs range proofs with O(log K) inner-product folding."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, List, Optional, Sequence, Tuple

from qq.crypto.group import Point, Scalar, hash_to_point
from qq.crypto.transcript import Transcript

DEFAULT_RANGE_BITS: int = 32


@lru_cache(maxsize=8)
def _bp_generators(n_bits: int) -> Tuple[Tuple[Point, ...], Tuple[Point, ...]]:
    g_vec = tuple(hash_to_point(f"QQ_BP_G/{i}") for i in range(n_bits))
    h_vec = tuple(hash_to_point(f"QQ_BP_H/{i}") for i in range(n_bits))
    return g_vec, h_vec


def _next_pow2(n: int) -> int:
    if n <= 1:
        return 1
    return 1 << (n - 1).bit_length()


def _inner_product(a: Sequence[Scalar], b: Sequence[Scalar]) -> Scalar:
    acc = Scalar.zero()
    for x, y in zip(a, b):
        acc = acc + (x * y)
    return acc


@dataclass(frozen=True)
class RangeProof:
    """Aggregated Bulletproofs range proof for m values in [0, 2^k_bits - 1]."""

    k_bits: int
    m_count: int
    A: Point
    S: Point
    T1: Point
    T2: Point
    tau_x: Scalar
    mu: Scalar
    t_hat: Scalar
    L_vec: tuple[Point, ...]
    R_vec: tuple[Point, ...]
    a_final: Scalar
    b_final: Scalar

    def to_bytes(self) -> bytes:
        parts = [
            self.k_bits.to_bytes(2, "little"),
            self.m_count.to_bytes(2, "little"),
            self.A.to_bytes(),
            self.S.to_bytes(),
            self.T1.to_bytes(),
            self.T2.to_bytes(),
            self.tau_x.to_bytes(),
            self.mu.to_bytes(),
            self.t_hat.to_bytes(),
        ]
        for pt in self.L_vec:
            parts.append(pt.to_bytes())
        for pt in self.R_vec:
            parts.append(pt.to_bytes())
        parts.append(self.a_final.to_bytes())
        parts.append(self.b_final.to_bytes())
        return b"".join(parts)


def prove_range(
    values: Sequence[int],
    blindings: Sequence[Scalar],
    g_base: Point,
    h_pub: Point,
    k_bits: int = DEFAULT_RANGE_BITS,
    transcript: Optional[Transcript] = None,
) -> RangeProof:
    """Generate a Bulletproofs range proof that each v_j in values lies in [0, 2^k_bits - 1].

    Each Pedersen commitment is V_j = g_base * v_j + h_pub * blindings[j]
    (matching the d-component of Quisquis ElGamal commitments under global (g, h)).
    """
    m = len(values)
    if m == 0 or len(blindings) != m:
        raise ValueError("values and blindings must be non-empty and equal length")
    if k_bits <= 0 or (k_bits & (k_bits - 1)) != 0:
        raise ValueError("k_bits must be a positive power of 2")

    max_v = (1 << k_bits) - 1
    for v in values:
        if v < 0 or v > max_v:
            raise ValueError(f"Value {v} out of range [0, {max_v}]")

    m_pad = _next_pow2(m)
    n_bits = m_pad * k_bits
    g_vec, h_vec = _bp_generators(n_bits)

    v_padded = list(values) + [0] * (m_pad - m)
    v_commitments = [
        (g_base * Scalar(v)) + (h_pub * gam) for v, gam in zip(values, blindings)
    ]

    a_L: List[Scalar] = []
    a_R: List[Scalar] = []
    for v in v_padded:
        for bit_idx in range(k_bits):
            bit = (v >> bit_idx) & 1
            a_L.append(Scalar(bit))
            a_R.append(Scalar(bit - 1))

    alpha = Scalar.random()
    # A = h_pub * alpha + sum(a_L_i * G_i) + sum(a_R_i * H_i)
    a_pts = [h_pub]
    a_scs = [alpha]
    for i in range(n_bits):
        if a_L[i].value == 1:
            a_pts.append(g_vec[i])
            a_scs.append(Scalar.one())
        if not a_R[i].is_zero():
            a_pts.append(h_vec[i])
            a_scs.append(a_R[i])
    A = Point.multi_scalar_mul(a_pts, a_scs)

    s_L = [Scalar.random() for _ in range(n_bits)]
    s_R = [Scalar.random() for _ in range(n_bits)]
    rho = Scalar.random()
    S = Point.multi_scalar_mul(
        [h_pub] + list(g_vec) + list(h_vec),
        [rho] + s_L + s_R,
    )

    tr = transcript if transcript is not None else Transcript("Quisquis-Bulletproofs")
    tr.append_int(b"bp_k", k_bits)
    tr.append_int(b"bp_m", m)
    tr.append_points(b"bp_V", v_commitments)
    tr.append_point(b"bp_A", A)
    tr.append_point(b"bp_S", S)
    y = tr.challenge_scalar(b"bp_y")
    z = tr.challenge_scalar(b"bp_z")

    y_pows: List[Scalar] = [Scalar.one()]
    for _ in range(1, n_bits):
        y_pows.append(y_pows[-1] * y)

    z_pows: List[Scalar] = [Scalar.one()]
    for _ in range(1, m_pad + 3):
        z_pows.append(z_pows[-1] * z)

    two_pows: List[Scalar] = [Scalar(1 << i) for i in range(k_bits)]

    l_0 = [a_L[i] - z for i in range(n_bits)]
    l_1 = s_L
    r_0: List[Scalar] = []
    r_1: List[Scalar] = []
    for i in range(n_bits):
        j = i // k_bits
        bit_idx = i % k_bits
        r_0.append(y_pows[i] * (a_R[i] + z) + (z_pows[j + 2] * two_pows[bit_idx]))
        r_1.append(y_pows[i] * s_R[i])

    t_1 = _inner_product(l_0, r_1) + _inner_product(l_1, r_0)
    t_2 = _inner_product(l_1, r_1)
    tau_1 = Scalar.random()
    tau_2 = Scalar.random()
    T1 = (g_base * t_1) + (h_pub * tau_1)
    T2 = (g_base * t_2) + (h_pub * tau_2)

    tr.append_point(b"bp_T1", T1)
    tr.append_point(b"bp_T2", T2)
    x = tr.challenge_scalar(b"bp_x")

    l_vec = [l_0[i] + x * l_1[i] for i in range(n_bits)]
    r_vec = [r_0[i] + x * r_1[i] for i in range(n_bits)]
    t_hat = _inner_product(l_vec, r_vec)

    tau_x = (tau_2 * x * x) + (tau_1 * x)
    for j, gam in enumerate(blindings):
        tau_x = tau_x + (z_pows[j + 2] * gam)
    mu = alpha + (rho * x)

    tr.append_scalar(b"bp_tau_x", tau_x)
    tr.append_scalar(b"bp_mu", mu)
    tr.append_scalar(b"bp_t_hat", t_hat)
    w = tr.challenge_scalar(b"bp_w")
    U = g_base * w

    # Inner-Product Argument folding
    y_inv = y.inv()
    y_inv_pows = [Scalar.one()]
    for _ in range(1, n_bits):
        y_inv_pows.append(y_inv_pows[-1] * y_inv)

    g_cur = list(g_vec)
    h_cur = [h_vec[i] * y_inv_pows[i] for i in range(n_bits)]
    a_cur = l_vec
    b_cur = r_vec
    L_list: List[Point] = []
    R_list: List[Point] = []

    n_cur = n_bits
    while n_cur > 1:
        half = n_cur // 2
        a_L_half, a_R_half = a_cur[:half], a_cur[half:]
        b_L_half, b_R_half = b_cur[:half], b_cur[half:]
        g_L, g_R = g_cur[:half], g_cur[half:]
        h_L, h_R = h_cur[:half], h_cur[half:]

        c_L = _inner_product(a_L_half, b_R_half)
        c_R = _inner_product(a_R_half, b_L_half)

        L_k = Point.multi_scalar_mul(g_R + h_L + [U], a_L_half + b_R_half + [c_L])
        R_k = Point.multi_scalar_mul(g_L + h_R + [U], a_R_half + b_L_half + [c_R])
        L_list.append(L_k)
        R_list.append(R_k)

        tr.append_point(b"bp_ipa_L", L_k)
        tr.append_point(b"bp_ipa_R", R_k)
        u_k = tr.challenge_scalar(b"bp_ipa_u")
        u_k_inv = u_k.inv()

        g_cur = [g_L[i] * u_k_inv + g_R[i] * u_k for i in range(half)]
        h_cur = [h_L[i] * u_k + h_R[i] * u_k_inv for i in range(half)]
        a_cur = [a_L_half[i] * u_k + a_R_half[i] * u_k_inv for i in range(half)]
        b_cur = [b_L_half[i] * u_k_inv + b_R_half[i] * u_k for i in range(half)]
        n_cur = half

    return RangeProof(
        k_bits=k_bits,
        m_count=m,
        A=A,
        S=S,
        T1=T1,
        T2=T2,
        tau_x=tau_x,
        mu=mu,
        t_hat=t_hat,
        L_vec=tuple(L_list),
        R_vec=tuple(R_list),
        a_final=a_cur[0],
        b_final=b_cur[0],
    )


def verify_range(
    v_commitments: Sequence[Point],
    proof: RangeProof,
    g_base: Point,
    h_pub: Point,
    transcript: Optional[Transcript] = None,
) -> bool:
    """Verify an aggregated Bulletproofs range proof against Pedersen commitments V_j."""
    m = len(v_commitments)
    if m == 0 or m != proof.m_count:
        return False
    k_bits = proof.k_bits
    if k_bits <= 0 or (k_bits & (k_bits - 1)) != 0:
        return False

    m_pad = _next_pow2(m)
    n_bits = m_pad * k_bits
    rounds = n_bits.bit_length() - 1
    if len(proof.L_vec) != rounds or len(proof.R_vec) != rounds:
        return False

    g_vec, h_vec = _bp_generators(n_bits)

    tr = transcript if transcript is not None else Transcript("Quisquis-Bulletproofs")
    tr.append_int(b"bp_k", k_bits)
    tr.append_int(b"bp_m", m)
    tr.append_points(b"bp_V", v_commitments)
    tr.append_point(b"bp_A", proof.A)
    tr.append_point(b"bp_S", proof.S)
    y = tr.challenge_scalar(b"bp_y")
    z = tr.challenge_scalar(b"bp_z")

    tr.append_point(b"bp_T1", proof.T1)
    tr.append_point(b"bp_T2", proof.T2)
    x = tr.challenge_scalar(b"bp_x")

    tr.append_scalar(b"bp_tau_x", proof.tau_x)
    tr.append_scalar(b"bp_mu", proof.mu)
    tr.append_scalar(b"bp_t_hat", proof.t_hat)
    w = tr.challenge_scalar(b"bp_w")

    y_pows: List[Scalar] = [Scalar.one()]
    for _ in range(1, n_bits):
        y_pows.append(y_pows[-1] * y)

    z_pows: List[Scalar] = [Scalar.one()]
    for _ in range(1, m_pad + 3):
        z_pows.append(z_pows[-1] * z)

    # Polynomial check: t_hat * G + tau_x * H == delta(y, z) * G + sum z^{j+2} V_j + x T1 + x^2 T2
    sum_y = Scalar.zero()
    for yp in y_pows:
        sum_y = sum_y + yp
    two_sum = Scalar((1 << k_bits) - 1)
    delta_yz = (z - (z * z)) * sum_y
    for j in range(m_pad):
        delta_yz = delta_yz - (z_pows[j + 3] * two_sum)

    lhs = (g_base * proof.t_hat) + (h_pub * proof.tau_x)
    rhs_pts = [g_base, proof.T1, proof.T2] + list(v_commitments)
    rhs_scs = [delta_yz, x, x * x] + [z_pows[j + 2] for j in range(m)]
    if lhs != Point.multi_scalar_mul(rhs_pts, rhs_scs):
        return False

    # IPA challenges u_k
    u_list: List[Scalar] = []
    u_inv_list: List[Scalar] = []
    for L_k, R_k in zip(proof.L_vec, proof.R_vec):
        tr.append_point(b"bp_ipa_L", L_k)
        tr.append_point(b"bp_ipa_R", R_k)
        u_k = tr.challenge_scalar(b"bp_ipa_u")
        u_list.append(u_k)
        u_inv_list.append(u_k.inv())

    # Compute s_vec in O(n_bits) via binary tree expansion
    s_vec = [Scalar.one()]
    for u_k, u_inv_k in zip(u_list, u_inv_list):
        next_s: List[Scalar] = []
        for val in s_vec:
            next_s.append(val * u_inv_k)
        for val in s_vec:
            next_s.append(val * u_k)
        # Wait: bit-0 (most significant round) splits first half (u_inv) vs second half (u)
        # Re-order cleanly below via bit-masking per index
        s_vec = next_s

    # Recompute exact bit-indexed s_vec to match recursive half-splitting:
    s_exact: List[Scalar] = []
    for i in range(n_bits):
        prod = Scalar.one()
        for r_idx in range(rounds):
            bit = (i >> (rounds - 1 - r_idx)) & 1
            prod = prod * (u_list[r_idx] if bit else u_inv_list[r_idx])
        s_exact.append(prod)

    y_inv = y.inv()
    y_inv_pows = [Scalar.one()]
    for _ in range(1, n_bits):
        y_inv_pows.append(y_inv_pows[-1] * y_inv)
    two_pows = [Scalar(1 << i) for i in range(k_bits)]

    g_scalars = [(proof.a_final * s_exact[i]) + z for i in range(n_bits)]
    h_scalars: List[Scalar] = []
    for i in range(n_bits):
        j = i // k_bits
        bit_idx = i % k_bits
        s_inv_i = s_exact[n_bits - 1 - i]  # s_i^{-1} == s_{n_bits - 1 - i}!
        term = (proof.b_final * s_inv_i - z_pows[j + 2] * two_pows[bit_idx]) * y_inv_pows[i] - z
        h_scalars.append(term)

    all_pts = (
        list(g_vec)
        + list(h_vec)
        + [g_base, h_pub, proof.A, proof.S]
        + list(proof.L_vec)
        + list(proof.R_vec)
    )
    all_scs = (
        g_scalars
        + h_scalars
        + [
            ((proof.a_final * proof.b_final) - proof.t_hat) * w,
            proof.mu,
            -Scalar.one(),
            -x,
        ]
        + [-(u_k * u_k) for u_k in u_list]
        + [-(u_inv * u_inv) for u_inv in u_inv_list]
    )
    return Point.multi_scalar_mul(all_pts, all_scs).is_identity()
