"""Updatable Accounts, Section 6.1 auxiliary functions, and CreateAcct/DestroyAcct."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from qq.crypto.commitment import ElGamalCommitment
from qq.crypto.group import Point, Scalar
from qq.crypto.transcript import Transcript
from qq.upk import KeyPair, PublicKey

DEFAULT_MAX_VALUE: int = (1 << 32) - 1


@dataclass(frozen=True)
class Account:
    """Quisquis updatable account: acct = (pk, com), 128 bytes compressed."""

    pk: PublicKey
    com: ElGamalCommitment

    def verify_com(
        self,
        sk: Scalar,
        value: int,
        g_base: Optional[Point] = None,
    ) -> bool:
        """VerifyCom(pk, com, sk, v): check VerifyKP(pk, sk) and d == g^v * c^sk."""
        if g_base is None:
            g_base = Point.generator()
        if not self.pk.verify_key_pair(sk):
            return False
        v_scalar = Scalar(value) if value >= 0 else -Scalar(-value)
        expected_d = (g_base * v_scalar) + (self.com.c * sk)
        return self.com.d == expected_d

    def verify_account(
        self,
        sk: Scalar,
        balance: int,
        max_val: int = DEFAULT_MAX_VALUE,
        g_base: Optional[Point] = None,
    ) -> bool:
        """VerifyAcct(acct, (sk, bl)): check balance in V and VerifyCom == 1."""
        if balance < 0 or balance > max_val:
            return False
        return self.verify_com(sk, balance, g_base=g_base)

    def to_bytes(self) -> bytes:
        return self.pk.to_bytes() + self.com.to_bytes()

    @classmethod
    def from_bytes(cls, data: bytes) -> "Account":
        if len(data) != 128:
            raise ValueError(f"Expected 128 bytes for Account, got {len(data)}")
        return cls(
            pk=PublicKey.from_bytes(data[:64]),
            com=ElGamalCommitment.from_bytes(data[64:]),
        )


def gen_account(
    balance: int = 0,
    max_val: int = DEFAULT_MAX_VALUE,
    g_base: Optional[Point] = None,
) -> Tuple[Account, Scalar]:
    """GenAcct(1^kappa, bl): create a fresh account with committed balance bl in V."""
    if balance < 0 or balance > max_val:
        raise ValueError(f"Initial balance {balance} outside [0, {max_val}]")
    if g_base is None:
        g_base = Point.generator()
    kp = KeyPair.generate(g_base=g_base)
    com, _ = ElGamalCommitment.commit(kp.pk.g_i, kp.pk.h_i, balance, g_base=g_base)
    return Account(pk=kp.pk, com=com), kp.sk


def update_account(
    acct: Account,
    delta_v: int = 0,
    tau: Optional[Scalar] = None,
    rho: Optional[Scalar] = None,
    g_base: Optional[Point] = None,
) -> Tuple[Account, Scalar, Scalar]:
    """UpdateAcct(acct, delta_v; tau, rho): update pk by tau and shift commitment by rho, delta_v."""
    if g_base is None:
        g_base = Point.generator()
    if tau is None:
        tau = Scalar.random(non_zero=True)
    if rho is None:
        rho = Scalar.random()

    pk_prime, _ = acct.pk.update(tau)
    c_new = acct.com.c + (acct.pk.g_i * rho)
    d_new = acct.com.d + (acct.pk.h_i * rho)
    if delta_v != 0:
        dv_scalar = Scalar(delta_v) if delta_v > 0 else -Scalar(-delta_v)
        d_new = d_new + (g_base * dv_scalar)
    return Account(pk=pk_prime, com=ElGamalCommitment(c_new, d_new)), tau, rho


def verify_update_acct(
    acct_primes: Sequence[Account],
    accts: Sequence[Account],
    deltas: Sequence[int],
    taus: Sequence[Scalar],
    rho: Scalar,
    max_val: int = DEFAULT_MAX_VALUE,
    g_base: Optional[Point] = None,
) -> bool:
    """VerifyUpdateAcct({acct'_i, acct_i, v_i}; taus, rho) from Section 4.1."""
    if not (len(acct_primes) == len(accts) == len(deltas) == len(taus)):
        return False
    for ap, a, v, t in zip(acct_primes, accts, deltas, taus):
        if abs(v) > max_val:
            return False
        expected, _, _ = update_account(a, delta_v=v, tau=t, rho=rho, g_base=g_base)
        if expected != ap:
            return False
    return True


def create_delta(
    accounts: Sequence[Account],
    deltas: Sequence[int],
    g_base: Optional[Point] = None,
    h_pub: Optional[Point] = None,
) -> Tuple[List[Account], List[Account], List[Scalar]]:
    """CreateDelta({acct_i}, {v_i}) from Section 6.1.

    Samples r_0..r_{n-2} <- F_p and sets r_{n-1} = -sum(r_0..r_{n-2}) so that
    prod_i com_{epsilon, i} commits to (sum v_i) with zero net randomness.
    """
    n = len(accounts)
    if n == 0 or len(deltas) != n:
        raise ValueError("accounts and deltas must be non-empty and equal length")
    if g_base is None:
        g_base = Point.generator()
    if h_pub is None:
        raise ValueError("h_pub global key must be provided")

    r_vec: List[Scalar] = [Scalar.random() for _ in range(n - 1)]
    r_sum = Scalar.zero()
    for r in r_vec:
        r_sum = r_sum + r
    r_vec.append(-r_sum)

    acct_delta: List[Account] = []
    acct_epsilon: List[Account] = []
    global_pk = PublicKey(g_base, h_pub)

    for acct, v, r in zip(accounts, deltas, r_vec):
        dv_scalar = Scalar(v) if v >= 0 else -Scalar(-v)
        com_d, _ = ElGamalCommitment.commit(acct.pk.g_i, acct.pk.h_i, dv_scalar, r, g_base=g_base)
        com_e, _ = ElGamalCommitment.commit(g_base, h_pub, dv_scalar, r, g_base=g_base)
        acct_delta.append(Account(pk=acct.pk, com=com_d))
        acct_epsilon.append(Account(pk=global_pk, com=com_e))

    return acct_delta, acct_epsilon, r_vec


def verify_delta(
    acct_delta: Sequence[Account],
    acct_epsilon: Sequence[Account],
    deltas: Sequence[int],
    r_vec: Sequence[Scalar],
    g_base: Optional[Point] = None,
    h_pub: Optional[Point] = None,
    fee: int = 0,
) -> bool:
    """VerifyDelta from Section 6.1 (extended with optional public mining fee)."""
    n = len(acct_delta)
    if n == 0 or not (len(acct_epsilon) == len(deltas) == len(r_vec) == n):
        return False
    if g_base is None:
        g_base = Point.generator()
    if h_pub is None:
        return False

    sum_c = Point.identity()
    sum_d = Point.identity()
    for ad, ae, v, r in zip(acct_delta, acct_epsilon, deltas, r_vec):
        if ae.pk.g_i != g_base or ae.pk.h_i != h_pub:
            return False
        dv_scalar = Scalar(v) if v >= 0 else -Scalar(-v)
        exp_d, _ = ElGamalCommitment.commit(ad.pk.g_i, ad.pk.h_i, dv_scalar, r, g_base=g_base)
        exp_e, _ = ElGamalCommitment.commit(g_base, h_pub, dv_scalar, r, g_base=g_base)
        if ad.com != exp_d or ae.com != exp_e:
            return False
        sum_c = sum_c + ae.com.c
        sum_d = sum_d + ae.com.d

    if not sum_c.is_identity():
        return False
    expected_d = -(g_base * Scalar(fee)) if fee > 0 else Point.identity()
    return sum_d == expected_d


def verify_non_negative(
    acct: Account,
    v: int,
    r: Scalar,
    g_base: Point,
    h_pub: Point,
    max_val: int = DEFAULT_MAX_VALUE,
) -> bool:
    """VerifyNonNegative(acct, v, r) from Section 6.1."""
    if v < 0 or v > max_val:
        return False
    if acct.pk.g_i != g_base or acct.pk.h_i != h_pub:
        return False
    expected_com, _ = ElGamalCommitment.commit(g_base, h_pub, v, r, g_base=g_base)
    return acct.com == expected_com


def update_delta(
    accounts: Sequence[Account],
    acct_delta: Sequence[Account],
) -> List[Account]:
    """UpdateDelta({acct_i}, {acct_{delta, i}}) from Section 6.1."""
    if len(accounts) != len(acct_delta):
        raise ValueError("accounts and acct_delta must have equal length")
    out: List[Account] = []
    for acct, ad in zip(accounts, acct_delta):
        if acct.pk != ad.pk:
            raise ValueError("Public keys in UpdateDelta must match")
        out.append(Account(pk=acct.pk, com=acct.com + ad.com))
    return out


def verify_ud(acct: Account, acct_prime: Account, acct_delta: Account) -> bool:
    """VerifyUD(acct, acct', acct_delta): check pk == pk' == pk_delta and com' == com * com_delta."""
    if acct.pk != acct_prime.pk or acct.pk != acct_delta.pk:
        return False
    return acct_prime.com == (acct.com + acct_delta.com)


@dataclass(frozen=True)
class CreateAcctProof:
    """NIZK proof that a newly created account has committed balance 0."""

    a_c: Point
    a_d: Point
    z_r: Scalar


def create_acct(
    recipient_pk: PublicKey,
    g_base: Optional[Point] = None,
) -> Tuple[Account, CreateAcctProof]:
    """CreateAcct(pk) from Section 5.2.4: create a zero-balance account from a long-term key."""
    pk_prime, _ = recipient_pk.update()
    r = Scalar.random()
    com, _ = ElGamalCommitment.commit(pk_prime.g_i, pk_prime.h_i, 0, r, g_base=g_base)
    acct = Account(pk=pk_prime, com=com)

    # Schnorr proof of knowledge of r such that com == (g_i^r, h_i^r)
    k = Scalar.random()
    a_c = pk_prime.g_i * k
    a_d = pk_prime.h_i * k
    tr = Transcript("Quisquis-CreateAcct")
    tr.append_bytes(b"acct", acct.to_bytes())
    tr.append_point(b"a_c", a_c)
    tr.append_point(b"a_d", a_d)
    chal = tr.challenge_scalar(b"c")
    z_r = chal * r + k
    return acct, CreateAcctProof(a_c=a_c, a_d=a_d, z_r=z_r)


def verify_create_acct(acct: Account, proof: CreateAcctProof) -> bool:
    """Verify a CreateAcct zero-balance account creation proof."""
    if acct.pk.g_i.is_identity():
        return False
    tr = Transcript("Quisquis-CreateAcct")
    tr.append_bytes(b"acct", acct.to_bytes())
    tr.append_point(b"a_c", proof.a_c)
    tr.append_point(b"a_d", proof.a_d)
    chal = tr.challenge_scalar(b"c")
    ok_c = (acct.pk.g_i * proof.z_r) == (acct.com.c * chal + proof.a_c)
    ok_d = (acct.pk.h_i * proof.z_r) == (acct.com.d * chal + proof.a_d)
    return ok_c and ok_d


@dataclass(frozen=True)
class DestroyAcctProof:
    """NIZK proof that an account holds balance 0 and can be pruned from the UTXO set."""

    e_h: Point
    e_d: Point
    z_sk: Scalar


def destroy_acct(sk: Scalar, acct: Account) -> DestroyAcctProof:
    """DestroyAcct(sk, acct) from Section 5.2.4: prove VerifyAcct(acct, (sk, 0)) == 1."""
    if not acct.verify_account(sk, 0):
        raise ValueError("Cannot destroy account with non-zero balance or wrong secret key")
    k = Scalar.random()
    e_h = acct.pk.g_i * k
    e_d = acct.com.c * k
    tr = Transcript("Quisquis-DestroyAcct")
    tr.append_bytes(b"acct", acct.to_bytes())
    tr.append_point(b"e_h", e_h)
    tr.append_point(b"e_d", e_d)
    chal = tr.challenge_scalar(b"c")
    z_sk = chal * sk + k
    return DestroyAcctProof(e_h=e_h, e_d=e_d, z_sk=z_sk)


def verify_destroy_acct(acct: Account, proof: DestroyAcctProof) -> bool:
    """Verify a DestroyAcct zero-balance pruning proof."""
    if acct.pk.g_i.is_identity():
        return False
    tr = Transcript("Quisquis-DestroyAcct")
    tr.append_bytes(b"acct", acct.to_bytes())
    tr.append_point(b"e_h", proof.e_h)
    tr.append_point(b"e_d", proof.e_d)
    chal = tr.challenge_scalar(b"c")
    ok_kp = (acct.pk.g_i * proof.z_sk) == (acct.pk.h_i * chal + proof.e_h)
    ok_bal = (acct.com.c * proof.z_sk) == (acct.com.d * chal + proof.e_d)
    return ok_kp and ok_bal
