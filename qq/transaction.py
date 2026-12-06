"""Quisquis Transaction creation and verification (Sections 5.2, 5.2.5, 6.2)."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from qq.account import (
    Account,
    create_delta,
    update_account,
    update_delta,
    verify_ud,
)
from qq.crypto.commitment import ElGamalCommitment
from qq.crypto.group import Point, Scalar, hash_to_point
from qq.crypto.transcript import Transcript
from qq.proofs.bulletproofs import DEFAULT_RANGE_BITS, RangeProof, prove_range, verify_range
from qq.proofs.shuffle import ShuffleProof, prove_shuffle, verify_shuffle
from qq.proofs.sigma_com import SigmaComProof, prove_sigma_com, verify_sigma_com
from qq.proofs.sigma_com_sk import (
    SigmaComSKProof,
    prove_sigma_com_sk,
    verify_sigma_com_sk,
)
from qq.proofs.sigma_zero import SigmaZeroProof, prove_sigma_zero, verify_sigma_zero
from qq.upk import PublicKey


@dataclass(frozen=True)
class SystemParameters:
    """Publicly verifiable Quisquis parameters (no trusted setup)."""

    g_base: Point
    h_pub: Point
    k_bits: int = DEFAULT_RANGE_BITS

    @property
    def max_value(self) -> int:
        return (1 << self.k_bits) - 1

    @classmethod
    def default(cls, k_bits: int = DEFAULT_RANGE_BITS) -> "SystemParameters":
        return cls(
            g_base=Point.generator(),
            h_pub=hash_to_point("Quisquis/GlobalH"),
            k_bits=k_bits,
        )


@dataclass(frozen=True)
class TransactionProof:
    """Complete NIZK proof Sigma = Sigma_1 ^ Sigma_2 ^ Sigma_3 for a Quisquis transaction."""

    t_participants: int
    inputs_prime: tuple[Account, ...]
    outputs_prime: tuple[Account, ...]
    acct_delta: tuple[Account, ...]
    acct_epsilon: tuple[Account, ...]
    sender_bal_epsilon: Account
    sigma_1: ShuffleProof
    sigma_com: SigmaComProof
    sigma_zero: tuple[SigmaZeroProof, ...]
    sigma_com_sk: SigmaComSKProof
    sigma_range: RangeProof
    sigma_3: ShuffleProof

    def to_bytes(self) -> bytes:
        parts = [
            self.t_participants.to_bytes(4, "little"),
            b"".join(a.to_bytes() for a in self.inputs_prime),
            b"".join(a.to_bytes() for a in self.outputs_prime),
            b"".join(a.to_bytes() for a in self.acct_delta),
            b"".join(a.to_bytes() for a in self.acct_epsilon),
            self.sender_bal_epsilon.to_bytes(),
            self.sigma_1.to_bytes(),
            self.sigma_com.to_bytes(),
            b"".join(sz.to_bytes() for sz in self.sigma_zero),
            self.sigma_com_sk.to_bytes(),
            self.sigma_range.to_bytes(),
            self.sigma_3.to_bytes(),
        ]
        return b"".join(parts)


@dataclass(frozen=True)
class Transaction:
    """Quisquis wealth-redistribution transaction: tx = (inputs, outputs, fee, proof)."""

    inputs: tuple[Account, ...]
    outputs: tuple[Account, ...]
    fee: int
    proof: TransactionProof

    def tx_id(self) -> str:
        h = hashlib.sha256()
        for acct in self.inputs:
            h.update(acct.to_bytes())
        for acct in self.outputs:
            h.update(acct.to_bytes())
        h.update(self.fee.to_bytes(8, "little"))
        h.update(self.proof.to_bytes())
        return h.hexdigest()

    def byte_size(self) -> int:
        return (
            sum(len(a.to_bytes()) for a in self.inputs)
            + sum(len(a.to_bytes()) for a in self.outputs)
            + 8
            + len(self.proof.to_bytes())
        )


def _init_tx_transcript(
    inputs: Sequence[Account],
    outputs: Sequence[Account],
    fee: int,
    t_participants: int,
    inputs_prime: Sequence[Account],
    outputs_prime: Sequence[Account],
    acct_delta: Sequence[Account],
    acct_epsilon: Sequence[Account],
    sender_bal_epsilon: Account,
) -> Transcript:
    tr = Transcript("Quisquis-Transaction-v1")
    tr.append_int(b"tx_fee", fee)
    tr.append_int(b"tx_t", t_participants)
    tr.append_int(b"tx_n", len(inputs))
    for acct in inputs:
        tr.append_bytes(b"tx_in", acct.to_bytes())
    for acct in outputs:
        tr.append_bytes(b"tx_out", acct.to_bytes())
    for acct in inputs_prime:
        tr.append_bytes(b"tx_inp", acct.to_bytes())
    for acct in outputs_prime:
        tr.append_bytes(b"tx_outp", acct.to_bytes())
    for acct in acct_delta:
        tr.append_bytes(b"tx_ad", acct.to_bytes())
    for acct in acct_epsilon:
        tr.append_bytes(b"tx_ae", acct.to_bytes())
    tr.append_bytes(b"tx_sbal", sender_bal_epsilon.to_bytes())
    return tr


def create_transaction(
    sender_acct: Account,
    sender_sk: Scalar,
    sender_balance: int,
    recipients: Sequence[Tuple[Account, int]],
    decoys: Sequence[Account],
    fee: int = 0,
    params: Optional[SystemParameters] = None,
) -> Transaction:
    """Create a complete Quisquis transaction with two-stage shuffles and Bulletproofs."""
    if params is None:
        params = SystemParameters.default()
    if fee < 0 or fee > params.max_value:
        raise ValueError(f"Invalid fee: {fee}")
    if not sender_acct.verify_account(
        sender_sk, sender_balance, max_val=params.max_value, g_base=params.g_base
    ):
        raise ValueError("Sender secret key or balance does not match sender_acct")

    total_to_recipients = 0
    for _, amt in recipients:
        if amt <= 0 or amt > params.max_value:
            raise ValueError(f"Recipient amount {amt} must be in [1, {params.max_value}]")
        total_to_recipients += amt

    total_out = total_to_recipients + fee
    if total_out > sender_balance:
        raise ValueError(
            f"Insufficient sender funds: balance={sender_balance}, required={total_out}"
        )
    rem_balance = sender_balance - total_out
    if rem_balance > params.max_value:
        raise ValueError("Remaining balance exceeds max_value")

    # Gather tagged participants + decoys and enforce uniqueness
    tagged: List[Tuple[Account, str, int]] = [(sender_acct, "sender", -total_out)]
    for r_acct, amt in recipients:
        tagged.append((r_acct, "recipient", amt))
    for d_acct in decoys:
        tagged.append((d_acct, "decoy", 0))

    if len({item[0].to_bytes() for item in tagged}) != len(tagged):
        raise ValueError("Duplicate accounts in transaction inputs")
    if len(tagged) < 2:
        raise ValueError("Transaction requires at least 2 accounts in inputs")

    # Canonical lexicographical ordering of tx.inputs
    tagged.sort(key=lambda item: item[0].to_bytes())
    inputs = tuple(item[0] for item in tagged)
    n = len(inputs)

    sender_idx = next(i for i, item in enumerate(tagged) if item[1] == "sender")
    recipient_indices = [i for i, item in enumerate(tagged) if item[1] == "recipient"]
    decoy_indices = [i for i, item in enumerate(tagged) if item[1] == "decoy"]
    t_participants = 1 + len(recipient_indices)

    # Stage 1 permutation: align sender at 0, recipients at 1..t-1, decoys at t..n-1
    perm_1 = [sender_idx] + recipient_indices + decoy_indices
    v_prime = [tagged[idx][2] for idx in perm_1]

    taus_1 = [Scalar.random(non_zero=True) for _ in range(n)]
    rho_1 = Scalar.random()
    inputs_prime = tuple(
        update_account(
            inputs[perm_1[i]],
            delta_v=0,
            tau=taus_1[i],
            rho=rho_1,
            g_base=params.g_base,
        )[0]
        for i in range(n)
    )

    # Create deltas and update outputs_prime
    acct_delta_list, acct_epsilon_list, r_vec = create_delta(
        inputs_prime, v_prime, g_base=params.g_base, h_pub=params.h_pub
    )
    acct_delta = tuple(acct_delta_list)
    acct_epsilon = tuple(acct_epsilon_list)
    outputs_prime = tuple(update_delta(inputs_prime, acct_delta))

    # Sender's remaining balance under global public key (g, h)
    r_bal = Scalar.random()
    com_bal, _ = ElGamalCommitment.commit(
        params.g_base, params.h_pub, rem_balance, r_bal, g_base=params.g_base
    )
    sender_bal_epsilon = Account(PublicKey(params.g_base, params.h_pub), com_bal)

    # Stage 2 random permutation + update, sorted into canonical lexicographical order
    perm_2_raw = list(range(n))
    random.SystemRandom().shuffle(perm_2_raw)
    taus_2_raw = [Scalar.random(non_zero=True) for _ in range(n)]
    rho_2 = Scalar.random()
    raw_entries = []
    for k in range(n):
        src_idx = perm_2_raw[k]
        out_acct, _, _ = update_account(
            outputs_prime[src_idx],
            delta_v=0,
            tau=taus_2_raw[k],
            rho=rho_2,
            g_base=params.g_base,
        )
        raw_entries.append((out_acct, src_idx, taus_2_raw[k]))

    raw_entries.sort(key=lambda entry: entry[0].to_bytes())
    outputs = tuple(entry[0] for entry in raw_entries)
    perm_2 = [entry[1] for entry in raw_entries]
    taus_2 = [entry[2] for entry in raw_entries]

    # Bind entire transaction statement and generate Sigma = Sigma_1 ^ Sigma_2 ^ Sigma_3
    tr = _init_tx_transcript(
        inputs,
        outputs,
        fee,
        t_participants,
        inputs_prime,
        outputs_prime,
        acct_delta,
        acct_epsilon,
        sender_bal_epsilon,
    )

    sigma_1 = prove_shuffle(inputs, inputs_prime, perm_1, taus_1, rho_1, transcript=tr)
    sigma_com = prove_sigma_com(
        acct_delta, acct_epsilon, v_prime, r_vec, g_base=params.g_base, transcript=tr
    )
    sigma_zero = tuple(
        prove_sigma_zero(inputs_prime[i], outputs_prime[i], r_vec[i], transcript=tr)
        for i in range(t_participants, n)
    )
    sigma_com_sk = prove_sigma_com_sk(
        outputs_prime[0],
        sender_bal_epsilon,
        rem_balance,
        sender_sk,
        r_bal,
        g_base=params.g_base,
        h_pub=params.h_pub,
        transcript=tr,
    )
    range_vals = [rem_balance] + v_prime[1:t_participants]
    range_blindings = [r_bal] + r_vec[1:t_participants]
    sigma_range = prove_range(
        range_vals,
        range_blindings,
        params.g_base,
        params.h_pub,
        k_bits=params.k_bits,
        transcript=tr,
    )
    sigma_3 = prove_shuffle(outputs_prime, outputs, perm_2, taus_2, rho_2, transcript=tr)

    proof = TransactionProof(
        t_participants=t_participants,
        inputs_prime=inputs_prime,
        outputs_prime=outputs_prime,
        acct_delta=acct_delta,
        acct_epsilon=acct_epsilon,
        sender_bal_epsilon=sender_bal_epsilon,
        sigma_1=sigma_1,
        sigma_com=sigma_com,
        sigma_zero=sigma_zero,
        sigma_com_sk=sigma_com_sk,
        sigma_range=sigma_range,
        sigma_3=sigma_3,
    )
    return Transaction(inputs=inputs, outputs=outputs, fee=fee, proof=proof)


def verify_transaction(
    tx: Transaction,
    params: Optional[SystemParameters] = None,
) -> bool:
    """Verify a Quisquis transaction (VerifyUD, conservation with fee, Sigma_1 ^ Sigma_2 ^ Sigma_3)."""
    if params is None:
        params = SystemParameters.default()
    if tx.fee < 0 or tx.fee > params.max_value:
        return False

    n = len(tx.inputs)
    proof = tx.proof
    t = proof.t_participants
    if n < 2 or len(tx.outputs) != n or t < 1 or t > n:
        return False
    if (
        len(proof.inputs_prime) != n
        or len(proof.outputs_prime) != n
        or len(proof.acct_delta) != n
        or len(proof.acct_epsilon) != n
        or len(proof.sigma_zero) != (n - t)
    ):
        return False

    # Check strict canonical lexicographical ordering (implies uniqueness)
    in_bytes = [a.to_bytes() for a in tx.inputs]
    out_bytes = [a.to_bytes() for a in tx.outputs]
    if any(in_bytes[i] >= in_bytes[i + 1] for i in range(n - 1)):
        return False
    if any(out_bytes[i] >= out_bytes[i + 1] for i in range(n - 1)):
        return False

    # VerifyUD across all n intermediate accounts
    for i in range(n):
        if not verify_ud(proof.inputs_prime[i], proof.outputs_prime[i], proof.acct_delta[i]):
            return False

    # Verify global-key delta commitments sum to -fee * g with identity c-component
    sum_c = Point.identity()
    sum_d = Point.identity()
    for ae in proof.acct_epsilon:
        if ae.pk.g_i != params.g_base or ae.pk.h_i != params.h_pub:
            return False
        sum_c = sum_c + ae.com.c
        sum_d = sum_d + ae.com.d
    if not sum_c.is_identity():
        return False
    expected_sum_d = -(params.g_base * Scalar(tx.fee)) if tx.fee > 0 else Point.identity()
    if sum_d != expected_sum_d:
        return False

    if (
        proof.sender_bal_epsilon.pk.g_i != params.g_base
        or proof.sender_bal_epsilon.pk.h_i != params.h_pub
    ):
        return False

    tr = _init_tx_transcript(
        tx.inputs,
        tx.outputs,
        tx.fee,
        t,
        proof.inputs_prime,
        proof.outputs_prime,
        proof.acct_delta,
        proof.acct_epsilon,
        proof.sender_bal_epsilon,
    )

    if not verify_shuffle(tx.inputs, proof.inputs_prime, proof.sigma_1, transcript=tr):
        return False
    if not verify_sigma_com(
        proof.acct_delta,
        proof.acct_epsilon,
        proof.sigma_com,
        params.g_base,
        params.h_pub,
        fee=tx.fee,
        transcript=tr,
    ):
        return False
    for idx, sz_proof in enumerate(proof.sigma_zero):
        pos = t + idx
        if not verify_sigma_zero(
            proof.inputs_prime[pos], proof.outputs_prime[pos], sz_proof, transcript=tr
        ):
            return False
    if not verify_sigma_com_sk(
        proof.outputs_prime[0],
        proof.sender_bal_epsilon,
        proof.sigma_com_sk,
        params.g_base,
        params.h_pub,
        transcript=tr,
    ):
        return False

    range_coms = [proof.sender_bal_epsilon.com.d] + [
        ae.com.d for ae in proof.acct_epsilon[1:t]
    ]
    if not verify_range(
        range_coms, proof.sigma_range, params.g_base, params.h_pub, transcript=tr
    ):
        return False

    return verify_shuffle(proof.outputs_prime, tx.outputs, proof.sigma_3, transcript=tr)
