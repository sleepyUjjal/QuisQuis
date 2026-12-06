"""Sigma_zero: NIZK proof of zero balance change for decoy accounts (Appendix B.3)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from qq.account import Account
from qq.crypto.group import Scalar
from qq.crypto.transcript import Transcript
from qq.proofs.sigma_vu import SigmaVUProof, prove_sigma_vu, verify_sigma_vu
from qq.upk import PublicKey


@dataclass(frozen=True)
class SigmaZeroProof:
    """Proof that acct_out is a zero-delta re-randomization of acct_in (com_2 = com_1 * pk^r)."""

    vu_proof: SigmaVUProof

    def to_bytes(self) -> bytes:
        return self.vu_proof.to_bytes()


def prove_sigma_zero(
    acct_in: Account,
    acct_out: Account,
    r: Scalar,
    transcript: Optional[Transcript] = None,
) -> SigmaZeroProof:
    """Prove VerifyUpdateAcct(acct_in, acct_out, 0; 1, r) == 1."""
    if acct_in.pk != acct_out.pk:
        raise ValueError("Sigma_zero requires matching public keys on acct_in and acct_out")
    diff_com = acct_out.com - acct_in.com
    diff_as_pk = PublicKey(diff_com.c, diff_com.d)
    tr = transcript if transcript is not None else Transcript("Quisquis-SigmaZero")
    tr.append_bytes(b"sigma_zero_in", acct_in.to_bytes())
    tr.append_bytes(b"sigma_zero_out", acct_out.to_bytes())
    vu = prove_sigma_vu(acct_in.pk, diff_as_pk, r, transcript=tr)
    return SigmaZeroProof(vu_proof=vu)


def verify_sigma_zero(
    acct_in: Account,
    acct_out: Account,
    proof: SigmaZeroProof,
    transcript: Optional[Transcript] = None,
) -> bool:
    """Verify Sigma_zero proof for decoy account invariance."""
    if acct_in.pk != acct_out.pk:
        return False
    diff_com = acct_out.com - acct_in.com
    diff_as_pk = PublicKey(diff_com.c, diff_com.d)
    tr = transcript if transcript is not None else Transcript("Quisquis-SigmaZero")
    tr.append_bytes(b"sigma_zero_in", acct_in.to_bytes())
    tr.append_bytes(b"sigma_zero_out", acct_out.to_bytes())
    return verify_sigma_vu(acct_in.pk, diff_as_pk, proof.vu_proof, transcript=tr)
