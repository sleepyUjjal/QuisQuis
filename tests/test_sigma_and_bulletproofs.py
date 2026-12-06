"""Tests for Sigma sub-protocols and Bulletproofs range proofs."""

import unittest

from qq.account import create_delta, gen_account, update_account
from qq.crypto.commitment import ElGamalCommitment
from qq.crypto.group import Point, Scalar, hash_to_point
from qq.proofs.bulletproofs import prove_range, verify_range
from qq.proofs.sigma_com import prove_sigma_com, verify_sigma_com
from qq.proofs.sigma_com_sk import prove_sigma_com_sk, verify_sigma_com_sk
from qq.proofs.sigma_vu import prove_sigma_vu, verify_sigma_vu
from qq.proofs.sigma_zero import prove_sigma_zero, verify_sigma_zero
from qq.upk import KeyPair


class TestSigmaAndBulletproofs(unittest.TestCase):
    def setUp(self) -> None:
        self.g_base = Point.generator()
        self.h_pub = hash_to_point("Quisquis/TestGlobalH")

    def test_sigma_vu_valid_and_tampered(self) -> None:
        kp = KeyPair.generate(g_base=self.g_base)
        pk_prime, w = kp.pk.update()
        proof = prove_sigma_vu(kp.pk, pk_prime, w)
        self.assertTrue(verify_sigma_vu(kp.pk, pk_prime, proof))
        bad_pk, _ = kp.pk.update()
        self.assertFalse(verify_sigma_vu(kp.pk, bad_pk, proof))

    def test_sigma_zero_valid_and_nonzero_rejected(self) -> None:
        acct, _ = gen_account(100, g_base=self.g_base)
        rho = Scalar.random()
        # Same pk, zero delta re-randomization
        acct_zero, _, _ = update_account(
            acct, delta_v=0, tau=Scalar.one(), rho=rho, g_base=self.g_base
        )
        proof = prove_sigma_zero(acct, acct_zero, rho)
        self.assertTrue(verify_sigma_zero(acct, acct_zero, proof))

        # Non-zero delta must fail verification
        acct_nonzero, _, _ = update_account(
            acct, delta_v=5, tau=Scalar.one(), rho=rho, g_base=self.g_base
        )
        self.assertFalse(verify_sigma_zero(acct, acct_nonzero, proof))

    def test_sigma_com_valid_and_unbalanced_rejected(self) -> None:
        accts = [gen_account(50, g_base=self.g_base)[0] for _ in range(4)]
        deltas = [-30, 15, 10, 0]  # fee = 5
        acct_delta, acct_eps, r_vec = create_delta(
            accts, deltas, g_base=self.g_base, h_pub=self.h_pub
        )
        proof = prove_sigma_com(acct_delta, acct_eps, deltas, r_vec, g_base=self.g_base)
        self.assertTrue(
            verify_sigma_com(acct_delta, acct_eps, proof, self.g_base, self.h_pub, fee=5)
        )
        self.assertFalse(
            verify_sigma_com(acct_delta, acct_eps, proof, self.g_base, self.h_pub, fee=0)
        )

    def test_sigma_com_sk_valid_and_wrong_balance_rejected(self) -> None:
        acct_s, sk_s = gen_account(80, g_base=self.g_base)
        r_eps = Scalar.random()
        com_eps, _ = ElGamalCommitment.commit(
            self.g_base, self.h_pub, 80, r_eps, g_base=self.g_base
        )
        from qq.account import Account
        from qq.upk import PublicKey

        acct_eps = Account(PublicKey(self.g_base, self.h_pub), com_eps)
        proof = prove_sigma_com_sk(
            acct_s, acct_eps, 80, sk_s, r_eps, g_base=self.g_base, h_pub=self.h_pub
        )
        self.assertTrue(
            verify_sigma_com_sk(acct_s, acct_eps, proof, self.g_base, self.h_pub)
        )

        # Wrong committed value in acct_eps must fail
        com_bad, _ = ElGamalCommitment.commit(
            self.g_base, self.h_pub, 81, r_eps, g_base=self.g_base
        )
        acct_bad = Account(PublicKey(self.g_base, self.h_pub), com_bad)
        self.assertFalse(
            verify_sigma_com_sk(acct_s, acct_bad, proof, self.g_base, self.h_pub)
        )

    def test_bulletproofs_single_and_batched(self) -> None:
        # Single value (m=1) and non-power-of-two batch (m=3)
        for vals in ([0], [42], [123456, 0, (1 << 32) - 1]):
            blindings = [Scalar.random() for _ in vals]
            v_coms = [
                (self.g_base * Scalar(v)) + (self.h_pub * gam)
                for v, gam in zip(vals, blindings)
            ]
            proof = prove_range(vals, blindings, self.g_base, self.h_pub, k_bits=32)
            self.assertTrue(verify_range(v_coms, proof, self.g_base, self.h_pub))

            # Tamper first commitment
            bad_coms = list(v_coms)
            bad_coms[0] = bad_coms[0] + self.g_base
            self.assertFalse(verify_range(bad_coms, proof, self.g_base, self.h_pub))

        # Out-of-range rejected by prover
        with self.assertRaises(ValueError):
            prove_range([-1], [Scalar.random()], self.g_base, self.h_pub, k_bits=32)
        with self.assertRaises(ValueError):
            prove_range([1 << 32], [Scalar.random()], self.g_base, self.h_pub, k_bits=32)


if __name__ == "__main__":
    unittest.main()
