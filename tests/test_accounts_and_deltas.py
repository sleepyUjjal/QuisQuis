"""Tests for Updatable Accounts, Section 6.1 auxiliary functions, and Create/DestroyAcct."""

import unittest

from qq.account import (
    Account,
    create_acct,
    create_delta,
    destroy_acct,
    gen_account,
    update_account,
    update_delta,
    verify_create_acct,
    verify_delta,
    verify_destroy_acct,
    verify_non_negative,
    verify_ud,
    verify_update_acct,
)
from qq.crypto.group import Point, Scalar, hash_to_point


class TestAccountsAndDeltas(unittest.TestCase):
    def setUp(self) -> None:
        self.g_base = Point.generator()
        self.h_pub = hash_to_point("Quisquis/TestGlobalH")

    def test_account_generation_and_public_update(self) -> None:
        acct, sk = gen_account(250, g_base=self.g_base)
        self.assertEqual(len(acct.to_bytes()), 128)
        self.assertEqual(Account.from_bytes(acct.to_bytes()), acct)
        self.assertTrue(acct.verify_account(sk, 250, g_base=self.g_base))
        self.assertFalse(acct.verify_account(sk, 251, g_base=self.g_base))

        # Third-party public update without knowledge of sk
        updated, tau, rho = update_account(acct, delta_v=-40, g_base=self.g_base)
        self.assertTrue(updated.verify_account(sk, 210, g_base=self.g_base))
        self.assertTrue(
            verify_update_acct([updated], [acct], [-40], [tau], rho, g_base=self.g_base)
        )
        self.assertFalse(
            verify_update_acct([updated], [acct], [-39], [tau], rho, g_base=self.g_base)
        )

    def test_create_update_verify_delta_with_fee(self) -> None:
        accts = [gen_account(100, g_base=self.g_base)[0] for _ in range(4)]
        deltas = [-35, 20, 10, 0]  # sum = -5 (fee = 5)
        acct_delta, acct_eps, r_vec = create_delta(
            accts, deltas, g_base=self.g_base, h_pub=self.h_pub
        )
        self.assertTrue(
            verify_delta(
                acct_delta,
                acct_eps,
                deltas,
                r_vec,
                g_base=self.g_base,
                h_pub=self.h_pub,
                fee=5,
            )
        )
        self.assertFalse(
            verify_delta(
                acct_delta,
                acct_eps,
                deltas,
                r_vec,
                g_base=self.g_base,
                h_pub=self.h_pub,
                fee=0,
            )
        )
        self.assertTrue(
            verify_non_negative(acct_eps[1], 20, r_vec[1], self.g_base, self.h_pub)
        )
        self.assertFalse(
            verify_non_negative(acct_eps[0], -35, r_vec[0], self.g_base, self.h_pub)
        )

        updated = update_delta(accts, acct_delta)
        for a_in, a_out, ad in zip(accts, updated, acct_delta):
            self.assertTrue(verify_ud(a_in, a_out, ad))

    def test_create_and_destroy_account_proofs(self) -> None:
        acct_zero, sk_zero = gen_account(0, g_base=self.g_base)
        new_acct, c_proof = create_acct(acct_zero.pk, g_base=self.g_base)
        self.assertTrue(verify_create_acct(new_acct, c_proof))
        # Tamper account commitment
        bad_acct, _ = gen_account(5, g_base=self.g_base)
        self.assertFalse(verify_create_acct(bad_acct, c_proof))

        d_proof = destroy_acct(sk_zero, acct_zero)
        self.assertTrue(verify_destroy_acct(acct_zero, d_proof))
        self.assertFalse(verify_destroy_acct(bad_acct, d_proof))
        with self.assertRaises(ValueError):
            destroy_acct(sk_zero, bad_acct)


if __name__ == "__main__":
    unittest.main()
