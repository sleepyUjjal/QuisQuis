"""Tests for the five-round Bayer-Groth shuffle argument Sigma_sh."""

import random
import unittest

from qq.account import gen_account, update_account
from qq.crypto.group import Point, Scalar
from qq.proofs.shuffle import prove_shuffle, verify_shuffle


class TestBayerGrothShuffle(unittest.TestCase):
    def test_shuffle_valid_and_tampered(self) -> None:
        g_base = Point.generator()
        n = 4
        inputs = [gen_account(10 * (i + 1), g_base=g_base)[0] for i in range(n)]
        perm = [2, 0, 3, 1]
        taus = [Scalar.random(non_zero=True) for _ in range(n)]
        rho = Scalar.random()

        outputs = [
            update_account(inputs[perm[i]], delta_v=0, tau=taus[i], rho=rho, g_base=g_base)[0]
            for i in range(n)
        ]

        proof = prove_shuffle(inputs, outputs, perm, taus, rho)
        self.assertTrue(verify_shuffle(inputs, outputs, proof))

        # Tamper an output balance -> must fail
        tampered_outputs = list(outputs)
        tampered_outputs[1], _, _ = update_account(
            inputs[perm[1]], delta_v=1, tau=taus[1], rho=rho, g_base=g_base
        )
        self.assertFalse(verify_shuffle(inputs, tampered_outputs, proof))

        # Swap two outputs -> must fail
        swapped_outputs = list(outputs)
        swapped_outputs[0], swapped_outputs[1] = swapped_outputs[1], swapped_outputs[0]
        self.assertFalse(verify_shuffle(inputs, swapped_outputs, proof))

    def test_shuffle_size_8_random_perm(self) -> None:
        g_base = Point.generator()
        n = 8
        inputs = [gen_account(100 + i, g_base=g_base)[0] for i in range(n)]
        perm = list(range(n))
        random.Random(42).shuffle(perm)
        taus = [Scalar.random(non_zero=True) for _ in range(n)]
        rho = Scalar.random()
        outputs = [
            update_account(inputs[perm[i]], delta_v=0, tau=taus[i], rho=rho, g_base=g_base)[0]
            for i in range(n)
        ]
        proof = prove_shuffle(inputs, outputs, perm, taus, rho)
        self.assertTrue(verify_shuffle(inputs, outputs, proof))


if __name__ == "__main__":
    unittest.main()
