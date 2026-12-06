"""Tests for prime-order Ed25519 group, commitments, transcript, and UPK."""

import unittest

from qq.crypto.commitment import ElGamalCommitment, ExtendedPedersenKey
from qq.crypto.group import GROUP_ORDER, Point, Scalar, hash_to_point
from qq.crypto.transcript import Transcript
from qq.upk import KeyPair, PublicKey, verify_key_pair, verify_update


class TestGroupAndCommitments(unittest.TestCase):
    def test_scalar_arithmetic_and_serialization(self) -> None:
        a = Scalar.random(non_zero=True)
        b = Scalar.random(non_zero=True)
        self.assertEqual((a + b) - b, a)
        self.assertEqual(a * a.inv(), Scalar.one())
        self.assertEqual(Scalar.from_bytes(a.to_bytes()), a)
        with self.assertRaises(ZeroDivisionError):
            Scalar.zero().inv()
        with self.assertRaises(ValueError):
            Scalar.from_bytes(GROUP_ORDER.to_bytes(32, "little"))

    def test_point_order_and_serialization(self) -> None:
        g = Point.generator()
        self.assertFalse(g.is_identity())
        self.assertTrue((g * GROUP_ORDER).is_identity())
        self.assertEqual(g * (GROUP_ORDER + 5), g * 5)

        # RFC 8032 Ed25519 basepoint y = 4/5 mod q, x even:
        # 5866666666666666666666666666666666666666666666666666666666666666
        expected_base_hex = "58" + "66" * 31
        self.assertEqual(g.to_bytes().hex(), expected_base_hex)

        s = Scalar.random(non_zero=True)
        p = g * s
        self.assertEqual(Point.from_bytes(p.to_bytes()), p)

    def test_torsion_point_rejected(self) -> None:
        # Small-order point on Ed25519: (0, -1) has order 2 (not in prime-order subgroup)
        order2_bytes = ((1 << 255) - 20).to_bytes(32, "little")
        with self.assertRaises(ValueError):
            Point.from_bytes(order2_bytes, check_subgroup=True)

    def test_hash_to_point_deterministic_and_prime_order(self) -> None:
        p1 = hash_to_point("Quisquis/GlobalH")
        p2 = hash_to_point("Quisquis/GlobalH")
        p3 = hash_to_point("Quisquis/Other")
        self.assertEqual(p1, p2)
        self.assertNotEqual(p1, p3)
        self.assertFalse(p1.is_identity())
        self.assertTrue((p1 * GROUP_ORDER).is_identity())

    def test_multi_scalar_mul(self) -> None:
        pts = [hash_to_point(f"pt/{i}") for i in range(6)]
        scs = [Scalar.random() for _ in range(6)]
        expected = Point.identity()
        for p, s in zip(pts, scs):
            expected = expected + (p * s)
        self.assertEqual(Point.multi_scalar_mul(pts, scs), expected)

    def test_elgamal_homomorphic_commitment(self) -> None:
        kp = KeyPair.generate()
        c1, r1 = ElGamalCommitment.commit(kp.pk.g_i, kp.pk.h_i, 120)
        c2, r2 = ElGamalCommitment.commit(kp.pk.g_i, kp.pk.h_i, 35)
        c_sum = c1 + c2
        expected, _ = ElGamalCommitment.commit(kp.pk.g_i, kp.pk.h_i, 155, r1 + r2)
        self.assertEqual(c_sum, expected)
        self.assertEqual(ElGamalCommitment.from_bytes(c_sum.to_bytes()), c_sum)

    def test_xcom_and_transcript(self) -> None:
        ck = ExtendedPedersenKey.generate(4)
        vals = [Scalar(3), Scalar(7), Scalar(11), Scalar(19)]
        com, r = ck.commit(vals)
        manual = ck.g_bar * r
        for g_i, v in zip(ck.g_vec, vals):
            manual = manual + (g_i * v)
        self.assertEqual(com, manual)

        t1 = Transcript("test")
        t2 = Transcript("test")
        t1.append_point(b"c", com)
        t2.append_point(b"c", com)
        self.assertEqual(t1.challenge_scalar(b"x"), t2.challenge_scalar(b"x"))


class TestUpdatablePublicKeys(unittest.TestCase):
    def test_upk_lifecycle_and_verification(self) -> None:
        kp = KeyPair.generate()
        self.assertTrue(verify_key_pair(kp.pk, kp.sk))
        self.assertFalse(verify_key_pair(kp.pk, kp.sk + 1))

        pk_updated, tau = kp.pk.update()
        self.assertNotEqual(pk_updated, kp.pk)
        self.assertTrue(verify_update(pk_updated, kp.pk, tau))
        self.assertFalse(verify_update(pk_updated, kp.pk, tau + 1))
        self.assertTrue(verify_key_pair(pk_updated, kp.sk))
        self.assertEqual(PublicKey.from_bytes(pk_updated.to_bytes()), pk_updated)


if __name__ == "__main__":
    unittest.main()
