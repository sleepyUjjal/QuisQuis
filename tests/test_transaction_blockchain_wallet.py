"""End-to-end tests for Transaction, non-monotonic Blockchain, and Wallet BSGS scanning."""

import dataclasses
import unittest

from qq.account import create_acct, destroy_acct
from qq.blockchain import Blockchain
from qq.crypto.group import Scalar
from qq.transaction import SystemParameters, create_transaction, verify_transaction
from qq.wallet import Wallet, solve_dlog_bsgs


class TestTransactionBlockchainWallet(unittest.TestCase):
    def setUp(self) -> None:
        self.params = SystemParameters.default(k_bits=32)

    def test_bsgs_solver(self) -> None:
        for val in (0, 1, 42, 999, 65535):
            pt = self.params.g_base * Scalar(val)
            self.assertEqual(solve_dlog_bsgs(pt, self.params.g_base, max_val=100_000), val)

    def test_end_to_end_transaction_utxo_constancy_and_wallet_scan(self) -> None:
        chain = Blockchain(params=self.params)
        alice = Wallet("Alice", params=self.params)
        bob = Wallet("Bob", params=self.params)
        carol = Wallet("Carol", params=self.params)
        dave = Wallet("Dave", params=self.params)
        miner = Wallet("Miner", params=self.params)

        accts = [
            alice.create_account(500, "Alice"),
            bob.create_account(100, "Bob"),
            carol.create_account(250, "Carol"),
            dave.create_account(300, "Dave"),
            miner.create_account(50, "Miner"),
        ]
        chain.initialize_genesis(accts)
        self.assertEqual(chain.utxo_size, 5)

        a_rec = alice.active_accounts()[0]
        b_rec = bob.active_accounts()[0]
        c_rec = carol.active_accounts()[0]
        d_rec = dave.active_accounts()[0]

        # Alice -> Bob (120) and Carol (80), fee = 5, with Dave as decoy (n=4)
        tx = create_transaction(
            sender_acct=a_rec.account,
            sender_sk=a_rec.secret_key,
            sender_balance=a_rec.balance,
            recipients=[(b_rec.account, 120), (c_rec.account, 80)],
            decoys=[d_rec.account],
            fee=5,
            params=self.params,
        )
        self.assertTrue(verify_transaction(tx, params=self.params))

        # Tampering checks
        bad_fee_tx = dataclasses.replace(tx, fee=0)
        self.assertFalse(verify_transaction(bad_fee_tx, params=self.params))
        swapped_out = (tx.outputs[1], tx.outputs[0], tx.outputs[2], tx.outputs[3])
        self.assertFalse(
            verify_transaction(dataclasses.replace(tx, outputs=swapped_out), params=self.params)
        )

        # Submit & mine without coinbase first to verify zero net UTXO growth
        self.assertTrue(chain.submit_transaction(tx))
        # Double-spend / mempool conflict rejected
        self.assertFalse(chain.submit_transaction(tx))

        blk = chain.mine_block()
        self.assertEqual(chain.utxo_size, 5)  # Non-monotonic replacement: 5 -> 5
        for inp in tx.inputs:
            self.assertNotIn(inp.to_bytes(), chain.utxo)
        for out in tx.outputs:
            self.assertIn(out.to_bytes(), chain.utxo)

        # Replay of spent inputs must fail
        self.assertFalse(chain.submit_transaction(tx))

        # Wallet scanning + BSGS balance recovery + decoy fast-path
        alice.scan_block(blk)
        bob.scan_block(blk)
        carol.scan_block(blk)
        dave.scan_block(blk)

        self.assertEqual(alice.total_balance(), 500 - 120 - 80 - 5)
        self.assertEqual(bob.total_balance(), 220)
        self.assertEqual(carol.total_balance(), 330)
        self.assertEqual(dave.total_balance(), 300)
        self.assertIn("decoy update", dave.active_accounts()[0].label)

        # Subsequent transaction using updated output accounts + miner fee reward
        a_rec2 = alice.active_accounts()[0]
        b_rec2 = bob.active_accounts()[0]
        decoys2 = chain.select_decoys([a_rec2.account, b_rec2.account], count=2)
        tx2 = create_transaction(
            sender_acct=b_rec2.account,
            sender_sk=b_rec2.secret_key,
            sender_balance=b_rec2.balance,
            recipients=[(a_rec2.account, 50)],
            decoys=decoys2,
            fee=3,
            params=self.params,
        )
        self.assertTrue(chain.submit_transaction(tx2))
        miner_pk = miner.active_accounts()[0].account.pk
        blk2 = chain.mine_block(miner_pk=miner_pk, block_reward=10)
        self.assertEqual(chain.utxo_size, 6)  # +1 coinbase account

        for w in (alice, bob, carol, dave, miner):
            w.scan_block(blk2)
        self.assertEqual(alice.total_balance(), 295 + 50)
        self.assertEqual(bob.total_balance(), 220 - 50 - 3)
        self.assertEqual(miner.total_balance(), 50 + 10 + 3)

    def test_create_and_destroy_account_on_chain(self) -> None:
        chain = Blockchain(params=self.params)
        alice = Wallet("Alice", params=self.params)
        bob = Wallet("Bob", params=self.params)
        a_acct = alice.create_account(100)
        b_acct = bob.create_account(0)
        chain.initialize_genesis([a_acct, b_acct])
        self.assertEqual(chain.utxo_size, 2)

        # Bob receives a newly created zero-balance account from his public key
        new_acct, c_proof = create_acct(b_acct.pk, g_base=self.params.g_base)
        self.assertTrue(chain.submit_create_acct(new_acct, c_proof))
        blk1 = chain.mine_block()
        self.assertEqual(chain.utxo_size, 3)
        bob.scan_block(blk1)
        self.assertEqual(len(bob.active_accounts()), 2)

        # Destroy zero-balance account to prune UTXO set
        b_zero = bob.active_accounts()[0]
        d_proof = destroy_acct(b_zero.secret_key, b_zero.account)
        self.assertTrue(chain.submit_destroy_acct(b_zero.account, d_proof))
        blk2 = chain.mine_block()
        self.assertEqual(chain.utxo_size, 2)
        bob.scan_block(blk2)
        self.assertEqual(len(bob.active_accounts()), 1)

    def test_insufficient_funds_rejected(self) -> None:
        alice = Wallet("Alice", params=self.params)
        bob = Wallet("Bob", params=self.params)
        a_acct = alice.create_account(50)
        b_acct = bob.create_account(10)
        a_rec = alice.active_accounts()[0]
        with self.assertRaises(ValueError):
            create_transaction(
                a_rec.account,
                a_rec.secret_key,
                a_rec.balance,
                [(b_acct, 51)],
                [],
                params=self.params,
            )


if __name__ == "__main__":
    unittest.main()
