"""CLI demo and benchmark runner for the Quisquis protocol."""

from __future__ import annotations

import argparse
import time
from typing import List

from qq.account import create_acct, destroy_acct
from qq.blockchain import Blockchain
from qq.transaction import SystemParameters, create_transaction, verify_transaction
from qq.wallet import Wallet


def run_demo() -> None:
    params = SystemParameters.default(k_bits=32)
    chain = Blockchain(params=params)

    alice = Wallet("Alice", params=params)
    bob = Wallet("Bob", params=params)
    carol = Wallet("Carol", params=params)
    dave = Wallet("Dave", params=params)
    eve = Wallet("Eve", params=params)
    miner = Wallet("Miner", params=params)

    initial_accounts = [
        alice.create_account(1000, "Alice-main"),
        bob.create_account(200, "Bob-main"),
        carol.create_account(300, "Carol-main"),
        dave.create_account(400, "Dave-main"),
        eve.create_account(500, "Eve-main"),
        miner.create_account(50, "Miner-main"),
    ]
    chain.initialize_genesis(initial_accounts)
    print(f"[Genesis] Height=0 | Active UTXOs={chain.utxo_size}")

    # Transaction 1: Alice sends 250 coins to Bob, fee=5, using 3 decoys (n=5 total)
    alice_rec = alice.active_accounts()[0]
    bob_rec = bob.active_accounts()[0]
    decoys = chain.select_decoys([alice_rec.account, bob_rec.account], count=3)
    t0 = time.perf_counter()
    tx1 = create_transaction(
        sender_acct=alice_rec.account,
        sender_sk=alice_rec.secret_key,
        sender_balance=alice_rec.balance,
        recipients=[(bob_rec.account, 250)],
        decoys=decoys,
        fee=5,
        params=params,
    )
    t_prove = (time.perf_counter() - t0) * 1000.0
    t1 = time.perf_counter()
    accepted = chain.submit_transaction(tx1)
    t_ver = (time.perf_counter() - t1) * 1000.0
    print(
        f"[Tx1] Alice->Bob (250, fee=5, n={len(tx1.inputs)}) | "
        f"Accepted={accepted} | Prove={t_prove:.1f}ms | Verify={t_ver:.1f}ms | Size={tx1.byte_size()} bytes"
    )

    miner_pk = miner.active_accounts()[0].account.pk
    b1 = chain.mine_block(miner_pk=miner_pk, block_reward=10)
    print(f"[Block 1] Mined | Active UTXOs={chain.utxo_size} (6 initial - 5 inputs + 5 outputs + 1 coinbase)")

    for w in (alice, bob, carol, dave, eve, miner):
        w.scan_block(b1)
    print(
        f"[Balances] Alice={alice.total_balance()}, Bob={bob.total_balance()}, "
        f"Carol={carol.total_balance()}, Miner={miner.total_balance()}"
    )

    # CreateAcct + DestroyAcct lifecycle demo
    new_bob_acct, c_proof = create_acct(bob_rec.account.pk, g_base=params.g_base)
    chain.submit_create_acct(new_bob_acct, c_proof)
    b2 = chain.mine_block()
    bob.scan_block(b2)
    print(f"[Block 2] CreateAcct(Bob2) | Active UTXOs={chain.utxo_size}")

    bob2_rec = [r for r in bob.active_accounts() if r.balance == 0][0]
    d_proof = destroy_acct(bob2_rec.secret_key, bob2_rec.account)
    chain.submit_destroy_acct(bob2_rec.account, d_proof)
    b3 = chain.mine_block()
    bob.scan_block(b3)
    print(f"[Block 3] DestroyAcct(Bob2) | Active UTXOs={chain.utxo_size}")


def run_benchmark(sizes: List[int] | None = None, runs: int = 3) -> None:
    if sizes is None:
        sizes = [4, 8, 16]
    params = SystemParameters.default(k_bits=32)
    print(f"{'n (inputs)':>10} | {'Prove (ms)':>12} | {'Verify (ms)':>12} | {'Tx Size (B)':>12} | {'Proof (B)':>12}")
    print("-" * 70)
    for n in sizes:
        chain = Blockchain(params=params)
        alice = Wallet("Alice", params=params)
        bob = Wallet("Bob", params=params)
        others = [Wallet(f"Decoy{i}", params=params) for i in range(n - 2)]
        accts = [alice.create_account(1000), bob.create_account(100)]
        accts.extend(w.create_account(50) for w in others)
        chain.initialize_genesis(accts)

        prove_times = []
        ver_times = []
        tx_size = 0
        proof_size = 0
        for _ in range(runs):
            a_rec = alice.active_accounts()[0]
            b_rec = bob.active_accounts()[0]
            decoys = chain.select_decoys([a_rec.account, b_rec.account], count=n - 2)
            t0 = time.perf_counter()
            tx = create_transaction(
                a_rec.account,
                a_rec.secret_key,
                a_rec.balance,
                [(b_rec.account, 10)],
                decoys,
                fee=1,
                params=params,
            )
            prove_times.append((time.perf_counter() - t0) * 1000.0)
            t1 = time.perf_counter()
            ok = verify_transaction(tx, params=params)
            ver_times.append((time.perf_counter() - t1) * 1000.0)
            assert ok
            tx_size = tx.byte_size()
            proof_size = len(tx.proof.to_bytes())
            chain.submit_transaction(tx)
            blk = chain.mine_block()
            alice.scan_block(blk)
            bob.scan_block(blk)
            for w in others:
                w.scan_block(blk)

        avg_p = sum(prove_times) / len(prove_times)
        avg_v = sum(ver_times) / len(ver_times)
        print(f"{n:>10} | {avg_p:>12.1f} | {avg_v:>12.1f} | {tx_size:>12} | {proof_size:>12}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Quisquis (qq) protocol CLI")
    parser.add_argument("command", choices=["demo", "benchmark"], help="Subcommand to run")
    parser.add_argument("--runs", type=int, default=3, help="Benchmark repetitions per n")
    args = parser.parse_args()
    if args.command == "demo":
        run_demo()
    elif args.command == "benchmark":
        run_benchmark(runs=args.runs)


if __name__ == "__main__":
    main()
