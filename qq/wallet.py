"""Quisquis Wallet with key-pair matching and Baby-Step Giant-Step balance recovery."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from qq.account import Account, gen_account
from qq.blockchain import Block
from qq.crypto.group import Point, Scalar
from qq.transaction import SystemParameters, Transaction


def solve_dlog_bsgs(
    target: Point,
    g_base: Optional[Point] = None,
    max_val: int = 1_000_000,
) -> int:
    """Recover small integer v in [0, max_val] such that target == g_base * v via BSGS."""
    if g_base is None:
        g_base = Point.generator()
    if target.is_identity():
        return 0
    m = math.isqrt(max_val) + 1
    baby_steps: Dict[bytes, int] = {}
    cur = Point.identity()
    for j in range(m):
        baby_steps[cur.to_bytes()] = j
        cur = cur + g_base

    step = g_base * m
    gamma = target
    for i in range(m + 1):
        hit = baby_steps.get(gamma.to_bytes())
        if hit is not None:
            val = i * m + hit
            if val <= max_val:
                return val
        gamma = gamma - step
    raise ValueError(f"Discrete log not found in [0, {max_val}]")


@dataclass
class WalletAccountRecord:
    """Tracked account owned by a wallet."""

    account: Account
    secret_key: Scalar
    balance: int
    label: str = ""


class Wallet:
    """Client wallet that tracks UTXOs, detects decoy updates, and recovers balances."""

    def __init__(self, owner: str, params: Optional[SystemParameters] = None) -> None:
        self.owner = owner
        self.params = params if params is not None else SystemParameters.default()
        self.records: Dict[bytes, WalletAccountRecord] = {}
        self.long_term_keys: Dict[bytes, Scalar] = {}

    def create_account(self, balance: int = 0, label: str = "") -> Account:
        acct, sk = gen_account(
            balance=balance, max_val=self.params.max_value, g_base=self.params.g_base
        )
        key_bytes = acct.to_bytes()
        self.records[key_bytes] = WalletAccountRecord(
            account=acct,
            secret_key=sk,
            balance=balance,
            label=label or self.owner,
        )
        self.long_term_keys[acct.pk.to_bytes()] = sk
        return acct

    def total_balance(self) -> int:
        return sum(rec.balance for rec in self.records.values())

    def active_accounts(self) -> List[WalletAccountRecord]:
        return list(self.records.values())

    def scan_transaction(
        self,
        tx: Transaction,
        max_dlog: int = 1_000_000,
    ) -> List[WalletAccountRecord]:
        """Scan a confirmed transaction to update owned accounts and recover new balances."""
        updated_records: List[WalletAccountRecord] = []
        matched_inputs: List[Tuple[bytes, WalletAccountRecord]] = []
        for inp in tx.inputs:
            k = inp.to_bytes()
            if k in self.records:
                matched_inputs.append((k, self.records[k]))

        if not matched_inputs:
            return updated_records

        for old_key, old_rec in matched_inputs:
            matched_output: Optional[Account] = None
            for out in tx.outputs:
                if out.pk.verify_key_pair(old_rec.secret_key):
                    matched_output = out
                    break
            if matched_output is None:
                continue

            self.records.pop(old_key, None)
            if matched_output.verify_account(
                old_rec.secret_key, old_rec.balance, g_base=self.params.g_base
            ):
                # Fast-path: balance unchanged (selected as anonymity decoy)
                base_label = old_rec.label.replace(" (decoy update)", "")
                new_rec = WalletAccountRecord(
                    account=matched_output,
                    secret_key=old_rec.secret_key,
                    balance=old_rec.balance,
                    label=f"{base_label} (decoy update)",
                )
            else:
                p_bal = matched_output.com.d - (matched_output.com.c * old_rec.secret_key)
                new_v = solve_dlog_bsgs(p_bal, self.params.g_base, max_val=max_dlog)
                base_label = old_rec.label.replace(" (decoy update)", "")
                new_rec = WalletAccountRecord(
                    account=matched_output,
                    secret_key=old_rec.secret_key,
                    balance=new_v,
                    label=base_label,
                )

            self.records[matched_output.to_bytes()] = new_rec
            updated_records.append(new_rec)

        return updated_records

    def scan_block(self, block: Block, max_dlog: int = 1_000_000) -> List[WalletAccountRecord]:
        """Scan all transactions, Create/DestroyAcct ops, and coinbase in a block."""
        updates: List[WalletAccountRecord] = []
        for tx in block.transactions:
            updates.extend(self.scan_transaction(tx, max_dlog=max_dlog))

        for acct, _ in block.create_accts:
            for sk in list(self.long_term_keys.values()):
                if acct.pk.verify_key_pair(sk):
                    rec = WalletAccountRecord(
                        account=acct,
                        secret_key=sk,
                        balance=0,
                        label=f"{self.owner} (created)",
                    )
                    self.records[acct.to_bytes()] = rec
                    updates.append(rec)
                    break

        for acct, _ in block.destroy_accts:
            self.records.pop(acct.to_bytes(), None)

        if block.coinbase_acct is not None:
            for sk in list(self.long_term_keys.values()):
                if block.coinbase_acct.pk.verify_key_pair(sk):
                    p_bal = block.coinbase_acct.com.d - (block.coinbase_acct.com.c * sk)
                    val = solve_dlog_bsgs(p_bal, self.params.g_base, max_val=max_dlog)
                    rec = WalletAccountRecord(
                        account=block.coinbase_acct,
                        secret_key=sk,
                        balance=val,
                        label=f"{self.owner} (coinbase)",
                    )
                    self.records[block.coinbase_acct.to_bytes()] = rec
                    updates.append(rec)
                    break

        return updates

