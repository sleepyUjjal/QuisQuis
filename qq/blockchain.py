"""Non-monotonic UTXO Blockchain ledger for Quisquis (Sections 5.2.3–5.2.6)."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple

from qq.account import (
    Account,
    CreateAcctProof,
    DestroyAcctProof,
    verify_create_acct,
    verify_destroy_acct,
)
from qq.crypto.commitment import ElGamalCommitment
from qq.transaction import SystemParameters, Transaction, verify_transaction
from qq.upk import PublicKey


@dataclass(frozen=True)
class Block:
    """Block containing verified Quisquis transactions, account lifecycle ops, and coinbase."""

    height: int
    prev_hash: str
    transactions: tuple[Transaction, ...]
    create_accts: tuple[Tuple[Account, CreateAcctProof], ...]
    destroy_accts: tuple[Tuple[Account, DestroyAcctProof], ...]
    coinbase_acct: Optional[Account]
    block_reward: int
    total_fees: int
    block_hash: str

    @classmethod
    def compute_hash(
        cls,
        height: int,
        prev_hash: str,
        transactions: Sequence[Transaction],
        create_accts: Sequence[Tuple[Account, CreateAcctProof]],
        destroy_accts: Sequence[Tuple[Account, DestroyAcctProof]],
        coinbase_acct: Optional[Account],
        block_reward: int,
        total_fees: int,
    ) -> str:
        h = hashlib.sha256()
        h.update(height.to_bytes(8, "little"))
        h.update(prev_hash.encode("ascii"))
        for tx in transactions:
            h.update(tx.tx_id().encode("ascii"))
        for acct, _ in create_accts:
            h.update(acct.to_bytes())
        for acct, _ in destroy_accts:
            h.update(acct.to_bytes())
        if coinbase_acct is not None:
            h.update(coinbase_acct.to_bytes())
        h.update(block_reward.to_bytes(8, "little"))
        h.update(total_fees.to_bytes(8, "little"))
        return h.hexdigest()


class Blockchain:
    """Quisquis ledger maintaining a non-monotonic active UTXO set."""

    def __init__(self, params: Optional[SystemParameters] = None) -> None:
        self.params: SystemParameters = params if params is not None else SystemParameters.default()
        self.utxo: Dict[bytes, Account] = {}
        self.blocks: List[Block] = []
        self.mempool: List[Transaction] = []
        self._mempool_inputs: Set[bytes] = set()
        self.pending_creates: List[Tuple[Account, CreateAcctProof]] = []
        self.pending_destroys: List[Tuple[Account, DestroyAcctProof]] = []

    @property
    def utxo_size(self) -> int:
        return len(self.utxo)

    def initialize_genesis(self, initial_accounts: Sequence[Account]) -> Block:
        """Create the genesis block (height 0) populating the initial UTXO set."""
        if self.blocks:
            raise RuntimeError("Genesis block already initialized")
        for acct in initial_accounts:
            self.utxo[acct.to_bytes()] = acct
        b_hash = Block.compute_hash(0, "0" * 64, (), (), (), None, 0, 0)
        genesis = Block(
            height=0,
            prev_hash="0" * 64,
            transactions=(),
            create_accts=(),
            destroy_accts=(),
            coinbase_acct=None,
            block_reward=0,
            total_fees=0,
            block_hash=b_hash,
        )
        self.blocks.append(genesis)
        return genesis

    def submit_transaction(self, tx: Transaction) -> bool:
        """Validate tx against active UTXOs, mempool conflicts (FCFS), and NIZK proof."""
        tx_in_keys = [inp.to_bytes() for inp in tx.inputs]
        for key in tx_in_keys:
            if key not in self.utxo:
                return False
            if key in self._mempool_inputs:
                # Concurrent conflict (Section 5.2.6): first-come-first-serve rejection
                return False
        if not verify_transaction(tx, params=self.params):
            return False
        self.mempool.append(tx)
        self._mempool_inputs.update(tx_in_keys)
        return True

    def submit_create_acct(self, acct: Account, proof: CreateAcctProof) -> bool:
        """Queue a CreateAcct operation if proof is valid and account not already active."""
        key = acct.to_bytes()
        if key in self.utxo:
            return False
        if not verify_create_acct(acct, proof):
            return False
        self.pending_creates.append((acct, proof))
        return True

    def submit_destroy_acct(self, acct: Account, proof: DestroyAcctProof) -> bool:
        """Queue a DestroyAcct zero-balance pruning operation."""
        key = acct.to_bytes()
        if key not in self.utxo or key in self._mempool_inputs:
            return False
        if not verify_destroy_acct(acct, proof):
            return False
        self.pending_destroys.append((acct, proof))
        return True

    def mine_block(
        self,
        miner_pk: Optional[PublicKey] = None,
        block_reward: int = 0,
    ) -> Block:
        """Mine pending transactions & account ops, performing non-monotonic UTXO replacement."""
        if not self.blocks:
            raise RuntimeError("Call initialize_genesis() before mining blocks")

        txs_to_include: List[Transaction] = []
        for tx in self.mempool:
            if all(inp.to_bytes() in self.utxo for inp in tx.inputs):
                if verify_transaction(tx, params=self.params):
                    txs_to_include.append(tx)
                    for inp in tx.inputs:
                        self.utxo.pop(inp.to_bytes(), None)
                    for out in tx.outputs:
                        self.utxo[out.to_bytes()] = out

        self.mempool.clear()
        self._mempool_inputs.clear()

        creates_included: List[Tuple[Account, CreateAcctProof]] = []
        for acct, proof in self.pending_creates:
            key = acct.to_bytes()
            if key not in self.utxo and verify_create_acct(acct, proof):
                self.utxo[key] = acct
                creates_included.append((acct, proof))
        self.pending_creates.clear()

        destroys_included: List[Tuple[Account, DestroyAcctProof]] = []
        for acct, proof in self.pending_destroys:
            key = acct.to_bytes()
            if key in self.utxo and verify_destroy_acct(acct, proof):
                self.utxo.pop(key, None)
                destroys_included.append((acct, proof))
        self.pending_destroys.clear()

        total_fees = sum(tx.fee for tx in txs_to_include)
        coinbase_acct: Optional[Account] = None
        if miner_pk is not None and (block_reward + total_fees) > 0:
            cb_pk, _ = miner_pk.update()
            cb_com, _ = ElGamalCommitment.commit(
                cb_pk.g_i,
                cb_pk.h_i,
                block_reward + total_fees,
                g_base=self.params.g_base,
            )
            coinbase_acct = Account(pk=cb_pk, com=cb_com)
            self.utxo[coinbase_acct.to_bytes()] = coinbase_acct

        prev = self.blocks[-1]
        height = prev.height + 1
        b_hash = Block.compute_hash(
            height,
            prev.block_hash,
            txs_to_include,
            creates_included,
            destroys_included,
            coinbase_acct,
            block_reward,
            total_fees,
        )
        block = Block(
            height=height,
            prev_hash=prev.block_hash,
            transactions=tuple(txs_to_include),
            create_accts=tuple(creates_included),
            destroy_accts=tuple(destroys_included),
            coinbase_acct=coinbase_acct,
            block_reward=block_reward,
            total_fees=total_fees,
            block_hash=b_hash,
        )
        self.blocks.append(block)
        return block

    def select_decoys(self, exclude: Sequence[Account], count: int) -> List[Account]:
        """Uniformly sample `count` eligible UTXO accounts excluding `exclude`."""
        excluded_bytes = {a.to_bytes() for a in exclude}
        candidates = [acct for key, acct in self.utxo.items() if key not in excluded_bytes]
        if len(candidates) < count:
            raise ValueError(
                f"Requested {count} decoys, only {len(candidates)} eligible UTXOs available"
            )
        return random.SystemRandom().sample(candidates, count)
