# Quisquis (`qq`) — Anonymous Cryptocurrency Protocol Implementation

Complete Python implementation of **Quisquis** based on Fauzi, Meiklejohn, Mercer, and Orlandi (*ASIACRYPT 2019* — [Quisquis.pdf](Quisquis.pdf)).

## Repository Structure

- `qq/crypto/group.py`: Prime-order Ed25519 subgroup ($p = 2^{252} + 27742317777372353535851937790883648493$) arithmetic using Extended Twisted Edwards `(X, Y, Z, T)` coordinates (with optional PyNaCl acceleration), small-order torsion checks, and deterministic `hash_to_point`.
- `qq/crypto/commitment.py`: Additively homomorphic ElGamal-in-the-exponent commitments (`Commit`) and Extended Pedersen vector commitments (`XCom`).
- `qq/crypto/transcript.py`: Domain-separated SHA-256 Fiat–Shamir transcript.
- `qq/upk.py`: Updatable Public Keys (`Gen`, `Update`, `VerifyKP`, `VerifyUpdate`).
- `qq/account.py`: Updatable Accounts, Section 6.1 delta helpers (`create_delta`, `verify_delta`, `update_delta`, `verify_ud`, `verify_non_negative`), and `CreateAcct`/`DestroyAcct` zero-balance proofs.
- `qq/proofs/`:
  - `sigma_vu.py`: $\Sigma_{vu}$ valid key-update proof
  - `sigma_zero.py`: $\Sigma_{zero}$ decoy zero-delta invariance proof
  - `sigma_com.py`: $\Sigma_{Com}$ equal committed delta proof + fee conservation
  - `sigma_com_sk.py`: $\Sigma_{Com,sk}$ sender ownership and remaining balance transfer
  - `bulletproofs.py`: Bünz et al. (2018) batched range proofs ($K = 32$) with $O(\log_2 K)$ inner-product folding
  - `shuffle.py`: Five-round Bayer–Groth shuffle argument $\Sigma_{sh}$ (`HadamardProof`, `ProductProof`, `MultiExpProof`, `SigmaVUProof`)
- `qq/transaction.py`: `create_transaction()` and `verify_transaction()` implementing $\Sigma = \Sigma_1 \land \Sigma_2 \land \Sigma_3$ with public mining fees.
- `qq/blockchain.py`: Non-monotonic UTXO ledger (`mine_block()` removes all `tx.inputs` and inserts all `tx.outputs`), coinbase rewards, and `CreateAcct`/`DestroyAcct` processing.
- `qq/wallet.py`: Key-pair output scanning, fast-path decoy detection, and Baby-Step Giant-Step (`solve_dlog_bsgs`) balance recovery.
- `qq/cli.py`: End-to-end simulation (`demo`) and performance measurements (`benchmark`).

## Usage

Run the full test suite:
```bash
./env/bin/python -m unittest discover -s tests -v
```

Run the interactive protocol walkthrough demo:
```bash
./env/bin/python -m qq.cli demo
```

Run performance & proof-size benchmarks:
```bash
./env/bin/python -m qq.cli benchmark
```
