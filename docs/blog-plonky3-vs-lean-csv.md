# Same Bitcoin CSV Core, Two Post-Quantum Engines: Plonky3 STARKs vs. Lean 4 PCC + VOLEitH

*Comparing two post-quantum architectures for private, programmable assets on Bitcoin Client-Side Validation (CSV).*

---

## 1. Why Bitcoin CSV (and How It Differs from SPV)

In Satoshi's **SPV** (Simplified Payment Verification), a light client checks only 80-byte Bitcoin block headers and a Merkle branch—trusting miners and full nodes to have validated every transaction rule.

In **Client-Side Validation (CSV)**, asset state and rules live **off-chain**, and Bitcoin L1 acts purely as an **anti-equivocation timestamping anchor** (`OP_RETURN` or Taproot commitments). Because Bitcoin miners do not know your asset rules exist, the **recipient's client** must verify:
1. **L1 anchoring** (that the epoch commitment was mined and not reorged), and
2. **Off-chain asset validity** (conservation, ownership, issuance caps, no double-spends, and programmable covenants).

To isolate the impact of the off-chain proof/covenant engine from the Bitcoin plumbing, we split our prototype into two standalone repositories sharing a **byte-for-byte identical** `crates/csv-core/` (`1,545` Rust LOC):
- **[`bitccoli/bitcoin-csv-plonky3`](https://github.com/bitccoli/bitcoin-csv-plonky3)**: Pure-Rust post-quantum Plonky3 STARKs + in-circuit 32-slot VM.
- **[`bitccoli/bitcoin-csv-lean`](https://github.com/bitccoli/bitcoin-csv-lean)**: Lean 4 Proof-Carrying Covenants (PCC) + VOLE-in-the-Head (VOLEitH).

```bash
diff -rq bitcoin-csv-plonky3/crates/csv-core bitcoin-csv-lean/crates/csv-core
# exit code 0 — identical Bitcoin anchor, SLH-DSA issuer auth, ML-KEM openings, and HTTP DA
```

---

## 2. What Is Identical in Both Repositories (`csv-core`)

- **Bitcoin L1 Anchor & Reorg Cache (`anchor.rs`)**: Mode A `OP_RETURN` and Mode B Taproot chunked epoch publication, plus `AnchorCheckpoint` automatic rollback on chain reorgs.
- **Issuer Custody (`issuer.rs`)**: Post-quantum FIPS 205 `SLH-DSA-SHA2-128s` signatures (`32 B` public key, `7,856 B` signature) for `AssetRegistration` and `AuthorizedMint`—replacing custom mint STARKs.
- **Encrypted Note Openings (`opening.rs`)**: Optional FIPS 203 `ML-KEM-768` + `XChaCha20-Poly1305` for asynchronous note delivery to offline recipients (feature-gated; can be disabled if openings are sent over an encrypted P2P channel).
- **Data Availability (`da.rs`)**: Immutable content-addressed HTTP DA server (`/epoch/<n>/<sha256>`).

---

## 3. Engine 1: `bitcoin-csv-plonky3` (Pure Rust STARK + In-Circuit VM)

`bitcoin-csv-plonky3` keeps everything in pure Rust with zero Lean runtime dependencies:
- **Shielded spends (`csv-zk-p3`)**: 6 linked AIRs over `KoalaBear` + `Poseidon2` with `HidingFriPcs` (`log_blowup = 2`, `56` FRI queries).
- **Programmable covenants (`csv-vm`)**: A custom 32-slot, 8-register straight-line assembly VM (`htlc.asm`, `vault.asm`, `royalty.asm`, `stream.asm`, `offer.asm`) arithmetized inside `SpendVmAir`.
- **Epoch recursion (`csv-p3-recursion`)**: WHIR recursive folding for multi-epoch verification.

**Where it shines:** Fast verification (**~24 ms**), sublinear proof scaling, and native epoch batching/folding.  
**Where it hurts:** Every FRI query opens wide traces across 6 AIRs—producing **~530 KB** proofs even for a plain 1-in 2-out transfer—and programmable covenants are constrained to 32 straight-line assembly slots.

---

## 4. Engine 2: `bitcoin-csv-lean` (Lean 4 PCC + VOLEitH)

`bitcoin-csv-lean` flips the architecture:
1. **Replace the custom VM with Lean 4 PCC (`csv-pcc`)**: Instead of squeezing covenants into a 32-slot ZK VM, policies are written directly in Lean 4 (`formal/Cmyk/CovenantCert.lean`). The sender attaches a `lean4export` NDJSON certificate (or a 46-byte template reference), and the recipient checks it **in-process** using `nanoda_lib`—with **zero `lean` or `lake` binary** on the recipient's machine.
2. **Where Lean hits a wall—Privacy**: Lean 4 proofs are **not zero-knowledge**. Checking a Lean proof reveals the terms inside it. For *public* CSV transfers, Lean PCC alone gives sub-millisecond verification and 358-byte wire payloads. For *shielded* transfers, we still need a ZK proof.
3. **Minimal VOLEitH (`csv-zk-vole`)**: Because CSV recipients verify proofs peer-to-peer (there is no global L1 gas meter), we use **VOLE-in-the-Head** (16 repetitions × depth-8 GGM all-but-one tree, QuickSilver gate batching) with a 20-round `LowMC-256` sponge to prove *only* the private witness:
   - 64-bit value conservation (`out0 + out1 + fee == in_val`, no overflow),
   - Input/output note commitment openings and nullifier derivation,
   - Depth-8 Merkle inclusion against the anchored `epoch_root`.

---

## 5. Benchmarks (Apple M2 Pro, 16 GB, `--release`, median of 5 runs)

| Workload | Proof / Wire Size | Prove | Verify | Privacy |
|---|---:|---:|---:|---|
| **Plonky3 Shielded** (plain) | **530,195 B** (~518 KB) | **101.97 ms** | **24.28 ms** | Zero-knowledge |
| **Plonky3 Shielded** (covenant `SpendVmOp`) | **527,987 B** (~516 KB) | **203.06 ms** | **23.61 ms** | Zero-knowledge |
| **Lean 4 PCC Public** (covenant) | **358 B** *(ref)* / **759,871 B** *(cold cert)* | **0.002 ms** | **0.74 ms** *(warm)* / **191.77 ms** *(cold)* | Public |
| **Lean 4 PCC + VOLEitH** (plain) | **54,924 B** (~53.6 KB) | **101.74 ms** | **58.60 ms** | Zero-knowledge |
| **Lean 4 PCC + VOLEitH** (covenant) | **54,970 B** (~53.7 KB) | **101.34 ms** | **58.94 ms** | Zero-knowledge |

### Key Takeaways
- **9.6× smaller shielded proofs with VOLEitH:** `54.9 KB` vs. `530 KB`—without any FRI/NTT machinery—and proving matches Plonky3 on plain transfers (`101.7 ms` vs `102.0 ms`) while running **2× faster** on covenant transfers (`101.3 ms` vs `203.1 ms`), because Lean PCC handles the covenant outside the ZK circuit.
- **24 ms vs. 59 ms verification:** Plonky3's FRI verifier is ~2.4× faster and supports recursive epoch folding, whereas VOLEitH verifies in ~59 ms via parallel GGM tree reconstruction, cached `OnceLock` circuit topology, and ARM64 `PMULL` `GF(2^128)` arithmetic.
- **Expressiveness vs. Simplicity:** `bitcoin-csv-plonky3` is pure Rust (`11,153` LOC) with zero Lean tooling. `bitcoin-csv-lean` cuts Rust code by ~2.6× (`4,295` LOC + `4,535` Lean 4 LOC) and lets covenant authors use full Lean 4 types and kernel-checked proofs instead of a 32-slot assembly VM.

*(For classical elliptic-curve recursive PCD, see also the earlier Ragu-based prototype, **RAGU SPV**.)*
