# AGENTS.md — Guidance for AI Agents

This repository (`bitcoin-csv-plonky3`) is paired with its sibling repository [`bitccoli/bitcoin-csv-lean`](https://github.com/bitccoli/bitcoin-csv-lean) (cloned locally at `../bitcoin-csv-lean`). Together they compare two post-quantum engines over an **identical Bitcoin Client-Side Validation (CSV) core**.

## 1. Strict Boundary Rules (Do Not Cross-Contaminate)

| Aspect | `bitcoin-csv-plonky3` (this repo) | `bitcoin-csv-lean` (sibling repo) |
|---|---|---|
| **Runtime TCB** | **Pure Rust only** | Rust + in-process Lean 4 kernel (`nanoda_lib`) |
| **ZK Proof System** | Plonky3 `HidingFriPcs` (`KoalaBear` + `Poseidon2`) + WHIR | VOLEitH (`csv-zk-vole`: depth-8 GGM + QuickSilver + `LowMC-256`) |
| **Covenants** | `csv-vm` (32-slot assembly VM) inside `SpendVmAir` | Lean 4 PCC (`csv-pcc` checking `lean4export` `.ndjson.gz` certs) |
| **Forbidden deps** | **No** Lean 4, `nanoda_lib`, `lean4export`, FFI, or VOLEitH | **No** `p3-*`, `KoalaBear`, `Poseidon2` AIRs, or `cmyk-vm` |

## 2. Shared `crates/csv-core/` Parity Rule

`crates/csv-core/` (`1,545` Rust LOC) **must remain byte-for-byte identical** across both repositories:
- `anchor.rs` (Bitcoin L1 `OP_RETURN` / Taproot anchoring & reorg-aware `AnchorCheckpoint`)
- `issuer.rs` (`SLH-DSA-SHA2-128s` issuer custody & mint authorization)
- `opening.rs` (optional `ML-KEM-768` + `XChaCha20-Poly1305` encrypted note openings)
- `da.rs` (immutable HTTP DA server)
- `traits.rs` & `types.rs` (`Digest32`, `SpendStatement`, `SpendProver`, `SpendVerifier`, `EpochVerifier`)

If you modify anything in `crates/csv-core/`, mirror the exact change to `../bitcoin-csv-lean/crates/csv-core/` and verify:
```bash
./scripts/check_parity.sh
```

## 3. Cryptographic Nuances

- **`SLH-DSA` vs `ML-KEM`**: `SLH-DSA` is used for issuer authentication (signatures); `ML-KEM-768` is used for asynchronous note-opening encryption (feature-gated via `ml-kem`, optional if openings are sent over an encrypted P2P channel). They are not interchangeable.
- **`Digest32` boundary**: `csv-core` uses `[u8; 32]`. `csv-zk-p3` converts between `[u8; 32]` and `[KoalaBear; 8]` internally.
- **Status**: Both repos are unaudited research prototypes. Never fabricate benchmark numbers—re-run `csv_bench` in `--release` if code changes.

## 4. Build, Test & Benchmark

```bash
# Run all tests (note: cmyk_node_http binds 127.0.0.1:0)
cargo test --workspace

# Release benchmark
cargo run --release -p csv-zk-p3 --example csv_bench
```

Commit as `bitccoli <360970347+bitccoli@users.noreply.github.com>`.
