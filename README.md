# bitcoin-csv-plonky3

> **Status: Research Prototype / Unaudited.** Compares a pure-Rust post-quantum **Plonky3 STARK + in-circuit VM** engine against a **Lean 4 Proof-Carrying Covenants + VOLEitH** engine ([`bitccoli/bitcoin-csv-lean`](https://github.com/bitccoli/bitcoin-csv-lean)) over a byte-for-byte identical Bitcoin Client-Side Validation (CSV) core (`crates/csv-core`). Do not use in production.

## Architecture

```text
  Bitcoin L1 (OP_RETURN / Taproot Anchor + Reorg Cache)
  SLH-DSA-SHA2-128s Issuer Custody  ·  Optional ML-KEM-768 Openings  ·  HTTP DA
  ─────────────────────────────────────────────────────────────────────────────
  crates/csv-core  (byte-for-byte identical with bitccoli/bitcoin-csv-lean)
  ─────────────────────────────────────────────────────────────────────────────
  crates/csv-vm            32-slot covenant VM + .asm templates
  crates/csv-zk-p3         Plonky3 HidingFriPcs (KoalaBear, Poseidon2, 6-AIR)
  crates/csv-p3-recursion  WHIR recursive epoch folding
  crates/csv-wallet        Multi-epoch wallet + regtest reorg recovery
```

## Snapshot Benchmarks (Apple M2 Pro, `--release`)

| Engine | Plain Transfer | Covenant Transfer |
|---|---:|---:|
| **`bitcoin-csv-plonky3`** (this repo, STARK) | 530,195 B · 101.97 ms prove · 24.28 ms verify | 527,987 B · 203.06 ms prove · 23.61 ms verify |
| **[`bitcoin-csv-lean`](https://github.com/bitccoli/bitcoin-csv-lean)** (VOLEitH + Lean PCC) | 54,924 B · 101.74 ms prove · 58.60 ms verify | 54,970 B · 101.34 ms prove · 58.94 ms verify |

## Quickstart

```bash
# Run all workspace tests (pure Rust, zero Lean dependency)
cargo test --workspace

# Run release benchmarks
cargo run --release -p csv-zk-p3 --example csv_bench

# Verify shared csv-core parity (with both repos cloned side-by-side)
./scripts/check_parity.sh
```

- [docs/benchmarks.md](docs/benchmarks.md) — Full benchmark methodology & codebase footprint
- [docs/blog-plonky3-vs-lean-csv.md](docs/blog-plonky3-vs-lean-csv.md) — Deep-dive comparison: Plonky3 STARKs vs. Lean 4 PCC + VOLEitH
- [AGENTS.md](AGENTS.md) — Architecture boundaries & parity rules for contributors
