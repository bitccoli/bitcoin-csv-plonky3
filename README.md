# bitcoin-csv-plonky3

> **Status: Research Prototype / Unaudited.** Built to compare a pure-Rust post-quantum **Plonky3 STARK + in-circuit VM** engine against a **Lean 4 Proof-Carrying Covenants + VOLEitH** engine ([`bitcoin-csv-lean`](../bitcoin-csv-lean)) over an identical Bitcoin Client-Side Validation (CSV) core (`crates/csv-core`). Do not use in production.

## Architecture

```text
  Bitcoin L1 (OP_RETURN / Taproot Anchor + Reorg Cache)
  SLH-DSA-SHA2-128s Issuer Custody  ·  Optional ML-KEM-768 Openings  ·  HTTP DA
  ─────────────────────────────────────────────────────────────────────────────
  crates/csv-core  (byte-for-byte identical with bitcoin-csv-lean)
  ─────────────────────────────────────────────────────────────────────────────
  crates/csv-vm            32-slot covenant VM + .asm templates
  crates/csv-zk-p3         Plonky3 HidingFriPcs (KoalaBear, Poseidon2, 6-AIR)
  crates/csv-p3-recursion  WHIR recursive epoch folding
  crates/csv-wallet        Multi-epoch wallet + regtest reorg recovery
```

## Quickstart

```bash
# Run all workspace tests (pure Rust, zero Lean dependency)
cargo test --workspace

# Run release benchmarks
cargo run --release -p csv-zk-p3 --example csv_bench

# Verify shared csv-core parity with bitcoin-csv-lean
./scripts/check_parity.sh
```

See [docs/benchmarks.md](docs/benchmarks.md) for full benchmark results and [docs/blog-plonky3-vs-lean-csv.md](docs/blog-plonky3-vs-lean-csv.md) for the architectural comparison.
