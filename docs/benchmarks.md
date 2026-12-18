# Benchmarks: `bitcoin-csv-plonky3` vs. `bitcoin-csv-lean`

All measurements were taken on the same machine in `--release` mode (`median` of 5 runs unless noted as cold/warm).

## Test Environment

- **CPU:** Apple M2 Pro
- **RAM:** 16 GB
- **OS:** macOS 27.2.1
- **Rust:** `rustc 1.100.1`
- **Lean:** `leanprover/lean4:v4.14.0` (verified in-process via `nanoda_lib`)

## Shared Core Parity

Both repositories share a byte-for-byte identical `crates/csv-core/` (`1,545` Rust LOC) covering Bitcoin L1 `OP_RETURN`/Taproot anchoring, reorg-aware `AnchorCheckpoint`, `SLH-DSA-SHA2-128s` issuer signatures, optional `ML-KEM-768` encrypted note openings, and the `csv-node` HTTP DA server:

```bash
./scripts/check_parity.sh
```

## Results

| Workload | Proof / Wire Size | Prove Median | Verify Median | Notes |
|---|---:|---:|---:|---|
| **Plonky3 Shielded** (plain 1-in 2-out) | **530,195 B** (~518 KB) | **101.97 ms** | **24.28 ms** | 6-AIR `HidingFriPcs` (`KoalaBear`, `Poseidon2`) |
| **Plonky3 Shielded** (covenant `SpendVmOp`) | **527,987 B** (~516 KB) | **203.06 ms** | **23.61 ms** | 64-bit `out0` check in `SpendVmAir` |
| **Lean 4 PCC Public** (covenant, zero ZK) | **358 B** *(ref)* / **759,871 B** *(cold cert)* | **0.002 ms** | **0.741 ms** *(warm)* / **191.77 ms** *(cold `nanoda_lib`)* | Transparent amounts/notes; Lean kernel checks covenant |
| **Lean 4 PCC + VOLEitH Shielded** (plain) | **54,924 B** (~53.6 KB) | **101.74 ms** | **58.60 ms** | LowMC-256 Davies-Meyer + QuickSilver VOLEitH ($\tau=16$, depth-8 tree, parallel + `PMULL`) |
| **Lean 4 PCC + VOLEitH Shielded** (covenant) | **54,970 B** (~53.7 KB) | **101.34 ms** | **58.94 ms** | VOLEitH shielded spend + `nanoda_lib` PCC ref |

## Codebase Footprint

| Metric | `bitcoin-csv-plonky3` | `bitcoin-csv-lean` |
|---|---:|---:|
| **Shared `csv-core` Rust LOC** | 1,545 | 1,545 |
| **Total Rust `src/` LOC** | 11,153 | 4,295 |
| **Lean 4 `formal/Cmyk/` LOC** | 0 | 4,535 |
| **Workspace crates** | 5 (`csv-core`, `csv-vm`, `csv-zk-p3`, `csv-p3-recursion`, `csv-wallet`) | 3 (`csv-core`, `csv-pcc`, `csv-zk-vole`) |

## Reproduce

```bash
# Plonky3
RUSTC_WRAPPER="" cargo run --release --offline -p csv-zk-p3 --example csv_bench

# Lean PCC + VOLEitH
RUSTC_WRAPPER="" cargo run --release --offline -p csv-zk-vole --example csv_bench
```
