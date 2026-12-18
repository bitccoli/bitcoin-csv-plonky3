#!/usr/bin/env bash
set -euo pipefail

P3_DIR="${1:-../bitcoin-csv-plonky3}"
LEAN_DIR="${2:-../bitcoin-csv-lean}"

diff -rq "$P3_DIR/crates/csv-core" "$LEAN_DIR/crates/csv-core"
echo "OK: crates/csv-core is byte-for-byte identical across $P3_DIR and $LEAN_DIR"
