# `crates/cmyk-wallet` Boundary Rules

1. **Canonical note representation:** Use 248-bit `Digest` fields and `compute_note_cm` uniformly across `Note`, `CoinRecord`, optional `ml-kem` `opening.rs`, `Wallet::receive_verified_record`, and `Wallet::sync_with_verifier`. Reject unsupported backup/opening versions explicitly.
2. **Spendable balance:** `Wallet::balance` must count only `CoinStatus::ConfirmedUnspent` records (verified both in canonical notes and absent from cumulative `spent_nullifiers` via `sync_with_verifier`). Never count `Pending`, `Spent`, or `Orphaned` notes as spendable.
3. **Private sync:** Fetch epoch data independently of wallet contents and replay it through `EpochChainVerifier`. Compute and check owned nullifiers locally in `Wallet::sync_with_verifier`. Keep coin records read-only to callers so stored statuses stay attached to the same records.
