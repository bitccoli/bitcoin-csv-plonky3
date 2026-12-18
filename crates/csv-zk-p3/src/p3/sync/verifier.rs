use std::collections::{BTreeMap, BTreeSet};

use p3_field::PrimeCharacteristicRing;

use crate::p3::hash::{bytes32_to_digest, digest_to_bytes32, Digest, KOALA_P, ZERO_DIGEST};
use crate::p3::Val;
use crate::p3::mint_air::{
    compute_mint_batch_sighash, compute_mint_sighash, compute_reg_sighash, verify_issuer_sig,
    AssetRegistration, AuthorizedMint, AuthorizedMintBatch, SLH_DSA_128S_PK_BYTES,
};
use crate::p3::spend::{
    compute_note_cm, verify_atomic_swap, verify_spend, AtomicSwapBundle, SpendBundle, SpendPublic,
};

use super::imt::{build_sharded_interval_imt, compute_sharded_note_root, ShardedIntervalImt};
use super::{
    compute_batch_digest_v2, compute_chain_head, digest_key, genesis_chain_head,
    AssetRegistryEntry, SealedPqEpoch, VerifiedEpoch,
};

/// Shared state-transition validator used by both `EpochChainVerifier` and `PqEpochLedger`.
pub(super) struct EpochBatchTransition {
    pub(super) next_assets: BTreeMap<[u32; 8], AssetRegistryEntry>,
    pub(super) next_spent: BTreeSet<[u32; 8]>,
    pub(super) next_notes: Vec<Digest>,
    pub(super) imt_root: Digest,
    pub(super) sharded_imt: ShardedIntervalImt,
    pub(super) note_root: Digest,
    pub(super) shard_roots: Vec<Digest>,
    pub(super) batch_digest: Digest,
    pub(super) chain_head: Digest,
    pub(super) tx_count: u32,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_epoch_batch(
    cur_epoch: u64,
    prev_chain_head: &Digest,
    assets: &BTreeMap<[u32; 8], AssetRegistryEntry>,
    valid_note_roots: &BTreeSet<[u32; 8]>,
    spent_nullifiers: &BTreeSet<[u32; 8]>,
    notes: &[Digest],
    registrations: &[AssetRegistration],
    mints: &[AuthorizedMint],
    mint_batches: &[AuthorizedMintBatch],
    spends: &[(SpendBundle, SpendPublic)],
    swaps: &[AtomicSwapBundle],
) -> Result<EpochBatchTransition, &'static str> {
    let mut next_assets = assets.clone();
    let mut next_spent = spent_nullifiers.clone();
    let mut next_notes = notes.to_vec();
    let mut seen_notes: BTreeSet<[u32; 8]> = notes.iter().map(digest_key).collect();

    for reg in registrations {
        if reg.cap == 0 {
            return Err("asset cap must be non-zero");
        }
        let asset_key = digest_key(&reg.asset);
        if next_assets.contains_key(&asset_key) {
            return Err("asset already registered");
        }
        let reg_sh = compute_reg_sighash(
            &reg.asset,
            &reg.issuer_pk,
            reg.cap,
            cur_epoch,
            prev_chain_head,
        );
        if !verify_issuer_sig(&reg.issuer_pk, &reg_sh, &reg.issuer_sig) {
            return Err("invalid SLH-DSA issuer signature for asset registration");
        }
        next_assets.insert(
            asset_key,
            AssetRegistryEntry {
                issuer_pk: reg.issuer_pk,
                minted: 0,
                cap: reg.cap,
            },
        );
    }

    for mint in mints {
        let asset_key = digest_key(&mint.asset);
        let entry = next_assets
            .get_mut(&asset_key)
            .ok_or("mint for unregistered asset")?;
        if mint.issuer_pk != entry.issuer_pk {
            return Err("mint issuer_pk mismatch");
        }
        if mint.cap != entry.cap {
            return Err("mint cap mismatch");
        }
        if mint.before != entry.minted {
            return Err("mint before supply mismatch");
        }
        if mint.value == 0 {
            return Err("mint value must be non-zero");
        }
        let expected_after = mint
            .before
            .checked_add(mint.value)
            .ok_or("mint supply overflow")?;
        if mint.after != expected_after || mint.after > entry.cap {
            return Err("mint exceeds supply cap");
        }
        let expected_cm = compute_note_cm(
            mint.value,
            &mint.asset,
            &mint.owner,
            &mint.state,
            &mint.contract_id,
            &mint.params_hash,
            &mint.rho,
        );
        if mint.note_cm != expected_cm {
            return Err("mint note commitment mismatch");
        }
        let mint_sh = compute_mint_sighash(
            &mint.asset,
            &mint.note_cm,
            mint.before,
            mint.after,
            mint.cap,
            cur_epoch,
            prev_chain_head,
        );
        if !verify_issuer_sig(&mint.issuer_pk, &mint_sh, &mint.issuer_sig) {
            return Err("invalid SLH-DSA issuer signature for mint");
        }
        entry.minted = mint.after;
        if !seen_notes.insert(digest_key(&mint.note_cm)) {
            return Err("duplicate note commitment in mint");
        }
        next_notes.push(mint.note_cm);
    }

    for batch in mint_batches {
        if batch.notes.is_empty() {
            return Err("mint batch must contain at least one note");
        }
        let asset_key = digest_key(&batch.asset);
        let entry = next_assets
            .get_mut(&asset_key)
            .ok_or("mint batch for unregistered asset")?;
        if batch.issuer_pk != entry.issuer_pk {
            return Err("mint batch issuer_pk mismatch");
        }
        if batch.cap != entry.cap {
            return Err("mint batch cap mismatch");
        }
        if batch.before != entry.minted {
            return Err("mint batch before supply mismatch");
        }
        let mut running = batch.before;
        for n in &batch.notes {
            if n.value == 0 {
                return Err("mint value must be non-zero");
            }
            running = running
                .checked_add(n.value)
                .ok_or("mint batch supply overflow")?;
            let expected_cm = compute_note_cm(
                n.value,
                &batch.asset,
                &n.owner,
                &n.state,
                &n.contract_id,
                &n.params_hash,
                &n.rho,
            );
            if n.note_cm != expected_cm {
                return Err("mint batch note commitment mismatch");
            }
        }
        if batch.after != running || batch.after > entry.cap {
            return Err("mint batch exceeds supply cap");
        }
        let batch_sh = compute_mint_batch_sighash(
            &batch.asset,
            &batch.notes,
            batch.before,
            batch.after,
            batch.cap,
            cur_epoch,
            prev_chain_head,
        );
        if !verify_issuer_sig(&batch.issuer_pk, &batch_sh, &batch.issuer_sig) {
            return Err("invalid SLH-DSA issuer signature for mint batch");
        }
        entry.minted = batch.after;
        for n in &batch.notes {
            if !seen_notes.insert(digest_key(&n.note_cm)) {
                return Err("duplicate note commitment in mint batch");
            }
            next_notes.push(n.note_cm);
        }
    }

    for (bundle, pub_vals) in spends {
        if pub_vals.ctx_hash != ZERO_DIGEST {
            return Err("standalone spend must have zero ctx_hash (use swaps for AtomicSwapBundle)");
        }
        if pub_vals.epoch != cur_epoch || &pub_vals.prev_chain_head != prev_chain_head {
            return Err("spend epoch/prev_chain_head mismatch");
        }
        if !valid_note_roots.contains(&digest_key(&pub_vals.epoch_root)) {
            return Err("spend epoch_root is not an authenticated note_root");
        }
        if !next_spent.insert(digest_key(&pub_vals.nullifier)) {
            return Err("double-spend: nullifier already spent");
        }
        if !verify_spend(bundle, pub_vals) {
            return Err("invalid SpendBundle in epoch");
        }
        if !seen_notes.insert(digest_key(&pub_vals.out0_cm))
            || !seen_notes.insert(digest_key(&pub_vals.out1_cm))
        {
            return Err("duplicate output note commitment in spend");
        }
        next_notes.push(pub_vals.out0_cm);
        next_notes.push(pub_vals.out1_cm);
    }

    for swap in swaps {
        if !verify_atomic_swap(swap) {
            return Err("invalid AtomicSwapBundle in epoch");
        }
        for (_, pub_vals) in [&swap.leg_a, &swap.leg_b] {
            if pub_vals.epoch != cur_epoch || &pub_vals.prev_chain_head != prev_chain_head {
                return Err("swap epoch/prev_chain_head mismatch");
            }
            if !valid_note_roots.contains(&digest_key(&pub_vals.epoch_root)) {
                return Err("swap epoch_root is not an authenticated note_root");
            }
            if !next_spent.insert(digest_key(&pub_vals.nullifier)) {
                return Err("double-spend: swap nullifier already spent");
            }
            if !seen_notes.insert(digest_key(&pub_vals.out0_cm))
                || !seen_notes.insert(digest_key(&pub_vals.out1_cm))
            {
                return Err("duplicate output note commitment in swap");
            }
            next_notes.push(pub_vals.out0_cm);
            next_notes.push(pub_vals.out1_cm);
        }
    }

    let all_nfs: Vec<Digest> = next_spent
        .iter()
        .map(|k| {
            let mut d = ZERO_DIGEST;
            for i in 0..8 {
                d[i] = Val::from_u32(k[7 - i]);
            }
            d
        })
        .collect();
    let (imt_root, sharded_imt) = build_sharded_interval_imt(&all_nfs)?;
    let (note_root, shard_roots) = compute_sharded_note_root(&next_notes)?;
    let batch_digest =
        compute_batch_digest_v2(registrations, mints, mint_batches, spends, swaps);
    let chain_head = compute_chain_head(
        prev_chain_head,
        &imt_root,
        &note_root,
        &batch_digest,
        cur_epoch,
    );
    let tx_count = (spends.len() + swaps.len() * 2) as u32;

    Ok(EpochBatchTransition {
        next_assets,
        next_spent,
        next_notes,
        imt_root,
        sharded_imt,
        note_root,
        shard_roots,
        batch_digest,
        chain_head,
        tx_count,
    })
}

/// Stateful local epoch-chain verifier tracking cumulative spent nullifiers,
/// registered assets / issued supply, and authenticated `note_root` history across epochs.
#[derive(Clone, Debug)]
pub struct EpochChainVerifier {
    pub next_epoch: u64,
    pub chain_head: Digest,
    pub notes: Vec<Digest>,
    pub note_root: Digest,
    pub valid_note_roots: BTreeSet<[u32; 8]>,
    pub assets: BTreeMap<[u32; 8], AssetRegistryEntry>,
    pub spent_nullifiers: BTreeSet<[u32; 8]>,
}

impl EpochChainVerifier {
    /// Creates a verifier pinned to the canonical empty genesis state (`epoch = 0`, `genesis_chain_head()`).
    pub fn new() -> Self {
        Self::new_from_state(
            0,
            genesis_chain_head(),
            Vec::new(),
            BTreeMap::new(),
            BTreeSet::new(),
        )
        .expect("empty genesis fits")
    }

    pub fn new_from_state(
        next_epoch: u64,
        chain_head: Digest,
        notes: Vec<Digest>,
        assets: BTreeMap<[u32; 8], AssetRegistryEntry>,
        spent_nullifiers: BTreeSet<[u32; 8]>,
    ) -> Result<Self, &'static str> {
        let (note_root, shard_roots) = compute_sharded_note_root(&notes)?;
        let mut valid_note_roots = BTreeSet::new();
        valid_note_roots.insert(digest_key(&note_root));
        for sr in &shard_roots {
            valid_note_roots.insert(digest_key(sr));
        }
        Ok(Self {
            next_epoch,
            chain_head,
            notes,
            note_root,
            valid_note_roots,
            assets,
            spent_nullifiers,
        })
    }

    pub fn is_nullifier_spent(&self, nf: &Digest) -> bool {
        self.spent_nullifiers.contains(&digest_key(nf))
    }

    /// Serializes the full verifier checkpoint (`next_epoch`, `chain_head`, `notes`,
    /// `valid_note_roots`, `assets`, `spent_nullifiers`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"CMYKV1");
        out.extend_from_slice(&self.next_epoch.to_le_bytes());
        out.extend_from_slice(&digest_to_bytes32(&self.chain_head));

        out.extend_from_slice(&(self.notes.len() as u32).to_le_bytes());
        for n in &self.notes {
            out.extend_from_slice(&digest_to_bytes32(n));
        }

        out.extend_from_slice(&(self.valid_note_roots.len() as u32).to_le_bytes());
        for r in &self.valid_note_roots {
            for w in r {
                out.extend_from_slice(&w.to_le_bytes());
            }
        }

        out.extend_from_slice(&(self.assets.len() as u32).to_le_bytes());
        for (k, v) in &self.assets {
            for w in k {
                out.extend_from_slice(&w.to_le_bytes());
            }
            out.extend_from_slice(&v.issuer_pk);
            out.extend_from_slice(&v.minted.to_le_bytes());
            out.extend_from_slice(&v.cap.to_le_bytes());
        }

        out.extend_from_slice(&(self.spent_nullifiers.len() as u32).to_le_bytes());
        for nf in &self.spent_nullifiers {
            for w in nf {
                out.extend_from_slice(&w.to_le_bytes());
            }
        }
        out
    }

    /// Deserializes a persisted [`EpochChainVerifier`] checkpoint.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        let mut cur = bytes;
        fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8], &'static str> {
            if buf.len() < n {
                return Err("truncated verifier checkpoint");
            }
            let (head, tail) = buf.split_at(n);
            *buf = tail;
            Ok(head)
        }
        let take_u32 = |buf: &mut &[u8]| -> Result<u32, &'static str> {
            let b = take(buf, 4)?;
            Ok(u32::from_le_bytes(b.try_into().unwrap()))
        };
        let take_u64 = |buf: &mut &[u8]| -> Result<u64, &'static str> {
            let b = take(buf, 8)?;
            Ok(u64::from_le_bytes(b.try_into().unwrap()))
        };
        let take_key = |buf: &mut &[u8]| -> Result<[u32; 8], &'static str> {
            let mut k = [0u32; 8];
            for slot in &mut k {
                let v = take_u32(buf)?;
                if v >= KOALA_P {
                    return Err("non-canonical key limb in verifier checkpoint");
                }
                *slot = v;
            }
            Ok(k)
        };
        let take_digest = |buf: &mut &[u8]| -> Result<Digest, &'static str> {
            let b = take(buf, 32)?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(b);
            bytes32_to_digest(&arr).map_err(|_| "non-canonical digest in verifier checkpoint")
        };

        if take(&mut cur, 6)? != b"CMYKV1" {
            return Err("invalid verifier checkpoint magic");
        }
        let next_epoch = take_u64(&mut cur)?;
        let chain_head = take_digest(&mut cur)?;

        let notes_len = take_u32(&mut cur)? as usize;
        if notes_len > cur.len() / 32 {
            return Err("notes_len exceeds remaining verifier checkpoint bytes");
        }
        let mut notes = Vec::with_capacity(notes_len);
        for _ in 0..notes_len {
            notes.push(take_digest(&mut cur)?);
        }

        let roots_len = take_u32(&mut cur)? as usize;
        if roots_len > cur.len() / 32 {
            return Err("roots_len exceeds remaining verifier checkpoint bytes");
        }
        let mut valid_note_roots = BTreeSet::new();
        for _ in 0..roots_len {
            if !valid_note_roots.insert(take_key(&mut cur)?) {
                return Err("duplicate note root in verifier checkpoint");
            }
        }

        let assets_len = take_u32(&mut cur)? as usize;
        if assets_len > cur.len() / (32 + SLH_DSA_128S_PK_BYTES + 16) {
            return Err("assets_len exceeds remaining verifier checkpoint bytes");
        }
        let mut assets = BTreeMap::new();
        for _ in 0..assets_len {
            let k = take_key(&mut cur)?;
            let issuer_pk: [u8; SLH_DSA_128S_PK_BYTES] = take(&mut cur, 32)?
                .try_into()
                .map_err(|_| "invalid issuer_pk bytes")?;
            let minted = take_u64(&mut cur)?;
            let cap = take_u64(&mut cur)?;
            if assets
                .insert(k, AssetRegistryEntry { issuer_pk, minted, cap })
                .is_some()
            {
                return Err("duplicate asset key in verifier checkpoint");
            }
        }

        let nfs_len = take_u32(&mut cur)? as usize;
        if nfs_len > cur.len() / 32 {
            return Err("nfs_len exceeds remaining verifier checkpoint bytes");
        }
        let mut spent_nullifiers = BTreeSet::new();
        for _ in 0..nfs_len {
            if !spent_nullifiers.insert(take_key(&mut cur)?) {
                return Err("duplicate spent nullifier in verifier checkpoint");
            }
        }
        if !cur.is_empty() {
            return Err("trailing bytes in verifier checkpoint");
        }
        let (note_root, shard_roots) = compute_sharded_note_root(&notes)?;
        valid_note_roots.insert(digest_key(&note_root));
        for sr in &shard_roots {
            valid_note_roots.insert(digest_key(sr));
        }
        Ok(Self {
            next_epoch,
            chain_head,
            notes,
            note_root,
            valid_note_roots,
            assets,
            spent_nullifiers,
        })
    }

    /// Locally verifies `sealed` against this verifier's accumulated state,
    /// checking:
    /// 1. `epoch == self.next_epoch` & `prev_chain_head == self.chain_head`,
    /// 2. every registration and mint passes issuer signature and supply checks,
    /// 3. every `SpendBundle` passes `verify_spend`, `epoch_root` authenticity, and nullifier freshness,
    /// 4. cumulative `nf_root`, resulting `note_root`, `batch_digest`, and `chain_head` match.
    ///
    /// Optional proof attachments are outside full-replay acceptance.
    pub fn verify_next(&mut self, sealed: &SealedPqEpoch) -> Result<VerifiedEpoch, &'static str> {
        if sealed.epoch != self.next_epoch {
            return Err("epoch number mismatch");
        }
        if sealed.prev_chain_head != self.chain_head {
            return Err("prev_chain_head mismatch");
        }

        let tr = apply_epoch_batch(
            self.next_epoch,
            &self.chain_head,
            &self.assets,
            &self.valid_note_roots,
            &self.spent_nullifiers,
            &self.notes,
            &sealed.registrations,
            &sealed.mints,
            &sealed.mint_batches,
            &sealed.spends,
            &sealed.swaps,
        )?;

        if tr.imt_root != sealed.imt_root {
            return Err("sealed imt_root does not match cumulative spent nullifiers");
        }
        if tr.note_root != sealed.note_root {
            return Err("sealed note_root does not match accepted outputs");
        }
        if tr.batch_digest != sealed.batch_digest {
            return Err("sealed batch_digest mismatch");
        }
        if sealed.chain_head != tr.chain_head {
            return Err("chain_head commitment mismatch");
        }

        self.assets = tr.next_assets;
        self.spent_nullifiers = tr.next_spent;
        self.notes = tr.next_notes;
        self.note_root = tr.note_root;
        self.valid_note_roots.insert(digest_key(&tr.note_root));
        for sr in &tr.shard_roots {
            self.valid_note_roots.insert(digest_key(sr));
        }
        self.chain_head = tr.chain_head;
        self.next_epoch += 1;

        Ok(VerifiedEpoch {
            epoch: sealed.epoch,
            prev_chain_head: sealed.prev_chain_head,
            imt_root: sealed.imt_root,
            note_root: sealed.note_root,
            batch_digest: sealed.batch_digest,
            chain_head: sealed.chain_head,
            tx_count: tr.tx_count,
        })
    }
}

impl Default for EpochChainVerifier {
    fn default() -> Self {
        Self::new()
    }
}

