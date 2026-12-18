use std::collections::{BTreeMap, BTreeSet};

use p3_field::PrimeField32;

use crate::p3::hash::{digest_lt, Digest, IMT_DEPTH};
use crate::p3::mint_air::{AssetRegistration, AuthorizedMint, AuthorizedMintBatch};
use crate::p3::spend::{AtomicSwapBundle, SpendBundle, SpendPublic};

#[cfg(feature = "whir-recursion")]
use super::epoch_air::{
    deserialize_whir_proof, epoch_transition_pis_u32, prove_epoch_transition, serialize_whir_proof,
};
use super::imt::{build_digest_4ary_tree, DigestNonMemProof};
use super::verifier::apply_epoch_batch;
use super::{digest_key, genesis_chain_head, AssetRegistryEntry, SealedPqEpoch, MAX_IMT_LEAVES};

/// In-memory PQ Epoch Ledger sealing epochs from authenticated registrations,
/// authorized mints, and verified `SpendBundle`s.
#[derive(Default)]
pub struct PqEpochLedger {
    pub epoch: u64,
    pub chain_head: Digest,
    pub notes: Vec<Digest>,
    pub note_root: Digest,
    pub valid_note_roots: BTreeSet<[u32; 8]>,
    pub assets: BTreeMap<[u32; 8], AssetRegistryEntry>,
    pub spent_nullifiers: BTreeSet<[u32; 8]>,
    pub epochs: BTreeMap<u64, SealedPqEpoch>,
}

impl PqEpochLedger {
    pub fn new() -> Self {
        let (note_root, _) = build_digest_4ary_tree(&[]).expect("empty tree fits");
        let mut valid_note_roots = BTreeSet::new();
        valid_note_roots.insert(digest_key(&note_root));
        Self {
            epoch: 0,
            chain_head: genesis_chain_head(),
            notes: Vec::new(),
            note_root,
            valid_note_roots,
            assets: BTreeMap::new(),
            spent_nullifiers: BTreeSet::new(),
            epochs: BTreeMap::new(),
        }
    }

    /// Returns the 4-ary IMT inclusion path for `cm` against its shard's authenticated root.
    pub fn note_inclusion_path(
        &self,
        cm: &Digest,
    ) -> Result<([([Digest; 4], usize); IMT_DEPTH], Digest), &'static str> {
        let idx = self
            .notes
            .iter()
            .position(|c| c == cm)
            .ok_or("note commitment not found in ledger")?;
        let shard_idx = idx / MAX_IMT_LEAVES;
        let local_idx = idx % MAX_IMT_LEAVES;
        let start = shard_idx * MAX_IMT_LEAVES;
        let end = (start + MAX_IMT_LEAVES).min(self.notes.len());
        let (shard_root, paths) = build_digest_4ary_tree(&self.notes[start..end])?;
        Ok((paths[local_idx], shard_root))
    }

    /// Seals the current `epoch` from authenticated `registrations`, `mints`, and `spends`.
    pub fn seal_epoch(
        &mut self,
        registrations: Vec<AssetRegistration>,
        mints: Vec<AuthorizedMint>,
        spends: Vec<(SpendBundle, SpendPublic)>,
    ) -> Result<SealedPqEpoch, &'static str> {
        self.seal_epoch_with_batches(registrations, mints, Vec::new(), spends)
    }

    /// Seals the current `epoch` from authenticated `registrations`, single `mints`,
    /// batched `mint_batches` (1 `SLH-DSA-SHA2-128s` signature per asset batch), and `spends`.
    pub fn seal_epoch_with_batches(
        &mut self,
        registrations: Vec<AssetRegistration>,
        mints: Vec<AuthorizedMint>,
        mint_batches: Vec<AuthorizedMintBatch>,
        spends: Vec<(SpendBundle, SpendPublic)>,
    ) -> Result<SealedPqEpoch, &'static str> {
        self.seal_epoch_full(registrations, mints, mint_batches, spends, Vec::new())
    }

    /// Seals the current `epoch` from registrations, mints, mint batches, spends, and paired atomic swaps.
    pub fn seal_epoch_full(
        &mut self,
        registrations: Vec<AssetRegistration>,
        mints: Vec<AuthorizedMint>,
        mint_batches: Vec<AuthorizedMintBatch>,
        spends: Vec<(SpendBundle, SpendPublic)>,
        swaps: Vec<AtomicSwapBundle>,
    ) -> Result<SealedPqEpoch, &'static str> {
        self.seal_epoch_with(registrations, mints, mint_batches, spends, swaps, |_, _| {
            Ok(())
        })
    }

    fn seal_epoch_with(
        &mut self,
        registrations: Vec<AssetRegistration>,
        mints: Vec<AuthorizedMint>,
        mint_batches: Vec<AuthorizedMintBatch>,
        spends: Vec<(SpendBundle, SpendPublic)>,
        swaps: Vec<AtomicSwapBundle>,
        prepare: impl FnOnce(&mut SealedPqEpoch, u32) -> Result<(), &'static str>,
    ) -> Result<SealedPqEpoch, &'static str> {
        let cur_epoch = self.epoch;
        let prev_chain_head = self.chain_head;

        let tr = apply_epoch_batch(
            cur_epoch,
            &prev_chain_head,
            &self.assets,
            &self.valid_note_roots,
            &self.spent_nullifiers,
            &self.notes,
            &registrations,
            &mints,
            &mint_batches,
            &spends,
            &swaps,
        )?;

        #[cfg(feature = "whir-recursion")]
        let transition_proof = prove_epoch_transition(
            cur_epoch,
            &prev_chain_head,
            &tr.imt_root,
            &tr.note_root,
            &tr.batch_digest,
            &tr.chain_head,
            tr.tx_count,
        )?;

        let mut sealed = SealedPqEpoch {
            epoch: cur_epoch,
            prev_chain_head,
            imt_root: tr.imt_root,
            note_root: tr.note_root,
            batch_digest: tr.batch_digest,
            chain_head: tr.chain_head,
            registrations,
            mints,
            mint_batches,
            spends,
            swaps,
            #[cfg(feature = "whir-recursion")]
            transition_proof,
            #[cfg(not(feature = "whir-recursion"))]
            transition_proof: Vec::new(),
            whir_proof: None,
            sharded_imt: tr.sharded_imt,
        };
        prepare(&mut sealed, tr.tx_count)?;
        self.assets = tr.next_assets;
        self.spent_nullifiers = tr.next_spent;
        self.notes = tr.next_notes;
        self.note_root = tr.note_root;
        self.valid_note_roots.insert(digest_key(&tr.note_root));
        for sr in &tr.shard_roots {
            self.valid_note_roots.insert(digest_key(sr));
        }
        self.epochs.insert(cur_epoch, sealed.clone());
        self.chain_head = tr.chain_head;
        self.epoch += 1;
        Ok(sealed)
    }

    pub fn seal_epoch_spends(
        &mut self,
        spends: Vec<(SpendBundle, SpendPublic)>,
    ) -> Result<SealedPqEpoch, &'static str> {
        self.seal_epoch(Vec::new(), Vec::new(), spends)
    }

    /// Seals the epoch from verified spends AND runs WHIR-in-WHIR recursion
    /// bound to the 45-element `EpochTransitionAir` statement (folding the
    /// previous epoch's WHIR proof when present).
    #[cfg(feature = "whir-recursion")]
    pub fn seal_epoch_spends_with_whir_recursion(
        &mut self,
        spends: Vec<(SpendBundle, SpendPublic)>,
    ) -> Result<SealedPqEpoch, &'static str> {
        let prev_whir = self
            .epoch
            .checked_sub(1)
            .and_then(|epoch| self.epochs.get(&epoch))
            .and_then(|prev| prev.whir_proof.as_ref().map(|bytes| (prev, bytes)))
            .map(|(prev, bytes)| {
                let proof = deserialize_whir_proof(bytes)?;
                let publics = epoch_transition_pis_u32(
                    prev.epoch,
                    &prev.prev_chain_head,
                    &prev.imt_root,
                    &prev.note_root,
                    &prev.batch_digest,
                    &prev.chain_head,
                    (prev.spends.len() + prev.swaps.len() * 2) as u32,
                );
                Ok((proof, publics))
            })
            .transpose()?;
        self.seal_epoch_with(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            spends,
            Vec::new(),
            |sealed, tx_count| {
                let publics = epoch_transition_pis_u32(
                    sealed.epoch,
                    &sealed.prev_chain_head,
                    &sealed.imt_root,
                    &sealed.note_root,
                    &sealed.batch_digest,
                    &sealed.chain_head,
                    tx_count,
                );
                let proof = match prev_whir {
                    Some((prev_proof, prev_publics)) => {
                        csv_p3_recursion::fold_epoch_transition_whir(
                            &prev_proof,
                            &prev_publics,
                            &publics,
                        )
                    }
                    None => csv_p3_recursion::prove_epoch_transition_whir(&publics),
                }
                .map_err(|_| "whir-in-whir epoch recursion failed")?;
                sealed.whir_proof = Some(serialize_whir_proof(&proof)?);
                Ok(())
            },
        )
    }

    /// Generates 248-bit `DigestNonMemProof`s for a batch of `(epoch, nullifier)` queries.
    pub fn prove_absent_batch(
        &self,
        queries: &[(u64, Digest)],
    ) -> Result<Vec<(u64, DigestNonMemProof)>, &'static str> {
        let mut out = Vec::with_capacity(queries.len());
        for &(epoch, nf) in queries {
            let sealed = self
                .epochs
                .get(&epoch)
                .ok_or("requested epoch not sealed")?;
            let sh = &sealed.sharded_imt;
            let b_idx = if sh.num_buckets == 1 {
                0
            } else {
                (nf[0].as_canonical_u32() as usize) % sh.num_buckets
            };
            let idx = sh.bucket_intervals[b_idx]
                .iter()
                .position(|(lo, hi)| digest_lt(lo, &nf) && digest_lt(&nf, hi))
                .ok_or("nullifier is present or out of bounds")?;
            let (lo, hi) = sh.bucket_intervals[b_idx][idx];
            let bucket_path = if sh.num_buckets == 1 {
                None
            } else {
                Some((sh.top_paths[b_idx], b_idx, sh.num_buckets))
            };
            out.push((
                epoch,
                DigestNonMemProof {
                    lo,
                    hi,
                    path: sh.bucket_paths[b_idx][idx],
                    bucket_path,
                },
            ));
        }
        Ok(out)
    }
}
