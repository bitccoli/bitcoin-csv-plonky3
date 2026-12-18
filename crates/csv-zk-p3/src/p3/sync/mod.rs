//! PQ `EpochTransitionAir`, `EpochChainVerifier`,
//! and locally-verified `VerifiedEpoch` state transitions sealed from verified
//! `SpendBundle`s over authenticated `note_root`, cumulative `nf_root`, and `batch_digest`.

use p3_field::{PrimeCharacteristicRing, PrimeField32};

use super::hash::{
    hash_domain, push_u64_limbs, Digest, DOM_CHAIN, DOM_IMT_LEAF, IMT_DEPTH, KOALA_P, ZERO_DIGEST,
};
use super::mint_air::{
    AssetRegistration, AuthorizedMint, AuthorizedMintBatch, SLH_DSA_128S_PK_BYTES,
};
use super::spend::{AtomicSwapBundle, SpendBundle, SpendPublic};
use super::Val;

/// Maximum leaves in a depth-7 4-ary IMT (`4^7 = 16,384`).
pub const MAX_IMT_LEAVES: usize = 1 << (2 * IMT_DEPTH); // 16,384
/// Maximum nullifiers in an interval IMT (`16,383` nullifiers -> `16,384` intervals).
pub const MAX_IMT_NULLIFIERS: usize = MAX_IMT_LEAVES - 1;

pub const DOM_BATCH: u32 = 0x434d_000B;

pub fn max_digest() -> Digest {
    [Val::from_u32(KOALA_P - 1); 8]
}

pub(super) fn digest_key(d: &Digest) -> [u32; 8] {
    let mut k = [0u32; 8];
    for i in 0..8 {
        k[7 - i] = d[i].as_canonical_u32();
    }
    k
}

pub fn imt_digest_leaf(lo: &Digest, hi: &Digest) -> Digest {
    let mut inputs = Vec::with_capacity(16);
    inputs.extend_from_slice(lo);
    inputs.extend_from_slice(hi);
    hash_domain(DOM_IMT_LEAF, &inputs)
}

/// Version tag for canonical batch-digest encoding (injective 16-bit `u64` limbs).
pub const BATCH_FORMAT_V1: u32 = 1;
/// Version tag for batch-digest encoding including [`AuthorizedMintBatch`] entries.
pub const BATCH_FORMAT_V2: u32 = 2;

/// Canonical batch digest committing to all asset registrations, authorized mints,
/// and accepted spends (`in_note_cm`, `out0_cm`, `out1_cm`, `nullifier`, `fee`) in order.
pub fn compute_batch_digest(
    registrations: &[AssetRegistration],
    mints: &[AuthorizedMint],
    spends: &[(SpendBundle, SpendPublic)],
) -> Digest {
    let mut inputs = Vec::with_capacity(
        4 + registrations.len() * 20 + mints.len() * 36 + spends.len() * 36,
    );
    inputs.push(Val::from_u32(BATCH_FORMAT_V1));
    inputs.push(Val::from_u32(registrations.len() as u32));
    inputs.push(Val::from_u32(mints.len() as u32));
    inputs.push(Val::from_u32(spends.len() as u32));
    for r in registrations {
        inputs.extend_from_slice(&r.asset);
        for chunk in r.issuer_pk.chunks_exact(2) {
            inputs.push(Val::from_u32(u16::from_le_bytes([chunk[0], chunk[1]]) as u32));
        }
        push_u64_limbs(&mut inputs, r.cap);
    }
    for m in mints {
        inputs.extend_from_slice(&m.asset);
        for chunk in m.issuer_pk.chunks_exact(2) {
            inputs.push(Val::from_u32(u16::from_le_bytes([chunk[0], chunk[1]]) as u32));
        }
        inputs.extend_from_slice(&m.note_cm);
        for v in [m.before, m.after, m.cap] {
            push_u64_limbs(&mut inputs, v);
        }
    }
    for (_, p) in spends {
        inputs.extend_from_slice(&p.in_note_cm);
        inputs.extend_from_slice(&p.out0_cm);
        inputs.extend_from_slice(&p.out1_cm);
        inputs.extend_from_slice(&p.nullifier);
        push_u64_limbs(&mut inputs, p.fee);
    }
    hash_domain(DOM_BATCH, &inputs)
}

/// Canonical batch digest including [`AuthorizedMintBatch`] and [`AtomicSwapBundle`] entries.
/// When both `mint_batches` and `swaps` are empty, delegates to [`compute_batch_digest`] (`BATCH_FORMAT_V1`).
pub fn compute_batch_digest_with_batches(
    registrations: &[AssetRegistration],
    mints: &[AuthorizedMint],
    mint_batches: &[AuthorizedMintBatch],
    spends: &[(SpendBundle, SpendPublic)],
) -> Digest {
    compute_batch_digest_v2(registrations, mints, mint_batches, spends, &[])
}

/// Canonical `BATCH_FORMAT_V2` batch digest committing to registrations, single mints,
/// mint batches, standalone spends, and paired [`AtomicSwapBundle`]s (including `ctx_hash`).
pub fn compute_batch_digest_v2(
    registrations: &[AssetRegistration],
    mints: &[AuthorizedMint],
    mint_batches: &[AuthorizedMintBatch],
    spends: &[(SpendBundle, SpendPublic)],
    swaps: &[AtomicSwapBundle],
) -> Digest {
    if mint_batches.is_empty() && swaps.is_empty() {
        return compute_batch_digest(registrations, mints, spends);
    }
    let batch_notes_total: usize = mint_batches.iter().map(|b| b.notes.len()).sum();
    let mut inputs = Vec::with_capacity(
        6 + registrations.len() * 28
            + mints.len() * 44
            + mint_batches.len() * 37
            + batch_notes_total * 8
            + spends.len() * 36
            + swaps.len() * 88,
    );
    inputs.push(Val::from_u32(BATCH_FORMAT_V2));
    inputs.push(Val::from_u32(registrations.len() as u32));
    inputs.push(Val::from_u32(mints.len() as u32));
    inputs.push(Val::from_u32(mint_batches.len() as u32));
    inputs.push(Val::from_u32(spends.len() as u32));
    inputs.push(Val::from_u32(swaps.len() as u32));
    for r in registrations {
        inputs.extend_from_slice(&r.asset);
        for chunk in r.issuer_pk.chunks_exact(2) {
            inputs.push(Val::from_u32(u16::from_le_bytes([chunk[0], chunk[1]]) as u32));
        }
        push_u64_limbs(&mut inputs, r.cap);
    }
    for m in mints {
        inputs.extend_from_slice(&m.asset);
        for chunk in m.issuer_pk.chunks_exact(2) {
            inputs.push(Val::from_u32(u16::from_le_bytes([chunk[0], chunk[1]]) as u32));
        }
        inputs.extend_from_slice(&m.note_cm);
        for v in [m.before, m.after, m.cap] {
            push_u64_limbs(&mut inputs, v);
        }
    }
    for b in mint_batches {
        inputs.extend_from_slice(&b.asset);
        for chunk in b.issuer_pk.chunks_exact(2) {
            inputs.push(Val::from_u32(u16::from_le_bytes([chunk[0], chunk[1]]) as u32));
        }
        inputs.push(Val::from_u32(b.notes.len() as u32));
        for n in &b.notes {
            inputs.extend_from_slice(&n.note_cm);
        }
        for v in [b.before, b.after, b.cap] {
            push_u64_limbs(&mut inputs, v);
        }
    }
    for (_, p) in spends {
        inputs.extend_from_slice(&p.in_note_cm);
        inputs.extend_from_slice(&p.out0_cm);
        inputs.extend_from_slice(&p.out1_cm);
        inputs.extend_from_slice(&p.nullifier);
        push_u64_limbs(&mut inputs, p.fee);
    }
    for s in swaps {
        for p in [&s.leg_a.1, &s.leg_b.1] {
            inputs.extend_from_slice(&p.in_note_cm);
            inputs.extend_from_slice(&p.out0_cm);
            inputs.extend_from_slice(&p.out1_cm);
            inputs.extend_from_slice(&p.nullifier);
            inputs.extend_from_slice(&p.ctx_hash);
            push_u64_limbs(&mut inputs, p.fee);
        }
    }
    hash_domain(DOM_BATCH, &inputs)
}

/// Computes the 248-bit Poseidon2 epoch chain head committing to `prev_head`,
/// cumulative `nf_root`, resulting `note_root`, `batch_digest`, and `epoch` (4 × 16-bit limbs).
pub fn compute_chain_head(
    prev_head: &Digest,
    nf_root: &Digest,
    note_root: &Digest,
    batch_digest: &Digest,
    epoch: u64,
) -> Digest {
    let mut inputs = Vec::with_capacity(36);
    inputs.extend_from_slice(prev_head);
    inputs.extend_from_slice(nf_root);
    inputs.extend_from_slice(note_root);
    inputs.extend_from_slice(batch_digest);
    push_u64_limbs(&mut inputs, epoch);
    hash_domain(DOM_CHAIN, &inputs)
}


mod codec;
pub(crate) use codec::MAX_TOTAL_EPOCH_WIRE_BYTES;
#[cfg(feature = "whir-recursion")]
mod epoch_air;
mod imt;
mod ledger;
mod verifier;

#[cfg(feature = "whir-recursion")]
pub use epoch_air::{
    deserialize_whir_proof, prove_epoch_transition, serialize_whir_proof, verify_epoch_transition,
    EpochTransRow, EpochTransitionAir,
};
pub use imt::{
    build_digest_4ary_tree, build_interval_imt, build_sharded_interval_imt,
    compute_sharded_note_root, sharded_imt_commitment, verify_digest_nonmem, DigestNonMemProof,
    ShardedIntervalImt,
};
pub use ledger::PqEpochLedger;
pub use verifier::EpochChainVerifier;

/// Per-asset issuer state tracked by [`EpochChainVerifier`] and [`PqEpochLedger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRegistryEntry {
    pub issuer_pk: [u8; SLH_DSA_128S_PK_BYTES],
    pub minted: u64,
    pub cap: u64,
}

/// A sealed epoch in the PQ ledger containing authenticated asset registrations,
/// authorized mints, verified `SpendBundle`s, cumulative `imt_root` (nullifier root),
/// resulting `note_root`, `batch_digest`, `chain_head`, and `EpochTransitionAir` proof.
#[derive(Clone, Debug)]
pub struct SealedPqEpoch {
    pub epoch: u64,
    pub prev_chain_head: Digest,
    pub imt_root: Digest,
    pub note_root: Digest,
    pub batch_digest: Digest,
    pub chain_head: Digest,
    pub registrations: Vec<AssetRegistration>,
    pub mints: Vec<AuthorizedMint>,
    pub mint_batches: Vec<AuthorizedMintBatch>,
    pub spends: Vec<(SpendBundle, SpendPublic)>,
    pub swaps: Vec<AtomicSwapBundle>,
    /// Optional transition proof bytes, checked separately from epoch acceptance.
    pub transition_proof: Vec<u8>,
    /// Optional recursive proof bytes, retained across build profiles.
    pub whir_proof: Option<Vec<u8>>,
    pub sharded_imt: ShardedIntervalImt,
}

/// Locally verified epoch state. Fields are private so a `VerifiedEpoch` can
/// only be constructed via [`EpochChainVerifier::verify_next`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEpoch {
    epoch: u64,
    prev_chain_head: Digest,
    imt_root: Digest,
    note_root: Digest,
    batch_digest: Digest,
    chain_head: Digest,
    tx_count: u32,
}

impl VerifiedEpoch {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn prev_chain_head(&self) -> &Digest {
        &self.prev_chain_head
    }
    pub fn imt_root(&self) -> &Digest {
        &self.imt_root
    }
    pub fn note_root(&self) -> &Digest {
        &self.note_root
    }
    pub fn batch_digest(&self) -> &Digest {
        &self.batch_digest
    }
    pub fn chain_head(&self) -> &Digest {
        &self.chain_head
    }
    pub fn tx_count(&self) -> u32 {
        self.tx_count
    }

    /// Checks optional proof attachments against this locally replayed epoch.
    #[cfg(feature = "whir-recursion")]
    pub fn verify_attached_proofs(&self, sealed: &SealedPqEpoch) -> Result<(), &'static str> {
        if !verify_epoch_transition(
            &sealed.transition_proof,
            self.epoch,
            &self.prev_chain_head,
            &self.imt_root,
            &self.note_root,
            &self.batch_digest,
            &self.chain_head,
            self.tx_count,
        ) {
            return Err("epoch transition proof missing or invalid");
        }
        if let Some(bytes) = &sealed.whir_proof {
            let proof = deserialize_whir_proof(bytes)?;
            let publics = epoch_air::epoch_transition_pis_u32(
                self.epoch,
                &self.prev_chain_head,
                &self.imt_root,
                &self.note_root,
                &self.batch_digest,
                &self.chain_head,
                self.tx_count,
            );
            csv_p3_recursion::verify_epoch_transition_whir(&proof, &publics)
                .map_err(|_| "whir epoch recursion proof invalid")?;
        }
        Ok(())
    }
}


/// Genesis chain head (`[1, 0, ..., 0]`).
pub fn genesis_chain_head() -> Digest {
    let mut d = ZERO_DIGEST;
    d[0] = Val::ONE;
    d
}

