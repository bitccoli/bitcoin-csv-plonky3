//! `csv-zk-p3`: Post-Quantum Plonky3 + WHIR + ML-KEM-768 ZK backend for `bitcoin-csv-plonky3`.
//!
//! Pure Rust (zero Lean / FFI runtime dependencies). Implements [`csv_core::EpochVerifier`],
//! [`csv_core::SpendProver`], and [`csv_core::SpendVerifier`] over `KoalaBear` + `Poseidon2` + `FRI`/`WHIR`.

pub mod bitcoin_anchor;
#[cfg(feature = "plonky3")]
pub mod p3;

use thiserror::Error;

pub use bitcoin_anchor::{decode_op_return, encode_op_return, AnchorMode, NullifierEntry};

#[cfg(all(feature = "plonky3", feature = "ml-kem"))]
pub use p3::kem::{
    derive_kem_keypair, kem_decapsulate, kem_encapsulate, MLKEM768_CT_BYTES, MLKEM768_EK_BYTES,
};
#[cfg(feature = "plonky3")]
pub use p3::hash::{bytes32_to_digest, digest_to_bytes32, Digest, IMT_DEPTH, ZERO_DIGEST};
#[cfg(feature = "plonky3")]
pub use p3::mint_air::{
    compute_issuer_pk, compute_mint_batch_sighash, compute_mint_sighash, compute_reg_sighash,
    sign_issuer_sighash, verify_issuer_sig, AssetRegistration, AuthorizedMint, AuthorizedMintBatch,
    MintBatchNote, SLH_DSA_128S_PK_BYTES, SLH_DSA_128S_SIG_BYTES,
};
#[cfg(feature = "plonky3")]
pub use p3::spend::{
    compute_note_cm, compute_nullifier, compute_owner, compute_spend_vm_contract_id,
    compute_swap_ctx_hash, prove_atomic_swap, prove_spend, verify_atomic_swap, verify_spend,
    AtomicSwapBundle, SpendBundle, SpendPublic, SpendVmOp, SpendWitness,
};
#[cfg(feature = "plonky3")]
pub use p3::sync::{
    build_digest_4ary_tree, build_interval_imt, build_sharded_interval_imt, compute_batch_digest,
    compute_batch_digest_with_batches, compute_chain_head, compute_sharded_note_root,
    genesis_chain_head, verify_digest_nonmem, AssetRegistryEntry, DigestNonMemProof,
    EpochChainVerifier, PqEpochLedger, SealedPqEpoch, ShardedIntervalImt, VerifiedEpoch,
    MAX_IMT_LEAVES, MAX_IMT_NULLIFIERS,
};

#[derive(Error, Debug)]
pub enum Error {
    #[error("plonky3 backend error: {0}")]
    P3(&'static str),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

#[cfg(feature = "plonky3")]
impl csv_core::EpochVerifier for EpochChainVerifier {
    type Epoch = SealedPqEpoch;
    type Verified = VerifiedEpoch;

    fn new_verifier() -> Self {
        EpochChainVerifier::new()
    }

    fn next_epoch(&self) -> u64 {
        self.next_epoch
    }

    fn decode_epoch(bytes: &[u8]) -> Result<Self::Epoch, csv_core::Error> {
        SealedPqEpoch::from_bytes(bytes).map_err(|e| csv_core::Error::InvalidInput(e.to_string()))
    }

    fn encode_epoch(epoch: &Self::Epoch) -> Result<Vec<u8>, csv_core::Error> {
        Ok(epoch.to_bytes())
    }

    fn verify_next_epoch(&mut self, epoch: &Self::Epoch) -> Result<Self::Verified, csv_core::Error> {
        self.verify_next(epoch)
            .map_err(|e| csv_core::Error::InvalidInput(e.to_string()))
    }

    fn to_checkpoint_bytes(&self) -> Vec<u8> {
        self.to_bytes()
    }

    fn from_checkpoint_bytes(bytes: &[u8]) -> Result<Self, csv_core::Error> {
        EpochChainVerifier::from_bytes(bytes).map_err(|e| csv_core::Error::InvalidInput(e.to_string()))
    }
}

/// Input for [`P3SpendBackend`] implementing [`csv_core::SpendProver`].
#[cfg(feature = "plonky3")]
#[derive(Clone, Debug)]
pub struct P3SpendInput {
    pub witness: SpendWitness,
    pub epoch: u64,
    pub prev_chain_head: Digest,
}

/// Plonky3 `SpendProver` / `SpendVerifier` adapter implementing `csv_core` traits.
#[cfg(feature = "plonky3")]
#[derive(Clone, Copy, Debug, Default)]
pub struct P3SpendBackend;

#[cfg(feature = "plonky3")]
impl csv_core::SpendProver for P3SpendBackend {
    type Witness = P3SpendInput;
    type Proof = SpendBundle;

    fn prove_spend(
        &self,
        input: &Self::Witness,
    ) -> Result<(Self::Proof, csv_core::SpendStatement), csv_core::Error> {
        let (bundle, pub_in) = prove_spend(&input.witness, input.epoch, input.prev_chain_head)
            .map_err(csv_core::Error::Backend)?;
        let stmt = csv_core::SpendStatement {
            epoch: pub_in.epoch,
            epoch_root: digest_to_bytes32(&pub_in.epoch_root),
            prev_chain_head: digest_to_bytes32(&pub_in.prev_chain_head),
            in_note_cm: digest_to_bytes32(&pub_in.in_note_cm),
            out0_cm: digest_to_bytes32(&pub_in.out0_cm),
            out1_cm: digest_to_bytes32(&pub_in.out1_cm),
            nullifier: digest_to_bytes32(&pub_in.nullifier),
            fee: pub_in.fee,
            contract_id: digest_to_bytes32(&pub_in.contract_id),
            ctx_hash: digest_to_bytes32(&pub_in.ctx_hash),
        };
        Ok((bundle, stmt))
    }
}

#[cfg(feature = "plonky3")]
impl csv_core::SpendVerifier for P3SpendBackend {
    type Proof = SpendBundle;

    fn verify_spend(
        &self,
        proof: &Self::Proof,
        public: &csv_core::SpendStatement,
    ) -> Result<(), csv_core::Error> {
        let pub_in = SpendPublic {
            epoch: public.epoch,
            epoch_root: bytes32_to_bytes(&public.epoch_root)?,
            prev_chain_head: bytes32_to_bytes(&public.prev_chain_head)?,
            in_note_cm: bytes32_to_bytes(&public.in_note_cm)?,
            out0_cm: bytes32_to_bytes(&public.out0_cm)?,
            out1_cm: bytes32_to_bytes(&public.out1_cm)?,
            nullifier: bytes32_to_bytes(&public.nullifier)?,
            fee: public.fee,
            contract_id: bytes32_to_bytes(&public.contract_id)?,
            ctx_hash: bytes32_to_bytes(&public.ctx_hash)?,
        };
        if verify_spend(proof, &pub_in) {
            Ok(())
        } else {
            Err(csv_core::Error::Backend("Plonky3 verify_spend failed"))
        }
    }
}

#[cfg(feature = "plonky3")]
fn bytes32_to_bytes(b: &[u8; 32]) -> Result<Digest, csv_core::Error> {
    bytes32_to_digest(b).map_err(csv_core::Error::Backend)
}
