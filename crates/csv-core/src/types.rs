//! Canonical backend-agnostic types and errors for Bitcoin CSV.

use thiserror::Error;

/// Canonical 32-byte digest used across anchors, commitments, nullifiers, and asset IDs.
pub type Digest32 = [u8; 32];

/// Zero 32-byte digest sentinel.
pub const ZERO_DIGEST32: Digest32 = [0u8; 32];

/// Public statement proved by any shielded spend backend (Plonky3 STARK or VOLEitH).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendStatement {
    pub epoch: u64,
    pub epoch_root: Digest32,
    pub prev_chain_head: Digest32,
    pub in_note_cm: Digest32,
    pub out0_cm: Digest32,
    pub out1_cm: Digest32,
    pub nullifier: Digest32,
    pub fee: u64,
    pub contract_id: Digest32,
    pub ctx_hash: Digest32,
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("backend error: {0}")]
    Backend(&'static str),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("opening error: {0}")]
    Opening(String),
    #[error("anchor error: {0}")]
    Anchor(String),
}
