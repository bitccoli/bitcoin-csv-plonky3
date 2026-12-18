//! Post-quantum FIPS 205 (`SLH-DSA-SHA2-128s`) issuer custody and supply-cap
//! authorization for [`AssetRegistration`] and [`AuthorizedMint`].
//!
//! Replaces custom `IssuerCustodyAir` and `MintCapAir` STARKs with NIST-standard
//! stateless hash-based signatures (`32 B` public key, `7,856 B` signature) and
//! native checked `u64` supply-cap enforcement in `EpochChainVerifier`.

use slh_dsa::signature::{Keypair, Signer, Verifier};
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};

use super::hash::{digest_to_bytes32, hash_domain, push_u64_limbs, Digest, ZERO_DIGEST};
use super::spend::compute_note_cm;

pub const DOM_REG_SIGHASH: u32 = 0x434d_000E;
pub const DOM_MINT_SIGHASH: u32 = 0x434d_000F;
pub const DOM_MINT_BATCH_SIGHASH: u32 = 0x434d_0010;

/// Size in bytes of a FIPS 205 `SLH-DSA-SHA2-128s` verifying (public) key.
pub const SLH_DSA_128S_PK_BYTES: usize = 32;
/// Size in bytes of a FIPS 205 `SLH-DSA-SHA2-128s` signature.
pub const SLH_DSA_128S_SIG_BYTES: usize = 7_856;

/// Derives a deterministic FIPS 205 `SLH-DSA-SHA2-128s` signing key from a
/// 248-bit issuer secret using `BLAKE2b-512` (3 × 16-byte seeds: `sk_seed`,
/// `sk_prf`, `pk_seed`).
pub fn derive_issuer_sk(issuer_secret: &Digest) -> SigningKey<Sha2_128s> {
    let secret_bytes = digest_to_bytes32(issuer_secret);
    let h = blake2b_simd::Params::new()
        .hash_length(48)
        .personal(b"cmyk-slh128s-v1\0")
        .hash(&secret_bytes);
    let b = h.as_bytes();
    SigningKey::<Sha2_128s>::slh_keygen_internal(&b[0..16], &b[16..32], &b[32..48])
}

/// Derives the 32-byte `SLH-DSA-SHA2-128s` verifying (public) key from `issuer_secret`.
pub fn compute_issuer_pk(issuer_secret: &Digest) -> [u8; SLH_DSA_128S_PK_BYTES] {
    let sk = derive_issuer_sk(issuer_secret);
    let vk_bytes = sk.verifying_key().to_bytes();
    let mut out = [0u8; SLH_DSA_128S_PK_BYTES];
    out.copy_from_slice(vk_bytes.as_slice());
    out
}

/// Signs a 248-bit CMYK sighash with deterministic `SLH-DSA-SHA2-128s`.
pub fn sign_issuer_sighash(issuer_secret: &Digest, sighash: &Digest) -> Vec<u8> {
    let sk = derive_issuer_sk(issuer_secret);
    let msg = digest_to_bytes32(sighash);
    let sig: Signature<Sha2_128s> = sk.sign(&msg);
    sig.to_bytes().to_vec()
}

/// Verifies a `SLH-DSA-SHA2-128s` signature against a 32-byte `issuer_pk` and `sighash`.
pub fn verify_issuer_sig(
    issuer_pk: &[u8; SLH_DSA_128S_PK_BYTES],
    sighash: &Digest,
    sig_bytes: &[u8],
) -> bool {
    let Ok(vk) = VerifyingKey::<Sha2_128s>::try_from(issuer_pk.as_slice()) else {
        return false;
    };
    let Ok(sig) = Signature::<Sha2_128s>::try_from(sig_bytes) else {
        return false;
    };
    let msg = digest_to_bytes32(sighash);
    vk.verify(&msg, &sig).is_ok()
}

fn push_bytes32_limbs(out: &mut Vec<super::Val>, bytes: &[u8; 32]) {
    use p3_field::PrimeCharacteristicRing;
    for chunk in bytes.chunks_exact(2) {
        let limb = u16::from_le_bytes([chunk[0], chunk[1]]) as u32;
        out.push(super::Val::from_u32(limb));
    }
}

/// Computes the domain-separated sighash for an [`AssetRegistration`].
pub fn compute_reg_sighash(
    asset: &Digest,
    issuer_pk: &[u8; SLH_DSA_128S_PK_BYTES],
    cap: u64,
    epoch: u64,
    prev_chain_head: &Digest,
) -> Digest {
    let mut inputs = Vec::with_capacity(40);
    inputs.extend_from_slice(asset);
    push_bytes32_limbs(&mut inputs, issuer_pk);
    push_u64_limbs(&mut inputs, cap);
    push_u64_limbs(&mut inputs, epoch);
    inputs.extend_from_slice(prev_chain_head);
    hash_domain(DOM_REG_SIGHASH, &inputs)
}

/// Computes the domain-separated sighash for an [`AuthorizedMint`].
pub fn compute_mint_sighash(
    asset: &Digest,
    note_cm: &Digest,
    before: u64,
    after: u64,
    cap: u64,
    epoch: u64,
    prev_chain_head: &Digest,
) -> Digest {
    let mut inputs = Vec::with_capacity(40);
    inputs.extend_from_slice(asset);
    inputs.extend_from_slice(note_cm);
    for v in [before, after, cap, epoch] {
        push_u64_limbs(&mut inputs, v);
    }
    inputs.extend_from_slice(prev_chain_head);
    hash_domain(DOM_MINT_SIGHASH, &inputs)
}

/// Authorized asset registration signed by the issuer's `SLH-DSA-SHA2-128s` key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRegistration {
    pub asset: Digest,
    pub issuer_pk: [u8; SLH_DSA_128S_PK_BYTES],
    pub cap: u64,
    pub issuer_sig: Vec<u8>,
}

impl AssetRegistration {
    pub fn prove(
        asset: Digest,
        issuer_secret: &Digest,
        cap: u64,
        epoch: u64,
        prev_chain_head: Digest,
    ) -> Result<Self, &'static str> {
        if cap == 0 {
            return Err("asset cap must be non-zero");
        }
        let issuer_pk = compute_issuer_pk(issuer_secret);
        let sighash = compute_reg_sighash(&asset, &issuer_pk, cap, epoch, &prev_chain_head);
        let issuer_sig = sign_issuer_sighash(issuer_secret, &sighash);
        Ok(Self {
            asset,
            issuer_pk,
            cap,
            issuer_sig,
        })
    }
}

/// Authorized asset mint signed by the issuer's `SLH-DSA-SHA2-128s` key and
/// bound to `compute_note_cm` and checked `u64` supply-cap bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedMint {
    pub asset: Digest,
    pub issuer_pk: [u8; SLH_DSA_128S_PK_BYTES],
    pub value: u64,
    pub owner: Digest,
    pub state: Digest,
    pub contract_id: Digest,
    pub params_hash: Digest,
    pub rho: Digest,
    pub before: u64,
    pub after: u64,
    pub cap: u64,
    pub note_cm: Digest,
    pub issuer_sig: Vec<u8>,
}

impl AuthorizedMint {
    /// Proves an authorized mint for an arbitrary (plain or stateful covenant) note.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_note(
        asset: Digest,
        issuer_secret: &Digest,
        value: u64,
        owner: Digest,
        state: Digest,
        contract_id: Digest,
        params_hash: Digest,
        rho: Digest,
        before: u64,
        cap: u64,
        epoch: u64,
        prev_chain_head: Digest,
    ) -> Result<Self, &'static str> {
        if value == 0 {
            return Err("mint value must be non-zero");
        }
        let after = before.checked_add(value).ok_or("mint supply overflow")?;
        if after > cap {
            return Err("mint exceeds supply cap");
        }
        let issuer_pk = compute_issuer_pk(issuer_secret);
        let note_cm = compute_note_cm(
            value,
            &asset,
            &owner,
            &state,
            &contract_id,
            &params_hash,
            &rho,
        );
        let sighash =
            compute_mint_sighash(&asset, &note_cm, before, after, cap, epoch, &prev_chain_head);
        let issuer_sig = sign_issuer_sighash(issuer_secret, &sighash);
        Ok(Self {
            asset,
            issuer_pk,
            value,
            owner,
            state,
            contract_id,
            params_hash,
            rho,
            before,
            after,
            cap,
            note_cm,
            issuer_sig,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prove_plain(
        asset: Digest,
        issuer_secret: &Digest,
        value: u64,
        owner: Digest,
        rho: Digest,
        before: u64,
        cap: u64,
        epoch: u64,
        prev_chain_head: Digest,
    ) -> Result<Self, &'static str> {
        Self::prove_note(
            asset,
            issuer_secret,
            value,
            owner,
            ZERO_DIGEST,
            ZERO_DIGEST,
            ZERO_DIGEST,
            rho,
            before,
            cap,
            epoch,
            prev_chain_head,
        )
    }
}

/// A single minted note entry inside an [`AuthorizedMintBatch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintBatchNote {
    pub value: u64,
    pub owner: Digest,
    pub state: Digest,
    pub contract_id: Digest,
    pub params_hash: Digest,
    pub rho: Digest,
    pub note_cm: Digest,
}

impl MintBatchNote {
    /// Constructs a note entry (plain or stateful covenant) and computes its canonical `note_cm`.
    pub fn new(
        value: u64,
        asset: &Digest,
        owner: Digest,
        state: Digest,
        contract_id: Digest,
        params_hash: Digest,
        rho: Digest,
    ) -> Self {
        let note_cm = compute_note_cm(
            value,
            asset,
            &owner,
            &state,
            &contract_id,
            &params_hash,
            &rho,
        );
        Self {
            value,
            owner,
            state,
            contract_id,
            params_hash,
            rho,
            note_cm,
        }
    }

    /// Constructs a plain-note entry (`state = contract_id = params_hash = ZERO_DIGEST`).
    pub fn plain(value: u64, asset: &Digest, owner: Digest, rho: Digest) -> Self {
        Self::new(
            value,
            asset,
            owner,
            ZERO_DIGEST,
            ZERO_DIGEST,
            ZERO_DIGEST,
            rho,
        )
    }
}

/// Computes the domain-separated sighash for an [`AuthorizedMintBatch`],
/// binding the asset, every minted note commitment in order, supply bounds,
/// epoch, and `prev_chain_head`.
pub fn compute_mint_batch_sighash(
    asset: &Digest,
    notes: &[MintBatchNote],
    before: u64,
    after: u64,
    cap: u64,
    epoch: u64,
    prev_chain_head: &Digest,
) -> Digest {
    use p3_field::PrimeCharacteristicRing;
    let mut inputs = Vec::with_capacity(33 + notes.len() * 8);
    inputs.extend_from_slice(asset);
    inputs.push(super::Val::from_u32(notes.len() as u32));
    for n in notes {
        inputs.extend_from_slice(&n.note_cm);
    }
    for v in [before, after, cap, epoch] {
        push_u64_limbs(&mut inputs, v);
    }
    inputs.extend_from_slice(prev_chain_head);
    hash_domain(DOM_MINT_BATCH_SIGHASH, &inputs)
}

/// Batched asset mint authorizing `N >= 1` notes for a single asset in one epoch
/// with a single FIPS 205 `SLH-DSA-SHA2-128s` signature (`7,856 B` total).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedMintBatch {
    pub asset: Digest,
    pub issuer_pk: [u8; SLH_DSA_128S_PK_BYTES],
    pub notes: Vec<MintBatchNote>,
    pub before: u64,
    pub after: u64,
    pub cap: u64,
    pub issuer_sig: Vec<u8>,
}

impl AuthorizedMintBatch {
    /// Signs a batch of minted notes for `asset` with a single `SLH-DSA-SHA2-128s` signature.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        asset: Digest,
        issuer_secret: &Digest,
        notes: Vec<MintBatchNote>,
        before: u64,
        cap: u64,
        epoch: u64,
        prev_chain_head: Digest,
    ) -> Result<Self, &'static str> {
        if notes.is_empty() {
            return Err("mint batch must contain at least one note");
        }
        let mut running = before;
        for n in &notes {
            if n.value == 0 {
                return Err("mint value must be non-zero");
            }
            let expected_cm = compute_note_cm(
                n.value,
                &asset,
                &n.owner,
                &n.state,
                &n.contract_id,
                &n.params_hash,
                &n.rho,
            );
            if n.note_cm != expected_cm {
                return Err("mint batch note commitment mismatch");
            }
            running = running
                .checked_add(n.value)
                .ok_or("mint batch supply overflow")?;
        }
        if running > cap {
            return Err("mint batch exceeds supply cap");
        }
        let issuer_pk = compute_issuer_pk(issuer_secret);
        let sighash = compute_mint_batch_sighash(
            &asset,
            &notes,
            before,
            running,
            cap,
            epoch,
            &prev_chain_head,
        );
        let issuer_sig = sign_issuer_sighash(issuer_secret, &sighash);
        Ok(Self {
            asset,
            issuer_pk,
            notes,
            before,
            after: running,
            cap,
            issuer_sig,
        })
    }
}
