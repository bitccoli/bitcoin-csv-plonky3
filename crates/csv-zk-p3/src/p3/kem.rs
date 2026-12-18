//! Post-Quantum Key Encapsulation (FIPS 203 ML-KEM-768) for CMYK note openings.
//!
//! Replaces Pallas ECDH (`ecdh.rs`) in Phase 6 so encrypted stateful note
//! openings (`csv-wallet/src/opening.rs`) are 100% post-quantum secure.

use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, MlKem768, Seed};

pub const MLKEM768_EK_BYTES: usize = 1184;
pub const MLKEM768_CT_BYTES: usize = 1088;

/// Deterministically derives an ML-KEM-768 `(dk_seed_64, ek_1184)` pair from a 32-byte wallet seed.
pub fn derive_kem_keypair(wallet_seed: &[u8; 32]) -> ([u8; 64], Vec<u8>) {
    let mut d_hash = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"cmyk-mlkem-d-v1\0")
        .hash(wallet_seed);
    let mut z_hash = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"cmyk-mlkem-z-v1\0")
        .hash(wallet_seed);
    let mut seed_bytes = [0u8; 64];
    seed_bytes[..32].copy_from_slice(d_hash.as_bytes());
    seed_bytes[32..].copy_from_slice(z_hash.as_bytes());
    let _ = (&mut d_hash, &mut z_hash);

    let seed: Seed = seed_bytes.into();
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
    let ek_bytes = dk.encapsulation_key().to_bytes().to_vec();
    (seed_bytes, ek_bytes)
}

/// Encapsulates a 32-byte shared secret to a recipient's 1184-byte ML-KEM-768 encapsulation key.
pub fn kem_encapsulate(ek_bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32]), &'static str> {
    if ek_bytes.len() != MLKEM768_EK_BYTES {
        return Err("invalid ML-KEM-768 encapsulation key length");
    }
    let ek_arr: &[u8; MLKEM768_EK_BYTES] = ek_bytes.try_into().map_err(|_| "bad ek len")?;
    let ek = EncapsulationKey::<MlKem768>::new(ek_arr.into())
        .map_err(|_| "invalid ML-KEM-768 encapsulation key")?;
    let (ct, ss) = ek.encapsulate();
    let mut shared = [0u8; 32];
    shared.copy_from_slice(ss.as_slice());
    Ok((ct.as_slice().to_vec(), shared))
}

/// Decapsulates a 1088-byte ML-KEM-768 ciphertext using the 64-byte deterministic seed.
pub fn kem_decapsulate(seed_64: &[u8; 64], ct_bytes: &[u8]) -> Result<[u8; 32], &'static str> {
    if ct_bytes.len() != MLKEM768_CT_BYTES {
        return Err("invalid ML-KEM-768 ciphertext length");
    }
    let seed: Seed = (*seed_64).into();
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
    let ct_arr: &[u8; MLKEM768_CT_BYTES] = ct_bytes.try_into().map_err(|_| "bad ct len")?;
    let ct: Ciphertext<MlKem768> = (*ct_arr).into();
    let ss = dk.decapsulate(&ct);
    let mut shared = [0u8; 32];
    shared.copy_from_slice(ss.as_slice());
    Ok(shared)
}
