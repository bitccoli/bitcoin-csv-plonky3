//! Authenticated encrypted note-opening delivery for plain and stateful outputs.
//!
//! Scheme: Post-Quantum FIPS 203 ML-KEM-768 (`1,184 B` encapsulation key,
//! `1,088 B` ciphertext) + domain-separated BLAKE2b-256 KDF + XChaCha20-Poly1305
//! AEAD bound to the canonical 248-bit Poseidon2 note commitment `cm` in the AAD.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use csv_zk_p3::p3::hash::{hash_domain, Digest, DOM_CONTRACT};
use csv_zk_p3::p3::kem::{
    derive_kem_keypair, kem_decapsulate, kem_encapsulate, MLKEM768_CT_BYTES, MLKEM768_EK_BYTES,
};
use csv_zk_p3::{digest_to_bytes32, ZERO_DIGEST};

use crate::{rng, CoinRecord, Error, XNONCE_LEN};
use rand::Rng;

const OPENING_VERSION: u8 = 2;
const OPENING_KDF_PERSONAL: &[u8] = b"cmyk-open-kem-v2";
const OPENING_AAD_PREFIX: &[u8] = b"cmyk-opening-kem-v2";

/// Computes the canonical 248-bit Poseidon2 hash of 6 contract parameters.
pub fn params_hash_digest(ps: &[Digest; 6]) -> Digest {
    let mut inputs = Vec::with_capacity(48);
    for p in ps {
        inputs.extend_from_slice(p);
    }
    hash_domain(DOM_CONTRACT, &inputs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningPublicKey {
    pub ek: [u8; MLKEM768_EK_BYTES],
}

pub struct OpeningSecret {
    dk_seed: [u8; 64],
    ek: [u8; MLKEM768_EK_BYTES],
}

impl Drop for OpeningSecret {
    fn drop(&mut self) {
        for b in &mut self.dk_seed {
            // SAFETY: `b` is a valid, aligned, exclusively-owned `&mut u8`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

pub(crate) fn derive_opening_sk(seed: &[u8; 32]) -> OpeningSecret {
    let (dk_seed, ek_vec) = derive_kem_keypair(seed);
    let ek: [u8; MLKEM768_EK_BYTES] = ek_vec
        .try_into()
        .expect("derive_kem_keypair always yields 1184-byte ML-KEM-768 ek");
    OpeningSecret { dk_seed, ek }
}

pub fn opening_public_key(sk: &OpeningSecret) -> OpeningPublicKey {
    OpeningPublicKey { ek: sk.ek }
}

fn derive_shared_aead_key(
    shared: &[u8; 32],
    kem_ct: &[u8; MLKEM768_CT_BYTES],
    recipient: &OpeningPublicKey,
    cm: &Digest,
) -> [u8; 32] {
    let mut state = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(OPENING_KDF_PERSONAL)
        .to_state();
    state.update(shared);
    state.update(kem_ct);
    state.update(&recipient.ek);
    state.update(&digest_to_bytes32(cm));
    let hash = state.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(hash.as_bytes());
    key
}

fn opening_aad(
    cm: &Digest,
    kem_ct: &[u8; MLKEM768_CT_BYTES],
    recipient: &OpeningPublicKey,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        OPENING_AAD_PREFIX.len() + 32 + MLKEM768_CT_BYTES + MLKEM768_EK_BYTES,
    );
    aad.extend_from_slice(OPENING_AAD_PREFIX);
    aad.extend_from_slice(&digest_to_bytes32(cm));
    aad.extend_from_slice(kem_ct);
    aad.extend_from_slice(&recipient.ek);
    aad
}

/// Authenticated post-quantum encrypted note-opening envelope (`version = 2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedOpening {
    pub kem_ct: [u8; MLKEM768_CT_BYTES],
    pub nonce: [u8; XNONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl EncryptedOpening {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(1 + MLKEM768_CT_BYTES + XNONCE_LEN + self.ciphertext.len());
        out.push(OPENING_VERSION);
        out.extend_from_slice(&self.kem_ct);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        const HEADER: usize = 1 + MLKEM768_CT_BYTES + XNONCE_LEN;
        const PLAIN_CT_LEN: usize = 209 + 16;
        const STATEFUL_CT_LEN: usize = 401 + 16;
        if bytes.len() < HEADER + 16 {
            return Err(Error::Opening("encrypted opening too short".into()));
        }
        if bytes[0] != OPENING_VERSION {
            return Err(Error::Opening(format!(
                "unsupported opening version {}",
                bytes[0]
            )));
        }
        let ct_len = bytes.len() - HEADER;
        if ct_len != PLAIN_CT_LEN && ct_len != STATEFUL_CT_LEN {
            return Err(Error::Opening(format!(
                "invalid encrypted opening ciphertext length {ct_len}"
            )));
        }
        let mut kem_ct = [0u8; MLKEM768_CT_BYTES];
        kem_ct.copy_from_slice(&bytes[1..1 + MLKEM768_CT_BYTES]);
        let mut nonce = [0u8; XNONCE_LEN];
        nonce.copy_from_slice(&bytes[1 + MLKEM768_CT_BYTES..HEADER]);
        let ciphertext = bytes[HEADER..].to_vec();
        Ok(Self {
            kem_ct,
            nonce,
            ciphertext,
        })
    }
}

fn validate_record_against_commitment(
    record: &CoinRecord,
    expected_cm: &Digest,
    expected_creation_epoch: u64,
) -> Result<(), Error> {
    if record.creation_epoch != expected_creation_epoch {
        return Err(Error::Opening(format!(
            "creation_epoch mismatch: opening has {}, expected {}",
            record.creation_epoch, expected_creation_epoch
        )));
    }
    if &record.note.cm() != expected_cm {
        return Err(Error::Opening(
            "decrypted opening does not match expected note commitment".into(),
        ));
    }
    if record.note.contract_id == ZERO_DIGEST {
        if record.note.state != ZERO_DIGEST
            || record.note.params_hash != ZERO_DIGEST
            || record.params.is_some()
        {
            return Err(Error::Opening(
                "plain note opening must have zero state, zero params_hash, and no params".into(),
            ));
        }
    } else {
        let ps = record.params.as_ref().ok_or_else(|| {
            Error::Opening("stateful contract note opening is missing contract params".into())
        })?;
        if params_hash_digest(ps) != record.note.params_hash {
            return Err(Error::Opening(
                "stateful contract note params do not hash to note.params_hash".into(),
            ));
        }
    }
    Ok(())
}

pub fn seal_note_opening(
    recipient: &OpeningPublicKey,
    record: &CoinRecord,
) -> Result<EncryptedOpening, Error> {
    let cm = record.note.cm();
    validate_record_against_commitment(record, &cm, record.creation_epoch)?;

    let (ct_vec, shared) =
        kem_encapsulate(&recipient.ek).map_err(|e| Error::Opening(e.to_string()))?;
    let kem_ct: [u8; MLKEM768_CT_BYTES] = ct_vec
        .try_into()
        .map_err(|_| Error::Opening("unexpected ML-KEM-768 ciphertext length".into()))?;

    let mut nonce = [0u8; XNONCE_LEN];
    rng().fill_bytes(&mut nonce);

    let key = derive_shared_aead_key(&shared, &kem_ct, recipient, &cm);
    let aad = opening_aad(&cm, &kem_ct, recipient);
    let pt = record.to_bytes();
    let cipher = XChaCha20Poly1305::new((&key).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: pt.as_ref(),
                aad: aad.as_ref(),
            },
        )
        .map_err(|_| Error::Opening("xchacha20poly1305 encrypt failed".into()))?;
    Ok(EncryptedOpening {
        kem_ct,
        nonce,
        ciphertext,
    })
}

pub fn open_note_opening(
    recipient_sk: &OpeningSecret,
    envelope: &EncryptedOpening,
    expected_cm: &Digest,
    expected_creation_epoch: u64,
) -> Result<CoinRecord, Error> {
    if envelope.ciphertext.len() != 209 + 16 && envelope.ciphertext.len() != 401 + 16 {
        return Err(Error::Opening(
            "invalid encrypted opening ciphertext length".into(),
        ));
    }
    let shared = kem_decapsulate(&recipient_sk.dk_seed, &envelope.kem_ct)
        .map_err(|e| Error::Opening(e.to_string()))?;
    let recipient = opening_public_key(recipient_sk);

    let key = derive_shared_aead_key(&shared, &envelope.kem_ct, &recipient, expected_cm);
    let aad = opening_aad(expected_cm, &envelope.kem_ct, &recipient);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&envelope.nonce),
            Payload {
                msg: envelope.ciphertext.as_ref(),
                aad: aad.as_ref(),
            },
        )
        .map_err(|_| Error::Opening("opening decryption/authentication failed".into()))?;

    let (record, consumed) = CoinRecord::from_bytes(&pt)
        .map_err(|e| Error::Opening(format!("malformed coin record plaintext: {e}")))?;
    if consumed != pt.len() {
        return Err(Error::Opening(
            "trailing bytes in coin record plaintext".into(),
        ));
    }
    validate_record_against_commitment(&record, expected_cm, expected_creation_epoch)?;
    Ok(record)
}
