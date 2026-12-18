//! Lightweight post-quantum CMYK wallet storage (209 B/coin plain, 401 B
//! stateful), seed-derived authenticated encrypted backups (`XChaCha20-Poly1305`),
//! ML-KEM-768 encrypted note openings, and Plonky3 `SpendBundle` proofs.

#[cfg(feature = "ml-kem")]
pub mod opening;
#[cfg(feature = "ml-kem")]
pub use opening::{
    open_note_opening, opening_public_key, params_hash_digest, seal_note_opening,
    EncryptedOpening, OpeningPublicKey,
};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use thiserror::Error;

use csv_zk_p3::p3::hash::{hash_domain, Digest, DOM_WALLET_KEY_TAG, IMT_DEPTH};
use csv_zk_p3::p3::spend::SpendVmOp;
use csv_zk_p3::{
    bytes32_to_digest, compute_note_cm, compute_nullifier, compute_owner, digest_to_bytes32,
    prove_spend, verify_spend, EpochChainVerifier, SpendBundle, SpendPublic, SpendWitness,
    ZERO_DIGEST,
};
#[cfg(feature = "ml-kem")]
use opening::OpeningSecret;

const BACKUP_KDF_PERSONAL: &[u8] = b"cmyk-backup-v2\0\0"; // 16 bytes for BLAKE2b personalization
const BACKUP_VERSION: u8 = 2;
const BACKUP_AAD: &[u8] = b"cmyk-backup-v2";
const XNONCE_LEN: usize = 24;

/// Exact serialized size of a plain [`CoinRecord`] (no contract params),
/// matching `formal/Cmyk/WalletCore.lean` (`209` bytes).
pub const PLAIN_RECORD_BYTES: usize = 8 + 8 + 6 * 32 + 1; // 209 bytes

#[derive(Error, Debug)]
pub enum Error {
    #[error("zk error: {0}")]
    Zk(#[from] csv_zk_p3::Error),
    #[error("backup error: {0}")]
    Backup(String),
    #[error("encrypted opening error: {0}")]
    Opening(String),
    #[error("insufficient value: have {have}, need {need}")]
    InsufficientValue { have: u64, need: u64 },
}

fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// Canonical `Digest` from a `u64` value (using two `KoalaBear` limbs; lossless).
pub fn digest_from_u64(v: u64) -> Digest {
    let mut d = ZERO_DIGEST;
    d[0] = csv_zk_p3::p3::val_from_u32((v & 0xffff) as u32);
    d[1] = csv_zk_p3::p3::val_from_u32(((v >> 16) & 0xffff) as u32);
    d[2] = csv_zk_p3::p3::val_from_u32(((v >> 32) & 0xffff) as u32);
    d[3] = csv_zk_p3::p3::val_from_u32(((v >> 48) & 0xffff) as u32);
    d
}

fn digest_from_bytes_slice(b: &[u8]) -> Result<Digest, Error> {
    let arr: [u8; 32] = b.try_into().map_err(|_| Error::Backup("bad digest len".into()))?;
    bytes32_to_digest(&arr).map_err(|e| Error::Backup(e.into()))
}

fn seed_to_koala_vals(seed: &[u8; 32]) -> Vec<csv_zk_p3::p3::Val> {
    seed.chunks_exact(2)
        .map(|c| csv_zk_p3::p3::val_from_u32(u16::from_le_bytes([c[0], c[1]]) as u32))
        .collect()
}

/// Canonical CMYK note representation over 248-bit Poseidon2 digests (`Digest`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    pub value: u64,
    pub asset: Digest,
    pub owner: Digest,
    pub state: Digest,
    pub rho: Digest,
    pub contract_id: Digest,
    pub params_hash: Digest,
}

impl Note {
    pub fn plain(value: u64, asset: Digest, owner: Digest, rho: Digest) -> Self {
        Self {
            value,
            asset,
            owner,
            state: ZERO_DIGEST,
            rho,
            contract_id: ZERO_DIGEST,
            params_hash: ZERO_DIGEST,
        }
    }

    pub fn covenant(
        value: u64,
        asset: Digest,
        owner: Digest,
        state: Digest,
        contract_id: Digest,
        params_hash: Digest,
        rho: Digest,
    ) -> Self {
        Self {
            value,
            asset,
            owner,
            state,
            rho,
            contract_id,
            params_hash,
        }
    }

    pub fn is_plain(&self) -> bool {
        self.contract_id == ZERO_DIGEST
            && self.state == ZERO_DIGEST
            && self.params_hash == ZERO_DIGEST
    }

    /// Canonical 248-bit Poseidon2 note commitment matching `SpendBindingAir`.
    pub fn cm(&self) -> Digest {
        compute_note_cm(
            self.value,
            &self.asset,
            &self.owner,
            &self.state,
            &self.contract_id,
            &self.params_hash,
            &self.rho,
        )
    }
}

/// Everything a wallet persists per coin: **209 bytes** for a plain coin
/// (401 bytes with 6 contract params), matching `formal/Cmyk/WalletCore.lean`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinRecord {
    pub creation_epoch: u64,
    pub note: Note,
    pub params: Option<[Digest; 6]>,
}

impl CoinRecord {
    pub fn to_bytes(&self) -> Vec<u8> {
        let cap = PLAIN_RECORD_BYTES + if self.params.is_some() { 6 * 32 } else { 0 };
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.creation_epoch.to_le_bytes());
        out.extend_from_slice(&self.note.value.to_le_bytes());
        for d in [
            &self.note.asset,
            &self.note.owner,
            &self.note.state,
            &self.note.rho,
            &self.note.contract_id,
            &self.note.params_hash,
        ] {
            out.extend_from_slice(&digest_to_bytes32(d));
        }
        match &self.params {
            None => out.push(0),
            Some(ps) => {
                out.push(1);
                for p in ps {
                    out.extend_from_slice(&digest_to_bytes32(p));
                }
            }
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<(Self, usize), Error> {
        if bytes.len() < PLAIN_RECORD_BYTES {
            return Err(Error::Backup("coin record truncated".into()));
        }
        let creation_epoch = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let value = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let asset = digest_from_bytes_slice(&bytes[16..48])?;
        let owner = digest_from_bytes_slice(&bytes[48..80])?;
        let state = digest_from_bytes_slice(&bytes[80..112])?;
        let rho = digest_from_bytes_slice(&bytes[112..144])?;
        let contract_id = digest_from_bytes_slice(&bytes[144..176])?;
        let params_hash = digest_from_bytes_slice(&bytes[176..208])?;
        let has_params = bytes[208];
        let (params, consumed) = match has_params {
            0 => (None, PLAIN_RECORD_BYTES),
            1 => {
                let end = PLAIN_RECORD_BYTES + 6 * 32;
                if bytes.len() < end {
                    return Err(Error::Backup("coin params truncated".into()));
                }
                let mut ps = [ZERO_DIGEST; 6];
                for (i, slot) in ps.iter_mut().enumerate() {
                    let s = PLAIN_RECORD_BYTES + i * 32;
                    *slot = digest_from_bytes_slice(&bytes[s..s + 32])?;
                }
                (Some(ps), end)
            }
            _ => return Err(Error::Backup("invalid params tag".into())),
        };
        let note = Note {
            value,
            asset,
            owner,
            state,
            rho,
            contract_id,
            params_hash,
        };
        Ok((
            Self {
                creation_epoch,
                note,
                params,
            },
            consumed,
        ))
    }
}

fn derive_backup_key(seed: &[u8; 32]) -> [u8; 32] {
    let hash = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(BACKUP_KDF_PERSONAL)
        .hash(seed);
    let mut key = [0u8; 32];
    key.copy_from_slice(hash.as_bytes());
    key
}

/// Authenticated seed-derived encrypted backup (`version = 2`) using
/// BLAKE2b KDF + `XChaCha20-Poly1305`.
pub fn export_backup(seed: &[u8; 32], records: &[CoinRecord]) -> Result<Vec<u8>, Error> {
    let mut pt = Vec::with_capacity(4 + records.len() * PLAIN_RECORD_BYTES);
    pt.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for r in records {
        pt.extend_from_slice(&r.to_bytes());
    }

    let key = derive_backup_key(seed);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let mut nonce = [0u8; XNONCE_LEN];
    rng().fill_bytes(&mut nonce);

    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: pt.as_ref(),
                aad: BACKUP_AAD,
            },
        )
        .map_err(|_| Error::Backup("xchacha20poly1305 encrypt failed".into()))?;

    let mut out = Vec::with_capacity(1 + XNONCE_LEN + ct.len());
    out.push(BACKUP_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn import_backup(seed: &[u8; 32], blob: &[u8]) -> Result<Vec<CoinRecord>, Error> {
    if blob.len() < 1 + XNONCE_LEN + 16 {
        return Err(Error::Backup("backup blob too short".into()));
    }
    if blob[0] != BACKUP_VERSION {
        return Err(Error::Backup(format!(
            "unsupported backup version {} (expected {})",
            blob[0], BACKUP_VERSION
        )));
    }
    let nonce = &blob[1..1 + XNONCE_LEN];
    let ct = &blob[1 + XNONCE_LEN..];

    let key = derive_backup_key(seed);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: BACKUP_AAD,
            },
        )
        .map_err(|_| Error::Backup("backup authentication failed".into()))?;

    if pt.len() < 4 {
        return Err(Error::Backup("backup payload too short".into()));
    }
    let count = u32::from_le_bytes(pt[0..4].try_into().unwrap()) as usize;
    let mut off = 4;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let (rec, n) = CoinRecord::from_bytes(&pt[off..])?;
        off += n;
        out.push(rec);
    }
    if off != pt.len() {
        return Err(Error::Backup("trailing bytes in backup".into()));
    }
    Ok(out)
}

/// Canonical lifecycle status of a wallet's [`CoinRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoinStatus {
    /// Recorded locally, not yet confirmed against a canonical epoch.
    Pending,
    /// Confirmed in the canonical note tree and unspent in the canonical nullifier IMT.
    ConfirmedUnspent,
    /// Spent in the canonical nullifier IMT.
    Spent,
    /// Creation epoch has passed on the canonical chain without including this note (e.g. reorg).
    Orphaned,
}

/// Minimal post-quantum CMYK wallet holding seed-derived 248-bit keys and compact [`CoinRecord`]s.
pub struct Wallet {
    seed: [u8; 32],
    #[cfg(feature = "ml-kem")]
    enc_sk: OpeningSecret,
    pub nk: Digest,
    pub owner_secret: Digest,
    /// Unified spending address `compute_owner(owner_secret, nk)`.
    pub owner: Digest,
    /// Public ML-KEM-768 encapsulation key for receiving post-quantum encrypted note openings.
    #[cfg(feature = "ml-kem")]
    pub enc_pk: OpeningPublicKey,
    coins: Vec<CoinRecord>,
    coin_statuses: Vec<CoinStatus>,
}

impl Drop for Wallet {
    fn drop(&mut self) {
        for b in &mut self.seed {
            // SAFETY: `b` is a valid, aligned, exclusively-owned `&mut u8`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        self.nk = ZERO_DIGEST;
        self.owner_secret = ZERO_DIGEST;
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Wallet {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut vals = seed_to_koala_vals(&seed);
        vals.push(csv_zk_p3::p3::val_from_u32(0));
        let nk = hash_domain(DOM_WALLET_KEY_TAG, &vals);
        *vals.last_mut().unwrap() = csv_zk_p3::p3::val_from_u32(1);
        let owner_secret = hash_domain(DOM_WALLET_KEY_TAG, &vals);
        let owner = compute_owner(&owner_secret, &nk);
        #[cfg(feature = "ml-kem")]
        let enc_sk = opening::derive_opening_sk(&seed);
        #[cfg(feature = "ml-kem")]
        let enc_pk = opening_public_key(&enc_sk);
        Self {
            seed,
            #[cfg(feature = "ml-kem")]
            enc_sk,
            nk,
            owner_secret,
            owner,
            #[cfg(feature = "ml-kem")]
            enc_pk,
            coins: Vec::new(),
            coin_statuses: Vec::new(),
        }
    }

    pub fn receive(&mut self, record: CoinRecord) {
        if record.note.owner != self.owner {
            return;
        }
        let cm = record.note.cm();
        if self.coins.iter().any(|c| c.note.cm() == cm) {
            return;
        }
        self.coins.push(record);
        self.coin_statuses.push(CoinStatus::Pending);
    }

    /// Verifies and stores a [`CoinRecord`] delivered out-of-band (without ML-KEM),
    /// checking commitment, creation epoch, and wallet ownership.
    pub fn receive_verified_record(
        &mut self,
        record: CoinRecord,
        expected_cm: &Digest,
        expected_creation_epoch: u64,
    ) -> Result<usize, Error> {
        if record.creation_epoch != expected_creation_epoch {
            return Err(Error::Opening("creation_epoch mismatch".into()));
        }
        if &record.note.cm() != expected_cm {
            return Err(Error::Opening("note commitment mismatch".into()));
        }
        if record.note.owner != self.owner {
            return Err(Error::Opening(
                "note record is addressed to a different wallet owner".into(),
            ));
        }
        if let Some(existing) = self.coins.iter().position(|c| &c.note.cm() == expected_cm) {
            return Ok(existing);
        }
        let idx = self.coins.len();
        self.coins.push(record);
        self.coin_statuses.push(CoinStatus::Pending);
        Ok(idx)
    }

    /// Decrypts and verifies an [`EncryptedOpening`] against `expected_cm` and
    /// `expected_creation_epoch`, ensuring `record.note.owner == self.owner`.
    #[cfg(feature = "ml-kem")]
    pub fn receive_encrypted_opening(
        &mut self,
        envelope: &EncryptedOpening,
        expected_cm: &Digest,
        expected_creation_epoch: u64,
    ) -> Result<usize, Error> {
        let record = open_note_opening(&self.enc_sk, envelope, expected_cm, expected_creation_epoch)?;
        self.receive_verified_record(record, expected_cm, expected_creation_epoch)
    }

    /// Records in stable insertion order. Use the receive methods to add records.
    ///
    /// ```compile_fail
    /// let wallet = csv_wallet::Wallet::from_seed([0; 32]);
    /// wallet.coins()[0].creation_epoch = 9;
    /// ```
    pub fn coins(&self) -> &[CoinRecord] {
        &self.coins
    }

    pub fn coin_status(&self, coin_idx: usize) -> Option<CoinStatus> {
        self.coin_statuses.get(coin_idx).copied()
    }

    /// Locally reconciles every stored coin against the canonical [`EpochChainVerifier`]
    /// with zero remote nullifier queries, checking both canonical note inclusion and
    /// cumulative spent status.
    pub fn sync_with_verifier(&mut self, verifier: &EpochChainVerifier) {
        self.coin_statuses.resize(self.coins.len(), CoinStatus::Pending);
        let mut seen_cms = std::collections::BTreeSet::new();
        for (idx, rec) in self.coins.iter().enumerate() {
            if rec.note.owner != self.owner {
                self.coin_statuses[idx] = CoinStatus::Orphaned;
                continue;
            }
            let cm = rec.note.cm();
            if !seen_cms.insert(digest_to_bytes32(&cm)) {
                self.coin_statuses[idx] = CoinStatus::Orphaned;
                continue;
            }
            let in_canonical_notes = verifier.notes.iter().any(|n| n == &cm);
            if !in_canonical_notes {
                self.coin_statuses[idx] = if verifier.next_epoch > rec.creation_epoch {
                    CoinStatus::Orphaned
                } else {
                    CoinStatus::Pending
                };
                continue;
            }
            let nf = compute_nullifier(&self.nk, &cm);
            self.coin_statuses[idx] = if verifier.is_nullifier_spent(&nf) {
                CoinStatus::Spent
            } else {
                CoinStatus::ConfirmedUnspent
            };
        }
    }

    /// Spendable balance for `asset`: sums only coins confirmed on the canonical chain
    /// and unspent (`CoinStatus::ConfirmedUnspent`).
    pub fn balance(&self, asset: &Digest) -> u64 {
        self.coins
            .iter()
            .enumerate()
            .filter(|(idx, c)| {
                &c.note.asset == asset
                    && self.coin_statuses.get(*idx).copied() == Some(CoinStatus::ConfirmedUnspent)
            })
            .map(|(_, c)| c.note.value)
            .sum()
    }

    /// Total value of all stored [`CoinRecord`]s for `asset` regardless of canonical status.
    pub fn recorded_balance(&self, asset: &Digest) -> u64 {
        self.coins
            .iter()
            .filter(|c| &c.note.asset == asset)
            .map(|c| c.note.value)
            .sum()
    }

    pub fn export_backup(&self) -> Result<Vec<u8>, Error> {
        export_backup(&self.seed, &self.coins)
    }

    pub fn restore_from_backup(seed: [u8; 32], blob: &[u8]) -> Result<Self, Error> {
        let mut w = Self::from_seed(seed);
        let imported = import_backup(&seed, blob)?;
        let mut seen_cms = std::collections::BTreeSet::new();
        for rec in imported {
            if rec.note.owner != w.owner {
                return Err(Error::Backup(
                    "backup contains coin addressed to a different wallet owner".into(),
                ));
            }
            if !seen_cms.insert(digest_to_bytes32(&rec.note.cm())) {
                continue;
            }
            w.coins.push(rec);
            w.coin_statuses.push(CoinStatus::Pending);
        }
        Ok(w)
    }

    /// Proves a canonical ZK-hiding, cross-AIR-linked `SpendBundle` (`HidingFriPcs`).
    pub fn prove_spend(
        &self,
        w: &SpendWitness,
        epoch: u64,
        prev_chain_head: Digest,
    ) -> Result<(SpendBundle, SpendPublic), Error> {
        prove_spend(w, epoch, prev_chain_head).map_err(|e| Error::Zk(csv_zk_p3::Error::P3(e)))
    }

    /// Proves a covenant spend for a `CoinRecord` whose `contract_id` commits
    /// to `vm_ops` and whose execution satisfies the derived `TxCtx`.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_covenant_spend(
        &self,
        rec: &CoinRecord,
        imt_path: [([Digest; 4], usize); IMT_DEPTH],
        out0_val: u64,
        out0_owner: Digest,
        out0_rho: Digest,
        out1_val: u64,
        out1_rho: Digest,
        vm_ops: Vec<SpendVmOp>,
        epoch: u64,
        prev_chain_head: Digest,
    ) -> Result<(SpendBundle, SpendPublic), Error> {
        let w = SpendWitness {
            in_val: rec.note.value,
            asset: rec.note.asset,
            owner_secret: self.owner_secret,
            nk: self.nk,
            state: rec.note.state,
            rho: rec.note.rho,
            contract_id: rec.note.contract_id,
            params_hash: rec.note.params_hash,
            out0_val,
            out0_owner,
            out0_rho,
            out1_val,
            out1_owner: self.owner,
            out1_rho,
            imt_path,
            ctx_hash: ZERO_DIGEST,
            vm_ops,
            ..Default::default()
        };
        self.prove_spend(&w, epoch, prev_chain_head)
    }

    /// Verifies a canonical ZK-hiding, cross-AIR-linked `SpendBundle`.
    pub fn verify_spend(bundle: &SpendBundle, pub_vals: &SpendPublic) -> bool {
        verify_spend(bundle, pub_vals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coin_record_and_backup_roundtrip_and_tamper_and_version_reject() {
        let seed = [0x42u8; 32];
        let mut w = Wallet::from_seed(seed);
        let rec = CoinRecord {
            creation_epoch: 7,
            note: Note::plain(1500, digest_from_u64(9), w.owner, digest_from_u64(12345)),
            params: None,
        };
        assert_eq!(rec.to_bytes().len(), PLAIN_RECORD_BYTES);
        w.receive(rec.clone());

        let mut blob = w.export_backup().expect("export");
        let restored = Wallet::restore_from_backup(seed, &blob).expect("restore");
        assert_eq!(restored.coins, vec![rec]);

        // Unsupported version is explicitly rejected
        let mut bad_ver = blob.clone();
        bad_ver[0] = 99;
        assert!(Wallet::restore_from_backup(seed, &bad_ver).is_err());

        blob[30] ^= 0x01;
        assert!(Wallet::restore_from_backup(seed, &blob).is_err());
    }

    #[test]
    fn receive_verified_record_works_without_ml_kem_and_rejects_mismatches() {
        let mut alice = Wallet::from_seed([0x51u8; 32]);
        let bob = Wallet::from_seed([0x52u8; 32]);
        let rec = CoinRecord {
            creation_epoch: 3,
            note: Note::plain(2500, digest_from_u64(11), alice.owner, digest_from_u64(22)),
            params: None,
        };
        let cm = rec.note.cm();
        assert_eq!(alice.receive_verified_record(rec.clone(), &cm, 3).unwrap(), 0);
        // Idempotent deduplication by commitment
        assert_eq!(alice.receive_verified_record(rec.clone(), &cm, 3).unwrap(), 0);
        // Wrong epoch, wrong commitment, or wrong owner rejected
        assert!(alice.receive_verified_record(rec.clone(), &cm, 4).is_err());
        assert!(alice.receive_verified_record(rec, &ZERO_DIGEST, 3).is_err());
        let bob_rec = CoinRecord {
            creation_epoch: 3,
            note: Note::plain(2500, digest_from_u64(11), bob.owner, digest_from_u64(23)),
            params: None,
        };
        let bob_cm = bob_rec.note.cm();
        assert!(alice.receive_verified_record(bob_rec, &bob_cm, 3).is_err());
    }

    #[test]
    fn coin_record_from_bytes_never_panics_on_fuzzed_inputs() {
        let mut s: u64 = 0xD1B5_4A32_D192_ED03;
        let mut next_byte = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s & 0xff) as u8
        };
        for len in 0..420usize {
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                *b = next_byte();
            }
            let _ = CoinRecord::from_bytes(&buf);
        }
    }

    #[test]
    fn wallet_rejects_foreign_and_duplicate_records() {
        let mut alice = Wallet::from_seed([0x61u8; 32]);
        let bob = Wallet::from_seed([0x62u8; 32]);
        let asset = digest_from_u64(77);
        let foreign_rec = CoinRecord {
            creation_epoch: 0,
            note: Note::plain(500, asset, bob.owner, digest_from_u64(1)),
            params: None,
        };
        alice.receive(foreign_rec);
        assert_eq!(alice.coins.len(), 0);

        let own_rec = CoinRecord {
            creation_epoch: 0,
            note: Note::plain(500, asset, alice.owner, digest_from_u64(2)),
            params: None,
        };
        alice.receive(own_rec.clone());
        alice.receive(own_rec);
        assert_eq!(alice.coins.len(), 1);
    }
}
