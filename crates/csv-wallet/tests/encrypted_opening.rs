#![cfg(feature = "ml-kem")]
//! Tests for authenticated encrypted note-opening delivery (`csv_wallet::opening`).

use csv_wallet::{
    digest_from_u64, params_hash_digest, seal_note_opening, CoinRecord, EncryptedOpening, Note,
    OpeningPublicKey, Wallet,
};
use csv_zk_p3::p3::Val;
use csv_zk_p3::ZERO_DIGEST;
use p3_field::PrimeCharacteristicRing;

fn sample_stream_v2_record(recipient: &Wallet, creation_epoch: u64, watermark: u64) -> CoinRecord {
    let cid = digest_from_u64(0x5752_4541_4d32);
    let asset = digest_from_u64(777);
    let params = [
        recipient.owner,
        digest_from_u64(100),
        ZERO_DIGEST,
        ZERO_DIGEST,
        ZERO_DIGEST,
        ZERO_DIGEST,
    ];
    let ph = params_hash_digest(&params);
    let note = Note {
        value: 9_000,
        asset,
        owner: recipient.owner,
        state: digest_from_u64(watermark),
        rho: digest_from_u64(0x1234_5678),
        contract_id: cid,
        params_hash: ph,
    };
    CoinRecord {
        creation_epoch,
        note,
        params: Some(params),
    }
}

#[test]
fn stateful_stream_v2_encrypted_opening_roundtrip_and_wire_codec() {
    let mut bob = Wallet::from_seed([0x22; 32]);
    let rec = sample_stream_v2_record(&bob, 42, 42);
    let cm = rec.note.cm();

    let env = seal_note_opening(&bob.enc_pk, &rec).expect("seal stateful opening");
    let wire = env.to_bytes();
    let decoded = EncryptedOpening::from_bytes(&wire).expect("decode wire envelope");
    assert_eq!(decoded, env);

    let idx = bob
        .receive_encrypted_opening(&decoded, &cm, 42)
        .expect("bob receives and verifies stateful opening");
    assert_eq!(idx, 0);
    assert_eq!(bob.coins()[0], rec);

    let idx_again = bob
        .receive_encrypted_opening(&decoded, &cm, 42)
        .expect("idempotent redelivery succeeds");
    assert_eq!(idx_again, idx);
    assert_eq!(bob.coins().len(), 1);
}

#[test]
fn plain_note_encrypted_opening_roundtrip() {
    let mut alice = Wallet::from_seed([0x11; 32]);
    let rec = CoinRecord {
        creation_epoch: 7,
        note: Note::plain(5_000, digest_from_u64(1), alice.owner, digest_from_u64(0x9999)),
        params: None,
    };
    let cm = rec.note.cm();
    let env = seal_note_opening(&alice.enc_pk, &rec).expect("seal plain opening");
    let idx = alice
        .receive_encrypted_opening(&env, &cm, 7)
        .expect("alice receives plain opening");
    assert_eq!(alice.coins()[idx], rec);
}

#[test]
fn encrypted_opening_rejects_wrong_recipient_tampering_replay_and_bad_params() {
    let mut bob = Wallet::from_seed([0x22; 32]);
    let mut mallory = Wallet::from_seed([0x99; 32]);
    let rec = sample_stream_v2_record(&bob, 10, 10);
    let cm = rec.note.cm();
    let env = seal_note_opening(&bob.enc_pk, &rec).expect("seal");

    assert!(mallory.receive_encrypted_opening(&env, &cm, 10).is_err());

    let mut tampered = env.clone();
    tampered.ciphertext[0] ^= 0x01;
    assert!(bob.receive_encrypted_opening(&tampered, &cm, 10).is_err());

    let mut wrong_cm = cm;
    wrong_cm[0] += Val::ONE;
    assert!(bob.receive_encrypted_opening(&env, &wrong_cm, 10).is_err());

    assert!(bob.receive_encrypted_opening(&env, &cm, 11).is_err());

    let mut bad_ct = env.clone();
    bad_ct.kem_ct[0] ^= 0xFF;
    assert!(bob.receive_encrypted_opening(&bad_ct, &cm, 10).is_err());

    let _bad_ek = OpeningPublicKey { ek: [0xFF; 1184] };

    let mut missing_params = rec.clone();
    missing_params.params = None;
    assert!(seal_note_opening(&bob.enc_pk, &missing_params).is_err());

    let mut wrong_params = rec.clone();
    wrong_params.params.as_mut().unwrap()[5] = digest_from_u64(999);
    assert!(seal_note_opening(&bob.enc_pk, &wrong_params).is_err());

    let bad_plain = CoinRecord {
        creation_epoch: 10,
        note: Note {
            value: 100,
            asset: digest_from_u64(1),
            owner: bob.owner,
            state: digest_from_u64(1),
            rho: digest_from_u64(2),
            contract_id: ZERO_DIGEST,
            params_hash: ZERO_DIGEST,
        },
        params: None,
    };
    assert!(seal_note_opening(&bob.enc_pk, &bad_plain).is_err());

    let misaddressed = seal_note_opening(&mallory.enc_pk, &rec).expect("seal to mallory enc_pk");
    assert!(mallory.receive_encrypted_opening(&misaddressed, &cm, 10).is_err());
    assert!(mallory.coins().is_empty());
    assert!(bob.coins().is_empty());
}
