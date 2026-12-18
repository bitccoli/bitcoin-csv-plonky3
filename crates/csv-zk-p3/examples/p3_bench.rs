//! Release benchmark for Plonky3 `KoalaBear` PQ client circuits & ML-KEM-768.
//!
//! `cargo run --release --offline -p csv-zk-p3 --features plonky3 --example p3_bench`

use std::time::Instant;

use csv_zk_p3::p3::hash::{compress4_digest, Digest, IMT_DEPTH, ZERO_DIGEST};
#[cfg(feature = "ml-kem")]
use csv_zk_p3::p3::kem::{derive_kem_keypair, kem_decapsulate, kem_encapsulate};
use csv_zk_p3::p3::mint_air::{compute_issuer_pk, sign_issuer_sighash, verify_issuer_sig};
use csv_zk_p3::p3::spend::{compute_note_cm, compute_owner, prove_spend, verify_spend, SpendWitness};
use csv_zk_p3::p3::Val;
use p3_field::PrimeCharacteristicRing;

fn main() {
    let mut issuer_sk = ZERO_DIGEST;
    issuer_sk[0] = Val::from_u32(999);
    let mut sighash = ZERO_DIGEST;
    sighash[0] = Val::from_u32(12345);
    let issuer_pk = compute_issuer_pk(&issuer_sk);
    let t0 = Instant::now();
    let issuer_sig = sign_issuer_sighash(&issuer_sk, &sighash);
    let slh_sign = t0.elapsed();
    let t1 = Instant::now();
    assert!(verify_issuer_sig(&issuer_pk, &sighash, &issuer_sig));
    let slh_verify = t1.elapsed();
    println!(
        "SLH-DSA-SHA2-128s (FIPS 205): sign={:?}, verify={:?}, pk={} B, sig={} B",
        slh_sign,
        slh_verify,
        issuer_pk.len(),
        issuer_sig.len()
    );

    let d = |v: u32| -> Digest {
        let mut x = ZERO_DIGEST;
        x[0] = Val::from_u32(v);
        x
    };
    let owner_secret = d(1111);
    let nk = d(2222);
    let owner = compute_owner(&owner_secret, &nk);
    let asset = d(777);
    let rho = d(3333);
    let in_cm = compute_note_cm(10_000, &asset, &owner, &ZERO_DIGEST, &ZERO_DIGEST, &ZERO_DIGEST, &rho);
    let mut cur_d = in_cm;
    let mut imt_path_d = [([ZERO_DIGEST; 4], 0usize); IMT_DEPTH];
    for lvl in 0..IMT_DEPTH {
        let mut children = [ZERO_DIGEST; 4];
        children[0] = cur_d;
        imt_path_d[lvl] = (children, 0);
        cur_d = compress4_digest(&children[0], &children[1], &children[2], &children[3], lvl as u32);
    }
    let sw = SpendWitness {
        in_val: 10_000,
        asset,
        owner_secret,
        nk,
        state: ZERO_DIGEST,
        rho,
        contract_id: ZERO_DIGEST,
        params_hash: ZERO_DIGEST,
        out0_val: 9_000,
        out0_owner: d(4444),
        out0_rho: d(5555),
        out1_val: 900,
        out1_owner: owner,
        out1_rho: d(6666),
        imt_path: imt_path_d,
        ctx_hash: ZERO_DIGEST,
        vm_ops: vec![],
    ..Default::default()
};
    let t0 = Instant::now();
    let (s_bundle, s_pub) = prove_spend(&sw, 5, d(99)).unwrap();
    let s_prove = t0.elapsed();
    let t1 = Instant::now();
    assert!(verify_spend(&s_bundle, &s_pub));
    let s_verify = t1.elapsed();
    println!(
        "ZK Hiding SpendBundle (4 linked AIRs, 248-bit): prove={:?}, verify={:?}, proof={} B",
        s_prove, s_verify, s_bundle.proof_bytes.len()
    );

    #[cfg(feature = "ml-kem")]
    {
        let t0 = Instant::now();
        let (seed64, ek) = derive_kem_keypair(&[0x42u8; 32]);
        let kem_kg = t0.elapsed();
        let t1 = Instant::now();
        let (ct, ss1) = kem_encapsulate(&ek).unwrap();
        let kem_enc = t1.elapsed();
        let t2 = Instant::now();
        let ss2 = kem_decapsulate(&seed64, &ct).unwrap();
        let kem_dec = t2.elapsed();
        assert_eq!(ss1, ss2);
        println!(
            "ML-KEM-768: keygen={:?}, encaps={:?}, decaps={:?} (ek={} B, ct={} B)",
            kem_kg, kem_enc, kem_dec, ek.len(), ct.len()
        );
    }
}
