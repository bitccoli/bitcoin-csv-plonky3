//! PQ wallet canonical `SpendBundle` benchmark (`prove_spend` + `verify_spend` over `HidingFriPcs`).

use std::time::Instant;

use csv_wallet::{digest_from_u64, Wallet};
use csv_zk_p3::p3::hash::compress4_digest;
use csv_zk_p3::p3::hash::IMT_DEPTH;
use csv_zk_p3::{compute_note_cm, genesis_chain_head, SpendWitness, ZERO_DIGEST};

fn main() {
    let wallet = Wallet::from_seed([0x11; 32]);
    let asset = digest_from_u64(1);
    let rho = digest_from_u64(42);
    let in_cm = compute_note_cm(
        10_000,
        &asset,
        &wallet.owner,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &rho,
    );
    let mut cur = in_cm;
    let mut imt_path = [([ZERO_DIGEST; 4], 0usize); IMT_DEPTH];
    for lvl in 0..IMT_DEPTH {
        let mut children = [ZERO_DIGEST; 4];
        children[0] = cur;
        imt_path[lvl] = (children, 0);
        cur = compress4_digest(&children[0], &children[1], &children[2], &children[3], lvl as u32);
    }
    let w = SpendWitness {
        in_val: 10_000,
        asset,
        owner_secret: wallet.owner_secret,
        nk: wallet.nk,
        state: ZERO_DIGEST,
        rho,
        contract_id: ZERO_DIGEST,
        params_hash: ZERO_DIGEST,
        out0_val: 500,
        out0_owner: digest_from_u64(99),
        out0_rho: digest_from_u64(201),
        out1_val: 9_400,
        out1_owner: wallet.owner,
        out1_rho: digest_from_u64(202),
        imt_path,
        ctx_hash: ZERO_DIGEST,
        vm_ops: vec![],
    ..Default::default()
};

    let t0 = Instant::now();
    let (bundle, pub_vals) = wallet
        .prove_spend(&w, 0, genesis_chain_head())
        .expect("prove");
    let prove_ms = t0.elapsed().as_secs_f64() * 1e3;

    let t1 = Instant::now();
    assert!(Wallet::verify_spend(&bundle, &pub_vals));
    let verify_ms = t1.elapsed().as_secs_f64() * 1e3;

    println!(
        "PQ wallet SpendBundle (6-AIR HidingFriPcs): prove={prove_ms:.2}ms verify={verify_ms:.2}ms size={}B",
        bundle.proof_bytes.len()
    );
}
