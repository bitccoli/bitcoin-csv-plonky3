//! Release benchmark for `bitcoin-csv-plonky3`.
//!
//! `RUSTC_WRAPPER="" cargo run --release --offline -p csv-zk-p3 --example csv_bench`

use std::time::Instant;

use csv_core::{SpendProver, SpendVerifier};
use csv_zk_p3::p3::hash::{compress4_digest, Digest, IMT_DEPTH, ZERO_DIGEST};
use csv_zk_p3::p3::spend::{
    compute_note_cm, compute_owner, compute_spend_vm_contract_id, SpendVmOp, SpendWitness,
};
use csv_zk_p3::p3::Val;
use csv_zk_p3::{P3SpendBackend, P3SpendInput};
use p3_field::PrimeCharacteristicRing;

fn median_ms(samples: &mut [f64]) -> f64 {
    samples.sort_by(|a, b| a.total_cmp(b));
    samples[samples.len() / 2]
}

fn bench_workload(name: &str, input: &P3SpendInput, runs: usize) {
    let mut prove_ms = Vec::with_capacity(runs);
    let mut verify_ms = Vec::with_capacity(runs);
    let mut proof_bytes = 0usize;

    for _ in 0..runs {
        let t0 = Instant::now();
        let (bundle, stmt) = P3SpendBackend.prove_spend(input).expect("prove_spend");
        prove_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        proof_bytes = bundle.proof_bytes.len();

        let t1 = Instant::now();
        P3SpendBackend
            .verify_spend(&bundle, &stmt)
            .expect("verify_spend");
        verify_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
    }

    println!(
        "{name}: proof_bytes={proof_bytes} B, prove_median={:.2} ms, verify_median={:.2} ms",
        median_ms(&mut prove_ms),
        median_ms(&mut verify_ms)
    );
}

fn main() {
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

    // 1. Plain shielded transfer (1-in, 2-out, vm_ops = [])
    let plain_cm = compute_note_cm(
        10_000,
        &asset,
        &owner,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &rho,
    );
    let mut cur = plain_cm;
    let mut plain_path = [([ZERO_DIGEST; 4], 0usize); IMT_DEPTH];
    for lvl in 0..IMT_DEPTH {
        let children = [cur, ZERO_DIGEST, ZERO_DIGEST, ZERO_DIGEST];
        plain_path[lvl] = (children, 0);
        cur = compress4_digest(&children[0], &children[1], &children[2], &children[3], lvl as u32);
    }
    let plain_input = P3SpendInput {
        witness: SpendWitness {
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
            imt_path: plain_path,
            ctx_hash: ZERO_DIGEST,
            vm_ops: vec![],
            ..Default::default()
        },
        epoch: 5,
        prev_chain_head: d(99),
    };
    bench_workload("plonky3_plain_transfer", &plain_input, 5);

    // 2. Covenant shielded transfer (64-bit exact out0 check via SpendVmOp)
    let out0_val = 9_000u64;
    let mut vm_ops = Vec::new();
    for limb in 0..4 {
        let limb_val = ((out0_val >> (limb * 16)) & 0xFFFF) as u32;
        vm_ops.push(SpendVmOp::LdCtx {
            dst: 0,
            slot: 4 + limb,
        });
        vm_ops.push(SpendVmOp::Ldi {
            dst: 1,
            imm: limb_val,
        });
        vm_ops.push(SpendVmOp::Eq {
            dst: 2,
            a: 0,
            b: 1,
        });
        vm_ops.push(SpendVmOp::Assert { a: 2 });
    }
    let cid = compute_spend_vm_contract_id(&vm_ops);
    let cov_cm = compute_note_cm(
        10_000,
        &asset,
        &owner,
        &ZERO_DIGEST,
        &cid,
        &ZERO_DIGEST,
        &rho,
    );
    let mut cur_c = cov_cm;
    let mut cov_path = [([ZERO_DIGEST; 4], 0usize); IMT_DEPTH];
    for lvl in 0..IMT_DEPTH {
        let children = [cur_c, ZERO_DIGEST, ZERO_DIGEST, ZERO_DIGEST];
        cov_path[lvl] = (children, 0);
        cur_c = compress4_digest(&children[0], &children[1], &children[2], &children[3], lvl as u32);
    }
    let cov_input = P3SpendInput {
        witness: SpendWitness {
            in_val: 10_000,
            asset,
            owner_secret,
            nk,
            state: ZERO_DIGEST,
            rho,
            contract_id: cid,
            params_hash: ZERO_DIGEST,
            out0_val,
            out0_owner: d(4444),
            out0_rho: d(5555),
            out1_val: 900,
            out1_owner: owner,
            out1_rho: d(6666),
            imt_path: cov_path,
            ctx_hash: ZERO_DIGEST,
            vm_ops,
            ..Default::default()
        },
        epoch: 5,
        prev_chain_head: d(99),
    };
    bench_workload("plonky3_covenant_transfer", &cov_input, 5);
}
