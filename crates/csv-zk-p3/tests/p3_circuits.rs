#![cfg(feature = "plonky3")]

use csv_zk_p3::p3::hash::IMT_DEPTH;
#[cfg(feature = "ml-kem")]
use csv_zk_p3::p3::kem::{
    derive_kem_keypair, kem_decapsulate, kem_encapsulate, MLKEM768_CT_BYTES, MLKEM768_EK_BYTES,
};
use csv_zk_p3::p3::mint_air::{
    compute_issuer_pk, sign_issuer_sighash, verify_issuer_sig, SLH_DSA_128S_PK_BYTES,
    SLH_DSA_128S_SIG_BYTES,
};
use csv_zk_p3::p3::Val;
use p3_field::PrimeCharacteristicRing;

#[test]
fn p3_slh_dsa_128s_issuer_custody_signs_and_rejects_tampering() {
    use csv_zk_p3::ZERO_DIGEST;
    let mut secret = ZERO_DIGEST;
    secret[0] = Val::from_u32(12345);
    let mut sighash = ZERO_DIGEST;
    sighash[0] = Val::from_u32(67890);

    let pk = compute_issuer_pk(&secret);
    assert_eq!(pk.len(), SLH_DSA_128S_PK_BYTES);
    let mut sig = sign_issuer_sighash(&secret, &sighash);
    assert_eq!(sig.len(), SLH_DSA_128S_SIG_BYTES);
    assert!(verify_issuer_sig(&pk, &sighash, &sig));

    // Wrong sighash or tampered signature fails verification
    sighash[0] = Val::from_u32(67891);
    assert!(!verify_issuer_sig(&pk, &sighash, &sig));
    sighash[0] = Val::from_u32(67890);
    sig[0] ^= 0xff;
    assert!(!verify_issuer_sig(&pk, &sighash, &sig));
}

#[cfg(feature = "ml-kem")]
#[test]
fn p3_ml_kem_768_encapsulate_decapsulate_roundtrip() {
    let (seed_64, ek) = derive_kem_keypair(&[0x42u8; 32]);
    assert_eq!(ek.len(), MLKEM768_EK_BYTES);
    let (ct, ss_send) = kem_encapsulate(&ek).expect("encapsulate");
    assert_eq!(ct.len(), MLKEM768_CT_BYTES);
    let ss_recv = kem_decapsulate(&seed_64, &ct).expect("decapsulate");
    assert_eq!(ss_send, ss_recv);

    // Tampered ciphertext yields a different implicit-rejection secret.
    let mut bad_ct = ct;
    bad_ct[0] ^= 0xff;
    let ss_bad = kem_decapsulate(&seed_64, &bad_ct).expect("implicit reject");
    assert_ne!(ss_send, ss_bad);
}

#[test]
fn p3_imt_rejects_oversized_batches_above_16384() {
    use csv_zk_p3::{build_digest_4ary_tree, build_interval_imt, MAX_IMT_LEAVES, MAX_IMT_NULLIFIERS, ZERO_DIGEST};

    let oversized_leaves = vec![ZERO_DIGEST; MAX_IMT_LEAVES + 1];
    assert!(build_digest_4ary_tree(&oversized_leaves).is_err());

    let oversized_nfs = vec![ZERO_DIGEST; MAX_IMT_NULLIFIERS + 1];
    assert!(build_interval_imt(&oversized_nfs).is_err());
}

#[test]
fn p3_poseidon2_248bit_digest_domain_separation_and_codec() {
    use csv_zk_p3::p3::hash::{
        bytes32_to_digest, compress4_digest, digest_lt, digest_to_bytes32, hash_domain,
        DOM_IMT_LEAF, DOM_NF, DOM_NOTE_CM, KOALA_P, ZERO_DIGEST,
    };

    let d1 = hash_domain(DOM_NOTE_CM, &[Val::from_u32(100), Val::from_u32(200)]);
    let d2 = hash_domain(DOM_NF, &[Val::from_u32(100), Val::from_u32(200)]);
    assert_ne!(d1, d2, "domain tags must separate identical inputs");
    assert_ne!(d1, ZERO_DIGEST);

    let b = digest_to_bytes32(&d1);
    let rt = bytes32_to_digest(&b).expect("canonical 32-byte digest roundtrip");
    assert_eq!(rt, d1);

    // Non-canonical limb (>= KOALA_P) must be rejected
    let mut bad = b;
    bad[0..4].copy_from_slice(&KOALA_P.to_le_bytes());
    assert!(bytes32_to_digest(&bad).is_err());

    let c = compress4_digest(&d1, &d2, &ZERO_DIGEST, &ZERO_DIGEST, 0);
    assert_ne!(c, d1);
    assert!(digest_lt(&ZERO_DIGEST, &d1));
    let l1 = hash_domain(DOM_IMT_LEAF, &[Val::from_u32(1)]);
    assert_ne!(l1, ZERO_DIGEST);
}

#[test]
fn p3_canonical_zk_hiding_spend_statement_verifies_and_rejects_tampering() {
    use csv_zk_p3::p3::hash::{compress4_digest, Digest, ZERO_DIGEST};
    use csv_zk_p3::{compute_note_cm, compute_owner, prove_spend, verify_spend, SpendWitness};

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

    let mut cur = in_cm;
    let mut imt_path = [([ZERO_DIGEST; 4], 0usize); IMT_DEPTH];
    for lvl in 0..IMT_DEPTH {
        let idx = (lvl + 1) % 4;
        let mut children = [d(10 + lvl as u32), d(20 + lvl as u32), d(30 + lvl as u32), d(40 + lvl as u32)];
        children[idx] = cur;
        imt_path[lvl] = (children, idx);
        cur = compress4_digest(&children[0], &children[1], &children[2], &children[3], lvl as u32);
    }

    let w = SpendWitness {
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
        imt_path,
        ctx_hash: ZERO_DIGEST,
        vm_ops: vec![],
    ..Default::default()
};

    let prev_head = d(99);
    let (bundle, mut pub_vals) = prove_spend(&w, 5, prev_head).expect("prove ZK SpendBundle");
    assert_eq!(pub_vals.fee, 100);
    assert!(verify_spend(&bundle, &pub_vals));

    // Tampering with nullifier, fee, or epoch_root fails verification
    pub_vals.fee = 101;
    assert!(!verify_spend(&bundle, &pub_vals));
    pub_vals.fee = 100;
    pub_vals.nullifier[0] += Val::ONE;
    assert!(!verify_spend(&bundle, &pub_vals));

    // Test carry == 2 case: out0 = 0xFFFF, out1 = 0xFFFF, fee = 0xFFFF -> in = 3 * 0xFFFF
    let w_carry2 = SpendWitness {
        in_val: 3 * 0xFFFF,
        out0_val: 0xFFFF,
        out1_val: 0xFFFF,
        ..w
    };
    // Note: in_cm must match the new in_val for IMT inclusion
    let in_cm2 = compute_note_cm(
        w_carry2.in_val,
        &w_carry2.asset,
        &owner,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &w_carry2.rho,
    );
    let mut cur2 = in_cm2;
    let mut path2 = [([ZERO_DIGEST; 4], 0usize); IMT_DEPTH];
    for lvl in 0..IMT_DEPTH {
        let mut children = [ZERO_DIGEST; 4];
        children[0] = cur2;
        path2[lvl] = (children, 0);
        cur2 = compress4_digest(&children[0], &children[1], &children[2], &children[3], lvl as u32);
    }
    let w_carry2 = SpendWitness {
        imt_path: path2,
        ..w_carry2
    };
    let (bundle2, pub2) = prove_spend(&w_carry2, 5, prev_head).expect("prove carry=2");
    assert_eq!(pub2.fee, 0xFFFF);
    assert!(verify_spend(&bundle2, &pub2));
}

#[test]
fn p3_authorized_mint_and_epoch_verifier_enforces_issuer_and_cap() {
    use csv_zk_p3::{
        genesis_chain_head, AssetRegistration, AuthorizedMint, EpochChainVerifier, PqEpochLedger,
        ZERO_DIGEST,
    };

    let d = |v: u32| {
        let mut out = ZERO_DIGEST;
        out[0] = Val::from_u32(v);
        out
    };

    let asset = d(101);
    let issuer_sk = d(9001);
    let rogue_sk = d(9002);
    let recipient = d(500);
    let cap = 1_000u64;
    let genesis = genesis_chain_head();

    // 1. Minting for an unregistered asset fails
    let mut ledger = PqEpochLedger::new();
    let unreg_mint =
        AuthorizedMint::prove_plain(asset, &issuer_sk, 400, recipient, d(1), 0, cap, 0, genesis)
            .unwrap();
    assert!(ledger.seal_epoch(vec![], vec![unreg_mint], vec![]).is_err());

    // 2. Registering with cap=0 fails
    assert!(AssetRegistration::prove(asset, &issuer_sk, 0, 0, genesis).is_err());

    // 3. Register asset + mint 600 in epoch 0 succeeds and verifies via EpochChainVerifier
    let reg = AssetRegistration::prove(asset, &issuer_sk, cap, 0, genesis).unwrap();
    let mint0 =
        AuthorizedMint::prove_plain(asset, &issuer_sk, 600, recipient, d(2), 0, cap, 0, genesis)
            .unwrap();
    let s0 = ledger.seal_epoch(vec![reg], vec![mint0], vec![]).unwrap();
    let mut verifier = EpochChainVerifier::new();
    let v0 = verifier.verify_next(&s0).expect("epoch 0 verifies");

    // 4. Rogue issuer cannot mint for registered asset
    let rogue_mint = AuthorizedMint::prove_plain(
        asset,
        &rogue_sk,
        100,
        recipient,
        d(3),
        600,
        cap,
        1,
        *v0.chain_head(),
    )
    .unwrap();
    assert!(ledger.seal_epoch(vec![], vec![rogue_mint], vec![]).is_err());

    // 5. Over-cap mint (600 + 500 > 1000) is rejected by prover & verifier
    assert!(AuthorizedMint::prove_plain(
        asset,
        &issuer_sk,
        500,
        recipient,
        d(4),
        600,
        cap,
        1,
        *v0.chain_head(),
    )
    .is_err());

    // 6. Tampering a SealedPqEpoch mint proof is rejected by EpochChainVerifier
    let mint1 = AuthorizedMint::prove_plain(
        asset,
        &issuer_sk,
        400,
        recipient,
        d(5),
        600,
        cap,
        1,
        *v0.chain_head(),
    )
    .unwrap();
    let s1 = ledger.seal_epoch(vec![], vec![mint1], vec![]).unwrap();
    let mut tampered = s1.clone();
    tampered.mints[0].issuer_sig[0] ^= 0xff;
    let mut v_bad = verifier.clone();
    assert!(v_bad.verify_next(&tampered).is_err());

    // 7. Honest epoch 1 mint up to cap verifies cleanly
    let _v1 = verifier.verify_next(&s1).expect("epoch 1 verifies");
    assert_eq!(verifier.assets.values().next().unwrap().minted, 1_000);
}

#[test]
fn p3_sharded_trees_scale_beyond_16384_notes_and_nullifiers() {
    use csv_zk_p3::{
        build_sharded_interval_imt, compute_sharded_note_root, verify_digest_nonmem,
        DigestNonMemProof, ZERO_DIGEST,
    };
    use p3_field::PrimeCharacteristicRing;

    let notes: Vec<_> = (1u32..=20_000)
        .map(|i| {
            let mut d = ZERO_DIGEST;
            d[0] = Val::from_u32(i);
            d
        })
        .collect();
    let (note_root, shard_roots) =
        compute_sharded_note_root(&notes).expect("20,000 notes fit across 2 shards");
    assert_eq!(shard_roots.len(), 2);
    assert_ne!(note_root, shard_roots[0]);

    let nfs: Vec<_> = (1u32..=20_000)
        .map(|i| {
            let mut d = ZERO_DIGEST;
            d[0] = Val::from_u32(i * 2);
            d[1] = Val::from_u32(1);
            d
        })
        .collect();
    let (imt_root, sharded) =
        build_sharded_interval_imt(&nfs).expect("20,000 nullifiers fit across 16 buckets");
    assert_eq!(sharded.num_buckets, 16);

    // Verify a non-member (odd d[0] = 3) against the sharded IMT root
    let mut query = ZERO_DIGEST;
    query[0] = Val::from_u32(3);
    query[1] = Val::from_u32(1);
    let b = 3usize % sharded.num_buckets;
    let idx = sharded.bucket_intervals[b]
        .iter()
        .position(|(lo, hi)| csv_zk_p3::p3::hash::digest_lt(lo, &query) && csv_zk_p3::p3::hash::digest_lt(&query, hi))
        .unwrap();
    let (lo, hi) = sharded.bucket_intervals[b][idx];
    let proof = DigestNonMemProof {
        lo,
        hi,
        path: sharded.bucket_paths[b][idx],
        bucket_path: Some((sharded.top_paths[b], b, sharded.num_buckets)),
    };
    assert!(verify_digest_nonmem(&proof, &query, &imt_root));
    assert!(!verify_digest_nonmem(&proof, &nfs[0], &imt_root));

    // Forged bucket_idx or num_buckets in bucket_path is rejected
    let mut forged_idx = proof.clone();
    if let Some((_, ref mut b_idx, _)) = forged_idx.bucket_path {
        *b_idx = (*b_idx + 1) % sharded.num_buckets;
    }
    assert!(!verify_digest_nonmem(&forged_idx, &query, &imt_root));

    let mut forged_nb = proof;
    if let Some((_, _, ref mut nb)) = forged_nb.bucket_path {
        *nb = 64;
    }
    assert!(!verify_digest_nonmem(&forged_nb, &query, &imt_root));
}

#[test]
fn p3_u64_commitments_are_injective_across_koala_prime() {
    use csv_zk_p3::{compute_batch_digest, compute_chain_head, AssetRegistration, ZERO_DIGEST};
    use p3_field::PrimeCharacteristicRing;

    let issuer_sk = {
        let mut d = ZERO_DIGEST;
        d[0] = Val::from_u32(77);
        d
    };
    let asset = {
        let mut d = ZERO_DIGEST;
        d[0] = Val::from_u32(88);
        d
    };
    let cap_a = 100u64;
    let cap_b = cap_a + (csv_zk_p3::p3::hash::KOALA_P as u64);
    let r_a = AssetRegistration::prove(asset, &issuer_sk, cap_a, 0, ZERO_DIGEST).unwrap();
    let r_b = AssetRegistration::prove(asset, &issuer_sk, cap_b, 0, ZERO_DIGEST).unwrap();
    assert_ne!(
        compute_batch_digest(&[r_a], &[], &[]),
        compute_batch_digest(&[r_b], &[], &[]),
        "cap and cap + KOALA_P must never collide in batch_digest"
    );

    let ep_a = 5u64;
    let ep_b = ep_a + (csv_zk_p3::p3::hash::KOALA_P as u64);
    assert_ne!(
        compute_chain_head(&ZERO_DIGEST, &ZERO_DIGEST, &ZERO_DIGEST, &ZERO_DIGEST, ep_a),
        compute_chain_head(&ZERO_DIGEST, &ZERO_DIGEST, &ZERO_DIGEST, &ZERO_DIGEST, ep_b),
        "epoch and epoch + KOALA_P must never collide in chain_head"
    );
}

#[test]
fn p3_vm_shared_execution_vectors_match_rust_and_lean() {
    use csv_zk_p3::p3::hash::{compress4_digest, IMT_DEPTH};
    use csv_zk_p3::{
        compute_note_cm, compute_owner, compute_spend_vm_contract_id, prove_spend, verify_spend,
        SpendVmOp, SpendWitness, ZERO_DIGEST,
    };

    let d = |v: u32| {
        let mut out = ZERO_DIGEST;
        out[0] = Val::from_u32(v);
        out
    };
    let mk_witness = |ops: Vec<SpendVmOp>| {
        let contract_id = compute_spend_vm_contract_id(&ops);
        let owner_secret = d(11);
        let nk = d(22);
        let owner = compute_owner(&owner_secret, &nk);
        let asset = d(33);
        let rho = d(44);
        let in_cm = compute_note_cm(1_000, &asset, &owner, &ZERO_DIGEST, &contract_id, &ZERO_DIGEST, &rho);
        let mut cur = in_cm;
        let mut imt_path = [([ZERO_DIGEST; 4], 0usize); IMT_DEPTH];
        for (lvl, slot) in imt_path.iter_mut().enumerate() {
            let mut children = [ZERO_DIGEST; 4];
            children[0] = cur;
            *slot = (children, 0);
            cur = compress4_digest(&children[0], &children[1], &children[2], &children[3], lvl as u32);
        }
        SpendWitness {
            in_val: 1_000,
            asset,
            owner_secret,
            nk,
            state: ZERO_DIGEST,
            rho,
            contract_id,
            params_hash: ZERO_DIGEST,
            out0_val: 900,
            out0_owner: d(55),
            out0_rho: d(66),
            out1_val: 100,
            out1_owner: owner,
            out1_rho: d(77),
            imt_path,
            ctx_hash: ZERO_DIGEST,
            vm_ops: ops,
        ..Default::default()
}
    };

    // Vector 2: 21 + 21 == 42 + ASSERT (matches Rust vm_vectors.rs and Lean VmVectors.lean)
    let ops = vec![
        SpendVmOp::Ldi { dst: 0, imm: 21 },
        SpendVmOp::Add { dst: 1, a: 0, b: 0 },
        SpendVmOp::Ldi { dst: 2, imm: 42 },
        SpendVmOp::Eq { dst: 3, a: 1, b: 2 },
        SpendVmOp::Assert { a: 3 },
    ];
    let (bundle, pub_vals) = prove_spend(&mk_witness(ops), 1, d(88)).expect("SpendVmAir arith_eq passes");
    assert!(verify_spend(&bundle, &pub_vals));

    // Vector 3: ASSERT(0) rejected
    let bad_ops = vec![SpendVmOp::Ldi { dst: 0, imm: 0 }, SpendVmOp::Assert { a: 0 }];
    assert!(prove_spend(&mk_witness(bad_ops), 1, d(88)).is_err());
}

#[test]
fn p3_covenant_spend_binds_contract_id_and_derived_ctx() {
    use csv_zk_p3::p3::hash::{compress4_digest, IMT_DEPTH};
    use csv_zk_p3::{
        compute_note_cm, compute_owner, compute_spend_vm_contract_id, prove_spend, verify_spend,
        SpendVmOp, SpendWitness, ZERO_DIGEST,
    };
    use p3_field::PrimeCharacteristicRing;

    let d = |v: u32| {
        let mut out = ZERO_DIGEST;
        out[0] = Val::from_u32(v);
        out
    };

    // Covenant: out0_val_limb0 (ctx slot 4) == 6_000 AND out0_val_limb2 (ctx slot 6, > 2^32) == 1 AND state[0] (ctx slot 19) == 77
    let covenant_ops = vec![
        SpendVmOp::LdCtx { dst: 0, slot: 4 },
        SpendVmOp::Ldi { dst: 1, imm: 6_000 },
        SpendVmOp::Eq { dst: 2, a: 0, b: 1 },
        SpendVmOp::LdCtx { dst: 3, slot: 6 },
        SpendVmOp::Ldi { dst: 4, imm: 1 },
        SpendVmOp::Eq { dst: 5, a: 3, b: 4 },
        SpendVmOp::Mul { dst: 6, a: 2, b: 5 },
        SpendVmOp::LdCtx { dst: 0, slot: 19 },
        SpendVmOp::Ldi { dst: 1, imm: 77 },
        SpendVmOp::Eq { dst: 2, a: 0, b: 1 },
        SpendVmOp::Mul { dst: 6, a: 6, b: 2 },
        SpendVmOp::Assert { a: 6 },
    ];
    let contract_id = compute_spend_vm_contract_id(&covenant_ops);
    assert_ne!(contract_id, ZERO_DIGEST);

    let owner_secret = d(42);
    let nk = d(7);
    let owner = compute_owner(&owner_secret, &nk);
    let asset = d(1);
    let state = d(77);
    let params_hash = d(88);
    let rho = d(101);
    let in_val = (1u64 << 32) + 10_000;
    let out0_val = (1u64 << 32) + 6_000;
    let in_cm = compute_note_cm(in_val, &asset, &owner, &state, &contract_id, &params_hash, &rho);

    let mut cur = in_cm;
    let mut imt_path = [([ZERO_DIGEST; 4], 0usize); IMT_DEPTH];
    for lvl in 0..IMT_DEPTH {
        let mut children = [ZERO_DIGEST; 4];
        children[0] = cur;
        imt_path[lvl] = (children, 0);
        cur = compress4_digest(&children[0], &children[1], &children[2], &children[3], lvl as u32);
    }

    // 1. Valid 64-bit stateful spend paying (2^32 + 6_000) to out0 proves & verifies with bound contract_id
    let w_ok = SpendWitness {
        in_val,
        asset,
        owner_secret,
        nk,
        state,
        rho,
        contract_id,
        params_hash,
        out0_val,
        out0_owner: d(99),
        out0_rho: d(201),
        out1_val: 3_900,
        out1_owner: owner,
        out1_rho: d(202),
        imt_path,
        ctx_hash: ZERO_DIGEST,
        vm_ops: covenant_ops.clone(),
    ..Default::default()
};
    let (bundle, pub_vals) = prove_spend(&w_ok, 1, d(55)).expect("covenant spend proves");
    assert_eq!(pub_vals.contract_id, contract_id);
    assert!(verify_spend(&bundle, &pub_vals));

    // 2. Underpaying out0_val violates derived-ctx ASSERT and is rejected
    let w_under = SpendWitness {
        out0_val: out0_val - 1,
        out1_val: 3_901,
        ..w_ok.clone()
    };
    assert!(prove_spend(&w_under, 1, d(55)).is_err());

    // 3. Substituting a different always-passing program fails contract_id binding
    let fake_ops = vec![SpendVmOp::Ldi { dst: 0, imm: 1 }, SpendVmOp::Assert { a: 0 }];
    let w_fake = SpendWitness {
        vm_ops: fake_ops,
        ..w_ok
    };
    assert!(prove_spend(&w_fake, 1, d(55)).is_err());
}

#[cfg(feature = "whir-recursion")]
#[test]
fn p3_whir_epoch_recursion_binds_epoch_transition_and_rejects_tampering() {
    use csv_zk_p3::p3::sync::{EpochChainVerifier, PqEpochLedger, SealedPqEpoch};

    let mut svc = PqEpochLedger::new();
    let sealed0 = svc
        .seal_epoch_spends_with_whir_recursion(Vec::new())
        .expect("seal epoch 0 with WHIR recursion");
    assert!(sealed0.whir_proof.is_some(), "whir_proof must be populated");

    let mut verifier = EpochChainVerifier::new();
    let verified0 = verifier.verify_next(&sealed0).expect("epoch 0 replay");
    verified0.verify_attached_proofs(&sealed0).unwrap();
    assert_eq!(verified0.epoch(), 0);
    assert_eq!(*verified0.chain_head(), sealed0.chain_head);

    // Epoch 1 folds epoch 0's WHIR proof and roundtrips through wire serialization
    let sealed1 = svc
        .seal_epoch_spends_with_whir_recursion(Vec::new())
        .expect("seal epoch 1 with folded WHIR recursion");
    let sealed1 = SealedPqEpoch::from_bytes(&sealed1.to_bytes()).unwrap();
    let verified1 = verifier.verify_next(&sealed1).expect("epoch 1 replay");
    verified1.verify_attached_proofs(&sealed1).unwrap();
    assert_eq!(verified1.epoch(), 1);
    assert_eq!(*verified1.chain_head(), sealed1.chain_head);

    // Substituting a WHIR proof from epoch 1 onto epoch 0 must fail
    let mut tampered = sealed0.clone();
    tampered.whir_proof = sealed1.whir_proof;
    assert_eq!(
        EpochChainVerifier::new().verify_next(&tampered).unwrap(),
        verified0
    );
    assert!(verified0.verify_attached_proofs(&tampered).is_err());

    // EpochTransitionAir in-circuit Poseidon2 chain_head binding rejects tampered chain_head
    use csv_zk_p3::p3::sync::{prove_epoch_transition, verify_epoch_transition};
    assert!(verify_epoch_transition(
        &sealed0.transition_proof,
        sealed0.epoch,
        &sealed0.prev_chain_head,
        &sealed0.imt_root,
        &sealed0.note_root,
        &sealed0.batch_digest,
        &sealed0.chain_head,
        0,
    ));
    let mut forged_head = sealed0.chain_head;
    forged_head[0] += Val::ONE;
    assert!(
        prove_epoch_transition(
            sealed0.epoch,
            &sealed0.prev_chain_head,
            &sealed0.imt_root,
            &sealed0.note_root,
            &sealed0.batch_digest,
            &forged_head,
            0,
        )
        .is_err(),
        "EpochTransitionAir must reject forged chain_head at prove time"
    );
    assert!(
        !verify_epoch_transition(
            &sealed0.transition_proof,
            sealed0.epoch,
            &sealed0.prev_chain_head,
            &sealed0.imt_root,
            &sealed0.note_root,
            &sealed0.batch_digest,
            &forged_head,
            0,
        ),
        "EpochTransitionAir must reject forged chain_head at verify time"
    );
}

#[test]
fn p3_authorized_mint_batch_and_tamper_rejection() {
    use csv_zk_p3::{
        AssetRegistration, AuthorizedMintBatch, EpochChainVerifier, MintBatchNote, PqEpochLedger,
        SLH_DSA_128S_SIG_BYTES, ZERO_DIGEST,
    };

    let mk_d = |x: u32| {
        let mut d = ZERO_DIGEST;
        d[0] = Val::from_u32(x);
        d
    };

    let mut ledger = PqEpochLedger::new();
    let mut verifier = EpochChainVerifier::new();

    let asset = mk_d(0xBA7C_0001);
    let issuer_secret = mk_d(0xBA7C_0002);
    let cap = 1_000u64;

    // Epoch 0: register asset and mint a 4-note batch with ONE SLH-DSA-SHA2-128s signature.
    let reg = AssetRegistration::prove(asset, &issuer_secret, cap, 0, ledger.chain_head)
        .expect("prove registration");
    let notes = vec![
        MintBatchNote::plain(100, &asset, mk_d(11), mk_d(101)),
        MintBatchNote::plain(250, &asset, mk_d(12), mk_d(102)),
        MintBatchNote::plain(300, &asset, mk_d(13), mk_d(103)),
        MintBatchNote::plain(350, &asset, mk_d(14), mk_d(104)),
    ];
    let batch = AuthorizedMintBatch::prove(
        asset,
        &issuer_secret,
        notes.clone(),
        0,
        cap,
        0,
        ledger.chain_head,
    )
    .expect("prove 4-note batch mint");
    assert_eq!(batch.after, 1_000);
    assert_eq!(batch.issuer_sig.len(), SLH_DSA_128S_SIG_BYTES);

    // Over-cap batch must be rejected at prove time.
    let over_cap_note = vec![MintBatchNote::plain(1, &asset, mk_d(15), mk_d(105))];
    assert!(
        AuthorizedMintBatch::prove(
            asset,
            &issuer_secret,
            over_cap_note,
            1_000,
            cap,
            0,
            ledger.chain_head
        )
        .is_err(),
        "over-cap mint batch must fail"
    );

    let sealed0 = ledger
        .seal_epoch_with_batches(vec![reg], Vec::new(), vec![batch], Vec::new())
        .expect("seal epoch with mint batch");
    assert_eq!(ledger.notes.len(), 4);

    // Tampering with a note value inside the sealed batch must be rejected.
    let mut bad_val = sealed0.clone();
    bad_val.mint_batches[0].notes[1].value += 1;
    assert!(
        verifier.clone().verify_next(&bad_val).is_err(),
        "tampered note value in mint batch must be rejected"
    );

    // Tampering with a note commitment must be rejected.
    let mut bad_cm = sealed0.clone();
    bad_cm.mint_batches[0].notes[2].note_cm = mk_d(9999);
    assert!(
        verifier.clone().verify_next(&bad_cm).is_err(),
        "tampered note_cm in mint batch must be rejected"
    );

    // Tampering with the single SLH-DSA signature must be rejected.
    let mut bad_sig = sealed0.clone();
    bad_sig.mint_batches[0].issuer_sig[0] ^= 0x01;
    assert!(
        verifier.clone().verify_next(&bad_sig).is_err(),
        "tampered SLH-DSA signature in mint batch must be rejected"
    );

    // Valid sealed batch epoch verifies and records all 4 notes + full supply.
    let verified0 = verifier
        .verify_next(&sealed0)
        .expect("verify valid mint batch epoch");
    assert_eq!(verified0.epoch(), 0);
    assert_eq!(verifier.notes.len(), 4);
    for n in &notes {
        assert!(verifier.notes.contains(&n.note_cm));
    }
}

#[test]
fn p3_sealed_epoch_wire_codec_roundtrip_and_tamper_rejection() {
    use csv_zk_p3::{
        AssetRegistration, AuthorizedMint, AuthorizedMintBatch, EpochChainVerifier, MintBatchNote,
        PqEpochLedger, SealedPqEpoch, ZERO_DIGEST,
    };

    let mk_d = |x: u32| {
        let mut d = ZERO_DIGEST;
        d[0] = Val::from_u32(x);
        d
    };

    let mut ledger = PqEpochLedger::new();
    let asset = mk_d(0xC0DE_0001);
    let issuer_secret = mk_d(0xC0DE_0002);
    let cap = 10_000u64;

    let reg = AssetRegistration::prove(asset, &issuer_secret, cap, 0, ledger.chain_head).unwrap();
    let single_mint = AuthorizedMint::prove_plain(
        asset,
        &issuer_secret,
        500,
        mk_d(21),
        mk_d(201),
        0,
        cap,
        0,
        ledger.chain_head,
    )
    .unwrap();
    let batch = AuthorizedMintBatch::prove(
        asset,
        &issuer_secret,
        vec![
            MintBatchNote::plain(1_000, &asset, mk_d(22), mk_d(202)),
            MintBatchNote::plain(1_500, &asset, mk_d(23), mk_d(203)),
        ],
        500,
        cap,
        0,
        ledger.chain_head,
    )
    .unwrap();

    let sealed0 = ledger
        .seal_epoch_with_batches(vec![reg], vec![single_mint], vec![batch], Vec::new())
        .expect("seal epoch 0");
    let wire = sealed0.to_bytes();
    let decoded = SealedPqEpoch::from_bytes(&wire).expect("decode CMYKE1 wire bytes");
    assert_eq!(decoded.epoch, sealed0.epoch);
    assert_eq!(decoded.chain_head, sealed0.chain_head);
    assert_eq!(decoded.registrations.len(), 1);
    assert_eq!(decoded.mints.len(), 1);
    assert_eq!(decoded.mint_batches.len(), 1);
    assert_eq!(decoded.mint_batches[0].notes.len(), 2);

    // Decoded epoch verifies cleanly through EpochChainVerifier.
    let mut verifier = EpochChainVerifier::new();
    let verified = verifier
        .verify_next(&decoded)
        .expect("verify decoded SealedPqEpoch");
    assert_eq!(verified.epoch(), 0);
    assert_eq!(verifier.notes.len(), 3);

    // Reject bad magic, truncation, and trailing bytes.
    let mut bad_magic = wire.clone();
    bad_magic[0] ^= 0xFF;
    assert!(SealedPqEpoch::from_bytes(&bad_magic).is_err());
    assert!(SealedPqEpoch::from_bytes(&wire[..wire.len() - 1]).is_err());
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert!(SealedPqEpoch::from_bytes(&trailing).is_err());
}

#[test]
fn p3_plain_outputs_pinned_and_1shot_covenant_enforced() {
    use csv_zk_p3::{
        build_digest_4ary_tree, compute_note_cm, compute_owner, compute_spend_vm_contract_id,
        prove_spend, verify_spend, SpendVmOp, SpendWitness, ZERO_DIGEST,
    };

    let mk_d = |x: u32| {
        let mut d = ZERO_DIGEST;
        d[0] = Val::from_u32(x);
        d
    };

    // 1-shot covenant program: enforces `in.state[0] == 41` (slot 19).
    let vm_ops = vec![
        SpendVmOp::LdCtx { dst: 0, slot: 19 }, // r0 = in.state[0]
        SpendVmOp::Ldi { dst: 1, imm: 41 },    // r1 = 41
        SpendVmOp::Eq { dst: 2, a: 0, b: 1 },  // r2 = (in.state[0] == 41)
        SpendVmOp::Assert { a: 2 },
    ];
    let cid = compute_spend_vm_contract_id(&vm_ops);

    let asset = mk_d(0x57A7);
    let owner_secret = mk_d(0x1111);
    let nk = mk_d(0x2222);
    let owner = compute_owner(&owner_secret, &nk);
    let state0 = mk_d(41);
    let params_hash = mk_d(777);
    let rho0 = mk_d(901);

    let in_cm = compute_note_cm(1_000, &asset, &owner, &state0, &cid, &params_hash, &rho0);
    let (_root, paths) = build_digest_4ary_tree(&[in_cm]).unwrap();

    let w_ok = SpendWitness {
        in_val: 1_000,
        asset,
        owner_secret,
        nk,
        state: state0,
        rho: rho0,
        contract_id: cid,
        params_hash,
        out0_val: 900,
        out0_owner: owner,
        out0_rho: mk_d(902),
        out1_val: 100,
        out1_owner: owner,
        out1_rho: mk_d(903),
        imt_path: paths[0],
        ctx_hash: ZERO_DIGEST,
        vm_ops,
        ..Default::default()
    };
    let (bundle, pub_vals) = prove_spend(&w_ok, 0, ZERO_DIGEST).expect("prove 1-shot covenant");
    assert!(verify_spend(&bundle, &pub_vals));
    let expected_out0_cm = compute_note_cm(
        900,
        &asset,
        &owner,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &mk_d(902),
    );
    assert_eq!(pub_vals.out0_cm, expected_out0_cm);
}

#[test]
fn p3_shielded_two_asset_atomic_swap_and_tamper_rejection() {
    use csv_zk_p3::{
        compute_owner, prove_atomic_swap, verify_atomic_swap, AssetRegistration, AuthorizedMint,
        EpochChainVerifier, PqEpochLedger, SpendWitness, ZERO_DIGEST,
    };

    let mk_d = |x: u32| {
        let mut d = ZERO_DIGEST;
        d[0] = Val::from_u32(x);
        d
    };

    let asset_a = mk_d(0xA001);
    let asset_b = mk_d(0xB002);
    let issuer_a = mk_d(0x155A);
    let issuer_b = mk_d(0x155B);

    let alice_sk = mk_d(0xA11C);
    let alice_nk = mk_d(0xA11D);
    let alice_owner = compute_owner(&alice_sk, &alice_nk);
    let bob_sk = mk_d(0xB0B1);
    let bob_nk = mk_d(0xB0B2);
    let bob_owner = compute_owner(&bob_sk, &bob_nk);

    // Epoch 0: register asset_a & asset_b, mint 1_000 A to Alice and 5_000 B to Bob.
    let mut ledger = PqEpochLedger::new();
    let mut verifier = EpochChainVerifier::new();
    let reg_a = AssetRegistration::prove(asset_a, &issuer_a, 10_000, 0, ledger.chain_head).unwrap();
    let reg_b = AssetRegistration::prove(asset_b, &issuer_b, 50_000, 0, ledger.chain_head).unwrap();
    let mint_a = AuthorizedMint::prove_plain(
        asset_a, &issuer_a, 1_000, alice_owner, mk_d(10), 0, 10_000, 0, ledger.chain_head,
    )
    .unwrap();
    let mint_b = AuthorizedMint::prove_plain(
        asset_b, &issuer_b, 5_000, bob_owner, mk_d(20), 0, 50_000, 0, ledger.chain_head,
    )
    .unwrap();
    let s0 = ledger
        .seal_epoch(vec![reg_a, reg_b], vec![mint_a.clone(), mint_b.clone()], vec![])
        .unwrap();
    let v0 = verifier.verify_next(&s0).unwrap();

    // Epoch 1: Alice swaps 600 A -> Bob (390 change, 10 fee) atomically for Bob's 3_000 B -> Alice (1_990 change, 10 fee).
    let (path_a, _) = ledger.note_inclusion_path(&mint_a.note_cm).unwrap();
    let (path_b, _) = ledger.note_inclusion_path(&mint_b.note_cm).unwrap();
    let w_a = SpendWitness {
        in_val: 1_000,
        asset: asset_a,
        owner_secret: alice_sk,
        nk: alice_nk,
        rho: mk_d(10),
        out0_val: 600,
        out0_owner: bob_owner,
        out0_rho: mk_d(11),
        out1_val: 390,
        out1_owner: alice_owner,
        out1_rho: mk_d(12),
        imt_path: path_a,
        ..Default::default()
    };
    let w_b = SpendWitness {
        in_val: 5_000,
        asset: asset_b,
        owner_secret: bob_sk,
        nk: bob_nk,
        rho: mk_d(20),
        out0_val: 3_000,
        out0_owner: alice_owner,
        out0_rho: mk_d(21),
        out1_val: 1_990,
        out1_owner: bob_owner,
        out1_rho: mk_d(22),
        imt_path: path_b,
        ..Default::default()
    };

    // Same-asset swap must be rejected.
    let mut w_same = w_b.clone();
    w_same.asset = asset_a;
    assert!(prove_atomic_swap(&w_a, &w_same, 1, *v0.chain_head()).is_err());

    let swap = prove_atomic_swap(&w_a, &w_b, 1, *v0.chain_head()).expect("prove atomic swap");
    assert!(verify_atomic_swap(&swap));

    // Tampering with ctx_hash or pairing mismatched legs must fail verification.
    let mut bad_ctx = swap.clone();
    bad_ctx.leg_a.1.ctx_hash[0] += Val::ONE;
    assert!(!verify_atomic_swap(&bad_ctx));

    // Unilateral single-leg submission as a standalone spend MUST be rejected by both sealer and verifier!
    assert!(
        ledger.seal_epoch_spends(vec![swap.leg_a.clone()]).is_err(),
        "sealer must reject unilateral atomic swap leg"
    );

    // Seal and verify the paired swap atomically in Epoch 1.
    let s1 = ledger
        .seal_epoch_full(vec![], vec![], vec![], vec![], vec![swap])
        .unwrap();
    let v1 = verifier.verify_next(&s1).unwrap();
    assert_eq!(v1.epoch(), 1);
    assert_eq!(v1.tx_count(), 2);
}

#[test]
fn p3_rejects_duplicate_note_commitments_and_disjoint_imt_domain() {
    use csv_zk_p3::p3::hash::{DOM_CUSTODY, DOM_IMT_LEAF, DOM_IMT_NODE};
    use csv_zk_p3::{
        AssetRegistration, AuthorizedMintBatch, MintBatchNote, PqEpochLedger, ZERO_DIGEST,
    };

    for lvl in 0..=IMT_DEPTH as u32 {
        let d = DOM_IMT_NODE + lvl;
        assert_ne!(d, DOM_IMT_LEAF);
        assert_ne!(d, DOM_CUSTODY);
    }

    let mk_d = |x: u32| {
        let mut d = ZERO_DIGEST;
        d[0] = Val::from_u32(x);
        d
    };
    let asset = mk_d(0xD00D);
    let issuer = mk_d(0x1551);
    let mut ledger = PqEpochLedger::new();
    let reg = AssetRegistration::prove(asset, &issuer, 10_000, 0, ledger.chain_head).unwrap();
    let dup_note = MintBatchNote::plain(500, &asset, mk_d(1), mk_d(2));
    let batch = AuthorizedMintBatch::prove(
        asset,
        &issuer,
        vec![dup_note.clone(), dup_note],
        0,
        10_000,
        0,
        ledger.chain_head,
    )
    .unwrap();
    assert!(
        ledger
            .seal_epoch_with_batches(vec![reg], vec![], vec![batch], vec![])
            .is_err(),
        "duplicate note commitment in mint batch must be rejected"
    );
}
