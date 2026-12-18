#![cfg(feature = "ml-kem")]
//! End-to-end PQ issuance-to-spend flow verifying against prior anchored
//! `note_root`, committing recipient outputs, rejecting cross-epoch double spends,
//! and surviving a Bitcoin L1 reorg.

mod common;

use csv_wallet::{digest_from_u64, seal_note_opening, CoinRecord, CoinStatus, Note, Wallet};
use csv_zk_p3::p3::hash::compress4_digest;
use csv_zk_p3::p3::hash::IMT_DEPTH;
use csv_zk_p3::{
    compute_note_cm, genesis_chain_head, AssetRegistration, AuthorizedMint, EpochChainVerifier,
    PqEpochLedger, SpendWitness, ZERO_DIGEST,
};

fn make_plain_spend_witness(
    wallet: &Wallet,
    rec: &CoinRecord,
    imt_path: [([csv_zk_p3::Digest; 4], usize); IMT_DEPTH],
    out0_val: u64,
    out0_owner: csv_zk_p3::Digest,
    out0_rho: csv_zk_p3::Digest,
    out1_val: u64,
    out1_rho: csv_zk_p3::Digest,
) -> SpendWitness {
    SpendWitness {
        in_val: rec.note.value,
        asset: rec.note.asset,
        owner_secret: wallet.owner_secret,
        nk: wallet.nk,
        state: rec.note.state,
        rho: rec.note.rho,
        contract_id: rec.note.contract_id,
        params_hash: rec.note.params_hash,
        out0_val,
        out0_owner,
        out0_rho,
        out1_val,
        out1_owner: wallet.owner,
        out1_rho,
        imt_path,
        ctx_hash: ZERO_DIGEST,
        vm_ops: vec![],
    ..Default::default()
}
}

#[test]
fn pq_wallet_multi_epoch_backup_and_spend() {
    let seed = [0x55u8; 32];
    let mut alice = Wallet::from_seed(seed);
    let asset = digest_from_u64(1);

    for epoch in [1u64, 5, 12] {
        let note = Note::plain(1_000 * epoch, asset, alice.owner, digest_from_u64(100 + epoch));
        let rec = CoinRecord {
            creation_epoch: epoch,
            note,
            params: None,
        };
        let env = seal_note_opening(&alice.enc_pk, &rec).expect("seal");
        alice
            .receive_encrypted_opening(&env, &note.cm(), epoch)
            .expect("receive");
    }
    assert_eq!(alice.recorded_balance(&asset), 18_000);
    assert_eq!(alice.balance(&asset), 0); // not yet confirmed on canonical chain

    let blob = alice.export_backup().expect("export backup");
    let restored = Wallet::restore_from_backup(seed, &blob).expect("restore");
    assert_eq!(restored.recorded_balance(&asset), 18_000);

    let rho = digest_from_u64(112);
    let in_cm = compute_note_cm(
        12_000,
        &asset,
        &restored.owner,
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
        in_val: 12_000,
        asset,
        owner_secret: restored.owner_secret,
        nk: restored.nk,
        state: ZERO_DIGEST,
        rho,
        contract_id: ZERO_DIGEST,
        params_hash: ZERO_DIGEST,
        out0_val: 11_900,
        out0_owner: digest_from_u64(99),
        out0_rho: digest_from_u64(201),
        out1_val: 0,
        out1_owner: restored.owner,
        out1_rho: digest_from_u64(202),
        imt_path,
        ctx_hash: ZERO_DIGEST,
        vm_ops: vec![],
    ..Default::default()
};
    let (bundle, pub_vals) = restored
        .prove_spend(&w, 12, genesis_chain_head())
        .expect("prove");
    assert_eq!(pub_vals.fee, 100);
    assert!(Wallet::verify_spend(&bundle, &pub_vals));
}

#[test]
fn pq_issuance_to_spend_flow_verifies_outputs_and_survives_bitcoin_reorg() {
    use csv_zk_p3::bitcoin_anchor::{AnchorCheckpoint, AnchorSelection, ChainSnapshot};

    let mut alice = Wallet::from_seed([0x11u8; 32]);
    let mut bob = Wallet::from_seed([0x22u8; 32]);
    let asset = digest_from_u64(777);
    let issuer_secret = digest_from_u64(0x9999_0001);
    let supply_cap = 50_000u64;

    // 1. Issuer registers asset + authorizes Alice's 10_000 note in epoch 0 and delivers encrypted opening via ML-KEM-768
    let alice_rho = digest_from_u64(5001);
    let alice_rec = CoinRecord {
        creation_epoch: 0,
        note: Note::plain(10_000, asset, alice.owner, alice_rho),
        params: None,
    };
    let alice_cm = alice_rec.note.cm();
    let alice_env = seal_note_opening(&alice.enc_pk, &alice_rec).expect("seal alice");
    alice
        .receive_encrypted_opening(&alice_env, &alice_cm, 0)
        .expect("alice receives issued note");

    let mut ledger = PqEpochLedger::new();
    let reg0 = AssetRegistration::prove(asset, &issuer_secret, supply_cap, 0, genesis_chain_head())
        .expect("asset reg");
    let mint0 = AuthorizedMint::prove_plain(
        asset,
        &issuer_secret,
        10_000,
        alice.owner,
        alice_rho,
        0,
        supply_cap,
        0,
        genesis_chain_head(),
    )
    .expect("authorized mint");
    let s0 = ledger
        .seal_epoch(vec![reg0.clone()], vec![mint0.clone()], vec![])
        .expect("seal epoch 0 issuance");
    let b0 = common::anchor_block(&s0);
    let snap0 = ChainSnapshot::from_blocks(b0.block_hash(), 105, vec![(100, b0)]);

    let mut alice_v = AnchorCheckpoint::new();
    let mut bob_v = AnchorCheckpoint::new();
    let AnchorSelection::Confirmed(_, v0_a) = alice_v.advance(&snap0, 6) else {
        panic!("alice confirms epoch 0");
    };
    let AnchorSelection::Confirmed(_, v0_b) = bob_v.advance(&snap0, 6) else {
        panic!("bob confirms epoch 0");
    };
    assert_eq!(v0_a, v0_b);
    alice.sync_with_verifier(&alice_v.verifier);
    assert_eq!(alice.balance(&asset), 10_000);
    assert_eq!(alice.coin_status(0), Some(CoinStatus::ConfirmedUnspent));
    let pending = CoinRecord {
        creation_epoch: 1,
        note: Note::plain(500, asset, alice.owner, digest_from_u64(12_345)),
        params: None,
    };
    let pending_index = alice
        .receive_verified_record(pending.clone(), &pending.note.cm(), 1)
        .unwrap();
    assert_eq!(alice.coins()[pending_index], pending);
    assert_eq!(alice.coin_status(pending_index), Some(CoinStatus::Pending));
    assert_eq!(alice.balance(&asset), 10_000);

    // 2. Alice spends her note in epoch 1 against v0.note_root(), paying 9_000 to Bob + 900 change
    let (alice_path, alice_root) = ledger.note_inclusion_path(&alice_cm).expect("alice path");
    assert_eq!(&alice_root, v0_a.note_root());
    let bob_rho = digest_from_u64(6001);
    let alice_change_rho = digest_from_u64(6002);
    let spend_w = make_plain_spend_witness(
        &alice,
        &alice_rec,
        alice_path,
        9_000,
        bob.owner,
        bob_rho,
        900,
        alice_change_rho,
    );
    let (spend_b, spend_p) = alice.prove_spend(&spend_w, 1, *v0_a.chain_head()).expect("prove spend");
    assert_eq!(&spend_p.epoch_root, v0_a.note_root());

    let saved_epoch_zero = bob_v.clone();

    // Fork A seals Alice's spend in epoch 1 and anchors on Bitcoin
    let s1_a = ledger
        .seal_epoch_spends(vec![(spend_b.clone(), spend_p.clone())])
        .expect("seal epoch 1");
    let b1_a = common::anchor_block(&s1_a);
    let snap1_a = ChainSnapshot::from_blocks(b1_a.block_hash(), 110, vec![(104, b1_a)]);

    let AnchorSelection::Confirmed(_, v1_a) = bob_v.advance(&snap1_a, 6) else {
        panic!("bob confirms epoch 1");
    };
    assert_ne!(v1_a.note_root(), v0_a.note_root());

    // Bob receives his output note and verifies it against the anchored note_root, then spends it in epoch 2!
    let bob_rec = CoinRecord {
        creation_epoch: 1,
        note: Note::plain(9_000, asset, bob.owner, bob_rho),
        params: None,
    };
    let bob_cm = bob_rec.note.cm();
    assert_eq!(bob_cm, spend_p.out0_cm);
    let bob_env = seal_note_opening(&bob.enc_pk, &bob_rec).expect("seal bob");
    bob.receive_encrypted_opening(&bob_env, &bob_cm, 1).expect("bob receives");
    alice.sync_with_verifier(&bob_v.verifier);
    bob.sync_with_verifier(&bob_v.verifier);
    assert_eq!(alice.coin_status(0), Some(CoinStatus::Spent));
    assert_eq!(alice.coin_status(pending_index), Some(CoinStatus::Orphaned));
    assert_eq!(alice.balance(&asset), 0);
    assert_eq!(bob.coin_status(0), Some(CoinStatus::ConfirmedUnspent));
    assert_eq!(bob.balance(&asset), 9_000);

    // Double-spending Alice's note in epoch 2 is rejected!
    let (dup_b, dup_p) = alice.prove_spend(&spend_w, 2, *v1_a.chain_head()).expect("prove dup");
    assert!(ledger.seal_epoch_spends(vec![(dup_b, dup_p)]).is_err());

    // Bob legitimately spends his received note in epoch 2
    let (bob_path, bob_root) = ledger.note_inclusion_path(&bob_cm).expect("bob path");
    assert_eq!(&bob_root, v1_a.note_root());
    let bob_spend_w = make_plain_spend_witness(
        &bob,
        &bob_rec,
        bob_path,
        8_500,
        alice.owner,
        digest_from_u64(7001),
        400,
        digest_from_u64(7002),
    );
    let (bob_b, bob_p) = bob.prove_spend(&bob_spend_w, 2, *v1_a.chain_head()).expect("bob spend");
    let s2 = ledger.seal_epoch_spends(vec![(bob_b, bob_p)]).expect("seal epoch 2");
    let _v2 = bob_v.verifier.verify_next(&s2).expect("verify epoch 2");

    // 3. Reorg at epoch 1 to Fork B (empty epoch 1) -> both Alice and Bob recover identical state
    let mut ledger_b = PqEpochLedger::new();
    let s0_b = ledger_b
        .seal_epoch(vec![reg0], vec![mint0], vec![])
        .expect("seal epoch 0 B");
    assert_eq!(s0_b.chain_head, s0.chain_head);
    let s1_b = ledger_b.seal_epoch_spends(vec![]).expect("seal epoch 1 B");
    let b1_b = common::anchor_block(&s1_b);
    let snap1_b = ChainSnapshot::from_blocks(b1_b.block_hash(), 111, vec![(104, b1_b)]);

    let mut alice_v_b = alice_v;
    let mut bob_v_b = saved_epoch_zero;
    let AnchorSelection::Confirmed(_, v1_alice_b) = alice_v_b.advance(&snap1_b, 6) else {
        panic!("alice confirms B");
    };
    let AnchorSelection::Confirmed(_, v1_bob_b) = bob_v_b.advance(&snap1_b, 6) else {
        panic!("bob confirms B");
    };
    assert_eq!(v1_alice_b, v1_bob_b);
    assert_ne!(v1_alice_b.chain_head(), v1_a.chain_head());

    // Both Alice and Bob reconcile against Fork B: Alice's 10_000 is restored, Bob's orphaned 9_000 is zeroed
    alice.sync_with_verifier(&alice_v_b.verifier);
    bob.sync_with_verifier(&bob_v_b.verifier);
    assert_eq!(alice.coin_status(0), Some(CoinStatus::ConfirmedUnspent));
    assert_eq!(alice.balance(&asset), 10_000);
    assert_eq!(bob.coin_status(0), Some(CoinStatus::Orphaned));
    assert_eq!(bob.balance(&asset), 0);
}

#[test]
fn pq_wallet_covenant_spend_through_ledger_and_verifier() {
    use csv_zk_p3::p3::spend::{compute_spend_vm_contract_id, SpendVmOp};

    let mut alice = Wallet::from_seed([0x31u8; 32]);
    let bob = Wallet::from_seed([0x32u8; 32]);
    let asset = digest_from_u64(77);
    let issuer_secret = digest_from_u64(0x8888_0001);
    let supply_cap = 50_000u64;

    // Covenant program: enforce out0_val (TxCtx slot 4 = out0_limbs[0]) == 8_500
    let covenant_ops = vec![
        SpendVmOp::LdCtx { dst: 0, slot: 4 },
        SpendVmOp::Ldi { dst: 1, imm: 8_500 },
        SpendVmOp::Eq { dst: 2, a: 0, b: 1 },
        SpendVmOp::Assert { a: 2 },
    ];
    let contract_id = compute_spend_vm_contract_id(&covenant_ops);
    let params = [ZERO_DIGEST; 6];
    let params_hash = csv_wallet::params_hash_digest(&params);
    let alice_rho = digest_from_u64(9001);
    let alice_cov_note = Note::covenant(
        10_000,
        asset,
        alice.owner,
        ZERO_DIGEST,
        contract_id,
        params_hash,
        alice_rho,
    );
    let alice_cm = alice_cov_note.cm();

    // Epoch 0: mint stateful covenant note into PqEpochLedger and verify via EpochChainVerifier
    let mut ledger = PqEpochLedger::new();
    let reg = AssetRegistration::prove(asset, &issuer_secret, supply_cap, 0, genesis_chain_head())
        .expect("reg");
    let mint = AuthorizedMint::prove_note(
        asset,
        &issuer_secret,
        10_000,
        alice.owner,
        ZERO_DIGEST,
        contract_id,
        params_hash,
        alice_rho,
        0,
        supply_cap,
        0,
        genesis_chain_head(),
    )
    .expect("covenant mint");
    assert_eq!(mint.note_cm, alice_cm);
    let s0 = ledger
        .seal_epoch(vec![reg], vec![mint], Vec::new())
        .expect("seal epoch 0");

    let mut verifier = EpochChainVerifier::new();
    let v0 = verifier.verify_next(&s0).expect("verify epoch 0");

    let alice_rec = CoinRecord {
        creation_epoch: 0,
        note: alice_cov_note,
        params: Some(params),
    };
    let alice_env = seal_note_opening(&alice.enc_pk, &alice_rec).expect("seal alice");
    alice
        .receive_encrypted_opening(&alice_env, &alice_cm, 0)
        .expect("alice receives covenant note");
    alice.sync_with_verifier(&verifier);
    assert_eq!(alice.balance(&asset), 10_000);

    // Epoch 1: spending with out0_val = 7_999 violates the covenant and fails
    let (path, root) = ledger.note_inclusion_path(&alice_cm).expect("path");
    assert_eq!(&root, v0.note_root());
    assert!(alice
        .prove_covenant_spend(
            &alice_rec,
            path,
            7_999,
            bob.owner,
            digest_from_u64(9002),
            2_001,
            digest_from_u64(9003),
            covenant_ops.clone(),
            1,
            *v0.chain_head(),
        )
        .is_err());

    // Spending with out0_val = 8_500 satisfies the covenant, seals in PqEpochLedger, and verifies!
    let (bundle, pub_vals) = alice
        .prove_covenant_spend(
            &alice_rec,
            path,
            8_500,
            bob.owner,
            digest_from_u64(9002),
            1_500,
            digest_from_u64(9003),
            covenant_ops,
            1,
            *v0.chain_head(),
        )
        .expect("valid covenant spend proves");
    assert_eq!(pub_vals.contract_id, contract_id);
    assert_eq!(pub_vals.epoch_root, root);

    let s1 = ledger
        .seal_epoch_spends(vec![(bundle, pub_vals)])
        .expect("seal covenant spend in epoch 1");
    let v1 = verifier.verify_next(&s1).expect("verify covenant epoch 1");
    assert_eq!(v1.epoch(), 1);
    alice.sync_with_verifier(&verifier);
    assert_eq!(alice.coin_status(0), Some(CoinStatus::Spent));
    assert_eq!(alice.balance(&asset), 0);
}
