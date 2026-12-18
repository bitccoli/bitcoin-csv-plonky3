#![cfg(feature = "ml-kem")]
//! Release-gate tests for authorized mint -> spend -> Bitcoin reorg ->
//! `AnchorCheckpoint` persistence & restart -> both wallets' spendable balances.

mod common;

use csv_wallet::{digest_from_u64, seal_note_opening, CoinRecord, CoinStatus, Note, Wallet};
use csv_zk_p3::bitcoin_anchor::{AnchorCheckpoint, AnchorSelection, ChainSnapshot};
use csv_zk_p3::p3::hash::IMT_DEPTH;
use csv_zk_p3::{
    genesis_chain_head, AssetRegistration, AuthorizedMint, Digest, PqEpochLedger, SealedPqEpoch,
    SpendWitness, ZERO_DIGEST,
};

fn plain_spend_witness(
    wallet: &Wallet,
    rec: &CoinRecord,
    imt_path: [([Digest; 4], usize); IMT_DEPTH],
    out0_val: u64,
    out0_owner: Digest,
    out0_rho: Digest,
    out1_val: u64,
    out1_rho: Digest,
) -> SpendWitness {
    SpendWitness {
        in_val: rec.note.value,
        asset: rec.note.asset,
        owner_secret: wallet.owner_secret,
        nk: wallet.nk,
        state: ZERO_DIGEST,
        rho: rec.note.rho,
        contract_id: ZERO_DIGEST,
        params_hash: ZERO_DIGEST,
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
fn checkpoint_restart_and_reorg_recovers_both_wallets_spendable_balances() {
    let mut alice = Wallet::from_seed([0x31u8; 32]);
    let mut bob = Wallet::from_seed([0x32u8; 32]);
    let asset = digest_from_u64(888);
    let issuer_sk = digest_from_u64(0x7777_0001);
    let cap = 100_000u64;

    // 1. Epoch 0: Authorized mint of 10_000 to Alice, confirmed & persisted in AnchorCheckpoint
    let alice_rho = digest_from_u64(11);
    let alice_rec = CoinRecord {
        creation_epoch: 0,
        note: Note::plain(10_000, asset, alice.owner, alice_rho),
        params: None,
    };
    let alice_cm = alice_rec.note.cm();
    let alice_env = seal_note_opening(&alice.enc_pk, &alice_rec).unwrap();
    alice
        .receive_encrypted_opening(&alice_env, &alice_cm, 0)
        .unwrap();

    let mut ledger = PqEpochLedger::new();
    let reg0 = AssetRegistration::prove(asset, &issuer_sk, cap, 0, genesis_chain_head()).unwrap();
    let mint0 = AuthorizedMint::prove_plain(
        asset,
        &issuer_sk,
        10_000,
        alice.owner,
        alice_rho,
        0,
        cap,
        0,
        genesis_chain_head(),
    )
    .unwrap();
    let s0 = ledger
        .seal_epoch(vec![reg0.clone()], vec![mint0.clone()], vec![])
        .unwrap();
    let b0 = common::anchor_block(&s0);
    let b0_clone = b0.clone();
    let snap0 = ChainSnapshot::from_blocks(b0.block_hash(), 105, vec![(100, b0)]);

    let mut cp = AnchorCheckpoint::new();
    let AnchorSelection::Confirmed(_, v0) = cp.advance(&snap0, 6) else {
        panic!("epoch 0 confirmed");
    };
    let cp0_bytes = cp.to_bytes();

    // Restart from persisted Epoch 0 checkpoint
    let mut cp_restarted = AnchorCheckpoint::from_bytes(&cp0_bytes).expect("restart checkpoint");
    alice.sync_with_verifier(&cp_restarted.verifier);
    assert_eq!(alice.balance(&asset), 10_000);
    assert_eq!(bob.balance(&asset), 0);

    // 2. Epoch 1 (Fork A): Alice spends 9_000 to Bob + 900 change + 100 fee
    let (alice_path, _) = ledger.note_inclusion_path(&alice_cm).unwrap();
    let bob_rho = digest_from_u64(22);
    let change_rho = digest_from_u64(23);
    let spend_w = plain_spend_witness(
        &alice, &alice_rec, alice_path, 9_000, bob.owner, bob_rho, 900, change_rho,
    );
    let (spend_b, spend_p) = alice.prove_spend(&spend_w, 1, *v0.chain_head()).unwrap();
    let s1_a = ledger
        .seal_epoch_spends(vec![(spend_b, spend_p.clone())])
        .unwrap();
    let b1_a = common::anchor_block(&s1_a);
    let snap1_a = ChainSnapshot::from_blocks(
        b1_a.block_hash(),
        110,
        vec![(100, b0_clone.clone()), (104, b1_a)],
    );
    let AnchorSelection::Confirmed(_, _) = cp_restarted.advance(&snap1_a, 6) else {
        panic!("epoch 1 Fork A confirmed");
    };
    let cp1_bytes = cp_restarted.to_bytes();

    let bob_rec = CoinRecord {
        creation_epoch: 1,
        note: Note::plain(9_000, asset, bob.owner, bob_rho),
        params: None,
    };
    let bob_env = seal_note_opening(&bob.enc_pk, &bob_rec).unwrap();
    bob.receive_encrypted_opening(&bob_env, &spend_p.out0_cm, 1)
        .unwrap();
    let change_rec = CoinRecord {
        creation_epoch: 1,
        note: Note::plain(900, asset, alice.owner, change_rho),
        params: None,
    };
    let change_env = seal_note_opening(&alice.enc_pk, &change_rec).unwrap();
    alice
        .receive_encrypted_opening(&change_env, &spend_p.out1_cm, 1)
        .unwrap();

    alice.sync_with_verifier(&cp_restarted.verifier);
    bob.sync_with_verifier(&cp_restarted.verifier);
    assert_eq!(alice.balance(&asset), 900);
    assert_eq!(bob.balance(&asset), 9_000);

    // 3. Reorg at Epoch 1 to Fork B (empty epoch 1): restart from the *Fork A* Epoch 1
    // checkpoint and verify `advance` automatically detects the reorg, rolls back to
    // surviving Epoch 0 (height 100), and resumes strictly after height 100!
    let mut ledger_b = PqEpochLedger::new();
    let _ = ledger_b
        .seal_epoch(vec![reg0], vec![mint0], vec![])
        .unwrap();
    let s1_b = ledger_b.seal_epoch_spends(vec![]).unwrap();
    let b1_b = common::anchor_block(&s1_b);
    let snap1_b =
        ChainSnapshot::from_blocks(b1_b.block_hash(), 111, vec![(100, b0_clone), (104, b1_b)]);

    let mut cp_reorg = AnchorCheckpoint::from_bytes(&cp1_bytes).expect("restart from fork A cp1");
    let AnchorSelection::Confirmed(_, _) = cp_reorg.advance(&snap1_b, 6) else {
        panic!("epoch 1 Fork B confirmed");
    };

    alice.sync_with_verifier(&cp_reorg.verifier);
    bob.sync_with_verifier(&cp_reorg.verifier);
    assert_eq!(alice.coin_status(0), Some(CoinStatus::ConfirmedUnspent));
    assert_eq!(alice.coin_status(1), Some(CoinStatus::Orphaned));
    assert_eq!(alice.balance(&asset), 10_000);
    assert_eq!(bob.coin_status(0), Some(CoinStatus::Orphaned));
    assert_eq!(bob.balance(&asset), 0);
}

#[test]
#[ignore = "requires bitcoind + bitcoin-cli on PATH"]
fn live_bitcoin_core_regtest_mint_spend_reorg_and_checkpoint_restart() {
    use bitcoin::{
        absolute::LockTime, consensus, transaction, Address, Amount, Network, OutPoint,
        Transaction, TxIn, TxOut,
    };
    use csv_zk_p3::bitcoin_anchor::{BitcoinCore, MAX_PUBLICATION_WEIGHT};
    use std::io::Write;
    use std::process::{Child, Command, Stdio};

    struct BitcoindGuard {
        child: Child,
        tmp: std::path::PathBuf,
    }
    impl Drop for BitcoindGuard {
        fn drop(&mut self) {
            let core = BitcoinCore::new("bitcoin-cli", &self.tmp, bitcoin::Network::Regtest);
            let _ = core.rpc(&["stop"]);
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.tmp);
        }
    }

    let tmp = std::env::temp_dir().join(format!("cmyk-regtest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let bitcoind = Command::new("bitcoind")
        .args([
            "-regtest",
            &format!("-datadir={}", tmp.display()),
            "-server=1",
            "-txindex=1",
            "-fallbackfee=0.0001",
            "-port=18444",
            "-rpcport=18443",
        ])
        .spawn()
        .expect("spawn bitcoind");
    let _guard = BitcoindGuard {
        child: bitcoind,
        tmp: tmp.clone(),
    };

    let wait_core = || {
        let core = BitcoinCore::new("bitcoin-cli", &tmp, bitcoin::Network::Regtest);
        for _ in 0..40 {
            if core.rpc(&["getblockcount"]).is_ok() {
                return core;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        panic!("bitcoind did not become ready");
    };
    let core = wait_core();
    let _ = core.rpc(&["createwallet", "cmyk"]);
    let addr = core.rpc(&["getnewaddress"]).unwrap();
    core.rpc(&["generatetoaddress", "101", &addr]).unwrap();

    let extract_json_hex = |json: &str| -> String {
        let after_key = json
            .split("\"hex\"")
            .nth(1)
            .expect("missing hex field in bitcoin-cli JSON");
        let after_colon = after_key.split(':').nth(1).expect("missing colon");
        let start = after_colon.find('"').expect("missing opening quote") + 1;
        let rest = &after_colon[start..];
        let end = rest.find('"').expect("missing closing quote");
        rest[..end].to_string()
    };

    let mine_publication = |sealed: &SealedPqEpoch| {
        let parts = common::publication_scripts(sealed);
        let address_for = |spend_info: &bitcoin::taproot::TaprootSpendInfo| {
            Address::p2tr_tweaked(spend_info.output_key(), Network::Regtest)
        };
        let funding_address = address_for(&parts[0].2);
        let raw = core
            .rpc(&[
                "createrawtransaction",
                "[]",
                &format!(r#"[{{"{funding_address}":0.01}}]"#),
            ])
            .unwrap();
        let funded = extract_json_hex(&core.rpc(&["fundrawtransaction", &raw]).unwrap());
        let signed = extract_json_hex(
            &core
                .rpc(&["signrawtransactionwithwallet", &funded])
                .unwrap(),
        );
        let funding: Transaction = consensus::encode::deserialize_hex(&signed).unwrap();
        let vout = funding
            .output
            .iter()
            .position(|output| output.script_pubkey == funding_address.script_pubkey())
            .unwrap() as u32;
        let funding_id = core.rpc(&["sendrawtransaction", &signed]).unwrap();

        let return_address = addr
            .parse::<Address<_>>()
            .unwrap()
            .require_network(Network::Regtest)
            .unwrap();
        let mut prevout = OutPoint::new(funding.compute_txid(), vout);
        let mut value = funding.output[vout as usize].value;
        let mut parts = parts.into_iter().peekable();
        let mut parent_in_mempool = Some(funding_id);
        while let Some((marker, witness, _)) = parts.next() {
            let payout = parts
                .peek()
                .map(|part| address_for(&part.2))
                .unwrap_or_else(|| return_address.clone());
            value -= Amount::from_sat(2_000 + witness.size() as u64);
            let reveal = Transaction {
                version: transaction::Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: prevout,
                    witness,
                    ..Default::default()
                }],
                output: vec![
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: marker,
                    },
                    TxOut {
                        value,
                        script_pubkey: payout.script_pubkey(),
                    },
                ],
            };
            assert!(reveal.weight().to_wu() <= MAX_PUBLICATION_WEIGHT);
            let reveal_hex = consensus::encode::serialize_hex(&reveal);
            // Pass large witness transactions via stdin to avoid platform argv limits.
            let mut cli = Command::new("bitcoin-cli")
                .args([
                    "-regtest",
                    &format!("-datadir={}", tmp.display()),
                    "-stdin",
                    "sendrawtransaction",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            writeln!(cli.stdin.take().unwrap(), "{reveal_hex}").unwrap();
            let result = cli.wait_with_output().unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let reveal_id = String::from_utf8(result.stdout).unwrap();
            let reveal_id = reveal_id.trim();
            let txids = match parent_in_mempool.take() {
                Some(funding) => format!(r#"["{funding}","{reveal_id}"]"#),
                None => format!(r#"["{reveal_id}"]"#),
            };
            core.rpc(&["generateblock", &addr, &txids]).unwrap();
            prevout = OutPoint::new(reveal.compute_txid(), 1);
        }
        core.rpc(&["generatetoaddress", "5", &addr]).unwrap();
    };

    // Epoch 0: Authorized mint 10_000 to Alice
    let mut alice = Wallet::from_seed([0x41u8; 32]);
    let mut bob = Wallet::from_seed([0x42u8; 32]);
    let asset = digest_from_u64(999);
    let issuer_sk = digest_from_u64(0x8888_0001);
    let cap = 100_000u64;
    let alice_rho = digest_from_u64(11);
    let alice_rec = CoinRecord {
        creation_epoch: 0,
        note: Note::plain(10_000, asset, alice.owner, alice_rho),
        params: None,
    };
    let alice_cm = alice_rec.note.cm();
    alice
        .receive_encrypted_opening(
            &seal_note_opening(&alice.enc_pk, &alice_rec).unwrap(),
            &alice_cm,
            0,
        )
        .unwrap();
    let mut ledger = PqEpochLedger::new();
    let reg0 = AssetRegistration::prove(asset, &issuer_sk, cap, 0, genesis_chain_head()).unwrap();
    let mint0 = AuthorizedMint::prove_plain(
        asset,
        &issuer_sk,
        10_000,
        alice.owner,
        alice_rho,
        0,
        cap,
        0,
        genesis_chain_head(),
    )
    .unwrap();
    let s0 = ledger
        .seal_epoch(vec![reg0.clone()], vec![mint0.clone()], vec![])
        .unwrap();
    mine_publication(&s0);

    let snap0 = core.snapshot(101).expect("live regtest snap0");
    let mut cp = AnchorCheckpoint::new();
    let AnchorSelection::Confirmed(_, v0) = cp.advance(&snap0, 6) else {
        panic!("live epoch 0 not confirmed");
    };

    // Epoch 1 Fork A: Alice spends 9_000 to Bob
    let (alice_path, _) = ledger.note_inclusion_path(&alice_cm).unwrap();
    let bob_rho = digest_from_u64(22);
    let change_rho = digest_from_u64(23);
    let spend_w = plain_spend_witness(
        &alice, &alice_rec, alice_path, 9_000, bob.owner, bob_rho, 900, change_rho,
    );
    let (spend_b, spend_p) = alice.prove_spend(&spend_w, 1, *v0.chain_head()).unwrap();
    let s1_a = ledger
        .seal_epoch_spends(vec![(spend_b, spend_p.clone())])
        .unwrap();
    mine_publication(&s1_a);
    let snap1_a = core.snapshot(101).expect("live regtest snap1_a");
    let AnchorSelection::Confirmed(pos1_a, _) = cp.advance(&snap1_a, 6) else {
        panic!("live epoch 1A not confirmed");
    };
    let cp1_bytes = cp.to_bytes();

    let bob_rec = CoinRecord {
        creation_epoch: 1,
        note: Note::plain(9_000, asset, bob.owner, bob_rho),
        params: None,
    };
    bob.receive_encrypted_opening(
        &seal_note_opening(&bob.enc_pk, &bob_rec).unwrap(),
        &spend_p.out0_cm,
        1,
    )
    .unwrap();
    let change_rec = CoinRecord {
        creation_epoch: 1,
        note: Note::plain(900, asset, alice.owner, change_rho),
        params: None,
    };
    alice
        .receive_encrypted_opening(
            &seal_note_opening(&alice.enc_pk, &change_rec).unwrap(),
            &spend_p.out1_cm,
            1,
        )
        .unwrap();
    alice.sync_with_verifier(&cp.verifier);
    bob.sync_with_verifier(&cp.verifier);
    assert_eq!(alice.balance(&asset), 900);
    assert_eq!(bob.balance(&asset), 9_000);

    // Reorg via invalidateblock on Fork A's Epoch 1 block, mine empty Epoch 1 Fork B, restart from cp1_bytes!
    core.rpc(&["invalidateblock", &pos1_a.block.to_string()])
        .unwrap();
    let mut ledger_b = PqEpochLedger::new();
    let _ = ledger_b
        .seal_epoch(vec![reg0], vec![mint0], vec![])
        .unwrap();
    let s1_b = ledger_b.seal_epoch_spends(vec![]).unwrap();
    mine_publication(&s1_b);

    let snap_reorg = core.snapshot(101).expect("live regtest snap_reorg");
    let mut cp_reorg = AnchorCheckpoint::from_bytes(&cp1_bytes).unwrap();
    let AnchorSelection::Confirmed(_, _) = cp_reorg.advance(&snap_reorg, 6) else {
        panic!("live epoch 1B not confirmed after reorg");
    };
    alice.sync_with_verifier(&cp_reorg.verifier);
    bob.sync_with_verifier(&cp_reorg.verifier);
    assert_eq!(alice.balance(&asset), 10_000);
    assert_eq!(bob.balance(&asset), 0);
    assert_eq!(bob.coin_status(0), Some(CoinStatus::Orphaned));
}
