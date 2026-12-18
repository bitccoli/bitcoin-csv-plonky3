use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bitcoin::{
    absolute::LockTime, transaction, Amount, Block, BlockHash, CompactTarget, OutPoint, Script,
    ScriptBuf, Transaction, TxIn, TxMerkleNode, TxOut, Witness,
};
use csv_zk_p3::bitcoin_anchor::{
    decode_op_return, encode_op_return, epoch_publication, op_return_anchor_script,
    AnchorCheckpoint, AnchorMode, AnchorSelection, ChainSnapshot, NullifierEntry,
};
use csv_zk_p3::{EpochChainVerifier, PqEpochLedger, SealedPqEpoch};

#[test]
fn anchor_mode_defaults_to_mode_a_op_return_and_roundtrips() {
    assert_eq!(AnchorMode::default(), AnchorMode::OpReturn);
    let chain_end = [0x11u8; 32];
    let imt_root = [0x22u8; 32];
    let entries = vec![NullifierEntry {
        nf_e: [0x33u8; 32],
        tag: [0x44u8; 32],
    }];
    let payload = encode_op_return(42, &chain_end, &imt_root, &entries);
    let (epoch, ce, root, decoded) = decode_op_return(&payload).expect("decode OP_RETURN");
    assert_eq!(epoch, 42);
    assert_eq!(ce, chain_end);
    assert_eq!(root, imt_root);
    assert_eq!(decoded, entries);
}

fn publication_transactions(sealed: &SealedPqEpoch) -> Vec<Transaction> {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[42; 32]).unwrap());
    let (key, _) = keypair.x_only_public_key();
    let mut previous_output = OutPoint::null();
    epoch_publication(sealed, Script::from_bytes(&[0x51]))
        .unwrap()
        .into_iter()
        .map(|part| {
            let leaf = part.tapscript;
            let control = TaprootBuilder::new()
                .add_leaf(0, leaf.clone())
                .unwrap()
                .finalize(&secp, key)
                .unwrap()
                .control_block(&(leaf.clone(), LeafVersion::TapScript))
                .unwrap()
                .serialize();
            let tx = Transaction {
                version: transaction::Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output,
                    witness: Witness::from_slice(&[leaf.as_bytes(), &control]),
                    ..Default::default()
                }],
                output: vec![
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: part.marker,
                    },
                    TxOut {
                        value: Amount::from_sat(1_000),
                        script_pubkey: ScriptBuf::new(),
                    },
                ],
            };
            previous_output = OutPoint::new(tx.compute_txid(), 1);
            tx
        })
        .collect()
}

fn publication_tx(sealed: &SealedPqEpoch) -> Transaction {
    let mut txs = publication_transactions(sealed);
    assert_eq!(txs.len(), 1);
    txs.pop().unwrap()
}

fn publication_block(txdata: Vec<Transaction>) -> Block {
    let mut block = Block {
        header: Header {
            version: Version::ONE,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txdata,
    };
    block.header.merkle_root = block.compute_merkle_root().unwrap();
    block
}

#[test]
fn bitcoin_publication_order_is_independent_of_offchain_data() {
    let sealed = PqEpochLedger::new().seal_epoch_spends(vec![]).unwrap();
    let mut alternate_ledger = PqEpochLedger::new();
    let reg = csv_zk_p3::AssetRegistration::prove(
        [csv_zk_p3::p3::val_from_u32(42); 8],
        &[csv_zk_p3::p3::val_from_u32(5); 8],
        1_000,
        0,
        alternate_ledger.chain_head,
    )
    .unwrap();
    let alternate = alternate_ledger
        .seal_epoch(vec![reg], vec![], vec![])
        .unwrap();

    let mut legacy = publication_tx(&alternate);
    legacy.output[0].script_pubkey = op_return_anchor_script(
        0,
        &csv_zk_p3::digest_to_bytes32(&alternate.chain_head),
        &csv_zk_p3::digest_to_bytes32(&alternate.imt_root),
        &[],
    )
    .unwrap();
    let mut marker_only = publication_tx(&alternate);
    marker_only.input[0].witness = Witness::new();
    let mut mismatched = publication_tx(&alternate);
    mismatched.input = publication_tx(&sealed).input;
    let mut multiple_markers = publication_tx(&alternate);
    multiple_markers
        .output
        .push(multiple_markers.output[0].clone());
    let mut invalid = alternate.clone();
    invalid.chain_head = sealed.chain_head;
    let invalid_replay = publication_tx(&invalid);

    let mut valid = publication_tx(&sealed);
    valid.output.insert(
        0,
        TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new(),
        },
    );
    let block = publication_block(vec![
        legacy,
        marker_only,
        mismatched,
        multiple_markers,
        invalid_replay,
        valid,
        publication_tx(&alternate),
    ]);
    let snap = ChainSnapshot::from_blocks(block.block_hash(), 105, vec![(100, block)]);
    let mut cp = AnchorCheckpoint::new();
    assert_eq!(cp.advance(&snap, 7), AnchorSelection::Absent);
    let selection = cp.advance(&snap, 6);
    let AnchorSelection::Confirmed(pos, verified) = &selection else {
        panic!("expected confirmed publication, got {selection:?}");
    };
    assert_eq!((pos.height, pos.tx_index, pos.vout), (100, 5, 1));
    assert_eq!(verified.chain_head(), &sealed.chain_head);
    assert_eq!(cp.last_position.as_ref(), Some(pos));
    let fresh = AnchorCheckpoint::new().advance(&snap, 6);
    assert_eq!(fresh, selection);

    let bytes = cp.to_bytes();
    let restored = AnchorCheckpoint::from_bytes(&bytes).unwrap();
    assert_eq!(restored.last_position, cp.last_position);
    assert_eq!(restored.verifier.chain_head, cp.verifier.chain_head);
    let mut legacy_checkpoint = bytes;
    legacy_checkpoint[6] = b'2';
    assert!(AnchorCheckpoint::from_bytes(&legacy_checkpoint).is_err());
}

#[test]
fn wire_decoders_never_panic_on_fuzzed_or_truncated_inputs() {
    use csv_zk_p3::bitcoin_anchor::AnchorCheckpoint;
    use csv_zk_p3::{EpochChainVerifier, SealedPqEpoch};

    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    // 256 arbitrary random blobs (lengths 0..255) must never panic and must be rejected.
    for len in 0..256usize {
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next_u64() & 0xff) as u8;
        }
        assert!(decode_op_return(&buf).is_err());
        assert!(EpochChainVerifier::from_bytes(&buf).is_err());
        assert!(AnchorCheckpoint::from_bytes(&buf).is_err());
        assert!(SealedPqEpoch::from_bytes(&buf).is_err());
    }

    // Valid magic prefixes with random garbage bodies must also fail cleanly without panics/OOM.
    for magic in [
        b"CMYK\x01".as_slice(),
        b"CMYKV1".as_slice(),
        b"CMYKCP3".as_slice(),
        b"CMYKE1\x00".as_slice(),
    ] {
        for trial in 0..64usize {
            let mut buf = magic.to_vec();
            for _ in 0..(trial * 3) {
                buf.push((next_u64() & 0xff) as u8);
            }
            let _ = decode_op_return(&buf);
            let _ = EpochChainVerifier::from_bytes(&buf);
            let _ = AnchorCheckpoint::from_bytes(&buf);
            let _ = SealedPqEpoch::from_bytes(&buf);
        }
    }

    // Truncated headers with u32::MAX item counts must fail immediately without OOM.
    let mut bad_verifier = b"CMYKV1".to_vec();
    bad_verifier.extend_from_slice(&0u64.to_le_bytes());
    bad_verifier.extend_from_slice(&[0u8; 32]);
    bad_verifier.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(EpochChainVerifier::from_bytes(&bad_verifier).is_err());

    let mut bad_epoch = b"CMYKE1\x00".to_vec();
    bad_epoch.extend_from_slice(&0u64.to_le_bytes());
    bad_epoch.extend_from_slice(&[0u8; 5 * 32]);
    bad_epoch.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(SealedPqEpoch::from_bytes(&bad_epoch).is_err());
}

#[test]
fn anchor_checkpoint_continues_in_same_block_and_rolls_back_confirmation_loss() {
    let mut ledger = PqEpochLedger::new();
    let s0 = ledger.seal_epoch_spends(vec![]).unwrap();
    let s1 = ledger.seal_epoch_spends(vec![]).unwrap();
    let block = publication_block(vec![publication_tx(&s0), publication_tx(&s1)]);
    let block_hash = block.block_hash();
    let snap = ChainSnapshot::from_blocks(block_hash, 105, vec![(100, block.clone())]);

    let mut cp = AnchorCheckpoint::new();
    assert!(
        matches!(cp.advance(&snap, 6), AnchorSelection::Confirmed(pos, _) if pos.tx_index == 0)
    );
    assert!(
        matches!(cp.advance(&snap, 6), AnchorSelection::Confirmed(pos, _) if pos.tx_index == 1)
    );
    assert_eq!(cp.verifier.next_epoch, 2);

    let shallow = ChainSnapshot::from_blocks(block_hash, 104, vec![(100, block)]);
    assert_eq!(cp.advance(&shallow, 6), AnchorSelection::Absent);
    assert_eq!(cp.verifier.next_epoch, 0);
    assert!(cp.last_position.is_none());
}

#[test]
fn multipart_publication_uses_its_final_position_and_requires_the_linked_parts() {
    let mut sealed = PqEpochLedger::new().seal_epoch_spends(vec![]).unwrap();
    sealed.whir_proof = Some(vec![0; 300_000]);
    let txs = publication_transactions(&sealed);
    assert_eq!(txs.len(), 2);

    let first = publication_block(vec![txs[0].clone()]);
    let final_block = publication_block(vec![txs[1].clone()]);
    let first_hash = first.block_hash();
    let final_hash = final_block.block_hash();
    let mut checkpoint = AnchorCheckpoint::new();
    let first_only = ChainSnapshot::from_blocks(first_hash, 105, vec![(100, first.clone())]);
    assert_eq!(checkpoint.advance(&first_only, 6), AnchorSelection::Absent);
    let final_only = ChainSnapshot::from_blocks(final_hash, 106, vec![(101, final_block.clone())]);
    assert_eq!(checkpoint.advance(&final_only, 6), AnchorSelection::Absent);

    let complete =
        ChainSnapshot::from_blocks(final_hash, 106, vec![(100, first), (101, final_block)]);
    let result = checkpoint.advance(&complete, 6);
    assert!(matches!(result, AnchorSelection::Confirmed(pos, _) if pos.height == 101));
    assert_eq!(checkpoint.verifier.chain_head, sealed.chain_head);
}

#[test]
fn optional_proof_bytes_roundtrip_without_changing_replay() {
    let sealed = PqEpochLedger::new().seal_epoch_spends(vec![]).unwrap();
    let mut without = sealed.clone();
    without.transition_proof.clear();
    without.whir_proof = None;
    let expected = EpochChainVerifier::new().verify_next(&without).unwrap();

    let mut attached = without;
    attached.transition_proof = vec![7, 8];
    attached.whir_proof = Some(vec![9]);
    let bytes = attached.to_bytes();
    let decoded = SealedPqEpoch::from_bytes(&bytes).unwrap();
    assert_eq!(decoded.to_bytes(), bytes);
    assert_eq!(
        EpochChainVerifier::new().verify_next(&decoded).unwrap(),
        expected
    );
}
