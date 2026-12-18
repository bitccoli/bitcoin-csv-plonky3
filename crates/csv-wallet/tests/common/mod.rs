use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::taproot::{LeafVersion, TaprootBuilder, TaprootSpendInfo};
use bitcoin::{
    absolute::LockTime, transaction, Amount, Block, BlockHash, CompactTarget, OutPoint, Script,
    ScriptBuf, Transaction, TxIn, TxMerkleNode, TxOut, Witness,
};
use csv_zk_p3::{bitcoin_anchor::epoch_publication, SealedPqEpoch};

pub fn publication_scripts(sealed: &SealedPqEpoch) -> Vec<(ScriptBuf, Witness, TaprootSpendInfo)> {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[42; 32]).unwrap());
    let (internal_key, _) = keypair.x_only_public_key();
    // OP_TRUE is used only by this test fixture.
    epoch_publication(sealed, Script::from_bytes(&[0x51]))
        .unwrap()
        .into_iter()
        .map(|part| {
            let leaf = part.tapscript;
            let spend_info = TaprootBuilder::new()
                .add_leaf(0, leaf.clone())
                .unwrap()
                .finalize(&secp, internal_key)
                .unwrap();
            let control = spend_info
                .control_block(&(leaf.clone(), LeafVersion::TapScript))
                .unwrap()
                .serialize();
            let witness = Witness::from_slice(&[leaf.as_bytes(), &control]);
            (part.marker, witness, spend_info)
        })
        .collect()
}

pub fn anchor_block(sealed: &SealedPqEpoch) -> Block {
    let mut previous_output = OutPoint::null();
    let txdata = publication_scripts(sealed)
        .into_iter()
        .map(|(marker, witness, _)| {
            let tx = Transaction {
                version: transaction::Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output,
                    witness,
                    ..Default::default()
                }],
                output: vec![
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: marker,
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
        .collect();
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
