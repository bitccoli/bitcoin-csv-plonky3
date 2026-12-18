//! Bitcoin-backed epoch publication, stateful anchor scanning, and Bitcoin Core RPC.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::opcodes::all::{OP_ENDIF, OP_IF, OP_RETURN};
use bitcoin::opcodes::OP_FALSE;
use bitcoin::script::{Instruction, PushBytesBuf};
use bitcoin::taproot::{ControlBlock, LeafVersion};
use bitcoin::{consensus, Block, BlockHash, Script, ScriptBuf, Transaction, Txid};
use p3_field::PrimeField32;

use crate::p3::sync::{
    EpochChainVerifier, SealedPqEpoch, VerifiedEpoch, MAX_TOTAL_EPOCH_WIRE_BYTES,
};
use crate::Error;

pub const OP_RETURN_MAGIC: [u8; 4] = *b"CMYK";
pub const OP_RETURN_VERSION: u8 = 1;
pub const ENTRY_BYTES: usize = 64;
pub const PUBLICATION_VERSION: u8 = 2;
pub const MAX_PUBLICATION_WEIGHT: u64 = 380_000;
const CHUNK_BYTES: usize = 520;
const PART_BYTES: usize = 300_000;
const MAX_PARTS: usize = MAX_TOTAL_EPOCH_WIRE_BYTES.div_ceil(PART_BYTES);
const MARKER_BYTES: usize = 49;

/// Bitcoin L1 anchor mode. Defaults to Mode A (`OpReturn`) for PQ validity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AnchorMode {
    #[default]
    OpReturn,
    Taproot,
}

/// A single 64-byte on-chain nullifier entry: `(nf_E, tag)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NullifierEntry {
    pub nf_e: [u8; 32],
    pub tag: [u8; 32],
}

impl NullifierEntry {
    pub fn to_bytes(&self) -> [u8; ENTRY_BYTES] {
        let mut out = [0u8; ENTRY_BYTES];
        out[..32].copy_from_slice(&self.nf_e);
        out[32..].copy_from_slice(&self.tag);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != ENTRY_BYTES {
            return Err(Error::InvalidInput("anchor entry must be 64 bytes".into()));
        }
        let mut nf_e = [0u8; 32];
        let mut tag = [0u8; 32];
        nf_e.copy_from_slice(&bytes[..32]);
        tag.copy_from_slice(&bytes[32..]);
        Ok(Self { nf_e, tag })
    }
}

/// Mode A: encodes a batched `OP_RETURN` payload binding `epoch`, `chain_end`,
/// `imt_root`, and `entries`.
pub fn encode_op_return(
    epoch: u64,
    chain_end: &[u8; 32],
    imt_root: &[u8; 32],
    entries: &[NullifierEntry],
) -> Vec<u8> {
    let count = entries.len() as u32;
    let mut buf = Vec::with_capacity(4 + 1 + 8 + 32 + 32 + 4 + entries.len() * ENTRY_BYTES);
    buf.extend_from_slice(&OP_RETURN_MAGIC);
    buf.push(OP_RETURN_VERSION);
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(chain_end);
    buf.extend_from_slice(imt_root);
    buf.extend_from_slice(&count.to_le_bytes());
    for e in entries {
        buf.extend_from_slice(&e.to_bytes());
    }
    buf
}

/// Mode A: decodes a batched `OP_RETURN` payload into `(epoch, chain_end, imt_root, entries)`.
pub fn decode_op_return(
    payload: &[u8],
) -> Result<(u64, [u8; 32], [u8; 32], Vec<NullifierEntry>), Error> {
    const HEADER: usize = 4 + 1 + 8 + 32 + 32 + 4;
    if payload.len() < HEADER {
        return Err(Error::InvalidInput("OP_RETURN payload too short".into()));
    }
    if payload[..4] != OP_RETURN_MAGIC {
        return Err(Error::InvalidInput("OP_RETURN magic mismatch".into()));
    }
    if payload[4] != OP_RETURN_VERSION {
        return Err(Error::InvalidInput("unsupported OP_RETURN version".into()));
    }
    let epoch = u64::from_le_bytes(payload[5..13].try_into().unwrap());
    let mut chain_end = [0u8; 32];
    chain_end.copy_from_slice(&payload[13..45]);
    let mut imt_root = [0u8; 32];
    imt_root.copy_from_slice(&payload[45..77]);
    let count = u32::from_le_bytes(payload[77..81].try_into().unwrap()) as usize;
    let body_len = payload.len() - HEADER;
    if !body_len.is_multiple_of(ENTRY_BYTES) || count != body_len / ENTRY_BYTES {
        return Err(Error::InvalidInput("OP_RETURN payload length mismatch".into()));
    }
    let mut entries = Vec::with_capacity(count);
    for chunk in payload[HEADER..].chunks_exact(ENTRY_BYTES) {
        entries.push(NullifierEntry::from_bytes(chunk)?);
    }
    Ok((epoch, chain_end, imt_root, entries))
}

pub struct BitcoinCore {
    cli: PathBuf,
    data_dir: PathBuf,
    chain: bitcoin::Network,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorPosition {
    pub block: BlockHash,
    pub height: u64,
    pub tx_index: usize,
    pub txid: Txid,
    pub vout: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AnchorSelection {
    Absent,
    Confirmed(AnchorPosition, VerifiedEpoch),
}

pub struct ChainSnapshot {
    pub best_block: BlockHash,
    pub height: u64,
    blocks: Vec<(u64, Block)>,
}

fn malformed(message: impl Into<String>) -> Error {
    Error::InvalidInput(message.into())
}

impl BitcoinCore {
    pub fn new(
        cli: impl Into<PathBuf>,
        data_dir: impl Into<PathBuf>,
        chain: bitcoin::Network,
    ) -> Self {
        Self {
            cli: cli.into(),
            data_dir: data_dir.into(),
            chain,
        }
    }

    pub fn rpc(&self, args: &[&str]) -> Result<String, Error> {
        let chain_arg = match self.chain {
            bitcoin::Network::Regtest => "-chain=regtest",
            bitcoin::Network::Testnet => "-chain=testnet",
            bitcoin::Network::Signet => "-chain=signet",
            bitcoin::Network::Bitcoin => "-chain=main",
            _ => "-chain=main",
        };
        let output = Command::new(&self.cli)
            .arg(chain_arg)
            .arg(format!("-datadir={}", self.data_dir.display()))
            .args(args)
            .output()
            .map_err(|err| malformed(format!("bitcoin-cli {}: {err}", args[0])))?;
        if !output.status.success() {
            return Err(malformed(format!(
                "Bitcoin Core {} failed: {}",
                args[0],
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let text = String::from_utf8(output.stdout).map_err(|err| malformed(err.to_string()))?;
        Ok(text.trim().into())
    }

    pub fn snapshot(&self, first_height: u64) -> Result<ChainSnapshot, Error> {
        let genesis = bitcoin::blockdata::constants::genesis_block(self.chain).block_hash();
        if self.rpc(&["getblockhash", "0"])? != genesis.to_string() {
            return Err(malformed(
                "Bitcoin Core is configured for a different network",
            ));
        }
        let tip = self.rpc(&["getbestblockhash"])?;
        let height = self
            .rpc(&["getblockcount"])?
            .parse::<u64>()
            .map_err(|err| malformed(format!("Bitcoin tip height: {err}")))?;
        let best_block: BlockHash = tip
            .parse()
            .map_err(|err| malformed(format!("Bitcoin tip hash: {err}")))?;
        let mut blocks: Vec<(u64, Block)> = Vec::new();
        for h in first_height..=height {
            let hash = self.rpc(&["getblockhash", &h.to_string()])?;
            let encoded = self.rpc(&["getblock", &hash, "0"])?;
            let block: Block = consensus::encode::deserialize_hex(&encoded)
                .map_err(|err| malformed(format!("Bitcoin block decode: {err}")))?;
            if block.block_hash().to_string() != hash
                || !block.check_merkle_root()
                || !block.check_witness_commitment()
            {
                return Err(malformed(
                    "Bitcoin block hash, Merkle root, or witness commitment mismatch",
                ));
            }
            if let Some((_, prev)) = blocks.last() {
                if prev.block_hash() != block.header.prev_blockhash {
                    return Err(malformed("Bitcoin active chain changed during anchor scan"));
                }
            }
            blocks.push((h, block));
        }
        if self.rpc(&["getbestblockhash"])? != tip
            || blocks
                .last()
                .is_some_and(|(_, block)| block.block_hash() != best_block)
        {
            return Err(malformed("Bitcoin active chain changed during anchor scan"));
        }
        Ok(ChainSnapshot {
            best_block,
            height,
            blocks,
        })
    }
}

/// Builds a Mode A `OP_RETURN` `ScriptBuf` embedding the encoded CMYK epoch anchor.
pub fn op_return_anchor_script(
    epoch: u64,
    chain_end: &[u8; 32],
    imt_root: &[u8; 32],
    entries: &[NullifierEntry],
) -> Result<ScriptBuf, Error> {
    let payload = encode_op_return(epoch, chain_end, imt_root, entries);
    let push = PushBytesBuf::try_from(payload)
        .map_err(|e| malformed(format!("OP_RETURN payload push bytes: {e}")))?;
    Ok(ScriptBuf::new_op_return(&push))
}

/// Extracts the raw pushbytes payload from an `OP_RETURN` script.
pub fn op_return_payload(script: &Script) -> Option<&[u8]> {
    let mut instructions = script.instructions();
    if instructions.next()?.ok()? != Instruction::Op(OP_RETURN) {
        return None;
    }
    let Instruction::PushBytes(data) = instructions.next()?.ok()? else {
        return None;
    };
    instructions.next().is_none().then_some(data.as_bytes())
}

/// One transaction in an epoch publication. The transactions must appear in order,
/// with input zero of each successor spending an output of its predecessor.
pub struct PublicationPart {
    pub marker: ScriptBuf,
    pub tapscript: ScriptBuf,
}

/// Builds the version 2 marker and tapscript for each publication transaction.
/// Put the marker in one output and reveal the tapscript in input zero. Check
/// the weight of each complete signed transaction against the publication cap.
pub fn epoch_publication(
    sealed: &SealedPqEpoch,
    authorization: &Script,
) -> Result<Vec<PublicationPart>, Error> {
    let bundle = sealed.to_bytes();
    if bundle.len() > MAX_TOTAL_EPOCH_WIRE_BYTES {
        return Err(malformed("epoch exceeds its publication bundle size limit"));
    }
    let commitment = sha256::Hash::hash(&bundle);
    let count = bundle.len().div_ceil(PART_BYTES);
    bundle
        .chunks(PART_BYTES)
        .enumerate()
        .map(|(index, part)| {
            let marker = PublicationMarker {
                epoch: sealed.epoch,
                commitment,
                index,
                count,
            };
            let mut leaf = ScriptBuf::new();
            leaf.push_opcode(OP_FALSE);
            leaf.push_opcode(OP_IF);
            for chunk in part.chunks(CHUNK_BYTES) {
                let push = <&bitcoin::script::PushBytes>::try_from(chunk)
                    .expect("publication chunks fit in a script push");
                leaf.push_slice(push);
            }
            leaf.push_opcode(OP_ENDIF);
            let mut leaf = leaf.into_bytes();
            leaf.extend_from_slice(authorization.as_bytes());
            if leaf.len() as u64 >= MAX_PUBLICATION_WEIGHT {
                return Err(malformed(
                    "epoch publication part exceeds its transaction weight budget",
                ));
            }
            Ok(PublicationPart {
                marker: marker.script(),
                tapscript: ScriptBuf::from_bytes(leaf),
            })
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PublicationMarker {
    epoch: u64,
    commitment: sha256::Hash,
    index: usize,
    count: usize,
}

impl PublicationMarker {
    fn script(self) -> ScriptBuf {
        let mut payload = [0; MARKER_BYTES];
        payload[..4].copy_from_slice(&OP_RETURN_MAGIC);
        payload[4] = PUBLICATION_VERSION;
        payload[5..13].copy_from_slice(&self.epoch.to_le_bytes());
        payload[13..45].copy_from_slice(self.commitment.as_byte_array());
        payload[45..47].copy_from_slice(&(self.index as u16).to_le_bytes());
        payload[47..49].copy_from_slice(&(self.count as u16).to_le_bytes());
        ScriptBuf::new_op_return(payload)
    }

    fn parse(script: &Script) -> Option<Self> {
        let payload = op_return_payload(script)?;
        if payload.len() != MARKER_BYTES
            || payload[..4] != OP_RETURN_MAGIC
            || payload[4] != PUBLICATION_VERSION
        {
            return None;
        }
        let epoch = u64::from_le_bytes(payload[5..13].try_into().ok()?);
        let commitment = sha256::Hash::from_slice(&payload[13..45]).ok()?;
        let index = u16::from_le_bytes(payload[45..47].try_into().ok()?) as usize;
        let count = u16::from_le_bytes(payload[47..49].try_into().ok()?) as usize;
        Some(Self {
            epoch,
            commitment,
            index,
            count,
        })
    }

    fn is_final(self) -> bool {
        self.index + 1 == self.count
    }
}

struct MinedPart<'a> {
    tx: &'a Transaction,
    marker: PublicationMarker,
    position: (u64, usize),
}

fn publication_part_bytes(part: &MinedPart<'_>) -> Option<Vec<u8>> {
    if part.tx.weight().to_wu() > MAX_PUBLICATION_WEIGHT {
        return None;
    }
    let witness = &part.tx.input.first()?.witness;
    let leaf = witness.taproot_leaf_script()?;
    ControlBlock::decode(witness.taproot_control_block()?).ok()?;
    if leaf.version != LeafVersion::TapScript {
        return None;
    }
    let mut instructions = leaf.script.instructions();
    if !instructions.next()?.ok()?.push_bytes()?.is_empty()
        || instructions.next()?.ok()? != Instruction::Op(OP_IF)
    {
        return None;
    }

    let mut bytes = Vec::new();
    let mut last_chunk = CHUNK_BYTES;
    loop {
        match instructions.next()?.ok()? {
            Instruction::Op(OP_ENDIF) => break,
            Instruction::PushBytes(chunk)
                if last_chunk == CHUNK_BYTES && (1..=CHUNK_BYTES).contains(&chunk.len()) =>
            {
                last_chunk = chunk.len();
                bytes.extend_from_slice(chunk.as_bytes());
            }
            _ => return None,
        }
    }
    if bytes.is_empty()
        || bytes.len() > PART_BYTES
        || (!part.marker.is_final() && bytes.len() != PART_BYTES)
    {
        return None;
    }
    Some(bytes)
}

fn published_epoch(
    final_part: &MinedPart<'_>,
    earlier_parts: &HashMap<Txid, MinedPart<'_>>,
) -> Option<SealedPqEpoch> {
    let marker = final_part.marker;
    let mut part = final_part;
    let mut fragments = Vec::with_capacity(marker.count);
    for index in (0..marker.count).rev() {
        fragments.push(publication_part_bytes(part)?);
        if index > 0 {
            let previous = &part.tx.input.first()?.previous_output;
            let predecessor = earlier_parts.get(&previous.txid)?;
            if predecessor.position >= part.position
                || predecessor.tx.output.get(previous.vout as usize).is_none()
                || predecessor.marker
                    != (PublicationMarker {
                        index: index - 1,
                        ..marker
                    })
            {
                return None;
            }
            part = predecessor;
        }
    }
    let total: usize = fragments.iter().map(Vec::len).sum();
    if total > MAX_TOTAL_EPOCH_WIRE_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(total);
    for fragment in fragments.into_iter().rev() {
        bytes.extend(fragment);
    }
    if sha256::Hash::hash(&bytes) != marker.commitment {
        return None;
    }
    let sealed = SealedPqEpoch::from_bytes(&bytes).ok()?;
    (sealed.epoch == marker.epoch).then_some(sealed)
}

/// Encodes a KoalaBear field element into a 32-byte little-endian anchor slot.
pub fn koala_to_bytes32(v: crate::p3::Val) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..4].copy_from_slice(&v.as_canonical_u32().to_le_bytes());
    out
}

impl ChainSnapshot {
    /// Constructs a snapshot directly from `(height, Block)` pairs (useful for regtest/unit tests).
    pub fn from_blocks(best_block: BlockHash, height: u64, blocks: Vec<(u64, Block)>) -> Self {
        Self {
            best_block,
            height,
            blocks,
        }
    }

    fn confirmed_blocks(&self, min_confirmations: u64) -> impl Iterator<Item = &(u64, Block)> {
        self.blocks
            .iter()
            .take_while(move |(h, _)| self.height >= *h && self.height - *h + 1 >= min_confirmations)
    }

    pub fn contains_block(&self, height: u64, block: &BlockHash) -> bool {
        self.blocks
            .iter()
            .any(|(h, b)| *h == height && &b.block_hash() == block)
    }

    pub fn contains_confirmed_block(
        &self,
        height: u64,
        block: &BlockHash,
        min_confirmations: u64,
    ) -> bool {
        self.confirmed_blocks(min_confirmations)
            .any(|(h, b)| *h == height && &b.block_hash() == block)
    }

    pub fn covers_height(&self, height: u64) -> bool {
        height > self.height || self.blocks.first().is_some_and(|(h, _)| height >= *h)
    }

    /// Selects the first confirmed publication strictly after the last accepted anchor.
    fn select_op_return_with_verifier(
        &self,
        verifier: &mut EpochChainVerifier,
        min_confirmations: u64,
        after_pos: Option<AnchorPosition>,
    ) -> AnchorSelection {
        let mut earlier_parts = HashMap::new();
        for (height, block) in self.confirmed_blocks(min_confirmations) {
            if after_pos.is_some_and(|pos| *height < pos.height) {
                continue;
            }
            for (tx_index, tx) in block.txdata.iter().enumerate() {
                if after_pos.is_some_and(|pos| (*height, tx_index) <= (pos.height, pos.tx_index)) {
                    continue;
                }
                let mut markers = tx.output.iter().enumerate().filter_map(|(vout, output)| {
                    PublicationMarker::parse(&output.script_pubkey).map(|marker| (vout, marker))
                });
                let Some((vout, marker)) = markers.next() else {
                    continue;
                };
                if marker.epoch != verifier.next_epoch
                    || markers.next().is_some()
                    || marker.count > MAX_PARTS
                    || marker.index >= marker.count
                {
                    continue;
                }
                let part = MinedPart {
                    tx,
                    marker,
                    position: (*height, tx_index),
                };
                if !marker.is_final() {
                    earlier_parts.insert(tx.compute_txid(), part);
                    continue;
                }
                let Some(sealed) = published_epoch(&part, &earlier_parts) else {
                    continue;
                };
                if let Ok(verified) = verifier.verify_next(&sealed) {
                    let position = AnchorPosition {
                        block: block.block_hash(),
                        height: *height,
                        tx_index,
                        txid: tx.compute_txid(),
                        vout,
                    };
                    return AnchorSelection::Confirmed(position, verified);
                }
            }
        }
        AnchorSelection::Absent
    }
}

fn encode_anchor_pos(out: &mut Vec<u8>, pos: &AnchorPosition) {
    out.extend_from_slice(pos.block.as_byte_array());
    out.extend_from_slice(&pos.height.to_le_bytes());
    out.extend_from_slice(&(pos.tx_index as u32).to_le_bytes());
    out.extend_from_slice(pos.txid.as_byte_array());
    out.extend_from_slice(&(pos.vout as u32).to_le_bytes());
}

fn decode_anchor_pos(bytes: &[u8], idx: &mut usize) -> Result<AnchorPosition, &'static str> {
    if bytes.len() < *idx + 32 + 8 + 4 + 32 + 4 {
        return Err("truncated AnchorPosition in checkpoint");
    }
    let block =
        BlockHash::from_slice(&bytes[*idx..*idx + 32]).map_err(|_| "invalid block hash")?;
    *idx += 32;
    let height = u64::from_le_bytes(bytes[*idx..*idx + 8].try_into().unwrap());
    *idx += 8;
    let tx_index = u32::from_le_bytes(bytes[*idx..*idx + 4].try_into().unwrap()) as usize;
    *idx += 4;
    let txid = Txid::from_slice(&bytes[*idx..*idx + 32]).map_err(|_| "invalid txid")?;
    *idx += 32;
    let vout = u32::from_le_bytes(bytes[*idx..*idx + 4].try_into().unwrap()) as usize;
    *idx += 4;
    Ok(AnchorPosition {
        block,
        height,
        tx_index,
        txid,
        vout,
    })
}

/// Persisted stateful anchor checkpoint pairing the last accepted Bitcoin
/// [`AnchorPosition`] with the accumulated [`EpochChainVerifier`] ledger state
/// and surviving ancestor checkpoints for automatic reorg recovery.
#[derive(Clone, Debug)]
pub struct AnchorCheckpoint {
    pub last_position: Option<AnchorPosition>,
    pub verifier: EpochChainVerifier,
    history: Vec<(AnchorPosition, EpochChainVerifier)>,
}

impl Default for AnchorCheckpoint {
    fn default() -> Self {
        Self::new()
    }
}

impl AnchorCheckpoint {
    pub fn new() -> Self {
        Self {
            last_position: None,
            verifier: EpochChainVerifier::new(),
            history: Vec::new(),
        }
    }

    /// Advances against an authenticated Bitcoin snapshot from the activation height.
    /// - If `last_position` is still confirmed on `snap`, scans strictly after
    ///   `(last_position.height, last_position.tx_index)`.
    /// - If `last_position` was reorged off `snap` or lost `min_confirmations`,
    ///   rolls back to the latest surviving confirmed predecessor in `history` (or genesis).
    pub fn advance(&mut self, snap: &ChainSnapshot, min_confirmations: u64) -> AnchorSelection {
        const MAX_CHECKPOINT_HISTORY: usize = 64;
        let after_pos = match self.last_position {
            Some(pos) if !snap.covers_height(pos.height) => None,
            Some(pos)
                if snap.contains_confirmed_block(pos.height, &pos.block, min_confirmations) =>
            {
                Some(pos)
            }
            Some(_) => {
                while let Some((prev_pos, _)) = self.history.last() {
                    if !snap.covers_height(prev_pos.height)
                        || snap.contains_confirmed_block(
                            prev_pos.height,
                            &prev_pos.block,
                            min_confirmations,
                        )
                    {
                        break;
                    }
                    self.history.pop();
                }
                if let Some((surv_pos, surv_v)) = self.history.last().cloned() {
                    self.last_position = Some(surv_pos);
                    self.verifier = surv_v;
                    if snap.covers_height(surv_pos.height) {
                        Some(surv_pos)
                    } else {
                        None
                    }
                } else {
                    self.last_position = None;
                    self.verifier = EpochChainVerifier::new();
                    None
                }
            }
            None => None,
        };

        let sel =
            snap.select_op_return_with_verifier(&mut self.verifier, min_confirmations, after_pos);
        if let AnchorSelection::Confirmed(pos, _) = sel {
            self.last_position = Some(pos);
            self.history.push((pos, self.verifier.clone()));
            if self.history.len() > MAX_CHECKPOINT_HISTORY {
                let excess = self.history.len() - MAX_CHECKPOINT_HISTORY;
                self.history.drain(0..excess);
            }
        }
        sel
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"CMYKCP3");
        match self.last_position {
            None => out.push(0),
            Some(pos) => {
                out.push(1);
                encode_anchor_pos(&mut out, &pos);
            }
        }
        let v_bytes = self.verifier.to_bytes();
        out.extend_from_slice(&(v_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&v_bytes);
        out.extend_from_slice(&(self.history.len() as u32).to_le_bytes());
        for (pos, v) in &self.history {
            encode_anchor_pos(&mut out, pos);
            let vb = v.to_bytes();
            out.extend_from_slice(&(vb.len() as u32).to_le_bytes());
            out.extend_from_slice(&vb);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.starts_with(b"CMYKCP2") {
            return Err("legacy checkpoint requires replay from the version 2 activation height");
        }
        if bytes.len() < 8 || &bytes[0..7] != b"CMYKCP3" {
            return Err("invalid anchor checkpoint header");
        }
        let mut idx = 8usize;
        let last_position = match bytes[7] {
            0 => None,
            1 => Some(decode_anchor_pos(bytes, &mut idx)?),
            _ => return Err("invalid anchor checkpoint position tag"),
        };
        if bytes.len() < idx + 4 {
            return Err("truncated verifier length in checkpoint");
        }
        let v_len = u32::from_le_bytes(bytes[idx..idx + 4].try_into().unwrap()) as usize;
        idx += 4;
        if bytes.len() < idx + v_len + 4 {
            return Err("truncated verifier bytes in checkpoint");
        }
        let verifier = EpochChainVerifier::from_bytes(&bytes[idx..idx + v_len])?;
        idx += v_len;
        let hist_len = u32::from_le_bytes(bytes[idx..idx + 4].try_into().unwrap()) as usize;
        idx += 4;
        if hist_len > (bytes.len() - idx) / 84 {
            return Err("history length exceeds remaining checkpoint bytes");
        }
        let mut history = Vec::with_capacity(hist_len);
        for _ in 0..hist_len {
            let pos = decode_anchor_pos(bytes, &mut idx)?;
            if bytes.len() < idx + 4 {
                return Err("truncated history verifier length in checkpoint");
            }
            let h_len = u32::from_le_bytes(bytes[idx..idx + 4].try_into().unwrap()) as usize;
            idx += 4;
            if bytes.len() < idx + h_len {
                return Err("truncated history verifier bytes in checkpoint");
            }
            let hv = EpochChainVerifier::from_bytes(&bytes[idx..idx + h_len])?;
            idx += h_len;
            history.push((pos, hv));
        }
        if bytes.len() != idx {
            return Err("anchor checkpoint trailing bytes");
        }
        Ok(Self {
            last_position,
            verifier,
            history,
        })
    }
}
