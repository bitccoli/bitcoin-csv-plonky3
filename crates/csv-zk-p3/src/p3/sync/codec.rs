use crate::p3::hash::{bytes32_to_digest, digest_to_bytes32, Digest};
use crate::p3::mint_air::{
    AssetRegistration, AuthorizedMint, AuthorizedMintBatch, MintBatchNote, SLH_DSA_128S_PK_BYTES,
};
use crate::p3::spend::{AtomicSwapBundle, SpendBundle, SpendPublic};

use super::imt::build_sharded_interval_imt;
use super::SealedPqEpoch;

const EPOCH_WIRE_MAGIC: &[u8; 6] = b"CMYKE1";
const MAX_WIRE_ITEMS: usize = 100_000;
const MAX_WIRE_BLOB: usize = 32 * 1024 * 1024; // 32 MiB cap per proof/sig blob
pub(crate) const MAX_TOTAL_EPOCH_WIRE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB total envelope cap

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_digest(out: &mut Vec<u8>, d: &Digest) {
    out.extend_from_slice(&digest_to_bytes32(d));
}

fn push_blob(out: &mut Vec<u8>, b: &[u8]) {
    push_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8], &'static str> {
    if buf.len() < n {
        return Err("truncated SealedPqEpoch wire payload");
    }
    let (head, tail) = buf.split_at(n);
    *buf = tail;
    Ok(head)
}

fn take_u32(buf: &mut &[u8]) -> Result<u32, &'static str> {
    let b = take(buf, 4)?;
    Ok(u32::from_le_bytes(b.try_into().unwrap()))
}

fn take_u64(buf: &mut &[u8]) -> Result<u64, &'static str> {
    let b = take(buf, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn take_digest(buf: &mut &[u8]) -> Result<Digest, &'static str> {
    let b = take(buf, 32)?;
    let arr: [u8; 32] = b.try_into().unwrap();
    bytes32_to_digest(&arr).map_err(|_| "non-canonical digest in SealedPqEpoch wire payload")
}

fn take_pk(buf: &mut &[u8]) -> Result<[u8; SLH_DSA_128S_PK_BYTES], &'static str> {
    let b = take(buf, SLH_DSA_128S_PK_BYTES)?;
    Ok(b.try_into().unwrap())
}

fn take_blob(buf: &mut &[u8]) -> Result<Vec<u8>, &'static str> {
    let len = take_u32(buf)? as usize;
    if len > MAX_WIRE_BLOB || len > buf.len() {
        return Err("blob exceeds remaining or maximum SealedPqEpoch wire size");
    }
    Ok(take(buf, len)?.to_vec())
}

fn take_count(buf: &mut &[u8], min_item_bytes: usize) -> Result<usize, &'static str> {
    let n = take_u32(buf)? as usize;
    if n > MAX_WIRE_ITEMS || n.saturating_mul(min_item_bytes) > buf.len() {
        return Err("item count exceeds remaining or maximum SealedPqEpoch wire limit");
    }
    Ok(n)
}

fn push_spend(out: &mut Vec<u8>, bundle: &SpendBundle, pub_vals: &SpendPublic) {
    push_blob(out, &bundle.proof_bytes);
    push_digest(out, &pub_vals.in_note_cm);
    push_digest(out, &pub_vals.out0_cm);
    push_digest(out, &pub_vals.out1_cm);
    push_u64(out, pub_vals.fee);
    push_digest(out, &pub_vals.nullifier);
    push_digest(out, &pub_vals.epoch_root);
    push_digest(out, &pub_vals.prev_chain_head);
    push_u64(out, pub_vals.epoch);
    push_digest(out, &pub_vals.contract_id);
    push_digest(out, &pub_vals.ctx_hash);
}

fn take_spend(cur: &mut &[u8]) -> Result<(SpendBundle, SpendPublic), &'static str> {
    let proof_bytes = take_blob(cur)?;
    let pub_vals = SpendPublic {
        in_note_cm: take_digest(cur)?,
        out0_cm: take_digest(cur)?,
        out1_cm: take_digest(cur)?,
        fee: take_u64(cur)?,
        nullifier: take_digest(cur)?,
        epoch_root: take_digest(cur)?,
        prev_chain_head: take_digest(cur)?,
        epoch: take_u64(cur)?,
        contract_id: take_digest(cur)?,
        ctx_hash: take_digest(cur)?,
    };
    Ok((SpendBundle { proof_bytes }, pub_vals))
}

impl SealedPqEpoch {
    /// Serializes this sealed epoch into the canonical versioned `CMYKE1` wire format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(EPOCH_WIRE_MAGIC);
        let has_proofs = !self.transition_proof.is_empty() || self.whir_proof.is_some();
        out.push(u8::from(has_proofs));

        push_u64(&mut out, self.epoch);
        push_digest(&mut out, &self.prev_chain_head);
        push_digest(&mut out, &self.imt_root);
        push_digest(&mut out, &self.note_root);
        push_digest(&mut out, &self.batch_digest);
        push_digest(&mut out, &self.chain_head);

        push_u32(&mut out, self.registrations.len() as u32);
        for r in &self.registrations {
            push_digest(&mut out, &r.asset);
            out.extend_from_slice(&r.issuer_pk);
            push_u64(&mut out, r.cap);
            push_blob(&mut out, &r.issuer_sig);
        }

        push_u32(&mut out, self.mints.len() as u32);
        for m in &self.mints {
            push_digest(&mut out, &m.asset);
            out.extend_from_slice(&m.issuer_pk);
            push_u64(&mut out, m.value);
            push_digest(&mut out, &m.owner);
            push_digest(&mut out, &m.state);
            push_digest(&mut out, &m.contract_id);
            push_digest(&mut out, &m.params_hash);
            push_digest(&mut out, &m.rho);
            push_u64(&mut out, m.before);
            push_u64(&mut out, m.after);
            push_u64(&mut out, m.cap);
            push_digest(&mut out, &m.note_cm);
            push_blob(&mut out, &m.issuer_sig);
        }

        push_u32(&mut out, self.mint_batches.len() as u32);
        for b in &self.mint_batches {
            push_digest(&mut out, &b.asset);
            out.extend_from_slice(&b.issuer_pk);
            push_u64(&mut out, b.before);
            push_u64(&mut out, b.after);
            push_u64(&mut out, b.cap);
            push_u32(&mut out, b.notes.len() as u32);
            for n in &b.notes {
                push_u64(&mut out, n.value);
                push_digest(&mut out, &n.owner);
                push_digest(&mut out, &n.state);
                push_digest(&mut out, &n.contract_id);
                push_digest(&mut out, &n.params_hash);
                push_digest(&mut out, &n.rho);
                push_digest(&mut out, &n.note_cm);
            }
            push_blob(&mut out, &b.issuer_sig);
        }

        push_u32(&mut out, self.spends.len() as u32);
        for (bundle, pub_vals) in &self.spends {
            push_spend(&mut out, bundle, pub_vals);
        }

        push_u32(&mut out, self.swaps.len() as u32);
        for swap in &self.swaps {
            push_spend(&mut out, &swap.leg_a.0, &swap.leg_a.1);
            push_spend(&mut out, &swap.leg_b.0, &swap.leg_b.1);
        }

        if has_proofs {
            push_blob(&mut out, &self.transition_proof);
            match &self.whir_proof {
                None => out.push(0),
                Some(bytes) => {
                    out.push(1);
                    push_blob(&mut out, bytes);
                }
            }
        }

        out
    }

    /// Deserializes a [`SealedPqEpoch`] from canonical `CMYKE1` wire bytes.
    /// Rejects malformed magic, non-canonical field elements, truncated payloads,
    /// and trailing bytes. `EpochChainVerifier::verify_next` independently recomputes
    /// and verifies the state roots and batch proofs. Optional epoch proof attachments
    /// are preserved as opaque bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_TOTAL_EPOCH_WIRE_BYTES {
            return Err("SealedPqEpoch wire payload exceeds 64 MiB limit");
        }
        let mut cur = bytes;
        if take(&mut cur, 6)? != EPOCH_WIRE_MAGIC {
            return Err("invalid SealedPqEpoch wire magic");
        }
        let flags = take(&mut cur, 1)?[0];
        if flags > 1 {
            return Err("unsupported SealedPqEpoch wire flags");
        }

        let epoch = take_u64(&mut cur)?;
        let prev_chain_head = take_digest(&mut cur)?;
        let imt_root = take_digest(&mut cur)?;
        let note_root = take_digest(&mut cur)?;
        let batch_digest = take_digest(&mut cur)?;
        let chain_head = take_digest(&mut cur)?;

        let reg_len = take_count(&mut cur, 32 + SLH_DSA_128S_PK_BYTES + 8 + 4)?;
        let mut registrations = Vec::with_capacity(reg_len);
        for _ in 0..reg_len {
            registrations.push(AssetRegistration {
                asset: take_digest(&mut cur)?,
                issuer_pk: take_pk(&mut cur)?,
                cap: take_u64(&mut cur)?,
                issuer_sig: take_blob(&mut cur)?,
            });
        }

        let mint_len = take_count(&mut cur, 32 + SLH_DSA_128S_PK_BYTES + 8 * 4 + 6 * 32 + 4)?;
        let mut mints = Vec::with_capacity(mint_len);
        for _ in 0..mint_len {
            mints.push(AuthorizedMint {
                asset: take_digest(&mut cur)?,
                issuer_pk: take_pk(&mut cur)?,
                value: take_u64(&mut cur)?,
                owner: take_digest(&mut cur)?,
                state: take_digest(&mut cur)?,
                contract_id: take_digest(&mut cur)?,
                params_hash: take_digest(&mut cur)?,
                rho: take_digest(&mut cur)?,
                before: take_u64(&mut cur)?,
                after: take_u64(&mut cur)?,
                cap: take_u64(&mut cur)?,
                note_cm: take_digest(&mut cur)?,
                issuer_sig: take_blob(&mut cur)?,
            });
        }

        let batch_len = take_count(&mut cur, 32 + SLH_DSA_128S_PK_BYTES + 24 + 4 + 4)?;
        let mut mint_batches = Vec::with_capacity(batch_len);
        for _ in 0..batch_len {
            let asset = take_digest(&mut cur)?;
            let issuer_pk = take_pk(&mut cur)?;
            let before = take_u64(&mut cur)?;
            let after = take_u64(&mut cur)?;
            let cap = take_u64(&mut cur)?;
            let n_len = take_count(&mut cur, 8 + 6 * 32)?;
            let mut notes = Vec::with_capacity(n_len);
            for _ in 0..n_len {
                notes.push(MintBatchNote {
                    value: take_u64(&mut cur)?,
                    owner: take_digest(&mut cur)?,
                    state: take_digest(&mut cur)?,
                    contract_id: take_digest(&mut cur)?,
                    params_hash: take_digest(&mut cur)?,
                    rho: take_digest(&mut cur)?,
                    note_cm: take_digest(&mut cur)?,
                });
            }
            let issuer_sig = take_blob(&mut cur)?;
            mint_batches.push(AuthorizedMintBatch {
                asset,
                issuer_pk,
                notes,
                before,
                after,
                cap,
                issuer_sig,
            });
        }

        let spend_len = take_count(&mut cur, 4 + 8 * 32 + 16)?;
        let mut spends = Vec::with_capacity(spend_len);
        for _ in 0..spend_len {
            spends.push(take_spend(&mut cur)?);
        }

        let swap_len = take_count(&mut cur, 2 * (4 + 8 * 32 + 16))?;
        let mut swaps = Vec::with_capacity(swap_len);
        for _ in 0..swap_len {
            let leg_a = take_spend(&mut cur)?;
            let leg_b = take_spend(&mut cur)?;
            swaps.push(AtomicSwapBundle { leg_a, leg_b });
        }

        let (transition_proof, whir_proof) = if flags == 1 {
            let transition = take_blob(&mut cur)?;
            let recursion = match take(&mut cur, 1)?[0] {
                0 => None,
                1 => Some(take_blob(&mut cur)?),
                _ => return Err("invalid whir_proof tag in SealedPqEpoch"),
            };
            (transition, recursion)
        } else {
            (Vec::new(), None)
        };

        if !cur.is_empty() {
            return Err("trailing bytes in SealedPqEpoch wire payload");
        }

        let (_, sharded_imt) = build_sharded_interval_imt(&[])?;
        Ok(Self {
            epoch,
            prev_chain_head,
            imt_root,
            note_root,
            batch_digest,
            chain_head,
            registrations,
            mints,
            mint_batches,
            spends,
            swaps,
            transition_proof,
            whir_proof,
            sharded_imt,
        })
    }
}
