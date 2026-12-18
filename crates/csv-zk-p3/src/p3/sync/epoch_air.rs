use core::borrow::Borrow;
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_batch_stark::{prove_batch, verify_batch, BatchProof, ProverData, StarkInstance};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

use crate::p3::hash::{poseidon2_perm, push_u64_limbs, Digest, DOM_CHAIN};
use crate::p3::p2_bus::{build_p2_bus_trace, Poseidon2BusChip};
use crate::p3::spend::{push_sponge_domain, trace_sponge_domain};
use crate::p3::{make_p3_config, P3Config, Val};

// ============================================================================
// EpochTransitionAir (opt-in `whir-recursion` feature): binds
// (epoch, prev_head, nf_root, note_root, batch_digest, chain_head, tx_count)
// and constrains `chain_head == compute_chain_head(...)` in-circuit via
// Poseidon2BusChip ("cmyk_p2_perm").
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct EpochTransRow<F> {
    pub epoch_limbs: [F; 4],
    pub prev_head: [F; 8],
    pub nf_root: [F; 8],
    pub note_root: [F; 8],
    pub batch_digest: [F; 8],
    pub chain_head: [F; 8],
    pub tx_count: F,
    pub chain_states: [[F; 16]; 5],
    pub active: F,
}

pub(super) const EPOCH_TRANS_PIS: usize = 4 + 5 * 8 + 1; // 45 public values
pub(super) const EPOCH_TRANS_COLS: usize = EPOCH_TRANS_PIS + 5 * 16 + 1; // 126 columns
pub(super) const EPOCH_TRANS_LOG_N: usize = 4;
pub(super) const EPOCH_TRANS_ROWS: usize = 1 << EPOCH_TRANS_LOG_N; // 16 rows (>= 5 Poseidon2 calls)

impl<F> Borrow<EpochTransRow<F>> for [F] {
    fn borrow(&self) -> &EpochTransRow<F> {
        let (prefix, shorts, suffix) = unsafe { self.align_to::<EpochTransRow<F>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

#[derive(Clone)]
pub struct EpochTransitionAir;

impl<F> BaseAir<F> for EpochTransitionAir {
    fn width(&self) -> usize {
        EPOCH_TRANS_COLS
    }
    fn num_public_values(&self) -> usize {
        EPOCH_TRANS_PIS
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for EpochTransitionAir
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let pis: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let local: &EpochTransRow<AB::Var> = main.current_slice().borrow();
        let next: &EpochTransRow<AB::Var> = main.next_slice().borrow();

        builder.assert_bool(local.active);

        let mut first = builder.when_first_row();
        first.assert_one(local.active);
        for i in 0..4 {
            first.assert_eq(local.epoch_limbs[i], pis[i].clone());
        }
        for i in 0..8 {
            first.assert_eq(local.prev_head[i], pis[4 + i].clone());
            first.assert_eq(local.nf_root[i], pis[12 + i].clone());
            first.assert_eq(local.note_root[i], pis[20 + i].clone());
            first.assert_eq(local.batch_digest[i], pis[28 + i].clone());
            first.assert_eq(local.chain_head[i], pis[36 + i].clone());
            // Bind public chain_head to the in-circuit Poseidon2 sponge output.
            first.assert_eq(local.chain_head[i], local.chain_states[4][i]);
        }
        first.assert_eq(local.tx_count, pis[44].clone());

        builder.when_transition().assert_zero(next.active);

        // Constrain chain_head = H(DOM_CHAIN, [prev_head, nf_root, note_root, batch_digest, epoch_limbs])
        let neg_act: AB::Expr = -local.active.into();
        let mut chain_in: Vec<AB::Expr> = Vec::with_capacity(36);
        for i in 0..8 {
            chain_in.push(local.prev_head[i].into());
        }
        for i in 0..8 {
            chain_in.push(local.nf_root[i].into());
        }
        for i in 0..8 {
            chain_in.push(local.note_root[i].into());
        }
        for i in 0..8 {
            chain_in.push(local.batch_digest[i].into());
        }
        for i in 0..4 {
            chain_in.push(local.epoch_limbs[i].into());
        }
        push_sponge_domain(builder, DOM_CHAIN, &chain_in, &local.chain_states, &neg_act);
    }
}

#[derive(Clone)]
enum EpochAirInstance {
    Transition(EpochTransitionAir),
    Poseidon2(Poseidon2BusChip),
}

impl<F> BaseAir<F> for EpochAirInstance {
    fn width(&self) -> usize {
        match self {
            Self::Transition(a) => <EpochTransitionAir as BaseAir<F>>::width(a),
            Self::Poseidon2(a) => <Poseidon2BusChip as BaseAir<F>>::width(a),
        }
    }
    fn num_public_values(&self) -> usize {
        match self {
            Self::Transition(a) => <EpochTransitionAir as BaseAir<F>>::num_public_values(a),
            Self::Poseidon2(a) => <Poseidon2BusChip as BaseAir<F>>::num_public_values(a),
        }
    }
}

impl<AB: AirBuilder<F = Val> + PermutationAirBuilder + InteractionBuilder> Air<AB>
    for EpochAirInstance
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Transition(a) => a.eval(builder),
            Self::Poseidon2(a) => a.eval(builder),
        }
    }
}

pub(super) fn epoch_transition_pis(
    epoch: u64,
    prev_head: &Digest,
    nf_root: &Digest,
    note_root: &Digest,
    batch_digest: &Digest,
    chain_head: &Digest,
    tx_count: u32,
) -> Vec<Val> {
    let mut pis = Vec::with_capacity(EPOCH_TRANS_PIS);
    push_u64_limbs(&mut pis, epoch);
    pis.extend_from_slice(prev_head);
    pis.extend_from_slice(nf_root);
    pis.extend_from_slice(note_root);
    pis.extend_from_slice(batch_digest);
    pis.extend_from_slice(chain_head);
    pis.push(Val::from_u32(tx_count));
    pis
}

pub(super) fn epoch_transition_pis_u32(
    epoch: u64,
    prev_head: &Digest,
    nf_root: &Digest,
    note_root: &Digest,
    batch_digest: &Digest,
    chain_head: &Digest,
    tx_count: u32,
) -> [u32; csv_p3_recursion::EPOCH_TRANSITION_PIS] {
    let pis = epoch_transition_pis(
        epoch,
        prev_head,
        nf_root,
        note_root,
        batch_digest,
        chain_head,
        tx_count,
    );
    let mut out = [0u32; csv_p3_recursion::EPOCH_TRANSITION_PIS];
    for (dst, src) in out.iter_mut().zip(pis.iter()) {
        *dst = src.as_canonical_u32();
    }
    out
}

pub fn serialize_whir_proof(
    proof: &csv_p3_recursion::EpochTransitionWhirProof,
) -> Result<Vec<u8>, &'static str> {
    postcard::to_allocvec(&(&proof.leaf_proof, &proof.batch_proof))
        .map_err(|_| "whir proof serialize")
}

pub fn deserialize_whir_proof(
    bytes: &[u8],
) -> Result<csv_p3_recursion::EpochTransitionWhirProof, &'static str> {
    let (leaf_proof, batch_proof) =
        postcard::from_bytes(bytes).map_err(|_| "whir proof deserialize")?;
    Ok(csv_p3_recursion::EpochTransitionWhirProof {
        leaf_proof,
        batch_proof,
    })
}

pub fn prove_epoch_transition(
    epoch: u64,
    prev_head: &Digest,
    nf_root: &Digest,
    note_root: &Digest,
    batch_digest: &Digest,
    chain_head: &Digest,
    tx_count: u32,
) -> Result<Vec<u8>, &'static str> {
    let epoch_limbs = [
        Val::from_u32((epoch & 0xffff) as u32),
        Val::from_u32(((epoch >> 16) & 0xffff) as u32),
        Val::from_u32(((epoch >> 32) & 0xffff) as u32),
        Val::from_u32(((epoch >> 48) & 0xffff) as u32),
    ];

    let mut chain_in = Vec::with_capacity(36);
    chain_in.extend_from_slice(prev_head);
    chain_in.extend_from_slice(nf_root);
    chain_in.extend_from_slice(note_root);
    chain_in.extend_from_slice(batch_digest);
    chain_in.extend_from_slice(&epoch_limbs);

    let perm = poseidon2_perm();
    let mut p2_calls: Vec<([Val; 16], Val)> = Vec::with_capacity(5);
    let (chain_states, computed_head) =
        trace_sponge_domain::<5>(&perm, &mut p2_calls, DOM_CHAIN, &chain_in);
    if &computed_head != chain_head {
        return Err("chain_head does not match compute_chain_head");
    }

    let mut trace = RowMajorMatrix::new(
        vec![Val::ZERO; EPOCH_TRANS_ROWS * EPOCH_TRANS_COLS],
        EPOCH_TRANS_COLS,
    );
    let (_, rows, _) = unsafe { trace.values.align_to_mut::<EpochTransRow<Val>>() };
    rows[0] = EpochTransRow {
        epoch_limbs,
        prev_head: *prev_head,
        nf_root: *nf_root,
        note_root: *note_root,
        batch_digest: *batch_digest,
        chain_head: *chain_head,
        tx_count: Val::from_u32(tx_count),
        chain_states,
        active: Val::ONE,
    };

    let p2_trace = build_p2_bus_trace(p2_calls, EPOCH_TRANS_ROWS)?;
    let pis = epoch_transition_pis(
        epoch,
        prev_head,
        nf_root,
        note_root,
        batch_digest,
        chain_head,
        tx_count,
    );

    let a_trans = EpochAirInstance::Transition(EpochTransitionAir);
    let a_p2 = EpochAirInstance::Poseidon2(Poseidon2BusChip);
    let instances = vec![
        StarkInstance {
            air: &a_trans,
            trace: &trace,
            public_values: pis,
        },
        StarkInstance {
            air: &a_p2,
            trace: &p2_trace,
            public_values: vec![],
        },
    ];

    let config = make_p3_config();
    let prover_data = ProverData::from_instances(&config, &instances)
        .map_err(|_| "epoch transition prover data")?;
    let proof = prove_batch(&config, &instances, &prover_data)
        .map_err(|_| "epoch transition prove")?;
    postcard::to_allocvec(&proof).map_err(|_| "epoch transition serialize")
}

pub fn verify_epoch_transition(
    proof_bytes: &[u8],
    epoch: u64,
    prev_head: &Digest,
    nf_root: &Digest,
    note_root: &Digest,
    batch_digest: &Digest,
    chain_head: &Digest,
    tx_count: u32,
) -> bool {
    let Ok(proof) = postcard::from_bytes::<BatchProof<P3Config>>(proof_bytes) else {
        return false;
    };
    let airs = vec![
        EpochAirInstance::Transition(EpochTransitionAir),
        EpochAirInstance::Poseidon2(Poseidon2BusChip),
    ];
    let degrees = vec![EPOCH_TRANS_LOG_N; 2];
    let pis = epoch_transition_pis(
        epoch,
        prev_head,
        nf_root,
        note_root,
        batch_digest,
        chain_head,
        tx_count,
    );
    let pvs = vec![pis, vec![]];
    let config = make_p3_config();
    let Ok(prover_data) = ProverData::from_airs_and_degrees(&config, &airs, &degrees) else {
        return false;
    };
    verify_batch(&config, &airs, &proof, &pvs, &prover_data.common).is_ok()
}
