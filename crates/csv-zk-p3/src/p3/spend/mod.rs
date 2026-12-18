//! Canonical Linked Post-Quantum `SpendStatement` over `ZkP3Config` (`HidingFriPcs`,
//! `ZK = true`, 128-bit FRI soundness, 248-bit Poseidon2 digests).
//!
//! Addresses all P0 review findings:
//! 1. **Private amounts:** `in_val`, `out0_val`, `out1_val` never appear in `SpendPublic`
//!    (only `fee` is public).
//! 2. **Cross-AIR LogUp binding:**
//!    - `SpendConservationAir` emits `(in_limbs, out0_limbs, out1_limbs)` on `"cmyk_spend_vals"`.
//!    - `SpendBindingAir` consumes `"cmyk_spend_vals"`, binds `in_note_cm`, `out0_cm`,
//!      `out1_cm`, `nullifier`, `contract_id`, `ctx_hash`, `prev_chain_head`, `epoch`,
//!      and emits `in_note_cm` on `"cmyk_imt_leaf"`.
//!    - `SpendImt4Air` consumes `"cmyk_imt_leaf"` at row 0 and proves 7-level 4-ary
//!      248-bit `Digest` inclusion up to `epoch_root` with a fixed row-index schedule.
//!    - `SpendCustodyAir` binds `owner_secret` -> `owner` and `tx_sighash` at row 0.
//! 3. **ZK hiding:** Proven with `HidingFriPcs` (`make_zk_p3_config()`, 4-element Merkle
//!    leaf salting, `N = 128 >= 2 * (56 + 4 * 2)`).

use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::InteractionBuilder;

use super::hash::{
    hash_domain, poseidon2_perm, push_u64_limbs, Digest, DOM_ADDR, DOM_CONTRACT, DOM_CUSTODY,
    DOM_MK, DOM_NF, DOM_NOTE_CM, DOM_TX_SIGHASH, IMT_DEPTH, ZERO_DIGEST,
};
use super::p2_bus::Poseidon2BusChip;
use super::Val;
use p3_symmetric::Permutation;

pub const SPEND_ROWS: usize = 128; // >= 2 * (56 + 4 * 2) for HidingFriPcs
pub const SPEND_LOG_N: usize = 7;  // log2(128)

/// Canonical public spend statement (all amounts except `fee` are hidden).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendPublic {
    pub in_note_cm: Digest,
    pub out0_cm: Digest,
    pub out1_cm: Digest,
    pub fee: u64,
    pub nullifier: Digest,
    pub epoch_root: Digest,
    pub prev_chain_head: Digest,
    pub epoch: u64,
    pub contract_id: Digest,
    pub ctx_hash: Digest,
}

/// Straight-line covenant VM opcode executed inside `SpendVmAir` and bound to `contract_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendVmOp {
    Nop,
    Ldi { dst: usize, imm: u32 },
    /// Loads derived transaction context slot (`0`: `in_val`, `1`: `out0_val`, `2`: `out1_val`, `3`: `epoch`).
    LdCtx { dst: usize, slot: usize },
    Add { dst: usize, a: usize, b: usize },
    Sub { dst: usize, a: usize, b: usize },
    Mul { dst: usize, a: usize, b: usize },
    Eq { dst: usize, a: usize, b: usize },
    IsZero { dst: usize, a: usize },
    Assert { a: usize },
}

pub const SPEND_VM_SLOTS: usize = 32;
pub const SPEND_VM_VERSION: u32 = 1;
pub const SPEND_VM_CTX_SLOTS: usize = 21;

pub fn encode_spend_vm_op(op: SpendVmOp) -> (Val, Val) {
    let (tag, dst, a, b, imm) = match op {
        SpendVmOp::Nop => (0u32, 0usize, 0usize, 0usize, 0u32),
        SpendVmOp::Ldi { dst, imm } => (1, dst, 0, 0, imm),
        SpendVmOp::LdCtx { dst, slot } => (2, dst, 0, 0, slot as u32),
        SpendVmOp::Add { dst, a, b } => (3, dst, a, b, 0),
        SpendVmOp::Sub { dst, a, b } => (4, dst, a, b, 0),
        SpendVmOp::Mul { dst, a, b } => (5, dst, a, b, 0),
        SpendVmOp::Eq { dst, a, b } => (6, dst, a, b, 0),
        SpendVmOp::IsZero { dst, a } => (7, dst, a, 0, 0),
        SpendVmOp::Assert { a } => (8, 0, a, 0, 0),
    };
    let word = tag * 512 + (dst as u32) * 64 + (a as u32) * 8 + (b as u32);
    (Val::from_u32(word), Val::from_u32(imm))
}

/// Canonical 248-bit Poseidon2 `contract_id` for a `SpendVmOp` program (`ZERO_DIGEST` if empty).
pub fn compute_spend_vm_contract_id(ops: &[SpendVmOp]) -> Digest {
    if ops.is_empty() {
        return ZERO_DIGEST;
    }
    let perm = poseidon2_perm();
    let mut h = ZERO_DIGEST;
    h[0] = Val::from_u32(SPEND_VM_VERSION);
    for slot in 0..SPEND_VM_SLOTS {
        let op = ops.get(slot).copied().unwrap_or(SpendVmOp::Nop);
        let (op_word, imm) = encode_spend_vm_op(op);
        let mut in16 = [Val::ZERO; 16];
        in16[..8].copy_from_slice(&h);
        in16[8] = op_word;
        in16[9] = imm;
        in16[10] = Val::from_u32(DOM_CONTRACT);
        let out16 = perm.permute(in16);
        h.copy_from_slice(&out16[..8]);
    }
    h
}

/// Private witness for a canonical CMYK spend (plain or 1-shot covenant via `vm_ops`).
/// Output notes (`out0`, `out1`) are plain notes (`state = contract_id = params_hash = ZERO_DIGEST`) in v1.
#[derive(Clone, Debug, Default)]
pub struct SpendWitness {
    pub in_val: u64,
    pub asset: Digest,
    pub owner_secret: Digest,
    pub nk: Digest,
    pub state: Digest,
    pub rho: Digest,
    pub contract_id: Digest,
    pub params_hash: Digest,
    pub out0_val: u64,
    pub out0_owner: Digest,
    pub out0_rho: Digest,
    pub out1_val: u64,
    pub out1_owner: Digest,
    pub out1_rho: Digest,
    pub imt_path: [([Digest; 4], usize); IMT_DEPTH],
    pub ctx_hash: Digest,
    /// Optional covenant bytecode executed in `SpendVmAir` and bound to `contract_id`.
    pub vm_ops: Vec<SpendVmOp>,
}

/// Serialized ZK-hiding `BatchProof` for a canonical `SpendStatement`.
#[derive(Clone, Debug)]
pub struct SpendBundle {
    pub proof_bytes: Vec<u8>,
}

pub const DOM_SWAP_BIND: u32 = 0x434d_0011;

/// Atomically paired 2-asset shielded swap bound via `ctx_hash` across both legs.
#[derive(Clone, Debug)]
pub struct AtomicSwapBundle {
    pub leg_a: (SpendBundle, SpendPublic),
    pub leg_b: (SpendBundle, SpendPublic),
}

impl AtomicSwapBundle {
    pub fn into_epoch_spends(self) -> Vec<(SpendBundle, SpendPublic)> {
        vec![self.leg_a, self.leg_b]
    }
}

/// Computes the canonical `ctx_hash` binding two swap legs' input/output note commitments and epoch.
pub fn compute_swap_ctx_hash(
    a_in_cm: &Digest,
    a_out0_cm: &Digest,
    a_out1_cm: &Digest,
    b_in_cm: &Digest,
    b_out0_cm: &Digest,
    b_out1_cm: &Digest,
    epoch: u64,
) -> Digest {
    let mut inputs = Vec::with_capacity(6 * 8 + 4);
    inputs.extend_from_slice(a_in_cm);
    inputs.extend_from_slice(a_out0_cm);
    inputs.extend_from_slice(a_out1_cm);
    inputs.extend_from_slice(b_in_cm);
    inputs.extend_from_slice(b_out0_cm);
    inputs.extend_from_slice(b_out1_cm);
    push_u64_limbs(&mut inputs, epoch);
    hash_domain(DOM_SWAP_BIND, &inputs)
}

pub(super) fn u64_to_limbs(v: u64) -> [u16; 4] {
    [
        (v & 0xffff) as u16,
        ((v >> 16) & 0xffff) as u16,
        ((v >> 32) & 0xffff) as u16,
        ((v >> 48) & 0xffff) as u16,
    ]
}

pub fn compute_note_cm(
    value: u64,
    asset: &Digest,
    owner: &Digest,
    state: &Digest,
    contract_id: &Digest,
    params_hash: &Digest,
    rho: &Digest,
) -> Digest {
    let mut inputs = Vec::with_capacity(4 + 6 * 8);
    for l in u64_to_limbs(value) {
        inputs.push(Val::from_u32(l as u32));
    }
    inputs.extend_from_slice(asset);
    inputs.extend_from_slice(owner);
    inputs.extend_from_slice(state);
    inputs.extend_from_slice(contract_id);
    inputs.extend_from_slice(params_hash);
    inputs.extend_from_slice(rho);
    hash_domain(DOM_NOTE_CM, &inputs)
}

pub fn compute_owner(owner_secret: &Digest, nk: &Digest) -> Digest {
    let owner_pk = hash_domain(DOM_CUSTODY, owner_secret);
    let mut mk0_in = Vec::with_capacity(16);
    mk0_in.extend_from_slice(nk);
    mk0_in.extend_from_slice(&ZERO_DIGEST);
    let nkc = hash_domain(DOM_MK, &mk0_in);
    let mut addr_in = Vec::with_capacity(16);
    addr_in.extend_from_slice(&owner_pk);
    addr_in.extend_from_slice(&nkc);
    hash_domain(DOM_ADDR, &addr_in)
}

/// Epoch-independent canonical spend nullifier: `H_domain(DOM_NF, [H_domain(DOM_MK, [nk, cm])])`.
/// Guarantees a note can be spent at most once across the entire epoch chain.
pub fn compute_nullifier(nk: &Digest, cm: &Digest) -> Digest {
    let mut mk_in = Vec::with_capacity(16);
    mk_in.extend_from_slice(nk);
    mk_in.extend_from_slice(cm);
    let mk = hash_domain(DOM_MK, &mk_in);
    hash_domain(DOM_NF, &mk)
}

pub fn compute_tx_sighash(
    in_cm: &Digest,
    out0_cm: &Digest,
    out1_cm: &Digest,
    nullifier: &Digest,
    epoch: u64,
) -> Digest {
    let mut inputs = Vec::with_capacity(36);
    inputs.extend_from_slice(in_cm);
    inputs.extend_from_slice(out0_cm);
    inputs.extend_from_slice(out1_cm);
    inputs.extend_from_slice(nullifier);
    push_u64_limbs(&mut inputs, epoch);
    hash_domain(DOM_TX_SIGHASH, &inputs)
}

// ============================================================================
// 1. SpendConservationAir (private amounts, public fee, emits "cmyk_spend_vals")

mod binding;
mod conservation;
mod custody;
mod imt;
mod prover;
mod vm;

pub use binding::{SpendBindRow, SpendBindingAir};
#[cfg(feature = "whir-recursion")]
pub(crate) use conservation::{push_sponge_domain, trace_sponge_domain};
pub use conservation::{SpendConsRow, SpendConservationAir};
pub use custody::{SpendCustodyAir, SpendCustodyRow};
pub use imt::{SpendImt4Air, SpendImtRow};
pub use prover::{prove_atomic_swap, prove_spend, verify_atomic_swap, verify_spend};
pub use vm::{SpendVmAir, SpendVmRow};

// ============================================================================

#[derive(Clone)]
pub enum SpendAirInstance {
    Conservation(SpendConservationAir),
    Binding(SpendBindingAir),
    Imt4(SpendImt4Air),
    Custody(SpendCustodyAir),
    Vm(SpendVmAir),
    Poseidon2(Poseidon2BusChip),
}

impl<F> BaseAir<F> for SpendAirInstance {
    fn width(&self) -> usize {
        match self {
            Self::Conservation(a) => <SpendConservationAir as BaseAir<F>>::width(a),
            Self::Binding(a) => <SpendBindingAir as BaseAir<F>>::width(a),
            Self::Imt4(a) => <SpendImt4Air as BaseAir<F>>::width(a),
            Self::Custody(a) => <SpendCustodyAir as BaseAir<F>>::width(a),
            Self::Vm(a) => <SpendVmAir as BaseAir<F>>::width(a),
            Self::Poseidon2(a) => <Poseidon2BusChip as BaseAir<F>>::width(a),
        }
    }
    fn num_public_values(&self) -> usize {
        match self {
            Self::Conservation(a) => <SpendConservationAir as BaseAir<F>>::num_public_values(a),
            Self::Binding(a) => <SpendBindingAir as BaseAir<F>>::num_public_values(a),
            Self::Imt4(a) => <SpendImt4Air as BaseAir<F>>::num_public_values(a),
            Self::Custody(a) => <SpendCustodyAir as BaseAir<F>>::num_public_values(a),
            Self::Vm(a) => <SpendVmAir as BaseAir<F>>::num_public_values(a),
            Self::Poseidon2(a) => <Poseidon2BusChip as BaseAir<F>>::num_public_values(a),
        }
    }
}

impl<AB: AirBuilder<F = Val> + PermutationAirBuilder + InteractionBuilder> Air<AB>
    for SpendAirInstance
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Conservation(a) => a.eval(builder),
            Self::Binding(a) => a.eval(builder),
            Self::Imt4(a) => a.eval(builder),
            Self::Custody(a) => a.eval(builder),
            Self::Vm(a) => a.eval(builder),
            Self::Poseidon2(a) => a.eval(builder),
        }
    }
}

