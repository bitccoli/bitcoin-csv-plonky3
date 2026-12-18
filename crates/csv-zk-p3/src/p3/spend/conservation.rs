use core::borrow::Borrow;
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_symmetric::Permutation;
use crate::p3::hash::Digest;
use crate::p3::{Perm, Val};

// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SpendConsRow<F> {
    pub in_bits: [F; 4],
    pub out0_bits: [F; 4],
    pub out1_bits: [F; 4],
    pub fee_bits: [F; 4],
    pub in_acc: [F; 4],
    pub out0_acc: [F; 4],
    pub out1_acc: [F; 4],
    pub fee_acc: [F; 4],
    pub carry: [F; 4],
    pub pow2: F,
    pub bit_active: F,
    pub row_idx: F,
    pub emit_mult: F,
}

pub(super) const SPEND_CONS_COLS: usize = 40;

impl<F> Borrow<SpendConsRow<F>> for [F] {
    fn borrow(&self) -> &SpendConsRow<F> {
        let (prefix, shorts, suffix) = unsafe { self.align_to::<SpendConsRow<F>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

#[derive(Clone)]
pub struct SpendConservationAir;

impl<F> BaseAir<F> for SpendConservationAir {
    fn width(&self) -> usize {
        SPEND_CONS_COLS
    }
    fn num_public_values(&self) -> usize {
        4 // fee limbs only! in_val, out0_val, out1_val remain private
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for SpendConservationAir
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let pis = builder.public_values();
        let fee_pis: [AB::Expr; 4] = core::array::from_fn(|i| pis[i].into());

        let main = builder.main();
        let local: &SpendConsRow<AB::Var> = main.current_slice().borrow();
        let next: &SpendConsRow<AB::Var> = main.next_slice().borrow();

        builder.assert_bool(local.bit_active);
        for l in 0..4 {
            for b in [
                local.in_bits[l],
                local.out0_bits[l],
                local.out1_bits[l],
                local.fee_bits[l],
            ] {
                builder.assert_bool(b);
            }
            if l < 3 {
                // Two outputs + fee can produce a carry in {0, 1, 2}.
                let c: AB::Expr = local.carry[l].into();
                builder.assert_zero(
                    c.clone() * (c.clone() - AB::Expr::ONE) * (c - AB::Expr::from_u32(2)),
                );
            }
        }

        let mut first = builder.when_first_row();
        first.assert_one(local.pow2);
        first.assert_one(local.bit_active);
        first.assert_zero(local.row_idx);
        first.assert_zero(local.emit_mult);
        for l in 0..4 {
            first.assert_eq(local.in_acc[l], local.in_bits[l]);
            first.assert_eq(local.out0_acc[l], local.out0_bits[l]);
            first.assert_eq(local.out1_acc[l], local.out1_bits[l]);
            first.assert_eq(local.fee_acc[l], local.fee_bits[l]);
        }

        // Pin `bit_active == 1` to exact rows 0..16 via `row_idx`, and freeze
        // accumulators on rows 16..127 (`next.pow2 == 0`).
        let two = AB::Expr::from_u32(2);
        let mut trans = builder.when_transition();
        trans.assert_zero(local.emit_mult); // Pin emission strictly to the final row
        trans.assert_eq(next.row_idx, local.row_idx + AB::Expr::ONE);
        trans.assert_zero(
            (local.row_idx - AB::Expr::from_u32(15)) * (local.bit_active - next.bit_active),
        );
        trans.when(next.bit_active).assert_eq(next.pow2, local.pow2 * two);
        trans.when(AB::Expr::ONE - next.bit_active).assert_zero(next.pow2);
        for l in 0..4 {
            trans.assert_eq(next.in_acc[l], local.in_acc[l] + next.pow2 * next.in_bits[l]);
            trans.assert_eq(
                next.out0_acc[l],
                local.out0_acc[l] + next.pow2 * next.out0_bits[l],
            );
            trans.assert_eq(
                next.out1_acc[l],
                local.out1_acc[l] + next.pow2 * next.out1_bits[l],
            );
            trans.assert_eq(next.fee_acc[l], local.fee_acc[l] + next.pow2 * next.fee_bits[l]);
            if l < 3 {
                trans.assert_eq(next.carry[l], local.carry[l]);
            }
        }

        let base = AB::Expr::from_u32(65536);
        let mut last = builder.when_last_row();
        last.assert_zero(local.bit_active);
        last.assert_one(local.emit_mult);
        let c0: AB::Expr = local.carry[0].into();
        let c1: AB::Expr = local.carry[1].into();
        let c2: AB::Expr = local.carry[2].into();
        last.assert_eq(
            local.out0_acc[0] + local.out1_acc[0] + local.fee_acc[0],
            local.in_acc[0] + c0.clone() * base.clone(),
        );
        last.assert_eq(
            local.out0_acc[1] + local.out1_acc[1] + local.fee_acc[1] + c0,
            local.in_acc[1] + c1.clone() * base.clone(),
        );
        last.assert_eq(
            local.out0_acc[2] + local.out1_acc[2] + local.fee_acc[2] + c1,
            local.in_acc[2] + c2.clone() * base,
        );
        last.assert_eq(
            local.out0_acc[3] + local.out1_acc[3] + local.fee_acc[3] + c2,
            local.in_acc[3],
        );
        for l in 0..4 {
            last.assert_eq(local.fee_acc[l], fee_pis[l].clone());
        }

        let mut fields: Vec<AB::Expr> = Vec::with_capacity(12);
        for l in 0..4 {
            fields.push(local.in_acc[l].into());
        }
        for l in 0..4 {
            fields.push(local.out0_acc[l].into());
        }
        for l in 0..4 {
            fields.push(local.out1_acc[l].into());
        }
        builder.push_interaction("cmyk_spend_vals", fields, Count::bounded(local.emit_mult.into(), 2));
    }
}

pub(crate) fn push_sponge_domain<AB: AirBuilder + InteractionBuilder>(
    builder: &mut AB,
    domain: u32,
    inputs: &[AB::Expr],
    states: &[[AB::Var; 16]],
    neg_act: &AB::Expr,
) {
    let n_chunks = inputs.len().div_ceil(8).max(1);
    debug_assert_eq!(states.len(), n_chunks);
    for (c_idx, st) in states.iter().enumerate() {
        let mut perm_in: Vec<AB::Expr> = Vec::with_capacity(16);
        if c_idx == 0 {
            for k in 0..8 {
                let inp = inputs.get(k).cloned().unwrap_or(AB::Expr::ZERO);
                perm_in.push(inp);
            }
            perm_in.push(AB::Expr::from_u32(domain));
            perm_in.push(AB::Expr::from_u32(inputs.len() as u32));
            for _ in 10..16 {
                perm_in.push(AB::Expr::ZERO);
            }
        } else {
            let prev = &states[c_idx - 1];
            for k in 0..8 {
                let inp = inputs.get(c_idx * 8 + k).cloned().unwrap_or(AB::Expr::ZERO);
                perm_in.push(prev[k].into() + inp);
            }
            for k in 8..16 {
                perm_in.push(prev[k].into());
            }
        }
        let mut bus = Vec::with_capacity(32);
        bus.extend(perm_in);
        for k in 0..16 {
            bus.push(st[k].into());
        }
        builder.push_interaction("cmyk_p2_perm", bus, Count::bounded(neg_act.clone(), 2));
    }
}

pub(crate) fn trace_sponge_domain<const N: usize>(
    perm: &Perm,
    p2_calls: &mut Vec<([Val; 16], Val)>,
    domain: u32,
    inputs: &[Val],
) -> ([[Val; 16]; N], Digest) {
    let n_chunks = inputs.len().div_ceil(8).max(1);
    assert_eq!(N, n_chunks);
    let mut states = [[Val::ZERO; 16]; N];
    let mut state = [Val::ZERO; 16];
    state[8] = Val::from_u32(domain);
    state[9] = Val::from_u32(inputs.len() as u32);
    for c_idx in 0..N {
        for k in 0..8 {
            if let Some(&v) = inputs.get(c_idx * 8 + k) {
                state[k] += v;
            }
        }
        p2_calls.push((state, Val::ONE));
        perm.permute_mut(&mut state);
        states[c_idx] = state;
    }
    let out: Digest = state[..8].try_into().unwrap();
    (states, out)
}

// ============================================================================
// 2. SpendBindingAir (consumes "cmyk_spend_vals" & "cmyk_owner_nk", emits "cmyk_imt_leaf")
