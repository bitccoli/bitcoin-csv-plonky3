use core::borrow::Borrow;
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use crate::p3::hash::{DOM_MK, DOM_NF, DOM_NOTE_CM, DOM_TX_SIGHASH};
use super::conservation::push_sponge_domain;

// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SpendBindRow<F> {
    pub in_limbs: [F; 4],
    pub out0_limbs: [F; 4],
    pub out1_limbs: [F; 4],
    pub asset: [F; 8],
    pub owner: [F; 8],
    pub nk: [F; 8],
    pub rho: [F; 8],
    pub out0_owner: [F; 8],
    pub out0_rho: [F; 8],
    pub out1_owner: [F; 8],
    pub out1_rho: [F; 8],
    pub in_cm_states: [[F; 16]; 7],
    pub out0_cm_states: [[F; 16]; 7],
    pub out1_cm_states: [[F; 16]; 7],
    pub mk_states: [[F; 16]; 2],
    pub nf_states: [[F; 16]; 1],
    pub sighash_states: [[F; 16]; 5],
    pub contract_id: [F; 8],
    pub state: [F; 8],
    pub params_hash: [F; 8],
    pub ctx_hash: [F; 8],
    pub prev_chain_head: [F; 8],
    pub epoch_limbs: [F; 4],
    pub active: F, // 1 on row 0, 0 on rows 1..127
}

pub(super) const SPEND_BIND_COLS: usize = 12 + 13 * 8 + 29 * 16 + 5; // 585 columns

impl<F> Borrow<SpendBindRow<F>> for [F] {
    fn borrow(&self) -> &SpendBindRow<F> {
        let (prefix, shorts, suffix) = unsafe { self.align_to::<SpendBindRow<F>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

#[derive(Clone)]
pub struct SpendBindingAir;

impl<F> BaseAir<F> for SpendBindingAir {
    fn width(&self) -> usize {
        SPEND_BIND_COLS
    }
    fn num_public_values(&self) -> usize {
        7 * 8 + 4 // in_cm, out0_cm, out1_cm, nullifier, contract_id, ctx_hash, prev_chain_head, epoch[4]
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for SpendBindingAir
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let pis: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let local: &SpendBindRow<AB::Var> = main.current_slice().borrow();
        let next: &SpendBindRow<AB::Var> = main.next_slice().borrow();

        builder.assert_bool(local.active);
        let in_cm = &local.in_cm_states[6][..8];
        let out0_cm = &local.out0_cm_states[6][..8];
        let out1_cm = &local.out1_cm_states[6][..8];
        let mk = &local.mk_states[1][..8];
        let nullifier = &local.nf_states[0][..8];

        let mut first = builder.when_first_row();
        first.assert_one(local.active);
        for i in 0..8 {
            first.assert_eq(in_cm[i], pis[i].clone());
            first.assert_eq(out0_cm[i], pis[8 + i].clone());
            first.assert_eq(out1_cm[i], pis[16 + i].clone());
            first.assert_eq(nullifier[i], pis[24 + i].clone());
            first.assert_eq(local.contract_id[i], pis[32 + i].clone());
            first.assert_eq(local.ctx_hash[i], pis[40 + i].clone());
            first.assert_eq(local.prev_chain_head[i], pis[48 + i].clone());
        }
        for i in 0..4 {
            first.assert_eq(local.epoch_limbs[i], pis[56 + i].clone());
        }

        let mut trans = builder.when_transition();
        trans.assert_zero(next.active);

        let neg_act: AB::Expr = -local.active.into();

        // 1. Consume conserved amounts from SpendConservationAir
        let mut val_fields: Vec<AB::Expr> = Vec::with_capacity(12);
        for l in 0..4 {
            val_fields.push(local.in_limbs[l].into());
        }
        for l in 0..4 {
            val_fields.push(local.out0_limbs[l].into());
        }
        for l in 0..4 {
            val_fields.push(local.out1_limbs[l].into());
        }
        builder.push_interaction("cmyk_spend_vals", val_fields, Count::bounded(neg_act.clone(), 2));

        // 2. Consume authenticated (owner, nk) from SpendCustodyAir
        let mut own_fields: Vec<AB::Expr> = Vec::with_capacity(16);
        for k in 0..8 {
            own_fields.push(local.owner[k].into());
        }
        for k in 0..8 {
            own_fields.push(local.nk[k].into());
        }
        builder.push_interaction("cmyk_owner_nk", own_fields, Count::bounded(neg_act.clone(), 2));

        // 3. Emit in_cm to SpendImt4Air
        let leaf_fields: Vec<AB::Expr> = (0..8).map(|k| in_cm[k].into()).collect();
        builder.push_interaction("cmyk_imt_leaf", leaf_fields, Count::bounded(local.active.into(), 2));

        // 3b. Consume contract_id from SpendVmAir ("csv_vm_bind") and emit derived 21-slot ctx ("csv_vm_ctx")
        let vm_bind_fields: Vec<AB::Expr> = (0..8).map(|k| local.contract_id[k].into()).collect();
        builder.push_interaction("csv_vm_bind", vm_bind_fields, Count::bounded(neg_act.clone(), 2));
        let mut vm_ctx_fields: Vec<AB::Expr> = Vec::with_capacity(21);
        for l in 0..4 {
            vm_ctx_fields.push(local.in_limbs[l].into());
        }
        for l in 0..4 {
            vm_ctx_fields.push(local.out0_limbs[l].into());
        }
        for l in 0..4 {
            vm_ctx_fields.push(local.out1_limbs[l].into());
        }
        for l in 0..4 {
            vm_ctx_fields.push(local.epoch_limbs[l].into());
        }
        vm_ctx_fields.push(local.asset[0].into());
        vm_ctx_fields.push(local.owner[0].into());
        vm_ctx_fields.push(local.out0_owner[0].into());
        vm_ctx_fields.push(local.state[0].into());
        vm_ctx_fields.push(local.params_hash[0].into());
        builder.push_interaction("csv_vm_ctx", vm_ctx_fields, Count::bounded(local.active.into(), 2));

        // 4. Constrain in_cm (with state, contract_id, params_hash), out0_cm, out1_cm
        let note_cm_inputs = |limbs: &[AB::Var; 4],
                              own: &[AB::Var; 8],
                              st: Option<&[AB::Var; 8]>,
                              cid: Option<&[AB::Var; 8]>,
                              ph: Option<&[AB::Var; 8]>,
                              rho: &[AB::Var; 8]| {
            let mut v: Vec<AB::Expr> = Vec::with_capacity(52);
            for l in 0..4 {
                v.push(limbs[l].into());
            }
            for k in 0..8 {
                v.push(local.asset[k].into());
            }
            for k in 0..8 {
                v.push(own[k].into());
            }
            for d in [st, cid, ph] {
                match d {
                    Some(arr) => {
                        for k in 0..8 {
                            v.push(arr[k].into());
                        }
                    }
                    None => {
                        for _ in 0..8 {
                            v.push(AB::Expr::ZERO);
                        }
                    }
                }
            }
            for k in 0..8 {
                v.push(rho[k].into());
            }
            v
        };
        let in_cm_in = note_cm_inputs(
            &local.in_limbs,
            &local.owner,
            Some(&local.state),
            Some(&local.contract_id),
            Some(&local.params_hash),
            &local.rho,
        );
        let o0_cm_in = note_cm_inputs(&local.out0_limbs, &local.out0_owner, None, None, None, &local.out0_rho);
        let o1_cm_in = note_cm_inputs(&local.out1_limbs, &local.out1_owner, None, None, None, &local.out1_rho);
        push_sponge_domain(builder, DOM_NOTE_CM, &in_cm_in, &local.in_cm_states, &neg_act);
        push_sponge_domain(builder, DOM_NOTE_CM, &o0_cm_in, &local.out0_cm_states, &neg_act);
        push_sponge_domain(builder, DOM_NOTE_CM, &o1_cm_in, &local.out1_cm_states, &neg_act);

        // 5. Constrain mk = H(DOM_MK, nk || in_cm) & nullifier = H(DOM_NF, mk || epoch)
        let mut mk_in: Vec<AB::Expr> = Vec::with_capacity(16);
        for k in 0..8 {
            mk_in.push(local.nk[k].into());
        }
        for k in 0..8 {
            mk_in.push(in_cm[k].into());
        }
        push_sponge_domain(builder, DOM_MK, &mk_in, &local.mk_states, &neg_act);

        let nf_in: Vec<AB::Expr> = (0..8).map(|k| mk[k].into()).collect();
        push_sponge_domain(builder, DOM_NF, &nf_in, &local.nf_states, &neg_act);

        // 6. Constrain tx_sighash = H(DOM_TX_SIGHASH, [in_cm, out0_cm, out1_cm, nullifier, epoch[4]])
        let mut sh_in: Vec<AB::Expr> = Vec::with_capacity(36);
        for k in 0..8 {
            sh_in.push(in_cm[k].into());
        }
        for k in 0..8 {
            sh_in.push(out0_cm[k].into());
        }
        for k in 0..8 {
            sh_in.push(out1_cm[k].into());
        }
        for k in 0..8 {
            sh_in.push(nullifier[k].into());
        }
        for i in 0..4 {
            sh_in.push(local.epoch_limbs[i].into());
        }
        push_sponge_domain(builder, DOM_TX_SIGHASH, &sh_in, &local.sighash_states, &neg_act);
    }
}

// ============================================================================
// 3. SpendImt4Air (248-bit 4-ary IMT inclusion, consumes "cmyk_imt_leaf")
