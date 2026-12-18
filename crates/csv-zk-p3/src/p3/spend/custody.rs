use core::borrow::Borrow;
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use crate::p3::hash::{DOM_ADDR, DOM_CUSTODY, DOM_MK};
use super::conservation::push_sponge_domain;

// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SpendCustodyRow<F> {
    pub owner_secret: [F; 8],
    pub nk: [F; 8],
    pub tx_sighash: [F; 8],
    pub pk_states: [[F; 16]; 1],
    pub nkc_states: [[F; 16]; 2],
    pub owner_states: [[F; 16]; 2],
    pub auth_states: [[F; 16]; 2],
    pub active: F,
}

pub(super) const SPEND_CUSTODY_COLS: usize = 3 * 8 + 7 * 16 + 1; // 137 columns

impl<F> Borrow<SpendCustodyRow<F>> for [F] {
    fn borrow(&self) -> &SpendCustodyRow<F> {
        let (prefix, shorts, suffix) = unsafe { self.align_to::<SpendCustodyRow<F>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

#[derive(Clone)]
pub struct SpendCustodyAir;

impl<F> BaseAir<F> for SpendCustodyAir {
    fn width(&self) -> usize {
        SPEND_CUSTODY_COLS
    }
    fn num_public_values(&self) -> usize {
        8 // tx_sighash[0..8]
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for SpendCustodyAir
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let pis: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let local: &SpendCustodyRow<AB::Var> = main.current_slice().borrow();
        let next: &SpendCustodyRow<AB::Var> = main.next_slice().borrow();

        builder.assert_bool(local.active);
        let mut first = builder.when_first_row();
        first.assert_one(local.active);
        for k in 0..8 {
            first.assert_eq(local.tx_sighash[k], pis[k].clone());
        }
        builder.when_transition().assert_zero(next.active);

        let neg_act: AB::Expr = -local.active.into();

        // 1. owner_pk = H(DOM_CUSTODY, owner_secret)
        let pk_in: Vec<AB::Expr> = local.owner_secret.iter().map(|&x| x.into()).collect();
        push_sponge_domain(builder, DOM_CUSTODY, &pk_in, &local.pk_states, &neg_act);

        // 2. nkc = H(DOM_MK, nk || 0)
        let mut nkc_in: Vec<AB::Expr> = Vec::with_capacity(16);
        for k in 0..8 {
            nkc_in.push(local.nk[k].into());
        }
        for _ in 0..8 {
            nkc_in.push(AB::Expr::ZERO);
        }
        push_sponge_domain(builder, DOM_MK, &nkc_in, &local.nkc_states, &neg_act);

        // 3. owner = H(DOM_ADDR, owner_pk || nkc)
        let owner_pk = &local.pk_states[0][..8];
        let nkc = &local.nkc_states[1][..8];
        let mut addr_in: Vec<AB::Expr> = Vec::with_capacity(16);
        for k in 0..8 {
            addr_in.push(owner_pk[k].into());
        }
        for k in 0..8 {
            addr_in.push(nkc[k].into());
        }
        push_sponge_domain(builder, DOM_ADDR, &addr_in, &local.owner_states, &neg_act);

        // 4. auth_sig = H(DOM_CUSTODY, owner_secret || tx_sighash)
        let mut auth_in: Vec<AB::Expr> = Vec::with_capacity(16);
        for k in 0..8 {
            auth_in.push(local.owner_secret[k].into());
        }
        for k in 0..8 {
            auth_in.push(local.tx_sighash[k].into());
        }
        push_sponge_domain(builder, DOM_CUSTODY, &auth_in, &local.auth_states, &neg_act);

        // 5. Emit authenticated (owner, nk) to SpendBindingAir
        let owner = &local.owner_states[1][..8];
        let mut own_fields: Vec<AB::Expr> = Vec::with_capacity(16);
        for k in 0..8 {
            own_fields.push(owner[k].into());
        }
        for k in 0..8 {
            own_fields.push(local.nk[k].into());
        }
        builder.push_interaction("cmyk_owner_nk", own_fields, Count::bounded(local.active.into(), 2));
    }
}

// ============================================================================
// 5. SpendVmAir (32-slot covenant VM bound to contract_id + derived TxCtx)
// ============================================================================


