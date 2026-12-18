use core::borrow::Borrow;
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use crate::p3::hash::{DOM_IMT_NODE, IMT_DEPTH};

// ============================================================================

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SpendImtRow<F> {
    pub cur: [F; 8],
    pub children: [[F; 8]; 4],
    pub sel: [F; 4],
    pub s01_mid: [F; 16],
    pub h01: [F; 16],
    pub s23_mid: [F; 16],
    pub h23: [F; 16],
    pub s_top_mid: [F; 16],
    pub next_state: [F; 16],
    pub level: F,
    pub is_first: F,  // 1 on row 0
    pub is_active: F, // 1 on rows 0..7 (pinned by level)
}

pub(super) const SPEND_IMT_COLS: usize = 8 + 32 + 4 + 6 * 16 + 3; // 143 columns

impl<F> Borrow<SpendImtRow<F>> for [F] {
    fn borrow(&self) -> &SpendImtRow<F> {
        let (prefix, shorts, suffix) = unsafe { self.align_to::<SpendImtRow<F>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

#[derive(Clone)]
pub struct SpendImt4Air;

impl<F> BaseAir<F> for SpendImt4Air {
    fn width(&self) -> usize {
        SPEND_IMT_COLS
    }
    fn num_public_values(&self) -> usize {
        8 // epoch_root[0..8]
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for SpendImt4Air
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let pis: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let local: &SpendImtRow<AB::Var> = main.current_slice().borrow();
        let next: &SpendImtRow<AB::Var> = main.next_slice().borrow();

        builder.assert_bool(local.is_first);
        builder.assert_bool(local.is_active);
        for i in 0..4 {
            builder.assert_bool(local.sel[i]);
        }

        let mut first = builder.when_first_row();
        first.assert_one(local.is_first);
        first.assert_one(local.is_active);
        first.assert_zero(local.level);

        let mut trans = builder.when_transition();
        trans.assert_zero(next.is_first);
        trans.assert_eq(next.level, local.level + AB::Expr::ONE);
        trans.assert_zero(
            (local.level - AB::Expr::from_u32((IMT_DEPTH - 1) as u32))
                * (local.is_active - next.is_active),
        );
        // Active rows satisfy cur' == next_state[0..8]; padding rows carry cur unchanged to last row
        for k in 0..8 {
            trans
                .when(local.is_active)
                .assert_eq(next.cur[k], local.next_state[k]);
            trans
                .when(AB::Expr::ONE - local.is_active)
                .assert_eq(next.cur[k], local.cur[k]);
        }

        // One-hot child selector on active rows
        let sel_sum: AB::Expr = local.sel.iter().map(|&s| s.into()).sum();
        builder.when(local.is_active).assert_one(sel_sum);
        for k in 0..8 {
            let mut chosen = AB::Expr::ZERO;
            for i in 0..4 {
                chosen += local.sel[i] * local.children[i][k];
            }
            builder.when(local.is_active).assert_eq(local.cur[k], chosen);
        }

        let mut last = builder.when_last_row();
        last.assert_zero(local.is_active);
        for k in 0..8 {
            last.assert_eq(local.cur[k], pis[k].clone());
        }

        let leaf_fields: Vec<AB::Expr> = local.cur.iter().map(|&x| x.into()).collect();
        builder.push_interaction(
            "cmyk_imt_leaf",
            leaf_fields,
            Count::bounded(-local.is_first.into(), 2),
        );

        // Constrain all 6 Poseidon2 permutations for compress4_digest(c0, c1, c2, c3, level)
        let dom_expr: AB::Expr = AB::Expr::from_u32(DOM_IMT_NODE) + local.level;
        let len16 = AB::Expr::from_u32(16);
        let neg_act = -local.is_active.into();

        let push_compress2 = |b: &mut AB,
                              l: &[AB::Var; 8],
                              r: &[AB::Var; 8],
                              mid: &[AB::Var; 16],
                              out: &[AB::Var; 16]| {
            let mut in1: Vec<AB::Expr> = Vec::with_capacity(32);
            for k in 0..8 {
                in1.push(l[k].into());
            }
            in1.push(dom_expr.clone());
            in1.push(len16.clone());
            for _ in 0..6 {
                in1.push(AB::Expr::ZERO);
            }
            for k in 0..16 {
                in1.push(mid[k].into());
            }
            b.push_interaction("cmyk_p2_perm", in1, Count::bounded(neg_act.clone(), 2));

            let mut in2: Vec<AB::Expr> = Vec::with_capacity(32);
            for k in 0..8 {
                in2.push(mid[k].into() + r[k].into());
            }
            for k in 8..16 {
                in2.push(mid[k].into());
            }
            for k in 0..16 {
                in2.push(out[k].into());
            }
            b.push_interaction("cmyk_p2_perm", in2, Count::bounded(neg_act.clone(), 2));
        };

        push_compress2(
            builder,
            &local.children[0],
            &local.children[1],
            &local.s01_mid,
            &local.h01,
        );
        push_compress2(
            builder,
            &local.children[2],
            &local.children[3],
            &local.s23_mid,
            &local.h23,
        );
        let h01_lo: [AB::Var; 8] = local.h01[..8].try_into().unwrap();
        let h23_lo: [AB::Var; 8] = local.h23[..8].try_into().unwrap();
        push_compress2(builder, &h01_lo, &h23_lo, &local.s_top_mid, &local.next_state);
    }
}

// ============================================================================
// 4. SpendCustodyAir (constrains owner_secret + nk -> owner & auth_sig)
