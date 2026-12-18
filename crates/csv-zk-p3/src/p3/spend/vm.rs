use core::borrow::Borrow;
use p3_air::{Air, AirBuilder, BaseAir, PermutationAirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use crate::p3::hash::DOM_CONTRACT;
use super::SPEND_VM_CTX_SLOTS;


#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SpendVmRow<F> {
    pub regs: [F; 8],
    pub ctx: [F; SPEND_VM_CTX_SLOTS], // 4*4 16-bit limbs (in, out0, out1, epoch) + asset[0], owner[0], out0_owner[0], state[0], params_hash[0]
    pub h: [F; 8],
    pub p2_out: [F; 16],
    pub is_covenant: F,
    pub slot: F,
    pub is_vm_row: F,  // 1 on rows 0..31, 0 on rows 32..127
    pub is_last_vm: F, // 1 on row 31
    pub is_vm_done: F, // 1 on row 32
    pub is_first: F,   // 1 on row 0
    pub is_nop: F,
    pub is_ldi: F,
    pub is_ldctx: F,
    pub is_add: F,
    pub is_sub: F,
    pub is_mul: F,
    pub is_eq: F,
    pub is_iszero: F,
    pub is_assert: F,
    pub dst_sel: [F; 7],
    pub a_sel: [F; 8],
    pub b_sel: [F; 8],
    pub ctx_sel: [F; SPEND_VM_CTX_SLOTS],
    pub imm: F,
    pub inv_aux: F,
    pub res: F,
}

pub(super) const SPEND_VM_COLS: usize = 8 + SPEND_VM_CTX_SLOTS + 8 + 16 + 6 + 9 + 7 + 8 + 8 + SPEND_VM_CTX_SLOTS + 3; // 115 columns

impl<F> Borrow<SpendVmRow<F>> for [F] {
    fn borrow(&self) -> &SpendVmRow<F> {
        let (prefix, shorts, suffix) = unsafe { self.align_to::<SpendVmRow<F>>() };
        debug_assert!(prefix.is_empty() && suffix.is_empty() && shorts.len() == 1);
        &shorts[0]
    }
}

#[derive(Clone)]
pub struct SpendVmAir;

impl<F> BaseAir<F> for SpendVmAir {
    fn width(&self) -> usize {
        SPEND_VM_COLS
    }
    fn num_public_values(&self) -> usize {
        0
    }
}

impl<AB: AirBuilder + PermutationAirBuilder + InteractionBuilder> Air<AB> for SpendVmAir
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: &SpendVmRow<AB::Var> = main.current_slice().borrow();
        let next: &SpendVmRow<AB::Var> = main.next_slice().borrow();

        builder.assert_bool(local.is_covenant);
        builder.assert_bool(local.is_vm_row);
        builder.assert_bool(local.is_last_vm);
        builder.assert_bool(local.is_vm_done);
        builder.assert_bool(local.is_first);
        builder.assert_zero(local.regs[7]);

        let mut first = builder.when_first_row();
        first.assert_one(local.is_first);
        first.assert_one(local.is_vm_row);
        first.assert_zero(local.is_vm_done);
        first.assert_zero(local.slot);
        for r in 0..7 {
            first.assert_zero(local.regs[r]);
        }
        first.assert_eq(local.h[0], AB::Expr::ONE);
        for k in 1..8 {
            first.assert_zero(local.h[k]);
        }

        // Row schedule across transitions
        {
            let mut trans = builder.when_transition();
            trans.assert_zero(next.is_first);
            trans.assert_eq(next.is_covenant, local.is_covenant);
            for i in 0..SPEND_VM_CTX_SLOTS {
                trans.assert_eq(next.ctx[i], local.ctx[i]);
            }
            trans.assert_eq(next.slot, local.slot + local.is_vm_row);
            trans.assert_eq(next.is_vm_row, local.is_vm_row - local.is_last_vm);
            trans.assert_eq(next.is_vm_done, local.is_last_vm);
        }

        // Pin is_last_vm to slot == 31 and ensure VM execution terminates before the last row
        builder.assert_zero(local.is_last_vm * (local.slot - AB::Expr::from_u32(31)));
        builder.assert_zero(local.is_last_vm * (AB::Expr::ONE - local.is_vm_row));
        builder.when_last_row().assert_zero(local.is_vm_row);

        // Consume derived 21-slot ctx on row 0 ("csv_vm_ctx")
        let ctx_fields: Vec<AB::Expr> = (0..SPEND_VM_CTX_SLOTS).map(|i| local.ctx[i].into()).collect();
        builder.push_interaction(
            "csv_vm_ctx",
            ctx_fields,
            Count::bounded(-local.is_first.into(), 2),
        );

        // Emit bound contract_id on row 32 ("csv_vm_bind"): 0 if plain, h if covenant
        let vm_bind_fields: Vec<AB::Expr> = (0..8)
            .map(|k| local.is_covenant * local.h[k])
            .collect();
        builder.push_interaction(
            "csv_vm_bind",
            vm_bind_fields,
            Count::bounded(local.is_vm_done.into(), 2),
        );

        // One-hot opcode flags
        let ops = [
            local.is_nop,
            local.is_ldi,
            local.is_ldctx,
            local.is_add,
            local.is_sub,
            local.is_mul,
            local.is_eq,
            local.is_iszero,
            local.is_assert,
        ];
        for f in ops {
            builder.assert_bool(f);
        }
        let op_sum: AB::Expr = ops.into_iter().map(Into::into).sum();
        builder.assert_one(op_sum);

        // Register selectors
        for d in local.dst_sel {
            builder.assert_bool(d);
        }
        for s in local.a_sel {
            builder.assert_bool(s);
        }
        for s in local.b_sel {
            builder.assert_bool(s);
        }
        for s in local.ctx_sel {
            builder.assert_bool(s);
        }
        let dst_sum: AB::Expr = local.dst_sel.into_iter().map(Into::into).sum();
        let a_sum: AB::Expr = local.a_sel.into_iter().map(Into::into).sum();
        let b_sum: AB::Expr = local.b_sel.into_iter().map(Into::into).sum();
        let ctx_sum: AB::Expr = local.ctx_sel.into_iter().map(Into::into).sum();
        let writes: AB::Expr = local.is_ldi
            + local.is_ldctx
            + local.is_add
            + local.is_sub
            + local.is_mul
            + local.is_eq
            + local.is_iszero;
        builder.assert_eq(dst_sum, writes);
        builder.assert_one(a_sum);
        builder.assert_one(b_sum);
        builder.assert_one(ctx_sum);

        let op_a: AB::Expr = (0..8).map(|i| local.a_sel[i] * local.regs[i]).sum();
        let op_b: AB::Expr = (0..8).map(|i| local.b_sel[i] * local.regs[i]).sum();
        let ctx_idx: AB::Expr = (0..SPEND_VM_CTX_SLOTS)
            .map(|i| local.ctx_sel[i] * AB::Expr::from_u32(i as u32))
            .sum();
        builder.assert_zero(local.is_ldctx * (local.imm - ctx_idx));
        let ctx_val: AB::Expr = (0..SPEND_VM_CTX_SLOTS)
            .map(|i| local.ctx_sel[i] * local.ctx[i])
            .sum();

        // Arithmetic & boolean result constraints
        builder.assert_zero(local.is_ldi * (local.res - local.imm));
        builder.assert_zero(local.is_ldctx * (local.res - ctx_val));
        builder.assert_zero(local.is_add * (local.res - (op_a.clone() + op_b.clone())));
        builder.assert_zero(local.is_sub * (local.res - (op_a.clone() - op_b.clone())));
        builder.assert_zero(local.is_mul * (local.res - op_a.clone() * op_b.clone()));

        let diff_eq = op_a.clone() - op_b;
        builder.assert_zero(local.is_eq * diff_eq.clone() * local.res);
        builder.assert_zero(local.is_eq * (diff_eq * local.inv_aux - (AB::Expr::ONE - local.res)));
        builder.assert_zero(local.is_iszero * op_a.clone() * local.res);
        builder.assert_zero(local.is_iszero * (op_a.clone() * local.inv_aux - (AB::Expr::ONE - local.res)));

        // ASSERT must pass when is_covenant == 1 and is_vm_row == 1
        builder.assert_zero(
            local.is_covenant * local.is_vm_row * local.is_assert * (AB::Expr::ONE - op_a),
        );

        // Register update on active VM rows
        {
            let mut trans = builder.when_transition();
            for r in 0..7 {
                let upd = local.regs[r] + local.dst_sel[r] * (local.res - local.regs[r]);
                trans.assert_zero(local.is_vm_row * (next.regs[r] - upd));
            }
        }

        // Chained Poseidon2 contract hash across rows 0..31 when is_covenant == 1
        let tag_expr: AB::Expr = (0..9)
            .map(|t| ops[t] * AB::Expr::from_u32((t as u32) * 512))
            .sum();
        let dst_idx: AB::Expr = (0..7)
            .map(|i| local.dst_sel[i] * AB::Expr::from_u32((i as u32) * 64))
            .sum();
        let a_idx: AB::Expr = (0..8)
            .map(|i| local.a_sel[i] * AB::Expr::from_u32((i as u32) * 8))
            .sum();
        let b_idx: AB::Expr = (0..8)
            .map(|i| local.b_sel[i] * AB::Expr::from_u32(i as u32))
            .sum();
        let op_word = tag_expr + dst_idx + a_idx + b_idx;

        let mut p2_fields: Vec<AB::Expr> = Vec::with_capacity(32);
        for k in 0..8 {
            p2_fields.push(local.h[k].into());
        }
        p2_fields.push(op_word);
        p2_fields.push(local.imm.into());
        p2_fields.push(AB::Expr::from_u32(DOM_CONTRACT));
        for _ in 0..5 {
            p2_fields.push(AB::Expr::ZERO);
        }
        for k in 0..16 {
            p2_fields.push(local.p2_out[k].into());
        }
        let vm_p2_mult = local.is_vm_row * local.is_covenant;
        builder.push_interaction(
            "cmyk_p2_perm",
            p2_fields,
            Count::bounded(-vm_p2_mult, 2),
        );
        let mut trans = builder.when_transition();
        for k in 0..8 {
            trans.assert_zero(local.is_vm_row * local.is_covenant * (next.h[k] - local.p2_out[k]));
        }
    }
}

// ============================================================================
// Unified Batch Wrapper + Prove / Verify
