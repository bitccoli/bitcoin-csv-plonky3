use p3_batch_stark::{prove_batch, verify_batch, BatchProof, ProverData, StarkInstance};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;

use crate::p3::hash::{
    compress4_digest, poseidon2_perm, Digest, DOM_ADDR, DOM_CONTRACT, DOM_CUSTODY,
    DOM_IMT_NODE, DOM_MK, DOM_NF, DOM_NOTE_CM, DOM_TX_SIGHASH, IMT_DEPTH, ZERO_DIGEST,
};
use crate::p3::p2_bus::{build_p2_bus_trace, Poseidon2BusChip};
use crate::p3::{make_zk_p3_config, Val, ZkP3Config};

use super::binding::{SpendBindRow, SpendBindingAir, SPEND_BIND_COLS};
use super::conservation::{trace_sponge_domain, SpendConsRow, SpendConservationAir, SPEND_CONS_COLS};
use super::custody::{SpendCustodyAir, SpendCustodyRow, SPEND_CUSTODY_COLS};
use super::imt::{SpendImt4Air, SpendImtRow, SPEND_IMT_COLS};
use super::vm::{SpendVmAir, SpendVmRow, SPEND_VM_COLS};
use super::{
    compute_note_cm, compute_nullifier, compute_owner, compute_spend_vm_contract_id,
    compute_tx_sighash, encode_spend_vm_op, u64_to_limbs, SpendAirInstance, SpendBundle,
    SpendPublic, SpendVmOp, SpendWitness, SPEND_LOG_N, SPEND_ROWS, SPEND_VM_CTX_SLOTS,
    SPEND_VM_SLOTS, SPEND_VM_VERSION,
};

pub fn prove_spend(
    w: &SpendWitness,
    epoch: u64,
    prev_chain_head: Digest,
) -> Result<(SpendBundle, SpendPublic), &'static str> {
    if w.vm_ops.len() > SPEND_VM_SLOTS {
        return Err("SpendWitness.vm_ops exceeds 32 slots");
    }
    let expected_cid = compute_spend_vm_contract_id(&w.vm_ops);
    if w.contract_id != expected_cid {
        return Err("SpendWitness.contract_id does not match vm_ops");
    }
    let expected_sum = w
        .out0_val
        .checked_add(w.out1_val)
        .and_then(|s| s.checked_add(0))
        .ok_or("output overflow")?;
    if w.in_val < expected_sum {
        return Err("conservation violated: in_val < out0 + out1");
    }
    let fee = w.in_val - expected_sum;

    let owner = compute_owner(&w.owner_secret, &w.nk);
    let in_note_cm = compute_note_cm(
        w.in_val,
        &w.asset,
        &owner,
        &w.state,
        &w.contract_id,
        &w.params_hash,
        &w.rho,
    );
    let out0_cm = compute_note_cm(
        w.out0_val,
        &w.asset,
        &w.out0_owner,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &w.out0_rho,
    );
    let out1_cm = compute_note_cm(
        w.out1_val,
        &w.asset,
        &w.out1_owner,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &ZERO_DIGEST,
        &w.out1_rho,
    );
    let nullifier = compute_nullifier(&w.nk, &in_note_cm);
    let tx_sighash = compute_tx_sighash(&in_note_cm, &out0_cm, &out1_cm, &nullifier, epoch);

    // 1. SpendConservationAir trace (128 rows)
    let in_l = u64_to_limbs(w.in_val);
    let o0_l = u64_to_limbs(w.out0_val);
    let o1_l = u64_to_limbs(w.out1_val);
    let f_l = u64_to_limbs(fee);
    let mut carry = [0u32; 4];
    let mut c = 0u32;
    for l in 0..4 {
        let sum = o0_l[l] as u32 + o1_l[l] as u32 + f_l[l] as u32 + c;
        c = sum >> 16;
        carry[l] = c;
    }

    let mut cons_trace =
        RowMajorMatrix::new(vec![Val::ZERO; SPEND_ROWS * SPEND_CONS_COLS], SPEND_CONS_COLS);
    let (_, cons_rows, _) = unsafe { cons_trace.values.align_to_mut::<SpendConsRow<Val>>() };
    let mut pow2 = Val::ONE;
    let two = Val::from_u32(2);
    let (mut ia, mut o0a, mut o1a, mut fa) =
        ([Val::ZERO; 4], [Val::ZERO; 4], [Val::ZERO; 4], [Val::ZERO; 4]);
    for r in 0..SPEND_ROWS {
        let row = &mut cons_rows[r];
        row.pow2 = if r < 16 { pow2 } else { Val::ZERO };
        row.bit_active = if r < 16 { Val::ONE } else { Val::ZERO };
        row.row_idx = Val::from_u32(r as u32);
        row.emit_mult = if r == SPEND_ROWS - 1 { Val::ONE } else { Val::ZERO };
        for l in 0..4 {
            if r < 16 {
                row.in_bits[l] = Val::from_u32(((in_l[l] >> r) & 1) as u32);
                row.out0_bits[l] = Val::from_u32(((o0_l[l] >> r) & 1) as u32);
                row.out1_bits[l] = Val::from_u32(((o1_l[l] >> r) & 1) as u32);
                row.fee_bits[l] = Val::from_u32(((f_l[l] >> r) & 1) as u32);
                ia[l] += pow2 * row.in_bits[l];
                o0a[l] += pow2 * row.out0_bits[l];
                o1a[l] += pow2 * row.out1_bits[l];
                fa[l] += pow2 * row.fee_bits[l];
            }
            row.in_acc[l] = ia[l];
            row.out0_acc[l] = o0a[l];
            row.out1_acc[l] = o1a[l];
            row.fee_acc[l] = fa[l];
            row.carry[l] = Val::from_u32(carry[l]);
        }
        pow2 *= two;
    }

    // 2. SpendBindingAir trace (128 rows) + collect Poseidon2 sponge calls
    let perm = poseidon2_perm();
    let mut p2_calls: Vec<([Val; 16], Val)> = Vec::new();
    let note_cm_trace_in =
        |limbs: &[u16; 4], own: &Digest, st: &Digest, cid: &Digest, ph: &Digest, rho: &Digest| -> Vec<Val> {
            let mut v = Vec::with_capacity(52);
            for &l in limbs {
                v.push(Val::from_u32(l as u32));
            }
            v.extend_from_slice(&w.asset);
            v.extend_from_slice(own);
            v.extend_from_slice(st);
            v.extend_from_slice(cid);
            v.extend_from_slice(ph);
            v.extend_from_slice(rho);
            v
        };
    let (in_cm_states, in_cm_chk) = trace_sponge_domain::<7>(
        perm,
        &mut p2_calls,
        DOM_NOTE_CM,
        &note_cm_trace_in(&in_l, &owner, &w.state, &w.contract_id, &w.params_hash, &w.rho),
    );
    let (out0_cm_states, o0_chk) = trace_sponge_domain::<7>(
        perm,
        &mut p2_calls,
        DOM_NOTE_CM,
        &note_cm_trace_in(&o0_l, &w.out0_owner, &ZERO_DIGEST, &ZERO_DIGEST, &ZERO_DIGEST, &w.out0_rho),
    );
    let (out1_cm_states, o1_chk) = trace_sponge_domain::<7>(
        perm,
        &mut p2_calls,
        DOM_NOTE_CM,
        &note_cm_trace_in(&o1_l, &w.out1_owner, &ZERO_DIGEST, &ZERO_DIGEST, &ZERO_DIGEST, &w.out1_rho),
    );
    debug_assert_eq!(in_cm_chk, in_note_cm);
    debug_assert_eq!(o0_chk, out0_cm);
    debug_assert_eq!(o1_chk, out1_cm);

    let mut mk_in = Vec::with_capacity(16);
    mk_in.extend_from_slice(&w.nk);
    mk_in.extend_from_slice(&in_note_cm);
    let (mk_states, mk_chk) = trace_sponge_domain::<2>(perm, &mut p2_calls, DOM_MK, &mk_in);

    let ep_limbs = u64_to_limbs(epoch).map(|l| Val::from_u32(l as u32));
    let (nf_states, nf_chk) = trace_sponge_domain::<1>(perm, &mut p2_calls, DOM_NF, &mk_chk);
    debug_assert_eq!(nf_chk, nullifier);

    let mut sh_in = Vec::with_capacity(36);
    sh_in.extend_from_slice(&in_note_cm);
    sh_in.extend_from_slice(&out0_cm);
    sh_in.extend_from_slice(&out1_cm);
    sh_in.extend_from_slice(&nullifier);
    sh_in.extend_from_slice(&ep_limbs);
    let (sighash_states, sh_chk) =
        trace_sponge_domain::<5>(perm, &mut p2_calls, DOM_TX_SIGHASH, &sh_in);
    debug_assert_eq!(sh_chk, tx_sighash);

    let mut bind_trace =
        RowMajorMatrix::new(vec![Val::ZERO; SPEND_ROWS * SPEND_BIND_COLS], SPEND_BIND_COLS);
    let (_, bind_rows, _) = unsafe { bind_trace.values.align_to_mut::<SpendBindRow<Val>>() };
    bind_rows[0] = SpendBindRow {
        in_limbs: in_l.map(|x| Val::from_u32(x as u32)),
        out0_limbs: o0_l.map(|x| Val::from_u32(x as u32)),
        out1_limbs: o1_l.map(|x| Val::from_u32(x as u32)),
        asset: w.asset,
        owner,
        nk: w.nk,
        rho: w.rho,
        out0_owner: w.out0_owner,
        out0_rho: w.out0_rho,
        out1_owner: w.out1_owner,
        out1_rho: w.out1_rho,
        in_cm_states,
        out0_cm_states,
        out1_cm_states,
        mk_states,
        nf_states,
        sighash_states,
        contract_id: w.contract_id,
        state: w.state,
        params_hash: w.params_hash,
        ctx_hash: w.ctx_hash,
        prev_chain_head,
        epoch_limbs: ep_limbs,
        active: Val::ONE,
    };

    // 3. SpendImt4Air trace (128 rows) + collect Poseidon2 calls
    let mut trace_compress2 = |l: &Digest, r: &Digest, dom: u32| -> ([Val; 16], [Val; 16]) {
        let mut in1 = [Val::ZERO; 16];
        in1[..8].copy_from_slice(l);
        in1[8] = Val::from_u32(dom);
        in1[9] = Val::from_u32(16);
        let mut mid = in1;
        perm.permute_mut(&mut mid);
        p2_calls.push((in1, Val::ONE));

        let mut in2 = mid;
        for k in 0..8 {
            in2[k] += r[k];
        }
        let mut out = in2;
        perm.permute_mut(&mut out);
        p2_calls.push((in2, Val::ONE));
        (mid, out)
    };

    let mut imt_trace =
        RowMajorMatrix::new(vec![Val::ZERO; SPEND_ROWS * SPEND_IMT_COLS], SPEND_IMT_COLS);
    let (_, imt_rows, _) = unsafe { imt_trace.values.align_to_mut::<SpendImtRow<Val>>() };
    let mut cur = in_note_cm;
    for r in 0..SPEND_ROWS {
        if r < IMT_DEPTH {
            let (children, idx) = w.imt_path[r];
            if children[idx] != cur {
                return Err("IMT path leaf/child mismatch");
            }
            let dom = DOM_IMT_NODE.wrapping_add(r as u32);
            let (s01_mid, h01) = trace_compress2(&children[0], &children[1], dom);
            let (s23_mid, h23) = trace_compress2(&children[2], &children[3], dom);
            let h01_lo: Digest = h01[..8].try_into().unwrap();
            let h23_lo: Digest = h23[..8].try_into().unwrap();
            let (s_top_mid, next_state) = trace_compress2(&h01_lo, &h23_lo, dom);
            let next_hash: Digest = next_state[..8].try_into().unwrap();
            debug_assert_eq!(
                next_hash,
                compress4_digest(&children[0], &children[1], &children[2], &children[3], r as u32)
            );
            let mut sel = [Val::ZERO; 4];
            sel[idx] = Val::ONE;
            imt_rows[r] = SpendImtRow {
                cur,
                children,
                sel,
                s01_mid,
                h01,
                s23_mid,
                h23,
                s_top_mid,
                next_state,
                level: Val::from_u32(r as u32),
                is_first: if r == 0 { Val::ONE } else { Val::ZERO },
                is_active: Val::ONE,
            };
            cur = next_hash;
        } else {
            imt_rows[r] = SpendImtRow {
                cur,
                level: Val::from_u32(r as u32),
                ..Default::default()
            };
        }
    }
    let epoch_root = cur;
    // 4. SpendCustodyAir trace (128 rows) + custody Poseidon2 calls
    let (pk_states, owner_pk) =
        trace_sponge_domain::<1>(perm, &mut p2_calls, DOM_CUSTODY, &w.owner_secret);
    let mut nkc_in = Vec::with_capacity(16);
    nkc_in.extend_from_slice(&w.nk);
    nkc_in.extend_from_slice(&ZERO_DIGEST);
    let (nkc_states, nkc) = trace_sponge_domain::<2>(perm, &mut p2_calls, DOM_MK, &nkc_in);
    let mut addr_in = Vec::with_capacity(16);
    addr_in.extend_from_slice(&owner_pk);
    addr_in.extend_from_slice(&nkc);
    let (owner_states, owner_chk) =
        trace_sponge_domain::<2>(perm, &mut p2_calls, DOM_ADDR, &addr_in);
    debug_assert_eq!(owner_chk, owner);
    let mut auth_in = Vec::with_capacity(16);
    auth_in.extend_from_slice(&w.owner_secret);
    auth_in.extend_from_slice(&tx_sighash);
    let (auth_states, _) =
        trace_sponge_domain::<2>(perm, &mut p2_calls, DOM_CUSTODY, &auth_in);

    // 5. SpendVmAir trace (128 rows: 32 VM slots + chained Poseidon2 contract_id hash)
    let is_covenant = !w.vm_ops.is_empty();
    let mut vm_ctx = [Val::ZERO; SPEND_VM_CTX_SLOTS];
    for l in 0..4 {
        vm_ctx[l] = Val::from_u32(in_l[l] as u32);
        vm_ctx[4 + l] = Val::from_u32(o0_l[l] as u32);
        vm_ctx[8 + l] = Val::from_u32(o1_l[l] as u32);
        vm_ctx[12 + l] = ep_limbs[l];
    }
    vm_ctx[16] = w.asset[0];
    vm_ctx[17] = owner[0];
    vm_ctx[18] = w.out0_owner[0];
    vm_ctx[19] = w.state[0];
    vm_ctx[20] = w.params_hash[0];
    let mut vm_trace =
        RowMajorMatrix::new(vec![Val::ZERO; SPEND_ROWS * SPEND_VM_COLS], SPEND_VM_COLS);
    {
        use p3_field::Field as _;
        let (_, vm_rows, _) = unsafe { vm_trace.values.align_to_mut::<SpendVmRow<Val>>() };
        let mut regs = [Val::ZERO; 8];
        let mut h = ZERO_DIGEST;
        h[0] = Val::from_u32(SPEND_VM_VERSION);

        for r in 0..SPEND_ROWS {
            let row = &mut vm_rows[r];
            row.is_covenant = if is_covenant { Val::ONE } else { Val::ZERO };
            row.ctx = vm_ctx;
            row.is_first = if r == 0 { Val::ONE } else { Val::ZERO };
            row.is_vm_done = if r == SPEND_VM_SLOTS { Val::ONE } else { Val::ZERO };
            row.regs = regs;
            row.h = h;

            if r < SPEND_VM_SLOTS {
                row.slot = Val::from_u32(r as u32);
                row.is_vm_row = Val::ONE;
                row.is_last_vm = if r + 1 == SPEND_VM_SLOTS { Val::ONE } else { Val::ZERO };

                let op = if is_covenant {
                    w.vm_ops.get(r).copied().unwrap_or(SpendVmOp::Nop)
                } else {
                    SpendVmOp::Nop
                };
                let (dst, a, b, ctx_s, imm) = match op {
                    SpendVmOp::Nop => {
                        row.is_nop = Val::ONE;
                        (None, 0, 0, 0, Val::ZERO)
                    }
                    SpendVmOp::Ldi { dst, imm } => {
                        row.is_ldi = Val::ONE;
                        (Some(dst), 0, 0, 0, Val::from_u32(imm))
                    }
                    SpendVmOp::LdCtx { dst, slot } => {
                        if slot >= SPEND_VM_CTX_SLOTS {
                            return Err("SpendVmOp::LdCtx slot out of range");
                        }
                        row.is_ldctx = Val::ONE;
                        (Some(dst), 0, 0, slot, Val::from_u32(slot as u32))
                    }
                    SpendVmOp::Add { dst, a, b } => {
                        row.is_add = Val::ONE;
                        (Some(dst), a, b, 0, Val::ZERO)
                    }
                    SpendVmOp::Sub { dst, a, b } => {
                        row.is_sub = Val::ONE;
                        (Some(dst), a, b, 0, Val::ZERO)
                    }
                    SpendVmOp::Mul { dst, a, b } => {
                        row.is_mul = Val::ONE;
                        (Some(dst), a, b, 0, Val::ZERO)
                    }
                    SpendVmOp::Eq { dst, a, b } => {
                        row.is_eq = Val::ONE;
                        (Some(dst), a, b, 0, Val::ZERO)
                    }
                    SpendVmOp::IsZero { dst, a } => {
                        row.is_iszero = Val::ONE;
                        (Some(dst), a, 0, 0, Val::ZERO)
                    }
                    SpendVmOp::Assert { a } => {
                        row.is_assert = Val::ONE;
                        (None, a, 0, 0, Val::ZERO)
                    }
                };
                if a >= 8 || b >= 8 {
                    return Err("SpendVmOp register index out of range");
                }
                row.a_sel[a] = Val::ONE;
                row.b_sel[b] = Val::ONE;
                row.ctx_sel[ctx_s] = Val::ONE;
                row.imm = imm;
                if let Some(d) = dst {
                    if d >= 7 {
                        return Err("SpendVmOp cannot write r7");
                    }
                    row.dst_sel[d] = Val::ONE;
                }

                let va = regs[a];
                let vb = regs[b];
                let res = match op {
                    SpendVmOp::Nop => Val::ZERO,
                    SpendVmOp::Ldi { .. } => imm,
                    SpendVmOp::LdCtx { slot, .. } => vm_ctx[slot],
                    SpendVmOp::Add { .. } => va + vb,
                    SpendVmOp::Sub { .. } => va - vb,
                    SpendVmOp::Mul { .. } => va * vb,
                    SpendVmOp::Eq { .. } => {
                        let d = va - vb;
                        if d == Val::ZERO {
                            row.inv_aux = Val::ZERO;
                            Val::ONE
                        } else {
                            row.inv_aux = d.inverse();
                            Val::ZERO
                        }
                    }
                    SpendVmOp::IsZero { .. } => {
                        if va == Val::ZERO {
                            row.inv_aux = Val::ZERO;
                            Val::ONE
                        } else {
                            row.inv_aux = va.inverse();
                            Val::ZERO
                        }
                    }
                    SpendVmOp::Assert { .. } => {
                        if is_covenant && va != Val::ONE {
                            return Err("SpendVmAir ASSERT failed");
                        }
                        Val::ZERO
                    }
                };
                row.res = res;
                if let Some(d) = dst {
                    regs[d] = res;
                }

                if is_covenant {
                    let (op_word, imm_w) = encode_spend_vm_op(op);
                    let mut in16 = [Val::ZERO; 16];
                    in16[..8].copy_from_slice(&h);
                    in16[8] = op_word;
                    in16[9] = imm_w;
                    in16[10] = Val::from_u32(DOM_CONTRACT);
                    let out16 = perm.permute(in16);
                    row.p2_out = out16;
                    p2_calls.push((in16, Val::ONE));
                    h.copy_from_slice(&out16[..8]);
                }
            } else {
                row.slot = Val::from_u32(SPEND_VM_SLOTS as u32);
                row.is_nop = Val::ONE;
                row.a_sel[0] = Val::ONE;
                row.b_sel[0] = Val::ONE;
                row.ctx_sel[0] = Val::ONE;
            }
        }
    }

    let p2_trace = build_p2_bus_trace(p2_calls, SPEND_ROWS)?;

    let mut cust_trace = RowMajorMatrix::new(
        vec![Val::ZERO; SPEND_ROWS * SPEND_CUSTODY_COLS],
        SPEND_CUSTODY_COLS,
    );
    let (_, cust_rows, _) = unsafe { cust_trace.values.align_to_mut::<SpendCustodyRow<Val>>() };
    cust_rows[0] = SpendCustodyRow {
        owner_secret: w.owner_secret,
        nk: w.nk,
        tx_sighash,
        pk_states,
        nkc_states,
        owner_states,
        auth_states,
        active: Val::ONE,
    };

    let pub_vals = SpendPublic {
        in_note_cm,
        out0_cm,
        out1_cm,
        fee,
        nullifier,
        epoch_root,
        prev_chain_head,
        epoch,
        contract_id: w.contract_id,
        ctx_hash: w.ctx_hash,
    };
    let (cons_pis, bind_pis, imt_pis, cust_pis) = spend_public_vectors(&pub_vals);

    let a_cons = SpendAirInstance::Conservation(SpendConservationAir);
    let a_bind = SpendAirInstance::Binding(SpendBindingAir);
    let a_imt = SpendAirInstance::Imt4(SpendImt4Air);
    let a_cust = SpendAirInstance::Custody(SpendCustodyAir);
    let a_vm = SpendAirInstance::Vm(SpendVmAir);
    let a_p2 = SpendAirInstance::Poseidon2(Poseidon2BusChip);

    let instances = vec![
        StarkInstance {
            air: &a_cons,
            trace: &cons_trace,
            public_values: cons_pis,
        },
        StarkInstance {
            air: &a_bind,
            trace: &bind_trace,
            public_values: bind_pis,
        },
        StarkInstance {
            air: &a_imt,
            trace: &imt_trace,
            public_values: imt_pis,
        },
        StarkInstance {
            air: &a_cust,
            trace: &cust_trace,
            public_values: cust_pis,
        },
        StarkInstance {
            air: &a_vm,
            trace: &vm_trace,
            public_values: vec![],
        },
        StarkInstance {
            air: &a_p2,
            trace: &p2_trace,
            public_values: vec![],
        },
    ];

    let config = make_zk_p3_config();
    let prover_data =
        ProverData::from_instances(&config, &instances).map_err(|_| "spend prover data failed")?;
    let proof = prove_batch(&config, &instances, &prover_data)
        .map_err(|_| "spend ZK batch proof failed")?;
    let proof_bytes =
        postcard::to_allocvec(&proof).map_err(|_| "spend serialization failed")?;

    Ok((SpendBundle { proof_bytes }, pub_vals))
}

fn spend_public_vectors(p: &SpendPublic) -> (Vec<Val>, Vec<Val>, Vec<Val>, Vec<Val>) {
    let cons_pis = u64_to_limbs(p.fee)
        .into_iter()
        .map(|l| Val::from_u32(l as u32))
        .collect();
    let mut bind_pis = Vec::with_capacity(60);
    bind_pis.extend_from_slice(&p.in_note_cm);
    bind_pis.extend_from_slice(&p.out0_cm);
    bind_pis.extend_from_slice(&p.out1_cm);
    bind_pis.extend_from_slice(&p.nullifier);
    bind_pis.extend_from_slice(&p.contract_id);
    bind_pis.extend_from_slice(&p.ctx_hash);
    bind_pis.extend_from_slice(&p.prev_chain_head);
    for l in u64_to_limbs(p.epoch) {
        bind_pis.push(Val::from_u32(l as u32));
    }

    let imt_pis = p.epoch_root.to_vec();
    let tx_sighash =
        compute_tx_sighash(&p.in_note_cm, &p.out0_cm, &p.out1_cm, &p.nullifier, p.epoch);
    let cust_pis = tx_sighash.to_vec();
    (cons_pis, bind_pis, imt_pis, cust_pis)
}

pub fn verify_spend(bundle: &SpendBundle, pub_vals: &SpendPublic) -> bool {
    let Ok(proof) = postcard::from_bytes::<BatchProof<ZkP3Config>>(&bundle.proof_bytes) else {
        return false;
    };
    let airs = vec![
        SpendAirInstance::Conservation(SpendConservationAir),
        SpendAirInstance::Binding(SpendBindingAir),
        SpendAirInstance::Imt4(SpendImt4Air),
        SpendAirInstance::Custody(SpendCustodyAir),
        SpendAirInstance::Vm(SpendVmAir),
        SpendAirInstance::Poseidon2(Poseidon2BusChip),
    ];
    let degrees = vec![SPEND_LOG_N; 6];
    let (c_pis, b_pis, i_pis, cu_pis) = spend_public_vectors(pub_vals);
    let pvs = vec![c_pis, b_pis, i_pis, cu_pis, vec![], vec![]];
    let config = make_zk_p3_config();
    let Ok(prover_data) = ProverData::from_airs_and_degrees(&config, &airs, &degrees) else {
        return false;
    };
    verify_batch(&config, &airs, &proof, &pvs, &prover_data.common).is_ok()
}

/// Proves a shielded 2-asset atomic swap by binding both independent-asset legs to
/// the same `DOM_SWAP_BIND` `ctx_hash` inside `SpendBindingAir`.
pub fn prove_atomic_swap(
    w_a: &SpendWitness,
    w_b: &SpendWitness,
    epoch: u64,
    prev_chain_head: Digest,
) -> Result<super::AtomicSwapBundle, &'static str> {
    if w_a.asset == w_b.asset {
        return Err("atomic swap legs must spend distinct assets");
    }
    let leg_cms = |w: &SpendWitness| -> (Digest, Digest, Digest) {
        let owner = compute_owner(&w.owner_secret, &w.nk);
        let in_cm = compute_note_cm(
            w.in_val,
            &w.asset,
            &owner,
            &w.state,
            &w.contract_id,
            &w.params_hash,
            &w.rho,
        );
        let out0_cm = compute_note_cm(
            w.out0_val,
            &w.asset,
            &w.out0_owner,
            &ZERO_DIGEST,
            &ZERO_DIGEST,
            &ZERO_DIGEST,
            &w.out0_rho,
        );
        let out1_cm = compute_note_cm(
            w.out1_val,
            &w.asset,
            &w.out1_owner,
            &ZERO_DIGEST,
            &ZERO_DIGEST,
            &ZERO_DIGEST,
            &w.out1_rho,
        );
        (in_cm, out0_cm, out1_cm)
    };
    let (a_in, a_o0, a_o1) = leg_cms(w_a);
    let (b_in, b_o0, b_o1) = leg_cms(w_b);
    let swap_ctx = super::compute_swap_ctx_hash(&a_in, &a_o0, &a_o1, &b_in, &b_o0, &b_o1, epoch);

    let mut wa = w_a.clone();
    wa.ctx_hash = swap_ctx;
    let mut wb = w_b.clone();
    wb.ctx_hash = swap_ctx;

    let leg_a = prove_spend(&wa, epoch, prev_chain_head)?;
    let leg_b = prove_spend(&wb, epoch, prev_chain_head)?;
    if leg_a.1.nullifier == leg_b.1.nullifier {
        return Err("atomic swap legs must have distinct nullifiers");
    }
    Ok(super::AtomicSwapBundle { leg_a, leg_b })
}

/// Verifies a shielded 2-asset [`AtomicSwapBundle`], ensuring both legs match
/// on `(epoch, prev_chain_head)`, have distinct nullifiers, share the exact
/// `DOM_SWAP_BIND` `ctx_hash`, and pass full ZK-STARK verification.
pub fn verify_atomic_swap(swap: &super::AtomicSwapBundle) -> bool {
    let (ref ba, ref pa) = swap.leg_a;
    let (ref bb, ref pb) = swap.leg_b;
    if pa.epoch != pb.epoch
        || pa.prev_chain_head != pb.prev_chain_head
        || pa.nullifier == pb.nullifier
    {
        return false;
    }
    let expected_ctx = super::compute_swap_ctx_hash(
        &pa.in_note_cm,
        &pa.out0_cm,
        &pa.out1_cm,
        &pb.in_note_cm,
        &pb.out0_cm,
        &pb.out1_cm,
        pa.epoch,
    );
    if pa.ctx_hash != expected_ctx || pb.ctx_hash != expected_ctx {
        return false;
    }
    verify_spend(ba, pa) && verify_spend(bb, pb)
}
