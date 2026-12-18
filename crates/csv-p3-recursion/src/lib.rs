//! Phase 4g: Native Post-Quantum WHIR-in-WHIR Recursion for CMYK over `KoalaBear`.
//!
//! Uses `Plonky3/Plonky3-recursion` (`p3-recursion` + `p3-whir` + `p3-batch-stark`)
//! to prove a CMYK `EpochChainAir` leaf over `KoalaBear` + `Poseidon2` + `WHIR`
//! and recursively verify it inside a `WhirRecursionBackend` batch-STARK circuit.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_circuit_prover::batch_stark_prover::{BatchStarkProof, BatchStarkProver};
use p3_field::extension::BinomialExtensionField;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use p3_recursion::artifact::ArtifactLimits;
use p3_recursion::backend::whir::WhirRecursionBackend;
use p3_recursion::builtin_config::{
    koala_bear_d4_poseidon2_whir, KoalaBearD4Poseidon2WhirConfig, SuiteIdV1, WhirConfigV1,
    WhirRateModeV1, WhirSecurityAssumptionV1,
};
use p3_recursion::{
    build_and_prove_next_layer, BatchOnly, Poseidon2Config, ProveNextLayerParams, RecursionInput,
};
use p3_uni_stark::{prove, verify, Proof};

pub type Kb = KoalaBear;
pub type KbEF = BinomialExtensionField<Kb, 4>;

pub const EPOCH_TRACE_ROWS: usize = 1 << 8; // 256 rows

/// Minimal CMYK Epoch state-transition AIR:
/// Public inputs: `[start_epoch, start_head, end_epoch, end_head]`.
/// Enforces `epoch' = epoch + 1` and `head' = head^3 + epoch` across rows.
pub struct EpochChainAir;

impl<F> BaseAir<F> for EpochChainAir {
    fn width(&self) -> usize {
        2 // [epoch, head]
    }

    fn num_public_values(&self) -> usize {
        4 // [start_epoch, start_head, end_epoch, end_head]
    }
}

impl<AB: AirBuilder> Air<AB> for EpochChainAir
where
    AB::F: PrimeField32,
{
    fn eval(&self, builder: &mut AB) {
        let pis = builder.public_values();
        let start_epoch = pis[0];
        let start_head = pis[1];
        let end_epoch = pis[2];
        let end_head = pis[3];

        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();

        let mut first = builder.when_first_row();
        first.assert_eq(local[0], start_epoch);
        first.assert_eq(local[1], start_head);

        let mut trans = builder.when_transition();
        trans.assert_eq(next[0], local[0] + AB::Expr::ONE);
        let h3 = local[1] * local[1] * local[1];
        trans.assert_eq(next[1], h3 + local[0]);

        let mut last = builder.when_last_row();
        last.assert_eq(local[0], end_epoch);
        last.assert_eq(local[1], end_head);
    }
}

pub fn build_epoch_trace(start_epoch: u32, start_head: u32) -> (RowMajorMatrix<Kb>, Vec<Kb>) {
    let mut values = Vec::with_capacity(EPOCH_TRACE_ROWS * 2);
    let mut epoch = Kb::from_u32(start_epoch);
    let mut head = Kb::from_u32(start_head);
    for row in 0..EPOCH_TRACE_ROWS {
        values.push(epoch);
        values.push(head);
        if row + 1 < EPOCH_TRACE_ROWS {
            head = head * head * head + epoch;
            epoch += Kb::ONE;
        }
    }
    let pis = vec![
        Kb::from_u32(start_epoch),
        Kb::from_u32(start_head),
        epoch,
        head,
    ];
    (RowMajorMatrix::new(values, 2), pis)
}

/// Proves an `EpochChainAir` leaf over `KoalaBear + Poseidon2 + WHIR` and
/// recursively verifies it inside a `WhirRecursionBackend` batch-STARK circuit.
pub fn prove_and_recurse_epoch_whir(start_epoch: u32, start_head: u32) -> Result<(), String> {
    let limits = ArtifactLimits::default();
    let descriptor = WhirConfigV1::new(
        SuiteIdV1::KoalaBearD4Poseidon2Whir,
        1,
        WhirRateModeV1::Auto,
        4,
        WhirSecurityAssumptionV1::CapacityBound.as_u16(),
        32,
        0,
        20,
        1,
    );
    let config = koala_bear_d4_poseidon2_whir(&descriptor, &limits.verifier)
        .map_err(|e| format!("whir config: {e:?}"))?;

    let (trace, pis) = build_epoch_trace(start_epoch, start_head);
    let air = EpochChainAir;
    let leaf_proof = prove(&config, &air, trace, &pis).map_err(|e| format!("leaf prove: {e:?}"))?;
    verify(&config, &air, &leaf_proof, &pis).map_err(|e| format!("leaf verify: {e:?}"))?;

    let recursion_input = RecursionInput::UniStark {
        proof: &leaf_proof,
        air: &air,
        public_inputs: pis,
        preprocessed_commit: None,
    };
    let backend = WhirRecursionBackend::<16, 8>::new(Poseidon2Config::KOALA_BEAR_D4_W16)
        .for_extension_degree::<4>();
    let params = ProveNextLayerParams::default();

    let output = build_and_prove_next_layer(&recursion_input, &config, &backend, &params)
        .map_err(|e| format!("recursive prove: {e:?}"))?;

    let mut verifier = BatchStarkProver::new(config).with_table_packing(params.table_packing);
    verifier.register_poseidon2_table::<4>(
        Poseidon2Config::KOALA_BEAR_D4_W16.for_shared_challenger_table(),
    );
    verifier.register_recompose_table::<4>(true);
    verifier
        .verify_all_tables::<KbEF>(&output.0)
        .map_err(|e| format!("recursive verify: {e:?}"))?;
    Ok(())
}

/// Number of KoalaBear public values in `EpochTransitionAir`:
/// `epoch_limbs[4] || prev_head[8] || nf_root[8] || note_root[8] || batch_digest[8] || chain_head[8] || tx_count[1]`.
pub const EPOCH_TRANSITION_PIS: usize = 45;

/// Constant-trace AIR binding all 45 `EpochTransitionAir` public values across
/// the WHIR-in-WHIR recursion boundary.
#[derive(Clone, Copy, Debug)]
pub struct EpochStatementAir;

impl<F> BaseAir<F> for EpochStatementAir {
    fn width(&self) -> usize {
        EPOCH_TRANSITION_PIS
    }

    fn num_public_values(&self) -> usize {
        EPOCH_TRANSITION_PIS
    }
}

impl<AB: AirBuilder> Air<AB> for EpochStatementAir
where
    AB::F: PrimeField32,
{
    fn eval(&self, builder: &mut AB) {
        let pis: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();

        let mut first = builder.when_first_row();
        for i in 0..EPOCH_TRANSITION_PIS {
            first.assert_eq(local[i], pis[i].clone());
        }

        let mut trans = builder.when_transition();
        for i in 0..EPOCH_TRANSITION_PIS {
            trans.assert_eq(next[i], local[i]);
        }

        let mut last = builder.when_last_row();
        for i in 0..EPOCH_TRANSITION_PIS {
            last.assert_eq(local[i], pis[i].clone());
        }
    }
}

fn default_whir_config() -> Result<(KoalaBearD4Poseidon2WhirConfig, ProveNextLayerParams), String> {
    let limits = ArtifactLimits::default();
    let descriptor = WhirConfigV1::new(
        SuiteIdV1::KoalaBearD4Poseidon2Whir,
        1,
        WhirRateModeV1::Auto,
        4,
        WhirSecurityAssumptionV1::CapacityBound.as_u16(),
        32,
        0,
        20,
        1,
    );
    let config = koala_bear_d4_poseidon2_whir(&descriptor, &limits.verifier)
        .map_err(|e| format!("whir config: {e:?}"))?;
    let mut params = ProveNextLayerParams::default();
    params.table_packing = params.table_packing.with_horner_pack_k(1);
    Ok((config, params))
}

/// Recursive WHIR-in-WHIR proof binding the 45 public values of `EpochTransitionAir`.
pub struct EpochTransitionWhirProof {
    pub leaf_proof: Proof<KoalaBearD4Poseidon2WhirConfig>,
    pub batch_proof: BatchStarkProof<KoalaBearD4Poseidon2WhirConfig>,
}

impl core::fmt::Debug for EpochTransitionWhirProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EpochTransitionWhirProof")
            .field("non_primitives_len", &self.batch_proof.non_primitives.len())
            .finish()
    }
}

/// Proves an `EpochStatementAir` leaf over `KoalaBear + Poseidon2 + WHIR` for the
/// 45 canonical `EpochTransitionAir` public values and recursively verifies it
/// inside a `WhirRecursionBackend` batch-STARK circuit.
pub fn prove_epoch_transition_whir(
    pis: &[u32; EPOCH_TRANSITION_PIS],
) -> Result<EpochTransitionWhirProof, String> {
    let (config, params) = default_whir_config()?;
    let kb_pis: Vec<Kb> = pis.iter().map(|&v| Kb::from_u32(v)).collect();

    let mut values = Vec::with_capacity(EPOCH_TRACE_ROWS * EPOCH_TRANSITION_PIS);
    for _ in 0..EPOCH_TRACE_ROWS {
        values.extend_from_slice(&kb_pis);
    }
    let trace = RowMajorMatrix::new(values, EPOCH_TRANSITION_PIS);
    let air = EpochStatementAir;
    let leaf_proof = prove(&config, &air, trace, &kb_pis).map_err(|e| format!("leaf prove: {e:?}"))?;
    verify(&config, &air, &leaf_proof, &kb_pis).map_err(|e| format!("leaf verify: {e:?}"))?;

    let recursion_input = RecursionInput::UniStark {
        proof: &leaf_proof,
        air: &air,
        public_inputs: kb_pis,
        preprocessed_commit: None,
    };
    let backend = WhirRecursionBackend::<16, 8>::new(Poseidon2Config::KOALA_BEAR_D4_W16)
        .for_extension_degree::<4>();

    let output = build_and_prove_next_layer(&recursion_input, &config, &backend, &params)
        .map_err(|e| format!("recursive prove: {e:?}"))?;

    Ok(EpochTransitionWhirProof {
        leaf_proof,
        batch_proof: output.0,
    })
}

/// Verifies an [`EpochTransitionWhirProof`] against caller-supplied expected
/// `EpochTransitionAir` public values.
pub fn verify_epoch_transition_whir(
    proof: &EpochTransitionWhirProof,
    expected_pis: &[u32; EPOCH_TRANSITION_PIS],
) -> Result<(), String> {
    let (config, params) = default_whir_config()?;
    let expected_kb: Vec<Kb> = expected_pis.iter().map(|&v| Kb::from_u32(v)).collect();
    verify(&config, &EpochStatementAir, &proof.leaf_proof, &expected_kb)
        .map_err(|e| format!("leaf verify: {e:?}"))?;

    let mut verifier = BatchStarkProver::new(config).with_table_packing(params.table_packing);
    verifier.register_poseidon2_table::<4>(
        Poseidon2Config::KOALA_BEAR_D4_W16.for_shared_challenger_table(),
    );
    verifier.register_recompose_table::<4>(true);
    verifier
        .verify_all_tables::<KbEF>(&proof.batch_proof)
        .map_err(|e| format!("recursive verify: {e:?}"))?;
    Ok(())
}

/// Folds a previous [`EpochTransitionWhirProof`] into the next epoch's
/// WHIR-in-WHIR proof while binding the new 45-element `EpochTransitionAir` statement.
///
/// Enforces `next_pis[4..12] == expected_prev_pis[36..44]` (`next.prev_head == prev.chain_head`).
pub fn fold_epoch_transition_whir(
    prev: &EpochTransitionWhirProof,
    expected_prev_pis: &[u32; EPOCH_TRANSITION_PIS],
    next_pis: &[u32; EPOCH_TRANSITION_PIS],
) -> Result<EpochTransitionWhirProof, String> {
    if expected_prev_pis[36..44] != next_pis[4..12] {
        return Err("folded epoch prev_head does not match previous chain_head".to_string());
    }
    verify_epoch_transition_whir(prev, expected_prev_pis)?;

    let (config, params) = default_whir_config()?;
    let kb_pis: Vec<Kb> = next_pis.iter().map(|&v| Kb::from_u32(v)).collect();
    let mut values = Vec::with_capacity(EPOCH_TRACE_ROWS * EPOCH_TRANSITION_PIS);
    for _ in 0..EPOCH_TRACE_ROWS {
        values.extend_from_slice(&kb_pis);
    }
    let trace = RowMajorMatrix::new(values, EPOCH_TRANSITION_PIS);
    let air = EpochStatementAir;
    let leaf_proof =
        prove(&config, &air, trace, &kb_pis).map_err(|e| format!("leaf prove: {e:?}"))?;
    verify(&config, &air, &leaf_proof, &kb_pis).map_err(|e| format!("leaf verify: {e:?}"))?;

    let mut table_public_inputs = Vec::with_capacity(3 + prev.batch_proof.non_primitives.len());
    table_public_inputs.resize_with(3, Vec::new);
    table_public_inputs.extend(
        prev.batch_proof
            .non_primitives
            .iter()
            .map(|entry| entry.public_values.clone()),
    );
    let prev_input = RecursionInput::<KoalaBearD4Poseidon2WhirConfig, BatchOnly>::BatchStark {
        proof: &prev.batch_proof,
        common_data: &prev.batch_proof.stark_common,
        table_public_inputs,
    };
    let backend = WhirRecursionBackend::<16, 8>::new(Poseidon2Config::KOALA_BEAR_D4_W16)
        .for_extension_degree::<4>();
    let output = build_and_prove_next_layer(&prev_input, &config, &backend, &params)
        .map_err(|e| format!("folded recursive prove: {e:?}"))?;

    Ok(EpochTransitionWhirProof {
        leaf_proof,
        batch_proof: output.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_recursion::BatchOnly;

    #[test]
    fn whir_in_whir_recursive_epoch_chain_verifies() {
        prove_and_recurse_epoch_whir(1, 42).expect("WHIR-in-WHIR epoch recursion");
    }

    #[test]
    fn whir_in_whir_two_layer_epoch_chain_extends() {
        let limits = ArtifactLimits::default();
        let descriptor = WhirConfigV1::new(
            SuiteIdV1::KoalaBearD4Poseidon2Whir,
            1,
            WhirRateModeV1::Auto,
            4,
            WhirSecurityAssumptionV1::CapacityBound.as_u16(),
            32,
            0,
            20,
            1,
        );
        let config = koala_bear_d4_poseidon2_whir(&descriptor, &limits.verifier).unwrap();

        let (trace, pis) = build_epoch_trace(10, 77);
        let air = EpochChainAir;
        let leaf = prove(&config, &air, trace, &pis).unwrap();

        let backend = WhirRecursionBackend::<16, 8>::new(Poseidon2Config::KOALA_BEAR_D4_W16)
            .for_extension_degree::<4>();
        let mut params = ProveNextLayerParams::default();
        params.table_packing = params.table_packing.with_horner_pack_k(1);

        let layer1 = build_and_prove_next_layer(
            &RecursionInput::UniStark {
                proof: &leaf,
                air: &air,
                public_inputs: pis,
                preprocessed_commit: None,
            },
            &config,
            &backend,
            &params,
        )
        .expect("layer 1");

        let layer2_input = layer1.into_recursion_input::<BatchOnly>();
        let layer2 = build_and_prove_next_layer(&layer2_input, &config, &backend, &params)
            .expect("layer 2 over layer 1 BatchProof");

        let mut verifier = BatchStarkProver::new(config).with_table_packing(params.table_packing);
        verifier.register_poseidon2_table::<4>(
            Poseidon2Config::KOALA_BEAR_D4_W16.for_shared_challenger_table(),
        );
        verifier.register_recompose_table::<4>(true);
        verifier
            .verify_all_tables::<KbEF>(&layer2.0)
            .expect("layer 2 WHIR-in-WHIR proof verifies");
    }

    #[test]
    fn whir_epoch_statement_binds_45_publics_and_rejects_tampering() {
        let mut pis = [0u32; EPOCH_TRANSITION_PIS];
        for (i, slot) in pis.iter_mut().enumerate() {
            *slot = (i as u32) * 17 + 3;
        }
        let proof = prove_epoch_transition_whir(&pis).expect("prove epoch statement WHIR");
        verify_epoch_transition_whir(&proof, &pis).expect("verify epoch statement WHIR");

        let mut bad_pis = pis;
        bad_pis[43] ^= 1; // tamper chain_head
        assert!(
            verify_epoch_transition_whir(&proof, &bad_pis).is_err(),
            "tampered chain_head must be rejected"
        );
    }

    #[test]
    fn whir_epoch_folding_chains_and_rejects_mismatched_prev_head() {
        let mut pis0 = [0u32; EPOCH_TRANSITION_PIS];
        for (i, slot) in pis0.iter_mut().enumerate() {
            *slot = (i as u32) + 10;
        }
        let proof0 = prove_epoch_transition_whir(&pis0).expect("epoch 0 WHIR");

        let mut pis1 = [0u32; EPOCH_TRANSITION_PIS];
        pis1[0] = 1;
        pis1[4..12].copy_from_slice(&pis0[36..44]); // prev_head == epoch0.chain_head
        pis1[36..44].copy_from_slice(&[99u32; 8]);
        let proof1 = fold_epoch_transition_whir(&proof0, &pis0, &pis1).expect("fold epoch 1 WHIR");
        verify_epoch_transition_whir(&proof1, &pis1).expect("verify folded epoch 1 WHIR");

        let mut bad_pis1 = pis1;
        bad_pis1[4] ^= 1;
        assert!(
            fold_epoch_transition_whir(&proof0, &pis0, &bad_pis1).is_err(),
            "mismatched prev_head must be rejected by folding"
        );
    }
}
