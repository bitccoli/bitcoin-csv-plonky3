//! Release benchmark for Plonky3 `KoalaBear` WHIR leaf + WHIR-in-WHIR recursion.
//!
//! `cargo run --release --offline -p csv-p3-recursion --example whir_bench`

use std::time::Instant;

use csv_p3_recursion::{build_epoch_trace, EpochChainAir, KbEF};
use p3_circuit_prover::batch_stark_prover::BatchStarkProver;
use p3_recursion::artifact::ArtifactLimits;
use p3_recursion::backend::whir::WhirRecursionBackend;
use p3_recursion::builtin_config::{
    koala_bear_d4_poseidon2_whir, SuiteIdV1, WhirConfigV1, WhirRateModeV1,
    WhirSecurityAssumptionV1,
};
use p3_recursion::{
    build_and_prove_next_layer, Poseidon2Config, ProveNextLayerParams, RecursionInput,
};
use p3_uni_stark::{prove, verify};

fn main() {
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

    let (trace, pis) = build_epoch_trace(1, 42);
    let air = EpochChainAir;

    // Warmup
    let _ = prove(&config, &air, trace.clone(), &pis).unwrap();

    let t0 = Instant::now();
    let leaf_proof = prove(&config, &air, trace, &pis).unwrap();
    let leaf_prove = t0.elapsed();

    let t1 = Instant::now();
    verify(&config, &air, &leaf_proof, &pis).unwrap();
    let leaf_verify = t1.elapsed();

    let recursion_input = RecursionInput::UniStark {
        proof: &leaf_proof,
        air: &air,
        public_inputs: pis,
        preprocessed_commit: None,
    };
    let backend = WhirRecursionBackend::<16, 8>::new(Poseidon2Config::KOALA_BEAR_D4_W16)
        .for_extension_degree::<4>();
    let params = ProveNextLayerParams::default();

    let t2 = Instant::now();
    let output = build_and_prove_next_layer(&recursion_input, &config, &backend, &params).unwrap();
    let rec_prove = t2.elapsed();

    let mut verifier = BatchStarkProver::new(config).with_table_packing(params.table_packing);
    verifier.register_poseidon2_table::<4>(
        Poseidon2Config::KOALA_BEAR_D4_W16.for_shared_challenger_table(),
    );
    verifier.register_recompose_table::<4>(true);

    let t3 = Instant::now();
    verifier.verify_all_tables::<KbEF>(&output.0).unwrap();
    let rec_verify = t3.elapsed();

    println!(
        "EpochChainAir WHIR leaf (256 rows): prove={:?}, verify={:?}",
        leaf_prove, leaf_verify
    );
    println!(
        "WHIR-in-WHIR recursion layer:       prove={:?}, verify={:?}",
        rec_prove, rec_verify
    );
}
