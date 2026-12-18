//! Plonky3 (`0.9.0-rc.2` `KoalaBear` + `Poseidon2` + `FRI` + `p3-batch-stark`) PQ proving backend.

pub mod hash;
#[cfg(feature = "ml-kem")]
pub mod kem;
pub mod mint_air;
pub mod p2_bus;
pub mod spend;
pub mod symbolic;
pub mod sync;

use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::Field;
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear, Poseidon2KoalaBear};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use rand::rand_core::UnwrapErr;
use rand::rngs::{StdRng, SysRng};
use rand::SeedableRng;

pub type Val = KoalaBear;

pub fn val_from_u32(v: u32) -> Val {
    use p3_field::PrimeCharacteristicRing;
    Val::from_u32(v)
}
pub type Perm = Poseidon2KoalaBear<16>;
pub type MyHash = PaddingFreeSponge<Perm, 16, 8, 8>;
pub type MyCompress = TruncatedPermutation<Perm, 2, 8, 16>;
pub type ValMmcs =
    MerkleTreeMmcs<<Val as Field>::Packing, <Val as Field>::Packing, MyHash, MyCompress, 2, 8>;
pub type Challenge = BinomialExtensionField<Val, 4>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Challenger = DuplexChallenger<Val, Perm, 16, 8>;
pub type Dft = Radix2DitParallel<Val>;
pub type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
pub type P3Config = StarkConfig<Pcs, Challenge, Challenger>;

pub type ZkPcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type ZkP3Config = StarkConfig<ZkPcs, Challenge, Challenger>;

pub fn make_p3_config() -> P3Config {
    let perm = default_koalabear_poseidon2_16();
    let hash = MyHash::new(perm.clone());
    let compress = MyCompress::new(perm.clone());
    let val_mmcs = ValMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 28,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 8,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params);
    let challenger = Challenger::new(perm);
    P3Config::new(pcs, challenger)
}

/// Zero-knowledge hiding FRI configuration (`ZK = true`) with 4-element Merkle
/// leaf salting, `num_queries = 56`, `log_blowup = 2`, `query_pow_bits = 16`
/// (~128-bit FRI soundness; hiding budget requires trace height `N >= 128`).
pub fn make_zk_p3_config() -> ZkP3Config {
    let perm = default_koalabear_poseidon2_16();
    let hash = MyHash::new(perm.clone());
    let compress = MyCompress::new(perm.clone());
    let val_mmcs = ValMmcs::new(hash, compress, 4);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 56,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 16,
        mmcs: challenge_mmcs,
    };
    let mask_rng = StdRng::from_rng(&mut UnwrapErr(SysRng));
    let pcs = ZkPcs::new(Dft::default(), val_mmcs, fri_params, 4, mask_rng);
    let challenger = Challenger::new(perm);
    ZkP3Config::new(pcs, challenger)
}
