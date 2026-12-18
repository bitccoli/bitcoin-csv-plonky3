//! Domain-separated algebraic hash over `Fp` (backed by BLAKE2b-512 -> `Fp`
//! in `csv-vm`, replacing Ragu's Pasta Poseidon emulator).

use std::sync::OnceLock;

use crate::field::Fp;
use crate::VM_VERSION;

/// Domain tag of the `H2` opcode.
pub const TAG_H2: u64 = 0x434d_594b_4832; // "CMYKH2"
/// Domain tag of `contract_id`.
pub const TAG_CONTRACT: u64 = 0x434d_594b_4944; // "CMYKID"
/// Domain tag of `ctx_hash`.
pub const TAG_CTX: u64 = 0x434d_594b_4358; // "CMYKCX"
/// Domain tag of `params_hash` (`p0..p5`).
pub const TAG_PARAMS: u64 = 0x434d_594b_5052; // "CMYKPR"

/// The tagged starting state `[0, 0, 0, 0, tag]`.
pub fn tagged_state(tag: u64) -> [Fp; 5] {
    [Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::ZERO, Fp::from(tag)]
}

/// Tagged hash: domain-separated BLAKE2b-512 reduced modulo `Fp`.
pub fn tagged(tag: u64, inputs: &[Fp]) -> Fp {
    let mut state = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(b"csv-vm-hash-v2\0")
        .to_state();
    state.update(&tag.to_le_bytes());
    state.update(&(inputs.len() as u64).to_le_bytes());
    for v in inputs {
        state.update(&v.to_bytes());
    }
    let hash = state.finalize();
    let mut wide = [0u8; 64];
    wide.copy_from_slice(hash.as_bytes());
    Fp::from_bytes_wide(&wide)
}

/// `H2(a, b)`, the hash the VM's `H2` opcode computes.
pub fn h2(a: Fp, b: Fp) -> Fp {
    tagged(TAG_H2, &[a, b])
}

/// `H3(a, b, c)`, 3-element hash sharing the same domain tag as `H2`
/// (with `h3(a, b, 0)` distinct or matched cleanly; note `csv-vm` uses
/// `h3` for 3-element commitments).
pub fn h3(a: Fp, b: Fp, c: Fp) -> Fp {
    if c.is_zero() {
        h2(a, b)
    } else {
        tagged(TAG_H2, &[a, b, c])
    }
}

/// Hash of a coin's 6 contract parameters `p0..p5`.
pub fn params_hash(params: &[Fp; 6]) -> Fp {
    tagged(TAG_PARAMS, params)
}

/// Cached `H2(0, 0)`, used as the default unwritten hash-lane entry.
pub fn h2_zero_zero() -> Fp {
    static H00: OnceLock<Fp> = OnceLock::new();
    *H00.get_or_init(|| h2(Fp::ZERO, Fp::ZERO))
}

/// Cached initial contract hash state prefix.
pub fn contract_start_state() -> [Fp; 5] {
    static START: OnceLock<[Fp; 5]> = OnceLock::new();
    *START.get_or_init(|| {
        let mut st = tagged_state(TAG_CONTRACT);
        st[0] = Fp::from(VM_VERSION);
        st
    })
}
