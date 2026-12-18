//! 248-bit Poseidon2 cryptographic digests (`[Val; 8]` over `KoalaBear`)
//! with domain separation, canonical 32-byte serialization, and 248-bit ordering.
//!
//! Replaces single-element 31-bit `KoalaBear` hashes (`hash3_koala`) with full
//! 8-element `Poseidon2KoalaBear<16>` digests (`8 × 31 = 248` bits, `~124`-bit
//! classical / `~82`-bit quantum collision resistance).

use std::sync::OnceLock;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::default_koalabear_poseidon2_16;
use p3_symmetric::Permutation;

use super::{Perm, Val};

/// 248-bit digest (`8` canonical `KoalaBear` elements).
pub type Digest = [Val; 8];

pub const ZERO_DIGEST: Digest = [Val::ZERO; 8];

/// KoalaBear prime `p = 2^31 - 2^24 + 1 = 0x7f00_0001`.
pub const KOALA_P: u32 = 0x7f00_0001;
/// Depth of each 4-ary Poseidon2 Merkle tree shard (`4^7 = 16,384` leaves).
pub const IMT_DEPTH: usize = 7;

// Explicit domain separation tags for all CMYK commitments.
pub const DOM_NOTE_CM: u32 = 0x434d_0001;
pub const DOM_MK: u32 = 0x434d_0002;
pub const DOM_NF: u32 = 0x434d_0003;
pub const DOM_ADDR: u32 = 0x434d_0004;
/// Base domain tag for 4-ary IMT node compression (`DOM_IMT_NODE + level`),
/// placed in its own `0x434d_01xx` range so `DOM_IMT_NODE + level` is disjoint
/// from all other domain tags.
pub const DOM_IMT_NODE: u32 = 0x434d_0100;
pub const DOM_IMT_LEAF: u32 = 0x434d_0006;
pub const DOM_CHAIN: u32 = 0x434d_0007;
pub const DOM_CUSTODY: u32 = 0x434d_0008;
pub const DOM_TX_SIGHASH: u32 = 0x434d_0009;
pub const DOM_CONTRACT: u32 = 0x434d_000A;
pub const DOM_WALLET_KEY_TAG: u32 = 0x434d_000C;
pub const DOM_MINT_REG: u32 = 0x434d_000D;
pub const DOM_MINT_AUTH: u32 = 0x434d_000E;

/// Injectively encodes a `u64` into 4 canonical 16-bit `KoalaBear` limbs (`< 65536 < KOALA_P`).
pub fn push_u64_limbs(out: &mut Vec<Val>, v: u64) {
    for shift in [0, 16, 32, 48] {
        out.push(Val::from_u32(((v >> shift) & 0xffff) as u32));
    }
}

/// Shared deterministic `Poseidon2KoalaBear<16>` permutation instance
/// using the official KoalaBear width-16 constants (matching `p3-poseidon2-air`).
pub fn poseidon2_perm() -> &'static Perm {
    static PERM: OnceLock<Perm> = OnceLock::new();
    PERM.get_or_init(default_koalabear_poseidon2_16)
}

/// Domain-separated Poseidon2 sponge (`width = 16`, `rate = 8`, `capacity = 8`).
///
/// Capacity lane `[8]` is initialized to `Val::from_u32(domain)` and `[9]` to
/// `Val::from_u32(inputs.len() as u32)` to prevent length-extension and cross-domain
/// collisions.
pub fn hash_domain(domain: u32, inputs: &[Val]) -> Digest {
    let perm = poseidon2_perm();
    let mut state = [Val::ZERO; 16];
    state[8] = Val::from_u32(domain);
    state[9] = Val::from_u32(inputs.len() as u32);

    for chunk in inputs.chunks(8) {
        for (i, &v) in chunk.iter().enumerate() {
            state[i] += v;
        }
        perm.permute_mut(&mut state);
    }
    if inputs.is_empty() {
        perm.permute_mut(&mut state);
    }
    state[..8].try_into().unwrap()
}

/// 2-to-1 domain-separated digest compression (`left || right` -> `Digest`).
pub fn compress2_digest(left: &Digest, right: &Digest, domain: u32) -> Digest {
    let mut inputs = [Val::ZERO; 16];
    inputs[..8].copy_from_slice(left);
    inputs[8..16].copy_from_slice(right);
    hash_domain(domain, &inputs)
}

/// 4-ary domain-separated digest compression for depth-7 IMT nodes,
/// structured as a 2-level binary `compress2_digest` tree so every step
/// is a 16-element `hash_domain` call (`2` Poseidon2 permutations).
pub fn compress4_digest(
    c0: &Digest,
    c1: &Digest,
    c2: &Digest,
    c3: &Digest,
    level: u32,
) -> Digest {
    let dom = DOM_IMT_NODE.wrapping_add(level);
    let h01 = compress2_digest(c0, c1, dom);
    let h23 = compress2_digest(c2, c3, dom);
    compress2_digest(&h01, &h23, dom)
}

/// Serializes an 8-element `KoalaBear` digest into 32 canonical little-endian bytes.
pub fn digest_to_bytes32(d: &Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, v) in d.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&v.as_canonical_u32().to_le_bytes());
    }
    out
}

/// Deserializes 32 little-endian bytes into a canonical 8-element `KoalaBear` digest,
/// rejecting any non-canonical limb (`>= KOALA_P`).
pub fn bytes32_to_digest(bytes: &[u8; 32]) -> Result<Digest, &'static str> {
    let mut out = ZERO_DIGEST;
    for i in 0..8 {
        let limb = u32::from_le_bytes(bytes[i * 4..(i + 1) * 4].try_into().unwrap());
        if limb >= KOALA_P {
            return Err("non-canonical KoalaBear limb in 32-byte digest");
        }
        out[i] = Val::from_u32(limb);
    }
    Ok(out)
}

/// Strict unsigned ordering on 248-bit digests (comparing from most-significant
/// limb `7` down to `0`).
pub fn digest_lt(a: &Digest, b: &Digest) -> bool {
    for i in (0..8).rev() {
        let ua = a[i].as_canonical_u32();
        let ub = b[i].as_canonical_u32();
        if ua != ub {
            return ua < ub;
        }
    }
    false
}
