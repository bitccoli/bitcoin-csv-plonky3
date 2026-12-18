//! The public context a program reads with `LDC` (plans/02a §3.1).
//!
//! The VM never trusts `ctx`: the transaction step rebuilds it from its own
//! coin data and checks that its hash matches the VM step's header.

use crate::field::{fp, Fp};
use crate::poseidon::{params_hash, tagged, TAG_CTX};

/// Number of context slots (fills the entire 5-bit `a` operand space).
pub const CTX_LEN: usize = 32;

/// Context slot indices.
pub mod slot {
    pub const EPOCH: usize = 0;
    pub const SELF_VALUE: usize = 1;
    pub const SELF_ASSET: usize = 2;
    pub const SELF_OWNER: usize = 3;
    pub const SELF_STATE: usize = 4;
    pub const SELF_CREATED_EPOCH: usize = 5;
    /// `p0`; `p5` is `P0 + 5`.
    pub const P0: usize = 6;
    /// `out0.value`; output `n` starts at `OUT0 + n * OUT_STRIDE`.
    pub const OUT0: usize = 12;
    pub const OUT_STRIDE: usize = 5;
    pub const OUT_VALUE: usize = 0;
    pub const OUT_ASSET: usize = 1;
    pub const OUT_OWNER: usize = 2;
    pub const OUT_STATE: usize = 3;
    pub const OUT_CONTRACT: usize = 4;
    /// v0.1 self-reference and output parameter hashes (slots 27–31).
    pub const SELF_CONTRACT: usize = 27;
    pub const SELF_PARAMS_HASH: usize = 28;
    pub const OUT0_PARAMS_HASH: usize = 29;
    pub const OUT1_PARAMS_HASH: usize = 30;
    pub const OUT2_PARAMS_HASH: usize = 31;
}

const OUT_FIELDS: [&str; 5] = ["value", "asset", "owner", "state", "contract"];
const SELF_FIELDS: [&str; 5] = ["value", "asset", "owner", "state", "created_epoch"];

/// Context slots reserved / masked to zero by `TxContract` and `TxAuth1`
/// (R2 disjoint dual-spend output views: `out2.*` is never visible to a covenant VM).
pub fn is_reserved_slot(idx: usize) -> bool {
    let out2_start = slot::OUT0 + 2 * slot::OUT_STRIDE;
    let out2_end = out2_start + slot::OUT_STRIDE;
    (out2_start..out2_end).contains(&idx) || idx == slot::OUT2_PARAMS_HASH
}

/// The context index for an assembler name such as `epoch`, `self.value`,
/// `p3` or `out1.owner`. `out2.*` is reserved (masked to zero in-circuit) and rejected.
pub fn symbol(name: &str) -> Option<usize> {
    if name == "epoch" {
        return Some(slot::EPOCH);
    }
    if let Some(field) = name.strip_prefix("self.") {
        if field == "contract" {
            return Some(slot::SELF_CONTRACT);
        }
        if field == "params_hash" {
            return Some(slot::SELF_PARAMS_HASH);
        }
        return SELF_FIELDS.iter().position(|f| *f == field).map(|i| 1 + i);
    }
    if let Some(n) = name.strip_prefix('p') {
        if let Ok(n) = n.parse::<usize>() {
            if n < 6 {
                return Some(slot::P0 + n);
            }
        }
        return None;
    }
    for out in 0..2 {
        if let Some(field) = name.strip_prefix(&format!("out{out}.")) {
            if field == "params_hash" {
                return Some(slot::OUT0_PARAMS_HASH + out);
            }
            return OUT_FIELDS
                .iter()
                .position(|f| *f == field)
                .map(|i| slot::OUT0 + out * slot::OUT_STRIDE + i);
        }
    }
    None
}

/// The assembler name of a context index.
pub fn symbol_name(idx: usize) -> Option<String> {
    match idx {
        0 => Some("epoch".into()),
        1..=5 => Some(format!("self.{}", SELF_FIELDS[idx - 1])),
        6..=11 => Some(format!("p{}", idx - slot::P0)),
        12..=26 => {
            let rel = idx - slot::OUT0;
            Some(format!(
                "out{}.{}",
                rel / slot::OUT_STRIDE,
                OUT_FIELDS[rel % slot::OUT_STRIDE]
            ))
        }
        27 => Some("self.contract".into()),
        28 => Some("self.params_hash".into()),
        29..=31 => Some(format!("out{}.params_hash", idx - slot::OUT0_PARAMS_HASH)),
        _ => None,
    }
}

/// The coin being spent.
#[derive(Clone, Copy, Debug)]
pub struct SelfCoin {
    pub value: u64,
    pub asset: Fp,
    pub owner: Fp,
    pub state: Fp,
    pub created_epoch: u64,
    pub contract: Fp,
}

impl Default for SelfCoin {
    fn default() -> Self {
        Self { value: 0, asset: Fp::ZERO, owner: Fp::ZERO, state: Fp::ZERO, created_epoch: 0, contract: Fp::ZERO }
    }
}

/// One of the transaction's outputs. Unused outputs are all zero.
#[derive(Clone, Copy, Debug)]
pub struct OutCoin {
    pub value: u64,
    pub asset: Fp,
    pub owner: Fp,
    pub state: Fp,
    pub contract: Fp,
    pub params_hash: Fp,
}

impl Default for OutCoin {
    fn default() -> Self {
        Self {
            value: 0,
            asset: Fp::ZERO,
            owner: Fp::ZERO,
            state: Fp::ZERO,
            contract: Fp::ZERO,
            params_hash: Fp::ZERO,
        }
    }
}

/// Builds a [`Ctx`] from named fields.
#[derive(Clone, Copy, Debug)]
pub struct CtxBuilder {
    pub epoch: u64,
    pub this: SelfCoin,
    pub params: [Fp; 6],
    pub outs: [OutCoin; 3],
}

impl Default for CtxBuilder {
    fn default() -> Self {
        Self {
            epoch: 0,
            this: SelfCoin::default(),
            params: [Fp::ZERO; 6],
            outs: [OutCoin::default(); 3],
        }
    }
}

impl CtxBuilder {
    pub fn build(&self) -> Ctx {
        let mut c = [Fp::ZERO; CTX_LEN];
        c[slot::EPOCH] = fp(self.epoch);
        c[slot::SELF_VALUE] = fp(self.this.value);
        c[slot::SELF_ASSET] = self.this.asset;
        c[slot::SELF_OWNER] = self.this.owner;
        c[slot::SELF_STATE] = self.this.state;
        c[slot::SELF_CREATED_EPOCH] = fp(self.this.created_epoch);
        c[slot::P0..slot::P0 + 6].copy_from_slice(&self.params);
        c[slot::SELF_CONTRACT] = self.this.contract;
        c[slot::SELF_PARAMS_HASH] = params_hash(&self.params);
        for (n, out) in self.outs.iter().enumerate() {
            let base = slot::OUT0 + n * slot::OUT_STRIDE;
            c[base + slot::OUT_VALUE] = fp(out.value);
            c[base + slot::OUT_ASSET] = out.asset;
            c[base + slot::OUT_OWNER] = out.owner;
            c[base + slot::OUT_STATE] = out.state;
            c[base + slot::OUT_CONTRACT] = out.contract;
            c[slot::OUT0_PARAMS_HASH + n] = out.params_hash;
        }
        Ctx(c)
    }
}

/// The 27 public facts a program can read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ctx(pub [Fp; CTX_LEN]);

impl Ctx {
    pub fn get(&self, idx: usize) -> Fp {
        self.0[idx]
    }

    /// `ctx_hash`, which the VM step puts in its header and the transaction
    /// step recomputes from its own data.
    pub fn hash(&self) -> Fp {
        tagged(TAG_CTX, &self.0)
    }
}
