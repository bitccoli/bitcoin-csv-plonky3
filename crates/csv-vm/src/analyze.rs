//! Miniscript-style static policy analyzer for CMYK VM programs.
//!
//! Because programs are 32 straight-line instructions with no jumps, dataflow
//! analysis over `r0..r7` is exact: it identifies which context fields and
//! private witness slots *actually feed an `ASSERT`*, catching dead loads that
//! syntactic lints miss.

use crate::asm::assemble;
use crate::ctx::{slot, symbol_name, CTX_LEN};
use crate::isa::{Op, Program};
use crate::{programs, COMPARE_LANES, HASH_LANES, IMM_LANES, REGS, SLOTS, WIT_LEN};

/// Exact VM resource budget consumed by a compiled [`Program`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetSummary {
    pub slots_used: usize,
    pub slots_max: usize,
    pub hashes_used: usize,
    pub hashes_max: usize,
    pub compares_used: usize,
    pub compares_max: usize,
    pub imms_used: usize,
    pub imms_max: usize,
    pub wit_slots_used: usize,
}

/// Distinguishes formally proven payout guarantees (`Cmyk.Covenants.*`) from
/// unverified bytecode whose dataflow merely feeds an `ASSERT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProvenCovenant {
    LeanVerifiedTemplate {
        name: &'static str,
        lean_theorem: &'static str,
    },
    UnverifiedBytecode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicySafety {
    /// Requires private witness AND constrains at least one output field.
    AuthenticatedAndCovenant,
    /// Requires private witness (e.g. secret/preimage), no output covenant.
    AuthenticatedOnly,
    /// No private witness, but constrains outputs (e.g. non-interactive offer, royalty).
    CovenantOnly,
    /// No `ASSERT`, or `ASSERT` depends on neither witness nor output constraints.
    AnyoneCanSpend,
    /// An `ASSERT` is statically guaranteed to be 0 (always rejects).
    AlwaysRejects,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyReport {
    pub assert_count: usize,
    pub ctx_used: Vec<String>,
    pub wit_used: Vec<u8>,
    pub uses_hash: bool,
    pub uses_compare: bool,
    pub constrains_output_owner: bool,
    pub constrains_output_contract: bool,
    pub constrains_output_params: bool,
    pub constrains_epoch: bool,
    pub safety: PolicySafety,
    /// Static policy warnings (e.g., constraining `outN.owner` without `outN.value`).
    pub warnings: Vec<String>,
    /// Compiler resource budget usage (`slots`, `hashes`, `compares`, `imms`, `witness`).
    pub budget: BudgetSummary,
    /// Whether this bytecode matches a Lean-verified template or is unverified bytecode.
    pub proven_covenant: ProvenCovenant,
}

fn match_proven_covenant(program: &Program) -> ProvenCovenant {
    let cid = program.contract_id();
    let templates: [(&'static str, &'static str, &'static str); 6] = [
        ("offer", programs::OFFER, "Cmyk.Covenants.offer_payout_safe"),
        ("htlc", programs::HTLC, "Cmyk.Covenants.htlc_claim_or_refund_safe"),
        ("vault", programs::VAULT, "Cmyk.Covenants.vault_owner_or_heir_safe"),
        ("royalty", programs::ROYALTY, "Cmyk.Covenants.royalty_split_safe"),
        ("partial_offer", programs::PARTIAL_OFFER, "Cmyk.Covenants.partial_offer_rate_safe"),
        ("stream_v2", programs::STREAM_V2, "Cmyk.Covenants.stream_v2_step_safe"),
    ];
    for (name, src, thm) in templates {
        if let Ok(asm) = assemble(src) {
            if asm.program.contract_id() == cid {
                return ProvenCovenant::LeanVerifiedTemplate {
                    name,
                    lean_theorem: thm,
                };
            }
        }
    }
    ProvenCovenant::UnverifiedBytecode
}

#[derive(Clone, Copy, Default)]
struct Deps {
    ctx_mask: u32,
    wit_mask: u8,
    uses_hash: bool,
    uses_compare: bool,
    const_val: Option<u64>,
}

impl Deps {
    fn merge(self, other: Self) -> Self {
        Self {
            ctx_mask: self.ctx_mask | other.ctx_mask,
            wit_mask: self.wit_mask | other.wit_mask,
            uses_hash: self.uses_hash || other.uses_hash,
            uses_compare: self.uses_compare || other.uses_compare,
            const_val: None,
        }
    }
}

/// Statically analyzes a validated `Program` to summarize its spend policy.
pub fn analyze(program: &Program) -> PolicyReport {
    let mut r = [Deps { const_val: Some(0), ..Deps::default() }; REGS];
    let mut asserted = Deps::default();
    let mut assert_count = 0usize;
    let mut always_rejects = false;

    for ins in program.instructions() {
        let a = r[(ins.a as usize) % REGS];
        let b = r[ins.b as usize];
        let c = r[ins.c as usize];
        let out = match ins.op {
            Op::Nop => continue,
            Op::Assert => {
                assert_count += 1;
                if a.const_val.is_some_and(|v| v != 1) {
                    always_rejects = true;
                }
                asserted = asserted.merge(a);
                continue;
            }
            Op::Ldc => Deps { ctx_mask: 1u32 << ins.a, ..Deps::default() },
            Op::Ldw => Deps { wit_mask: 1u8 << ins.a, ..Deps::default() },
            Op::Ldi => Deps { const_val: Some(ins.imm), ..Deps::default() },
            Op::IsZero => Deps {
                const_val: a.const_val.map(|v| u64::from(v == 0)),
                ..a
            },
            Op::Not => Deps {
                const_val: a.const_val.and_then(|v| (v <= 1).then_some(1 - v)),
                ..a
            },
            Op::Add | Op::Sub | Op::Mul | Op::Eq | Op::Or => a.merge(b),
            Op::Sel => a.merge(b).merge(c),
            Op::H2 => Deps { uses_hash: true, ..a.merge(b) },
            Op::H3 => Deps { uses_hash: true, ..a.merge(b).merge(c) },
            Op::Le => Deps { uses_compare: true, ..a.merge(b) },
        };
        r[ins.dst as usize] = out;
    }

    let mut ctx_used = Vec::new();
    for i in 0..CTX_LEN {
        if (asserted.ctx_mask >> i) & 1 == 1 {
            if let Some(name) = symbol_name(i) {
                ctx_used.push(name);
            }
        }
    }
    let mut wit_used = Vec::new();
    for i in 0..WIT_LEN {
        if (asserted.wit_mask >> i) & 1 == 1 {
            wit_used.push(i as u8);
        }
    }

    let bit = |idx: usize| (asserted.ctx_mask >> idx) & 1 == 1;
    let constrains_output_owner = (0..3).any(|n| bit(slot::OUT0 + n * slot::OUT_STRIDE + slot::OUT_OWNER));
    let constrains_output_contract = (0..3).any(|n| bit(slot::OUT0 + n * slot::OUT_STRIDE + slot::OUT_CONTRACT));
    let constrains_output_params = (0..3).any(|n| bit(slot::OUT0_PARAMS_HASH + n));
    let constrains_epoch = bit(slot::EPOCH);
    let constrains_any_output = (slot::OUT0..slot::OUT0 + 3 * slot::OUT_STRIDE).any(bit) || constrains_output_params;

    let safety = if always_rejects {
        PolicySafety::AlwaysRejects
    } else if assert_count == 0 {
        PolicySafety::AnyoneCanSpend
    } else {
        match (!wit_used.is_empty(), constrains_any_output) {
            (true, true) => PolicySafety::AuthenticatedAndCovenant,
            (true, false) => PolicySafety::AuthenticatedOnly,
            (false, true) => PolicySafety::CovenantOnly,
            (false, false) => PolicySafety::AnyoneCanSpend,
        }
    };

    let mut warnings = Vec::new();
    for n in 0..3 {
        let base = slot::OUT0 + n * slot::OUT_STRIDE;
        if bit(base + slot::OUT_OWNER) {
            if !bit(base + slot::OUT_VALUE) {
                warnings.push(format!(
                    "constrains out{n}.owner without constraining out{n}.value (payout may be diverted)"
                ));
            }
            if !bit(base + slot::OUT_CONTRACT) {
                warnings.push(format!(
                    "constrains out{n}.owner without constraining out{n}.contract (payout may be stolen via contract override)"
                ));
            }
            if !bit(base + slot::OUT_ASSET) {
                warnings.push(format!(
                    "constrains out{n}.owner without constraining out{n}.asset (payout may be paid in wrong asset)"
                ));
            }
        }
    }

    let stats = program.stats();
    let budget = BudgetSummary {
        slots_used: stats.slots,
        slots_max: SLOTS,
        hashes_used: stats.hashes,
        hashes_max: HASH_LANES,
        compares_used: stats.compares,
        compares_max: COMPARE_LANES,
        imms_used: stats.imms,
        imms_max: IMM_LANES,
        wit_slots_used: wit_used.len(),
    };
    let proven_covenant = match_proven_covenant(program);

    PolicyReport {
        assert_count,
        ctx_used,
        wit_used,
        uses_hash: asserted.uses_hash,
        uses_compare: asserted.uses_compare,
        constrains_output_owner,
        constrains_output_contract,
        constrains_output_params,
        constrains_epoch,
        safety,
        warnings,
        budget,
        proven_covenant,
    }
}
