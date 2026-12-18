//! CMYK VM v0: the reference interpreter and assembler.
//!
//! This crate is milestone M0 of `plans/02a-csv-vm.md`. It defines what the
//! VM means. The Ragu step circuit (M1) must give the same verdict as
//! [`vm::run`] on every program, context and witness.
//!
//! A program is at most 32 straight-line instructions over Pasta `Fp`
//! elements, with 8 registers, no memory and no jumps. Hashing (`H2`) and
//! comparisons (`LE`) are limited to two uses each per program, because the
//! circuit gives them a fixed number of shared lanes.

pub mod analyze;
pub mod asm;
pub mod ctx;
pub mod dsl;
pub mod field;
pub mod isa;
pub mod poseidon;
pub mod programs;
pub mod vm;

pub use analyze::{analyze, BudgetSummary, PolicyReport, PolicySafety, ProvenCovenant};
pub use asm::{assemble, disassemble, AsmError, Assembled, Lint};
pub use ctx::{Ctx, CtxBuilder, OutCoin, SelfCoin, CTX_LEN};
pub use dsl::{compile as compile_dsl, DslError};
pub use field::Fp;
pub use isa::{Ins, Op, Program, ProgramError, Stats};
pub use vm::{run, Trace, VmError};

/// Hashed into every `contract_id`, so a change to the VM can never
/// reinterpret an old program. Frozen at `1` for v0.1 (`plans/02a` §11).
pub const VM_VERSION: u64 = 1;
/// Instruction slots per program.
pub const SLOTS: usize = 32;
/// Registers `r0`–`r7`. `r7` is never written, so it always reads as zero.
pub const REGS: usize = 8;
/// Private witness values a program can read with `LDW`.
pub const WIT_LEN: usize = 8;
/// `H2` uses allowed per program.
pub const HASH_LANES: usize = 2;
/// `LE` uses allowed per program.
pub const COMPARE_LANES: usize = 2;
/// `LDI` uses allowed per program (deferred 64-bit range checks).
pub const IMM_LANES: usize = 2;
/// The register that always reads as zero.
pub const ZERO_REG: u8 = 7;
