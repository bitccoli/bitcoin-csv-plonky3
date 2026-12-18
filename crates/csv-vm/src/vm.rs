//! The reference interpreter (plans/02a §3.2).
//!
//! [`run`] is the specification of the VM. A program accepts a spend if and
//! only if it runs to the end without an error. There is no "false" result:
//! a failed `ASSERT`, a non-boolean operand where a boolean is required, or
//! an out-of-range comparison each make the spend unprovable.

use thiserror::Error;

use crate::ctx::Ctx;
use crate::field::{bool_fp, is_bool, to_u128, Fp};
use crate::isa::{Ins, Op, Program};
use crate::poseidon::{h2, h3};
use crate::{REGS, SLOTS, WIT_LEN};

/// Why a program rejected a spend.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum VmError {
    #[error("slot {slot}: ASSERT failed")]
    AssertFailed { slot: usize },
    #[error("slot {slot}: {op} needs a boolean (0 or 1) operand")]
    NotBoolean { slot: usize, op: &'static str },
    #[error("slot {slot}: an LE operand is not below 2^128")]
    OutOfRange { slot: usize },
}

/// What a successful run left behind, for debugging and test vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trace {
    pub regs: [Fp; REGS],
    pub hashes: usize,
    pub compares: usize,
}

/// Runs `program` on the public context and private witness.
pub fn run(program: &Program, ctx: &Ctx, wit: &[Fp; WIT_LEN]) -> Result<Trace, VmError> {
    let mut r = [Fp::ZERO; REGS];
    let mut hashes = 0;
    let mut compares = 0;

    for (slot, i) in program.instructions().iter().enumerate() {
        let a = r[(i.a as usize) % REGS];
        let b = r[i.b as usize];
        let c = r[i.c as usize];
        let need_bool = |x: &Fp| {
            if is_bool(x) {
                Ok(())
            } else {
                Err(VmError::NotBoolean { slot, op: i.op.mnemonic() })
            }
        };

        let out = match i.op {
            Op::Nop => continue,
            Op::Ldc => ctx.get(i.a as usize),
            Op::Ldw => wit[i.a as usize],
            Op::Ldi => Fp::from(i.imm),
            Op::Add => a + b,
            Op::Sub => a - b,
            Op::Mul => a * b,
            Op::Eq => bool_fp(a == b),
            Op::IsZero => bool_fp(a == Fp::ZERO),
            Op::Not => {
                need_bool(&a)?;
                Fp::ONE - a
            }
            Op::Or => {
                need_bool(&a)?;
                need_bool(&b)?;
                a + b - a * b
            }
            Op::Sel => {
                need_bool(&c)?;
                if c == Fp::ONE {
                    a
                } else {
                    b
                }
            }
            Op::H2 => {
                hashes += 1;
                h2(a, b)
            }
            Op::H3 => {
                hashes += 1;
                h3(a, b, c)
            }
            Op::Le => {
                compares += 1;
                let (x, y) = match (to_u128(&a), to_u128(&b)) {
                    (Some(x), Some(y)) => (x, y),
                    _ => return Err(VmError::OutOfRange { slot }),
                };
                bool_fp(x <= y)
            }
            Op::Assert => {
                if a != Fp::ONE {
                    return Err(VmError::AssertFailed { slot });
                }
                continue;
            }
        };
        r[i.dst as usize] = out;
    }

    Ok(Trace { regs: r, hashes, compares })
}

/// The value each slot writes, computed by the same formulas the circuit
/// uses but with no checks: a failed `ASSERT`, a non-boolean operand or an
/// out-of-range `LE` operand does not stop it. `NOP` and `ASSERT` slots
/// read as zero.
///
/// This is the witness a prover would supply. For a valid spend it agrees
/// with [`run`]; for an invalid one it is what a cheating prover would try,
/// so forgery tests can check that the circuit refuses it.
pub fn slot_outputs(ins: &[Ins; SLOTS], ctx: &Ctx, wit: &[Fp; WIT_LEN]) -> [Fp; SLOTS] {
    let mut r = [Fp::ZERO; REGS];
    let mut out = [Fp::ZERO; SLOTS];
    for (slot, i) in ins.iter().enumerate() {
        let reg = |x: u8| r[(x as usize) % REGS];
        let (a, b, c) = (reg(i.a), reg(i.b), reg(i.c));
        let v = match i.op {
            Op::Nop | Op::Assert => continue,
            Op::Ldc => ctx.0.get(i.a as usize).copied().unwrap_or(Fp::ZERO),
            Op::Ldw => wit.get(i.a as usize).copied().unwrap_or(Fp::ZERO),
            Op::Ldi => Fp::from(i.imm),
            Op::Add => a + b,
            Op::Sub => a - b,
            Op::Mul => a * b,
            Op::Eq => bool_fp(a == b),
            Op::IsZero => bool_fp(a == Fp::ZERO),
            Op::Not => Fp::ONE - a,
            Op::Or => a + b - a * b,
            Op::Sel => b + c * (a - b),
            Op::H2 => h2(a, b),
            Op::H3 => h3(a, b, c),
            Op::Le => match (to_u128(&a), to_u128(&b)) {
                (Some(x), Some(y)) => bool_fp(x <= y),
                _ => Fp::ONE,
            },
        };
        out[slot] = v;
        if (i.dst as usize) < REGS {
            r[i.dst as usize] = v;
        }
    }
    out
}
