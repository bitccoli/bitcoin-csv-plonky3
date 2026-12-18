//! A text assembler and disassembler for v0 programs, with lints.
//!
//! Syntax, one instruction per line, `;` starts a comment:
//!
//! ```text
//! LDW r0, 0          ; wit[0]
//! LDC r1, out0.owner ; a context slot by name (or by number)
//! LDI r2, 1000       ; decimal or 0x hex
//! SEL r3, r1, r2, r0 ; r3 = r0 ? r1 : r2
//! ASSERT r3
//! ```

use std::fmt;

use thiserror::Error;

use crate::ctx::{slot, symbol, symbol_name, CTX_LEN};
use crate::isa::{Ins, Op, Program, ProgramError, Shape};
use crate::{REGS, WIT_LEN};

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum AsmError {
    #[error("line {line}: {msg}")]
    Syntax { line: usize, msg: String },
    #[error(transparent)]
    Program(#[from] ProgramError),
}

/// Warnings about programs that are valid but probably wrong (plans/02a §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lint {
    /// No `ASSERT`: the program accepts every spend.
    NoAssert,
    /// Reads no private witness and never checks who an output pays, so
    /// anyone can spend the coin to anyone.
    NoAuthOrCovenant,
    /// `SUB` wraps modulo p, so `a − b` of amounts is never negative.
    SubWraps { line: usize },
}

impl fmt::Display for Lint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Lint::NoAssert => write!(f, "no ASSERT: this program accepts every spend"),
            Lint::NoAuthOrCovenant => write!(
                f,
                "reads no witness and checks no output owner: anyone can spend this coin to anyone"
            ),
            Lint::SubWraps { line } => write!(
                f,
                "line {line}: SUB wraps modulo p; compare amounts with LE, never by subtraction"
            ),
        }
    }
}

/// An assembled program and its lints.
#[derive(Debug, Clone)]
pub struct Assembled {
    pub program: Program,
    pub lints: Vec<Lint>,
}

pub fn assemble(src: &str) -> Result<Assembled, AsmError> {
    let mut ins = Vec::new();
    let mut lints = Vec::new();
    let mut reads_wit = false;
    let mut reads_out_owner = false;
    let mut has_assert = false;

    for (n, raw) in src.lines().enumerate() {
        let line = n + 1;
        let text = raw.split(';').next().unwrap_or("").trim();
        if text.is_empty() {
            continue;
        }
        let err = |msg: String| AsmError::Syntax { line, msg };
        let (mnemonic, rest) = match text.split_once(char::is_whitespace) {
            Some((m, r)) => (m, r.trim()),
            None => (text, ""),
        };
        let op = Op::from_mnemonic(mnemonic).ok_or_else(|| err(format!("unknown opcode `{mnemonic}`")))?;
        let args: Vec<&str> = if rest.is_empty() {
            Vec::new()
        } else {
            rest.split(',').map(str::trim).collect()
        };
        let want = match op.shape() {
            Shape::Empty => 0,
            Shape::A => 1,
            Shape::DstIndex | Shape::DstImm | Shape::DstA => 2,
            Shape::DstAB => 3,
            Shape::DstABC => 4,
        };
        if args.len() != want {
            return Err(err(format!(
                "{} takes {want} operand(s), found {}",
                op.mnemonic(),
                args.len()
            )));
        }
        let reg = |s: &str| -> Result<u8, AsmError> {
            s.strip_prefix('r')
                .and_then(|d| d.parse::<u8>().ok())
                .filter(|&r| (r as usize) < REGS)
                .ok_or_else(|| err(format!("`{s}` is not a register r0–r7")))
        };

        let i = match op.shape() {
            Shape::Empty => Ins::nop(),
            Shape::A => Ins::assert(reg(args[0])?),
            Shape::DstA => Ins::unary(op, reg(args[0])?, reg(args[1])?),
            Shape::DstAB => Ins::binary(op, reg(args[0])?, reg(args[1])?, reg(args[2])?),
            Shape::DstABC if op == Op::H3 => Ins::h3(reg(args[0])?, reg(args[1])?, reg(args[2])?, reg(args[3])?),
            Shape::DstABC => Ins::sel(reg(args[0])?, reg(args[1])?, reg(args[2])?, reg(args[3])?),
            Shape::DstImm => Ins::ldi(reg(args[0])?, parse_u64(args[1]).ok_or_else(|| err(format!("`{}` is not a u64", args[1])))?),
            Shape::DstIndex if op == Op::Ldc => {
                let idx = symbol(args[1])
                    .or_else(|| args[1].parse::<usize>().ok().filter(|&i| i < CTX_LEN))
                    .ok_or_else(|| err(format!("`{}` is not a context slot", args[1])))?;
                let rel = idx.wrapping_sub(slot::OUT0);
                if idx >= slot::OUT0 && rel % slot::OUT_STRIDE == slot::OUT_OWNER {
                    reads_out_owner = true;
                }
                Ins::ldc(reg(args[0])?, idx as u8)
            }
            Shape::DstIndex => {
                let idx = args[1]
                    .strip_prefix('w')
                    .unwrap_or(args[1])
                    .parse::<usize>()
                    .ok()
                    .filter(|&i| i < WIT_LEN)
                    .ok_or_else(|| err(format!("`{}` is not a witness index 0–7", args[1])))?;
                reads_wit = true;
                Ins::ldw(reg(args[0])?, idx as u8)
            }
        };
        match op {
            Op::Assert => has_assert = true,
            Op::Sub => lints.push(Lint::SubWraps { line }),
            _ => {}
        }
        ins.push(i);
    }

    let program = Program::new(&ins)?;
    if !has_assert {
        lints.insert(0, Lint::NoAssert);
    }
    if !reads_wit && !reads_out_owner {
        lints.insert(0, Lint::NoAuthOrCovenant);
    }
    Ok(Assembled { program, lints })
}

fn parse_u64(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Prints a program back as assembly, without trailing `NOP`s.
pub fn disassemble(program: &Program) -> String {
    let ins = program.instructions();
    let last = ins.iter().rposition(|i| i.op != Op::Nop).map_or(0, |p| p + 1);
    let mut out = String::new();
    for i in &ins[..last] {
        let m = i.op.mnemonic();
        let line = match i.op.shape() {
            Shape::Empty => m.to_string(),
            Shape::A => format!("{m} r{}", i.a),
            Shape::DstA => format!("{m} r{}, r{}", i.dst, i.a),
            Shape::DstAB => format!("{m} r{}, r{}, r{}", i.dst, i.a, i.b),
            Shape::DstABC => format!("{m} r{}, r{}, r{}, r{}", i.dst, i.a, i.b, i.c),
            Shape::DstImm => format!("{m} r{}, {}", i.dst, i.imm),
            Shape::DstIndex if i.op == Op::Ldc => {
                format!("{m} r{}, {}", i.dst, symbol_name(i.a as usize).unwrap_or_default())
            }
            Shape::DstIndex => format!("{m} r{}, {}", i.dst, i.a),
        };
        out.push_str(&line);
        out.push('\n');
    }
    out
}
