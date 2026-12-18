//! Instructions, their encoding, and program validation (plans/02a §3).

use thiserror::Error;

use crate::ctx::CTX_LEN;
use crate::field::{fp, fp_u128, to_u128, Fp};
use crate::poseidon::{tagged, TAG_CONTRACT};
use crate::{COMPARE_LANES, HASH_LANES, IMM_LANES, REGS, SLOTS, VM_VERSION, WIT_LEN, ZERO_REG};

/// The v0 opcodes. The discriminant is the 4-bit opcode in the encoding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Op {
    #[default]
    Nop = 0,
    Ldc = 1,
    Ldw = 2,
    Ldi = 3,
    Add = 4,
    Sub = 5,
    Mul = 6,
    Eq = 7,
    IsZero = 8,
    Not = 9,
    Or = 10,
    Sel = 11,
    H2 = 12,
    Le = 13,
    Assert = 14,
    H3 = 15,
}

/// Which instruction fields an opcode uses. Every other field must be zero,
/// so each instruction has exactly one encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// `NOP`
    Empty,
    /// `LDC d, ctx_index` and `LDW d, wit_index`: `a` holds the index.
    DstIndex,
    /// `LDI d, imm`
    DstImm,
    /// `ISZERO d, a`, `NOT d, a`
    DstA,
    /// `ADD d, a, b` and the other two-operand ops
    DstAB,
    /// `SEL d, a, b, c`
    DstABC,
    /// `ASSERT a`
    A,
}

pub const ALL_OPS: [Op; 16] = [
    Op::Nop,
    Op::Ldc,
    Op::Ldw,
    Op::Ldi,
    Op::Add,
    Op::Sub,
    Op::Mul,
    Op::Eq,
    Op::IsZero,
    Op::Not,
    Op::Or,
    Op::Sel,
    Op::H2,
    Op::Le,
    Op::Assert,
    Op::H3,
];

impl Op {
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(code: u8) -> Option<Op> {
        ALL_OPS.get(code as usize).copied()
    }

    pub fn mnemonic(self) -> &'static str {
        match self {
            Op::Nop => "NOP",
            Op::Ldc => "LDC",
            Op::Ldw => "LDW",
            Op::Ldi => "LDI",
            Op::Add => "ADD",
            Op::Sub => "SUB",
            Op::Mul => "MUL",
            Op::Eq => "EQ",
            Op::IsZero => "ISZERO",
            Op::Not => "NOT",
            Op::Or => "OR",
            Op::Sel => "SEL",
            Op::H2 => "H2",
            Op::Le => "LE",
            Op::Assert => "ASSERT",
            Op::H3 => "H3",
        }
    }

    pub fn from_mnemonic(s: &str) -> Option<Op> {
        let upper = s.to_ascii_uppercase();
        ALL_OPS.iter().copied().find(|op| op.mnemonic() == upper)
    }

    pub fn shape(self) -> Shape {
        match self {
            Op::Nop => Shape::Empty,
            Op::Ldc | Op::Ldw => Shape::DstIndex,
            Op::Ldi => Shape::DstImm,
            Op::IsZero | Op::Not => Shape::DstA,
            Op::Add | Op::Sub | Op::Mul | Op::Eq | Op::Or | Op::H2 | Op::Le => Shape::DstAB,
            Op::Sel | Op::H3 => Shape::DstABC,
            Op::Assert => Shape::A,
        }
    }

    /// True if the instruction writes `dst`.
    pub fn writes(self) -> bool {
        !matches!(self, Op::Nop | Op::Assert)
    }
}

/// One instruction. Field widths in the encoding: `op` 4 bits, `dst` 3,
/// `a` 5 (a register, or a `ctx`/`wit` index), `b` 3, `c` 3, `imm` 64.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ins {
    pub op: Op,
    pub dst: u8,
    pub a: u8,
    pub b: u8,
    pub c: u8,
    pub imm: u64,
}

const OP_SHIFT: u32 = 0;
const DST_SHIFT: u32 = 4;
const A_SHIFT: u32 = 7;
const B_SHIFT: u32 = 12;
const C_SHIFT: u32 = 15;
const IMM_SHIFT: u32 = 18;
/// Bits an encoded instruction may use.
pub const WORD_BITS: u32 = IMM_SHIFT + 64;

impl Ins {
    pub fn nop() -> Self {
        Self::default()
    }
    pub fn ldc(dst: u8, idx: u8) -> Self {
        Self { op: Op::Ldc, dst, a: idx, ..Self::default() }
    }
    pub fn ldw(dst: u8, idx: u8) -> Self {
        Self { op: Op::Ldw, dst, a: idx, ..Self::default() }
    }
    pub fn ldi(dst: u8, imm: u64) -> Self {
        Self { op: Op::Ldi, dst, imm, ..Self::default() }
    }
    pub fn unary(op: Op, dst: u8, a: u8) -> Self {
        Self { op, dst, a, ..Self::default() }
    }
    pub fn binary(op: Op, dst: u8, a: u8, b: u8) -> Self {
        Self { op, dst, a, b, ..Self::default() }
    }
    pub fn sel(dst: u8, a: u8, b: u8, c: u8) -> Self {
        Self { op: Op::Sel, dst, a, b, c, ..Self::default() }
    }
    pub fn h3(dst: u8, a: u8, b: u8, c: u8) -> Self {
        Self { op: Op::H3, dst, a, b, c, ..Self::default() }
    }
    pub fn assert(a: u8) -> Self {
        Self { op: Op::Assert, a, ..Self::default() }
    }

    /// The packed encoding. Only meaningful for a validated instruction.
    pub fn encode(&self) -> u128 {
        (self.op.code() as u128) << OP_SHIFT
            | (self.dst as u128) << DST_SHIFT
            | (self.a as u128) << A_SHIFT
            | (self.b as u128) << B_SHIFT
            | (self.c as u128) << C_SHIFT
            | (self.imm as u128) << IMM_SHIFT
    }

    /// The instruction as one field element, as hashed into `contract_id`.
    pub fn word(&self) -> Fp {
        fp_u128(self.encode())
    }

    /// Unpacks a word. Does not validate operands; see [`Program::new`].
    pub fn decode(word: u128) -> Option<Ins> {
        if word >> WORD_BITS != 0 {
            return None;
        }
        let op = Op::from_code((word & 0xf) as u8)?;
        Some(Ins {
            op,
            dst: ((word >> DST_SHIFT) & 0x7) as u8,
            a: ((word >> A_SHIFT) & 0x1f) as u8,
            b: ((word >> B_SHIFT) & 0x7) as u8,
            c: ((word >> C_SHIFT) & 0x7) as u8,
            imm: (word >> IMM_SHIFT) as u64,
        })
    }

    fn validate(&self, slot: usize) -> Result<(), ProgramError> {
        let reg = |r: u8| {
            if (r as usize) < REGS {
                Ok(())
            } else {
                Err(ProgramError::BadRegister { slot, reg: r })
            }
        };
        let zero = |v: u64| {
            if v == 0 {
                Ok(())
            } else {
                Err(ProgramError::NonCanonical { slot })
            }
        };
        let shape = self.op.shape();
        let (uses_dst, uses_a, uses_b, uses_c, uses_imm) = match shape {
            Shape::Empty => (false, false, false, false, false),
            Shape::DstIndex => (true, true, false, false, false),
            Shape::DstImm => (true, false, false, false, true),
            Shape::DstA => (true, true, false, false, false),
            Shape::DstAB => (true, true, true, false, false),
            Shape::DstABC => (true, true, true, true, false),
            Shape::A => (false, true, false, false, false),
        };
        if uses_dst {
            reg(self.dst)?;
            if self.dst == ZERO_REG {
                return Err(ProgramError::WritesZeroReg { slot });
            }
        } else {
            zero(self.dst as u64)?;
        }
        if uses_a {
            match self.op {
                Op::Ldc if self.a as usize >= CTX_LEN || crate::ctx::is_reserved_slot(self.a as usize) => {
                    return Err(ProgramError::BadCtxIndex { slot, idx: self.a })
                }
                Op::Ldw if self.a as usize >= WIT_LEN => {
                    return Err(ProgramError::BadWitIndex { slot, idx: self.a })
                }
                Op::Ldc | Op::Ldw => {}
                _ => reg(self.a)?,
            }
        } else {
            zero(self.a as u64)?;
        }
        if uses_b {
            reg(self.b)?;
        } else {
            zero(self.b as u64)?;
        }
        if uses_c {
            reg(self.c)?;
        } else {
            zero(self.c as u64)?;
        }
        if !uses_imm {
            zero(self.imm)?;
        }
        Ok(())
    }
}

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ProgramError {
    #[error("program has {0} instructions; the limit is 32")]
    TooLong(usize),
    #[error("slot {slot}: register r{reg} does not exist")]
    BadRegister { slot: usize, reg: u8 },
    #[error("slot {slot}: r7 always reads as zero and cannot be written")]
    WritesZeroReg { slot: usize },
    #[error("slot {slot}: context index {idx} is out of range")]
    BadCtxIndex { slot: usize, idx: u8 },
    #[error("slot {slot}: witness index {idx} is out of range")]
    BadWitIndex { slot: usize, idx: u8 },
    #[error("slot {slot}: an unused instruction field is not zero")]
    NonCanonical { slot: usize },
    #[error("program uses H2 {0} times; there are 2 hash lanes")]
    TooManyHashes(usize),
    #[error("program uses LE {0} times; there are 2 compare lanes")]
    TooManyCompares(usize),
    #[error("program uses LDI {0} times; there are 2 immediate lanes")]
    TooManyImms(usize),
    #[error("word {slot} is not a valid instruction encoding")]
    BadEncoding { slot: usize },
    #[error("program must contain at least one ASSERT")]
    NoAssert,
}

/// How much of the budget a program uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    /// Non-`NOP` instructions, out of 32.
    pub slots: usize,
    /// `H2` uses, out of 2.
    pub hashes: usize,
    /// `LE` uses, out of 2.
    pub compares: usize,
    /// `LDI` uses, out of 4.
    pub imms: usize,
}

/// A validated program, padded to 32 slots with `NOP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Program {
    ins: [Ins; SLOTS],
}

impl Program {
    /// Validates and pads a program. Every rule here is one the M1 circuit
    /// must also enforce.
    pub fn new(ins: &[Ins]) -> Result<Self, ProgramError> {
        if ins.len() > SLOTS {
            return Err(ProgramError::TooLong(ins.len()));
        }
        let mut padded = [Ins::nop(); SLOTS];
        padded[..ins.len()].copy_from_slice(ins);
        for (slot, i) in padded.iter().enumerate() {
            i.validate(slot)?;
        }
        let program = Self { ins: padded };
        let stats = program.stats();
        if stats.hashes > HASH_LANES {
            return Err(ProgramError::TooManyHashes(stats.hashes));
        }
        if stats.compares > COMPARE_LANES {
            return Err(ProgramError::TooManyCompares(stats.compares));
        }
        if stats.imms > IMM_LANES {
            return Err(ProgramError::TooManyImms(stats.imms));
        }
        Ok(program)
    }

    /// Strict executable validation matching `Cmyk.VmExec.validateProgram`:
    /// requires at least one `ASSERT` in addition to slot/lane limits.
    pub fn validate_executable(&self) -> Result<(), ProgramError> {
        if !self.ins.iter().any(|i| i.op == Op::Assert) {
            return Err(ProgramError::NoAssert);
        }
        Ok(())
    }

    /// Decodes and validates 32 words, as a spender would from a coin's data.
    pub fn from_words(words: &[Fp; SLOTS]) -> Result<Self, ProgramError> {
        let mut ins = [Ins::nop(); SLOTS];
        for (slot, w) in words.iter().enumerate() {
            let raw = to_u128(w).ok_or(ProgramError::BadEncoding { slot })?;
            ins[slot] = Ins::decode(raw).ok_or(ProgramError::BadEncoding { slot })?;
        }
        Self::new(&ins)
    }

    pub fn instructions(&self) -> &[Ins; SLOTS] {
        &self.ins
    }

    pub fn words(&self) -> [Fp; SLOTS] {
        core::array::from_fn(|i| self.ins[i].word())
    }

    /// `contract_id`: the tagged sponge over `[VM_VERSION, 0, 0, 0]` and
    /// then the 32 words. The first block is padded to the sponge's rate of
    /// 4 so the circuit can absorb the words in chunks of 8, 12 and 12 and
    /// save its state at rate boundaries without changing the result.
    pub fn contract_id(&self) -> Fp {
        let mut xs = [Fp::ZERO; 4 + SLOTS];
        xs[0] = fp(VM_VERSION);
        xs[4..].copy_from_slice(&self.words());
        tagged(TAG_CONTRACT, &xs)
    }

    pub fn stats(&self) -> Stats {
        let count = |op: Op| self.ins.iter().filter(|i| i.op == op).count();
        Stats {
            slots: self.ins.iter().filter(|i| i.op != Op::Nop).count(),
            hashes: count(Op::H2) + count(Op::H3),
            compares: count(Op::Le),
            imms: count(Op::Ldi),
        }
    }
}
