//! Small high-level contract DSL compiling to CMYK VM v0.1 bytecode.
//!
//! Syntax:
//! ```text
//! let ok = out0.owner == p0 && out0.asset == p1 && p2 <= out0.value;
//! assert(ok);
//! ```
//!
//! Supports `let name = expr;`, `assert(expr);`, `if cond { a } else { b }`
//! (compiled to `SEL`), `==`, `<=`, `>=`, `+`, `-`, `*`, `&&`, `||`, `!`,
//! `is_zero(x)`, `h2(a, b)`, `h3(a, b, c)`, context symbols (`epoch`,
//! `self.contract`, `out0.params_hash`, `p0`..`p5`), witness `w0`..`w7`, and
//! `u64` literals (`0` uses `r7` without spending an `LDI` lane).

use std::collections::HashMap;

use thiserror::Error;

use crate::ctx::symbol;
use crate::isa::{Ins, Op, Program, ProgramError};
use crate::{WIT_LEN, ZERO_REG};

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum DslError {
    #[error("parse error: {0}")]
    Parse(String),
    #[error("compile error: {0}")]
    Compile(String),
    #[error(transparent)]
    Program(#[from] ProgramError),
}

// --- Lexer ---------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Num(u64),
    Let,
    If,
    Else,
    Assert,
    EqEq,
    Le,
    Ge,
    AndAnd,
    OrOr,
    Eq,
    Plus,
    Minus,
    Star,
    Bang,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semi,
}

fn lex(src: &str) -> Result<Vec<Tok>, DslError> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let two = if i + 1 < bytes.len() { Some(&src[i..i + 2]) } else { None };
        if let Some(tok) = match two {
            Some("==") => Some(Tok::EqEq),
            Some("<=") => Some(Tok::Le),
            Some(">=") => Some(Tok::Ge),
            Some("&&") => Some(Tok::AndAnd),
            Some("||") => Some(Tok::OrOr),
            _ => None,
        } {
            out.push(tok);
            i += 2;
            continue;
        }
        if let Some(tok) = match c {
            '=' => Some(Tok::Eq),
            '+' => Some(Tok::Plus),
            '-' => Some(Tok::Minus),
            '*' => Some(Tok::Star),
            '!' => Some(Tok::Bang),
            '(' => Some(Tok::LParen),
            ')' => Some(Tok::RParen),
            '{' => Some(Tok::LBrace),
            '}' => Some(Tok::RBrace),
            ',' => Some(Tok::Comma),
            ';' => Some(Tok::Semi),
            _ => None,
        } {
            out.push(tok);
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            if src[i..].starts_with("0x") {
                i += 2;
                while i < bytes.len() && (bytes[i] as char).is_ascii_hexdigit() {
                    i += 1;
                }
                let n = u64::from_str_radix(&src[start + 2..i], 16)
                    .map_err(|_| DslError::Parse(format!("bad hex literal `{}`", &src[start..i])))?;
                out.push(Tok::Num(n));
            } else {
                while i < bytes.len() && ((bytes[i] as char).is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                }
                let clean: String = src[start..i].chars().filter(|&ch| ch != '_').collect();
                let n = clean
                    .parse::<u64>()
                    .map_err(|_| DslError::Parse(format!("bad integer `{}`", &src[start..i])))?;
                out.push(Tok::Num(n));
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < bytes.len()
                && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            let s = &src[start..i];
            out.push(match s {
                "let" => Tok::Let,
                "if" => Tok::If,
                "else" => Tok::Else,
                "assert" => Tok::Assert,
                _ => Tok::Ident(s.to_string()),
            });
            continue;
        }
        return Err(DslError::Parse(format!("unexpected character `{c}`")));
    }
    Ok(out)
}

// --- AST & Parser --------------------------------------------------------

#[derive(Clone, Debug)]
enum Stmt {
    Let(String, Expr),
    Assert(Expr),
}

#[derive(Clone, Debug)]
enum Expr {
    Num(u64),
    Ident(String),
    Not(Box<Expr>),
    IsZero(Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    H2(Box<Expr>, Box<Expr>),
    H3(Box<Expr>, Box<Expr>, Box<Expr>),
    If(Box<Expr>, Box<Expr>, Box<Expr>),
}

#[derive(Clone, Copy, Debug)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Eq,
    Le,
    Ge,
    And,
    Or,
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn expect(&mut self, want: Tok) -> Result<(), DslError> {
        match self.next() {
            Some(ref t) if *t == want => Ok(()),
            other => Err(DslError::Parse(format!("expected {want:?}, found {other:?}"))),
        }
    }

    fn parse_program(&mut self) -> Result<Vec<Stmt>, DslError> {
        let mut stmts = Vec::new();
        while self.peek().is_some() {
            match self.peek() {
                Some(Tok::Let) => {
                    self.next();
                    let name = match self.next() {
                        Some(Tok::Ident(s)) => s,
                        other => return Err(DslError::Parse(format!("expected identifier, found {other:?}"))),
                    };
                    self.expect(Tok::Eq)?;
                    let expr = self.parse_or()?;
                    self.expect(Tok::Semi)?;
                    stmts.push(Stmt::Let(name, expr));
                }
                Some(Tok::Assert) => {
                    self.next();
                    self.expect(Tok::LParen)?;
                    let expr = self.parse_or()?;
                    self.expect(Tok::RParen)?;
                    self.expect(Tok::Semi)?;
                    stmts.push(Stmt::Assert(expr));
                }
                other => return Err(DslError::Parse(format!("expected `let` or `assert`, found {other:?}"))),
            }
        }
        Ok(stmts)
    }

    fn parse_or(&mut self) -> Result<Expr, DslError> {
        let mut lhs = self.parse_and()?;
        while self.peek() == Some(&Tok::OrOr) {
            self.next();
            lhs = Expr::Bin(BinOp::Or, Box::new(lhs), Box::new(self.parse_and()?));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr, DslError> {
        let mut lhs = self.parse_cmp()?;
        while self.peek() == Some(&Tok::AndAnd) {
            self.next();
            lhs = Expr::Bin(BinOp::And, Box::new(lhs), Box::new(self.parse_cmp()?));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<Expr, DslError> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek() {
                Some(Tok::EqEq) => BinOp::Eq,
                Some(Tok::Le) => BinOp::Le,
                Some(Tok::Ge) => BinOp::Ge,
                _ => break,
            };
            self.next();
            lhs = Expr::Bin(op, Box::new(lhs), Box::new(self.parse_add()?));
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<Expr, DslError> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Plus) => BinOp::Add,
                Some(Tok::Minus) => BinOp::Sub,
                _ => break,
            };
            self.next();
            lhs = Expr::Bin(op, Box::new(lhs), Box::new(self.parse_mul()?));
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<Expr, DslError> {
        let mut lhs = self.parse_unary()?;
        while self.peek() == Some(&Tok::Star) {
            self.next();
            lhs = Expr::Bin(BinOp::Mul, Box::new(lhs), Box::new(self.parse_unary()?));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, DslError> {
        if self.peek() == Some(&Tok::Bang) {
            self.next();
            return Ok(Expr::Not(Box::new(self.parse_unary()?)));
        }
        self.parse_atom()
    }

    fn parse_atom(&mut self) -> Result<Expr, DslError> {
        match self.next() {
            Some(Tok::Num(n)) => Ok(Expr::Num(n)),
            Some(Tok::LParen) => {
                let e = self.parse_or()?;
                self.expect(Tok::RParen)?;
                Ok(e)
            }
            Some(Tok::If) => {
                let cond = self.parse_or()?;
                self.expect(Tok::LBrace)?;
                let t = self.parse_or()?;
                self.expect(Tok::RBrace)?;
                self.expect(Tok::Else)?;
                self.expect(Tok::LBrace)?;
                let f = self.parse_or()?;
                self.expect(Tok::RBrace)?;
                Ok(Expr::If(Box::new(cond), Box::new(t), Box::new(f)))
            }
            Some(Tok::Ident(name)) => {
                if self.peek() == Some(&Tok::LParen) {
                    self.next();
                    let mut args = Vec::new();
                    if self.peek() != Some(&Tok::RParen) {
                        loop {
                            args.push(self.parse_or()?);
                            if self.peek() == Some(&Tok::Comma) {
                                self.next();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(Tok::RParen)?;
                    match (name.as_str(), args.len()) {
                        ("is_zero", 1) => Ok(Expr::IsZero(Box::new(args.remove(0)))),
                        ("h2", 2) => {
                            let b = args.pop().unwrap();
                            let a = args.pop().unwrap();
                            Ok(Expr::H2(Box::new(a), Box::new(b)))
                        }
                        ("h3", 3) => {
                            let c = args.pop().unwrap();
                            let b = args.pop().unwrap();
                            let a = args.pop().unwrap();
                            Ok(Expr::H3(Box::new(a), Box::new(b), Box::new(c)))
                        }
                        _ => Err(DslError::Parse(format!("unknown call `{name}` with {} args", args.len()))),
                    }
                } else {
                    Ok(Expr::Ident(name))
                }
            }
            other => Err(DslError::Parse(format!("unexpected token {other:?}"))),
        }
    }
}

// --- Codegen with simple register allocator over r0..r6 ------------------

struct Codegen {
    ins: Vec<Ins>,
    /// Variable bindings (`name -> reg`).
    vars: HashMap<String, u8>,
    /// Active temporary + variable registers (bits 0..7).
    used: u8,
    /// Pinned variable registers (cannot be freed as temporaries).
    pinned: u8,
}

impl Codegen {
    fn new() -> Self {
        Self { ins: Vec::new(), vars: HashMap::new(), used: 0, pinned: 0 }
    }

    fn alloc_tmp(&mut self) -> Result<u8, DslError> {
        for r in 0..7u8 {
            if (self.used >> r) & 1 == 0 {
                self.used |= 1 << r;
                return Ok(r);
            }
        }
        Err(DslError::Compile("out of registers (only r0–r6 available); simplify expression".into()))
    }

    fn free_if_tmp(&mut self, r: u8) {
        if r < 7 && (self.pinned >> r) & 1 == 0 {
            self.used &= !(1 << r);
        }
    }

    fn emit_expr(&mut self, e: &Expr, target: Option<u8>) -> Result<u8, DslError> {
        match e {
            Expr::Num(0) if target.is_none() => Ok(ZERO_REG),
            Expr::Num(n) => {
                let d = match target {
                    Some(r) => r,
                    None => self.alloc_tmp()?,
                };
                self.ins.push(Ins::ldi(d, *n));
                Ok(d)
            }
            Expr::Ident(name) => {
                if let Some(&r) = self.vars.get(name) {
                    if let Some(t) = target {
                        if t != r {
                            self.ins.push(Ins::binary(Op::Add, t, r, ZERO_REG));
                            return Ok(t);
                        }
                    }
                    return Ok(r);
                }
                let d = match target {
                    Some(r) => r,
                    None => self.alloc_tmp()?,
                };
                if let Some(idx) = symbol(name) {
                    self.ins.push(Ins::ldc(d, idx as u8));
                    Ok(d)
                } else if let Some(w) = name.strip_prefix('w').and_then(|s| s.parse::<usize>().ok()).filter(|&i| i < WIT_LEN) {
                    self.ins.push(Ins::ldw(d, w as u8));
                    Ok(d)
                } else {
                    Err(DslError::Compile(format!("unknown symbol `{name}`")))
                }
            }
            Expr::Not(x) => {
                let rx = self.emit_expr(x, target)?;
                let d = target.unwrap_or_else(|| if rx < 7 && (self.pinned >> rx) & 1 == 0 { rx } else { self.alloc_tmp().unwrap_or(0) });
                self.ins.push(Ins::unary(Op::Not, d, rx));
                if d != rx {
                    self.free_if_tmp(rx);
                }
                Ok(d)
            }
            Expr::IsZero(x) => {
                let rx = self.emit_expr(x, target)?;
                let d = target.unwrap_or_else(|| if rx < 7 && (self.pinned >> rx) & 1 == 0 { rx } else { self.alloc_tmp().unwrap_or(0) });
                self.ins.push(Ins::unary(Op::IsZero, d, rx));
                if d != rx {
                    self.free_if_tmp(rx);
                }
                Ok(d)
            }
            Expr::Bin(op, lhs, rhs) => {
                let ra = self.emit_expr(lhs, None)?;
                let rb = self.emit_expr(rhs, None)?;
                let d = match target {
                    Some(r) => r,
                    None if ra < 7 && (self.pinned >> ra) & 1 == 0 => ra,
                    None if rb < 7 && (self.pinned >> rb) & 1 == 0 => rb,
                    None => self.alloc_tmp()?,
                };
                let ins = match op {
                    BinOp::Add => Ins::binary(Op::Add, d, ra, rb),
                    BinOp::Sub => Ins::binary(Op::Sub, d, ra, rb),
                    BinOp::Mul | BinOp::And => Ins::binary(Op::Mul, d, ra, rb),
                    BinOp::Eq => Ins::binary(Op::Eq, d, ra, rb),
                    BinOp::Le => Ins::binary(Op::Le, d, ra, rb),
                    BinOp::Ge => Ins::binary(Op::Le, d, rb, ra),
                    BinOp::Or => Ins::binary(Op::Or, d, ra, rb),
                };
                self.ins.push(ins);
                if d != ra {
                    self.free_if_tmp(ra);
                }
                if d != rb {
                    self.free_if_tmp(rb);
                }
                Ok(d)
            }
            Expr::H2(a, b) => {
                let ra = self.emit_expr(a, None)?;
                let rb = self.emit_expr(b, None)?;
                let d = match target {
                    Some(r) => r,
                    None if ra < 7 && (self.pinned >> ra) & 1 == 0 => ra,
                    None => self.alloc_tmp()?,
                };
                self.ins.push(Ins::binary(Op::H2, d, ra, rb));
                if d != ra {
                    self.free_if_tmp(ra);
                }
                if d != rb {
                    self.free_if_tmp(rb);
                }
                Ok(d)
            }
            Expr::H3(a, b, c) => {
                let ra = self.emit_expr(a, None)?;
                let rb = self.emit_expr(b, None)?;
                let rc = self.emit_expr(c, None)?;
                let d = match target {
                    Some(r) => r,
                    None if ra < 7 && (self.pinned >> ra) & 1 == 0 => ra,
                    None => self.alloc_tmp()?,
                };
                self.ins.push(Ins::h3(d, ra, rb, rc));
                if d != ra {
                    self.free_if_tmp(ra);
                }
                if d != rb {
                    self.free_if_tmp(rb);
                }
                if d != rc {
                    self.free_if_tmp(rc);
                }
                Ok(d)
            }
            Expr::If(cond, t, f) => {
                let rc = self.emit_expr(cond, None)?;
                let ra = self.emit_expr(t, None)?;
                let rb = self.emit_expr(f, None)?;
                let d = match target {
                    Some(r) => r,
                    None if ra < 7 && (self.pinned >> ra) & 1 == 0 => ra,
                    None => self.alloc_tmp()?,
                };
                self.ins.push(Ins::sel(d, ra, rb, rc));
                if d != ra {
                    self.free_if_tmp(ra);
                }
                if d != rb {
                    self.free_if_tmp(rb);
                }
                if d != rc {
                    self.free_if_tmp(rc);
                }
                Ok(d)
            }
        }
    }
}

/// Compiles DSL source into a validated CMYK VM [`Program`].
pub fn compile(src: &str) -> Result<Program, DslError> {
    let toks = lex(src)?;
    let mut parser = Parser { toks, pos: 0 };
    let stmts = parser.parse_program()?;
    let mut cg = Codegen::new();
    for stmt in stmts {
        match stmt {
            Stmt::Let(name, expr) => {
                let r = cg.emit_expr(&expr, None)?;
                let r = if r == ZERO_REG {
                    let d = cg.alloc_tmp()?;
                    cg.ins.push(Ins::binary(Op::Add, d, ZERO_REG, ZERO_REG));
                    d
                } else {
                    r
                };
                cg.pinned |= 1 << r;
                cg.used |= 1 << r;
                cg.vars.insert(name, r);
            }
            Stmt::Assert(expr) => {
                let r = cg.emit_expr(&expr, None)?;
                cg.ins.push(Ins::assert(r));
                cg.free_if_tmp(r);
            }
        }
    }
    Ok(Program::new(&cg.ins)?)
}
