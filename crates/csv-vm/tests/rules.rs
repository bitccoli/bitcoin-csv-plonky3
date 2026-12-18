//! Validation rules, encoding, lints and the arithmetic edge cases the M1
//! circuit must reproduce.

use csv_vm::isa::ALL_OPS;
use csv_vm::{
    assemble, disassemble, programs, run, AsmError, CtxBuilder, Fp, Ins, Lint, Op, Program,
    ProgramError, VmError,
};

fn asm(src: &str) -> Result<Program, AsmError> {
    assemble(src).map(|a| a.program)
}

fn empty_wit() -> [Fp; 8] {
    [Fp::ZERO; 8]
}

#[test]
fn programs_longer_than_32_are_rejected() {
    let src = "ADD r0, r0, r0\n".repeat(33);
    assert_eq!(asm(&src).unwrap_err(), AsmError::Program(ProgramError::TooLong(33)));
    assert!(asm(&"ADD r0, r0, r0\n".repeat(32)).is_ok());
}

#[test]
fn a_third_hash_or_compare_is_rejected() {
    let hashes = "H2 r0, r1, r2\nH2 r0, r1, r2\nH2 r0, r1, r2\nASSERT r0";
    assert_eq!(asm(hashes).unwrap_err(), AsmError::Program(ProgramError::TooManyHashes(3)));
    let compares = "LE r0, r1, r2\nLE r0, r1, r2\nLE r0, r1, r2\nASSERT r0";
    assert_eq!(asm(compares).unwrap_err(), AsmError::Program(ProgramError::TooManyCompares(3)));
    let imms = "LDI r0, 1\n".repeat(3);
    assert_eq!(asm(&imms).unwrap_err(), AsmError::Program(ProgramError::TooManyImms(3)));
}

#[test]
fn r7_cannot_be_written() {
    assert_eq!(
        asm("LDI r7, 5").unwrap_err(),
        AsmError::Program(ProgramError::WritesZeroReg { slot: 0 })
    );
    assert!(asm("ADD r0, r7, r7\nISZERO r0, r0\nASSERT r0").is_ok());
}

#[test]
fn out_of_range_indices_are_rejected() {
    assert_eq!(
        Program::new(&[Ins::ldc(0, 32)]).unwrap_err(),
        ProgramError::BadCtxIndex { slot: 0, idx: 32 }
    );
    assert_eq!(
        Program::new(&[Ins::ldw(0, 8)]).unwrap_err(),
        ProgramError::BadWitIndex { slot: 0, idx: 8 }
    );
    assert!(asm("LDC r0, 30").is_ok());
    // Finding 6: masked `out2.*` slots (22..=26 and 31) are reserved and rejected.
    for idx in [22u8, 23, 24, 25, 26, 31] {
        assert_eq!(
            Program::new(&[Ins::ldc(0, idx)]).unwrap_err(),
            ProgramError::BadCtxIndex { slot: 0, idx }
        );
    }
    assert!(asm("LDC r0, 31").is_err());
    assert!(matches!(asm("LDC r0, out2.value"), Err(AsmError::Syntax { .. })));
    assert!(matches!(asm("LDC r0, out2.params_hash"), Err(AsmError::Syntax { .. })));
    assert!(matches!(asm("LDC r0, 32"), Err(AsmError::Syntax { .. })));
    assert!(matches!(asm("LDC r0, out3.owner"), Err(AsmError::Syntax { .. })));
    assert!(matches!(asm("ADD r8, r0, r1"), Err(AsmError::Syntax { .. })));
}

#[test]
fn unused_fields_must_be_zero() {
    // Two encodings of "ASSERT r1" would give two contract_ids for one program.
    let mut i = Ins::assert(1);
    i.imm = 9;
    assert_eq!(Program::new(&[i]).unwrap_err(), ProgramError::NonCanonical { slot: 0 });
}

#[test]
fn every_instruction_round_trips_through_its_word() {
    for p in [programs::HTLC, programs::VAULT, programs::OFFER] {
        let prog = asm(p).unwrap();
        assert_eq!(Program::from_words(&prog.words()).unwrap(), prog);
    }
    for op in ALL_OPS {
        let i = Ins { op, ..Ins::default() };
        assert_eq!(Ins::decode(i.encode()), Some(i));
    }
    let max = Ins::ldi(6, u64::MAX);
    assert_eq!(Ins::decode(max.encode()), Some(max));
}

#[test]
fn junk_words_are_rejected() {
    let mut words = asm(programs::OFFER).unwrap().words();
    words[3] = -Fp::ONE; // far above 82 bits
    assert_eq!(Program::from_words(&words).unwrap_err(), ProgramError::BadEncoding { slot: 3 });
}

#[test]
fn contract_id_changes_with_any_change() {
    let base = asm(programs::OFFER).unwrap();
    let mut src = programs::OFFER.replace("LE  r1, r1, r2", "LE  r1, r2, r1");
    assert_ne!(asm(&src).unwrap().contract_id(), base.contract_id());
    // Trailing NOPs are padding: the same program, the same id.
    src = format!("{}\nNOP\nNOP\n", programs::OFFER);
    assert_eq!(asm(&src).unwrap().contract_id(), base.contract_id());
}

#[test]
fn disassembly_reassembles_to_the_same_program() {
    for p in [programs::HTLC, programs::VAULT, programs::OFFER] {
        let prog = asm(p).unwrap();
        assert_eq!(asm(&disassemble(&prog)).unwrap(), prog);
    }
}

#[test]
fn le_refuses_wrapped_operands() {
    // 0 − 1 is p − 1, a huge field element. Without the range check it would
    // compare as a large amount; with it, the spend can't be proven.
    let p = asm("LDI r0, 0\nLDI r1, 1\nSUB r2, r0, r1\nLE r3, r2, r1\nASSERT r3").unwrap();
    let r = run(&p, &CtxBuilder::default().build(), &empty_wit());
    assert_eq!(r.unwrap_err(), VmError::OutOfRange { slot: 3 });
}

#[test]
fn le_works_across_u64_and_up_to_u128() {
    // Products of two u64 amounts fit below 2^128, so a royalty check like
    // `price * bps <= paid * 10000` is safe.
    let p = asm(
        "LDI r0, 18446744073709551615\nMUL r1, r0, r0\nLDI r2, 1\nADD r2, r1, r2\nLE r3, r1, r2\nASSERT r3",
    )
    .unwrap();
    assert!(run(&p, &CtxBuilder::default().build(), &empty_wit()).is_ok());
}

#[test]
fn boolean_ops_refuse_non_booleans() {
    let ctx = CtxBuilder::default().build();
    let not = asm("LDI r0, 2\nNOT r1, r0").unwrap();
    assert_eq!(run(&not, &ctx, &empty_wit()).unwrap_err(), VmError::NotBoolean { slot: 1, op: "NOT" });
    let or = asm("LDI r0, 1\nLDI r1, 3\nOR r2, r0, r1").unwrap();
    assert_eq!(run(&or, &ctx, &empty_wit()).unwrap_err(), VmError::NotBoolean { slot: 2, op: "OR" });
}

#[test]
fn assert_needs_exactly_one() {
    let ctx = CtxBuilder::default().build();
    let p = asm("LDI r0, 2\nASSERT r0").unwrap();
    assert_eq!(run(&p, &ctx, &empty_wit()).unwrap_err(), VmError::AssertFailed { slot: 1 });
}

#[test]
fn lints_flag_risky_programs() {
    let open = assemble("LDI r0, 1\nASSERT r0").unwrap();
    assert_eq!(open.lints, vec![Lint::NoAuthOrCovenant]);
    let no_assert = assemble("LDW r0, 0").unwrap();
    assert_eq!(no_assert.lints, vec![Lint::NoAssert]);
    let sub = assemble("LDW r0, 0\nSUB r1, r0, r0\nISZERO r1, r1\nASSERT r1").unwrap();
    assert_eq!(sub.lints, vec![Lint::SubWraps { line: 2 }]);
}

#[test]
fn ctx_hash_binds_every_slot() {
    let base = CtxBuilder::default();
    let h = base.build().hash();
    let mut changed = base;
    changed.outs[2].contract = Fp::ONE;
    assert_ne!(changed.build().hash(), h);
    let mut changed = base;
    changed.epoch = 1;
    assert_ne!(changed.build().hash(), h);
}

#[test]
fn opcode_table_is_complete() {
    assert_eq!(ALL_OPS.len(), 16);
    for (code, op) in ALL_OPS.iter().enumerate() {
        assert_eq!(op.code() as usize, code);
        assert_eq!(Op::from_mnemonic(op.mnemonic()), Some(*op));
    }
}
