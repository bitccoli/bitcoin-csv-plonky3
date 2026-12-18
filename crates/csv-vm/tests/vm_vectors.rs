//! Shared VM execution vectors matching `formal/Cmyk/VmVectors.lean`.

use csv_vm::field::{fp, to_u128};
use csv_vm::{asm::assemble, run, Ctx, CtxBuilder, Fp, WIT_LEN};

fn run_asm(src: &str, ctx: &Ctx, wit: &[Fp; WIT_LEN]) -> Result<[u128; 7], String> {
    let asm = assemble(src).map_err(|e| format!("{e}"))?;
    asm.program.validate_executable().map_err(|e| format!("{e}"))?;
    let res = run(&asm.program, ctx, wit).map_err(|e| format!("{e}"))?;
    Ok(core::array::from_fn(|i| {
        to_u128(&res.regs[i]).expect("canonical u128")
    }))
}

#[test]
fn shared_vm_execution_vectors_match_lean() {
    let ctx = CtxBuilder::default().build();
    let wit = [fp(0); WIT_LEN];

    // Vector 1: no-ASSERT rejected by validate_executable (matching Lean validateProgram)
    let no_assert = assemble("LDI r0, 42\nADD r1, r0, r0").unwrap();
    assert!(no_assert.program.validate_executable().is_err());

    // Vector 2: arithmetic + EQ + ASSERT -> r0..r6 = [21, 42, 42, 1, 0, 0, 0]
    let regs = run_asm(
        "LDI r0, 21\nADD r1, r0, r0\nLDI r2, 42\nEQ r3, r1, r2\nASSERT r3",
        &ctx,
        &wit,
    )
    .expect("arith_eq passes");
    assert_eq!(regs, [21, 42, 42, 1, 0, 0, 0]);

    // Vector 2b: > 2 LDI lanes rejected
    assert!(assemble("LDI r0, 1\nLDI r1, 2\nLDI r2, 3\nASSERT r0").is_err());

    // Vector 3: ASSERT(0) rejected
    assert!(run_asm("LDI r0, 0\nASSERT r0", &ctx, &wit).is_err());

    // Vector 4: LE boundary (100 <= 100 -> 1, 101 <= 100 -> 0)
    let regs_le = run_asm(
        "LDI r0, 100\nLDI r1, 1\nLE r2, r0, r0\nADD r3, r0, r1\nLE r4, r3, r0\nISZERO r5, r4\nMUL r6, r2, r5\nASSERT r6",
        &ctx,
        &wit,
    )
    .expect("le boundary passes");
    assert_eq!(regs_le, [100, 1, 1, 101, 0, 1, 1]);
}
