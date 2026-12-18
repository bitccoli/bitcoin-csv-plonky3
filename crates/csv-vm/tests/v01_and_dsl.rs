//! Tests for v0.1 templates (royalty, partial_offer, stream), Op::H3,
//! the M3 DSL compiler, and the static policy analyzer.

use csv_vm::field::{fp, Fp};
use csv_vm::poseidon::{h2, h3, params_hash};
use csv_vm::{
    analyze, assemble, compile_dsl, programs, run, CtxBuilder, OutCoin, PolicySafety, SelfCoin,
};

fn wit(vals: &[Fp]) -> [Fp; 8] {
    let mut w = [Fp::ZERO; 8];
    w[..vals.len()].copy_from_slice(vals);
    w
}

#[test]
fn h3_matches_h2_when_third_arg_is_zero() {
    let a = fp(123);
    let b = fp(456);
    assert_eq!(h3(a, b, Fp::ZERO), h2(a, b));
    assert_ne!(h3(a, b, fp(789)), h2(a, b));

    let p = assemble("LDW r0, 0\nLDW r1, 1\nLDW r2, 2\nH3 r3, r0, r1, r2\nLDC r4, p0\nEQ r3, r3, r4\nASSERT r3")
        .unwrap()
        .program;
    let mut bld = CtxBuilder::default();
    bld.params[0] = h3(fp(1), fp(2), fp(3));
    assert!(run(&p, &bld.build(), &wit(&[fp(1), fp(2), fp(3)])).is_ok());
    assert!(run(&p, &bld.build(), &wit(&[fp(1), fp(2), fp(4)])).is_err());
}

#[test]
fn royalty_partial_offer_and_stream_templates_work() {
    // 1. Persistent royalty NFT
    let royalty = assemble(programs::ROYALTY).unwrap().program;
    let mut params = [Fp::ZERO; 6];
    params[..3].copy_from_slice(&[fp(999), fp(50), fp(42)]);
    let ph = params_hash(&params);
    let mut b = CtxBuilder {
        this: SelfCoin { value: 1, asset: fp(777), contract: royalty.contract_id(), ..SelfCoin::default() },
        params,
        ..CtxBuilder::default()
    };
    b.outs[0] = OutCoin { value: 1, asset: fp(777), owner: fp(555), contract: royalty.contract_id(), params_hash: ph, ..OutCoin::default() };
    b.outs[1] = OutCoin { value: 50, asset: fp(42), owner: fp(999), ..OutCoin::default() };
    assert!(run(&royalty, &b.build(), &wit(&[])).is_ok());
    // Stripping params_hash is rejected!
    let mut stripped = b;
    stripped.outs[0].params_hash = fp(0);
    assert!(run(&royalty, &stripped.build(), &wit(&[])).is_err());
    // Contract-override theft on royalty payout (out1.contract != 0) or 2-input NFT swap is rejected!
    let mut bad_contract = b;
    bad_contract.outs[1].contract = fp(0xBAD);
    assert!(run(&royalty, &bad_contract.build(), &wit(&[])).is_err());
    let mut bad_asset = b;
    bad_asset.outs[0].asset = fp(0xBAD);
    assert!(run(&royalty, &bad_asset.build(), &wit(&[])).is_err());
    let mut bad_val = b;
    bad_val.outs[0].value = 0;
    assert!(run(&royalty, &bad_val.build(), &wit(&[])).is_err());

    // 2. Partial-fill limit order (price 2:1, fill 300 of 500, pay 600, return 200 change)
    let po = assemble(programs::PARTIAL_OFFER).unwrap().program;
    let mut params = [Fp::ZERO; 6];
    params[..4].copy_from_slice(&[
        h3(fp(3003), fp(42), Fp::ZERO),
        h3(po.contract_id(), fp(10), fp(3003)),
        fp(2),
        fp(1),
    ]);
    let ph = params_hash(&params);
    let mut b = CtxBuilder {
        this: SelfCoin { value: 500, asset: fp(10), owner: fp(3003), contract: po.contract_id(), ..SelfCoin::default() },
        params,
        ..CtxBuilder::default()
    };
    b.outs[0] = OutCoin { value: 600, asset: fp(42), owner: fp(3003), ..OutCoin::default() };
    b.outs[1] = OutCoin { value: 200, asset: fp(10), owner: fp(3003), contract: po.contract_id(), params_hash: ph, ..OutCoin::default() };
    assert!(run(&po, &b.build(), &wit(&[])).is_ok());
    // Underpaying (599 instead of 600) fails.
    let mut under = b;
    under.outs[0].value = 599;
    assert!(run(&po, &under.build(), &wit(&[])).is_err());
    // Contract-override theft on out0 or asset swap on out1 fails.
    let mut hijack = b;
    hijack.outs[0].contract = fp(0xBAD);
    assert!(run(&po, &hijack.build(), &wit(&[])).is_err());
    let mut swapped_change = b;
    swapped_change.outs[1].asset = fp(42);
    assert!(run(&po, &swapped_change.build(), &wit(&[])).is_err());

    // 3. Linear streaming vault (rate 10/epoch from epoch 100; at epoch 120 max_claim = 200)
    let stream = assemble(programs::STREAM).unwrap().program;
    let mut params = [Fp::ZERO; 6];
    params[..3].copy_from_slice(&[fp(8008), fp(10), fp(100)]);
    let ph = params_hash(&params);
    let mut b = CtxBuilder {
        epoch: 120,
        this: SelfCoin { value: 1_000, asset: fp(1), contract: stream.contract_id(), ..SelfCoin::default() },
        params,
        ..CtxBuilder::default()
    };
    b.outs[0] = OutCoin { value: 200, asset: fp(1), owner: fp(8008), ..OutCoin::default() };
    b.outs[1] = OutCoin { value: 800, asset: fp(1), contract: stream.contract_id(), params_hash: ph, ..OutCoin::default() };
    assert!(run(&stream, &b.build(), &wit(&[])).is_ok());
    // Claiming 201 fails.
    let mut over = b;
    over.outs[0].value = 201;
    over.outs[1].value = 799;
    assert!(run(&stream, &over.build(), &wit(&[])).is_err());
}

#[test]
fn dsl_compiles_offer_and_vault_and_analyzer_classifies_policies() {
    let dsl_offer = compile_dsl(
        "
        // Non-interactive offer in DSL
        assert(out0.owner == p0 && out0.asset == p1 && p2 <= out0.value);
        ",
    )
    .unwrap();
    let mut b = CtxBuilder::default();
    b.params[..3].copy_from_slice(&[fp(3003), fp(42), fp(1_000)]);
    b.outs[0] = OutCoin { value: 1_000, asset: fp(42), owner: fp(3003), ..OutCoin::default() };
    assert!(run(&dsl_offer, &b.build(), &wit(&[])).is_ok());
    b.outs[0].value = 999;
    assert!(run(&dsl_offer, &b.build(), &wit(&[])).is_err());

    let dsl_vault = compile_dsl(
        "
        let path = w0;
        let expected_tag = if path { p0 } else { p2 };
        let auth = h2(w1, 0) == expected_tag;
        let unlocked = (p1 <= epoch) || path;
        assert(auth && unlocked);
        ",
    )
    .unwrap();
    let mut vb = CtxBuilder { epoch: 10, ..CtxBuilder::default() };
    vb.params[..3].copy_from_slice(&[h2(fp(7), Fp::ZERO), fp(500), h2(fp(11), Fp::ZERO)]);
    assert!(run(&dsl_vault, &vb.build(), &wit(&[Fp::ONE, fp(7)])).is_ok());
    assert!(run(&dsl_vault, &vb.build(), &wit(&[Fp::ZERO, fp(11)])).is_err());
    vb.epoch = 500;
    assert!(run(&dsl_vault, &vb.build(), &wit(&[Fp::ZERO, fp(11)])).is_ok());

    // Static policy analyzer classification
    assert_eq!(analyze(&dsl_offer).safety, PolicySafety::CovenantOnly);
    assert_eq!(analyze(&dsl_vault).safety, PolicySafety::AuthenticatedOnly);
    let htlc = assemble(programs::HTLC).unwrap().program;
    assert_eq!(analyze(&htlc).safety, PolicySafety::AuthenticatedAndCovenant);
    // Dead load of out0.owner that never feeds ASSERT must still be caught as AnyoneCanSpend!
    let dead = assemble("LDC r0, out0.owner\nLDI r1, 1\nASSERT r1").unwrap().program;
    assert_eq!(analyze(&dead).safety, PolicySafety::AnyoneCanSpend);

    // Analyzer lint flags v1 STREAM (missing out0.value, out0.contract, out0.asset)
    // and unsafe DSL offers without out0.contract == 0, while all hardened templates
    // (HTLC, OFFER, OFFER_V2, PARTIAL_OFFER, ROYALTY, STREAM_V2) have zero warnings.
    let stream_v1 = assemble(programs::STREAM).unwrap().program;
    let v1_warns = analyze(&stream_v1).warnings;
    assert!(v1_warns.len() >= 3, "v1 STREAM must trigger value, contract, and asset lints: {v1_warns:?}");
    assert!(
        analyze(&dsl_offer).warnings.iter().any(|w| w.contains("out0.contract")),
        "DSL offer without out0.contract must warn"
    );
    let stream_v2 = assemble(programs::STREAM_V2).unwrap().program;
    assert_eq!(stream_v2.stats().slots, 29);
    assert_eq!(analyze(&stream_v2).safety, PolicySafety::CovenantOnly);
    assert!(analyze(&stream_v2).warnings.is_empty(), "STREAM_V2 must have no lint warnings");
    for (name, src) in [
        ("HTLC", programs::HTLC),
        ("OFFER", programs::OFFER),
        ("OFFER_V2", programs::OFFER_V2),
        ("PARTIAL_OFFER", programs::PARTIAL_OFFER),
        ("ROYALTY", programs::ROYALTY),
    ] {
        let p = assemble(src).unwrap().program;
        assert!(analyze(&p).warnings.is_empty(), "{name} must have no lint warnings: {:?}", analyze(&p).warnings);
    }

    // BudgetSummary + ProvenCovenant separation:
    let sv2_rep = analyze(&stream_v2);
    assert_eq!(sv2_rep.budget.slots_used, 29);
    assert_eq!(sv2_rep.budget.slots_max, 32);
    assert!(matches!(
        sv2_rep.proven_covenant,
        csv_vm::ProvenCovenant::LeanVerifiedTemplate { name: "stream_v2", .. }
    ));
    let dsl_rep = analyze(&dsl_offer);
    assert_eq!(dsl_rep.proven_covenant, csv_vm::ProvenCovenant::UnverifiedBytecode);
}
