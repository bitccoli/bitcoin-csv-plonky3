//! The plans/02a §6 example programs: accepting and rejecting cases.

use csv_vm::field::fp;
use csv_vm::poseidon::h2;
use csv_vm::{assemble, programs, run, CtxBuilder, Fp, OutCoin, Program, SelfCoin, Stats, VmError};

fn load(src: &str) -> Program {
    let a = assemble(src).expect("example program assembles");
    assert!(a.lints.is_empty(), "unexpected lints: {:?}", a.lints);
    a.program
}

fn wit(vals: &[Fp]) -> [Fp; 8] {
    let mut w = [Fp::ZERO; 8];
    w[..vals.len()].copy_from_slice(vals);
    w
}

fn tag(secret: u64) -> Fp {
    h2(fp(secret), Fp::ZERO)
}

fn is_assert_failure(r: Result<csv_vm::Trace, VmError>) -> bool {
    matches!(r, Err(VmError::AssertFailed { .. }))
}

// ---------- HTLC ----------

const PREIMAGE: u64 = 0xC0FFEE;
const EXPIRY: u64 = 100;
const CLAIM: u64 = 1001;
const REFUND: u64 = 2002;

fn htlc_ctx(epoch: u64, paid_to: u64, paid: u64) -> csv_vm::Ctx {
    let mut b = CtxBuilder {
        epoch,
        this: SelfCoin { value: 5_000, ..SelfCoin::default() },
        ..CtxBuilder::default()
    };
    b.params[0] = tag(PREIMAGE);
    b.params[1] = fp(EXPIRY);
    b.params[2] = fp(CLAIM);
    b.params[3] = fp(REFUND);
    b.outs[0] = OutCoin { value: paid, owner: fp(paid_to), ..OutCoin::default() };
    b.build()
}

#[test]
fn htlc_budget_matches_the_plan() {
    let p = load(programs::HTLC);
    assert_eq!(p.stats(), Stats { slots: 27, hashes: 1, compares: 1, imms: 0 });
}

#[test]
fn htlc_rejects_wrong_asset_and_contract_override() {
    let p = load(programs::HTLC);
    let mut b = CtxBuilder {
        epoch: 50,
        this: SelfCoin { value: 5_000, asset: fp(7), ..SelfCoin::default() },
        ..CtxBuilder::default()
    };
    b.params[0] = h2(fp(PREIMAGE), Fp::ZERO);
    b.params[1] = fp(EXPIRY);
    b.params[2] = fp(CLAIM);
    b.params[3] = fp(REFUND);
    b.outs[0] = OutCoin { value: 5_000, asset: fp(7), owner: fp(CLAIM), ..OutCoin::default() };
    assert!(run(&p, &b.build(), &wit(&[Fp::ONE, fp(PREIMAGE)])).is_ok());

    let mut bad_asset = b;
    bad_asset.outs[0].asset = fp(999);
    assert!(is_assert_failure(run(&p, &bad_asset.build(), &wit(&[Fp::ONE, fp(PREIMAGE)]))));

    let mut bad_contract = b;
    bad_contract.outs[0].contract = fp(0xBAD);
    assert!(is_assert_failure(run(&p, &bad_contract.build(), &wit(&[Fp::ONE, fp(PREIMAGE)]))));
}

#[test]
fn htlc_claim_with_preimage_pays_claimant() {
    let p = load(programs::HTLC);
    let ok = run(&p, &htlc_ctx(50, CLAIM, 5_000), &wit(&[Fp::ONE, fp(PREIMAGE)]));
    assert!(ok.is_ok(), "{ok:?}");
}

#[test]
fn htlc_claim_rejects_wrong_preimage() {
    let p = load(programs::HTLC);
    assert!(is_assert_failure(run(&p, &htlc_ctx(50, CLAIM, 5_000), &wit(&[Fp::ONE, fp(PREIMAGE + 1)]))));
}

#[test]
fn htlc_claim_rejects_paying_someone_else() {
    let p = load(programs::HTLC);
    // The preimage is public once revealed; the covenant still fixes the payee.
    assert!(is_assert_failure(run(&p, &htlc_ctx(50, 666, 5_000), &wit(&[Fp::ONE, fp(PREIMAGE)]))));
}

#[test]
fn htlc_claim_rejects_partial_value() {
    let p = load(programs::HTLC);
    assert!(is_assert_failure(run(&p, &htlc_ctx(50, CLAIM, 4_999), &wit(&[Fp::ONE, fp(PREIMAGE)]))));
}

#[test]
fn htlc_refund_rejected_before_expiry() {
    let p = load(programs::HTLC);
    assert!(is_assert_failure(run(&p, &htlc_ctx(99, REFUND, 5_000), &wit(&[Fp::ZERO]))));
}

#[test]
fn htlc_refund_allowed_from_expiry() {
    let p = load(programs::HTLC);
    assert!(run(&p, &htlc_ctx(100, REFUND, 5_000), &wit(&[Fp::ZERO])).is_ok());
}

#[test]
fn htlc_refund_cannot_pay_claimant() {
    let p = load(programs::HTLC);
    assert!(is_assert_failure(run(&p, &htlc_ctx(200, CLAIM, 5_000), &wit(&[Fp::ZERO]))));
}

#[test]
fn htlc_claim_still_works_after_expiry() {
    // As written in plans/02a, the claim path has no deadline: whoever reveals
    // the preimage first wins, even after expiry. A strict HTLC needs one more
    // LE (the second compare lane) to close the claim path at expiry.
    let p = load(programs::HTLC);
    assert!(run(&p, &htlc_ctx(500, CLAIM, 5_000), &wit(&[Fp::ONE, fp(PREIMAGE)])).is_ok());
}

#[test]
fn htlc_rejects_non_boolean_path() {
    let p = load(programs::HTLC);
    let r = run(&p, &htlc_ctx(50, CLAIM, 5_000), &wit(&[fp(2), fp(PREIMAGE)]));
    assert!(matches!(r, Err(VmError::NotBoolean { op: "SEL", .. })), "{r:?}");
}

// ---------- Vault ----------

const OWNER_SECRET: u64 = 7;
const HEIR_SECRET: u64 = 11;
const UNLOCK: u64 = 500;

fn vault_ctx(epoch: u64) -> csv_vm::Ctx {
    let mut b = CtxBuilder { epoch, ..CtxBuilder::default() };
    b.params[0] = tag(OWNER_SECRET);
    b.params[1] = fp(UNLOCK);
    b.params[2] = tag(HEIR_SECRET);
    b.build()
}

#[test]
fn vault_budget_matches_the_plan() {
    assert_eq!(load(programs::VAULT).stats(), Stats { slots: 13, hashes: 1, compares: 1, imms: 0 });
}

#[test]
fn vault_owner_can_spend_any_time() {
    let p = load(programs::VAULT);
    assert!(run(&p, &vault_ctx(1), &wit(&[Fp::ONE, fp(OWNER_SECRET)])).is_ok());
}

#[test]
fn vault_heir_locked_before_unlock() {
    let p = load(programs::VAULT);
    assert!(is_assert_failure(run(&p, &vault_ctx(499), &wit(&[Fp::ZERO, fp(HEIR_SECRET)]))));
}

#[test]
fn vault_heir_can_spend_from_unlock() {
    let p = load(programs::VAULT);
    assert!(run(&p, &vault_ctx(500), &wit(&[Fp::ZERO, fp(HEIR_SECRET)])).is_ok());
}

#[test]
fn vault_rejects_wrong_secret_on_each_path() {
    let p = load(programs::VAULT);
    assert!(is_assert_failure(run(&p, &vault_ctx(1), &wit(&[Fp::ONE, fp(HEIR_SECRET)]))));
    assert!(is_assert_failure(run(&p, &vault_ctx(900), &wit(&[Fp::ZERO, fp(OWNER_SECRET)]))));
    assert!(is_assert_failure(run(&p, &vault_ctx(900), &wit(&[Fp::ZERO, fp(99)]))));
}

// ---------- Offer ----------

const MAKER: u64 = 3003;
const WANTED: u64 = 42;
const MIN: u64 = 1_000;

fn offer_ctx(owner: u64, asset: u64, value: u64) -> csv_vm::Ctx {
    let mut b = CtxBuilder::default();
    b.params[0] = fp(MAKER);
    b.params[1] = fp(WANTED);
    b.params[2] = fp(MIN);
    b.outs[0] = OutCoin { value, asset: fp(asset), owner: fp(owner), ..OutCoin::default() };
    b.build()
}

#[test]
fn offer_budget_matches_the_plan() {
    assert_eq!(load(programs::OFFER).stats(), Stats { slots: 15, hashes: 0, compares: 1, imms: 0 });
}

#[test]
fn offer_rejects_contract_override_payout_theft() {
    let p = load(programs::OFFER);
    let mut b = CtxBuilder::default();
    b.params[0] = fp(MAKER);
    b.params[1] = fp(WANTED);
    b.params[2] = fp(MIN);
    b.outs[0] = OutCoin { value: MIN, asset: fp(WANTED), owner: fp(MAKER), contract: fp(0xBAD), ..OutCoin::default() };
    assert!(is_assert_failure(run(&p, &b.build(), &wit(&[]))));
}

#[test]
fn offer_filled_at_or_above_minimum() {
    let p = load(programs::OFFER);
    assert!(run(&p, &offer_ctx(MAKER, WANTED, MIN), &wit(&[])).is_ok());
    assert!(run(&p, &offer_ctx(MAKER, WANTED, 5 * MIN), &wit(&[])).is_ok());
}

#[test]
fn offer_rejects_underpayment_wrong_asset_and_wrong_maker() {
    let p = load(programs::OFFER);
    assert!(is_assert_failure(run(&p, &offer_ctx(MAKER, WANTED, MIN - 1), &wit(&[]))));
    assert!(is_assert_failure(run(&p, &offer_ctx(MAKER, WANTED + 1, MIN), &wit(&[]))));
    assert!(is_assert_failure(run(&p, &offer_ctx(MAKER + 1, WANTED, MIN), &wit(&[]))));
}

// ---------- Identity ----------

#[test]
fn example_contract_ids_are_distinct() {
    let ids = [programs::HTLC, programs::VAULT, programs::OFFER].map(|s| load(s).contract_id());
    assert_ne!(ids[0], ids[1]);
    assert_ne!(ids[1], ids[2]);
    assert_ne!(ids[0], ids[2]);
}

#[test]
fn frozen_v1_template_contract_ids() {
    assert_eq!(csv_vm::VM_VERSION, 1);
    let templates = [
        ("HTLC", programs::HTLC),
        ("VAULT", programs::VAULT),
        ("OFFER", programs::OFFER),
        ("OFFER_V2", programs::OFFER_V2),
        ("ROYALTY", programs::ROYALTY),
        ("PARTIAL_OFFER", programs::PARTIAL_OFFER),
        ("STREAM", programs::STREAM),
        ("STREAM_V2", programs::STREAM_V2),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (name, src) in templates {
        let id1 = assemble(src).unwrap().program.contract_id();
        let id2 = assemble(src).unwrap().program.contract_id();
        assert_eq!(id1, id2, "contract_id must be deterministic for {name}");
        assert!(!id1.is_zero(), "contract_id must be non-zero for {name}");
        assert!(seen.insert(id1.to_bytes()), "duplicate contract_id for {name}");
    }
}
