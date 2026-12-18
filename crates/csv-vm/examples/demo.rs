//! Assembles the example contracts and runs one accepted and one rejected
//! spend of each. `cargo run -p csv-vm --example demo`

use csv_vm::field::{fp, to_hex};
use csv_vm::poseidon::h2;
use csv_vm::{assemble, programs, run, CtxBuilder, Fp, OutCoin, SelfCoin};

fn wit(vals: &[Fp]) -> [Fp; 8] {
    let mut w = [Fp::ZERO; 8];
    w[..vals.len()].copy_from_slice(vals);
    w
}

fn show(name: &str, src: &str, cases: &[(&str, csv_vm::Ctx, [Fp; 8])]) {
    let a = assemble(src).expect("assembles");
    let s = a.program.stats();
    println!("{name}");
    println!("  contract_id  0x{}", to_hex(&a.program.contract_id()));
    println!("  budget       {} / 32 slots · {} / 2 hash · {} / 2 compare", s.slots, s.hashes, s.compares);
    for lint in &a.lints {
        println!("  lint         {lint}");
    }
    for (label, ctx, w) in cases {
        match run(&a.program, ctx, w) {
            Ok(_) => println!("  accept       {label}"),
            Err(e) => println!("  reject       {label}  ({e})"),
        }
    }
    println!();
}

fn main() {
    // HTLC: p0 hashlock, p1 expiry 100, p2 claimant 1001, p3 refund 2002.
    let preimage = fp(0xC0FFEE);
    let htlc = |epoch, to, value| {
        let mut b = CtxBuilder {
            epoch,
            this: SelfCoin { value: 5_000, ..SelfCoin::default() },
            ..CtxBuilder::default()
        };
        b.params[..4].copy_from_slice(&[h2(preimage, Fp::ZERO), fp(100), fp(1001), fp(2002)]);
        b.outs[0] = OutCoin { value, owner: fp(to), ..OutCoin::default() };
        b.build()
    };
    show(
        "HTLC",
        programs::HTLC,
        &[
            ("claim with the preimage, paying the claimant", htlc(50, 1001, 5_000), wit(&[Fp::ONE, preimage])),
            ("claim with the preimage, paying someone else", htlc(50, 666, 5_000), wit(&[Fp::ONE, preimage])),
            ("refund before expiry", htlc(99, 2002, 5_000), wit(&[Fp::ZERO])),
            ("refund at expiry", htlc(100, 2002, 5_000), wit(&[Fp::ZERO])),
        ],
    );

    // Vault: owner secret 7, heir secret 11, unlock epoch 500.
    let vault = |epoch| {
        let mut b = CtxBuilder { epoch, ..CtxBuilder::default() };
        b.params[..3].copy_from_slice(&[h2(fp(7), Fp::ZERO), fp(500), h2(fp(11), Fp::ZERO)]);
        b.build()
    };
    show(
        "Vault",
        programs::VAULT,
        &[
            ("owner, epoch 1", vault(1), wit(&[Fp::ONE, fp(7)])),
            ("heir, epoch 499", vault(499), wit(&[Fp::ZERO, fp(11)])),
            ("heir, epoch 500", vault(500), wit(&[Fp::ZERO, fp(11)])),
        ],
    );

    // Offer: maker 3003 wants at least 1000 of asset 42.
    let offer = |value| {
        let mut b = CtxBuilder::default();
        b.params[..3].copy_from_slice(&[fp(3003), fp(42), fp(1_000)]);
        b.outs[0] = OutCoin { value, asset: fp(42), owner: fp(3003), ..OutCoin::default() };
        b.build()
    };
    show(
        "Offer",
        programs::OFFER,
        &[
            ("taker pays 1000", offer(1_000), wit(&[])),
            ("taker pays 999", offer(999), wit(&[])),
        ],
    );

    // A program the lints should catch.
    show("Anyone-can-spend", "LDI r0, 1\nASSERT r0", &[]);
}
