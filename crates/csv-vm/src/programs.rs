//! Standard contract programs in v0/v0.1 assembly.

pub const HTLC: &str = include_str!("../programs/htlc.asm");
pub const VAULT: &str = include_str!("../programs/vault.asm");
pub const OFFER: &str = include_str!("../programs/offer.asm");
pub const ROYALTY: &str = include_str!("../programs/royalty.asm");
pub const PARTIAL_OFFER: &str = include_str!("../programs/partial_offer.asm");
/// UNSAFE legacy v1 stream (over-claimable and divertible); kept only for
/// frozen v1 vector history. Use [`STREAM_V2`] in wallets and new contracts.
pub const STREAM: &str = include_str!("../programs/stream.asm");
/// Safe streaming payment template (tracks watermark in `state`, binds `out0.value` and assets).
pub const STREAM_V2: &str = include_str!("../programs/stream_v2.asm");
/// Dual-slot non-interactive offer (`p3 = 0` pays in `out0`, `p3 = 1` pays in `out1`).
pub const OFFER_V2: &str = include_str!("../programs/offer_v2.asm");
