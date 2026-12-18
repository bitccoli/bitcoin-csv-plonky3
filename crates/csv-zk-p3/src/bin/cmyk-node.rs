//! Minimal CMYK Data-Availability (DA) HTTP server and Bitcoin Core anchor observer CLI.
//!
//! `serve-da` serves immutable CMYKE1 blobs at `/epoch/<n>/<sha256>`.
//! `sync` replays epoch publications directly from Bitcoin Core.

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use csv_zk_p3::bitcoin_anchor::{AnchorCheckpoint, AnchorSelection, BitcoinCore};
use csv_zk_p3::SealedPqEpoch;

fn usage() -> ! {
    eprintln!(
        "Usage:\n  cmyk-node serve-da --dir <da-dir> --bind <127.0.0.1:8080>\n  cmyk-node sync --datadir <btc-dir> --checkpoint <file> [--network regtest|signet|mainnet] [--first-height <h>] [--min-conf <n>]"
    );
    std::process::exit(2);
}

fn flag_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn run_serve_da(args: &[String]) {
    let dir = PathBuf::from(flag_val(args, "--dir").unwrap_or_else(|| usage()));
    let bind = flag_val(args, "--bind").unwrap_or_else(|| "127.0.0.1:8080".to_string());
    csv_core::da::serve_da_loop(&dir, &bind, |body, epoch| {
        SealedPqEpoch::from_bytes(body).is_ok_and(|decoded| decoded.epoch == epoch)
    })
    .expect("serve DA loop");
}

fn run_sync(args: &[String]) {
    let btc_dir = PathBuf::from(flag_val(args, "--datadir").unwrap_or_else(|| usage()));
    let cp_path = PathBuf::from(flag_val(args, "--checkpoint").unwrap_or_else(|| usage()));
    let first_height: u64 = flag_val(args, "--first-height")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let min_conf: u64 = flag_val(args, "--min-conf")
        .and_then(|s| s.parse().ok())
        .unwrap_or(6);
    let net = match flag_val(args, "--network").as_deref() {
        Some("signet") => bitcoin::Network::Signet,
        Some("mainnet") => bitcoin::Network::Bitcoin,
        _ => bitcoin::Network::Regtest,
    };

    let mut cp = if cp_path.exists() {
        let bytes = fs::read(&cp_path).expect("read checkpoint");
        AnchorCheckpoint::from_bytes(&bytes).expect("decode checkpoint")
    } else {
        AnchorCheckpoint::new()
    };

    let core = BitcoinCore::new("bitcoin-cli", btc_dir, net);
    let snap = core.snapshot(first_height).expect("fetch Bitcoin snapshot");
    loop {
        let sel = cp.advance(&snap, min_conf);
        match sel {
            AnchorSelection::Confirmed(pos, verified) => {
                println!(
                    "confirmed epoch={} height={} txid={} txs={}",
                    verified.epoch(),
                    pos.height,
                    pos.txid,
                    verified.tx_count()
                );
            }
            AnchorSelection::Absent => break,
        }
    }
    fs::write(&cp_path, cp.to_bytes()).expect("write checkpoint");
    println!(
        "checkpoint saved: next_epoch={} notes={} path={}",
        cp.verifier.next_epoch,
        cp.verifier.notes.len(),
        cp_path.display()
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve-da") => run_serve_da(&args[1..]),
        Some("sync") => run_sync(&args[1..]),
        _ => usage(),
    }
}
