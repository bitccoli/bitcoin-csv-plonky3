#![cfg(feature = "plonky3")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use bitcoin::hashes::{sha256, Hash};
use csv_zk_p3::{PqEpochLedger, SealedPqEpoch};

struct NodeGuard {
    child: Child,
    dir: std::path::PathBuf,
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn read_http_response(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let hdr = String::from_utf8_lossy(&raw[..hdr_end]);
    let status_line = hdr.lines().next().unwrap_or("").to_string();
    (status_line, raw[hdr_end + 4..].to_vec())
}

fn request(addr: &str, method: &str, path: &str, body: &[u8]) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    read_http_response(&mut stream)
}

#[test]
fn cmyk_node_serve_da_stores_exact_bytes_by_digest() {
    let tmp = std::env::temp_dir().join(format!("cmyk-node-http-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let bin = env!("CARGO_BIN_EXE_cmyk-node");
    let mut child = Command::new(bin)
        .args(["serve-da", "--dir", tmp.to_str().unwrap(), "--bind", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn cmyk-node serve-da");
    let stdout = child.stdout.take().unwrap();
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let addr = line
        .split("http://")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    let _guard = NodeGuard { child, dir: tmp };

    let sealed = PqEpochLedger::new().seal_epoch_spends(vec![]).unwrap();
    let bytes = sealed.to_bytes();
    let digest = sha256::Hash::hash(&bytes).to_string();
    let path = format!("/epoch/0/{digest}");

    // A fragmented write and an ordinary write can publish the same blob concurrently.
    std::thread::scope(|scope| {
        let fragmented = scope.spawn(|| {
            let mut stream = TcpStream::connect(addr).unwrap();
            let header = format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            );
            let (prefix, rest) = header.as_bytes().split_at(header.len() / 2);
            stream.write_all(prefix).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            stream.write_all(rest).unwrap();
            stream.write_all(&bytes).unwrap();
            read_http_response(&mut stream)
        });
        let regular = request(addr, "POST", &path, &bytes);
        for (status, body) in [regular, fragmented.join().unwrap()] {
            assert_eq!(status, "HTTP/1.1 200 OK");
            assert_eq!(body, digest.as_bytes());
        }
    });

    let mut other_copy = sealed.clone();
    other_copy.whir_proof = Some(vec![1, 2, 3]);
    assert_eq!(other_copy.chain_head, sealed.chain_head);
    let other_bytes = other_copy.to_bytes();
    let other_digest = sha256::Hash::hash(&other_bytes).to_string();
    let other_path = format!("/epoch/0/{other_digest}");
    assert_eq!(
        request(addr, "POST", &path, &other_bytes).0,
        "HTTP/1.1 400 Bad Request"
    );
    assert_eq!(
        request(addr, "POST", "/epoch/0", &other_bytes).1,
        other_digest.as_bytes()
    );
    assert_eq!(request(addr, "GET", &other_path, &[]).1, other_bytes);

    let (status, downloaded) = request(addr, "GET", &path, &[]);
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(downloaded, bytes);
    assert_eq!(
        SealedPqEpoch::from_bytes(&downloaded).unwrap().chain_head,
        sealed.chain_head
    );
    assert_eq!(
        request(addr, "GET", "/epoch/0/../etc/passwd", &[]).0,
        "HTTP/1.1 404 Not Found"
    );

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .write_all(b"POST /epoch/1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 500\r\n\r\nshort")
        .unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    assert_eq!(
        read_http_response(&mut stream).0,
        "HTTP/1.1 400 Bad Request"
    );
}
