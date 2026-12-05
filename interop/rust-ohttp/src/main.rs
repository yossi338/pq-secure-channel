//! Line protocol (one hex string per line), driven by tests/test_interop_rust.py.
//!   client: <- key_config  <- request   -> enc_request   <- enc_response  -> response
//!   server: -> key_config  <- enc_request -> request     <- response      -> enc_response
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{ClientRequest, KeyConfig, Server, SymmetricSuite};
use std::io::{self, BufRead, Write};

fn read_hex(lines: &mut impl Iterator<Item = io::Result<String>>) -> Vec<u8> {
    hex::decode(lines.next().expect("eof").expect("read").trim()).expect("hex")
}

fn out(data: &[u8]) {
    let mut o = io::stdout().lock();
    writeln!(o, "{}", hex::encode(data)).unwrap();
    o.flush().unwrap();
}

fn main() {
    ohttp::init();
    let mode = std::env::args().nth(1).expect("usage: ohttp-interop client|server");
    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();
    match mode.as_str() {
        "client" => {
            let config = read_hex(&mut lines);
            let request = read_hex(&mut lines);
            let client = ClientRequest::from_encoded_config(&config).expect("config");
            let (enc_request, response_ctx) = client.encapsulate(&request).expect("encapsulate");
            out(&enc_request);
            let enc_response = read_hex(&mut lines);
            out(&response_ctx.decapsulate(&enc_response).expect("decapsulate response"));
        }
        "server" => {
            let suites = vec![SymmetricSuite::new(Kdf::HkdfSha256, Aead::ChaCha20Poly1305)];
            let config = KeyConfig::new(7, Kem::XWing, suites).expect("keyconfig");
            out(&config.encode().unwrap());
            let server = Server::new(config).expect("server");
            let enc_request = read_hex(&mut lines);
            let (request, response_ctx) = server.decapsulate(&enc_request).expect("decapsulate");
            out(&request);
            let response = read_hex(&mut lines);
            out(&response_ctx.encapsulate(&response).expect("encapsulate response"));
        }
        _ => panic!("unknown mode"),
    }
}
