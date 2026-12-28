//! Derives Bonsai public keys with the ZIP 274 reference implementation.
//!
//! Each line of standard input is `mode k s`, with `k` and `s` in hex. The
//! matching line of standard output is the public key in hex. `check.py` runs
//! this program on the ZIP 333 test vectors.

use std::io::{self, BufRead};

use zpq_blake2_160::{KeyMode, SigningKey};

fn decode<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 3);
        let mode = match fields[0] {
            "0" => KeyMode::Regular,
            "1" => KeyMode::Custody,
            _ => panic!("unsupported mode"),
        };
        let pk = SigningKey::from_seed(mode, decode(fields[1]), decode(fields[2])).public_key();
        for byte in pk {
            print!("{byte:02x}");
        }
        println!();
    }
}
