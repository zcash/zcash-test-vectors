# ZIP 273 single-key Bonsai spend

`zip_0273_bonsai` covers a signed synthetic [ZIP 248](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-0248.rst)
input following [ZIP 273](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-0273.md)
and [ZIP 274](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-0274.md).
The [ZIP 248 PQ corpus](zip_0248_pq.md) supplies the shared signature digest helpers.

```sh
python3 -m unittest discover -s tests -p test_zip_0273_bonsai.py
./regenerate.sh all zip_0273_bonsai
```

## Reading the vectors

For each row, check that `body` is `28 || public_key || ba` and that its
BLAKE2b-256 hash personalized with `ZcashIP273Script` matches `commitment`.
Pass the 32-byte `digest` as the message and `context` separately to the
Bonsai verifier. The verifier internally forms `signing_message` (M′) as
`00 || len(context) || context || digest`, with a one-byte length.
The Bitcoin-flavoured JSON reverses only `commitment` and `digest`. Restore
both to wire byte order before checking the answers.

`mode`, `k` and `s` are the ZIP 274 key generation inputs, with mode 0 for
regular keys and 1 for custody keys. Signing is deterministic, so a signer
given them reproduces `signature` exactly. `input_script` is
`4d 84 1e || signature || 2a || body`: `OP_PUSHDATA2` with the signature's
two-byte little-endian length, then a direct push of the body. `tx` is the
signed transaction of the `valid` row and is empty in the other rows.

`signature_valid` is the expected Bonsai result for the supplied arguments.
`valid` requires both that result and a matching body commitment.
The positive case uses the ZIP 273 context `ZcashT`. Each control flips the
low bit of the final byte of one input. The context and message controls
also update M′. The commitment control keeps the signed digest fixed to
isolate the script commitment check. It leaves the Bonsai signature valid.

## Synthetic transaction

The spend uses v7, version group ID `0x8787a320`, NU8 branch ID `0x42e13092`,
zero lock time and zero expiry height. Its only input spends output index
zero of the synthetic txid `00 01 … 1f` in wire order, with sequence
`0xffffffff` and sighash variant 0. It spends 1,000,000 zatoshis, returns
750,000 to the same commitment and pays a 250,000 zatoshi fee. Both coins
use format 0, scheme 1. The signed transaction is 8,000 bytes, 7,858 of
them the input script. The tests rebuild it with the independent Zakura wire
oracle and recompute its digest.

## ZIP 274 test keys

The last two rows are ZIP 273 signing vectors for the keys of the Bonsai
test vectors `fixture-key-message-130` (regular, the key of ZIP 273's worked
example) and `custody-high-position` (custody, the high-volume mode). Each key
signs the arbitrary digest `00 01 … 1f` under `ZcashT`. Its body is the key's
single-key body, and `input_script` spends it with the signature.

## Reproducing the reference answers

Each `.txt` file in `zcash_test_vectors/zip_0273_data` encodes a 40-byte
public key followed by a 7,812-byte signature in hex. The key inputs below
are the rows' `mode`, `k` and `s`. They are public test values. Never use
them for funds.

The reference signer is [Bonsai 0.4.0](https://github.com/valargroup/bonsai/tree/59e93709de8ea62b3c11ec6251fa40c044c924e6),
the `zpq-blake2-160` release.
The accompanying `verify.py` is an unmodified copy of that revision's
[independent Python verifier](https://github.com/valargroup/bonsai/blob/59e93709de8ea62b3c11ec6251fa40c044c924e6/host/verify.py),
distributed under the accompanying Apache-2.0 license. The tests pin these
files by SHA-256. Routine regeneration works offline without building Bonsai.

To reproduce the references with Rust, run from this repository's root.

```sh
tmp=$(mktemp -d)
git clone https://github.com/valargroup/bonsai.git "$tmp/bonsai"
git -C "$tmp/bonsai" checkout --detach 59e93709de8ea62b3c11ec6251fa40c044c924e6
cat > "$tmp/bonsai/examples/zip_0273.rs" <<'RS'
use std::env;
use std::io::{self, Read};
use zpq_blake2_160::{verify, KeyMode, SigningKey};

fn bytes<const L: usize>(hex: &str) -> [u8; L] {
    let bytes: Vec<u8> = (0..hex.len()).step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn main() {
    // Public test inputs only: the mode, the secret and the public seed.
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = match args[0].as_str() {
        "regular" => KeyMode::Regular,
        "custody" => KeyMode::Custody,
        _ => panic!("the mode is regular or custody"),
    };
    let key = SigningKey::from_seed(mode, &mut bytes(&args[1]), bytes(&args[2]));
    let pk = key.public_key();
    let mut digest = [0u8; 32];
    io::stdin().read_exact(&mut digest).unwrap();
    let signature = key.sign(&digest, b"ZcashT").unwrap();
    assert!(verify(&pk, &digest, b"ZcashT", &signature));
    for chunk in pk.chunks(40).chain(signature.chunks(40)) {
        for byte in chunk {
            print!("{byte:02x}");
        }
        println!();
    }
}
RS
sign() {
    python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "$4" |
        cargo run --locked --release --manifest-path "$tmp/bonsai/Cargo.toml" \
            --example zip_0273 -- "$1" "$2" "$3"
}
digest=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
sign regular "$(printf '01%.0s' $(seq 40))" "$(printf '03%.0s' $(seq 20))" \
    470315c32e111d2d3dc46fbebfe025c9dc53f30437e855aad0f91367557477c6 > "$tmp/regular.txt"
sign regular c5d8ff92b1546b0e2dc0e7fa99bc53761528cfe2c6dbfc91b257680d2ec3e4f99abf5075162bcce1 \
    c7dafd90b356690c2fc2e5f89bbe5174172acde0 "$digest" > "$tmp/fixture-key-message-130.txt"
sign custody 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627 \
    28292a2b2c2d2e2f303132333435363738393a3b "$digest" > "$tmp/custody-high-position.txt"
data=zcash_test_vectors/zip_0273_data
for name in regular fixture-key-message-130 custody-high-position; do
    cmp "$tmp/$name.txt" "$data/$name.txt"
done
cmp "$tmp/bonsai/host/verify.py" "$data/verify.py"
```
