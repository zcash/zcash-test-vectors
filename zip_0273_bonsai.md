# ZIP 273 single-key Bonsai spend

`zip_0273_bonsai` covers a signed synthetic [ZIP 248](https://github.com/zcash/zips/blob/1d64fae00ba646e8cb69473c5afa1c4711f2c6c9/zips/zip-0248.rst)
input following [ZIP 273](https://github.com/zcash/zips/blob/1d64fae00ba646e8cb69473c5afa1c4711f2c6c9/zips/zip-0273.md)
and [ZIP 274](https://github.com/zcash/zips/blob/1d64fae00ba646e8cb69473c5afa1c4711f2c6c9/zips/zip-0274.md).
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
use format 0, scheme 1. The input script is
`4d 84 1e || signature || 2a || body`. The tests encode the signed
transaction and recompute its digest with the independent Zakura wire oracle.

## Reproducing the reference answer

`zcash_test_vectors/zip_0273_data/regular.txt` encodes the 40-byte public
key followed by the 7,812-byte signature in hex. Both key inputs below
are public test values. Never use them for funds.

The reference signer is [Bonsai 0.4.0-rc.3](https://github.com/valargroup/bonsai/tree/e0878f97e41119da7b04e2f9074dc2242fa29c50).
The accompanying `verify.py` is an unmodified copy of that revision's
[independent Python verifier](https://github.com/valargroup/bonsai/blob/e0878f97e41119da7b04e2f9074dc2242fa29c50/host/verify.py),
distributed under the accompanying Apache-2.0 license. The tests pin both
files by SHA-256. Routine regeneration works offline without building Bonsai.

To reproduce the reference with Rust, run from this repository's root.

```sh
tmp=$(mktemp -d)
git clone https://github.com/valargroup/bonsai.git "$tmp/bonsai"
git -C "$tmp/bonsai" checkout --detach e0878f97e41119da7b04e2f9074dc2242fa29c50
cat > "$tmp/bonsai/examples/zip_0273.rs" <<'RS'
use std::io::{self, Read};
use zpq_blake2_160::{verify, KeyMode, SigningKey};

fn main() {
    // Public test inputs only.
    let key = SigningKey::from_seed(KeyMode::Regular, &mut [1; 40], [3; 20]);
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
digest=470315c32e111d2d3dc46fbebfe025c9dc53f30437e855aad0f91367557477c6
python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))' "$digest" |
    cargo run --locked --release --manifest-path "$tmp/bonsai/Cargo.toml" \
        --example zip_0273 > "$tmp/regular.txt"
cmp "$tmp/regular.txt" zcash_test_vectors/zip_0273_data/regular.txt
cmp "$tmp/bonsai/host/verify.py" zcash_test_vectors/zip_0273_data/verify.py
```
