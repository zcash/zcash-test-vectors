# ZIP 248 post-quantum transparent corpus

The reference is `zakura-core/common` at
[`e487ff86667a2acdddd709f4c239eb891539c3dd`](https://github.com/zakura-core/common/tree/e487ff86667a2acdddd709f4c239eb891539c3dd).

`zcash_test_vectors/zip_0248_data/pq/{oracle.py,pq_vectors.rs}` are unmodified
copies of its `scripts/zip248/oracle.py` and
`crates/zcash_primitives/src/transaction/v7/tests/pq_vectors.rs`. They are
distributed under the accompanying Apache-2.0 or MIT licenses and copyright notice.
Generation checks their SHA-256 checksums first, then uses those same verified
bytes to load the oracle and read the constants.

```sh
python3 -m zcash_test_vectors.zip_0248_pq -t rust
python3 -m unittest discover -s tests -p test_zip_0248_pq.py
./regenerate.sh all zip_0248_pq
```

The corpus holds five v7 transactions with post-quantum (PQ) transparent inputs
and outputs, as merged [ZIP 248](https://github.com/zcash/zips/blob/1d64fae00ba646e8cb69473c5afa1c4711f2c6c9/zips/zip-0248.rst)
and [ZIP 273](https://github.com/zcash/zips/blob/1d64fae00ba646e8cb69473c5afa1c4711f2c6c9/zips/zip-0273.md)
define them. The specification references are pinned to `zcash/zips` revision
`1d64fae00ba646e8cb69473c5afa1c4711f2c6c9`.

| Vector | Legacy inputs | Legacy outputs | PQ inputs | PQ outputs |
| --- | --- | --- | --- | --- |
| `LEGACY` | 1 | 2 | 0 | 0 |
| `MIXED` | 1 | 2 | 2 | 2 |
| `PQ_ONLY` | 0 | 0 | 2 | 2 |
| `PQ_OUTPUTS` | 1 | 0 | 0 | 2 |
| `COINBASE` | 0 | 0 | 0 | 1 |

The transactions use the assigned version group ID `0x8787A320` and the assigned
NU8 branch ID `0x42E13092`, so their wire bytes need no adaptation. Generation
recomputes each transaction's identifier and authorizing data commitment with the
reference oracle and checks them against the pinned values.

The reference personalizes the transparent authorizing digest (A.1.0) with
`ZTxAuthTransHash`. [ZIP 248 at `2dc7aa77`](https://github.com/zcash/zips/blob/2dc7aa7756573df7a02db37bd1b706476fb327ac/zips/zip-0248.rst) (zcash/zips#1556) specifies
`ZTxAuthTransH_v7` for that digest. The
generator therefore loads a second copy of the unmodified oracle, which hashes with
`ZTxAuthTransH_v7` in place of `ZTxAuthTransHash`. With that copy it recomputes each
authorizing data commitment, and it checks that each transaction identifier is
unchanged. It emits the wire bytes, the pinned transaction identifier, and the
recomputed authorizing data commitment.

The unit tests independently parse all five wire fixtures, without Zakura's parser.
With `zip_0248.py`'s hash functions, they recompute each transaction identifier and
check it against the pinned value. They also recompute each authorizing data
commitment and check it against the generated value. For the mixed vector, they check
that `zip_0248.py`'s transparent digests reproduce the reference's PQ effects digest
and transparent effects digest. They also check that the reference oracle reproduces
the pinned transparent authorizing digest from the mixed vector's authorizing data.
Under `ZTxAuthTransH_v7`, the reference oracle and `zip_0248.py` must produce the
same transparent authorizing digest from that data.

Each legacy input spends 1,000 zatoshis locked by `OP_1`. The PQ inputs spend the
format 0, scheme 1 coins `(700, 0x33…)` and `(800, 0x44…)`, in input order. The
generator computes every input's signature digest from the reference txid with
`zip_0248.py`'s own S.1–S.7. A PQ input's S.7 is P.1–P.8 of ZIP 248: the
`ZTxPqSigContext_` tag, the input's previous output, the spent coin's value, format,
scheme and commitment, the input's sequence number and its position among the PQ
inputs. Every digest includes S.4b, the digest of the spent PQ coins. Labels name
`t i` for legacy input i and `pq j` for PQ input j. Generation checks that these
digests equal both the reference's pinned legacy and PQ signature digests and its
oracle's.

The `pq_signing_messages` field contains `(PQ input index, message)` pairs
following [ZIP 273, Signed message](https://github.com/zcash/zips/blob/1d64fae00ba646e8cb69473c5afa1c4711f2c6c9/zips/zip-0273.md#signed-message).
The pure-mode encoding is defined in [ZIP 274, Hash functions](https://github.com/zcash/zips/blob/1d64fae00ba646e8cb69473c5afa1c4711f2c6c9/zips/zip-0274.md#hash-functions).
Each message is Bonsai's 40-byte internal `M'`: `00 06 5a6361736854` followed by
the input's 32-byte signature digest in wire byte order. The prefix contains
the pure-mode byte, the one-byte context length and the ASCII context `ZcashT`.
For a given signature digest, Mainnet, Testnet, and Regtest use the same framed
message, for every format and scheme. The corpus is shared across those networks;
it does not assign different message bytes or separate columns to each network.

The Bonsai signing and verification APIs take the unframed signature digest
as `M` and `ZcashT` as the separate context; they construct `M'` internally.
Do not pass the framed `pq_signing_messages` value as `M`.

The input scripts are fixed bytes, not valid spends. These are digest and encoding
checks, not signature verification or network compatibility evidence.

## PQ rejection stages and controls

Run `./regenerate.sh all zip_0248_pq_invalid` to rebuild the companion
corpus. These examples use the transparent encoding from
[ZIP 248](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-0248.rst)
and the script rules from
[ZIP 273](https://github.com/zcash/zips/blob/f495053860b72a96f16c29a9f7f3ea36d85cd9ca/zips/zip-0273.md).
Assume NU8 activation, an unspent non-coinbase output at the
transaction's sole outpoint, and no relay policy checks. `tx` is the full
wire transaction. `spent_output` supplies its input's 42-byte PQ coin
(value, format, scheme, commitment) in wire order in all three formats.

The `stage` column describes the applicable rule. A combined decoder and
validator may reject earlier. `rule` is a stable identifier, empty on success.

- `bundle_parse` requires rejection by a parser decoding the indicated
  transparent bundle. An empty sighash field and variant 0 with extra data
  are both malformed.
- `consensus` requires rejection by a full validator. A forward-compatible
  parser may retain the unknown nonzero sighash variant. `unknown_variant`
  breaks two ZIP 248 rules: each PQ input's `sighashInfo` must specify
  variant 0, and every `sighashVariant` must be defined. Its `rule` names
  the first, which still applies if an upgrade defines variant 1.
- `script` requires rejection when checking the spent coin and input script.
- `valid` is a positive control under the same assumptions.

The above-maximum case adds one zatoshi to the output of a maximum-funded
spend, so it also fails ZIP 273 rule 4: the encoded transparent delta stays
0 while the combined delta becomes -1. One coin can't fund an output above
`MAX_MONEY` without this, and the ZIPs don't order the two checks. Require
rejection, but don't require `value_range` to be the first reason.

The size controls push and drop short literals, then leave true. Each
coin commits to its own body, including the 10,001-byte body. The budget
controls use the same key, body, signature digest and 20 required checks.
The last check consumes an empty argument in the valid example and one
more copy of the valid signature in the other. Only nonempty signatures
consume the budget. Both input scripts fit within 174,080 bytes.

The public fixture `zcash_test_vectors/zip_0248_pq_budget.txt` is the hex
encoding of a 40-byte public key followed by a 7,812-byte signature. To
reproduce it with
[`zpq-blake2-160` 0.4.0](https://github.com/valargroup/bonsai/tree/59e93709de8ea62b3c11ec6251fa40c044c924e6),
call `SigningKey::from_seed(KeyMode::Regular, &mut [1; 40], [3; 20])` on
these public test inputs. Use `key.public_key()` and
`key.sign(&digest, b"ZcashT").unwrap()` with the raw 32 bytes of
`93dadfbc83ac4994165beb50e8d70e540f334a75b532f1a6c1f123fd363a69c3`.
The Python tests recompute that digest from each wire transaction and its
coin with the pinned Zakura oracle. Check the script decisions with a
ZIP 273 interpreter.
