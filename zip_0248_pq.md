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
