# ZIP 248 interoperability checks

The reference is `zakura-core/common` at
[`a50463f481bccb8eff0ac2429bb206293f22174d`](https://github.com/zakura-core/common/tree/a50463f481bccb8eff0ac2429bb206293f22174d).

`zcash_test_vectors/zip_0248_data/zakura/{oracle.py,vectors.rs}` are unmodified copies of its
`scripts/zip248/oracle.py` and
`crates/zcash_primitives/src/transaction/v7/tests/vectors.rs`.
They are distributed under the accompanying Apache-2.0 license and copyright
notice. Their SHA-256 checksums are verified before generation.
The oracle is compiled with assertions enabled even when generation runs with
`python -O`, so its parsing and frozen-answer checks remain active.

## Offline corpus checks

```sh
python3 -m zcash_test_vectors.zip_0248_zakura -t rust
python3 -m unittest discover -s tests -p test_zip_0248_zakura.py
./regenerate.sh all zip_0248_zakura
```

Generation first validates all five original vectors, including their 24
signature digests, against the unmodified reference oracle. Adapted expectations
come from that oracle with explicitly isolated draft adjustments. Each generated
row retains wire bytes, txid, authorizing commitment, prevout amounts/scripts,
signature-context labels and all signature digests. Labels are semicolon-separated
and correspond positionally to the digest list. Tests compare all fields with the
checked-in JSON output.

The revisions do not have the same wire format. The adaptation follows
`zcash/zips` revision `c235d3fd6bf735ad6d7aacf015167c25a6660207`
(proposed ZIP change [#1497](https://github.com/zcash/zips/pull/1497)).
The adapter:

- substitutes provisional version-group `0x6e755f38` and branch `0xfffffffb` IDs;
- moves lock time out of the common header and into transparent effecting data
  exactly when transparent inputs exist;
- replaces the coinbase `lockboxValue` with `mLockboxDeposits`, as in `zcash/zips`
  revision `d9a4404fa35331f41c07dba34a0cd7aabad74dc2` (#1502): a single deposit into
  lockbox identifier 0, or no entry when the value is zero;
- uses `ZTxIdHeadersH_v7`, `ZTxIdTranspaH_v7`, and, for the transparent
  authorizing digest, `ZTxAuthTransH_v7`, as in [ZIP 248 at `2dc7aa77`](https://github.com/zcash/zips/blob/2dc7aa7756573df7a02db37bd1b706476fb327ac/zips/zip-0248.rst)
  (zcash/zips#1556).

Without transparent inputs, the source draft's header lock time has no effect.
The adapter omits it even when it is nonzero, whether the transparent bundle is
absent or output-only.

All other bundle payloads, value deltas, authorizing bytes, previous-output values,
scripts, and signature positions are preserved. The frozen proofs and signatures
are not valid; these are digest and structural/transaction-local checks, not proof
verification or network compatibility evidence.

## Downstream checks

Live implementation and script-interpreter checks are documented in
[librustzcash's interoperability suite at `a1c15b934debb68875ef7ab19a01249836a75eca`](https://github.com/zcash/librustzcash/blob/a1c15b934debb68875ef7ab19a01249836a75eca/scripts/zip248_interop/README.md);
they are not run by this repository.
