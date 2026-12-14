# Zcash Python test vectors

Code to generate test vectors for various parts of Zcash.

ZIP 333 post-quantum transparent key and receiver derivation vectors are
documented in [zip_0333.md](zip_0333.md).

ZIP 248 digest fixtures and their pinned specification revision are
documented in [zip_0248.md](zip_0248.md). The preserved Zakura reference and its
explicit draft adaptation are documented in [zip_0248_zakura.md](zip_0248_zakura.md).
The independent Zakura PQ corpus and its complete signing messages are documented in
[zip_0248_pq.md](zip_0248_pq.md).
`zip_0248_tx` generates complete v7 transactions using shared ZIP 248 digest helpers,
with their txid, auth digest and every signature digest, and `zip_0248_invalid`
generates v7 transactions that must be rejected; both are described at the top
of their generators.
[`zip_0248_parser`](zip_0248.md#parser-fixtures) generates v7 transactions for
testing opaque bundle parsing.

[ZIP 273 Bonsai spending vectors](zip_0273_bonsai.md) cover a signed
single-key input, four controls for the signature and script commitment, and
signatures by the keys of two ZIP 274 test vectors.

The generated test vectors are checked into the repository:
- `test-vectors/json/`: JSON format.
- `test-vectors/rust/`: Rust format, suitable for copying into a Rust library or
  application to use from `#[cfg(test)]` code.
- `test-vectors/zcash/`: Bitcoin-flavoured JSON format (where 256-bit values are
  encoded as byte-reversed hex strings), for use in `zcashd` unit tests.

To generate the test vectors yourself (for example, to generate a larger set
after adjusting:

- Install [`poetry`](https://python-poetry.org/).
- `poetry install`
- `poetry run SCRIPT_NAME [-t json|rust|zcash]`
  - `SCRIPT_NAME` is one of the scripts listed in `pyproject.toml`.

## License

Licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
