"""Tests for the vector generator; run with unittest discovery from scripts."""

import unittest
import hashlib
import json
from pathlib import Path
from unittest import mock

from zcash_test_vectors import zip_0248 as vectors

DATA = Path(vectors.__file__).parent / "zip_0248_data/signature_effects.txt"


class Zip248VectorsTests(unittest.TestCase):
    def test_fixed_expectations(self):
        generated = {
            f"{fixture}.{node}": digest.hex()
            for fixture, nodes in vectors.generate().items()
            for node, digest in nodes.items()
        }
        vectors.check_expected(
            generated,
            {
                **vectors.EXPECTED,
                **vectors.PREIMAGE_EXPECTED,
                **vectors.NULL_PREVOUT_EXPECTED,
                **vectors.PQ_EXPECTED,
                **{f"signature-mixed.{name}": digest
                   for name, digest in vectors.SIGNATURE_EXPECTED.items()},
            },
        )

    def test_compact_size_boundaries(self):
        # Exact encodings at both sides of every compactSize width transition.
        for value, encoded in (
            (0, "00"),
            (252, "fc"),
            (253, "fdfd00"),
            (65535, "fdffff"),
            (65536, "fe00000100"),
            (4294967295, "feffffffff"),
            (4294967296, "ff0000000001000000"),
            (18446744073709551615, "ffffffffffffffffff"),
        ):
            with self.subTest(value=value):
                self.assertEqual(vectors.compact_size(value).hex(), encoded)
        for value in (-1, 18446744073709551616):
            with self.assertRaises(ValueError):
                vectors.compact_size(value)

    def test_header_has_four_fields_and_no_lock_time(self):
        self.assertEqual(
            vectors.header(),
            b"".join(vectors.le(value, 4) for value in (
                vectors.VERSION, vectors.VERSION_GROUP_ID,
                vectors.BRANCH_ID, vectors.EXPIRY_HEIGHT,
            )),
        )

    def test_transparent_lock_time_is_committed_only_with_inputs(self):
        lock_time = 0x01020304
        prevout = vectors.outpoint(1, 2)
        sequence = 3
        outputs = [(1000, b"\x51")]
        inputs = [(prevout, sequence)]
        expected = vectors.h(
            b"ZTxIdTranspaH_v7",
            vectors.h(b"ZTxIdPrevoutHash", prevout)
            + vectors.h(b"ZTxIdSequencHash", vectors.le(sequence, 4))
            + vectors.h(b"ZTxIdOutputsHash", vectors.le(1000, 8) + b"\x01\x51")
            + vectors.h(b"ZTxIdPqTrnspHash", b"\x00\x00")
            + vectors.le(lock_time, 4),
        )
        self.assertEqual(vectors.transparent_effects(inputs, outputs, lock_time), expected)
        self.assertNotEqual(expected, vectors.transparent_effects(inputs, outputs, 0))
        self.assertEqual(
            vectors.transparent_effects([], outputs, lock_time),
            vectors.transparent_effects([], outputs, 0),
        )
        pq_only = vectors.transparent_effects([], [], lock_time, pq_inputs=[(prevout, sequence)])
        self.assertEqual(
            pq_only.preimage,
            vectors.h(b"ZTxIdPrevoutHash") + vectors.h(b"ZTxIdSequencHash")
            + vectors.h(b"ZTxIdOutputsHash")
            + vectors.h(b"ZTxIdPqTrnspHash", b"\x01" + prevout + vectors.le(sequence, 4) + b"\x00")
            + vectors.le(lock_time, 4),
        )

    def test_every_variant_zero_signer_commits_to_spent_pq_coins(self):
        fixtures = vectors.generate()
        spent_start = 1 + 3 * vectors.HASH_SIZE
        spent_end = spent_start + vectors.HASH_SIZE
        empty = fixtures["signature-no-inputs"]["sapling-binding"]
        self.assertEqual(
            empty.preimage[spent_start:spent_end].hex(),
            "a75ca9c4c29a38765ce37eeae16602daa650c1b1e89c2b08373602761da37aa9",
        )
        mixed = fixtures["pq-mixed"]
        for name in ("legacy-signature", "pq-signature-0", "pq-signature-1",
                     "binding-2", "binding-3", "binding-4"):
            with self.subTest(name=name):
                self.assertEqual(mixed[name].preimage[spent_start:spent_end], mixed["pq-spent"])

    def test_named_mismatch_is_not_an_assert(self):
        # This validation must also run with Python's -O optimization.
        with self.assertRaisesRegex(ValueError, "example: expected aa, generated bb"):
            vectors.check_expected({"example": "bb"}, {"example": "aa"})

    def test_named_output_inventory(self):
        nodes = vectors.checked_nodes(vectors.generate())
        self.assertEqual(len(nodes), 170)
        self.assertEqual(len({node["name"] for node in nodes}), len(nodes))
        self.assertTrue(all(len(node["digest"]) == vectors.HASH_SIZE for node in nodes))
        frozen = json.loads((Path(vectors.__file__).parent.parent /
                            "test-vectors/json/zip_0248.json").read_text())
        self.assertEqual(
            frozen[2:],
            [[n["name"], n["digest"].hex(), n["personalization"].hex(), n["preimage"].hex()]
             for n in nodes],
        )

    def test_frozen_preimages_reproduce_all_digests(self):
        root = Path(vectors.__file__).parent.parent / "test-vectors"
        raw = json.loads((root / "json/zip_0248.json").read_text())
        bitcoin = json.loads((root / "zcash/zip_0248.json").read_text())
        self.assertEqual(raw[1], ["name, digest, personalization, preimage"])
        self.assertEqual(len(raw), len(bitcoin))
        for row, bitcoin_row in zip(raw[2:], bitcoin[2:]):
            name, digest, personalization, preimage = row
            with self.subTest(name=name):
                actual = hashlib.blake2b(
                    bytes.fromhex(preimage),
                    digest_size=32,
                    person=bytes.fromhex(personalization),
                ).digest()
                self.assertEqual(actual.hex(), digest)
                self.assertEqual(bitcoin_row, [name, actual[::-1].hex(), personalization, preimage])

    def test_missing_preimage_is_rejected(self):
        fixtures = vectors.generate()
        fixtures["empty"]["txid"] = bytes(fixtures["empty"]["txid"])
        with self.assertRaisesRegex(ValueError, "empty.txid: missing digest preimage"):
            vectors.checked_nodes(fixtures)

    def test_signature_encoding_fixture_uses_a_different_txid(self):
        # The reproducible encoding fixture has a different S.2 input.
        generated = vectors.generate()["signature-encoding"]
        for name, expected in vectors.SIGNATURE_EXPECTED.items():
            with self.subTest(name=name):
                self.assertNotEqual(generated[name].hex(), expected)

    def test_seeded_signature_input_reproduces_existing_constants(self):
        generated = vectors.generate()["signature-mixed"]
        self.assertEqual(generated["txid-input"], vectors.mixed_signature_txid())
        for name, expected in vectors.SIGNATURE_EXPECTED.items():
            with self.subTest(name=name):
                self.assertEqual(generated[name].hex(), expected)

    def test_mixed_signature_txid_commits_to_explicit_shielded_fields(self):
        expected = vectors.mixed_signature_txid()
        original = DATA.read_text()
        # Change the first Sapling spend's cv, retaining counts and field lengths.
        prefix = "sapling="
        offset = len(prefix) + 2
        changed = original[:offset] + ("0" if original[offset] != "0" else "1") + original[offset + 1:]
        with mock.patch.object(Path, "read_text", return_value=changed):
            self.assertNotEqual(vectors.mixed_signature_txid(), expected)

    def test_null_prevout_fixture_matches_all_four_constants(self):
        generated = vectors.generate()["signature-null-prevout"]
        vectors.check_expected(
            {f"signature-null-prevout.{name}": digest.hex()
             for name, digest in generated.items()},
            vectors.NULL_PREVOUT_EXPECTED,
        )

    def test_wrong_signature_txid_fails(self):
        fixtures = vectors.generate()
        fixtures["signature-mixed"] = vectors.signature_fixture(bytes(32).hex())
        with self.assertRaisesRegex(ValueError, "signature-mixed.transparent-0: expected"):
            vectors.checked_nodes(fixtures)

    def test_invalid_signature_txid_is_rejected(self):
        for value in ("not-hex", "00"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                vectors.signature_fixture(value)


if __name__ == "__main__":
    unittest.main()
