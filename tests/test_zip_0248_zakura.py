"""Checks the pinned external digest corpus without building Rust or using the network."""

import unittest
import json
from pathlib import Path
import struct
from unittest import mock

from zcash_test_vectors import zip_0248_zakura as check


class ZakuraInteroperabilityTests(unittest.TestCase):
    def test_corpus_rejects_wrong_original_answers(self):
        for field, diagnostic in (("txid", "txid"), ("auth", "auth"), ("sigs", "sig")):
            with self.subTest(field=field):
                source = check.load_oracle()
                vector = source.read_vectors(str(check.ROOT / "zakura/vectors.rs"))[0]
                if field == "sigs":
                    vector[field] = [(label, bytes(32).hex()) for label, _ in vector[field]]
                else:
                    vector[field] = bytes(32).hex()
                current_source = check.load_oracle()
                with (
                    mock.patch.object(source, "read_vectors", return_value=[vector]),
                    mock.patch.object(check, "load_oracle", side_effect=[source, current_source]),
                    self.assertRaisesRegex(AssertionError, diagnostic),
                ):
                    check.corpus()

    def test_oracle_rejects_trailing_bytes(self):
        source = check.load_oracle()
        vector = source.read_vectors(str(check.ROOT / "zakura/vectors.rs"))[0]
        with self.assertRaisesRegex(AssertionError, "trailing bytes"):
            source.parse(bytes.fromhex(vector["tx"]) + b"\x00")

    def test_frozen_answers_and_adapted_corpus(self):
        generated, vectors, signatures = check.corpus()
        self.assertEqual(vectors, 5)
        self.assertEqual(signatures, 24)
        frozen = json.loads((Path(__file__).resolve().parent.parent /
                            "test-vectors/json/zip_0248_zakura.json").read_text())
        self.assertEqual(len(frozen) - 2, vectors)
        for row, vector in zip(frozen[2:], generated):
            self.assertEqual(row[0], vector["tx"].hex())
            self.assertEqual(row[1], vector["txid"].hex())
            self.assertEqual(row[2], vector["auth_digest"].hex())
            self.assertEqual(row[3], vector["amounts"])
            self.assertEqual(row[4], [s.hex() for s in vector["script_pubkeys"]])
            self.assertEqual(row[5], vector["signature_labels"])
            self.assertEqual(row[6], [d.hex() for d in vector["signature_digests"]])

    def test_bridge_moves_lock_time_only_for_transparent_inputs(self):
        # Also maps the coinbase lockbox value to mLockboxDeposits; the other bundles are unchanged.
        source = check.load_oracle()
        current = check.current_draft_oracle()
        vectors = source.read_vectors(str(check.ROOT / "zakura/vectors.rs"))
        for vector in vectors:
            raw = bytes.fromhex(vector["tx"])
            old_header, _, deltas, effects, auth = source.parse(raw)
            adapted = check.bridge(source, raw)
            header, branch, new_deltas, new_effects, new_auth = current.parse(adapted)
            self.assertEqual(len(header), 16)
            self.assertEqual(branch, check.BRANCH_ID)
            self.assertEqual(new_deltas, deltas)
            self.assertEqual(new_auth, auth)
            for (kind, variant, old), (new_kind, new_variant, new) in zip(effects, new_effects):
                self.assertEqual((kind, variant), (new_kind, new_variant))
                has_inputs = kind == 0 and bool(source.transparent_effects(old)[0])
                if kind == 1:
                    (lockbox,) = struct.unpack("<Q", old[12:20])
                    deposits = b"\x01\x00" + old[12:20] if lockbox else b"\x00"
                    self.assertEqual(new, old[:12] + deposits + old[20:])
                else:
                    self.assertEqual(new, old + old_header[12:16] if has_inputs else old)

    def test_bridge_normalizes_nonzero_lock_time_without_transparent_inputs(self):
        source = check.load_oracle()
        current = check.current_draft_oracle()
        output_only = b"\x00\x01" + struct.pack("<q", 1000) + b"\x01\x51"
        for effects in ([], [(0, 0, output_only)]):
            for lock_time in (1, 0x01020304, 0xFFFFFFFF):
                with self.subTest(transparent_bundle=bool(effects), lock_time=lock_time):
                    header = struct.pack("<IIIII", 0x80000007, 0xFFFFFFF7, 0xFFFFFFFE, lock_time, 100)
                    zero_header = header[:12] + bytes(4) + header[16:]
                    original = check.encode(source, header, [], effects, [])
                    zero_lock_time = check.encode(source, zero_header, [], effects, [])
                    self.assertNotEqual(original, zero_lock_time)
                    adapted = check.bridge(source, original)
                    self.assertEqual(adapted, check.bridge(source, zero_lock_time))
                    new_header, branch, deltas, new_effects, auth = current.parse(adapted)
                    self.assertEqual(
                        new_header,
                        struct.pack("<IIII", 0x80000007, check.VERSION_GROUP_ID, check.BRANCH_ID, 100),
                    )
                    self.assertEqual(branch, check.BRANCH_ID)
                    self.assertEqual((deltas, new_effects, auth), ([], effects, []))


if __name__ == "__main__":
    unittest.main()
