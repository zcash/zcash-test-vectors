"""Check the v7 opaque bundle fixtures against an independent envelope codec."""

import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

from zcash_test_vectors.zip_0248_zakura import encode, pq_draft_oracle

ROOT = Path(__file__).resolve().parent.parent


class Zip248ParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Curve imports require assertions, so invoke the generator without -O.
        cls.generated = json.loads(subprocess.check_output(
            [sys.executable, "-m", "zcash_test_vectors.zip_0248_parser", "-t", "json"],
            cwd=ROOT,
        ))
        fields = cls.generated[1][0].split(", ")
        cls.vectors = [dict(zip(fields, row)) for row in cls.generated[2:]]
        cls.oracle = pq_draft_oracle()

    def test_frozen_vectors(self):
        frozen = json.loads((ROOT / "test-vectors/json/zip_0248_parser.json").read_text())
        self.assertEqual(self.generated, frozen)

    def test_opaque_parser_vectors(self):
        self.assertTrue(self.vectors)
        for vector in self.vectors:
            with self.subTest(name=vector["name"]):
                tx = bytes.fromhex(vector["tx"])
                header, _, deltas, effects, auths = self.oracle.parse(tx)
                self.assertTrue(vector["parse_success"])
                self.assertEqual(struct.unpack("<IIII", header), (
                    vector["version_header"], vector["version_group_id"],
                    vector["consensus_branch_id"], vector["expiry_height"],
                ))
                self.assertEqual(header[:8], struct.pack("<II", 0x80000007, 0x8787A320))
                self.assertEqual(deltas, [tuple(entry) for entry in vector["value_pool_deltas"]])
                self.assertTrue(all(value != 0 for _, _, value in deltas))
                self.assertEqual(sum(value for _, _, value in deltas), 0)
                for actual, field in ((effects, "effect_bundles"), (auths, "auth_bundles")):
                    self.assertEqual(actual, [
                        (kind, variant, bytes.fromhex(payload))
                        for kind, variant, payload in vector[field]
                    ])
                variants = {}
                for entries in (deltas, effects, auths):
                    types = [kind for kind, _, _ in entries]
                    self.assertEqual(types, sorted(set(types)))
                    for kind, variant, _ in entries:
                        self.assertEqual(variants.setdefault(kind, variant), variant)
                self.assertTrue(
                    {(kind, variant) for kind, variant, _ in auths}
                    <= {(kind, variant) for kind, variant, _ in effects}
                )
                self.assertEqual(encode(self.oracle, header, deltas, effects, auths), tx)

    def test_unknown_transparent_variant_has_invalid_variant_zero_payloads(self):
        vector = next(v for v in self.vectors if v["name"] == "unregistered_bundle_variant")
        _, _, _, effects, auths = self.oracle.parse(bytes.fromhex(vector["tx"]))
        [(kind, variant, effecting)] = effects
        self.assertEqual((kind, variant), (0, 1))
        with self.assertRaises(AssertionError):
            self.oracle.transparent_effects(effecting)

        [(kind, variant, authorizing)] = auths
        self.assertEqual((kind, variant), (0, 1))
        with self.assertRaisesRegex(AssertionError, "truncated"):
            self.oracle.transparent_auth_digest(authorizing, n_inputs=1, variant0_only=True)

    def test_transparent_control_without_unregistered_bundle(self):
        vector = next(v for v in self.vectors if v["name"] == "unregistered_bundle_with_transparent")
        header, _, deltas, effects, auths = self.oracle.parse(bytes.fromhex(vector["tx"]))
        control = encode(
            self.oracle, header, deltas,
            [entry for entry in effects if entry[0] == 0],
            [entry for entry in auths if entry[0] == 0],
        )
        self.oracle.check_plausible(control, [20_000])
        _, _, info = self.oracle.digests(control)
        self.assertEqual(info["counts"], {0: 1})
        _, outputs = self.oracle.transparent_effects(effects[0][2])
        self.assertEqual(len(outputs), 1)
        self.assertEqual(struct.unpack("<q", outputs[0][:8]), (10_000,))


if __name__ == "__main__":
    unittest.main()
