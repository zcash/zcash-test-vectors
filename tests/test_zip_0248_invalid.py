"""Check rejection-stage metadata without interpreting opaque bundle payloads."""

from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

from zcash_test_vectors.zip_0248_zakura import encode, pq_draft_oracle

ROOT = Path(__file__).resolve().parent.parent
BUNDLE_PARSE_TYPES = {
    "effect_payload_trailing_byte": 0,
    "transparent_empty_effects": 0,
    "transparent_auth_without_inputs": 0,
    "transparent_lock_time_without_inputs": 0,
    "transparent_auth_count_mismatch": 0,
    "sapling_anchor_without_spends": 2,
    "sapling_missing_binding_signature": 2,
    "orchard_reserved_flag_bit": 3,
    "orchard_wrong_proof_size": 3,
    "orchard_empty_bundle": 3,
    "orchard_flags_without_actions": 3,
    "coinbase_signals_descending": 1,
    "coinbase_signals_duplicate": 1,
    "coinbase_poll_digest_without_signals": 1,
    "coinbase_data_too_long": 1,
    "coinbase_lockbox_ids_descending": 1,
    "coinbase_lockbox_ids_duplicate": 1,
    "coinbase_lockbox_zero_deposit": 1,
    "coinbase_lockbox_deposits_exceed_subsidy": 1,
}


class Zip248InvalidTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Curve imports require assertions, so invoke the generator without -O.
        cls.generated = json.loads(subprocess.check_output(
            [sys.executable, "-m", "zcash_test_vectors.zip_0248_invalid", "-t", "json"],
            cwd=ROOT,
        ))
        fields = cls.generated[1][0].split(", ")
        cls.vectors = [dict(zip(fields, row)) for row in cls.generated[2:]]
        cls.oracle = pq_draft_oracle()

    def parse_envelope(self, tx):
        header, branch, deltas, effects, auths = self.oracle.parse(tx)
        self.assertEqual(header[:8], struct.pack("<II", 0x80000007, 0x8787A320))
        variants = {}
        for entries in (deltas, effects, auths):
            types = [kind for kind, _, _ in entries]
            self.assertEqual(types, sorted(set(types)))
            for kind, variant, _ in entries:
                self.assertEqual(variants.setdefault(kind, variant), variant)
        self.assertTrue(all(value != 0 for _, _, value in deltas))
        self.assertTrue(
            {(kind, variant) for kind, variant, _ in auths}
            <= {(kind, variant) for kind, variant, _ in effects}
        )
        return header, branch, deltas, effects, auths

    def test_frozen_vectors(self):
        frozen = json.loads((ROOT / "test-vectors/json/zip_0248_invalid.json").read_text())
        self.assertEqual(self.generated, frozen)

    def test_rejection_stage_inventory(self):
        self.assertEqual(
            Counter(v["stage"] for v in self.vectors),
            {"parse": 14, "bundle_parse": 19, "consensus": 14},
        )
        names = [v["name"] for v in self.vectors]
        self.assertEqual(len(names), len(set(names)))
        bundle_cases = {v["name"]: v for v in self.vectors if v["stage"] == "bundle_parse"}
        self.assertEqual(set(bundle_cases), set(BUNDLE_PARSE_TYPES))
        for vector in self.vectors:
            with self.subTest(name=vector["name"]):
                required = (
                    [BUNDLE_PARSE_TYPES[vector["name"]]]
                    if vector["stage"] == "bundle_parse" else []
                )
                self.assertEqual(vector["required_bundle_types"], required)

    def test_envelope_rules_reject_without_bundle_support(self):
        for vector in self.vectors:
            if vector["stage"] == "parse":
                with self.subTest(name=vector["name"]), self.assertRaises(AssertionError):
                    self.parse_envelope(bytes.fromhex(vector["tx"]))

    def test_bundle_rules_allow_opaque_envelope_parsing(self):
        for vector in self.vectors:
            if vector["stage"] == "bundle_parse":
                with self.subTest(name=vector["name"]):
                    _, _, _, effects, _ = self.parse_envelope(bytes.fromhex(vector["tx"]))
                    kinds = {kind for kind, _, _ in effects}
                    self.assertTrue(set(vector["required_bundle_types"]) <= kinds)

    def test_unassigned_lockbox_preserves_coinbase_balance(self):
        vector = next(v for v in self.vectors if v["name"] == "coinbase_lockbox_unassigned")
        tx = bytes.fromhex(vector["tx"])
        _, _, deltas, effects, _ = self.parse_envelope(tx)
        payload = next(p for kind, _, p in effects if kind == 1)
        self.oracle.coinbase_effects_digest(payload, check_values=True)
        reader = self.oracle.R(payload)
        reader.u32()
        subsidy = reader.u64()
        deposits = [(reader.cs(), reader.u64()) for _ in range(reader.cs())]
        self.assertTrue(any(lockbox not in {0, 1} for lockbox, _ in deposits))
        delta = {kind: value for kind, _, value in deltas}
        self.assertEqual(
            delta[1],
            subsidy - sum(value for _, value in deposits) - delta.get(5, 0) * 6 // 10,
        )
        self.oracle.check_plausible(tx, [])

    def test_empty_orchard_has_no_flags_and_has_auth_entry(self):
        vector = next(v for v in self.vectors if v["name"] == "orchard_empty_bundle")
        header, _, deltas, effects, auths = self.parse_envelope(bytes.fromhex(vector["tx"]))
        payload = next(p for kind, _, p in effects if kind == 3)
        reader = self.oracle.R(payload)
        self.assertEqual(reader.cs(), 0)
        reader.done()
        self.assertEqual(next(p for kind, _, p in auths if kind == 3), b"")
        self.assertNotIn(3, {kind for kind, _, _ in deltas})
        self.assertEqual(sum(value for _, _, value in deltas), 0)
        # Removing the empty entries leaves fully decodable transparent data.
        repaired = encode(
            self.oracle, header, deltas,
            [(kind, variant, p) for kind, variant, p in effects if kind != 3],
            [(kind, variant, p) for kind, variant, p in auths if kind != 3],
        )
        _, _, info = self.oracle.digests(repaired)
        self.assertEqual(info["counts"], {0: 2})

    def test_orchard_flag_violation_is_separate(self):
        cases = {}
        for vector in self.vectors:
            if vector["name"] in ("orchard_empty_bundle", "orchard_flags_without_actions"):
                cases[vector["name"]] = self.parse_envelope(bytes.fromhex(vector["tx"]))
        header, branch, deltas, effects, auths = cases["orchard_empty_bundle"]
        flagged = cases["orchard_flags_without_actions"]
        self.assertEqual(flagged[:3], (header, branch, deltas))
        self.assertEqual(flagged[4], auths)
        self.assertEqual(
            flagged[3],
            [(kind, variant, p + b"\x03" if kind == 3 else p) for kind, variant, p in effects],
        )
        reader = self.oracle.R(next(p for kind, _, p in flagged[3] if kind == 3))
        self.assertEqual(reader.cs(), 0)
        with self.assertRaisesRegex(AssertionError, "trailing bytes"):
            reader.done()


if __name__ == "__main__":
    unittest.main()
