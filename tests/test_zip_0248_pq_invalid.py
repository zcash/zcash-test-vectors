"""Read the complete wire examples with the pinned, independent Zakura oracle."""

from hashlib import blake2b, sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

from zcash_test_vectors.zip_0248_pq import load_oracle

ROOT = Path(__file__).resolve().parent.parent
REFERENCE = ROOT / "zcash_test_vectors/zip_0248_pq_budget.txt"


class PqValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.oracle = load_oracle()
        # The curve modules imported by zip_0248_tx require assertions.
        cls.generated = json.loads(subprocess.check_output(
            [sys.executable, "-m", "zcash_test_vectors.zip_0248_pq_invalid", "-t", "json"],
            cwd=ROOT,
        ))
        fields = cls.generated[1][0].split(", ")
        cls.rows = {}
        for row in cls.generated[2:]:
            v = dict(zip(fields, row))
            for field in ("tx", "spent_output"):
                v[field] = bytes.fromhex(v[field])
            cls.rows[v["name"]] = v

    def test_generated_examples(self):
        self.assertEqual(len(self.rows), 14)
        self.assertEqual(len(self.generated), len(self.rows) + 2)
        for flavour in ("json", "zcash"):
            path = ROOT / "test-vectors" / flavour / "zip_0248_pq_invalid.json"
            self.assertEqual(json.loads(path.read_text()), self.generated)

    def test_sighash_info(self):
        for name, data, stage in [
            ("empty_sighash_info", b"", "bundle_parse"),
            ("associated_data", b"\x00\x01", "bundle_parse"),
            ("unknown_variant", b"\x01", "consensus"),
        ]:
            row = self.rows[name]
            self.assertEqual(row["stage"], stage)
            self.assertEqual(row["required_bundle_types"], [0] if stage == "bundle_parse" else [])
            tx = row["tx"]
            _, _, _, _, auths = self.oracle.parse(tx)
            self.assertEqual(auths, [(0, 0, bytes([len(data)]) + data + b"\x02\x01\x51")])
            with self.assertRaises(AssertionError):
                self.oracle.digests(tx)
        # The unknown variant can still be hashed by a forward-compatible reader.
        self.oracle.digests(self.rows["unknown_variant"]["tx"], variant0_only=False)

    def test_values_and_parameters(self):
        for name, error in [
            ("unknown_format", "undefined PQ format or scheme"),
            ("unknown_scheme", "undefined PQ format or scheme"),
            ("negative_value", "PQ output value"),
            ("above_max_value", "PQ output value"),
        ]:
            self.assertEqual(self.rows[name]["stage"], "consensus")
            with self.assertRaisesRegex(AssertionError, error):
                self.oracle.digests(self.rows[name]["tx"])
        for name, value in [("valid", 750_000), ("zero_value", 0), ("max_value", 2_100_000_000_000_000)]:
            row = self.rows[name]
            self.assertEqual(row["stage"], "valid")
            _, _, info = self.oracle.digests(row["tx"])
            _, _, _, outputs, _, _ = self.oracle.transparent_effects(info["effects"][0][2])
            self.assertEqual(outputs[0][0], value)

    def script(self, name):
        row = self.rows[name]
        coin = struct.unpack("<qBB32s", row["spent_output"])
        tx = row["tx"]
        _, _, _, _, auths = self.oracle.parse(tx)
        r = self.oracle.R(auths[0][2])
        self.assertEqual(r.take(2), b"\x01\x00")
        script = self.oracle.R(r.take(r.cs()))
        r.done()
        pushes = []
        while script.i < len(script.b):
            op = script.u8()
            self.assertIn(op, (0, 0x4d))
            pushes.append(script.take(script.u16()) if op else b"")
        body = pushes.pop()
        self.assertEqual(blake2b(body, digest_size=32, person=b"ZcashIP273Script").digest(), coin[3])
        digest, = self.oracle.pq_signature_digests(tx, [], [], [coin])
        return pushes, body, digest

    def test_body_limit(self):
        for length in (10000, 10001):
            name = f"body_{length}"
            args, body, _ = self.script(name)
            self.assertEqual(args, [])
            self.assertEqual(len(body), length)
            self.assertEqual(self.rows[name]["stage"], "valid" if length == 10000 else "script")

    def test_check_budget(self):
        ref = bytes.fromhex(REFERENCE.read_text())
        self.assertEqual(sha256(ref).hexdigest(), "900ffe47f4aabf9230dd144ff45a23e98262cfc58b709517186426a795d5814d")
        key, sig = ref[:40], ref[40:]
        for checks in (20, 21):
            name = f"checks_{checks}"
            args, body, digest = self.script(name)
            self.assertEqual(digest.hex(), "93dadfbc83ac4994165beb50e8d70e540f334a75b532f1a6c1f123fd363a69c3")
            self.assertEqual(body, (b"\x28" + key + b"\xbb") * 20 + b"\x28" + key + b"\xba\x75\x51")
            self.assertEqual(args, [b""] * (21 - checks) + [sig] * checks)
            self.assertEqual(self.rows[name]["stage"], "valid" if checks == 20 else "script")
