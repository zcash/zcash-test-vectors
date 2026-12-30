import json
import subprocess
import sys
import unittest
from hashlib import blake2b
from pathlib import Path

from zcash_test_vectors import bonsai

ROOT = Path(__file__).resolve().parents[1]
SETS = {
    "zip_0048_bonsai_keys": "keys_main",
    "zip_0048_key_batch": "batch_main",
    "zip_0048_policy": "policy_main",
}


def rows(data):
    columns = data[1][0].split(", ")
    return [dict(zip(columns, row)) for row in data[2:]]


class Zip48InterchangeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        frozen = {
            name: json.loads((ROOT / f"test-vectors/json/{name}.json").read_text())
            for name in SETS
        }
        cls.frozen = frozen
        cls.batch = {row["name"]: row for row in rows(frozen["zip_0048_key_batch"])}
        cls.policy = {row["name"]: row for row in rows(frozen["zip_0048_policy"])}

    def test_generator_matches_checked_in_corpus(self):
        for name, entry in SETS.items():
            with self.subTest(name=name):
                code = f"from zcash_test_vectors.zip_0048_interchange import {entry} as m; m()"
                output = subprocess.check_output(
                    [sys.executable, "-c", code, "-t", "json"], cwd=ROOT, text=True)
                self.assertEqual(json.loads(output), self.frozen[name])

    def test_examples_printed_in_the_zip(self):
        keys = "02" + "0a" * 40 + "0b" * 40
        origin = "01" + "09" * 32 + "3005010399910800090100"
        header = "5a3438420100000001000109"
        self.assertEqual(self.batch["ZIP example"]["encoding"], header + origin + keys)
        self.assertEqual(
            self.batch["ZIP example, origin omitted"]["encoding"], header + "00" + keys)

    def test_first_derived_key(self):
        row = rows(self.frozen["zip_0048_bonsai_keys"])[0]
        self.assertEqual(
            row["k"], "6dd609d72e4765e2be7ca75b8e955e0f6bac8e1ddbcdd4dadd6205723d85a2a11d10543598a3df28")
        self.assertEqual(row["s"], "b3b58f63fe76d8a7aefd0b9a550bbd5b8b9c76f6")

    def test_printed_secrets_give_the_public_keys(self):
        for row in rows(self.frozen["zip_0048_bonsai_keys"]):
            k, s = bytes.fromhex(row["k"]), bytes.fromhex(row["s"])
            self.assertEqual(bonsai.public_key(k, s, row["mode"]).hex(), row["public_key"])

    def test_testnet_and_regtest_share_an_encoding(self):
        # The first three rows differ only in the network.
        mainnet, testnet, regtest = rows(self.frozen["zip_0048_bonsai_keys"])[:3]
        self.assertEqual(testnet["public_key"], regtest["public_key"])
        self.assertNotEqual(testnet["public_key"], mainnet["public_key"])
        self.assertEqual(
            self.batch["three keys"]["encoding"],
            self.batch["Regtest, same encoding as Testnet"]["encoding"],
        )

    def test_omitting_the_origin_changes_nothing_else(self):
        full = self.batch["three keys"]["encoding"]
        omitted = self.batch["three keys, origin omitted"]["encoding"]
        # The origin is 43 bytes for this path, after a 12-byte prefix.
        self.assertEqual(omitted, full[:24] + "00" + full[24 + 2 * (1 + 43):])

    def test_policy_examples_printed_in_the_zip(self):
        header = "5a34385001000000010001010002"
        first = "01" + "07" * 32 + "3005010399910800000100" + "02" + "03" * 40 + "02" * 40
        origin = "01" + "06" * 32 + "3005010399910800000101"
        second = "01" + "01" * 40
        example = self.policy["ZIP example"]
        self.assertEqual(example["encoding"], header + first + origin + second)
        omitted = self.policy["ZIP example, second origin omitted"]
        self.assertEqual(omitted["encoding"], header + first + "00" + second)
        self.assertEqual(len(omitted["encoding"]), 2 * 181)
        self.assertEqual(
            example["identifier"],
            "7ce6fa5db1c6b54ef9df056002ffdd33cc351947905100da1e05af74e7dbec38",
        )

    def test_partial_export_printed_in_the_zip(self):
        row = self.policy["ZIP example, partial export of child 9"]
        first = "01" + "08" * 32 + "3005010399910800090100" + "01" + "04" * 40
        self.assertEqual(
            row["encoding"], "5a34385001000000010001010902" + first + "0001" + "05" * 40)
        self.assertEqual(
            row["commitments"],
            ["87a47f165b3028c1134f11ecf67c3746c32abfd2608f4e52f89f9ac7b164dd7a"],
        )

    def test_threshold_push(self):
        for k, push in ((16, "60"), (17, "0111"), (20, "0114")):
            with self.subTest(k=k):
                row, = (r for r in self.policy.values() if r["threshold"] == k)
                self.assertEqual(row["bodies"][0][2 * 42 * 20:], push + "9c")

    def test_identifier_and_commitments(self):
        base = self.policy["2-of-3"]
        for name in ("2-of-3, no origins", "2-of-3, second origin only",
                     "2-of-3 Regtest, same encoding as Testnet"):
            with self.subTest(name=name):
                self.assertEqual(self.policy[name]["identifier"], base["identifier"])
                self.assertEqual(self.policy[name]["commitments"], base["commitments"])
        regtest = self.policy["2-of-3 Regtest, same encoding as Testnet"]
        self.assertEqual(regtest["encoding"], base["encoding"])

        # A partial export defines the same receivers at the children it holds.
        partial = self.policy["2-of-3, partial export of child 1"]
        self.assertEqual(partial["identifier"], base["identifier"])
        self.assertEqual(partial["commitments"], base["commitments"][1:2])
        later = self.policy["2-of-3, partial export of child 128, two-byte start"]
        self.assertEqual(later["identifier"], base["identifier"])
        for name in ("2-of-3, first list shorter", "2-of-3, second list shorter"):
            with self.subTest(name=name):
                self.assertEqual(self.policy[name]["identifier"], base["identifier"])
                self.assertEqual(self.policy[name]["commitments"], base["commitments"][:1])

        reordered = self.policy["2-of-3, other cosigner order: other identifier, same body"]
        self.assertNotEqual(reordered["identifier"], base["identifier"])
        self.assertEqual(reordered["commitments"], base["commitments"][:1])
        for name in ("2-of-3 Mainnet", "3-of-3, other identifier"):
            with self.subTest(name=name):
                self.assertNotEqual(self.policy[name]["identifier"], base["identifier"])
                self.assertNotEqual(self.policy[name]["commitments"][0], base["commitments"][0])

    def test_bodies_follow_from_the_keys(self):
        for row in self.policy.values():
            with self.subTest(name=row["name"]):
                k, lists = row["threshold"], row["keys"]
                children = min(map(len, lists)) // 80
                push = f"{80 + k:02x}" if k <= 16 else f"01{k:02x}"
                self.assertEqual(len(row["bodies"]), children)
                self.assertEqual(len(row["commitments"]), children)
                for child, body in enumerate(row["bodies"]):
                    keys = sorted(x[80 * child:80 * (child + 1)] for x in lists)
                    self.assertEqual(len(set(keys)), len(keys))
                    expected = "28" + keys[0] + "ba" + "".join(f"28{key}bc" for key in keys[1:])
                    self.assertEqual(body, expected + push + "9c")
                    commitment = blake2b(
                        bytes.fromhex(body), digest_size=32, person=b"ZcashIP273Script")
                    self.assertEqual(row["commitments"][child], commitment.hexdigest())


if __name__ == "__main__":
    unittest.main()
