import json
import subprocess
import sys
import unittest
from pathlib import Path

from zcash_test_vectors import bonsai

ROOT = Path(__file__).resolve().parents[1]
SETS = {
    "zip_0048_bonsai_keys": "keys_main",
    "zip_0048_key_batch": "batch_main",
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


if __name__ == "__main__":
    unittest.main()
