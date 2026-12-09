"""Check complete transaction vectors against the pinned, adapted reference oracle."""

import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

from zcash_test_vectors.zip_0248_zakura import encode, pq_draft_oracle

ROOT = Path(__file__).resolve().parent.parent


class Zip248TransactionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Curve imports require assertions, so invoke the generator without -O.
        cls.generated = json.loads(subprocess.check_output(
            [sys.executable, "-m", "zcash_test_vectors.zip_0248_tx", "-t", "json"],
            cwd=ROOT,
        ))

    def test_frozen_vectors(self):
        frozen = json.loads((ROOT / "test-vectors/json/zip_0248_tx.json").read_text())
        self.assertEqual(self.generated, frozen)

    def test_reference_rejects_authorization_count_mismatches(self):
        oracle = pq_draft_oracle()
        fields = self.generated[1][0].split(", ")
        for row in self.generated[2:]:
            vector = dict(zip(fields, row))
            count = len(vector["amounts"]) + len(vector["pq_spent_coins"])
            if not count:
                continue
            header, _, deltas, effects, auths = oracle.parse(bytes.fromhex(vector["tx"]))
            payload = next(p for kind, _, p in auths if kind == 0)
            reader = oracle.R(payload)
            records = []
            for _ in range(count):
                start = reader.i
                oracle.sighash_info(reader, True)
                reader.take(reader.cs())
                records.append(payload[start:reader.i])
            reader.done()
            for name, changed in (
                ("empty", b""),
                ("missing_record", b"".join(records[:-1])),
                ("extra_record", payload + b"\x01\x00\x00"),
                ("trailing_byte", payload + b"\x00"),
            ):
                with (
                    self.subTest(scenario=vector["scenario"], mutation=name),
                    self.assertRaises(AssertionError),
                ):
                    tx = encode(
                        oracle, header, deltas, effects,
                        [(kind, variant, changed if kind == 0 else p)
                         for kind, variant, p in auths],
                    )
                    oracle.digests(tx)

    def test_reference_digests(self):
        oracle = pq_draft_oracle()
        fields = self.generated[1][0].split(", ")
        signatures = 0
        self.assertEqual(len(self.generated) - 2, 20)
        for row in self.generated[2:]:
            vector = dict(zip(fields, row))
            with self.subTest(scenario=vector["scenario"]):
                txid, auth, info = oracle.digests(bytes.fromhex(vector["tx"]))
                self.assertEqual(txid.hex(), vector["txid"])
                self.assertEqual(auth.hex(), vector["auth_digest"])
                inputs = next(
                    (oracle.transparent_effects(p)[0] for t, _, p in info["effects"] if t == 0),
                    [],
                )
                amounts = vector["amounts"]
                scripts = [bytes.fromhex(s) for s in vector["script_pubkeys"]]
                pq_coins = [bytes.fromhex(c) for c in vector["pq_spent_coins"]]
                self.assertEqual(len(inputs), len(amounts))
                self.assertEqual(len(inputs), len(scripts))
                self.assertEqual(len(inputs), len(vector["transparent_sighashes"]))
                for index, ((prevout, sequence), expected) in enumerate(
                    zip(inputs, vector["transparent_sighashes"])
                ):
                    script = scripts[index]
                    context = (
                        prevout + struct.pack("<q", amounts[index])
                        + oracle.cs(len(script)) + script + struct.pack("<IH", sequence, index)
                    )
                    actual = oracle.signature_digest(txid, amounts, scripts, 0, 0, context, pq_coins)
                    self.assertEqual(actual.hex(), expected)
                    signatures += 1
                for kind, pool in ((2, "sapling"), (3, "orchard"), (4, "ironwood")):
                    count = info["counts"].get(kind, 0)
                    if kind == 2 and count:
                        count = count[0]
                    expected_spends = vector[pool + "_spend_sighashes"]
                    self.assertEqual(len(expected_spends), count)
                    for index, expected in enumerate(expected_spends):
                        actual = oracle.signature_digest(
                            txid, amounts, scripts, kind, 0, struct.pack("<H", index), pq_coins,
                        )
                        self.assertEqual(actual.hex(), expected)
                        signatures += 1
                    expected_binding = vector[pool + "_binding_sighash"]
                    self.assertEqual(expected_binding is not None, kind in info["counts"])
                    if expected_binding is not None:
                        actual = oracle.signature_digest(txid, amounts, scripts, kind, 0, b"", pq_coins)
                        self.assertEqual(actual.hex(), expected_binding)
                        signatures += 1
        self.assertEqual(signatures, 40)


if __name__ == "__main__":
    unittest.main()
