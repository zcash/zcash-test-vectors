"""Cross-check the ZIP 273 spend with the pinned ZIP 248 wire oracle."""

from hashlib import blake2b, sha256
import json
from pathlib import Path
import struct
import unittest

from zcash_test_vectors import bonsai, zip_0248_pq, zip_0273_bonsai
from zcash_test_vectors.zip_0248_zakura import encode
from zcash_test_vectors.zip_0273_data.verify import verify

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "zcash_test_vectors/zip_0273_data"


class BonsaiSpendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = zip_0273_bonsai.corpus()

    def test_reference_files(self):
        # Unmodified Bonsai host/verify.py at 59e9370 (0.4.0) and the Rust signer's answers.
        pinned = {
            "verify.py": "8421fa8a68ae7353267be6f1aae52f17601d63688e294fff8f613d74a0ca62dd",
            "regular.txt": "99ca7aba194c66735e2d66b7c6b148ec41bf63ecbe141bc9202cbdd8db108bd1",
            "fixture-key-message-130.txt": "babdc7fae419c3663b6fbd2b9070ee1037bec8ea278238c0805edda312b6f1bf",
            "custody-high-position.txt": "19165ec3e433fa74fa2e8cec05af4c1507a3442b5299ba464f29794743b10c28",
        }
        for name, digest in pinned.items():
            with self.subTest(name=name):
                self.assertEqual(sha256((DATA / name).read_bytes()).hexdigest(), digest)

    def test_spend_digest_from_wire_transaction(self):
        valid = self.vectors[0]
        body = b"\x28" + valid["public_key"] + b"\xba"
        self.assertEqual(valid["body"], body)
        commitment = blake2b(body, digest_size=32, person=b"ZcashIP273Script").digest()
        self.assertEqual(valid["commitment"], commitment)

        # Feed a complete, signed v7 transaction to the independent Zakura parser.
        oracle = zip_0248_pq.load_oracle()
        header = struct.pack("<IIII", 0x80000007, 0x8787A320, 0x42E13092, 0)
        prevout = bytes(range(32)) + struct.pack("<I", 0)
        output = oracle.pq_coin(750_000, 0, 1, commitment)
        effects = (
            b"\x00\x00\x01" + prevout + struct.pack("<I", 0xFFFFFFFF)
            + b"\x01" + output + struct.pack("<I", 0)
        )
        script = b"\x4d\x84\x1e" + valid["signature"] + b"\x2a" + body
        self.assertEqual(len(script), 7858)
        self.assertEqual(valid["input_script"], script)
        auth = b"\x01\x00" + oracle.cs(len(script)) + script
        tx = encode(oracle, header, [(0, 0, 250_000), (5, 0, -250_000)],
                    [(0, 0, effects)], [(0, 0, auth)])
        self.assertEqual(len(tx), 8000)
        self.assertEqual(valid["tx"], tx)
        spent = [(1_000_000, 0, 1, commitment)]
        self.assertEqual(oracle.pq_signature_digests(tx, [], [], spent), [valid["digest"]])

    def test_bonsai_api_takes_the_digest_and_context_separately(self):
        valid = self.vectors[0]
        key, signature = valid["public_key"], valid["signature"]
        self.assertTrue(verify(key, valid["digest"], signature, b"ZcashT"))
        self.assertFalse(verify(key, valid["digest"], signature))
        self.assertFalse(verify(key, valid["signing_message"], signature, b"ZcashT"))

    def test_one_change_per_control(self):
        valid = self.vectors[0]
        self.assertEqual(valid["name"], "valid")
        self.assertTrue(valid["signature_valid"])
        self.assertTrue(valid["valid"])
        self.assertEqual(valid["context"], b"ZcashT")
        self.assertEqual(valid["signing_message"], zip_0248_pq.signing_message(valid["digest"]))
        changes = {
            "wrong_context": "context",
            "wrong_message": "digest",
            "wrong_signature": "signature",
            "wrong_commitment": "commitment",
        }
        self.assertEqual([v["name"] for v in self.vectors[1:5]], list(changes))
        for row in self.vectors[1:5]:
            with self.subTest(name=row["name"]):
                changed = changes[row["name"]]
                for field in ("mode", "k", "s", "body", "public_key", "commitment", "signature",
                              "digest", "context"):
                    expected = valid[field]
                    if field == changed:
                        expected = expected[:-1] + bytes([expected[-1] ^ 1])
                    self.assertEqual(row[field], expected)
                self.assertEqual(row["signing_message"], b"\x00\x06" + row["context"] + row["digest"])
                self.assertEqual(row["tx"], b"")
                self.assertEqual(row["signature_valid"], changed == "commitment")
                self.assertFalse(row["valid"])

    def test_zip_0274_keys(self):
        # The public keys of these test vectors in Bonsai's vectors/kat.json at 59e9370 (0.4.0).
        public_keys = {
            "fixture-key-message-130": "c7dafd90b356690c2fc2e5f89bbe5174172acde07a43fca7707acc43382bdc05806b20424cc28f12",
            "custody-high-position": "28292a2b2c2d2e2f303132333435363738393a3bccd22e29a24b9a24307ae21f228240f0b4b6da1d",
        }
        rows = self.vectors[5:]
        self.assertEqual([v["name"] for v in rows], list(public_keys))
        for row in rows:
            with self.subTest(name=row["name"]):
                self.assertEqual(row["public_key"].hex(), public_keys[row["name"]])
                self.assertEqual(row["body"], b"\x28" + row["public_key"] + b"\xba")
                self.assertEqual(
                    row["commitment"],
                    blake2b(row["body"], digest_size=32, person=b"ZcashIP273Script").digest(),
                )
                self.assertEqual(row["digest"], bytes(range(32)))
                self.assertEqual(row["tx"], b"")
                self.assertEqual(row["context"], b"ZcashT")
                self.assertTrue(row["signature_valid"] and row["valid"])
                self.assertTrue(verify(row["public_key"], row["digest"], row["signature"], b"ZcashT"))

    def test_input_scripts(self):
        # OP_PUSHDATA2 with a little-endian length pushes the signature, then a direct push the body.
        for row in self.vectors:
            with self.subTest(name=row["name"]):
                self.assertEqual(
                    row["input_script"], b"\x4d\x84\x1e" + row["signature"] + b"\x2a" + row["body"],
                )

    def test_key_generation_inputs(self):
        # Regenerate each public key from its row's mode, K and S. The custody key takes seconds.
        keys = {(row["mode"], row["k"], row["s"]): row["public_key"] for row in self.vectors}
        self.assertEqual(len(keys), 3)
        for (mode, k, s), public_key in keys.items():
            with self.subTest(public_key=public_key.hex()[:16]):
                self.assertEqual(bonsai.public_key(k, s, mode), public_key)

    def test_frozen_json(self):
        for target in ("json", "zcash"):
            path = ROOT / "test-vectors" / target / "zip_0273_bonsai.json"
            data = json.loads(path.read_text())
            fields = data[1][0].split(", ")
            self.assertEqual(fields, list(self.vectors[0]))
            self.assertEqual(len(data) - 2, len(self.vectors))
            for row, vector in zip(data[2:], self.vectors):
                with self.subTest(target=target, name=vector["name"]):
                    expected = []
                    for field in fields:
                        value = vector[field]
                        if target == "zcash" and field in ("commitment", "digest"):
                            value = value[::-1]
                        expected.append(value.hex() if isinstance(value, bytes) else value)
                    self.assertEqual(row, expected)


if __name__ == "__main__":
    unittest.main()
