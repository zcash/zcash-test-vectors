"""Checks the pinned post-quantum (PQ) corpus without building Rust or using the network."""

import io
import json
from pathlib import Path
import unittest
from unittest import mock

from zcash_test_vectors import zip_0248, zip_0248_pq as check


class PqCorpusTests(unittest.TestCase):
    def test_frozen_answers(self):
        generated = check.corpus()
        frozen = json.loads((Path(__file__).resolve().parent.parent /
                            "test-vectors/json/zip_0248_pq.json").read_text())
        self.assertEqual(frozen[1][0].split(", ")[9:], ["pq_signing_messages"])
        self.assertEqual(len(frozen) - 2, len(check.VECTORS))
        for row, vector in zip(frozen[2:], generated):
            self.assertEqual(len(row), 10)
            self.assertEqual(row[0], vector["name"])
            self.assertEqual(row[1], vector["tx"].hex())
            self.assertEqual(row[2], vector["txid"].hex())
            self.assertEqual(row[3], vector["auth_digest"].hex())
            self.assertEqual(row[4], vector["amounts"])
            self.assertEqual(row[5], [s.hex() for s in vector["script_pubkeys"]])
            self.assertEqual(row[6], [c.hex() for c in vector["pq_spent_outputs"]])
            self.assertEqual(row[7], vector["signature_labels"])
            self.assertEqual(row[8], [d.hex() for d in vector["signature_digests"]])
            self.assertEqual(row[9], [
                [index, message.hex()]
                for index, message in vector["pq_signing_messages"]
            ])

    def test_signing_message_framing(self):
        for vector, (_, legacy_inputs, pq_inputs, *_) in zip(check.corpus(), check.VECTORS):
            with self.subTest(vector=vector["name"]):
                self.assertEqual(vector["pq_signing_messages"], [
                    (j, b"\x00\x06ZcashT" + vector["signature_digests"][legacy_inputs + j])
                    for j in range(pq_inputs)
                ])
                for _, message in vector["pq_signing_messages"]:
                    self.assertEqual(len(message), 40)

    def test_signing_message_separates_inputs(self):
        mixed = check.corpus()[1]
        messages = [message for _, message in mixed["pq_signing_messages"]]
        self.assertEqual(len(set(messages)), 2)

    def test_signing_message_known_answer(self):
        digest = bytes(range(32))
        self.assertEqual(
            check.signing_message(digest).hex(),
            "00065a6361736854"
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )

    def test_bitcoin_flavoured_byte_order(self):
        root = Path(__file__).resolve().parent.parent / "test-vectors"
        raw = json.loads((root / "json/zip_0248_pq.json").read_text())
        bitcoin = json.loads((root / "zcash/zip_0248_pq.json").read_text())
        self.assertEqual(raw[:2], bitcoin[:2])
        self.assertEqual(len(raw), len(bitcoin))
        for row, bitcoin_row in zip(raw[2:], bitcoin[2:]):
            with self.subTest(vector=row[0]):
                expected = list(row)
                for index in (2, 3):
                    expected[index] = bytes.fromhex(row[index])[::-1].hex()
                expected[8] = [bytes.fromhex(d)[::-1].hex() for d in row[8]]
                self.assertEqual(bitcoin_row, expected)

    def test_signature_metadata_count_mismatches_are_refused(self):
        legacy = [(zip_0248.outpoint(1, 0), 0xFFFFFFFF)]
        pq = [(zip_0248.outpoint(2, 5), 0xFFFFFFFE)]
        for inputs, pq_inputs, amounts, scripts, coins in [
            (legacy, [], [], [b"\x51"], []),
            (legacy, [], [1000], [], []),
            ([], [], [1000], [b"\x51"], []),
            ([], pq, [], [], []),
            ([], [], [], [], check.PQ_COINS[:1]),
        ]:
            with self.subTest(counts=list(map(len, (inputs, pq_inputs, amounts, scripts, coins)))):
                with self.assertRaisesRegex(ValueError, "input and spent output counts differ"):
                    check.signature_digests(bytes(32), inputs, pq_inputs, amounts, scripts, coins)

    def test_every_input_is_signed(self):
        for vector, (name, legacy_inputs, pq_inputs, *_) in zip(check.corpus(), check.VECTORS):
            with self.subTest(vector=name):
                labels = vector["signature_labels"].split(";") if legacy_inputs + pq_inputs else []
                self.assertEqual(
                    labels,
                    [f"t {i}" for i in range(legacy_inputs)]
                    + [f"pq {j}" for j in range(pq_inputs)],
                )
                self.assertEqual(len(vector["signature_digests"]), len(labels))

    def test_every_signature_digest_commits_to_the_pq_coins_spent(self):
        """Another value or commitment for a spent PQ coin, or the coins' values swapped,
        changes the digest of every legacy and PQ input of the mixed vector (S.4b)."""
        mixed = check.corpus()[1]
        self.assertEqual(mixed["name"], "MIXED")
        oracle = check.load_oracle()
        _, _, info = oracle.digests(mixed["tx"])
        payloads = dict((t, p) for t, _, p in info["effects"])
        inputs, _, pq, _, _, _ = oracle.transparent_effects(payloads[0])
        (value, fmt, scheme, commitment), other = check.PQ_COINS
        for changed in [
            [(value + 1, fmt, scheme, commitment), other],
            [(value, fmt, scheme, bytes([0x55]) * 32), other],
            [(other[0], fmt, scheme, commitment), (value,) + other[1:]],
        ]:
            with self.subTest(coins=changed):
                _, digests = check.signature_digests(
                    mixed["txid"], inputs, pq, mixed["amounts"], mixed["script_pubkeys"],
                    changed,
                )
                for got, honest in zip(digests, mixed["signature_digests"]):
                    self.assertNotEqual(got, honest)

    def test_a_changed_reference_is_refused(self):
        original = Path.read_bytes

        for name in ("oracle.py", "pq_vectors.rs"):
            def changed(path):
                data = original(path)
                return data + b"\n" if path.name == name else data

            with self.subTest(name=name), mock.patch.object(Path, "read_bytes", changed), \
                    mock.patch.object(check, "load_oracle") as load:
                with self.assertRaisesRegex(ValueError, "differs from the pinned reference"):
                    check.corpus()
                load.assert_not_called()

    def test_generation_uses_only_the_verified_reference_bytes(self):
        original = Path.read_bytes
        reads = []

        def once(path):
            self.assertNotIn(path.name, reads, "reference reopened after checksum verification")
            reads.append(path.name)
            return original(path)

        with mock.patch.object(Path, "read_bytes", once), \
                mock.patch.object(Path, "read_text", side_effect=AssertionError("reference reopened")):
            self.assertEqual(len(check.corpus()), 5)
        self.assertEqual(reads, ["oracle.py", "pq_vectors.rs"])

    def test_all_transaction_digests_match_this_generator(self):
        """Parse the wire fixtures without Zakura's parser or hash functions."""
        def take(stream, size):
            data = stream.read(size)
            self.assertEqual(len(data), size, "truncated fixture")
            return data

        def integer(stream, size, signed=False):
            return int.from_bytes(take(stream, size), "little", signed=signed)

        def count(stream):
            marker = integer(stream, 1)
            if marker < 253:
                return marker
            width = {253: 2, 254: 4, 255: 8}[marker]
            encoded = take(stream, width)
            value = int.from_bytes(encoded, "little")
            self.assertEqual(bytes([marker]) + encoded, zip_0248.compact_size(value))
            return value

        def vector(stream):
            return take(stream, count(stream))

        def bundles(stream):
            return [(count(stream), count(stream), vector(stream))
                    for _ in range(count(stream))]

        values = check.constants((check.ROOT / "pq/pq_vectors.rs").read_text())
        generated = {vector["name"]: vector for vector in check.corpus()}
        for name, *_ in check.VECTORS:
            with self.subTest(vector=name):
                stream = io.BytesIO(bytes.fromhex(values[f"{name}_TX"]))
                header = take(stream, 16)
                expiry = int.from_bytes(header[12:], "little")
                self.assertEqual(header, zip_0248.header(expiry))
                deltas = [(count(stream), count(stream), integer(stream, 8, signed=True))
                          for _ in range(count(stream))]
                effect_bundles, auth_bundles = bundles(stream), bundles(stream)
                self.assertEqual(stream.read(), b"")
                effects, auth = [], []
                for kind, variant, payload in effect_bundles:
                    self.assertEqual(variant, 0)
                    self.assertIn(kind, (0, 1))
                    if kind == 1:
                        # Coinbase effecting data is its T.3.1 preimage verbatim.
                        digest = zip_0248.h(b"ZTxIdCoinbasHash", payload)
                    else:
                        stream = io.BytesIO(payload)
                        inputs = [(take(stream, 36), integer(stream, 4))
                                  for _ in range(count(stream))]
                        outputs = [(integer(stream, 8, signed=True), vector(stream))
                                   for _ in range(count(stream))]
                        pq_inputs = [(take(stream, 36), integer(stream, 4))
                                     for _ in range(count(stream))]
                        pq_outputs = [take(stream, 42) for _ in range(count(stream))]
                        lock_time = integer(stream, 4) if inputs or pq_inputs else 0
                        self.assertEqual(stream.read(), b"")
                        digest = zip_0248.transparent_effects(
                            inputs, outputs, lock_time,
                            pq_inputs=pq_inputs, pq_outputs=pq_outputs,
                        )
                    effects.append((kind, variant, digest))
                for kind, variant, payload in auth_bundles:
                    self.assertEqual((kind, variant), (0, 0))
                    stream = io.BytesIO(payload)
                    scripts = []
                    for _ in range(len(inputs) + len(pq_inputs)):
                        self.assertEqual(vector(stream), b"\x00")
                        scripts.append(vector(stream))
                    self.assertEqual(stream.read(), b"")
                    auth.append((kind, variant, zip_0248.transparent_auth(
                        scripts[:len(inputs)], pq_scripts=scripts[len(inputs):],
                    )))
                nodes = zip_0248.transaction(deltas, effects, auth, expiry)
                self.assertEqual(nodes["txid"].hex(), values[f"{name}_TXID"])
                self.assertEqual(nodes["auth"], generated[name]["auth_digest"])

    def test_the_mixed_vector_matches_this_generator(self):
        """This generator's own transparent digests reproduce the reference oracle's
        commitments to the mixed vector's PQ lists, with the current draft's
        personalization of the transparent authorizing digest."""
        values = check.constants((check.ROOT / "pq/pq_vectors.rs").read_text())
        pq_inputs = [(zip_0248.outpoint(2, 5), 0xFFFFFFFE), (zip_0248.outpoint(3, 1), 0)]
        pq_outputs = [zip_0248.pq_coin(400, zip_0248.repeat(0x11)),
                      zip_0248.pq_coin(600, zip_0248.repeat(0x22))]
        self.assertEqual(zip_0248.pq_effects_digest(pq_inputs, pq_outputs).hex(),
                         values["PQ_EFFECTS_DIGEST"])
        self.assertEqual(
            zip_0248.transparent_effects(
                [(zip_0248.outpoint(1, 0), 0xFFFFFFFF)],
                [(300, b"\x52"), (200, b"\x53")],
                2_999_990,
                pq_inputs=pq_inputs,
                pq_outputs=pq_outputs,
            ).hex(),
            values["TRANSPARENT_EFFECTS_DIGEST"],
        )
        scripts = [b"\x51"]
        pq_scripts = [bytes.fromhex("02aabb0151"), bytes.fromhex("0151")]
        payload = b"".join(
            zip_0248.SIGHASH_INFO + zip_0248.vector(script) for script in scripts + pq_scripts
        )
        counts = (len(scripts), len(pq_scripts))
        source = (check.ROOT / "pq/oracle.py").read_bytes()
        self.assertEqual(
            check.load_oracle(source).transparent_auth_digest(payload, counts, True).hex(),
            values["TRANSPARENT_AUTH_DIGEST"],
        )
        self.assertEqual(
            zip_0248.transparent_auth(scripts, pq_scripts=pq_scripts),
            check.current_oracle(source).transparent_auth_digest(payload, counts, True),
        )


if __name__ == "__main__":
    unittest.main()
