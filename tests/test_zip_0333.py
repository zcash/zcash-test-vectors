import hashlib
import json
import unittest
from pathlib import Path

from zcash_test_vectors import bonsai
from zcash_test_vectors.zip_0333 import derive_cryptovalue


SEED = bytes(range(32))


def independent_cryptovalue(seed, network_coin_type, account, index, mode):
    """Direct ZIP 32 hash transcript, without RegisteredKey or CKDh."""
    context = b"Zcash PQ transparent keys"
    ikm = bytes([len(context)]) + context + bytes([len(seed)]) + seed
    master = hashlib.blake2b(ikm, person=b"ZIPRegistered_KD").digest()

    def ckd(secret, chaincode, child_index, lead, tag=b""):
        data = (
            b"\xac"
            + secret
            + child_index.to_bytes(4, "little")
            + (bytes([lead]) if lead or tag else b"")
            + tag
        )
        return hashlib.blake2b(
            chaincode + data, person=b"Zcash_ExpandSeed"
        ).digest()

    secret, chaincode = master[:32], master[32:]
    for level in (333, network_coin_type, account, 0):
        result = ckd(secret, chaincode, level + 2**31, 0)
        secret, chaincode = result[:32], result[32:]
    child_index = index + 2**31
    return (
        ckd(secret, chaincode, child_index, 1, bytes([1, mode]))
    )


class DerivationTest(unittest.TestCase):
    def test_transcript_and_origin_separation(self):
        outputs = set()
        for account, index, mode in ((0, 0, 0), (1, 0, 0), (0, 2, 0), (0, 0, 1)):
            with self.subTest(account=account, index=index, mode=mode):
                mainnet = derive_cryptovalue(SEED, "mainnet", account, 0, index, 1, mode)
                testnet = derive_cryptovalue(SEED, "testnet", account, 0, index, 1, mode)
                self.assertEqual(
                    mainnet, independent_cryptovalue(SEED, 133, account, index, mode)
                )
                self.assertEqual(
                    testnet, independent_cryptovalue(SEED, 1, account, index, mode)
                )
                self.assertEqual(
                    testnet,
                    derive_cryptovalue(SEED, "regtest", account, 0, index, 1, mode),
                )
                self.assertEqual(len(mainnet), 64)
                self.assertEqual(len(testnet), 64)
                outputs.update((mainnet, testnet))
        self.assertEqual(len(outputs), 8)

    def test_current_restrictions(self):
        args = (SEED, "testnet", 0, 0, 0, 1, 0)
        for position, bad_values in (
            (0, (b"", bytes(31), bytes(253), None)),
            (1, ("unknown",)),
            (2, (-1, 2**31, True)),
            (3, (1, -1, True)),
            (4, (-1, 2**31, True)),
            (5, (0, 2, True)),
            (6, (-1, 2, True)),
        ):
            for value in bad_values:
                with self.subTest(position=position, value=value):
                    changed = list(args)
                    changed[position] = value
                    with self.assertRaises(ValueError):
                        derive_cryptovalue(*changed)

    def test_checked_in_corpus(self):
        root = Path(__file__).resolve().parents[1] / "test-vectors"
        data = json.loads((root / "json" / "zip_0333.json").read_text())
        self.assertEqual(data, json.loads((root / "zcash" / "zip_0333.json").read_text()))
        columns = data[1][0].split(", ")
        rows = [dict(zip(columns, row)) for row in data[2:]]
        coin_types = {"mainnet": 133, "testnet": 1, "regtest": 1}
        self.assertEqual(
            {(coin_types[row["network"]], row["mode"]) for row in rows},
            {(133, 0), (133, 1), (1, 0), (1, 1)},
        )
        self.assertGreater(len({row["account"] for row in rows}), 1)
        self.assertGreater(len({row["index"] for row in rows}), 1)
        outcomes = {}
        for row in rows:
            seed = bytes.fromhex(row["seed"])
            network, account, index, mode = (
                row["network"], row["account"], row["index"], row["mode"]
            )
            with self.subTest(network=network, account=account, index=index, mode=mode):
                self.assertEqual((row["scope"], row["scheme"]), (0, 1))
                c = independent_cryptovalue(seed, coin_types[network], account, index, mode)
                self.assertEqual(row["k"], c[:40].hex())
                self.assertEqual(row["s"], c[40:60].hex())
                public_key = bytes.fromhex(row["public_key"])
                self.assertEqual(len(public_key), 40)
                self.assertEqual(public_key[:20], c[40:60])
                body = b"\x28" + public_key + b"\xba"
                self.assertEqual(row["body"], body.hex())
                commitment = hashlib.blake2b(
                    body, digest_size=32, person=b"ZcashIP273Script"
                ).digest()
                self.assertEqual(row["receiver"], (b"\x01" + commitment).hex())
                outcomes[seed, network, account, index, mode] = row["receiver"]
        self.assertEqual(
            outcomes[SEED, "testnet", 0, 0, 0], outcomes[SEED, "regtest", 0, 0, 0]
        )
        self.assertEqual(len(set(outcomes.values())), len(rows) - 1)

    def test_bonsai_reference_key(self):
        # fixture-key-message-130 in the ZIP 274 reference's vectors/kat.json.
        k = bytes.fromhex(
            "c5d8ff92b1546b0e2dc0e7fa99bc53761528cfe2c6dbfc91b257680d2ec3e4f99abf5075162bcce1"
        )
        s = bytes.fromhex("c7dafd90b356690c2fc2e5f89bbe5174172acde0")
        self.assertEqual(
            bonsai.public_key(k, s, 0).hex(),
            "c7dafd90b356690c2fc2e5f89bbe5174172acde07a43fca7707acc43382bdc05806b20424cc28f12",
        )
