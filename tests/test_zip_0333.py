import hashlib
import unittest

from zcash_test_vectors.zip_0333 import derive_cryptovalue


CONTEXT = b"test-only context"
SEED = bytes(range(32))


def independent_cryptovalue(seed, network_coin_type, account, index, mode):
    """Direct ZIP 32 hash transcript, without RegisteredKey or CKDh."""
    ikm = bytes([len(CONTEXT)]) + CONTEXT + bytes([len(seed)]) + seed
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
                actual = derive_cryptovalue(
                    CONTEXT, SEED, "testnet", account, 0, index, 1, mode
                )
                self.assertEqual(actual, independent_cryptovalue(SEED, 1, account, index, mode))
                self.assertEqual(
                    actual,
                    derive_cryptovalue(CONTEXT, SEED, "regtest", account, 0, index, 1, mode),
                )
                self.assertEqual(len(actual), 64)
                outputs.add(actual)
        self.assertEqual(len(outputs), 4)
        self.assertNotEqual(
            derive_cryptovalue(CONTEXT, SEED, "testnet", 0, 0, 0, 1, 0),
            derive_cryptovalue(b"another test context", SEED, "testnet", 0, 0, 0, 1, 0),
        )

    def test_current_restrictions(self):
        args = (CONTEXT, SEED, "testnet", 0, 0, 0, 1, 0)
        for position, bad_values in (
            (0, (None, "context", bytes(253))),
            (1, (b"", bytes(31), bytes(253), None)),
            (2, ("mainnet", "unknown")),
            (3, (-1, 2**31, True)),
            (4, (1, -1, True)),
            (5, (-1, 2**31, True)),
            (6, (0, 2, True)),
            (7, (-1, 2, True)),
        ):
            for value in bad_values:
                with self.subTest(position=position, value=value):
                    changed = list(args)
                    changed[position] = value
                    with self.assertRaises(ValueError):
                        derive_cryptovalue(*changed)
