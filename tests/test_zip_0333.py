import hashlib
import unittest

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
