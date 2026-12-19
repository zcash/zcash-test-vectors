import hashlib
import unittest

from zcash_test_vectors.zip_0273 import (
    script_commitment,
    single_key_body,
    single_key_receiver,
)


class SingleKeyReceiverTest(unittest.TestCase):
    def test_body_and_receiver(self):
        public_key = bytes(range(40))
        body = bytes.fromhex("28") + public_key + bytes.fromhex("ba")
        expected = hashlib.blake2b(
            body, digest_size=32, person=b"ZcashIP273Script"
        ).digest()
        self.assertEqual(
            expected.hex(),
            "3cea50b8b137ec0f57e8c964e84ed961313d5a4ffe0b1b2c74c7538800b364b8",
        )
        self.assertEqual(single_key_body(public_key), body)
        self.assertEqual(script_commitment(body), expected)
        self.assertEqual(single_key_receiver(public_key), bytes([1]) + expected)
        self.assertEqual(len(single_key_receiver(public_key)), 33)

    def test_validation_and_domain_separation(self):
        for public_key in (b"", bytes(39), bytes(41), bytearray(40)):
            with self.subTest(public_key=public_key), self.assertRaises(ValueError):
                single_key_body(public_key)
        body = single_key_body(bytes(range(40)))
        self.assertNotEqual(
            script_commitment(body),
            hashlib.blake2b(body, digest_size=32).digest(),
        )
        self.assertNotEqual(
            script_commitment(body),
            script_commitment(body[:-1] + b"\x51"),
        )
