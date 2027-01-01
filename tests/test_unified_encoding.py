import unittest

from zcash_test_vectors.unified_encoding import decode_unified, encode_unified


class UnifiedEncodingTests(unittest.TestCase):
    def test_empty_item_is_kept(self):
        # An empty PQ Index Mapping Item (0xE2) and an absent one do not mean the same thing.
        items = [(0x04, b"\x01" * 33), (0xE2, b"")]
        decoded = decode_unified(encode_unified(items, "uvi"), "uvi", {})
        self.assertEqual(decoded["unknown"], items)
        self.assertEqual(encode_unified(items[:1] + [(0xE2, None)], "uvi"), encode_unified(items[:1], "uvi"))
        items = [(0x04, b""), (0xE2, bytes(40))]  # no other non-metadata Item
        self.assertEqual(decode_unified(encode_unified(items, "uvi"), "uvi", {})["unknown"], items)
