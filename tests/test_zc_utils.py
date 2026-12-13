"""Shared CompactSize encoder checks, including optimized Python execution."""

import unittest

from zcash_test_vectors.zc_utils import MAX_COMPACT_SIZE, write_compact_size


class CompactSizeTests(unittest.TestCase):
    def test_size_limit(self):
        self.assertEqual(write_compact_size(MAX_COMPACT_SIZE), b"\xfe\x00\x00\x00\x02")
        with self.assertRaises(AssertionError):
            write_compact_size(MAX_COMPACT_SIZE + 1)
        self.assertEqual(
            write_compact_size(MAX_COMPACT_SIZE + 1, allow_u64=True),
            b"\xfe\x01\x00\x00\x02",
        )

    def test_uint64_range(self):
        for allow_u64 in (False, True):
            for value in (-1, 1 << 64):
                with self.subTest(value=value, allow_u64=allow_u64):
                    with self.assertRaises(ValueError):
                        write_compact_size(value, allow_u64=allow_u64)
        self.assertEqual(write_compact_size((1 << 64) - 1, allow_u64=True), b"\xff" * 9)


if __name__ == "__main__":
    unittest.main()
