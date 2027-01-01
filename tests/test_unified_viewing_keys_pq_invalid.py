import unittest

from test_unified_viewing_keys_pq import (
    MAPPING, ORCHARD, P2PKH, P2SH, PQ, Refused, authorized, compact, read_items, require, rows,
)
from zcash_test_vectors.unified_viewing_keys_pq_invalid import invalid_corpus
from zcash_test_vectors.zip_0048_interchange import threshold_body
from zcash_test_vectors.zip_0273 import script_commitment, single_key_receiver


def varint(data):
    value = shift = 0
    while data[0] >= 0x80:
        value, shift, data = value | (data[0] & 0x7F) << shift, shift + 7, data[1:]
    return value | data[0] << shift, data[1:]


def policy(data):
    """(start, key lists) of a Z48P policy. `tests/test_zip_0048_invalid.py` has its rules."""
    start, data = varint(data[12:])
    n, data = varint(data)
    lists = []
    for _ in range(n):
        tag, data = data[0], data[1:]
        if tag:
            data = data[32:]
            for _ in range(7):  # the ZIP number, the path length and the five path elements
                _, data = varint(data)
            data = data[2:]
        count, data = varint(data)
        lists.append([data[k:k + 40] for k in range(0, 40 * count, 40)])
        require(len(data) >= 40 * count, "the policy is a valid Z48P encoding")
        data = data[40 * count:]
    require(not data, "the policy is a valid Z48P encoding")
    return start, lists


HEADER = "the header is a scheme, a script pattern and a minimal compactSize count"


def read_fvk(data, network):
    """(count, start or None if the pattern is unknown, is a threshold pattern)."""
    try:
        count, keys = compact(data[2:])
    except Refused:
        raise Refused(HEADER) from None
    require(1 <= count <= 2**31, "the count is 1 to 2^31")
    require(keys, "the data is not empty")
    if data[:2] == b"\x01\x00":
        require(len(keys) == 40 * count, "a single-key Item has exactly 40 bytes for each entry")
        return count, 0, False
    if data[:2] != b"\x01\x01":
        return count, None, False
    require(keys[:8] == b"Z48P\x01\x00\x00\x00", "the policy is a valid Z48P encoding")
    require(keys[8] == ("mainnet", "testnet").index(network), "the policy has the network of the UFVK")
    require(keys[9] == 0, "the policy has format 0")
    require(keys[10] == data[0], "the policy has the scheme of the Item")
    start, lists = policy(keys)
    require(count == min(map(len, lists)), "the count is the length of the shortest cosigner list")
    return count, start, True


def read_mapping(data, count):
    require(len(data) % 8 == 0, "each record is 8 bytes")
    numbers = [int.from_bytes(data[n:n + 4], "little") for n in range(0, len(data), 4)]
    mapping = list(zip(numbers[::2], numbers[1::2]))
    require(all(a[0] < b[0] for a, b in zip(mapping, mapping[1:])), "j is strictly increasing")
    require(len({i for _, i in mapping}) == len(mapping), "an entry is used once")
    require(all(i < count for _, i in mapping), "i is less than the count")
    require(all(j < 2**31 for j, _ in mapping), "j is less than 2^31")
    return mapping


def read(encoding, network):
    """The (j, i) records of a viewing key, after every check of ZIP 316 on its PQ Items."""
    items, incoming, revision = read_items(encoding, network)
    require(revision == 2 or PQ not in items, "a PQ Item is not permitted in Revision 0")
    require(revision == 2 or MAPPING not in items, "the mapping is not permitted in Revision 0")
    require(PQ in items or MAPPING not in items, "the mapping is permitted only with a PQ Item")
    require(not {P2PKH, P2SH} <= set(items),
            "a PQ Item is not permitted with both legacy transparent Items")

    if incoming:
        length = len(items[PQ])
        require(length and length % 33 == 0, "a PQ IVK is one or more entries of 33 bytes")
        count, start, threshold = length // 33, None, False
    else:
        count, start, threshold = read_fvk(items[PQ], network)
    require(not threshold or ORCHARD not in items, "Orchard is not permitted beside ZIP 48 receivers")
    if MAPPING in items:
        mapping = read_mapping(items[MAPPING], count)
    else:
        require(not {P2PKH, P2SH} & set(items),
                "the mapping is present beside a legacy transparent Item")
        require(not start, "the mapping is present when the start of the policy is not 0")
        mapping = authorized(items, incoming)
    if start is not None:
        require(all(j == 0 for j, _ in mapping), "no address may be issued at an index other than 0")
        require(not threshold or all(j == start + i for j, i in mapping),
                "j is the start of the policy plus i")
    if incoming:
        receivers = [items[PQ][33 * i:33 * i + 33] for _, i in mapping]
        require(len(set(receivers)) == len(receivers), "on import, a receiver has one index")
    return mapping


class PqViewingKeyInvalidTest(unittest.TestCase):
    def test_generator_matches_checked_in_corpus(self):
        self.assertEqual(invalid_corpus(), rows("unified_viewing_keys_pq_invalid"))

    def test_rows_differ_from_each_other(self):
        invalid = rows("unified_viewing_keys_pq_invalid")
        self.assertEqual(len({(row["kind"], row["name"]) for row in invalid}), len(invalid))
        self.assertEqual(len({row["encoding"] for row in invalid}), len(invalid))

    def test_each_row_is_refused_for_its_rule(self):
        for row in rows("unified_viewing_keys_pq_invalid"):
            with self.subTest(kind=row["kind"], name=row["name"]):
                with self.assertRaises(Refused) as refused:
                    read(row["encoding"], row["network"])
                self.assertEqual(str(refused.exception), row["rule"])

    def test_valid_rows_are_read(self):
        for row in rows("unified_viewing_keys_pq"):
            records = list(zip(row["authorized_indices"], row["authorized_entries"]))
            for column in ("ufvk", "uivk"):
                if row[column]:
                    with self.subTest(name=row["name"], column=column):
                        self.assertEqual(read(row[column], row["network"]), records)

    def test_pq_ivk_follows_from_pq_fvk(self):
        for row in rows("unified_viewing_keys_pq"):
            fvk = bytes.fromhex(row["pq_fvk"])
            if fvk and row["pq_ivk"]:
                with self.subTest(name=row["name"]):
                    if fvk[1] == 0:
                        receivers = [single_key_receiver(fvk[n:n + 40]) for n in range(3, len(fvk), 40)]
                    else:
                        receivers = [b"\x01" + script_commitment(threshold_body(keys, fvk[14]))
                                     for keys in zip(*policy(fvk[3:])[1])]
                    self.assertEqual(b"".join(receivers).hex(), row["pq_ivk"])
