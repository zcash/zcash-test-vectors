import json
import unittest
from pathlib import Path

from zcash_test_vectors.bech32m import Encoding, bech32_decode, convertbits
from zcash_test_vectors.f4jumble import f4jumble_inv
from zcash_test_vectors.unified_viewing_keys_pq import corpus

ROOT = Path(__file__).resolve().parents[1]
P2PKH, P2SH, SAPLING, ORCHARD, PQ, MAPPING = 0, 1, 2, 3, 4, 0xE2
HRPS = {"uvf": ("mainnet", 0, 2), "uvi": ("mainnet", 1, 2),
        "uvftest": ("testnet", 0, 2), "uvitest": ("testnet", 1, 2),
        "uviewtest": ("testnet", 0, 0), "uivktest": ("testnet", 1, 0)}


def rows(name):
    data = json.loads((ROOT / f"test-vectors/json/{name}.json").read_text())
    columns = data[1][0].split(", ")
    return [dict(zip(columns, row)) for row in data[2:]]


class Refused(Exception):
    pass


def require(condition, rule):
    if not condition:
        raise Refused(rule)


def compact(data):
    width = {0xFD: 2, 0xFE: 4, 0xFF: 8}.get(data[0], 0) if data else 0
    require(len(data) > width, "truncated compactSize")
    value = int.from_bytes(data[1:1 + width], "little") if width else data[0]
    require(value >= {0: 0, 2: 0xFD, 4: 2**16, 8: 2**32}[width], "non-minimal compactSize")
    return value, data[1 + width:]


def read_items(encoding, network):
    """({typecode: value}, incoming, revision) of a viewing key, as ZIP 316 describes them.

    Only the Bech32m and F4Jumble steps use code of this package.
    """
    hrp, data, checksum = bech32_decode(encoding)
    require(checksum == Encoding.BECH32M, "Bech32m")
    require(hrp in HRPS and HRPS[hrp][0] == network, "network of the reader")
    _, incoming, revision = HRPS[hrp]
    data = f4jumble_inv(bytes(convertbits(data, 5, 8, False)))
    require(data[-16:] == hrp.encode().ljust(16, b"\0"), "padding")
    data, items = data[:-16], {}
    while data:
        typecode, data = compact(data)
        length, data = compact(data)
        require(length <= len(data), "truncated Item")
        require(typecode > max(items, default=-1), "Items in order of typecode")
        items[typecode], data = data[:length], data[length:]
    require(set(items) <= {P2PKH, P2SH, SAPLING, ORCHARD, PQ, MAPPING}, "typecode of these vectors")
    return items, incoming, revision


def authorized(items, incoming):
    """The (j, i) records that let the holder of a valid key issue an address."""
    if MAPPING in items:
        numbers = [int.from_bytes(items[MAPPING][n:n + 4], "little")
                   for n in range(0, len(items[MAPPING]), 4)]
        return list(zip(numbers[::2], numbers[1::2]))
    count = len(items[PQ]) // 33 if incoming else compact(items[PQ][2:])[0]
    return [(j, j) for j in range(count)]


class PqViewingKeyTest(unittest.TestCase):
    def test_generator_matches_checked_in_corpus(self):
        generated = [{key: value.hex() if isinstance(value, bytes) else value
                      for key, value in row.items()} for row in corpus()]
        self.assertEqual(generated, rows("unified_viewing_keys_pq"))

    def test_rows_are_read(self):
        table, counts, words = rows("unified_viewing_keys_pq"), [], ("P2PKH", "P2SH", "Sapling", "Orchard")
        self.assertIn([2**31 - 1], [row["authorized_indices"] for row in table])
        for row in table:
            with self.subTest(name=row["name"]):
                self.assertEqual(len(row["authorized_indices"]), len(row["authorized_entries"]))
                records = list(zip(row["authorized_indices"], row["authorized_entries"]))
                expected = bytes.fromhex(row["mapping"]) if row["has_mapping"] else None
                self.assertEqual("monitoring only" in row["name"], expected == b"")
                legacy = {typecode for typecode, word in enumerate(words) if word in row["name"]}
                counts += [compact(bytes.fromhex(row["pq_fvk"])[2:])[0]] if row["pq_fvk"] else []
                self.assertTrue(row["ufvk"] or row["uivk"])
                for column, pq in (("ufvk", "pq_fvk"), ("uivk", "pq_ivk")):
                    self.assertEqual(bool(row[column]), bool(row[pq]))
                    if row[column]:
                        items, incoming, revision = read_items(row[column], row["network"])
                        self.assertEqual((incoming, revision), (int(column == "uivk"), 2))
                        self.assertEqual(items[PQ].hex(), row[pq])
                        self.assertEqual(items.get(MAPPING), expected)
                        self.assertEqual(authorized(items, incoming), records)
                        self.assertEqual(set(items) - {PQ, MAPPING}, legacy)
        self.assertEqual((len(table), sorted(counts)[-2:]), (26, [253, 2**31]))

    def test_receivers_of_other_sources(self):
        # Under the two known script patterns, only index 0 may be authorized. Other corpora hold child 0.
        child_0 = {(key["network"], key["receiver"]) for key in rows("zip_0333")
                   if (key["account"], key["index"], key["mode"]) == (0, 0, 0)}
        child_0 |= {(policy["network"], "01" + policy["commitments"][0])
                    for policy in rows("zip_0048_policy") if policy["start"] == 0}
        table = [row for row in rows("unified_viewing_keys_pq") if "Decoder" not in row["name"]]
        for row in table:
            for j, i in zip(row["authorized_indices"], row["authorized_entries"]):
                receiver = row["network"], row["pq_ivk"][66 * i:66 * i + 66]
                self.assertEqual((j, receiver in child_0), (0, True), row["name"])
        # ZIP 316 prints these two in "Example of PQ IVK derivation".
        self.assertEqual([row["pq_ivk"] for row in table if row["name"].startswith("ZIP 48")], [
            "01c28458ae25ccf2396aa9561e4c9d90a14944ada2d964ce761f5497c51c144a60",
            "0187a47f165b3028c1134f11ecf67c3746c32abfd2608f4e52f89f9ac7b164dd7a"])

    def test_related_rows(self):
        # The names of these rows say how they relate to each other.
        table = [row for row in rows("unified_viewing_keys_pq") if row["name"].startswith("2-of-3")]
        plain, disclosed, shorter, three, last_two, reordered, sapling, p2sh = table
        a, b, c = (three["pq_ivk"][n:n + 66] for n in (0, 66, 132))
        self.assertEqual(len({row["pq_fvk"] for row in (plain, disclosed, shorter)}), 3)
        self.assertEqual({row["uivk"] for row in (disclosed, shorter)}, {plain["uivk"]})
        self.assertEqual([row["pq_ivk"] for row in (plain, last_two, reordered)], [a, b + c, c + a + b])
        self.assertEqual(sapling["pq_fvk"], p2sh["pq_fvk"])
