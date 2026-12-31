import json
import unittest
from pathlib import Path

from zcash_test_vectors.zip_0048_invalid import invalid_corpus

ROOT = Path(__file__).resolve().parents[1]


def rows(name):
    data = json.loads((ROOT / f"test-vectors/json/{name}.json").read_text())
    columns = data[1][0].split(", ")
    return [dict(zip(columns, row)) for row in data[2:]]


class Refused(Exception):
    pass


def require(condition, rule):
    if not condition:
        raise Refused(rule)


class Reader:
    """Reads Z48B and Z48P as ZIP 48 describes them. It shares no code with the encoders."""

    def __init__(self, data, network):
        self.data, self.own_network = data, network

    def take(self, count, rule="truncated field"):
        require(count <= len(self.data), rule)
        taken, self.data = self.data[:count], self.data[count:]
        return taken

    def varint(self, bits):
        value = shift = 0
        byte = 0x80
        while byte >= 0x80:
            byte = self.take(1)[0]
            value |= (byte & 0x7F) << shift
            shift += 7
            require(value < 2**bits, "invalid varint")
        require(byte != 0 or shift == 7, "non-minimal varint")
        return value

    def header(self, magic):
        require(self.take(8) == magic + (1).to_bytes(4, "little"), "incorrect header")
        self.network, output_format, scheme = self.take(3)
        require(self.network in (0, 1), "network byte is 0 or 1")
        require(output_format == 0, "unsupported format")
        require(scheme == 1, "unsupported scheme")

    def read_start(self):
        self.start = self.varint(32)
        require(self.start < 2**31, "start at or above 2^31")

    def origin(self):
        tag = self.take(1)[0]
        require(tag in (0, 1), "invalid option tag")
        if tag == 0:
            return None
        fingerprint = self.take(32)
        require(self.varint(32) == 48, "origin ZIP number is 48")
        require(self.varint(64) == 5, "path has exactly five elements")
        coin_type, account, script_type, change, child = [self.varint(32) for _ in range(5)]
        require(max(coin_type, account, script_type, change, child) < 2**31,
                "elements carry no hardening bit")
        expected, name = ((133, "Mainnet"), (1, "Testnet"))[self.network]
        require(coin_type == expected, f"coin type is {expected} for {name}")
        require(script_type == 133273, "third path element is 133273")
        require(change == 0, "fourth path element is 0")
        require(child == self.start, "origin last path element differs from start")
        scheme, mode = self.take(2)
        require(scheme == 1, "origin scheme differs from the enclosing scheme")
        require(mode in (0, 1), "mode is 0 or 1")
        return fingerprint.hex(), account, mode

    def key_list(self):
        origin, count = self.origin(), self.varint(64)
        require(count >= 1, "count at least 1")
        require(count <= 2**31 - self.start, "count above 2^31 - start")
        keys = self.take(40 * count, "fewer than 40 * count bytes remain").hex()
        return origin, [keys[i:i + 80] for i in range(0, len(keys), 80)]

    def batch(self):
        self.header(b"Z48B")
        self.read_start()
        entry = self.key_list()
        require(not self.data, "trailing bytes")
        return entry

    def wallet_batch(self):
        _, keys = self.batch()
        require(self.network == self.own_network, "network different from its own")
        require(len(set(keys)) == len(keys), "public key repeated in the batch")

    def policy(self):
        self.header(b"Z48P")
        require(self.network == self.own_network, "network different from its own")
        self.threshold = self.take(1)[0]
        self.read_start()
        n = self.varint(64)
        require(2 <= n <= 20, "2 <= n <= 20")
        require(1 <= self.threshold <= n, "1 <= k <= n")
        entries = [self.key_list() for _ in range(n)]
        require(not self.data, "trailing bytes")
        origins = [origin for origin, _ in entries if origin]
        require(len(set(origins)) == len(origins), "duplicate disclosed origins")
        keys = [key for _, keys in entries for key in keys]
        require(len(set(keys)) == len(keys), "public key repeated anywhere in the policy")
        return entries


def reader(row):
    return Reader(bytes.fromhex(row["encoding"]), 0 if row["network"] == "mainnet" else 1)


class Zip48InvalidTest(unittest.TestCase):
    def test_generator_matches_checked_in_corpus(self):
        generated = [dict(row, encoding=row["encoding"].hex()) for row in invalid_corpus()]
        self.assertEqual(generated, rows("zip_0048_invalid"))

    def test_rows_differ_from_each_other(self):
        invalid = rows("zip_0048_invalid")
        self.assertEqual(len({(row["kind"], row["name"]) for row in invalid}), len(invalid))
        self.assertEqual(
            len({(row["kind"], row["network"], row["encoding"]) for row in invalid}), len(invalid))

    def test_each_row_is_refused_for_its_rule(self):
        for row in rows("zip_0048_invalid"):
            with self.subTest(kind=row["kind"], name=row["name"]):
                decode = Reader.batch if row["kind"] == "Z48B" else Reader.policy
                if row["stage"] == "wallet":
                    decode(reader(row))
                    decode = Reader.wallet_batch
                with self.assertRaises(Refused) as refused:
                    decode(reader(row))
                self.assertEqual(str(refused.exception), row["rule"])

    def test_valid_batches_are_read(self):
        for row in rows("zip_0048_key_batch"):
            with self.subTest(name=row["name"]):
                origin = row["seed_fingerprint"], row["account"], row["mode"]
                source = reader(row)
                self.assertEqual(
                    source.batch(), (origin if row["has_origin"] else None, row["keys"]))
                self.assertEqual(source.start, row["start"])
                reader(row).wallet_batch()

    def test_valid_policies_are_read(self):
        for row in rows("zip_0048_policy"):
            with self.subTest(name=row["name"]):
                source = reader(row)
                entries = source.policy()
                self.assertEqual((source.threshold, source.start), (row["threshold"], row["start"]))
                self.assertEqual(["".join(keys) for _, keys in entries], row["keys"])
                origins = zip(
                    row["seed_fingerprints"], row["accounts"], bytes.fromhex(row["modes"]))
                self.assertEqual(
                    [origin for origin, _ in entries],
                    [o if shown else None for o, shown in zip(origins, row["disclosed"])])


if __name__ == "__main__":
    unittest.main()
