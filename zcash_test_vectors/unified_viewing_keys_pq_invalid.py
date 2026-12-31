"""UFVKs and UIVKs that break a rule on PQ Viewing Key Items or PQ Index Mapping Metadata.

Most PQ keys here are placeholder bytes. Each vector breaks one rule on purpose, and `rule`
names it; a few necessarily break a related rule too. The rules are those of ZIP 316 at
zcash/zips bf9cffbe27eabd35c03b4531d01780c9ec398d71.
`network` is the network of the reader. A reader must refuse the whole viewing key.
The last vector breaks a rule on import: a decoder alone can accept it.

The scheme 2 rows use a scheme that no ZIP defines yet. In these rows only the rule on
the header or on the mapping can be the reason to refuse, not the rule on child 0.
"""

from .bech32m import Encoding, bech32_encode, convertbits
from .f4jumble import f4jumble
from .output import render_args, render_tv
from .unified_encoding import padding, tlv
from .unified_viewing_keys_pq import (
    PQ_INDEX_MAPPING_ITEM, PQ_ITEM, SINGLE_KEY, THRESHOLD, UFVK_HRP, UIVK_HRP,
    index_mapping, other_items, pq_fvk,
)
from .zip_0048_interchange import SEEDS, STR, encode_policy
from .zip_0273 import single_key_receiver


def invalid_corpus():
    keys = [bytes([n]) * 40 for n in range(1, 7)]
    receivers = [single_key_receiver(key) for key in keys[:3]]
    unknown = [b"\x02" + r[1:] for r in receivers]
    p2pkh, p2sh, sapling, orchard = other_items("testnet")
    vectors = []

    def add(kind, name, items, rule, network="testnet", hrp=None):
        hrp = hrp or {"UFVK": UFVK_HRP, "UIVK": UIVK_HRP}[kind][network]
        # `encode_unified` refuses P2PKH beside P2SH.
        data = b"".join(tlv(typecode, value) for typecode, value in sorted(items)) + padding(hrp)
        encoding = bech32_encode(hrp, convertbits(f4jumble(data), 8, 5), Encoding.BECH32M)
        vectors.append({"kind": kind, "name": name, "network": network, "rule": rule,
                        "encoding": encoding})

    def full(name, fvk, rule, mapping=None, beside=(), **kwargs):
        item = [] if mapping is None else [(PQ_INDEX_MAPPING_ITEM, mapping)]
        add("UFVK", name, [(PQ_ITEM, fvk)] + item + list(beside), rule, **kwargs)

    def incoming(name, ivk, rule, mapping=None, beside=(), **kwargs):
        item = [] if mapping is None else [(PQ_INDEX_MAPPING_ITEM, mapping)]
        add("UIVK", name, [(PQ_ITEM, ivk)] + item + list(beside), rule, **kwargs)

    def policy(start, count, network="testnet"):
        lists = [(None, keys[:count]), (None, keys[3:3 + count])]
        return encode_policy(network, 1, start, lists)

    one, two = pq_fvk(SINGLE_KEY, 1, keys[0]), pq_fvk(SINGLE_KEY, 2, keys[0] + keys[1])
    none, zero = b"", index_mapping([(0, 0)])

    header = "the header is a scheme, a script pattern and a minimal compactSize count"
    count = "the count is 1 to 2^31"
    full("empty PQ Item, beside Sapling", b"", header, None, [sapling[:2]])
    full("header with no count, beside Sapling", one[:2], header, None, [sapling[:2]])
    full("count cut short, beside Sapling", b"\x01\x00\xfd\x01", header, None, [sapling[:2]])
    full("non-minimal count (fd 01 00)", one[:2] + b"\xfd\x01\x00" + keys[0], header)
    full("scheme 2, non-minimal count (fd 01 00)", b"\x02\x00\xfd\x01\x00" + keys[0], header)
    full("scheme 2, count 0", pq_fvk(0, 0, keys[0], 2), count, none)
    full("scheme 2, count 2^31 + 1", pq_fvk(0, 2**31 + 1, keys[0], 2), count, none)
    full("scheme 2, no data after the count, beside Sapling", pq_fvk(0, 1, b"", 2),
         "the data is not empty", None, [sapling[:2]])

    length = "a single-key Item has exactly 40 bytes for each entry"
    full("single key, one byte short", one[:-1], length)
    full("single key, one byte long", one + b"\x00", length)
    full("single key, two keys and count 1", pq_fvk(SINGLE_KEY, 1, keys[0] + keys[1]), length)
    full("single key, one key and count 2", pq_fvk(SINGLE_KEY, 2, keys[0]), length, zero)
    full("single key, one key and count 2^31", pq_fvk(SINGLE_KEY, 2**31, keys[0]), length, zero)

    shortest = "the count is the length of the shortest cosigner list"
    full("ZIP 48 policy with one key a list, count 2", pq_fvk(THRESHOLD, 2, policy(0, 1)), shortest, zero)
    full("ZIP 48 policy with two keys a list, count 1", pq_fvk(THRESHOLD, 1, policy(0, 2)), shortest)
    full("Mainnet ZIP 48 policy in a Testnet UFVK", pq_fvk(THRESHOLD, 1, policy(0, 1, "mainnet")),
         "the policy has the network of the UFVK")
    full("Testnet ZIP 48 policy in a Mainnet UFVK", pq_fvk(THRESHOLD, 1, policy(0, 1)),
         "the policy has the network of the UFVK", network="mainnet")
    bad = policy(0, 1)
    full("ZIP 48 policy with format 1", pq_fvk(THRESHOLD, 1, bad[:9] + b"\x01" + bad[10:]),
         "the policy has format 0")
    full("ZIP 48 policy with scheme 2 in a scheme 1 Item",
         pq_fvk(THRESHOLD, 1, bad[:10] + b"\x02" + bad[11:]), "the policy has the scheme of the Item")
    for name, data in (
        ("with another magic", b"Z48Q" + bad[4:]),
        ("with version 2", bad[:4] + b"\x02" + bad[5:]),
        ("one byte short", bad[:-1]),
        ("with a byte after it", bad + b"\x00"),
    ):
        full("ZIP 48 policy " + name, pq_fvk(THRESHOLD, 1, data), "the policy is a valid Z48P encoding")

    child = "no address may be issued at an index other than 0"
    policy_two = pq_fvk(THRESHOLD, 2, policy(0, 2))
    full("two single keys, no mapping", two, child)
    full("two single keys, mapping (1, 1)", two, child, index_mapping([(1, 1)]))
    full("ZIP 48, two entries, no mapping", policy_two, child)
    full("ZIP 48, two entries, mapping (1, 1)", policy_two, child, index_mapping([(1, 1)]))
    full("ZIP 48, mapping (0, 1)", policy_two, "j is the start of the policy plus i",
         index_mapping([(0, 1)]))
    full("ZIP 48 from child 1, mapping (0, 0)", pq_fvk(THRESHOLD, 1, policy(1, 1)),
         "j is the start of the policy plus i", zero)
    full("ZIP 48 from child 1, no mapping", pq_fvk(THRESHOLD, 1, policy(1, 1)),
         "the mapping is present when the start of the policy is not 0")

    beside = "the mapping is present beside a legacy transparent Item"
    both = "a PQ Item is not permitted with both legacy transparent Items"
    for name, items, mapping, rule in (
        ("P2PKH, no mapping", [p2pkh], None, beside),
        ("P2SH, no mapping", [p2sh], None, beside),
        ("P2PKH and P2SH", [p2pkh, p2sh], zero, both),
    ):
        full("single key beside " + name, one, rule, mapping, [item[:2] for item in items])
        incoming("single key beside " + name, receivers[0], rule, mapping, [item[::2] for item in items])
    full("ZIP 48 beside Orchard", pq_fvk(THRESHOLD, 1, bad), "Orchard is not permitted beside ZIP 48 receivers",
         None, [orchard[:2]])
    revision = "a PQ Item is not permitted in Revision 0"
    full("PQ Item in Revision 0", one, revision, None, [sapling[:2]], hrp="uviewtest")
    incoming("PQ Item in Revision 0", receivers[0], revision, None, [sapling[::2]],
             hrp="uivktest")
    for kind, hrp, item in (("UFVK", "uviewtest", sapling[:2]), ("UIVK", "uivktest", sapling[::2])):
        add(kind, "mapping in Revision 0", [item, (PQ_INDEX_MAPPING_ITEM, none)],
            "the mapping is not permitted in Revision 0", hrp=hrp)
    alone = "the mapping is permitted only with a PQ Item"
    add("UFVK", "mapping with no PQ Item", [sapling[:2], (PQ_INDEX_MAPPING_ITEM, none)], alone)
    add("UIVK", "mapping with no PQ Item", [sapling[::2], (PQ_INDEX_MAPPING_ITEM, none)], alone)

    entries = "a PQ IVK is one or more entries of 33 bytes"
    incoming("empty PQ Item, beside Sapling", b"", entries, None, [sapling[::2]])
    incoming("one entry, one byte short", receivers[0][:-1], entries)
    incoming("one entry, one byte long", receivers[0] + b"\x00", entries)

    three, order = pq_fvk(0, 3, keys[0], 2), "j is strictly increasing"
    for name, mapping, rule in (
        ("mapping of 7 bytes", zero[:7], "each record is 8 bytes"),
        ("mapping of 9 bytes", zero + b"\x00", "each record is 8 bytes"),
        ("mapping (1, 1), (0, 0)", index_mapping([(1, 1), (0, 0)]), order),
        ("mapping (0, 0), (0, 1)", index_mapping([(0, 0), (0, 1)]), order),
        ("mapping (0, 1), (1, 1)", index_mapping([(0, 1), (1, 1)]), "an entry is used once"),
        ("mapping (0, 3)", index_mapping([(0, 3)]), "i is less than the count"),
        ("mapping (0, 2^32 - 1)", index_mapping([(0, 2**32 - 1)]), "i is less than the count"),
        ("mapping (2^31, 0)", index_mapping([(2**31, 0)]), "j is less than 2^31"),
    ):
        full("scheme 2, three entries, " + name, three, rule, mapping)
        incoming("scheme 2, three entries, " + name, b"".join(unknown), rule, mapping)
    incoming("scheme 2, the same receiver at indices 0 and 1", unknown[0] * 2,
             "on import, a receiver has one index")
    return vectors


def main():
    render_tv(render_args(), "zcash_test_vectors/unified_viewing_keys_pq_invalid", (
        ("kind", STR), ("name", STR), ("network", STR), ("rule", STR), ("encoding", STR),
    ), invalid_corpus())
