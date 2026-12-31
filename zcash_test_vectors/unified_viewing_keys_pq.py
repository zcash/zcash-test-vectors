"""ZIP 316 PQ Viewing Key Items (0x04) and PQ Index Mapping Metadata (0xE2).

Follows ZIP 316 at zcash/zips bf9cffbe27eabd35c03b4531d01780c9ec398d71.

`ufvk` is empty in a row that has only a UIVK. `uivk` is empty when a consumer cannot
derive it, because it does not know the scheme or the script pattern. `has_mapping`
tells an absent mapping from an empty one. `authorized_indices[n]` is a diversifier
index at which the holder may issue an address with the receiver at position
`authorized_entries[n]` of `pq_ivk`. The holder must watch every receiver in `pq_ivk`.

"Monitoring only" rows have an empty mapping: they give no authority to issue an address.
"Decoder" rows use a scheme or a script pattern that no ZIP defines yet. A decoder must
accept them; a producer must not write them today.

ZIP 316 has no prefix for Regtest, so there is no Regtest row. This is test data only:
the rows share accounts and keys, and a valid row is not permission to use an address.
"""

from . import bonsai, viewing_key_derivation as vk
from .hd_common import ADDRESS_CONSTANTS, hardened
from .orchard.key_components import ExtendedSpendingKey as OrchardSpendingKey
from .output import render_args, render_tv
from .sapling import zip32 as sapling_zip32
from .transparent import bip_0032
from .unified_encoding import ORCHARD_ITEM, P2PKH_ITEM, P2SH_ITEM, SAPLING_ITEM, encode_unified
from .unified_viewing_keys_r2 import derive_p2sh_ivk, encode_p2sh_fvk
from .zc_utils import write_compact_size
from .zip_0048_interchange import (
    BYTES, SEEDS, STR, derived_keys, encode_policy, seed_fingerprint, threshold_body,
)
from .zip_0273 import script_commitment, single_key_receiver
from .zip_0333 import derive_cryptovalue

PQ_ITEM, PQ_INDEX_MAPPING_ITEM = 0x04, 0xE2
SINGLE_KEY, THRESHOLD = 0, 1
UFVK_HRP = {"mainnet": "uvf", "testnet": "uvftest"}
UIVK_HRP = {"mainnet": "uvi", "testnet": "uvitest"}


def single_keys(network, children):
    """Bonsai public keys of account 0 of the first seed, in the order of `children`."""
    c = [derive_cryptovalue(SEEDS[0], network, 0, 0, child, 1, 0) for child in children]
    return [bonsai.public_key(x[:40], x[40:60], 0) for x in c]


def pq_fvk(pattern, count, data, scheme=1):
    return bytes([scheme, pattern]) + write_compact_size(count, allow_u64=True) + data


def index_mapping(records):
    return b"".join(j.to_bytes(4, "little") + i.to_bytes(4, "little") for j, i in records)


def threshold_receivers(threshold, lists):
    # `zip` stops at the shortest list: later keys are kept in the policy but give no receiver.
    return [b"\x01" + script_commitment(threshold_body(row, threshold)) for row in zip(*lists)]


def other_items(network):
    """P2PKH, P2SH (2-of-2), Sapling and Orchard Items, as (typecode, FVK, IVK)."""
    coin_type = hardened(ADDRESS_CONSTANTS[network]["coin_type"])

    def coin_key(kind, seed, purpose):
        return kind.master(seed).child(hardened(purpose)).child(coin_type)

    single = coin_key(bip_0032.ExtendedSecretKey, SEEDS[0], 44).child(hardened(0)).public_key()
    signers = [coin_key(bip_0032.ExtendedSecretKey, seed, 48).child(hardened(0))
               .child(hardened(133000)).public_key() for seed in SEEDS[:2]]
    template, keys = "sh(sortedmulti(2,@0/**,@1/**))", sorted(
        (key.chaincode, key.pubkey_bytes()) for key in signers)
    sapling = coin_key(sapling_zip32.ExtendedSpendingKey, SEEDS[0], 32)
    orchard = coin_key(OrchardSpendingKey, SEEDS[0], 32)
    return (
        (P2PKH_ITEM, single.key_bytes(), single.child(0).key_bytes()),
        (P2SH_ITEM, encode_p2sh_fvk(template, keys), derive_p2sh_ivk(template, keys)[2]),
        (SAPLING_ITEM, vk.derive_sapling_fvk(sapling, 0)[0], vk.derive_sapling_ivk(sapling, 0)[0]),
        (ORCHARD_ITEM, vk.derive_orchard_fvk(orchard, 0)[0], vk.derive_orchard_ivk(orchard, 0)[0]),
    )


def corpus():
    vectors = []

    def add(name, network, fvk, ivk, mapping=None, beside=()):
        """`mapping` is a list of (j, i) records, or None when the Item is absent."""
        authorized = [(j, j) for j in range(len(ivk) // 33)] if mapping is None else mapping
        item = [] if mapping is None else [(PQ_INDEX_MAPPING_ITEM, index_mapping(mapping))]

        def encode(value, hrps, column):
            items = [(PQ_ITEM, value)] + item + [(other[0], other[column]) for other in beside]
            return encode_unified(items, hrps[network]) if value else ""
        vectors.append({
            "name": name, "network": network, "pq_fvk": fvk, "has_mapping": mapping is not None,
            "mapping": index_mapping(mapping or []), "ufvk": encode(fvk, UFVK_HRP, 1),
            "pq_ivk": ivk, "uivk": encode(ivk, UIVK_HRP, 2),
            "authorized_indices": [j for j, _ in authorized], "authorized_entries": [i for _, i in authorized],
        })

    def single(name, network, children, mapping=None, beside=()):
        keys = single_keys(network, children)
        add(name, network, pq_fvk(SINGLE_KEY, len(keys), b"".join(keys)),
            b"".join(map(single_key_receiver, keys)), mapping, beside)

    def policy(name, network, threshold, start, cosigners, lists, mapping=None, beside=()):
        receivers = threshold_receivers(threshold, lists)
        data = encode_policy(network, threshold, start, list(zip(cosigners, lists)))
        add(name, network, pq_fvk(THRESHOLD, len(receivers), data), b"".join(receivers), mapping, beside)

    p2pkh, p2sh, *shielded = other_items("mainnet")
    single("single key, Mainnet", "mainnet", [0])
    single("single key, Testnet", "testnet", [0])
    single("single key, children 0 and 1", "testnet", [0, 1], [(0, 0)])
    single("single key, children 0 and 1, monitoring only", "testnet", [0, 1], [])
    single("single key, children 1, 0 and 2: the mapping selects the middle entry", "testnet",
           [1, 0, 2], [(0, 1)])
    single("single key beside P2SH", "mainnet", [0], [(0, 0)], (p2sh,))
    single("single key beside P2SH, monitoring only", "mainnet", [0], [], (p2sh,))
    single("single key beside Orchard", "mainnet", [0], None, shielded[1:])
    single("single key beside P2PKH, Sapling and Orchard", "mainnet", [0], [(0, 0)], (p2pkh, *shielded))

    # The placeholder keys of ZIP 48. ZIP 316 prints the PQ Item of each UIVK.
    signers = [(b"\x07" * 32, 3, 0), (b"\x06" * 32, 3, 1)]
    policy("ZIP 48 example, 1-of-2, second list shorter", "testnet", 1, 0, signers,
           [[b"\x03" * 40, b"\x02" * 40], [b"\x01" * 40]])
    policy("ZIP 48 example, 1-of-2, child 9, monitoring only", "testnet", 1, 9,
           [(b"\x08" * 32, 3, 0), None], [[b"\x04" * 40], [b"\x05" * 40]], [])

    def lists(network, start, count):
        return [derived_keys(seed, network, 0, 0, start, count) for seed in SEEDS[:3]]

    none, signers = [None] * 3, [(seed_fingerprint(seed), 0, 0) for seed in SEEDS[:3]]
    keys = lists("testnet", 0, 3)
    policy("2-of-3", "testnet", 2, 0, none, [x[:1] for x in keys])
    policy("2-of-3, origins disclosed: same UIVK", "testnet", 2, 0, signers, [x[:1] for x in keys])
    policy("2-of-3, second list shorter: one receiver", "testnet", 2, 0, none,
           [keys[0][:2], keys[1][:1], keys[2]])
    policy("2-of-3, children 0 to 2", "testnet", 2, 0, none, keys, [(0, 0)])
    policy("2-of-3, children 1 and 2, monitoring only: overlaps the row before", "testnet", 2, 1,
           none, [x[1:] for x in keys], [])
    a, b, c = threshold_receivers(2, keys)
    add("2-of-3, children 2, 0 and 1 in a UIVK of its own: the mapping follows the new order",
        "testnet", b"", c + a + b, [(0, 1)])
    keys = lists("mainnet", 0, 1)
    policy("2-of-3 beside Sapling", "mainnet", 2, 0, none, keys, None, shielded[:1])
    policy("2-of-3 beside P2SH", "mainnet", 2, 0, none, keys, [(0, 0)], (p2sh,))

    opaque, skip = b"\x5a" * 40, [(0, 0), (2, 2)]
    unknown = b"".join(b"\x02" + bytes([j]) * 32 for j in range(3))
    for name, scheme, pattern, count, mapping in (
        ("Decoder: unknown scheme, the mapping skips entry 1", 2, SINGLE_KEY, 3, skip),
        ("Decoder: unknown script pattern, the mapping skips entry 1", 1, 2, 3, skip),
        ("Decoder: unknown scheme, highest diversifier index", 2, SINGLE_KEY, 3, [(2**31 - 1, 2)]),
        ("Decoder: unknown scheme, 253 entries, monitoring only", 2, SINGLE_KEY, 253, []),
        ("Decoder: unknown scheme, 2^31 entries, monitoring only", 2, SINGLE_KEY, 2**31, []),
    ):
        add(name, "testnet", pq_fvk(pattern, count, opaque, scheme), b"", mapping)
    add("Decoder: UIVK with an unknown scheme, the mapping skips entry 1", "testnet", b"", unknown, skip)
    add("Decoder: UIVK with an unknown scheme, no mapping", "testnet", b"", unknown)
    return vectors


def main():
    render_tv(render_args(), "zcash_test_vectors/unified_viewing_keys_pq", (
        ("name", STR), ("network", STR), ("pq_fvk", BYTES), ("has_mapping", "bool"),
        ("mapping", BYTES), ("ufvk", STR), ("pq_ivk", BYTES), ("uivk", STR),
        ("authorized_indices", "&'static [u32]"), ("authorized_entries", "&'static [u32]"),
    ), corpus())
