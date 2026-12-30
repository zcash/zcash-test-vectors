"""ZIP 48 Revision 1 key derivation, key batch (Z48B) and wallet policy (Z48P) vectors.

Follows ZIP 48 at zcash/zips bf9cffbe27eabd35c03b4531d01780c9ec398d71. The
encoders are written from the ZIP text. Rows named "ZIP example" use the
placeholder keys and fingerprints of the examples printed in the ZIP; all other
rows use keys derived from the seeds below, except where the name says "placeholder".

A valid row is one that a decoder accepts. ZIP 48 asks more of a wallet: it must
authenticate each contribution, and it must refuse an omitted origin for a signing
policy. When an origin is omitted, its columns are known to the exporter only and
cannot be read from the encoding.

This is test data only. The policies share accounts and keys. ZIP 48 does not allow
a cosigner to export the key of one account and index for two different policies. A
commitment here does not mean that a wallet may give out that address.

Not covered: signatures and spends, and the ZIP 316 Items that carry a policy.
"""

from functools import lru_cache
from hashlib import blake2b

from . import bonsai
from .hd_common import ADDRESS_CONSTANTS, hardened
from .output import render_args, render_tv
from .zip_0032 import RegisteredKey
from .zip_0273 import script_commitment

CONTEXT_STRING = b"Zcash PQ transparent keys"
PQ_SCRIPT_TYPE = 133273
MAX_COSIGNERS = 20
FORMAT, SCHEME = 0, 1
# Testnet and Regtest have the same encoding.
NETWORK_BYTE = {"mainnet": 0, "testnet": 1, "regtest": 1}

# ZIP 32 allows seeds of 32 to 252 bytes. These cover both limits.
SEEDS = [bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96)), bytes(range(252))]
LAST = 2**31 - 1


def varint(value):
    """The minimal base-128 encoding that ZIP 374 uses for u32 and list lengths."""
    assert 0 <= value < 2**32
    out = b""
    while value >= 0x80:
        out += bytes([value & 0x7F | 0x80])
        value >>= 7
    return out + bytes([value])


def seed_fingerprint(seed):
    assert 32 <= len(seed) <= 252
    return blake2b(
        bytes([len(seed)]) + seed, digest_size=32, person=b"Zcash_HD_Seed_FP"
    ).digest()


@lru_cache(maxsize=None)
def derive(seed, coin_type, account, mode, index):
    """K, S and public key at 48'/coin_type'/account'/133273'/0'/(index', [1, mode])."""
    key = RegisteredKey.subtree_root(CONTEXT_STRING, seed, 48)
    for level in (coin_type, account, PQ_SCRIPT_TYPE, 0):
        key = key.child(hardened(level), b"")
    c = key.child(hardened(index), bytes([SCHEME, mode])).full_width
    k, s = c[:40], c[40:60]
    return k, s, bonsai.public_key(k, s, mode)


def derived_keys(seed, network, account, mode, start, count):
    coin_type = ADDRESS_CONSTANTS[network]["coin_type"]
    return [derive(seed, coin_type, account, mode, start + j)[2] for j in range(count)]


def key_origin(network, cosigner, index):
    """`PqKeyOrigin`. A cosigner is (seed fingerprint, account, mode)."""
    fingerprint, account, mode = cosigner
    assert len(fingerprint) == 32 and mode in (0, 1)
    assert 0 <= account <= LAST and 0 <= index <= LAST
    path = (ADDRESS_CONSTANTS[network]["coin_type"], account, PQ_SCRIPT_TYPE, 0, index)
    return (
        fingerprint + varint(48) + varint(len(path)) + b"".join(map(varint, path))
        + bytes([SCHEME, mode])
    )


def key_list(network, start, cosigner, keys):
    """`KeyList`. The origin is written for `start`, or omitted when `cosigner` is None."""
    assert all(len(key) == 40 for key in keys)
    assert 0 <= start and 1 <= len(keys) <= 2**31 - start
    origin = b"\x00" if cosigner is None else b"\x01" + key_origin(network, cosigner, start)
    return origin + varint(len(keys)) + b"".join(keys)


def encode_batch(network, start, cosigner, keys):
    assert len(set(keys)) == len(keys)
    header = b"Z48B\x01\x00\x00\x00" + bytes([NETWORK_BYTE[network], FORMAT, SCHEME])
    return header + varint(start) + key_list(network, start, cosigner, keys)


def check_threshold(threshold, n):
    assert 2 <= n <= MAX_COSIGNERS and 1 <= threshold <= n


def encode_policy(network, threshold, start, lists):
    """`lists` has one (cosigner or None, keys) entry per cosigner, in policy order."""
    check_threshold(threshold, len(lists))
    disclosed = [cosigner for cosigner, _ in lists if cosigner is not None]
    every_key = [key for _, keys in lists for key in keys]
    assert len(set(disclosed)) == len(disclosed) and len(set(every_key)) == len(every_key)
    header = b"Z48P\x01\x00\x00\x00" + bytes([NETWORK_BYTE[network], FORMAT, SCHEME, threshold])
    return (
        header + varint(start) + varint(len(lists))
        + b"".join(key_list(network, start, *entry) for entry in lists)
    )


def policy_identifier(network, threshold, cosigners):
    check_threshold(threshold, len(cosigners))
    assert len(set(cosigners)) == len(cosigners)
    data = (
        bytes([NETWORK_BYTE[network], FORMAT, SCHEME, threshold]) + varint(len(cosigners))
        + b"".join(key_origin(network, cosigner, 0) for cosigner in cosigners)
    )
    return blake2b(data, digest_size=32, person=b"ZcashZIP48PolID1").digest()


def threshold_body(keys, threshold):
    check_threshold(threshold, len(keys))
    assert len(set(keys)) == len(keys) and all(len(key) == 40 for key in keys)
    ops = [0xBA] + [0xBC] * (len(keys) - 1)
    push = bytes([0x50 + threshold]) if threshold <= 16 else bytes([1, threshold])
    return (
        b"".join(b"\x28" + key + bytes([op]) for key, op in zip(sorted(keys), ops))
        + push + b"\x9c"
    )


def keys_corpus():
    vectors = []
    for seed, network, account, mode, index in (
        (SEEDS[0], "mainnet", 0, 0, 0),
        (SEEDS[0], "testnet", 0, 0, 0),
        (SEEDS[0], "regtest", 0, 0, 0),
        (SEEDS[0], "testnet", 0, 0, 1),
        (SEEDS[0], "testnet", 1, 0, 0),
        (SEEDS[0], "testnet", 0, 1, 0),
        (SEEDS[1], "testnet", 0, 0, 0),
        (SEEDS[2], "testnet", 0, 0, 0),
        (SEEDS[3], "mainnet", LAST, 0, LAST),
    ):
        coin_type = ADDRESS_CONSTANTS[network]["coin_type"]
        k, s, public_key = derive(seed, coin_type, account, mode, index)
        vectors.append({
            "seed": seed, "seed_fingerprint": seed_fingerprint(seed), "network": network,
            "account": account, "scheme": SCHEME, "mode": mode, "index": index,
            "k": k, "s": s, "public_key": public_key,
        })
    return vectors


def batch_corpus():
    vectors = []

    def add(name, network, start, cosigner, keys, has_origin=True):
        shown = cosigner if has_origin else None
        vectors.append({
            "name": name, "network": network, "start": start, "has_origin": has_origin,
            "seed_fingerprint": cosigner[0], "account": cosigner[1], "mode": cosigner[2],
            "keys": keys, "encoding": encode_batch(network, start, shown, keys),
        })

    placeholder = (b"\x09" * 32, 3, 0)
    keys = [b"\x0a" * 40, b"\x0b" * 40]
    add("ZIP example", "testnet", 9, placeholder, keys)
    add("ZIP example, origin omitted", "testnet", 9, placeholder, keys, False)
    add("128 placeholder keys, two-byte key count", "testnet", 0, placeholder,
        [bytes([j]) * 40 for j in range(128)])
    for name, seed, network, account, mode, start, count, has_origin in (
        ("three keys", 0, "testnet", 0, 0, 0, 3, True),
        ("Regtest, same encoding as Testnet", 0, "regtest", 0, 0, 0, 3, True),
        ("three keys, origin omitted", 0, "testnet", 0, 0, 0, 3, False),
        ("Mainnet", 0, "mainnet", 0, 0, 0, 1, True),
        ("start 127, one-byte varint", 0, "testnet", 0, 0, 127, 2, True),
        ("start 128, two-byte varint", 0, "testnet", 0, 0, 128, 1, True),
        ("another account", 0, "testnet", 1, 0, 0, 1, True),
        ("high-volume mode", 0, "testnet", 0, 1, 0, 1, True),
        ("last account and last child", 3, "mainnet", LAST, 0, LAST, 1, True),
    ):
        cosigner = (seed_fingerprint(SEEDS[seed]), account, mode)
        keys = derived_keys(SEEDS[seed], network, account, mode, start, count)
        add(name, network, start, cosigner, keys, has_origin)
    return vectors


def policy_corpus():
    vectors = []

    def add(name, network, threshold, start, cosigners, keys, disclosed=None):
        disclosed = disclosed or [True] * len(cosigners)
        assert len(cosigners) == len(keys) == len(disclosed)
        shown = [c if show else None for c, show in zip(cosigners, disclosed)]
        # A receiver exists at each child for which every cosigner supplied a key.
        bodies = [threshold_body(row, threshold) for row in zip(*keys)]
        vectors.append({
            "name": name, "network": network, "threshold": threshold, "start": start,
            "seed_fingerprints": [c[0] for c in cosigners],
            "accounts": [c[1] for c in cosigners], "modes": bytes(c[2] for c in cosigners),
            "disclosed": disclosed, "keys": [b"".join(x) for x in keys],
            "encoding": encode_policy(network, threshold, start, list(zip(shown, keys))),
            "identifier": policy_identifier(network, threshold, cosigners),
            "bodies": bodies, "commitments": [script_commitment(body) for body in bodies],
        })

    cosigners = [(b"\x07" * 32, 3, 0), (b"\x06" * 32, 3, 1)]
    keys = [[b"\x03" * 40, b"\x02" * 40], [b"\x01" * 40]]
    add("ZIP example", "testnet", 1, 0, cosigners, keys)
    add("ZIP example, second origin omitted", "testnet", 1, 0, cosigners, keys, [True, False])
    add("ZIP example, no origins", "testnet", 1, 0, cosigners, keys, [False, False])

    # The ZIP does not print the second origin of this example; the one here is made up.
    cosigners = [(b"\x08" * 32, 3, 0), (b"\x06" * 32, 3, 1)]
    add("ZIP example, partial export of child 9", "testnet", 1, 9, cosigners,
        [[b"\x04" * 40], [b"\x05" * 40]], [True, False])

    cosigners = [(seed_fingerprint(seed), 0, 0) for seed in SEEDS[:3]]

    def contributions(network, start, count):
        return [derived_keys(seed, network, 0, 0, start, count) for seed in SEEDS[:3]]

    keys = contributions("testnet", 0, 3)
    add("2-of-3", "testnet", 2, 0, cosigners, keys)
    add("2-of-3 Regtest, same encoding as Testnet", "regtest", 2, 0, cosigners, keys)
    add("2-of-3, no origins", "testnet", 2, 0, cosigners, keys, [False] * 3)
    add("2-of-3, second origin only", "testnet", 2, 0, cosigners, keys, [False, True, False])
    add("2-of-3, partial export of child 1", "testnet", 2, 1, cosigners, [x[1:2] for x in keys])
    add("2-of-3, partial export of children 1 and 2, no origins", "testnet", 2, 1, cosigners,
        [x[1:] for x in keys], [False] * 3)
    add("2-of-3, partial export of child 128, two-byte start", "testnet", 2, 128, cosigners,
        contributions("testnet", 128, 1))
    add("2-of-3, partial export of the last child", "testnet", 2, LAST, cosigners,
        contributions("testnet", LAST, 1))
    add("2-of-3, second list shorter", "testnet", 2, 0, cosigners, [keys[0], keys[1][:1], keys[2]])
    add("2-of-3, first list shorter", "testnet", 2, 0, cosigners, [keys[0][:1], keys[1], keys[2]])
    add("2-of-3 Mainnet", "mainnet", 2, 0, cosigners, contributions("mainnet", 0, 1))
    keys = [x[:1] for x in keys]
    add("3-of-3, other identifier", "testnet", 3, 0, cosigners, keys)
    add("2-of-3, other cosigner order: other identifier, same body", "testnet", 2, 0,
        cosigners[::-1], keys[::-1])

    fingerprint = seed_fingerprint(SEEDS[0])
    twenty = [(account, 0) for account in range(MAX_COSIGNERS)]
    for name, threshold, paths in (
        ("1-of-3, one seed: two accounts and a high-volume key", 1, [(0, 0), (1, 0), (0, 1)]),
        ("16-of-20, highest threshold with a one-byte push", 16, twenty),
        ("17-of-20, lowest threshold with a two-byte push", 17, twenty),
        ("20-of-20, highest threshold", 20, twenty),
    ):
        add(name, "testnet", threshold, 0, [(fingerprint, *path) for path in paths],
            [derived_keys(SEEDS[0], "testnet", *path, 0, 1) for path in paths])
    return vectors


BYTES = {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}
BYTES_LIST = {"rust_type": "&'static [&'static [u8]]", "bitcoin_flavoured": False}
HASH = {"rust_type": "[u8; 32]", "bitcoin_flavoured": False}
HASH_LIST = {"rust_type": "&'static [[u8; 32]]", "bitcoin_flavoured": False}
STR = "&'static str"


def render(parts, vectors):
    render_tv(render_args(), "zcash_test_vectors/zip_0048_interchange", parts, vectors)


def keys_main():
    render((
        ("seed", BYTES), ("seed_fingerprint", HASH), ("network", STR), ("account", "u32"),
        ("scheme", "u8"), ("mode", "u8"), ("index", "u32"), ("k", "[u8; 40]"),
        ("s", "[u8; 20]"), ("public_key", "[u8; 40]"),
    ), keys_corpus())


def batch_main():
    render((
        ("name", STR), ("network", STR), ("start", "u32"), ("has_origin", "bool"),
        ("seed_fingerprint", HASH), ("account", "u32"), ("mode", "u8"),
        ("keys", "&'static [[u8; 40]]"), ("encoding", BYTES),
    ), batch_corpus())


def policy_main():
    # Each `keys` entry is one cosigner's keys, 40 bytes each, concatenated.
    render((
        ("name", STR), ("network", STR), ("threshold", "u8"), ("start", "u32"),
        ("seed_fingerprints", HASH_LIST), ("accounts", "&'static [u32]"), ("modes", BYTES),
        ("disclosed", "&'static [bool]"), ("keys", BYTES_LIST), ("encoding", BYTES),
        ("identifier", HASH), ("bodies", BYTES_LIST), ("commitments", HASH_LIST),
    ), policy_corpus())
