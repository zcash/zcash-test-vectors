"""ZIP 48 Revision 1 key derivation and key batch (Z48B) vectors.

Follows ZIP 48 at zcash/zips bf9cffbe27eabd35c03b4531d01780c9ec398d71. The
encoder is written from the ZIP text. Rows named "ZIP example" use the
placeholder keys and fingerprints of the examples printed in the ZIP; all other
rows use keys derived from the seeds below, except where the name says "placeholder".

A valid row is one that a decoder accepts. ZIP 48 asks more of a wallet: it must
authenticate each contribution, and it must refuse an omitted origin for a signing
policy. When an origin is omitted, its columns are known to the exporter only and
cannot be read from the encoding.

Not covered: wallet policies (Z48P), signatures and spends.
"""

from functools import lru_cache
from hashlib import blake2b

from . import bonsai
from .hd_common import ADDRESS_CONSTANTS, hardened
from .output import render_args, render_tv
from .zip_0032 import RegisteredKey

CONTEXT_STRING = b"Zcash PQ transparent keys"
PQ_SCRIPT_TYPE = 133273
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


BYTES = {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}
HASH = {"rust_type": "[u8; 32]", "bitcoin_flavoured": False}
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
