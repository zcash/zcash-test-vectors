"""ZIP 274 Bonsai public-key generation for test vectors."""

from hashlib import blake2b, blake2s
from struct import pack


# The BLAKE2b-512 hash of the parameter block pinned in ZIPs 274 and 333.
PARAM_HASH = bytes.fromhex(
    "edf0bd5e5b93b2839f6da2094599800ae7c964a6c3e366dc357a8a1d2bce8907b64"
    "afd357038e3baad5daeba66cb9a457399ce166d23bcb9a26c48f7df1a3e8a"
)

_TOP_HEIGHT = 16
_REGULAR_LIVE_HEIGHT = 9
_TOP_TREE = b"\x02" + bytes(8)  # Layer 2, tree 0.
_CHAIN_WORDS = tuple(
    tuple(pack(">II", chain, step) for step in range(7))
    for chain in range(53)
)


def _hash_node(base, data):
    h = base.copy()
    h.update(data)
    return h.digest()[:20]


def _leaf(short_hash, long_hash, sk_seed, index):
    leaf = pack(">I", index)
    secret_hash = short_hash.copy()
    secret_hash.update(b"\x05" + leaf)
    chain_hash = short_hash.copy()
    chain_hash.update(b"\x00" + leaf)

    ends = []
    for chain_words in _CHAIN_WORDS:
        node = _hash_node(secret_hash, chain_words[0] + sk_seed)
        for words in chain_words:
            node = _hash_node(chain_hash, words + node)
        ends.append(node)
    return _hash_node(long_hash, b"\x01" + leaf + bytes(8) + b"".join(ends))


def _node_address(height, index):
    return pack(">BIII", 2, 0, height, index)


def public_key(k, s, mode):
    """Return the 40-byte public key S || root from ZIP 274's K, S and mode."""
    if not isinstance(k, bytes) or len(k) != 40:
        raise ValueError("Bonsai secret K must be 40 bytes")
    if not isinstance(s, bytes) or len(s) != 20:
        raise ValueError("Bonsai public seed S must be 20 bytes")
    if type(mode) is not int or mode not in (0, 1):
        raise ValueError("unsupported Bonsai mode")

    sk_seed = blake2b(bytes([mode, 0]) + PARAM_HASH, key=k).digest()[:20]
    sk_prf = blake2b(bytes([mode, 1]) + PARAM_HASH, key=k).digest()[:20]

    # F and H use BLAKE2s-256, T uses BLAKE2b-512, and all truncate to 20 bytes.
    # Reuse the hash states after the padded seed and the common address prefix.
    short_hash = blake2s(s.ljust(64, b"\x00") + _TOP_TREE)
    long_hash = blake2b(s.ljust(128, b"\x00") + _TOP_TREE)
    live_height = _REGULAR_LIVE_HEIGHT if mode == 0 else _TOP_HEIGHT

    nodes = [_leaf(short_hash, long_hash, sk_seed, i) for i in range(1 << live_height)]
    for height in range(1, live_height + 1):
        nodes = [
            _hash_node(short_hash, _node_address(height, i // 2) + nodes[i] + nodes[i + 1])
            for i in range(0, len(nodes), 2)
        ]
    root = nodes[0]

    # Above the live subtree of a regular key, derive each missing right sibling.
    for height in range(live_height, _TOP_HEIGHT):
        sibling_address = _TOP_TREE + _node_address(height, 1)
        sibling = blake2b(s + sibling_address, key=sk_prf, person=b"ZPQPRNv1").digest()[:20]
        root = _hash_node(short_hash, _node_address(height + 1, 0) + root + sibling)
    return s + root
