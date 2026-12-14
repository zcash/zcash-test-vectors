"""ZIP 333 post-quantum transparent key and receiver derivation vectors."""

from . import bonsai
from .hd_common import ADDRESS_CONSTANTS, hardened
from .output import render_args, render_tv
from .zip_0032 import RegisteredKey
from .zip_0273 import single_key_body, single_key_receiver


_CONTEXT_STRING = b"Zcash PQ transparent keys"


def derive_cryptovalue(seed, network, account, scope, index, scheme, mode):
    """Derive C at 333'/coin_type'/account'/scope'/(index', [scheme, mode]).

    Mainnet uses coin type 133; Testnet and Regtest share coin type 1.
    ZIP 333's initial restrictions allow only external scope (0).
    The Bonsai key-generation inputs are K = C[0:40] and S = C[40:60].
    """
    if not isinstance(seed, bytes) or not 32 <= len(seed) <= 252:
        raise ValueError("wallet seed must be 32 to 252 bytes")
    if network not in ADDRESS_CONSTANTS:
        raise ValueError("unknown network")
    if not isinstance(account, int) or type(account) is bool or not 0 <= account < 2**31:
        raise ValueError("account out of range")
    if scope != 0 or type(scope) is not int:
        raise ValueError("only external scope is currently permitted")
    if not isinstance(index, int) or type(index) is bool or not 0 <= index < 2**31:
        raise ValueError("key index out of range")
    if scheme != 1 or type(scheme) is not int:
        raise ValueError("unsupported scheme")
    if mode not in (0, 1) or type(mode) is not int:
        raise ValueError("unsupported mode")

    key = RegisteredKey.subtree_root(_CONTEXT_STRING, seed, 333)
    for level in (ADDRESS_CONSTANTS[network]["coin_type"], account, scope):
        key = key.child(hardened(level), b"")
    return key.child(hardened(index), bytes([scheme, mode])).full_width


def corpus():
    seed = bytes(range(32))
    cases = [
        (seed, "mainnet", 0, 0, 0),
        (seed, "testnet", 0, 0, 0),
        (seed, "regtest", 0, 0, 0),
        (seed, "mainnet", 1, 0, 0),
        (seed, "mainnet", 0, 1, 0),
        (seed, "mainnet", 0, 0, 1),
        (seed, "testnet", 0, 0, 1),
        (bytes(range(252)), "mainnet", 2**31 - 1, 2**31 - 1, 0),
    ]
    scope, scheme = 0, 1
    vectors = []
    for seed, network, account, index, mode in cases:
        c = derive_cryptovalue(seed, network, account, scope, index, scheme, mode)
        k, s = c[:40], c[40:60]
        public_key = bonsai.public_key(k, s, mode)
        vectors.append({
            "seed": seed,
            "network": network,
            "account": account,
            "scope": scope,
            "index": index,
            "scheme": scheme,
            "mode": mode,
            "k": k,
            "s": s,
            "public_key": public_key,
            "body": single_key_body(public_key),
            "receiver": single_key_receiver(public_key),
        })
    return vectors


def main():
    render_tv(
        render_args(),
        "zcash_test_vectors/zip_0333",
        (
            ("seed", {"rust_type": "&'static [u8]", "bitcoin_flavoured": False}),
            ("network", "&'static str"),
            ("account", "u32"),
            ("scope", "u8"),
            ("index", "u32"),
            ("scheme", "u8"),
            ("mode", "u8"),
            ("k", "[u8; 40]"),
            ("s", "[u8; 20]"),
            ("public_key", "[u8; 40]"),
            ("body", "[u8; 42]"),
            ("receiver", "[u8; 33]"),
        ),
        corpus(),
    )


if __name__ == "__main__":
    main()
