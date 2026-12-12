"""ZIP 333 registered-path derivation for non-Mainnet test inputs.

The context string must be provided explicitly: ZIP 333 has not fixed it.
This module deliberately publishes no key, public-key, or receiver vectors.
The Bonsai public-seed proposal can also change how the cryptovalue is used.
"""

from .hd_common import ADDRESS_CONSTANTS, hardened
from .zip_0032 import RegisteredKey


def derive_cryptovalue(context_string, seed, network, account, scope, index, scheme, mode):
    """Derive C at 333'/coin_type'/account'/scope'/(index', [scheme, mode]).

    Mainnet and internal-scope derivation are prohibited by the current
    draft. Testnet and Regtest share coin type 1 and therefore the same C.
    """
    if not isinstance(context_string, bytes) or len(context_string) > 252:
        raise ValueError("context string must be at most 252 bytes")
    if not isinstance(seed, bytes) or not 32 <= len(seed) <= 252:
        raise ValueError("wallet seed must be 32 to 252 bytes")
    if network not in ADDRESS_CONSTANTS:
        raise ValueError("unknown network")
    if network == "mainnet":
        raise ValueError("ZIP 333 Mainnet derivation requires a final context string")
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

    key = RegisteredKey.subtree_root(context_string, seed, 333)
    for level in (ADDRESS_CONSTANTS[network]["coin_type"], account, scope):
        key = key.child(hardened(level), b"")
    return key.child(hardened(index), bytes([scheme, mode])).full_width
