"""ZIP 333 registered-path derivation of the cryptovalue for Bonsai key generation."""

from .hd_common import ADDRESS_CONSTANTS, hardened
from .zip_0032 import RegisteredKey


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
