"""ZIP 248 fixtures for parsing unsupported bundles opaquely."""

import struct

from .output import render_args, render_tv
from .zip_0248 import SIGHASH_INFO, outpoint, vector
from .zip_0248_tx import (
    FEE, TRANSPARENT, V7_CONSENSUS_BRANCH_ID, V7_TX_VERSION, V7_VERSION_GROUP_ID,
    encode_envelope,
)


def vectors():
    version_header = (1 << 31) | V7_TX_VERSION
    result = []

    def case(name, deltas, effects, auths, *, expiry_height=100):
        header = struct.pack(
            '<IIII', version_header, V7_VERSION_GROUP_ID, V7_CONSENSUS_BRANCH_ID, expiry_height,
        )
        result.append({
            'name': name,
            'tx': encode_envelope(header, deltas, effects, auths),
            'version_header': version_header,
            'version_group_id': V7_VERSION_GROUP_ID,
            'consensus_branch_id': V7_CONSENSUS_BRANCH_ID,
            'expiry_height': expiry_height,
            'value_pool_deltas': deltas,
            'effect_bundles': effects,
            'auth_bundles': auths,
            'parse_success': True,
            'nu8_consensus_accepts': False,
        })

    fee = (FEE, 0, -10_000)
    case(
        'unregistered_bundle_type',
        [fee, (256, 0, 10_000)], [(256, 0, b'\x01\x02\x03')], [(256, 0, b'\x04\x05')],
    )
    # The effects start with a noncanonical CompactSize input count for
    # Transparent variant 0. The auth has a valid sighashInfo followed by
    # a script that declares two bytes but contains only one.
    case(
        'unregistered_bundle_variant',
        [(TRANSPARENT, 1, 10_000), fee],
        [(TRANSPARENT, 1, b'\xfd\x01\x00')],
        [(TRANSPARENT, 1, SIGHASH_INFO + b'\x02\x51')],
    )

    # Spend a 20,000-zatoshi non-coinbase P2SH output with redeem script OP_TRUE.
    script_pubkey = bytes.fromhex('a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87')
    transparent_effecting = (
        b'\x01' + outpoint(0x11, 0) + struct.pack('<I', 0xffffffff)
        + b'\x01' + struct.pack('<q', 10_000) + vector(script_pubkey)
        + b'\x00\x00' + struct.pack('<I', 0)  # Empty PQ lists and zero lock time.
    )
    transparent_authorizing = SIGHASH_INFO + vector(b'\x01\x51')
    case(
        'unregistered_bundle_with_transparent',
        [(TRANSPARENT, 0, 10_000), fee],
        [(TRANSPARENT, 0, transparent_effecting), (0x10000, 0, b'\x06\x07')],
        [(TRANSPARENT, 0, transparent_authorizing), (0x10000, 0, b'')],
        expiry_height=0,
    )
    case('unregistered_bundle_effects_only', [fee, (256, 0, 10_000)], [(256, 0, b'\x01')], [])
    case('unregistered_bundle_delta_only', [fee, (256, 0, 10_000)], [], [])
    return result


def main():
    render_tv(
        render_args(),
        'zcash_test_vectors/zip_0248_parser',
        (
            ('name', "&'static str"),
            ('tx', {'rust_type': "&'static [u8]", 'bitcoin_flavoured': False}),
            ('version_header', 'u32'),
            ('version_group_id', 'u32'),
            ('consensus_branch_id', 'u32'),
            ('expiry_height', 'u32'),
            ('value_pool_deltas', "&'static [(u64, u64, i64)]"),
            ('effect_bundles', {
                'rust_type': "&'static [(u64, u64, &'static [u8])]", 'bitcoin_flavoured': False,
            }),
            ('auth_bundles', {
                'rust_type': "&'static [(u64, u64, &'static [u8])]", 'bitcoin_flavoured': False,
            }),
            ('parse_success', 'bool'),
            ('nu8_consensus_accepts', 'bool'),
        ),
        vectors(),
    )


if __name__ == '__main__':
    main()
