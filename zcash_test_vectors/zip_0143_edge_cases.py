#!/usr/bin/env python3
import sys; assert sys.version_info[0] >= 3, "Python 3 required."

from .output import Some, render_args, render_tv
from .transaction import (
    LegacyTransaction,
    MAX_MONEY,
    OVERWINTER_TX_VERSION,
    OVERWINTER_VERSION_GROUP_ID,
    OutPoint,
    Script,
    TxIn,
    TxOut,
)
from .zc_utils import write_compact_size
from .zip_0143 import (
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
    signature_hash,
)


CONSENSUS_BRANCH_ID = 0x5ba81b19 # Overwinter
SELECTED_INPUT = 1
SELECTED_AMOUNT = 4000000


def txout(value, script):
    output = TxOut.__new__(TxOut)
    output.nValue = value
    output.scriptPubKey = Script.from_bytes(script)
    return output


def transaction():
    tx = LegacyTransaction.__new__(LegacyTransaction)
    tx.fOverwintered = True
    tx.nVersion = OVERWINTER_TX_VERSION
    tx.nVersionGroupId = OVERWINTER_VERSION_GROUP_ID
    tx.vin = [
        TxIn.from_components(
            OutPoint.from_components(bytes(range(0x00, 0x20)), 0x10203040),
            Script.from_bytes(b'\x51'),
            0xfffffffe,
        ),
        TxIn.from_components(
            OutPoint.from_components(bytes(range(0x20, 0x40)), 0x11223344),
            Script.from_bytes(b'\x52\x53'),
            0xabcdef01,
        ),
        TxIn.from_components(
            OutPoint.from_components(bytes(range(0x40, 0x60)), 0x55667788),
            Script.from_bytes(b'\x54'),
            0x01234567,
        ),
    ]
    tx.vout = [
        txout(1000000, b'\x76\xa9\x14' + b'\x11' * 20 + b'\x88\xac'),
        txout(2000000, b'\xa9\x14' + b'\x22' * 20 + b'\x87'),
        txout(3000000, b'\x76\xa9\x14' + b'\x33' * 20 + b'\x88\xac'),
    ]
    tx.nLockTime = 0x10203040
    tx.nExpiryHeight = 500000
    tx.vJoinSplit = []
    return tx


MODE_SCRIPT_CODE = b'\x76\xa9\x14' + b'\x44' * 20 + b'\x88\xac'
SCRIPT_CODE_CASES = (
    ('script_code_len_0', b'', b'\x00'),
    ('script_code_len_252', bytes(range(252)), b'\xfc'),
    ('script_code_len_253', bytes(range(253)), b'\xfd\xfd\x00'),
)
MODE_CASES = (
    ('all', SIGHASH_ALL),
    ('none', SIGHASH_NONE),
    ('single', SIGHASH_SINGLE),
    ('all_anyonecanpay', SIGHASH_ALL | SIGHASH_ANYONECANPAY),
    ('none_anyonecanpay', SIGHASH_NONE | SIGHASH_ANYONECANPAY),
    ('single_anyonecanpay', SIGHASH_SINGLE | SIGHASH_ANYONECANPAY),
)


def cases():
    tx = transaction()
    result = []
    for case_id, hash_type in MODE_CASES:
        result.append((case_id, MODE_SCRIPT_CODE, hash_type))
    for case_id, script_code, _ in SCRIPT_CODE_CASES:
        result.append((case_id, script_code, SIGHASH_ALL))
    return tx, result


def assert_inventory(tx, test_cases):
    assert len(tx.vin) == 3
    assert len({bytes(txin.prevout) for txin in tx.vin}) == 3
    assert len({txin.nSequence for txin in tx.vin}) == 3
    assert len(tx.vout) == 3
    assert len({bytes(txout) for txout in tx.vout}) == 3
    assert all(0 <= txout.nValue <= MAX_MONEY for txout in tx.vout)
    assert tx.vJoinSplit == []

    case_ids = [case_id for case_id, _, _ in test_cases]
    assert len(case_ids) == 9
    assert len(set(case_ids)) == len(case_ids)

    mode_cases = test_cases[:len(MODE_CASES)]
    assert [case_id for case_id, _ in MODE_CASES] == [case_id for case_id, _, _ in mode_cases]
    assert {hash_type for _, _, hash_type in mode_cases} == {
        SIGHASH_ALL,
        SIGHASH_NONE,
        SIGHASH_SINGLE,
        SIGHASH_ALL | SIGHASH_ANYONECANPAY,
        SIGHASH_NONE | SIGHASH_ANYONECANPAY,
        SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
    }
    assert {script_code for _, script_code, _ in mode_cases} == {MODE_SCRIPT_CODE}

    single_hash_types = {
        hash_type for _, _, hash_type in test_cases
        if (hash_type & 0x1f) == SIGHASH_SINGLE
    }
    assert single_hash_types == {
        SIGHASH_SINGLE,
        SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
    }
    assert 0 < SELECTED_INPUT < len(tx.vin)
    assert SELECTED_INPUT < len(tx.vout)

    script_cases = test_cases[len(MODE_CASES):]
    assert [case_id for case_id, _, _ in script_cases] == [
        case_id for case_id, _, _ in SCRIPT_CODE_CASES
    ]
    assert [len(script_code) for _, script_code, _ in script_cases] == [0, 252, 253]
    assert all(hash_type == SIGHASH_ALL for _, _, hash_type in script_cases)
    for (_, script_code, expected_prefix), (_, actual_script_code, _) in zip(
        SCRIPT_CODE_CASES, script_cases
    ):
        assert actual_script_code == script_code
        assert bytes(Script.from_bytes(script_code)) == expected_prefix + script_code
        assert write_compact_size(len(script_code)) == expected_prefix


def main():
    args = render_args()
    tx, test_cases = cases()
    assert_inventory(tx, test_cases)

    test_vectors = []
    for _, script_code, hash_type in test_cases:
        test_vectors.append({
            'tx': bytes(tx),
            'script_code': script_code,
            'transparent_input': SELECTED_INPUT,
            'hash_type': hash_type,
            'amount': SELECTED_AMOUNT,
            'consensus_branch_id': CONSENSUS_BRANCH_ID,
            'sighash': signature_hash(
                Script.from_bytes(script_code),
                tx,
                SELECTED_INPUT,
                hash_type,
                SELECTED_AMOUNT,
                CONSENSUS_BRANCH_ID,
            ),
        })

    render_tv(
        args,
        'zcash_test_vectors/zip_0143_edge_cases',
        (
            ('tx', {'rust_type': '&\'static [u8]', 'bitcoin_flavoured': False}),
            ('script_code', '&\'static [u8]'),
            ('transparent_input', {
                'rust_type': 'Option<u32>',
                'rust_fmt': lambda x: None if x == -1 else Some(x),
            }),
            ('hash_type', 'u32'),
            ('amount', 'i64'),
            ('consensus_branch_id', 'u32'),
            ('sighash', '[u8; 32]'),
        ),
        test_vectors,
    )


if __name__ == '__main__':
    main()
