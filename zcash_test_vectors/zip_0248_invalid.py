#!/usr/bin/env python3
import sys; assert sys.version_info[0] >= 3, "Python 3 required."

# ZIP 248 negative vectors: v7 transactions that must be rejected.
#
# Each vector starts from a well-formed transaction built by zip_0248_tx and
# targets a rule of ZIP 248 (zcash/zips main, d9a4404). `stage` says which kind
# of rule it is:
#
# - `parse`: a rule on the common header or envelope. Every parser must reject
#   these, whatever bundle types it implements.
# - `bundle_parse`: a bundle payload encoding rule. Rejection requires decoding
#   variant 0 of each type in `required_bundle_types`. A parser that treats
#   these payloads as opaque may accept them.
# - `consensus`: a bundle-local or balance rule that needs no chain context.
#   A full validator rejects these; a parser may accept them.
# `required_bundle_types` is empty for `parse` and `consensus` vectors.
#
# Rules that need chain context (block height, subsidy, lockbox, fee totals) and
# proof or signature validity are not covered, nor are bytes after the
# transaction: delimiting a transaction is up to the container (block, message).
# Implementations may reject a `consensus` vector while parsing; a vector that is
# accepted at both stages is the failure.

import struct

from .output import render_args, render_tv
from .rand import Rand
from .zc_utils import write_compact_size
from .zip_0248_tx import (
    COINBASE, FEE, IRONWOOD, ORCHARD, SAPLING, TRANSPARENT, ZIP233,
    CoinbaseBundle, OrchardProtocolBundle, TransparentBundle, TransparentInput,
    TransparentOutput, bundle_id, coinbase_tx, shielded_tx, transparent_tx,
)


# Raw encoding, which allows any order, duplicates and variants.

class Raw(object):
    """A v7 transaction as editable parts: header (16 bytes) and three maps of
    (bundle_type, bundle_variant, data) entries."""

    def __init__(self, tx):
        self.header = bytes(tx)[:16]
        self.deltas = [[t, 0, struct.pack('<q', v)] for (t, v) in tx.valuePoolDeltas.items()]
        self.effects = [[t, 0, payload] for (t, payload, _) in tx.effect_bundles()]
        self.auths = [[t, 0, payload] for (t, payload, _) in tx.auth_bundles()]

    def __bytes__(self):
        ret = self.header
        ret += write_compact_size(len(self.deltas))
        ret += b''.join(bundle_id(t, var) + d for (t, var, d) in self.deltas)
        for m in (self.effects, self.auths):
            ret += write_compact_size(len(m))
            ret += b''.join(bundle_id(t, var) + write_compact_size(len(d)) + d for (t, var, d) in m)
        return ret

    def entry(self, m, bundle_type):
        return next(e for e in m if e[0] == bundle_type)

    def delta(self, bundle_type):
        return struct.unpack('<q', self.entry(self.deltas, bundle_type)[2])[0]

    def set_delta(self, bundle_type, value):
        for e in self.deltas:
            if e[0] == bundle_type:
                e[2] = struct.pack('<q', value)
                return
        self.deltas.append([bundle_type, 0, struct.pack('<q', value)])
        self.deltas.sort(key=lambda e: e[0])

    def drop(self, m, bundle_type):
        m[:] = [e for e in m if e[0] != bundle_type]

    def add(self, m, bundle_type, data):
        m.append([bundle_type, 0, data])
        m.sort(key=lambda e: e[0])


def coinbase_effecting(height, subsidy, deposits, coinbase_data, signals, poll_digest):
    """Coinbase effecting data without CoinbaseBundle's checks."""
    ret = struct.pack('<IQ', height, subsidy)
    ret += write_compact_size(len(deposits))
    ret += b''.join(write_compact_size(lockbox_id) + struct.pack('<Q', value)
                    for (lockbox_id, value) in deposits)
    ret += write_compact_size(len(coinbase_data)) + coinbase_data
    ret += write_compact_size(len(signals))
    ret += b''.join(bytes([code, level]) for (code, level) in signals)
    if poll_digest is not None:
        ret += poll_digest
    return ret


def vectors(rand):
    out = []

    def case(name, stage, rule, raw, required_bundle_types=()):
        out.append({
            'name': name, 'stage': stage, 'required_bundle_types': list(required_bundle_types),
            'rule': rule, 'tx': bytes(raw),
        })

    # Base transactions; each case below copies one and targets a rule.
    def T():
        return transparent_tx(rand, 2, 2, fee=10000)
    def T_OUT():  # transparent outputs only, funded by a Sapling spend
        return shielded_tx(rand, 10000, n_t_out=1, sapling=(1, 0, 50000))
    def S():
        return shielded_tx(rand, 10000, sapling=(1, 1, 10000))
    def S_OUT():  # transparent input shielded into Sapling outputs only
        return shielded_tx(rand, 10000, n_t_in=1, sapling=(0, 1, -50000))
    def O():
        return shielded_tx(rand, 10000, orchard=(2, 0b011, 10000))
    def CB(n_signals=2):
        return coinbase_tx(rand, 3500000, fees=10000, n_outputs=1, lockboxes=[(0, 12)], n_signals=n_signals)

    # Header

    r = Raw(T()); r.header = struct.pack('<I', 7) + r.header[4:]
    case('header_foverwintered_unset', 'parse',
         'Transaction Format: fOverwintered (bit 31 of header) is always set', r)

    r = Raw(T()); r.header = r.header[:4] + struct.pack('<I', 0x26A7270A) + r.header[8:]
    case('header_wrong_version_group_id', 'parse',
         'Transaction Format: nVersionGroupId is the v7 version group ID (here the v5 one)', r)

    # Envelope

    tx = bytes(Raw(T()))[:-1]
    case('truncated_transaction', 'parse',
         'Transaction Format: every field is present', tx)

    r = Raw(T()); b = bytes(r)
    assert b[16] < 0xfd
    tx = b[:16] + b'\xfd' + struct.pack('<H', b[16]) + b[17:]
    case('noncanonical_compactsize', 'parse',
         'compactSize encodings are canonical (nValuePoolDeltas as 0xfd + u16)', tx)

    r = Raw(T()); r.deltas.reverse()
    case('value_pool_deltas_misordered', 'parse',
         'Parsing Rules: entries in strictly increasing bundleType order', r)

    r = Raw(T()); fee = r.delta(FEE); r.set_delta(FEE, fee // 2)
    r.deltas.append([FEE, 0, struct.pack('<q', fee - fee // 2)])
    case('value_pool_deltas_duplicate_type', 'parse',
         'Parsing Rules: at most one entry per bundleType (two fee entries that still sum to the fee)', r)

    r = Raw(T()); r.deltas.append([ZIP233, 0, struct.pack('<q', 0)])
    case('value_pool_delta_zero', 'parse',
         'Parsing Rules: every ValuePoolDelta value is nonzero', r)

    r = Raw(T()); r.entry(r.deltas, TRANSPARENT)[1] = 1
    case('variant_mismatch_delta_vs_effect', 'parse',
         'Parsing Rules: all entries for a bundleType encode the same bundleVariant', r)

    r = Raw(S_OUT()); r.effects.reverse()
    case('effect_bundles_misordered', 'parse',
         'Parsing Rules: entries in strictly increasing bundleType order', r)

    r = Raw(T()); r.effects.append(list(r.effects[0]))
    case('effect_bundles_duplicate_type', 'parse',
         'Parsing Rules: at most one entry per bundleType', r)

    r = Raw(S_OUT()); r.auths.reverse()
    case('auth_bundles_misordered', 'parse',
         'Parsing Rules: entries in strictly increasing bundleType order', r)

    s = Raw(S()); r = Raw(T()); r.add(r.auths, SAPLING, s.entry(s.auths, SAPLING)[2])
    case('auth_without_effect', 'parse',
         'Parsing Rules: each mAuthBundles entry has an mEffectBundles entry', r)

    r = Raw(T()); r.entry(r.effects, TRANSPARENT)[2] += b'\x00'
    case('effect_payload_trailing_byte', 'bundle_parse',
         'Bundle Definitions: decoding consumes exactly nBundleDataLen bytes', r,
         required_bundle_types=(TRANSPARENT,))

    # The last auth entry claims one byte more than remains.
    r = Raw(T()); last = r.auths[-1]
    head = bytes(r)[:-(len(last[2]) + len(write_compact_size(len(last[2]))))]
    tx = head + write_compact_size(len(last[2]) + 1) + last[2]
    case('bundle_length_exceeds_data', 'parse',
         'BundleData: nBundleDataLen bytes of vBundleData follow', tx)

    # Transparent

    r = Raw(S()); r.add(r.effects, TRANSPARENT, write_compact_size(0) + write_compact_size(0))
    case('transparent_empty_effects', 'bundle_parse',
         'Transparent Bundle: an effecting entry has at least one input or output', r,
         required_bundle_types=(TRANSPARENT,))

    r = Raw(T_OUT()); r.add(r.auths, TRANSPARENT, b'')
    case('transparent_auth_without_inputs', 'bundle_parse',
         'Transparent Bundle: no mAuthBundles entry when tx_in_count = 0', r,
         required_bundle_types=(TRANSPARENT,))

    r = Raw(T_OUT()); r.entry(r.effects, TRANSPARENT)[2] += struct.pack('<I', 0)
    case('transparent_lock_time_without_inputs', 'bundle_parse',
         'Transparent Effecting Data: lock_time is present only if tx_in_count > 0', r,
         required_bundle_types=(TRANSPARENT,))

    tx = T(); r = Raw(tx); r.entry(r.auths, TRANSPARENT)[2] = tx.transparent.inputs[0].auth()
    case('transparent_auth_count_mismatch', 'bundle_parse',
         'Bundle Definitions: tx_in_auth has tx_in_count elements (1 of 2)', r,
         required_bundle_types=(TRANSPARENT,))

    r = Raw(T()); r.drop(r.auths, TRANSPARENT)
    case('transparent_inputs_without_auth', 'consensus',
         'Bundle-local rules: tx_in_count > 0 requires an mAuthBundles entry', r)

    tx = T(); tx.transparent.inputs[0].sighashInfo = b'\x01'; r = Raw(tx)
    case('transparent_undefined_sighash_variant', 'consensus',
         'Sighash Variants: only variant 0 is defined for the transparent bundle', r)

    # Sapling

    r = Raw(S_OUT()); e = r.entry(r.auths, SAPLING); e[2] = b'\x00' * 32 + e[2]
    case('sapling_anchor_without_spends', 'bundle_parse',
         'Sapling Authorizing Data: anchorSapling is present iff nSpendsSapling > 0', r,
         required_bundle_types=(SAPLING,))

    r = Raw(S()); e = r.entry(r.auths, SAPLING); e[2] = e[2][:-(1 + 1 + 64)]
    case('sapling_missing_binding_signature', 'bundle_parse',
         'Sapling Authorizing Data: bindingSigSapling is present iff there are spends or outputs', r,
         required_bundle_types=(SAPLING,))

    r = Raw(S()); r.drop(r.auths, SAPLING)
    case('sapling_effects_without_auth', 'consensus',
         'Bundle-local rules: every Sapling effecting bundle has an mAuthBundles entry', r)

    # Orchard and Ironwood

    r = Raw(O()); e = r.entry(r.effects, ORCHARD); e[2] = e[2][:-1] + bytes([e[2][-1] | 0b1000])
    case('orchard_reserved_flag_bit', 'bundle_parse',
         'Orchard Protocol Effecting Data: flagsOrchard bits above enableCrossAddress are 0', r,
         required_bundle_types=(ORCHARD,))

    r = Raw(O()); e = r.entry(r.effects, ORCHARD); e[2] = e[2][:-1] + bytes([e[2][-1] | 0b100])
    case('orchard_cross_address_flag', 'consensus',
         'Bundle-local rules: enableCrossAddress is 0 in an Orchard bundle', r)

    tx = O(); b = tx.orchard; r = Raw(tx)
    r.entry(r.auths, ORCHARD)[2] = (
        bytes(b.anchor) + write_compact_size(len(b.proofs) - 1) + b.proofs[:-1] +
        r.entry(r.auths, ORCHARD)[2][32 + len(write_compact_size(len(b.proofs))) + len(b.proofs):])
    case('orchard_wrong_proof_size', 'bundle_parse',
         'Orchard Protocol Authorizing Data: sizeProofsOrchard = 2720 + 2272 * nActionsOrchard', r,
         required_bundle_types=(ORCHARD,))

    r = Raw(T()); r.add(r.effects, ORCHARD, write_compact_size(0))
    r.add(r.auths, ORCHARD, b'')
    case('orchard_empty_bundle', 'bundle_parse',
         'Orchard Protocol Bundles: an entry has nActionsOrchard > 0', r,
         required_bundle_types=(ORCHARD,))

    r.entry(r.effects, ORCHARD)[2] += b'\x03'
    case('orchard_flags_without_actions', 'bundle_parse',
         'Orchard Protocol Effecting Data: flagsOrchard is present iff nActionsOrchard > 0', r,
         required_bundle_types=(ORCHARD,))

    r = Raw(O()); r.drop(r.auths, ORCHARD)
    case('orchard_effects_without_auth', 'consensus',
         'Bundle-local rules: every Orchard effecting bundle has an mAuthBundles entry', r)

    r = Raw(O()); r.entry(r.auths, ORCHARD)[0] = IRONWOOD
    case('orchard_effects_with_ironwood_auth', 'parse',
         'Parsing Rules: each mAuthBundles entry has an mEffectBundles entry (Orchard auth relabelled Ironwood)', r)

    # A deposit into Ironwood, relabelled as Orchard (same encoding).
    r = Raw(shielded_tx(rand, 10000, n_t_in=1, ironwood=(1, 0b011, -50000)))
    for m in (r.deltas, r.effects, r.auths):
        r.entry(m, IRONWOOD)[0] = ORCHARD
        m.sort(key=lambda e: e[0])
    case('orchard_deposit', 'consensus',
         '[NU6.3 onward] the Orchard balancing value is nonnegative', r)

    # Coinbase

    def cb_with(effecting, base=None):
        r = Raw(base if base is not None else CB(0))
        r.entry(r.effects, COINBASE)[2] = effecting
        return r

    sigs = [(3, 1), (9, 2)]
    case('coinbase_signals_descending', 'bundle_parse',
         'Coinbase Effecting Data: signal codes strictly ascending',
         cb_with(coinbase_effecting(3500000, 156250000, [], b'', list(reversed(sigs)), b'\x11' * 16)),
         required_bundle_types=(COINBASE,))

    case('coinbase_signals_duplicate', 'bundle_parse',
         'Coinbase Effecting Data: signal codes strictly ascending (repeated code)',
         cb_with(coinbase_effecting(3500000, 156250000, [], b'', [(3, 1), (3, 2)], b'\x11' * 16)),
         required_bundle_types=(COINBASE,))

    case('coinbase_poll_digest_without_signals', 'bundle_parse',
         'Coinbase Effecting Data: pollDigest is present iff there are signals',
         cb_with(coinbase_effecting(3500000, 156250000, [], b'', [], b'\x11' * 16)),
         required_bundle_types=(COINBASE,))

    case('coinbase_data_too_long', 'bundle_parse',
         'Coinbase Effecting Data: coinbaseData is at most 94 bytes',
         cb_with(coinbase_effecting(3500000, 156250000, [], b'\x00' * 95, [], None)),
         required_bundle_types=(COINBASE,))

    case('coinbase_lockbox_ids_descending', 'bundle_parse',
         'Coinbase Effecting Data: lockboxId fields strictly ascending',
         cb_with(coinbase_effecting(3500000, 156250000, [(1, 12500000), (0, 18750000)], b'', [], None)),
         required_bundle_types=(COINBASE,))

    case('coinbase_lockbox_ids_duplicate', 'bundle_parse',
         'Coinbase Effecting Data: lockboxId fields strictly ascending (repeated identifier)',
         cb_with(coinbase_effecting(3500000, 156250000, [(0, 9375000), (0, 9375000)], b'', [], None)),
         required_bundle_types=(COINBASE,))

    case('coinbase_lockbox_zero_deposit', 'bundle_parse',
         'Coinbase Effecting Data: a zero-value deposit is elided from mLockboxDeposits',
         cb_with(coinbase_effecting(3500000, 156250000, [(0, 0)], b'', [], None)),
         required_bundle_types=(COINBASE,))

    case('coinbase_lockbox_deposits_exceed_subsidy', 'bundle_parse',
         'Coinbase Effecting Data: the deposits total at most blockSubsidy',
         cb_with(coinbase_effecting(3500000, 156250000, [(0, 100000000), (1, 56250001)], b'', [], None)),
         required_bundle_types=(COINBASE,))

    case('coinbase_lockbox_unassigned', 'consensus',
         'Cross-bundle and chain-context rules: every lockboxId is assigned in the Lockbox Identifier Registry',
         cb_with(coinbase_effecting(3500000, 156250000, [(0, 18750000), (2, 12500000)], b'', [], None)))

    # A coinbase whose transparent bundle spends an input; the output grows to keep the balance.
    tx = CB(0); r = Raw(tx)
    spent = TransparentInput(rand, 70000)
    outs = [TransparentOutput(rand, o.value + spent.amount) for o in tx.transparent.outputs]
    tb = TransparentBundle([spent], outs, 0)
    r.entry(r.effects, TRANSPARENT)[2] = tb.effecting()
    r.add(r.auths, TRANSPARENT, tb.auth())
    case('coinbase_spends_transparent_input', 'consensus',
         'Bundle-local rules: a coinbase transaction has tx_in_count = 0', r)

    # A coinbase with a Sapling spend; the transparent output takes the value released.
    tx = CB(0); r = Raw(tx); s = Raw(S())
    r.add(r.effects, SAPLING, s.entry(s.effects, SAPLING)[2])
    r.add(r.auths, SAPLING, s.entry(s.auths, SAPLING)[2])
    r.set_delta(SAPLING, 10000)
    outs = [TransparentOutput(rand, o.value + 10000) for o in tx.transparent.outputs]
    r.entry(r.effects, TRANSPARENT)[2] = TransparentBundle([], outs, None).effecting()
    r.set_delta(TRANSPARENT, r.delta(TRANSPARENT) - 10000)
    case('coinbase_sapling_spend', 'consensus',
         'Bundle-local rules: nSpendsSapling = 0 in a coinbase transaction', r)

    # A coinbase paying into Ironwood with enableSpends set.
    tx = CB(0); r = Raw(tx)
    iw = OrchardProtocolBundle(rand, IRONWOOD, 1, 0b011, -10000)
    r.add(r.effects, IRONWOOD, iw.effecting()); r.add(r.auths, IRONWOOD, iw.auth())
    r.set_delta(IRONWOOD, -10000)
    outs = [TransparentOutput(rand, o.value - 10000) for o in tx.transparent.outputs]
    r.entry(r.effects, TRANSPARENT)[2] = TransparentBundle([], outs, None).effecting()
    r.set_delta(TRANSPARENT, r.delta(TRANSPARENT) + 10000)
    case('coinbase_ironwood_enable_spends', 'consensus',
         'Bundle-local rules: enableSpends is 0 in every Orchard protocol bundle of a coinbase', r)

    # A coinbase whose fee entry is negative; the coinbase entry absorbs it.
    r = Raw(CB(0)); fee = r.delta(FEE)
    r.set_delta(FEE, -fee); r.set_delta(COINBASE, r.delta(COINBASE) + 2 * fee)
    case('coinbase_negative_fee', 'consensus',
         'Cross-bundle rules: a coinbase fee entry is nonnegative', r)

    # Balance

    r = Raw(T()); r.set_delta(FEE, r.delta(FEE) - 1)
    case('value_pool_deltas_unbalanced', 'consensus',
         'Cross-bundle rules: value pool deltas sum to 0 (fee entry off by one)', r)

    r = Raw(S_OUT()); fee = -r.delta(FEE)
    r.set_delta(FEE, fee); r.set_delta(SAPLING, r.delta(SAPLING) - 2 * fee)
    case('non_coinbase_positive_fee', 'consensus',
         'Cross-bundle rules: a non-coinbase fee entry is nonpositive', r)

    r = Raw(T()); r.set_delta(SAPLING, 5000); r.set_delta(FEE, r.delta(FEE) - 5000)
    case('sapling_delta_without_effect', 'consensus',
         'Bundle-local rules: a variant 0 Sapling delta has an mEffectBundles entry', r)

    return out


def main():
    args = render_args()

    from random import Random
    rng = Random(0x1a7a11d)
    def randbytes(l):
        ret = []
        while len(ret) < l:
            ret.append(rng.randrange(0, 256))
        return bytes(ret)
    rand = Rand(randbytes)

    test_vectors = vectors(rand)
    names = [v['name'] for v in test_vectors]
    assert len(names) == len(set(names))

    render_tv(
        args,
        'zcash_test_vectors/zip_0248_invalid',
        (
            ('name',  '&\'static str'),
            ('stage', '&\'static str'),
            ('required_bundle_types', '&\'static [u64]'),
            ('rule',  '&\'static str'),
            ('tx',    {'rust_type': '&\'static [u8]', 'bitcoin_flavoured': False}),
        ),
        test_vectors,
    )


if __name__ == '__main__':
    main()
