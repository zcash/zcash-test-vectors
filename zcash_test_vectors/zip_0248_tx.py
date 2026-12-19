#!/usr/bin/env python3
import sys; assert sys.version_info[0] >= 3, "Python 3 required."

# ZIP 248 (v7 extensible transaction format) test vectors.
#
# Follows the ZIP text (zcash/zips main, d9a4404, after zcash/zips#1502),
# using the shared ZIP 248 shielded effects digest helpers. Covers the envelope,
# value pool deltas, transparent, coinbase, Sapling, Orchard and Ironwood bundles, the txid and
# auth digests, and variant 0 signature digests for every signature.
#
# The transactions are well formed but not consensus-valid: proofs and signatures
# are random (curve points are valid encodings, so they parse)
# and activation is not considered (no ZIP says which bundle types are active
# when). `bundle_types` lists the types each transaction uses, so consumers can
# skip vectors containing types their implementation does not activate.

from hashlib import blake2b
import struct

from .orchard.pallas import Fp as PallasBase
from .output import render_args, render_tv
from .rand import Rand
from .sapling.jubjub import Fq
from .transaction import (
    MAX_MONEY, OrchardActionDescription, OutPoint, OutputDescription, RedJubjubSignature,
    RedPallasSignature, Script, SpendDescription,
)
from .utils import leos2ip
from .zc_utils import write_compact_size
from .zip_0248 import (
    legacy_transparent_children, orchard_effects_fields, pq_auth_digest, pq_coin, pq_effects_digest,
    sapling_effects_fields,
)


# The NU8 branch ID, and the v7 version group ID that ZIP 248 assigns.
V7_CONSENSUS_BRANCH_ID = 0x42E1_3092
V7_VERSION_GROUP_ID = 0x8787_A320
V7_TX_VERSION = 7

# v7 bundle type registry (variant 0 for all).
TRANSPARENT = 0
COINBASE = 1
SAPLING = 2
ORCHARD = 3
IRONWOOD = 4
FEE = 5
ZIP233 = 6

SIGHASH_VARIANT_0 = 0

# sizeProofsOrchard = 2720 + 2272 * nActionsOrchard.
ORCHARD_PROOF_BASE_SIZE = 2720
ORCHARD_PROOF_PER_ACTION_SIZE = 2272


def blake2b_256(personalization, data=b''):
    assert len(personalization) == 16
    h = blake2b(digest_size=32, person=personalization)
    h.update(data)
    return h.digest()


def bundle_id(bundle_type, bundle_variant=0):
    return write_compact_size(bundle_type) + write_compact_size(bundle_variant)


def bundle_data(bundle_type, payload, bundle_variant=0):
    return bundle_id(bundle_type, bundle_variant) + write_compact_size(len(payload)) + payload


def encode_envelope(header, deltas, effects, auths):
    """Encode the v7 maps in the supplied order without validating entries."""
    ret = header + write_compact_size(len(deltas))
    ret += b''.join(bundle_id(t, variant) + struct.pack('<q', value)
                    for t, variant, value in deltas)
    for entries in (effects, auths):
        ret += write_compact_size(len(entries))
        ret += b''.join(bundle_data(t, payload, variant) for t, variant, payload in entries)
    return ret


# Transparent bundle

class TransparentInput(object):
    """A transparent input, with the UTXO data it spends (not part of the encoding)."""

    def __init__(self, rand, amount, sighash_info=bytes([SIGHASH_VARIANT_0])):
        self.prevout = OutPoint(rand)
        self.nSequence = rand.u32()
        self.scriptSig = Script(rand)
        self.sighashInfo = sighash_info
        # Spent output.
        self.amount = amount
        self.scriptPubKey = Script(rand)

    def effecting(self):
        return bytes(self.prevout) + struct.pack('<I', self.nSequence)

    def auth(self):
        return write_compact_size(len(self.sighashInfo)) + self.sighashInfo + bytes(self.scriptSig)


class TransparentOutput(object):
    def __init__(self, rand, value):
        self.value = value
        self.scriptPubKey = Script(rand)

    def __bytes__(self):
        return struct.pack('<q', self.value) + bytes(self.scriptPubKey)


class PqOutput(object):
    """A format 0 PQ output with scheme 1 (Bonsai) and a random commitment."""

    def __init__(self, rand, value):
        self.value = value
        self.commitment = rand.b(32)

    def __bytes__(self):
        return pq_coin(self.value, self.commitment)


class PqInput(object):
    """A PQ input, with the PQ coin it spends (not part of the encoding)."""

    def __init__(self, rand, amount, sighash_info=bytes([SIGHASH_VARIANT_0])):
        self.prevout = OutPoint(rand)
        self.nSequence = rand.u32()
        self.scriptSig = Script(rand)
        self.sighashInfo = sighash_info
        # Spent PQ coin.
        self.amount = amount
        self.coin = PqOutput(rand, amount)

    def effecting(self):
        return bytes(self.prevout) + struct.pack('<I', self.nSequence)

    def auth(self):
        return write_compact_size(len(self.sighashInfo)) + self.sighashInfo + bytes(self.scriptSig)


class TransparentBundle(object):
    def __init__(self, inputs, outputs, lock_time, pq_inputs=(), pq_outputs=()):
        assert len(inputs) + len(outputs) + len(pq_inputs) + len(pq_outputs) > 0
        self.inputs = inputs
        self.outputs = outputs
        self.pq_inputs = list(pq_inputs)
        self.pq_outputs = list(pq_outputs)
        # Present iff tx_in_count + pq_in_count > 0.
        self.lock_time = lock_time if inputs or pq_inputs else None

    def effecting(self):
        ret = write_compact_size(len(self.inputs))
        ret += b''.join(i.effecting() for i in self.inputs)
        ret += write_compact_size(len(self.outputs))
        ret += b''.join(bytes(o) for o in self.outputs)
        ret += write_compact_size(len(self.pq_inputs))
        ret += b''.join(i.effecting() for i in self.pq_inputs)
        ret += write_compact_size(len(self.pq_outputs))
        ret += b''.join(bytes(o) for o in self.pq_outputs)
        if self.lock_time is not None:
            ret += struct.pack('<I', self.lock_time)
        return ret

    def auth(self):
        # Omitted when tx_in_count + pq_in_count = 0.
        if not self.inputs and not self.pq_inputs:
            return None
        return b''.join(i.auth() for i in [*self.inputs, *self.pq_inputs])

    def value_pool_delta(self):
        return (sum(i.amount for i in [*self.inputs, *self.pq_inputs]) -
                sum(o.value for o in [*self.outputs, *self.pq_outputs]))

    # T.3.0
    def effects_digest(self):
        children = legacy_transparent_children(
            [(bytes(i.prevout), i.nSequence) for i in self.inputs],
            [(o.value, o.scriptPubKey.raw()) for o in self.outputs],
        )
        pq = pq_effects_digest(
            [(bytes(i.prevout), i.nSequence) for i in self.pq_inputs],
            [bytes(o) for o in self.pq_outputs],
        )
        return blake2b_256(
            b'ZTxIdTranspaH_v7',
            children + pq + (struct.pack('<I', self.lock_time) if self.lock_time is not None else b''),
        )

    # A.1.0
    def auth_digest(self):
        legacy = b''.join(i.auth() for i in self.inputs)
        return blake2b_256(
            b'ZTxAuthTransH_v7',
            legacy + pq_auth_digest([i.scriptSig.raw() for i in self.pq_inputs]),
        )

    # S.7
    def signature_context(self, index):
        i = self.inputs[index]
        return (
            bytes(i.prevout) +
            struct.pack('<q', i.amount) +
            bytes(i.scriptPubKey) +
            struct.pack('<I', i.nSequence) +
            struct.pack('<H', index)
        )


# Coinbase bundle

class CoinbaseBundle(object):
    def __init__(self, block_height, block_subsidy, lockbox_deposits, coinbase_data, miner_signals, poll_digest):
        assert 1 <= block_height < 2**32
        ids = [lockbox_id for (lockbox_id, _) in lockbox_deposits]
        assert ids == sorted(set(ids))
        assert all(1 <= value <= MAX_MONEY for (_, value) in lockbox_deposits)
        assert sum(value for (_, value) in lockbox_deposits) <= block_subsidy
        assert len(coinbase_data) <= 94
        codes = [code for (code, _) in miner_signals]
        assert codes == sorted(set(codes))
        assert (poll_digest is not None) == (len(miner_signals) > 0)
        self.blockHeight = block_height
        self.blockSubsidy = block_subsidy
        self.mLockboxDeposits = lockbox_deposits
        self.coinbaseData = coinbase_data
        self.vMinerSignals = miner_signals
        self.pollDigest = poll_digest

    # The effecting data and T.3.1 preimage are the same fields in the same order.
    def effecting(self):
        ret = struct.pack('<I', self.blockHeight)
        ret += struct.pack('<Q', self.blockSubsidy)
        ret += write_compact_size(len(self.mLockboxDeposits))
        ret += b''.join(write_compact_size(lockbox_id) + struct.pack('<Q', value)
                        for (lockbox_id, value) in self.mLockboxDeposits)
        ret += write_compact_size(len(self.coinbaseData)) + self.coinbaseData
        ret += write_compact_size(len(self.vMinerSignals))
        ret += b''.join(bytes([code, level]) for (code, level) in self.vMinerSignals)
        if self.pollDigest is not None:
            ret += self.pollDigest
        return ret

    # T.3.1
    def effects_digest(self):
        return blake2b_256(b'ZTxIdCoinbasHash', self.effecting())

# Shielded bundles

def shielded_signature(sig, sighash_info=bytes([SIGHASH_VARIANT_0])):
    """SaplingSignature / OrchardSignature field encoding."""
    return write_compact_size(len(sighash_info)) + sighash_info + bytes(sig)


class SaplingBundle(object):
    def __init__(self, rand, n_spends, n_outputs, value_balance):
        assert n_spends + n_outputs > 0
        # Present iff nSpendsSapling > 0.
        self.anchor = Fq(leos2ip(rand.b(32))) if n_spends > 0 else None
        self.spends = [SpendDescription(rand, self.anchor) for _ in range(n_spends)]
        self.outputs = [OutputDescription(rand) for _ in range(n_outputs)]
        self.bindingSig = RedJubjubSignature(rand)
        self.value_balance = value_balance

    def effecting(self):
        ret = write_compact_size(len(self.spends))
        ret += b''.join(s.bytes_v5() for s in self.spends)
        ret += write_compact_size(len(self.outputs))
        ret += b''.join(o.bytes_v5() for o in self.outputs)
        return ret

    def auth(self):
        ret = bytes(self.anchor) if self.anchor is not None else b''
        ret += b''.join(bytes(s.proof) for s in self.spends)
        ret += b''.join(shielded_signature(s.spendAuthSig) for s in self.spends)
        ret += b''.join(bytes(o.proof) for o in self.outputs)
        ret += shielded_signature(self.bindingSig)
        return ret

    # T.3.2
    def effects_digest(self):
        return bytes(sapling_effects_fields(
            [(bytes(s.cv), s.nullifier, bytes(s.rk)) for s in self.spends],
            [(bytes(o.cv), bytes(o.cmu), bytes(o.ephemeralKey), o.encCiphertext, o.outCipherText)
             for o in self.outputs],
        ))

    # A.1.2
    def auth_digest(self):
        return blake2b_256(b'ZTxAuthSapliH_v7', self.auth())

    def spend_count(self):
        return len(self.spends)


# A.1.3 / A.1.4 authorizing digest personalizations.
ORCHARD_AUTH_PERSONALIZATIONS = {
    ORCHARD: b'ZTxAuthOrchaH_v7',
    IRONWOOD: b'ZTxAuthIrnwdHash',
}


class OrchardProtocolBundle(object):
    """An Orchard (type 3) or Ironwood (type 4) bundle; both share one encoding."""

    def __init__(self, rand, bundle_type, n_actions, flags, value_balance):
        assert n_actions > 0
        assert flags & ~0b111 == 0
        # enableCrossAddress is restricted to Ironwood.
        assert bundle_type == IRONWOOD or flags & 0b100 == 0
        # NU6.3 onward: value may leave the Orchard pool but not enter it.
        assert bundle_type == IRONWOOD or value_balance >= 0
        self.bundle_type = bundle_type
        self.actions = [OrchardActionDescription(rand) for _ in range(n_actions)]
        self.flags = flags
        self.anchor = PallasBase(leos2ip(rand.b(32)))
        self.proofs = rand.b(ORCHARD_PROOF_BASE_SIZE + ORCHARD_PROOF_PER_ACTION_SIZE * n_actions)
        self.bindingSig = RedPallasSignature(rand)
        self.value_balance = value_balance

    def effecting(self):
        return (
            write_compact_size(len(self.actions)) +
            b''.join(bytes(a) for a in self.actions) +
            bytes([self.flags])
        )

    def auth(self):
        return (
            bytes(self.anchor) +
            write_compact_size(len(self.proofs)) + self.proofs +
            b''.join(shielded_signature(a.spendAuthSig) for a in self.actions) +
            shielded_signature(self.bindingSig)
        )

    def effects_digest(self):
        return bytes(orchard_effects_fields(
            [(bytes(a.cv), bytes(a.nullifier), bytes(a.rk), bytes(a.cmx), bytes(a.ephemeralKey),
              a.encCiphertext, a.outCiphertext) for a in self.actions],
            self.flags,
            ironwood=self.bundle_type == IRONWOOD,
        ))

    # A.1.3 commits to proofsOrchard without its sizeProofsOrchard prefix.
    def auth_digest(self):
        auth = ORCHARD_AUTH_PERSONALIZATIONS[self.bundle_type]
        return blake2b_256(auth,
            bytes(self.anchor) +
            self.proofs +
            b''.join(shielded_signature(a.spendAuthSig) for a in self.actions) +
            shielded_signature(self.bindingSig))

    def spend_count(self):
        return len(self.actions)


# Transaction

class TransactionV7(object):
    def __init__(self, expiry_height, transparent=None, coinbase=None, sapling=None, orchard=None,
                 ironwood=None, fee=0, zip233_amount=0,
                 coinbase_delta=0, consensus_branch_id=V7_CONSENSUS_BRANCH_ID,
                 version_group_id=V7_VERSION_GROUP_ID):
        self.nVersionGroupId = version_group_id
        self.nConsensusBranchId = consensus_branch_id
        self.nExpiryHeight = expiry_height
        self.transparent = transparent
        self.coinbase = coinbase
        self.sapling = sapling
        self.orchard = orchard
        self.ironwood = ironwood
        if coinbase is not None:
            assert sapling is None or sapling.spend_count() == 0
            for b in (orchard, ironwood):
                assert b is None or b.flags & 0b001 == 0

        deltas = {}
        if transparent is not None:
            deltas[TRANSPARENT] = transparent.value_pool_delta()
        if coinbase is not None:
            deltas[COINBASE] = coinbase_delta
        for (t, b) in self.shielded_bundles():
            deltas[t] = b.value_balance
        # Fees enter a coinbase transaction and leave any other transaction.
        deltas[FEE] = fee if coinbase is not None else -fee
        deltas[ZIP233] = -zip233_amount
        # Zero entries are elided.
        self.valuePoolDeltas = {k: v for (k, v) in sorted(deltas.items()) if v != 0}
        assert sum(self.valuePoolDeltas.values()) == 0, "value pool deltas must balance"

    def shielded_bundles(self):
        return [(t, b) for (t, b) in
                ((SAPLING, self.sapling), (ORCHARD, self.orchard), (IRONWOOD, self.ironwood))
                if b is not None]

    def header(self):
        return struct.pack('<I', (1 << 31) | V7_TX_VERSION)

    def effect_bundles(self):
        ret = []
        if self.transparent is not None:
            ret.append((TRANSPARENT, self.transparent.effecting(), self.transparent.effects_digest()))
        if self.coinbase is not None:
            ret.append((COINBASE, self.coinbase.effecting(), self.coinbase.effects_digest()))
        for (t, b) in self.shielded_bundles():
            ret.append((t, b.effecting(), b.effects_digest()))
        return ret

    def bundle_types(self):
        return sorted(set(self.valuePoolDeltas) | {t for (t, _, _) in self.effect_bundles()})

    def auth_bundles(self):
        ret = []
        if self.transparent is not None and self.transparent.auth() is not None:
            ret.append((TRANSPARENT, self.transparent.auth(), self.transparent.auth_digest()))
        for (t, b) in self.shielded_bundles():
            ret.append((t, b.auth(), b.auth_digest()))
        return ret

    def __bytes__(self):
        header = self.header() + struct.pack(
            '<III', self.nVersionGroupId, self.nConsensusBranchId, self.nExpiryHeight,
        )
        return encode_envelope(
            header,
            [(t, 0, value) for t, value in self.valuePoolDeltas.items()],
            [(t, 0, payload) for t, payload, _ in self.effect_bundles()],
            [(t, 0, payload) for t, payload, _ in self.auth_bundles()],
        )

    # T.1
    def header_digest(self):
        return blake2b_256(
            b'ZTxIdHeadersH_v7',
            self.header() +
            struct.pack('<I', self.nVersionGroupId) +
            struct.pack('<I', self.nConsensusBranchId) +
            struct.pack('<I', self.nExpiryHeight),
        )

    # T.2
    def value_pool_deltas_digest(self):
        return blake2b_256(
            b'ZTxIdVPDeltaHash',
            b''.join(bundle_id(t) + struct.pack('<q', v) for (t, v) in self.valuePoolDeltas.items()),
        )

    # T.3
    def effects_bundles_digest(self):
        return blake2b_256(
            b'ZTxIdEffBnd_Hash',
            b''.join(bundle_id(t) + d for (t, _, d) in self.effect_bundles()),
        )

    def txid_digest(self):
        return blake2b_256(
            b'ZcashTxHash_' + struct.pack('<I', self.nConsensusBranchId),
            self.header_digest() + self.value_pool_deltas_digest() + self.effects_bundles_digest(),
        )

    # A.1
    def auth_bundles_digest(self):
        return blake2b_256(
            b'ZTxAuthBnd__Hash',
            b''.join(bundle_id(t) + d for (t, _, d) in self.auth_bundles()),
        )

    def auth_digest(self):
        return blake2b_256(
            b'ZTxAuthHash_' + struct.pack('<I', self.nConsensusBranchId),
            self.auth_bundles_digest(),
        )

    def transparent_inputs(self):
        return [] if self.transparent is None else self.transparent.inputs

    # S.3
    def amounts_sig_digest(self):
        return blake2b_256(
            b'ZTxTrAmountsHash',
            b''.join(struct.pack('<q', i.amount) for i in self.transparent_inputs()),
        )

    # S.4
    def scriptpubkeys_sig_digest(self):
        return blake2b_256(
            b'ZTxTrScriptsHash',
            b''.join(bytes(i.scriptPubKey) for i in self.transparent_inputs()),
        )

    # S.4b
    def pq_spent_outputs_sig_digest(self):
        pq_inputs = [] if self.transparent is None else self.transparent.pq_inputs
        return blake2b_256(b'ZTxPqSpentOutHsh', b''.join(bytes(i.coin) for i in pq_inputs))

    def signature_digest(self, bundle_type, signature_context, bundle_variant=0):
        return blake2b_256(
            b'ZcashSigHash_v7_',
            bytes([SIGHASH_VARIANT_0]) +
            self.txid_digest() +
            self.amounts_sig_digest() +
            self.scriptpubkeys_sig_digest() +
            self.pq_spent_outputs_sig_digest() +
            bundle_id(bundle_type, bundle_variant) +
            signature_context,
        )

    def transparent_sighashes(self):
        return [
            self.signature_digest(TRANSPARENT, self.transparent.signature_context(n))
            for n in range(len(self.transparent_inputs()))
        ]

    def spend_auth_sighashes(self, bundle_type):
        b = dict(self.shielded_bundles()).get(bundle_type)
        n = 0 if b is None else b.spend_count()
        return [self.signature_digest(bundle_type, struct.pack('<H', i)) for i in range(n)]

    def binding_sighash(self, bundle_type):
        if bundle_type not in dict(self.shielded_bundles()):
            return None
        return self.signature_digest(bundle_type, b'')


# Scenarios

def pq_tx(rand, n_in, n_out, n_pq_in, n_pq_out, fee=10000):
    total = rand.u64() % (MAX_MONEY // 16) + fee
    ins = random_amounts(rand, total, n_in + n_pq_in)
    outs = random_amounts(rand, total - fee, n_out + n_pq_out)
    return TransactionV7(rand.u32() % 500000000, fee=fee, transparent=TransparentBundle(
        [TransparentInput(rand, a) for a in ins[:n_in]],
        [TransparentOutput(rand, a) for a in outs[:n_out]],
        rand.u32(),
        [PqInput(rand, a) for a in ins[n_in:]],
        [PqOutput(rand, a) for a in outs[n_out:]],
    ))


def random_amounts(rand, total, count):
    """Splits total into count nonnegative amounts."""
    if count == 0:
        assert total == 0
        return []
    cuts = sorted(rand.u64() % (total + 1) for _ in range(count - 1))
    bounds = [0] + cuts + [total]
    return [bounds[k + 1] - bounds[k] for k in range(count)]


def transparent_tx(rand, n_inputs, n_outputs, fee, zip233_amount=0):
    if n_outputs == 0:
        # Everything goes to the fee and the burn.
        in_amounts = random_amounts(rand, fee + zip233_amount, n_inputs)
    else:
        in_amounts = [rand.u64() % (MAX_MONEY // 16) + fee + zip233_amount for _ in range(n_inputs)]
    out_total = sum(in_amounts) - fee - zip233_amount
    out_amounts = random_amounts(rand, out_total, n_outputs)
    inputs = [TransparentInput(rand, a) for a in in_amounts]
    outputs = [TransparentOutput(rand, a) for a in out_amounts]
    bundle = TransparentBundle(inputs, outputs, rand.u32())
    return TransactionV7(rand.u32() % 500000000, transparent=bundle, fee=fee, zip233_amount=zip233_amount)


def coinbase_tx(rand, height, fees, n_outputs, lockboxes, n_signals, shielded=()):
    """lockboxes: (lockbox identifier, percentage of the subsidy) pairs.
    shielded: (bundle_type, count) pairs; outputs only, as a coinbase cannot spend."""
    subsidy = 156250000
    deposits = [(lockbox_id, subsidy * percent // 100) for (lockbox_id, percent) in lockboxes]
    lockbox = sum(value for (_, value) in deposits)
    # ZIP 235: 60% of fees are removed from circulation.
    nsm_fee_contribution = fees * 6 // 10
    coinbase_delta = subsidy - lockbox - nsm_fee_contribution
    out_total = coinbase_delta + fees
    signals = [(code, rand.u8()) for code in sorted(rand.u8() for _ in range(n_signals))]
    signals = list(dict(signals).items())
    bundle = CoinbaseBundle(
        height, subsidy, deposits, rand.b(rand.u8() % 95),
        signals, rand.b(16) if signals else None,
    )
    amounts = random_amounts(rand, out_total, n_outputs + len(shielded))
    outputs = [TransparentOutput(rand, a) for a in amounts[:n_outputs]]
    bundles = {}
    for ((t, count), a) in zip(shielded, amounts[n_outputs:]):
        if t == SAPLING:
            bundles[t] = SaplingBundle(rand, 0, count, -a)
        else:
            # enableOutputs only.
            bundles[t] = OrchardProtocolBundle(rand, t, count, 0b010, -a)
    return TransactionV7(
        height,
        transparent=TransparentBundle([], outputs, None) if outputs else None,
        coinbase=bundle,
        sapling=bundles.get(SAPLING),
        orchard=bundles.get(ORCHARD),
        ironwood=bundles.get(IRONWOOD),
        fee=fees,
        coinbase_delta=coinbase_delta,
    )


def shielded_tx(rand, fee, n_t_in=0, n_t_out=0, sapling=None, orchard=None, ironwood=None):
    """sapling: (spends, outputs, value_balance); orchard and ironwood: (actions, flags, value_balance).
    Transparent amounts are chosen so that the deltas balance."""
    sapling = SaplingBundle(rand, *sapling) if sapling else None
    orchard = OrchardProtocolBundle(rand, ORCHARD, *orchard) if orchard else None
    ironwood = OrchardProtocolBundle(rand, IRONWOOD, *ironwood) if ironwood else None
    shielded_total = sum(b.value_balance for b in (sapling, orchard, ironwood) if b is not None)
    t_delta = fee - shielded_total
    transparent = None
    if n_t_in or n_t_out:
        if n_t_in == 0:
            in_amounts = []
        elif n_t_out == 0:
            in_amounts = random_amounts(rand, t_delta, n_t_in)
        else:
            in_amounts = random_amounts(rand, rand.u64() % (MAX_MONEY // 16) + max(t_delta, 0), n_t_in)
        out_amounts = random_amounts(rand, sum(in_amounts) - t_delta, n_t_out)
        transparent = TransparentBundle(
            [TransparentInput(rand, a) for a in in_amounts],
            [TransparentOutput(rand, a) for a in out_amounts],
            rand.u32(),
        )
    else:
        assert t_delta == 0
    return TransactionV7(
        rand.u32() % 500000000,
        transparent=transparent, sapling=sapling, orchard=orchard, ironwood=ironwood, fee=fee,
    )


def main():
    args = render_args()

    from random import Random
    rng = Random(0xabad533d)
    def randbytes(l):
        ret = []
        while len(ret) < l:
            ret.append(rng.randrange(0, 256))
        return bytes(ret)
    rand = Rand(randbytes)

    scenarios = [
        ('transparent_1in_1out', transparent_tx(rand, 1, 1, fee=10000)),
        ('transparent_2in_3out', transparent_tx(rand, 2, 3, fee=15000)),
        ('transparent_1in_0out_burn', transparent_tx(rand, 1, 0, fee=10000, zip233_amount=50000)),
        ('transparent_1in_1out_burn', transparent_tx(rand, 1, 1, fee=10000, zip233_amount=1)),
        ('coinbase_no_signals', coinbase_tx(rand, 3500000, fees=0, n_outputs=1, lockboxes=[], n_signals=0)),
        ('coinbase_fees_lockbox', coinbase_tx(rand, 3500001, fees=123456, n_outputs=2, lockboxes=[(0, 12)], n_signals=0)),
        ('coinbase_signals', coinbase_tx(rand, 3500002, fees=10000, n_outputs=3, lockboxes=[(0, 12), (1, 8)], n_signals=3)),
        ('sapling_1spend_2out', shielded_tx(rand, 10000, sapling=(1, 2, 10000))),
        ('sapling_shield_0spend_1out', shielded_tx(rand, 10000, n_t_in=1, sapling=(0, 1, -50000))),
        ('sapling_unshield_2spend_0out', shielded_tx(rand, 10000, n_t_out=1, sapling=(2, 0, 80000))),
        ('orchard_2actions', shielded_tx(rand, 10000, orchard=(2, 0b011, 10000))),
        ('ironwood_3actions_cross_address', shielded_tx(rand, 15000, ironwood=(3, 0b111, 15000))),
        ('orchard_to_ironwood', shielded_tx(rand, 10000, orchard=(1, 0b001, 1000000), ironwood=(1, 0b010, -990000))),
        ('all_pools', shielded_tx(rand, 15000, n_t_in=1, n_t_out=1, sapling=(1, 1, 20000),
                                  orchard=(1, 0b011, 5000), ironwood=(2, 0b111, 30000))),
        ('coinbase_shielded_outputs', coinbase_tx(rand, 3500003, fees=25000, n_outputs=1, lockboxes=[(0, 12)],
                                                  n_signals=0, shielded=((SAPLING, 1), (IRONWOOD, 2)))),
        ('pq_output', pq_tx(rand, 1, 0, 0, 1)),
        ('pq_output_mixed', pq_tx(rand, 2, 2, 0, 3)),
        ('pq_input', pq_tx(rand, 0, 1, 1, 0)),
        ('pq_only', pq_tx(rand, 0, 0, 2, 2)),
        ('pq_mixed', pq_tx(rand, 2, 1, 3, 2)),
    ]

    test_vectors = []
    for (name, tx) in scenarios:
        inputs = tx.transparent_inputs()
        test_vectors.append({
            'scenario': name,
            'bundle_types': tx.bundle_types(),
            'tx': bytes(tx),
            'txid': tx.txid_digest(),
            'auth_digest': tx.auth_digest(),
            'amounts': [i.amount for i in inputs],
            'script_pubkeys': [i.scriptPubKey.raw() for i in inputs],
            'pq_spent_coins': [bytes(i.coin) for i in ([] if tx.transparent is None else tx.transparent.pq_inputs)],
            'transparent_sighashes': tx.transparent_sighashes(),
            'sapling_spend_sighashes': tx.spend_auth_sighashes(SAPLING),
            'sapling_binding_sighash': tx.binding_sighash(SAPLING),
            'orchard_spend_sighashes': tx.spend_auth_sighashes(ORCHARD),
            'orchard_binding_sighash': tx.binding_sighash(ORCHARD),
            'ironwood_spend_sighashes': tx.spend_auth_sighashes(IRONWOOD),
            'ironwood_binding_sighash': tx.binding_sighash(IRONWOOD),
        })

    render_tv(
        args,
        'zcash_test_vectors/zip_0248_tx',
        (
            ('scenario',              '&\'static str'),
            ('bundle_types',          '&\'static [u64]'),
            ('tx',                    {'rust_type': '&\'static [u8]', 'bitcoin_flavoured': False}),
            ('txid',                  '[u8; 32]'),
            ('auth_digest',           '[u8; 32]'),
            ('amounts',               '&\'static [i64]'),
            ('script_pubkeys',        {'rust_type': '&\'static [&\'static [u8]]', 'bitcoin_flavoured': False}),
            ('pq_spent_coins',        {'rust_type': '&\'static [&\'static [u8]]', 'bitcoin_flavoured': False}),
            ('transparent_sighashes', '&\'static [[u8; 32]]'),
            ('sapling_spend_sighashes',  '&\'static [[u8; 32]]'),
            ('sapling_binding_sighash',  'Option<[u8; 32]>'),
            ('orchard_spend_sighashes',  '&\'static [[u8; 32]]'),
            ('orchard_binding_sighash',  'Option<[u8; 32]>'),
            ('ironwood_spend_sighashes', '&\'static [[u8; 32]]'),
            ('ironwood_binding_sighash', 'Option<[u8; 32]>'),
        ),
        test_vectors,
    )


if __name__ == '__main__':
    main()
