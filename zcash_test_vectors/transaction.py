import struct

from .orchard.pallas import (
    Fp as PallasBase,
    Scalar as PallasScalar,
)
from .orchard.sinsemilla import group_hash as pallas_group_hash
from .sapling.generators import find_group_hash, SPENDING_KEY_BASE
from .sapling.jubjub import (
    Fq,
    Point,
    Fr as JubjubScalar,
)
from .utils import leos2ip, i2leosp
from .zc_utils import write_compact_size

MAX_MONEY = 21000000 * 100000000
TX_EXPIRY_HEIGHT_THRESHOLD = 500000000

OVERWINTER_VERSION_GROUP_ID = 0x03C48270
OVERWINTER_TX_VERSION = 3

SAPLING_VERSION_GROUP_ID = 0x892F2085
SAPLING_TX_VERSION = 4

NU5_VERSION_GROUP_ID = 0x26A7270A
NU5_TX_VERSION = 5

V6_TX_VERSION = 6
V6_VERSION_GROUP_ID = 0xD884B698
ORCHARD_PROOF_BASE_SIZE = 2720
ORCHARD_PROOF_PER_ACTION_SIZE = 2272

# Sapling note magic values, copied from src/zcash/Zcash.h
NOTEENCRYPTION_AUTH_BYTES = 16
ZC_NOTEPLAINTEXT_LEADING = 1
ZC_V_SIZE = 8
ZC_RHO_SIZE = 32
ZC_R_SIZE = 32
ZC_MEMO_SIZE = 512
ZC_DIVERSIFIER_SIZE = 11
ZC_JUBJUB_POINT_SIZE = 32
ZC_JUBJUB_SCALAR_SIZE = 32
ZC_NOTEPLAINTEXT_SIZE = ZC_NOTEPLAINTEXT_LEADING + ZC_V_SIZE + ZC_RHO_SIZE + ZC_R_SIZE + ZC_MEMO_SIZE
ZC_SAPLING_ENCPLAINTEXT_SIZE = ZC_NOTEPLAINTEXT_LEADING + ZC_DIVERSIFIER_SIZE + ZC_V_SIZE + ZC_R_SIZE + ZC_MEMO_SIZE
ZC_SAPLING_OUTPLAINTEXT_SIZE = ZC_JUBJUB_POINT_SIZE + ZC_JUBJUB_SCALAR_SIZE
ZC_SAPLING_ENCCIPHERTEXT_SIZE = ZC_SAPLING_ENCPLAINTEXT_SIZE + NOTEENCRYPTION_AUTH_BYTES
ZC_SAPLING_OUTCIPHERTEXT_SIZE = ZC_SAPLING_OUTPLAINTEXT_SIZE + NOTEENCRYPTION_AUTH_BYTES

def signed_amount(rand):
    valueRand = rand.u64()
    if valueRand & 0x8000000000000000:
        return (valueRand % (MAX_MONEY + 1)) - MAX_MONEY
    else:
        return valueRand % (MAX_MONEY + 1)

# BN254 encoding of G1 elements. p[1] is big-endian.
def pack_g1(p):
    return struct.pack('B', 0x02 | (1 if p[0] else 0)) + p[1]

# BN254 encoding of G2 elements. p[1] is big-endian.
def pack_g2(p):
    return struct.pack('B', 0x0a | (1 if p[0] else 0)) + p[1]

class PHGRProof(object):
    def __init__(self, rand):
        self.g_A = (rand.bool(), rand.b(32))
        self.g_A_prime = (rand.bool(), rand.b(32))
        self.g_B = (rand.bool(), rand.b(64))
        self.g_B_prime = (rand.bool(), rand.b(32))
        self.g_C = (rand.bool(), rand.b(32))
        self.g_C_prime = (rand.bool(), rand.b(32))
        self.g_K = (rand.bool(), rand.b(32))
        self.g_H = (rand.bool(), rand.b(32))

    def __bytes__(self):
        return (
            pack_g1(self.g_A) +
            pack_g1(self.g_A_prime) +
            pack_g2(self.g_B) +
            pack_g1(self.g_B_prime) +
            pack_g1(self.g_C) +
            pack_g1(self.g_C_prime) +
            pack_g1(self.g_K) +
            pack_g1(self.g_H)
        )

class GrothProof(object):
    def __init__(self, rand):
        self.g_A = rand.b(48)
        self.g_B = rand.b(96)
        self.g_C = rand.b(48)

    def __bytes__(self):
        return (
            self.g_A +
            self.g_B +
            self.g_C
        )

class RedJubjubSignature(object):
    def __init__(self, rand):
        self.R = find_group_hash(b'TVRandPt', rand.b(32))
        self.S = JubjubScalar(leos2ip(rand.b(32)))

    def __bytes__(self):
        return (
            bytes(self.R) +
            bytes(self.S)
        )

class RedPallasSignature(object):
    def __init__(self, rand):
        self.R = pallas_group_hash(b'TVRandPt', rand.b(32))
        self.S = PallasScalar(leos2ip(rand.b(32)))

    def __bytes__(self):
        return (
            bytes(self.R) +
            bytes(self.S)
        )

class SpendDescription(object):
    def __init__(self, rand, anchor=None):
        self.cv = find_group_hash(b'TVRandPt', rand.b(32))
        self.anchor = Fq(leos2ip(rand.b(32))) if anchor is None else anchor
        self.nullifier = rand.b(32)
        self.rk = Point.rand(rand)
        self.proof = GrothProof(rand)
        self.spendAuthSig = rand.b(64) if anchor is None else RedJubjubSignature(rand) # Invalid

    def bytes_v5(self):
        return (
            bytes(self.cv) +
            self.nullifier +
            bytes(self.rk)
        )

    def __bytes__(self):
        return (
            bytes(self.cv) +
            bytes(self.anchor) +
            self.nullifier +
            bytes(self.rk) +
            bytes(self.proof) +
            self.spendAuthSig
        )

class OutputDescription(object):
    def __init__(self, rand):
        self.cv = find_group_hash(b'TVRandPt', rand.b(32))
        self.cmu = Fq(leos2ip(rand.b(32)))
        self.ephemeralKey = find_group_hash(b'TVRandPt', rand.b(32))
        self.encCiphertext = rand.b(ZC_SAPLING_ENCCIPHERTEXT_SIZE)
        self.outCipherText = rand.b(ZC_SAPLING_OUTCIPHERTEXT_SIZE)
        self.proof = GrothProof(rand)

    def bytes_v5(self):
        return (
            bytes(self.cv) +
            bytes(self.cmu) +
            bytes(self.ephemeralKey) +
            self.encCiphertext +
            self.outCipherText
        )

    def __bytes__(self):
        return (
            self.bytes_v5() +
            bytes(self.proof)
        )

class OrchardActionDescription(object):
    def __init__(self, rand):
        # We don't need to take account of whether this is a coinbase transaction,
        # because we're only generating random fields.
        self.cv = pallas_group_hash(b'TVRandPt', rand.b(32))
        self.nullifier = PallasBase(leos2ip(rand.b(32)))
        self.rk = pallas_group_hash(b'TVRandPt', rand.b(32))
        self.cmx = PallasBase(leos2ip(rand.b(32)))
        self.ephemeralKey = pallas_group_hash(b'TVRandPt', rand.b(32))
        self.encCiphertext = rand.b(ZC_SAPLING_ENCCIPHERTEXT_SIZE)
        self.outCiphertext = rand.b(ZC_SAPLING_OUTCIPHERTEXT_SIZE)
        self.spendAuthSig = RedPallasSignature(rand)

    def __bytes__(self):
        return (
            bytes(self.cv) +
            bytes(self.nullifier) +
            bytes(self.rk) +
            bytes(self.cmx) +
            bytes(self.ephemeralKey) +
            self.encCiphertext +
            self.outCiphertext
        )

class JoinSplit(object):
    def __init__(self, rand, fUseGroth = False):
        self.vpub_old = 0
        self.vpub_new = 0
        self.anchor = rand.b(32)
        self.nullifiers = (rand.b(32), rand.b(32))
        self.commitments = (rand.b(32), rand.b(32))
        self.ephemeralKey = rand.b(32)
        self.randomSeed = rand.b(32)
        self.macs = (rand.b(32), rand.b(32))
        self.proof = GrothProof(rand) if fUseGroth else PHGRProof(rand)
        self.ciphertexts = (rand.b(601), rand.b(601))

    def __bytes__(self):
        return (
            struct.pack('<Q', self.vpub_old) +
            struct.pack('<Q', self.vpub_new) +
            self.anchor +
            b''.join(self.nullifiers) +
            b''.join(self.commitments) +
            self.ephemeralKey +
            self.randomSeed +
            b''.join(self.macs) +
            bytes(self.proof) +
            b''.join(self.ciphertexts)
        )


RAND_OPCODES = [
    0x00, # OP_FALSE,
    0x51, # OP_1,
    0x52, # OP_2,
    0x53, # OP_3,
    0xac, # OP_CHECKSIG,
    0x63, # OP_IF,
    0x65, # OP_VERIF,
    0x6a, # OP_RETURN,
]

class Script(object):
    def __init__(self, rand=None):
        if rand is not None:
            self._script = bytes([
                rand.a(RAND_OPCODES) for i in range(rand.i8() % 10)
            ])

    @staticmethod
    def from_bytes(b):
        assert isinstance(b, bytes)
        script = Script()
        script._script = b
        return script

    @staticmethod
    def coinbase_from_height(height):
        assert height >= 0
        if height == 0:
            enc_height = b'\x00'
        elif height <= 16:
            enc_height = bytes([0x50 + height])
        elif height <= 0x7F:
            enc_height = b'\x01' + i2leosp( 8, height)
        elif height <= 0x7FFF:
            enc_height = b'\x02' + i2leosp(16, height)
        elif height <= 0x7FFFFF:
            enc_height = b'\x03' + i2leosp(24, height)
        elif height <= 0x7FFFFFFF:
            enc_height = b'\x04' + i2leosp(32, height)
        else:
            assert height <= 0x7FFFFFFFFF
            enc_height = b'\x05' + i2leosp(40, height)

        # zcashd adds an OP_0
        return Script.from_bytes(enc_height + b'\x00')

    def raw(self):
        return self._script

    def __bytes__(self):
        return write_compact_size(len(self._script)) + self._script


class OutPoint(object):
    def __init__(self, rand=None):
        if rand is not None:
            self.txid = rand.b(32)
            self.n = rand.u32()

    @staticmethod
    def from_components(txid, n):
        outpoint = OutPoint()
        outpoint.txid = txid
        outpoint.n = n
        return outpoint

    def __bytes__(self):
        return self.txid + struct.pack('<I', self.n)


class TxIn(object):
    def __init__(self, rand=None):
        if rand is not None:
            self.prevout = OutPoint(rand)
            self.scriptSig = Script(rand)
            self.nSequence = rand.u32()

    @staticmethod
    def from_components(prevout, scriptSig, nSequence):
        txin = TxIn()
        txin.prevout = prevout
        txin.scriptSig = scriptSig
        txin.nSequence = nSequence
        return txin

    def __bytes__(self):
        return (
            bytes(self.prevout) +
            bytes(self.scriptSig) +
            struct.pack('<I', self.nSequence)
        )


class TxOut(object):
    def __init__(self, rand):
        self.nValue = rand.u64() % (MAX_MONEY + 1)
        self.scriptPubKey = Script(rand)

    def __bytes__(self):
        return struct.pack('<Q', self.nValue) + bytes(self.scriptPubKey)


class LegacyTransaction(object):
    def __init__(self, rand, version):
        if version == OVERWINTER_TX_VERSION:
            self.fOverwintered = True
            self.nVersionGroupId = OVERWINTER_VERSION_GROUP_ID
            self.nVersion = OVERWINTER_TX_VERSION
        elif version == SAPLING_TX_VERSION:
            self.fOverwintered = True
            self.nVersionGroupId = SAPLING_VERSION_GROUP_ID
            self.nVersion = SAPLING_TX_VERSION
        else:
            self.fOverwintered = False
            if version in (1, 2):
                self.nVersion = version
            else:
                self.nVersion = max(1, rand.u32() & ((1 << 31) - 1))

        self.vin = []
        for i in range(rand.i8() % 3):
            self.vin.append(TxIn(rand))

        self.vout = []
        for i in range(rand.i8() % 3):
            self.vout.append(TxOut(rand))

        self.nLockTime = rand.u32()
        self.nExpiryHeight = rand.u32() % TX_EXPIRY_HEIGHT_THRESHOLD
        if self.nVersion >= SAPLING_TX_VERSION:
            self.valueBalance = signed_amount(rand)

        self.vShieldedSpends = []
        self.vShieldedOutputs = []
        if self.nVersion >= SAPLING_TX_VERSION:
            for _ in range(rand.i8() % 5):
                self.vShieldedSpends.append(SpendDescription(rand))
            for _ in range(rand.i8() % 5):
                self.vShieldedOutputs.append(OutputDescription(rand))

        self.vJoinSplit = []
        if self.nVersion >= 2:
            for i in range(rand.i8() % 3):
                self.vJoinSplit.append(JoinSplit(rand, self.fOverwintered and self.nVersion >= SAPLING_TX_VERSION))
            if len(self.vJoinSplit) > 0:
                self.joinSplitPubKey = rand.b(32) # Potentially invalid
                self.joinSplitSig = rand.b(64) # Invalid

        if self.nVersion >= SAPLING_TX_VERSION:
            self.bindingSig = rand.b(64) # Invalid

    def version_field(self):
        return self.nVersion | (1 << 31 if self.fOverwintered else 0)

    def __bytes__(self):
        ret = b''
        ret += struct.pack('<I', self.version_field())
        if self.fOverwintered:
            ret += struct.pack('<I', self.nVersionGroupId)

        isOverwinterV3 = \
            self.fOverwintered and \
            self.nVersionGroupId == OVERWINTER_VERSION_GROUP_ID and \
            self.nVersion == OVERWINTER_TX_VERSION

        isSaplingV4 = \
            self.fOverwintered and \
            self.nVersionGroupId == SAPLING_VERSION_GROUP_ID and \
            self.nVersion == SAPLING_TX_VERSION

        ret += write_compact_size(len(self.vin))
        for x in self.vin:
            ret += bytes(x)

        ret += write_compact_size(len(self.vout))
        for x in self.vout:
            ret += bytes(x)

        ret += struct.pack('<I', self.nLockTime)
        if isOverwinterV3 or isSaplingV4:
            ret += struct.pack('<I', self.nExpiryHeight)

        if isSaplingV4:
            ret += struct.pack('<q', self.valueBalance)
            ret += write_compact_size(len(self.vShieldedSpends))
            for desc in self.vShieldedSpends:
                ret += bytes(desc)
            ret += write_compact_size(len(self.vShieldedOutputs))
            for desc in self.vShieldedOutputs:
                ret += bytes(desc)

        if self.nVersion >= 2:
            ret += write_compact_size(len(self.vJoinSplit))
            for jsdesc in self.vJoinSplit:
                ret += bytes(jsdesc)
            if len(self.vJoinSplit) > 0:
                ret += self.joinSplitPubKey
                ret += self.joinSplitSig

        if isSaplingV4 and not (len(self.vShieldedSpends) == 0 and len(self.vShieldedOutputs) == 0):
            ret += self.bindingSig

        return ret


class TransactionV5(object):
    def __init__(self, rand, consensus_branch_id):
        # Decide which transaction parts will be generated.
        flip_coins_result = rand.u8()

        have_transparent_in = (flip_coins_result >> 0) % 2
        have_transparent_out = (flip_coins_result >> 1) % 2
        have_sapling = (flip_coins_result >> 2) % 2
        have_orchard = (flip_coins_result >> 3) % 2
        is_coinbase = (not have_transparent_in) and (flip_coins_result >> 4) % 2

        self.init_header(consensus_branch_id, rand)
        self.init_transparent(rand, have_transparent_in, have_transparent_out, is_coinbase)
        self.init_sapling(rand, have_sapling, is_coinbase)

        # Satisfy consensus rules that require at least one input and at least one output.
        if (not (is_coinbase or have_transparent_in or have_sapling)
                or not (have_transparent_out or have_sapling)):
            have_orchard = True

        self.init_orchard(rand, have_orchard, is_coinbase)

        assert is_coinbase == self.is_coinbase()

    def init_header(self, consensus_branch_id, rand):
        # Common Transaction Fields
        self.nVersionGroupId = NU5_VERSION_GROUP_ID
        self.nConsensusBranchId = consensus_branch_id
        self.nLockTime = rand.u32()
        self.nExpiryHeight = rand.u32() % TX_EXPIRY_HEIGHT_THRESHOLD

    def init_transparent(self, rand, have_transparent_in, have_transparent_out, is_coinbase):
        # Transparent Transaction Fields
        self.vin = []
        self.vout = []
        if have_transparent_in:
            for _ in range((rand.u8() % 3) + 1):
                self.vin.append(TxIn(rand))
        if is_coinbase:
            self.vin.append(TxIn.from_components(
                OutPoint.from_components(b'\x00' * 32, 0xFFFFFFFF),
                Script.coinbase_from_height(self.nExpiryHeight),
                0xFFFFFFFF))
        if have_transparent_out:
            for _ in range((rand.u8() % 3) + 1):
                self.vout.append(TxOut(rand))

    def init_sapling(self, rand, have_sapling, is_coinbase):
        # Sapling Transaction Fields
        self.vSpendsSapling = []
        self.vOutputsSapling = []
        if have_sapling:
            # This anchor will be ignored if there are no Sapling spends.
            self.anchorSapling = Fq(leos2ip(rand.b(32)))
            # We use the randomness unconditionally here to avoid unnecessary test vector changes.
            for _ in range(rand.u8() % 3):
                spend = SpendDescription(rand, self.anchorSapling)
                if not is_coinbase:
                    self.vSpendsSapling.append(spend)
            for _ in range(rand.u8() % 3):
                self.vOutputsSapling.append(OutputDescription(rand))

            # valueBalanceSapling is "The net value of Sapling spends minus outputs."
            # So it's invalid to have a positive valueBalanceSapling if there are no spends,
            # or a negative valueBalanceSapling if there are no outputs (this is not enforced
            # as a separate consensus rule but it holds under the assumption of soundness
            # of the spend and output circuits).
            valueBalanceSapling = signed_amount(rand)
            if len(self.vSpendsSapling) == 0:
                valueBalanceSapling = min(0, valueBalanceSapling)
            if len(self.vOutputsSapling) == 0:
                valueBalanceSapling = max(0, valueBalanceSapling)
            self.valueBalanceSapling = valueBalanceSapling

            # This binding sig will be ignored if there are neither Sapling spends nor outputs.
            self.bindingSigSapling = RedJubjubSignature(rand)
        else:
            # If valueBalanceSapling is not present in the serialized transaction, then
            # v^balanceSapling is defined to be 0.
            self.valueBalanceSapling = 0

    def init_orchard(self, rand, have_orchard, is_coinbase):
        # Orchard Transaction Fields
        self.vActionsOrchard = []
        if have_orchard:
            for _ in range(max(1, rand.u8() % 5)):
                self.vActionsOrchard.append(OrchardActionDescription(rand))
            self.flagsOrchard = rand.u8() & 3 # Only two flag bits are currently defined.
            if is_coinbase:
                # set enableSpendsOrchard = 0
                self.flagsOrchard &= 2
            self.valueBalanceOrchard = signed_amount(rand)
            self.anchorOrchard = PallasBase(leos2ip(rand.b(32)))
            self.proofsOrchard = rand.b(rand.u8() + 32) # Proof will always contain at least one element
            self.bindingSigOrchard = RedPallasSignature(rand)
        else:
            # If valueBalanceOrchard is not present in the serialized transaction, then
            # v^balanceOrchard is defined to be 0.
            self.valueBalanceOrchard = 0

    def version_field(self):
        return NU5_TX_VERSION | (1 << 31)

    def is_coinbase(self):
        # <https://github.com/zcash/zcash/blob/d8c818bfa507adb845e527f5beb38345c490b330/src/primitives/transaction.h#L969-L972>
        return len(self.vin) == 1 and bytes(self.vin[0].prevout.txid) == b'\x00'*32 and self.vin[0].prevout.n == 0xFFFFFFFF

    def __bytes__(self):
        ret = b''

        ret += self.header_bytes()
        ret += self.transparent_bytes()
        ret += self.sapling_bytes()
        ret += self.orchard_bytes()

        return ret

    def header_bytes(self):
        ret = b''

        # Common Transaction Fields
        ret += struct.pack('<I', self.version_field())
        ret += struct.pack('<I', self.nVersionGroupId)
        ret += struct.pack('<I', self.nConsensusBranchId)
        ret += struct.pack('<I', self.nLockTime)
        ret += struct.pack('<I', self.nExpiryHeight)

        return ret

    def transparent_bytes(self): 
        ret = b''
        # Transparent Transaction Fields
        ret += write_compact_size(len(self.vin))
        for x in self.vin:
            ret += bytes(x)
        ret += write_compact_size(len(self.vout))
        for x in self.vout:
            ret += bytes(x)

        return ret

    def sapling_bytes(self): 
        ret = b''
        # Sapling Transaction Fields
        hasSapling = len(self.vSpendsSapling) + len(self.vOutputsSapling) > 0
        ret += write_compact_size(len(self.vSpendsSapling))
        for desc in self.vSpendsSapling:
            ret += desc.bytes_v5()
        ret += write_compact_size(len(self.vOutputsSapling))
        for desc in self.vOutputsSapling:
            ret += desc.bytes_v5()
        if hasSapling:
            ret += struct.pack('<q', self.valueBalanceSapling)
        if len(self.vSpendsSapling) > 0:
            ret += bytes(self.anchorSapling)
            # Not explicitly gated in the protocol spec, but if the gate
            # were inactive then these loops would be empty by definition.
            for desc in self.vSpendsSapling: # vSpendProofsSapling
                ret += bytes(desc.proof)
            for desc in self.vSpendsSapling: # vSpendAuthSigsSapling
                ret += bytes(desc.spendAuthSig)
        for desc in self.vOutputsSapling: # vOutputProofsSapling
            ret += bytes(desc.proof)
        if hasSapling:
            ret += bytes(self.bindingSigSapling)

        return ret
    
    def orchard_bytes(self): 
        ret = b''
        # Orchard Transaction Fields
        ret += write_compact_size(len(self.vActionsOrchard))
        if len(self.vActionsOrchard) > 0:
            # Not explicitly gated in the protocol spec, but if the gate
            # were inactive then these loops would be empty by definition.
            for desc in self.vActionsOrchard:
                ret += bytes(desc) # Excludes spendAuthSig
            ret += struct.pack('B', self.flagsOrchard)
            ret += struct.pack('<q', self.valueBalanceOrchard)
            ret += bytes(self.anchorOrchard)
            ret += write_compact_size(len(self.proofsOrchard))
            ret += self.proofsOrchard
            for desc in self.vActionsOrchard:
                ret += bytes(desc.spendAuthSig)
            ret += bytes(self.bindingSigOrchard)

        return ret

class IronwoodTransactionV6(TransactionV5):
    def __init__(
            self,
            rand,
            consensus_branch_id,
            transparent_inputs=0,
            transparent_outputs=0,
            sapling=False,
            sapling_spends=0,
            sapling_outputs=0,
            sapling_value_balance=0,
            orchard_actions=0,
            ironwood_actions=0,
            orchard_flags=0b011,
            ironwood_flags=0b111,
            orchard_value_balance=0,
            ironwood_value_balance=0):
        self.init_header(consensus_branch_id, rand)
        self.init_transparent(rand, transparent_inputs, transparent_outputs)
        self.init_sapling_bundle(
            rand,
            sapling,
            sapling_spends,
            sapling_outputs,
            sapling_value_balance,
        )
        self.init_orchard_bundle(
            rand,
            'Orchard',
            orchard_actions,
            orchard_flags,
            orchard_value_balance,
        )
        self.init_orchard_bundle(
            rand,
            'Ironwood',
            ironwood_actions,
            ironwood_flags,
            ironwood_value_balance,
        )

    def init_header(self, consensus_branch_id, rand):
        self.nVersionGroupId = V6_VERSION_GROUP_ID
        self.nConsensusBranchId = consensus_branch_id
        self.nLockTime = rand.u32()
        self.nExpiryHeight = rand.u32() % TX_EXPIRY_HEIGHT_THRESHOLD

    def init_transparent(self, rand, transparent_inputs, transparent_outputs):
        self.vin = []
        self.vout = []
        for _ in range(transparent_inputs):
            self.vin.append(TxIn(rand))
        for _ in range(transparent_outputs):
            self.vout.append(TxOut(rand))

    def init_sapling_bundle(self, rand, sapling, spend_count, output_count, value_balance):
        self.vSpendsSapling = []
        self.vOutputsSapling = []

        if sapling or spend_count > 0 or output_count > 0:
            self.anchorSapling = Fq(leos2ip(rand.b(32)))
            for _ in range(spend_count):
                self.vSpendsSapling.append(SpendDescription(rand, self.anchorSapling))
            for _ in range(output_count):
                self.vOutputsSapling.append(OutputDescription(rand))
            self.valueBalanceSapling = value_balance
            self.bindingSigSapling = RedJubjubSignature(rand)
        else:
            self.valueBalanceSapling = 0

    def init_orchard_bundle(self, rand, name, action_count, flags, value_balance):
        actions = []
        for _ in range(action_count):
            actions.append(OrchardActionDescription(rand))

        setattr(self, 'vActions%s' % name, actions)
        setattr(self, 'valueBalance%s' % name, value_balance if len(actions) > 0 else 0)

        if len(actions) > 0:
            setattr(self, 'flags%s' % name, flags)
            setattr(self, 'anchor%s' % name, PallasBase(leos2ip(rand.b(32))))
            proof_size = ORCHARD_PROOF_BASE_SIZE + ORCHARD_PROOF_PER_ACTION_SIZE * len(actions)
            setattr(self, 'proofs%s' % name, rand.b(proof_size))
            setattr(self, 'bindingSig%s' % name, RedPallasSignature(rand))

    def version_field(self):
        return V6_TX_VERSION | (1 << 31)

    def __bytes__(self):
        ret = b''

        ret += self.header_bytes()
        ret += self.transparent_bytes()
        ret += self.sapling_bytes()
        ret += self.orchard_bytes()
        ret += self.ironwood_bytes()

        return ret

    def header_bytes(self):
        ret = b''

        ret += struct.pack('<I', self.version_field())
        ret += struct.pack('<I', self.nVersionGroupId)
        ret += struct.pack('<I', self.nConsensusBranchId)
        ret += struct.pack('<I', self.nLockTime)
        ret += struct.pack('<I', self.nExpiryHeight)
        if hasattr(self, 'zip233Amount'):
            ret += struct.pack('<Q', self.zip233Amount)

        return ret

    def orchard_bundle_bytes(self, actions, flags, value_balance, anchor, proofs, binding_sig):
        ret = b''

        ret += write_compact_size(len(actions))
        if len(actions) > 0:
            for desc in actions:
                ret += bytes(desc)
            ret += struct.pack('B', flags)
            ret += struct.pack('<q', value_balance)
            ret += bytes(anchor)
            ret += write_compact_size(len(proofs))
            ret += proofs
            for desc in actions:
                ret += bytes(desc.spendAuthSig)
            ret += bytes(binding_sig)

        return ret

    def orchard_bytes(self):
        return self.orchard_bundle_bytes(
            self.vActionsOrchard,
            getattr(self, 'flagsOrchard', 0),
            self.valueBalanceOrchard,
            getattr(self, 'anchorOrchard', b''),
            getattr(self, 'proofsOrchard', b''),
            getattr(self, 'bindingSigOrchard', b''),
        )

    def ironwood_bytes(self):
        return self.orchard_bundle_bytes(
            self.vActionsIronwood,
            getattr(self, 'flagsIronwood', 0),
            self.valueBalanceIronwood,
            getattr(self, 'anchorIronwood', b''),
            getattr(self, 'proofsIronwood', b''),
            getattr(self, 'bindingSigIronwood', b''),
        )

class Transaction(object):
    def __init__(self, rand, version, consensus_branch_id=None):
        if version == NU5_TX_VERSION:
            assert consensus_branch_id is not None
            self.inner = TransactionV5(rand, consensus_branch_id)
        elif version == V6_TX_VERSION:
            assert consensus_branch_id is not None
            self.inner = IronwoodTransactionV6(rand, consensus_branch_id)
        else:
            self.inner = LegacyTransaction(rand, version)

    def __getattr__(self, item):
        return getattr(self.inner, item)

    def __bytes__(self):
        return bytes(self.inner)


def legacy_test_vectors():
    from hashlib import sha256

    from .output import render_args, render_tv
    from .rand import Rand
    from .zip_0244 import txid_digest

    args = render_args()

    from random import Random
    rng = Random(0xabad533d)
    def randbytes(l):
        ret = []
        while len(ret) < l:
            ret.append(rng.randrange(0, 256))
        return bytes(ret)
    rand = Rand(randbytes)

    test_vectors = []
    while len(test_vectors) < 30:
        # Generate transactions with versions prior to ZIP 225.
        tx = LegacyTransaction(rand, rand.u8() % NU5_TX_VERSION)
        tx_bytes = bytes(tx)
        txid = sha256(sha256(tx_bytes).digest()).digest()

        has_sprout = tx.nVersion >= 2 and len(tx.vJoinSplit) > 0
        has_sapling = tx.nVersion == SAPLING_TX_VERSION  and not (len(tx.vShieldedSpends) == 0 and len(tx.vShieldedOutputs) == 0)

        test_vectors.append({
            'tx': tx_bytes,
            'txid': txid,
            'fOverwintered': tx.fOverwintered,
            'version': tx.nVersion,
            'nVersionGroupId': tx.nVersionGroupId if tx.fOverwintered else None,
            'tx_in_count': len(tx.vin),
            'tx_out_count': len(tx.vout),
            'lock_time': tx.nLockTime,
            'nExpiryHeight': tx.nExpiryHeight if tx.fOverwintered else None,
            'valueBalanceSapling': tx.valueBalance if tx.nVersion == SAPLING_TX_VERSION else None,
            'nSpendsSapling': len(tx.vShieldedSpends) if tx.nVersion == SAPLING_TX_VERSION else None,
            'nOutputsSapling': len(tx.vShieldedOutputs) if tx.nVersion == SAPLING_TX_VERSION else None,
            'nJoinSplit': len(tx.vJoinSplit) if tx.nVersion >= 2 else None,
            'joinSplitPubKey': bytes(tx.joinSplitPubKey) if has_sprout else None,
            'joinSplitSig': bytes(tx.joinSplitSig) if has_sprout else None,
            'bindingSigSapling': bytes(tx.bindingSig) if has_sapling else None,
        })

    render_tv(
        args,
        'zcash_test_vectors/transaction',
        (
            ('tx',                    {'rust_type': '&\'static [u8]', 'bitcoin_flavoured': False}),
            ('txid',                  '[u8; 32]'),
            ('fOverwintered',         'bool'),
            ('version',               'u32'),
            ('nVersionGroupId',       'Option<u32>'),
            ('tx_in_count',           'usize'),
            ('tx_out_count',          'usize'),
            ('lock_time',             'u32'),
            ('nExpiryHeight',         'Option<u32>'),
            ('valueBalanceSapling',   'Option<i64>'),
            ('nSpendsSapling',        'Option<usize>'),
            ('nOutputsSapling',       'Option<usize>'),
            ('nJoinSplit',            'Option<usize>'),
            ('joinSplitPubKey',       'Option<[u8; 32]>'),
            ('joinSplitSig',          'Option<[u8; 64]>'),
            ('bindingSigSapling',     'Option<[u8; 64]>'),
        ),
        test_vectors,
    )


def v5_test_vectors():
    from .output import render_args, render_tv
    from .rand import Rand
    from .zip_0244 import txid_digest

    args = render_args()

    from random import Random
    rng = Random(0xabad533d)
    def randbytes(l):
        ret = []
        while len(ret) < l:
            ret.append(rng.randrange(0, 256))
        return bytes(ret)
    rand = Rand(randbytes)

    test_vectors = []
    while len(test_vectors) < 10:
        tx = TransactionV5(rand, rand.u32())
        txid = txid_digest(tx)

        has_sapling = len(tx.vSpendsSapling) + len(tx.vOutputsSapling) > 0
        has_orchard = len(tx.vActionsOrchard) > 0

        test_vectors.append({
            'tx': bytes(tx),
            'txid': txid,
            'version': NU5_TX_VERSION,
            'nVersionGroupId': tx.nVersionGroupId,
            'nConsensusBranchId': tx.nConsensusBranchId,
            'lock_time': tx.nLockTime,
            'nExpiryHeight': tx.nExpiryHeight,
            'tx_in_count': len(tx.vin),
            'tx_out_count': len(tx.vout),
            'nSpendsSapling': len(tx.vSpendsSapling),
            'nOutputsSapling': len(tx.vOutputsSapling),
            'valueBalanceSapling': tx.valueBalanceSapling,
            'anchorSapling': bytes(tx.anchorSapling) if tx.vSpendsSapling else None,
            'bindingSigSapling': bytes(tx.bindingSigSapling) if has_sapling else None,
            'nActionsOrchard': len(tx.vActionsOrchard),
            'flagsOrchard': tx.flagsOrchard if has_orchard else None,
            'valueBalanceOrchard': tx.valueBalanceOrchard,
            'anchorOrchard': bytes(tx.anchorOrchard) if has_orchard else None,
            'proofsOrchard': tx.proofsOrchard if has_orchard else None,
            'bindingSigOrchard': bytes(tx.bindingSigOrchard) if has_orchard else None,
        })

    render_tv(
        args,
        'zcash_test_vectors/transaction',
        (
            ('tx',                    {'rust_type': '&\'static [u8]', 'bitcoin_flavoured': False}),
            ('txid',                  '[u8; 32]'),
            ('version',               'u32'),
            ('nVersionGroupId',       'u32'),
            ('nConsensusBranchId',    'u32'),
            ('lock_time',             'u32'),
            ('nExpiryHeight',         'u32'),
            ('tx_in_count',           'usize'),
            ('tx_out_count',          'usize'),
            ('nSpendsSapling',        'usize'),
            ('nOutputsSapling',       'usize'),
            ('valueBalanceSapling',   'i64'),
            ('anchorSapling',         'Option<[u8; 32]>'),
            ('bindingSigSapling',     'Option<[u8; 64]>'),
            ('nActionsOrchard',       'usize'),
            ('flagsOrchard',          'Option<u8>'),
            ('valueBalanceOrchard',   'i64'),
            ('anchorOrchard',         'Option<[u8; 32]>'),
            ('proofsOrchard',         {'rust_type': 'Option<&\'static [u8]>', 'bitcoin_flavoured': False}),
            ('bindingSigOrchard',     'Option<[u8; 64]>'),
        ),
        test_vectors,
    )
